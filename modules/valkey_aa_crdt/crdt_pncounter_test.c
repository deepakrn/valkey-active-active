/* Standalone ASan/UBSan tests for PN-Counter lifecycle, parsing, local updates, float upgrade, and formatting.
 * Build/run from modules/valkey_aa_crdt/:
 *   make test-pncounter
 */
#include "crdt_pncounter.h"

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

static void test_pn_lifecycle_and_parse(void) {
    aaPNCounter *c = pnCounterCreate();
    assert(c != NULL);
    assert(pnCounterMemUsage(c) >= sizeof(*c));
    assert(pnCounterSlotCount(c) == 0);
    assert(pnCounterFoldedCount(c) == 0);
    assert(pnCounterIsEmptyAfterReset(c) == 1);
    assert(pnCounterMemUsage(NULL) == 0);
    assert(pnCounterSlotCount(NULL) == 0);
    assert(pnCounterFoldedCount(NULL) == 0);
    assert(pnCounterIsEmptyAfterReset(NULL) == 1);
    pnCounterFree(c);
    pnCounterFree(NULL);

    int64_t iv = 0;
    assert(pnParseInt64("0", 1, &iv) && iv == 0);
    assert(pnParseInt64("42", 2, &iv) && iv == 42);
    assert(pnParseInt64("-42", 3, &iv) && iv == -42);
    assert(pnParseInt64("9223372036854775807", 19, &iv) && iv == INT64_MAX);
    assert(pnParseInt64("-9223372036854775808", 20, &iv) && iv == INT64_MIN);
    assert(!pnParseInt64(NULL, 0, &iv));
    assert(!pnParseInt64("", 0, &iv));
    assert(!pnParseInt64("+1", 2, &iv));
    assert(!pnParseInt64("-0", 2, &iv));
    assert(!pnParseInt64("01", 2, &iv));
    assert(!pnParseInt64("9223372036854775808", 19, &iv));
    assert(!pnParseInt64("-9223372036854775809", 20, &iv));
    assert(!pnParseInt64("12a", 3, &iv));

    crdt_i128 fv = 0;
    assert(pnParseFixed128("0", 1, &fv) && fv == 0);
    assert(pnParseFixed128(" 1.5 ", 5, &fv) && fv == (crdt_i128)PN_FP_SCALE + (crdt_i128)(PN_FP_SCALE / 2));
    assert(pnParseFixed128("-2.25", 5, &fv) && fv == -((crdt_i128)2 * PN_FP_SCALE + (crdt_i128)(PN_FP_SCALE / 4)));
    assert(pnParseFixed128("+1e3", 4, &fv) && fv == (crdt_i128)1000 * PN_FP_SCALE);
    assert(pnParseFixed128("1.5e-1", 6, &fv) && fv == (crdt_i128)(PN_FP_SCALE / 10 + PN_FP_SCALE / 20));
    assert(pnParseFixed128("0.00000000000000000100", 22, &fv) && fv == 1);
    assert(!pnParseFixed128(NULL, 0, &fv));
    assert(!pnParseFixed128("   ", 3, &fv));
    assert(!pnParseFixed128("nan", 3, &fv));
    assert(!pnParseFixed128("inf", 3, &fv));
    assert(!pnParseFixed128("-inf", 4, &fv));
    assert(!pnParseFixed128("0.0000000000000000001", 21, &fv));
    assert(!pnParseFixed128("1e30", 4, &fv));
    assert(!pnParseFixed128("1e", 2, &fv));
    assert(!pnParseFixed128("abc", 3, &fv));

    printf("[PASS] test_pn_lifecycle_and_parse\n");
}

static void test_pn_local_apply_upgrade_and_format(void) {
    char buf[128];
    const char *err = NULL;
    crdtBuf d;

    aaPNCounter *c = pnCounterCreate();
    assert(!pnCounterInitFromString(c, "nope", 4, 10, 1, 0));
    assert(pnCounterInitFromString(c, "10", 2, 10, 1, 0));
    assert(pnCounterIsEmptyAfterReset(c) == 0);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "10") == 0);

    assert(pnCounterApplyInt(c, 5, 20, 1, 7, 0x1111ULL, &d, &err));
    assert(d.len == 44);
    crdtBufFree(&d);
    assert(pnCounterApplyInt(c, -20, 30, 1, 7, 0x1111ULL, &d, &err));
    assert(d.len == 44);
    crdtBufFree(&d);
    assert(pnCounterSlotCount(c) == 1);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "-5") == 0);

    /* Float upgrade + exact decimal formatting + NaN/overflow rollback */
    assert(pnCounterApplyFloatStr(c, "0.25", 4, 40, 1, 7, 0x1111ULL, &d, &err));
    assert(d.len == 44);
    crdtBufFree(&d);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "-4.75") == 0);

    assert(!pnCounterApplyFloatStr(c, "nan", 3, 50, 1, 7, 0x1111ULL, &d, &err));
    assert(!pnCounterApplyFloatStr(c, "1e30", 4, 51, 1, 7, 0x1111ULL, &d, &err));
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "-4.75") == 0);

    /* Integer INCRBY rejects non-integral float state, succeeds once integral again */
    assert(!pnCounterApplyInt(c, 5, 55, 1, 7, 0x1111ULL, &d, &err));
    assert(pnCounterApplyFloatStr(c, "0.75", 4, 56, 1, 7, 0x1111ULL, &d, &err));
    crdtBufFree(&d);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "-4") == 0);
    assert(pnCounterApplyInt(c, 5, 60, 1, 7, 0x1111ULL, &d, &err));
    crdtBufFree(&d);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "1") == 0);

    /* Local INCR stays int64-bounded and fails closed on overflow without partial mutation */
    aaPNCounter *w = pnCounterCreate();
    assert(pnCounterApplyInt(w, INT64_MAX, 10, 1, 1, 0xAAAULL, &d, &err));
    crdtBufFree(&d);
    assert(!pnCounterApplyInt(w, 1, 20, 1, 1, 0xAAAULL, &d, &err));
    pnCounterFormatValue(w, buf, sizeof(buf));
    assert(strcmp(buf, "9223372036854775807") == 0);

    /* Reject float upgrade when delta exceeds float range (~10^18) without upgrading */
    assert(!pnCounterApplyFloatStr(w, "1e19", 4, 30, 1, 1, 0xAAAULL, &d, &err));
    assert(w->is_float == 0);
    pnCounterFormatValue(w, buf, sizeof(buf));
    assert(strcmp(buf, "9223372036854775807") == 0);

    pnCounterFree(c);
    pnCounterFree(w);
    printf("[PASS] test_pn_local_apply_upgrade_and_format\n");
}

static void test_pn_slot_threshold_and_hard_cap(void) {
    aaPNCounter *c = pnCounterCreate();
    crdtBuf d;
    const char *err = NULL;
    for (uint32_t i = 0; i < AA_PN_SLOTS_WARN_THRESHOLD + 1U; i++) {
        crdtBufInit(&d);
        assert(pnCounterApplyInt(c, 1, 100 + i, (uint16_t)((i % 65534U) + 1U),
                                 1, (uint64_t)(i + 1U), &d, &err));
        crdtBufFree(&d);
    }
    assert(pnCounterSlotCount(c) == AA_PN_SLOTS_WARN_THRESHOLD + 1U);
    char buf[128];
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "4097") == 0);

    c->slots = (aaPNSlot *)crdt_realloc(c->slots, (size_t)AA_MAX_PN_SLOTS_HARD * sizeof(aaPNSlot));
    assert(c->slots != NULL);
    c->cap_slots = (uint16_t)AA_MAX_PN_SLOTS_HARD;
    for (uint32_t i = c->num_slots; i < AA_MAX_PN_SLOTS_HARD; i++) {
        memset(&c->slots[i], 0, sizeof(aaPNSlot));
        c->slots[i].deployment_id = 1;
        c->slots[i].writer_epoch = 2;
        c->slots[i].replid_tag = (uint64_t)(i + 100000U);
    }
    c->num_slots = (uint16_t)AA_MAX_PN_SLOTS_HARD;

    err = NULL;
    crdtBufInit(&d);
    assert(!pnCounterApplyInt(c, 1, 900000, 1, 99, 0xfeedULL, &d, &err));
    assert(err != NULL && strcmp(err, "PN-Counter writer slot cap (65535) reached") == 0);
    crdtBufFree(&d);

    err = NULL;
    crdtBufInit(&d);
    assert(!pnCounterApplyFloatStr(c, "0.5", 3, 900001, 1, 99, 0xfeedULL, &d, &err));
    assert(err != NULL && strcmp(err, "PN-Counter writer slot cap (65535) reached") == 0);
    crdtBufFree(&d);

    pnCounterFree(c);
    printf("[PASS] test_pn_slot_threshold_and_hard_cap\n");
}

int main(void) {
    test_pn_lifecycle_and_parse();
    test_pn_local_apply_upgrade_and_format();
    test_pn_slot_threshold_and_hard_cap();
    printf("All PN-Counter local/parse tests passed!\n");
    return 0;
}
