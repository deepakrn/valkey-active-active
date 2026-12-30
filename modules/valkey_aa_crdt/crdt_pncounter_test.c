/* Standalone ASan/UBSan tests for PN-Counter lifecycle and checked integer/fixed-point parsing.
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
    assert(!pnParseFixed128("0.0000000000000000001", 21, &fv)); /* past 18 fractional digits */
    assert(!pnParseFixed128("1e30", 4, &fv)); /* exceeds pnFpMaxMag() */
    assert(!pnParseFixed128("1e", 2, &fv));
    assert(!pnParseFixed128("abc", 3, &fv));

    printf("[PASS] test_pn_lifecycle_and_parse\n");
}

int main(void) {
    test_pn_lifecycle_and_parse();
    printf("All PN-Counter parse/lifecycle tests passed!\n");
    return 0;
}
