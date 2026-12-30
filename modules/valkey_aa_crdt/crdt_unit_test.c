#include "crdt_common.h"
#include "crdt_pncounter.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

static void test_pncounter_reset_and_float(void) {
    aaPNCounter *a = pnCounterCreate();
    aaPNCounter *b = pnCounterCreate();
    crdtBuf d1, d2;
    const char *err = NULL;
    char ba[128], bb[128];
    /* 2. OBJ_STRING promotion + SET type clash ("10"@100 -> INCR@110 vs SET "99"@105) */
    aaPNCounter *p1 = pnCounterCreate();
    assert(pnCounterInitFromString(p1, "10", 2, 100, 1, 0));
    crdtBuf d_inc, st1;
    assert(pnCounterApplyInt(p1, 5, 110, 1, 1, 0xaaULL, &d_inc, &err));
    crdtBufFree(&d_inc);
    assert(pnCounterEncodeState(p1, &st1));
    assert(st1.data[0] == 3); /* PN_STATE_VERSION == 3 */

    /* Peer 2 had SET "99"@105, receives OP_CRDT_STATE(base=10@100, P[1]=5@110) */
    aaPNCounter *p2 = pnCounterCreate();
    pnCounterOnReset(p2, 105, 2);
    assert(pnCounterMergeState(p2, (const char *)st1.data, st1.len, 110, 1) >= 0);
    crdtBufFree(&st1);

    /* Peer 1 receives OP_LWW_BLIND("99"@105 < 110) -> on_tombstone_reset(105) */
    assert(pnCounterOnReset(p1, 105, 2) == 1);

    pnCounterFormatValue(p1, ba, sizeof(ba));
    pnCounterFormatValue(p2, bb, sizeof(bb));
    assert(strcmp(ba, "5") == 0);
    assert(strcmp(bb, "5") == 0);
    pnCounterFree(p1);
    pnCounterFree(p2);

    /* 4. Same-base promotion ("10"@100 -> INCR@110) + concurrent SET ("99"@105 + INCR@102) */
    aaPNCounter *s1 = pnCounterCreate();
    assert(pnCounterInitFromString(s1, "10", 2, 100, 1, 0));
    assert(pnCounterApplyInt(s1, 5, 102, 1, 0, 0, &d1, &err));
    crdtBufFree(&d1);

    aaPNCounter *s2 = pnCounterCreate();
    assert(pnCounterInitFromString(s2, "99", 2, 105, 2, 0));
    assert(pnCounterApplyInt(s2, 3, 120, 2, 0, 0, &d2, &err));
    crdtBufFree(&d2);

    crdtBuf enc1, enc2;
    assert(pnCounterEncodeState(s1, &enc1));
    assert(pnCounterEncodeState(s2, &enc2));
    assert(pnCounterMergeState(s1, (const char *)enc2.data, enc2.len, 120, 2) >= 0);
    assert(pnCounterMergeState(s2, (const char *)enc1.data, enc1.len, 102, 1) >= 0);
    crdtBufFree(&enc1); crdtBufFree(&enc2);
    pnCounterFormatValue(s1, ba, sizeof(ba));
    pnCounterFormatValue(s2, bb, sizeof(bb));
    assert(strcmp(ba, "102") == 0 && strcmp(bb, "102") == 0);
    pnCounterFree(s1);
    pnCounterFree(s2);

    pnCounterFree(a);
    pnCounterFree(b);
    printf("[PASS] test_pncounter_reset_and_float (promotion/clash subset)\n");
}

static void test_archived_base_compaction_and_tiebreak(void) {
    /* 10. pnResetArchivedAndFolded() exact canceling sum & fail-closed true overflow (no silent drop). */
    {
        crdt_u128 fp_max = (crdt_u128)1000000000000000000ULL * (crdt_u128)1000000000000000000ULL;

        /* Case A: intermediate positive overflow canceled by a later negative entry keeps all 3. */
        aaPNCounter *fc = pnCounterCreate();
        fc->is_float = 1;
        fc->has_archived = 1;
        fc->archived_base = (crdt_i128)(fp_max - 100);
        fc->folded = (aaPNFoldedKey *)crdt_calloc(3, sizeof(aaPNFoldedKey));
        fc->cap_folded = 3;
        fc->num_folded = 3;
        fc->folded[0] = (aaPNFoldedKey){1, 1, 0x1ULL, 100, 150, fp_max, 0};
        fc->folded[1] = (aaPNFoldedKey){2, 1, 0x2ULL, 100, 150, 100, 0};
        fc->folded[2] = (aaPNFoldedKey){3, 1, 0x3ULL, 100, 150, 0, 200};
        assert(pnCounterOnReset(fc, 50, 1) == 1);
        assert(pnCounterFoldedCount(fc) == 3);
        assert(fc->has_archived == 1 && fc->archived_base == (crdt_i128)(fp_max - 100));
        pnCounterFree(fc);

        /* Case B: true final overflow fails closed (-1) without mutating reset_hlc or folded[]. */
        aaPNCounter *ov = pnCounterCreate();
        ov->is_float = 1;
        ov->has_archived = 1;
        ov->archived_base = (crdt_i128)fp_max;
        ov->folded = (aaPNFoldedKey *)crdt_calloc(2, sizeof(aaPNFoldedKey));
        ov->cap_folded = 2;
        ov->num_folded = 2;
        ov->folded[0] = (aaPNFoldedKey){1, 1, 0x1ULL, 100, 150, fp_max, 0};
        ov->folded[1] = (aaPNFoldedKey){2, 1, 0x2ULL, 100, 150, 100, 0};
        assert(pnCounterOnReset(ov, 50, 1) == -1);
        assert(ov->reset_hlc == 0 && ov->num_folded == 2 && ov->has_archived == 1);
        assert(ov->archived_base == (crdt_i128)fp_max);
        assert(ov->folded[0].folded_p == fp_max && ov->folded[1].folded_p == 100);
        pnCounterFree(ov);
    }

    printf("[PASS] test_archived_base_compaction_and_tiebreak (reset overflow subset)\n");
}

int main(void) {

    test_pncounter_reset_and_float();

    test_archived_base_compaction_and_tiebreak();

    printf("ALL CRDT UNIT TEST SUBSETS PASSED\n");
    return 0;
}
