#include "crdt_common.h"
#include "crdt_pncounter.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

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

    test_archived_base_compaction_and_tiebreak();

    printf("ALL CRDT UNIT TEST SUBSETS PASSED\n");
    return 0;
}
