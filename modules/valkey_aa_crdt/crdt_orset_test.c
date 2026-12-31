/* Standalone ASan/UBSan tests for OR-Set lifecycle, empty reads, remove/pop, reset floor, GC, and state encoding.
 * Build/run from modules/valkey_aa_crdt/:
 *   make test-orset
 */
#include "crdt_orset.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

typedef struct testHorizonCtx {
    uint64_t horizon[4];
} testHorizonCtx;

static uint64_t queryHorizon(const void *ctx, uint16_t deployment_id) {
    const testHorizonCtx *h = (const testHorizonCtx *)ctx;
    if (!h || deployment_id == 0 || deployment_id >= 4) return 0;
    return h->horizon[deployment_id];
}

static void test_orset_empty_lifecycle(void) {
    aaORSet *s = orSetCreate();
    assert(s != NULL);
    assert(s->is_hash == 0);
    assert(orSetMemUsage(s) >= sizeof(*s));
    assert(orSetMemUsage(NULL) == 0);
    assert(orSetCard(s) == 0);
    assert(orSetCard(NULL) == 0);
    assert(orSetIsLogicallyEmpty(s) == 1);
    assert(orSetHasPendingTombstones(s) == 0);
    assert(orSetHasPendingTombstones(NULL) == 0);
    assert(orSetIsMember(s, "42", 2) == 0);
    assert(orSetIsMember(s, "abc", 3) == 0);
    assert(orSetIsMember(NULL, "42", 2) == 0);

    aaORMemberSlice *list = NULL;
    assert(orSetMembers(s, &list) == 0);
    assert(list == NULL);
    orSetFreeMembersList(NULL, 0);

    orSetFree(s);
    orSetFree(NULL);
    printf("[PASS] test_orset_empty_lifecycle\n");
}

static void test_orset_rem_pop_reset_gc_encode(void) {
    aaORSet *s = orSetCreate();
    crdtBuf d, st;
    const char *m1 = "42", *m2 = "alpha", *m3 = "beta";
    size_t l1 = 2, l2 = 5, l3 = 4;

    assert(orSetLocalAdd(s, &m1, &l1, 1, 100, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetLocalAdd(s, &m2, &l2, 1, 110, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetLocalAdd(s, &m3, &l3, 1, 120, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetCard(s) == 3 && orSetIsMember(s, m1, l1) && orSetIsMember(s, m2, l2));

    /* Observed remove + fail-closed GC at strict < horizon boundary */
    assert(orSetLocalRem(s, &m1, &l1, 1, 200, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetCard(s) == 2 && !orSetIsMember(s, m1, l1) && orSetHasPendingTombstones(s) == 1);
    assert(orSetGcTombstones(s, NULL, NULL) == 0);
    testHorizonCtx hc = {{0, 200, 0, 0}};
    assert(orSetGcTombstones(s, queryHorizon, &hc) == 0);
    hc.horizon[1] = 201;
    assert(orSetGcTombstones(s, queryHorizon, &hc) == 1);
    assert(orSetHasPendingTombstones(s) == 0);

    /* SPOP removes one member deterministically and emits a remove delta */
    aaORMemberSlice *popped = NULL;
    size_t npopped = 0;
    assert(orSetLocalPop(s, 1, 220, 1, 1, 0xaaaULL, &popped, &npopped, &d) == 1);
    assert(npopped == 1 && popped != NULL && d.len > 0);
    crdtBufFree(&d);
    orSetFreeMembersList(popped, npopped);
    assert(orSetCard(s) == 1);

    /* v2 state encoding starts with version byte 2 */
    assert(orSetEncodeState(s, &st) && st.len > 0 && st.data[0] == 2);
    crdtBufFree(&st);

    /* Causal reset clears older entries without dropping newer ones */
    assert(orSetOnReset(s, 300, 2) == 1);
    assert(orSetIsLogicallyEmpty(s) == 1 && orSetCard(s) == 0);

    orSetFree(s);
    printf("[PASS] test_orset_rem_pop_reset_gc_encode\n");
}

int main(void) {
    test_orset_empty_lifecycle();
    test_orset_rem_pop_reset_gc_encode();
    printf("All OR-Set lifecycle/ops tests passed!\n");
    return 0;
}
