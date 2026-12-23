/* Standalone ASan/UBSan tests for OR-Set lifecycle and empty intset read queries.
 * Build/run from modules/valkey_aa_crdt/:
 *   make test-orset
 */
#include "crdt_orset.h"

#include <assert.h>
#include <stdio.h>

crdtAllocators g_crdt_alloc = {0};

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

int main(void) {
    test_orset_empty_lifecycle();
    printf("All OR-Set lifecycle/read tests passed!\n");
    return 0;
}
