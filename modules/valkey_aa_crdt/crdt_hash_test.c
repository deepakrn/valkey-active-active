/* Standalone ASan/UBSan tests for CRDT Hash lifecycle and empty listpack read queries.
 * Build/run from modules/valkey_aa_crdt/:
 *   make test-hash
 */
#include "crdt_hash.h"

#include <assert.h>
#include <stdio.h>

crdtAllocators g_crdt_alloc = {0};

static void test_hash_empty_lifecycle(void) {
    aaHash *h = aaHashCreate();
    assert(h != NULL);
    assert(h->is_dict == 0);
    assert(aaHashMemUsage(h) >= sizeof(*h));
    assert(aaHashMemUsage(NULL) == 0);
    assert(aaHashLen(h, 1000) == 0);
    assert(aaHashLen(NULL, 1000) == 0);
    assert(aaHashIsLogicallyEmpty(h, 1000) == 1);
    assert(aaHashExists(h, "f", 1, 1000) == 0);

    char *val = NULL;
    size_t vlen = 0;
    assert(aaHashGet(h, "f", 1, 1000, &val, &vlen) == 0);
    assert(val == NULL);

    aaHashPair *pairs = NULL;
    assert(aaHashGetAll(h, 1000, &pairs) == 0);
    assert(pairs == NULL);
    aaHashFreePairs(NULL, 0);

    assert(aaHashFieldTTL(h, "f", 1, 1000, 1) == -2);
    assert(aaHashFieldTTL(h, "f", 1, 1000, 0) == -2);
    assert(aaHashFieldTTL(NULL, "f", 1, 1000, 1) == -2);

    aaHashFree(h);
    aaHashFree(NULL);
    printf("[PASS] test_hash_empty_lifecycle\n");
}

int main(void) {
    test_hash_empty_lifecycle();
    printf("All Hash lifecycle/read tests passed!\n");
    return 0;
}
