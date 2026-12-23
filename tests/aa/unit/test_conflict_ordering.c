/* Standalone unit test for HLC-64 + deployment_id ordering and 0-RAM tie-breaking.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_conflict_ordering.c -o /tmp/test_conflict_ordering.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_conflict_ordering.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_conflict_ordering
 *   /tmp/test_conflict_ordering
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"

typedef struct tieCandidate {
    uint64_t hlc;
    uint16_t region;
    int type;
    const char *ptr;
    size_t len;
    long long exp;
} tieCandidate;

static int cmp_candidates(const tieCandidate *a, const tieCandidate *b) {
    int c = aaHlcCompare(a->hlc, a->region, b->hlc, b->region);
    if (c != 0) return c;
    return aaCompareLivePayloadForTie(a->type, a->ptr, a->len, a->exp,
                                      b->type, b->ptr, b->len, b->exp);
}

static tieCandidate pick_winner(const tieCandidate *arr, int n) {
    tieCandidate best = arr[0];
    for (int i = 1; i < n; i++) {
        if (cmp_candidates(&arr[i], &best) > 0) best = arr[i];
    }
    return best;
}

static void test_hlc_compare_total_order(void) {
    assert(aaHlcCompare(100, 1, 100, 1) == 0);
    assert(aaHlcCompare(101, 1, 100, 99) == 1);
    assert(aaHlcCompare(100, 99, 101, 1) == -1);
    assert(aaHlcCompare(100, 5, 100, 3) == 1);
    assert(aaHlcCompare(100, 3, 100, 5) == -1);
}

static void test_three_way_permutation_invariance(void) {
    tieCandidate a = {1000, 7, AA_TIE_RANK_LIVE_STR, "aaa", 3, 5000};
    tieCandidate b = {1000, 7, AA_TIE_RANK_LIVE_STR, "aab", 3, 5000};
    tieCandidate c = {1000, 7, AA_TIE_RANK_LIVE_STR, "aa", 2, EXPIRY_NONE};
    tieCandidate d = {1000, 7, AA_TIE_RANK_LIVE_STR, "aab", 3, EXPIRY_NONE};
    tieCandidate e = {1000, 7, AA_TIE_RANK_TOMBSTONE, "", 0, EXPIRY_NONE};

    /* Pairwise strict ordering: c < a < b < d < e */
    tieCandidate ordered[5] = {c, a, b, d, e};
    for (int i = 0; i < 5; i++) {
        assert(cmp_candidates(&ordered[i], &ordered[i]) == 0);
        for (int j = i + 1; j < 5; j++) {
            assert(cmp_candidates(&ordered[i], &ordered[j]) == -1);
            assert(cmp_candidates(&ordered[j], &ordered[i]) == 1);
        }
    }

    /* All 6 permutations of (a, b, d) pick d identically. */
    int perms[6][3] = {{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    tieCandidate trio[3] = {a, b, d};
    for (int p = 0; p < 6; p++) {
        tieCandidate seq[3] = {trio[perms[p][0]], trio[perms[p][1]], trio[perms[p][2]]};
        tieCandidate w = pick_winner(seq, 3);
        assert(cmp_candidates(&w, &d) == 0);
    }

    /* Verify integer vs raw string object bytes helper and tie logging counter. */
    robj *iobj = createStringObjectFromLongLong(12345);
    char sbuf[LONG_STR_SIZE];
    const char *ptr = NULL;
    size_t len = 0;
    aaObjBytesForTie(iobj, sbuf, &ptr, &len);
    assert(len == 5 && memcmp(ptr, "12345", 5) == 0);
    decrRefCount(iobj);

    robj *sobj = createStringObject("xyz", 3);
    aaObjBytesForTie(sobj, sbuf, &ptr, &len);
    assert(len == 3 && memcmp(ptr, "xyz", 3) == 0);
    decrRefCount(sobj);

    server.logfile = (char *)"";
    server.verbosity = LL_NOTHING;
    server.aa_same_deployment_tie_total = 0;
    aaShardId sid;
    assert(aaShardIdFromStr("550e8400-e29b-41d4-a716-446655440000", AA_UUID_STR_LEN, &sid) == 0);
    aaLogSameDeploymentTie("unit", &sid, 7, 1, NULL, 1000, "k");
    assert(server.aa_same_deployment_tie_total == 1);
}

int main(void) {
    test_hlc_compare_total_order();
    printf("  PASS hlc_compare_total_order\n");
    test_three_way_permutation_invariance();
    printf("  PASS three_way_permutation_invariance\n");
    printf("PASS test_conflict_ordering (2/2 groups)\n");
    return 0;
}
