/* Standalone unit test for startup RDB/AOF loaded identity stash & verify.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_rdb_identity_stash.c -o /tmp/test_rdb_identity_stash.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_rdb_identity_stash.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_rdb_identity_stash
 *   /tmp/test_rdb_identity_stash
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"

int main(void) {
    memset(&server, 0, sizeof(server));
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_deployment_id = 1;
    server.cluster_enabled = 0;

    aaShardId u1, u2, c1;
    assert(aaShardIdFromStr("550e8400-e29b-41d4-a716-446655440000", 36, &u1) == C_OK);
    assert(aaShardIdFromStr("660e8400-e29b-41d4-a716-446655440000", 36, &u2) == C_OK);
    assert(aaShardIdFromStr("0123456789abcdef0123456789abcdef01234567", 40, &c1) == C_OK);
    server.aa_shard_id = u1;

    aaClearLoadedRdbIdentity();
    assert(aaVerifyLoadedRdbIdentity("empty") == C_OK);

    /* Reject invalid inputs before stashing. */
    assert(aaStashLoadedIdentity(0, &u1, AA_EPOCH_MODE_STANDALONE) == C_ERR);
    assert(aaStashLoadedIdentity(65535, &u1, AA_EPOCH_MODE_STANDALONE) == C_ERR);
    assert(aaStashLoadedIdentity(1, NULL, AA_EPOCH_MODE_STANDALONE) == C_ERR);
    assert(aaStashLoadedIdentity(1, &u1, 99) == C_ERR);

    /* Matching stash & idempotent duplicate succeed; conflicting stash fails. */
    assert(aaStashLoadedIdentity(1, &u1, AA_EPOCH_MODE_STANDALONE) == C_OK);
    assert(aaStashLoadedIdentity(1, &u1, AA_EPOCH_MODE_STANDALONE) == C_OK);
    assert(aaStashLoadedIdentity(2, &u1, AA_EPOCH_MODE_STANDALONE) == C_ERR);
    assert(aaStashLoadedIdentity(1, &u2, AA_EPOCH_MODE_STANDALONE) == C_ERR);
    assert(aaStashLoadedIdentity(1, &u1, AA_EPOCH_MODE_CLUSTER) == C_ERR);

    assert(aaVerifyLoadedRdbIdentity("match") == C_OK);
    server.aa_deployment_id = 2;
    assert(aaVerifyLoadedRdbIdentity("region-mismatch") == C_ERR);
    server.aa_deployment_id = 1;
    server.cluster_enabled = 1;
    assert(aaVerifyLoadedRdbIdentity("mode-mismatch") == C_ERR);
    server.cluster_enabled = 0;
    server.aa_shard_id = u2;
    assert(aaVerifyLoadedRdbIdentity("shard-mismatch") == C_ERR);

    /* Clear resets state cleanly. */
    aaClearLoadedRdbIdentity();
    assert(aaStashLoadedIdentity(1, &c1, AA_EPOCH_MODE_CLUSTER) == C_OK);
    server.cluster_enabled = 1;
    server.aa_shard_id = c1;
    assert(aaVerifyLoadedRdbIdentity("cluster-match") == C_OK);

    printf("PASS test_rdb_identity_stash (3/3)\n");
    return 0;
}
