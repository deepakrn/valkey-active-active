/* Standalone regression test for cluster identity, epoch, and topology fence.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_cluster_identity_epoch.c -o /tmp/test_cluster_identity_epoch.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_cluster_identity_epoch.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_cluster_identity_epoch
 *   /tmp/test_cluster_identity_epoch
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "cluster.h"

#ifndef C_OK
#define C_OK 0
#define C_ERR -1
#endif

static void test_epoch_and_reset_flag(void) {
    server.cluster_enabled = 0;
    server.cluster = NULL;
    server.aa_failover_epoch = 17;
    assert(aaCurrentEpoch() == 17);

    server.cluster_enabled = 1;
    assert(aaCurrentEpoch() == 0); /* cluster not initialized yet */

    assert(aaIsResetInProgress() == 0);
    aaSetResetInProgress(1);
    assert(aaIsResetInProgress() == 1);
    aaSetResetInProgress(0);
    assert(aaIsResetInProgress() == 0);
}

static void test_shard_id_change_validation_and_idempotency(void) {
    server.aa_enabled = 1;
    server.logfile = (char *)"";
    server.verbosity = LL_NOTHING;
    memset(&server.aa_shard_id, 0, sizeof(server.aa_shard_id));
    server.aa_emitted_at_epoch = 1;
    server.aa_last_emitted_epoch = 9;

    const char *sid1 = "0123456789abcdef0123456789abcdef01234567";
    const char *sid2 = "fedcba9876543210fedcba9876543210fedcba98";
    const char *sid_zero = "0000000000000000000000000000000000000000";

    /* Invalid inputs fail closed without mutating state. */
    assert(aaOnSelfClusterShardIdChanged(NULL, NULL) == C_ERR);
    assert(aaOnSelfClusterShardIdChanged(NULL, sid_zero) == C_ERR);
    assert(aaOnSelfClusterShardIdChanged(NULL, "short") == C_ERR);
    assert(server.aa_emitted_at_epoch == 1 && server.aa_last_emitted_epoch == 9);

    /* Valid change adopts new CLUSTER_HEX40 shard ID and resets emission markers. */
    assert(aaOnSelfClusterShardIdChanged(NULL, sid1) == C_OK);
    assert(server.aa_shard_id.kind == AA_SHARD_ID_CLUSTER_HEX40);
    assert(server.aa_emitted_at_epoch == 0 && server.aa_last_emitted_epoch == 0);
    char out[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&server.aa_shard_id, out);
    assert(strcmp(out, sid1) == 0);

    /* Re-applying the same shard ID is a no-op and preserves emission markers. */
    server.aa_emitted_at_epoch = 1;
    server.aa_last_emitted_epoch = 42;
    assert(aaOnSelfClusterShardIdChanged(sid1, sid1) == C_OK);
    assert(server.aa_emitted_at_epoch == 1 && server.aa_last_emitted_epoch == 42);

    /* Changing to a different valid shard ID resets emission markers. */
    assert(aaOnSelfClusterShardIdChanged(sid1, sid2) == C_OK);
    assert(server.aa_emitted_at_epoch == 0 && server.aa_last_emitted_epoch == 0);
    aaShardIdToStr(&server.aa_shard_id, out);
    assert(strcmp(out, sid2) == 0);

    /* Disabled mode is a no-op. */
    server.aa_enabled = 0;
    assert(aaOnSelfClusterShardIdChanged(sid2, NULL) == C_OK);
    assert(clusterShardHasDuplicatePrimary(sid1, 0, 0, NULL, NULL) == 0);
    assert(aaIsTopologyFenced() == 0);
    aaCheckClusterTopology();
}

int main(void) {
    test_epoch_and_reset_flag();
    printf("  PASS epoch_and_reset_flag\n");
    test_shard_id_change_validation_and_idempotency();
    printf("  PASS shard_id_change_validation_and_idempotency\n");
    printf("PASS test_cluster_identity_epoch (2/2 groups)\n");
    return 0;
}
