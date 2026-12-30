/* Standalone unit test for non-failover epoch bumps, takeover flags, and reset.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_cluster_epoch_reset.c -o /tmp/test_cluster_epoch_reset.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_cluster_epoch_reset.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_cluster_epoch_reset
 *   /tmp/test_cluster_epoch_reset
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "server.h"

#ifndef C_OK
#define C_OK 0
#endif

static void test_takeover_pending_state(void) {
    assert(aaIsTakeoverPending() == 0);
    assert(aaGetTakeoverPrevEpoch() == 0);
    aaSetTakeoverPending(1, 77);
    assert(aaIsTakeoverPending() == 1);
    assert(aaGetTakeoverPrevEpoch() == 77);
    aaSetTakeoverPending(0, 99);
    assert(aaIsTakeoverPending() == 0);
    assert(aaGetTakeoverPrevEpoch() == 0);
}

static void test_config_epoch_bump_and_reset(void) {
    server.aa_enabled = 1;
    server.cluster_enabled = 0;
    server.cluster = NULL;
    server.logfile = (char *)"";
    server.verbosity = LL_NOTHING;
    server.aa_deployment_id = 1;
    server.aa_origin_backlogs = listCreate();
    char tmpdir[] = "/tmp/aa_epoch_reset_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    char lineage_path[128];
    snprintf(lineage_path, sizeof(lineage_path), "%s/aa-lineage.conf", tmpdir);
    server.aa_lineage_filename = lineage_path;

    /* Non-increasing epoch bump leaves aa_emitted_at_epoch intact. */
    server.aa_emitted_at_epoch = 1;
    server.aa_last_emitted_epoch = 5;
    assert(aaOnConfigEpochBump(5, 5) == C_OK);
    assert(server.aa_emitted_at_epoch == 1);
    assert(aaOnConfigEpochBump(6, 5) == C_OK);
    assert(server.aa_emitted_at_epoch == 1);

    /* Strictly increasing bump clears aa_emitted_at_epoch without wiping last_emitted. */
    assert(aaOnConfigEpochBump(5, 6) == C_OK);
    assert(server.aa_emitted_at_epoch == 0);
    assert(server.aa_last_emitted_epoch == 5);

    /* Soft reset clears lineage/fence markers and rotates replid while keeping standalone epoch. */
    server.aa_emitted_at_epoch = 1;
    server.aa_last_emitted_epoch = 12;
    server.aa_failover_epoch = 12;
    server.aa_failover_grace_until = 99999;
    memcpy(server.aa_failover_former_primary, "abc", 4);
    server.aa_topology_fenced = 1;
    char prev_replid[CONFIG_RUN_ID_SIZE + 1];
    memcpy(prev_replid, server.replid, sizeof(prev_replid));

    assert(aaOnClusterReset(0) == C_OK);
    assert(server.aa_emitted_at_epoch == 0);
    assert(server.aa_last_emitted_epoch == 0);
    assert(server.aa_failover_grace_until == 0);
    assert(server.aa_failover_former_primary[0] == '\0');
    assert(server.aa_topology_fenced == 0);
    assert(server.aa_failover_epoch == 12);
    assert(memcmp(prev_replid, server.replid, CONFIG_RUN_ID_SIZE) != 0);

    /* Hard reset in standalone mode zeroes aa_failover_epoch. */
    assert(aaOnClusterReset(1) == C_OK);
    assert(server.aa_failover_epoch == 0);

    /* Disabled mode is a no-op. */
    server.aa_enabled = 0;
    server.aa_emitted_at_epoch = 1;
    assert(aaOnConfigEpochBump(1, 2) == C_OK);
    assert(server.aa_emitted_at_epoch == 1);
    assert(aaOnClusterReset(1) == C_OK);
    assert(server.aa_emitted_at_epoch == 1);

    unlink(lineage_path);
    rmdir(tmpdir);
    server.aa_lineage_filename = NULL;
    aaFreeServerState();
}

int main(void) {
    test_takeover_pending_state();
    printf("  PASS takeover_pending_state\n");
    test_config_epoch_bump_and_reset();
    printf("  PASS config_epoch_bump_and_reset\n");
    printf("PASS test_cluster_epoch_reset (2/2 groups)\n");
    return 0;
}
