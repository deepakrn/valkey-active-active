/* Standalone unit test for contiguous-prefix v_repl tracking and bounded dedup.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_vrepl_dedup.c -o /tmp/test_vrepl_dedup.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_vrepl_dedup.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_vrepl_dedup
 *   /tmp/test_vrepl_dedup
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa.h"

extern void initServerConfig(void);

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[15] = (uint8_t)(tag ^ 0x3c);
    return sid;
}

static void reset_server(unsigned long long dedup_cap) {
    static int config_initialized = 0;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_dedup_max_entries = dedup_cap;
    server.aa_origin_backlog_size = 1024;
    server.aa_max_total_backlog_bytes = 4096;
    server.aof_state = AOF_OFF;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    memset(server.replid, '1', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
}

static void case_contiguous_prefix_and_fsync_gate(void) {
    reset_server(1024);
    aaShardId peer = make_sid(2);
    char r1[AA_REPLID_SIZE + 1];
    memset(r1, 'b', AA_REPLID_SIZE);
    r1[AA_REPLID_SIZE] = '\0';

    /* In-order frames advance contiguous offset and durable watermarks. */
    aaAdvanceVReplEx(&peer, 2, r1, 3, 100, 100, 500, 1);
    aaOriginOffset *v = aaFindVRepl(&peer);
    assert(v != NULL);
    assert(aaFindVReplByDeployment(2) == v);
    assert(v->offset == 100 && v->durable_offset == 100);
    assert(v->last_contig_hlc == 500 && v->last_contig_durable_hlc == 500);
    assert(server.aa_applied_hlc_watermark == 500 && server.aa_durable_hlc_watermark == 500);

    /* Gap (250 != 100 + 100) holds contiguous offset at 100 while raising applied HLC. */
    aaAdvanceVReplEx(&peer, 2, r1, 3, 250, 50, 700, 1);
    assert(v->offset == 100 && v->durable_offset == 100);
    assert(v->last_applied_hlc == 700 && v->last_contig_hlc == 500);

    /* Under AOF_FSYNC_ALWAYS, durable_offset waits for explicit aaSetVReplDurable(). */
    server.aof_state = AOF_ON;
    server.aof_fsync = AOF_FSYNC_ALWAYS;
    aaAdvanceVReplEx(&peer, 2, r1, 3, 200, 100, 800, 1);
    assert(v->offset == 200 && v->durable_offset == 100);
    assert(v->last_contig_hlc == 800 && v->last_contig_durable_hlc == 500);
    aaSetVReplDurable(&peer, 2, 200);
    assert(v->durable_offset == 200);

    /* aaDropStreamState frees both v_repl and backlog entries cleanly. */
    char frame[64] = {0};
    aaBacklogAppend(&peer, 2, frame, sizeof(frame), 800);
    assert(aaFindOriginBacklog(&peer) != NULL);
    aaDropStreamState(&peer);
    assert(aaFindVRepl(&peer) == NULL);
    assert(aaFindOriginBacklog(&peer) == NULL);
    assert(server.aa_backlog_total_bytes == 0);
    printf("  PASS contiguous_prefix_and_fsync_gate\n");
}

static void case_bounded_dedup_key_and_cap(void) {
    reset_server(1024);
    aaShardId peer = make_sid(3);
    aaOriginOffset *v = aaGetOrCreateVRepl(&peer, 3);
    char r1[AA_REPLID_SIZE + 1], r2[AA_REPLID_SIZE + 1];
    memset(r1, 'c', AA_REPLID_SIZE);
    memset(r2, 'd', AA_REPLID_SIZE);
    r1[AA_REPLID_SIZE] = '\0';
    r2[AA_REPLID_SIZE] = '\0';

    assert(aaDedupContains(v, r1, 42, 0) == 0);
    assert(aaDedupInsert(v, r1, 42, 0) == C_OK);
    assert(aaDedupContains(v, r1, 42, 0) == 1);
    /* Different replid or is_split_reconciled flag must not collide. */
    assert(aaDedupContains(v, r2, 42, 0) == 0);
    assert(aaDedupContains(v, r1, 42, 1) == 0);
    assert(aaDedupInsert(v, r1, 42, 0) == C_OK); /* idempotent */
    assert(v->seen_count == 1);

    /* Fill to exact aa_dedup_max_entries (1024) and confirm 1025th fails closed. */
    for (uint64_t off = 1; off <= 1023; off++) {
        assert(aaDedupInsert(v, r2, off, 0) == C_OK);
    }
    assert(v->seen_count == 1024);
    assert(aaDedupInsert(v, r2, 9999, 0) == C_ERR);
    assert(v->seen_count == 1024);

    aaDedupReset(v);
    assert(v->seen_count == 0);
    assert(aaDedupContains(v, r1, 42, 0) == 0);
    assert(aaDedupInsert(v, r2, 9999, 0) == C_OK);
    aaFreeServerState();
    printf("  PASS bounded_dedup_key_and_cap\n");
}

int main(void) {
    case_contiguous_prefix_and_fsync_gate();
    case_bounded_dedup_key_and_cap();
    printf("PASS test_vrepl_dedup (2/2 cases)\n");
    return 0;
}
