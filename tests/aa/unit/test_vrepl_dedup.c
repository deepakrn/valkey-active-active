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
#include <limits.h>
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

static void make_replid(char out[AA_REPLID_SIZE + 1], char fill) {
    memset(out, fill, AA_REPLID_SIZE);
    out[AA_REPLID_SIZE] = '\0';
}

static void assert_dedup_invariants(const aaOriginOffset *v) {
    if (!v->seen_entries) {
        assert(v->seen_idx == NULL);
        assert(v->seen_cap == 0 && v->seen_idx_cap == 0);
        assert(v->seen_head == 0 && v->seen_count == 0);
        return;
    }
    assert(v->seen_idx != NULL);
    assert(v->seen_cap >= 1 && v->seen_cap <= AA_DEDUP_MAX_ENTRIES_LIMIT);
    assert(v->seen_idx_cap >= 2 * v->seen_cap);
    assert((v->seen_idx_cap & (v->seen_idx_cap - 1)) == 0);
    assert(v->seen_head < v->seen_cap);
    assert(v->seen_count <= v->seen_cap);

    size_t non_empty = 0;
    for (size_t i = 0; i < v->seen_idx_cap; i++) {
        if (v->seen_idx[i] != UINT32_MAX) {
            assert(v->seen_idx[i] < v->seen_cap);
            non_empty++;
        }
    }
    assert(non_empty == v->seen_count);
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
    make_replid(r1, 'b');

    /* In-order frames advance contiguous offset and durable watermarks with 0 B dedup allocation. */
    aaAdvanceVReplEx(&peer, 2, r1, 3, 100, 100, 500, 1);
    aaOriginOffset *v = aaFindVRepl(&peer);
    assert(v != NULL);
    assert(aaFindVReplByDeployment(2) == v);
    assert(v->offset == 100 && v->durable_offset == 100);
    assert(v->last_contig_hlc == 500 && v->last_contig_durable_hlc == 500);
    assert(server.aa_applied_hlc_watermark == 500 && server.aa_durable_hlc_watermark == 500);
    assert(aaIsCoveredByContigOffset(v, r1, 3, 100, 0, 0) == 1);
    assert(v->seen_entries == NULL && v->seen_idx == NULL && v->seen_cap == 0);
    assert_dedup_invariants(v);

    /* Gap (250 != 100 + 100) holds contiguous offset at 100 while raising applied HLC. */
    aaAdvanceVReplEx(&peer, 2, r1, 3, 250, 50, 700, 1);
    assert(v->offset == 100 && v->durable_offset == 100);
    assert(v->last_applied_hlc == 700 && v->last_contig_hlc == 500);
    assert(aaIsCoveredByContigOffset(v, r1, 3, 250, 0, 0) == 0);

    /* Under AOF_FSYNC_ALWAYS, durable_offset waits for explicit aaSetVReplDurable(). */
    server.aof_state = AOF_ON;
    server.aof_fsync = AOF_FSYNC_ALWAYS;
    aaAdvanceVReplEx(&peer, 2, r1, 3, 200, 100, 800, 1);
    assert(v->offset == 200 && v->durable_offset == 100);
    assert(v->last_contig_hlc == 800 && v->last_contig_durable_hlc == 500);
    aaSetVReplDurable(&peer, 2, 200);
    assert(v->durable_offset == 200);

    /* aaDropStreamState frees v_repl (including seen_idx) and backlog entries cleanly. */
    assert(aaDedupInsert(v, r1, 999, 0) == C_OK);
    assert(v->seen_idx != NULL);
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
    make_replid(r1, 'c');
    make_replid(r2, 'd');

    /* origin_offset == 0 is always ignored across contains, insert, and coverage checks. */
    assert(aaDedupContains(v, r1, 0, 0) == 0);
    assert(aaDedupInsert(v, r1, 0, 0) == C_OK);
    assert(v->seen_entries == NULL && v->seen_count == 0);
    assert(aaIsCoveredByContigOffset(v, r1, 0, 0, 0, 0) == 0);

    assert(aaDedupContains(v, r1, 42, 0) == 0);
    assert(aaDedupInsert(v, r1, 42, 0) == C_OK);
    assert(aaDedupContains(v, r1, 42, 0) == 1);
    /* Different replid or is_split_reconciled flag must not collide. */
    assert(aaDedupContains(v, r2, 42, 0) == 0);
    assert(aaDedupContains(v, r1, 42, 1) == 0);
    assert(aaDedupInsert(v, r1, 42, 0) == C_OK); /* idempotent */
    assert(v->seen_count == 1 && server.aa_dedup_evictions_total == 0);
    assert_dedup_invariants(v);

    /* Fill to exact aa_dedup_max_entries (1024): dup at cap does not evict,
     * 1025th insert returns C_OK and evicts oldest (r1, 42, 0). */
    for (uint64_t off = 1; off <= 1023; off++) {
        assert(aaDedupInsert(v, r2, off, 0) == C_OK);
    }
    assert(v->seen_count == 1024 && server.aa_dedup_evictions_total == 0);
    assert(aaDedupInsert(v, r2, 500, 0) == C_OK);
    assert(v->seen_count == 1024 && server.aa_dedup_evictions_total == 0);
    assert(aaDedupInsert(v, r2, 9999, 0) == C_OK);
    assert(v->seen_count == 1024 && server.aa_dedup_evictions_total == 1);
    assert(aaDedupContains(v, r1, 42, 0) == 0);
    assert(aaDedupContains(v, r2, 9999, 0) == 1);
    assert_dedup_invariants(v);

    aaDedupReset(v);
    assert(v->seen_count == 0 && v->seen_head == 0);
    assert(aaDedupContains(v, r2, 9999, 0) == 0);
    assert(aaDedupInsert(v, r2, 9999, 0) == C_OK);
    assert_dedup_invariants(v);
    aaFreeServerState();
    printf("  PASS bounded_dedup_key_and_cap\n");
}

static void case_fifo_eviction_wrap_zero_misses(void) {
    reset_server(1024);
    aaShardId peer = make_sid(4);
    aaOriginOffset *v = aaGetOrCreateVRepl(&peer, 4);
    char r1[AA_REPLID_SIZE + 1];
    make_replid(r1, 'e');

    /* Insert > 4x cap (5000 entries) and verify exact FIFO window and zero lookup misses. */
    const uint64_t total = 5000;
    for (uint64_t off = 1; off <= total; off++) {
        assert(aaDedupInsert(v, r1, off, 0) == C_OK);
        /* Periodic duplicate check on the newest entry must never evict. */
        if ((off % 17) == 0) {
            uint64_t ev_before = server.aa_dedup_evictions_total;
            assert(aaDedupContains(v, r1, off, 0) == 1);
            assert(aaDedupInsert(v, r1, off, 0) == C_OK);
            assert(server.aa_dedup_evictions_total == ev_before);
        }
    }
    assert(v->seen_cap == 1024 && v->seen_count == 1024);
    assert(server.aa_dedup_evictions_total == total - 1024);
    assert_dedup_invariants(v);

    for (uint64_t off = 1; off <= total - 1024; off++) {
        assert(aaDedupContains(v, r1, off, 0) == 0);
    }
    for (uint64_t off = total - 1024 + 1; off <= total; off++) {
        assert(aaDedupContains(v, r1, off, 0) == 1);
    }
    aaFreeServerState();
    printf("  PASS fifo_eviction_wrap_zero_misses\n");
}

static void case_resize_shrink_grow_and_clamps(void) {
    reset_server(4096);
    aaShardId peer = make_sid(5);
    aaShardId lazy_peer = make_sid(6);
    aaOriginOffset *v = aaGetOrCreateVRepl(&peer, 5);
    aaOriginOffset *lazy = aaGetOrCreateVRepl(&lazy_peer, 6);
    char r1[AA_REPLID_SIZE + 1];
    make_replid(r1, 'f');

    /* Grow lazily 1024 -> 2048 -> 4096 while keeping lazy_peer at 0 B. */
    for (uint64_t off = 1; off <= 3000; off++) {
        assert(aaDedupInsert(v, r1, off, 0) == C_OK);
    }
    assert(v->seen_cap == 4096 && v->seen_count == 3000);
    assert(lazy->seen_entries == NULL && lazy->seen_idx == NULL);

    /* Shrink via aaResizeAllDedupTables (3000 -> 1024): drop oldest 1976, preserve newest 1024. */
    server.aa_dedup_max_entries = 1024;
    aaResizeAllDedupTables();
    assert(v->seen_cap == 1024 && v->seen_count == 1024 && v->seen_head == 0);
    assert(server.aa_dedup_evictions_total == 1976);
    assert(lazy->seen_entries == NULL && lazy->seen_idx == NULL);
    assert_dedup_invariants(v);
    for (uint64_t off = 1; off <= 1976; off++) assert(aaDedupContains(v, r1, off, 0) == 0);
    for (uint64_t off = 1977; off <= 3000; off++) assert(aaDedupContains(v, r1, off, 0) == 1);

    /* Wrap the 1024-entry ring so seen_head != 0, then grow via direct max_entries bump. */
    for (uint64_t off = 3001; off <= 3500; off++) {
        assert(aaDedupInsert(v, r1, off, 0) == C_OK);
    }
    assert(v->seen_head == 500 && v->seen_count == 1024);
    server.aa_dedup_max_entries = 4096;
    aaResizeAllDedupTables();
    assert(v->seen_cap == 1024); /* grow must NOT pre-allocate */
    assert(aaDedupInsert(v, r1, 3501, 0) == C_OK);
    assert(v->seen_cap == 2048 && v->seen_count == 1025 && v->seen_head == 0);
    assert_dedup_invariants(v);
    for (uint64_t off = 2477; off <= 3501; off++) assert(aaDedupContains(v, r1, off, 0) == 1);

    /* Reset > 4096 frees buffers; empty oversized table (seen_cap=8192, seen_count=0)
     * shrinks to min(max_entries=4096, AA_DEDUP_INIT_CAP=1024) == 1024 on insert (M1 Nit 4). */
    server.aa_dedup_max_entries = 8192;
    for (uint64_t off = 3502; off <= 9000; off++) {
        assert(aaDedupInsert(v, r1, off, 0) == C_OK);
    }
    assert(v->seen_cap == 8192);
    aaDedupReset(v);
    assert(v->seen_entries == NULL && v->seen_idx == NULL && v->seen_cap == 0);
    for (uint64_t off = 1; off <= 5000; off++) {
        assert(aaDedupInsert(v, r1, off, 0) == C_OK);
    }
    assert(v->seen_cap == 8192);
    /* Force seen_count=0 via manual reset without hitting >4096 free path by resizing cap=8192 -> 0 count. */
    v->seen_head = 0;
    v->seen_count = 0;
    memset(v->seen_idx, 0xff, v->seen_idx_cap * sizeof(uint32_t));
    server.aa_dedup_max_entries = 4096;
    assert(aaDedupInsert(v, r1, 42, 0) == C_OK);
    assert(v->seen_cap == AA_DEDUP_INIT_CAP && v->seen_count == 1);
    assert_dedup_invariants(v);

    /* Empty oversized table is freed to 0 B by aaResizeAllDedupTables(). */
    v->seen_count = 0;
    v->seen_head = 0;
    memset(v->seen_idx, 0xff, v->seen_idx_cap * sizeof(uint32_t));
    server.aa_dedup_max_entries = 512;
    aaResizeAllDedupTables();
    assert(v->seen_entries == NULL && v->seen_idx == NULL && v->seen_cap == 0);

    /* Direct C mutation max_entries == 1 edge case across 5x cap. */
    reset_server(1);
    aaOriginOffset *v1 = aaGetOrCreateVRepl(&peer, 5);
    assert(aaDedupInsert(v1, r1, 10, 0) == C_OK);
    assert(v1->seen_cap == 1 && v1->seen_idx_cap == 2 && v1->seen_count == 1);
    assert(aaDedupInsert(v1, r1, 10, 0) == C_OK);
    assert(server.aa_dedup_evictions_total == 0);
    for (uint64_t off = 11; off <= 15; off++) {
        assert(aaDedupInsert(v1, r1, off, 0) == C_OK);
        assert(aaDedupContains(v1, r1, off - 1, 0) == 0);
        assert(aaDedupContains(v1, r1, off, 0) == 1);
        assert_dedup_invariants(v1);
    }
    assert(server.aa_dedup_evictions_total == 5);

    /* ULLONG_MAX (> AA_DEDUP_MAX_ENTRIES_LIMIT) clamps safely without wrap/overflow. */
    reset_server(ULLONG_MAX);
    aaOriginOffset *vmax = aaGetOrCreateVRepl(&peer, 5);
    assert(aaDedupInsert(vmax, r1, 1, 0) == C_OK);
    assert(vmax->seen_cap == AA_DEDUP_INIT_CAP && vmax->seen_idx_cap == AA_DEDUP_INIT_CAP * 2);
    assert_dedup_invariants(vmax);

    aaFreeServerState();
    printf("  PASS resize_shrink_grow_and_clamps\n");
}

static void case_c1_failover_offset_reset_and_guards(void) {
    reset_server(1024);
    aaShardId peer = make_sid(7);
    char rA[AA_REPLID_SIZE + 1], rB[AA_REPLID_SIZE + 1], rZero[AA_REPLID_SIZE + 1];
    make_replid(rA, 'a');
    make_replid(rB, 'b');
    make_replid(rZero, '0');

    /* Run A (epoch 1) reaches offset 50000 with durable 50000 and last_contig_hlc 1000. */
    aaAdvanceVReplEx(&peer, 7, rA, 1, 50000, 50000, 1000, 1);
    aaOriginOffset *v = aaFindVRepl(&peer);
    assert(v != NULL);
    assert(v->epoch == 1 && strcmp(v->origin_replid, rA) == 0);
    assert(v->offset == 50000 && v->durable_offset == 50000);
    assert(v->last_contig_hlc == 1000 && v->last_contig_durable_hlc == 1000);
    assert(aaIsCoveredByContigOffset(v, rA, 1, 50000, 0, 0) == 1);
    assert(aaIsCoveredByContigOffset(v, rA, 1, 50001, 0, 0) == 0);
    assert(aaIsCoveredByContigOffset(v, rA, 1, 50000, 1, 0) == 0); /* split */
    assert(aaIsCoveredByContigOffset(v, rA, 1, 50000, 0, 1) == 0); /* orphan */
    assert(aaIsCoveredByContigOffset(v, rB, 1, 100, 0, 0) == 0);   /* wrong replid */
    assert(aaIsCoveredByContigOffset(v, rA, 2, 100, 0, 0) == 0);   /* newer epoch */

    /* Same-replid epoch bump (1 -> 2) MUST preserve contiguous offset and durable cursors. */
    aaAdvanceVReplEx(&peer, 7, rA, 2, 50000, 0, 1050, 0);
    assert(v->epoch == 2 && v->offset == 50000 && v->durable_offset == 50000);
    assert(v->last_contig_hlc == 1000 && v->last_contig_durable_hlc == 1000);

    /* Synthetic all-zero replid at higher epoch bumps epoch without clobbering origin_replid or offsets (M1 Nit 1). */
    aaAdvanceVReplEx(&peer, 7, rZero, 3, 10, 10, 1100, 1);
    assert(v->epoch == 3 && strcmp(v->origin_replid, rA) == 0);
    assert(v->offset == 50000 && v->durable_offset == 50000);

    /* C1: Failover run B (epoch 4, distinct valid replid) resets contiguous cursors under AOF_FSYNC_ALWAYS
     * while preserving monotonic last_applied_hlc / last_durable_hlc. */
    server.aof_state = AOF_ON;
    server.aof_fsync = AOF_FSYNC_ALWAYS;
    aaAdvanceVReplEx(&peer, 7, rB, 4, 150, 150, 1200, 1);
    assert(v->epoch == 4 && strcmp(v->origin_replid, rB) == 0);
    assert(v->offset == 150 && v->durable_offset == 0);
    assert(v->last_contig_hlc == 1200 && v->last_contig_durable_hlc == 0);
    assert(v->last_applied_hlc == 1200 && v->last_durable_hlc == 1100);
    assert(v->seen_entries == NULL && v->seen_idx == NULL);
    assert_dedup_invariants(v);

    aaFreeServerState();
    printf("  PASS c1_failover_offset_reset_and_guards\n");
}

int main(void) {
    case_contiguous_prefix_and_fsync_gate();
    case_bounded_dedup_key_and_cap();
    case_fifo_eviction_wrap_zero_misses();
    case_resize_shrink_grow_and_clamps();
    case_c1_failover_offset_reset_and_guards();
    printf("PASS test_vrepl_dedup (5/5 cases)\n");
    return 0;
}
