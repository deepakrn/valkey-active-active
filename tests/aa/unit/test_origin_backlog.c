/* Standalone unit test for rolling origin backlogs, boundaries, lineage, and caps.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_origin_backlog.c -o /tmp/test_origin_backlog.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_origin_backlog.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_origin_backlog
 *   /tmp/test_origin_backlog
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
    sid.raw[15] = (uint8_t)(tag ^ 0x5a);
    return sid;
}

static void reset_server(uint16_t deployment_id, unsigned long long ring_sz, unsigned long long total_cap) {
    static int config_initialized = 0;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = deployment_id;
    server.aa_origin_backlog_size = ring_sz;
    server.aa_max_total_backlog_bytes = total_cap;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    memset(server.replid, 'a', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
    server.aa_failover_epoch = 4;
}

static void case_lazy_overflow_and_wraparound(void) {
    reset_server(2, 1024, 4096);
    aaShardId sid = make_sid(10);

    char f1[300], f2[300], f3[300], f4[300];
    memset(f1, 'A', sizeof(f1));
    memset(f2, 'B', sizeof(f2));
    memset(f3, 'C', sizeof(f3));
    memset(f4, 'D', sizeof(f4));

    aaBacklogAppend(&sid, 10, f1, sizeof(f1), 100);
    aaBacklogAppend(&sid, 10, f2, sizeof(f2), 200);
    aaBacklogAppend(&sid, 10, f3, sizeof(f3), 300);

    aaOriginBacklog *b = aaFindOriginBacklog(&sid);
    assert(b != NULL);
    /* Frames without regions >=65 must keep overflow sidecars unallocated (0 B). */
    assert(b->bound_overflow == NULL);
    assert(b->bound_overflow_len == NULL);
    assert(b->start_offset == 0 && b->end_offset == 900);
    assert(aaBacklogHasBoundary(b, 300) == 1);
    assert(aaBacklogHasBoundary(b, 301) == 0);

    /* Fourth frame wraps 1024-byte ring and advances start_offset strictly to boundary 300. */
    uint16_t ov[] = {65};
    aaBacklogAppendEx(&sid, 10, f4, sizeof(f4), 400, 0, NULL, 0, ov, 1);
    assert(b->start_offset == 300 && b->end_offset == 1200);
    assert(aaBacklogHasBoundary(b, 300) == 1);
    assert(aaBacklogHasBoundary(b, 600) == 1);
    assert(aaBacklogHasBoundary(b, 900) == 1);
    assert(b->bound_overflow != NULL);
    size_t last = (b->bound_head + b->bound_count - 1) % b->bound_cap;
    assert(b->bound_overflow_len[last] == 1 && b->bound_overflow[last][0] == 65);

    /* Read wrapped tail frame (bytes 900..1200 span ring offset 900..1024 + 0..176). */
    char out[300];
    aaBacklogCopyBytes(b, 900, out, sizeof(out));
    assert(memcmp(out, f4, sizeof(f4)) == 0);

    /* Oversized frame (> cap/2) advances cursor and clears ring window & sidecars. */
    char big[600];
    memset(big, 'Z', sizeof(big));
    aaBacklogAppend(&sid, 10, big, sizeof(big), 500);
    assert(b->start_offset == 1800 && b->end_offset == 1800);
    assert(b->bound_count == 0);
    assert(server.aa_backlog_oversize_reset_total == 1);
    assert(b->latest_hlc == 500);
    printf("  PASS lazy_overflow_and_wraparound\n");
}

static void case_lineage_cap_and_foreign_build(void) {
    reset_server(2, 2048, 3072);
    aaShardId self = server.aa_shard_id;
    aaOriginBacklog *sb = aaGetOrCreateOriginBacklog(&self, 2);
    assert(sb != NULL);
    assert(server.aa_backlog_total_bytes == 2048);

    /* Active replid matches epoch <= current and rejects higher epoch. */
    char r_cur[AA_REPLID_SIZE + 1];
    memset(r_cur, 'a', AA_REPLID_SIZE);
    r_cur[AA_REPLID_SIZE] = '\0';
    assert(aaBacklogMatchesLineage(sb, r_cur, 4, 10) == 1);
    assert(aaBacklogMatchesLineage(sb, r_cur, 5, 10) == 0);

    /* History entry matches only within [start_offset, end_offset] and epoch <= entry. */
    char r_old[AA_REPLID_SIZE + 1];
    memset(r_old, 'b', AA_REPLID_SIZE);
    r_old[AA_REPLID_SIZE] = '\0';
    aaLineageHistEntry he = {0};
    memcpy(he.replid, r_old, AA_REPLID_SIZE + 1);
    he.failover_epoch = 2;
    he.start_offset = 100;
    he.end_offset = 500;
    sb->history[0] = he;
    sb->hist_head = 0;
    sb->hist_count = 1;
    assert(aaBacklogMatchesLineage(sb, r_old, 2, 100) == 1);
    assert(aaBacklogMatchesLineage(sb, r_old, 2, 500) == 1);
    assert(aaBacklogMatchesLineage(sb, r_old, 2, 99) == 0);
    assert(aaBacklogMatchesLineage(sb, r_old, 3, 200) == 0);

    /* Second stream is clamped to remaining 1024 B under aa_max_total_backlog_bytes=3072. */
    aaShardId foreign = make_sid(20);
    aaOriginBacklog *fb = aaGetOrCreateOriginBacklog(&foreign, 3);
    assert(fb->cap == 1024);
    assert(server.aa_backlog_total_bytes == 3072);
    memcpy(fb->active_replid, r_old, AA_REPLID_SIZE + 1);
    fb->failover_epoch = 7;

    /* aaBuildFrameResp resolves foreign origin (epoch, replid) from backlog. */
    robj *sub[3];
    sub[0] = createRawStringObject("SET", 3);
    sub[1] = createRawStringObject("k", 1);
    sub[2] = createRawStringObject("v", 1);
    sds frame = aaBuildFrameResp(AA_OP_LWW_BLIND, 0, 0, 12345, 3, &foreign, 0, 0, 0, sub, 3);
    aaFrameHdrV4 hdr = {0};
    assert(aaExtractHdrFromRawFrame(frame, sdslen(frame), NULL, &hdr) == 1);
    assert(hdr.failover_epoch == 7);
    assert(memcmp(hdr.origin_replid, r_old, AA_REPLID_SIZE) == 0);
    sdsfree(frame);
    for (int i = 0; i < 3; i++) decrRefCount(sub[i]);

    aaFreeServerState();
    assert(server.aa_backlog_total_bytes == 0);
    printf("  PASS lineage_cap_and_foreign_build\n");
}

int main(void) {
    case_lazy_overflow_and_wraparound();
    case_lineage_cap_and_foreign_build();
    printf("PASS test_origin_backlog (2/2 cases)\n");
    return 0;
}
