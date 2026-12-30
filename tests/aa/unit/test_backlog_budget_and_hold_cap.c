/* Unit test for exact backlog budget accounting, bitmap overflow sets, and hold-cap helpers. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "crc64.h"

extern void initServerConfig(void);

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[15] = (uint8_t)(tag ^ 0x3c);
    return sid;
}

static void reset_srv(unsigned long long ring_sz, unsigned long long max_total) {
    static int cfg_init = 0;
    aaFreeServerState();
    if (!cfg_init) {
        initServerConfig();
        cfg_init = 1;
    }
    crc64_init();
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 65;
    server.aa_origin_backlog_size = ring_sz;
    server.aa_max_total_backlog_bytes = max_total;
    server.aa_max_outbound_hold_bytes = 4096;
    server.aa_ttl_inline_value_bytes = 10240;
    server.aof_state = AOF_OFF;
    server.aa_sim_fsync_hold = 1;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    memset(server.replid, 'c', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
}

static void case_64_origins_under_1024_budget(void) {
    reset_srv(1024, 1024);
    for (uint8_t i = 1; i <= 64; i++) {
        aaShardId sid = make_sid(i);
        aaOriginBacklog *b = aaGetOrCreateOriginBacklog(&sid, i);
        assert(b != NULL);
        if (i == 1) {
            assert(b->bound_cap == AA_ORIGIN_BACKLOG_MIN_BOUND_CAP);
            assert(b->cap == 1024 - AA_ORIGIN_BACKLOG_MIN_BOUND_CAP * sizeof(uint64_t));
            assert(b->tracked_bytes == 1024);
        } else {
            assert(b->cap == 0 && b->buf == NULL && b->bound_cap == 0 && b->bounds == NULL);
            assert(b->tracked_bytes == 0);
        }
        char f[64];
        memset(f, 'x', sizeof(f));
        aaBacklogAppend(&sid, i, f, sizeof(f), 100 + i);
    }
    assert(server.aa_backlog_total_bytes <= 1024);
    assert(server.aa_backlog_budget_exhausted_total == 63);
    aaOriginBacklog *zero_b = aaFindOriginBacklog(&(aaShardId){.kind = AA_SHARD_ID_UUID4, .raw = {2, [15] = 2 ^ 0x3c}});
    assert(zero_b != NULL && zero_b->end_offset == 64);
    /* Safe no-op copy on zero-buffer origin */
    char scratch[16] = {0};
    aaBacklogCopyBytes(zero_b, 0, scratch, sizeof(scratch));
    aaFreeServerState();
    assert(server.aa_backlog_total_bytes == 0);
    printf("  PASS 64_origins_under_1024_budget\n");
}

static void case_overflow_bitmap_accounting_and_validation(void) {
    reset_srv(4096, 65536);
    aaDeploymentOverflowSet set;
    aaOverflowSetInit(&set);
    uint16_t ids64[AA_MAX_DEPLOYMENT_OVERFLOW];
    for (size_t i = 0; i < AA_MAX_DEPLOYMENT_OVERFLOW; i++) ids64[i] = (uint16_t)(66 + i);
    assert(aaOverflowSetMerge(&set, ids64, AA_MAX_DEPLOYMENT_OVERFLOW, 0, &set) == C_OK);
    assert(!set.is_bitmap && set.len == 64);

    /* Adding 65th ID upgrades cleanly (safe with a == out aliasing). */
    assert(aaOverflowSetMerge(&set, NULL, 0, 65, &set) == C_OK);
    assert(set.is_bitmap && set.len == 65 && set.bitmap != NULL);
    assert(aaOverflowSetContains(&set, 65) && aaOverflowSetContains(&set, 129));
    assert(!aaOverflowSetContains(&set, 64) && !aaOverflowSetContains(&set, 130));

    /* Removing 65 -> 64 downgrades back to LE16 list canonically. */
    aaOverflowSetRemove(&set, 65);
    assert(!set.is_bitmap && set.bitmap == NULL && set.len == 64);

    /* Re-upgrade to 65 and test wire validation rejects bits 0, 64, 65535, and popcount <= 64. */
    assert(aaOverflowSetMerge(&set, NULL, 0, 65, &set) == C_OK);
    assert(set.is_bitmap && set.len == 65);

    uint8_t bad_bmp[AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES];
    aaDeploymentOverflowSet parsed;
    aaOverflowSetInit(&parsed);
    assert(aaOverflowParseWire(set.bitmap, AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES, &parsed) == C_OK);
    assert(parsed.is_bitmap && parsed.len == 65);
    aaOverflowSetFree(&parsed);

    memcpy(bad_bmp, set.bitmap, sizeof(bad_bmp));
    bad_bmp[0] |= 0x01; /* bit 0 forbidden */
    assert(aaOverflowParseWire(bad_bmp, sizeof(bad_bmp), &parsed) == C_ERR);

    memcpy(bad_bmp, set.bitmap, sizeof(bad_bmp));
    bad_bmp[8] |= 0x01; /* bit 64 forbidden */
    assert(aaOverflowParseWire(bad_bmp, sizeof(bad_bmp), &parsed) == C_ERR);

    memcpy(bad_bmp, set.bitmap, sizeof(bad_bmp));
    bad_bmp[8191] |= 0x80; /* bit 65535 forbidden */
    assert(aaOverflowParseWire(bad_bmp, sizeof(bad_bmp), &parsed) == C_ERR);

    memset(bad_bmp, 0, sizeof(bad_bmp));
    bad_bmp[8] = 0x02; /* popcount 1 <= 64 forbidden */
    assert(aaOverflowParseWire(bad_bmp, sizeof(bad_bmp), &parsed) == C_ERR);

    /* 130 B (65 LE16 entries) stays rejected. */
    uint8_t bad_le16[130] = {0};
    assert(aaOverflowParseWire(bad_le16, sizeof(bad_le16), &parsed) == C_ERR);

    /* Backlog accounts exact 8,192 B bitmap slot bytes and frees symmetrically. */
    aaShardId sid = make_sid(10);
    char frame[128];
    memset(frame, 'a', sizeof(frame));
    aaBacklogAppendSetEx(&sid, 66, frame, sizeof(frame), 500, 0, NULL, 0, &set);
    aaOriginBacklog *b = aaFindOriginBacklog(&sid);
    assert(b != NULL && b->overflow_entry_bytes == AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
    assert(b->tracked_bytes == server.aa_backlog_total_bytes);
    assert(server.aa_backlog_total_bytes <= 65536);

    aaOverflowSetFree(&set);
    aaFreeServerState();
    assert(server.aa_backlog_total_bytes == 0);
    printf("  PASS overflow_bitmap_accounting_and_validation\n");
}

static void case_dynamic_shrink_and_overflow_reset(void) {
    reset_srv(2048, 8192);
    aaShardId sid = make_sid(30);
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(&sid, 30);
    assert(b != NULL && b->tracked_bytes == 4096);

    /* Shrink budget dynamically below existing usage: new origin gets 0 B, overflow array alloc resets fail-closed. */
    server.aa_max_total_backlog_bytes = 2048;
    aaShardId sid2 = make_sid(31);
    aaOriginBacklog *b2 = aaGetOrCreateOriginBacklog(&sid2, 31);
    assert(b2 != NULL && b2->cap == 0 && b2->buf == NULL);
    assert(server.aa_backlog_total_bytes == 4096);

    char frame[64];
    memset(frame, 'b', sizeof(frame));
    aaDeploymentOverflowSet ov;
    aaOverflowSetInit(&ov);
    uint16_t one = 70;
    assert(aaOverflowSetMerge(NULL, &one, 1, 0, &ov) == C_OK);
    aaBacklogAppendSetEx(&sid, 30, frame, sizeof(frame), 900, 0, NULL, 0, &ov);
    assert(b->bound_count == 0 && b->start_offset == b->end_offset);
    assert(server.aa_backlog_budget_exhausted_total >= 2);
    aaOverflowSetFree(&ov);

    /* Bound eviction when budget denies doubling bounds[]. */
    server.aa_max_total_backlog_bytes = 4096;
    for (int i = 0; i < 300; i++) {
        aaBacklogAppend(&sid, 30, frame, 16, 1000 + i);
    }
    assert(b->bound_cap == AA_ORIGIN_BACKLOG_INIT_BOUND_CAP);
    assert(server.aa_backlog_total_bytes <= 4096);

    /* Hold estimate overflow guard (SIZE_MAX) */
    assert(aaEstimateCommandHoldBytes(NULL, NULL, 0, SIZE_MAX - 10, NULL) == SIZE_MAX);

    aaFreeServerState();
    assert(server.aa_backlog_total_bytes == 0);
    printf("  PASS dynamic_shrink_and_overflow_reset\n");
}

int main(void) {
    case_64_origins_under_1024_budget();
    case_overflow_bitmap_accounting_and_validation();
    case_dynamic_shrink_and_overflow_reset();
    printf("PASS test_backlog_budget_and_hold_cap (3/3 cases)\n");
    return 0;
}
