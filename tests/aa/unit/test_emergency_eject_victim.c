/* Unit test for targeted emergency tombstone-eject victim selection.
 *
 * Covers:
 * 1. Lagging peer on dominant tombstone deployment is fenced over quiet peer with lower global HLC.
 * 2. Multi-shard deployment tie-break prefers blocking an active (offset > 0) origin over idle zero.
 * 3. When global_floor_hlc == 0 while target deployment horizon > 0, scans zero-horizon origins.
 * 4. Conflict flag in ack marks peer as blocking active origin.
 * 5. Forwarded-only peer participates cleanly when no local fwd overflow exists.
 * 6. Local fwd overflow falls back to direct acks without crashing.
 * 7. Empty origin set falls back cleanly to lowest global last_acked_hlc.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "crc64.h"

extern void initServerConfig(void);

static char g_tmpdir[] = "/tmp/valkey_aa_eject_victim_XXXXXX";
static char g_lineage_path[256];
static int g_cfg_inited = 0;

static const char *R1 = "1111111111111111111111111111111111111111";
static const char *R2 = "2222222222222222222222222222222222222222";
static const char *R3 = "3333333333333333333333333333333333333333";
static const char *R4 = "4444444444444444444444444444444444444444";

static serverDb *g_db0 = NULL;

static void setup_server(void) {
    aaFreeServerState();
    if (!g_cfg_inited) {
        initServerConfig();
        zfree(server.logfile);
        zfree(server.aa_lineage_filename);
        server.db = zcalloc(sizeof(serverDb *) * 1);
        g_db0 = zcalloc(sizeof(serverDb));
        server.db[0] = g_db0;
        server.created_db_ids = zcalloc(sizeof(int) * 1);
        server.created_db_ids[0] = 0;
        g_cfg_inited = 1;
    }
    if (g_db0->tombstones) kvstoreEmpty(g_db0->tombstones, NULL);
    if (g_db0->ttl_meta) kvstoreEmpty(g_db0->ttl_meta, NULL);
    server.dbnum = 0; /* Avoid kvstoreSize(NULL) inside objectRegisterMetadataSlot(). */
    server.created_db_count = 0;
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_lineage_filename = g_lineage_path;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    server.aa_peer_eject_timeout_ms = 0;
    server.aa_emergency_eject_min_silence_ms = 500;
    server.aa_eject_cooldown_ms = 0;
    server.aa_last_eject_mstime = 0;
    server.aa_gc_drain_in_progress = 0;
    server.aa_max_tombstone_bytes = 64;
    server.aof_state = AOF_OFF;
    server.aa_sim_fsync_hold = 0;
    memcpy(server.replid, R1, AA_REPLID_SIZE + 1);
    aaInitServer();
    server.dbnum = 1;
    server.created_db_count = 1;
    if (!g_db0->tombstones) aaInitDb(g_db0);
    atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
}

static aaShardId make_id(const char *s) {
    aaShardId id;
    assert(aaShardIdFromStr(s, strlen(s), &id) == C_OK);
    return id;
}

static void record_tombs(int count, uint16_t dep, const char *prefix, uint64_t hlc) {
    for (int i = 0; i < count; i++) {
        char k[64];
        int len = snprintf(k, sizeof(k), "%s:%d", prefix, i);
        aaTombstoneRecord(server.db[0], k, (size_t)len, hlc + (uint64_t)i, dep, 0);
    }
}

static void case_dominant_dep_laggard_fenced(void) {
    setup_server();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    server.aa_shard_id = make_id(s1);
    aaShardId id2 = make_id(s2), id3 = make_id(s3);
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    (void)aaGetOrCreateOriginBacklog(&server.aa_shard_id, 1);
    record_tombs(20, 1, "dep1", 1000);

    uint64_t t1 = aaReplidTag64(R1);
    char v2[256], v3[256];
    /* p2 is caught up on u1 (5001) but has low global acked_hlc=100; p3 lags on u1 (0@0) with high global HLC. */
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5001", s1, (unsigned long long)t1);
    snprintf(v3, sizeof(v3), "%s:0:%016llx=0@0", s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 100, v2, R2, 0, 0, 2, NULL, NULL);
    aaRecordPeerAck(&id3, 3, 9999999, v3, R3, 0, 0, 2, NULL, NULL);
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;

    aaCron();
    assert(p3->reintegration_fenced == 1 && p3->active_in_quorum == 0);
    assert(p2->reintegration_fenced == 0 && p2->active_in_quorum == 1);
    printf("  PASS dominant_dep_laggard_fenced\n");
}

static void case_multishard_active_origin_tiebreak(void) {
    setup_server();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s1b = "1b1b1b1b-1b1b-41b1-81b1-1b1b1b1b1b1b";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    server.aa_shard_id = make_id(s1);
    aaShardId id1b = make_id(s1b), id2 = make_id(s2), id3 = make_id(s3);
    aaKnownPeer *p1b = aaGetOrCreateKnownPeer(&id1b, 1, 1);
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&id1b, 1, R4, 0, 0, 0, 0, 0); /* Idle zero sibling in dep=1. */
    record_tombs(20, 1, "ms", 1000);

    uint64_t t1 = aaReplidTag64(R1), t4 = aaReplidTag64(R4);
    char v2[512], v3[512];
    /* p2 caught up on active s1, missing idle s1b; p3 missing active s1, caught up on idle s1b. */
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5000,%s:0:%016llx=0@0",
             s1, (unsigned long long)t1, s1b, (unsigned long long)t4);
    snprintf(v3, sizeof(v3), "%s:0:%016llx=0@0,%s:0:%016llx=0@5000",
             s1, (unsigned long long)t1, s1b, (unsigned long long)t4);
    aaRecordPeerAck(&id2, 2, 10, v2, R2, 0, 0, 2, NULL, NULL);
    aaRecordPeerAck(&id3, 3, 999999, v3, R3, 0, 0, 2, NULL, NULL);
    p1b->last_progress_mstime = mstime(); /* Ineligible (recently active). */
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;

    aaCron();
    assert(p3->reintegration_fenced == 1);
    assert(p2->reintegration_fenced == 0);
    printf("  PASS multishard_active_origin_tiebreak\n");
}

static void case_global_floor_zero_fallback(void) {
    setup_server();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    server.aa_shard_id = make_id(s1);
    server.aa_clock.last_hlc = 9000;
    aaShardId id2 = make_id(s2), id3 = make_id(s3);
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&id2, 2, R2, 0, 50, 50, 4000, 1);
    record_tombs(20, 1, "gf", 1000);

    uint64_t t1 = aaReplidTag64(R1), t2 = aaReplidTag64(R2);
    char v2[512], v3[512];
    /* Both caught up on dep=1 (s1), so dep_h(1) > 0, while p3 blocks dep=2 (s2) pinning global_floor_hlc=0. */
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5000,%s:0:%016llx=50@4000",
             s1, (unsigned long long)t1, s2, (unsigned long long)t2);
    snprintf(v3, sizeof(v3), "%s:0:%016llx=100@5000,%s:0:%016llx=0@0",
             s1, (unsigned long long)t1, s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 100, v2, R2, 0, 0, 2, NULL, NULL);
    aaRecordPeerAck(&id3, 3, 999999, v3, R3, 0, 0, 2, NULL, NULL);
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;

    aaCron();
    assert(p3->reintegration_fenced == 1);
    assert(p2->reintegration_fenced == 0);
    printf("  PASS global_floor_zero_fallback\n");
}

static void case_conflict_fwd_and_local_ov_and_empty_o(void) {
    /* Conflict ack on p3 treats p3 as safe=0 and selects p3. */
    setup_server();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    const char *s4 = "44444444-4444-4444-8444-444444444444";
    server.aa_shard_id = make_id(s1);
    aaShardId id2 = make_id(s2), id3 = make_id(s3), id4 = make_id(s4);
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&id4, 4, R4, 0, 50, 50, 4000, 1);
    record_tombs(20, 1, "cf", 1000);

    uint64_t t1 = aaReplidTag64(R1), t4 = aaReplidTag64(R4);
    char v2[512], v3[512];
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5000", s1, (unsigned long long)t1);
    snprintf(v3, sizeof(v3), "%s:0:%016llx=100@5000", s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 100, v2, R2, 0, 0, 2, NULL, NULL);
    aaRecordPeerAck(&id3, 3, 999999, v3, R3, 0, 0, 2, NULL, NULL);
    /* Force conflict on p3's entry for s1. */
    for (size_t i = 0; i < p3->acked_origin_count; i++) {
        if (aaShardIdEq(&p3->acked_origins[i].shard_id, &server.aa_shard_id)) {
            p3->acked_origins[i].conflict = 1;
        }
    }
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;
    aaCron();
    assert(p3->reintegration_fenced == 1 && p2->reintegration_fenced == 0);

    /* fwd-only peer + local_ov fallback + empty O fallback (dep=0 tombstones only). */
    setup_server();
    server.aa_shard_id = make_id(s1);
    p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    record_tombs(20, 1, "fw", 1000);
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5000", s1, (unsigned long long)t1);
    char fwd[512];
    snprintf(fwd, sizeof(fwd), "%s|%s:0:%016llx=10@1000|1", s3, s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 500, v2, R2, 0, 0, 2, fwd, NULL);
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;
    aaCron();
    assert(p3->reintegration_fenced == 1 && p2->reintegration_fenced == 0);

    /* Empty O (only dep=0 tombstones) falls back cleanly to lowest global last_acked_hlc. */
    setup_server();
    server.aa_shard_id = make_id(s1);
    p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    record_tombs(20, 0, "z0", 1000);
    p2->last_acked_hlc = 50;
    p3->last_acked_hlc = 500;
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;
    UNUSED(t4);
    aaCron();
    assert(p2->reintegration_fenced == 1 && p3->reintegration_fenced == 0);

    /* Local hop overflow (hops=AA_MAX_ACK_HOPS) disables merged_fwd without crashing and uses direct acks. */
    setup_server();
    server.aa_shard_id = make_id(s1);
    p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaKnownPeer *p4 = aaGetOrCreateKnownPeer(&id4, 4, 1);
    aaAdvanceVReplEx(&server.aa_shard_id, 1, R1, 0, 100, 100, 5000, 1);
    record_tombs(20, 1, "ov", 1000);
    snprintf(v2, sizeof(v2), "%s:0:%016llx=100@5000", s1, (unsigned long long)t1);
    snprintf(v3, sizeof(v3), "%s:0:%016llx=0@0", s1, (unsigned long long)t1);
    snprintf(fwd, sizeof(fwd), "%s|%s:0:%016llx=100@5000|%u",
             "55555555-5555-4555-8555-555555555555", s1, (unsigned long long)t1,
             (unsigned)AA_MAX_ACK_HOPS);
    aaRecordPeerAck(&id2, 2, 100, v2, R2, 0, 0, 2, fwd, NULL);
    aaRecordPeerAck(&id3, 3, 999999, v3, R3, 0, 0, 2, NULL, NULL);
    p4->has_direct_ack = 0;
    p2->last_progress_mstime = mstime() - 5000;
    p3->last_progress_mstime = mstime() - 5000;
    p4->last_progress_mstime = mstime() - 5000;
    aaCron();
    assert(p3->reintegration_fenced == 1);
    assert(p4->reintegration_fenced == 0);
    printf("  PASS conflict_fwd_and_local_ov_and_empty_o\n");
}

int main(void) {
    assert(mkdtemp(g_tmpdir) != NULL);
    snprintf(g_lineage_path, sizeof(g_lineage_path), "%s/aa-lineage.conf", g_tmpdir);
    crc64_init();

    case_dominant_dep_laggard_fenced();
    case_multishard_active_origin_tiebreak();
    case_global_floor_zero_fallback();
    case_conflict_fwd_and_local_ov_and_empty_o();

    aaFreeServerState();
    if (server.db && server.db[0]) {
        if (server.db[0]->tombstones) kvstoreRelease(server.db[0]->tombstones);
        if (server.db[0]->ttl_meta) kvstoreRelease(server.db[0]->ttl_meta);
        zfree(server.db[0]);
        zfree(server.db);
        zfree(server.created_db_ids);
    }
    unlink(g_lineage_path);
    rmdir(g_tmpdir);
    printf("PASS test_emergency_eject_victim (4/4 cases)\n");
    return 0;
}
