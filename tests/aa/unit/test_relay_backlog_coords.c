/* Standalone ASan/UBSan/LSan unit test for canonical relay backlog coordinates,
 * origin restart backlog seeding, slot coverage checks, post-FULLSYNC_AA
 * durability gating, and transitive aa-ack overflow/recovery math. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"
#include "crc64.h"

extern void initServerConfig(void);

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[6] = 0x40;
    sid.raw[8] = 0x80;
    sid.raw[15] = (uint8_t)(tag ^ 0x5a);
    return sid;
}

static void make_replid(char out[AA_REPLID_SIZE + 1], char ch) {
    memset(out, ch, AA_REPLID_SIZE);
    out[AA_REPLID_SIZE] = '\0';
}

static void reset_server(const char *lineage_path, uint16_t dep_id, unsigned long long ring_sz) {
    static int cfg_init = 0;
    if (server.aa_known_peers || server.aa_retired_writers || server.aa_v_repl ||
        server.aa_origin_backlogs || server.aa_peer_links || server.aa_outbound_peers ||
        server.aa_post_sync_promote || server.aa_rewrite_promote_snap) {
        aaFreeServerState();
    }
    if (!cfg_init) {
        initServerConfig();
        zfree(server.logfile);
        server.logfile = NULL;
        zfree(server.aa_lineage_filename);
        server.aa_lineage_filename = NULL;
        cfg_init = 1;
    }
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.cluster_enabled = 0;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = dep_id;
    server.aa_lineage_filename = (char *)lineage_path;
    server.aa_origin_backlog_size = ring_sz;
    server.aa_max_total_backlog_bytes = 4 * 1024 * 1024;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_peer_eject_timeout_ms = 60000;
    server.aof_state = AOF_OFF;
    server.aof_fsync = AOF_FSYNC_EVERYSEC;
    server.aa_sim_fsync_hold = 0;
    aaInitServer();
    server.aa_shard_id = make_sid((uint8_t)dep_id);
    make_replid(server.replid, 'a');
    server.aa_failover_epoch = 1;
}

static void case_canonical_backlog_and_rotation(const char *lin) {
    reset_server(lin, 2, 1024);
    aaShardId u1 = make_sid(1);
    char ra[AA_REPLID_SIZE + 1], rb[AA_REPLID_SIZE + 1], rc[AA_REPLID_SIZE + 1];
    make_replid(ra, '1');
    make_replid(rb, '2');
    make_replid(rc, '3');

    char frame1[162], frame2[100], ooo[50], gap[80], big[600];
    memset(frame1, 'A', sizeof(frame1));
    memset(frame2, 'B', sizeof(frame2));
    memset(ooo, 'X', sizeof(ooo));
    memset(gap, 'G', sizeof(gap));
    memset(big, 'Z', sizeof(big));

    /* Mid-stream first frame rebases start_offset = 957 - 162 = 795. */
    aaBacklogAppendEx(&u1, 1, frame1, sizeof(frame1), 1000, 957, ra, 1, NULL, 0);
    aaOriginBacklog *b = aaFindOriginBacklog(&u1);
    assert(b != NULL);
    assert(b->start_offset == 795 && b->end_offset == 957);
    assert(b->failover_epoch == 1 && strcmp(b->active_replid, ra) == 0);
    assert(aaBacklogHasBoundary(b, 795) == 1 && aaBacklogHasBoundary(b, 957) == 1);

    /* Out-of-order older frame is ignored cleanly. */
    aaBacklogAppendEx(&u1, 1, ooo, sizeof(ooo), 900, 900, ra, 1, NULL, 0);
    assert(b->start_offset == 795 && b->end_offset == 957);

    /* Contiguous frame extends end_offset to 1057. */
    aaBacklogAppendEx(&u1, 1, frame2, sizeof(frame2), 1100, 1057, ra, 1, NULL, 0);
    assert(b->start_offset == 795 && b->end_offset == 1057);

    /* Equal-epoch distinct replid is rejected without rotating hub backlog. */
    aaBacklogAppendEx(&u1, 1, frame2, sizeof(frame2), 1200, 1157, rc, 1, NULL, 0);
    assert(strcmp(b->active_replid, ra) == 0 && b->end_offset == 1057);

    /* Forward gap resets ring window to the new frame's start offset. */
    aaBacklogAppendEx(&u1, 1, gap, sizeof(gap), 1300, 2080, ra, 1, NULL, 0);
    assert(b->start_offset == 2000 && b->end_offset == 2080 && b->bound_count == 1);

    /* Oversized frame resets window to canon_end_offset. */
    aaBacklogAppendEx(&u1, 1, big, sizeof(big), 1400, 2680, ra, 1, NULL, 0);
    assert(b->start_offset == 2680 && b->end_offset == 2680 && b->bound_count == 0);

    /* Higher-epoch distinct valid replid rotates hub backlog cleanly. */
    aaBacklogAppendEx(&u1, 1, frame2, sizeof(frame2), 1500, 100, rb, 2, NULL, 0);
    assert(b->failover_epoch == 2 && strcmp(b->active_replid, rb) == 0);
    assert(b->start_offset == 0 && b->end_offset == 100 && b->bound_count == 1);
    assert(b->hist_count == 0);

    /* Invalid canon_end_offset < len is ignored. */
    aaBacklogAppendEx(&u1, 1, frame2, sizeof(frame2), 1600, 50, rb, 2, NULL, 0);
    assert(b->end_offset == 100);
    printf("  PASS canonical_backlog_and_rotation\n");
}

static void case_origin_restart_backlog_seed(const char *lin) {
    reset_server(lin, 1, 4096);
    aaOriginOffset *sv = aaGetOrCreateVRepl(&server.aa_shard_id, 1);
    sv->epoch = server.aa_failover_epoch;
    memcpy(sv->origin_replid, server.replid, AA_REPLID_SIZE + 1);
    sv->offset = 657;
    sv->durable_offset = 657;

    aaOriginBacklog *sb = aaGetOrCreateOriginBacklog(&server.aa_shard_id, 1);
    assert(sb->start_offset == 657 && sb->end_offset == 657);

    /* Mismatched epoch or replid must not seed from stale v_repl. */
    reset_server(lin, 1, 4096);
    sv = aaGetOrCreateVRepl(&server.aa_shard_id, 1);
    sv->epoch = server.aa_failover_epoch + 1;
    memcpy(sv->origin_replid, server.replid, AA_REPLID_SIZE + 1);
    sv->offset = 657;
    sb = aaGetOrCreateOriginBacklog(&server.aa_shard_id, 1);
    assert(sb->start_offset == 0 && sb->end_offset == 0);
    printf("  PASS origin_restart_backlog_seed\n");
}

static dictType test_slot_dict_type = {
    .entryGetKey = dictEntryGetKey,
    .entryDestructor = zfree,
};

static void case_slot_bitmap_covers_self(const char *lin) {
    reset_server(lin, 1, 4096);
    server.cluster_enabled = 1;
    struct clusterState cs;
    clusterNode myself, other;
    memset(&cs, 0, sizeof(cs));
    memset(&myself, 0, sizeof(myself));
    memset(&other, 0, sizeof(other));
    cs.importing_slots_from = dictCreate(&test_slot_dict_type);
    cs.migrating_slots_to = dictCreate(&test_slot_dict_type);
    myself.flags = CLUSTER_NODE_PRIMARY | CLUSTER_NODE_MYSELF;
    other.flags = CLUSTER_NODE_PRIMARY;
    cs.myself = &myself;
    server.cluster = &cs;

    uint8_t bmp_half[AA_SLOT_BITMAP_BYTES];
    uint8_t bmp_quarter[AA_SLOT_BITMAP_BYTES];
    memset(bmp_half, 0, sizeof(bmp_half));
    memset(bmp_quarter, 0, sizeof(bmp_quarter));
    for (int s = 0; s < 8192; s++) bmp_half[s >> 3] |= (uint8_t)(1U << (s & 7));
    for (int s = 0; s < 4096; s++) bmp_quarter[s >> 3] |= (uint8_t)(1U << (s & 7));

    /* Unattached replica (empty self_bmp) must fail closed even against full bmp. */
    myself.flags = CLUSTER_NODE_REPLICA | CLUSTER_NODE_MYSELF;
    myself.replicaof = NULL;
    assert(aaSlotBitmapCoversSelf(bmp_half) == 0);

    /* Primary owning 0..8191 accepts 0..8191, rejects 0..4095. */
    myself.flags = CLUSTER_NODE_PRIMARY | CLUSTER_NODE_MYSELF;
    for (int s = 0; s < 8192; s++) cs.slots[s] = &myself;
    for (int s = 8192; s < CLUSTER_SLOTS; s++) cs.slots[s] = &other;
    assert(aaSlotBitmapCoversSelf(bmp_half) == 1);
    assert(aaSlotBitmapCoversSelf(bmp_quarter) == 0);

    /* Active importing slot outside bmp fails closed. */
    dictAdd(cs.importing_slots_from, (void *)(intptr_t)9000, &other);
    assert(aaSlotBitmapCoversSelf(bmp_half) == 0);
    dictDelete(cs.importing_slots_from, (void *)(intptr_t)9000);
    assert(aaSlotBitmapCoversSelf(bmp_half) == 1);

    dictRelease(cs.importing_slots_from);
    dictRelease(cs.migrating_slots_to);
    server.cluster = NULL;
    server.cluster_enabled = 0;
    printf("  PASS slot_bitmap_covers_self\n");
}

static void case_post_sync_promote_gates(const char *lin) {
    reset_server(lin, 3, 4096);
    aaShardId u1 = make_sid(1);
    char r1[AA_REPLID_SIZE + 1];
    make_replid(r1, '1');
    server.aof_state = AOF_ON;
    server.aof_fsync = AOF_FSYNC_ALWAYS;

    aaOriginOffset *v = aaGetOrCreateVRepl(&u1, 1);
    v->epoch = 1;
    memcpy(v->origin_replid, r1, AA_REPLID_SIZE + 1);
    v->offset = 1091;
    v->last_contig_hlc = 5000;
    v->durable_offset = 0;
    v->last_contig_durable_hlc = 0;

    /* Staged + discarded does not enter aa_post_sync_promote. */
    aaStagePendingPostSyncPromote(&u1, r1, 1, 1091, 5000);
    aaRdbDiscardPendingPostSyncPromote();
    assert(aaIsOriginPendingPostSyncPromote(&u1) == 0);

    /* With AOF_WAIT_REWRITE, commit keeps pending without calling rewrite fork. */
    server.aof_state = AOF_WAIT_REWRITE;
    aaStagePendingPostSyncPromote(&u1, r1, 1, 1091, 5000);
    aaRdbCommitPendingPostSyncPromote();
    assert(aaIsOriginPendingPostSyncPromote(&u1) == 1);
    assert(server.aa_post_sync_aof_rewrite_pending == 1);

    /* Flush formatter and aaOnDurableCommit suppress premature promotion. */
    sds fl = aaFormatVRepl2StringForFlush(1);
    assert(strstr(fl, ":1091:0") != NULL);
    sdsfree(fl);
    aaOnDurableCommit(10, 0);
    assert(v->durable_offset == 0 && v->last_contig_durable_hlc == 0);

    /* Snapshot completion under aa_sim_fsync_hold retains snap until hold clears. */
    server.aa_rewrite_promote_snap = listCreate();
    listSetFreeMethod(server.aa_rewrite_promote_snap, zfree);
    aaPostSyncPromoteEntry *snap = zcalloc(sizeof(*snap));
    snap->shard_id = u1;
    memcpy(snap->origin_replid, r1, AA_REPLID_SIZE + 1);
    snap->epoch = 1;
    snap->offset = 1091;
    snap->last_contig_hlc = 5000;
    snap->merge_gen = server.aa_post_sync_merge_gen;
    listAddNodeTail(server.aa_rewrite_promote_snap, snap);
    server.aa_rewrite_promote_gen = server.aa_post_sync_merge_gen;
    server.aa_sim_fsync_hold = 1;
    aaOnPostFullSyncAofRewriteDone(1);
    assert(server.aa_rewrite_promote_ready == 1);
    assert(v->durable_offset == 0);
    server.aa_sim_fsync_hold = 0;
    aaOnDurableCommit(10, 0);
    assert(v->durable_offset == 1091 && v->last_contig_durable_hlc == 5000);
    assert(aaIsOriginPendingPostSyncPromote(&u1) == 0);

    /* AOF_OFF safely clears pending state without crashing. */
    server.aof_state = AOF_OFF;
    aaStagePendingPostSyncPromote(&u1, r1, 1, 2000, 6000);
    aaRdbCommitPendingPostSyncPromote();
    assert(aaIsOriginPendingPostSyncPromote(&u1) == 0);
    printf("  PASS post_sync_promote_gates\n");
}

static void case_transitive_fwd_conflict_and_overflow(const char *lin) {
    reset_server(lin, 1, 4096);
    aaShardId u2 = make_sid(2), u3 = make_sid(3), u4 = make_sid(4);
    char s1[AA_SHARD_ID_STR_MAX + 1], s2[AA_SHARD_ID_STR_MAX + 1];
    char s3[AA_SHARD_ID_STR_MAX + 1], s4[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&server.aa_shard_id, s1);
    aaShardIdToStr(&u2, s2);
    aaShardIdToStr(&u3, s3);
    aaShardIdToStr(&u4, s4);
    char r1[AA_REPLID_SIZE + 1], r2[AA_REPLID_SIZE + 1], r3[AA_REPLID_SIZE + 1];
    char r4a[AA_REPLID_SIZE + 1], r4b[AA_REPLID_SIZE + 1];
    make_replid(r1, '1');
    make_replid(r2, '2');
    make_replid(r3, '3');
    make_replid(r4a, '4');
    make_replid(r4b, 'b');
    memcpy(server.replid, r1, AA_REPLID_SIZE + 1);
    uint64_t t1 = aaReplidTag64(r1), t2 = aaReplidTag64(r2), t3 = aaReplidTag64(r3);
    uint64_t t4a = aaReplidTag64(r4a), t4b = aaReplidTag64(r4b);

    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&u2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&u3, 3, 1);
    server.aa_clock.last_hlc = 5000;
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 1, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&u2, 2, r2, 1, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&u3, 3, r3, 1, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&u4, 4, r4a, 1, 100, 100, 5000, 1);

    char v2[512], v3[512], f2[512], f3[512];
    snprintf(v2, sizeof(v2), "%s:1:%016llx=100@5000,%s:1:%016llx=100@5000,%s:1:%016llx=100@5000,%s:1:%016llx=100@5000",
             s1, (unsigned long long)t1, s2, (unsigned long long)t2,
             s3, (unsigned long long)t3, s4, (unsigned long long)t4a);
    snprintf(v3, sizeof(v3), "%s", v2);
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|15", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, "none", NULL);
    assert(aaComputeOriginStableHorizon(&u4) == 5000);

    /* hops=16 received -> hops+1=17 fails closed live (even without aaSendPeriodicAcks). */
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|16", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    assert(aaComputeOriginStableHorizon(&u4) == 0);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);
    aaGcHorizon hz_hop;
    aaBuildGcHorizon(&hz_hop);
    assert(hz_hop.is_canonical == 0);

    /* Clearing back to hops=15 restores both horizon and canonicality immediately. */
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|15", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    assert(aaComputeOriginStableHorizon(&u4) == 5000);

    /* Alternate hops=16 path on p2 must NOT overflow when p3 carries a valid hops=15 path. */
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|16", s4, s4, (unsigned long long)t4a);
    snprintf(f3, sizeof(f3), "%s|%s:1:%016llx=100@5000|15", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, f3, NULL);
    assert(aaEvaluateLocalAckOverflow() == 0);
    assert(aaComputeOriginStableHorizon(&u4) == 5000);
    /* Removing the valid alternate path immediately restores fail-closed overflow. */
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, "none", NULL);
    assert(aaEvaluateLocalAckOverflow() == 1);
    assert(aaComputeOriginStableHorizon(&u4) == 0);
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|15", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, "none", NULL);
    assert(aaComputeOriginStableHorizon(&u4) == 5000);

    /* Equal-epoch distinct tag across two senders fails closed even at higher offset. */
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|1", s4, s4, (unsigned long long)t4a);
    snprintf(f3, sizeof(f3), "%s|%s:1:%016llx=999@9000|1", s4, s4, (unsigned long long)t4b);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    aaRecordPeerAck(&u3, 3, 9000, v3, r3, 1, 0, 2, f3, NULL);
    assert(aaComputeOriginStableHorizon(&u4) == 0);

    /* Source-attributed overflow fails closed even with prior 100@5000, then clears on recovery. */
    char ov_from_p2[128], ov_self_echo[128];
    snprintf(ov_from_p2, sizeof(ov_from_p2), "overflow:%s|1", s2);
    snprintf(ov_self_echo, sizeof(ov_self_echo), "overflow:%s|2", s1);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, ov_from_p2, NULL);
    assert(p2->fwd_overflow == 1);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);
    /* Self-echoed overflow must never latch. */
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, ov_self_echo, NULL);
    assert(p3->fwd_overflow == 0);
    /* Clearing overflow on p2 restores horizon. */
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, "none", NULL);
    assert(p2->fwd_overflow == 0);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 5000);

    /* fwd never clears reintegration_fenced. */
    p3->reintegration_fenced = 1;
    p3->active_in_quorum = 0;
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|1", s3, s1, (unsigned long long)t1);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, NULL);
    assert(p3->reintegration_fenced == 1);

    /* Malformed obs-deps rejected without mutating peer state. */
    p3->reintegration_fenced = 0;
    p3->active_in_quorum = 1;
    char bad_dep[128];
    snprintf(bad_dep, sizeof(bad_dep), "%s=0", s4);
    uint64_t prev_hlc = p2->last_acked_hlc;
    aaRecordPeerAck(&u2, 2, 99999, v2, r2, 1, 0, 2, "none", bad_dep);
    assert(p2->last_acked_hlc == prev_hlc);

    /* Cross-sender obs-deps disagreement fails closed to is_canonical = 0. */
    char dep_a[128], dep_b[128];
    snprintf(dep_a, sizeof(dep_a), "%s=4", s4);
    snprintf(dep_b, sizeof(dep_b), "%s=9", s4);
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=100@5000|1", s4, s4, (unsigned long long)t4a);
    aaRecordPeerAck(&u2, 2, 5000, v2, r2, 1, 0, 2, f2, dep_a);
    aaRecordPeerAck(&u3, 3, 5000, v3, r3, 1, 0, 2, f2, dep_b);
    aaGcHorizon hz;
    aaBuildGcHorizon(&hz);
    assert(hz.is_canonical == 0);

    /* Agreeing obs-deps with lower foreign dep (u5 dep=1 < self dep=2) yields is_canonical = 0. */
    reset_server(lin, 2, 4096);
    aaShardId u5 = make_sid(5);
    char s5[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&u5, s5);
    aaGetOrCreateKnownPeer(&u2, 3, 1);
    aaGetOrCreateKnownPeer(&u3, 4, 1);
    snprintf(f2, sizeof(f2), "%s|%s:1:%016llx=0@5000|1", s5, s5, (unsigned long long)t4a);
    snprintf(dep_a, sizeof(dep_a), "%s=1", s5);
    aaRecordPeerAck(&u2, 3, 5000, "", r2, 1, 0, 2, f2, dep_a);
    aaRecordPeerAck(&u3, 4, 5000, "", r3, 1, 0, 2, f2, dep_a);
    aaBuildGcHorizon(&hz);
    assert(hz.is_canonical == 0);
    printf("  PASS transitive_fwd_conflict_and_overflow\n");
}

static void case_mesh_cap_64_and_65_overflow_recovery(const char *lin) {
    /* 64 active peers + 1 fenced peer stays <= 4096; 65 active peers overflows fail-closed. */
    reset_server(lin, 2, 4096);
    server.aa_clock.last_hlc = 5000;
    for (uint16_t i = 10; i < 74; i++) {
        aaShardId pid = make_sid((uint8_t)i);
        char pr[AA_REPLID_SIZE + 1];
        make_replid(pr, (char)('a' + (i % 26)));
        aaKnownPeer *p = aaGetOrCreateKnownPeer(&pid, i, 1);
        p->has_direct_ack = 1;
        p->last_ack_mstime = mstime();
        aaAdvanceVReplEx(&pid, i, pr, 1, 10, 10, 5000, 1);
    }
    /* Add 1 fenced peer: must be excluded from AO and AP so total pairs stay <= 4096. */
    aaShardId fenced = make_sid(99);
    char fr[AA_REPLID_SIZE + 1];
    make_replid(fr, 'z');
    aaKnownPeer *fp = aaGetOrCreateKnownPeer(&fenced, 99, 0);
    fp->reintegration_fenced = 1;
    aaAdvanceVReplEx(&fenced, 99, fr, 1, 10, 10, 5000, 1);
    assert(aaEvaluateLocalAckOverflow() == 0);

    /* Adding the 65th active peer exceeds AA_MAX_ACK_FWD_EMIT (4096) live. */
    aaShardId p65 = make_sid(100);
    char r65[AA_REPLID_SIZE + 1];
    make_replid(r65, 'y');
    aaKnownPeer *kp65 = aaGetOrCreateKnownPeer(&p65, 100, 1);
    kp65->has_direct_ack = 1;
    kp65->last_ack_mstime = mstime();
    aaAdvanceVReplEx(&p65, 100, r65, 1, 10, 10, 5000, 1);
    assert(aaEvaluateLocalAckOverflow() == 1);
    aaGcHorizon hz;
    aaBuildGcHorizon(&hz);
    assert(hz.global_floor_hlc == 0 && hz.is_canonical == 0);

    /* Fencing the 65th peer clears overflow immediately on live evaluation. */
    kp65->reintegration_fenced = 1;
    kp65->active_in_quorum = 0;
    assert(aaEvaluateLocalAckOverflow() == 0);
    printf("  PASS mesh_cap_64_and_65_overflow_recovery\n");
}

static void case_merge_rw_staged_post_crc64(const char *lin) {
    reset_server(lin, 1, 4096);
    /* Build minimal RDB 236 v4 preamble with one self_owned=0 and one self_owned=1 writer. */
    sds buf = sdsempty();
    uint8_t h[AA_LINEAGE_RDB_V4_HDR_BYTES];
    memset(h, 0, sizeof(h));
    h[0] = AA_LINEAGE_RDB_VER;
    h[1] = 2; /* src deployment = 2 */
    aaShardId src = make_sid(2);
    h[3] = src.kind;
    memcpy(h + 4, src.raw, AA_SHARD_ID_RAW_BYTES);
    h[24] = AA_EPOCH_MODE_STANDALONE;
    memset(h + 41, '2', AA_REPLID_SIZE);
    memset(h + 81, '0', AA_REPLID_SIZE);
    /* gc_floor_hlc = 777 at offset 137 (after 1+2+21+1+8+8+40+40+8 = 129 -> wait: 1+2+21+1+8+8+40+40+8 = 129). */
    h[129] = 0x09; h[130] = 0x03; /* 777 LE */
    buf = sdscatlen(buf, h, sizeof(h));
    uint8_t z4[4] = {0};
    buf = sdscatlen(buf, z4, 4); /* peer_cnt = 0 */
    uint8_t vcnt[4] = {1, 0, 0, 0};
    buf = sdscatlen(buf, vcnt, 4); /* vrepl_cnt = 1 */
    uint8_t vb[AA_LINEAGE_RDB_V4_VREPL_BYTES];
    memset(vb, 0, sizeof(vb));
    aaShardId u3 = make_sid(3);
    vb[0] = u3.kind;
    memcpy(vb + 1, u3.raw, AA_SHARD_ID_RAW_BYTES);
    vb[21] = 3; /* dep = 3 */
    memset(vb + 23, '3', AA_REPLID_SIZE);
    vb[63] = 1; /* epoch = 1 */
    vb[71] = 200; /* offset = 200 */
    vb[79] = 200; /* durable_offset = 200 */
    vb[87] = 55; /* last_contig_hlc = 55 */
    vb[95] = 55; /* last_contig_durable_hlc = 55 */
    buf = sdscatlen(buf, vb, sizeof(vb));
    uint8_t rwcnt[4] = {2, 0, 0, 0};
    buf = sdscatlen(buf, rwcnt, 4);
    for (int i = 0; i < 2; i++) {
        uint8_t rb[AA_LINEAGE_RDB_RETIRED_WRITER_BYTES];
        memset(rb, 0, sizeof(rb));
        rb[0] = 3; /* dep = 3 */
        rb[10] = (uint8_t)(0x11 + i); /* non-zero replid_tag */
        rb[18] = 100; /* retired_hlc */
        rb[26] = (uint8_t)i; /* i=0 -> self_owned=0, i=1 -> self_owned=1 */
        buf = sdscatlen(buf, rb, sizeof(rb));
    }
    uint8_t tail[2] = {0, 0}; /* has_slot_filter=0, skip_len=0 */
    buf = sdscatlen(buf, tail, 2);

    /* Corrupt/discard path leaves aa_retired_writers, aa_v_repl, and aa_gc_floor_hlc untouched. */
    rio r;
    rioInitWithBuffer(&r, buf);
    assert(aaRdbLoadOriginLineage(&r, RDBFLAGS_AA_MERGE) == C_OK);
    assert(hashtableSize(server.aa_retired_writers) == 0);
    assert(aaFindVRepl(&u3) == NULL);
    assert(server.aa_gc_floor_hlc == 0);
    aaRdbDiscardPendingGlobalFlush();
    aaRdbCommitPendingGlobalFlush();
    assert(hashtableSize(server.aa_retired_writers) == 0);
    assert(aaFindVRepl(&u3) == NULL);
    assert(server.aa_gc_floor_hlc == 0);

    /* Commit path applies v_repl, gc_floor_hlc, and only self_owned=0 retired_writers. */
    rioInitWithBuffer(&r, buf);
    assert(aaRdbLoadOriginLineage(&r, RDBFLAGS_AA_MERGE) == C_OK);
    assert(hashtableSize(server.aa_retired_writers) == 0);
    assert(aaFindVRepl(&u3) == NULL);
    assert(server.aa_gc_floor_hlc == 0);
    aaRdbCommitPendingGlobalFlush();
    assert(server.aa_gc_floor_hlc == 777);
    aaOriginOffset *v3 = aaFindVRepl(&u3);
    assert(v3 != NULL && v3->offset == 200 && v3->durable_offset == 200 && v3->last_contig_hlc == 55);
    assert(hashtableSize(server.aa_retired_writers) == 1);
    assert(aaFindRetiredWriter(3, 0, 0x11ULL) != NULL);
    assert(aaFindRetiredWriter(3, 0, 0x12ULL) == NULL);
    sdsfree(buf);
    printf("  PASS merge_rw_staged_post_crc64\n");
}

int main(void) {
    char tmpdir[] = "/tmp/valkey_aa_rlycoords_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/aa-lineage.conf", tmpdir);
    crc64_init();
    case_canonical_backlog_and_rotation(lin);
    case_origin_restart_backlog_seed(lin);
    case_slot_bitmap_covers_self(lin);
    case_post_sync_promote_gates(lin);
    case_transitive_fwd_conflict_and_overflow(lin);
    case_mesh_cap_64_and_65_overflow_recovery(lin);
    case_merge_rw_staged_post_crc64(lin);
    aaFreeServerState();
    unlink(lin);
    rmdir(tmpdir);
    printf("PASS test_relay_backlog_coords (7/7)\n");
    return 0;
}
