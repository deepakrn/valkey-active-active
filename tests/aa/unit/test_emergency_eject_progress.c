/* Unit test for causal forward-progress tracking vs heartbeat liveness on emergency eject. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "crc64.h"

int main(void) {
    char tmpdir[] = "/tmp/valkey_aa_eject_prog_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    char lineage_path[256];
    snprintf(lineage_path, sizeof(lineage_path), "%s/aa-lineage.conf", tmpdir);

    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_lineage_filename = lineage_path;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    server.aa_emergency_eject_min_silence_ms = 500;
    server.aa_eject_cooldown_ms = 200;
    server.aa_max_tombstone_bytes = 128;
    server.aof_state = AOF_OFF;
    server.aa_sim_fsync_hold = 0;

    const char *r1 = "1111111111111111111111111111111111111111";
    const char *r2 = "2222222222222222222222222222222222222222";
    const char *r4 = "4444444444444444444444444444444444444444";
    uint64_t t1 = aaReplidTag64(r1);
    uint64_t t2 = aaReplidTag64(r2);
    uint64_t t4 = aaReplidTag64(r4);
    memcpy(server.replid, r1, AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';

    aaInitServer();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    const char *s4 = "44444444-4444-4444-8444-444444444444";
    const char *s_unk = "99999999-9999-4999-8999-999999999999";
    assert(aaShardIdFromStr(s1, 36, &server.aa_shard_id) == C_OK);
    aaShardId id2, id3, id4;
    assert(aaShardIdFromStr(s2, 36, &id2) == C_OK);
    assert(aaShardIdFromStr(s3, 36, &id3) == C_OK);
    assert(aaShardIdFromStr(s4, 36, &id4) == C_OK);

    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    aaKnownPeer *p4 = aaGetOrCreateKnownPeer(&id4, 4, 1);
    assert(p2 && p3 && p4);

    /* Advance local stream offset & last_contig_hlc (server.aa_clock.last_hlc intentionally higher). */
    server.aa_clock.last_hlc = 999999;
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 0, 100, 100, 5000, 1);
    (void)aaGetOrCreateOriginBacklog(&server.aa_shard_id, 1);

    /* 1. Unknown UUID, 0@0 epoch bump, and higher global acked_hlc alone must NOT advance last_progress_mstime. */
    long long old_ts = mstime() - 5000;
    p2->last_progress_mstime = old_ts;
    char vbuf[512];
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@100", s_unk, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 100000, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_progress_mstime == old_ts);
    assert(p2->last_ack_mstime > old_ts); /* Liveness still refreshed. */

    /* 0@0 epoch bump */
    snprintf(vbuf, sizeof(vbuf), "%s:2:%016llx=0@0", s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 200000, vbuf, r2, 2, 0, 2, NULL, NULL);
    assert(p2->last_progress_mstime == old_ts);

    /* Repeated frozen ack on self stream */
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=50@1000", s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 300000, vbuf, r2, 2, 0, 2, NULL, NULL);
    assert(p2->last_progress_mstime > old_ts); /* First non-zero entry for known backlog origin. */
    p2->last_progress_mstime = old_ts;
    /* Repeating the exact same offset/hlc with a higher global acked_hlc must NOT advance progress. */
    aaRecordPeerAck(&id2, 2, 400000, vbuf, r2, 2, 0, 2, NULL, NULL);
    assert(p2->last_progress_mstime == old_ts);

    /* 2. Caught-up idle peer p4 compares against last_contig_hlc (5000), NOT aa_clock.last_hlc (999999). */
    p4->last_progress_mstime = old_ts;
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=100@5000,%s:0:%016llx=0@0",
             s1, (unsigned long long)t1, s4, (unsigned long long)t4);
    aaRecordPeerAck(&id4, 4, 5000, vbuf, r4, 0, 0, 2, NULL, NULL);
    assert(p4->last_progress_mstime > old_ts);

    /* 3. Forwarded-only peer p3: frozen fwd does not advance progress, advancing fwd does. */
    p3->last_progress_mstime = old_ts;
    char fbuf[512];
    snprintf(fbuf, sizeof(fbuf), "%s|%s:0:%016llx=50@1000|1", s3, s1, (unsigned long long)t1);
    aaRecordPeerAck(&id4, 4, 5000, vbuf, r4, 0, 0, 2, fbuf, NULL);
    assert(p3->last_progress_mstime == old_ts);
    assert(p3->last_fwd_mstime > old_ts); /* Ring liveness stays intact. */

    /* Advancing p3's fwd entry strictly advances p3->last_progress_mstime. */
    snprintf(fbuf, sizeof(fbuf), "%s|%s:0:%016llx=60@2000|1", s3, s1, (unsigned long long)t1);
    aaRecordPeerAck(&id4, 4, 5000, vbuf, r4, 0, 0, 2, fbuf, NULL);
    assert(p3->last_progress_mstime > old_ts);

    /* 4. Unfence initializes last_progress_mstime only after save succeeds. */
    p2->reintegration_fenced = 1;
    p2->active_in_quorum = 0;
    p2->pending_sync_gen = 7;
    p2->last_progress_mstime = old_ts;
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=50@1000", s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 400000, vbuf, r2, 2, 7, 2, NULL, NULL);
    assert(p2->reintegration_fenced == 0);
    assert(p2->last_progress_mstime > old_ts);

    /* 5. Active foreign fwd_overflow keeps fwd-only peer p3 protected from emergency eject;
     * clearing the foreign overflow allows emergency eject to fence p3 on the next GC cycle. */
    p3->has_direct_ack = 0;
    p3->last_progress_mstime = old_ts;
    p4->fwd_overflow = 1;
    p4->fwd_overflow_src = id2;
    p4->fwd_overflow_hops = 1;
    server.aa_peer_eject_timeout_ms = 0;
    server.aa_last_eject_mstime = 0;
    server.aa_gc_drain_in_progress = 0;
    p2->last_progress_mstime = mstime();
    p4->last_progress_mstime = mstime();
    atomic_store_explicit(&server.aa_tombstone_mem, 1024, memory_order_relaxed);
    aaCron();
    assert(p3->active_in_quorum == 1 && p3->reintegration_fenced == 0);
    p4->fwd_overflow = 0;
    server.aa_last_eject_mstime = 0;
    aaCron();
    assert(p3->active_in_quorum == 0 && p3->reintegration_fenced == 1);
    aaFreeServerState();
    unlink(lineage_path);
    rmdir(tmpdir);
    printf("PASS test_emergency_eject_progress (5/5 checks)\n");
    return 0;
}
