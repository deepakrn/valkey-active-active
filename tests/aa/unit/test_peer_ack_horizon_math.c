/* Standalone unit test for peer ack parsing and causal stability horizons. */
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
    char tmpdir[] = "/tmp/valkey_aa_ackmath_XXXXXX";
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
    server.aof_state = AOF_OFF;
    server.aa_sim_fsync_hold = 0;
    const char *r1 = "1111111111111111111111111111111111111111";
    const char *r2 = "2222222222222222222222222222222222222222";
    const char *r2b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const char *r3 = "3333333333333333333333333333333333333333";
    const char *r3b = "cccccccccccccccccccccccccccccccccccccccc";
    uint64_t t1 = aaReplidTag64(r1);
    uint64_t t2 = aaReplidTag64(r2);
    uint64_t t2b = aaReplidTag64(r2b);
    uint64_t t3 = aaReplidTag64(r3);
    uint64_t t3b = aaReplidTag64(r3b);
    memcpy(server.replid, r1, AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';

    aaInitServer();
    const char *s1 = "11111111-1111-4111-8111-111111111111";
    const char *s2 = "22222222-2222-4222-8222-222222222222";
    const char *s3 = "33333333-3333-4333-8333-333333333333";
    const char *s_unk = "99999999-9999-4999-8999-999999999999";
    assert(aaShardIdFromStr(s1, 36, &server.aa_shard_id) == C_OK);
    aaShardId id2, id3, id_unk;
    assert(aaShardIdFromStr(s2, 36, &id2) == C_OK);
    assert(aaShardIdFromStr(s3, 36, &id3) == C_OK);
    assert(aaShardIdFromStr(s_unk, 36, &id_unk) == C_OK);

    /* Without peers, all horizons fail closed at 0. */
    assert(aaComputeStableHorizon() == 0);
    assert(aaComputeGlobalCausalFloor() == 0);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);

    /* Register two active peers (regions 2 and 3). */
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaKnownPeer *p3 = aaGetOrCreateKnownPeer(&id3, 3, 1);
    assert(p2 != NULL && p3 != NULL);

    /* Seed local HLC and v_repl offsets for s1, s2, s3. */
    server.aa_clock.last_hlc = 5000;
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 0, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&id2, 2, r2, 1, 200, 200, 4000, 1);
    aaAdvanceVReplEx(&id3, 3, r3, 1, 300, 300, 3500, 1);

    /* Self, unknown, and region-mismatch acks are ignored cleanly. */
    aaRecordPeerAck(&server.aa_shard_id, 1, 9000, "", r1, 0, 0, 2, NULL, NULL);
    aaRecordPeerAck(&id_unk, 9, 9000, "", r1, 1, 0, 2, NULL, NULL);
    assert(aaFindKnownPeer(&id_unk) == NULL);
    aaRecordPeerAck(&id2, 99, 9000, "", r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 0);

    /* Malformed v_repl string (incl. leading zeros, trailing comma, bad fwd, bad obs-deps) rejected atomically. */
    aaRecordPeerAck(&id2, 2, 1234, "not-a-valid-entry", r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 0);
    char vbuf[1024];
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=bad@100", s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 0);
    snprintf(vbuf, sizeof(vbuf), "%s:01:%016llx=10@100", s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 0);
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@100,", s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 0);
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@100", s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, "", NULL);
    assert(p2->last_acked_hlc == 0);
    char fbuf[1024];
    snprintf(fbuf, sizeof(fbuf), "%s|%s:1:%016llx=10@100|0", s2, s3, (unsigned long long)t3);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, fbuf, NULL);
    assert(p2->last_acked_hlc == 0);
    snprintf(fbuf, sizeof(fbuf), "%s|%s:1:%016llx=10@100|17", s2, s3, (unsigned long long)t3);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, fbuf, NULL);
    assert(p2->last_acked_hlc == 0);
    snprintf(fbuf, sizeof(fbuf), "%s|%s:1:%016llx=10@100|1,%s|%s:1:%016llx=10@100|2",
             s2, s3, (unsigned long long)t3, s2, s3, (unsigned long long)t3);
    aaRecordPeerAck(&id2, 2, 1234, vbuf, r2, 1, 0, 2, fbuf, NULL);
    assert(p2->last_acked_hlc == 0);

    /* Legacy v1 ack keeps non-self horizons fail-closed at 0. */
    snprintf(vbuf, sizeof(vbuf), "%s=50@1000,%s=100@1000,%s=150@1000", s1, s2, s3);
    aaRecordPeerAck(&id2, 2, 2000, vbuf, r2, 1, 0, 1, NULL, NULL);
    assert(p2->last_acked_hlc == 2000);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);

    /* Valid v2 acks (including syntactically valid fwd) converge to exact floor. */
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=80@1500,%s:1:%016llx=200@1800,%s:1:%016llx=300@1700",
             s1, (unsigned long long)t1, s2, (unsigned long long)t2, s3, (unsigned long long)t3);
    snprintf(fbuf, sizeof(fbuf), "%s|%s:1:%016llx=200@1800|1", s2, s2, (unsigned long long)t2);
    aaRecordPeerAck(&id2, 2, 3000, vbuf, r2, 1, 0, 2, fbuf, NULL);
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=90@1600,%s:1:%016llx=200@1900,%s:1:%016llx=300@1400",
             s1, (unsigned long long)t1, s2, (unsigned long long)t2, s3, (unsigned long long)t3);
    aaRecordPeerAck(&id3, 3, 2500, vbuf, r3, 1, 0, 2, "none", NULL);

    /* Non-monotonic lower acked_hlc must not regress last_acked_hlc. */
    aaRecordPeerAck(&id2, 2, 100, "", r2, 1, 0, 2, NULL, NULL);
    assert(p2->last_acked_hlc == 3000);

    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 1500);
    assert(aaComputeOriginStableHorizon(&id2) == 1800);
    assert(aaComputeOriginStableHorizon(&id3) == 1400);
    assert(aaComputeDeploymentStableHorizon(1) == 1500);
    assert(aaComputeDeploymentStableHorizon(2) == 1800);
    assert(aaComputeDeploymentStableHorizon(3) == 1400);
    assert(aaComputeGlobalCausalFloor() == 1400);
    assert(aaComputeStableHorizon() == 1400);

    /* Split-socket fail-closed: peer claims acked_offset > local offset for self -> 0. */
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=101@1600", s1, (unsigned long long)t1);
    aaRecordPeerAck(&id2, 2, 3100, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);
    assert(aaComputeGlobalCausalFloor() == 0);

    /* Advancing local offset restores horizon. */
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 0, 101, 1, 5100, 1);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 1600);
    assert(aaComputeGlobalCausalFloor() == 1400);

    /* B5: non-self equal-epoch distinct tag fails closed (conflict=1, acked_hlc=0). */
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=500@9999", s3, (unsigned long long)t3b);
    aaRecordPeerAck(&id2, 2, 3200, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(aaComputeOriginStableHorizon(&id3) == 0);
    /* Higher epoch on non-self atomically replaces and clears conflict. */
    snprintf(vbuf, sizeof(vbuf), "%s:2:%016llx=10@1750", s3, (unsigned long long)t3b);
    aaRecordPeerAck(&id2, 2, 3300, vbuf, r2, 1, 0, 2, NULL, NULL);
    /* Local v_repl still at epoch=1, so horizon remains fail-closed until local advances. */
    assert(aaComputeOriginStableHorizon(&id3) == 0);

    /* Direct self same-epoch replid rotation succeeds cleanly (Class S). */
    aaAdvanceVReplEx(&id2, 2, r2b, 1, 10, 10, 4200, 1);
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@4200", s2, (unsigned long long)t2b);
    aaRecordPeerAck(&id2, 2, 3400, vbuf, r2b, 1, 0, 2, NULL, NULL);
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@4100", s2, (unsigned long long)t2b);
    aaRecordPeerAck(&id3, 3, 2600, vbuf, r3, 1, 0, 2, NULL, NULL);
    assert(aaComputeOriginStableHorizon(&id2) == 0); /* p3 had conflict on s2 equal-epoch tag switch */

    /* Retired peer ignores delayed aa-ack and never resurrects into quorum. */
    p3->retired = 1;
    p3->active_in_quorum = 0;
    uint64_t prev_p3_hlc = p3->last_acked_hlc;
    aaRecordPeerAck(&id3, 3, 99999, "", r3, 2, 0, 2, NULL, NULL);
    assert(p3->retired == 1 && p3->active_in_quorum == 0 && p3->last_acked_hlc == prev_p3_hlc);

    /* Wrong sync_gen leaves fenced peer fenced; exact pending_sync_gen unfences and clears non-self conflicts. */
    p2->reintegration_fenced = 1;
    p2->active_in_quorum = 0;
    p2->pending_sync_gen = 7;
    aaRecordPeerAck(&id2, 2, 4000, "", r2b, 1, 6, 2, NULL, NULL);
    assert(p2->reintegration_fenced == 1 && p2->active_in_quorum == 0);
    aaAdvanceVReplEx(&id3, 3, r3b, 2, 10, 10, 4500, 1);
    snprintf(vbuf, sizeof(vbuf), "%s:1:%016llx=10@4200,%s:2:%016llx=10@1750",
             s2, (unsigned long long)t2b, s3, (unsigned long long)t3b);
    aaRecordPeerAck(&id2, 2, 4000, vbuf, r2b, 1, 7, 2, NULL, NULL);
    assert(p2->reintegration_fenced == 0 && p2->active_in_quorum == 1 && p2->sync_gen == 7 && p2->pending_sync_gen == 0);

    /* Drain all aa_* containers cleanly via aaFreeServerState(). */
    aaFreeServerState();
    assert(server.aa_retired_writers == NULL);
    unlink(lineage_path);
    rmdir(tmpdir);
    printf("PASS test_peer_ack_horizon_math (1/1)\n");
    return 0;
}
