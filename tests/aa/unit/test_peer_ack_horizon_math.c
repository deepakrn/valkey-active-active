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
    const char *r3 = "3333333333333333333333333333333333333333";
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
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 1, 100, 100, 5000, 1);
    aaAdvanceVReplEx(&id2, 2, r2, 1, 200, 200, 4000, 1);
    aaAdvanceVReplEx(&id3, 3, r3, 1, 300, 300, 3500, 1);

    /* Self, unknown, and region-mismatch acks are ignored cleanly. */
    aaRecordPeerAck(&server.aa_shard_id, 1, 9000, "", r1, 1, 0);
    aaRecordPeerAck(&id_unk, 9, 9000, "", r1, 1, 0);
    assert(aaFindKnownPeer(&id_unk) == NULL);
    aaRecordPeerAck(&id2, 99, 9000, "", r2, 1, 0);
    assert(p2->last_acked_hlc == 0);

    /* Malformed v_repl string is rejected atomically (last_acked_hlc unchanged). */
    aaRecordPeerAck(&id2, 2, 1234, "not-a-valid-entry", r2, 1, 0);
    assert(p2->last_acked_hlc == 0);
    aaRecordPeerAck(&id2, 2, 1234, "22222222-2222-4222-8222-222222222222=bad@100", r2, 1, 0);
    assert(p2->last_acked_hlc == 0);

    /* Legacy offset-only entry (without @hlc) keeps horizon fail-closed at 0. */
    char vbuf[512];
    snprintf(vbuf, sizeof(vbuf), "%s=50,%s=100,%s=150", s1, s2, s3);
    aaRecordPeerAck(&id2, 2, 2000, vbuf, r2, 1, 0);
    assert(p2->last_acked_hlc == 2000);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);

    /* Valid acks from both peers converge to exact minimum per-origin/region/global floor. */
    snprintf(vbuf, sizeof(vbuf), "%s=80@1500,%s=200@1800,%s=300@1700", s1, s2, s3);
    aaRecordPeerAck(&id2, 2, 3000, vbuf, r2, 1, 0);
    snprintf(vbuf, sizeof(vbuf), "%s=90@1600,%s=200@1900,%s=300@1400", s1, s2, s3);
    aaRecordPeerAck(&id3, 3, 2500, vbuf, r3, 1, 0);

    /* Non-monotonic lower acked_hlc must not regress last_acked_hlc. */
    aaRecordPeerAck(&id2, 2, 100, "", r2, 1, 0);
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
    snprintf(vbuf, sizeof(vbuf), "%s=101@1600", s1);
    aaRecordPeerAck(&id2, 2, 3100, vbuf, r2, 1, 0);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 0);
    assert(aaComputeGlobalCausalFloor() == 0);

    /* Advancing local offset restores horizon. */
    aaAdvanceVReplEx(&server.aa_shard_id, 1, r1, 1, 101, 1, 5100, 1);
    assert(aaComputeOriginStableHorizon(&server.aa_shard_id) == 1600);
    assert(aaComputeGlobalCausalFloor() == 1400);

    /* Retired peer ignores delayed aa-ack and never resurrects into quorum. */
    p3->retired = 1;
    p3->active_in_quorum = 0;
    uint64_t prev_p3_hlc = p3->last_acked_hlc;
    aaRecordPeerAck(&id3, 3, 99999, "", r3, 2, 0);
    assert(p3->retired == 1 && p3->active_in_quorum == 0 && p3->last_acked_hlc == prev_p3_hlc);

    /* Wrong sync_gen leaves fenced peer fenced; exact pending_sync_gen unfences and persists. */
    p2->reintegration_fenced = 1;
    p2->active_in_quorum = 0;
    p2->pending_sync_gen = 7;
    aaRecordPeerAck(&id2, 2, 4000, "", r2, 1, 6);
    assert(p2->reintegration_fenced == 1 && p2->active_in_quorum == 0);
    aaRecordPeerAck(&id2, 2, 4000, "", r2, 1, 7);
    assert(p2->reintegration_fenced == 0 && p2->active_in_quorum == 1 && p2->sync_gen == 7 && p2->pending_sync_gen == 0);

    /* Drain all 6 aa_* lists cleanly both before and after aaFreeServerState() releases them. */
    aaFreeServerState();
    if (server.aa_peer_links) { listRelease(server.aa_peer_links); server.aa_peer_links = NULL; }
    if (server.aa_outbound_peers) { listRelease(server.aa_outbound_peers); server.aa_outbound_peers = NULL; }
    if (server.aa_origin_backlogs) { listRelease(server.aa_origin_backlogs); server.aa_origin_backlogs = NULL; }
    if (server.aa_v_repl) { listRelease(server.aa_v_repl); server.aa_v_repl = NULL; }
    if (server.aa_known_peers) { listRelease(server.aa_known_peers); server.aa_known_peers = NULL; }
    if (server.aa_retired_writers) { listRelease(server.aa_retired_writers); server.aa_retired_writers = NULL; }
    unlink(lineage_path);
    rmdir(tmpdir);
    printf("PASS test_peer_ack_horizon_math (1/1)\n");
    return 0;
}
