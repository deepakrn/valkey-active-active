/* Unit test for bounded aa_known_peers and per-peer acked_origins registries.
 *
 * Covers:
 * 1. Soft cap rejects new peer admission beyond aa-max-known-peers (150 peers under cap=32).
 * 2. Hard cap bypasses soft cap for recovery/retire paths (AA_KP_CAP_HARD).
 * 3. Per-peer acked_origins caps 500 spam origins under configured aa-max-acked-origins.
 * 4. Swap-prune evicts retired/unknown origins while preserving idle-zero origins in aa_v_repl.
 * 5. aaDropStreamState() prunes removed shard_id from acked_origins, fwd_acks, and obs_deps.
 * 6. Dynamic config shrink preserves existing entries without crashing or dropping quorum peers.
 * 7. 2,000-origin ack compatibility under aa-max-acked-origins=0 (hard cap).
 * (Fail-closed aa-lineage.conf reload past hard cap is covered in test_peer_and_ack_origin_caps.py.)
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

static int g_cfg_inited = 0;

static aaShardId make_uuid_n(uint32_t n) {
    char buf[40];
    snprintf(buf, sizeof(buf), "%08x-0000-4000-8000-%012x", n, n);
    aaShardId id;
    assert(aaShardIdFromStr(buf, 36, &id) == C_OK);
    return id;
}

static void reset_server(unsigned long long max_kp, unsigned long long max_ao) {
    aaFreeServerState();
    if (!g_cfg_inited) {
        initServerConfig();
        zfree(server.logfile);
        g_cfg_inited = 1;
    }
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_max_known_peers = max_kp;
    server.aa_max_acked_origins = max_ao;
    memcpy(server.replid, "1111111111111111111111111111111111111111", AA_REPLID_SIZE + 1);
    aaInitServer();
    server.aa_shard_id = make_uuid_n(1);
}

static void case_known_peer_soft_and_hard_caps(void) {
    reset_server(32, 32);
    size_t ok_cnt = 0;
    for (uint32_t i = 2; i <= 151; i++) {
        aaShardId id = make_uuid_n(i);
        if (aaGetOrCreateKnownPeer(&id, 2, 1) != NULL) ok_cnt++;
    }
    assert(ok_cnt == 32);
    assert(listLength(server.aa_known_peers) == 32);
    assert(server.aa_known_peers_cap_reject_total == 118);

    /* Existing peer always returns cleanly even at cap. */
    aaShardId existing = make_uuid_n(2);
    assert(aaGetOrCreateKnownPeer(&existing, 2, 1) != NULL);

    /* Hard cap bypasses soft cap for recovery/retire callers. */
    aaShardId rec = make_uuid_n(999);
    assert(aaGetOrCreateKnownPeerEx(&rec, 2, 0, AA_KP_CAP_HARD) != NULL);
    assert(listLength(server.aa_known_peers) == 33);

    /* Dynamic shrink keeps existing entries valid. */
    server.aa_max_known_peers = 4;
    assert(aaGetOrCreateKnownPeer(&rec, 2, 0) != NULL);
    aaShardId blocked = make_uuid_n(1000);
    assert(aaGetOrCreateKnownPeer(&blocked, 2, 1) == NULL);
    printf("  PASS known_peer_soft_and_hard_caps\n");
}

static void case_acked_origins_cap_swap_prune_and_drop(void) {
    reset_server(1024, 16);
    aaShardId peer = make_uuid_n(2);
    aaKnownPeer *kp = aaGetOrCreateKnownPeer(&peer, 2, 1);
    assert(kp != NULL);
    const char *r2 = "2222222222222222222222222222222222222222";
    uint64_t t2 = aaReplidTag64(r2);

    /* Add one idle-zero origin in aa_v_repl and one retired known peer; both behave per contract. */
    aaShardId idle_zero = make_uuid_n(50);
    aaOriginOffset *iz = aaGetOrCreateVRepl(&idle_zero, 3);
    assert(iz != NULL && iz->offset == 0);
    aaShardId ret_id = make_uuid_n(51);
    aaKnownPeer *ret_kp = aaGetOrCreateKnownPeer(&ret_id, 3, 0);
    ret_kp->retired = 1;

    char vbuf[256];
    char us[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&idle_zero, us);
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=0@0", us, (unsigned long long)t2);
    aaRecordPeerAck(&peer, 2, 100, vbuf, r2, 0, 0, 2, NULL, NULL);

    aaShardIdToStr(&ret_id, us);
    snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=5@50", us, (unsigned long long)t2);
    aaRecordPeerAck(&peer, 2, 100, vbuf, r2, 0, 0, 2, NULL, NULL);

    /* Flood 500 distinct spam origins. Because spam origins are unreferenced, swap-prune bounds count <= 16. */
    for (uint32_t i = 1000; i < 1500; i++) {
        aaShardId spam = make_uuid_n(i);
        aaShardIdToStr(&spam, us);
        snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=1@1", us, (unsigned long long)t2);
        aaRecordPeerAck(&peer, 2, 100, vbuf, r2, 0, 0, 2, NULL, NULL);
        assert(kp->acked_origin_count <= 16);
    }

    /* Idle-zero origin in aa_v_repl must NEVER have been evicted by swap-prune. */
    int found_idle = 0, found_ret = 0;
    for (size_t i = 0; i < kp->acked_origin_count; i++) {
        if (aaShardIdEq(&kp->acked_origins[i].shard_id, &idle_zero)) found_idle = 1;
        if (aaShardIdEq(&kp->acked_origins[i].shard_id, &ret_id)) found_ret = 1;
    }
    assert(found_idle == 1);
    assert(found_ret == 0);

    /* Fill remaining slots with non-evictable aa_v_repl origins, then verify cap rejection increments counter. */
    for (uint32_t i = 200; i < 225; i++) {
        aaShardId active_o = make_uuid_n(i);
        aaGetOrCreateVRepl(&active_o, 4);
        aaShardIdToStr(&active_o, us);
        snprintf(vbuf, sizeof(vbuf), "%s:0:%016llx=1@1", us, (unsigned long long)t2);
        aaRecordPeerAck(&peer, 2, 100, vbuf, r2, 0, 0, 2, NULL, NULL);
    }
    assert(kp->acked_origin_count == 16);
    assert(server.aa_acked_origins_cap_reject_total > 0);

    /* Dynamic shrink below current count keeps existing entries valid. */
    server.aa_max_acked_origins = 4;
    assert(kp->acked_origin_count == 16);

    /* Seed fwd_acks and obs_deps referencing ret_id, then confirm aaDropStreamState() prunes all three. */
    char fwd_buf[256], dep_buf[128];
    aaShardIdToStr(&ret_id, us);
    snprintf(fwd_buf, sizeof(fwd_buf), "%s|%s:0:%016llx=1@1|1", us, us, (unsigned long long)t2);
    snprintf(dep_buf, sizeof(dep_buf), "%s=3", us);
    aaRecordPeerAck(&peer, 2, 101, "", r2, 0, 0, 2, fwd_buf, dep_buf);
    assert(kp->fwd_acks != NULL && hashtableSize(kp->fwd_acks) == 1);
    assert(kp->obs_deps != NULL && hashtableSize(kp->obs_deps) == 1);
    aaDropStreamState(&idle_zero);
    aaDropStreamState(&ret_id);
    for (size_t i = 0; i < kp->acked_origin_count; i++) {
        assert(!aaShardIdEq(&kp->acked_origins[i].shard_id, &idle_zero));
    }
    assert(kp->fwd_acks == NULL || hashtableSize(kp->fwd_acks) == 0);
    assert(kp->obs_deps == NULL || hashtableSize(kp->obs_deps) == 0);
    printf("  PASS acked_origins_cap_swap_prune_and_drop\n");
}

static void case_2000_origin_ack_under_hard_cap(void) {
    reset_server(0, 0); /* 0 = HARD (65,536) */
    aaShardId peer = make_uuid_n(2);
    aaKnownPeer *kp = aaGetOrCreateKnownPeer(&peer, 2, 1);
    assert(kp != NULL);
    const char *r2 = "2222222222222222222222222222222222222222";
    uint64_t t2 = aaReplidTag64(r2);

    sds vstr = sdsempty();
    for (uint32_t i = 1; i <= 2000; i++) {
        aaShardId oid = make_uuid_n(10000 + i);
        char us[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&oid, us);
        if (i > 1) vstr = sdscatlen(vstr, ",", 1);
        vstr = sdscatprintf(vstr, "%s:0:%016llx=10@100", us, (unsigned long long)t2);
    }
    aaRecordPeerAck(&peer, 2, 500, vstr, r2, 0, 0, 2, NULL, NULL);
    sdsfree(vstr);
    assert(kp->acked_origin_count == 2000);
    assert(server.aa_acked_origins_cap_reject_total == 0);
    printf("  PASS 2000_origin_ack_under_hard_cap\n");
}

int main(void) {
    crc64_init();
    case_known_peer_soft_and_hard_caps();
    case_acked_origins_cap_swap_prune_and_drop();
    case_2000_origin_ack_under_hard_cap();
    aaFreeServerState();
    printf("PASS test_peer_and_ack_origin_caps (3/3 cases)\n");
    return 0;
}
