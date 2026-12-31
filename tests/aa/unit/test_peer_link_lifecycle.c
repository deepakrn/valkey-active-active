/* Standalone unit test for aaKnownPeer, aaRetiredWriter, aaPeerLink lifecycle, and aa-cluster-peers seeding.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_peer_link_lifecycle.c -o /tmp/test_peer_link_lifecycle.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_peer_link_lifecycle.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_peer_link_lifecycle
 *   /tmp/test_peer_link_lifecycle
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
    sid.raw[15] = (uint8_t)(tag ^ 0x42);
    return sid;
}

static void reset_server(void) {
    static int config_initialized = 0;
    static char *default_cluster_peers = NULL;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        default_cluster_peers = server.aa_cluster_peers;
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_cluster_peers = default_cluster_peers;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
}

static void case_retired_writer_and_known_peers(void) {
    reset_server();
    assert(aaRegisterRetiredWriter(2, 1, 0xabcULL, 100, AA_RW_CAP_SOFT, 0) == C_OK);
    aaRetiredWriter *rw = aaFindRetiredWriter(2, 1, 0xabcULL);
    assert(rw != NULL && rw->retired_hlc == 100 && rw->self_owned == 0);
    rw->sweep_gen = 5;

    /* Promote self_owned 0 -> 1 resets sweep_gen; never downgrades 1 -> 0. */
    assert(aaRegisterRetiredWriter(2, 1, 0xabcULL, 100, AA_RW_CAP_SOFT, 1) == C_OK);
    assert(rw->self_owned == 1 && rw->sweep_gen == 0);
    rw->sweep_gen = 7;
    assert(aaRegisterRetiredWriter(2, 1, 0xabcULL, 50, AA_RW_CAP_SOFT, 0) == C_OK);
    assert(rw->self_owned == 1 && rw->retired_hlc == 100 && rw->sweep_gen == 7);

    /* Reject invalid region/tag. */
    assert(aaRegisterRetiredWriter(0, 1, 0x1ULL, 10, AA_RW_CAP_SOFT, 0) == C_ERR);
    assert(aaRegisterRetiredWriter(2, 1, 0, 10, AA_RW_CAP_SOFT, 0) == C_ERR);

    /* Known peer CRUD + self skip + retired lookup. */
    aaRegisterPeerMeta(&server.aa_shard_id, 1);
    assert(aaFindKnownPeer(&server.aa_shard_id) == NULL);
    aaShardId p2 = make_sid(2);
    aaRegisterPeerMeta(&p2, 2);
    aaKnownPeer *kp = aaFindKnownPeer(&p2);
    assert(kp != NULL && kp->deployment_id == 2 && kp->active_in_quorum == 1);
    assert(aaIsShardIdRetired(&p2) == 0);
    kp->retired = 1;
    assert(aaIsShardIdRetired(&p2) == 1);

    /* Backoff increases monotonically and stays bounded at <= 30000*1.25. */
    long long bo = 0;
    long long r1 = aaNextJitteredBackoff(&bo);
    long long r2 = aaNextJitteredBackoff(&bo);
    assert(r1 >= 500 && r2 >= 1000 && bo == 1000);

    aaFreeServerState();
    assert(server.aa_known_peers == NULL);
    assert(server.aa_retired_writers == NULL);
    printf("  PASS retired_writer_and_known_peers\n");
}

static void case_seed_peers_and_disconnect_cleanup(void) {
    reset_server();
    char *saved_cluster_peers = server.aa_cluster_peers;
    const char *peer_uuid = "22222222-2222-4222-8222-222222222222";
    char cfg[128];
    snprintf(cfg, sizeof(cfg), "127.0.0.1:6380:%s, bad-entry, 127.0.0.1:99999, 10.0.0.2:6381", peer_uuid);
    server.aa_cluster_peers = cfg;
    aaSeedClusterPeersConfig();
    server.aa_cluster_peers = saved_cluster_peers;

    assert(listLength(server.aa_peer_links) == 2);
    aaPeerLink *l1 = listNodeValue(listFirst(server.aa_peer_links));
    assert(strcmp(l1->host, "127.0.0.1") == 0 && l1->port == 6380 && l1->has_peer_uuid == 1);
    assert(l1->rdb_fd == -1 && l1->rdb_expected == -1);

    aaShardId sid;
    assert(aaShardIdFromStr(peer_uuid, strlen(peer_uuid), &sid) == C_OK);
    aaKnownPeer *kp = aaFindKnownPeer(&sid);
    assert(kp != NULL);

    /* Disconnect clears transient buffers and resets state without freeing peer_link. */
    l1->recv_buf = sdsnew("partial");
    l1->send_buf = sdsnew("queued");
    l1->send_off = 3;
    l1->state = AA_PEER_STATE_ONLINE;
    l1->pending_sync_ids = zcalloc(sizeof(aaShardId));
    l1->pending_sync_count = 1;
    aaSetLinkError(l1, kp, "boom");
    assert(strcmp(l1->last_error, "boom") == 0 && strcmp(kp->last_error, "boom") == 0);

    client c = {0};
    aaClientState aas = {0};
    aas.peer_link = l1;
    c.aa = &aas;
    aaPeerOnDisconnect(&c);
    assert(l1->state == AA_PEER_STATE_NONE && sdslen(l1->recv_buf) == 0 && sdslen(l1->send_buf) == 0);
    assert(l1->send_off == 0);

    aaFreeServerState();
    assert(server.aa_peer_links == NULL);
    printf("  PASS seed_peers_and_disconnect_cleanup\n");
}

static void case_seed_peers_ipv6_and_validation(void) {
    reset_server();
    char *saved_cluster_peers = server.aa_cluster_peers;
    const char *u6 = "33333333-3333-4333-8333-333333333333";
    char cfg[512];
    snprintf(cfg, sizeof(cfg),
             "[::1]:6380, [2001:db8::1]:6381:%s, [::1]:6380, [0:0:0:0:0:0:0:1]:6380, "
             "::1:6380, [bad]:6380, [::1]6380, [fe80::1%%eth0]:6380, [::1, "
             "127.0.0.1:6380:, 127.0.0.1:65536, 127.0.0.1:6380:not-a-uuid",
             u6);
    server.aa_cluster_peers = cfg;
    aaSeedClusterPeersConfig();
    server.aa_cluster_peers = saved_cluster_peers;

    assert(listLength(server.aa_peer_links) == 2);
    listNode *n1 = listFirst(server.aa_peer_links);
    listNode *n2 = listNextNode(n1);
    aaPeerLink *l1 = listNodeValue(n1);
    aaPeerLink *l2 = listNodeValue(n2);
    assert(strcmp(l1->host, "::1") == 0 && l1->port == 6380 && l1->has_peer_uuid == 0);
    assert(strcmp(l2->host, "2001:db8::1") == 0 && l2->port == 6381 && l2->has_peer_uuid == 1);

    aaFreeServerState();
    assert(server.aa_peer_links == NULL);
    printf("  PASS seed_peers_ipv6_and_validation\n");
}

int main(void) {
    case_retired_writer_and_known_peers();
    case_seed_peers_and_disconnect_cleanup();
    case_seed_peers_ipv6_and_validation();
    printf("PASS test_peer_link_lifecycle (3/3 cases)\n");
    return 0;
}
