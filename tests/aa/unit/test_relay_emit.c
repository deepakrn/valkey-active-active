/* Standalone unit test for outbound relay fan-out, seen_mask, overflow trailers, and aaEmitFrame.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_relay_emit.c -o /tmp/test_relay_emit.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_relay_emit.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_relay_emit
 *   /tmp/test_relay_emit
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
    sid.raw[15] = (uint8_t)(tag ^ 0x6f);
    return sid;
}

static void init_peer_client(client *c, aaClientState *aas, connection *dummy_conn, uint8_t sid_tag, uint16_t reg) {
    memset(c, 0, sizeof(*c));
    memset(aas, 0, sizeof(*aas));
    memset(dummy_conn, 0, sizeof(*dummy_conn));
    c->conn = dummy_conn;
    c->flag.script = 1; /* Write directly into c->buf without installing socket handlers. */
    c->buf = zmalloc(PROTO_REPLY_CHUNK_BYTES);
    c->buf_usable_size = PROTO_REPLY_CHUNK_BYTES;
    c->reply = listCreate();
    c->deferred_reply_bytes = ULLONG_MAX;
    aas->peer_shard_id = make_sid(sid_tag);
    aas->peer_deployment_id = reg;
    aas->has_peer_uuid = 1;
    c->aa = aas;
}

static void free_peer_client(client *c) {
    if (c->reply) listRelease(c->reply);
    zfree(c->buf);
    c->reply = NULL;
    c->buf = NULL;
    c->aa = NULL;
}

static void reset_server(uint16_t self_reg) {
    static int config_initialized = 0;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = self_reg;
    server.aa_origin_backlog_size = 4096;
    server.aa_max_total_backlog_bytes = 65536;
    server.aof_state = AOF_OFF;
    server.cluster_enabled = 0;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    memset(server.replid, 'e', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
    server.aa_failover_epoch = 2;
}

static void case_emit_and_fanout_seen_mask(void) {
    reset_server(1);
    client p2, p3;
    aaClientState a2, a3;
    connection c2, c3;
    init_peer_client(&p2, &a2, &c2, 2, 2);
    init_peer_client(&p3, &a3, &c3, 3, 3);
    listAddNodeTail(server.aa_outbound_peers, &p2);
    listAddNodeTail(server.aa_outbound_peers, &p3);

    robj *sub[3];
    sub[0] = createRawStringObject("SET", 3);
    sub[1] = createRawStringObject("rk", 2);
    sub[2] = createRawStringObject("rv", 2);
    assert(aaEmitFrame(AA_OP_LWW_BLIND, 0, 0, 9001, 1, &server.aa_shard_id, 0, 0, 0, sub, 3) == C_OK);
    for (int i = 0; i < 3; i++) decrRefCount(sub[i]);

    assert(server.aa_frames_sent_total == 2);
    aaOriginBacklog *sb = aaFindOriginBacklog(&server.aa_shard_id);
    assert(sb != NULL && sb->end_offset > 0);
    aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
    assert(sv != NULL && sv->offset == sb->end_offset && sv->durable_offset == sb->end_offset);

    aaFrameHdrV4 h2 = {0}, h3 = {0};
    assert(aaExtractHdrFromRawFrame(p2.buf, p2.bufpos, NULL, &h2) == 1);
    assert(aaExtractHdrFromRawFrame(p3.buf, p3.bufpos, NULL, &h3) == 1);
    assert(h2.origin_offset == sb->end_offset && h3.origin_offset == sb->end_offset);
    /* Self bit (1) set; recipient bits are not pre-stamped so healthy triangles can relay immediately. */
    assert((h2.seen_mask & AA_DEPLOYMENT_MASK_BIT(1)) != 0);
    assert((h2.seen_mask & AA_DEPLOYMENT_MASK_BIT(2)) == 0);
    assert((h2.seen_mask & AA_DEPLOYMENT_MASK_BIT(3)) == 0);
    assert((h3.seen_mask & AA_DEPLOYMENT_MASK_BIT(1)) != 0);
    assert((h3.seen_mask & AA_DEPLOYMENT_MASK_BIT(3)) == 0);
    assert((h3.seen_mask & AA_DEPLOYMENT_MASK_BIT(2)) == 0);

    free_peer_client(&p2);
    free_peer_client(&p3);
    aaFreeServerState();
    printf("  PASS emit_and_fanout_seen_mask\n");
}

static void case_overflow_sibling_replay_and_cap(void) {
    reset_server(65);
    client sib, f66, f67;
    aaClientState asib, a66, a67;
    connection csib, c66, c67;
    init_peer_client(&sib, &asib, &csib, 10, 65);
    init_peer_client(&f66, &a66, &c66, 11, 66);
    init_peer_client(&f67, &a67, &c67, 12, 67);
    listAddNodeTail(server.aa_outbound_peers, &sib);
    listAddNodeTail(server.aa_outbound_peers, &f66);
    listAddNodeTail(server.aa_outbound_peers, &f67);

    robj *sub[3];
    sub[0] = createRawStringObject("SET", 3);
    sub[1] = createRawStringObject("ok", 2);
    sub[2] = createRawStringObject("ov", 2);
    assert(aaEmitFrame(AA_OP_LWW_BLIND, 0, 0, 9100, 65, &server.aa_shard_id, 0, 0, 0, sub, 3) == C_OK);
    for (int i = 0; i < 3; i++) decrRefCount(sub[i]);

    aaOriginBacklog *sb = aaFindOriginBacklog(&server.aa_shard_id);
    aaFrameHdrV4 hs = {0}, h66 = {0};
    assert(aaExtractHdrFromRawFrame(sib.buf, sib.bufpos, NULL, &hs) == 1);
    assert(aaExtractHdrFromRawFrame(f66.buf, f66.bufpos, NULL, &h66) == 1);
    /* Same-region sibling gets canonical bytes without overflow trailer; foreign peer gets [65]. */
    assert((hs.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) == 0);
    assert((h66.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);
    assert(h66.origin_offset == sb->end_offset);

    /* Backlog replay skips already-seen peer 65 and replays to peer 67 with overflow trailer. */
    aaShardId origin68 = make_sid(68);
    char raw_frame[256];
    aaFrameHdrV4 fh = {0};
    fh.ver = AA_FRAME_HDR_VERSION_V4;
    fh.op_type = AA_OP_LWW_BLIND;
    fh.deployment_id = 68;
    fh.hlc = 9200;
    fh.failover_epoch = 1;
    fh.origin_offset = 1;
    fh.shard_id_kind = AA_SHARD_ID_UUID4;
    memcpy(fh.shard_id_raw, origin68.raw, sizeof(origin68.raw));
    memset(fh.origin_replid, 'f', AA_REPLID_SIZE);
    robj *rsub[3] = {
        createRawStringObject("SET", 3),
        createRawStringObject("bk", 2),
        createRawStringObject("bv", 2),
    };
    sds f_sds = aaBuildFrameRespV4(&fh, 0, 0, NULL, 0, rsub, 3);
    for (int i = 0; i < 3; i++) decrRefCount(rsub[i]);
    assert(sdslen(f_sds) < sizeof(raw_frame));
    size_t raw_len = sdslen(f_sds);
    memcpy(raw_frame, f_sds, raw_len);
    uint16_t side_ov[1] = {66};
    aaBacklogAppendEx(&origin68, 68, raw_frame, raw_len, 9200, 0, NULL, 0, side_ov, 1);
    aaOriginBacklog *ob = aaFindOriginBacklog(&origin68);
    sdsfree(f_sds);

    f66.bufpos = 0;
    f67.bufpos = 0;
    assert(aaBacklogReplayOtherUnseen(ob, &f66, NULL, 66, ob->end_offset) == C_OK);
    assert(f66.bufpos == 0); /* suppressed by side_ov=[66] */
    assert(aaBacklogReplayOtherUnseen(ob, &f67, NULL, 67, ob->end_offset) == C_OK);
    assert(f67.bufpos > 0);
    aaFrameHdrV4 h67 = {0};
    assert(aaExtractHdrFromRawFrame(f67.buf, f67.bufpos, NULL, &h67) == 1);
    assert((h67.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);

    /* 64 distinct >=65 regions + self=65 auto-upgrades to canonical 8,192 B bitmap trailer. */
    uint16_t full[AA_MAX_DEPLOYMENT_OVERFLOW];
    for (size_t i = 0; i < AA_MAX_DEPLOYMENT_OVERFLOW; i++) full[i] = (uint16_t)(100 + i);
    f66.flag.close_asap = 1;
    f67.bufpos = 0;
    aaSendSingleFrameToPeers(raw_frame, raw_len, 0, full, AA_MAX_DEPLOYMENT_OVERFLOW);
    assert(server.aa_overflow_drop_total == 0);
    assert(f67.flag.close_after_reply == 0);
    assert(f67.bufpos > AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
    aaFrameHdrV4 hbmp = {0};
    assert(aaExtractHdrFromRawFrame(f67.buf, f67.bufpos, NULL, &hbmp) == 1);
    assert((hbmp.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);
    assert(memmem(f67.buf, f67.bufpos, "$8192\r\n", 7) != NULL);

    free_peer_client(&sib);
    free_peer_client(&f66);
    free_peer_client(&f67);
    aaFreeServerState();
    printf("  PASS overflow_sibling_replay_and_cap\n");
}

int main(void) {
    case_emit_and_fanout_seen_mask();
    case_overflow_sibling_replay_and_cap();
    printf("PASS test_relay_emit (2/2 cases)\n");
    return 0;
}
