/* Standalone ASan+UBSan+LSan unit test for Wave 4 Active-Active features.
 *
 * Covers:
 *   - NEW-S12: AA_OP_MULTI ("AAM1") encode/decode roundtrip & full rejection matrix
 *              (bad magic, flags, sub_count, >16MiB, truncation, overflow arg_len,
 *              trailing bytes, reserved, nested 0x09/0x06..0x08, crdt_id mismatch,
 *              sub_flags, sub_argc); Phase-1 0-mutation atomicity (corrupt RESTORE
 *              and corrupt CRDT_DELTA at sub-op 49/50); strict has_explicit_classify;
 *              Phase-2 C_ERR fail-closed abort; aaResizeBacklogRing() resetting
 *              multi_high_end_offset; aaCanEmitMultiBatch() unconnected pull link gate.
 *   - NEW-S13: aaParseStrictHexU64() edge cases, unknown future bit masking,
 *              AA_CAP_REQUIRED_MASK downgrade check.
 *   - NEW-S14: aaGetTlsCertExpirySeconds() (disabled -1, unset -1, min across
 *              server/alt/client certs, expired 0) & aaGetPausedIcrPeerCount().
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "server.h"
#include "cluster.h"
#include "aa.h"
#include "hlc.h"

extern void initServerConfig(void);
extern void createSharedObjects(void);
extern void ACLInit(void);
extern void moduleInitModulesSystem(void);
extern void populateCommandTable(void);

static int stub_has_explicit_classify_val = 1;
static int stub_classify_val = AA_DELTA_CLASS_MUTATION;
static int stub_remote_apply_rc = C_OK;
static int stub_remote_apply_calls = 0;
static uint8_t stub_last_op_type = 0;
static uint8_t stub_last_crdt_id = 0;

static int stub_has_explicit_classify(uint8_t crdt_type_id) {
    return (crdt_type_id == 1) ? stub_has_explicit_classify_val : 0;
}

static int stub_classify_delta(uint8_t crdt_type_id, const char *payload, size_t payload_len) {
    (void)crdt_type_id;
    if (!payload || payload_len == 0 || payload[0] == '!') return AA_DELTA_CLASS_INVALID;
    return stub_classify_val;
}

static int stub_remote_apply(struct client *icr_c,
                             const aaFrameHdrV4 *hdr,
                             struct serverObject **argv,
                             int argc,
                             uint64_t prev_hlc,
                             uint64_t val_hlc,
                             int is_maintenance) {
    (void)icr_c;
    (void)argv;
    (void)argc;
    (void)prev_hlc;
    (void)val_hlc;
    (void)is_maintenance;
    stub_remote_apply_calls++;
    stub_last_op_type = hdr->op_type;
    stub_last_crdt_id = AA_FRAME_GET_CRDT_TYPE(hdr->flags);
    return stub_remote_apply_rc;
}

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[15] = (uint8_t)(tag ^ 0x5a);
    return sid;
}

static void init_env(void) {
    static int inited = 0;
    aaFreeServerState();
    if (!inited) {
        initServerConfig();
        createSharedObjects();
        ACLInit();
        monotonicInit();
        moduleInitModulesSystem();
        server.replicas = listCreate();
        server.monitors = listCreate();
        inited = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_allow_insecure_plaintext = 1;
    server.cluster_enabled = 0;
    server.aa_max_hlc_borrow_ms = 0;
    server.aa_max_clock_skew_ms = AA_MAX_SKEW_MS_DEFAULT;
    server.aa_lww_fallback_on_collections = 1;
    server.aa_unsafe_nx_predicates = 1;
    server.aa_pull_pause_reasons = 0;
    server.aa_max_outbound_hold_bytes = 0;
    server.aa_outbound_hold_bytes = 0;
    server.tls_replication = 0;
    server.tls_server_cert_expire_time = 0;
    server.tls_server_alt_cert_expire_time = 0;
    server.tls_client_cert_expire_time = 0;
    server.unixtime = 1000000;
    if (server.db) {
        if (server.db[0]) {
            aaFreeDb(server.db[0]);
            emptyDbStructure(server.db, 0, 0, NULL);
            aaInitDb(server.db[0]);
        }
    } else {
        server.db = zcalloc(sizeof(serverDb *));
        server.db[0] = createDatabase(0);
        server.dbnum = 1;
    }
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    aa_hooks.has_explicit_classify = stub_has_explicit_classify;
    aa_hooks.on_classify_delta = stub_classify_delta;
    aa_hooks.on_remote_apply = stub_remote_apply;
    stub_has_explicit_classify_val = 1;
    stub_classify_val = AA_DELTA_CLASS_MUTATION;
    stub_remote_apply_rc = C_OK;
    stub_remote_apply_calls = 0;
    stub_last_op_type = 0;
    stub_last_crdt_id = 0;
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFF);
}

static void test_s12_multi_encode_decode_matrix(void) {
    init_env();
    aaMultiSubOp ops[4];
    memset(ops, 0, sizeof(ops));

    /* SET k1 v1 */
    ops[0].sub_op_type = AA_OP_LWW_BLIND;
    ops[0].sub_argc = 3;
    ops[0].sub_argv = zcalloc(3 * sizeof(robj *));
    ops[0].sub_argv[0] = createStringObject("SET", 3);
    ops[0].sub_argv[1] = createStringObject("k1", 2);
    ops[0].sub_argv[2] = createStringObject("v1", 2);

    /* DEL k2 */
    ops[1].sub_op_type = AA_OP_TOMBSTONE;
    ops[1].sub_argc = 2;
    ops[1].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[1].sub_argv[0] = createStringObject("DEL", 3);
    ops[1].sub_argv[1] = createStringObject("k2", 2);

    /* CRDT_DELTA k3 payload */
    ops[2].sub_op_type = AA_OP_CRDT_DELTA;
    ops[2].sub_crdt_type_id = 1;
    ops[2].sub_argc = 2;
    ops[2].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[2].sub_argv[0] = createStringObject("k3", 2);
    ops[2].sub_argv[1] = createStringObject("delta_ok", 8);

    /* CRDT_STATE k4 state_payload with val_hlc */
    ops[3].sub_op_type = AA_OP_CRDT_STATE;
    ops[3].sub_crdt_type_id = 1;
    ops[3].sub_flags = AA_FLAG_HAS_VAL_HLC;
    ops[3].sub_val_hlc = 123456789ULL;
    ops[3].sub_argc = 2;
    ops[3].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[3].sub_argv[0] = createStringObject("k4", 2);
    ops[3].sub_argv[1] = createStringObject("state_ok", 8);

    sds payload = NULL;
    assert(aaMultiEncode(ops, 4, &payload) == C_OK);
    assert(payload != NULL);

    aaMultiSubOp *dec = NULL;
    size_t dcnt = 0;
    assert(aaMultiDecodeAndValidate(payload, sdslen(payload), &dec, &dcnt) == C_OK);
    assert(dcnt == 4);
    assert(dec[0].sub_op_type == AA_OP_LWW_BLIND && dec[0].sub_argc == 3);
    assert(strcmp(objectGetVal(dec[0].sub_argv[2]), "v1") == 0);
    assert(dec[1].sub_op_type == AA_OP_TOMBSTONE);
    assert(dec[2].sub_op_type == AA_OP_CRDT_DELTA && dec[2].sub_crdt_type_id == 1);
    assert(dec[3].sub_op_type == AA_OP_CRDT_STATE && (dec[3].sub_flags & AA_FLAG_HAS_VAL_HLC) && dec[3].sub_val_hlc == 123456789ULL);
    aaMultiFreeSubOps(dec, dcnt);

    /* Bad magic */
    sds bad = sdsdup(payload);
    bad[0] ^= 0xFF;
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* Non-zero header flags */
    bad = sdsdup(payload);
    put_le32((uint8_t *)bad + 8, 1);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* sub_count == 0 and sub_count == 4097 */
    bad = sdsdup(payload);
    put_le32((uint8_t *)bad + 4, 0);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    put_le32((uint8_t *)bad + 4, AA_MULTI_MAX_SUBOPS + 1);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* Trailing byte */
    bad = sdsdup(payload);
    bad = sdscatlen(bad, "X", 1);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* Truncated */
    assert(aaMultiDecodeAndValidate(payload, sdslen(payload) - 1, &dec, &dcnt) == C_ERR);
    assert(aaMultiDecodeAndValidate(payload, 8, &dec, &dcnt) == C_ERR);

    /* Nested AA_OP_MULTI (0x09) and control opcodes (0x06..0x08) */
    uint8_t bad_ops[] = {AA_OP_DB_EPOCH, AA_OP_ORIGIN_LINEAGE, AA_OP_STREAM_RETIRE, AA_OP_MULTI};
    for (size_t i = 0; i < sizeof(bad_ops); i++) {
        bad = sdsdup(payload);
        bad[AA_MULTI_HDR_BYTES] = (char)bad_ops[i];
        assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
        sdsfree(bad);
    }

    /* Non-zero reserved bytes in sub-op header */
    bad = sdsdup(payload);
    put_le16((uint8_t *)bad + AA_MULTI_HDR_BYTES + 14, 1);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* crdt_id != 0 on LWW_BLIND */
    bad = sdsdup(payload);
    bad[AA_MULTI_HDR_BYTES + 1] = 2;
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* non-zero val_hlc without AA_FLAG_HAS_VAL_HLC */
    bad = sdsdup(payload);
    put_le64((uint8_t *)bad + AA_MULTI_HDR_BYTES + 4, 42);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* Overflow arg_len = 0xFFFFFFFF */
    bad = sdsdup(payload);
    put_le32((uint8_t *)bad + AA_MULTI_HDR_BYTES + AA_MULTI_SUBOP_HDR_BYTES, 0xFFFFFFFFU);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* sub_argc == 0 and sub_argc == 17 */
    bad = sdsdup(payload);
    put_le16((uint8_t *)bad + AA_MULTI_HDR_BYTES + 12, 0);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    put_le16((uint8_t *)bad + AA_MULTI_HDR_BYTES + 12, AA_MULTI_MAX_SUB_ARGC + 1);
    assert(aaMultiDecodeAndValidate(bad, sdslen(bad), &dec, &dcnt) == C_ERR);
    sdsfree(bad);

    /* Payload > 16 MiB */
    assert(aaMultiDecodeAndValidate(payload, (size_t)AA_MULTI_MAX_BYTES + 1, &dec, &dcnt) == C_ERR);

    sdsfree(payload);
    for (int i = 0; i < 4; i++) {
        for (uint16_t j = 0; j < ops[i].sub_argc; j++) decrRefCount(ops[i].sub_argv[j]);
        zfree(ops[i].sub_argv);
    }
    printf("PASS test_s12_multi_encode_decode_matrix\n");
}

static void invoke_aaframe_multi(sds payload, uint64_t hlc, int is_icr_peer, int *out_closed, sds *out_err) {
    aaShardId src = make_sid(2);
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = AA_OP_MULTI;
    hdr.deployment_id = 2;
    hdr.dbid = 0;
    hdr.hlc = hlc;
    hdr.shard_id_kind = src.kind;
    memcpy(hdr.shard_id_raw, src.raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(hdr.origin_replid, "2222222222222222222222222222222222222222", AA_REPLID_SIZE);
    hdr.origin_offset = 100;
    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&hdr, enc_hdr);

    client c;
    memset(&c, 0, sizeof(c));
    c.id = 42;
    c.db = server.db[0];
    c.argc = 3;
    c.argv = zcalloc(3 * sizeof(robj *));
    c.argv[0] = createStringObject("AAFRAME", 7);
    c.argv[1] = createStringObject((const char *)enc_hdr, sizeof(enc_hdr));
    c.argv[2] = createStringObject(payload, sdslen(payload));
    c.reply = listCreate();
    c.bufpos = 0;
    if (is_icr_peer) {
        c.flag.icr_peer = 1;
        c.flag.reply_off = 1;
        aaClientState *aas = aaEnsureClientState(&c);
        aas->peer_shard_id = src;
        aas->peer_deployment_id = 2;
        aas->has_peer_uuid = 1;
        aas->peer_link = zcalloc(sizeof(aaPeerLink));
        aas->peer_link->host = sdsnew("127.0.0.1");
        aas->peer_link->port = 6379;
        aas->peer_link->rdb_fd = -1;
        server.clients_to_close = listCreate();
    } else {
        c.id = CLIENT_ID_AOF; /* Avoid auth check? Actually use primary w/ HA flag for admin test. */
    }
    if (!is_icr_peer) {
        c.id = 99;
        c.flag.icr_peer = 1;
        c.flag.reply_off = 1;
        aaClientState *aas = aaEnsureClientState(&c);
        aas->peer_shard_id = src;
        aas->peer_deployment_id = 2;
        aas->has_peer_uuid = 1;
        aas->peer_link = zcalloc(sizeof(aaPeerLink));
        aas->peer_link->host = sdsnew("127.0.0.1");
        aas->peer_link->port = 6379;
        aas->peer_link->rdb_fd = -1;
        if (!server.clients_to_close) server.clients_to_close = listCreate();
    }

    aaframeCommand(&c);
    if (out_closed) *out_closed = c.flag.close_asap ? 1 : 0;
    if (out_err) {
        *out_err = (c.aa && c.aa->peer_link && c.aa->peer_link->last_error)
                       ? sdsdup(c.aa->peer_link->last_error)
                       : NULL;
    }

    if (server.clients_to_close) {
        listRelease(server.clients_to_close);
        server.clients_to_close = NULL;
    }
    if (c.aa && c.aa->peer_link) {
        aaPeerLink *pl = c.aa->peer_link;
        c.aa->peer_link = NULL;
        aaFreePeerLink(pl);
    }
    aaFreeClientState(&c);
    listRelease(c.reply);
    for (int i = 0; i < 3; i++) decrRefCount(c.argv[i]);
    zfree(c.argv);
}

static void test_s12_phase1_zero_mutation_and_phase2_fail_closed(void) {
    init_env();
    aaMultiSubOp ops[50];
    memset(ops, 0, sizeof(ops));
    for (int i = 0; i < 50; i++) {
        char kbuf[32];
        snprintf(kbuf, sizeof(kbuf), "p1:%d", i);
        if (i == 48) {
            /* Corrupt RESTORE payload at sub-op 49/50 */
            ops[i].sub_op_type = AA_OP_LWW_BLIND;
            ops[i].sub_argc = 6;
            ops[i].sub_argv = zcalloc(6 * sizeof(robj *));
            ops[i].sub_argv[0] = createStringObject("RESTORE", 7);
            ops[i].sub_argv[1] = createStringObject(kbuf, strlen(kbuf));
            ops[i].sub_argv[2] = createStringObject("0", 1);
            ops[i].sub_argv[3] = createStringObject("corrupt_dump", 12);
            ops[i].sub_argv[4] = createStringObject("REPLACE", 7);
            ops[i].sub_argv[5] = createStringObject("ABSTTL", 6);
        } else {
            ops[i].sub_op_type = AA_OP_LWW_BLIND;
            ops[i].sub_argc = 3;
            ops[i].sub_argv = zcalloc(3 * sizeof(robj *));
            ops[i].sub_argv[0] = createStringObject("SET", 3);
            ops[i].sub_argv[1] = createStringObject(kbuf, strlen(kbuf));
            ops[i].sub_argv[2] = createStringObject("val", 3);
        }
    }
    sds p1 = NULL;
    sds err = NULL;
    assert(aaMultiEncode(ops, 50, &p1) == C_OK);
    int closed = 0;
    invoke_aaframe_multi(p1, ((uint64_t)mstime() << 16) | 1ULL, 1, &closed, &err);
    assert(closed == 1);
    assert(err && strstr(err, "RESTORE") != NULL);
    sdsfree(err);
    assert(dbSize(server.db[0]) == 0);
    sdsfree(p1);

    /* Corrupt CRDT_DELTA at sub-op 49/50 -> 0 keys mutated */
    for (uint16_t j = 0; j < ops[48].sub_argc; j++) decrRefCount(ops[48].sub_argv[j]);
    zfree(ops[48].sub_argv);
    ops[48].sub_op_type = AA_OP_CRDT_DELTA;
    ops[48].sub_crdt_type_id = 1;
    ops[48].sub_argc = 2;
    ops[48].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[48].sub_argv[0] = createStringObject("p1:48", 5);
    ops[48].sub_argv[1] = createStringObject("!bad", 4);
    assert(aaMultiEncode(ops, 50, &p1) == C_OK);
    closed = 0;
    invoke_aaframe_multi(p1, ((uint64_t)mstime() << 16) | 2ULL, 1, &closed, &err);
    assert(closed == 1);
    assert(err && strstr(err, "classify_delta") != NULL);
    sdsfree(err);
    assert(dbSize(server.db[0]) == 0);
    sdsfree(p1);

    /* classify_delta == NULL rejected from AA_OP_MULTI */
    for (uint16_t j = 0; j < ops[48].sub_argc; j++) decrRefCount(ops[48].sub_argv[j]);
    zfree(ops[48].sub_argv);
    ops[48].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[48].sub_argv[0] = createStringObject("p1:48", 5);
    ops[48].sub_argv[1] = createStringObject("ok", 2);
    assert(aaMultiEncode(ops, 50, &p1) == C_OK);
    stub_has_explicit_classify_val = 0;
    closed = 0;
    invoke_aaframe_multi(p1, ((uint64_t)mstime() << 16) | 3ULL, 1, &closed, &err);
    assert(closed == 1);
    assert(err && strstr(err, "explicit classify_delta") != NULL);
    sdsfree(err);
    assert(dbSize(server.db[0]) == 0);

    /* Valid classify + Phase-2 C_ERR -> fail-closed & synthesized sub_hdr verified */
    stub_has_explicit_classify_val = 1;
    stub_remote_apply_rc = C_ERR;
    uint64_t prev_fail = server.aa_crdt_apply_fail_total;
    closed = 0;
    invoke_aaframe_multi(p1, ((uint64_t)mstime() << 16) | 4ULL, 1, &closed, &err);
    assert(closed == 1);
    assert(err && strstr(err, "Phase-2 apply failed") != NULL);
    sdsfree(err);
    assert(stub_remote_apply_calls == 1);
    assert(stub_last_op_type == AA_OP_CRDT_DELTA);
    assert(stub_last_crdt_id == 1);
    assert(server.aa_crdt_apply_fail_total == prev_fail + 1);

    sdsfree(p1);
    for (int i = 0; i < 50; i++) {
        for (uint16_t j = 0; j < ops[i].sub_argc; j++) decrRefCount(ops[i].sub_argv[j]);
        zfree(ops[i].sub_argv);
    }
    printf("PASS test_s12_phase1_zero_mutation_and_phase2_fail_closed\n");
}

static void test_s12_backlog_resize_and_emit_gate(void) {
    init_env();
    aaShardId sid = make_sid(1);
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(&sid, 1);
    aaResizeBacklogRing(b, 4096);
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = AA_OP_MULTI;
    hdr.deployment_id = 1;
    hdr.shard_id_kind = sid.kind;
    memcpy(hdr.shard_id_raw, sid.raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(hdr.origin_replid, "1111111111111111111111111111111111111111", AA_REPLID_SIZE);
    robj *p = createStringObject("dummy", 5);
    robj *sub[1] = {p};
    sds f = aaBuildFrameRespV4(&hdr, 0, 0, NULL, 0, sub, 1);
    decrRefCount(p);

    aaBacklogAppendEx(&sid, 1, f, sdslen(f), 100, sdslen(f), "1111111111111111111111111111111111111111", 1, NULL, 0);
    assert(b->multi_high_end_offset == sdslen(f));

    /* Shrinking below frame size drops it and clears multi_high_end_offset */
    aaResizeBacklogRing(b, 64);
    assert(b->multi_high_end_offset == 0);

    /* Shrinking to 0 also clears multi_high_end_offset */
    aaResizeBacklogRing(b, 4096);
    aaBacklogAppendEx(&sid, 1, f, sdslen(f), 200, b->end_offset + sdslen(f), "1111111111111111111111111111111111111111", 1, NULL, 0);
    assert(b->multi_high_end_offset > 0);
    aaResizeBacklogRing(b, 0);
    assert(b->multi_high_end_offset == 0);
    sdsfree(f);

    /* Unconnected non-retired pull link gates aaCanEmitMultiBatch() to 0 */
    client c;
    memset(&c, 0, sizeof(c));
    multiState ms;
    memset(&ms, 0, sizeof(ms));
    multiCmd mc;
    memset(&mc, 0, sizeof(mc));
    mc.cmd = lookupCommandByCString("SET");
    mc.argc = 3;
    robj *sargs[3] = {createStringObject("SET", 3), createStringObject("a", 1), createStringObject("1", 1)};
    mc.argv = sargs;
    ms.commands = &mc;
    ms.count = 1;
    c.mstate = &ms;
    assert(aaCanEmitMultiBatch(&c) == 1);

    aaPeerLink *pl = zcalloc(sizeof(aaPeerLink));
    pl->host = sdsnew("127.0.0.1");
    pl->port = 9999;
    pl->rdb_fd = -1;
    listAddNodeTail(server.aa_peer_links, pl);
    assert(aaCanEmitMultiBatch(&c) == 0);
    pl->has_caps_negotiated = 1;
    pl->negotiated_caps = AA_CAP_BASE;
    assert(aaCanEmitMultiBatch(&c) == 0);
    pl->negotiated_caps = AA_CAP_BASE | AA_CAP_MULTI;
    assert(aaCanEmitMultiBatch(&c) == 1);

    for (int i = 0; i < 3; i++) decrRefCount(sargs[i]);
    printf("PASS test_s12_backlog_resize_and_emit_gate\n");
}

static void test_s13_caps_hex_and_downgrade(void) {
    uint64_t v = 0;
    assert(aaParseStrictHexU64("1", 1, &v) && v == 1);
    assert(aaParseStrictHexU64("3", 1, &v) && v == 3);
    assert(aaParseStrictHexU64("deadbeef", 8, &v) && v == 0xdeadbeefULL);
    assert(aaParseStrictHexU64("ffffffffffffffff", 16, &v) && v == UINT64_MAX);
    assert(!aaParseStrictHexU64("", 0, &v));
    assert(!aaParseStrictHexU64("0x3", 3, &v));
    assert(!aaParseStrictHexU64("-1", 2, &v));
    assert(!aaParseStrictHexU64(" 3", 2, &v));
    assert(!aaParseStrictHexU64("1234567890abcdef0", 17, &v));
    assert(!aaParseStrictHexU64("zz", 2, &v));
    assert((0x1003ULL & AA_CAP_LOCAL_MASK) == (AA_CAP_BASE | AA_CAP_MULTI));
    assert((0x2ULL & AA_CAP_REQUIRED_MASK) != AA_CAP_REQUIRED_MASK);
    printf("PASS test_s13_caps_hex_and_downgrade\n");
}

static void test_s14_tls_expiry_and_paused_count(void) {
    init_env();
    server.unixtime = 1000;
    server.tls_replication = 0;
    server.tls_server_cert_expire_time = 2000;
    assert(aaGetTlsCertExpirySeconds() == -1);

    server.tls_replication = 1;
    server.tls_server_cert_expire_time = 0;
    server.tls_server_alt_cert_expire_time = 0;
    server.tls_client_cert_expire_time = 0;
    assert(aaGetTlsCertExpirySeconds() == -1);

    server.tls_server_cert_expire_time = 5000;
    server.tls_server_alt_cert_expire_time = 4000;
    server.tls_client_cert_expire_time = 1500;
    assert(aaGetTlsCertExpirySeconds() == 500);

    server.tls_client_cert_expire_time = 900;
    assert(aaGetTlsCertExpirySeconds() == 0);

    aaPeerLink *pl = zcalloc(sizeof(aaPeerLink));
    pl->host = sdsnew("127.0.0.1");
    pl->port = 9998;
    pl->rdb_fd = -1;
    pl->state = AA_PEER_STATE_ONLINE;
    listAddNodeTail(server.aa_peer_links, pl);
    assert(aaGetPausedIcrPeerCount() == 0);
    server.aa_pull_pause_reasons = AA_PULL_PAUSE_OOM;
    assert(aaGetPausedIcrPeerCount() == 1);
    server.aa_pull_pause_reasons = 0;
    printf("PASS test_s14_tls_expiry_and_paused_count\n");
}

int main(void) {
    test_s12_multi_encode_decode_matrix();
    test_s12_phase1_zero_mutation_and_phase2_fail_closed();
    test_s12_backlog_resize_and_emit_gate();
    test_s13_caps_hex_and_downgrade();
    test_s14_tls_expiry_and_paused_count();
    aaFreeServerState();
    if (server.replicas) { listRelease(server.replicas); server.replicas = NULL; }
    if (server.monitors) { listRelease(server.monitors); server.monitors = NULL; }
    if (server.db && server.db[0]) {
        serverDb *db = server.db[0];
        aaFreeDb(db);
        kvstoreRelease(db->keys);
        kvstoreRelease(db->expires);
        kvstoreRelease(db->keys_with_volatile_items);
        dictRelease(db->blocking_keys);
        dictRelease(db->blocking_keys_unblock_on_nokey);
        dictRelease(db->ready_keys);
        dictRelease(db->watched_keys);
        if (db->uncommitted_keys) hashtableRelease(db->uncommitted_keys);
        zfree(db);
        zfree(server.db);
        server.db = NULL;
        server.dbnum = 0;
    }
    printf("ALL WAVE 4 UNIT TESTS PASSED (5/5)\n");
    return 0;
}
