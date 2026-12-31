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

static void invoke_aaframe_multi_ex(sds payload, uint64_t hlc, uint16_t flags, uint64_t origin_offset, int is_icr_peer, int *out_closed, sds *out_err) {
    aaShardId src = make_sid(2);
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = AA_OP_MULTI;
    hdr.deployment_id = 2;
    hdr.dbid = 0;
    hdr.flags = flags;
    hdr.hlc = hlc;
    hdr.shard_id_kind = src.kind;
    memcpy(hdr.shard_id_raw, src.raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(hdr.origin_replid, "2222222222222222222222222222222222222222", AA_REPLID_SIZE);
    hdr.origin_offset = origin_offset;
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

static void invoke_aaframe_multi(sds payload, uint64_t hlc, int is_icr_peer, int *out_closed, sds *out_err) {
    static uint64_t next_off = 100;
    invoke_aaframe_multi_ex(payload, hlc, 0, next_off++, is_icr_peer, out_closed, out_err);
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

    /* FM-W4-N1: Normal ring wrap clears multi_high_end_offset once start_offset passes it */
    aaResizeBacklogRing(b, 512);
    aaBacklogAppendEx(&sid, 1, f, sdslen(f), 300, b->end_offset + sdslen(f), "1111111111111111111111111111111111111111", 1, NULL, 0);
    assert(b->multi_high_end_offset > 0);
    aaFrameHdrV4 shdr;
    memset(&shdr, 0, sizeof(shdr));
    shdr.ver = AA_FRAME_HDR_VERSION_V4;
    shdr.op_type = AA_OP_LWW_BLIND;
    shdr.deployment_id = 1;
    shdr.shard_id_kind = sid.kind;
    memcpy(shdr.shard_id_raw, sid.raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(shdr.origin_replid, "1111111111111111111111111111111111111111", AA_REPLID_SIZE);
    robj *sp = createStringObject("z", 1);
    robj *ssub[1] = {sp};
    sds sf = aaBuildFrameRespV4(&shdr, 0, 0, NULL, 0, ssub, 1);
    decrRefCount(sp);
    for (int i = 0; i < 8; i++) {
        aaBacklogAppendEx(&sid, 1, sf, sdslen(sf), 301 + (uint64_t)i, b->end_offset + sdslen(sf),
                          "1111111111111111111111111111111111111111", 1, NULL, 0);
    }
    assert(b->multi_high_end_offset == 0);
    sdsfree(sf);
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

static void add_batch_set(client *c, const char *k, const char *v) {
    robj *ko = createStringObject(k, strlen(k));
    robj *vo = createStringObject(v, strlen(v));
    aaClientState *aas = c->aa;
    if (aas->multi_batch_count >= aas->multi_batch_cap) {
        size_t ncap = aas->multi_batch_cap ? (aas->multi_batch_cap * 2) : 8;
        aas->multi_batch = zrealloc(aas->multi_batch, ncap * sizeof(*aas->multi_batch));
        aas->multi_batch_cap = ncap;
    }
    aaMultiSubOp *dst = &aas->multi_batch[aas->multi_batch_count++];
    memset(dst, 0, sizeof(*dst));
    dst->sub_op_type = AA_OP_LWW_BLIND;
    dst->sub_argc = 3;
    dst->sub_argv = zmalloc(3 * sizeof(robj *));
    dst->sub_argv[0] = createStringObject("SET", 3);
    dst->sub_argv[1] = ko;
    dst->sub_argv[2] = vo;
}

static void test_s12_flush_fallback_no_silent_drop(void) {
    init_env();
    memset(server.replid, '1', CONFIG_RUN_ID_SIZE);
    server.replid[CONFIG_RUN_ID_SIZE] = '\0';
    server.aa_origin_backlog_size = 32ULL * 1024 * 1024;
    server.aa_max_total_backlog_bytes = 64ULL * 1024 * 1024;
    aaShardId sid = make_sid(1);
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(&sid, 1);
    aaResizeBacklogRing(b, 32ULL * 1024 * 1024);

    /* (a) >16 MiB post-EXEC growth causes aaMultiEncode() == C_ERR -> per-key LWW fallback */
    size_t big_sz = 9ULL * 1024 * 1024;
    sds big1 = sdsnewlen(NULL, big_sz);
    sds big2 = sdsnewlen(NULL, big_sz);
    memset(big1, 'A', big_sz);
    memset(big2, 'B', big_sz);
    robj *bk1 = createStringObject("big1", 4);
    robj *bv1 = createObject(OBJ_STRING, big1);
    dbAdd(server.db[0], bk1, &bv1);
    decrRefCount(bk1);
    robj *bk2 = createStringObject("big2", 4);
    robj *bv2 = createObject(OBJ_STRING, big2);
    dbAdd(server.db[0], bk2, &bv2);
    decrRefCount(bk2);

    client c;
    memset(&c, 0, sizeof(c));
    c.db = server.db[0];
    aaMultiBeginClientBatch(&c);
    c.aa->multi_batch_hlc = ((uint64_t)mstime() << 16) | 10ULL;
    add_batch_set(&c, "big1", "x");
    add_batch_set(&c, "big2", "y");
    aaMultiFlushClientBatch(&c);

    assert(b->end_offset > 18ULL * 1024 * 1024);
    assert(b->multi_high_end_offset == 0);
    assert(b->bound_count == 2);
    aaFrameHdrV4 h0;
    assert(aaExtractHdrFromRawFrame(b->buf, (size_t)b->bounds[0], NULL, &h0));
    assert(h0.op_type == AA_OP_LWW_BLIND);

    /* (b) multi_batch_overflowed = 1 triggers per-key LWW fallback even for small batch */
    uint64_t prev_end = b->end_offset;
    size_t prev_bounds = b->bound_count;
    robj *ok1 = createStringObject("ov1", 3), *ov1 = createStringObject("1", 1);
    dbAdd(server.db[0], ok1, &ov1);
    decrRefCount(ok1);
    robj *ok2 = createStringObject("ov2", 3), *ov2 = createStringObject("2", 1);
    dbAdd(server.db[0], ok2, &ov2);
    decrRefCount(ok2);

    aaMultiBeginClientBatch(&c);
    c.aa->multi_batch_hlc = ((uint64_t)mstime() << 16) | 11ULL;
    c.aa->multi_batch_overflowed = 1;
    add_batch_set(&c, "ov1", "1");
    add_batch_set(&c, "ov2", "2");
    aaMultiFlushClientBatch(&c);

    assert(b->end_offset > prev_end);
    assert(b->multi_high_end_offset == 0);
    assert(b->bound_count == prev_bounds + 2);
    assert(c.aa->multi_batch_overflowed == 0);
    aaFreeClientState(&c);
    printf("PASS test_s12_flush_fallback_no_silent_drop\n");
}

static void test_s12_closed_writer_mixed_batch(void) {
    init_env();
    memset(server.replid, '1', CONFIG_RUN_ID_SIZE);
    server.replid[CONFIG_RUN_ID_SIZE] = '\0';
    server.aa_peer_eject_timeout_ms = 0;
    server.aa_clock.last_hlc = 500;
    aaShardId self = make_sid(1);
    aaShardId peer3 = make_sid(3);
    aaOriginOffset *vself = aaGetOrCreateVRepl(&self, 1);
    memcpy(vself->origin_replid, server.replid, AA_REPLID_SIZE + 1);
    vself->epoch = 0;
    vself->offset = 10;
    vself->durable_offset = 10;
    vself->last_applied_hlc = 500;
    vself->last_contig_hlc = 500;
    vself->last_contig_durable_hlc = 500;

    aaOriginOffset *vp3 = aaGetOrCreateVRepl(&peer3, 3);
    memset(vp3->origin_replid, '3', CONFIG_RUN_ID_SIZE);
    vp3->origin_replid[CONFIG_RUN_ID_SIZE] = '\0';
    vp3->epoch = 1;
    vp3->offset = 10;
    vp3->durable_offset = 10;
    vp3->last_applied_hlc = 500;
    vp3->last_contig_hlc = 500;
    vp3->last_contig_durable_hlc = 500;

    aaShardId sid2 = make_sid(2);
    aaOriginOffset *vp2 = aaGetOrCreateVRepl(&sid2, 2);
    const char *w2_replid = "2222222222222222222222222222222222222222";
    memcpy(vp2->origin_replid, w2_replid, AA_REPLID_SIZE + 1);
    vp2->epoch = 0;
    vp2->offset = 10;
    vp2->durable_offset = 10;
    vp2->last_applied_hlc = 500;
    vp2->last_contig_hlc = 500;
    vp2->last_contig_durable_hlc = 500;

    aaKnownPeer *kp = aaGetOrCreateKnownPeerEx(&peer3, 3, 1, 0);
    assert(kp != NULL);
    kp->active_in_quorum = 1;
    kp->has_direct_ack = 1;
    kp->last_ack_mstime = mstime();
    kp->acked_origins = zcalloc(3 * sizeof(aaPeerOriginAck));
    kp->acked_origin_count = 3;
    kp->acked_origin_cap = 3;
    kp->acked_origins[0].shard_id = self;
    kp->acked_origins[0].deployment_id = 1;
    kp->acked_origins[0].epoch = 0;
    kp->acked_origins[0].replid_tag = aaReplidTag64(server.replid);
    kp->acked_origins[0].acked_offset = 10;
    kp->acked_origins[0].acked_hlc = 500;
    kp->acked_origins[1].shard_id = peer3;
    kp->acked_origins[1].deployment_id = 3;
    kp->acked_origins[1].epoch = 1;
    kp->acked_origins[1].replid_tag = aaReplidTag64(vp3->origin_replid);
    kp->acked_origins[1].acked_offset = 10;
    kp->acked_origins[1].acked_hlc = 500;
    kp->acked_origins[2].shard_id = sid2;
    kp->acked_origins[2].deployment_id = 2;
    kp->acked_origins[2].epoch = 0;
    kp->acked_origins[2].replid_tag = aaReplidTag64(w2_replid);
    kp->acked_origins[2].acked_offset = 10;
    kp->acked_origins[2].acked_hlc = 500;

    uint64_t floor = aaComputeGlobalCausalFloor();
    assert(floor >= 500);

    assert(aaRegisterRetiredWriter(2, 0, aaReplidTag64(w2_replid), 100, 0, 0) == C_OK);

    /* (a) Non-split SET + CRDT_DELTA from closed writer: SET applies, CRDT_DELTA skipped */
    aaMultiSubOp ops[2];
    memset(ops, 0, sizeof(ops));
    ops[0].sub_op_type = AA_OP_LWW_BLIND;
    ops[0].sub_argc = 3;
    ops[0].sub_argv = zcalloc(3 * sizeof(robj *));
    ops[0].sub_argv[0] = createStringObject("SET", 3);
    ops[0].sub_argv[1] = createStringObject("cw:s1", 5);
    ops[0].sub_argv[2] = createStringObject("v1", 2);
    ops[1].sub_op_type = AA_OP_CRDT_DELTA;
    ops[1].sub_crdt_type_id = 1;
    ops[1].sub_argc = 2;
    ops[1].sub_argv = zcalloc(2 * sizeof(robj *));
    ops[1].sub_argv[0] = createStringObject("cw:c1", 5);
    ops[1].sub_argv[1] = createStringObject("ok", 2);
    sds p = NULL;
    assert(aaMultiEncode(ops, 2, &p) == C_OK);
    uint64_t prev_lost = server.aa_lww_remote_lost_total;
    int closed = 0;
    uint64_t hlc = ((uint64_t)mstime() << 16) | 1ULL;
    invoke_aaframe_multi_ex(p, hlc, 0, 200, 1, &closed, NULL);
    assert(closed == 0);
    sds ks1 = sdsnew("cw:s1");
    assert(dbFind(server.db[0], ks1) != NULL);
    sdsfree(ks1);
    assert(stub_remote_apply_calls == 0);
    assert(server.aa_lww_remote_lost_total == prev_lost + 1);
    sdsfree(p);

    /* (b) AA_FLAG_SPLIT_RECONCILED SET + CRDT_DELTA from closed writer: BOTH apply */
    decrRefCount(ops[0].sub_argv[1]);
    ops[0].sub_argv[1] = createStringObject("cw:s2", 5);
    decrRefCount(ops[1].sub_argv[0]);
    ops[1].sub_argv[0] = createStringObject("cw:c2", 5);
    assert(aaMultiEncode(ops, 2, &p) == C_OK);
    invoke_aaframe_multi_ex(p, hlc + 1, AA_FLAG_SPLIT_RECONCILED, 201, 1, &closed, NULL);
    assert(closed == 0);
    sds ks2 = sdsnew("cw:s2");
    assert(dbFind(server.db[0], ks2) != NULL);
    sdsfree(ks2);
    assert(stub_remote_apply_calls == 1);
    sdsfree(p);

    /* (c) Non-split SET + CRDT_STATE from closed writer: BOTH apply */
    decrRefCount(ops[0].sub_argv[1]);
    ops[0].sub_argv[1] = createStringObject("cw:s3", 5);
    ops[1].sub_op_type = AA_OP_CRDT_STATE;
    decrRefCount(ops[1].sub_argv[0]);
    ops[1].sub_argv[0] = createStringObject("cw:c3", 5);
    assert(aaMultiEncode(ops, 2, &p) == C_OK);
    invoke_aaframe_multi_ex(p, hlc + 2, 0, 202, 1, &closed, NULL);
    assert(closed == 0);
    sds ks3 = sdsnew("cw:s3");
    assert(dbFind(server.db[0], ks3) != NULL);
    sdsfree(ks3);
    assert(stub_remote_apply_calls == 2);
    sdsfree(p);

    for (int i = 0; i < 2; i++) {
        for (uint16_t j = 0; j < ops[i].sub_argc; j++) decrRefCount(ops[i].sub_argv[j]);
        zfree(ops[i].sub_argv);
    }
    printf("PASS test_s12_closed_writer_mixed_batch\n");
}

int main(void) {
    test_s12_multi_encode_decode_matrix();
    test_s12_phase1_zero_mutation_and_phase2_fail_closed();
    test_s12_backlog_resize_and_emit_gate();
    test_s12_flush_fallback_no_silent_drop();
    test_s12_closed_writer_mixed_batch();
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
    printf("ALL WAVE 4 UNIT TESTS PASSED (7/7)\n");
    return 0;
}
