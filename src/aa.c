#include "server.h"
#include "cluster.h"
#include <stdlib.h>

static int aa_takeover_pending = 0;
static uint64_t aa_takeover_prev_epoch = 0;
static int aa_reset_in_progress = 0;

/* ---------- UUIDv4 & Unified Shard ID Helpers ---------- */

AA_STATIC_ASSERT(AA_REPLID_SIZE == CONFIG_RUN_ID_SIZE, "AA_REPLID_SIZE must match CONFIG_RUN_ID_SIZE");

static int aaHexNibbleLower(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    return -1;
}

void aaUuidGenerateV4(uint8_t out[AA_UUID_BYTES]) {
    getRandomBytes(out, AA_UUID_BYTES);
    out[6] = (uint8_t)((out[6] & 0x0FU) | 0x40U);
    out[8] = (uint8_t)((out[8] & 0x3FU) | 0x80U);
}

void aaUuidToStr(const uint8_t uuid[AA_UUID_BYTES], char out[AA_UUID_STR_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    static const uint8_t zero[AA_UUID_BYTES] = {0};
    const uint8_t *src = uuid ? uuid : zero;
    size_t pos = 0;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[pos++] = '-';
        out[pos++] = hex[(src[i] >> 4) & 0x0FU];
        out[pos++] = hex[src[i] & 0x0FU];
    }
    out[pos] = '\0';
}

int aaUuidFromStr(const char *s, size_t len, uint8_t out[AA_UUID_BYTES]) {
    if (!s || len != AA_UUID_STR_LEN) return C_ERR;
    uint8_t tmp[AA_UUID_BYTES];
    size_t bi = 0;
    for (size_t i = 0; i < AA_UUID_STR_LEN; ) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return C_ERR;
            i++;
            continue;
        }
        int hi = aaHexNibbleLower(s[i]);
        int lo = aaHexNibbleLower(s[i + 1]);
        if (hi < 0 || lo < 0 || bi >= AA_UUID_BYTES) return C_ERR;
        tmp[bi++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    if (bi != AA_UUID_BYTES || aaUuidIsZero(tmp)) return C_ERR;
    if (out) memcpy(out, tmp, AA_UUID_BYTES);
    return C_OK;
}

int aaUuidIsV4Str(const char *s, size_t len) {
    uint8_t tmp[AA_UUID_BYTES];
    if (aaUuidFromStr(s, len, tmp) != C_OK) return 0;
    return ((tmp[6] >> 4) == 4 && (tmp[8] >> 6) == 2);
}

uint64_t aaUuidHash64(const uint8_t uuid[AA_UUID_BYTES]) {
    if (!uuid) return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        h ^= (uint64_t)uuid[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

void aaShardIdToStr(const aaShardId *id, char out[AA_SHARD_ID_STR_MAX + 1]) {
    static const char hex[] = "0123456789abcdef";
    if (!out) return;
    if (!id || id->kind == AA_SHARD_ID_KIND_NONE) {
        out[0] = '\0';
        return;
    }
    if (id->kind == AA_SHARD_ID_UUID4) {
        aaUuidToStr(id->raw, out);
        return;
    }
    if (id->kind == AA_SHARD_ID_CLUSTER_HEX40) {
        size_t pos = 0;
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            out[pos++] = hex[(id->raw[i] >> 4) & 0x0FU];
            out[pos++] = hex[id->raw[i] & 0x0FU];
        }
        out[pos] = '\0';
        return;
    }
    out[0] = '\0';
}

int aaShardIdFromStr(const char *s, size_t len, aaShardId *out) {
    if (!s) return C_ERR;
    aaShardId tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (len == AA_UUID_STR_LEN) {
        if (aaUuidFromStr(s, len, tmp.raw) != C_OK) return C_ERR;
        tmp.kind = AA_SHARD_ID_UUID4;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    if (len == AA_CLUSTER_SHARD_HEX) {
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            int hi = aaHexNibbleLower(s[i * 2]);
            int lo = aaHexNibbleLower(s[i * 2 + 1]);
            if (hi < 0 || lo < 0) return C_ERR;
            tmp.raw[i] = (uint8_t)((hi << 4) | lo);
        }
        tmp.kind = AA_SHARD_ID_CLUSTER_HEX40;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    return C_ERR;
}

/* ---------- Cluster Epoch, Topology Fence & Shard Identity ---------- */

uint64_t aaCurrentEpoch(void) {
    return server.cluster_enabled ? clusterGetMyShardEpoch() : server.aa_failover_epoch;
}

int aaIsTopologyFenced(void) {
    return server.aa_topology_fenced;
}

void aaSetTakeoverPending(int pending, uint64_t prev_epoch) {
    aa_takeover_pending = pending ? 1 : 0;
    aa_takeover_prev_epoch = pending ? prev_epoch : 0;
}

int aaIsTakeoverPending(void) {
    return aa_takeover_pending;
}

uint64_t aaGetTakeoverPrevEpoch(void) {
    return aa_takeover_prev_epoch;
}

void aaSetResetInProgress(int in_progress) {
    aa_reset_in_progress = in_progress ? 1 : 0;
}

int aaIsResetInProgress(void) {
    return aa_reset_in_progress;
}

void aaCheckClusterTopology(void) {
    if (!server.aa_enabled || !server.cluster_enabled || !server.cluster) return;
    clusterNode *me = getMyClusterNode();
    if (!me) return;
    char *my_sid = clusterNodeGetShardId(me);
    if (!my_sid) return;
    char p1[CLUSTER_NAMELEN + 1], p2[CLUSTER_NAMELEN + 1];
    int dup = clusterShardHasDuplicatePrimary(my_sid, 0, 1, p1, p2);
    if (dup && !server.aa_topology_fenced) {
        server.aa_topology_fenced = 1;
        server.aa_duplicate_shard_id_total++;
        serverLog(LL_WARNING,
                  "AA: Intra-deployment multi-primary detected for shard_id=%.40s (%s, %s); setting topology fence",
                  my_sid, p1, p2);
    } else if (!dup && server.aa_topology_fenced) {
        server.aa_topology_fenced = 0;
        serverLog(LL_NOTICE,
                  "AA: Intra-deployment multi-primary resolved for shard_id=%.40s; clearing topology fence",
                  my_sid);
    }
}

int aaOnConfigEpochBump(uint64_t old_epoch, uint64_t new_epoch) {
    if (!server.aa_enabled || old_epoch >= new_epoch) return C_OK;
    server.aa_emitted_at_epoch = 0;
    return C_OK;
}

int aaOnClusterReset(int hard) {
    if (!server.aa_enabled) return C_OK;
    if (server.cluster_enabled && server.cluster) {
        clusterNode *me = getMyClusterNode();
        if (me) {
            char *sid = clusterNodeGetShardId(me);
            aaShardId new_id;
            if (!sid || aaShardIdFromStr(sid, CLUSTER_NAMELEN, &new_id) != C_OK) {
                serverLog(LL_WARNING, "AA: Invalid cluster shard_id during CLUSTER RESET");
                return C_ERR;
            }
            server.aa_shard_id = new_id;
        }
    }
    server.aa_emitted_at_epoch = 0;
    server.aa_last_emitted_epoch = 0;
    server.aa_failover_grace_until = 0;
    server.aa_failover_former_primary[0] = '\0';
    server.aa_topology_fenced = 0;
    if (hard && !server.cluster_enabled) server.aa_failover_epoch = 0;
    changeReplicationId();
    return C_OK;
}

int aaOnSelfClusterShardIdChanged(const char *old_hex40, const char *new_hex40) {
    if (!server.aa_enabled) return C_OK;
    if (!new_hex40) return C_ERR;
    aaShardId new_id;
    if (aaShardIdFromStr(new_hex40, CLUSTER_NAMELEN, &new_id) != C_OK) {
        serverLog(LL_WARNING, "AA: Invalid cluster shard_id in updateShardId hook");
        return C_ERR;
    }
    if (aaShardIdEq(&server.aa_shard_id, &new_id)) return C_OK;
    server.aa_shard_id = new_id;
    server.aa_emitted_at_epoch = 0;
    server.aa_last_emitted_epoch = 0;
    serverLog(LL_NOTICE, "AA: Adopted cluster shard_id change %.40s -> %.40s",
              old_hex40 ? old_hex40 : "-", new_hex40);
    return C_OK;
}

/* ---------- Lifecycle & Startup Validation ---------- */

void aaInitServer(void) {
    hlcInit(&server.aa_clock, mstime());
    if (server.aa_proto_version == 0) server.aa_proto_version = 4;
    memset(&server.aa_shard_id, 0, sizeof(server.aa_shard_id));
    server.aa_topology_fenced = 0;
    server.aa_failover_grace_until = 0;
    memset(server.aa_failover_former_primary, 0, sizeof(server.aa_failover_former_primary));
    server.aa_last_emitted_epoch = 0;
    server.aa_emitted_at_epoch = 0;
    server.aa_failover_epoch = 0;
    server.aa_duplicate_shard_id_total = 0;
    server.aa_same_deployment_tie_total = 0;
    if (server.aa_enabled) {
        /* Slot 0 MUST register before Slot 1 (BgIteration) so aaKeyMeta stays at offset 0. */
        objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(aaKeyMeta));
    }
}

void aaCheckPreClusterStartupConfig(void) {
    if (!server.aa_enabled) return;
    if (server.maxmemory_policy != MAXMEMORY_NO_EVICTION) {
        serverLog(LL_WARNING,
                  "AA: Active-Active requires maxmemory-policy noeviction; aborting");
        exit(1);
    }
    if (server.aa_deployment_id_conflict) {
        serverLog(LL_WARNING, "AA: Conflicting aa-deployment-id values; aborting");
        exit(1);
    }
    if (server.aa_deployment_id <= 0 || server.aa_deployment_id > 65534) {
        serverLog(LL_WARNING, "AA: Invalid aa-deployment-id=%d (must be 1..65534); aborting", server.aa_deployment_id);
        exit(1);
    }
    if (server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        serverLog(LL_WARNING,
                  "AA: aa-shard-uuid is forbidden when cluster-enabled yes (uses native cluster shard_id); aborting");
        exit(1);
    }
    if (!server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg))) {
            serverLog(LL_WARNING, "AA: Invalid aa-shard-uuid '%s' (must be lowercase non-zero UUIDv4); aborting",
                      server.aa_shard_uuid_cfg);
            exit(1);
        }
    }
    if (server.aa_proto_version != 4) {
        serverLog(LL_WARNING,
                  "AA: Unsupported aa-proto-version=%d (only 4 is supported); aborting",
                  server.aa_proto_version);
        exit(1);
    }
}

void aaCheckStartupConfig(void) {
    if (!server.aa_enabled) return;
    aaCheckPreClusterStartupConfig();
}

/* ---------- Key Metadata & HLC ---------- */

aaKeyMeta *aaGetKeyMeta(const robj *o) {
    if (!server.aa_enabled || o == NULL) return NULL;
    return (aaKeyMeta *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
}

void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags) {
    aaKeyMeta *km = aaGetKeyMeta(o);
    if (!km) return;
    km->hlc = hlc;
    km->deployment_id = deployment_id;
    km->flags = flags;
}

uint64_t aaNextLocalHlc(int *out_stalled) {
    int stalled = 0;
    uint64_t hlc = hlcTickLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, &stalled);
    if (out_stalled) *out_stalled = stalled;
    return hlc;
}

int aaAdvanceLocalHlcPast(uint64_t max_hlc) {
    if (max_hlc == UINT64_MAX) return C_ERR;
    mstime_t now = mstime();
    if (max_hlc > 0) {
        if (hlcReceive(&server.aa_clock, max_hlc, now, server.aa_max_clock_skew_ms, NULL) != C_OK) {
            return C_ERR;
        }
    }
    int stalled = 0;
    uint64_t next = hlcTickLocal(&server.aa_clock, now, server.aa_max_hlc_borrow_ms, &stalled);
    if (stalled || next <= max_hlc) return C_ERR;
    return C_OK;
}

int aaHlcBorrowExhausted(void) {
    if (server.aa_max_hlc_borrow_ms < 0) return 0;
    uint64_t now_u = (mstime() > 0) ? (uint64_t)mstime() : 0ULL;
    uint64_t prev_ms = AA_HLC_MS(server.aa_clock.last_hlc);
    uint16_t prev_log = AA_HLC_LOGICAL(server.aa_clock.last_hlc);
    return (now_u <= prev_ms && prev_log >= AA_HLC_LOGICAL_MASK &&
            server.aa_clock.local_borrowed_ms >= server.aa_max_hlc_borrow_ms);
}

/* ---------- Same-Deployment Equal-(hlc, deployment_id) ACI Tie-Break Helpers ---------- */

static long long aaNormExpireForTie(long long exp_ms) {
    return (exp_ms == EXPIRY_NONE || exp_ms == -1) ? INT64_MAX : exp_ms;
}

void aaObjBytesForTie(robj *o, char sbuf[LONG_STR_SIZE], const char **out_ptr, size_t *out_len) {
    if (o->encoding == OBJ_ENCODING_INT) {
        *out_len = (size_t)ll2string(sbuf, LONG_STR_SIZE, (long)objectGetVal(o));
        *out_ptr = sbuf;
    } else {
        *out_ptr = objectGetVal(o);
        *out_len = stringObjectLen(o);
    }
}

int aaCompareLivePayloadForTie(int type_a,
                               const char *ptr_a,
                               size_t len_a,
                               long long exp_a,
                               int type_b,
                               const char *ptr_b,
                               size_t len_b,
                               long long exp_b) {
    if (type_a != type_b) return (type_a > type_b) ? 1 : -1;
    if (len_a != len_b) return (len_a > len_b) ? 1 : -1;
    if (len_a > 0) {
        int mc = memcmp(ptr_a, ptr_b, len_a);
        if (mc != 0) return (mc > 0) ? 1 : -1;
    }
    long long ea = aaNormExpireForTie(exp_a);
    long long eb = aaNormExpireForTie(exp_b);
    if (ea != eb) return (ea > eb) ? 1 : -1;
    return 0;
}

void aaLogSameDeploymentTie(const char *kind,
                        const aaShardId *shard_uuid,
                        uint16_t deployment_id,
                        uint64_t epoch,
                        const char *replid,
                        uint64_t hlc,
                        const char *key) {
    char us[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(shard_uuid, us);
    server.aa_same_deployment_tie_total++;
    serverLog(LL_WARNING,
              "AA: Same-deployment equal-(hlc,deployment_id) tie [%s] key='%s' hlc=%llu deployment=%u stream=%s epoch=%llu replid=%s",
              kind, key ? key : "?", (unsigned long long)hlc, deployment_id, us,
              (unsigned long long)epoch, replid ? replid : "-");
}

/* ---------- Explicit Little-Endian Wire/Disk Codec Helpers ---------- */

static inline void aaPutLE16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void aaPutLE64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static inline uint16_t aaGetLE16(const uint8_t *src) {
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static inline uint64_t aaGetLE64(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (i * 8);
    return v;
}

static int aaIsHex40(const char *s, size_t len) {
    if (!s || len != AA_REPLID_SIZE) return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
    }
    return 1;
}

static void aaCopyReplidWire(char dst[AA_REPLID_SIZE], const char *src) {
    if (src && aaIsHex40(src, strnlen(src, AA_REPLID_SIZE))) {
        memcpy(dst, src, AA_REPLID_SIZE);
    } else {
        memset(dst, '0', AA_REPLID_SIZE);
    }
}

void aaEncodeFrameHdrV4(const aaFrameHdrV4 *hdr, uint8_t out[sizeof(aaFrameHdrV4)]) {
    out[0] = hdr->ver;
    out[1] = hdr->op_type;
    aaPutLE16(out + 2, hdr->deployment_id);
    aaPutLE16(out + 4, hdr->dbid);
    aaPutLE16(out + 6, hdr->flags);
    aaPutLE64(out + 8, hdr->hlc);
    aaPutLE64(out + 16, hdr->seen_mask);
    aaPutLE64(out + 24, hdr->failover_epoch);
    aaPutLE64(out + 32, hdr->origin_offset);
    out[40] = hdr->shard_id_kind;
    out[41] = 0;
    out[42] = 0;
    out[43] = 0;
    memcpy(out + 44, hdr->shard_id_raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(out + 64, hdr->origin_replid, AA_REPLID_SIZE);
}

void aaDecodeFrameHdrV4(const uint8_t in[sizeof(aaFrameHdrV4)], aaFrameHdrV4 *hdr) {
    hdr->ver = in[0];
    hdr->op_type = in[1];
    hdr->deployment_id = aaGetLE16(in + 2);
    hdr->dbid = aaGetLE16(in + 4);
    hdr->flags = aaGetLE16(in + 6);
    hdr->hlc = aaGetLE64(in + 8);
    hdr->seen_mask = aaGetLE64(in + 16);
    hdr->failover_epoch = aaGetLE64(in + 24);
    hdr->origin_offset = aaGetLE64(in + 32);
    hdr->shard_id_kind = in[40];
    hdr->reserved[0] = in[41];
    hdr->reserved[1] = in[42];
    hdr->reserved[2] = in[43];
    memcpy(hdr->shard_id_raw, in + 44, AA_SHARD_ID_RAW_BYTES);
    memcpy(hdr->origin_replid, in + 64, AA_REPLID_SIZE);
}

/* ---------- Frame Wire Builder ---------- */

static sds aaCatBulkLen(sds frame, size_t len) {
    char aux[LONG_STR_SIZE + 3];
    aux[0] = '$';
    int n = ll2string(aux + 1, sizeof(aux) - 1, (long long)len);
    aux[n + 1] = '\r';
    aux[n + 2] = '\n';
    return sdscatlen(frame, aux, (size_t)n + 3);
}

static sds aaCatBulkObj(sds frame, robj *o) {
    if (o->encoding == OBJ_ENCODING_INT) {
        char aux[LONG_STR_SIZE];
        size_t dlen = ll2string(aux, sizeof(aux), (long)objectGetVal(o));
        frame = aaCatBulkLen(frame, dlen);
        frame = sdscatlen(frame, aux, dlen);
        return sdscatlen(frame, "\r\n", 2);
    }
    size_t len = stringObjectLen(o);
    frame = aaCatBulkLen(frame, len);
    frame = sdscatlen(frame, objectGetVal(o), len);
    return sdscatlen(frame, "\r\n", 2);
}

sds aaBuildFrameRespV4(const aaFrameHdrV4 *hdr,
                       uint64_t prev_hlc,
                       uint64_t val_hlc,
                       const uint16_t *deployment_overflow,
                       size_t deployment_overflow_len,
                       robj **sub_argv,
                       int sub_argc) {
    aaFrameHdrV4 eff = *hdr;
    eff.ver = AA_FRAME_HDR_VERSION_V4;
    eff.reserved[0] = 0;
    eff.reserved[1] = 0;
    eff.reserved[2] = 0;
    if (deployment_overflow && deployment_overflow_len > 0) {
        eff.flags |= AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    } else {
        eff.flags &= (uint16_t)~AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    }
    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&eff, enc_hdr);

    int extra_args = 0;
    if (eff.flags & AA_FLAG_HAS_PREV_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_VAL_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) extra_args++;

    int total_argc = 2 + extra_args + sub_argc;
    sds frame = sdsempty();
    frame = sdscatfmt(frame, "*%i\r\n$7\r\nAAFRAME\r\n$104\r\n", total_argc);
    frame = sdscatlen(frame, enc_hdr, sizeof(enc_hdr));
    frame = sdscatlen(frame, "\r\n", 2);
    if (eff.flags & AA_FLAG_HAS_PREV_HLC) {
        uint8_t le[8];
        aaPutLE64(le, prev_hlc);
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, le, sizeof(le));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    if (eff.flags & AA_FLAG_HAS_VAL_HLC) {
        uint8_t le[8];
        aaPutLE64(le, val_hlc);
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, le, sizeof(le));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    if (eff.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) {
        size_t blen = deployment_overflow_len * 2;
        frame = aaCatBulkLen(frame, blen);
        for (size_t i = 0; i < deployment_overflow_len; i++) {
            uint8_t b[2];
            aaPutLE16(b, deployment_overflow[i]);
            frame = sdscatlen(frame, b, 2);
        }
        frame = sdscatlen(frame, "\r\n", 2);
    }
    for (int i = 0; i < sub_argc; i++) {
        frame = aaCatBulkObj(frame, sub_argv[i]);
    }
    return frame;
}

sds aaBuildFrameResp(uint8_t op_type,
                     uint16_t dbid,
                     uint16_t flags,
                     uint64_t hlc,
                     uint16_t deployment_id,
                     const aaShardId *shard_id,
                     uint64_t seen_mask,
                     uint64_t prev_hlc,
                     uint64_t val_hlc,
                     robj **sub_argv,
                     int sub_argc) {
    const aaShardId *eff_id = (shard_id && aaShardIdIsValid(shard_id)) ? shard_id : &server.aa_shard_id;
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = op_type;
    hdr.deployment_id = deployment_id ? deployment_id : (uint16_t)server.aa_deployment_id;
    hdr.dbid = dbid;
    hdr.flags = (uint16_t)(flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW));
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;
    hdr.shard_id_kind = eff_id->kind;
    memcpy(hdr.shard_id_raw, eff_id->raw, AA_SHARD_ID_RAW_BYTES);
    if (aaShardIdEq(eff_id, &server.aa_shard_id)) {
        hdr.failover_epoch = aaCurrentEpoch();
        aaCopyReplidWire(hdr.origin_replid, server.replid);
    } else {
        /* Foreign origin backlog lookup is wired once origin backlogs land. */
        hdr.failover_epoch = 0;
        aaCopyReplidWire(hdr.origin_replid, NULL);
    }
    return aaBuildFrameRespV4(&hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
}
