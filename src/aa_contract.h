#ifndef VALKEY_AA_SHARED_CONTRACT_H
#define VALKEY_AA_SHARED_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#ifdef __cplusplus
#define AA_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
extern "C" {
#else
#define AA_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* Versioned contract between Active-Active core engine and loadable CRDT modules (valkey_aa_hooks). */
#define VALKEY_AA_CONTRACT_VERSION 4

/* 128-bit standalone shard stream UUID constants */
#define AA_UUID_BYTES 16
#define AA_UUID_STR_LEN 36 /* Canonical lowercase RFC 4122: "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx" */

/* Unified tagged shard stream identity (disjoint standalone UUID4 vs CME cluster shard_id). */
#define AA_SHARD_ID_KIND_NONE     0
#define AA_SHARD_ID_UUID4         1 /* Standalone: 16 B UUID, text 36-char lowercase RFC 4122 */
#define AA_SHARD_ID_CLUSTER_HEX40 2 /* CME: 20 B raw (160-bit), text 40-char lowercase hex myself->shard_id */

#define AA_CLUSTER_SHARD_HEX   40 /* Matches CLUSTER_NAMELEN */
#define AA_SHARD_ID_RAW_BYTES  20
#define AA_SHARD_ID_WIRE_BYTES 21 /* 1 B kind + 20 B raw */
#define AA_SHARD_ID_STR_MAX    40

typedef struct aaShardId {
    uint8_t kind;                       /* AA_SHARD_ID_KIND_NONE | UUID4 | CLUSTER_HEX40 */
    uint8_t raw[AA_SHARD_ID_RAW_BYTES]; /* UUID4: raw[0..15] non-zero, raw[16..19]==0; CLUSTER_HEX40: raw[0..19] non-zero */
} aaShardId;

AA_STATIC_ASSERT(sizeof(aaShardId) == AA_SHARD_ID_WIRE_BYTES, "aaShardId must be 21 bytes");

/* RDB 82 format version for Active-Active snapshots (preserves 242 RDB_OPCODE_UPDATE) */
#define RDB_VERSION_AA 82
#define RDB_OPCODE_AA_DB_EPOCH_V2 235    /* Versioned LE slot-scoped flush epoch */
#define RDB_OPCODE_AA_ORIGIN_LINEAGE 236 /* Preamble written before DBs */
#define RDB_OPCODE_AA_TTL_META 237       /* Frozen v1 layout in this release */
#define RDB_OPCODE_AA_DB_EPOCH 238       /* Legacy unversioned read-only compat */
#define RDB_OPCODE_AA_REPL_VECTOR 239    /* Legacy read-only compat (skipped when aa-proto-version>=3) */
#define RDB_OPCODE_AA_TOMBSTONE 240
#define RDB_OPCODE_AA_KEY_META 241       /* Frozen ver=1 layout in this release */
#define AA_MAX_KEY_META_LEN 4096U
#define AA_AOF_HDR_MAX_BYTES 65536U
#define AA_MAX_RDB_VECTOR_ENTRIES 65536U
#define AA_MAX_RDB_LINEAGE_SKIP_LEN (64ULL * 1024ULL * 1024ULL)

/* Shared RDB 236 constants (v3 read-only legacy, v4 write format; used by aa_lineage.c, rdb.c, and valkey-check-rdb.c) */
#define AA_LINEAGE_RDB_VER_V3 3
#define AA_LINEAGE_RDB_VER 4
#define AA_LINEAGE_RDB_V3_HDR_BYTES 138        /* 1+2+21+1+8+8+40+40+8+8+1 (legacy read-only) */
#define AA_LINEAGE_RDB_V4_HDR_BYTES 148        /* 138 + 8 global_hlc_flush + 2 global_flush_deployment */
#define AA_LINEAGE_RDB_HDR_BYTES AA_LINEAGE_RDB_V4_HDR_BYTES
#define AA_LINEAGE_RDB_HIST_BYTES 64           /* 40+8+8+8 */
#define AA_LINEAGE_RDB_PEER_BYTES 50           /* 21+2+8+1+1+1+8+8 */
#define AA_LINEAGE_RDB_V3_VREPL_BYTES 87       /* 21+2+40+8+8+8 (legacy read-only) */
#define AA_LINEAGE_RDB_V4_VREPL_BYTES 103      /* 87 + 8 last_contig_hlc + 8 last_contig_durable_hlc */
#define AA_LINEAGE_RDB_VREPL_BYTES AA_LINEAGE_RDB_V4_VREPL_BYTES
#define AA_LINEAGE_RDB_RETIRED_WRITER_BYTES 27 /* 2+8+8+8+1 */

AA_STATIC_ASSERT(AA_LINEAGE_RDB_V3_HDR_BYTES == 1 + 2 + AA_SHARD_ID_WIRE_BYTES + 1 + 8 + 8 + 40 + 40 + 8 + 8 + 1, "v3 hdr 138 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_V4_HDR_BYTES == 1 + 2 + AA_SHARD_ID_WIRE_BYTES + 1 + 8 + 8 + 40 + 40 + 8 + 8 + 8 + 2 + 1, "v4 hdr 148 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_HIST_BYTES == 40 + 8 + 8 + 8, "hist 64 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_PEER_BYTES == AA_SHARD_ID_WIRE_BYTES + 2 + 8 + 1 + 1 + 1 + 8 + 8, "peer 50 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_V3_VREPL_BYTES == AA_SHARD_ID_WIRE_BYTES + 2 + 40 + 8 + 8 + 8, "v3 vrepl 87 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_V4_VREPL_BYTES == AA_SHARD_ID_WIRE_BYTES + 2 + 40 + 8 + 8 + 8 + 8 + 8, "v4 vrepl 103 B");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_RETIRED_WRITER_BYTES == 2 + 8 + 8 + 8 + 1, "retired_writer 27 B");

/* Metadata Slot Registry IDs (composable per-object metadata) */
#define AA_META_SLOT_KEY 0
#define AA_META_SLOT_BGITER 1
#define AA_META_SLOT_MAX 4

/* HLC-64 layout: upper 48b = ms, lower 16b = logical */
#define AA_HLC_LOGICAL_BITS 16
#define AA_HLC_LOGICAL_MASK 0xFFFFULL
#define AA_HLC_MS(hlc) ((uint64_t)((hlc) >> AA_HLC_LOGICAL_BITS))
#define AA_HLC_LOGICAL(hlc) ((uint16_t)((hlc) & AA_HLC_LOGICAL_MASK))
#define AA_HLC_PACK(ms, logical) ((((uint64_t)(ms)) << AA_HLC_LOGICAL_BITS) | ((uint64_t)(logical) & AA_HLC_LOGICAL_MASK))

/* Default safety limits */
#define AA_MAX_BORROW_MS_DEFAULT 500LL
#define AA_PEER_EJECT_TIMEOUT_MS_DEFAULT 3600000LL
#define AA_EJECT_COOLDOWN_MS_DEFAULT 5000LL
#define AA_EMERGENCY_EJECT_MIN_SILENCE_MS_DEFAULT 10000LL
#define AA_MAX_SKEW_MS_DEFAULT 5000LL
#define AA_TTL_INLINE_VALUE_BYTES_DEFAULT 10240ULL
#define AA_ORIGIN_BACKLOG_SIZE_DEFAULT (16ULL * 1024 * 1024)
#define AA_MAX_TOTAL_BACKLOG_BYTES_DEFAULT (256ULL * 1024 * 1024)
#define AA_ORIGIN_BACKLOG_INIT_BOUND_CAP 256U
#define AA_ORIGIN_BACKLOG_MIN_BOUND_CAP 32U
#define AA_ORIGIN_BACKLOG_MIN_RING_BYTES 512U
#define AA_MAX_OUTBOUND_HOLD_BYTES_DEFAULT (64ULL * 1024 * 1024)
#define AA_MAX_CONCURRENT_FULLSYNCS_DEFAULT 2
#define AA_FULLSYNC_STALL_TIMEOUT_MS_DEFAULT 60000LL
#define AA_MAX_APPLY_FAIL_RETRIES 5U
#define AA_PEER_STABLE_ONLINE_MS 10000LL
#define AA_MAX_FULLSYNC_RDB_BYTES_DEFAULT (4ULL * 1024 * 1024 * 1024)
#define AA_FULLSYNC_LOAD_BUDGET_US_DEFAULT 2000ULL
#define AA_FULLSYNC_LOAD_MAX_KEYS_DEFAULT 256U
#define AA_DEDUP_MAX_ENTRIES_DEFAULT 65536U
#define AA_DEDUP_MAX_ENTRIES_LIMIT   16777216ULL /* 2^24 cap: prevents ULLONG_MAX wrap; seen_idx_cap = 2^25 < UINT32_MAX */
#define AA_DEDUP_INIT_CAP            1024U
#define AA_MAX_RETIRED_WRITERS_V3         4096U   /* Legacy RDB 236 v3 check only */
#define AA_MAX_RETIRED_WRITERS_DEFAULT    65536U  /* Default aa-max-retired-writers soft cap */
#define AA_RETIRED_WRITERS_PROMO_HEADROOM 1024U   /* Reserved headroom for self_owned promotions */
#define AA_MAX_RETIRED_WRITERS_HARD       262144U /* Hard cap (RDB v4: 6.75 MiB, conf: <=16.75 MiB) */
#define AA_ACK_VER_V2                     2U
#define AA_MAX_ACK_HOPS                   16U
#define AA_MAX_ACK_FWD_EMIT               4096U /* Covers full N <= 64 mesh (64 * 63 = 4,032) */
#define AA_MAX_ACK_OBS_DEPS_EMIT          4096U /* O(N) observer -> deployment_id map */
#define AA_MAX_RETIRE_WRITERS_CSV         16U   /* Bound for AA_OP_STREAM_RETIRE writers CSV */
#define AA_MAX_KNOWN_PEERS_DEFAULT        1024U
#define AA_MAX_KNOWN_PEERS_HARD           65536U
#define AA_MAX_ACKED_ORIGINS_DEFAULT      1024U
#define AA_MAX_ACKED_ORIGINS_HARD         65536U
#define AA_EMBED_THRESHOLD_DEFAULT 128U

#define AA_EPOCH_MODE_STANDALONE 1
#define AA_EPOCH_MODE_CLUSTER    2

/* Strict decimal u64 parser rejecting leading zeros (except "0"). */
static inline int aaParseStrictU64NoLeadZero(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) return 0;
    if (len > 1 && s[0] == '0') return 0;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return 0;
        val = val * 10ULL + d;
    }
    *out = val;
    return 1;
}

/* Shared RDB 236 v4 global_hlc_flush validator (aa_lineage.c, rdb.c, valkey-check-rdb.c). */
static inline int aaValidateLineageRdbGlobalFlush(uint8_t epoch_mode,
                                                    uint64_t global_hlc_flush,
                                                    uint16_t global_flush_deployment) {
    if (epoch_mode == AA_EPOCH_MODE_CLUSTER) {
        return (global_hlc_flush == 0 && global_flush_deployment == 0);
    }
    if (global_hlc_flush == 0) return (global_flush_deployment == 0);
    return (global_flush_deployment >= 1 && global_flush_deployment <= 65534);
}

/* Shared RDB 82 AA_TTL_META (opcode 237) field validator. */
static inline int aaValidateTtlMetaFields(uint16_t deployment_id, uint8_t persisted) {
    return (deployment_id >= 1U && deployment_id <= 65534U && persisted <= 1U);
}

#define AA_REPLID_SIZE 40

/* Same-deployment equal-(hlc, deployment_id) canonical kind ranks.
 * Using a zero-RAM total order (kind rank + payload bytes + ABSTTL) guarantees
 * associative convergence across 3+ deployments without maintaining an evictable
 * tie-break cache that could drop entries unevenly under memory pressure. */
#define AA_TIE_RANK_LIVE_STR 1
#define AA_TIE_RANK_CRDT 2
#define AA_TIE_RANK_TOMBSTONE 3
#define AA_TIE_RANK_FLUSH 4

/* Frame versions, limits */
#define AA_FRAME_HDR_VERSION_V1 1 /* Reject-only under v4 */
#define AA_FRAME_HDR_VERSION_V2 2 /* Reject-only under v4 */
#define AA_FRAME_HDR_VERSION_V3 3 /* Reject-only under v4 */
#define AA_FRAME_HDR_VERSION_V4 4
#define AA_SEEN_MASK_MAX_DEPLOYMENT     64U
#define AA_DEPLOYMENT_HAS_MASK_BIT(reg) ((reg) >= 1U && (reg) <= AA_SEEN_MASK_MAX_DEPLOYMENT)
#define AA_DEPLOYMENT_MASK_BIT(reg)     (1ULL << ((uint32_t)(reg) - 1U))
#define AA_MAX_DEPLOYMENT_OVERFLOW      64U   /* 64 * 2 B = 128 B max LE16 wire-only trailer */
#define AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES 8192U /* 65,536-bit wire-only bitmap for >=65 distinct IDs >=65 */
#define AA_OV_SLOT_BITMAP_SENTINEL      0xFFU /* bound_overflow_len[i] marker for 8,192 B bitmap slot */
#define AA_LINEAGE_HISTORY_CAP 8
#define AA_SLOT_BITMAP_BYTES 2048 /* 16384 bits */

/* aaFrameHdrV4 op_type values */
typedef enum aaFrameOpType {
    AA_OP_LWW_BLIND = 0x01,
    AA_OP_TTL_ONLY = 0x02,
    AA_OP_TOMBSTONE = 0x03,
    AA_OP_CRDT_DELTA = 0x04,
    AA_OP_CRDT_STATE = 0x05,
    AA_OP_DB_EPOCH = 0x06,
    AA_OP_ORIGIN_LINEAGE = 0x07,
    AA_OP_STREAM_RETIRE = 0x08,
    AA_OP_MULTI = 0x09
} aaFrameOpType;

/* AA_OP_MULTI (0x09) binary length-prefixed sub_argv[0] envelope constants ("AAM1") */
#define AA_MULTI_MAGIC 0x314D4141U
#define AA_MULTI_HDR_BYTES 12U
#define AA_MULTI_SUBOP_HDR_BYTES 16U
#define AA_MULTI_MAX_SUBOPS 4096U
#define AA_MULTI_MAX_BYTES (16ULL * 1024ULL * 1024ULL)
#define AA_MULTI_MAX_SUB_ARGC 16U

/* Inline REPLCONF aa-caps capability bits (wire v4 preserved) */
#define AA_CAP_BASE (1ULL << 0)
#define AA_CAP_MULTI (1ULL << 1)
#define AA_CAP_LOCAL_MASK (AA_CAP_BASE | AA_CAP_MULTI)
#define AA_CAP_REQUIRED_MASK AA_CAP_BASE

static inline int aaParseStrictHexU64(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || len > 16) return 0;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        uint64_t nib;
        if (ch >= '0' && ch <= '9') nib = (uint64_t)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') nib = (uint64_t)(10 + (ch - 'a'));
        else if (ch >= 'A' && ch <= 'F') nib = (uint64_t)(10 + (ch - 'A'));
        else return 0;
        val = (val << 4) | nib;
    }
    if (out) *out = val;
    return 1;
}

/* aaFrameHdrV4 flags: bits [7:0] are core flags, bits [15:8] carry uint8_t crdt_type_id */
#define AA_FLAG_KEEPTTL (1U << 0)
#define AA_FLAG_HAS_PREV_HLC (1U << 1)
#define AA_FLAG_LOCAL_REPL_ONLY (1U << 2)
#define AA_FLAG_FORCE_STATE (1U << 3)
#define AA_FLAG_HAS_VAL_HLC (1U << 4)
#define AA_FLAG_HAS_DEPLOYMENT_OVERFLOW (1U << 5) /* Wire-only; excluded from canonical offset */
#define AA_FLAG_SPLIT_RECONCILED (1U << 6) /* Fork/orphan recovery marker */
#define AA_FLAG_LOCAL_HA_REPL (1U << 7)    /* Wire-only; excluded from canonical offset */
#define AA_FLAG_CRDT_TYPE_SHIFT 8
#define AA_FLAG_CRDT_TYPE_MASK 0xFF00U
#define AA_FRAME_SET_CRDT_TYPE(flags, id) \
    ((uint16_t)(((flags) & ~AA_FLAG_CRDT_TYPE_MASK) | (((uint16_t)(id) & 0xFFU) << AA_FLAG_CRDT_TYPE_SHIFT)))
#define AA_FRAME_GET_CRDT_TYPE(flags) ((uint8_t)(((flags) & AA_FLAG_CRDT_TYPE_MASK) >> AA_FLAG_CRDT_TYPE_SHIFT))

/* Legacy 24-byte v1 header (retained for error rejection under v4) */
typedef struct __attribute__((packed)) aaFrameHdr {
    uint8_t ver;        /* 0: 1 */
    uint8_t op_type;    /* 1: aaFrameOpType */
    uint16_t origin_id; /* 2: originating shard uint16_t */
    uint16_t dbid;      /* 4: target logical DB ID */
    uint16_t flags;     /* 6: bits[7:0]=AA_FLAG_*, bits[15:8]=crdt_type_id */
    uint64_t hlc;       /* 8: HLC-64 */
    uint64_t seen_mask; /* 16: 64-bit hop bitmask */
} aaFrameHdr;

AA_STATIC_ASSERT(sizeof(aaFrameHdr) == 24, "legacy v1 reject size");

/* Legacy 80-byte little-endian v2 header (retained for error rejection under v4) */
typedef struct __attribute__((packed)) aaFrameHdrV2 {
    uint8_t ver;                             /* Byte  0:     2 */
    uint8_t op_type;                         /* Byte  1:     aaFrameOpType (1..7) */
    uint16_t origin_id;                      /* Bytes 2..3:  Logical shard ID (1..65534) */
    uint16_t dbid;                           /* Bytes 4..5:  Target logical DB ID */
    uint16_t flags;                          /* Bytes 6..7:  [7:0] AA_FLAG_*, [15:8] crdt_type_id */
    uint64_t hlc;                            /* Bytes 8..15: HLC-64 timestamp */
    uint64_t seen_mask;                      /* Bytes 16..23: 64-bit region hop bitmask */
    uint64_t failover_epoch;                 /* Bytes 24..31: Writer persisted failover epoch */
    uint64_t origin_offset;                  /* Bytes 32..39: Canonical exclusive end-offset */
    char origin_replid[AA_REPLID_SIZE];      /* Bytes 40..79: 40-byte lowercase hex run ID */
} aaFrameHdrV2;

AA_STATIC_ASSERT(sizeof(aaFrameHdrV2) == 80, "legacy v2 reject size");

/* Legacy 96-byte little-endian v3 header (retained for error rejection under v4) */
typedef struct __attribute__((packed)) aaFrameHdrV3 {
    uint8_t ver;                        /* Byte   0:      3 (AA_FRAME_HDR_VERSION_V3) */
    uint8_t op_type;                    /* Byte   1:      aaFrameOpType (1..7) */
    uint16_t region_id;                 /* Bytes  2..3:   Regional authorship ID (1..65534) */
    uint16_t dbid;                      /* Bytes  4..5:   Target logical DB ID */
    uint16_t flags;                     /* Bytes  6..7:   [7:0] AA_FLAG_*, [15:8] crdt_type_id */
    uint64_t hlc;                       /* Bytes  8..15:  HLC-64 timestamp */
    uint64_t seen_mask;                 /* Bytes 16..23:  64-bit hop bitmask */
    uint64_t failover_epoch;            /* Bytes 24..31:  Writer persisted failover epoch */
    uint64_t origin_offset;             /* Bytes 32..39:  Canonical exclusive end-offset */
    uint8_t shard_uuid[AA_UUID_BYTES];  /* Bytes 40..55:  128-bit logical shard stream UUID */
    char origin_replid[AA_REPLID_SIZE]; /* Bytes 56..95:  40-byte lowercase hex run ID */
} aaFrameHdrV3;

AA_STATIC_ASSERT(sizeof(aaFrameHdrV3) == 96, "legacy v3 reject size");

/* Canonical 104-byte little-endian v4 header (deployment_id authorship + tagged aaShardId) */
typedef struct __attribute__((packed)) aaFrameHdrV4 {
    uint8_t ver;                                /* Byte   0:      4 (AA_FRAME_HDR_VERSION_V4) */
    uint8_t op_type;                            /* Byte   1:      aaFrameOpType (1..8) */
    uint16_t deployment_id;                         /* Bytes  2..3:   Logical deployment authorship ID (1..65534) */
    uint16_t dbid;                              /* Bytes  4..5:   Target logical DB ID */
    uint16_t flags;                             /* Bytes  6..7:   [7:0] AA_FLAG_*, [15:8] crdt_type_id */
    uint64_t hlc;                               /* Bytes  8..15:  HLC-64 timestamp */
    uint64_t seen_mask;                         /* Bytes 16..23:  64-bit visited-deployment mask (bit deployment_id - 1) */
    uint64_t failover_epoch;                    /* Bytes 24..31:  Writer epoch (configEpoch in CME, persisted in standalone) */
    uint64_t origin_offset;                     /* Bytes 32..39:  Canonical exclusive end-offset */
    uint8_t shard_id_kind;                      /* Byte  40:      AA_SHARD_ID_UUID4 | AA_SHARD_ID_CLUSTER_HEX40 */
    uint8_t reserved[3];                        /* Bytes 41..43:  Must be 0 */
    uint8_t shard_id_raw[AA_SHARD_ID_RAW_BYTES]; /* Bytes 44..63: 16 B UUID (+4 zero) or 20 B cluster shard_id */
    char origin_replid[AA_REPLID_SIZE];         /* Bytes 64..103: 40-byte lowercase hex run ID */
} aaFrameHdrV4;

AA_STATIC_ASSERT(sizeof(aaFrameHdrV4) == 104, "aaFrameHdrV4 must be 104 bytes");

/* aaKeyMeta.flags bitfields */
#define AA_KEY_CRDT_TYPE_MASK 0x00FFU
#define AA_KEY_FLAG_IS_CRDT (1U << 8)
#define AA_KEY_FLAG_HAS_TTL_META (1U << 9)

/* 12-byte live-key metadata in Slot 0 (packed; 12 B + 4 B BgIter = 16 B aligned).
 * Per-key metadata stores uint16_t deployment_id rather than a 21-byte aaShardId
 * to keep RAM overhead at 12 B/key instead of 33 B/key while streams, backlogs,
 * and zombie fences use tagged aaShardId values so unbounded shard scale-up,
 * scale-down, and failover cycles never exhaust numeric IDs. */
typedef struct __attribute__((packed)) aaKeyMeta {
    uint64_t hlc;       /* 8 B: HLC-64 (48b ms + 16b logical) */
    uint16_t deployment_id; /* 2 B: logical deployment authorship ID (1..65534, 0=uninitialized) */
    uint16_t flags;     /* 2 B: [7:0]=crdt_type_id, [8]=is_crdt, [9]=has_ttl_meta, [15:10]=reserved */
} aaKeyMeta;

AA_STATIC_ASSERT(sizeof(aaKeyMeta) == 12, "aaKeyMeta must be exactly 12 bytes");

static inline int aaShardIdIsValid(const aaShardId *id) {
    if (!id) return 0;
    if (id->kind == AA_SHARD_ID_UUID4) {
        uint8_t acc = 0, pad = 0;
        for (size_t i = 0; i < AA_UUID_BYTES; i++) acc |= id->raw[i];
        for (size_t i = AA_UUID_BYTES; i < AA_SHARD_ID_RAW_BYTES; i++) pad |= id->raw[i];
        return acc != 0 && pad == 0;
    }
    if (id->kind == AA_SHARD_ID_CLUSTER_HEX40) {
        uint8_t acc = 0;
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) acc |= id->raw[i];
        return acc != 0;
    }
    return 0;
}

static inline int aaShardIdEq(const aaShardId *a, const aaShardId *b) {
    if (!a || !b || a->kind == AA_SHARD_ID_KIND_NONE || a->kind != b->kind) return 0;
    return memcmp(a->raw, b->raw, AA_SHARD_ID_RAW_BYTES) == 0;
}

static inline int aaShardIdCmp(const aaShardId *a, const aaShardId *b) {
    uint8_t ka = a ? a->kind : AA_SHARD_ID_KIND_NONE;
    uint8_t kb = b ? b->kind : AA_SHARD_ID_KIND_NONE;
    if (ka != kb) return (ka < kb) ? -1 : 1;
    if (!a && !b) return 0;
    return memcmp(a->raw, b->raw, AA_SHARD_ID_RAW_BYTES);
}

static inline uint64_t aaShardIdHash64(const aaShardId *id) {
    if (!id) return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    h ^= (uint64_t)id->kind;
    h *= 0x100000001b3ULL;
    for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
        h ^= (uint64_t)id->raw[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static inline int aaUuidIsZero(const uint8_t uuid[AA_UUID_BYTES]) {
    if (!uuid) return 1;
    uint8_t acc = 0;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) acc |= uuid[i];
    return acc == 0;
}

static inline int aaUuidCmp(const uint8_t a[AA_UUID_BYTES], const uint8_t b[AA_UUID_BYTES]) {
    return memcmp(a, b, AA_UUID_BYTES);
}

static inline int aaUuidEq(const uint8_t a[AA_UUID_BYTES], const uint8_t b[AA_UUID_BYTES]) {
    return a && b && memcmp(a, b, AA_UUID_BYTES) == 0;
}

/* FNV-1a 64-bit replid tag matching crdtReplidTag64() in valkey_aa_crdt. */
static inline uint64_t aaReplidTag64(const char *replid) {
    if (!replid || replid[0] == '\0') return 0;
    if (replid[0] == '-' && replid[1] == '\0') return 0;
    int all_zero = 1;
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t n = 0;
    for (; n < AA_REPLID_SIZE && replid[n] != '\0'; n++) {
        unsigned char ch = (unsigned char)replid[n];
        if (ch != '0') all_zero = 0;
        h ^= ch;
        h *= 0x100000001b3ULL;
    }
    if (n == 0 || all_zero) return 0;
    return h;
}

/* Deterministic total-order HLC-64 + deployment_id winner check */
static inline int aaHlcCompare(uint64_t hlc_a, uint16_t deployment_a, uint64_t hlc_b, uint16_t deployment_b) {
    if (hlc_a > hlc_b) return 1;
    if (hlc_a < hlc_b) return -1;
    if (deployment_a > deployment_b) return 1;
    if (deployment_a < deployment_b) return -1;
    return 0;
}

/* Command classification result from on_command_gate */
typedef enum aaCmdGateAction {
    AA_GATE_PASS_LOCAL_NO_AA = 0,  /* Reads, local-only admin, PFCOUNT */
    AA_GATE_ALLOW_LWW = 1,         /* Blind writes, TTLs, DEL, UNLINK, FLUSH* */
    AA_GATE_DELEGATE_CRDT = 2,     /* Delegated to registered CRDT module */
    AA_GATE_ALLOW_OPTIN_LWW = 3,   /* Unsafe fallback opt-in */
    AA_GATE_REJECT_FAIL_CLOSED = 4 /* Reject with -ERR / -EXECABORT */
} aaCmdGateAction;

/* Return codes for ValkeyModuleAACRDTMethodsV3.intercept_cmd */
#define AA_INTERCEPT_PASSTHROUGH (-1)
#define AA_INTERCEPT_HANDLED_NO_SYNC 0
#define AA_INTERCEPT_EMIT_DELTA 1
#define AA_INTERCEPT_EMIT_STATE 2

/* Return codes for valkey_aa_hooks.on_classify_delta */
#define AA_DELTA_CLASS_UNKNOWN_TYPE (-2) /* Unregistered/0/inactive crdt_type_id */
#define AA_DELTA_CLASS_INVALID      (-1) /* Malformed, empty, out-of-range, or invalid payload */
#define AA_DELTA_CLASS_MUTATION      0   /* Ordinary state mutation */
#define AA_DELTA_CLASS_MAINTENANCE   1   /* Validated pure maintenance/compaction */

/* Forward declarations for core hooks (zero core header coupling in shared contract) */
struct client;
struct serverDb;
struct serverObject;

/* Core CRDT dispatch hook table (NULL when no CRDT module is loaded; bound via module ABI) */
typedef struct valkey_aa_hooks {
    aaCmdGateAction (*on_command_gate)(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
    int (*on_local_mutation)(struct client *c, int dbid, struct serverObject **argv, int argc, int slot, uint64_t hlc);
    /* Single pre-validated classification entry point (no collection-specific parsing in core). */
    int (*on_classify_delta)(uint8_t crdt_type_id, const char *payload, size_t payload_len);
    /* Returns 1 iff any active registered CRDT type advertises cap_bit. */
    int (*has_capability)(uint64_t cap_bit);
    /* is_maintenance: 1 iff on_classify_delta returned AA_DELTA_CLASS_MAINTENANCE. */
    int (*on_remote_apply)(struct client *icr_c,
                           const aaFrameHdrV4 *hdr,
                           struct serverObject **argv,
                           int argc,
                           uint64_t prev_hlc,
                           uint64_t val_hlc,
                           int is_maintenance);
    int (*on_fullsync_merge)(struct serverDb *db,
                             const char *key,
                             size_t key_len,
                             struct serverObject *val,
                             const aaKeyMeta *meta,
                             long long expire_ms);
    int (*on_tombstone_apply)(struct serverDb *db,
                              const char *key,
                              size_t key_len,
                              uint64_t delete_hlc,
                              uint16_t deployment_id);
    /* Core-internal hook (module ABI v4 unchanged): returns 1 iff crdt_type_id
     * is active and registered with a non-NULL methods.classify_delta callback. */
    int (*has_explicit_classify)(uint8_t crdt_type_id);
} valkey_aa_hooks;

#ifdef __cplusplus
}
#endif

#endif /* VALKEY_AA_SHARED_CONTRACT_H */
