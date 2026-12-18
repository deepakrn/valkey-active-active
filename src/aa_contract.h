#ifndef VALKEY_AA_SHARED_CONTRACT_H
#define VALKEY_AA_SHARED_CONTRACT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
#define AA_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
extern "C" {
#else
#define AA_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* Versioned contract between Active-Active core engine and loadable CRDT modules (valkey_aa_hooks). */
#define VALKEY_AA_CONTRACT_VERSION 2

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
#define AA_MAX_SKEW_MS_DEFAULT 5000LL
#define AA_PEER_EJECT_TIMEOUT_MS_DEFAULT 3600000LL
#define AA_TTL_INLINE_VALUE_BYTES_DEFAULT 10240ULL
#define AA_EMBED_THRESHOLD_DEFAULT 128U
#define AA_ORIGIN_BACKLOG_SIZE_DEFAULT (16ULL * 1024 * 1024)
#define AA_MAX_TOTAL_BACKLOG_BYTES_DEFAULT (256ULL * 1024 * 1024)
#define AA_MAX_OUTBOUND_HOLD_BYTES_DEFAULT (64ULL * 1024 * 1024)
#define AA_DEDUP_MAX_ENTRIES_DEFAULT 65536U
#define AA_EJECT_COOLDOWN_MS_DEFAULT 5000LL
#define AA_EMERGENCY_EJECT_MIN_SILENCE_MS_DEFAULT 10000LL
#define AA_MAX_CONCURRENT_FULLSYNCS_DEFAULT 2
#define AA_AOF_HDR_MAX_BYTES 65536U

/* RDB 82 & Opcodes (all <= 241, preserving 242 RDB_OPCODE_UPDATE) */
#define RDB_VERSION_AA 82
#define RDB_OPCODE_AA_DB_EPOCH_V2 235    /* Versioned LE slot-scoped flush epoch */
#define RDB_OPCODE_AA_ORIGIN_LINEAGE 236 /* Preamble written before DBs */
#define RDB_OPCODE_AA_TTL_META 237       /* Frozen v1 layout in this release */
#define RDB_OPCODE_AA_DB_EPOCH 238       /* Legacy unversioned read-only compat */
#define RDB_OPCODE_AA_REPL_VECTOR 239    /* Legacy read-only compat (suppressed when aa-proto-version==2) */
#define RDB_OPCODE_AA_TOMBSTONE 240
#define RDB_OPCODE_AA_KEY_META 241       /* Frozen ver=1 layout in this release */

/* aaKeyMeta.flags bitfields */
#define AA_KEY_CRDT_TYPE_MASK 0x00FFU
#define AA_KEY_FLAG_IS_CRDT (1U << 8)
#define AA_KEY_FLAG_HAS_TTL_META (1U << 9)

/* 12-byte live-key metadata in Slot 0 (packed; 12 B + 4 B BgIter = 16 B aligned) */
typedef struct __attribute__((packed)) aaKeyMeta {
    uint64_t hlc;       /* 8 B: HLC-64 (48b ms + 16b logical) */
    uint16_t origin_id; /* 2 B: shard origin index (1..65534, 0=uninitialized) */
    uint16_t flags;     /* 2 B: [7:0]=crdt_type_id, [8]=is_crdt, [9]=has_ttl_meta, [15:10]=reserved */
} aaKeyMeta;

AA_STATIC_ASSERT(sizeof(aaKeyMeta) == 12, "aaKeyMeta must be exactly 12 bytes");

/* Frame versions, limits */
#define AA_FRAME_HDR_VERSION_V1 1 /* Decode-only when aa-allow-v1-compat yes */
#define AA_FRAME_HDR_VERSION_V2 2
#define AA_HOP_SLOT_OVERFLOW 255
#define AA_MAX_HOP_TRAIL 128
#define AA_LINEAGE_HISTORY_CAP 8
#define AA_SLOT_BITMAP_BYTES 2048 /* 16384 bits */
#define AA_REPLID_SIZE 40

/* aaFrameHdr op_type values */
typedef enum aaFrameOpType {
    AA_OP_LWW_BLIND = 0x01,
    AA_OP_TTL_ONLY = 0x02,
    AA_OP_TOMBSTONE = 0x03,
    AA_OP_CRDT_DELTA = 0x04,
    AA_OP_CRDT_STATE = 0x05,
    AA_OP_DB_EPOCH = 0x06,
    AA_OP_ORIGIN_LINEAGE = 0x07
} aaFrameOpType;

/* aaFrameHdr flags: bits [7:0] are core flags, bits [15:8] carry uint8_t crdt_type_id */
#define AA_FLAG_KEEPTTL (1U << 0)
#define AA_FLAG_HAS_PREV_HLC (1U << 1)
#define AA_FLAG_LOCAL_REPL_ONLY (1U << 2)
#define AA_FLAG_FORCE_STATE (1U << 3)
#define AA_FLAG_HAS_VAL_HLC (1U << 4)
#define AA_FLAG_HAS_HOP_TRAIL (1U << 5)    /* Wire-only; excluded from canonical offset */
#define AA_FLAG_SPLIT_RECONCILED (1U << 6) /* Fork/orphan recovery marker */
#define AA_FLAG_LOCAL_HA_REPL (1U << 7)    /* Wire-only; excluded from canonical offset */
#define AA_FLAG_CRDT_TYPE_SHIFT 8
#define AA_FLAG_CRDT_TYPE_MASK 0xFF00U
#define AA_FRAME_SET_CRDT_TYPE(flags, id) \
    ((uint16_t)(((flags) & ~AA_FLAG_CRDT_TYPE_MASK) | (((uint16_t)(id) & 0xFFU) << AA_FLAG_CRDT_TYPE_SHIFT)))
#define AA_FRAME_GET_CRDT_TYPE(flags) ((uint8_t)(((flags) & AA_FLAG_CRDT_TYPE_MASK) >> AA_FLAG_CRDT_TYPE_SHIFT))

/* Legacy 24-byte v1 header (compat decode only) */
typedef struct __attribute__((packed)) aaFrameHdr {
    uint8_t ver;        /* 0: 1 */
    uint8_t op_type;    /* 1: aaFrameOpType */
    uint16_t origin_id; /* 2: originating shard uint16_t */
    uint16_t dbid;      /* 4: target logical DB ID */
    uint16_t flags;     /* 6: bits[7:0]=AA_FLAG_*, bits[15:8]=crdt_type_id */
    uint64_t hlc;       /* 8: HLC-64 */
    uint64_t seen_mask; /* 16: 64-bit hop bitmask */
} aaFrameHdr;

AA_STATIC_ASSERT(sizeof(aaFrameHdr) == 24, "aaFrameHdr must be exactly 24 bytes");

/* Canonical 80-byte little-endian v2 header */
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

AA_STATIC_ASSERT(sizeof(aaFrameHdrV2) == 80, "aaFrameHdrV2 must be exactly 80 bytes");

/* Deterministic total-order HLC-64 + origin_id winner check */
static inline int aaHlcCompare(uint64_t hlc_a, uint16_t orig_a, uint64_t hlc_b, uint16_t orig_b) {
    if (hlc_a > hlc_b) return 1;
    if (hlc_a < hlc_b) return -1;
    if (orig_a > orig_b) return 1;
    if (orig_a < orig_b) return -1;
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

/* Return codes for ValkeyModuleAACRDTMethodsV2.intercept_cmd */
#define AA_INTERCEPT_PASSTHROUGH (-1)
#define AA_INTERCEPT_HANDLED_NO_SYNC 0
#define AA_INTERCEPT_EMIT_DELTA 1
#define AA_INTERCEPT_EMIT_STATE 2

/* Forward declarations for core hooks (zero core header coupling in shared contract) */
struct client;
struct serverDb;
struct serverObject;

/* Core CRDT dispatch hook table (NULL when no CRDT module is loaded; bound via module ABI) */
typedef struct valkey_aa_hooks {
    aaCmdGateAction (*on_command_gate)(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
    int (*on_local_mutation)(struct client *c, int dbid, struct serverObject **argv, int argc, int slot, uint64_t hlc);
    int (*on_remote_apply)(struct client *icr_c,
                           const aaFrameHdrV2 *hdr,
                           struct serverObject **argv,
                           int argc,
                           uint64_t prev_hlc,
                           uint64_t val_hlc);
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
                              uint16_t origin_id);
} valkey_aa_hooks;

#ifdef VALKEYMODULE_H
#ifndef VALKEYMODULE_AACRDT_VERSION
#define VALKEYMODULE_AACRDT_VERSION 2

typedef struct ValkeyModuleAACRDTMethodsV2 {
    uint64_t version;        /* Must equal VALKEYMODULE_AACRDT_VERSION (2) */
    uint8_t crdt_type_id;    /* 1..255 matching aaKeyMeta.flags[7:0] */
    const char *type_name;
    int (*intercept_cmd)(ValkeyModuleCtx *ctx,
                         ValkeyModuleKey *key,
                         ValkeyModuleString **argv,
                         int argc,
                         uint64_t hlc,
                         uint16_t origin_id,
                         uint64_t failover_epoch,
                         const char *origin_replid,
                         ValkeyModuleString **out_delta_frame);
    int (*merge_delta)(ValkeyModuleCtx *ctx,
                       ValkeyModuleKey *key,
                       const char *delta,
                       size_t delta_len,
                       uint64_t remote_hlc,
                       uint16_t remote_origin,
                       uint64_t failover_epoch,
                       const char *origin_replid);
    int (*merge_state)(ValkeyModuleCtx *ctx,
                       ValkeyModuleKey *key,
                       const char *state,
                       size_t state_len,
                       uint64_t remote_hlc,
                       uint16_t remote_origin,
                       uint64_t failover_epoch,
                       const char *origin_replid);
    size_t (*gc_tombstones)(void *crdt_val, uint64_t stable_horizon_hlc);
    void (*slot_export_meta)(ValkeyModuleIO *io, void *crdt_val);
    int (*on_tombstone_reset)(ValkeyModuleCtx *ctx,
                              ValkeyModuleKey *key,
                              uint64_t del_hlc,
                              uint16_t remote_origin,
                              uint64_t failover_epoch,
                              const char *origin_replid);
    int (*encode_state)(ValkeyModuleCtx *ctx,
                        ValkeyModuleKey *key,
                        ValkeyModuleString **out_state);
} ValkeyModuleAACRDTMethodsV2;
#endif /* VALKEYMODULE_AACRDT_VERSION */
#endif /* VALKEYMODULE_H */

#ifdef __cplusplus
}
#endif

#endif /* VALKEY_AA_SHARED_CONTRACT_H */
