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
#define AA_EMBED_THRESHOLD_DEFAULT 128U

#define AA_EPOCH_MODE_STANDALONE 1
#define AA_EPOCH_MODE_CLUSTER    2

#define AA_REPLID_SIZE 40

/* Same-deployment equal-(hlc, deployment_id) canonical kind ranks.
 * Using a zero-RAM total order (kind rank + payload bytes + ABSTTL) guarantees
 * associative convergence across 3+ deployments without maintaining an evictable
 * tie-break cache that could drop entries unevenly under memory pressure. */
#define AA_TIE_RANK_LIVE_STR 1
#define AA_TIE_RANK_CRDT 2
#define AA_TIE_RANK_TOMBSTONE 3
#define AA_TIE_RANK_FLUSH 4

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

#ifdef __cplusplus
}
#endif

#endif /* VALKEY_AA_SHARED_CONTRACT_H */
