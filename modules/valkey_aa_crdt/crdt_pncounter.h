#ifndef CRDT_PNCOUNTER_H
#define CRDT_PNCOUNTER_H

#include "crdt_common.h"

#if defined(__GNUC__) || defined(__clang__)
__extension__ typedef __int128 crdt_i128;
__extension__ typedef unsigned __int128 crdt_u128;
#else
typedef __int128 crdt_i128;
typedef unsigned __int128 crdt_u128;
#endif

#define PN_FP_SCALE 1000000000000000000ULL /* 10^18 fixed-point scale */
#define AA_PN_SLOTS_WARN_THRESHOLD 4096U
#define AA_MAX_PN_SLOTS_HARD       65535U
#define AA_MAX_PN_FOLDED           4096U

#define PN_SLOT_OK       0
#define PN_SLOT_ERR_OOM  1
#define PN_SLOT_ERR_CAP  2

#define PN_DELTA_OP_ARCHIVE    7
#define PN_DELTA_ARCHIVE_BYTES 78U

typedef struct aaPNWriterKey {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
} aaPNWriterKey; /* 24 B in-memory; 18 B packed LE on wire/disk */

typedef struct aaPNSlot {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t p_hlc;
    uint64_t n_hlc;
    crdt_u128 p_val; /* raw int when !is_float; scaled by 10^18 when is_float */
    crdt_u128 n_val;
} aaPNSlot;

/* PN_STATE_VERSION 3 keeps base_val (the initial string value) strictly separate from
 * archived_base (sum of folded retired writer slots). A scalar archived_gc_hlc watermark
 * would drop unseen concurrent folds with lower fold_hlc; instead, folded[] holds transient
 * per-writer markers carrying exact (folded_p, folded_n) only until global_floor_hlc strictly
 * passes folded_at_hlc across all active streams, keeping steady-state num_folded == 0 without
 * lost counts or double counts. */
typedef struct aaPNFoldedKey {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t max_writer_hlc; /* max(s->p_hlc, s->n_hlc) at fold time (reset guard) */
    uint64_t folded_at_hlc;  /* fresh aaNextLocalHlc() minted when folding */
    crdt_u128 folded_p;      /* transient exact p_val until marker purged past global_floor_hlc */
    crdt_u128 folded_n;      /* transient exact n_val until marker purged past global_floor_hlc */
} aaPNFoldedKey; /* 66 B packed LE on wire/disk */

typedef struct aaPNCounter {
    uint64_t reset_hlc;
    uint16_t reset_deployment;
    uint8_t is_float;
    uint8_t has_base;
    uint8_t has_archived;
    uint64_t base_hlc;
    uint16_t base_deployment;
    crdt_i128 base_val;                /* strictly initial string value (when has_base) */
    crdt_i128 archived_base;           /* strictly sum of folded retired (p_val - n_val) (when has_archived) */
    uint64_t archived_max_writer_hlc;  /* max writer HLC across already-purged retired writers */
    uint16_t archived_max_writer_deployment;
    uint64_t purged_max_folded_at_hlc; /* max fold_hlc across already-purged folded[] markers */
    aaPNSlot *slots;
    uint16_t num_slots;
    uint16_t cap_slots;
    aaPNFoldedKey *folded;
    uint16_t num_folded;
    uint16_t cap_folded;
} aaPNCounter;

typedef struct aaPNCounterGcOps {
    uint64_t (*query_global_floor)(const void *ctx);
    uint64_t (*query_writer_retired)(const void *ctx,
                                     uint16_t deployment_id,
                                     uint64_t writer_epoch,
                                     uint64_t replid_tag);
    int (*is_canonical_folder)(const void *ctx);
    /* When non-NULL, overrides is_canonical_folder per writer slot so a live
     * primary can fold its own superseded self_owned slots even when another
     * shard is the global canonical folder. */
    int (*is_canonical_for_writer)(const void *ctx,
                                   uint16_t deployment_id,
                                   uint64_t writer_epoch,
                                   uint64_t replid_tag);
    int (*alloc_fold_hlc)(const void *ctx, uint64_t *out_fold_hlc);
    int (*emit_archive_delta)(const void *ctx,
                              const char *delta,
                              size_t delta_len,
                              uint64_t fold_hlc);
    void (*mark_fold_incomplete)(const void *ctx);
    void (*mark_writer_fold_incomplete)(const void *ctx,
                                        uint16_t deployment_id,
                                        uint64_t writer_epoch,
                                        uint64_t replid_tag);
    const void *ctx;
} aaPNCounterGcOps;

aaPNCounter *pnCounterCreate(void);
aaPNCounter *pnCounterClone(const aaPNCounter *src);
void pnCounterFree(aaPNCounter *c);
size_t pnCounterMemUsage(const aaPNCounter *c);
size_t pnCounterSlotCount(const aaPNCounter *c);
size_t pnCounterFoldedCount(const aaPNCounter *c);

/* Parse existing OBJ_STRING into PN-Counter base; returns 1 on success, 0 on syntax/range err. */
int pnCounterInitFromString(aaPNCounter *c,
                            const char *s,
                            size_t len,
                            uint64_t base_hlc,
                            uint16_t base_deployment,
                            int as_float);

/* Parse decimal integer or float string into scaled/unscaled 128-bit integer. */
int pnParseInt64(const char *s, size_t len, int64_t *out);
int pnParseFixed128(const char *s, size_t len, crdt_i128 *out_scaled);

/* Format current counter value into buf (must hold >= 128 bytes). Returns formatted length. */
size_t pnCounterFormatValue(const aaPNCounter *c, char *buf, size_t buf_sz);

/* Apply local integer increment (delta can be negative). Returns 1 on success (delta_buf populated),
 * 0 on overflow/not-an-int error (err_msg set). */
int pnCounterApplyInt(aaPNCounter *c,
                      int64_t delta,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      uint64_t writer_epoch,
                      uint64_t replid_tag,
                      crdtBuf *out_delta,
                      const char **err_msg);

/* Apply local float increment (string token). Returns 1 on success, 0 on parse/overflow error. */
int pnCounterApplyFloatStr(aaPNCounter *c,
                           const char *incr_str,
                           size_t incr_len,
                           uint64_t hlc,
                           uint16_t deployment_id,
                           uint64_t writer_epoch,
                           uint64_t replid_tag,
                           crdtBuf *out_delta,
                           const char **err_msg);

/* Encode exact 78-byte LE PN_DELTA_OP_ARCHIVE (7) frame (trailing is_float byte). */
int pnCounterEncodeArchiveDelta(uint64_t reset_hlc,
                                uint16_t reset_deployment,
                                uint16_t writer_deployment_id,
                                uint64_t writer_epoch,
                                uint64_t replid_tag,
                                crdt_u128 p_val,
                                crdt_u128 n_val,
                                uint64_t max_writer_hlc,
                                uint64_t fold_hlc,
                                uint8_t is_float,
                                crdtBuf *out);

/* Fold retired slots into archived_base (canonical folder only) and purge settled folded[]
 * markers strictly past global_floor_hlc. Returns total slots folded + markers purged. */
size_t pnCounterGcArchive(aaPNCounter *c, const aaPNCounterGcOps *ops);

/* Encode/decode full state (for OP_CRDT_STATE and RDB save/load). Always writes v3; decodes v1, v2 & v3. */
int pnCounterEncodeState(const aaPNCounter *c, crdtBuf *out);
aaPNCounter *pnCounterDecodeState(const char *buf, size_t len);

/* Pure stateless delta classification matching VALKEYMODULE_AACRDT_DELTA_* codes:
 * returns -1 (INVALID), 0 (MUTATION), or 1 (MAINTENANCE). */
int pnClassifyDelta(const char *delta, size_t delta_len);

/* Merge incoming OP_CRDT_DELTA or OP_CRDT_STATE; returns 1 if state changed, 0 if no-op/stale, -1 on corrupt/error. */
int pnCounterMergeDeltaEx(aaPNCounter *c,
                          const char *delta,
                          size_t delta_len,
                          uint64_t remote_hlc,
                          uint16_t remote_deployment,
                          uint64_t writer_epoch,
                          uint64_t replid_tag,
                          int *out_err);
int pnCounterMergeDelta(aaPNCounter *c,
                        const char *delta,
                        size_t delta_len,
                        uint64_t remote_hlc,
                        uint16_t remote_deployment,
                        uint64_t writer_epoch,
                        uint64_t replid_tag);
int pnCounterMergeStateEx(aaPNCounter *c,
                          const char *state,
                          size_t state_len,
                          uint64_t remote_hlc,
                          uint16_t remote_deployment,
                          int *out_err);
int pnCounterMergeState(aaPNCounter *c,
                        const char *state,
                        size_t state_len,
                        uint64_t remote_hlc,
                        uint16_t remote_deployment);
int pnCounterMergeObjectEx(aaPNCounter *dst, const aaPNCounter *src, int *out_err);
int pnCounterMergeObject(aaPNCounter *dst, const aaPNCounter *src);

/* Causal reset epoch (DEL@200 vs INCR@250 / SET@105 vs INCR@110). Returns 1 if anything changed. */
int pnCounterOnReset(aaPNCounter *c, uint64_t reset_hlc, uint16_t reset_deployment);

/* Returns 1 if counter has zero surviving slots/base/archived state (still logically "0" if existing key). */
int pnCounterIsEmptyAfterReset(const aaPNCounter *c);

#endif /* CRDT_PNCOUNTER_H */
