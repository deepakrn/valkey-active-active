#ifndef CRDT_ZSET_H
#define CRDT_ZSET_H

#include "crdt_common.h"
#include "crdt_pncounter.h"

#define ZSET_STATE_VERSION     2
#define ZSET_DELTA_VERSION     2
#define ZSET_V2_MIN_OP_BYTES   12U
#define ZSET_V2_MIN_ENTRY_BYTES 12U

#define ZSET_V2_OP_SET        1
#define ZSET_V2_OP_REM        2
#define ZSET_V2_OP_PN_DELTA   3
#define ZSET_V2_OP_PN_ARCHIVE 4

#define ZSET_PARSE_OK        0
#define ZSET_PARSE_ERR_SYNTAX 1
#define ZSET_PARSE_ERR_PREC   2
#define ZSET_PARSE_ERR_RANGE  3

typedef struct aaZSetEntry {
    char *member;
    size_t member_len;
    uint64_t hash;
    uint64_t tomb_hlc;       /* Highest causal member-level ZREM/reset watermark */
    uint16_t tomb_deployment;
    uint8_t is_deleted;      /* 0 = live (pn != NULL), 1 = tombstone (pn == NULL) */
    aaPNCounter *pn;         /* Always is_float = 1 when is_deleted == 0 */
    crdt_i128 cached_score;  /* Derived from pnCounterEvalRawChecked(pn) for exact sort */
    struct aaZSetEntry *next;
} aaZSetEntry;

typedef struct aaZSet {
    uint64_t reset_hlc;
    uint16_t reset_deployment;
    aaZSetEntry **buckets;
    size_t num_buckets;
    size_t live_count;
    size_t total_entries;
    aaZSetEntry **sorted;    /* Derived cache of live entries sorted (cached_score asc, member bytes asc) */
    size_t sorted_len;
    int sorted_dirty;
} aaZSet;

typedef struct aaZSetItem {
    const char *member;
    size_t member_len;
    const aaPNCounter *pn;
    crdt_i128 score;
} aaZSetItem;

/* All public symbols carry the aaZSet prefix to avoid colliding with core Valkey symbols (e.g. zsetScore). */
aaZSet *aaZSetCreate(void);
aaZSet *aaZSetClone(const aaZSet *src);
void aaZSetFree(aaZSet *z);
size_t aaZSetMemUsage(const aaZSet *z);

/* Strict direct fixed-point decimal parser (10^18 scale, [-10^18, +10^18], max 18 fractional digits,
 * |exp10| <= 100, rejects whitespace/hex/NaN/inf/excess precision without delegation to pnParseFixed128). */
int aaZSetParseFixed128(const char *s, size_t len, crdt_i128 *out_scaled, int *out_err);
size_t aaZSetFormatScore(const aaPNCounter *pn, char *buf, size_t buflen);

/* Queries */
size_t aaZSetCard(const aaZSet *z);
int aaZSetScore(const aaZSet *z, const char *member, size_t len, crdt_i128 *out_score);
int aaZSetScoreFormat(const aaZSet *z, const char *member, size_t len, char *buf, size_t buflen);
int aaZSetIsLogicallyEmpty(const aaZSet *z);
int aaZSetHasPendingTombstones(const aaZSet *z);

/* Returns view pointers owned by z (valid until next mutation on z). Caller frees only *out_items array. */
size_t aaZSetRange(aaZSet *z, long long start, long long stop, aaZSetItem **out_items);

/* Local mutations: return count of newly added/removed live members (or 1 for ZINCRBY),
 * 0 if dropped behind active reset watermark, or -1 on error/OOM (err_msg set). */
int aaZSetLocalAdd(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   const crdt_i128 *scaled_scores,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   const char **err_msg);

int aaZSetLocalRem(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   const char **err_msg);

int aaZSetLocalIncrBy(aaZSet *z,
                      const char *member,
                      size_t member_len,
                      crdt_i128 scaled_delta,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      uint64_t writer_epoch,
                      uint64_t replid_tag,
                      char *out_buf,
                      size_t out_buf_sz,
                      size_t *out_len,
                      crdtBuf *out_delta,
                      const char **err_msg);

/* Versioned v2-only binary state codec (RDB & AA_OP_CRDT_STATE). */
int aaZSetEncodeState(const aaZSet *z, crdtBuf *out);
aaZSet *aaZSetDecodeState(const char *buf, size_t len);

/* Stateless delta classification matching VALKEYMODULE_AACRDT_DELTA_* codes:
 * -1 (INVALID), 0 (MUTATION), or 1 (MAINTENANCE). */
int aaZSetClassifyDelta(const char *delta, size_t delta_len);

/* Replication merges (atomic via staging clone on error/OOM) & causal reset / archive GC. */
int aaZSetMergeDelta(aaZSet *z,
                     const char *delta,
                     size_t delta_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment,
                     uint64_t writer_epoch,
                     uint64_t replid_tag);
int aaZSetMergeState(aaZSet *z,
                     const char *state,
                     size_t state_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment);
int aaZSetMergeObject(aaZSet *dst, const aaZSet *src);
int aaZSetOnReset(aaZSet *z, uint64_t reset_hlc, uint16_t reset_deployment);
size_t aaZSetGcWithArchive(aaZSet *z,
                           uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                           const aaPNCounterGcOps *pn_ops);

#endif /* CRDT_ZSET_H */
