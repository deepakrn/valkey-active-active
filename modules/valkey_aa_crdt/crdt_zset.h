#ifndef CRDT_ZSET_H
#define CRDT_ZSET_H

#include "crdt_common.h"

#define ZSET_STATE_VERSION 1
#define ZSET_DELTA_VERSION 1
#define ZSET_MIN_OP_BYTES  12

#define ZSET_OP_SET 1
#define ZSET_OP_REM 2

typedef struct aaZSetEntry {
    char *member;
    size_t member_len;
    uint64_t hash;
    double score;           /* always finite; -0.0 normalized to +0.0 */
    uint64_t hlc;
    uint16_t deployment_id;
    uint8_t is_deleted;     /* 0 = live member, 1 = tombstone */
    struct aaZSetEntry *next;
} aaZSetEntry;

typedef struct aaZSet {
    uint64_t reset_hlc;
    uint16_t reset_deployment;
    aaZSetEntry **buckets;
    size_t num_buckets;
    size_t live_count;
    size_t total_entries;
    aaZSetEntry **sorted;   /* derived cache of live entries sorted (score asc, member lex asc) */
    size_t sorted_len;
    int sorted_dirty;
} aaZSet;

typedef struct aaZSetItem {
    const char *member;
    size_t member_len;
    double score;
} aaZSetItem;

/* All public symbols carry the aaZSet prefix to avoid colliding with core Valkey symbols (e.g. zsetScore). */
aaZSet *aaZSetCreate(void);
aaZSet *aaZSetClone(const aaZSet *src);
void aaZSetFree(aaZSet *z);
size_t aaZSetMemUsage(const aaZSet *z);

/* Strict finite score parser (rejects NaN, +/-inf, empty, whitespace, hex floats; normalizes -0.0 -> +0.0). */
int aaZSetParseScore(const char *s, size_t len, double *out);
size_t aaZSetFormatScore(double score, char *buf, size_t buflen);

/* Queries */
size_t aaZSetCard(const aaZSet *z);
int aaZSetScore(const aaZSet *z, const char *member, size_t len, double *out_score);
int aaZSetIsLogicallyEmpty(const aaZSet *z);
int aaZSetHasPendingTombstones(const aaZSet *z);

/* Returns view pointers owned by z (valid until next mutation on z). Caller frees only *out_items array. */
size_t aaZSetRange(aaZSet *z, long long start, long long stop, aaZSetItem **out_items);

/* Local mutations: return count of newly added/removed live members, or -1 on OOM.
 * out_delta is populated only when >= 1 op is emitted (caller calls crdtBufFree). */
int aaZSetLocalAdd(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   const double *scores,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta);

int aaZSetLocalRem(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta);

/* Versioned binary state codec (RDB & AA_OP_CRDT_STATE). */
int aaZSetEncodeState(const aaZSet *z, crdtBuf *out);
aaZSet *aaZSetDecodeState(const char *buf, size_t len);

/* Replication merges (atomic via staging clone on OOM) & causal reset / tombstone GC. */
int aaZSetMergeDelta(aaZSet *z,
                     const char *delta,
                     size_t delta_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment);
int aaZSetMergeState(aaZSet *z,
                     const char *state,
                     size_t state_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment);
int aaZSetMergeObject(aaZSet *dst, const aaZSet *src);
int aaZSetOnReset(aaZSet *z, uint64_t reset_hlc, uint16_t reset_deployment);
size_t aaZSetGcTombstones(aaZSet *z,
                          uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                          const void *ctx);

#endif /* CRDT_ZSET_H */
