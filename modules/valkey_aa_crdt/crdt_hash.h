#ifndef CRDT_HASH_H
#define CRDT_HASH_H

#include "crdt_common.h"
#include "crdt_pncounter.h"

#define CRDT_LP_MAX_FIELDS 512
#define CRDT_LP_MAX_ELEM_BYTES 64
#define CRDT_HASH_TTL_PROMOTE_MAX_BYTES 10240

typedef enum aaHashFieldKind {
    HF_TOMB = 0,
    HF_STR = 1,
    HF_PN = 2
} aaHashFieldKind;

typedef struct aaHashField {
    char *field;
    size_t field_len;
    uint64_t hash;
    uint8_t kind;
    uint64_t val_hlc;
    uint16_t val_deployment;
    uint64_t tomb_hlc;
    uint16_t tomb_deployment;
    int64_t expire_at_ms; /* -1 = no expire */
    uint64_t ttl_hlc;
    uint16_t ttl_deployment;
    char *val;
    size_t val_len;
    aaPNCounter *pn;
    struct aaHashField *next;
} aaHashField;

typedef struct aaHashDict {
    aaHashField **buckets;
    size_t num_buckets;
    size_t active_count;
    size_t total_entries;
} aaHashDict;

typedef struct crdtListpack {
    uint32_t used;
    uint32_t cap;
    uint16_t num_entries; /* live + tombstones */
    uint16_t active_count;
    uint8_t buf[];
} crdtListpack;

typedef struct aaHash {
    uint64_t reset_hlc;
    uint16_t reset_deployment;
    uint8_t is_dict; /* 0 = crdtListpack, 1 = aaHashDict */
    uint8_t reserved;
    uint64_t base_hlc;
    uint16_t base_deployment;
    union {
        crdtListpack *lp;
        aaHashDict *dict;
    } u;
} aaHash;

typedef struct aaHashPair {
    char *field;
    size_t field_len;
    char *val;
    size_t val_len;
} aaHashPair;

aaHash *aaHashCreate(void);
aaHash *aaHashClone(const aaHash *src);
void aaHashFree(aaHash *h);
size_t aaHashMemUsage(const aaHash *h);

/* Queries (pass current epoch ms so expired fields transition deterministically without now_hlc) */
size_t aaHashLen(aaHash *h, int64_t now_ms);
int aaHashIsLogicallyEmpty(aaHash *h, int64_t now_ms);
int aaHashExists(aaHash *h, const char *field, size_t flen, int64_t now_ms);
/* Returns 1 if found (caller must crdt_free(*out_val)), 0 if missing. */
int aaHashGet(aaHash *h, const char *field, size_t flen, int64_t now_ms, char **out_val, size_t *out_len);
/* Returns count of pairs (caller frees via aaHashFreePairs). */
size_t aaHashGetAll(aaHash *h, int64_t now_ms, aaHashPair **out_pairs);
void aaHashFreePairs(aaHashPair *pairs, size_t count);
/* Returns remaining TTL in ms (>=0), -1 if persistent, -2 if field does not exist. */
int64_t aaHashFieldTTL(aaHash *h, const char *field, size_t flen, int64_t now_ms, int in_millis);

/* Local mutations: return count of created/updated/deleted fields; out_delta populated if >=1 mutated. */
int aaHashLocalSet(aaHash *h,
                   const char *const *fields,
                   const size_t *flens,
                   const char *const *vals,
                   const size_t *vlens,
                   size_t n,
                   int64_t expire_at_ms, /* -1 if none, -2 if keep_ttl */
                   int64_t now_ms,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   int *out_created);

int aaHashLocalDel(aaHash *h,
                   const char *const *fields,
                   const size_t *flens,
                   size_t n,
                   int64_t now_ms,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta);

int aaHashLocalIncrBy(aaHash *h,
                      const char *field,
                      size_t flen,
                      int64_t delta,
                      int64_t now_ms,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      uint64_t writer_epoch,
                      uint64_t replid_tag,
                      crdtBuf *out_delta,
                      char *out_buf,
                      size_t out_buf_sz,
                      size_t *out_len,
                      const char **err_msg);

int aaHashLocalIncrByFloat(aaHash *h,
                           const char *field,
                           size_t flen,
                           const char *incr_str,
                           size_t incr_len,
                           int64_t now_ms,
                           uint64_t hlc,
                           uint16_t deployment_id,
                           uint64_t writer_epoch,
                           uint64_t replid_tag,
                           crdtBuf *out_delta,
                           char *out_buf,
                           size_t out_buf_sz,
                           size_t *out_len,
                           const char **err_msg);

/* Field TTL flags matching Valkey HEXPIRE */
#define AA_HEXPIRE_NX (1U << 0)
#define AA_HEXPIRE_XX (1U << 1)
#define AA_HEXPIRE_GT (1U << 2)
#define AA_HEXPIRE_LT (1U << 3)

/* out_results[i] receives Valkey HEXPIRE/HPERSIST return codes (-2, 0, 1, 2 or -1 for HPERSIST). */
int aaHashLocalExpire(aaHash *h,
                      const char *const *fields,
                      const size_t *flens,
                      size_t n,
                      int64_t abs_expire_ms, /* -1 for HPERSIST */
                      unsigned cond_flags,
                      int64_t now_ms,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      int *out_results,
                      crdtBuf *out_delta);

/* Pure stateless delta classification matching VALKEYMODULE_AACRDT_DELTA_* codes:
 * returns -1 (INVALID), 0 (MUTATION), or 1 (MAINTENANCE). */
int hashClassifyDelta(const char *delta, size_t delta_len);

/* Binary state codec (RDB & OP_CRDT_STATE); always writes v2, decodes v1 & v2 */
int aaHashEncodeState(const aaHash *h, crdtBuf *out);
aaHash *aaHashDecodeState(const char *buf, size_t len);

/* Replication merges & causal reset / GC */
int aaHashMergeDelta(aaHash *h,
                     const char *delta,
                     size_t delta_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment,
                     uint64_t writer_epoch,
                     uint64_t replid_tag);
int aaHashMergeState(aaHash *h,
                     const char *state,
                     size_t state_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment);
int aaHashMergeObject(aaHash *dst, const aaHash *src);
int aaHashOnReset(aaHash *h, uint64_t reset_hlc, uint16_t reset_deployment);
size_t aaHashGcTombstones(aaHash *h,
                          uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                          const void *ctx);
size_t aaHashGcWithArchive(aaHash *h,
                           uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                           const aaPNCounterGcOps *pn_ops);

#endif /* CRDT_HASH_H */
