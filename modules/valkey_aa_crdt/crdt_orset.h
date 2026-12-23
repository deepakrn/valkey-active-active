#ifndef CRDT_ORSET_H
#define CRDT_ORSET_H

#include "crdt_common.h"

#define CRDT_INTSET_MAX_ELEMS 512

typedef struct aaORDot {
    uint64_t hlc;
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
} aaORDot;

typedef struct aaORTombDot {
    uint64_t dot_hlc;
    uint16_t dot_deployment;
    uint64_t dot_epoch;
    uint64_t dot_replid_tag;
    uint64_t del_hlc;
    uint16_t del_deployment;
    uint64_t del_epoch;
    uint64_t del_replid_tag;
} aaORTombDot;

/* Compact intset + sparse LEB128 dot overrides & tombstones (<= 512 integers). */
typedef struct crdtIntset {
    uint32_t encoding;   /* 2, 4, or 8 bytes per active integer */
    uint32_t length;     /* number of active sorted integers */
    uint32_t cap;        /* allocated integer slots */
    uint32_t delta_len;  /* used bytes in sparse LEB128 tail */
    uint32_t delta_cap;  /* allocated bytes in sparse LEB128 tail */
    uint8_t data[];      /* [cap * encoding bytes][delta_cap bytes] */
} crdtIntset;

typedef struct aaORHashEntry {
    char *member;
    size_t len;
    uint64_t hash;
    aaORDot *dots;
    uint32_t num_dots;
    uint32_t cap_dots;
    aaORTombDot *tombs;
    uint32_t num_tombs;
    uint32_t cap_tombs;
    struct aaORHashEntry *next;
} aaORHashEntry;

typedef struct aaORHash {
    aaORHashEntry **buckets;
    size_t num_buckets;
    size_t active_count; /* entries with num_dots > 0 */
    size_t total_entries;
} aaORHash;

typedef struct aaORSet {
    uint64_t reset_hlc;
    uint16_t reset_deployment;
    uint8_t is_hash;      /* 0 = crdtIntset, 1 = aaORHash */
    uint8_t reserved;
    uint64_t base_hlc;       /* container-base HLC for crdtIntset */
    uint16_t base_deployment;    /* container-base origin for crdtIntset */
    uint64_t base_epoch;     /* container-base writer epoch for crdtIntset */
    uint64_t base_replid_tag;/* container-base replid tag for crdtIntset */
    union {
        crdtIntset *is;
        aaORHash *ht;
    } u;
} aaORSet;

aaORSet *orSetCreate(void);
aaORSet *orSetClone(const aaORSet *src);
void orSetFree(aaORSet *s);
size_t orSetMemUsage(const aaORSet *s);

/* Queries */
size_t orSetCard(const aaORSet *s);
int orSetIsMember(const aaORSet *s, const char *mem, size_t len);
int orSetIsLogicallyEmpty(const aaORSet *s);
int orSetHasPendingTombstones(const aaORSet *s);

/* Collect all active members (caller frees array with orSetFreeMembersList). */
typedef struct aaORMemberSlice {
    char *ptr; /* owned copy if allocated, or direct view; always freed by orSetFreeMembersList */
    size_t len;
} aaORMemberSlice;

size_t orSetMembers(const aaORSet *s, aaORMemberSlice **out_list);
void orSetFreeMembersList(aaORMemberSlice *list, size_t count);

/* Local mutations: return number of newly added/removed elements (or popped count).
 * out_delta is initialized & populated only if >= 1 mutation occurred (call crdtBufFree). */
int orSetLocalAdd(aaORSet *s,
                  const char *const *members,
                  const size_t *lens,
                  size_t n,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  crdtBuf *out_delta);

int orSetLocalRem(aaORSet *s,
                  const char *const *members,
                  const size_t *lens,
                  size_t n,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  crdtBuf *out_delta);

int orSetLocalPop(aaORSet *s,
                  size_t count,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  aaORMemberSlice **out_popped,
                  size_t *out_popped_n,
                  crdtBuf *out_delta);

/* Binary state codec (RDB & OP_CRDT_STATE); always writes v2, decodes v1 & v2 */
int orSetEncodeState(const aaORSet *s, crdtBuf *out);
aaORSet *orSetDecodeState(const char *buf, size_t len);

/* Replication merges & causal reset / GC */
int orSetMergeDelta(aaORSet *s,
                    const char *delta,
                    size_t delta_len,
                    uint64_t remote_hlc,
                    uint16_t remote_deployment,
                    uint64_t writer_epoch,
                    uint64_t replid_tag);
int orSetMergeState(aaORSet *s,
                    const char *state,
                    size_t state_len,
                    uint64_t remote_hlc,
                    uint16_t remote_deployment);
int orSetMergeObject(aaORSet *dst, const aaORSet *src);
int orSetOnReset(aaORSet *s, uint64_t reset_hlc, uint16_t reset_deployment);
size_t orSetGcTombstones(aaORSet *s,
                         uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                         const void *ctx);

#endif /* CRDT_ORSET_H */
