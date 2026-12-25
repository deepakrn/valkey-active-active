#include "crdt_zset.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZSET_INIT_BUCKETS 16

static double zsetNormZero(double v) {
    return (v == 0.0) ? 0.0 : v;
}

static uint64_t zsetDoubleToBits(double v) {
    v = zsetNormZero(v);
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static double zsetBitsToDouble(uint64_t u) {
    double v = 0.0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

int aaZSetParseScore(const char *s, size_t len, double *out) {
    if (!s || len == 0 || len > 128 || !out) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (isspace(ch) || ch == 'x' || ch == 'X' || ch == '\0') return 0;
    }
    char tmp[129];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    errno = 0;
    char *end = NULL;
    double val = strtod(tmp, &end);
    if (end != tmp + len) return 0;
    if (!isfinite(val)) return 0;
    if (errno == ERANGE && fabs(val) >= HUGE_VAL) return 0;
    *out = zsetNormZero(val);
    return 1;
}

size_t aaZSetFormatScore(double score, char *buf, size_t buflen) {
    if (!buf || buflen < 4) return 0;
    score = zsetNormZero(score);
    if (score == 0.0) {
        buf[0] = '0';
        buf[1] = '\0';
        return 1;
    }
    int n = snprintf(buf, buflen, "%.17g", score);
    if (n <= 0 || (size_t)n >= buflen) return 0;
    return (size_t)n;
}

static void zsetInvalidateSorted(aaZSet *z) {
    z->sorted_dirty = 1;
}

static void zsetSwapContents(aaZSet *dst, aaZSet *src) {
    aaZSet tmp = *dst;
    *dst = *src;
    *src = tmp;
}

static void zsetRehashIfNeeded(aaZSet *z) {
    if (z->total_entries * 4 <= z->num_buckets * 3) return;
    size_t ncap = z->num_buckets * 2;
    aaZSetEntry **nb = (aaZSetEntry **)crdt_calloc(ncap, sizeof(aaZSetEntry *));
    if (!nb) return;
    for (size_t i = 0; i < z->num_buckets; i++) {
        aaZSetEntry *e = z->buckets[i];
        while (e) {
            aaZSetEntry *next = e->next;
            size_t idx = (size_t)(e->hash & (uint64_t)(ncap - 1));
            e->next = nb[idx];
            nb[idx] = e;
            e = next;
        }
    }
    crdt_free(z->buckets);
    z->buckets = nb;
    z->num_buckets = ncap;
}

static aaZSetEntry *zsetFind(const aaZSet *z, const char *mem, size_t len, uint64_t h) {
    if (!z || !z->buckets || z->num_buckets == 0) return NULL;
    size_t idx = (size_t)(h & (uint64_t)(z->num_buckets - 1));
    for (aaZSetEntry *e = z->buckets[idx]; e; e = e->next) {
        if (e->hash == h && e->member_len == len && (len == 0 || memcmp(e->member, mem, len) == 0)) {
            return e;
        }
    }
    return NULL;
}

static aaZSetEntry *zsetInsertNew(aaZSet *z,
                                  const char *mem,
                                  size_t len,
                                  uint64_t h,
                                  double score,
                                  uint64_t hlc,
                                  uint16_t dep,
                                  uint8_t is_deleted) {
    zsetRehashIfNeeded(z);
    aaZSetEntry *e = (aaZSetEntry *)crdt_calloc(1, sizeof(aaZSetEntry));
    if (!e) return NULL;
    e->member = crdt_strdup_n(mem, len);
    if (!e->member) {
        crdt_free(e);
        return NULL;
    }
    e->member_len = len;
    e->hash = h;
    e->score = is_deleted ? 0.0 : zsetNormZero(score);
    e->hlc = hlc;
    e->deployment_id = dep;
    e->is_deleted = is_deleted ? 1 : 0;
    size_t idx = (size_t)(h & (uint64_t)(z->num_buckets - 1));
    e->next = z->buckets[idx];
    z->buckets[idx] = e;
    z->total_entries++;
    if (!e->is_deleted) {
        z->live_count++;
        zsetInvalidateSorted(z);
    }
    return e;
}

aaZSet *aaZSetCreate(void) {
    aaZSet *z = (aaZSet *)crdt_calloc(1, sizeof(aaZSet));
    if (!z) return NULL;
    z->buckets = (aaZSetEntry **)crdt_calloc(ZSET_INIT_BUCKETS, sizeof(aaZSetEntry *));
    if (!z->buckets) {
        crdt_free(z);
        return NULL;
    }
    z->num_buckets = ZSET_INIT_BUCKETS;
    z->sorted_dirty = 1;
    return z;
}

void aaZSetFree(aaZSet *z) {
    if (!z) return;
    if (z->buckets) {
        for (size_t i = 0; i < z->num_buckets; i++) {
            aaZSetEntry *e = z->buckets[i];
            while (e) {
                aaZSetEntry *next = e->next;
                crdt_free(e->member);
                crdt_free(e);
                e = next;
            }
        }
        crdt_free(z->buckets);
    }
    crdt_free(z->sorted);
    crdt_free(z);
}

aaZSet *aaZSetClone(const aaZSet *src) {
    if (!src) return NULL;
    aaZSet *dst = aaZSetCreate();
    if (!dst) return NULL;
    dst->reset_hlc = src->reset_hlc;
    dst->reset_deployment = src->reset_deployment;
    for (size_t i = 0; i < src->num_buckets; i++) {
        for (const aaZSetEntry *e = src->buckets[i]; e; e = e->next) {
            if (!zsetInsertNew(dst, e->member, e->member_len, e->hash,
                               e->score, e->hlc, e->deployment_id, e->is_deleted)) {
                aaZSetFree(dst);
                return NULL;
            }
        }
    }
    return dst;
}

size_t aaZSetMemUsage(const aaZSet *z) {
    if (!z) return 0;
    size_t bytes = crdt_usable((void *)z, sizeof(aaZSet));
    if (z->buckets) bytes += crdt_usable(z->buckets, z->num_buckets * sizeof(aaZSetEntry *));
    if (z->sorted) bytes += crdt_usable(z->sorted, z->sorted_len * sizeof(aaZSetEntry *));
    for (size_t i = 0; i < z->num_buckets; i++) {
        for (const aaZSetEntry *e = z->buckets[i]; e; e = e->next) {
            bytes += crdt_usable((void *)e, sizeof(aaZSetEntry));
            bytes += crdt_usable(e->member, e->member_len + 1);
        }
    }
    return bytes;
}

size_t aaZSetCard(const aaZSet *z) {
    return z ? z->live_count : 0;
}

int aaZSetScore(const aaZSet *z, const char *member, size_t len, double *out_score) {
    if (!z || !member) return 0;
    uint64_t h = crdtHashBytes(member, len);
    const aaZSetEntry *e = zsetFind(z, member, len, h);
    if (!e || e->is_deleted) return 0;
    if (out_score) *out_score = zsetNormZero(e->score);
    return 1;
}

int aaZSetIsLogicallyEmpty(const aaZSet *z) {
    return !z || z->live_count == 0;
}

int aaZSetHasPendingTombstones(const aaZSet *z) {
    return z && z->total_entries > z->live_count;
}

static int zsetEntryCmp(const void *pa, const void *pb) {
    const aaZSetEntry *a = *(const aaZSetEntry *const *)pa;
    const aaZSetEntry *b = *(const aaZSetEntry *const *)pb;
    if (a->score < b->score) return -1;
    if (a->score > b->score) return 1;
    size_t minl = a->member_len < b->member_len ? a->member_len : b->member_len;
    if (minl > 0) {
        int c = memcmp(a->member, b->member, minl);
        if (c != 0) return c;
    }
    if (a->member_len < b->member_len) return -1;
    if (a->member_len > b->member_len) return 1;
    return 0;
}

static int zsetEnsureSorted(aaZSet *z) {
    if (!z->sorted_dirty) return 1;
    crdt_free(z->sorted);
    z->sorted = NULL;
    z->sorted_len = 0;
    if (z->live_count == 0) {
        z->sorted_dirty = 0;
        return 1;
    }
    aaZSetEntry **arr = (aaZSetEntry **)crdt_malloc(z->live_count * sizeof(aaZSetEntry *));
    if (!arr) return 0;
    size_t k = 0;
    for (size_t i = 0; i < z->num_buckets; i++) {
        for (aaZSetEntry *e = z->buckets[i]; e; e = e->next) {
            if (!e->is_deleted) arr[k++] = e;
        }
    }
    qsort(arr, k, sizeof(aaZSetEntry *), zsetEntryCmp);
    z->sorted = arr;
    z->sorted_len = k;
    z->sorted_dirty = 0;
    return 1;
}

size_t aaZSetRange(aaZSet *z, long long start, long long stop, aaZSetItem **out_items) {
    if (out_items) *out_items = NULL;
    if (!z || z->live_count == 0 || !out_items) return 0;
    if (!zsetEnsureSorted(z)) return 0;
    long long llen = (long long)z->sorted_len;
    if (start < 0) start = llen + start;
    if (stop < 0) stop = llen + stop;
    if (start < 0) start = 0;
    if (stop >= llen) stop = llen - 1;
    if (start > stop || start >= llen) return 0;
    size_t count = (size_t)(stop - start + 1);
    aaZSetItem *items = (aaZSetItem *)crdt_malloc(count * sizeof(aaZSetItem));
    if (!items) return 0;
    for (size_t i = 0; i < count; i++) {
        const aaZSetEntry *e = z->sorted[(size_t)start + i];
        items[i].member = e->member;
        items[i].member_len = e->member_len;
        items[i].score = e->score;
    }
    *out_items = items;
    return count;
}

/* Returns: 1 if state changed, 0 if ignored/idempotent, -1 on OOM. */
static int zsetApplyEntry(aaZSet *z,
                          const char *mem,
                          size_t len,
                          uint8_t is_deleted,
                          double score,
                          uint64_t hlc,
                          uint16_t dep) {
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, dep, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    score = is_deleted ? 0.0 : zsetNormZero(score);
    uint64_t h = crdtHashBytes(mem, len);
    aaZSetEntry *e = zsetFind(z, mem, len, h);
    if (!e) {
        return zsetInsertNew(z, mem, len, h, score, hlc, dep, is_deleted) ? 1 : -1;
    }
    int cmp = aaHlcCompare(hlc, dep, e->hlc, e->deployment_id);
    if (cmp < 0) return 0;
    if (cmp == 0) {
        if (is_deleted == e->is_deleted) {
            if (!is_deleted && score > e->score) {
                e->score = score;
                zsetInvalidateSorted(z);
                return 1;
            }
            return 0;
        }
        /* Equal (hlc, deployment_id): removal tombstone wins over live score write. */
        if (is_deleted) {
            e->is_deleted = 1;
            e->score = 0.0;
            z->live_count--;
            zsetInvalidateSorted(z);
            return 1;
        }
        return 0;
    }
    /* cmp > 0: newer write or removal wins outright. */
    int was_live = !e->is_deleted;
    int now_live = !is_deleted;
    e->hlc = hlc;
    e->deployment_id = dep;
    e->is_deleted = is_deleted ? 1 : 0;
    e->score = is_deleted ? 0.0 : score;
    if (was_live && !now_live) {
        z->live_count--;
        zsetInvalidateSorted(z);
    } else if (!was_live && now_live) {
        z->live_count++;
        zsetInvalidateSorted(z);
    } else if (was_live && now_live) {
        zsetInvalidateSorted(z);
    }
    return 1;
}

typedef struct zsetParsedOp {
    uint8_t op;
    uint64_t hlc;
    uint16_t dep;
    const char *member;
    size_t member_len;
    double score;
} zsetParsedOp;

static int zsetEncodeOpsHeader(crdtBuf *out, uint64_t count) {
    crdtBufInit(out);
    if (!crdtBufPutU8(out, ZSET_DELTA_VERSION) || !crdtBufPutULEB128(out, count)) {
        crdtBufFree(out);
        return 0;
    }
    return 1;
}

static int zsetEncodeOneOp(crdtBuf *out,
                           uint8_t op,
                           uint64_t hlc,
                           uint16_t dep,
                           const char *mem,
                           size_t len,
                           double score) {
    if (!crdtBufPutU8(out, op) ||
        !crdtBufPutU64(out, hlc) ||
        !crdtBufPutU16(out, dep) ||
        !crdtBufPutLenBytes(out, mem, len)) {
        return 0;
    }
    if (op == ZSET_OP_SET) {
        if (!crdtBufPutU64(out, zsetDoubleToBits(score))) return 0;
    }
    return 1;
}

int aaZSetLocalAdd(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   const double *scores,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta) {
    crdtBufInit(out_delta);
    if (!z || n == 0) return z ? 0 : -1;

    /* Skip ops at or below the key's active reset watermark (avoids phantom empty key / bogus delta). */
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, deployment_id, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }

    /* Deduplicate repeated members in the same ZADD (last score wins). O(N^2) in batch size. */
    size_t *last_idx = (size_t *)crdt_malloc(n * sizeof(size_t));
    if (!last_idx) return -1;
    size_t uniq = 0;
    for (size_t i = 0; i < n; i++) {
        int dup = 0;
        for (size_t j = 0; j < uniq; j++) {
            size_t k = last_idx[j];
            if (lens[k] == lens[i] && (lens[i] == 0 || memcmp(members[k], members[i], lens[i]) == 0)) {
                last_idx[j] = i;
                dup = 1;
                break;
            }
        }
        if (!dup) last_idx[uniq++] = i;
    }

    aaZSet *staged = aaZSetClone(z);
    if (!staged) {
        crdt_free(last_idx);
        return -1;
    }
    if (!zsetEncodeOpsHeader(out_delta, (uint64_t)uniq)) {
        aaZSetFree(staged);
        crdt_free(last_idx);
        return -1;
    }
    int added = 0;
    for (size_t j = 0; j < uniq; j++) {
        size_t i = last_idx[j];
        double sc = zsetNormZero(scores[i]);
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *existing = zsetFind(staged, members[i], lens[i], h);
        int was_live = (existing && !existing->is_deleted);
        if (zsetApplyEntry(staged, members[i], lens[i], 0, sc, hlc, deployment_id) < 0) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(last_idx);
            return -1;
        }
        const aaZSetEntry *after = zsetFind(staged, members[i], lens[i], h);
        int now_live = (after && !after->is_deleted);
        if (!was_live && now_live) added++;
        if (!zsetEncodeOneOp(out_delta, ZSET_OP_SET, hlc, deployment_id, members[i], lens[i], sc)) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(last_idx);
            return -1;
        }
    }
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    crdt_free(last_idx);
    return added;
}

int aaZSetLocalRem(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta) {
    crdtBufInit(out_delta);
    if (!z || n == 0 || z->live_count == 0) return z ? 0 : -1;

    if (z->reset_hlc != 0 && aaHlcCompare(hlc, deployment_id, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }

    size_t *rem_idx = (size_t *)crdt_malloc(n * sizeof(size_t));
    if (!rem_idx) return -1;
    size_t rem_n = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *e = zsetFind(z, members[i], lens[i], h);
        if (!e || e->is_deleted) continue;
        int dup = 0;
        for (size_t j = 0; j < rem_n; j++) {
            size_t k = rem_idx[j];
            if (lens[k] == lens[i] && (lens[i] == 0 || memcmp(members[k], members[i], lens[i]) == 0)) {
                dup = 1;
                break;
            }
        }
        if (!dup) rem_idx[rem_n++] = i;
    }
    if (rem_n == 0) {
        crdt_free(rem_idx);
        return 0;
    }

    aaZSet *staged = aaZSetClone(z);
    if (!staged) {
        crdt_free(rem_idx);
        return -1;
    }
    if (!zsetEncodeOpsHeader(out_delta, (uint64_t)rem_n)) {
        aaZSetFree(staged);
        crdt_free(rem_idx);
        return -1;
    }
    int removed = 0;
    for (size_t j = 0; j < rem_n; j++) {
        size_t i = rem_idx[j];
        int rc = zsetApplyEntry(staged, members[i], lens[i], 1, 0.0, hlc, deployment_id);
        if (rc < 0) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(rem_idx);
            return -1;
        }
        if (rc > 0) removed++;
        if (!zsetEncodeOneOp(out_delta, ZSET_OP_REM, hlc, deployment_id, members[i], lens[i], 0.0)) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(rem_idx);
            return -1;
        }
    }
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    crdt_free(rem_idx);
    return removed;
}

int aaZSetEncodeState(const aaZSet *z, crdtBuf *out) {
    crdtBufInit(out);
    if (!z) return 0;
    if (!crdtBufPutU8(out, ZSET_STATE_VERSION) ||
        !crdtBufPutU64(out, z->reset_hlc) ||
        !crdtBufPutU16(out, z->reset_deployment) ||
        !crdtBufPutULEB128(out, (uint64_t)z->total_entries)) {
        crdtBufFree(out);
        return 0;
    }
    for (size_t i = 0; i < z->num_buckets; i++) {
        for (const aaZSetEntry *e = z->buckets[i]; e; e = e->next) {
            if (!crdtBufPutU8(out, e->is_deleted ? 1 : 0) ||
                !crdtBufPutU64(out, e->hlc) ||
                !crdtBufPutU16(out, e->deployment_id) ||
                !crdtBufPutLenBytes(out, e->member, e->member_len)) {
                crdtBufFree(out);
                return 0;
            }
            if (!e->is_deleted) {
                if (!crdtBufPutU64(out, zsetDoubleToBits(e->score))) {
                    crdtBufFree(out);
                    return 0;
                }
            }
        }
    }
    return 1;
}

aaZSet *aaZSetDecodeState(const char *buf, size_t len) {
    if (!buf || len == 0) return NULL;
    crdtReader r;
    crdtReaderInit(&r, buf, len);
    uint8_t ver = 0;
    uint64_t reset_hlc = 0, count = 0;
    uint16_t reset_dep = 0;
    if (!crdtReadU8(&r, &ver) || ver != ZSET_STATE_VERSION ||
        !crdtReadU64(&r, &reset_hlc) ||
        !crdtReadU16(&r, &reset_dep) ||
        !crdtReadULEB128(&r, &count)) {
        return NULL;
    }
    if (reset_hlc == 0 && reset_dep != 0) return NULL;
    if (count > (uint64_t)(r.end - r.p) / ZSET_MIN_OP_BYTES) return NULL;
    aaZSet *z = aaZSetCreate();
    if (!z) return NULL;
    z->reset_hlc = reset_hlc;
    z->reset_deployment = reset_dep;
    for (uint64_t i = 0; i < count; i++) {
        uint8_t is_del = 0;
        uint64_t hlc = 0;
        uint16_t dep = 0;
        const char *mp = NULL;
        size_t ml = 0;
        double score = 0.0;
        if (!crdtReadU8(&r, &is_del) || is_del > 1 ||
            !crdtReadU64(&r, &hlc) || hlc == 0 ||
            !crdtReadU16(&r, &dep) || dep == 0 ||
            !crdtReadLenBytes(&r, &mp, &ml)) {
            aaZSetFree(z);
            return NULL;
        }
        if (reset_hlc != 0 && aaHlcCompare(hlc, dep, reset_hlc, reset_dep) <= 0) {
            aaZSetFree(z);
            return NULL;
        }
        if (!is_del) {
            uint64_t bits = 0;
            if (!crdtReadU64(&r, &bits)) {
                aaZSetFree(z);
                return NULL;
            }
            score = zsetBitsToDouble(bits);
            if (!isfinite(score)) {
                aaZSetFree(z);
                return NULL;
            }
            score = zsetNormZero(score);
        }
        uint64_t h = crdtHashBytes(mp, ml);
        if (zsetFind(z, mp, ml, h) != NULL) {
            aaZSetFree(z);
            return NULL;
        }
        if (!zsetInsertNew(z, mp, ml, h, score, hlc, dep, is_del)) {
            aaZSetFree(z);
            return NULL;
        }
    }
    if (r.p != r.end) {
        aaZSetFree(z);
        return NULL;
    }
    return z;
}

int aaZSetMergeDelta(aaZSet *z,
                     const char *delta,
                     size_t delta_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment) {
    (void)remote_hlc;
    (void)remote_deployment;
    if (!z || !delta || delta_len == 0) return -1;
    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t ver = 0;
    uint64_t count = 0;
    if (!crdtReadU8(&r, &ver) || ver != ZSET_DELTA_VERSION ||
        !crdtReadULEB128(&r, &count) || count == 0) {
        return -1;
    }
    if (count > (uint64_t)(r.end - r.p) / ZSET_MIN_OP_BYTES) return -1;

    /* Pass 1: validate every op completely before allocating/mutating staging state. */
    zsetParsedOp *ops = (zsetParsedOp *)crdt_malloc((size_t)count * sizeof(zsetParsedOp));
    if (!ops) return -1;
    for (uint64_t i = 0; i < count; i++) {
        uint8_t op = 0;
        uint64_t hlc = 0;
        uint16_t dep = 0;
        const char *mp = NULL;
        size_t ml = 0;
        double score = 0.0;
        if (!crdtReadU8(&r, &op) || (op != ZSET_OP_SET && op != ZSET_OP_REM) ||
            !crdtReadU64(&r, &hlc) || hlc == 0 ||
            !crdtReadU16(&r, &dep) || dep == 0 ||
            !crdtReadLenBytes(&r, &mp, &ml)) {
            crdt_free(ops);
            return -1;
        }
        if (op == ZSET_OP_SET) {
            uint64_t bits = 0;
            if (!crdtReadU64(&r, &bits)) {
                crdt_free(ops);
                return -1;
            }
            score = zsetBitsToDouble(bits);
            if (!isfinite(score)) {
                crdt_free(ops);
                return -1;
            }
            score = zsetNormZero(score);
        }
        ops[i].op = op;
        ops[i].hlc = hlc;
        ops[i].dep = dep;
        ops[i].member = mp;
        ops[i].member_len = ml;
        ops[i].score = score;
    }
    if (r.p != r.end) {
        crdt_free(ops);
        return -1;
    }

    /* Pass 2: apply into staging clone so OOM rolls back atomically with zero partial mutation. */
    aaZSet *staged = aaZSetClone(z);
    if (!staged) {
        crdt_free(ops);
        return -1;
    }
    int changed = 0;
    for (uint64_t i = 0; i < count; i++) {
        uint8_t is_del = (ops[i].op == ZSET_OP_REM) ? 1 : 0;
        int rc = zsetApplyEntry(staged, ops[i].member, ops[i].member_len, is_del,
                                ops[i].score, ops[i].hlc, ops[i].dep);
        if (rc < 0) {
            aaZSetFree(staged);
            crdt_free(ops);
            return -1;
        }
        if (rc > 0) changed = 1;
    }
    if (changed) zsetSwapContents(z, staged);
    aaZSetFree(staged);
    crdt_free(ops);
    return changed;
}

int aaZSetOnReset(aaZSet *z, uint64_t reset_hlc, uint16_t reset_deployment) {
    if (!z || reset_hlc == 0) return 0;
    if (aaHlcCompare(reset_hlc, reset_deployment, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    z->reset_hlc = reset_hlc;
    z->reset_deployment = reset_deployment;
    int removed_any = 0;
    for (size_t i = 0; i < z->num_buckets; i++) {
        aaZSetEntry **pp = &z->buckets[i];
        while (*pp) {
            aaZSetEntry *e = *pp;
            if (aaHlcCompare(e->hlc, e->deployment_id, reset_hlc, reset_deployment) <= 0) {
                *pp = e->next;
                if (!e->is_deleted) z->live_count--;
                z->total_entries--;
                crdt_free(e->member);
                crdt_free(e);
                removed_any = 1;
            } else {
                pp = &e->next;
            }
        }
    }
    if (removed_any) zsetInvalidateSorted(z);
    return 1;
}

int aaZSetMergeObject(aaZSet *dst, const aaZSet *src) {
    if (!dst || !src) return -1;
    aaZSet *staged = aaZSetClone(dst);
    if (!staged) return -1;
    int changed = 0;
    if (src->reset_hlc > 0 && aaZSetOnReset(staged, src->reset_hlc, src->reset_deployment) > 0) {
        changed = 1;
    }
    for (size_t i = 0; i < src->num_buckets; i++) {
        for (const aaZSetEntry *e = src->buckets[i]; e; e = e->next) {
            int rc = zsetApplyEntry(staged, e->member, e->member_len, e->is_deleted,
                                    e->score, e->hlc, e->deployment_id);
            if (rc < 0) {
                aaZSetFree(staged);
                return -1;
            }
            if (rc > 0) changed = 1;
        }
    }
    if (changed) zsetSwapContents(dst, staged);
    aaZSetFree(staged);
    return changed;
}

int aaZSetMergeState(aaZSet *z,
                     const char *state,
                     size_t state_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment) {
    (void)remote_hlc;
    (void)remote_deployment;
    if (!z || !state || state_len == 0) return -1;
    aaZSet *src = aaZSetDecodeState(state, state_len);
    if (!src) return -1;
    int rc = aaZSetMergeObject(z, src);
    aaZSetFree(src);
    return rc;
}

size_t aaZSetGcTombstones(aaZSet *z,
                          uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                          const void *ctx) {
    if (!z || !query_deployment || z->total_entries == z->live_count) return 0;
    size_t reclaimed = 0;
    for (size_t i = 0; i < z->num_buckets; i++) {
        aaZSetEntry **pp = &z->buckets[i];
        while (*pp) {
            aaZSetEntry *e = *pp;
            if (e->is_deleted) {
                uint64_t stable = query_deployment(ctx, e->deployment_id);
                if (stable > e->hlc) {
                    *pp = e->next;
                    z->total_entries--;
                    crdt_free(e->member);
                    crdt_free(e);
                    reclaimed++;
                    continue;
                }
            }
            pp = &e->next;
        }
    }
    return reclaimed;
}
