#include "crdt_zset.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZSET_INIT_BUCKETS         16
#define ZSET_PN_DELTA_V2_FP_BYTES 44U
#define ZSET_PN_OP_P_FP128_V2     8U
#define ZSET_PN_OP_N_FP128_V2     9U
#define ZSET_PN_FLAG_HAS_RESET    0x01U

static int zsetTuplePaired(uint64_t hlc, uint16_t dep) {
    return (hlc == 0) == (dep == 0);
}

static void zsetMaxTuple(uint64_t *dst_hlc, uint16_t *dst_dep, uint64_t hlc, uint16_t dep) {
    if (aaHlcCompare(hlc, dep, *dst_hlc, *dst_dep) > 0) {
        *dst_hlc = hlc;
        *dst_dep = dep;
    }
}

static int zsetPutU128Checked(crdtBuf *b, crdt_u128 v) {
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    return crdtBufPutU64(b, lo) && crdtBufPutU64(b, hi);
}

static int zsetReadU128(crdtReader *r, crdt_u128 *out) {
    uint64_t lo = 0, hi = 0;
    if (!crdtReadU64(r, &lo) || !crdtReadU64(r, &hi)) return 0;
    *out = (crdt_u128)lo | ((crdt_u128)hi << 64);
    return 1;
}

static crdt_i128 zsetBitsToI128(crdt_u128 u) {
    crdt_i128 v = 0;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static crdt_u128 zsetI128ToBits(crdt_i128 v) {
    crdt_u128 u = 0;
    memcpy(&u, &v, sizeof(u));
    return u;
}

/* Direct 37-position base-10 fixed-point parser (10^18 scale, [-10^18, +10^18]).
 * Never delegates to pnParseFixed128() so whitespace, negative exponent truncation,
 * and pre-shift digit limits are handled with exact fidelity. */
int aaZSetParseFixed128(const char *s, size_t len, crdt_i128 *out_scaled, int *out_err) {
    if (out_err) *out_err = ZSET_PARSE_ERR_SYNTAX;
    if (!s || len == 0 || len > 128 || !out_scaled) return 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        int ok = (ch >= '0' && ch <= '9') ||
                 ch == '+' || ch == '-' || ch == '.' || ch == 'e' || ch == 'E';
        if (!ok) return 0;
    }

    size_t i = 0;
    int neg = 0;
    if (s[i] == '+' || s[i] == '-') {
        neg = (s[i] == '-');
        i++;
    }

    size_t sig_start = i;
    size_t dot_pos = len;
    size_t digits_total = 0;
    size_t int_digits = 0;
    while (i < len && s[i] != 'e' && s[i] != 'E') {
        if (s[i] == '.') {
            if (dot_pos != len) return 0;
            dot_pos = i;
        } else if (s[i] >= '0' && s[i] <= '9') {
            digits_total++;
            if (dot_pos == len) int_digits++;
        } else {
            return 0;
        }
        i++;
    }
    size_t sig_end = i;
    if (digits_total == 0) return 0;

    int exp10 = 0;
    if (i < len && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        int eneg = 0;
        if (i < len && (s[i] == '+' || s[i] == '-')) {
            eneg = (s[i] == '-');
            i++;
        }
        if (i >= len) return 0;
        int emag = 0;
        while (i < len) {
            if (s[i] < '0' || s[i] > '9') return 0;
            emag = emag * 10 + (s[i] - '0');
            if (emag > 100) return 0; /* |exp10| > 100 rejected even for 0e999 */
            i++;
        }
        exp10 = eneg ? -emag : emag;
    }
    if (i != len) return 0;

    /* Pass 1: find highest and lowest nonzero digit powers relative to decimal point. */
    int has_nz = 0;
    int max_nz_pow = 0;
    int min_nz_pow = 0;
    int int_idx = 0;
    int frac_idx = 0;
    for (size_t k = sig_start; k < sig_end; k++) {
        if (s[k] == '.') continue;
        int pow = 0;
        if (k < dot_pos) {
            pow = (int)int_digits - 1 - int_idx;
            int_idx++;
        } else {
            frac_idx++;
            pow = -frac_idx;
        }
        if (s[k] != '0') {
            if (!has_nz) {
                has_nz = 1;
                max_nz_pow = pow;
                min_nz_pow = pow;
            } else {
                if (pow > max_nz_pow) max_nz_pow = pow;
                if (pow < min_nz_pow) min_nz_pow = pow;
            }
        }
    }

    if (!has_nz) {
        *out_scaled = 0;
        if (out_err) *out_err = ZSET_PARSE_OK;
        return 1;
    }
    if (max_nz_pow + exp10 > 18) {
        if (out_err) *out_err = ZSET_PARSE_ERR_RANGE;
        return 0;
    }
    if (min_nz_pow + exp10 < -18) {
        if (out_err) *out_err = ZSET_PARSE_ERR_PREC;
        return 0;
    }

    /* Pass 2: accumulate nonzero digits directly into 37-position base-10 scaled magnitude. */
    uint8_t pos_digits[37];
    memset(pos_digits, 0, sizeof(pos_digits));
    int_idx = 0;
    frac_idx = 0;
    for (size_t k = sig_start; k < sig_end; k++) {
        if (s[k] == '.') continue;
        int pow = 0;
        if (k < dot_pos) {
            pow = (int)int_digits - 1 - int_idx;
            int_idx++;
        } else {
            frac_idx++;
            pow = -frac_idx;
        }
        if (s[k] != '0') {
            int p = pow + exp10 + 18;
            if (p < 0 || p > 36) {
                if (out_err) *out_err = (p < 0) ? ZSET_PARSE_ERR_PREC : ZSET_PARSE_ERR_RANGE;
                return 0;
            }
            pos_digits[p] = (uint8_t)(s[k] - '0');
        }
    }

    crdt_u128 mag = 0;
    for (int p = 36; p >= 0; p--) {
        mag = mag * 10U + (crdt_u128)pos_digits[p];
    }
    crdt_i128 max_mag = pnFpMaxMagValue();
    if (mag > (crdt_u128)max_mag) {
        if (out_err) *out_err = ZSET_PARSE_ERR_RANGE;
        return 0;
    }
    *out_scaled = neg ? -(crdt_i128)mag : (crdt_i128)mag;
    if (out_err) *out_err = ZSET_PARSE_OK;
    return 1;
}

size_t aaZSetFormatScore(const aaPNCounter *pn, char *buf, size_t buflen) {
    if (!pn || !buf || buflen < 128) return 0;
    return pnCounterFormatValue(pn, buf, buflen);
}

static aaPNCounter *zsetNewFloatCounter(uint64_t reset_hlc, uint16_t reset_dep) {
    aaPNCounter *pn = pnCounterCreate();
    if (!pn) return NULL;
    pn->is_float = 1;
    pn->reset_hlc = reset_hlc;
    pn->reset_deployment = reset_dep;
    return pn;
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

static aaZSetEntry *zsetInsertRaw(aaZSet *z,
                                  const char *mem,
                                  size_t len,
                                  uint64_t h,
                                  uint64_t tomb_hlc,
                                  uint16_t tomb_dep,
                                  uint8_t is_deleted,
                                  aaPNCounter *owned_pn,
                                  crdt_i128 cached_score) {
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
    e->tomb_hlc = tomb_hlc;
    e->tomb_deployment = tomb_dep;
    e->is_deleted = is_deleted ? 1 : 0;
    e->pn = is_deleted ? NULL : owned_pn;
    e->cached_score = is_deleted ? 0 : cached_score;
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
                pnCounterFree(e->pn);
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
            aaPNCounter *pn_copy = NULL;
            if (!e->is_deleted) {
                pn_copy = pnCounterClone(e->pn);
                if (!pn_copy) {
                    aaZSetFree(dst);
                    return NULL;
                }
            }
            if (!zsetInsertRaw(dst, e->member, e->member_len, e->hash,
                               e->tomb_hlc, e->tomb_deployment, e->is_deleted,
                               pn_copy, e->cached_score)) {
                pnCounterFree(pn_copy);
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
            if (e->pn) bytes += pnCounterMemUsage(e->pn);
        }
    }
    return bytes;
}

size_t aaZSetCard(const aaZSet *z) {
    return z ? z->live_count : 0;
}

int aaZSetScore(const aaZSet *z, const char *member, size_t len, crdt_i128 *out_score) {
    if (!z || !member) return 0;
    uint64_t h = crdtHashBytes(member, len);
    const aaZSetEntry *e = zsetFind(z, member, len, h);
    if (!e || e->is_deleted || !e->pn) return 0;
    if (out_score) *out_score = e->cached_score;
    return 1;
}

int aaZSetScoreFormat(const aaZSet *z, const char *member, size_t len, char *buf, size_t buflen) {
    if (!z || !member || !buf || buflen < 128) return 0;
    uint64_t h = crdtHashBytes(member, len);
    const aaZSetEntry *e = zsetFind(z, member, len, h);
    if (!e || e->is_deleted || !e->pn) return 0;
    return aaZSetFormatScore(e->pn, buf, buflen) > 0;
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
    if (a->cached_score < b->cached_score) return -1;
    if (a->cached_score > b->cached_score) return 1;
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
        items[i].pn = e->pn;
        items[i].score = e->cached_score;
    }
    *out_items = items;
    return count;
}

static void zsetEffectiveMemberReset(const aaZSet *z, const aaZSetEntry *e,
                                     uint64_t *out_hlc, uint16_t *out_dep) {
    uint64_t rh = z->reset_hlc;
    uint16_t rd = z->reset_deployment;
    if (e) zsetMaxTuple(&rh, &rd, e->tomb_hlc, e->tomb_deployment);
    *out_hlc = rh;
    *out_dep = rd;
}

static void zsetPnFloor(const aaPNCounter *pn, uint64_t *out_hlc, uint16_t *out_dep) {
    uint64_t fh = pn->reset_hlc;
    uint16_t fd = pn->reset_deployment;
    if (pn->has_base) zsetMaxTuple(&fh, &fd, pn->base_hlc, pn->base_deployment);
    *out_hlc = fh;
    *out_dep = fd;
}

static int zsetMergePnWithBaseTie(aaPNCounter *dst, const aaPNCounter *src) {
    int same_base = (dst->has_base && src->has_base &&
                     aaHlcCompare(src->base_hlc, src->base_deployment,
                                  dst->base_hlc, dst->base_deployment) == 0);
    crdt_i128 tied_base = src->base_val;
    int tie_wins = (same_base && tied_base > dst->base_val);

    int rc = pnCounterMergeObject(dst, src);
    if (rc < 0) return -1;
    if (tie_wins) {
        /* Break equal (base_hlc, base_dep) ties deterministically by keeping larger exact base_val
         * without calling pnResetArchivedAndFolded() or zeroing post-base slots[]. */
        dst->base_val = tied_base;
        crdt_i128 check = 0;
        if (!pnCounterEvalRawChecked(dst, &check)) return -1;
        rc = 1;
    }
    return rc;
}

/* Apply ZADD / ZSET_V2_OP_SET onto z (must already be a staging copy for atomicity).
 * Returns: 1 if changed, 0 if ignored/idempotent, -1 on error/OOM. */
static int zsetApplySet(aaZSet *z,
                        const char *mem,
                        size_t len,
                        crdt_i128 scaled_score,
                        uint64_t hlc,
                        uint16_t dep,
                        uint64_t op_reset_hlc,
                        uint16_t op_reset_dep) {
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, dep, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    uint64_t h = crdtHashBytes(mem, len);
    aaZSetEntry *e = zsetFind(z, mem, len, h);

    uint64_t eff_reset_hlc = z->reset_hlc;
    uint16_t eff_reset_dep = z->reset_deployment;
    if (e) zsetMaxTuple(&eff_reset_hlc, &eff_reset_dep, e->tomb_hlc, e->tomb_deployment);
    zsetMaxTuple(&eff_reset_hlc, &eff_reset_dep, op_reset_hlc, op_reset_dep);

    /* Stale ZADD at or below active member/key reset watermark cannot revive or overwrite. */
    if (eff_reset_hlc != 0 && aaHlcCompare(hlc, dep, eff_reset_hlc, eff_reset_dep) <= 0) {
        /* Still advance member tomb if op carries a newer member_reset watermark. */
        if (e && aaHlcCompare(op_reset_hlc, op_reset_dep, e->tomb_hlc, e->tomb_deployment) > 0) {
            e->tomb_hlc = op_reset_hlc;
            e->tomb_deployment = op_reset_dep;
            if (!e->is_deleted && e->pn) {
                if (pnCounterOnReset(e->pn, op_reset_hlc, op_reset_dep) < 0) return -1;
                if (pnCounterIsEmptyAfterReset(e->pn)) {
                    pnCounterFree(e->pn);
                    e->pn = NULL;
                    e->is_deleted = 1;
                    e->cached_score = 0;
                    z->live_count--;
                    zsetInvalidateSorted(z);
                } else {
                    if (!pnCounterEvalRawChecked(e->pn, &e->cached_score)) return -1;
                    zsetInvalidateSorted(z);
                }
            }
            return 1;
        }
        return 0;
    }

    aaPNCounter *tmp = zsetNewFloatCounter(eff_reset_hlc, eff_reset_dep);
    if (!tmp) return -1;
    tmp->has_base = 1;
    tmp->base_hlc = hlc;
    tmp->base_deployment = dep;
    tmp->base_val = scaled_score;

    if (!e) {
        if (!zsetInsertRaw(z, mem, len, h, op_reset_hlc, op_reset_dep, 0, tmp, scaled_score)) {
            pnCounterFree(tmp);
            return -1;
        }
        return 1;
    }

    uint64_t new_tomb_hlc = e->tomb_hlc;
    uint16_t new_tomb_dep = e->tomb_deployment;
    zsetMaxTuple(&new_tomb_hlc, &new_tomb_dep, op_reset_hlc, op_reset_dep);

    if (e->is_deleted) {
        e->tomb_hlc = new_tomb_hlc;
        e->tomb_deployment = new_tomb_dep;
        e->pn = tmp;
        e->is_deleted = 0;
        e->cached_score = scaled_score;
        z->live_count++;
        zsetInvalidateSorted(z);
        return 1;
    }

    /* Live member: stage merge via pnCounterMergeObject + equal-(base_hlc, base_dep) max tie-break. */
    aaPNCounter *staged_pn = pnCounterClone(e->pn);
    if (!staged_pn) {
        pnCounterFree(tmp);
        return -1;
    }
    int mrc = zsetMergePnWithBaseTie(staged_pn, tmp);
    pnCounterFree(tmp);
    if (mrc < 0) {
        pnCounterFree(staged_pn);
        return -1;
    }
    crdt_i128 new_score = 0;
    if (!pnCounterEvalRawChecked(staged_pn, &new_score)) {
        pnCounterFree(staged_pn);
        return -1;
    }
    int tomb_changed = (aaHlcCompare(new_tomb_hlc, new_tomb_dep, e->tomb_hlc, e->tomb_deployment) > 0);
    if (mrc == 0 && !tomb_changed) {
        pnCounterFree(staged_pn);
        return 0;
    }
    pnCounterFree(e->pn);
    e->pn = staged_pn;
    e->tomb_hlc = new_tomb_hlc;
    e->tomb_deployment = new_tomb_dep;
    e->cached_score = new_score;
    zsetInvalidateSorted(z);
    return 1;
}

/* Apply ZREM / ZSET_V2_OP_REM onto z (must already be a staging copy). */
static int zsetApplyRem(aaZSet *z,
                        const char *mem,
                        size_t len,
                        uint64_t hlc,
                        uint16_t dep) {
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, dep, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    uint64_t h = crdtHashBytes(mem, len);
    aaZSetEntry *e = zsetFind(z, mem, len, h);
    if (!e) {
        return zsetInsertRaw(z, mem, len, h, hlc, dep, 1, NULL, 0) ? 1 : -1;
    }
    int tomb_adv = (aaHlcCompare(hlc, dep, e->tomb_hlc, e->tomb_deployment) > 0);
    if (e->is_deleted) {
        if (!tomb_adv) return 0;
        e->tomb_hlc = hlc;
        e->tomb_deployment = dep;
        return 1;
    }
    if (!tomb_adv) return 0;

    aaPNCounter *staged_pn = pnCounterClone(e->pn);
    if (!staged_pn) return -1;
    int rrc = pnCounterOnReset(staged_pn, hlc, dep);
    if (rrc < 0) {
        pnCounterFree(staged_pn);
        return -1;
    }
    e->tomb_hlc = hlc;
    e->tomb_deployment = dep;
    if (pnCounterIsEmptyAfterReset(staged_pn)) {
        pnCounterFree(staged_pn);
        pnCounterFree(e->pn);
        e->pn = NULL;
        e->is_deleted = 1;
        e->cached_score = 0;
        z->live_count--;
        zsetInvalidateSorted(z);
    } else {
        crdt_i128 new_score = 0;
        if (!pnCounterEvalRawChecked(staged_pn, &new_score)) {
            pnCounterFree(staged_pn);
            return -1;
        }
        pnCounterFree(e->pn);
        e->pn = staged_pn;
        e->cached_score = new_score;
        zsetInvalidateSorted(z);
    }
    return 1;
}

static int zsetEncodeOpsHeader(crdtBuf *out, uint64_t count) {
    crdtBufInit(out);
    if (!crdtBufPutU8(out, ZSET_DELTA_VERSION) || !crdtBufPutULEB128(out, count)) {
        crdtBufFree(out);
        return 0;
    }
    return 1;
}

static int zsetEncodeSetOp(crdtBuf *out,
                           uint64_t hlc,
                           uint16_t dep,
                           uint64_t member_reset_hlc,
                           uint16_t member_reset_dep,
                           const char *mem,
                           size_t len,
                           crdt_i128 scaled_score) {
    return crdtBufPutU8(out, ZSET_V2_OP_SET) &&
           crdtBufPutU64(out, hlc) &&
           crdtBufPutU16(out, dep) &&
           crdtBufPutU64(out, member_reset_hlc) &&
           crdtBufPutU16(out, member_reset_dep) &&
           crdtBufPutLenBytes(out, mem, len) &&
           zsetPutU128Checked(out, zsetI128ToBits(scaled_score));
}

static int zsetEncodeRemOp(crdtBuf *out, uint64_t hlc, uint16_t dep, const char *mem, size_t len) {
    return crdtBufPutU8(out, ZSET_V2_OP_REM) &&
           crdtBufPutU64(out, hlc) &&
           crdtBufPutU16(out, dep) &&
           crdtBufPutLenBytes(out, mem, len);
}

static int zsetEncodePnDeltaOp(crdtBuf *out,
                               uint64_t hlc,
                               uint16_t dep,
                               uint64_t member_reset_hlc,
                               uint16_t member_reset_dep,
                               const char *mem,
                               size_t len,
                               const uint8_t *inner,
                               size_t inner_len) {
    return crdtBufPutU8(out, ZSET_V2_OP_PN_DELTA) &&
           crdtBufPutU64(out, hlc) &&
           crdtBufPutU16(out, dep) &&
           crdtBufPutU64(out, member_reset_hlc) &&
           crdtBufPutU16(out, member_reset_dep) &&
           crdtBufPutLenBytes(out, mem, len) &&
           crdtBufPutLenBytes(out, inner, inner_len);
}

static int zsetEncodePnArchiveOp(crdtBuf *out,
                                 const char *mem,
                                 size_t len,
                                 const char *inner_78b,
                                 size_t inner_len) {
    crdtBufInit(out);
    if (!crdtBufPutU8(out, ZSET_DELTA_VERSION) ||
        !crdtBufPutULEB128(out, 1) ||
        !crdtBufPutU8(out, ZSET_V2_OP_PN_ARCHIVE) ||
        !crdtBufPutLenBytes(out, mem, len) ||
        !crdtBufPutLenBytes(out, inner_78b, inner_len)) {
        crdtBufFree(out);
        return 0;
    }
    return 1;
}

int aaZSetLocalAdd(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   const crdt_i128 *scaled_scores,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   const char **err_msg) {
    crdtBufInit(out_delta);
    if (!z || hlc == 0 || deployment_id == 0) {
        if (err_msg) *err_msg = "invalid sorted set write state";
        return -1;
    }
    if (n == 0) return 0;
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, deployment_id, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    crdt_i128 max_mag = pnFpMaxMagValue();
    for (size_t i = 0; i < n; i++) {
        if (scaled_scores[i] < -max_mag || scaled_scores[i] > max_mag) {
            if (err_msg) *err_msg = "score out of range [-1e18, 1e18]";
            return -1;
        }
    }

    /* Deduplicate repeated members in the same ZADD (last score wins). O(N^2) in batch size. */
    size_t *last_idx = (size_t *)crdt_malloc(n * sizeof(size_t));
    if (!last_idx) {
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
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

    /* Filter out members at or below their active member reset watermark before emitting. */
    size_t *emit_idx = (size_t *)crdt_malloc(uniq * sizeof(size_t));
    uint64_t *emit_rh = (uint64_t *)crdt_malloc(uniq * sizeof(uint64_t));
    uint16_t *emit_rd = (uint16_t *)crdt_malloc(uniq * sizeof(uint16_t));
    if (!emit_idx || !emit_rh || !emit_rd) {
        crdt_free(emit_idx);
        crdt_free(emit_rh);
        crdt_free(emit_rd);
        crdt_free(last_idx);
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
    size_t emit_n = 0;
    for (size_t j = 0; j < uniq; j++) {
        size_t i = last_idx[j];
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *existing = zsetFind(z, members[i], lens[i], h);
        uint64_t rh = 0;
        uint16_t rd = 0;
        zsetEffectiveMemberReset(z, existing, &rh, &rd);
        if (rh != 0 && aaHlcCompare(hlc, deployment_id, rh, rd) <= 0) continue;
        emit_idx[emit_n] = i;
        emit_rh[emit_n] = rh;
        emit_rd[emit_n] = rd;
        emit_n++;
    }
    crdt_free(last_idx);
    if (emit_n == 0) {
        crdt_free(emit_idx);
        crdt_free(emit_rh);
        crdt_free(emit_rd);
        return 0;
    }

    aaZSet *staged = aaZSetClone(z);
    if (!staged || !zsetEncodeOpsHeader(out_delta, (uint64_t)emit_n)) {
        aaZSetFree(staged);
        crdt_free(emit_idx);
        crdt_free(emit_rh);
        crdt_free(emit_rd);
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }

    int added = 0;
    for (size_t j = 0; j < emit_n; j++) {
        size_t i = emit_idx[j];
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *before = zsetFind(staged, members[i], lens[i], h);
        int was_live = (before && !before->is_deleted);
        int rc = zsetApplySet(staged, members[i], lens[i], scaled_scores[i],
                              hlc, deployment_id, emit_rh[j], emit_rd[j]);
        if (rc < 0) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(emit_idx);
            crdt_free(emit_rh);
            crdt_free(emit_rd);
            if (err_msg) *err_msg = "cannot apply score update";
            return -1;
        }
        const aaZSetEntry *after = zsetFind(staged, members[i], lens[i], h);
        if (!was_live && after && !after->is_deleted) added++;
        if (!zsetEncodeSetOp(out_delta, hlc, deployment_id, emit_rh[j], emit_rd[j],
                             members[i], lens[i], scaled_scores[i])) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(emit_idx);
            crdt_free(emit_rh);
            crdt_free(emit_rd);
            if (err_msg) *err_msg = "out of memory";
            return -1;
        }
    }
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    crdt_free(emit_idx);
    crdt_free(emit_rh);
    crdt_free(emit_rd);
    return added;
}

int aaZSetLocalRem(aaZSet *z,
                   const char *const *members,
                   const size_t *lens,
                   size_t n,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   const char **err_msg) {
    crdtBufInit(out_delta);
    if (!z || hlc == 0 || deployment_id == 0) {
        if (err_msg) *err_msg = "invalid sorted set write state";
        return -1;
    }
    if (n == 0 || z->live_count == 0) return 0;
    if (z->reset_hlc != 0 && aaHlcCompare(hlc, deployment_id, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }

    size_t *rem_idx = (size_t *)crdt_malloc(n * sizeof(size_t));
    if (!rem_idx) {
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
    size_t rem_n = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *e = zsetFind(z, members[i], lens[i], h);
        if (!e || e->is_deleted) continue;
        if (aaHlcCompare(hlc, deployment_id, e->tomb_hlc, e->tomb_deployment) <= 0) continue;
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
    if (!staged || !zsetEncodeOpsHeader(out_delta, (uint64_t)rem_n)) {
        aaZSetFree(staged);
        crdt_free(rem_idx);
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
    int removed = 0;
    for (size_t j = 0; j < rem_n; j++) {
        size_t i = rem_idx[j];
        uint64_t h = crdtHashBytes(members[i], lens[i]);
        const aaZSetEntry *before = zsetFind(staged, members[i], lens[i], h);
        int was_live = (before && !before->is_deleted);
        int rc = zsetApplyRem(staged, members[i], lens[i], hlc, deployment_id);
        if (rc < 0) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(rem_idx);
            if (err_msg) *err_msg = "cannot remove member safely";
            return -1;
        }
        const aaZSetEntry *after = zsetFind(staged, members[i], lens[i], h);
        if (was_live && (!after || after->is_deleted)) removed++;
        if (!zsetEncodeRemOp(out_delta, hlc, deployment_id, members[i], lens[i])) {
            crdtBufFree(out_delta);
            aaZSetFree(staged);
            crdt_free(rem_idx);
            if (err_msg) *err_msg = "out of memory";
            return -1;
        }
    }
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    crdt_free(rem_idx);
    return removed;
}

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
                      const char **err_msg) {
    crdtBufInit(out_delta);
    if (!z || !member || !out_buf || out_buf_sz < 128 || !out_len || hlc == 0 || deployment_id == 0) {
        if (err_msg) *err_msg = "invalid sorted set increment arguments";
        return -1;
    }

    uint64_t h = crdtHashBytes(member, member_len);
    const aaZSetEntry *existing = zsetFind(z, member, member_len, h);
    uint64_t mem_rh = 0;
    uint16_t mem_rd = 0;
    zsetEffectiveMemberReset(z, existing, &mem_rh, &mem_rd);

    uint64_t floor_hlc = mem_rh;
    uint16_t floor_dep = mem_rd;
    if (existing && !existing->is_deleted && existing->pn) {
        uint64_t pf = 0;
        uint16_t pd = 0;
        zsetPnFloor(existing->pn, &pf, &pd);
        zsetMaxTuple(&floor_hlc, &floor_dep, pf, pd);
    }
    if (floor_hlc != 0 && aaHlcCompare(hlc, deployment_id, floor_hlc, floor_dep) <= 0) {
        if (err_msg) *err_msg = "increment rejected behind active reset watermark";
        return -1;
    }

    aaZSet *staged = aaZSetClone(z);
    if (!staged) {
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
    aaZSetEntry *e = zsetFind(staged, member, member_len, h);
    aaPNCounter *pn = NULL;
    if (!e) {
        pn = zsetNewFloatCounter(mem_rh, mem_rd);
        if (!pn) {
            aaZSetFree(staged);
            if (err_msg) *err_msg = "out of memory";
            return -1;
        }
        e = zsetInsertRaw(staged, member, member_len, h, 0, 0, 0, pn, 0);
        if (!e) {
            pnCounterFree(pn);
            aaZSetFree(staged);
            if (err_msg) *err_msg = "out of memory";
            return -1;
        }
    } else if (e->is_deleted) {
        pn = zsetNewFloatCounter(mem_rh, mem_rd);
        if (!pn) {
            aaZSetFree(staged);
            if (err_msg) *err_msg = "out of memory";
            return -1;
        }
        e->pn = pn;
        e->is_deleted = 0;
        e->cached_score = 0;
        staged->live_count++;
        zsetInvalidateSorted(staged);
    } else {
        pn = e->pn;
        if (aaHlcCompare(mem_rh, mem_rd, pn->reset_hlc, pn->reset_deployment) > 0) {
            if (pnCounterOnReset(pn, mem_rh, mem_rd) < 0) {
                aaZSetFree(staged);
                if (err_msg) *err_msg = "increment would overflow";
                return -1;
            }
        }
    }

    crdtBuf inner_delta;
    crdtBufInit(&inner_delta);
    const char *pn_err = NULL;
    if (!pnCounterApplyFixed128(pn, scaled_delta, hlc, deployment_id, writer_epoch, replid_tag,
                                &inner_delta, &pn_err)) {
        crdtBufFree(&inner_delta);
        aaZSetFree(staged);
        if (err_msg) *err_msg = pn_err ? pn_err : "increment would overflow";
        return -1;
    }
    if (inner_delta.len != ZSET_PN_DELTA_V2_FP_BYTES) {
        crdtBufFree(&inner_delta);
        aaZSetFree(staged);
        if (err_msg) *err_msg = "unexpected counter delta encoding";
        return -1;
    }
    if (!pnCounterEvalRawChecked(pn, &e->cached_score)) {
        crdtBufFree(&inner_delta);
        aaZSetFree(staged);
        if (err_msg) *err_msg = "increment would overflow";
        return -1;
    }
    size_t flen = aaZSetFormatScore(pn, out_buf, out_buf_sz);
    if (flen == 0) {
        crdtBufFree(&inner_delta);
        aaZSetFree(staged);
        if (err_msg) *err_msg = "failed formatting sorted set score";
        return -1;
    }
    if (!zsetEncodeOpsHeader(out_delta, 1) ||
        !zsetEncodePnDeltaOp(out_delta, hlc, deployment_id, pn->reset_hlc, pn->reset_deployment,
                             member, member_len, inner_delta.data, inner_delta.len)) {
        crdtBufFree(&inner_delta);
        crdtBufFree(out_delta);
        aaZSetFree(staged);
        if (err_msg) *err_msg = "out of memory";
        return -1;
    }
    crdtBufFree(&inner_delta);
    zsetInvalidateSorted(staged);
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    *out_len = flen;
    return 1;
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
                !crdtBufPutU64(out, e->tomb_hlc) ||
                !crdtBufPutU16(out, e->tomb_deployment) ||
                !crdtBufPutLenBytes(out, e->member, e->member_len)) {
                crdtBufFree(out);
                return 0;
            }
            if (!e->is_deleted) {
                crdtBuf pn_buf;
                if (!pnCounterEncodeState(e->pn, &pn_buf)) {
                    crdtBufFree(out);
                    return 0;
                }
                int ok = crdtBufPutLenBytes(out, pn_buf.data, pn_buf.len);
                crdtBufFree(&pn_buf);
                if (!ok) {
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
    uint64_t key_rh = 0, count = 0;
    uint16_t key_rd = 0;
    if (!crdtReadU8(&r, &ver) || ver != ZSET_STATE_VERSION ||
        !crdtReadU64(&r, &key_rh) ||
        !crdtReadU16(&r, &key_rd) ||
        !crdtReadULEB128(&r, &count)) {
        return NULL;
    }
    if (!zsetTuplePaired(key_rh, key_rd)) return NULL;
    if (count > (uint64_t)(r.end - r.p) / ZSET_V2_MIN_ENTRY_BYTES) return NULL;

    aaZSet *z = aaZSetCreate();
    if (!z) return NULL;
    z->reset_hlc = key_rh;
    z->reset_deployment = key_rd;

    for (uint64_t i = 0; i < count; i++) {
        uint8_t is_del = 0;
        uint64_t tomb_hlc = 0;
        uint16_t tomb_dep = 0;
        const char *mp = NULL;
        size_t ml = 0;
        if (!crdtReadU8(&r, &is_del) || is_del > 1 ||
            !crdtReadU64(&r, &tomb_hlc) ||
            !crdtReadU16(&r, &tomb_dep) ||
            !crdtReadLenBytes(&r, &mp, &ml)) {
            aaZSetFree(z);
            return NULL;
        }
        if (!zsetTuplePaired(tomb_hlc, tomb_dep)) {
            aaZSetFree(z);
            return NULL;
        }
        uint64_t h = crdtHashBytes(mp, ml);
        if (zsetFind(z, mp, ml, h) != NULL) {
            aaZSetFree(z);
            return NULL;
        }
        if (is_del) {
            if (tomb_hlc == 0 || tomb_dep == 0 ||
                (key_rh != 0 && aaHlcCompare(tomb_hlc, tomb_dep, key_rh, key_rd) <= 0)) {
                aaZSetFree(z);
                return NULL;
            }
            if (!zsetInsertRaw(z, mp, ml, h, tomb_hlc, tomb_dep, 1, NULL, 0)) {
                aaZSetFree(z);
                return NULL;
            }
        } else {
            const char *pn_buf = NULL;
            size_t pn_len = 0;
            if (!crdtReadLenBytes(&r, &pn_buf, &pn_len) ||
                pn_len < 1 || (uint8_t)pn_buf[0] != 3U) {
                aaZSetFree(z);
                return NULL;
            }
            aaPNCounter *pn = pnCounterDecodeState(pn_buf, pn_len);
            if (!pn) {
                aaZSetFree(z);
                return NULL;
            }
            uint64_t exp_rh = key_rh;
            uint16_t exp_rd = key_rd;
            zsetMaxTuple(&exp_rh, &exp_rd, tomb_hlc, tomb_dep);
            crdt_i128 score = 0;
            int valid = pn->is_float == 1 &&
                        zsetTuplePaired(pn->reset_hlc, pn->reset_deployment) &&
                        pn->reset_hlc == exp_rh &&
                        pn->reset_deployment == exp_rd &&
                        (!pn->has_base ||
                         (pn->base_hlc != 0 && pn->base_deployment != 0 &&
                          (pn->reset_hlc == 0 ||
                           aaHlcCompare(pn->base_hlc, pn->base_deployment, pn->reset_hlc, pn->reset_deployment) > 0))) &&
                        !pnCounterIsEmptyAfterReset(pn) &&
                        pnCounterEvalRawChecked(pn, &score);
            if (!valid || !zsetInsertRaw(z, mp, ml, h, tomb_hlc, tomb_dep, 0, pn, score)) {
                pnCounterFree(pn);
                aaZSetFree(z);
                return NULL;
            }
        }
    }
    if (r.p != r.end) {
        aaZSetFree(z);
        return NULL;
    }
    return z;
}

typedef struct zsetV2ParsedOp {
    uint8_t op;
    uint64_t hlc;
    uint16_t dep;
    uint64_t member_reset_hlc;
    uint16_t member_reset_dep;
    const char *member;
    size_t member_len;
    crdt_i128 scaled_score;
    const char *inner;
    size_t inner_len;
} zsetV2ParsedOp;

static int zsetValidatePnDeltaInner(const char *inner,
                                    size_t inner_len,
                                    uint64_t outer_rh,
                                    uint16_t outer_rd) {
    if (!inner || inner_len != ZSET_PN_DELTA_V2_FP_BYTES) return 0;
    uint8_t iop = (uint8_t)inner[0];
    if (iop != ZSET_PN_OP_P_FP128_V2 && iop != ZSET_PN_OP_N_FP128_V2) return 0;
    uint8_t iflags = (uint8_t)inner[1];
    uint8_t exp_flags = (outer_rh != 0 || outer_rd != 0) ? ZSET_PN_FLAG_HAS_RESET : 0x00U;
    if (iflags != exp_flags) return 0;
    if (pnClassifyDelta(inner, inner_len) != 0) return 0;
    crdtReader ir;
    crdtReaderInit(&ir, inner + 2, inner_len - 2);
    crdt_u128 v128 = 0;
    uint64_t drh = 0, ep = 0, tag = 0;
    uint16_t drd = 0;
    if (!zsetReadU128(&ir, &v128) || !crdtReadU64(&ir, &drh) ||
        !crdtReadU16(&ir, &drd) || !crdtReadU64(&ir, &ep) || !crdtReadU64(&ir, &tag) ||
        ir.p != ir.end) {
        return 0;
    }
    if (!zsetTuplePaired(drh, drd)) return 0;
    return (drh == outer_rh && drd == outer_rd);
}

static int zsetValidatePnArchiveInner(const char *inner, size_t inner_len) {
    if (!inner || inner_len != PN_DELTA_ARCHIVE_BYTES) return 0;
    if ((uint8_t)inner[0] != PN_DELTA_OP_ARCHIVE) return 0;
    if ((uint8_t)inner[77] != 1U) return 0; /* is_float == 1 required */
    return pnClassifyDelta(inner, inner_len) == 1;
}

static int zsetParseV2Delta(const char *delta,
                            size_t delta_len,
                            int *out_is_maint,
                            zsetV2ParsedOp **out_ops,
                            size_t *out_count) {
    if (out_is_maint) *out_is_maint = 0;
    if (out_ops) *out_ops = NULL;
    if (out_count) *out_count = 0;
    if (!delta || delta_len == 0) return 0;

    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t ver = 0;
    uint64_t count = 0;
    if (!crdtReadU8(&r, &ver) || ver != ZSET_DELTA_VERSION ||
        !crdtReadULEB128(&r, &count) || count == 0) {
        return 0;
    }
    if (count > (uint64_t)(r.end - r.p) / ZSET_V2_MIN_OP_BYTES) return 0;

    zsetV2ParsedOp *ops = NULL;
    if (out_ops) {
        ops = (zsetV2ParsedOp *)crdt_calloc((size_t)count, sizeof(zsetV2ParsedOp));
        if (!ops) return 0;
    }

    crdt_i128 max_mag = pnFpMaxMagValue();
    int saw_maint = 0;
    int saw_mut = 0;

    for (uint64_t i = 0; i < count; i++) {
        uint8_t op = 0;
        if (!crdtReadU8(&r, &op)) goto fail;
        zsetV2ParsedOp cur;
        memset(&cur, 0, sizeof(cur));
        cur.op = op;

        if (op == ZSET_V2_OP_SET) {
            saw_mut = 1;
            crdt_u128 bits = 0;
            if (!crdtReadU64(&r, &cur.hlc) || cur.hlc == 0 ||
                !crdtReadU16(&r, &cur.dep) || cur.dep == 0 ||
                !crdtReadU64(&r, &cur.member_reset_hlc) ||
                !crdtReadU16(&r, &cur.member_reset_dep) ||
                !crdtReadLenBytes(&r, &cur.member, &cur.member_len) ||
                !zsetReadU128(&r, &bits)) {
                goto fail;
            }
            if (!zsetTuplePaired(cur.member_reset_hlc, cur.member_reset_dep)) goto fail;
            if (cur.member_reset_hlc != 0 &&
                aaHlcCompare(cur.member_reset_hlc, cur.member_reset_dep, cur.hlc, cur.dep) >= 0) {
                goto fail;
            }
            cur.scaled_score = zsetBitsToI128(bits);
            if (cur.scaled_score < -max_mag || cur.scaled_score > max_mag) goto fail;
        } else if (op == ZSET_V2_OP_REM) {
            saw_mut = 1;
            if (!crdtReadU64(&r, &cur.hlc) || cur.hlc == 0 ||
                !crdtReadU16(&r, &cur.dep) || cur.dep == 0 ||
                !crdtReadLenBytes(&r, &cur.member, &cur.member_len)) {
                goto fail;
            }
        } else if (op == ZSET_V2_OP_PN_DELTA) {
            saw_mut = 1;
            if (!crdtReadU64(&r, &cur.hlc) || cur.hlc == 0 ||
                !crdtReadU16(&r, &cur.dep) || cur.dep == 0 ||
                !crdtReadU64(&r, &cur.member_reset_hlc) ||
                !crdtReadU16(&r, &cur.member_reset_dep) ||
                !crdtReadLenBytes(&r, &cur.member, &cur.member_len) ||
                !crdtReadLenBytes(&r, &cur.inner, &cur.inner_len)) {
                goto fail;
            }
            if (!zsetTuplePaired(cur.member_reset_hlc, cur.member_reset_dep)) goto fail;
            if (cur.member_reset_hlc != 0 &&
                aaHlcCompare(cur.member_reset_hlc, cur.member_reset_dep, cur.hlc, cur.dep) >= 0) {
                goto fail;
            }
            if (!zsetValidatePnDeltaInner(cur.inner, cur.inner_len,
                                          cur.member_reset_hlc, cur.member_reset_dep)) {
                goto fail;
            }
        } else if (op == ZSET_V2_OP_PN_ARCHIVE) {
            saw_maint = 1;
            if (count != 1) goto fail; /* zero batch smuggling */
            if (!crdtReadLenBytes(&r, &cur.member, &cur.member_len) ||
                !crdtReadLenBytes(&r, &cur.inner, &cur.inner_len)) {
                goto fail;
            }
            if (!zsetValidatePnArchiveInner(cur.inner, cur.inner_len)) goto fail;
        } else {
            goto fail;
        }
        if (ops) ops[i] = cur;
    }
    if (r.p != r.end) goto fail;
    if (saw_maint && saw_mut) goto fail;

    if (out_is_maint) *out_is_maint = saw_maint;
    if (out_ops) *out_ops = ops;
    if (out_count) *out_count = (size_t)count;
    return 1;

fail:
    crdt_free(ops);
    return 0;
}

int aaZSetClassifyDelta(const char *delta, size_t delta_len) {
    int is_maint = 0;
    if (!zsetParseV2Delta(delta, delta_len, &is_maint, NULL, NULL)) return -1;
    return is_maint ? 1 : 0;
}

int aaZSetMergeDelta(aaZSet *z,
                     const char *delta,
                     size_t delta_len,
                     uint64_t remote_hlc,
                     uint16_t remote_deployment,
                     uint64_t writer_epoch,
                     uint64_t replid_tag) {
    if (!z || !delta || delta_len == 0) return -1;
    int is_maint = 0;
    zsetV2ParsedOp *ops = NULL;
    size_t count = 0;
    if (!zsetParseV2Delta(delta, delta_len, &is_maint, &ops, &count)) return -1;

    if (is_maint) {
        /* ZSET_V2_OP_PN_ARCHIVE (count == 1): compacts only an existing live member;
         * never creates a key, never resurrects a tombstone, blocks forward reset via pnCounterMergeDelta. */
        uint64_t h = crdtHashBytes(ops[0].member, ops[0].member_len);
        aaZSetEntry *live = zsetFind(z, ops[0].member, ops[0].member_len, h);
        if (!live || live->is_deleted || !live->pn) {
            crdt_free(ops);
            return 0;
        }
        aaPNCounter *staged_pn = pnCounterClone(live->pn);
        if (!staged_pn) {
            crdt_free(ops);
            return -1;
        }
        int mrc = pnCounterMergeDelta(staged_pn, ops[0].inner, ops[0].inner_len,
                                      remote_hlc, remote_deployment, writer_epoch, replid_tag);
        crdt_free(ops);
        if (mrc < 0) {
            pnCounterFree(staged_pn);
            return -1;
        }
        if (mrc == 0) {
            pnCounterFree(staged_pn);
            return 0;
        }
        crdt_i128 new_score = 0;
        if (!pnCounterEvalRawChecked(staged_pn, &new_score)) {
            pnCounterFree(staged_pn);
            return -1;
        }
        pnCounterFree(live->pn);
        live->pn = staged_pn;
        live->cached_score = new_score;
        zsetInvalidateSorted(z);
        return 1;
    }

    aaZSet *staged = aaZSetClone(z);
    if (!staged) {
        crdt_free(ops);
        return -1;
    }
    int changed = 0;
    for (size_t i = 0; i < count; i++) {
        const zsetV2ParsedOp *op = &ops[i];
        int rc = 0;
        if (op->op == ZSET_V2_OP_SET) {
            rc = zsetApplySet(staged, op->member, op->member_len, op->scaled_score,
                              op->hlc, op->dep, op->member_reset_hlc, op->member_reset_dep);
        } else if (op->op == ZSET_V2_OP_REM) {
            rc = zsetApplyRem(staged, op->member, op->member_len, op->hlc, op->dep);
        } else if (op->op == ZSET_V2_OP_PN_DELTA) {
            /* Skip op at or below key reset watermark before inserting any entry. */
            if (staged->reset_hlc != 0 &&
                aaHlcCompare(op->hlc, op->dep, staged->reset_hlc, staged->reset_deployment) <= 0) {
                continue;
            }
            uint64_t h = crdtHashBytes(op->member, op->member_len);
            aaZSetEntry *e = zsetFind(staged, op->member, op->member_len, h);
            if (e && aaHlcCompare(op->hlc, op->dep, e->tomb_hlc, e->tomb_deployment) <= 0) {
                /* Still advance member tomb if op carries a newer member_reset watermark. */
                if (aaHlcCompare(op->member_reset_hlc, op->member_reset_dep,
                                 e->tomb_hlc, e->tomb_deployment) > 0) {
                    e->tomb_hlc = op->member_reset_hlc;
                    e->tomb_deployment = op->member_reset_dep;
                    if (!e->is_deleted && e->pn) {
                        if (pnCounterOnReset(e->pn, op->member_reset_hlc, op->member_reset_dep) < 0) {
                            rc = -1;
                        } else if (pnCounterIsEmptyAfterReset(e->pn)) {
                            pnCounterFree(e->pn);
                            e->pn = NULL;
                            e->is_deleted = 1;
                            e->cached_score = 0;
                            staged->live_count--;
                            zsetInvalidateSorted(staged);
                        } else if (!pnCounterEvalRawChecked(e->pn, &e->cached_score)) {
                            rc = -1;
                        } else {
                            zsetInvalidateSorted(staged);
                        }
                    }
                    if (rc >= 0) rc = 1;
                } else {
                    continue;
                }
            } else {
                uint64_t eff_rh = staged->reset_hlc;
                uint16_t eff_rd = staged->reset_deployment;
                if (e) zsetMaxTuple(&eff_rh, &eff_rd, e->tomb_hlc, e->tomb_deployment);
                zsetMaxTuple(&eff_rh, &eff_rd, op->member_reset_hlc, op->member_reset_dep);
                if (!e) {
                    aaPNCounter *pn = zsetNewFloatCounter(eff_rh, eff_rd);
                    if (!pn) {
                        rc = -1;
                    } else {
                        int mrc = pnCounterMergeDelta(pn, op->inner, op->inner_len,
                                                      op->hlc, op->dep, writer_epoch, replid_tag);
                        if (mrc < 0) {
                            pnCounterFree(pn);
                            rc = -1;
                        } else if (pnCounterIsEmptyAfterReset(pn)) {
                            pnCounterFree(pn);
                            if (op->member_reset_hlc != 0) {
                                rc = zsetInsertRaw(staged, op->member, op->member_len, h,
                                                   op->member_reset_hlc, op->member_reset_dep,
                                                   1, NULL, 0) ? 1 : -1;
                            }
                        } else {
                            crdt_i128 sc = 0;
                            if (!pnCounterEvalRawChecked(pn, &sc) ||
                                !zsetInsertRaw(staged, op->member, op->member_len, h,
                                               op->member_reset_hlc, op->member_reset_dep,
                                               0, pn, sc)) {
                                pnCounterFree(pn);
                                rc = -1;
                            } else {
                                rc = 1;
                            }
                        }
                    }
                } else if (e->is_deleted) {
                    aaPNCounter *pn = zsetNewFloatCounter(eff_rh, eff_rd);
                    if (!pn) {
                        rc = -1;
                    } else {
                        int mrc = pnCounterMergeDelta(pn, op->inner, op->inner_len,
                                                      op->hlc, op->dep, writer_epoch, replid_tag);
                        if (mrc < 0) {
                            pnCounterFree(pn);
                            rc = -1;
                        } else if (pnCounterIsEmptyAfterReset(pn)) {
                            pnCounterFree(pn);
                            if (aaHlcCompare(op->member_reset_hlc, op->member_reset_dep,
                                             e->tomb_hlc, e->tomb_deployment) > 0) {
                                e->tomb_hlc = op->member_reset_hlc;
                                e->tomb_deployment = op->member_reset_dep;
                                rc = 1;
                            }
                        } else {
                            crdt_i128 sc = 0;
                            if (!pnCounterEvalRawChecked(pn, &sc)) {
                                pnCounterFree(pn);
                                rc = -1;
                            } else {
                                zsetMaxTuple(&e->tomb_hlc, &e->tomb_deployment,
                                             op->member_reset_hlc, op->member_reset_dep);
                                e->pn = pn;
                                e->is_deleted = 0;
                                e->cached_score = sc;
                                staged->live_count++;
                                zsetInvalidateSorted(staged);
                                rc = 1;
                            }
                        }
                    }
                } else {
                    int mrc = pnCounterMergeDelta(e->pn, op->inner, op->inner_len,
                                                  op->hlc, op->dep, writer_epoch, replid_tag);
                    if (mrc < 0) {
                        rc = -1;
                    } else {
                        int tomb_adv = (aaHlcCompare(op->member_reset_hlc, op->member_reset_dep,
                                                     e->tomb_hlc, e->tomb_deployment) > 0);
                        if (tomb_adv) {
                            e->tomb_hlc = op->member_reset_hlc;
                            e->tomb_deployment = op->member_reset_dep;
                        }
                        if (pnCounterIsEmptyAfterReset(e->pn)) {
                            pnCounterFree(e->pn);
                            e->pn = NULL;
                            e->is_deleted = 1;
                            e->cached_score = 0;
                            staged->live_count--;
                            zsetInvalidateSorted(staged);
                            rc = 1;
                        } else if (!pnCounterEvalRawChecked(e->pn, &e->cached_score)) {
                            rc = -1;
                        } else if (mrc > 0 || tomb_adv) {
                            zsetInvalidateSorted(staged);
                            rc = 1;
                        }
                    }
                }
            }
        }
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
    if (!z || reset_hlc == 0 || reset_deployment == 0) return 0;
    if (aaHlcCompare(reset_hlc, reset_deployment, z->reset_hlc, z->reset_deployment) <= 0) {
        return 0;
    }
    /* Stage the entire reset so a -1 from pnCounterOnReset() on any member rolls back atomically. */
    aaZSet *staged = aaZSetClone(z);
    if (!staged) return -1;
    staged->reset_hlc = reset_hlc;
    staged->reset_deployment = reset_deployment;
    int removed_any = 0;
    for (size_t i = 0; i < staged->num_buckets; i++) {
        aaZSetEntry **pp = &staged->buckets[i];
        while (*pp) {
            aaZSetEntry *e = *pp;
            if (e->is_deleted) {
                if (aaHlcCompare(e->tomb_hlc, e->tomb_deployment, reset_hlc, reset_deployment) <= 0) {
                    *pp = e->next;
                    staged->total_entries--;
                    crdt_free(e->member);
                    crdt_free(e);
                    removed_any = 1;
                    continue;
                }
            } else if (e->pn) {
                int rrc = pnCounterOnReset(e->pn, reset_hlc, reset_deployment);
                if (rrc < 0) {
                    aaZSetFree(staged);
                    return -1;
                }
                if (pnCounterIsEmptyAfterReset(e->pn)) {
                    *pp = e->next;
                    staged->live_count--;
                    staged->total_entries--;
                    pnCounterFree(e->pn);
                    crdt_free(e->member);
                    crdt_free(e);
                    removed_any = 1;
                    continue;
                }
                if (aaHlcCompare(e->tomb_hlc, e->tomb_deployment, reset_hlc, reset_deployment) <= 0) {
                    e->tomb_hlc = 0;
                    e->tomb_deployment = 0;
                }
                if (!pnCounterEvalRawChecked(e->pn, &e->cached_score)) {
                    aaZSetFree(staged);
                    return -1;
                }
                removed_any = 1;
            }
            pp = &e->next;
        }
    }
    if (removed_any) zsetInvalidateSorted(staged);
    zsetSwapContents(z, staged);
    aaZSetFree(staged);
    return 1;
}

int aaZSetMergeObject(aaZSet *dst, const aaZSet *src) {
    if (!dst || !src) return -1;
    aaZSet *staged = aaZSetClone(dst);
    if (!staged) return -1;
    int changed = 0;
    if (src->reset_hlc > 0 &&
        aaHlcCompare(src->reset_hlc, src->reset_deployment,
                     staged->reset_hlc, staged->reset_deployment) > 0) {
        int rrc = aaZSetOnReset(staged, src->reset_hlc, src->reset_deployment);
        if (rrc < 0) {
            aaZSetFree(staged);
            return -1;
        }
        changed |= rrc;
    }

    for (size_t i = 0; i < src->num_buckets; i++) {
        for (const aaZSetEntry *se = src->buckets[i]; se; se = se->next) {
            aaZSetEntry *de = zsetFind(staged, se->member, se->member_len, se->hash);
            if (!de) {
                if (se->is_deleted) {
                    if (staged->reset_hlc != 0 &&
                        aaHlcCompare(se->tomb_hlc, se->tomb_deployment,
                                     staged->reset_hlc, staged->reset_deployment) <= 0) {
                        continue;
                    }
                    if (!zsetInsertRaw(staged, se->member, se->member_len, se->hash,
                                       se->tomb_hlc, se->tomb_deployment, 1, NULL, 0)) {
                        aaZSetFree(staged);
                        return -1;
                    }
                    changed = 1;
                } else if (se->pn) {
                    aaPNCounter *cp = pnCounterClone(se->pn);
                    if (!cp) {
                        aaZSetFree(staged);
                        return -1;
                    }
                    if (staged->reset_hlc != 0 &&
                        aaHlcCompare(staged->reset_hlc, staged->reset_deployment,
                                     cp->reset_hlc, cp->reset_deployment) > 0) {
                        if (pnCounterOnReset(cp, staged->reset_hlc, staged->reset_deployment) < 0) {
                            pnCounterFree(cp);
                            aaZSetFree(staged);
                            return -1;
                        }
                    }
                    uint64_t nt_h = se->tomb_hlc;
                    uint16_t nt_d = se->tomb_deployment;
                    if (staged->reset_hlc != 0 &&
                        aaHlcCompare(nt_h, nt_d, staged->reset_hlc, staged->reset_deployment) <= 0) {
                        nt_h = 0;
                        nt_d = 0;
                    }
                    if (pnCounterIsEmptyAfterReset(cp)) {
                        pnCounterFree(cp);
                        if (nt_h != 0) {
                            if (!zsetInsertRaw(staged, se->member, se->member_len, se->hash,
                                               nt_h, nt_d, 1, NULL, 0)) {
                                aaZSetFree(staged);
                                return -1;
                            }
                            changed = 1;
                        }
                    } else {
                        crdt_i128 sc = 0;
                        if (!pnCounterEvalRawChecked(cp, &sc) ||
                            !zsetInsertRaw(staged, se->member, se->member_len, se->hash,
                                           nt_h, nt_d, 0, cp, sc)) {
                            pnCounterFree(cp);
                            aaZSetFree(staged);
                            return -1;
                        }
                        changed = 1;
                    }
                }
            } else if (de->is_deleted && se->is_deleted) {
                if (aaHlcCompare(se->tomb_hlc, se->tomb_deployment,
                                 de->tomb_hlc, de->tomb_deployment) > 0) {
                    de->tomb_hlc = se->tomb_hlc;
                    de->tomb_deployment = se->tomb_deployment;
                    changed = 1;
                }
            } else if (de->is_deleted && !se->is_deleted && se->pn) {
                uint64_t eff_rh = de->tomb_hlc;
                uint16_t eff_rd = de->tomb_deployment;
                zsetMaxTuple(&eff_rh, &eff_rd, staged->reset_hlc, staged->reset_deployment);
                zsetMaxTuple(&eff_rh, &eff_rd, se->pn->reset_hlc, se->pn->reset_deployment);
                zsetMaxTuple(&eff_rh, &eff_rd, se->tomb_hlc, se->tomb_deployment);
                aaPNCounter *cp = pnCounterClone(se->pn);
                if (!cp) {
                    aaZSetFree(staged);
                    return -1;
                }
                if (eff_rh != 0 &&
                    aaHlcCompare(eff_rh, eff_rd, cp->reset_hlc, cp->reset_deployment) > 0) {
                    if (pnCounterOnReset(cp, eff_rh, eff_rd) < 0) {
                        pnCounterFree(cp);
                        aaZSetFree(staged);
                        return -1;
                    }
                }
                uint64_t prev_th = de->tomb_hlc;
                uint16_t prev_td = de->tomb_deployment;
                zsetMaxTuple(&de->tomb_hlc, &de->tomb_deployment, se->tomb_hlc, se->tomb_deployment);
                if (de->tomb_hlc != prev_th || de->tomb_deployment != prev_td) changed = 1;
                if (pnCounterIsEmptyAfterReset(cp)) {
                    pnCounterFree(cp);
                } else {
                    crdt_i128 sc = 0;
                    if (!pnCounterEvalRawChecked(cp, &sc)) {
                        pnCounterFree(cp);
                        aaZSetFree(staged);
                        return -1;
                    }
                    de->pn = cp;
                    de->is_deleted = 0;
                    de->cached_score = sc;
                    staged->live_count++;
                    zsetInvalidateSorted(staged);
                    changed = 1;
                }
            } else if (!de->is_deleted && se->is_deleted) {
                uint64_t eff_rh = de->tomb_hlc;
                uint16_t eff_rd = de->tomb_deployment;
                zsetMaxTuple(&eff_rh, &eff_rd, staged->reset_hlc, staged->reset_deployment);
                zsetMaxTuple(&eff_rh, &eff_rd, se->tomb_hlc, se->tomb_deployment);
                int tomb_adv = (aaHlcCompare(se->tomb_hlc, se->tomb_deployment,
                                             de->tomb_hlc, de->tomb_deployment) > 0);
                if (eff_rh != 0 &&
                    aaHlcCompare(eff_rh, eff_rd, de->pn->reset_hlc, de->pn->reset_deployment) > 0) {
                    if (pnCounterOnReset(de->pn, eff_rh, eff_rd) < 0) {
                        aaZSetFree(staged);
                        return -1;
                    }
                    changed = 1;
                }
                if (tomb_adv) {
                    de->tomb_hlc = se->tomb_hlc;
                    de->tomb_deployment = se->tomb_deployment;
                    changed = 1;
                }
                if (pnCounterIsEmptyAfterReset(de->pn)) {
                    pnCounterFree(de->pn);
                    de->pn = NULL;
                    de->is_deleted = 1;
                    de->cached_score = 0;
                    staged->live_count--;
                    zsetInvalidateSorted(staged);
                    changed = 1;
                } else if (!pnCounterEvalRawChecked(de->pn, &de->cached_score)) {
                    aaZSetFree(staged);
                    return -1;
                } else if (changed) {
                    zsetInvalidateSorted(staged);
                }
            } else if (!de->is_deleted && !se->is_deleted && de->pn && se->pn) {
                uint64_t prev_th = de->tomb_hlc;
                uint16_t prev_td = de->tomb_deployment;
                zsetMaxTuple(&de->tomb_hlc, &de->tomb_deployment, se->tomb_hlc, se->tomb_deployment);
                uint64_t eff_rh = de->tomb_hlc;
                uint16_t eff_rd = de->tomb_deployment;
                zsetMaxTuple(&eff_rh, &eff_rd, staged->reset_hlc, staged->reset_deployment);
                zsetMaxTuple(&eff_rh, &eff_rd, se->pn->reset_hlc, se->pn->reset_deployment);
                if (eff_rh != 0 &&
                    aaHlcCompare(eff_rh, eff_rd, de->pn->reset_hlc, de->pn->reset_deployment) > 0) {
                    if (pnCounterOnReset(de->pn, eff_rh, eff_rd) < 0) {
                        aaZSetFree(staged);
                        return -1;
                    }
                    changed = 1;
                }
                int mrc = zsetMergePnWithBaseTie(de->pn, se->pn);
                if (mrc < 0) {
                    aaZSetFree(staged);
                    return -1;
                }
                if (mrc > 0 || de->tomb_hlc != prev_th || de->tomb_deployment != prev_td) {
                    changed = 1;
                }
                if (pnCounterIsEmptyAfterReset(de->pn)) {
                    pnCounterFree(de->pn);
                    de->pn = NULL;
                    de->is_deleted = 1;
                    de->cached_score = 0;
                    staged->live_count--;
                    zsetInvalidateSorted(staged);
                } else if (!pnCounterEvalRawChecked(de->pn, &de->cached_score)) {
                    aaZSetFree(staged);
                    return -1;
                } else if (mrc > 0) {
                    zsetInvalidateSorted(staged);
                }
            }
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

typedef struct zsetPnArchiveWrapCtx {
    const char *member;
    size_t member_len;
    const aaPNCounterGcOps *outer;
} zsetPnArchiveWrapCtx;

static uint64_t zsetWrapQueryGlobalFloor(const void *ctx) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    return wc->outer->query_global_floor ? wc->outer->query_global_floor(wc->outer->ctx) : 0;
}
static uint64_t zsetWrapQueryWriterRetired(const void *ctx,
                                           uint16_t dep,
                                           uint64_t epoch,
                                           uint64_t tag) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    return wc->outer->query_writer_retired
               ? wc->outer->query_writer_retired(wc->outer->ctx, dep, epoch, tag)
               : 0;
}
static int zsetWrapIsCanonicalFolder(const void *ctx) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    return wc->outer->is_canonical_folder ? wc->outer->is_canonical_folder(wc->outer->ctx) : 0;
}
static int zsetWrapIsCanonicalForWriter(const void *ctx,
                                        uint16_t dep,
                                        uint64_t epoch,
                                        uint64_t tag) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    return wc->outer->is_canonical_for_writer
               ? wc->outer->is_canonical_for_writer(wc->outer->ctx, dep, epoch, tag)
               : 0;
}
static int zsetWrapAllocFoldHlc(const void *ctx, uint64_t *out_fold_hlc) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    return wc->outer->alloc_fold_hlc ? wc->outer->alloc_fold_hlc(wc->outer->ctx, out_fold_hlc) : -1;
}
static void zsetWrapMarkFoldIncomplete(const void *ctx) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    if (wc->outer->mark_fold_incomplete) wc->outer->mark_fold_incomplete(wc->outer->ctx);
}
static int zsetWrapEmitArchiveDelta(const void *ctx,
                                    const char *delta,
                                    size_t delta_len,
                                    uint64_t fold_hlc) {
    const zsetPnArchiveWrapCtx *wc = (const zsetPnArchiveWrapCtx *)ctx;
    if (!wc->outer->emit_archive_delta) return -1;
    crdtBuf wrapped;
    if (!zsetEncodePnArchiveOp( &wrapped, wc->member, wc->member_len, delta, delta_len)) return -1;
    int rc = wc->outer->emit_archive_delta(wc->outer->ctx, (const char *)wrapped.data, wrapped.len, fold_hlc);
    crdtBufFree(&wrapped);
    return rc;
}

size_t aaZSetGcWithArchive(aaZSet *z,
                           uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                           const aaPNCounterGcOps *pn_ops) {
    if (!z || !z->buckets) return 0;
    const void *qctx = pn_ops ? pn_ops->ctx : NULL;
    size_t reclaimed = 0;
    for (size_t i = 0; i < z->num_buckets; i++) {
        aaZSetEntry **pp = &z->buckets[i];
        while (*pp) {
            aaZSetEntry *e = *pp;
            if (!e->is_deleted && e->pn && pn_ops) {
                zsetPnArchiveWrapCtx wctx = {
                    .member = e->member,
                    .member_len = e->member_len,
                    .outer = pn_ops,
                };
                aaPNCounterGcOps wops = {
                    .query_global_floor = pn_ops->query_global_floor ? zsetWrapQueryGlobalFloor : NULL,
                    .query_writer_retired = pn_ops->query_writer_retired ? zsetWrapQueryWriterRetired : NULL,
                    .is_canonical_folder = pn_ops->is_canonical_folder ? zsetWrapIsCanonicalFolder : NULL,
                    .is_canonical_for_writer = pn_ops->is_canonical_for_writer ? zsetWrapIsCanonicalForWriter : NULL,
                    .alloc_fold_hlc = pn_ops->alloc_fold_hlc ? zsetWrapAllocFoldHlc : NULL,
                    .emit_archive_delta = pn_ops->emit_archive_delta ? zsetWrapEmitArchiveDelta : NULL,
                    .mark_fold_incomplete = pn_ops->mark_fold_incomplete ? zsetWrapMarkFoldIncomplete : NULL,
                    .ctx = &wctx,
                };
                reclaimed += pnCounterGcArchive(e->pn, &wops);
                pp = &e->next;
                continue;
            }
            if (e->is_deleted && query_deployment && e->tomb_deployment != 0) {
                uint64_t stable = query_deployment(qctx, e->tomb_deployment);
                if (stable > e->tomb_hlc) {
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
