#include "crdt_hash.h"

/* Legacy read-only v1 delta opcodes: 1..8 (no delta_reset_deployment) */
#define HASH_DELTA_SET         1
#define HASH_DELTA_DEL         2
#define HASH_DELTA_PN_DELTA    3
#define HASH_DELTA_PN_STATE    4
#define HASH_DELTA_TTL         5
#define HASH_DELTA_TTL_PROMOTE 6
#define HASH_DELTA_SET_TTL     7
#define HASH_DELTA_SET_KEEPTTL 8
/* Canonical v2 delta opcodes set bit 4 (0x11..0x18) so v1/v2 decode unambiguously */
#define HASH_DELTA_V2_FLAG     0x10U

#define HASH_STATE_VERSION 2

/* crdtListpack entry flags */
#define LPF_HAS_META (1U << 0)
#define LPF_HAS_TTL  (1U << 1)
#define LPF_TOMB     (1U << 2)

/* ====================== crdtListpack Implementation ======================= */

static crdtListpack *lpCreate(uint32_t init_cap) {
    if (init_cap < 64) init_cap = 64;
    crdtListpack *lp = (crdtListpack *)crdt_malloc(sizeof(crdtListpack) + init_cap);
    if (!lp) return NULL;
    lp->used = 0;
    lp->cap = init_cap;
    lp->num_entries = 0;
    lp->active_count = 0;
    return lp;
}

typedef struct lpParsedEntry {
    uint8_t flags;
    const char *field;
    size_t flen;
    uint64_t val_hlc;
    uint16_t val_deployment;
    uint64_t tomb_hlc;
    uint16_t tomb_deployment;
    int64_t expire_at_ms;
    uint64_t ttl_hlc;
    uint16_t ttl_deployment;
    const char *val;
    size_t vlen;
    size_t entry_offset;
    size_t entry_bytes;
} lpParsedEntry;

static int lpReadNext(const aaHash *h, crdtReader *r, const uint8_t *base, lpParsedEntry *out) {
    if (r->p >= r->end) return 0;
    const uint8_t *start = r->p;
    memset(out, 0, sizeof(*out));
    out->expire_at_ms = -1;
    out->val_hlc = h->base_hlc;
    out->val_deployment = h->base_deployment;

    if (!crdtReadU8(r, &out->flags)) return 0;
    if (!crdtReadLenBytes(r, &out->field, &out->flen)) return 0;

    if (out->flags & LPF_TOMB) {
        int64_t th_d = 0;
        uint64_t to = 0;
        if (!crdtReadSLEB128(r, &th_d) || !crdtReadULEB128(r, &to)) return 0;
        out->tomb_hlc = crdtHlcApplyDelta(h->base_hlc, th_d);
        out->tomb_deployment = (uint16_t)to;
    } else {
        if (out->flags & LPF_HAS_META) {
            int64_t vh_d = 0;
            uint64_t vo = 0;
            if (!crdtReadSLEB128(r, &vh_d) || !crdtReadULEB128(r, &vo)) return 0;
            out->val_hlc = crdtHlcApplyDelta(h->base_hlc, vh_d);
            out->val_deployment = (uint16_t)vo;
        }
        if (out->flags & LPF_HAS_TTL) {
            int64_t th_d = 0;
            uint64_t to = 0;
            if (!crdtReadSLEB128(r, &out->expire_at_ms) ||
                !crdtReadSLEB128(r, &th_d) || !crdtReadULEB128(r, &to)) return 0;
            out->ttl_hlc = crdtHlcApplyDelta(h->base_hlc, th_d);
            out->ttl_deployment = (uint16_t)to;
        }
        if (!crdtReadLenBytes(r, &out->val, &out->vlen)) return 0;
    }
    out->entry_offset = (size_t)(start - base);
    out->entry_bytes = (size_t)(r->p - start);
    return 1;
}

static void lpEncodeEntry(const aaHash *h, const lpParsedEntry *e, crdtBuf *b) {
    uint8_t flags = 0;
    if (e->flags & LPF_TOMB) {
        flags = LPF_TOMB;
        crdtBufPutU8(b, flags);
        crdtBufPutLenBytes(b, e->field, e->flen);
        crdtBufPutSLEB128(b, crdtHlcDelta(e->tomb_hlc, h->base_hlc));
        crdtBufPutULEB128(b, e->tomb_deployment);
        return;
    }
    if (e->val_hlc != h->base_hlc || e->val_deployment != h->base_deployment) flags |= LPF_HAS_META;
    if (e->expire_at_ms != -1 || e->ttl_hlc != 0) flags |= LPF_HAS_TTL;
    crdtBufPutU8(b, flags);
    crdtBufPutLenBytes(b, e->field, e->flen);
    if (flags & LPF_HAS_META) {
        crdtBufPutSLEB128(b, crdtHlcDelta(e->val_hlc, h->base_hlc));
        crdtBufPutULEB128(b, e->val_deployment);
    }
    if (flags & LPF_HAS_TTL) {
        crdtBufPutSLEB128(b, e->expire_at_ms);
        crdtBufPutSLEB128(b, crdtHlcDelta(e->ttl_hlc, h->base_hlc));
        crdtBufPutULEB128(b, e->ttl_deployment);
    }
    crdtBufPutLenBytes(b, e->val, e->vlen);
}

static int lpFind(const aaHash *h, const char *field, size_t flen, lpParsedEntry *out) {
    const crdtListpack *lp = h->u.lp;
    if (!lp || lp->used == 0) return 0;
    crdtReader r;
    crdtReaderInit(&r, lp->buf, lp->used);
    lpParsedEntry cur;
    while (lpReadNext(h, &r, lp->buf, &cur)) {
        if (cur.flen == flen && (flen == 0 || memcmp(cur.field, field, flen) == 0)) {
            if (out) *out = cur;
            return 1;
        }
    }
    return 0;
}

static int lpCanHold(const aaHash *h, const char *field, size_t flen, const char *val, size_t vlen) {
    (void)field;
    (void)val;
    if (flen > CRDT_LP_MAX_ELEM_BYTES || vlen > CRDT_LP_MAX_ELEM_BYTES) return 0;
    if (!h->is_dict && h->u.lp && h->u.lp->num_entries >= CRDT_LP_MAX_FIELDS) return 0;
    return 1;
}

static int lpReplaceOrAppend(aaHash *h, const lpParsedEntry *new_e, int has_old, size_t old_off, size_t old_bytes) {
    crdtBuf eb;
    crdtBufInit(&eb);
    lpEncodeEntry(h, new_e, &eb);

    crdtListpack *lp = h->u.lp;
    uint32_t old_used = lp->used;
    uint32_t new_used = has_old ? (old_used - (uint32_t)old_bytes + (uint32_t)eb.len) : (old_used + (uint32_t)eb.len);

    if (new_used > lp->cap) {
        uint32_t ncap = lp->cap ? lp->cap * 2 : 64;
        while (ncap < new_used) ncap *= 2;
        lp = (crdtListpack *)crdt_realloc(lp, sizeof(crdtListpack) + ncap);
        if (!lp) {
            crdtBufFree(&eb);
            return 0;
        }
        lp->cap = ncap;
        h->u.lp = lp;
    }

    if (has_old) {
        size_t tail = old_used - (old_off + old_bytes);
        if (tail > 0 && eb.len != old_bytes) {
            memmove(lp->buf + old_off + eb.len, lp->buf + old_off + old_bytes, tail);
        }
        memcpy(lp->buf + old_off, eb.data, eb.len);
    } else {
        memcpy(lp->buf + old_used, eb.data, eb.len);
        lp->num_entries++;
    }
    lp->used = new_used;
    crdtBufFree(&eb);
    return 1;
}

/* ======================== aaHashDict Implementation ======================= */

static aaHashDict *hashDictCreate(size_t nbuckets) {
    aaHashDict *d = (aaHashDict *)crdt_calloc(1, sizeof(aaHashDict));
    d->num_buckets = nbuckets ? nbuckets : 16;
    d->buckets = (aaHashField **)crdt_calloc(d->num_buckets, sizeof(aaHashField *));
    return d;
}

static void hashFieldFree(aaHashField *f) {
    if (!f) return;
    crdt_free(f->field);
    crdt_free(f->val);
    if (f->pn) pnCounterFree(f->pn);
    crdt_free(f);
}

static void hashDictFree(aaHashDict *d) {
    if (!d) return;
    for (size_t i = 0; i < d->num_buckets; i++) {
        aaHashField *f = d->buckets[i];
        while (f) {
            aaHashField *nx = f->next;
            hashFieldFree(f);
            f = nx;
        }
    }
    crdt_free(d->buckets);
    crdt_free(d);
}

static void hashDictRehashIfNeeded(aaHashDict *d) {
    if (d->total_entries < d->num_buckets * 2) return;
    size_t ncap = d->num_buckets * 2;
    aaHashField **nb = (aaHashField **)crdt_calloc(ncap, sizeof(aaHashField *));
    if (!nb) return;
    for (size_t i = 0; i < d->num_buckets; i++) {
        aaHashField *f = d->buckets[i];
        while (f) {
            aaHashField *nx = f->next;
            size_t idx = (size_t)(f->hash & (ncap - 1));
            f->next = nb[idx];
            nb[idx] = f;
            f = nx;
        }
    }
    crdt_free(d->buckets);
    d->buckets = nb;
    d->num_buckets = ncap;
}

static aaHashField *hashDictFindOrCreate(aaHashDict *d, const char *field, size_t flen, int create) {
    uint64_t hv = crdtHashBytes(field, flen);
    size_t idx = (size_t)(hv & (d->num_buckets - 1));
    for (aaHashField *f = d->buckets[idx]; f; f = f->next) {
        if (f->hash == hv && f->field_len == flen && (flen == 0 || memcmp(f->field, field, flen) == 0)) {
            return f;
        }
    }
    if (!create) return NULL;
    hashDictRehashIfNeeded(d);
    idx = (size_t)(hv & (d->num_buckets - 1));
    aaHashField *f = (aaHashField *)crdt_calloc(1, sizeof(aaHashField));
    f->field = crdt_strdup_n(field, flen);
    f->field_len = flen;
    f->hash = hv;
    f->kind = HF_TOMB;
    f->expire_at_ms = -1;
    f->next = d->buckets[idx];
    d->buckets[idx] = f;
    d->total_entries++;
    return f;
}

static void hashFieldEffectiveHlc(const aaHashField *f, uint64_t *out_hlc, uint16_t *out_orig) {
    *out_hlc = f->val_hlc;
    *out_orig = f->val_deployment;
    if (aaHlcCompare(f->ttl_hlc, f->ttl_deployment, *out_hlc, *out_orig) > 0) {
        *out_hlc = f->ttl_hlc;
        *out_orig = f->ttl_deployment;
    }
}

static int hashFieldIsActive(const aaHash *h, const aaHashField *f) {
    if (!f || f->kind == HF_TOMB) return 0;
    uint64_t eff_hlc = 0;
    uint16_t eff_orig = 0;
    hashFieldEffectiveHlc(f, &eff_hlc, &eff_orig);
    if (aaHlcCompare(eff_hlc, eff_orig, h->reset_hlc, h->reset_deployment) <= 0) return 0;
    if (f->tomb_hlc != 0 && aaHlcCompare(eff_hlc, eff_orig, f->tomb_hlc, f->tomb_deployment) <= 0) return 0;
    return 1;
}

/* Lazy deterministic field-TTL expiry: NEVER mints now_hlc; stamps tomb_hlc = max(val_hlc, ttl_hlc). */
static void hashFieldLazyExpire(aaHash *h, aaHashField *f, int64_t now_ms) {
    if (!f || f->kind == HF_TOMB || f->expire_at_ms == -1 || now_ms < 0) return;
    if (f->expire_at_ms > now_ms) return;

    uint64_t exp_hlc = f->val_hlc;
    uint16_t exp_orig = f->val_deployment;
    if (aaHlcCompare(f->ttl_hlc, f->ttl_deployment, exp_hlc, exp_orig) > 0) {
        exp_hlc = f->ttl_hlc;
        exp_orig = f->ttl_deployment;
    }
    crdtMaxHlcUpdate(&f->tomb_hlc, &f->tomb_deployment, exp_hlc, exp_orig);
    f->kind = HF_TOMB;
    f->expire_at_ms = -1;
    f->ttl_hlc = 0;
    f->ttl_deployment = 0;
    crdt_free(f->val);
    f->val = NULL;
    f->val_len = 0;
    if (f->pn) {
        pnCounterFree(f->pn);
        f->pn = NULL;
    }
    h->u.dict->active_count--;
}

static int aaHashUpgradeToDict(aaHash *h) {
    if (h->is_dict) return 1;
    crdtListpack *lp = h->u.lp;
    size_t nb = 16;
    while (lp && nb < (size_t)lp->num_entries * 2) nb *= 2;
    aaHashDict *d = hashDictCreate(nb);
    if (lp && lp->used > 0) {
        crdtReader r;
        crdtReaderInit(&r, lp->buf, lp->used);
        lpParsedEntry e;
        while (lpReadNext(h, &r, lp->buf, &e)) {
            aaHashField *f = hashDictFindOrCreate(d, e.field, e.flen, 1);
            if (e.flags & LPF_TOMB) {
                f->kind = HF_TOMB;
                f->tomb_hlc = e.tomb_hlc;
                f->tomb_deployment = e.tomb_deployment;
            } else {
                f->kind = HF_STR;
                f->val_hlc = e.val_hlc;
                f->val_deployment = e.val_deployment;
                f->expire_at_ms = e.expire_at_ms;
                f->ttl_hlc = e.ttl_hlc;
                f->ttl_deployment = e.ttl_deployment;
                f->val = crdt_strdup_n(e.val, e.vlen);
                f->val_len = e.vlen;
                d->active_count++;
            }
        }
    }
    crdt_free(lp);
    h->is_dict = 1;
    h->u.dict = d;
    return 1;
}

static void lpSweepExpired(aaHash *h, int64_t now_ms) {
    if (h->is_dict || now_ms < 0 || !h->u.lp || h->u.lp->used == 0) return;
    /* Fast scan: check if any entry has LPF_HAS_TTL and is expired */
    crdtReader r;
    crdtReaderInit(&r, h->u.lp->buf, h->u.lp->used);
    lpParsedEntry e;
    int any_expired = 0;
    while (lpReadNext(h, &r, h->u.lp->buf, &e)) {
        if (!(e.flags & LPF_TOMB) && e.expire_at_ms != -1 && e.expire_at_ms <= now_ms) {
            any_expired = 1;
            break;
        }
    }
    if (!any_expired) return;

    aaHashUpgradeToDict(h);
    aaHashDict *d = h->u.dict;
    for (size_t i = 0; i < d->num_buckets; i++) {
        for (aaHashField *f = d->buckets[i]; f; f = f->next) {
            hashFieldLazyExpire(h, f, now_ms);
        }
    }
}

/* ========================= Unified Hash CRDT API ========================== */

aaHash *aaHashCreate(void) {
    aaHash *h = (aaHash *)crdt_calloc(1, sizeof(aaHash));
    h->is_dict = 0;
    h->u.lp = lpCreate(64);
    return h;
}

void aaHashFree(aaHash *h) {
    if (!h) return;
    if (h->is_dict) hashDictFree(h->u.dict);
    else crdt_free(h->u.lp);
    crdt_free(h);
}

size_t aaHashMemUsage(const aaHash *h) {
    if (!h) return 0;
    size_t mem = crdt_usable((void *)h, sizeof(*h));
    if (!h->is_dict) {
        if (h->u.lp) mem += crdt_usable(h->u.lp, sizeof(crdtListpack) + h->u.lp->cap);
    } else if (h->u.dict) {
        aaHashDict *d = h->u.dict;
        mem += crdt_usable(d, sizeof(*d));
        mem += crdt_usable(d->buckets, d->num_buckets * sizeof(aaHashField *));
        for (size_t i = 0; i < d->num_buckets; i++) {
            for (aaHashField *f = d->buckets[i]; f; f = f->next) {
                mem += crdt_usable(f, sizeof(*f));
                mem += crdt_usable(f->field, f->field_len + 1);
                if (f->val) mem += crdt_usable(f->val, f->val_len + 1);
                if (f->pn) mem += pnCounterMemUsage(f->pn);
            }
        }
    }
    return mem;
}

size_t aaHashLen(aaHash *h, int64_t now_ms) {
    if (!h) return 0;
    if (!h->is_dict) {
        lpSweepExpired(h, now_ms);
        if (!h->is_dict) return h->u.lp ? h->u.lp->active_count : 0;
    }
    aaHashDict *d = h->u.dict;
    for (size_t i = 0; i < d->num_buckets; i++) {
        for (aaHashField *f = d->buckets[i]; f; f = f->next) {
            hashFieldLazyExpire(h, f, now_ms);
        }
    }
    return d->active_count;
}

int aaHashIsLogicallyEmpty(aaHash *h, int64_t now_ms) {
    return aaHashLen(h, now_ms) == 0;
}

int aaHashExists(aaHash *h, const char *field, size_t flen, int64_t now_ms) {
    char *v = NULL;
    size_t vl = 0;
    if (!aaHashGet(h, field, flen, now_ms, &v, &vl)) return 0;
    crdt_free(v);
    return 1;
}

int aaHashGet(aaHash *h, const char *field, size_t flen, int64_t now_ms, char **out_val, size_t *out_len) {
    *out_val = NULL;
    *out_len = 0;
    if (!h) return 0;
    if (!h->is_dict) {
        lpParsedEntry e = {0};
        if (!lpFind(h, field, flen, &e) || (e.flags & LPF_TOMB)) return 0;
        if (e.expire_at_ms != -1 && now_ms >= 0 && e.expire_at_ms <= now_ms) {
            lpSweepExpired(h, now_ms);
            return 0;
        }
        *out_val = crdt_strdup_n(e.val, e.vlen);
        *out_len = e.vlen;
        return 1;
    }
    aaHashField *f = hashDictFindOrCreate(h->u.dict, field, flen, 0);
    if (!f) return 0;
    hashFieldLazyExpire(h, f, now_ms);
    if (!hashFieldIsActive(h, f)) return 0;
    if (f->kind == HF_PN) {
        char buf[128];
        size_t len = pnCounterFormatValue(f->pn, buf, sizeof(buf));
        *out_val = crdt_strdup_n(buf, len);
        *out_len = len;
        return 1;
    }
    *out_val = crdt_strdup_n(f->val, f->val_len);
    *out_len = f->val_len;
    return 1;
}

size_t aaHashGetAll(aaHash *h, int64_t now_ms, aaHashPair **out_pairs) {
    *out_pairs = NULL;
    size_t len = aaHashLen(h, now_ms);
    if (len == 0) return 0;
    aaHashPair *pairs = (aaHashPair *)crdt_malloc(len * sizeof(aaHashPair));
    size_t idx = 0;
    if (!h->is_dict) {
        crdtReader r;
        crdtReaderInit(&r, h->u.lp->buf, h->u.lp->used);
        lpParsedEntry e;
        while (lpReadNext(h, &r, h->u.lp->buf, &e)) {
            if (e.flags & LPF_TOMB) continue;
            pairs[idx].field = crdt_strdup_n(e.field, e.flen);
            pairs[idx].field_len = e.flen;
            pairs[idx].val = crdt_strdup_n(e.val, e.vlen);
            pairs[idx].val_len = e.vlen;
            idx++;
        }
    } else {
        aaHashDict *d = h->u.dict;
        for (size_t i = 0; i < d->num_buckets; i++) {
            for (aaHashField *f = d->buckets[i]; f; f = f->next) {
                if (!hashFieldIsActive(h, f)) continue;
                pairs[idx].field = crdt_strdup_n(f->field, f->field_len);
                pairs[idx].field_len = f->field_len;
                if (f->kind == HF_PN) {
                    char buf[128];
                    size_t n = pnCounterFormatValue(f->pn, buf, sizeof(buf));
                    pairs[idx].val = crdt_strdup_n(buf, n);
                    pairs[idx].val_len = n;
                } else {
                    pairs[idx].val = crdt_strdup_n(f->val, f->val_len);
                    pairs[idx].val_len = f->val_len;
                }
                idx++;
            }
        }
    }
    *out_pairs = pairs;
    return idx;
}

void aaHashFreePairs(aaHashPair *pairs, size_t count) {
    if (!pairs) return;
    for (size_t i = 0; i < count; i++) {
        crdt_free(pairs[i].field);
        crdt_free(pairs[i].val);
    }
    crdt_free(pairs);
}

int64_t aaHashFieldTTL(aaHash *h, const char *field, size_t flen, int64_t now_ms, int in_millis) {
    if (!h) return -2;
    int64_t exp_at = -1;
    if (!h->is_dict) {
        lpParsedEntry e = {0};
        if (!lpFind(h, field, flen, &e) || (e.flags & LPF_TOMB)) return -2;
        if (e.expire_at_ms != -1 && now_ms >= 0 && e.expire_at_ms <= now_ms) {
            lpSweepExpired(h, now_ms);
            return -2;
        }
        exp_at = e.expire_at_ms;
    } else {
        aaHashField *f = hashDictFindOrCreate(h->u.dict, field, flen, 0);
        if (!f) return -2;
        hashFieldLazyExpire(h, f, now_ms);
        if (!hashFieldIsActive(h, f)) return -2;
        exp_at = f->expire_at_ms;
    }
    if (exp_at == -1) return -1;
    int64_t ttl = exp_at - now_ms;
    if (ttl < 0) ttl = 0;
    return in_millis ? ttl : ((ttl + 500) / 1000);
}

/* Apply LWW field set at (val_hlc, val_deployment) into aaHashDict field.
 * ttl_mode: 0 = clear TTL (plain HSET), 1 = explicit TTL, 2 = KEEPTTL. */
static int hashDictMergeFieldStr(aaHash *h,
                                 aaHashField *f,
                                 const char *val,
                                 size_t vlen,
                                 uint64_t val_hlc,
                                 uint16_t val_deployment,
                                 int ttl_mode,
                                 int64_t expire_at_ms,
                                 uint64_t ttl_hlc,
                                 uint16_t ttl_deployment,
                                 int *out_created) {
    if (out_created) *out_created = 0;
    if (aaHlcCompare(val_hlc, val_deployment, h->reset_hlc, h->reset_deployment) <= 0) return 0;
    if (f->tomb_hlc != 0 && aaHlcCompare(val_hlc, val_deployment, f->tomb_hlc, f->tomb_deployment) <= 0) {
        /* Value lost to tombstone, unless a promoted TTL resurrection has ttl_hlc > tomb_hlc */
        if (ttl_mode != 1 || aaHlcCompare(ttl_hlc, ttl_deployment, f->tomb_hlc, f->tomb_deployment) <= 0) return 0;
    }

    int was_active = (f->kind != HF_TOMB);
    if (f->kind == HF_PN) {
        /* Whole-field LWW vs Field PN-Counter (preserve HF_PN on equal HLC/origin tie) */
        if (aaHlcCompare(val_hlc, val_deployment, f->val_hlc, f->val_deployment) <= 0) {
            int changed = 0;
            /* Self-base guard: ignore re-delivery of the exact string base that promoted this PN-Counter. */
            if (!(f->pn && f->pn->has_base &&
                  f->pn->base_hlc == val_hlc &&
                  f->pn->base_deployment == val_deployment)) {
                changed |= pnCounterOnReset(f->pn, val_hlc, val_deployment);
            }
            if (ttl_mode == 1 && aaHlcCompare(ttl_hlc, ttl_deployment, f->ttl_hlc, f->ttl_deployment) > 0) {
                f->expire_at_ms = expire_at_ms;
                f->ttl_hlc = ttl_hlc;
                f->ttl_deployment = ttl_deployment;
                changed = 1;
            }
            return changed;
        }
        pnCounterFree(f->pn);
        f->pn = NULL;
    } else if (was_active && aaHlcCompare(val_hlc, val_deployment, f->val_hlc, f->val_deployment) < 0) {
        if (ttl_mode == 1 && aaHlcCompare(ttl_hlc, ttl_deployment, f->ttl_hlc, f->ttl_deployment) > 0) {
            f->expire_at_ms = expire_at_ms;
            f->ttl_hlc = ttl_hlc;
            f->ttl_deployment = ttl_deployment;
            return 1;
        }
        return 0;
    }

    if (!was_active) {
        h->u.dict->active_count++;
        if (out_created) *out_created = 1;
    }
    f->kind = HF_STR;
    crdt_free(f->val);
    f->val = crdt_strdup_n(val, vlen);
    f->val_len = vlen;
    f->val_hlc = val_hlc;
    f->val_deployment = val_deployment;
    if (ttl_mode == 1) {
        if (aaHlcCompare(ttl_hlc, ttl_deployment, f->ttl_hlc, f->ttl_deployment) >= 0) {
            f->expire_at_ms = expire_at_ms;
            f->ttl_hlc = ttl_hlc;
            f->ttl_deployment = ttl_deployment;
        }
    } else if (ttl_mode == 0) {
        if (!was_active || aaHlcCompare(val_hlc, val_deployment, f->ttl_hlc, f->ttl_deployment) > 0) {
            f->expire_at_ms = -1;
            f->ttl_hlc = val_hlc;
            f->ttl_deployment = val_deployment;
        }
    } else {
        /* ttl_mode == 2 (KEEPTTL): preserve active field's TTL/ttl_hlc; initialize empty if newly created */
        if (!was_active) {
            f->expire_at_ms = -1;
            f->ttl_hlc = 0;
            f->ttl_deployment = 0;
        }
    }
    return 1;
}

int aaHashLocalSet(aaHash *h,
                   const char *const *fields,
                   const size_t *flens,
                   const char *const *vals,
                   const size_t *vlens,
                   size_t n,
                   int64_t expire_at_ms,
                   int64_t now_ms,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta,
                   int *out_created) {
    if (out_created) *out_created = 0;
    if (!h || n == 0) return 0;

    if (!h->is_dict) {
        if (h->base_hlc == 0 && h->u.lp->num_entries == 0) {
            h->base_hlc = hlc;
            h->base_deployment = deployment_id;
        }
        int need_upgrade = (expire_at_ms >= 0) || (h->u.lp->num_entries + n > CRDT_LP_MAX_FIELDS);
        if (!need_upgrade) {
            for (size_t i = 0; i < n; i++) {
                if (!lpCanHold(h, fields[i], flens[i], vals[i], vlens[i])) {
                    need_upgrade = 1;
                    break;
                }
            }
        }
        if (need_upgrade) aaHashUpgradeToDict(h);
    }

    int created_total = 0;
    if (!h->is_dict) {
        lpSweepExpired(h, now_ms);
        if (!h->is_dict) {
            for (size_t i = 0; i < n; i++) {
                lpParsedEntry old_e = {0};
                int found = lpFind(h, fields[i], flens[i], &old_e);
                int was_active = (found && !(old_e.flags & LPF_TOMB));
                lpParsedEntry ne;
                memset(&ne, 0, sizeof(ne));
                ne.flags = 0;
                ne.field = fields[i];
                ne.flen = flens[i];
                ne.val = vals[i];
                ne.vlen = vlens[i];
                ne.val_hlc = hlc;
                ne.val_deployment = deployment_id;
                ne.expire_at_ms = (expire_at_ms == -2 && was_active) ? old_e.expire_at_ms : -1;
                if (expire_at_ms == -2) {
                    ne.ttl_hlc = was_active ? old_e.ttl_hlc : 0;
                    ne.ttl_deployment = was_active ? old_e.ttl_deployment : 0;
                } else {
                    ne.ttl_hlc = (was_active && old_e.ttl_hlc != 0) ? hlc : 0;
                    ne.ttl_deployment = (was_active && old_e.ttl_hlc != 0) ? deployment_id : 0;
                }
                if (!lpReplaceOrAppend(h, &ne, found, old_e.entry_offset, old_e.entry_bytes)) return 0;
                if (!was_active) {
                    created_total++;
                    h->u.lp->active_count++;
                }
                if (h->u.lp->num_entries > CRDT_LP_MAX_FIELDS) {
                    aaHashUpgradeToDict(h);
                    /* remaining entries continue in dict branch */
                    int ttl_mode = (expire_at_ms >= 0) ? 1 : ((expire_at_ms == -2) ? 2 : 0);
                    int64_t exp = (expire_at_ms >= 0) ? expire_at_ms : -1;
                    for (size_t j = i + 1; j < n; j++) {
                        aaHashField *f = hashDictFindOrCreate(h->u.dict, fields[j], flens[j], 1);
                        int c1 = 0;
                        hashDictMergeFieldStr(h, f, vals[j], vlens[j], hlc, deployment_id,
                                              ttl_mode, exp, hlc, deployment_id, &c1);
                        created_total += c1;
                    }
                    break;
                }
            }
        }
    }
    if (h->is_dict) {
        int ttl_mode = (expire_at_ms >= 0) ? 1 : ((expire_at_ms == -2) ? 2 : 0);
        int64_t exp = (expire_at_ms >= 0) ? expire_at_ms : -1;
        for (size_t i = 0; i < n; i++) {
            aaHashField *f = hashDictFindOrCreate(h->u.dict, fields[i], flens[i], 1);
            hashFieldLazyExpire(h, f, now_ms);
            int c1 = 0;
            hashDictMergeFieldStr(h, f, vals[i], vlens[i], hlc, deployment_id, ttl_mode, exp, hlc, deployment_id, &c1);
            created_total += c1;
        }
    }
    if (out_created) *out_created = created_total;

    if (out_delta) {
        crdtBufInit(out_delta);
        if (expire_at_ms >= 0) {
            crdtBufPutU8(out_delta, (uint8_t)(HASH_DELTA_SET_TTL | HASH_DELTA_V2_FLAG));
            crdtBufPutU64(out_delta, h->reset_hlc);
            crdtBufPutU16(out_delta, h->reset_deployment);
            crdtBufPutI64(out_delta, expire_at_ms);
        } else if (expire_at_ms == -2) {
            crdtBufPutU8(out_delta, (uint8_t)(HASH_DELTA_SET_KEEPTTL | HASH_DELTA_V2_FLAG));
            crdtBufPutU64(out_delta, h->reset_hlc);
            crdtBufPutU16(out_delta, h->reset_deployment);
        } else {
            crdtBufPutU8(out_delta, (uint8_t)(HASH_DELTA_SET | HASH_DELTA_V2_FLAG));
            crdtBufPutU64(out_delta, h->reset_hlc);
            crdtBufPutU16(out_delta, h->reset_deployment);
        }
        crdtBufPutULEB128(out_delta, (uint64_t)n);
        for (size_t i = 0; i < n; i++) {
            crdtBufPutLenBytes(out_delta, fields[i], flens[i]);
            crdtBufPutLenBytes(out_delta, vals[i], vlens[i]);
        }
    }
    return (int)n;
}

int aaHashLocalDel(aaHash *h,
                   const char *const *fields,
                   const size_t *flens,
                   size_t n,
                   int64_t now_ms,
                   uint64_t hlc,
                   uint16_t deployment_id,
                   crdtBuf *out_delta) {
    if (!h || n == 0) return 0;
    if (!h->is_dict) lpSweepExpired(h, now_ms);
    if (!h->is_dict) aaHashUpgradeToDict(h); /* Keep field tombstones cleanly in aaHashDict */

    int deleted = 0;
    const char **del_fields = (const char **)crdt_malloc(n * sizeof(char *));
    size_t *del_flens = (size_t *)crdt_malloc(n * sizeof(size_t));

    for (size_t i = 0; i < n; i++) {
        aaHashField *f = hashDictFindOrCreate(h->u.dict, fields[i], flens[i], 0);
        if (!f) continue;
        hashFieldLazyExpire(h, f, now_ms);
        if (!hashFieldIsActive(h, f)) continue;

        f->kind = HF_TOMB;
        crdtMaxHlcUpdate(&f->tomb_hlc, &f->tomb_deployment, hlc, deployment_id);
        f->expire_at_ms = -1;
        f->ttl_hlc = 0;
        f->ttl_deployment = 0;
        crdt_free(f->val);
        f->val = NULL;
        f->val_len = 0;
        if (f->pn) {
            pnCounterFree(f->pn);
            f->pn = NULL;
        }
        h->u.dict->active_count--;
        del_fields[deleted] = fields[i];
        del_flens[deleted] = flens[i];
        deleted++;
    }

    if (deleted > 0 && out_delta) {
        crdtBufInit(out_delta);
        crdtBufPutU8(out_delta, (uint8_t)(HASH_DELTA_DEL | HASH_DELTA_V2_FLAG));
        crdtBufPutU64(out_delta, h->reset_hlc);
        crdtBufPutU16(out_delta, h->reset_deployment);
        crdtBufPutULEB128(out_delta, (uint64_t)deleted);
        for (int i = 0; i < deleted; i++) {
            crdtBufPutLenBytes(out_delta, del_fields[i], del_flens[i]);
        }
    }
    crdt_free(del_fields);
    crdt_free(del_flens);
    return deleted;
}

static void hashEncodeFieldPN(const aaHash *h, const char *field, size_t flen, uint8_t op, const crdtBuf *pn_payload, crdtBuf *out) {
    crdtBufInit(out);
    crdtBufPutU8(out, (uint8_t)(op | HASH_DELTA_V2_FLAG));
    crdtBufPutU64(out, h->reset_hlc);
    crdtBufPutU16(out, h->reset_deployment);
    crdtBufPutLenBytes(out, field, flen);
    crdtBufPutLenBytes(out, pn_payload->data, pn_payload->len);
}

static void hashDictDeleteField(aaHashDict *d, aaHashField *target) {
    size_t idx = (size_t)(target->hash & (d->num_buckets - 1));
    aaHashField **prev = &d->buckets[idx];
    while (*prev) {
        if (*prev == target) {
            *prev = target->next;
            hashFieldFree(target);
            d->total_entries--;
            return;
        }
        prev = &(*prev)->next;
    }
}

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
                      const char **err_msg) {
    if (!h) return 0;
    if (!h->is_dict) {
        lpSweepExpired(h, now_ms);
        aaHashUpgradeToDict(h);
    }
    int field_existed = (hashDictFindOrCreate(h->u.dict, field, flen, 0) != NULL);
    aaHashField *f = hashDictFindOrCreate(h->u.dict, field, flen, 1);
    hashFieldLazyExpire(h, f, now_ms);

    int promoted = 0;
    int created_pn_from_tomb = 0;
    int64_t prev_expire_at_ms = f->expire_at_ms;
    uint64_t prev_ttl_hlc = f->ttl_hlc;
    uint16_t prev_ttl_deployment = f->ttl_deployment;
    char *saved_val = NULL;
    size_t saved_val_len = 0;
    if (f->kind == HF_TOMB) {
        f->pn = pnCounterCreate();
        f->pn->reset_hlc = h->reset_hlc;
        f->pn->reset_deployment = h->reset_deployment;
        if (f->tomb_hlc > 0) pnCounterOnReset(f->pn, f->tomb_hlc, f->tomb_deployment);
        f->kind = HF_PN;
        f->expire_at_ms = -1;
        f->ttl_hlc = 0;
        f->ttl_deployment = 0;
        h->u.dict->active_count++;
        created_pn_from_tomb = 1;
    } else if (f->kind == HF_STR) {
        aaPNCounter *pn = pnCounterCreate();
        if (!pnCounterInitFromString(pn, f->val, f->val_len, f->val_hlc, f->val_deployment, 0)) {
            pnCounterFree(pn);
            if (err_msg) *err_msg = "hash value is not an integer";
            return 0;
        }
        pn->reset_hlc = h->reset_hlc;
        pn->reset_deployment = h->reset_deployment;
        if (f->tomb_hlc > 0) pnCounterOnReset(pn, f->tomb_hlc, f->tomb_deployment);
        saved_val = f->val;
        saved_val_len = f->val_len;
        f->val = NULL;
        f->val_len = 0;
        f->pn = pn;
        f->kind = HF_PN;
        promoted = 1;
    }

    crdtBuf pn_delta;
    crdtBufInit(&pn_delta);
    if (!pnCounterApplyInt(f->pn, delta, hlc, deployment_id, writer_epoch, replid_tag, &pn_delta, err_msg)) {
        crdtBufFree(&pn_delta);
        if (created_pn_from_tomb) {
            pnCounterFree(f->pn);
            f->pn = NULL;
            f->kind = HF_TOMB;
            f->expire_at_ms = prev_expire_at_ms;
            f->ttl_hlc = prev_ttl_hlc;
            f->ttl_deployment = prev_ttl_deployment;
            h->u.dict->active_count--;
            if (!field_existed && f->tomb_hlc == 0) hashDictDeleteField(h->u.dict, f);
        } else if (promoted) {
            pnCounterFree(f->pn);
            f->pn = NULL;
            f->kind = HF_STR;
            f->val = saved_val;
            f->val_len = saved_val_len;
        }
        return 0;
    }
    if (saved_val) crdt_free(saved_val);
    crdtMaxHlcUpdate(&f->val_hlc, &f->val_deployment, hlc, deployment_id);
    if (out_len) *out_len = pnCounterFormatValue(f->pn, out_buf, out_buf_sz);

    if (out_delta) {
        if (promoted) {
            crdtBuf pn_state;
            pnCounterEncodeState(f->pn, &pn_state);
            hashEncodeFieldPN(h, field, flen, HASH_DELTA_PN_STATE, &pn_state, out_delta);
            crdtBufFree(&pn_state);
        } else {
            hashEncodeFieldPN(h, field, flen, HASH_DELTA_PN_DELTA, &pn_delta, out_delta);
        }
    }
    crdtBufFree(&pn_delta);
    return 1;
}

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
                           const char **err_msg) {
    if (!h) return 0;
    if (!h->is_dict) {
        lpSweepExpired(h, now_ms);
        aaHashUpgradeToDict(h);
    }
    int field_existed = (hashDictFindOrCreate(h->u.dict, field, flen, 0) != NULL);
    aaHashField *f = hashDictFindOrCreate(h->u.dict, field, flen, 1);
    hashFieldLazyExpire(h, f, now_ms);

    int promoted = 0;
    int created_pn_from_tomb = 0;
    int64_t prev_expire_at_ms = f->expire_at_ms;
    uint64_t prev_ttl_hlc = f->ttl_hlc;
    uint16_t prev_ttl_deployment = f->ttl_deployment;
    char *saved_val = NULL;
    size_t saved_val_len = 0;
    if (f->kind == HF_TOMB) {
        f->pn = pnCounterCreate();
        f->pn->reset_hlc = h->reset_hlc;
        f->pn->reset_deployment = h->reset_deployment;
        if (f->tomb_hlc > 0) pnCounterOnReset(f->pn, f->tomb_hlc, f->tomb_deployment);
        f->kind = HF_PN;
        f->expire_at_ms = -1;
        f->ttl_hlc = 0;
        f->ttl_deployment = 0;
        h->u.dict->active_count++;
        created_pn_from_tomb = 1;
    } else if (f->kind == HF_STR) {
        aaPNCounter *pn = pnCounterCreate();
        if (!pnCounterInitFromString(pn, f->val, f->val_len, f->val_hlc, f->val_deployment, 1)) {
            pnCounterFree(pn);
            if (err_msg) *err_msg = "hash value is not a float";
            return 0;
        }
        pn->reset_hlc = h->reset_hlc;
        pn->reset_deployment = h->reset_deployment;
        if (f->tomb_hlc > 0) pnCounterOnReset(pn, f->tomb_hlc, f->tomb_deployment);
        saved_val = f->val;
        saved_val_len = f->val_len;
        f->val = NULL;
        f->val_len = 0;
        f->pn = pn;
        f->kind = HF_PN;
        promoted = 1;
    }

    crdtBuf pn_delta;
    crdtBufInit(&pn_delta);
    if (!pnCounterApplyFloatStr(f->pn, incr_str, incr_len, hlc, deployment_id, writer_epoch, replid_tag, &pn_delta, err_msg)) {
        crdtBufFree(&pn_delta);
        if (created_pn_from_tomb) {
            pnCounterFree(f->pn);
            f->pn = NULL;
            f->kind = HF_TOMB;
            f->expire_at_ms = prev_expire_at_ms;
            f->ttl_hlc = prev_ttl_hlc;
            f->ttl_deployment = prev_ttl_deployment;
            h->u.dict->active_count--;
            if (!field_existed && f->tomb_hlc == 0) hashDictDeleteField(h->u.dict, f);
        } else if (promoted) {
            pnCounterFree(f->pn);
            f->pn = NULL;
            f->kind = HF_STR;
            f->val = saved_val;
            f->val_len = saved_val_len;
        }
        return 0;
    }
    if (saved_val) crdt_free(saved_val);
    crdtMaxHlcUpdate(&f->val_hlc, &f->val_deployment, hlc, deployment_id);
    if (out_len) *out_len = pnCounterFormatValue(f->pn, out_buf, out_buf_sz);

    if (out_delta) {
        if (promoted) {
            crdtBuf pn_state;
            pnCounterEncodeState(f->pn, &pn_state);
            hashEncodeFieldPN(h, field, flen, HASH_DELTA_PN_STATE, &pn_state, out_delta);
            crdtBufFree(&pn_state);
        } else {
            hashEncodeFieldPN(h, field, flen, HASH_DELTA_PN_DELTA, &pn_delta, out_delta);
        }
    }
    crdtBufFree(&pn_delta);
    return 1;
}

int aaHashLocalExpire(aaHash *h,
                      const char *const *fields,
                      const size_t *flens,
                      size_t n,
                      int64_t abs_expire_ms,
                      unsigned cond_flags,
                      int64_t now_ms,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      int *out_results,
                      crdtBuf *out_delta) {
    if (!h || n == 0) return 0;
    if (!h->is_dict) {
        lpSweepExpired(h, now_ms);
        aaHashUpgradeToDict(h);
    }

    int changed = 0;
    size_t *mut_idxs = (size_t *)crdt_malloc(n * sizeof(size_t));
    int *mut_codes = (int *)crdt_malloc(n * sizeof(int));
    size_t nmut = 0;

    for (size_t i = 0; i < n; i++) {
        aaHashField *f = hashDictFindOrCreate(h->u.dict, fields[i], flens[i], 0);
        if (f) hashFieldLazyExpire(h, f, now_ms);
        if (!f || !hashFieldIsActive(h, f)) {
            out_results[i] = -2;
            continue;
        }
        if (abs_expire_ms == -1) {
            /* HPERSIST */
            if (f->expire_at_ms == -1) {
                out_results[i] = -1;
                continue;
            }
            f->expire_at_ms = -1;
            f->ttl_hlc = hlc;
            f->ttl_deployment = deployment_id;
            out_results[i] = 1;
            mut_idxs[nmut] = i;
            mut_codes[nmut] = 1;
            nmut++;
            changed++;
            continue;
        }

        /* Condition checks (NX/XX/GT/LT) */
        int ok = 1;
        if ((cond_flags & AA_HEXPIRE_NX) && f->expire_at_ms != -1) ok = 0;
        if ((cond_flags & AA_HEXPIRE_XX) && f->expire_at_ms == -1) ok = 0;
        if ((cond_flags & AA_HEXPIRE_GT) && (f->expire_at_ms == -1 || abs_expire_ms <= f->expire_at_ms)) ok = 0;
        if ((cond_flags & AA_HEXPIRE_LT) && (f->expire_at_ms != -1 && abs_expire_ms >= f->expire_at_ms)) ok = 0;
        if (!ok) {
            out_results[i] = 0;
            continue;
        }

        if (now_ms >= 0 && abs_expire_ms <= now_ms) {
            /* Immediate client-triggered expiry -> tombstone at (hlc, deployment_id) */
            f->kind = HF_TOMB;
            crdtMaxHlcUpdate(&f->tomb_hlc, &f->tomb_deployment, hlc, deployment_id);
            f->expire_at_ms = -1;
            f->ttl_hlc = 0;
            f->ttl_deployment = 0;
            crdt_free(f->val);
            f->val = NULL;
            f->val_len = 0;
            if (f->pn) { pnCounterFree(f->pn); f->pn = NULL; }
            h->u.dict->active_count--;
            out_results[i] = 2;
            mut_idxs[nmut] = i;
            mut_codes[nmut] = 2;
            nmut++;
            changed++;
        } else {
            f->expire_at_ms = abs_expire_ms;
            f->ttl_hlc = hlc;
            f->ttl_deployment = deployment_id;
            out_results[i] = 1;
            mut_idxs[nmut] = i;
            mut_codes[nmut] = 1;
            nmut++;
            changed++;
        }
    }

    if (nmut > 0 && out_delta) {
        /* Emit HASH_DELTA_TTL_PROMOTE carrying (val_hlc, val_deployment, val) for <= 10 KiB string fields
         * so concurrent HPERSIST / TTL-extension never suffers missing-key divergence against remote lazy expiry. */
        crdtBufInit(out_delta);
        crdtBufPutU8(out_delta, (uint8_t)(HASH_DELTA_TTL_PROMOTE | HASH_DELTA_V2_FLAG));
        crdtBufPutU64(out_delta, h->reset_hlc);
        crdtBufPutU16(out_delta, h->reset_deployment);
        crdtBufPutULEB128(out_delta, (uint64_t)nmut);
        for (size_t k = 0; k < nmut; k++) {
            size_t idx = mut_idxs[k];
            aaHashField *f = hashDictFindOrCreate(h->u.dict, fields[idx], flens[idx], 0);
            crdtBufPutLenBytes(out_delta, fields[idx], flens[idx]);
            crdtBufPutU8(out_delta, (uint8_t)mut_codes[k]); /* 2=immediate delete, 1=set/persist ttl */
            crdtBufPutI64(out_delta, (mut_codes[k] == 2) ? 0 : abs_expire_ms);
            if (mut_codes[k] == 1 && f && f->kind == HF_STR && f->val_len <= CRDT_HASH_TTL_PROMOTE_MAX_BYTES) {
                crdtBufPutU8(out_delta, 1); /* has_inline_val */
                crdtBufPutU64(out_delta, f->val_hlc);
                crdtBufPutU16(out_delta, f->val_deployment);
                crdtBufPutLenBytes(out_delta, f->val, f->val_len);
            } else {
                crdtBufPutU8(out_delta, 0);
            }
        }
    }
    crdt_free(mut_idxs);
    crdt_free(mut_codes);
    return changed;
}

int aaHashOnReset(aaHash *h, uint64_t reset_hlc, uint16_t reset_deployment) {
    if (!h || reset_hlc == 0) return 0;
    int changed = crdtMaxHlcUpdate(&h->reset_hlc, &h->reset_deployment, reset_hlc, reset_deployment);
    if (!h->is_dict) {
        /* If any element has val_hlc <= reset_hlc, upgrade to dict and prune cleanly */
        if (h->u.lp && h->u.lp->num_entries > 0) {
            crdtReader r;
            crdtReaderInit(&r, h->u.lp->buf, h->u.lp->used);
            lpParsedEntry e;
            int need = 0;
            while (lpReadNext(h, &r, h->u.lp->buf, &e)) {
                if (e.flags & LPF_TOMB) {
                    if (aaHlcCompare(e.tomb_hlc, e.tomb_deployment, h->reset_hlc, h->reset_deployment) <= 0) {
                        need = 1;
                        break;
                    }
                } else {
                    uint64_t eff_hlc = e.val_hlc;
                    uint16_t eff_orig = e.val_deployment;
                    if (aaHlcCompare(e.ttl_hlc, e.ttl_deployment, eff_hlc, eff_orig) > 0) {
                        eff_hlc = e.ttl_hlc;
                        eff_orig = e.ttl_deployment;
                    }
                    if (aaHlcCompare(eff_hlc, eff_orig, h->reset_hlc, h->reset_deployment) <= 0 ||
                        (e.ttl_hlc != 0 && aaHlcCompare(e.ttl_hlc, e.ttl_deployment, h->reset_hlc, h->reset_deployment) <= 0)) {
                        need = 1;
                        break;
                    }
                }
            }
            if (!need) return changed;
            aaHashUpgradeToDict(h);
        } else {
            return changed;
        }
    }

    aaHashDict *d = h->u.dict;
    for (size_t i = 0; i < d->num_buckets; i++) {
        for (aaHashField *f = d->buckets[i]; f; f = f->next) {
            if (f->kind == HF_STR) {
                uint64_t eff_hlc = 0; uint16_t eff_orig = 0;
                hashFieldEffectiveHlc(f, &eff_hlc, &eff_orig);
                if (aaHlcCompare(eff_hlc, eff_orig, h->reset_hlc, h->reset_deployment) <= 0) {
                    f->kind = HF_TOMB;
                    crdt_free(f->val);
                    f->val = NULL;
                    f->val_len = 0;
                    f->expire_at_ms = -1;
                    f->ttl_hlc = 0;
                    f->ttl_deployment = 0;
                    d->active_count--;
                    changed = 1;
                }
            } else if (f->kind == HF_PN) {
                changed |= pnCounterOnReset(f->pn, h->reset_hlc, h->reset_deployment);
                if (pnCounterIsEmptyAfterReset(f->pn)) {
                    pnCounterFree(f->pn);
                    f->pn = NULL;
                    f->kind = HF_TOMB;
                    f->expire_at_ms = -1;
                    d->active_count--;
                    changed = 1;
                }
            }
        }
    }
    return changed;
}
