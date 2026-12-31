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
