#include "crdt_orset.h"
#include "crdt_pncounter.h"

#include <stdio.h>

/* Legacy read-only v1 delta opcodes (no reset_deployment; REM omits dot epoch/replid_tag) */
#define ORSET_DELTA_ADD    1
#define ORSET_DELTA_REM    2
/* Canonical v2 delta opcodes (carry reset_deployment; REM_V2 carries full dot lineage) */
#define ORSET_DELTA_ADD_V2 3
#define ORSET_DELTA_REM_V2 4

#define ORSET_STATE_VERSION 2

/* crdtIntset sparse LEB128 tail entry types */
#define IS_REC_ADD  1
#define IS_REC_TOMB 2

#define CRDT_IS_MAX_DELTA_BYTES 8192

/* ========================== crdtIntset Helpers ============================ */

static uint8_t intsetValEnc(int64_t v) {
    if (v < INT32_MIN || v > INT32_MAX) return 8;
    if (v < INT16_MIN || v > INT16_MAX) return 4;
    return 2;
}

static size_t intsetPayloadBytes(uint32_t enc, uint32_t cap) {
    return (size_t)enc * (size_t)cap;
}

static uint8_t *intsetDeltaPtr(crdtIntset *is) {
    return is->data + intsetPayloadBytes(is->encoding, is->cap);
}

static const uint8_t *intsetDeltaPtrConst(const crdtIntset *is) {
    return is->data + intsetPayloadBytes(is->encoding, is->cap);
}

static int64_t intsetGetAt(const crdtIntset *is, uint32_t pos) {
    const uint8_t *p = is->data + (size_t)pos * is->encoding;
    if (is->encoding == 2) {
        int16_t v;
        memcpy(&v, p, sizeof(v));
        return v;
    } else if (is->encoding == 4) {
        int32_t v;
        memcpy(&v, p, sizeof(v));
        return v;
    } else {
        int64_t v;
        memcpy(&v, p, sizeof(v));
        return v;
    }
}

static void intsetSetAt(crdtIntset *is, uint32_t pos, int64_t v) {
    uint8_t *p = is->data + (size_t)pos * is->encoding;
    if (is->encoding == 2) {
        int16_t v16 = (int16_t)v;
        memcpy(p, &v16, sizeof(v16));
    } else if (is->encoding == 4) {
        int32_t v32 = (int32_t)v;
        memcpy(p, &v32, sizeof(v32));
    } else {
        memcpy(p, &v, sizeof(v));
    }
}

static int intsetSearch(const crdtIntset *is, int64_t val, uint32_t *pos) {
    int min = 0, max = (int)is->length - 1, mid = -1;
    int64_t cur = -1;
    if (is->length == 0) {
        if (pos) *pos = 0;
        return 0;
    }
    if (val > intsetGetAt(is, (uint32_t)max)) {
        if (pos) *pos = is->length;
        return 0;
    }
    if (val < intsetGetAt(is, 0)) {
        if (pos) *pos = 0;
        return 0;
    }
    while (max >= min) {
        mid = ((unsigned int)min + (unsigned int)max) >> 1;
        cur = intsetGetAt(is, (uint32_t)mid);
        if (val > cur) min = mid + 1;
        else if (val < cur) max = mid - 1;
        else break;
    }
    if (val == cur) {
        if (pos) *pos = (uint32_t)mid;
        return 1;
    }
    if (pos) *pos = (uint32_t)min;
    return 0;
}

static crdtIntset *intsetAlloc(uint32_t enc, uint32_t cap, uint32_t delta_cap) {
    size_t sz = sizeof(crdtIntset) + intsetPayloadBytes(enc, cap) + delta_cap;
    crdtIntset *is = (crdtIntset *)crdt_malloc(sz);
    if (!is) return NULL;
    is->encoding = enc;
    is->length = 0;
    is->cap = cap;
    is->delta_len = 0;
    is->delta_cap = delta_cap;
    return is;
}

static crdtIntset *intsetResize(crdtIntset *is, uint32_t new_enc, uint32_t new_cap, uint32_t new_delta_cap) {
    uint32_t old_enc = is->encoding;
    uint32_t old_len = is->length;
    uint32_t old_dlen = is->delta_len;
    if (new_delta_cap < old_dlen) new_delta_cap = old_dlen;
    crdtIntset *nis = intsetAlloc(new_enc, new_cap, new_delta_cap);
    if (!nis) return NULL;
    nis->length = old_len;
    for (uint32_t i = 0; i < old_len; i++) {
        intsetSetAt(nis, i, intsetGetAt(is, i));
    }
    if (old_dlen > 0) {
        memcpy(intsetDeltaPtr(nis), intsetDeltaPtrConst(is), old_dlen);
        nis->delta_len = old_dlen;
    }
    (void)old_enc;
    crdt_free(is);
    return nis;
}

static crdtIntset *intsetInsertVal(crdtIntset *is, int64_t val, int *inserted) {
    uint8_t needed = intsetValEnc(val);
    uint32_t target_enc = (needed > is->encoding) ? needed : is->encoding;
    uint32_t pos = 0;
    if (intsetSearch(is, val, &pos)) {
        if (inserted) *inserted = 0;
        return is;
    }
    if (target_enc > is->encoding || is->length + 1 > is->cap) {
        uint32_t new_cap = is->cap;
        if (is->length + 1 > new_cap) {
            new_cap = is->cap ? is->cap * 2 : 8;
            if (new_cap < is->length + 1) new_cap = is->length + 1;
            if (new_cap > CRDT_INTSET_MAX_ELEMS) new_cap = CRDT_INTSET_MAX_ELEMS;
        }
        is = intsetResize(is, target_enc, new_cap, is->delta_cap);
        if (!is) return NULL;
        intsetSearch(is, val, &pos);
    }
    uint8_t *base = is->data;
    if (pos < is->length) {
        memmove(base + (size_t)(pos + 1) * is->encoding,
                base + (size_t)pos * is->encoding,
                (size_t)(is->length - pos) * is->encoding);
    }
    intsetSetAt(is, pos, val);
    is->length++;
    if (inserted) *inserted = 1;
    return is;
}

static void intsetRemoveVal(crdtIntset *is, int64_t val, int *removed) {
    uint32_t pos = 0;
    if (!intsetSearch(is, val, &pos)) {
        if (removed) *removed = 0;
        return;
    }
    if (pos + 1 < is->length) {
        uint8_t *base = is->data;
        memmove(base + (size_t)pos * is->encoding,
                base + (size_t)(pos + 1) * is->encoding,
                (size_t)(is->length - pos - 1) * is->encoding);
    }
    is->length--;
    if (removed) *removed = 1;
}

/* Sparse LEB128 dot record representation */
typedef struct isDotRec {
    uint8_t kind; /* IS_REC_ADD or IS_REC_TOMB */
    int64_t val;
    uint64_t dot_hlc;
    uint16_t dot_deployment;
    uint64_t dot_epoch;
    uint64_t dot_replid_tag;
    uint64_t del_hlc;
    uint16_t del_deployment;
    uint64_t del_epoch;
    uint64_t del_replid_tag;
} isDotRec;

static size_t intsetReadDeltas(const aaORSet *s, isDotRec **out_recs) {
    const crdtIntset *is = s->u.is;
    if (!is || is->delta_len == 0) {
        *out_recs = NULL;
        return 0;
    }
    crdtReader r;
    crdtReaderInit(&r, intsetDeltaPtrConst(is), is->delta_len);
    size_t cap = 16, cnt = 0;
    isDotRec *recs = (isDotRec *)crdt_malloc(cap * sizeof(isDotRec));
    while (r.p < r.end) {
        uint8_t kind = 0;
        int64_t val = 0;
        uint64_t pos_u = 0;
        int64_t dhlc_s = 0;
        uint64_t orig = 0, depoch = 0, dtag = 0;
        int64_t del_s = 0;
        uint64_t del_orig = 0, del_epoch = 0, del_tag = 0;
        if (!crdtReadU8(&r, &kind)) break;
        if (kind == IS_REC_ADD) {
            if (!crdtReadULEB128(&r, &pos_u) || pos_u >= is->length) break;
            val = intsetGetAt(is, (uint32_t)pos_u);
        } else {
            if (!crdtReadSLEB128(&r, &val)) break;
        }
        if (!crdtReadSLEB128(&r, &dhlc_s) ||
            !crdtReadULEB128(&r, &orig) ||
            !crdtReadULEB128(&r, &depoch) ||
            !crdtReadULEB128(&r, &dtag)) {
            break;
        }
        if (kind == IS_REC_TOMB) {
            if (!crdtReadSLEB128(&r, &del_s) ||
                !crdtReadULEB128(&r, &del_orig) ||
                !crdtReadULEB128(&r, &del_epoch) ||
                !crdtReadULEB128(&r, &del_tag)) {
                break;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            recs = (isDotRec *)crdt_realloc(recs, cap * sizeof(isDotRec));
        }
        recs[cnt].kind = kind;
        recs[cnt].val = val;
        recs[cnt].dot_hlc = crdtHlcApplyDelta(s->base_hlc, dhlc_s);
        recs[cnt].dot_deployment = (uint16_t)orig;
        recs[cnt].dot_epoch = depoch;
        recs[cnt].dot_replid_tag = dtag;
        recs[cnt].del_hlc = (kind == IS_REC_TOMB) ? crdtHlcApplyDelta(s->base_hlc, del_s) : 0;
        recs[cnt].del_deployment = (kind == IS_REC_TOMB) ? (uint16_t)del_orig : 0;
        recs[cnt].del_epoch = (kind == IS_REC_TOMB) ? del_epoch : 0;
        recs[cnt].del_replid_tag = (kind == IS_REC_TOMB) ? del_tag : 0;
        cnt++;
    }
    *out_recs = recs;
    return cnt;
}

static int intsetWriteDeltas(aaORSet *s, const isDotRec *recs, size_t cnt) {
    crdtBuf b;
    crdtBufInit(&b);
    for (size_t i = 0; i < cnt; i++) {
        if (recs[i].kind == IS_REC_ADD) {
            uint32_t pos = 0;
            if (!intsetSearch(s->u.is, recs[i].val, &pos)) continue;
            crdtBufPutU8(&b, recs[i].kind);
            crdtBufPutULEB128(&b, pos);
        } else {
            crdtBufPutU8(&b, recs[i].kind);
            crdtBufPutSLEB128(&b, recs[i].val);
        }
        crdtBufPutSLEB128(&b, crdtHlcDelta(recs[i].dot_hlc, s->base_hlc));
        crdtBufPutULEB128(&b, recs[i].dot_deployment);
        crdtBufPutULEB128(&b, recs[i].dot_epoch);
        crdtBufPutULEB128(&b, recs[i].dot_replid_tag);
        if (recs[i].kind == IS_REC_TOMB) {
            crdtBufPutSLEB128(&b, crdtHlcDelta(recs[i].del_hlc, s->base_hlc));
            crdtBufPutULEB128(&b, recs[i].del_deployment);
            crdtBufPutULEB128(&b, recs[i].del_epoch);
            crdtBufPutULEB128(&b, recs[i].del_replid_tag);
        }
    }
    crdtIntset *is = s->u.is;
    if (b.len > is->delta_cap) {
        uint32_t new_dcap = (uint32_t)(b.len < 64 ? 64 : b.len);
        is = intsetResize(is, is->encoding, is->cap, new_dcap);
        if (!is) {
            crdtBufFree(&b);
            return 0;
        }
        s->u.is = is;
    }
    if (b.len > 0) memcpy(intsetDeltaPtr(is), b.data, b.len);
    is->delta_len = (uint32_t)b.len;
    crdtBufFree(&b);
    return 1;
}

/* Format int64 to decimal string */
static size_t int64ToStr(int64_t v, char *buf) {
    int len = snprintf(buf, 32, "%lld", (long long)v);
    return len > 0 ? (size_t)len : 0;
}

/* =========================== aaORHash Helpers ============================= */

static aaORHash *orHashCreate(size_t nbuckets) {
    aaORHash *ht = (aaORHash *)crdt_calloc(1, sizeof(aaORHash));
    ht->num_buckets = nbuckets ? nbuckets : 16;
    ht->buckets = (aaORHashEntry **)crdt_calloc(ht->num_buckets, sizeof(aaORHashEntry *));
    return ht;
}

static void orHashFree(aaORHash *ht) {
    if (!ht) return;
    for (size_t i = 0; i < ht->num_buckets; i++) {
        aaORHashEntry *e = ht->buckets[i];
        while (e) {
            aaORHashEntry *nx = e->next;
            crdt_free(e->member);
            crdt_free(e->dots);
            crdt_free(e->tombs);
            crdt_free(e);
            e = nx;
        }
    }
    crdt_free(ht->buckets);
    crdt_free(ht);
}

static void orHashRehashIfNeeded(aaORHash *ht) {
    if (ht->total_entries < ht->num_buckets * 2) return;
    size_t ncap = ht->num_buckets * 2;
    aaORHashEntry **nb = (aaORHashEntry **)crdt_calloc(ncap, sizeof(aaORHashEntry *));
    if (!nb) return;
    for (size_t i = 0; i < ht->num_buckets; i++) {
        aaORHashEntry *e = ht->buckets[i];
        while (e) {
            aaORHashEntry *nx = e->next;
            size_t idx = (size_t)(e->hash & (ncap - 1));
            e->next = nb[idx];
            nb[idx] = e;
            e = nx;
        }
    }
    crdt_free(ht->buckets);
    ht->buckets = nb;
    ht->num_buckets = ncap;
}

static aaORHashEntry *orHashFindOrCreate(aaORHash *ht, const char *mem, size_t len, int create) {
    uint64_t h = crdtHashBytes(mem, len);
    size_t idx = (size_t)(h & (ht->num_buckets - 1));
    for (aaORHashEntry *e = ht->buckets[idx]; e; e = e->next) {
        if (e->hash == h && e->len == len && (len == 0 || memcmp(e->member, mem, len) == 0)) {
            return e;
        }
    }
    if (!create) return NULL;
    orHashRehashIfNeeded(ht);
    idx = (size_t)(h & (ht->num_buckets - 1));
    aaORHashEntry *e = (aaORHashEntry *)crdt_calloc(1, sizeof(aaORHashEntry));
    e->member = crdt_strdup_n(mem, len);
    e->len = len;
    e->hash = h;
    e->next = ht->buckets[idx];
    ht->buckets[idx] = e;
    ht->total_entries++;
    return e;
}

static int orEntryHasTomb(const aaORHashEntry *e,
                          uint64_t hlc,
                          uint16_t orig,
                          uint64_t epoch,
                          uint64_t tag) {
    for (uint32_t i = 0; i < e->num_tombs; i++) {
        if (e->tombs[i].dot_hlc == hlc &&
            e->tombs[i].dot_deployment == orig &&
            e->tombs[i].dot_epoch == epoch &&
            e->tombs[i].dot_replid_tag == tag) {
            return 1;
        }
    }
    return 0;
}

static int orEntryHasDot(const aaORHashEntry *e,
                         uint64_t hlc,
                         uint16_t orig,
                         uint64_t epoch,
                         uint64_t tag) {
    for (uint32_t i = 0; i < e->num_dots; i++) {
        if (e->dots[i].hlc == hlc &&
            e->dots[i].deployment_id == orig &&
            e->dots[i].writer_epoch == epoch &&
            e->dots[i].replid_tag == tag) {
            return 1;
        }
    }
    return 0;
}

static void orEntryAddTomb(aaORHashEntry *e,
                           uint64_t dot_hlc,
                           uint16_t dot_orig,
                           uint64_t dot_epoch,
                           uint64_t dot_tag,
                           uint64_t del_hlc,
                           uint16_t del_orig,
                           uint64_t del_epoch,
                           uint64_t del_tag) {
    for (uint32_t i = 0; i < e->num_tombs; i++) {
        if (e->tombs[i].dot_hlc == dot_hlc &&
            e->tombs[i].dot_deployment == dot_orig &&
            e->tombs[i].dot_epoch == dot_epoch &&
            e->tombs[i].dot_replid_tag == dot_tag) {
            if (aaHlcCompare(del_hlc, del_orig, e->tombs[i].del_hlc, e->tombs[i].del_deployment) > 0) {
                e->tombs[i].del_hlc = del_hlc;
                e->tombs[i].del_deployment = del_orig;
                e->tombs[i].del_epoch = del_epoch;
                e->tombs[i].del_replid_tag = del_tag;
            }
            return;
        }
    }
    if (e->num_tombs == e->cap_tombs) {
        uint32_t ncap = e->cap_tombs ? (e->cap_tombs * 2U) : 2U;
        e->tombs = (aaORTombDot *)crdt_realloc(e->tombs, (size_t)ncap * sizeof(aaORTombDot));
        e->cap_tombs = ncap;
    }
    e->tombs[e->num_tombs++] = (aaORTombDot){
        dot_hlc, dot_orig, dot_epoch, dot_tag,
        del_hlc, del_orig, del_epoch, del_tag
    };
}

static int orEntryAddDot(aaORHash *ht,
                         aaORHashEntry *e,
                         uint64_t hlc,
                         uint16_t orig,
                         uint64_t epoch,
                         uint64_t tag) {
    if (orEntryHasTomb(e, hlc, orig, epoch, tag) || orEntryHasDot(e, hlc, orig, epoch, tag)) return 0;
    uint32_t was_empty = (e->num_dots == 0);
    if (e->num_dots == e->cap_dots) {
        uint32_t ncap = e->cap_dots ? (e->cap_dots * 2U) : 2U;
        e->dots = (aaORDot *)crdt_realloc(e->dots, (size_t)ncap * sizeof(aaORDot));
        e->cap_dots = ncap;
    }
    e->dots[e->num_dots++] = (aaORDot){hlc, orig, epoch, tag};
    if (was_empty) ht->active_count++;
    return 1;
}

static int orEntryRemoveDot(aaORHash *ht,
                            aaORHashEntry *e,
                            uint64_t dot_hlc,
                            uint16_t dot_orig,
                            uint64_t dot_epoch,
                            uint64_t dot_tag,
                            uint64_t del_hlc,
                            uint16_t del_orig,
                            uint64_t del_epoch,
                            uint64_t del_tag) {
    int changed = 0;
    uint32_t old_dots = e->num_dots;
    for (uint32_t i = 0; i < e->num_dots; i++) {
        if (e->dots[i].hlc == dot_hlc &&
            e->dots[i].deployment_id == dot_orig &&
            e->dots[i].writer_epoch == dot_epoch &&
            e->dots[i].replid_tag == dot_tag) {
            e->dots[i] = e->dots[--e->num_dots];
            changed = 1;
            break;
        }
    }
    if (old_dots > 0 && e->num_dots == 0) ht->active_count--;
    if (!orEntryHasTomb(e, dot_hlc, dot_orig, dot_epoch, dot_tag)) {
        orEntryAddTomb(e, dot_hlc, dot_orig, dot_epoch, dot_tag, del_hlc, del_orig, del_epoch, del_tag);
        changed = 1;
    }
    return changed;
}

/* Remove all dots matching (dot_hlc, dot_orig) when an ORSET_DELTA_REM arrives without dot epoch/tag. */
static int orEntryRemoveDotByHlcOrig(aaORHash *ht,
                                     aaORHashEntry *e,
                                     uint64_t dot_hlc,
                                     uint16_t dot_orig,
                                     uint64_t del_hlc,
                                     uint16_t del_orig,
                                     uint64_t del_epoch,
                                     uint64_t del_tag) {
    int changed = 0;
    int matched = 0;
    uint32_t old_dots = e->num_dots;
    uint32_t i = 0;
    while (i < e->num_dots) {
        if (e->dots[i].hlc == dot_hlc && e->dots[i].deployment_id == dot_orig) {
            uint64_t de = e->dots[i].writer_epoch;
            uint64_t dt = e->dots[i].replid_tag;
            e->dots[i] = e->dots[--e->num_dots];
            orEntryAddTomb(e, dot_hlc, dot_orig, de, dt, del_hlc, del_orig, del_epoch, del_tag);
            changed = 1;
            matched = 1;
            continue;
        }
        i++;
    }
    if (old_dots > 0 && e->num_dots == 0) ht->active_count--;
    if (!matched && !orEntryHasTomb(e, dot_hlc, dot_orig, 0, 0)) {
        orEntryAddTomb(e, dot_hlc, dot_orig, 0, 0, del_hlc, del_orig, del_epoch, del_tag);
        changed = 1;
    }
    return changed;
}

/* Convert crdtIntset -> aaORHash preserving every active dot and tombstone dot */
static int orSetUpgradeToHash(aaORSet *s) {
    if (s->is_hash) return 1;
    crdtIntset *is = s->u.is;
    size_t nbuckets = 16;
    while (nbuckets < (is ? is->length * 2 : 16)) nbuckets *= 2;
    aaORHash *ht = orHashCreate(nbuckets);

    isDotRec *recs = NULL;
    size_t nrecs = intsetReadDeltas(s, &recs);

    /* First populate tombstones & explicit ADD dots */
    for (size_t i = 0; i < nrecs; i++) {
        char buf[32];
        size_t mlen = int64ToStr(recs[i].val, buf);
        aaORHashEntry *e = orHashFindOrCreate(ht, buf, mlen, 1);
        if (recs[i].kind == IS_REC_ADD) {
            orEntryAddDot(ht, e, recs[i].dot_hlc, recs[i].dot_deployment,
                          recs[i].dot_epoch, recs[i].dot_replid_tag);
        } else {
            orEntryAddTomb(e, recs[i].dot_hlc, recs[i].dot_deployment,
                           recs[i].dot_epoch, recs[i].dot_replid_tag,
                           recs[i].del_hlc, recs[i].del_deployment,
                           recs[i].del_epoch, recs[i].del_replid_tag);
        }
    }
    /* For every active int in contents[] that had no explicit ADD dot, assign container base dot */
    if (is) {
        for (uint32_t i = 0; i < is->length; i++) {
            int64_t v = intsetGetAt(is, i);
            char buf[32];
            size_t mlen = int64ToStr(v, buf);
            aaORHashEntry *e = orHashFindOrCreate(ht, buf, mlen, 1);
            if (e->num_dots == 0) {
                orEntryAddDot(ht, e, s->base_hlc, s->base_deployment, s->base_epoch, s->base_replid_tag);
            }
        }
    }
    crdt_free(recs);
    crdt_free(is);
    s->is_hash = 1;
    s->u.ht = ht;
    return 1;
}

/* =========================== Unified OR-Set API =========================== */

aaORSet *orSetCreate(void) {
    aaORSet *s = (aaORSet *)crdt_calloc(1, sizeof(aaORSet));
    s->is_hash = 0;
    s->u.is = intsetAlloc(2, 0, 0);
    return s;
}

aaORSet *orSetClone(const aaORSet *src) {
    if (!src) return NULL;
    crdtBuf b;
    if (!orSetEncodeState(src, &b)) return NULL;
    aaORSet *copy = orSetDecodeState((const char *)b.data, b.len);
    crdtBufFree(&b);
    return copy;
}

void orSetFree(aaORSet *s) {
    if (!s) return;
    if (s->is_hash) orHashFree(s->u.ht);
    else crdt_free(s->u.is);
    crdt_free(s);
}

size_t orSetMemUsage(const aaORSet *s) {
    if (!s) return 0;
    size_t mem = crdt_usable((void *)s, sizeof(*s));
    if (!s->is_hash) {
        if (s->u.is) {
            size_t raw = sizeof(crdtIntset) + intsetPayloadBytes(s->u.is->encoding, s->u.is->cap) + s->u.is->delta_cap;
            mem += crdt_usable(s->u.is, raw);
        }
    } else if (s->u.ht) {
        aaORHash *ht = s->u.ht;
        mem += crdt_usable(ht, sizeof(*ht));
        mem += crdt_usable(ht->buckets, ht->num_buckets * sizeof(aaORHashEntry *));
        for (size_t i = 0; i < ht->num_buckets; i++) {
            for (aaORHashEntry *e = ht->buckets[i]; e; e = e->next) {
                mem += crdt_usable(e, sizeof(*e));
                mem += crdt_usable(e->member, e->len + 1);
                if (e->dots) mem += crdt_usable(e->dots, e->cap_dots * sizeof(aaORDot));
                if (e->tombs) mem += crdt_usable(e->tombs, e->cap_tombs * sizeof(aaORTombDot));
            }
        }
    }
    return mem;
}

size_t orSetCard(const aaORSet *s) {
    if (!s) return 0;
    if (!s->is_hash) return s->u.is ? s->u.is->length : 0;
    return s->u.ht ? s->u.ht->active_count : 0;
}

int orSetIsLogicallyEmpty(const aaORSet *s) {
    return orSetCard(s) == 0;
}

int orSetHasPendingTombstones(const aaORSet *s) {
    if (!s) return 0;
    if (!s->is_hash) {
        if (!s->u.is || s->u.is->delta_len == 0) return 0;
        isDotRec *recs = NULL;
        size_t n = intsetReadDeltas(s, &recs);
        int has = 0;
        for (size_t i = 0; i < n; i++) {
            if (recs[i].kind == IS_REC_TOMB) { has = 1; break; }
        }
        crdt_free(recs);
        return has;
    } else if (s->u.ht) {
        for (size_t i = 0; i < s->u.ht->num_buckets; i++) {
            for (aaORHashEntry *e = s->u.ht->buckets[i]; e; e = e->next) {
                if (e->num_tombs > 0) return 1;
            }
        }
    }
    return 0;
}

int orSetIsMember(const aaORSet *s, const char *mem, size_t len) {
    if (!s) return 0;
    if (!s->is_hash) {
        int64_t iv = 0;
        if (!pnParseInt64(mem, len, &iv)) return 0;
        return s->u.is ? intsetSearch(s->u.is, iv, NULL) : 0;
    }
    aaORHashEntry *e = orHashFindOrCreate(s->u.ht, mem, len, 0);
    return (e && e->num_dots > 0) ? 1 : 0;
}

size_t orSetMembers(const aaORSet *s, aaORMemberSlice **out_list) {
    *out_list = NULL;
    size_t card = orSetCard(s);
    if (card == 0) return 0;
    aaORMemberSlice *list = (aaORMemberSlice *)crdt_malloc(card * sizeof(aaORMemberSlice));
    size_t idx = 0;
    if (!s->is_hash) {
        for (uint32_t i = 0; i < s->u.is->length; i++) {
            char buf[32];
            size_t len = int64ToStr(intsetGetAt(s->u.is, i), buf);
            list[idx].ptr = crdt_strdup_n(buf, len);
            list[idx].len = len;
            idx++;
        }
    } else {
        for (size_t i = 0; i < s->u.ht->num_buckets; i++) {
            for (aaORHashEntry *e = s->u.ht->buckets[i]; e; e = e->next) {
                if (e->num_dots > 0) {
                    list[idx].ptr = crdt_strdup_n(e->member, e->len);
                    list[idx].len = e->len;
                    idx++;
                }
            }
        }
    }
    *out_list = list;
    return idx;
}

void orSetFreeMembersList(aaORMemberSlice *list, size_t count) {
    if (!list) return;
    for (size_t i = 0; i < count; i++) crdt_free(list[i].ptr);
    crdt_free(list);
}

/* Helper: apply a single (member, dot_hlc, dot_deployment, epoch, tag) ADD on crdtIntset or upgrade. */
static int intsetApplyAddDot(aaORSet *s,
                             int64_t val,
                             uint64_t hlc,
                             uint16_t orig,
                             uint64_t epoch,
                             uint64_t tag,
                             int replace_existing,
                             int *newly_active) {
    crdtIntset *is = s->u.is;
    int was_empty_container = (is->length == 0 && is->delta_len == 0 && s->base_hlc == 0);
    if (was_empty_container) {
        s->base_hlc = hlc;
        s->base_deployment = orig;
        s->base_epoch = epoch;
        s->base_replid_tag = tag;
    }

    isDotRec *recs = NULL;
    size_t nrecs = intsetReadDeltas(s, &recs);

    /* Check tombstone */
    for (size_t i = 0; i < nrecs; i++) {
        if (recs[i].kind == IS_REC_TOMB && recs[i].val == val &&
            recs[i].dot_hlc == hlc && recs[i].dot_deployment == orig &&
            recs[i].dot_epoch == epoch && recs[i].dot_replid_tag == tag) {
            crdt_free(recs);
            if (newly_active) *newly_active = 0;
            return 0;
        }
    }

    int present = intsetSearch(is, val, NULL);
    int has_explicit_add = 0;
    int dot_already = (present && s->base_hlc == hlc && s->base_deployment == orig &&
                       s->base_epoch == epoch && s->base_replid_tag == tag);
    for (size_t i = 0; i < nrecs; i++) {
        if (recs[i].kind == IS_REC_ADD && recs[i].val == val) {
            has_explicit_add = 1;
            if (recs[i].dot_hlc == hlc && recs[i].dot_deployment == orig &&
                recs[i].dot_epoch == epoch && recs[i].dot_replid_tag == tag) {
                dot_already = 1;
            }
        }
    }

    if (dot_already && !replace_existing) {
        crdt_free(recs);
        if (newly_active) *newly_active = 0;
        return 0;
    }

    /* If we match container base dot (bulk SADD!), zero delta records needed! */
    int inserted = 0;
    if (hlc == s->base_hlc && orig == s->base_deployment &&
        epoch == s->base_epoch && tag == s->base_replid_tag && !has_explicit_add) {
        s->u.is = intsetInsertVal(is, val, &inserted);
        crdt_free(recs);
        if (newly_active) *newly_active = inserted;
        return inserted;
    }

    /* Check if sparse tail would exceed limits or upgrade needed */
    size_t extra_delta_bytes = (present && !has_explicit_add && s->base_hlc != 0) ? 96U : 48U;
    if (s->u.is->length + (!present ? 1U : 0U) > CRDT_INTSET_MAX_ELEMS ||
        s->u.is->delta_len + extra_delta_bytes > CRDT_IS_MAX_DELTA_BYTES) {
        crdt_free(recs);
        orSetUpgradeToHash(s);
        char buf[32];
        size_t mlen = int64ToStr(val, buf);
        aaORHashEntry *e = orHashFindOrCreate(s->u.ht, buf, mlen, 1);
        uint32_t was_active = (e->num_dots > 0);
        int added = orEntryAddDot(s->u.ht, e, hlc, orig, epoch, tag);
        if (newly_active) *newly_active = (!was_active && e->num_dots > 0) ? 1 : 0;
        return added;
    }

    s->u.is = intsetInsertVal(is, val, &inserted);
    int need_materialize_base = (present && !has_explicit_add && s->base_hlc != 0 &&
                                 (hlc != s->base_hlc || orig != s->base_deployment ||
                                  epoch != s->base_epoch || tag != s->base_replid_tag));
    if (replace_existing) {
        (void)replace_existing;
    }
    if (need_materialize_base) {
        recs = (isDotRec *)crdt_realloc(recs, (nrecs + 2) * sizeof(isDotRec));
        recs[nrecs++] = (isDotRec){IS_REC_ADD, val, s->base_hlc, s->base_deployment,
                                   s->base_epoch, s->base_replid_tag, 0, 0, 0, 0};
        recs[nrecs++] = (isDotRec){IS_REC_ADD, val, hlc, orig, epoch, tag, 0, 0, 0, 0};
    } else {
        recs = (isDotRec *)crdt_realloc(recs, (nrecs + 1) * sizeof(isDotRec));
        recs[nrecs++] = (isDotRec){IS_REC_ADD, val, hlc, orig, epoch, tag, 0, 0, 0, 0};
    }
    intsetWriteDeltas(s, recs, nrecs);
    crdt_free(recs);
    if (newly_active) *newly_active = inserted;
    return 1;
}

static void encodeAddDelta(const aaORSet *s,
                           const char *const *members,
                           const size_t *lens,
                           size_t n,
                           crdtBuf *out) {
    crdtBufInit(out);
    crdtBufPutU8(out, ORSET_DELTA_ADD_V2);
    crdtBufPutU64(out, s->reset_hlc);
    crdtBufPutU16(out, s->reset_deployment);
    crdtBufPutULEB128(out, (uint64_t)n);
    for (size_t i = 0; i < n; i++) {
        crdtBufPutLenBytes(out, members[i], lens[i]);
    }
}

int orSetLocalAdd(aaORSet *s,
                  const char *const *members,
                  const size_t *lens,
                  size_t n,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  crdtBuf *out_delta) {
    if (n == 0) return 0;

    /* If currently intset, check if all incoming members are integers & fit <= 512 */
    if (!s->is_hash) {
        int all_ints = 1;
        for (size_t i = 0; i < n; i++) {
            int64_t tmp = 0;
            if (!pnParseInt64(members[i], lens[i], &tmp)) {
                all_ints = 0;
                break;
            }
        }
        if (!all_ints || s->u.is->length + n > CRDT_INTSET_MAX_ELEMS) {
            orSetUpgradeToHash(s);
        }
    }

    /* Pre-size crdtIntset exact capacity for empty bulk SADD to keep jemalloc compact! */
    if (!s->is_hash && s->u.is->length == 0 && s->u.is->delta_len == 0 && s->base_hlc == 0) {
        uint32_t max_enc = 2;
        for (size_t i = 0; i < n; i++) {
            int64_t v = 0;
            pnParseInt64(members[i], lens[i], &v);
            uint8_t e = intsetValEnc(v);
            if (e > max_enc) max_enc = e;
        }
        s->u.is = intsetResize(s->u.is, max_enc, (uint32_t)n, 0);
    }

    int newly_added = 0;
    for (size_t i = 0; i < n; i++) {
        if (!s->is_hash) {
            int64_t v = 0;
            pnParseInt64(members[i], lens[i], &v);
            int na = 0;
            intsetApplyAddDot(s, v, hlc, deployment_id, writer_epoch, replid_tag, 0, &na);
            newly_added += na;
        } else {
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, members[i], lens[i], 1);
            int was_active = (e->num_dots > 0);
            orEntryAddDot(s->u.ht, e, hlc, deployment_id, writer_epoch, replid_tag);
            if (!was_active && e->num_dots > 0) newly_added++;
        }
    }
    if (out_delta) encodeAddDelta(s, members, lens, n, out_delta);
    return newly_added;
}

typedef struct remObservedItem {
    const char *mem;
    size_t len;
    aaORDot *dots;
    size_t ndots;
} remObservedItem;

static void encodeRemDelta(const aaORSet *s, const remObservedItem *items, size_t nitems, crdtBuf *out) {
    crdtBufInit(out);
    crdtBufPutU8(out, ORSET_DELTA_REM_V2);
    crdtBufPutU64(out, s->reset_hlc);
    crdtBufPutU16(out, s->reset_deployment);
    crdtBufPutULEB128(out, (uint64_t)nitems);
    for (size_t i = 0; i < nitems; i++) {
        crdtBufPutLenBytes(out, items[i].mem, items[i].len);
        crdtBufPutULEB128(out, (uint64_t)items[i].ndots);
        for (size_t d = 0; d < items[i].ndots; d++) {
            crdtBufPutU64(out, items[i].dots[d].hlc);
            crdtBufPutU16(out, items[i].dots[d].deployment_id);
            crdtBufPutU64(out, items[i].dots[d].writer_epoch);
            crdtBufPutU64(out, items[i].dots[d].replid_tag);
        }
    }
}

int orSetLocalRem(aaORSet *s,
                  const char *const *members,
                  const size_t *lens,
                  size_t n,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  crdtBuf *out_delta) {
    if (!s || n == 0) return 0;

    remObservedItem *obs = (remObservedItem *)crdt_calloc(n, sizeof(remObservedItem));
    size_t nobs = 0;
    int removed_count = 0;

    if (!s->is_hash) {
        isDotRec *recs = NULL;
        size_t nrecs = intsetReadDeltas(s, &recs);
        for (size_t i = 0; i < n; i++) {
            int64_t iv = 0;
            if (!pnParseInt64(members[i], lens[i], &iv)) continue;
            if (!intsetSearch(s->u.is, iv, NULL)) continue;

            aaORDot *dots = NULL;
            size_t ndots = 0, cap_d = 0;
            size_t w = 0;
            int found_explicit = 0;
            for (size_t r = 0; r < nrecs; r++) {
                if (recs[r].kind == IS_REC_ADD && recs[r].val == iv) {
                    found_explicit = 1;
                    if (ndots == cap_d) {
                        cap_d = cap_d ? cap_d * 2 : 2;
                        dots = (aaORDot *)crdt_realloc(dots, cap_d * sizeof(aaORDot));
                    }
                    dots[ndots++] = (aaORDot){recs[r].dot_hlc, recs[r].dot_deployment,
                                              recs[r].dot_epoch, recs[r].dot_replid_tag};
                    continue; /* Drop ADD rec */
                }
                recs[w++] = recs[r];
            }
            nrecs = w;
            if (!found_explicit) {
                dots = (aaORDot *)crdt_malloc(sizeof(aaORDot));
                dots[0] = (aaORDot){s->base_hlc, s->base_deployment, s->base_epoch, s->base_replid_tag};
                ndots = 1;
            }
            int dummy = 0;
            intsetRemoveVal(s->u.is, iv, &dummy);
            recs = (isDotRec *)crdt_realloc(recs, (nrecs + ndots) * sizeof(isDotRec));
            for (size_t d = 0; d < ndots; d++) {
                recs[nrecs++] = (isDotRec){
                    IS_REC_TOMB, iv,
                    dots[d].hlc, dots[d].deployment_id, dots[d].writer_epoch, dots[d].replid_tag,
                    hlc, deployment_id, writer_epoch, replid_tag
                };
            }
            obs[nobs++] = (remObservedItem){members[i], lens[i], dots, ndots};
            removed_count++;
        }
        if (removed_count > 0) {
            if (s->u.is->delta_len + nobs * 48 > CRDT_IS_MAX_DELTA_BYTES) {
                intsetWriteDeltas(s, recs, nrecs);
                orSetUpgradeToHash(s);
            } else {
                intsetWriteDeltas(s, recs, nrecs);
            }
        }
        crdt_free(recs);
    } else {
        for (size_t i = 0; i < n; i++) {
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, members[i], lens[i], 0);
            if (!e || e->num_dots == 0) continue;
            size_t ndots = e->num_dots;
            aaORDot *dots = (aaORDot *)crdt_malloc(ndots * sizeof(aaORDot));
            memcpy(dots, e->dots, ndots * sizeof(aaORDot));
            for (size_t d = 0; d < ndots; d++) {
                orEntryAddTomb(e, dots[d].hlc, dots[d].deployment_id,
                               dots[d].writer_epoch, dots[d].replid_tag,
                               hlc, deployment_id, writer_epoch, replid_tag);
            }
            e->num_dots = 0;
            s->u.ht->active_count--;
            obs[nobs++] = (remObservedItem){members[i], lens[i], dots, ndots};
            removed_count++;
        }
    }

    if (removed_count > 0 && out_delta) encodeRemDelta(s, obs, nobs, out_delta);
    for (size_t i = 0; i < nobs; i++) crdt_free(obs[i].dots);
    crdt_free(obs);
    return removed_count;
}

int orSetLocalPop(aaORSet *s,
                  size_t count,
                  uint64_t hlc,
                  uint16_t deployment_id,
                  uint64_t writer_epoch,
                  uint64_t replid_tag,
                  aaORMemberSlice **out_popped,
                  size_t *out_popped_n,
                  crdtBuf *out_delta) {
    *out_popped = NULL;
    *out_popped_n = 0;
    size_t card = orSetCard(s);
    if (card == 0 || count == 0) return 0;
    if (count > card) count = card;

    aaORMemberSlice *all = NULL;
    size_t total = orSetMembers(s, &all);
    if (total == 0) return 0;
    if (count > total) count = total;

    const char **ptrs = (const char **)crdt_malloc(count * sizeof(char *));
    size_t *lens = (size_t *)crdt_malloc(count * sizeof(size_t));
    aaORMemberSlice *popped = (aaORMemberSlice *)crdt_malloc(count * sizeof(aaORMemberSlice));
    for (size_t i = 0; i < count; i++) {
        popped[i].ptr = crdt_strdup_n(all[i].ptr, all[i].len);
        popped[i].len = all[i].len;
        ptrs[i] = popped[i].ptr;
        lens[i] = popped[i].len;
    }
    orSetFreeMembersList(all, total);

    int rem = orSetLocalRem(s, ptrs, lens, count, hlc, deployment_id, writer_epoch, replid_tag, out_delta);
    crdt_free(ptrs);
    crdt_free(lens);
    for (size_t i = (size_t)rem; i < count; i++) {
        crdt_free(popped[i].ptr);
    }
    if (rem == 0) {
        crdt_free(popped);
        popped = NULL;
    }
    *out_popped = popped;
    *out_popped_n = (size_t)rem;
    return rem;
}

int orSetOnReset(aaORSet *s, uint64_t reset_hlc, uint16_t reset_deployment) {
    if (!s || reset_hlc == 0) return 0;
    int changed = crdtMaxHlcUpdate(&s->reset_hlc, &s->reset_deployment, reset_hlc, reset_deployment);

    if (!s->is_hash) {
        int need_upgrade = 0;
        if (s->base_hlc != 0 &&
            aaHlcCompare(s->base_hlc, s->base_deployment, s->reset_hlc, s->reset_deployment) <= 0 &&
            s->u.is && (s->u.is->length > 0 || s->u.is->delta_len > 0)) {
            need_upgrade = 1;
        } else if (s->u.is && s->u.is->delta_len > 0) {
            isDotRec *recs = NULL;
            size_t nrecs = intsetReadDeltas(s, &recs);
            for (size_t i = 0; i < nrecs; i++) {
                if (recs[i].kind == IS_REC_ADD) {
                    if (aaHlcCompare(recs[i].dot_hlc, recs[i].dot_deployment,
                                     s->reset_hlc, s->reset_deployment) <= 0) {
                        need_upgrade = 1;
                        break;
                    }
                } else if (aaHlcCompare(recs[i].del_hlc, recs[i].del_deployment,
                                        s->reset_hlc, s->reset_deployment) <= 0) {
                    need_upgrade = 1;
                    break;
                }
            }
            crdt_free(recs);
        }
        if (need_upgrade) {
            orSetUpgradeToHash(s);
            changed = 1;
        } else {
            return changed;
        }
    }
    if (s->is_hash && s->u.ht) {
        aaORHash *ht = s->u.ht;
        for (size_t i = 0; i < ht->num_buckets; i++) {
            for (aaORHashEntry *e = ht->buckets[i]; e; e = e->next) {
                uint32_t old_dots = e->num_dots;
                uint32_t w = 0;
                for (uint32_t d = 0; d < e->num_dots; d++) {
                    if (aaHlcCompare(e->dots[d].hlc, e->dots[d].deployment_id, s->reset_hlc, s->reset_deployment) > 0) {
                        e->dots[w++] = e->dots[d];
                    } else {
                        changed = 1;
                    }
                }
                e->num_dots = w;
                if (old_dots > 0 && e->num_dots == 0) ht->active_count--;
                uint32_t tw = 0;
                for (uint32_t t = 0; t < e->num_tombs; t++) {
                    if (aaHlcCompare(e->tombs[t].del_hlc, e->tombs[t].del_deployment,
                                     s->reset_hlc, s->reset_deployment) > 0) {
                        e->tombs[tw++] = e->tombs[t];
                    }
                }
                e->num_tombs = tw;
            }
        }
    }
    return changed;
}

size_t orSetGcTombstones(aaORSet *s,
                         uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id),
                         const void *ctx) {
    if (!s || !query_deployment) return 0;
    size_t purged = 0;
    if (!s->is_hash) {
        isDotRec *recs = NULL;
        size_t n = intsetReadDeltas(s, &recs);
        if (n == 0) return 0;
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            uint16_t entry_deployment = recs[i].del_deployment;
            uint64_t h = (recs[i].kind == IS_REC_TOMB && entry_deployment != 0)
                             ? query_deployment(ctx, entry_deployment)
                             : 0;
            if (recs[i].kind == IS_REC_TOMB && entry_deployment != 0 && h > 0 && recs[i].del_hlc < h) {
                purged++;
                continue;
            }
            recs[w++] = recs[i];
        }
        if (purged > 0) intsetWriteDeltas(s, recs, w);
        crdt_free(recs);
        return purged;
    }

    aaORHash *ht = s->u.ht;
    for (size_t i = 0; i < ht->num_buckets; i++) {
        aaORHashEntry **prev = &ht->buckets[i];
        aaORHashEntry *e = ht->buckets[i];
        while (e) {
            uint32_t tw = 0;
            for (uint32_t t = 0; t < e->num_tombs; t++) {
                uint16_t entry_deployment = e->tombs[t].del_deployment;
                uint64_t h = (entry_deployment != 0) ? query_deployment(ctx, entry_deployment) : 0;
                if (entry_deployment != 0 && h > 0 && e->tombs[t].del_hlc < h) {
                    purged++;
                    continue;
                }
                e->tombs[tw++] = e->tombs[t];
            }
            e->num_tombs = tw;
            if (e->num_dots == 0 && e->num_tombs == 0) {
                *prev = e->next;
                aaORHashEntry *dead = e;
                e = e->next;
                crdt_free(dead->member);
                crdt_free(dead->dots);
                crdt_free(dead->tombs);
                crdt_free(dead);
                ht->total_entries--;
            } else {
                prev = &e->next;
                e = e->next;
            }
        }
    }
    return purged;
}

static int orSetParseDeltaValidate(const char *delta,
                                   size_t delta_len,
                                   uint8_t *out_op,
                                   int *out_is_v2,
                                   uint64_t *out_reset,
                                   uint16_t *out_reset_orig,
                                   uint64_t *out_count,
                                   crdtReader *out_body) {
    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t op = 0;
    uint64_t delta_reset = 0, count = 0;
    uint16_t delta_reset_orig = 0;
    if (!crdtReadU8(&r, &op) || !crdtReadU64(&r, &delta_reset)) return 0;

    int is_v2 = (op == ORSET_DELTA_ADD_V2 || op == ORSET_DELTA_REM_V2);
    if (!is_v2 && op != ORSET_DELTA_ADD && op != ORSET_DELTA_REM) return 0;
    if (is_v2 && !crdtReadU16(&r, &delta_reset_orig)) return 0;
    if (!crdtReadULEB128(&r, &count)) return 0;

    crdtReader scan = r;
    if (op == ORSET_DELTA_ADD || op == ORSET_DELTA_ADD_V2) {
        for (uint64_t i = 0; i < count; i++) {
            const char *m = NULL; size_t mlen = 0;
            if (!crdtReadLenBytes(&scan, &m, &mlen)) return 0;
        }
    } else {
        for (uint64_t i = 0; i < count; i++) {
            const char *m = NULL; size_t mlen = 0; uint64_t ndots = 0;
            if (!crdtReadLenBytes(&scan, &m, &mlen) || !crdtReadULEB128(&scan, &ndots)) return 0;
            for (uint64_t d = 0; d < ndots; d++) {
                uint64_t dhlc = 0, depoch = 0, dtag = 0; uint16_t dorig = 0;
                if (!crdtReadU64(&scan, &dhlc) || !crdtReadU16(&scan, &dorig)) return 0;
                if (is_v2 && (!crdtReadU64(&scan, &depoch) || !crdtReadU64(&scan, &dtag))) return 0;
            }
        }
    }
    if (scan.p != scan.end) return 0;
    *out_op = op;
    *out_is_v2 = is_v2;
    *out_reset = delta_reset;
    *out_reset_orig = delta_reset_orig;
    *out_count = count;
    *out_body = r;
    return 1;
}

int orSetMergeDelta(aaORSet *s,
                    const char *delta,
                    size_t delta_len,
                    uint64_t remote_hlc,
                    uint16_t remote_deployment,
                    uint64_t writer_epoch,
                    uint64_t replid_tag) {
    crdtReader r;
    uint8_t op = 0;
    int is_v2 = 0;
    uint64_t delta_reset = 0, count = 0;
    uint16_t delta_reset_orig = 0;
    if (!orSetParseDeltaValidate(delta, delta_len, &op, &is_v2, &delta_reset, &delta_reset_orig, &count, &r)) {
        return -1;
    }

    int changed = 0;
    if (aaHlcCompare(delta_reset, delta_reset_orig, s->reset_hlc, s->reset_deployment) > 0) {
        changed |= orSetOnReset(s, delta_reset, delta_reset_orig);
    }

    if (op == ORSET_DELTA_ADD || op == ORSET_DELTA_ADD_V2) {
        if (aaHlcCompare(remote_hlc, remote_deployment, s->reset_hlc, s->reset_deployment) <= 0) {
            return changed;
        }
        for (uint64_t i = 0; i < count; i++) {
            const char *m = NULL;
            size_t mlen = 0;
            if (!crdtReadLenBytes(&r, &m, &mlen)) return -1;
            if (!s->is_hash) {
                int64_t iv = 0;
                if (!pnParseInt64(m, mlen, &iv) || s->u.is->length + 1 > CRDT_INTSET_MAX_ELEMS) {
                    orSetUpgradeToHash(s);
                } else {
                    int na = 0;
                    changed |= intsetApplyAddDot(s, iv, remote_hlc, remote_deployment,
                                                 writer_epoch, replid_tag, 0, &na);
                    continue;
                }
            }
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, m, mlen, 1);
            changed |= orEntryAddDot(s->u.ht, e, remote_hlc, remote_deployment, writer_epoch, replid_tag);
        }
        return changed;
    } else if (op == ORSET_DELTA_REM || op == ORSET_DELTA_REM_V2) {
        for (uint64_t i = 0; i < count; i++) {
            const char *m = NULL;
            size_t mlen = 0;
            uint64_t ndots = 0;
            if (!crdtReadLenBytes(&r, &m, &mlen) || !crdtReadULEB128(&r, &ndots)) return -1;
            for (uint64_t d = 0; d < ndots; d++) {
                uint64_t dhlc = 0, depoch = 0, dtag = 0;
                uint16_t dorig = 0;
                if (!crdtReadU64(&r, &dhlc) || !crdtReadU16(&r, &dorig)) return -1;
                if (is_v2 && (!crdtReadU64(&r, &depoch) || !crdtReadU64(&r, &dtag))) return -1;
                if (!s->is_hash) {
                    int64_t iv = 0;
                    if (!pnParseInt64(m, mlen, &iv)) {
                        orSetUpgradeToHash(s);
                    } else {
                        isDotRec *recs = NULL;
                        size_t nrecs = intsetReadDeltas(s, &recs);
                        int present = intsetSearch(s->u.is, iv, NULL);
                        int has_explicit = 0;
                        int removed_explicit = 0;
                        int remaining_explicit = 0;
                        uint64_t tomb_depoch = is_v2 ? depoch : 0;
                        uint64_t tomb_dtag = is_v2 ? dtag : 0;
                        size_t w = 0;
                        for (size_t k = 0; k < nrecs; k++) {
                            if (recs[k].kind == IS_REC_ADD && recs[k].val == iv) {
                                has_explicit = 1;
                                int match = (recs[k].dot_hlc == dhlc && recs[k].dot_deployment == dorig) &&
                                            (!is_v2 || (recs[k].dot_epoch == depoch && recs[k].dot_replid_tag == dtag));
                                if (match) {
                                    tomb_depoch = recs[k].dot_epoch;
                                    tomb_dtag = recs[k].dot_replid_tag;
                                    removed_explicit = 1;
                                    continue;
                                }
                                remaining_explicit++;
                            }
                            recs[w++] = recs[k];
                        }
                        nrecs = w;
                        int base_match = present && !has_explicit &&
                                         s->base_hlc == dhlc && s->base_deployment == dorig &&
                                         (!is_v2 || (s->base_epoch == depoch && s->base_replid_tag == dtag));
                        if (base_match) {
                            tomb_depoch = s->base_epoch;
                            tomb_dtag = s->base_replid_tag;
                            int dummy = 0;
                            intsetRemoveVal(s->u.is, iv, &dummy);
                            changed = 1;
                        } else if (removed_explicit && remaining_explicit == 0) {
                            int dummy = 0;
                            intsetRemoveVal(s->u.is, iv, &dummy);
                            changed = 1;
                        }
                        int has_tomb = 0;
                        for (size_t k = 0; k < nrecs; k++) {
                            if (recs[k].kind == IS_REC_TOMB && recs[k].val == iv &&
                                recs[k].dot_hlc == dhlc && recs[k].dot_deployment == dorig &&
                                recs[k].dot_epoch == tomb_depoch && recs[k].dot_replid_tag == tomb_dtag) {
                                if (aaHlcCompare(remote_hlc, remote_deployment,
                                                 recs[k].del_hlc, recs[k].del_deployment) > 0) {
                                    recs[k].del_hlc = remote_hlc;
                                    recs[k].del_deployment = remote_deployment;
                                    recs[k].del_epoch = writer_epoch;
                                    recs[k].del_replid_tag = replid_tag;
                                }
                                has_tomb = 1;
                                break;
                            }
                        }
                        if (!has_tomb) {
                            recs = (isDotRec *)crdt_realloc(recs, (nrecs + 1) * sizeof(isDotRec));
                            recs[nrecs++] = (isDotRec){
                                IS_REC_TOMB, iv, dhlc, dorig, tomb_depoch, tomb_dtag,
                                remote_hlc, remote_deployment, writer_epoch, replid_tag
                            };
                            changed = 1;
                        }
                        intsetWriteDeltas(s, recs, nrecs);
                        crdt_free(recs);
                        if (s->u.is->delta_len > CRDT_IS_MAX_DELTA_BYTES) orSetUpgradeToHash(s);
                        continue;
                    }
                }
                aaORHashEntry *e = orHashFindOrCreate(s->u.ht, m, mlen, 1);
                if (is_v2) {
                    changed |= orEntryRemoveDot(s->u.ht, e, dhlc, dorig, depoch, dtag,
                                                remote_hlc, remote_deployment, writer_epoch, replid_tag);
                } else {
                    changed |= orEntryRemoveDotByHlcOrig(s->u.ht, e, dhlc, dorig,
                                                         remote_hlc, remote_deployment, writer_epoch, replid_tag);
                }
            }
        }
        return changed;
    }
    return -1;
}

int orSetEncodeState(const aaORSet *s, crdtBuf *out) {
    crdtBufInit(out);
    crdtBufPutU8(out, ORSET_STATE_VERSION);
    crdtBufPutU64(out, s->reset_hlc);
    crdtBufPutU16(out, s->reset_deployment);
    crdtBufPutU8(out, s->is_hash ? 1 : 0);

    if (!s->is_hash) {
        isDotRec *recs = NULL;
        size_t nrecs = intsetReadDeltas(s, &recs);
        size_t len = s->u.is ? s->u.is->length : 0;
        crdtBufPutULEB128(out, (uint64_t)len);
        for (size_t i = 0; i < len; i++) {
            int64_t v = intsetGetAt(s->u.is, (uint32_t)i);
            char buf[32];
            size_t mlen = int64ToStr(v, buf);
            crdtBufPutLenBytes(out, buf, mlen);
            /* Count explicit dots for v */
            uint32_t nd = 0;
            for (size_t k = 0; k < nrecs; k++) {
                if (recs[k].kind == IS_REC_ADD && recs[k].val == v) nd++;
            }
            if (nd == 0) {
                crdtBufPutULEB128(out, 1);
                crdtBufPutU64(out, s->base_hlc);
                crdtBufPutU16(out, s->base_deployment);
                crdtBufPutU64(out, s->base_epoch);
                crdtBufPutU64(out, s->base_replid_tag);
            } else {
                crdtBufPutULEB128(out, nd);
                for (size_t k = 0; k < nrecs; k++) {
                    if (recs[k].kind == IS_REC_ADD && recs[k].val == v) {
                        crdtBufPutU64(out, recs[k].dot_hlc);
                        crdtBufPutU16(out, recs[k].dot_deployment);
                        crdtBufPutU64(out, recs[k].dot_epoch);
                        crdtBufPutU64(out, recs[k].dot_replid_tag);
                    }
                }
            }
            /* Tombstones for v */
            uint32_t nt = 0;
            for (size_t k = 0; k < nrecs; k++) {
                if (recs[k].kind == IS_REC_TOMB && recs[k].val == v) nt++;
            }
            crdtBufPutULEB128(out, nt);
            for (size_t k = 0; k < nrecs; k++) {
                if (recs[k].kind == IS_REC_TOMB && recs[k].val == v) {
                    crdtBufPutU64(out, recs[k].dot_hlc);
                    crdtBufPutU16(out, recs[k].dot_deployment);
                    crdtBufPutU64(out, recs[k].dot_epoch);
                    crdtBufPutU64(out, recs[k].dot_replid_tag);
                    crdtBufPutU64(out, recs[k].del_hlc);
                    crdtBufPutU16(out, recs[k].del_deployment);
                    crdtBufPutU64(out, recs[k].del_epoch);
                    crdtBufPutU64(out, recs[k].del_replid_tag);
                }
            }
        }
        /* Also encode tombstones for values no longer in contents[] */
        uint32_t extra_tombs = 0;
        for (size_t k = 0; k < nrecs; k++) {
            if (recs[k].kind == IS_REC_TOMB && !intsetSearch(s->u.is, recs[k].val, NULL)) extra_tombs++;
        }
        crdtBufPutULEB128(out, extra_tombs);
        for (size_t k = 0; k < nrecs; k++) {
            if (recs[k].kind == IS_REC_TOMB && !intsetSearch(s->u.is, recs[k].val, NULL)) {
                char buf[32];
                size_t mlen = int64ToStr(recs[k].val, buf);
                crdtBufPutLenBytes(out, buf, mlen);
                crdtBufPutU64(out, recs[k].dot_hlc);
                crdtBufPutU16(out, recs[k].dot_deployment);
                crdtBufPutU64(out, recs[k].dot_epoch);
                crdtBufPutU64(out, recs[k].dot_replid_tag);
                crdtBufPutU64(out, recs[k].del_hlc);
                crdtBufPutU16(out, recs[k].del_deployment);
                crdtBufPutU64(out, recs[k].del_epoch);
                crdtBufPutU64(out, recs[k].del_replid_tag);
            }
        }
        crdt_free(recs);
        return 1;
    }

    aaORHash *ht = s->u.ht;
    crdtBufPutULEB128(out, (uint64_t)ht->total_entries);
    for (size_t i = 0; i < ht->num_buckets; i++) {
        for (aaORHashEntry *e = ht->buckets[i]; e; e = e->next) {
            crdtBufPutLenBytes(out, e->member, e->len);
            crdtBufPutULEB128(out, e->num_dots);
            for (uint32_t d = 0; d < e->num_dots; d++) {
                crdtBufPutU64(out, e->dots[d].hlc);
                crdtBufPutU16(out, e->dots[d].deployment_id);
                crdtBufPutU64(out, e->dots[d].writer_epoch);
                crdtBufPutU64(out, e->dots[d].replid_tag);
            }
            crdtBufPutULEB128(out, e->num_tombs);
            for (uint32_t t = 0; t < e->num_tombs; t++) {
                crdtBufPutU64(out, e->tombs[t].dot_hlc);
                crdtBufPutU16(out, e->tombs[t].dot_deployment);
                crdtBufPutU64(out, e->tombs[t].dot_epoch);
                crdtBufPutU64(out, e->tombs[t].dot_replid_tag);
                crdtBufPutU64(out, e->tombs[t].del_hlc);
                crdtBufPutU16(out, e->tombs[t].del_deployment);
                crdtBufPutU64(out, e->tombs[t].del_epoch);
                crdtBufPutU64(out, e->tombs[t].del_replid_tag);
            }
        }
    }
    return 1;
}

aaORSet *orSetDecodeState(const char *buf, size_t len) {
    crdtReader r;
    crdtReaderInit(&r, buf, len);
    uint8_t ver = 0;
    if (!crdtReadU8(&r, &ver) || (ver != 1 && ver != ORSET_STATE_VERSION)) return NULL;
    aaORSet *s = orSetCreate();
    if (!crdtReadU64(&r, &s->reset_hlc) || !crdtReadU16(&r, &s->reset_deployment)) goto err;
    uint8_t encoded_is_hash = 0;
    if (ver == 2) {
        if (!crdtReadU8(&r, &encoded_is_hash) || encoded_is_hash > 1) goto err;
        if (encoded_is_hash) orSetUpgradeToHash(s);
    }

    uint64_t nentries = 0;
    if (!crdtReadULEB128(&r, &nentries)) goto err;
    for (uint64_t i = 0; i < nentries; i++) {
        const char *m = NULL;
        size_t mlen = 0;
        uint64_t ndots = 0, ntombs = 0;
        if (!crdtReadLenBytes(&r, &m, &mlen) || !crdtReadULEB128(&r, &ndots)) goto err;
        for (uint64_t d = 0; d < ndots; d++) {
            uint64_t dhlc = 0, depoch = 0, dtag = 0;
            uint16_t dorig = 0;
            if (!crdtReadU64(&r, &dhlc) || !crdtReadU16(&r, &dorig)) goto err;
            if (ver == 2) {
                if (!crdtReadU64(&r, &depoch) || !crdtReadU64(&r, &dtag)) goto err;
            }
            if (!s->is_hash) {
                int64_t iv = 0;
                if (!pnParseInt64(m, mlen, &iv) || s->u.is->length + 1 > CRDT_INTSET_MAX_ELEMS) {
                    orSetUpgradeToHash(s);
                } else {
                    int na = 0;
                    intsetApplyAddDot(s, iv, dhlc, dorig, depoch, dtag, 0, &na);
                    continue;
                }
            }
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, m, mlen, 1);
            orEntryAddDot(s->u.ht, e, dhlc, dorig, depoch, dtag);
        }
        if (!crdtReadULEB128(&r, &ntombs)) goto err;
        for (uint64_t t = 0; t < ntombs; t++) {
            uint64_t dhlc = 0, depoch = 0, dtag = 0;
            uint64_t del_hlc = 0, del_epoch = 0, del_tag = 0;
            uint16_t dorig = 0, del_orig = 0;
            if (!crdtReadU64(&r, &dhlc) || !crdtReadU16(&r, &dorig)) goto err;
            if (ver == 2) {
                if (!crdtReadU64(&r, &depoch) || !crdtReadU64(&r, &dtag)) goto err;
            }
            if (!crdtReadU64(&r, &del_hlc)) goto err;
            if (ver == 2) {
                if (!crdtReadU16(&r, &del_orig) || !crdtReadU64(&r, &del_epoch) ||
                    !crdtReadU64(&r, &del_tag)) {
                    goto err;
                }
            }
            orSetUpgradeToHash(s);
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, m, mlen, 1);
            orEntryRemoveDot(s->u.ht, e, dhlc, dorig, depoch, dtag,
                             del_hlc, del_orig, del_epoch, del_tag);
        }
    }
    if (ver == 1 || encoded_is_hash == 0) {
        uint64_t extra_tombs = 0;
        if (!crdtReadULEB128(&r, &extra_tombs)) goto err;
        for (uint64_t t = 0; t < extra_tombs; t++) {
            const char *m = NULL;
            size_t mlen = 0;
            uint64_t dhlc = 0, depoch = 0, dtag = 0;
            uint64_t del_hlc = 0, del_epoch = 0, del_tag = 0;
            uint16_t dorig = 0, del_orig = 0;
            if (!crdtReadLenBytes(&r, &m, &mlen) || !crdtReadU64(&r, &dhlc) ||
                !crdtReadU16(&r, &dorig)) {
                goto err;
            }
            if (ver == 2) {
                if (!crdtReadU64(&r, &depoch) || !crdtReadU64(&r, &dtag)) goto err;
            }
            if (!crdtReadU64(&r, &del_hlc)) goto err;
            if (ver == 2) {
                if (!crdtReadU16(&r, &del_orig) || !crdtReadU64(&r, &del_epoch) ||
                    !crdtReadU64(&r, &del_tag)) {
                    goto err;
                }
            }
            orSetUpgradeToHash(s);
            aaORHashEntry *e = orHashFindOrCreate(s->u.ht, m, mlen, 1);
            orEntryRemoveDot(s->u.ht, e, dhlc, dorig, depoch, dtag,
                             del_hlc, del_orig, del_epoch, del_tag);
        }
    }
    if (r.p != r.end) goto err;
    return s;
err:
    orSetFree(s);
    return NULL;
}

int orSetMergeObject(aaORSet *dst, const aaORSet *src) {
    if (!dst || !src) return -1;
    int changed = 0;
    if (src->reset_hlc > 0) {
        changed |= orSetOnReset(dst, src->reset_hlc, src->reset_deployment);
    }
    /* Upgrade dst to hash only if needed, or replay src entries directly! */
    if (!src->is_hash) {
        isDotRec *recs = NULL;
        size_t nrecs = intsetReadDeltas(src, &recs);
        /* Tombstones first */
        for (size_t k = 0; k < nrecs; k++) {
            if (recs[k].kind == IS_REC_TOMB) {
                char buf[32];
                size_t mlen = int64ToStr(recs[k].val, buf);
                if (!dst->is_hash) orSetUpgradeToHash(dst);
                aaORHashEntry *e = orHashFindOrCreate(dst->u.ht, buf, mlen, 1);
                changed |= orEntryRemoveDot(dst->u.ht, e, recs[k].dot_hlc, recs[k].dot_deployment,
                                            recs[k].dot_epoch, recs[k].dot_replid_tag,
                                            recs[k].del_hlc, recs[k].del_deployment,
                                            recs[k].del_epoch, recs[k].del_replid_tag);
            }
        }
        /* Active elements */
        if (src->u.is) {
            for (uint32_t i = 0; i < src->u.is->length; i++) {
                int64_t v = intsetGetAt(src->u.is, i);
                int has_exp = 0;
                for (size_t k = 0; k < nrecs; k++) {
                    if (recs[k].kind == IS_REC_ADD && recs[k].val == v) {
                        has_exp = 1;
                        if (aaHlcCompare(recs[k].dot_hlc, recs[k].dot_deployment, dst->reset_hlc, dst->reset_deployment) > 0) {
                            if (!dst->is_hash && dst->u.is->length + 1 <= CRDT_INTSET_MAX_ELEMS) {
                                int na = 0;
                                changed |= intsetApplyAddDot(dst, v, recs[k].dot_hlc, recs[k].dot_deployment,
                                                             recs[k].dot_epoch, recs[k].dot_replid_tag, 0, &na);
                            } else {
                                if (!dst->is_hash) orSetUpgradeToHash(dst);
                                char buf[32];
                                size_t mlen = int64ToStr(v, buf);
                                aaORHashEntry *e = orHashFindOrCreate(dst->u.ht, buf, mlen, 1);
                                changed |= orEntryAddDot(dst->u.ht, e, recs[k].dot_hlc, recs[k].dot_deployment,
                                                         recs[k].dot_epoch, recs[k].dot_replid_tag);
                            }
                        }
                    }
                }
                if (!has_exp &&
                    aaHlcCompare(src->base_hlc, src->base_deployment, dst->reset_hlc, dst->reset_deployment) > 0) {
                    if (!dst->is_hash && dst->u.is->length + 1 <= CRDT_INTSET_MAX_ELEMS) {
                        int na = 0;
                        changed |= intsetApplyAddDot(dst, v, src->base_hlc, src->base_deployment,
                                                     src->base_epoch, src->base_replid_tag, 0, &na);
                    } else {
                        if (!dst->is_hash) orSetUpgradeToHash(dst);
                        char buf[32];
                        size_t mlen = int64ToStr(v, buf);
                        aaORHashEntry *e = orHashFindOrCreate(dst->u.ht, buf, mlen, 1);
                        changed |= orEntryAddDot(dst->u.ht, e, src->base_hlc, src->base_deployment,
                                                 src->base_epoch, src->base_replid_tag);
                    }
                }
            }
        }
        crdt_free(recs);
        return changed;
    }

    if (!dst->is_hash) orSetUpgradeToHash(dst);
    aaORHash *sht = src->u.ht;
    aaORHash *dht = dst->u.ht;
    for (size_t i = 0; i < sht->num_buckets; i++) {
        for (aaORHashEntry *se = sht->buckets[i]; se; se = se->next) {
            aaORHashEntry *de = orHashFindOrCreate(dht, se->member, se->len, 1);
            for (uint32_t t = 0; t < se->num_tombs; t++) {
                changed |= orEntryRemoveDot(dht, de, se->tombs[t].dot_hlc, se->tombs[t].dot_deployment,
                                            se->tombs[t].dot_epoch, se->tombs[t].dot_replid_tag,
                                            se->tombs[t].del_hlc, se->tombs[t].del_deployment,
                                            se->tombs[t].del_epoch, se->tombs[t].del_replid_tag);
            }
            for (uint32_t d = 0; d < se->num_dots; d++) {
                if (aaHlcCompare(se->dots[d].hlc, se->dots[d].deployment_id, dst->reset_hlc, dst->reset_deployment) > 0) {
                    changed |= orEntryAddDot(dht, de, se->dots[d].hlc, se->dots[d].deployment_id,
                                             se->dots[d].writer_epoch, se->dots[d].replid_tag);
                }
            }
        }
    }
    return changed;
}

int orSetMergeState(aaORSet *s,
                    const char *state,
                    size_t state_len,
                    uint64_t remote_hlc,
                    uint16_t remote_deployment) {
    (void)remote_hlc;
    (void)remote_deployment;
    aaORSet *src = orSetDecodeState(state, state_len);
    if (!src) return -1;
    int res = orSetMergeObject(s, src);
    orSetFree(src);
    return res;
}
