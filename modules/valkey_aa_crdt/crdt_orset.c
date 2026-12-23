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
