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

static size_t intsetPayloadBytes(uint32_t enc, uint32_t cap) {
    return (size_t)enc * (size_t)cap;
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

/* Format int64 to decimal string */
static size_t int64ToStr(int64_t v, char *buf) {
    int len = snprintf(buf, 32, "%lld", (long long)v);
    return len > 0 ? (size_t)len : 0;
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
