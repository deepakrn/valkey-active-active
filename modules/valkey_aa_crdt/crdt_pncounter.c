#include "crdt_pncounter.h"

#include <ctype.h>
#include <stdio.h>

/* Legacy read-only v1 opcodes */
#define PN_DELTA_OP_P_INT      1  /* 18 B */
#define PN_DELTA_OP_N_INT      2  /* 18 B */
#define PN_DELTA_OP_P_FP128    3  /* 26 B */
#define PN_DELTA_OP_N_FP128    4  /* 26 B */
/* Canonical v2 opcodes (all 44 B LE) */
#define PN_DELTA_OP_P_INT128   5
#define PN_DELTA_OP_N_INT128   6
/* PN_DELTA_OP_ARCHIVE (7) = 78 B LE (defined in crdt_pncounter.h) */
#define PN_DELTA_OP_P_FP128_V2 8
#define PN_DELTA_OP_N_FP128_V2 9

#define PN_DELTA_FLAG_HAS_RESET 0x01U

#define PN_STATE_VERSION           3
#define PN_STATE_FLAG_FLOAT        0x01U
#define PN_STATE_FLAG_HAS_BASE     0x02U
#define PN_STATE_FLAG_HAS_FOLDED   0x04U
#define PN_STATE_FLAG_HAS_ARCHIVED 0x08U
#define PN_STATE_ALL_FLAGS         0x0FU

#define CRDT_U128_MAX (~(crdt_u128)0)
#define CRDT_I128_MAX ((crdt_i128)(CRDT_U128_MAX >> 1))
#define CRDT_I128_MIN (-CRDT_I128_MAX - 1)

/* Max safe scaled magnitude ~ 10^18 * 10^18 = 10^36 (< INT128_MAX ~ 1.701e38) */

static crdt_i128 pnFpMaxMag(void) {
    return ((crdt_i128)1000000000000000000ULL) * ((crdt_i128)1000000000000000000ULL);
}

static int pnU128ToI128(crdt_u128 u, crdt_i128 *out) {
    if (u > (crdt_u128)CRDT_I128_MAX) return 0;
    *out = (crdt_i128)u;
    return 1;
}

static int pnAddI128RawChecked(crdt_i128 a, crdt_i128 b, crdt_i128 *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if ((b > 0 && a > CRDT_I128_MAX - b) || (b < 0 && a < CRDT_I128_MIN - b)) return 0;
    *out = a + b;
    return 1;
#endif
}

static int pnSubI128RawChecked(crdt_i128 a, crdt_i128 b, crdt_i128 *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_sub_overflow(a, b, out);
#else
    if ((b < 0 && a > CRDT_I128_MAX + b) || (b > 0 && a < CRDT_I128_MIN + b)) return 0;
    *out = a - b;
    return 1;
#endif
}

static int pnAddU128CheckedInt(crdt_u128 a, crdt_u128 b, crdt_u128 *out) {
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_add_overflow(a, b, out)) return 0;
#else
    if (a > (CRDT_U128_MAX - b)) return 0;
    *out = a + b;
#endif
    if (*out > (crdt_u128)CRDT_I128_MAX) return 0;
    return 1;
}

static int pnAddI128Checked(crdt_i128 a, crdt_i128 b, crdt_i128 *out) {
    if (!pnAddI128RawChecked(a, b, out)) return 0;
    crdt_i128 lim = pnFpMaxMag();
    if (*out > lim || *out < -lim) return 0;
    return 1;
}

static int pnMulScaleChecked(crdt_i128 v, crdt_i128 *out) {
    crdt_i128 s = (crdt_i128)PN_FP_SCALE;
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_mul_overflow(v, s, out)) return 0;
#else
    *out = v * s;
#endif
    crdt_i128 lim = pnFpMaxMag();
    if (*out > lim || *out < -lim) return 0;
    return 1;
}

static int pnAddU128Checked(crdt_u128 a, crdt_u128 b, crdt_u128 *out) {
#if defined(__GNUC__) || defined(__clang__)
    if (__builtin_add_overflow(a, b, out)) return 0;
#else
    if (a > (((crdt_u128)-1) - b)) return 0;
    *out = a + b;
#endif
    if (*out > (crdt_u128)pnFpMaxMag()) return 0;
    return 1;
}

static int pnDeltaValChecked(int is_float, crdt_u128 p_val, crdt_u128 n_val, crdt_i128 *out_delta) {
    crdt_u128 lim = is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    if (p_val > lim || n_val > lim) return 0;
    crdt_i128 pv = 0, nv = 0;
    if (!pnU128ToI128(p_val, &pv) || !pnU128ToI128(n_val, &nv)) return 0;
    return pnSubI128RawChecked(pv, nv, out_delta);
}

static int pnAddArchivedDeltaChecked(int is_float,
                                     int has_archived,
                                     crdt_i128 cur_archived,
                                     crdt_u128 p_val,
                                     crdt_u128 n_val,
                                     crdt_i128 *out_next) {
    crdt_i128 dv = 0;
    if (!pnDeltaValChecked(is_float, p_val, n_val, &dv)) return 0;
    crdt_i128 base = has_archived ? cur_archived : 0;
    return is_float ? pnAddI128Checked(base, dv, out_next)
                    : pnAddI128RawChecked(base, dv, out_next);
}

static int pnPutU128(crdtBuf *b, crdt_u128 v) {
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    return crdtBufPutU64(b, lo) && crdtBufPutU64(b, hi);
}

static int pnReadU128(crdtReader *r, crdt_u128 *out) {
    uint64_t lo = 0, hi = 0;
    if (!crdtReadU64(r, &lo) || !crdtReadU64(r, &hi)) return 0;
    *out = ((crdt_u128)hi << 64) | (crdt_u128)lo;
    return 1;
}

aaPNCounter *pnCounterCreate(void) {
    return (aaPNCounter *)crdt_calloc(1, sizeof(aaPNCounter));
}

aaPNCounter *pnCounterClone(const aaPNCounter *src) {
    if (!src) return NULL;
    crdtBuf b;
    if (!pnCounterEncodeState(src, &b)) return NULL;
    aaPNCounter *copy = pnCounterDecodeState((const char *)b.data, b.len);
    crdtBufFree(&b);
    return copy;
}

void pnCounterFree(aaPNCounter *c) {
    if (!c) return;
    crdt_free(c->slots);
    crdt_free(c->folded);
    crdt_free(c);
}

size_t pnCounterMemUsage(const aaPNCounter *c) {
    if (!c) return 0;
    size_t mem = crdt_usable((void *)c, sizeof(*c));
    if (c->slots) mem += crdt_usable(c->slots, (size_t)c->cap_slots * sizeof(aaPNSlot));
    if (c->folded) mem += crdt_usable(c->folded, (size_t)c->cap_folded * sizeof(aaPNFoldedKey));
    return mem;
}

size_t pnCounterSlotCount(const aaPNCounter *c) {
    return c ? (size_t)c->num_slots : 0;
}

size_t pnCounterFoldedCount(const aaPNCounter *c) {
    return c ? (size_t)c->num_folded : 0;
}

int pnParseInt64(const char *s, size_t len, int64_t *out) {
    if (!s || len == 0) return 0;
    size_t i = 0;
    int neg = 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
    } else if (s[0] == '+') {
        return 0; /* Valkey string2ll rejects leading '+' */
    }
    if (i >= len) return 0;
    /* Valkey string2ll rejects leading zero unless the value is strictly "0" */
    if (s[i] == '0') {
        if (len != 1 || neg) return 0;
        *out = 0;
        return 1;
    }
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    for (; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch < '0' || ch > '9') return 0;
        uint64_t d = (uint64_t)(ch - '0');
        if (acc > (limit - d) / 10ULL) return 0;
        acc = acc * 10ULL + d;
    }
    if (neg) {
        *out = (acc == (uint64_t)INT64_MAX + 1ULL) ? INT64_MIN : -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return 1;
}

int pnParseFixed128(const char *s, size_t len, crdt_i128 *out_scaled) {
    if (!s || len == 0) return 0;
    size_t i = 0;
    while (i < len && isspace((unsigned char)s[i])) i++;
    size_t end = len;
    while (end > i && isspace((unsigned char)s[end - 1])) end--;
    if (i >= end) return 0;

    int neg = 0;
    if (s[i] == '-') {
        neg = 1;
        i++;
    } else if (s[i] == '+') {
        i++;
    }
    if (i >= end) return 0;

    /* Reject nan / inf */
    if (isalpha((unsigned char)s[i])) return 0;

    crdt_u128 int_part = 0;
    crdt_u128 frac_part = 0;
    uint64_t frac_div = 1;
    int seen_digit = 0;
    int seen_dot = 0;
    int frac_digits = 0;

    while (i < end) {
        char ch = s[i];
        if (ch >= '0' && ch <= '9') {
            seen_digit = 1;
            if (!seen_dot) {
                if (int_part > (((crdt_u128)1 << 120) / 10)) return 0;
                int_part = int_part * 10 + (uint64_t)(ch - '0');
            } else {
                if (frac_digits < 18) {
                    frac_part = frac_part * 10 + (uint64_t)(ch - '0');
                    frac_div *= 10;
                    frac_digits++;
                } else if (ch != '0') {
                    return 0; /* Reject silent precision loss past 18 fractional digits */
                }
            }
            i++;
        } else if (ch == '.' && !seen_dot) {
            seen_dot = 1;
            i++;
        } else if (ch == 'e' || ch == 'E') {
            break;
        } else {
            return 0;
        }
    }
    if (!seen_digit) return 0;

    /* Scale frac_part to 10^18 */
    while (frac_digits < 18) {
        frac_part *= 10;
        frac_digits++;
    }

    int64_t exp10 = 0;
    if (i < end && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i >= end) return 0;
        int exp_neg = 0;
        if (s[i] == '-') {
            exp_neg = 1;
            i++;
        } else if (s[i] == '+') {
            i++;
        }
        if (i >= end) return 0;
        for (; i < end; i++) {
            if (s[i] < '0' || s[i] > '9') return 0;
            exp10 = exp10 * 10 + (s[i] - '0');
            if (exp10 > 40) return 0;
        }
        if (exp_neg) exp10 = -exp10;
    }

    crdt_u128 scaled = 0;
    if (int_part > (crdt_u128)pnFpMaxMag() / PN_FP_SCALE) return 0;
    scaled = int_part * PN_FP_SCALE + frac_part;

    while (exp10 > 0) {
        if (scaled > (crdt_u128)pnFpMaxMag() / 10) return 0;
        scaled *= 10;
        exp10--;
    }
    while (exp10 < 0) {
        scaled /= 10;
        exp10++;
    }

    if (scaled > (crdt_u128)pnFpMaxMag()) return 0;
    *out_scaled = neg ? -(crdt_i128)scaled : (crdt_i128)scaled;
    return 1;
}

static const char *pnSlotErrMsg(int slot_err) {
    return (slot_err == PN_SLOT_ERR_CAP)
               ? "PN-Counter writer slot cap (65535) reached"
               : "out of memory";
}

static aaPNSlot *pnFindOrAddSlot(aaPNCounter *c,
                                 uint16_t deployment_id,
                                 uint64_t writer_epoch,
                                 uint64_t replid_tag,
                                 int create,
                                 int *out_err) {
    if (out_err) *out_err = PN_SLOT_OK;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].deployment_id == deployment_id &&
            c->slots[i].writer_epoch == writer_epoch &&
            c->slots[i].replid_tag == replid_tag) {
            return &c->slots[i];
        }
    }
    if (!create) return NULL;
    if ((uint32_t)c->num_slots >= AA_MAX_PN_SLOTS_HARD) {
        if (out_err) *out_err = PN_SLOT_ERR_CAP;
        return NULL;
    }
    if (c->num_slots == c->cap_slots) {
        uint32_t ncap32 = c->cap_slots ? ((uint32_t)c->cap_slots * 2U) : 4U;
        if (ncap32 > AA_MAX_PN_SLOTS_HARD) ncap32 = AA_MAX_PN_SLOTS_HARD;
        uint16_t ncap = (uint16_t)ncap32;
        aaPNSlot *ns = (aaPNSlot *)crdt_realloc(c->slots, (size_t)ncap * sizeof(aaPNSlot));
        if (!ns) {
            if (out_err) *out_err = PN_SLOT_ERR_OOM;
            return NULL;
        }
        c->slots = ns;
        c->cap_slots = ncap;
    }
    aaPNSlot *s = &c->slots[c->num_slots++];
    memset(s, 0, sizeof(*s));
    s->deployment_id = deployment_id;
    s->writer_epoch = writer_epoch;
    s->replid_tag = replid_tag;
    return s;
}

static void pnRemoveSlotAt(aaPNCounter *c, uint16_t idx) {
    if (idx >= c->num_slots) return;
    c->num_slots--;
    if (idx < c->num_slots) {
        c->slots[idx] = c->slots[c->num_slots];
    }
}

static aaPNFoldedKey *pnFindFolded(const aaPNCounter *c,
                                   uint16_t deployment_id,
                                   uint64_t writer_epoch,
                                   uint64_t replid_tag) {
    for (uint16_t i = 0; i < c->num_folded; i++) {
        if (c->folded[i].deployment_id == deployment_id &&
            c->folded[i].writer_epoch == writer_epoch &&
            c->folded[i].replid_tag == replid_tag) {
            return &c->folded[i];
        }
    }
    return NULL;
}

static int pnReserveFolded(aaPNCounter *c, uint32_t extra) {
    uint32_t need = (uint32_t)c->num_folded + extra;
    if (need > AA_MAX_PN_FOLDED) return 0;
    if (need <= c->cap_folded) return 1;
    uint32_t ncap32 = c->cap_folded ? ((uint32_t)c->cap_folded * 2U) : 4U;
    while (ncap32 < need) ncap32 *= 2U;
    if (ncap32 > AA_MAX_PN_FOLDED) ncap32 = AA_MAX_PN_FOLDED;
    aaPNFoldedKey *nf = (aaPNFoldedKey *)crdt_realloc(c->folded, (size_t)ncap32 * sizeof(aaPNFoldedKey));
    if (!nf) return 0;
    c->folded = nf;
    c->cap_folded = (uint16_t)ncap32;
    return 1;
}

static void pnAppendFoldedReserved(aaPNCounter *c, const aaPNFoldedKey *fk) {
    c->folded[c->num_folded++] = *fk;
}

static int pnCanUpgradeToFloat(const aaPNCounter *c,
                               crdt_i128 *out_new_base,
                               crdt_i128 *out_new_archived) {
    if (!c) return 0;
    if (c->is_float) {
        if (out_new_base) *out_new_base = c->base_val;
        if (out_new_archived) *out_new_archived = c->archived_base;
        return 1;
    }
    crdt_i128 new_base = 0;
    if (c->has_base) {
        if (!pnMulScaleChecked(c->base_val, &new_base)) return 0;
    }
    crdt_i128 new_archived = 0;
    if (c->has_archived) {
        if (!pnMulScaleChecked(c->archived_base, &new_archived)) return 0;
    }
    crdt_u128 max_unscaled = (crdt_u128)pnFpMaxMag() / PN_FP_SCALE;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_val > max_unscaled || c->slots[i].n_val > max_unscaled) return 0;
    }
    for (uint16_t i = 0; i < c->num_folded; i++) {
        if (c->folded[i].folded_p > max_unscaled || c->folded[i].folded_n > max_unscaled) return 0;
    }
    if (out_new_base) *out_new_base = new_base;
    if (out_new_archived) *out_new_archived = new_archived;
    return 1;
}

static int pnUpgradeToFloat(aaPNCounter *c) {
    if (c->is_float) return 1;
    crdt_i128 new_base = 0;
    crdt_i128 new_archived = 0;
    if (!pnCanUpgradeToFloat(c, &new_base, &new_archived)) return 0;
    c->base_val = new_base;
    c->archived_base = new_archived;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        c->slots[i].p_val *= PN_FP_SCALE;
        c->slots[i].n_val *= PN_FP_SCALE;
    }
    for (uint16_t i = 0; i < c->num_folded; i++) {
        c->folded[i].folded_p *= PN_FP_SCALE;
        c->folded[i].folded_n *= PN_FP_SCALE;
    }
    c->is_float = 1;
    return 1;
}

static int pnSnapshotAlloc(const aaPNCounter *c,
                           aaPNCounter *hdr_out,
                           aaPNSlot **slots_out,
                           aaPNFoldedKey **folded_out) {
    *hdr_out = *c;
    *slots_out = NULL;
    *folded_out = NULL;
    if (c->num_slots > 0) {
        *slots_out = (aaPNSlot *)crdt_malloc((size_t)c->num_slots * sizeof(aaPNSlot));
        if (!*slots_out) return 0;
        memcpy(*slots_out, c->slots, (size_t)c->num_slots * sizeof(aaPNSlot));
    }
    if (c->num_folded > 0) {
        *folded_out = (aaPNFoldedKey *)crdt_malloc((size_t)c->num_folded * sizeof(aaPNFoldedKey));
        if (!*folded_out) {
            crdt_free(*slots_out);
            *slots_out = NULL;
            return 0;
        }
        memcpy(*folded_out, c->folded, (size_t)c->num_folded * sizeof(aaPNFoldedKey));
    }
    return 1;
}

static void pnSnapshotRestore(aaPNCounter *c,
                              const aaPNCounter *hdr_bak,
                              aaPNSlot *slots_bak,
                              aaPNFoldedKey *folded_bak) {
    crdt_free(c->slots);
    crdt_free(c->folded);
    *c = *hdr_bak;
    c->slots = slots_bak;
    c->cap_slots = hdr_bak->num_slots;
    c->folded = folded_bak;
    c->cap_folded = hdr_bak->num_folded;
}

static int pnEvalRawChecked(const aaPNCounter *c, crdt_i128 *out) {
    crdt_i128 total = c->has_base ? c->base_val : 0;
    if (c->has_archived) {
        if (!pnAddI128RawChecked(total, c->archived_base, &total)) return 0;
    }
    for (uint16_t i = 0; i < c->num_slots; i++) {
        crdt_i128 pv = 0, nv = 0;
        if (!pnU128ToI128(c->slots[i].p_val, &pv) ||
            !pnU128ToI128(c->slots[i].n_val, &nv)) {
            return 0;
        }
        if (!pnAddI128RawChecked(total, pv, &total) ||
            !pnSubI128RawChecked(total, nv, &total)) {
            return 0;
        }
    }
    *out = total;
    return 1;
}

typedef struct crdtU256 {
    crdt_u128 lo;
    crdt_u128 hi;
} crdtU256;

static void pnU256AddU128(crdtU256 *acc, crdt_u128 v) {
    crdt_u128 nlo = acc->lo + v;
    if (nlo < acc->lo) acc->hi += 1;
    acc->lo = nlo;
}

static int pnU256Cmp(crdtU256 a, crdtU256 b) {
    if (a.hi != b.hi) return (a.hi > b.hi) ? 1 : -1;
    if (a.lo != b.lo) return (a.lo > b.lo) ? 1 : -1;
    return 0;
}

static crdtU256 pnU256Sub(crdtU256 a, crdtU256 b) {
    crdtU256 r;
    r.lo = a.lo - b.lo;
    r.hi = a.hi - b.hi - (a.lo < b.lo ? 1 : 0);
    return r;
}

static void pnEffectiveFloor(const aaPNCounter *c, uint64_t *out_hlc, uint16_t *out_deployment) {
    uint64_t fhlc = c->reset_hlc;
    uint16_t freg = c->reset_deployment;
    if (c->has_base && aaHlcCompare(c->base_hlc, c->base_deployment, fhlc, freg) > 0) {
        fhlc = c->base_hlc;
        freg = c->base_deployment;
    }
    *out_hlc = fhlc;
    *out_deployment = freg;
}

static crdtU256 pnU256MulScale(crdt_u128 v) {
    crdt_u128 vlo = (uint64_t)v;
    crdt_u128 vhi = (uint64_t)(v >> 64);
    crdt_u128 plo = vlo * PN_FP_SCALE;
    crdt_u128 phi = vhi * PN_FP_SCALE;
    crdtU256 r;
    crdt_u128 mid = phi << 64;
    r.lo = plo + mid;
    r.hi = (phi >> 64) + (r.lo < plo ? 1 : 0);
    return r;
}

static void pnU256Add(crdtU256 *acc, crdtU256 v) {
    crdt_u128 nlo = acc->lo + v.lo;
    crdt_u128 carry = (nlo < acc->lo) ? 1 : 0;
    acc->lo = nlo;
    acc->hi += v.hi + carry;
}

/* Compute (archived_base - sum(folded[] with folded_at_hlc > cutoff_hlc)) in exact 256-bit
 * arithmetic. With cutoff_hlc == 0 this yields the pure already-purged portion; with a positive
 * watermark it yields the purged prefix through cutoff_hlc for async GC skew checks. */
static int pnComputePrefixArchived256(const aaPNCounter *c,
                                      uint64_t cutoff_hlc,
                                      int scale_to_float,
                                      int is_dst_float,
                                      crdt_i128 *out_val) {
    if (!c->has_archived) {
        *out_val = 0;
        return 1;
    }
    crdtU256 pos = {0, 0};
    crdtU256 neg = {0, 0};
    int arch_neg = (c->archived_base < 0);
    crdt_u128 amag = arch_neg ? ((crdt_u128)0 - (crdt_u128)c->archived_base)
                              : (crdt_u128)c->archived_base;
    if (scale_to_float) {
        pnU256Add(arch_neg ? &neg : &pos, pnU256MulScale(amag));
    } else {
        pnU256AddU128(arch_neg ? &neg : &pos, amag);
    }
    for (uint16_t i = 0; i < c->num_folded; i++) {
        if (cutoff_hlc > 0 && c->folded[i].folded_at_hlc <= cutoff_hlc) continue;
        crdt_u128 fp = c->folded[i].folded_p;
        crdt_u128 fn = c->folded[i].folded_n;
        /* Subtract (folded_p - folded_n) == add folded_n, subtract folded_p. */
        if (scale_to_float) {
            pnU256Add(&pos, pnU256MulScale(fn));
            pnU256Add(&neg, pnU256MulScale(fp));
        } else {
            pnU256AddU128(&pos, fn);
            pnU256AddU128(&neg, fp);
        }
    }
    crdt_u128 pos_lim = is_dst_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    crdt_u128 neg_lim = is_dst_float ? (crdt_u128)pnFpMaxMag() : ((crdt_u128)CRDT_I128_MAX + 1);
    if (pnU256Cmp(pos, neg) >= 0) {
        crdtU256 diff = pnU256Sub(pos, neg);
        if (diff.hi != 0 || diff.lo > pos_lim) return 0;
        *out_val = (crdt_i128)diff.lo;
    } else {
        crdtU256 diff = pnU256Sub(neg, pos);
        if (diff.hi != 0 || diff.lo > neg_lim) return 0;
        *out_val = (!is_dst_float && diff.lo == (crdt_u128)CRDT_I128_MAX + 1)
                       ? CRDT_I128_MIN
                       : -(crdt_i128)diff.lo;
    }
    return 1;
}

static int pnComputePurgedArchived256(const aaPNCounter *c,
                                      int scale_to_float,
                                      int is_dst_float,
                                      crdt_i128 *out_purged) {
    return pnComputePrefixArchived256(c, 0, scale_to_float, is_dst_float, out_purged);
}

static int pnAddFoldedOverCutoff256(crdt_i128 base,
                                    const aaPNFoldedKey *folded,
                                    uint16_t num_folded,
                                    uint64_t cutoff_hlc,
                                    int is_float,
                                    crdt_i128 *out_val) {
    crdtU256 pos = {0, 0};
    crdtU256 neg = {0, 0};
    int bneg = (base < 0);
    crdt_u128 bmag = bneg ? ((crdt_u128)0 - (crdt_u128)base) : (crdt_u128)base;
    pnU256AddU128(bneg ? &neg : &pos, bmag);
    for (uint16_t i = 0; i < num_folded; i++) {
        if (folded[i].folded_at_hlc <= cutoff_hlc) continue;
        pnU256AddU128(&pos, folded[i].folded_p);
        pnU256AddU128(&neg, folded[i].folded_n);
    }
    crdt_u128 pos_lim = is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    crdt_u128 neg_lim = is_float ? (crdt_u128)pnFpMaxMag() : ((crdt_u128)CRDT_I128_MAX + 1);
    if (pnU256Cmp(pos, neg) >= 0) {
        crdtU256 diff = pnU256Sub(pos, neg);
        if (diff.hi != 0 || diff.lo > pos_lim) return 0;
        *out_val = (crdt_i128)diff.lo;
    } else {
        crdtU256 diff = pnU256Sub(neg, pos);
        if (diff.hi != 0 || diff.lo > neg_lim) return 0;
        *out_val = (!is_float && diff.lo == (crdt_u128)CRDT_I128_MAX + 1)
                       ? CRDT_I128_MIN
                       : -(crdt_i128)diff.lo;
    }
    return 1;
}

static int pnResetArchivedAndFolded(aaPNCounter *c, uint64_t floor_hlc, uint16_t floor_deployment) {
    if (!c->has_archived && c->num_folded == 0) return 0;
    /* Zero floor means no reset or base exists; recomputing archived_base from folded[]
     * alone would discard already-purged retired writers. */
    if (floor_hlc == 0 && floor_deployment == 0) return 0;
    if (c->num_folded == 0) {
        /* Preserve settled archived_base when a purged retired writer post-dates floor. */
        if (c->has_archived &&
            aaHlcCompare(c->archived_max_writer_hlc, c->archived_max_writer_deployment,
                         floor_hlc, floor_deployment) > 0) {
            return 0;
        }
        c->has_archived = 0;
        c->archived_base = 0;
        c->archived_max_writer_hlc = 0;
        c->archived_max_writer_deployment = 0;
        c->purged_max_folded_at_hlc = 0;
        return 1;
    }
    /* When folded[] is non-empty, fail closed if a non-zero purged portion cannot be proven
     * at or below floor, since surviving folded[] entries cannot represent it separately. */
    crdt_i128 purged_part = 0;
    if (!pnComputePurgedArchived256(c, 0, c->is_float, &purged_part)) return -1;
    if (purged_part != 0 &&
        aaHlcCompare(c->archived_max_writer_hlc, c->archived_max_writer_deployment,
                     floor_hlc, floor_deployment) > 0) {
        return -1;
    }
    /* Two-stage exact 256-bit accumulation into a scratch array so cancelling positive and
     * negative writers never trigger false intermediate overflow, and a true final overflow
     * or OOM fails closed (-1) without dropping surviving entries from folded[]. */
    aaPNFoldedKey *tmp = (aaPNFoldedKey *)crdt_malloc((size_t)c->num_folded * sizeof(aaPNFoldedKey));
    if (!tmp) return -1;
    uint16_t kept = 0;
    crdtU256 pos = {0, 0};
    crdtU256 neg = {0, 0};
    crdt_u128 ulim = c->is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    for (uint16_t i = 0; i < c->num_folded; i++) {
        const aaPNFoldedKey *fk = &c->folded[i];
        if (aaHlcCompare(fk->max_writer_hlc, fk->deployment_id, floor_hlc, floor_deployment) > 0) {
            if (fk->folded_p > ulim || fk->folded_n > ulim) {
                crdt_free(tmp);
                return -1;
            }
            pnU256AddU128(&pos, fk->folded_p);
            pnU256AddU128(&neg, fk->folded_n);
            tmp[kept++] = *fk;
        }
    }
    crdt_i128 surviving_arch = 0;
    if (kept > 0) {
        crdt_u128 pos_lim = c->is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
        crdt_u128 neg_lim = c->is_float ? (crdt_u128)pnFpMaxMag() : ((crdt_u128)CRDT_I128_MAX + 1);
        if (pnU256Cmp(pos, neg) >= 0) {
            crdtU256 diff = pnU256Sub(pos, neg);
            if (diff.hi != 0 || diff.lo > pos_lim) {
                crdt_free(tmp);
                return -1;
            }
            surviving_arch = (crdt_i128)diff.lo;
        } else {
            crdtU256 diff = pnU256Sub(neg, pos);
            if (diff.hi != 0 || diff.lo > neg_lim) {
                crdt_free(tmp);
                return -1;
            }
            surviving_arch = (!c->is_float && diff.lo == (crdt_u128)CRDT_I128_MAX + 1)
                                 ? CRDT_I128_MIN
                                 : -(crdt_i128)diff.lo;
        }
    }
    int changed = (kept != c->num_folded);
    if (kept > 0) memcpy(c->folded, tmp, (size_t)kept * sizeof(aaPNFoldedKey));
    c->num_folded = kept;
    crdt_free(tmp);
    uint8_t next_has = (kept > 0) ? 1 : 0;
    crdt_i128 next_val = (kept > 0) ? surviving_arch : 0;
    if (c->has_archived != next_has || c->archived_base != next_val ||
        c->archived_max_writer_hlc != 0 || c->archived_max_writer_deployment != 0 ||
        c->purged_max_folded_at_hlc != 0) {
        c->has_archived = next_has;
        c->archived_base = next_val;
        c->archived_max_writer_hlc = 0;
        c->archived_max_writer_deployment = 0;
        c->purged_max_folded_at_hlc = 0;
        changed = 1;
    }
    return changed;
}

int pnCounterInitFromString(aaPNCounter *c,
                            const char *s,
                            size_t len,
                            uint64_t base_hlc,
                            uint16_t base_deployment,
                            int as_float) {
    if (!as_float) {
        int64_t iv = 0;
        if (!pnParseInt64(s, len, &iv)) return 0;
        c->is_float = 0;
        c->base_val = (crdt_i128)iv;
    } else {
        crdt_i128 fv = 0;
        if (!pnParseFixed128(s, len, &fv)) return 0;
        c->is_float = 1;
        c->base_val = fv;
    }
    c->has_base = 1;
    c->base_hlc = base_hlc;
    c->base_deployment = base_deployment;
    return 1;
}

size_t pnCounterFormatValue(const aaPNCounter *c, char *buf, size_t buf_sz) {
    crdt_i128 val = 0;
    if (!c || !pnEvalRawChecked(c, &val)) {
        if (buf && buf_sz > 0) buf[0] = '\0';
        return 0;
    }
    if (!c->is_float) {
        int neg = val < 0;
        crdt_u128 mag = neg ? ((crdt_u128)0 - (crdt_u128)val) : (crdt_u128)val;
        char tmp[64];
        size_t pos = sizeof(tmp);
        if (mag == 0) {
            tmp[--pos] = '0';
        } else {
            while (mag > 0) {
                tmp[--pos] = (char)('0' + (mag % 10));
                mag /= 10;
            }
            if (neg) tmp[--pos] = '-';
        }
        size_t out_len = sizeof(tmp) - pos;
        if (out_len >= buf_sz) out_len = buf_sz - 1;
        memcpy(buf, tmp + pos, out_len);
        buf[out_len] = '\0';
        return out_len;
    }

    int neg = val < 0;
    crdt_u128 mag = neg ? ((crdt_u128)0 - (crdt_u128)val) : (crdt_u128)val;
    crdt_u128 whole = mag / PN_FP_SCALE;
    uint64_t frac = (uint64_t)(mag % PN_FP_SCALE);

    char wtmp[64];
    size_t pos = sizeof(wtmp);
    if (whole == 0) {
        wtmp[--pos] = '0';
    } else {
        while (whole > 0) {
            wtmp[--pos] = (char)('0' + (whole % 10));
            whole /= 10;
        }
    }
    if (neg && (mag != 0)) wtmp[--pos] = '-';

    size_t out_len = 0;
    size_t wlen = sizeof(wtmp) - pos;
    if (wlen >= buf_sz) wlen = buf_sz - 1;
    memcpy(buf, wtmp + pos, wlen);
    out_len = wlen;

    if (frac != 0 && out_len + 2 < buf_sz) {
        char fbuf[20];
        snprintf(fbuf, sizeof(fbuf), "%018llu", (unsigned long long)frac);
        size_t flen = 18;
        while (flen > 0 && fbuf[flen - 1] == '0') flen--;
        buf[out_len++] = '.';
        if (out_len + flen >= buf_sz) flen = buf_sz - 1 - out_len;
        memcpy(buf + out_len, fbuf, flen);
        out_len += flen;
    }
    buf[out_len] = '\0';
    return out_len;
}

static void pnEncodeDelta(const aaPNCounter *c, const aaPNSlot *slot, int is_neg, crdtBuf *out) {
    crdtBufInit(out);
    /* Exact 44-byte v2 LE delta:
     * [u8 op (5|6|8|9)][u8 flags][u128 val LE][u64 reset_hlc][u16 reset_deployment][u64 writer_epoch][u64 replid_tag] */
    uint8_t op;
    if (!c->is_float) op = is_neg ? PN_DELTA_OP_N_INT128 : PN_DELTA_OP_P_INT128;
    else op = is_neg ? PN_DELTA_OP_N_FP128_V2 : PN_DELTA_OP_P_FP128_V2;
    crdtBufPutU8(out, op);
    crdtBufPutU8(out, (c->reset_hlc || c->reset_deployment) ? PN_DELTA_FLAG_HAS_RESET : 0);
    pnPutU128(out, is_neg ? slot->n_val : slot->p_val);
    crdtBufPutU64(out, c->reset_hlc);
    crdtBufPutU16(out, c->reset_deployment);
    crdtBufPutU64(out, slot->writer_epoch);
    crdtBufPutU64(out, slot->replid_tag);
}

int pnCounterEncodeArchiveDelta(uint64_t reset_hlc,
                                uint16_t reset_deployment,
                                uint16_t writer_deployment_id,
                                uint64_t writer_epoch,
                                uint64_t replid_tag,
                                crdt_u128 p_val,
                                crdt_u128 n_val,
                                uint64_t max_writer_hlc,
                                uint64_t fold_hlc,
                                uint8_t is_float,
                                crdtBuf *out) {
    if (!out || is_float > 1) return 0;
    crdtBufInit(out);
    /* Exact 78-byte LE OP_ARCHIVE (7):
     * [0] op=7 | [1..8] reset_hlc | [9..10] reset_deployment | [11..12] writer_deployment_id |
     * [13..20] writer_epoch | [21..28] replid_tag | [29..44] p_val | [45..60] n_val |
     * [61..68] max_writer_hlc | [69..76] fold_hlc | [77] is_float (0 or 1).
     * Carrying is_float lets receivers scale or upgrade mismatched counters without corrupting units. */
    if (!crdtBufPutU8(out, PN_DELTA_OP_ARCHIVE) ||
        !crdtBufPutU64(out, reset_hlc) ||
        !crdtBufPutU16(out, reset_deployment) ||
        !crdtBufPutU16(out, writer_deployment_id) ||
        !crdtBufPutU64(out, writer_epoch) ||
        !crdtBufPutU64(out, replid_tag) ||
        !pnPutU128(out, p_val) ||
        !pnPutU128(out, n_val) ||
        !crdtBufPutU64(out, max_writer_hlc) ||
        !crdtBufPutU64(out, fold_hlc) ||
        !crdtBufPutU8(out, is_float)) {
        crdtBufFree(out);
        return 0;
    }
    return out->len == PN_DELTA_ARCHIVE_BYTES;
}

int pnCounterApplyInt(aaPNCounter *c,
                      int64_t delta,
                      uint64_t hlc,
                      uint16_t deployment_id,
                      uint64_t writer_epoch,
                      uint64_t replid_tag,
                      crdtBuf *out_delta,
                      const char **err_msg) {
    crdt_i128 cur = 0;
    if (!pnEvalRawChecked(c, &cur)) {
        if (err_msg) *err_msg = "increment or decrement would overflow";
        return 0;
    }
    if (c->is_float) {
        if (cur % (crdt_i128)PN_FP_SCALE != 0) {
            if (err_msg) *err_msg = "value is not an integer or out of range";
            return 0;
        }
        crdt_i128 cur_int = cur / (crdt_i128)PN_FP_SCALE;
        if (cur_int < INT64_MIN || cur_int > INT64_MAX) {
            if (err_msg) *err_msg = "value is not an integer or out of range";
            return 0;
        }
        crdt_i128 next_int = 0;
        if (!pnAddI128RawChecked(cur_int, (crdt_i128)delta, &next_int) ||
            next_int < INT64_MIN || next_int > INT64_MAX) {
            if (err_msg) *err_msg = "increment or decrement would overflow";
            return 0;
        }
        crdt_i128 scaled_delta = 0;
        if (!pnMulScaleChecked((crdt_i128)delta, &scaled_delta)) {
            if (err_msg) *err_msg = "increment or decrement would overflow";
            return 0;
        }
        int slot_err = PN_SLOT_OK;
        aaPNSlot *slot = pnFindOrAddSlot(c, deployment_id, writer_epoch, replid_tag, 1, &slot_err);
        if (!slot) {
            if (err_msg) *err_msg = pnSlotErrMsg(slot_err);
            return 0;
        }
        int is_neg = (scaled_delta < 0);
        crdt_u128 mag = is_neg ? ((crdt_u128)0 - (crdt_u128)scaled_delta) : (crdt_u128)scaled_delta;
        crdt_u128 nv = 0;
        if (!pnAddU128Checked(is_neg ? slot->n_val : slot->p_val, mag, &nv)) {
            if (err_msg) *err_msg = "increment or decrement would overflow";
            return 0;
        }
        if (is_neg) {
            slot->n_val = nv;
            if (hlc > slot->n_hlc) slot->n_hlc = hlc;
        } else {
            slot->p_val = nv;
            if (hlc > slot->p_hlc) slot->p_hlc = hlc;
        }
        if (out_delta) pnEncodeDelta(c, slot, is_neg, out_delta);
        return 1;
    }

    crdt_i128 next = 0;
    if (!pnAddI128RawChecked(cur, (crdt_i128)delta, &next) || next < INT64_MIN || next > INT64_MAX) {
        if (err_msg) *err_msg = "increment or decrement would overflow";
        return 0;
    }
    int slot_err = PN_SLOT_OK;
    aaPNSlot *slot = pnFindOrAddSlot(c, deployment_id, writer_epoch, replid_tag, 1, &slot_err);
    if (!slot) {
        if (err_msg) *err_msg = pnSlotErrMsg(slot_err);
        return 0;
    }
    int is_neg = (delta < 0);
    crdt_u128 mag = is_neg ? ((crdt_u128)0 - (crdt_u128)(crdt_i128)delta) : (crdt_u128)delta;
    crdt_u128 nv = 0;
    if (!pnAddU128CheckedInt(is_neg ? slot->n_val : slot->p_val, mag, &nv)) {
        if (err_msg) *err_msg = "increment or decrement would overflow";
        return 0;
    }
    if (is_neg) {
        slot->n_val = nv;
        if (hlc > slot->n_hlc) slot->n_hlc = hlc;
    } else {
        slot->p_val = nv;
        if (hlc > slot->p_hlc) slot->p_hlc = hlc;
    }
    if (out_delta) pnEncodeDelta(c, slot, is_neg, out_delta);
    return 1;
}

int pnCounterApplyFloatStr(aaPNCounter *c,
                           const char *incr_str,
                           size_t incr_len,
                           uint64_t hlc,
                           uint16_t deployment_id,
                           uint64_t writer_epoch,
                           uint64_t replid_tag,
                           crdtBuf *out_delta,
                           const char **err_msg) {
    crdt_i128 delta = 0;
    if (!pnParseFixed128(incr_str, incr_len, &delta)) {
        if (err_msg) *err_msg = "value is not a valid float";
        return 0;
    }
    if (!pnCanUpgradeToFloat(c, NULL, NULL)) {
        if (err_msg) *err_msg = "increment would overflow";
        return 0;
    }
    crdt_i128 cur = 0;
    if (!pnEvalRawChecked(c, &cur)) {
        if (err_msg) *err_msg = "increment or decrement would overflow";
        return 0;
    }
    crdt_i128 scaled_cur = cur;
    if (!c->is_float && !pnMulScaleChecked(cur, &scaled_cur)) {
        if (err_msg) *err_msg = "increment would overflow";
        return 0;
    }
    crdt_i128 next = 0;
    if (!pnAddI128Checked(scaled_cur, delta, &next)) {
        if (err_msg) *err_msg = "increment would overflow";
        return 0;
    }
    int is_neg = (delta < 0);
    crdt_u128 mag = is_neg ? ((crdt_u128)0 - (crdt_u128)delta) : (crdt_u128)delta;
    aaPNSlot *existing = pnFindOrAddSlot(c, deployment_id, writer_epoch, replid_tag, 0, NULL);
    crdt_u128 cur_acc = 0;
    if (existing) {
        cur_acc = is_neg ? existing->n_val : existing->p_val;
        if (!c->is_float) cur_acc *= PN_FP_SCALE;
    }
    crdt_u128 nv = 0;
    if (!pnAddU128Checked(cur_acc, mag, &nv)) {
        if (err_msg) *err_msg = "increment would overflow";
        return 0;
    }
    if (!pnUpgradeToFloat(c)) {
        if (err_msg) *err_msg = "increment would overflow";
        return 0;
    }
    int slot_err = PN_SLOT_OK;
    aaPNSlot *slot = pnFindOrAddSlot(c, deployment_id, writer_epoch, replid_tag, 1, &slot_err);
    if (!slot) {
        if (err_msg) *err_msg = pnSlotErrMsg(slot_err);
        return 0;
    }
    if (is_neg) {
        slot->n_val = nv;
        if (hlc > slot->n_hlc) slot->n_hlc = hlc;
    } else {
        slot->p_val = nv;
        if (hlc > slot->p_hlc) slot->p_hlc = hlc;
    }
    if (out_delta) pnEncodeDelta(c, slot, is_neg, out_delta);
    return 1;
}

int pnCounterOnReset(aaPNCounter *c, uint64_t reset_hlc, uint16_t reset_deployment) {
    if (!c || reset_hlc == 0) return 0;
    uint64_t next_reset_hlc = c->reset_hlc;
    uint16_t next_reset_deployment = c->reset_deployment;
    int changed = crdtMaxHlcUpdate(&next_reset_hlc, &next_reset_deployment, reset_hlc, reset_deployment);
    /* Validate archived/folded recomputation BEFORE mutating reset_hlc, base_val, or slots[]
     * so an overflow or OOM leaves c completely untouched (fail-closed, zero lost counts). */
    int rrc = pnResetArchivedAndFolded(c, next_reset_hlc, next_reset_deployment);
    if (rrc < 0) return -1;
    changed |= rrc;
    c->reset_hlc = next_reset_hlc;
    c->reset_deployment = next_reset_deployment;
    if (c->has_base && aaHlcCompare(c->base_hlc, c->base_deployment, c->reset_hlc, c->reset_deployment) <= 0) {
        c->has_base = 0;
        c->base_val = 0;
        c->base_hlc = 0;
        c->base_deployment = 0;
        changed = 1;
    }
    for (uint16_t i = 0; i < c->num_slots; i++) {
        aaPNSlot *s = &c->slots[i];
        if (s->p_hlc != 0 && aaHlcCompare(s->p_hlc, s->deployment_id, c->reset_hlc, c->reset_deployment) <= 0) {
            s->p_val = 0;
            s->p_hlc = 0;
            changed = 1;
        }
        if (s->n_hlc != 0 && aaHlcCompare(s->n_hlc, s->deployment_id, c->reset_hlc, c->reset_deployment) <= 0) {
            s->n_val = 0;
            s->n_hlc = 0;
            changed = 1;
        }
    }
    return changed;
}

int pnCounterIsEmptyAfterReset(const aaPNCounter *c) {
    if (!c) return 1;
    if (c->has_base || c->has_archived || c->num_folded > 0) return 0;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_hlc != 0 || c->slots[i].n_hlc != 0) return 0;
    }
    return 1;
}

static void pnMarkSlotIncomplete(const aaPNCounterGcOps *ops, const aaPNSlot *s) {
    if (ops->mark_writer_fold_incomplete) {
        ops->mark_writer_fold_incomplete(ops->ctx, s->deployment_id, s->writer_epoch, s->replid_tag);
    } else if (ops->mark_fold_incomplete) {
        ops->mark_fold_incomplete(ops->ctx);
    }
}

static int pnMarkRemainingRetiredIncomplete(const aaPNCounter *c,
                                            const aaPNCounterGcOps *ops,
                                            uint16_t start_idx,
                                            int has_global_canonical) {
    int legacy_called = 0;
    for (uint16_t j = start_idx; j < c->num_slots; j++) {
        const aaPNSlot *rs = &c->slots[j];
        int rcan = ops->is_canonical_for_writer
                       ? ops->is_canonical_for_writer(ops->ctx, rs->deployment_id,
                                                      rs->writer_epoch, rs->replid_tag)
                       : has_global_canonical;
        if (!rcan) continue;
        if (ops->query_writer_retired(ops->ctx, rs->deployment_id, rs->writer_epoch, rs->replid_tag) == 0) {
            continue;
        }
        if (ops->mark_writer_fold_incomplete) {
            ops->mark_writer_fold_incomplete(ops->ctx, rs->deployment_id, rs->writer_epoch, rs->replid_tag);
        } else if (ops->mark_fold_incomplete && !legacy_called) {
            ops->mark_fold_incomplete(ops->ctx);
            legacy_called = 1;
        }
    }
    return legacy_called;
}

size_t pnCounterGcArchive(aaPNCounter *c, const aaPNCounterGcOps *ops) {
    if (!c || !ops) return 0;
    size_t actions = 0;

    /* Phase 1: Fold retired slots on the global canonical folder, or per-slot
     * when is_canonical_for_writer permits (e.g. a live primary folding its own
     * superseded self_owned epoch-bump slots). Keep is_canonical_folder as the
     * fallback only when is_canonical_for_writer is NULL. */
    int has_global_canonical = (!ops->is_canonical_for_writer &&
                                ops->is_canonical_folder &&
                                ops->is_canonical_folder(ops->ctx));
    if ((ops->is_canonical_for_writer || has_global_canonical) &&
        ops->query_writer_retired && ops->alloc_fold_hlc && ops->emit_archive_delta) {
        uint16_t i = 0;
        while (i < c->num_slots) {
            const aaPNSlot *s = &c->slots[i];
            int can_fold = ops->is_canonical_for_writer
                               ? ops->is_canonical_for_writer(ops->ctx, s->deployment_id,
                                                              s->writer_epoch, s->replid_tag)
                               : has_global_canonical;
            if (!can_fold) {
                i++;
                continue;
            }
            uint64_t retired_hlc = ops->query_writer_retired(ops->ctx, s->deployment_id, s->writer_epoch, s->replid_tag);
            uint64_t max_w_hlc = (s->p_hlc > s->n_hlc) ? s->p_hlc : s->n_hlc;
            if (retired_hlc == 0) {
                i++;
                continue;
            }
            if (max_w_hlc > retired_hlc) {
                /* A backward clock step before retirement (e.g. mid-bump crash
                 * recovery using boot wall time) can leave retired_hlc below
                 * max_w_hlc. Wait until global_floor strictly passes max_w_hlc
                 * and mark this writer incomplete so the core does not prune it. */
                uint64_t gfloor = ops->query_global_floor ? ops->query_global_floor(ops->ctx) : 0;
                if (gfloor <= max_w_hlc) {
                    pnMarkSlotIncomplete(ops, s);
                    i++;
                    continue;
                }
            }
            if (pnFindFolded(c, s->deployment_id, s->writer_epoch, s->replid_tag) != NULL) {
                /* Already folded: defensively drop duplicate slot. */
                pnRemoveSlotAt(c, i);
                actions++;
                continue;
            }
            crdt_i128 next_archived = 0;
            if (!pnAddArchivedDeltaChecked(c->is_float, c->has_archived, c->archived_base,
                                           s->p_val, s->n_val, &next_archived)) {
                /* Signal incomplete fold for this writer so unrelated writers can still prune. */
                pnMarkSlotIncomplete(ops, s);
                i++; /* Fail-closed: leave slot untouched on overflow. */
                continue;
            }
            if (!pnReserveFolded(c, 1)) {
                pnMarkRemainingRetiredIncomplete(c, ops, i, has_global_canonical);
                break; /* Fail-closed: folded[] cap or OOM. */
            }
            uint64_t fold_hlc = 0;
            if (ops->alloc_fold_hlc(ops->ctx, &fold_hlc) != 0 || fold_hlc == 0) {
                if (!pnMarkRemainingRetiredIncomplete(c, ops, i, has_global_canonical) &&
                    ops->mark_fold_incomplete) {
                    ops->mark_fold_incomplete(ops->ctx);
                }
                break; /* Fail-closed: HLC borrow exhausted (server-wide). */
            }
            crdtBuf abuf;
            if (!pnCounterEncodeArchiveDelta(c->reset_hlc, c->reset_deployment,
                                             s->deployment_id, s->writer_epoch, s->replid_tag,
                                             s->p_val, s->n_val, max_w_hlc, fold_hlc,
                                             c->is_float, &abuf)) {
                pnMarkRemainingRetiredIncomplete(c, ops, i, has_global_canonical);
                break;
            }
            if (ops->emit_archive_delta(ops->ctx, (const char *)abuf.data, abuf.len, fold_hlc) != 0) {
                pnMarkRemainingRetiredIncomplete(c, ops, i, has_global_canonical);
                crdtBufFree(&abuf);
                break; /* Fail-closed: leave slot untouched if emit failed. */
            }
            crdtBufFree(&abuf);

            aaPNFoldedKey fk;
            memset(&fk, 0, sizeof(fk));
            fk.deployment_id = s->deployment_id;
            fk.writer_epoch = s->writer_epoch;
            fk.replid_tag = s->replid_tag;
            fk.max_writer_hlc = max_w_hlc;
            fk.folded_at_hlc = fold_hlc;
            fk.folded_p = s->p_val;
            fk.folded_n = s->n_val;

            c->archived_base = next_archived;
            c->has_archived = 1;
            pnAppendFoldedReserved(c, &fk);
            pnRemoveSlotAt(c, i);
            actions++;
        }
    }

    /* Phase 2: Purge settled folded[] markers STRICTLY on global_floor_hlc (never the
     * folded writer's region horizon) because fold_hlc is minted by the folding emitter;
     * using the writer's region clock could purge a marker before other regions receive
     * the OP_ARCHIVE frame, risking double-counting on late arrival. */
    if (ops->query_global_floor && c->num_folded > 0) {
        uint64_t gfloor = ops->query_global_floor(ops->ctx);
        if (gfloor > 0) {
            uint16_t w = 0;
            for (uint16_t i = 0; i < c->num_folded; i++) {
                if (c->folded[i].folded_at_hlc < gfloor) {
                    /* Track max writer HLC strictly on purge (not fold) so still-present folded[]
                     * entries keep their exact per-writer reset guards during mixed resets. */
                    crdtMaxHlcUpdate(&c->archived_max_writer_hlc,
                                     &c->archived_max_writer_deployment,
                                     c->folded[i].max_writer_hlc,
                                     c->folded[i].deployment_id);
                    if (c->folded[i].folded_at_hlc > c->purged_max_folded_at_hlc) {
                        c->purged_max_folded_at_hlc = c->folded[i].folded_at_hlc;
                    }
                    actions++;
                    continue;
                }
                c->folded[w++] = c->folded[i];
            }
            c->num_folded = w;
        }
    }
    return actions;
}

int pnCounterEncodeState(const aaPNCounter *c, crdtBuf *out) {
    crdtBufInit(out);
    uint8_t flags = (c->is_float ? PN_STATE_FLAG_FLOAT : 0) |
                    (c->has_base ? PN_STATE_FLAG_HAS_BASE : 0) |
                    (c->num_folded > 0 ? PN_STATE_FLAG_HAS_FOLDED : 0) |
                    (c->has_archived ? PN_STATE_FLAG_HAS_ARCHIVED : 0);
    if (!crdtBufPutU8(out, PN_STATE_VERSION) ||
        !crdtBufPutU8(out, flags) ||
        !crdtBufPutU64(out, c->reset_hlc) ||
        !crdtBufPutU16(out, c->reset_deployment)) {
        crdtBufFree(out);
        return 0;
    }
    if (c->has_base) {
        if (!crdtBufPutU64(out, c->base_hlc) ||
            !crdtBufPutU16(out, c->base_deployment) ||
            !pnPutU128(out, (crdt_u128)c->base_val)) {
            crdtBufFree(out);
            return 0;
        }
    }
    if (c->has_archived) {
        if (!pnPutU128(out, (crdt_u128)c->archived_base) ||
            !crdtBufPutU64(out, c->archived_max_writer_hlc) ||
            !crdtBufPutU16(out, c->archived_max_writer_deployment) ||
            !crdtBufPutU64(out, c->purged_max_folded_at_hlc)) {
            crdtBufFree(out);
            return 0;
        }
    }
    if (!crdtBufPutU16(out, c->num_slots)) {
        crdtBufFree(out);
        return 0;
    }
    for (uint16_t i = 0; i < c->num_slots; i++) {
        const aaPNSlot *s = &c->slots[i];
        if (!crdtBufPutU16(out, s->deployment_id) ||
            !crdtBufPutU64(out, s->writer_epoch) ||
            !crdtBufPutU64(out, s->replid_tag) ||
            !crdtBufPutU64(out, s->p_hlc) ||
            !crdtBufPutU64(out, s->n_hlc) ||
            !pnPutU128(out, s->p_val) ||
            !pnPutU128(out, s->n_val)) {
            crdtBufFree(out);
            return 0;
        }
    }
    if (c->num_folded > 0) {
        if (!crdtBufPutU16(out, c->num_folded)) {
            crdtBufFree(out);
            return 0;
        }
        for (uint16_t i = 0; i < c->num_folded; i++) {
            const aaPNFoldedKey *fk = &c->folded[i];
            if (!crdtBufPutU16(out, fk->deployment_id) ||
                !crdtBufPutU64(out, fk->writer_epoch) ||
                !crdtBufPutU64(out, fk->replid_tag) ||
                !crdtBufPutU64(out, fk->max_writer_hlc) ||
                !crdtBufPutU64(out, fk->folded_at_hlc) ||
                !pnPutU128(out, fk->folded_p) ||
                !pnPutU128(out, fk->folded_n)) {
                crdtBufFree(out);
                return 0;
            }
        }
    }
    return 1;
}

aaPNCounter *pnCounterDecodeState(const char *buf, size_t len) {
    crdtReader r;
    crdtReaderInit(&r, buf, len);
    uint8_t ver = 0, flags = 0;
    if (!crdtReadU8(&r, &ver) || (ver != 1 && ver != 2 && ver != PN_STATE_VERSION) ||
        !crdtReadU8(&r, &flags)) {
        return NULL;
    }
    if ((flags & ~PN_STATE_ALL_FLAGS) != 0) return NULL;
    if (ver < 3 && (flags & (PN_STATE_FLAG_HAS_FOLDED | PN_STATE_FLAG_HAS_ARCHIVED)) != 0) {
        return NULL;
    }
    if ((flags & PN_STATE_FLAG_HAS_FOLDED) && !(flags & PN_STATE_FLAG_HAS_ARCHIVED)) {
        return NULL;
    }

    aaPNCounter *c = pnCounterCreate();
    if (!c) return NULL;
    c->is_float = (flags & PN_STATE_FLAG_FLOAT) ? 1 : 0;
    c->has_base = (flags & PN_STATE_FLAG_HAS_BASE) ? 1 : 0;
    c->has_archived = (flags & PN_STATE_FLAG_HAS_ARCHIVED) ? 1 : 0;

    if (!crdtReadU64(&r, &c->reset_hlc) || !crdtReadU16(&r, &c->reset_deployment)) goto err;
    if (c->has_base) {
        if (!crdtReadU64(&r, &c->base_hlc) || !crdtReadU16(&r, &c->base_deployment)) goto err;
        if (ver >= 2 || c->is_float) {
            crdt_u128 bv = 0;
            if (!pnReadU128(&r, &bv)) goto err;
            c->base_val = (crdt_i128)bv;
        } else {
            int64_t bv = 0;
            if (!crdtReadI64(&r, &bv)) goto err;
            c->base_val = (crdt_i128)bv;
        }
    }
    if (c->has_archived) {
        /* Note: archived_base == 0 is explicitly permitted when retired writers net to zero. */
        crdt_u128 ab = 0;
        if (!pnReadU128(&r, &ab) ||
            !crdtReadU64(&r, &c->archived_max_writer_hlc) ||
            !crdtReadU16(&r, &c->archived_max_writer_deployment) ||
            !crdtReadU64(&r, &c->purged_max_folded_at_hlc)) goto err;
        c->archived_base = (crdt_i128)ab;
    }
    uint16_t n = 0;
    _Static_assert(AA_MAX_PN_SLOTS_HARD == UINT16_MAX, "PN_STATE_VERSION 3 num_slots is uint16_t");
    if (!crdtReadU16(&r, &n)) goto err;
    for (uint16_t i = 0; i < n; i++) {
        uint16_t rid = 0;
        uint64_t wepoch = 0, rtag = 0;
        uint64_t ph = 0, nh = 0;
        crdt_u128 pv = 0, nv = 0;
        if (!crdtReadU16(&r, &rid)) goto err;
        if (ver >= 2) {
            if (!crdtReadU64(&r, &wepoch) || !crdtReadU64(&r, &rtag)) goto err;
        }
        if (!crdtReadU64(&r, &ph) || !crdtReadU64(&r, &nh)) goto err;
        if (ver >= 2 || c->is_float) {
            if (!pnReadU128(&r, &pv) || !pnReadU128(&r, &nv)) goto err;
        } else {
            uint64_t p64 = 0, n64 = 0;
            if (!crdtReadU64(&r, &p64) || !crdtReadU64(&r, &n64)) goto err;
            pv = p64;
            nv = n64;
        }
        if (ver >= 3 && pnFindOrAddSlot(c, rid, wepoch, rtag, 0, NULL) != NULL) goto err;
        aaPNSlot *s = pnFindOrAddSlot(c, rid, wepoch, rtag, 1, NULL);
        if (!s) goto err;
        s->p_hlc = ph;
        s->n_hlc = nh;
        s->p_val = pv;
        s->n_val = nv;
    }
    if (flags & PN_STATE_FLAG_HAS_FOLDED) {
        uint16_t nf = 0;
        if (!crdtReadU16(&r, &nf) || nf == 0 || (uint32_t)nf > AA_MAX_PN_FOLDED) goto err;
        if (!pnReserveFolded(c, nf)) goto err;
        for (uint16_t i = 0; i < nf; i++) {
            aaPNFoldedKey fk;
            memset(&fk, 0, sizeof(fk));
            if (!crdtReadU16(&r, &fk.deployment_id) ||
                !crdtReadU64(&r, &fk.writer_epoch) ||
                !crdtReadU64(&r, &fk.replid_tag) ||
                !crdtReadU64(&r, &fk.max_writer_hlc) ||
                !crdtReadU64(&r, &fk.folded_at_hlc) ||
                !pnReadU128(&r, &fk.folded_p) ||
                !pnReadU128(&r, &fk.folded_n)) {
                goto err;
            }
            if (pnFindFolded(c, fk.deployment_id, fk.writer_epoch, fk.replid_tag) != NULL) goto err;
            if (pnFindOrAddSlot(c, fk.deployment_id, fk.writer_epoch, fk.replid_tag, 0, NULL) != NULL) goto err;
            pnAppendFoldedReserved(c, &fk);
        }
    }
    if (c->is_float) {
        crdt_i128 lim = pnFpMaxMag();
        if (c->has_base && (c->base_val > lim || c->base_val < -lim)) goto err;
        if (c->has_archived && (c->archived_base > lim || c->archived_base < -lim)) goto err;
    }
    crdt_u128 ulim = c->is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_val > ulim || c->slots[i].n_val > ulim) goto err;
    }
    for (uint16_t i = 0; i < c->num_folded; i++) {
        if (c->folded[i].folded_p > ulim || c->folded[i].folded_n > ulim) goto err;
    }
    crdt_i128 check_total = 0;
    if (!pnEvalRawChecked(c, &check_total)) goto err;
    if (r.p != r.end) goto err;
    return c;
err:
    pnCounterFree(c);
    return NULL;
}

typedef struct pnArchiveFields {
    uint64_t delta_reset_hlc;
    uint16_t delta_reset_deployment;
    uint16_t writer_deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    crdt_u128 frame_p;
    crdt_u128 frame_n;
    uint64_t max_writer_hlc;
    uint64_t fold_hlc;
    uint8_t frame_is_float;
} pnArchiveFields;

static int pnParseArchiveFields(crdtReader *r, pnArchiveFields *out) {
    if (!crdtReadU64(r, &out->delta_reset_hlc) ||
        !crdtReadU16(r, &out->delta_reset_deployment) ||
        !crdtReadU16(r, &out->writer_deployment_id) ||
        !crdtReadU64(r, &out->writer_epoch) ||
        !crdtReadU64(r, &out->replid_tag) ||
        !pnReadU128(r, &out->frame_p) ||
        !pnReadU128(r, &out->frame_n) ||
        !crdtReadU64(r, &out->max_writer_hlc) ||
        !crdtReadU64(r, &out->fold_hlc) ||
        !crdtReadU8(r, &out->frame_is_float)) {
        return 0;
    }
    if (r->p != r->end) return 0;
    if (out->delta_reset_hlc == 0 && out->delta_reset_deployment != 0) return 0;
    if (out->writer_deployment_id == 0 || out->fold_hlc == 0 || out->frame_is_float > 1) return 0;
    crdt_u128 frame_ulim = out->frame_is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
    if (out->frame_p > frame_ulim || out->frame_n > frame_ulim) return 0;
    return 1;
}

int pnClassifyDelta(const char *delta, size_t delta_len) {
    if (!delta || delta_len == 0) return -1;
    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t op = 0;
    if (!crdtReadU8(&r, &op)) return -1;
    if (op == PN_DELTA_OP_ARCHIVE) {
        if (delta_len != PN_DELTA_ARCHIVE_BYTES) return -1;
        pnArchiveFields af;
        memset(&af, 0, sizeof(af));
        return pnParseArchiveFields(&r, &af) ? 1 : -1;
    }
    uint8_t flags = 0;
    if (!crdtReadU8(&r, &flags)) return -1;
    uint64_t v64 = 0, drh = 0, e = 0, tag = 0;
    uint16_t drd = 0;
    crdt_u128 v128 = 0;
    int incoming_float = 0;
    if (op == PN_DELTA_OP_P_INT || op == PN_DELTA_OP_N_INT) {
        if (!crdtReadU64(&r, &v64) || !crdtReadU64(&r, &drh)) return -1;
        v128 = v64;
    } else if (op == PN_DELTA_OP_P_FP128 || op == PN_DELTA_OP_N_FP128) {
        if (!pnReadU128(&r, &v128) || !crdtReadU64(&r, &drh)) return -1;
        incoming_float = 1;
    } else if (op == PN_DELTA_OP_P_INT128 || op == PN_DELTA_OP_N_INT128) {
        if (!pnReadU128(&r, &v128) || !crdtReadU64(&r, &drh) ||
            !crdtReadU16(&r, &drd) || !crdtReadU64(&r, &e) || !crdtReadU64(&r, &tag)) {
            return -1;
        }
    } else if (op == PN_DELTA_OP_P_FP128_V2 || op == PN_DELTA_OP_N_FP128_V2) {
        if (!pnReadU128(&r, &v128) || !crdtReadU64(&r, &drh) ||
            !crdtReadU16(&r, &drd) || !crdtReadU64(&r, &e) || !crdtReadU64(&r, &tag)) {
            return -1;
        }
        incoming_float = 1;
    } else {
        return -1;
    }
    if (r.p != r.end) return -1;
    if (v128 > (incoming_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX)) return -1;
    return 0;
}

static int pnMergeArchiveDelta(aaPNCounter *c,
                               crdtReader *r,
                               uint64_t remote_hlc,
                               uint16_t remote_deployment) {
    (void)remote_hlc;
    (void)remote_deployment;
    pnArchiveFields af;
    memset(&af, 0, sizeof(af));
    if (!pnParseArchiveFields(r, &af)) return -1;
    uint64_t delta_reset_hlc = af.delta_reset_hlc;
    uint16_t delta_reset_deployment = af.delta_reset_deployment;
    uint16_t writer_deployment_id = af.writer_deployment_id;
    uint64_t writer_epoch = af.writer_epoch;
    uint64_t replid_tag = af.replid_tag;
    crdt_u128 frame_p = af.frame_p;
    crdt_u128 frame_n = af.frame_n;
    uint64_t max_writer_hlc = af.max_writer_hlc;
    uint64_t fold_hlc = af.fold_hlc;
    uint8_t frame_is_float = af.frame_is_float;

    if (frame_is_float && !c->is_float && !pnCanUpgradeToFloat(c, NULL, NULL)) return -1;
    if (!frame_is_float && c->is_float) {
        crdt_u128 max_unscaled = (crdt_u128)pnFpMaxMag() / PN_FP_SCALE;
        if (frame_p > max_unscaled || frame_n > max_unscaled) return -1;
    }

    aaPNCounter hdr_bak;
    aaPNSlot *slots_bak = NULL;
    aaPNFoldedKey *folded_bak = NULL;
    if (!pnSnapshotAlloc(c, &hdr_bak, &slots_bak, &folded_bak)) return -1;

    int changed = 0;
    /* Disallow forward whole-counter reset via MAINTENANCE OP_ARCHIVE frames (MAINT-07).
     * If an archive overtakes a causal DEL tombstone, stream retries once DEL arrives. */
    if (delta_reset_hlc > 0 &&
        aaHlcCompare(delta_reset_hlc, delta_reset_deployment, c->reset_hlc, c->reset_deployment) > 0) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }

    /* Floor guard: compare max_writer_hlc (NOT fold_hlc) against max(reset, base).
     * Blind SET advances base_hlc without bumping reset_hlc, and fold_hlc is minted
     * later during compaction, so checking only reset_hlc or fold_hlc would let a
     * pre-reset or pre-SET retired slot fold onto the newer counter value. */
    uint64_t floor_hlc = 0;
    uint16_t floor_deployment = 0;
    pnEffectiveFloor(c, &floor_hlc, &floor_deployment);
    if (aaHlcCompare(max_writer_hlc, writer_deployment_id, floor_hlc, floor_deployment) <= 0) {
        crdt_free(slots_bak);
        crdt_free(folded_bak);
        return changed;
    }

    /* Crossing OP_ARCHIVE race guard: if two emitters fold the same writer at different
     * fold_hlc values (e.g. asymmetric ejection), advance folded_at_hlc to max() so this
     * marker stays held until global_floor_hlc passes both frames and avoids double-counting. */
    aaPNFoldedKey *existing_fk = pnFindFolded(c, writer_deployment_id, writer_epoch, replid_tag);
    if (existing_fk) {
        if (fold_hlc > existing_fk->folded_at_hlc) {
            existing_fk->folded_at_hlc = fold_hlc;
            changed = 1;
        }
        if (max_writer_hlc > existing_fk->max_writer_hlc) {
            existing_fk->max_writer_hlc = max_writer_hlc;
        }
        crdt_free(slots_bak);
        crdt_free(folded_bak);
        return changed;
    }

    if (!pnReserveFolded(c, 1)) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }

    if (frame_is_float && !c->is_float) {
        if (!pnUpgradeToFloat(c)) {
            pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        changed = 1;
    }

    aaPNSlot *s = pnFindOrAddSlot(c, writer_deployment_id, writer_epoch, replid_tag, 0, NULL);
    crdt_u128 eff_p = s ? s->p_val : frame_p;
    crdt_u128 eff_n = s ? s->n_val : frame_n;
    if (!s && !frame_is_float && c->is_float) {
        /* Missing slot: scale unscaled int frame into float domain; existing slot is already scaled. */
        eff_p *= PN_FP_SCALE;
        eff_n *= PN_FP_SCALE;
    }
    uint64_t eff_max_hlc = max_writer_hlc;
    if (s) {
        uint64_t smax = (s->p_hlc > s->n_hlc) ? s->p_hlc : s->n_hlc;
        if (smax > eff_max_hlc) eff_max_hlc = smax;
    }

    crdt_i128 next_archived = 0;
    if (!pnAddArchivedDeltaChecked(c->is_float, c->has_archived, c->archived_base,
                                   eff_p, eff_n, &next_archived)) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }

    aaPNFoldedKey fk;
    memset(&fk, 0, sizeof(fk));
    fk.deployment_id = writer_deployment_id;
    fk.writer_epoch = writer_epoch;
    fk.replid_tag = replid_tag;
    fk.max_writer_hlc = eff_max_hlc;
    fk.folded_at_hlc = fold_hlc;
    fk.folded_p = eff_p;
    fk.folded_n = eff_n;

    c->archived_base = next_archived;
    c->has_archived = 1;
    if (s) pnRemoveSlotAt(c, (uint16_t)(s - c->slots));
    pnAppendFoldedReserved(c, &fk);

    crdt_i128 check_total = 0;
    if (!pnEvalRawChecked(c, &check_total)) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }
    crdt_free(slots_bak);
    crdt_free(folded_bak);
    return 1;
}

int pnCounterMergeDeltaEx(aaPNCounter *c,
                          const char *delta,
                          size_t delta_len,
                          uint64_t remote_hlc,
                          uint16_t remote_deployment,
                          uint64_t writer_epoch,
                          uint64_t replid_tag,
                          int *out_err) {
    if (out_err) *out_err = PN_SLOT_OK;
    if (!c || !delta || delta_len == 0) return -1;
    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t op = 0, flags = 0;
    if (!crdtReadU8(&r, &op)) return -1;
    if (op == PN_DELTA_OP_ARCHIVE) {
        return pnMergeArchiveDelta(c, &r, remote_hlc, remote_deployment);
    }

    uint64_t delta_reset_hlc = 0;
    uint16_t delta_reset_deployment = 0;
    uint64_t eff_epoch = writer_epoch;
    uint64_t eff_tag = replid_tag;
    crdt_u128 incoming_val = 0;
    int incoming_float = 0;
    int is_neg = 0;

    if (!crdtReadU8(&r, &flags)) return -1;
    if (op == PN_DELTA_OP_P_INT || op == PN_DELTA_OP_N_INT) {
        uint64_t v64 = 0;
        if (!crdtReadU64(&r, &v64) || !crdtReadU64(&r, &delta_reset_hlc)) return -1;
        incoming_val = v64;
        is_neg = (op == PN_DELTA_OP_N_INT);
    } else if (op == PN_DELTA_OP_P_FP128 || op == PN_DELTA_OP_N_FP128) {
        if (!pnReadU128(&r, &incoming_val) || !crdtReadU64(&r, &delta_reset_hlc)) return -1;
        incoming_float = 1;
        is_neg = (op == PN_DELTA_OP_N_FP128);
    } else if (op == PN_DELTA_OP_P_INT128 || op == PN_DELTA_OP_N_INT128) {
        if (!pnReadU128(&r, &incoming_val) ||
            !crdtReadU64(&r, &delta_reset_hlc) ||
            !crdtReadU16(&r, &delta_reset_deployment) ||
            !crdtReadU64(&r, &eff_epoch) ||
            !crdtReadU64(&r, &eff_tag)) {
            return -1;
        }
        is_neg = (op == PN_DELTA_OP_N_INT128);
    } else if (op == PN_DELTA_OP_P_FP128_V2 || op == PN_DELTA_OP_N_FP128_V2) {
        if (!pnReadU128(&r, &incoming_val) ||
            !crdtReadU64(&r, &delta_reset_hlc) ||
            !crdtReadU16(&r, &delta_reset_deployment) ||
            !crdtReadU64(&r, &eff_epoch) ||
            !crdtReadU64(&r, &eff_tag)) {
            return -1;
        }
        incoming_float = 1;
        is_neg = (op == PN_DELTA_OP_N_FP128_V2);
    } else {
        return -1;
    }
    if (r.p != r.end) return -1;
    if (incoming_val > (incoming_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX)) return -1;
    if (incoming_float && !c->is_float && !pnCanUpgradeToFloat(c, NULL, NULL)) return -1;
    if (!incoming_float && c->is_float && incoming_val > (crdt_u128)pnFpMaxMag() / PN_FP_SCALE) return -1;

    aaPNCounter hdr_bak;
    aaPNSlot *slots_bak = NULL;
    aaPNFoldedKey *folded_bak = NULL;
    if (!pnSnapshotAlloc(c, &hdr_bak, &slots_bak, &folded_bak)) return -1;

    int changed = 0;
    if ((flags & PN_DELTA_FLAG_HAS_RESET) &&
        aaHlcCompare(delta_reset_hlc, delta_reset_deployment, c->reset_hlc, c->reset_deployment) > 0) {
        int rrc = pnCounterOnReset(c, delta_reset_hlc, delta_reset_deployment);
        if (rrc < 0) {
            pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        changed |= rrc;
    }
    /* Match pnCounterMergeObject() by enforcing max(reset, base) so a delayed delta
     * from before a blind SET base_hlc cannot resurrect onto the newer string base. */
    uint64_t floor_hlc = 0;
    uint16_t floor_deployment = 0;
    pnEffectiveFloor(c, &floor_hlc, &floor_deployment);
    if (aaHlcCompare(remote_hlc, remote_deployment, floor_hlc, floor_deployment) <= 0) {
        crdt_free(slots_bak);
        crdt_free(folded_bak);
        return changed;
    }
    /* Never let a delayed pre-fold delta recreate a slot already folded into archived_base. */
    if (pnFindFolded(c, remote_deployment, eff_epoch, eff_tag) != NULL) {
        crdt_free(slots_bak);
        crdt_free(folded_bak);
        return changed;
    }
    if (incoming_float && !c->is_float) {
        if (!pnUpgradeToFloat(c)) {
            pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        changed = 1;
    } else if (!incoming_float && c->is_float) {
        incoming_val *= PN_FP_SCALE;
    }

    int slot_err = PN_SLOT_OK;
    aaPNSlot *s = pnFindOrAddSlot(c, remote_deployment, eff_epoch, eff_tag, 1, &slot_err);
    if (!s) {
        if (out_err) *out_err = slot_err;
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }

    if (is_neg) {
        if (incoming_val > s->n_val || (incoming_val == s->n_val && remote_hlc > s->n_hlc)) {
            s->n_val = incoming_val;
            if (remote_hlc > s->n_hlc) s->n_hlc = remote_hlc;
            changed = 1;
        }
    } else {
        if (incoming_val > s->p_val || (incoming_val == s->p_val && remote_hlc > s->p_hlc)) {
            s->p_val = incoming_val;
            if (remote_hlc > s->p_hlc) s->p_hlc = remote_hlc;
            changed = 1;
        }
    }

    crdt_i128 check_total = 0;
    if (!pnEvalRawChecked(c, &check_total)) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }
    crdt_free(slots_bak);
    crdt_free(folded_bak);
    return changed;
}

int pnCounterMergeDelta(aaPNCounter *c,
                        const char *delta,
                        size_t delta_len,
                        uint64_t remote_hlc,
                        uint16_t remote_deployment,
                        uint64_t writer_epoch,
                        uint64_t replid_tag) {
    return pnCounterMergeDeltaEx(c, delta, delta_len, remote_hlc, remote_deployment,
                                 writer_epoch, replid_tag, NULL);
}

int pnCounterMergeObjectEx(aaPNCounter *dst, const aaPNCounter *src, int *out_err) {
    if (out_err) *out_err = PN_SLOT_OK;
    if (!dst || !src) return -1;
    if (src->is_float && !dst->is_float && !pnCanUpgradeToFloat(dst, NULL, NULL)) return -1;

    aaPNCounter hdr_bak;
    aaPNSlot *slots_bak = NULL;
    aaPNFoldedKey *folded_bak = NULL;
    if (!pnSnapshotAlloc(dst, &hdr_bak, &slots_bak, &folded_bak)) return -1;

    int changed = 0;
    int dst_was_empty = (!dst->has_base && !dst->has_archived &&
                         dst->num_slots == 0 && dst->num_folded == 0);
    if (src->reset_hlc > 0) {
        int rrc = pnCounterOnReset(dst, src->reset_hlc, src->reset_deployment);
        if (rrc < 0) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        changed |= rrc;
    }
    if (src->is_float && !dst->is_float) {
        if (!pnUpgradeToFloat(dst)) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        changed = 1;
    }
    int scale_src = (!src->is_float && dst->is_float);
    crdt_u128 max_unscaled = (crdt_u128)pnFpMaxMag() / PN_FP_SCALE;

    /* Adopt base if surviving reset_hlc and dst doesn't have a newer base */
    if (src->has_base &&
        aaHlcCompare(src->base_hlc, src->base_deployment, dst->reset_hlc, dst->reset_deployment) > 0) {
        crdt_i128 sbv = src->base_val;
        if (scale_src) {
            if (!pnMulScaleChecked(sbv, &sbv)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
        }
        if (!dst->has_base ||
            aaHlcCompare(src->base_hlc, src->base_deployment, dst->base_hlc, dst->base_deployment) > 0) {
            dst->has_base = 1;
            dst->base_hlc = src->base_hlc;
            dst->base_deployment = src->base_deployment;
            dst->base_val = sbv;
            /* A newer blind SET base@base_hlc resets any pre-base increments without deleting the new base itself */
            if (pnResetArchivedAndFolded(dst, dst->base_hlc, dst->base_deployment) < 0) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            for (uint16_t k = 0; k < dst->num_slots; k++) {
                aaPNSlot *ds = &dst->slots[k];
                if (ds->p_hlc != 0 && aaHlcCompare(ds->p_hlc, ds->deployment_id, dst->base_hlc, dst->base_deployment) <= 0) {
                    ds->p_val = 0; ds->p_hlc = 0;
                }
                if (ds->n_hlc != 0 && aaHlcCompare(ds->n_hlc, ds->deployment_id, dst->base_hlc, dst->base_deployment) <= 0) {
                    ds->n_val = 0; ds->n_hlc = 0;
                }
            }
            changed = 1;
        }
    }

    uint64_t floor_hlc = dst->reset_hlc;
    uint16_t floor_deployment = dst->reset_deployment;
    if (dst->has_base && aaHlcCompare(dst->base_hlc, dst->base_deployment, floor_hlc, floor_deployment) > 0) {
        floor_hlc = dst->base_hlc;
        floor_deployment = dst->base_deployment;
    }

    int src_reset_ge_dst = (aaHlcCompare(src->reset_hlc, src->reset_deployment,
                                         dst->reset_hlc, dst->reset_deployment) >= 0);
    int src_base_ge_dst = (!dst->has_base ||
                           (src->has_base &&
                            aaHlcCompare(src->base_hlc, src->base_deployment,
                                         dst->base_hlc, dst->base_deployment) >= 0));

    /* Reconcile archived_base and transient folded[] markers with zero double/lost counts.
     * Purging strictly past global_floor_hlc induces a prefix order on purged_max_folded_at_hlc:
     * when one node purged further ahead than the other, verifying the lagging node's purged
     * prefix through the higher watermark preserves convergence while failing closed on tampering. */
    uint64_t skip_folded_le_hlc = 0;
    int skip_src_archived = (src->has_archived &&
                             (!src_reset_ge_dst || !src_base_ge_dst) &&
                             aaHlcCompare(src->archived_max_writer_hlc,
                                          src->archived_max_writer_deployment,
                                          floor_hlc, floor_deployment) <= 0);
    /* Keep dst's purged watermark when skipping stale src archived history so
     * already-purged writers still in src->folded[] are not re-added. */
    if (skip_src_archived && dst->has_archived && dst->purged_max_folded_at_hlc > 0)
        skip_folded_le_hlc = dst->purged_max_folded_at_hlc;
    if (!skip_src_archived && dst->has_archived && src->has_archived) {
        uint64_t wm_d = dst->purged_max_folded_at_hlc;
        uint64_t wm_s = src->purged_max_folded_at_hlc;
        crdt_i128 dst_purged = 0;
        crdt_i128 src_purged = 0;
        if (!pnComputePurgedArchived256(dst, 0, dst->is_float, &dst_purged) ||
            !pnComputePurgedArchived256(src, scale_src, dst->is_float, &src_purged)) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        if (wm_d == wm_s) {
            if (dst_purged != src_purged) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            if (crdtMaxHlcUpdate(&dst->archived_max_writer_hlc,
                                 &dst->archived_max_writer_deployment,
                                 src->archived_max_writer_hlc,
                                 src->archived_max_writer_deployment)) {
                changed = 1;
            }
        } else if (wm_d > wm_s) {
            crdt_i128 src_prefix = 0;
            if (!pnComputePrefixArchived256(src, wm_d, scale_src, dst->is_float, &src_prefix) ||
                src_prefix != dst_purged) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            if (crdtMaxHlcUpdate(&dst->archived_max_writer_hlc,
                                 &dst->archived_max_writer_deployment,
                                 src->archived_max_writer_hlc,
                                 src->archived_max_writer_deployment)) {
                changed = 1;
            }
            skip_folded_le_hlc = wm_d;
        } else {
            crdt_i128 dst_prefix = 0;
            crdt_i128 new_arch = 0;
            if (!pnComputePrefixArchived256(dst, wm_s, 0, dst->is_float, &dst_prefix) ||
                dst_prefix != src_purged ||
                !pnAddFoldedOverCutoff256(src_purged, dst->folded, dst->num_folded,
                                          wm_s, dst->is_float, &new_arch)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            uint16_t kw = 0;
            for (uint16_t i = 0; i < dst->num_folded; i++) {
                if (dst->folded[i].folded_at_hlc <= wm_s) {
                    crdtMaxHlcUpdate(&dst->archived_max_writer_hlc,
                                     &dst->archived_max_writer_deployment,
                                     dst->folded[i].max_writer_hlc,
                                     dst->folded[i].deployment_id);
                    continue;
                }
                dst->folded[kw++] = dst->folded[i];
            }
            dst->num_folded = kw;
            dst->archived_base = new_arch;
            dst->purged_max_folded_at_hlc = wm_s;
            crdtMaxHlcUpdate(&dst->archived_max_writer_hlc,
                             &dst->archived_max_writer_deployment,
                             src->archived_max_writer_hlc,
                             src->archived_max_writer_deployment);
            skip_folded_le_hlc = wm_s;
            changed = 1;
        }
    } else if (!skip_src_archived && !dst->has_archived && dst->num_folded == 0 && src->has_archived) {
        if (src->num_folded == 0) {
            if (src_reset_ge_dst && src_base_ge_dst) {
                crdt_i128 sarch = src->archived_base;
                if (scale_src && !pnMulScaleChecked(sarch, &sarch)) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                    return -1;
                }
                dst->has_archived = 1;
                dst->archived_base = sarch;
                dst->archived_max_writer_hlc = src->archived_max_writer_hlc;
                dst->archived_max_writer_deployment = src->archived_max_writer_deployment;
                dst->purged_max_folded_at_hlc = src->purged_max_folded_at_hlc;
                changed = 1;
            }
        } else if (dst_was_empty && src_reset_ge_dst) {
            crdt_i128 sarch = src->archived_base;
            if (scale_src && !pnMulScaleChecked(sarch, &sarch)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            dst->has_archived = 1;
            dst->archived_base = sarch;
            dst->archived_max_writer_hlc = src->archived_max_writer_hlc;
            dst->archived_max_writer_deployment = src->archived_max_writer_deployment;
            dst->purged_max_folded_at_hlc = src->purged_max_folded_at_hlc;
            if (!pnReserveFolded(dst, src->num_folded)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            for (uint16_t i = 0; i < src->num_folded; i++) {
                aaPNFoldedKey fk = src->folded[i];
                if (scale_src) {
                    if (fk.folded_p > max_unscaled || fk.folded_n > max_unscaled) {
                        pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                        return -1;
                    }
                    fk.folded_p *= PN_FP_SCALE;
                    fk.folded_n *= PN_FP_SCALE;
                }
                pnAppendFoldedReserved(dst, &fk);
            }
            /* Skip pnResetArchivedAndFolded() when floor_hlc does not exceed src's own floor
             * (reset_hlc or initial base_hlc); otherwise recomputing from src->folded[] alone
             * would drop writers that src had already folded and purged into archived_base. */
            uint64_t src_floor_hlc = src->reset_hlc;
            uint16_t src_floor_deployment = src->reset_deployment;
            if (src->has_base &&
                aaHlcCompare(src->base_hlc, src->base_deployment, src_floor_hlc, src_floor_deployment) > 0) {
                src_floor_hlc = src->base_hlc;
                src_floor_deployment = src->base_deployment;
            }
            if (aaHlcCompare(floor_hlc, floor_deployment, src_floor_hlc, src_floor_deployment) > 0) {
                if (pnResetArchivedAndFolded(dst, floor_hlc, floor_deployment) < 0) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                    return -1;
                }
            }
            changed = 1;
        } else if (src_reset_ge_dst && src_base_ge_dst) {
            /* Extract only already-purged portion from src->archived_base so src->folded[] loop
             * below cannot double-count transient markers; active non-retired dst slots are allowed. */
            crdt_i128 purged_part = 0;
            if (!pnComputePurgedArchived256(src, scale_src, dst->is_float, &purged_part)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            if (purged_part != 0) {
                dst->has_archived = 1;
                dst->archived_base = purged_part;
                dst->archived_max_writer_hlc = src->archived_max_writer_hlc;
                dst->archived_max_writer_deployment = src->archived_max_writer_deployment;
                dst->purged_max_folded_at_hlc = src->purged_max_folded_at_hlc;
                changed = 1;
            }
        }
        /* If src was behind dst's reset/base floor so its archived_base was not adopted,
         * fail closed when a non-zero purged portion contains a writer newer than floor_hlc
         * rather than silently dropping that retired writer's delta. */
        if (!dst->has_archived && (!src_reset_ge_dst || !src_base_ge_dst)) {
            crdt_i128 purged_part = 0;
            if (!pnComputePurgedArchived256(src, scale_src, dst->is_float, &purged_part) ||
                (purged_part != 0 &&
                 aaHlcCompare(src->archived_max_writer_hlc, src->archived_max_writer_deployment,
                              floor_hlc, floor_deployment) > 0)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
        }
    }

    for (uint16_t i = 0; i < src->num_folded; i++) {
        const aaPNFoldedKey *sfk = &src->folded[i];
        if (skip_folded_le_hlc > 0 && sfk->folded_at_hlc <= skip_folded_le_hlc) {
            aaPNSlot *ds = pnFindOrAddSlot(dst, sfk->deployment_id, sfk->writer_epoch, sfk->replid_tag, 0, NULL);
            if (ds) {
                pnRemoveSlotAt(dst, (uint16_t)(ds - dst->slots));
                changed = 1;
            }
            continue;
        }
        if (aaHlcCompare(sfk->max_writer_hlc, sfk->deployment_id, floor_hlc, floor_deployment) <= 0) {
            continue;
        }
        aaPNFoldedKey *dfk = pnFindFolded(dst, sfk->deployment_id, sfk->writer_epoch, sfk->replid_tag);
        if (dfk) {
            /* Crossing OP_ARCHIVE race guard: retain max folded_at_hlc across both sides so
             * neither node purges early while the higher-hlc archive frame is still in flight. */
            if (sfk->folded_at_hlc > dfk->folded_at_hlc) {
                dfk->folded_at_hlc = sfk->folded_at_hlc;
                changed = 1;
            }
            if (sfk->max_writer_hlc > dfk->max_writer_hlc) {
                dfk->max_writer_hlc = sfk->max_writer_hlc;
            }
            continue;
        }
        if (!pnReserveFolded(dst, 1)) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        aaPNSlot *ds = pnFindOrAddSlot(dst, sfk->deployment_id, sfk->writer_epoch, sfk->replid_tag, 0, NULL);
        crdt_u128 eff_p = 0, eff_n = 0;
        uint64_t eff_max_hlc = sfk->max_writer_hlc;
        if (ds) {
            eff_p = ds->p_val;
            eff_n = ds->n_val;
            uint64_t dmax = (ds->p_hlc > ds->n_hlc) ? ds->p_hlc : ds->n_hlc;
            if (dmax > eff_max_hlc) eff_max_hlc = dmax;
        } else {
            eff_p = sfk->folded_p;
            eff_n = sfk->folded_n;
            if (scale_src) {
                if (eff_p > max_unscaled || eff_n > max_unscaled) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                    return -1;
                }
                eff_p *= PN_FP_SCALE;
                eff_n *= PN_FP_SCALE;
            }
        }
        crdt_i128 next_archived = 0;
        if (!pnAddArchivedDeltaChecked(dst->is_float, dst->has_archived, dst->archived_base,
                                       eff_p, eff_n, &next_archived)) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
            return -1;
        }
        aaPNFoldedKey nfk = *sfk;
        nfk.max_writer_hlc = eff_max_hlc;
        nfk.folded_p = eff_p;
        nfk.folded_n = eff_n;

        dst->archived_base = next_archived;
        dst->has_archived = 1;
        if (ds) pnRemoveSlotAt(dst, (uint16_t)(ds - dst->slots));
        pnAppendFoldedReserved(dst, &nfk);
        changed = 1;
    }

    for (uint16_t i = 0; i < src->num_slots; i++) {
        const aaPNSlot *ss = &src->slots[i];
        if (pnFindFolded(dst, ss->deployment_id, ss->writer_epoch, ss->replid_tag) != NULL) {
            continue; /* Already folded into dst->archived_base */
        }
        if (ss->p_hlc != 0 &&
            aaHlcCompare(ss->p_hlc, ss->deployment_id, floor_hlc, floor_deployment) > 0) {
            crdt_u128 pv = ss->p_val;
            if (scale_src) {
                if (pv > max_unscaled) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                    return -1;
                }
                pv *= PN_FP_SCALE;
            }
            int slot_err = PN_SLOT_OK;
            aaPNSlot *ds = pnFindOrAddSlot(dst, ss->deployment_id, ss->writer_epoch, ss->replid_tag, 1, &slot_err);
            if (!ds) {
                if (out_err) *out_err = slot_err;
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            if (pv > ds->p_val || (pv == ds->p_val && ss->p_hlc > ds->p_hlc)) {
                ds->p_val = pv;
                if (ss->p_hlc > ds->p_hlc) ds->p_hlc = ss->p_hlc;
                changed = 1;
            }
        }
        if (ss->n_hlc != 0 &&
            aaHlcCompare(ss->n_hlc, ss->deployment_id, floor_hlc, floor_deployment) > 0) {
            crdt_u128 nv = ss->n_val;
            if (scale_src) {
                if (nv > max_unscaled) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                    return -1;
                }
                nv *= PN_FP_SCALE;
            }
            int slot_err = PN_SLOT_OK;
            aaPNSlot *ds = pnFindOrAddSlot(dst, ss->deployment_id, ss->writer_epoch, ss->replid_tag, 1, &slot_err);
            if (!ds) {
                if (out_err) *out_err = slot_err;
                pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
                return -1;
            }
            if (nv > ds->n_val || (nv == ds->n_val && ss->n_hlc > ds->n_hlc)) {
                ds->n_val = nv;
                if (ss->n_hlc > ds->n_hlc) ds->n_hlc = ss->n_hlc;
                changed = 1;
            }
        }
    }
    crdt_i128 check_total = 0;
    if (!pnEvalRawChecked(dst, &check_total)) {
        pnSnapshotRestore(dst, &hdr_bak, slots_bak, folded_bak);
        return -1;
    }
    crdt_free(slots_bak);
    crdt_free(folded_bak);
    return changed;
}

int pnCounterMergeObject(aaPNCounter *dst, const aaPNCounter *src) {
    return pnCounterMergeObjectEx(dst, src, NULL);
}

int pnCounterMergeStateEx(aaPNCounter *c,
                          const char *state,
                          size_t state_len,
                          uint64_t remote_hlc,
                          uint16_t remote_deployment,
                          int *out_err) {
    (void)remote_hlc;
    (void)remote_deployment;
    if (out_err) *out_err = PN_SLOT_OK;
    aaPNCounter *src = pnCounterDecodeState(state, state_len);
    if (!src) return -1;
    int res = pnCounterMergeObjectEx(c, src, out_err);
    pnCounterFree(src);
    return res;
}

int pnCounterMergeState(aaPNCounter *c,
                        const char *state,
                        size_t state_len,
                        uint64_t remote_hlc,
                        uint16_t remote_deployment) {
    return pnCounterMergeStateEx(c, state, state_len, remote_hlc, remote_deployment, NULL);
}
