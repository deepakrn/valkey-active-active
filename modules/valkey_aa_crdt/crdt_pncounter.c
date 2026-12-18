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
/* Opcode 7 reserved for future archive folding */
#define PN_DELTA_OP_P_FP128_V2 8
#define PN_DELTA_OP_N_FP128_V2 9

#define PN_DELTA_FLAG_HAS_RESET 0x01U

#define PN_STATE_VERSION       2
#define PN_STATE_FLAG_FLOAT    0x01U
#define PN_STATE_FLAG_HAS_BASE 0x02U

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
    crdt_free(c);
}

size_t pnCounterMemUsage(const aaPNCounter *c) {
    if (!c) return 0;
    size_t mem = crdt_usable((void *)c, sizeof(*c));
    if (c->slots) mem += crdt_usable(c->slots, (size_t)c->cap_slots * sizeof(aaPNSlot));
    return mem;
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

static aaPNSlot *pnFindOrAddSlot(aaPNCounter *c,
                                 uint16_t origin_id,
                                 uint64_t writer_epoch,
                                 uint64_t replid_tag,
                                 int create) {
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].origin_id == origin_id &&
            c->slots[i].writer_epoch == writer_epoch &&
            c->slots[i].replid_tag == replid_tag) {
            return &c->slots[i];
        }
    }
    if (!create) return NULL;
    if (c->num_slots == UINT16_MAX) return NULL;
    if (c->num_slots == c->cap_slots) {
        uint32_t ncap32 = c->cap_slots ? ((uint32_t)c->cap_slots * 2U) : 4U;
        if (ncap32 > UINT16_MAX) ncap32 = UINT16_MAX;
        uint16_t ncap = (uint16_t)ncap32;
        aaPNSlot *ns = (aaPNSlot *)crdt_realloc(c->slots, (size_t)ncap * sizeof(aaPNSlot));
        if (!ns) return NULL;
        c->slots = ns;
        c->cap_slots = ncap;
    }
    aaPNSlot *s = &c->slots[c->num_slots++];
    memset(s, 0, sizeof(*s));
    s->origin_id = origin_id;
    s->writer_epoch = writer_epoch;
    s->replid_tag = replid_tag;
    return s;
}

static int pnCanUpgradeToFloat(const aaPNCounter *c, crdt_i128 *out_new_base) {
    if (!c) return 0;
    if (c->is_float) {
        if (out_new_base) *out_new_base = c->base_val;
        return 1;
    }
    crdt_i128 new_base = 0;
    if (c->has_base) {
        if (!pnMulScaleChecked(c->base_val, &new_base)) return 0;
    }
    crdt_u128 max_unscaled = (crdt_u128)pnFpMaxMag() / PN_FP_SCALE;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_val > max_unscaled || c->slots[i].n_val > max_unscaled) return 0;
    }
    if (out_new_base) *out_new_base = new_base;
    return 1;
}

static int pnUpgradeToFloat(aaPNCounter *c) {
    if (c->is_float) return 1;
    crdt_i128 new_base = 0;
    if (!pnCanUpgradeToFloat(c, &new_base)) return 0;
    c->base_val = new_base;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        c->slots[i].p_val *= PN_FP_SCALE;
        c->slots[i].n_val *= PN_FP_SCALE;
    }
    c->is_float = 1;
    return 1;
}

static int pnSnapshotAlloc(const aaPNCounter *c, aaPNCounter *hdr_out, aaPNSlot **slots_out) {
    *hdr_out = *c;
    *slots_out = NULL;
    if (c->num_slots > 0) {
        *slots_out = (aaPNSlot *)crdt_malloc((size_t)c->num_slots * sizeof(aaPNSlot));
        if (!*slots_out) return 0;
        memcpy(*slots_out, c->slots, (size_t)c->num_slots * sizeof(aaPNSlot));
    }
    return 1;
}

static void pnSnapshotRestore(aaPNCounter *c, const aaPNCounter *hdr_bak, aaPNSlot *slots_bak) {
    crdt_free(c->slots);
    *c = *hdr_bak;
    c->slots = slots_bak;
    c->cap_slots = hdr_bak->num_slots;
}

static int pnEvalRawChecked(const aaPNCounter *c, crdt_i128 *out) {
    crdt_i128 total = c->has_base ? c->base_val : 0;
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

int pnCounterInitFromString(aaPNCounter *c,
                            const char *s,
                            size_t len,
                            uint64_t base_hlc,
                            uint16_t base_orig,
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
    c->base_origin = base_orig;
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
     * [u8 op (5|6|8|9)][u8 flags][u128 val LE][u64 reset_hlc][u16 reset_origin][u64 writer_epoch][u64 replid_tag] */
    uint8_t op;
    if (!c->is_float) op = is_neg ? PN_DELTA_OP_N_INT128 : PN_DELTA_OP_P_INT128;
    else op = is_neg ? PN_DELTA_OP_N_FP128_V2 : PN_DELTA_OP_P_FP128_V2;
    crdtBufPutU8(out, op);
    crdtBufPutU8(out, (c->reset_hlc || c->reset_origin) ? PN_DELTA_FLAG_HAS_RESET : 0);
    pnPutU128(out, is_neg ? slot->n_val : slot->p_val);
    crdtBufPutU64(out, c->reset_hlc);
    crdtBufPutU16(out, c->reset_origin);
    crdtBufPutU64(out, slot->writer_epoch);
    crdtBufPutU64(out, slot->replid_tag);
}

int pnCounterApplyInt(aaPNCounter *c,
                      int64_t delta,
                      uint64_t hlc,
                      uint16_t origin_id,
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
        aaPNSlot *slot = pnFindOrAddSlot(c, origin_id, writer_epoch, replid_tag, 1);
        if (!slot) {
            if (err_msg) *err_msg = "out of memory";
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
    aaPNSlot *slot = pnFindOrAddSlot(c, origin_id, writer_epoch, replid_tag, 1);
    if (!slot) {
        if (err_msg) *err_msg = "out of memory";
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
                           uint16_t origin_id,
                           uint64_t writer_epoch,
                           uint64_t replid_tag,
                           crdtBuf *out_delta,
                           const char **err_msg) {
    crdt_i128 delta = 0;
    if (!pnParseFixed128(incr_str, incr_len, &delta)) {
        if (err_msg) *err_msg = "value is not a valid float";
        return 0;
    }
    if (!pnCanUpgradeToFloat(c, NULL)) {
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
    aaPNSlot *existing = pnFindOrAddSlot(c, origin_id, writer_epoch, replid_tag, 0);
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
    aaPNSlot *slot = pnFindOrAddSlot(c, origin_id, writer_epoch, replid_tag, 1);
    if (!slot) {
        if (err_msg) *err_msg = "out of memory";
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

int pnCounterOnReset(aaPNCounter *c, uint64_t reset_hlc, uint16_t reset_origin) {
    if (!c || reset_hlc == 0) return 0;
    int changed = crdtMaxHlcUpdate(&c->reset_hlc, &c->reset_origin, reset_hlc, reset_origin);
    if (c->has_base && aaHlcCompare(c->base_hlc, c->base_origin, c->reset_hlc, c->reset_origin) <= 0) {
        c->has_base = 0;
        c->base_val = 0;
        c->base_hlc = 0;
        c->base_origin = 0;
        changed = 1;
    }
    for (uint16_t i = 0; i < c->num_slots; i++) {
        aaPNSlot *s = &c->slots[i];
        if (s->p_hlc != 0 && aaHlcCompare(s->p_hlc, s->origin_id, c->reset_hlc, c->reset_origin) <= 0) {
            s->p_val = 0;
            s->p_hlc = 0;
            changed = 1;
        }
        if (s->n_hlc != 0 && aaHlcCompare(s->n_hlc, s->origin_id, c->reset_hlc, c->reset_origin) <= 0) {
            s->n_val = 0;
            s->n_hlc = 0;
            changed = 1;
        }
    }
    return changed;
}

int pnCounterIsEmptyAfterReset(const aaPNCounter *c) {
    if (!c) return 1;
    if (c->has_base) return 0;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_hlc != 0 || c->slots[i].n_hlc != 0) return 0;
    }
    return 1;
}

int pnCounterEncodeState(const aaPNCounter *c, crdtBuf *out) {
    crdtBufInit(out);
    uint8_t flags = (c->is_float ? PN_STATE_FLAG_FLOAT : 0) | (c->has_base ? PN_STATE_FLAG_HAS_BASE : 0);
    if (!crdtBufPutU8(out, PN_STATE_VERSION) ||
        !crdtBufPutU8(out, flags) ||
        !crdtBufPutU64(out, c->reset_hlc) ||
        !crdtBufPutU16(out, c->reset_origin)) {
        crdtBufFree(out);
        return 0;
    }
    if (c->has_base) {
        if (!crdtBufPutU64(out, c->base_hlc) ||
            !crdtBufPutU16(out, c->base_origin) ||
            !pnPutU128(out, (crdt_u128)c->base_val)) {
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
        if (!crdtBufPutU16(out, s->origin_id) ||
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
    return 1;
}

aaPNCounter *pnCounterDecodeState(const char *buf, size_t len) {
    crdtReader r;
    crdtReaderInit(&r, buf, len);
    uint8_t ver = 0, flags = 0;
    if (!crdtReadU8(&r, &ver) || (ver != 1 && ver != PN_STATE_VERSION) || !crdtReadU8(&r, &flags)) {
        return NULL;
    }

    aaPNCounter *c = pnCounterCreate();
    if (!c) return NULL;
    c->is_float = (flags & PN_STATE_FLAG_FLOAT) ? 1 : 0;
    c->has_base = (flags & PN_STATE_FLAG_HAS_BASE) ? 1 : 0;

    if (!crdtReadU64(&r, &c->reset_hlc) || !crdtReadU16(&r, &c->reset_origin)) goto err;
    if (c->has_base) {
        if (!crdtReadU64(&r, &c->base_hlc) || !crdtReadU16(&r, &c->base_origin)) goto err;
        if (ver == 2 || c->is_float) {
            crdt_u128 bv = 0;
            if (!pnReadU128(&r, &bv)) goto err;
            c->base_val = (crdt_i128)bv;
        } else {
            int64_t bv = 0;
            if (!crdtReadI64(&r, &bv)) goto err;
            c->base_val = (crdt_i128)bv;
        }
    }
    uint16_t n = 0;
    if (!crdtReadU16(&r, &n)) goto err;
    for (uint16_t i = 0; i < n; i++) {
        uint16_t oid = 0;
        uint64_t wepoch = 0, rtag = 0;
        uint64_t ph = 0, nh = 0;
        crdt_u128 pv = 0, nv = 0;
        if (!crdtReadU16(&r, &oid)) goto err;
        if (ver == 2) {
            if (!crdtReadU64(&r, &wepoch) || !crdtReadU64(&r, &rtag)) goto err;
        }
        if (!crdtReadU64(&r, &ph) || !crdtReadU64(&r, &nh)) goto err;
        if (ver == 2 || c->is_float) {
            if (!pnReadU128(&r, &pv) || !pnReadU128(&r, &nv)) goto err;
        } else {
            uint64_t p64 = 0, n64 = 0;
            if (!crdtReadU64(&r, &p64) || !crdtReadU64(&r, &n64)) goto err;
            pv = p64;
            nv = n64;
        }
        aaPNSlot *s = pnFindOrAddSlot(c, oid, wepoch, rtag, 1);
        if (!s) goto err;
        s->p_hlc = ph;
        s->n_hlc = nh;
        s->p_val = pv;
        s->n_val = nv;
    }
    if (c->has_base && c->is_float) {
        crdt_i128 lim = pnFpMaxMag();
        if (c->base_val > lim || c->base_val < -lim) goto err;
    }
    for (uint16_t i = 0; i < c->num_slots; i++) {
        crdt_u128 lim = c->is_float ? (crdt_u128)pnFpMaxMag() : (crdt_u128)CRDT_I128_MAX;
        if (c->slots[i].p_val > lim || c->slots[i].n_val > lim) goto err;
    }
    crdt_i128 check_total = 0;
    if (!pnEvalRawChecked(c, &check_total)) goto err;
    if (r.p != r.end) goto err;
    return c;
err:
    pnCounterFree(c);
    return NULL;
}

int pnCounterMergeDelta(aaPNCounter *c,
                        const char *delta,
                        size_t delta_len,
                        uint64_t remote_hlc,
                        uint16_t remote_origin,
                        uint64_t writer_epoch,
                        uint64_t replid_tag) {
    crdtReader r;
    crdtReaderInit(&r, delta, delta_len);
    uint8_t op = 0, flags = 0;
    uint64_t delta_reset_hlc = 0;
    uint16_t delta_reset_orig = 0;
    uint64_t eff_epoch = writer_epoch;
    uint64_t eff_tag = replid_tag;
    crdt_u128 incoming_val = 0;
    int incoming_float = 0;
    int is_neg = 0;

    if (!crdtReadU8(&r, &op) || !crdtReadU8(&r, &flags)) return -1;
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
            !crdtReadU16(&r, &delta_reset_orig) ||
            !crdtReadU64(&r, &eff_epoch) ||
            !crdtReadU64(&r, &eff_tag)) {
            return -1;
        }
        is_neg = (op == PN_DELTA_OP_N_INT128);
    } else if (op == PN_DELTA_OP_P_FP128_V2 || op == PN_DELTA_OP_N_FP128_V2) {
        if (!pnReadU128(&r, &incoming_val) ||
            !crdtReadU64(&r, &delta_reset_hlc) ||
            !crdtReadU16(&r, &delta_reset_orig) ||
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
    if (incoming_float && !c->is_float && !pnCanUpgradeToFloat(c, NULL)) return -1;
    if (!incoming_float && c->is_float && incoming_val > (crdt_u128)pnFpMaxMag() / PN_FP_SCALE) return -1;

    aaPNCounter hdr_bak;
    aaPNSlot *slots_bak = NULL;
    if (!pnSnapshotAlloc(c, &hdr_bak, &slots_bak)) return -1;

    int changed = 0;
    if ((flags & PN_DELTA_FLAG_HAS_RESET) &&
        aaHlcCompare(delta_reset_hlc, delta_reset_orig, c->reset_hlc, c->reset_origin) > 0) {
        changed |= pnCounterOnReset(c, delta_reset_hlc, delta_reset_orig);
    }
    if (aaHlcCompare(remote_hlc, remote_origin, c->reset_hlc, c->reset_origin) <= 0) {
        crdt_free(slots_bak);
        return changed;
    }
    if (incoming_float && !c->is_float) {
        if (!pnUpgradeToFloat(c)) {
            pnSnapshotRestore(c, &hdr_bak, slots_bak);
            return -1;
        }
        changed = 1;
    } else if (!incoming_float && c->is_float) {
        incoming_val *= PN_FP_SCALE;
    }

    aaPNSlot *s = pnFindOrAddSlot(c, remote_origin, eff_epoch, eff_tag, 1);
    if (!s) {
        pnSnapshotRestore(c, &hdr_bak, slots_bak);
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
        pnSnapshotRestore(c, &hdr_bak, slots_bak);
        return -1;
    }
    crdt_free(slots_bak);
    return changed;
}

int pnCounterMergeObject(aaPNCounter *dst, const aaPNCounter *src) {
    if (!dst || !src) return -1;
    if (src->is_float && !dst->is_float && !pnCanUpgradeToFloat(dst, NULL)) return -1;

    aaPNCounter hdr_bak;
    aaPNSlot *slots_bak = NULL;
    if (!pnSnapshotAlloc(dst, &hdr_bak, &slots_bak)) return -1;

    int changed = 0;
    if (src->reset_hlc > 0) {
        changed |= pnCounterOnReset(dst, src->reset_hlc, src->reset_origin);
    }
    if (src->is_float && !dst->is_float) {
        if (!pnUpgradeToFloat(dst)) {
            pnSnapshotRestore(dst, &hdr_bak, slots_bak);
            return -1;
        }
        changed = 1;
    }
    /* Adopt base if surviving reset_hlc and dst doesn't have a newer base */
    if (src->has_base &&
        aaHlcCompare(src->base_hlc, src->base_origin, dst->reset_hlc, dst->reset_origin) > 0) {
        crdt_i128 sbv = src->base_val;
        if (!src->is_float && dst->is_float) {
            if (!pnMulScaleChecked(sbv, &sbv)) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak);
                return -1;
            }
        }
        if (!dst->has_base ||
            aaHlcCompare(src->base_hlc, src->base_origin, dst->base_hlc, dst->base_origin) > 0) {
            dst->has_base = 1;
            dst->base_hlc = src->base_hlc;
            dst->base_origin = src->base_origin;
            dst->base_val = sbv;
            /* A newer blind SET base@base_hlc resets any pre-base increments without deleting the new base itself */
            for (uint16_t k = 0; k < dst->num_slots; k++) {
                aaPNSlot *ds = &dst->slots[k];
                if (ds->p_hlc != 0 && aaHlcCompare(ds->p_hlc, ds->origin_id, dst->base_hlc, dst->base_origin) <= 0) {
                    ds->p_val = 0; ds->p_hlc = 0;
                }
                if (ds->n_hlc != 0 && aaHlcCompare(ds->n_hlc, ds->origin_id, dst->base_hlc, dst->base_origin) <= 0) {
                    ds->n_val = 0; ds->n_hlc = 0;
                }
            }
            changed = 1;
        }
    }
    uint64_t floor_hlc = dst->reset_hlc;
    uint16_t floor_orig = dst->reset_origin;
    if (dst->has_base && aaHlcCompare(dst->base_hlc, dst->base_origin, floor_hlc, floor_orig) > 0) {
        floor_hlc = dst->base_hlc;
        floor_orig = dst->base_origin;
    }
    for (uint16_t i = 0; i < src->num_slots; i++) {
        const aaPNSlot *ss = &src->slots[i];
        if (ss->p_hlc != 0 &&
            aaHlcCompare(ss->p_hlc, ss->origin_id, floor_hlc, floor_orig) > 0) {
            crdt_u128 pv = ss->p_val;
            if (!src->is_float && dst->is_float) {
                if (pv > (crdt_u128)pnFpMaxMag() / PN_FP_SCALE) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak);
                    return -1;
                }
                pv *= PN_FP_SCALE;
            }
            aaPNSlot *ds = pnFindOrAddSlot(dst, ss->origin_id, ss->writer_epoch, ss->replid_tag, 1);
            if (!ds) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak);
                return -1;
            }
            if (pv > ds->p_val || (pv == ds->p_val && ss->p_hlc > ds->p_hlc)) {
                ds->p_val = pv;
                if (ss->p_hlc > ds->p_hlc) ds->p_hlc = ss->p_hlc;
                changed = 1;
            }
        }
        if (ss->n_hlc != 0 &&
            aaHlcCompare(ss->n_hlc, ss->origin_id, floor_hlc, floor_orig) > 0) {
            crdt_u128 nv = ss->n_val;
            if (!src->is_float && dst->is_float) {
                if (nv > (crdt_u128)pnFpMaxMag() / PN_FP_SCALE) {
                    pnSnapshotRestore(dst, &hdr_bak, slots_bak);
                    return -1;
                }
                nv *= PN_FP_SCALE;
            }
            aaPNSlot *ds = pnFindOrAddSlot(dst, ss->origin_id, ss->writer_epoch, ss->replid_tag, 1);
            if (!ds) {
                pnSnapshotRestore(dst, &hdr_bak, slots_bak);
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
        pnSnapshotRestore(dst, &hdr_bak, slots_bak);
        return -1;
    }
    crdt_free(slots_bak);
    return changed;
}

int pnCounterMergeState(aaPNCounter *c,
                        const char *state,
                        size_t state_len,
                        uint64_t remote_hlc,
                        uint16_t remote_origin) {
    (void)remote_hlc;
    (void)remote_origin;
    aaPNCounter *src = pnCounterDecodeState(state, state_len);
    if (!src) return -1;
    int res = pnCounterMergeObject(c, src);
    pnCounterFree(src);
    return res;
}
