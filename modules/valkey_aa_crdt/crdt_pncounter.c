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

aaPNCounter *pnCounterCreate(void) {
    return (aaPNCounter *)crdt_calloc(1, sizeof(aaPNCounter));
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

int pnCounterIsEmptyAfterReset(const aaPNCounter *c) {
    if (!c) return 1;
    if (c->has_base || c->has_archived || c->num_folded > 0) return 0;
    for (uint16_t i = 0; i < c->num_slots; i++) {
        if (c->slots[i].p_hlc != 0 || c->slots[i].n_hlc != 0) return 0;
    }
    return 1;
}
