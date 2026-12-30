#include "server.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"
#include "cluster_migrateslots.h"

#include <limits.h>
#include <string.h>

static int aaParseStrictU64(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) return 0;
    if (len > 1 && s[0] == '0') return 0;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return 0;
        val = val * 10ULL + d;
    }
    *out = val;
    return 1;
}

static int aaParseStrictU16(const char *s, size_t len, uint16_t *out) {
    uint64_t v = 0;
    if (!aaParseStrictU64(s, len, &v) || v > UINT16_MAX) return 0;
    *out = (uint16_t)v;
    return 1;
}

/* ---------- RLE slot bitmap helpers (16384 slots) ---------- */

int aaSlotBitmapTest(const uint8_t bmp[AA_SLOT_BITMAP_BYTES], int slot) {
    if (!bmp || slot < 0 || slot >= CLUSTER_SLOTS) return 0;
    return (bmp[slot >> 3] >> (slot & 7)) & 1;
}

sds aaSlotBitmapEncodeRle(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]) {
    if (!bmp) return sdsnew("-");
    sds out = sdsempty();
    int first = 1;
    int s = 0;
    while (s < CLUSTER_SLOTS) {
        while (s < CLUSTER_SLOTS && !aaSlotBitmapTest(bmp, s)) s++;
        if (s >= CLUSTER_SLOTS) break;
        int start = s;
        while (s < CLUSTER_SLOTS && aaSlotBitmapTest(bmp, s)) s++;
        int end = s - 1;
        if (!first) out = sdscatlen(out, ",", 1);
        if (start == end) {
            out = sdscatprintf(out, "%d", start);
        } else {
            out = sdscatprintf(out, "%d-%d", start, end);
        }
        first = 0;
    }
    if (first) out = sdscatlen(out, "-", 1);
    return out;
}

int aaSlotBitmapDecodeRle(const char *rle, size_t len, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]) {
    if (!rle || !out_bmp) return C_ERR;
    memset(out_bmp, 0, AA_SLOT_BITMAP_BYTES);
    if (len == 1 && rle[0] == '-') return C_OK;
    if (len == 0) return C_ERR;

    int prev_end = -1;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && rle[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0) return C_ERR;

        const char *dash = memchr(rle + start, '-', tok_len);
        uint16_t s = 0, e = 0;
        if (!dash) {
            if (!aaParseStrictU16(rle + start, tok_len, &s) || s >= CLUSTER_SLOTS) return C_ERR;
            e = s;
        } else {
            size_t llen = (size_t)(dash - (rle + start));
            size_t rlen = tok_len - llen - 1;
            if (!aaParseStrictU16(rle + start, llen, &s) ||
                !aaParseStrictU16(dash + 1, rlen, &e) ||
                s >= CLUSTER_SLOTS || e >= CLUSTER_SLOTS || s >= e) {
                return C_ERR;
            }
        }
        /* Require strictly increasing non-adjacent disjoint ranges for canonical grammar. */
        if (prev_end != -1 && (int)s <= prev_end + 1) return C_ERR;
        for (int i = (int)s; i <= (int)e; i++) {
            out_bmp[i >> 3] |= (uint8_t)(1U << (i & 7));
        }
        prev_end = (int)e;

        if (pos < len) {
            pos++;
            if (pos == len) return C_ERR;
        }
    }
    return C_OK;
}

void aaSlotBitmapGetSelf(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]) {
    memset(out_bmp, 0, AA_SLOT_BITMAP_BYTES);
    if (!server.cluster_enabled || !server.cluster || !server.cluster->myself) {
        memset(out_bmp, 0xFF, AA_SLOT_BITMAP_BYTES);
        return;
    }
    /* Cluster slot tables point at primaries, so resolve replicas to their primary
     * and fail closed if a replica is unattached. */
    clusterNode *owner = clusterNodeGetPrimary(server.cluster->myself);
    if (!owner || clusterNodeIsReplica(owner)) return;
    for (int s = 0; s < CLUSTER_SLOTS; s++) {
        if (server.cluster->slots[s] == owner) {
            out_bmp[s >> 3] |= (uint8_t)(1U << (s & 7));
        }
    }
}

void aaSlotBitmapGetSelfWithMigrations(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]) {
    aaSlotBitmapGetSelf(out_bmp);
    if (server.cluster_enabled) {
        for (int s = 0; s < CLUSTER_SLOTS; s++) {
            if (clusterIsSlotImporting(s) ||
                clusterIsSlotExporting(s) ||
                getImportingSlotSource(s) != NULL) {
                out_bmp[s >> 3] |= (uint8_t)(1U << (s & 7));
            }
        }
    }
}
