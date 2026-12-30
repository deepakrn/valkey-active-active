#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"
#include "cluster_migrateslots.h"

#include <dirent.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>

static int aaParseStrictU64(const char *s, size_t len, uint64_t *out) {
    return aaParseStrictU64NoLeadZero(s, len, out);
}

static int aaParseStrictU16(const char *s, size_t len, uint16_t *out) {
    uint64_t v = 0;
    if (!aaParseStrictU64(s, len, &v) || v > UINT16_MAX) return 0;
    *out = (uint16_t)v;
    return 1;
}

/* ---------- String / hex / CSV / data-dir helpers ---------- */

static int aaIsLowerHexChar(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

int aaIsValidHex40(const char *s, size_t len) {
    if (!s || len != AA_REPLID_SIZE) return 0;
    for (size_t i = 0; i < AA_REPLID_SIZE; i++) {
        if (!aaIsLowerHexChar((unsigned char)s[i])) return 0;
    }
    return 1;
}

int aaParseLowerHexU64Fixed16(const char *s, size_t len, uint64_t *out) {
    if (!s || len != 16 || !out) return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < 16; i++) {
        unsigned char c = (unsigned char)s[i];
        uint64_t nib;
        if (c >= '0' && c <= '9') nib = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint64_t)(10 + c - 'a');
        else return 0;
        v = (v << 4) | nib;
    }
    *out = v;
    return 1;
}

void aaCopyReplId40(char out[AA_REPLID_SIZE], const char *in) {
    if (in && aaIsValidHex40(in, strnlen(in, AA_REPLID_SIZE))) {
        memcpy(out, in, AA_REPLID_SIZE);
    } else {
        memset(out, '0', AA_REPLID_SIZE);
    }
}

int aaParsePeerShardIdCsv(const char *s, size_t len, tmpShardIdRec **out_ids, size_t *out_cnt) {
    *out_ids = NULL;
    *out_cnt = 0;
    if (len == 1 && s[0] == '-') return C_OK;
    if (len == 0) return C_ERR;

    size_t cap = 8, cnt = 0;
    tmpShardIdRec *arr = zmalloc(cap * sizeof(tmpShardIdRec));
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && s[pos] != ',') pos++;
        size_t tok_len = pos - start;
        aaShardId id;
        if (tok_len == 0 || aaShardIdFromStr(s + start, tok_len, &id) != C_OK || !aaShardIdIsValid(&id)) {
            zfree(arr);
            return C_ERR;
        }
        if (cnt >= AA_MAX_RDB_VECTOR_ENTRIES) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (aaShardIdEq(&arr[i].id, &id)) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpShardIdRec));
        }
        arr[cnt].id = id;
        cnt++;
        if (pos < len) {
            pos++;
            if (pos == len) {
                zfree(arr);
                return C_ERR;
            }
        }
    }
    *out_ids = arr;
    *out_cnt = cnt;
    return C_OK;
}

int aaParseRetiredStreamsCsv(const char *s, size_t len, tmpRetiredStreamRec **out_arr, size_t *out_cnt) {
    *out_arr = NULL;
    *out_cnt = 0;
    if (len == 1 && s[0] == '-') return C_OK;
    if (len == 0) return C_ERR;

    size_t cap = 8, cnt = 0;
    tmpRetiredStreamRec *arr = zmalloc(cap * sizeof(tmpRetiredStreamRec));
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && s[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || cnt >= AA_MAX_RDB_VECTOR_ENTRIES) {
            zfree(arr);
            return C_ERR;
        }
        const char *tok = s + start;
        const char *at1 = memchr(tok, '@', tok_len);
        if (!at1) { zfree(arr); return C_ERR; }
        size_t idlen = (size_t)(at1 - tok);
        const char *rest1 = at1 + 1;
        size_t rlen1 = tok_len - idlen - 1;
        const char *at2 = memchr(rest1, '@', rlen1);
        if (!at2) { zfree(arr); return C_ERR; }
        size_t reglen = (size_t)(at2 - rest1);
        const char *hlcs = at2 + 1;
        size_t hlclen = rlen1 - reglen - 1;

        aaShardId id;
        uint16_t reg = 0;
        uint64_t rhlc = 0;
        if (aaShardIdFromStr(tok, idlen, &id) != C_OK || !aaShardIdIsValid(&id) ||
            !aaParseStrictU16(rest1, reglen, &reg) || reg == 0 || reg > 65534 ||
            !aaParseStrictU64(hlcs, hlclen, &rhlc)) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (aaShardIdEq(&arr[i].id, &id)) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpRetiredStreamRec));
        }
        arr[cnt].id = id;
        arr[cnt].deployment_id = reg;
        arr[cnt].retired_hlc = rhlc;
        cnt++;
        if (pos < len) {
            pos++;
            if (pos == len) {
                zfree(arr);
                return C_ERR;
            }
        }
    }
    *out_arr = arr;
    *out_cnt = cnt;
    return C_OK;
}

int aaParseRetiredWritersCsv(const char *s, size_t len, tmpRetiredWriterRec **out_arr, size_t *out_cnt) {
    *out_arr = NULL;
    *out_cnt = 0;
    if (len == 1 && s[0] == '-') return C_OK;
    if (len == 0) return C_ERR;

    size_t cap = 8, cnt = 0;
    tmpRetiredWriterRec *arr = zmalloc(cap * sizeof(tmpRetiredWriterRec));
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && s[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || cnt >= AA_MAX_RETIRED_WRITERS_HARD) {
            zfree(arr);
            return C_ERR;
        }
        const char *tok = s + start;
        const char *parts[5];
        size_t plen[5];
        size_t p = 0;
        for (int k = 0; k < 5; k++) {
            size_t ps = p;
            while (p < tok_len && tok[p] != '@') p++;
            parts[k] = tok + ps;
            plen[k] = p - ps;
            if (plen[k] == 0) { zfree(arr); return C_ERR; }
            if (k < 4) {
                if (p >= tok_len || tok[p] != '@') { zfree(arr); return C_ERR; }
                p++;
            }
        }
        if (p != tok_len) { zfree(arr); return C_ERR; }

        uint16_t reg = 0;
        uint64_t ep = 0, tag = 0, rhlc = 0, owned = 0;
        if (!aaParseStrictU16(parts[0], plen[0], &reg) || reg == 0 || reg > 65534 ||
            !aaParseStrictU64(parts[1], plen[1], &ep) ||
            !aaParseLowerHexU64Fixed16(parts[2], plen[2], &tag) || tag == 0 ||
            !aaParseStrictU64(parts[3], plen[3], &rhlc) ||
            !aaParseStrictU64(parts[4], plen[4], &owned) || owned > 1) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].deployment_id == reg && arr[i].writer_epoch == ep && arr[i].replid_tag == tag) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpRetiredWriterRec));
        }
        arr[cnt].deployment_id = reg;
        arr[cnt].writer_epoch = ep;
        arr[cnt].replid_tag = tag;
        arr[cnt].retired_hlc = rhlc;
        arr[cnt].self_owned = (uint8_t)owned;
        cnt++;
        if (pos < len) {
            pos++;
            if (pos == len) {
                zfree(arr);
                return C_ERR;
            }
        }
    }
    *out_arr = arr;
    *out_cnt = cnt;
    return C_OK;
}

static int aaEndsWith(const char *s, size_t slen, const char *suffix) {
    size_t suff_len = strlen(suffix);
    return slen >= suff_len && memcmp(s + slen - suff_len, suffix, suff_len) == 0;
}

int aaCheckNonEmptyDataDir(void) {
    struct stat st;
    if (server.rdb_filename && server.rdb_filename[0] != '\0') {
        if (stat(server.rdb_filename, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            return 1;
        }
    }
    if (server.aof_dirname && server.aof_dirname[0] != '\0') {
        DIR *dir = opendir(server.aof_dirname);
        if (dir) {
            struct dirent *de;
            int found = 0;
            while ((de = readdir(dir)) != NULL) {
                size_t nlen = strlen(de->d_name);
                /* Treat a non-empty manifest as non-empty so truncated .incr.aof
                 * files still require aa-lineage.conf on boot. */
                if (!aaEndsWith(de->d_name, nlen, ".base.rdb") &&
                    !aaEndsWith(de->d_name, nlen, ".base.aof") &&
                    !aaEndsWith(de->d_name, nlen, ".incr.aof") &&
                    !aaEndsWith(de->d_name, nlen, ".manifest")) {
                    continue;
                }
                sds full = sdscatfmt(sdsempty(), "%s/%s", server.aof_dirname, de->d_name);
                if (stat(full, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                    found = 1;
                }
                sdsfree(full);
                if (found) break;
            }
            closedir(dir);
            if (found) return 1;
        }
    }
    return 0;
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
