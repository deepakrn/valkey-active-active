#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"
#include "crc64.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define AA_LINEAGE_MAGIC_V2 "# AA-LINEAGE-V2"
#define AA_LINEAGE_MAGIC_V1 "# AA-LINEAGE-V1"
#define AA_LINEAGE_MAX_FILE_BYTES (4 * 1024 * 1024)

/* ---------- Little-endian encoding helpers ---------- */

static inline void aaPutLE16(unsigned char *dst, uint16_t v) {
    dst[0] = (unsigned char)(v & 0xFFU);
    dst[1] = (unsigned char)((v >> 8) & 0xFFU);
}

static inline void aaPutLE32(unsigned char *dst, uint32_t v) {
    dst[0] = (unsigned char)(v & 0xFFU);
    dst[1] = (unsigned char)((v >> 8) & 0xFFU);
    dst[2] = (unsigned char)((v >> 16) & 0xFFU);
    dst[3] = (unsigned char)((v >> 24) & 0xFFU);
}

static inline void aaPutLE64(unsigned char *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (unsigned char)((v >> (i * 8)) & 0xFFU);
}

static inline uint16_t aaGetLE16(const unsigned char *src) {
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static inline uint32_t aaGetLE32(const unsigned char *src) {
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

static inline uint64_t aaGetLE64(const unsigned char *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (i * 8);
    return v;
}

/* ---------- String / hex / path helpers ---------- */

static int aaIsLowerHexChar(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static int aaIsValidHex40(const char *s, size_t len) {
    if (!s || len != AA_REPLID_SIZE) return 0;
    for (size_t i = 0; i < AA_REPLID_SIZE; i++) {
        if (!aaIsLowerHexChar((unsigned char)s[i])) return 0;
    }
    return 1;
}

static int aaParseLowerHexU64Fixed16(const char *s, size_t len, uint64_t *out) {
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

static int aaIsAllZeroHex40(const char *s) {
    if (!s) return 1;
    for (size_t i = 0; i < AA_REPLID_SIZE; i++) {
        if (s[i] != '0') return 0;
    }
    return 1;
}

static void aaCopyReplId40(char out[AA_REPLID_SIZE], const char *in) {
    if (in && aaIsValidHex40(in, strnlen(in, AA_REPLID_SIZE))) {
        memcpy(out, in, AA_REPLID_SIZE);
    } else {
        memset(out, '0', AA_REPLID_SIZE);
    }
}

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

typedef struct tmpUuidRec {
    uint8_t uuid[AA_UUID_BYTES];
} tmpUuidRec;

typedef struct tmpRetiredStreamRec {
    uint8_t uuid[AA_UUID_BYTES];
    uint16_t region_id;
    uint64_t retired_hlc;
} tmpRetiredStreamRec;

typedef struct tmpRetiredWriterRec {
    uint16_t region_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t retired_hlc;
} tmpRetiredWriterRec;

static int aaParsePeerUuidCsv(const char *s, size_t len, tmpUuidRec **out_uuids, size_t *out_cnt) {
    *out_uuids = NULL;
    *out_cnt = 0;
    if (len == 1 && s[0] == '-') return C_OK;
    if (len == 0) return C_ERR;

    size_t cap = 8, cnt = 0;
    tmpUuidRec *arr = zmalloc(cap * sizeof(tmpUuidRec));
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && s[pos] != ',') pos++;
        size_t tok_len = pos - start;
        uint8_t u[AA_UUID_BYTES];
        if (tok_len == 0 || aaUuidFromStr(s + start, tok_len, u) != C_OK || aaUuidIsZero(u)) {
            zfree(arr);
            return C_ERR;
        }
        if (cnt >= AA_MAX_RDB_VECTOR_ENTRIES) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (aaUuidEq(arr[i].uuid, u)) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpUuidRec));
        }
        memcpy(arr[cnt].uuid, u, AA_UUID_BYTES);
        cnt++;
        if (pos < len) {
            pos++;
            if (pos == len) {
                zfree(arr);
                return C_ERR;
            }
        }
    }
    *out_uuids = arr;
    *out_cnt = cnt;
    return C_OK;
}

static int aaParseRetiredStreamsCsv(const char *s, size_t len, tmpRetiredStreamRec **out_arr, size_t *out_cnt) {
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
        size_t ulen = (size_t)(at1 - tok);
        const char *rest1 = at1 + 1;
        size_t rlen1 = tok_len - ulen - 1;
        const char *at2 = memchr(rest1, '@', rlen1);
        if (!at2) { zfree(arr); return C_ERR; }
        size_t reglen = (size_t)(at2 - rest1);
        const char *hlcs = at2 + 1;
        size_t hlclen = rlen1 - reglen - 1;

        uint8_t u[AA_UUID_BYTES];
        uint16_t reg = 0;
        uint64_t rhlc = 0;
        if (aaUuidFromStr(tok, ulen, u) != C_OK || aaUuidIsZero(u) ||
            !aaParseStrictU16(rest1, reglen, &reg) || reg == 0 || reg > 65534 ||
            !aaParseStrictU64(hlcs, hlclen, &rhlc)) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (aaUuidEq(arr[i].uuid, u)) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpRetiredStreamRec));
        }
        memcpy(arr[cnt].uuid, u, AA_UUID_BYTES);
        arr[cnt].region_id = reg;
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

static int aaParseRetiredWritersCsv(const char *s, size_t len, tmpRetiredWriterRec **out_arr, size_t *out_cnt) {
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
        if (tok_len == 0 || cnt >= AA_MAX_RETIRED_WRITERS) {
            zfree(arr);
            return C_ERR;
        }
        const char *tok = s + start;
        const char *parts[4];
        size_t plen[4];
        size_t p = 0;
        for (int k = 0; k < 4; k++) {
            size_t ps = p;
            while (p < tok_len && tok[p] != '@') p++;
            parts[k] = tok + ps;
            plen[k] = p - ps;
            if (plen[k] == 0) { zfree(arr); return C_ERR; }
            if (k < 3) {
                if (p >= tok_len || tok[p] != '@') { zfree(arr); return C_ERR; }
                p++;
            }
        }
        if (p != tok_len) { zfree(arr); return C_ERR; }

        uint16_t reg = 0;
        uint64_t ep = 0, tag = 0, rhlc = 0;
        if (!aaParseStrictU16(parts[0], plen[0], &reg) || reg == 0 || reg > 65534 ||
            !aaParseStrictU64(parts[1], plen[1], &ep) ||
            !aaParseLowerHexU64Fixed16(parts[2], plen[2], &tag) || tag == 0 ||
            !aaParseStrictU64(parts[3], plen[3], &rhlc)) {
            zfree(arr);
            return C_ERR;
        }
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].region_id == reg && arr[i].writer_epoch == ep && arr[i].replid_tag == tag) {
                zfree(arr);
                return C_ERR;
            }
        }
        if (cnt == cap) {
            cap *= 2;
            arr = zrealloc(arr, cap * sizeof(tmpRetiredWriterRec));
        }
        arr[cnt].region_id = reg;
        arr[cnt].writer_epoch = ep;
        arr[cnt].replid_tag = tag;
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

static sds aaLineageConfPath(void) {
    if (server.aa_lineage_filename && server.aa_lineage_filename[0] != '\0') {
        return sdsnew(server.aa_lineage_filename);
    }
    return sdsnew("aa-lineage.conf");
}

static sds aaDirnameFromPath(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return sdsnew(".");
    if (slash == path) return sdsnew("/");
    return sdsnewlen(path, (size_t)(slash - path));
}

static int aaWriteAllFd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return C_ERR;
        }
        off += (size_t)n;
    }
    return C_OK;
}

static int aaFsyncDir(const char *dir_path) {
    int dfd = open(dir_path, O_RDONLY);
    if (dfd == -1) return C_ERR;
    int rc = C_OK;
    while (fsync(dfd) == -1) {
        if (errno == EINTR) continue;
        rc = C_ERR;
        break;
    }
    if (close(dfd) == -1) rc = C_ERR;
    return rc;
}

static int aaEndsWith(const char *s, size_t slen, const char *suffix) {
    size_t suff_len = strlen(suffix);
    return slen >= suff_len && memcmp(s + slen - suff_len, suffix, suff_len) == 0;
}

static int aaCheckNonEmptyDataDir(void) {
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
                if (!aaEndsWith(de->d_name, nlen, ".base.rdb") &&
                    !aaEndsWith(de->d_name, nlen, ".base.aof") &&
                    !aaEndsWith(de->d_name, nlen, ".incr.aof")) {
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

/* ---------- History ring helpers ---------- */

static void aaMirrorSelfLineageToBacklog(void) {
    aaOriginBacklog *bl = aaFindOriginBacklog(server.aa_shard_uuid);
    if (!bl) return;
    bl->region_id = (uint16_t)server.aa_region_id;
    aaCopyReplId40(bl->active_replid, server.replid);
    bl->active_replid[AA_REPLID_SIZE] = '\0';
    bl->failover_epoch = server.aa_failover_epoch;
    memcpy(bl->history, server.aa_lineage_history, sizeof(bl->history));
    bl->hist_head = server.aa_lineage_hist_head;
    bl->hist_count = server.aa_lineage_hist_count;
}

static void aaAppendHistoryEntry(const char *replid, uint64_t epoch, uint64_t start_off, uint64_t end_off) {
    if (!replid || !aaIsValidHex40(replid, strnlen(replid, AA_REPLID_SIZE)) || aaIsAllZeroHex40(replid)) {
        return;
    }
    int idx;
    if (server.aa_lineage_hist_count < AA_LINEAGE_HISTORY_CAP) {
        idx = (server.aa_lineage_hist_head + server.aa_lineage_hist_count) % AA_LINEAGE_HISTORY_CAP;
        server.aa_lineage_hist_count++;
    } else {
        idx = server.aa_lineage_hist_head;
        server.aa_lineage_hist_head = (server.aa_lineage_hist_head + 1) % AA_LINEAGE_HISTORY_CAP;
    }
    aaLineageHistEntry *e = &server.aa_lineage_history[idx];
    memcpy(e->replid, replid, AA_REPLID_SIZE);
    e->replid[AA_REPLID_SIZE] = '\0';
    e->failover_epoch = epoch;
    e->start_offset = start_off;
    e->end_offset = end_off;
}

/* ---------- Atomic aa-lineage.conf v2 persistence ---------- */

static sds aaFormatPeerUuidFlagList(int force_fullsync_mode) {
    sds out = sdsempty();
    int first = 1;
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (aaUuidIsZero(p->shard_uuid)) continue;
            if (p->retired) continue;
            int match = force_fullsync_mode ? p->force_fullsync_persisted : p->reintegration_fenced;
            if (!match) continue;
            char us[AA_UUID_STR_LEN + 1];
            aaUuidToStr(p->shard_uuid, us);
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscat(out, us);
            first = 0;
        }
    }
    if (first) out = sdscatlen(out, "-", 1);
    return out;
}

static sds aaFormatRetiredStreamsList(void) {
    sds out = sdsempty();
    int first = 1;
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!p->retired || aaUuidIsZero(p->shard_uuid) || p->region_id == 0) continue;
            char us[AA_UUID_STR_LEN + 1];
            aaUuidToStr(p->shard_uuid, us);
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscatprintf(out, "%s@%u@%llu",
                               us, (unsigned)p->region_id, (unsigned long long)p->retired_hlc);
            first = 0;
        }
    }
    if (first) out = sdscatlen(out, "-", 1);
    return out;
}

static sds aaFormatRetiredWritersList(void) {
    sds out = sdsempty();
    int first = 1;
    if (server.aa_retired_writers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_retired_writers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaRetiredWriter *rw = ln->value;
            if (rw->region_id == 0 || rw->replid_tag == 0) continue;
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscatprintf(out, "%u@%llu@%016llx@%llu",
                               (unsigned)rw->region_id,
                               (unsigned long long)rw->writer_epoch,
                               (unsigned long long)rw->replid_tag,
                               (unsigned long long)rw->retired_hlc);
            first = 0;
        }
    }
    if (first) out = sdscatlen(out, "-", 1);
    return out;
}

int aaLineageConfSaveAtomic(void) {
    sds path = aaLineageConfPath();
    sds dir = aaDirnameFromPath(path);
    char rand_hex[17];
    getRandomHexChars(rand_hex, 16);
    rand_hex[16] = '\0';
    sds tmp = sdscatprintf(sdsempty(), "%s/temp-aa-lineage-%ld-%s.conf", dir, (long)getpid(), rand_hex);

    char self_uuid[AA_UUID_STR_LEN + 1];
    aaUuidToStr(server.aa_shard_uuid, self_uuid);

    char r1[AA_REPLID_SIZE + 1];
    aaCopyReplId40(r1, server.replid);
    r1[AA_REPLID_SIZE] = '\0';

    char r2[AA_REPLID_SIZE + 1];
    int has_r2 = aaIsValidHex40(server.aa_origin_replid2, strnlen(server.aa_origin_replid2, AA_REPLID_SIZE)) &&
                 !aaIsAllZeroHex40(server.aa_origin_replid2);
    if (has_r2) {
        memcpy(r2, server.aa_origin_replid2, AA_REPLID_SIZE);
        r2[AA_REPLID_SIZE] = '\0';
    } else {
        r2[0] = '-';
        r2[1] = '\0';
    }

    int hcnt = server.aa_lineage_hist_count;
    if (hcnt < 0) hcnt = 0;
    if (hcnt > AA_LINEAGE_HISTORY_CAP) hcnt = AA_LINEAGE_HISTORY_CAP;

    sds force_list = aaFormatPeerUuidFlagList(1);
    sds fenced_list = aaFormatPeerUuidFlagList(0);
    sds retired_streams = aaFormatRetiredStreamsList();
    sds retired_writers = aaFormatRetiredWritersList();

    sds body = sdsempty();
    body = sdscatprintf(body,
                        "%s\n"
                        "version 2\n"
                        "region_id %u\n"
                        "shard_uuid %s\n"
                        "failover_epoch %llu\n"
                        "prev_failover_epoch %llu\n"
                        "origin_replid %s\n"
                        "origin_replid2 %s\n"
                        "second_replid_offset %llu\n"
                        "gc_floor_hlc %llu\n"
                        "hist_count %d\n",
                        AA_LINEAGE_MAGIC_V2,
                        (unsigned)server.aa_region_id,
                        self_uuid,
                        (unsigned long long)server.aa_failover_epoch,
                        (unsigned long long)server.aa_prev_failover_epoch,
                        r1,
                        r2,
                        (unsigned long long)server.aa_second_replid_offset,
                        (unsigned long long)server.aa_gc_floor_hlc,
                        hcnt);

    for (int i = 0; i < hcnt; i++) {
        int slot = (server.aa_lineage_hist_head + i) % AA_LINEAGE_HISTORY_CAP;
        const aaLineageHistEntry *e = &server.aa_lineage_history[slot];
        char hr[AA_REPLID_SIZE + 1];
        aaCopyReplId40(hr, e->replid);
        hr[AA_REPLID_SIZE] = '\0';
        body = sdscatprintf(body, "hist %d %s %llu %llu %llu\n",
                            i,
                            hr,
                            (unsigned long long)e->failover_epoch,
                            (unsigned long long)e->start_offset,
                            (unsigned long long)e->end_offset);
    }

    body = sdscatprintf(body,
                        "force_fullsync_peers %s\n"
                        "fenced_peers %s\n"
                        "retired_streams %s\n"
                        "retired_writers %s\n"
                        "zombie_fenced %d\n"
                        "zombie_write_fenced %d\n",
                        force_list,
                        fenced_list,
                        retired_streams,
                        retired_writers,
                        server.aa_zombie_fenced ? 1 : 0,
                        server.aa_zombie_write_fenced ? 1 : 0);
    uint64_t cksum = crc64(0, (const unsigned char *)body, sdslen(body));
    body = sdscatprintf(body, "checksum %016llx\n", (unsigned long long)cksum);

    sdsfree(force_list);
    sdsfree(fenced_list);
    sdsfree(retired_streams);
    sdsfree(retired_writers);

    int rc = C_ERR;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd == -1) {
        serverLog(LL_WARNING, "AA: Failed to create temp lineage file %s: %s", tmp, strerror(errno));
        goto cleanup;
    }
    if (aaWriteAllFd(fd, body, sdslen(body)) == C_ERR) {
        serverLog(LL_WARNING, "AA: Failed writing temp lineage file %s: %s", tmp, strerror(errno));
        close(fd);
        unlink(tmp);
        goto cleanup;
    }
    while (fsync(fd) == -1) {
        if (errno == EINTR) continue;
        serverLog(LL_WARNING, "AA: Failed fsyncing temp lineage file %s: %s", tmp, strerror(errno));
        close(fd);
        unlink(tmp);
        goto cleanup;
    }
    if (close(fd) == -1) {
        serverLog(LL_WARNING, "AA: Failed closing temp lineage file %s: %s", tmp, strerror(errno));
        unlink(tmp);
        goto cleanup;
    }
    if (rename(tmp, path) == -1) {
        serverLog(LL_WARNING, "AA: Failed renaming %s -> %s: %s", tmp, path, strerror(errno));
        unlink(tmp);
        goto cleanup;
    }
    if (aaFsyncDir(dir) == C_ERR) {
        serverLog(LL_WARNING, "AA: Failed fsyncing lineage directory %s: %s", dir, strerror(errno));
        goto cleanup;
    }
    rc = C_OK;

cleanup:
    sdsfree(body);
    sdsfree(tmp);
    sdsfree(dir);
    sdsfree(path);
    return rc;
}

/* Field-presence bitmask for strict aa-lineage.conf v2 parsing. */
enum {
    AA_LF_VERSION              = (1U << 0),
    AA_LF_REGION_ID            = (1U << 1),
    AA_LF_SHARD_UUID           = (1U << 2),
    AA_LF_FAILOVER_EPOCH       = (1U << 3),
    AA_LF_PREV_FAILOVER_EPOCH  = (1U << 4),
    AA_LF_ORIGIN_REPLID        = (1U << 5),
    AA_LF_ORIGIN_REPLID2       = (1U << 6),
    AA_LF_SECOND_REPLID_OFFSET = (1U << 7),
    AA_LF_GC_FLOOR_HLC         = (1U << 8),
    AA_LF_HIST_COUNT           = (1U << 9),
    AA_LF_FORCE_PEERS          = (1U << 10),
    AA_LF_FENCED_PEERS         = (1U << 11),
    AA_LF_RETIRED_STREAMS      = (1U << 12),
    AA_LF_RETIRED_WRITERS      = (1U << 13),
    AA_LF_REQUIRED_MASK        = (1U << 14) - 1U,
    AA_LF_ZOMBIE_FENCED        = (1U << 14),
    AA_LF_SIM_FENCED           = (1U << 15),
    AA_LF_ZOMBIE_WRITE_FENCED  = (1U << 16)
};

static int aaUuidListContains(const tmpUuidRec *arr, size_t cnt, const uint8_t uuid[AA_UUID_BYTES]) {
    for (size_t i = 0; i < cnt; i++) {
        if (aaUuidEq(arr[i].uuid, uuid)) return 1;
    }
    return 0;
}

int aaLineageConfLoadAndReconcile(int data_dir_nonempty) {
    sds path = aaLineageConfPath();
    int nonempty = data_dir_nonempty || aaCheckNonEmptyDataDir();

    int fd = open(path, O_RDONLY);
    if (fd == -1) {
        if (errno == ENOENT) {
            if (nonempty) {
                serverLog(LL_WARNING,
                          "AA: Missing lineage file '%s' on non-empty data directory; refusing startup.",
                          path);
                sdsfree(path);
                return C_ERR;
            }
            if (aaUuidIsZero(server.aa_shard_uuid)) {
                if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
                    if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
                        aaUuidFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg),
                                      server.aa_shard_uuid) != C_OK) {
                        serverLog(LL_WARNING, "AA: Invalid aa-shard-uuid configuration '%s'.",
                                  server.aa_shard_uuid_cfg);
                        sdsfree(path);
                        return C_ERR;
                    }
                } else {
                    aaUuidGenerateV4(server.aa_shard_uuid);
                }
            }
            if (aaLineageConfSaveAtomic() == C_ERR) {
                serverLog(LL_WARNING, "AA: Failed to create initial lineage file '%s'.", path);
                sdsfree(path);
                return C_ERR;
            }
            sdsfree(path);
            return C_OK;
        }
        serverLog(LL_WARNING, "AA: Failed to open lineage file '%s': %s", path, strerror(errno));
        sdsfree(path);
        return C_ERR;
    }

    struct stat st;
    if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > AA_LINEAGE_MAX_FILE_BYTES) {
        serverLog(LL_WARNING, "AA: Lineage file '%s' is invalid or exceeds size limit.", path);
        close(fd);
        sdsfree(path);
        return C_ERR;
    }

    size_t fsz = (size_t)st.st_size;
    char *buf = zmalloc(fsz + 1);
    size_t got = 0;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            zfree(buf);
            close(fd);
            sdsfree(path);
            return C_ERR;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != fsz || buf[fsz - 1] != '\n') {
        serverLog(LL_WARNING, "AA: Truncated or malformed lineage file '%s'.", path);
        zfree(buf);
        sdsfree(path);
        return C_ERR;
    }
    buf[fsz] = '\0';

    tmpUuidRec *force_uuids = NULL, *fenced_uuids = NULL;
    tmpRetiredStreamRec *ret_streams = NULL;
    tmpRetiredWriterRec *ret_writers = NULL;
    size_t force_cnt = 0, fenced_cnt = 0, ret_stream_cnt = 0, ret_writer_cnt = 0;
    int rc = C_ERR;

    /* Verify magic header line (explicitly reject V1 with upgrade guidance). */
    char *nl = memchr(buf, '\n', fsz);
    if (!nl) {
        serverLog(LL_WARNING, "AA: Missing newline in lineage file '%s'.", path);
        goto fail;
    }
    size_t magic_len = (size_t)(nl - buf);
    if (magic_len == strlen(AA_LINEAGE_MAGIC_V1) && memcmp(buf, AA_LINEAGE_MAGIC_V1, magic_len) == 0) {
        serverLog(LL_WARNING,
                  "AA: Unsupported legacy lineage format '%s' in '%s'; "
                  "upgrade requires AA-LINEAGE-V2 (region_id + 128-bit shard_uuid). Refusing startup.",
                  AA_LINEAGE_MAGIC_V1, path);
        goto fail;
    }
    if (magic_len != strlen(AA_LINEAGE_MAGIC_V2) || memcmp(buf, AA_LINEAGE_MAGIC_V2, magic_len) != 0) {
        serverLog(LL_WARNING, "AA: Invalid magic header in lineage file '%s'.", path);
        goto fail;
    }

    /* Locate final checksum line and verify CRC64 over all preceding bytes. */
    size_t prev_end = fsz - 1;
    while (prev_end > 0 && buf[prev_end - 1] != '\n') prev_end--;
    const char *ck_line = buf + prev_end;
    size_t ck_line_len = (fsz - 1) - prev_end;
    if (ck_line_len != 9 + 16 || memcmp(ck_line, "checksum ", 9) != 0) {
        serverLog(LL_WARNING, "AA: Missing or malformed checksum trailer in '%s'.", path);
        goto fail;
    }
    uint64_t expected_ck = 0;
    if (!aaParseLowerHexU64Fixed16(ck_line + 9, 16, &expected_ck)) {
        serverLog(LL_WARNING, "AA: Non-hex checksum character in '%s'.", path);
        goto fail;
    }
    uint64_t computed_ck = crc64(0, (const unsigned char *)buf, prev_end);
    if (computed_ck != expected_ck) {
        serverLog(LL_WARNING, "AA: Checksum mismatch in lineage file '%s' (got %016llx, expected %016llx).",
                  path, (unsigned long long)expected_ck, (unsigned long long)computed_ck);
        goto fail;
    }

    /* Parse strict key-value lines between magic line and checksum line. */
    uint32_t seen_mask = 0;
    uint16_t parsed_region_id = 0;
    uint8_t parsed_shard_uuid[AA_UUID_BYTES];
    memset(parsed_shard_uuid, 0, sizeof(parsed_shard_uuid));
    uint64_t parsed_epoch = 0, parsed_prev_epoch = 0, parsed_second_off = 0, parsed_gc_floor = 0;
    uint64_t parsed_zombie_fenced = 0, parsed_zombie_write_fenced = 0, parsed_sim_fenced = 0;
    char parsed_r1[AA_REPLID_SIZE + 1];
    char parsed_r2[AA_REPLID_SIZE + 1];
    memset(parsed_r1, 0, sizeof(parsed_r1));
    memset(parsed_r2, 0, sizeof(parsed_r2));
    uint64_t parsed_hist_cnt = 0;
    uint32_t hist_seen_mask = 0;
    aaLineageHistEntry parsed_hist[AA_LINEAGE_HISTORY_CAP];
    memset(parsed_hist, 0, sizeof(parsed_hist));

    char *cursor = nl + 1;
    char *body_end = buf + prev_end;
    while (cursor < body_end) {
        char *line_end = memchr(cursor, '\n', (size_t)(body_end - cursor));
        if (!line_end) goto fail;
        size_t line_len = (size_t)(line_end - cursor);
        char *sp = memchr(cursor, ' ', line_len);
        if (!sp || sp == cursor) goto fail;
        size_t klen = (size_t)(sp - cursor);
        const char *val = sp + 1;
        size_t vlen = line_len - klen - 1;

        if (klen == 7 && memcmp(cursor, "version", 7) == 0) {
            uint64_t ver = 0;
            if ((seen_mask & AA_LF_VERSION) || !aaParseStrictU64(val, vlen, &ver) || ver != 2) goto fail;
            seen_mask |= AA_LF_VERSION;
        } else if (klen == 9 && memcmp(cursor, "region_id", 9) == 0) {
            if ((seen_mask & AA_LF_REGION_ID) || !aaParseStrictU16(val, vlen, &parsed_region_id) ||
                parsed_region_id == 0 || parsed_region_id > 65534) {
                goto fail;
            }
            seen_mask |= AA_LF_REGION_ID;
        } else if (klen == 10 && memcmp(cursor, "shard_uuid", 10) == 0) {
            if ((seen_mask & AA_LF_SHARD_UUID) || aaUuidFromStr(val, vlen, parsed_shard_uuid) != C_OK ||
                aaUuidIsZero(parsed_shard_uuid)) {
                goto fail;
            }
            seen_mask |= AA_LF_SHARD_UUID;
        } else if (klen == 14 && memcmp(cursor, "failover_epoch", 14) == 0) {
            if ((seen_mask & AA_LF_FAILOVER_EPOCH) || !aaParseStrictU64(val, vlen, &parsed_epoch)) goto fail;
            seen_mask |= AA_LF_FAILOVER_EPOCH;
        } else if (klen == 19 && memcmp(cursor, "prev_failover_epoch", 19) == 0) {
            if ((seen_mask & AA_LF_PREV_FAILOVER_EPOCH) || !aaParseStrictU64(val, vlen, &parsed_prev_epoch)) goto fail;
            seen_mask |= AA_LF_PREV_FAILOVER_EPOCH;
        } else if (klen == 13 && memcmp(cursor, "origin_replid", 13) == 0) {
            if ((seen_mask & AA_LF_ORIGIN_REPLID) || !aaIsValidHex40(val, vlen)) goto fail;
            memcpy(parsed_r1, val, AA_REPLID_SIZE);
            parsed_r1[AA_REPLID_SIZE] = '\0';
            seen_mask |= AA_LF_ORIGIN_REPLID;
        } else if (klen == 14 && memcmp(cursor, "origin_replid2", 14) == 0) {
            if (seen_mask & AA_LF_ORIGIN_REPLID2) goto fail;
            if (vlen == 1 && val[0] == '-') {
                parsed_r2[0] = '\0';
            } else if (aaIsValidHex40(val, vlen)) {
                memcpy(parsed_r2, val, AA_REPLID_SIZE);
                parsed_r2[AA_REPLID_SIZE] = '\0';
            } else {
                goto fail;
            }
            seen_mask |= AA_LF_ORIGIN_REPLID2;
        } else if (klen == 20 && memcmp(cursor, "second_replid_offset", 20) == 0) {
            if ((seen_mask & AA_LF_SECOND_REPLID_OFFSET) || !aaParseStrictU64(val, vlen, &parsed_second_off)) goto fail;
            seen_mask |= AA_LF_SECOND_REPLID_OFFSET;
        } else if (klen == 12 && memcmp(cursor, "gc_floor_hlc", 12) == 0) {
            if ((seen_mask & AA_LF_GC_FLOOR_HLC) || !aaParseStrictU64(val, vlen, &parsed_gc_floor)) goto fail;
            seen_mask |= AA_LF_GC_FLOOR_HLC;
        } else if (klen == 10 && memcmp(cursor, "hist_count", 10) == 0) {
            if ((seen_mask & AA_LF_HIST_COUNT) || !aaParseStrictU64(val, vlen, &parsed_hist_cnt) ||
                parsed_hist_cnt > AA_LINEAGE_HISTORY_CAP) {
                goto fail;
            }
            seen_mask |= AA_LF_HIST_COUNT;
        } else if (klen == 4 && memcmp(cursor, "hist", 4) == 0) {
            const char *tok[5];
            size_t tlen[5];
            size_t pos = 0;
            for (int t = 0; t < 5; t++) {
                if (pos >= vlen) goto fail;
                size_t start = pos;
                while (pos < vlen && val[pos] != ' ') pos++;
                tok[t] = val + start;
                tlen[t] = pos - start;
                if (tlen[t] == 0) goto fail;
                if (t < 4) {
                    if (pos >= vlen || val[pos] != ' ') goto fail;
                    pos++;
                }
            }
            if (pos != vlen) goto fail;
            uint64_t idx = 0, hepoch = 0, hstart = 0, hend = 0;
            if (!aaParseStrictU64(tok[0], tlen[0], &idx) || idx >= AA_LINEAGE_HISTORY_CAP) goto fail;
            if ((hist_seen_mask & (1U << idx)) != 0) goto fail;
            if (!aaIsValidHex40(tok[1], tlen[1])) goto fail;
            if (!aaParseStrictU64(tok[2], tlen[2], &hepoch) ||
                !aaParseStrictU64(tok[3], tlen[3], &hstart) ||
                !aaParseStrictU64(tok[4], tlen[4], &hend)) {
                goto fail;
            }
            hist_seen_mask |= (1U << idx);
            memcpy(parsed_hist[idx].replid, tok[1], AA_REPLID_SIZE);
            parsed_hist[idx].replid[AA_REPLID_SIZE] = '\0';
            parsed_hist[idx].failover_epoch = hepoch;
            parsed_hist[idx].start_offset = hstart;
            parsed_hist[idx].end_offset = hend;
        } else if (klen == 20 && memcmp(cursor, "force_fullsync_peers", 20) == 0) {
            if ((seen_mask & AA_LF_FORCE_PEERS) || aaParsePeerUuidCsv(val, vlen, &force_uuids, &force_cnt) != C_OK)
                goto fail;
            seen_mask |= AA_LF_FORCE_PEERS;
        } else if (klen == 12 && memcmp(cursor, "fenced_peers", 12) == 0) {
            if ((seen_mask & AA_LF_FENCED_PEERS) || aaParsePeerUuidCsv(val, vlen, &fenced_uuids, &fenced_cnt) != C_OK)
                goto fail;
            seen_mask |= AA_LF_FENCED_PEERS;
        } else if (klen == 15 && memcmp(cursor, "retired_streams", 15) == 0) {
            if ((seen_mask & AA_LF_RETIRED_STREAMS) ||
                aaParseRetiredStreamsCsv(val, vlen, &ret_streams, &ret_stream_cnt) != C_OK) {
                goto fail;
            }
            seen_mask |= AA_LF_RETIRED_STREAMS;
        } else if (klen == 15 && memcmp(cursor, "retired_writers", 15) == 0) {
            if ((seen_mask & AA_LF_RETIRED_WRITERS) ||
                aaParseRetiredWritersCsv(val, vlen, &ret_writers, &ret_writer_cnt) != C_OK) {
                goto fail;
            }
            seen_mask |= AA_LF_RETIRED_WRITERS;
        } else if (klen == 13 && memcmp(cursor, "zombie_fenced", 13) == 0) {
            if ((seen_mask & AA_LF_ZOMBIE_FENCED) || !aaParseStrictU64(val, vlen, &parsed_zombie_fenced) ||
                parsed_zombie_fenced > 1) {
                goto fail;
            }
            seen_mask |= AA_LF_ZOMBIE_FENCED;
        } else if (klen == 19 && memcmp(cursor, "zombie_write_fenced", 19) == 0) {
            if ((seen_mask & AA_LF_ZOMBIE_WRITE_FENCED) || !aaParseStrictU64(val, vlen, &parsed_zombie_write_fenced) ||
                parsed_zombie_write_fenced > 1) {
                goto fail;
            }
            seen_mask |= AA_LF_ZOMBIE_WRITE_FENCED;
        } else if (klen == 10 && memcmp(cursor, "sim_fenced", 10) == 0) {
            if ((seen_mask & AA_LF_SIM_FENCED) || !aaParseStrictU64(val, vlen, &parsed_sim_fenced) ||
                parsed_sim_fenced > 1) {
                goto fail;
            }
            seen_mask |= AA_LF_SIM_FENCED;
        } else {
            serverLog(LL_WARNING, "AA: Unknown key in lineage file '%s'.", path);
            goto fail;
        }

        cursor = line_end + 1;
    }

    if ((seen_mask & AA_LF_REQUIRED_MASK) != AA_LF_REQUIRED_MASK) {
        serverLog(LL_WARNING, "AA: Missing required fields in lineage file '%s' (mask=0x%x).", path, seen_mask);
        goto fail;
    }
    uint32_t expected_hist_mask = (parsed_hist_cnt == 0) ? 0U : ((1U << parsed_hist_cnt) - 1U);
    if (hist_seen_mask != expected_hist_mask) {
        serverLog(LL_WARNING, "AA: History count mismatch in lineage file '%s'.", path);
        goto fail;
    }

    /* Cross-validate retired_streams against self, force_fullsync_peers, and fenced_peers. */
    for (size_t i = 0; i < ret_stream_cnt; i++) {
        if (aaUuidEq(ret_streams[i].uuid, parsed_shard_uuid)) {
            serverLog(LL_WARNING, "AA: retired_streams contains self shard_uuid in '%s'.", path);
            goto fail;
        }
        if (aaUuidListContains(force_uuids, force_cnt, ret_streams[i].uuid) ||
            aaUuidListContains(fenced_uuids, fenced_cnt, ret_streams[i].uuid)) {
            serverLog(LL_WARNING, "AA: retired_streams conflicts with force_fullsync_peers/fenced_peers in '%s'.", path);
            goto fail;
        }
    }

    if (server.aa_region_id != 0 && parsed_region_id != (uint16_t)server.aa_region_id) {
        serverLog(LL_WARNING, "AA: Lineage file region_id=%u does not match configured aa-region-id=%d.",
                  (unsigned)parsed_region_id, server.aa_region_id);
        goto fail;
    }
    if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        uint8_t cfg_uuid[AA_UUID_BYTES];
        if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
            aaUuidFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg), cfg_uuid) != C_OK ||
            !aaUuidEq(parsed_shard_uuid, cfg_uuid)) {
            char ps[AA_UUID_STR_LEN + 1];
            aaUuidToStr(parsed_shard_uuid, ps);
            serverLog(LL_WARNING,
                      "AA: Lineage file shard_uuid=%s does not match configured aa-shard-uuid=%s.",
                      ps, server.aa_shard_uuid_cfg);
            goto fail;
        }
    }
    memcpy(server.aa_shard_uuid, parsed_shard_uuid, AA_UUID_BYTES);

    /* Reconcile self-origin AOF header epoch from any newer v_repl record
     * loaded during AOF replay before choosing best_epoch, preserving the
     * startup ENOENT check without reordering loadDataFromDisk(). */
    aaOriginOffset *self_v = aaFindVRepl(server.aa_shard_uuid);
    if (self_v && self_v->epoch > server.aa_aof_hdr_max_epoch) {
        server.aa_aof_hdr_max_epoch = self_v->epoch;
    }

    /* Reconcile monotonic failover epoch: max(conf, RDB/live, AOF HDR max, cluster currentEpoch). */
    uint64_t best_epoch = parsed_epoch;
    if (server.aa_failover_epoch > best_epoch) best_epoch = server.aa_failover_epoch;
    if (server.aa_aof_hdr_max_epoch > best_epoch) best_epoch = server.aa_aof_hdr_max_epoch;
    if (server.cluster_enabled && server.cluster && server.cluster->currentEpoch > best_epoch) {
        best_epoch = server.cluster->currentEpoch;
    }
    int conf_won_epoch = (parsed_epoch >= best_epoch);
    server.aa_failover_epoch = best_epoch;
    if (parsed_prev_epoch > server.aa_prev_failover_epoch) {
        server.aa_prev_failover_epoch = parsed_prev_epoch;
    }
    if (parsed_gc_floor > server.aa_gc_floor_hlc) {
        server.aa_gc_floor_hlc = parsed_gc_floor;
    }

    if (conf_won_epoch) {
        memcpy(server.replid, parsed_r1, AA_REPLID_SIZE + 1);
        memcpy(server.aa_origin_replid2, parsed_r2, AA_REPLID_SIZE + 1);
        server.aa_second_replid_offset = parsed_second_off;

        memset(server.aa_lineage_history, 0, sizeof(server.aa_lineage_history));
        for (uint64_t i = 0; i < parsed_hist_cnt; i++) {
            server.aa_lineage_history[i] = parsed_hist[i];
        }
        server.aa_lineage_hist_head = 0;
        server.aa_lineage_hist_count = (int)parsed_hist_cnt;
    } else if (server.aa_lineage_hist_count == 0 && parsed_hist_cnt > 0) {
        memset(server.aa_lineage_history, 0, sizeof(server.aa_lineage_history));
        for (uint64_t i = 0; i < parsed_hist_cnt; i++) {
            server.aa_lineage_history[i] = parsed_hist[i];
        }
        server.aa_lineage_hist_head = 0;
        server.aa_lineage_hist_count = (int)parsed_hist_cnt;
    }

    for (size_t i = 0; i < force_cnt; i++) {
        aaKnownPeer *p = aaGetOrCreateKnownPeer(force_uuids[i].uuid, 0, 0);
        if (p) p->force_fullsync_persisted = 1;
    }
    for (size_t i = 0; i < fenced_cnt; i++) {
        aaKnownPeer *p = aaGetOrCreateKnownPeer(fenced_uuids[i].uuid, 0, 0);
        if (p) p->reintegration_fenced = 1;
    }
    for (size_t i = 0; i < ret_stream_cnt; i++) {
        aaKnownPeer *p = aaGetOrCreateKnownPeer(ret_streams[i].uuid, ret_streams[i].region_id, 0);
        if (p) {
            p->retired = 1;
            p->active_in_quorum = 0;
            if (ret_streams[i].retired_hlc > p->retired_hlc) {
                p->retired_hlc = ret_streams[i].retired_hlc;
            }
        }
    }
    for (size_t i = 0; i < ret_writer_cnt; i++) {
        if (aaRegisterRetiredWriter(ret_writers[i].region_id,
                                    ret_writers[i].writer_epoch,
                                    ret_writers[i].replid_tag,
                                    ret_writers[i].retired_hlc,
                                    1) != C_OK) {
            serverLog(LL_WARNING, "AA: Failed restoring retired_writers from '%s'.", path);
            goto fail;
        }
    }

    if (parsed_zombie_fenced) {
        server.aa_zombie_fenced = 1;
        server.aa_zombie_write_fenced = 1;
    } else if (parsed_zombie_write_fenced || parsed_sim_fenced) {
        server.aa_zombie_write_fenced = 1;
    }
    aaMirrorSelfLineageToBacklog();
    rc = C_OK;

fail:
    if (rc != C_OK) {
        serverLog(LL_WARNING, "AA: Corrupt or invalid lineage file '%s'; refusing startup.", path);
    }
    zfree(force_uuids);
    zfree(fenced_uuids);
    zfree(ret_streams);
    zfree(ret_writers);
    zfree(buf);
    sdsfree(path);
    return rc;
}

int aaLineageSetPeerForceFullsync(const uint8_t shard_uuid[AA_UUID_BYTES], uint16_t region_id, int force) {
    if (!shard_uuid || aaUuidIsZero(shard_uuid)) return C_ERR;
    int want = force ? 1 : 0;
    /* Do not allocate permanent aaKnownPeer entries for unknown UUIDs when
     * clearing force_fullsync, and skip fsync when the flag is unchanged. */
    aaKnownPeer *p = want ? aaGetOrCreateKnownPeer(shard_uuid, region_id, 0) : aaFindKnownPeer(shard_uuid);
    if (!p) return want ? C_ERR : C_OK;
    if (p->force_fullsync_persisted == want) return C_OK;
    int prev = p->force_fullsync_persisted;
    p->force_fullsync_persisted = want;
    if (aaLineageConfSaveAtomic() != C_OK) {
        /* Roll back so retries do not short-circuit past a failed persist and
         * leave RAM diverged from aa-lineage.conf. */
        p->force_fullsync_persisted = prev;
        return C_ERR;
    }
    return C_OK;
}

int aaOnLocalPromotionPersist(uint64_t base_epoch,
                              const char *prev_replid,
                              uint64_t cutover_off,
                              const char *new_replid) {
    uint64_t prev_epoch = server.aa_failover_epoch;
    uint64_t prev_prev_epoch = server.aa_prev_failover_epoch;
    uint64_t prev_second_off = server.aa_second_replid_offset;
    char old_replid[AA_REPLID_SIZE + 1];
    memcpy(old_replid, server.replid, sizeof(old_replid));
    char old_replid2[AA_REPLID_SIZE + 1];
    memcpy(old_replid2, server.aa_origin_replid2, sizeof(old_replid2));
    aaLineageHistEntry old_hist[AA_LINEAGE_HISTORY_CAP];
    memcpy(old_hist, server.aa_lineage_history, sizeof(old_hist));
    int old_hist_head = server.aa_lineage_hist_head;
    int old_hist_count = server.aa_lineage_hist_count;

    uint64_t next_base = base_epoch > prev_epoch ? base_epoch : prev_epoch;
    server.aa_prev_failover_epoch = prev_epoch;
    server.aa_failover_epoch = next_base + 1;

    int staged_rw = 0, rw_existed = 0;
    uint64_t rw_reg = 0, rw_ep = 0, rw_tag = 0, rw_prev_hlc = 0, rw_prev_sweep_gen = 0;

    if (prev_replid && aaIsValidHex40(prev_replid, strnlen(prev_replid, AA_REPLID_SIZE)) &&
        !aaIsAllZeroHex40(prev_replid)) {
        uint64_t start_off = 0;
        if (server.aa_lineage_hist_count > 0) {
            int last_idx = (server.aa_lineage_hist_head + server.aa_lineage_hist_count - 1) % AA_LINEAGE_HISTORY_CAP;
            start_off = server.aa_lineage_history[last_idx].end_offset;
        }
        aaAppendHistoryEntry(prev_replid, prev_epoch, start_off, cutover_off);
        memcpy(server.aa_origin_replid2, prev_replid, AA_REPLID_SIZE);
        server.aa_origin_replid2[AA_REPLID_SIZE] = '\0';
        server.aa_second_replid_offset = cutover_off;

        rw_reg = (uint64_t)server.aa_region_id;
        rw_ep = prev_epoch;
        rw_tag = aaReplidTag64(prev_replid);
        if (rw_reg > 0 && rw_tag != 0) {
            aaRetiredWriter *existing = aaFindRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag);
            if (existing) {
                rw_existed = 1;
                rw_prev_hlc = existing->retired_hlc;
                rw_prev_sweep_gen = existing->sweep_gen;
            }
            if (aaRegisterRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag, server.aa_clock.last_hlc, 1) == C_OK) {
                staged_rw = 1;
            } else {
                serverLog(LL_WARNING,
                          "AA: Retired writer registry full; could not stage superseded writer (%u,%llu,%016llx) on promotion.",
                          (unsigned)rw_reg, (unsigned long long)rw_ep, (unsigned long long)rw_tag);
            }
        }
    }

    if (new_replid && aaIsValidHex40(new_replid, strnlen(new_replid, AA_REPLID_SIZE))) {
        memcpy(server.replid, new_replid, AA_REPLID_SIZE);
        server.replid[AA_REPLID_SIZE] = '\0';
    }

    aaMirrorSelfLineageToBacklog();
    int rc = aaLineageConfSaveAtomic();
    /* Roll back all promoted lineage fields whenever atomic persistence fails
     * (even if no retired-writer entry was staged) so memory matches disk. */
    if (rc != C_OK) {
        if (staged_rw) {
            if (rw_existed) {
                aaRetiredWriter *existing = aaFindRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag);
                if (existing) {
                    existing->retired_hlc = rw_prev_hlc;
                    existing->sweep_gen = rw_prev_sweep_gen;
                }
            } else if (server.aa_retired_writers) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_retired_writers, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaRetiredWriter *rw = ln->value;
                    if (rw->region_id == (uint16_t)rw_reg && rw->writer_epoch == rw_ep && rw->replid_tag == rw_tag) {
                        listDelNode(server.aa_retired_writers, ln);
                        break;
                    }
                }
            }
        }
        server.aa_failover_epoch = prev_epoch;
        server.aa_prev_failover_epoch = prev_prev_epoch;
        server.aa_second_replid_offset = prev_second_off;
        memcpy(server.replid, old_replid, sizeof(old_replid));
        memcpy(server.aa_origin_replid2, old_replid2, sizeof(old_replid2));
        memcpy(server.aa_lineage_history, old_hist, sizeof(old_hist));
        server.aa_lineage_hist_head = old_hist_head;
        server.aa_lineage_hist_count = old_hist_count;
        aaMirrorSelfLineageToBacklog();
    }
    return rc;
}

int aaOnNonSyncReloadLineageRotate(const char *reason) {
    if (!server.aa_enabled) return C_OK;
    char prev_replid[AA_REPLID_SIZE + 1];
    aaCopyReplId40(prev_replid, server.replid);
    prev_replid[AA_REPLID_SIZE] = '\0';

    aaOriginBacklog *bl = aaFindOriginBacklog(server.aa_shard_uuid);
    uint64_t cutover_off = bl ? bl->end_offset : 0;
    uint64_t prev_epoch = server.aa_failover_epoch;

    changeReplicationId();
    int rc = aaOnLocalPromotionPersist(prev_epoch, prev_replid, cutover_off, server.replid);
    serverLog(LL_NOTICE,
              "AA: Rotated lineage after non-sync reload (%s): epoch %llu -> %llu, replid=%s",
              reason ? reason : "unknown",
              (unsigned long long)prev_epoch,
              (unsigned long long)server.aa_failover_epoch,
              server.replid);
    return rc;
}

/* ---------- Deferred standby shard_uuid adoption ---------- */

static struct {
    int pending;
    uint8_t old_uuid[AA_UUID_BYTES];
    uint8_t new_uuid[AA_UUID_BYTES];
} aa_pending_standby_adopt;

int aaRdbHasPendingStandbyAdopt(void) {
    return aa_pending_standby_adopt.pending;
}

/* Commit deferred standby UUID adoption strictly after full RDB EOF and CRC64
 * verification so a truncated or corrupt transfer cannot replace local identity
 * or discard stream state before persisting aa-lineage.conf. */
int aaRdbCommitPendingStandbyAdopt(void) {
    if (!aa_pending_standby_adopt.pending) return C_OK;
    uint8_t prev_uuid[AA_UUID_BYTES];
    uint8_t old_uuid[AA_UUID_BYTES];
    memcpy(prev_uuid, server.aa_shard_uuid, AA_UUID_BYTES);
    memcpy(old_uuid, aa_pending_standby_adopt.old_uuid, AA_UUID_BYTES);
    memcpy(server.aa_shard_uuid, aa_pending_standby_adopt.new_uuid, AA_UUID_BYTES);
    aaMirrorSelfLineageToBacklog();
    if (aaLineageConfSaveAtomic() == C_ERR) {
        memcpy(server.aa_shard_uuid, prev_uuid, AA_UUID_BYTES);
        aaMirrorSelfLineageToBacklog();
        aa_pending_standby_adopt.pending = 0;
        serverLog(LL_WARNING, "AA: Failed persisting adopted standby shard_uuid after RDB EOF/CRC; rolled back.");
        return C_ERR;
    }
    if (!aaUuidIsZero(old_uuid) && !aaUuidEq(old_uuid, server.aa_shard_uuid)) {
        aaDropStreamState(old_uuid);
    }
    aa_pending_standby_adopt.pending = 0;
    return C_OK;
}

void aaRdbDiscardPendingStandbyAdopt(void) {
    memset(&aa_pending_standby_adopt, 0, sizeof(aa_pending_standby_adopt));
}

/* ---------- RDB opcode 236 v2 (RDB_OPCODE_AA_ORIGIN_LINEAGE) ---------- */

AA_STATIC_ASSERT(AA_LINEAGE_RDB_HDR_BYTES == 1 + 2 + AA_UUID_BYTES + 8 + 8 + AA_REPLID_SIZE + AA_REPLID_SIZE + 8 + 8 + 1,
                 "AA_LINEAGE_RDB_HDR_BYTES mismatch");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_HIST_BYTES == AA_REPLID_SIZE + 8 + 8 + 8,
                 "AA_LINEAGE_RDB_HIST_BYTES mismatch");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_PEER_BYTES == AA_UUID_BYTES + 2 + 1 + 8 + 1 + 1 + 1 + 8 + 8,
                 "AA_LINEAGE_RDB_PEER_BYTES mismatch");
AA_STATIC_ASSERT(AA_LINEAGE_RDB_VREPL_BYTES == AA_UUID_BYTES + 2 + AA_REPLID_SIZE + 8 + 8 + 8,
                 "AA_LINEAGE_RDB_VREPL_BYTES mismatch");

int aaRdbSaveOriginLineage(rio *rdb, const uint8_t *slot_filter_bmp) {
    if (rdbSaveType(rdb, RDB_OPCODE_AA_ORIGIN_LINEAGE) == -1) return C_ERR;

    unsigned char hdr[AA_LINEAGE_RDB_HDR_BYTES];
    size_t off = 0;
    hdr[off++] = AA_LINEAGE_RDB_VER;
    aaPutLE16(hdr + off, (uint16_t)server.aa_region_id); off += 2;
    memcpy(hdr + off, server.aa_shard_uuid, AA_UUID_BYTES); off += AA_UUID_BYTES;
    aaPutLE64(hdr + off, server.aa_failover_epoch); off += 8;
    aaPutLE64(hdr + off, server.aa_prev_failover_epoch); off += 8;
    aaCopyReplId40((char *)(hdr + off), server.replid); off += AA_REPLID_SIZE;
    aaCopyReplId40((char *)(hdr + off), server.aa_origin_replid2); off += AA_REPLID_SIZE;
    aaPutLE64(hdr + off, server.aa_second_replid_offset); off += 8;
    aaPutLE64(hdr + off, server.aa_gc_floor_hlc); off += 8;
    int hcnt = server.aa_lineage_hist_count;
    if (hcnt < 0) hcnt = 0;
    if (hcnt > AA_LINEAGE_HISTORY_CAP) hcnt = AA_LINEAGE_HISTORY_CAP;
    hdr[off++] = (uint8_t)hcnt;
    if (rdbWriteRaw(rdb, hdr, sizeof(hdr)) == -1) return C_ERR;

    for (int i = 0; i < hcnt; i++) {
        int slot = (server.aa_lineage_hist_head + i) % AA_LINEAGE_HISTORY_CAP;
        const aaLineageHistEntry *e = &server.aa_lineage_history[slot];
        unsigned char hb[AA_LINEAGE_RDB_HIST_BYTES];
        aaCopyReplId40((char *)hb, e->replid);
        aaPutLE64(hb + AA_REPLID_SIZE, e->failover_epoch);
        aaPutLE64(hb + AA_REPLID_SIZE + 8, e->start_offset);
        aaPutLE64(hb + AA_REPLID_SIZE + 16, e->end_offset);
        if (rdbWriteRaw(rdb, hb, sizeof(hb)) == -1) return C_ERR;
    }

    uint32_t peer_cnt = 0;
    if (!slot_filter_bmp && server.aa_known_peers) {
        listIter cli;
        listNode *cln;
        listRewind(server.aa_known_peers, &cli);
        while ((cln = listNext(&cli)) != NULL) {
            aaKnownPeer *p = cln->value;
            if (aaUuidIsZero(p->shard_uuid) || p->region_id == 0 || p->region_id > 65534) continue;
            peer_cnt++;
        }
    }
    unsigned char cnt_buf[4];
    aaPutLE32(cnt_buf, peer_cnt);
    if (rdbWriteRaw(rdb, cnt_buf, sizeof(cnt_buf)) == -1) return C_ERR;

    if (peer_cnt > 0) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (aaUuidIsZero(p->shard_uuid) || p->region_id == 0 || p->region_id > 65534) continue;
            unsigned char pb[AA_LINEAGE_RDB_PEER_BYTES];
            size_t poff = 0;
            memcpy(pb + poff, p->shard_uuid, AA_UUID_BYTES); poff += AA_UUID_BYTES;
            aaPutLE16(pb + poff, p->region_id); poff += 2;
            pb[poff++] = p->hop_slot;
            aaPutLE64(pb + poff, p->last_acked_hlc); poff += 8;
            pb[poff++] = p->active_in_quorum ? 1 : 0;
            pb[poff++] = p->reintegration_fenced ? 1 : 0;
            pb[poff++] = p->retired ? 1 : 0;
            aaPutLE64(pb + poff, p->sync_gen); poff += 8;
            aaPutLE64(pb + poff, p->retired_hlc); poff += 8;
            if (rdbWriteRaw(rdb, pb, sizeof(pb)) == -1) return C_ERR;
        }
    }

    uint32_t vrepl_cnt = 0;
    if (server.aa_v_repl) {
        listIter vcli;
        listNode *vcln;
        listRewind(server.aa_v_repl, &vcli);
        while ((vcln = listNext(&vcli)) != NULL) {
            aaOriginOffset *v = vcln->value;
            if (aaUuidIsZero(v->shard_uuid) || v->region_id == 0 || v->region_id > 65534) continue;
            vrepl_cnt++;
        }
    }
    aaPutLE32(cnt_buf, vrepl_cnt);
    if (rdbWriteRaw(rdb, cnt_buf, sizeof(cnt_buf)) == -1) return C_ERR;

    if (vrepl_cnt > 0) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (aaUuidIsZero(v->shard_uuid) || v->region_id == 0 || v->region_id > 65534) continue;
            unsigned char vb[AA_LINEAGE_RDB_VREPL_BYTES];
            size_t voff = 0;
            memcpy(vb + voff, v->shard_uuid, AA_UUID_BYTES); voff += AA_UUID_BYTES;
            aaPutLE16(vb + voff, v->region_id); voff += 2;
            aaCopyReplId40((char *)(vb + voff), v->origin_replid); voff += AA_REPLID_SIZE;
            aaPutLE64(vb + voff, v->epoch); voff += 8;
            aaPutLE64(vb + voff, v->offset); voff += 8;
            aaPutLE64(vb + voff, v->durable_offset); voff += 8;
            if (rdbWriteRaw(rdb, vb, sizeof(vb)) == -1) return C_ERR;
        }
    }

    uint8_t has_filter = slot_filter_bmp ? 1 : 0;
    if (rdbWriteRaw(rdb, &has_filter, 1) == -1) return C_ERR;
    if (has_filter) {
        if (rdbWriteRaw(rdb, (void *)slot_filter_bmp, AA_SLOT_BITMAP_BYTES) == -1) return C_ERR;
    }

    if (rdbSaveLen(rdb, 0) == -1) return C_ERR;
    return C_OK;
}

int aaRdbLoadOriginLineage(rio *rdb, int rdbflags) {
    unsigned char hdr[AA_LINEAGE_RDB_HDR_BYTES];
    if (rioRead(rdb, hdr, sizeof(hdr)) == 0) return C_ERR;

    size_t off = 0;
    uint8_t ver = hdr[off++];
    if (ver != AA_LINEAGE_RDB_VER) {
        serverLog(LL_WARNING, "AA: Unsupported RDB_OPCODE_AA_ORIGIN_LINEAGE version %u", (unsigned)ver);
        return C_ERR;
    }
    uint16_t src_region_id = aaGetLE16(hdr + off); off += 2;
    uint8_t src_shard_uuid[AA_UUID_BYTES];
    memcpy(src_shard_uuid, hdr + off, AA_UUID_BYTES); off += AA_UUID_BYTES;
    if (src_region_id == 0 || src_region_id > 65534 || aaUuidIsZero(src_shard_uuid)) {
        serverLog(LL_WARNING, "AA: Invalid RDB 236 header identity (region=%u).", (unsigned)src_region_id);
        return C_ERR;
    }
    uint64_t failover_epoch = aaGetLE64(hdr + off); off += 8;
    uint64_t prev_failover_epoch = aaGetLE64(hdr + off); off += 8;
    char origin_replid[AA_REPLID_SIZE + 1];
    char origin_replid2[AA_REPLID_SIZE + 1];
    memcpy(origin_replid, hdr + off, AA_REPLID_SIZE); origin_replid[AA_REPLID_SIZE] = '\0'; off += AA_REPLID_SIZE;
    memcpy(origin_replid2, hdr + off, AA_REPLID_SIZE); origin_replid2[AA_REPLID_SIZE] = '\0'; off += AA_REPLID_SIZE;
    uint64_t second_replid_offset = aaGetLE64(hdr + off); off += 8;
    uint64_t gc_floor_hlc = aaGetLE64(hdr + off); off += 8;
    uint8_t hist_cnt = hdr[off++];
    if (hist_cnt > AA_LINEAGE_HISTORY_CAP) return C_ERR;

    aaLineageHistEntry hist[AA_LINEAGE_HISTORY_CAP];
    memset(hist, 0, sizeof(hist));
    for (uint8_t i = 0; i < hist_cnt; i++) {
        unsigned char hb[AA_LINEAGE_RDB_HIST_BYTES];
        if (rioRead(rdb, hb, sizeof(hb)) == 0) return C_ERR;
        memcpy(hist[i].replid, hb, AA_REPLID_SIZE);
        hist[i].replid[AA_REPLID_SIZE] = '\0';
        hist[i].failover_epoch = aaGetLE64(hb + AA_REPLID_SIZE);
        hist[i].start_offset = aaGetLE64(hb + AA_REPLID_SIZE + 8);
        hist[i].end_offset = aaGetLE64(hb + AA_REPLID_SIZE + 16);
    }

    int is_merge = (rdbflags & RDBFLAGS_AA_MERGE) != 0;
    unsigned char cnt_buf[4];
    if (rioRead(rdb, cnt_buf, sizeof(cnt_buf)) == 0) return C_ERR;
    uint32_t peer_cnt = aaGetLE32(cnt_buf);

    typedef struct tmpPeerRec {
        uint8_t shard_uuid[AA_UUID_BYTES];
        uint16_t region_id;
        uint8_t hop_slot;
        uint64_t last_acked_hlc;
        uint8_t active_in_quorum;
        uint8_t reintegration_fenced;
        uint8_t retired;
        uint64_t sync_gen;
        uint64_t retired_hlc;
    } tmpPeerRec;

    tmpPeerRec *peers = NULL;
    if (peer_cnt > 0) {
        if (peer_cnt > AA_MAX_RDB_VECTOR_ENTRIES) return C_ERR;
        peers = zmalloc(peer_cnt * sizeof(tmpPeerRec));
        for (uint32_t i = 0; i < peer_cnt; i++) {
            unsigned char pb[AA_LINEAGE_RDB_PEER_BYTES];
            if (rioRead(rdb, pb, sizeof(pb)) == 0) {
                zfree(peers);
                return C_ERR;
            }
            size_t poff = 0;
            memcpy(peers[i].shard_uuid, pb + poff, AA_UUID_BYTES); poff += AA_UUID_BYTES;
            peers[i].region_id = aaGetLE16(pb + poff); poff += 2;
            peers[i].hop_slot = pb[poff++];
            peers[i].last_acked_hlc = aaGetLE64(pb + poff); poff += 8;
            peers[i].active_in_quorum = pb[poff++];
            peers[i].reintegration_fenced = pb[poff++];
            peers[i].retired = pb[poff++];
            peers[i].sync_gen = aaGetLE64(pb + poff); poff += 8;
            peers[i].retired_hlc = aaGetLE64(pb + poff); poff += 8;
            if (aaUuidIsZero(peers[i].shard_uuid) ||
                peers[i].region_id == 0 || peers[i].region_id > 65534 ||
                (peers[i].hop_slot >= 64 && peers[i].hop_slot != AA_HOP_SLOT_OVERFLOW) ||
                peers[i].active_in_quorum > 1 ||
                peers[i].reintegration_fenced > 1 ||
                peers[i].retired > 1) {
                zfree(peers);
                return C_ERR;
            }
        }
    }

    if (rioRead(rdb, cnt_buf, sizeof(cnt_buf)) == 0) {
        zfree(peers);
        return C_ERR;
    }
    uint32_t vrepl_cnt = aaGetLE32(cnt_buf);

    typedef struct tmpVReplRec {
        uint8_t shard_uuid[AA_UUID_BYTES];
        uint16_t region_id;
        char replid[AA_REPLID_SIZE + 1];
        uint64_t epoch;
        uint64_t offset;
        uint64_t durable_offset;
    } tmpVReplRec;

    tmpVReplRec *vrepls = NULL;
    if (vrepl_cnt > 0) {
        if (vrepl_cnt > AA_MAX_RDB_VECTOR_ENTRIES) {
            zfree(peers);
            return C_ERR;
        }
        vrepls = zmalloc(vrepl_cnt * sizeof(tmpVReplRec));
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            unsigned char vb[AA_LINEAGE_RDB_VREPL_BYTES];
            if (rioRead(rdb, vb, sizeof(vb)) == 0) {
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
            size_t voff = 0;
            memcpy(vrepls[i].shard_uuid, vb + voff, AA_UUID_BYTES); voff += AA_UUID_BYTES;
            vrepls[i].region_id = aaGetLE16(vb + voff); voff += 2;
            memcpy(vrepls[i].replid, vb + voff, AA_REPLID_SIZE);
            vrepls[i].replid[AA_REPLID_SIZE] = '\0';
            voff += AA_REPLID_SIZE;
            vrepls[i].epoch = aaGetLE64(vb + voff); voff += 8;
            vrepls[i].offset = aaGetLE64(vb + voff); voff += 8;
            vrepls[i].durable_offset = aaGetLE64(vb + voff); voff += 8;
            if (aaUuidIsZero(vrepls[i].shard_uuid) ||
                vrepls[i].region_id == 0 || vrepls[i].region_id > 65534 ||
                !aaIsValidHex40(vrepls[i].replid, AA_REPLID_SIZE)) {
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
        }
    }

    uint8_t has_slot_filter = 0;
    if (rioRead(rdb, &has_slot_filter, 1) == 0 || has_slot_filter > 1) {
        zfree(vrepls);
        zfree(peers);
        return C_ERR;
    }
    if (has_slot_filter == 1) {
        unsigned char bmp[AA_SLOT_BITMAP_BYTES];
        if (rioRead(rdb, bmp, sizeof(bmp)) == 0) {
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
    }

    uint64_t skip_len = rdbLoadLen(rdb, NULL);
    if (skip_len == RDB_LENERR || skip_len > AA_MAX_RDB_LINEAGE_SKIP_LEN) {
        zfree(vrepls);
        zfree(peers);
        return C_ERR;
    }
    char scratch[256];
    while (skip_len > 0) {
        size_t chunk = skip_len > sizeof(scratch) ? sizeof(scratch) : (size_t)skip_len;
        if (rioRead(rdb, scratch, chunk) == 0) {
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
        skip_len -= chunk;
    }

    /* When AA is disabled (for example, inspecting or rewriting an AA RDB for
     * offline quarantine recovery or text-only AOF output), validate opcode 236
     * framing and bounds above but skip region/UUID enforcement and lineage
     * file writes so an unconfigured aa-region-id (0) never blocks loading. */
    if (!server.aa_enabled) {
        zfree(vrepls);
        zfree(peers);
        return C_OK;
    }

    /* Apply parsed lineage payload according to load vs AA merge semantics. */
    if (is_merge) {
        if (aaUuidEq(src_shard_uuid, server.aa_shard_uuid) && failover_epoch > server.aa_failover_epoch) {
            char us[AA_UUID_STR_LEN + 1];
            aaUuidToStr(src_shard_uuid, us);
            serverLog(LL_WARNING,
                      "AA: Zombie fence triggered from RDB 236 (same shard_uuid=%s region=%u, incoming epoch=%llu > local=%llu).",
                      us, (unsigned)src_region_id,
                      (unsigned long long)failover_epoch,
                      (unsigned long long)server.aa_failover_epoch);
            server.aa_zombie_fenced = 1;
            server.aa_zombie_write_fenced = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() == C_ERR) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence state from RDB 236.");
            }
        }
        if (gc_floor_hlc > server.aa_gc_floor_hlc) {
            server.aa_gc_floor_hlc = gc_floor_hlc;
        }
        if (!has_slot_filter) {
            for (uint32_t i = 0; i < peer_cnt; i++) {
                if (aaUuidEq(peers[i].shard_uuid, server.aa_shard_uuid)) continue;
                aaKnownPeer *existing = aaFindKnownPeer(peers[i].shard_uuid);
                /* Do NOT resurrect an absent/GC'd retired stream as active_in_quorum=1. */
                if (!existing && !peers[i].retired && !peers[i].reintegration_fenced) continue;
                aaKnownPeer *p = existing ? existing : aaGetOrCreateKnownPeer(peers[i].shard_uuid, peers[i].region_id, 0);
                if (!p) continue;
                if (p->region_id == 0) p->region_id = peers[i].region_id;
                if (peers[i].hop_slot < 64 || peers[i].hop_slot == AA_HOP_SLOT_OVERFLOW) {
                    p->hop_slot = peers[i].hop_slot;
                }
                if (peers[i].last_acked_hlc > p->last_acked_hlc) {
                    p->last_acked_hlc = peers[i].last_acked_hlc;
                }
                if (peers[i].sync_gen > p->sync_gen) {
                    p->sync_gen = peers[i].sync_gen;
                }
                if (peers[i].reintegration_fenced) p->reintegration_fenced = 1;
                if (peers[i].retired) {
                    p->retired = 1;
                    p->active_in_quorum = 0;
                    if (peers[i].retired_hlc > p->retired_hlc) p->retired_hlc = peers[i].retired_hlc;
                } else if (existing && peers[i].active_in_quorum && !p->reintegration_fenced && !p->retired) {
                    p->active_in_quorum = 1;
                }
            }
        }
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            if (has_slot_filter) continue;
            if (aaUuidEq(vrepls[i].shard_uuid, server.aa_shard_uuid)) continue;
            if (aaIsShardUuidRetired(vrepls[i].shard_uuid)) continue;
            aaOriginOffset *v = aaGetOrCreateVRepl(vrepls[i].shard_uuid, vrepls[i].region_id);
            if (!v) continue;
            int in_valid = aaIsValidHex40(vrepls[i].replid, AA_REPLID_SIZE) && !aaIsAllZeroHex40(vrepls[i].replid);
            int cur_valid = aaIsValidHex40(v->origin_replid, strnlen(v->origin_replid, AA_REPLID_SIZE)) &&
                            !aaIsAllZeroHex40(v->origin_replid);
            if (vrepls[i].epoch > v->epoch) {
                v->epoch = vrepls[i].epoch;
                if (in_valid) memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                v->offset = vrepls[i].offset;
                v->durable_offset = vrepls[i].durable_offset;
            } else if (vrepls[i].epoch == v->epoch) {
                if (!cur_valid && in_valid) {
                    memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                    cur_valid = 1;
                }
                if (!in_valid || !cur_valid || memcmp(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE) == 0) {
                    if (vrepls[i].offset > v->offset) v->offset = vrepls[i].offset;
                    if (vrepls[i].durable_offset > v->durable_offset) v->durable_offset = vrepls[i].durable_offset;
                }
            }
        }
    } else {
        /* Non-merge load (local restart or HA standby FULLRESYNC inheritance). */
        if (src_region_id != (uint16_t)server.aa_region_id) {
            serverLog(LL_WARNING,
                      "AA: Refusing RDB 236 load from different region_id=%u (local aa-region-id=%d).",
                      (unsigned)src_region_id, server.aa_region_id);
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
        /* Restrict automatic shard_uuid adoption and lineage persistence to
         * live replication FULLRESYNC on a replica: startup loadDataFromDisk()
         * runs before aaLineageConfLoadAndReconcile(), so writing
         * aa-lineage.conf here would silently mask a missing lineage file on a
         * non-empty data directory and bypass the ENOENT boot refusal. */
        int is_repl_sync = (rdbflags & RDBFLAGS_REPLICATION) != 0;
        if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
            uint8_t cfg_uuid[AA_UUID_BYTES];
            if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
                aaUuidFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg), cfg_uuid) != C_OK ||
                !aaUuidEq(src_shard_uuid, cfg_uuid)) {
                char us[AA_UUID_STR_LEN + 1];
                aaUuidToStr(src_shard_uuid, us);
                serverLog(LL_WARNING,
                          "AA: Refusing RDB 236 load with shard_uuid=%s contradicting pinned aa-shard-uuid=%s.",
                          us, server.aa_shard_uuid_cfg);
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
        } else if (is_repl_sync && !iAmPrimary()) {
            /* Reject duplicate RDB 236 records with a conflicting identity rather
             * than overwriting or ignoring a staged standby adoption. */
            if (aa_pending_standby_adopt.pending &&
                !aaUuidEq(src_shard_uuid, aa_pending_standby_adopt.new_uuid)) {
                char prev_us[AA_UUID_STR_LEN + 1], new_us[AA_UUID_STR_LEN + 1];
                aaUuidToStr(aa_pending_standby_adopt.new_uuid, prev_us);
                aaUuidToStr(src_shard_uuid, new_us);
                serverLog(LL_WARNING,
                          "AA: Refusing duplicate RDB 236 load with conflicting shard_uuid=%s (pending=%s).",
                          new_us, prev_us);
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
            if (!aaUuidEq(src_shard_uuid, server.aa_shard_uuid)) {
                /* Stage adoption until rdbLoadRioWithLoadingCtx() verifies EOF and
                 * CRC64 so corrupt transfers cannot mutate identity or drop streams. */
                aa_pending_standby_adopt.pending = 1;
                memcpy(aa_pending_standby_adopt.old_uuid, server.aa_shard_uuid, AA_UUID_BYTES);
                memcpy(aa_pending_standby_adopt.new_uuid, src_shard_uuid, AA_UUID_BYTES);
            }
        }
        const uint8_t *effective_self_uuid = aa_pending_standby_adopt.pending
                                                 ? aa_pending_standby_adopt.new_uuid
                                                 : server.aa_shard_uuid;

        if (failover_epoch > server.aa_failover_epoch) {
            server.aa_failover_epoch = failover_epoch;
            if (aaIsValidHex40(origin_replid, AA_REPLID_SIZE) && !aaIsAllZeroHex40(origin_replid)) {
                memcpy(server.replid, origin_replid, AA_REPLID_SIZE + 1);
            }
        }
        if (prev_failover_epoch > server.aa_prev_failover_epoch) {
            server.aa_prev_failover_epoch = prev_failover_epoch;
        }
        if (gc_floor_hlc > server.aa_gc_floor_hlc) {
            server.aa_gc_floor_hlc = gc_floor_hlc;
        }
        if (server.aa_lineage_hist_count == 0 && hist_cnt > 0) {
            memcpy(server.aa_lineage_history, hist, sizeof(hist));
            server.aa_lineage_hist_head = 0;
            server.aa_lineage_hist_count = (int)hist_cnt;
        }
        if (server.aa_origin_replid2[0] == '\0' &&
            aaIsValidHex40(origin_replid2, AA_REPLID_SIZE) && !aaIsAllZeroHex40(origin_replid2)) {
            memcpy(server.aa_origin_replid2, origin_replid2, AA_REPLID_SIZE + 1);
            server.aa_second_replid_offset = second_replid_offset;
        }
        if (!has_slot_filter) {
            for (uint32_t i = 0; i < peer_cnt; i++) {
                if (aaUuidEq(peers[i].shard_uuid, effective_self_uuid)) continue;
                aaKnownPeer *existing = aaFindKnownPeer(peers[i].shard_uuid);
                if (!existing && !peers[i].retired && !peers[i].reintegration_fenced) continue;
                aaKnownPeer *p = existing ? existing : aaGetOrCreateKnownPeer(peers[i].shard_uuid, peers[i].region_id, 0);
                if (!p) continue;
                if (p->region_id == 0) p->region_id = peers[i].region_id;
                if (peers[i].hop_slot < 64 || peers[i].hop_slot == AA_HOP_SLOT_OVERFLOW) {
                    p->hop_slot = peers[i].hop_slot;
                }
                if (peers[i].last_acked_hlc > p->last_acked_hlc) p->last_acked_hlc = peers[i].last_acked_hlc;
                if (peers[i].sync_gen > p->sync_gen) p->sync_gen = peers[i].sync_gen;
                if (peers[i].reintegration_fenced) p->reintegration_fenced = 1;
                if (peers[i].retired) {
                    p->retired = 1;
                    p->active_in_quorum = 0;
                    if (peers[i].retired_hlc > p->retired_hlc) p->retired_hlc = peers[i].retired_hlc;
                } else if (existing && peers[i].active_in_quorum && !p->reintegration_fenced && !p->retired) {
                    p->active_in_quorum = 1;
                }
            }
        }
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            if (has_slot_filter) continue;
            if (aaIsShardUuidRetired(vrepls[i].shard_uuid)) continue;
            aaOriginOffset *v = aaGetOrCreateVRepl(vrepls[i].shard_uuid, vrepls[i].region_id);
            if (!v) continue;
            int in_valid = aaIsValidHex40(vrepls[i].replid, AA_REPLID_SIZE) && !aaIsAllZeroHex40(vrepls[i].replid);
            int cur_valid = aaIsValidHex40(v->origin_replid, strnlen(v->origin_replid, AA_REPLID_SIZE)) &&
                            !aaIsAllZeroHex40(v->origin_replid);
            if (vrepls[i].epoch > v->epoch) {
                v->epoch = vrepls[i].epoch;
                if (in_valid) memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                v->offset = vrepls[i].offset;
                v->durable_offset = vrepls[i].durable_offset;
            } else if (vrepls[i].epoch == v->epoch) {
                if (!cur_valid && in_valid) {
                    memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                    cur_valid = 1;
                }
                if (!in_valid || !cur_valid || memcmp(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE) == 0) {
                    if (vrepls[i].offset > v->offset) v->offset = vrepls[i].offset;
                    if (vrepls[i].durable_offset > v->durable_offset) v->durable_offset = vrepls[i].durable_offset;
                }
            }
        }
        aaMirrorSelfLineageToBacklog();
    }

    zfree(vrepls);
    zfree(peers);
    return C_OK;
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
    for (int s = 0; s < CLUSTER_SLOTS; s++) {
        if (server.cluster->slots[s] == server.cluster->myself) {
            out_bmp[s >> 3] |= (uint8_t)(1U << (s & 7));
        }
    }
}
