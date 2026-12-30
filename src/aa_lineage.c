#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"
#include "cluster_migrateslots.h"
#include "crc64.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define AA_LINEAGE_MAGIC_V3 "# AA-LINEAGE-V3"
#define AA_LINEAGE_MAGIC_V2 "# AA-LINEAGE-V2"
#define AA_LINEAGE_MAGIC_V1 "# AA-LINEAGE-V1"
#define AA_LINEAGE_MAX_FILE_BYTES (64 * 1024 * 1024)

static int aaParseStrictU64(const char *s, size_t len, uint64_t *out) {
    return aaParseStrictU64NoLeadZero(s, len, out);
}

static int aaParseStrictU16(const char *s, size_t len, uint16_t *out) {
    uint64_t v = 0;
    if (!aaParseStrictU64(s, len, &v) || v > UINT16_MAX) return 0;
    *out = (uint16_t)v;
    return 1;
}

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


static inline void aaGetShardId(const unsigned char *src, aaShardId *out) {
    out->kind = src[0];
    memcpy(out->raw, src + 1, AA_SHARD_ID_RAW_BYTES);
}


static inline void aaPutShardId(unsigned char *dst, const aaShardId *id) {
    dst[0] = id->kind;
    memcpy(dst + 1, id->raw, AA_SHARD_ID_RAW_BYTES);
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

static int aaIsAllZeroHex40(const char *s) {
    if (!s) return 1;
    for (size_t i = 0; i < AA_REPLID_SIZE; i++) {
        if (s[i] != '0') return 0;
    }
    return 1;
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
            !aaParseStrictU16(rest1, reglen, &reg) || reg > 65534 ||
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

/* ---------- Startup RDB 236 identity stash ---------- */

static struct {
    int has;
    uint16_t deployment_id;
    aaShardId shard_id;
    uint8_t epoch_mode;
} aa_loaded_rdb_identity;

void aaClearLoadedRdbIdentity(void) {
    memset(&aa_loaded_rdb_identity, 0, sizeof(aa_loaded_rdb_identity));
}

int aaStashLoadedIdentity(uint16_t deployment_id, const aaShardId *shard_id, uint8_t epoch_mode) {
    if (!shard_id || !aaShardIdIsValid(shard_id) || deployment_id == 0 || deployment_id > 65534 ||
        (epoch_mode != AA_EPOCH_MODE_STANDALONE && epoch_mode != AA_EPOCH_MODE_CLUSTER)) {
        return C_ERR;
    }
    if (aa_loaded_rdb_identity.has) {
        if (aa_loaded_rdb_identity.deployment_id != deployment_id ||
            aa_loaded_rdb_identity.epoch_mode != epoch_mode ||
            !aaShardIdEq(&aa_loaded_rdb_identity.shard_id, shard_id)) {
            serverLog(LL_WARNING, "AA: Conflicting loaded identity records during replay.");
            return C_ERR;
        }
        return C_OK;
    }
    aa_loaded_rdb_identity.has = 1;
    aa_loaded_rdb_identity.deployment_id = deployment_id;
    aa_loaded_rdb_identity.shard_id = *shard_id;
    aa_loaded_rdb_identity.epoch_mode = epoch_mode;
    return C_OK;
}

int aaVerifyLoadedRdbIdentity(const char *context) {
    if (!aa_loaded_rdb_identity.has) return C_OK;
    uint8_t expected_mode = server.cluster_enabled ? AA_EPOCH_MODE_CLUSTER : AA_EPOCH_MODE_STANDALONE;
    if (aa_loaded_rdb_identity.epoch_mode != expected_mode) {
        serverLog(LL_WARNING,
                  "AA: Loaded RDB (%s) epoch_mode=%u does not match server mode=%u.",
                  context ? context : "unknown",
                  (unsigned)aa_loaded_rdb_identity.epoch_mode,
                  (unsigned)expected_mode);
        return C_ERR;
    }
    if (server.aa_deployment_id != 0 &&
        aa_loaded_rdb_identity.deployment_id != (uint16_t)server.aa_deployment_id) {
        serverLog(LL_WARNING,
                  "AA: Loaded RDB (%s) deployment_id=%u does not match aa-deployment-id=%d.",
                  context ? context : "unknown",
                  (unsigned)aa_loaded_rdb_identity.deployment_id,
                  server.aa_deployment_id);
        return C_ERR;
    }
    if (aaShardIdIsValid(&server.aa_shard_id) &&
        !aaShardIdEq(&aa_loaded_rdb_identity.shard_id, &server.aa_shard_id)) {
        char rs[AA_SHARD_ID_STR_MAX + 1], ls[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&aa_loaded_rdb_identity.shard_id, rs);
        aaShardIdToStr(&server.aa_shard_id, ls);
        serverLog(LL_WARNING,
                  "AA: Loaded RDB (%s) shard_id=%s does not match local shard_id=%s.",
                  context ? context : "unknown", rs, ls);
        return C_ERR;
    }
    return C_OK;
}

static void aaMirrorSelfLineageToBacklog(void) {
    aaOriginBacklog *bl = aaFindOriginBacklog(&server.aa_shard_id);
    if (!bl) return;
    bl->deployment_id = (uint16_t)server.aa_deployment_id;
    aaCopyReplId40(bl->active_replid, server.replid);
    bl->active_replid[AA_REPLID_SIZE] = '\0';
    bl->failover_epoch = aaCurrentEpoch();
    memcpy(bl->history, server.aa_lineage_history, sizeof(bl->history));
    bl->hist_head = server.aa_lineage_hist_head;
    bl->hist_count = server.aa_lineage_hist_count;
}

static void aaAppendHistoryEntry(const char *replid, uint64_t epoch, uint64_t start_off, uint64_t end_off) {
    if (!replid || !aaIsValidHex40(replid, strnlen(replid, AA_REPLID_SIZE)) || aaIsAllZeroHex40(replid)) {
        return;
    }
    /* Keep replids unique in the bounded history ring by updating in place. */
    for (int i = 0; i < server.aa_lineage_hist_count; i++) {
        int slot = (server.aa_lineage_hist_head + i) % AA_LINEAGE_HISTORY_CAP;
        aaLineageHistEntry *e = &server.aa_lineage_history[slot];
        if (memcmp(e->replid, replid, AA_REPLID_SIZE) == 0) {
            if (epoch > e->failover_epoch) e->failover_epoch = epoch;
            if (end_off > e->end_offset) e->end_offset = end_off;
            return;
        }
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


/* ---------- Atomic aa-lineage.conf v3 persistence ---------- */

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

static sds aaFormatPeerShardIdFlagList(int force_fullsync_mode) {
    sds out = sdsempty();
    int first = 1;
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!aaShardIdIsValid(&p->shard_id)) continue;
            if (p->retired) continue;
            int match = force_fullsync_mode ? p->force_fullsync_persisted : p->reintegration_fenced;
            if (!match) continue;
            char ids[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&p->shard_id, ids);
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscat(out, ids);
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
            if (!p->retired || p->pending_gc || !aaShardIdIsValid(&p->shard_id)) continue;
            char ids[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&p->shard_id, ids);
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscatprintf(out, "%s@%u@%llu",
                               ids, (unsigned)p->deployment_id, (unsigned long long)p->retired_hlc);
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
        hashtableIterator it;
        hashtableInitIterator(&it, server.aa_retired_writers, 0);
        void *entry;
        while (hashtableNext(&it, &entry)) {
            aaRetiredWriter *rw = entry;
            if (rw->pending_prune) continue;
            if (rw->deployment_id == 0 || rw->replid_tag == 0) continue;
            if (!first) out = sdscatlen(out, ",", 1);
            out = sdscatprintf(out, "%u@%llu@%016llx@%llu@%u",
                               (unsigned)rw->deployment_id,
                               (unsigned long long)rw->writer_epoch,
                               (unsigned long long)rw->replid_tag,
                               (unsigned long long)rw->retired_hlc,
                               rw->self_owned ? 1U : 0U);
            first = 0;
        }
        hashtableCleanupIterator(&it);
    }
    if (first) out = sdscatlen(out, "-", 1);
    return out;
}

int aaLineageConfSaveAtomic(void) {
    long long fsync_start_us = ustime();
    sds path = aaLineageConfPath();
    sds dir = aaDirnameFromPath(path);
    char rand_hex[17];
    getRandomHexChars(rand_hex, 16);
    rand_hex[16] = '\0';
    sds tmp = sdscatprintf(sdsempty(), "%s/temp-aa-lineage-%ld-%s.conf", dir, (long)getpid(), rand_hex);

    char self_id[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&server.aa_shard_id, self_id);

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

    sds force_list = aaFormatPeerShardIdFlagList(1);
    sds fenced_list = aaFormatPeerShardIdFlagList(0);
    sds retired_streams = aaFormatRetiredStreamsList();
    sds retired_writers = aaFormatRetiredWritersList();

    sds body = sdsempty();
    body = sdscatprintf(body,
                        "%s\n"
                        "version 3\n"
                        "region_id %u\n"
                        "shard_id %s\n"
                        "epoch_mode %s\n",
                        AA_LINEAGE_MAGIC_V3,
                        (unsigned)server.aa_deployment_id,
                        self_id,
                        server.cluster_enabled ? "cluster" : "standalone");
    if (!server.cluster_enabled) {
        body = sdscatprintf(body,
                            "failover_epoch %llu\n"
                            "prev_failover_epoch %llu\n",
                            (unsigned long long)server.aa_failover_epoch,
                            (unsigned long long)server.aa_prev_failover_epoch);
    }
    body = sdscatprintf(body,
                        "origin_replid %s\n"
                        "origin_replid2 %s\n"
                        "second_replid_offset %llu\n"
                        "gc_floor_hlc %llu\n"
                        "hist_count %d\n",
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
    if (sdslen(body) > AA_LINEAGE_MAX_FILE_BYTES) {
        serverLog(LL_WARNING, "AA: Lineage file body size %zu exceeds max %u bytes (post-checksum); refusing save.",
                  sdslen(body), (unsigned)AA_LINEAGE_MAX_FILE_BYTES);
        goto cleanup;
    }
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
    latencyAddSampleIfNeeded("aa_lineage_fsync", ustime() - fsync_start_us);
    return rc;
}

/* Field-presence bitmask for strict aa-lineage.conf v3 parsing. */
enum {
    AA_LF_VERSION              = (1U << 0),
    AA_LF_DEPLOYMENT_ID            = (1U << 1),
    AA_LF_SHARD_ID             = (1U << 2),
    AA_LF_EPOCH_MODE           = (1U << 3),
    AA_LF_ORIGIN_REPLID        = (1U << 4),
    AA_LF_ORIGIN_REPLID2       = (1U << 5),
    AA_LF_SECOND_REPLID_OFFSET = (1U << 6),
    AA_LF_GC_FLOOR_HLC         = (1U << 7),
    AA_LF_HIST_COUNT           = (1U << 8),
    AA_LF_FORCE_PEERS          = (1U << 9),
    AA_LF_FENCED_PEERS         = (1U << 10),
    AA_LF_RETIRED_STREAMS      = (1U << 11),
    AA_LF_RETIRED_WRITERS      = (1U << 12),
    AA_LF_BASE_REQUIRED_MASK   = (1U << 13) - 1U,
    AA_LF_FAILOVER_EPOCH       = (1U << 13),
    AA_LF_PREV_FAILOVER_EPOCH  = (1U << 14),
    AA_LF_ZOMBIE_FENCED        = (1U << 15),
    AA_LF_SIM_FENCED           = (1U << 16),
    AA_LF_ZOMBIE_WRITE_FENCED  = (1U << 17)
};

static int aaShardIdListContains(const tmpShardIdRec *arr, size_t cnt, const aaShardId *id) {
    for (size_t i = 0; i < cnt; i++) {
        if (aaShardIdEq(&arr[i].id, id)) return 1;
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
            if (server.cluster_enabled) {
                if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
                    serverLog(LL_WARNING, "AA: aa-shard-uuid is forbidden when cluster-enabled yes.");
                    sdsfree(path);
                    return C_ERR;
                }
                if (!server.cluster || !server.cluster->myself ||
                    aaShardIdFromStr(server.cluster->myself->shard_id, CLUSTER_NAMELEN,
                                     &server.aa_shard_id) != C_OK ||
                    server.aa_shard_id.kind != AA_SHARD_ID_CLUSTER_HEX40) {
                    serverLog(LL_WARNING, "AA: Failed adopting native cluster shard_id on empty boot.");
                    sdsfree(path);
                    return C_ERR;
                }
            } else if (!aaShardIdIsValid(&server.aa_shard_id)) {
                if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
                    aaShardId cfg_id;
                    if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
                        aaShardIdFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg),
                                         &cfg_id) != C_OK ||
                        cfg_id.kind != AA_SHARD_ID_UUID4) {
                        serverLog(LL_WARNING, "AA: Invalid aa-shard-uuid configuration '%s'.",
                                  server.aa_shard_uuid_cfg);
                        sdsfree(path);
                        return C_ERR;
                    }
                    server.aa_shard_id = cfg_id;
                } else {
                    memset(&server.aa_shard_id, 0, sizeof(server.aa_shard_id));
                    server.aa_shard_id.kind = AA_SHARD_ID_UUID4;
                    aaUuidGenerateV4(server.aa_shard_id.raw);
                }
            }
            if (aaVerifyLoadedRdbIdentity("startup") != C_OK) {
                sdsfree(path);
                return C_ERR;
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

    tmpShardIdRec *force_ids = NULL, *fenced_ids = NULL;
    tmpRetiredStreamRec *ret_streams = NULL;
    tmpRetiredWriterRec *ret_writers = NULL;
    size_t force_cnt = 0, fenced_cnt = 0, ret_stream_cnt = 0, ret_writer_cnt = 0;
    int rc = C_ERR;

    /* Verify magic header line (explicitly reject V1 and V2). */
    char *nl = memchr(buf, '\n', fsz);
    if (!nl) {
        serverLog(LL_WARNING, "AA: Missing newline in lineage file '%s'.", path);
        goto fail;
    }
    size_t magic_len = (size_t)(nl - buf);
    if ((magic_len == strlen(AA_LINEAGE_MAGIC_V1) && memcmp(buf, AA_LINEAGE_MAGIC_V1, magic_len) == 0) ||
        (magic_len == strlen(AA_LINEAGE_MAGIC_V2) && memcmp(buf, AA_LINEAGE_MAGIC_V2, magic_len) == 0)) {
        serverLog(LL_WARNING,
                  "AA: Unsupported legacy lineage format '%.*s' in '%s'; "
                  "upgrade requires AA-LINEAGE-V3. Refusing startup.",
                  (int)magic_len, buf, path);
        goto fail;
    }
    if (magic_len != strlen(AA_LINEAGE_MAGIC_V3) || memcmp(buf, AA_LINEAGE_MAGIC_V3, magic_len) != 0) {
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
    uint16_t parsed_deployment_id = 0;
    uint8_t parsed_epoch_mode = 0;
    aaShardId parsed_shard_id;
    memset(&parsed_shard_id, 0, sizeof(parsed_shard_id));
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
            if ((seen_mask & AA_LF_VERSION) || !aaParseStrictU64(val, vlen, &ver) || ver != 3) goto fail;
            seen_mask |= AA_LF_VERSION;
        } else if (klen == 9 && memcmp(cursor, "region_id", 9) == 0) {
            if ((seen_mask & AA_LF_DEPLOYMENT_ID) || !aaParseStrictU16(val, vlen, &parsed_deployment_id) ||
                parsed_deployment_id == 0 || parsed_deployment_id > 65534) {
                goto fail;
            }
            seen_mask |= AA_LF_DEPLOYMENT_ID;
        } else if (klen == 8 && memcmp(cursor, "shard_id", 8) == 0) {
            if ((seen_mask & AA_LF_SHARD_ID) ||
                aaShardIdFromStr(val, vlen, &parsed_shard_id) != C_OK ||
                !aaShardIdIsValid(&parsed_shard_id)) {
                goto fail;
            }
            seen_mask |= AA_LF_SHARD_ID;
        } else if (klen == 10 && memcmp(cursor, "epoch_mode", 10) == 0) {
            if (seen_mask & AA_LF_EPOCH_MODE) goto fail;
            if (vlen == 10 && memcmp(val, "standalone", 10) == 0) {
                parsed_epoch_mode = AA_EPOCH_MODE_STANDALONE;
            } else if (vlen == 7 && memcmp(val, "cluster", 7) == 0) {
                parsed_epoch_mode = AA_EPOCH_MODE_CLUSTER;
            } else {
                goto fail;
            }
            seen_mask |= AA_LF_EPOCH_MODE;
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
            if ((seen_mask & AA_LF_FORCE_PEERS) || aaParsePeerShardIdCsv(val, vlen, &force_ids, &force_cnt) != C_OK)
                goto fail;
            seen_mask |= AA_LF_FORCE_PEERS;
        } else if (klen == 12 && memcmp(cursor, "fenced_peers", 12) == 0) {
            if ((seen_mask & AA_LF_FENCED_PEERS) || aaParsePeerShardIdCsv(val, vlen, &fenced_ids, &fenced_cnt) != C_OK)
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

    if ((seen_mask & AA_LF_BASE_REQUIRED_MASK) != AA_LF_BASE_REQUIRED_MASK) {
        serverLog(LL_WARNING, "AA: Missing required fields in lineage file '%s' (mask=0x%x).", path, seen_mask);
        goto fail;
    }
    uint8_t expected_mode = server.cluster_enabled ? AA_EPOCH_MODE_CLUSTER : AA_EPOCH_MODE_STANDALONE;
    if (parsed_epoch_mode != expected_mode) {
        serverLog(LL_WARNING,
                  "AA: Lineage file '%s' epoch_mode=%u does not match server cluster-enabled=%d.",
                  path, (unsigned)parsed_epoch_mode, server.cluster_enabled);
        goto fail;
    }
    if (parsed_epoch_mode == AA_EPOCH_MODE_CLUSTER) {
        if ((seen_mask & (AA_LF_FAILOVER_EPOCH | AA_LF_PREV_FAILOVER_EPOCH)) != 0) {
            serverLog(LL_WARNING, "AA: failover_epoch/prev_failover_epoch forbidden in cluster mode in '%s'.", path);
            goto fail;
        }
        if (parsed_shard_id.kind != AA_SHARD_ID_CLUSTER_HEX40) {
            serverLog(LL_WARNING, "AA: Cluster mode requires 40-hex cluster shard_id in '%s'.", path);
            goto fail;
        }
    } else {
        if ((seen_mask & (AA_LF_FAILOVER_EPOCH | AA_LF_PREV_FAILOVER_EPOCH)) !=
            (AA_LF_FAILOVER_EPOCH | AA_LF_PREV_FAILOVER_EPOCH)) {
            serverLog(LL_WARNING, "AA: Standalone mode requires failover_epoch and prev_failover_epoch in '%s'.", path);
            goto fail;
        }
        if (parsed_shard_id.kind != AA_SHARD_ID_UUID4) {
            serverLog(LL_WARNING, "AA: Standalone mode requires UUID4 shard_id in '%s'.", path);
            goto fail;
        }
    }

    uint32_t expected_hist_mask = (parsed_hist_cnt == 0) ? 0U : ((1U << parsed_hist_cnt) - 1U);
    if (hist_seen_mask != expected_hist_mask) {
        serverLog(LL_WARNING, "AA: History count mismatch in lineage file '%s'.", path);
        goto fail;
    }

    /* Cross-validate retired_streams against self, force_fullsync_peers, and fenced_peers. */
    for (size_t i = 0; i < ret_stream_cnt; i++) {
        if (aaShardIdEq(&ret_streams[i].id, &parsed_shard_id)) {
            serverLog(LL_WARNING, "AA: retired_streams contains self shard_id in '%s'.", path);
            goto fail;
        }
        if (aaShardIdListContains(force_ids, force_cnt, &ret_streams[i].id) ||
            aaShardIdListContains(fenced_ids, fenced_cnt, &ret_streams[i].id)) {
            serverLog(LL_WARNING, "AA: retired_streams conflicts with force_fullsync_peers/fenced_peers in '%s'.", path);
            goto fail;
        }
    }

    if (server.aa_deployment_id != 0 && parsed_deployment_id != (uint16_t)server.aa_deployment_id) {
        serverLog(LL_WARNING, "AA: Lineage file region_id=%u does not match configured aa-deployment-id=%d.",
                  (unsigned)parsed_deployment_id, server.aa_deployment_id);
        goto fail;
    }
    if (server.cluster_enabled) {
        aaShardId my_cid;
        if (!server.cluster || !server.cluster->myself ||
            aaShardIdFromStr(server.cluster->myself->shard_id, CLUSTER_NAMELEN, &my_cid) != C_OK ||
            !aaShardIdEq(&parsed_shard_id, &my_cid)) {
            char ps[AA_SHARD_ID_STR_MAX + 1], ms[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&parsed_shard_id, ps);
            if (server.cluster && server.cluster->myself) {
                memcpy(ms, server.cluster->myself->shard_id, CLUSTER_NAMELEN);
                ms[CLUSTER_NAMELEN] = '\0';
            } else {
                ms[0] = '-';
                ms[1] = '\0';
            }
            serverLog(LL_WARNING,
                      "AA: Lineage file shard_id=%s does not match cluster nodes.conf shard_id=%s.",
                      ps, ms);
            goto fail;
        }
    } else if (server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        aaShardId cfg_id;
        if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
            aaShardIdFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg), &cfg_id) != C_OK ||
            !aaShardIdEq(&parsed_shard_id, &cfg_id)) {
            char ps[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&parsed_shard_id, ps);
            serverLog(LL_WARNING,
                      "AA: Lineage file shard_id=%s does not match configured aa-shard-uuid=%s.",
                      ps, server.aa_shard_uuid_cfg);
            goto fail;
        }
    }
    server.aa_shard_id = parsed_shard_id;

    if (aaVerifyLoadedRdbIdentity("startup") != C_OK) {
        goto fail;
    }

    int conf_won_epoch = 1;
    if (!server.cluster_enabled) {
        /* Reconcile self-origin AOF header epoch from any newer v_repl record
         * loaded during AOF replay before choosing best_epoch. */
        aaOriginOffset *self_v = aaFindVRepl(&server.aa_shard_id);
        if (self_v && self_v->epoch > server.aa_aof_hdr_max_epoch) {
            server.aa_aof_hdr_max_epoch = self_v->epoch;
        }
        uint64_t best_epoch = parsed_epoch;
        if (server.aa_failover_epoch > best_epoch) best_epoch = server.aa_failover_epoch;
        if (server.aa_aof_hdr_max_epoch > best_epoch) best_epoch = server.aa_aof_hdr_max_epoch;
        conf_won_epoch = (parsed_epoch >= best_epoch);
        server.aa_failover_epoch = best_epoch;
        if (parsed_prev_epoch > server.aa_prev_failover_epoch) {
            server.aa_prev_failover_epoch = parsed_prev_epoch;
        }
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
        aaKnownPeer *p = aaGetOrCreateKnownPeerEx(&force_ids[i].id, 0, 0, AA_KP_CAP_HARD);
        if (!p) {
            serverLog(LL_WARNING, "AA: Failed restoring force_fullsync peer from '%s' (known-peers cap).", path);
            goto fail;
        }
        p->force_fullsync_persisted = 1;
    }
    for (size_t i = 0; i < fenced_cnt; i++) {
        aaKnownPeer *p = aaGetOrCreateKnownPeerEx(&fenced_ids[i].id, 0, 0, AA_KP_CAP_HARD);
        if (!p) {
            serverLog(LL_WARNING, "AA: Failed restoring fenced peer from '%s' (known-peers cap).", path);
            goto fail;
        }
        p->reintegration_fenced = 1;
    }
    for (size_t i = 0; i < ret_stream_cnt; i++) {
        aaKnownPeer *p = aaGetOrCreateKnownPeerEx(&ret_streams[i].id, ret_streams[i].deployment_id, 0, AA_KP_CAP_HARD);
        if (!p) {
            serverLog(LL_WARNING, "AA: Failed restoring retired stream from '%s' (known-peers cap).", path);
            goto fail;
        }
        p->retired = 1;
        p->active_in_quorum = 0;
        if (ret_streams[i].retired_hlc > p->retired_hlc) {
            p->retired_hlc = ret_streams[i].retired_hlc;
        }
    }
    for (size_t i = 0; i < ret_writer_cnt; i++) {
        if (aaRegisterRetiredWriter(ret_writers[i].deployment_id,
                                    ret_writers[i].writer_epoch,
                                    ret_writers[i].replid_tag,
                                    ret_writers[i].retired_hlc,
                                    AA_RW_CAP_HARD,
                                    ret_writers[i].self_owned) != C_OK) {
            serverLog(LL_WARNING, "AA: Failed restoring retired_writers from '%s'.", path);
            goto fail;
        }
    }

    /* Refuse booting into an already-retired (deployment_id, epoch, replid_tag). */
    uint64_t cur_ep = aaCurrentEpoch();
    uint64_t self_tag = aaReplidTag64(server.replid);
    if (server.aa_deployment_id > 0 && self_tag != 0 &&
        aaFindRetiredWriter((uint16_t)server.aa_deployment_id, cur_ep, self_tag) != NULL) {
        serverLog(LL_WARNING,
                  "AA: Current writer identity (deployment=%d, epoch=%llu, replid_tag=%016llx) is retired; refusing startup.",
                  server.aa_deployment_id, (unsigned long long)cur_ep, (unsigned long long)self_tag);
        goto fail;
    }

    /* Restore aa_emitted_at_epoch or reconcile a crash between nodes.conf save and epoch bump hook. */
    aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
    if (sv && sv->offset > 0 && strcmp(sv->origin_replid, server.replid) == 0) {
        if (sv->epoch == cur_ep) {
            server.aa_last_emitted_epoch = sv->epoch;
            server.aa_emitted_at_epoch = 1;
        } else if (sv->epoch < cur_ep && aaReplidTag64(sv->origin_replid) != 0) {
            uint64_t rtag = aaReplidTag64(sv->origin_replid);
            /* Only stage/save when absent so repeated idle restarts cannot
             * ratchet retired_hlc upward or reset sweep_gen and starve GC. */
            if (aaFindRetiredWriter((uint16_t)server.aa_deployment_id, sv->epoch, rtag) == NULL) {
                uint64_t rhlc = sv->last_applied_hlc ? sv->last_applied_hlc : server.aa_clock.last_hlc;
                if (aaRegisterRetiredWriter((uint16_t)server.aa_deployment_id, sv->epoch,
                                            rtag, rhlc, AA_RW_CAP_HARD, /*self_owned=*/1) != C_OK) {
                    serverLog(LL_WARNING,
                              "AA: Failed staging mid-bump retired writer (%d,%llu,%016llx) on boot; refusing startup.",
                              server.aa_deployment_id, (unsigned long long)sv->epoch,
                              (unsigned long long)rtag);
                    goto fail;
                }
                if (aaLineageConfSaveAtomic() != C_OK) {
                    serverLog(LL_WARNING,
                              "AA: Failed persisting mid-bump retired writer on boot; refusing startup.");
                    goto fail;
                }
            }
            /* Advance in-memory self v_repl epoch so subsequent bumps track cur_ep. */
            sv->epoch = cur_ep;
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
    zfree(force_ids);
    zfree(fenced_ids);
    zfree(ret_streams);
    zfree(ret_writers);
    zfree(buf);
    sdsfree(path);
    return rc;
}


int aaLineageSetPeerForceFullsync(const aaShardId *shard_id, uint16_t deployment_id, int force) {
    if (!aaShardIdIsValid(shard_id)) return C_ERR;
    int want = force ? 1 : 0;
    aaKnownPeer *p = want ? aaGetOrCreateKnownPeerEx(shard_id, deployment_id, 0, AA_KP_CAP_HARD)
                          : aaFindKnownPeer(shard_id);
    if (!p) return want ? C_ERR : C_OK;
    if (p->force_fullsync_persisted == want) return C_OK;
    int prev = p->force_fullsync_persisted;
    p->force_fullsync_persisted = want;
    if (aaLineageConfSaveAtomic() != C_OK) {
        p->force_fullsync_persisted = prev;
        return C_ERR;
    }
    return C_OK;
}

int aaOnLocalPromotionPersist(uint64_t base_epoch,
                              const char *prev_replid,
                              uint64_t cutover_off,
                              const char *new_replid) {
    uint64_t prev_epoch_field = server.aa_failover_epoch;
    uint64_t prev_prev_epoch = server.aa_prev_failover_epoch;
    uint64_t prev_second_off = server.aa_second_replid_offset;
    int prev_emitted = server.aa_emitted_at_epoch;
    uint64_t prev_last_emitted = server.aa_last_emitted_epoch;
    char old_replid[AA_REPLID_SIZE + 1];
    memcpy(old_replid, server.replid, sizeof(old_replid));
    char old_replid2[AA_REPLID_SIZE + 1];
    memcpy(old_replid2, server.aa_origin_replid2, sizeof(old_replid2));
    aaLineageHistEntry old_hist[AA_LINEAGE_HISTORY_CAP];
    memcpy(old_hist, server.aa_lineage_history, sizeof(old_hist));
    int old_hist_head = server.aa_lineage_hist_head;
    int old_hist_count = server.aa_lineage_hist_count;

    uint64_t prev_writer_epoch;
    if (server.cluster_enabled) {
        /* In CME, myself->configEpoch is owned exclusively by Valkey Cluster;
         * base_epoch holds the pre-bump shard epoch captured before takeover. */
        prev_writer_epoch = base_epoch;
        server.aa_prev_failover_epoch = prev_writer_epoch;
    } else {
        uint64_t next_base = base_epoch > prev_epoch_field ? base_epoch : prev_epoch_field;
        prev_writer_epoch = prev_epoch_field;
        server.aa_prev_failover_epoch = prev_epoch_field;
        server.aa_failover_epoch = next_base + 1;
    }

    int staged_rw = 0, rw_existed = 0;
    uint64_t rw_reg = 0, rw_ep = 0, rw_tag = 0, rw_prev_hlc = 0, rw_prev_sweep_gen = 0;
    uint8_t rw_prev_self_owned = 0;

    if (prev_replid && aaIsValidHex40(prev_replid, strnlen(prev_replid, AA_REPLID_SIZE)) &&
        !aaIsAllZeroHex40(prev_replid)) {
        uint64_t start_off = 0;
        if (server.aa_lineage_hist_count > 0) {
            int last_idx = (server.aa_lineage_hist_head + server.aa_lineage_hist_count - 1) % AA_LINEAGE_HISTORY_CAP;
            start_off = server.aa_lineage_history[last_idx].end_offset;
        }
        aaAppendHistoryEntry(prev_replid, prev_writer_epoch, start_off, cutover_off);
        memcpy(server.aa_origin_replid2, prev_replid, AA_REPLID_SIZE);
        server.aa_origin_replid2[AA_REPLID_SIZE] = '\0';
        server.aa_second_replid_offset = cutover_off;

        rw_reg = (uint64_t)server.aa_deployment_id;
        rw_ep = prev_writer_epoch;
        rw_tag = aaReplidTag64(prev_replid);
        if (rw_reg > 0 && rw_tag != 0) {
            aaRetiredWriter *existing = aaFindRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag);
            if (existing) {
                rw_existed = 1;
                rw_prev_hlc = existing->retired_hlc;
                rw_prev_sweep_gen = existing->sweep_gen;
                rw_prev_self_owned = existing->self_owned;
            }
            if (aaRegisterRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag, server.aa_clock.last_hlc, AA_RW_CAP_PROMOTION, 1) == C_OK) {
                staged_rw = 1;
            } else {
                serverLog(LL_WARNING,
                          "AA: Retired writer registry full; refusing promotion without fencing superseded writer (%u,%llu,%016llx).",
                          (unsigned)rw_reg, (unsigned long long)rw_ep, (unsigned long long)rw_tag);
                server.aa_failover_epoch = prev_epoch_field;
                server.aa_prev_failover_epoch = prev_prev_epoch;
                server.aa_second_replid_offset = prev_second_off;
                server.aa_emitted_at_epoch = prev_emitted;
                server.aa_last_emitted_epoch = prev_last_emitted;
                memcpy(server.replid, old_replid, sizeof(old_replid));
                memcpy(server.aa_origin_replid2, old_replid2, sizeof(old_replid2));
                memcpy(server.aa_lineage_history, old_hist, sizeof(old_hist));
                server.aa_lineage_hist_head = old_hist_head;
                server.aa_lineage_hist_count = old_hist_count;
                aaMirrorSelfLineageToBacklog();
                return C_ERR;
            }
        }
    }

    if (new_replid && aaIsValidHex40(new_replid, strnlen(new_replid, AA_REPLID_SIZE))) {
        memcpy(server.replid, new_replid, AA_REPLID_SIZE);
        server.replid[AA_REPLID_SIZE] = '\0';
    }
    server.aa_emitted_at_epoch = 0;

    aaMirrorSelfLineageToBacklog();
    int rc = aaLineageConfSaveAtomic();
    if (rc != C_OK) {
        if (staged_rw) {
            if (rw_existed) {
                aaRetiredWriter *existing = aaFindRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag);
                if (existing) {
                    existing->retired_hlc = rw_prev_hlc;
                    existing->sweep_gen = rw_prev_sweep_gen;
                    existing->self_owned = rw_prev_self_owned;
                }
            } else {
                aaDeleteRetiredWriter((uint16_t)rw_reg, rw_ep, rw_tag);
            }
        }
        server.aa_failover_epoch = prev_epoch_field;
        server.aa_prev_failover_epoch = prev_prev_epoch;
        server.aa_second_replid_offset = prev_second_off;
        server.aa_emitted_at_epoch = prev_emitted;
        server.aa_last_emitted_epoch = prev_last_emitted;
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

    aaOriginBacklog *bl = aaFindOriginBacklog(&server.aa_shard_id);
    uint64_t cutover_off = bl ? bl->end_offset : 0;
    uint64_t prev_epoch = aaCurrentEpoch();

    changeReplicationId();
    int rc = aaOnLocalPromotionPersist(prev_epoch, prev_replid, cutover_off, server.replid);
    serverLog(LL_NOTICE,
              "AA: Rotated lineage after non-sync reload (%s): epoch %llu -> %llu, replid=%s",
              reason ? reason : "unknown",
              (unsigned long long)prev_epoch,
              (unsigned long long)aaCurrentEpoch(),
              server.replid);
    return rc;
}


/* ---------- Deferred standby shard_id adoption ---------- */

static struct {
    int pending;
    int persist_lineage;
    aaShardId old_id;
    aaShardId new_id;
} aa_pending_standby_adopt;

int aaRdbHasPendingStandbyAdopt(void) {
    return aa_pending_standby_adopt.pending || aa_pending_standby_adopt.persist_lineage;
}

/* Commit deferred standby shard_id adoption and inherited retired_writers strictly
 * after full RDB EOF and CRC64 verification; in CME, persist nodes.conf before aa-lineage.conf. */
int aaRdbCommitPendingStandbyAdopt(void) {
    if (!aa_pending_standby_adopt.pending) {
        if (!aa_pending_standby_adopt.persist_lineage) return C_OK;
        aa_pending_standby_adopt.persist_lineage = 0;
        if (aaLineageConfSaveAtomic() == C_ERR) {
            serverLog(LL_WARNING, "AA: Failed persisting inherited standby lineage after RDB EOF/CRC.");
            return C_ERR;
        }
        return C_OK;
    }
    aaShardId prev_id = server.aa_shard_id;
    aaShardId old_id = aa_pending_standby_adopt.old_id;
    aaShardId new_id = aa_pending_standby_adopt.new_id;

    if (server.cluster_enabled) {
        if (new_id.kind != AA_SHARD_ID_CLUSTER_HEX40 || !aaShardIdIsValid(&new_id)) {
            aaRdbDiscardPendingStandbyAdopt();
            serverLog(LL_WARNING, "AA: Refusing standby adoption with non-cluster shard_id kind=%u.",
                      (unsigned)new_id.kind);
            return C_ERR;
        }
        char old_hex[CLUSTER_NAMELEN + 1], new_hex[CLUSTER_NAMELEN + 1];
        aaShardIdToStr(&prev_id, old_hex);
        aaShardIdToStr(&new_id, new_hex);
        if (server.cluster && server.cluster->myself && server.cluster->myself->replicaof) {
            const char *psid = server.cluster->myself->replicaof->shard_id;
            aaShardId p_id;
            if (aaShardIdFromStr(psid, CLUSTER_NAMELEN, &p_id) == C_OK && !aaShardIdEq(&p_id, &new_id)) {
                aaRdbDiscardPendingStandbyAdopt();
                serverLog(LL_WARNING,
                          "AA: Standby RDB shard_id=%s contradicts primary shard_id=%.*s.",
                          new_hex, CLUSTER_NAMELEN, psid);
                return C_ERR;
            }
        }
        if (clusterSetMyShardIdFromSync(new_hex) != C_OK) {
            aaRdbDiscardPendingStandbyAdopt();
            serverLog(LL_WARNING, "AA: Failed updating cluster shard_id=%s on standby adoption.", new_hex);
            return C_ERR;
        }
        if (clusterSaveConfigSync() != C_OK) {
            clusterSetMyShardIdFromSync(old_hex);
            aaRdbDiscardPendingStandbyAdopt();
            serverLog(LL_WARNING, "AA: Failed syncing nodes.conf for standby shard_id=%s; rolled back.", new_hex);
            return C_ERR;
        }
    }

    server.aa_shard_id = new_id;
    aaMirrorSelfLineageToBacklog();
    if (aaLineageConfSaveAtomic() == C_ERR) {
        server.aa_shard_id = prev_id;
        aaMirrorSelfLineageToBacklog();
        if (server.cluster_enabled) {
            char old_hex[CLUSTER_NAMELEN + 1];
            aaShardIdToStr(&prev_id, old_hex);
            clusterSetMyShardIdFromSync(old_hex);
            clusterSaveConfigSync();
        }
        aaRdbDiscardPendingStandbyAdopt();
        serverLog(LL_WARNING, "AA: Failed persisting adopted standby shard_id after RDB EOF/CRC; rolled back.");
        return C_ERR;
    }
    if (aaShardIdIsValid(&old_id) && !aaShardIdEq(&old_id, &server.aa_shard_id)) {
        aaDropStreamState(&old_id);
    }
    aa_pending_standby_adopt.pending = 0;
    aa_pending_standby_adopt.persist_lineage = 0;
    return C_OK;
}

void aaRdbDiscardPendingStandbyAdopt(void) {
    memset(&aa_pending_standby_adopt, 0, sizeof(aa_pending_standby_adopt));
}

/* ---------- Deferred standalone global_hlc_flush & merge lineage commit ---------- */

static struct {
    int pending;
    int is_merge;
    uint64_t hlc;
    uint16_t deployment_id;
} aa_pending_global_flush;

typedef struct aaPendingMergeRw {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t retired_hlc;
} aaPendingMergeRw;

typedef struct aaPendingMergeVRepl {
    aaShardId shard_id;
    uint16_t deployment_id;
    char replid[AA_REPLID_SIZE + 1];
    uint64_t epoch;
    uint64_t offset;
    uint64_t durable_offset;
    uint64_t last_contig_hlc;
    uint64_t last_contig_durable_hlc;
} aaPendingMergeVRepl;

static aaPendingMergeRw *aa_pending_merge_rws = NULL;
static size_t aa_pending_merge_rw_cnt = 0;
static size_t aa_pending_merge_rw_cap = 0;
static int aa_pending_merge_rw_is_merge = 0;

static aaPendingMergeVRepl *aa_pending_merge_vrepls = NULL;
static size_t aa_pending_merge_vrepl_cnt = 0;
static size_t aa_pending_merge_vrepl_cap = 0;

static uint64_t aa_pending_merge_gc_floor_hlc = 0;

static void aaStagePendingMergeRw(uint16_t dep, uint64_t ep, uint64_t tag, uint64_t hlc) {
    if (aa_pending_merge_rw_cnt == aa_pending_merge_rw_cap) {
        size_t ncap = aa_pending_merge_rw_cap ? aa_pending_merge_rw_cap * 2 : 16;
        aa_pending_merge_rws = zrealloc(aa_pending_merge_rws, ncap * sizeof(*aa_pending_merge_rws));
        aa_pending_merge_rw_cap = ncap;
    }
    aa_pending_merge_rws[aa_pending_merge_rw_cnt].deployment_id = dep;
    aa_pending_merge_rws[aa_pending_merge_rw_cnt].writer_epoch = ep;
    aa_pending_merge_rws[aa_pending_merge_rw_cnt].replid_tag = tag;
    aa_pending_merge_rws[aa_pending_merge_rw_cnt].retired_hlc = hlc;
    aa_pending_merge_rw_cnt++;
}

static void aaStagePendingMergeVRepl(const aaShardId *sid,
                                     uint16_t dep,
                                     const char replid[AA_REPLID_SIZE + 1],
                                     uint64_t ep,
                                     uint64_t off,
                                     uint64_t dur_off,
                                     uint64_t contig_hlc,
                                     uint64_t contig_dur_hlc) {
    if (aa_pending_merge_vrepl_cnt == aa_pending_merge_vrepl_cap) {
        size_t ncap = aa_pending_merge_vrepl_cap ? aa_pending_merge_vrepl_cap * 2 : 16;
        aa_pending_merge_vrepls = zrealloc(aa_pending_merge_vrepls, ncap * sizeof(*aa_pending_merge_vrepls));
        aa_pending_merge_vrepl_cap = ncap;
    }
    aaPendingMergeVRepl *mv = &aa_pending_merge_vrepls[aa_pending_merge_vrepl_cnt++];
    mv->shard_id = *sid;
    mv->deployment_id = dep;
    memcpy(mv->replid, replid, AA_REPLID_SIZE + 1);
    mv->epoch = ep;
    mv->offset = off;
    mv->durable_offset = dur_off;
    mv->last_contig_hlc = contig_hlc;
    mv->last_contig_durable_hlc = contig_dur_hlc;
}

static void aaApplyMergedVRepl(const aaPendingMergeVRepl *mv, int fsync_gated) {
    if (aaShardIdEq(&mv->shard_id, &server.aa_shard_id)) return;
    if (aaIsShardIdRetired(&mv->shard_id)) return;
    aaOriginOffset *v = aaGetOrCreateVRepl(&mv->shard_id, mv->deployment_id);
    if (!v) return;
    int in_valid = !aaIsAllZeroHex40(mv->replid);
    int cur_valid = aaIsValidHex40(v->origin_replid, strnlen(v->origin_replid, AA_REPLID_SIZE)) &&
                    !aaIsAllZeroHex40(v->origin_replid);
    if (mv->epoch > v->epoch) {
        v->epoch = mv->epoch;
        if (in_valid) {
            memcpy(v->origin_replid, mv->replid, AA_REPLID_SIZE + 1);
            v->offset = mv->offset;
            v->last_contig_hlc = mv->last_contig_hlc;
            if (fsync_gated) {
                v->durable_offset = 0;
                v->last_contig_durable_hlc = 0;
            } else {
                uint64_t dur = mv->durable_offset;
                uint64_t dur_hlc = mv->last_contig_durable_hlc;
                if (dur > v->offset) dur = v->offset;
                if (dur_hlc > v->last_contig_hlc) dur_hlc = v->last_contig_hlc;
                v->durable_offset = dur;
                v->last_contig_durable_hlc = dur_hlc;
            }
            aaDedupReset(v);
        } else if (fsync_gated) {
            v->durable_offset = 0;
            v->last_contig_durable_hlc = 0;
        }
    } else if (mv->epoch == v->epoch) {
        if (!cur_valid && in_valid) {
            memcpy(v->origin_replid, mv->replid, AA_REPLID_SIZE + 1);
            cur_valid = 1;
        }
        if (!in_valid || !cur_valid || memcmp(v->origin_replid, mv->replid, AA_REPLID_SIZE) == 0) {
            if (mv->offset > v->offset) {
                v->offset = mv->offset;
                v->last_contig_hlc = mv->last_contig_hlc;
            } else if (mv->offset == v->offset && mv->last_contig_hlc > v->last_contig_hlc) {
                v->last_contig_hlc = mv->last_contig_hlc;
            }
            if (!fsync_gated) {
                if (mv->durable_offset > v->durable_offset) {
                    v->durable_offset = mv->durable_offset;
                    v->last_contig_durable_hlc = mv->last_contig_durable_hlc;
                } else if (mv->durable_offset == v->durable_offset &&
                           mv->last_contig_durable_hlc > v->last_contig_durable_hlc) {
                    v->last_contig_durable_hlc = mv->last_contig_durable_hlc;
                }
                if (v->durable_offset > v->offset) v->durable_offset = v->offset;
                if (v->last_contig_durable_hlc > v->last_contig_hlc) {
                    v->last_contig_durable_hlc = v->last_contig_hlc;
                }
            }
        }
    }
    if (fsync_gated && server.aof_state != AOF_OFF && in_valid &&
        mv->epoch == v->epoch &&
        memcmp(v->origin_replid, mv->replid, AA_REPLID_SIZE) == 0 &&
        (mv->offset > v->durable_offset ||
         mv->last_contig_hlc > v->last_contig_durable_hlc)) {
        aaStagePendingPostSyncPromote(&v->shard_id, v->origin_replid, v->epoch,
                                      v->offset, v->last_contig_hlc);
    }
}

void aaRdbCommitPendingGlobalFlush(void) {
    int is_merge = aa_pending_global_flush.is_merge;
    uint64_t hlc = aa_pending_global_flush.hlc;
    uint16_t dep = aa_pending_global_flush.deployment_id;
    int has_flush = aa_pending_global_flush.pending;
    memset(&aa_pending_global_flush, 0, sizeof(aa_pending_global_flush));

    uint64_t gc_floor = aa_pending_merge_gc_floor_hlc;
    aa_pending_merge_gc_floor_hlc = 0;

    aaPendingMergeVRepl *vrepls = aa_pending_merge_vrepls;
    size_t vrepl_cnt = aa_pending_merge_vrepl_cnt;
    aa_pending_merge_vrepls = NULL;
    aa_pending_merge_vrepl_cnt = 0;
    aa_pending_merge_vrepl_cap = 0;

    aaPendingMergeRw *rws = aa_pending_merge_rws;
    size_t rw_cnt = aa_pending_merge_rw_cnt;
    int rws_from_merge = aa_pending_merge_rw_is_merge;
    aa_pending_merge_rws = NULL;
    aa_pending_merge_rw_cnt = 0;
    aa_pending_merge_rw_cap = 0;
    aa_pending_merge_rw_is_merge = 0;

    if (server.aa_enabled && gc_floor > server.aa_gc_floor_hlc) {
        server.aa_gc_floor_hlc = gc_floor;
    }
    if (server.aa_enabled && vrepls && vrepl_cnt > 0) {
        int fsync_gated = aaIsFsyncGated();
        for (size_t i = 0; i < vrepl_cnt; i++) {
            aaApplyMergedVRepl(&vrepls[i], fsync_gated);
        }
    }
    zfree(vrepls);

    int registered_any = 0;
    if (server.aa_enabled && rws && rw_cnt > 0) {
        for (size_t i = 0; i < rw_cnt; i++) {
            aaRetiredWriter *prev = aaFindRetiredWriter(rws[i].deployment_id, rws[i].writer_epoch,
                                                        rws[i].replid_tag);
            uint64_t prev_hlc = prev ? prev->retired_hlc : 0;
            if (aaRegisterRetiredWriter(rws[i].deployment_id, rws[i].writer_epoch,
                                        rws[i].replid_tag, rws[i].retired_hlc,
                                        AA_RW_CAP_HARD, 0) != C_OK) {
                serverLog(LL_WARNING,
                          "AA: Failed committing deferred remote retired_writer after RDB 236 CRC64.");
            } else if (!prev || rws[i].retired_hlc > prev_hlc) {
                registered_any = 1;
            }
        }
    }
    zfree(rws);

    if (rws_from_merge && registered_any > 0 && aaShardIdIsValid(&server.aa_shard_id)) {
        if (aaLineageConfSaveAtomic() != C_OK) {
            serverLog(LL_WARNING,
                      "AA: Failed persisting deferred remote retired_writers to aa-lineage.conf; scheduling retry.");
            server.aa_lineage_save_dirty = 1;
        }
    }

    if (!has_flush || !server.aa_enabled || server.cluster_enabled || hlc == 0) return;
    if (aaHlcCompare(hlc, dep, server.aa_global_hlc_flush, server.aa_global_flush_deployment) > 0) {
        server.aa_global_hlc_flush = hlc;
        server.aa_global_flush_deployment = dep;
        if (is_merge) {
            for (int i = 0; i < server.dbnum; i++) {
                serverDb *db = server.db[i];
                if (!db) continue;
                aaPurgeSupersededInSlots(db, NULL, hlc, dep, 1);
                if (aaHlcCompare(hlc, dep, db->aa_hlc_flush, db->aa_flush_deployment) > 0) {
                    db->aa_hlc_flush = hlc;
                    db->aa_flush_deployment = dep;
                    db->aa_db_epoch++;
                }
            }
        }
    }
}

void aaRdbDiscardPendingGlobalFlush(void) {
    memset(&aa_pending_global_flush, 0, sizeof(aa_pending_global_flush));
    aa_pending_merge_gc_floor_hlc = 0;
    if (aa_pending_merge_vrepls) {
        zfree(aa_pending_merge_vrepls);
        aa_pending_merge_vrepls = NULL;
    }
    aa_pending_merge_vrepl_cnt = 0;
    aa_pending_merge_vrepl_cap = 0;
    if (aa_pending_merge_rws) {
        zfree(aa_pending_merge_rws);
        aa_pending_merge_rws = NULL;
    }
    aa_pending_merge_rw_cnt = 0;
    aa_pending_merge_rw_cap = 0;
    aa_pending_merge_rw_is_merge = 0;
}

/* ---------- RDB opcode 236 v4 (RDB_OPCODE_AA_ORIGIN_LINEAGE) ---------- */

int aaRdbSaveOriginLineage(rio *rdb, const uint8_t *slot_filter_bmp) {
    /* Validate retired_writers count strictly before emitting opcode 236 so
     * callers fail closed without writing a truncated preamble. */
    uint32_t rw_cnt = 0;
    if (!slot_filter_bmp && server.aa_retired_writers) {
        hashtableIterator rcit;
        hashtableInitIterator(&rcit, server.aa_retired_writers, 0);
        void *entry;
        while (hashtableNext(&rcit, &entry)) {
            aaRetiredWriter *rw = entry;
            if (rw->deployment_id == 0 || rw->deployment_id > 65534 || rw->replid_tag == 0) continue;
            if (rw_cnt >= AA_MAX_RETIRED_WRITERS_HARD) {
                hashtableCleanupIterator(&rcit);
                serverLog(LL_WARNING, "AA: retired_writers count exceeds hard cap %u; aborting RDB 236 save.",
                          (unsigned)AA_MAX_RETIRED_WRITERS_HARD);
                return C_ERR;
            }
            rw_cnt++;
        }
        hashtableCleanupIterator(&rcit);
    }

    if (rdbSaveType(rdb, RDB_OPCODE_AA_ORIGIN_LINEAGE) == -1) return C_ERR;

    unsigned char hdr[AA_LINEAGE_RDB_V4_HDR_BYTES];
    size_t off = 0;
    hdr[off++] = AA_LINEAGE_RDB_VER;
    aaPutLE16(hdr + off, (uint16_t)server.aa_deployment_id); off += 2;
    aaPutShardId(hdr + off, &server.aa_shard_id); off += AA_SHARD_ID_WIRE_BYTES;
    hdr[off++] = server.cluster_enabled ? AA_EPOCH_MODE_CLUSTER : AA_EPOCH_MODE_STANDALONE;
    aaPutLE64(hdr + off, aaCurrentEpoch()); off += 8;
    aaPutLE64(hdr + off, server.aa_prev_failover_epoch); off += 8;
    aaCopyReplId40((char *)(hdr + off), server.replid); off += AA_REPLID_SIZE;
    aaCopyReplId40((char *)(hdr + off), server.aa_origin_replid2); off += AA_REPLID_SIZE;
    aaPutLE64(hdr + off, server.aa_second_replid_offset); off += 8;
    aaPutLE64(hdr + off, server.aa_gc_floor_hlc); off += 8;
    uint64_t emit_ghlc = server.cluster_enabled ? 0 : server.aa_global_hlc_flush;
    uint16_t emit_gdep = (server.cluster_enabled || emit_ghlc == 0) ? 0 : server.aa_global_flush_deployment;
    aaPutLE64(hdr + off, emit_ghlc); off += 8;
    aaPutLE16(hdr + off, emit_gdep); off += 2;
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
            if (!aaShardIdIsValid(&p->shard_id) || p->deployment_id > 65534 ||
                (p->deployment_id == 0 && !p->retired)) continue;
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
            if (!aaShardIdIsValid(&p->shard_id) || p->deployment_id > 65534 ||
                (p->deployment_id == 0 && !p->retired)) continue;
            unsigned char pb[AA_LINEAGE_RDB_PEER_BYTES];
            size_t poff = 0;
            aaPutShardId(pb + poff, &p->shard_id); poff += AA_SHARD_ID_WIRE_BYTES;
            aaPutLE16(pb + poff, p->deployment_id); poff += 2;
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
            if (!aaShardIdIsValid(&v->shard_id) || v->deployment_id == 0 || v->deployment_id > 65534) continue;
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
            if (!aaShardIdIsValid(&v->shard_id) || v->deployment_id == 0 || v->deployment_id > 65534) continue;
            unsigned char vb[AA_LINEAGE_RDB_V4_VREPL_BYTES];
            size_t voff = 0;
            aaPutShardId(vb + voff, &v->shard_id); voff += AA_SHARD_ID_WIRE_BYTES;
            aaPutLE16(vb + voff, v->deployment_id); voff += 2;
            aaCopyReplId40((char *)(vb + voff), v->origin_replid); voff += AA_REPLID_SIZE;
            aaPutLE64(vb + voff, v->epoch); voff += 8;
            aaPutLE64(vb + voff, v->offset); voff += 8;
            aaPutLE64(vb + voff, v->durable_offset); voff += 8;
            aaPutLE64(vb + voff, v->last_contig_hlc); voff += 8;
            aaPutLE64(vb + voff, v->last_contig_durable_hlc); voff += 8;
            if (rdbWriteRaw(rdb, vb, sizeof(vb)) == -1) return C_ERR;
        }
    }

    /* Emit rw_cnt unconditionally (0 when slot_filter_bmp is set) so readers
     * always parse the same framing layout. */
    aaPutLE32(cnt_buf, rw_cnt);
    if (rdbWriteRaw(rdb, cnt_buf, sizeof(cnt_buf)) == -1) return C_ERR;

    if (rw_cnt > 0) {
        uint32_t emitted = 0;
        hashtableIterator it;
        hashtableInitIterator(&it, server.aa_retired_writers, 0);
        void *entry;
        while (hashtableNext(&it, &entry) && emitted < rw_cnt) {
            aaRetiredWriter *rw = entry;
            if (rw->deployment_id == 0 || rw->deployment_id > 65534 || rw->replid_tag == 0) continue;
            unsigned char rb[AA_LINEAGE_RDB_RETIRED_WRITER_BYTES];
            size_t roff = 0;
            aaPutLE16(rb + roff, rw->deployment_id); roff += 2;
            aaPutLE64(rb + roff, rw->writer_epoch); roff += 8;
            aaPutLE64(rb + roff, rw->replid_tag); roff += 8;
            aaPutLE64(rb + roff, rw->retired_hlc); roff += 8;
            rb[roff++] = rw->self_owned ? 1 : 0;
            if (rdbWriteRaw(rdb, rb, sizeof(rb)) == -1) {
                hashtableCleanupIterator(&it);
                return C_ERR;
            }
            emitted++;
        }
        hashtableCleanupIterator(&it);
    }

    uint8_t has_filter = slot_filter_bmp ? 1 : 0;
    if (rdbWriteRaw(rdb, &has_filter, 1) == -1) return C_ERR;
    if (has_filter) {
        if (rdbWriteRaw(rdb, (void *)slot_filter_bmp, AA_SLOT_BITMAP_BYTES) == -1) return C_ERR;
    }

    if (rdbSaveLen(rdb, 0) == -1) return C_ERR;
    return C_OK;
}


int aaRdbLoadOriginLineageEx(rio *rdb, int rdbflags, int *out_has_filter, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]) {
    if (out_has_filter) *out_has_filter = 0;
    unsigned char hdr[AA_LINEAGE_RDB_V4_HDR_BYTES];
    if (rioRead(rdb, &hdr[0], 1) == 0) return C_ERR;

    size_t off = 0;
    uint8_t ver = hdr[off++];
    if (ver != AA_LINEAGE_RDB_VER_V3 && ver != AA_LINEAGE_RDB_VER) {
        serverLog(LL_WARNING,
                  "AA: Unsupported RDB_OPCODE_AA_ORIGIN_LINEAGE version %u (supported: v%u read-only, v%u read/write; upgrade node before loading)",
                  (unsigned)ver, (unsigned)AA_LINEAGE_RDB_VER_V3, (unsigned)AA_LINEAGE_RDB_VER);
        return C_ERR;
    }
    size_t hdr_len = (ver == AA_LINEAGE_RDB_VER_V3)
                         ? AA_LINEAGE_RDB_V3_HDR_BYTES
                         : AA_LINEAGE_RDB_V4_HDR_BYTES;
    if (rioRead(rdb, hdr + 1, hdr_len - 1) == 0) return C_ERR;
    uint16_t src_deployment_id = aaGetLE16(hdr + off); off += 2;
    aaShardId src_shard_id;
    aaGetShardId(hdr + off, &src_shard_id); off += AA_SHARD_ID_WIRE_BYTES;
    uint8_t epoch_mode = hdr[off++];
    if (src_deployment_id == 0 || src_deployment_id > 65534 ||
        !aaShardIdIsValid(&src_shard_id) ||
        (epoch_mode != AA_EPOCH_MODE_STANDALONE && epoch_mode != AA_EPOCH_MODE_CLUSTER)) {
        serverLog(LL_WARNING, "AA: Invalid RDB 236 header identity (deployment=%u, kind=%u, mode=%u).",
                  (unsigned)src_deployment_id, (unsigned)src_shard_id.kind, (unsigned)epoch_mode);
        return C_ERR;
    }
    uint64_t failover_epoch = aaGetLE64(hdr + off); off += 8;
    uint64_t prev_failover_epoch = aaGetLE64(hdr + off); off += 8;
    char origin_replid[AA_REPLID_SIZE + 1];
    char origin_replid2[AA_REPLID_SIZE + 1];
    memcpy(origin_replid, hdr + off, AA_REPLID_SIZE); origin_replid[AA_REPLID_SIZE] = '\0'; off += AA_REPLID_SIZE;
    memcpy(origin_replid2, hdr + off, AA_REPLID_SIZE); origin_replid2[AA_REPLID_SIZE] = '\0'; off += AA_REPLID_SIZE;
    if (!aaIsValidHex40(origin_replid, AA_REPLID_SIZE) ||
        !aaIsValidHex40(origin_replid2, AA_REPLID_SIZE)) {
        serverLog(LL_WARNING, "AA: Invalid non-hex40 replid in RDB 236 header.");
        return C_ERR;
    }
    uint64_t second_replid_offset = aaGetLE64(hdr + off); off += 8;
    uint64_t gc_floor_hlc = aaGetLE64(hdr + off); off += 8;
    uint64_t global_hlc_flush = 0;
    uint16_t global_flush_deployment = 0;
    if (ver == AA_LINEAGE_RDB_VER) {
        global_hlc_flush = aaGetLE64(hdr + off); off += 8;
        global_flush_deployment = aaGetLE16(hdr + off); off += 2;
        if (!aaValidateLineageRdbGlobalFlush(epoch_mode, global_hlc_flush, global_flush_deployment)) {
            serverLog(LL_WARNING,
                      "AA: Invalid RDB 236 v4 global_hlc_flush=%llu deployment=%u for epoch_mode=%u.",
                      (unsigned long long)global_hlc_flush, (unsigned)global_flush_deployment,
                      (unsigned)epoch_mode);
            return C_ERR;
        }
    }
    uint8_t hist_cnt = hdr[off++];
    if (hist_cnt > AA_LINEAGE_HISTORY_CAP) return C_ERR;

    aaLineageHistEntry hist[AA_LINEAGE_HISTORY_CAP];
    memset(hist, 0, sizeof(hist));
    for (uint8_t i = 0; i < hist_cnt; i++) {
        unsigned char hb[AA_LINEAGE_RDB_HIST_BYTES];
        if (rioRead(rdb, hb, sizeof(hb)) == 0) return C_ERR;
        memcpy(hist[i].replid, hb, AA_REPLID_SIZE);
        hist[i].replid[AA_REPLID_SIZE] = '\0';
        if (!aaIsValidHex40(hist[i].replid, AA_REPLID_SIZE)) {
            serverLog(LL_WARNING, "AA: Invalid non-hex40 history replid in RDB 236.");
            return C_ERR;
        }
        hist[i].failover_epoch = aaGetLE64(hb + AA_REPLID_SIZE);
        hist[i].start_offset = aaGetLE64(hb + AA_REPLID_SIZE + 8);
        hist[i].end_offset = aaGetLE64(hb + AA_REPLID_SIZE + 16);
    }

    int is_merge = (rdbflags & RDBFLAGS_AA_MERGE) != 0;
    unsigned char cnt_buf[4];
    if (rioRead(rdb, cnt_buf, sizeof(cnt_buf)) == 0) return C_ERR;
    uint32_t peer_cnt = aaGetLE32(cnt_buf);

    typedef struct tmpPeerRec {
        aaShardId shard_id;
        uint16_t deployment_id;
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
            aaGetShardId(pb + poff, &peers[i].shard_id); poff += AA_SHARD_ID_WIRE_BYTES;
            peers[i].deployment_id = aaGetLE16(pb + poff); poff += 2;
            peers[i].last_acked_hlc = aaGetLE64(pb + poff); poff += 8;
            peers[i].active_in_quorum = pb[poff++];
            peers[i].reintegration_fenced = pb[poff++];
            peers[i].retired = pb[poff++];
            peers[i].sync_gen = aaGetLE64(pb + poff); poff += 8;
            peers[i].retired_hlc = aaGetLE64(pb + poff); poff += 8;
            if (!aaShardIdIsValid(&peers[i].shard_id) ||
                peers[i].deployment_id > 65534 ||
                peers[i].active_in_quorum > 1 ||
                peers[i].reintegration_fenced > 1 ||
                peers[i].retired > 1 ||
                (peers[i].deployment_id == 0 && !peers[i].retired)) {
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
        aaShardId shard_id;
        uint16_t deployment_id;
        char replid[AA_REPLID_SIZE + 1];
        uint64_t epoch;
        uint64_t offset;
        uint64_t durable_offset;
        uint64_t last_contig_hlc;
        uint64_t last_contig_durable_hlc;
    } tmpVReplRec;

    tmpVReplRec *vrepls = NULL;
    if (vrepl_cnt > 0) {
        if (vrepl_cnt > AA_MAX_RDB_VECTOR_ENTRIES) {
            zfree(peers);
            return C_ERR;
        }
        size_t vrepl_len = (ver == AA_LINEAGE_RDB_VER_V3)
                               ? AA_LINEAGE_RDB_V3_VREPL_BYTES
                               : AA_LINEAGE_RDB_V4_VREPL_BYTES;
        vrepls = zmalloc(vrepl_cnt * sizeof(tmpVReplRec));
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            unsigned char vb[AA_LINEAGE_RDB_V4_VREPL_BYTES];
            if (rioRead(rdb, vb, vrepl_len) == 0) {
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
            size_t voff = 0;
            aaGetShardId(vb + voff, &vrepls[i].shard_id); voff += AA_SHARD_ID_WIRE_BYTES;
            vrepls[i].deployment_id = aaGetLE16(vb + voff); voff += 2;
            memcpy(vrepls[i].replid, vb + voff, AA_REPLID_SIZE);
            vrepls[i].replid[AA_REPLID_SIZE] = '\0';
            voff += AA_REPLID_SIZE;
            vrepls[i].epoch = aaGetLE64(vb + voff); voff += 8;
            vrepls[i].offset = aaGetLE64(vb + voff); voff += 8;
            vrepls[i].durable_offset = aaGetLE64(vb + voff); voff += 8;
            if (ver == AA_LINEAGE_RDB_VER) {
                vrepls[i].last_contig_hlc = aaGetLE64(vb + voff); voff += 8;
                vrepls[i].last_contig_durable_hlc = aaGetLE64(vb + voff); voff += 8;
            } else {
                vrepls[i].last_contig_hlc = 0;
                vrepls[i].last_contig_durable_hlc = 0;
            }
            if (!aaShardIdIsValid(&vrepls[i].shard_id) ||
                vrepls[i].deployment_id == 0 || vrepls[i].deployment_id > 65534 ||
                !aaIsValidHex40(vrepls[i].replid, AA_REPLID_SIZE)) {
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
        }
    }

    if (rioRead(rdb, cnt_buf, sizeof(cnt_buf)) == 0) {
        zfree(vrepls);
        zfree(peers);
        return C_ERR;
    }
    uint32_t rw_cnt = aaGetLE32(cnt_buf);
    uint32_t rw_cap = (ver == AA_LINEAGE_RDB_VER_V3)
                          ? AA_MAX_RETIRED_WRITERS_V3
                          : AA_MAX_RETIRED_WRITERS_HARD;
    tmpRetiredWriterRec *rws = NULL;
    if (rw_cnt > 0) {
        if (rw_cnt > rw_cap) {
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
        rws = zmalloc(rw_cnt * sizeof(tmpRetiredWriterRec));
        for (uint32_t i = 0; i < rw_cnt; i++) {
            unsigned char rb[AA_LINEAGE_RDB_RETIRED_WRITER_BYTES];
            if (rioRead(rdb, rb, sizeof(rb)) == 0) {
                zfree(rws);
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
            size_t roff = 0;
            rws[i].deployment_id = aaGetLE16(rb + roff); roff += 2;
            rws[i].writer_epoch = aaGetLE64(rb + roff); roff += 8;
            rws[i].replid_tag = aaGetLE64(rb + roff); roff += 8;
            rws[i].retired_hlc = aaGetLE64(rb + roff); roff += 8;
            rws[i].self_owned = rb[roff++];
            if (rws[i].deployment_id == 0 || rws[i].deployment_id > 65534 ||
                rws[i].replid_tag == 0 || rws[i].self_owned > 1) {
                zfree(rws);
                zfree(vrepls);
                zfree(peers);
                return C_ERR;
            }
        }
    }

    uint8_t has_slot_filter = 0;
    unsigned char bmp[AA_SLOT_BITMAP_BYTES];
    memset(bmp, 0, sizeof(bmp));
    if (rioRead(rdb, &has_slot_filter, 1) == 0 || has_slot_filter > 1) {
        zfree(rws);
        zfree(vrepls);
        zfree(peers);
        return C_ERR;
    }
    if (has_slot_filter == 1) {
        if (rioRead(rdb, bmp, sizeof(bmp)) == 0) {
            zfree(rws);
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
    }
    if (out_has_filter) *out_has_filter = (int)has_slot_filter;
    if (has_slot_filter == 1 && out_bmp) memcpy(out_bmp, bmp, AA_SLOT_BITMAP_BYTES);

    uint64_t skip_len = rdbLoadLen(rdb, NULL);
    if (skip_len == RDB_LENERR || skip_len > AA_MAX_RDB_LINEAGE_SKIP_LEN) {
        zfree(rws);
        zfree(vrepls);
        zfree(peers);
        return C_ERR;
    }
    char scratch[256];
    while (skip_len > 0) {
        size_t chunk = skip_len > sizeof(scratch) ? sizeof(scratch) : (size_t)skip_len;
        if (rioRead(rdb, scratch, chunk) == 0) {
            zfree(rws);
            zfree(vrepls);
            zfree(peers);
            return C_ERR;
        }
        skip_len -= chunk;
    }

    if (!server.aa_enabled) {
        zfree(rws);
        zfree(vrepls);
        zfree(peers);
        return C_OK;
    }

    int rc = C_OK;
    if (is_merge) {
        /* Reject cross-deployment shard_id collisions against self and known peers
         * BEFORE any zombie-fence check so a colliding peer cannot fence self. */
        aaKnownPeer *src_kp = aaFindKnownPeer(&src_shard_id);
        if ((aaShardIdEq(&src_shard_id, &server.aa_shard_id) &&
             src_deployment_id != (uint16_t)server.aa_deployment_id) ||
            (src_kp && src_kp->deployment_id != 0 && src_kp->deployment_id != src_deployment_id)) {
            char ids[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&src_shard_id, ids);
            server.aa_duplicate_shard_id_total++;
            serverLog(LL_WARNING,
                      "AA: DUPLICATE_SHARD_ID in RDB 236 merge header (shard_id=%s deployment=%u).",
                      ids, (unsigned)src_deployment_id);
            rc = C_ERR;
            goto cleanup;
        }
        for (uint32_t i = 0; i < peer_cnt; i++) {
            aaKnownPeer *ekp = aaFindKnownPeer(&peers[i].shard_id);
            if ((aaShardIdEq(&peers[i].shard_id, &server.aa_shard_id) &&
                 peers[i].deployment_id != (uint16_t)server.aa_deployment_id) ||
                (ekp && ekp->deployment_id != 0 && ekp->deployment_id != peers[i].deployment_id)) {
                char ids[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&peers[i].shard_id, ids);
                server.aa_duplicate_shard_id_total++;
                serverLog(LL_WARNING,
                          "AA: DUPLICATE_SHARD_ID in RDB 236 merge peers[%u] (shard_id=%s deployment=%u).",
                          (unsigned)i, ids, (unsigned)peers[i].deployment_id);
                rc = C_ERR;
                goto cleanup;
            }
        }
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            aaKnownPeer *ekp = aaFindKnownPeer(&vrepls[i].shard_id);
            if ((aaShardIdEq(&vrepls[i].shard_id, &server.aa_shard_id) &&
                 vrepls[i].deployment_id != (uint16_t)server.aa_deployment_id) ||
                (ekp && ekp->deployment_id != 0 && ekp->deployment_id != vrepls[i].deployment_id)) {
                char ids[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&vrepls[i].shard_id, ids);
                server.aa_duplicate_shard_id_total++;
                serverLog(LL_WARNING,
                          "AA: DUPLICATE_SHARD_ID in RDB 236 merge vrepls[%u] (shard_id=%s deployment=%u).",
                          (unsigned)i, ids, (unsigned)vrepls[i].deployment_id);
                rc = C_ERR;
                goto cleanup;
            }
        }

        uint64_t cur_ep = aaCurrentEpoch();
        if (aaShardIdEq(&src_shard_id, &server.aa_shard_id) &&
            src_deployment_id == (uint16_t)server.aa_deployment_id &&
            failover_epoch > cur_ep) {
            char ids[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&src_shard_id, ids);
            serverLog(LL_WARNING,
                      "AA: Zombie fence triggered from RDB 236 (shard_id=%s deployment=%u, incoming epoch=%llu > local=%llu).",
                      ids, (unsigned)src_deployment_id,
                      (unsigned long long)failover_epoch,
                      (unsigned long long)cur_ep);
            server.aa_zombie_fenced = 1;
            server.aa_zombie_write_fenced = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() == C_ERR) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence state from RDB 236.");
            }
        }
        if (gc_floor_hlc > aa_pending_merge_gc_floor_hlc) {
            aa_pending_merge_gc_floor_hlc = gc_floor_hlc;
        }
        if (!has_slot_filter) {
            for (uint32_t i = 0; i < peer_cnt; i++) {
                if (aaShardIdEq(&peers[i].shard_id, &server.aa_shard_id)) continue;
                aaKnownPeer *existing = aaFindKnownPeer(&peers[i].shard_id);
                if (!existing && !peers[i].retired && !peers[i].reintegration_fenced) continue;
                aaKnownPeer *p = existing ? existing : aaGetOrCreateKnownPeerEx(&peers[i].shard_id, peers[i].deployment_id, 0, AA_KP_CAP_HARD);
                if (!p) continue;
                if (p->deployment_id == 0) p->deployment_id = peers[i].deployment_id;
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
        int covers_self = !has_slot_filter || aaSlotBitmapCoversSelf(bmp);
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            if (!covers_self) continue;
            if (aaShardIdEq(&vrepls[i].shard_id, &server.aa_shard_id)) continue;
            if (aaIsShardIdRetired(&vrepls[i].shard_id)) continue;
            aaStagePendingMergeVRepl(&vrepls[i].shard_id, vrepls[i].deployment_id,
                                     vrepls[i].replid, vrepls[i].epoch,
                                     vrepls[i].offset, vrepls[i].durable_offset,
                                     vrepls[i].last_contig_hlc, vrepls[i].last_contig_durable_hlc);
        }
        /* Stage standalone global_hlc_flush for post-EOF/CRC64 commit. */
        if (!server.cluster_enabled && global_hlc_flush > 0) {
            if (!aa_pending_global_flush.pending ||
                aaHlcCompare(global_hlc_flush, global_flush_deployment,
                             aa_pending_global_flush.hlc, aa_pending_global_flush.deployment_id) > 0) {
                aa_pending_global_flush.pending = 1;
                aa_pending_global_flush.is_merge = 1;
                aa_pending_global_flush.hlc = global_hlc_flush;
                aa_pending_global_flush.deployment_id = global_flush_deployment;
            }
        }
        /* Stage remote stream retirements (self_owned == 0) for post-CRC64 commit
         * while skipping self_owned == 1 so peers never drop non-failover epoch bumps. */
        if (!has_slot_filter) {
            size_t cur_rws = server.aa_retired_writers ? hashtableSize(server.aa_retired_writers) : 0;
            size_t new_remote = 0;
            for (uint32_t i = 0; i < rw_cnt; i++) {
                if (rws[i].self_owned != 0) continue;
                if (rws[i].deployment_id == 0 || rws[i].deployment_id > 65534 || rws[i].replid_tag == 0) {
                    rc = C_ERR;
                    goto cleanup;
                }
                if (!aaFindRetiredWriter(rws[i].deployment_id, rws[i].writer_epoch, rws[i].replid_tag)) {
                    new_remote++;
                }
            }
            if (cur_rws + new_remote > AA_MAX_RETIRED_WRITERS_HARD) {
                serverLog(LL_WARNING, "AA: Remote retired_writers in RDB 236 merge exceed HARD cap.");
                rc = C_ERR;
                goto cleanup;
            }
            for (uint32_t i = 0; i < rw_cnt; i++) {
                if (rws[i].self_owned != 0) continue;
                aa_pending_merge_rw_is_merge = 1;
                aaStagePendingMergeRw(rws[i].deployment_id, rws[i].writer_epoch,
                                      rws[i].replid_tag, rws[i].retired_hlc);
            }
        }
    } else {
        /* Non-merge load (local restart or HA standby FULLRESYNC inheritance). */
        uint8_t expected_mode = server.cluster_enabled ? AA_EPOCH_MODE_CLUSTER : AA_EPOCH_MODE_STANDALONE;
        if (epoch_mode != expected_mode) {
            serverLog(LL_WARNING,
                      "AA: Refusing RDB 236 load with epoch_mode=%u (expected %u).",
                      (unsigned)epoch_mode, (unsigned)expected_mode);
            rc = C_ERR;
            goto cleanup;
        }
        if (src_deployment_id != (uint16_t)server.aa_deployment_id) {
            serverLog(LL_WARNING,
                      "AA: Refusing RDB 236 load from different deployment_id=%u (local aa-deployment-id=%d).",
                      (unsigned)src_deployment_id, server.aa_deployment_id);
            rc = C_ERR;
            goto cleanup;
        }
        int is_repl_sync = (rdbflags & RDBFLAGS_REPLICATION) != 0;
        if (!is_repl_sync) {
            if (aaStashLoadedIdentity(src_deployment_id, &src_shard_id, epoch_mode) != C_OK) {
                rc = C_ERR;
                goto cleanup;
            }
            /* On live non-sync reloads (DEBUG RELOAD / LOADAOF), server.aa_shard_id is
             * already loaded; reject mismatches before mutating live lineage state. */
            if (aaShardIdIsValid(&server.aa_shard_id) &&
                !aaShardIdEq(&src_shard_id, &server.aa_shard_id)) {
                char rs[AA_SHARD_ID_STR_MAX + 1], ls[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&src_shard_id, rs);
                aaShardIdToStr(&server.aa_shard_id, ls);
                serverLog(LL_WARNING,
                          "AA: Refusing RDB 236 reload with shard_id=%s (local shard_id=%s).",
                          rs, ls);
                rc = C_ERR;
                goto cleanup;
            }
        }

        if (!server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
            aaShardId cfg_id;
            if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg)) ||
                aaShardIdFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg), &cfg_id) != C_OK ||
                !aaShardIdEq(&src_shard_id, &cfg_id)) {
                char ids[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&src_shard_id, ids);
                serverLog(LL_WARNING,
                          "AA: Refusing RDB 236 load with shard_id=%s contradicting pinned aa-shard-uuid=%s.",
                          ids, server.aa_shard_uuid_cfg);
                rc = C_ERR;
                goto cleanup;
            }
        } else if (is_repl_sync && !iAmPrimary()) {
            if (aa_pending_standby_adopt.pending &&
                !aaShardIdEq(&src_shard_id, &aa_pending_standby_adopt.new_id)) {
                char prev_s[AA_SHARD_ID_STR_MAX + 1], new_s[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&aa_pending_standby_adopt.new_id, prev_s);
                aaShardIdToStr(&src_shard_id, new_s);
                serverLog(LL_WARNING,
                          "AA: Refusing duplicate RDB 236 load with conflicting shard_id=%s (pending=%s).",
                          new_s, prev_s);
                rc = C_ERR;
                goto cleanup;
            }
            if (!aaShardIdEq(&src_shard_id, &server.aa_shard_id)) {
                aa_pending_standby_adopt.pending = 1;
                aa_pending_standby_adopt.old_id = server.aa_shard_id;
                aa_pending_standby_adopt.new_id = src_shard_id;
            }
        }
        const aaShardId *effective_self_id = aa_pending_standby_adopt.pending
                                                 ? &aa_pending_standby_adopt.new_id
                                                 : &server.aa_shard_id;
        int lineage_advanced = 0;
        if (!server.cluster_enabled && failover_epoch > server.aa_failover_epoch) {
            server.aa_failover_epoch = failover_epoch;
            if (!aaIsAllZeroHex40(origin_replid)) {
                memcpy(server.replid, origin_replid, AA_REPLID_SIZE + 1);
            }
            lineage_advanced = 1;
        }
        if (!server.cluster_enabled && prev_failover_epoch > server.aa_prev_failover_epoch) {
            server.aa_prev_failover_epoch = prev_failover_epoch;
            lineage_advanced = 1;
        }
        if (gc_floor_hlc > aa_pending_merge_gc_floor_hlc) {
            aa_pending_merge_gc_floor_hlc = gc_floor_hlc;
        }
        if (server.aa_lineage_hist_count == 0 && hist_cnt > 0) {
            memcpy(server.aa_lineage_history, hist, sizeof(hist));
            server.aa_lineage_hist_head = 0;
            server.aa_lineage_hist_count = (int)hist_cnt;
        }
        if (server.aa_origin_replid2[0] == '\0' && !aaIsAllZeroHex40(origin_replid2)) {
            memcpy(server.aa_origin_replid2, origin_replid2, AA_REPLID_SIZE + 1);
            server.aa_second_replid_offset = second_replid_offset;
        }
        if (!has_slot_filter) {
            for (uint32_t i = 0; i < peer_cnt; i++) {
                if (aaShardIdEq(&peers[i].shard_id, effective_self_id)) continue;
                aaKnownPeer *existing = aaFindKnownPeer(&peers[i].shard_id);
                if (!existing && !peers[i].retired && !peers[i].reintegration_fenced) continue;
                aaKnownPeer *p = existing ? existing : aaGetOrCreateKnownPeerEx(&peers[i].shard_id, peers[i].deployment_id, 0, AA_KP_CAP_HARD);
                if (!p) continue;
                if (p->deployment_id == 0) p->deployment_id = peers[i].deployment_id;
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
            for (uint32_t i = 0; i < rw_cnt; i++) {
                if (aaRegisterRetiredWriter(rws[i].deployment_id,
                                            rws[i].writer_epoch,
                                            rws[i].replid_tag,
                                            rws[i].retired_hlc,
                                            AA_RW_CAP_HARD,
                                            rws[i].self_owned) != C_OK) {
                    serverLog(LL_WARNING, "AA: Failed restoring retired_writers from RDB 236.");
                    rc = C_ERR;
                    goto cleanup;
                }
            }
            /* Persist inherited retired_writers or advanced standalone lineage after
             * EOF/CRC64 even when shard_id already matches before FULLRESYNC. */
            if (is_repl_sync && !iAmPrimary() && (rw_cnt > 0 || lineage_advanced)) {
                aa_pending_standby_adopt.persist_lineage = 1;
            }
        }
        int covers_self = !has_slot_filter || aaSlotBitmapCoversSelf(bmp);
        for (uint32_t i = 0; i < vrepl_cnt; i++) {
            if (!covers_self) continue;
            if (aaIsShardIdRetired(&vrepls[i].shard_id)) continue;
            aaOriginOffset *v = aaGetOrCreateVRepl(&vrepls[i].shard_id, vrepls[i].deployment_id);
            if (!v) continue;
            int in_valid = !aaIsAllZeroHex40(vrepls[i].replid);
            int cur_valid = aaIsValidHex40(v->origin_replid, strnlen(v->origin_replid, AA_REPLID_SIZE)) &&
                            !aaIsAllZeroHex40(v->origin_replid);
            if (vrepls[i].epoch > v->epoch) {
                v->epoch = vrepls[i].epoch;
                if (in_valid) {
                    memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                    v->offset = vrepls[i].offset;
                    v->last_contig_hlc = vrepls[i].last_contig_hlc;
                    uint64_t dur = vrepls[i].durable_offset;
                    uint64_t dur_hlc = vrepls[i].last_contig_durable_hlc;
                    if (dur > v->offset) dur = v->offset;
                    if (dur_hlc > v->last_contig_hlc) dur_hlc = v->last_contig_hlc;
                    v->durable_offset = dur;
                    v->last_contig_durable_hlc = dur_hlc;
                    aaDedupReset(v);
                }
            } else if (vrepls[i].epoch == v->epoch) {
                if (!cur_valid && in_valid) {
                    memcpy(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE + 1);
                    cur_valid = 1;
                }
                if (!in_valid || !cur_valid || memcmp(v->origin_replid, vrepls[i].replid, AA_REPLID_SIZE) == 0) {
                    if (vrepls[i].offset > v->offset) {
                        v->offset = vrepls[i].offset;
                        v->last_contig_hlc = vrepls[i].last_contig_hlc;
                    } else if (vrepls[i].offset == v->offset && vrepls[i].last_contig_hlc > v->last_contig_hlc) {
                        v->last_contig_hlc = vrepls[i].last_contig_hlc;
                    }
                    if (vrepls[i].durable_offset > v->durable_offset) {
                        v->durable_offset = vrepls[i].durable_offset;
                        v->last_contig_durable_hlc = vrepls[i].last_contig_durable_hlc;
                    } else if (vrepls[i].durable_offset == v->durable_offset &&
                               vrepls[i].last_contig_durable_hlc > v->last_contig_durable_hlc) {
                        v->last_contig_durable_hlc = vrepls[i].last_contig_durable_hlc;
                    }
                    if (v->durable_offset > v->offset) v->durable_offset = v->offset;
                    if (v->last_contig_durable_hlc > v->last_contig_hlc) {
                        v->last_contig_durable_hlc = v->last_contig_hlc;
                    }
                }
            }
        }
        /* Stage standalone global_hlc_flush for post-EOF/CRC64 commit. */
        if (!server.cluster_enabled && global_hlc_flush > 0) {
            if (!aa_pending_global_flush.pending ||
                aaHlcCompare(global_hlc_flush, global_flush_deployment,
                             aa_pending_global_flush.hlc, aa_pending_global_flush.deployment_id) > 0) {
                aa_pending_global_flush.pending = 1;
                aa_pending_global_flush.is_merge = 0;
                aa_pending_global_flush.hlc = global_hlc_flush;
                aa_pending_global_flush.deployment_id = global_flush_deployment;
            }
        }
        aaMirrorSelfLineageToBacklog();
    }

cleanup:
    if (rc != C_OK) {
        aaRdbDiscardPendingPostSyncPromote();
        aaRdbDiscardPendingGlobalFlush();
    }
    zfree(rws);
    zfree(vrepls);
    zfree(peers);
    return rc;
}

int aaRdbLoadOriginLineage(rio *rdb, int rdbflags) {
    return aaRdbLoadOriginLineageEx(rdb, rdbflags, NULL, NULL);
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
                getImportingSlotSource(s) != NULL ||
                clusterIsSlotExporting(s) ||
                clusterIsSlotPendingAaExportDrain(s)) {
                out_bmp[s >> 3] |= (uint8_t)(1U << (s & 7));
            }
        }
    }
}

int aaSlotBitmapCoversSelf(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]) {
    if (!bmp) return 0;
    uint8_t req_bmp[AA_SLOT_BITMAP_BYTES];
    aaSlotBitmapGetSelfWithMigrations(req_bmp);
    int nonzero = 0;
    for (int i = 0; i < AA_SLOT_BITMAP_BYTES; i++) {
        if (req_bmp[i] != 0) nonzero = 1;
        if ((req_bmp[i] & (uint8_t)~bmp[i]) != 0) return 0;
    }
    return nonzero;
}
