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
#define AA_LINEAGE_MAX_FILE_BYTES (4 * 1024 * 1024)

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
