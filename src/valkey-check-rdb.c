/*
 * Copyright (c) 2016, Redis Ltd.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *   * Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *   * Neither the name of Redis nor the names of its contributors may be used
 *     to endorse or promote products derived from this software without
 *     specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "mt19937-64.h"
#include "server.h"
#include "ordered_index.h"
#include "rdb.h"
#include "aa_lineage.h"
#include "module.h"
#include "cluster.h"
#include "hdr_histogram.h"
#include "fpconv_dtoa.h"

#include <stdarg.h>
#include <sys/time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>

void createSharedObjects(void);
void rdbLoadProgressCallback(rio *r, const void *buf, size_t len);
void computeDatasetProfile(int dbid, robj *keyobj, robj *o, long long expiretime);

static inline uint16_t vcrGetLE16(const unsigned char *src) {
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static inline uint32_t vcrGetLE32(const unsigned char *src) {
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

static inline uint64_t vcrGetLE64(const unsigned char *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (i * 8);
    return v;
}

static inline void vcrGetShardId(const unsigned char *src, aaShardId *out) {
    out->kind = src[0];
    memcpy(out->raw, src + 1, AA_SHARD_ID_RAW_BYTES);
}

static int vcrIsLowerHex40(const unsigned char *s) {
    for (int i = 0; i < AA_REPLID_SIZE; i++) {
        unsigned char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
    }
    return 1;
}

int rdbCheckMode = 0;
int rdbCheckStats = 0;
int rdbCheckOutput = 0;
int rdbCheckRequireChecksum = 0; /* Set by valkey-check-aof for a base written with integrity. */
long long now;

#define LOW_TRACKE_VALUE 1
#define MAX_ELEMENTS_TRACKE 200 * 1024
#define MAX_ELEMENTS_SIZE_TRACKE 1024 * 1024

typedef struct rdbStats {
    size_t type;
    unsigned long keys;
    unsigned long expires;
    unsigned long already_expired;

    unsigned long all_key_size;
    unsigned long all_value_size;

    unsigned long elements;
    unsigned long all_elements_size;

    unsigned long elements_max;
    unsigned long elements_size_max;

    struct hdr_histogram *element_count_histogram;
    struct hdr_histogram *element_size_histogram;
} rdbStats;

struct {
    rio *rio;
    robj *key;                     /* Current key we are reading. */
    int key_type;                  /* Current key type if != -1. */
    int rdbver;                    /* RDB version. */
    unsigned long keys;            /* Number of keys processed. */
    unsigned long expires;         /* Number of keys with an expire. */
    unsigned long already_expired; /* Number of keys already expired. */
    unsigned long lua_scripts;     /* Number of lua scripts. */
    unsigned long functions_num;   /* Number of functions. */
    int doing;                     /* The state while reading the RDB. */
    int error_set;                 /* True if error is populated. */
    char error[1024];
    int databases;
    int format;

    /* stats */
    rdbStats **stats; /* stats group by datatype,encoding,isexpired */
    int stats_num;
    char *stats_output;
} rdbstate;

static unsigned long long rdbCheckOffset(void) {
    if (!rdbstate.rio) return 0;
    return (unsigned long long)rdbstate.rio->processed_bytes;
}

static void rdbCheckPrintOffset(const char *msg) {
    if (rdbstate.rio && (rdbstate.rio->flags & RIO_FLAG_STREAMING_COMPRESSION)) {
        printf("[logical offset %llu, physical offset %llu] %s\n",
               (unsigned long long)rdbstate.rio->processed_bytes,
               (unsigned long long)rdbstate.rio->stream_processed_bytes, msg);
    } else {
        printf("[offset %llu] %s\n", rdbCheckOffset(), msg);
    }
}

/* At every loading step try to remember what we were about to do, so that
 * we can log this information when an error is encountered. */
#define RDB_CHECK_DOING_START 0
#define RDB_CHECK_DOING_READ_TYPE 1
#define RDB_CHECK_DOING_READ_EXPIRE 2
#define RDB_CHECK_DOING_READ_KEY 3
#define RDB_CHECK_DOING_READ_OBJECT_VALUE 4
#define RDB_CHECK_DOING_CHECK_SUM 5
#define RDB_CHECK_DOING_READ_LEN 6
#define RDB_CHECK_DOING_READ_AUX 7
#define RDB_CHECK_DOING_READ_MODULE_AUX 8
#define RDB_CHECK_DOING_READ_FUNCTIONS 9
#define RDB_CHECK_DOING_READ_INLINE_COMMAND 10

#define OUTPUT_FORMAT_INFO 0
#define OUTPUT_FORMAT_TABLE 1
#define OUTPUT_FORMAT_CSV 2

char *rdb_check_doing_string[] = {
    "start",
    "read-type",
    "read-expire",
    "read-key",
    "read-object-value",
    "check-sum",
    "read-len",
    "read-aux",
    "read-module-aux",
    "read-functions",
    "read-inline-command",
};

char *rdb_type_string[] = {
    "string",
    "list-linked",
    "set-hashtable",
    "zset-v1",
    "hash-hashtable",
    "zset-v2",
    "module-pre-release",
    "module-value",
    "",
    "hash-zipmap",
    "list-ziplist",
    "set-intset",
    "zset-ziplist",
    "hash-ziplist",
    "quicklist",
    "stream",
    "hash-listpack",
    "zset-listpack",
    "quicklist-v2",
    "stream-v2",
    "set-listpack",
    "stream-v3",
    "hash-volatile-items",
    "pathhash",
};

static_assert(sizeof(rdb_type_string) / sizeof(rdb_type_string[0]) == RDB_TYPE_LAST, "Mismatch between enum and string table");

char *type_name[OBJ_TYPE_MAX] = {"string", "list", "set", "zset", "hash", "module", /* module type is special */
                                 "stream", "pathhash"};

/********************** Rdb stats **********************/
void statsRecordCount(size_t eleCount, rdbStats *stats) {
    if (!stats) return;

    stats->elements += eleCount;
    if (stats->elements_max < eleCount) {
        stats->elements_max = eleCount;
    }
    hdr_record_value(stats->element_count_histogram, (int64_t)eleCount);
}

void statsRecordElementSize(size_t eleSize, size_t count, rdbStats *stats) {
    if (!stats) return;

    stats->all_value_size += eleSize * count;

    stats->all_elements_size += eleSize * count;
    if (stats->elements_size_max < eleSize) {
        stats->elements_size_max = eleSize;
    }

    hdr_record_value(stats->element_size_histogram, (int64_t)eleSize);
}

void statsRecordSimple(size_t eleSize, size_t eleCount, rdbStats *stats) {
    statsRecordCount(eleCount, stats);
    statsRecordElementSize(eleSize, eleCount, stats);
}

void statsRecordElementSizeAdd(rdbStats *to, rdbStats *from) {
    if (!to || !from) return;

    to->all_value_size += from->all_value_size;

    to->all_elements_size += from->all_elements_size;
    if (to->elements_size_max < from->elements_size_max) {
        to->elements_size_max = from->elements_size_max;
    }

    hdr_add(to->element_size_histogram, from->element_size_histogram);
}

rdbStats *newRdbStats(size_t type) {
    rdbStats *stats = zcalloc(sizeof(rdbStats));
    if (!stats) return NULL;

    stats->type = type;
    hdr_init(LOW_TRACKE_VALUE, MAX_ELEMENTS_TRACKE, 3, &stats->element_count_histogram);
    hdr_init(LOW_TRACKE_VALUE, MAX_ELEMENTS_SIZE_TRACKE, 3, &stats->element_size_histogram);
    return stats;
}

void deleteRdbStats(rdbStats *stats) {
    hdr_close(stats->element_count_histogram);
    hdr_close(stats->element_size_histogram);
    zfree(stats);
}

rdbStats **initRdbStats(size_t num) {
    rdbStats **tmp = zmalloc(sizeof(struct rdbStats *) * num);

    for (size_t i = 0; i < num; i++) {
        tmp[i] = newRdbStats(i % OBJ_TYPE_MAX);
    }

    return tmp;
}

rdbStats **tryExpandRdbStats(rdbStats **statss, size_t old_num, size_t num) {
    if (old_num >= num) {
        return statss;
    }

    rdbStats **tmp = zrealloc(statss, sizeof(struct rdbStats *) * num);
    serverAssert(tmp != NULL);
    for (size_t i = old_num; i < num; i++) {
        tmp[i] = newRdbStats(i % OBJ_TYPE_MAX);
    }

    return tmp;
}

void freeRdbProfile(rdbStats **statss, size_t num) {
    for (size_t i = 0; i < num; i++) {
        deleteRdbStats(statss[i]);
    }

    zfree(statss);
}

void computeDatasetProfile(int dbid, robj *keyobj, robj *o, long long expiretime) {
    UNUSED(dbid);
    UNUSED(keyobj);
    char buf[128];

    rdbStats *stats = rdbstate.stats[o->type + dbid * OBJ_TYPE_MAX];

    stats->all_key_size += sdslen(objectGetVal(keyobj));
    stats->keys++;

    /* Check if the key already expired. */
    if (expiretime != -1 && expiretime < now)
        stats->already_expired++;
    if (expiretime != -1)
        stats->expires++;

    /* Save the key and associated value */
    if (o->type == OBJ_STRING) {
        statsRecordSimple(stringObjectLen(o), 1, stats);
    } else if (o->type == OBJ_LIST) {
        listTypeIterator *li = listTypeInitIterator(o, 0, LIST_TAIL);
        listTypeEntry entry;
        while (listTypeNext(li, &entry)) {
            robj *eleobj = listTypeGet(&entry);
            statsRecordElementSize(stringObjectLen(eleobj), 1, stats);
            decrRefCount(eleobj);
        }
        listTypeReleaseIterator(li);
        statsRecordCount(listTypeLength(o), stats);
    } else if (o->type == OBJ_SET) {
        setTypeIterator *si = setTypeInitIterator(o);
        sds sdsele;
        while ((sdsele = setTypeNextObject(si)) != NULL) {
            statsRecordElementSize(sdslen(sdsele), 1, stats);
            sdsfree(sdsele);
        }
        setTypeReleaseIterator(si);
        statsRecordCount(setTypeSize(o), stats);
    } else if (o->type == OBJ_ZSET) {
        if (o->encoding == OBJ_ENCODING_LISTPACK) {
            unsigned char *zl = objectGetVal(o);
            unsigned char *eptr, *sptr;
            unsigned char *vstr;
            unsigned int vlen;
            long long vll;
            double score;

            eptr = lpSeek(zl, 0);
            serverAssert(eptr != NULL);
            sptr = lpNext(zl, eptr);
            serverAssert(sptr != NULL);

            while (eptr != NULL) {
                size_t eleLen = 0;

                vstr = lpGetValue(eptr, &vlen, &vll);
                score = zzlGetScore(sptr);

                if (vstr != NULL) {
                    eleLen += vlen;
                } else {
                    ll2string(buf, sizeof(buf), vll);
                    eleLen += strlen(buf);
                }
                const int len = fpconv_dtoa(score, buf);
                buf[len] = '\0';
                eleLen += strlen(buf);
                statsRecordElementSize(eleLen, 1, stats);
                zzlNext(zl, &eptr, &sptr);
            }
            statsRecordCount(lpLength(objectGetVal(o)), stats);
        } else if (o->encoding == OBJ_ENCODING_BTREE) {
            zset *zs = objectGetVal(o);
            hashtableIterator iter;
            hashtableInitIterator(&iter, zs->ht, 0);

            void *next;
            while (hashtableNext(&iter, &next)) {
                OrderedIndexItem *node = next;
                size_t eleLen = 0;
                const char *ele;
                size_t ele_len;
                orderedIndexItemGetElement(node, &ele, &ele_len);

                const int len = fpconv_dtoa(orderedIndexItemGetScore(node), buf);
                buf[len] = '\0';
                eleLen += ele_len + strlen(buf);
                statsRecordElementSize(eleLen, 1, stats);
            }
            hashtableCleanupIterator(&iter);
            statsRecordCount(hashtableSize(zs->ht), stats);
        } else {
            serverPanic("Unknown sorted set encoding");
        }
    } else if (o->type == OBJ_HASH) {
        hashTypeIterator hi;
        hashTypeInitIterator(o, &hi);
        while (hashTypeNext(&hi) != C_ERR) {
            sds sdsele;
            size_t eleLen = 0;

            sdsele = hashTypeCurrentObjectNewSds(&hi, OBJ_HASH_FIELD);
            eleLen += sdslen(sdsele);
            sdsfree(sdsele);
            sdsele = hashTypeCurrentObjectNewSds(&hi, OBJ_HASH_VALUE);
            eleLen += sdslen(sdsele);
            sdsfree(sdsele);

            statsRecordElementSize(eleLen, 1, stats);
        }
        hashTypeResetIterator(&hi);
        statsRecordCount(hashTypeLength(o), stats);
    } else if (o->type == OBJ_STREAM) {
        streamIterator si;
        streamIteratorStart(&si, objectGetVal(o), NULL, NULL, 0);
        streamID id;
        int64_t numfields;

        while (streamIteratorGetID(&si, &id, &numfields)) {
            while (numfields--) {
                unsigned char *field, *value;
                int64_t field_len, value_len;
                streamIteratorGetField(&si, &field, &value, &field_len, &value_len);
                statsRecordElementSize(field_len + value_len, 1, stats);
            }
        }
        streamIteratorStop(&si);
        statsRecordCount(streamLength(o), stats);
    } else if (o->type == OBJ_PATH_HASH) {
        pathHashObject *path_hash = objectGetVal(o);
        raxIterator paths;
        raxStart(&paths, path_hash->index);
        raxSeek(&paths, "^", NULL, 0);
        while (raxNext(&paths)) {
            size_t element_size = paths.key_len;
            hashTypeIterator fields;
            hashTypeInitIterator(paths.data, &fields);
            while (hashTypeNext(&fields) != C_ERR) {
                sds field = hashTypeCurrentObjectNewSds(&fields, OBJ_HASH_FIELD);
                sds value = hashTypeCurrentObjectNewSds(&fields, OBJ_HASH_VALUE);
                element_size += sdslen(field) + sdslen(value);
                sdsfree(field);
                sdsfree(value);
            }
            hashTypeResetIterator(&fields);
            statsRecordElementSize(element_size, 1, stats);
        }
        raxStop(&paths);
        statsRecordCount(raxSize(path_hash->index), stats);
    } else if (o->type == OBJ_MODULE) {
        statsRecordCount(1, stats);
    } else {
        serverPanic("Unknown object type");
    }
}

char *stats_field_string[] = {
    "type.name",
    "keys.total",
    "expire_keys.total",
    "already_expired.total",
    "keys.size",
    "keys.value_size",
    "elements.total",
    "elements.size",
    "elements.num.max",
    "elements.num.avg",
    "elements.num.p99",
    "elements.num.p90",
    "elements.num.p50",
    "elements.size.max",
    "elements.size.avg",
    "elements.size.p99",
    "elements.size.p90",
    "elements.size.p50",
    NULL};

void rdbStatsPrintInfo(rdbStats *stats, char *field_string, char *value, size_t value_len) {
    if (!strcasecmp(field_string, "type.name")) {
        snprintf(value, value_len, "%s", type_name[stats->type]);
    } else if (!strcasecmp(field_string, "keys.total")) {
        snprintf(value, value_len, "%lu", stats->keys);
    } else if (!strcasecmp(field_string, "expire_keys.total")) {
        snprintf(value, value_len, "%lu", stats->expires);
    } else if (!strcasecmp(field_string, "already_expired.total")) {
        snprintf(value, value_len, "%lu", stats->already_expired);
    } else if (!strcasecmp(field_string, "keys.size")) {
        snprintf(value, value_len, "%lu", stats->all_key_size);
    } else if (!strcasecmp(field_string, "keys.value_size")) {
        snprintf(value, value_len, "%lu", stats->all_value_size);
    } else if (!strcasecmp(field_string, "elements.total")) {
        snprintf(value, value_len, "%lu", stats->elements);
    } else if (!strcasecmp(field_string, "elements.size")) {
        snprintf(value, value_len, "%lu", stats->all_elements_size);
    } else if (!strcasecmp(field_string, "elements.num.max")) {
        snprintf(value, value_len, "%lu", stats->elements_max);
    } else if (!strcasecmp(field_string, "elements.num.avg")) {
        snprintf(value, value_len, "%.2lf", (stats->keys > 0 ? (float)stats->elements / (float)stats->keys : 0));
    } else if (!strcasecmp(field_string, "elements.num.p99")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_count_histogram, 99.0));
    } else if (!strcasecmp(field_string, "elements.num.p90")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_count_histogram, 90.0));
    } else if (!strcasecmp(field_string, "elements.num.p50")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_count_histogram, 50.0));
    } else if (!strcasecmp(field_string, "elements.size.max")) {
        snprintf(value, value_len, "%lu", stats->elements_size_max);
    } else if (!strcasecmp(field_string, "elements.size.avg")) {
        snprintf(value, value_len, "%.2lf", (stats->elements > 0 ? (float)stats->all_elements_size / (float)stats->elements : 0));
    } else if (!strcasecmp(field_string, "elements.size.p99")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_size_histogram, 99.0));
    } else if (!strcasecmp(field_string, "elements.size.p90")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_size_histogram, 90.0));
    } else if (!strcasecmp(field_string, "elements.size.p50")) {
        snprintf(value, value_len, "%.2lf", (float)hdr_value_at_percentile(stats->element_size_histogram, 50.0));
    }
}

/* Show a few stats collected into 'rdbstate' */
void rdbShowGenericInfo(void) {
    printf("[info] %lu keys read\n", rdbstate.keys);
    printf("[info] %lu expires\n", rdbstate.expires);
    printf("[info] %lu already expired\n", rdbstate.already_expired);
    printf("[info] %lu functions\n", rdbstate.functions_num);
    if (rdbstate.lua_scripts) {
        printf("[info] %lu lua scripts read\n", rdbstate.lua_scripts);
    }

    char buffer[64];
    int stats_fd = -1;
    int saved_stdout = -1;
    if (rdbCheckStats) {
        if (rdbCheckOutput) {
            saved_stdout = dup(STDOUT_FILENO);
            stats_fd = open(rdbstate.stats_output, O_WRONLY | O_CREAT, 0644);
            if (stats_fd == -1) {
                fprintf(stderr, "Cannot open output file: '%s': %s\n", rdbstate.stats_output, strerror(errno));
                exit(1);
            } else {
                dup2(stats_fd, STDOUT_FILENO);
            }
        }

        char field_string[80];
        for (int dbid = 0; dbid <= rdbstate.databases; dbid++) {
            for (size_t i = 0; stats_field_string[i] != NULL; i++) {
                if (rdbstate.format == OUTPUT_FORMAT_TABLE) {
                    snprintf(field_string, sizeof(field_string), "db.%d.%s", dbid, stats_field_string[i]);
                    printf("%-30s", field_string);
                } else if (rdbstate.format == OUTPUT_FORMAT_CSV) {
                    printf("db.%d.%s", dbid, stats_field_string[i]);
                }

                for (size_t obj_type = 0; obj_type < OBJ_TYPE_MAX; obj_type++) {
                    const size_t stats_idx = obj_type + dbid * OBJ_TYPE_MAX;
                    rdbStats *stats = rdbstate.stats[stats_idx];

                    if (rdbstate.format == OUTPUT_FORMAT_INFO) {
                        if (i == 0) continue;
                        snprintf(field_string, sizeof(field_string), "[info] db.%d.type.%s.%s", dbid, type_name[stats->type], stats_field_string[i]);
                        printf("%s:", field_string);
                    } else if (rdbstate.format == OUTPUT_FORMAT_TABLE) {
                        printf("\t");
                    } else if (rdbstate.format == OUTPUT_FORMAT_CSV) {
                        printf(",");
                    }

                    rdbStatsPrintInfo(stats, stats_field_string[i], buffer, sizeof(buffer));
                    if (rdbstate.format == OUTPUT_FORMAT_TABLE) {
                        printf("%-5s", buffer);
                    } else {
                        printf("%s", buffer);
                    }

                    if (rdbstate.format == OUTPUT_FORMAT_INFO) {
                        printf("\n");
                    }
                }
                if (rdbstate.format == OUTPUT_FORMAT_TABLE || rdbstate.format == OUTPUT_FORMAT_CSV)
                    printf("\n");
            }
        }
        if (rdbCheckOutput) {
            dup2(saved_stdout, STDOUT_FILENO);
            close(stats_fd);
            close(saved_stdout);
        }
    }
}

/* Called on RDB errors. Provides details about the RDB and the offset
 * we were when the error was detected. */
void rdbCheckError(const char *fmt, ...) {
    char msg[1024];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    printf("--- RDB ERROR DETECTED ---\n");
    rdbCheckPrintOffset(msg);
    printf("[additional info] While doing: %s\n", rdb_check_doing_string[rdbstate.doing]);
    if (rdbstate.key) printf("[additional info] Reading key '%s'\n", (char *)objectGetVal(rdbstate.key));
    if (rdbstate.key_type != -1)
        printf("[additional info] Reading type %d (%s)\n", rdbstate.key_type,
               ((unsigned)rdbstate.key_type < sizeof(rdb_type_string) / sizeof(char *))
                   ? rdb_type_string[rdbstate.key_type]
                   : "unknown");
    rdbShowGenericInfo();
}

/* Print information during RDB checking. */
void rdbCheckInfo(const char *fmt, ...) {
    char msg[1024], *msgbuf = msg;
    va_list ap;
    int msglen;

    va_start(ap, fmt);
    msglen = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (msglen > (int)(sizeof(msg) - 1)) {
        msgbuf = sdsnewlen(SDS_NOINIT, sizeof(msg) * 2);
        sdsclear(msgbuf);
        va_start(ap, fmt);
        msgbuf = sdscatvprintf(msgbuf, fmt, ap);
        va_end(ap);
    }

    rdbCheckPrintOffset(msgbuf);

    if (msgbuf != msg) sdsfree(msgbuf);
}

/* Used inside rdb.c in order to log specific errors happening inside
 * the RDB loading internals. */
void rdbCheckSetError(const char *fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(rdbstate.error, sizeof(rdbstate.error), fmt, ap);
    va_end(ap);
    rdbstate.error_set = 1;
}

/* During RDB check we set up a special signal handler for memory violations
 * and similar conditions, so that we can log the offending part of the RDB
 * if the crash is due to broken content. */
void rdbCheckHandleCrash(int sig, siginfo_t *info, void *secret) {
    UNUSED(sig);
    UNUSED(info);
    UNUSED(secret);

    rdbCheckError("Server crash checking the specified RDB file!");
    exit(1);
}

void rdbCheckSetupSignals(void) {
    struct sigaction act;

    sigemptyset(&act.sa_mask);
    act.sa_flags = SA_NODEFER | SA_RESETHAND | SA_SIGINFO;
    act.sa_sigaction = rdbCheckHandleCrash;
    sigaction(SIGSEGV, &act, NULL);
    sigaction(SIGBUS, &act, NULL);
    sigaction(SIGFPE, &act, NULL);
    sigaction(SIGILL, &act, NULL);
    sigaction(SIGABRT, &act, NULL);
}

/* Check the specified RDB file. Return 0 if the RDB looks sane; otherwise,
 * 1 is returned.
 * The file is specified as a filename in 'rdbfilename' if 'fp' is NULL,
 * otherwise the already open file 'fp' is checked. */
int redis_check_rdb(char *rdbfilename, FILE *fp) {
    uint64_t dbid;
    int selected_dbid = 0; /* Like the server, keys before any SELECT go to DB 0. */
    int type, rdbver;
    char buf[1024];
    long long expiretime;
    static rio file_rdb;
    rio *rdb = &file_rdb; /* Pointed by global struct riostate. */
    streamReader stream_reader;
    bool stream_reader_initialized = false;
    struct stat sb;

    now = mstime();
    int closefile = (fp == NULL);
    if (fp == NULL && (fp = fopen(rdbfilename, "r")) == NULL) return 1;

    if (fstat(fileno(fp), &sb) == -1) sb.st_size = 0;

    startLoadingFile(sb.st_size, rdbfilename, RDBFLAGS_NONE);
    rioInitWithFile(&file_rdb, fp);

    /* Support both plain RDB files and VCS-wrapped streaming-compressed RDBs. */
    rdbStreamReaderInitResult init_rc = rdbInitStreamReader(&file_rdb, &stream_reader, false, NULL);
    if (init_rc == RDB_STREAM_READER_INIT_INCOMPATIBLE) {
        rdbCheckError("Invalid or unsupported RDB stream envelope. "
                      "File may require a Valkey version with streaming RDB "
                      "compression support.");
        goto err;
    }
    if (init_rc != RDB_STREAM_READER_INIT_OK) {
        rdbCheckError("Failed to inspect RDB stream metadata");
        goto err;
    }
    stream_reader_initialized = true;

    rdbstate.rio = rdb;
    rdb->update_cksum = rdbLoadProgressCallback;
    if (rioRead(rdb, buf, 9) == 0) goto eoferr;
    buf[9] = '\0';
    bool is_valkey_magic = false, is_redis_magic = false;
    if (memcmp(buf, "REDIS0", 6) == 0) {
        is_redis_magic = true;
    } else if (memcmp(buf, "VALKEY", 6) == 0) {
        is_valkey_magic = true;
    } else {
        rdbCheckError("Wrong signature trying to load DB from file");
        goto err;
    }
    rdbver = atoi(buf + 6);
    if (rdbver < 1 ||
        (rdbver < RDB_FOREIGN_VERSION_MIN && !is_redis_magic) ||
        (rdbver > RDB_FOREIGN_VERSION_MAX && !is_valkey_magic)) {
        rdbCheckError("Can't handle RDB format version %d", rdbver);
        goto err;
    } else if (rdbver == RDB_VERSION_AA) {
        rdbCheckInfo("Active-Active RDB version %d detected", rdbver);
    } else if (rdbver > RDB_VERSION_AA) {
        rdbCheckInfo("Future RDB version %d detected", rdbver);
    } else if (rdbIsForeignVersion(rdbver)) {
        rdbCheckInfo("Foreign RDB version %d detected", rdbver);
    }
    rdbstate.rdbver = rdbver;

    expiretime = -1;
    while (1) {
        robj *key, *val;

        /* Read type. */
        rdbstate.doing = RDB_CHECK_DOING_READ_TYPE;
        if ((type = rdbLoadType(rdb)) == -1) goto eoferr;

        /* Handle special types. */
        if (type == RDB_OPCODE_EXPIRETIME) {
            rdbstate.doing = RDB_CHECK_DOING_READ_EXPIRE;
            /* EXPIRETIME: load an expire associated with the next key
             * to load. Note that after loading an expire we need to
             * load the actual type, and continue. */
            expiretime = rdbLoadTime(rdb);
            expiretime *= 1000;
            if (rioGetReadError(rdb)) goto eoferr;
            continue; /* Read next opcode. */
        } else if (type == RDB_OPCODE_EXPIRETIME_MS) {
            /* EXPIRETIME_MS: milliseconds precision expire times introduced
             * with RDB v3. Like EXPIRETIME but no with more precision. */
            rdbstate.doing = RDB_CHECK_DOING_READ_EXPIRE;
            expiretime = rdbLoadMillisecondTime(rdb, rdbver);
            if (rioGetReadError(rdb)) goto eoferr;
            continue; /* Read next opcode. */
        } else if (type == RDB_OPCODE_FREQ) {
            /* FREQ: LFU frequency. */
            uint8_t byte;
            if (rioRead(rdb, &byte, 1) == 0) goto eoferr;
            continue; /* Read next opcode. */
        } else if (type == RDB_OPCODE_IDLE) {
            /* IDLE: LRU idle time. */
            if (rdbLoadLen(rdb, NULL) == RDB_LENERR) goto eoferr;
            continue; /* Read next opcode. */
        } else if (type == RDB_OPCODE_EOF) {
            /* EOF: End of file, exit the main loop. */
            break;
        } else if (type == RDB_OPCODE_SELECTDB) {
            /* SELECTDB: Select the specified database. */
            rdbstate.doing = RDB_CHECK_DOING_READ_LEN;
            if ((dbid = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            rdbCheckInfo("Selecting DB ID %llu", (unsigned long long)dbid);
            /* The DB ID is kept in an int, and with --stats it also indexes the
             * stats array, sized (dbid + 1) * OBJ_TYPE_MAX as an int. */
            if (dbid > INT_MAX) {
                rdbCheckError("Invalid DB ID %llu in RDB", (unsigned long long)dbid);
                goto err;
            }
            if (rdbCheckStats && dbid >= INT_MAX / OBJ_TYPE_MAX) {
                rdbCheckError("DB ID %llu is too large for --stats (max %d)", (unsigned long long)dbid,
                              INT_MAX / OBJ_TYPE_MAX - 1);
                goto err;
            }
            selected_dbid = dbid;
            if (selected_dbid > rdbstate.databases) {
                rdbstate.databases = dbid;
            }
            /* The stats report covers every selected DB, including ones with no keys. */
            if (rdbCheckStats) {
                int max_stats_num = (rdbstate.databases + 1) * OBJ_TYPE_MAX;
                if (max_stats_num > rdbstate.stats_num) {
                    rdbstate.stats = tryExpandRdbStats(rdbstate.stats, rdbstate.stats_num, max_stats_num);
                    rdbstate.stats_num = max_stats_num;
                }
            }

            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_RESIZEDB) {
            /* RESIZEDB: Hint about the size of the keys in the currently
             * selected data base, in order to avoid useless rehashing. */
            uint64_t db_size, expires_size;
            rdbstate.doing = RDB_CHECK_DOING_READ_LEN;
            if ((db_size = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            if ((expires_size = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_SLOT_INFO) {
            /* Hint used in foreign RDB versions. */
            if (rdbLoadLen(rdb, NULL) == RDB_LENERR) goto eoferr;
            if (rdbLoadLen(rdb, NULL) == RDB_LENERR) goto eoferr;
            if (rdbLoadLen(rdb, NULL) == RDB_LENERR) goto eoferr;
            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_AA_ORIGIN_LINEAGE) {
            /* Reject AA-only opcodes in pre-82 RDB files so malformed legacy files fail cleanly. */
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            uint8_t ver = 0, hist_cnt = 0, has_slot_filter = 0;
            uint32_t peer_cnt = 0, vrepl_cnt = 0;
            unsigned char hdr[AA_LINEAGE_RDB_V4_HDR_BYTES];
            if (rioRead(rdb, &hdr[0], 1) == 0) goto eoferr;
            ver = hdr[0];
            if (ver != AA_LINEAGE_RDB_VER_V3 && ver != AA_LINEAGE_RDB_VER) {
                rdbCheckError("Unsupported RDB_OPCODE_AA_ORIGIN_LINEAGE version %u (supported: v%u read-only, v%u read/write; upgrade node before loading)",
                              (unsigned)ver, (unsigned)AA_LINEAGE_RDB_VER_V3, (unsigned)AA_LINEAGE_RDB_VER);
                goto err;
            }
            size_t hdr_len = (ver == AA_LINEAGE_RDB_VER_V3)
                                 ? AA_LINEAGE_RDB_V3_HDR_BYTES
                                 : AA_LINEAGE_RDB_V4_HDR_BYTES;
            if (rioRead(rdb, hdr + 1, hdr_len - 1) == 0) goto eoferr;
            uint16_t src_deployment_id = vcrGetLE16(hdr + 1);
            if (src_deployment_id == 0 || src_deployment_id > 65534) {
                rdbCheckError("Invalid AA lineage src_deployment_id %u", (unsigned)src_deployment_id);
                goto err;
            }
            aaShardId src_id;
            vcrGetShardId(hdr + 3, &src_id);
            if (!aaShardIdIsValid(&src_id)) {
                rdbCheckError("Invalid AA lineage src_shard_id (kind=%u)", (unsigned)src_id.kind);
                goto err;
            }
            uint8_t epoch_mode = hdr[3 + AA_SHARD_ID_WIRE_BYTES];
            if (epoch_mode != AA_EPOCH_MODE_STANDALONE && epoch_mode != AA_EPOCH_MODE_CLUSTER) {
                rdbCheckError("Invalid AA lineage epoch_mode %u", (unsigned)epoch_mode);
                goto err;
            }
            size_t r1_off = 3 + AA_SHARD_ID_WIRE_BYTES + 1 + 16;
            if (!vcrIsLowerHex40(hdr + r1_off) ||
                !vcrIsLowerHex40(hdr + r1_off + AA_REPLID_SIZE)) {
                rdbCheckError("Invalid AA lineage header replid");
                goto err;
            }
            if (ver == AA_LINEAGE_RDB_VER) {
                uint64_t ghlc = vcrGetLE64(hdr + 137);
                uint16_t gdep = vcrGetLE16(hdr + 145);
                if (!aaValidateLineageRdbGlobalFlush(epoch_mode, ghlc, gdep)) {
                    rdbCheckError("Invalid AA lineage v4 global_hlc_flush=%llu deployment=%u for epoch_mode=%u",
                                  (unsigned long long)ghlc, (unsigned)gdep, (unsigned)epoch_mode);
                    goto err;
                }
            }
            hist_cnt = hdr[hdr_len - 1];
            if (hist_cnt > AA_LINEAGE_HISTORY_CAP) {
                rdbCheckError("Invalid AA lineage history count %u", (unsigned)hist_cnt);
                goto err;
            }
            for (uint8_t i = 0; i < hist_cnt; i++) {
                unsigned char hb[AA_LINEAGE_RDB_HIST_BYTES];
                if (rioRead(rdb, hb, sizeof(hb)) == 0) goto eoferr;
                if (!vcrIsLowerHex40(hb)) {
                    rdbCheckError("Invalid AA lineage history replid at index %u", (unsigned)i);
                    goto err;
                }
            }
            unsigned char pc_buf[4];
            if (rioRead(rdb, pc_buf, sizeof(pc_buf)) == 0) goto eoferr;
            peer_cnt = vcrGetLE32(pc_buf);
            if (peer_cnt > AA_MAX_RDB_VECTOR_ENTRIES) {
                rdbCheckError("Invalid AA lineage peer count %u", (unsigned)peer_cnt);
                goto err;
            }
            for (uint32_t i = 0; i < peer_cnt; i++) {
                unsigned char pb[AA_LINEAGE_RDB_PEER_BYTES];
                if (rioRead(rdb, pb, sizeof(pb)) == 0) goto eoferr;
                aaShardId pid;
                vcrGetShardId(pb, &pid);
                if (!aaShardIdIsValid(&pid)) {
                    rdbCheckError("Invalid AA lineage peer shard_id at index %u (kind=%u)",
                                  (unsigned)i, (unsigned)pid.kind);
                    goto err;
                }
                uint16_t preg = vcrGetLE16(pb + AA_SHARD_ID_WIRE_BYTES);
                size_t flg_off = AA_SHARD_ID_WIRE_BYTES + 2 + 8;
                if (pb[flg_off] > 1 || pb[flg_off + 1] > 1 || pb[flg_off + 2] > 1) {
                    rdbCheckError("Invalid AA lineage peer boolean flags at index %u", (unsigned)i);
                    goto err;
                }
                if (preg > 65534 || (preg == 0 && pb[flg_off + 2] != 1)) {
                    rdbCheckError("Invalid AA lineage peer deployment_id %u", (unsigned)preg);
                    goto err;
                }
            }
            unsigned char vc_buf[4];
            if (rioRead(rdb, vc_buf, sizeof(vc_buf)) == 0) goto eoferr;
            vrepl_cnt = vcrGetLE32(vc_buf);
            if (vrepl_cnt > AA_MAX_RDB_VECTOR_ENTRIES) {
                rdbCheckError("Invalid AA lineage vrepl count %u", (unsigned)vrepl_cnt);
                goto err;
            }
            size_t vrepl_len = (ver == AA_LINEAGE_RDB_VER_V3)
                                   ? AA_LINEAGE_RDB_V3_VREPL_BYTES
                                   : AA_LINEAGE_RDB_V4_VREPL_BYTES;
            for (uint32_t i = 0; i < vrepl_cnt; i++) {
                unsigned char vb[AA_LINEAGE_RDB_V4_VREPL_BYTES];
                if (rioRead(rdb, vb, vrepl_len) == 0) goto eoferr;
                aaShardId vid;
                vcrGetShardId(vb, &vid);
                if (!aaShardIdIsValid(&vid)) {
                    rdbCheckError("Invalid AA lineage vrepl shard_id at index %u (kind=%u)",
                                  (unsigned)i, (unsigned)vid.kind);
                    goto err;
                }
                uint16_t vreg = vcrGetLE16(vb + AA_SHARD_ID_WIRE_BYTES);
                if (vreg == 0 || vreg > 65534) {
                    rdbCheckError("Invalid AA lineage vrepl deployment_id %u", (unsigned)vreg);
                    goto err;
                }
                if (!vcrIsLowerHex40(vb + AA_SHARD_ID_WIRE_BYTES + 2)) {
                    rdbCheckError("Invalid AA lineage vrepl replid at index %u", (unsigned)i);
                    goto err;
                }
            }
            unsigned char rc_buf[4];
            if (rioRead(rdb, rc_buf, sizeof(rc_buf)) == 0) goto eoferr;
            uint32_t rw_cnt = vcrGetLE32(rc_buf);
            uint32_t rw_cap = (ver == AA_LINEAGE_RDB_VER_V3)
                                  ? AA_MAX_RETIRED_WRITERS_V3
                                  : AA_MAX_RETIRED_WRITERS_HARD;
            if (rw_cnt > rw_cap) {
                rdbCheckError("Invalid AA lineage retired_writers count %u (cap %u)",
                              (unsigned)rw_cnt, (unsigned)rw_cap);
                goto err;
            }
            for (uint32_t i = 0; i < rw_cnt; i++) {
                unsigned char rb[AA_LINEAGE_RDB_RETIRED_WRITER_BYTES];
                if (rioRead(rdb, rb, sizeof(rb)) == 0) goto eoferr;
                uint16_t rw_reg = vcrGetLE16(rb);
                uint64_t rw_tag = vcrGetLE64(rb + 10);
                uint8_t rw_owned = rb[26];
                if (rw_reg == 0 || rw_reg > 65534) {
                    rdbCheckError("Invalid AA lineage retired_writer deployment_id %u at index %u",
                                  (unsigned)rw_reg, (unsigned)i);
                    goto err;
                }
                if (rw_tag == 0) {
                    rdbCheckError("Invalid zero AA lineage retired_writer replid_tag at index %u", (unsigned)i);
                    goto err;
                }
                if (rw_owned > 1) {
                    rdbCheckError("Invalid AA lineage retired_writer self_owned %u at index %u",
                                  (unsigned)rw_owned, (unsigned)i);
                    goto err;
                }
            }
            if (rioRead(rdb, &has_slot_filter, 1) == 0) goto eoferr;
            if (has_slot_filter > 1) {
                rdbCheckError("Invalid AA lineage has_slot_filter flag %u", (unsigned)has_slot_filter);
                goto err;
            }
            if (has_slot_filter == 1) {
                unsigned char bmp[AA_SLOT_BITMAP_BYTES];
                if (rioRead(rdb, bmp, sizeof(bmp)) == 0) goto eoferr;
            }
            uint64_t skip_len = rdbLoadLen(rdb, NULL);
            if (skip_len == RDB_LENERR || skip_len > AA_MAX_RDB_LINEAGE_SKIP_LEN) {
                rdbCheckError("Invalid AA lineage skip length %llu", (unsigned long long)skip_len);
                goto err;
            }
            char scratch[256];
            while (skip_len > 0) {
                size_t chunk = skip_len > sizeof(scratch) ? sizeof(scratch) : (size_t)skip_len;
                if (rioRead(rdb, scratch, chunk) == 0) goto eoferr;
                skip_len -= chunk;
            }
            continue;
        } else if (type == RDB_OPCODE_AA_DB_EPOCH_V2) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            uint8_t ver = 0;
            unsigned char bmp[AA_SLOT_BITMAP_BYTES];
            unsigned char meta[8 + 8 + 2 + 4];
            if (rioRead(rdb, &ver, 1) == 0) goto eoferr;
            if (ver != 1) {
                rdbCheckError("Unsupported RDB_OPCODE_AA_DB_EPOCH_V2 version %u", (unsigned)ver);
                goto err;
            }
            if (rioRead(rdb, bmp, sizeof(bmp)) == 0) goto eoferr;
            if (rioRead(rdb, meta, sizeof(meta)) == 0) goto eoferr;
            uint32_t scnt = vcrGetLE32(meta + 18);
            if (scnt > CLUSTER_SLOTS) {
                rdbCheckError("Invalid AA DB epoch v2 slot count %u", (unsigned)scnt);
                goto err;
            }
            for (uint32_t i = 0; i < scnt; i++) {
                unsigned char sb[4 + 8 + 2 + 8];
                if (rioRead(rdb, sb, sizeof(sb)) == 0) goto eoferr;
                uint32_t s = vcrGetLE32(sb);
                if (s >= CLUSTER_SLOTS) {
                    rdbCheckError("Invalid AA DB epoch v2 slot %u", (unsigned)s);
                    goto err;
                }
            }
            continue;
        } else if (type == RDB_OPCODE_AA_KEY_META) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            uint8_t ver = 0;
            uint64_t mlen = 0;
            if (rioRead(rdb, &ver, 1) == 0 || (mlen = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            if (ver != 1 || mlen < 12 || mlen > AA_MAX_KEY_META_LEN) {
                rdbCheckError("Invalid AA key meta header (ver=%u len=%llu)",
                              (unsigned)ver, (unsigned long long)mlen);
                goto err;
            }
            while (mlen--) {
                uint8_t b;
                if (rioRead(rdb, &b, 1) == 0) goto eoferr;
            }
            continue;
        } else if (type == RDB_OPCODE_AA_TTL_META) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            char buf[11];
            if (rioRead(rdb, buf, sizeof(buf)) == 0) goto eoferr;
            uint16_t dep = vcrGetLE16((unsigned char *)buf + 8);
            uint8_t persisted = (uint8_t)buf[10];
            if (!aaValidateTtlMetaFields(dep, persisted)) {
                rdbCheckError("Invalid AA TTL meta (deployment_id=%u persisted=%u)",
                              (unsigned)dep, (unsigned)persisted);
                goto err;
            }
            continue;
        } else if (type == RDB_OPCODE_AA_TOMBSTONE) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            robj *k = rdbLoadStringObject(rdb);
            if (!k) goto eoferr;
            decrRefCount(k);
            unsigned char buf[11];
            if (rioRead(rdb, buf, sizeof(buf)) == 0) goto eoferr;
            uint16_t reg = vcrGetLE16(buf + 8);
            if (reg == 0 || reg > 65534) {
                rdbCheckError("Invalid AA tombstone deployment_id %u", (unsigned)reg);
                goto err;
            }
            continue;
        } else if (type == RDB_OPCODE_AA_DB_EPOCH) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            unsigned char dbeb[8 + 8 + 2 + 4];
            if (rioRead(rdb, dbeb, sizeof(dbeb)) == 0) goto eoferr;
            uint64_t ep = vcrGetLE64(dbeb);
            uint64_t hlc = vcrGetLE64(dbeb + 8);
            uint16_t orig = vcrGetLE16(dbeb + 16);
            uint32_t scnt = vcrGetLE32(dbeb + 18);
            UNUSED(ep);
            UNUSED(hlc);
            UNUSED(orig);
            if (scnt > CLUSTER_SLOTS) {
                rdbCheckError("Invalid AA DB epoch slot count %u", (unsigned)scnt);
                goto err;
            }
            for (uint32_t i = 0; i < scnt; i++) {
                unsigned char sb[12];
                if (rioRead(rdb, sb, sizeof(sb)) == 0) goto eoferr;
                uint32_t s = vcrGetLE32(sb);
                if (s >= CLUSTER_SLOTS) {
                    rdbCheckError("Invalid AA DB epoch slot %u", (unsigned)s);
                    goto err;
                }
            }
            continue;
        } else if (type == RDB_OPCODE_AA_REPL_VECTOR) {
            if (rdbver < RDB_VERSION_AA) {
                rdbCheckError("Unexpected AA opcode %d in RDB version %d", type, rdbver);
                goto err;
            }
            unsigned char rvb[2 + 4];
            if (rioRead(rdb, rvb, sizeof(rvb)) == 0) goto eoferr;
            uint16_t lo = vcrGetLE16(rvb);
            uint32_t cnt = vcrGetLE32(rvb + 2);
            UNUSED(lo);
            if (cnt > AA_MAX_RDB_VECTOR_ENTRIES) {
                rdbCheckError("Invalid AA repl vector entry count %u", (unsigned)cnt);
                goto err;
            }
            for (uint32_t i = 0; i < cnt; i++) {
                char vb[10];
                if (rioRead(rdb, vb, sizeof(vb)) == 0) goto eoferr;
            }
            continue;
        } else if (type == RDB_OPCODE_SLOT_IMPORT) {
            robj *job_name;
            if ((job_name = rdbLoadStringObject(rdb)) == NULL) goto eoferr;
            if (sdslen(objectGetVal(job_name)) != CLUSTER_NAMELEN) {
                rdbCheckError("Invalid slot import job name length in RDB");
                decrRefCount(job_name);
                goto err;
            }
            decrRefCount(job_name);
            uint64_t num_slot_ranges;
            if ((num_slot_ranges = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            for (uint64_t i = 0; i < num_slot_ranges; i++) {
                uint64_t start_slot, end_slot;
                if ((start_slot = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
                if ((end_slot = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
                if (start_slot >= CLUSTER_SLOTS || end_slot >= CLUSTER_SLOTS || start_slot > end_slot) {
                    rdbCheckError("Invalid slot import range in RDB: start=%llu end=%llu",
                                  (unsigned long long)start_slot, (unsigned long long)end_slot);
                    goto err;
                }
            }
            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_AUX) {
            /* AUX: generic string-string fields. Use to add state to RDB
             * which is backward compatible. Implementations of RDB loading
             * are required to skip AUX fields they don't understand.
             *
             * An AUX field is composed of two strings: key and value. */
            robj *auxkey, *auxval;
            rdbstate.doing = RDB_CHECK_DOING_READ_AUX;
            if ((auxkey = rdbLoadStringObject(rdb)) == NULL) goto eoferr;
            if ((auxval = rdbLoadStringObject(rdb)) == NULL) {
                decrRefCount(auxkey);
                goto eoferr;
            }
            if (!strcasecmp(objectGetVal(auxkey), "lua")) {
                /* In older version before 7.0, we may save lua scripts in a replication RDB. */
                rdbstate.lua_scripts++;
            }
            rdbCheckInfo("AUX FIELD %s = '%s'", (char *)objectGetVal(auxkey), (char *)objectGetVal(auxval));
            decrRefCount(auxkey);
            decrRefCount(auxval);
            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_MODULE_AUX) {
            /* AUX: Auxiliary data for modules. */
            uint64_t moduleid, when_opcode, when;
            rdbstate.doing = RDB_CHECK_DOING_READ_MODULE_AUX;
            if ((moduleid = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            if ((when_opcode = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            if ((when = rdbLoadLen(rdb, NULL)) == RDB_LENERR) goto eoferr;
            if (when_opcode != RDB_MODULE_OPCODE_UINT) {
                rdbCheckError("bad when_opcode");
                goto err;
            }

            char name[10];
            moduleTypeNameByID(name, moduleid);
            rdbCheckInfo("MODULE AUX for: %s", name);

            robj *o = rdbLoadCheckModuleValue(rdb, name);
            decrRefCount(o);
            continue; /* Read type again. */
        } else if (type == RDB_OPCODE_FUNCTION_PRE_GA) {
            rdbCheckError("Pre-release function format not supported %d", rdbver);
            goto err;
        } else if (type == RDB_OPCODE_FUNCTION2) {
            sds err = NULL;
            rdbstate.doing = RDB_CHECK_DOING_READ_FUNCTIONS;
            if (rdbFunctionLoad(rdb, rdbver, NULL, 0, 0, &err) != C_OK) {
                rdbCheckError("Failed loading library, %s", err);
                sdsfree(err);
                goto err;
            }
            rdbstate.functions_num++;
            continue;
        } else if (type == RDB_OPCODE_UPDATE && rdbver >= 81) {
            /* Inline replication command saved during a forkless sync. Parse it
             * the same way rdbLoad does and skip it. */
            robj **argv = NULL;
            int argc = 0;
            rdbstate.doing = RDB_CHECK_DOING_READ_INLINE_COMMAND;
            respParseResult pr = parseRespCommandFromReader(rdbRioReader, rdbRioReadLine, rdb, &argc, &argv);
            if (pr == RESP_PARSE_EOF) goto eoferr;
            if (pr == RESP_PARSE_OOM) {
                rdbCheckError("Out of memory reading inline replication command in RDB");
                goto err;
            }
            if (pr != RESP_PARSE_OK) {
                rdbCheckError("Malformed inline replication command in RDB");
                goto err;
            }
            for (int j = 0; j < argc; j++) decrRefCount(argv[j]);
            zfree(argv);
            continue; /* Read type again. */
        } else if (rdbIsForeignVersion(rdbver) &&
                   type >= RDB_FOREIGN_TYPE_MIN &&
                   type <= RDB_FOREIGN_TYPE_MAX) {
            rdbCheckError("Unknown object type %d in RDB file with foreign version %d", type, rdbver);
            goto err;
        } else if (!rdbIsObjectType(type)) {
            if (rdbver > RDB_VERSION_AA) {
                rdbCheckError("Unknown object type %d in RDB file with future version %d", type, rdbver);
            } else {
                rdbCheckError("Invalid object type: %d", type);
            }
            goto err;
        } else {
            rdbstate.key_type = type;
        }

        /* Read key */
        rdbstate.doing = RDB_CHECK_DOING_READ_KEY;
        if ((key = rdbLoadStringObject(rdb)) == NULL) goto eoferr;
        rdbstate.key = key;
        rdbstate.keys++;
        /* Read value */
        rdbstate.doing = RDB_CHECK_DOING_READ_OBJECT_VALUE;
        int error = 0;
        val = rdbLoadObject(type, rdb, objectGetVal(key), selected_dbid, &error, RDBFLAGS_NONE, 0);
        /* Match the server when loading legacy empty containers. */
        if (val == NULL && error != RDB_LOAD_ERR_EMPTY_KEY) goto eoferr;
        if (val && rdbCheckStats) computeDatasetProfile(selected_dbid, key, val, expiretime);
        /* Check if the key already expired. */
        if (expiretime != -1 && expiretime < now) rdbstate.already_expired++;
        if (expiretime != -1) rdbstate.expires++;
        rdbstate.key = NULL;
        decrRefCount(key);
        if (val) decrRefCount(val);
        rdbstate.key_type = -1;
        expiretime = -1;
    }
    /* Consume the checksum trailer for every RDB version that has one. Whether
     * it is validated is controlled separately by the checksum policy. */
    if (rdbver >= 5) {
        uint64_t cksum, expected = rdb->cksum;

        rdbstate.doing = RDB_CHECK_DOING_CHECK_SUM;
        if (rioRead(rdb, &cksum, 8) == 0) goto eoferr;
        if (rdb->flags & RIO_FLAG_STREAMING_COMPRESSION) {
            rdbCheckInfo("Logical RDB CRC64 skipped for streaming-compressed input.");
        } else if (server.rdb_checksum) {
            memrev64ifbe(&cksum);
            if (rdb->flags & RIO_FLAG_SKIP_RDB_CHECKSUM) {
                rdbCheckInfo("RDB file was saved with checksum disabled: skipped checksum for this transfer.");
            } else if (cksum == 0 && !rdbCheckRequireChecksum) {
                rdbCheckInfo("RDB file was saved with checksum disabled: no check performed.");
            } else if (cksum != expected) {
                rdbCheckError("RDB CRC error");
                goto err;
            } else {
                rdbCheckInfo("Checksum OK");
            }
        }
    }

    if (stream_reader_initialized && streamReaderFinish(&stream_reader) == C_ERR) {
        rdbCheckError("Compressed RDB stream did not end cleanly");
        goto err;
    }

    if (stream_reader_initialized) rdbFreeStreamReader(&file_rdb, &stream_reader);
    if (closefile) fclose(fp);
    stopLoading(1);
    return 0;

eoferr: /* unexpected end of file is handled here with a fatal exit */
    if (rdbstate.error_set) {
        rdbCheckError(rdbstate.error);
    } else if (rdbRioHasInternalStreamReaderError(rdb)) {
        rdbCheckError("Internal error decoding compressed RDB stream");
    } else if (rdbRioHasCorruptCompressedInput(rdb)) {
        rdbCheckError("Corrupt compressed RDB stream");
    } else {
        rdbCheckError("Unexpected EOF reading RDB file");
    }
err:
    if (stream_reader_initialized) rdbFreeStreamReader(&file_rdb, &stream_reader);
    if (closefile) fclose(fp);
    stopLoading(0);
    return 1;
}

void parseCheckRdbOptions(int argc, char **argv, FILE *fp) {
    int i = 1;
    int lastarg;

    if (argc < 2 && fp == NULL) {
        goto checkRdbUsage;
    }

    rdbstate.format = OUTPUT_FORMAT_TABLE;

    for (i = 2; i < argc; i++) {
        lastarg = (i == (argc - 1));
        if (!strcmp(argv[1], "-v") || !strcmp(argv[1], "--version")) {
            sds version = getVersion();
            printf("valkey-check-rdb %s\n", version);
            sdsfree(version);
            exit(0);
        } else if (!strcmp(argv[i], "--stats")) {
            rdbCheckStats = 1;
        } else if (!strcmp(argv[i], "--output")) {
            if (lastarg) goto checkRdbUsage;
            rdbstate.stats_output = zstrdup(argv[i + 1]);
            rdbCheckOutput = 1;
            i++;
        } else if (!strcmp(argv[i], "--format")) {
            if (lastarg) goto checkRdbUsage;
            char *format = argv[i + 1];
            if (!strcmp(format, "table")) {
                rdbstate.format = OUTPUT_FORMAT_TABLE;
            } else if (!strcmp(format, "csv")) {
                rdbstate.format = OUTPUT_FORMAT_CSV;
            } else if (!strcmp(format, "info")) {
                rdbstate.format = OUTPUT_FORMAT_INFO;
            } else {
                goto checkRdbUsage;
            }
            i++;
        } else {
            goto checkRdbUsage;
        }
    }

    return;

checkRdbUsage:
    fprintf(stderr, "Usage: %s <rdb-file-name> [--format table|info|csv] [--stats] [--output <file>]\n", argv[0]);
    exit(1);
}

/* RDB check main: called form server.c when the server is executed with the
 * valkey-check-rdb alias, on during RDB loading errors.
 *
 * The function works in two ways: can be called with argc/argv as a
 * standalone executable, or called with a non NULL 'fp' argument if we
 * already have an open file to check. This happens when the function
 * is used to check an RDB preamble inside an AOF file.
 *
 * When called with fp = NULL, the function never returns, but exits with the
 * status code according to success (RDB is sane) or error (RDB is corrupted).
 * Otherwise, if called with a non NULL fp, the function returns C_OK or
 * C_ERR depending on the success or failure. */
int redis_check_rdb_main(int argc, char **argv, FILE *fp) {
    parseCheckRdbOptions(argc, argv, fp);

    struct timeval tv;

    gettimeofday(&tv, NULL);
    init_genrand64(((long long)tv.tv_sec * 1000000 + tv.tv_usec) ^ getpid());

    rdbstate.key_type = -1;
    rdbstate.stats = initRdbStats(OBJ_TYPE_MAX);
    rdbstate.stats_num = OBJ_TYPE_MAX;
    rdbstate.databases = 0;
    rdbstate.functions_num = 0;
    rdbstate.lua_scripts = 0;

    /* In order to call the loading functions we need to create the shared
     * integer objects, however since this function may be called from
     * an already initialized server instance, check if we really need to. */
    if (shared.integers[0] == NULL) createSharedObjects();
    server.loading_process_events_interval_bytes = 0;
    rdbCheckMode = 1;
    rdbCheckInfo("Checking RDB file %s", argv[1]);
    rdbCheckSetupSignals();
    int retval = redis_check_rdb(argv[1], fp);
    rdbCheckInfo("Check RDB returned error code %d (0 means success)", retval);
    if (retval == 0) {
        if (rdbIsForeignVersion(rdbstate.rdbver) || rdbstate.rdbver > RDB_VERSION_AA) {
            rdbCheckInfo("\\o/ RDB looks OK, but loading requires config 'rdb-version-check relaxed'");
        } else {
            rdbCheckInfo("\\o/ RDB looks OK! \\o/");
        }
        rdbShowGenericInfo();
    }
    if (fp) return (retval == 0) ? C_OK : C_ERR;
    freeRdbProfile(rdbstate.stats, rdbstate.stats_num);
    exit(retval);
}
