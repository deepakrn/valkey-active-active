/* Unit test verifying RDB AUX field "repl-stream-db" restores rsi->repl_stream_db. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "rdb.h"
#include "crc64.h"
#include "module.h"

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static sds append_rdb_str(sds out, const char *str) {
    size_t len = strlen(str);
    assert(len < 64);
    uint8_t l = (uint8_t)len;
    out = sdscatlen(out, &l, 1);
    return sdscatlen(out, str, len);
}

static sds build_rdb81_with_repl_stream_db(const char *db_str) {
    sds out = sdsnewlen("VALKEY081", 9);

    uint8_t aux = RDB_OPCODE_AUX;
    out = sdscatlen(out, &aux, 1);
    out = append_rdb_str(out, "repl-stream-db");
    out = append_rdb_str(out, db_str);

    uint8_t sel[2] = {RDB_OPCODE_SELECTDB, 2};
    out = sdscatlen(out, sel, 2);

    uint8_t kv_type = RDB_TYPE_STRING;
    out = sdscatlen(out, &kv_type, 1);
    out = append_rdb_str(out, "aux:k");
    out = append_rdb_str(out, "aux:v");

    uint8_t eof = RDB_OPCODE_EOF;
    out = sdscatlen(out, &eof, 1);
    uint64_t cksum = crc64(0, (const unsigned char *)out, sdslen(out));
    uint8_t cb[8];
    put_le64(cb, cksum);
    return sdscatlen(out, cb, 8);
}

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.notify_keyspace_events = 0;
    server.rdb_checksum = 1;
    server.rdb_version_check = RDB_VERSION_CHECK_STRICT;
    moduleInitModulesSystem();

    server.dbnum = 4;
    server.db = zcalloc(sizeof(serverDb *) * server.dbnum);
    for (int i = 0; i < server.dbnum; i++) {
        serverDb *db = createDatabaseInArrayIfNeeded(server.db, i);
        assert(db != NULL);
    }

    sds rdb_buf = build_rdb81_with_repl_stream_db("2");
    char tmpl[] = "/tmp/test_rdb_repl_stream_db_XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    assert(write(fd, rdb_buf, sdslen(rdb_buf)) == (ssize_t)sdslen(rdb_buf));
    FILE *fp = fdopen(fd, "rb");
    assert(fp != NULL);
    fseek(fp, 0, SEEK_SET);
    rio r;
    rioInitWithFile(&r, fp);
    rdbSaveInfo rsi;
    memset(&rsi, 0, sizeof(rsi));
    rsi.repl_stream_db = -1;

    int rc = rdbLoadRio(&r, RDBFLAGS_NONE, &rsi, tmpl);
    fclose(fp);
    unlink(tmpl);
    assert(rc == RDB_OK);
    if (rsi.repl_stream_db != 2) {
        fprintf(stderr, "FAIL: expected rsi.repl_stream_db=2, got %d\n", rsi.repl_stream_db);
        sdsfree(rdb_buf);
        return 1;
    }

    sds k = sdsnew("aux:k");
    robj *o = dbFind(server.db[2], k);
    assert(o != NULL && strcmp((char *)objectGetVal(o), "aux:v") == 0);
    sdsfree(k);
    sdsfree(rdb_buf);

    printf("PASS test_rdb_repl_stream_db (1/1)\n");
    return 0;
}
