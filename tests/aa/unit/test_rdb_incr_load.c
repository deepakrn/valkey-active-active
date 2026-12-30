/* Unit test for incremental cooperative AA RDB merge loader (libvalkey.a). */
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "rdb.h"
#include "aa.h"
#include "aa_lineage.h"
#include "crc64.h"
#include "module.h"

static void put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static int write_temp_rdb(const void *buf, size_t len) {
    char tmpl[] = "/tmp/test-incr-rdb-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    unlink(tmpl);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, (const char *)buf + off, len - off);
        assert(n > 0);
        off += (size_t)n;
    }
    return fd;
}

static sds build_rdb82(int with_meta, const char *key, const char *val, uint64_t hlc, uint16_t reg, int corrupt_crc) {
    sds out = sdsnewlen("VALKEY082", 9);
    uint8_t sel[2] = {RDB_OPCODE_SELECTDB, 0};
    out = sdscatlen(out, sel, 2);
    if (with_meta) {
        uint8_t hdr[3] = {RDB_OPCODE_AA_KEY_META, 1, 12};
        uint8_t km[12];
        put_le64(km, hlc);
        put_le16(km + 8, reg);
        put_le16(km + 10, 0);
        out = sdscatlen(out, hdr, 3);
        out = sdscatlen(out, km, 12);
    }
    uint8_t kv_type = RDB_TYPE_STRING;
    out = sdscatlen(out, &kv_type, 1);
    uint8_t kl = (uint8_t)strlen(key);
    out = sdscatlen(out, &kl, 1);
    out = sdscatlen(out, key, kl);
    uint8_t vl = (uint8_t)strlen(val);
    out = sdscatlen(out, &vl, 1);
    out = sdscatlen(out, val, vl);
    uint8_t eof = RDB_OPCODE_EOF;
    out = sdscatlen(out, &eof, 1);
    uint64_t cksum = crc64(0, (const unsigned char *)out, sdslen(out));
    if (corrupt_crc) cksum ^= 1ULL;
    uint8_t cb[8];
    put_le64(cb, cksum);
    out = sdscatlen(out, cb, 8);
    return out;
}

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.notify_keyspace_events = 0;
    server.rdb_version_check = RDB_VERSION_CHECK_STRICT;
    server.rdb_checksum = 1;
    moduleInitModulesSystem();
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    server.dbnum = 1;
    server.db = zcalloc(sizeof(serverDb *));
    aaInitServer();
    assert(aaShardIdFromStr("11111111-1111-4111-8111-111111111111", 36, &server.aa_shard_id) == C_OK);
    serverDb *db = createDatabaseInArrayIfNeeded(server.db, 0);
    if (!db->tombstones) aaInitDb(db);

    char err[256];

    /* 1. Valid incremental load succeeds and preserves AA key meta + CRC64. */
    sds ok_rdb = build_rdb82(1, "ik1", "v1", 777, 2, 0);
    int fd = write_temp_rdb(ok_rdb, sdslen(ok_rdb));
    rdbIncrLoadState *s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL);
    int rc, was_key = 0, seen_keys = 0;
    while ((rc = rdbLoadSingleEntryAA(s, &was_key)) == RDB_INCR_MORE) {
        seen_keys += was_key;
    }
    assert(rc == RDB_INCR_EOF && seen_keys == 1 && s->keys_processed == 1);
    assert(s->is_valkey_magic == true);
    assert(s->opcodes_processed == 2); /* SELECTDB + AA_KEY_META */
    assert(rdbFinishIncrLoadAA(s, err, sizeof(err)) == C_OK);
    rdbFreeIncrLoadAA(s);
    sdsfree(ok_rdb);
    sds k1 = sdsnew("ik1");
    robj *o = dbFind(db, k1);
    assert(o != NULL && strcmp((char *)objectGetVal(o), "v1") == 0);
    assert(aaGetKeyMeta(o)->hlc == 777 && aaGetKeyMeta(o)->deployment_id == 2);
    sdsfree(k1);

    /* 2. Corrupt trailing CRC64 fails rdbFinishIncrLoadAA. */
    sds bad_crc = build_rdb82(1, "ik2", "v2", 888, 2, 1);
    fd = write_temp_rdb(bad_crc, sdslen(bad_crc));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL);
    while ((rc = rdbLoadSingleEntryAA(s, &was_key)) == RDB_INCR_MORE) {
    }
    assert(rc == RDB_INCR_EOF);
    assert(rdbFinishIncrLoadAA(s, err, sizeof(err)) == C_ERR);
    assert(strstr(err, "CRC64 mismatch") != NULL);
    rdbFreeIncrLoadAA(s);
    sdsfree(bad_crc);

    /* 3. Missing keymeta fails closed inside rdbLoadSingleEntryAA. */
    sds no_meta = build_rdb82(0, "ik3", "v3", 0, 0, 0);
    fd = write_temp_rdb(no_meta, sdslen(no_meta));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL);
    while ((rc = rdbLoadSingleEntryAA(s, &was_key)) == RDB_INCR_MORE) {
    }
    assert(rc == RDB_INCR_ERR);
    rdbFreeIncrLoadAA(s);
    sdsfree(no_meta);

    /* 4. Invalid magic rejected by rdbInitIncrLoadAA. */
    fd = write_temp_rdb("BADMAGIC!", 9);
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s == NULL);

    /* 5. FUNCTION_PRE_GA returns RDB_INCR_ERR without exiting when allow_exit=0. */
    sds pre_ga = sdsnewlen("VALKEY082", 9);
    uint8_t pga = RDB_OPCODE_FUNCTION_PRE_GA;
    pre_ga = sdscatlen(pre_ga, &pga, 1);
    fd = write_temp_rdb(pre_ga, sdslen(pre_ga));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL);
    assert(rdbLoadSingleEntryAA(s, &was_key) == RDB_INCR_ERR);
    rdbFreeIncrLoadAA(s);
    sdsfree(pre_ga);

    /* 6. Out-of-range SELECTDB returns RDB_INCR_ERR without exiting when allow_exit=0. */
    sds bad_db = sdsnewlen("VALKEY082", 9);
    uint8_t sdb[2] = {RDB_OPCODE_SELECTDB, 99};
    bad_db = sdscatlen(bad_db, sdb, 2);
    fd = write_temp_rdb(bad_db, sdslen(bad_db));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_NONE, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL);
    assert(rdbLoadSingleEntryAA(s, &was_key) == RDB_INCR_ERR);
    rdbFreeIncrLoadAA(s);
    sdsfree(bad_db);

    /* 7. Pre-verify CRC64 pass: corrupt destructive RDB keeps existing DB unwiped and unfenced;
     * valid pre-verify restores non-zero post_hdr_cksum and completes cleanly. */
    sds bad_destr = build_rdb82(1, "ik7_bad", "v7", 999, 2, 1);
    fd = write_temp_rdb(bad_destr, sdslen(bad_destr));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_AA_MERGE | RDBFLAGS_AA_PREVERIFY_CRC | RDBFLAGS_EMPTY_DATA,
                          1, 0, NULL, err, sizeof(err));
    assert(s != NULL && s->verify_pending == 1 && s->post_hdr_cksum != 0);
    assert(rdbVerifyStepAA(s, 1024 * 1024, err, sizeof(err)) == RDB_INCR_ERR);
    assert(strstr(err, "CRC64 mismatch") != NULL);
    rdbFreeIncrLoadAA(s);
    sdsfree(bad_destr);
    k1 = sdsnew("ik1");
    assert(dbFind(db, k1) != NULL);
    sdsfree(k1);
    assert(server.aa_zombie_fenced == 0);

    sds good_pre = build_rdb82(1, "ik7_ok", "v7_ok", 1000, 2, 0);
    fd = write_temp_rdb(good_pre, sdslen(good_pre));
    s = rdbInitIncrLoadAA(fd, RDBFLAGS_AA_MERGE | RDBFLAGS_AA_PREVERIFY_CRC, 0, 0, NULL, err, sizeof(err));
    assert(s != NULL && s->verify_pending == 1 && s->post_hdr_cksum != 0);
    assert(rdbVerifyStepAA(s, 1024 * 1024, err, sizeof(err)) == RDB_INCR_EOF);
    assert(s->verify_pending == 0 && s->rdb.cksum == s->post_hdr_cksum);
    while ((rc = rdbLoadSingleEntryAA(s, &was_key)) == RDB_INCR_MORE) {
    }
    assert(rc == RDB_INCR_EOF);
    assert(rdbFinishIncrLoadAA(s, err, sizeof(err)) == C_OK);
    rdbFreeIncrLoadAA(s);
    sdsfree(good_pre);
    sds k7 = sdsnew("ik7_ok");
    assert(dbFind(db, k7) != NULL);
    sdsfree(k7);

    aaFreeServerState();
    printf("PASS test_rdb_incr_load (7/7)\n");
    return 0;
}
