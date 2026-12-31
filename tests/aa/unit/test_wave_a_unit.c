/* Standalone C unit test for AA reset expiry cleanup, ack-ver 2, selective flush, RDB 236 v4, and writer GC. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "rdb.h"
#include "crc64.h"
#include "cluster.h"
#include "module.h"

static void put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static int g_fake_tomb_survive = 0;
static int fake_on_tombstone_apply(serverDb *db, const char *key, size_t key_len,
                                   uint64_t delete_hlc, uint16_t deployment_id) {
    UNUSED(db); UNUSED(key); UNUSED(key_len); UNUSED(delete_hlc); UNUSED(deployment_id);
    return g_fake_tomb_survive;
}

static int g_last_merge_expire_arg = -999;
static int fake_on_fullsync_merge(serverDb *db, const char *key, size_t key_len,
                                  struct serverObject *val, const aaKeyMeta *meta,
                                  long long expire_ms) {
    g_last_merge_expire_arg = (int)expire_ms;
    val->type = OBJ_STRING; /* restore before caller calls decrRefCount(val) */
    robj *dup = dupStringObject(val);
    aaStampKeyMeta(dup, meta->hlc, meta->deployment_id, meta->flags);
    robj *kobj = createStringObject(key, key_len);
    dbAdd(db, kobj, &dup);
    if (expire_ms != -1) setExpire(NULL, db, kobj, expire_ms);
    decrRefCount(kobj);
    return C_OK;
}

static robj *find_key(serverDb *db, const char *key) {
    sds s = sdsnew(key);
    robj *o = dbFind(db, s);
    sdsfree(s);
    return o;
}

static robj *add_str_key_meta(serverDb *db, const char *key, const char *val,
                              uint64_t hlc, uint16_t dep, uint16_t flags) {
    robj *v = createStringObject(val, strlen(val));
    robj *kobj = createStringObject(key, strlen(key));
    dbAdd(db, kobj, &v);
    decrRefCount(kobj);
    robj *stored = find_key(db, key);
    assert(stored != NULL);
    aaStampKeyMeta(stored, hlc, dep, flags);
    return stored;
}

static void free_test_dbs(void) {
    if (!server.db) return;
    for (int i = 0; i < server.dbnum; i++) {
        if (!server.db[i]) continue;
        if (server.db[i]->keys) kvstoreRelease(server.db[i]->keys);
        if (server.db[i]->expires) kvstoreRelease(server.db[i]->expires);
        if (server.db[i]->keys_with_volatile_items) kvstoreRelease(server.db[i]->keys_with_volatile_items);
        if (server.db[i]->blocking_keys) dictRelease(server.db[i]->blocking_keys);
        if (server.db[i]->blocking_keys_unblock_on_nokey) dictRelease(server.db[i]->blocking_keys_unblock_on_nokey);
        if (server.db[i]->ready_keys) dictRelease(server.db[i]->ready_keys);
        if (server.db[i]->watched_keys) dictRelease(server.db[i]->watched_keys);
        if (server.db[i]->uncommitted_keys) hashtableRelease(server.db[i]->uncommitted_keys);
        aaFreeDb(server.db[i]);
        zfree(server.db[i]);
    }
    zfree(server.db);
    server.db = NULL;
    if (server.created_db_ids) {
        zfree(server.created_db_ids);
        server.created_db_ids = NULL;
    }
    server.created_db_count = 0;
    server.created_db_capacity = 0;
}

static void reset_test_server(const char *lineage_path, int cluster_enabled) {
    if (server.aa_known_peers || server.aa_retired_writers || server.aa_v_repl ||
        server.aa_origin_backlogs || server.aa_peer_links || server.aa_outbound_peers) {
        aaFreeServerState();
    }
    free_test_dbs();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.notify_keyspace_events = 0;
    server.cluster_enabled = cluster_enabled;
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_lineage_filename = (char *)lineage_path;
    server.aa_max_retired_writers = AA_MAX_RETIRED_WRITERS_DEFAULT;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    server.aof_state = AOF_OFF;
    server.rdb_checksum = 1;
    server.skip_checksum_validation = 0;
    server.dbnum = 4;
    server.db = zcalloc(sizeof(serverDb *) * (size_t)server.dbnum);
    for (int i = 0; i < server.dbnum; i++) {
        serverDb *db = createDatabaseInArrayIfNeeded(server.db, i);
        assert(db != NULL);
        if (!db->tombstones) aaInitDb(db);
    }
    memset(server.replid, 'a', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
    aaInitServer();
    if (cluster_enabled) {
        static const char csid[] = "1111111111111111111111111111111111111111";
        assert(aaShardIdFromStr(csid, 40, &server.aa_shard_id) == C_OK);
    } else {
        static const char uuid[] = "11111111-1111-4111-8111-111111111111";
        assert(aaShardIdFromStr(uuid, 36, &server.aa_shard_id) == C_OK);
    }
    server.aa_failover_epoch = 0;
    server.aa_prev_failover_epoch = 0;
    server.aa_global_hlc_flush = 0;
    server.aa_global_flush_deployment = 0;
    server.aa_clock.last_hlc = 5000;
}

static sds build_rdb82_with_236_v4(uint64_t global_hlc_flush,
                                   uint16_t global_flush_dep,
                                   uint32_t rw_cnt,
                                   int corrupt_crc) {
    sds out = sdsnewlen("VALKEY082", 9);
    uint8_t op = RDB_OPCODE_AA_ORIGIN_LINEAGE;
    out = sdscatlen(out, &op, 1);

    uint8_t hdr[AA_LINEAGE_RDB_V4_HDR_BYTES];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = AA_LINEAGE_RDB_VER;
    put_le16(hdr + 1, 1);
    hdr[3] = server.aa_shard_id.kind;
    memcpy(hdr + 4, server.aa_shard_id.raw, AA_SHARD_ID_RAW_BYTES);
    hdr[3 + AA_SHARD_ID_WIRE_BYTES] = server.cluster_enabled ? AA_EPOCH_MODE_CLUSTER : AA_EPOCH_MODE_STANDALONE;
    put_le64(hdr + 25, 0);
    memset(hdr + 41, 'a', 40);
    memset(hdr + 81, '0', 40);
    put_le64(hdr + 137, global_hlc_flush);
    put_le16(hdr + 145, global_flush_dep);
    hdr[147] = 0; /* hist_cnt */
    out = sdscatlen(out, hdr, sizeof(hdr));

    uint8_t z4[4] = {0, 0, 0, 0};
    out = sdscatlen(out, z4, 4); /* peer_cnt */
    out = sdscatlen(out, z4, 4); /* vrepl_cnt */
    uint8_t rc[4];
    put_le32(rc, rw_cnt);
    out = sdscatlen(out, rc, 4);
    for (uint32_t i = 0; i < rw_cnt; i++) {
        uint8_t rb[AA_LINEAGE_RDB_RETIRED_WRITER_BYTES];
        memset(rb, 0, sizeof(rb));
        put_le16(rb, 2);
        put_le64(rb + 2, 1);
        put_le64(rb + 10, (uint64_t)i + 1);
        put_le64(rb + 18, 100);
        rb[26] = 0;
        out = sdscatlen(out, rb, sizeof(rb));
    }
    uint8_t hf = 0, sk = 0;
    out = sdscatlen(out, &hf, 1);
    out = sdscatlen(out, &sk, 1);
    uint8_t eof = RDB_OPCODE_EOF;
    out = sdscatlen(out, &eof, 1);
    uint64_t ck = crc64(0, (const unsigned char *)out, sdslen(out));
    if (corrupt_crc) ck ^= 0xDEADBEEFULL;
    uint8_t ck_be[8];
    memcpy(ck_be, &ck, 8);
    memrev64ifbe(ck_be);
    out = sdscatlen(out, ck_be, 8);
    return out;
}

static int write_temp_rdb(const char *dir, const char *name, const void *buf, size_t len, char *out_path, size_t cap) {
    snprintf(out_path, cap, "%s/%s", dir, name);
    int fd = open(out_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    assert(write(fd, buf, len) == (ssize_t)len);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    return fd;
}

static void test_d1b_deferred_global_flush_and_rollback(const char *tmpdir) {
    char lin[256], path[256];
    snprintf(lin, sizeof(lin), "%s/d1b-lineage.conf", tmpdir);
    reset_test_server(lin, 0);

    /* Seed a live key in DB 0 and DB 1. */
    add_str_key_meta(server.db[0], "k0", "alive0", 500, 1, 0);
    add_str_key_meta(server.db[1], "k1", "alive1", 500, 1, 0);

    /* 1. Corrupt CRC64 incremental FULLSYNC_AA carrying global_hlc_flush=UINT64_MAX must wipe 0 keys. */
    sds bad_rdb = build_rdb82_with_236_v4(UINT64_MAX, 1, 0, 1);
    int fd = write_temp_rdb(tmpdir, "bad_gf.rdb", bad_rdb, sdslen(bad_rdb), path, sizeof(path));
    char errbuf[128] = {0};
    rdbIncrLoadState *s = rdbInitIncrLoadAA(fd, 0, 0, 0, NULL, errbuf, sizeof(errbuf));
    assert(s != NULL);
    int rc;
    do {
        int wk = 0;
        rc = rdbLoadSingleEntryAA(s, &wk);
    } while (rc == RDB_INCR_MORE);
    assert(rc == RDB_INCR_EOF);
    assert(rdbFinishIncrLoadAA(s, errbuf, sizeof(errbuf)) == C_ERR);
    rdbFreeIncrLoadAA(s);
    assert(server.aa_global_hlc_flush == 0);
    assert(find_key(server.db[0], "k0") != NULL);
    assert(find_key(server.db[1], "k1") != NULL);
    sdsfree(bad_rdb);
    unlink(path);

    /* 2. Subsequent healthy incremental FULLSYNC_AA without global flush must NOT inherit staged flush. */
    sds zero_rdb = build_rdb82_with_236_v4(0, 0, 0, 0);
    fd = write_temp_rdb(tmpdir, "zero_gf.rdb", zero_rdb, sdslen(zero_rdb), path, sizeof(path));
    s = rdbInitIncrLoadAA(fd, 0, 0, 0, NULL, errbuf, sizeof(errbuf));
    assert(s != NULL);
    do {
        int wk = 0;
        rc = rdbLoadSingleEntryAA(s, &wk);
    } while (rc == RDB_INCR_MORE);
    assert(rc == RDB_INCR_EOF);
    assert(rdbFinishIncrLoadAA(s, errbuf, sizeof(errbuf)) == C_OK);
    rdbFreeIncrLoadAA(s);
    assert(server.aa_global_hlc_flush == 0);
    assert(find_key(server.db[0], "k0") != NULL);
    assert(find_key(server.db[1], "k1") != NULL);
    sdsfree(zero_rdb);
    unlink(path);

    /* 3. Valid incremental FULLSYNC_AA with global_hlc_flush=600 preserves DB0=700, advances DB1..3 to 600, purges <=600. */
    server.db[0]->aa_hlc_flush = 700;
    server.db[0]->aa_flush_deployment = 1;
    add_str_key_meta(server.db[1], "k1_new", "new1", 800, 1, 0);
    sds gf_rdb = build_rdb82_with_236_v4(600, 1, 0, 0);
    fd = write_temp_rdb(tmpdir, "ok_gf.rdb", gf_rdb, sdslen(gf_rdb), path, sizeof(path));
    s = rdbInitIncrLoadAA(fd, 0, 0, 0, NULL, errbuf, sizeof(errbuf));
    assert(s != NULL);
    do {
        int wk = 0;
        rc = rdbLoadSingleEntryAA(s, &wk);
    } while (rc == RDB_INCR_MORE);
    assert(rc == RDB_INCR_EOF);
    assert(rdbFinishIncrLoadAA(s, errbuf, sizeof(errbuf)) == C_OK);
    rdbFreeIncrLoadAA(s);
    assert(server.aa_global_hlc_flush == 600 && server.aa_global_flush_deployment == 1);
    assert(server.db[0]->aa_hlc_flush == 700);
    assert(server.db[1]->aa_hlc_flush == 600);
    assert(find_key(server.db[1], "k1") == NULL);
    assert(find_key(server.db[1], "k1_new") != NULL);
    sdsfree(gf_rdb);
    unlink(path);

    /* 4. Standalone rdbLoadRio (non-replication restart): corrupt CRC64 must not commit global_hlc_flush. */
    server.aa_global_hlc_flush = 0;
    server.aa_global_flush_deployment = 0;
    sds bad_restart_rdb = build_rdb82_with_236_v4(UINT64_MAX, 1, 0, 1);
    fd = write_temp_rdb(tmpdir, "bad_restart_gf.rdb", bad_restart_rdb, sdslen(bad_restart_rdb), path, sizeof(path));
    close(fd);
    rdbSaveInfo rsi = RDB_SAVE_INFO_INIT;
    rio br;
    rioInitWithBuffer(&br, bad_restart_rdb);
    assert(rdbLoadRio(&br, RDBFLAGS_REPLICATION | RDBFLAGS_KEEP_CACHE, &rsi, NULL) == RDB_FAILED);
    assert(server.aa_global_hlc_flush == 0 && server.aa_global_flush_deployment == 0);
    sdsfree(bad_restart_rdb);
    unlink(path);

    /* 5. Standalone rdbLoad (non-replication restart) commits global_hlc_flush after CRC64. */
    sds restart_rdb = build_rdb82_with_236_v4(950, 1, 0, 0);
    fd = write_temp_rdb(tmpdir, "restart_gf.rdb", restart_rdb, sdslen(restart_rdb), path, sizeof(path));
    close(fd);
    assert(rdbLoad(path, &rsi, RDBFLAGS_KEEP_CACHE) == RDB_OK);
    assert(server.aa_global_hlc_flush == 950 && server.aa_global_flush_deployment == 1);
    sdsfree(restart_rdb);
    unlink(path);
    unlink(lin);
    printf("  PASS T-D1b-1 deferred_global_flush_and_rollback\n");
}

static void test_d3_d4_ttl_meta_and_slot_flush(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/d3d4-lineage.conf", tmpdir);
    reset_test_server(lin, 0);

    /* D4 standalone aaPurgeSupersededInSlots purges stale keys, tombstones, and ttl_meta only. */
    add_str_key_meta(server.db[0], "oldk", "old", 100, 1, 0);
    add_str_key_meta(server.db[0], "newk", "new", 300, 1, 0);
    aaTombstoneRecord(server.db[0], "oldt", 4, 150, 1, 0);
    aaTombstoneRecord(server.db[0], "newt", 4, 350, 1, 0);
    aaTtlMetaSet(server.db[0], "oldm", 4, 180, 1, 0);
    aaTtlMetaSet(server.db[0], "newm", 4, 380, 1, 0);

    aaPurgeSupersededInSlots(server.db[0], NULL, 200, 1, 0);
    assert(find_key(server.db[0], "oldk") == NULL && find_key(server.db[0], "newk") != NULL);
    assert(aaTombstoneFind(server.db[0], "oldt", 4, NULL, NULL, NULL) == 0);
    assert(aaTombstoneFind(server.db[0], "newt", 4, NULL, NULL, NULL) == 1);
    assert(aaTtlMetaFind(server.db[0], "oldm", 4, NULL, NULL, NULL) == 0);
    assert(aaTtlMetaFind(server.db[0], "newm", 4, NULL, NULL, NULL) == 1);

    /* aaClearSlotTtlMeta clears only the target slot bucket. */
    aaClearSlotTtlMeta(0);
    assert(aaTtlMetaFind(server.db[0], "newm", 4, NULL, NULL, NULL) == 0);
    unlink(lin);
    printf("  PASS T-D3/D4 ttl_meta_selective_purge\n");
}

static sds build_db_epoch_v2_single_slot(uint32_t slot, uint64_t shlc, uint16_t sreg, uint64_t sepoch) {
    sds out = sdsempty();
    uint8_t ver = 1;
    out = sdscatlen(out, &ver, 1);
    uint8_t bmp[AA_SLOT_BITMAP_BYTES];
    memset(bmp, 0xFF, sizeof(bmp));
    out = sdscatlen(out, bmp, sizeof(bmp));
    uint8_t hdr[22];
    memset(hdr, 0, sizeof(hdr));
    put_le64(hdr, sepoch);
    put_le32(hdr + 18, 1); /* slot_cnt */
    out = sdscatlen(out, hdr, sizeof(hdr));
    uint8_t tup[22];
    put_le32(tup, slot);
    put_le64(tup + 4, shlc);
    put_le16(tup + 12, sreg);
    put_le64(tup + 14, sepoch);
    out = sdscatlen(out, tup, sizeof(tup));
    return out;
}

static void find_key_for_slot_c(int target_slot, const char *prefix, char *out, size_t cap) {
    for (int i = 0; i < 200000; i++) {
        int n = snprintf(out, cap, "%s{%d}", prefix, i);
        if ((int)keyHashSlot(out, n) == target_slot) return;
    }
    assert(0 && "failed to find key for slot");
}

static void test_d3_rdb_load_db_epoch_merge_purge(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/d3-load-epoch.conf", tmpdir);
    reset_test_server(lin, 1);

    char k77_old[64], k77_new[64], t77_old[64], t77_new[64], m77_old[64], m77_new[64], k78_old[64];
    find_key_for_slot_c(77, "oldk", k77_old, sizeof(k77_old));
    find_key_for_slot_c(77, "newk", k77_new, sizeof(k77_new));
    find_key_for_slot_c(77, "oldt", t77_old, sizeof(t77_old));
    find_key_for_slot_c(77, "newt", t77_new, sizeof(t77_new));
    find_key_for_slot_c(77, "oldm", m77_old, sizeof(m77_old));
    find_key_for_slot_c(77, "newm", m77_new, sizeof(m77_new));
    find_key_for_slot_c(78, "keep", k78_old, sizeof(k78_old));

    add_str_key_meta(server.db[0], k77_old, "stale", 100, 1, 0);
    add_str_key_meta(server.db[0], k77_new, "fresh", 300, 1, 0);
    add_str_key_meta(server.db[0], k78_old, "other", 50, 1, 0);
    aaTombstoneRecord(server.db[0], t77_old, strlen(t77_old), 150, 1, 0);
    aaTombstoneRecord(server.db[0], t77_new, strlen(t77_new), 350, 1, 0);
    aaTtlMetaSet(server.db[0], m77_old, strlen(m77_old), 180, 1, 0);
    aaTtlMetaSet(server.db[0], m77_new, strlen(m77_new), 380, 1, 0);

    /* Advancing slot 77 flush fence under RDBFLAGS_AA_MERGE purges <=200 in slot 77 only. */
    sds buf = build_db_epoch_v2_single_slot(77, 200, 1, 5);
    rio r;
    rioInitWithBuffer(&r, buf);
    assert(aaRdbLoadDbEpoch(&r, server.db[0], RDBFLAGS_AA_MERGE, 1) == C_OK);
    sdsfree(buf);
    assert(find_key(server.db[0], k77_old) == NULL);
    assert(find_key(server.db[0], k77_new) != NULL);
    assert(find_key(server.db[0], k78_old) != NULL);
    assert(aaTombstoneFind(server.db[0], t77_old, strlen(t77_old), NULL, NULL, NULL) == 0);
    assert(aaTombstoneFind(server.db[0], t77_new, strlen(t77_new), NULL, NULL, NULL) == 1);
    assert(aaTtlMetaFind(server.db[0], m77_old, strlen(m77_old), NULL, NULL, NULL) == 0);
    assert(aaTtlMetaFind(server.db[0], m77_new, strlen(m77_new), NULL, NULL, NULL) == 1);

    /* Non-advancing slot 77 fence (<=200) must NOT purge a newly added <=200 key. */
    add_str_key_meta(server.db[0], k77_old, "recheck", 190, 1, 0);
    buf = build_db_epoch_v2_single_slot(77, 200, 1, 5);
    rioInitWithBuffer(&r, buf);
    assert(aaRdbLoadDbEpoch(&r, server.db[0], RDBFLAGS_AA_MERGE, 1) == C_OK);
    sdsfree(buf);
    assert(find_key(server.db[0], k77_old) != NULL);

    unlink(lin);
    printf("  PASS T-D3-1 aaRdbLoadDbEpoch_merge_purge\n");
}

static void test_b5_placeholder_v_repl_guard(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/b5-ph-lineage.conf", tmpdir);
    reset_test_server(lin, 0);

    const char *r2 = "2222222222222222222222222222222222222222";
    const char *r3 = "3333333333333333333333333333333333333333";
    aaShardId id2, id3;
    assert(aaShardIdFromStr("22222222-2222-4222-8222-222222222222", 36, &id2) == C_OK);
    assert(aaShardIdFromStr("33333333-3333-4333-8333-333333333333", 36, &id3) == C_OK);
    aaGetOrCreateKnownPeer(&id2, 2, 1);

    char vbuf[256];
    snprintf(vbuf, sizeof(vbuf), "33333333-3333-4333-8333-333333333333:0:%016llx=0@5000",
             (unsigned long long)aaReplidTag64(r3));
    aaRecordPeerAck(&id2, 2, 5000, vbuf, r2, 0, 0, 2, NULL, NULL);

    /* Dedup-only placeholder (offset=0, durable_offset=0, epoch=0, zero replid) allows idle horizon. */
    aaOriginOffset *dv = aaGetOrCreateVRepl(&id3, 3);
    assert(dv->offset == 0 && dv->durable_offset == 0 && dv->epoch == 0);
    assert(aaComputeOriginStableHorizon(&id3) == 5000);

    /* Non-zero epoch with zero replid must fail closed (0). */
    dv->epoch = 1;
    assert(aaComputeOriginStableHorizon(&id3) == 0);
    unlink(lin);
    printf("  PASS T-B5-placeholder_v_repl_guard\n");
}

static void test_c10_rdb_tombstone_and_merge_guard(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/c10-lineage.conf", tmpdir);
    reset_test_server(lin, 0);
    valkey_aa_hooks saved_hooks = aa_hooks;
    aa_hooks.on_tombstone_apply = fake_on_tombstone_apply;
    aa_hooks.on_fullsync_merge = fake_on_fullsync_merge;
    g_fake_tomb_survive = 1;

    /* (c) aaRdbLoadTombstone with delete_hlc (100) < km->hlc (200) and ttl_meta (50) clears stale expiry. */
    robj *k1obj = createStringObject("hk1", 3);
    robj *v1 = createStringObject("crdt", 4);
    dbAdd(server.db[0], k1obj, &v1);
    robj *s1 = find_key(server.db[0], "hk1");
    aaStampKeyMeta(s1, 200, 1, AA_KEY_FLAG_IS_CRDT | AA_KEY_FLAG_HAS_TTL_META);
    setExpire(NULL, server.db[0], k1obj, mstime() + 60000);
    decrRefCount(k1obj);
    aaTtlMetaSet(server.db[0], "hk1", 3, 50, 1, 0);

    sds tbuf = sdsempty();
    uint8_t kl = 3;
    tbuf = sdscatlen(tbuf, &kl, 1);
    tbuf = sdscatlen(tbuf, "hk1", 3);
    uint8_t meta11[11];
    put_le64(meta11, 100);
    put_le16(meta11 + 8, 1);
    meta11[10] = 0;
    tbuf = sdscatlen(tbuf, meta11, 11);
    rio r;
    rioInitWithBuffer(&r, tbuf);
    assert(aaRdbLoadTombstone(&r, server.db[0], RDBFLAGS_AA_MERGE) == C_OK);
    assert(objectGetExpire(find_key(server.db[0], "hk1")) == EXPIRY_NONE);
    assert(aaTtlMetaFind(server.db[0], "hk1", 3, NULL, NULL, NULL) == 0);
    assert((aaGetKeyMeta(find_key(server.db[0], "hk1"))->flags & AA_KEY_FLAG_HAS_TTL_META) == 0);
    sdsfree(tbuf);

    /* (d) Un-metadata'd expiry survives delete_hlc < km->hlc, cleared when delete_hlc >= km->hlc. */
    robj *k2obj = createStringObject("hk2", 3);
    robj *v2 = createStringObject("crdt", 4);
    dbAdd(server.db[0], k2obj, &v2);
    robj *s2 = find_key(server.db[0], "hk2");
    aaStampKeyMeta(s2, 200, 1, AA_KEY_FLAG_IS_CRDT);
    setExpire(NULL, server.db[0], k2obj, mstime() + 60000);
    decrRefCount(k2obj);
    tbuf = sdsempty();
    tbuf = sdscatlen(tbuf, &kl, 1);
    tbuf = sdscatlen(tbuf, "hk2", 3);
    put_le64(meta11, 100);
    tbuf = sdscatlen(tbuf, meta11, 11);
    rioInitWithBuffer(&r, tbuf);
    assert(aaRdbLoadTombstone(&r, server.db[0], RDBFLAGS_AA_MERGE) == C_OK);
    assert(objectGetExpire(find_key(server.db[0], "hk2")) != EXPIRY_NONE);
    sdsfree(tbuf);

    tbuf = sdsempty();
    tbuf = sdscatlen(tbuf, &kl, 1);
    tbuf = sdscatlen(tbuf, "hk2", 3);
    put_le64(meta11, 250);
    tbuf = sdscatlen(tbuf, meta11, 11);
    rioInitWithBuffer(&r, tbuf);
    assert(aaRdbLoadTombstone(&r, server.db[0], RDBFLAGS_AA_MERGE) == C_OK);
    assert(objectGetExpire(find_key(server.db[0], "hk2")) == EXPIRY_NONE);
    sdsfree(tbuf);

    aa_hooks = saved_hooks;
    unlink(lin);
    printf("  PASS T-C10-3 rdb_tombstone_expiry_cleanup\n");
}

static void test_c10_merge_rdb_skips_stale_ttl_meta(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/c10m-lineage.conf", tmpdir);
    reset_test_server(lin, 0);
    valkey_aa_hooks saved_hooks = aa_hooks;
    aa_hooks.on_tombstone_apply = fake_on_tombstone_apply;
    aa_hooks.on_fullsync_merge = fake_on_fullsync_merge;
    g_fake_tomb_survive = 1;
    g_last_merge_expire_arg = -999;

    /* Tombstone at hlc=150; incoming CRDT at hlc=200 carries older ttl_meta=100 -> must skip ttl_meta and expiretime. */
    aaTombstoneRecord(server.db[0], "cm1", 3, 150, 1, 0);
    robj *val = createStringObject("mod", 3);
    val->type = OBJ_MODULE; /* fake CRDT type for merge dispatch check */
    aaKeyMeta km = {.hlc = 200, .deployment_id = 1, .flags = AA_KEY_FLAG_IS_CRDT | 1};
    aaTtlMeta tm = {.ttl_hlc = 100, .deployment_id = 1, .persisted = 0};
    sds k = sdsnew("cm1");
    assert(aaMergeRdbEntry(server.db[0], k, &val, mstime() + 60000, &km, 1, &tm, 1) == 1);
    assert(g_last_merge_expire_arg == -1);
    assert(aaTtlMetaFind(server.db[0], "cm1", 3, NULL, NULL, NULL) == 0);
    sdsfree(k);

    /* Reset type back before db cleanup frees duped string objects (fake_on_fullsync_merge duped as OBJ_STRING). */
    aa_hooks = saved_hooks;
    unlink(lin);
    printf("  PASS T-C10-3e merge_rdb_skips_stale_ttl_meta\n");
}

static void test_a3_core_mark_writer_fold_incomplete(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/a3c-lineage.conf", tmpdir);
    reset_test_server(lin, 0);
    server.aa_crdt_gc_sweep_gen = 1;
    assert(aaRegisterRetiredWriter(2, 1, 0x222ULL, 100, AA_RW_CAP_SOFT, 0) == C_OK);
    assert(aaRegisterRetiredWriter(3, 1, 0x333ULL, 100, AA_RW_CAP_SOFT, 0) == C_OK);
    aaRetiredWriter *rw2 = aaFindRetiredWriter(2, 1, 0x222ULL);
    aaRetiredWriter *rw3 = aaFindRetiredWriter(3, 1, 0x333ULL);
    rw2->sweep_gen = 1;
    rw3->sweep_gen = 1;

    aaGcHorizon hz;
    aaBuildGcHorizon(&hz);
    assert(hz.version == 2 && hz.mark_writer_fold_incomplete != NULL);
    hz.mark_writer_fold_incomplete(hz.ctx, 3, 1, 0x333ULL);
    assert(rw3->sweep_gen == 0 && rw3->fold_incomplete_gen == 2);
    assert(rw2->sweep_gen == 1 && rw2->fold_incomplete_gen == 0);
    unlink(lin);
    printf("  PASS T-A3-1 core_mark_writer_fold_incomplete\n");
}

static void test_b5_unfence_save_failure_keeps_conflict(const char *tmpdir) {
    char bad_lin[256];
    snprintf(bad_lin, sizeof(bad_lin), "%s/no_such_dir/aa-lineage.conf", tmpdir);
    reset_test_server(bad_lin, 0);

    const char *r1 = "1111111111111111111111111111111111111111";
    const char *r2 = "2222222222222222222222222222222222222222";
    const char *r3a = "3333333333333333333333333333333333333333";
    const char *r3b = "cccccccccccccccccccccccccccccccccccccccc";
    memcpy(server.replid, r1, AA_REPLID_SIZE + 1);
    aaShardId id2, id3;
    assert(aaShardIdFromStr("22222222-2222-4222-8222-222222222222", 36, &id2) == C_OK);
    assert(aaShardIdFromStr("33333333-3333-4333-8333-333333333333", 36, &id3) == C_OK);
    aaKnownPeer *p2 = aaGetOrCreateKnownPeer(&id2, 2, 1);
    aaAdvanceVReplEx(&id3, 3, r3a, 1, 10, 10, 1000, 1);

    char vbuf[512];
    snprintf(vbuf, sizeof(vbuf), "33333333-3333-4333-8333-333333333333:1:%016llx=10@1000",
             (unsigned long long)aaReplidTag64(r3a));
    aaRecordPeerAck(&id2, 2, 1000, vbuf, r2, 1, 0, 2, NULL, NULL);
    snprintf(vbuf, sizeof(vbuf), "33333333-3333-4333-8333-333333333333:1:%016llx=20@2000",
             (unsigned long long)aaReplidTag64(r3b));
    aaRecordPeerAck(&id2, 2, 2000, vbuf, r2, 1, 0, 2, NULL, NULL);
    assert(p2->acked_origin_count == 1 && p2->acked_origins[0].conflict == 1 && p2->acked_origins[0].acked_hlc == 0);

    /* Attempt sync-gen unfence while aaLineageConfSaveAtomic fails -> conflict MUST stay 1. */
    p2->reintegration_fenced = 1;
    p2->pending_sync_gen = 9;
    aaRecordPeerAck(&id2, 2, 3000, vbuf, r2, 1, 9, 2, NULL, NULL);
    assert(p2->reintegration_fenced == 1);
    assert(p2->acked_origin_count == 1 && p2->acked_origins[0].conflict == 1);
    printf("  PASS T-B5-2 failed_unfence_preserves_conflict\n");
}

static void test_a2b_hashtable_caps_and_pre_opcode_abort(const char *tmpdir) {
    char lin[256];
    snprintf(lin, sizeof(lin), "%s/a2b-lineage.conf", tmpdir);
    reset_test_server(lin, 0);

    /* Soft cap (100) vs promotion headroom (100 + 1024 = 1124). */
    server.aa_max_retired_writers = 100;
    for (uint64_t i = 1; i <= 100; i++) {
        assert(aaRegisterRetiredWriter(2, 1, i, 500, AA_RW_CAP_SOFT, 0) == C_OK);
    }
    assert(aaRegisterRetiredWriter(2, 1, 101, 500, AA_RW_CAP_SOFT, 0) == C_ERR);
    for (uint64_t i = 101; i <= 1124; i++) {
        assert(aaRegisterRetiredWriter(2, 1, i, 500, AA_RW_CAP_PROMOTION, 1) == C_OK);
    }
    assert(aaRegisterRetiredWriter(2, 1, 1125, 500, AA_RW_CAP_PROMOTION, 1) == C_ERR);

    /* Load 10,000 entries under soft cap=100 via AA_RW_CAP_HARD and round-trip lineage.conf. */
    reset_test_server(lin, 0);
    server.aa_max_retired_writers = 100;
    for (uint64_t i = 1; i <= 10000; i++) {
        assert(aaRegisterRetiredWriter(2, 1, i, 500, AA_RW_CAP_HARD, 0) == C_OK);
    }
    assert(aaLineageConfSaveAtomic() == C_OK);
    reset_test_server(lin, 0);
    server.aa_max_retired_writers = 100;
    assert(aaLineageConfLoadAndReconcile(0) == C_OK);
    assert(hashtableSize(server.aa_retired_writers) == 10000);
    assert(aaFindRetiredWriter(2, 1, 9999) != NULL);

    /* 100,000 writers save/reload + RDB 236 v4 round-trip. */
    reset_test_server(lin, 0);
    server.aa_max_retired_writers = 0; /* hard cap only */
    for (uint64_t i = 1; i <= 100000; i++) {
        assert(aaRegisterRetiredWriter(2, 1, i, 500, AA_RW_CAP_HARD, 0) == C_OK);
    }
    assert(aaLineageConfSaveAtomic() == C_OK);
    sds rdb_buf = sdsempty();
    rio r;
    rioInitWithBuffer(&r, rdb_buf);
    assert(aaRdbSaveOriginLineage(&r, NULL) == C_OK);
    rdb_buf = r.io.buffer.ptr;
    assert((unsigned char)rdb_buf[0] == RDB_OPCODE_AA_ORIGIN_LINEAGE);
    reset_test_server(lin, 0);
    sds load_slice = sdsnewlen(rdb_buf + 1, sdslen(rdb_buf) - 1);
    rioInitWithBuffer(&r, load_slice);
    assert(aaRdbLoadOriginLineage(&r, 0) == C_OK);
    assert(hashtableSize(server.aa_retired_writers) == 100000);
    sdsfree(load_slice);
    sdsfree(rdb_buf);

    /* Pre-opcode abort + fail-closed promotion rollback at AA_MAX_RETIRED_WRITERS_HARD (262144). */
    for (uint64_t i = 100001; i <= AA_MAX_RETIRED_WRITERS_HARD; i++) {
        assert(aaRegisterRetiredWriter(2, 1, i, 500, AA_RW_CAP_HARD, 0) == C_OK);
    }
    char old_replid[AA_REPLID_SIZE + 1];
    memcpy(old_replid, server.replid, sizeof(old_replid));
    uint64_t old_ep = server.aa_failover_epoch;
    int old_hc = server.aa_lineage_hist_count;
    assert(aaOnLocalPromotionPersist(old_ep, old_replid, 42, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == C_ERR);
    assert(strcmp(server.replid, old_replid) == 0);
    assert(server.aa_failover_epoch == old_ep);
    assert(server.aa_lineage_hist_count == old_hc);

    /* Directly insert 1 extra entry to simulate overflow past HARD cap and confirm 0 bytes written pre-opcode. */
    aaRetiredWriter *extra = zcalloc(sizeof(*extra));
    extra->deployment_id = 2;
    extra->writer_epoch = 1;
    extra->replid_tag = AA_MAX_RETIRED_WRITERS_HARD + 99;
    extra->retired_hlc = 500;
    assert(hashtableAdd(server.aa_retired_writers, extra));
    rdb_buf = sdsempty();
    rioInitWithBuffer(&r, rdb_buf);
    assert(aaRdbSaveOriginLineage(&r, NULL) == C_ERR);
    assert(sdslen(r.io.buffer.ptr) == 0);
    sdsfree(r.io.buffer.ptr);
    unlink(lin);
    printf("  PASS T-A2b-1 hashtable_100k_caps_rollback_pre_opcode\n");
}

int main(void) {
    char tmpdir[] = "/tmp/valkey_aa_wave_a_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    crc64_init();
    moduleInitModulesSystem();
    test_d1b_deferred_global_flush_and_rollback(tmpdir);
    test_d3_d4_ttl_meta_and_slot_flush(tmpdir);
    test_d3_rdb_load_db_epoch_merge_purge(tmpdir);
    test_c10_rdb_tombstone_and_merge_guard(tmpdir);
    test_c10_merge_rdb_skips_stale_ttl_meta(tmpdir);
    test_a3_core_mark_writer_fold_incomplete(tmpdir);
    test_b5_unfence_save_failure_keeps_conflict(tmpdir);
    test_b5_placeholder_v_repl_guard(tmpdir);
    test_a2b_hashtable_caps_and_pre_opcode_abort(tmpdir);
    aaFreeServerState();
    free_test_dbs();
    rmdir(tmpdir);
    printf("PASS test_wave_a_unit (9/9)\n");
    return 0;
}
