/* Unit test for aaMergeRdbEntry fail-closed metadata and LWW/tombstone/flush rules. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "crc64.h"
#include "module.h"

static aaKeyMeta make_meta(uint64_t hlc, uint16_t reg, uint16_t flags) {
    aaKeyMeta m;
    m.hlc = hlc;
    m.deployment_id = reg;
    m.flags = flags;
    return m;
}

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.notify_keyspace_events = 0;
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
    serverDb *db = createDatabaseInArrayIfNeeded(server.db, 0);
    assert(db != NULL);
    if (!db->tombstones) aaInitDb(db);

    /* 1. Missing or zero metadata fails closed (-1). */
    sds k = sdsnew("m:k1");
    robj *v = createStringObject("bad", 3);
    aaKeyMeta zero = make_meta(0, 1, 0);
    assert(aaMergeRdbEntry(db, k, &v, -1, &zero, 0, NULL, 0) == -1 && v == NULL);
    v = createStringObject("bad", 3);
    assert(aaMergeRdbEntry(db, k, &v, -1, &zero, 1, NULL, 0) == -1 && v == NULL);
    v = createStringObject("bad", 3);
    aaKeyMeta noreg = make_meta(100, 0, 0);
    assert(aaMergeRdbEntry(db, k, &v, -1, &noreg, 1, NULL, 0) == -1 && v == NULL);

    /* 2. Valid initial insert wins (1) and stamps key metadata + TTL metadata. */
    v = createStringObject("v1", 2);
    aaKeyMeta m100 = make_meta(100, 2, AA_KEY_FLAG_HAS_TTL_META);
    aaTtlMeta t100;
    memset(&t100, 0, sizeof(t100));
    t100.ttl_hlc = 100;
    t100.deployment_id = 2;
    t100.persisted = 0;
    assert(aaMergeRdbEntry(db, k, &v, -1, &m100, 1, &t100, 1) == 1 && v != NULL);
    assert(aaGetKeyMeta(v)->hlc == 100 && aaGetKeyMeta(v)->deployment_id == 2);
    uint64_t out_thlc = 0;
    uint16_t out_treg = 0;
    uint8_t out_pers = 9;
    assert(aaTtlMetaFind(db, k, sdslen(k), &out_thlc, &out_treg, &out_pers) == 1);
    assert(out_thlc == 100 && out_treg == 2 && out_pers == 0);

    /* 3. Older remote HLC loses (0) and leaves local value intact. */
    v = createStringObject("stale", 5);
    aaKeyMeta m90 = make_meta(90, 2, 0);
    assert(aaMergeRdbEntry(db, k, &v, -1, &m90, 1, NULL, 0) == 0 && v == NULL);
    robj *cur = dbFind(db, k);
    assert(cur != NULL && aaGetKeyMeta(cur)->hlc == 100);
    assert(strcmp((char *)objectGetVal(cur), "v1") == 0);

    /* 4. Newer remote HLC wins (1) and clears TTL meta when absent. */
    v = createStringObject("v2", 2);
    aaKeyMeta m200 = make_meta(200, 2, 0);
    assert(aaMergeRdbEntry(db, k, &v, -1, &m200, 1, NULL, 0) == 1 && v != NULL);
    cur = dbFind(db, k);
    assert(cur != NULL && aaGetKeyMeta(cur)->hlc == 200);
    assert(strcmp((char *)objectGetVal(cur), "v2") == 0);
    assert(aaTtlMetaFind(db, k, sdslen(k), &out_thlc, &out_treg, &out_pers) == 0);

    /* 5. Tombstone blocks older remote entry and yields to newer entry. */
    sds kt = sdsnew("m:tomb");
    aaTombstoneRecord(db, kt, sdslen(kt), 300, 2, 0);
    v = createStringObject("zombie", 6);
    aaKeyMeta m250 = make_meta(250, 2, 0);
    assert(aaMergeRdbEntry(db, kt, &v, -1, &m250, 1, NULL, 0) == 0 && v == NULL);
    assert(dbFind(db, kt) == NULL);

    v = createStringObject("reborn", 6);
    aaKeyMeta m350 = make_meta(350, 2, 0);
    assert(aaMergeRdbEntry(db, kt, &v, -1, &m350, 1, NULL, 0) == 1 && v != NULL);
    assert(dbFind(db, kt) != NULL && aaGetKeyMeta(dbFind(db, kt))->hlc == 350);

    /* 6. DB flush epoch rejects superseded entry (0). */
    db->aa_hlc_flush = 500;
    db->aa_flush_deployment = 1;
    sds kf = sdsnew("m:flushed");
    v = createStringObject("old", 3);
    aaKeyMeta m400 = make_meta(400, 2, 0);
    assert(aaMergeRdbEntry(db, kf, &v, -1, &m400, 1, NULL, 0) == 0 && v == NULL);
    assert(dbFind(db, kf) == NULL);

    sdsfree(k);
    sdsfree(kt);
    sdsfree(kf);
    aaFreeServerState();
    printf("PASS test_rdb_merge_entry (6/6)\n");
    return 0;
}
