/* Unit test for FULLSYNC_AA sender lifecycle and slot-filtered RDB save helpers. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "rdb.h"
#include "crc64.h"
#include "module.h"
#include "functions.h"

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.notify_keyspace_events = 0;
    server.rdb_checksum = 1;
    server.rdb_version_check = RDB_VERSION_CHECK_STRICT;
    moduleInitModulesSystem();
    functionsInit();
    server.aa_enabled = 1;
    server.aa_proto_version = 4;
    server.aa_deployment_id = 1;
    server.aa_max_outbound_hold_bytes = 65536;
    server.aa_max_total_backlog_bytes = 1024 * 1024;
    server.aa_origin_backlog_size = 65536;
    memcpy(server.replid, "1111111111111111111111111111111111111111", AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
    server.dbnum = 1;
    server.db = zcalloc(sizeof(serverDb *));
    aaInitServer();
    assert(aaShardIdFromStr("11111111-1111-4111-8111-111111111111", 36, &server.aa_shard_id) == C_OK);
    serverDb *db = createDatabaseInArrayIfNeeded(server.db, 0);
    if (!db->tombstones) aaInitDb(db);

    assert(server.aa_max_concurrent_fullsyncs == AA_MAX_CONCURRENT_FULLSYNCS_DEFAULT);
    assert(server.aa_max_fullsync_rdb_bytes == AA_MAX_FULLSYNC_RDB_BYTES_DEFAULT);
    assert(server.aa_active_fullsyncs == 0);
    assert(server.aa_fullsync_senders != NULL);
    assert(aaTryReapFullSyncChild(999999, 0, 0) == 0);
    aaAbortActiveFullSyncSenders();
    assert(server.aa_active_fullsyncs == 0);

    /* rdbSaveRioWithSlotFilter emits valid VALKEY082 bytes with opcode 236. */
    sds k = sdsnew("fs:k1");
    robj *v = createStringObject("val1", 4);
    aaKeyMeta m = {.hlc = 555, .deployment_id = 1, .flags = 0};
    assert(aaMergeRdbEntry(db, k, &v, -1, &m, 1, NULL, 0) == 1);
    sdsfree(k);

    rio out;
    rioInitWithBuffer(&out, sdsempty());
    int err = 0;
    assert(rdbSaveRioWithSlotFilter(ALGO_NONE, REPLICA_REQ_NONE, rdbEmitVersion(), &out, &err, RDBFLAGS_AA_SENDER, NULL, NULL) == C_OK);
    sds buf = out.io.buffer.ptr;
    assert(sdslen(buf) > 18);
    assert(memcmp(buf, "VALKEY082", 9) == 0);
    sdsfree(buf);

    /* Also confirm slot-filter bitmap path succeeds when passed an all-zeros bitmap. */
    uint8_t zero_bmp[AA_SLOT_BITMAP_BYTES];
    memset(zero_bmp, 0, sizeof(zero_bmp));
    rioInitWithBuffer(&out, sdsempty());
    assert(rdbSaveRioWithSlotFilter(ALGO_NONE, REPLICA_REQ_NONE, rdbEmitVersion(), &out, &err, RDBFLAGS_AA_SENDER, NULL, zero_bmp) == C_OK);
    buf = out.io.buffer.ptr;
    assert(sdslen(buf) > 18 && memcmp(buf, "VALKEY082", 9) == 0);
    sdsfree(buf);

    aaFreeServerState();
    printf("PASS test_fullsync_sender_lifecycle (3/3)\n");
    return 0;
}
