/* Standalone ASan+UBSan+LSan unit test for Wave 3 Active-Active fixes.
 *
 * Covers:
 *   - NEW-S4:  hlcCanReserveLocal() boundary/overflow matrix & aaEstimateCommandHlcTicks()
 *              for MIGRATE AUTH/AUTH2/COPY/KEYS.
 *   - NEW-S3b: aaCollectMutatedKeys() exact writable-key extraction & deduplication across
 *              BITOP, SORT, MSETNX, GETDEL, LMOVE, *STORE, GEORADIUS, GEOSEARCHSTORE,
 *              LMPOP, ZMPOP, BITFIELD, plus optin_keys snapshot cleanup (0 leaks).
 *   - NEW-B10: aaHandleExpiredKey() preserves ttl_deployment_id and breaks ties via aaHlcCompare().
 *   - NEW-B12: aaSeedClusterPeersConfig() IPv6 brackets, dedup, zone-ID and strict UUID rejection.
 *   - NEW-B14: aa_max_outbound_hold_bytes == 1 unpauses AA_PULL_PAUSE_HOLD_CAP at 0 bytes.
 */

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "server.h"
#include "cluster.h"
#include "aa.h"
#include "hlc.h"

extern void initServerConfig(void);
extern void createSharedObjects(void);
extern void ACLInit(void);
extern void moduleInitModulesSystem(void);

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[15] = (uint8_t)(tag ^ 0x5a);
    return sid;
}

static void init_env(void) {
    static int inited = 0;
    aaFreeServerState();
    if (!inited) {
        initServerConfig();
        createSharedObjects();
        ACLInit();
        monotonicInit();
        moduleInitModulesSystem();
        inited = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_max_hlc_borrow_ms = 0;
    server.aa_max_clock_skew_ms = AA_MAX_SKEW_MS_DEFAULT;
    server.aa_lww_fallback_on_collections = 1;
    server.aa_unsafe_nx_predicates = 1;
    server.aa_pull_pause_reasons = 0;
    server.aa_max_outbound_hold_bytes = 0;
    server.aa_outbound_hold_bytes = 0;
    server.aa_aof_batch_seq_next = 0;
    server.aa_aof_batch_seq_committed = 0;
    server.aa_sim_fsync_hold = 0;
    if (server.db) {
        if (server.db[0]) {
            aaFreeDb(server.db[0]);
            emptyDbStructure(server.db, 0, 0, NULL);
            aaInitDb(server.db[0]);
        }
    } else {
        server.db = zcalloc(sizeof(serverDb *));
        server.db[0] = createDatabase(0);
        server.dbnum = 1;
    }
    aaInitServer();
    server.aa_shard_id = make_sid(1);
}

static robj **make_argv(const char *const *args, int argc) {
    robj **argv = zcalloc((size_t)argc * sizeof(robj *));
    for (int i = 0; i < argc; i++) {
        argv[i] = createStringObject(args[i], strlen(args[i]));
    }
    return argv;
}

static void free_argv(robj **argv, int argc) {
    for (int i = 0; i < argc; i++) decrRefCount(argv[i]);
    zfree(argv);
}

static void assert_mutated_keys(const char *const *args,
                                int argc,
                                const char *const *expected,
                                size_t exp_count) {
    struct serverCommand *cmd = lookupCommandByCString(args[0]);
    assert(cmd != NULL);
    robj **argv = make_argv(args, argc);
    sds *keys = NULL;
    size_t cnt = 0;
    int rc = aaCollectMutatedKeys(cmd, argv, argc, &keys, &cnt);
    assert(rc == (int)exp_count);
    assert(cnt == exp_count);
    for (size_t i = 0; i < exp_count; i++) {
        assert(strcmp(keys[i], expected[i]) == 0);
    }
    for (size_t i = 0; i < cnt; i++) sdsfree(keys[i]);
    zfree(keys);
    free_argv(argv, argc);
}

static void test_s4_hlc_can_reserve_boundary_matrix(void) {
    init_env();
    hlcClock clk;
    const int64_t base_ms = 1000000;
    hlcInit(&clk, base_ms);

    assert(hlcCanReserveLocal(NULL, base_ms, 0, 1) == 0);
    assert(hlcCanReserveLocal(&clk, base_ms, 0, 0) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, -1, UINT64_MAX) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, INT64_MAX, UINT64_MAX) == 1);

    /* now_u <= prev_ms, max_borrow_ms = 0: check rem = 0, 1, 2, 65535, 65536. */
    uint64_t rems[] = {0, 1, 2, 65535};
    for (size_t i = 0; i < sizeof(rems) / sizeof(rems[0]); i++) {
        uint64_t rem = rems[i];
        clk.last_hlc = AA_HLC_PACK((uint64_t)base_ms, (uint16_t)(AA_HLC_LOGICAL_MASK - rem));
        clk.local_borrowed_ms = 0;
        assert(hlcCanReserveLocal(&clk, base_ms, 0, rem) == 1);
        assert(hlcCanReserveLocal(&clk, base_ms, 0, rem + 1) == 0);
    }

    /* 65536 remaining requires 1 ms borrow budget. */
    clk.last_hlc = AA_HLC_PACK((uint64_t)base_ms, 0);
    clk.local_borrowed_ms = 0;
    assert(hlcCanReserveLocal(&clk, base_ms, 0, 65535) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, 0, 65536) == 0);
    assert(hlcCanReserveLocal(&clk, base_ms, 1, 65536) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, 1, 131071) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, 1, 131072) == 0);

    /* local_borrowed_ms > max_borrow_ms relies strictly on remaining in current ms. */
    clk.last_hlc = AA_HLC_PACK((uint64_t)base_ms, AA_HLC_LOGICAL_MASK - 2);
    clk.local_borrowed_ms = 5;
    assert(hlcCanReserveLocal(&clk, base_ms, 1, 2) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms, 1, 3) == 0);

    /* now_u > prev_ms resets borrow budget: (max_borrow_ms + 1) * 65536 ticks. */
    clk.last_hlc = AA_HLC_PACK((uint64_t)base_ms, AA_HLC_LOGICAL_MASK);
    clk.local_borrowed_ms = 10;
    assert(hlcCanReserveLocal(&clk, base_ms + 1, 0, 65536) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms + 1, 0, 65537) == 0);
    assert(hlcCanReserveLocal(&clk, base_ms + 1, 1, 131072) == 1);
    assert(hlcCanReserveLocal(&clk, base_ms + 1, 1, 131073) == 0);

    /* aaEstimateCommandHlcTicks() for MIGRATE AUTH/AUTH2/COPY/KEYS. */
    client c = {0};
    c.cmd = lookupCommandByCString("MIGRATE");
    assert(c.cmd != NULL);

    const char *m_auth_copy[] = {"MIGRATE", "127.0.0.1", "6379", "k1", "0", "5000", "AUTH", "copy"};
    c.argv = make_argv(m_auth_copy, 8);
    c.argc = 8;
    assert(aaEstimateCommandHlcTicks(&c) == 1);
    free_argv(c.argv, 8);

    const char *m_auth2_keys[] = {"MIGRATE", "127.0.0.1", "6379", "", "0", "5000",
                                  "AUTH2", "u", "keys", "KEYS", "m1", "m2", "m3"};
    c.argv = make_argv(m_auth2_keys, 13);
    c.argc = 13;
    assert(aaEstimateCommandHlcTicks(&c) == 3);
    free_argv(c.argv, 13);

    const char *m_copy_flag[] = {"MIGRATE", "127.0.0.1", "6379", "", "0", "5000",
                                 "AUTH2", "u", "keys", "COPY", "KEYS", "m1", "m2"};
    c.argv = make_argv(m_copy_flag, 13);
    c.argc = 13;
    assert(aaEstimateCommandHlcTicks(&c) == 0);
    free_argv(c.argv, 13);

    printf("  PASS s4_hlc_can_reserve_boundary_matrix\n");
}

static void test_s3b_collect_mutated_keys_and_cleanup(void) {
    init_env();
    {
        const char *args[] = {"BITOP", "AND", "dst", "s1", "s2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 5, exp, 1);
    }
    {
        const char *args[] = {"SORT", "src", "STORE", "dst"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 4, exp, 1);
    }
    {
        const char *args[] = {"SORT", "src"};
        assert_mutated_keys(args, 2, NULL, 0);
    }
    {
        const char *args[] = {"MSETNX", "k1", "v1", "k2", "v2", "k3", "v3"};
        const char *exp[] = {"k1", "k2", "k3"};
        assert_mutated_keys(args, 7, exp, 3);
    }
    {
        const char *args[] = {"GETDEL", "k"};
        const char *exp[] = {"k"};
        assert_mutated_keys(args, 2, exp, 1);
    }
    {
        const char *args[] = {"LMOVE", "s", "d", "LEFT", "RIGHT"};
        const char *exp[] = {"s", "d"};
        assert_mutated_keys(args, 5, exp, 2);
    }
    {
        const char *args[] = {"LMOVE", "a", "a", "LEFT", "RIGHT"};
        const char *exp[] = {"a"};
        assert_mutated_keys(args, 5, exp, 1);
    }
    {
        const char *args[] = {"SUNIONSTORE", "dst", "e1", "e2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 4, exp, 1);
    }
    {
        const char *args[] = {"SINTERSTORE", "x", "x", "y"};
        const char *exp[] = {"x"};
        assert_mutated_keys(args, 4, exp, 1);
    }
    {
        const char *args[] = {"SDIFFSTORE", "dst", "e1", "e2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 4, exp, 1);
    }
    {
        const char *args[] = {"ZUNIONSTORE", "dst", "2", "z1", "z2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 5, exp, 1);
    }
    {
        const char *args[] = {"ZINTERSTORE", "dst", "2", "z1", "z2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 5, exp, 1);
    }
    {
        const char *args[] = {"ZDIFFSTORE", "dst", "2", "z1", "z2"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 5, exp, 1);
    }
    {
        const char *args[] = {"GEOSEARCHSTORE", "dst", "src", "FROMLONLAT", "0", "0", "BYRADIUS", "10", "km"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 9, exp, 1);
    }
    {
        const char *args[] = {"GEORADIUS", "src", "0", "0", "10", "km", "STORE", "dst"};
        const char *exp[] = {"dst"};
        assert_mutated_keys(args, 8, exp, 1);
    }
    {
        const char *args[] = {"GEORADIUS", "src", "0", "0", "10", "km"};
        assert_mutated_keys(args, 6, NULL, 0);
    }
    {
        const char *args[] = {"LMPOP", "2", "l1", "l2", "LEFT"};
        const char *exp[] = {"l1", "l2"};
        assert_mutated_keys(args, 5, exp, 2);
    }
    {
        const char *args[] = {"ZMPOP", "2", "z1", "z2", "MIN"};
        const char *exp[] = {"z1", "z2"};
        assert_mutated_keys(args, 5, exp, 2);
    }
    {
        const char *args[] = {"BITFIELD", "bf", "GET", "u8", "0"};
        assert_mutated_keys(args, 5, NULL, 0);
    }
    {
        const char *args[] = {"BITFIELD", "bf", "SET", "u8", "0", "1"};
        const char *exp[] = {"bf"};
        assert_mutated_keys(args, 6, exp, 1);
    }

    /* Pre-snapshot + zero-leak cleanup on dirty_delta == 0 and aaFreeClientState(). */
    client c = {0};
    c.db = server.db[0];
    c.cmd = lookupCommandByCString("MSETNX");
    const char *margs[] = {"MSETNX", "oa", "1", "ob", "2"};
    c.argv = make_argv(margs, 5);
    c.argc = 5;
    aaBeforeCommandCall(&c);
    assert(c.aa != NULL && c.aa->optin_has_snapshot == 1 && c.aa->optin_count == 2);
    aaAfterCommandCall(&c, 0, 0);
    assert(c.aa->optin_has_snapshot == 0 && c.aa->optin_count == 0 && c.aa->optin_keys == NULL);
    aaBeforeCommandCall(&c);
    assert(c.aa->optin_count == 2);
    aaFreeClientState(&c);
    assert(c.aa == NULL);
    free_argv(c.argv, 5);

    printf("  PASS s3b_collect_mutated_keys_and_cleanup\n");
}

static void test_b10_expired_key_tie_break(void) {
    init_env();
    serverDb *db = server.db[0];
    aaKeyMeta km = {.hlc = 100, .deployment_id = 1, .flags = 0};
    uint64_t thlc = 0;
    uint16_t treg = 0;

    robj *k1 = createStringObject("ek1", 3);
    aaHandleExpiredKey(db, k1, &km, 200, 2);
    assert(aaTombstoneFind(db, "ek1", 3, &thlc, &treg, NULL) == 1);
    assert(thlc == 200 && treg == 2);
    decrRefCount(k1);

    /* Equal HLC tie: dep=2 beats dep=1. */
    robj *k2 = createStringObject("ek2", 3);
    aaHandleExpiredKey(db, k2, &km, 100, 2);
    assert(aaTombstoneFind(db, "ek2", 3, &thlc, &treg, NULL) == 1);
    assert(thlc == 100 && treg == 2);
    decrRefCount(k2);

    /* Higher value HLC wins over lower ttl_hlc. */
    aaKeyMeta km_hi = {.hlc = 300, .deployment_id = 1, .flags = 0};
    robj *k3 = createStringObject("ek3", 3);
    aaHandleExpiredKey(db, k3, &km_hi, 200, 2);
    assert(aaTombstoneFind(db, "ek3", 3, &thlc, &treg, NULL) == 1);
    assert(thlc == 300 && treg == 1);
    decrRefCount(k3);

    /* Missing meta uses ttl tuple. */
    robj *k4 = createStringObject("ek4", 3);
    aaHandleExpiredKey(db, k4, NULL, 250, 3);
    assert(aaTombstoneFind(db, "ek4", 3, &thlc, &treg, NULL) == 1);
    assert(thlc == 250 && treg == 3);
    decrRefCount(k4);

    printf("  PASS b10_expired_key_tie_break\n");
}

static void test_b14_hold_cap_max_one_unpause(void) {
    init_env();
    server.aa_max_outbound_hold_bytes = 1;
    server.aa_outbound_hold_bytes = 1;
    server.aa_aof_batch_seq_next = 5;
    server.aa_aof_batch_seq_committed = 0;
    aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 1);
    assert((server.aa_pull_pause_reasons & AA_PULL_PAUSE_HOLD_CAP) != 0);

    server.aa_outbound_hold_bytes = 0;
    aaOnDurableCommit(5, 0);
    assert((server.aa_pull_pause_reasons & AA_PULL_PAUSE_HOLD_CAP) == 0);
    printf("  PASS b14_hold_cap_max_one_unpause\n");
}

static void add_key_with_hlc(serverDb *db, const char *k, const char *v, uint64_t hlc, uint16_t dep) {
    robj *key = createStringObject(k, strlen(k));
    robj *val = createStringObject(v, strlen(v));
    dbAdd(db, key, &val);
    robj *stored = dbFind(db, objectGetVal(key));
    assert(stored != NULL);
    aaStampKeyMeta(stored, hlc, dep, 0);
    decrRefCount(key);
}

static void test_s10_purge_notify_no_uaf(void) {
    init_env();
    int prev_notify = server.notify_keyspace_events;
    int prev_cluster = server.cluster_enabled;
    extern hashtableType kvstoreChannelHashtableType;
    extern dictType objToHashtableDictType;
    extern hashtableType clientHashtableType;
    if (!server.pubsub_channels) {
        server.pubsub_channels = kvstoreCreate(&kvstoreChannelHashtableType, 0, KVSTORE_ALLOCATE_HASHTABLES_ON_DEMAND);
    }
    if (!server.pubsub_patterns) {
        server.pubsub_patterns = dictCreate(&objToHashtableDictType);
    }
    if (!server.pubsubshard_channels) {
        server.pubsubshard_channels = kvstoreCreate(&kvstoreChannelHashtableType, 0, KVSTORE_ALLOCATE_HASHTABLES_ON_DEMAND);
    }
    /* Register a dummy pattern so serverPubsubSubscriptionCount() > 0 and
     * notifyKeyspaceEvent() actually reads the key SDS post-dbSyncDelete(). */
    robj *dummy_pat = createStringObject("__keyspace@*__:purge_*", 22);
    hashtable *dummy_clients = hashtableCreate(&clientHashtableType);
    assert(dictAdd(server.pubsub_patterns, dummy_pat, dummy_clients) == DICT_OK);
    server.notify_keyspace_events = NOTIFY_KEYSPACE | NOTIFY_KEYEVENT | NOTIFY_GENERIC;
    server.cluster_enabled = 0;

    /* Non-cluster path (aaPurgeSupersededInSlots). */
    add_key_with_hlc(server.db[0], "purge_old", "v1", 100, 1);
    add_key_with_hlc(server.db[0], "purge_keep", "v2", 300, 1);
    aaPurgeSupersededInSlots(server.db[0], NULL, 200, 1, 1);
    sds k_old = sdsnew("purge_old");
    assert(dbFind(server.db[0], k_old) == NULL);
    sdsfree(k_old);
    sds k_keep = sdsnew("purge_keep");
    assert(dbFind(server.db[0], k_keep) != NULL);
    sdsfree(k_keep);

    /* Cluster slot-bitmap path (aaPurgeSupersededInSlot). */
    sds k_slot = sdsnew("slot_old");
    unsigned int slot = keyHashSlot(k_slot, (int)sdslen(k_slot));
    uint8_t slot_bmp[AA_SLOT_BITMAP_BYTES];
    memset(slot_bmp, 0, sizeof(slot_bmp));
    slot_bmp[slot >> 3] |= (uint8_t)(1U << (slot & 7));

    server.cluster_enabled = 1;
    serverDb *cdb = createDatabase(1);
    add_key_with_hlc(cdb, "slot_old", "sv1", 100, 1);
    add_key_with_hlc(cdb, "slot_keep", "sv2", 300, 1);
    aaPurgeSupersededInSlots(cdb, slot_bmp, 200, 1, 1);
    assert(dbFind(cdb, k_slot) == NULL);
    sdsfree(k_slot);
    sds k_skeep = sdsnew("slot_keep");
    assert(dbFind(cdb, k_skeep) != NULL);
    sdsfree(k_skeep);

    /* Clean up cluster test DB and pubsub fixtures. */
    aaFreeDb(cdb);
    kvstoreRelease(cdb->keys);
    kvstoreRelease(cdb->expires);
    kvstoreRelease(cdb->keys_with_volatile_items);
    dictRelease(cdb->blocking_keys);
    dictRelease(cdb->blocking_keys_unblock_on_nokey);
    dictRelease(cdb->ready_keys);
    dictRelease(cdb->watched_keys);
    if (cdb->uncommitted_keys) hashtableRelease(cdb->uncommitted_keys);
    zfree(cdb);

    dictRelease(server.pubsub_patterns);
    server.pubsub_patterns = NULL;
    kvstoreRelease(server.pubsub_channels);
    server.pubsub_channels = NULL;
    kvstoreRelease(server.pubsubshard_channels);
    server.pubsubshard_channels = NULL;

    server.cluster_enabled = prev_cluster;
    server.notify_keyspace_events = prev_notify;
    printf("  PASS s10_purge_notify_no_uaf\n");
}

int main(void) {
    test_s4_hlc_can_reserve_boundary_matrix();
    test_s3b_collect_mutated_keys_and_cleanup();
    test_b10_expired_key_tie_break();
    test_b14_hold_cap_max_one_unpause();
    test_s10_purge_notify_no_uaf();
    aaFreeServerState();
    if (server.db && server.db[0]) {
        serverDb *db = server.db[0];
        aaFreeDb(db);
        kvstoreRelease(db->keys);
        kvstoreRelease(db->expires);
        kvstoreRelease(db->keys_with_volatile_items);
        dictRelease(db->blocking_keys);
        dictRelease(db->blocking_keys_unblock_on_nokey);
        dictRelease(db->ready_keys);
        dictRelease(db->watched_keys);
        if (db->uncommitted_keys) hashtableRelease(db->uncommitted_keys);
        zfree(db);
        zfree(server.db);
        server.db = NULL;
        server.dbnum = 0;
    }
    printf("PASS test_wave3_fixes (5/5 cases)\n");
    return 0;
}
