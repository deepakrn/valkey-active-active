/* Standalone ASan+UBSan+LSan unit test for Wave 1 Active-Active fixes.
 *
 * Build & run (from wave1/tmp/ so aa-lineage.conf never dirties repo root)
 * after building src/libvalkey.a with BUILD_TLS=yes MALLOC=libc -O1 -fno-lto:
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -fsanitize=address,undefined -I<repo>/src -c tests/aa/unit/test_wave1_fixes.c -o test_wave1_fixes.o
 *   cc -O1 -g -fno-omit-frame-pointer -fno-lto -fsanitize=address,undefined test_wave1_fixes.o \
 *      <repo>/src/libvalkey.a ... -o test_wave1_fixes
 *   ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./test_wave1_fixes
 */

#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "aa.h"
#include "connection.h"
#include "crc64.h"

extern void initServerConfig(void);
extern void pingCommand(client *c);
extern void quitCommand(client *c);
extern void replconfCommand(client *c);
extern void setCommand(client *c);
extern void delCommand(client *c);
extern void configSetCommand(client *c);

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
        monotonicInit();
        connTypeInitialize();
        inited = 1;
    }
    crc64_init();
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_allow_insecure_plaintext = 1;
    server.aa_dedup_max_entries = 16;
    server.aa_pull_pause_reasons = 0;
    server.aa_dedup_mem = 0;
    server.maxmemory = 0;
    server.maxmemory_policy = MAXMEMORY_NO_EVICTION;
    atomic_store(&server.aa_tombstone_mem, 0);
    atomic_store(&server.aa_ttl_meta_mem, 0);
}

static void test_aaframe_authz_matrix(void) {
    init_env();
    client c = {0};
    aaClientState caa = {0};
    aaPeerLink pl = {0};

    assert(aaIsAuthorizedAaFrameClient(NULL) == 0);
    assert(aaIsAuthorizedAaFrameClient(&c) == 0);

    c.id = CLIENT_ID_AOF;
    assert(aaIsAuthorizedAaFrameClient(&c) == 1);
    c.id = 42;

    c.flag.primary = 1;
    assert(aaIsAuthorizedAaFrameClient(&c) == 1);
    c.flag.primary = 0;

    c.flag.icr_peer = 1;
    assert(aaIsAuthorizedAaFrameClient(&c) == 0); /* missing peer_link */

    c.aa = &caa;
    assert(aaIsAuthorizedAaFrameClient(&c) == 0); /* peer_link == NULL */

    caa.peer_link = &pl;
    assert(aaIsAuthorizedAaFrameClient(&c) == 1); /* valid inbound pull link */

    c.flag.aa_outbound_peer = 1;
    assert(aaIsAuthorizedAaFrameClient(&c) == 0); /* outbound peer denied */

    printf("[PASS] test_aaframe_authz_matrix\n");
}

static void test_outbound_peer_command_allowlist(void) {
    init_env();
    struct serverCommand cmd = {0};
    client c = {0};
    robj *argv[2] = {0};

    assert(aaIsAllowedOutboundPeerCommand(NULL) == 0);
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);

    c.cmd = &cmd;
    cmd.proc = pingCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 1);
    cmd.proc = quitCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 1);

    cmd.proc = setCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);
    cmd.proc = delCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);
    cmd.proc = configSetCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);
    cmd.proc = aaframeCommand;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);

    cmd.proc = replconfCommand;
    c.argc = 1;
    assert(aaIsAllowedOutboundPeerCommand(&c) == 0);

    argv[0] = createStringObject("REPLCONF", 8);
    c.argv = argv;
    c.argc = 2;
    const char *allowed[] = {"aa-ack", "AA-ACK", "aa-skew", "aa-moved"};
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        argv[1] = createStringObject(allowed[i], strlen(allowed[i]));
        assert(aaIsAllowedOutboundPeerCommand(&c) == 1);
        decrRefCount(argv[1]);
    }
    const char *denied[] = {"aa-peer", "listening-port", "capa", "region-id"};
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
        argv[1] = createStringObject(denied[i], strlen(denied[i]));
        assert(aaIsAllowedOutboundPeerCommand(&c) == 0);
        decrRefCount(argv[1]);
    }
    decrRefCount(argv[0]);
    printf("[PASS] test_outbound_peer_command_allowlist\n");
}

static void test_perform_evictions_guard(void) {
    init_env();
    int free_replicas = 0;
    if (!server.replicas) {
        server.replicas = listCreate();
        free_replicas = 1;
    }
    server.aa_enabled = 1;
    server.maxmemory_policy = MAXMEMORY_ALLKEYS_LRU;
    /* Way above current used memory -> EVICT_OK. */
    server.maxmemory = zmalloc_used_memory() + (64ULL * 1024 * 1024);
    assert(performEvictions() == EVICT_OK);
    /* Below current used memory -> EVICT_FAIL (never evicts under AA). */
    server.maxmemory = 1024;
    assert(performEvictions() == EVICT_FAIL);
    server.maxmemory = 0;
    server.maxmemory_policy = MAXMEMORY_NO_EVICTION;
    if (free_replicas) {
        listRelease(server.replicas);
        server.replicas = NULL;
    }
    printf("[PASS] test_perform_evictions_guard\n");
}

static void test_tombstone_ttlmeta_and_kvstore_accounting(void) {
    init_env();
    serverDb db = {0};
    aaInitDb(&db);

    size_t tkv = 999, mkv = 999;
    aaGetKvstoreOverheadBytes(&tkv, &mkv);
    assert(tkv == 0 && mkv == 0);
    assert(atomic_load(&server.aa_tombstone_mem) == 0);
    assert(atomic_load(&server.aa_ttl_meta_mem) == 0);

    /* Store db temporarily in server.db / created_db_ids for aaGetKvstoreOverheadBytes() */
    serverDb *dbs[1] = {&db};
    serverDb **saved_dbs = server.db;
    int saved_dbnum = server.dbnum;
    int saved_cdb_count = server.created_db_count;
    int *saved_cdb_ids = server.created_db_ids;
    int cdb_ids[1] = {0};
    server.db = dbs;
    server.dbnum = 1;
    server.created_db_count = 1;
    server.created_db_ids = cdb_ids;

    for (int i = 0; i < 64; i++) {
        char k[32];
        int n = snprintf(k, sizeof(k), "k:%d", i);
        aaTombstoneRecord(&db, k, (size_t)n, (uint64_t)(1000 + i), 1, 0);
        aaTtlMetaSet(&db, k, (size_t)n, (uint64_t)(2000 + i), 1, 0);
    }
    assert(atomic_load(&server.aa_tombstone_mem) > 0);
    assert(atomic_load(&server.aa_ttl_meta_mem) > 0);
    aaGetKvstoreOverheadBytes(&tkv, &mkv);
    assert(tkv > 0 && mkv > 0);

    /* Overwrite existing entries (tests replace accounting symmetry). */
    for (int i = 0; i < 32; i++) {
        char k[32];
        int n = snprintf(k, sizeof(k), "k:%d", i);
        aaTombstoneRecord(&db, k, (size_t)n, (uint64_t)(3000 + i), 2, 0);
        aaTtlMetaSet(&db, k, (size_t)n, (uint64_t)(4000 + i), 2, 1);
    }
    /* Delete all entries -> exact zero. */
    for (int i = 0; i < 64; i++) {
        char k[32];
        int n = snprintf(k, sizeof(k), "k:%d", i);
        aaTombstoneRemove(&db, k, (size_t)n);
        aaTtlMetaDelete(&db, k, (size_t)n);
    }
    assert(atomic_load(&server.aa_tombstone_mem) == 0);
    assert(atomic_load(&server.aa_ttl_meta_mem) == 0);

    server.db = saved_dbs;
    server.dbnum = saved_dbnum;
    server.created_db_count = saved_cdb_count;
    server.created_db_ids = saved_cdb_ids;
    kvstoreRelease(db.tombstones);
    kvstoreRelease(db.ttl_meta);
    if (db.aa_slot_flush_meta) zfree(db.aa_slot_flush_meta);
    printf("[PASS] test_tombstone_ttlmeta_and_kvstore_accounting\n");
}

static void test_dedup_mem_accounting_all_paths(void) {
    init_env();
    aaShardId s1 = make_sid(11);
    aaShardId s2 = make_sid(12);
    char rid[AA_REPLID_SIZE + 1];
    memset(rid, 'a', AA_REPLID_SIZE);
    rid[AA_REPLID_SIZE] = '\0';

    assert(server.aa_dedup_mem == 0);
    server.aa_v_repl = listCreate();
    aaOriginOffset *v1 = aaGetOrCreateVRepl(&s1, 2);
    assert(aaDedupInsert(v1, rid, 100, 0) == C_OK);
    assert(aaDedupInsert(v1, rid, 101, 0) == C_OK);
    assert(server.aa_dedup_mem > 0);
    size_t m1 = server.aa_dedup_mem;

    /* Reset with seen_cap <= 4096 retains ring buffers (zeroes index only). */
    aaDedupReset(v1);
    assert(v1->seen_count == 0);
    assert(server.aa_dedup_mem == m1);

    /* Shrink empty table via aaResizeAllDedupTables -> frees arrays to 0. */
    server.aa_dedup_max_entries = 8;
    aaResizeAllDedupTables();
    assert(server.aa_dedup_mem == 0);

    /* Grow lazily above 4096 via inserts, then shrink non-empty table. */
    server.aa_dedup_max_entries = 8192;
    for (uint64_t off = 1; off <= 4100; off++) {
        assert(aaDedupInsert(v1, rid, off, 0) == C_OK);
    }
    size_t m_big = server.aa_dedup_mem;
    assert(m_big > m1);
    server.aa_dedup_max_entries = 64;
    aaResizeAllDedupTables();
    assert(server.aa_dedup_mem > 0 && server.aa_dedup_mem < m_big);

    /* Grow lazily above 4096 again -> aaDedupReset frees arrays to 0. */
    server.aa_dedup_max_entries = 8192;
    for (uint64_t off = 5000; off <= 9100; off++) {
        assert(aaDedupInsert(v1, rid, off, 0) == C_OK);
    }
    assert(server.aa_dedup_mem > m1);
    aaDedupReset(v1);
    assert(server.aa_dedup_mem == 0);
    server.aa_dedup_max_entries = 16;

    /* Drop stream frees arrays and returns to 0. */
    aaOriginOffset *v2 = aaGetOrCreateVRepl(&s2, 3);
    assert(aaDedupInsert(v2, rid, 300, 0) == C_OK);
    aaDropStreamState(&s1);
    assert(server.aa_dedup_mem > 0);
    aaDropStreamState(&s2);
    assert(server.aa_dedup_mem == 0);

    /* aaFreeServerState path returns to 0. */
    v1 = aaGetOrCreateVRepl(&s1, 2);
    assert(aaDedupInsert(v1, rid, 400, 0) == C_OK);
    assert(server.aa_dedup_mem > 0);
    aaFreeServerState();
    assert(server.aa_dedup_mem == 0);
    printf("[PASS] test_dedup_mem_accounting_all_paths\n");
}

static void test_pull_pause_bitmask_and_oom_hysteresis(void) {
    init_env();
    aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 1);
    assert(server.aa_pull_pause_reasons == AA_PULL_PAUSE_HOLD_CAP);
    aaSetPullPauseReason(AA_PULL_PAUSE_OOM, 1);
    assert(server.aa_pull_pause_reasons == (AA_PULL_PAUSE_HOLD_CAP | AA_PULL_PAUSE_OOM));
    /* Clearing HOLD_CAP must leave OOM set. */
    aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 0);
    assert(server.aa_pull_pause_reasons == AA_PULL_PAUSE_OOM);
    aaSetPullPauseReason(AA_PULL_PAUSE_OOM, 0);
    assert(server.aa_pull_pause_reasons == 0);

    /* Strict `<` check at maxmemory=10 (resume_limit=10) and 16 MiB. */
    server.maxmemory = 0;
    assert(aaShouldResumeOomPause() == 1);
    server.maxmemory = 10;
    assert(aaShouldResumeOomPause() == 0); /* used > 10 */
    server.maxmemory = 16ULL * 1024 * 1024;
    size_t used = zmalloc_used_memory();
    assert(aaShouldResumeOomPause() == (used < (16ULL * 1024 * 1024 - (16ULL * 1024 * 1024) / 20)));
    server.maxmemory = 0;
    printf("[PASS] test_pull_pause_bitmask_and_oom_hysteresis\n");
}

static void test_tls_helpers_fail_closed(void) {
    assert(connTLSSetVerifyHost(NULL, "127.0.0.1") == -1);
    assert(connHasVerifiedPeerCert(NULL) == 0);
    assert(connPeerCertMatchesAnySan(NULL, "") == 1);
    assert(connPeerCertMatchesAnySan(NULL, "peer.example.com") == 0);

    connection *tcp = connCreate(connectionTypeTcp());
    assert(tcp != NULL);
    assert(connTLSSetVerifyHost(tcp, "127.0.0.1") == -1);
    assert(connHasVerifiedPeerCert(tcp) == 0);
    assert(connPeerCertMatchesAnySan(tcp, "peer.example.com") == 0);
    connClose(tcp);

    ConnectionType *ct_tls = connectionTypeTls();
    assert(ct_tls != NULL);
    connection *tls = connCreate(ct_tls);
    assert(tls != NULL);
    /* Before connect, tls->ssl is NULL -> must fail closed. */
    assert(connTLSSetVerifyHost(tls, "127.0.0.1") == -1);
    assert(connTLSSetVerifyHost(tls, "[::1]") == -1);
    assert(connHasVerifiedPeerCert(tls) == 0);
    assert(connPeerCertMatchesAnySan(tls, "peer.example.com") == 0);
    connClose(tls);
    printf("[PASS] test_tls_helpers_fail_closed\n");
}

static void test_auth_format_secure_free_and_sans_validator(void) {
    aaSdsFreeSecure(NULL);
    sds empty = sdsempty();
    aaSdsFreeSecure(empty);
    assert(aaFormatAuthReq(NULL, NULL) == NULL);

    /* Binary \x00 password with explicit username */
    sds user = sdsnew("alice");
    assert(aaFormatAuthReq(user, NULL) == NULL);
    sds pass = sdsnewlen("p\0w\x01" "d", 5);
    sds req = aaFormatAuthReq(user, pass);
    const char exp1[] = "*3\r\n$4\r\nAUTH\r\n$5\r\nalice\r\n$5\r\np\0w\x01" "d\r\n";
    assert(sdslen(req) == sizeof(exp1) - 1);
    assert(memcmp(req, exp1, sizeof(exp1) - 1) == 0);
    aaSdsFreeSecure(req);

    /* Password-only (empty username) */
    sds req2 = aaFormatAuthReq(NULL, pass);
    const char exp2[] = "*2\r\n$4\r\nAUTH\r\n$5\r\np\0w\x01" "d\r\n";
    assert(sdslen(req2) == sizeof(exp2) - 1);
    assert(memcmp(req2, exp2, sizeof(exp2) - 1) == 0);
    aaSdsFreeSecure(req2);
    aaSdsFreeSecure(user);
    aaSdsFreeSecure(pass);

    const char *err = NULL;
    assert(aaValidateAllowedSansConfig(NULL, &err) == 1);
    assert(aaValidateAllowedSansConfig("", &err) == 1);
    assert(aaValidateAllowedSansConfig("peer1.example.com,*.prod.local,127.0.0.1,[::1]", &err) == 1);
    assert(aaValidateAllowedSansConfig("peer1.example.com,,peer2.example.com", &err) == 0);
    assert(aaValidateAllowedSansConfig("   ", &err) == 0);
    assert(aaValidateAllowedSansConfig("bad host", &err) == 0);
    printf("[PASS] test_auth_format_secure_free_and_sans_validator\n");
}

int main(void) {
    test_aaframe_authz_matrix();
    test_outbound_peer_command_allowlist();
    test_perform_evictions_guard();
    test_tombstone_ttlmeta_and_kvstore_accounting();
    test_dedup_mem_accounting_all_paths();
    test_pull_pause_bitmask_and_oom_hysteresis();
    test_tls_helpers_fail_closed();
    test_auth_format_secure_free_and_sans_validator();
    aaFreeServerState();
    connTypeCleanupAll();
    printf("ALL WAVE 1 C UNIT TESTS PASSED\n");
    return 0;
}
