/* Standalone unit test for Slot 0 aaKeyMeta registration, HLC wrappers, and dbSetValue copy.
 *
 * Build & run from repository root after building src/libvalkey.a:
 *   make -C src -j$(nproc) BUILD_TLS=yes valkey-server libvalkey.a
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *     -Isrc -c tests/aa/unit/test_aa_keymeta.c -o /tmp/test_aa_keymeta.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_aa_keymeta.o src/libvalkey.a \
 *     deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *     deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *     deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *     -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_aa_keymeta
 *   /tmp/test_aa_keymeta
 *
 * For ASan+UBSan+LSan in a clean tree, build libvalkey.a with
 *   MALLOC=libc SANITIZER=address OPTIMIZATION=-O1
 * (omitting -flto=auto) and drop libjemalloc.a from the link line.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "server.h"

AA_STATIC_ASSERT(sizeof(aaKeyMeta) == 12, "aaKeyMeta must be exactly 12 bytes");

typedef struct testBgIter {
    uint32_t iterator_epoch;
} testBgIter;

static robj *make_kv(const char *k, const char *v) {
    sds key = sdsnew(k);
    robj *val = createStringObject(v, strlen(v));
    robj *o = objectSetKeyAndExpire(val, key, EXPIRY_NONE);
    sdsfree(key);
    return o;
}

static int find_max_embeddable(const char *key) {
    sds k = sdsnew(key);
    int len;
    for (len = 1; len <= 256; len++) {
        robj *obj = createStringObject(NULL, len);
        obj = objectSetKeyAndExpire(obj, k, EXPIRY_NONE);
        int is_emb = (obj->encoding == OBJ_ENCODING_EMBSTR);
        decrRefCount(obj);
        if (!is_emb) break;
    }
    sdsfree(k);
    assert(len <= 256);
    return len - 1;
}

static void run_in_child(void (*fn)(void), const char *name) {
    fflush(stdout);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        fn();
        _exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("  PASS %s\n", name);
}

static void case_disabled_zero_cost(void) {
    server.aa_enabled = 0;
    server.forkless_infrastructure_enabled = 0;
    server.aa_embed_threshold_bytes = AA_EMBED_THRESHOLD_DEFAULT;
    aaInitServer();

    robj *o = make_kv("disabled-k", "value");
    assert(objectGetMetadataSize(o) == 0);
    assert(objectGetMetadata(o) == NULL);
    assert(aaGetKeyMeta(o) == NULL);

    /* Safe no-op when disabled. */
    aaStampKeyMeta(o, AA_HLC_PACK(100ULL, 1U), 7, AA_KEY_FLAG_IS_CRDT);
    assert(aaGetKeyMeta(o) == NULL);

    /* Default embed threshold stays 128 B. */
    const char *key = "k:123456789012345678901234567890";
    int max_default = find_max_embeddable(key);
    server.aa_embed_threshold_bytes = 0;
    int max_zero_fallback = find_max_embeddable(key);
    assert(max_default == max_zero_fallback);

    decrRefCount(o);
}

static void case_enabled_slot0_before_slot1_and_hlc(void) {
    server.aa_enabled = 1;
    server.aa_deployment_id = 7;
    server.aa_max_hlc_borrow_ms = AA_MAX_BORROW_MS_DEFAULT;
    server.aa_max_clock_skew_ms = AA_MAX_SKEW_MS_DEFAULT;
    server.aa_embed_threshold_bytes = 144;
    server.forkless_infrastructure_enabled = 1;

    /* Exact initServer() ordering: aaInitServer() registers Slot 0 before Slot 1. */
    aaInitServer();
    objectRegisterMetadataSlot(AA_META_SLOT_BGITER, sizeof(testBgIter));

    robj *o = make_kv("aa-k", "hello");
    assert(objectGetMetadataSize(o) == sizeof(aaKeyMeta) + sizeof(testBgIter));
    assert(objectGetMetadataSize(o) == 16);

    unsigned char *base = (unsigned char *)objectGetMetadata(o);
    aaKeyMeta *km = aaGetKeyMeta(o);
    testBgIter *bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert((unsigned char *)km == base);
    assert((unsigned char *)bg == base + sizeof(aaKeyMeta));

    uint64_t h1 = AA_HLC_PACK(50000ULL, 17U);
    aaStampKeyMeta(o, h1, 7, AA_KEY_FLAG_IS_CRDT | AA_KEY_FLAG_HAS_TTL_META | 0x03U);
    bg->iterator_epoch = 0x55AA1122U;

    km = aaGetKeyMeta(o);
    assert(km->hlc == h1);
    assert(km->deployment_id == 7);
    assert(km->flags == (AA_KEY_FLAG_IS_CRDT | AA_KEY_FLAG_HAS_TTL_META | 0x03U));
    assert(bg->iterator_epoch == 0x55AA1122U);

    /* Reallocation via expire + unembed preserves both Slot 0 and Slot 1. */
    o = objectSetExpire(o, 777777);
    objectUnembedVal(o);
    km = aaGetKeyMeta(o);
    bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(km->hlc == h1 && km->deployment_id == 7);
    assert(km->flags == (AA_KEY_FLAG_IS_CRDT | AA_KEY_FLAG_HAS_TTL_META | 0x03U));
    assert(bg->iterator_epoch == 0x55AA1122U);

    /* Explicit copy preserves aaKeyMeta on replacement. */
    robj *dst = make_kv("aa-dst", "replaced");
    objectCopyMetadata(dst, o);
    aaKeyMeta *dkm = aaGetKeyMeta(dst);
    testBgIter *dbg = (testBgIter *)objectGetMetadataSlot(dst, AA_META_SLOT_BGITER);
    assert(dkm->hlc == h1 && dkm->deployment_id == 7 && dkm->flags == km->flags);
    assert(dbg->iterator_epoch == 0x55AA1122U);

    /* Embed threshold honors server.aa_embed_threshold_bytes (144 > 128). */
    const char *key = "k:123456789012345678901234567890";
    int max_144 = find_max_embeddable(key);
    server.aa_embed_threshold_bytes = 128;
    int max_128 = find_max_embeddable(key);
    assert(max_144 == max_128 + 16);

    /* HLC wrappers operate on server.aa_clock. */
    int stalled = -1;
    uint64_t t1 = aaNextLocalHlc(&stalled);
    assert(stalled == 0);
    uint64_t t2 = aaNextLocalHlc(&stalled);
    assert(stalled == 0 && t2 > t1);
    assert(aaAdvanceLocalHlcPast(t2) == C_OK);
    uint64_t t3 = aaNextLocalHlc(&stalled);
    assert(stalled == 0 && t3 > t2);
    assert(aaAdvanceLocalHlcPast(UINT64_MAX) == C_ERR);

    /* Exhaust borrow cap and verify aaHlcBorrowExhausted(). */
    server.aa_max_hlc_borrow_ms = 0;
    uint64_t far_ms = (uint64_t)mstime() + 1000ULL;
    server.aa_clock.last_hlc = AA_HLC_PACK(far_ms, AA_HLC_LOGICAL_MASK);
    server.aa_clock.local_borrowed_ms = 0;
    assert(aaHlcBorrowExhausted() == 1);
    uint64_t stalled_t = aaNextLocalHlc(&stalled);
    assert(stalled == 1 && stalled_t == server.aa_clock.last_hlc);

    decrRefCount(o);
    decrRefCount(dst);
}

extern void initServerConfig(void);
extern void moduleInitModulesSystem(void);

static void case_dbsetvalue_preserves_metadata(void) {
    initServerConfig();
    moduleInitModulesSystem();
    server.aa_enabled = 1;
    server.aa_deployment_id = 3;
    server.forkless_infrastructure_enabled = 1;
    aaInitServer();
    objectRegisterMetadataSlot(AA_META_SLOT_BGITER, sizeof(testBgIter));

    serverDb *db = createDatabase(0);
    server.db = &db;
    server.dbnum = 1;

    robj *key = createStringObject("mykey", 5);
    robj *val1 = createStringObject("v1", 2);
    dbAdd(db, key, &val1);
    robj *stored1 = dbFind(db, objectGetVal(key));
    assert(stored1 != NULL);
    uint64_t h1 = AA_HLC_PACK(123456ULL, 9U);
    aaStampKeyMeta(stored1, h1, 3, AA_KEY_FLAG_HAS_TTL_META);
    ((testBgIter *)objectGetMetadataSlot(stored1, AA_META_SLOT_BGITER))->iterator_epoch = 42U;

    /* setKey with SETKEY_KEEPTTL overwrites via dbSetValue() and must preserve metadata. */
    robj *val2 = createStringObject("longer-replacement-value", 24);
    setKey(NULL, db, key, &val2, SETKEY_KEEPTTL);
    robj *stored2 = dbFind(db, objectGetVal(key));
    assert(stored2 != NULL);
    assert(strcmp((const char *)objectGetVal(stored2), "longer-replacement-value") == 0);
    aaKeyMeta *km = aaGetKeyMeta(stored2);
    testBgIter *bg = (testBgIter *)objectGetMetadataSlot(stored2, AA_META_SLOT_BGITER);
    assert(km != NULL && km->hlc == h1 && km->deployment_id == 3 && km->flags == AA_KEY_FLAG_HAS_TTL_META);
    assert(bg != NULL && bg->iterator_epoch == 42U);

    decrRefCount(key);
    _exit(0);
}

int main(void) {
    server.db = NULL;
    server.dbnum = 0;
    server.current_client = NULL;
    run_in_child(case_disabled_zero_cost, "disabled_zero_cost");
    run_in_child(case_enabled_slot0_before_slot1_and_hlc, "enabled_slot0_before_slot1_and_hlc");
    run_in_child(case_dbsetvalue_preserves_metadata, "dbsetvalue_preserves_metadata");
    printf("PASS test_aa_keymeta (3/3 isolated cases)\n");
    return 0;
}
