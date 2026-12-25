/* Standalone regression test for fail-closed shared OBJ_MODULE duplication.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_obj_module_dup.c -o /tmp/test_obj_module_dup.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_obj_module_dup.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_obj_module_dup
 *   /tmp/test_obj_module_dup
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "module.h"

/* Mirrors struct ValkeyModuleKeyOptCtx in src/module.c:446. */
struct ValkeyModuleKeyOptCtx {
    struct serverObject *from_key, *to_key;
    int from_dbid, to_dbid;
};

extern void *moduleTypeCopyValue(moduleType *mt, robj *fromkey, robj *tokey, int dbid, void *value);
extern robj *objectSetKeyAndExpireWithDb(robj *o, const_sds key, long long expire, int dbid);

typedef struct testModPayload {
    uint64_t magic;
    int dbid_seen;
    int free_count;
} testModPayload;

static int g_copy2_calls = 0;
static int g_copy1_calls = 0;
static int g_free_calls = 0;
static int g_copy2_should_fail = 0;
static int g_last_from_db = -1;
static int g_last_to_db = -1;
static char g_last_from_key[64];
static char g_last_to_key[64];

static void record_key_name(char *dst, size_t cap, robj *key) {
    if (!key || !objectGetVal(key)) {
        dst[0] = '\0';
        return;
    }
    const char *s = (const char *)objectGetVal(key);
    size_t n = sdslen((sds)s);
    if (n >= cap) n = cap - 1;
    memcpy(dst, s, n);
    dst[n] = '\0';
}

static void *copy2_cb(struct ValkeyModuleKeyOptCtx *ctx, const void *value) {
    g_copy2_calls++;
    g_last_from_db = ctx->from_dbid;
    g_last_to_db = ctx->to_dbid;
    record_key_name(g_last_from_key, sizeof(g_last_from_key), ctx->from_key);
    record_key_name(g_last_to_key, sizeof(g_last_to_key), ctx->to_key);
    if (g_copy2_should_fail) return NULL;
    const testModPayload *src = (const testModPayload *)value;
    testModPayload *dup = zmalloc(sizeof(*dup));
    *dup = *src;
    dup->dbid_seen = ctx->to_dbid;
    return dup;
}

static void *copy1_cb(robj *fromkey, robj *tokey, const void *value) {
    g_copy1_calls++;
    record_key_name(g_last_from_key, sizeof(g_last_from_key), fromkey);
    record_key_name(g_last_to_key, sizeof(g_last_to_key), tokey);
    const testModPayload *src = (const testModPayload *)value;
    testModPayload *dup = zmalloc(sizeof(*dup));
    *dup = *src;
    return dup;
}

static void free_cb(void *value) {
    g_free_calls++;
    zfree(value);
}

static robj *make_shared_module_obj(moduleType *mt, uint64_t magic) {
    testModPayload *p = zcalloc(sizeof(*p));
    p->magic = magic;
    moduleValue *mv = zmalloc(sizeof(*mv));
    mv->type = mt;
    mv->value = p;
    robj *o = createObject(OBJ_MODULE, mv);
    incrRefCount(o); /* make shared (refcount == 2) */
    return o;
}

static void test_module_type_copy_value_direct(void) {
    moduleType mt = {0};
    valkey_strlcpy(mt.name, "test-copy", sizeof(mt.name));
    mt.copy = copy1_cb;
    mt.copy2 = copy2_cb;
    testModPayload src = {.magic = 0x1122334455667788ULL, .dbid_seen = -1};
    robj fk, tk;
    sds fks = sdsnew("src-k");
    sds tks = sdsnew("dst-k");
    initStaticStringObject(fk, fks);
    initStaticStringObject(tk, tks);

    assert(moduleTypeCopyValue(NULL, &fk, &tk, 3, &src) == NULL);
    assert(moduleTypeCopyValue(&mt, &fk, &tk, 3, NULL) == NULL);

    g_copy2_calls = g_copy1_calls = g_copy2_should_fail = 0;
    testModPayload *d2 = (testModPayload *)moduleTypeCopyValue(&mt, &fk, &tk, 3, &src);
    assert(d2 != NULL && d2 != &src);
    assert(g_copy2_calls == 1 && g_copy1_calls == 0);
    assert(d2->magic == src.magic && d2->dbid_seen == 3);
    assert(g_last_from_db == 3 && g_last_to_db == 3);
    assert(strcmp(g_last_from_key, "src-k") == 0 && strcmp(g_last_to_key, "dst-k") == 0);
    zfree(d2);

    mt.copy2 = NULL;
    testModPayload *d1 = (testModPayload *)moduleTypeCopyValue(&mt, &fk, &tk, 4, &src);
    assert(d1 != NULL && d1 != &src);
    assert(g_copy1_calls == 1 && d1->magic == src.magic);
    zfree(d1);

    mt.copy = NULL;
    assert(moduleTypeCopyValue(&mt, &fk, &tk, 4, &src) == NULL);

    sdsfree(fks);
    sdsfree(tks);
}

static void test_shared_copy2_and_copy1_deep_duplicate(void) {
    moduleType mt = {0};
    valkey_strlcpy(mt.name, "test-dup2", sizeof(mt.name));
    mt.copy2 = copy2_cb;
    mt.free = free_cb;

    g_copy2_calls = g_copy2_should_fail = g_free_calls = 0;
    robj *orig = make_shared_module_obj(&mt, 0xCAFEBABE12345678ULL);
    sds k = sdsnew("modkey");
    robj *dup = objectSetKeyAndExpireWithDb(orig, k, 5000, 7);
    assert(dup != NULL && dup != orig);
    assert(g_copy2_calls == 1 && g_last_from_db == 7 && g_last_to_db == 7);
    assert(objectGetRefcount(orig) == 1 && objectGetRefcount(dup) == 1);

    moduleValue *omv = (moduleValue *)objectGetVal(orig);
    moduleValue *dmv = (moduleValue *)objectGetVal(dup);
    assert(omv != dmv && omv->value != dmv->value);
    assert(((testModPayload *)dmv->value)->magic == 0xCAFEBABE12345678ULL);
    assert(((testModPayload *)dmv->value)->dbid_seen == 7);

    /* Mutating the duplicate does not alias the original. */
    ((testModPayload *)dmv->value)->magic = 0x1ULL;
    assert(((testModPayload *)omv->value)->magic == 0xCAFEBABE12345678ULL);

    /* objectSetExpireWithDb on a shared copyable OBJ_MODULE also duplicates safely. */
    incrRefCount(dup);
    robj *with_exp = objectSetExpireWithDb(dup, 9999, 7);
    assert(with_exp == dup); /* already had expire: updated in place */
    assert(objectGetExpire(dup) == 9999);
    decrRefCount(dup);

    decrRefCount(dup);
    decrRefCount(orig);
    assert(g_free_calls == 2);

    /* v1 copy fallback works cleanly too. */
    mt.copy2 = NULL;
    mt.copy = copy1_cb;
    g_copy1_calls = g_free_calls = 0;
    robj *orig1 = make_shared_module_obj(&mt, 0xABCDULL);
    robj *dup1 = objectSetKeyAndExpireWithDb(orig1, k, EXPIRY_NONE, 2);
    assert(dup1 != NULL && dup1 != orig1 && g_copy1_calls == 1);
    decrRefCount(dup1);
    decrRefCount(orig1);
    assert(g_free_calls == 2);

    sdsfree(k);
}

static void test_shared_uncopyable_fails_closed(void) {
    moduleType mt_nocopy = {0};
    valkey_strlcpy(mt_nocopy.name, "no-copy", sizeof(mt_nocopy.name));
    mt_nocopy.free = free_cb;

    g_free_calls = 0;
    robj *orig = make_shared_module_obj(&mt_nocopy, 0xDEADULL);
    sds k = sdsnew("nocopy-k");

    assert(objectSetKeyAndExpireWithDb(orig, k, 1234, 5) == NULL);
    assert(objectGetRefcount(orig) == 2);
    assert(objectSetExpireWithDb(orig, 1234, 5) == NULL);
    assert(objectGetRefcount(orig) == 2);

    /* Failing copy2 callback also fails closed without freeing or aliasing orig. */
    mt_nocopy.copy2 = copy2_cb;
    g_copy2_should_fail = 1;
    g_copy2_calls = 0;
    assert(objectSetKeyAndExpireWithDb(orig, k, 1234, 5) == NULL);
    assert(g_copy2_calls == 1);
    assert(objectGetRefcount(orig) == 2);

    decrRefCount(orig);
    decrRefCount(orig);
    assert(g_free_calls == 1);

    /* Single-owner (refcount == 1) uncopyable module moves without invoking copy2. */
    mt_nocopy.copy2 = NULL;
    g_free_calls = 0;
    testModPayload *p = zcalloc(sizeof(*p));
    p->magic = 0x55AAULL;
    moduleValue *mv = zmalloc(sizeof(*mv));
    mv->type = &mt_nocopy;
    mv->value = p;
    robj *solo = createObject(OBJ_MODULE, mv);
    robj *moved = objectSetKeyAndExpireWithDb(solo, k, 4321, 1);
    assert(moved != NULL && objectGetVal(moved) == mv);
    assert(objectGetExpire(moved) == 4321);
    decrRefCount(moved);
    assert(g_free_calls == 1);

    sdsfree(k);
}

int main(void) {
    server.db = NULL;
    server.dbnum = 0;
    server.current_client = NULL;
    server.logfile = (char *)"";
    server.verbosity = LL_NOTHING;
    test_module_type_copy_value_direct();
    printf("  PASS module_type_copy_value_direct\n");
    test_shared_copy2_and_copy1_deep_duplicate();
    printf("  PASS shared_copy2_and_copy1_deep_duplicate\n");
    test_shared_uncopyable_fails_closed();
    printf("  PASS shared_uncopyable_fails_closed\n");
    printf("PASS test_obj_module_dup (3/3 groups)\n");
    return 0;
}
