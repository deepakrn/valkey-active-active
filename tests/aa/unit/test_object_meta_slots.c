/* Standalone unit test for composable object metadata slot registry (src/object.c).
 *
 * Build & run from repository root after building src/libvalkey.a:
 *   make -C src -j$(nproc) BUILD_TLS=yes valkey-server libvalkey.a
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *     -Isrc -c tests/aa/unit/test_object_meta_slots.c -o /tmp/test_object_meta_slots.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_object_meta_slots.o src/libvalkey.a \
 *     deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *     deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *     deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *     -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_object_meta_slots
 *   /tmp/test_object_meta_slots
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

typedef struct testSlot0 {
    uint64_t hlc;
    uint16_t deployment_id;
    uint16_t flags;
} __attribute__((packed)) testSlot0;

typedef struct testBgIter {
    uint32_t iterator_epoch;
} testBgIter;

static robj *make_kv(const char *k, const char *v, long long expire) {
    sds key = sdsnew(k);
    robj *val = createStringObject(v, strlen(v));
    robj *o = objectSetKeyAndExpire(val, key, expire);
    sdsfree(key);
    return o;
}

static int find_max_embeddable(const char *key, long long expire) {
    sds k = sdsnew(key);
    int len;
    for (len = 1; len <= 256; len++) {
        robj *obj = createStringObject(NULL, len);
        obj = objectSetKeyAndExpire(obj, k, expire);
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

static void case_disabled_zero_overhead(void) {
    robj *o = make_kv("foo", "bar", EXPIRY_NONE);
    assert(objectGetMetadataSize(o) == 0);
    assert(objectGetMetadata(o) == NULL);
    assert(objectGetMetadataSlot(o, AA_META_SLOT_KEY) == NULL);
    assert(objectGetMetadataSlot(o, AA_META_SLOT_BGITER) == NULL);
    assert(objectGetMetadataSlot(o, -1) == NULL);
    assert(objectGetMetadataSlot(o, AA_META_SLOT_MAX) == NULL);
    decrRefCount(o);
}

static void case_legacy_compat_and_realloc(void) {
    const char *key = "k:123456789012345678901234567890";
    int max_without = find_max_embeddable(key, EXPIRY_NONE);

    objectSetMetadataSize(sizeof(testBgIter));
    /* Idempotent repeat registration is allowed. */
    objectSetMetadataSize(sizeof(testBgIter));
    objectRegisterMetadataSlot(AA_META_SLOT_BGITER, sizeof(testBgIter));

    int max_with = find_max_embeddable(key, EXPIRY_NONE);
    assert(max_with < max_without);

    /* Object without embedded key carries no metadata. */
    robj *no_key = createStringObject("nokey", 5);
    assert(objectGetMetadataSize(no_key) == 0);
    assert(objectGetMetadata(no_key) == NULL);
    assert(objectGetMetadataSlot(no_key, AA_META_SLOT_BGITER) == NULL);
    decrRefCount(no_key);

    /* Single-slot legacy registration maps to AA_META_SLOT_BGITER. */
    robj *o = make_kv("alpha", "hello-world", EXPIRY_NONE);
    assert(objectGetMetadataSize(o) == sizeof(testBgIter));
    assert(objectGetMetadata(o) == objectGetMetadataSlot(o, AA_META_SLOT_BGITER));
    assert(objectGetMetadataSlot(o, AA_META_SLOT_KEY) == NULL);
    assert(objectGetMetadataSlot(o, 2) == NULL);
    assert(objectGetMetadataSlot(o, -1) == NULL);
    assert(objectGetMetadataSlot(o, AA_META_SLOT_MAX) == NULL);

    testBgIter *bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(bg->iterator_epoch == 0);
    bg->iterator_epoch = 0x12345678U;

    /* Adding an expire reallocates the object and must preserve iterator_epoch. */
    o = objectSetExpire(o, 999999);
    bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(bg != NULL && bg->iterator_epoch == 0x12345678U);

    /* Unembedding the value shifts embedded bytes and must preserve iterator_epoch. */
    objectUnembedVal(o);
    bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(bg != NULL && bg->iterator_epoch == 0x12345678U);
    assert(strcmp((const char *)objectGetVal(o), "hello-world") == 0);

    /* Explicit copy preserves metadata independently. */
    robj *dst = make_kv("beta", "other", EXPIRY_NONE);
    objectCopyMetadata(dst, o);
    assert(((testBgIter *)objectGetMetadataSlot(dst, AA_META_SLOT_BGITER))->iterator_epoch == 0x12345678U);
    ((testBgIter *)objectGetMetadataSlot(dst, AA_META_SLOT_BGITER))->iterator_epoch = 0xCAFEBABEU;
    assert(((testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER))->iterator_epoch == 0x12345678U);

    decrRefCount(o);
    decrRefCount(dst);
}

static void case_dual_slots_key_then_bgiter(void) {
    objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(testSlot0));
    objectRegisterMetadataSlot(AA_META_SLOT_BGITER, sizeof(testBgIter));

    robj *o = make_kv("slotkey", "payload", EXPIRY_NONE);
    assert(objectGetMetadataSize(o) == sizeof(testSlot0) + sizeof(testBgIter));

    unsigned char *base = (unsigned char *)objectGetMetadata(o);
    unsigned char *s0 = (unsigned char *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
    unsigned char *s1 = (unsigned char *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(s0 == base);
    assert(s1 == base + sizeof(testSlot0));

    testSlot0 *kmeta = (testSlot0 *)s0;
    testBgIter *bg = (testBgIter *)s1;
    kmeta->hlc = 0x0102030405060708ULL;
    kmeta->deployment_id = 42;
    kmeta->flags = 0x0305;
    bg->iterator_epoch = 0xAABBCCDDU;

    /* Mutating Slot 1 leaves Slot 0 intact and vice versa. */
    assert(kmeta->hlc == 0x0102030405060708ULL);
    assert(kmeta->deployment_id == 42 && kmeta->flags == 0x0305);
    assert(bg->iterator_epoch == 0xAABBCCDDU);

    /* Realloc via expire + unembed preserves both slots. */
    o = objectSetExpire(o, 123456);
    objectUnembedVal(o);
    kmeta = (testSlot0 *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
    bg = (testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    assert(kmeta->hlc == 0x0102030405060708ULL && kmeta->deployment_id == 42 && kmeta->flags == 0x0305);
    assert(bg->iterator_epoch == 0xAABBCCDDU);

    /* Copy preserves both slots. */
    robj *dst = make_kv("dstkey", "val", EXPIRY_NONE);
    objectCopyMetadata(dst, o);
    testSlot0 *dk = (testSlot0 *)objectGetMetadataSlot(dst, AA_META_SLOT_KEY);
    testBgIter *db = (testBgIter *)objectGetMetadataSlot(dst, AA_META_SLOT_BGITER);
    assert(dk->hlc == 0x0102030405060708ULL && dk->deployment_id == 42 && dk->flags == 0x0305);
    assert(db->iterator_epoch == 0xAABBCCDDU);

    decrRefCount(o);
    decrRefCount(dst);
}

static void case_dual_slots_reverse_order_disjoint(void) {
    objectRegisterMetadataSlot(AA_META_SLOT_BGITER, sizeof(testBgIter));
    objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(testSlot0));

    robj *o = make_kv("rev", "val", EXPIRY_NONE);
    unsigned char *base = (unsigned char *)objectGetMetadata(o);
    unsigned char *s1 = (unsigned char *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER);
    unsigned char *s0 = (unsigned char *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
    assert(objectGetMetadataSize(o) == sizeof(testSlot0) + sizeof(testBgIter));
    assert(s1 == base);
    assert(s0 == base + sizeof(testBgIter));

    ((testBgIter *)s1)->iterator_epoch = 777U;
    ((testSlot0 *)s0)->hlc = 999999ULL;
    assert(((testBgIter *)objectGetMetadataSlot(o, AA_META_SLOT_BGITER))->iterator_epoch == 777U);
    assert(((testSlot0 *)objectGetMetadataSlot(o, AA_META_SLOT_KEY))->hlc == 999999ULL);

    decrRefCount(o);
}

int main(void) {
    server.db = NULL;
    server.dbnum = 0;
    server.current_client = NULL;
    server.maxmemory = 0;
    run_in_child(case_disabled_zero_overhead, "disabled_zero_overhead");
    run_in_child(case_legacy_compat_and_realloc, "legacy_compat_and_realloc");
    run_in_child(case_dual_slots_key_then_bgiter, "dual_slots_key_then_bgiter");
    run_in_child(case_dual_slots_reverse_order_disjoint, "dual_slots_reverse_order_disjoint");
    printf("PASS test_object_meta_slots (4/4 isolated cases)\n");
    return 0;
}
