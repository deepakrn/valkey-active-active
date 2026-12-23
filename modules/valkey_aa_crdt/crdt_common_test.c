/* Standalone ASan/UBSan tests for crdt_common.h wire, varint, hash, and allocator helpers.
 * Build/run from modules/valkey_aa_crdt/:
 *   make test-common
 * or:
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror \
 *     -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 \
 *     -I../../src crdt_common_test.c -o crdt_common_test
 *   ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./crdt_common_test
 */
#include "crdt_common.h"

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

static size_t g_alloc_calls = 0;
static size_t g_calloc_calls = 0;
static size_t g_realloc_calls = 0;
static size_t g_free_calls = 0;
static size_t g_usable_calls = 0;

static void *hook_alloc(size_t sz) {
    g_alloc_calls++;
    return malloc(sz);
}

static void *hook_calloc(size_t n, size_t sz) {
    g_calloc_calls++;
    return calloc(n, sz);
}

static void *hook_realloc(void *p, size_t sz) {
    g_realloc_calls++;
    return realloc(p, sz);
}

static void hook_free(void *p) {
    g_free_calls++;
    free(p);
}

static size_t hook_usable(void *p) {
    g_usable_calls++;
    return p ? 1234 : 0;
}

static void test_allocator_hooks_and_strdup(void) {
    /* Default libc fallback */
    g_crdt_alloc = (crdtAllocators){0};
    void *p = crdt_malloc(32);
    assert(p != NULL);
    assert(crdt_usable(p, 32) == 32);
    assert(crdt_usable(NULL, 99) == 0);
    crdt_free(p);
    crdt_free(NULL);

    char *empty = crdt_strdup_n("", 0);
    assert(empty != NULL && empty[0] == '\0');
    crdt_free(empty);

    const char raw[4] = {'a', '\0', 'b', 'c'};
    char *bin = crdt_strdup_n(raw, sizeof(raw));
    assert(bin != NULL && memcmp(bin, raw, sizeof(raw)) == 0 && bin[4] == '\0');
    crdt_free(bin);

    /* Custom hook interception */
    g_alloc_calls = g_calloc_calls = g_realloc_calls = g_free_calls = g_usable_calls = 0;
    g_crdt_alloc = (crdtAllocators){
        .alloc = hook_alloc,
        .calloc_fn = hook_calloc,
        .realloc_fn = hook_realloc,
        .free_fn = hook_free,
        .usable_size = hook_usable,
    };
    void *h1 = crdt_malloc(16);
    void *h2 = crdt_calloc(4, 8);
    h1 = crdt_realloc(h1, 64);
    assert(h1 != NULL && h2 != NULL);
    assert(crdt_usable(h1, 64) == 1234);
    crdt_free(h1);
    crdt_free(h2);
    assert(g_alloc_calls == 1 && g_calloc_calls == 1 && g_realloc_calls == 1);
    assert(g_free_calls == 2 && g_usable_calls == 1);
    g_crdt_alloc = (crdtAllocators){0};

    printf("[PASS] test_allocator_hooks_and_strdup\n");
}

static void test_buf_and_reader_roundtrip(void) {
    crdtBuf b;
    crdtBufInit(&b);

    assert(crdtBufPutU8(&b, 0xAB));
    assert(crdtBufPutU16(&b, 0x1234));
    assert(crdtBufPutU64(&b, 0x0102030405060708ULL));
    assert(crdtBufPutI64(&b, -9876543210123LL));

    const uint64_t uvals[] = {0, 1, 127, 128, 16383, 16384, UINT64_MAX};
    for (size_t i = 0; i < sizeof(uvals) / sizeof(uvals[0]); i++) {
        assert(crdtBufPutULEB128(&b, uvals[i]));
    }

    const int64_t svals[] = {0, -1, 1, -64, 63, INT64_MIN, INT64_MAX};
    for (size_t i = 0; i < sizeof(svals) / sizeof(svals[0]); i++) {
        assert(crdtBufPutSLEB128(&b, svals[i]));
    }

    char big[100];
    memset(big, 'x', sizeof(big));
    assert(crdtBufPutLenBytes(&b, big, sizeof(big)));
    assert(crdtBufPutLenBytes(&b, "", 0));

    /* Check exact LE byte order for U16/U64 */
    assert(b.data[0] == 0xAB);
    assert(b.data[1] == 0x34 && b.data[2] == 0x12);
    assert(b.data[3] == 0x08 && b.data[10] == 0x01);

    crdtReader r;
    crdtReaderInit(&r, b.data, b.len);

    uint8_t u8 = 0;
    uint16_t u16 = 0;
    uint64_t u64 = 0;
    int64_t i64 = 0;
    assert(crdtReadU8(&r, &u8) && u8 == 0xAB);
    assert(crdtReadU16(&r, &u16) && u16 == 0x1234);
    assert(crdtReadU64(&r, &u64) && u64 == 0x0102030405060708ULL);
    assert(crdtReadI64(&r, &i64) && i64 == -9876543210123LL);

    for (size_t i = 0; i < sizeof(uvals) / sizeof(uvals[0]); i++) {
        uint64_t got = 0;
        assert(crdtReadULEB128(&r, &got) && got == uvals[i]);
    }
    for (size_t i = 0; i < sizeof(svals) / sizeof(svals[0]); i++) {
        int64_t got = 0;
        assert(crdtReadSLEB128(&r, &got) && got == svals[i]);
    }

    const char *ptr = NULL;
    size_t len = 0;
    assert(crdtReadLenBytes(&r, &ptr, &len) && len == sizeof(big) && memcmp(ptr, big, sizeof(big)) == 0);
    assert(crdtReadLenBytes(&r, &ptr, &len) && len == 0);
    assert(r.p == r.end);

    /* Bounds & truncation checks */
    assert(!crdtReadU8(&r, &u8));
    assert(!crdtReadU16(&r, &u16));
    assert(!crdtReadU64(&r, &u64));
    assert(!crdtReadI64(&r, &i64));
    assert(!crdtReadULEB128(&r, &u64));
    assert(!crdtReadSLEB128(&r, &i64));
    assert(!crdtReadLenBytes(&r, &ptr, &len));

    /* Truncated multi-byte values and length overflow */
    const uint8_t short7[7] = {1, 2, 3, 4, 5, 6, 7};
    crdtReaderInit(&r, short7, sizeof(short7));
    assert(!crdtReadU64(&r, &u64));

    const uint8_t bad_varint[11] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01};
    crdtReaderInit(&r, bad_varint, sizeof(bad_varint));
    assert(!crdtReadULEB128(&r, &u64));

    const uint8_t bad_len[2] = {0x05, 0xAA};
    crdtReaderInit(&r, bad_len, sizeof(bad_len));
    assert(!crdtReadLenBytes(&r, &ptr, &len));

    crdtBufFree(&b);
    printf("[PASS] test_buf_and_reader_roundtrip\n");
}

static void test_hashes_and_hlc_helpers(void) {
    uint64_t h1 = crdtHashBytes("alpha", 5);
    uint64_t h2 = crdtHashBytes("alpha", 5);
    uint64_t h3 = crdtHashBytes("beta", 4);
    assert(h1 != 0 && h1 == h2 && h1 != h3);

    assert(crdtReplidTag64(NULL) == 0);
    assert(crdtReplidTag64("") == 0);
    assert(crdtReplidTag64("-") == 0);
    assert(crdtReplidTag64("0000000000000000000000000000000000000000") == 0);
    uint64_t t1 = crdtReplidTag64("0123456789abcdef0123456789abcdef01234567");
    uint64_t t2 = crdtReplidTag64("fedcba9876543210fedcba9876543210fedcba98");
    assert(t1 != 0 && t2 != 0 && t1 != t2);

    uint64_t hlc = 100;
    uint16_t reg = 1;
    assert(!crdtMaxHlcUpdate(&hlc, &reg, 99, 5) && hlc == 100 && reg == 1);
    assert(!crdtMaxHlcUpdate(&hlc, &reg, 100, 1) && hlc == 100 && reg == 1);
    assert(crdtMaxHlcUpdate(&hlc, &reg, 100, 2) && hlc == 100 && reg == 2);
    assert(crdtMaxHlcUpdate(&hlc, &reg, 101, 1) && hlc == 101 && reg == 1);

    uint64_t bases[] = {0, 1000, UINT64_MAX - 5};
    uint64_t targets[] = {0, 500, 1000, 1500, UINT64_MAX};
    for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
        for (size_t j = 0; j < sizeof(targets) / sizeof(targets[0]); j++) {
            int64_t d = crdtHlcDelta(targets[j], bases[i]);
            assert(crdtHlcApplyDelta(bases[i], d) == targets[j]);
        }
    }

    printf("[PASS] test_hashes_and_hlc_helpers\n");
}

int main(void) {
    test_allocator_hooks_and_strdup();
    test_buf_and_reader_roundtrip();
    test_hashes_and_hlc_helpers();
    printf("All 3 crdt_common tests passed!\n");
    return 0;
}
