/* Standalone unit test for canonical 16,384-slot RLE bitmap codec.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_slot_bitmap_rle.c -o /tmp/test_slot_bitmap_rle.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_slot_bitmap_rle.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_slot_bitmap_rle
 *   /tmp/test_slot_bitmap_rle
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa_lineage.h"

static void set_bit(uint8_t bmp[AA_SLOT_BITMAP_BYTES], int slot) {
    bmp[slot >> 3] |= (uint8_t)(1U << (slot & 7));
}

static void case_roundtrip(void) {
    uint8_t bmp[AA_SLOT_BITMAP_BYTES], dec[AA_SLOT_BITMAP_BYTES];

    /* Empty bitmap encodes to "-" and decodes to all zero. */
    memset(bmp, 0, sizeof(bmp));
    sds rle = aaSlotBitmapEncodeRle(bmp);
    assert(strcmp(rle, "-") == 0);
    assert(aaSlotBitmapDecodeRle(rle, sdslen(rle), dec) == C_OK);
    assert(memcmp(bmp, dec, sizeof(bmp)) == 0);
    sdsfree(rle);

    /* Full bitmap encodes to "0-16383". */
    memset(bmp, 0xFF, sizeof(bmp));
    rle = aaSlotBitmapEncodeRle(bmp);
    assert(strcmp(rle, "0-16383") == 0);
    assert(aaSlotBitmapDecodeRle(rle, sdslen(rle), dec) == C_OK);
    assert(memcmp(bmp, dec, sizeof(bmp)) == 0);
    sdsfree(rle);

    /* Boundaries 0 and 16383 plus an interior run. */
    memset(bmp, 0, sizeof(bmp));
    set_bit(bmp, 0);
    set_bit(bmp, 100);
    set_bit(bmp, 101);
    set_bit(bmp, 102);
    set_bit(bmp, 16383);
    rle = aaSlotBitmapEncodeRle(bmp);
    assert(strcmp(rle, "0,100-102,16383") == 0);
    assert(aaSlotBitmapDecodeRle(rle, sdslen(rle), dec) == C_OK);
    assert(memcmp(bmp, dec, sizeof(bmp)) == 0);
    assert(aaSlotBitmapTest(dec, 0) == 1);
    assert(aaSlotBitmapTest(dec, 1) == 0);
    assert(aaSlotBitmapTest(dec, 101) == 1);
    assert(aaSlotBitmapTest(dec, 16383) == 1);
    assert(aaSlotBitmapTest(dec, -1) == 0);
    assert(aaSlotBitmapTest(dec, 16384) == 0);
    sdsfree(rle);

    /* Alternating even slots round-trip identically. */
    memset(bmp, 0, sizeof(bmp));
    for (int s = 0; s < 16384; s += 2) set_bit(bmp, s);
    rle = aaSlotBitmapEncodeRle(bmp);
    assert(aaSlotBitmapDecodeRle(rle, sdslen(rle), dec) == C_OK);
    assert(memcmp(bmp, dec, sizeof(bmp)) == 0);
    sdsfree(rle);

    /* Standalone aaSlotBitmapGetSelf marks all 16384 slots owned. */
    server.cluster_enabled = 0;
    server.cluster = NULL;
    aaSlotBitmapGetSelf(dec);
    memset(bmp, 0xFF, sizeof(bmp));
    assert(memcmp(bmp, dec, sizeof(bmp)) == 0);
    printf("  PASS slot_bitmap_roundtrip\n");
}

static void case_malformed_rejected(void) {
    uint8_t dec[AA_SLOT_BITMAP_BYTES];
    const char *bad[] = {
        "",
        "0-0",
        "5-3",
        "0,1",
        "1-3,4-6",
        "1,1",
        "3,1",
        "01",
        "0-05",
        "16384",
        "0-16384",
        "0,",
        ",0",
        "0,,2",
        "0-2-4",
        "abc",
        "99999999999999999999999",
        " 0",
        "0 ",
        "--",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(aaSlotBitmapDecodeRle(bad[i], strlen(bad[i]), dec) == C_ERR);
    }
    assert(aaSlotBitmapDecodeRle(NULL, 0, dec) == C_ERR);
    assert(aaSlotBitmapDecodeRle("0", 1, NULL) == C_ERR);
    printf("  PASS slot_bitmap_malformed_rejected\n");
}

int main(void) {
    case_roundtrip();
    case_malformed_rejected();
    printf("PASS test_slot_bitmap_rle (2/2 cases)\n");
    return 0;
}
