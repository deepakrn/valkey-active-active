/* Standalone unit test for seen_mask/overflow merge and wire-only trailer injection.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_seen_mask_overflow.c -o /tmp/test_seen_mask_overflow.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_seen_mask_overflow.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_seen_mask_overflow
 *   /tmp/test_seen_mask_overflow
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa.h"

static void case_overflow_contains_and_merge(void) {
    uint16_t a[] = {65, 70, 65};
    uint16_t b[] = {70, 80, 65534};
    uint16_t out[AA_MAX_DEPLOYMENT_OVERFLOW];
    size_t out_len = 0;

    assert(aaDeploymentOverflowContains(NULL, 0, 65) == 0);
    assert(aaDeploymentOverflowContains(a, 3, 64) == 0);
    assert(aaDeploymentOverflowContains(a, 3, 65) == 1);
    assert(aaDeploymentOverflowContains(a, 3, 71) == 0);

    assert(aaDeploymentOverflowMerge(a, 3, b, 3, 90, out, &out_len) == C_OK);
    assert(out_len == 5);
    assert(out[0] == 65 && out[1] == 70 && out[2] == 80 && out[3] == 65534 && out[4] == 90);

    /* Region <= 64 in overflow list or 65535 must be rejected. */
    uint16_t bad_low[] = {64};
    uint16_t bad_high[] = {65535};
    assert(aaDeploymentOverflowMerge(bad_low, 1, NULL, 0, 0, out, &out_len) == C_ERR);
    assert(aaDeploymentOverflowMerge(bad_high, 1, NULL, 0, 0, out, &out_len) == C_ERR);

    /* Adding a 65th distinct >=65 region fails closed. */
    uint16_t full[AA_MAX_DEPLOYMENT_OVERFLOW];
    for (size_t i = 0; i < AA_MAX_DEPLOYMENT_OVERFLOW; i++) {
        full[i] = (uint16_t)(65 + i);
    }
    assert(aaDeploymentOverflowMerge(full, AA_MAX_DEPLOYMENT_OVERFLOW, NULL, 0, 65 + 63, out, &out_len) == C_OK);
    assert(out_len == AA_MAX_DEPLOYMENT_OVERFLOW);
    assert(aaDeploymentOverflowMerge(full, AA_MAX_DEPLOYMENT_OVERFLOW, NULL, 0, 65 + 64, out, &out_len) == C_ERR);
    printf("  PASS overflow_contains_and_merge\n");
}

static void case_append_wire_only_overflow(void) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = 0x11;
    sid.raw[15] = 0x22;

    aaFrameHdrV4 hdr = {0};
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = AA_OP_LWW_BLIND;
    hdr.deployment_id = 65;
    hdr.dbid = 0;
    hdr.flags = AA_FLAG_HAS_VAL_HLC;
    hdr.hlc = 0x0000123400000001ULL;
    hdr.seen_mask = AA_DEPLOYMENT_MASK_BIT(1);
    hdr.failover_epoch = 3;
    hdr.origin_offset = 42;
    hdr.shard_id_kind = AA_SHARD_ID_UUID4;
    memcpy(hdr.shard_id_raw, sid.raw, sizeof(sid.raw));
    memset(hdr.origin_replid, 'a', AA_REPLID_SIZE);

    robj *sub[3];
    sub[0] = createRawStringObject("SET", 3);
    sub[1] = createRawStringObject("k", 1);
    sub[2] = createRawStringObject("v", 1);

    sds canon = aaBuildFrameRespV4(&hdr, 0, 9999, NULL, 0, sub, 3);
    assert(canon != NULL);

    /* No overflow regions -> byte-identical frame, AA_FLAG_HAS_DEPLOYMENT_OVERFLOW stays clear. */
    sds no_ov = NULL;
    assert(aaAppendDeploymentOverflowToFrame(canon, sdslen(canon), NULL, 0, 12, &no_ov) == C_OK);
    assert(sdslen(no_ov) == sdslen(canon));
    assert(memcmp(no_ov, canon, sdslen(canon)) == 0);

    /* Adding regions >=65 injects overflow bulk string after val_hlc without altering offset. */
    uint16_t existing[] = {65};
    sds wire = NULL;
    assert(aaAppendDeploymentOverflowToFrame(canon, sdslen(canon), existing, 1, 130, &wire) == C_OK);

    aaFrameHdrV4 decoded = {0};
    size_t hdr_off = 0;
    assert(aaExtractHdrFromRawFrame(wire, sdslen(wire), &hdr_off, &decoded) == 1);
    assert((decoded.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);
    assert((decoded.flags & AA_FLAG_HAS_VAL_HLC) != 0);
    assert(decoded.origin_offset == 42);
    assert(decoded.seen_mask == AA_DEPLOYMENT_MASK_BIT(1));

    /* Expect *7 header (AAFRAME, hdr, val_hlc, overflow, SET, k, v) with 4-byte LE [65, 130]. */
    assert(strncmp(wire, "*7\r\n", 4) == 0);
    const char *expected_ov = "$4\r\n\x41\x00\x82\x00\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n";
    size_t tail_len = strlen("$4\r\n") + 4 + strlen("\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n");
    assert(sdslen(wire) > tail_len);
    assert(memcmp(wire + sdslen(wire) - tail_len, expected_ov, tail_len) == 0);

    sdsfree(wire);
    sdsfree(no_ov);
    sdsfree(canon);
    for (int i = 0; i < 3; i++) decrRefCount(sub[i]);
    printf("  PASS append_wire_only_overflow\n");
}

int main(void) {
    case_overflow_contains_and_merge();
    case_append_wire_only_overflow();
    printf("PASS test_seen_mask_overflow (2/2 cases)\n");
    return 0;
}
