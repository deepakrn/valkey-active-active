/* Standalone unit test for 104-byte little-endian aaFrameHdrV4 codecs and RESP builder.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_frame_hdr_v4.c -o /tmp/test_frame_hdr_v4.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_frame_hdr_v4.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_frame_hdr_v4
 *   /tmp/test_frame_hdr_v4
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"

AA_STATIC_ASSERT(sizeof(aaFrameHdr) == 24, "legacy v1 reject size");
AA_STATIC_ASSERT(sizeof(aaFrameHdrV2) == 80, "legacy v2 reject size");
AA_STATIC_ASSERT(sizeof(aaFrameHdrV3) == 96, "legacy v3 reject size");
AA_STATIC_ASSERT(sizeof(aaFrameHdrV4) == 104, "aaFrameHdrV4 must be 104 bytes");

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint64_t rd_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (i * 8);
    return v;
}

static void test_hdr_v4_byte_exact_roundtrip(void) {
    aaFrameHdrV4 src, dst;
    memset(&src, 0, sizeof(src));
    src.ver = AA_FRAME_HDR_VERSION_V4;
    src.op_type = AA_OP_LWW_BLIND;
    src.deployment_id = 0x1234U;
    src.dbid = 0x0007U;
    src.flags = AA_FRAME_SET_CRDT_TYPE(AA_FLAG_KEEPTTL | AA_FLAG_HAS_PREV_HLC, 0x2AU);
    src.hlc = 0x0102030405060708ULL;
    src.seen_mask = 0x8000000000000001ULL;
    src.failover_epoch = 0x1122334455667788ULL;
    src.origin_offset = 0xAABBCCDDEEFF0011ULL;
    src.shard_id_kind = AA_SHARD_ID_CLUSTER_HEX40;
    src.reserved[0] = 0xFF; /* must be zeroed on encode */
    src.reserved[1] = 0xEE;
    src.reserved[2] = 0xDD;
    for (int i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) src.shard_id_raw[i] = (uint8_t)(0xA0 + i);
    const char *rid = "0123456789abcdef0123456789abcdef01234567";
    memcpy(src.origin_replid, rid, AA_REPLID_SIZE);

    uint8_t wire[sizeof(aaFrameHdrV4)];
    memset(wire, 0xCC, sizeof(wire));
    aaEncodeFrameHdrV4(&src, wire);

    assert(wire[0] == 4);
    assert(wire[1] == AA_OP_LWW_BLIND);
    assert(wire[2] == 0x34 && wire[3] == 0x12);
    assert(wire[4] == 0x07 && wire[5] == 0x00);
    assert(rd_le16(wire + 6) == src.flags);
    assert(AA_FRAME_GET_CRDT_TYPE(rd_le16(wire + 6)) == 0x2AU);
    assert(wire[8] == 0x08 && wire[15] == 0x01);
    assert(rd_le64(wire + 16) == src.seen_mask);
    assert(rd_le64(wire + 24) == src.failover_epoch);
    assert(rd_le64(wire + 32) == src.origin_offset);
    assert(wire[40] == AA_SHARD_ID_CLUSTER_HEX40);
    assert(wire[41] == 0 && wire[42] == 0 && wire[43] == 0);
    assert(memcmp(wire + 44, src.shard_id_raw, AA_SHARD_ID_RAW_BYTES) == 0);
    assert(memcmp(wire + 64, rid, AA_REPLID_SIZE) == 0);

    memset(&dst, 0x55, sizeof(dst));
    aaDecodeFrameHdrV4(wire, &dst);
    assert(dst.ver == src.ver && dst.op_type == src.op_type);
    assert(dst.deployment_id == src.deployment_id && dst.dbid == src.dbid && dst.flags == src.flags);
    assert(dst.hlc == src.hlc && dst.seen_mask == src.seen_mask);
    assert(dst.failover_epoch == src.failover_epoch && dst.origin_offset == src.origin_offset);
    assert(dst.shard_id_kind == src.shard_id_kind);
    assert(dst.reserved[0] == 0 && dst.reserved[1] == 0 && dst.reserved[2] == 0);
    assert(memcmp(dst.shard_id_raw, src.shard_id_raw, AA_SHARD_ID_RAW_BYTES) == 0);
    assert(memcmp(dst.origin_replid, rid, AA_REPLID_SIZE) == 0);
}

static void test_build_frame_resp_and_flag_stripping(void) {
    server.cluster_enabled = 0;
    server.aa_deployment_id = 3;
    server.aa_failover_epoch = 9;
    const char *rid = "fedcba9876543210fedcba9876543210fedcba98";
    memcpy(server.replid, rid, AA_REPLID_SIZE + 1);
    assert(aaShardIdFromStr("550e8400-e29b-41d4-a716-446655440000", AA_UUID_STR_LEN, &server.aa_shard_id) == 0);

    robj *k = createStringObject("myk", 3);
    robj *v = createStringObjectFromLongLong(42000);
    robj *sub[2] = {k, v};

    /* Wire-only flags must be stripped by aaBuildFrameResp. */
    uint16_t dirty_flags = AA_FLAG_KEEPTTL | AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    sds f = aaBuildFrameResp(AA_OP_LWW_BLIND, 2, dirty_flags, 0x9999ULL, 0, NULL,
                             AA_DEPLOYMENT_MASK_BIT(3), 0, 0, sub, 2);
    assert(strncmp(f, "*4\r\n$7\r\nAAFRAME\r\n$104\r\n", 23) == 0);
    aaFrameHdrV4 dec;
    aaDecodeFrameHdrV4((const uint8_t *)(f + 23), &dec);
    assert(dec.ver == AA_FRAME_HDR_VERSION_V4);
    assert(dec.op_type == AA_OP_LWW_BLIND);
    assert(dec.deployment_id == 3);
    assert(dec.dbid == 2);
    assert((dec.flags & AA_FLAG_LOCAL_HA_REPL) == 0);
    assert((dec.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) == 0);
    assert((dec.flags & AA_FLAG_KEEPTTL) != 0);
    assert(dec.failover_epoch == 9);
    assert(memcmp(dec.origin_replid, rid, AA_REPLID_SIZE) == 0);
    assert(strstr(f + 23 + 104, "$3\r\nmyk\r\n$5\r\n42000\r\n") != NULL);
    sdsfree(f);

    /* Optional prev_hlc, val_hlc, and LE overflow trailer encode cleanly. */
    dec.flags = AA_FLAG_HAS_PREV_HLC | AA_FLAG_HAS_VAL_HLC;
    uint16_t ov[2] = {65, 513};
    sds f2 = aaBuildFrameRespV4(&dec, 0x1111ULL, 0x2222ULL, ov, 2, sub, 2);
    assert(strncmp(f2, "*7\r\n$7\r\nAAFRAME\r\n$104\r\n", 23) == 0);
    aaFrameHdrV4 dec2;
    aaDecodeFrameHdrV4((const uint8_t *)(f2 + 23), &dec2);
    assert((dec2.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);
    const uint8_t *p = (const uint8_t *)(f2 + 23 + 104 + 2);
    assert(memcmp(p, "$8\r\n", 4) == 0 && rd_le64(p + 4) == 0x1111ULL);
    p += 4 + 8 + 2;
    assert(memcmp(p, "$8\r\n", 4) == 0 && rd_le64(p + 4) == 0x2222ULL);
    p += 4 + 8 + 2;
    assert(memcmp(p, "$4\r\n", 4) == 0 && rd_le16(p + 4) == 65 && rd_le16(p + 6) == 513);
    sdsfree(f2);

    decrRefCount(k);
    decrRefCount(v);
}

int main(void) {
    test_hdr_v4_byte_exact_roundtrip();
    printf("  PASS hdr_v4_byte_exact_roundtrip\n");
    test_build_frame_resp_and_flag_stripping();
    printf("  PASS build_frame_resp_and_flag_stripping\n");
    printf("PASS test_frame_hdr_v4 (2/2 groups)\n");
    return 0;
}
