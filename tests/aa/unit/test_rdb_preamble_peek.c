/* Unit test for rdbPeekPreambleAA() linked against libvalkey.a. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "server.h"
#include "rdb.h"
#include "aa_lineage.h"
#include "crc64.h"

static void put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static sds build_236_preamble(uint8_t ver,
                              uint16_t src_deployment,
                              const aaShardId *src_id,
                              uint8_t epoch_mode,
                              uint64_t epoch,
                              uint64_t global_hlc_flush,
                              uint16_t global_flush_deployment,
                              int has_filter,
                              const uint8_t *filter_bmp,
                              uint32_t peer_cnt,
                              uint32_t vrepl_cnt,
                              uint32_t rw_cnt,
                              const char *replid1) {
    sds out = sdsempty();
    uint8_t op = RDB_OPCODE_AA_ORIGIN_LINEAGE;
    out = sdscatlen(out, &op, 1);

    size_t hdr_len = (ver == AA_LINEAGE_RDB_VER_V3)
                         ? AA_LINEAGE_RDB_V3_HDR_BYTES
                         : AA_LINEAGE_RDB_V4_HDR_BYTES;
    uint8_t hdr[AA_LINEAGE_RDB_V4_HDR_BYTES];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = ver;
    put_le16(hdr + 1, src_deployment);
    hdr[3] = src_id->kind;
    memcpy(hdr + 4, src_id->raw, AA_SHARD_ID_RAW_BYTES);
    hdr[3 + AA_SHARD_ID_WIRE_BYTES] = epoch_mode;
    put_le64(hdr + 3 + AA_SHARD_ID_WIRE_BYTES + 1, epoch);
    memset(hdr + 3 + AA_SHARD_ID_WIRE_BYTES + 1 + 16, 'a', 40);
    memset(hdr + 3 + AA_SHARD_ID_WIRE_BYTES + 1 + 56, '0', 40);
    if (replid1) memcpy(hdr + 3 + AA_SHARD_ID_WIRE_BYTES + 1 + 16, replid1, 40);
    if (ver != AA_LINEAGE_RDB_VER_V3) {
        put_le64(hdr + 137, global_hlc_flush);
        put_le16(hdr + 145, global_flush_deployment);
    }
    hdr[hdr_len - 1] = 0; /* hist_cnt */
    out = sdscatlen(out, hdr, hdr_len);

    uint8_t c4[4];
    put_le32(c4, peer_cnt);
    out = sdscatlen(out, c4, 4);
    put_le32(c4, vrepl_cnt);
    out = sdscatlen(out, c4, 4);
    put_le32(c4, rw_cnt);
    out = sdscatlen(out, c4, 4);

    uint8_t hf = has_filter ? 1 : 0;
    out = sdscatlen(out, &hf, 1);
    if (has_filter) {
        out = sdscatlen(out, filter_bmp, AA_SLOT_BITMAP_BYTES);
    }
    return out;
}

int main(void) {
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    assert(aaShardIdFromStr("11111111-1111-4111-8111-111111111111", 36, &server.aa_shard_id) == C_OK);

    aaShardId peer_id;
    assert(aaShardIdFromStr("22222222-2222-4222-8222-222222222222", 36, &peer_id) == C_OK);

    /* 1. Valid opcode 236 v4 preamble with slot filter and global_hlc_flush */
    uint8_t bmp[AA_SLOT_BITMAP_BYTES];
    memset(bmp, 0, sizeof(bmp));
    bmp[42 >> 3] |= (uint8_t)(1U << (42 & 7));
    sds p1 = build_236_preamble(AA_LINEAGE_RDB_VER, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 77, 1234, 2, 1, bmp, 0, 0, 0, NULL);
    rio r;
    rioInitWithBuffer(&r, p1);
    int has_236 = 0, dup = 0, has_flt = 0;
    uint16_t reg = 0;
    aaShardId got_id;
    uint64_t ep = 0;
    uint8_t got_bmp[AA_SLOT_BITMAP_BYTES];
    memset(got_bmp, 0, sizeof(got_bmp));
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_OK);
    assert(has_236 == 1 && dup == 0 && reg == 2 && ep == 77 && has_flt == 1);
    assert(memcmp(&got_id, &peer_id, sizeof(peer_id)) == 0);
    assert((got_bmp[42 >> 3] & (1U << (42 & 7))) != 0);
    sdsfree(p1);

    /* 1b. Read-only legacy v3 preamble still parses cleanly */
    sds pv3 = build_236_preamble(AA_LINEAGE_RDB_VER_V3, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 55, 0, 0, 0, NULL, 0, 0, 0, NULL);
    rioInitWithBuffer(&r, pv3);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_OK);
    assert(has_236 == 1 && dup == 0 && reg == 2 && ep == 55);
    sdsfree(pv3);

    /* 2. Duplicate shard_id with different region sets out_dup_shard_id=1 */
    sds p2 = build_236_preamble(AA_LINEAGE_RDB_VER, 9, &server.aa_shard_id, AA_EPOCH_MODE_STANDALONE, 5, 0, 0, 0, NULL, 0, 0, 0, NULL);
    rioInitWithBuffer(&r, p2);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_OK);
    assert(has_236 == 1 && dup == 1 && reg == 9);
    sdsfree(p2);

    /* 3. Bad version fails closed */
    sds p3 = build_236_preamble(2, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 1, 0, 0, 0, NULL, 0, 0, 0, NULL);
    rioInitWithBuffer(&r, p3);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p3);

    /* 4. Non-hex40 replid fails closed */
    char bad_r[41];
    memset(bad_r, 'Z', 40);
    bad_r[40] = '\0';
    sds p4 = build_236_preamble(AA_LINEAGE_RDB_VER, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 1, 0, 0, 0, NULL, 0, 0, 0, bad_r);
    rioInitWithBuffer(&r, p4);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p4);

    /* 5. Corrupt v4 global_hlc_flush fails closed (cluster non-zero, zero-hlc non-zero dep) */
    sds p6 = build_236_preamble(AA_LINEAGE_RDB_VER, 2, &peer_id, AA_EPOCH_MODE_CLUSTER, 1, 100, 2, 0, NULL, 0, 0, 0, NULL);
    rioInitWithBuffer(&r, p6);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p6);
    sds p7 = build_236_preamble(AA_LINEAGE_RDB_VER, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 1, 0, 2, 0, NULL, 0, 0, 0, NULL);
    rioInitWithBuffer(&r, p7);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p7);

    /* 6. rw_cnt bounds: v3 rejects > 4096, v4 rejects > 262144 */
    sds p8 = build_236_preamble(AA_LINEAGE_RDB_VER_V3, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 1, 0, 0, 0, NULL, 0, 0, AA_MAX_RETIRED_WRITERS_V3 + 1, NULL);
    rioInitWithBuffer(&r, p8);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p8);
    sds p9 = build_236_preamble(AA_LINEAGE_RDB_VER, 2, &peer_id, AA_EPOCH_MODE_STANDALONE, 1, 0, 0, 0, NULL, 0, 0, AA_MAX_RETIRED_WRITERS_HARD + 1, NULL);
    rioInitWithBuffer(&r, p9);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_ERR);
    sdsfree(p9);

    /* 7. No opcode 236 (immediate SELECTDB) returns C_OK with has_236=0 */
    uint8_t seldb[2] = {RDB_OPCODE_SELECTDB, 0};
    sds p5 = sdsnewlen(seldb, 2);
    rioInitWithBuffer(&r, p5);
    assert(rdbPeekPreambleAA(&r, &has_236, &dup, &reg, &got_id, &ep, &has_flt, got_bmp) == C_OK);
    assert(has_236 == 0 && dup == 0);
    sdsfree(p5);

    printf("PASS test_rdb_preamble_peek (10/10)\n");
    return 0;
}
