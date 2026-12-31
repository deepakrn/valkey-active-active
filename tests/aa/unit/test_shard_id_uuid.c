/* Standalone unit test for tagged aaShardId, UUIDv4, and FNV-1a replid tags.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_shard_id_uuid.c -o /tmp/test_shard_id_uuid.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_shard_id_uuid.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_shard_id_uuid
 *   /tmp/test_shard_id_uuid
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"

AA_STATIC_ASSERT(sizeof(aaShardId) == AA_SHARD_ID_WIRE_BYTES, "aaShardId must be 21 bytes");

#ifndef C_OK
#define C_OK 0
#define C_ERR -1
#endif

static uint64_t ref_fnv1a_64(const char *s, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void test_uuid_v4_generation_and_validation(void) {
    uint8_t u1[AA_UUID_BYTES], u2[AA_UUID_BYTES], parsed[AA_UUID_BYTES];
    char s1[AA_UUID_STR_LEN + 1], s2[AA_UUID_STR_LEN + 1];

    aaUuidGenerateV4(u1);
    aaUuidGenerateV4(u2);
    assert(!aaUuidIsZero(u1) && !aaUuidIsZero(u2));
    assert(!aaUuidEq(u1, u2));
    assert((u1[6] >> 4) == 4 && (u1[8] >> 6) == 2);
    assert((u2[6] >> 4) == 4 && (u2[8] >> 6) == 2);

    aaUuidToStr(u1, s1);
    aaUuidToStr(u2, s2);
    assert(strlen(s1) == AA_UUID_STR_LEN && strlen(s2) == AA_UUID_STR_LEN);
    assert(aaUuidIsV4Str(s1, strlen(s1)) == 1);
    assert(aaUuidFromStr(s1, strlen(s1), parsed) == C_OK);
    assert(aaUuidEq(u1, parsed));
    assert(aaUuidCmp(u1, parsed) == 0);
    assert(aaUuidHash64(u1) == aaUuidHash64(parsed));
    assert(aaUuidHash64(u1) != aaUuidHash64(u2));
    assert(aaUuidHash64(NULL) == 0);

    /* Reject malformed, uppercase, zero, and non-v4 UUID strings. */
    const char *bad_zero = "00000000-0000-0000-0000-000000000000";
    const char *bad_upper = "550E8400-E29B-41D4-A716-446655440000";
    const char *bad_hyphen = "550e8400e29b-41d4-a716-4466554400000";
    const char *bad_ver = "550e8400-e29b-11d4-a716-446655440000";
    const char *bad_var = "550e8400-e29b-41d4-1716-446655440000";
    assert(aaUuidFromStr(NULL, AA_UUID_STR_LEN, parsed) == C_ERR);
    assert(aaUuidFromStr(bad_zero, strlen(bad_zero), parsed) == C_ERR);
    assert(aaUuidFromStr(bad_upper, strlen(bad_upper), parsed) == C_ERR);
    assert(aaUuidFromStr(bad_hyphen, strlen(bad_hyphen), parsed) == C_ERR);
    assert(aaUuidFromStr(bad_ver, strlen(bad_ver), parsed) == C_ERR ? 0 : 1);
    assert(aaUuidIsV4Str(bad_ver, strlen(bad_ver)) == 0);
    assert(aaUuidIsV4Str(bad_var, strlen(bad_var)) == 0);
    assert(aaUuidIsV4Str("550e8400-e29b-41d4-a716-446655440000", AA_UUID_STR_LEN) == 1);

    uint8_t zero[AA_UUID_BYTES] = {0};
    assert(aaUuidIsZero(zero) == 1);
    assert(aaUuidIsZero(NULL) == 1);
    assert(aaUuidEq(NULL, zero) == 0);
}

static void test_shard_id_disjointness_and_bounds(void) {
    const char *uuid_str = "550e8400-e29b-41d4-a716-446655440000";
    const char *hex40_str = "0123456789abcdef0123456789abcdef01234567";
    const char *hex40_zero = "0000000000000000000000000000000000000000";
    const char *hex40_upper = "0123456789ABCDEF0123456789abcdef01234567";

    aaShardId id_u, id_h, id_same_prefix;
    char out[AA_SHARD_ID_STR_MAX + 1];

    assert(aaShardIdFromStr(uuid_str, strlen(uuid_str), &id_u) == C_OK);
    assert(id_u.kind == AA_SHARD_ID_UUID4);
    assert(aaShardIdIsValid(&id_u) == 1);
    aaShardIdToStr(&id_u, out);
    assert(strcmp(out, uuid_str) == 0);

    assert(aaShardIdFromStr(hex40_str, strlen(hex40_str), &id_h) == C_OK);
    assert(id_h.kind == AA_SHARD_ID_CLUSTER_HEX40);
    assert(aaShardIdIsValid(&id_h) == 1);
    aaShardIdToStr(&id_h, out);
    assert(strcmp(out, hex40_str) == 0);

    /* Same raw bytes with different kind tags are disjoint. */
    id_same_prefix = id_u;
    id_same_prefix.kind = AA_SHARD_ID_CLUSTER_HEX40;
    assert(aaShardIdIsValid(&id_same_prefix) == 1);
    assert(aaShardIdEq(&id_u, &id_same_prefix) == 0);
    assert(aaShardIdCmp(&id_u, &id_same_prefix) < 0);
    assert(aaShardIdCmp(&id_same_prefix, &id_u) > 0);
    assert(aaShardIdHash64(&id_u) != aaShardIdHash64(&id_same_prefix));

    /* Non-zero tail pad bytes must be rejected for AA_SHARD_ID_UUID4. */
    aaShardId bad_pad = id_u;
    bad_pad.raw[AA_UUID_BYTES] = 0x01;
    assert(aaShardIdIsValid(&bad_pad) == 0);

    /* All-zero payloads and unknown kinds are rejected. */
    aaShardId none_id = {0};
    assert(aaShardIdIsValid(&none_id) == 0);
    assert(aaShardIdIsValid(NULL) == 0);
    assert(aaShardIdEq(&none_id, &none_id) == 0);
    aaShardIdToStr(&none_id, out);
    assert(out[0] == '\0');
    aaShardId bad_kind = id_u;
    bad_kind.kind = 99;
    assert(aaShardIdIsValid(&bad_kind) == 0);
    aaShardIdToStr(&bad_kind, out);
    assert(out[0] == '\0');
    assert(aaShardIdFromStr(hex40_zero, strlen(hex40_zero), &id_h) == C_ERR);
    assert(aaShardIdFromStr(hex40_upper, strlen(hex40_upper), &id_h) == C_ERR);
    assert(aaShardIdFromStr("too-short", 9, &id_h) == C_ERR);
    assert(aaShardIdHash64(NULL) == 0);
    assert(aaShardIdCmp(NULL, NULL) == 0);
}

static void test_replid_tag64(void) {
    assert(aaReplidTag64(NULL) == 0);
    assert(aaReplidTag64("") == 0);
    assert(aaReplidTag64("-") == 0);
    assert(aaReplidTag64("0000000000000000000000000000000000000000") == 0);

    const char *r1 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4";
    const char *r2 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d5";
    uint64_t t1 = aaReplidTag64(r1);
    uint64_t t2 = aaReplidTag64(r2);
    assert(t1 == ref_fnv1a_64(r1, AA_REPLID_SIZE));
    assert(t2 == ref_fnv1a_64(r2, AA_REPLID_SIZE));
    assert(t1 != 0 && t1 != t2);
}

int main(void) {
    test_uuid_v4_generation_and_validation();
    printf("  PASS uuid_v4_generation_and_validation\n");
    test_shard_id_disjointness_and_bounds();
    printf("  PASS shard_id_disjointness_and_bounds\n");
    test_replid_tag64();
    printf("  PASS replid_tag64\n");
    printf("PASS test_shard_id_uuid (3/3 groups)\n");
    return 0;
}
