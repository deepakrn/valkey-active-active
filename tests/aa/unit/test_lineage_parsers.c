/* Standalone unit test for aa-lineage.conf v3 parsers and non-empty data-dir check.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_lineage_parsers.c -o /tmp/test_lineage_parsers.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_lineage_parsers.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_lineage_parsers
 *   /tmp/test_lineage_parsers
 */

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "server.h"
#include "aa_lineage.h"

static void write_file_bytes(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    if (len > 0) assert(write(fd, data, len) == (ssize_t)len);
    assert(close(fd) == 0);
}

static void test_hex_and_replid_copy(void) {
    const char *hex40 = "0123456789abcdef0123456789abcdef01234567";
    const char *hex40_up = "0123456789ABCDEF0123456789abcdef01234567";
    const char *zeros = "0000000000000000000000000000000000000000";
    assert(aaIsValidHex40(hex40, 40) == 1);
    assert(aaIsValidHex40(hex40_up, 40) == 0);
    assert(aaIsValidHex40(hex40, 39) == 0);
    assert(aaIsValidHex40(NULL, 40) == 0);

    char copied[AA_REPLID_SIZE];
    aaCopyReplId40(copied, hex40);
    assert(memcmp(copied, hex40, AA_REPLID_SIZE) == 0);
    aaCopyReplId40(copied, "bad");
    assert(memcmp(copied, zeros, AA_REPLID_SIZE) == 0);

    uint64_t u64 = 0;
    assert(aaParseLowerHexU64Fixed16("0123456789abcdef", 16, &u64) == 1);
    assert(u64 == 0x0123456789abcdefULL);
    assert(aaParseLowerHexU64Fixed16("0123456789ABCDEF", 16, &u64) == 0);
    assert(aaParseLowerHexU64Fixed16("0123456789abcde", 15, &u64) == 0);
}

static void test_csv_parsers(void) {
    tmpShardIdRec *ids = NULL;
    size_t cnt = 0;
    assert(aaParsePeerShardIdCsv("-", 1, &ids, &cnt) == C_OK && cnt == 0 && ids == NULL);
    assert(aaParsePeerShardIdCsv("", 0, &ids, &cnt) == C_ERR);
    const char *two_ids =
        "550e8400-e29b-41d4-a716-446655440000,"
        "0123456789abcdef0123456789abcdef01234567";
    assert(aaParsePeerShardIdCsv(two_ids, strlen(two_ids), &ids, &cnt) == C_OK && cnt == 2);
    assert(ids[0].id.kind == AA_SHARD_ID_UUID4 && ids[1].id.kind == AA_SHARD_ID_CLUSTER_HEX40);
    zfree(ids);
    const char *dup_ids =
        "550e8400-e29b-41d4-a716-446655440000,"
        "550e8400-e29b-41d4-a716-446655440000";
    assert(aaParsePeerShardIdCsv(dup_ids, strlen(dup_ids), &ids, &cnt) == C_ERR);
    const char *trail_comma = "550e8400-e29b-41d4-a716-446655440000,";
    assert(aaParsePeerShardIdCsv(trail_comma, strlen(trail_comma), &ids, &cnt) == C_ERR);

    tmpRetiredStreamRec *rs = NULL;
    assert(aaParseRetiredStreamsCsv("-", 1, &rs, &cnt) == C_OK && cnt == 0);
    const char *good_rs = "550e8400-e29b-41d4-a716-446655440000@3@98765";
    assert(aaParseRetiredStreamsCsv(good_rs, strlen(good_rs), &rs, &cnt) == C_OK && cnt == 1);
    assert(rs[0].deployment_id == 3 && rs[0].retired_hlc == 98765ULL);
    zfree(rs);
    /* NEW-M3-1: dep=0 is permitted strictly on retired streams; 65535 remains invalid. */
    const char *good_rs_reg0 = "550e8400-e29b-41d4-a716-446655440000@0@1";
    const char *bad_rs_reg65535 = "550e8400-e29b-41d4-a716-446655440000@65535@1";
    assert(aaParseRetiredStreamsCsv(good_rs_reg0, strlen(good_rs_reg0), &rs, &cnt) == C_OK && cnt == 1);
    assert(rs[0].deployment_id == 0 && rs[0].retired_hlc == 1ULL);
    zfree(rs);
    assert(aaParseRetiredStreamsCsv(bad_rs_reg65535, strlen(bad_rs_reg65535), &rs, &cnt) == C_ERR);

    tmpRetiredWriterRec *rw = NULL;
    assert(aaParseRetiredWritersCsv("-", 1, &rw, &cnt) == C_OK && cnt == 0);
    const char *good_rw = "2@7@00000000000000ff@123456@1";
    assert(aaParseRetiredWritersCsv(good_rw, strlen(good_rw), &rw, &cnt) == C_OK && cnt == 1);
    assert(rw[0].deployment_id == 2 && rw[0].writer_epoch == 7 &&
           rw[0].replid_tag == 0xffULL && rw[0].retired_hlc == 123456ULL && rw[0].self_owned == 1);
    zfree(rw);
    const char *bad_rw_zero_tag = "2@7@0000000000000000@123456@1";
    const char *bad_rw_owned2 = "2@7@00000000000000ff@123456@2";
    const char *bad_rw_dup = "2@7@00000000000000ff@1@0,2@7@00000000000000ff@2@1";
    assert(aaParseRetiredWritersCsv(bad_rw_zero_tag, strlen(bad_rw_zero_tag), &rw, &cnt) == C_ERR);
    assert(aaParseRetiredWritersCsv(bad_rw_owned2, strlen(bad_rw_owned2), &rw, &cnt) == C_ERR);
    assert(aaParseRetiredWritersCsv(bad_rw_dup, strlen(bad_rw_dup), &rw, &cnt) == C_ERR);
}

static void test_check_non_empty_data_dir(void) {
    char tmpl[] = "/tmp/aa-lineage-dir-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char rdb_path[512], aof_dir[512], fpath[640];
    snprintf(rdb_path, sizeof(rdb_path), "%s/dump.rdb", dir);
    snprintf(aof_dir, sizeof(aof_dir), "%s/appendonlydir", dir);
    assert(mkdir(aof_dir, 0700) == 0);

    server.rdb_filename = rdb_path;
    server.aof_dirname = aof_dir;
    assert(aaCheckNonEmptyDataDir() == 0);

    write_file_bytes(rdb_path, "", 0);
    snprintf(fpath, sizeof(fpath), "%s/notes.txt", aof_dir);
    write_file_bytes(fpath, "ignored", 7);
    assert(aaCheckNonEmptyDataDir() == 0);
    unlink(fpath);

    const char *suffixes[] = {
        "appendonly.aof.1.base.rdb",
        "appendonly.aof.1.base.aof",
        "appendonly.aof.1.incr.aof",
        "appendonly.aof.manifest"
    };
    for (size_t i = 0; i < 4; i++) {
        snprintf(fpath, sizeof(fpath), "%s/%s", aof_dir, suffixes[i]);
        write_file_bytes(fpath, "x", 1);
        assert(aaCheckNonEmptyDataDir() == 1);
        assert(unlink(fpath) == 0);
        assert(aaCheckNonEmptyDataDir() == 0);
    }

    write_file_bytes(rdb_path, "VALKEY081", 9);
    assert(aaCheckNonEmptyDataDir() == 1);

    unlink(rdb_path);
    rmdir(aof_dir);
    rmdir(dir);
}

int main(void) {
    test_hex_and_replid_copy();
    printf("  PASS hex_and_replid_copy\n");
    test_csv_parsers();
    printf("  PASS csv_parsers\n");
    test_check_non_empty_data_dir();
    printf("  PASS check_non_empty_data_dir\n");
    printf("PASS test_lineage_parsers (3/3)\n");
    return 0;
}
