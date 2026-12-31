/* Standalone unit test for atomic aa-lineage.conf v3 persistence.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_lineage_atomic_write.c -o /tmp/test_lineage_atomic_write.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_lineage_atomic_write.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_lineage_atomic_write
 *   /tmp/test_lineage_atomic_write
 */

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "crc64.h"

static char *read_entire_file(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    char *buf = zmalloc(16384);
    assert(buf != NULL);
    ssize_t n = read(fd, buf, 16383);
    assert(n > 0);
    buf[n] = '\0';
    assert(close(fd) == 0);
    *out_len = (size_t)n;
    return buf;
}

static void assert_valid_crc64(const char *buf, size_t len) {
    assert(len > 26 && buf[len - 1] == '\n');
    size_t line_start = len - 1;
    while (line_start > 0 && buf[line_start - 1] != '\n') line_start--;
    const char *ck_line = buf + line_start;
    assert(strncmp(ck_line, "checksum ", 9) == 0);
    uint64_t expected = 0;
    assert(aaParseLowerHexU64Fixed16(ck_line + 9, (len - 1) - line_start - 9, &expected) == 1);
    uint64_t computed = crc64(0, (const unsigned char *)buf, line_start);
    assert(computed == expected);
}

static void assert_no_temp_files(const char *dir_path) {
    DIR *d = opendir(dir_path);
    assert(d != NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        assert(strncmp(de->d_name, "temp-aa-lineage-", 16) != 0);
    }
    closedir(d);
}

static void test_standalone_atomic_save_and_crc(void) {
    char tmpl[] = "/tmp/aa-lineage-save-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/aa-lineage.conf", dir);

    memset(&server, 0, sizeof(server));
    crc64_init();
    server.logfile = "";
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 3;
    server.cluster_enabled = 0;
    server.aa_lineage_filename = path;
    server.aa_failover_epoch = 7;
    server.aa_prev_failover_epoch = 6;
    server.aa_second_replid_offset = 42;
    server.aa_gc_floor_hlc = 9999;
    server.aa_zombie_fenced = 0;
    server.aa_zombie_write_fenced = 1;
    assert(aaShardIdFromStr("550e8400-e29b-41d4-a716-446655440000", 36, &server.aa_shard_id) == C_OK);
    memset(server.replid, 'a', AA_REPLID_SIZE);
    server.replid[AA_REPLID_SIZE] = '\0';
    memset(server.aa_origin_replid2, 'b', AA_REPLID_SIZE);
    server.aa_origin_replid2[AA_REPLID_SIZE] = '\0';
    server.aa_lineage_hist_head = 0;
    server.aa_lineage_hist_count = 1;
    memset(server.aa_lineage_history[0].replid, 'c', AA_REPLID_SIZE);
    server.aa_lineage_history[0].replid[AA_REPLID_SIZE] = '\0';
    server.aa_lineage_history[0].failover_epoch = 5;
    server.aa_lineage_history[0].start_offset = 0;
    server.aa_lineage_history[0].end_offset = 42;

    assert(aaLineageConfSaveAtomic() == C_OK);
    assert_no_temp_files(dir);

    size_t flen = 0;
    char *body = read_entire_file(path, &flen);
    assert_valid_crc64(body, flen);
    assert(strncmp(body, "# AA-LINEAGE-V3\nversion 3\nregion_id 3\n", 38) == 0);
    assert(strstr(body, "epoch_mode standalone\n") != NULL);
    assert(strstr(body, "failover_epoch 7\nprev_failover_epoch 6\n") != NULL);
    assert(strstr(body, "hist_count 1\nhist 0 cccccccccccccccccccccccccccccccccccccccc 5 0 42\n") != NULL);
    assert(strstr(body, "zombie_fenced 0\nzombie_write_fenced 1\n") != NULL);
    zfree(body);

    /* Cluster mode omits failover_epoch and prev_failover_epoch. */
    server.cluster_enabled = 1;
    assert(aaShardIdFromStr("0123456789abcdef0123456789abcdef01234567", 40, &server.aa_shard_id) == C_OK);
    assert(aaLineageConfSaveAtomic() == C_OK);
    body = read_entire_file(path, &flen);
    assert_valid_crc64(body, flen);
    assert(strstr(body, "epoch_mode cluster\n") != NULL);
    assert(strstr(body, "failover_epoch ") == NULL);
    assert(strstr(body, "prev_failover_epoch ") == NULL);
    zfree(body);

    /* Non-existent directory fails closed. */
    server.aa_lineage_filename = "/tmp/aa-missing-dir-does-not-exist/aa-lineage.conf";
    assert(aaLineageConfSaveAtomic() == C_ERR);

    unlink(path);
    rmdir(dir);
}

int main(void) {
    test_standalone_atomic_save_and_crc();
    printf("  PASS standalone_atomic_save_and_crc\n");
    printf("PASS test_lineage_atomic_write (1/1)\n");
    return 0;
}
