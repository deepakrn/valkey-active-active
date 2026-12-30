/* Standalone unit test for outbound peer RESP framing, -AAOVERFLOW_CAP backoff, and header parsing.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_peer_framing_io.c -o /tmp/test_peer_framing_io.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_peer_framing_io.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_peer_framing_io
 *   /tmp/test_peer_framing_io
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa.h"

extern void initServerConfig(void);

static void reset_server(void) {
    static int config_initialized = 0;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.proto_max_bulk_len = 512 * 1024 * 1024;
    server.aof_state = AOF_OFF;
    aaInitServer();
}

static void case_multibulk_len(void) {
    reset_server();
    const char *f1 = "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
    const char *both = "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n*1\r\n$4\r\nPING\r\n";
    assert(aaRespNextMultibulkLen(f1, strlen(f1) - 1) == 0);
    assert(aaRespNextMultibulkLen(f1, strlen(f1)) == (ssize_t)strlen(f1));
    assert(aaRespNextMultibulkLen(both, strlen(both)) == (ssize_t)strlen(f1));
    assert(aaRespNextMultibulkLen("+OK\r\n", 5) == -1);
    assert(aaRespNextMultibulkLen("*1025\r\n", 7) == -1);
    assert(aaRespNextMultibulkLen("*1\r\n+OK\r\n", 9) == -1);
    assert(aaRespNextMultibulkLen("*1\r\n$2\r\nabXX", 12) == -1);

    server.proto_max_bulk_len = 4;
    assert(aaRespNextMultibulkLen("*1\r\n$5\r\nhello\r\n", 15) == -1);
    printf("  PASS multibulk_len\n");
}

static void case_overflow_cap_and_start_header(void) {
    reset_server();
    const char *peer_uuid = "22222222-2222-4222-8222-222222222222";
    aaShardId pid;
    assert(aaShardIdFromStr(peer_uuid, strlen(peer_uuid), &pid) == C_OK);

    aaPeerLink link = {0};
    link.host = sdsnew("127.0.0.1");
    link.port = 6380;
    link.peer_shard_id = pid;
    link.peer_deployment_id = 2;
    link.has_peer_uuid = 1;
    link.rdb_fd = -1;
    link.rdb_expected = -1;
    link.state = AA_PEER_STATE_ONLINE;

    client fake_c = {0};
    fake_c.flag.close_asap = 1; /* Avoid enqueueing stack client onto server.clients_to_close. */
    link.icr_client = &fake_c;

    /* Partial control line stays buffered without triggering error or reset. */
    link.recv_buf = sdsnew("-AAOVERFLOW_CAP partial");
    assert(aaPeerDrainOnlineRecvBuf(&link) == C_OK);
    assert(link.state == AA_PEER_STATE_ONLINE);

    /* Complete -AAOVERFLOW_CAP line backs off and resets link cleanly. */
    link.recv_buf = sdscat(link.recv_buf, "\r\n");
    assert(aaPeerDrainOnlineRecvBuf(&link) == C_ERR);
    assert(link.state == AA_PEER_STATE_NONE);
    assert(link.next_connect_mstime > mstime());
    assert(link.last_error != NULL && strcmp(link.last_error, "overflow-cap") == 0);

    /* +CONTINUE_AA header advances peer v_repl immediately. */
    char r[AA_REPLID_SIZE + 1];
    memset(r, 'b', AA_REPLID_SIZE);
    r[AA_REPLID_SIZE] = '\0';
    char cont[160];
    snprintf(cont, sizeof(cont), "%s 5 1 %s:%s:5:1234", r, peer_uuid, r);
    aaParseStreamStartHeader(&link, cont, 0);
    assert(link.remote_epoch == 5 && strcmp(link.remote_replid, r) == 0);
    aaOriginOffset *v = aaFindVRepl(&pid);
    assert(v != NULL && v->offset == 1234 && v->durable_offset == 1234 && v->epoch == 5);

    /* +FULLRESYNC_AA stashes pending_sync_* and SYNCGEN without mutating v_repl. */
    char fs[224];
    snprintf(fs, sizeof(fs), "%s 7 12345 SYNC 1 %s:%s:7:9999 SYNCGEN 42", r, peer_uuid, r);
    aaParseStreamStartHeader(&link, fs, 1);
    assert(link.remote_epoch == 7 && link.awaiting_sync_gen == 42);
    assert(link.pending_sync_count == 1 && link.pending_sync_offsets[0] == 9999);
    assert(v->offset == 1234);

    sdsfree(link.host);
    sdsfree(link.recv_buf);
    sdsfree(link.send_buf);
    sdsfree(link.last_error);
    aaFreePendingSync(&link);
    aaFreeServerState();
    printf("  PASS overflow_cap_and_start_header\n");
}

int main(void) {
    case_multibulk_len();
    case_overflow_cap_and_start_header();
    printf("PASS test_peer_framing_io (2/2 cases)\n");
    return 0;
}
