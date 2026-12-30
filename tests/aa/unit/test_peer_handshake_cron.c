/* Standalone unit test for aaConnectPeerLink TLS gating and aaCron reconnect scheduling.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_peer_handshake_cron.c -o /tmp/test_peer_handshake_cron.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_peer_handshake_cron.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_peer_handshake_cron
 *   /tmp/test_peer_handshake_cron
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa.h"

extern void initServerConfig(void);

int main(void) {
    initServerConfig();
    server.verbosity = LL_NOTHING;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.tls_replication = 0;
    server.aa_allow_insecure_plaintext = 0;
    server.primary_host = NULL;
    aaInitServer();

    aaPeerLink *link = zcalloc(sizeof(*link));
    link->host = sdsnew("127.0.0.1");
    link->port = 6380;
    link->rdb_fd = -1;
    link->rdb_expected = -1;
    listAddNodeTail(server.aa_peer_links, link);

    /* Disabled aaCron does nothing. */
    server.aa_enabled = 0;
    aaCron();
    assert(server.aa_peer_tls_failures_total == 0);
    assert(link->last_error == NULL);

    /* Enabled aaCron triggers TLS fail-closed refusal and arms backoff. */
    server.aa_enabled = 1;
    aaCron();
    assert(server.aa_peer_tls_failures_total == 1);
    assert(link->last_error != NULL && strcmp(link->last_error, "tls-required") == 0);
    assert(link->next_connect_mstime > mstime());

    /* Backoff prevents immediate redial inside aaCron. */
    aaCron();
    assert(server.aa_peer_tls_failures_total == 1);

    /* Retired link and non-primary standby never dial. */
    link->next_connect_mstime = 0;
    link->retired = 1;
    aaConnectPeerLink(link);
    assert(server.aa_peer_tls_failures_total == 1);

    link->retired = 0;
    server.primary_host = (char *)"127.0.0.1";
    aaConnectPeerLink(link);
    assert(server.aa_peer_tls_failures_total == 1);

    server.primary_host = NULL;
    aaFreeServerState();
    printf("PASS test_peer_handshake_cron (4/4 checks)\n");
    return 0;
}
