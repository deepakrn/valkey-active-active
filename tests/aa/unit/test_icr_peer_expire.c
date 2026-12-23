/* Standalone unit test verifying icr_peer bypasses premature local expiration.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_icr_peer_expire.c -o /tmp/test_icr_peer_expire.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_icr_peer_expire.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_icr_peer_expire
 *   /tmp/test_icr_peer_expire
 */

#include <assert.h>
#include <stdio.h>
#include "server.h"
#include "expire.h"

int main(void) {
    client c = {0};
    server.mstime = 1000;
    server.cmd_time_snapshot = 1000;
    server.primary_host = NULL;
    server.loading = 0;
    server.import_mode = 0;
    server.current_client = &c;

    /* Normal client sees past timestamps as expired and follows delete policy. */
    c.flag.icr_peer = 0;
    assert(checkAlreadyExpired(1) == 1);
    assert(getExpirationPolicyWithFlags(0) != POLICY_IGNORE_EXPIRE);

    /* Incoming AA peer link must never drop keys as prematurely expired. */
    c.flag.icr_peer = 1;
    assert(checkAlreadyExpired(1) == 0);
    assert(getExpirationPolicyWithFlags(0) == POLICY_IGNORE_EXPIRE);

    server.current_client = NULL;
    printf("PASS test_icr_peer_expire (2/2 checks)\n");
    return 0;
}
