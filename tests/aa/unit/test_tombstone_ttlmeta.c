/* Standalone unit test for per-DB tombstone, TTL-meta, and slot-flush stores.
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_tombstone_ttlmeta.c -o /tmp/test_tombstone_ttlmeta.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_tombstone_ttlmeta.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_tombstone_ttlmeta
 *   /tmp/test_tombstone_ttlmeta
 */

#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"

static void test_disabled_db_zero_overhead(void) {
    serverDb db = {0};
    server.aa_enabled = 0;
    server.cluster_enabled = 0;
    aaInitDb(&db);
    assert(db.tombstones == NULL);
    assert(db.ttl_meta == NULL);
    assert(db.aa_slot_flush_meta == NULL);
    assert(db.aa_db_epoch == 0 && db.aa_hlc_flush == 0 && db.aa_flush_deployment == 0);
    assert(aaTombstoneFind(&db, "k", 1, NULL, NULL, NULL) == 0);
    assert(aaTtlMetaFind(&db, "k", 1, NULL, NULL, NULL) == 0);
    aaTombstoneRecord(&db, "k", 1, 100, 1, 0);
    aaTtlMetaSet(&db, "k", 1, 100, 1, 0);
    aaFreeDb(&db);
}

static void test_tombstone_and_ttlmeta_crud(void) {
    serverDb db = {0};
    server.aa_enabled = 1;
    server.cluster_enabled = 0;
    atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
    aaInitDb(&db);
    assert(db.tombstones != NULL && db.ttl_meta != NULL);

    uint64_t hlc = 0;
    uint16_t reg = 0;
    uint8_t flags = 99, persisted = 99;

    /* Tombstone insert, reject older/equal, accept newer, track memory. */
    aaTombstoneRecord(&db, "k1", 2, 1000, 2, 0x05);
    assert(atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) > 0);
    assert(aaTombstoneFind(&db, "k1", 2, &hlc, &reg, &flags) == 1);
    assert(hlc == 1000 && reg == 2 && flags == 0x05);

    aaTombstoneRecord(&db, "k1", 2, 999, 99, 0x01); /* older HLC ignored */
    assert(aaTombstoneFind(&db, "k1", 2, &hlc, &reg, &flags) == 1);
    assert(hlc == 1000 && reg == 2 && flags == 0x05);

    aaTombstoneRecord(&db, "k1", 2, 1000, 2, 0x09); /* exact tie ignored */
    assert(aaTombstoneFind(&db, "k1", 2, &hlc, &reg, &flags) == 1);
    assert(hlc == 1000 && reg == 2 && flags == 0x05);

    aaTombstoneRecord(&db, "k1", 2, 1000, 3, 0x07); /* higher region wins */
    assert(aaTombstoneFind(&db, "k1", 2, &hlc, &reg, &flags) == 1);
    assert(hlc == 1000 && reg == 3 && flags == 0x07);

    /* Long key (>128 B) exercises heap-allocated aaTempSds path. */
    char longkey[200];
    memset(longkey, 'x', sizeof(longkey));
    aaTombstoneRecord(&db, longkey, sizeof(longkey), 2000, 4, 0x02);
    assert(aaTombstoneFind(&db, longkey, sizeof(longkey), &hlc, &reg, &flags) == 1);
    assert(hlc == 2000 && reg == 4 && flags == 0x02);

    aaTombstoneRemove(&db, "k1", 2);
    assert(aaTombstoneFind(&db, "k1", 2, NULL, NULL, NULL) == 0);
    aaTombstoneRemove(&db, longkey, sizeof(longkey));
    assert(aaTombstoneFind(&db, longkey, sizeof(longkey), NULL, NULL, NULL) == 0);
    assert(atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) == 0);

    /* TTL metadata insert, reject older, allow equal overwrite, delete. */
    aaTtlMetaSet(&db, "t1", 2, 500, 1, 0);
    assert(aaTtlMetaFind(&db, "t1", 2, &hlc, &reg, &persisted) == 1);
    assert(hlc == 500 && reg == 1 && persisted == 0);

    aaTtlMetaSet(&db, "t1", 2, 499, 9, 1); /* older ignored */
    assert(aaTtlMetaFind(&db, "t1", 2, &hlc, &reg, &persisted) == 1);
    assert(hlc == 500 && reg == 1 && persisted == 0);

    aaTtlMetaSet(&db, "t1", 2, 500, 1, 1); /* equal updates persisted flag */
    assert(aaTtlMetaFind(&db, "t1", 2, &hlc, &reg, &persisted) == 1);
    assert(hlc == 500 && reg == 1 && persisted == 1);

    aaTtlMetaSet(&db, longkey, sizeof(longkey), 700, 5, 1);
    assert(aaTtlMetaFind(&db, longkey, sizeof(longkey), &hlc, &reg, &persisted) == 1);
    assert(hlc == 700 && reg == 5 && persisted == 1);

    aaTtlMetaDelete(&db, "t1", 2);
    assert(aaTtlMetaFind(&db, "t1", 2, NULL, NULL, NULL) == 0);

    /* Slot flush metadata + max flush precedence. */
    aaSlotFlushMeta fm = {0};
    assert(aaGetSlotFlushMeta(&db, 42, &fm) == 0);
    assert(aaSetSlotFlushMeta(&db, 42, 800, 2, 11) == 1);
    assert(aaGetSlotFlushMeta(&db, 42, &fm) == 1);
    assert(fm.flush_hlc == 800 && fm.flush_deployment == 2 && fm.flush_epoch == 11);
    assert(aaSetSlotFlushMeta(&db, 42, 700, 9, 12) == 0); /* older HLC ignored */
    assert(aaGetSlotFlushMeta(&db, 42, &fm) == 1 && fm.flush_hlc == 800);

    db.aa_hlc_flush = 600;
    db.aa_flush_deployment = 1;
    uint64_t best_hlc = 0;
    uint16_t best_reg = 0;
    aaMaxFlushMetaForKey(&db, NULL, &best_hlc, &best_reg);
    assert(best_hlc == 600 && best_reg == 1);

    /* Reset clears kvstores and slot flush metadata, reclaiming tombstone memory. */
    aaTombstoneRecord(&db, "k2", 2, 3000, 1, 0);
    assert(atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) > 0);
    aaResetDbState(&db, 1, 0);
    assert(aaTombstoneFind(&db, "k2", 2, NULL, NULL, NULL) == 0);
    assert(aaTtlMetaFind(&db, longkey, sizeof(longkey), NULL, NULL, NULL) == 0);
    assert(aaGetSlotFlushMeta(&db, 42, &fm) == 0);
    assert(atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) == 0);

    aaFreeDb(&db);
    assert(db.tombstones == NULL && db.ttl_meta == NULL && db.aa_slot_flush_meta == NULL);
}

int main(void) {
    test_disabled_db_zero_overhead();
    printf("  PASS disabled_db_zero_overhead\n");
    test_tombstone_and_ttlmeta_crud();
    printf("  PASS tombstone_and_ttlmeta_crud\n");
    printf("PASS test_tombstone_ttlmeta (2/2 groups)\n");
    return 0;
}
