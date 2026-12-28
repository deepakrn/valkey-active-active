/* Standalone unit test for AOF lineage header transitions, slot-migration
 * W_target watermark capture/checks, and replica-aware aaSlotBitmapGetSelf().
 *
 * Build & run (from repository root after `make -C src BUILD_TLS=yes libvalkey.a`):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror -O1 -g -fno-omit-frame-pointer \
 *      -Isrc -c tests/aa/unit/test_slot_filter_lineage_wm.c -o /tmp/test_slot_filter_lineage_wm.o
 *   cc -O1 -g -fno-omit-frame-pointer -flto=auto /tmp/test_slot_filter_lineage_wm.o \
 *      src/libvalkey.a deps/jemalloc/lib/libjemalloc.a deps/libvalkey/lib/libvalkey.a \
 *      deps/libvalkey/lib/libvalkey_tls.a deps/hdr_histogram/libhdrhistogram.a \
 *      deps/fpconv/libfpconv.a deps/lz4/liblz4.a \
 *      -lm -ldl -pthread -lrt -lssl -lcrypto -lsystemd -o /tmp/test_slot_filter_lineage_wm
 *   /tmp/test_slot_filter_lineage_wm
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "server.h"
#include "aa.h"
#include "aa_lineage.h"
#include "cluster.h"
#include "cluster_legacy.h"

extern void initServerConfig(void);

static aaShardId make_sid(uint8_t tag) {
    aaShardId sid = {0};
    sid.kind = AA_SHARD_ID_UUID4;
    sid.raw[0] = tag;
    sid.raw[15] = (uint8_t)(tag ^ 0x5a);
    return sid;
}

static void make_replid(char out[AA_REPLID_SIZE + 1], char fill) {
    memset(out, fill, AA_REPLID_SIZE);
    out[AA_REPLID_SIZE] = '\0';
}

static sds fmt_vrepl2_entry(const aaShardId *sid,
                            uint16_t dep,
                            const char *replid,
                            uint64_t ep,
                            uint64_t app_off,
                            uint64_t dur_off) {
    char sbuf[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(sid, sbuf);
    return sdscatprintf(sdsempty(), "%s@%u=%s:%llu:%llu:%llu",
                        sbuf, (unsigned)dep, replid,
                        (unsigned long long)ep,
                        (unsigned long long)app_off,
                        (unsigned long long)dur_off);
}

static void reset_server(void) {
    static int config_initialized = 0;
    aaFreeServerState();
    if (!config_initialized) {
        initServerConfig();
        config_initialized = 1;
    }
    server.verbosity = LL_NOTHING;
    server.cluster_enabled = 0;
    server.cluster = NULL;
    server.aa_enabled = 1;
    server.aa_deployment_id = 1;
    server.aa_dedup_max_entries = 1024;
    server.aa_origin_backlog_size = 4096;
    server.aa_max_total_backlog_bytes = 16384;
    server.aof_state = AOF_OFF;
    aaInitServer();
    server.aa_shard_id = make_sid(1);
    server.aa_failover_epoch = 2;
    server.aa_aof_hdr_max_epoch = 0;
    make_replid(server.replid, 'a');
}

static void case_aof_lineage_header_transitions(void) {
    reset_server();
    aaShardId self = server.aa_shard_id;
    aaShardId peer = make_sid(2);
    char z[AA_REPLID_SIZE + 1], r1[AA_REPLID_SIZE + 1], r2[AA_REPLID_SIZE + 1];
    make_replid(z, '0');
    make_replid(r1, 'b');
    make_replid(r2, 'c');

    /* Initial ep == 0 entry fills an unset all-zero replid and restores offsets. */
    sds e0 = fmt_vrepl2_entry(&peer, 2, r1, 0, 120, 100);
    aaApplyAofLineageHeader(NULL, 0, e0, sdslen(e0));
    sdsfree(e0);
    aaOriginOffset *v = aaFindVRepl(&peer);
    assert(v != NULL);
    assert(v->epoch == 0);
    assert(strcmp(v->origin_replid, r1) == 0);
    assert(v->offset == 120 && v->durable_offset == 100);

    /* Same epoch with synthetic all-zero replid must not clobber or advance offsets. */
    sds ez = fmt_vrepl2_entry(&peer, 2, z, 0, 999, 999);
    aaApplyAofLineageHeader(NULL, 0, ez, sdslen(ez));
    sdsfree(ez);
    assert(strcmp(v->origin_replid, r1) == 0);
    assert(v->offset == 120 && v->durable_offset == 100);

    /* Same epoch with mismatched valid replid must not clobber or advance offsets. */
    sds em = fmt_vrepl2_entry(&peer, 2, r2, 0, 888, 888);
    aaApplyAofLineageHeader(NULL, 0, em, sdslen(em));
    sdsfree(em);
    assert(strcmp(v->origin_replid, r1) == 0);
    assert(v->offset == 120 && v->durable_offset == 100);

    /* Advance same lineage at epoch 1 and seed contiguous HLCs. */
    sds e1 = fmt_vrepl2_entry(&peer, 2, r1, 1, 500, 450);
    aaApplyAofLineageHeader(NULL, 0, e1, sdslen(e1));
    sdsfree(e1);
    v->last_contig_hlc = 777;
    v->last_contig_durable_hlc = 666;
    assert(v->epoch == 1 && strcmp(v->origin_replid, r1) == 0);
    assert(v->offset == 500 && v->durable_offset == 450);

    /* Stale epoch (ep < v->epoch) is ignored entirely. */
    sds e_stale = fmt_vrepl2_entry(&peer, 2, r2, 0, 9999, 9999);
    aaApplyAofLineageHeader(NULL, 0, e_stale, sdslen(e_stale));
    sdsfree(e_stale);
    assert(v->epoch == 1 && strcmp(v->origin_replid, r1) == 0);
    assert(v->offset == 500 && v->durable_offset == 450);
    assert(v->last_contig_hlc == 777 && v->last_contig_durable_hlc == 666);

    /* Higher epoch with valid new replid resets byte offsets and contig HLCs, even
     * when the new run's offsets are smaller than the prior run. */
    sds e2 = fmt_vrepl2_entry(&peer, 2, r2, 2, 120, 80);
    aaApplyAofLineageHeader(NULL, 0, e2, sdslen(e2));
    sdsfree(e2);
    assert(v->epoch == 2 && strcmp(v->origin_replid, r2) == 0);
    assert(v->offset == 120 && v->durable_offset == 80);
    assert(v->last_contig_hlc == 0 && v->last_contig_durable_hlc == 0);

    /* Higher epoch with synthetic all-zero replid bumps epoch without clobbering
     * origin_replid or advancing offsets over an established lineage. */
    sds e3z = fmt_vrepl2_entry(&peer, 2, z, 3, 999, 999);
    aaApplyAofLineageHeader(NULL, 0, e3z, sdslen(e3z));
    sdsfree(e3z);
    assert(v->epoch == 3 && strcmp(v->origin_replid, r2) == 0);
    assert(v->offset == 120 && v->durable_offset == 80);

    /* Self entry updates server.aa_aof_hdr_max_epoch; foreign entries do not. */
    assert(server.aa_aof_hdr_max_epoch == 0);
    sds eself = fmt_vrepl2_entry(&self, 1, server.replid, 5, 64, 64);
    aaApplyAofLineageHeader(NULL, 0, eself, sdslen(eself));
    sdsfree(eself);
    assert(server.aa_aof_hdr_max_epoch == 5);
    printf("  PASS aof_lineage_header_transitions\n");
}

static void case_watermark_capture_and_check(void) {
    reset_server();
    aaShardId self = server.aa_shard_id;
    aaShardId src = make_sid(10);
    aaShardId foreign = make_sid(20);
    char r_self[AA_REPLID_SIZE + 1], r_src[AA_REPLID_SIZE + 1];
    char r_for[AA_REPLID_SIZE + 1], r_alt[AA_REPLID_SIZE + 1], z[AA_REPLID_SIZE + 1];
    make_replid(r_self, 'a');
    make_replid(r_src, 'd');
    make_replid(r_for, 'e');
    make_replid(r_alt, 'f');
    make_replid(z, '0');

    aaVReplWatermarkEntry *wm = NULL;
    size_t cnt = 0;
    const char *err = NULL;

    /* Empty v_repl captures 0 entries and satisfies check immediately. */
    assert(aaCaptureVReplWatermark(&wm, &cnt, &err) == C_OK);
    assert(wm == NULL && cnt == 0);
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_OK);

    /* Self stream is excluded from capture; out-of-order dedup offset lifts target_offset. */
    aaAdvanceVReplEx(&self, 1, r_self, 2, 300, 300, 100, 1);
    aaAdvanceVReplEx(&src, 1, r_src, 1, 100, 100, 101, 1);
    aaAdvanceVReplEx(&foreign, 2, r_for, 3, 150, 150, 102, 1);
    aaOriginOffset *vf = aaFindVRepl(&foreign);
    assert(vf != NULL);
    assert(aaDedupInsert(vf, r_for, 260, 0) == C_OK);

    assert(aaCaptureVReplWatermark(&wm, &cnt, &err) == C_OK);
    assert(cnt == 2);
    size_t found_src = 0, found_for = 0;
    for (size_t i = 0; i < cnt; i++) {
        assert(!aaShardIdEq(&wm[i].shard_id, &self));
        if (aaShardIdEq(&wm[i].shard_id, &src)) {
            assert(wm[i].deployment_id == 1 && wm[i].epoch == 1 && wm[i].target_offset == 100);
            assert(strcmp(wm[i].origin_replid, r_src) == 0);
            found_src++;
        } else if (aaShardIdEq(&wm[i].shard_id, &foreign)) {
            assert(wm[i].deployment_id == 2 && wm[i].epoch == 3 && wm[i].target_offset == 260);
            assert(strcmp(wm[i].origin_replid, r_for) == 0);
            found_for++;
        }
    }
    assert(found_src == 1 && found_for == 1);

    /* Foreign-replid dedup orphan (both non-split and split) fails capture closed. */
    assert(aaDedupInsert(vf, r_alt, 300, 0) == C_OK);
    aaVReplWatermarkEntry *bad_wm = NULL;
    size_t bad_cnt = 0;
    assert(aaCaptureVReplWatermark(&bad_wm, &bad_cnt, &err) == C_ERR);
    assert(bad_wm == NULL && bad_cnt == 0 && err != NULL);

    /* Split foreign-replid orphan also fails capture closed. */
    reset_server();
    aaOriginOffset *vfs = aaGetOrCreateVRepl(&foreign, 2);
    aaAdvanceVReplEx(&foreign, 2, r_for, 3, 150, 150, 102, 1);
    assert(aaDedupInsert(vfs, r_alt, 310, 1) == C_OK);
    assert(aaCaptureVReplWatermark(&bad_wm, &bad_cnt, &err) == C_ERR);
    assert(bad_wm == NULL && bad_cnt == 0 && err != NULL);

    /* Unknown all-zero origin_replid with non-empty dedup ring fails capture closed. */
    reset_server();
    aaOriginOffset *vz = aaGetOrCreateVRepl(&foreign, 2);
    assert(aaDedupInsert(vz, r_alt, 50, 1) == C_OK);
    assert(aaCaptureVReplWatermark(&bad_wm, &bad_cnt, &err) == C_ERR);
    assert(bad_wm == NULL && bad_cnt == 0 && err != NULL);

    /* Check semantics from the migrating source perspective (source == src). */
    reset_server();
    server.aa_shard_id = src;
    server.aa_deployment_id = 1;
    server.aa_failover_epoch = 1;
    make_replid(server.replid, 'd');

    /* Source backlog behind self target_offset -> AA_WM_FATAL. */
    char dummy_buf[50];
    memset(dummy_buf, 'x', sizeof(dummy_buf));
    aaBacklogAppend(&src, 1, dummy_buf, sizeof(dummy_buf), 100);
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    assert(err != NULL);

    /* Catch self backlog up to 100; foreign missing -> AA_WM_WAIT. */
    memset(dummy_buf, 'y', sizeof(dummy_buf));
    aaBacklogAppend(&src, 1, dummy_buf, sizeof(dummy_buf), 101);
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_WAIT);

    /* Foreign present at 200 (< 260) -> AA_WM_WAIT. */
    aaAdvanceVReplEx(&foreign, 2, r_for, 3, 200, 200, 102, 1);
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_WAIT);

    /* Foreign reaches 260 -> AA_WM_OK. */
    aaAdvanceVReplEx(&foreign, 2, r_for, 3, 260, 60, 103, 1);
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_OK);

    /* Foreign deployment_id mismatch -> AA_WM_FATAL. */
    aaOriginOffset *cf = aaFindVRepl(&foreign);
    cf->deployment_id = 9;
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    cf->deployment_id = 2;

    /* Foreign epoch mismatch -> AA_WM_FATAL. */
    cf->epoch = 4;
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    cf->epoch = 3;

    /* Foreign replid mismatch -> AA_WM_FATAL. */
    make_replid(cf->origin_replid, 'f');
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    make_replid(cf->origin_replid, 'e');

    /* Self deployment_id / epoch / replid mismatch -> AA_WM_FATAL. */
    server.aa_deployment_id = 7;
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    server.aa_deployment_id = 1;

    server.aa_failover_epoch = 9;
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    server.aa_failover_epoch = 1;

    make_replid(server.replid, 'z');
    assert(aaCheckSourceCaughtUpToWatermark(wm, cnt, &err) == AA_WM_FATAL);
    make_replid(server.replid, 'd');

    /* All-zero replid with target_offset == 0 is skipped cleanly on both branches. */
    aaVReplWatermarkEntry z_ent = {0};
    z_ent.shard_id = make_sid(30);
    z_ent.deployment_id = 3;
    memcpy(z_ent.origin_replid, z, AA_REPLID_SIZE + 1);
    z_ent.epoch = 0;
    z_ent.target_offset = 0;
    assert(aaCheckSourceCaughtUpToWatermark(&z_ent, 1, &err) == AA_WM_OK);

    z_ent.shard_id = src;
    z_ent.deployment_id = 1;
    assert(aaCheckSourceCaughtUpToWatermark(&z_ent, 1, &err) == AA_WM_OK);

    zfree(wm);
    printf("  PASS watermark_capture_and_check\n");
}

static void case_slot_bitmap_get_self_replica(void) {
    struct clusterState cs;
    clusterNode primary, replica, unattached;
    uint8_t bmp[AA_SLOT_BITMAP_BYTES], expected[AA_SLOT_BITMAP_BYTES];

    memset(&cs, 0, sizeof(cs));
    memset(&primary, 0, sizeof(primary));
    memset(&replica, 0, sizeof(replica));
    memset(&unattached, 0, sizeof(unattached));
    primary.flags = CLUSTER_NODE_PRIMARY;
    replica.flags = CLUSTER_NODE_REPLICA;
    replica.replicaof = &primary;
    unattached.flags = CLUSTER_NODE_REPLICA;
    unattached.replicaof = NULL;

    cs.slots[0] = &primary;
    cs.slots[500] = &primary;
    cs.slots[16383] = &primary;

    memset(expected, 0, sizeof(expected));
    expected[0] |= 1U;
    expected[500 >> 3] |= (uint8_t)(1U << (500 & 7));
    expected[16383 >> 3] |= (uint8_t)(1U << (16383 & 7));

    server.cluster_enabled = 1;
    server.cluster = &cs;

    cs.myself = &primary;
    aaSlotBitmapGetSelf(bmp);
    assert(memcmp(bmp, expected, sizeof(bmp)) == 0);

    cs.myself = &replica;
    aaSlotBitmapGetSelf(bmp);
    assert(memcmp(bmp, expected, sizeof(bmp)) == 0);

    cs.myself = &unattached;
    aaSlotBitmapGetSelf(bmp);
    memset(expected, 0, sizeof(expected));
    assert(memcmp(bmp, expected, sizeof(bmp)) == 0);

    server.cluster_enabled = 0;
    server.cluster = NULL;
    aaSlotBitmapGetSelf(bmp);
    memset(expected, 0xFF, sizeof(expected));
    assert(memcmp(bmp, expected, sizeof(bmp)) == 0);
    printf("  PASS slot_bitmap_get_self_replica\n");
}

int main(void) {
    case_aof_lineage_header_transitions();
    case_watermark_capture_and_check();
    case_slot_bitmap_get_self_replica();
    printf("PASS test_slot_filter_lineage_wm (3/3 cases)\n");
    return 0;
}
