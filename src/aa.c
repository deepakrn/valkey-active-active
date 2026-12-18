#include "server.h"
#include "rdb.h"
#include "cluster.h"
#include "aa_lineage.h"
#include <math.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>

valkey_aa_hooks aa_hooks = {
    .on_command_gate = aaCommandGate,
    .on_local_mutation = NULL,
    .on_remote_apply = NULL,
    .on_fullsync_merge = NULL,
    .on_tombstone_apply = NULL,
};

/* ---------- Explicit Little-Endian Wire/Disk Codec Helpers ---------- */

static inline void aaPutLE16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void aaPutLE32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void aaPutLE64(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
}

static inline uint16_t aaGetLE16(const uint8_t *src) {
    return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

static inline uint32_t aaGetLE32(const uint8_t *src) {
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

static inline uint64_t aaGetLE64(const uint8_t *src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)src[i]) << (i * 8);
    return v;
}

static void aaEncodeFrameHdrV2(const aaFrameHdrV2 *hdr, uint8_t out[sizeof(aaFrameHdrV2)]) {
    out[0] = hdr->ver;
    out[1] = hdr->op_type;
    aaPutLE16(out + 2, hdr->origin_id);
    aaPutLE16(out + 4, hdr->dbid);
    aaPutLE16(out + 6, hdr->flags);
    aaPutLE64(out + 8, hdr->hlc);
    aaPutLE64(out + 16, hdr->seen_mask);
    aaPutLE64(out + 24, hdr->failover_epoch);
    aaPutLE64(out + 32, hdr->origin_offset);
    memcpy(out + 40, hdr->origin_replid, AA_REPLID_SIZE);
}

static void aaDecodeFrameHdrV2(const uint8_t in[sizeof(aaFrameHdrV2)], aaFrameHdrV2 *hdr) {
    hdr->ver = in[0];
    hdr->op_type = in[1];
    hdr->origin_id = aaGetLE16(in + 2);
    hdr->dbid = aaGetLE16(in + 4);
    hdr->flags = aaGetLE16(in + 6);
    hdr->hlc = aaGetLE64(in + 8);
    hdr->seen_mask = aaGetLE64(in + 16);
    hdr->failover_epoch = aaGetLE64(in + 24);
    hdr->origin_offset = aaGetLE64(in + 32);
    memcpy(hdr->origin_replid, in + 40, AA_REPLID_SIZE);
}

static void aaDecodeFrameHdrV1(const uint8_t in[sizeof(aaFrameHdr)], aaFrameHdrV2 *hdr) {
    hdr->ver = AA_FRAME_HDR_VERSION_V2;
    hdr->op_type = in[1];
    hdr->origin_id = aaGetLE16(in + 2);
    hdr->dbid = aaGetLE16(in + 4);
    hdr->flags = aaGetLE16(in + 6);
    hdr->hlc = aaGetLE64(in + 8);
    hdr->seen_mask = aaGetLE64(in + 16);
    hdr->failover_epoch = 0;
    hdr->origin_offset = 0;
    memset(hdr->origin_replid, '0', AA_REPLID_SIZE);
}

static int aaIsHex40(const char *s, size_t len) {
    if (!s || len != AA_REPLID_SIZE) return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
    }
    return 1;
}

static int aaParseU64(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) return C_ERR;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch < '0' || ch > '9') return C_ERR;
        uint64_t d = (uint64_t)(ch - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return C_ERR;
        v = v * 10ULL + d;
    }
    *out = v;
    return C_OK;
}

static void aaCopyReplid(char dst[AA_REPLID_SIZE + 1], const char *src) {
    if (src && aaIsHex40(src, strlen(src))) {
        memcpy(dst, src, AA_REPLID_SIZE);
    } else {
        memset(dst, '0', AA_REPLID_SIZE);
    }
    dst[AA_REPLID_SIZE] = '\0';
}

static void aaCopyReplidWire(char dst[AA_REPLID_SIZE], const char *src) {
    if (src && aaIsHex40(src, strnlen(src, AA_REPLID_SIZE))) {
        memcpy(dst, src, AA_REPLID_SIZE);
    } else {
        memset(dst, '0', AA_REPLID_SIZE);
    }
}

static void aaCopyReplidRaw(char dst[AA_REPLID_SIZE + 1], const char src[AA_REPLID_SIZE]) {
    if (src && aaIsHex40(src, AA_REPLID_SIZE)) {
        memcpy(dst, src, AA_REPLID_SIZE);
    } else {
        memset(dst, '0', AA_REPLID_SIZE);
    }
    dst[AA_REPLID_SIZE] = '\0';
}

static void aaSetLinkError(aaPeerLink *link, aaKnownPeer *kp, const char *msg) {
    if (link) {
        if (link->last_error) sdsfree(link->last_error);
        link->last_error = msg ? sdsnew(msg) : NULL;
    }
    if (kp) {
        if (kp->last_error) sdsfree(kp->last_error);
        kp->last_error = msg ? sdsnew(msg) : NULL;
        kp->last_error_mstime = mstime();
    }
}

static long long aaNextJitteredBackoff(long long *cur_ms) {
    long long base = (*cur_ms <= 0) ? 500 : (*cur_ms * 2);
    if (base > 30000) base = 30000;
    *cur_ms = base;
    long long jitter = (base > 4) ? ((long long)(rand() % (int)(base / 4))) : 0;
    return base + jitter;
}

static int aaIsFsyncGated(void) {
    return (server.aa_sim_fsync_hold ||
            (server.aof_state != AOF_OFF && server.aof_fsync == AOF_FSYNC_ALWAYS));
}

int aaHasRegisteredPNCounter(void) {
    return aaCrdtHasPNCounter();
}

/* ---------- Tombstone & TTL-meta kvstore helpers ---------- */

static const void *aaTombstoneEntryGetKey(const void *entry) {
    const aaTombstone *t = entry;
    return t->key_data + t->key_hdr_size;
}

static void aaTombstoneDestructor(void *entry) {
    aaTombstone *t = entry;
    size_t sz = zmalloc_size(t);
    size_t cur = atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed);
    if (cur >= sz)
        atomic_fetch_sub_explicit(&server.aa_tombstone_mem, sz, memory_order_relaxed);
    else
        atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
    zfree(t);
}

hashtableType aaTombstoneKVStoreType = {
    .entryGetKey = aaTombstoneEntryGetKey,
    .hashFunction = dictSdsHash,
    .keyCompare = dictSdsKeyCompare,
    .entryDestructor = aaTombstoneDestructor,
    .rehashingStarted = kvstoreHashtableRehashingStarted,
    .rehashingCompleted = kvstoreHashtableRehashingCompleted,
    .trackMemUsage = kvstoreHashtableTrackMemUsage,
    .getMetadataSize = kvstoreHashtableMetadataSize,
};

static const void *aaTtlMetaEntryGetKey(const void *entry) {
    const aaTtlMeta *m = entry;
    return m->key_data + m->key_hdr_size;
}

static void aaTtlMetaDestructor(void *entry) {
    zfree(entry);
}

hashtableType aaTtlMetaKVStoreType = {
    .entryGetKey = aaTtlMetaEntryGetKey,
    .hashFunction = dictSdsHash,
    .keyCompare = dictSdsKeyCompare,
    .entryDestructor = aaTtlMetaDestructor,
    .rehashingStarted = kvstoreHashtableRehashingStarted,
    .rehashingCompleted = kvstoreHashtableRehashingCompleted,
    .trackMemUsage = kvstoreHashtableTrackMemUsage,
    .getMetadataSize = kvstoreHashtableMetadataSize,
};

static aaTombstone *aaAllocTombstone(const char *key, size_t key_len, uint64_t delete_hlc, uint16_t origin_id, uint8_t flags) {
    char sds_type = sdsReqType(key_len);
    size_t sds_sz = sdsReqSize(key_len, sds_type);
    size_t usable = 0;
    aaTombstone *t = zmalloc_usable(sizeof(aaTombstone) + sds_sz, &usable);
    t->delete_hlc = delete_hlc;
    t->origin_id = origin_id;
    t->flags = flags;
    t->key_hdr_size = (uint8_t)sdsHdrSize(sds_type);
    sdswrite(t->key_data, sds_sz, sds_type, key, key_len);
    atomic_fetch_add_explicit(&server.aa_tombstone_mem, usable, memory_order_relaxed);
    return t;
}

static aaTtlMeta *aaAllocTtlMeta(const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t origin_id, uint8_t persisted) {
    char sds_type = sdsReqType(key_len);
    size_t sds_sz = sdsReqSize(key_len, sds_type);
    aaTtlMeta *m = zmalloc(sizeof(aaTtlMeta) + sds_sz);
    m->ttl_hlc = ttl_hlc;
    m->origin_id = origin_id;
    m->persisted = persisted;
    m->key_hdr_size = (uint8_t)sdsHdrSize(sds_type);
    sdswrite(m->key_data, sds_sz, sds_type, key, key_len);
    return m;
}

static int aaKeyIndex(const char *key, size_t key_len) {
    return server.cluster_enabled ? (int)keyHashSlot((char *)key, (int)key_len) : 0;
}

/* Stack sds wrapper for read lookups without heap allocs when key_len fits. */
static sds aaTempSds(const char *key, size_t key_len, char *stack_buf, size_t stack_cap, sds *heap_out) {
    *heap_out = NULL;
    char sds_type = sdsReqType(key_len);
    size_t need = sdsReqSize(key_len, sds_type);
    if (need <= stack_cap) {
        return sdswrite(stack_buf, need, sds_type, key, key_len);
    }
    *heap_out = sdsnewlen(key, key_len);
    return *heap_out;
}

/* ---------- Lifecycle & Startup Validation ---------- */

void aaInitServer(void) {
    hlcInit(&server.aa_clock, mstime());
    if (server.aa_origin_id <= 0) server.aa_origin_id = 1;
    if (server.aa_hop_slot < 0 || (server.aa_hop_slot >= 64 && server.aa_hop_slot != AA_HOP_SLOT_OVERFLOW)) {
        server.aa_hop_slot = AA_HOP_SLOT_OVERFLOW;
    }
    if (server.aa_proto_version == 0) server.aa_proto_version = AA_FRAME_HDR_VERSION_V2;
    if (server.aa_origin_backlog_size == 0) server.aa_origin_backlog_size = AA_ORIGIN_BACKLOG_SIZE_DEFAULT;
    if (server.aa_max_total_backlog_bytes == 0) server.aa_max_total_backlog_bytes = AA_MAX_TOTAL_BACKLOG_BYTES_DEFAULT;
    if (server.aa_max_outbound_hold_bytes == 0) server.aa_max_outbound_hold_bytes = AA_MAX_OUTBOUND_HOLD_BYTES_DEFAULT;
    if (server.aa_dedup_max_entries == 0) server.aa_dedup_max_entries = AA_DEDUP_MAX_ENTRIES_DEFAULT;
    if (server.aa_max_concurrent_fullsyncs <= 0) server.aa_max_concurrent_fullsyncs = AA_MAX_CONCURRENT_FULLSYNCS_DEFAULT;

    server.aa_origin_backlogs = listCreate();
    server.aa_backlog_total_bytes = 0;
    server.aa_v_repl = listCreate();
    server.aa_known_peers = listCreate();
    server.aa_peer_links = listCreate();
    server.aa_outbound_peers = listCreate();
    atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
    server.aa_outbound_hold_list = listCreate();
    server.aa_outbound_hold_bytes = 0;
    server.aa_aof_batch_seq_next = 0;
    server.aa_aof_batch_seq_committed = 0;
    server.aa_applied_hlc_watermark = 0;
    server.aa_durable_hlc_watermark = 0;
    server.aa_self_fenced_quorum_loss = 0;
    server.aa_quorum_loss_since_mstime = 0;
    server.aa_gc_drain_in_progress = 0;
    server.aa_last_eject_mstime = 0;
    server.aa_active_fullsyncs = 0;
    server.aa_aof_hdr_max_epoch = 0;
    server.aa_failover_epoch = 0;
    server.aa_prev_failover_epoch = 0;
    server.aa_origin_replid2[0] = '\0';
    server.aa_second_replid_offset = 0;
    memset(server.aa_lineage_history, 0, sizeof(server.aa_lineage_history));
    server.aa_lineage_hist_head = 0;
    server.aa_lineage_hist_count = 0;
    server.aa_gc_floor_hlc = 0;

    if (server.aa_enabled) {
        /* Slot 0 MUST register before Slot 1 (BgIteration) so aaKeyMeta stays at offset 0. */
        objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(aaKeyMeta));
    }
}

static void aaSeedClusterPeersConfig(void) {
    if (!server.aa_cluster_peers || server.aa_cluster_peers[0] == '\0') return;
    sds copy = sdsnew(server.aa_cluster_peers);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        sdstrim(parts[i], " \t");
        if (sdslen(parts[i]) == 0) continue;
        char *c1 = strchr(parts[i], ':');
        if (!c1) continue;
        *c1 = '\0';
        char *c2 = strchr(c1 + 1, ':');
        long long port = 0, orig = 0;
        if (c2) {
            *c2 = '\0';
            string2ll(c2 + 1, strlen(c2 + 1), &orig);
        }
        if (!string2ll(c1 + 1, strlen(c1 + 1), &port) || port < 1 || port > 65535) continue;
        aaPeerLink *link = zcalloc(sizeof(*link));
        link->host = sdsnew(parts[i]);
        link->port = (int)port;
        link->peer_origin_id = (orig > 0 && orig <= 65534) ? (uint16_t)orig : 0;
        link->rdb_fd = -1;
        listAddNodeTail(server.aa_peer_links, link);
        if (link->peer_origin_id > 0) aaGetOrCreateKnownPeer(link->peer_origin_id);
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

void aaCheckStartupConfig(void) {
    if (!server.aa_enabled) return;
    if (server.aa_origin_id <= 0 || server.aa_origin_id > 65534) {
        serverLog(LL_WARNING, "AA: Invalid aa-origin-id=%d (must be 1..65534); aborting", server.aa_origin_id);
        exit(1);
    }
    if (server.aa_hop_slot < 0 || (server.aa_hop_slot >= 64 && server.aa_hop_slot != AA_HOP_SLOT_OVERFLOW)) {
        server.aa_hop_slot = AA_HOP_SLOT_OVERFLOW;
    }
    if (server.aof_enabled && !server.aof_use_rdb_preamble) {
        serverLog(LL_WARNING, "AA: Active-Active with AOF requires aof-use-rdb-preamble yes; aborting");
        exit(1);
    }
    if (server.aa_fenced_rejoin_policy == AA_REJOIN_MERGE_POST_GC && aaHasRegisteredPNCounter()) {
        serverLog(LL_WARNING, "AA: merge-post-gc rejoin policy is unsupported with PN-Counter CRDT loaded; aborting");
        exit(1);
    }
    if (server.aa_allow_v1_compat) {
        serverLog(LL_WARNING, "AA: aa-allow-v1-compat is enabled; disable after rolling upgrade completes");
    }
    if (server.aa_self_fence_on_quorum_loss) {
        serverLog(LL_NOTICE, "AA: aa-self-fence-on-quorum-loss is enabled");
    }
    if (server.aa_lww_fallback_on_collections) {
        serverLog(LL_WARNING, "AA: aa-lww-fallback-on-collections is enabled; collection writes may lose concurrent updates");
    }
    if (server.aa_unsafe_nx_predicates) {
        serverLog(LL_WARNING, "AA: aa-unsafe-nx-predicates is enabled; conditional writes are not convergent across regions");
    }
    aaSeedClusterPeersConfig();
}

void aaInitDb(serverDb *db) {
    if (!server.aa_enabled) {
        db->tombstones = NULL;
        db->ttl_meta = NULL;
        db->aa_db_epoch = 0;
        db->aa_hlc_flush = 0;
        db->aa_flush_origin = 0;
        db->aa_slot_flush_meta = NULL;
        return;
    }
    int slot_bits = server.cluster_enabled ? CLUSTER_SLOT_MASK_BITS : 0;
    int flags = KVSTORE_ALLOCATE_HASHTABLES_ON_DEMAND;
    if (server.cluster_enabled) flags |= KVSTORE_FREE_EMPTY_HASHTABLES;

    db->tombstones = kvstoreCreate(&aaTombstoneKVStoreType, slot_bits, flags);
    db->ttl_meta = kvstoreCreate(&aaTtlMetaKVStoreType, slot_bits, flags);
    db->aa_db_epoch = 0;
    db->aa_hlc_flush = 0;
    db->aa_flush_origin = 0;
    db->aa_slot_flush_meta = NULL;
}

void aaFreeDb(serverDb *db) {
    if (db->tombstones) kvstoreRelease(db->tombstones);
    if (db->ttl_meta) kvstoreRelease(db->ttl_meta);
    if (db->aa_slot_flush_meta) zfree(db->aa_slot_flush_meta);
    db->tombstones = NULL;
    db->ttl_meta = NULL;
    db->aa_slot_flush_meta = NULL;
}

void aaResetDbState(serverDb *db, int clear_kvstores, int async) {
    if (!db) return;
    if (clear_kvstores && !async) {
        if (db->tombstones) kvstoreEmpty(db->tombstones, NULL);
        if (db->ttl_meta) kvstoreEmpty(db->ttl_meta, NULL);
    }
    if (db->aa_slot_flush_meta) {
        memset(db->aa_slot_flush_meta, 0, sizeof(aaSlotFlushMeta) * CLUSTER_SLOTS);
    }
}

/* ---------- Key Metadata, HLC & Slot Flush Metadata ---------- */

aaKeyMeta *aaGetKeyMeta(const robj *o) {
    if (!server.aa_enabled || o == NULL) return NULL;
    return (aaKeyMeta *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
}

void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t origin_id, uint16_t flags) {
    aaKeyMeta *km = aaGetKeyMeta(o);
    if (!km) return;
    km->hlc = hlc;
    km->origin_id = origin_id;
    km->flags = flags;
}

uint64_t aaNextLocalHlc(int *out_stalled) {
    int stalled = 0;
    uint64_t hlc = hlcTickLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, &stalled);
    if (out_stalled) *out_stalled = stalled;
    return hlc;
}

int aaHlcBorrowExhausted(void) {
    if (server.aa_max_hlc_borrow_ms < 0) return 0;
    uint64_t now_u = (mstime() > 0) ? (uint64_t)mstime() : 0ULL;
    uint64_t prev_ms = AA_HLC_MS(server.aa_clock.last_hlc);
    uint16_t prev_log = AA_HLC_LOGICAL(server.aa_clock.last_hlc);
    return (now_u <= prev_ms && prev_log >= AA_HLC_LOGICAL_MASK &&
            server.aa_clock.local_borrowed_ms >= server.aa_max_hlc_borrow_ms);
}

int aaGetSlotFlushMeta(serverDb *db, int slot, aaSlotFlushMeta *out) {
    if (!db || !db->aa_slot_flush_meta || slot < 0 || slot >= CLUSTER_SLOTS) return 0;
    aaSlotFlushMeta *m = &db->aa_slot_flush_meta[slot];
    if (m->flush_hlc == 0) return 0;
    if (out) *out = *m;
    return 1;
}

void aaSetSlotFlushMeta(serverDb *db, int slot, uint64_t hlc, uint16_t origin, uint64_t epoch) {
    if (!db || slot < 0 || slot >= CLUSTER_SLOTS || hlc == 0) return;
    if (!db->aa_slot_flush_meta) {
        db->aa_slot_flush_meta = zcalloc(sizeof(aaSlotFlushMeta) * CLUSTER_SLOTS);
    }
    aaSlotFlushMeta *m = &db->aa_slot_flush_meta[slot];
    if (aaHlcCompare(hlc, origin, m->flush_hlc, m->flush_origin) > 0) {
        m->flush_hlc = hlc;
        m->flush_origin = origin;
        if (epoch > m->flush_epoch) m->flush_epoch = epoch;
    }
}

void aaMaxFlushMetaForKey(serverDb *db, sds key, uint64_t *out_hlc, uint16_t *out_origin) {
    if (out_hlc) *out_hlc = 0;
    if (out_origin) *out_origin = 0;
    if (!db) return;
    uint64_t best_hlc = db->aa_hlc_flush;
    uint16_t best_orig = db->aa_flush_origin;
    if (server.cluster_enabled && db->aa_slot_flush_meta && key) {
        int slot = (int)keyHashSlot(key, (int)sdslen(key));
        aaSlotFlushMeta *sm = &db->aa_slot_flush_meta[slot];
        if (sm->flush_hlc > 0 && aaHlcCompare(sm->flush_hlc, sm->flush_origin, best_hlc, best_orig) > 0) {
            best_hlc = sm->flush_hlc;
            best_orig = sm->flush_origin;
        }
    }
    if (out_hlc) *out_hlc = best_hlc;
    if (out_origin) *out_origin = best_orig;
}

/* ---------- Tombstones & TTL Meta ---------- */

void aaTombstoneRecord(serverDb *db, const char *key, size_t key_len, uint64_t delete_hlc, uint16_t origin_id, uint8_t flags) {
    if (!db || !db->tombstones || !key) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *existing = NULL;
    if (kvstoreHashtableFind(db->tombstones, didx, ksds, &existing)) {
        aaTombstone *cur = existing;
        if (aaHlcCompare(delete_hlc, origin_id, cur->delete_hlc, cur->origin_id) <= 0) {
            if (heap) sdsfree(heap);
            return;
        }
        kvstoreHashtableDelete(db->tombstones, didx, ksds);
    }
    aaTombstone *t = aaAllocTombstone(key, key_len, delete_hlc, origin_id, flags);
    bool added = kvstoreHashtableAdd(db->tombstones, didx, t);
    serverAssert(added);
    if (heap) sdsfree(heap);
}

int aaTombstoneFind(serverDb *db, const char *key, size_t key_len, uint64_t *out_hlc, uint16_t *out_origin_id, uint8_t *out_flags) {
    if (!db || !db->tombstones || !key || kvstoreSize(db->tombstones) == 0) return 0;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *entry = NULL;
    int found = kvstoreHashtableFind(db->tombstones, didx, ksds, &entry) ? 1 : 0;
    if (found) {
        aaTombstone *t = entry;
        if (out_hlc) *out_hlc = t->delete_hlc;
        if (out_origin_id) *out_origin_id = t->origin_id;
        if (out_flags) *out_flags = t->flags;
    }
    if (heap) sdsfree(heap);
    return found;
}

void aaTombstoneRemove(serverDb *db, const char *key, size_t key_len) {
    if (!db || !db->tombstones || !key || kvstoreSize(db->tombstones) == 0) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);
    kvstoreHashtableDelete(db->tombstones, didx, ksds);
    if (heap) sdsfree(heap);
}

void aaTtlMetaSet(serverDb *db, const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t origin_id, uint8_t persisted) {
    if (!db || !db->ttl_meta || !key) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *existing = NULL;
    if (kvstoreHashtableFind(db->ttl_meta, didx, ksds, &existing)) {
        aaTtlMeta *cur = existing;
        if (aaHlcCompare(ttl_hlc, origin_id, cur->ttl_hlc, cur->origin_id) < 0) {
            if (heap) sdsfree(heap);
            return;
        }
        kvstoreHashtableDelete(db->ttl_meta, didx, ksds);
    }
    aaTtlMeta *m = aaAllocTtlMeta(key, key_len, ttl_hlc, origin_id, persisted);
    bool added = kvstoreHashtableAdd(db->ttl_meta, didx, m);
    serverAssert(added);
    if (heap) sdsfree(heap);
}

int aaTtlMetaFind(serverDb *db, const char *key, size_t key_len, uint64_t *out_ttl_hlc, uint16_t *out_origin_id, uint8_t *out_persisted) {
    if (!db || !db->ttl_meta || !key || kvstoreSize(db->ttl_meta) == 0) return 0;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *entry = NULL;
    int found = kvstoreHashtableFind(db->ttl_meta, didx, ksds, &entry) ? 1 : 0;
    if (found) {
        aaTtlMeta *m = entry;
        if (out_ttl_hlc) *out_ttl_hlc = m->ttl_hlc;
        if (out_origin_id) *out_origin_id = m->origin_id;
        if (out_persisted) *out_persisted = m->persisted;
    }
    if (heap) sdsfree(heap);
    return found;
}

void aaTtlMetaDelete(serverDb *db, const char *key, size_t key_len) {
    if (!db || !db->ttl_meta || !key || kvstoreSize(db->ttl_meta) == 0) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);
    kvstoreHashtableDelete(db->ttl_meta, didx, ksds);
    if (heap) sdsfree(heap);
}

/* ---------- Per-Origin Backlogs, Lineage History & Bounded Dedup ---------- */

aaOriginBacklog *aaFindOriginBacklog(uint16_t origin_id) {
    if (!server.aa_origin_backlogs) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_origin_backlogs, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginBacklog *b = ln->value;
        if (b->origin_id == origin_id) return b;
    }
    return NULL;
}

static void aaSyncSelfBacklogLineage(aaOriginBacklog *b) {
    if (!b || b->origin_id != (uint16_t)server.aa_origin_id) return;
    aaCopyReplid(b->active_replid, server.replid);
    b->failover_epoch = server.aa_failover_epoch;
    memcpy(b->history, server.aa_lineage_history, sizeof(b->history));
    b->hist_head = server.aa_lineage_hist_head;
    b->hist_count = server.aa_lineage_hist_count;
}

aaOriginBacklog *aaGetOrCreateOriginBacklog(uint16_t origin_id) {
    aaOriginBacklog *b = aaFindOriginBacklog(origin_id);
    if (b) {
        aaSyncSelfBacklogLineage(b);
        return b;
    }
    size_t cap = (size_t)server.aa_origin_backlog_size;
    if (cap < 1024) cap = AA_ORIGIN_BACKLOG_SIZE_DEFAULT;
    if (server.aa_max_total_backlog_bytes > 0 && server.aa_backlog_total_bytes + cap > server.aa_max_total_backlog_bytes) {
        size_t rem = (server.aa_max_total_backlog_bytes > server.aa_backlog_total_bytes)
                         ? (server.aa_max_total_backlog_bytes - server.aa_backlog_total_bytes)
                         : 0;
        if (rem >= 1024) {
            cap = rem;
        } else {
            serverLog(LL_WARNING, "AA: aa_max_total_backlog_bytes (%llu) exhausted; clamping origin=%u backlog to minimum",
                      server.aa_max_total_backlog_bytes, origin_id);
            cap = rem > 0 ? rem : 1024;
        }
    }
    b = zcalloc(sizeof(*b));
    b->origin_id = origin_id;
    b->cap = cap;
    b->buf = zmalloc(b->cap);
    b->bound_cap = 16384;
    b->bounds = zcalloc(b->bound_cap * sizeof(uint64_t));
    aaCopyReplid(b->active_replid, (origin_id == (uint16_t)server.aa_origin_id) ? server.replid : NULL);
    aaSyncSelfBacklogLineage(b);
    server.aa_backlog_total_bytes += b->cap;
    listAddNodeTail(server.aa_origin_backlogs, b);
    return b;
}

static int aaBacklogMatchesLineage(const aaOriginBacklog *b, const char *replid, uint64_t epoch, uint64_t off) {
    if (!b || !replid || !aaIsHex40(replid, strlen(replid))) return 0;
    if (b->active_replid[0] && !strcmp(b->active_replid, replid) && epoch == b->failover_epoch) {
        return 1;
    }
    for (int i = 0; i < b->hist_count && i < AA_LINEAGE_HISTORY_CAP; i++) {
        int idx = (b->hist_head + i) % AA_LINEAGE_HISTORY_CAP;
        const aaLineageHistEntry *h = &b->history[idx];
        if (!strcmp(h->replid, replid) && h->failover_epoch == epoch &&
            off >= h->start_offset && off <= h->end_offset) {
            return 1;
        }
    }
    return 0;
}

static void aaBacklogPushBoundary(aaOriginBacklog *b, uint64_t end_off) {
    if (b->bound_count == b->bound_cap) {
        size_t ncap = b->bound_cap * 2;
        uint64_t *nb = zcalloc(ncap * sizeof(uint64_t));
        for (size_t i = 0; i < b->bound_count; i++) {
            nb[i] = b->bounds[(b->bound_head + i) % b->bound_cap];
        }
        zfree(b->bounds);
        b->bounds = nb;
        b->bound_head = 0;
        b->bound_cap = ncap;
    }
    size_t tail = (b->bound_head + b->bound_count) % b->bound_cap;
    b->bounds[tail] = end_off;
    b->bound_count++;
}

static int aaBacklogHasBoundary(const aaOriginBacklog *b, uint64_t off) {
    if (!b) return off == 0;
    if (off < b->start_offset || off > b->end_offset) return 0;
    if (off == b->start_offset || off == b->end_offset) return 1;
    if (b->bound_count == 0) return 0;
    size_t lo = 0, hi = b->bound_count - 1;
    while (lo <= hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t val = b->bounds[(b->bound_head + mid) % b->bound_cap];
        if (val == off) return 1;
        if (val < off) lo = mid + 1;
        else {
            if (mid == 0) break;
            hi = mid - 1;
        }
    }
    return 0;
}

void aaBacklogAppend(uint16_t origin_id, const char *data, size_t len, uint64_t hlc) {
    if (!data || len == 0) return;
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(origin_id);

    /* Oversized frame rule: advance canonical cursor and reset ring window. */
    if (len > b->cap / 2) {
        b->end_offset += len;
        b->start_offset = b->end_offset;
        b->bound_count = 0;
        b->bound_head = 0;
        server.aa_backlog_oversize_reset_total++;
        if (hlc > b->latest_hlc) b->latest_hlc = hlc;
        return;
    }

    uint64_t prev_end = b->end_offset;
    size_t pos = (size_t)(b->end_offset % b->cap);
    size_t first = b->cap - pos;
    if (first > len) first = len;
    memcpy(b->buf + pos, data, first);
    if (len > first) memcpy(b->buf, data + first, len - first);
    b->end_offset += len;

    /* Advance start_offset ONLY to an exact recorded frame boundary >= (end_offset - cap). */
    if (b->end_offset - b->start_offset > b->cap) {
        uint64_t min_start = b->end_offset - b->cap;
        uint64_t new_start = prev_end;
        while (b->bound_count > 0) {
            uint64_t cand = b->bounds[b->bound_head];
            b->bound_head = (b->bound_head + 1) % b->bound_cap;
            b->bound_count--;
            if (cand >= min_start) {
                new_start = cand;
                break;
            }
        }
        b->start_offset = new_start;
    }
    aaBacklogPushBoundary(b, b->end_offset);
    if (hlc > b->latest_hlc) b->latest_hlc = hlc;
}

static void aaBacklogCopyBytes(const aaOriginBacklog *b, uint64_t off, char *dst, size_t len) {
    size_t pos = (size_t)(off % b->cap);
    size_t first = b->cap - pos;
    if (first > len) first = len;
    memcpy(dst, b->buf + pos, first);
    if (len > first) memcpy(dst + first, b->buf, len - first);
}

static sds aaBacklogReadRangeCapped(aaOriginBacklog *b, uint64_t start_off, uint64_t max_end_off) {
    if (!b || !aaBacklogHasBoundary(b, start_off) || start_off >= b->end_offset) return NULL;
    uint64_t eff_end = b->end_offset;
    if (max_end_off < eff_end) {
        eff_end = start_off;
        for (size_t i = 0; i < b->bound_count; i++) {
            uint64_t cand = b->bounds[(b->bound_head + i) % b->bound_cap];
            if (cand > start_off && cand <= max_end_off) eff_end = cand;
        }
        if (eff_end <= start_off) return NULL;
    }
    size_t avail = (size_t)(eff_end - start_off);
    sds out = sdsnewlen(NULL, avail);
    aaBacklogCopyBytes(b, start_off, out, avail);
    return out;
}

static int aaExtractHdrFromRawFrame(const char *buf, size_t len, size_t *out_hdr_off, aaFrameHdrV2 *out_hdr) {
    if (!buf || len < 20 || buf[0] != '*') return 0;
    const char *p = buf + 1;
    const char *end = buf + len;
    while (p < end && *p >= '0' && *p <= '9') p++;
    if (p + 2 > end || p[0] != '\r' || p[1] != '\n') return 0;
    p += 2;
    const char tag2[] = "$7\r\nAAFRAME\r\n$80\r\n";
    size_t tlen = sizeof(tag2) - 1;
    if ((size_t)(end - p) >= tlen + sizeof(aaFrameHdrV2) + 2 &&
        strncasecmp(p, tag2, tlen) == 0 &&
        p[tlen + sizeof(aaFrameHdrV2)] == '\r' &&
        p[tlen + sizeof(aaFrameHdrV2) + 1] == '\n') {
        p += tlen;
        if (out_hdr_off) *out_hdr_off = (size_t)(p - buf);
        if (out_hdr) aaDecodeFrameHdrV2((const uint8_t *)p, out_hdr);
        return 1;
    }
    return 0;
}

static int aaHopTrailContains(const uint16_t *trail, size_t count, uint16_t target) {
    for (size_t i = 0; i < count; i++) {
        if (trail[i] == target) return 1;
    }
    return 0;
}

static int aaAppendHopTrailToFrame(const char *canon,
                                   size_t len,
                                   const uint16_t *in_trail,
                                   size_t in_count,
                                   uint16_t self_id,
                                   sds *out_wire) {
    if (in_count >= AA_MAX_HOP_TRAIL) {
        serverLog(LL_WARNING, "AA: Dropping relay frame because hop_trail reached max (%d)", AA_MAX_HOP_TRAIL);
        return C_ERR;
    }
    aaFrameHdrV2 hdr;
    size_t hdr_off = 0;
    if (!aaExtractHdrFromRawFrame(canon, len, &hdr_off, &hdr)) {
        *out_wire = sdsnewlen(canon, len);
        return C_OK;
    }
    const char *p = canon + 1;
    const char *end = canon + len;
    long long argc = 0;
    const char *nl = memchr(p, '\r', (size_t)(end - p));
    if (!nl || !string2ll(p, (size_t)(nl - p), &argc) || argc < 2) {
        *out_wire = sdsnewlen(canon, len);
        return C_OK;
    }
    /* Compute insertion point immediately after optional prev_hlc and val_hlc arguments. */
    const char *ins = canon + hdr_off + sizeof(aaFrameHdrV2) + 2;
    int skip_args = ((hdr.flags & AA_FLAG_HAS_PREV_HLC) ? 1 : 0) +
                    ((hdr.flags & AA_FLAG_HAS_VAL_HLC) ? 1 : 0);
    for (int i = 0; i < skip_args; i++) {
        if (ins >= end || *ins != '$') return C_ERR;
        const char *bnl = memchr(ins + 1, '\r', (size_t)(end - (ins + 1)));
        long long blen = 0;
        if (!bnl || bnl + 2 > end || !string2ll(ins + 1, (size_t)(bnl - (ins + 1)), &blen) || blen < 0) return C_ERR;
        ins = bnl + 2 + blen + 2;
        if (ins > end) return C_ERR;
    }

    uint16_t trail[AA_MAX_HOP_TRAIL];
    size_t tcnt = 0;
    for (size_t i = 0; i < in_count; i++) trail[tcnt++] = in_trail[i];
    if (!aaHopTrailContains(trail, tcnt, self_id)) {
        trail[tcnt++] = self_id;
    }
    uint8_t trail_bytes[AA_MAX_HOP_TRAIL * 2];
    for (size_t i = 0; i < tcnt; i++) aaPutLE16(trail_bytes + i * 2, trail[i]);

    hdr.flags |= AA_FLAG_HAS_HOP_TRAIL;
    uint8_t enc_hdr[sizeof(aaFrameHdrV2)];
    aaEncodeFrameHdrV2(&hdr, enc_hdr);

    sds wire = sdsempty();
    wire = sdscatprintf(wire, "*%lld\r\n", argc + 1);
    size_t after_argc_off = (size_t)((nl + 2) - canon);
    wire = sdscatlen(wire, canon + after_argc_off, hdr_off - after_argc_off);
    wire = sdscatlen(wire, enc_hdr, sizeof(enc_hdr));
    size_t mid_start = hdr_off + sizeof(enc_hdr);
    size_t mid_len = (size_t)(ins - (canon + mid_start));
    wire = sdscatlen(wire, canon + mid_start, mid_len);
    wire = sdscatprintf(wire, "$%zu\r\n", tcnt * 2);
    wire = sdscatlen(wire, trail_bytes, tcnt * 2);
    wire = sdscatlen(wire, "\r\n", 2);
    wire = sdscatlen(wire, ins, (size_t)(end - ins));
    *out_wire = wire;
    return C_OK;
}

static size_t aaNextRespFrameLen(const char *buf, size_t rem) {
    if (!buf || rem < 4 || buf[0] != '*') return 0;
    const char *p = buf + 1;
    const char *end = buf + rem;
    long long argc = 0;
    const char *nl = memchr(p, '\r', (size_t)(end - p));
    if (!nl || nl + 2 > end || nl[1] != '\n' || !string2ll(p, (size_t)(nl - p), &argc) || argc <= 0) return 0;
    p = nl + 2;
    for (long long i = 0; i < argc; i++) {
        if (p >= end || *p != '$') return 0;
        p++;
        nl = memchr(p, '\r', (size_t)(end - p));
        long long blen = 0;
        if (!nl || nl + 2 > end || nl[1] != '\n' || !string2ll(p, (size_t)(nl - p), &blen) || blen < 0) return 0;
        p = nl + 2;
        if ((size_t)(end - p) < (size_t)blen + 2) return 0;
        p += blen + 2;
    }
    return (size_t)(p - buf);
}

static void aaSendSingleFrameToPeers(const char *frame,
                                     size_t len,
                                     uint64_t hdr_seen_mask,
                                     const uint16_t *in_trail,
                                     size_t in_trail_len) {
    if (!server.aa_outbound_peers || listLength(server.aa_outbound_peers) == 0) return;

    aaFrameHdrV2 hdr;
    size_t hdr_off = 0;
    int has_hdr = aaExtractHdrFromRawFrame(frame, len, &hdr_off, &hdr);
    uint64_t base_mask = has_hdr ? hdr.seen_mask : hdr_seen_mask;
    uint16_t msg_origin = has_hdr ? hdr.origin_id : 0;

    uint64_t wire_mask = base_mask;
    int any_peer = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap) continue;
        if (msg_origin != 0 && peer->aa_peer_origin_id == msg_origin) continue;
        if (in_trail_len > 0 && aaHopTrailContains(in_trail, in_trail_len, peer->aa_peer_origin_id)) continue;
        aaKnownPeer *kp = aaFindKnownPeer(peer->aa_peer_origin_id);
        if (kp && kp->hop_slot < 64 && (base_mask & (1ULL << kp->hop_slot)) != 0) continue;
        any_peer = 1;
        if (kp && kp->hop_slot < 64) wire_mask |= (1ULL << kp->hop_slot);
    }
    if (!any_peer) return;

    const char *send_base = frame;
    size_t send_len = len;
    sds trail_wire = NULL;
    if (has_hdr && (server.aa_hop_slot == AA_HOP_SLOT_OVERFLOW || in_trail_len > 0)) {
        if (aaAppendHopTrailToFrame(frame, len, in_trail, in_trail_len,
                                    (uint16_t)server.aa_origin_id, &trail_wire) != C_OK) {
            return;
        }
        send_base = trail_wire;
        send_len = sdslen(trail_wire);
        has_hdr = aaExtractHdrFromRawFrame(send_base, send_len, &hdr_off, &hdr);
    }

    char stack_buf[512];
    char *heap_buf = NULL;
    char *copy = (send_len <= sizeof(stack_buf)) ? stack_buf : (heap_buf = zmalloc(send_len));
    memcpy(copy, send_base, send_len);
    if (trail_wire) sdsfree(trail_wire);

    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap) continue;
        if (msg_origin != 0 && peer->aa_peer_origin_id == msg_origin) continue;
        if (in_trail_len > 0 && aaHopTrailContains(in_trail, in_trail_len, peer->aa_peer_origin_id)) continue;
        aaKnownPeer *kp = aaFindKnownPeer(peer->aa_peer_origin_id);
        if (kp && kp->hop_slot < 64 && (base_mask & (1ULL << kp->hop_slot)) != 0) continue;
        if (has_hdr) {
            uint64_t pmask = wire_mask;
            if (kp && kp->hop_slot < 64) pmask &= ~(1ULL << kp->hop_slot);
            hdr.seen_mask = pmask;
            hdr.flags &= (uint16_t)~AA_FLAG_LOCAL_HA_REPL;
            aaEncodeFrameHdrV2(&hdr, (uint8_t *)(copy + hdr_off));
        }
        aaWritePeerProto(peer, copy, send_len);
        server.aa_frames_sent_total++;
    }
    if (heap_buf) zfree(heap_buf);
}

static void aaBacklogReplayOtherUnseen(const aaOriginBacklog *b, client *c, uint8_t peer_hop) {
    if (!b || !c || b->bound_count == 0 || b->start_offset >= b->end_offset) return;
    uint64_t frame_start = b->start_offset;
    for (size_t i = 0; i < b->bound_count; i++) {
        uint64_t frame_end = b->bounds[(b->bound_head + i) % b->bound_cap];
        if (frame_end <= frame_start || frame_end > b->end_offset) break;
        size_t flen = (size_t)(frame_end - frame_start);
        sds raw = sdsnewlen(NULL, flen);
        aaBacklogCopyBytes(b, frame_start, raw, flen);
        aaFrameHdrV2 hdr;
        int skip = 0;
        if (aaExtractHdrFromRawFrame(raw, flen, NULL, &hdr)) {
            if (peer_hop < 64 && (hdr.seen_mask & (1ULL << peer_hop)) != 0) skip = 1;
        }
        if (!skip) {
            if (server.aa_hop_slot == AA_HOP_SLOT_OVERFLOW) {
                sds wire = NULL;
                if (aaAppendHopTrailToFrame(raw, flen, NULL, 0, (uint16_t)server.aa_origin_id, &wire) == C_OK) {
                    aaWritePeerProto(c, wire, sdslen(wire));
                    sdsfree(wire);
                }
            } else {
                aaWritePeerProto(c, raw, flen);
            }
        }
        sdsfree(raw);
        frame_start = frame_end;
    }
}

aaOriginOffset *aaFindVRepl(uint16_t origin_id) {
    if (!server.aa_v_repl) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        if (v->origin_id == origin_id) return v;
    }
    return NULL;
}

aaOriginOffset *aaGetOrCreateVRepl(uint16_t origin_id) {
    aaOriginOffset *v = aaFindVRepl(origin_id);
    if (v) return v;
    v = zcalloc(sizeof(*v));
    v->origin_id = origin_id;
    aaCopyReplid(v->origin_replid, (origin_id == (uint16_t)server.aa_origin_id) ? server.replid : NULL);
    listAddNodeTail(server.aa_v_repl, v);
    return v;
}

static uint64_t aaReplidHash64(const char *replid) {
    if (!replid || replid[0] == '\0') return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    size_t len = strnlen(replid, AA_REPLID_SIZE);
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)replid[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static inline size_t aaDedupHash(uint64_t rhash, uint64_t offset, uint8_t is_split, size_t cap) {
    uint64_t x = offset ^ rhash ^ ((uint64_t)is_split * 0x9e3779b97f4a7c15ULL);
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    x ^= (x >> 31);
    return (size_t)(x & (cap - 1));
}

static int aaDedupContains(const aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split) {
    if (!v || !v->seen_entries || v->seen_cap == 0 || offset == 0) return 0;
    uint64_t rh = aaReplidHash64(replid);
    size_t idx = aaDedupHash(rh, offset, is_split, v->seen_cap);
    for (size_t step = 0; step < v->seen_cap; step++) {
        const aaDedupEntry *e = &v->seen_entries[idx];
        if (!e->used) return 0;
        if (e->replid_hash == rh && e->offset == offset && e->is_split_reconciled == is_split) return 1;
        idx = (idx + 1) & (v->seen_cap - 1);
    }
    return 0;
}

static int aaDedupInsert(aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split) {
    if (!v || offset == 0) return C_OK;
    if (aaDedupContains(v, replid, offset, is_split)) return C_OK;
    size_t max_entries = (size_t)server.aa_dedup_max_entries;
    if (max_entries == 0) max_entries = AA_DEDUP_MAX_ENTRIES_DEFAULT;
    if (v->seen_count >= max_entries) return C_ERR;

    if (!v->seen_entries || (v->seen_count + 1) * 2 >= v->seen_cap) {
        size_t ncap = v->seen_cap ? v->seen_cap * 2 : 1024;
        if (ncap > max_entries * 2) {
            size_t pow2 = 1024;
            while (pow2 < max_entries * 2) pow2 *= 2;
            ncap = pow2;
        }
        aaDedupEntry *ntab = zcalloc(ncap * sizeof(aaDedupEntry));
        for (size_t i = 0; i < v->seen_cap; i++) {
            const aaDedupEntry *e = &v->seen_entries[i];
            if (!e->used) continue;
            size_t j = aaDedupHash(e->replid_hash, e->offset, e->is_split_reconciled, ncap);
            while (ntab[j].used) j = (j + 1) & (ncap - 1);
            ntab[j] = *e;
        }
        zfree(v->seen_entries);
        v->seen_entries = ntab;
        v->seen_cap = ncap;
    }
    uint64_t rh = aaReplidHash64(replid);
    size_t idx = aaDedupHash(rh, offset, is_split, v->seen_cap);
    while (v->seen_entries[idx].used) idx = (idx + 1) & (v->seen_cap - 1);
    v->seen_entries[idx].replid_hash = rh;
    v->seen_entries[idx].offset = offset;
    v->seen_entries[idx].is_split_reconciled = is_split;
    v->seen_entries[idx].used = 1;
    v->seen_count++;
    return C_OK;
}

static void aaDedupReset(aaOriginOffset *v) {
    if (!v) return;
    if (v->seen_entries && v->seen_cap > 0) {
        memset(v->seen_entries, 0, v->seen_cap * sizeof(aaDedupEntry));
    }
    v->seen_count = 0;
}

static void aaAdvanceVReplEx(uint16_t origin_id,
                             const char *origin_replid,
                             uint64_t epoch,
                             uint64_t delta_bytes,
                             uint64_t hlc,
                             int advance_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
    if (origin_replid && aaIsHex40(origin_replid, strlen(origin_replid))) {
        aaCopyReplid(v->origin_replid, origin_replid);
    }
    if (epoch > v->epoch) v->epoch = epoch;
    if (advance_offset) v->offset += delta_bytes;
    if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
    if (hlc > server.aa_applied_hlc_watermark) server.aa_applied_hlc_watermark = hlc;
    /* Only advance durable_offset directly when AOF is OFF and fsync hold is inactive. */
    if (!server.aa_sim_fsync_hold && server.aof_state == AOF_OFF) {
        if (advance_offset && v->offset > v->durable_offset) v->durable_offset = v->offset;
        if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
            server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
        }
    }
}

void aaSetVReplDurable(uint16_t origin_id, uint64_t durable_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
    if (durable_offset > v->offset) v->offset = durable_offset;
    if (durable_offset > v->durable_offset) v->durable_offset = durable_offset;
}

/* ---------- Quorum Stable Horizon, Paced GC & Self-Fencing ---------- */

aaKnownPeer *aaFindKnownPeer(uint16_t origin_id) {
    if (!server.aa_known_peers) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (p->origin_id == origin_id) return p;
    }
    return NULL;
}

aaKnownPeer *aaGetOrCreateKnownPeer(uint16_t origin_id) {
    aaKnownPeer *p = aaFindKnownPeer(origin_id);
    if (p) return p;
    p = zcalloc(sizeof(*p));
    p->origin_id = origin_id;
    p->hop_slot = AA_HOP_SLOT_OVERFLOW;
    p->last_ack_mstime = mstime();
    p->active_in_quorum = 1;
    listAddNodeTail(server.aa_known_peers, p);
    return p;
}

void aaRegisterPeerMeta(uint16_t origin_id, uint8_t hop_slot) {
    if (origin_id == 0 || origin_id == (uint16_t)server.aa_origin_id) return;
    aaKnownPeer *kp = aaGetOrCreateKnownPeer(origin_id);
    if (hop_slot < 64 || hop_slot == AA_HOP_SLOT_OVERFLOW) kp->hop_slot = hop_slot;
}

uint64_t aaComputeStableHorizon(void) {
    if (!server.aa_known_peers || listLength(server.aa_known_peers) == 0) return 0;
    uint64_t min_hlc = UINT64_MAX;
    int active_cnt = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!p->active_in_quorum || p->reintegration_fenced) continue;
        active_cnt++;
        if (p->last_acked_hlc < min_hlc) min_hlc = p->last_acked_hlc;
    }
    if (active_cnt == 0 || min_hlc == UINT64_MAX) return 0;
    return min_hlc;
}

void aaRecordPeerAck(uint16_t origin_id,
                     uint8_t hop_slot,
                     uint64_t acked_hlc,
                     const char *v_repl_str,
                     const char *replid,
                     uint64_t epoch,
                     uint64_t sync_gen) {
    /* Record optional v_repl_str presence for diagnostics while keeping acked_hlc authoritative. */
    if (v_repl_str && v_repl_str[0] == '\0') {
        serverLog(LL_DEBUG, "AA: Empty v_repl_fsync in aa-ack from origin=%u", origin_id);
    }
    if (origin_id == 0 || origin_id == (uint16_t)server.aa_origin_id) return;
    aaKnownPeer *p = aaGetOrCreateKnownPeer(origin_id);
    if (hop_slot < 64 || hop_slot == AA_HOP_SLOT_OVERFLOW) p->hop_slot = hop_slot;
    if (acked_hlc > p->last_acked_hlc) p->last_acked_hlc = acked_hlc;
    if (epoch > p->last_ack_epoch) p->last_ack_epoch = epoch;
    if (replid && aaIsHex40(replid, strlen(replid))) aaCopyReplid(p->last_ack_replid, replid);
    p->last_ack_mstime = mstime();

    /* Unfence strictly when the peer echoes the exact server-issued pending sync-gen. */
    if (p->reintegration_fenced) {
        if (p->pending_sync_gen != 0 && sync_gen == p->pending_sync_gen) {
            int prev_ff = p->force_fullsync_persisted;
            uint64_t prev_sg = p->sync_gen;
            uint64_t prev_psg = p->pending_sync_gen;
            p->reintegration_fenced = 0;
            p->sync_gen = sync_gen;
            p->pending_sync_gen = 0;
            p->force_fullsync_persisted = 0;
            p->active_in_quorum = 1;
            if (aaLineageConfSaveAtomic() != C_OK) {
                p->reintegration_fenced = 1;
                p->sync_gen = prev_sg;
                p->pending_sync_gen = prev_psg;
                p->force_fullsync_persisted = prev_ff;
                p->active_in_quorum = 0;
                serverLog(LL_WARNING, "AA: Failed to persist unfence for origin=%u; keeping fenced", p->origin_id);
            } else {
                serverLog(LL_NOTICE, "AA: Unfenced peer origin=%u after matching sync-gen=%llu",
                          p->origin_id, (unsigned long long)sync_gen);
            }
        }
    } else {
        p->active_in_quorum = 1;
    }
}

static void aaCheckSelfFenceQuorumLoss(mstime_t now) {
    if (!server.aa_self_fence_on_quorum_loss || !server.aa_known_peers) {
        server.aa_quorum_loss_since_mstime = 0;
        server.aa_self_fenced_quorum_loss = 0;
        return;
    }
    int total = 1; /* include self */
    int reachable = 1;
    long long silence_thresh = (server.aa_peer_eject_timeout_ms > 0)
                                   ? (server.aa_peer_eject_timeout_ms / 2)
                                   : 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        total++;
        if (!p->reintegration_fenced &&
            (silence_thresh <= 0 || (now - p->last_ack_mstime) <= silence_thresh)) {
            reachable++;
        }
    }
    if (total <= 1 || reachable * 2 > total) {
        server.aa_quorum_loss_since_mstime = 0;
        server.aa_self_fenced_quorum_loss = 0;
        return;
    }
    if (server.aa_quorum_loss_since_mstime == 0) {
        server.aa_quorum_loss_since_mstime = now;
    } else if (silence_thresh > 0 && (now - server.aa_quorum_loss_since_mstime) > silence_thresh) {
        if (!server.aa_self_fenced_quorum_loss) {
            server.aa_self_fenced_quorum_loss = 1;
            serverLog(LL_WARNING, "AA: Self-fenced due to quorum loss (reachable=%d/%d)", reachable, total);
        }
    }
}

static void aaTombstoneGcCycle(void) {
    if (!server.aa_enabled) return;
    mstime_t now = mstime();
    aaCheckSelfFenceQuorumLoss(now);

    /* 1. Lease ejection on unreachable peers past tau_eject. */
    listIter li;
    listNode *ln;
    int ejected_any = 0;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (p->active_in_quorum && !p->reintegration_fenced && server.aa_peer_eject_timeout_ms > 0 &&
            (now - p->last_ack_mstime) > server.aa_peer_eject_timeout_ms) {
            p->active_in_quorum = 0;
            p->reintegration_fenced = 1;
            server.aa_last_eject_mstime = now;
            ejected_any = 1;
            serverLog(LL_WARNING, "AA: Ejected peer origin=%u after tau_eject=%lld ms (REINTEGRATION_FENCED)",
                      p->origin_id, server.aa_peer_eject_timeout_ms);
        }
    }

    /* 2. Paced emergency watermark: at most ONE peer per GC epoch with cooldown + min silence. */
    if (server.aa_max_tombstone_bytes > 0 &&
        atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) >= server.aa_max_tombstone_bytes &&
        !server.aa_gc_drain_in_progress &&
        (server.aa_last_eject_mstime == 0 || (now - server.aa_last_eject_mstime) >= server.aa_eject_cooldown_ms)) {
        aaKnownPeer *oldest = NULL;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!p->active_in_quorum || p->reintegration_fenced) continue;
            if ((now - p->last_ack_mstime) < server.aa_emergency_eject_min_silence_ms) continue;
            if (!oldest || p->last_acked_hlc < oldest->last_acked_hlc) oldest = p;
        }
        if (oldest) {
            oldest->active_in_quorum = 0;
            oldest->reintegration_fenced = 1;
            server.aa_last_eject_mstime = now;
            ejected_any = 1;
            serverLog(LL_WARNING, "AA: Emergency tombstone cap hit; fenced lagging peer origin=%u", oldest->origin_id);
        }
    }
    if (ejected_any && aaLineageConfSaveAtomic() != C_OK) {
        serverLog(LL_WARNING, "AA: Failed to persist peer ejection to aa-lineage.conf; aborting GC purge");
        return;
    }

    /* 3. Purge tombstones <= stable horizon across DBs (bounded per tick). */
    uint64_t horizon = aaComputeStableHorizon();
    if (horizon == 0) {
        server.aa_gc_drain_in_progress = 0;
        return;
    }

    int hit_batch_cap = 0;
    serverDb *db;
    forEachCreatedDb(db) {
        if (!db->tombstones || kvstoreSize(db->tombstones) == 0) continue;
        int purged = 0;
        int max_purge = 1024;
        kvstoreIterator *it = kvstoreIteratorInit(db->tombstones, HASHTABLE_ITER_SAFE);
        void *entry;
        while (purged < max_purge && kvstoreIteratorNext(it, &entry)) {
            aaTombstone *t = entry;
            if (t->delete_hlc <= horizon) {
                sds key = t->key_data + t->key_hdr_size;
                int didx = aaKeyIndex(key, sdslen(key));
                kvstoreHashtableDelete(db->tombstones, didx, key);
                purged++;
            }
        }
        if (purged >= max_purge) hit_batch_cap = 1;
        kvstoreIteratorRelease(it);
    }
    server.aa_gc_drain_in_progress = hit_batch_cap;
    if (horizon > server.aa_gc_floor_hlc) server.aa_gc_floor_hlc = horizon;
    aaCrdtCronGc(horizon);
}

/* ---------- Frame Wire Builder & Outbound Durable Hold ---------- */

static sds aaCatBulkLen(sds frame, size_t len) {
    char aux[LONG_STR_SIZE + 3];
    aux[0] = '$';
    int n = ll2string(aux + 1, sizeof(aux) - 1, (long long)len);
    aux[n + 1] = '\r';
    aux[n + 2] = '\n';
    return sdscatlen(frame, aux, (size_t)n + 3);
}

static sds aaCatBulkObj(sds frame, robj *o) {
    if (o->encoding == OBJ_ENCODING_INT) {
        char aux[LONG_STR_SIZE];
        size_t dlen = ll2string(aux, sizeof(aux), (long)objectGetVal(o));
        frame = aaCatBulkLen(frame, dlen);
        frame = sdscatlen(frame, aux, dlen);
        return sdscatlen(frame, "\r\n", 2);
    }
    size_t len = stringObjectLen(o);
    frame = aaCatBulkLen(frame, len);
    frame = sdscatlen(frame, objectGetVal(o), len);
    return sdscatlen(frame, "\r\n", 2);
}

sds aaBuildFrameRespV2(const aaFrameHdrV2 *hdr,
                       uint64_t prev_hlc,
                       uint64_t val_hlc,
                       const uint16_t *hop_trail,
                       size_t hop_trail_len,
                       robj **sub_argv,
                       int sub_argc) {
    aaFrameHdrV2 eff = *hdr;
    eff.ver = AA_FRAME_HDR_VERSION_V2;
    if (hop_trail && hop_trail_len > 0) {
        eff.flags |= AA_FLAG_HAS_HOP_TRAIL;
    } else {
        eff.flags &= (uint16_t)~AA_FLAG_HAS_HOP_TRAIL;
    }
    uint8_t enc_hdr[sizeof(aaFrameHdrV2)];
    aaEncodeFrameHdrV2(&eff, enc_hdr);

    int extra_args = 0;
    if (eff.flags & AA_FLAG_HAS_PREV_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_VAL_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_HOP_TRAIL) extra_args++;

    int total_argc = 2 + extra_args + sub_argc;
    sds frame = sdsempty();
    frame = sdscatfmt(frame, "*%i\r\n$7\r\nAAFRAME\r\n$80\r\n", total_argc);
    frame = sdscatlen(frame, enc_hdr, sizeof(enc_hdr));
    frame = sdscatlen(frame, "\r\n", 2);
    if (eff.flags & AA_FLAG_HAS_PREV_HLC) {
        uint8_t le[8];
        aaPutLE64(le, prev_hlc);
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, le, sizeof(le));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    if (eff.flags & AA_FLAG_HAS_VAL_HLC) {
        uint8_t le[8];
        aaPutLE64(le, val_hlc);
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, le, sizeof(le));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    if (eff.flags & AA_FLAG_HAS_HOP_TRAIL) {
        size_t blen = hop_trail_len * 2;
        frame = aaCatBulkLen(frame, blen);
        for (size_t i = 0; i < hop_trail_len; i++) {
            uint8_t le[2];
            aaPutLE16(le, hop_trail[i]);
            frame = sdscatlen(frame, le, 2);
        }
        frame = sdscatlen(frame, "\r\n", 2);
    }
    for (int i = 0; i < sub_argc; i++) {
        frame = aaCatBulkObj(frame, sub_argv[i]);
    }
    return frame;
}

sds aaBuildFrameResp(uint8_t op_type,
                     uint16_t dbid,
                     uint16_t flags,
                     uint64_t hlc,
                     uint16_t origin_id,
                     uint64_t seen_mask,
                     uint64_t prev_hlc,
                     uint64_t val_hlc,
                     robj **sub_argv,
                     int sub_argc) {
    aaFrameHdrV2 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V2;
    hdr.op_type = op_type;
    hdr.origin_id = origin_id;
    hdr.dbid = dbid;
    hdr.flags = (uint16_t)(flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_HOP_TRAIL));
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;
    if (origin_id == (uint16_t)server.aa_origin_id) {
        hdr.failover_epoch = server.aa_failover_epoch;
        aaCopyReplidWire(hdr.origin_replid, server.replid);
    } else {
        aaOriginBacklog *b = aaFindOriginBacklog(origin_id);
        hdr.failover_epoch = b ? b->failover_epoch : 0;
        aaCopyReplidWire(hdr.origin_replid, b ? b->active_replid : NULL);
    }
    return aaBuildFrameRespV2(&hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
}

void aaWritePeerProto(client *c, const char *buf, size_t len) {
    if (!c || c->flag.close_asap || !c->conn) return;
    uint64_t old_push = c->flag.pushing;
    c->flag.pushing = 1;
    addReplyProto(c, buf, len);
    c->flag.pushing = old_push;
}

static void aaPauseInboundPullClients(int pause) {
    if (!server.aa_peer_links) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        /* Never pause outbound control sockets; only pause inbound pull data links. */
        if (link->state != AA_PEER_STATE_ONLINE || !link->icr_client || !link->icr_client->conn) continue;
        if (pause) {
            connSetReadHandler(link->icr_client->conn, NULL);
        } else {
            connSetReadHandler(link->icr_client->conn, readQueryFromClient);
        }
    }
}

static void aaSendFrameToOutboundPeers(const char *frame,
                                       size_t len,
                                       uint64_t hdr_seen_mask,
                                       uint16_t origin_id,
                                       uint64_t end_offset,
                                       uint64_t hlc,
                                       const uint16_t *in_trail,
                                       size_t in_trail_len) {
    if (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) {
        aaCheckFencedClients();
        return;
    }
    if (aaIsFsyncGated()) {
        if (!server.aa_outbound_hold_list) server.aa_outbound_hold_list = listCreate();
        if (server.aa_max_outbound_hold_bytes > 0 &&
            server.aa_outbound_hold_bytes + len > server.aa_max_outbound_hold_bytes) {
            aaPauseInboundPullClients(1);
            if (server.current_client && server.current_client->flag.icr_peer) {
                if (server.current_client->aa_peer_link) {
                    server.current_client->aa_peer_link->force_fullsync = 1;
                }
                freeClientAsync(server.current_client);
            }
            serverLog(LL_WARNING, "AA: Outbound durable hold cap (%llu) reached; pausing inbound pull",
                      server.aa_max_outbound_hold_bytes);
        }
        aaHoldBatch *batch = zmalloc(sizeof(*batch));
        batch->seq = ++server.aa_aof_batch_seq_next;
        batch->origin_id = origin_id;
        batch->end_offset = end_offset;
        batch->hlc_watermark = hlc;
        if (in_trail && in_trail_len > 0) {
            batch->hop_trail = zmalloc(sizeof(uint16_t) * in_trail_len);
            memcpy(batch->hop_trail, in_trail, sizeof(uint16_t) * in_trail_len);
            batch->hop_trail_len = in_trail_len;
        } else {
            batch->hop_trail = NULL;
            batch->hop_trail_len = 0;
        }
        batch->frame = sdsnewlen(frame, len);
        listAddNodeTail(server.aa_outbound_hold_list, batch);
        server.aa_outbound_hold_bytes += len;
        if (server.aa_max_outbound_hold_bytes > 0 &&
            server.aa_outbound_hold_bytes >= server.aa_max_outbound_hold_bytes) {
            aaPauseInboundPullClients(1);
        }
        return;
    }
    aaSendSingleFrameToPeers(frame, len, hdr_seen_mask, in_trail, in_trail_len);
}

void aaOnDurableCommit(uint64_t committed_seq, int partial_err) {
    if (!server.aa_enabled) return;
    if (server.aa_sim_fsync_hold || partial_err) return;

    if (committed_seq > server.aa_aof_batch_seq_committed) {
        server.aa_aof_batch_seq_committed = committed_seq;
    }

    if (server.aa_outbound_hold_list) {
        while (listLength(server.aa_outbound_hold_list) > 0) {
            listNode *head = listFirst(server.aa_outbound_hold_list);
            aaHoldBatch *batch = head->value;
            if (batch->seq > committed_seq) break;
            if (!server.aa_sim_fenced && !server.aa_zombie_fenced && !server.aa_self_fenced_quorum_loss) {
                aaSendSingleFrameToPeers(batch->frame, sdslen(batch->frame), 0,
                                         batch->hop_trail, batch->hop_trail_len);
            }
            aaOriginOffset *v = aaFindVRepl(batch->origin_id);
            if (v && batch->end_offset > v->durable_offset) {
                v->durable_offset = batch->end_offset;
            }
            if (batch->hlc_watermark > server.aa_durable_hlc_watermark) {
                server.aa_durable_hlc_watermark = batch->hlc_watermark;
            }
            size_t flen = sdslen(batch->frame);
            if (server.aa_outbound_hold_bytes >= flen)
                server.aa_outbound_hold_bytes -= flen;
            else
                server.aa_outbound_hold_bytes = 0;
            if (batch->hop_trail) zfree(batch->hop_trail);
            sdsfree(batch->frame);
            zfree(batch);
            listDelNode(server.aa_outbound_hold_list, head);
        }
    }

    /* Advance durable watermarks strictly when no held batches remain and committed_seq catches up. */
    if ((!server.aa_outbound_hold_list || listLength(server.aa_outbound_hold_list) == 0) &&
        committed_seq >= server.aa_aof_batch_seq_next) {
        if (server.aa_v_repl) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_v_repl, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaOriginOffset *v = ln->value;
                if (v->offset > v->durable_offset) v->durable_offset = v->offset;
            }
        }
        if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
            server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
        }
    }

    if (server.aa_max_outbound_hold_bytes == 0 ||
        server.aa_outbound_hold_bytes < server.aa_max_outbound_hold_bytes / 2) {
        aaPauseInboundPullClients(0);
    }
}

static void aaFeedLocalHaReplicasFrame(uint16_t dbid,
                                       const aaFrameHdrV2 *canon_hdr,
                                       uint64_t prev_hlc,
                                       uint64_t val_hlc,
                                       robj **sub_argv,
                                       int sub_argc) {
    if (server.primary_host != NULL) return;
    if (!server.repl_backlog && listLength(server.replicas) == 0) return;

    aaFrameHdrV2 ha_hdr = *canon_hdr;
    ha_hdr.flags |= AA_FLAG_LOCAL_HA_REPL;
    ha_hdr.flags &= (uint16_t)~AA_FLAG_HAS_HOP_TRAIL;
    uint8_t enc_hdr[sizeof(aaFrameHdrV2)];
    aaEncodeFrameHdrV2(&ha_hdr, enc_hdr);

    int extra = ((ha_hdr.flags & AA_FLAG_HAS_PREV_HLC) ? 1 : 0) +
                ((ha_hdr.flags & AA_FLAG_HAS_VAL_HLC) ? 1 : 0);
    int total = 2 + extra + sub_argc;
    robj *stack_argv[16];
    robj **argv = (total <= 16) ? stack_argv : zmalloc(sizeof(robj *) * (size_t)total);

    robj *cmd_obj = createStringObject("AAFRAME", 7);
    robj *hdr_obj = createStringObject((const char *)enc_hdr, sizeof(enc_hdr));
    robj *prev_obj = NULL, *val_obj = NULL;
    int pos = 0;
    argv[pos++] = cmd_obj;
    argv[pos++] = hdr_obj;
    if (ha_hdr.flags & AA_FLAG_HAS_PREV_HLC) {
        uint8_t le[8];
        aaPutLE64(le, prev_hlc);
        prev_obj = createStringObject((const char *)le, sizeof(le));
        argv[pos++] = prev_obj;
    }
    if (ha_hdr.flags & AA_FLAG_HAS_VAL_HLC) {
        uint8_t le[8];
        aaPutLE64(le, val_hlc);
        val_obj = createStringObject((const char *)le, sizeof(le));
        argv[pos++] = val_obj;
    }
    for (int i = 0; i < sub_argc; i++) argv[pos++] = sub_argv[i];

    replicationFeedReplicas(dbid, argv, pos);

    decrRefCount(cmd_obj);
    decrRefCount(hdr_obj);
    if (prev_obj) decrRefCount(prev_obj);
    if (val_obj) decrRefCount(val_obj);
    if (argv != stack_argv) zfree(argv);
}

int aaEmitFrame(uint8_t op_type,
                uint16_t dbid,
                uint16_t flags,
                uint64_t hlc,
                uint16_t origin_id,
                uint64_t seen_mask,
                uint64_t prev_hlc,
                uint64_t val_hlc,
                robj **sub_argv,
                int sub_argc) {
    if (!server.aa_enabled) return C_OK;
    if (flags & AA_FLAG_LOCAL_REPL_ONLY) return C_OK;

    if (server.aa_hop_slot >= 0 && server.aa_hop_slot < 64) {
        seen_mask |= (1ULL << server.aa_hop_slot);
    }

    aaFrameHdrV2 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V2;
    hdr.op_type = op_type;
    hdr.origin_id = origin_id;
    hdr.dbid = dbid;
    hdr.flags = (uint16_t)(flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_HOP_TRAIL));
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;
    if (origin_id == (uint16_t)server.aa_origin_id) {
        hdr.failover_epoch = server.aa_failover_epoch;
        aaCopyReplidWire(hdr.origin_replid, server.replid);
    } else {
        aaOriginBacklog *eb = aaFindOriginBacklog(origin_id);
        hdr.failover_epoch = eb ? eb->failover_epoch : 0;
        aaCopyReplidWire(hdr.origin_replid, eb ? eb->active_replid : NULL);
    }

    sds frame = aaBuildFrameRespV2(&hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(origin_id);
    uint64_t end_off = b->end_offset + sdslen(frame);
    hdr.origin_offset = end_off;

    size_t hdr_off = 0;
    if (aaExtractHdrFromRawFrame(frame, sdslen(frame), &hdr_off, NULL)) {
        uint8_t enc_hdr[sizeof(aaFrameHdrV2)];
        aaEncodeFrameHdrV2(&hdr, enc_hdr);
        memcpy(frame + hdr_off, enc_hdr, sizeof(enc_hdr));
    }

    aaBacklogAppend(origin_id, frame, sdslen(frame), hlc);
    if (origin_id == (uint16_t)server.aa_origin_id) {
        aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
        aaCopyReplid(v->origin_replid, server.replid);
        if (server.aa_failover_epoch > v->epoch) v->epoch = server.aa_failover_epoch;
        v->offset = end_off;
        if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
        if (hlc > server.aa_applied_hlc_watermark) server.aa_applied_hlc_watermark = hlc;
        if (!server.aa_sim_fsync_hold && server.aof_state == AOF_OFF) {
            v->durable_offset = v->offset;
            if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
                server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
            }
        }
    }
    aaSendFrameToOutboundPeers(frame, sdslen(frame), seen_mask, origin_id, end_off, hlc, NULL, 0);
    aaFeedLocalHaReplicasFrame(dbid, &hdr, prev_hlc, val_hlc, sub_argv, sub_argc);

    /* Persist canonical AAFRAME into local AOF. */
    if ((server.aof_state == AOF_ON ||
         (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) &&
        (!server.current_client || server.current_client->id != CLIENT_ID_AOF)) {
        server.aof_buf = sdscatlen(server.aof_buf, frame, sdslen(frame));
    }

    sdsfree(frame);
    return C_OK;
}

int aaEmitSlotFlushEpoch(serverDb *db, int slot, uint64_t hlc, uint16_t origin_id, uint64_t epoch) {
    if (!server.aa_enabled || !db || slot < 0 || slot >= CLUSTER_SLOTS) return C_OK;
    aaSetSlotFlushMeta(db, slot, hlc, origin_id, epoch);
    robj *cmd_obj = createStringObject("FLUSHSLOT", 9);
    robj *slot_obj = createStringObjectFromLongLong(slot);
    robj *sub[2] = {cmd_obj, slot_obj};
    int res = aaEmitFrame(AA_OP_DB_EPOCH, (uint16_t)db->id, 0, hlc, origin_id, 0, 0, 0, sub, 2);
    decrRefCount(cmd_obj);
    decrRefCount(slot_obj);
    return res;
}

/* ---------- Fencing Checks ---------- */

int aaIsFencedCommandBlocked(client *c) {
    if (!(server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss)) return 0;
    if (!c || !c->cmd) return 0;
    if (c->flag.icr_peer || c->flag.primary || c->id == CLIENT_ID_AOF || c->slot_migration_job) return 0;
    if ((c->cmd->flags & CMD_ADMIN) ||
        c->cmd->proc == readonlyCommand || c->cmd->proc == readwriteCommand ||
        c->cmd->proc == aaCommand || c->cmd->proc == authCommand ||
        c->cmd->proc == pingCommand || c->cmd->proc == infoCommand ||
        c->cmd->proc == quitCommand || c->cmd->proc == resetCommand ||
        c->cmd->proc == discardCommand || c->cmd->proc == unwatchCommand ||
        c->cmd->proc == clientCommand || c->cmd->proc == configGetCommand ||
        c->cmd->proc == configSetCommand || c->cmd->proc == configRewriteCommand ||
        c->cmd->proc == configResetStatCommand || c->cmd->proc == configHelpCommand ||
        c->cmd->proc == configInfoCommand) {
        return 0;
    }
    if (c->cmd->proc == execCommand || c->cmd->proc == evalCommand ||
        c->cmd->proc == evalShaCommand || c->cmd->proc == fcallCommand) {
        return 1;
    }
    if (c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE)) return 1;
    return 0;
}

void aaCheckFencedClients(void) {
    if (!server.aa_enabled || !(server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss)) return;
    listIter li;
    listNode *ln;
    listRewind(server.clients, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *c = listNodeValue(ln);
        if (c->flag.close_asap || c->flag.close_after_reply) continue;
        if (c->flag.icr_peer || c->slot_migration_job != NULL) {
            server.aa_fenced_drops_total++;
            freeClientAsync(c);
        }
    }
    if (server.aa_peer_links) {
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (link->icr_client && !link->icr_client->flag.close_asap &&
                !link->icr_client->flag.close_after_reply) {
                server.aa_fenced_drops_total++;
                freeClientAsync(link->icr_client);
            }
        }
    }
}

/* ---------- Deterministic Expiry & RDB 82 Merge ---------- */

void aaHandleExpiredKey(serverDb *db, robj *keyobj, const aaKeyMeta *meta, uint64_t ttl_hlc) {
    if (!server.aa_enabled || !db || !keyobj) return;
    sds key = objectGetVal(keyobj);
    uint64_t val_hlc = meta ? meta->hlc : 0;
    uint16_t orig = meta ? meta->origin_id : (uint16_t)server.aa_origin_id;
    if (ttl_hlc > val_hlc) val_hlc = ttl_hlc;
    if (val_hlc == 0) {
        int stalled = 0;
        val_hlc = aaNextLocalHlc(&stalled);
        if (stalled) return;
    }
    aaTombstoneRecord(db, key, sdslen(key), val_hlc, orig, 0);
    aaTtlMetaDelete(db, key, sdslen(key));
}

int aaMergeRdbEntry(serverDb *db,
                    sds key,
                    robj **valref,
                    long long expiretime,
                    const aaKeyMeta *meta,
                    int has_meta,
                    const aaTtlMeta *ttl_meta,
                    int has_ttl_meta) {
    robj *val = *valref;
    /* Fail closed on missing metadata during merge: never fabricate origin_id or mint HLC. */
    if (!has_meta || !meta || meta->hlc == 0 || meta->origin_id == 0) {
        serverLog(LL_WARNING, "AA: Rejecting RDB merge entry '%s' missing valid aaKeyMeta", key);
        decrRefCount(val);
        *valref = NULL;
        return -1;
    }
    uint64_t remote_hlc = meta->hlc;
    uint16_t remote_orig = meta->origin_id;
    uint16_t remote_flags = meta->flags;
    size_t key_len = sdslen(key);
    mstime_t now = mstime();

    uint64_t flush_hlc = 0;
    uint16_t flush_orig = 0;
    aaMaxFlushMetaForKey(db, key, &flush_hlc, &flush_orig);
    if (flush_hlc != 0 && aaHlcCompare(remote_hlc, remote_orig, flush_hlc, flush_orig) <= 0) {
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    uint64_t tomb_hlc = 0;
    uint16_t tomb_orig = 0;
    if (aaTombstoneFind(db, key, key_len, &tomb_hlc, &tomb_orig, NULL)) {
        if (aaHlcCompare(remote_hlc, remote_orig, tomb_hlc, tomb_orig) <= 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        aaTombstoneRemove(db, key, key_len);
    }

    robj *cur = dbFind(db, key);
    aaKeyMeta *cur_meta = cur ? aaGetKeyMeta(cur) : NULL;
    int val_is_crdt = (val->type == OBJ_MODULE && (remote_flags & AA_KEY_FLAG_IS_CRDT));
    int cur_is_crdt = (cur && cur->type == OBJ_MODULE && cur_meta && (cur_meta->flags & AA_KEY_FLAG_IS_CRDT));

    if (expiretime != -1 && expiretime < now) {
        uint64_t exp_hlc = (has_ttl_meta && ttl_meta->ttl_hlc > remote_hlc) ? ttl_meta->ttl_hlc : remote_hlc;
        uint16_t exp_orig = (has_ttl_meta && ttl_meta->ttl_hlc > remote_hlc) ? ttl_meta->origin_id : remote_orig;
        if (cur != NULL && cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(exp_hlc, exp_orig, cur_meta->hlc, cur_meta->origin_id) <= 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        if (cur_is_crdt && aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, key, key_len, exp_hlc, exp_orig);
        }
        if (cur != NULL) {
            robj keyobj;
            initStaticStringObject(keyobj, key);
            dbSyncDelete(db, &keyobj);
            signalModifiedKey(NULL, db, &keyobj);
        }
        aaTombstoneRecord(db, key, key_len, exp_hlc, exp_orig, 0);
        aaTtlMetaDelete(db, key, key_len);
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    if ((val_is_crdt || cur_is_crdt) && aa_hooks.on_fullsync_merge) {
        aaKeyMeta eff_meta = {.hlc = remote_hlc, .origin_id = remote_orig, .flags = remote_flags};
        if (aa_hooks.on_fullsync_merge(db, key, key_len, val, &eff_meta, expiretime) != C_OK) {
            serverLog(LL_WARNING, "AA: CRDT fullsync merge failed for key '%s'; rejecting fail-closed", key);
            decrRefCount(val);
            *valref = NULL;
            return -1;
        }
        if (tomb_hlc != 0 && aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, key, key_len, tomb_hlc, tomb_orig);
        }
        if (has_ttl_meta && dbFind(db, key)) {
            uint64_t cur_ttl_hlc = 0;
            uint16_t cur_ttl_orig = 0;
            if (!aaTtlMetaFind(db, key, key_len, &cur_ttl_hlc, &cur_ttl_orig, NULL) ||
                aaHlcCompare(ttl_meta->ttl_hlc, ttl_meta->origin_id, cur_ttl_hlc, cur_ttl_orig) > 0) {
                aaTtlMetaSet(db, key, key_len, ttl_meta->ttl_hlc, ttl_meta->origin_id, ttl_meta->persisted);
            }
        }
        server.aa_lww_remote_won_total++;
        decrRefCount(val);
        *valref = NULL;
        return 1;
    }

    if (cur != NULL) {
        if (cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(remote_hlc, remote_orig, cur_meta->hlc, cur_meta->origin_id) <= 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        if (cur_is_crdt != val_is_crdt) server.aa_type_clash_total++;
    }

    robj keyobj;
    initStaticStringObject(keyobj, key);
    if (cur != NULL) {
        dbReplaceValue(db, &keyobj, &val);
    } else {
        dbAdd(db, &keyobj, &val);
    }
    if (expiretime != -1) {
        val = setExpire(NULL, db, &keyobj, expiretime);
    } else if (objectGetExpire(val) != EXPIRY_NONE) {
        removeExpire(db, &keyobj);
    }
    aaStampKeyMeta(val, remote_hlc, remote_orig, remote_flags);
    if (has_ttl_meta) {
        aaTtlMetaSet(db, key, key_len, ttl_meta->ttl_hlc, ttl_meta->origin_id, ttl_meta->persisted);
    } else {
        aaTtlMetaDelete(db, key, key_len);
    }
    signalModifiedKey(NULL, db, &keyobj);
    server.aa_lww_remote_won_total++;
    *valref = val;
    return 1;
}

static void aaPurgeSupersededInSlots(serverDb *db,
                                     const uint8_t *slot_bmp,
                                     uint64_t flush_hlc,
                                     uint16_t flush_orig) {
    kvstoreIterator *it = kvstoreIteratorInit(db->keys, HASHTABLE_ITER_SAFE);
    void *entry;
    while (kvstoreIteratorNext(it, &entry)) {
        robj *o = entry;
        sds ksds = objectGetKey(o);
        if (slot_bmp && server.cluster_enabled) {
            int slot = (int)keyHashSlot(ksds, (int)sdslen(ksds));
            if (!aaSlotBitmapTest(slot_bmp, slot)) continue;
        }
        aaKeyMeta *km = aaGetKeyMeta(o);
        if (!km || aaHlcCompare(km->hlc, km->origin_id, flush_hlc, flush_orig) <= 0) {
            robj kobj;
            initStaticStringObject(kobj, ksds);
            dbSyncDelete(db, &kobj);
        }
    }
    kvstoreIteratorRelease(it);

    if (db->tombstones && kvstoreSize(db->tombstones) > 0) {
        kvstoreIterator *tit = kvstoreIteratorInit(db->tombstones, HASHTABLE_ITER_SAFE);
        while (kvstoreIteratorNext(tit, &entry)) {
            aaTombstone *t = entry;
            sds ksds = t->key_data + t->key_hdr_size;
            if (slot_bmp && server.cluster_enabled) {
                int slot = (int)keyHashSlot(ksds, (int)sdslen(ksds));
                if (!aaSlotBitmapTest(slot_bmp, slot)) continue;
            }
            if (aaHlcCompare(t->delete_hlc, t->origin_id, flush_hlc, flush_orig) <= 0) {
                int didx = aaKeyIndex(ksds, sdslen(ksds));
                kvstoreHashtableDelete(db->tombstones, didx, ksds);
            }
        }
        kvstoreIteratorRelease(tit);
    }
}

int aaRdbSaveDbExtras(rio *rdb, serverDb *db, int rdbver, const uint8_t *slot_filter_bmp) {
    UNUSED(rdbver);
    ssize_t written = 0, res = 0;

    if (db->aa_db_epoch > 0 || db->aa_hlc_flush > 0 || db->aa_slot_flush_meta != NULL) {
        uint32_t slot_cnt = 0;
        if (db->aa_slot_flush_meta) {
            for (int s = 0; s < CLUSTER_SLOTS; s++) {
                if (db->aa_slot_flush_meta[s].flush_hlc > 0 &&
                    (!slot_filter_bmp || aaSlotBitmapTest(slot_filter_bmp, s))) {
                    slot_cnt++;
                }
            }
        }
        if (server.aa_proto_version == 2) {
            uint8_t ver = 1;
            uint8_t sender_bmp[AA_SLOT_BITMAP_BYTES];
            if (slot_filter_bmp) {
                memcpy(sender_bmp, slot_filter_bmp, AA_SLOT_BITMAP_BYTES);
            } else {
                aaSlotBitmapGetSelf(sender_bmp);
            }
            uint8_t hdr[8 + 8 + 2 + 4];
            aaPutLE64(hdr, db->aa_db_epoch);
            aaPutLE64(hdr + 8, db->aa_hlc_flush);
            aaPutLE16(hdr + 16, db->aa_flush_origin);
            aaPutLE32(hdr + 18, slot_cnt);

            if ((res = rdbSaveType(rdb, RDB_OPCODE_AA_DB_EPOCH_V2)) < 0) return -1;
            written += res;
            if (rdbWriteRaw(rdb, &ver, 1) == -1) return -1;
            if (rdbWriteRaw(rdb, sender_bmp, AA_SLOT_BITMAP_BYTES) == -1) return -1;
            if (rdbWriteRaw(rdb, hdr, sizeof(hdr)) == -1) return -1;
            written += 1 + AA_SLOT_BITMAP_BYTES + (ssize_t)sizeof(hdr);
            if (slot_cnt > 0) {
                for (uint32_t s = 0; s < CLUSTER_SLOTS; s++) {
                    const aaSlotFlushMeta *sm = &db->aa_slot_flush_meta[s];
                    if (sm->flush_hlc > 0 && (!slot_filter_bmp || aaSlotBitmapTest(slot_filter_bmp, (int)s))) {
                        uint8_t tup[4 + 8 + 2 + 8];
                        aaPutLE32(tup, s);
                        aaPutLE64(tup + 4, sm->flush_hlc);
                        aaPutLE16(tup + 12, sm->flush_origin);
                        aaPutLE64(tup + 14, sm->flush_epoch);
                        if (rdbWriteRaw(rdb, tup, sizeof(tup)) == -1) return -1;
                        written += (ssize_t)sizeof(tup);
                    }
                }
            }
        } else {
            uint8_t hdr[8 + 8 + 2 + 4];
            aaPutLE64(hdr, db->aa_db_epoch);
            aaPutLE64(hdr + 8, db->aa_hlc_flush);
            aaPutLE16(hdr + 16, db->aa_flush_origin);
            aaPutLE32(hdr + 18, slot_cnt);
            if ((res = rdbSaveType(rdb, RDB_OPCODE_AA_DB_EPOCH)) < 0) return -1;
            written += res;
            if (rdbWriteRaw(rdb, hdr, sizeof(hdr)) == -1) return -1;
            written += (ssize_t)sizeof(hdr);
            if (slot_cnt > 0) {
                for (uint32_t s = 0; s < CLUSTER_SLOTS; s++) {
                    const aaSlotFlushMeta *sm = &db->aa_slot_flush_meta[s];
                    if (sm->flush_hlc > 0 && (!slot_filter_bmp || aaSlotBitmapTest(slot_filter_bmp, (int)s))) {
                        uint8_t tup[4 + 8];
                        aaPutLE32(tup, s);
                        aaPutLE64(tup + 4, sm->flush_hlc);
                        if (rdbWriteRaw(rdb, tup, sizeof(tup)) == -1) return -1;
                        written += (ssize_t)sizeof(tup);
                    }
                }
            }
        }
    }

    if (db->tombstones && kvstoreSize(db->tombstones) > 0) {
        kvstoreIterator *it = kvstoreIteratorInit(db->tombstones, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreIteratorNext(it, &entry)) {
            aaTombstone *t = entry;
            sds k = t->key_data + t->key_hdr_size;
            if (slot_filter_bmp && server.cluster_enabled) {
                int slot = (int)keyHashSlot(k, (int)sdslen(k));
                if (!aaSlotBitmapTest(slot_filter_bmp, slot)) continue;
            }
            if ((res = rdbSaveType(rdb, RDB_OPCODE_AA_TOMBSTONE)) < 0) {
                kvstoreIteratorRelease(it);
                return -1;
            }
            written += res;
            ssize_t klen = rdbSaveRawString(rdb, (unsigned char *)k, sdslen(k));
            if (klen < 0) {
                kvstoreIteratorRelease(it);
                return -1;
            }
            written += klen;
            uint8_t tbuf[8 + 2 + 1];
            aaPutLE64(tbuf, t->delete_hlc);
            aaPutLE16(tbuf + 8, t->origin_id);
            tbuf[10] = t->flags;
            if (rdbWriteRaw(rdb, tbuf, sizeof(tbuf)) == -1) {
                kvstoreIteratorRelease(it);
                return -1;
            }
            written += (ssize_t)sizeof(tbuf);
        }
        kvstoreIteratorRelease(it);
    }
    return (int)written;
}

int aaRdbSaveReplVector(rio *rdb) {
    /* Suppressed under protocol v2 because RDB opcode 236 supersedes 239. */
    if (server.aa_proto_version == 2) return 0;
    uint16_t local_orig = (uint16_t)server.aa_origin_id;
    uint32_t cnt = server.aa_v_repl ? (uint32_t)listLength(server.aa_v_repl) : 0;
    uint8_t hdr[2 + 4];
    aaPutLE16(hdr, local_orig);
    aaPutLE32(hdr + 2, cnt);
    if (rdbSaveType(rdb, RDB_OPCODE_AA_REPL_VECTOR) == -1) return -1;
    if (rdbWriteRaw(rdb, hdr, sizeof(hdr)) == -1) return -1;
    if (server.aa_v_repl) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            uint8_t ent[2 + 8];
            aaPutLE16(ent, v->origin_id);
            aaPutLE64(ent + 2, v->offset);
            if (rdbWriteRaw(rdb, ent, sizeof(ent)) == -1) return -1;
        }
    }
    return 1;
}

int aaRdbLoadTombstone(rio *rdb, serverDb *db, int rdbflags) {
    sds key = rdbGenericLoadStringObject(rdb, RDB_LOAD_SDS, NULL);
    if (!key) return C_ERR;
    uint8_t tbuf[8 + 2 + 1];
    if (rioRead(rdb, tbuf, sizeof(tbuf)) == 0) {
        sdsfree(key);
        return C_ERR;
    }
    uint64_t delete_hlc = aaGetLE64(tbuf);
    uint16_t origin_id = aaGetLE16(tbuf + 8);
    uint8_t flags = tbuf[10];

    if (rdbflags & RDBFLAGS_AA_MERGE) {
        if (aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, key, sdslen(key), delete_hlc, origin_id);
        }
        robj *cur = dbFind(db, key);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (!km || km->hlc == 0 || aaHlcCompare(delete_hlc, origin_id, km->hlc, km->origin_id) > 0) {
                robj keyobj;
                initStaticStringObject(keyobj, key);
                dbSyncDelete(db, &keyobj);
                signalModifiedKey(NULL, db, &keyobj);
                aaTtlMetaDelete(db, key, sdslen(key));
                aaTombstoneRecord(db, key, sdslen(key), delete_hlc, origin_id, flags);
            }
        } else {
            aaTombstoneRecord(db, key, sdslen(key), delete_hlc, origin_id, flags);
        }
    } else {
        aaTombstoneRecord(db, key, sdslen(key), delete_hlc, origin_id, flags);
    }
    sdsfree(key);
    return C_OK;
}

int aaRdbLoadDbEpoch(rio *rdb, serverDb *db, int rdbflags, int is_v2) {
    uint8_t sender_bmp[AA_SLOT_BITMAP_BYTES];
    uint8_t eff_bmp[AA_SLOT_BITMAP_BYTES];
    int has_bmp = 0;

    if (is_v2) {
        uint8_t ver = 0;
        if (rioRead(rdb, &ver, 1) == 0 || ver != 1) return C_ERR;
        if (rioRead(rdb, sender_bmp, AA_SLOT_BITMAP_BYTES) == 0) return C_ERR;
        has_bmp = 1;
        uint8_t self_bmp[AA_SLOT_BITMAP_BYTES];
        aaSlotBitmapGetSelf(self_bmp);
        for (size_t i = 0; i < AA_SLOT_BITMAP_BYTES; i++) {
            eff_bmp[i] = sender_bmp[i] & self_bmp[i];
        }
    }

    uint8_t hdr[8 + 8 + 2 + 4];
    if (rioRead(rdb, hdr, sizeof(hdr)) == 0) return C_ERR;
    uint64_t epoch = aaGetLE64(hdr);
    uint64_t hlc_flush = aaGetLE64(hdr + 8);
    uint16_t flush_orig = aaGetLE16(hdr + 16);
    uint32_t slot_cnt = aaGetLE32(hdr + 18);

    if (hlc_flush > 0 && aaHlcCompare(hlc_flush, flush_orig, db->aa_hlc_flush, db->aa_flush_origin) > 0) {
        if (!server.cluster_enabled || !(rdbflags & RDBFLAGS_AA_MERGE)) {
            db->aa_hlc_flush = hlc_flush;
            db->aa_flush_origin = flush_orig;
            if (epoch > db->aa_db_epoch) db->aa_db_epoch = epoch;
        }
        if (rdbflags & RDBFLAGS_AA_MERGE) {
            if (server.cluster_enabled) {
                if (has_bmp) aaPurgeSupersededInSlots(db, eff_bmp, hlc_flush, flush_orig);
            } else {
                aaPurgeSupersededInSlots(db, NULL, hlc_flush, flush_orig);
            }
        }
    }

    for (uint32_t i = 0; i < slot_cnt; i++) {
        uint32_t s = 0;
        uint64_t shlc = 0;
        uint16_t sorig = flush_orig;
        uint64_t sepoch = epoch;
        if (is_v2) {
            uint8_t tup[4 + 8 + 2 + 8];
            if (rioRead(rdb, tup, sizeof(tup)) == 0) return C_ERR;
            s = aaGetLE32(tup);
            shlc = aaGetLE64(tup + 4);
            sorig = aaGetLE16(tup + 12);
            sepoch = aaGetLE64(tup + 14);
        } else {
            uint8_t tup[4 + 8];
            if (rioRead(rdb, tup, sizeof(tup)) == 0) return C_ERR;
            s = aaGetLE32(tup);
            shlc = aaGetLE64(tup + 4);
        }
        if (shlc > 0 && s < CLUSTER_SLOTS && (!server.cluster_enabled || !has_bmp || aaSlotBitmapTest(eff_bmp, (int)s))) {
            aaSetSlotFlushMeta(db, (int)s, shlc, sorig, sepoch);
        }
    }
    return C_OK;
}

int aaRdbLoadReplVector(rio *rdb, int rdbflags) {
    uint8_t hdr[2 + 4];
    if (rioRead(rdb, hdr, sizeof(hdr)) == 0) return C_ERR;
    uint32_t cnt = aaGetLE32(hdr + 2);
    for (uint32_t i = 0; i < cnt; i++) {
        uint8_t ent[2 + 8];
        if (rioRead(rdb, ent, sizeof(ent)) == 0) return C_ERR;
        uint16_t orig = aaGetLE16(ent);
        uint64_t off = aaGetLE64(ent + 2);
        if (orig == 0 || orig > 65534) continue;
        if ((rdbflags & RDBFLAGS_AA_MERGE) && orig == (uint16_t)server.aa_origin_id) {
            continue;
        }
        aaOriginOffset *v = aaGetOrCreateVRepl(orig);
        if (off > v->offset) v->offset = off;
        if (off > v->durable_offset) v->durable_offset = off;
    }
    return C_OK;
}

/* ---------- SYNCSLOTS Helpers ---------- */

int aaDbHasSlotData(serverDb *db, int hashslot) {
    if (!server.aa_enabled || !db) return 0;
    if (db->tombstones && kvstoreHashtableSize(db->tombstones, hashslot) > 0) return 1;
    if (db->ttl_meta && kvstoreHashtableSize(db->ttl_meta, hashslot) > 0) return 1;
    if (aaGetSlotFlushMeta(db, hashslot, NULL)) return 1;
    return 0;
}

int aaRewriteSlotExtrasRio(rio *aof, int db_num, int hashslot, size_t *key_count) {
    if (!server.aa_enabled) return C_OK;
    serverDb *db = server.db[db_num];
    if (!db) return C_OK;

    if (db->tombstones && kvstoreHashtableSize(db->tombstones, hashslot) > 0) {
        kvstoreHashtableIterator *it = kvstoreGetHashtableIterator(db->tombstones, hashslot, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreHashtableIteratorNext(it, &entry)) {
            aaTombstone *t = entry;
            sds k = t->key_data + t->key_hdr_size;
            robj keyobj;
            initStaticStringObject(keyobj, k);
            robj *sub[2] = {shared.del, &keyobj};
            sds frame = aaBuildFrameResp(AA_OP_TOMBSTONE, (uint16_t)db_num, 0, t->delete_hlc, t->origin_id, 0, 0, 0, sub, 2);
            if (!rioWrite(aof, frame, sdslen(frame))) {
                sdsfree(frame);
                kvstoreReleaseHashtableIterator(it);
                return C_ERR;
            }
            sdsfree(frame);
            if (key_count) (*key_count)++;
        }
        kvstoreReleaseHashtableIterator(it);
    }

    if (db->ttl_meta && kvstoreHashtableSize(db->ttl_meta, hashslot) > 0) {
        kvstoreHashtableIterator *it = kvstoreGetHashtableIterator(db->ttl_meta, hashslot, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreHashtableIteratorNext(it, &entry)) {
            aaTtlMeta *tm = entry;
            sds k = tm->key_data + tm->key_hdr_size;
            robj *val = dbFind(db, k);
            if (!val) continue;
            robj keyobj;
            initStaticStringObject(keyobj, k);
            sds frame = NULL;
            if (tm->persisted) {
                robj *sub[2] = {shared.persist, &keyobj};
                frame = aaBuildFrameResp(AA_OP_TTL_ONLY, (uint16_t)db_num, 0, tm->ttl_hlc, tm->origin_id, 0, 0, 0, sub, 2);
            } else {
                long long exp = objectGetExpire(val);
                if (exp == EXPIRY_NONE) continue;
                robj *pxat = createStringObjectFromLongLong(exp);
                robj *sub[3] = {shared.pexpireat, &keyobj, pxat};
                frame = aaBuildFrameResp(AA_OP_TTL_ONLY, (uint16_t)db_num, 0, tm->ttl_hlc, tm->origin_id, 0, 0, 0, sub, 3);
                decrRefCount(pxat);
            }
            if (!rioWrite(aof, frame, sdslen(frame))) {
                sdsfree(frame);
                kvstoreReleaseHashtableIterator(it);
                return C_ERR;
            }
            sdsfree(frame);
            if (key_count) (*key_count)++;
        }
        kvstoreReleaseHashtableIterator(it);
    }
    return C_OK;
}

/* ---------- Command Classification & Gating ---------- */

static int aaStrEq(const robj *o, const char *s) {
    return strcasecmp(objectGetVal(o), s) == 0;
}

aaCmdGateAction aaCommandGateCore(client *c, bool is_multi_queue, uint8_t *out_crdt_type_id) {
    UNUSED(is_multi_queue);
    if (out_crdt_type_id) *out_crdt_type_id = 0;
    if (!server.aa_enabled || !c || !c->cmd) return AA_GATE_PASS_LOCAL_NO_AA;
    if (c->flag.icr_peer || c->flag.primary || c->id == CLIENT_ID_AOF || c->slot_migration_job) {
        return AA_GATE_PASS_LOCAL_NO_AA;
    }

    if (c->cmd->proc == pfcountCommand) {
        server.aa_pfcount_suppressed_total++;
        return AA_GATE_PASS_LOCAL_NO_AA;
    }

    if (!(c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE))) {
        return AA_GATE_PASS_LOCAL_NO_AA;
    }
    if (c->cmd->proc == multiCommand || c->cmd->proc == execCommand || c->cmd->proc == discardCommand ||
        c->cmd->proc == watchCommand || c->cmd->proc == unwatchCommand ||
        c->cmd->proc == aaframeCommand || c->cmd->proc == psyncAACommand || c->cmd->proc == fullsyncAACommand ||
        c->cmd->proc == aaCommand || c->cmd->proc == aaFetchMissingCommand ||
        c->cmd->proc == publishCommand || c->cmd->proc == spublishCommand ||
        c->cmd->proc == saveCommand || c->cmd->proc == bgsaveCommand || c->cmd->proc == bgrewriteaofCommand ||
        c->cmd->proc == replconfCommand || c->cmd->proc == syncCommand || c->cmd->proc == replicaofCommand ||
        c->cmd->proc == clusterCommand) {
        return AA_GATE_PASS_LOCAL_NO_AA;
    }

    if (c->cmd->proc == setCommand) {
        int has_cond = 0;
        for (int j = 3; j < c->argc; j++) {
            if (aaStrEq(c->argv[j], "nx") || aaStrEq(c->argv[j], "xx") ||
                aaStrEq(c->argv[j], "ifeq") || aaStrEq(c->argv[j], "ifne") ||
                aaStrEq(c->argv[j], "get")) {
                has_cond = 1;
                break;
            }
        }
        if (!has_cond) return AA_GATE_ALLOW_LWW;
        if (server.aa_unsafe_nx_predicates) {
            server.aa_unsafe_fallback_total++;
            return AA_GATE_ALLOW_OPTIN_LWW;
        }
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    if (c->cmd->proc == setexCommand || c->cmd->proc == psetexCommand ||
        c->cmd->proc == delCommand || c->cmd->proc == unlinkCommand ||
        c->cmd->proc == msetCommand || c->cmd->proc == flushdbCommand || c->cmd->proc == flushallCommand ||
        c->cmd->proc == expireCommand || c->cmd->proc == expireatCommand ||
        c->cmd->proc == pexpireCommand || c->cmd->proc == pexpireatCommand || c->cmd->proc == persistCommand) {
        return AA_GATE_ALLOW_LWW;
    }

    if (c->cmd->proc == restoreCommand) {
        int has_replace = 0;
        for (int j = 4; j < c->argc; j++) {
            if (aaStrEq(c->argv[j], "replace")) {
                has_replace = 1;
                break;
            }
        }
        if (has_replace) return AA_GATE_ALLOW_LWW;
        if (server.aa_unsafe_nx_predicates) {
            server.aa_unsafe_fallback_total++;
            return AA_GATE_ALLOW_OPTIN_LWW;
        }
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    if (c->cmd->proc == setnxCommand || c->cmd->proc == msetnxCommand || c->cmd->proc == swapdbCommand ||
        c->cmd->proc == renameCommand || c->cmd->proc == renamenxCommand) {
        if (server.aa_unsafe_nx_predicates && c->cmd->proc != swapdbCommand) {
            server.aa_unsafe_fallback_total++;
            return AA_GATE_ALLOW_OPTIN_LWW;
        }
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    if (server.aa_lww_fallback_on_collections) {
        server.aa_unsafe_fallback_total++;
        return AA_GATE_ALLOW_OPTIN_LWW;
    }
    return AA_GATE_REJECT_FAIL_CLOSED;
}

aaCmdGateAction aaCommandGate(client *c, bool is_multi_queue, uint8_t *out_crdt_type_id) {
    if (out_crdt_type_id) *out_crdt_type_id = 0;
    if (!server.aa_enabled || !c || !c->cmd) return AA_GATE_PASS_LOCAL_NO_AA;
    if (aa_hooks.on_command_gate && aa_hooks.on_command_gate != aaCommandGate) {
        return aa_hooks.on_command_gate(c, is_multi_queue, out_crdt_type_id);
    }
    return aaCommandGateCore(c, is_multi_queue, out_crdt_type_id);
}

void aaBeforeCommandCall(client *c) {
    if (!server.aa_enabled || !c || !c->cmd) return;
    c->aa_prev_expire = EXPIRY_NONE;
    if ((c->cmd->proc == expireCommand || c->cmd->proc == expireatCommand ||
         c->cmd->proc == pexpireCommand || c->cmd->proc == pexpireatCommand ||
         c->cmd->proc == persistCommand) &&
        c->argc >= 2 && c->db) {
        robj *o = dbFind(c->db, objectGetVal(c->argv[1]));
        if (o) c->aa_prev_expire = objectGetExpire(o);
    }
}

void aaAfterCommandCall(client *c, long long dirty_delta, int propagate_flags) {
    if (!server.aa_enabled || !c || !c->cmd) return;
    if (c->flag.icr_peer || c->flag.primary || c->slot_migration_job || c->id == CLIENT_ID_AOF) return;
    if (dirty_delta <= 0 && c->cmd->proc != flushdbCommand && c->cmd->proc != flushallCommand) return;
    if (c->cmd->proc == pfcountCommand || c->cmd->proc == clusterCommand) return;
    if (c->cmd->proc == aaframeCommand || c->cmd->proc == psyncAACommand || c->cmd->proc == fullsyncAACommand ||
        c->cmd->proc == aaCommand || c->cmd->proc == aaFetchMissingCommand) return;
    if (!(c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE))) return;

    int stalled = 0;
    uint64_t hlc = aaNextLocalHlc(&stalled);
    if (stalled || aaHlcBorrowExhausted()) {
        serverLog(LL_WARNING, "AA: HLC borrow budget exhausted; refusing to emit duplicate HLC");
        return;
    }
    uint16_t orig = (uint16_t)server.aa_origin_id;
    uint16_t dbid = (uint16_t)c->db->id;

    if (aa_hooks.on_local_mutation) {
        if (aa_hooks.on_local_mutation(c, c->db->id, c->argv, c->argc, c->slot, hlc) == C_OK) return;
    }

    UNUSED(propagate_flags);

    if (c->cmd->proc == flushdbCommand || c->cmd->proc == flushallCommand) {
        if (c->cmd->proc == flushallCommand) {
            serverDb *db;
            forEachCreatedDb(db) {
                db->aa_db_epoch++;
                db->aa_hlc_flush = hlc;
                db->aa_flush_origin = orig;
            }
        } else {
            c->db->aa_db_epoch++;
            c->db->aa_hlc_flush = hlc;
            c->db->aa_flush_origin = orig;
        }
        robj *sub[1] = {c->argv[0]};
        aaEmitFrame(AA_OP_DB_EPOCH, dbid, 0, hlc, orig, 0, 0, 0, sub, 1);
        return;
    }

    if (c->cmd->proc == delCommand || c->cmd->proc == unlinkCommand) {
        for (int j = 1; j < c->argc; j++) {
            sds ksds = objectGetVal(c->argv[j]);
            int kstalled = 0;
            uint64_t khlc = aaNextLocalHlc(&kstalled);
            if (kstalled) return;
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), khlc, orig, 0);
            robj *sub[2] = {shared.del, c->argv[j]};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, khlc, orig, 0, 0, 0, sub, 2);
        }
        return;
    }

    if (c->cmd->proc == msetCommand) {
        for (int j = 1; j + 1 < c->argc; j += 2) {
            sds ksds = objectGetVal(c->argv[j]);
            robj *val = dbFind(c->db, ksds);
            if (!val) continue;
            int kstalled = 0;
            uint64_t khlc = aaNextLocalHlc(&kstalled);
            if (kstalled) return;
            aaTombstoneRemove(c->db, ksds, sdslen(ksds));
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaStampKeyMeta(val, khlc, orig, 0);
            robj *sub[3] = {shared.set, c->argv[j], c->argv[j + 1]};
            aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, khlc, orig, 0, 0, 0, sub, 3);
        }
        return;
    }

    if (c->cmd->proc == expireCommand || c->cmd->proc == expireatCommand ||
        c->cmd->proc == pexpireCommand || c->cmd->proc == pexpireatCommand ||
        c->cmd->proc == persistCommand) {
        robj *key = c->argv[1];
        sds ksds = objectGetVal(key);
        robj *val = dbFind(c->db, ksds);
        if (!val) {
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), hlc, orig, 0);
            robj *sub[2] = {shared.del, key};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, hlc, orig, 0, 0, 0, sub, 2);
            return;
        }
        aaKeyMeta *km = aaGetKeyMeta(val);
        uint64_t val_hlc = km && km->hlc ? km->hlc : hlc;
        long long new_exp = objectGetExpire(val);
        int is_persist = (c->cmd->proc == persistCommand || new_exp == EXPIRY_NONE);
        aaTtlMetaSet(c->db, ksds, sdslen(ksds), hlc, orig, (uint8_t)is_persist);
        if (km) {
            if (km->hlc == 0) km->hlc = val_hlc;
            if (km->origin_id == 0) km->origin_id = orig;
            km->flags |= AA_KEY_FLAG_HAS_TTL_META;
        }

        int is_extend = is_persist || (c->aa_prev_expire != EXPIRY_NONE && new_exp > c->aa_prev_expire);
        size_t val_bytes = (val->type == OBJ_STRING) ? stringObjectLen(val) : 0;
        if (is_extend && val->type == OBJ_STRING && val_bytes <= server.aa_ttl_inline_value_bytes) {
            if (is_persist) {
                robj *sub[3] = {shared.set, key, val};
                aaEmitFrame(AA_OP_LWW_BLIND, dbid, AA_FLAG_HAS_VAL_HLC, hlc, orig, 0, 0, val_hlc, sub, 3);
            } else {
                robj *pxat_val = createStringObjectFromLongLong(new_exp);
                robj *sub[5] = {shared.set, key, val, shared.pxat, pxat_val};
                aaEmitFrame(AA_OP_LWW_BLIND, dbid, AA_FLAG_HAS_VAL_HLC, hlc, orig, 0, 0, val_hlc, sub, 5);
                decrRefCount(pxat_val);
            }
        } else {
            if (is_persist) {
                robj *sub[2] = {shared.persist, key};
                aaEmitFrame(AA_OP_TTL_ONLY, dbid, 0, hlc, orig, 0, 0, 0, sub, 2);
            } else {
                robj *pxat_val = createStringObjectFromLongLong(new_exp);
                robj *sub[3] = {shared.pexpireat, key, pxat_val};
                aaEmitFrame(AA_OP_TTL_ONLY, dbid, 0, hlc, orig, 0, 0, 0, sub, 3);
                decrRefCount(pxat_val);
            }
        }
        return;
    }

    if (c->argc >= 2) {
        robj *key = c->argv[1];
        sds ksds = objectGetVal(key);
        robj *val = dbFind(c->db, ksds);
        if (val) {
            aaTombstoneRemove(c->db, ksds, sdslen(ksds));
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaStampKeyMeta(val, hlc, orig, 0);
            long long exp = objectGetExpire(val);
            if (val->type == OBJ_STRING) {
                if (exp != EXPIRY_NONE) {
                    robj *pxat_val = createStringObjectFromLongLong(exp);
                    robj *sub[5] = {shared.set, key, val, shared.pxat, pxat_val};
                    aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, orig, 0, 0, 0, sub, 5);
                    decrRefCount(pxat_val);
                } else {
                    robj *sub[3] = {shared.set, key, val};
                    aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, orig, 0, 0, 0, sub, 3);
                }
            } else if (server.aa_lww_fallback_on_collections) {
                rio payload;
                createDumpPayload(&payload, val, key, dbid);
                robj *dump_obj = createStringObject(payload.io.buffer.ptr, sdslen(payload.io.buffer.ptr));
                sdsfree(payload.io.buffer.ptr);
                robj *ttl_obj = createStringObjectFromLongLong(exp != EXPIRY_NONE ? exp : 0);
                robj *restore_cmd = createStringObject("RESTORE", 7);
                robj *rep_obj = createStringObject("REPLACE", 7);
                robj *sub[6] = {restore_cmd, key, ttl_obj, dump_obj, rep_obj, shared.absttl};
                aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, orig, 0, 0, 0, sub, 6);
                decrRefCount(restore_cmd);
                decrRefCount(rep_obj);
                decrRefCount(dump_obj);
                decrRefCount(ttl_obj);
            }
        }
    }
}

/* ---------- Remote Frame Application (AAFRAME) ---------- */

void aaPropagateLocalOnly(serverDb *db, robj **argv, int argc) {
    if (server.primary_host == NULL && (server.repl_backlog || listLength(server.replicas) != 0)) {
        replicationFeedReplicas(db->id, argv, argc);
    }
}

void aaframeCommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    preventCommandPropagation(c);
    if (c->argc < 3) {
        addReplyError(c, "invalid AAFRAME header");
        return;
    }

    if (c->flag.icr_peer && (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss)) {
        server.aa_fenced_drops_total++;
        freeClientAsync(c);
        return;
    }

    sds hdr_raw = objectGetVal(c->argv[1]);
    size_t hdr_len = sdslen(hdr_raw);
    aaFrameHdrV2 hdr;
    memset(&hdr, 0, sizeof(hdr));
    if (hdr_len == sizeof(aaFrameHdrV2)) {
        aaDecodeFrameHdrV2((const uint8_t *)hdr_raw, &hdr);
        if (hdr.ver != AA_FRAME_HDR_VERSION_V2) {
            addReplyError(c, "unsupported AAFRAME version");
            return;
        }
    } else if (hdr_len == sizeof(aaFrameHdr)) {
        if (!server.aa_allow_v1_compat) {
            addReplyError(c, "AAFRAME v1 rejected (aa-allow-v1-compat is no)");
            return;
        }
        if ((uint8_t)hdr_raw[0] != AA_FRAME_HDR_VERSION_V1) {
            addReplyError(c, "unsupported AAFRAME version");
            return;
        }
        aaDecodeFrameHdrV1((const uint8_t *)hdr_raw, &hdr);
        server.aa_v1_downgrade_frames_total++;
    } else {
        addReplyError(c, "invalid AAFRAME header");
        return;
    }

    int idx = 2;
    uint64_t prev_hlc = 0, val_hlc = 0;
    uint16_t hop_trail[AA_MAX_HOP_TRAIL];
    size_t hop_trail_len = 0;
    if (hdr.flags & AA_FLAG_HAS_PREV_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "invalid AAFRAME prev_hlc");
            return;
        }
        prev_hlc = aaGetLE64((const uint8_t *)objectGetVal(c->argv[idx]));
        idx++;
    }
    if (hdr.flags & AA_FLAG_HAS_VAL_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "invalid AAFRAME val_hlc");
            return;
        }
        val_hlc = aaGetLE64((const uint8_t *)objectGetVal(c->argv[idx]));
        idx++;
    }
    if (hdr.flags & AA_FLAG_HAS_HOP_TRAIL) {
        if (idx >= c->argc) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "missing AAFRAME hop_trail");
            return;
        }
        sds tb = objectGetVal(c->argv[idx]);
        size_t tblen = sdslen(tb);
        if (tblen < 2 || tblen > AA_MAX_HOP_TRAIL * 2 || (tblen % 2) != 0) {
            serverLog(LL_WARNING, "AA: Invalid hop_trail length=%zu; closing link", tblen);
            freeClientAsync(c);
            return;
        }
        hop_trail_len = tblen / 2;
        for (size_t i = 0; i < hop_trail_len; i++) {
            hop_trail[i] = aaGetLE16((const uint8_t *)tb + i * 2);
        }
        idx++;
    }
    if (idx >= c->argc) {
        if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "missing AAFRAME payload");
        return;
    }

    robj **sub_argv = &c->argv[idx];
    int sub_argc = c->argc - idx;
    bool is_aof_replay = (c->id == CLIENT_ID_AOF);
    bool is_slot_migration = (c->slot_migration_job != NULL);
    bool is_local_ha_repl = (c->flag.primary && (hdr.flags & AA_FLAG_LOCAL_HA_REPL) != 0);

    /* AA_OP_ORIGIN_LINEAGE is applied strictly during local AOF replay. */
    if (hdr.op_type == AA_OP_ORIGIN_LINEAGE) {
        if (!is_aof_replay || sub_argc < 3 || !aaStrEq(sub_argv[0], "LINEAGE")) goto done;
        uint64_t rec_epoch = 0;
        if (aaParseU64(objectGetVal(sub_argv[1]), sdslen(objectGetVal(sub_argv[1])), &rec_epoch) == C_OK &&
            rec_epoch > server.aa_failover_epoch) {
            server.aa_failover_epoch = rec_epoch;
        }
        sds v2 = objectGetVal(sub_argv[2]);
        if (!(sdslen(v2) == 1 && v2[0] == '-')) {
            aaApplyAofLineageHeader(NULL, 0, v2, sdslen(v2));
        }
        goto done;
    }

    /* Build canonical frame (no LOCAL_HA_REPL, no HAS_HOP_TRAIL) for offset tracking, backlog, and AOF. */
    aaFrameHdrV2 canon_hdr = hdr;
    canon_hdr.flags &= (uint16_t)~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_HOP_TRAIL);
    if (server.aa_hop_slot >= 0 && server.aa_hop_slot < 64 && !is_local_ha_repl) {
        canon_hdr.seen_mask |= (1ULL << server.aa_hop_slot);
    }
    sds canon_frame = aaBuildFrameRespV2(&canon_hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
    size_t canon_len = sdslen(canon_frame);

    char replid_str[AA_REPLID_SIZE + 1];
    aaCopyReplidRaw(replid_str, hdr.origin_replid);

    if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
        server.aa_frames_recv_total++;
        /* Layer 1: Origin check (plus zombie epoch detection and forked orphan admission). */
        if (hdr.origin_id == (uint16_t)server.aa_origin_id) {
            if (hdr.failover_epoch > server.aa_failover_epoch) {
                serverLog(LL_WARNING, "AA: Received higher failover_epoch=%llu for self origin=%u; fencing",
                          (unsigned long long)hdr.failover_epoch, hdr.origin_id);
                server.aa_sim_fenced = 1;
                server.aa_zombie_fenced = 1;
                aaCheckFencedClients();
                if (aaLineageConfSaveAtomic() != C_OK) {
                    serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
                }
                sdsfree(canon_frame);
                return;
            }
            aaOriginBacklog *self_b = aaFindOriginBacklog((uint16_t)server.aa_origin_id);
            int is_known = (self_b != NULL) &&
                           aaBacklogMatchesLineage(self_b, replid_str, hdr.failover_epoch, hdr.origin_offset);
            if (!is_known && replid_str[0] && strcmp(replid_str, server.replid) != 0) {
                server.aa_fork_detected_total++;
            } else {
                sdsfree(canon_frame);
                goto done;
            }
        }
        /* Layer 2: 64-bit hop bitmask and hop_trail cycle check. */
        if (server.aa_hop_slot >= 0 && server.aa_hop_slot < 64 &&
            (hdr.seen_mask & (1ULL << server.aa_hop_slot)) != 0) {
            sdsfree(canon_frame);
            goto done;
        }
        if (hop_trail_len > 0 && aaHopTrailContains(hop_trail, hop_trail_len, (uint16_t)server.aa_origin_id)) {
            sdsfree(canon_frame);
            goto done;
        }
        /* Layer 3: Skew clamp (flush REPLCONF aa-skew, leave cursor untouched, close with backoff). */
        if (hlcReceive(&server.aa_clock, hdr.hlc, mstime(), server.aa_max_clock_skew_ms, NULL) != C_OK) {
            server.aa_fenced_drops_total++;
            char o_buf[32], h_buf[32];
            int olen = snprintf(o_buf, sizeof(o_buf), "%d", server.aa_origin_id);
            int hlen = snprintf(h_buf, sizeof(h_buf), "%llu", (unsigned long long)hdr.hlc);
            sds skew_msg = sdscatprintf(sdsempty(),
                                        "*4\r\n$8\r\nREPLCONF\r\n$7\r\naa-skew\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                                        olen, o_buf, hlen, h_buf);
            aaWritePeerProto(c, skew_msg, sdslen(skew_msg));
            sdsfree(skew_msg);
            if (c->aa_peer_link) {
                if (c->aa_peer_link->recv_buf) sdsclear(c->aa_peer_link->recv_buf);
                long long bo = aaNextJitteredBackoff(&c->aa_peer_link->skew_backoff_ms);
                c->aa_peer_link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(c->aa_peer_link, aaFindKnownPeer(c->aa_peer_origin_id), "clock-skew");
            }
            c->flag.close_after_reply = 1;
            sdsfree(canon_frame);
            return;
        }
        /* Layer 1.5: Dedup check only (insert + cursor advance happen strictly after apply succeeds). */
        aaOriginOffset *v = aaGetOrCreateVRepl(hdr.origin_id);
        uint8_t is_split = (hdr.flags & AA_FLAG_SPLIT_RECONCILED) ? 1 : 0;
        if (v->origin_replid[0] && strcmp(v->origin_replid, replid_str) != 0) {
            aaOriginBacklog *ob = aaFindOriginBacklog(hdr.origin_id);
            if (!ob || !aaBacklogMatchesLineage(ob, replid_str, hdr.failover_epoch, hdr.origin_offset)) {
                server.aa_fork_detected_total++;
            }
        }
        if (hdr.origin_offset != 0 && aaDedupContains(v, replid_str, hdr.origin_offset, is_split)) {
            sdsfree(canon_frame);
            goto done;
        }
    } else {
        hlcReceive(&server.aa_clock, hdr.hlc, mstime(), -1, NULL);
        if (is_aof_replay || is_local_ha_repl) {
            aaAdvanceVReplEx(hdr.origin_id, replid_str, hdr.failover_epoch, (uint64_t)canon_len, hdr.hlc, 1);
            if (is_aof_replay) {
                aaOriginOffset *v = aaGetOrCreateVRepl(hdr.origin_id);
                if (v->offset > v->durable_offset) v->durable_offset = v->offset;
            }
        }
    }

    if (hdr.dbid >= server.dbnum) {
        sdsfree(canon_frame);
        goto done;
    }
    serverDb *db = createDatabaseIfNeeded(hdr.dbid);

    if (hdr.op_type == AA_OP_DB_EPOCH) {
        if (sub_argc >= 2 && aaStrEq(sub_argv[0], "flushslot")) {
            long long slot = -1;
            if (getLongLongFromObject(sub_argv[1], &slot) == C_OK && slot >= 0 && slot < CLUSTER_SLOTS) {
                aaSlotFlushMeta cur;
                int has_cur = aaGetSlotFlushMeta(db, (int)slot, &cur);
                if (!has_cur || aaHlcCompare(hdr.hlc, hdr.origin_id, cur.flush_hlc, cur.flush_origin) > 0) {
                    aaSetSlotFlushMeta(db, (int)slot, hdr.hlc, hdr.origin_id, hdr.failover_epoch);
                    uint8_t bmp[AA_SLOT_BITMAP_BYTES];
                    memset(bmp, 0, sizeof(bmp));
                    bmp[slot >> 3] = (uint8_t)(1U << (slot & 7));
                    aaPurgeSupersededInSlots(db, bmp, hdr.hlc, hdr.origin_id);
                    if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
                    server.aa_lww_remote_won_total++;
                } else {
                    server.aa_lww_remote_lost_total++;
                }
            }
        } else if (aaHlcCompare(hdr.hlc, hdr.origin_id, db->aa_hlc_flush, db->aa_flush_origin) > 0) {
            db->aa_hlc_flush = hdr.hlc;
            db->aa_flush_origin = hdr.origin_id;
            db->aa_db_epoch++;
            if (server.cluster_enabled) {
                uint8_t self_bmp[AA_SLOT_BITMAP_BYTES];
                aaSlotBitmapGetSelf(self_bmp);
                aaPurgeSupersededInSlots(db, self_bmp, hdr.hlc, hdr.origin_id);
            } else {
                int is_all = (sub_argc >= 1 && aaStrEq(sub_argv[0], "flushall"));
                emptyData(is_all ? -1 : db->id, EMPTYDB_NO_FLAGS | EMPTYDB_NOFUNCTIONS, NULL);
            }
            if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
            server.aa_lww_remote_won_total++;
        } else {
            server.aa_lww_remote_lost_total++;
        }
        goto relay_and_aof;
    }

    if (sub_argc < 2) {
        sdsfree(canon_frame);
        goto done;
    }
    robj *key = (hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) ? sub_argv[0] : sub_argv[1];
    sds ksds = objectGetVal(key);
    size_t klen = sdslen(ksds);

    uint64_t flush_hlc = 0;
    uint16_t flush_orig = 0;
    aaMaxFlushMetaForKey(db, ksds, &flush_hlc, &flush_orig);
    if (flush_hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, flush_hlc, flush_orig) <= 0) {
        server.aa_lww_remote_lost_total++;
        sdsfree(canon_frame);
        goto done;
    }

    if ((hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) && aa_hooks.on_remote_apply) {
        if (aa_hooks.on_remote_apply(c, &hdr, sub_argv, sub_argc, prev_hlc, val_hlc) == C_OK) {
            server.aa_lww_remote_won_total++;
            goto relay_and_aof;
        }
        sdsfree(canon_frame);
        goto done;
    }

    if (hdr.op_type == AA_OP_TOMBSTONE) {
        robj *cur = dbFind(db, ksds);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (km && km->hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, km->hlc, km->origin_id) <= 0) {
                server.aa_lww_remote_lost_total++;
                sdsfree(canon_frame);
                goto done;
            }
            if (aa_hooks.on_tombstone_apply) {
                int crdt_reset = aa_hooks.on_tombstone_apply(db, ksds, klen, hdr.hlc, hdr.origin_id);
                if (crdt_reset == 1) {
                    if (km) {
                        km->hlc = hdr.hlc;
                        km->origin_id = hdr.origin_id;
                    }
                    if (!is_aof_replay && !is_local_ha_repl) aaCrdtPropagateLocalState(db, key, cur);
                    goto relay_and_aof;
                }
            }
            dbSyncDelete(db, key);
            signalModifiedKey(NULL, db, key);
            notifyKeyspaceEvent(NOTIFY_GENERIC, "del", key, db->id);
        } else if (aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, ksds, klen, hdr.hlc, hdr.origin_id);
        }
        aaTtlMetaDelete(db, ksds, klen);
        aaTombstoneRecord(db, ksds, klen, hdr.hlc, hdr.origin_id, 0);
        if (!is_aof_replay && !is_local_ha_repl && sub_argc >= 2) {
            if (dbFind(db, ksds) == NULL)
                aaPropagateLocalOnly(db, sub_argv, 2);
            else
                aaCrdtPropagateLocalState(db, key, dbFind(db, ksds));
        }
        server.aa_lww_remote_won_total++;
    } else if (hdr.op_type == AA_OP_TTL_ONLY) {
        uint64_t tomb_hlc = 0;
        uint16_t tomb_orig = 0;
        if (aaTombstoneFind(db, ksds, klen, &tomb_hlc, &tomb_orig, NULL) &&
            aaHlcCompare(hdr.hlc, hdr.origin_id, tomb_hlc, tomb_orig) <= 0) {
            server.aa_lww_remote_lost_total++;
            sdsfree(canon_frame);
            goto done;
        }
        uint64_t old_ttl_hlc = 0;
        uint16_t old_ttl_orig = 0;
        if (aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_orig, NULL) &&
            aaHlcCompare(hdr.hlc, hdr.origin_id, old_ttl_hlc, old_ttl_orig) <= 0) {
            server.aa_lww_remote_lost_total++;
            sdsfree(canon_frame);
            goto done;
        }
        robj *cur = dbFind(db, ksds);
        if (!cur) {
            server.aa_lww_remote_lost_total++;
            sdsfree(canon_frame);
            goto done;
        }
        aaKeyMeta *km = aaGetKeyMeta(cur);
        if (km && km->hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, km->hlc, km->origin_id) <= 0) {
            server.aa_lww_remote_lost_total++;
            sdsfree(canon_frame);
            goto done;
        }
        int is_persist = aaStrEq(sub_argv[0], "persist");
        if (is_persist) {
            removeExpire(db, key);
        } else if (sub_argc >= 3) {
            long long when = 0;
            if (getLongLongFromObject(sub_argv[2], &when) == C_OK) {
                cur = setExpire(NULL, db, key, when);
                km = aaGetKeyMeta(cur);
            }
        }
        aaTtlMetaSet(db, ksds, klen, hdr.hlc, hdr.origin_id, (uint8_t)is_persist);
        if (km) km->flags |= AA_KEY_FLAG_HAS_TTL_META;
        signalModifiedKey(NULL, db, key);
        if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
        server.aa_lww_remote_won_total++;
    } else if (hdr.op_type == AA_OP_LWW_BLIND) {
        uint64_t eff_val_hlc = (hdr.flags & AA_FLAG_HAS_VAL_HLC) ? val_hlc : hdr.hlc;
        uint64_t eff_ttl_hlc = hdr.hlc;

        uint64_t tomb_hlc = 0;
        uint16_t tomb_orig = 0;
        if (aaTombstoneFind(db, ksds, klen, &tomb_hlc, &tomb_orig, NULL)) {
            if (aaHlcCompare(hdr.hlc, hdr.origin_id, tomb_hlc, tomb_orig) <= 0) {
                server.aa_lww_remote_lost_total++;
                sdsfree(canon_frame);
                goto done;
            }
        }

        robj *cur = dbFind(db, ksds);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (km && km->hlc != 0) {
                int cmp_val = aaHlcCompare(eff_val_hlc, hdr.origin_id, km->hlc, km->origin_id);
                if (cmp_val <= 0) {
                    int crdt_reset = 0;
                    if (km->flags & AA_KEY_FLAG_IS_CRDT) {
                        server.aa_type_clash_total++;
                        if (aa_hooks.on_tombstone_apply) {
                            crdt_reset = aa_hooks.on_tombstone_apply(db, ksds, klen, eff_val_hlc, hdr.origin_id);
                        }
                    }
                    if ((hdr.flags & AA_FLAG_HAS_VAL_HLC) &&
                        aaHlcCompare(eff_ttl_hlc, hdr.origin_id, km->hlc, km->origin_id) > 0) {
                        uint64_t old_ttl_hlc = 0;
                        uint16_t old_ttl_orig = 0;
                        if (!aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_orig, NULL) ||
                            aaHlcCompare(eff_ttl_hlc, hdr.origin_id, old_ttl_hlc, old_ttl_orig) > 0) {
                            long long pxat = EXPIRY_NONE;
                            if (sub_argc >= 5 && aaStrEq(sub_argv[3], "pxat") &&
                                getLongLongFromObject(sub_argv[4], &pxat) != C_OK) {
                                sdsfree(canon_frame);
                                goto done;
                            }
                            if (pxat == EXPIRY_NONE)
                                removeExpire(db, key);
                            else
                                cur = setExpire(NULL, db, key, pxat);
                            aaTtlMetaSet(db, ksds, klen, eff_ttl_hlc, hdr.origin_id, (pxat == EXPIRY_NONE));
                            km = aaGetKeyMeta(cur);
                            if (km) km->flags |= AA_KEY_FLAG_HAS_TTL_META;
                            signalModifiedKey(NULL, db, key);
                            server.aa_lww_remote_won_total++;
                            goto relay_and_aof;
                        }
                    }
                    if (crdt_reset == 1) goto relay_and_aof;
                    server.aa_lww_remote_lost_total++;
                    sdsfree(canon_frame);
                    goto done;
                }
            }
        }

        if (cur && aaGetKeyMeta(cur) && (aaGetKeyMeta(cur)->flags & AA_KEY_FLAG_IS_CRDT)) {
            server.aa_type_clash_total++;
        }

        aaTombstoneRemove(db, ksds, klen);
        long long pxat = EXPIRY_NONE;
        if (sub_argc >= 5 && aaStrEq(sub_argv[3], "pxat") &&
            getLongLongFromObject(sub_argv[4], &pxat) != C_OK) {
            sdsfree(canon_frame);
            goto done;
        }

        uint64_t prev_ttl_hlc = 0;
        uint16_t prev_ttl_orig = 0;
        uint8_t prev_persisted = 0;
        int had_ttl_meta = aaTtlMetaFind(db, ksds, klen, &prev_ttl_hlc, &prev_ttl_orig, &prev_persisted);
        int preserve_ttl = 0;
        long long preserved_exp = EXPIRY_NONE;
        uint16_t meta_flags = 0;
        if (had_ttl_meta && !(hdr.flags & AA_FLAG_HAS_VAL_HLC)) {
            if (aaHlcCompare(hdr.hlc, hdr.origin_id, prev_ttl_hlc, prev_ttl_orig) > 0) {
                aaTtlMetaDelete(db, ksds, klen);
            } else if (cur != NULL) {
                preserve_ttl = 1;
                preserved_exp = prev_persisted ? EXPIRY_NONE : objectGetExpire(cur);
                meta_flags |= AA_KEY_FLAG_HAS_TTL_META;
            }
        } else if (hdr.flags & AA_FLAG_HAS_VAL_HLC) {
            aaTtlMetaSet(db, ksds, klen, eff_ttl_hlc, hdr.origin_id, (pxat == EXPIRY_NONE));
            meta_flags |= AA_KEY_FLAG_HAS_TTL_META;
        }

        if (sub_argc >= 3 && aaStrEq(sub_argv[0], "set")) {
            robj *newval = createStringObject(objectGetVal(sub_argv[2]), stringObjectLen(sub_argv[2]));
            setKey(NULL, db, key, &newval, SETKEY_NO_SIGNAL);
            long long final_exp = preserve_ttl ? preserved_exp : pxat;
            if (final_exp != EXPIRY_NONE) {
                newval = setExpire(NULL, db, key, final_exp);
            }
            aaStampKeyMeta(newval, eff_val_hlc, hdr.origin_id, meta_flags);
            signalModifiedKey(NULL, db, key);
            if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
            server.aa_lww_remote_won_total++;
        } else if (sub_argc >= 4 && aaStrEq(sub_argv[0], "restore")) {
            long long rttl = 0;
            int has_absttl = 0;
            uint16_t rdbver = 0;
            if (getLongLongFromObject(sub_argv[2], &rttl) == C_OK && rttl >= 0 &&
                verifyDumpPayload(objectGetVal(sub_argv[3]), sdslen(objectGetVal(sub_argv[3])), &rdbver) == C_OK) {
                for (int j = 4; j < sub_argc; j++) {
                    if (aaStrEq(sub_argv[j], "absttl")) has_absttl = 1;
                }
                rio payload;
                rioInitWithBuffer(&payload, objectGetVal(sub_argv[3]));
                int type = rdbLoadObjectType(&payload);
                robj *newval = (type != -1 && !(rdbIsForeignVersion(rdbver) && type >= RDB_FOREIGN_TYPE_MIN))
                                   ? rdbLoadObject(type, &payload, ksds, db->id, NULL, RDBFLAGS_NONE, 0)
                                   : NULL;
                if (newval != NULL) {
                    if (cur != NULL) dbDelete(db, key);
                    dbAdd(db, key, &newval);
                    long long rex = EXPIRY_NONE;
                    if (preserve_ttl) {
                        rex = preserved_exp;
                    } else if (rttl > 0) {
                        rex = has_absttl ? rttl : (mstime() + rttl);
                    }
                    if (rex != EXPIRY_NONE) {
                        newval = setExpire(NULL, db, key, rex);
                    }
                    aaStampKeyMeta(newval, eff_val_hlc, hdr.origin_id, meta_flags);
                    signalModifiedKey(NULL, db, key);
                    notifyKeyspaceEvent(NOTIFY_GENERIC, "restore", key, db->id);
                    if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
                    server.aa_lww_remote_won_total++;
                } else {
                    sdsfree(canon_frame);
                    goto done;
                }
            } else {
                sdsfree(canon_frame);
                goto done;
            }
        }
    }

relay_and_aof:
    if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
        aaOriginOffset *dv = aaGetOrCreateVRepl(hdr.origin_id);
        uint8_t is_split = (hdr.flags & AA_FLAG_SPLIT_RECONCILED) ? 1 : 0;
        if (dv->origin_replid[0] && strcmp(dv->origin_replid, replid_str) != 0 && hdr.failover_epoch > dv->epoch) {
            aaDedupReset(dv);
        }
        if (hdr.origin_offset != 0 && aaDedupInsert(dv, replid_str, hdr.origin_offset, is_split) != C_OK) {
            serverLog(LL_WARNING, "AA: Dedup table cap reached for origin=%u; resetting peer link", hdr.origin_id);
            freeClientAsync(c);
            sdsfree(canon_frame);
            return;
        }
        if (is_split) {
            if (aaLineageSetPeerForceFullsync(hdr.origin_id, 0) == C_OK) {
                aaKnownPeer *kp = aaFindKnownPeer(hdr.origin_id);
                if (kp) kp->force_fullsync_persisted = 0;
            } else {
                serverLog(LL_WARNING, "AA: Failed to clear persisted force_fullsync for origin=%u on split reconcile",
                          hdr.origin_id);
            }
        }
        if (c->flag.icr_peer && canon_len > 0) {
            int direct_origin = (c->aa_peer_origin_id == hdr.origin_id);
            aaAdvanceVReplEx(hdr.origin_id, replid_str, hdr.failover_epoch, (uint64_t)canon_len, hdr.hlc, direct_origin);
        }
    }
    if (!is_aof_replay) {
        if (!is_slot_migration) {
            aaBacklogAppend(canon_hdr.origin_id, canon_frame, canon_len, canon_hdr.hlc);
            if (!is_local_ha_repl) {
                aaSendFrameToOutboundPeers(canon_frame, canon_len, canon_hdr.seen_mask,
                                           canon_hdr.origin_id, canon_hdr.origin_offset,
                                           canon_hdr.hlc, hop_trail, hop_trail_len);
                aaFeedLocalHaReplicasFrame(canon_hdr.dbid, &canon_hdr, prev_hlc, val_hlc, sub_argv, sub_argc);
            }
        }
        if (server.aof_state == AOF_ON ||
            (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) {
            server.aof_buf = sdscatlen(server.aof_buf, canon_frame, canon_len);
        }
    }
    sdsfree(canon_frame);

done:
    if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) {
        addReply(c, shared.ok);
    }
}

/* ---------- Vector PSYNC_AA & Slot-Filtered FULLSYNC_AA ---------- */

static int aaParseOriginTripleArg(const char *s,
                                  uint16_t *out_orig,
                                  char out_replid[AA_REPLID_SIZE + 1],
                                  uint64_t *out_epoch,
                                  uint64_t *out_off) {
    const char *c1 = strchr(s, ':');
    if (!c1) return C_ERR;
    long long o = 0;
    if (!string2ll(s, (size_t)(c1 - s), &o) || o <= 0 || o > 65534) return C_ERR;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) {
        /* Legacy <origin>:<offset> form */
        if (!server.aa_allow_v1_compat) return C_ERR;
        uint64_t off = 0;
        if (aaParseU64(c1 + 1, strlen(c1 + 1), &off) != C_OK) return C_ERR;
        *out_orig = (uint16_t)o;
        aaCopyReplid(out_replid, NULL);
        *out_epoch = 0;
        *out_off = off;
        return C_OK;
    }
    const char *c3 = strchr(c2 + 1, ':');
    if (!c3) return C_ERR;
    if (!aaIsHex40(c1 + 1, (size_t)(c2 - (c1 + 1)))) return C_ERR;
    uint64_t ep = 0, off = 0;
    if (aaParseU64(c2 + 1, (size_t)(c3 - (c2 + 1)), &ep) != C_OK) return C_ERR;
    if (aaParseU64(c3 + 1, strlen(c3 + 1), &off) != C_OK) return C_ERR;
    *out_orig = (uint16_t)o;
    memcpy(out_replid, c1 + 1, AA_REPLID_SIZE);
    out_replid[AA_REPLID_SIZE] = '\0';
    *out_epoch = ep;
    *out_off = off;
    return C_OK;
}

static void aaSendFullSyncRdb(client *c, const uint8_t *slot_filter_bmp, const char *mode, uint64_t sync_gen) {
    if (server.aa_active_fullsyncs >= server.aa_max_concurrent_fullsyncs) {
        const char *busy = "-TRYAGAIN max concurrent FULLSYNC_AA reached\r\n";
        aaWritePeerProto(c, busy, strlen(busy));
        return;
    }
    c->flag.aa_outbound_peer = 1;
    server.aa_active_fullsyncs++;
    rio rdb;
    int error = 0;
    rioInitWithBuffer(&rdb, sdsempty());
    int save_res = rdbSaveRioWithSlotFilter(ALGO_NONE, REPLICA_REQ_NONE, RDB_VERSION_AA,
                                             &rdb, &error, RDBFLAGS_NONE, NULL, slot_filter_bmp);
    server.aa_active_fullsyncs--;
    if (save_res != C_OK) {
        sdsfree(rdb.io.buffer.ptr);
        freeClientAsync(c);
        return;
    }

    sds rdb_bytes = rdb.io.buffer.ptr;
    aaOriginBacklog *self_b = aaFindOriginBacklog((uint16_t)server.aa_origin_id);
    uint64_t self_end = self_b ? self_b->end_offset : 0;
    sds hdr = sdscatprintf(sdsempty(),
                           "+FULLRESYNC_AA %d %s %llu %llu %s 1 %d:%s:%llu:%llu SYNCGEN %llu\r\n$%zu\r\n",
                           server.aa_origin_id,
                           server.replid,
                           (unsigned long long)server.aa_failover_epoch,
                           (unsigned long long)self_end,
                           mode ? mode : "SYNC",
                           server.aa_origin_id,
                           server.replid,
                           (unsigned long long)server.aa_failover_epoch,
                           (unsigned long long)self_end,
                           (unsigned long long)sync_gen,
                           sdslen(rdb_bytes));

    aaWritePeerProto(c, hdr, sdslen(hdr));
    aaWritePeerProto(c, rdb_bytes, sdslen(rdb_bytes));

    sdsfree(hdr);
    sdsfree(rdb_bytes);

    if (listSearchKey(server.aa_outbound_peers, c) == NULL) {
        listAddNodeTail(server.aa_outbound_peers, c);
    }
}

static uint64_t aaBumpPendingSyncGen(aaKnownPeer *kp) {
    if (!kp || !kp->reintegration_fenced) return 0;
    if (kp->pending_sync_gen == UINT64_MAX || kp->sync_gen == UINT64_MAX) return 0;
    kp->pending_sync_gen = (kp->pending_sync_gen > kp->sync_gen)
                               ? (kp->pending_sync_gen + 1)
                               : (kp->sync_gen + 1);
    return kp->pending_sync_gen;
}

static void aaTriggerReverseForkPull(uint16_t peer_orig) {
    if (!server.aa_peer_links || peer_orig == 0) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        if (link->peer_origin_id == peer_orig) {
            link->force_fullsync = 1;
            aaLineageSetPeerForceFullsync(peer_orig, 1);
            return;
        }
    }
}

void fullsyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    if (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) {
        freeClientAsync(c);
        return;
    }

    uint8_t slot_bmp[AA_SLOT_BITMAP_BYTES];
    const uint8_t *filter_ptr = NULL;
    long long peer_orig = 0;
    uint64_t peer_epoch = 0;
    int arg_idx = 2;

    if (c->argc >= 2 && getLongLongFromObject(c->argv[1], &peer_orig) == C_OK && peer_orig > 0 && peer_orig <= 65534) {
        c->aa_peer_origin_id = (uint16_t)peer_orig;
    }
    if (c->argc >= 4 && aaIsHex40(objectGetVal(c->argv[2]), sdslen(objectGetVal(c->argv[2]))) &&
        aaParseU64(objectGetVal(c->argv[3]), sdslen(objectGetVal(c->argv[3])), &peer_epoch) == C_OK) {
        aaCopyReplid(c->aa_peer_replid, objectGetVal(c->argv[2]));
        c->aa_peer_epoch = peer_epoch;
        arg_idx = 4;
        if (peer_orig == server.aa_origin_id && peer_epoch > server.aa_failover_epoch) {
            server.aa_sim_fenced = 1;
            server.aa_zombie_fenced = 1;
            sds zerr = sdscatprintf(sdsempty(), "-AAFENCED_ZOMBIE %d %llu\r\n",
                                    server.aa_origin_id, (unsigned long long)peer_epoch);
            aaWritePeerProto(c, zerr, sdslen(zerr));
            sdsfree(zerr);
            c->flag.close_after_reply = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
            }
            return;
        }
    }
    if (arg_idx + 1 < c->argc && aaStrEq(c->argv[arg_idx], "SLOTS")) {
        sds rle = objectGetVal(c->argv[arg_idx + 1]);
        if (aaSlotBitmapDecodeRle(rle, sdslen(rle), slot_bmp) != C_OK) {
            addReplyError(c, "invalid SLOTS bitmap");
            return;
        }
        memcpy(c->aa_peer_slots, slot_bmp, AA_SLOT_BITMAP_BYTES);
        c->aa_peer_has_slots = 1;
        filter_ptr = slot_bmp;
    } else if (c->aa_peer_has_slots) {
        filter_ptr = c->aa_peer_slots;
    }

    uint64_t sync_gen = 0;
    if (c->aa_peer_origin_id > 0) {
        aaKnownPeer *kp = aaGetOrCreateKnownPeer(c->aa_peer_origin_id);
        if (c->aa_peer_hop_slot < 64 || c->aa_peer_hop_slot == AA_HOP_SLOT_OVERFLOW) {
            kp->hop_slot = c->aa_peer_hop_slot;
        }
        if (kp->reintegration_fenced) {
            sync_gen = aaBumpPendingSyncGen(kp);
            if (sync_gen == 0) {
                freeClientAsync(c);
                return;
            }
        }
        kp->last_ack_mstime = mstime();
    }
    c->flag.icr_peer = 1;
    c->flag.aa_outbound_peer = 1;
    c->flag.reply_off = 1;
    aaSendFullSyncRdb(c, filter_ptr, "SYNC", sync_gen);
}

void psyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    if (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) {
        freeClientAsync(c);
        return;
    }
    if (c->argc < 3) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    long long peer_orig = 0;
    if (getLongLongFromObjectOrReply(c, c->argv[1], &peer_orig, NULL) != C_OK) return;
    if (peer_orig <= 0 || peer_orig > 65534) {
        addReplyError(c, "invalid peer origin_id");
        return;
    }

    int count_idx = 2;
    uint64_t peer_epoch = 0;
    if (c->argc >= 5 && aaIsHex40(objectGetVal(c->argv[2]), sdslen(objectGetVal(c->argv[2]))) &&
        aaParseU64(objectGetVal(c->argv[3]), sdslen(objectGetVal(c->argv[3])), &peer_epoch) == C_OK) {
        aaCopyReplid(c->aa_peer_replid, objectGetVal(c->argv[2]));
        c->aa_peer_epoch = peer_epoch;
        count_idx = 4;
        if (peer_orig == server.aa_origin_id && peer_epoch > server.aa_failover_epoch) {
            server.aa_sim_fenced = 1;
            server.aa_zombie_fenced = 1;
            sds zerr = sdscatprintf(sdsempty(), "-AAFENCED_ZOMBIE %d %llu\r\n",
                                    server.aa_origin_id, (unsigned long long)peer_epoch);
            aaWritePeerProto(c, zerr, sdslen(zerr));
            sdsfree(zerr);
            c->flag.close_after_reply = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
            }
            return;
        }
    }

    c->flag.icr_peer = 1;
    c->flag.aa_outbound_peer = 1;
    c->flag.reply_off = 1;
    c->aa_peer_origin_id = (uint16_t)peer_orig;

    aaKnownPeer *kp = aaGetOrCreateKnownPeer((uint16_t)peer_orig);
    if (c->aa_peer_hop_slot < 64 || c->aa_peer_hop_slot == AA_HOP_SLOT_OVERFLOW) {
        kp->hop_slot = c->aa_peer_hop_slot;
    }

    if (!strcasecmp(objectGetVal(c->argv[count_idx]), "?")) {
        uint64_t sync_gen = 0;
        if (kp->reintegration_fenced) {
            sync_gen = aaBumpPendingSyncGen(kp);
            if (sync_gen == 0) {
                freeClientAsync(c);
                return;
            }
        }
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c, c->aa_peer_has_slots ? c->aa_peer_slots : NULL, "SYNC", sync_gen);
        return;
    }

    if (kp->reintegration_fenced) {
        const char *fenced_msg = "-AAFENCED FULLSYNC_AA required\r\n";
        aaWritePeerProto(c, fenced_msg, strlen(fenced_msg));
        return;
    }

    long long n_pairs = 0;
    if (getLongLongFromObject(c->argv[count_idx], &n_pairs) != C_OK || n_pairs < 0 ||
        c->argc < count_idx + 1 + n_pairs) {
        aaSendFullSyncRdb(c, c->aa_peer_has_slots ? c->aa_peer_slots : NULL, "SYNC", 0);
        return;
    }

    aaOriginBacklog *self_b = aaFindOriginBacklog((uint16_t)server.aa_origin_id);
    uint64_t req_self_off = 0;
    uint64_t req_self_epoch = 0;
    uint64_t req_peer_off = 0;
    char req_self_replid[AA_REPLID_SIZE + 1] = {0};
    int found_self = 0;
    int need_fullsync = 0;
    const char *fs_mode = "SYNC";

    for (int i = 0; i < n_pairs; i++) {
        uint16_t o = 0;
        uint64_t ep = 0, off = 0;
        char r[AA_REPLID_SIZE + 1];
        if (aaParseOriginTripleArg(objectGetVal(c->argv[count_idx + 1 + i]), &o, r, &ep, &off) != C_OK) {
            need_fullsync = 1;
            break;
        }
        if (o == (uint16_t)server.aa_origin_id) {
            req_self_off = off;
            req_self_epoch = ep;
            memcpy(req_self_replid, r, sizeof(r));
            found_self = 1;
        } else {
            if (o == (uint16_t)peer_orig) req_peer_off = off;
            aaOriginBacklog *ob = aaFindOriginBacklog(o);
            if (ob != NULL) {
                if (off > ob->end_offset || off < ob->start_offset || !aaBacklogHasBoundary(ob, off)) {
                    need_fullsync = 1;
                } else if (r[0] && !aaBacklogMatchesLineage(ob, r, ep, off) &&
                           !(server.aa_allow_v1_compat && ep == 0)) {
                    need_fullsync = 1;
                    fs_mode = "FORK";
                    server.aa_fork_detected_total++;
                }
            }
        }
    }

    if (self_b != NULL) {
        if (!found_self || !aaBacklogHasBoundary(self_b, req_self_off)) {
            need_fullsync = 1;
        } else if (req_self_replid[0] &&
                   !aaBacklogMatchesLineage(self_b, req_self_replid, req_self_epoch, req_self_off) &&
                   !(server.aa_allow_v1_compat && req_self_epoch == 0)) {
            need_fullsync = 1;
            fs_mode = "FORK";
            server.aa_fork_detected_total++;
        }
    } else if (found_self && req_self_off > 0) {
        need_fullsync = 1;
    }

    if (need_fullsync) {
        if (!strcmp(fs_mode, "FORK")) aaTriggerReverseForkPull((uint16_t)peer_orig);
        uint64_t sync_gen = 0;
        if (kp->reintegration_fenced) {
            sync_gen = aaBumpPendingSyncGen(kp);
            if (sync_gen == 0) {
                freeClientAsync(c);
                return;
            }
        }
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c, c->aa_peer_has_slots ? c->aa_peer_slots : NULL, fs_mode, sync_gen);
        return;
    }

    kp->active_in_quorum = 1;
    kp->last_ack_mstime = mstime();
    sds reply = sdscatprintf(sdsempty(), "+CONTINUE_AA %d %s %llu 1 %d:%s:%llu:%llu\r\n",
                             server.aa_origin_id,
                             server.replid,
                             (unsigned long long)server.aa_failover_epoch,
                             server.aa_origin_id,
                             server.replid,
                             (unsigned long long)server.aa_failover_epoch,
                             (unsigned long long)req_self_off);
    aaWritePeerProto(c, reply, sdslen(reply));
    sdsfree(reply);

    /* Cap replay at durable_offset when fsync-gated. */
    if (self_b != NULL) {
        uint64_t replay_cap = self_b->end_offset;
        if (aaIsFsyncGated()) {
            aaOriginOffset *sv = aaFindVRepl((uint16_t)server.aa_origin_id);
            replay_cap = sv ? sv->durable_offset : 0;
        }
        sds chunk = aaBacklogReadRangeCapped(self_b, req_self_off, replay_cap);
        if (chunk) {
            if (server.aa_hop_slot == AA_HOP_SLOT_OVERFLOW) {
                size_t pos = 0, total = sdslen(chunk);
                while (pos < total) {
                    size_t flen = aaNextRespFrameLen(chunk + pos, total - pos);
                    if (flen == 0) break;
                    sds wire = NULL;
                    if (aaAppendHopTrailToFrame(chunk + pos, flen, NULL, 0,
                                                (uint16_t)server.aa_origin_id, &wire) == C_OK) {
                        aaWritePeerProto(c, wire, sdslen(wire));
                        sdsfree(wire);
                    }
                    pos += flen;
                }
            } else {
                aaWritePeerProto(c, chunk, sdslen(chunk));
            }
            sdsfree(chunk);
        }
    }

    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (b->origin_id == (uint16_t)server.aa_origin_id) continue;
            if (b->origin_id == (uint16_t)peer_orig) {
                /* Do not skip forked sibling streams whose active_replid differs from peer_replid. */
                if (!c->aa_peer_replid[0] || !strcmp(b->active_replid, c->aa_peer_replid)) continue;
                server.aa_fork_sibling_merged_total++;
                if (b->start_offset > req_peer_off) {
                    server.aa_fork_orphan_ring_evicted_total++;
                    serverLog(LL_WARNING, "AA: Forked orphan ring evicted for origin=%u replid=%s",
                              b->origin_id, b->active_replid);
                    continue;
                }
            }
            aaBacklogReplayOtherUnseen(b, c, kp->hop_slot);
        }
    }

    if (listSearchKey(server.aa_outbound_peers, c) == NULL) {
        listAddNodeTail(server.aa_outbound_peers, c);
    }
}

/* ---------- Outbound Pull Peer Connection State Machine ---------- */

static void aaPeerLinkResetConn(aaPeerLink *link) {
    if (link->icr_client) {
        client *ic = link->icr_client;
        ic->aa_peer_link = NULL;
        link->icr_client = NULL;
        freeClientAsync(ic);
    }
    if (link->conn) {
        connClose(link->conn);
        link->conn = NULL;
    }
    if (link->recv_buf) sdsclear(link->recv_buf);
    link->state = AA_PEER_STATE_NONE;
    link->rdb_expected = -1;
    link->rdb_read = 0;
    if (link->rdb_fd != -1) {
        close(link->rdb_fd);
        link->rdb_fd = -1;
    }
    if (link->rdb_tmpfile) {
        unlink(link->rdb_tmpfile);
        sdsfree(link->rdb_tmpfile);
        link->rdb_tmpfile = NULL;
    }
}

void aaPeerOnDisconnect(client *c) {
    if (!c) return;
    if (server.aa_outbound_peers) {
        listNode *ln = listSearchKey(server.aa_outbound_peers, c);
        if (ln) listDelNode(server.aa_outbound_peers, ln);
    }
    if (c->aa_peer_link) {
        aaPeerLink *link = c->aa_peer_link;
        link->icr_client = NULL;
        link->conn = NULL;
        link->state = AA_PEER_STATE_NONE;
    }
}

static void aaPromoteLinkToOnline(aaPeerLink *link) {
    connection *conn = link->conn;
    link->conn = NULL;
    client *icr_c = createClient(conn);
    icr_c->flag.icr_peer = 1;
    icr_c->flag.reply_off = 1;
    clientSetUser(icr_c, NULL, 1);
    icr_c->aa_peer_origin_id = link->peer_origin_id;
    icr_c->aa_peer_link = link;
    link->icr_client = icr_c;
    link->state = AA_PEER_STATE_ONLINE;
    link->auth_backoff_ms = 0;
    link->skew_backoff_ms = 0;
    link->next_connect_mstime = 0;
    aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), NULL);

    if (link->recv_buf && sdslen(link->recv_buf) > 0) {
        if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
        icr_c->querybuf = sdscatlen(icr_c->querybuf, link->recv_buf, sdslen(link->recv_buf));
        sdsclear(link->recv_buf);
        processInputBuffer(icr_c);
    }
}

static void aaSendPeerReplconf(aaPeerLink *link, connection *conn) {
    char o_str[32], h_str[32], e_str[32];
    int o_len = snprintf(o_str, sizeof(o_str), "%d", server.aa_origin_id);
    int h_len = snprintf(h_str, sizeof(h_str), "%d", server.aa_hop_slot);
    int e_len = snprintf(e_str, sizeof(e_str), "%llu", (unsigned long long)server.aa_failover_epoch);
    char r_str[AA_REPLID_SIZE + 1];
    aaCopyReplid(r_str, server.replid);
    sds req;
    if (link->has_filter_slots) {
        sds rle = aaSlotBitmapEncodeRle(link->filter_slots);
        req = sdscatprintf(sdsempty(),
                           "*13\r\n$8\r\nREPLCONF\r\n"
                           "$8\r\naa-proto\r\n$1\r\n2\r\n"
                           "$7\r\naa-peer\r\n$%d\r\n%s\r\n"
                           "$8\r\nhop-slot\r\n$%d\r\n%s\r\n"
                           "$6\r\nreplid\r\n$%d\r\n%s\r\n"
                           "$5\r\nepoch\r\n$%d\r\n%s\r\n"
                           "$8\r\naa-slots\r\n$%zu\r\n%s\r\n",
                           o_len, o_str, h_len, h_str,
                           AA_REPLID_SIZE, r_str, e_len, e_str,
                           sdslen(rle), rle);
        sdsfree(rle);
    } else {
        req = sdscatprintf(sdsempty(),
                           "*11\r\n$8\r\nREPLCONF\r\n"
                           "$8\r\naa-proto\r\n$1\r\n2\r\n"
                           "$7\r\naa-peer\r\n$%d\r\n%s\r\n"
                           "$8\r\nhop-slot\r\n$%d\r\n%s\r\n"
                           "$6\r\nreplid\r\n$%d\r\n%s\r\n"
                           "$5\r\nepoch\r\n$%d\r\n%s\r\n",
                           o_len, o_str, h_len, h_str,
                           AA_REPLID_SIZE, r_str, e_len, e_str);
    }
    connWrite(conn, req, sdslen(req));
    sdsfree(req);
    link->state = AA_PEER_STATE_WAIT_REPLCONF;
}

static void aaParseStreamStartHeader(aaPeerLink *link, const char *line_after_orig, int is_fullsync) {
    char *copy = zstrdup(line_after_orig);
    int argc = 0;
    sds *parts = sdssplitargs(copy, &argc);
    zfree(copy);
    if (!parts) return;
    int pair_start = 1;
    if (argc >= 4 && aaIsHex40(parts[0], sdslen(parts[0]))) {
        aaCopyReplid(link->remote_replid, parts[0]);
        uint64_t rep = 0;
        if (aaParseU64(parts[1], sdslen(parts[1]), &rep) == C_OK) link->remote_epoch = rep;
        pair_start = is_fullsync ? 5 : 3;
    }
    for (int i = pair_start; i < argc; i++) {
        if (is_fullsync && !strcasecmp(parts[i], "SYNCGEN") && i + 1 < argc) {
            uint64_t sg = 0;
            if (aaParseU64(parts[i + 1], sdslen(parts[i + 1]), &sg) == C_OK) {
                link->awaiting_sync_gen = sg;
            }
            i++;
            continue;
        }
        uint16_t o = 0;
        uint64_t ep = 0, off = 0;
        char r[AA_REPLID_SIZE + 1];
        if (aaParseOriginTripleArg(parts[i], &o, r, &ep, &off) == C_OK && o == link->peer_origin_id) {
            aaOriginOffset *v = aaGetOrCreateVRepl(o);
            if (is_fullsync || off > v->offset) {
                v->offset = off;
                aaCopyReplid(v->origin_replid, r);
                if (ep > v->epoch) v->epoch = ep;
                if (!aaIsFsyncGated()) v->durable_offset = off;
            }
        }
    }
    sdsfreesplitres(parts, argc);
}

static int aaCanPerformDestructiveRejoin(aaPeerLink *link) {
    aaKnownPeer *kp = link->peer_origin_id ? aaFindKnownPeer(link->peer_origin_id) : NULL;
    if (!link->force_fullsync && (!kp || !kp->reintegration_fenced)) return 1;
    if (server.aa_fenced_rejoin_policy != AA_REJOIN_DESTRUCTIVE) return 1;

    int total = 0, active = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        total++;
        if (p->active_in_quorum && !p->reintegration_fenced) active++;
    }
    if (total <= 1 || (kp && kp->active_in_quorum && active * 2 > total)) return 1;
    return 0;
}

static void aaPeerSyncHandler(connection *conn) {
    aaPeerLink *link = connGetPrivateData(conn);
    if (!link) return;

    if (connGetState(conn) == CONN_STATE_ERROR) {
        if (connIsTLS(conn)) server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), connIsTLS(conn) ? "tls-error" : "connect-error");
        aaPeerLinkResetConn(link);
        return;
    }

    if (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) {
        server.aa_fenced_drops_total++;
        aaPeerLinkResetConn(link);
        return;
    }

    if (link->state == AA_PEER_STATE_CONNECTING) {
        if (link->auth_pass && sdslen(link->auth_pass) > 0) {
            sds req;
            if (link->auth_user && sdslen(link->auth_user) > 0) {
                req = sdscatprintf(sdsempty(), "*3\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n$%zu\r\n%s\r\n",
                                   sdslen(link->auth_user), link->auth_user,
                                   sdslen(link->auth_pass), link->auth_pass);
            } else {
                req = sdscatprintf(sdsempty(), "*2\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n",
                                   sdslen(link->auth_pass), link->auth_pass);
            }
            int wres = connWrite(conn, req, sdslen(req));
            sdsfree(req);
            if (wres <= 0) {
                server.aa_peer_auth_failures_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "auth-write-failed");
                aaPeerLinkResetConn(link);
                return;
            }
            link->state = AA_PEER_STATE_WAIT_AUTH;
        } else {
            if (connWrite(conn, "*1\r\n$4\r\nPING\r\n", 14) <= 0) {
                aaPeerLinkResetConn(link);
                return;
            }
            link->state = AA_PEER_STATE_WAIT_PING;
        }
        connSetWriteHandler(conn, NULL);
        connSetReadHandler(conn, aaPeerSyncHandler);
        return;
    }

    char buf[16384];
    ssize_t nread = connRead(conn, buf, sizeof(buf));
    if (nread <= 0) {
        if (nread == -1 && connGetState(conn) == CONN_STATE_CONNECTED) return;
        if (connIsTLS(conn) && link->state != AA_PEER_STATE_ONLINE) {
            server.aa_peer_tls_failures_total++;
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "tls-handshake-failed");
        }
        aaPeerLinkResetConn(link);
        return;
    }
    if (!link->recv_buf) link->recv_buf = sdsempty();
    link->recv_buf = sdscatlen(link->recv_buf, buf, (size_t)nread);

    while (link->state != AA_PEER_STATE_ONLINE) {
        if (link->state == AA_PEER_STATE_RECV_RDB) {
            if (link->rdb_expected < 0) {
                char *crlf = strstr(link->recv_buf, "\r\n");
                if (!crlf) return;
                if (link->recv_buf[0] != '$') {
                    aaPeerLinkResetConn(link);
                    return;
                }
                long long rlen = 0;
                if (!string2ll(link->recv_buf + 1, (size_t)(crlf - (link->recv_buf + 1)), &rlen) || rlen < 0) {
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_expected = (off_t)rlen;
                link->rdb_read = 0;
                size_t consume = (size_t)(crlf - link->recv_buf) + 2;
                sdsrange(link->recv_buf, consume, -1);

                char path[256];
                snprintf(path, sizeof(path), "temp-aa-fullsync-%d-XXXXXX", (int)getpid());
                link->rdb_fd = mkstemp(path);
                if (link->rdb_fd < 0) {
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_tmpfile = sdsnew(path);
            }

            if (sdslen(link->recv_buf) > 0 && link->rdb_read < link->rdb_expected) {
                off_t rem = link->rdb_expected - link->rdb_read;
                size_t chunk = (off_t)sdslen(link->recv_buf) > rem ? (size_t)rem : sdslen(link->recv_buf);
                if (write(link->rdb_fd, link->recv_buf, chunk) != (ssize_t)chunk) {
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_read += (off_t)chunk;
                sdsrange(link->recv_buf, chunk, -1);
            }

            if (link->rdb_read < link->rdb_expected) return;

            /* Rejoin safety guard & optional pre-wipe quarantine dump before RDB load. */
            int rdb_flags = RDBFLAGS_AA_MERGE;
            if (link->force_fullsync && server.aa_fenced_rejoin_policy == AA_REJOIN_DESTRUCTIVE) {
                if (!aaCanPerformDestructiveRejoin(link)) {
                    serverLog(LL_WARNING, "AA: Destructive rejoin blocked by quorum/floor guard for peer origin=%u",
                              link->peer_origin_id);
                    aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "rejoin-quorum-blocked");
                    aaPeerLinkResetConn(link);
                    return;
                }
                if (server.aa_fenced_rejoin_dump_path && server.aa_fenced_rejoin_dump_path[0] != '\0') {
                    if (rdbSave(REPLICA_REQ_NONE, server.aa_fenced_rejoin_dump_path, NULL, RDBFLAGS_NONE) != C_OK) {
                        serverLog(LL_WARNING, "AA: Failed to write pre-wipe quarantine dump to %s; aborting destructive rejoin",
                                  server.aa_fenced_rejoin_dump_path);
                        aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "rejoin-dump-failed");
                        aaPeerLinkResetConn(link);
                        return;
                    }
                }
                rdb_flags |= RDBFLAGS_EMPTY_DATA;
            }

            lseek(link->rdb_fd, 0, SEEK_SET);
            FILE *fp = fdopen(link->rdb_fd, "r");
            if (!fp) {
                aaPeerLinkResetConn(link);
                return;
            }
            link->rdb_fd = -1;
            rio rdb;
            rioInitWithFile(&rdb, fp);
            int load_res = rdbLoadRio(&rdb, rdb_flags, NULL, link->rdb_tmpfile);
            fclose(fp);
            unlink(link->rdb_tmpfile);
            sdsfree(link->rdb_tmpfile);
            link->rdb_tmpfile = NULL;
            if (load_res != RDB_OK) {
                serverLog(LL_WARNING, "AA: FULLSYNC_AA RDB merge failed from peer origin=%u", link->peer_origin_id);
                aaPeerLinkResetConn(link);
                return;
            }
            link->has_synced_once = 1;
            link->force_fullsync = 0;
            if (link->peer_origin_id > 0) {
                aaKnownPeer *kp = aaGetOrCreateKnownPeer(link->peer_origin_id);
                /* Keep kp->reintegration_fenced and kp->force_fullsync_persisted until sync-gen ack. */
                kp->last_ack_mstime = mstime();
            }
            aaPromoteLinkToOnline(link);
            return;
        }

        char *crlf = strstr(link->recv_buf, "\r\n");
        if (!crlf) return;
        size_t line_len = (size_t)(crlf - link->recv_buf);
        sds line = sdsnewlen(link->recv_buf, line_len);
        sdsrange(link->recv_buf, line_len + 2, -1);

        if (link->state == AA_PEER_STATE_WAIT_PING) {
            if (line[0] != '+') {
                serverLog(LL_WARNING, "AA: Peer PING failed to %s:%d: %s", link->host, link->port, line);
                aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "ping-failed");
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaSendPeerReplconf(link, conn);
        } else if (link->state == AA_PEER_STATE_WAIT_AUTH) {
            if (line[0] != '+') {
                server.aa_peer_auth_failures_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "auth-failed");
                serverLog(LL_WARNING, "AA: Peer AUTH failed to %s:%d: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaSendPeerReplconf(link, conn);
        } else if (link->state == AA_PEER_STATE_WAIT_REPLCONF) {
            char o_str[32], e_str[32], r_str[AA_REPLID_SIZE + 1];
            int o_len = snprintf(o_str, sizeof(o_str), "%d", server.aa_origin_id);
            int e_len = snprintf(e_str, sizeof(e_str), "%llu", (unsigned long long)server.aa_failover_epoch);
            aaCopyReplid(r_str, server.replid);
            sds req;
            if (!link->has_synced_once || link->force_fullsync) {
                if (link->has_filter_slots) {
                    sds rle = aaSlotBitmapEncodeRle(link->filter_slots);
                    req = sdscatprintf(sdsempty(),
                                       "*6\r\n$11\r\nFULLSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$5\r\nSLOTS\r\n$%zu\r\n%s\r\n",
                                       o_len, o_str, AA_REPLID_SIZE, r_str, e_len, e_str, sdslen(rle), rle);
                    sdsfree(rle);
                } else {
                    req = sdscatprintf(sdsempty(),
                                       "*5\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$1\r\n?\r\n",
                                       o_len, o_str, AA_REPLID_SIZE, r_str, e_len, e_str);
                }
            } else {
                size_t cnt = server.aa_v_repl ? listLength(server.aa_v_repl) : 0;
                char c_str[32];
                int c_len = snprintf(c_str, sizeof(c_str), "%zu", cnt);
                req = sdscatprintf(sdsempty(),
                                   "*%zu\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                                   5 + cnt, o_len, o_str, AA_REPLID_SIZE, r_str, e_len, e_str, c_len, c_str);
                listIter li;
                listNode *ln;
                listRewind(server.aa_v_repl, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaOriginOffset *v = ln->value;
                    char vr[AA_REPLID_SIZE + 1];
                    aaCopyReplid(vr, v->origin_replid);
                    char pair[128];
                    int plen = snprintf(pair, sizeof(pair), "%u:%s:%llu:%llu",
                                        v->origin_id, vr, (unsigned long long)v->epoch,
                                        (unsigned long long)v->offset);
                    req = sdscatprintf(req, "$%d\r\n%s\r\n", plen, pair);
                }
            }
            connWrite(conn, req, sdslen(req));
            sdsfree(req);
            link->state = AA_PEER_STATE_WAIT_PSYNC;
        } else if (link->state == AA_PEER_STATE_WAIT_PSYNC) {
            if (!strncmp(line, "-AAFENCED", 9)) {
                link->force_fullsync = 1;
                if (link->peer_origin_id > 0) {
                    aaKnownPeer *kp = aaGetOrCreateKnownPeer(link->peer_origin_id);
                    kp->force_fullsync_persisted = 1;
                    aaLineageSetPeerForceFullsync(link->peer_origin_id, 1);
                }
                aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "+CONTINUE_AA ", 13)) {
                long long orig = 0;
                const char *rest = line + 13;
                const char *sp = strchr(rest, ' ');
                if (sp && string2ll(rest, (size_t)(sp - rest), &orig) && orig > 0) {
                    link->peer_origin_id = (uint16_t)orig;
                    aaParseStreamStartHeader(link, sp + 1, 0);
                }
                link->has_synced_once = 1;
                link->force_fullsync = 0;
                if (link->peer_origin_id > 0) {
                    aaKnownPeer *kp = aaGetOrCreateKnownPeer(link->peer_origin_id);
                    /* Do NOT clear reintegration_fenced here; wait for matching sync-gen ack. */
                    kp->last_ack_mstime = mstime();
                }
                sdsfree(line);
                aaPromoteLinkToOnline(link);
                return;
            } else if (!strncmp(line, "+FULLRESYNC_AA ", 15)) {
                long long orig = 0;
                const char *rest = line + 15;
                const char *sp = strchr(rest, ' ');
                if (sp && string2ll(rest, (size_t)(sp - rest), &orig) && orig > 0) {
                    link->peer_origin_id = (uint16_t)orig;
                    aaParseStreamStartHeader(link, sp + 1, 1);
                }
                link->state = AA_PEER_STATE_RECV_RDB;
                link->rdb_expected = -1;
            } else {
                aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
        }
        sdsfree(line);
    }
}

static void aaConnectPeerLink(aaPeerLink *link) {
    if (!link || link->state != AA_PEER_STATE_NONE || server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) return;
    link->last_connect_try = mstime();
    connection *conn = connCreate(connTypeOfReplication());
    if (!conn) return;
    connSetPrivateData(conn, link);
    link->conn = conn;
    link->state = AA_PEER_STATE_CONNECTING;
    if (connConnect(conn, link->host, link->port, server.bind_source_addr, 0, aaPeerSyncHandler) == C_ERR) {
        if (connIsTLS(conn)) server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeer(link->peer_origin_id), "connect-failed");
        aaPeerLinkResetConn(link);
    }
}

sds aaFormatVReplString(int durable_only) {
    sds out = sdsempty();
    if (!server.aa_v_repl) return out;
    listIter li;
    listNode *ln;
    int first = 1;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        uint64_t off = durable_only ? v->durable_offset : v->offset;
        out = sdscatprintf(out, "%s%u=%llu", first ? "" : ",", v->origin_id, (unsigned long long)off);
        first = 0;
    }
    return out;
}

sds aaFormatVRepl2String(int durable_only) {
    UNUSED(durable_only);
    sds out = sdsempty();
    if (!server.aa_v_repl) return out;
    listIter li;
    listNode *ln;
    int first = 1;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        char r[AA_REPLID_SIZE + 1];
        aaCopyReplid(r, v->origin_replid);
        out = sdscatprintf(out, "%s%u=%s:%llu:%llu:%llu",
                           first ? "" : ",",
                           v->origin_id,
                           r,
                           (unsigned long long)v->epoch,
                           (unsigned long long)v->offset,
                           (unsigned long long)v->durable_offset);
        first = 0;
    }
    return out;
}

void aaParseVReplHeaderField(const char *val, size_t len) {
    if (!val || len == 0) return;
    sds copy = sdsnewlen(val, len);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        char *eq = strchr(parts[i], '=');
        if (!eq) continue;
        long long o = 0, off = 0;
        if (string2ll(parts[i], (size_t)(eq - parts[i]), &o) && o > 0 && o <= 65534 &&
            string2ll(eq + 1, strlen(eq + 1), &off) && off >= 0) {
            aaSetVReplDurable((uint16_t)o, (uint64_t)off);
        }
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

void aaApplyAofLineageHeader(const char *vrepl, size_t vrepl_len, const char *vrepl2, size_t vrepl2_len) {
    if (vrepl && vrepl_len > 0) {
        aaParseVReplHeaderField(vrepl, vrepl_len);
    }
    if (!vrepl2 || vrepl2_len == 0) return;
    sds copy = sdsnewlen(vrepl2, vrepl2_len);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        char *eq = strchr(parts[i], '=');
        if (!eq) continue;
        long long o = 0;
        if (!string2ll(parts[i], (size_t)(eq - parts[i]), &o) || o <= 0 || o > 65534) continue;
        char *c1 = strchr(eq + 1, ':');
        char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if (!c1 || !c2) continue;
        size_t rlen = (size_t)(c1 - (eq + 1));
        if (!aaIsHex40(eq + 1, rlen)) continue;
        uint64_t ep = 0, app_off = 0, dur_off = 0;
        if (aaParseU64(c1 + 1, (size_t)(c2 - (c1 + 1)), &ep) != C_OK) continue;
        char *c3 = strchr(c2 + 1, ':');
        if (!c3) continue;
        if (aaParseU64(c2 + 1, (size_t)(c3 - (c2 + 1)), &app_off) != C_OK) continue;
        if (aaParseU64(c3 + 1, strlen(c3 + 1), &dur_off) != C_OK) continue;

        aaOriginOffset *v = aaGetOrCreateVRepl((uint16_t)o);
        if (ep > v->epoch) {
            v->epoch = ep;
            memcpy(v->origin_replid, eq + 1, AA_REPLID_SIZE);
            v->origin_replid[AA_REPLID_SIZE] = '\0';
        }
        if (app_off > v->offset) v->offset = app_off;
        if (dur_off > v->durable_offset) v->durable_offset = dur_off;
        if (o == server.aa_origin_id && ep > server.aa_aof_hdr_max_epoch) {
            server.aa_aof_hdr_max_epoch = ep;
        }
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

static void aaSendPeriodicAcks(void) {
    if (!server.aa_enabled || server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss || !server.aa_peer_links) return;
    mstime_t now = mstime();
    long long ack_interval = 1000;
    if (server.aa_peer_eject_timeout_ms > 0 && server.aa_peer_eject_timeout_ms / 3 < ack_interval) {
        ack_interval = server.aa_peer_eject_timeout_ms / 3;
        if (ack_interval < 100) ack_interval = 100;
    }
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        if (link->state != AA_PEER_STATE_ONLINE || !link->icr_client ||
            link->icr_client->flag.close_asap || !link->icr_client->conn) continue;
        if (now - link->last_ack_sent < ack_interval) continue;

        int fsync_gated = aaIsFsyncGated();
        uint64_t ack_hlc = fsync_gated ? server.aa_durable_hlc_watermark : server.aa_applied_hlc_watermark;
        sds v_str = aaFormatVReplString(1);
        if (sdslen(v_str) == 0) {
            sdsfree(v_str);
            v_str = sdsnew("none");
        }
        char o_buf[32], h_buf[32], a_buf[32], e_buf[32], sg_buf[32], r_buf[AA_REPLID_SIZE + 1];
        int olen = snprintf(o_buf, sizeof(o_buf), "%d", server.aa_origin_id);
        int hlen = snprintf(h_buf, sizeof(h_buf), "%d", server.aa_hop_slot);
        int alen = snprintf(a_buf, sizeof(a_buf), "%llu", (unsigned long long)ack_hlc);
        int elen = snprintf(e_buf, sizeof(e_buf), "%llu", (unsigned long long)server.aa_failover_epoch);
        aaCopyReplid(r_buf, server.replid);
        sds msg;
        if (link->awaiting_sync_gen > 0) {
            int slen = snprintf(sg_buf, sizeof(sg_buf), "%llu", (unsigned long long)link->awaiting_sync_gen);
            msg = sdscatprintf(sdsempty(),
                               "*12\r\n$8\r\nREPLCONF\r\n$6\r\naa-ack\r\n"
                               "$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%zu\r\n%s\r\n"
                               "$6\r\nreplid\r\n$%d\r\n%s\r\n$5\r\nepoch\r\n$%d\r\n%s\r\n"
                               "$8\r\nsync-gen\r\n$%d\r\n%s\r\n",
                               olen, o_buf, hlen, h_buf, alen, a_buf, sdslen(v_str), v_str,
                               AA_REPLID_SIZE, r_buf, elen, e_buf, slen, sg_buf);
        } else {
            msg = sdscatprintf(sdsempty(),
                               "*10\r\n$8\r\nREPLCONF\r\n$6\r\naa-ack\r\n"
                               "$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%zu\r\n%s\r\n"
                               "$6\r\nreplid\r\n$%d\r\n%s\r\n$5\r\nepoch\r\n$%d\r\n%s\r\n",
                               olen, o_buf, hlen, h_buf, alen, a_buf, sdslen(v_str), v_str,
                               AA_REPLID_SIZE, r_buf, elen, e_buf);
        }
        aaWritePeerProto(link->icr_client, msg, sdslen(msg));
        link->last_ack_sent = now;
        sdsfree(msg);
        sdsfree(v_str);
    }
}

void aaCron(void) {
    if (!server.aa_enabled) return;
    mstime_t now = mstime();
    aaCheckSelfFenceQuorumLoss(now);
    aaCheckFencedClients();
    if (server.aa_sim_fenced || server.aa_zombie_fenced || server.aa_self_fenced_quorum_loss) return;
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (link->state == AA_PEER_STATE_NONE) {
                long long ready_at = (link->next_connect_mstime > 0)
                                         ? link->next_connect_mstime
                                         : (link->last_connect_try + 500);
                if (now >= ready_at) aaConnectPeerLink(link);
            }
        }
    }
    aaSendPeriodicAcks();
    aaTombstoneGcCycle();
}

/* ---------- Admin / Diagnostic Commands ---------- */

void aaCommand(client *c) {
    if (c->argc >= 2 && aaStrEq(c->argv[1], "info")) {
        size_t tombs = 0, ttl_metas = 0;
        serverDb *db;
        forEachCreatedDb(db) {
            if (db->tombstones) tombs += kvstoreSize(db->tombstones);
            if (db->ttl_meta) ttl_metas += kvstoreSize(db->ttl_meta);
        }
        sds vr = aaFormatVReplString(0);
        sds vrd = aaFormatVReplString(1);
        sds vr2 = aaFormatVRepl2String(0);
        sds info = sdscatprintf(sdsempty(),
                                "aa_enabled:%d\r\n"
                                "aa_proto_version:%d\r\n"
                                "aa_origin_id:%d\r\n"
                                "aa_origin_replid:%s\r\n"
                                "aa_origin_replid2:%s\r\n"
                                "aa_second_replid_offset:%llu\r\n"
                                "aa_failover_epoch:%llu\r\n"
                                "aa_prev_failover_epoch:%llu\r\n"
                                "aa_hop_slot:%d\r\n"
                                "aa_sim_fenced:%d\r\n"
                                "aa_self_fenced_quorum_loss:%d\r\n"
                                "last_hlc:%llu\r\n"
                                "local_borrowed_ms:%lld\r\n"
                                "borrow_stalls_total:%llu\r\n"
                                "skew_rejections_total:%llu\r\n"
                                "tombstone_count:%zu\r\n"
                                "tombstone_mem_bytes:%zu\r\n"
                                "ttl_meta_count:%zu\r\n"
                                "stable_horizon_hlc:%llu\r\n"
                                "applied_hlc_watermark:%llu\r\n"
                                "durable_hlc_watermark:%llu\r\n"
                                "lww_remote_won_total:%llu\r\n"
                                "lww_remote_lost_total:%llu\r\n"
                                "frames_sent_total:%llu\r\n"
                                "frames_recv_total:%llu\r\n"
                                "fenced_drops_total:%llu\r\n"
                                "fork_detected_total:%llu\r\n"
                                "fork_sibling_merged_total:%llu\r\n"
                                "fork_orphan_ring_evicted_total:%llu\r\n"
                                "aa_v1_downgrade_frames_total:%llu\r\n"
                                "aa_peer_auth_failures_total:%llu\r\n"
                                "aa_peer_tls_failures_total:%llu\r\n"
                                "aa_backlog_oversize_reset_total:%llu\r\n"
                                "aa_router_reroutes_total:%llu\r\n"
                                "unsafe_fallback_total:%llu\r\n"
                                "pfcount_suppressed_total:%llu\r\n"
                                "type_clash_total:%llu\r\n"
                                "outbound_hold_bytes:%zu\r\n"
                                "aa_backlog_total_bytes:%zu\r\n"
                                "v_repl:%s\r\n"
                                "v_repl_fsync:%s\r\n"
                                "v_repl2:%s\r\n",
                                server.aa_enabled,
                                server.aa_proto_version,
                                server.aa_origin_id,
                                server.replid,
                                server.aa_origin_replid2[0] ? server.aa_origin_replid2 : "-",
                                (unsigned long long)server.aa_second_replid_offset,
                                (unsigned long long)server.aa_failover_epoch,
                                (unsigned long long)server.aa_prev_failover_epoch,
                                server.aa_hop_slot,
                                server.aa_sim_fenced,
                                server.aa_self_fenced_quorum_loss,
                                (unsigned long long)server.aa_clock.last_hlc,
                                (long long)server.aa_clock.local_borrowed_ms,
                                (unsigned long long)server.aa_clock.borrow_stalls_total,
                                (unsigned long long)server.aa_clock.skew_rejections_total,
                                tombs,
                                atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed),
                                ttl_metas,
                                (unsigned long long)aaComputeStableHorizon(),
                                (unsigned long long)server.aa_applied_hlc_watermark,
                                (unsigned long long)server.aa_durable_hlc_watermark,
                                (unsigned long long)server.aa_lww_remote_won_total,
                                (unsigned long long)server.aa_lww_remote_lost_total,
                                (unsigned long long)server.aa_frames_sent_total,
                                (unsigned long long)server.aa_frames_recv_total,
                                (unsigned long long)server.aa_fenced_drops_total,
                                (unsigned long long)server.aa_fork_detected_total,
                                (unsigned long long)server.aa_fork_sibling_merged_total,
                                (unsigned long long)server.aa_fork_orphan_ring_evicted_total,
                                (unsigned long long)server.aa_v1_downgrade_frames_total,
                                (unsigned long long)server.aa_peer_auth_failures_total,
                                (unsigned long long)server.aa_peer_tls_failures_total,
                                (unsigned long long)server.aa_backlog_oversize_reset_total,
                                (unsigned long long)server.aa_router_reroutes_total,
                                (unsigned long long)server.aa_unsafe_fallback_total,
                                (unsigned long long)server.aa_pfcount_suppressed_total,
                                (unsigned long long)server.aa_type_clash_total,
                                server.aa_outbound_hold_bytes,
                                server.aa_backlog_total_bytes,
                                vr,
                                vrd,
                                vr2);
        addReplyBulkSds(c, info);
        sdsfree(vr);
        sdsfree(vrd);
        sdsfree(vr2);
        return;
    }

    if (c->argc >= 2 && aaStrEq(c->argv[1], "meta") && c->argc >= 3) {
        robj *o = dbFind(c->db, objectGetVal(c->argv[2]));
        if (!o) {
            uint64_t thlc = 0;
            uint16_t torig = 0;
            uint8_t tflags = 0;
            sds k = objectGetVal(c->argv[2]);
            if (aaTombstoneFind(c->db, k, sdslen(k), &thlc, &torig, &tflags)) {
                sds rep = sdscatprintf(sdsempty(), "tombstone hlc=%llu origin=%u flags=%u",
                                       (unsigned long long)thlc, torig, tflags);
                addReplyBulkSds(c, rep);
            } else {
                addReplyNull(c);
            }
            return;
        }
        aaKeyMeta *km = aaGetKeyMeta(o);
        if (!km) {
            addReplyBulkCString(c, "no-meta");
            return;
        }
        sds k = objectGetVal(c->argv[2]);
        uint64_t ttl_hlc = 0;
        uint16_t ttl_orig = 0;
        uint8_t persisted = 0;
        int has_ttl = aaTtlMetaFind(c->db, k, sdslen(k), &ttl_hlc, &ttl_orig, &persisted);
        sds rep = has_ttl
                      ? sdscatprintf(sdsempty(),
                                     "live hlc=%llu origin=%u flags=%u ttl_hlc=%llu ttl_origin=%u persisted=%u",
                                     (unsigned long long)km->hlc, km->origin_id, km->flags,
                                     (unsigned long long)ttl_hlc, ttl_orig, persisted)
                      : sdscatprintf(sdsempty(), "live hlc=%llu origin=%u flags=%u",
                                     (unsigned long long)km->hlc, km->origin_id, km->flags);
        addReplyBulkSds(c, rep);
        return;
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "peer")) {
        if (aaStrEq(c->argv[2], "add") && c->argc >= 5) {
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            long long orig = 0;
            sds auth_user = NULL;
            sds auth_pass = NULL;
            int idx = 5;
            if (idx < c->argc && !aaStrEq(c->argv[idx], "AUTH")) {
                if (getLongLongFromObjectOrReply(c, c->argv[idx], &orig, NULL) != C_OK) return;
                idx++;
            }
            if (idx < c->argc && aaStrEq(c->argv[idx], "AUTH")) {
                if (idx + 2 >= c->argc) {
                    addReplyErrorObject(c, shared.syntaxerr);
                    return;
                }
                auth_user = sdsdup(objectGetVal(c->argv[idx + 1]));
                auth_pass = sdsdup(objectGetVal(c->argv[idx + 2]));
                idx += 3;
            }
            if (idx != c->argc) {
                if (auth_user) sdsfree(auth_user);
                if (auth_pass) sdsfree(auth_pass);
                addReplyErrorObject(c, shared.syntaxerr);
                return;
            }

            aaPeerLink *link = zcalloc(sizeof(*link));
            link->host = sdsdup(objectGetVal(c->argv[3]));
            link->port = (int)port;
            link->peer_origin_id = (uint16_t)orig;
            link->auth_user = auth_user;
            link->auth_pass = auth_pass;
            link->rdb_fd = -1;
            listAddNodeTail(server.aa_peer_links, link);
            if (orig > 0) aaGetOrCreateKnownPeer((uint16_t)orig);
            aaConnectPeerLink(link);
            addReply(c, shared.ok);
            return;
        }
        if (aaStrEq(c->argv[2], "list")) {
            addReplyArrayLen(c, listLength(server.aa_peer_links));
            listIter li;
            listNode *ln;
            listRewind(server.aa_peer_links, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaPeerLink *link = ln->value;
                sds s = sdscatprintf(sdsempty(), "%s:%d origin=%u state=%d last_error=%s",
                                     link->host, link->port, link->peer_origin_id, (int)link->state,
                                     (link->last_error && sdslen(link->last_error)) ? link->last_error : "none");
                addReplyBulkSds(c, s);
            }
            return;
        }
        if (aaStrEq(c->argv[2], "del") && c->argc >= 5) {
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            listIter li;
            listNode *ln;
            listRewind(server.aa_peer_links, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaPeerLink *link = ln->value;
                if (!strcmp(link->host, objectGetVal(c->argv[3])) && link->port == (int)port) {
                    aaPeerLinkResetConn(link);
                    sdsfree(link->host);
                    sdsfree(link->recv_buf);
                    sdsfree(link->auth_user);
                    sdsfree(link->auth_pass);
                    sdsfree(link->last_error);
                    zfree(link);
                    listDelNode(server.aa_peer_links, ln);
                    addReply(c, shared.ok);
                    return;
                }
            }
            addReply(c, shared.czero);
            return;
        }
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "eject") && c->argc == 3) {
        long long orig = 0;
        if (getLongLongFromObjectOrReply(c, c->argv[2], &orig, NULL) != C_OK) return;
        aaKnownPeer *kp = aaFindKnownPeer((uint16_t)orig);
        if (kp) {
            int prev_active = kp->active_in_quorum;
            int prev_fenced = kp->reintegration_fenced;
            long long prev_eject = server.aa_last_eject_mstime;
            kp->active_in_quorum = 0;
            kp->reintegration_fenced = 1;
            server.aa_last_eject_mstime = mstime();
            if (aaLineageConfSaveAtomic() != C_OK) {
                kp->active_in_quorum = prev_active;
                kp->reintegration_fenced = prev_fenced;
                server.aa_last_eject_mstime = prev_eject;
                addReplyError(c, "failed to persist peer ejection to aa-lineage.conf");
                return;
            }
            addReply(c, shared.ok);
        } else {
            addReply(c, shared.czero);
        }
        return;
    }

    if (c->argc == 3 && aaStrEq(c->argv[1], "reset-lineage") && aaStrEq(c->argv[2], "force")) {
        server.aa_sim_fenced = 0;
        server.aa_zombie_fenced = 0;
        server.aa_self_fenced_quorum_loss = 0;
        server.aa_quorum_loss_since_mstime = 0;
        if (aaLineageConfSaveAtomic() != C_OK) {
            addReplyError(c, "failed to persist aa-lineage.conf");
            return;
        }
        addReply(c, shared.ok);
        return;
    }

    addReplyErrorObject(c, shared.syntaxerr);
}

void aaFetchMissingCommand(client *c) {
    if (!server.aa_enabled || c->argc < 2) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    robj *key = c->argv[1];
    sds ksds = objectGetVal(key);
    robj *val = dbFind(c->db, ksds);
    if (!val) {
        uint64_t thlc = 0;
        uint16_t torig = 0;
        if (aaTombstoneFind(c->db, ksds, sdslen(ksds), &thlc, &torig, NULL)) {
            addReplyErrorFormat(c, "-AATOMBSTONE %llu %u", (unsigned long long)thlc, torig);
        } else {
            addReplyNull(c);
        }
        return;
    }
    aaKeyMeta *km = aaGetKeyMeta(val);
    addReplyArrayLen(c, 3);
    addReplyBulkLongLong(c, km ? (long long)km->hlc : 0);
    addReplyBulkLongLong(c, km ? km->origin_id : 0);
    addReplyBulk(c, val);
}
