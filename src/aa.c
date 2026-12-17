#include "server.h"
#include "rdb.h"
#include "cluster.h"
#include <math.h>
#include <unistd.h>
#include <fcntl.h>

valkey_aa_hooks aa_hooks = {
    .on_command_gate = aaCommandGate,
    .on_local_mutation = NULL,
    .on_remote_apply = NULL,
    .on_fullsync_merge = NULL,
    .on_tombstone_apply = NULL,
};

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

/* ---------- Lifecycle & DB helpers ---------- */

void aaInitServer(void) {
    hlcInit(&server.aa_clock, mstime());
    if (server.aa_origin_id <= 0) server.aa_origin_id = 1;
    if (server.aa_hop_slot < 0 || server.aa_hop_slot >= 64) {
        server.aa_hop_slot = (server.aa_origin_id - 1) & 63;
    }
    server.aa_origin_backlogs = listCreate();
    server.aa_v_repl = listCreate();
    server.aa_known_peers = listCreate();
    server.aa_peer_links = listCreate();
    server.aa_outbound_peers = listCreate();
    atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
    server.aa_outbound_hold_buf = sdsempty();
    server.aa_applied_hlc_watermark = 0;
    server.aa_durable_hlc_watermark = 0;

    if (server.aa_enabled) {
        /* Slot 0 MUST register before Slot 1 (BgIteration) so aaKeyMeta stays at offset 0. */
        objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(aaKeyMeta));
    }
}

void aaInitDb(serverDb *db) {
    if (!server.aa_enabled) {
        db->tombstones = NULL;
        db->ttl_meta = NULL;
        db->aa_db_epoch = 0;
        db->aa_hlc_flush = 0;
        db->aa_flush_origin = 0;
        db->aa_slot_flush_hlc = NULL;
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
    db->aa_slot_flush_hlc = NULL;
}

void aaFreeDb(serverDb *db) {
    if (db->tombstones) kvstoreRelease(db->tombstones);
    if (db->ttl_meta) kvstoreRelease(db->ttl_meta);
    if (db->aa_slot_flush_hlc) zfree(db->aa_slot_flush_hlc);
    db->tombstones = NULL;
    db->ttl_meta = NULL;
    db->aa_slot_flush_hlc = NULL;
}

void aaResetDbState(serverDb *db, int clear_kvstores, int async) {
    if (!db) return;
    if (clear_kvstores && !async) {
        if (db->tombstones) kvstoreEmpty(db->tombstones, NULL);
        if (db->ttl_meta) kvstoreEmpty(db->ttl_meta, NULL);
    }
    if (db->aa_slot_flush_hlc) {
        memset(db->aa_slot_flush_hlc, 0, sizeof(uint64_t) * CLUSTER_SLOTS);
    }
}

/* ---------- Key Metadata & HLC ---------- */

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
    if (stalled) {
        usleep(1000);
        hlc = hlcTickLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, &stalled);
    }
    if (out_stalled) *out_stalled = stalled;
    return hlc;
}

uint64_t aaGetSlotFlushHlc(serverDb *db, int slot) {
    if (!db || !db->aa_slot_flush_hlc || slot < 0 || slot >= CLUSTER_SLOTS) return 0;
    return db->aa_slot_flush_hlc[slot];
}

void aaSetSlotFlushHlc(serverDb *db, int slot, uint64_t hlc) {
    if (!db || slot < 0 || slot >= CLUSTER_SLOTS) return;
    if (!db->aa_slot_flush_hlc) {
        db->aa_slot_flush_hlc = zcalloc(sizeof(uint64_t) * CLUSTER_SLOTS);
    }
    if (hlc > db->aa_slot_flush_hlc[slot]) db->aa_slot_flush_hlc[slot] = hlc;
}

uint64_t aaMaxFlushHlcForKey(serverDb *db, sds key) {
    if (!db) return 0;
    uint64_t max_hlc = db->aa_hlc_flush;
    if (server.cluster_enabled && db->aa_slot_flush_hlc && key) {
        int slot = (int)keyHashSlot(key, (int)sdslen(key));
        if (db->aa_slot_flush_hlc[slot] > max_hlc) max_hlc = db->aa_slot_flush_hlc[slot];
    }
    return max_hlc;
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

/* ---------- Per-Origin Backlogs & V_repl ---------- */

#define AA_ORIGIN_BACKLOG_CAP (4 * 1024 * 1024)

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

aaOriginBacklog *aaGetOrCreateOriginBacklog(uint16_t origin_id) {
    aaOriginBacklog *b = aaFindOriginBacklog(origin_id);
    if (b) return b;
    b = zcalloc(sizeof(*b));
    b->origin_id = origin_id;
    b->cap = AA_ORIGIN_BACKLOG_CAP;
    b->buf = zmalloc(b->cap);
    b->bound_cap = 16384;
    b->bounds = zcalloc(b->bound_cap * sizeof(uint64_t));
    listAddNodeTail(server.aa_origin_backlogs, b);
    return b;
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
    if (len > b->cap) {
        size_t new_cap = b->cap * 2;
        while (new_cap < len) new_cap *= 2;
        char *nbuf = zmalloc(new_cap);
        size_t avail = (size_t)(b->end_offset - b->start_offset);
        for (size_t i = 0; i < avail; i++) {
            uint64_t off = b->start_offset + i;
            nbuf[off % new_cap] = b->buf[off % b->cap];
        }
        zfree(b->buf);
        b->buf = nbuf;
        b->cap = new_cap;
    }

    /* Ring write */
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

static sds aaBacklogReadRange(aaOriginBacklog *b, uint64_t offset) {
    if (!b || !aaBacklogHasBoundary(b, offset) || offset >= b->end_offset) return NULL;
    size_t avail = (size_t)(b->end_offset - offset);
    sds out = sdsnewlen(NULL, avail);
    aaBacklogCopyBytes(b, offset, out, avail);
    return out;
}

static int aaExtractHdrFromRawFrame(const char *buf, size_t len, size_t *out_hdr_off, aaFrameHdr *out_hdr) {
    if (!buf || len < 16 || buf[0] != '*') return 0;
    const char *p = buf + 1;
    const char *end = buf + len;
    while (p < end && *p >= '0' && *p <= '9') p++;
    if (p + 2 > end || p[0] != '\r' || p[1] != '\n') return 0;
    p += 2;
    const char tag[] = "$7\r\nAAFRAME\r\n$24\r\n";
    size_t tlen = sizeof(tag) - 1;
    if ((size_t)(end - p) < tlen + sizeof(aaFrameHdr) + 2) return 0;
    if (strncasecmp(p, tag, tlen) != 0) return 0;
    p += tlen;
    if (p[sizeof(aaFrameHdr)] != '\r' || p[sizeof(aaFrameHdr) + 1] != '\n') return 0;
    size_t hdr_off = (size_t)(p - buf);
    if (out_hdr_off) *out_hdr_off = hdr_off;
    if (out_hdr) memcpy(out_hdr, p, sizeof(*out_hdr));
    return 1;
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
        aaFrameHdr hdr;
        int skip = 0;
        if (aaExtractHdrFromRawFrame(raw, flen, NULL, &hdr)) {
            if (peer_hop < 64 && (hdr.seen_mask & (1ULL << peer_hop)) != 0) skip = 1;
        }
        if (!skip) aaWritePeerProto(c, raw, flen);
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
    listAddNodeTail(server.aa_v_repl, v);
    return v;
}

static inline size_t aaSeenHlcHash(uint64_t hlc, size_t cap) {
    uint64_t x = hlc;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    x ^= (x >> 31);
    return (size_t)(x & (cap - 1));
}

static int aaSeenHlcContains(const aaOriginOffset *v, uint64_t hlc) {
    if (!v || !v->seen_hlcs || v->seen_cap == 0 || hlc == 0) return 0;
    size_t idx = aaSeenHlcHash(hlc, v->seen_cap);
    for (size_t step = 0; step < v->seen_cap; step++) {
        uint64_t cur = v->seen_hlcs[idx];
        if (cur == 0) return 0;
        if (cur == hlc) return 1;
        idx = (idx + 1) & (v->seen_cap - 1);
    }
    return 0;
}

static void aaSeenHlcInsert(aaOriginOffset *v, uint64_t hlc) {
    if (!v || hlc == 0) return;
    if (aaSeenHlcContains(v, hlc)) return;
    if (!v->seen_hlcs || (v->seen_count + 1) * 2 >= v->seen_cap) {
        size_t ncap = v->seen_cap ? v->seen_cap * 2 : 1024;
        uint64_t *ntab = zcalloc(ncap * sizeof(uint64_t));
        for (size_t i = 0; i < v->seen_cap; i++) {
            uint64_t k = v->seen_hlcs[i];
            if (k == 0) continue;
            size_t j = aaSeenHlcHash(k, ncap);
            while (ntab[j] != 0) j = (j + 1) & (ncap - 1);
            ntab[j] = k;
        }
        zfree(v->seen_hlcs);
        v->seen_hlcs = ntab;
        v->seen_cap = ncap;
    }
    size_t idx = aaSeenHlcHash(hlc, v->seen_cap);
    while (v->seen_hlcs[idx] != 0) idx = (idx + 1) & (v->seen_cap - 1);
    v->seen_hlcs[idx] = hlc;
    v->seen_count++;
}

static int aaHasSeenOriginHlc(uint16_t origin_id, uint64_t hlc) {
    return aaSeenHlcContains(aaFindVRepl(origin_id), hlc);
}

static void aaMarkSeenOriginHlc(uint16_t origin_id, uint64_t hlc) {
    if (hlc == 0) return;
    aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
    aaSeenHlcInsert(v, hlc);
}

static void aaAdvanceVReplEx(uint16_t origin_id, uint64_t delta_bytes, uint64_t hlc, int advance_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
    if (advance_offset) v->offset += delta_bytes;
    if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
    if (hlc > server.aa_applied_hlc_watermark) server.aa_applied_hlc_watermark = hlc;
    if (!server.aa_sim_fsync_hold && server.aof_state == AOF_OFF) {
        if (advance_offset) v->durable_offset = v->offset;
        if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
            server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
        }
    }
}

void aaAdvanceVRepl(uint16_t origin_id, uint64_t delta_bytes, uint64_t hlc) {
    aaAdvanceVReplEx(origin_id, delta_bytes, hlc, 1);
}

void aaSetVReplDurable(uint16_t origin_id, uint64_t durable_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
    if (durable_offset > v->offset) v->offset = durable_offset;
    if (durable_offset > v->durable_offset) v->durable_offset = durable_offset;
}

/* ---------- Quorum H_stable^Q & tau_eject ---------- */

static aaKnownPeer *aaFindKnownPeer(uint16_t origin_id) {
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

static aaKnownPeer *aaGetOrCreateKnownPeer(uint16_t origin_id) {
    aaKnownPeer *p = aaFindKnownPeer(origin_id);
    if (p) return p;
    p = zcalloc(sizeof(*p));
    p->origin_id = origin_id;
    p->hop_slot = 255;
    p->last_ack_mstime = mstime();
    p->active_in_quorum = 1;
    listAddNodeTail(server.aa_known_peers, p);
    return p;
}

void aaRegisterPeerMeta(uint16_t origin_id, uint8_t hop_slot) {
    if (origin_id == 0 || origin_id == (uint16_t)server.aa_origin_id) return;
    aaKnownPeer *kp = aaGetOrCreateKnownPeer(origin_id);
    if (hop_slot < 64) kp->hop_slot = hop_slot;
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

void aaRecordPeerAck(uint16_t origin_id, uint8_t hop_slot, uint64_t acked_hlc, const char *v_repl_str) {
    UNUSED(v_repl_str);
    if (origin_id == 0 || origin_id == (uint16_t)server.aa_origin_id) return;
    aaKnownPeer *p = aaGetOrCreateKnownPeer(origin_id);
    p->hop_slot = hop_slot;
    if (acked_hlc > p->last_acked_hlc) p->last_acked_hlc = acked_hlc;
    p->last_ack_mstime = mstime();
    if (!p->reintegration_fenced) p->active_in_quorum = 1;
}

static void aaTombstoneGcCycle(void) {
    if (!server.aa_enabled) return;
    mstime_t now = mstime();

    /* 1. Lease ejection on unreachable peers past tau_eject. */
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (p->active_in_quorum && !p->reintegration_fenced && server.aa_peer_eject_timeout_ms > 0 &&
            (now - p->last_ack_mstime) > server.aa_peer_eject_timeout_ms) {
            p->active_in_quorum = 0;
            p->reintegration_fenced = 1;
            serverLog(LL_WARNING, "AA: Ejected peer origin=%u after tau_eject=%lld ms (REINTEGRATION_FENCED)",
                      p->origin_id, server.aa_peer_eject_timeout_ms);
        }
    }

    /* Emergency watermark: eject lagging peer if tombstone RAM hits cap. */
    while (server.aa_max_tombstone_bytes > 0 &&
           atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) >= server.aa_max_tombstone_bytes) {
        aaKnownPeer *oldest = NULL;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!p->active_in_quorum || p->reintegration_fenced) continue;
            if (!oldest || p->last_acked_hlc < oldest->last_acked_hlc) oldest = p;
        }
        if (!oldest) break;
        oldest->active_in_quorum = 0;
        oldest->reintegration_fenced = 1;
        serverLog(LL_WARNING, "AA: Emergency tombstone cap hit; fenced lagging peer origin=%u", oldest->origin_id);
    }

    /* 2. Purge tombstones <= H_stable^Q across DBs (bounded per tick). */
    uint64_t horizon = aaComputeStableHorizon();
    if (horizon == 0) return;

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
        kvstoreIteratorRelease(it);
    }
    aaCrdtCronGc(horizon);
}

/* ---------- Frame Wire Builder & Outbound Durable Hold ---------- */

static sds aaCatBulkLen(sds frame, size_t len) {
    char aux[LONG_STR_SIZE + 3];
    aux[0] = '$';
    int n = ll2string(aux + 1, sizeof(aux) - 1, (long long)len);
    aux[n + 1] = '\r';
    aux[n + 2] = '\n';
    return sdscatlen(frame, aux, n + 3);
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
    aaFrameHdr hdr;
    hdr.ver = AA_FRAME_HDR_VERSION;
    hdr.op_type = op_type;
    hdr.origin_id = origin_id;
    hdr.dbid = dbid;
    hdr.flags = flags;
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;

    int extra_args = 0;
    if (flags & AA_FLAG_HAS_PREV_HLC) extra_args++;
    if (flags & AA_FLAG_HAS_VAL_HLC) extra_args++;

    int total_argc = 2 + extra_args + sub_argc;
    sds frame = sdsempty();
    frame = sdscatfmt(frame, "*%i\r\n$7\r\nAAFRAME\r\n$24\r\n", total_argc);
    frame = sdscatlen(frame, &hdr, sizeof(hdr));
    frame = sdscatlen(frame, "\r\n", 2);
    if (flags & AA_FLAG_HAS_PREV_HLC) {
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, &prev_hlc, sizeof(prev_hlc));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    if (flags & AA_FLAG_HAS_VAL_HLC) {
        frame = sdscatlen(frame, "$8\r\n", 4);
        frame = sdscatlen(frame, &val_hlc, sizeof(val_hlc));
        frame = sdscatlen(frame, "\r\n", 2);
    }
    for (int i = 0; i < sub_argc; i++) {
        frame = aaCatBulkObj(frame, sub_argv[i]);
    }
    return frame;
}

void aaWritePeerProto(client *c, const char *buf, size_t len) {
    if (!c || c->flag.close_asap || !c->conn) return;
    uint64_t old_push = c->flag.pushing;
    c->flag.pushing = 1;
    addReplyProto(c, buf, len);
    c->flag.pushing = old_push;
}

static void aaSendSingleFrameToPeers(const char *frame, size_t len, uint64_t hdr_seen_mask) {
    if (!server.aa_outbound_peers || listLength(server.aa_outbound_peers) == 0) return;

    aaFrameHdr hdr;
    size_t hdr_off = 0;
    int has_hdr = aaExtractHdrFromRawFrame(frame, len, &hdr_off, &hdr);
    uint64_t base_mask = has_hdr ? hdr.seen_mask : hdr_seen_mask;
    uint16_t msg_origin = has_hdr ? hdr.origin_id : 0;

    /* Stamp every recipient peer's hop_slot bit onto the wire frame so mesh peers never echo loops */
    uint64_t wire_mask = base_mask;
    int any_peer = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap) continue;
        if (msg_origin != 0 && peer->aa_peer_origin_id == msg_origin) continue;
        aaKnownPeer *kp = aaFindKnownPeer(peer->aa_peer_origin_id);
        if (kp && kp->hop_slot < 64 && (base_mask & (1ULL << kp->hop_slot)) != 0) continue;
        any_peer = 1;
        if (kp && kp->hop_slot < 64) wire_mask |= (1ULL << kp->hop_slot);
    }
    if (!any_peer) return;

    char stack_buf[512];
    char *heap_buf = NULL;
    char *copy = (len <= sizeof(stack_buf)) ? stack_buf : (heap_buf = zmalloc(len));
    memcpy(copy, frame, len);

    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap) continue;
        if (msg_origin != 0 && peer->aa_peer_origin_id == msg_origin) continue;
        aaKnownPeer *kp = aaFindKnownPeer(peer->aa_peer_origin_id);
        if (kp && kp->hop_slot < 64 && (base_mask & (1ULL << kp->hop_slot)) != 0) continue;
        if (has_hdr) {
            /* Include all sibling recipients' bits so peers skip duplicate relays, EXCEPT the target's own hop bit. */
            uint64_t pmask = wire_mask;
            if (kp && kp->hop_slot < 64) pmask &= ~(1ULL << kp->hop_slot);
            hdr.seen_mask = pmask;
            memcpy(copy + hdr_off, &hdr, sizeof(hdr));
        }
        aaWritePeerProto(peer, copy, len);
        server.aa_frames_sent_total++;
    }
    if (heap_buf) zfree(heap_buf);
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

static void aaSendFrameToOutboundPeers(const char *frame, size_t len, uint64_t hdr_seen_mask) {
    if (server.aa_sim_fenced) {
        /* Fenced primary holds/drops outbound replication and fences ICR_PEER links. */
        aaCheckFencedClients();
        return;
    }
    if (server.aa_sim_fsync_hold || (server.aof_state != AOF_OFF && server.aof_fsync == AOF_FSYNC_ALWAYS)) {
        /* Hold outbound aaFeedPeers() flush until durable local AOF fsync completes. */
        server.aa_outbound_hold_buf = sdscatlen(server.aa_outbound_hold_buf, frame, len);
        return;
    }
    aaSendSingleFrameToPeers(frame, len, hdr_seen_mask);
}

void aaOnDurableCommit(void) {
    if (!server.aa_enabled) return;
    if (server.aa_sim_fsync_hold) return;

    /* Advance durable V_repl^fsync watermarks */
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

    /* Flush held outbound AAFRAME buffer once local fsync commits and primary is not fenced */
    if (sdslen(server.aa_outbound_hold_buf) > 0 && !server.aa_sim_fenced) {
        size_t total = sdslen(server.aa_outbound_hold_buf);
        size_t pos = 0;
        while (pos < total) {
            size_t flen = aaNextRespFrameLen(server.aa_outbound_hold_buf + pos, total - pos);
            if (flen == 0) break;
            aaSendSingleFrameToPeers(server.aa_outbound_hold_buf + pos, flen, 0);
            pos += flen;
        }
        sdsclear(server.aa_outbound_hold_buf);
    }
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
    sds frame = aaBuildFrameResp(op_type, dbid, flags, hlc, origin_id, seen_mask, prev_hlc, val_hlc, sub_argv, sub_argc);

    aaBacklogAppend(origin_id, frame, sdslen(frame), hlc);
    if (origin_id == (uint16_t)server.aa_origin_id) {
        aaOriginOffset *v = aaGetOrCreateVRepl(origin_id);
        v->offset += sdslen(frame);
        if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
        if (!server.aa_sim_fsync_hold && server.aof_state == AOF_OFF) v->durable_offset = v->offset;
    }
    aaSendFrameToOutboundPeers(frame, sdslen(frame), seen_mask);

    /* Persist AAFRAME into local AOF so crash-reload restores exact (hlc, origin_id) & tombstones */
    if ((server.aof_state == AOF_ON ||
         (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) &&
        (!server.current_client || server.current_client->id != CLIENT_ID_AOF)) {
        server.aof_buf = sdscatlen(server.aof_buf, frame, sdslen(frame));
    }

    sdsfree(frame);
    return C_OK;
}

/* ---------- Fencing Check ---------- */

void aaCheckFencedClients(void) {
    if (!server.aa_enabled || !server.aa_sim_fenced) return;
    listIter li;
    listNode *ln;
    listRewind(server.clients, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *c = listNodeValue(ln);
        if (c->flag.close_asap) continue;
        if (c->flag.icr_peer || c->slot_migration_job != NULL) {
            server.aa_fenced_drops_total++;
            freeClientAsync(c);
        }
    }
    if (server.aa_peer_links) {
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (link->icr_client && !link->icr_client->flag.close_asap) {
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
        val_hlc = aaNextLocalHlc(NULL);
    }
    /* Deterministic expiry tombstone: do NOT mint fresh now_hlc if metadata existed,
     * and do NOT broadcast DEL over ICR_PEER! */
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
    uint64_t remote_hlc = (has_meta && meta->hlc) ? meta->hlc : aaNextLocalHlc(NULL);
    uint16_t remote_orig = (has_meta && meta->origin_id) ? meta->origin_id : 1;
    uint16_t remote_flags = has_meta ? meta->flags : 0;
    size_t key_len = sdslen(key);
    mstime_t now = mstime();

    /* Check DB/slot flush epoch */
    uint64_t flush_hlc = aaMaxFlushHlcForKey(db, key);
    if (flush_hlc != 0 && aaHlcCompare(remote_hlc, remote_orig, flush_hlc, db->aa_flush_origin) <= 0) {
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    /* Check local tombstone */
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

    /* Check existing live key and external CRDT full-sync merge */
    robj *cur = dbFind(db, key);
    aaKeyMeta *cur_meta = cur ? aaGetKeyMeta(cur) : NULL;
    int val_is_crdt = (val->type == OBJ_MODULE && (remote_flags & AA_KEY_FLAG_IS_CRDT));
    int cur_is_crdt = (cur && cur->type == OBJ_MODULE && cur_meta && (cur_meta->flags & AA_KEY_FLAG_IS_CRDT));

    /* If key already expired in RDB, convert deterministically into tombstone or reset CRDT fields */
    if (expiretime != -1 && expiretime < now) {
        uint64_t exp_hlc = (has_ttl_meta && ttl_meta->ttl_hlc > remote_hlc) ? ttl_meta->ttl_hlc : remote_hlc;
        if (cur_is_crdt && aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, key, key_len, exp_hlc, remote_orig);
        }
        if (cur != NULL && cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(exp_hlc, remote_orig, cur_meta->hlc, cur_meta->origin_id) <= 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        if (cur != NULL) {
            robj keyobj;
            initStaticStringObject(keyobj, key);
            dbSyncDelete(db, &keyobj);
            signalModifiedKey(NULL, db, &keyobj);
        }
        aaTombstoneRecord(db, key, key_len, exp_hlc, remote_orig, 0);
        aaTtlMetaDelete(db, key, key_len);
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    if ((val_is_crdt || cur_is_crdt) && aa_hooks.on_fullsync_merge) {
        aaKeyMeta eff_meta = {.hlc = remote_hlc, .origin_id = remote_orig, .flags = remote_flags};
        if (aa_hooks.on_fullsync_merge(db, key, key_len, val, &eff_meta, expiretime) == C_OK) {
            if (tomb_hlc != 0 && aa_hooks.on_tombstone_apply) {
                aa_hooks.on_tombstone_apply(db, key, key_len, tomb_hlc, tomb_orig);
            }
            if (has_ttl_meta && dbFind(db, key)) {
                aaTtlMetaSet(db, key, key_len, ttl_meta->ttl_hlc, ttl_meta->origin_id, ttl_meta->persisted);
            }
            server.aa_lww_remote_won_total++;
            decrRefCount(val);
            *valref = NULL;
            return 1;
        }
    }

    if (cur != NULL) {
        if (cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(remote_hlc, remote_orig, cur_meta->hlc, cur_meta->origin_id) <= 0) {
            if (cur_is_crdt && aa_hooks.on_tombstone_apply) {
                aa_hooks.on_tombstone_apply(db, key, key_len, remote_hlc, remote_orig);
                server.aa_type_clash_total++;
            }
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

int aaRdbSaveDbExtras(rio *rdb, serverDb *db, int rdbver) {
    UNUSED(rdbver);
    ssize_t written = 0, res = 0;

    if (db->aa_db_epoch > 0 || db->aa_hlc_flush > 0 || db->aa_slot_flush_hlc != NULL) {
        uint32_t slot_cnt = 0;
        if (db->aa_slot_flush_hlc) {
            for (int s = 0; s < CLUSTER_SLOTS; s++) {
                if (db->aa_slot_flush_hlc[s] > 0) slot_cnt++;
            }
        }
        if ((res = rdbSaveType(rdb, RDB_OPCODE_AA_DB_EPOCH)) < 0) return -1;
        written += res;
        if (rdbWriteRaw(rdb, &db->aa_db_epoch, sizeof(db->aa_db_epoch)) == -1) return -1;
        if (rdbWriteRaw(rdb, &db->aa_hlc_flush, sizeof(db->aa_hlc_flush)) == -1) return -1;
        if (rdbWriteRaw(rdb, &db->aa_flush_origin, sizeof(db->aa_flush_origin)) == -1) return -1;
        if (rdbWriteRaw(rdb, &slot_cnt, sizeof(slot_cnt)) == -1) return -1;
        written += sizeof(db->aa_db_epoch) + sizeof(db->aa_hlc_flush) + sizeof(db->aa_flush_origin) + sizeof(slot_cnt);
        if (slot_cnt > 0) {
            for (uint32_t s = 0; s < CLUSTER_SLOTS; s++) {
                if (db->aa_slot_flush_hlc[s] > 0) {
                    if (rdbWriteRaw(rdb, &s, sizeof(s)) == -1) return -1;
                    if (rdbWriteRaw(rdb, &db->aa_slot_flush_hlc[s], sizeof(uint64_t)) == -1) return -1;
                    written += sizeof(s) + sizeof(uint64_t);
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
            if (rdbWriteRaw(rdb, &t->delete_hlc, sizeof(t->delete_hlc)) == -1 ||
                rdbWriteRaw(rdb, &t->origin_id, sizeof(t->origin_id)) == -1 ||
                rdbWriteRaw(rdb, &t->flags, sizeof(t->flags)) == -1) {
                kvstoreIteratorRelease(it);
                return -1;
            }
            written += sizeof(t->delete_hlc) + sizeof(t->origin_id) + sizeof(t->flags);
        }
        kvstoreIteratorRelease(it);
    }
    return (int)written;
}

int aaRdbSaveReplVector(rio *rdb) {
    uint16_t local_orig = (uint16_t)server.aa_origin_id;
    uint32_t cnt = server.aa_v_repl ? (uint32_t)listLength(server.aa_v_repl) : 0;
    if (rdbSaveType(rdb, RDB_OPCODE_AA_REPL_VECTOR) == -1) return -1;
    if (rdbWriteRaw(rdb, &local_orig, sizeof(local_orig)) == -1) return -1;
    if (rdbWriteRaw(rdb, &cnt, sizeof(cnt)) == -1) return -1;
    if (server.aa_v_repl) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (rdbWriteRaw(rdb, &v->origin_id, sizeof(v->origin_id)) == -1) return -1;
            if (rdbWriteRaw(rdb, &v->offset, sizeof(v->offset)) == -1) return -1;
        }
    }
    return 1;
}

int aaRdbLoadTombstone(rio *rdb, serverDb *db, int rdbflags) {
    sds key = rdbGenericLoadStringObject(rdb, RDB_LOAD_SDS, NULL);
    if (!key) return C_ERR;
    uint64_t delete_hlc = 0;
    uint16_t origin_id = 0;
    uint8_t flags = 0;
    if (rioRead(rdb, &delete_hlc, sizeof(delete_hlc)) == 0 ||
        rioRead(rdb, &origin_id, sizeof(origin_id)) == 0 ||
        rioRead(rdb, &flags, sizeof(flags)) == 0) {
        sdsfree(key);
        return C_ERR;
    }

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

int aaRdbLoadDbEpoch(rio *rdb, serverDb *db, int rdbflags) {
    uint64_t epoch = 0, hlc_flush = 0;
    uint16_t flush_orig = 0;
    uint32_t slot_cnt = 0;
    if (rioRead(rdb, &epoch, sizeof(epoch)) == 0 ||
        rioRead(rdb, &hlc_flush, sizeof(hlc_flush)) == 0 ||
        rioRead(rdb, &flush_orig, sizeof(flush_orig)) == 0 ||
        rioRead(rdb, &slot_cnt, sizeof(slot_cnt)) == 0) {
        return C_ERR;
    }
    if (hlc_flush > db->aa_hlc_flush) {
        db->aa_hlc_flush = hlc_flush;
        db->aa_flush_origin = flush_orig;
        if (epoch > db->aa_db_epoch) db->aa_db_epoch = epoch;
        if (rdbflags & RDBFLAGS_AA_MERGE) {
            /* Purge local keys & tombstones superseded by newer remote flush epoch */
            kvstoreIterator *it = kvstoreIteratorInit(db->keys, HASHTABLE_ITER_SAFE);
            void *entry;
            while (kvstoreIteratorNext(it, &entry)) {
                robj *o = entry;
                aaKeyMeta *km = aaGetKeyMeta(o);
                if (!km || aaHlcCompare(km->hlc, km->origin_id, hlc_flush, flush_orig) <= 0) {
                    sds ksds = objectGetKey(o);
                    robj kobj;
                    initStaticStringObject(kobj, ksds);
                    dbSyncDelete(db, &kobj);
                }
            }
            kvstoreIteratorRelease(it);
        }
    }
    for (uint32_t i = 0; i < slot_cnt; i++) {
        uint32_t s = 0;
        uint64_t shlc = 0;
        if (rioRead(rdb, &s, sizeof(s)) == 0 || rioRead(rdb, &shlc, sizeof(shlc)) == 0) return C_ERR;
        aaSetSlotFlushHlc(db, (int)s, shlc);
    }
    return C_OK;
}

int aaRdbLoadReplVector(rio *rdb) {
    uint16_t peer_orig = 0;
    uint32_t cnt = 0;
    if (rioRead(rdb, &peer_orig, sizeof(peer_orig)) == 0 || rioRead(rdb, &cnt, sizeof(cnt)) == 0) return C_ERR;
    UNUSED(peer_orig);
    for (uint32_t i = 0; i < cnt; i++) {
        uint16_t orig = 0;
        uint64_t off = 0;
        if (rioRead(rdb, &orig, sizeof(orig)) == 0 || rioRead(rdb, &off, sizeof(off)) == 0) return C_ERR;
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
    if (aaGetSlotFlushHlc(db, hashslot) > 0) return 1;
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

/* ---------- Command Classification & Gating (L4) ---------- */

static int aaStrEq(const robj *o, const char *s) {
    return strcasecmp(objectGetVal(o), s) == 0;
}

aaCmdGateAction aaCommandGateCore(client *c, bool is_multi_queue, uint8_t *out_crdt_type_id) {
    UNUSED(is_multi_queue);
    if (out_crdt_type_id) *out_crdt_type_id = 0;
    if (!server.aa_enabled || !c || !c->cmd) return AA_GATE_PASS_LOCAL_NO_AA;
    if (c->flag.icr_peer || c->id == CLIENT_ID_AOF || c->slot_migration_job) return AA_GATE_PASS_LOCAL_NO_AA;

    /* PFCOUNT is flagged CMD_READONLY | CMD_MAY_REPLICATE; suppress AA propagation */
    if (c->cmd->proc == pfcountCommand) {
        server.aa_pfcount_suppressed_total++;
        return AA_GATE_PASS_LOCAL_NO_AA;
    }

    /* Read-only, pubsub, connection, transaction control, AA internal commands */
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

    /* Blind SET (without NX/XX/IFEQ/IFNE/GET) */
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

    /* Conditional NX/CAS/SWAPDB/RENAME commands always fail closed by default */
    if (c->cmd->proc == setnxCommand || c->cmd->proc == msetnxCommand || c->cmd->proc == swapdbCommand ||
        c->cmd->proc == renameCommand || c->cmd->proc == renamenxCommand) {
        if (server.aa_unsafe_nx_predicates && c->cmd->proc != swapdbCommand) {
            server.aa_unsafe_fallback_total++;
            return AA_GATE_ALLOW_OPTIN_LWW;
        }
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    /* Non-LWW RMW and collection commands without a registered CRDT handler fail closed. */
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
    if (c->flag.icr_peer || c->id == CLIENT_ID_AOF) return;
    if (dirty_delta <= 0 && c->cmd->proc != flushdbCommand && c->cmd->proc != flushallCommand) return;
    if (c->cmd->proc == pfcountCommand) return;
    if (c->cmd->proc == aaframeCommand || c->cmd->proc == psyncAACommand || c->cmd->proc == fullsyncAACommand ||
        c->cmd->proc == aaCommand || c->cmd->proc == aaFetchMissingCommand) return;
    if (!(c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE))) return;

    uint64_t hlc = aaNextLocalHlc(NULL);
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
            uint64_t khlc = aaNextLocalHlc(NULL);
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
            uint64_t khlc = aaNextLocalHlc(NULL);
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
            /* checkAlreadyExpired may have deleted it during EXPIRE */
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
            /* Promote PERSIST/extend <= 10 KiB to AA_FLAG_HAS_VAL_HLC carrying (val_hlc, ttl_hlc, val) */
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
        addReplyError(c, "ERR Active-Active is not enabled");
        return;
    }
    preventCommandPropagation(c);
    if (c->argc < 3 || sdslen(objectGetVal(c->argv[1])) != sizeof(aaFrameHdr)) {
        addReplyError(c, "ERR invalid AAFRAME header");
        return;
    }

    if (c->flag.icr_peer && server.aa_sim_fenced) {
        server.aa_fenced_drops_total++;
        freeClientAsync(c);
        return;
    }

    aaFrameHdr hdr;
    memcpy(&hdr, objectGetVal(c->argv[1]), sizeof(hdr));
    if (hdr.ver != AA_FRAME_HDR_VERSION) {
        addReplyError(c, "ERR unsupported AAFRAME version");
        return;
    }

    int idx = 2;
    uint64_t prev_hlc = 0, val_hlc = 0;
    if (hdr.flags & AA_FLAG_HAS_PREV_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "ERR invalid AAFRAME prev_hlc");
            return;
        }
        memcpy(&prev_hlc, objectGetVal(c->argv[idx]), sizeof(uint64_t));
        idx++;
    }
    if (hdr.flags & AA_FLAG_HAS_VAL_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "ERR invalid AAFRAME val_hlc");
            return;
        }
        memcpy(&val_hlc, objectGetVal(c->argv[idx]), sizeof(uint64_t));
        idx++;
    }
    if (idx >= c->argc) {
        if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "ERR missing AAFRAME payload");
        return;
    }

    robj **sub_argv = &c->argv[idx];
    int sub_argc = c->argc - idx;
    bool is_aof_replay = (c->id == CLIENT_ID_AOF);
    bool is_slot_migration = (c->slot_migration_job != NULL);

    if (!is_aof_replay && !is_slot_migration) {
        server.aa_frames_recv_total++;
        /* Layer 1: Origin check */
        if (hdr.origin_id == (uint16_t)server.aa_origin_id) goto done;
        /* Layer 2: 64-bit hop bitmask */
        if (server.aa_hop_slot >= 0 && server.aa_hop_slot < 64 &&
            (hdr.seen_mask & (1ULL << server.aa_hop_slot)) != 0) {
            goto done;
        }
        /* Layer 3: Skew clamp */
        if (hlcReceive(&server.aa_clock, hdr.hlc, mstime(), server.aa_max_clock_skew_ms, NULL) != C_OK) {
            server.aa_fenced_drops_total++;
            if (!c->flag.reply_off) addReplyError(c, "ERR AA clock skew exceeded");
            return;
        }
        /* Deduplicate (origin_id, hlc) before advancing v_repl or applying state */
        if (hdr.hlc != 0 && aaHasSeenOriginHlc(hdr.origin_id, hdr.hlc)) {
            goto done;
        }
        if (hdr.hlc != 0) aaMarkSeenOriginHlc(hdr.origin_id, hdr.hlc);

        size_t cmd_bytes = c->net_input_bytes_curr_cmd > 0 ? c->net_input_bytes_curr_cmd : c->qb_applied;
        if (c->flag.icr_peer && cmd_bytes > 0) {
            int direct_origin = (c->aa_peer_origin_id == hdr.origin_id);
            aaAdvanceVReplEx(hdr.origin_id, (uint64_t)cmd_bytes, hdr.hlc, direct_origin);
        }
    } else {
        /* AOF crash recovery & SYNCSLOTS bypass origin/seen_mask/skew drops */
        hlcReceive(&server.aa_clock, hdr.hlc, mstime(), -1, NULL);
        if (is_aof_replay) {
            if (hdr.hlc != 0) aaMarkSeenOriginHlc(hdr.origin_id, hdr.hlc);
            size_t cmd_bytes = c->net_input_bytes_curr_cmd > 0 ? c->net_input_bytes_curr_cmd : c->qb_applied;
            if (cmd_bytes > 0) {
                aaOriginOffset *v = aaGetOrCreateVRepl(hdr.origin_id);
                v->offset += (uint64_t)cmd_bytes;
                v->durable_offset = v->offset;
                if (hdr.hlc > v->last_applied_hlc) v->last_applied_hlc = hdr.hlc;
            }
        }
    }

    if (hdr.dbid >= server.dbnum) goto done;
    serverDb *db = createDatabaseIfNeeded(hdr.dbid);

    if (hdr.op_type == AA_OP_DB_EPOCH) {
        if (aaHlcCompare(hdr.hlc, hdr.origin_id, db->aa_hlc_flush, db->aa_flush_origin) > 0) {
            db->aa_hlc_flush = hdr.hlc;
            db->aa_flush_origin = hdr.origin_id;
            db->aa_db_epoch++;
            int is_all = (sub_argc >= 1 && aaStrEq(sub_argv[0], "flushall"));
            emptyData(is_all ? -1 : db->id, EMPTYDB_NO_FLAGS | EMPTYDB_NOFUNCTIONS, NULL);
            if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
            server.aa_lww_remote_won_total++;
        } else {
            server.aa_lww_remote_lost_total++;
        }
        goto relay_and_aof;
    }

    if (sub_argc < 2) goto done;
    robj *key = (hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) ? sub_argv[0] : sub_argv[1];
    sds ksds = objectGetVal(key);
    size_t klen = sdslen(ksds);

    /* Flush epoch check */
    uint64_t flush_hlc = aaMaxFlushHlcForKey(db, ksds);
    if (flush_hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, flush_hlc, db->aa_flush_origin) <= 0) {
        server.aa_lww_remote_lost_total++;
        goto done;
    }

    /* External CRDT module delta/state merge hook */
    if ((hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) && aa_hooks.on_remote_apply) {
        if (aa_hooks.on_remote_apply(c, &hdr, sub_argv, sub_argc, prev_hlc, val_hlc) == C_OK) {
            server.aa_lww_remote_won_total++;
            goto relay_and_aof;
        }
        goto done;
    }

    if (hdr.op_type == AA_OP_TOMBSTONE) {
        int crdt_reset = aa_hooks.on_tombstone_apply
                             ? aa_hooks.on_tombstone_apply(db, ksds, klen, hdr.hlc, hdr.origin_id)
                             : 0;
        robj *cur = dbFind(db, ksds);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (km && km->hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, km->hlc, km->origin_id) <= 0) {
                if (crdt_reset == 1) {
                    if (!is_aof_replay) aaCrdtPropagateLocalState(db, key, cur);
                    goto relay_and_aof;
                }
                server.aa_lww_remote_lost_total++;
                goto done;
            }
            dbSyncDelete(db, key);
            signalModifiedKey(NULL, db, key);
            notifyKeyspaceEvent(NOTIFY_GENERIC, "del", key, db->id);
        }
        aaTtlMetaDelete(db, ksds, klen);
        aaTombstoneRecord(db, ksds, klen, hdr.hlc, hdr.origin_id, 0);
        if (!is_aof_replay && sub_argc >= 2) {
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
            goto done;
        }
        uint64_t old_ttl_hlc = 0;
        uint16_t old_ttl_orig = 0;
        if (aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_orig, NULL) &&
            aaHlcCompare(hdr.hlc, hdr.origin_id, old_ttl_hlc, old_ttl_orig) <= 0) {
            server.aa_lww_remote_lost_total++;
            goto done;
        }
        robj *cur = dbFind(db, ksds);
        if (!cur) {
            server.aa_lww_remote_lost_total++;
            goto done;
        }
        aaKeyMeta *km = aaGetKeyMeta(cur);
        if (km && km->hlc != 0 && aaHlcCompare(hdr.hlc, hdr.origin_id, km->hlc, km->origin_id) <= 0) {
            server.aa_lww_remote_lost_total++;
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
        if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
        server.aa_lww_remote_won_total++;
    } else if (hdr.op_type == AA_OP_LWW_BLIND) {
        uint64_t eff_val_hlc = (hdr.flags & AA_FLAG_HAS_VAL_HLC) ? val_hlc : hdr.hlc;
        uint64_t eff_ttl_hlc = hdr.hlc;

        /* Tombstone comparison uses hdr.hlc so promoted PERSIST (ttl_hlc=190 > expire_tomb=100) revives,
         * while explicit client DEL (tomb=210 > 190) stays dead. */
        uint64_t tomb_hlc = 0;
        uint16_t tomb_orig = 0;
        if (aaTombstoneFind(db, ksds, klen, &tomb_hlc, &tomb_orig, NULL)) {
            if (aaHlcCompare(hdr.hlc, hdr.origin_id, tomb_hlc, tomb_orig) <= 0) {
                server.aa_lww_remote_lost_total++;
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
                        /* Newer value already exists locally; only apply TTL if eff_ttl_hlc > existing ttl_hlc */
                        uint64_t old_ttl_hlc = 0;
                        uint16_t old_ttl_orig = 0;
                        if (!aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_orig, NULL) ||
                            aaHlcCompare(eff_ttl_hlc, hdr.origin_id, old_ttl_hlc, old_ttl_orig) > 0) {
                            long long pxat = EXPIRY_NONE;
                            if (sub_argc >= 5 && aaStrEq(sub_argv[3], "pxat")) {
                                getLongLongFromObject(sub_argv[4], &pxat);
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
                    goto done;
                }
            }
        }

        if (cur && aaGetKeyMeta(cur) && (aaGetKeyMeta(cur)->flags & AA_KEY_FLAG_IS_CRDT)) {
            server.aa_type_clash_total++;
        }

        /* Winner! Apply SET (or RESTORE fallback) */
        aaTombstoneRemove(db, ksds, klen);
        long long pxat = EXPIRY_NONE;
        if (sub_argc >= 5 && aaStrEq(sub_argv[3], "pxat")) {
            getLongLongFromObject(sub_argv[4], &pxat);
        }

        /* ttl_meta guard: clear db->ttl_meta ONLY when remote.hlc > ttl_hlc */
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
            if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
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
                    if (!is_aof_replay) aaPropagateLocalOnly(db, sub_argv, sub_argc);
                    server.aa_lww_remote_won_total++;
                }
            }
        }
    }

relay_and_aof:
    if (!is_aof_replay) {
        uint64_t relay_mask = hdr.seen_mask;
        if (server.aa_hop_slot >= 0 && server.aa_hop_slot < 64) {
            relay_mask |= (1ULL << server.aa_hop_slot);
        }
        sds relay = aaBuildFrameResp(hdr.op_type, hdr.dbid, hdr.flags, hdr.hlc, hdr.origin_id,
                                     relay_mask, prev_hlc, val_hlc, sub_argv, sub_argc);
        if (!is_slot_migration) {
            aaBacklogAppend(hdr.origin_id, relay, sdslen(relay), hdr.hlc);
            aaSendFrameToOutboundPeers(relay, sdslen(relay), relay_mask);
        }
        if (server.aof_state == AOF_ON ||
            (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) {
            server.aof_buf = sdscatlen(server.aof_buf, relay, sdslen(relay));
        }
        sdsfree(relay);
    }

done:
    if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) {
        addReply(c, shared.ok);
    }
}

/* ---------- Vector PSYNC_AA & Non-Destructive FULLSYNC_AA ---------- */

static int aaParseOriginOffsetArg(const char *s, uint16_t *out_orig, uint64_t *out_off) {
    const char *colon = strchr(s, ':');
    if (!colon) return C_ERR;
    long long o = 0, off = 0;
    if (!string2ll(s, (size_t)(colon - s), &o) || o <= 0 || o > 65534) return C_ERR;
    if (!string2ll(colon + 1, strlen(colon + 1), &off) || off < 0) return C_ERR;
    *out_orig = (uint16_t)o;
    *out_off = (uint64_t)off;
    return C_OK;
}

static void aaSendFullSyncRdb(client *c) {
    rio rdb;
    int error = 0;
    rioInitWithBuffer(&rdb, sdsempty());
    if (rdbSaveRio(ALGO_NONE, REPLICA_REQ_NONE, RDB_VERSION_AA, &rdb, &error, RDBFLAGS_NONE, NULL) != C_OK) {
        sdsfree(rdb.io.buffer.ptr);
        freeClientAsync(c);
        return;
    }

    sds rdb_bytes = rdb.io.buffer.ptr;
    aaOriginBacklog *self_b = aaFindOriginBacklog((uint16_t)server.aa_origin_id);
    uint64_t self_end = self_b ? self_b->end_offset : 0;
    sds hdr = sdscatprintf(sdsempty(), "+FULLRESYNC_AA %d 1 %d:%llu\r\n$%zu\r\n",
                           server.aa_origin_id, server.aa_origin_id, (unsigned long long)self_end,
                           sdslen(rdb_bytes));

    aaWritePeerProto(c, hdr, sdslen(hdr));
    aaWritePeerProto(c, rdb_bytes, sdslen(rdb_bytes));

    sdsfree(hdr);
    sdsfree(rdb_bytes);

    if (listSearchKey(server.aa_outbound_peers, c) == NULL) {
        listAddNodeTail(server.aa_outbound_peers, c);
    }
}

void fullsyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "ERR Active-Active is not enabled");
        return;
    }
    if (server.aa_sim_fenced) {
        freeClientAsync(c);
        return;
    }
    long long peer_orig = 0;
    if (c->argc >= 2 && getLongLongFromObject(c->argv[1], &peer_orig) == C_OK && peer_orig > 0) {
        c->aa_peer_origin_id = (uint16_t)peer_orig;
        aaKnownPeer *kp = aaGetOrCreateKnownPeer((uint16_t)peer_orig);
        if (c->aa_peer_hop_slot < 64) kp->hop_slot = c->aa_peer_hop_slot;
        kp->reintegration_fenced = 0;
        kp->active_in_quorum = 1;
        kp->last_ack_mstime = mstime();
    }
    c->flag.icr_peer = 1;
    c->flag.reply_off = 1;
    aaSendFullSyncRdb(c);
}

void psyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "ERR Active-Active is not enabled");
        return;
    }
    if (server.aa_sim_fenced) {
        freeClientAsync(c);
        return;
    }
    if (c->argc < 3) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    long long peer_orig = 0;
    if (getLongLongFromObjectOrReply(c, c->argv[1], &peer_orig, NULL) != C_OK) return;

    c->flag.icr_peer = 1;
    c->flag.reply_off = 1;
    c->aa_peer_origin_id = (uint16_t)peer_orig;

    aaKnownPeer *kp = aaGetOrCreateKnownPeer((uint16_t)peer_orig);
    if (c->aa_peer_hop_slot < 64) kp->hop_slot = c->aa_peer_hop_slot;

    if (!strcasecmp(objectGetVal(c->argv[2]), "?")) {
        kp->reintegration_fenced = 0;
        kp->active_in_quorum = 1;
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c);
        return;
    }

    if (kp->reintegration_fenced) {
        const char *fenced_msg = "-AAFENCED FULLSYNC_AA required\r\n";
        aaWritePeerProto(c, fenced_msg, strlen(fenced_msg));
        return;
    }

    long long n_pairs = 0;
    if (getLongLongFromObject(c->argv[2], &n_pairs) != C_OK || n_pairs < 0 || c->argc < 3 + n_pairs) {
        aaSendFullSyncRdb(c);
        return;
    }

    /* Match ONLY this node's own authoritative origin backlog on an exact recorded frame boundary */
    aaOriginBacklog *self_b = aaFindOriginBacklog((uint16_t)server.aa_origin_id);
    uint64_t req_self_off = 0;
    int found_self = 0;
    for (int i = 0; i < n_pairs; i++) {
        uint16_t o = 0;
        uint64_t off = 0;
        if (aaParseOriginOffsetArg(objectGetVal(c->argv[3 + i]), &o, &off) == C_OK &&
            o == (uint16_t)server.aa_origin_id) {
            req_self_off = off;
            found_self = 1;
            break;
        }
    }

    int need_fullsync = 0;
    if (self_b != NULL) {
        if (!found_self || !aaBacklogHasBoundary(self_b, req_self_off)) need_fullsync = 1;
    } else if (found_self && req_self_off > 0) {
        need_fullsync = 1;
    }

    if (need_fullsync) {
        kp->reintegration_fenced = 0;
        kp->active_in_quorum = 1;
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c);
        return;
    }

    /* Partial resync accepted! */
    kp->active_in_quorum = 1;
    kp->last_ack_mstime = mstime();
    sds reply = sdscatprintf(sdsempty(), "+CONTINUE_AA %d 1 %d:%llu\r\n",
                             server.aa_origin_id, server.aa_origin_id, (unsigned long long)req_self_off);
    aaWritePeerProto(c, reply, sdslen(reply));
    sdsfree(reply);

    /* Replay missed AAFRAME chunks from own authoritative backlog + unseen relayed bridge frames */
    if (self_b != NULL) {
        sds chunk = aaBacklogReadRange(self_b, req_self_off);
        if (chunk) {
            aaWritePeerProto(c, chunk, sdslen(chunk));
            sdsfree(chunk);
        }
    }
    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (b->origin_id == (uint16_t)server.aa_origin_id || b->origin_id == (uint16_t)peer_orig) continue;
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
    link->conn = NULL; /* Ownership transfers to client */
    client *icr_c = createClient(conn);
    icr_c->flag.icr_peer = 1;
    icr_c->flag.reply_off = 1;
    clientSetUser(icr_c, NULL, 1);
    icr_c->aa_peer_origin_id = link->peer_origin_id;
    icr_c->aa_peer_link = link;
    link->icr_client = icr_c;
    link->state = AA_PEER_STATE_ONLINE;

    if (link->recv_buf && sdslen(link->recv_buf) > 0) {
        if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
        icr_c->querybuf = sdscatlen(icr_c->querybuf, link->recv_buf, sdslen(link->recv_buf));
        sdsclear(link->recv_buf);
        processInputBuffer(icr_c);
    }
}

static void aaSendPeerReplconf(aaPeerLink *link, connection *conn) {
    char o_str[32], h_str[32];
    int o_len = snprintf(o_str, sizeof(o_str), "%d", server.aa_origin_id);
    int h_len = snprintf(h_str, sizeof(h_str), "%d", server.aa_hop_slot);
    sds req = sdscatprintf(sdsempty(),
                           "*5\r\n$8\r\nREPLCONF\r\n$7\r\naa-peer\r\n$%d\r\n%s\r\n$8\r\nhop-slot\r\n$%d\r\n%s\r\n",
                           o_len, o_str, h_len, h_str);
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
    for (int i = 1; i < argc; i++) {
        uint16_t o = 0;
        uint64_t off = 0;
        if (aaParseOriginOffsetArg(parts[i], &o, &off) == C_OK && o == link->peer_origin_id) {
            aaOriginOffset *v = aaGetOrCreateVRepl(o);
            if (is_fullsync || off > v->offset) {
                v->offset = off;
                v->durable_offset = off;
            }
        }
    }
    sdsfreesplitres(parts, argc);
}

static void aaPeerSyncHandler(connection *conn) {
    aaPeerLink *link = connGetPrivateData(conn);
    if (!link) return;

    if (connGetState(conn) == CONN_STATE_ERROR) {
        aaPeerLinkResetConn(link);
        return;
    }

    if (server.aa_sim_fenced) {
        server.aa_fenced_drops_total++;
        aaPeerLinkResetConn(link);
        return;
    }

    if (link->state == AA_PEER_STATE_CONNECTING) {
        if (server.primary_auth) {
            sds req;
            if (server.primary_user) {
                req = sdscatprintf(sdsempty(), "*3\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n$%zu\r\n%s\r\n",
                                   strlen(server.primary_user), server.primary_user,
                                   sdslen(server.primary_auth), server.primary_auth);
            } else {
                req = sdscatprintf(sdsempty(), "*2\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n",
                                   sdslen(server.primary_auth), server.primary_auth);
            }
            int wres = connWrite(conn, req, sdslen(req));
            sdsfree(req);
            if (wres <= 0) {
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

    /* Read available bytes */
    char buf[16384];
    ssize_t nread = connRead(conn, buf, sizeof(buf));
    if (nread <= 0) {
        if (nread == -1 && connGetState(conn) == CONN_STATE_CONNECTED) return;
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

            /* Full RDB downloaded; perform non-destructive RDBFLAGS_AA_MERGE load */
            lseek(link->rdb_fd, 0, SEEK_SET);
            FILE *fp = fdopen(link->rdb_fd, "r");
            if (!fp) {
                aaPeerLinkResetConn(link);
                return;
            }
            link->rdb_fd = -1;
            rio rdb;
            rioInitWithFile(&rdb, fp);
            int load_res = rdbLoadRio(&rdb, RDBFLAGS_AA_MERGE, NULL, link->rdb_tmpfile);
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
                kp->active_in_quorum = 1;
                kp->reintegration_fenced = 0;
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
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaSendPeerReplconf(link, conn);
        } else if (link->state == AA_PEER_STATE_WAIT_AUTH) {
            if (line[0] != '+') {
                serverLog(LL_WARNING, "AA: Peer AUTH failed to %s:%d: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaSendPeerReplconf(link, conn);
        } else if (link->state == AA_PEER_STATE_WAIT_REPLCONF) {
            char o_str[32];
            int o_len = snprintf(o_str, sizeof(o_str), "%d", server.aa_origin_id);
            sds req;
            if (!link->has_synced_once || link->force_fullsync) {
                req = sdscatprintf(sdsempty(), "*3\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$1\r\n?\r\n", o_len, o_str);
            } else {
                size_t cnt = server.aa_v_repl ? listLength(server.aa_v_repl) : 0;
                char c_str[32];
                int c_len = snprintf(c_str, sizeof(c_str), "%zu", cnt);
                req = sdscatprintf(sdsempty(), "*%zu\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                                 3 + cnt, o_len, o_str, c_len, c_str);
                listIter li;
                listNode *ln;
                listRewind(server.aa_v_repl, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaOriginOffset *v = ln->value;
                    char pair[64];
                    int plen = snprintf(pair, sizeof(pair), "%u:%llu", v->origin_id, (unsigned long long)v->offset);
                    req = sdscatprintf(req, "$%d\r\n%s\r\n", plen, pair);
                }
            }
            connWrite(conn, req, sdslen(req));
            sdsfree(req);
            link->state = AA_PEER_STATE_WAIT_PSYNC;
        } else if (link->state == AA_PEER_STATE_WAIT_PSYNC) {
            if (!strncmp(line, "-AAFENCED", 9)) {
                link->force_fullsync = 1;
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
                    kp->active_in_quorum = 1;
                    kp->reintegration_fenced = 0;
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
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
        }
        sdsfree(line);
    }
}

static void aaConnectPeerLink(aaPeerLink *link) {
    if (!link || link->state != AA_PEER_STATE_NONE || server.aa_sim_fenced) return;
    link->last_connect_try = mstime();
    connection *conn = connCreate(connTypeOfReplication());
    if (!conn) return;
    connSetPrivateData(conn, link);
    link->conn = conn;
    link->state = AA_PEER_STATE_CONNECTING;
    if (connConnect(conn, link->host, link->port, server.bind_source_addr, 0, aaPeerSyncHandler) == C_ERR) {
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

void aaParseVReplHeaderField(const char *val, size_t len) {
    if (!val || len == 0) return;
    sds copy = sdsnewlen(val, len);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        char *eq = strchr(parts[i], '=');
        if (!eq) continue;
        long long o = 0, off = 0;
        if (string2ll(parts[i], (size_t)(eq - parts[i]), &o) && o > 0 &&
            string2ll(eq + 1, strlen(eq + 1), &off) && off >= 0) {
            aaSetVReplDurable((uint16_t)o, (uint64_t)off);
        }
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

static void aaSendPeriodicAcks(void) {
    if (!server.aa_enabled || server.aa_sim_fenced || !server.aa_peer_links) return;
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

        /* Gate AA-ACK on durable watermark when fsync hold/AOF commit gating is active */
        int fsync_gated = (server.aa_sim_fsync_hold || (server.aof_state != AOF_OFF && server.aof_fsync == AOF_FSYNC_ALWAYS));
        uint64_t ack_hlc = fsync_gated ? server.aa_durable_hlc_watermark : server.aa_applied_hlc_watermark;
        if (!fsync_gated && server.aa_clock.last_hlc > ack_hlc) ack_hlc = server.aa_clock.last_hlc;
        if (ack_hlc == 0) ack_hlc = server.aa_clock.last_hlc;
        sds v_str = aaFormatVReplString(1);
        if (sdslen(v_str) == 0) {
            sdsfree(v_str);
            v_str = sdsnew("none");
        }
        char o_buf[32], h_buf[32], a_buf[32];
        int olen = snprintf(o_buf, sizeof(o_buf), "%d", server.aa_origin_id);
        int hlen = snprintf(h_buf, sizeof(h_buf), "%d", server.aa_hop_slot);
        int alen = snprintf(a_buf, sizeof(a_buf), "%llu", (unsigned long long)ack_hlc);
        sds msg = sdscatprintf(sdsempty(),
                               "*6\r\n$8\r\nREPLCONF\r\n$6\r\naa-ack\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%zu\r\n%s\r\n",
                               olen, o_buf, hlen, h_buf, alen, a_buf, sdslen(v_str), v_str);
        aaWritePeerProto(link->icr_client, msg, sdslen(msg));
        link->last_ack_sent = now;
        sdsfree(msg);
        sdsfree(v_str);
    }
}

void aaCron(void) {
    if (!server.aa_enabled) return;
    aaCheckFencedClients();
    if (server.aa_sim_fenced) return;

    mstime_t now = mstime();
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (link->state == AA_PEER_STATE_NONE && (now - link->last_connect_try) >= 500) {
                aaConnectPeerLink(link);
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
        sds info = sdscatprintf(sdsempty(),
                                "aa_enabled:%d\r\n"
                                "aa_origin_id:%d\r\n"
                                "aa_hop_slot:%d\r\n"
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
                                "unsafe_fallback_total:%llu\r\n"
                                "pfcount_suppressed_total:%llu\r\n"
                                "type_clash_total:%llu\r\n"
                                "outbound_hold_bytes:%zu\r\n"
                                "v_repl:%s\r\n"
                                "v_repl_fsync:%s\r\n",
                                server.aa_enabled,
                                server.aa_origin_id,
                                server.aa_hop_slot,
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
                                (unsigned long long)server.aa_unsafe_fallback_total,
                                (unsigned long long)server.aa_pfcount_suppressed_total,
                                (unsigned long long)server.aa_type_clash_total,
                                server.aa_outbound_hold_buf ? sdslen(server.aa_outbound_hold_buf) : 0,
                                vr,
                                vrd);
        addReplyBulkSds(c, info);
        sdsfree(vr);
        sdsfree(vrd);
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
        sds rep = sdscatprintf(sdsempty(), "live hlc=%llu origin=%u flags=%u",
                               (unsigned long long)km->hlc, km->origin_id, km->flags);
        addReplyBulkSds(c, rep);
        return;
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "peer")) {
        if (aaStrEq(c->argv[2], "add") && c->argc >= 5) {
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            long long orig = 0;
            if (c->argc >= 6 && getLongLongFromObjectOrReply(c, c->argv[5], &orig, NULL) != C_OK) return;

            aaPeerLink *link = zcalloc(sizeof(*link));
            link->host = sdsdup(objectGetVal(c->argv[3]));
            link->port = (int)port;
            link->peer_origin_id = (uint16_t)orig;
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
                sds s = sdscatprintf(sdsempty(), "%s:%d origin=%u state=%d",
                                     link->host, link->port, link->peer_origin_id, (int)link->state);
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
            kp->active_in_quorum = 0;
            kp->reintegration_fenced = 1;
            addReply(c, shared.ok);
        } else {
            addReply(c, shared.czero);
        }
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
