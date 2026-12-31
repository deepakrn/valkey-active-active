#include "server.h"
#include "cluster.h"
#include "cluster_migrateslots.h"
#include "aa_lineage.h"
#include "rdb.h"
#include <stdlib.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define AA_PEER_MAX_CTRL_LINE_LEN (64U * 1024U)
#define AA_PEER_MAX_VECTOR_LINE_LEN (1024U * 1024U)

static void aaDedupAccountAdd(size_t bytes) {
    server.aa_dedup_mem = (bytes > SIZE_MAX - server.aa_dedup_mem)
                              ? SIZE_MAX
                              : (server.aa_dedup_mem + bytes);
}

static void aaDedupAccountSub(size_t bytes) {
    server.aa_dedup_mem = (server.aa_dedup_mem >= bytes)
                              ? (server.aa_dedup_mem - bytes)
                              : 0;
}

static void aaDedupFreeArrays(aaOriginOffset *v) {
    if (!v) return;
    if (v->seen_entries) {
        aaDedupAccountSub(zmalloc_size(v->seen_entries));
        zfree(v->seen_entries);
        v->seen_entries = NULL;
    }
    if (v->seen_idx) {
        aaDedupAccountSub(zmalloc_size(v->seen_idx));
        zfree(v->seen_idx);
        v->seen_idx = NULL;
    }
}

void aaSdsFreeSecure(sds s) {
    if (!s) return;
    volatile unsigned char *p = (volatile unsigned char *)s;
    size_t len = sdslen(s);
    for (size_t i = 0; i < len; i++) p[i] = 0;
    sdsfree(s);
}

static int aa_takeover_pending = 0;
static uint64_t aa_takeover_prev_epoch = 0;
static int aa_reset_in_progress = 0;
static int aa_peer_force_fullsync_dirty = 0;
static void aaFreeAllBacklogOverflow(aaOriginBacklog *b);

enum {
    AA_FS_KILL_NONE = 0,
    AA_FS_KILL_ASYNC = 1,
    AA_FS_KILL_SYNC = 2
};

static void aaFullSyncSenderDestroy(aaFullSyncSender *s, int kill_mode);
static int aaCanStartFullSync(client *c, const char **out_err);
static void aaSendFullSyncRdb(client *c, const uint8_t *slot_filter_bmp, const char *mode, uint64_t sync_gen);
static void aaTriggerReverseForkPull(const aaShardId *peer_uuid, uint16_t peer_deployment_id);
static int aaMakeTempPath(const char *prefix, char *out, size_t out_len);
static uint64_t aaBumpPendingSyncGen(aaKnownPeer *kp);
static int aaIsHex40(const char *s, size_t len);
static int aaIsAllZeroHex40(const char *s);
static void aaPurgeSupersededInSlot(serverDb *db, int slot, uint64_t flush_hlc, uint16_t flush_reg, int notify);

static pid_t *orphan_fullsync_pids = NULL;
static size_t orphan_fullsync_count = 0;
static size_t orphan_fullsync_cap = 0;
static uint64_t aa_fullsync_load_slices = 0;
static uint64_t aa_fullsync_load_keys = 0;
static uint64_t aa_fullsync_load_max_slice_us = 0;
static int aa_crdt_sweep_fold_incomplete = 0;
static uint64_t aa_crdt_sweep_incomplete_keys_accum = 0;

static void aaTrackOrphanFullSyncPid(pid_t pid) {
    if (pid <= 0) return;
    for (size_t i = 0; i < orphan_fullsync_count; i++) {
        if (orphan_fullsync_pids[i] == pid) return;
    }
    if (orphan_fullsync_count >= orphan_fullsync_cap) {
        size_t ncap = orphan_fullsync_cap ? orphan_fullsync_cap * 2 : 8;
        orphan_fullsync_pids = zrealloc(orphan_fullsync_pids, ncap * sizeof(pid_t));
        orphan_fullsync_cap = ncap;
    }
    orphan_fullsync_pids[orphan_fullsync_count++] = pid;
}

static int aaRemoveOrphanFullSyncPid(pid_t pid) {
    for (size_t i = 0; i < orphan_fullsync_count; i++) {
        if (orphan_fullsync_pids[i] == pid) {
            orphan_fullsync_pids[i] = orphan_fullsync_pids[--orphan_fullsync_count];
            return 1;
        }
    }
    return 0;
}

static void aaReapOrphanFullSyncPids(void) {
    size_t i = 0;
    while (i < orphan_fullsync_count) {
        int st = 0;
        pid_t r;
        while ((r = waitpid(orphan_fullsync_pids[i], &st, WNOHANG)) == -1 && errno == EINTR) {}
        if (r == orphan_fullsync_pids[i] || (r == -1 && errno == ECHILD)) {
            orphan_fullsync_pids[i] = orphan_fullsync_pids[--orphan_fullsync_count];
        } else {
            i++;
        }
    }
}

valkey_aa_hooks aa_hooks = {
    .on_command_gate = aaCommandGate,
    .on_local_mutation = NULL,
    .on_classify_delta = NULL,
    .has_capability = NULL,
    .on_remote_apply = NULL,
    .on_fullsync_merge = NULL,
    .on_tombstone_apply = NULL,
    .has_explicit_classify = NULL,
};

/* ---------- UUIDv4 & Unified Shard ID Helpers ---------- */

AA_STATIC_ASSERT(AA_REPLID_SIZE == CONFIG_RUN_ID_SIZE, "AA_REPLID_SIZE must match CONFIG_RUN_ID_SIZE");

static int aaHexNibbleLower(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    return -1;
}

void aaUuidGenerateV4(uint8_t out[AA_UUID_BYTES]) {
    getRandomBytes(out, AA_UUID_BYTES);
    out[6] = (uint8_t)((out[6] & 0x0FU) | 0x40U);
    out[8] = (uint8_t)((out[8] & 0x3FU) | 0x80U);
}

void aaUuidToStr(const uint8_t uuid[AA_UUID_BYTES], char out[AA_UUID_STR_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    static const uint8_t zero[AA_UUID_BYTES] = {0};
    const uint8_t *src = uuid ? uuid : zero;
    size_t pos = 0;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[pos++] = '-';
        out[pos++] = hex[(src[i] >> 4) & 0x0FU];
        out[pos++] = hex[src[i] & 0x0FU];
    }
    out[pos] = '\0';
}

int aaUuidFromStr(const char *s, size_t len, uint8_t out[AA_UUID_BYTES]) {
    if (!s || len != AA_UUID_STR_LEN) return C_ERR;
    uint8_t tmp[AA_UUID_BYTES];
    size_t bi = 0;
    for (size_t i = 0; i < AA_UUID_STR_LEN; ) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return C_ERR;
            i++;
            continue;
        }
        int hi = aaHexNibbleLower(s[i]);
        int lo = aaHexNibbleLower(s[i + 1]);
        if (hi < 0 || lo < 0 || bi >= AA_UUID_BYTES) return C_ERR;
        tmp[bi++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    if (bi != AA_UUID_BYTES || aaUuidIsZero(tmp)) return C_ERR;
    if (out) memcpy(out, tmp, AA_UUID_BYTES);
    return C_OK;
}

int aaUuidIsV4Str(const char *s, size_t len) {
    uint8_t tmp[AA_UUID_BYTES];
    if (aaUuidFromStr(s, len, tmp) != C_OK) return 0;
    return ((tmp[6] >> 4) == 4 && (tmp[8] >> 6) == 2);
}

uint64_t aaUuidHash64(const uint8_t uuid[AA_UUID_BYTES]) {
    if (!uuid) return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        h ^= (uint64_t)uuid[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

void aaShardIdToStr(const aaShardId *id, char out[AA_SHARD_ID_STR_MAX + 1]) {
    static const char hex[] = "0123456789abcdef";
    if (!out) return;
    if (!id || id->kind == AA_SHARD_ID_KIND_NONE) {
        out[0] = '\0';
        return;
    }
    if (id->kind == AA_SHARD_ID_UUID4) {
        aaUuidToStr(id->raw, out);
        return;
    }
    if (id->kind == AA_SHARD_ID_CLUSTER_HEX40) {
        size_t pos = 0;
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            out[pos++] = hex[(id->raw[i] >> 4) & 0x0FU];
            out[pos++] = hex[id->raw[i] & 0x0FU];
        }
        out[pos] = '\0';
        return;
    }
    out[0] = '\0';
}

int aaShardIdFromStr(const char *s, size_t len, aaShardId *out) {
    if (!s) return C_ERR;
    aaShardId tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (len == AA_UUID_STR_LEN) {
        if (aaUuidFromStr(s, len, tmp.raw) != C_OK) return C_ERR;
        tmp.kind = AA_SHARD_ID_UUID4;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    if (len == AA_CLUSTER_SHARD_HEX) {
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            int hi = aaHexNibbleLower(s[i * 2]);
            int lo = aaHexNibbleLower(s[i * 2 + 1]);
            if (hi < 0 || lo < 0) return C_ERR;
            tmp.raw[i] = (uint8_t)((hi << 4) | lo);
        }
        tmp.kind = AA_SHARD_ID_CLUSTER_HEX40;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    return C_ERR;
}

/* ---------- Cluster Epoch, Topology Fence & Shard Identity ---------- */

uint64_t aaCurrentEpoch(void) {
    return server.cluster_enabled ? clusterGetMyShardEpoch() : server.aa_failover_epoch;
}

int aaIsHardFenced(void) {
    return server.aa_zombie_write_fenced ||
           server.aa_zombie_fenced ||
           server.aa_debug_sim_fenced;
}

int aaIsNodeFenced(void) {
    return aaIsHardFenced() || server.aa_self_fenced_quorum_loss;
}

int aaIsTopologyFenced(void) {
    return server.aa_topology_fenced;
}

void aaSetTakeoverPending(int pending, uint64_t prev_epoch) {
    aa_takeover_pending = pending ? 1 : 0;
    aa_takeover_prev_epoch = pending ? prev_epoch : 0;
}

int aaIsTakeoverPending(void) {
    return aa_takeover_pending;
}

uint64_t aaGetTakeoverPrevEpoch(void) {
    return aa_takeover_prev_epoch;
}

void aaSetResetInProgress(int in_progress) {
    aa_reset_in_progress = in_progress ? 1 : 0;
}

int aaIsResetInProgress(void) {
    return aa_reset_in_progress;
}

void aaCheckClusterTopology(void) {
    if (!server.aa_enabled || !server.cluster_enabled || !server.cluster) return;
    clusterNode *me = getMyClusterNode();
    if (!me) return;
    char *my_sid = clusterNodeGetShardId(me);
    if (!my_sid) return;
    char p1[CLUSTER_NAMELEN + 1], p2[CLUSTER_NAMELEN + 1];
    int dup = clusterShardHasDuplicatePrimary(my_sid, 0, 1, p1, p2);
    if (dup && !server.aa_topology_fenced) {
        server.aa_topology_fenced = 1;
        server.aa_duplicate_shard_id_total++;
        serverLog(LL_WARNING,
                  "AA: Intra-deployment multi-primary detected for shard_id=%.40s (%s, %s); setting topology fence",
                  my_sid, p1, p2);
    } else if (!dup && server.aa_topology_fenced) {
        server.aa_topology_fenced = 0;
        serverLog(LL_NOTICE,
                  "AA: Intra-deployment multi-primary resolved for shard_id=%.40s; clearing topology fence",
                  my_sid);
    }
}

void aaMarkPeerForceFullsyncDirty(void) {
    aa_peer_force_fullsync_dirty = 1;
}

int aaOnConfigEpochBump(uint64_t old_epoch, uint64_t new_epoch) {
    if (!server.aa_enabled || old_epoch >= new_epoch) return C_OK;
    int prev_emitted = server.aa_emitted_at_epoch;
    uint64_t prev_last_emitted = server.aa_last_emitted_epoch;
    aaOriginBacklog *self_b = aaFindOriginBacklog(&server.aa_shard_id);
    uint64_t prev_b_epoch = self_b ? self_b->failover_epoch : 0;
    aaOriginOffset *self_v = aaFindVRepl(&server.aa_shard_id);
    uint64_t prev_v_epoch = self_v ? self_v->epoch : 0;

    int staged_rw = 0, rw_existed = 0;
    uint16_t rw_reg = (uint16_t)server.aa_deployment_id;
    uint64_t rw_tag = 0, rw_prev_hlc = 0, rw_prev_sweep_gen = 0;
    uint8_t rw_prev_self_owned = 0;

    if (server.aa_emitted_at_epoch && server.aa_last_emitted_epoch == old_epoch &&
        aaIsHex40(server.replid, strlen(server.replid)) && !aaIsAllZeroHex40(server.replid)) {
        rw_tag = aaReplidTag64(server.replid);
        if (rw_reg > 0 && rw_tag != 0) {
            aaRetiredWriter *ex = aaFindRetiredWriter(rw_reg, old_epoch, rw_tag);
            if (ex) {
                rw_existed = 1;
                rw_prev_hlc = ex->retired_hlc;
                rw_prev_sweep_gen = ex->sweep_gen;
                rw_prev_self_owned = ex->self_owned;
            }
            if (aaRegisterRetiredWriter(rw_reg, old_epoch, rw_tag, server.aa_clock.last_hlc, AA_RW_CAP_PROMOTION, 1) == C_OK) {
                staged_rw = 1;
            } else {
                serverLog(LL_WARNING,
                          "AA: Retired writer registry full during configEpoch bump %llu->%llu; refusing bump",
                          (unsigned long long)old_epoch, (unsigned long long)new_epoch);
                return C_ERR;
            }
        }
    }

    server.aa_emitted_at_epoch = 0;
    if (self_b) self_b->failover_epoch = new_epoch;
    if (self_v) self_v->epoch = new_epoch;

    if (aaLineageConfSaveAtomic() != C_OK) {
        if (staged_rw) {
            if (rw_existed) {
                aaRetiredWriter *ex = aaFindRetiredWriter(rw_reg, old_epoch, rw_tag);
                if (ex) {
                    ex->retired_hlc = rw_prev_hlc;
                    ex->sweep_gen = rw_prev_sweep_gen;
                    ex->self_owned = rw_prev_self_owned;
                }
            } else {
                aaDeleteRetiredWriter(rw_reg, old_epoch, rw_tag);
            }
        }
        server.aa_emitted_at_epoch = prev_emitted;
        server.aa_last_emitted_epoch = prev_last_emitted;
        if (self_b) self_b->failover_epoch = prev_b_epoch;
        if (self_v) self_v->epoch = prev_v_epoch;
        serverLog(LL_WARNING,
                  "AA: Failed persisting aa-lineage.conf on configEpoch bump %llu->%llu; rolled back lineage state",
                  (unsigned long long)old_epoch, (unsigned long long)new_epoch);
        return C_ERR;
    }
    return C_OK;
}

int aaOnClusterReset(int hard) {
    if (!server.aa_enabled) return C_OK;
    if (server.cluster_enabled && server.cluster) {
        clusterNode *me = getMyClusterNode();
        if (me) {
            char *sid = clusterNodeGetShardId(me);
            aaShardId new_id;
            if (!sid || aaShardIdFromStr(sid, CLUSTER_NAMELEN, &new_id) != C_OK) {
                serverLog(LL_WARNING, "AA: Invalid cluster shard_id during CLUSTER RESET");
                return C_ERR;
            }
            server.aa_shard_id = new_id;
        }
    }
    if (server.db) {
        for (int i = 0; i < server.dbnum; i++) {
            if (server.db[i]) {
                aaResetDbState(server.db[i], 1, 0);
                server.db[i]->aa_hlc_flush = 0;
                server.db[i]->aa_flush_deployment = 0;
                server.db[i]->aa_db_epoch = 0;
            }
        }
    }
    if (server.aa_outbound_hold_list) {
        while (listLength(server.aa_outbound_hold_list) > 0) {
            listNode *ln = listFirst(server.aa_outbound_hold_list);
            aaHoldBatch *batch = ln->value;
            if (batch) {
                zfree(batch->deployment_overflow);
                zfree(batch->deployment_overflow_bmp);
                sdsfree(batch->frame);
                zfree(batch);
            }
            listDelNode(server.aa_outbound_hold_list, ln);
        }
        server.aa_outbound_hold_bytes = 0;
    }
    if (server.aa_origin_backlogs) {
        while (listLength(server.aa_origin_backlogs) > 0) {
            listNode *ln = listFirst(server.aa_origin_backlogs);
            aaOriginBacklog *b = ln->value;
            if (b) {
                aaFreeAllBacklogOverflow(b);
                zfree(b->buf);
                zfree(b->bounds);
                zfree(b);
            }
            listDelNode(server.aa_origin_backlogs, ln);
        }
        server.aa_backlog_total_bytes = 0;
    }
    if (server.aa_v_repl) {
        while (listLength(server.aa_v_repl) > 0) {
            listNode *ln = listFirst(server.aa_v_repl);
            aaOriginOffset *v = ln->value;
            if (v) {
                aaDedupFreeArrays(v);
                zfree(v);
            }
            listDelNode(server.aa_v_repl, ln);
        }
    }
    aaAbortActiveFullSyncSenders();
    aaCancelIncrRdbLoad();
    if (server.aa_peer_links) {
        while (listLength(server.aa_peer_links) > 0) {
            listNode *ln = listFirst(server.aa_peer_links);
            aaPeerLink *link = ln->value;
            listDelNode(server.aa_peer_links, ln);
            aaFreePeerLink(link);
        }
    }
    if (server.aa_outbound_peers) {
        while (listLength(server.aa_outbound_peers) > 0) {
            listNode *ln = listFirst(server.aa_outbound_peers);
            client *peer = ln->value;
            listDelNode(server.aa_outbound_peers, ln);
            if (peer && !peer->flag.close_asap) freeClientAsync(peer);
        }
    }
    if (server.aa_known_peers) {
        while (listLength(server.aa_known_peers) > 0) {
            listNode *ln = listFirst(server.aa_known_peers);
            aaKnownPeer *p = ln->value;
            listDelNode(server.aa_known_peers, ln);
            aaFreeKnownPeer(p);
        }
    }
    if (server.aa_retired_writers) {
        hashtableEmpty(server.aa_retired_writers, NULL);
    }
    server.aa_global_hlc_flush = 0;
    server.aa_global_flush_deployment = 0;
    server.aa_crdt_fold_incomplete_keys = 0;
    aa_crdt_sweep_fold_incomplete = 0;
    aa_crdt_sweep_incomplete_keys_accum = 0;
    server.aa_origin_replid2[0] = '\0';
    server.aa_second_replid_offset = 0;
    memset(server.aa_lineage_history, 0, sizeof(server.aa_lineage_history));
    server.aa_lineage_hist_head = 0;
    server.aa_lineage_hist_count = 0;
    server.aa_gc_floor_hlc = 0;
    server.aa_emitted_at_epoch = 0;
    server.aa_last_emitted_epoch = 0;
    server.aa_applied_hlc_watermark = 0;
    server.aa_durable_hlc_watermark = 0;
    server.aa_aof_hdr_max_epoch = 0;
    server.aa_prev_failover_epoch = 0;
    server.aa_failover_grace_until = 0;
    server.aa_failover_former_primary[0] = '\0';
    server.aa_topology_fenced = 0;
    aa_peer_force_fullsync_dirty = 0;
    server.aa_fwd_local_overflow = 0;
    aaRdbDiscardPendingPostSyncPromote();
    if (server.aa_post_sync_promote) {
        listEmpty(server.aa_post_sync_promote);
    }
    if (server.aa_rewrite_promote_snap) {
        listEmpty(server.aa_rewrite_promote_snap);
    }
    server.aa_post_sync_aof_rewrite_pending = 0;
    server.aa_rewrite_promote_ready = 0;
    server.aa_post_sync_merge_gen = 0;
    server.aa_rewrite_promote_gen = 0;
    if (hard && !server.cluster_enabled) server.aa_failover_epoch = 0;
    changeReplicationId();
    aaOriginBacklog *self_b = aaGetOrCreateOriginBacklog(&server.aa_shard_id, (uint16_t)server.aa_deployment_id);
    if (self_b) self_b->failover_epoch = aaCurrentEpoch();
    return aaLineageConfSaveAtomic();
}

int aaOnSelfClusterShardIdChanged(const char *old_hex40, const char *new_hex40) {
    if (!server.aa_enabled) return C_OK;
    if (!new_hex40) return C_ERR;
    aaShardId new_id;
    if (aaShardIdFromStr(new_hex40, CLUSTER_NAMELEN, &new_id) != C_OK) {
        serverLog(LL_WARNING, "AA: Invalid cluster shard_id in updateShardId hook");
        return C_ERR;
    }
    if (aaShardIdEq(&server.aa_shard_id, &new_id)) return C_OK;
    aaShardId prev_id = server.aa_shard_id;
    int prev_emitted = server.aa_emitted_at_epoch;
    uint64_t prev_last_emitted = server.aa_last_emitted_epoch;
    server.aa_shard_id = new_id;
    server.aa_emitted_at_epoch = 0;
    server.aa_last_emitted_epoch = 0;
    if (aaLineageConfSaveAtomic() != C_OK) {
        server.aa_shard_id = prev_id;
        server.aa_emitted_at_epoch = prev_emitted;
        server.aa_last_emitted_epoch = prev_last_emitted;
        return C_ERR;
    }
    if (aaShardIdIsValid(&prev_id)) {
        aaDropStreamState(&prev_id);
    }
    serverLog(LL_NOTICE, "AA: Adopted cluster shard_id change %.40s -> %.40s",
              old_hex40 ? old_hex40 : "-", new_hex40);
    return C_OK;
}

/* ---------- Tombstone & TTL-meta kvstore helpers ---------- */

static const void *aaTombstoneEntryGetKey(const void *entry) {
    const aaTombstone *t = entry;
    return t->key_data + t->key_hdr_size;
}

static void aaTombstoneDestructor(void *entry) {
    /* BIO lazyfree threads can invoke entry destructors concurrently with the
     * main thread, so decrement aa_tombstone_mem with a saturating C11 CAS loop
     * instead of a non-atomic read-modify-write or underflowing subtraction. */
    aaTombstone *t = entry;
    size_t sz = zmalloc_size(t);
    size_t cur = atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed);
    while (1) {
        size_t next = (cur >= sz) ? (cur - sz) : 0;
        if (atomic_compare_exchange_weak_explicit(&server.aa_tombstone_mem, &cur, next,
                                                  memory_order_relaxed, memory_order_relaxed))
            break;
    }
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
    aaTtlMeta *m = entry;
    size_t sz = zmalloc_size(m);
    size_t cur = atomic_load_explicit(&server.aa_ttl_meta_mem, memory_order_relaxed);
    while (1) {
        size_t next = (cur >= sz) ? (cur - sz) : 0;
        if (atomic_compare_exchange_weak_explicit(&server.aa_ttl_meta_mem, &cur, next,
                                                  memory_order_relaxed, memory_order_relaxed))
            break;
    }
    zfree(m);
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

static aaTombstone *aaAllocTombstone(const char *key, size_t key_len, uint64_t delete_hlc, uint16_t deployment_id, uint8_t flags) {
    char sds_type = sdsReqType(key_len);
    size_t sds_sz = sdsReqSize(key_len, sds_type);
    aaTombstone *t = zmalloc(sizeof(aaTombstone) + sds_sz);
    t->delete_hlc = delete_hlc;
    t->deployment_id = deployment_id;
    t->flags = flags;
    t->key_hdr_size = (uint8_t)sdsHdrSize(sds_type);
    sdswrite(t->key_data, sds_sz, sds_type, key, key_len);
    atomic_fetch_add_explicit(&server.aa_tombstone_mem, zmalloc_size(t), memory_order_relaxed);
    return t;
}

static aaTtlMeta *aaAllocTtlMeta(const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t deployment_id, uint8_t persisted) {
    char sds_type = sdsReqType(key_len);
    size_t sds_sz = sdsReqSize(key_len, sds_type);
    aaTtlMeta *m = zmalloc(sizeof(aaTtlMeta) + sds_sz);
    m->ttl_hlc = ttl_hlc;
    m->deployment_id = deployment_id;
    m->persisted = persisted;
    m->key_hdr_size = (uint8_t)sdsHdrSize(sds_type);
    sdswrite(m->key_data, sds_sz, sds_type, key, key_len);
    atomic_fetch_add_explicit(&server.aa_ttl_meta_mem, zmalloc_size(m), memory_order_relaxed);
    return m;
}

void aaGetKvstoreOverheadBytes(size_t *out_tombstone_kv, size_t *out_ttl_meta_kv) {
    size_t tomb_kv = 0, ttl_kv = 0;
    serverDb *db;
    forEachCreatedDb(db) {
        if (db->tombstones) tomb_kv += kvstoreMemUsage(db->tombstones);
        if (db->ttl_meta) ttl_kv += kvstoreMemUsage(db->ttl_meta);
    }
    if (out_tombstone_kv) *out_tombstone_kv = tomb_kv;
    if (out_ttl_meta_kv) *out_ttl_meta_kv = ttl_kv;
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

static uint64_t aaRetiredWriterHash(const void *key) {
    const aaRetiredWriter *rw = key;
    uint64_t h = 0xcbf29ce484222325ULL;
    h ^= (uint64_t)rw->deployment_id;
    h *= 0x100000001b3ULL;
    h ^= rw->writer_epoch;
    h *= 0x100000001b3ULL;
    h ^= rw->replid_tag;
    h *= 0x100000001b3ULL;
    return h;
}

static int aaRetiredWriterKeyCompare(const void *k1, const void *k2) {
    const aaRetiredWriter *a = k1;
    const aaRetiredWriter *b = k2;
    return (a->deployment_id == b->deployment_id &&
            a->writer_epoch == b->writer_epoch &&
            a->replid_tag == b->replid_tag) ? 1 : 0;
}

static void aaRetiredWriterDestructor(void *entry) {
    zfree(entry);
}

static hashtableType aaRetiredWriterHashType = {
    .entryGetKey = NULL,
    .hashFunction = aaRetiredWriterHash,
    .keyCompare = aaRetiredWriterKeyCompare,
    .entryDestructor = aaRetiredWriterDestructor,
};

void aaGcNoteFoldIncompleteKey(void) {
    aa_crdt_sweep_incomplete_keys_accum++;
}

static void aaClearSupersededExpiryOnCrdtReset(serverDb *db,
                                                sds ksds,
                                                size_t klen,
                                                robj *cur,
                                                aaKeyMeta *km,
                                                uint64_t reset_hlc,
                                                uint16_t reset_dep,
                                                int require_ttl_meta) {
    if (!db || !ksds || !cur) return;
    uint64_t old_ttl_hlc = 0;
    uint16_t old_ttl_reg = 0;
    int has_ttl_meta = aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_reg, NULL);
    int should_clear = has_ttl_meta
                           ? (aaHlcCompare(reset_hlc, reset_dep, old_ttl_hlc, old_ttl_reg) >= 0)
                           : (!require_ttl_meta);
    if (!should_clear) return;
    robj kobj;
    initStaticStringObject(kobj, ksds);
    removeExpire(db, &kobj);
    aaTtlMetaDelete(db, ksds, klen);
    if (km) km->flags &= (uint16_t)~AA_KEY_FLAG_HAS_TTL_META;
}

/* ---------- Lifecycle & Startup Validation ---------- */


void aaInitServer(void) {
    hlcInit(&server.aa_clock, mstime());
    if (server.aa_proto_version == 0) server.aa_proto_version = AA_FRAME_HDR_VERSION_V4;
    if (server.aa_origin_backlog_size == 0) server.aa_origin_backlog_size = AA_ORIGIN_BACKLOG_SIZE_DEFAULT;
    if (server.aa_max_total_backlog_bytes == 0) server.aa_max_total_backlog_bytes = AA_MAX_TOTAL_BACKLOG_BYTES_DEFAULT;
    if (server.aa_dedup_max_entries == 0) server.aa_dedup_max_entries = AA_DEDUP_MAX_ENTRIES_DEFAULT;
    server.aa_dedup_evictions_total = 0;
    server.aa_backlog_budget_exhausted_total = 0;
    server.aa_hold_cap_reject_total = 0;
    server.aa_hold_cap_overshoot_total = 0;
    server.aa_fullsync_stalled_total = 0;
    server.aa_crdt_apply_fail_total = 0;
    server.aa_fullsync_backlog_evicted_total = 0;
    server.aa_known_peers_cap_reject_total = 0;
    server.aa_acked_origins_cap_reject_total = 0;
    server.aa_lineage_save_dirty = 0;
    memset(&server.aa_shard_id, 0, sizeof(server.aa_shard_id));
    server.aa_topology_fenced = 0;
    server.aa_failover_grace_until = 0;
    memset(server.aa_failover_former_primary, 0, sizeof(server.aa_failover_former_primary));
    server.aa_last_emitted_epoch = 0;
    server.aa_emitted_at_epoch = 0;
    server.aa_origin_backlogs = listCreate();
    server.aa_backlog_total_bytes = 0;
    server.aa_backlog_oversize_reset_total = 0;
    server.aa_v_repl = listCreate();
    server.aa_known_peers = listCreate();
    server.aa_retired_writers = hashtableCreate(&aaRetiredWriterHashType);
    server.aa_global_hlc_flush = 0;
    server.aa_global_flush_deployment = 0;
    server.aa_peer_links = listCreate();
    server.aa_outbound_peers = listCreate();
    server.aa_applied_hlc_watermark = 0;
    server.aa_durable_hlc_watermark = 0;
    if (server.aa_max_outbound_hold_bytes == 0) server.aa_max_outbound_hold_bytes = AA_MAX_OUTBOUND_HOLD_BYTES_DEFAULT;
    server.aa_outbound_hold_list = listCreate();
    server.aa_outbound_hold_bytes = 0;
    server.aa_aof_batch_seq_next = 0;
    server.aa_aof_batch_seq_committed = 0;
    server.aa_aof_lineage_dirty = 0;
    server.aa_fwd_local_overflow = 0;
    server.aa_post_sync_aof_rewrite_pending = 0;
    server.aa_rewrite_promote_ready = 0;
    server.aa_post_sync_merge_gen = 0;
    server.aa_rewrite_promote_gen = 0;
    server.aa_post_sync_promote = NULL;
    server.aa_rewrite_promote_snap = NULL;
    if (server.aa_max_concurrent_fullsyncs <= 0) server.aa_max_concurrent_fullsyncs = AA_MAX_CONCURRENT_FULLSYNCS_DEFAULT;
    if (server.aa_max_fullsync_rdb_bytes == 0) server.aa_max_fullsync_rdb_bytes = AA_MAX_FULLSYNC_RDB_BYTES_DEFAULT;
    server.aa_self_fenced_quorum_loss = 0;
    server.aa_quorum_loss_since_mstime = 0;
    server.aa_quorum_heal_since_mstime = 0;
    server.aa_restore_awaiting_hlc_sync = 0;
    server.aa_gc_drain_in_progress = 0;
    server.aa_last_eject_mstime = 0;
    server.aa_active_fullsyncs = 0;
    server.aa_fullsync_last_cow_size = 0;
    server.aa_fullsync_current_cow_peak = 0;
    server.aa_fullsync_senders = listCreate();
    if (server.aa_fullsync_load_budget_us <= 0) server.aa_fullsync_load_budget_us = (long long)AA_FULLSYNC_LOAD_BUDGET_US_DEFAULT;
    if (server.aa_fullsync_load_max_keys <= 0) server.aa_fullsync_load_max_keys = (int)AA_FULLSYNC_LOAD_MAX_KEYS_DEFAULT;
    server.aa_incr_load = NULL;
    server.aa_slot_fence_seq = 0;
    server.aa_fenced_drops_total = 0;
    server.aa_dropped_bad_dbid_total = 0;
    server.aa_partial_mset_del_stall_total = 0;
    server.aa_router_reroutes_total = 0;
    server.aa_failover_epoch = 0;
    server.aa_prev_failover_epoch = 0;
    server.aa_origin_replid2[0] = '\0';
    server.aa_second_replid_offset = 0;
    memset(server.aa_lineage_history, 0, sizeof(server.aa_lineage_history));
    server.aa_lineage_hist_head = 0;
    server.aa_lineage_hist_count = 0;
    aa_fullsync_load_slices = 0;
    aa_fullsync_load_keys = 0;
    aa_fullsync_load_max_slice_us = 0;
    server.aa_gc_floor_hlc = 0;
    server.aa_aof_hdr_max_epoch = 0;
    server.aa_zombie_fenced = 0;
    server.aa_zombie_write_fenced = 0;
    server.aa_duplicate_shard_id_total = 0;
    server.aa_crdt_gc_sweep_gen = 0;
    server.aa_crdt_fold_incomplete_keys = 0;
    aa_crdt_sweep_incomplete_keys_accum = 0;
    server.aa_streams_retired_gc_total = 0;
    server.aa_crdt_archived_slots_total = 0;
    server.aa_same_deployment_tie_total = 0;
    server.aa_pfcount_suppressed_total = 0;
    server.aa_unsafe_fallback_total = 0;
    server.aa_frames_recv_total = 0;
    server.aa_slot_filtered_total = 0;
    server.aa_frames_sent_total = 0;
    server.aa_overflow_drop_total = 0;
    server.aa_fork_detected_total = 0;
    server.aa_peer_auth_failures_total = 0;
    server.aa_peer_tls_failures_total = 0;
    server.aa_tls_reloads_total = 0;
    server.aa_spoofed_admin_aaframe_total = 0;
    server.aa_unexpected_evict_blocked_total = 0;
    server.aa_oom_backpressure_events_total = 0;
    server.aa_pull_pause_reasons = 0;
    server.aa_lww_remote_won_total = 0;
    server.aa_lww_remote_lost_total = 0;
    server.aa_type_clash_total = 0;
    atomic_store_explicit(&server.aa_tombstone_mem, 0, memory_order_relaxed);
    atomic_store_explicit(&server.aa_ttl_meta_mem, 0, memory_order_relaxed);
    server.aa_dedup_mem = 0;
    if (server.aa_enabled) {
        /* Slot 0 MUST register before Slot 1 (BgIteration) so aaKeyMeta stays at offset 0. */
        objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(aaKeyMeta));
    }
}

void aaCheckPreClusterStartupConfig(void) {
    if (!server.aa_enabled) return;
    if (server.aa_deployment_id_conflict) {
        serverLog(LL_WARNING, "AA: Conflicting aa-deployment-id values; aborting");
        exit(1);
    }
    if (server.aa_deployment_id <= 0 || server.aa_deployment_id > 65534) {
        serverLog(LL_WARNING, "AA: Invalid aa-deployment-id=%d (must be 1..65534); aborting", server.aa_deployment_id);
        exit(1);
    }
    if (server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        serverLog(LL_WARNING,
                  "AA: aa-shard-uuid is forbidden when cluster-enabled yes (uses native cluster shard_id); aborting");
        exit(1);
    }
    if (!server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
        if (!aaUuidIsV4Str(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg))) {
            serverLog(LL_WARNING, "AA: Invalid aa-shard-uuid '%s' (must be lowercase non-zero UUIDv4); aborting",
                      server.aa_shard_uuid_cfg);
            exit(1);
        }
    }
    if (server.aa_proto_version != AA_FRAME_HDR_VERSION_V4) {
        serverLog(LL_WARNING,
                  "AA: Unsupported aa-proto-version=%d (only %d is supported); aborting",
                  server.aa_proto_version, AA_FRAME_HDR_VERSION_V4);
        exit(1);
    }
    if (server.aa_allow_v1_compat) {
        serverLog(LL_WARNING, "AA: aa-allow-v1-compat yes is unsupported when aa-enabled yes; aborting");
        exit(1);
    }
}

void aaCheckStartupConfig(void) {
    if (!server.aa_enabled) return;
    aaCheckPreClusterStartupConfig();
    if (server.maxmemory_policy != MAXMEMORY_NO_EVICTION) {
        serverLog(LL_WARNING,
                  "AA: Active-Active requires maxmemory-policy noeviction; aborting");
        exit(1);
    }
    if (server.maxmemory > 0) {
        const clientBufferLimitsConfig *aa_lim = &server.client_obuf_limits[CLIENT_OBUF_AA_PEER];
        if (aa_lim->hard_limit_bytes == 0 || aa_lim->hard_limit_bytes >= server.maxmemory) {
            serverLog(LL_WARNING,
                      "AA: aa-peer client-output-buffer-limit hard limit (%llu) is unlimited or >= maxmemory (%llu); slow peers may trigger OOM on local writes",
                      aa_lim->hard_limit_bytes, server.maxmemory);
        }
        if (server.aa_max_outbound_hold_bytes == 0 || server.aa_max_outbound_hold_bytes >= server.maxmemory) {
            serverLog(LL_WARNING,
                      "AA: aa-max-outbound-hold-bytes (%llu) is unlimited or >= maxmemory (%llu); held batches count against maxmemory",
                      server.aa_max_outbound_hold_bytes, server.maxmemory);
        }
        if (server.aa_max_total_backlog_bytes >= server.maxmemory) {
            serverLog(LL_WARNING,
                      "AA: aa-max-total-backlog-bytes (%llu) >= maxmemory (%llu); backlog memory counts against maxmemory",
                      server.aa_max_total_backlog_bytes, server.maxmemory);
        }
    }
    if (server.aof_enabled && !server.aof_use_rdb_preamble) {
        serverLog(LL_WARNING, "AA: Active-Active with AOF requires aof-use-rdb-preamble yes; aborting");
        exit(1);
    }
    if (server.aa_fenced_rejoin_policy == AA_REJOIN_MERGE_POST_GC &&
        aa_hooks.has_capability &&
        aa_hooks.has_capability(VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN)) {
        serverLog(LL_WARNING, "AA: merge-post-gc rejoin policy is unsupported with loaded CRDT capabilities; aborting");
        exit(1);
    }
    if (server.aa_self_fence_on_quorum_loss) {
        serverLog(LL_NOTICE, "AA: aa-self-fence-on-quorum-loss is enabled");
    }
    if (server.aa_lww_fallback_on_collections) {
        serverLog(LL_WARNING, "AA: aa-lww-fallback-on-collections is enabled; collection writes may lose concurrent updates");
    }
    if (server.aa_unsafe_nx_predicates) {
        serverLog(LL_WARNING, "AA: aa-unsafe-nx-predicates is enabled; conditional writes are not convergent across deployments");
    }
    if (server.forkless_infrastructure_enabled) {
        serverLog(LL_NOTICE, "AA: forkless infrastructure is enabled; BGSAVE and FULLSYNC_AA use COW fork() for consistent snapshots of tombstones and ttl_meta");
    }
    aaSeedClusterPeersConfig();
}

void aaFreeServerState(void) {
    aaAbortActiveFullSyncSenders();
    aaCancelIncrRdbLoad();
    if (server.aa_fullsync_senders) {
        listRelease(server.aa_fullsync_senders);
        server.aa_fullsync_senders = NULL;
    }
    if (orphan_fullsync_pids) {
        for (size_t i = 0; i < orphan_fullsync_count; i++) {
            if (orphan_fullsync_pids[i] > 0) kill(orphan_fullsync_pids[i], SIGTERM);
        }
        mstime_t deadline = mstime() + 200;
        while (orphan_fullsync_count > 0) {
            aaReapOrphanFullSyncPids();
            if (orphan_fullsync_count == 0 || mstime() >= deadline) break;
            usleep(2000);
        }
        if (orphan_fullsync_count > 0) {
            for (size_t i = 0; i < orphan_fullsync_count; i++) {
                if (orphan_fullsync_pids[i] > 0) kill(orphan_fullsync_pids[i], SIGKILL);
            }
            mstime_t kill_deadline = mstime() + 1000;
            while (orphan_fullsync_count > 0) {
                aaReapOrphanFullSyncPids();
                if (orphan_fullsync_count == 0 || mstime() >= kill_deadline) break;
                usleep(2000);
            }
        }
        zfree(orphan_fullsync_pids);
        orphan_fullsync_pids = NULL;
        orphan_fullsync_count = 0;
        orphan_fullsync_cap = 0;
    }
    if (server.aa_outbound_hold_list) {
        while (listLength(server.aa_outbound_hold_list) > 0) {
            listNode *ln = listFirst(server.aa_outbound_hold_list);
            aaHoldBatch *batch = ln->value;
            if (batch) {
                zfree(batch->deployment_overflow);
                zfree(batch->deployment_overflow_bmp);
                sdsfree(batch->frame);
                zfree(batch);
            }
            listDelNode(server.aa_outbound_hold_list, ln);
        }
        listRelease(server.aa_outbound_hold_list);
        server.aa_outbound_hold_list = NULL;
        server.aa_outbound_hold_bytes = 0;
    }
    if (server.aa_origin_backlogs) {
        while (listLength(server.aa_origin_backlogs) > 0) {
            listNode *ln = listFirst(server.aa_origin_backlogs);
            aaOriginBacklog *b = ln->value;
            if (b) {
                aaFreeAllBacklogOverflow(b);
                zfree(b->buf);
                zfree(b->bounds);
                zfree(b);
            }
            listDelNode(server.aa_origin_backlogs, ln);
        }
        listRelease(server.aa_origin_backlogs);
        server.aa_origin_backlogs = NULL;
        server.aa_backlog_total_bytes = 0;
    }
    if (server.aa_peer_links) {
        while (listLength(server.aa_peer_links) > 0) {
            listNode *ln = listFirst(server.aa_peer_links);
            aaPeerLink *link = ln->value;
            listDelNode(server.aa_peer_links, ln);
            aaFreePeerLink(link);
        }
        listRelease(server.aa_peer_links);
        server.aa_peer_links = NULL;
    }
    if (server.aa_known_peers) {
        while (listLength(server.aa_known_peers) > 0) {
            listNode *ln = listFirst(server.aa_known_peers);
            aaKnownPeer *kp = ln->value;
            listDelNode(server.aa_known_peers, ln);
            aaFreeKnownPeer(kp);
        }
        listRelease(server.aa_known_peers);
        server.aa_known_peers = NULL;
    }
    if (server.aa_retired_writers) {
        hashtableRelease(server.aa_retired_writers);
        server.aa_retired_writers = NULL;
    }
    if (server.aa_outbound_peers) {
        while (listLength(server.aa_outbound_peers) > 0) {
            listDelNode(server.aa_outbound_peers, listFirst(server.aa_outbound_peers));
        }
        listRelease(server.aa_outbound_peers);
        server.aa_outbound_peers = NULL;
    }
    aaRdbDiscardPendingPostSyncPromote();
    if (server.aa_post_sync_promote) {
        listRelease(server.aa_post_sync_promote);
        server.aa_post_sync_promote = NULL;
    }
    if (server.aa_rewrite_promote_snap) {
        listRelease(server.aa_rewrite_promote_snap);
        server.aa_rewrite_promote_snap = NULL;
    }
    server.aa_fwd_local_overflow = 0;
    server.aa_post_sync_aof_rewrite_pending = 0;
    server.aa_rewrite_promote_ready = 0;
    server.aa_post_sync_merge_gen = 0;
    server.aa_rewrite_promote_gen = 0;
    if (server.aa_v_repl) {
        while (listLength(server.aa_v_repl) > 0) {
            listNode *ln = listFirst(server.aa_v_repl);
            aaOriginOffset *v = ln->value;
            if (v) {
                aaDedupFreeArrays(v);
                zfree(v);
            }
            listDelNode(server.aa_v_repl, ln);
        }
        listRelease(server.aa_v_repl);
        server.aa_v_repl = NULL;
    }
    if (server.db) {
        for (int i = 0; i < server.dbnum; i++) {
            if (server.db[i]) aaFreeDb(server.db[i]);
        }
    }
}

void aaInitDb(serverDb *db) {
    if (!server.aa_enabled) {
        db->tombstones = NULL;
        db->ttl_meta = NULL;
        db->aa_db_epoch = 0;
        db->aa_hlc_flush = 0;
        db->aa_flush_deployment = 0;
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
    db->aa_flush_deployment = 0;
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

/* ---------- Key Metadata & HLC ---------- */

aaKeyMeta *aaGetKeyMeta(const robj *o) {
    if (!server.aa_enabled || o == NULL) return NULL;
    return (aaKeyMeta *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
}

void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags) {
    aaKeyMeta *km = aaGetKeyMeta(o);
    if (!km) return;
    km->hlc = hlc;
    km->deployment_id = deployment_id;
    km->flags = flags;
}

uint64_t aaNextLocalHlc(int *out_stalled) {
    int stalled = 0;
    uint64_t hlc = hlcTickLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, &stalled);
    if (out_stalled) *out_stalled = stalled;
    return hlc;
}

int aaAdvanceLocalHlcPast(uint64_t max_hlc) {
    if (max_hlc == UINT64_MAX) return C_ERR;
    mstime_t now = mstime();
    if (max_hlc > 0) {
        if (hlcReceive(&server.aa_clock, max_hlc, now, server.aa_max_clock_skew_ms, NULL) != C_OK) {
            return C_ERR;
        }
    }
    int stalled = 0;
    uint64_t next = hlcTickLocal(&server.aa_clock, now, server.aa_max_hlc_borrow_ms, &stalled);
    if (stalled || next <= max_hlc) return C_ERR;
    return C_OK;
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

int aaSetSlotFlushMeta(serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch) {
    if (!db || slot < 0 || slot >= CLUSTER_SLOTS || hlc == 0) return 0;
    if (!db->aa_slot_flush_meta) {
        db->aa_slot_flush_meta = zcalloc(sizeof(aaSlotFlushMeta) * CLUSTER_SLOTS);
    }
    aaSlotFlushMeta *m = &db->aa_slot_flush_meta[slot];
    if (aaHlcCompare(hlc, deployment_id, m->flush_hlc, m->flush_deployment) > 0) {
        m->flush_hlc = hlc;
        m->flush_deployment = deployment_id;
        if (epoch > m->flush_epoch) m->flush_epoch = epoch;
        return 1;
    }
    return 0;
}

void aaMaxFlushMetaForKey(serverDb *db, sds key, uint64_t *out_hlc, uint16_t *out_deployment) {
    if (out_hlc) *out_hlc = 0;
    if (out_deployment) *out_deployment = 0;
    if (!db) return;
    uint64_t best_hlc = db->aa_hlc_flush;
    uint16_t best_reg = db->aa_flush_deployment;
    if (!server.cluster_enabled && server.aa_global_hlc_flush > 0 &&
        aaHlcCompare(server.aa_global_hlc_flush, server.aa_global_flush_deployment, best_hlc, best_reg) > 0) {
        best_hlc = server.aa_global_hlc_flush;
        best_reg = server.aa_global_flush_deployment;
    }
    if (server.cluster_enabled && db->aa_slot_flush_meta && key) {
        int slot = (int)keyHashSlot(key, (int)sdslen(key));
        aaSlotFlushMeta *sm = &db->aa_slot_flush_meta[slot];
        if (sm->flush_hlc > 0 && aaHlcCompare(sm->flush_hlc, sm->flush_deployment, best_hlc, best_reg) > 0) {
            best_hlc = sm->flush_hlc;
            best_reg = sm->flush_deployment;
        }
    }
    if (out_hlc) *out_hlc = best_hlc;
    if (out_deployment) *out_deployment = best_reg;
}

/* ---------- Tombstones & TTL Meta ---------- */

void aaTombstoneRecord(serverDb *db, const char *key, size_t key_len, uint64_t delete_hlc, uint16_t deployment_id, uint8_t flags) {
    if (!db || !db->tombstones || !key) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *existing = NULL;
    if (kvstoreHashtableFind(db->tombstones, didx, ksds, &existing)) {
        aaTombstone *cur = existing;
        if (aaHlcCompare(delete_hlc, deployment_id, cur->delete_hlc, cur->deployment_id) <= 0) {
            if (heap) sdsfree(heap);
            return;
        }
        kvstoreHashtableDelete(db->tombstones, didx, ksds);
    }
    aaTombstone *t = aaAllocTombstone(key, key_len, delete_hlc, deployment_id, flags);
    bool added = kvstoreHashtableAdd(db->tombstones, didx, t);
    serverAssert(added);
    if (heap) sdsfree(heap);
}

int aaTombstoneFind(serverDb *db, const char *key, size_t key_len, uint64_t *out_hlc, uint16_t *out_deployment_id, uint8_t *out_flags) {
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
        if (out_deployment_id) *out_deployment_id = t->deployment_id;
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

void aaTtlMetaSet(serverDb *db, const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t deployment_id, uint8_t persisted) {
    if (!db || !db->ttl_meta || !key) return;
    int didx = aaKeyIndex(key, key_len);
    char sbuf[128];
    sds heap = NULL;
    sds ksds = aaTempSds(key, key_len, sbuf, sizeof(sbuf), &heap);

    void *existing = NULL;
    if (kvstoreHashtableFind(db->ttl_meta, didx, ksds, &existing)) {
        aaTtlMeta *cur = existing;
        if (aaHlcCompare(ttl_hlc, deployment_id, cur->ttl_hlc, cur->deployment_id) < 0) {
            if (heap) sdsfree(heap);
            return;
        }
        kvstoreHashtableDelete(db->ttl_meta, didx, ksds);
    }
    aaTtlMeta *m = aaAllocTtlMeta(key, key_len, ttl_hlc, deployment_id, persisted);
    bool added = kvstoreHashtableAdd(db->ttl_meta, didx, m);
    serverAssert(added);
    if (heap) sdsfree(heap);
}

int aaTtlMetaFind(serverDb *db, const char *key, size_t key_len, uint64_t *out_ttl_hlc, uint16_t *out_deployment_id, uint8_t *out_persisted) {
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
        if (out_deployment_id) *out_deployment_id = m->deployment_id;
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

/* ---------- Same-Deployment Equal-(hlc, deployment_id) ACI Tie-Break Helpers ---------- */

static long long aaNormExpireForTie(long long exp_ms) {
    return (exp_ms == EXPIRY_NONE || exp_ms == -1) ? INT64_MAX : exp_ms;
}

void aaObjBytesForTie(robj *o, char sbuf[LONG_STR_SIZE], const char **out_ptr, size_t *out_len) {
    if (o->encoding == OBJ_ENCODING_INT) {
        *out_len = (size_t)ll2string(sbuf, LONG_STR_SIZE, (long)objectGetVal(o));
        *out_ptr = sbuf;
    } else {
        *out_ptr = objectGetVal(o);
        *out_len = stringObjectLen(o);
    }
}

int aaCompareLivePayloadForTie(int type_a,
                               const char *ptr_a,
                               size_t len_a,
                               long long exp_a,
                               int type_b,
                               const char *ptr_b,
                               size_t len_b,
                               long long exp_b) {
    if (type_a != type_b) return (type_a > type_b) ? 1 : -1;
    if (len_a != len_b) return (len_a > len_b) ? 1 : -1;
    if (len_a > 0) {
        int mc = memcmp(ptr_a, ptr_b, len_a);
        if (mc != 0) return (mc > 0) ? 1 : -1;
    }
    long long ea = aaNormExpireForTie(exp_a);
    long long eb = aaNormExpireForTie(exp_b);
    if (ea != eb) return (ea > eb) ? 1 : -1;
    return 0;
}

void aaLogSameDeploymentTie(const char *kind,
                        const aaShardId *shard_uuid,
                        uint16_t deployment_id,
                        uint64_t epoch,
                        const char *replid,
                        uint64_t hlc,
                        const char *key) {
    char us[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(shard_uuid, us);
    server.aa_same_deployment_tie_total++;
    serverLog(LL_WARNING,
              "AA: Same-deployment equal-(hlc,deployment_id) tie [%s] key='%s' hlc=%llu deployment=%u stream=%s epoch=%llu replid=%s",
              kind, key ? key : "?", (unsigned long long)hlc, deployment_id, us,
              (unsigned long long)epoch, replid ? replid : "-");
}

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

static int aaIsHex40(const char *s, size_t len) {
    if (!s || len != AA_REPLID_SIZE) return 0;
    for (size_t i = 0; i < len; i++) {
        char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
    }
    return 1;
}

static int aaIsAllZeroHex40(const char *s) {
    if (!s) return 1;
    for (size_t i = 0; i < AA_REPLID_SIZE; i++) {
        if (s[i] != '0') return 0;
    }
    return s[AA_REPLID_SIZE] == '\0';
}

int aaIsFsyncGated(void) {
    return (server.aa_sim_fsync_hold ||
            (server.aof_state != AOF_OFF && server.aof_fsync == AOF_FSYNC_ALWAYS));
}

static void aaCopyReplidRaw(char dst[AA_REPLID_SIZE + 1], const char src[AA_REPLID_SIZE]) {
    if (src && aaIsHex40(src, AA_REPLID_SIZE)) {
        memcpy(dst, src, AA_REPLID_SIZE);
    } else {
        memset(dst, '0', AA_REPLID_SIZE);
    }
    dst[AA_REPLID_SIZE] = '\0';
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

void aaEncodeFrameHdrV4(const aaFrameHdrV4 *hdr, uint8_t out[sizeof(aaFrameHdrV4)]) {
    out[0] = hdr->ver;
    out[1] = hdr->op_type;
    aaPutLE16(out + 2, hdr->deployment_id);
    aaPutLE16(out + 4, hdr->dbid);
    aaPutLE16(out + 6, hdr->flags);
    aaPutLE64(out + 8, hdr->hlc);
    aaPutLE64(out + 16, hdr->seen_mask);
    aaPutLE64(out + 24, hdr->failover_epoch);
    aaPutLE64(out + 32, hdr->origin_offset);
    out[40] = hdr->shard_id_kind;
    out[41] = 0;
    out[42] = 0;
    out[43] = 0;
    memcpy(out + 44, hdr->shard_id_raw, AA_SHARD_ID_RAW_BYTES);
    memcpy(out + 64, hdr->origin_replid, AA_REPLID_SIZE);
}

void aaDecodeFrameHdrV4(const uint8_t in[sizeof(aaFrameHdrV4)], aaFrameHdrV4 *hdr) {
    hdr->ver = in[0];
    hdr->op_type = in[1];
    hdr->deployment_id = aaGetLE16(in + 2);
    hdr->dbid = aaGetLE16(in + 4);
    hdr->flags = aaGetLE16(in + 6);
    hdr->hlc = aaGetLE64(in + 8);
    hdr->seen_mask = aaGetLE64(in + 16);
    hdr->failover_epoch = aaGetLE64(in + 24);
    hdr->origin_offset = aaGetLE64(in + 32);
    hdr->shard_id_kind = in[40];
    hdr->reserved[0] = in[41];
    hdr->reserved[1] = in[42];
    hdr->reserved[2] = in[43];
    memcpy(hdr->shard_id_raw, in + 44, AA_SHARD_ID_RAW_BYTES);
    memcpy(hdr->origin_replid, in + 64, AA_REPLID_SIZE);
}

/* ---------- Frame Wire Builder ---------- */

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

sds aaBuildFrameRespV4(const aaFrameHdrV4 *hdr,
                       uint64_t prev_hlc,
                       uint64_t val_hlc,
                       const uint16_t *deployment_overflow,
                       size_t deployment_overflow_len,
                       robj **sub_argv,
                       int sub_argc) {
    aaFrameHdrV4 eff = *hdr;
    eff.ver = AA_FRAME_HDR_VERSION_V4;
    eff.reserved[0] = 0;
    eff.reserved[1] = 0;
    eff.reserved[2] = 0;
    if (deployment_overflow && deployment_overflow_len > 0) {
        eff.flags |= AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    } else {
        eff.flags &= (uint16_t)~AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    }
    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&eff, enc_hdr);

    int extra_args = 0;
    if (eff.flags & AA_FLAG_HAS_PREV_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_VAL_HLC) extra_args++;
    if (eff.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) extra_args++;

    int total_argc = 2 + extra_args + sub_argc;
    sds frame = sdsempty();
    frame = sdscatfmt(frame, "*%i\r\n$7\r\nAAFRAME\r\n$104\r\n", total_argc);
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
    if (eff.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) {
        size_t blen = deployment_overflow_len * 2;
        frame = aaCatBulkLen(frame, blen);
        for (size_t i = 0; i < deployment_overflow_len; i++) {
            uint8_t b[2];
            aaPutLE16(b, deployment_overflow[i]);
            frame = sdscatlen(frame, b, 2);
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
                     uint16_t deployment_id,
                     const aaShardId *shard_id,
                     uint64_t seen_mask,
                     uint64_t prev_hlc,
                     uint64_t val_hlc,
                     robj **sub_argv,
                     int sub_argc) {
    const aaShardId *eff_id = (shard_id && aaShardIdIsValid(shard_id)) ? shard_id : &server.aa_shard_id;
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = op_type;
    hdr.deployment_id = deployment_id ? deployment_id : (uint16_t)server.aa_deployment_id;
    hdr.dbid = dbid;
    hdr.flags = (uint16_t)(flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW));
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;
    hdr.shard_id_kind = eff_id->kind;
    memcpy(hdr.shard_id_raw, eff_id->raw, AA_SHARD_ID_RAW_BYTES);
    if (aaShardIdEq(eff_id, &server.aa_shard_id)) {
        hdr.failover_epoch = aaCurrentEpoch();
        aaCopyReplidWire(hdr.origin_replid, server.replid);
    } else {
        aaOriginBacklog *b = aaFindOriginBacklog(eff_id);
        hdr.failover_epoch = b ? b->failover_epoch : 0;
        aaCopyReplidWire(hdr.origin_replid, b ? b->active_replid : NULL);
    }
    return aaBuildFrameRespV4(&hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
}

/* ---------- Per-Client State & Command Classification / Gating ---------- */

aaClientState *aaEnsureClientState(client *c) {
    if (!c) return NULL;
    if (!c->aa) {
        c->aa = zcalloc(sizeof(aaClientState));
        c->aa->prev_expire = EXPIRY_NONE;
    }
    return c->aa;
}

static void aaClearOptinSnapshot(aaClientState *aas) {
    if (!aas) return;
    if (aas->optin_keys) {
        for (size_t i = 0; i < aas->optin_count; i++) {
            sdsfree(aas->optin_keys[i]);
        }
        zfree(aas->optin_keys);
        aas->optin_keys = NULL;
    }
    if (aas->optin_was_present) {
        zfree(aas->optin_was_present);
        aas->optin_was_present = NULL;
    }
    aas->optin_count = 0;
    aas->optin_has_snapshot = 0;
}

void aaFreeClientState(client *c) {
    if (!c || !c->aa) return;
    if (c->aa->fullsync_sender) {
        aaFullSyncSender *s = c->aa->fullsync_sender;
        s->peer = NULL;
        c->aa->fullsync_sender = NULL;
        aaFullSyncSenderDestroy(s, AA_FS_KILL_ASYNC);
    }
    if (c->aa->del_exists_bmp) {
        zfree(c->aa->del_exists_bmp);
        c->aa->del_exists_bmp = NULL;
        c->aa->del_exists_count = 0;
    }
    aaClearOptinSnapshot(c->aa);
    aaMultiFreeClientBatch(c);
    zfree(c->aa);
    c->aa = NULL;
}

static int aaStrEq(const robj *o, const char *s) {
    return strcasecmp(objectGetVal(o), s) == 0;
}

int aaIsFencedCommandBlocked(client *c) {
    if (!aaIsNodeFenced()) return 0;
    if (!c || !c->cmd) return 0;
    if (c->flag.icr_peer || c->flag.primary || c->id == CLIENT_ID_AOF || c->slot_migration_job) return 0;
    /* Do not blanket-exempt CMD_ADMIN: fenced nodes must reject mutating cluster
     * commands (FLUSHSLOT, SYNCSLOTS ESTABLISH) while keeping recovery commands open. */
    if (c->cmd->proc == readonlyCommand || c->cmd->proc == readwriteCommand ||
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
    if (c->cmd->proc == clusterCommand && c->argc >= 2 &&
        (aaStrEq(c->argv[1], "flushslot") ||
         aaStrEq(c->argv[1], "reset") ||
         aaStrEq(c->argv[1], "replicate") ||
         aaStrEq(c->argv[1], "failover") ||
         aaStrEq(c->argv[1], "bumpepoch") ||
         aaStrEq(c->argv[1], "set-config-epoch") ||
         aaStrEq(c->argv[1], "setslot") ||
         (c->argc >= 3 && aaStrEq(c->argv[1], "syncslots") && aaStrEq(c->argv[2], "establish")))) {
        return 1;
    }
    if (c->cmd->proc == execCommand || c->cmd->proc == evalCommand ||
        c->cmd->proc == evalShaCommand || c->cmd->proc == fcallCommand) {
        return 1;
    }
    if (c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE)) return 1;
    return 0;
}

void aaCheckFencedClients(void) {
    if (!server.aa_enabled || !aaIsNodeFenced()) return;
    int hard = aaIsHardFenced();
    listIter li;
    listNode *ln;
    listRewind(server.clients, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *c = listNodeValue(ln);
        if (c->flag.close_asap || c->flag.close_after_reply) continue;
        if (c->slot_migration_job != NULL || (hard && c->flag.icr_peer)) {
            server.aa_fenced_drops_total++;
            freeClientAsync(c);
        }
    }
    if (server.aa_peer_links) {
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (hard) {
                if (link->icr_client && !link->icr_client->flag.close_asap &&
                    !link->icr_client->flag.close_after_reply) {
                    server.aa_fenced_drops_total++;
                    freeClientAsync(link->icr_client);
                }
            } else if (link->state == AA_PEER_STATE_ONLINE) {
                /* Reset ONLINE pull link so it re-dials cleanly into WAIT_PROBE
                 * without leaving a paused data socket stuck. */
                server.aa_fenced_drops_total++;
                aaPeerLinkResetConn(link);
            }
        }
    }
}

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
            sds frame = aaBuildFrameResp(AA_OP_TOMBSTONE, (uint16_t)db_num, 0, t->delete_hlc, t->deployment_id,
                                         &server.aa_shard_id, 0, 0, 0, sub, 2);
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
                frame = aaBuildFrameResp(AA_OP_TTL_ONLY, (uint16_t)db_num, 0, tm->ttl_hlc, tm->deployment_id,
                                         &server.aa_shard_id, 0, 0, 0, sub, 2);
            } else {
                long long exp = objectGetExpire(val);
                if (exp == EXPIRY_NONE) continue;
                robj *pxat = createStringObjectFromLongLong(exp);
                robj *sub[3] = {shared.pexpireat, &keyobj, pxat};
                frame = aaBuildFrameResp(AA_OP_TTL_ONLY, (uint16_t)db_num, 0, tm->ttl_hlc, tm->deployment_id,
                                         &server.aa_shard_id, 0, 0, 0, sub, 3);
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

    aaSlotFlushMeta sm;
    if (aaGetSlotFlushMeta(db, hashslot, &sm) && sm.flush_hlc > 0) {
        aaFrameHdrV4 hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.ver = AA_FRAME_HDR_VERSION_V4;
        hdr.op_type = AA_OP_DB_EPOCH;
        hdr.deployment_id = sm.flush_deployment;
        hdr.dbid = (uint16_t)db_num;
        hdr.hlc = sm.flush_hlc;
        hdr.failover_epoch = sm.flush_epoch;
        hdr.shard_id_kind = server.aa_shard_id.kind;
        memcpy(hdr.shard_id_raw, server.aa_shard_id.raw, AA_SHARD_ID_RAW_BYTES);
        aaCopyReplidWire(hdr.origin_replid, server.replid);
        robj *cmd_obj = createStringObject("FLUSHSLOT", 9);
        robj *slot_obj = createStringObjectFromLongLong(hashslot);
        robj *sub[2] = {cmd_obj, slot_obj};
        sds frame = aaBuildFrameRespV4(&hdr, 0, 0, NULL, 0, sub, 2);
        decrRefCount(cmd_obj);
        decrRefCount(slot_obj);
        if (!rioWrite(aof, frame, sdslen(frame))) {
            sdsfree(frame);
            return C_ERR;
        }
        sdsfree(frame);
        if (key_count) (*key_count)++;
    }
    return C_OK;
}

static int aaCmdIsGateExempt(const struct serverCommand *cmd) {
    if (!cmd) return 1;
    if (cmd->proc == pfcountCommand) return 1;
    if (!(cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE))) return 1;
    if (cmd->proc == multiCommand || cmd->proc == execCommand || cmd->proc == discardCommand ||
        cmd->proc == watchCommand || cmd->proc == unwatchCommand ||
        cmd->proc == aaframeCommand || cmd->proc == psyncAACommand || cmd->proc == fullsyncAACommand ||
        cmd->proc == aaCommand || cmd->proc == aaFetchMissingCommand ||
        cmd->proc == publishCommand || cmd->proc == spublishCommand ||
        cmd->proc == saveCommand || cmd->proc == bgsaveCommand || cmd->proc == bgrewriteaofCommand ||
        cmd->proc == replconfCommand || cmd->proc == syncCommand || cmd->proc == replicaofCommand ||
        cmd->proc == clusterCommand) {
        return 1;
    }
    return 0;
}

static int aaCmdIsOptinExcluded(const struct serverCommand *cmd) {
    if (!cmd) return 1;
    if (cmd->proc == evalCommand || cmd->proc == evalShaCommand || cmd->proc == fcallCommand ||
        cmd->proc == functionLoadCommand || cmd->proc == functionDeleteCommand ||
        cmd->proc == functionFlushCommand || cmd->proc == functionRestoreCommand ||
        cmd->proc == scriptCommand || cmd->proc == xgroupCommand || cmd->proc == moduleCommand ||
        cmd->proc == aclCommand || cmd->proc == swapdbCommand ||
        cmd->proc == copyCommand || cmd->proc == moveCommand) {
        return 1;
    }
    if (cmd->flags & CMD_BLOCKING) return 1;
    if (cmd->proc != sortCommand && cmd->proc != migrateCommand &&
        cmd->proc != restoreCommand && cmd->proc != renameCommand && cmd->proc != renamenxCommand) {
        for (int i = 0; i < cmd->key_specs_num; i++) {
            if (cmd->key_specs[i].flags & CMD_KEY_INCOMPLETE) return 1;
        }
    }
    return 0;
}

static int aaCmdUsesGenericOptinSnapshot(const struct serverCommand *cmd) {
    if (!cmd || aaCmdIsGateExempt(cmd) || aaCmdIsOptinExcluded(cmd)) return 0;
    if (cmd->aa_crdt_write_id != 0) return 0;
    if (cmd->proc == setCommand || cmd->proc == setexCommand || cmd->proc == psetexCommand ||
        cmd->proc == delCommand || cmd->proc == unlinkCommand || cmd->proc == msetCommand ||
        cmd->proc == flushdbCommand || cmd->proc == flushallCommand ||
        cmd->proc == expireCommand || cmd->proc == expireatCommand ||
        cmd->proc == pexpireCommand || cmd->proc == pexpireatCommand || cmd->proc == persistCommand ||
        cmd->proc == restoreCommand || cmd->proc == setnxCommand ||
        cmd->proc == renameCommand || cmd->proc == renamenxCommand ||
        cmd->proc == migrateCommand) {
        return 0;
    }
    if (cmd->proc == msetnxCommand) return server.aa_unsafe_nx_predicates != 0;
    return server.aa_lww_fallback_on_collections != 0;
}

int aaCollectMutatedKeys(struct serverCommand *cmd, robj **argv, int argc, sds **out_keys, size_t *out_count) {
    if (out_keys) *out_keys = NULL;
    if (out_count) *out_count = 0;
    if (!cmd || !argv || argc <= 0) return -1;

    getKeysResult res;
    initGetKeysResult(&res);
    /* Use key-specs (with getkeys_proc fallback for variable-flag/unknown specs such
     * as SORT, BITFIELD, and GEORADIUS) so CMD_KEY_* access flags are preserved. */
    int n = getKeysFromCommandWithSpecs(cmd, argv, argc, GET_KEYSPEC_DEFAULT, &res);
    if (n < 0) {
        getKeysFreeResult(&res);
        return -1;
    }
    if (n == 0) {
        getKeysFreeResult(&res);
        return 0;
    }

    const uint64_t write_mask =
        CMD_KEY_RW | CMD_KEY_OW | CMD_KEY_RM | CMD_KEY_UPDATE | CMD_KEY_INSERT | CMD_KEY_DELETE;
    sds *keys = zcalloc((size_t)n * sizeof(sds));
    size_t cnt = 0;
    for (int i = 0; i < n; i++) {
        uint64_t fl = res.keys[i].flags;
        if ((fl & CMD_KEY_NOT_KEY) || !(fl & write_mask)) continue;
        int pos = res.keys[i].pos;
        if (pos < 0 || pos >= argc || !argv[pos]) continue;
        robj *dec = sdsEncodedObject(argv[pos]) ? NULL : getDecodedObject(argv[pos]);
        sds ks = objectGetVal(dec ? dec : argv[pos]);
        int dup = 0;
        for (size_t j = 0; j < cnt; j++) {
            if (sdslen(keys[j]) == sdslen(ks) && memcmp(keys[j], ks, sdslen(ks)) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            keys[cnt++] = sdsdup(ks);
        }
        if (dec) decrRefCount(dec);
    }
    getKeysFreeResult(&res);
    if (cnt == 0) {
        zfree(keys);
        keys = NULL;
    }
    if (out_keys) *out_keys = keys;
    else if (keys) {
        for (size_t i = 0; i < cnt; i++) sdsfree(keys[i]);
        zfree(keys);
    }
    if (out_count) *out_count = cnt;
    return (int)cnt;
}

static uint64_t aaEstimateMigrateTicks(struct serverCommand *cmd, robj **argv, int argc) {
    int is_copy = 0;
    for (int j = 6; j < argc; j++) {
        robj *od = sdsEncodedObject(argv[j]) ? NULL : getDecodedObject(argv[j]);
        sds os = objectGetVal(od ? od : argv[j]);
        if (!strcasecmp(os, "keys")) {
            if (od) decrRefCount(od);
            break;
        } else if (!strcasecmp(os, "auth")) {
            j++;
        } else if (!strcasecmp(os, "auth2")) {
            j += 2;
        } else if (!strcasecmp(os, "copy")) {
            is_copy = 1;
        }
        if (od) decrRefCount(od);
    }
    if (is_copy) return 0;
    getKeysResult res;
    initGetKeysResult(&res);
    int n = migrateGetKeys(cmd, argv, argc, &res);
    getKeysFreeResult(&res);
    if (n < 0) return UINT64_MAX;
    return (uint64_t)n;
}

static uint64_t aaEstimateCmdHlcTicksFor(struct serverCommand *cmd, robj **argv, int argc) {
    if (!cmd || aaCmdIsGateExempt(cmd)) return 0;
    if (cmd->aa_crdt_write_id != 0) return 1;
    if (cmd->proc == delCommand || cmd->proc == unlinkCommand) {
        return (uint64_t)(argc > 1 ? argc - 1 : 0);
    }
    if (cmd->proc == msetCommand) {
        return (uint64_t)(argc > 1 ? (argc - 1) / 2 : 0);
    }
    if (cmd->proc == msetnxCommand) {
        if (!server.aa_unsafe_nx_predicates) return 0;
        return (uint64_t)(argc > 1 ? (argc - 1) / 2 : 0);
    }
    if (cmd->proc == renameCommand || cmd->proc == renamenxCommand) {
        return server.aa_unsafe_nx_predicates ? 2ULL : 0ULL;
    }
    if (cmd->proc == migrateCommand) {
        if (!server.aa_lww_fallback_on_collections) return 0;
        return aaEstimateMigrateTicks(cmd, argv, argc);
    }
    if (cmd->proc == flushdbCommand || cmd->proc == flushallCommand ||
        cmd->proc == setCommand || cmd->proc == setexCommand || cmd->proc == psetexCommand ||
        cmd->proc == expireCommand || cmd->proc == expireatCommand ||
        cmd->proc == pexpireCommand || cmd->proc == pexpireatCommand ||
        cmd->proc == persistCommand || cmd->proc == restoreCommand) {
        return 1ULL;
    }
    if (cmd->proc == setnxCommand) {
        return server.aa_unsafe_nx_predicates ? 1ULL : 0ULL;
    }
    if (aaCmdIsOptinExcluded(cmd) || !server.aa_lww_fallback_on_collections) return 0;
    size_t cnt = 0;
    int rc = aaCollectMutatedKeys(cmd, argv, argc, NULL, &cnt);
    if (rc < 0) return UINT64_MAX;
    return (uint64_t)cnt;
}

uint64_t aaEstimateCommandHlcTicks(client *c) {
    if (!c || !c->cmd) return 0;
    return aaEstimateCmdHlcTicksFor(c->cmd, c->argv, c->argc);
}

int aaCanReserveCommandHlc(client *c, int is_exec) {
    uint64_t needed = 0;
    if (!server.aa_enabled || !c) return 1;
    if (!is_exec && c->aa && c->aa->multi_batch_active) {
        if (c->aa->multi_batch_hlc != 0) return 1;
        needed = 1;
    } else if (is_exec && c->mstate) {
        if (aaCanEmitMultiBatch(c)) {
            needed = 1;
        } else {
            for (int i = 0; i < c->mstate->count; i++) {
                multiCmd *mc = &c->mstate->commands[i];
                uint64_t t = aaEstimateCmdHlcTicksFor(mc->cmd, mc->argv, mc->argc);
                if (t > UINT64_MAX - needed) {
                    needed = UINT64_MAX;
                    break;
                }
                needed += t;
            }
        }
    } else {
        needed = aaEstimateCommandHlcTicks(c);
    }
    return hlcCanReserveLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, needed);
}

/* ---------- AA_OP_MULTI (0x09) Envelope & Atomic Batch Helpers ---------- */

void aaMultiFreeSubOps(aaMultiSubOp *ops, size_t count) {
    if (!ops) return;
    for (size_t i = 0; i < count; i++) {
        if (ops[i].sub_argv) {
            for (uint16_t j = 0; j < ops[i].sub_argc; j++) {
                if (ops[i].sub_argv[j]) decrRefCount(ops[i].sub_argv[j]);
            }
            zfree(ops[i].sub_argv);
        }
        if (ops[i].restore_newval) {
            decrRefCount(ops[i].restore_newval);
        }
    }
    zfree(ops);
}

void aaMultiFreeClientBatch(client *c) {
    if (!c || !c->aa) return;
    aaClientState *aas = c->aa;
    if (aas->multi_batch) {
        aaMultiFreeSubOps(aas->multi_batch, aas->multi_batch_count);
        aas->multi_batch = NULL;
    }
    aas->multi_batch_count = 0;
    aas->multi_batch_cap = 0;
    aas->multi_batch_hlc = 0;
    aas->multi_batch_active = 0;
    aas->multi_batch_overflowed = 0;
}

void aaMultiBeginClientBatch(client *c) {
    if (!c) return;
    aaClientState *aas = aaEnsureClientState(c);
    aaMultiFreeClientBatch(c);
    aas->multi_batch_active = 1;
}

int aaMultiEnsureBatchHlc(aaClientState *aas, uint64_t *out_hlc) {
    if (!aas) return C_ERR;
    if (aas->multi_batch_hlc == 0) {
        int stalled = 0;
        uint64_t hlc = aaNextLocalHlc(&stalled);
        if (stalled || hlc == 0) return C_ERR;
        aas->multi_batch_hlc = hlc;
    }
    if (out_hlc) *out_hlc = aas->multi_batch_hlc;
    return C_OK;
}

static robj *aaMultiCloneArgObj(robj *o) {
    if (!o) return NULL;
    if (o->refcount == OBJ_STATIC_REFCOUNT) {
        sds s = objectGetVal(o);
        return createStringObject(s, sdslen(s));
    }
    incrRefCount(o);
    return o;
}

static void aaMultiBatchAppendRaw(client *c,
                                  uint8_t op_type,
                                  uint8_t crdt_type_id,
                                  uint16_t flags,
                                  uint64_t val_hlc,
                                  robj **argv,
                                  int argc,
                                  int is_keepttl) {
    if (!c || !c->aa || !c->aa->multi_batch_active || !argv || argc <= 0 || argc > (int)AA_MULTI_MAX_SUB_ARGC) {
        return;
    }
    aaClientState *aas = c->aa;
    if (aas->multi_batch_count >= aas->multi_batch_cap) {
        size_t ncap = aas->multi_batch_cap ? (aas->multi_batch_cap * 2) : 8;
        if (ncap > AA_MULTI_MAX_SUBOPS) ncap = AA_MULTI_MAX_SUBOPS;
        if (aas->multi_batch_count >= ncap) {
            aas->multi_batch_overflowed = 1;
            serverLog(LL_WARNING, "AA: Batch exceeded AA_MULTI_MAX_SUBOPS=%u; will fall back to per-key emit", AA_MULTI_MAX_SUBOPS);
            return;
        }
        aas->multi_batch = zrealloc(aas->multi_batch, ncap * sizeof(*aas->multi_batch));
        aas->multi_batch_cap = ncap;
    }
    aaMultiSubOp *dst = &aas->multi_batch[aas->multi_batch_count++];
    memset(dst, 0, sizeof(*dst));
    dst->sub_op_type = op_type;
    dst->sub_crdt_type_id = crdt_type_id;
    dst->sub_flags = flags;
    dst->sub_val_hlc = val_hlc;
    dst->sub_argc = (uint16_t)argc;
    dst->is_keepttl = is_keepttl;
    dst->sub_argv = zmalloc(sizeof(robj *) * (size_t)argc);
    for (int i = 0; i < argc; i++) {
        dst->sub_argv[i] = aaMultiCloneArgObj(argv[i]);
    }
}

void aaMultiBatchAppendCrdt(client *c, uint8_t op_type, uint8_t crdt_type_id, robj *key, robj *delta_frame) {
    if (!key || !delta_frame) return;
    robj *sub[2] = {key, delta_frame};
    aaMultiBatchAppendRaw(c, op_type, crdt_type_id, 0, 0, sub, 2, 0);
}

int aaMultiEncode(const aaMultiSubOp *ops, size_t count, sds *out_payload) {
    if (out_payload) *out_payload = NULL;
    if (!ops || count == 0 || count > AA_MULTI_MAX_SUBOPS || !out_payload) return C_ERR;

    size_t total = AA_MULTI_HDR_BYTES;
    for (size_t i = 0; i < count; i++) {
        const aaMultiSubOp *op = &ops[i];
        if (op->sub_op_type < AA_OP_LWW_BLIND || op->sub_op_type > AA_OP_CRDT_STATE) return C_ERR;
        int is_crdt = (op->sub_op_type == AA_OP_CRDT_DELTA || op->sub_op_type == AA_OP_CRDT_STATE);
        if ((is_crdt && op->sub_crdt_type_id == 0) || (!is_crdt && op->sub_crdt_type_id != 0)) return C_ERR;
        if ((op->sub_flags & ~AA_FLAG_HAS_VAL_HLC) != 0) return C_ERR;
        if (!(op->sub_flags & AA_FLAG_HAS_VAL_HLC) && op->sub_val_hlc != 0) return C_ERR;
        if (op->sub_argc == 0 || op->sub_argc > AA_MULTI_MAX_SUB_ARGC || !op->sub_argv) return C_ERR;
        if (AA_MULTI_MAX_BYTES - total < AA_MULTI_SUBOP_HDR_BYTES) return C_ERR;
        total += AA_MULTI_SUBOP_HDR_BYTES;
        for (uint16_t j = 0; j < op->sub_argc; j++) {
            robj *a = op->sub_argv[j];
            if (!a) return C_ERR;
            char sbuf[LONG_STR_SIZE];
            const char *ptr = NULL;
            size_t alen = 0;
            aaObjBytesForTie(a, sbuf, &ptr, &alen);
            if (alen > UINT32_MAX || AA_MULTI_MAX_BYTES - total < 4 || AA_MULTI_MAX_BYTES - total - 4 < alen) {
                return C_ERR;
            }
            total += 4 + alen;
        }
    }

    sds buf = sdsnewlen(NULL, total);
    uint8_t *p = (uint8_t *)buf;
    aaPutLE32(p, AA_MULTI_MAGIC); p += 4;
    aaPutLE32(p, (uint32_t)count); p += 4;
    aaPutLE32(p, 0); p += 4;
    for (size_t i = 0; i < count; i++) {
        const aaMultiSubOp *op = &ops[i];
        *p++ = op->sub_op_type;
        *p++ = op->sub_crdt_type_id;
        aaPutLE16(p, op->sub_flags); p += 2;
        aaPutLE64(p, op->sub_val_hlc); p += 8;
        aaPutLE16(p, op->sub_argc); p += 2;
        aaPutLE16(p, 0); p += 2;
        for (uint16_t j = 0; j < op->sub_argc; j++) {
            char sbuf[LONG_STR_SIZE];
            const char *ptr = NULL;
            size_t alen = 0;
            aaObjBytesForTie(op->sub_argv[j], sbuf, &ptr, &alen);
            aaPutLE32(p, (uint32_t)alen); p += 4;
            if (alen > 0) {
                memcpy(p, ptr, alen);
                p += alen;
            }
        }
    }
    *out_payload = buf;
    return C_OK;
}

int aaMultiDecodeAndValidate(const char *data, size_t len, aaMultiSubOp **out_ops, size_t *out_count) {
    if (out_ops) *out_ops = NULL;
    if (out_count) *out_count = 0;
    if (!data || len < AA_MULTI_HDR_BYTES || len > AA_MULTI_MAX_BYTES) return C_ERR;

    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    uint32_t magic = aaGetLE32(p + off); off += 4;
    uint32_t sub_count = aaGetLE32(p + off); off += 4;
    uint32_t flags = aaGetLE32(p + off); off += 4;
    if (magic != AA_MULTI_MAGIC || flags != 0 || sub_count == 0 || sub_count > AA_MULTI_MAX_SUBOPS) {
        return C_ERR;
    }

    aaMultiSubOp *ops = zcalloc((size_t)sub_count * sizeof(*ops));
    for (uint32_t i = 0; i < sub_count; i++) {
        if (len - off < AA_MULTI_SUBOP_HDR_BYTES) {
            aaMultiFreeSubOps(ops, i);
            return C_ERR;
        }
        uint8_t op_type = p[off++];
        uint8_t crdt_id = p[off++];
        uint16_t sflags = aaGetLE16(p + off); off += 2;
        uint64_t val_hlc = aaGetLE64(p + off); off += 8;
        uint16_t sargc = aaGetLE16(p + off); off += 2;
        uint16_t reserved = aaGetLE16(p + off); off += 2;
        if (op_type < AA_OP_LWW_BLIND || op_type > AA_OP_CRDT_STATE || reserved != 0) {
            aaMultiFreeSubOps(ops, i);
            return C_ERR;
        }
        int is_crdt = (op_type == AA_OP_CRDT_DELTA || op_type == AA_OP_CRDT_STATE);
        if ((is_crdt && crdt_id == 0) || (!is_crdt && crdt_id != 0)) {
            aaMultiFreeSubOps(ops, i);
            return C_ERR;
        }
        if ((sflags & ~AA_FLAG_HAS_VAL_HLC) != 0 ||
            (!(sflags & AA_FLAG_HAS_VAL_HLC) && val_hlc != 0) ||
            sargc == 0 || sargc > AA_MULTI_MAX_SUB_ARGC) {
            aaMultiFreeSubOps(ops, i);
            return C_ERR;
        }
        ops[i].sub_op_type = op_type;
        ops[i].sub_crdt_type_id = crdt_id;
        ops[i].sub_flags = sflags;
        ops[i].sub_val_hlc = val_hlc;
        ops[i].sub_argc = sargc;
        ops[i].sub_argv = zcalloc((size_t)sargc * sizeof(robj *));
        for (uint16_t j = 0; j < sargc; j++) {
            if (len - off < 4) {
                aaMultiFreeSubOps(ops, i + 1);
                return C_ERR;
            }
            uint32_t alen = aaGetLE32(p + off); off += 4;
            if ((size_t)alen > len - off) {
                aaMultiFreeSubOps(ops, i + 1);
                return C_ERR;
            }
            ops[i].sub_argv[j] = createStringObject((const char *)(p + off), (size_t)alen);
            off += (size_t)alen;
        }
    }
    if (off != len) {
        aaMultiFreeSubOps(ops, sub_count);
        return C_ERR;
    }
    if (out_ops) *out_ops = ops;
    else aaMultiFreeSubOps(ops, sub_count);
    if (out_count) *out_count = (size_t)sub_count;
    return C_OK;
}

static int aaExtractMultiFirstSlot(const char *data, size_t len) {
    if (!server.cluster_enabled || !data || len < AA_MULTI_HDR_BYTES + AA_MULTI_SUBOP_HDR_BYTES) return -1;
    const uint8_t *p = (const uint8_t *)data;
    if (aaGetLE32(p) != AA_MULTI_MAGIC) return -1;
    uint32_t sub_count = aaGetLE32(p + 4);
    if (sub_count == 0 || sub_count > AA_MULTI_MAX_SUBOPS) return -1;
    size_t off = AA_MULTI_HDR_BYTES;
    uint8_t op_type = p[off];
    uint16_t sargc = aaGetLE16(p + off + 12);
    off += AA_MULTI_SUBOP_HDR_BYTES;
    int key_idx = (op_type == AA_OP_CRDT_DELTA || op_type == AA_OP_CRDT_STATE) ? 0 : 1;
    if (sargc <= key_idx) return -1;
    for (int i = 0; i <= key_idx; i++) {
        if (len - off < 4) return -1;
        uint32_t alen = aaGetLE32(p + off); off += 4;
        if ((size_t)alen > len - off) return -1;
        if (i == key_idx) {
            return (int)keyHashSlot((const char *)(p + off), (int)alen);
        }
        off += (size_t)alen;
    }
    return -1;
}

typedef struct aaMultiKeyTrack {
    sds key;
    uint8_t flags; /* 1=crdt, 2=restore, 4=ttl_or_persist, 8=other */
    uint8_t count;
} aaMultiKeyTrack;

static aaMultiKeyTrack *aaMultiTrackFindOrAdd(aaMultiKeyTrack **arr, size_t *cnt, size_t *cap, sds k) {
    for (size_t i = 0; i < *cnt; i++) {
        if (sdslen((*arr)[i].key) == sdslen(k) && memcmp((*arr)[i].key, k, sdslen(k)) == 0) {
            return &(*arr)[i];
        }
    }
    if (*cnt >= *cap) {
        size_t ncap = *cap ? (*cap * 2) : 16;
        *arr = zrealloc(*arr, ncap * sizeof(**arr));
        *cap = ncap;
    }
    aaMultiKeyTrack *t = &(*arr)[(*cnt)++];
    t->key = sdsdup(k);
    t->flags = 0;
    t->count = 0;
    return t;
}

static void aaMultiTrackFree(aaMultiKeyTrack *arr, size_t cnt) {
    if (!arr) return;
    for (size_t i = 0; i < cnt; i++) sdsfree(arr[i].key);
    zfree(arr);
}

static int aaCmdIsTtlOrPersist(const struct serverCommand *cmd) {
    return cmd && (cmd->proc == expireCommand || cmd->proc == expireatCommand ||
                   cmd->proc == pexpireCommand || cmd->proc == pexpireatCommand ||
                   cmd->proc == persistCommand);
}

int aaCanEmitMultiBatch(client *c) {
    if (!server.aa_enabled || !c || !c->mstate || c->mstate->count <= 0) return 0;
    if (c->id == CLIENT_ID_AOF || c->flag.icr_peer || c->flag.primary || c->slot_migration_job) return 0;

    if (server.aa_outbound_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_outbound_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            client *peer = ln->value;
            if (!peer || peer->flag.close_asap || peer->flag.close_after_reply) continue;
            if (!peer->aa || !peer->aa->peer_has_caps || !(peer->aa->peer_negotiated_caps & AA_CAP_MULTI)) {
                return 0;
            }
        }
    }
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (!link || link->retired) continue;
            if (!link->has_caps_negotiated || !(link->negotiated_caps & AA_CAP_MULTI)) {
                return 0;
            }
        }
    }
    if (server.aa_fullsync_senders) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_fullsync_senders, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaFullSyncSender *s = ln->value;
            if (!s || s->aborted) continue;
            if (!s->peer || !s->peer->aa || !s->peer->aa->peer_has_caps ||
                !(s->peer->aa->peer_negotiated_caps & AA_CAP_MULTI)) {
                return 0;
            }
        }
    }

    int batch_slot = -1;
    size_t est_ops = 0;
    size_t est_bytes = AA_MULTI_HDR_BYTES;
    aaMultiKeyTrack *tracks = NULL;
    size_t tcnt = 0, tcap = 0;
    int ok = 1;

    for (int i = 0; i < c->mstate->count; i++) {
        multiCmd *mc = &c->mstate->commands[i];
        struct serverCommand *cmd = mc->cmd;
        if (!cmd) continue;
        if (cmd->proc == selectCommand || cmd->proc == flushdbCommand ||
            cmd->proc == flushallCommand || cmd->proc == migrateCommand ||
            cmd->proc == swapdbCommand || cmd->proc == copyCommand ||
            cmd->proc == moveCommand) {
            ok = 0;
            break;
        }
        uint8_t crdt_id = cmd->aa_crdt_write_id;
        if (crdt_id == 0 && aaCmdIsGateExempt(cmd)) continue;
        if (crdt_id != 0) {
            if (!aa_hooks.has_explicit_classify || !aa_hooks.has_explicit_classify(crdt_id)) {
                ok = 0;
                break;
            }
            if (mc->argc < 2 || !mc->argv[1]) {
                ok = 0;
                break;
            }
            robj *kdec = sdsEncodedObject(mc->argv[1]) ? NULL : getDecodedObject(mc->argv[1]);
            sds ks = objectGetVal(kdec ? kdec : mc->argv[1]);
            if (server.cluster_enabled) {
                int sl = (int)keyHashSlot(ks, (int)sdslen(ks));
                if (batch_slot == -1) batch_slot = sl;
                else if (batch_slot != sl) {
                    if (kdec) decrRefCount(kdec);
                    ok = 0;
                    break;
                }
            }
            aaMultiKeyTrack *tk = aaMultiTrackFindOrAdd(&tracks, &tcnt, &tcap, ks);
            if (kdec) decrRefCount(kdec);
            tk->flags |= 1;
            if (tk->count < 255) tk->count++;
            if (tk->count > 1) {
                ok = 0;
                break;
            }
            est_ops++;
            if (AA_MULTI_SUBOP_HDR_BYTES + 128 > AA_MULTI_MAX_BYTES - est_bytes) {
                ok = 0;
                break;
            }
            est_bytes += AA_MULTI_SUBOP_HDR_BYTES + 128;
        } else {
            sds *keys = NULL;
            size_t kcnt = 0;
            if (aaCollectMutatedKeys(cmd, mc->argv, mc->argc, &keys, &kcnt) < 0) {
                ok = 0;
                break;
            }
            uint8_t kflag = (cmd->proc == restoreCommand) ? 2 : (aaCmdIsTtlOrPersist(cmd) ? 4 : 8);
            for (size_t ki = 0; ki < kcnt; ki++) {
                if (server.cluster_enabled) {
                    int sl = (int)keyHashSlot(keys[ki], (int)sdslen(keys[ki]));
                    if (batch_slot == -1) batch_slot = sl;
                    else if (batch_slot != sl) {
                        ok = 0;
                        break;
                    }
                }
                aaMultiKeyTrack *tk = aaMultiTrackFindOrAdd(&tracks, &tcnt, &tcap, keys[ki]);
                tk->flags |= kflag;
                if (tk->count < 255) tk->count++;
                if ((tk->flags & 1) && tk->count > 1) {
                    ok = 0;
                    break;
                }
                if ((tk->flags & 2) && (tk->flags & 4)) {
                    ok = 0;
                    break;
                }
                est_ops++;
                size_t klen = sdslen(keys[ki]);
                if (klen > AA_MULTI_MAX_BYTES || AA_MULTI_SUBOP_HDR_BYTES + 16 > AA_MULTI_MAX_BYTES - klen ||
                    AA_MULTI_SUBOP_HDR_BYTES + 16 + klen > AA_MULTI_MAX_BYTES - est_bytes) {
                    ok = 0;
                    break;
                }
                est_bytes += AA_MULTI_SUBOP_HDR_BYTES + 16 + klen;
            }
            if (keys) {
                for (size_t ki = 0; ki < kcnt; ki++) sdsfree(keys[ki]);
                zfree(keys);
            }
            if (!ok) break;
            for (int aj = 0; aj < mc->argc; aj++) {
                if (mc->argv[aj]) {
                    char sb[LONG_STR_SIZE];
                    const char *ptr = NULL;
                    size_t al = 0;
                    aaObjBytesForTie(mc->argv[aj], sb, &ptr, &al);
                    if (al > AA_MULTI_MAX_BYTES || al > SIZE_MAX - 4 ||
                        al + 4 > AA_MULTI_MAX_BYTES - est_bytes) {
                        ok = 0;
                        break;
                    }
                    est_bytes += al + 4;
                }
            }
        }
        if (!ok || est_ops > AA_MULTI_MAX_SUBOPS || est_bytes > AA_MULTI_MAX_BYTES) {
            ok = 0;
            break;
        }
    }
    aaMultiTrackFree(tracks, tcnt);
    return ok;
}

static sds aaMultiSubOpKeySds(const aaMultiSubOp *op, robj **out_dec) {
    if (out_dec) *out_dec = NULL;
    int key_idx = (op->sub_op_type == AA_OP_CRDT_DELTA || op->sub_op_type == AA_OP_CRDT_STATE) ? 0 : 1;
    if (op->sub_argc <= key_idx || !op->sub_argv[key_idx]) return NULL;
    robj *ko = op->sub_argv[key_idx];
    robj *dec = sdsEncodedObject(ko) ? NULL : getDecodedObject(ko);
    if (out_dec) *out_dec = dec;
    return objectGetVal(dec ? dec : ko);
}

static void aaMultiFlushEmitKeyFromDb(serverDb *db,
                                      uint64_t hlc,
                                      uint16_t reg,
                                      sds ksds,
                                      aaMultiSubOp **out_ops,
                                      size_t *out_cnt,
                                      size_t *out_cap) {
    if (*out_cnt >= *out_cap) {
        size_t ncap = *out_cap ? (*out_cap * 2) : 8;
        *out_ops = zrealloc(*out_ops, ncap * sizeof(**out_ops));
        *out_cap = ncap;
    }
    aaMultiSubOp *dst = &(*out_ops)[(*out_cnt)++];
    memset(dst, 0, sizeof(*dst));
    robj *kobj = createStringObject(ksds, sdslen(ksds));
    robj *val = dbFind(db, ksds);
    if (!val) {
        aaTtlMetaDelete(db, ksds, sdslen(ksds));
        aaTombstoneRecord(db, ksds, sdslen(ksds), hlc, reg, 0);
        dst->sub_op_type = AA_OP_TOMBSTONE;
        dst->sub_argc = 2;
        dst->sub_argv = zmalloc(sizeof(robj *) * 2);
        dst->sub_argv[0] = aaMultiCloneArgObj(shared.del);
        dst->sub_argv[1] = kobj;
        return;
    }
    aaTombstoneRemove(db, ksds, sdslen(ksds));
    aaTtlMetaDelete(db, ksds, sdslen(ksds));
    aaStampKeyMeta(val, hlc, reg, 0);
    long long exp = objectGetExpire(val);
    if (val->type == OBJ_STRING) {
        dst->sub_op_type = AA_OP_LWW_BLIND;
        if (exp != EXPIRY_NONE) {
            dst->sub_argc = 5;
            dst->sub_argv = zmalloc(sizeof(robj *) * 5);
            dst->sub_argv[0] = aaMultiCloneArgObj(shared.set);
            dst->sub_argv[1] = kobj;
            dst->sub_argv[2] = aaMultiCloneArgObj(val);
            dst->sub_argv[3] = aaMultiCloneArgObj(shared.pxat);
            dst->sub_argv[4] = createStringObjectFromLongLong(exp);
        } else {
            dst->sub_argc = 3;
            dst->sub_argv = zmalloc(sizeof(robj *) * 3);
            dst->sub_argv[0] = aaMultiCloneArgObj(shared.set);
            dst->sub_argv[1] = kobj;
            dst->sub_argv[2] = aaMultiCloneArgObj(val);
        }
    } else {
        rio payload;
        createDumpPayload(&payload, val, kobj, db->id);
        robj *dump_obj = createStringObject(payload.io.buffer.ptr, sdslen(payload.io.buffer.ptr));
        sdsfree(payload.io.buffer.ptr);
        dst->sub_op_type = AA_OP_LWW_BLIND;
        dst->sub_argc = 6;
        dst->sub_argv = zmalloc(sizeof(robj *) * 6);
        dst->sub_argv[0] = createStringObject("RESTORE", 7);
        dst->sub_argv[1] = kobj;
        dst->sub_argv[2] = createStringObjectFromLongLong(exp != EXPIRY_NONE ? exp : 0);
        dst->sub_argv[3] = dump_obj;
        dst->sub_argv[4] = createStringObject("REPLACE", 7);
        dst->sub_argv[5] = aaMultiCloneArgObj(shared.absttl);
    }
}

void aaMultiFlushClientBatch(client *c) {
    if (!c || !c->aa || !c->aa->multi_batch_active) return;
    aaClientState *aas = c->aa;
    if (aas->multi_batch_count == 0 || aas->multi_batch_hlc == 0) {
        aaMultiFreeClientBatch(c);
        return;
    }

    uint64_t hlc = aas->multi_batch_hlc;
    uint16_t reg = (uint16_t)server.aa_deployment_id;
    uint16_t dbid = (uint16_t)c->db->id;

    typedef struct aaCoalEntry {
        sds key;
        size_t first_idx;
        size_t last_idx;
        int has_set;
        int has_crdt;
    } aaCoalEntry;
    aaCoalEntry *entries = NULL;
    size_t ecnt = 0, ecap = 0;

    for (size_t i = 0; i < aas->multi_batch_count; i++) {
        aaMultiSubOp *op = &aas->multi_batch[i];
        robj *kdec = NULL;
        sds ks = aaMultiSubOpKeySds(op, &kdec);
        if (!ks) {
            if (kdec) decrRefCount(kdec);
            continue;
        }
        size_t pos = ecnt;
        for (size_t ei = 0; ei < ecnt; ei++) {
            if (sdslen(entries[ei].key) == sdslen(ks) && memcmp(entries[ei].key, ks, sdslen(ks)) == 0) {
                pos = ei;
                break;
            }
        }
        if (pos == ecnt) {
            if (ecnt >= ecap) {
                size_t ncap = ecap ? (ecap * 2) : 16;
                entries = zrealloc(entries, ncap * sizeof(*entries));
                ecap = ncap;
            }
            entries[ecnt].key = sdsdup(ks);
            entries[ecnt].first_idx = i;
            entries[ecnt].last_idx = i;
            entries[ecnt].has_set = 0;
            entries[ecnt].has_crdt = 0;
            ecnt++;
        } else {
            entries[pos].last_idx = i;
        }
        if (op->sub_op_type == AA_OP_CRDT_DELTA || op->sub_op_type == AA_OP_CRDT_STATE) {
            entries[pos].has_crdt = 1;
        } else if (op->sub_op_type == AA_OP_LWW_BLIND && op->sub_argc >= 3 && aaStrEq(op->sub_argv[0], "set")) {
            entries[pos].has_set = 1;
        } else if (op->sub_op_type == AA_OP_TOMBSTONE) {
            entries[pos].has_set = 0;
        }
        if (kdec) decrRefCount(kdec);
    }

    aaMultiSubOp *final_ops = NULL;
    size_t fcnt = 0, fcap = 0;
    for (size_t ei = 0; ei < ecnt; ei++) {
        aaCoalEntry *ce = &entries[ei];
        aaMultiSubOp *last = &aas->multi_batch[ce->last_idx];
        if (ce->has_crdt) {
            if (fcnt >= fcap) {
                size_t ncap = fcap ? (fcap * 2) : 8;
                final_ops = zrealloc(final_ops, ncap * sizeof(*final_ops));
                fcap = ncap;
            }
            aaMultiSubOp *dst = &final_ops[fcnt++];
            memset(dst, 0, sizeof(*dst));
            dst->sub_op_type = last->sub_op_type;
            dst->sub_crdt_type_id = last->sub_crdt_type_id;
            dst->sub_flags = last->sub_flags;
            dst->sub_val_hlc = last->sub_val_hlc;
            dst->sub_argc = last->sub_argc;
            dst->sub_argv = zmalloc(sizeof(robj *) * (size_t)last->sub_argc);
            for (uint16_t j = 0; j < last->sub_argc; j++) {
                dst->sub_argv[j] = aaMultiCloneArgObj(last->sub_argv[j]);
            }
        } else if (ce->has_set || last->sub_op_type == AA_OP_TOMBSTONE ||
                   (last->sub_op_type == AA_OP_LWW_BLIND && last->sub_argc >= 3 && aaStrEq(last->sub_argv[0], "set"))) {
            /* Post-EXEC DB read implements exact SET+PEXPIRE, SET+PERSIST,
             * SET+SET(KEEPTTL), DEL+SET, and SET+DEL coalescing with zero dropped values. */
            aaMultiFlushEmitKeyFromDb(c->db, hlc, reg, ce->key, &final_ops, &fcnt, &fcap);
        } else {
            /* Standalone RESTORE, TTL_ONLY, or PERSIST (apply metadata for final op). */
            if (last->sub_op_type == AA_OP_TTL_ONLY && last->sub_argc >= 2) {
                int is_persist = aaStrEq(last->sub_argv[0], "persist");
                aaTtlMetaSet(c->db, ce->key, sdslen(ce->key), hlc, reg, (uint8_t)is_persist);
                robj *cur = dbFind(c->db, ce->key);
                aaKeyMeta *km = cur ? aaGetKeyMeta(cur) : NULL;
                if (km) {
                    if (km->hlc == 0) km->hlc = hlc;
                    if (km->deployment_id == 0) km->deployment_id = reg;
                    km->flags |= AA_KEY_FLAG_HAS_TTL_META;
                }
            } else if (last->sub_op_type == AA_OP_LWW_BLIND && last->sub_argc >= 4 && aaStrEq(last->sub_argv[0], "restore")) {
                robj *cur = dbFind(c->db, ce->key);
                aaTombstoneRemove(c->db, ce->key, sdslen(ce->key));
                aaTtlMetaDelete(c->db, ce->key, sdslen(ce->key));
                if (cur) aaStampKeyMeta(cur, hlc, reg, 0);
            }
            if (fcnt >= fcap) {
                size_t ncap = fcap ? (fcap * 2) : 8;
                final_ops = zrealloc(final_ops, ncap * sizeof(*final_ops));
                fcap = ncap;
            }
            aaMultiSubOp *dst = &final_ops[fcnt++];
            memset(dst, 0, sizeof(*dst));
            dst->sub_op_type = last->sub_op_type;
            dst->sub_crdt_type_id = last->sub_crdt_type_id;
            dst->sub_flags = last->sub_flags;
            dst->sub_val_hlc = last->sub_val_hlc;
            dst->sub_argc = last->sub_argc;
            dst->sub_argv = zmalloc(sizeof(robj *) * (size_t)last->sub_argc);
            for (uint16_t j = 0; j < last->sub_argc; j++) {
                dst->sub_argv[j] = aaMultiCloneArgObj(last->sub_argv[j]);
            }
        }
    }

    for (size_t ei = 0; ei < ecnt; ei++) sdsfree(entries[ei].key);
    zfree(entries);

    if (fcnt > 0) {
        sds payload = NULL;
        int emit_multi = (!aas->multi_batch_overflowed && aaMultiEncode(final_ops, fcnt, &payload) == C_OK);
        if (emit_multi) {
            robj *pobj = createObject(OBJ_STRING, payload);
            robj *sub[1] = {pobj};
            aaEmitFrame(AA_OP_MULTI, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 1);
            decrRefCount(pobj);
        } else {
            if (payload) sdsfree(payload);
            serverLog(LL_WARNING,
                      "AA: Falling back from AA_OP_MULTI to per-key emit (sub_ops=%zu, overflowed=%d)",
                      fcnt, aas->multi_batch_overflowed);
            for (size_t fi = 0; fi < fcnt; fi++) {
                aaMultiSubOp *op = &final_ops[fi];
                uint16_t fflags = (uint16_t)(op->sub_flags & AA_FLAG_HAS_VAL_HLC);
                if (op->sub_op_type == AA_OP_CRDT_DELTA || op->sub_op_type == AA_OP_CRDT_STATE) {
                    fflags = (uint16_t)AA_FRAME_SET_CRDT_TYPE(fflags, op->sub_crdt_type_id);
                }
                aaEmitFrame(op->sub_op_type, dbid, fflags, hlc, reg, &server.aa_shard_id,
                            0, 0, op->sub_val_hlc, op->sub_argv, op->sub_argc);
            }
        }
    }
    aaMultiFreeSubOps(final_ops, fcnt);
    aaMultiFreeClientBatch(c);
}

static void aaEmitLwwValue(uint16_t dbid, uint16_t reg, uint64_t hlc, serverDb *db, robj *key, robj *val) {
    if (!db || !key || !val) return;
    sds ksds = objectGetVal(key);
    if (val->type != OBJ_STRING && !server.aa_lww_fallback_on_collections) {
        serverLog(LL_WARNING, "AA: Refusing non-string LWW emit for key '%s' without aa-lww-fallback-on-collections", ksds);
        return;
    }
    aaTombstoneRemove(db, ksds, sdslen(ksds));
    aaTtlMetaDelete(db, ksds, sdslen(ksds));
    aaStampKeyMeta(val, hlc, reg, 0);
    long long exp = objectGetExpire(val);
    if (val->type == OBJ_STRING) {
        if (exp != EXPIRY_NONE) {
            robj *pxat_val = createStringObjectFromLongLong(exp);
            robj *sub[5] = {shared.set, key, val, shared.pxat, pxat_val};
            aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 5);
            decrRefCount(pxat_val);
        } else {
            robj *sub[3] = {shared.set, key, val};
            aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 3);
        }
    } else {
        rio payload;
        createDumpPayload(&payload, val, key, dbid);
        robj *dump_obj = createStringObject(payload.io.buffer.ptr, sdslen(payload.io.buffer.ptr));
        sdsfree(payload.io.buffer.ptr);
        robj *ttl_obj = createStringObjectFromLongLong(exp != EXPIRY_NONE ? exp : 0);
        robj *restore_cmd = createStringObject("RESTORE", 7);
        robj *rep_obj = createStringObject("REPLACE", 7);
        robj *sub[6] = {restore_cmd, key, ttl_obj, dump_obj, rep_obj, shared.absttl};
        aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 6);
        decrRefCount(restore_cmd);
        decrRefCount(rep_obj);
        decrRefCount(dump_obj);
        decrRefCount(ttl_obj);
    }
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

    if (aaCmdIsGateExempt(c->cmd)) {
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
        if (!has_replace && !server.aa_unsafe_nx_predicates) {
            return AA_GATE_REJECT_FAIL_CLOSED;
        }
        if (!server.aa_lww_fallback_on_collections && c->argc >= 4) {
            robj *dec = sdsEncodedObject(c->argv[3]) ? NULL : getDecodedObject(c->argv[3]);
            sds dump_sds = objectGetVal(dec ? dec : c->argv[3]);
            uint16_t rdbver = 0;
            if (verifyDumpPayload((unsigned char *)dump_sds, sdslen(dump_sds), &rdbver) == C_OK) {
                rio io;
                rioInitWithBuffer(&io, dump_sds);
                int rtype = rdbLoadObjectType(&io);
                if (rtype < 0 || (rdbIsForeignVersion(rdbver) && rtype >= RDB_FOREIGN_TYPE_MIN) ||
                    rtype != RDB_TYPE_STRING) {
                    if (dec) decrRefCount(dec);
                    return AA_GATE_REJECT_FAIL_CLOSED;
                }
            }
            if (dec) decrRefCount(dec);
        }
        if (has_replace) return AA_GATE_ALLOW_LWW;
        server.aa_unsafe_fallback_total++;
        return AA_GATE_ALLOW_OPTIN_LWW;
    }

    if (c->cmd->proc == renameCommand || c->cmd->proc == renamenxCommand) {
        if (!server.aa_unsafe_nx_predicates) return AA_GATE_REJECT_FAIL_CLOSED;
        if (c->argc == 3 && c->db) {
            robj *sdec = sdsEncodedObject(c->argv[1]) ? NULL : getDecodedObject(c->argv[1]);
            robj *ddec = sdsEncodedObject(c->argv[2]) ? NULL : getDecodedObject(c->argv[2]);
            sds src_sds = objectGetVal(sdec ? sdec : c->argv[1]);
            sds dst_sds = objectGetVal(ddec ? ddec : c->argv[2]);
            robj *src = dbFind(c->db, src_sds);
            if (src) {
                aaKeyMeta *sm = aaGetKeyMeta(src);
                if ((sm && (sm->flags & AA_KEY_FLAG_IS_CRDT)) ||
                    (src->type != OBJ_STRING && !server.aa_lww_fallback_on_collections)) {
                    if (sdec) decrRefCount(sdec);
                    if (ddec) decrRefCount(ddec);
                    return AA_GATE_REJECT_FAIL_CLOSED;
                }
            }
            if (server.cluster_enabled &&
                keyHashSlot(src_sds, (int)sdslen(src_sds)) != keyHashSlot(dst_sds, (int)sdslen(dst_sds))) {
                if (sdec) decrRefCount(sdec);
                if (ddec) decrRefCount(ddec);
                return AA_GATE_REJECT_FAIL_CLOSED;
            }
            if (sdec) decrRefCount(sdec);
            if (ddec) decrRefCount(ddec);
        }
        server.aa_unsafe_fallback_total++;
        return AA_GATE_ALLOW_OPTIN_LWW;
    }

    if (c->cmd->proc == setnxCommand || c->cmd->proc == msetnxCommand) {
        if (server.aa_unsafe_nx_predicates) {
            server.aa_unsafe_fallback_total++;
            return AA_GATE_ALLOW_OPTIN_LWW;
        }
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    if (aaCmdIsOptinExcluded(c->cmd)) {
        return AA_GATE_REJECT_FAIL_CLOSED;
    }

    if (server.aa_lww_fallback_on_collections) {
        if (c->cmd->proc != migrateCommand) {
            size_t cnt = 0;
            if (aaCollectMutatedKeys(c->cmd, c->argv, c->argc, NULL, &cnt) < 0) {
                return AA_GATE_REJECT_FAIL_CLOSED;
            }
        }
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
    aaClientState *aas = aaEnsureClientState(c);
    aas->prev_expire = EXPIRY_NONE;
    if (aas->del_exists_bmp) {
        zfree(aas->del_exists_bmp);
        aas->del_exists_bmp = NULL;
        aas->del_exists_count = 0;
    }
    aaClearOptinSnapshot(aas);
    aas->pre_call_cmd = NULL;
    if (c->flag.icr_peer || c->flag.primary || c->id == CLIENT_ID_AOF || c->slot_migration_job) return;
    aas->pre_call_cmd = c->cmd;
    if ((c->cmd->proc == expireCommand || c->cmd->proc == expireatCommand ||
         c->cmd->proc == pexpireCommand || c->cmd->proc == pexpireatCommand ||
         c->cmd->proc == persistCommand) &&
        c->argc >= 2 && c->db) {
        robj *o = dbFind(c->db, objectGetVal(c->argv[1]));
        if (o) aas->prev_expire = objectGetExpire(o);
    } else if ((c->cmd->proc == delCommand || c->cmd->proc == unlinkCommand) &&
               c->argc >= 2 && c->db) {
        size_t nkeys = (size_t)(c->argc - 1);
        size_t nbytes = (nkeys + 7) / 8;
        aas->del_exists_bmp = zcalloc(nbytes);
        aas->del_exists_count = nkeys;
        for (size_t i = 0; i < nkeys; i++) {
            if (dbFind(c->db, objectGetVal(c->argv[i + 1])) != NULL) {
                aas->del_exists_bmp[i >> 3] |= (uint8_t)(1U << (i & 7));
            }
        }
    } else if (c->db && aaCmdUsesGenericOptinSnapshot(c->cmd)) {
        sds *keys = NULL;
        size_t cnt = 0;
        if (aaCollectMutatedKeys(c->cmd, c->argv, c->argc, &keys, &cnt) >= 0) {
            aas->optin_has_snapshot = 1;
            aas->optin_keys = keys;
            aas->optin_count = cnt;
            if (cnt > 0) {
                aas->optin_was_present = zcalloc(cnt);
                for (size_t i = 0; i < cnt; i++) {
                    if (dbFind(c->db, keys[i]) != NULL) aas->optin_was_present[i] = 1;
                }
            }
        }
    }
}

void aaAfterCommandCall(client *c, long long dirty_delta, int propagate_flags) {
    if (!server.aa_enabled || !c || !c->cmd) return;
    struct serverCommand *pre_cmd = (c->aa && c->aa->pre_call_cmd) ? c->aa->pre_call_cmd : NULL;
    if (c->aa) c->aa->pre_call_cmd = NULL;
    if (c->flag.icr_peer || c->flag.primary || c->slot_migration_job || c->id == CLIENT_ID_AOF) return;
    if ((dirty_delta <= 0 && c->cmd->proc != flushdbCommand && c->cmd->proc != flushallCommand) ||
        c->cmd->proc == pfcountCommand || c->cmd->proc == clusterCommand ||
        c->cmd->proc == aaframeCommand || c->cmd->proc == psyncAACommand || c->cmd->proc == fullsyncAACommand ||
        c->cmd->proc == aaCommand || c->cmd->proc == aaFetchMissingCommand ||
        !(c->cmd->flags & (CMD_WRITE | CMD_MAY_REPLICATE))) {
        if (c->aa) {
            aaClearOptinSnapshot(c->aa);
            if (c->aa->del_exists_bmp) {
                zfree(c->aa->del_exists_bmp);
                c->aa->del_exists_bmp = NULL;
                c->aa->del_exists_count = 0;
            }
        }
        return;
    }

    uint16_t reg = (uint16_t)server.aa_deployment_id;
    uint16_t dbid = (uint16_t)c->db->id;

    if (aa_hooks.on_local_mutation) {
        int stalled = 0;
        uint64_t hlc = aaNextLocalHlc(&stalled);
        if (stalled || aaHlcBorrowExhausted()) {
            serverLog(LL_WARNING, "AA: HLC borrow budget exhausted; refusing to emit duplicate HLC");
            if (c->aa) aaClearOptinSnapshot(c->aa);
            return;
        }
        if (aa_hooks.on_local_mutation(c, c->db->id, c->argv, c->argc, c->slot, hlc) == C_OK) {
            if (c->aa) aaClearOptinSnapshot(c->aa);
            return;
        }
        /* Hook declined: fall through to explicit branches below without reusing hlc. */
    }

    UNUSED(propagate_flags);

    if (c->cmd->proc == flushdbCommand || c->cmd->proc == flushallCommand) {
        int stalled = 0;
        uint64_t hlc = aaNextLocalHlc(&stalled);
        if (stalled) {
            server.aa_clock.borrow_stalls_total++;
            serverLog(LL_WARNING, "AA: HLC borrow budget exhausted before FLUSH emission");
            return;
        }
        if (c->cmd->proc == flushallCommand) {
            if (!server.cluster_enabled &&
                aaHlcCompare(hlc, reg, server.aa_global_hlc_flush, server.aa_global_flush_deployment) > 0) {
                server.aa_global_hlc_flush = hlc;
                server.aa_global_flush_deployment = reg;
            }
            serverDb *db;
            forEachCreatedDb(db) {
                if (aaHlcCompare(hlc, reg, db->aa_hlc_flush, db->aa_flush_deployment) > 0) {
                    db->aa_db_epoch++;
                    db->aa_hlc_flush = hlc;
                    db->aa_flush_deployment = reg;
                }
            }
        } else {
            if (aaHlcCompare(hlc, reg, c->db->aa_hlc_flush, c->db->aa_flush_deployment) > 0) {
                c->db->aa_db_epoch++;
                c->db->aa_hlc_flush = hlc;
                c->db->aa_flush_deployment = reg;
            }
        }
        robj *sub[1] = {c->argv[0]};
        aaEmitFrame(AA_OP_DB_EPOCH, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 1);
        return;
    }

    if (c->cmd->proc == migrateCommand || (pre_cmd && pre_cmd->proc == migrateCommand)) {
        if (c->argc < 2 || !aaStrEq(c->argv[0], "del")) {
            serverLog(LL_WARNING, "AA: Unexpected rewritten MIGRATE vector (argc=%d); skipping emit", c->argc);
            return;
        }
        for (int j = 1; j < c->argc; j++) {
            robj *kdec = sdsEncodedObject(c->argv[j]) ? NULL : getDecodedObject(c->argv[j]);
            sds ksds = objectGetVal(kdec ? kdec : c->argv[j]);
            int kstalled = 0;
            uint64_t khlc = aaNextLocalHlc(&kstalled);
            if (kstalled) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                serverLog(LL_WARNING, "AA: HLC stalled mid-MIGRATE at arg=%d/%d; remaining keys unemitted", j, c->argc - 1);
                if (kdec) decrRefCount(kdec);
                break;
            }
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), khlc, reg, 0);
            robj *sub[2] = {shared.del, c->argv[j]};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, khlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
            if (kdec) decrRefCount(kdec);
        }
        return;
    }

    if (c->cmd->proc == restoreCommand || (pre_cmd && pre_cmd->proc == restoreCommand)) {
        if (c->aa && c->aa->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(c->aa, &hlc) != C_OK) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                return;
            }
            if (c->argc == 2 && (aaStrEq(c->argv[0], "del") || aaStrEq(c->argv[0], "unlink"))) {
                robj *sub[2] = {shared.del, c->argv[1]};
                aaMultiBatchAppendRaw(c, AA_OP_TOMBSTONE, 0, 0, 0, sub, 2, 0);
            } else if (c->argc >= 2) {
                robj *val = dbFind(c->db, objectGetVal(c->argv[1]));
                if (val) {
                    long long exp = objectGetExpire(val);
                    rio payload;
                    createDumpPayload(&payload, val, c->argv[1], dbid);
                    robj *dump_obj = createStringObject(payload.io.buffer.ptr, sdslen(payload.io.buffer.ptr));
                    sdsfree(payload.io.buffer.ptr);
                    robj *ttl_obj = createStringObjectFromLongLong(exp != EXPIRY_NONE ? exp : 0);
                    robj *restore_cmd = createStringObject("RESTORE", 7);
                    robj *rep_obj = createStringObject("REPLACE", 7);
                    robj *sub[6] = {restore_cmd, c->argv[1], ttl_obj, dump_obj, rep_obj, shared.absttl};
                    aaMultiBatchAppendRaw(c, AA_OP_LWW_BLIND, 0, 0, 0, sub, 6, 0);
                    decrRefCount(restore_cmd);
                    decrRefCount(rep_obj);
                    decrRefCount(dump_obj);
                    decrRefCount(ttl_obj);
                }
            }
            return;
        }
        if (c->argc == 2 && (aaStrEq(c->argv[0], "del") || aaStrEq(c->argv[0], "unlink"))) {
            sds ksds = objectGetVal(c->argv[1]);
            int stalled = 0;
            uint64_t hlc = aaNextLocalHlc(&stalled);
            if (stalled) {
                server.aa_clock.borrow_stalls_total++;
                serverLog(LL_WARNING, "AA: HLC stalled before expired RESTORE REPLACE tombstone");
                return;
            }
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), hlc, reg, 0);
            robj *sub[2] = {shared.del, c->argv[1]};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
            return;
        }
        if (c->argc >= 2) {
            robj *val = dbFind(c->db, objectGetVal(c->argv[1]));
            if (val) {
                int stalled = 0;
                uint64_t hlc = aaNextLocalHlc(&stalled);
                if (stalled) {
                    server.aa_clock.borrow_stalls_total++;
                    serverLog(LL_WARNING, "AA: HLC stalled before RESTORE emit");
                    return;
                }
                aaEmitLwwValue(dbid, reg, hlc, c->db, c->argv[1], val);
            }
        }
        return;
    }

    if (c->aa && c->aa->optin_has_snapshot) {
        aaClientState *aas = c->aa;
        if (aas->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(aas, &hlc) != C_OK) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                aaClearOptinSnapshot(aas);
                return;
            }
            for (size_t i = 0; i < aas->optin_count; i++) {
                sds ksds = aas->optin_keys[i];
                robj *val = dbFind(c->db, ksds);
                robj kobj;
                initStaticStringObject(kobj, ksds);
                if (val != NULL) {
                    robj *sub[3] = {shared.set, &kobj, val};
                    aaMultiBatchAppendRaw(c, AA_OP_LWW_BLIND, 0, 0, 0, sub, 3, 0);
                } else if (aas->optin_was_present && aas->optin_was_present[i]) {
                    robj *sub[2] = {shared.del, &kobj};
                    aaMultiBatchAppendRaw(c, AA_OP_TOMBSTONE, 0, 0, 0, sub, 2, 0);
                }
            }
            aaClearOptinSnapshot(aas);
            return;
        }
        for (size_t i = 0; i < aas->optin_count; i++) {
            sds ksds = aas->optin_keys[i];
            robj *val = dbFind(c->db, ksds);
            robj kobj;
            initStaticStringObject(kobj, ksds);
            if (val != NULL) {
                int kstalled = 0;
                uint64_t khlc = aaNextLocalHlc(&kstalled);
                if (kstalled) {
                    server.aa_clock.borrow_stalls_total++;
                    server.aa_partial_mset_del_stall_total++;
                    serverLog(LL_WARNING, "AA: HLC stalled mid-optin emit at key=%zu/%zu", i, aas->optin_count);
                    break;
                }
                aaEmitLwwValue(dbid, reg, khlc, c->db, &kobj, val);
            } else if (aas->optin_was_present && aas->optin_was_present[i]) {
                int kstalled = 0;
                uint64_t khlc = aaNextLocalHlc(&kstalled);
                if (kstalled) {
                    server.aa_clock.borrow_stalls_total++;
                    server.aa_partial_mset_del_stall_total++;
                    serverLog(LL_WARNING, "AA: HLC stalled mid-optin tombstone at key=%zu/%zu", i, aas->optin_count);
                    break;
                }
                aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
                aaTombstoneRecord(c->db, ksds, sdslen(ksds), khlc, reg, 0);
                robj *sub[2] = {shared.del, &kobj};
                aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, khlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
            }
        }
        aaClearOptinSnapshot(aas);
        return;
    }

    if (c->cmd->proc == delCommand || c->cmd->proc == unlinkCommand) {
        aaClientState *aas = c->aa;
        if (!aas || !aas->del_exists_bmp) {
            serverLog(LL_WARNING, "AA: Missing DEL/UNLINK existence bitmap for db=%u; refusing silent omission", dbid);
            return;
        }
        if (aas->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(aas, &hlc) == C_OK) {
                for (int j = 1; j < c->argc; j++) {
                    size_t ki = (size_t)(j - 1);
                    if (ki >= aas->del_exists_count) continue;
                    if ((aas->del_exists_bmp[ki >> 3] & (uint8_t)(1U << (ki & 7))) == 0) continue;
                    robj *sub[2] = {shared.del, c->argv[j]};
                    aaMultiBatchAppendRaw(c, AA_OP_TOMBSTONE, 0, 0, 0, sub, 2, 0);
                }
            } else {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
            }
            zfree(aas->del_exists_bmp);
            aas->del_exists_bmp = NULL;
            aas->del_exists_count = 0;
            return;
        }
        for (int j = 1; j < c->argc; j++) {
            size_t ki = (size_t)(j - 1);
            if (ki >= aas->del_exists_count) continue;
            if ((aas->del_exists_bmp[ki >> 3] & (uint8_t)(1U << (ki & 7))) == 0) continue;
            sds ksds = objectGetVal(c->argv[j]);
            int kstalled = 0;
            uint64_t khlc = aaNextLocalHlc(&kstalled);
            if (kstalled) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                serverLog(LL_WARNING, "AA: HLC stalled mid-DEL/UNLINK at arg=%d/%d; remaining keys unemitted", j, c->argc - 1);
                break;
            }
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), khlc, reg, 0);
            robj *sub[2] = {shared.del, c->argv[j]};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, khlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
        }
        zfree(aas->del_exists_bmp);
        aas->del_exists_bmp = NULL;
        aas->del_exists_count = 0;
        return;
    }

    if (c->cmd->proc == msetCommand) {
        if (c->aa && c->aa->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(c->aa, &hlc) != C_OK) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                return;
            }
            for (int j = 1; j + 1 < c->argc; j += 2) {
                if (!dbFind(c->db, objectGetVal(c->argv[j]))) continue;
                robj *sub[3] = {shared.set, c->argv[j], c->argv[j + 1]};
                aaMultiBatchAppendRaw(c, AA_OP_LWW_BLIND, 0, 0, 0, sub, 3, 0);
            }
            return;
        }
        for (int j = 1; j + 1 < c->argc; j += 2) {
            sds ksds = objectGetVal(c->argv[j]);
            robj *val = dbFind(c->db, ksds);
            if (!val) continue;
            int kstalled = 0;
            uint64_t khlc = aaNextLocalHlc(&kstalled);
            if (kstalled) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                serverLog(LL_WARNING, "AA: HLC stalled mid-MSET at arg=%d/%d; remaining keys unemitted", j, c->argc - 1);
                return;
            }
            aaTombstoneRemove(c->db, ksds, sdslen(ksds));
            aaTtlMetaDelete(c->db, ksds, sdslen(ksds));
            aaStampKeyMeta(val, khlc, reg, 0);
            robj *sub[3] = {shared.set, c->argv[j], c->argv[j + 1]};
            aaEmitFrame(AA_OP_LWW_BLIND, dbid, 0, khlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 3);
        }
        return;
    }

    if (c->cmd->proc == renameCommand || c->cmd->proc == renamenxCommand) {
        if (c->argc != 3) {
            serverLog(LL_WARNING, "AA: Unexpected RENAME/RENAMENX argc=%d; skipping emit", c->argc);
            return;
        }
        robj *sdec = sdsEncodedObject(c->argv[1]) ? NULL : getDecodedObject(c->argv[1]);
        robj *ddec = sdsEncodedObject(c->argv[2]) ? NULL : getDecodedObject(c->argv[2]);
        sds src_sds = objectGetVal(sdec ? sdec : c->argv[1]);
        sds dst_sds = objectGetVal(ddec ? ddec : c->argv[2]);
        if (server.cluster_enabled &&
            keyHashSlot(src_sds, (int)sdslen(src_sds)) != keyHashSlot(dst_sds, (int)sdslen(dst_sds))) {
            serverLog(LL_WARNING, "AA: Cross-slot RENAME/RENAMENX bypassed gate; skipping emit");
            if (sdec) decrRefCount(sdec);
            if (ddec) decrRefCount(ddec);
            return;
        }
        if (c->aa && c->aa->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(c->aa, &hlc) == C_OK) {
                robj *dsub[2] = {shared.del, c->argv[1]};
                aaMultiBatchAppendRaw(c, AA_OP_TOMBSTONE, 0, 0, 0, dsub, 2, 0);
                robj *val = dbFind(c->db, dst_sds);
                if (val) {
                    robj *ssub[3] = {shared.set, c->argv[2], val};
                    aaMultiBatchAppendRaw(c, AA_OP_LWW_BLIND, 0, 0, 0, ssub, 3, 0);
                }
            } else {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
            }
            if (sdec) decrRefCount(sdec);
            if (ddec) decrRefCount(ddec);
            return;
        }
        int sstalled = 0;
        uint64_t src_hlc = aaNextLocalHlc(&sstalled);
        if (sstalled) {
            server.aa_clock.borrow_stalls_total++;
            serverLog(LL_WARNING, "AA: HLC stalled before RENAME src tombstone");
            if (sdec) decrRefCount(sdec);
            if (ddec) decrRefCount(ddec);
            return;
        }
        aaTtlMetaDelete(c->db, src_sds, sdslen(src_sds));
        aaTombstoneRecord(c->db, src_sds, sdslen(src_sds), src_hlc, reg, 0);
        robj *dsub[2] = {shared.del, c->argv[1]};
        aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, src_hlc, reg, &server.aa_shard_id, 0, 0, 0, dsub, 2);

        robj *val = dbFind(c->db, dst_sds);
        if (val) {
            int dstalled = 0;
            uint64_t dst_hlc = aaNextLocalHlc(&dstalled);
            if (dstalled) {
                server.aa_clock.borrow_stalls_total++;
                serverLog(LL_WARNING, "AA: HLC stalled before RENAME dst emit");
            } else {
                aaEmitLwwValue(dbid, reg, dst_hlc, c->db, c->argv[2], val);
            }
        }
        if (sdec) decrRefCount(sdec);
        if (ddec) decrRefCount(ddec);
        return;
    }

    if (c->cmd->proc == expireCommand || c->cmd->proc == expireatCommand ||
        c->cmd->proc == pexpireCommand || c->cmd->proc == pexpireatCommand ||
        c->cmd->proc == persistCommand) {
        if (c->aa && c->aa->multi_batch_active) {
            uint64_t hlc = 0;
            if (aaMultiEnsureBatchHlc(c->aa, &hlc) != C_OK) {
                server.aa_clock.borrow_stalls_total++;
                server.aa_partial_mset_del_stall_total++;
                return;
            }
            robj *key = c->argv[1];
            robj *val = dbFind(c->db, objectGetVal(key));
            if (!val) {
                robj *sub[2] = {shared.del, key};
                aaMultiBatchAppendRaw(c, AA_OP_TOMBSTONE, 0, 0, 0, sub, 2, 0);
                return;
            }
            long long new_exp = objectGetExpire(val);
            int is_persist = (c->cmd->proc == persistCommand || new_exp == EXPIRY_NONE);
            if (is_persist) {
                robj *sub[2] = {shared.persist, key};
                aaMultiBatchAppendRaw(c, AA_OP_TTL_ONLY, 0, 0, 0, sub, 2, 0);
            } else {
                robj *pxat_val = createStringObjectFromLongLong(new_exp);
                robj *sub[3] = {shared.pexpireat, key, pxat_val};
                aaMultiBatchAppendRaw(c, AA_OP_TTL_ONLY, 0, 0, 0, sub, 3, 0);
                decrRefCount(pxat_val);
            }
            return;
        }
        int stalled = 0;
        uint64_t hlc = aaNextLocalHlc(&stalled);
        if (stalled) {
            server.aa_clock.borrow_stalls_total++;
            serverLog(LL_WARNING, "AA: HLC stalled before EXPIRE/PERSIST emit");
            return;
        }
        robj *key = c->argv[1];
        sds ksds = objectGetVal(key);
        robj *val = dbFind(c->db, ksds);
        if (!val) {
            aaTombstoneRecord(c->db, ksds, sdslen(ksds), hlc, reg, 0);
            robj *sub[2] = {shared.del, key};
            aaEmitFrame(AA_OP_TOMBSTONE, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
            return;
        }
        aaKeyMeta *km = aaGetKeyMeta(val);
        uint64_t val_hlc = km && km->hlc ? km->hlc : hlc;
        long long new_exp = objectGetExpire(val);
        int is_persist = (c->cmd->proc == persistCommand || new_exp == EXPIRY_NONE);
        aaTtlMetaSet(c->db, ksds, sdslen(ksds), hlc, reg, (uint8_t)is_persist);
        if (km) {
            if (km->hlc == 0) km->hlc = val_hlc;
            if (km->deployment_id == 0) km->deployment_id = reg;
            km->flags |= AA_KEY_FLAG_HAS_TTL_META;
        }

        long long prev_exp = c->aa ? c->aa->prev_expire : EXPIRY_NONE;
        int is_extend = is_persist || (prev_exp != EXPIRY_NONE && new_exp > prev_exp);
        size_t val_bytes = (val->type == OBJ_STRING) ? stringObjectLen(val) : 0;
        if (is_extend && val->type == OBJ_STRING && val_bytes <= server.aa_ttl_inline_value_bytes) {
            if (is_persist) {
                robj *sub[3] = {shared.set, key, val};
                aaEmitFrame(AA_OP_LWW_BLIND, dbid, AA_FLAG_HAS_VAL_HLC, hlc, reg, &server.aa_shard_id, 0, 0, val_hlc, sub, 3);
            } else {
                robj *pxat_val = createStringObjectFromLongLong(new_exp);
                robj *sub[5] = {shared.set, key, val, shared.pxat, pxat_val};
                aaEmitFrame(AA_OP_LWW_BLIND, dbid, AA_FLAG_HAS_VAL_HLC, hlc, reg, &server.aa_shard_id, 0, 0, val_hlc, sub, 5);
                decrRefCount(pxat_val);
            }
        } else {
            if (is_persist) {
                robj *sub[2] = {shared.persist, key};
                aaEmitFrame(AA_OP_TTL_ONLY, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 2);
            } else {
                robj *pxat_val = createStringObjectFromLongLong(new_exp);
                robj *sub[3] = {shared.pexpireat, key, pxat_val};
                aaEmitFrame(AA_OP_TTL_ONLY, dbid, 0, hlc, reg, &server.aa_shard_id, 0, 0, 0, sub, 3);
                decrRefCount(pxat_val);
            }
        }
        return;
    }

    if (c->argc >= 2 &&
        (c->cmd->proc == setCommand || c->cmd->proc == setexCommand ||
         c->cmd->proc == psetexCommand || c->cmd->proc == setnxCommand)) {
        if (c->aa && c->aa->multi_batch_active) {
            robj *val = dbFind(c->db, objectGetVal(c->argv[1]));
            if (val) {
                uint64_t hlc = 0;
                if (aaMultiEnsureBatchHlc(c->aa, &hlc) != C_OK) {
                    server.aa_clock.borrow_stalls_total++;
                    server.aa_partial_mset_del_stall_total++;
                    return;
                }
                int is_keepttl = 0;
                if (c->cmd->proc == setCommand) {
                    for (int j = 3; j < c->argc; j++) {
                        if (aaStrEq(c->argv[j], "keepttl")) { is_keepttl = 1; break; }
                    }
                }
                robj *sub[3] = {shared.set, c->argv[1], val};
                aaMultiBatchAppendRaw(c, AA_OP_LWW_BLIND, 0, 0, 0, sub, 3, is_keepttl);
            }
            return;
        }
        robj *val = dbFind(c->db, objectGetVal(c->argv[1]));
        if (val) {
            int stalled = 0;
            uint64_t hlc = aaNextLocalHlc(&stalled);
            if (stalled) {
                server.aa_clock.borrow_stalls_total++;
                serverLog(LL_WARNING, "AA: HLC stalled before SET emit");
                return;
            }
            aaEmitLwwValue(dbid, reg, hlc, c->db, c->argv[1], val);
        }
    }
}

/* ---------- Deterministic Expiry ---------- */

void aaHandleExpiredKey(serverDb *db, robj *keyobj, const aaKeyMeta *meta, uint64_t ttl_hlc, uint16_t ttl_deployment_id) {
    if (!server.aa_enabled || !db || !keyobj) return;
    sds key = objectGetVal(keyobj);
    uint64_t val_hlc = meta ? meta->hlc : 0;
    uint16_t reg = meta ? meta->deployment_id : (uint16_t)server.aa_deployment_id;
    if (ttl_hlc != 0 && ttl_deployment_id != 0 &&
        (val_hlc == 0 || aaHlcCompare(ttl_hlc, ttl_deployment_id, val_hlc, reg) > 0)) {
        val_hlc = ttl_hlc;
        reg = ttl_deployment_id;
    }
    if (val_hlc == 0) {
        int stalled = 0;
        val_hlc = aaNextLocalHlc(&stalled);
        if (stalled) return;
        reg = (uint16_t)server.aa_deployment_id;
    }
    aaTombstoneRecord(db, key, sdslen(key), val_hlc, reg, 0);
    aaTtlMetaDelete(db, key, sdslen(key));
}

/* ---------- Remote Frame Application (AAFRAME) ---------- */

static inline void aaShardIdFromHdrV4(const aaFrameHdrV4 *hdr, aaShardId *out) {
    out->kind = hdr->shard_id_kind;
    memcpy(out->raw, hdr->shard_id_raw, AA_SHARD_ID_RAW_BYTES);
}

void aaPropagateLocalOnly(serverDb *db, robj **argv, int argc) {
    if (iAmPrimary() && (server.repl_backlog || listLength(server.replicas) != 0)) {
        replicationFeedReplicas(db->id, argv, argc);
    }
}

int aaValidateAllowedSansConfig(const char *allowed_csv, const char **err) {
    if (!allowed_csv || allowed_csv[0] == '\0') return 1;
    const char *p = allowed_csv;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        while (tlen > 0 && (*p == ' ' || *p == '\t')) { p++; tlen--; }
        while (tlen > 0 && (p[tlen - 1] == ' ' || p[tlen - 1] == '\t')) { tlen--; }
        if (tlen == 0 || tlen >= NET_HOST_STR_LEN) {
            if (err) *err = "aa-peer-allowed-sans contains an empty or oversized entry";
            return 0;
        }
        char tok[NET_HOST_STR_LEN];
        memcpy(tok, p, tlen);
        tok[tlen] = '\0';
        const char *norm = tok;
        char unbr[NET_HOST_STR_LEN];
        if (tok[0] == '[' || tok[tlen - 1] == ']') {
            if (tlen < 3 || tok[0] != '[' || tok[tlen - 1] != ']') {
                if (err) *err = "aa-peer-allowed-sans contains malformed IPv6 brackets";
                return 0;
            }
            memcpy(unbr, tok + 1, tlen - 2);
            unbr[tlen - 2] = '\0';
            struct in6_addr a6;
            if (inet_pton(AF_INET6, unbr, &a6) != 1) {
                if (err) *err = "aa-peer-allowed-sans bracketed entry must be a valid IPv6 literal";
                return 0;
            }
            norm = unbr;
        } else {
            unsigned char abuf[sizeof(struct in6_addr)];
            if (inet_pton(AF_INET, norm, abuf) != 1 && inet_pton(AF_INET6, norm, abuf) != 1) {
                const char *d = norm;
                if (strncmp(d, "*.", 2) == 0) {
                    d += 2;
                    if (*d == '\0') {
                        if (err) *err = "aa-peer-allowed-sans wildcard entry is invalid";
                        return 0;
                    }
                }
                int label_len = 0;
                for (; *d; d++) {
                    unsigned char ch = (unsigned char)*d;
                    if (ch == '.') {
                        if (label_len == 0) {
                            if (err) *err = "aa-peer-allowed-sans contains an empty DNS label";
                            return 0;
                        }
                        label_len = 0;
                    } else if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
                        label_len++;
                    } else {
                        if (err) *err = "aa-peer-allowed-sans contains an invalid DNS or IP entry";
                        return 0;
                    }
                }
                if (label_len == 0) {
                    if (err) *err = "aa-peer-allowed-sans contains a trailing dot or empty label";
                    return 0;
                }
            }
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 1;
}

int aaIsInboundTlsAllowed(client *c) {
    if (c && c->conn && connIsTLS(c->conn)) {
        /* connHasVerifiedPeerCert() enforces TLS_CLIENT_AUTH_NO for server-side
         * sockets only, so verified client-side outbound pull links remain allowed. */
        if (!connHasVerifiedPeerCert(c->conn) ||
            (server.aa_peer_allowed_sans && server.aa_peer_allowed_sans[0] != '\0' &&
             !connPeerCertMatchesAnySan(c->conn, server.aa_peer_allowed_sans))) {
            server.aa_peer_tls_failures_total++;
            return 0;
        }
        return 1;
    }
    /* Non-TLS connection: fail closed unless aa-allow-insecure-plaintext is explicitly enabled. */
    if (server.aa_allow_insecure_plaintext) return 1;
    server.aa_peer_tls_failures_total++;
    return 0;
}

int aaCheckInboundPeerPrincipal(client *c, const char *cmdname) {
    if (!aaIsInboundTlsAllowed(c)) {
        addReplyErrorFormat(c, "TLS required for Active-Active %s", cmdname ? cmdname : "peer commands");
        return C_ERR;
    }
    if (server.aa_peer_user && server.aa_peer_user[0] != '\0') {
        if (!c || !c->user || !c->user->name || strcmp(c->user->name, server.aa_peer_user) != 0) {
            static mstime_t last_warn_ms = 0;
            server.aa_peer_auth_failures_total++;
            mstime_t now = mstime();
            if (now - last_warn_ms >= 1000) {
                last_warn_ms = now;
                serverLog(LL_WARNING,
                          "AA: Rejecting %s from user='%s' (expected aa-peer-user='%s')",
                          cmdname ? cmdname : "peer command",
                          (c && c->user && c->user->name) ? c->user->name : "(null)",
                          server.aa_peer_user);
            }
            addReplyErrorFormat(c, "-NOPERM %s requires configured aa-peer-user",
                                cmdname ? cmdname : "peer command");
            return C_ERR;
        }
    }
    return C_OK;
}

int aaIsAuthorizedAaFrameClient(client *c) {
    if (!c) return 0;
    if (c->id == CLIENT_ID_AOF) return 1;
    if (c->slot_migration_job != NULL) return isImportSlotMigrationJob(c->slot_migration_job) ? 1 : 0;
    if (c->flag.primary) return 1;
    if (c->flag.icr_peer && !c->flag.aa_outbound_peer && c->aa != NULL && c->aa->peer_link != NULL) return 1;
    return 0;
}

int aaIsAllowedOutboundPeerCommand(client *c) {
    if (!c || !c->cmd) return 0;
    if (c->cmd->proc == pingCommand || c->cmd->proc == quitCommand) return 1;
    if (c->cmd->proc == replconfCommand && c->argc >= 2) {
        const char *sub = objectGetVal(c->argv[1]);
        if (!strcasecmp(sub, "aa-ack") || !strcasecmp(sub, "aa-skew") ||
            !strcasecmp(sub, "aa-moved") || !strcasecmp(sub, "aa-probe")) {
            return 1;
        }
    }
    return 0;
}

void aaOnTlsContextReload(void) {
    if (!server.aa_enabled) return;
    /* When tls-replication is enabled, drain plaintext links too so enabling
     * TLS live cannot leave preexisting plaintext replication sessions active. */
    int force_all = server.tls_replication ? 1 : 0;
    size_t drained_pull = 0, drained_push = 0;
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            int has_conn = (link->conn != NULL || link->icr_client != NULL);
            if (!has_conn) continue;
            int is_tls = (link->conn && connIsTLS(link->conn)) ||
                         (link->icr_client && link->icr_client->conn && connIsTLS(link->icr_client->conn));
            if (!force_all && !is_tls) continue;
            link->auth_backoff_ms = 0;
            link->next_connect_mstime = 0;
            link->last_connect_try = 0;
            aaPeerLinkResetConn(link);
            drained_pull++;
        }
    }
    if (server.aa_outbound_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_outbound_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            client *c = ln->value;
            if (!c || !c->conn) continue;
            if (!force_all && !connIsTLS(c->conn)) continue;
            if (!c->flag.close_asap) freeClientAsync(c);
            drained_push++;
        }
    }
    server.aa_tls_reloads_total++;
    serverLog(LL_NOTICE, "AA: TLS context reloaded; drained %zu pull link(s) and %zu outbound peer(s)",
              drained_pull, drained_push);
}

void aaOnPeerAuthConfigChanged(int sans_changed) {
    if (!server.aa_enabled) return;
    if (sans_changed) {
        aaOnTlsContextReload();
        return;
    }
    if (!server.aa_peer_user || server.aa_peer_user[0] == '\0' || !server.aa_outbound_peers) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *c = ln->value;
        if (!c || c->flag.close_asap) continue;
        if (!c->user || !c->user->name || strcmp(c->user->name, server.aa_peer_user) != 0) {
            freeClientAsync(c);
        }
    }
}

sds aaFormatAuthReq(sds user, sds pass) {
    if (!pass) return NULL;
    sds req = sdsempty();
    if (user && sdslen(user) > 0) {
        req = sdscatprintf(req, "*3\r\n$4\r\nAUTH\r\n$%zu\r\n", sdslen(user));
        req = sdscatlen(req, user, sdslen(user));
        req = sdscatprintf(req, "\r\n$%zu\r\n", sdslen(pass));
        req = sdscatlen(req, pass, sdslen(pass));
        req = sdscatlen(req, "\r\n", 2);
    } else {
        req = sdscatprintf(req, "*2\r\n$4\r\nAUTH\r\n$%zu\r\n", sdslen(pass));
        req = sdscatlen(req, pass, sdslen(pass));
        req = sdscatlen(req, "\r\n", 2);
    }
    return req;
}

static int aaRdbTypeToObjType(int rdbtype) {
    switch (rdbtype) {
    case RDB_TYPE_STRING: return OBJ_STRING;
    case RDB_TYPE_LIST:
    case RDB_TYPE_LIST_ZIPLIST:
    case RDB_TYPE_LIST_QUICKLIST:
    case RDB_TYPE_LIST_QUICKLIST_2: return OBJ_LIST;
    case RDB_TYPE_SET:
    case RDB_TYPE_SET_INTSET:
    case RDB_TYPE_SET_LISTPACK: return OBJ_SET;
    case RDB_TYPE_ZSET:
    case RDB_TYPE_ZSET_2:
    case RDB_TYPE_ZSET_ZIPLIST:
    case RDB_TYPE_ZSET_LISTPACK: return OBJ_ZSET;
    case RDB_TYPE_HASH:
    case RDB_TYPE_HASH_ZIPMAP:
    case RDB_TYPE_HASH_ZIPLIST:
    case RDB_TYPE_HASH_LISTPACK:
    case RDB_TYPE_HASH_2: return OBJ_HASH;
    case RDB_TYPE_MODULE_PRE_GA:
    case RDB_TYPE_MODULE_2: return OBJ_MODULE;
    case RDB_TYPE_STREAM_LISTPACKS:
    case RDB_TYPE_STREAM_LISTPACKS_2:
    case RDB_TYPE_STREAM_LISTPACKS_3: return OBJ_STREAM;
    case RDB_TYPE_PATH_HASH: return OBJ_PATH_HASH;
    default: return -1;
    }
}

/* ---------- Per-Shard-Stream Backlogs & Lineage Boundaries ---------- */

int aaWriteAllFd(int fd, const char *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return C_ERR;
        }
        if (n == 0) return C_ERR;
        written += (size_t)n;
    }
    return C_OK;
}

void aaWritePeerProto(client *c, const char *buf, size_t len) {
    if (!c || c->flag.close_asap || c->flag.close_after_reply || !c->conn) return;
    uint64_t old_push = c->flag.pushing;
    c->flag.pushing = 1;
    addReplyProto(c, buf, len);
    c->flag.pushing = old_push;
}

void aaPeerOnDisconnect(client *c) {
    if (!c) return;
    if (c->aa && c->aa->fullsync_sender) {
        aaFullSyncSender *s = c->aa->fullsync_sender;
        s->peer = NULL;
        c->aa->fullsync_sender = NULL;
        aaFullSyncSenderDestroy(s, AA_FS_KILL_ASYNC);
    }
    if (server.aa_outbound_peers) {
        listNode *ln = listSearchKey(server.aa_outbound_peers, c);
        if (ln) listDelNode(server.aa_outbound_peers, ln);
    }
    if (c->aa && c->aa->peer_link) {
        aaPeerLink *link = c->aa->peer_link;
        /* Clear buffered online bytes so stale partial data cannot corrupt reconnect handshakes. */
        if (link->recv_buf) sdsclear(link->recv_buf);
        if (link->send_buf) sdsclear(link->send_buf);
        link->send_off = 0;
        link->icr_client = NULL;
        link->conn = NULL;
        link->state = AA_PEER_STATE_NONE;
        link->remote_caps = 0;
        link->negotiated_caps = 0;
        link->has_caps_negotiated = 0;
    }
}

/* ---------- Retired CRDT Writer Registry ---------- */

size_t aaGetRetiredWriterSoftCap(void) {
    if (server.aa_max_retired_writers == 0 ||
        server.aa_max_retired_writers > AA_MAX_RETIRED_WRITERS_HARD) {
        return (size_t)AA_MAX_RETIRED_WRITERS_HARD;
    }
    return (size_t)server.aa_max_retired_writers;
}

static size_t aaRetiredWriterCapForMode(aaRwCapMode cap_mode) {
    if (cap_mode == AA_RW_CAP_HARD) return (size_t)AA_MAX_RETIRED_WRITERS_HARD;
    size_t soft = aaGetRetiredWriterSoftCap();
    if (cap_mode == AA_RW_CAP_PROMOTION) {
        size_t with_headroom = soft + (size_t)AA_RETIRED_WRITERS_PROMO_HEADROOM;
        if (with_headroom < soft || with_headroom > (size_t)AA_MAX_RETIRED_WRITERS_HARD) {
            return (size_t)AA_MAX_RETIRED_WRITERS_HARD;
        }
        return with_headroom;
    }
    return soft;
}

aaRetiredWriter *aaFindRetiredWriter(uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag) {
    if (!server.aa_retired_writers || deployment_id == 0) return NULL;
    aaRetiredWriter probe = {
        .deployment_id = deployment_id,
        .writer_epoch = writer_epoch,
        .replid_tag = replid_tag,
    };
    void *found = NULL;
    return hashtableFind(server.aa_retired_writers, &probe, &found) ? (aaRetiredWriter *)found : NULL;
}

int aaDeleteRetiredWriter(uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag) {
    if (!server.aa_retired_writers || deployment_id == 0) return 0;
    aaRetiredWriter probe = {
        .deployment_id = deployment_id,
        .writer_epoch = writer_epoch,
        .replid_tag = replid_tag,
    };
    return hashtableDelete(server.aa_retired_writers, &probe) ? 1 : 0;
}

int aaRegisterRetiredWriter(uint16_t deployment_id,
                            uint64_t writer_epoch,
                            uint64_t replid_tag,
                            uint64_t retired_hlc,
                            aaRwCapMode cap_mode,
                            uint8_t self_owned) {
    if (deployment_id == 0 || deployment_id > 65534 || replid_tag == 0) return C_ERR;
    if (!server.aa_retired_writers) {
        server.aa_retired_writers = hashtableCreate(&aaRetiredWriterHashType);
    }
    aaRetiredWriter *existing = aaFindRetiredWriter(deployment_id, writer_epoch, replid_tag);
    if (existing) {
        int expanded = (retired_hlc > existing->retired_hlc);
        int promoted = (self_owned && !existing->self_owned);
        if (expanded) existing->retired_hlc = retired_hlc;
        /* Promote self_owned 0 -> 1 only; never downgrade an owned slot. */
        if (promoted) existing->self_owned = 1;
        /* Only reset sweep progress when the horizon grows or ownership upgrades. */
        if (expanded || promoted) existing->sweep_gen = 0;
        return C_OK;
    }
    size_t cap = aaRetiredWriterCapForMode(cap_mode);
    if (hashtableSize(server.aa_retired_writers) >= cap) {
        serverLog(LL_WARNING, "AA: Retired writer registry reached cap (%zu); refusing new entry", cap);
        return C_ERR;
    }
    aaRetiredWriter *rw = zcalloc(sizeof(*rw));
    rw->deployment_id = deployment_id;
    rw->writer_epoch = writer_epoch;
    rw->replid_tag = replid_tag;
    rw->retired_hlc = retired_hlc;
    rw->sweep_gen = 0;
    rw->fold_incomplete_gen = 0;
    rw->self_owned = self_owned ? 1 : 0;
    bool added = hashtableAdd(server.aa_retired_writers, rw);
    serverAssert(added);
    return C_OK;
}

int aaIsShardIdRetired(const aaShardId *shard_id) {
    if (!shard_id || !aaShardIdIsValid(shard_id)) return 0;
    aaKnownPeer *kp = aaFindKnownPeer(shard_id);
    return (kp && kp->retired) ? 1 : 0;
}

/* ---------- Known Peer & Outbound Peer Link Lifecycle ---------- */

void aaSetLinkError(aaPeerLink *link, aaKnownPeer *kp, const char *msg) {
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

long long aaNextJitteredBackoff(long long *cur_ms) {
    long long base = (*cur_ms <= 0) ? 500 : (*cur_ms * 2);
    if (base > 30000) base = 30000;
    *cur_ms = base;
    long long jitter = (base > 4) ? ((long long)(rand() % (int)(base / 4))) : 0;
    return base + jitter;
}

aaKnownPeer *aaFindKnownPeer(const aaShardId *shard_uuid) {
    if (!server.aa_known_peers || !shard_uuid || !aaShardIdIsValid(shard_uuid)) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (aaShardIdEq(&p->shard_id, shard_uuid)) return p;
    }
    return NULL;
}

size_t aaGetKnownPeersSoftCap(void) {
    if (server.aa_max_known_peers == 0 || server.aa_max_known_peers > AA_MAX_KNOWN_PEERS_HARD) {
        return AA_MAX_KNOWN_PEERS_HARD;
    }
    return (size_t)server.aa_max_known_peers;
}

size_t aaGetAckedOriginsSoftCap(void) {
    if (server.aa_max_acked_origins == 0 || server.aa_max_acked_origins > AA_MAX_ACKED_ORIGINS_HARD) {
        return AA_MAX_ACKED_ORIGINS_HARD;
    }
    return (size_t)server.aa_max_acked_origins;
}

int aaHostEq(const char *a, const char *b) {
    if (!a || !b) return 0;
    if (strcasecmp(a, b) == 0) return 1;
    struct in_addr a4, b4;
    if (inet_pton(AF_INET, a, &a4) == 1 && inet_pton(AF_INET, b, &b4) == 1) {
        return memcmp(&a4, &b4, sizeof(a4)) == 0;
    }
    struct in6_addr a6, b6;
    if (inet_pton(AF_INET6, a, &a6) == 1 && inet_pton(AF_INET6, b, &b6) == 1) {
        return memcmp(&a6, &b6, sizeof(a6)) == 0;
    }
    return 0;
}

void aaRefreshPeerLinkFilterSlots(aaPeerLink *link) {
    if (!link) return;
    if (!server.cluster_enabled || !server.cluster || !server.cluster->myself) {
        link->has_filter_slots = 0;
        memset(link->filter_slots, 0, AA_SLOT_BITMAP_BYTES);
        return;
    }
    uint8_t bmp[AA_SLOT_BITMAP_BYTES];
    aaSlotBitmapGetSelfWithMigrations(bmp);
    int all_ff = 1;
    for (int i = 0; i < AA_SLOT_BITMAP_BYTES; i++) {
        if (bmp[i] != 0xFF) {
            all_ff = 0;
            break;
        }
    }
    if (all_ff) {
        link->has_filter_slots = 0;
        memset(link->filter_slots, 0, AA_SLOT_BITMAP_BYTES);
    } else {
        link->has_filter_slots = 1;
        memcpy(link->filter_slots, bmp, AA_SLOT_BITMAP_BYTES);
    }
}

aaKnownPeer *aaGetOrCreateKnownPeerEx(const aaShardId *shard_uuid,
                                      uint16_t deployment_id,
                                      int activate_in_quorum,
                                      aaKpCapMode cap_mode) {
    static mstime_t last_cap_warn_ms = 0;
    if (!shard_uuid || !aaShardIdIsValid(shard_uuid)) return NULL;
    aaKnownPeer *p = aaFindKnownPeer(shard_uuid);
    if (p) {
        if (deployment_id > 0 && p->deployment_id == 0) p->deployment_id = deployment_id;
        return p;
    }
    size_t eff_cap = (cap_mode == AA_KP_CAP_HARD) ? AA_MAX_KNOWN_PEERS_HARD : aaGetKnownPeersSoftCap();
    size_t cur_len = server.aa_known_peers ? listLength(server.aa_known_peers) : 0;
    if (cur_len >= eff_cap) {
        server.aa_known_peers_cap_reject_total++;
        mstime_t now = mstime();
        if (now - last_cap_warn_ms >= 1000) {
            last_cap_warn_ms = now;
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(shard_uuid, us);
            serverLog(LL_WARNING,
                      "AA: Rejecting new known peer shard_id=%s (count=%zu cap=%zu mode=%s)",
                      us, cur_len, eff_cap, (cap_mode == AA_KP_CAP_HARD) ? "hard" : "soft");
        }
        return NULL;
    }
    p = zcalloc(sizeof(*p));
    p->shard_id = *shard_uuid;
    p->deployment_id = deployment_id;
    p->last_ack_mstime = mstime();
    p->last_progress_mstime = p->last_ack_mstime;
    p->active_in_quorum = activate_in_quorum ? 1 : 0;
    listAddNodeTail(server.aa_known_peers, p);
    return p;
}

aaKnownPeer *aaGetOrCreateKnownPeer(const aaShardId *shard_uuid, uint16_t deployment_id, int activate_in_quorum) {
    return aaGetOrCreateKnownPeerEx(shard_uuid, deployment_id, activate_in_quorum, AA_KP_CAP_SOFT);
}

void aaRegisterPeerMeta(const aaShardId *shard_id, uint16_t deployment_id) {
    if (!shard_id || !aaShardIdIsValid(shard_id) || aaShardIdEq(shard_id, &server.aa_shard_id)) return;
    aaKnownPeer *kp = aaFindKnownPeer(shard_id);
    if (!kp) kp = aaGetOrCreateKnownPeer(shard_id, deployment_id, 1);
    if (!kp || kp->retired) return;
    if (deployment_id > 0 && kp->deployment_id == 0) kp->deployment_id = deployment_id;
}

void aaFreeKnownPeer(aaKnownPeer *p) {
    if (!p) return;
    sdsfree(p->last_error);
    if (p->acked_origins) zfree(p->acked_origins);
    if (p->fwd_acks) hashtableRelease(p->fwd_acks);
    if (p->obs_deps) hashtableRelease(p->obs_deps);
    zfree(p);
}

void aaFreePendingSync(aaPeerLink *link) {
    if (!link) return;
    if (link->pending_sync_ids) {
        zfree(link->pending_sync_ids);
        link->pending_sync_ids = NULL;
    }
    if (link->pending_sync_deployments) {
        zfree(link->pending_sync_deployments);
        link->pending_sync_deployments = NULL;
    }
    if (link->pending_sync_replids) {
        zfree(link->pending_sync_replids);
        link->pending_sync_replids = NULL;
    }
    if (link->pending_sync_epochs) {
        zfree(link->pending_sync_epochs);
        link->pending_sync_epochs = NULL;
    }
    if (link->pending_sync_offsets) {
        zfree(link->pending_sync_offsets);
        link->pending_sync_offsets = NULL;
    }
    link->pending_sync_count = 0;
}

void aaPeerLinkResetConn(aaPeerLink *link) {
    if (server.aa_incr_load && server.aa_incr_load->link == link) {
        aaCancelIncrRdbLoad();
    }
    if (link->icr_client) {
        client *ic = link->icr_client;
        if (ic->conn) connSetReadHandler(ic->conn, NULL);
        if (ic->aa) ic->aa->peer_link = NULL;
        link->icr_client = NULL;
        freeClientAsync(ic);
    }
    if (link->conn) {
        connClose(link->conn);
        link->conn = NULL;
    }
    if (link->recv_buf) sdsclear(link->recv_buf);
    if (link->send_buf) sdsclear(link->send_buf);
    link->send_off = 0;
    aaFreePendingSync(link);
    link->state = AA_PEER_STATE_NONE;
    link->remote_caps = 0;
    link->negotiated_caps = 0;
    link->has_caps_negotiated = 0;
    link->ack_missing_warned = 0;
    link->probe_inflight = 0;
    link->last_probe_sent = 0;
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

void aaFreePeerLink(aaPeerLink *link) {
    if (!link) return;
    aaPeerLinkResetConn(link);
    sdsfree(link->host);
    sdsfree(link->recv_buf);
    sdsfree(link->send_buf);
    link->send_buf = NULL;
    link->send_off = 0;
    aaSdsFreeSecure(link->auth_user);
    aaSdsFreeSecure(link->auth_pass);
    sdsfree(link->last_error);
    if (link->stream_origins) zfree(link->stream_origins);
    if (link->stream_start_offsets) zfree(link->stream_start_offsets);
    aaFreePendingSync(link);
    zfree(link);
}

static int aaParseClusterPeerEntry(const char *entry,
                                   sds *out_host,
                                   int *out_port,
                                   aaShardId *out_id,
                                   int *out_has_id,
                                   const char **out_err) {
    *out_host = NULL;
    *out_port = 0;
    *out_has_id = 0;
    memset(out_id, 0, sizeof(*out_id));
    if (out_err) *out_err = "invalid entry";
    if (!entry || entry[0] == '\0') {
        if (out_err) *out_err = "empty entry";
        return C_ERR;
    }

    const char *host_start = entry;
    size_t host_len = 0;
    const char *after_host_colon = NULL;
    int is_ipv6 = 0;

    if (entry[0] == '[') {
        const char *close = strchr(entry + 1, ']');
        if (!close) {
            if (out_err) *out_err = "missing closing ']' for IPv6 address; use [ipv6]:port[:shard_id]";
            return C_ERR;
        }
        host_start = entry + 1;
        host_len = (size_t)(close - host_start);
        if (host_len == 0) {
            if (out_err) *out_err = "empty IPv6 address";
            return C_ERR;
        }
        if (close[1] != ':') {
            if (out_err) *out_err = "missing :port after ']'; use [ipv6]:port[:shard_id]";
            return C_ERR;
        }
        after_host_colon = close + 2;
        is_ipv6 = 1;
    } else {
        const char *c1 = strchr(entry, ':');
        if (!c1) {
            if (out_err) *out_err = "missing :port";
            return C_ERR;
        }
        const char *c2 = strchr(c1 + 1, ':');
        if (c2) {
            long long maybe_port = 0;
            size_t seg_len = (size_t)(c2 - (c1 + 1));
            if (seg_len == 0 || !string2ll(c1 + 1, seg_len, &maybe_port) || maybe_port < 1 || maybe_port > 65535) {
                if (out_err) *out_err = "unbracketed IPv6 address; use [ipv6]:port[:shard_id]";
                return C_ERR;
            }
        }
        host_len = (size_t)(c1 - entry);
        if (host_len == 0) {
            if (out_err) *out_err = "empty host";
            return C_ERR;
        }
        after_host_colon = c1 + 1;
    }

    sds host = sdsnewlen(host_start, host_len);
    if (is_ipv6) {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, host, &a6) != 1) {
            sdsfree(host);
            if (out_err) *out_err = "invalid IPv6 address; use [ipv6]:port[:shard_id]";
            return C_ERR;
        }
    }

    const char *c2 = strchr(after_host_colon, ':');
    size_t port_len = c2 ? (size_t)(c2 - after_host_colon) : strlen(after_host_colon);
    long long port = 0;
    if (port_len == 0 || !string2ll(after_host_colon, port_len, &port) || port < 1 || port > 65535) {
        sdsfree(host);
        if (out_err) *out_err = "invalid port (expected 1..65535)";
        return C_ERR;
    }

    if (c2) {
        const char *id_str = c2 + 1;
        size_t id_len = strlen(id_str);
        aaShardId pid;
        memset(&pid, 0, sizeof(pid));
        if (id_len == 0 || aaShardIdFromStr(id_str, id_len, &pid) != C_OK || !aaShardIdIsValid(&pid)) {
            sdsfree(host);
            if (out_err) *out_err = "invalid shard_id suffix";
            return C_ERR;
        }
        *out_id = pid;
        *out_has_id = 1;
    }

    *out_host = host;
    *out_port = (int)port;
    return C_OK;
}

void aaSeedClusterPeersConfig(void) {
    if (!server.aa_cluster_peers || server.aa_cluster_peers[0] == '\0') return;
    sds copy = sdsnew(server.aa_cluster_peers);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        sdstrim(parts[i], " \t");
        if (sdslen(parts[i]) == 0) continue;
        sds host = NULL;
        int port = 0;
        aaShardId pid;
        int has_id = 0;
        const char *perr = NULL;
        if (aaParseClusterPeerEntry(parts[i], &host, &port, &pid, &has_id, &perr) != C_OK) {
            serverLog(LL_WARNING, "AA: Skipping invalid aa-cluster-peers entry '%s': %s", parts[i], perr);
            continue;
        }
        int is_dup = 0;
        if (server.aa_peer_links) {
            listIter dli;
            listNode *dln;
            listRewind(server.aa_peer_links, &dli);
            while ((dln = listNext(&dli)) != NULL) {
                aaPeerLink *ex = dln->value;
                if ((aaHostEq(ex->host, host) && ex->port == port) ||
                    (has_id && ex->has_peer_uuid && aaShardIdEq(&ex->peer_shard_id, &pid))) {
                    is_dup = 1;
                    break;
                }
            }
        }
        if (is_dup) {
            serverLog(LL_WARNING, "AA: Skipping duplicate aa-cluster-peers entry %s:%d",
                      host, port);
            sdsfree(host);
            continue;
        }
        if (has_id && !aaGetOrCreateKnownPeerEx(&pid, 0, 0, AA_KP_CAP_HARD)) {
            serverLog(LL_WARNING, "AA: Skipping aa-cluster-peers entry %s:%d (known-peers hard cap reached)",
                      host, port);
            sdsfree(host);
            continue;
        }
        aaPeerLink *link = zcalloc(sizeof(*link));
        link->host = host;
        link->port = port;
        if (has_id) {
            link->peer_shard_id = pid;
            link->has_peer_uuid = 1;
        }
        link->rdb_fd = -1;
        link->rdb_expected = -1;
        listAddNodeTail(server.aa_peer_links, link);
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

aaOriginBacklog *aaFindOriginBacklog(const aaShardId *shard_uuid) {
    if (!server.aa_origin_backlogs || !shard_uuid || !aaShardIdIsValid(shard_uuid)) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_origin_backlogs, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginBacklog *b = ln->value;
        if (aaShardIdEq(&b->shard_id, shard_uuid)) return b;
    }
    return NULL;
}

static void aaSyncSelfBacklogLineage(aaOriginBacklog *b) {
    if (!b || !aaShardIdEq(&b->shard_id, &server.aa_shard_id)) return;
    b->deployment_id = (uint16_t)server.aa_deployment_id;
    aaCopyReplid(b->active_replid, server.replid);
    b->failover_epoch = aaCurrentEpoch();
    memcpy(b->history, server.aa_lineage_history, sizeof(b->history));
    b->hist_head = server.aa_lineage_hist_head;
    b->hist_count = server.aa_lineage_hist_count;
}

static void aaAccountBacklogDelta(aaOriginBacklog *b, size_t delta, int add) {
    if (delta == 0) return;
    if (add) {
        if (b) {
            b->tracked_bytes = (delta > SIZE_MAX - b->tracked_bytes) ? SIZE_MAX : (b->tracked_bytes + delta);
        }
        server.aa_backlog_total_bytes = (delta > SIZE_MAX - server.aa_backlog_total_bytes)
                                            ? SIZE_MAX
                                            : (server.aa_backlog_total_bytes + delta);
    } else {
        if (b) {
            serverAssert(b->tracked_bytes >= delta);
            b->tracked_bytes = (b->tracked_bytes >= delta) ? (b->tracked_bytes - delta) : 0;
        }
        server.aa_backlog_total_bytes = (server.aa_backlog_total_bytes >= delta)
                                            ? (server.aa_backlog_total_bytes - delta)
                                            : 0;
    }
}

static int aaTryReserveBacklogBytes(size_t need) {
    if (server.aa_max_total_backlog_bytes == 0) return 1;
    if (need > SIZE_MAX - server.aa_backlog_total_bytes) return 0;
    return (server.aa_backlog_total_bytes + need) <= server.aa_max_total_backlog_bytes;
}

aaOriginBacklog *aaGetOrCreateOriginBacklog(const aaShardId *shard_uuid, uint16_t deployment_id) {
    const aaShardId *eff_uuid = (shard_uuid && aaShardIdIsValid(shard_uuid)) ? shard_uuid : &server.aa_shard_id;
    aaOriginBacklog *b = aaFindOriginBacklog(eff_uuid);
    if (b) {
        if (deployment_id > 0 && b->deployment_id == 0) b->deployment_id = deployment_id;
        aaSyncSelfBacklogLineage(b);
        return b;
    }
    size_t cap = (size_t)server.aa_origin_backlog_size;
    if (cap < 1024) cap = AA_ORIGIN_BACKLOG_SIZE_DEFAULT;
    size_t bound_cap = AA_ORIGIN_BACKLOG_INIT_BOUND_CAP;
    const size_t init_bounds_bytes = (size_t)AA_ORIGIN_BACKLOG_INIT_BOUND_CAP * sizeof(uint64_t);
    const size_t min_bounds_bytes = (size_t)AA_ORIGIN_BACKLOG_MIN_BOUND_CAP * sizeof(uint64_t);
    const size_t min_usable_rem = min_bounds_bytes + AA_ORIGIN_BACKLOG_MIN_RING_BYTES;

    if (server.aa_max_total_backlog_bytes > 0) {
        size_t rem = (server.aa_max_total_backlog_bytes > server.aa_backlog_total_bytes)
                         ? (server.aa_max_total_backlog_bytes - server.aa_backlog_total_bytes)
                         : 0;
        if (rem < min_usable_rem) {
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(eff_uuid, us);
            server.aa_backlog_budget_exhausted_total++;
            serverLog(LL_WARNING,
                      "AA: aa_max_total_backlog_bytes (%llu) exhausted; stream=%s created with zero-buffer metadata only",
                      server.aa_max_total_backlog_bytes, us);
            cap = 0;
            bound_cap = 0;
        } else if (cap > SIZE_MAX - init_bounds_bytes || cap + init_bounds_bytes > rem) {
            if (rem >= init_bounds_bytes + AA_ORIGIN_BACKLOG_MIN_RING_BYTES) {
                bound_cap = AA_ORIGIN_BACKLOG_INIT_BOUND_CAP;
                cap = rem - init_bounds_bytes;
            } else {
                bound_cap = AA_ORIGIN_BACKLOG_MIN_BOUND_CAP;
                cap = rem - min_bounds_bytes;
            }
        }
    }
    b = zcalloc(sizeof(*b));
    b->shard_id = *eff_uuid;
    b->deployment_id = deployment_id;
    b->cap = cap;
    b->buf = (cap > 0) ? zmalloc(cap) : NULL;
    b->bound_cap = bound_cap;
    b->bounds = (bound_cap > 0) ? zcalloc(bound_cap * sizeof(uint64_t)) : NULL;
    aaCopyReplid(b->active_replid, aaShardIdEq(eff_uuid, &server.aa_shard_id) ? server.replid : NULL);
    aaSyncSelfBacklogLineage(b);
    if (aaShardIdEq(eff_uuid, &server.aa_shard_id)) {
        aaOriginOffset *sv = aaFindVRepl(eff_uuid);
        uint64_t cur_ep = aaCurrentEpoch();
        if (sv && sv->offset > 0 && sv->epoch == cur_ep &&
            aaIsHex40(sv->origin_replid, AA_REPLID_SIZE) &&
            !aaIsAllZeroHex40(sv->origin_replid) &&
            strcmp(sv->origin_replid, server.replid) == 0) {
            b->start_offset = sv->offset;
            b->end_offset = sv->offset;
        }
    }
    aaAccountBacklogDelta(b, b->cap + b->bound_cap * sizeof(uint64_t), 1);
    listAddNodeTail(server.aa_origin_backlogs, b);
    return b;
}

static void aaFreeBacklogOverflowAt(aaOriginBacklog *b, size_t idx) {
    if (!b || !b->bound_overflow) return;
    if (b->bound_overflow[idx]) {
        size_t sz = (b->bound_overflow_len[idx] == AA_OV_SLOT_BITMAP_SENTINEL)
                        ? AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES
                        : ((size_t)b->bound_overflow_len[idx] * sizeof(uint16_t));
        zfree(b->bound_overflow[idx]);
        b->bound_overflow[idx] = NULL;
        b->bound_overflow_len[idx] = 0;
        b->overflow_entry_bytes = (b->overflow_entry_bytes >= sz) ? (b->overflow_entry_bytes - sz) : 0;
        aaAccountBacklogDelta(b, sz, 0);
    } else {
        b->bound_overflow_len[idx] = 0;
    }
}

static void aaFreeAllBacklogOverflow(aaOriginBacklog *b) {
    if (!b || !b->bound_overflow) return;
    for (size_t i = 0; i < b->bound_cap; i++) {
        aaFreeBacklogOverflowAt(b, i);
    }
    size_t arr_bytes = b->bound_cap * (sizeof(uint16_t *) + sizeof(uint8_t));
    zfree(b->bound_overflow);
    zfree(b->bound_overflow_len);
    b->bound_overflow = NULL;
    b->bound_overflow_len = NULL;
    aaAccountBacklogDelta(b, arr_bytes, 0);
}

static void aaBacklogResetRingFailClosed(aaOriginBacklog *b) {
    if (!b) return;
    aaFreeAllBacklogOverflow(b);
    b->bound_count = 0;
    b->bound_head = 0;
    b->start_offset = b->end_offset;
    server.aa_backlog_oversize_reset_total++;
}

int aaBacklogMatchesLineage(const aaOriginBacklog *b, const char *replid, uint64_t epoch, uint64_t off) {
    if (!b || !replid || !aaIsHex40(replid, strlen(replid))) return 0;
    /* Relaxed match allows non-failover configEpoch bumps on the same replid without FORK. */
    if (b->active_replid[0] && !strcmp(b->active_replid, replid) && epoch <= b->failover_epoch) {
        return 1;
    }
    for (int i = 0; i < b->hist_count && i < AA_LINEAGE_HISTORY_CAP; i++) {
        int idx = (b->hist_head + i) % AA_LINEAGE_HISTORY_CAP;
        const aaLineageHistEntry *h = &b->history[idx];
        if (!strcmp(h->replid, replid) && epoch <= h->failover_epoch &&
            off >= h->start_offset && off <= h->end_offset) {
            return 1;
        }
    }
    return 0;
}

static void aaFullSyncSpoolAppend(const aaShardId *shard_id,
                                  uint16_t deployment_id,
                                  const char *origin_replid,
                                  uint64_t failover_epoch,
                                  uint64_t end_offset,
                                  uint64_t hlc,
                                  const char *canon_frame,
                                  size_t canon_len,
                                  const aaDeploymentOverflowSet *ov);

static void aaBacklogPushBoundarySetEx(aaOriginBacklog *b,
                                       uint64_t end_off,
                                       const aaDeploymentOverflowSet *ov) {
    if (!b || b->bound_cap == 0 || !b->bounds) return;
    if (b->bound_count == b->bound_cap) {
        size_t per_slot = sizeof(uint64_t) +
                          (b->bound_overflow ? (sizeof(uint16_t *) + sizeof(uint8_t)) : 0);
        int can_double = (b->bound_cap <= SIZE_MAX / 2 && b->bound_cap <= SIZE_MAX / per_slot);
        size_t growth_bytes = can_double ? (b->bound_cap * per_slot) : SIZE_MAX;
        if (!can_double || !aaTryReserveBacklogBytes(growth_bytes)) {
            if (b->bound_count > 0) {
                size_t ev = b->bound_head;
                uint64_t cand = b->bounds[ev];
                aaFreeBacklogOverflowAt(b, ev);
                b->bound_head = (b->bound_head + 1) % b->bound_cap;
                b->bound_count--;
                if (cand > b->start_offset) b->start_offset = cand;
            } else {
                server.aa_backlog_budget_exhausted_total++;
                aaBacklogResetRingFailClosed(b);
                return;
            }
        } else {
            size_t ncap = b->bound_cap * 2;
            uint64_t *nb = zcalloc(ncap * sizeof(uint64_t));
            uint16_t **nov = b->bound_overflow ? zcalloc(ncap * sizeof(uint16_t *)) : NULL;
            uint8_t *novl = b->bound_overflow ? zcalloc(ncap * sizeof(uint8_t)) : NULL;
            for (size_t i = 0; i < b->bound_count; i++) {
                size_t old_idx = (b->bound_head + i) % b->bound_cap;
                nb[i] = b->bounds[old_idx];
                if (b->bound_overflow) {
                    nov[i] = b->bound_overflow[old_idx];
                    novl[i] = b->bound_overflow_len[old_idx];
                }
            }
            zfree(b->bounds);
            b->bounds = nb;
            if (b->bound_overflow) {
                zfree(b->bound_overflow);
                zfree(b->bound_overflow_len);
                b->bound_overflow = nov;
                b->bound_overflow_len = novl;
            }
            b->bound_head = 0;
            b->bound_cap = ncap;
            aaAccountBacklogDelta(b, growth_bytes, 1);
        }
    }
    size_t tail = (b->bound_head + b->bound_count) % b->bound_cap;
    b->bounds[tail] = end_off;
    if (ov && ov->len > 0) {
        aaDeploymentOverflowSet merged;
        aaOverflowSetInit(&merged);
        uint16_t self_reg = (uint16_t)server.aa_deployment_id;
        if (aaOverflowSetMerge(ov, NULL, 0, self_reg, &merged) != C_OK) {
            aaOverflowSetFree(&merged);
            server.aa_backlog_budget_exhausted_total++;
            aaBacklogResetRingFailClosed(b);
            return;
        }
        if (merged.len > 0) {
            if (!b->bound_overflow) {
                size_t arr_bytes = b->bound_cap * (sizeof(uint16_t *) + sizeof(uint8_t));
                if (!aaTryReserveBacklogBytes(arr_bytes)) {
                    aaOverflowSetFree(&merged);
                    server.aa_backlog_budget_exhausted_total++;
                    aaBacklogResetRingFailClosed(b);
                    return;
                }
                b->bound_overflow = zcalloc(b->bound_cap * sizeof(uint16_t *));
                b->bound_overflow_len = zcalloc(b->bound_cap * sizeof(uint8_t));
                aaAccountBacklogDelta(b, arr_bytes, 1);
            }
            size_t slot_bytes = merged.is_bitmap ? AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES
                                                 : (merged.len * sizeof(uint16_t));
            if (!aaTryReserveBacklogBytes(slot_bytes)) {
                aaOverflowSetFree(&merged);
                server.aa_backlog_budget_exhausted_total++;
                aaBacklogResetRingFailClosed(b);
                return;
            }
            if (merged.is_bitmap) {
                b->bound_overflow[tail] = (uint16_t *)merged.bitmap;
                merged.bitmap = NULL;
                b->bound_overflow_len[tail] = AA_OV_SLOT_BITMAP_SENTINEL;
            } else {
                b->bound_overflow[tail] = zmalloc(slot_bytes);
                memcpy(b->bound_overflow[tail], merged.list, slot_bytes);
                b->bound_overflow_len[tail] = (uint8_t)merged.len;
            }
            b->overflow_entry_bytes += slot_bytes;
            aaAccountBacklogDelta(b, slot_bytes, 1);
        } else if (b->bound_overflow) {
            b->bound_overflow[tail] = NULL;
            b->bound_overflow_len[tail] = 0;
        }
        aaOverflowSetFree(&merged);
    } else if (b->bound_overflow) {
        b->bound_overflow[tail] = NULL;
        b->bound_overflow_len[tail] = 0;
    }
    b->bound_count++;
}

int aaBacklogHasBoundary(const aaOriginBacklog *b, uint64_t off) {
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

static void aaClearBacklogRing(aaOriginBacklog *b) {
    if (b->bound_overflow) {
        for (size_t i = 0; i < b->bound_cap; i++) {
            aaFreeBacklogOverflowAt(b, i);
        }
    }
    b->bound_count = 0;
    b->bound_head = 0;
    b->multi_high_end_offset = 0;
}

/* Reallocate a modulo-indexed origin backlog ring to target_cap while preserving
 * exact frame boundaries and all 4 tracked_bytes accounting components. */
void aaResizeBacklogRing(aaOriginBacklog *b, size_t target_cap) {
    if (!b || target_cap == b->cap) return;

    if (target_cap == 0) {
        if (b->buf) {
            zfree(b->buf);
            b->buf = NULL;
        }
        if (b->cap > 0) {
            size_t old_cap = b->cap;
            b->cap = 0;
            aaAccountBacklogDelta(b, old_cap, 0);
        }
        aaFreeAllBacklogOverflow(b);
        if (b->bounds) {
            zfree(b->bounds);
            b->bounds = NULL;
        }
        if (b->bound_cap > 0) {
            size_t old_bbytes = b->bound_cap * sizeof(uint64_t);
            b->bound_cap = 0;
            aaAccountBacklogDelta(b, old_bbytes, 0);
        }
        b->bound_head = 0;
        b->bound_count = 0;
        b->start_offset = b->end_offset;
        b->multi_high_end_offset = 0;
        return;
    }

    size_t old_cap = b->cap;
    uint64_t span = (b->end_offset >= b->start_offset) ? (b->end_offset - b->start_offset) : 0;
    char *nbuf = zmalloc(target_cap);
    uint64_t keep_start = b->end_offset;
    size_t drop_cnt = 0;

    if (!b->buf || old_cap == 0 || !b->bounds || b->bound_cap == 0 || b->bound_count == 0 || span == 0) {
        aaClearBacklogRing(b);
        keep_start = b->end_offset;
    } else if (span <= target_cap) {
        keep_start = b->start_offset;
        drop_cnt = 0;
    } else {
        uint64_t min_start = b->end_offset - target_cap;
        int found = 0;
        for (size_t i = 0; i < b->bound_count; i++) {
            size_t idx = (b->bound_head + i) % b->bound_cap;
            uint64_t cand = b->bounds[idx];
            aaFreeBacklogOverflowAt(b, idx);
            drop_cnt = i + 1;
            if (cand >= min_start) {
                keep_start = cand;
                found = 1;
                break;
            }
        }
        if (!found) {
            keep_start = b->end_offset;
            drop_cnt = b->bound_count;
        }
    }

    if (b->buf && old_cap > 0 && b->end_offset > keep_start) {
        uint64_t copy_len = b->end_offset - keep_start;
        if (copy_len > target_cap) {
            for (size_t i = drop_cnt; i < b->bound_count; i++) {
                aaFreeBacklogOverflowAt(b, (b->bound_head + i) % b->bound_cap);
            }
            keep_start = b->end_offset;
            copy_len = 0;
            drop_cnt = b->bound_count;
        }
        uint64_t copied = 0;
        while (copied < copy_len) {
            uint64_t off = keep_start + copied;
            size_t src_pos = (size_t)(off % old_cap);
            size_t dst_pos = (size_t)(off % target_cap);
            size_t chunk = (size_t)(copy_len - copied);
            size_t src_rem = old_cap - src_pos;
            size_t dst_rem = target_cap - dst_pos;
            if (chunk > src_rem) chunk = src_rem;
            if (chunk > dst_rem) chunk = dst_rem;
            memcpy(nbuf + dst_pos, b->buf + src_pos, chunk);
            copied += chunk;
        }
    }

    if (b->buf) zfree(b->buf);
    b->buf = nbuf;
    b->cap = target_cap;
    aaAccountBacklogDelta(b, old_cap, 0);
    aaAccountBacklogDelta(b, target_cap, 1);
    b->start_offset = keep_start;
    if (keep_start >= b->multi_high_end_offset) {
        b->multi_high_end_offset = 0;
    }

    size_t keep_cnt = (drop_cnt < b->bound_count) ? (b->bound_count - drop_cnt) : 0;
    size_t new_bcap = b->bound_cap;
    if (!b->bounds || b->bound_cap == 0) {
        new_bcap = AA_ORIGIN_BACKLOG_INIT_BOUND_CAP;
    } else if (target_cap < old_cap) {
        size_t need = (keep_cnt > AA_ORIGIN_BACKLOG_MIN_BOUND_CAP) ? keep_cnt : AA_ORIGIN_BACKLOG_MIN_BOUND_CAP;
        size_t p2 = AA_ORIGIN_BACKLOG_MIN_BOUND_CAP;
        while (p2 < need && p2 < b->bound_cap && p2 <= SIZE_MAX / 2) p2 *= 2;
        if (p2 < b->bound_cap) new_bcap = p2;
    }

    if (!b->bounds || new_bcap != b->bound_cap) {
        size_t old_bcap = b->bound_cap;
        uint64_t *nbounds = zcalloc(new_bcap * sizeof(uint64_t));
        int any_ov = 0;
        if (b->bound_overflow) {
            for (size_t i = 0; i < keep_cnt; i++) {
                size_t oi = (b->bound_head + drop_cnt + i) % old_bcap;
                if (b->bound_overflow[oi] != NULL) {
                    any_ov = 1;
                    break;
                }
            }
        }
        uint16_t **nov = any_ov ? zcalloc(new_bcap * sizeof(uint16_t *)) : NULL;
        uint8_t *novl = any_ov ? zcalloc(new_bcap * sizeof(uint8_t)) : NULL;
        for (size_t i = 0; i < keep_cnt; i++) {
            size_t oi = (b->bound_head + drop_cnt + i) % old_bcap;
            nbounds[i] = b->bounds[oi];
            if (any_ov) {
                nov[i] = b->bound_overflow[oi];
                novl[i] = b->bound_overflow_len[oi];
            }
        }
        if (b->bounds) {
            zfree(b->bounds);
            aaAccountBacklogDelta(b, old_bcap * sizeof(uint64_t), 0);
        }
        if (b->bound_overflow) {
            size_t old_ov_arr = old_bcap * (sizeof(uint16_t *) + sizeof(uint8_t));
            zfree(b->bound_overflow);
            zfree(b->bound_overflow_len);
            aaAccountBacklogDelta(b, old_ov_arr, 0);
        }
        b->bounds = nbounds;
        b->bound_overflow = nov;
        b->bound_overflow_len = novl;
        b->bound_cap = new_bcap;
        b->bound_head = 0;
        b->bound_count = keep_cnt;
        aaAccountBacklogDelta(b, new_bcap * sizeof(uint64_t), 1);
        if (any_ov) {
            aaAccountBacklogDelta(b, new_bcap * (sizeof(uint16_t *) + sizeof(uint8_t)), 1);
        }
    } else {
        b->bound_head = (b->bound_head + drop_cnt) % b->bound_cap;
        b->bound_count = keep_cnt;
    }
}

/* Water-filling shrink callback for aa-origin-backlog-size and aa-max-total-backlog-bytes. */
void aaApplyBacklogLimits(void) {
    if (!server.aa_origin_backlogs) return;
    listIter li;
    listNode *ln;
    if (server.aa_origin_backlog_size > 0) {
        size_t per_cap = (size_t)server.aa_origin_backlog_size;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (b->cap > per_cap) aaResizeBacklogRing(b, per_cap);
        }
    }
    while (server.aa_max_total_backlog_bytes > 0 &&
           server.aa_backlog_total_bytes > server.aa_max_total_backlog_bytes) {
        size_t excess = server.aa_backlog_total_bytes - server.aa_max_total_backlog_bytes;
        aaOriginBacklog *best_cap = NULL;
        aaOriginBacklog *best_any = NULL;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (b->cap > 0 && (!best_cap || b->cap > best_cap->cap)) best_cap = b;
            if (b->tracked_bytes > 0 && (!best_any || b->tracked_bytes > best_any->tracked_bytes)) best_any = b;
        }
        if (best_cap) {
            size_t next_cap = (best_cap->cap > excess &&
                               best_cap->cap - excess >= AA_ORIGIN_BACKLOG_MIN_RING_BYTES)
                                  ? (best_cap->cap - excess)
                                  : 0;
            aaResizeBacklogRing(best_cap, next_cap);
        } else if (best_any) {
            /* Free remaining metadata/bounds overhead when all rings are already at cap == 0. */
            aaFreeAllBacklogOverflow(best_any);
            if (best_any->bounds) {
                zfree(best_any->bounds);
                best_any->bounds = NULL;
            }
            if (best_any->bound_cap > 0) {
                size_t old_bbytes = best_any->bound_cap * sizeof(uint64_t);
                best_any->bound_cap = 0;
                aaAccountBacklogDelta(best_any, old_bbytes, 0);
            }
            best_any->bound_head = 0;
            best_any->bound_count = 0;
            best_any->start_offset = best_any->end_offset;
        } else {
            break;
        }
    }
}

void aaBacklogAppendSetEx(const aaShardId *shard_id,
                          uint16_t deployment_id,
                          const char *data,
                          size_t len,
                          uint64_t hlc,
                          uint64_t canon_end_offset,
                          const char *origin_replid,
                          uint64_t failover_epoch,
                          const aaDeploymentOverflowSet *overflow) {
    if (!data || len == 0) return;
    if (canon_end_offset > 0 && canon_end_offset < len) {
        char us[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(shard_id, us);
        serverLog(LL_WARNING,
                  "AA: Ignoring backlog append with canon_end_offset=%llu < len=%zu for stream=%s",
                  (unsigned long long)canon_end_offset, len, us);
        return;
    }
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(shard_id, deployment_id);
    int has_canon = (canon_end_offset > 0);
    uint64_t frame_start = has_canon ? (canon_end_offset - len) : b->end_offset;

    if (has_canon) {
        int in_valid = (origin_replid && aaIsHex40(origin_replid, strlen(origin_replid)) &&
                        !aaIsAllZeroHex40(origin_replid));
        if (in_valid) {
            int b_valid = (b->active_replid[0] != '\0' &&
                           aaIsHex40(b->active_replid, AA_REPLID_SIZE) &&
                           !aaIsAllZeroHex40(b->active_replid));
            if (!b_valid) {
                aaCopyReplid(b->active_replid, origin_replid);
                b->failover_epoch = failover_epoch;
            } else if (strcmp(b->active_replid, origin_replid) != 0) {
                if (failover_epoch > b->failover_epoch) {
                    aaClearBacklogRing(b);
                    b->hist_head = 0;
                    b->hist_count = 0;
                    b->start_offset = frame_start;
                    b->end_offset = frame_start;
                    aaCopyReplid(b->active_replid, origin_replid);
                    b->failover_epoch = failover_epoch;
                } else {
                    return;
                }
            } else if (failover_epoch > b->failover_epoch) {
                b->failover_epoch = failover_epoch;
            }
        }
        if (b->bound_count == 0 && b->end_offset == 0) {
            b->start_offset = frame_start;
            b->end_offset = frame_start;
        }
        if (frame_start < b->end_offset) return;
        if (frame_start > b->end_offset) {
            aaClearBacklogRing(b);
            b->start_offset = frame_start;
            b->end_offset = frame_start;
        }
    }

    uint64_t target_end = has_canon ? canon_end_offset : (b->end_offset + len);

    /* Spool every post-fork frame to active FULLSYNC_AA disk tail spools strictly
     * before zero-buffer or oversize ring resets so small backlogs still converge. */
    if (server.aa_fullsync_senders && listLength(server.aa_fullsync_senders) > 0) {
        const char *sp_replid = (origin_replid && origin_replid[0] != '\0') ? origin_replid : b->active_replid;
        uint64_t sp_epoch = has_canon ? failover_epoch : b->failover_epoch;
        aaFullSyncSpoolAppend(&b->shard_id, deployment_id, sp_replid, sp_epoch,
                              target_end, hlc, data, len, overflow);
    }

    /* Zero-buffer metadata-only or oversized frame rule: advance canonical cursor and reset ring window. */
    if (b->cap == 0 || !b->buf || len > b->cap / 2) {
        aaClearBacklogRing(b);
        b->end_offset = target_end;
        b->start_offset = b->end_offset;
        server.aa_backlog_oversize_reset_total++;
        if (hlc > b->latest_hlc) b->latest_hlc = hlc;
        return;
    }

    uint64_t prev_end = b->end_offset;
    size_t pos = (size_t)(frame_start % b->cap);
    size_t first = b->cap - pos;
    if (first > len) first = len;
    memcpy(b->buf + pos, data, first);
    if (len > first) memcpy(b->buf, data + first, len - first);
    b->end_offset = target_end;

    /* Advance start_offset ONLY to an exact recorded frame boundary >= (end_offset - cap). */
    if (b->end_offset - b->start_offset > b->cap) {
        uint64_t min_start = b->end_offset - b->cap;
        uint64_t new_start = prev_end;
        while (b->bound_count > 0) {
            size_t evict_idx = b->bound_head;
            uint64_t cand = b->bounds[evict_idx];
            aaFreeBacklogOverflowAt(b, evict_idx);
            b->bound_head = (b->bound_head + 1) % b->bound_cap;
            b->bound_count--;
            if (cand >= min_start) {
                new_start = cand;
                break;
            }
        }
        b->start_offset = new_start;
        if (b->multi_high_end_offset > 0 && new_start >= b->multi_high_end_offset) {
            b->multi_high_end_offset = 0;
        }
    }
    aaBacklogPushBoundarySetEx(b, b->end_offset, overflow);
    {
        aaFrameHdrV4 bhdr;
        if (aaExtractHdrFromRawFrame(data, len, NULL, &bhdr) &&
            bhdr.op_type == AA_OP_MULTI && target_end > b->multi_high_end_offset) {
            b->multi_high_end_offset = target_end;
        }
    }
    if (hlc > b->latest_hlc) b->latest_hlc = hlc;
}

void aaBacklogAppendEx(const aaShardId *shard_id,
                       uint16_t deployment_id,
                       const char *data,
                       size_t len,
                       uint64_t hlc,
                       uint64_t canon_end_offset,
                       const char *origin_replid,
                       uint64_t failover_epoch,
                       const uint16_t *overflow,
                       size_t overflow_len) {
    if (overflow && overflow_len > 0) {
        aaDeploymentOverflowSet ov;
        aaOverflowSetInit(&ov);
        if (aaOverflowSetMerge(NULL, overflow, overflow_len, 0, &ov) == C_OK) {
            aaBacklogAppendSetEx(shard_id, deployment_id, data, len, hlc, canon_end_offset,
                                 origin_replid, failover_epoch, &ov);
            aaOverflowSetFree(&ov);
            return;
        }
        aaOverflowSetFree(&ov);
    }
    aaBacklogAppendSetEx(shard_id, deployment_id, data, len, hlc, canon_end_offset,
                         origin_replid, failover_epoch, NULL);
}

void aaBacklogAppend(const aaShardId *shard_id, uint16_t deployment_id, const char *data, size_t len, uint64_t hlc) {
    aaBacklogAppendEx(shard_id, deployment_id, data, len, hlc, 0, NULL, 0, NULL, 0);
}

void aaBacklogCopyBytes(const aaOriginBacklog *b, uint64_t off, char *dst, size_t len) {
    if (!b || b->cap == 0 || !b->buf || !dst || len == 0) return;
    size_t pos = (size_t)(off % b->cap);
    size_t first = b->cap - pos;
    if (first > len) first = len;
    memcpy(dst, b->buf + pos, first);
    if (len > first) memcpy(dst + first, b->buf, len - first);
}

aaOriginOffset *aaFindVRepl(const aaShardId *shard_uuid) {
    if (!server.aa_v_repl || !shard_uuid || !aaShardIdIsValid(shard_uuid)) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        if (aaShardIdEq(&v->shard_id, shard_uuid)) return v;
    }
    return NULL;
}

aaOriginOffset *aaFindVReplByDeployment(uint16_t deployment_id) {
    if (!server.aa_v_repl || deployment_id == 0) return NULL;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        if (v->deployment_id == deployment_id) return v;
    }
    return NULL;
}

aaOriginOffset *aaGetOrCreateVRepl(const aaShardId *shard_uuid, uint16_t deployment_id) {
    const aaShardId *eff_uuid = (shard_uuid && aaShardIdIsValid(shard_uuid)) ? shard_uuid : &server.aa_shard_id;
    aaOriginOffset *v = aaFindVRepl(eff_uuid);
    if (v) {
        if (deployment_id > 0 && v->deployment_id == 0) v->deployment_id = deployment_id;
        return v;
    }
    v = zcalloc(sizeof(*v));
    v->shard_id = *eff_uuid;
    v->deployment_id = deployment_id;
    aaCopyReplid(v->origin_replid, aaShardIdEq(eff_uuid, &server.aa_shard_id) ? server.replid : NULL);
    listAddNodeTail(server.aa_v_repl, v);
    return v;
}

void aaDropStreamState(const aaShardId *shard_uuid) {
    if (!shard_uuid || !aaShardIdIsValid(shard_uuid)) return;
    if (server.aa_v_repl) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (aaShardIdEq(&v->shard_id, shard_uuid)) {
                aaDedupFreeArrays(v);
                zfree(v);
                listDelNode(server.aa_v_repl, ln);
            }
        }
    }
    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (aaShardIdEq(&b->shard_id, shard_uuid)) {
                aaFreeAllBacklogOverflow(b);
                if (b->tracked_bytes > 0) aaAccountBacklogDelta(b, b->tracked_bytes, 0);
                zfree(b->buf);
                zfree(b->bounds);
                zfree(b);
                listDelNode(server.aa_origin_backlogs, ln);
            }
        }
    }
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (p->acked_origins && p->acked_origin_count > 0) {
                size_t i = 0;
                while (i < p->acked_origin_count) {
                    if (aaShardIdEq(&p->acked_origins[i].shard_id, shard_uuid)) {
                        p->acked_origins[i] = p->acked_origins[--p->acked_origin_count];
                    } else {
                        i++;
                    }
                }
            }
            if (p->fwd_acks) {
                aaFwdPairKey stack_keys[32];
                aaFwdPairKey *dkeys = stack_keys;
                size_t dcnt = 0, dcap = 32;
                hashtableIterator fit;
                hashtableInitIterator(&fit, p->fwd_acks, 0);
                void *fe;
                while (hashtableNext(&fit, &fe)) {
                    const aaPeerFwdAck *f = fe;
                    if (aaShardIdEq(&f->key.origin_id, shard_uuid) ||
                        aaShardIdEq(&f->key.observer_id, shard_uuid)) {
                        if (dcnt >= dcap) {
                            size_t ncap = dcap * 2;
                            aaFwdPairKey *nd = zmalloc(ncap * sizeof(*nd));
                            memcpy(nd, dkeys, dcnt * sizeof(*nd));
                            if (dkeys != stack_keys) zfree(dkeys);
                            dkeys = nd;
                            dcap = ncap;
                        }
                        dkeys[dcnt++] = f->key;
                    }
                }
                hashtableCleanupIterator(&fit);
                for (size_t di = 0; di < dcnt; di++) {
                    hashtableDelete(p->fwd_acks, &dkeys[di]);
                }
                if (dkeys != stack_keys) zfree(dkeys);
            }
            if (p->obs_deps) {
                hashtableDelete(p->obs_deps, shard_uuid);
            }
        }
    }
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

static size_t aaDedupEffectiveMaxEntries(void) {
    unsigned long long cfg = server.aa_dedup_max_entries;
    if (cfg == 0) return AA_DEDUP_MAX_ENTRIES_DEFAULT;
    if (cfg > AA_DEDUP_MAX_ENTRIES_LIMIT) return (size_t)AA_DEDUP_MAX_ENTRIES_LIMIT;
    return (size_t)cfg;
}

static size_t aaDedupIndexCapFor(size_t ring_cap) {
    /* Keep open-addressed load factor <= 0.5 (at least 1 empty UINT32_MAX slot
     * even when ring_cap == 1) so probe and backward-shift loops always terminate. */
    size_t need = ring_cap * 2;
    size_t p = 2;
    while (p < need) p *= 2;
    return p;
}

static void aaDedupIndexInsert(aaOriginOffset *v, uint32_t ring_pos) {
    const aaDedupEntry *e = &v->seen_entries[ring_pos];
    size_t mask = v->seen_idx_cap - 1;
    size_t slot = aaDedupHash(e->replid_hash, e->offset, e->is_split_reconciled, v->seen_idx_cap);
    while (v->seen_idx[slot] != UINT32_MAX) {
        slot = (slot + 1) & mask;
    }
    v->seen_idx[slot] = ring_pos;
}

int aaIsCoveredByContigOffset(const aaOriginOffset *v,
                              const char *replid,
                              uint64_t epoch,
                              uint64_t offset,
                              uint8_t is_split,
                              int is_orphan) {
    /* Contiguous-offset fast path: only exact-lineage non-split, non-orphan frames
     * with offset <= v->offset are proven already applied, letting steady-state
     * in-order streams skip allocating the dedup ring entirely (0 B). */
    if (!v || !replid || offset == 0 || is_split || is_orphan) return 0;
    if (v->origin_replid[0] == '\0' || aaIsAllZeroHex40(v->origin_replid)) return 0;
    if (strcmp(v->origin_replid, replid) != 0) return 0;
    if (epoch > v->epoch) return 0;
    return offset <= v->offset;
}

int aaDedupContains(const aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split) {
    if (!v || !v->seen_entries || !v->seen_idx || v->seen_cap == 0 ||
        v->seen_idx_cap == 0 || v->seen_count == 0 || offset == 0) {
        return 0;
    }
    uint64_t rh = aaReplidHash64(replid);
    size_t mask = v->seen_idx_cap - 1;
    size_t slot = aaDedupHash(rh, offset, is_split, v->seen_idx_cap);
    for (size_t step = 0; step < v->seen_idx_cap; step++) {
        uint32_t pos = v->seen_idx[slot];
        if (pos == UINT32_MAX) return 0;
        const aaDedupEntry *e = &v->seen_entries[pos];
        /* Compare fields individually rather than memcmp (struct has trailing padding). */
        if (e->replid_hash == rh && e->offset == offset && e->is_split_reconciled == is_split) return 1;
        slot = (slot + 1) & mask;
    }
    return 0;
}

static void aaDedupEvictOldest(aaOriginOffset *v) {
    if (!v || !v->seen_entries || !v->seen_idx || v->seen_cap == 0 ||
        v->seen_idx_cap == 0 || v->seen_count == 0) {
        return;
    }
    uint32_t victim_pos = (uint32_t)v->seen_head;
    const aaDedupEntry *victim = &v->seen_entries[victim_pos];
    size_t mask = v->seen_idx_cap - 1;
    size_t hole = aaDedupHash(victim->replid_hash, victim->offset,
                              victim->is_split_reconciled, v->seen_idx_cap);
    while (v->seen_idx[hole] != UINT32_MAX && v->seen_idx[hole] != victim_pos) {
        hole = (hole + 1) & mask;
    }
    serverAssert(v->seen_idx[hole] == victim_pos);

    /* Knuth TAOCP §6.4 Algorithm R backward-shift deletion: avoids tombstones so
     * sustained FIFO wraparound never degrades linear-probe chains or leaks slots. */
    size_t cur = (hole + 1) & mask;
    while (v->seen_idx[cur] != UINT32_MAX) {
        uint32_t cur_pos = v->seen_idx[cur];
        const aaDedupEntry *ce = &v->seen_entries[cur_pos];
        size_t home = aaDedupHash(ce->replid_hash, ce->offset,
                                  ce->is_split_reconciled, v->seen_idx_cap);
        /* Shift cur into hole iff hole lies strictly before cur in cyclic probe order from home. */
        if (((hole - home) & mask) < ((cur - home) & mask)) {
            v->seen_idx[hole] = cur_pos;
            hole = cur;
        }
        cur = (cur + 1) & mask;
    }
    v->seen_idx[hole] = UINT32_MAX;
    if (++v->seen_head == v->seen_cap) v->seen_head = 0;
    v->seen_count--;
    server.aa_dedup_evictions_total++;
}

static void aaDedupResize(aaOriginOffset *v, size_t new_cap) {
    if (!v) return;
    if (new_cap == 0) {
        aaDedupFreeArrays(v);
        v->seen_cap = 0;
        v->seen_idx_cap = 0;
        v->seen_head = 0;
        v->seen_count = 0;
        return;
    }
    if (new_cap > AA_DEDUP_MAX_ENTRIES_LIMIT) new_cap = (size_t)AA_DEDUP_MAX_ENTRIES_LIMIT;

    size_t keep = v->seen_count;
    size_t drop = 0;
    if (keep > new_cap) {
        drop = keep - new_cap;
        keep = new_cap;
    }
    size_t nidx_cap = aaDedupIndexCapFor(new_cap);
    aaDedupEntry *nentries = zmalloc(new_cap * sizeof(aaDedupEntry));
    uint32_t *nidx = zmalloc(nidx_cap * sizeof(uint32_t));
    /* UINT32_MAX marks empty index slots because 0 is a valid ring index. */
    memset(nidx, 0xff, nidx_cap * sizeof(uint32_t));

    if (v->seen_entries && v->seen_cap > 0 && keep > 0) {
        /* Linearize surviving newest entries into [0..keep-1] so seen_head resets to 0. */
        for (size_t i = 0; i < keep; i++) {
            size_t old_pos = (v->seen_head + drop + i) % v->seen_cap;
            nentries[i] = v->seen_entries[old_pos];
        }
    }
    aaDedupFreeArrays(v);
    aaDedupAccountAdd(zmalloc_size(nentries));
    aaDedupAccountAdd(zmalloc_size(nidx));
    v->seen_entries = nentries;
    v->seen_idx = nidx;
    v->seen_cap = new_cap;
    v->seen_idx_cap = nidx_cap;
    v->seen_head = 0;
    v->seen_count = keep;
    if (drop > 0) server.aa_dedup_evictions_total += drop;

    for (uint32_t i = 0; i < (uint32_t)keep; i++) {
        aaDedupIndexInsert(v, i);
    }
}

int aaDedupInsert(aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split) {
    if (!v || offset == 0) return C_OK;
    size_t max_entries = aaDedupEffectiveMaxEntries();

    /* Handle direct-mutation shrink before duplicate lookup so surviving-window
     * semantics stay exact; empty oversized tables shrink to min(max_entries, INIT_CAP). */
    if (v->seen_entries && (v->seen_count > max_entries || v->seen_cap > max_entries)) {
        size_t ncap = (v->seen_count == 0 && max_entries > AA_DEDUP_INIT_CAP)
                          ? AA_DEDUP_INIT_CAP
                          : max_entries;
        aaDedupResize(v, ncap);
    }
    if (aaDedupContains(v, replid, offset, is_split)) return C_OK;

    if (!v->seen_entries || !v->seen_idx) {
        size_t ncap = (max_entries < AA_DEDUP_INIT_CAP) ? max_entries : AA_DEDUP_INIT_CAP;
        aaDedupResize(v, ncap);
    } else if (v->seen_count == v->seen_cap && v->seen_cap < max_entries) {
        size_t ncap = (v->seen_cap <= max_entries / 2) ? v->seen_cap * 2 : max_entries;
        aaDedupResize(v, ncap);
    } else if (v->seen_count >= v->seen_cap) {
        aaDedupEvictOldest(v);
    }

    size_t pos = v->seen_head + v->seen_count;
    if (pos >= v->seen_cap) pos -= v->seen_cap;
    v->seen_entries[pos].replid_hash = aaReplidHash64(replid);
    v->seen_entries[pos].offset = offset;
    v->seen_entries[pos].is_split_reconciled = is_split;
    aaDedupIndexInsert(v, (uint32_t)pos);
    v->seen_count++;
    return C_OK; /* Bounded FIFO eviction always succeeds; never drop peer links on cap. */
}

void aaDedupReset(aaOriginOffset *v) {
    if (!v) return;
    if (!v->seen_entries || !v->seen_idx || v->seen_cap > 4096) {
        aaDedupResize(v, 0);
        return;
    }
    if (v->seen_idx_cap > 0) {
        memset(v->seen_idx, 0xff, v->seen_idx_cap * sizeof(uint32_t));
    }
    v->seen_head = 0;
    v->seen_count = 0;
}

void aaResizeAllDedupTables(void) {
    if (!server.aa_v_repl) return;
    size_t max_entries = aaDedupEffectiveMaxEntries();
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        if (!v || !v->seen_entries || v->seen_cap == 0) continue;
        if (v->seen_count == 0 && v->seen_cap > max_entries) {
            aaDedupResize(v, 0);
        } else if (v->seen_cap > max_entries || v->seen_count > max_entries) {
            aaDedupResize(v, max_entries);
        }
    }
}

void aaAdvanceVReplEx(const aaShardId *shard_uuid,
                      uint16_t deployment_id,
                      const char *origin_replid,
                      uint64_t epoch,
                      uint64_t hdr_origin_offset,
                      uint64_t canon_len,
                      uint64_t hlc,
                      int advance_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(shard_uuid, deployment_id);
    if (origin_replid && aaIsHex40(origin_replid, strlen(origin_replid))) {
        int new_valid = !aaIsAllZeroHex40(origin_replid);
        int had_valid = (v->origin_replid[0] != '\0' && !aaIsAllZeroHex40(v->origin_replid));
        if (epoch > v->epoch) {
            if (new_valid && had_valid && strcmp(v->origin_replid, origin_replid) != 0) {
                /* C1: new failover run restarts origin byte offsets from 0. Mirror
                 * FULLSYNC_AA by keeping monotonic last_applied_hlc / last_durable_hlc
                 * while resetting contiguous offset and HLC cursors so the new run is
                 * not stuck behind the prior run's higher offset. */
                v->offset = 0;
                v->durable_offset = 0;
                v->last_contig_hlc = 0;
                v->last_contig_durable_hlc = 0;
            }
            /* Guard copy so synthetic all-zero replids cannot clobber a valid
             * origin_replid while v->epoch still advances below. */
            if (new_valid) aaCopyReplid(v->origin_replid, origin_replid);
        } else if (epoch == v->epoch && !had_valid) {
            aaCopyReplid(v->origin_replid, origin_replid);
        }
    }
    if (epoch > v->epoch) v->epoch = epoch;
    if (advance_offset && hdr_origin_offset > 0 &&
        v->origin_replid[0] != '\0' && origin_replid != NULL &&
        strcmp(v->origin_replid, origin_replid) == 0 && epoch <= v->epoch) {
        if (hdr_origin_offset == v->offset + canon_len) {
            v->offset = hdr_origin_offset;
            if (hlc > v->last_contig_hlc) v->last_contig_hlc = hlc;
        } else if (hdr_origin_offset > v->offset + canon_len) {
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(shard_uuid, us);
            serverLog(LL_DEBUG,
                      "AA: Gap detected for stream=%s (expected_end=%llu got=%llu canon_len=%llu); holding offset=%llu",
                      us,
                      (unsigned long long)(v->offset + canon_len),
                      (unsigned long long)hdr_origin_offset,
                      (unsigned long long)canon_len,
                      (unsigned long long)v->offset);
        }
    }
    if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
    if (hlc > server.aa_applied_hlc_watermark) server.aa_applied_hlc_watermark = hlc;
    if (!aaIsFsyncGated()) {
        if (v->offset > v->durable_offset) v->durable_offset = v->offset;
        if (v->last_applied_hlc > v->last_durable_hlc) v->last_durable_hlc = v->last_applied_hlc;
        if (v->last_contig_hlc > v->last_contig_durable_hlc) v->last_contig_durable_hlc = v->last_contig_hlc;
        if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
            server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
        }
    }
}

void aaSetVReplDurable(const aaShardId *shard_uuid, uint16_t deployment_id, uint64_t durable_offset) {
    aaOriginOffset *v = aaGetOrCreateVRepl(shard_uuid, deployment_id);
    if (durable_offset > v->offset) v->offset = durable_offset;
    if (durable_offset > v->durable_offset) v->durable_offset = durable_offset;
}

/* ---------- Wire-Only Region Overflow Helpers (Regions >= 65) ---------- */

void aaOverflowSetInit(aaDeploymentOverflowSet *set) {
    if (!set) return;
    memset(set, 0, sizeof(*set));
}

void aaOverflowSetFree(aaDeploymentOverflowSet *set) {
    if (!set) return;
    if (set->bitmap) zfree(set->bitmap);
    memset(set, 0, sizeof(*set));
}

int aaOverflowSetContains(const aaDeploymentOverflowSet *set, uint16_t target) {
    if (!set || set->len == 0 || target <= AA_SEEN_MASK_MAX_DEPLOYMENT || target > 65534) return 0;
    if (set->is_bitmap) {
        if (!set->bitmap) return 0;
        return (set->bitmap[target >> 3] & (uint8_t)(1U << (target & 7))) != 0;
    }
    for (size_t i = 0; i < set->len; i++) {
        if (set->list[i] == target) return 1;
    }
    return 0;
}

static int aaOverflowSetAdd(aaDeploymentOverflowSet *set, uint16_t r) {
    if (r <= AA_SEEN_MASK_MAX_DEPLOYMENT || r > 65534) return C_ERR;
    if (!set->is_bitmap) {
        for (size_t i = 0; i < set->len; i++) {
            if (set->list[i] == r) return C_OK;
        }
        if (set->len < AA_MAX_DEPLOYMENT_OVERFLOW) {
            set->list[set->len++] = r;
            return C_OK;
        }
        uint8_t *bmp = zcalloc(AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
        for (size_t i = 0; i < set->len; i++) {
            uint16_t id = set->list[i];
            bmp[id >> 3] |= (uint8_t)(1U << (id & 7));
        }
        bmp[r >> 3] |= (uint8_t)(1U << (r & 7));
        set->bitmap = bmp;
        set->is_bitmap = 1;
        set->len++;
        return C_OK;
    }
    uint8_t mask = (uint8_t)(1U << (r & 7));
    if ((set->bitmap[r >> 3] & mask) == 0) {
        set->bitmap[r >> 3] |= mask;
        set->len++;
    }
    return C_OK;
}

int aaOverflowSetMerge(const aaDeploymentOverflowSet *a,
                       const uint16_t *b_list,
                       size_t b_len,
                       uint16_t extra_reg,
                       aaDeploymentOverflowSet *out) {
    if (!out) return C_ERR;
    aaDeploymentOverflowSet tmp;
    aaOverflowSetInit(&tmp);
    if (a && a->len > 0) {
        if (a->is_bitmap) {
            if (!a->bitmap) {
                aaOverflowSetFree(out);
                return C_ERR;
            }
            tmp.bitmap = zmalloc(AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
            memcpy(tmp.bitmap, a->bitmap, AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
            tmp.is_bitmap = 1;
            tmp.len = a->len;
        } else {
            for (size_t i = 0; i < a->len; i++) {
                if (aaOverflowSetAdd(&tmp, a->list[i]) != C_OK) {
                    aaOverflowSetFree(&tmp);
                    aaOverflowSetFree(out);
                    return C_ERR;
                }
            }
        }
    }
    for (size_t i = 0; i < b_len; i++) {
        if (aaOverflowSetAdd(&tmp, b_list[i]) != C_OK) {
            aaOverflowSetFree(&tmp);
            aaOverflowSetFree(out);
            return C_ERR;
        }
    }
    if (extra_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && extra_reg <= 65534) {
        if (aaOverflowSetAdd(&tmp, extra_reg) != C_OK) {
            aaOverflowSetFree(&tmp);
            aaOverflowSetFree(out);
            return C_ERR;
        }
    }
    aaOverflowSetFree(out);
    *out = tmp;
    return C_OK;
}

void aaOverflowSetRemove(aaDeploymentOverflowSet *set, uint16_t target) {
    if (!set || set->len == 0 || target <= AA_SEEN_MASK_MAX_DEPLOYMENT || target > 65534) return;
    if (!set->is_bitmap) {
        for (size_t i = 0; i < set->len; i++) {
            if (set->list[i] == target) {
                if (i + 1 < set->len) {
                    memmove(&set->list[i], &set->list[i + 1], (set->len - i - 1) * sizeof(uint16_t));
                }
                set->len--;
                return;
            }
        }
        return;
    }
    if (!set->bitmap) return;
    uint8_t mask = (uint8_t)(1U << (target & 7));
    if ((set->bitmap[target >> 3] & mask) == 0) return;
    set->bitmap[target >> 3] &= (uint8_t)~mask;
    set->len--;
    if (set->len <= AA_MAX_DEPLOYMENT_OVERFLOW) {
        size_t cnt = 0;
        for (size_t bi = 0; bi < AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES; bi++) {
            uint8_t byte = set->bitmap[bi];
            if (!byte) continue;
            for (int bit = 0; bit < 8; bit++) {
                if (byte & (1U << bit)) {
                    set->list[cnt++] = (uint16_t)((bi << 3) | (size_t)bit);
                }
            }
        }
        zfree(set->bitmap);
        set->bitmap = NULL;
        set->is_bitmap = 0;
        set->len = cnt;
    }
}

int aaOverflowParseWire(const uint8_t *buf, size_t len, aaDeploymentOverflowSet *out) {
    if (!buf || !out) return C_ERR;
    aaOverflowSetInit(out);
    if (len == AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES) {
        for (size_t i = 0; i < 8; i++) {
            if (buf[i] != 0) return C_ERR; /* bits 0..63 must be zero */
        }
        if ((buf[8] & 0x01U) != 0) return C_ERR;     /* bit 64 must be zero */
        if ((buf[8191] & 0x80U) != 0) return C_ERR;  /* bit 65535 must be zero */
        size_t pop = 0;
        for (size_t i = 8; i < AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES; i++) {
            pop += (size_t)__builtin_popcount((unsigned int)buf[i]);
        }
        if (pop <= AA_MAX_DEPLOYMENT_OVERFLOW) return C_ERR;
        out->bitmap = zmalloc(AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
        memcpy(out->bitmap, buf, AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
        out->is_bitmap = 1;
        out->len = pop;
        return C_OK;
    }
    if (len >= 2 && len <= AA_MAX_DEPLOYMENT_OVERFLOW * 2 && (len % 2) == 0) {
        size_t ocnt = len / 2;
        for (size_t i = 0; i < ocnt; i++) {
            uint16_t reg = aaGetLE16(buf + i * 2);
            if (reg <= AA_SEEN_MASK_MAX_DEPLOYMENT || reg > 65534 ||
                aaOverflowSetContains(out, reg)) {
                aaOverflowSetFree(out);
                return C_ERR;
            }
            out->list[out->len++] = reg;
        }
        return C_OK;
    }
    return C_ERR;
}

int aaDeploymentOverflowContains(const uint16_t *ov, size_t count, uint16_t target) {
    if (!ov || target <= AA_SEEN_MASK_MAX_DEPLOYMENT) return 0;
    for (size_t i = 0; i < count; i++) {
        if (ov[i] == target) return 1;
    }
    return 0;
}

int aaDeploymentOverflowMerge(const uint16_t *a,
                          size_t a_len,
                          const uint16_t *b,
                          size_t b_len,
                          uint16_t extra_reg,
                          uint16_t out[AA_MAX_DEPLOYMENT_OVERFLOW],
                          size_t *out_len) {
    size_t cnt = 0;
    for (size_t i = 0; i < a_len; i++) {
        uint16_t r = a[i];
        if (r <= AA_SEEN_MASK_MAX_DEPLOYMENT || r > 65534) return C_ERR;
        if (aaDeploymentOverflowContains(out, cnt, r)) continue;
        if (cnt >= AA_MAX_DEPLOYMENT_OVERFLOW) return C_ERR;
        out[cnt++] = r;
    }
    for (size_t i = 0; i < b_len; i++) {
        uint16_t r = b[i];
        if (r <= AA_SEEN_MASK_MAX_DEPLOYMENT || r > 65534) return C_ERR;
        if (aaDeploymentOverflowContains(out, cnt, r)) continue;
        if (cnt >= AA_MAX_DEPLOYMENT_OVERFLOW) return C_ERR;
        out[cnt++] = r;
    }
    if (extra_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && extra_reg <= 65534 &&
        !aaDeploymentOverflowContains(out, cnt, extra_reg)) {
        if (cnt >= AA_MAX_DEPLOYMENT_OVERFLOW) return C_ERR;
        out[cnt++] = extra_reg;
    }
    *out_len = cnt;
    return C_OK;
}

int aaExtractHdrFromRawFrame(const char *buf, size_t len, size_t *out_hdr_off, aaFrameHdrV4 *out_hdr) {
    if (!buf || len < 24 || buf[0] != '*') return 0;
    const char *p = buf + 1;
    const char *end = buf + len;
    while (p < end && *p >= '0' && *p <= '9') p++;
    if (p + 2 > end || p[0] != '\r' || p[1] != '\n') return 0;
    p += 2;
    const char tag4[] = "$7\r\nAAFRAME\r\n$104\r\n";
    size_t tlen = sizeof(tag4) - 1;
    if ((size_t)(end - p) >= tlen + sizeof(aaFrameHdrV4) + 2 &&
        strncasecmp(p, tag4, tlen) == 0 &&
        p[tlen + sizeof(aaFrameHdrV4)] == '\r' &&
        p[tlen + sizeof(aaFrameHdrV4) + 1] == '\n') {
        p += tlen;
        if (out_hdr_off) *out_hdr_off = (size_t)(p - buf);
        if (out_hdr) aaDecodeFrameHdrV4((const uint8_t *)p, out_hdr);
        return 1;
    }
    return 0;
}

int aaAppendDeploymentOverflowSetToFrame(const char *canon,
                                         size_t len,
                                         const aaDeploymentOverflowSet *in_ov,
                                         uint16_t extra_reg,
                                         sds *out_wire) {
    aaDeploymentOverflowSet ov;
    aaOverflowSetInit(&ov);
    if (aaOverflowSetMerge(in_ov, NULL, 0, extra_reg, &ov) != C_OK) {
        aaOverflowSetFree(&ov);
        return C_ERR;
    }
    if (ov.len == 0) {
        aaOverflowSetFree(&ov);
        *out_wire = sdsnewlen(canon, len);
        return C_OK;
    }
    aaFrameHdrV4 hdr;
    size_t hdr_off = 0;
    if (!aaExtractHdrFromRawFrame(canon, len, &hdr_off, &hdr)) {
        aaOverflowSetFree(&ov);
        *out_wire = sdsnewlen(canon, len);
        return C_OK;
    }
    const char *p = canon + 1;
    const char *end = canon + len;
    long long argc = 0;
    const char *nl = memchr(p, '\r', (size_t)(end - p));
    if (!nl || !string2ll(p, (size_t)(nl - p), &argc) || argc < 2) {
        aaOverflowSetFree(&ov);
        *out_wire = sdsnewlen(canon, len);
        return C_OK;
    }
    /* Wire-only overflow bulk string sits immediately after optional prev_hlc and val_hlc. */
    const char *ins = canon + hdr_off + sizeof(aaFrameHdrV4) + 2;
    int skip_args = ((hdr.flags & AA_FLAG_HAS_PREV_HLC) ? 1 : 0) +
                    ((hdr.flags & AA_FLAG_HAS_VAL_HLC) ? 1 : 0);
    for (int i = 0; i < skip_args; i++) {
        if (ins >= end || *ins != '$') {
            aaOverflowSetFree(&ov);
            return C_ERR;
        }
        const char *bnl = memchr(ins + 1, '\r', (size_t)(end - (ins + 1)));
        long long blen = 0;
        if (!bnl || bnl + 2 > end || !string2ll(ins + 1, (size_t)(bnl - (ins + 1)), &blen) || blen < 0) {
            aaOverflowSetFree(&ov);
            return C_ERR;
        }
        ins = bnl + 2 + blen + 2;
        if (ins > end) {
            aaOverflowSetFree(&ov);
            return C_ERR;
        }
    }

    hdr.flags |= AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&hdr, enc_hdr);

    sds wire = sdsempty();
    wire = sdscatprintf(wire, "*%lld\r\n", argc + 1);
    size_t after_argc_off = (size_t)((nl + 2) - canon);
    wire = sdscatlen(wire, canon + after_argc_off, hdr_off - after_argc_off);
    wire = sdscatlen(wire, enc_hdr, sizeof(enc_hdr));
    size_t mid_start = hdr_off + sizeof(enc_hdr);
    size_t mid_len = (size_t)(ins - (canon + mid_start));
    wire = sdscatlen(wire, canon + mid_start, mid_len);
    if (ov.is_bitmap) {
        wire = sdscatprintf(wire, "$%u\r\n", AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
        wire = sdscatlen(wire, ov.bitmap, AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
    } else {
        uint8_t ov_bytes[AA_MAX_DEPLOYMENT_OVERFLOW * 2];
        for (size_t i = 0; i < ov.len; i++) {
            aaPutLE16(ov_bytes + i * 2, ov.list[i]);
        }
        size_t obytes = ov.len * 2;
        wire = sdscatprintf(wire, "$%zu\r\n", obytes);
        wire = sdscatlen(wire, ov_bytes, obytes);
    }
    wire = sdscatlen(wire, "\r\n", 2);
    wire = sdscatlen(wire, ins, (size_t)(end - ins));
    aaOverflowSetFree(&ov);
    *out_wire = wire;
    return C_OK;
}

int aaAppendDeploymentOverflowToFrame(const char *canon,
                                  size_t len,
                                  const uint16_t *in_overflow,
                                  size_t in_count,
                                  uint16_t extra_reg,
                                  sds *out_wire) {
    aaDeploymentOverflowSet set;
    aaOverflowSetInit(&set);
    if (in_overflow && in_count > 0) {
        if (aaOverflowSetMerge(NULL, in_overflow, in_count, 0, &set) != C_OK) {
            aaOverflowSetFree(&set);
            return C_ERR;
        }
    }
    int rc = aaAppendDeploymentOverflowSetToFrame(canon, len, &set, extra_reg, out_wire);
    aaOverflowSetFree(&set);
    return rc;
}

static void aaFailClosedOverflowPeer(client *peer, aaKnownPeer *kp, const char *ctx) {
    static const char err_msg[] = "-AAOVERFLOW_CAP path exceeds 64 deployments >=65\r\n";
    server.aa_overflow_drop_total++;
    serverLog(LL_WARNING, "AA: %s hit overflow cap (%u deployments >=65); closing peer link",
              ctx, AA_MAX_DEPLOYMENT_OVERFLOW);
    if (peer) {
        aaWritePeerProto(peer, err_msg, sizeof(err_msg) - 1);
        peer->flag.close_after_reply = 1;
    }
    if (kp && !kp->force_fullsync_persisted) {
        if (aaLineageSetPeerForceFullsync(&kp->shard_id, kp->deployment_id, 1) != C_OK) {
            char ustr[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&kp->shard_id, ustr);
            serverLog(LL_WARNING,
                      "AA: Failed to persist force_fullsync for shard_id=%s on %s overflow cap; keeping in-memory fence",
                      ustr, ctx);
            kp->force_fullsync_persisted = 1;
            aaMarkPeerForceFullsyncDirty();
        }
    }
}

void aaSendSingleFrameToPeersSetEx(const char *frame,
                                   size_t len,
                                   uint64_t hdr_seen_mask,
                                   const aaDeploymentOverflowSet *in_ov) {
    if (!server.aa_outbound_peers || listLength(server.aa_outbound_peers) == 0) return;

    aaFrameHdrV4 hdr;
    size_t hdr_off = 0;
    int has_hdr = aaExtractHdrFromRawFrame(frame, len, &hdr_off, &hdr);
    uint64_t base_mask = has_hdr ? hdr.seen_mask : hdr_seen_mask;
    aaShardId msg_id;
    memset(&msg_id, 0, sizeof(msg_id));
    if (has_hdr) aaShardIdFromHdrV4(&hdr, &msg_id);
    uint16_t self_reg = (uint16_t)server.aa_deployment_id;
    int is_self_origin = (has_hdr && aaShardIdEq(&msg_id, &server.aa_shard_id));
    size_t in_ov_len = in_ov ? in_ov->len : 0;

    uint64_t wire_mask = base_mask;
    if (AA_DEPLOYMENT_HAS_MASK_BIT(self_reg)) wire_mask |= AA_DEPLOYMENT_MASK_BIT(self_reg);
    int any_peer = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap || peer->flag.close_after_reply) continue;
        if (!peer->aa || !peer->aa->has_peer_uuid) continue;
        const aaShardId *pid = &peer->aa->peer_shard_id;
        if (aaShardIdIsValid(&msg_id) && aaShardIdEq(pid, &msg_id)) continue;
        aaKnownPeer *kp = aaFindKnownPeer(pid);
        if (kp && kp->retired) continue;
        uint16_t peer_reg = kp && kp->deployment_id ? kp->deployment_id : peer->aa->peer_deployment_id;
        int to_same_reg_sibling = (is_self_origin && peer_reg == self_reg);
        if (!to_same_reg_sibling) {
            if (self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && peer_reg == self_reg) continue;
            if (AA_DEPLOYMENT_HAS_MASK_BIT(peer_reg) && (base_mask & AA_DEPLOYMENT_MASK_BIT(peer_reg)) != 0) continue;
            if (peer_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && aaOverflowSetContains(in_ov, peer_reg)) continue;
        }
        any_peer = 1;
    }
    if (!any_peer) return;

    const char *send_base = frame;
    size_t send_len = len;
    sds ov_wire = NULL;
    int ov_capped_for_high_reg = 0;
    if (has_hdr && (self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT || in_ov_len > 0)) {
        if (aaAppendDeploymentOverflowSetToFrame(frame, len, in_ov, self_reg, &ov_wire) != C_OK) {
            ov_capped_for_high_reg = 1;
        } else {
            send_base = ov_wire;
            send_len = sdslen(ov_wire);
            has_hdr = aaExtractHdrFromRawFrame(send_base, send_len, &hdr_off, &hdr);
        }
    }

    char stack_buf[512];
    char *heap_buf = NULL;
    char *copy = (send_len <= sizeof(stack_buf)) ? stack_buf : (heap_buf = zmalloc(send_len));
    memcpy(copy, send_base, send_len);
    if (ov_wire) sdsfree(ov_wire);

    listRewind(server.aa_outbound_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        client *peer = ln->value;
        if (peer->flag.close_asap || peer->flag.close_after_reply) continue;
        if (!peer->aa || !peer->aa->has_peer_uuid) continue;
        const aaShardId *pid = &peer->aa->peer_shard_id;
        if (aaShardIdIsValid(&msg_id) && aaShardIdEq(pid, &msg_id)) continue;
        aaKnownPeer *kp = aaFindKnownPeer(pid);
        if (kp && kp->retired) continue;
        uint16_t peer_reg = kp && kp->deployment_id ? kp->deployment_id : peer->aa->peer_deployment_id;
        int to_same_reg_sibling = (is_self_origin && peer_reg == self_reg);
        if (!to_same_reg_sibling) {
            if (self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && peer_reg == self_reg) continue;
            if (AA_DEPLOYMENT_HAS_MASK_BIT(peer_reg) && (base_mask & AA_DEPLOYMENT_MASK_BIT(peer_reg)) != 0) continue;
            if (peer_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && aaOverflowSetContains(in_ov, peer_reg)) continue;
            if (ov_capped_for_high_reg) {
                aaFailClosedOverflowPeer(peer, kp, "relay");
                continue;
            }
        }
        if (has_hdr && hdr.op_type == AA_OP_MULTI &&
            (!peer->aa->peer_has_caps || !(peer->aa->peer_negotiated_caps & AA_CAP_MULTI))) {
            static const char cap_err[] = "-AA_CAP_REQUIRED AA_CAP_MULTI\r\n";
            aaWritePeerProto(peer, cap_err, sizeof(cap_err) - 1);
            peer->flag.close_after_reply = 1;
            continue;
        }
        if (to_same_reg_sibling && self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT) {
            aaWritePeerProto(peer, frame, len);
            if (kp) kp->frame_bytes_sent_total += (uint64_t)len;
            server.aa_frames_sent_total++;
            continue;
        }
        if (has_hdr) {
            uint64_t pmask = wire_mask;
            if (to_same_reg_sibling && AA_DEPLOYMENT_HAS_MASK_BIT(peer_reg)) {
                pmask &= ~AA_DEPLOYMENT_MASK_BIT(peer_reg);
            }
            hdr.seen_mask = pmask;
            hdr.flags &= (uint16_t)~AA_FLAG_LOCAL_HA_REPL;
            aaEncodeFrameHdrV4(&hdr, (uint8_t *)(copy + hdr_off));
        }
        aaWritePeerProto(peer, copy, send_len);
        if (kp) kp->frame_bytes_sent_total += (uint64_t)send_len;
        server.aa_frames_sent_total++;
    }
    if (heap_buf) zfree(heap_buf);
}

void aaSendSingleFrameToPeers(const char *frame,
                              size_t len,
                              uint64_t hdr_seen_mask,
                              const uint16_t *in_overflow,
                              size_t in_overflow_len) {
    if (in_overflow && in_overflow_len > 0) {
        aaDeploymentOverflowSet set;
        aaOverflowSetInit(&set);
        if (aaOverflowSetMerge(NULL, in_overflow, in_overflow_len, 0, &set) == C_OK) {
            aaSendSingleFrameToPeersSetEx(frame, len, hdr_seen_mask, &set);
            aaOverflowSetFree(&set);
            return;
        }
        aaOverflowSetFree(&set);
    }
    aaSendSingleFrameToPeersSetEx(frame, len, hdr_seen_mask, NULL);
}

static int aaReplayRawFrameWithOverflowEx(const char *raw,
                                          size_t flen,
                                          const aaDeploymentOverflowSet *side_ov,
                                          client *c,
                                          aaKnownPeer *kp,
                                          int is_self,
                                          uint16_t peer_reg,
                                          int is_forked_sibling) {
    aaFrameHdrV4 hdr;
    size_t hdr_off = 0;
    int has_hdr = aaExtractHdrFromRawFrame(raw, flen, &hdr_off, &hdr);
    if (has_hdr && hdr.op_type == AA_OP_MULTI &&
        (!c || !c->aa || !c->aa->peer_has_caps || !(c->aa->peer_negotiated_caps & AA_CAP_MULTI))) {
        static const char cap_err[] = "-AA_CAP_REQUIRED AA_CAP_MULTI\r\n";
        aaWritePeerProto(c, cap_err, sizeof(cap_err) - 1);
        if (c) c->flag.close_after_reply = 1;
        return C_ERR;
    }
    uint16_t self_reg = (uint16_t)server.aa_deployment_id;
    int same_reg_self_origin = (is_self && has_hdr && peer_reg == self_reg);

    if (!is_self && !is_forked_sibling) {
        if (has_hdr && peer_reg > 0 && peer_reg == hdr.deployment_id) return C_OK;
        if (peer_reg > 0 && peer_reg == self_reg) return C_OK;
        if (has_hdr && AA_DEPLOYMENT_HAS_MASK_BIT(peer_reg) && (hdr.seen_mask & AA_DEPLOYMENT_MASK_BIT(peer_reg)) != 0) {
            return C_OK;
        }
    }

    if (same_reg_self_origin) {
        if (AA_DEPLOYMENT_HAS_MASK_BIT(self_reg) && (hdr.seen_mask & AA_DEPLOYMENT_MASK_BIT(self_reg)) != 0) {
            sds copy = sdsnewlen(raw, flen);
            hdr.seen_mask &= ~AA_DEPLOYMENT_MASK_BIT(self_reg);
            aaEncodeFrameHdrV4(&hdr, (uint8_t *)(copy + hdr_off));
            aaWritePeerProto(c, copy, flen);
            sdsfree(copy);
        } else {
            aaWritePeerProto(c, raw, flen);
        }
        return C_OK;
    }

    if (!is_self && !is_forked_sibling && peer_reg > AA_SEEN_MASK_MAX_DEPLOYMENT &&
        aaOverflowSetContains(side_ov, peer_reg)) {
        return C_OK;
    }

    uint16_t hdr_ov[1] = {0};
    size_t hdr_ov_len = 0;
    if (has_hdr && hdr.deployment_id > AA_SEEN_MASK_MAX_DEPLOYMENT) {
        hdr_ov[0] = hdr.deployment_id;
        hdr_ov_len = 1;
    }
    aaDeploymentOverflowSet merged;
    aaOverflowSetInit(&merged);
    if (aaOverflowSetMerge(side_ov, hdr_ov, hdr_ov_len, self_reg, &merged) != C_OK) {
        aaOverflowSetFree(&merged);
        if (!is_self) {
            aaFailClosedOverflowPeer(c, kp, "backlog-replay");
            return C_ERR;
        }
        aaOverflowSetMerge(side_ov, NULL, 0, 0, &merged);
    }
    if (is_forked_sibling && peer_reg > AA_SEEN_MASK_MAX_DEPLOYMENT) {
        aaOverflowSetRemove(&merged, peer_reg);
    }
    if (!is_self && !is_forked_sibling && peer_reg > AA_SEEN_MASK_MAX_DEPLOYMENT &&
        aaOverflowSetContains(&merged, peer_reg)) {
        aaOverflowSetFree(&merged);
        return C_OK;
    }
    const char *send_raw = raw;
    sds raw_copy = NULL;
    if (is_forked_sibling && has_hdr) {
        int clear_mask = (AA_DEPLOYMENT_HAS_MASK_BIT(peer_reg) &&
                          (hdr.seen_mask & AA_DEPLOYMENT_MASK_BIT(peer_reg)) != 0);
        int clear_ov_flag = (merged.len == 0 && (hdr.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) != 0);
        if (clear_mask || clear_ov_flag) {
            raw_copy = sdsnewlen(raw, flen);
            if (clear_mask) hdr.seen_mask &= ~AA_DEPLOYMENT_MASK_BIT(peer_reg);
            if (clear_ov_flag) hdr.flags &= (uint16_t)~AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
            aaEncodeFrameHdrV4(&hdr, (uint8_t *)(raw_copy + hdr_off));
            send_raw = raw_copy;
        }
    }
    if (merged.len > 0) {
        sds wire = NULL;
        if (aaAppendDeploymentOverflowSetToFrame(send_raw, flen, &merged, 0, &wire) != C_OK) {
            if (raw_copy) sdsfree(raw_copy);
            aaOverflowSetFree(&merged);
            aaFailClosedOverflowPeer(c, kp, "backlog-replay");
            return C_ERR;
        }
        aaWritePeerProto(c, wire, sdslen(wire));
        sdsfree(wire);
    } else {
        aaWritePeerProto(c, send_raw, flen);
    }
    if (raw_copy) sdsfree(raw_copy);
    aaOverflowSetFree(&merged);
    return C_OK;
}

static int aaReplayRawFrameWithOverflow(const char *raw,
                                        size_t flen,
                                        const aaDeploymentOverflowSet *side_ov,
                                        client *c,
                                        aaKnownPeer *kp,
                                        int is_self,
                                        uint16_t peer_reg) {
    return aaReplayRawFrameWithOverflowEx(raw, flen, side_ov, c, kp, is_self, peer_reg, 0);
}

static int aaReplayFrameWithOverflowEx(const aaOriginBacklog *b,
                                       size_t slot_idx,
                                       const char *raw,
                                       size_t flen,
                                       client *c,
                                       aaKnownPeer *kp,
                                       int is_self,
                                       uint16_t peer_reg,
                                       int is_forked_sibling) {
    aaDeploymentOverflowSet side_ov;
    aaOverflowSetInit(&side_ov);
    if (b && b->bound_overflow && b->bound_overflow[slot_idx] && b->bound_overflow_len) {
        uint8_t slen = b->bound_overflow_len[slot_idx];
        if (slen == AA_OV_SLOT_BITMAP_SENTINEL) {
            if (aaOverflowParseWire((const uint8_t *)b->bound_overflow[slot_idx],
                                    AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES, &side_ov) != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to parse stored overflow bitmap at slot=%zu; aborting replay",
                          slot_idx);
                aaOverflowSetFree(&side_ov);
                return C_ERR;
            }
        } else if (slen > 0) {
            if (aaOverflowSetMerge(NULL, b->bound_overflow[slot_idx], slen, 0, &side_ov) != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to merge stored overflow list at slot=%zu; aborting replay",
                          slot_idx);
                aaOverflowSetFree(&side_ov);
                return C_ERR;
            }
        }
    }
    int rc = aaReplayRawFrameWithOverflowEx(raw, flen, &side_ov, c, kp, is_self, peer_reg, is_forked_sibling);
    aaOverflowSetFree(&side_ov);
    return rc;
}

int aaReplayFrameWithOverflow(const aaOriginBacklog *b,
                              size_t slot_idx,
                              const char *raw,
                              size_t flen,
                              client *c,
                              aaKnownPeer *kp,
                              int is_self,
                              uint16_t peer_reg) {
    return aaReplayFrameWithOverflowEx(b, slot_idx, raw, flen, c, kp, is_self, peer_reg, 0);
}

static int aaBacklogReplayForkedSibling(const aaOriginBacklog *b,
                                        client *c,
                                        aaKnownPeer *kp,
                                        uint16_t peer_reg,
                                        uint64_t max_end_off,
                                        size_t *out_replayed) {
    if (out_replayed) *out_replayed = 0;
    if (!b || !c || b->bound_count == 0 || b->start_offset >= b->end_offset) return C_OK;
    uint64_t frame_start = b->start_offset;
    for (size_t i = 0; i < b->bound_count; i++) {
        size_t slot_idx = (b->bound_head + i) % b->bound_cap;
        uint64_t frame_end = b->bounds[slot_idx];
        if (frame_end <= frame_start || frame_end > b->end_offset || frame_end > max_end_off) break;
        size_t flen = (size_t)(frame_end - frame_start);
        sds raw = sdsnewlen(NULL, flen);
        aaBacklogCopyBytes(b, frame_start, raw, flen);
        int rc = aaReplayFrameWithOverflowEx(b, slot_idx, raw, flen, c, kp, 0, peer_reg, 1);
        sdsfree(raw);
        if (rc != C_OK) return C_ERR;
        if (out_replayed) (*out_replayed)++;
        frame_start = frame_end;
    }
    return C_OK;
}

int aaBacklogReplayOtherUnseen(const aaOriginBacklog *b,
                                      client *c,
                                      aaKnownPeer *kp,
                                      uint16_t peer_reg,
                                      uint64_t max_end_off) {
    if (!b || !c || b->bound_count == 0 || b->start_offset >= b->end_offset) return C_OK;
    uint64_t frame_start = b->start_offset;
    for (size_t i = 0; i < b->bound_count; i++) {
        size_t slot_idx = (b->bound_head + i) % b->bound_cap;
        uint64_t frame_end = b->bounds[slot_idx];
        if (frame_end <= frame_start || frame_end > b->end_offset || frame_end > max_end_off) break;
        size_t flen = (size_t)(frame_end - frame_start);
        sds raw = sdsnewlen(NULL, flen);
        aaBacklogCopyBytes(b, frame_start, raw, flen);
        int rc = aaReplayFrameWithOverflow(b, slot_idx, raw, flen, c, kp, 0, peer_reg);
        sdsfree(raw);
        if (rc != C_OK) return C_ERR;
        frame_start = frame_end;
    }
    return C_OK;
}

static int aaExtractFrameSlot(uint8_t op_type, robj **sub_argv, int sub_argc) {
    if (!server.cluster_enabled || !sub_argv || sub_argc < 2) return -1;
    if (op_type == AA_OP_DB_EPOCH) {
        if (aaStrEq(sub_argv[0], "flushslot")) {
            long long slot = -1;
            if (getLongLongFromObject(sub_argv[1], &slot) == C_OK &&
                slot >= 0 && slot < CLUSTER_SLOTS) {
                return (int)slot;
            }
        }
        return -1;
    }
    robj *key_obj = (op_type == AA_OP_CRDT_DELTA || op_type == AA_OP_CRDT_STATE)
                        ? sub_argv[0]
                        : sub_argv[1];
    if (!key_obj) return -1;
    robj *kdec = sdsEncodedObject(key_obj) ? key_obj : getDecodedObject(key_obj);
    int slot = keyHashSlot(objectGetVal(kdec), (int)sdslen(objectGetVal(kdec)));
    if (kdec != key_obj) decrRefCount(kdec);
    return slot;
}

static int aaSlotIsOwnedForFrame(int slot, int is_slot_migration) {
    if (!server.cluster_enabled || !server.cluster || !server.cluster->myself) return 1;
    if (is_slot_migration) return 1;
    if (slot < 0 || slot >= CLUSTER_SLOTS) return 0;
    if (clusterIsSlotImporting(slot)) return 1;
    if (getImportingSlotSource(slot) != NULL) return 1;
    if (clusterIsSlotExporting(slot)) return 1;
    if (clusterIsSlotPendingAaExportDrain(slot)) return 1;
    clusterNode *owner = clusterNodeGetPrimary(server.cluster->myself);
    if (!owner || clusterNodeIsReplica(owner)) return 0;
    return server.cluster->slots[slot] == owner;
}

static sds aaFormatSingleVRepl2(const aaOriginOffset *v) {
    char ustr[AA_SHARD_ID_STR_MAX + 1];
    char r[AA_REPLID_SIZE + 1];
    aaShardIdToStr(&v->shard_id, ustr);
    aaCopyReplid(r, v->origin_replid);
    return sdscatprintf(sdsempty(), "%s@%u=%s:%llu:%llu:%llu",
                        ustr,
                        (unsigned)v->deployment_id,
                        r,
                        (unsigned long long)v->epoch,
                        (unsigned long long)v->offset,
                        (unsigned long long)v->durable_offset);
}

/* Forward a compact single-stream AA_OP_ORIGIN_LINEAGE bookmark over the local
 * primary->replica link whenever an unowned frame advances v_repl, keeping replica
 * cursors exact for HA failover without replicating raw unowned payloads. */
static void aaFeedLocalHaLineageBookmark(const aaOriginOffset *v, uint64_t hlc) {
    if (!iAmPrimary() || !v) return;
    int feed_ha = (server.repl_backlog || (server.replicas && listLength(server.replicas) != 0));
    if (!feed_ha) return;

    aaFrameHdrV4 ha_hdr;
    memset(&ha_hdr, 0, sizeof(ha_hdr));
    ha_hdr.ver = AA_FRAME_HDR_VERSION_V4;
    ha_hdr.op_type = AA_OP_ORIGIN_LINEAGE;
    ha_hdr.deployment_id = (uint16_t)server.aa_deployment_id;
    ha_hdr.dbid = 0;
    ha_hdr.flags = AA_FLAG_LOCAL_HA_REPL;
    ha_hdr.hlc = hlc;
    ha_hdr.failover_epoch = aaCurrentEpoch();
    ha_hdr.origin_offset = 0;
    ha_hdr.shard_id_kind = server.aa_shard_id.kind;
    memcpy(ha_hdr.shard_id_raw, server.aa_shard_id.raw, AA_SHARD_ID_RAW_BYTES);
    aaCopyReplidWire(ha_hdr.origin_replid, server.replid);

    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&ha_hdr, enc_hdr);

    char ep_buf[32];
    int ep_len = ull2string(ep_buf, sizeof(ep_buf), (unsigned long long)ha_hdr.failover_epoch);
    sds v2 = aaFormatSingleVRepl2(v);
    robj *cmd_obj = createStringObject("AAFRAME", 7);
    robj *hdr_obj = createStringObject((const char *)enc_hdr, sizeof(enc_hdr));
    robj *lin_obj = createStringObject("LINEAGE", 7);
    robj *ep_obj = createStringObject(ep_buf, ep_len);
    robj *vr_obj = createObject(OBJ_STRING, v2);
    robj *argv[5] = {cmd_obj, hdr_obj, lin_obj, ep_obj, vr_obj};

    replicationFeedReplicas(0, argv, 5);

    decrRefCount(cmd_obj);
    decrRefCount(hdr_obj);
    decrRefCount(lin_obj);
    decrRefCount(ep_obj);
    decrRefCount(vr_obj);
}

static void aaFeedLocalHaReplicasFrame(uint16_t dbid,
                                       const aaFrameHdrV4 *canon_hdr,
                                       uint64_t prev_hlc,
                                       uint64_t val_hlc,
                                       robj **sub_argv,
                                       int sub_argc,
                                       int allow_slot_export,
                                       int override_slot) {
    if (!iAmPrimary()) return;
    /* AA suppresses raw propagateNow() in call(), so forward canonical AAFRAMEs
     * to active CLUSTER SYNCSLOTS export jobs here independently of
     * server.replicas/repl_backlog. */
    int feed_ha = (server.repl_backlog || (server.replicas && listLength(server.replicas) != 0));
    int is_db_flush = (canon_hdr->op_type == AA_OP_DB_EPOCH &&
                       !(sub_argc >= 2 && aaStrEq(sub_argv[0], "flushslot")));
    int slot = -1;
    if (!is_db_flush && allow_slot_export && clusterIsAnySlotExporting()) {
        slot = (override_slot >= -1)
                   ? override_slot
                   : aaExtractFrameSlot(canon_hdr->op_type, sub_argv, sub_argc);
    }
    int feed_mig = (allow_slot_export && clusterIsAnySlotExporting() &&
                    (is_db_flush || (slot >= 0 && clusterIsSlotExporting(slot))));
    if (!feed_ha && !feed_mig) return;

    aaFrameHdrV4 ha_hdr = *canon_hdr;
    ha_hdr.flags |= AA_FLAG_LOCAL_HA_REPL;
    ha_hdr.flags &= (uint16_t)~AA_FLAG_HAS_DEPLOYMENT_OVERFLOW;
    uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
    aaEncodeFrameHdrV4(&ha_hdr, enc_hdr);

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

    if (feed_ha) replicationFeedReplicas(dbid, argv, pos);
    if (feed_mig) clusterFeedSlotExportJobs(dbid, argv, pos, is_db_flush ? -1 : slot);

    decrRefCount(cmd_obj);
    decrRefCount(hdr_obj);
    if (prev_obj) decrRefCount(prev_obj);
    if (val_obj) decrRefCount(val_obj);
    if (argv != stack_argv) zfree(argv);
}

static void aaPeerOnlineReadHandler(connection *conn);

void aaSetPullPauseReason(uint32_t mask, int on) {
    if (on) {
        server.aa_pull_pause_reasons |= mask;
    } else {
        server.aa_pull_pause_reasons &= ~mask;
    }
    if (!server.aa_peer_links) return;
    int pause = (server.aa_pull_pause_reasons != 0);
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        /* Never pause outbound control sockets; only pause inbound pull data links. */
        if (link->state != AA_PEER_STATE_ONLINE || !link->icr_client || !link->icr_client->conn) continue;
        if (pause) {
            connSetReadHandler(link->icr_client->conn, NULL);
        } else if (!link->icr_client->flag.close_asap && !link->icr_client->flag.close_after_reply) {
            connSetReadHandler(link->icr_client->conn, aaPeerOnlineReadHandler);
        }
    }
}

int aaShouldResumeOomPause(void) {
    if (server.maxmemory == 0) return 1;
    size_t mem_used = zmalloc_used_memory();
    size_t not_counted = freeMemoryGetNotCountedMemory();
    mem_used = (mem_used > not_counted) ? (mem_used - not_counted) : 0;
    size_t resume_limit = server.maxmemory - (server.maxmemory / 20);
    return mem_used < resume_limit;
}

size_t aaEstimateCommandHoldBytes(struct serverCommand *cmd,
                                  robj **argv,
                                  int argc,
                                  size_t argv_len_sum,
                                  serverDb *db) {
    size_t est = (argv_len_sum > SIZE_MAX - 256) ? SIZE_MAX : (argv_len_sum + 256);
    if (!cmd || !argv || argc < 2 || !db) return est;
    if (cmd->proc == expireCommand || cmd->proc == expireatCommand ||
        cmd->proc == pexpireCommand || cmd->proc == pexpireatCommand ||
        cmd->proc == persistCommand) {
        robj *kdec = sdsEncodedObject(argv[1]) ? argv[1] : getDecodedObject(argv[1]);
        robj *val = dbFind(db, objectGetVal(kdec));
        if (kdec != argv[1]) decrRefCount(kdec);
        if (val && val->type == OBJ_STRING &&
            (cmd->proc == persistCommand || objectGetExpire(val) != EXPIRY_NONE)) {
            size_t vlen = stringObjectLen(val);
            if (vlen <= server.aa_ttl_inline_value_bytes) {
                est = (est > SIZE_MAX - vlen) ? SIZE_MAX : (est + vlen);
            }
        }
    }
    return est;
}

static void aaSendFrameToOutboundPeersSetEx(const char *frame,
                                            size_t len,
                                            uint64_t hdr_seen_mask,
                                            const aaShardId *shard_id,
                                            uint16_t deployment_id,
                                            uint64_t end_offset,
                                            uint64_t hlc,
                                            const aaDeploymentOverflowSet *in_ov) {
    if (aaIsNodeFenced()) {
        aaCheckFencedClients();
        return;
    }
    if (aaIsFsyncGated()) {
        if (!server.aa_outbound_hold_list) server.aa_outbound_hold_list = listCreate();
        size_t ov_bytes = (in_ov && in_ov->is_bitmap) ? AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES : 0;
        size_t hold_add = (len > SIZE_MAX - ov_bytes) ? SIZE_MAX : (len + ov_bytes);
        if (server.aa_max_outbound_hold_bytes > 0 &&
            (hold_add > server.aa_max_outbound_hold_bytes ||
             server.aa_outbound_hold_bytes > server.aa_max_outbound_hold_bytes - hold_add)) {
            /* Safety valve (only reachable if a post-mutation delta grew past its
             * pre-mutation estimate): never drop the already-applied frame, pause
             * inbound pulls with backoff, and record the overshoot explicitly. */
            server.aa_hold_cap_overshoot_total++;
            aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 1);
            if (server.current_client && server.current_client->flag.icr_peer) {
                if (server.current_client->aa && server.current_client->aa->peer_link) {
                    aaPeerLink *pl = server.current_client->aa->peer_link;
                    if (pl->recv_buf) sdsclear(pl->recv_buf);
                    long long bo = aaNextJitteredBackoff(&pl->auth_backoff_ms);
                    pl->next_connect_mstime = mstime() + bo;
                }
                freeClientAsync(server.current_client);
            }
            serverLog(LL_WARNING, "AA: Outbound durable hold cap (%llu) exceeded post-mutation (+%zu B); pausing inbound pull",
                      server.aa_max_outbound_hold_bytes, hold_add);
        }
        aaHoldBatch *batch = zmalloc(sizeof(*batch));
        batch->seq = ++server.aa_aof_batch_seq_next;
        batch->shard_id = *shard_id;
        batch->deployment_id = deployment_id;
        batch->end_offset = end_offset;
        batch->hlc_watermark = hlc;
        batch->deployment_overflow = NULL;
        batch->deployment_overflow_len = 0;
        batch->deployment_overflow_bmp = NULL;
        if (in_ov && in_ov->len > 0) {
            if (in_ov->is_bitmap && in_ov->bitmap) {
                batch->deployment_overflow_bmp = zmalloc(AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
                memcpy(batch->deployment_overflow_bmp, in_ov->bitmap, AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
            } else {
                size_t obytes = in_ov->len * sizeof(uint16_t);
                batch->deployment_overflow = zmalloc(obytes);
                memcpy(batch->deployment_overflow, in_ov->list, obytes);
                batch->deployment_overflow_len = in_ov->len;
            }
        }
        batch->frame = sdsnewlen(frame, len);
        listAddNodeTail(server.aa_outbound_hold_list, batch);
        server.aa_outbound_hold_bytes = (hold_add > SIZE_MAX - server.aa_outbound_hold_bytes)
                                            ? SIZE_MAX
                                            : (server.aa_outbound_hold_bytes + hold_add);
        if (server.aa_max_outbound_hold_bytes > 0 &&
            server.aa_outbound_hold_bytes >= server.aa_max_outbound_hold_bytes) {
            aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 1);
        }
        return;
    }
    aaSendSingleFrameToPeersSetEx(frame, len, hdr_seen_mask, in_ov);
}

static void aaSendFrameToOutboundPeers(const char *frame,
                                       size_t len,
                                       uint64_t hdr_seen_mask,
                                       const aaShardId *shard_id,
                                       uint16_t deployment_id,
                                       uint64_t end_offset,
                                       uint64_t hlc,
                                       const uint16_t *in_overflow,
                                       size_t in_overflow_len) {
    if (in_overflow && in_overflow_len > 0) {
        aaDeploymentOverflowSet set;
        aaOverflowSetInit(&set);
        if (aaOverflowSetMerge(NULL, in_overflow, in_overflow_len, 0, &set) == C_OK) {
            aaSendFrameToOutboundPeersSetEx(frame, len, hdr_seen_mask, shard_id, deployment_id,
                                            end_offset, hlc, &set);
            aaOverflowSetFree(&set);
            return;
        }
        aaOverflowSetFree(&set);
    }
    aaSendFrameToOutboundPeersSetEx(frame, len, hdr_seen_mask, shard_id, deployment_id,
                                    end_offset, hlc, NULL);
}

static list *aa_pending_post_sync_promote = NULL;

static void aaFreePromoteEntry(void *ptr) {
    zfree(ptr);
}

static void aaEnsurePromoteList(list **lp) {
    if (!*lp) {
        *lp = listCreate();
        listSetFreeMethod(*lp, aaFreePromoteEntry);
    }
}

void aaStagePendingPostSyncPromote(const aaShardId *shard_id,
                                   const char *origin_replid,
                                   uint64_t epoch,
                                   uint64_t offset,
                                   uint64_t last_contig_hlc) {
    if (!shard_id || !aaShardIdIsValid(shard_id) || !origin_replid) return;
    aaEnsurePromoteList(&aa_pending_post_sync_promote);
    listIter li;
    listNode *ln;
    listRewind(aa_pending_post_sync_promote, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPostSyncPromoteEntry *e = ln->value;
        if (aaShardIdEq(&e->shard_id, shard_id)) {
            if (epoch > e->epoch) {
                e->epoch = epoch;
                aaCopyReplid(e->origin_replid, origin_replid);
                e->offset = offset;
                e->last_contig_hlc = last_contig_hlc;
            } else if (epoch == e->epoch && strcmp(e->origin_replid, origin_replid) == 0) {
                if (offset > e->offset) {
                    e->offset = offset;
                    e->last_contig_hlc = last_contig_hlc;
                } else if (offset == e->offset && last_contig_hlc > e->last_contig_hlc) {
                    e->last_contig_hlc = last_contig_hlc;
                }
            }
            return;
        }
    }
    aaPostSyncPromoteEntry *e = zcalloc(sizeof(*e));
    e->shard_id = *shard_id;
    aaCopyReplid(e->origin_replid, origin_replid);
    e->epoch = epoch;
    e->offset = offset;
    e->last_contig_hlc = last_contig_hlc;
    listAddNodeTail(aa_pending_post_sync_promote, e);
}

void aaRdbDiscardPendingPostSyncPromote(void) {
    if (aa_pending_post_sync_promote) {
        listRelease(aa_pending_post_sync_promote);
        aa_pending_post_sync_promote = NULL;
    }
}

void aaRdbCommitPendingPostSyncPromote(void) {
    if (!aa_pending_post_sync_promote || listLength(aa_pending_post_sync_promote) == 0) {
        aaRdbDiscardPendingPostSyncPromote();
        return;
    }
    if (!server.aa_enabled) {
        aaRdbDiscardPendingPostSyncPromote();
        return;
    }
    server.aa_post_sync_merge_gen++;
    aaEnsurePromoteList(&server.aa_post_sync_promote);
    while (listLength(aa_pending_post_sync_promote) > 0) {
        listNode *ln = listFirst(aa_pending_post_sync_promote);
        aaPostSyncPromoteEntry *e = ln->value;
        e->merge_gen = server.aa_post_sync_merge_gen;
        ln->value = NULL;
        listDelNode(aa_pending_post_sync_promote, ln);
        listAddNodeTail(server.aa_post_sync_promote, e);
    }
    aaRdbDiscardPendingPostSyncPromote();
    aaSchedulePostFullSyncAofRewrite();
}

int aaIsOriginPendingPostSyncPromote(const aaShardId *shard_id) {
    if (!server.aa_post_sync_promote || !shard_id || !aaShardIdIsValid(shard_id)) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_post_sync_promote, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPostSyncPromoteEntry *e = ln->value;
        if (aaShardIdEq(&e->shard_id, shard_id)) return 1;
    }
    return 0;
}

static void aaDrainRewritePromoteSnap(void) {
    if (!server.aa_rewrite_promote_ready || server.aa_sim_fsync_hold) return;
    if (server.aa_rewrite_promote_snap) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_rewrite_promote_snap, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPostSyncPromoteEntry *snap = ln->value;
            aaOriginOffset *v = aaFindVRepl(&snap->shard_id);
            if (v && v->epoch == snap->epoch &&
                strcmp(v->origin_replid, snap->origin_replid) == 0 &&
                v->offset >= snap->offset) {
                if (snap->offset > v->durable_offset) {
                    v->durable_offset = snap->offset;
                }
                if (snap->last_contig_hlc <= v->last_contig_hlc &&
                    snap->last_contig_hlc > v->last_contig_durable_hlc) {
                    v->last_contig_durable_hlc = snap->last_contig_hlc;
                }
            }
        }
        listEmpty(server.aa_rewrite_promote_snap);
    }
    if (server.aa_post_sync_promote) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_post_sync_promote, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPostSyncPromoteEntry *e = ln->value;
            if (e->merge_gen <= server.aa_rewrite_promote_gen) {
                listDelNode(server.aa_post_sync_promote, ln);
            }
        }
    }
    server.aa_rewrite_promote_ready = 0;
    server.aa_aof_lineage_dirty = 1;
    if (server.aa_post_sync_promote && listLength(server.aa_post_sync_promote) > 0) {
        server.aa_post_sync_aof_rewrite_pending = 1;
    } else {
        server.aa_post_sync_aof_rewrite_pending = 0;
    }
}

void aaSchedulePostFullSyncAofRewrite(void) {
    if (!server.aa_enabled) return;
    if (server.aof_state == AOF_OFF) {
        if (server.aa_post_sync_promote) listEmpty(server.aa_post_sync_promote);
        if (server.aa_rewrite_promote_snap) listEmpty(server.aa_rewrite_promote_snap);
        server.aa_post_sync_aof_rewrite_pending = 0;
        server.aa_rewrite_promote_ready = 0;
        return;
    }
    server.aa_post_sync_aof_rewrite_pending = 1;
    if (server.aof_state == AOF_WAIT_REWRITE) return;
    if (server.aa_rewrite_promote_ready) return;
    if (hasActiveSaveOrChild()) return;
    if (!server.aa_post_sync_promote || listLength(server.aa_post_sync_promote) == 0) {
        server.aa_post_sync_aof_rewrite_pending = 0;
        return;
    }
    aaEnsurePromoteList(&server.aa_rewrite_promote_snap);
    listEmpty(server.aa_rewrite_promote_snap);
    listIter li;
    listNode *ln;
    listRewind(server.aa_post_sync_promote, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPostSyncPromoteEntry *src = ln->value;
        aaPostSyncPromoteEntry *copy = zmalloc(sizeof(*copy));
        *copy = *src;
        listAddNodeTail(server.aa_rewrite_promote_snap, copy);
    }
    server.aa_rewrite_promote_gen = server.aa_post_sync_merge_gen;
    if (rewriteAppendOnlyFileBackground() != C_OK) {
        listEmpty(server.aa_rewrite_promote_snap);
        server.aa_post_sync_aof_rewrite_pending = 1;
    }
}

void aaOnPostFullSyncAofRewriteDone(int success) {
    if (!server.aa_enabled) return;
    if (!server.aa_rewrite_promote_snap || listLength(server.aa_rewrite_promote_snap) == 0) {
        return;
    }
    if (success) {
        server.aa_rewrite_promote_ready = 1;
        if (!server.aa_sim_fsync_hold) {
            aaDrainRewritePromoteSnap();
        }
    } else {
        listEmpty(server.aa_rewrite_promote_snap);
        server.aa_rewrite_promote_ready = 0;
        server.aa_post_sync_aof_rewrite_pending = 1;
    }
}

void aaOnDurableCommit(uint64_t committed_seq, int partial_err) {
    if (!server.aa_enabled) return;
    if (server.aa_sim_fsync_hold || partial_err) return;

    if (server.aa_rewrite_promote_ready) {
        aaDrainRewritePromoteSnap();
    }

    if (committed_seq > server.aa_aof_batch_seq_committed) {
        server.aa_aof_batch_seq_committed = committed_seq;
    }

    if (server.aa_outbound_hold_list) {
        while (listLength(server.aa_outbound_hold_list) > 0) {
            listNode *head = listFirst(server.aa_outbound_hold_list);
            aaHoldBatch *batch = head->value;
            if (batch->seq > committed_seq) break;
            if (!aaIsNodeFenced()) {
                if (batch->deployment_overflow_bmp) {
                    aaDeploymentOverflowSet bmp_ov;
                    aaOverflowSetInit(&bmp_ov);
                    if (aaOverflowParseWire(batch->deployment_overflow_bmp,
                                            AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES, &bmp_ov) == C_OK) {
                        aaSendSingleFrameToPeersSetEx(batch->frame, sdslen(batch->frame), 0, &bmp_ov);
                    }
                    aaOverflowSetFree(&bmp_ov);
                } else {
                    aaSendSingleFrameToPeers(batch->frame, sdslen(batch->frame), 0,
                                             batch->deployment_overflow, batch->deployment_overflow_len);
                }
            }
            aaOriginOffset *v = aaFindVRepl(&batch->shard_id);
            if (v && !aaIsOriginPendingPostSyncPromote(&v->shard_id)) {
                if (batch->end_offset <= v->offset && batch->end_offset > v->durable_offset) {
                    v->durable_offset = batch->end_offset;
                }
                if (batch->hlc_watermark > v->last_durable_hlc) {
                    v->last_durable_hlc = batch->hlc_watermark;
                }
                if (batch->end_offset <= v->offset &&
                    batch->hlc_watermark <= v->last_contig_hlc &&
                    batch->hlc_watermark > v->last_contig_durable_hlc) {
                    v->last_contig_durable_hlc = batch->hlc_watermark;
                }
            }
            if (batch->hlc_watermark > server.aa_durable_hlc_watermark) {
                server.aa_durable_hlc_watermark = batch->hlc_watermark;
            }
            size_t flen = sdslen(batch->frame) +
                          (batch->deployment_overflow_bmp ? AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES : 0);
            if (server.aa_outbound_hold_bytes >= flen)
                server.aa_outbound_hold_bytes -= flen;
            else
                server.aa_outbound_hold_bytes = 0;
            if (batch->deployment_overflow) zfree(batch->deployment_overflow);
            if (batch->deployment_overflow_bmp) zfree(batch->deployment_overflow_bmp);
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
                if (aaIsOriginPendingPostSyncPromote(&v->shard_id)) continue;
                if (v->offset > v->durable_offset) v->durable_offset = v->offset;
                if (v->last_applied_hlc > v->last_durable_hlc) v->last_durable_hlc = v->last_applied_hlc;
                if (v->last_contig_hlc > v->last_contig_durable_hlc) v->last_contig_durable_hlc = v->last_contig_hlc;
            }
        }
        if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
            server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
        }
    }

    if (server.aa_max_outbound_hold_bytes == 0 ||
        server.aa_outbound_hold_bytes <= server.aa_max_outbound_hold_bytes / 2) {
        aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 0);
    }
}

int aaEmitFrame(uint8_t op_type,
                uint16_t dbid,
                uint16_t flags,
                uint64_t hlc,
                uint16_t deployment_id,
                const aaShardId *shard_id,
                uint64_t seen_mask,
                uint64_t prev_hlc,
                uint64_t val_hlc,
                robj **sub_argv,
                int sub_argc) {
    if (!server.aa_enabled) return C_OK;
    if (flags & AA_FLAG_LOCAL_REPL_ONLY) return C_OK;

    const aaShardId *eff_id = (shard_id && aaShardIdIsValid(shard_id)) ? shard_id : &server.aa_shard_id;
    uint16_t eff_deployment = deployment_id ? deployment_id : (uint16_t)server.aa_deployment_id;
    uint16_t self_reg = (uint16_t)server.aa_deployment_id;
    uint16_t self_ov[1];
    size_t self_ov_len = 0;
    /* Always mark server.aa_deployment_id (never eff_deployment) so orphan re-emit does not loop back to self. */
    if (AA_DEPLOYMENT_HAS_MASK_BIT(self_reg)) {
        seen_mask |= AA_DEPLOYMENT_MASK_BIT(self_reg);
    } else if (self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && self_reg <= 65534) {
        self_ov[0] = self_reg;
        self_ov_len = 1;
    }

    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.ver = AA_FRAME_HDR_VERSION_V4;
    hdr.op_type = op_type;
    hdr.deployment_id = eff_deployment;
    hdr.dbid = dbid;
    hdr.flags = (uint16_t)(flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW));
    hdr.hlc = hlc;
    hdr.seen_mask = seen_mask;
    hdr.shard_id_kind = eff_id->kind;
    memcpy(hdr.shard_id_raw, eff_id->raw, AA_SHARD_ID_RAW_BYTES);
    uint64_t cur_ep = aaCurrentEpoch();
    int is_self_stream = aaShardIdEq(eff_id, &server.aa_shard_id);
    if (is_self_stream) {
        hdr.failover_epoch = cur_ep;
        aaCopyReplidWire(hdr.origin_replid, server.replid);
    } else {
        aaOriginBacklog *eb = aaFindOriginBacklog(eff_id);
        hdr.failover_epoch = eb ? eb->failover_epoch : 0;
        aaCopyReplidWire(hdr.origin_replid, eb ? eb->active_replid : NULL);
    }

    sds frame = aaBuildFrameRespV4(&hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
    aaOriginBacklog *b = aaGetOrCreateOriginBacklog(eff_id, eff_deployment);
    uint64_t end_off = b->end_offset + sdslen(frame);
    hdr.origin_offset = end_off;

    size_t hdr_off = 0;
    if (aaExtractHdrFromRawFrame(frame, sdslen(frame), &hdr_off, NULL)) {
        uint8_t enc_hdr[sizeof(aaFrameHdrV4)];
        aaEncodeFrameHdrV4(&hdr, enc_hdr);
        memcpy(frame + hdr_off, enc_hdr, sizeof(enc_hdr));
    }

    char replid_z[AA_REPLID_SIZE + 1];
    aaCopyReplidRaw(replid_z, hdr.origin_replid);
    aaBacklogAppendEx(eff_id, eff_deployment, frame, sdslen(frame), hlc,
                      end_off, replid_z, hdr.failover_epoch, self_ov, self_ov_len);
    if (is_self_stream) {
        server.aa_last_emitted_epoch = cur_ep;
        server.aa_emitted_at_epoch = 1;
        b->failover_epoch = cur_ep;
        aaOriginOffset *v = aaGetOrCreateVRepl(eff_id, eff_deployment);
        aaCopyReplid(v->origin_replid, server.replid);
        if (cur_ep > v->epoch) v->epoch = cur_ep;
        if (end_off >= v->offset) {
            v->offset = end_off;
        } else {
            serverLog(LL_WARNING,
                      "AA: Preventing self v_repl offset regression (%llu < %llu)",
                      (unsigned long long)end_off, (unsigned long long)v->offset);
        }
        if (hlc > v->last_applied_hlc) v->last_applied_hlc = hlc;
        if (hlc > v->last_contig_hlc) v->last_contig_hlc = hlc;
        if (hlc > server.aa_applied_hlc_watermark) server.aa_applied_hlc_watermark = hlc;
        if (!aaIsFsyncGated()) {
            v->durable_offset = v->offset;
            if (v->last_applied_hlc > v->last_durable_hlc) v->last_durable_hlc = v->last_applied_hlc;
            if (v->last_contig_hlc > v->last_contig_durable_hlc) v->last_contig_durable_hlc = v->last_contig_hlc;
            if (server.aa_applied_hlc_watermark > server.aa_durable_hlc_watermark) {
                server.aa_durable_hlc_watermark = server.aa_applied_hlc_watermark;
            }
        }
    }
    aaSendFrameToOutboundPeers(frame, sdslen(frame), seen_mask, eff_id, eff_deployment, end_off, hlc, self_ov, self_ov_len);
    int ov_slot = -2;
    if (op_type == AA_OP_MULTI && sub_argc >= 1 && sub_argv[0]) {
        sds ps = objectGetVal(sub_argv[0]);
        ov_slot = aaExtractMultiFirstSlot(ps, sdslen(ps));
    }
    aaFeedLocalHaReplicasFrame(dbid, &hdr, prev_hlc, val_hlc, sub_argv, sub_argc, 1, ov_slot);

    /* Persist canonical AAFRAME into local AOF. */
    if ((server.aof_state == AOF_ON ||
         (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) &&
        (!server.current_client || server.current_client->id != CLIENT_ID_AOF)) {
        server.aof_buf = sdscatlen(server.aof_buf, frame, sdslen(frame));
    }

    sdsfree(frame);
    return C_OK;
}

int aaEmitSlotFlushEpoch(serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch) {
    if (!server.aa_enabled || !db || slot < 0 || slot >= CLUSTER_SLOTS) return C_OK;
    aaSetSlotFlushMeta(db, slot, hlc, deployment_id, epoch);
    robj *cmd_obj = createStringObject("FLUSHSLOT", 9);
    robj *slot_obj = createStringObjectFromLongLong(slot);
    robj *sub[2] = {cmd_obj, slot_obj};
    int res = aaEmitFrame(AA_OP_DB_EPOCH, (uint16_t)db->id, 0, hlc, deployment_id, &server.aa_shard_id, 0, 0, 0, sub, 2);
    decrRefCount(cmd_obj);
    decrRefCount(slot_obj);
    return res;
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

static int aaParseOriginTripleArg(const char *s,
                                  aaShardId *out_uuid,
                                  char out_replid[AA_REPLID_SIZE + 1],
                                  uint64_t *out_epoch,
                                  uint64_t *out_off) {
    if (!s) return C_ERR;
    const char *c1 = strchr(s, ':');
    if (!c1) return C_ERR;
    if (aaShardIdFromStr(s, (size_t)(c1 - s), out_uuid) != C_OK || !aaShardIdIsValid(out_uuid)) {
        return C_ERR;
    }
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2) return C_ERR;
    const char *c3 = strchr(c2 + 1, ':');
    if (!c3) return C_ERR;
    if (!aaIsHex40(c1 + 1, (size_t)(c2 - (c1 + 1)))) return C_ERR;
    uint64_t ep = 0, off = 0;
    if (aaParseU64(c2 + 1, (size_t)(c3 - (c2 + 1)), &ep) != C_OK) return C_ERR;
    if (aaParseU64(c3 + 1, strlen(c3 + 1), &off) != C_OK) return C_ERR;
    memcpy(out_replid, c1 + 1, AA_REPLID_SIZE);
    out_replid[AA_REPLID_SIZE] = '\0';
    *out_epoch = ep;
    *out_off = off;
    return C_OK;
}

static int aaReplayBacklogFromOffset(const aaOriginBacklog *b,
                                     client *c,
                                     aaKnownPeer *kp,
                                     uint64_t from_off,
                                     uint64_t cap_off,
                                     int is_self,
                                     uint16_t peer_reg) {
    if (!b || !c || b->bound_count == 0 || from_off >= cap_off || cap_off > b->end_offset) return C_OK;
    uint64_t frame_start = b->start_offset;
    for (size_t i = 0; i < b->bound_count; i++) {
        size_t slot_idx = (b->bound_head + i) % b->bound_cap;
        uint64_t frame_end = b->bounds[slot_idx];
        if (frame_end <= frame_start || frame_end > b->end_offset) break;
        if (frame_end > from_off && frame_end <= cap_off) {
            size_t flen = (size_t)(frame_end - frame_start);
            sds raw = sdsnewlen(NULL, flen);
            aaBacklogCopyBytes(b, frame_start, raw, flen);
            int rc = aaReplayFrameWithOverflow(b, slot_idx, raw, flen, c, kp, is_self, peer_reg);
            sdsfree(raw);
            if (rc != C_OK) return C_ERR;
        }
        frame_start = frame_end;
    }
    return C_OK;
}

/* ---------- Outbound Peer Framing & Online Buffer I/O ---------- */

static aaKnownPeer *aaFindKnownPeerForLink(const aaPeerLink *link) {
    if (!link || !link->has_peer_uuid || !aaShardIdIsValid(&link->peer_shard_id)) return NULL;
    return aaFindKnownPeer(&link->peer_shard_id);
}

ssize_t aaRespNextMultibulkLen(const char *buf, size_t len) {
    if (len == 0 || buf[0] != '*') return -1;
    const char *p = buf + 1;
    const char *end = buf + len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return 0;
    if (nl == p || *(nl - 1) != '\r') return -1;
    uint64_t argc = 0;
    if (aaParseU64(p, (size_t)((nl - 1) - p), &argc) != C_OK || argc > 1024) return -1;
    p = nl + 1;
    for (uint64_t i = 0; i < argc; i++) {
        if (p >= end) return 0;
        if (*p != '$') return -1;
        p++;
        nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl) return 0;
        if (nl == p || *(nl - 1) != '\r') return -1;
        uint64_t blen = 0;
        if (aaParseU64(p, (size_t)((nl - 1) - p), &blen) != C_OK) return -1;
        if (server.proto_max_bulk_len > 0 && blen > (uint64_t)server.proto_max_bulk_len) return -1;
        p = nl + 1;
        if (blen > (uint64_t)(end - p)) return 0;
        p += blen;
        if ((size_t)(end - p) < 2) return 0;
        if (p[0] != '\r' || p[1] != '\n') return -1;
        p += 2;
    }
    return (ssize_t)(p - buf);
}

void aaPeerTriggerOverflowCapBackoff(aaPeerLink *link, const char *detail) {
    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
    link->next_connect_mstime = mstime() + bo;
    aaSetLinkError(link, aaFindKnownPeerForLink(link), "overflow-cap");
    serverLog(LL_WARNING, "AA: Peer %s:%d hit overflow cap (%s); backing off %lld ms",
              link->host, link->port, detail ? detail : "-AAOVERFLOW_CAP", bo);
    aaPeerLinkResetConn(link);
}

/* Read one RESP bulk string slice at *pp without mutating buf. */
static int aaPeekNextBulk(const char **pp, const char *end, const char **out_data, size_t *out_len) {
    const char *p = *pp;
    if (p >= end || *p != '$') return 0;
    p++;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl || nl == p || *(nl - 1) != '\r') return 0;
    uint64_t blen = 0;
    if (aaParseU64(p, (size_t)((nl - 1) - p), &blen) != C_OK) return 0;
    p = nl + 1;
    if (blen > (uint64_t)(end - p) || (size_t)(end - p) - (size_t)blen < 2) return 0;
    *out_data = p;
    *out_len = (size_t)blen;
    *pp = p + blen + 2;
    return 1;
}

/* Return 1 if a complete multibulk frame is exempt from AA_PULL_PAUSE_OOM deferral
 * (control frames, malformed frames, DB_EPOCH/RETIRE/LINEAGE, or TOMBSTONE for a live key). */
static int aaPeekFrameIsOomExempt(const char *buf, size_t flen, uint8_t *out_op) {
    if (out_op) *out_op = 0;
    if (!buf || flen == 0 || buf[0] != '*') return 1;
    const char *p = buf + 1;
    const char *end = buf + flen;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl || nl == p || *(nl - 1) != '\r') return 1;
    uint64_t argc = 0;
    if (aaParseU64(p, (size_t)((nl - 1) - p), &argc) != C_OK || argc < 3) return 1;
    p = nl + 1;
    const char *cmd = NULL, *hdr_raw = NULL;
    size_t cmd_len = 0, hdr_len = 0;
    if (!aaPeekNextBulk(&p, end, &cmd, &cmd_len)) return 1;
    if (cmd_len != 7 || strncasecmp(cmd, "AAFRAME", 7) != 0) return 1;
    if (!aaPeekNextBulk(&p, end, &hdr_raw, &hdr_len) || hdr_len != sizeof(aaFrameHdrV4)) return 1;
    aaFrameHdrV4 hdr;
    aaDecodeFrameHdrV4((const uint8_t *)hdr_raw, &hdr);
    if (hdr.ver != AA_FRAME_HDR_VERSION_V4) return 1;
    if (out_op) *out_op = hdr.op_type;
    if (hdr.op_type == AA_OP_MULTI) return 0;
    if (hdr.op_type == AA_OP_DB_EPOCH ||
        hdr.op_type == AA_OP_STREAM_RETIRE ||
        hdr.op_type == AA_OP_ORIGIN_LINEAGE) {
        return 1;
    }
    if (hdr.op_type == AA_OP_TOMBSTONE) {
        uint64_t idx = 2;
        const char *skip = NULL;
        size_t skip_len = 0;
        if (hdr.flags & AA_FLAG_HAS_PREV_HLC) {
            if (idx >= argc || !aaPeekNextBulk(&p, end, &skip, &skip_len)) return 1;
            idx++;
        }
        if (hdr.flags & AA_FLAG_HAS_VAL_HLC) {
            if (idx >= argc || !aaPeekNextBulk(&p, end, &skip, &skip_len)) return 1;
            idx++;
        }
        if (hdr.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) {
            if (idx >= argc || !aaPeekNextBulk(&p, end, &skip, &skip_len)) return 1;
            idx++;
        }
        if (idx + 2 <= argc) {
            const char *sub_cmd = NULL, *key_ptr = NULL;
            size_t sub_len = 0, key_len = 0;
            if (aaPeekNextBulk(&p, end, &sub_cmd, &sub_len) &&
                aaPeekNextBulk(&p, end, &key_ptr, &key_len) &&
                hdr.dbid < server.dbnum && server.db[hdr.dbid]) {
                char stack_buf[128];
                sds heap_key = NULL;
                sds ksds = aaTempSds(key_ptr, key_len, stack_buf, sizeof(stack_buf), &heap_key);
                int exists = (dbFind(server.db[hdr.dbid], ksds) != NULL);
                if (heap_key) sdsfree(heap_key);
                if (exists) return 1;
            }
        }
    }
    return 0;
}

/* Intercept raw -AAOVERFLOW_CAP error lines at command boundaries on online and
 * post-header peer links before forwarding complete frames to processInputBuffer(). */
int aaPeerDrainOnlineRecvBuf(aaPeerLink *link) {
    client *icr_c = link->icr_client;
    while (link->recv_buf && sdslen(link->recv_buf) > 0) {
        if (!link->icr_client || link->icr_client != icr_c || link->state != AA_PEER_STATE_ONLINE) return C_ERR;
        size_t avail = sdslen(link->recv_buf);
        const char *p = link->recv_buf;
        if (p[0] == '-') {
            const char *crlf = memchr(p, '\n', avail);
            if (!crlf) {
                if (avail <= AA_PEER_MAX_CTRL_LINE_LEN) return C_OK;
                if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
                icr_c->querybuf = sdscatlen(icr_c->querybuf, p, avail);
                sdsclear(link->recv_buf);
                return processInputBuffer(icr_c);
            }
            size_t llen = (size_t)(crlf - p + 1);
            if (llen >= 15 && !strncmp(p, "-AAOVERFLOW_CAP", 15)) {
                size_t trim = llen;
                while (trim > 0 && (p[trim - 1] == '\r' || p[trim - 1] == '\n')) trim--;
                sds line = sdsnewlen(p, trim);
                aaPeerTriggerOverflowCapBackoff(link, line);
                sdsfree(line);
                return C_ERR;
            }
            if (llen >= 16 && !strncmp(p, "-AA_CAP_REQUIRED", 16)) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "cap-required");
                serverLog(LL_WARNING,
                          "AA: Peer %s:%d returned -AA_CAP_REQUIRED while online; resetting link in %lld ms",
                          link->host, link->port, bo);
                aaPeerLinkResetConn(link);
                return C_ERR;
            }
            if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
            icr_c->querybuf = sdscatlen(icr_c->querybuf, p, llen);
            sdsrange(link->recv_buf, llen, -1);
            if (processInputBuffer(icr_c) == C_ERR) return C_ERR;
            if (icr_c->flag.close_asap || icr_c->flag.close_after_reply) return C_ERR;
            continue;
        }
        if (p[0] == '*') {
            ssize_t flen = aaRespNextMultibulkLen(p, avail);
            if (flen == 0) return C_OK;
            if (flen > 0) {
                uint8_t peek_op = 0;
                if (server.maxmemory > 0 &&
                    !aaPeekFrameIsOomExempt(p, (size_t)flen, &peek_op) &&
                    getMaxmemoryState(NULL, NULL, NULL, NULL) == C_ERR) {
                    if (!(server.aa_pull_pause_reasons & AA_PULL_PAUSE_OOM)) {
                        server.aa_oom_backpressure_events_total++;
                    }
                    aaSetPullPauseReason(AA_PULL_PAUSE_OOM, 1);
                    static mstime_t last_oom_warn_ms = 0;
                    mstime_t now = mstime();
                    if (now - last_oom_warn_ms >= 5000) {
                        last_oom_warn_ms = now;
                        serverLog(LL_WARNING,
                                  "AA: Pausing inbound pull link %s:%d due to maxmemory (AA_PULL_PAUSE_OOM, op=%u, FIFO head-of-line deferral active)",
                                  link->host, link->port, (unsigned)peek_op);
                    }
                    return C_OK;
                }
                if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
                icr_c->querybuf = sdscatlen(icr_c->querybuf, p, (size_t)flen);
                sdsrange(link->recv_buf, (size_t)flen, -1);
                if (processInputBuffer(icr_c) == C_ERR) return C_ERR;
                if (icr_c->flag.close_asap || icr_c->flag.close_after_reply) return C_ERR;
                link->last_frame_recv_mstime = mstime();
                continue;
            }
        }
        if (icr_c->querybuf == NULL) icr_c->querybuf = sdsempty();
        icr_c->querybuf = sdscatlen(icr_c->querybuf, p, avail);
        sdsclear(link->recv_buf);
        return processInputBuffer(icr_c);
    }
    return C_OK;
}

static void aaPeerOnlineReadHandler(connection *conn) {
    client *icr_c = connGetPrivateData(conn);
    if (!icr_c || !icr_c->aa || !icr_c->aa->peer_link) {
        readQueryFromClient(conn);
        return;
    }
    aaPeerLink *link = icr_c->aa->peer_link;
    if (link->state != AA_PEER_STATE_ONLINE || link->icr_client != icr_c) {
        readQueryFromClient(conn);
        return;
    }
    if (icr_c->flag.close_asap || icr_c->flag.close_after_reply) return;
    char buf[16384];
    for (int iter = 0; iter < 16; iter++) {
        ssize_t nread = connRead(conn, buf, sizeof(buf));
        if (nread < 0) {
            if (connGetState(conn) == CONN_STATE_CONNECTED) return;
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "peer-disconnected");
            aaPeerLinkResetConn(link);
            return;
        }
        if (nread == 0) {
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "peer-eof");
            aaPeerLinkResetConn(link);
            return;
        }
        if (!link->recv_buf) link->recv_buf = sdsempty();
        link->recv_buf = sdscatlen(link->recv_buf, buf, (size_t)nread);
        link->bytes_recv_total += (uint64_t)nread;
        if (aaPeerDrainOnlineRecvBuf(link) != C_OK) return;
        if (server.aa_pull_pause_reasons != 0) break;
        if (!link->icr_client || link->icr_client != icr_c || link->state != AA_PEER_STATE_ONLINE) return;
        if (icr_c->flag.close_asap || icr_c->flag.close_after_reply) return;
        if ((size_t)nread < sizeof(buf)) break;
    }
}

static void aaPromoteLinkToOnline(aaPeerLink *link) {
    connection *conn = link->conn;
    link->conn = NULL;
    client *icr_c = createClient(conn);
    icr_c->flag.icr_peer = 1;
    icr_c->flag.reply_off = 1;
    clientSetUser(icr_c, NULL, 1);
    aaClientState *aas = aaEnsureClientState(icr_c);
    aas->peer_shard_id = link->peer_shard_id;
    aas->peer_deployment_id = link->peer_deployment_id;
    aas->has_peer_uuid = link->has_peer_uuid;
    aas->peer_link = link;
    link->icr_client = icr_c;
    link->state = AA_PEER_STATE_ONLINE;
    link->last_online_mstime = mstime();
    link->ack_missing_warned = 0;
    if (server.aa_pull_pause_reasons == 0) {
        connSetReadHandler(conn, aaPeerOnlineReadHandler);
        if (link->recv_buf && sdslen(link->recv_buf) > 0) {
            if (aaPeerDrainOnlineRecvBuf(link) != C_OK) return;
            if (!link->icr_client || link->icr_client != icr_c || link->state != AA_PEER_STATE_ONLINE) return;
            if (icr_c->flag.close_asap || icr_c->flag.close_after_reply) return;
        }
    } else {
        /* createClient() installed readQueryFromClient(); disarm so paused links
         * never bypass aaPeerOnlineReadHandler(), OOM/hold-cap pause, or -AAOVERFLOW_CAP. */
        connSetReadHandler(conn, NULL);
    }
    link->last_online_mstime = mstime();
    aaSetLinkError(link, aaFindKnownPeerForLink(link), NULL);
}

static void aaPeerFlushWriteHandler(connection *conn) {
    aaPeerLink *link = connGetPrivateData(conn);
    if (!link || !link->conn || link->conn != conn) return;
    if (!link->send_buf || link->send_off >= sdslen(link->send_buf)) {
        if (link->send_buf) sdsclear(link->send_buf);
        link->send_off = 0;
        connSetWriteHandler(conn, NULL);
        return;
    }
    while (link->send_off < sdslen(link->send_buf)) {
        int w = connWrite(conn, link->send_buf + link->send_off, sdslen(link->send_buf) - link->send_off);
        if (w > 0) {
            link->send_off += (size_t)w;
            link->ctrl_bytes_sent_total += (uint64_t)w;
        } else if (w == 0 || (w == -1 && connGetState(conn) == CONN_STATE_CONNECTED)) {
            return; /* Keep AE_WRITABLE armed until handshake bytes drain. */
        } else {
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "handshake-write-failed");
            aaPeerLinkResetConn(link);
            return;
        }
    }
    sdsclear(link->send_buf);
    link->send_off = 0;
    connSetWriteHandler(conn, NULL);
}

static int aaPeerQueueWrite(aaPeerLink *link, connection *conn, const char *buf, size_t len) {
    if (!link || !conn || link->conn != conn) return C_ERR;
    if (!link->send_buf) link->send_buf = sdsempty();
    link->send_buf = sdscatlen(link->send_buf, buf, len);
    if (connSetWriteHandler(conn, aaPeerFlushWriteHandler) == C_ERR) {
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), "handshake-write-failed");
        aaPeerLinkResetConn(link);
        return C_ERR;
    }
    aaPeerFlushWriteHandler(conn);
    return (link->conn != NULL) ? C_OK : C_ERR;
}

static int aaSendPeerProbe(aaPeerLink *link, connection *conn) {
    char u_str[AA_SHARD_ID_STR_MAX + 1], reg_str[32];
    aaShardIdToStr(&server.aa_shard_id, u_str);
    int u_len = (int)strlen(u_str);
    int reg_len = snprintf(reg_str, sizeof(reg_str), "%d", server.aa_deployment_id);
    sds req = sdscatprintf(sdsempty(),
                           "*4\r\n$8\r\nREPLCONF\r\n$8\r\naa-probe\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                           u_len, u_str, reg_len, reg_str);
    link->state = AA_PEER_STATE_WAIT_PROBE;
    link->probe_inflight = 1;
    link->last_probe_sent = mstime();
    link->last_connect_try = link->last_probe_sent;
    int rc = aaPeerQueueWrite(link, conn, req, sdslen(req));
    sdsfree(req);
    return rc;
}

static int aaSendPeerPsyncOrFullsync(aaPeerLink *link, connection *conn) {
    aaKnownPeer *hs_kp = aaFindKnownPeerForLink(link);
    aaOriginOffset *pv = (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id))
                             ? aaFindVRepl(&link->peer_shard_id)
                             : NULL;
    int can_resume_fresh = (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id) &&
                            (!hs_kp || (!hs_kp->reintegration_fenced && !hs_kp->force_fullsync_persisted)) &&
                            pv && pv->offset > 0 &&
                            aaIsHex40(pv->origin_replid, AA_REPLID_SIZE) &&
                            !aaIsAllZeroHex40(pv->origin_replid));
    int try_psync = (!link->force_fullsync &&
                     (link->has_synced_once || (!link->has_filter_slots && can_resume_fresh)));
    char u_str[AA_SHARD_ID_STR_MAX + 1], e_str[32], r_str[AA_REPLID_SIZE + 1];
    aaShardIdToStr(&server.aa_shard_id, u_str);
    int e_len = snprintf(e_str, sizeof(e_str), "%llu", (unsigned long long)aaCurrentEpoch());
    aaCopyReplid(r_str, server.replid);
    sds req;
    if (!try_psync) {
        if (link->has_filter_slots) {
            sds rle = aaSlotBitmapEncodeRle(link->filter_slots);
            req = sdscatprintf(sdsempty(),
                               "*6\r\n$11\r\nFULLSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$5\r\nSLOTS\r\n$%zu\r\n%s\r\n",
                               (int)strlen(u_str), u_str, AA_REPLID_SIZE, r_str, e_len, e_str, sdslen(rle), rle);
            sdsfree(rle);
        } else {
            req = sdscatprintf(sdsempty(),
                               "*5\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$1\r\n?\r\n",
                               (int)strlen(u_str), u_str, AA_REPLID_SIZE, r_str, e_len, e_str);
        }
    } else {
        sds body = sdsempty();
        size_t cnt = 0;
        if (server.aa_v_repl) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_v_repl, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaOriginOffset *v = ln->value;
                if (v->offset == 0 &&
                    (v->origin_replid[0] == '\0' || aaIsAllZeroHex40(v->origin_replid))) {
                    continue;
                }
                char vu[AA_SHARD_ID_STR_MAX + 1];
                char vr[AA_REPLID_SIZE + 1];
                aaShardIdToStr(&v->shard_id, vu);
                aaCopyReplid(vr, v->origin_replid);
                char pair[192];
                int plen = snprintf(pair, sizeof(pair), "%s:%s:%llu:%llu",
                                    vu, vr, (unsigned long long)v->epoch,
                                    (unsigned long long)v->offset);
                body = sdscatprintf(body, "$%d\r\n%s\r\n", plen, pair);
                cnt++;
            }
        }
        if (cnt == 0) {
            sdsfree(body);
            req = sdscatprintf(sdsempty(),
                               "*5\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$1\r\n?\r\n",
                               (int)strlen(u_str), u_str, AA_REPLID_SIZE, r_str, e_len, e_str);
        } else {
            char c_str[32];
            int c_len = snprintf(c_str, sizeof(c_str), "%zu", cnt);
            req = sdscatprintf(sdsempty(),
                               "*%zu\r\n$8\r\nPSYNC_AA\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                               5 + cnt, (int)strlen(u_str), u_str, AA_REPLID_SIZE, r_str, e_len, e_str, c_len, c_str);
            req = sdscatlen(req, body, sdslen(body));
            sdsfree(body);
        }
    }
    link->state = AA_PEER_STATE_WAIT_PSYNC;
    int rc = aaPeerQueueWrite(link, conn, req, sdslen(req));
    sdsfree(req);
    return rc;
}

static int aaParseStrictProbeU64(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) return 0;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (val > (UINT64_MAX - d) / 10) return 0;
        val = val * 10 + d;
    }
    *out = val;
    return 1;
}

void aaMaybeClearRestoreAwaitingHlcSync(void) {
    if (!server.aa_restore_awaiting_hlc_sync) return;
    static mstime_t last_warn_ms = 0;
    size_t total_links = 0;
    size_t pending_links = 0;
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (link->retired) continue;
            total_links++;
            /* Hold the restore write gate until any pending force_fullsync also finishes so
             * destructive FULLSYNC_AA (emptyData) cannot wipe writes accepted after aa-probe. */
            if (!link->has_hlc_probed || link->force_fullsync) pending_links++;
        }
    }
    size_t total_kp = 0;
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *kp = ln->value;
            if (!kp->retired) total_kp++;
        }
    }
    if (total_links > 0) {
        if (pending_links == 0) {
            server.aa_restore_awaiting_hlc_sync = 0;
            serverLog(LL_NOTICE, "AA: Cleared restore write gate after initial HLC sync from all non-retired peer links");
        }
        return;
    }
    if (total_kp == 0) {
        server.aa_restore_awaiting_hlc_sync = 0;
        serverLog(LL_NOTICE, "AA: Cleared restore write gate (no non-retired peers remain)");
        return;
    }
    mstime_t now = mstime();
    if (now - last_warn_ms >= 5000) {
        last_warn_ms = now;
        sds blockers = sdsempty();
        int first = 1;
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *kp = ln->value;
            if (kp->retired) continue;
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&kp->shard_id, us);
            blockers = sdscatprintf(blockers, "%s%s", first ? "" : ",", us);
            first = 0;
        }
        serverLog(LL_WARNING,
                  "AA: Restore write gate still held with zero aa_peer_links; blocking non-retired peers=[%s]. "
                  "Run AA PEER ADD, AA STREAM RETIRE, or AA RESET-LINEAGE FORCE.",
                  blockers);
        sdsfree(blockers);
    }
}

static int aaSendPeerCaps(aaPeerLink *link, connection *conn) {
    char cap_buf[32];
    int cap_len = snprintf(cap_buf, sizeof(cap_buf), "%llx", (unsigned long long)AA_CAP_LOCAL_MASK);
    sds req = sdscatprintf(sdsempty(),
                           "*3\r\n$8\r\nREPLCONF\r\n$7\r\naa-caps\r\n$%d\r\n%s\r\n",
                           cap_len, cap_buf);
    link->state = AA_PEER_STATE_WAIT_CAPS;
    int rc = aaPeerQueueWrite(link, conn, req, sdslen(req));
    sdsfree(req);
    return rc;
}

static int aaSendPeerReplconf(aaPeerLink *link, connection *conn) {
    aaRefreshPeerLinkFilterSlots(link);
    char u_str[AA_SHARD_ID_STR_MAX + 1], reg_str[32], e_str[32];
    aaShardIdToStr(&server.aa_shard_id, u_str);
    int u_len = (int)strlen(u_str);
    int reg_len = snprintf(reg_str, sizeof(reg_str), "%d", server.aa_deployment_id);
    int e_len = snprintf(e_str, sizeof(e_str), "%llu", (unsigned long long)aaCurrentEpoch());
    char r_str[AA_REPLID_SIZE + 1];
    aaCopyReplid(r_str, server.replid);
    sds req;
    if (link->has_filter_slots) {
        sds rle = aaSlotBitmapEncodeRle(link->filter_slots);
        req = sdscatprintf(sdsempty(),
                           "*13\r\n$8\r\nREPLCONF\r\n"
                           "$8\r\naa-proto\r\n$1\r\n4\r\n"
                           "$7\r\naa-peer\r\n$%d\r\n%s\r\n"
                           "$9\r\nregion-id\r\n$%d\r\n%s\r\n"
                           "$6\r\nreplid\r\n$%d\r\n%s\r\n"
                           "$5\r\nepoch\r\n$%d\r\n%s\r\n"
                           "$8\r\naa-slots\r\n$%zu\r\n%s\r\n",
                           u_len, u_str, reg_len, reg_str,
                           AA_REPLID_SIZE, r_str, e_len, e_str,
                           sdslen(rle), rle);
        sdsfree(rle);
    } else {
        req = sdscatprintf(sdsempty(),
                           "*11\r\n$8\r\nREPLCONF\r\n"
                           "$8\r\naa-proto\r\n$1\r\n4\r\n"
                           "$7\r\naa-peer\r\n$%d\r\n%s\r\n"
                           "$9\r\nregion-id\r\n$%d\r\n%s\r\n"
                           "$6\r\nreplid\r\n$%d\r\n%s\r\n"
                           "$5\r\nepoch\r\n$%d\r\n%s\r\n",
                           u_len, u_str, reg_len, reg_str,
                           AA_REPLID_SIZE, r_str, e_len, e_str);
    }
    link->state = AA_PEER_STATE_WAIT_REPLCONF;
    int rc = aaPeerQueueWrite(link, conn, req, sdslen(req));
    sdsfree(req);
    return rc;
}

void aaParseStreamStartHeader(aaPeerLink *link, const char *line_after_uuid, int is_fullsync) {
    char *copy = zstrdup(line_after_uuid);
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
    if (is_fullsync) {
        aaFreePendingSync(link);
    }
    size_t max_pairs = (pair_start < argc) ? (size_t)(argc - pair_start) : 0;
    if (is_fullsync && max_pairs > 0) {
        link->pending_sync_ids = zcalloc(max_pairs * sizeof(*link->pending_sync_ids));
        link->pending_sync_deployments = zcalloc(max_pairs * sizeof(*link->pending_sync_deployments));
        link->pending_sync_replids = zcalloc(max_pairs * sizeof(*link->pending_sync_replids));
        link->pending_sync_epochs = zcalloc(max_pairs * sizeof(*link->pending_sync_epochs));
        link->pending_sync_offsets = zcalloc(max_pairs * sizeof(*link->pending_sync_offsets));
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
        aaShardId u;
        uint64_t ep = 0, off = 0;
        char r[AA_REPLID_SIZE + 1];
        if (aaParseOriginTripleArg(parts[i], &u, r, &ep, &off) == C_OK &&
            link->has_peer_uuid && aaShardIdEq(&u, &link->peer_shard_id)) {
            if (is_fullsync) {
                size_t idx = link->pending_sync_count++;
                link->pending_sync_ids[idx] = u;
                link->pending_sync_deployments[idx] = link->peer_deployment_id;
                aaCopyReplid(link->pending_sync_replids[idx], r);
                link->pending_sync_epochs[idx] = ep;
                link->pending_sync_offsets[idx] = off;
            } else {
                aaOriginOffset *v = aaGetOrCreateVRepl(&u, link->peer_deployment_id);
                if (off > v->offset) {
                    v->offset = off;
                    aaCopyReplid(v->origin_replid, r);
                    if (ep > v->epoch) v->epoch = ep;
                    if (!aaIsFsyncGated()) v->durable_offset = off;
                }
            }
        }
    }
    if (is_fullsync && link->pending_sync_count == 0) {
        aaFreePendingSync(link);
    }
    sdsfreesplitres(parts, argc);
}

static int aaCanPerformDestructiveRejoin(aaPeerLink *link) {
    aaKnownPeer *kp = aaFindKnownPeerForLink(link);
    if (!link->force_fullsync && (!kp || (!kp->reintegration_fenced && !kp->force_fullsync_persisted))) return 1;
    if (server.aa_fenced_rejoin_policy != AA_REJOIN_DESTRUCTIVE &&
        !(aa_hooks.has_capability &&
          aa_hooks.has_capability(VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN))) {
        return 1;
    }

    int total = 0, active = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (p->retired) continue;
        total++;
        if (p->active_in_quorum && !p->reintegration_fenced) active++;
    }
    if (total <= 1 ||
        ((!kp || kp->active_in_quorum || !kp->reintegration_fenced) && active * 2 > total)) {
        return 1;
    }
    return 0;
}

static void aaFreeIncrLoadResources(aaIncrRdbLoadState *loader) {
    if (!loader) return;
    if (loader->timer_id != AE_NOMORE && server.el) {
        aeDeleteTimeEvent(server.el, loader->timer_id);
        loader->timer_id = AE_NOMORE;
    }
    if (loader->rdb_state) {
        rdbFreeIncrLoadAA(loader->rdb_state);
        loader->rdb_state = NULL;
    }
    if (loader->tmpfile) {
        unlink(loader->tmpfile);
        sdsfree(loader->tmpfile);
        loader->tmpfile = NULL;
    }
    if (server.aa_incr_load == loader) {
        server.aa_incr_load = NULL;
    }
    zfree(loader);
}

void aaCancelIncrRdbLoad(void) {
    aaIncrRdbLoadState *loader = server.aa_incr_load;
    if (!loader) return;
    loader->aborted = 1;
    loader->link = NULL;
    aaFreeIncrLoadResources(loader);
}

static void aaPromoteLinkToOnline(aaPeerLink *link);
static int aaStartIncrRdbLoad(aaPeerLink *link);

static void aaStartNextWaitingLoader(void) {
    if (server.aa_incr_load != NULL || !server.aa_peer_links || aaIsNodeFenced()) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *cand = ln->value;
        if (cand->state == AA_PEER_STATE_WAIT_LOAD_SLOT && cand->conn && cand->rdb_fd != -1) {
            if (aaStartIncrRdbLoad(cand) == C_OK) return;
            long long bo = aaNextJitteredBackoff(&cand->auth_backoff_ms);
            cand->next_connect_mstime = mstime() + bo;
            aaSetLinkError(cand, aaFindKnownPeerForLink(cand), "rdb-load-init-failed");
            aaPeerLinkResetConn(cand);
        }
    }
}

static void aaRecordLoadSliceStats(long long slice_start_us, int keys_in_slice) {
    aa_fullsync_load_slices++;
    if (keys_in_slice > 0) aa_fullsync_load_keys += (uint64_t)keys_in_slice;
    long long dur = ustime() - slice_start_us;
    if (dur > 0 && (uint64_t)dur > aa_fullsync_load_max_slice_us) {
        aa_fullsync_load_max_slice_us = (uint64_t)dur;
    }
    latencyAddSampleIfNeeded("aa_fullsync_load_slice", dur);
}

static long long aaIncrRdbLoadTimerProc(aeEventLoop *el, long long id, void *clientData) {
    UNUSED(el);
    UNUSED(id);
    aaIncrRdbLoadState *loader = clientData;
    if (!loader || loader != server.aa_incr_load || loader->aborted || !loader->link || !loader->link->conn) {
        if (loader) {
            loader->timer_id = AE_NOMORE;
            aaFreeIncrLoadResources(loader);
        }
        aaStartNextWaitingLoader();
        return AE_NOMORE;
    }
    if (aaIsNodeFenced()) {
        aaPeerLink *link = loader->link;
        loader->timer_id = AE_NOMORE;
        aaFreeIncrLoadResources(loader);
        server.aa_fenced_drops_total++;
        aaPeerLinkResetConn(link);
        return AE_NOMORE;
    }

    aaPeerLink *link = loader->link;
    char peer_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&link->peer_shard_id, peer_uuid_str);
    long long slice_start_us = ustime();
    int keys_in_slice = 0;
    int opcodes_in_slice = 0;
    int max_keys = (server.aa_fullsync_load_max_keys > 0)
                       ? server.aa_fullsync_load_max_keys
                       : (int)AA_FULLSYNC_LOAD_MAX_KEYS_DEFAULT;
    long long budget_us = (server.aa_fullsync_load_budget_us > 0)
                              ? server.aa_fullsync_load_budget_us
                              : (long long)AA_FULLSYNC_LOAD_BUDGET_US_DEFAULT;
    const int max_opcodes = 1024;

    if (loader->rdb_state->verify_pending) {
        char verr[256] = {0};
        int vrc = rdbVerifyStepAA(loader->rdb_state, 1024 * 1024, verr, sizeof(verr));
        if (vrc == RDB_INCR_MORE) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            return 1;
        }
        if (vrc == RDB_INCR_ERR) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            serverLog(LL_WARNING, "AA: Incremental FULLSYNC_AA pre-verify CRC64 failed from peer uuid=%s: %s",
                      peer_uuid_str, verr[0] ? verr : "checksum/eof error");
            loader->timer_id = AE_NOMORE;
            aaFreeIncrLoadResources(loader);
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-load-failed");
            aaPeerLinkResetConn(link);
            aaStartNextWaitingLoader();
            return AE_NOMORE;
        }
        /* RDB_INCR_EOF: verified and rewound; yield if slice budget is already spent. */
        if ((ustime() - slice_start_us) >= budget_us) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            return 1;
        }
    }

    if (loader->rdb_state->clear_pending) {
        int clear_ops = 0;
        int crc = rdbClearStepAA(loader->rdb_state, budget_us, max_opcodes, &clear_ops);
        UNUSED(clear_ops);
        if (crc == RDB_INCR_MORE) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            return 1; /* Yield to ae event loop; do not count cleared keys. */
        }
        if (crc == RDB_INCR_ERR) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            serverLog(LL_WARNING, "AA: Incremental FULLSYNC_AA filtered-slot clear failed from peer uuid=%s",
                      peer_uuid_str);
            loader->timer_id = AE_NOMORE;
            aaFreeIncrLoadResources(loader);
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-clear-failed");
            aaPeerLinkResetConn(link);
            aaStartNextWaitingLoader();
            return AE_NOMORE;
        }
        /* RDB_INCR_EOF: clear finished and fp rewound; yield if slice budget is already spent. */
        if ((ustime() - slice_start_us) >= budget_us) {
            aaRecordLoadSliceStats(slice_start_us, 0);
            return 1;
        }
    }

    while (1) {
        int was_key = 0;
        int rc = rdbLoadSingleEntryAA(loader->rdb_state, &was_key);
        if (rc == RDB_INCR_MORE) {
            if (was_key) keys_in_slice++;
            opcodes_in_slice++;
            if (keys_in_slice >= max_keys || opcodes_in_slice >= max_opcodes ||
                (ustime() - slice_start_us) >= budget_us) {
                aaRecordLoadSliceStats(slice_start_us, keys_in_slice);
                return 1; /* Yield to ae event loop; resume in 1 ms. */
            }
            continue;
        }
        if (rc == RDB_INCR_EOF) {
            char errbuf[256] = {0};
            if (rdbFinishIncrLoadAA(loader->rdb_state, errbuf, sizeof(errbuf)) != C_OK) {
                aaRecordLoadSliceStats(slice_start_us, keys_in_slice);
                serverLog(LL_WARNING, "AA: Incremental FULLSYNC_AA EOF verify failed from peer uuid=%s: %s",
                          peer_uuid_str, errbuf[0] ? errbuf : "checksum/eof error");
                loader->timer_id = AE_NOMORE;
                aaFreeIncrLoadResources(loader);
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-load-failed");
                aaPeerLinkResetConn(link);
                aaStartNextWaitingLoader();
                return AE_NOMORE;
            }
            aaRecordLoadSliceStats(slice_start_us, keys_in_slice);
            int loaded_has_filter = loader->rdb_state->loaded_has_slot_filter;
            uint8_t loaded_bmp[AA_SLOT_BITMAP_BYTES];
            if (loaded_has_filter) {
                memcpy(loaded_bmp, loader->rdb_state->loaded_slot_filter_bmp, AA_SLOT_BITMAP_BYTES);
            }
            loader->timer_id = AE_NOMORE;
            aaFreeIncrLoadResources(loader);
            int eff_has_filter = 0;
            uint8_t eff_bmp[AA_SLOT_BITMAP_BYTES];
            memset(eff_bmp, 0, sizeof(eff_bmp));
            if (loaded_has_filter && link->has_filter_slots) {
                eff_has_filter = 1;
                for (int bi = 0; bi < AA_SLOT_BITMAP_BYTES; bi++) {
                    eff_bmp[bi] = (uint8_t)(loaded_bmp[bi] & link->filter_slots[bi]);
                }
            } else if (loaded_has_filter) {
                eff_has_filter = 1;
                memcpy(eff_bmp, loaded_bmp, AA_SLOT_BITMAP_BYTES);
            } else if (link->has_filter_slots) {
                eff_has_filter = 1;
                memcpy(eff_bmp, link->filter_slots, AA_SLOT_BITMAP_BYTES);
            }
            int eff_nonzero = 0;
            if (eff_has_filter) {
                for (int bi = 0; bi < AA_SLOT_BITMAP_BYTES; bi++) {
                    if (eff_bmp[bi] != 0) {
                        eff_nonzero = 1;
                        break;
                    }
                }
            }
            if (eff_has_filter && !eff_nonzero) {
                serverLog(LL_WARNING,
                          "AA: FULLSYNC_AA slot filter intersection is empty with peer uuid=%s; skipping DB wipe and v_repl adoption",
                          peer_uuid_str);
            }
            if (link->has_filter_slots) {
                memcpy(link->last_requested_slots, link->filter_slots, AA_SLOT_BITMAP_BYTES);
            } else {
                memset(link->last_requested_slots, 0xFF, AA_SLOT_BITMAP_BYTES);
            }
            link->has_last_requested_slots = 1;
            if (eff_has_filter) {
                memcpy(link->last_received_slots, eff_bmp, AA_SLOT_BITMAP_BYTES);
            } else {
                memset(link->last_received_slots, 0xFF, AA_SLOT_BITMAP_BYTES);
            }
            link->has_last_received_slots = 1;
            int sync_covers_self = (!eff_has_filter || (eff_nonzero && aaSlotBitmapCoversSelf(eff_bmp)));
            for (size_t i = 0; sync_covers_self && i < link->pending_sync_count; i++) {
                if (link->has_peer_uuid && !aaShardIdEq(&link->pending_sync_ids[i], &link->peer_shard_id)) {
                    continue;
                }
                uint16_t reg = link->pending_sync_deployments[i]
                                   ? link->pending_sync_deployments[i]
                                   : link->peer_deployment_id;
                aaOriginOffset *v = aaGetOrCreateVRepl(&link->pending_sync_ids[i], reg);
                uint64_t new_ep = link->pending_sync_epochs[i];
                uint64_t new_off = link->pending_sync_offsets[i];
                const char *new_replid = link->pending_sync_replids[i];
                if (new_ep < v->epoch) continue; /* Never regress epoch. */
                int lineage_changed = (new_ep > v->epoch) ||
                                      (v->origin_replid[0] != '\0' &&
                                       strcmp(v->origin_replid, new_replid) != 0);
                int offset_regressed = (new_off < v->offset);
                if (lineage_changed || offset_regressed) {
                    v->last_contig_hlc = 0;
                    v->last_contig_durable_hlc = 0;
                    aaDedupReset(v);
                }
                if (new_ep > v->epoch) v->epoch = new_ep;
                aaCopyReplid(v->origin_replid, new_replid);
                v->offset = new_off;
                if (!aaIsFsyncGated() && !aaIsOriginPendingPostSyncPromote(&v->shard_id)) {
                    v->durable_offset = new_off;
                } else if (lineage_changed) {
                    v->durable_offset = 0;
                } else if (new_off < v->durable_offset) {
                    v->durable_offset = new_off;
                }
            }
            aaFreePendingSync(link);
            aaKnownPeer *kp = (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id))
                                  ? aaGetOrCreateKnownPeerEx(&link->peer_shard_id, link->peer_deployment_id, 0, AA_KP_CAP_HARD)
                                  : NULL;
            if (eff_has_filter && !eff_nonzero && kp && kp->reintegration_fenced) {
                link->force_fullsync = 1;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, kp, "slot-intersection-empty");
                aaPeerLinkResetConn(link);
                aaStartNextWaitingLoader();
                return AE_NOMORE;
            }
            link->has_synced_once = 1;
            link->has_hlc_probed = 1;
            link->force_fullsync = 0;
            link->apply_fail_backoff_ms = 0;
            link->consecutive_apply_fails = 0;
            link->last_fail_offset = 0;
            memset(&link->last_fail_shard_id, 0, sizeof(link->last_fail_shard_id));
            if (kp) {
                if (!kp->retired && !kp->reintegration_fenced) {
                    kp->active_in_quorum = 1;
                }
                if (!kp->reintegration_fenced && !kp->retired && kp->force_fullsync_persisted) {
                    if (aaLineageSetPeerForceFullsync(&kp->shard_id, kp->deployment_id, 0) == C_OK) {
                        kp->force_fullsync_persisted = 0;
                    } else {
                        serverLog(LL_WARNING,
                                  "AA: Failed to clear persisted force_fullsync for uuid=%s after FULLSYNC_AA",
                                  peer_uuid_str);
                    }
                }
                /* While kp->reintegration_fenced is set, keep force_fullsync_persisted until matching sync-gen ack. */
                kp->last_ack_mstime = mstime();
            }
            aaMaybeClearRestoreAwaitingHlcSync();
            aaPromoteLinkToOnline(link);
            aaStartNextWaitingLoader();
            return AE_NOMORE;
        }
        /* RDB_INCR_ERR */
        aaRecordLoadSliceStats(slice_start_us, keys_in_slice);
        serverLog(LL_WARNING, "AA: Incremental FULLSYNC_AA RDB merge failed from peer uuid=%s",
                  peer_uuid_str);
        loader->timer_id = AE_NOMORE;
        aaFreeIncrLoadResources(loader);
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-load-failed");
        aaPeerLinkResetConn(link);
        aaStartNextWaitingLoader();
        return AE_NOMORE;
    }
}

static int aaStartIncrRdbLoad(aaPeerLink *link) {
    int is_destructive = 0;
    int rdb_flags = RDBFLAGS_AA_MERGE;
    aaKnownPeer *kp = aaFindKnownPeerForLink(link);
    char peer_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&link->peer_shard_id, peer_uuid_str);
    int needs_destructive = (aa_hooks.has_capability &&
                             aa_hooks.has_capability(VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN));
    if ((link->force_fullsync || (kp && (kp->reintegration_fenced || kp->force_fullsync_persisted))) &&
        (server.aa_fenced_rejoin_policy == AA_REJOIN_DESTRUCTIVE || needs_destructive)) {
        if (server.aa_fenced_rejoin_policy != AA_REJOIN_DESTRUCTIVE && needs_destructive) {
            serverLog(LL_WARNING,
                      "AA: Overriding merge-post-gc to destructive rejoin for peer uuid=%s (loaded CRDT requires destructive rejoin)",
                      peer_uuid_str);
        }
        if (!aaCanPerformDestructiveRejoin(link)) {
            serverLog(LL_WARNING, "AA: Destructive rejoin blocked by quorum/floor guard for peer uuid=%s",
                      peer_uuid_str);
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, kp, "rejoin-quorum-blocked");
            return C_ERR;
        }
        if (server.aa_fenced_rejoin_dump_path && server.aa_fenced_rejoin_dump_path[0] != '\0') {
            mstime_t dump_t0 = mstime();
            int dump_rc = rdbSave(REPLICA_REQ_NONE, server.aa_fenced_rejoin_dump_path, NULL, RDBFLAGS_NONE);
            long long dump_elapsed = mstime() - dump_t0;
            if (dump_rc != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to write pre-wipe quarantine dump to %s (elapsed=%lld ms); aborting destructive rejoin",
                          server.aa_fenced_rejoin_dump_path, dump_elapsed);
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, kp, "rejoin-dump-failed");
                return C_ERR;
            }
            if (dump_elapsed > 100) {
                serverLog(LL_WARNING, "AA: Synchronous main-thread quarantine dump to %s took %lld ms",
                          server.aa_fenced_rejoin_dump_path, dump_elapsed);
            }
        }
        rdb_flags |= RDBFLAGS_EMPTY_DATA;
        is_destructive = 1;
    }

    int fd = link->rdb_fd;
    link->rdb_fd = -1; /* rdbInitIncrLoadAA takes ownership of fd on all paths. */
    char errbuf[256] = {0};
    rdbIncrLoadState *rdb_state = rdbInitIncrLoadAA(fd, rdb_flags | RDBFLAGS_AA_PREVERIFY_CRC, is_destructive,
                                                     link->has_filter_slots,
                                                     link->has_filter_slots ? link->filter_slots : NULL,
                                                     errbuf, sizeof(errbuf));
    if (!rdb_state) {
        serverLog(LL_WARNING, "AA: Failed to initialize incremental FULLSYNC_AA load from uuid=%s: %s",
                  peer_uuid_str, errbuf[0] ? errbuf : "unknown error");
        return C_ERR;
    }

    aaIncrRdbLoadState *loader = zcalloc(sizeof(*loader));
    loader->link = link;
    loader->peer_shard_id = link->peer_shard_id;
    loader->peer_deployment_id = link->peer_deployment_id;
    loader->tmpfile = link->rdb_tmpfile;
    link->rdb_tmpfile = NULL; /* Single owner of tmpfile is now loader. */
    loader->rdb_state = rdb_state;
    loader->is_destructive = is_destructive;
    loader->timer_id = AE_NOMORE;
    server.aa_incr_load = loader;
    link->state = AA_PEER_STATE_LOADING_RDB;

    loader->timer_id = aeCreateTimeEvent(server.el, 1, aaIncrRdbLoadTimerProc, loader, NULL);
    if (loader->timer_id == AE_ERR) {
        loader->timer_id = AE_NOMORE;
        aaFreeIncrLoadResources(loader);
        return C_ERR;
    }
    return C_OK;
}

static void aaPeerSyncHandler(connection *conn) {
    aaPeerLink *link = connGetPrivateData(conn);
    if (!link) return;

    if (connGetState(conn) == CONN_STATE_ERROR) {
        if (connIsTLS(conn)) server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), connIsTLS(conn) ? "tls-error" : "connect-error");
        aaPeerLinkResetConn(link);
        return;
    }

    if (aaIsHardFenced()) {
        server.aa_fenced_drops_total++;
        aaPeerLinkResetConn(link);
        return;
    }

    if (link->state == AA_PEER_STATE_CONNECTING) {
        /* TLS-before-AUTH gate: verify TLS transport and peer certificate before sending credentials. */
        if (server.tls_replication || connIsTLS(conn)) {
            if (!connIsTLS(conn)) {
                server.aa_peer_tls_failures_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "tls-required");
                aaPeerLinkResetConn(link);
                return;
            }
            if (!connHasVerifiedPeerCert(conn)) {
                server.aa_peer_tls_failures_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "tls-peer-cert-missing");
                aaPeerLinkResetConn(link);
                return;
            }
        }
        if (link->auth_pass && sdslen(link->auth_pass) > 0) {
            sds req = aaFormatAuthReq(link->auth_user, link->auth_pass);
            link->state = AA_PEER_STATE_WAIT_AUTH;
            connSetReadHandler(conn, aaPeerSyncHandler);
            if (aaPeerQueueWrite(link, conn, req, sdslen(req)) != C_OK) {
                server.aa_peer_auth_failures_total++;
                aaSdsFreeSecure(req);
                return;
            }
            aaSdsFreeSecure(req);
        } else {
            link->state = AA_PEER_STATE_WAIT_PING;
            connSetReadHandler(conn, aaPeerSyncHandler);
            (void)aaPeerQueueWrite(link, conn, "*1\r\n$4\r\nPING\r\n", 14);
        }
        return;
    }

    char buf[16384];
    ssize_t nread = connRead(conn, buf, sizeof(buf));
    if (nread <= 0) {
        if (nread == -1 && connGetState(conn) == CONN_STATE_CONNECTED) return;
        if (link->state != AA_PEER_STATE_ONLINE) {
            int in_tls_hs = connIsTLS(conn) &&
                            (link->state == AA_PEER_STATE_CONNECTING ||
                             link->state == AA_PEER_STATE_WAIT_PING ||
                             link->state == AA_PEER_STATE_WAIT_AUTH ||
                             link->state == AA_PEER_STATE_WAIT_REPLCONF ||
                             link->state == AA_PEER_STATE_WAIT_CAPS);
            if (in_tls_hs) server.aa_peer_tls_failures_total++;
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link),
                           in_tls_hs ? "tls-handshake-failed" : "peer-eof");
        }
        aaPeerLinkResetConn(link);
        return;
    }
    if (!link->recv_buf) link->recv_buf = sdsempty();
    link->recv_buf = sdscatlen(link->recv_buf, buf, (size_t)nread);
    link->bytes_recv_total += (uint64_t)nread;

    char peer_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&link->peer_shard_id, peer_uuid_str);

    while (link->state != AA_PEER_STATE_ONLINE) {
        if (link->state == AA_PEER_STATE_RECV_RDB) {
            if (link->rdb_expected < 0) {
                char *crlf = strstr(link->recv_buf, "\r\n");
                if (!crlf) {
                    if (sdslen(link->recv_buf) > AA_PEER_MAX_CTRL_LINE_LEN) {
                        serverLog(LL_WARNING, "AA: FULLSYNC_AA bulk header exceeded max length from uuid=%s",
                                  peer_uuid_str);
                        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                        link->next_connect_mstime = mstime() + bo;
                        aaSetLinkError(link, aaFindKnownPeerForLink(link), "line-too-long");
                        aaPeerLinkResetConn(link);
                    }
                    return;
                }
                if ((size_t)(crlf - link->recv_buf) > AA_PEER_MAX_CTRL_LINE_LEN) {
                    serverLog(LL_WARNING, "AA: FULLSYNC_AA bulk header exceeded max length from uuid=%s",
                              peer_uuid_str);
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "line-too-long");
                    aaPeerLinkResetConn(link);
                    return;
                }
                if (link->recv_buf[0] != '$') {
                    aaPeerLinkResetConn(link);
                    return;
                }
                long long rlen = 0;
                if (!string2ll(link->recv_buf + 1, (size_t)(crlf - (link->recv_buf + 1)), &rlen) ||
                    rlen <= 0 || (unsigned long long)rlen > server.aa_max_fullsync_rdb_bytes) {
                    serverLog(LL_WARNING, "AA: Rejecting FULLSYNC_AA payload size=%lld (cap=%llu) from uuid=%s",
                              rlen, server.aa_max_fullsync_rdb_bytes, peer_uuid_str);
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "fullsync-rdb-too-large");
                    aaPeerLinkResetConn(link);
                    return;
                }
                uint64_t queued = 0;
                if (server.aa_peer_links) {
                    listIter pli;
                    listNode *pln;
                    listRewind(server.aa_peer_links, &pli);
                    while ((pln = listNext(&pli)) != NULL) {
                        aaPeerLink *cand = pln->value;
                        if (cand == link) continue;
                        if ((cand->state == AA_PEER_STATE_RECV_RDB ||
                             cand->state == AA_PEER_STATE_WAIT_LOAD_SLOT ||
                             cand->state == AA_PEER_STATE_LOADING_RDB) &&
                            cand->rdb_expected > 0) {
                            if ((uint64_t)cand->rdb_expected > UINT64_MAX - queued) {
                                queued = UINT64_MAX;
                            } else {
                                queued += (uint64_t)cand->rdb_expected;
                            }
                        }
                    }
                }
                if (queued > server.aa_max_fullsync_rdb_bytes ||
                    (uint64_t)rlen > server.aa_max_fullsync_rdb_bytes - queued) {
                    serverLog(LL_WARNING,
                              "AA: Rejecting FULLSYNC_AA payload size=%lld (queued=%llu cap=%llu) from uuid=%s",
                              rlen, (unsigned long long)queued,
                              (unsigned long long)server.aa_max_fullsync_rdb_bytes,
                              peer_uuid_str);
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "fullsync-rdb-disk-cap");
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_expected = (off_t)rlen;
                link->rdb_read = 0;
                size_t consume = (size_t)(crlf - link->recv_buf) + 2;
                sdsrange(link->recv_buf, consume, -1);

                char path[256];
                link->rdb_fd = aaMakeTempPath("temp-aa-fullsync", path, sizeof(path));
                if (link->rdb_fd < 0) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-tmpfile-failed");
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_tmpfile = sdsnew(path);
            }

            if (sdslen(link->recv_buf) > 0 && link->rdb_read < link->rdb_expected) {
                off_t rem = link->rdb_expected - link->rdb_read;
                size_t chunk = (off_t)sdslen(link->recv_buf) > rem ? (size_t)rem : sdslen(link->recv_buf);
                if (aaWriteAllFd(link->rdb_fd, link->recv_buf, chunk) != C_OK) {
                    serverLog(LL_WARNING, "AA: Failed writing FULLSYNC_AA temp file %s: %s",
                              link->rdb_tmpfile ? link->rdb_tmpfile : "?", strerror(errno));
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "rdb-write-failed");
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->rdb_read += (off_t)chunk;
                sdsrange(link->recv_buf, chunk, -1);
            }

            if (link->rdb_read < link->rdb_expected) return;

            /* Pause socket reads during Phase B; TCP backpressure buffers trailing AAFRAMEs safely. */
            connSetReadHandler(link->conn, NULL);

            if (server.aa_incr_load != NULL) {
                if (server.aa_incr_load->link == link) {
                    aaCancelIncrRdbLoad();
                } else {
                    link->state = AA_PEER_STATE_WAIT_LOAD_SLOT;
                    return;
                }
            }
            if (aaStartIncrRdbLoad(link) != C_OK) {
                aaPeerLinkResetConn(link);
                aaStartNextWaitingLoader();
            }
            return;
        }


        size_t max_line = (link->state == AA_PEER_STATE_WAIT_PSYNC)
                              ? AA_PEER_MAX_VECTOR_LINE_LEN
                              : AA_PEER_MAX_CTRL_LINE_LEN;
        char *crlf = strstr(link->recv_buf, "\r\n");
        if (!crlf) {
            if (sdslen(link->recv_buf) > max_line) {
                serverLog(LL_WARNING, "AA: Peer handshake line exceeded max length (%zu) in state=%d from uuid=%s",
                          max_line, (int)link->state, peer_uuid_str);
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "line-too-long");
                aaPeerLinkResetConn(link);
            }
            return;
        }
        size_t line_len = (size_t)(crlf - link->recv_buf);
        if (line_len > max_line) {
            serverLog(LL_WARNING, "AA: Peer handshake line exceeded max length (%zu) in state=%d from uuid=%s",
                      max_line, (int)link->state, peer_uuid_str);
            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
            link->next_connect_mstime = mstime() + bo;
            aaSetLinkError(link, aaFindKnownPeerForLink(link), "line-too-long");
            aaPeerLinkResetConn(link);
            return;
        }
        sds line = sdsnewlen(link->recv_buf, line_len);
        sdsrange(link->recv_buf, line_len + 2, -1);

        if (link->state == AA_PEER_STATE_WAIT_PING) {
            if (line[0] != '+') {
                serverLog(LL_WARNING, "AA: Peer PING failed to %s:%d: %s", link->host, link->port, line);
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "ping-failed");
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (aaSendPeerReplconf(link, conn) != C_OK) {
                sdsfree(line);
                return;
            }
        } else if (link->state == AA_PEER_STATE_WAIT_AUTH) {
            if (line[0] != '+') {
                server.aa_peer_auth_failures_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "auth-failed");
                serverLog(LL_WARNING, "AA: Peer AUTH failed to %s:%d: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (aaSendPeerReplconf(link, conn) != C_OK) {
                sdsfree(line);
                return;
            }
        } else if (link->state == AA_PEER_STATE_WAIT_REPLCONF) {
            if (!strncmp(line, "-DUPLICATE_SHARD_ID", 19)) {
                server.aa_duplicate_shard_id_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "duplicate-shard-id");
                serverLog(LL_WARNING, "AA: Peer %s:%d rejected REPLCONF: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (!strncmp(line, "-AARETIRED", 10)) {
                link->retired = 1;
                link->next_connect_mstime = 0;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "stream-retired");
                serverLog(LL_WARNING, "AA: Peer %s:%d reported stream retired; stopping reconnects",
                          link->host, link->port);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (line[0] != '+') {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaRefreshPeerLinkFilterSlots(link);
            if (link->has_last_requested_slots) {
                int expanded = 0;
                if (!link->has_filter_slots) {
                    for (int bi = 0; bi < AA_SLOT_BITMAP_BYTES; bi++) {
                        if (link->last_requested_slots[bi] != 0xFF) {
                            expanded = 1;
                            break;
                        }
                    }
                } else {
                    for (int bi = 0; bi < AA_SLOT_BITMAP_BYTES; bi++) {
                        if ((link->filter_slots[bi] & (uint8_t)~link->last_requested_slots[bi]) != 0) {
                            expanded = 1;
                            break;
                        }
                    }
                }
                if (expanded) link->force_fullsync = 1;
            }
            if (aaSendPeerCaps(link, conn) != C_OK) {
                sdsfree(line);
                return;
            }
        } else if (link->state == AA_PEER_STATE_WAIT_CAPS) {
            int caps_ok = 0;
            if (!strncmp(line, "+OK ", 4)) {
                const char *hex = line + 4;
                uint64_t srv_caps = 0;
                if (!aaParseStrictHexU64(hex, strlen(hex), &srv_caps)) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "invalid-caps-reply");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                if ((srv_caps & AA_CAP_REQUIRED_MASK) != AA_CAP_REQUIRED_MASK) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "caps-mismatch");
                    serverLog(LL_WARNING,
                              "AA: Peer %s:%d missing required capability bits (got=0x%llx need=0x%llx); resetting",
                              link->host, link->port,
                              (unsigned long long)srv_caps, (unsigned long long)AA_CAP_REQUIRED_MASK);
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->remote_caps = srv_caps;
                link->negotiated_caps = srv_caps & AA_CAP_LOCAL_MASK;
                link->has_caps_negotiated = 1;
                caps_ok = 1;
            } else if (!strncmp(line, "-ERR Unrecognized REPLCONF option: aa-caps", 42)) {
                static mstime_t last_legacy_caps_log = 0;
                mstime_t tnow = mstime();
                if (tnow - last_legacy_caps_log >= 5000) {
                    last_legacy_caps_log = tnow;
                    serverLog(LL_NOTICE,
                              "AA: Peer %s:%d does not support REPLCONF aa-caps; using legacy v4 baseline (caps=0x0)",
                              link->host, link->port);
                }
                link->remote_caps = 0;
                link->negotiated_caps = 0;
                link->has_caps_negotiated = 1;
                caps_ok = 1;
            } else {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (caps_ok) {
                if ((server.aa_self_fenced_quorum_loss && !aaIsHardFenced()) ||
                    (server.aa_restore_awaiting_hlc_sync && !link->has_hlc_probed)) {
                    if (aaSendPeerProbe(link, conn) != C_OK) {
                        sdsfree(line);
                        return;
                    }
                } else if (aaSendPeerPsyncOrFullsync(link, conn) != C_OK) {
                    sdsfree(line);
                    return;
                }
            }
        } else if (link->state == AA_PEER_STATE_WAIT_PROBE) {
            if (!strncmp(line, "-AARETIRED", 10)) {
                link->retired = 1;
                link->next_connect_mstime = 0;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "stream-retired");
                serverLog(LL_WARNING, "AA: Peer %s:%d reported stream retired on probe; stopping reconnects",
                          link->host, link->port);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (!strncmp(line, "-DUPLICATE_SHARD_ID", 19)) {
                server.aa_duplicate_shard_id_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "duplicate-shard-id");
                serverLog(LL_WARNING, "AA: Peer %s:%d rejected aa-probe: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (strncmp(line, "+OK ", 4) != 0) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            const char *p1 = line + 4;
            const char *sp1 = strchr(p1, ' ');
            const char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
            const char *sp3 = sp2 ? strchr(sp2 + 1, ' ') : NULL;
            const char *sp4 = sp3 ? strchr(sp3 + 1, ' ') : NULL;
            aaShardId puuid;
            uint64_t pdep = 0, pepoch = 0, phlc = 0;
            if (!sp1 || !sp2 || !sp3 || sp4 ||
                aaShardIdFromStr(p1, (size_t)(sp1 - p1), &puuid) != C_OK ||
                !aaShardIdIsValid(&puuid) ||
                aaShardIdEq(&puuid, &server.aa_shard_id) ||
                !aaParseStrictProbeU64(sp1 + 1, (size_t)(sp2 - (sp1 + 1)), &pdep) ||
                pdep < 1 || pdep > 65534 ||
                !aaParseStrictProbeU64(sp2 + 1, (size_t)(sp3 - (sp2 + 1)), &pepoch) ||
                !aaParseStrictProbeU64(sp3 + 1, strlen(sp3 + 1), &phlc)) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "invalid-probe-reply");
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if ((link->has_peer_uuid && !aaShardIdEq(&link->peer_shard_id, &puuid)) ||
                (link->peer_deployment_id != 0 && link->peer_deployment_id != (uint16_t)pdep)) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "probe-identity-mismatch");
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            aaKnownPeer *existing_kp = aaFindKnownPeer(&puuid);
            if ((existing_kp && existing_kp->retired) || aaIsShardIdRetired(&puuid)) {
                link->retired = 1;
                link->next_connect_mstime = 0;
                aaSetLinkError(link, existing_kp, "stream-retired");
                serverLog(LL_WARNING, "AA: Peer %s:%d reported retired shard_id on aa-probe; stopping reconnects",
                          link->host, link->port);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            if (existing_kp && existing_kp->deployment_id != 0 && existing_kp->deployment_id != (uint16_t)pdep) {
                server.aa_duplicate_shard_id_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, existing_kp, "duplicate-shard-id");
                serverLog(LL_WARNING, "AA: Rejecting aa-probe from %s:%d due to cross-deployment duplicate shard_id",
                          link->host, link->port);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            mstime_t now = mstime();
            if (hlcReceive(&server.aa_clock, phlc, now, server.aa_max_clock_skew_ms, NULL) != C_OK) {
                static mstime_t last_probe_skew_warn = 0;
                if (now - last_probe_skew_warn >= 5000) {
                    last_probe_skew_warn = now;
                    serverLog(LL_WARNING,
                              "AA: Rejected aa-probe HLC=%llu from %s:%d (exceeds aa-max-clock-skew-ms=%lld)",
                              (unsigned long long)phlc, link->host, link->port,
                              (long long)server.aa_max_clock_skew_ms);
                }
                long long bo = aaNextJitteredBackoff(&link->skew_backoff_ms);
                link->next_connect_mstime = now + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "probe-clock-skew");
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
            link->peer_shard_id = puuid;
            link->has_peer_uuid = 1;
            link->peer_deployment_id = (uint16_t)pdep;
            aaKnownPeer *kp = aaGetOrCreateKnownPeerEx(&link->peer_shard_id, link->peer_deployment_id, 0, AA_KP_CAP_HARD);
            if (kp && !kp->retired && kp->deployment_id == (uint16_t)pdep) {
                kp->last_quorum_probe_mstime = now;
            }
            link->has_hlc_probed = 1;
            link->probe_inflight = 0;
            link->last_probe_recv = now;
            link->last_connect_try = now;
            aaMaybeClearRestoreAwaitingHlcSync();
            if (!(server.aa_self_fenced_quorum_loss && !aaIsHardFenced())) {
                if (aaSendPeerPsyncOrFullsync(link, conn) != C_OK) {
                    sdsfree(line);
                    return;
                }
            }
        } else if (link->state == AA_PEER_STATE_WAIT_PSYNC) {
            if (!strncmp(line, "-DUPLICATE_SHARD_ID", 19)) {
                server.aa_duplicate_shard_id_total++;
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "duplicate-shard-id");
                serverLog(LL_WARNING, "AA: Peer %s:%d rejected sync: %s", link->host, link->port, line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "-AAOVERFLOW_CAP", 15)) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "overflow-cap");
                serverLog(LL_WARNING, "AA: Peer %s:%d hit overflow cap (%s); backing off %lld ms",
                          link->host, link->port, line, bo);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "-AARETIRED", 10)) {
                link->retired = 1;
                link->next_connect_mstime = 0;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "stream-retired");
                serverLog(LL_WARNING, "AA: Peer %s:%d reported stream retired; stopping reconnects",
                          link->host, link->port);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "-AA_CAP_REQUIRED", 16)) {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), "cap-required");
                serverLog(LL_WARNING, "AA: Peer %s:%d rejected sync (%s); backing off %lld ms",
                          link->host, link->port, line, bo);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "-TRYAGAIN", 9)) {
                static mstime_t last_tryagain_log_ms = 0;
                uint32_t rv = 0;
                getRandomBytes((unsigned char *)&rv, sizeof(rv));
                long long bo = 250 + (long long)(rv % 1251);
                mstime_t tnow = mstime();
                link->next_connect_mstime = tnow + bo;
                const char *err_lbl = strstr(line, "max concurrent FULLSYNC_AA")
                                          ? "fullsync-busy"
                                          : (strstr(line, "self-fenced") ? "quorum-self-fenced" : "tryagain-busy");
                aaSetLinkError(link, aaFindKnownPeerForLink(link), err_lbl);
                if (tnow - last_tryagain_log_ms >= 5000) {
                    last_tryagain_log_ms = tnow;
                    serverLog(LL_NOTICE, "AA: Peer %s:%d returned %s (%s); retrying in %lld ms",
                              link->host, link->port, err_lbl, line, bo);
                }
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "-AAFENCED", 9)) {
                link->force_fullsync = 1;
                if (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id)) {
                    /* Do not pre-set force_fullsync_persisted before aaLineageSetPeerForceFullsync(),
                     * or its unchanged-flag short-circuit will skip aaLineageConfSaveAtomic(). */
                    if (aaLineageSetPeerForceFullsync(&link->peer_shard_id, link->peer_deployment_id, 1) != C_OK) {
                        serverLog(LL_WARNING, "AA: Failed to persist force_fullsync for uuid=%s on -AAFENCED",
                                  peer_uuid_str);
                    }
                }
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            } else if (!strncmp(line, "+CONTINUE_AA ", 13)) {
                aaShardId puuid;
                const char *rest = line + 13;
                const char *sp = strchr(rest, ' ');
                if (!sp || aaShardIdFromStr(rest, (size_t)(sp - rest), &puuid) != C_OK || !aaShardIdIsValid(&puuid)) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "invalid-continue-uuid");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                if (link->has_peer_uuid && !aaShardIdEq(&link->peer_shard_id, &puuid)) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "peer-uuid-mismatch");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->peer_shard_id = puuid;
                link->has_peer_uuid = 1;
                aaShardIdToStr(&link->peer_shard_id, peer_uuid_str);
                aaParseStreamStartHeader(link, sp + 1, 0);
                link->has_synced_once = 1;
                link->force_fullsync = 0;
                aaKnownPeer *kp = aaGetOrCreateKnownPeerEx(&link->peer_shard_id, link->peer_deployment_id, 0, AA_KP_CAP_HARD);
                if (!kp) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, NULL, "known-peers-cap");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                if (!kp->retired && !kp->reintegration_fenced) {
                    kp->active_in_quorum = 1;
                }
                /* Do NOT clear reintegration_fenced here; wait for matching sync-gen ack. */
                kp->last_ack_mstime = mstime();
                sdsfree(line);
                aaPromoteLinkToOnline(link);
                return;
            } else if (!strncmp(line, "+FULLRESYNC_AA ", 15)) {
                aaShardId puuid;
                const char *rest = line + 15;
                const char *sp = strchr(rest, ' ');
                if (!sp || aaShardIdFromStr(rest, (size_t)(sp - rest), &puuid) != C_OK || !aaShardIdIsValid(&puuid)) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "invalid-fullresync-uuid");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                if (link->has_peer_uuid && !aaShardIdEq(&link->peer_shard_id, &puuid)) {
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "peer-uuid-mismatch");
                    sdsfree(line);
                    aaPeerLinkResetConn(link);
                    return;
                }
                link->peer_shard_id = puuid;
                link->has_peer_uuid = 1;
                aaShardIdToStr(&link->peer_shard_id, peer_uuid_str);
                aaParseStreamStartHeader(link, sp + 1, 1);
                link->state = AA_PEER_STATE_RECV_RDB;
                link->rdb_expected = -1;
            } else {
                long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                link->next_connect_mstime = mstime() + bo;
                aaSetLinkError(link, aaFindKnownPeerForLink(link), line);
                sdsfree(line);
                aaPeerLinkResetConn(link);
                return;
            }
        }
        sdsfree(line);
    }
}

void aaConnectPeerLink(aaPeerLink *link) {
    /* Refuse outbound peer dials while not primary so an HA standby never
     * advertises a throwaway pre-FULLRESYNC shard_id. */
    if (!link || link->state != AA_PEER_STATE_NONE || aaIsHardFenced() || !iAmPrimary() || link->retired) return;
    if (!server.tls_replication && !server.aa_allow_insecure_plaintext) {
        server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), "tls-required");
        serverLog(LL_WARNING,
                  "AA: Refusing plaintext peer link to %s:%d (enable tls-replication yes, or set aa-allow-insecure-plaintext yes for local testing)",
                  link->host, link->port);
        return;
    }
    link->last_connect_try = mstime();
    connection *conn = connCreate(connTypeOfReplication());
    if (!conn) return;
    if (connGetState(conn) == CONN_STATE_ERROR) {
        if (connIsTLS(conn)) server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), connIsTLS(conn) ? "tls-error" : "connect-error");
        connClose(conn);
        return;
    }
    connSetPrivateData(conn, link);
    link->conn = conn;
    if (connIsTLS(conn) && connTLSSetVerifyHost(conn, link->host) != C_OK) {
        server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), "tls-error");
        aaPeerLinkResetConn(link);
        return;
    }
    link->state = AA_PEER_STATE_CONNECTING;
    if (connConnect(conn, link->host, link->port, server.bind_source_addr, 0, aaPeerSyncHandler) == C_ERR) {
        if (connIsTLS(conn)) server.aa_peer_tls_failures_total++;
        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
        link->next_connect_mstime = mstime() + bo;
        aaSetLinkError(link, aaFindKnownPeerForLink(link), "connect-failed");
        aaPeerLinkResetConn(link);
        return;
    }
    if (link->has_connected_once) {
        link->reconnect_count++;
    }
    link->has_connected_once = 1;
    int ka_interval = (server.repl_ping_replica_period > 0) ? server.repl_ping_replica_period : 10;
    if (server.tcpkeepalive > 0 && server.tcpkeepalive < ka_interval) {
        ka_interval = server.tcpkeepalive;
    }
    if (connKeepAlive(conn, ka_interval) == C_ERR) {
        serverLog(LL_WARNING, "AA: Failed to enable TCP keepalive (interval=%ds) on peer link %s:%d",
                  ka_interval, link->host, link->port);
    }
}

static const aaPeerOriginAck *aaPeerLookupOriginAckEntry(const aaKnownPeer *p, const aaShardId *shard_uuid) {
    if (!p || !p->acked_origins || !shard_uuid || !aaShardIdIsValid(shard_uuid)) return NULL;
    for (size_t i = 0; i < p->acked_origin_count; i++) {
        if (aaShardIdEq(&p->acked_origins[i].shard_id, shard_uuid)) {
            return &p->acked_origins[i];
        }
    }
    return NULL;
}

static uint64_t aaFwdPairHash(const void *key) {
    const aaFwdPairKey *k = key;
    uint64_t h1 = aaShardIdHash64(&k->observer_id);
    uint64_t h2 = aaShardIdHash64(&k->origin_id);
    return h1 ^ (h2 * 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
}

static int aaFwdPairCompare(const void *k1, const void *k2) {
    const aaFwdPairKey *a = k1;
    const aaFwdPairKey *b = k2;
    return (aaShardIdEq(&a->observer_id, &b->observer_id) &&
            aaShardIdEq(&a->origin_id, &b->origin_id)) ? 1 : 0;
}

static hashtableType aaFwdPairHashType = {
    .entryGetKey = NULL,
    .hashFunction = aaFwdPairHash,
    .keyCompare = aaFwdPairCompare,
    .entryDestructor = zfree,
};

static uint64_t aaObsDepHash(const void *key) {
    return aaShardIdHash64((const aaShardId *)key);
}

static int aaObsDepCompare(const void *k1, const void *k2) {
    return aaShardIdEq((const aaShardId *)k1, (const aaShardId *)k2) ? 1 : 0;
}

static hashtableType aaObsDepHashType = {
    .entryGetKey = NULL,
    .hashFunction = aaObsDepHash,
    .keyCompare = aaObsDepCompare,
    .entryDestructor = zfree,
};

typedef struct aaMergedFwdEntry {
    aaFwdPairKey key;
    uint64_t epoch;
    uint64_t replid_tag;
    uint64_t acked_offset;
    uint64_t acked_hlc;
    uint8_t hops;
    uint8_t conflict;
    aaShardId via_peer; /* kind == AA_SHARD_ID_KIND_NONE when >=2 distinct direct peers report it */
} aaMergedFwdEntry;

typedef struct aaMergedObsDep {
    aaShardId observer_id;
    uint16_t deployment_id; /* 0 = conflicting cross-sender disagreement (fail-closed) */
    aaShardId via_peer;
} aaMergedObsDep;

static int aaPeerIsActive(const aaKnownPeer *p) {
    return (p && p->active_in_quorum && !p->reintegration_fenced && !p->retired &&
            !aaShardIdEq(&p->shard_id, &server.aa_shard_id));
}

static long long aaPeerEffLastSeen(const aaKnownPeer *p) {
    if (!p) return 0;
    return (p->last_fwd_mstime > p->last_ack_mstime) ? p->last_fwd_mstime : p->last_ack_mstime;
}

static void aaBuildMergedAckState(hashtable **out_fwd,
                                  hashtable **out_deps,
                                  int *out_local_overflow,
                                  const aaShardId *filter_origin,
                                  int include_direct_as_fwd,
                                  int include_placeholders);

static const aaPeerOriginAck *aaLookupAuthoritativeSelfAck(const aaShardId *origin_id,
                                                           const hashtable *merged_fwd,
                                                           aaPeerOriginAck *tmp_out);

static int aaHasValidShortFwdPath(const aaKnownPeer *skip_p, const aaFwdPairKey *key) {
    if (!key || !server.aa_known_peers) return 0;
    listIter qi;
    listNode *qln;
    listRewind(server.aa_known_peers, &qi);
    while ((qln = listNext(&qi)) != NULL) {
        aaKnownPeer *q = qln->value;
        if (q == skip_p || !aaPeerIsActive(q) || !q->fwd_acks) continue;
        void *qe = NULL;
        if (hashtableFind(q->fwd_acks, key, &qe)) {
            const aaPeerFwdAck *qf = qe;
            if ((unsigned)qf->hops + 1U <= AA_MAX_ACK_HOPS) {
                return 1;
            }
        }
    }
    return 0;
}

static int aaHasLiveLocalHopOverflow(void) {
    if (!server.aa_known_peers) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!aaPeerIsActive(p) || !p->fwd_acks) continue;
        hashtableIterator fit;
        hashtableInitIterator(&fit, p->fwd_acks, 0);
        void *fe;
        while (hashtableNext(&fit, &fe)) {
            const aaPeerFwdAck *f = fe;
            if (aaShardIdEq(&f->key.observer_id, &server.aa_shard_id)) continue;
            aaKnownPeer *op = aaFindKnownPeer(&f->key.observer_id);
            if (aaPeerIsActive(op) && op->has_direct_ack) continue;
            if (op && (op->reintegration_fenced || op->retired)) continue;
            if ((unsigned)f->hops + 1U > AA_MAX_ACK_HOPS) {
                if (aaHasValidShortFwdPath(p, &f->key)) continue;
                hashtableCleanupIterator(&fit);
                return 1;
            }
        }
        hashtableCleanupIterator(&fit);
    }
    return 0;
}

int aaEvaluateLocalAckOverflow(void) {
    hashtable *fwd = NULL;
    hashtable *deps = NULL;
    int local_ov = 0;
    aaBuildMergedAckState(&fwd, &deps, &local_ov, NULL, 1, 1);
    if (fwd) hashtableRelease(fwd);
    if (deps) hashtableRelease(deps);
    return local_ov;
}

static int aaHasActiveForeignFwdOverflow(void) {
    if (aaHasLiveLocalHopOverflow()) return 1;
    if (!server.aa_known_peers) return 0;
    listIter li;
    listNode *ln;
    size_t active_peers = 0;
    size_t total_fwd = 0;
    size_t total_deps = 0;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!aaPeerIsActive(p)) continue;
        active_peers++;
        if (p->fwd_acks) total_fwd += hashtableSize(p->fwd_acks);
        if (p->obs_deps) total_deps += hashtableSize(p->obs_deps);
        if (p->fwd_overflow && !aaShardIdEq(&p->fwd_overflow_src, &server.aa_shard_id)) {
            return 1;
        }
    }
    if (active_peers >= 64 || total_fwd > AA_MAX_ACK_FWD_EMIT ||
        total_deps > AA_MAX_ACK_OBS_DEPS_EMIT) {
        return aaEvaluateLocalAckOverflow();
    }
    return 0;
}

static void aaMergeFwdCandidate(hashtable *merged_fwd,
                                const aaFwdPairKey *key,
                                uint64_t epoch,
                                uint64_t replid_tag,
                                uint64_t acked_offset,
                                uint64_t acked_hlc,
                                uint8_t hops,
                                uint8_t conflict,
                                const aaShardId *via_sender) {
    void *found = NULL;
    if (!hashtableFind(merged_fwd, key, &found)) {
        aaMergedFwdEntry *m = zcalloc(sizeof(*m));
        m->key = *key;
        m->epoch = epoch;
        m->replid_tag = replid_tag;
        m->acked_offset = acked_offset;
        m->acked_hlc = conflict ? 0 : acked_hlc;
        m->hops = hops;
        m->conflict = conflict;
        if (via_sender) m->via_peer = *via_sender;
        bool added = hashtableAdd(merged_fwd, m);
        serverAssert(added);
        return;
    }
    aaMergedFwdEntry *cur = found;
    if (via_sender && cur->via_peer.kind != AA_SHARD_ID_KIND_NONE &&
        !aaShardIdEq(&cur->via_peer, via_sender)) {
        memset(&cur->via_peer, 0, sizeof(cur->via_peer));
    }
    if (epoch < cur->epoch) return;
    if (epoch > cur->epoch) {
        cur->epoch = epoch;
        cur->replid_tag = replid_tag;
        cur->acked_offset = acked_offset;
        cur->acked_hlc = conflict ? 0 : acked_hlc;
        cur->hops = hops;
        cur->conflict = conflict;
        return;
    }
    /* Equal epoch. */
    if (cur->replid_tag == 0 && replid_tag != 0 && !cur->conflict) {
        cur->replid_tag = replid_tag;
        cur->acked_offset = acked_offset;
        cur->acked_hlc = conflict ? 0 : acked_hlc;
        cur->hops = hops;
        cur->conflict = conflict;
        return;
    }
    if (replid_tag == 0 && cur->replid_tag != 0) {
        if (conflict) {
            cur->conflict = 1;
            cur->acked_hlc = 0;
        }
        return;
    }
    if (cur->replid_tag != 0 && replid_tag != 0 && cur->replid_tag != replid_tag) {
        cur->conflict = 1;
        cur->acked_hlc = 0;
        if (hops < cur->hops) cur->hops = hops;
        return;
    }
    /* Equal (epoch, replid_tag): preserve conflict regardless of offset. */
    if (cur->conflict || conflict) {
        cur->conflict = 1;
        cur->acked_hlc = 0;
        if (hops < cur->hops) cur->hops = hops;
        return;
    }
    if (acked_offset > cur->acked_offset) {
        cur->acked_offset = acked_offset;
        cur->acked_hlc = acked_hlc;
        cur->hops = hops;
    } else if (acked_offset == cur->acked_offset) {
        if (acked_hlc > cur->acked_hlc) {
            cur->acked_hlc = acked_hlc;
            cur->hops = hops;
        } else if (acked_hlc == cur->acked_hlc && hops < cur->hops) {
            cur->hops = hops;
        }
    }
}

static void aaMergeObsDep(hashtable *merged_deps,
                          const aaShardId *obs_id,
                          uint16_t deployment_id,
                          const aaShardId *via_sender) {
    static mstime_t last_dep_conflict_warn = 0;
    void *found = NULL;
    if (!hashtableFind(merged_deps, obs_id, &found)) {
        aaMergedObsDep *m = zcalloc(sizeof(*m));
        m->observer_id = *obs_id;
        m->deployment_id = deployment_id;
        if (via_sender) m->via_peer = *via_sender;
        bool added = hashtableAdd(merged_deps, m);
        serverAssert(added);
        return;
    }
    aaMergedObsDep *cur = found;
    if (via_sender && cur->via_peer.kind != AA_SHARD_ID_KIND_NONE &&
        !aaShardIdEq(&cur->via_peer, via_sender)) {
        memset(&cur->via_peer, 0, sizeof(cur->via_peer));
    }
    if (deployment_id == 0 || (cur->deployment_id != 0 && cur->deployment_id != deployment_id)) {
        if (cur->deployment_id != 0) {
            mstime_t now = mstime();
            if (now - last_dep_conflict_warn >= 5000) {
                last_dep_conflict_warn = now;
                char os[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(obs_id, os);
                serverLog(LL_WARNING,
                          "AA: Conflicting obs-deps deployment_id for observer=%s (%u vs %u); failing closed",
                          os, (unsigned)cur->deployment_id, (unsigned)deployment_id);
            }
        }
        cur->deployment_id = 0;
    }
}

static void aaBuildMergedAckState(hashtable **out_fwd,
                                  hashtable **out_deps,
                                  int *out_local_overflow,
                                  const aaShardId *filter_origin,
                                  int include_direct_as_fwd,
                                  int include_placeholders) {
    static mstime_t last_hop_overflow_warn = 0;
    hashtable *merged_fwd = out_fwd ? hashtableCreate(&aaFwdPairHashType) : NULL;
    hashtable *merged_deps = out_deps ? hashtableCreate(&aaObsDepHashType) : NULL;
    int local_ov = 0;

    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!aaPeerIsActive(p)) continue;
            if (merged_deps && p->deployment_id > 0) {
                aaMergeObsDep(merged_deps, &p->shard_id, p->deployment_id, &p->shard_id);
            }
            if (merged_fwd && include_direct_as_fwd) {
                for (size_t i = 0; i < p->acked_origin_count; i++) {
                    const aaPeerOriginAck *e = &p->acked_origins[i];
                    if (filter_origin && !aaShardIdEq(&e->shard_id, filter_origin)) continue;
                    if (e->replid_tag == 0 && e->acked_offset > 0) continue;
                    aaFwdPairKey key = {.observer_id = p->shard_id, .origin_id = e->shard_id};
                    aaMergeFwdCandidate(merged_fwd, &key, e->epoch, e->replid_tag,
                                        e->acked_offset, e->conflict ? 0 : e->acked_hlc,
                                        1, e->conflict, &p->shard_id);
                }
            }
            if (merged_fwd && p->fwd_acks) {
                hashtableIterator fit;
                hashtableInitIterator(&fit, p->fwd_acks, 0);
                void *fe;
                while (hashtableNext(&fit, &fe)) {
                    const aaPeerFwdAck *f = fe;
                    if (aaShardIdEq(&f->key.observer_id, &server.aa_shard_id)) continue;
                    aaKnownPeer *op = aaFindKnownPeer(&f->key.observer_id);
                    if (aaPeerIsActive(op) && op->has_direct_ack) continue;
                    if (op && (op->reintegration_fenced || op->retired)) continue;
                    if ((unsigned)f->hops + 1U > AA_MAX_ACK_HOPS) {
                        if (aaHasValidShortFwdPath(p, &f->key)) continue;
                        local_ov = 1;
                        mstime_t now = mstime();
                        if (now - last_hop_overflow_warn >= 5000) {
                            last_hop_overflow_warn = now;
                            char os[AA_SHARD_ID_STR_MAX + 1];
                            aaShardIdToStr(&f->key.observer_id, os);
                            serverLog(LL_WARNING,
                                      "AA: Transitive aa-ack hop cap (%u) exceeded for observer=%s; failing closed",
                                      (unsigned)AA_MAX_ACK_HOPS, os);
                        }
                        continue;
                    }
                    if (filter_origin && !aaShardIdEq(&f->key.origin_id, filter_origin)) continue;
                    aaMergeFwdCandidate(merged_fwd, &f->key, f->epoch, f->replid_tag,
                                        f->acked_offset, f->conflict ? 0 : f->acked_hlc,
                                        (uint8_t)(f->hops + 1U), f->conflict, &p->shard_id);
                }
                hashtableCleanupIterator(&fit);
            }
            if (merged_deps && p->obs_deps) {
                hashtableIterator dit;
                hashtableInitIterator(&dit, p->obs_deps, 0);
                void *de;
                while (hashtableNext(&dit, &de)) {
                    const aaPeerObsDep *d = de;
                    if (aaShardIdEq(&d->observer_id, &server.aa_shard_id)) continue;
                    aaKnownPeer *op = aaFindKnownPeer(&d->observer_id);
                    if (op && (op->reintegration_fenced || op->retired)) continue;
                    aaMergeObsDep(merged_deps, &d->observer_id, d->deployment_id, &p->shard_id);
                }
                hashtableCleanupIterator(&dit);
            }
        }
    }

    if (merged_fwd && include_placeholders && server.aa_known_peers) {
        typedef struct aaAoEntry {
            aaShardId id;
            uint64_t epoch;
            uint64_t tag;
        } aaAoEntry;
        aaAoEntry stack_ao[65];
        aaAoEntry *ao = stack_ao;
        size_t ao_cnt = 0, ao_cap = 65;
        if (aaShardIdIsValid(&server.aa_shard_id)) {
            ao[ao_cnt].id = server.aa_shard_id;
            ao[ao_cnt].epoch = aaCurrentEpoch();
            ao[ao_cnt].tag = aaReplidTag64(server.replid);
            ao_cnt++;
        }
        if (server.aa_v_repl) {
            listIter vli;
            listNode *vln;
            listRewind(server.aa_v_repl, &vli);
            while ((vln = listNext(&vli)) != NULL) {
                aaOriginOffset *v = vln->value;
                if (!aaShardIdIsValid(&v->shard_id) || aaShardIdEq(&v->shard_id, &server.aa_shard_id)) continue;
                aaKnownPeer *okp = aaFindKnownPeer(&v->shard_id);
                if (okp && (okp->reintegration_fenced || okp->retired)) continue;
                if (ao_cnt >= ao_cap) {
                    size_t ncap = ao_cap * 2;
                    aaAoEntry *nao = zmalloc(ncap * sizeof(*nao));
                    memcpy(nao, ao, ao_cnt * sizeof(*nao));
                    if (ao != stack_ao) zfree(ao);
                    ao = nao;
                    ao_cap = ncap;
                }
                ao[ao_cnt].id = v->shard_id;
                ao[ao_cnt].epoch = v->epoch;
                ao[ao_cnt].tag = aaReplidTag64(v->origin_replid);
                ao_cnt++;
            }
        }

        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *p = ln->value;
            if (!aaPeerIsActive(p)) continue;
            for (size_t oi = 0; oi < ao_cnt; oi++) {
                if (aaShardIdEq(&p->shard_id, &ao[oi].id)) continue;
                if (aaPeerLookupOriginAckEntry(p, &ao[oi].id) != NULL) continue;
                aaFwdPairKey key = {.observer_id = p->shard_id, .origin_id = ao[oi].id};
                if (!p->has_direct_ack) {
                    void *existing = NULL;
                    if (hashtableFind(merged_fwd, &key, &existing)) continue;
                } else if (ao[oi].tag != 0) {
                    /* Skip 0@0 placeholder when origin is known idle at offset 0. */
                    aaOriginOffset *ov = aaShardIdEq(&ao[oi].id, &server.aa_shard_id)
                                             ? aaFindVRepl(&server.aa_shard_id)
                                             : aaFindVRepl(&ao[oi].id);
                    if (!ov || (ov->offset == 0 && ov->durable_offset == 0)) {
                        aaKnownPeer *okp = aaFindKnownPeer(&ao[oi].id);
                        const aaPeerOriginAck *sa = NULL;
                        aaFwdPairKey sk = {.observer_id = ao[oi].id, .origin_id = ao[oi].id};
                        void *sf = NULL;
                        if (aaPeerIsActive(okp) && okp->has_direct_ack) {
                            sa = aaPeerLookupOriginAckEntry(okp, &ao[oi].id);
                        }
                        if (sa && !sa->conflict && sa->acked_offset == 0 && sa->acked_hlc > 0 &&
                            sa->epoch == ao[oi].epoch && sa->replid_tag == ao[oi].tag) {
                            continue;
                        }
                        if (!sa && hashtableFind(merged_fwd, &sk, &sf)) {
                            const aaMergedFwdEntry *sm = sf;
                            if (!sm->conflict && sm->acked_offset == 0 && sm->acked_hlc > 0 &&
                                sm->epoch == ao[oi].epoch && sm->replid_tag == ao[oi].tag) {
                                continue;
                            }
                        }
                    }
                }
                aaMergeFwdCandidate(merged_fwd, &key, ao[oi].epoch, ao[oi].tag,
                                    0, 0, 1, 0, &p->shard_id);
            }
        }
        if (ao != stack_ao) zfree(ao);
    }

    if (out_local_overflow) {
        if ((merged_fwd && hashtableSize(merged_fwd) > AA_MAX_ACK_FWD_EMIT) ||
            (merged_deps && hashtableSize(merged_deps) > AA_MAX_ACK_OBS_DEPS_EMIT)) {
            local_ov = 1;
        }
        *out_local_overflow = local_ov;
    }
    if (out_fwd) *out_fwd = merged_fwd;
    else if (merged_fwd) hashtableRelease(merged_fwd);
    if (out_deps) *out_deps = merged_deps;
    else if (merged_deps) hashtableRelease(merged_deps);
}

static int aaParseV2OriginEntry(const char *s, size_t len, aaPeerOriginAck *out) {
    const char *c1 = memchr(s, ':', len);
    if (!c1 || c1 == s) return C_ERR;
    aaShardId sid;
    if (aaShardIdFromStr(s, (size_t)(c1 - s), &sid) != C_OK || !aaShardIdIsValid(&sid)) return C_ERR;

    const char *rest1 = c1 + 1;
    size_t rlen1 = len - (size_t)(rest1 - s);
    const char *c2 = memchr(rest1, ':', rlen1);
    if (!c2 || c2 == rest1) return C_ERR;
    uint64_t ep = 0;
    if (!aaParseStrictU64NoLeadZero(rest1, (size_t)(c2 - rest1), &ep)) return C_ERR;

    const char *rest2 = c2 + 1;
    size_t rlen2 = len - (size_t)(rest2 - s);
    const char *eq = memchr(rest2, '=', rlen2);
    if (!eq || eq == rest2) return C_ERR;
    uint64_t tag = 0;
    if (!aaParseLowerHexU64Fixed16(rest2, (size_t)(eq - rest2), &tag)) return C_ERR;

    const char *rest3 = eq + 1;
    size_t rlen3 = len - (size_t)(rest3 - s);
    const char *at = memchr(rest3, '@', rlen3);
    if (!at || at == rest3) return C_ERR;
    uint64_t off = 0, hlc = 0;
    if (!aaParseStrictU64NoLeadZero(rest3, (size_t)(at - rest3), &off) ||
        !aaParseStrictU64NoLeadZero(at + 1, len - (size_t)((at + 1) - s), &hlc)) {
        return C_ERR;
    }
    if (tag == 0 && off != 0) return C_ERR;

    memset(out, 0, sizeof(*out));
    out->shard_id = sid;
    out->epoch = ep;
    out->replid_tag = tag;
    out->acked_offset = off;
    out->acked_hlc = hlc;
    return C_OK;
}

static int aaParsePeerAckFwd(const char *fwd_str,
                             const aaShardId *direct_sender,
                             hashtable **out_fwd,
                             int *out_is_overflow,
                             aaShardId *out_ov_src,
                             uint8_t *out_ov_hops) {
    *out_fwd = NULL;
    *out_is_overflow = 0;
    memset(out_ov_src, 0, sizeof(*out_ov_src));
    *out_ov_hops = 0;
    if (!fwd_str) return C_OK;
    if (fwd_str[0] == '\0') return C_ERR;
    if (!strcmp(fwd_str, "none")) return C_OK;
    if (!strcmp(fwd_str, "overflow")) {
        if (!direct_sender || !aaShardIdIsValid(direct_sender)) return C_ERR;
        *out_is_overflow = 1;
        *out_ov_src = *direct_sender;
        *out_ov_hops = 1;
        return C_OK;
    }
    if (!strncmp(fwd_str, "overflow:", 9)) {
        const char *spec = fwd_str + 9;
        size_t slen = strlen(spec);
        const char *bar = memchr(spec, '|', slen);
        if (!bar || bar == spec) return C_ERR;
        aaShardId src_sid;
        if (aaShardIdFromStr(spec, (size_t)(bar - spec), &src_sid) != C_OK || !aaShardIdIsValid(&src_sid)) {
            return C_ERR;
        }
        uint64_t hops = 0;
        if (!aaParseStrictU64NoLeadZero(bar + 1, slen - (size_t)((bar + 1) - spec), &hops) ||
            hops < 1 || hops > AA_MAX_ACK_HOPS) {
            return C_ERR;
        }
        *out_is_overflow = 1;
        *out_ov_src = src_sid;
        *out_ov_hops = (uint8_t)hops;
        return C_OK;
    }

    size_t len = strlen(fwd_str);
    size_t pos = 0, count = 0;
    hashtable *parsed = hashtableCreate(&aaFwdPairHashType);
    int ok = 1;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && fwd_str[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || count >= AA_MAX_RDB_VECTOR_ENTRIES) { ok = 0; break; }

        const char *tok = fwd_str + start;
        const char *bar1 = memchr(tok, '|', tok_len);
        if (!bar1 || bar1 == tok) { ok = 0; break; }
        aaShardId obs_id;
        if (aaShardIdFromStr(tok, (size_t)(bar1 - tok), &obs_id) != C_OK || !aaShardIdIsValid(&obs_id)) {
            ok = 0;
            break;
        }
        const char *rest1 = bar1 + 1;
        size_t rlen1 = tok_len - (size_t)(rest1 - tok);
        const char *bar2 = memchr(rest1, '|', rlen1);
        if (!bar2 || bar2 == rest1) { ok = 0; break; }
        aaPeerOriginAck orig;
        if (aaParseV2OriginEntry(rest1, (size_t)(bar2 - rest1), &orig) != C_OK) {
            ok = 0;
            break;
        }
        const char *hops_s = bar2 + 1;
        size_t hops_len = tok_len - (size_t)(hops_s - tok);
        uint64_t hops = 0;
        if (!aaParseStrictU64NoLeadZero(hops_s, hops_len, &hops) || hops < 1 || hops > AA_MAX_ACK_HOPS) {
            ok = 0;
            break;
        }
        aaFwdPairKey probe = {.observer_id = obs_id, .origin_id = orig.shard_id};
        void *existing = NULL;
        if (hashtableFind(parsed, &probe, &existing)) {
            ok = 0;
            break;
        }
        aaPeerFwdAck *rec = zcalloc(sizeof(*rec));
        rec->key = probe;
        rec->epoch = orig.epoch;
        rec->replid_tag = orig.replid_tag;
        rec->acked_offset = orig.acked_offset;
        rec->acked_hlc = orig.acked_hlc;
        rec->hops = (uint8_t)hops;
        rec->conflict = 0;
        bool added = hashtableAdd(parsed, rec);
        serverAssert(added);
        count++;

        if (pos < len) {
            pos++;
            if (pos == len) { ok = 0; break; }
        }
    }
    if (!ok) {
        hashtableRelease(parsed);
        return C_ERR;
    }
    /* Ignore obs == self or obs == direct_sender strictly after full syntax check. */
    hashtableIterator it;
    hashtableInitIterator(&it, parsed, HASHTABLE_ITER_SAFE);
    void *entry;
    while (hashtableNext(&it, &entry)) {
        aaPeerFwdAck *rec = entry;
        if (aaShardIdEq(&rec->key.observer_id, &server.aa_shard_id) ||
            (direct_sender && aaShardIdEq(&rec->key.observer_id, direct_sender))) {
            hashtableDelete(parsed, rec);
        }
    }
    hashtableCleanupIterator(&it);
    if (hashtableSize(parsed) == 0) {
        hashtableRelease(parsed);
        parsed = NULL;
    }
    *out_fwd = parsed;
    return C_OK;
}

static int aaParsePeerAckObsDeps(const char *obs_deps_str,
                                 const aaShardId *direct_sender,
                                 hashtable **out_deps) {
    *out_deps = NULL;
    if (!obs_deps_str) return C_OK;
    if (obs_deps_str[0] == '\0') return C_ERR;
    if (!strcmp(obs_deps_str, "none")) return C_OK;

    size_t len = strlen(obs_deps_str);
    size_t pos = 0, count = 0;
    hashtable *parsed = hashtableCreate(&aaObsDepHashType);
    int ok = 1;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && obs_deps_str[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || count >= AA_MAX_RDB_VECTOR_ENTRIES) { ok = 0; break; }

        const char *tok = obs_deps_str + start;
        const char *eq = memchr(tok, '=', tok_len);
        if (!eq || eq == tok) { ok = 0; break; }
        aaShardId obs_id;
        if (aaShardIdFromStr(tok, (size_t)(eq - tok), &obs_id) != C_OK || !aaShardIdIsValid(&obs_id)) {
            ok = 0;
            break;
        }
        uint64_t dep = 0;
        if (!aaParseStrictU64NoLeadZero(eq + 1, tok_len - (size_t)((eq + 1) - tok), &dep) ||
            dep < 1 || dep > 65534) {
            ok = 0;
            break;
        }
        void *existing = NULL;
        if (hashtableFind(parsed, &obs_id, &existing)) {
            ok = 0;
            break;
        }
        aaPeerObsDep *rec = zcalloc(sizeof(*rec));
        rec->observer_id = obs_id;
        rec->deployment_id = (uint16_t)dep;
        bool added = hashtableAdd(parsed, rec);
        serverAssert(added);
        count++;

        if (pos < len) {
            pos++;
            if (pos == len) { ok = 0; break; }
        }
    }
    if (!ok) {
        hashtableRelease(parsed);
        return C_ERR;
    }
    hashtableIterator it;
    hashtableInitIterator(&it, parsed, HASHTABLE_ITER_SAFE);
    void *entry;
    while (hashtableNext(&it, &entry)) {
        aaPeerObsDep *rec = entry;
        if (aaShardIdEq(&rec->observer_id, &server.aa_shard_id) ||
            (direct_sender && aaShardIdEq(&rec->observer_id, direct_sender))) {
            hashtableDelete(parsed, rec);
        }
    }
    hashtableCleanupIterator(&it);
    if (hashtableSize(parsed) == 0) {
        hashtableRelease(parsed);
        parsed = NULL;
    }
    *out_deps = parsed;
    return C_OK;
}

static int aaPeerUpdateOriginAck(aaKnownPeer *p,
                                 const aaPeerOriginAck *in,
                                 int is_self_origin,
                                 int is_new_lineage,
                                 uint64_t ack_epoch,
                                 uint64_t ack_tag,
                                 uint32_t ack_ver) {
    if (!p || !in || !aaShardIdIsValid(&in->shard_id)) return 0;
    aaPeerOriginAck eff = *in;
    eff.conflict = 0;
    if (ack_ver < AA_ACK_VER_V2) {
        if (is_self_origin && ack_tag != 0) {
            eff.epoch = ack_epoch;
            eff.replid_tag = ack_tag;
        } else {
            eff.epoch = 0;
            eff.replid_tag = 0;
            eff.acked_hlc = 0;
        }
    }

    aaOriginOffset *known_v = aaFindVRepl(&eff.shard_id);
    int known_origin = (aaFindOriginBacklog(&eff.shard_id) != NULL ||
                        (known_v && (known_v->offset > 0 || known_v->last_contig_hlc > 0)));
    aaPeerOriginAck *cur = NULL;
    for (size_t i = 0; i < p->acked_origin_count; i++) {
        if (aaShardIdEq(&p->acked_origins[i].shard_id, &eff.shard_id)) {
            cur = &p->acked_origins[i];
            break;
        }
    }
    if (!cur) {
        static mstime_t last_ao_cap_warn_ms = 0;
        size_t eff_cap = aaGetAckedOriginsSoftCap();
        if (p->acked_origin_count >= eff_cap) {
            size_t pi = 0;
            while (pi < p->acked_origin_count) {
                const aaShardId *oid = &p->acked_origins[pi].shard_id;
                aaKnownPeer *ekp = aaFindKnownPeer(oid);
                int evictable = (!aaShardIdEq(oid, &p->shard_id) &&
                                 !aaShardIdEq(oid, &server.aa_shard_id) &&
                                 aaFindVRepl(oid) == NULL &&
                                 aaFindOriginBacklog(oid) == NULL &&
                                 (ekp == NULL || ekp->retired));
                if (evictable) {
                    p->acked_origins[pi] = p->acked_origins[--p->acked_origin_count];
                } else {
                    pi++;
                }
            }
        }
        if (p->acked_origin_count >= eff_cap) {
            server.aa_acked_origins_cap_reject_total++;
            mstime_t now = mstime();
            if (now - last_ao_cap_warn_ms >= 1000) {
                last_ao_cap_warn_ms = now;
                char ps[AA_SHARD_ID_STR_MAX + 1], os[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&p->shard_id, ps);
                aaShardIdToStr(&eff.shard_id, os);
                serverLog(LL_WARNING,
                          "AA: Rejecting acked origin=%s for peer=%s (count=%zu cap=%zu)",
                          os, ps, p->acked_origin_count, eff_cap);
            }
            return 0;
        }
        if (p->acked_origin_count >= p->acked_origin_cap) {
            size_t ncap = (p->acked_origin_cap == 0)
                              ? 8
                              : ((p->acked_origin_cap > SIZE_MAX / 2) ? eff_cap : p->acked_origin_cap * 2);
            if (ncap > eff_cap) ncap = eff_cap;
            if (ncap < p->acked_origin_count + 1) ncap = p->acked_origin_count + 1;
            p->acked_origins = zrealloc(p->acked_origins, ncap * sizeof(aaPeerOriginAck));
            p->acked_origin_cap = ncap;
        }
        cur = &p->acked_origins[p->acked_origin_count++];
        *cur = eff;
        /* New unknown UUIDs or 0@0 placeholders must not spoof progress. */
        return (known_origin &&
                (eff.acked_offset > 0 || eff.acked_hlc > 0)) ? 1 : 0;
    }

    if (eff.deployment_id > 0 && cur->deployment_id == 0) cur->deployment_id = eff.deployment_id;

    if (is_self_origin) {
        if (eff.epoch < cur->epoch || eff.epoch < p->last_ack_epoch) return 0;
        if (eff.epoch > cur->epoch ||
            (is_new_lineage && eff.epoch == ack_epoch && eff.replid_tag == ack_tag) ||
            (cur->replid_tag == 0 && eff.replid_tag != 0)) {
            int progressed = known_origin &&
                             (eff.acked_offset > 0 || eff.acked_hlc > 0) &&
                             (eff.epoch > cur->epoch || (cur->replid_tag == 0 && eff.replid_tag != 0));
            cur->epoch = eff.epoch;
            cur->replid_tag = eff.replid_tag;
            cur->acked_offset = eff.acked_offset;
            cur->acked_hlc = eff.acked_hlc;
            cur->conflict = 0;
            return progressed ? 1 : 0;
        }
        if (eff.replid_tag == cur->replid_tag) {
            if (eff.acked_offset > cur->acked_offset) {
                cur->acked_offset = eff.acked_offset;
                cur->acked_hlc = eff.acked_hlc;
                return known_origin ? 1 : 0;
            } else if (eff.acked_offset == cur->acked_offset && eff.acked_hlc > cur->acked_hlc) {
                cur->acked_hlc = eff.acked_hlc;
                return known_origin ? 1 : 0;
            }
        }
        return 0;
    }

    /* Non-self relayed origin (Class R) rules 1..7. */
    if (eff.epoch < cur->epoch) return 0;
    if (eff.epoch > cur->epoch) {
        cur->epoch = eff.epoch;
        cur->replid_tag = eff.replid_tag;
        cur->acked_offset = eff.acked_offset;
        cur->acked_hlc = eff.acked_hlc;
        cur->conflict = 0;
        return (known_origin && (eff.acked_offset > 0 || eff.acked_hlc > 0)) ? 1 : 0;
    }
    if (cur->conflict) return 0;
    if (cur->replid_tag == 0 && eff.replid_tag != 0) {
        cur->epoch = eff.epoch;
        cur->replid_tag = eff.replid_tag;
        cur->acked_offset = eff.acked_offset;
        cur->acked_hlc = eff.acked_hlc;
        cur->conflict = 0;
        return (known_origin && (eff.acked_offset > 0 || eff.acked_hlc > 0)) ? 1 : 0;
    }
    if (eff.replid_tag == 0 && cur->replid_tag != 0) return 0;
    if (eff.replid_tag != cur->replid_tag) {
        cur->conflict = 1;
        cur->acked_hlc = 0;
        return 0;
    }
    if (eff.acked_offset < cur->acked_offset) return 0;
    if (eff.acked_offset > cur->acked_offset) {
        cur->acked_offset = eff.acked_offset;
        cur->acked_hlc = eff.acked_hlc;
        return known_origin ? 1 : 0;
    } else if (eff.acked_hlc > cur->acked_hlc) {
        cur->acked_hlc = eff.acked_hlc;
        return known_origin ? 1 : 0;
    }
    return 0;
}

static void aaClearPeerNonSelfAckedOrigins(aaKnownPeer *p) {
    if (!p || !p->acked_origins) return;
    size_t write_idx = 0;
    for (size_t i = 0; i < p->acked_origin_count; i++) {
        if (aaShardIdEq(&p->acked_origins[i].shard_id, &p->shard_id)) {
            if (write_idx != i) p->acked_origins[write_idx] = p->acked_origins[i];
            write_idx++;
        }
    }
    p->acked_origin_count = write_idx;
}

static int aaParsePeerAckVRepl(const char *v_repl_str,
                               uint32_t ack_ver,
                               aaPeerOriginAck *stack_ents,
                               size_t stack_cap,
                               aaPeerOriginAck **out_ents,
                               size_t *out_cnt) {
    *out_ents = stack_ents;
    *out_cnt = 0;
    if (!v_repl_str || v_repl_str[0] == '\0' || !strcmp(v_repl_str, "none")) {
        return C_OK;
    }
    size_t len = strlen(v_repl_str);
    size_t cap = stack_cap;
    aaPeerOriginAck *ents = stack_ents;
    size_t parsed = 0;
    size_t pos = 0;
    int ok = 1;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && v_repl_str[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || parsed >= AA_MAX_RDB_VECTOR_ENTRIES) { ok = 0; break; }
        if (parsed >= cap) {
            size_t ncap = cap * 2;
            aaPeerOriginAck *nents = zmalloc(ncap * sizeof(aaPeerOriginAck));
            memcpy(nents, ents, parsed * sizeof(aaPeerOriginAck));
            if (ents != stack_ents) zfree(ents);
            ents = nents;
            cap = ncap;
        }
        const char *tok = v_repl_str + start;
        if (ack_ver >= AA_ACK_VER_V2) {
            if (aaParseV2OriginEntry(tok, tok_len, &ents[parsed]) != C_OK) { ok = 0; break; }
        } else {
            const char *eq = memchr(tok, '=', tok_len);
            if (!eq || eq == tok) { ok = 0; break; }
            aaShardId suuid;
            if (aaShardIdFromStr(tok, (size_t)(eq - tok), &suuid) != C_OK) { ok = 0; break; }
            const char *rest = eq + 1;
            size_t rlen = tok_len - (size_t)(rest - tok);
            const char *at = memchr(rest, '@', rlen);
            uint64_t off = 0, hlc = 0;
            if (at) {
                if (!aaParseStrictU64NoLeadZero(rest, (size_t)(at - rest), &off) ||
                    !aaParseStrictU64NoLeadZero(at + 1, tok_len - (size_t)((at + 1) - tok), &hlc)) {
                    ok = 0;
                    break;
                }
            } else {
                if (!aaParseStrictU64NoLeadZero(rest, rlen, &off)) { ok = 0; break; }
                hlc = 0;
            }
            memset(&ents[parsed], 0, sizeof(ents[parsed]));
            ents[parsed].shard_id = suuid;
            ents[parsed].acked_offset = off;
            ents[parsed].acked_hlc = hlc;
        }
        parsed++;
        if (pos < len) {
            pos++;
            if (pos == len) { ok = 0; break; }
        }
    }
    if (!ok) {
        if (ents != stack_ents) zfree(ents);
        *out_ents = NULL;
        *out_cnt = 0;
        return C_ERR;
    }
    *out_ents = ents;
    *out_cnt = parsed;
    return C_OK;
}

uint64_t aaComputeOriginStableHorizon(const aaShardId *shard_uuid) {
    /* Include self aa_v_repl[shard_uuid] and verify offset and lineage completeness
     * across both direct active peers and transitive fwd observers so split-socket
     * races, equal-epoch forks, or overflow states fail closed. */
    if (!server.aa_known_peers || !shard_uuid || !aaShardIdIsValid(shard_uuid)) return 0;
    if (aaHasActiveForeignFwdOverflow()) return 0;
    int is_self = aaShardIdEq(shard_uuid, &server.aa_shard_id);
    int fsync_gated = aaIsFsyncGated();
    aaOriginOffset *local_v = aaFindVRepl(shard_uuid);
    uint64_t local_off = local_v ? (fsync_gated ? local_v->durable_offset : local_v->offset) : 0;
    uint64_t local_contig_hlc = local_v ? (fsync_gated ? local_v->last_contig_durable_hlc : local_v->last_contig_hlc) : 0;
    uint64_t self_safe_hlc = 0;
    uint64_t self_tag = 0, self_epoch = 0;
    if (is_self) {
        self_tag = aaReplidTag64(server.replid);
        self_epoch = aaCurrentEpoch();
        if (fsync_gated &&
            ((server.aa_outbound_hold_list && listLength(server.aa_outbound_hold_list) > 0) ||
             (local_v && local_v->durable_offset < local_v->offset))) {
            self_safe_hlc = local_v ? local_v->last_contig_durable_hlc : 0;
        } else {
            self_safe_hlc = server.aa_clock.last_hlc;
        }
        if (self_safe_hlc == 0 || self_tag == 0) return 0;
    }

    hashtable *merged_fwd = NULL;
    hashtable *merged_self = NULL;
    int local_ov = 0;
    aaBuildMergedAckState(&merged_fwd, NULL, &local_ov, shard_uuid, 0, 0);
    if (local_ov) {
        if (merged_fwd) hashtableRelease(merged_fwd);
        return 0;
    }
    int idle_zero_origin = (!is_self &&
                            (local_v == NULL ||
                             (local_v->offset == 0 && local_v->durable_offset == 0 &&
                              local_v->epoch == 0 && aaReplidTag64(local_v->origin_replid) == 0)));
    uint64_t idle_self_hlc = 0;
    if (!is_self && local_v != NULL && local_v->offset == 0 && local_v->durable_offset == 0 &&
        aaReplidTag64(local_v->origin_replid) != 0) {
        aaBuildMergedAckState(&merged_self, NULL, &local_ov, shard_uuid, 1, 0);
        if (!local_ov) {
            aaPeerOriginAck stmp;
            const aaPeerOriginAck *sa = aaLookupAuthoritativeSelfAck(shard_uuid, merged_self, &stmp);
            if (sa && !sa->conflict && sa->acked_offset == 0 && sa->acked_hlc > 0 &&
                sa->epoch == local_v->epoch &&
                sa->replid_tag == aaReplidTag64(local_v->origin_replid)) {
                idle_self_hlc = sa->acked_hlc;
            }
        }
    }
    if (local_ov) {
        if (merged_self) hashtableRelease(merged_self);
        if (merged_fwd) hashtableRelease(merged_fwd);
        return 0;
    }
    hashtable *obs_set = hashtableCreate(&aaObsDepHashType);
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!aaPeerIsActive(p)) continue;
        void *existing = NULL;
        if (!hashtableFind(obs_set, &p->shard_id, &existing)) {
            aaPeerObsDep *o = zcalloc(sizeof(*o));
            o->observer_id = p->shard_id;
            bool added = hashtableAdd(obs_set, o);
            serverAssert(added);
        }
    }
    if (merged_fwd) {
        hashtableIterator fit;
        hashtableInitIterator(&fit, merged_fwd, 0);
        void *fe;
        while (hashtableNext(&fit, &fe)) {
            const aaMergedFwdEntry *m = fe;
            if (aaShardIdEq(&m->key.observer_id, &server.aa_shard_id)) continue;
            aaKnownPeer *okp = aaFindKnownPeer(&m->key.observer_id);
            if (okp && (okp->reintegration_fenced || okp->retired)) continue;
            void *existing = NULL;
            if (!hashtableFind(obs_set, &m->key.observer_id, &existing)) {
                aaPeerObsDep *o = zcalloc(sizeof(*o));
                o->observer_id = m->key.observer_id;
                bool added = hashtableAdd(obs_set, o);
                serverAssert(added);
            }
        }
        hashtableCleanupIterator(&fit);
    }

    long long tau_eject = server.aa_peer_eject_timeout_ms;
    mstime_t now = mstime();
    uint64_t min_hlc = UINT64_MAX;
    int active_cnt = 0;
    hashtableIterator oit;
    hashtableInitIterator(&oit, obs_set, 0);
    void *oe;
    while (hashtableNext(&oit, &oe)) {
        const aaPeerObsDep *obs = oe;
        active_cnt++;
        aaKnownPeer *p = aaFindKnownPeer(&obs->observer_id);
        aaPeerOriginAck fwd_tmp;
        const aaPeerOriginAck *ack_p = NULL;
        uint64_t peer_safe = 0;
        int obs_fresh_direct = (aaPeerIsActive(p) && p->has_direct_ack &&
                                (tau_eject <= 0 || (now - p->last_ack_mstime) <= tau_eject));
        if (obs_fresh_direct) {
            ack_p = aaPeerLookupOriginAckEntry(p, shard_uuid);
        } else if (merged_fwd) {
            aaFwdPairKey probe = {.observer_id = obs->observer_id, .origin_id = *shard_uuid};
            void *found = NULL;
            if (hashtableFind(merged_fwd, &probe, &found)) {
                const aaMergedFwdEntry *m = found;
                memset(&fwd_tmp, 0, sizeof(fwd_tmp));
                fwd_tmp.shard_id = *shard_uuid;
                fwd_tmp.epoch = m->epoch;
                fwd_tmp.replid_tag = m->replid_tag;
                fwd_tmp.acked_offset = m->acked_offset;
                fwd_tmp.acked_hlc = m->acked_hlc;
                fwd_tmp.conflict = m->conflict;
                ack_p = &fwd_tmp;
            }
        }
        if (!ack_p && idle_self_hlc > 0 && obs_fresh_direct) {
            peer_safe = idle_self_hlc;
            if (peer_safe < min_hlc) min_hlc = peer_safe;
            continue;
        }
        if (!ack_p || ack_p->conflict || ack_p->acked_hlc == 0) {
            min_hlc = 0;
            break;
        }
        if (is_self) {
            if (ack_p->epoch != self_epoch || ack_p->replid_tag != self_tag) {
                min_hlc = 0;
                break;
            }
            if (ack_p->acked_offset > local_off) {
                min_hlc = 0;
                break;
            }
            peer_safe = (ack_p->acked_hlc < self_safe_hlc) ? ack_p->acked_hlc : self_safe_hlc;
        } else if (idle_zero_origin) {
            if (ack_p->acked_offset != 0) {
                min_hlc = 0;
                break;
            }
            aaKnownPeer *kp = aaFindKnownPeer(shard_uuid);
            if (kp && kp->last_ack_replid[0] != '\0' && !aaIsAllZeroHex40(kp->last_ack_replid)) {
                if (ack_p->epoch != kp->last_ack_epoch ||
                    ack_p->replid_tag != aaReplidTag64(kp->last_ack_replid)) {
                    min_hlc = 0;
                    break;
                }
            }
            peer_safe = ack_p->acked_hlc;
        } else {
            uint64_t ltag = aaReplidTag64(local_v->origin_replid);
            if (ltag == 0 || ack_p->epoch != local_v->epoch || ack_p->replid_tag != ltag) {
                min_hlc = 0;
                break;
            }
            if (local_off >= ack_p->acked_offset) {
                peer_safe = ack_p->acked_hlc;
            } else {
                peer_safe = local_contig_hlc;
            }
        }
        if (peer_safe == 0) {
            min_hlc = 0;
            break;
        }
        if (peer_safe < min_hlc) min_hlc = peer_safe;
    }
    hashtableCleanupIterator(&oit);
    hashtableRelease(obs_set);
    if (merged_self) hashtableRelease(merged_self);
    if (merged_fwd) hashtableRelease(merged_fwd);
    if (active_cnt == 0 || min_hlc == UINT64_MAX) return 0;
    return min_hlc;
}

uint64_t aaComputeDeploymentStableHorizon(uint16_t deployment_id) {
    if (deployment_id == 0 || !server.aa_known_peers) return 0;
    uint64_t min_hlc = UINT64_MAX;
    int found = 0;
    if (deployment_id == (uint16_t)server.aa_deployment_id && aaShardIdIsValid(&server.aa_shard_id)) {
        uint64_t oh = aaComputeOriginStableHorizon(&server.aa_shard_id);
        if (oh == 0) return 0;
        min_hlc = oh;
        found = 1;
    }
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!p->active_in_quorum || p->reintegration_fenced || p->retired) continue;
        if (p->deployment_id != deployment_id) continue;
        uint64_t oh = aaComputeOriginStableHorizon(&p->shard_id);
        if (oh == 0) return 0;
        if (oh < min_hlc) min_hlc = oh;
        found = 1;
    }
    if (server.aa_v_repl) {
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (v->deployment_id != deployment_id || aaShardIdEq(&v->shard_id, &server.aa_shard_id)) continue;
            aaKnownPeer *kp = aaFindKnownPeer(&v->shard_id);
            if (kp && (!kp->active_in_quorum || kp->reintegration_fenced || kp->retired)) continue;
            uint64_t oh = aaComputeOriginStableHorizon(&v->shard_id);
            if (oh == 0) return 0;
            if (oh < min_hlc) min_hlc = oh;
            found = 1;
        }
    }
    return (found && min_hlc != UINT64_MAX) ? min_hlc : 0;
}

uint64_t aaComputeGlobalCausalFloor(void) {
    if (!server.aa_known_peers || listLength(server.aa_known_peers) == 0) return 0;
    uint64_t floor_hlc = aaComputeOriginStableHorizon(&server.aa_shard_id);
    if (floor_hlc == 0) return 0;

    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!p->active_in_quorum || p->reintegration_fenced || p->retired) continue;
        uint64_t oh = aaComputeOriginStableHorizon(&p->shard_id);
        if (oh == 0) return 0;
        if (oh < floor_hlc) floor_hlc = oh;
    }
    if (server.aa_v_repl) {
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (!aaShardIdIsValid(&v->shard_id) || aaShardIdEq(&v->shard_id, &server.aa_shard_id)) continue;
            aaKnownPeer *kp = aaFindKnownPeer(&v->shard_id);
            if (kp && (!kp->active_in_quorum || kp->reintegration_fenced || kp->retired)) continue;
            uint64_t oh = aaComputeOriginStableHorizon(&v->shard_id);
            if (oh == 0) return 0;
            if (oh < floor_hlc) floor_hlc = oh;
        }
    }
    return floor_hlc;
}

uint64_t aaComputeStableHorizon(void) {
    return aaComputeGlobalCausalFloor();
}

static int aaPeerIsCaughtUpForProgress(const aaKnownPeer *p, int fsync_gated) {
    if (!p || !server.aa_v_repl) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        const aaOriginOffset *lv = ln->value;
        if (!aaShardIdIsValid(&lv->shard_id) || aaIsShardIdRetired(&lv->shard_id)) continue;
        uint64_t req_off = fsync_gated ? lv->durable_offset : lv->offset;
        uint64_t req_hlc = fsync_gated ? lv->last_contig_durable_hlc : lv->last_contig_hlc;
        if (req_off == 0 && req_hlc == 0) continue;
        const aaPeerOriginAck *ack = aaPeerLookupOriginAckEntry(p, &lv->shard_id);
        if (!ack || ack->conflict) return 0;
        uint64_t ltag = aaReplidTag64(lv->origin_replid);
        if (ltag != 0 && (ack->epoch != lv->epoch || ack->replid_tag != ltag)) return 0;
        if (ack->acked_offset < req_off || (ack->acked_offset == req_off && ack->acked_hlc < req_hlc)) {
            return 0;
        }
    }
    return 1;
}

static int aaFwdIsCaughtUpForProgress(const hashtable *fwd_acks, const aaShardId *obs_id, int fsync_gated) {
    if (!fwd_acks || !obs_id || !aaShardIdIsValid(obs_id) || !server.aa_v_repl) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        const aaOriginOffset *lv = ln->value;
        if (!aaShardIdIsValid(&lv->shard_id) || aaIsShardIdRetired(&lv->shard_id)) continue;
        uint64_t req_off = fsync_gated ? lv->durable_offset : lv->offset;
        uint64_t req_hlc = fsync_gated ? lv->last_contig_durable_hlc : lv->last_contig_hlc;
        if (req_off == 0 && req_hlc == 0) continue;
        aaFwdPairKey probe = {.observer_id = *obs_id, .origin_id = lv->shard_id};
        void *found = NULL;
        if (!hashtableFind((hashtable *)fwd_acks, &probe, &found)) return 0;
        const aaPeerFwdAck *f = found;
        if (f->conflict) return 0;
        uint64_t ltag = aaReplidTag64(lv->origin_replid);
        if (ltag != 0 && (f->epoch != lv->epoch || f->replid_tag != ltag)) return 0;
        if (f->acked_offset < req_off || (f->acked_offset == req_off && f->acked_hlc < req_hlc)) {
            return 0;
        }
    }
    return 1;
}

static long long aaAckIntervalMs(void) {
    long long ack_interval = 1000;
    if (server.aa_peer_eject_timeout_ms > 0 && server.aa_peer_eject_timeout_ms / 3 < ack_interval) {
        ack_interval = server.aa_peer_eject_timeout_ms / 3;
        if (ack_interval < 100) ack_interval = 100;
    }
    return ack_interval;
}

const char *aaPeerAckHealthState(const aaPeerLink *link, const aaKnownPeer *kp, mstime_t now) {
    long long ack_interval = aaAckIntervalMs();
    long long direct_thresh = 3 * ack_interval;
    long long fwd_thresh = 4 * ack_interval;
    if (kp && kp->last_direct_ack_recv_mstime > 0 && (now - kp->last_direct_ack_recv_mstime) < direct_thresh) {
        return "ok";
    }
    if (kp && kp->last_fwd_mstime > 0 && (now - kp->last_fwd_mstime) < fwd_thresh) {
        return "fwd";
    }
    if (link && link->state == AA_PEER_STATE_ONLINE) {
        if (link->last_online_mstime > 0 && (now - link->last_online_mstime) < direct_thresh) {
            return "pending";
        }
        return "missing";
    }
    return "pending";
}

static void aaClearPeerAckMissingForShard(const aaShardId *sid, uint16_t dep) {
    if (!server.aa_peer_links || !sid || !aaShardIdIsValid(sid)) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        if (!link->has_peer_uuid || !aaShardIdEq(&link->peer_shard_id, sid)) continue;
        if (link->peer_deployment_id == 0 && dep > 0) link->peer_deployment_id = dep;
        link->ack_missing_warned = 0;
        if (link->last_error && !strcmp(link->last_error, "peer-ack-missing")) {
            aaSetLinkError(link, aaFindKnownPeerForLink(link), NULL);
        }
    }
}

void aaRecordPeerAck(const aaShardId *shard_id,
                     uint16_t deployment_id,
                     uint64_t acked_hlc,
                     const char *v_repl_str,
                     const char *replid,
                     uint64_t epoch,
                     uint64_t sync_gen,
                     uint32_t ack_ver,
                     const char *fwd_str,
                     const char *obs_deps_str) {
    if (!shard_id || !aaShardIdIsValid(shard_id)) return;
    if (aaShardIdEq(shard_id, &server.aa_shard_id)) {
        serverLog(LL_WARNING, "AA: Ignoring aa-ack carrying self shard_id");
        return;
    }
    /* Never resurrect a GC'd retired shard_uuid as active_in_quorum=1 via delayed aa-ack. */
    aaKnownPeer *p = aaFindKnownPeer(shard_id);
    if (!p || p->retired) return;
    if (deployment_id > 0 && p->deployment_id != 0 && p->deployment_id != deployment_id) {
        serverLog(LL_WARNING, "AA: Ignoring aa-ack with mismatched deployment_id=%u (expected %u)",
                  deployment_id, p->deployment_id);
        return;
    }
    if (deployment_id > 0 && p->deployment_id == 0) p->deployment_id = deployment_id;
    int has_valid_replid = (replid && aaIsHex40(replid, strlen(replid)));
    uint64_t ack_tag = has_valid_replid ? aaReplidTag64(replid) : 0;
    int is_new_lineage = (epoch > p->last_ack_epoch) ||
                         (epoch == p->last_ack_epoch && has_valid_replid &&
                          p->last_ack_replid[0] != '\0' &&
                          !aaIsAllZeroHex40(p->last_ack_replid) &&
                          strcmp(replid, p->last_ack_replid) != 0);

    aaPeerOriginAck stack_ents[32];
    aaPeerOriginAck *ents = stack_ents;
    size_t ent_cnt = 0;
    if (v_repl_str && v_repl_str[0] != '\0') {
        if (aaParsePeerAckVRepl(v_repl_str, ack_ver, stack_ents, 32, &ents, &ent_cnt) != C_OK) {
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(shard_id, us);
            serverLog(LL_WARNING, "AA: Malformed v_repl_fsync in aa-ack from stream=%s; ignoring ack", us);
            return;
        }
    }
    hashtable *parsed_fwd = NULL;
    hashtable *parsed_deps = NULL;
    int fwd_is_overflow = 0;
    aaShardId fwd_ov_src = {0};
    uint8_t fwd_ov_hops = 0;
    if (fwd_str != NULL) {
        if (ack_ver != AA_ACK_VER_V2 ||
            aaParsePeerAckFwd(fwd_str, shard_id, &parsed_fwd,
                              &fwd_is_overflow, &fwd_ov_src, &fwd_ov_hops) != C_OK) {
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(shard_id, us);
            serverLog(LL_WARNING, "AA: Malformed fwd section in aa-ack from stream=%s; ignoring ack", us);
            if (ents && ents != stack_ents) zfree(ents);
            return;
        }
    }
    if (obs_deps_str != NULL) {
        if (ack_ver != AA_ACK_VER_V2 ||
            aaParsePeerAckObsDeps(obs_deps_str, shard_id, &parsed_deps) != C_OK) {
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(shard_id, us);
            serverLog(LL_WARNING, "AA: Malformed obs-deps section in aa-ack from stream=%s; ignoring ack", us);
            if (parsed_fwd) hashtableRelease(parsed_fwd);
            if (ents && ents != stack_ents) zfree(ents);
            return;
        }
    }

    int will_unfence = (p->reintegration_fenced && p->pending_sync_gen != 0 && sync_gen == p->pending_sync_gen);
    if (will_unfence) {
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
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&p->shard_id, us);
            serverLog(LL_WARNING, "AA: Failed to persist unfence for stream=%s; keeping fenced", us);
            if (parsed_fwd) hashtableRelease(parsed_fwd);
            if (parsed_deps) hashtableRelease(parsed_deps);
            if (ents && ents != stack_ents) zfree(ents);
            return;
        }
        /* Clear stale non-self acks (and any conflict flags/fwd maps) strictly after
         * unfence persistence succeeds, then apply the triggering ack entries. */
        aaClearPeerNonSelfAckedOrigins(p);
        if (p->fwd_acks) { hashtableRelease(p->fwd_acks); p->fwd_acks = NULL; }
        if (p->obs_deps) { hashtableRelease(p->obs_deps); p->obs_deps = NULL; }
        p->fwd_overflow = 0;
        p->fwd_overflow_hops = 0;
        memset(&p->fwd_overflow_src, 0, sizeof(p->fwd_overflow_src));
        p->last_progress_mstime = mstime();
        char us[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&p->shard_id, us);
        serverLog(LL_NOTICE, "AA: Unfenced peer stream=%s after matching sync-gen=%llu",
                  us, (unsigned long long)sync_gen);
    }

    int direct_progress = 0;
    for (size_t i = 0; i < ent_cnt; i++) {
        if (aaPeerUpdateOriginAck(p, &ents[i], aaShardIdEq(&ents[i].shard_id, &p->shard_id),
                                  is_new_lineage, epoch, ack_tag, ack_ver)) {
            direct_progress = 1;
        }
    }
    if (ents && ents != stack_ents) zfree(ents);

    /* Retain old_fwd across snapshot-replace to detect strict forward progress on fwd-only peers. */
    hashtable *old_fwd = p->fwd_acks;
    p->fwd_acks = NULL;
    if (p->obs_deps) { hashtableRelease(p->obs_deps); p->obs_deps = NULL; }
    if (fwd_is_overflow && !aaShardIdEq(&fwd_ov_src, &server.aa_shard_id)) {
        p->fwd_overflow = 1;
        p->fwd_overflow_src = fwd_ov_src;
        p->fwd_overflow_hops = fwd_ov_hops;
        if (parsed_fwd) hashtableRelease(parsed_fwd);
        if (parsed_deps) hashtableRelease(parsed_deps);
    } else {
        p->fwd_overflow = 0;
        p->fwd_overflow_hops = 0;
        memset(&p->fwd_overflow_src, 0, sizeof(p->fwd_overflow_src));
        p->fwd_acks = parsed_fwd;
        p->obs_deps = parsed_deps;
    }

    mstime_t now = mstime();
    int fsync_gated = aaIsFsyncGated();
    if (p->fwd_acks) {
        hashtableIterator fit;
        hashtableInitIterator(&fit, p->fwd_acks, 0);
        void *fe;
        while (hashtableNext(&fit, &fe)) {
            const aaPeerFwdAck *f = fe;
            aaKnownPeer *op = aaFindKnownPeer(&f->key.observer_id);
            if (op && !op->retired) {
                if (now > op->last_fwd_mstime) op->last_fwd_mstime = now;
                int fwd_prog = 0;
                aaOriginOffset *fwd_v = aaFindVRepl(&f->key.origin_id);
                if (old_fwd && !f->conflict && (f->acked_offset > 0 || f->acked_hlc > 0) &&
                    (aaFindOriginBacklog(&f->key.origin_id) != NULL ||
                     (fwd_v && (fwd_v->offset > 0 || fwd_v->last_contig_hlc > 0)))) {
                    void *old_entry = NULL;
                    if (hashtableFind(old_fwd, &f->key, &old_entry)) {
                        const aaPeerFwdAck *old_m = old_entry;
                        if (!old_m->conflict &&
                            (f->epoch > old_m->epoch ||
                             (f->epoch == old_m->epoch && old_m->replid_tag == 0 && f->replid_tag != 0) ||
                             (f->epoch == old_m->epoch && f->replid_tag == old_m->replid_tag &&
                              (f->acked_offset > old_m->acked_offset ||
                               (f->acked_offset == old_m->acked_offset && f->acked_hlc > old_m->acked_hlc))))) {
                            fwd_prog = 1;
                        }
                    }
                }
                if (fwd_prog || aaFwdIsCaughtUpForProgress(p->fwd_acks, &op->shard_id, fsync_gated)) {
                    if (now > op->last_progress_mstime) op->last_progress_mstime = now;
                }
                aaClearPeerAckMissingForShard(&op->shard_id, op->deployment_id);
            }
        }
        hashtableCleanupIterator(&fit);
    }
    if (old_fwd) hashtableRelease(old_fwd);

    p->has_direct_ack = 1;
    p->last_direct_ack_recv_mstime = now;
    if (acked_hlc > p->last_acked_hlc) p->last_acked_hlc = acked_hlc;
    if (has_valid_replid && epoch >= p->last_ack_epoch) aaCopyReplid(p->last_ack_replid, replid);
    if (epoch > p->last_ack_epoch) p->last_ack_epoch = epoch;
    p->last_ack_mstime = now;
    if (direct_progress || aaPeerIsCaughtUpForProgress(p, fsync_gated)) {
        p->last_progress_mstime = now;
    }
    if (!p->reintegration_fenced && !p->retired) {
        p->active_in_quorum = 1;
    }
    aaClearPeerAckMissingForShard(&p->shard_id, p->deployment_id);
}

static const aaPeerOriginAck *aaLookupAuthoritativeSelfAck(const aaShardId *origin_id,
                                                           const hashtable *merged_fwd,
                                                           aaPeerOriginAck *tmp_out) {
    aaKnownPeer *kp = aaFindKnownPeer(origin_id);
    if (aaPeerIsActive(kp) && kp->has_direct_ack) {
        return aaPeerLookupOriginAckEntry(kp, origin_id);
    }
    if (merged_fwd && !aaHasActiveForeignFwdOverflow()) {
        aaFwdPairKey probe = {.observer_id = *origin_id, .origin_id = *origin_id};
        void *found = NULL;
        if (hashtableFind((hashtable *)merged_fwd, &probe, &found)) {
            const aaMergedFwdEntry *m = found;
            memset(tmp_out, 0, sizeof(*tmp_out));
            tmp_out->shard_id = *origin_id;
            tmp_out->epoch = m->epoch;
            tmp_out->replid_tag = m->replid_tag;
            tmp_out->acked_offset = m->acked_offset;
            tmp_out->acked_hlc = m->acked_hlc;
            tmp_out->conflict = m->conflict;
            return tmp_out;
        }
    }
    return NULL;
}

static sds aaFormatVReplAckString(int fsync_gated, const hashtable *merged_fwd) {
    static mstime_t last_zero_tag_warn = 0;
    mstime_t now = mstime();
    sds out = sdsempty();
    int first = 1;
    aaOriginOffset *self_v = aaFindVRepl(&server.aa_shard_id);
    uint64_t self_off = self_v ? (fsync_gated ? self_v->durable_offset : self_v->offset) : 0;
    uint64_t self_tag = aaReplidTag64(server.replid);
    uint64_t self_hlc;
    if (fsync_gated &&
        ((server.aa_outbound_hold_list && listLength(server.aa_outbound_hold_list) > 0) ||
         (self_v && self_v->offset > self_v->durable_offset))) {
        self_hlc = self_v ? self_v->last_contig_durable_hlc : 0;
    } else {
        int stalled = 0;
        self_hlc = hlcTickLocal(&server.aa_clock, now, server.aa_max_hlc_borrow_ms, &stalled);
        if (stalled) self_hlc = server.aa_clock.last_hlc;
    }
    /* Always emit self shard_id (unless offset>0 has zero replid_tag) so an idle shard stays live. */
    if (self_off > 0 && self_tag == 0) {
        if (now - last_zero_tag_warn >= 5000) {
            last_zero_tag_warn = now;
            serverLog(LL_WARNING, "AA: Omitting self origin from aa-ack v2 due to zero replid_tag at offset=%llu",
                      (unsigned long long)self_off);
        }
    } else {
        char self_ustr[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&server.aa_shard_id, self_ustr);
        out = sdscatprintf(out, "%s:%llu:%016llx=%llu@%llu",
                           self_ustr,
                           (unsigned long long)aaCurrentEpoch(),
                           (unsigned long long)self_tag,
                           (unsigned long long)self_off,
                           (unsigned long long)self_hlc);
        first = 0;
    }
    if (server.aa_v_repl) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (!aaShardIdIsValid(&v->shard_id) || aaShardIdEq(&v->shard_id, &server.aa_shard_id)) continue;
            aaKnownPeer *kp = aaFindKnownPeer(&v->shard_id);
            if (kp && kp->retired) continue;
            uint64_t vtag = aaReplidTag64(v->origin_replid);
            if (v->offset > 0 && vtag == 0) {
                if (now - last_zero_tag_warn >= 5000) {
                    last_zero_tag_warn = now;
                    char vustr[AA_SHARD_ID_STR_MAX + 1];
                    aaShardIdToStr(&v->shard_id, vustr);
                    serverLog(LL_WARNING,
                              "AA: Omitting origin=%s from aa-ack v2 due to zero replid_tag at offset=%llu",
                              vustr, (unsigned long long)v->offset);
                }
                continue;
            }
            uint64_t local_off = fsync_gated ? v->durable_offset : v->offset;
            uint64_t local_hlc = fsync_gated ? v->last_contig_durable_hlc : v->last_contig_hlc;
            uint64_t emit_off = local_off;
            uint64_t emit_hlc = local_hlc;
            aaPeerOriginAck fwd_tmp;
            const aaPeerOriginAck *self_ack = aaLookupAuthoritativeSelfAck(&v->shard_id, merged_fwd, &fwd_tmp);
            if (self_ack && !self_ack->conflict &&
                self_ack->epoch == v->epoch &&
                self_ack->replid_tag == vtag &&
                local_off >= self_ack->acked_offset &&
                self_ack->acked_hlc > local_hlc) {
                emit_off = self_ack->acked_offset;
                emit_hlc = self_ack->acked_hlc;
            }
            char vustr[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&v->shard_id, vustr);
            out = sdscatprintf(out, "%s%s:%llu:%016llx=%llu@%llu",
                               first ? "" : ",",
                               vustr,
                               (unsigned long long)v->epoch,
                               (unsigned long long)vtag,
                               (unsigned long long)emit_off,
                               (unsigned long long)emit_hlc);
            first = 0;
        }
    }
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *kp = ln->value;
            if (!kp->active_in_quorum || kp->reintegration_fenced || kp->retired ||
                !aaShardIdIsValid(&kp->shard_id) || aaShardIdEq(&kp->shard_id, &server.aa_shard_id)) {
                continue;
            }
            if (aaFindVRepl(&kp->shard_id) != NULL) continue;
            uint64_t ktag = aaReplidTag64(kp->last_ack_replid);
            aaPeerOriginAck fwd_tmp;
            const aaPeerOriginAck *self_ack = aaLookupAuthoritativeSelfAck(&kp->shard_id, merged_fwd, &fwd_tmp);
            uint64_t emit_hlc = 0;
            if (self_ack && !self_ack->conflict &&
                self_ack->acked_offset == 0 && self_ack->acked_hlc > 0 &&
                self_ack->epoch == kp->last_ack_epoch &&
                self_ack->replid_tag == ktag) {
                emit_hlc = self_ack->acked_hlc;
            }
            char kustr[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&kp->shard_id, kustr);
            out = sdscatprintf(out, "%s%s:%llu:%016llx=0@%llu",
                               first ? "" : ",",
                               kustr,
                               (unsigned long long)kp->last_ack_epoch,
                               (unsigned long long)ktag,
                               (unsigned long long)emit_hlc);
            first = 0;
        }
    }
    if (first) out = sdscatlen(out, "none", 4);
    return out;
}

static sds aaFormatFwdForRecipient(const hashtable *merged_fwd, const aaShardId *recipient) {
    if (!merged_fwd || hashtableSize((hashtable *)merged_fwd) == 0) return NULL;
    sds out = sdsempty();
    int first = 1;
    hashtableIterator it;
    hashtableInitIterator(&it, (hashtable *)merged_fwd, 0);
    void *fe;
    while (hashtableNext(&it, &fe)) {
        const aaMergedFwdEntry *m = fe;
        if (aaShardIdEq(&m->key.observer_id, &server.aa_shard_id)) continue;
        if (recipient && aaShardIdEq(&m->key.observer_id, recipient)) continue;
        if (recipient && m->via_peer.kind != AA_SHARD_ID_KIND_NONE &&
            aaShardIdEq(&m->via_peer, recipient)) continue;
        char obs_s[AA_SHARD_ID_STR_MAX + 1];
        char orig_s[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&m->key.observer_id, obs_s);
        aaShardIdToStr(&m->key.origin_id, orig_s);
        out = sdscatprintf(out, "%s%s|%s:%llu:%016llx=%llu@%llu|%u",
                           first ? "" : ",",
                           obs_s, orig_s,
                           (unsigned long long)m->epoch,
                           (unsigned long long)m->replid_tag,
                           (unsigned long long)m->acked_offset,
                           (unsigned long long)(m->conflict ? 0 : m->acked_hlc),
                           (unsigned)m->hops);
        first = 0;
    }
    hashtableCleanupIterator(&it);
    if (first) {
        sdsfree(out);
        return NULL;
    }
    return out;
}

static sds aaFormatObsDepsForRecipient(const hashtable *merged_deps, const aaShardId *recipient) {
    if (!merged_deps || hashtableSize((hashtable *)merged_deps) == 0) return NULL;
    sds out = sdsempty();
    int first = 1;
    hashtableIterator it;
    hashtableInitIterator(&it, (hashtable *)merged_deps, 0);
    void *de;
    while (hashtableNext(&it, &de)) {
        const aaMergedObsDep *d = de;
        if (d->deployment_id == 0) continue;
        if (aaShardIdEq(&d->observer_id, &server.aa_shard_id)) continue;
        if (recipient && aaShardIdEq(&d->observer_id, recipient)) continue;
        if (recipient && d->via_peer.kind != AA_SHARD_ID_KIND_NONE &&
            aaShardIdEq(&d->via_peer, recipient)) continue;
        char obs_s[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&d->observer_id, obs_s);
        out = sdscatprintf(out, "%s%s=%u",
                           first ? "" : ",",
                           obs_s, (unsigned)d->deployment_id);
        first = 0;
    }
    hashtableCleanupIterator(&it);
    if (first) {
        sdsfree(out);
        return NULL;
    }
    return out;
}

static void aaSendPeriodicAcks(void) {
    if (!server.aa_enabled || aaIsHardFenced() || !server.aa_peer_links) return;
    mstime_t now = mstime();
    long long ack_interval = 1000;
    if (server.aa_peer_eject_timeout_ms > 0 && server.aa_peer_eject_timeout_ms / 3 < ack_interval) {
        ack_interval = server.aa_peer_eject_timeout_ms / 3;
        if (ack_interval < 100) ack_interval = 100;
    }
    hashtable *merged_fwd = NULL;
    hashtable *merged_deps = NULL;
    int built = 0;
    int local_ov = 0;

    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        if (link->retired || link->state != AA_PEER_STATE_ONLINE || !link->icr_client ||
            link->icr_client->flag.close_asap || !link->icr_client->conn) continue;
        if (now - link->last_ack_sent < ack_interval) continue;

        if (!built) {
            aaBuildMergedAckState(&merged_fwd, &merged_deps, &local_ov, NULL, 1, 1);
            server.aa_fwd_local_overflow = local_ov;
            built = 1;
        }

        int fsync_gated = aaIsFsyncGated();
        uint64_t ack_hlc = fsync_gated ? server.aa_durable_hlc_watermark : server.aa_applied_hlc_watermark;
        sds v_str = aaFormatVReplAckString(fsync_gated, merged_fwd);
        char u_buf[AA_SHARD_ID_STR_MAX + 1], a_buf[32], e_buf[32], sg_buf[32], r_buf[AA_REPLID_SIZE + 1];
        aaShardIdToStr(&server.aa_shard_id, u_buf);
        int ulen = (int)strlen(u_buf);
        int alen = snprintf(a_buf, sizeof(a_buf), "%llu", (unsigned long long)ack_hlc);
        int elen = snprintf(e_buf, sizeof(e_buf), "%llu", (unsigned long long)aaCurrentEpoch());
        aaCopyReplid(r_buf, server.replid);

        sds fwd_str = NULL;
        sds deps_str = NULL;
        const aaShardId *recip = link->has_peer_uuid ? &link->peer_shard_id : NULL;
        if (server.aa_fwd_local_overflow) {
            fwd_str = sdscatprintf(sdsempty(), "overflow:%s|1", u_buf);
        } else {
            int relay_ov = 0;
            aaShardId relay_ov_src = {0};
            uint8_t relay_ov_hops = 0;
            if (server.aa_known_peers) {
                listIter oli;
                listNode *oln;
                listRewind(server.aa_known_peers, &oli);
                while ((oln = listNext(&oli)) != NULL) {
                    aaKnownPeer *p = oln->value;
                    if (!aaPeerIsActive(p)) continue;
                    if (recip && aaShardIdEq(&p->shard_id, recip)) continue;
                    if (!p->fwd_overflow) continue;
                    if (aaShardIdEq(&p->fwd_overflow_src, &server.aa_shard_id)) continue;
                    if (recip && aaShardIdEq(&p->fwd_overflow_src, recip)) continue;
                    if (p->fwd_overflow_hops == 0 || p->fwd_overflow_hops >= AA_MAX_ACK_HOPS) continue;
                    if (!relay_ov ||
                        p->fwd_overflow_hops < relay_ov_hops ||
                        (p->fwd_overflow_hops == relay_ov_hops &&
                         aaShardIdCmp(&p->fwd_overflow_src, &relay_ov_src) < 0)) {
                        relay_ov = 1;
                        relay_ov_src = p->fwd_overflow_src;
                        relay_ov_hops = p->fwd_overflow_hops;
                    }
                }
            }
            if (relay_ov) {
                char os[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&relay_ov_src, os);
                fwd_str = sdscatprintf(sdsempty(), "overflow:%s|%u", os, (unsigned)(relay_ov_hops + 1U));
            } else {
                fwd_str = aaFormatFwdForRecipient(merged_fwd, recip);
                deps_str = aaFormatObsDepsForRecipient(merged_deps, recip);
            }
        }

        int argc = 11;
        int has_sg = (link->awaiting_sync_gen > 0);
        if (has_sg) argc += 2;
        if (fwd_str) argc += 2;
        if (deps_str) argc += 2;

        sds msg = sdscatprintf(sdsempty(),
                               "*%d\r\n$8\r\nREPLCONF\r\n$6\r\naa-ack\r\n"
                               "$%d\r\n%s\r\n$%d\r\n%s\r\n$%zu\r\n%s\r\n"
                               "$6\r\nreplid\r\n$%d\r\n%s\r\n$5\r\nepoch\r\n$%d\r\n%s\r\n",
                               argc, ulen, u_buf, alen, a_buf, sdslen(v_str), v_str,
                               AA_REPLID_SIZE, r_buf, elen, e_buf);
        if (has_sg) {
            int slen = snprintf(sg_buf, sizeof(sg_buf), "%llu", (unsigned long long)link->awaiting_sync_gen);
            msg = sdscatprintf(msg, "$8\r\nsync-gen\r\n$%d\r\n%s\r\n", slen, sg_buf);
        }
        msg = sdscatlen(msg, "$7\r\nack-ver\r\n$1\r\n2\r\n", sizeof("$7\r\nack-ver\r\n$1\r\n2\r\n") - 1);
        if (fwd_str) {
            msg = sdscatprintf(msg, "$3\r\nfwd\r\n$%zu\r\n%s\r\n", sdslen(fwd_str), fwd_str);
        }
        if (deps_str) {
            msg = sdscatprintf(msg, "$8\r\nobs-deps\r\n$%zu\r\n%s\r\n", sdslen(deps_str), deps_str);
        }

        if (link->icr_client && !link->icr_client->flag.close_asap &&
            !link->icr_client->flag.close_after_reply && link->icr_client->conn) {
            aaWritePeerProto(link->icr_client, msg, sdslen(msg));
            link->ctrl_bytes_sent_total += (uint64_t)sdslen(msg);
        }
        link->last_ack_sent = now;
        sdsfree(msg);
        sdsfree(v_str);
        if (fwd_str) sdsfree(fwd_str);
        if (deps_str) sdsfree(deps_str);
    }
    if (merged_fwd) hashtableRelease(merged_fwd);
    if (merged_deps) hashtableRelease(merged_deps);
}

static void aaCheckSelfFenceQuorumLoss(mstime_t now) {
    long long silence_thresh = (server.aa_peer_eject_timeout_ms > 0)
                                   ? (server.aa_peer_eject_timeout_ms / 2)
                                   : 0;
    if (!server.aa_self_fence_on_quorum_loss || !server.aa_known_peers || silence_thresh <= 0) {
        server.aa_quorum_loss_since_mstime = 0;
        server.aa_quorum_heal_since_mstime = 0;
        if (server.aa_self_fenced_quorum_loss) {
            server.aa_self_fenced_quorum_loss = 0;
            aaSetPullPauseReason(AA_PULL_PAUSE_FENCED, 0);
        }
        return;
    }
    int total = 1; /* include self */
    int reachable = 1;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        /* Exclude retired and never-connected peers from quorum total while keeping
         * reintegration_fenced peers inside total (fail-closed). */
        if (p->retired || (!p->active_in_quorum && !p->reintegration_fenced)) continue;
        total++;
        long long last_seen = p->last_quorum_probe_mstime;
        if (!p->reintegration_fenced) {
            long long eff = aaPeerEffLastSeen(p);
            if (eff > last_seen) last_seen = eff;
        } else if (p->last_direct_ack_recv_mstime > last_seen) {
            last_seen = p->last_direct_ack_recv_mstime;
        }
        if (last_seen > 0 && (now - last_seen) <= silence_thresh) {
            reachable++;
        }
    }
    if (total <= 1 || reachable * 2 > total) {
        server.aa_quorum_loss_since_mstime = 0;
        if (server.aa_self_fenced_quorum_loss) {
            if (server.aa_quorum_heal_since_mstime == 0) {
                server.aa_quorum_heal_since_mstime = now;
            } else if ((now - server.aa_quorum_heal_since_mstime) >= AA_QUORUM_HEAL_STABLE_MS) {
                server.aa_self_fenced_quorum_loss = 0;
                server.aa_quorum_heal_since_mstime = 0;
                aaSetPullPauseReason(AA_PULL_PAUSE_FENCED, 0);
                serverLog(LL_NOTICE, "AA: Cleared quorum-loss self-fence after %d ms stable majority (reachable=%d/%d)",
                          AA_QUORUM_HEAL_STABLE_MS, reachable, total);
            }
        } else {
            server.aa_quorum_heal_since_mstime = 0;
        }
        return;
    }
    server.aa_quorum_heal_since_mstime = 0;
    if (server.aa_quorum_loss_since_mstime == 0) {
        server.aa_quorum_loss_since_mstime = now;
    } else if ((now - server.aa_quorum_loss_since_mstime) > silence_thresh) {
        if (!server.aa_self_fenced_quorum_loss) {
            server.aa_self_fenced_quorum_loss = 1;
            aaSetPullPauseReason(AA_PULL_PAUSE_FENCED, 1);
            serverLog(LL_WARNING, "AA: Self-fenced due to quorum loss (reachable=%d/%d)", reachable, total);
        }
    }
}

typedef struct aaDeploymentFloorEntry {
    uint16_t deployment_id;
    uint64_t floor_hlc;
} aaDeploymentFloorEntry;

typedef struct aaGcHorizonCache {
    uint64_t global_floor_hlc;
    int is_canonical;
    aaDeploymentFloorEntry *deployments;
    size_t deployment_count;
} aaGcHorizonCache;

static int aaComputeIsCanonicalFolder(void) {
    if (aaHasActiveForeignFwdOverflow()) return 0;
    uint16_t best_reg = (uint16_t)server.aa_deployment_id;
    aaShardId best_uuid = server.aa_shard_id;
    if (!server.aa_known_peers) return 1;

    hashtable *merged_deps = NULL;
    int local_ov = 0;
    hashtable *obs_set = hashtableCreate(&aaObsDepHashType);
    aaBuildMergedAckState(NULL, &merged_deps, &local_ov, NULL, 0, 0);
    if (local_ov) {
        hashtableRelease(obs_set);
        if (merged_deps) hashtableRelease(merged_deps);
        return 0;
    }

    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *kp = ln->value;
        if (!aaPeerIsActive(kp)) continue;
        void *existing = NULL;
        if (!hashtableFind(obs_set, &kp->shard_id, &existing)) {
            aaPeerObsDep *o = zcalloc(sizeof(*o));
            o->observer_id = kp->shard_id;
            bool added = hashtableAdd(obs_set, o);
            serverAssert(added);
        }
        if (kp->fwd_acks) {
            hashtableIterator fit;
            hashtableInitIterator(&fit, kp->fwd_acks, 0);
            void *fe;
            while (hashtableNext(&fit, &fe)) {
                const aaPeerFwdAck *f = fe;
                if (aaShardIdEq(&f->key.observer_id, &server.aa_shard_id)) continue;
                aaKnownPeer *okp = aaFindKnownPeer(&f->key.observer_id);
                if (okp && (okp->reintegration_fenced || okp->retired)) continue;
                void *fex = NULL;
                if (!hashtableFind(obs_set, &f->key.observer_id, &fex)) {
                    aaPeerObsDep *o = zcalloc(sizeof(*o));
                    o->observer_id = f->key.observer_id;
                    bool added = hashtableAdd(obs_set, o);
                    serverAssert(added);
                }
            }
            hashtableCleanupIterator(&fit);
        }
    }

    int fail_closed = 0;
    hashtableIterator oit;
    hashtableInitIterator(&oit, obs_set, 0);
    void *oe;
    while (hashtableNext(&oit, &oe)) {
        const aaPeerObsDep *obs = oe;
        uint16_t dep = 0;
        aaKnownPeer *kp = aaFindKnownPeer(&obs->observer_id);
        if (kp && kp->deployment_id > 0) {
            dep = kp->deployment_id;
        } else {
            void *df = NULL;
            if (merged_deps && hashtableFind(merged_deps, &obs->observer_id, &df)) {
                dep = ((const aaMergedObsDep *)df)->deployment_id;
            } else {
                aaOriginOffset *v = aaFindVRepl(&obs->observer_id);
                if (v) dep = v->deployment_id;
            }
        }
        if (dep == 0) {
            fail_closed = 1;
            break;
        }
        if (dep < best_reg || (dep == best_reg && aaShardIdCmp(&obs->observer_id, &best_uuid) < 0)) {
            best_reg = dep;
            best_uuid = obs->observer_id;
        }
    }
    hashtableCleanupIterator(&oit);
    hashtableRelease(obs_set);
    if (merged_deps) hashtableRelease(merged_deps);
    if (fail_closed) return 0;
    return aaShardIdEq(&best_uuid, &server.aa_shard_id);
}

static uint64_t aaGcHorizonQueryGlobalFloor(const void *ctx) {
    if (!ctx) return 0;
    const aaGcHorizonCache *cache = ctx;
    return cache->global_floor_hlc;
}

static uint64_t aaGcHorizonQueryDeployment(const void *ctx, uint16_t deployment_id) {
    if (!ctx || deployment_id == 0) return 0;
    const aaGcHorizonCache *cache = ctx;
    if (cache->global_floor_hlc == 0) return 0;
    for (size_t i = 0; i < cache->deployment_count; i++) {
        if (cache->deployments[i].deployment_id == deployment_id) {
            uint64_t oh = cache->deployments[i].floor_hlc;
            if (oh == 0) return 0;
            return (oh < cache->global_floor_hlc) ? oh : cache->global_floor_hlc;
        }
    }
    /* Deployment not represented by any active local/known stream: fall back to global floor. */
    return cache->global_floor_hlc;
}

static uint64_t aaGcHorizonQueryWriterRetired(const void *ctx,
                                              uint16_t deployment_id,
                                              uint64_t writer_epoch,
                                              uint64_t replid_tag) {
    if (!ctx || deployment_id == 0 || replid_tag == 0) return 0;
    const aaGcHorizonCache *cache = ctx;
    if (cache->global_floor_hlc == 0) return 0;
    aaRetiredWriter *rw = aaFindRetiredWriter(deployment_id, writer_epoch, replid_tag);
    if (!rw || rw->retired_hlc == 0) return 0;
    return (cache->global_floor_hlc > rw->retired_hlc) ? rw->retired_hlc : 0;
}

static int aaGcHorizonAllocFoldHlc(const void *ctx, uint64_t *out_fold_hlc) {
    UNUSED(ctx);
    if (!out_fold_hlc || aaHlcBorrowExhausted()) return C_ERR;
    int stalled = 0;
    uint64_t hlc = aaNextLocalHlc(&stalled);
    if (stalled || hlc == 0) return C_ERR;
    *out_fold_hlc = hlc;
    return C_OK;
}

static int aaGcHorizonEmitArchiveDelta(const void *ctx,
                                       int dbid,
                                       const char *key,
                                       size_t key_len,
                                       uint8_t crdt_type_id,
                                       const char *delta,
                                       size_t delta_len,
                                       uint64_t fold_hlc) {
    UNUSED(ctx);
    if (!key || !delta || delta_len == 0 || fold_hlc == 0 || dbid < 0 || dbid >= server.dbnum) {
        return C_ERR;
    }
    robj *key_obj = createStringObject(key, key_len);
    robj *delta_obj = createStringObject(delta, delta_len);
    robj *sub[2] = {key_obj, delta_obj};
    uint16_t flags = AA_FRAME_SET_CRDT_TYPE(0, crdt_type_id);
    int rc = aaEmitFrame(AA_OP_CRDT_DELTA, (uint16_t)dbid, flags, fold_hlc,
                         (uint16_t)server.aa_deployment_id, &server.aa_shard_id,
                         0, 0, 0, sub, 2);
    decrRefCount(key_obj);
    decrRefCount(delta_obj);
    if (rc == C_OK) server.aa_crdt_archived_slots_total++;
    return rc;
}

static void aaGcHorizonMarkFoldIncomplete(void) {
    /* Legacy server-wide incomplete latch for v1 modules or HLC borrow exhaustion. */
    aa_crdt_sweep_fold_incomplete = 1;
}

static void aaGcHorizonMarkWriterFoldIncomplete(const void *ctx,
                                                uint16_t deployment_id,
                                                uint64_t writer_epoch,
                                                uint64_t replid_tag) {
    UNUSED(ctx);
    aaRetiredWriter *rw = aaFindRetiredWriter(deployment_id, writer_epoch, replid_tag);
    if (!rw) return;
    rw->fold_incomplete_gen = server.aa_crdt_gc_sweep_gen + 1;
    rw->sweep_gen = 0;
}

static int aaGcHorizonIsCanonicalFolder(const void *ctx) {
    if (!ctx) return 0;
    const aaGcHorizonCache *cache = ctx;
    return cache->is_canonical;
}

static int aaGcHorizonIsCanonicalForWriter(const void *ctx,
                                           uint16_t deployment_id,
                                           uint64_t writer_epoch,
                                           uint64_t replid_tag) {
    const aaGcHorizonCache *cache = ctx;
    if (cache && cache->is_canonical) return 1;
    aaRetiredWriter *rw = aaFindRetiredWriter(deployment_id, writer_epoch, replid_tag);
    return (rw && rw->self_owned) ? 1 : 0;
}

static void aaAddDeploymentToCache(aaGcHorizonCache *cache, size_t *cap, uint16_t deployment_id) {
    if (deployment_id == 0) return;
    for (size_t i = 0; i < cache->deployment_count; i++) {
        if (cache->deployments[i].deployment_id == deployment_id) return;
    }
    if (cache->deployment_count >= *cap) {
        size_t ncap = (*cap == 0) ? 16 : (*cap * 2);
        cache->deployments = zrealloc(cache->deployments, ncap * sizeof(*cache->deployments));
        *cap = ncap;
    }
    cache->deployments[cache->deployment_count].deployment_id = deployment_id;
    cache->deployments[cache->deployment_count].floor_hlc = aaComputeDeploymentStableHorizon(deployment_id);
    cache->deployment_count++;
}

static void aaInitGcHorizonCache(aaGcHorizon *out, aaGcHorizonCache *cache) {
    memset(cache, 0, sizeof(*cache));
    cache->global_floor_hlc = aaComputeGlobalCausalFloor();
    cache->is_canonical = aaComputeIsCanonicalFolder();
    size_t cap = 0;
    if (cache->global_floor_hlc > 0) {
        aaAddDeploymentToCache(cache, &cap, (uint16_t)server.aa_deployment_id);
        if (server.aa_known_peers) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_known_peers, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaKnownPeer *kp = ln->value;
                if (!kp->active_in_quorum || kp->reintegration_fenced || kp->retired) continue;
                aaAddDeploymentToCache(cache, &cap, kp->deployment_id);
            }
        }
        if (server.aa_v_repl) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_v_repl, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaOriginOffset *v = ln->value;
                aaKnownPeer *kp = aaFindKnownPeer(&v->shard_id);
                if (kp && (!kp->active_in_quorum || kp->reintegration_fenced || kp->retired)) continue;
                aaAddDeploymentToCache(cache, &cap, v->deployment_id);
            }
        }
    }
    out->version = 2;
    out->global_floor_hlc = cache->global_floor_hlc;
    out->query_deployment = aaGcHorizonQueryDeployment;
    out->query_global_floor = aaGcHorizonQueryGlobalFloor;
    out->query_writer_retired = aaGcHorizonQueryWriterRetired;
    out->alloc_fold_hlc = aaGcHorizonAllocFoldHlc;
    out->emit_archive_delta = aaGcHorizonEmitArchiveDelta;
    out->is_canonical_folder = aaGcHorizonIsCanonicalFolder;
    out->is_canonical_for_writer = aaGcHorizonIsCanonicalForWriter;
    out->is_canonical = cache->is_canonical;
    out->mark_fold_incomplete = aaGcHorizonMarkFoldIncomplete;
    out->ctx = cache;
    out->mark_writer_fold_incomplete = aaGcHorizonMarkWriterFoldIncomplete;
}

static void aaFreeGcHorizonCache(aaGcHorizonCache *cache) {
    if (cache && cache->deployments) {
        zfree(cache->deployments);
        cache->deployments = NULL;
    }
}

void aaBuildGcHorizon(aaGcHorizon *out) {
    if (!out) return;
    /* Lightweight non-cached fallback (standalone callers must not retain ctx). */
    memset(out, 0, sizeof(*out));
    out->version = 2;
    out->global_floor_hlc = aaComputeGlobalCausalFloor();
    out->query_deployment = NULL;
    out->query_global_floor = NULL;
    out->query_writer_retired = NULL;
    out->alloc_fold_hlc = aaGcHorizonAllocFoldHlc;
    out->emit_archive_delta = aaGcHorizonEmitArchiveDelta;
    out->is_canonical_folder = NULL;
    out->is_canonical = aaComputeIsCanonicalFolder();
    out->mark_fold_incomplete = aaGcHorizonMarkFoldIncomplete;
    out->ctx = NULL;
    out->mark_writer_fold_incomplete = aaGcHorizonMarkWriterFoldIncomplete;
}

typedef struct aaDepBytesItem {
    uint16_t dep;
    uint64_t bytes;
} aaDepBytesItem;

static int aaDepBytesItemCmp(const void *a, const void *b) {
    const aaDepBytesItem *x = a;
    const aaDepBytesItem *y = b;
    if (x->bytes != y->bytes) return (x->bytes > y->bytes) ? -1 : 1;
    return (x->dep < y->dep) ? -1 : (x->dep > y->dep ? 1 : 0);
}

static uint64_t aaEmergencyPeerSafeForOrigin(const aaKnownPeer *p,
                                             const aaShardId *origin_id,
                                             int fsync_gated,
                                             hashtable *merged_fwd,
                                             long long tau_eject,
                                             mstime_t now) {
    int is_self = aaShardIdEq(origin_id, &server.aa_shard_id);
    aaOriginOffset *local_v = aaFindVRepl(origin_id);
    uint64_t local_off = local_v ? (fsync_gated ? local_v->durable_offset : local_v->offset) : 0;
    int idle_zero_origin = (!is_self &&
                            (local_v == NULL ||
                             (local_v->offset == 0 && local_v->durable_offset == 0 &&
                              local_v->epoch == 0 && aaReplidTag64(local_v->origin_replid) == 0)));
    aaPeerOriginAck fwd_tmp;
    const aaPeerOriginAck *ack_p = NULL;
    int obs_fresh_direct = (p->has_direct_ack &&
                            (tau_eject <= 0 || (now - p->last_ack_mstime) <= tau_eject));
    if (obs_fresh_direct) {
        ack_p = aaPeerLookupOriginAckEntry(p, origin_id);
    } else if (merged_fwd) {
        aaFwdPairKey probe = {.observer_id = p->shard_id, .origin_id = *origin_id};
        void *found = NULL;
        if (hashtableFind(merged_fwd, &probe, &found)) {
            const aaMergedFwdEntry *m = found;
            memset(&fwd_tmp, 0, sizeof(fwd_tmp));
            fwd_tmp.shard_id = *origin_id;
            fwd_tmp.epoch = m->epoch;
            fwd_tmp.replid_tag = m->replid_tag;
            fwd_tmp.acked_offset = m->acked_offset;
            fwd_tmp.acked_hlc = m->acked_hlc;
            fwd_tmp.conflict = m->conflict;
            ack_p = &fwd_tmp;
        }
    }
    if (!ack_p || ack_p->conflict || ack_p->acked_hlc == 0) return 0;
    if (is_self) {
        uint64_t self_tag = aaReplidTag64(server.replid);
        uint64_t self_epoch = aaCurrentEpoch();
        if (self_tag == 0 || ack_p->epoch != self_epoch || ack_p->replid_tag != self_tag) return 0;
        if (ack_p->acked_offset > local_off) return 0;
        return ack_p->acked_hlc;
    }
    if (idle_zero_origin) {
        if (ack_p->acked_offset != 0) return 0;
        aaKnownPeer *okp = aaFindKnownPeer(origin_id);
        if (okp && okp->last_ack_replid[0] != '\0' && !aaIsAllZeroHex40(okp->last_ack_replid)) {
            if (ack_p->epoch != okp->last_ack_epoch ||
                ack_p->replid_tag != aaReplidTag64(okp->last_ack_replid)) {
                return 0;
            }
        }
        return ack_p->acked_hlc;
    }
    uint64_t ltag = aaReplidTag64(local_v->origin_replid);
    if (ltag == 0 || ack_p->epoch != local_v->epoch || ack_p->replid_tag != ltag) return 0;
    return ack_p->acked_hlc;
}

static void aaAppendUniqueShardId(aaShardId **arr, size_t *cnt, size_t *cap, const aaShardId *id) {
    if (!id || !aaShardIdIsValid(id)) return;
    for (size_t i = 0; i < *cnt; i++) {
        if (aaShardIdEq(&(*arr)[i], id)) return;
    }
    if (*cnt >= *cap) {
        size_t ncap = (*cap == 0) ? 16 : (*cap * 2);
        *arr = zrealloc(*arr, ncap * sizeof(aaShardId));
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = *id;
}

static void aaCollectOriginsForDep(uint16_t target_dep, int all_zero_horizon_only, aaShardId **out_arr, size_t *out_cnt) {
    aaShardId *arr = NULL;
    size_t cnt = 0, cap = 0;
    if (all_zero_horizon_only || (uint16_t)server.aa_deployment_id == target_dep) {
        if (!all_zero_horizon_only || aaComputeOriginStableHorizon(&server.aa_shard_id) == 0) {
            aaAppendUniqueShardId(&arr, &cnt, &cap, &server.aa_shard_id);
        }
    }
    if (server.aa_v_repl) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_v_repl, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginOffset *v = ln->value;
            if (!all_zero_horizon_only && v->deployment_id != target_dep) continue;
            if (all_zero_horizon_only && aaComputeOriginStableHorizon(&v->shard_id) != 0) continue;
            aaAppendUniqueShardId(&arr, &cnt, &cap, &v->shard_id);
        }
    }
    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (!all_zero_horizon_only && b->deployment_id != target_dep) continue;
            if (all_zero_horizon_only && aaComputeOriginStableHorizon(&b->shard_id) != 0) continue;
            aaAppendUniqueShardId(&arr, &cnt, &cap, &b->shard_id);
        }
    }
    if (server.aa_known_peers) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *kp = ln->value;
            if (kp->retired) continue;
            if (!all_zero_horizon_only && kp->deployment_id != target_dep) continue;
            if (all_zero_horizon_only && aaComputeOriginStableHorizon(&kp->shard_id) != 0) continue;
            aaAppendUniqueShardId(&arr, &cnt, &cap, &kp->shard_id);
        }
    }
    *out_arr = arr;
    *out_cnt = cnt;
}

static aaKnownPeer *aaSelectEmergencyEjectVictim(mstime_t now, int has_foreign_fwd_ov) {
    if (!server.aa_known_peers) return NULL;
    aaKnownPeer **elig = NULL;
    size_t elig_cnt = 0, elig_cap = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (!p->active_in_quorum || p->reintegration_fenced || p->retired) continue;
        if (!p->has_direct_ack && has_foreign_fwd_ov) continue;
        if ((now - p->last_progress_mstime) < server.aa_emergency_eject_min_silence_ms) continue;
        if (elig_cnt >= elig_cap) {
            size_t ncap = elig_cap ? elig_cap * 2 : 8;
            elig = zrealloc(elig, ncap * sizeof(*elig));
            elig_cap = ncap;
        }
        elig[elig_cnt++] = p;
    }
    if (elig_cnt == 0) {
        zfree(elig);
        return NULL;
    }
    if (elig_cnt == 1) {
        aaKnownPeer *only = elig[0];
        zfree(elig);
        return only;
    }

    uint64_t *dep_bytes = zcalloc(65535 * sizeof(uint64_t));
    serverDb *db;
    forEachCreatedDb(db) {
        if (!db->tombstones || kvstoreSize(db->tombstones) == 0) continue;
        kvstoreIterator *it = kvstoreIteratorInit(db->tombstones, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreIteratorNext(it, &entry)) {
            aaTombstone *t = entry;
            if (t->deployment_id == 0 || t->deployment_id > 65534) continue;
            dep_bytes[t->deployment_id] += (uint64_t)zmalloc_size(t);
        }
        kvstoreIteratorRelease(it);
    }

    aaDepBytesItem *deps = NULL;
    size_t dep_cnt = 0, dep_cap = 0;
    for (uint32_t d = 1; d <= 65534; d++) {
        if (dep_bytes[d] == 0) continue;
        if (dep_cnt >= dep_cap) {
            size_t ncap = dep_cap ? dep_cap * 2 : 16;
            deps = zrealloc(deps, ncap * sizeof(*deps));
            dep_cap = ncap;
        }
        deps[dep_cnt].dep = (uint16_t)d;
        deps[dep_cnt].bytes = dep_bytes[d];
        dep_cnt++;
    }
    zfree(dep_bytes);
    if (dep_cnt > 1) qsort(deps, dep_cnt, sizeof(*deps), aaDepBytesItemCmp);

    hashtable *merged_fwd = NULL;
    int local_ov = 0;
    aaBuildMergedAckState(&merged_fwd, NULL, &local_ov, NULL, 0, 0);
    if (local_ov && merged_fwd) {
        hashtableRelease(merged_fwd);
        merged_fwd = NULL;
    }

    int fsync_gated = aaIsFsyncGated();
    long long tau_eject = server.aa_peer_eject_timeout_ms;
    uint64_t global_floor = aaComputeGlobalCausalFloor();

    aaShardId *chosen_origins = NULL;
    size_t chosen_origin_cnt = 0;
    aaShardId *fallback_origins = NULL;
    size_t fallback_origin_cnt = 0;

    for (size_t di = 0; di < dep_cnt; di++) {
        uint16_t d = deps[di].dep;
        uint64_t dep_h = aaComputeDeploymentStableHorizon(d);
        int use_global_zero = (global_floor == 0 && dep_h > 0);
        aaShardId *origins = NULL;
        size_t ocnt = 0;
        aaCollectOriginsForDep(d, use_global_zero, &origins, &ocnt);
        if (ocnt == 0) {
            zfree(origins);
            continue;
        }
        int has_disc = 0;
        for (size_t oi = 0; oi < ocnt; oi++) {
            uint64_t min_s = UINT64_MAX, max_s = 0;
            for (size_t pi = 0; pi < elig_cnt; pi++) {
                uint64_t ps = aaEmergencyPeerSafeForOrigin(elig[pi], &origins[oi], fsync_gated,
                                                           merged_fwd, tau_eject, now);
                if (ps < min_s) min_s = ps;
                if (ps > max_s) max_s = ps;
            }
            if (min_s < max_s) {
                has_disc = 1;
                break;
            }
        }
        if (has_disc) {
            chosen_origins = origins;
            chosen_origin_cnt = ocnt;
            break;
        }
        if (!fallback_origins) {
            fallback_origins = origins;
            fallback_origin_cnt = ocnt;
        } else {
            zfree(origins);
        }
    }
    if (!chosen_origins && fallback_origins) {
        chosen_origins = fallback_origins;
        chosen_origin_cnt = fallback_origin_cnt;
        fallback_origins = NULL;
        fallback_origin_cnt = 0;
    }
    zfree(fallback_origins);
    zfree(deps);

    aaKnownPeer *victim = NULL;
    if (chosen_origins && chosen_origin_cnt > 0) {
        uint64_t *max_safe_o = zcalloc(chosen_origin_cnt * sizeof(uint64_t));
        uint8_t *active_o = zcalloc(chosen_origin_cnt * sizeof(uint8_t));
        for (size_t oi = 0; oi < chosen_origin_cnt; oi++) {
            aaOriginOffset *lv = aaFindVRepl(&chosen_origins[oi]);
            active_o[oi] = (aaShardIdEq(&chosen_origins[oi], &server.aa_shard_id) ||
                            (lv != NULL && lv->offset > 0)) ? 1 : 0;
            uint64_t mx = 0;
            for (size_t pi = 0; pi < elig_cnt; pi++) {
                uint64_t ps = aaEmergencyPeerSafeForOrigin(elig[pi], &chosen_origins[oi], fsync_gated,
                                                           merged_fwd, tau_eject, now);
                if (ps > mx) mx = ps;
            }
            max_safe_o[oi] = mx;
        }
        int best_blocks_active = -1;
        uint64_t best_min_active_safe = UINT64_MAX;
        int best_blocks_tomb = -1;
        uint64_t best_min_safe = UINT64_MAX;
        for (size_t pi = 0; pi < elig_cnt; pi++) {
            aaKnownPeer *p = elig[pi];
            int blocks_active = 0, blocks_tomb = 0;
            uint64_t min_active_safe = UINT64_MAX;
            uint64_t min_safe = UINT64_MAX;
            for (size_t oi = 0; oi < chosen_origin_cnt; oi++) {
                uint64_t ps = aaEmergencyPeerSafeForOrigin(p, &chosen_origins[oi], fsync_gated,
                                                           merged_fwd, tau_eject, now);
                if (ps < min_safe) min_safe = ps;
                if (ps == 0 || ps < max_safe_o[oi]) blocks_tomb = 1;
                if (active_o[oi]) {
                    if (ps < min_active_safe) min_active_safe = ps;
                    if (ps == 0 || ps < max_safe_o[oi]) blocks_active = 1;
                }
            }
            int better = 0;
            if (!victim) {
                better = 1;
            } else if (blocks_active != best_blocks_active) {
                better = (blocks_active > best_blocks_active);
            } else if (min_active_safe != best_min_active_safe) {
                better = (min_active_safe < best_min_active_safe);
            } else if (blocks_tomb != best_blocks_tomb) {
                better = (blocks_tomb > best_blocks_tomb);
            } else if (min_safe != best_min_safe) {
                better = (min_safe < best_min_safe);
            } else if (p->last_acked_hlc < victim->last_acked_hlc) {
                better = 1;
            }
            if (better) {
                victim = p;
                best_blocks_active = blocks_active;
                best_min_active_safe = min_active_safe;
                best_blocks_tomb = blocks_tomb;
                best_min_safe = min_safe;
            }
        }
        zfree(max_safe_o);
        zfree(active_o);
    } else {
        for (size_t pi = 0; pi < elig_cnt; pi++) {
            aaKnownPeer *p = elig[pi];
            if (!victim || p->last_acked_hlc < victim->last_acked_hlc) victim = p;
        }
    }

    zfree(chosen_origins);
    if (merged_fwd) hashtableRelease(merged_fwd);
    zfree(elig);
    return victim;
}

static void aaTombstoneGcCycleInner(void);

static void aaTombstoneGcCycle(void) {
    if (!server.aa_enabled || server.aa_incr_load != NULL) return;
    long long gc_start_us = ustime();
    aaTombstoneGcCycleInner();
    latencyAddSampleIfNeeded("aa_crdt_gc_sweep", ustime() - gc_start_us);
}

static void aaTombstoneGcCycleInner(void) {
    mstime_t now = mstime();
    aaCheckSelfFenceQuorumLoss(now);

    /* 1. Lease ejection on unreachable peers past tau_eject. */
    typedef struct aaSavedPeerEject {
        aaKnownPeer *p;
        int prev_active;
        int prev_fenced;
    } aaSavedPeerEject;
    long long prev_last_eject = server.aa_last_eject_mstime;
    aaSavedPeerEject stack_saved[64];
    aaSavedPeerEject *saved = stack_saved;
    size_t saved_count = 0, saved_cap = 64;
    listIter li;
    listNode *ln;
    int ejected_any = 0;
    listRewind(server.aa_known_peers, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaKnownPeer *p = ln->value;
        if (p->retired) continue;
        if (p->active_in_quorum && !p->reintegration_fenced && server.aa_peer_eject_timeout_ms > 0 &&
            (now - aaPeerEffLastSeen(p)) > server.aa_peer_eject_timeout_ms) {
            if (saved_count >= saved_cap) {
                size_t ncap = saved_cap * 2;
                aaSavedPeerEject *nsaved = zmalloc(ncap * sizeof(*nsaved));
                memcpy(nsaved, saved, saved_count * sizeof(*nsaved));
                if (saved != stack_saved) zfree(saved);
                saved = nsaved;
                saved_cap = ncap;
            }
            saved[saved_count].p = p;
            saved[saved_count].prev_active = p->active_in_quorum;
            saved[saved_count].prev_fenced = p->reintegration_fenced;
            saved_count++;
            p->active_in_quorum = 0;
            p->reintegration_fenced = 1;
            server.aa_last_eject_mstime = now;
            ejected_any = 1;
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&p->shard_id, us);
            serverLog(LL_WARNING, "AA: Ejected peer stream=%s after tau_eject=%lld ms (REINTEGRATION_FENCED)",
                      us, server.aa_peer_eject_timeout_ms);
        }
    }

    /* 2. Paced emergency watermark: at most ONE peer per GC epoch with cooldown + min silence. */
    if (server.aa_max_tombstone_bytes > 0 &&
        atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed) >= server.aa_max_tombstone_bytes &&
        !server.aa_gc_drain_in_progress &&
        (server.aa_last_eject_mstime == 0 || (now - server.aa_last_eject_mstime) >= server.aa_eject_cooldown_ms)) {
        int has_foreign_fwd_ov = aaHasActiveForeignFwdOverflow();
        aaKnownPeer *oldest = aaSelectEmergencyEjectVictim(now, has_foreign_fwd_ov);
        if (oldest) {
            if (saved_count >= saved_cap) {
                size_t ncap = saved_cap * 2;
                aaSavedPeerEject *nsaved = zmalloc(ncap * sizeof(*nsaved));
                memcpy(nsaved, saved, saved_count * sizeof(*nsaved));
                if (saved != stack_saved) zfree(saved);
                saved = nsaved;
                saved_cap = ncap;
            }
            saved[saved_count].p = oldest;
            saved[saved_count].prev_active = oldest->active_in_quorum;
            saved[saved_count].prev_fenced = oldest->reintegration_fenced;
            saved_count++;
            oldest->active_in_quorum = 0;
            oldest->reintegration_fenced = 1;
            server.aa_last_eject_mstime = now;
            ejected_any = 1;
            char us[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&oldest->shard_id, us);
            serverLog(LL_WARNING, "AA: Emergency tombstone cap hit; fenced lagging peer stream=%s", us);
        }
    }
    if (ejected_any && aaLineageConfSaveAtomic() != C_OK) {
        for (size_t i = 0; i < saved_count; i++) {
            saved[i].p->active_in_quorum = saved[i].prev_active;
            saved[i].p->reintegration_fenced = saved[i].prev_fenced;
        }
        server.aa_last_eject_mstime = prev_last_eject;
        if (saved != stack_saved) zfree(saved);
        serverLog(LL_WARNING, "AA: Failed to persist peer ejection to aa-lineage.conf; aborting GC purge");
        return;
    }
    if (saved != stack_saved) zfree(saved);

    /* 3. Purge tombstones < min(deployment_horizon, global_causal_floor) across DBs (bounded per tick). */
    aaGcHorizon hz;
    aaGcHorizonCache hz_cache;
    aaInitGcHorizonCache(&hz, &hz_cache);
    if (hz.global_floor_hlc == 0) {
        server.aa_gc_drain_in_progress = 0;
        aaFreeGcHorizonCache(&hz_cache);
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
            uint64_t safe_h = hz.query_deployment(&hz_cache, t->deployment_id);
            if (safe_h > 0 && t->delete_hlc < safe_h) {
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
    if (hz.global_floor_hlc > server.aa_gc_floor_hlc) server.aa_gc_floor_hlc = hz.global_floor_hlc;

    /* 4. Run CRDT GC & maintenance compaction before retiring empty stream descriptors. */
    int crdt_completed_full_sweep = aaCrdtCronGc(&hz);

    /* 5. Drain retired shard streams save-first once global_floor_hlc strictly passes retired_hlc. */
    if (server.aa_known_peers) {
        listNode *stack_gc[64];
        listNode **gc_nodes = stack_gc;
        size_t gc_cnt = 0, gc_cap = 64;
        listRewind(server.aa_known_peers, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaKnownPeer *kp = ln->value;
            if (!kp->retired || kp->retired_hlc == 0) continue;
            if (hz.global_floor_hlc <= kp->retired_hlc) continue;
            if (gc_cnt >= gc_cap) {
                size_t ncap = gc_cap * 2;
                listNode **ngc = zmalloc(ncap * sizeof(*ngc));
                memcpy(ngc, gc_nodes, gc_cnt * sizeof(*ngc));
                if (gc_nodes != stack_gc) zfree(gc_nodes);
                gc_nodes = ngc;
                gc_cap = ncap;
            }
            kp->pending_gc = 1;
            gc_nodes[gc_cnt++] = ln;
        }
        if (gc_cnt > 0) {
            if (aaLineageConfSaveAtomic() != C_OK) {
                for (size_t gi = 0; gi < gc_cnt; gi++) {
                    aaKnownPeer *kp = gc_nodes[gi]->value;
                    if (kp) kp->pending_gc = 0;
                }
                serverLog(LL_WARNING, "AA: Failed to persist retired-stream GC removal to aa-lineage.conf");
            } else {
                for (size_t gi = 0; gi < gc_cnt; gi++) {
                    aaKnownPeer *kp = gc_nodes[gi]->value;
                    aaShardId ruuid = kp->shard_id;
                    listDelNode(server.aa_known_peers, gc_nodes[gi]);
                    aaFreeKnownPeer(kp);
                    aaDropStreamState(&ruuid);
                    server.aa_streams_retired_gc_total++;
                }
            }
        }
        if (gc_nodes != stack_gc) zfree(gc_nodes);
    }

    /* 6. Advance sweep generation for retired CRDT writers on the canonical folder
     * (or owner for self_owned entries) after a full kvstoreScan wrap. Fenced peers
     * do not block pruning because rejoin requires destructive FULLSYNC_AA. */
    if (crdt_completed_full_sweep) {
        server.aa_crdt_fold_incomplete_keys = aa_crdt_sweep_incomplete_keys_accum;
        aa_crdt_sweep_incomplete_keys_accum = 0;
    }
    if (!aa_crdt_sweep_fold_incomplete &&
        crdt_completed_full_sweep &&
        server.aa_retired_writers && hashtableSize(server.aa_retired_writers) > 0) {
        typedef struct aaPruneCand {
            uint16_t deployment_id;
            uint64_t writer_epoch;
            uint64_t replid_tag;
            uint64_t retired_hlc;
            uint8_t self_owned;
        } aaPruneCand;
        server.aa_crdt_gc_sweep_gen++;
        aaPruneCand stack_pc[64];
        aaPruneCand *pcands = stack_pc;
        size_t pcnt = 0, pcap = 64;
        uint64_t pruned_emit_hlc = 0;
        int checked_emit_hlc = 0;
        int emit_hlc_ok = 0;

        hashtableIterator rwit;
        hashtableInitIterator(&rwit, server.aa_retired_writers, HASHTABLE_ITER_SAFE);
        void *rw_entry;
        while (hashtableNext(&rwit, &rw_entry)) {
            aaRetiredWriter *rw = rw_entry;
            if (!hz_cache.is_canonical && !rw->self_owned) continue;
            if (rw->retired_hlc == 0 || hz.global_floor_hlc <= rw->retired_hlc) continue;
            if (rw->fold_incomplete_gen == server.aa_crdt_gc_sweep_gen) {
                rw->sweep_gen = 0;
                continue;
            }
            if (rw->sweep_gen == 0) {
                rw->sweep_gen = server.aa_crdt_gc_sweep_gen;
            } else if (rw->sweep_gen < server.aa_crdt_gc_sweep_gen) {
                if (hz_cache.is_canonical && !rw->self_owned) {
                    if (!checked_emit_hlc) {
                        checked_emit_hlc = 1;
                        if (!aaHlcBorrowExhausted()) {
                            int stalled = 0;
                            pruned_emit_hlc = aaNextLocalHlc(&stalled);
                            emit_hlc_ok = (!stalled && pruned_emit_hlc > 0);
                        }
                    }
                    if (!emit_hlc_ok) continue;
                }
                if (pcnt >= pcap) {
                    size_t ncap = pcap * 2;
                    aaPruneCand *npc = zmalloc(ncap * sizeof(*npc));
                    memcpy(npc, pcands, pcnt * sizeof(*npc));
                    if (pcands != stack_pc) zfree(pcands);
                    pcands = npc;
                    pcap = ncap;
                }
                pcands[pcnt].deployment_id = rw->deployment_id;
                pcands[pcnt].writer_epoch = rw->writer_epoch;
                pcands[pcnt].replid_tag = rw->replid_tag;
                pcands[pcnt].retired_hlc = rw->retired_hlc;
                pcands[pcnt].self_owned = rw->self_owned;
                pcnt++;
                rw->pending_prune = 1;
            }
        }
        hashtableCleanupIterator(&rwit);

        if (pcnt > 0) {
            if (aaLineageConfSaveAtomic() != C_OK) {
                for (size_t pi = 0; pi < pcnt; pi++) {
                    aaRetiredWriter *rw = aaFindRetiredWriter(pcands[pi].deployment_id,
                                                              pcands[pi].writer_epoch,
                                                              pcands[pi].replid_tag);
                    if (rw) rw->pending_prune = 0;
                }
                serverLog(LL_WARNING, "AA: Failed to persist retired-writer prune to aa-lineage.conf");
            } else {
                for (size_t pi = 0; pi < pcnt; pi++) {
                    aaDeleteRetiredWriter(pcands[pi].deployment_id,
                                          pcands[pi].writer_epoch,
                                          pcands[pi].replid_tag);
                }
                if (hz_cache.is_canonical && emit_hlc_ok) {
                    for (size_t pi = 0; pi < pcnt; pi++) {
                        if (pcands[pi].self_owned) continue;
                        sds tup = sdscatprintf(sdsempty(), "%u@%llu@%016llx@%llu",
                                               (unsigned)pcands[pi].deployment_id,
                                               (unsigned long long)pcands[pi].writer_epoch,
                                               (unsigned long long)pcands[pi].replid_tag,
                                               (unsigned long long)pcands[pi].retired_hlc);
                        robj *sub_cmd = createStringObject("PRUNED", 6);
                        robj *sub_tup = createObject(OBJ_STRING, tup);
                        robj *sub[2] = {sub_cmd, sub_tup};
                        aaEmitFrame(AA_OP_STREAM_RETIRE, 0, 0, pruned_emit_hlc,
                                    (uint16_t)server.aa_deployment_id, &server.aa_shard_id,
                                    0, 0, 0, sub, 2);
                        decrRefCount(sub_cmd);
                        decrRefCount(sub_tup);
                    }
                }
            }
        }
        if (pcands != stack_pc) zfree(pcands);
    }
    if (crdt_completed_full_sweep) {
        /* Reset unconditionally so a prior incomplete sweep cannot stay latched. */
        aa_crdt_sweep_fold_incomplete = 0;
    }
    aaFreeGcHorizonCache(&hz_cache);
}

void aaCron(void) {
    if (!server.aa_enabled) return;
    mstime_t now = mstime();
    aaCheckClusterTopology();
    if (aa_peer_force_fullsync_dirty || server.aa_lineage_save_dirty) {
        if (aaLineageConfSaveAtomic() == C_OK) {
            aa_peer_force_fullsync_dirty = 0;
            server.aa_lineage_save_dirty = 0;
        } else {
            serverLog(LL_WARNING, "AA: Failed flushing pending aa-lineage.conf flags in aaCron");
        }
    }
    aaCheckSelfFenceQuorumLoss(now);
    aaCheckFencedClients();
    if (aaIsHardFenced()) return;
    aaReapOrphanFullSyncPids();
    if (server.aa_self_fenced_quorum_loss) {
        long long probe_interval = 500;
        if (server.aa_peer_eject_timeout_ms > 0 && server.aa_peer_eject_timeout_ms / 4 < probe_interval) {
            probe_interval = server.aa_peer_eject_timeout_ms / 4;
            if (probe_interval < 100) probe_interval = 100;
        }
        if (server.aa_peer_links) {
            listIter qli;
            listNode *qln;
            listRewind(server.aa_peer_links, &qli);
            while ((qln = listNext(&qli)) != NULL) {
                aaPeerLink *link = qln->value;
                if (link->retired) continue;
                if (link->state == AA_PEER_STATE_NONE) {
                    long long ready_at = (link->next_connect_mstime > 0)
                                             ? link->next_connect_mstime
                                             : (link->last_connect_try + 500);
                    if (now >= ready_at) aaConnectPeerLink(link);
                } else if (link->state == AA_PEER_STATE_WAIT_PROBE) {
                    if (link->probe_inflight) {
                        if (link->last_probe_sent > 0 &&
                            (now - link->last_probe_sent) > AA_PEER_HANDSHAKE_TIMEOUT_MS) {
                            long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                            link->next_connect_mstime = now + bo;
                            aaSetLinkError(link, aaFindKnownPeerForLink(link), "probe-timeout");
                            aaPeerLinkResetConn(link);
                        }
                    } else if (link->conn && (now - link->last_probe_sent) >= probe_interval) {
                        (void)aaSendPeerProbe(link, link->conn);
                    }
                } else if ((link->state >= AA_PEER_STATE_CONNECTING &&
                            link->state <= AA_PEER_STATE_WAIT_PSYNC) ||
                           link->state == AA_PEER_STATE_WAIT_CAPS) {
                    if (link->last_connect_try > 0 &&
                        (now - link->last_connect_try) > AA_PEER_HANDSHAKE_TIMEOUT_MS) {
                        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                        link->next_connect_mstime = now + bo;
                        aaSetLinkError(link, aaFindKnownPeerForLink(link), "handshake-timeout");
                        aaPeerLinkResetConn(link);
                    }
                }
            }
        }
        aaSendPeriodicAcks();
        return;
    }
    if (server.aa_fullsync_senders && server.aa_fullsync_stall_timeout_ms > 0) {
        listIter fs_li;
        listNode *fs_ln;
        listRewind(server.aa_fullsync_senders, &fs_li);
        while ((fs_ln = listNext(&fs_li)) != NULL) {
            aaFullSyncSender *s = fs_ln->value;
            if (!s || s->aborted || s->tmp_fd == -1) continue;
            if ((now - s->last_progress_mstime) > server.aa_fullsync_stall_timeout_ms) {
                char ustr[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&s->peer_shard_id, ustr);
                serverLog(LL_WARNING,
                          "AA: Reaping stalled FULLSYNC_AA sender uuid=%s after %lld ms without socket write progress",
                          ustr, (long long)(now - s->last_progress_mstime));
                client *peer = s->peer;
                server.aa_fullsync_stalled_total++;
                aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
                if (peer && !peer->flag.close_asap) freeClientAsync(peer);
            }
        }
    }
    if (!server.aa_incr_load) aaStartNextWaitingLoader();
    if ((server.aa_pull_pause_reasons & AA_PULL_PAUSE_OOM) && aaShouldResumeOomPause()) {
        aaSetPullPauseReason(AA_PULL_PAUSE_OOM, 0);
    }
    if (server.aa_pull_pause_reasons == 0 && server.aa_peer_links) {
        listIter dli;
        listNode *dln;
        listRewind(server.aa_peer_links, &dli);
        while ((dln = listNext(&dli)) != NULL) {
            aaPeerLink *plink = dln->value;
            if (plink->retired || plink->state != AA_PEER_STATE_ONLINE ||
                !plink->icr_client || !plink->recv_buf || sdslen(plink->recv_buf) == 0) {
                continue;
            }
            (void)aaPeerDrainOnlineRecvBuf(plink);
            if (server.aa_pull_pause_reasons != 0) break;
        }
    }
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (!link->retired && link->state == AA_PEER_STATE_NONE) {
                long long ready_at = (link->next_connect_mstime > 0)
                                         ? link->next_connect_mstime
                                         : (link->last_connect_try + 500);
                if (now >= ready_at) aaConnectPeerLink(link);
            } else if (!link->retired && link->state == AA_PEER_STATE_WAIT_PROBE) {
                if (link->probe_inflight) {
                    if (link->last_probe_sent > 0 &&
                        (now - link->last_probe_sent) > AA_PEER_HANDSHAKE_TIMEOUT_MS) {
                        long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                        link->next_connect_mstime = now + bo;
                        aaSetLinkError(link, aaFindKnownPeerForLink(link), "probe-timeout");
                        serverLog(LL_WARNING,
                                  "AA: Peer %s:%d aa-probe timed out after %lld ms",
                                  link->host, link->port, (long long)(now - link->last_probe_sent));
                        aaPeerLinkResetConn(link);
                    }
                } else if (link->conn) {
                    (void)aaSendPeerPsyncOrFullsync(link, link->conn);
                }
            } else if (!link->retired &&
                       ((link->state >= AA_PEER_STATE_CONNECTING &&
                         link->state <= AA_PEER_STATE_WAIT_PSYNC) ||
                        link->state == AA_PEER_STATE_WAIT_CAPS)) {
                if (link->last_connect_try > 0 &&
                    (now - link->last_connect_try) > AA_PEER_HANDSHAKE_TIMEOUT_MS) {
                    int in_tls_hs = (link->conn && connIsTLS(link->conn) &&
                                     link->state == AA_PEER_STATE_CONNECTING);
                    if (in_tls_hs) server.aa_peer_tls_failures_total++;
                    long long bo = aaNextJitteredBackoff(&link->auth_backoff_ms);
                    link->next_connect_mstime = now + bo;
                    aaSetLinkError(link, aaFindKnownPeerForLink(link), "handshake-timeout");
                    serverLog(LL_WARNING,
                              "AA: Peer %s:%d handshake timed out in state=%d after %lld ms",
                              link->host, link->port, (int)link->state, (long long)(now - link->last_connect_try));
                    aaPeerLinkResetConn(link);
                }
            } else if (!link->retired && link->state == AA_PEER_STATE_ONLINE) {
                if (link->auth_backoff_ms > 0 && link->last_online_mstime > 0 &&
                    (now - link->last_online_mstime) >= AA_PEER_STABLE_ONLINE_MS) {
                    link->auth_backoff_ms = 0;
                    link->skew_backoff_ms = 0;
                    link->next_connect_mstime = 0;
                }
                aaKnownPeer *kp = aaFindKnownPeerForLink(link);
                const char *astate = aaPeerAckHealthState(link, kp, now);
                if (!strcmp(astate, "missing") && !link->ack_missing_warned) {
                    link->ack_missing_warned = 1;
                    char us[AA_SHARD_ID_STR_MAX + 1];
                    if (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id)) {
                        aaShardIdToStr(&link->peer_shard_id, us);
                    } else {
                        us[0] = '-';
                        us[1] = '\0';
                    }
                    serverLog(LL_WARNING,
                              "AA: Outbound link %s:%d (shard_id=%s) is ONLINE but missing reciprocal aa-ack",
                              link->host, link->port, us);
                    if (!link->last_error || sdslen(link->last_error) == 0) {
                        aaSetLinkError(link, kp, "peer-ack-missing");
                    }
                }
            }
        }
    }
    aaSendPeriodicAcks();
    aaMaybeClearRestoreAwaitingHlcSync();
    if (server.aa_rewrite_promote_ready && !server.aa_sim_fsync_hold) {
        aaDrainRewritePromoteSnap();
    }
    static long long next_post_sync_rw_retry_ms = 0;
    static long long post_sync_rw_backoff_ms = 100;
    if (server.aa_post_sync_aof_rewrite_pending && !server.aa_rewrite_promote_ready && !hasActiveSaveOrChild()) {
        if (now >= next_post_sync_rw_retry_ms) {
            aaSchedulePostFullSyncAofRewrite();
            if (server.child_type == CHILD_TYPE_AOF) {
                post_sync_rw_backoff_ms = 100;
                next_post_sync_rw_retry_ms = 0;
            } else {
                next_post_sync_rw_retry_ms = now + post_sync_rw_backoff_ms;
                if (post_sync_rw_backoff_ms < 1000) post_sync_rw_backoff_ms *= 2;
                if (post_sync_rw_backoff_ms > 1000) post_sync_rw_backoff_ms = 1000;
            }
        }
    } else if (!server.aa_post_sync_aof_rewrite_pending) {
        post_sync_rw_backoff_ms = 100;
        next_post_sync_rw_retry_ms = 0;
    }
    aaTombstoneGcCycle();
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
        char ustr[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&v->shard_id, ustr);
        uint64_t off = durable_only ? v->durable_offset : v->offset;
        out = sdscatprintf(out, "%s%s=%llu", first ? "" : ",", ustr, (unsigned long long)off);
        first = 0;
    }
    return out;
}

sds aaFormatVRepl2StringForFlush(int promote_durable) {
    sds out = sdsempty();
    if (!server.aa_v_repl) return out;
    listIter li;
    listNode *ln;
    int first = 1;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        char ustr[AA_SHARD_ID_STR_MAX + 1];
        char r[AA_REPLID_SIZE + 1];
        aaShardIdToStr(&v->shard_id, ustr);
        aaCopyReplid(r, v->origin_replid);
        int can_promote = promote_durable && !aaIsOriginPendingPostSyncPromote(&v->shard_id);
        uint64_t dur = (can_promote && v->offset > v->durable_offset)
                           ? v->offset
                           : v->durable_offset;
        out = sdscatprintf(out, "%s%s@%u=%s:%llu:%llu:%llu",
                           first ? "" : ",",
                           ustr,
                           (unsigned)v->deployment_id,
                           r,
                           (unsigned long long)v->epoch,
                           (unsigned long long)v->offset,
                           (unsigned long long)dur);
        first = 0;
    }
    return out;
}

sds aaFormatVRepl2String(int durable_only) {
    UNUSED(durable_only);
    return aaFormatVRepl2StringForFlush(0);
}

typedef struct aaRetireWriterCand {
    uint16_t deployment_id;
    uint64_t epoch;
    uint64_t replid_tag;
} aaRetireWriterCand;

typedef struct aaRetireExistingBackup {
    aaRetiredWriter *rw;
    uint64_t prev_hlc;
    uint64_t prev_sweep_gen;
} aaRetireExistingBackup;

static void aaCollectRetireCand(aaRetireWriterCand **cands,
                                size_t *cnt,
                                size_t *cap,
                                uint16_t deployment_id,
                                uint64_t epoch,
                                uint64_t replid_tag) {
    if (deployment_id == 0 || replid_tag == 0) return;
    for (size_t i = 0; i < *cnt; i++) {
        if ((*cands)[i].deployment_id == deployment_id &&
            (*cands)[i].epoch == epoch &&
            (*cands)[i].replid_tag == replid_tag) {
            return;
        }
    }
    if (*cnt == *cap) {
        size_t ncap = (*cap == 0) ? 16 : (*cap * 2);
        *cands = zrealloc(*cands, ncap * sizeof(**cands));
        *cap = ncap;
    }
    (*cands)[*cnt].deployment_id = deployment_id;
    (*cands)[*cnt].epoch = epoch;
    (*cands)[*cnt].replid_tag = replid_tag;
    (*cnt)++;
}

static sds aaFormatRetireWritersCsv(const aaRetireWriterCand *cands, size_t cnt) {
    if (!cands || cnt == 0) return sdsnew("-");
    sds out = sdsempty();
    if (cnt > AA_MAX_RETIRE_WRITERS_CSV) {
        serverLog(LL_WARNING,
                  "AA: Truncating AA_OP_STREAM_RETIRE writers_csv from %zu to %u entries",
                  cnt, (unsigned)AA_MAX_RETIRE_WRITERS_CSV);
    }
    size_t limit = (cnt > AA_MAX_RETIRE_WRITERS_CSV) ? AA_MAX_RETIRE_WRITERS_CSV : cnt;
    for (size_t i = 0; i < limit; i++) {
        out = sdscatprintf(out, "%s%u@%llu@%016llx",
                           i == 0 ? "" : ",",
                           (unsigned)cands[i].deployment_id,
                           (unsigned long long)cands[i].epoch,
                           (unsigned long long)cands[i].replid_tag);
    }
    return out;
}

static int aaParseRetireWritersCsv(const char *s,
                                   size_t len,
                                   aaRetireWriterCand **out,
                                   size_t *out_cnt) {
    *out = NULL;
    *out_cnt = 0;
    if (!s || len == 0) return C_ERR;
    if (len == 1 && s[0] == '-') return C_OK;
    aaRetireWriterCand *arr = NULL;
    size_t cnt = 0, cap = 0, pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && s[pos] != ',') pos++;
        size_t tok_len = pos - start;
        if (tok_len == 0 || cnt >= AA_MAX_RETIRE_WRITERS_CSV) {
            zfree(arr);
            return C_ERR;
        }
        const char *tok = s + start;
        const char *a1 = memchr(tok, '@', tok_len);
        if (!a1 || a1 == tok) { zfree(arr); return C_ERR; }
        uint64_t dep = 0;
        if (!aaParseStrictU64NoLeadZero(tok, (size_t)(a1 - tok), &dep) || dep < 1 || dep > 65534) {
            zfree(arr);
            return C_ERR;
        }
        const char *r1 = a1 + 1;
        size_t rlen1 = tok_len - (size_t)(r1 - tok);
        const char *a2 = memchr(r1, '@', rlen1);
        if (!a2 || a2 == r1) { zfree(arr); return C_ERR; }
        uint64_t ep = 0;
        if (!aaParseStrictU64NoLeadZero(r1, (size_t)(a2 - r1), &ep)) {
            zfree(arr);
            return C_ERR;
        }
        const char *tag_s = a2 + 1;
        size_t tag_len = tok_len - (size_t)(tag_s - tok);
        uint64_t tag = 0;
        if (!aaParseLowerHexU64Fixed16(tag_s, tag_len, &tag) || tag == 0) {
            zfree(arr);
            return C_ERR;
        }
        aaCollectRetireCand(&arr, &cnt, &cap, (uint16_t)dep, ep, tag);
        if (pos < len) {
            pos++;
            if (pos == len) { zfree(arr); return C_ERR; }
        }
    }
    *out = arr;
    *out_cnt = cnt;
    return C_OK;
}

static int aaParsePrunedTuple(const char *s,
                              size_t len,
                              uint16_t *out_dep,
                              uint64_t *out_ep,
                              uint64_t *out_tag,
                              uint64_t *out_hlc) {
    if (!s || len == 0) return C_ERR;
    const char *a1 = memchr(s, '@', len);
    if (!a1 || a1 == s) return C_ERR;
    uint64_t dep = 0;
    if (!aaParseStrictU64NoLeadZero(s, (size_t)(a1 - s), &dep) || dep < 1 || dep > 65534) return C_ERR;

    const char *r1 = a1 + 1;
    size_t rlen1 = len - (size_t)(r1 - s);
    const char *a2 = memchr(r1, '@', rlen1);
    if (!a2 || a2 == r1) return C_ERR;
    uint64_t ep = 0;
    if (!aaParseStrictU64NoLeadZero(r1, (size_t)(a2 - r1), &ep)) return C_ERR;

    const char *r2 = a2 + 1;
    size_t rlen2 = len - (size_t)(r2 - s);
    const char *a3 = memchr(r2, '@', rlen2);
    if (!a3 || a3 == r2) return C_ERR;
    uint64_t tag = 0;
    if (!aaParseLowerHexU64Fixed16(r2, (size_t)(a3 - r2), &tag) || tag == 0) return C_ERR;

    const char *hlc_s = a3 + 1;
    size_t hlc_len = len - (size_t)(hlc_s - s);
    uint64_t hlc = 0;
    if (!aaParseStrictU64NoLeadZero(hlc_s, hlc_len, &hlc)) return C_ERR;

    *out_dep = (uint16_t)dep;
    *out_ep = ep;
    *out_tag = tag;
    *out_hlc = hlc;
    return C_OK;
}

static void aaCollectLocalRetireCandsForShard(const aaShardId *uuid,
                                              uint16_t reg,
                                              aaRetireWriterCand **cands,
                                              size_t *cnt,
                                              size_t *cap) {
    aaOriginOffset *v = aaFindVRepl(uuid);
    if (v && v->origin_replid[0]) {
        uint16_t vr = reg ? reg : v->deployment_id;
        aaCollectRetireCand(cands, cnt, cap, vr, v->epoch, aaReplidTag64(v->origin_replid));
    }
    aaOriginBacklog *b = aaFindOriginBacklog(uuid);
    if (b) {
        uint16_t br = reg ? reg : b->deployment_id;
        if (b->active_replid[0]) {
            aaCollectRetireCand(cands, cnt, cap, br, b->failover_epoch, aaReplidTag64(b->active_replid));
        }
        for (int hi = 0; hi < b->hist_count && hi < AA_LINEAGE_HISTORY_CAP; hi++) {
            int hidx = (b->hist_head + hi) % AA_LINEAGE_HISTORY_CAP;
            const aaLineageHistEntry *h = &b->history[hidx];
            if (h->replid[0]) {
                aaCollectRetireCand(cands, cnt, cap, br, h->failover_epoch, aaReplidTag64(h->replid));
            }
        }
    }
    aaKnownPeer *kp = aaFindKnownPeer(uuid);
    if (kp && kp->last_ack_replid[0]) {
        aaCollectRetireCand(cands, cnt, cap, reg ? reg : kp->deployment_id,
                            kp->last_ack_epoch, aaReplidTag64(kp->last_ack_replid));
    }
}

long long aaGetTlsCertExpirySeconds(void) {
    if (!server.tls_replication) return -1;
    long long exp = 0;
    long long cands[3] = {
        server.tls_server_cert_expire_time,
        server.tls_server_alt_cert_expire_time,
        server.tls_client_cert_expire_time,
    };
    for (int i = 0; i < 3; i++) {
        if (cands[i] > 0 && (exp <= 0 || cands[i] < exp)) exp = cands[i];
    }
    if (exp <= 0) return -1;
    long long rem = exp - (long long)server.unixtime;
    return (rem < 0) ? 0 : rem;
}

size_t aaComputeMetadataMemTotalBytes(void) {
    size_t tomb_kv_bytes = 0, ttl_kv_bytes = 0;
    aaGetKvstoreOverheadBytes(&tomb_kv_bytes, &ttl_kv_bytes);
    size_t tomb_mem = atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed);
    size_t ttl_mem = atomic_load_explicit(&server.aa_ttl_meta_mem, memory_order_relaxed);
    size_t aa_obuf_mem = server.stat_clients_type_memory[CLIENT_TYPE_AA_PEER];
    return tomb_mem + tomb_kv_bytes + ttl_mem + ttl_kv_bytes +
           server.aa_dedup_mem + server.aa_backlog_total_bytes +
           server.aa_outbound_hold_bytes + aa_obuf_mem;
}

size_t aaGetPausedIcrPeerCount(void) {
    size_t cnt = 0;
    if (server.aa_peer_links) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_peer_links, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaPeerLink *link = ln->value;
            if (!link || link->retired) continue;
            if (link->state == AA_PEER_STATE_ONLINE && server.aa_pull_pause_reasons != 0) {
                cnt++;
            }
        }
    }
    if (server.clients) {
        listIter cli;
        listNode *cln;
        listRewind(server.clients, &cli);
        while ((cln = listNext(&cli)) != NULL) {
            client *cl = cln->value;
            if (!cl || !cl->flag.icr_peer || !cl->flag.blocked || !cl->bstate || cl->bstate->btype != BLOCKED_POSTPONE) continue;
            if (server.aa_pull_pause_reasons != 0 && cl->aa && cl->aa->peer_link &&
                !cl->aa->peer_link->retired && cl->aa->peer_link->state == AA_PEER_STATE_ONLINE) {
                continue; /* Already counted above. */
            }
            cnt++;
        }
    }
    return cnt;
}

static void aaComputePeerLagFields(const aaPeerLink *link,
                                   const aaKnownPeer *kp,
                                   mstime_t now,
                                   long long *out_bytes_behind,
                                   long long *out_hlc_lag_ms,
                                   long long *out_last_ack_age_ms,
                                   long long *out_last_frame_recv_age_ms,
                                   long long *out_next_connect_in_ms) {
    long long bytes_behind = -1;
    long long hlc_lag_ms = -1;
    long long last_ack_age_ms = -1;
    long long last_frame_recv_age_ms = -1;
    long long next_connect_in_ms = 0;

    if (kp && aaShardIdIsValid(&server.aa_shard_id)) {
        aaOriginBacklog *sb = aaFindOriginBacklog(&server.aa_shard_id);
        const aaPeerOriginAck *ack = aaPeerLookupOriginAckEntry(kp, &server.aa_shard_id);
        if (sb && ack && ack->epoch == sb->failover_epoch) {
            bytes_behind = (ack->acked_offset <= sb->end_offset)
                               ? (long long)(sb->end_offset - ack->acked_offset)
                               : 0;
        }
        if (kp->has_direct_ack || kp->last_acked_hlc > 0) {
            uint64_t self_ms = AA_HLC_MS(server.aa_clock.last_hlc);
            uint64_t ack_ms = AA_HLC_MS(kp->last_acked_hlc);
            hlc_lag_ms = (self_ms > ack_ms) ? (long long)(self_ms - ack_ms) : 0;
        }
        if (kp->last_ack_mstime > 0) {
            last_ack_age_ms = (now > kp->last_ack_mstime) ? (long long)(now - kp->last_ack_mstime) : 0;
        }
    }
    if (link) {
        if (link->last_frame_recv_mstime > 0) {
            last_frame_recv_age_ms = (now > link->last_frame_recv_mstime)
                                         ? (long long)(now - link->last_frame_recv_mstime)
                                         : 0;
        }
        if (link->state == AA_PEER_STATE_NONE && link->next_connect_mstime > now) {
            next_connect_in_ms = (long long)(link->next_connect_mstime - now);
        }
    }

    if (out_bytes_behind) *out_bytes_behind = bytes_behind;
    if (out_hlc_lag_ms) *out_hlc_lag_ms = hlc_lag_ms;
    if (out_last_ack_age_ms) *out_last_ack_age_ms = last_ack_age_ms;
    if (out_last_frame_recv_age_ms) *out_last_frame_recv_age_ms = last_frame_recv_age_ms;
    if (out_next_connect_in_ms) *out_next_connect_in_ms = next_connect_in_ms;
}

void aaCommand(client *c) {
    /* Redact AUTH credentials before any validation so COMMANDLOG/MONITOR never leak secrets. */
    if (c->argc >= 6 && aaStrEq(c->argv[1], "peer") &&
        (aaStrEq(c->argv[2], "add") || aaStrEq(c->argv[2], "set"))) {
        for (int j = 5; j < c->argc; j++) {
            if (aaStrEq(c->argv[j], "AUTH")) {
                if (j + 1 < c->argc) redactClientCommandArgument(c, j + 1);
                if (j + 2 < c->argc) redactClientCommandArgument(c, j + 2);
                j += 2;
            }
        }
    }
    if (c->argc >= 2 && aaStrEq(c->argv[1], "status")) {
        if (c->argc != 2) {
            addReplyErrorObject(c, shared.syntaxerr);
            return;
        }
        mstime_t now = mstime();
        size_t peers_total = 0, peers_online = 0, peers_retired = 0, peers_missing_ack = 0;
        long long max_bytes_behind = -1, max_hlc_lag_ms = -1, max_last_ack_age_ms = -1;
        if (server.aa_peer_links) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_peer_links, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaPeerLink *link = ln->value;
                aaKnownPeer *kp = aaFindKnownPeerForLink(link);
                if (link->retired) {
                    peers_retired++;
                    continue;
                }
                peers_total++;
                if (link->state == AA_PEER_STATE_ONLINE) peers_online++;
                const char *as = aaPeerAckHealthState(link, kp, now);
                if (!strcmp(as, "missing")) peers_missing_ack++;
                long long bb = -1, hl = -1, aa_age = -1;
                aaComputePeerLagFields(link, kp, now, &bb, &hl, &aa_age, NULL, NULL);
                if (bb > max_bytes_behind) max_bytes_behind = bb;
                if (hl > max_hlc_lag_ms) max_hlc_lag_ms = hl;
                if (aa_age > max_last_ack_age_ms) max_last_ack_age_ms = aa_age;
            }
        }
        int fenced = aaIsNodeFenced();
        const char *st = "ok";
        if (fenced) st = "fenced";
        else if (server.aa_pull_pause_reasons != 0) st = "paused";
        else if (peers_online < peers_total || server.aa_restore_awaiting_hlc_sync) st = "degraded";

        char self_id[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&server.aa_shard_id, self_id);
        sds out = sdscatprintf(sdsempty(),
                               "status:%s\r\n"
                               "aa_enabled:%d\r\n"
                               "aa_deployment_id:%d\r\n"
                               "aa_shard_id:%s\r\n"
                               "role:%s\r\n"
                               "aa_fenced:%d\r\n"
                               "aa_hard_fenced:%d\r\n"
                               "aa_self_fenced_quorum_loss:%d\r\n"
                               "aa_restore_awaiting_hlc_sync:%d\r\n"
                               "aa_pull_pause_reasons:%u\r\n"
                               "peers_total:%zu\r\n"
                               "peers_online:%zu\r\n"
                               "peers_retired:%zu\r\n"
                               "peers_missing_ack:%zu\r\n"
                               "aa_active_fullsyncs:%d\r\n"
                               "max_bytes_behind:%lld\r\n"
                               "max_hlc_lag_ms:%lld\r\n"
                               "max_last_ack_age_ms:%lld\r\n"
                               "outbound_hold_bytes:%zu\r\n"
                               "aa_metadata_mem_total_bytes:%zu\r\n"
                               "aa_partial_mset_del_stall_total:%llu\r\n"
                               "aa_paused_icr_peer_count:%zu\r\n"
                               "aa_spoofed_admin_aaframe_total:%llu\r\n"
                               "aa_dropped_bad_dbid_total:%llu\r\n"
                               "aa_tls_cert_expiry_seconds:%lld\r\n",
                               st,
                               server.aa_enabled,
                               server.aa_deployment_id,
                               self_id,
                               iAmPrimary() ? "primary" : "replica",
                               fenced,
                               aaIsHardFenced(),
                               server.aa_self_fenced_quorum_loss,
                               server.aa_restore_awaiting_hlc_sync,
                               server.aa_pull_pause_reasons,
                               peers_total,
                               peers_online,
                               peers_retired,
                               peers_missing_ack,
                               server.aa_active_fullsyncs,
                               max_bytes_behind,
                               max_hlc_lag_ms,
                               max_last_ack_age_ms,
                               server.aa_outbound_hold_bytes,
                               aaComputeMetadataMemTotalBytes(),
                               (unsigned long long)server.aa_partial_mset_del_stall_total,
                               aaGetPausedIcrPeerCount(),
                               (unsigned long long)server.aa_spoofed_admin_aaframe_total,
                               (unsigned long long)server.aa_dropped_bad_dbid_total,
                               aaGetTlsCertExpirySeconds());
        addReplyBulkSds(c, out);
        return;
    }
    if (c->argc >= 2 && aaStrEq(c->argv[1], "info")) {
        if (c->argc != 2) {
            addReplyErrorObject(c, shared.syntaxerr);
            return;
        }
        size_t tombs = 0, ttl_metas = 0;
        size_t tomb_kv_bytes = 0, ttl_kv_bytes = 0;
        serverDb *db;
        forEachCreatedDb(db) {
            if (db->tombstones) tombs += kvstoreSize(db->tombstones);
            if (db->ttl_meta) ttl_metas += kvstoreSize(db->ttl_meta);
        }
        aaGetKvstoreOverheadBytes(&tomb_kv_bytes, &ttl_kv_bytes);
        size_t tomb_mem = atomic_load_explicit(&server.aa_tombstone_mem, memory_order_relaxed);
        size_t ttl_mem = atomic_load_explicit(&server.aa_ttl_meta_mem, memory_order_relaxed);
        size_t aa_obuf_mem = server.stat_clients_type_memory[CLIENT_TYPE_AA_PEER];
        size_t aa_meta_total = aaComputeMetadataMemTotalBytes();
        size_t retired_cnt = 0;
        if (server.aa_known_peers) {
            listIter rli;
            listNode *rln;
            listRewind(server.aa_known_peers, &rli);
            while ((rln = listNext(&rli)) != NULL) {
                aaKnownPeer *kp = rln->value;
                if (kp->retired) retired_cnt++;
            }
        }
        size_t rw_count = server.aa_retired_writers ? hashtableSize(server.aa_retired_writers) : 0;
        size_t rw_cap = aaGetRetiredWriterSoftCap();
        size_t rw_hard = AA_MAX_RETIRED_WRITERS_HARD;
        unsigned long long rw_util_pct = rw_cap ? (unsigned long long)((rw_count * 100ULL) / rw_cap) : 0ULL;
        size_t incomplete_writers = 0;
        if (server.aa_retired_writers) {
            hashtableIterator rwit;
            hashtableInitIterator(&rwit, server.aa_retired_writers, 0);
            void *rw_entry;
            while (hashtableNext(&rwit, &rw_entry)) {
                aaRetiredWriter *rw = rw_entry;
                if (rw->fold_incomplete_gen != 0 &&
                    ((server.aa_crdt_gc_sweep_gen > 0 && rw->fold_incomplete_gen == server.aa_crdt_gc_sweep_gen) ||
                     rw->fold_incomplete_gen == server.aa_crdt_gc_sweep_gen + 1)) {
                    incomplete_writers++;
                }
            }
            hashtableCleanupIterator(&rwit);
        }
        char self_uuid_str[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&server.aa_shard_id, self_uuid_str);
        sds vr = aaFormatVReplString(0);
        sds vrd = aaFormatVReplString(1);
        sds vr2 = aaFormatVRepl2String(0);
        const char *kind_str = (server.aa_shard_id.kind == AA_SHARD_ID_CLUSTER_HEX40)
                                   ? "cluster_hex40"
                                   : (server.aa_shard_id.kind == AA_SHARD_ID_UUID4 ? "uuid4" : "none");
        const char *epoch_src = server.cluster_enabled ? "cluster_config_epoch" : "standalone_persisted";
        sds info = sdscatprintf(sdsempty(),
                                "aa_enabled:%d\r\n"
                                "aa_proto_version:%d\r\n"
                                "aa_deployment_id:%d\r\n"
                                "aa_region_id:%d\r\n"
                                "aa_shard_id:%s\r\n"
                                "aa_shard_id_kind:%s\r\n"
                                "aa_epoch_source:%s\r\n"
                                "aa_origin_replid:%s\r\n"
                                "aa_origin_replid2:%s\r\n"
                                "aa_second_replid_offset:%llu\r\n"
                                "aa_failover_epoch:%llu\r\n"
                                "aa_prev_failover_epoch:%llu\r\n"
                                "aa_topology_fenced:%d\r\n"
                                "aa_duplicate_shard_id_total:%llu\r\n"
                                "aa_overflow_drop_total:%llu\r\n"
                                "aa_zombie_write_fenced:%d\r\n"
                                "aa_self_fenced_quorum_loss:%d\r\n"
                                "aa_quorum_heal_since_mstime:%lld\r\n"
                                "aa_restore_awaiting_hlc_sync:%d\r\n"
                                "last_hlc:%llu\r\n"
                                "local_borrowed_ms:%lld\r\n"
                                "borrow_stalls_total:%llu\r\n"
                                "skew_rejections_total:%llu\r\n"
                                "tombstone_count:%zu\r\n"
                                "tombstone_mem_bytes:%zu\r\n"
                                "tombstone_kvstore_bytes:%zu\r\n"
                                "ttl_meta_count:%zu\r\n"
                                "ttl_meta_mem_bytes:%zu\r\n"
                                "ttl_meta_kvstore_bytes:%zu\r\n"
                                "aa_dedup_mem_bytes:%zu\r\n"
                                "aa_clients_obuf_bytes:%zu\r\n"
                                "aa_metadata_mem_total_bytes:%zu\r\n"
                                "aa_pull_pause_reasons:%u\r\n"
                                "aa_oom_backpressure_events_total:%llu\r\n"
                                "aa_spoofed_admin_aaframe_total:%llu\r\n"
                                "aa_unexpected_evict_blocked_total:%llu\r\n"
                                "aa_tls_reloads_total:%llu\r\n"
                                "stable_horizon_hlc:%llu\r\n"
                                "applied_hlc_watermark:%llu\r\n"
                                "durable_hlc_watermark:%llu\r\n"
                                "lww_remote_won_total:%llu\r\n"
                                "lww_remote_lost_total:%llu\r\n"
                                "same_deployment_tie_total:%llu\r\n"
                                "same_region_tie_total:%llu\r\n"
                                "streams_retired_count:%zu\r\n"
                                "streams_retired_gc_total:%llu\r\n"
                                "retired_writers_count:%zu\r\n"
                                "retired_writers_cap:%zu\r\n"
                                "retired_writers_hard_cap:%zu\r\n"
                                "retired_writers_utilization_pct:%llu\r\n"
                                "crdt_fold_incomplete_writers:%zu\r\n"
                                "crdt_fold_incomplete_keys:%llu\r\n"
                                "crdt_archived_slots_total:%llu\r\n"
                                "frames_sent_total:%llu\r\n"
                                "frames_recv_total:%llu\r\n"
                                "aa_slot_filtered_total:%llu\r\n"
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
                                "aa_active_fullsyncs:%d\r\n"
                                "fullsync_load_slices:%llu\r\n"
                                "fullsync_load_keys:%llu\r\n"
                                "fullsync_load_max_slice_us:%llu\r\n"
                                "aa_dedup_evictions_total:%llu\r\n"
                                "aa_backlog_budget_exhausted_total:%llu\r\n"
                                "aa_hold_cap_reject_total:%llu\r\n"
                                "aa_hold_cap_overshoot_total:%llu\r\n"
                                "aa_fullsync_stalled_total:%llu\r\n"
                                "aa_crdt_apply_fail_total:%llu\r\n"
                                "aa_fullsync_backlog_evicted_total:%llu\r\n"
                                "aa_known_peers_cap_reject_total:%llu\r\n"
                                "aa_acked_origins_cap_reject_total:%llu\r\n"
                                "aa_dropped_bad_dbid_total:%llu\r\n"
                                "aa_partial_mset_del_stall_total:%llu\r\n"
                                "aa_paused_icr_peer_count:%zu\r\n"
                                "aa_tls_cert_expiry_seconds:%lld\r\n"
                                "v_repl:%s\r\n"
                                "v_repl_fsync:%s\r\n"
                                "v_repl2:%s\r\n",
                                server.aa_enabled,
                                server.aa_proto_version,
                                server.aa_deployment_id,
                                server.aa_deployment_id,
                                self_uuid_str,
                                kind_str,
                                epoch_src,
                                server.replid,
                                server.aa_origin_replid2[0] ? server.aa_origin_replid2 : "-",
                                (unsigned long long)server.aa_second_replid_offset,
                                (unsigned long long)aaCurrentEpoch(),
                                (unsigned long long)server.aa_prev_failover_epoch,
                                server.aa_topology_fenced,
                                (unsigned long long)server.aa_duplicate_shard_id_total,
                                (unsigned long long)server.aa_overflow_drop_total,
                                server.aa_zombie_write_fenced,
                                server.aa_self_fenced_quorum_loss,
                                server.aa_quorum_heal_since_mstime,
                                server.aa_restore_awaiting_hlc_sync,
                                (unsigned long long)server.aa_clock.last_hlc,
                                (long long)server.aa_clock.local_borrowed_ms,
                                (unsigned long long)server.aa_clock.borrow_stalls_total,
                                (unsigned long long)server.aa_clock.skew_rejections_total,
                                tombs,
                                tomb_mem,
                                tomb_kv_bytes,
                                ttl_metas,
                                ttl_mem,
                                ttl_kv_bytes,
                                server.aa_dedup_mem,
                                aa_obuf_mem,
                                aa_meta_total,
                                server.aa_pull_pause_reasons,
                                (unsigned long long)server.aa_oom_backpressure_events_total,
                                (unsigned long long)server.aa_spoofed_admin_aaframe_total,
                                (unsigned long long)server.aa_unexpected_evict_blocked_total,
                                (unsigned long long)server.aa_tls_reloads_total,
                                (unsigned long long)aaComputeStableHorizon(),
                                (unsigned long long)server.aa_applied_hlc_watermark,
                                (unsigned long long)server.aa_durable_hlc_watermark,
                                (unsigned long long)server.aa_lww_remote_won_total,
                                (unsigned long long)server.aa_lww_remote_lost_total,
                                (unsigned long long)server.aa_same_deployment_tie_total,
                                (unsigned long long)server.aa_same_deployment_tie_total,
                                retired_cnt,
                                (unsigned long long)server.aa_streams_retired_gc_total,
                                rw_count,
                                rw_cap,
                                rw_hard,
                                rw_util_pct,
                                incomplete_writers,
                                (unsigned long long)server.aa_crdt_fold_incomplete_keys,
                                (unsigned long long)server.aa_crdt_archived_slots_total,
                                (unsigned long long)server.aa_frames_sent_total,
                                (unsigned long long)server.aa_frames_recv_total,
                                (unsigned long long)server.aa_slot_filtered_total,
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
                                server.aa_active_fullsyncs,
                                (unsigned long long)aa_fullsync_load_slices,
                                (unsigned long long)aa_fullsync_load_keys,
                                (unsigned long long)aa_fullsync_load_max_slice_us,
                                (unsigned long long)server.aa_dedup_evictions_total,
                                (unsigned long long)server.aa_backlog_budget_exhausted_total,
                                (unsigned long long)server.aa_hold_cap_reject_total,
                                (unsigned long long)server.aa_hold_cap_overshoot_total,
                                (unsigned long long)server.aa_fullsync_stalled_total,
                                (unsigned long long)server.aa_crdt_apply_fail_total,
                                (unsigned long long)server.aa_fullsync_backlog_evicted_total,
                                (unsigned long long)server.aa_known_peers_cap_reject_total,
                                (unsigned long long)server.aa_acked_origins_cap_reject_total,
                                (unsigned long long)server.aa_dropped_bad_dbid_total,
                                (unsigned long long)server.aa_partial_mset_del_stall_total,
                                aaGetPausedIcrPeerCount(),
                                aaGetTlsCertExpirySeconds(),
                                vr,
                                vrd,
                                vr2);
        sds ffp = sdsempty();
        int ffp_first = 1;
        if (server.aa_known_peers) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_known_peers, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaKnownPeer *kp = ln->value;
                if (!aaShardIdIsValid(&kp->shard_id) || aaShardIdEq(&kp->shard_id, &server.aa_shard_id)) continue;
                if (kp->force_fullsync_persisted) {
                    char kp_uuid[AA_SHARD_ID_STR_MAX + 1];
                    aaShardIdToStr(&kp->shard_id, kp_uuid);
                    ffp = sdscatprintf(ffp, "%s%s", ffp_first ? "" : ",", kp_uuid);
                    ffp_first = 0;
                }
            }
        }
        sds osh = sdsempty();
        sds rsh = sdsempty();
        uint16_t seen_reg_stack[64];
        uint16_t *seen_regs = seen_reg_stack;
        size_t seen_reg_cnt = 0, seen_reg_cap = 64;
        osh = sdscatprintf(osh, "%s=%llu",
                           self_uuid_str, (unsigned long long)aaComputeOriginStableHorizon(&server.aa_shard_id));
        if (server.aa_deployment_id > 0) {
            seen_regs[seen_reg_cnt++] = (uint16_t)server.aa_deployment_id;
            rsh = sdscatprintf(rsh, "%d=%llu",
                               server.aa_deployment_id,
                               (unsigned long long)aaComputeDeploymentStableHorizon((uint16_t)server.aa_deployment_id));
        }
        if (server.aa_known_peers) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_known_peers, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaKnownPeer *kp = ln->value;
                if (!aaShardIdIsValid(&kp->shard_id) || aaShardIdEq(&kp->shard_id, &server.aa_shard_id)) continue;
                char kp_uuid[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&kp->shard_id, kp_uuid);
                osh = sdscatprintf(osh, ",%s=%llu",
                                   kp_uuid, (unsigned long long)aaComputeOriginStableHorizon(&kp->shard_id));
                if (kp->deployment_id > 0) {
                    int found = 0;
                    for (size_t ri = 0; ri < seen_reg_cnt; ri++) {
                        if (seen_regs[ri] == kp->deployment_id) { found = 1; break; }
                    }
                    if (!found) {
                        if (seen_reg_cnt == seen_reg_cap) {
                            size_t ncap = seen_reg_cap * 2;
                            uint16_t *nptr = zmalloc(ncap * sizeof(uint16_t));
                            memcpy(nptr, seen_regs, seen_reg_cnt * sizeof(uint16_t));
                            if (seen_regs != seen_reg_stack) zfree(seen_regs);
                            seen_regs = nptr;
                            seen_reg_cap = ncap;
                        }
                        seen_regs[seen_reg_cnt++] = kp->deployment_id;
                        if (sdslen(rsh) > 0) rsh = sdscatlen(rsh, ",", 1);
                        rsh = sdscatprintf(rsh, "%u=%llu",
                                           (unsigned)kp->deployment_id,
                                           (unsigned long long)aaComputeDeploymentStableHorizon(kp->deployment_id));
                    }
                }
            }
        }
        if (seen_regs != seen_reg_stack) zfree(seen_regs);
        info = sdscatprintf(info,
                            "force_fullsync_peers:%s\r\n"
                            "origin_stable_horizon:%s\r\n"
                            "deployment_stable_horizon:%s\r\n"
                            "region_stable_horizon:%s\r\n",
                            ffp_first ? "-" : ffp,
                            osh,
                            sdslen(rsh) ? rsh : "-",
                            sdslen(rsh) ? rsh : "-");
        sdsfree(ffp);
        sdsfree(osh);
        sdsfree(rsh);
        addReplyBulkSds(c, info);
        sdsfree(vr);
        sdsfree(vrd);
        sdsfree(vr2);
        return;
    }

    if (c->argc >= 2 && aaStrEq(c->argv[1], "meta")) {
        if (c->argc != 3) {
            addReplyErrorObject(c, shared.syntaxerr);
            return;
        }
        robj *o = dbFind(c->db, objectGetVal(c->argv[2]));
        if (!o) {
            uint64_t thlc = 0;
            uint16_t treg = 0;
            uint8_t tflags = 0;
            sds k = objectGetVal(c->argv[2]);
            if (aaTombstoneFind(c->db, k, sdslen(k), &thlc, &treg, &tflags)) {
                sds rep = sdscatprintf(sdsempty(), "tombstone hlc=%llu deployment=%u flags=%u",
                                       (unsigned long long)thlc, treg, tflags);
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
        uint16_t ttl_reg = 0;
        uint8_t persisted = 0;
        int has_ttl = aaTtlMetaFind(c->db, k, sdslen(k), &ttl_hlc, &ttl_reg, &persisted);
        sds rep = has_ttl
                      ? sdscatprintf(sdsempty(),
                                     "live hlc=%llu deployment=%u flags=%u ttl_hlc=%llu ttl_deployment=%u persisted=%u",
                                     (unsigned long long)km->hlc, km->deployment_id, km->flags,
                                     (unsigned long long)ttl_hlc, ttl_reg, persisted)
                      : sdscatprintf(sdsempty(), "live hlc=%llu deployment=%u flags=%u",
                                     (unsigned long long)km->hlc, km->deployment_id, km->flags);
        addReplyBulkSds(c, rep);
        return;
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "peer")) {
        if (aaStrEq(c->argv[2], "add") && c->argc >= 5) {
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            aaShardId peer_uuid;
            memset(&peer_uuid, 0, sizeof(peer_uuid));
            int has_uuid = 0;
            sds auth_user = NULL;
            sds auth_pass = NULL;
            int idx = 5;
            if (idx < c->argc && !aaStrEq(c->argv[idx], "AUTH")) {
                sds us = objectGetVal(c->argv[idx]);
                if (aaShardIdFromStr(us, sdslen(us), &peer_uuid) != C_OK || !aaShardIdIsValid(&peer_uuid)) {
                    addReplyError(c, "invalid peer shard_id");
                    return;
                }
                if (aaShardIdEq(&peer_uuid, &server.aa_shard_id)) {
                    addReplyError(c, "cannot add self shard_id as peer");
                    return;
                }
                if (aaIsShardIdRetired(&peer_uuid)) {
                    addReplyError(c, "-AARETIRED stream retired");
                    return;
                }
                has_uuid = 1;
                idx++;
            }
            if (idx < c->argc && aaStrEq(c->argv[idx], "AUTH")) {
                if (idx + 2 >= c->argc) {
                    addReplyErrorObject(c, shared.syntaxerr);
                    return;
                }
                auth_user = sdsdup(objectGetVal(c->argv[idx + 1]));
                auth_pass = sdsdup(objectGetVal(c->argv[idx + 2]));
                if (sdslen(auth_pass) == 0) {
                    aaSdsFreeSecure(auth_user);
                    aaSdsFreeSecure(auth_pass);
                    addReplyError(c, "password must be non-empty");
                    return;
                }
                idx += 3;
            }
            if (idx != c->argc) {
                aaSdsFreeSecure(auth_user);
                aaSdsFreeSecure(auth_pass);
                addReplyErrorObject(c, shared.syntaxerr);
                return;
            }
            const char *host = objectGetVal(c->argv[3]);
            if (server.aa_peer_links) {
                listIter dli;
                listNode *dln;
                listRewind(server.aa_peer_links, &dli);
                while ((dln = listNext(&dli)) != NULL) {
                    aaPeerLink *ex = dln->value;
                    if (aaHostEq(ex->host, host) && ex->port == (int)port) {
                        aaSdsFreeSecure(auth_user);
                        aaSdsFreeSecure(auth_pass);
                        addReplyError(c, "duplicate peer endpoint");
                        return;
                    }
                    if (has_uuid && ex->has_peer_uuid && aaShardIdEq(&ex->peer_shard_id, &peer_uuid)) {
                        aaSdsFreeSecure(auth_user);
                        aaSdsFreeSecure(auth_pass);
                        addReplyError(c, "duplicate peer shard_id");
                        return;
                    }
                }
            }
            size_t soft_cap = aaGetKnownPeersSoftCap();
            if (has_uuid) {
                if (!aaGetOrCreateKnownPeerEx(&peer_uuid, 0, 0, AA_KP_CAP_SOFT)) {
                    aaSdsFreeSecure(auth_user);
                    aaSdsFreeSecure(auth_pass);
                    addReplyError(c, "max known peers cap reached");
                    return;
                }
            } else if (server.aa_peer_links && listLength(server.aa_peer_links) >= soft_cap) {
                server.aa_known_peers_cap_reject_total++;
                aaSdsFreeSecure(auth_user);
                aaSdsFreeSecure(auth_pass);
                addReplyError(c, "max known peers cap reached");
                return;
            }

            aaPeerLink *link = zcalloc(sizeof(*link));
            link->host = sdsdup(objectGetVal(c->argv[3]));
            link->port = (int)port;
            if (has_uuid) {
                link->peer_shard_id = peer_uuid;
                link->has_peer_uuid = 1;
            }
            link->auth_user = auth_user;
            link->auth_pass = auth_pass;
            link->rdb_fd = -1;
            listAddNodeTail(server.aa_peer_links, link);
            aaConnectPeerLink(link);
            addReply(c, shared.ok);
            return;
        }
        if (aaStrEq(c->argv[2], "list")) {
            if (c->argc != 3) {
                addReplyErrorObject(c, shared.syntaxerr);
                return;
            }
            mstime_t now = mstime();
            addReplyArrayLen(c, listLength(server.aa_peer_links));
            listIter li;
            listNode *ln;
            listRewind(server.aa_peer_links, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaPeerLink *link = ln->value;
                aaKnownPeer *kp = aaFindKnownPeerForLink(link);
                char ustr[AA_SHARD_ID_STR_MAX + 1];
                if (link->has_peer_uuid && aaShardIdIsValid(&link->peer_shard_id)) {
                    aaShardIdToStr(&link->peer_shard_id, ustr);
                } else {
                    ustr[0] = '-';
                    ustr[1] = '\0';
                }
                long long bb = -1, hl = -1, aa_age = -1, fr_age = -1, nc_in = 0;
                aaComputePeerLagFields(link, kp, now, &bb, &hl, &aa_age, &fr_age, &nc_in);
                unsigned long long ctrl_sent = (unsigned long long)link->ctrl_bytes_sent_total;
                unsigned long long frame_sent = kp ? (unsigned long long)kp->frame_bytes_sent_total : 0ULL;
                unsigned long long total_sent = ctrl_sent + frame_sent;
                sds s = sdscatprintf(sdsempty(),
                                     "%s:%d shard_id=%s deployment=%u state=%d retired=%d last_error=%s ack_state=%s "
                                     "bytes_behind=%lld hlc_lag_ms=%lld last_ack_age_ms=%lld last_frame_recv_age_ms=%lld "
                                     "ctrl_bytes_sent_total=%llu frame_bytes_sent_total=%llu bytes_sent_total=%llu "
                                     "bytes_recv_total=%llu reconnect_count=%llu next_connect_in_ms=%lld "
                                     "remote_caps=0x%llx negotiated_caps=0x%llx",
                                     link->host, link->port, ustr, (unsigned)link->peer_deployment_id,
                                     (int)link->state, link->retired,
                                     (link->last_error && sdslen(link->last_error)) ? link->last_error : "none",
                                     aaPeerAckHealthState(link, kp, now),
                                     bb, hl, aa_age, fr_age,
                                     ctrl_sent, frame_sent, total_sent,
                                     (unsigned long long)link->bytes_recv_total,
                                     (unsigned long long)link->reconnect_count,
                                     nc_in,
                                     (unsigned long long)link->remote_caps,
                                     (unsigned long long)link->negotiated_caps);
                addReplyBulkSds(c, s);
            }
            return;
        }
        if (aaStrEq(c->argv[2], "del")) {
            if (c->argc != 5) {
                addReplyErrorObject(c, shared.syntaxerr);
                return;
            }
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            const char *host = objectGetVal(c->argv[3]);
            typedef struct aaDelKpSnap {
                aaKnownPeer *kp;
                int prev_active;
                int prev_fenced;
            } aaDelKpSnap;
            size_t link_cnt = server.aa_peer_links ? listLength(server.aa_peer_links) : 0;
            listNode **matched_nodes = link_cnt ? zcalloc(link_cnt * sizeof(*matched_nodes)) : NULL;
            aaDelKpSnap *snaps = link_cnt ? zcalloc(link_cnt * sizeof(*snaps)) : NULL;
            aaKnownPeer **unconn_kps = link_cnt ? zcalloc(link_cnt * sizeof(*unconn_kps)) : NULL;
            size_t matched_cnt = 0, snap_cnt = 0, unconn_cnt = 0;
            long long prev_eject = server.aa_last_eject_mstime;

            /* Pass 1: collect matched links and stage save-first fences on synced peers. */
            if (server.aa_peer_links) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_peer_links, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaPeerLink *link = ln->value;
                    if (!aaHostEq(link->host, host) || link->port != (int)port) continue;
                    matched_nodes[matched_cnt++] = ln;
                    aaKnownPeer *kp = aaFindKnownPeerForLink(link);
                    if (!kp || kp->retired) continue;
                    int is_synced = (kp->deployment_id != 0 || kp->has_direct_ack ||
                                     kp->reintegration_fenced || kp->force_fullsync_persisted ||
                                     aaFindVRepl(&kp->shard_id) != NULL);
                    if (is_synced) {
                        int seen = 0;
                        for (size_t i = 0; i < snap_cnt; i++) {
                            if (snaps[i].kp == kp) { seen = 1; break; }
                        }
                        if (!seen) {
                            snaps[snap_cnt].kp = kp;
                            snaps[snap_cnt].prev_active = kp->active_in_quorum;
                            snaps[snap_cnt].prev_fenced = kp->reintegration_fenced;
                            snap_cnt++;
                            kp->active_in_quorum = 0;
                            kp->reintegration_fenced = 1;
                            server.aa_last_eject_mstime = mstime();
                        }
                    } else {
                        int seen = 0;
                        for (size_t i = 0; i < unconn_cnt; i++) {
                            if (unconn_kps[i] == kp) { seen = 1; break; }
                        }
                        if (!seen) unconn_kps[unconn_cnt++] = kp;
                    }
                }
            }

            /* Pass 2: persist fences atomically before deleting any link; rollback all on failure. */
            if (snap_cnt > 0 && aaLineageConfSaveAtomic() != C_OK) {
                for (size_t i = 0; i < snap_cnt; i++) {
                    snaps[i].kp->active_in_quorum = snaps[i].prev_active;
                    snaps[i].kp->reintegration_fenced = snaps[i].prev_fenced;
                }
                server.aa_last_eject_mstime = prev_eject;
                zfree(matched_nodes);
                zfree(snaps);
                zfree(unconn_kps);
                addReplyError(c, "failed to persist peer fence to aa-lineage.conf");
                return;
            }

            /* Pass 3: free matched links and unreferenced never-connected known peers. */
            for (size_t i = 0; i < matched_cnt; i++) {
                aaPeerLink *link = matched_nodes[i]->value;
                aaFreePeerLink(link);
                listDelNode(server.aa_peer_links, matched_nodes[i]);
            }
            for (size_t i = 0; i < unconn_cnt; i++) {
                aaKnownPeer *kp = unconn_kps[i];
                int still_linked = 0;
                if (server.aa_peer_links) {
                    listIter li;
                    listNode *ln;
                    listRewind(server.aa_peer_links, &li);
                    while ((ln = listNext(&li)) != NULL) {
                        if (aaFindKnownPeerForLink(ln->value) == kp) {
                            still_linked = 1;
                            break;
                        }
                    }
                }
                if (!still_linked && server.aa_known_peers) {
                    listNode *kln = listSearchKey(server.aa_known_peers, kp);
                    if (kln) {
                        listDelNode(server.aa_known_peers, kln);
                        aaFreeKnownPeer(kp);
                    }
                }
            }
            if (snap_cnt > 0) {
                for (size_t i = 0; i < snap_cnt; i++) {
                    snaps[i].kp->pending_sync_gen = 0;
                }
                /* Abort in-flight FULLSYNC_AA senders for newly fenced peers so they
                 * cannot finish streaming and enter aa_outbound_peers post-fence. */
                if (server.aa_fullsync_senders) {
                    listIter fsli;
                    listNode *fsln;
                    listRewind(server.aa_fullsync_senders, &fsli);
                    while ((fsln = listNext(&fsli)) != NULL) {
                        aaFullSyncSender *s = fsln->value;
                        if (!s || s->aborted) continue;
                        for (size_t i = 0; i < snap_cnt; i++) {
                            if (aaShardIdEq(&s->peer_shard_id, &snaps[i].kp->shard_id)) {
                                client *peer = s->peer;
                                aaFullSyncSenderDestroy(s, AA_FS_KILL_ASYNC);
                                if (peer && !peer->flag.close_asap) freeClientAsync(peer);
                                break;
                            }
                        }
                    }
                }
                /* Disconnect stale pre-fence outbound push streams for newly fenced peers
                 * so they reconnect and complete FULLSYNC_AA + matching sync-gen ack. */
                if (server.aa_outbound_peers) {
                    listIter oli;
                    listNode *oln;
                    listRewind(server.aa_outbound_peers, &oli);
                    while ((oln = listNext(&oli)) != NULL) {
                        client *op = oln->value;
                        if (!op || op->flag.close_asap || !op->aa || !op->aa->has_peer_uuid) continue;
                        for (size_t i = 0; i < snap_cnt; i++) {
                            if (aaShardIdEq(&op->aa->peer_shard_id, &snaps[i].kp->shard_id)) {
                                freeClientAsync(op);
                                break;
                            }
                        }
                    }
                }
                serverLog(LL_NOTICE,
                          "AA: Fenced %zu synced peer(s) during AA PEER DEL %s:%ld; "
                          "run AA STREAM RETIRE <shard_uuid> for permanent decommission",
                          snap_cnt, host, port);
            }
            zfree(matched_nodes);
            zfree(snaps);
            zfree(unconn_kps);
            aaMaybeClearRestoreAwaitingHlcSync();
            addReply(c, matched_cnt > 0 ? shared.ok : shared.czero);
            return;
        }
        if (aaStrEq(c->argv[2], "set") && c->argc >= 5) {
            long port = 0;
            if (getRangeLongFromObjectOrReply(c, c->argv[4], 1, 65535, &port, NULL) != C_OK) return;
            const char *host = objectGetVal(c->argv[3]);
            aaPeerLink *target = NULL;
            if (server.aa_peer_links) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_peer_links, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaPeerLink *cand = ln->value;
                    if (aaHostEq(cand->host, host) && cand->port == (int)port) {
                        target = cand;
                        break;
                    }
                }
            }
            if (!target) {
                addReplyError(c, "peer not found");
                return;
            }
            if (target->retired) {
                addReplyError(c, "-AARETIRED stream retired");
                return;
            }
            if (c->argc == 5) {
                addReplyErrorObject(c, shared.syntaxerr);
                return;
            }
            int has_auth = 0, has_noauth = 0, has_reconnect = 0;
            sds new_user = NULL, new_pass = NULL;
            int idx = 5;
            while (idx < c->argc) {
                if (aaStrEq(c->argv[idx], "AUTH")) {
                    if (has_auth || has_noauth || idx + 2 >= c->argc) {
                        aaSdsFreeSecure(new_user);
                        aaSdsFreeSecure(new_pass);
                        addReplyErrorObject(c, shared.syntaxerr);
                        return;
                    }
                    sds u = objectGetVal(c->argv[idx + 1]);
                    sds p = objectGetVal(c->argv[idx + 2]);
                    if (sdslen(p) == 0) {
                        aaSdsFreeSecure(new_user);
                        aaSdsFreeSecure(new_pass);
                        addReplyError(c, "password must be non-empty; use NOAUTH to clear credentials");
                        return;
                    }
                    new_user = sdsdup(u);
                    new_pass = sdsdup(p);
                    has_auth = 1;
                    idx += 3;
                } else if (aaStrEq(c->argv[idx], "NOAUTH")) {
                    if (has_auth || has_noauth) {
                        aaSdsFreeSecure(new_user);
                        aaSdsFreeSecure(new_pass);
                        addReplyErrorObject(c, shared.syntaxerr);
                        return;
                    }
                    has_noauth = 1;
                    idx++;
                } else if (aaStrEq(c->argv[idx], "RECONNECT")) {
                    if (has_reconnect) {
                        aaSdsFreeSecure(new_user);
                        aaSdsFreeSecure(new_pass);
                        addReplyErrorObject(c, shared.syntaxerr);
                        return;
                    }
                    has_reconnect = 1;
                    idx++;
                } else {
                    aaSdsFreeSecure(new_user);
                    aaSdsFreeSecure(new_pass);
                    addReplyErrorObject(c, shared.syntaxerr);
                    return;
                }
            }
            int creds_changed = 0;
            if (has_auth) {
                aaSdsFreeSecure(target->auth_user);
                aaSdsFreeSecure(target->auth_pass);
                target->auth_user = new_user;
                target->auth_pass = new_pass;
                creds_changed = 1;
            } else if (has_noauth) {
                aaSdsFreeSecure(target->auth_user);
                aaSdsFreeSecure(target->auth_pass);
                target->auth_user = NULL;
                target->auth_pass = NULL;
                creds_changed = 1;
            }
            target->auth_backoff_ms = 0;
            target->next_connect_mstime = 0;
            target->last_connect_try = 0;
            if (creds_changed || has_reconnect) {
                aaPeerLinkResetConn(target);
            }
            addReply(c, shared.ok);
            return;
        }
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "stream")) {
        if (aaStrEq(c->argv[2], "list") && c->argc == 3) {
            size_t cnt = server.aa_known_peers ? listLength(server.aa_known_peers) : 0;
            addReplyArrayLen(c, cnt);
            if (server.aa_known_peers) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_known_peers, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaKnownPeer *kp = ln->value;
                    char ustr[AA_SHARD_ID_STR_MAX + 1];
                    aaShardIdToStr(&kp->shard_id, ustr);
                    sds s = sdscatprintf(sdsempty(),
                                         "shard_id=%s deployment=%u active=%d fenced=%d retired=%d retired_hlc=%llu acked_hlc=%llu",
                                         ustr,
                                         (unsigned)kp->deployment_id,
                                         kp->active_in_quorum,
                                         kp->reintegration_fenced,
                                         kp->retired,
                                         (unsigned long long)kp->retired_hlc,
                                         (unsigned long long)kp->last_acked_hlc);
                    addReplyBulkSds(c, s);
                }
            }
            return;
        }
        if (aaStrEq(c->argv[2], "retire") && c->argc == 4) {
            aaShardId uuid;
            sds us = objectGetVal(c->argv[3]);
            if (aaShardIdFromStr(us, sdslen(us), &uuid) != C_OK || !aaShardIdIsValid(&uuid)) {
                addReplyError(c, "invalid shard_id");
                return;
            }
            if (aaShardIdEq(&uuid, &server.aa_shard_id)) {
                addReplyError(c, "cannot retire self shard_id");
                return;
            }
            aaKnownPeer *kp = aaFindKnownPeer(&uuid);
            if (!kp) {
                addReplyError(c, "unknown shard_id");
                return;
            }
            if (kp->retired) {
                addReply(c, shared.ok);
                return;
            }
            if (server.aa_peer_links) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_peer_links, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaPeerLink *link = ln->value;
                    if (link->has_peer_uuid && aaShardIdEq(&link->peer_shard_id, &uuid) &&
                        (link->conn != NULL || link->icr_client != NULL || link->state != AA_PEER_STATE_NONE)) {
                        addReplyError(c, "peer link is still active; run AA PEER DEL first");
                        return;
                    }
                }
            }
            if (server.aa_outbound_peers) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_outbound_peers, &li);
                while ((ln = listNext(&li)) != NULL) {
                    client *cl = ln->value;
                    if (cl && cl->aa && cl->aa->has_peer_uuid && aaShardIdEq(&cl->aa->peer_shard_id, &uuid)) {
                        addReplyError(c, "outbound peer stream is still active; disconnect peer first");
                        return;
                    }
                }
            }

            int stalled = 0;
            uint64_t new_retired_hlc = aaNextLocalHlc(&stalled);
            if (stalled) {
                addReplyError(c, "HLC borrow exhausted");
                return;
            }
            if (kp->last_acked_hlc > new_retired_hlc) new_retired_hlc = kp->last_acked_hlc;
            aaOriginOffset *v = aaFindVRepl(&uuid);
            if (v && v->last_applied_hlc > new_retired_hlc) new_retired_hlc = v->last_applied_hlc;

            /* Collect deduplicated (deployment_id, epoch, replid_tag) candidates before single atomic persist. */
            aaRetireWriterCand *cands = NULL;
            size_t cand_cnt = 0, cand_cap = 0;
            uint16_t reg = kp->deployment_id;
            if (v && v->origin_replid[0]) {
                uint16_t vr = reg ? reg : v->deployment_id;
                aaCollectRetireCand(&cands, &cand_cnt, &cand_cap,
                                    vr, v->epoch, aaReplidTag64(v->origin_replid));
            }
            aaOriginBacklog *b = aaFindOriginBacklog(&uuid);
            if (b) {
                uint16_t br = reg ? reg : b->deployment_id;
                if (b->active_replid[0]) {
                    aaCollectRetireCand(&cands, &cand_cnt, &cand_cap,
                                        br, b->failover_epoch, aaReplidTag64(b->active_replid));
                }
                for (int hi = 0; hi < b->hist_count && hi < AA_LINEAGE_HISTORY_CAP; hi++) {
                    int hidx = (b->hist_head + hi) % AA_LINEAGE_HISTORY_CAP;
                    const aaLineageHistEntry *h = &b->history[hidx];
                    if (h->replid[0]) {
                        aaCollectRetireCand(&cands, &cand_cnt, &cand_cap,
                                            br, h->failover_epoch, aaReplidTag64(h->replid));
                    }
                }
            }
            if (kp->last_ack_replid[0]) {
                aaCollectRetireCand(&cands, &cand_cnt, &cand_cap,
                                    reg, kp->last_ack_epoch, aaReplidTag64(kp->last_ack_replid));
            }

            size_t new_needed = 0;
            size_t existing_cnt = 0;
            for (size_t i = 0; i < cand_cnt; i++) {
                if (aaFindRetiredWriter(cands[i].deployment_id, cands[i].epoch, cands[i].replid_tag)) {
                    existing_cnt++;
                } else {
                    new_needed++;
                }
            }
            size_t cur_len = server.aa_retired_writers ? hashtableSize(server.aa_retired_writers) : 0;
            size_t soft_cap = aaGetRetiredWriterSoftCap();
            if (cur_len + new_needed > soft_cap) {
                zfree(cands);
                serverLog(LL_WARNING, "AA: Retired writer registry full (%zu + %zu > %zu); refusing AA STREAM RETIRE",
                          cur_len, new_needed, soft_cap);
                addReplyError(c, "retired writer registry full");
                return;
            }

            aaRetireWriterCand *staged_keys = new_needed ? zmalloc(new_needed * sizeof(*staged_keys)) : NULL;
            size_t staged_cnt = 0;
            aaRetireExistingBackup *backups = existing_cnt ? zmalloc(existing_cnt * sizeof(*backups)) : NULL;
            size_t backup_cnt = 0;
            int stage_ok = 1;
            for (size_t i = 0; i < cand_cnt; i++) {
                aaRetiredWriter *ex = aaFindRetiredWriter(cands[i].deployment_id, cands[i].epoch, cands[i].replid_tag);
                if (ex) {
                    backups[backup_cnt].rw = ex;
                    backups[backup_cnt].prev_hlc = ex->retired_hlc;
                    backups[backup_cnt].prev_sweep_gen = ex->sweep_gen;
                    backup_cnt++;
                    if (new_retired_hlc > ex->retired_hlc) ex->retired_hlc = new_retired_hlc;
                    ex->sweep_gen = 0;
                } else {
                    if (aaRegisterRetiredWriter(cands[i].deployment_id, cands[i].epoch,
                                                cands[i].replid_tag, new_retired_hlc, AA_RW_CAP_SOFT, 0) != C_OK) {
                        stage_ok = 0;
                        break;
                    }
                    staged_keys[staged_cnt++] = cands[i];
                }
            }
            if (!stage_ok) {
                for (size_t i = 0; i < staged_cnt; i++) {
                    aaDeleteRetiredWriter(staged_keys[i].deployment_id, staged_keys[i].epoch, staged_keys[i].replid_tag);
                }
                for (size_t i = 0; i < backup_cnt; i++) {
                    backups[i].rw->retired_hlc = backups[i].prev_hlc;
                    backups[i].rw->sweep_gen = backups[i].prev_sweep_gen;
                }
                zfree(staged_keys);
                zfree(backups);
                zfree(cands);
                addReplyError(c, "retired writer registry full");
                return;
            }

            int prev_active = kp->active_in_quorum;
            int prev_fenced = kp->reintegration_fenced;
            int prev_force_ff = kp->force_fullsync_persisted;
            int prev_retired = kp->retired;
            uint64_t prev_retired_hlc = kp->retired_hlc;
            long long prev_eject = server.aa_last_eject_mstime;
            kp->active_in_quorum = 0;
            kp->reintegration_fenced = 0;
            kp->force_fullsync_persisted = 0;
            kp->retired = 1;
            kp->retired_hlc = new_retired_hlc;
            server.aa_last_eject_mstime = mstime();
            if (aaLineageConfSaveAtomic() != C_OK) {
                kp->active_in_quorum = prev_active;
                kp->reintegration_fenced = prev_fenced;
                kp->force_fullsync_persisted = prev_force_ff;
                kp->retired = prev_retired;
                kp->retired_hlc = prev_retired_hlc;
                server.aa_last_eject_mstime = prev_eject;
                for (size_t i = 0; i < staged_cnt; i++) {
                    aaDeleteRetiredWriter(staged_keys[i].deployment_id, staged_keys[i].epoch, staged_keys[i].replid_tag);
                }
                for (size_t i = 0; i < backup_cnt; i++) {
                    backups[i].rw->retired_hlc = backups[i].prev_hlc;
                    backups[i].rw->sweep_gen = backups[i].prev_sweep_gen;
                }
                zfree(staged_keys);
                zfree(backups);
                zfree(cands);
                addReplyError(c, "failed to persist stream retirement to aa-lineage.conf");
                return;
            }
            zfree(staged_keys);
            zfree(backups);
            sds writers_csv = aaFormatRetireWritersCsv(cands, cand_cnt);
            zfree(cands);
            char ret_sid_str[AA_SHARD_ID_STR_MAX + 1];
            char ret_dep_buf[16];
            char ret_hlc_buf[32];
            aaShardIdToStr(&uuid, ret_sid_str);
            int dlen = snprintf(ret_dep_buf, sizeof(ret_dep_buf), "%u", (unsigned)kp->deployment_id);
            int hlen = snprintf(ret_hlc_buf, sizeof(ret_hlc_buf), "%llu", (unsigned long long)new_retired_hlc);
            robj *sub_cmd = createStringObject("RETIRE", 6);
            robj *sub_sid = createStringObject(ret_sid_str, strlen(ret_sid_str));
            robj *sub_dep = createStringObject(ret_dep_buf, (size_t)dlen);
            robj *sub_hlc = createStringObject(ret_hlc_buf, (size_t)hlen);
            robj *sub_csv = createObject(OBJ_STRING, writers_csv);
            robj *sub[5] = {sub_cmd, sub_sid, sub_dep, sub_hlc, sub_csv};
            aaEmitFrame(AA_OP_STREAM_RETIRE, 0, 0, new_retired_hlc,
                        (uint16_t)server.aa_deployment_id, &server.aa_shard_id,
                        0, 0, 0, sub, 5);
            decrRefCount(sub_cmd);
            decrRefCount(sub_sid);
            decrRefCount(sub_dep);
            decrRefCount(sub_hlc);
            decrRefCount(sub_csv);
            if (server.aa_peer_links) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_peer_links, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaPeerLink *link = ln->value;
                    if (link->has_peer_uuid && aaShardIdEq(&link->peer_shard_id, &uuid)) {
                        link->retired = 1;
                    }
                }
            }
            aaMaybeClearRestoreAwaitingHlcSync();
            addReply(c, shared.ok);
            return;
        }
    }

    if (c->argc >= 3 && aaStrEq(c->argv[1], "eject") && c->argc == 3) {
        aaShardId uuid;
        sds us = objectGetVal(c->argv[2]);
        if (aaShardIdFromStr(us, sdslen(us), &uuid) != C_OK || !aaShardIdIsValid(&uuid)) {
            addReplyError(c, "invalid peer shard_uuid");
            return;
        }
        if (aaShardIdEq(&uuid, &server.aa_shard_id)) {
            addReplyError(c, "cannot eject self shard_uuid");
            return;
        }
        aaKnownPeer *kp = aaFindKnownPeer(&uuid);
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
        /* Snapshot all 5 fence flags so a failed atomic save leaves RAM fenced
         * in agreement with disk instead of unfencing a zombie node. */
        int prev_zwf = server.aa_zombie_write_fenced;
        int prev_dsf = server.aa_debug_sim_fenced;
        int prev_zf = server.aa_zombie_fenced;
        int prev_sfq = server.aa_self_fenced_quorum_loss;
        long long prev_qls = server.aa_quorum_loss_since_mstime;
        long long prev_qhs = server.aa_quorum_heal_since_mstime;
        int prev_rahs = server.aa_restore_awaiting_hlc_sync;
        server.aa_zombie_write_fenced = 0;
        server.aa_debug_sim_fenced = 0;
        server.aa_zombie_fenced = 0;
        server.aa_self_fenced_quorum_loss = 0;
        server.aa_quorum_loss_since_mstime = 0;
        server.aa_quorum_heal_since_mstime = 0;
        server.aa_restore_awaiting_hlc_sync = 0;
        if (aaLineageConfSaveAtomic() != C_OK) {
            server.aa_zombie_write_fenced = prev_zwf;
            server.aa_debug_sim_fenced = prev_dsf;
            server.aa_zombie_fenced = prev_zf;
            server.aa_self_fenced_quorum_loss = prev_sfq;
            server.aa_quorum_loss_since_mstime = prev_qls;
            server.aa_quorum_heal_since_mstime = prev_qhs;
            server.aa_restore_awaiting_hlc_sync = prev_rahs;
            addReplyError(c, "failed to persist aa-lineage.conf");
            return;
        }
        aaSetPullPauseReason(AA_PULL_PAUSE_FENCED, 0);
        addReply(c, shared.ok);
        return;
    }

    addReplyErrorObject(c, shared.syntaxerr);
}

void aaFetchMissingCommand(client *c) {
    if (!server.aa_enabled) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    if (aaCheckInboundPeerPrincipal(c, "AA_FETCH_MISSING") != C_OK) {
        return;
    }
    if (c->argc < 2) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    robj *key = c->argv[1];
    sds ksds = objectGetVal(key);
    robj *val = dbFind(c->db, ksds);
    if (!val) {
        uint64_t thlc = 0;
        uint16_t treg = 0;
        if (aaTombstoneFind(c->db, ksds, sdslen(ksds), &thlc, &treg, NULL)) {
            addReplyErrorFormat(c, "-AATOMBSTONE %llu %u", (unsigned long long)thlc, treg);
        } else {
            addReplyNull(c);
        }
        return;
    }
    if (val->type != OBJ_STRING) {
        addReplyError(c, "AA_FETCH_MISSING only supports string keys");
        return;
    }
    aaKeyMeta *km = aaGetKeyMeta(val);
    addReplyArrayLen(c, 3);
    addReplyBulkLongLong(c, km ? (long long)km->hlc : 0);
    addReplyBulkLongLong(c, km ? km->deployment_id : 0);
    addReplyBulk(c, val);
}

void psyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    if (aaCheckInboundPeerPrincipal(c, "PSYNC_AA") != C_OK) {
        return;
    }
    if (!iAmPrimary()) {
        addReplyError(c, "PSYNC_AA is only allowed on primary");
        return;
    }
    if (aaIsNodeFenced()) {
        if (aaIsHardFenced()) {
            freeClientAsync(c);
        } else {
            static const char qsf_msg[] = "-TRYAGAIN quorum self-fenced\r\n";
            aaWritePeerProto(c, qsf_msg, sizeof(qsf_msg) - 1);
            c->flag.close_after_reply = 1;
        }
        return;
    }
    aaCheckClusterTopology();
    if (aaIsTopologyFenced()) {
        static const char topo_msg[] = "-DUPLICATE_SHARD_ID intra-deployment multi-primary\r\n";
        aaWritePeerProto(c, topo_msg, sizeof(topo_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }
    if (!c->aa || !c->aa->has_peer_uuid || c->aa->peer_deployment_id == 0) {
        addReplyError(c, "REPLCONF aa-peer and deployment-id (or region-id) required before PSYNC_AA");
        return;
    }
    if (c->argc < 3) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    aaShardId peer_uuid;
    sds arg1 = objectGetVal(c->argv[1]);
    if (aaShardIdFromStr(arg1, sdslen(arg1), &peer_uuid) != C_OK || !aaShardIdIsValid(&peer_uuid)) {
        addReplyError(c, "invalid peer shard_id");
        return;
    }
    aaClientState *aas = c->aa;
    if (!aaShardIdEq(&peer_uuid, &aas->peer_shard_id)) {
        addReplyError(c, "peer shard_id mismatch with REPLCONF");
        return;
    }

    int count_idx = 2;
    uint64_t peer_epoch = 0;
    int has_peer_epoch = 0;
    if (c->argc >= 5 && aaIsHex40(objectGetVal(c->argv[2]), sdslen(objectGetVal(c->argv[2]))) &&
        aaParseU64(objectGetVal(c->argv[3]), sdslen(objectGetVal(c->argv[3])), &peer_epoch) == C_OK) {
        aaCopyReplid(aas->peer_replid, objectGetVal(c->argv[2]));
        aas->peer_epoch = peer_epoch;
        has_peer_epoch = 1;
        count_idx = 4;
    }
    /* Check cross-deployment shard_id collisions before self zombie-epoch fencing.
     * Zombie-fence checks compare shard_id (never deployment_id) because multiple
     * active shards in the same deployment legitimately share deployment_id with
     * independent failover epochs. */
    aaKnownPeer *existing_kp = aaFindKnownPeer(&peer_uuid);
    if ((aaShardIdEq(&peer_uuid, &server.aa_shard_id) && aas->peer_deployment_id != (uint16_t)server.aa_deployment_id) ||
        (existing_kp && existing_kp->deployment_id != 0 && existing_kp->deployment_id != aas->peer_deployment_id)) {
        server.aa_duplicate_shard_id_total++;
        char pstr[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&peer_uuid, pstr);
        serverLog(LL_WARNING, "AA: Rejecting sync due to cross-deployment duplicate shard_id=%s deployment=%u",
                  pstr, (unsigned)aas->peer_deployment_id);
        static const char dup_msg[] = "-DUPLICATE_SHARD_ID cross-deployment shard_id collision\r\n";
        aaWritePeerProto(c, dup_msg, sizeof(dup_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }
    if (aaShardIdEq(&peer_uuid, &server.aa_shard_id)) {
        if (has_peer_epoch && peer_epoch > aaCurrentEpoch()) {
            if ((!c->conn || !connIsTLS(c->conn)) &&
                (!server.aa_peer_user || server.aa_peer_user[0] == '\0')) {
                addReplyError(c, "-NOPERM self-shard zombie fence requires TLS mTLS or configured aa-peer-user");
                return;
            }
            server.aa_zombie_write_fenced = 1;
            server.aa_zombie_fenced = 1;
            sds zerr = sdscatprintf(sdsempty(), "-AAFENCED_ZOMBIE %d %llu\r\n",
                                    server.aa_deployment_id, (unsigned long long)peer_epoch);
            aaWritePeerProto(c, zerr, sdslen(zerr));
            sdsfree(zerr);
            c->flag.close_after_reply = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
            }
            return;
        }
        addReplyError(c, "cannot sync with self shard_id");
        return;
    }
    if (aaIsShardIdRetired(&peer_uuid)) {
        static const char retired_msg[] = "-AARETIRED stream retired\r\n";
        aaWritePeerProto(c, retired_msg, sizeof(retired_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }
    if (count_idx >= c->argc) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    aaKnownPeer *kp = aaGetOrCreateKnownPeerEx(&peer_uuid, aas->peer_deployment_id, 0, AA_KP_CAP_SOFT);
    if (!kp) {
        static const char cap_msg[] = "-ERR max known peers cap reached\r\n";
        aaWritePeerProto(c, cap_msg, sizeof(cap_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }


    if (!strcasecmp(objectGetVal(c->argv[count_idx]), "?")) {
        const char *fs_err = NULL;
        if (!aaCanStartFullSync(c, &fs_err)) {
            if (fs_err) {
                aaWritePeerProto(c, fs_err, strlen(fs_err));
            } else if (!c->conn) {
                freeClientAsync(c);
            }
            return;
        }
        uint64_t sync_gen = 0;
        if (kp->reintegration_fenced) {
            sync_gen = aaBumpPendingSyncGen(kp);
            if (sync_gen == 0) {
                freeClientAsync(c);
                return;
            }
        }
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c, aas->peer_has_slots ? aas->peer_slots : NULL, "SYNC", sync_gen);
        return;
    }

    if (kp->reintegration_fenced || kp->force_fullsync_persisted) {
        const char *fenced_msg = "-AAFENCED FULLSYNC_AA required\r\n";
        aaWritePeerProto(c, fenced_msg, strlen(fenced_msg));
        return;
    }

    long long n_pairs = 0;
    if (getLongLongFromObject(c->argv[count_idx], &n_pairs) != C_OK || n_pairs < 0 ||
        c->argc < count_idx + 1 + n_pairs) {
        const char *fs_err = NULL;
        if (!aaCanStartFullSync(c, &fs_err)) {
            if (fs_err) aaWritePeerProto(c, fs_err, strlen(fs_err));
            else if (!c->conn) freeClientAsync(c);
            return;
        }
        aaSendFullSyncRdb(c, aas->peer_has_slots ? aas->peer_slots : NULL, "SYNC", 0);
        return;
    }

    aaOriginBacklog *self_b = aaFindOriginBacklog(&server.aa_shard_id);
    uint64_t req_self_off = 0;
    uint64_t req_self_epoch = 0;
    char req_self_replid[AA_REPLID_SIZE + 1] = {0};
    int found_self = 0;
    int need_fullsync = 0;
    const char *fs_mode = "SYNC";

    typedef struct aaPsyncOriginReq {
        aaShardId shard_id;
        uint64_t req_off;
    } aaPsyncOriginReq;
    aaPsyncOriginReq req_origins_stack[64];
    aaPsyncOriginReq *req_origins = req_origins_stack;
    size_t req_origin_cnt = 0, req_origin_cap = 64;

    for (int i = 0; i < n_pairs; i++) {
        aaShardId u;
        uint64_t ep = 0, off = 0;
        char r[AA_REPLID_SIZE + 1];
        if (aaParseOriginTripleArg(objectGetVal(c->argv[count_idx + 1 + i]), &u, r, &ep, &off) != C_OK) {
            need_fullsync = 1;
            break;
        }
        if (aaShardIdEq(&u, &server.aa_shard_id)) {
            if (found_self) {
                need_fullsync = 1;
                fs_mode = "SYNC";
                break;
            }
            req_self_off = off;
            req_self_epoch = ep;
            memcpy(req_self_replid, r, sizeof(r));
            found_self = 1;
        } else {
            int dup_origin = 0;
            for (size_t ri = 0; ri < req_origin_cnt; ri++) {
                if (aaShardIdEq(&req_origins[ri].shard_id, &u)) {
                    dup_origin = 1;
                    break;
                }
            }
            if (dup_origin) {
                need_fullsync = 1;
                fs_mode = "SYNC";
                break;
            }
            if (req_origin_cnt >= req_origin_cap) {
                size_t ncap = req_origin_cap * 2;
                aaPsyncOriginReq *nreqs = zmalloc(ncap * sizeof(*nreqs));
                memcpy(nreqs, req_origins, req_origin_cnt * sizeof(*nreqs));
                if (req_origins != req_origins_stack) zfree(req_origins);
                req_origins = nreqs;
                req_origin_cap = ncap;
            }
            req_origins[req_origin_cnt].shard_id = u;
            req_origins[req_origin_cnt].req_off = off;
            req_origin_cnt++;
            aaOriginBacklog *ob = aaFindOriginBacklog(&u);
            if (ob != NULL) {
                int r_nonzero = (r[0] != '\0' && !aaIsAllZeroHex40(r));
                if (off > ob->end_offset || off < ob->start_offset || !aaBacklogHasBoundary(ob, off)) {
                    need_fullsync = 1;
                } else if (!r_nonzero) {
                    if (off > 0) {
                        need_fullsync = 1;
                        fs_mode = "SYNC";
                    }
                } else if (!aaBacklogMatchesLineage(ob, r, ep, off)) {
                    need_fullsync = 1;
                    fs_mode = "FORK";
                    server.aa_fork_detected_total++;
                }
            } else {
                /* Without an in-memory replay backlog (e.g. after restart), fail
                 * closed against persisted aa_v_repl instead of silently continuing. */
                aaOriginOffset *fv = aaFindVRepl(&u);
                int r_nonzero = (r[0] != '\0' && !aaIsAllZeroHex40(r));
                int fv_nonzero = (fv && fv->origin_replid[0] != '\0' && !aaIsAllZeroHex40(fv->origin_replid));
                if (off == 0) {
                    if (fv != NULL) {
                        int r_mismatch = (r_nonzero && fv_nonzero && strcmp(r, fv->origin_replid) != 0);
                        if (fv->offset > 0 || fv->epoch != ep || r_mismatch) {
                            need_fullsync = 1;
                            if (fv->epoch == ep && r_mismatch) {
                                fs_mode = "FORK";
                                server.aa_fork_detected_total++;
                            }
                        }
                    }
                } else {
                    if (fv == NULL) {
                        need_fullsync = 1;
                    } else if (fv->epoch != ep ||
                               (r_nonzero && fv_nonzero && strcmp(r, fv->origin_replid) != 0) ||
                               (r_nonzero != fv_nonzero)) {
                        need_fullsync = 1;
                        if (fv->epoch == ep && r_nonzero && fv_nonzero && strcmp(r, fv->origin_replid) != 0) {
                            fs_mode = "FORK";
                            server.aa_fork_detected_total++;
                        }
                    } else if (fv->offset != off) {
                        need_fullsync = 1;
                    }
                }
            }
        }
    }

    if (!need_fullsync && server.aa_v_repl) {
        /* Reject +CONTINUE_AA when the peer omits a non-self, non-peer, non-retired
         * origin whose replay backlog is absent or starts after offset 0. */
        listIter vli;
        listNode *vln;
        listRewind(server.aa_v_repl, &vli);
        while ((vln = listNext(&vli)) != NULL) {
            aaOriginOffset *fv = vln->value;
            if (!fv || !aaShardIdIsValid(&fv->shard_id) || fv->offset == 0) continue;
            if (aaShardIdEq(&fv->shard_id, &server.aa_shard_id) ||
                aaShardIdEq(&fv->shard_id, &peer_uuid) ||
                aaIsShardIdRetired(&fv->shard_id)) {
                continue;
            }
            aaOriginBacklog *ob = aaFindOriginBacklog(&fv->shard_id);
            if (ob != NULL && ob->start_offset == 0) continue;
            int seen = 0;
            for (size_t si = 0; si < req_origin_cnt; si++) {
                if (aaShardIdEq(&req_origins[si].shard_id, &fv->shard_id)) { seen = 1; break; }
            }
            if (!seen) {
                need_fullsync = 1;
                fs_mode = "SYNC";
                break;
            }
        }
    }
    if (!need_fullsync && server.aa_origin_backlogs) {
        listIter bli;
        listNode *bln;
        listRewind(server.aa_origin_backlogs, &bli);
        while ((bln = listNext(&bli)) != NULL) {
            aaOriginBacklog *ob = bln->value;
            if (!ob || ob->start_offset == 0) continue;
            if (aaShardIdEq(&ob->shard_id, &server.aa_shard_id) ||
                aaShardIdEq(&ob->shard_id, &peer_uuid) ||
                aaIsShardIdRetired(&ob->shard_id)) {
                continue;
            }
            int seen = 0;
            for (size_t si = 0; si < req_origin_cnt; si++) {
                if (aaShardIdEq(&req_origins[si].shard_id, &ob->shard_id)) { seen = 1; break; }
            }
            if (!seen) {
                need_fullsync = 1;
                fs_mode = "SYNC";
                break;
            }
        }
    }

    if (self_b != NULL) {
        int self_r_nonzero = (req_self_replid[0] != '\0' && !aaIsAllZeroHex40(req_self_replid));
        if (!found_self || !aaBacklogHasBoundary(self_b, req_self_off)) {
            need_fullsync = 1;
        } else if (!self_r_nonzero) {
            if (req_self_off > 0) {
                need_fullsync = 1;
                fs_mode = "SYNC";
            }
        } else if (!aaBacklogMatchesLineage(self_b, req_self_replid, req_self_epoch, req_self_off)) {
            need_fullsync = 1;
            fs_mode = "FORK";
            server.aa_fork_detected_total++;
        }
    } else {
        aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
        if ((found_self && req_self_off > 0) || (sv && sv->offset > 0 && !found_self)) {
            need_fullsync = 1;
            fs_mode = "SYNC";
        }
    }

    /* Gate AA_OP_MULTI (0x09) replay across self, requested, unseen foreign (req_off=0),
     * and forked-sibling (req_off=0) backlogs: fall back to snapshot FULLSYNC_AA so
     * legacy peers never wedge in an infinite -AA_CAP_REQUIRED reconnect loop. */
    int peer_has_multi = (aas->peer_has_caps && (aas->peer_negotiated_caps & AA_CAP_MULTI) != 0);
    int multi_cap_blocked = 0;
    if (!need_fullsync && !peer_has_multi) {
        if (self_b && self_b->multi_high_end_offset > req_self_off) {
            need_fullsync = 1;
            fs_mode = "SYNC";
            multi_cap_blocked = 1;
        }
        if (!need_fullsync && server.aa_origin_backlogs) {
            listIter mli;
            listNode *mln;
            listRewind(server.aa_origin_backlogs, &mli);
            while ((mln = listNext(&mli)) != NULL) {
                aaOriginBacklog *ob = mln->value;
                if (!ob || aaShardIdEq(&ob->shard_id, &server.aa_shard_id)) continue;
                int is_forked_sib = 0;
                if (aaShardIdEq(&ob->shard_id, &peer_uuid)) {
                    if (!aas->peer_replid[0] || !strcmp(ob->active_replid, aas->peer_replid)) continue;
                    is_forked_sib = 1;
                }
                uint64_t roff = 0;
                if (!is_forked_sib) {
                    for (size_t ri = 0; ri < req_origin_cnt; ri++) {
                        if (aaShardIdEq(&req_origins[ri].shard_id, &ob->shard_id)) {
                            roff = req_origins[ri].req_off;
                            break;
                        }
                    }
                }
                if (ob->multi_high_end_offset > roff) {
                    need_fullsync = 1;
                    fs_mode = "SYNC";
                    multi_cap_blocked = 1;
                    break;
                }
            }
        }
    }

    if (need_fullsync) {
        if (req_origins != req_origins_stack) zfree(req_origins);
        const char *fs_err = NULL;
        if (!aaCanStartFullSync(c, &fs_err)) {
            if (multi_cap_blocked) {
                static const char cap_err[] = "-AA_CAP_REQUIRED AA_CAP_MULTI\r\n";
                aaWritePeerProto(c, cap_err, sizeof(cap_err) - 1);
                c->flag.close_after_reply = 1;
            } else if (fs_err) {
                aaWritePeerProto(c, fs_err, strlen(fs_err));
            } else if (!c->conn) {
                freeClientAsync(c);
            }
            return;
        }
        if (!strcmp(fs_mode, "FORK")) aaTriggerReverseForkPull(&peer_uuid, aas->peer_deployment_id);
        uint64_t sync_gen = 0;
        if (kp->reintegration_fenced) {
            sync_gen = aaBumpPendingSyncGen(kp);
            if (sync_gen == 0) {
                freeClientAsync(c);
                return;
            }
        }
        kp->last_ack_mstime = mstime();
        aaSendFullSyncRdb(c, aas->peer_has_slots ? aas->peer_slots : NULL, fs_mode, sync_gen);
        return;
    }

    c->flag.icr_peer = 1;
    c->flag.aa_outbound_peer = 1;
    c->flag.reply_off = 1;
    kp->active_in_quorum = 1;
    kp->last_ack_mstime = mstime();
    char self_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&server.aa_shard_id, self_uuid_str);
    sds reply = sdscatprintf(sdsempty(), "+CONTINUE_AA %s %s %llu 1 %s:%s:%llu:%llu\r\n",
                             self_uuid_str,
                             server.replid,
                             (unsigned long long)aaCurrentEpoch(),
                             self_uuid_str,
                             server.replid,
                             (unsigned long long)aaCurrentEpoch(),
                             (unsigned long long)req_self_off);
    aaWritePeerProto(c, reply, sdslen(reply));
    sdsfree(reply);

    /* Cap replay at durable_offset when fsync-gated. */
    if (self_b != NULL) {
        uint64_t replay_cap = self_b->end_offset;
        if (aaIsFsyncGated()) {
            aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
            replay_cap = sv ? sv->durable_offset : 0;
            if (replay_cap > self_b->end_offset) replay_cap = self_b->end_offset;
        }
        if (replay_cap > req_self_off) {
            if (aaReplayBacklogFromOffset(self_b, c, kp, req_self_off, replay_cap, 1, kp->deployment_id) != C_OK) {
                if (req_origins != req_origins_stack) zfree(req_origins);
                return;
            }
        }
    }

    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            if (aaShardIdEq(&b->shard_id, &server.aa_shard_id)) continue;
            int is_forked_sibling = 0;
            if (aaShardIdEq(&b->shard_id, &peer_uuid)) {
                /* Do not skip forked sibling streams whose active_replid differs from peer_replid. */
                if (!aas->peer_replid[0] || !strcmp(b->active_replid, aas->peer_replid)) continue;
                is_forked_sibling = 1;
                if (b->start_offset > 0) {
                    server.aa_fork_orphan_ring_evicted_total++;
                    char bu[AA_SHARD_ID_STR_MAX + 1];
                    aaShardIdToStr(&b->shard_id, bu);
                    serverLog(LL_WARNING, "AA: Forked orphan ring wrapped (start_offset=%llu) for uuid=%s replid=%s; replaying surviving tail",
                              (unsigned long long)b->start_offset, bu, b->active_replid);
                }
            }
            uint64_t replay_cap = b->end_offset;
            if (aaIsFsyncGated()) {
                aaOriginOffset *fv = aaFindVRepl(&b->shard_id);
                if (!fv || fv->epoch != b->failover_epoch ||
                    strcmp(fv->origin_replid, b->active_replid) != 0) {
                    replay_cap = 0;
                } else if (fv->durable_offset < replay_cap) {
                    replay_cap = fv->durable_offset;
                }
            }
            int in_req = 0;
            uint64_t req_off = 0;
            if (!is_forked_sibling) {
                for (size_t ri = 0; ri < req_origin_cnt; ri++) {
                    if (aaShardIdEq(&req_origins[ri].shard_id, &b->shard_id)) {
                        in_req = 1;
                        req_off = req_origins[ri].req_off;
                        break;
                    }
                }
            }
            int rrc;
            if (is_forked_sibling) {
                size_t replayed = 0;
                rrc = aaBacklogReplayForkedSibling(b, c, kp, kp->deployment_id, replay_cap, &replayed);
                if (rrc == C_OK && replayed > 0) server.aa_fork_sibling_merged_total++;
            } else if (in_req) {
                rrc = aaReplayBacklogFromOffset(b, c, kp, req_off, replay_cap, 0, kp->deployment_id);
            } else {
                rrc = aaBacklogReplayOtherUnseen(b, c, kp, kp->deployment_id, replay_cap);
            }
            if (rrc != C_OK) {
                if (req_origins != req_origins_stack) zfree(req_origins);
                return;
            }
        }
    }
    if (req_origins != req_origins_stack) zfree(req_origins);

    if (listSearchKey(server.aa_outbound_peers, c) == NULL) {
        listAddNodeTail(server.aa_outbound_peers, c);
    }
}

static void aaReemitOrphanFrame(serverDb *db,
                                const aaFrameHdrV4 *h,
                                uint64_t prev_hlc,
                                uint64_t val_hlc,
                                robj **sub_argv,
                                int sub_argc) {
    uint16_t rec_flags = (uint16_t)((h->flags & ~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW)) |
                                    AA_FLAG_SPLIT_RECONCILED);
    if ((h->op_type == AA_OP_CRDT_DELTA || h->op_type == AA_OP_CRDT_STATE) && sub_argc >= 1) {
        /* Re-emit orphan CRDT mutations as idempotent AA_OP_CRDT_STATE so every
         * writer's exact (deployment_id, author_epoch, replid_tag) travels inside the
         * state payload regardless of the relay's (epoch, replid) envelope. */
        robj *key_obj = sub_argv[0];
        robj *live = dbFind(db, objectGetVal(key_obj));
        if (!live) return;
        uint8_t cid = 0;
        sds state_sds = aaCrdtEncodeObjStateForAA(live, &cid);
        if (!state_sds) return;
        robj *state_obj = createStringObject(state_sds, sdslen(state_sds));
        sdsfree(state_sds);
        uint16_t crdt_flags = (uint16_t)AA_FRAME_SET_CRDT_TYPE(rec_flags, cid);
        long long exp = objectGetExpire(live);
        if (exp >= 0) {
            robj *pxat_obj = createStringObjectFromLongLong(exp);
            robj *state_argv[4] = {key_obj, state_obj, shared.pxat, pxat_obj};
            aaEmitFrame(AA_OP_CRDT_STATE, h->dbid, crdt_flags, h->hlc,
                        h->deployment_id, &server.aa_shard_id, 0, 0, 0, state_argv, 4);
            decrRefCount(pxat_obj);
        } else {
            robj *state_argv[2] = {key_obj, state_obj};
            aaEmitFrame(AA_OP_CRDT_STATE, h->dbid, crdt_flags, h->hlc,
                        h->deployment_id, &server.aa_shard_id, 0, 0, 0, state_argv, 2);
        }
        decrRefCount(state_obj);
        return;
    }
    /* Non-CRDT ops preserve original author deployment_id for LWW/tombstone tie-break. */
    aaEmitFrame(h->op_type, h->dbid, rec_flags, h->hlc,
                h->deployment_id, &server.aa_shard_id,
                0, prev_hlc, val_hlc, sub_argv, sub_argc);
}

static void aaFailIcrPeerApply(client *c,
                               const aaShardId *sid,
                               uint64_t origin_offset,
                               uint64_t hlc,
                               uint8_t op_type,
                               uint8_t crdt_id,
                               int is_maintenance,
                               int count_apply_fail,
                               const char *reason) {
    char ss[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(sid, ss);
    if (count_apply_fail) server.aa_crdt_apply_fail_total++;
    serverLog(LL_WARNING,
              "AA: Closing icr_peer on CRDT apply failure (reason=%s shard_id=%s origin_offset=%llu hlc=%llu op=%u crdt_id=%u maint=%d)",
              reason ? reason : "unknown", ss,
              (unsigned long long)origin_offset,
              (unsigned long long)hlc,
              (unsigned)op_type, (unsigned)crdt_id, is_maintenance);
    if (c && c->aa && c->aa->peer_link) {
        aaPeerLink *pl = c->aa->peer_link;
        if (pl->recv_buf) sdsclear(pl->recv_buf);
        long long bo = aaNextJitteredBackoff(&pl->apply_fail_backoff_ms);
        pl->next_connect_mstime = mstime() + bo;
        if (count_apply_fail) {
            if (sid && aaShardIdEq(sid, &pl->last_fail_shard_id) && origin_offset == pl->last_fail_offset) {
                pl->consecutive_apply_fails++;
            } else {
                if (sid) pl->last_fail_shard_id = *sid;
                else memset(&pl->last_fail_shard_id, 0, sizeof(pl->last_fail_shard_id));
                pl->last_fail_offset = origin_offset;
                pl->consecutive_apply_fails = 1;
            }
            if (pl->consecutive_apply_fails >= AA_MAX_APPLY_FAIL_RETRIES) {
                pl->force_fullsync = 1;
                serverLog(LL_WARNING,
                          "AA: Escalating peer %s:%d to RAM-only FULLSYNC_AA after %u consecutive apply failures at offset=%llu",
                          pl->host, pl->port, pl->consecutive_apply_fails, (unsigned long long)origin_offset);
            }
        } else if (pl->consecutive_apply_fails == 0) {
            if (sid) pl->last_fail_shard_id = *sid;
            else memset(&pl->last_fail_shard_id, 0, sizeof(pl->last_fail_shard_id));
            pl->last_fail_offset = origin_offset;
        }
        aaSetLinkError(pl, aaFindKnownPeerForLink(pl), reason ? reason : "crdt-apply-failed");
    }
    if (c) freeClientAsync(c);
}

static int aaApplySingleSubOp(client *c,
                                serverDb *db,
                                const aaFrameHdrV4 *outer_hdr,
                                uint8_t op_type,
                                uint8_t crdt_type_id,
                                uint16_t sub_flags,
                                const aaShardId *hdr_sid,
                                const char *replid_str,
                                uint64_t prev_hlc,
                                uint64_t val_hlc,
                                int is_maintenance,
                                int is_aof_replay,
                                int is_local_ha_repl,
                                robj **sub_argv,
                                int sub_argc,
                                robj **predecoded_restore,
                                long long predecoded_rttl) {
    if (op_type == AA_OP_CRDT_DELTA || op_type == AA_OP_CRDT_STATE) {
        aaFrameHdrV4 sub_hdr = *outer_hdr;
        if (outer_hdr->op_type == AA_OP_MULTI) {
            sub_hdr.op_type = op_type;
            sub_hdr.flags = (uint16_t)((sub_flags & AA_FLAG_HAS_VAL_HLC) |
                                       AA_FRAME_SET_CRDT_TYPE(0, crdt_type_id));
        }
        if (aa_hooks.on_remote_apply &&
            aa_hooks.on_remote_apply(c, &sub_hdr, sub_argv, sub_argc, prev_hlc, val_hlc, is_maintenance) == C_OK) {
            server.aa_lww_remote_won_total++;
            return 0;
        }
        return -1;
    }

    if (sub_argc < 2) return 2;
    robj *raw_key = sub_argv[1];
    robj *key_dec = sdsEncodedObject(raw_key) ? NULL : getDecodedObject(raw_key);
    robj *key = key_dec ? key_dec : raw_key;
    sds ksds = objectGetVal(key);
    size_t klen = sdslen(ksds);
    int rc = 0;

    uint64_t flush_hlc = 0;
    uint16_t flush_reg = 0;
    aaMaxFlushMetaForKey(db, ksds, &flush_hlc, &flush_reg);
    if (flush_hlc != 0 && aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, flush_hlc, flush_reg) <= 0) {
        server.aa_lww_remote_lost_total++;
        rc = 1;
        goto out;
    }

    if (op_type == AA_OP_TOMBSTONE) {
        robj *cur = dbFind(db, ksds);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (km && km->hlc != 0) {
                int cmp = aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, km->hlc, km->deployment_id);
                if (cmp < 0) {
                    server.aa_lww_remote_lost_total++;
                    rc = 1;
                    goto out;
                }
                if (cmp == 0) {
                    aaLogSameDeploymentTie("tombstone-vs-live", hdr_sid, outer_hdr->deployment_id,
                                           outer_hdr->failover_epoch, replid_str, outer_hdr->hlc, ksds);
                }
            }
            if (aa_hooks.on_tombstone_apply) {
                int crdt_reset = aa_hooks.on_tombstone_apply(db, ksds, klen, outer_hdr->hlc, outer_hdr->deployment_id);
                if (crdt_reset == 1) {
                    aaClearSupersededExpiryOnCrdtReset(db, ksds, klen, cur, km, outer_hdr->hlc, outer_hdr->deployment_id, 0);
                    if (km) {
                        km->hlc = outer_hdr->hlc;
                        km->deployment_id = outer_hdr->deployment_id;
                    }
                    if (!is_aof_replay && !is_local_ha_repl) aaCrdtPropagateLocalState(db, key, cur);
                    rc = 0;
                    goto out;
                }
            }
            if (dbSyncDelete(db, key)) {
                signalModifiedKey(NULL, db, key);
                if (!is_aof_replay) notifyKeyspaceEvent(NOTIFY_GENERIC, "del", key, db->id);
            }
        } else if (aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, ksds, klen, outer_hdr->hlc, outer_hdr->deployment_id);
        }
        aaTtlMetaDelete(db, ksds, klen);
        aaTombstoneRecord(db, ksds, klen, outer_hdr->hlc, outer_hdr->deployment_id, 0);
        if (!is_aof_replay && !is_local_ha_repl && sub_argc >= 2) {
            if (dbFind(db, ksds) == NULL)
                aaPropagateLocalOnly(db, sub_argv, 2);
            else
                aaCrdtPropagateLocalState(db, key, dbFind(db, ksds));
        }
        server.aa_lww_remote_won_total++;
    } else if (op_type == AA_OP_TTL_ONLY) {
        uint64_t tomb_hlc = 0;
        uint16_t tomb_reg = 0;
        if (aaTombstoneFind(db, ksds, klen, &tomb_hlc, &tomb_reg, NULL) &&
            aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, tomb_hlc, tomb_reg) <= 0) {
            server.aa_lww_remote_lost_total++;
            rc = 1;
            goto out;
        }
        int is_persist = aaStrEq(sub_argv[0], "persist");
        long long when = EXPIRY_NONE;
        if (!is_persist) {
            if (sub_argc < 3 || getLongLongFromObject(sub_argv[2], &when) != C_OK) {
                rc = 2;
                goto out;
            }
        }
        uint64_t old_ttl_hlc = 0;
        uint16_t old_ttl_reg = 0;
        uint8_t old_persisted = 0;
        if (aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_reg, &old_persisted)) {
            int tcmp = aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, old_ttl_hlc, old_ttl_reg);
            if (tcmp < 0) {
                server.aa_lww_remote_lost_total++;
                rc = 1;
                goto out;
            }
            if (tcmp == 0) {
                robj *tcur = dbFind(db, ksds);
                long long cur_exp = tcur ? objectGetExpire(tcur) : EXPIRY_NONE;
                long long ea = aaNormExpireForTie(when);
                long long eb = aaNormExpireForTie(old_persisted ? EXPIRY_NONE : cur_exp);
                if (ea < eb || (ea == eb && is_persist <= old_persisted)) {
                    if (ea != eb || is_persist != old_persisted) {
                        aaLogSameDeploymentTie("ttl-tie", hdr_sid, outer_hdr->deployment_id,
                                               outer_hdr->failover_epoch, replid_str, outer_hdr->hlc, ksds);
                    }
                    server.aa_lww_remote_lost_total++;
                    rc = 1;
                    goto out;
                }
                aaLogSameDeploymentTie("ttl-tie", hdr_sid, outer_hdr->deployment_id,
                                       outer_hdr->failover_epoch, replid_str, outer_hdr->hlc, ksds);
            }
        }
        robj *cur = dbFind(db, ksds);
        if (!cur) {
            server.aa_lww_remote_lost_total++;
            rc = 1;
            goto out;
        }
        aaKeyMeta *km = aaGetKeyMeta(cur);
        if (km && km->hlc != 0 && aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, km->hlc, km->deployment_id) <= 0) {
            server.aa_lww_remote_lost_total++;
            rc = 1;
            goto out;
        }
        if (is_persist) {
            removeExpire(db, key);
        } else {
            cur = setExpire(NULL, db, key, when);
            km = aaGetKeyMeta(cur);
        }
        aaTtlMetaSet(db, ksds, klen, outer_hdr->hlc, outer_hdr->deployment_id, (uint8_t)is_persist);
        if (km) km->flags |= AA_KEY_FLAG_HAS_TTL_META;
        signalModifiedKey(NULL, db, key);
        if (!is_aof_replay) {
            notifyKeyspaceEvent(NOTIFY_GENERIC, is_persist ? "persist" : "expire", key, db->id);
        }
        if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
        server.aa_lww_remote_won_total++;
    } else if (op_type == AA_OP_LWW_BLIND) {
        int is_lww_set = (sub_argc >= 3 && aaStrEq(sub_argv[0], "set"));
        int is_lww_restore = (sub_argc >= 4 && aaStrEq(sub_argv[0], "restore"));
        if (!is_lww_set && !is_lww_restore) {
            server.aa_lww_remote_lost_total++;
            rc = 1;
            goto out;
        }
        uint64_t eff_val_hlc = (sub_flags & AA_FLAG_HAS_VAL_HLC) ? val_hlc : outer_hdr->hlc;
        uint64_t eff_ttl_hlc = outer_hdr->hlc;

        uint64_t tomb_hlc = 0;
        uint16_t tomb_reg = 0;
        if (aaTombstoneFind(db, ksds, klen, &tomb_hlc, &tomb_reg, NULL)) {
            int tcmp = aaHlcCompare(eff_val_hlc, outer_hdr->deployment_id, tomb_hlc, tomb_reg);
            if (tcmp <= 0) {
                if (tcmp == 0) {
                    aaLogSameDeploymentTie("live-vs-tombstone", hdr_sid, outer_hdr->deployment_id,
                                           outer_hdr->failover_epoch, replid_str, eff_val_hlc, ksds);
                }
                server.aa_lww_remote_lost_total++;
                rc = 1;
                goto out;
            }
        }

        long long pxat = EXPIRY_NONE;
        if (sub_argc >= 5 && is_lww_set && aaStrEq(sub_argv[3], "pxat") &&
            getLongLongFromObject(sub_argv[4], &pxat) != C_OK) {
            rc = 2;
            goto out;
        }

        robj *cur = dbFind(db, ksds);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (km && km->hlc != 0) {
                int cmp_val = aaHlcCompare(eff_val_hlc, outer_hdr->deployment_id, km->hlc, km->deployment_id);
                if (cmp_val == 0) {
                    if (km->flags & AA_KEY_FLAG_IS_CRDT) {
                        aaLogSameDeploymentTie("str-vs-crdt", hdr_sid, outer_hdr->deployment_id,
                                               outer_hdr->failover_epoch, replid_str, eff_val_hlc, ksds);
                        server.aa_lww_remote_lost_total++;
                        rc = 1;
                        goto out;
                    }
                    int pcmp = 0;
                    if (is_lww_set) {
                        if (cur->type == OBJ_STRING) {
                            char sb_a[LONG_STR_SIZE], sb_b[LONG_STR_SIZE];
                            const char *pa, *pb;
                            size_t la, lb;
                            aaObjBytesForTie(sub_argv[2], sb_a, &pa, &la);
                            aaObjBytesForTie(cur, sb_b, &pb, &lb);
                            pcmp = aaCompareLivePayloadForTie(OBJ_STRING, pa, la, pxat,
                                                              cur->type, pb, lb, objectGetExpire(cur));
                        } else {
                            pcmp = aaCompareLivePayloadForTie(OBJ_STRING, NULL, 0, pxat,
                                                              cur->type, NULL, 0, objectGetExpire(cur));
                        }
                    } else if (is_lww_restore) {
                        long long rttl = 0;
                        int has_absttl = 0;
                        uint16_t rdbver = 0;
                        if (getLongLongFromObject(sub_argv[2], &rttl) != C_OK || rttl < 0 ||
                            verifyDumpPayload(objectGetVal(sub_argv[3]), sdslen(objectGetVal(sub_argv[3])), &rdbver) != C_OK) {
                            rc = 2;
                            goto out;
                        }
                        for (int j = 4; j < sub_argc; j++) {
                            if (aaStrEq(sub_argv[j], "absttl")) has_absttl = 1;
                        }
                        if (rttl > 0 && !has_absttl) {
                            rc = 2;
                            goto out;
                        }
                        rio inc_io;
                        rioInitWithBuffer(&inc_io, objectGetVal(sub_argv[3]));
                        int inc_type = aaRdbTypeToObjType(rdbLoadObjectType(&inc_io));
                        if (inc_type < 0) {
                            rc = 2;
                            goto out;
                        }
                        long long inc_exp = (rttl > 0) ? rttl : EXPIRY_NONE;
                        rio cur_dump;
                        createDumpPayload(&cur_dump, cur, key, db->id);
                        pcmp = aaCompareLivePayloadForTie(inc_type, objectGetVal(sub_argv[3]),
                                                          sdslen(objectGetVal(sub_argv[3])), inc_exp,
                                                          cur->type, cur_dump.io.buffer.ptr,
                                                          sdslen(cur_dump.io.buffer.ptr), objectGetExpire(cur));
                        sdsfree(cur_dump.io.buffer.ptr);
                    }
                    if (pcmp != 0) {
                        aaLogSameDeploymentTie("live-tie", hdr_sid, outer_hdr->deployment_id,
                                               outer_hdr->failover_epoch, replid_str, eff_val_hlc, ksds);
                    }
                    if (pcmp <= 0) {
                        server.aa_lww_remote_lost_total++;
                        rc = 1;
                        goto out;
                    }
                } else if (cmp_val < 0) {
                    int crdt_survived = 1;
                    if ((km->flags & AA_KEY_FLAG_IS_CRDT) && aa_hooks.on_tombstone_apply) {
                        server.aa_type_clash_total++;
                        crdt_survived = aa_hooks.on_tombstone_apply(db, ksds, klen, eff_val_hlc, outer_hdr->deployment_id);
                        signalModifiedKey(NULL, db, key);
                        server.dirty++;
                        cur = crdt_survived ? dbFind(db, ksds) : NULL;
                        km = cur ? aaGetKeyMeta(cur) : NULL;
                        if (crdt_survived && cur) {
                            aaClearSupersededExpiryOnCrdtReset(db, ksds, klen, cur, km, eff_val_hlc, outer_hdr->deployment_id, 1);
                        }
                    }
                    if (crdt_survived && cur && km && (sub_flags & AA_FLAG_HAS_VAL_HLC) &&
                        aaHlcCompare(eff_ttl_hlc, outer_hdr->deployment_id, km->hlc, km->deployment_id) > 0) {
                        uint64_t old_ttl_hlc = 0;
                        uint16_t old_ttl_reg = 0;
                        if (!aaTtlMetaFind(db, ksds, klen, &old_ttl_hlc, &old_ttl_reg, NULL) ||
                            aaHlcCompare(eff_ttl_hlc, outer_hdr->deployment_id, old_ttl_hlc, old_ttl_reg) > 0) {
                            if (pxat == EXPIRY_NONE)
                                removeExpire(db, key);
                            else
                                cur = setExpire(NULL, db, key, pxat);
                            aaTtlMetaSet(db, ksds, klen, eff_ttl_hlc, outer_hdr->deployment_id, (pxat == EXPIRY_NONE));
                            km = aaGetKeyMeta(cur);
                            if (km) km->flags |= AA_KEY_FLAG_HAS_TTL_META;
                            signalModifiedKey(NULL, db, key);
                            if (!is_aof_replay) {
                                notifyKeyspaceEvent(NOTIFY_GENERIC, pxat == EXPIRY_NONE ? "persist" : "expire", key, db->id);
                            }
                            server.aa_lww_remote_won_total++;
                            rc = 0;
                            goto out;
                        }
                    }
                    server.aa_lww_remote_lost_total++;
                    rc = 1;
                    goto out;
                }
            }
        }

        long long restore_rttl = predecoded_rttl;
        robj *restore_newval = (predecoded_restore && *predecoded_restore) ? *predecoded_restore : NULL;
        if (is_lww_restore && !restore_newval) {
            int has_absttl = 0;
            uint16_t rdbver = 0;
            if (getLongLongFromObject(sub_argv[2], &restore_rttl) != C_OK || restore_rttl < 0 ||
                verifyDumpPayload(objectGetVal(sub_argv[3]), sdslen(objectGetVal(sub_argv[3])), &rdbver) != C_OK) {
                rc = 2;
                goto out;
            }
            for (int j = 4; j < sub_argc; j++) {
                if (aaStrEq(sub_argv[j], "absttl")) has_absttl = 1;
            }
            if (restore_rttl > 0 && !has_absttl) {
                rc = 2;
                goto out;
            }
            rio payload;
            rioInitWithBuffer(&payload, objectGetVal(sub_argv[3]));
            int type = rdbLoadObjectType(&payload);
            restore_newval = (type != -1 && !(rdbIsForeignVersion(rdbver) && type >= RDB_FOREIGN_TYPE_MIN))
                                 ? rdbLoadObject(type, &payload, ksds, db->id, NULL, RDBFLAGS_NONE, 0)
                                 : NULL;
            if (restore_newval == NULL) {
                rc = 2;
                goto out;
            }
        }

        if (cur && aaGetKeyMeta(cur) && (aaGetKeyMeta(cur)->flags & AA_KEY_FLAG_IS_CRDT)) {
            server.aa_type_clash_total++;
        }

        aaTombstoneRemove(db, ksds, klen);

        uint64_t prev_ttl_hlc = 0;
        uint16_t prev_ttl_reg = 0;
        uint8_t prev_persisted = 0;
        int had_ttl_meta = aaTtlMetaFind(db, ksds, klen, &prev_ttl_hlc, &prev_ttl_reg, &prev_persisted);
        int preserve_ttl = 0;
        long long preserved_exp = EXPIRY_NONE;
        uint16_t meta_flags = 0;
        if (had_ttl_meta && !(sub_flags & AA_FLAG_HAS_VAL_HLC)) {
            if (aaHlcCompare(outer_hdr->hlc, outer_hdr->deployment_id, prev_ttl_hlc, prev_ttl_reg) > 0) {
                aaTtlMetaDelete(db, ksds, klen);
            } else if (cur != NULL) {
                preserve_ttl = 1;
                preserved_exp = prev_persisted ? EXPIRY_NONE : objectGetExpire(cur);
                meta_flags |= AA_KEY_FLAG_HAS_TTL_META;
            }
        } else if (sub_flags & AA_FLAG_HAS_VAL_HLC) {
            aaTtlMetaSet(db, ksds, klen, eff_ttl_hlc, outer_hdr->deployment_id, (pxat == EXPIRY_NONE));
            meta_flags |= AA_KEY_FLAG_HAS_TTL_META;
        }

        if (is_lww_set) {
            robj *newval = createStringObject(objectGetVal(sub_argv[2]), stringObjectLen(sub_argv[2]));
            setKey(NULL, db, key, &newval, SETKEY_NO_SIGNAL);
            long long final_exp = preserve_ttl ? preserved_exp : pxat;
            if (final_exp != EXPIRY_NONE) {
                newval = setExpire(NULL, db, key, final_exp);
            }
            aaStampKeyMeta(newval, eff_val_hlc, outer_hdr->deployment_id, meta_flags);
            signalModifiedKey(NULL, db, key);
            if (!is_aof_replay) {
                notifyKeyspaceEvent(NOTIFY_STRING, "set", key, db->id);
                if (final_exp != EXPIRY_NONE) {
                    notifyKeyspaceEvent(NOTIFY_GENERIC, "expire", key, db->id);
                }
            }
            if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
            server.aa_lww_remote_won_total++;
        } else if (is_lww_restore) {
            if (predecoded_restore && *predecoded_restore) *predecoded_restore = NULL;
            if (cur != NULL) dbDelete(db, key);
            dbAdd(db, key, &restore_newval);
            long long rex = EXPIRY_NONE;
            if (preserve_ttl) {
                rex = preserved_exp;
            } else if (restore_rttl > 0) {
                rex = restore_rttl;
            }
            if (rex != EXPIRY_NONE) {
                restore_newval = setExpire(NULL, db, key, rex);
            }
            aaStampKeyMeta(restore_newval, eff_val_hlc, outer_hdr->deployment_id, meta_flags);
            signalModifiedKey(NULL, db, key);
            if (!is_aof_replay) {
                notifyKeyspaceEvent(NOTIFY_GENERIC, "restore", key, db->id);
            }
            if (!is_aof_replay && !is_local_ha_repl) aaPropagateLocalOnly(db, sub_argv, sub_argc);
            server.aa_lww_remote_won_total++;
        }
    }

out:
    if (key_dec) decrRefCount(key_dec);
    return rc;
}

void aaframeCommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    if (!aaIsAuthorizedAaFrameClient(c)) {
        static mstime_t last_spoof_warn_ms = 0;
        server.aa_spoofed_admin_aaframe_total++;
        mstime_t now = mstime();
        if (now - last_spoof_warn_ms >= 1000) {
            last_spoof_warn_ms = now;
            serverLog(LL_WARNING,
                      "AA: Rejected unauthorized AAFRAME from client id=%llu user='%s'",
                      (unsigned long long)c->id,
                      (c->user && c->user->name) ? c->user->name : "(null)");
        }
        if (!c->flag.reply_off) {
            addReplyError(c, "-NOPERM AAFRAME is restricted to authenticated Active-Active peer links");
        }
        return;
    }
    int is_peer_link = (c->id != CLIENT_ID_AOF &&
                        !(c->slot_migration_job != NULL && isImportSlotMigrationJob(c->slot_migration_job)) &&
                        !c->flag.primary);
    if (is_peer_link && !aaIsInboundTlsAllowed(c)) {
        static mstime_t last_tls_warn_ms = 0;
        mstime_t now = mstime();
        if (now - last_tls_warn_ms >= 1000) {
            last_tls_warn_ms = now;
            serverLog(LL_WARNING, "AA: Closing unauthorized TLS peer pull link on AAFRAME (id=%llu)",
                      (unsigned long long)c->id);
        }
        if (!c->flag.reply_off) {
            addReplyError(c, "TLS required for Active-Active peer commands");
        }
        freeClientAsync(c);
        return;
    }
    preventCommandPropagation(c);
    if (c->argc < 3) {
        addReplyError(c, "invalid AAFRAME header");
        return;
    }

    if (c->id != CLIENT_ID_AOF && aaIsNodeFenced()) {
        server.aa_fenced_drops_total++;
        if (c->flag.icr_peer) {
            freeClientAsync(c);
        } else if (!c->flag.reply_off) {
            addReplyErrorFormat(c, "-AAFENCED_ZOMBIE %d %llu",
                                server.aa_deployment_id, (unsigned long long)aaCurrentEpoch());
        }
        return;
    }


    sds hdr_raw = objectGetVal(c->argv[1]);
    size_t hdr_len = sdslen(hdr_raw);
    aaFrameHdrV4 hdr;
    memset(&hdr, 0, sizeof(hdr));
    aaShardId hdr_sid;
    memset(&hdr_sid, 0, sizeof(hdr_sid));
    if (hdr_len == sizeof(aaFrameHdrV4)) {
        aaDecodeFrameHdrV4((const uint8_t *)hdr_raw, &hdr);
        if (hdr.ver != AA_FRAME_HDR_VERSION_V4) {
            addReplyError(c, "unsupported AAFRAME version");
            return;
        }
        if (hdr.reserved[0] != 0 || hdr.reserved[1] != 0 || hdr.reserved[2] != 0) {
            addReplyError(c, "non-zero AAFRAME v4 reserved bytes");
            return;
        }
        aaShardIdFromHdrV4(&hdr, &hdr_sid);
        if (hdr.deployment_id == 0 || hdr.deployment_id > 65534 || !aaShardIdIsValid(&hdr_sid)) {
            addReplyError(c, "invalid AAFRAME deployment_id or shard_id");
            return;
        }
    } else if (hdr_len == sizeof(aaFrameHdrV3) || hdr_len == sizeof(aaFrameHdrV2) || hdr_len == sizeof(aaFrameHdr)) {
        addReplyError(c, "AAFRAME v1/v2/v3 rejected under proto v4");
        return;
    } else {
        addReplyError(c, "invalid AAFRAME header");
        return;
    }

    if (c->flag.primary && !(hdr.flags & AA_FLAG_LOCAL_HA_REPL)) {
        server.aa_spoofed_admin_aaframe_total++;
        serverLog(LL_WARNING, "AA: Rejected AAFRAME from primary missing AA_FLAG_LOCAL_HA_REPL");
        if (!c->flag.reply_off) {
            addReplyError(c, "-NOPERM AAFRAME from primary requires AA_FLAG_LOCAL_HA_REPL");
        }
        return;
    }

    bool is_aof_replay = (c->id == CLIENT_ID_AOF);
    bool is_slot_migration = (c->slot_migration_job != NULL);
    bool is_local_ha_repl = (c->flag.primary && (hdr.flags & AA_FLAG_LOCAL_HA_REPL) != 0);
    long long aa_frame_start_us = ustime();
    robj *key_dec = NULL;
    aaMultiSubOp *multi_ops = NULL;
    size_t multi_cnt = 0;
    int batch_slot = -2;

    int idx = 2;
    uint64_t prev_hlc = 0, val_hlc = 0;
    aaDeploymentOverflowSet ov;
    aaOverflowSetInit(&ov);
    if (hdr.flags & AA_FLAG_HAS_PREV_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "invalid AAFRAME prev_hlc");
            goto cleanup_noreply;
        }
        prev_hlc = aaGetLE64((const uint8_t *)objectGetVal(c->argv[idx]));
        idx++;
    }
    if (hdr.flags & AA_FLAG_HAS_VAL_HLC) {
        if (idx >= c->argc || sdslen(objectGetVal(c->argv[idx])) != sizeof(uint64_t)) {
            if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "invalid AAFRAME val_hlc");
            goto cleanup_noreply;
        }
        val_hlc = aaGetLE64((const uint8_t *)objectGetVal(c->argv[idx]));
        idx++;
    }
    if (hdr.flags & AA_FLAG_HAS_DEPLOYMENT_OVERFLOW) {
        if (is_aof_replay || is_slot_migration || is_local_ha_repl) {
            serverLog(LL_WARNING, "AA: Rejecting wire-only AA_FLAG_HAS_DEPLOYMENT_OVERFLOW on non-wire path");
            if (is_aof_replay) exit(1);
            freeClientAsync(c);
            goto cleanup_noreply;
        }
        if (idx >= c->argc) {
            if (!c->flag.reply_off) addReplyError(c, "missing AAFRAME deployment_overflow");
            goto cleanup_noreply;
        }
        sds ob = objectGetVal(c->argv[idx]);
        size_t oblen = sdslen(ob);
        if (aaOverflowParseWire((const uint8_t *)ob, oblen, &ov) != C_OK) {
            serverLog(LL_WARNING, "AA: Invalid v4 deployment_overflow length=%zu or content; closing link", oblen);
            freeClientAsync(c);
            goto cleanup_noreply;
        }
        idx++;
    }
    if (idx >= c->argc) {
        if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) addReplyError(c, "missing AAFRAME payload");
        goto cleanup_noreply;
    }

    robj **sub_argv = &c->argv[idx];
    int sub_argc = c->argc - idx;

    /* AA_OP_ORIGIN_LINEAGE is applied only during local AOF replay or from the
     * local HA primary (AA_FLAG_LOCAL_HA_REPL) for filtered unowned streams. */
    if (hdr.op_type == AA_OP_ORIGIN_LINEAGE) {
        if ((!is_aof_replay && !is_local_ha_repl) || sub_argc < 3 || !aaStrEq(sub_argv[0], "LINEAGE")) {
            goto done;
        }
        int self_id_loaded = aaShardIdIsValid(&server.aa_shard_id);
        int id_mismatch = (hdr.deployment_id != (uint16_t)server.aa_deployment_id);
        if (!id_mismatch) {
            if (self_id_loaded) {
                id_mismatch = !aaShardIdEq(&hdr_sid, &server.aa_shard_id);
            } else {
                /* Early boot loads AOF before aaLineageConfLoadAndReconcile(): check known identity sources. */
                uint8_t expect_kind = server.cluster_enabled ? AA_SHARD_ID_CLUSTER_HEX40 : AA_SHARD_ID_UUID4;
                if (hdr_sid.kind != expect_kind) {
                    id_mismatch = 1;
                } else if (server.cluster_enabled && server.cluster && getMyClusterNode()) {
                    aaShardId cid;
                    if (aaShardIdFromStr(clusterNodeGetShardId(getMyClusterNode()), CLUSTER_NAMELEN, &cid) != C_OK ||
                        !aaShardIdEq(&hdr_sid, &cid)) {
                        id_mismatch = 1;
                    }
                } else if (!server.cluster_enabled && server.aa_shard_uuid_cfg && server.aa_shard_uuid_cfg[0] != '\0') {
                    aaShardId cfg_id;
                    if (aaShardIdFromStr(server.aa_shard_uuid_cfg, strlen(server.aa_shard_uuid_cfg), &cfg_id) != C_OK ||
                        !aaShardIdEq(&hdr_sid, &cfg_id)) {
                        id_mismatch = 1;
                    }
                }
                if (!id_mismatch) {
                    uint8_t mode = (hdr_sid.kind == AA_SHARD_ID_CLUSTER_HEX40)
                                       ? AA_EPOCH_MODE_CLUSTER
                                       : AA_EPOCH_MODE_STANDALONE;
                    if (aaStashLoadedIdentity(hdr.deployment_id, &hdr_sid, mode) != C_OK) {
                        id_mismatch = 1;
                    }
                }
            }
        }
        if (id_mismatch) {
            char hs[AA_SHARD_ID_STR_MAX + 1], ls[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&hdr_sid, hs);
            aaShardIdToStr(&server.aa_shard_id, ls);
            if (is_aof_replay) {
                serverLog(LL_WARNING,
                          "Fatal: AOF AA_OP_ORIGIN_LINEAGE identity mismatch (got deployment=%u shard_id=%s, local deployment=%d shard_id=%s)",
                          (unsigned)hdr.deployment_id, hs, server.aa_deployment_id, ls);
                exit(1);
            }
            serverLog(LL_WARNING,
                      "AA: Dropping local HA AA_OP_ORIGIN_LINEAGE identity mismatch (got deployment=%u shard_id=%s, local deployment=%d shard_id=%s); closing link",
                      (unsigned)hdr.deployment_id, hs, server.aa_deployment_id, ls);
            freeClientAsync(c);
            goto cleanup_noreply;
        }
        if (is_aof_replay) {
            uint64_t rec_epoch = 0;
            if (!server.cluster_enabled &&
                aaParseU64(objectGetVal(sub_argv[1]), sdslen(objectGetVal(sub_argv[1])), &rec_epoch) == C_OK) {
                if (rec_epoch > server.aa_aof_hdr_max_epoch) server.aa_aof_hdr_max_epoch = rec_epoch;
                if (rec_epoch > server.aa_failover_epoch) server.aa_failover_epoch = rec_epoch;
            }
        }
        sds v2 = objectGetVal(sub_argv[2]);
        if (!(sdslen(v2) == 1 && v2[0] == '-')) {
            aaApplyAofLineageHeader(NULL, 0, v2, sdslen(v2));
        }
        /* Restore the persisted HLC high-water mark so writes after AOF compaction
         * and a backward clock step across restart stay strictly monotonic. */
        if (hdr.hlc > 0) {
            hlcReceive(&server.aa_clock, hdr.hlc, mstime(), -1, NULL);
        }
        if (is_local_ha_repl &&
            (server.aof_state == AOF_ON ||
             (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF))) {
            server.aa_aof_lineage_dirty = 1;
        }
        goto done;
    }

    /* Build canonical frame (no LOCAL_HA_REPL, no HAS_DEPLOYMENT_OVERFLOW) for offset tracking, backlog, and AOF. */
    uint16_t self_reg = (uint16_t)server.aa_deployment_id;
    aaFrameHdrV4 canon_hdr = hdr;
    canon_hdr.flags &= (uint16_t)~(AA_FLAG_LOCAL_HA_REPL | AA_FLAG_HAS_DEPLOYMENT_OVERFLOW);
    if (!is_local_ha_repl && !is_aof_replay && AA_DEPLOYMENT_HAS_MASK_BIT(self_reg)) {
        canon_hdr.seen_mask |= AA_DEPLOYMENT_MASK_BIT(self_reg);
    }
    sds canon_frame = aaBuildFrameRespV4(&canon_hdr, prev_hlc, val_hlc, NULL, 0, sub_argv, sub_argc);
    size_t canon_len = sdslen(canon_frame);

    char replid_str[AA_REPLID_SIZE + 1];
    aaCopyReplidRaw(replid_str, hdr.origin_replid);
    int is_self_orphan = 0;
    int is_foreign_orphan = 0;
    int lost_frame = 0;
    int slot_filtered = 0;
    int db_filtered = 0;
    int ha_cursor_advanced = 0;
    /* Defer DB creation until a frame is owned (or DB_EPOCH) so unowned slots
     * never instantiate empty DB structs on a relay shard; initialize here so
     * db_filtered jumps to relay_and_aof never leave db uninitialized. */
    serverDb *db = NULL;

    if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
        server.aa_frames_recv_total++;
        /* Cross-deployment duplicate shard_id check runs before zombie-epoch fencing. */
        if (aaShardIdEq(&hdr_sid, &server.aa_shard_id) && hdr.deployment_id != self_reg) {
            server.aa_duplicate_shard_id_total++;
            char ss[AA_SHARD_ID_STR_MAX + 1];
            aaShardIdToStr(&hdr_sid, ss);
            serverLog(LL_WARNING,
                      "AA: Dropping AAFRAME with cross-deployment duplicate shard_id=%s deployment=%u (local=%u)",
                      ss, (unsigned)hdr.deployment_id, (unsigned)self_reg);
            freeClientAsync(c);
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        if (aaShardIdEq(&hdr_sid, &server.aa_shard_id)) {
            if (hdr.failover_epoch > aaCurrentEpoch()) {
                char ss[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(&hdr_sid, ss);
                serverLog(LL_WARNING, "AA: Received higher failover_epoch=%llu for self stream=%s; fencing",
                          (unsigned long long)hdr.failover_epoch, ss);
                server.aa_zombie_write_fenced = 1;
                server.aa_zombie_fenced = 1;
                aaCheckFencedClients();
                if (aaLineageConfSaveAtomic() != C_OK) {
                    serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
                }
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            aaOriginBacklog *self_b = aaFindOriginBacklog(&server.aa_shard_id);
            int is_known = (self_b != NULL) &&
                           aaBacklogMatchesLineage(self_b, replid_str, hdr.failover_epoch, hdr.origin_offset);
            if (!is_known && replid_str[0] && strcmp(replid_str, server.replid) != 0) {
                is_self_orphan = 1;
                server.aa_fork_detected_total++;
            } else {
                sdsfree(canon_frame);
                goto done;
            }
        }
        /* Layer 2: 64-bit visited-deployment mask (1..64) and overflow set (>=65). */
        if (AA_DEPLOYMENT_HAS_MASK_BIT(self_reg) && (hdr.seen_mask & AA_DEPLOYMENT_MASK_BIT(self_reg)) != 0) {
            sdsfree(canon_frame);
            goto done;
        }
        if (self_reg > AA_SEEN_MASK_MAX_DEPLOYMENT && aaOverflowSetContains(&ov, self_reg)) {
            sdsfree(canon_frame);
            goto done;
        }
        /* Layer 3: Skew clamp (flush REPLCONF aa-skew, leave cursor untouched, close with backoff). */
        if (hlcReceive(&server.aa_clock, hdr.hlc, mstime(), server.aa_max_clock_skew_ms, NULL) != C_OK) {
            server.aa_fenced_drops_total++;
            char u_buf[AA_SHARD_ID_STR_MAX + 1], h_buf[32];
            aaShardIdToStr(&server.aa_shard_id, u_buf);
            int hlen = snprintf(h_buf, sizeof(h_buf), "%llu", (unsigned long long)hdr.hlc);
            sds skew_msg = sdscatprintf(sdsempty(),
                                        "*4\r\n$8\r\nREPLCONF\r\n$7\r\naa-skew\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n",
                                        (int)strlen(u_buf), u_buf, hlen, h_buf);
            aaWritePeerProto(c, skew_msg, sdslen(skew_msg));
            sdsfree(skew_msg);
            if (c->aa && c->aa->peer_link) {
                aaPeerLink *pl = c->aa->peer_link;
                if (pl->recv_buf) sdsclear(pl->recv_buf);
                long long bo = aaNextJitteredBackoff(&pl->skew_backoff_ms);
                pl->next_connect_mstime = mstime() + bo;
                aaSetLinkError(pl, aaFindKnownPeer(&c->aa->peer_shard_id), "clock-skew");
            }
            c->flag.close_after_reply = 1;
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        /* Layer 1.5: Dedup check only (insert + cursor advance happen strictly after processing). */
        aaOriginOffset *v = aaGetOrCreateVRepl(&hdr_sid, hdr.deployment_id);
        uint8_t is_split = (hdr.flags & AA_FLAG_SPLIT_RECONCILED) ? 1 : 0;
        if (!is_self_orphan && v->origin_replid[0] && !aaIsAllZeroHex40(v->origin_replid) &&
            strcmp(v->origin_replid, replid_str) != 0) {
            aaOriginBacklog *ob = aaFindOriginBacklog(&hdr_sid);
            int is_higher_epoch_failover = (!(hdr.flags & AA_FLAG_SPLIT_RECONCILED) &&
                                            aaIsHex40(replid_str, AA_REPLID_SIZE) &&
                                            !aaIsAllZeroHex40(replid_str) &&
                                            hdr.failover_epoch > v->epoch);
            if (!is_higher_epoch_failover &&
                (!ob || !aaBacklogMatchesLineage(ob, replid_str, hdr.failover_epoch, hdr.origin_offset))) {
                is_foreign_orphan = 1;
                server.aa_fork_detected_total++;
            }
        }
        if (hdr.origin_offset != 0 &&
            (aaIsCoveredByContigOffset(v, replid_str, hdr.failover_epoch, hdr.origin_offset,
                                       is_split, is_self_orphan || is_foreign_orphan) ||
             aaDedupContains(v, replid_str, hdr.origin_offset, is_split))) {
            sdsfree(canon_frame);
            goto done;
        }
    } else {
        hlcReceive(&server.aa_clock, hdr.hlc, mstime(), -1, NULL);
    }

    if (hdr.dbid >= server.dbnum) {
        if (is_aof_replay) {
            serverLog(LL_WARNING, "Fatal: AOF contains AAFRAME with dbid=%u >= local databases=%d",
                      (unsigned)hdr.dbid, server.dbnum);
            exit(1);
        }
        static mstime_t last_bad_dbid_warn_ms = 0;
        server.aa_dropped_bad_dbid_total++;
        mstime_t now = mstime();
        if (now - last_bad_dbid_warn_ms >= 5000) {
            last_bad_dbid_warn_ms = now;
            serverLog(LL_WARNING,
                      "AA: Dropping local apply for AAFRAME with dbid=%u >= local databases=%d (relaying stream forward)",
                      (unsigned)hdr.dbid, server.dbnum);
        }
        db_filtered = 1;
        slot_filtered = 1;
        goto relay_and_aof;
    }

    /* Fail closed on CRDT frames before slot filtering so malformed or unknown
     * payloads never advance cursors or enter the relay backlog on unowned shards. */
    int is_maintenance = 0;
    int is_split_hdr = (hdr.flags & AA_FLAG_SPLIT_RECONCILED) != 0;
    aaRetiredWriter *rw = NULL;
    int writer_closed = 0;
    if (hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) {
        uint8_t err_crdt_id = (uint8_t)AA_FRAME_GET_CRDT_TYPE(hdr.flags);
        if (!aa_hooks.on_remote_apply) {
            if (is_aof_replay) {
                serverLog(LL_WARNING, "Fatal: AOF contains Active-Active CRDT frame but no CRDT module is loaded");
                exit(1);
            }
            if (is_local_ha_repl) {
                serverLog(LL_WARNING, "AA: Dropping CRDT frame from local HA primary (no CRDT module loaded); closing link");
                freeClientAsync(c);
            } else if (c->flag.reply_off && c->flag.icr_peer) {
                aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, err_crdt_id, 0, 1,
                                   "no CRDT module loaded");
            } else if (!c->flag.reply_off) {
                addReplyError(c, "no CRDT module loaded for Active-Active CRDT frame");
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        if ((hdr.op_type == AA_OP_CRDT_DELTA && sub_argc != 2) ||
            (hdr.op_type == AA_OP_CRDT_STATE && sub_argc != 2 && sub_argc != 4)) {
            if (is_aof_replay) {
                serverLog(LL_WARNING, "Fatal: AOF contains Active-Active CRDT frame with invalid arity");
                exit(1);
            }
            if (is_local_ha_repl) {
                serverLog(LL_WARNING, "AA: Dropping CRDT frame from local HA primary (invalid arity); closing link");
                freeClientAsync(c);
            } else if (c->flag.reply_off && c->flag.icr_peer) {
                aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, err_crdt_id, 0, 1,
                                   "invalid AAFRAME CRDT arity");
            } else if (!c->flag.reply_off) {
                addReplyError(c, "invalid AAFRAME CRDT arity");
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        if (hdr.op_type == AA_OP_CRDT_DELTA) {
            uint8_t crdt_id = (uint8_t)AA_FRAME_GET_CRDT_TYPE(hdr.flags);
            robj *payload_dec = getDecodedObject(sub_argv[1]);
            const char *dp = objectGetVal(payload_dec);
            size_t dlen = sdslen(dp);
            int dclass = aa_hooks.on_classify_delta
                             ? aa_hooks.on_classify_delta(crdt_id, dp, dlen)
                             : AA_DELTA_CLASS_UNKNOWN_TYPE;
            decrRefCount(payload_dec);
            if (dclass == AA_DELTA_CLASS_UNKNOWN_TYPE) {
                if (is_aof_replay) {
                    serverLog(LL_WARNING, "Fatal: AOF contains Active-Active CRDT frame with unknown type id=%u",
                              (unsigned)crdt_id);
                    exit(1);
                }
                if (is_local_ha_repl) {
                    serverLog(LL_WARNING, "AA: Dropping CRDT frame from local HA primary (unknown type id=%u); closing link",
                              (unsigned)crdt_id);
                    freeClientAsync(c);
                } else if (c->flag.reply_off && c->flag.icr_peer) {
                    aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, crdt_id, 0, 1,
                                       "unknown CRDT type id");
                } else if (!c->flag.reply_off) {
                    addReplyError(c, "unknown CRDT type id");
                }
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            if (dclass != AA_DELTA_CLASS_MUTATION && dclass != AA_DELTA_CLASS_MAINTENANCE) {
                if (is_aof_replay) {
                    serverLog(LL_WARNING, "Fatal: AOF contains invalid Active-Active CRDT delta for type id=%u",
                              (unsigned)crdt_id);
                    exit(1);
                }
                if (is_local_ha_repl) {
                    serverLog(LL_WARNING, "AA: Dropping invalid CRDT delta from local HA primary (type id=%u); closing link",
                              (unsigned)crdt_id);
                    freeClientAsync(c);
                } else if (c->flag.reply_off && c->flag.icr_peer) {
                    aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, crdt_id, 0, 1,
                                       "invalid CRDT delta payload");
                } else if (!c->flag.reply_off) {
                    addReplyError(c, "invalid CRDT delta payload");
                }
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            is_maintenance = (dclass == AA_DELTA_CLASS_MAINTENANCE);
        }
    }

    /* Pre-mutation durable hold-cap gate: runs strictly after AA_OP_ORIGIN_LINEAGE,
     * duplicate/zombie/seen_mask/skew/dedup, and CRDT payload validation so rejected
     * wire frames never mutate server.db, v_repl, backlogs, or aof_buf. */
    if (!is_aof_replay && !is_local_ha_repl && !is_slot_migration &&
        hdr.op_type != AA_OP_ORIGIN_LINEAGE && hdr.op_type != AA_OP_STREAM_RETIRE &&
        !lost_frame && server.aa_max_outbound_hold_bytes > 0 && aaIsFsyncGated()) {
        size_t ov_bytes = ov.is_bitmap ? AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES : 0;
        size_t hold_add = (canon_len > SIZE_MAX - ov_bytes) ? SIZE_MAX : (canon_len + ov_bytes);
        if (hold_add > server.aa_max_outbound_hold_bytes ||
            server.aa_outbound_hold_bytes > server.aa_max_outbound_hold_bytes - hold_add) {
            server.aa_hold_cap_reject_total++;
            if (c->flag.icr_peer) {
                if (server.aa_outbound_hold_bytes >= server.aa_max_outbound_hold_bytes) {
                    aaSetPullPauseReason(AA_PULL_PAUSE_HOLD_CAP, 1);
                }
                if (c->aa && c->aa->peer_link) {
                    aaPeerLink *pl = c->aa->peer_link;
                    if (pl->recv_buf) sdsclear(pl->recv_buf);
                    long long bo = aaNextJitteredBackoff(&pl->auth_backoff_ms);
                    pl->next_connect_mstime = mstime() + bo;
                    aaSetLinkError(pl, aaFindKnownPeerForLink(pl), "hold-cap-exceeded");
                }
                freeClientAsync(c);
            } else if (!c->flag.reply_off) {
                addReplyError(c, "AA AOF durable hold cap exceeded");
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
    }

    if (hdr.op_type == AA_OP_DB_EPOCH) {
        db = createDatabaseIfNeeded(hdr.dbid);
        if (sub_argc >= 2 && aaStrEq(sub_argv[0], "flushslot")) {
            long long slot = -1;
            if (getLongLongFromObject(sub_argv[1], &slot) == C_OK && slot >= 0 && slot < CLUSTER_SLOTS) {
                int owned = (is_aof_replay || is_local_ha_repl || !server.cluster_enabled ||
                             aaSlotIsOwnedForFrame((int)slot, is_slot_migration));
                aaSlotFlushMeta cur;
                int has_cur = aaGetSlotFlushMeta(db, (int)slot, &cur);
                if (!has_cur || aaHlcCompare(hdr.hlc, hdr.deployment_id, cur.flush_hlc, cur.flush_deployment) > 0) {
                    /* Retain the fixed-size slot flush fence (384 KiB/DB max) even on
                     * unowned slots so ownership changes cannot resurrect pre-flush writes. */
                    aaSetSlotFlushMeta(db, (int)slot, hdr.hlc, hdr.deployment_id, hdr.failover_epoch);
                    if (owned) {
                        aaPurgeSupersededInSlot(db, (int)slot, hdr.hlc, hdr.deployment_id, !is_aof_replay);
                        server.aa_lww_remote_won_total++;
                    } else {
                        slot_filtered = 1;
                        server.aa_slot_filtered_total++;
                    }
                } else {
                    lost_frame = 1;
                    server.aa_lww_remote_lost_total++;
                }
            }
        } else {
            int is_all = (sub_argc >= 1 && aaStrEq(sub_argv[0], "flushall"));
            if (!server.cluster_enabled && is_all) {
                if (aaHlcCompare(hdr.hlc, hdr.deployment_id,
                                 server.aa_global_hlc_flush, server.aa_global_flush_deployment) > 0) {
                    server.aa_global_hlc_flush = hdr.hlc;
                    server.aa_global_flush_deployment = hdr.deployment_id;
                    for (int i = 0; i < server.dbnum; i++) {
                        serverDb *tdb = server.db[i];
                        if (!tdb) continue;
                        aaPurgeSupersededInSlots(tdb, NULL, hdr.hlc, hdr.deployment_id, !is_aof_replay);
                        if (aaHlcCompare(hdr.hlc, hdr.deployment_id,
                                         tdb->aa_hlc_flush, tdb->aa_flush_deployment) > 0) {
                            tdb->aa_hlc_flush = hdr.hlc;
                            tdb->aa_flush_deployment = hdr.deployment_id;
                            tdb->aa_db_epoch++;
                        }
                    }
                    server.aa_lww_remote_won_total++;
                } else {
                    lost_frame = 1;
                    server.aa_lww_remote_lost_total++;
                }
            } else if (aaHlcCompare(hdr.hlc, hdr.deployment_id, db->aa_hlc_flush, db->aa_flush_deployment) > 0) {
                db->aa_hlc_flush = hdr.hlc;
                db->aa_flush_deployment = hdr.deployment_id;
                db->aa_db_epoch++;
                if (server.cluster_enabled) {
                    uint8_t self_bmp[AA_SLOT_BITMAP_BYTES];
                    aaSlotBitmapGetSelfWithMigrations(self_bmp);
                    aaPurgeSupersededInSlots(db, self_bmp, hdr.hlc, hdr.deployment_id, !is_aof_replay);
                } else {
                    aaPurgeSupersededInSlots(db, NULL, hdr.hlc, hdr.deployment_id, !is_aof_replay);
                }
                server.aa_lww_remote_won_total++;
            } else {
                lost_frame = 1;
                server.aa_lww_remote_lost_total++;
            }
        }
        goto relay_and_aof;
    }

    if (hdr.op_type == AA_OP_STREAM_RETIRE) {
        slot_filtered = 0;
        if (is_aof_replay) {
            /* aa-lineage.conf persists retired state save-first before 0x08 enters
             * AOF; skip mutation on replay so GC'd entries do not resurrect. */
            goto relay_and_aof;
        }
        if (is_foreign_orphan) {
            sdsfree(canon_frame);
            goto done;
        }
        if (sub_argc == 5 && aaStrEq(sub_argv[0], "RETIRE")) {
            aaShardId ret_sid;
            sds sid_sds = objectGetVal(sub_argv[1]);
            sds dep_sds = objectGetVal(sub_argv[2]);
            sds hlc_sds = objectGetVal(sub_argv[3]);
            sds csv_sds = objectGetVal(sub_argv[4]);
            uint64_t ret_dep_u64 = 0, ret_hlc = 0;
            aaRetireWriterCand *csv_cands = NULL;
            size_t csv_cnt = 0;
            if (aaShardIdFromStr(sid_sds, sdslen(sid_sds), &ret_sid) != C_OK ||
                !aaShardIdIsValid(&ret_sid) ||
                !aaParseStrictU64NoLeadZero(dep_sds, sdslen(dep_sds), &ret_dep_u64) ||
                ret_dep_u64 > 65534 ||
                !aaParseStrictU64NoLeadZero(hlc_sds, sdslen(hlc_sds), &ret_hlc) ||
                aaParseRetireWritersCsv(csv_sds, sdslen(csv_sds), &csv_cands, &csv_cnt) != C_OK) {
                zfree(csv_cands);
                if (!c->flag.reply_off) addReplyError(c, "invalid AA_OP_STREAM_RETIRE RETIRE arguments");
                else freeClientAsync(c);
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            uint16_t ret_dep = (uint16_t)ret_dep_u64;
            if (aaShardIdEq(&ret_sid, &server.aa_shard_id)) {
                zfree(csv_cands);
                serverLog(LL_WARNING, "AA: Ignoring AA_OP_STREAM_RETIRE targeting self shard_id");
                lost_frame = 1;
                goto relay_and_aof;
            }
            aaKnownPeer *existing_kp = aaFindKnownPeer(&ret_sid);
            if (existing_kp && existing_kp->deployment_id != 0 && existing_kp->deployment_id != ret_dep) {
                zfree(csv_cands);
                server.aa_duplicate_shard_id_total++;
                if (!c->flag.reply_off) addReplyError(c, "DUPLICATE_SHARD_ID in stream retirement");
                else freeClientAsync(c);
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }

            aaRetireWriterCand *cands = NULL;
            size_t cand_cnt = 0, cand_cap = 0;
            for (size_t ci = 0; ci < csv_cnt; ci++) {
                aaCollectRetireCand(&cands, &cand_cnt, &cand_cap,
                                    csv_cands[ci].deployment_id, csv_cands[ci].epoch, csv_cands[ci].replid_tag);
            }
            zfree(csv_cands);
            aaCollectLocalRetireCandsForShard(&ret_sid, ret_dep, &cands, &cand_cnt, &cand_cap);

            uint64_t eff_ret_hlc = ret_hlc;
            if (existing_kp) {
                if (existing_kp->retired_hlc > eff_ret_hlc) eff_ret_hlc = existing_kp->retired_hlc;
                if (existing_kp->last_acked_hlc > eff_ret_hlc) eff_ret_hlc = existing_kp->last_acked_hlc;
            }
            aaOriginOffset *rv = aaFindVRepl(&ret_sid);
            if (rv && rv->last_applied_hlc > eff_ret_hlc) eff_ret_hlc = rv->last_applied_hlc;

            int kp_created = (existing_kp == NULL);
            aaKnownPeer *kp = existing_kp ? existing_kp : aaGetOrCreateKnownPeerEx(&ret_sid, ret_dep, 0, AA_KP_CAP_HARD);
            if (!kp) {
                zfree(cands);
                if (!c->flag.reply_off) addReplyError(c, "failed allocating retired peer");
                else freeClientAsync(c);
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }

            size_t new_needed = 0, existing_cnt = 0;
            for (size_t i = 0; i < cand_cnt; i++) {
                if (aaFindRetiredWriter(cands[i].deployment_id, cands[i].epoch, cands[i].replid_tag)) {
                    existing_cnt++;
                } else {
                    new_needed++;
                }
            }
            aaRetireWriterCand *staged_keys = new_needed ? zmalloc(new_needed * sizeof(*staged_keys)) : NULL;
            size_t staged_cnt = 0;
            aaRetireExistingBackup *backups = existing_cnt ? zmalloc(existing_cnt * sizeof(*backups)) : NULL;
            size_t backup_cnt = 0;
            int stage_ok = 1;
            for (size_t i = 0; i < cand_cnt; i++) {
                aaRetiredWriter *ex = aaFindRetiredWriter(cands[i].deployment_id, cands[i].epoch, cands[i].replid_tag);
                if (ex) {
                    backups[backup_cnt].rw = ex;
                    backups[backup_cnt].prev_hlc = ex->retired_hlc;
                    backups[backup_cnt].prev_sweep_gen = ex->sweep_gen;
                    backup_cnt++;
                    if (eff_ret_hlc > ex->retired_hlc) ex->retired_hlc = eff_ret_hlc;
                    ex->sweep_gen = 0;
                } else {
                    if (aaRegisterRetiredWriter(cands[i].deployment_id, cands[i].epoch,
                                                cands[i].replid_tag, eff_ret_hlc, AA_RW_CAP_HARD, 0) != C_OK) {
                        stage_ok = 0;
                        break;
                    }
                    staged_keys[staged_cnt++] = cands[i];
                }
            }

            int prev_active = kp->active_in_quorum;
            int prev_fenced = kp->reintegration_fenced;
            int prev_force_ff = kp->force_fullsync_persisted;
            int prev_retired = kp->retired;
            uint64_t prev_retired_hlc = kp->retired_hlc;
            uint16_t prev_dep = kp->deployment_id;
            if (stage_ok) {
                if (kp->deployment_id == 0) kp->deployment_id = ret_dep;
                kp->retired = 1;
                kp->active_in_quorum = 0;
                kp->reintegration_fenced = 0;
                kp->force_fullsync_persisted = 0;
                kp->retired_hlc = eff_ret_hlc;
            }
            if (!stage_ok || aaLineageConfSaveAtomic() != C_OK) {
                for (size_t i = 0; i < staged_cnt; i++) {
                    aaDeleteRetiredWriter(staged_keys[i].deployment_id, staged_keys[i].epoch, staged_keys[i].replid_tag);
                }
                for (size_t i = 0; i < backup_cnt; i++) {
                    backups[i].rw->retired_hlc = backups[i].prev_hlc;
                    backups[i].rw->sweep_gen = backups[i].prev_sweep_gen;
                }
                if (kp_created) {
                    listNode *knode = listSearchKey(server.aa_known_peers, kp);
                    if (knode) listDelNode(server.aa_known_peers, knode);
                    aaFreeKnownPeer(kp);
                } else {
                    kp->deployment_id = prev_dep;
                    kp->active_in_quorum = prev_active;
                    kp->reintegration_fenced = prev_fenced;
                    kp->force_fullsync_persisted = prev_force_ff;
                    kp->retired = prev_retired;
                    kp->retired_hlc = prev_retired_hlc;
                }
                zfree(staged_keys);
                zfree(backups);
                zfree(cands);
                if (!c->flag.reply_off) addReplyError(c, "failed to persist AA_OP_STREAM_RETIRE");
                else freeClientAsync(c);
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            zfree(staged_keys);
            zfree(backups);
            zfree(cands);
            if (server.aa_peer_links) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_peer_links, &li);
                while ((ln = listNext(&li)) != NULL) {
                    aaPeerLink *link = ln->value;
                    if (link->has_peer_uuid && aaShardIdEq(&link->peer_shard_id, &ret_sid)) {
                        link->retired = 1;
                        aaPeerLinkResetConn(link);
                    }
                }
            }
            if (server.aa_outbound_peers) {
                listIter li;
                listNode *ln;
                listRewind(server.aa_outbound_peers, &li);
                while ((ln = listNext(&li)) != NULL) {
                    client *cl = ln->value;
                    if (cl && cl->aa && cl->aa->has_peer_uuid &&
                        aaShardIdEq(&cl->aa->peer_shard_id, &ret_sid) &&
                        !cl->flag.close_asap) {
                        freeClientAsync(cl);
                    }
                }
            }
            goto relay_and_aof;
        } else if (sub_argc == 2 && aaStrEq(sub_argv[0], "PRUNED")) {
            sds tup = objectGetVal(sub_argv[1]);
            uint16_t p_dep = 0;
            uint64_t p_ep = 0, p_tag = 0, p_hlc = 0;
            if (aaParsePrunedTuple(tup, sdslen(tup), &p_dep, &p_ep, &p_tag, &p_hlc) != C_OK) {
                if (!c->flag.reply_off) addReplyError(c, "invalid AA_OP_STREAM_RETIRE PRUNED arguments");
                else freeClientAsync(c);
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            int emitter_precedes =
                (hdr.deployment_id < (uint16_t)server.aa_deployment_id) ||
                (hdr.deployment_id == (uint16_t)server.aa_deployment_id &&
                 aaShardIdCmp(&hdr_sid, &server.aa_shard_id) < 0);
            aaRetiredWriter *prw = aaFindRetiredWriter(p_dep, p_ep, p_tag);
            if (prw && prw->self_owned == 0 && p_hlc >= prw->retired_hlc && emitter_precedes) {
                prw->pending_prune = 1;
                if (aaLineageConfSaveAtomic() != C_OK) {
                    prw->pending_prune = 0;
                    serverLog(LL_WARNING, "AA: Failed to persist PRUNED removal; closing link");
                    if (!c->flag.reply_off) addReplyError(c, "failed to persist PRUNED removal");
                    else freeClientAsync(c);
                    sdsfree(canon_frame);
                    goto cleanup_noreply;
                }
                aaDeleteRetiredWriter(p_dep, p_ep, p_tag);
            }
            goto relay_and_aof;
        } else {
            if (!c->flag.reply_off) addReplyError(c, "invalid AA_OP_STREAM_RETIRE subcommand");
            else freeClientAsync(c);
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
    }

    if (hdr.op_type == AA_OP_MULTI) {
        if (sub_argc != 1 || !sub_argv[0]) {
            if (is_aof_replay) {
                serverLog(LL_WARNING, "Fatal: AOF malformed AA_OP_MULTI argc=%d", sub_argc);
                exit(1);
            }
            if (c->flag.reply_off && c->flag.icr_peer) {
                aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, 0, 0, 1,
                                   "malformed AA_OP_MULTI argc");
            } else if (is_local_ha_repl) {
                freeClientAsync(c);
            } else if (!c->flag.reply_off) {
                addReplyError(c, "invalid AA_OP_MULTI payload");
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        sds mpay = objectGetVal(sub_argv[0]);
        if (aaMultiDecodeAndValidate(mpay, sdslen(mpay), &multi_ops, &multi_cnt) != C_OK) {
            if (is_aof_replay) {
                serverLog(LL_WARNING, "Fatal: AOF malformed AA_OP_MULTI envelope");
                exit(1);
            }
            if (c->flag.reply_off && c->flag.icr_peer) {
                aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, 0, 0, 1,
                                   "invalid AA_OP_MULTI envelope");
            } else if (is_local_ha_repl) {
                freeClientAsync(c);
            } else if (!c->flag.reply_off) {
                addReplyError(c, "invalid AA_OP_MULTI envelope");
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }

        /* Phase 1: pre-validate every sub-op, cluster slot uniformity, CRDT classify,
         * and RESTORE decode strictly before any DB or lineage mutation. */
        int any_owned = 0, any_unowned = 0, multi_slot = -1, mixed_slots = 0;
        int any_crdt_delta = 0, any_crdt_state = 0;
        const char *p1_err = NULL;
        for (size_t mi = 0; mi < multi_cnt; mi++) {
            aaMultiSubOp *op = &multi_ops[mi];
            if (op->sub_op_type == AA_OP_CRDT_DELTA || op->sub_op_type == AA_OP_CRDT_STATE) {
                uint8_t cid = op->sub_crdt_type_id;
                if (!aa_hooks.on_remote_apply || !aa_hooks.has_explicit_classify ||
                    !aa_hooks.has_explicit_classify(cid)) {
                    p1_err = "CRDT type missing explicit classify_delta or module unloaded";
                    break;
                }
                if (op->sub_op_type == AA_OP_CRDT_DELTA) {
                    if (op->sub_argc != 2 || !aa_hooks.on_classify_delta) {
                        p1_err = "invalid AA_OP_MULTI CRDT_DELTA sub-op";
                        break;
                    }
                    sds dp = objectGetVal(op->sub_argv[1]);
                    int dc = aa_hooks.on_classify_delta(cid, dp, sdslen(dp));
                    if (dc != AA_DELTA_CLASS_MUTATION) {
                        p1_err = "AA_OP_MULTI CRDT_DELTA rejected by strict classify_delta";
                        break;
                    }
                    any_crdt_delta = 1;
                } else {
                    if (op->sub_argc != 2 &&
                        !(op->sub_argc == 4 && aaStrEq(op->sub_argv[2], "pxat"))) {
                        p1_err = "invalid AA_OP_MULTI CRDT_STATE sub-op";
                        break;
                    }
                    if (op->sub_argc == 4) {
                        long long px = 0;
                        if (getLongLongFromObject(op->sub_argv[3], &px) != C_OK) {
                            p1_err = "invalid AA_OP_MULTI CRDT_STATE pxat";
                            break;
                        }
                    }
                    any_crdt_state = 1;
                }
            } else if (op->sub_op_type == AA_OP_TOMBSTONE) {
                if (op->sub_argc != 2 || !aaStrEq(op->sub_argv[0], "del")) {
                    p1_err = "invalid AA_OP_MULTI TOMBSTONE sub-op";
                    break;
                }
            } else if (op->sub_op_type == AA_OP_TTL_ONLY) {
                if (aaStrEq(op->sub_argv[0], "persist")) {
                    if (op->sub_argc != 2) { p1_err = "invalid AA_OP_MULTI PERSIST"; break; }
                } else if (aaStrEq(op->sub_argv[0], "pexpireat")) {
                    long long when = 0;
                    if (op->sub_argc != 3 || getLongLongFromObject(op->sub_argv[2], &when) != C_OK) {
                        p1_err = "invalid AA_OP_MULTI PEXPIREAT";
                        break;
                    }
                } else {
                    p1_err = "invalid AA_OP_MULTI TTL_ONLY command";
                    break;
                }
            } else if (op->sub_op_type == AA_OP_LWW_BLIND) {
                if (aaStrEq(op->sub_argv[0], "set")) {
                    if (op->sub_argc == 5) {
                        long long px = 0;
                        if (!aaStrEq(op->sub_argv[3], "pxat") ||
                            getLongLongFromObject(op->sub_argv[4], &px) != C_OK) {
                            p1_err = "invalid AA_OP_MULTI SET PXAT";
                            break;
                        }
                    } else if (op->sub_argc != 3) {
                        p1_err = "invalid AA_OP_MULTI SET argc";
                        break;
                    }
                } else if (aaStrEq(op->sub_argv[0], "restore")) {
                    long long rttl = 0;
                    int has_absttl = 0;
                    uint16_t rdbver = 0;
                    if (op->sub_argc < 4 ||
                        getLongLongFromObject(op->sub_argv[2], &rttl) != C_OK || rttl < 0 ||
                        verifyDumpPayload(objectGetVal(op->sub_argv[3]), sdslen(objectGetVal(op->sub_argv[3])), &rdbver) != C_OK) {
                        p1_err = "invalid AA_OP_MULTI RESTORE payload";
                        break;
                    }
                    for (int j = 4; j < op->sub_argc; j++) {
                        if (aaStrEq(op->sub_argv[j], "absttl")) has_absttl = 1;
                    }
                    if (rttl > 0 && !has_absttl) {
                        p1_err = "AA_OP_MULTI RESTORE missing ABSTTL";
                        break;
                    }
                    rio payload;
                    rioInitWithBuffer(&payload, objectGetVal(op->sub_argv[3]));
                    int type = rdbLoadObjectType(&payload);
                    sds rks = objectGetVal(op->sub_argv[1]);
                    op->restore_newval = (type != -1 && !(rdbIsForeignVersion(rdbver) && type >= RDB_FOREIGN_TYPE_MIN))
                                             ? rdbLoadObject(type, &payload, rks, hdr.dbid, NULL, RDBFLAGS_NONE, 0)
                                             : NULL;
                    if (!op->restore_newval) {
                        p1_err = "invalid AA_OP_MULTI RESTORE object";
                        break;
                    }
                    op->is_restore = 1;
                    op->restore_rttl = rttl;
                } else {
                    p1_err = "invalid AA_OP_MULTI LWW_BLIND command";
                    break;
                }
            }
            if (!is_aof_replay && !is_local_ha_repl && server.cluster_enabled) {
                int sl = aaExtractFrameSlot(op->sub_op_type, op->sub_argv, op->sub_argc);
                if (multi_slot == -1) multi_slot = sl;
                else if (multi_slot != sl) { mixed_slots = 1; p1_err = "multi-mixed-slots"; break; }
                if (aaSlotIsOwnedForFrame(sl, is_slot_migration)) any_owned = 1;
                else any_unowned = 1;
            }
        }
        if (!p1_err && any_owned && any_unowned) {
            mixed_slots = 1;
            p1_err = "multi-mixed-slots";
        }
        if (p1_err) {
            if (is_aof_replay) {
                serverLog(LL_WARNING, "Fatal: AOF AA_OP_MULTI Phase-1 failed: %s", p1_err);
                exit(1);
            }
            if (is_local_ha_repl) {
                serverLog(LL_WARNING, "AA: Local HA AA_OP_MULTI Phase-1 failed: %s", p1_err);
                freeClientAsync(c);
            } else if (c->flag.reply_off && c->flag.icr_peer) {
                aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, 0, 0,
                                   mixed_slots ? 0 : 1, p1_err);
            } else if (!c->flag.reply_off) {
                addReplyError(c, p1_err);
            }
            sdsfree(canon_frame);
            goto cleanup_noreply;
        }
        if (!is_aof_replay && !is_local_ha_repl && server.cluster_enabled && !any_owned) {
            slot_filtered = 1;
            batch_slot = multi_slot;
            server.aa_slot_filtered_total++;
            goto relay_and_aof;
        }
        batch_slot = server.cluster_enabled ? multi_slot : -1;
        db = createDatabaseIfNeeded(hdr.dbid);

        /* Retired-shard drops match single-op non-maintenance handling; closed-writer
         * checks apply ONLY to AA_OP_CRDT_DELTA when !is_split_hdr, skipping only those
         * delta sub-ops in Phase-2 so SET/DEL/TTL and AA_OP_CRDT_STATE still apply. */
        int multi_writer_closed = 0;
        int rw_extended = 0;
        uint64_t prev_ret_hlc = 0, prev_sweep_gen = 0, saved_ret_hlc = 0;
        (void)any_crdt_state;
        if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
            if (aaIsShardIdRetired(&hdr_sid)) {
                server.aa_lww_remote_lost_total++;
                lost_frame = 1;
                goto relay_and_aof;
            }
            if (any_crdt_delta && !is_split_hdr) {
                rw = aaFindRetiredWriter(hdr.deployment_id, hdr.failover_epoch, aaReplidTag64(replid_str));
                if (rw != NULL && rw->retired_hlc > 0 && aaComputeGlobalCausalFloor() > rw->retired_hlc) {
                    multi_writer_closed = 1;
                }
            }
            if (rw != NULL && !multi_writer_closed && any_crdt_delta && !is_split_hdr && hdr.hlc > rw->retired_hlc) {
                prev_ret_hlc = rw->retired_hlc;
                prev_sweep_gen = rw->sweep_gen;
                saved_ret_hlc = hdr.hlc;
                rw->retired_hlc = saved_ret_hlc;
                rw->sweep_gen = 0;
                if (aaLineageConfSaveAtomic() != C_OK) {
                    rw->retired_hlc = prev_ret_hlc;
                    rw->sweep_gen = prev_sweep_gen;
                    if (c->flag.reply_off && c->flag.icr_peer) {
                        aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type, 0, 0, 0,
                                           "failed to persist extended retired_hlc");
                    } else if (!c->flag.reply_off && !is_aof_replay) {
                        addReplyError(c, "failed to persist extended retired_hlc");
                    }
                    sdsfree(canon_frame);
                    goto cleanup_noreply;
                }
                rw_extended = 1;
            }
        }

        /* Phase 2: apply all pre-validated sub-ops under outer (hdr.hlc, hdr.deployment_id). */
        for (size_t mi = 0; mi < multi_cnt; mi++) {
            aaMultiSubOp *op = &multi_ops[mi];
            if (multi_writer_closed && op->sub_op_type == AA_OP_CRDT_DELTA) {
                server.aa_lww_remote_lost_total++;
                continue;
            }
            uint64_t eff_vhlc = (op->sub_flags & AA_FLAG_HAS_VAL_HLC) ? op->sub_val_hlc : val_hlc;
            int arc = aaApplySingleSubOp(c, db, &hdr, op->sub_op_type, op->sub_crdt_type_id,
                                         op->sub_flags, &hdr_sid, replid_str, prev_hlc, eff_vhlc,
                                         0, is_aof_replay, is_local_ha_repl,
                                         op->sub_argv, op->sub_argc,
                                         op->is_restore ? &op->restore_newval : NULL,
                                         op->restore_rttl);
            if (arc < 0) {
                if (rw_extended && mi == 0) {
                    rw->retired_hlc = prev_ret_hlc;
                    rw->sweep_gen = prev_sweep_gen;
                    if (aaLineageConfSaveAtomic() != C_OK) {
                        rw->retired_hlc = saved_ret_hlc;
                        rw->sweep_gen = 0;
                        serverLog(LL_WARNING,
                                  "AA: Failed rolling back extended retired_hlc after AA_OP_MULTI Phase-2 failure; keeping=%llu",
                                  (unsigned long long)saved_ret_hlc);
                    }
                }
                if (is_aof_replay) {
                    serverLog(LL_WARNING, "Fatal: AOF AA_OP_MULTI Phase-2 apply failed at sub_op=%zu/%zu op=%u",
                              mi, multi_cnt, (unsigned)op->sub_op_type);
                    exit(1);
                }
                if (is_local_ha_repl) {
                    serverLog(LL_WARNING, "AA: Local HA AA_OP_MULTI Phase-2 apply failed at sub_op=%zu/%zu; closing link",
                              mi, multi_cnt);
                    freeClientAsync(c);
                } else if (c->flag.reply_off && c->flag.icr_peer) {
                    aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type,
                                       op->sub_crdt_type_id, 0, 1, "AA_OP_MULTI Phase-2 apply failed");
                } else if (!c->flag.reply_off) {
                    addReplyError(c, "AA_OP_MULTI Phase-2 apply failed");
                }
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
        }
        goto relay_and_aof;
    }

    if (sub_argc < 2) {
        sdsfree(canon_frame);
        goto done;
    }
    /* Skip DB mutation on unowned cluster slots while still routing through
     * relay_and_aof so cursors advance contiguously and downstream owners receive
     * the frame. Local HA replicas trust the primary (AA_FLAG_LOCAL_HA_REPL) to
     * avoid gossip-lag write drops; AOF replay bypasses filtering on restart. */
    if (!is_aof_replay && !is_local_ha_repl && server.cluster_enabled) {
        int slot = aaExtractFrameSlot(hdr.op_type, sub_argv, sub_argc);
        if (!aaSlotIsOwnedForFrame(slot, is_slot_migration)) {
            slot_filtered = 1;
            server.aa_slot_filtered_total++;
            goto relay_and_aof;
        }
    }

    db = createDatabaseIfNeeded(hdr.dbid);

    /* Retired-stream and closed-writer drops run after slot filtering so unowned
     * frames count solely under aa_slot_filtered_total and never mutate rw->retired_hlc. */
    if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
        if (hdr.op_type == AA_OP_CRDT_STATE && aaIsShardIdRetired(&hdr_sid)) {
            server.aa_lww_remote_lost_total++;
            lost_frame = 1;
            goto relay_and_aof;
        }
        if (!is_maintenance && hdr.op_type == AA_OP_CRDT_DELTA && !is_split_hdr) {
            rw = aaFindRetiredWriter(hdr.deployment_id, hdr.failover_epoch, aaReplidTag64(replid_str));
            if (rw != NULL && rw->retired_hlc > 0 && aaComputeGlobalCausalFloor() > rw->retired_hlc) {
                writer_closed = 1;
            }
        }
        if (!is_maintenance && (aaIsShardIdRetired(&hdr_sid) || writer_closed)) {
            server.aa_lww_remote_lost_total++;
            lost_frame = 1;
            goto relay_and_aof;
        }
    }

    robj *raw_key = (hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE)
                        ? sub_argv[0]
                        : sub_argv[1];
    key_dec = sdsEncodedObject(raw_key) ? NULL : getDecodedObject(raw_key);
    robj *key = key_dec ? key_dec : raw_key;
    sds ksds = objectGetVal(key);

    uint64_t flush_hlc = 0;
    uint16_t flush_reg = 0;
    aaMaxFlushMetaForKey(db, ksds, &flush_hlc, &flush_reg);
    if (flush_hlc != 0 && aaHlcCompare(hdr.hlc, hdr.deployment_id, flush_hlc, flush_reg) <= 0) {
        server.aa_lww_remote_lost_total++;
        lost_frame = 1;
        goto relay_and_aof;
    }


    if (hdr.op_type == AA_OP_CRDT_DELTA || hdr.op_type == AA_OP_CRDT_STATE) {
        /* Save-first: persist extended retired_hlc strictly before mutating server.db.
         * Roll both retired_hlc and sweep_gen back on save failure so DB, RAM, and disk stay atomic. */
        int rw_extended = 0;
        uint64_t prev_ret_hlc = 0, prev_sweep_gen = 0, saved_ret_hlc = 0;
        if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl &&
            rw != NULL && !writer_closed && !is_maintenance && hdr.hlc > rw->retired_hlc) {
            prev_ret_hlc = rw->retired_hlc;
            prev_sweep_gen = rw->sweep_gen;
            saved_ret_hlc = hdr.hlc;
            rw->retired_hlc = saved_ret_hlc;
            rw->sweep_gen = 0;
            if (aaLineageConfSaveAtomic() != C_OK) {
                rw->retired_hlc = prev_ret_hlc;
                rw->sweep_gen = prev_sweep_gen;
                serverLog(LL_WARNING,
                          "AA: Failed persisting extended retired_hlc for deployment=%u epoch=%llu; aborting apply",
                          (unsigned)hdr.deployment_id, (unsigned long long)hdr.failover_epoch);
                if (c->flag.reply_off && c->flag.icr_peer) {
                    aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type,
                                       (uint8_t)AA_FRAME_GET_CRDT_TYPE(hdr.flags), is_maintenance, 0,
                                       "failed to persist extended retired_hlc");
                } else if (!c->flag.reply_off && !is_aof_replay) {
                    addReplyError(c, "failed to persist extended retired_hlc");
                }
                sdsfree(canon_frame);
                goto cleanup_noreply;
            }
            rw_extended = 1;
        }
        int arc = aaApplySingleSubOp(c, db, &hdr, hdr.op_type,
                                     (uint8_t)AA_FRAME_GET_CRDT_TYPE(hdr.flags),
                                     hdr.flags, &hdr_sid, replid_str, prev_hlc, val_hlc,
                                     is_maintenance, is_aof_replay, is_local_ha_repl,
                                     sub_argv, sub_argc, NULL, 0);
        if (arc >= 0) goto relay_and_aof;
        if (rw_extended) {
            rw->retired_hlc = prev_ret_hlc;
            rw->sweep_gen = prev_sweep_gen;
            if (aaLineageConfSaveAtomic() != C_OK) {
                rw->retired_hlc = saved_ret_hlc;
                rw->sweep_gen = 0;
                serverLog(LL_WARNING,
                          "AA: Failed rolling back extended retired_hlc after CRDT apply failure; keeping persisted value=%llu",
                          (unsigned long long)saved_ret_hlc);
            }
        }
        if (is_aof_replay) {
            serverLog(LL_WARNING, "Fatal: AOF CRDT frame apply failed");
            exit(1);
        }
        if (is_local_ha_repl) {
            serverLog(LL_WARNING, "AA: Local HA primary CRDT frame apply failed; closing link");
            freeClientAsync(c);
        } else if (c->flag.reply_off && c->flag.icr_peer) {
            aaFailIcrPeerApply(c, &hdr_sid, hdr.origin_offset, hdr.hlc, hdr.op_type,
                               (uint8_t)AA_FRAME_GET_CRDT_TYPE(hdr.flags), is_maintenance, 1,
                               "CRDT apply failed");
        } else if (!c->flag.reply_off) {
            addReplyError(c, "CRDT apply failed");
        }
        sdsfree(canon_frame);
        goto cleanup_noreply;
    }

    if (aaApplySingleSubOp(c, db, &hdr, hdr.op_type, 0, hdr.flags, &hdr_sid, replid_str,
                             prev_hlc, val_hlc, is_maintenance, is_aof_replay, is_local_ha_repl,
                             sub_argv, sub_argc, NULL, 0) == 2) {
        sdsfree(canon_frame);
        goto done;
    }

relay_and_aof:
    /* Valid losing canonical AAFRAMEs still route through relay_and_aof with
     * lost_frame=1 so relays, HA replicas, and AOF observe contiguous stream
     * offsets with no causal gaps, while DB writes and SPLIT_RECONCILED
     * emissions remain suppressed (and slot-export forwarding skips losers). */
    if (!is_aof_replay && !is_slot_migration && !is_local_ha_repl) {
        uint8_t is_split = (hdr.flags & AA_FLAG_SPLIT_RECONCILED) ? 1 : 0;
        if (is_self_orphan) {
            /* Never poison v_repl[self] or self backlog with a foreign origin_replid;
             * orphan frames stay isolated in the bounded FIFO dedup ring. */
            aaOriginOffset *self_v = aaGetOrCreateVRepl(&server.aa_shard_id, (uint16_t)server.aa_deployment_id);
            if (hdr.origin_offset != 0) {
                (void)aaDedupInsert(self_v, replid_str, hdr.origin_offset, is_split);
            }
            /* Suppress orphan re-emission for unowned slots so a shard that skipped
             * local state never invents phantom tombstones or writes. */
            if (!lost_frame && !slot_filtered) {
                server.aa_fork_sibling_merged_total++;
                if (!is_split) {
                    aaReemitOrphanFrame(db, &hdr, prev_hlc, val_hlc, sub_argv, sub_argc);
                }
            }
            sdsfree(canon_frame);
            goto done;
        }
        if (is_split) {
            /* Only clear persisted force_fullsync when the peer already carries it,
             * avoiding per-frame fsync churn and unknown-UUID entries in aa-lineage.conf.
             * Hoisted above is_foreign_orphan so orphan and normal reconciles share one path. */
            aaKnownPeer *kp = aaFindKnownPeer(&hdr_sid);
            if (kp != NULL && kp->force_fullsync_persisted && !kp->reintegration_fenced && !kp->retired) {
                if (aaLineageSetPeerForceFullsync(&hdr_sid, hdr.deployment_id, 0) == C_OK) {
                    kp->force_fullsync_persisted = 0;
                } else {
                    char us[AA_SHARD_ID_STR_MAX + 1];
                    aaShardIdToStr(&hdr_sid, us);
                    serverLog(LL_WARNING, "AA: Failed to clear persisted force_fullsync for stream=%s on split reconcile",
                              us);
                }
            }
        }
        if (is_foreign_orphan) {
            /* Foreign orphans must never advance contiguous v_repl cursors; keep them
             * isolated in the bounded FIFO dedup ring so duplicate deliveries drop. */
            aaOriginOffset *dv = aaGetOrCreateVRepl(&hdr_sid, hdr.deployment_id);
            if (hdr.origin_offset != 0) {
                (void)aaDedupInsert(dv, replid_str, hdr.origin_offset, is_split);
            }
            if (!lost_frame && !slot_filtered && !is_split && hdr.op_type != AA_OP_STREAM_RETIRE) {
                aaReemitOrphanFrame(db, &canon_hdr, prev_hlc, val_hlc, sub_argv, sub_argc);
            }
            sdsfree(canon_frame);
            goto done;
        }
        aaOriginOffset *prev_v = NULL;
        uint64_t prev_v_off = 0, prev_v_ep = 0;
        char prev_v_replid[AA_REPLID_SIZE + 1] = {0};
        if (slot_filtered && c->flag.icr_peer && canon_len > 0) {
            prev_v = aaFindVRepl(&hdr_sid);
            if (prev_v) {
                prev_v_off = prev_v->offset;
                prev_v_ep = prev_v->epoch;
                aaCopyReplid(prev_v_replid, prev_v->origin_replid);
            }
        }
        if (c->flag.icr_peer && canon_len > 0) {
            /* hdr.origin_offset is canonical in hdr_sid's stream regardless of whether
             * this frame arrived directly or via a relay hop, so advance_offset is
             * always 1. Advancing before the coverage check lets contiguous in-order
             * streams skip allocating the dedup ring (0 B). */
            aaAdvanceVReplEx(&hdr_sid, hdr.deployment_id, replid_str, hdr.failover_epoch,
                             hdr.origin_offset, (uint64_t)canon_len, hdr.hlc, 1);
        }
        aaOriginOffset *dv = aaGetOrCreateVRepl(&hdr_sid, hdr.deployment_id);
        if (c->flag.icr_peer && canon_len > 0 && c->aa && c->aa->peer_link) {
            aaPeerLink *pl = c->aa->peer_link;
            if ((pl->consecutive_apply_fails > 0 || pl->apply_fail_backoff_ms > 0) &&
                aaShardIdEq(&hdr_sid, &pl->last_fail_shard_id) &&
                (pl->last_fail_offset > 0 ? dv->offset >= pl->last_fail_offset : dv->offset > 0)) {
                pl->apply_fail_backoff_ms = 0;
                pl->consecutive_apply_fails = 0;
                pl->last_fail_offset = 0;
                memset(&pl->last_fail_shard_id, 0, sizeof(pl->last_fail_shard_id));
            }
        }
        if (slot_filtered && c->flag.icr_peer && canon_len > 0) {
            ha_cursor_advanced = (!prev_v ||
                                  dv->offset != prev_v_off ||
                                  dv->epoch != prev_v_ep ||
                                  strcmp(dv->origin_replid, prev_v_replid) != 0);
        }
        if (hdr.origin_offset != 0 &&
            !aaIsCoveredByContigOffset(dv, replid_str, hdr.failover_epoch, hdr.origin_offset, is_split, 0)) {
            (void)aaDedupInsert(dv, replid_str, hdr.origin_offset, is_split);
        }
    } else if (is_aof_replay || is_local_ha_repl) {
        aaAdvanceVReplEx(&hdr_sid, hdr.deployment_id, replid_str, hdr.failover_epoch,
                         hdr.origin_offset, (uint64_t)canon_len, hdr.hlc, 1);
        if (is_aof_replay) {
            aaOriginOffset *v = aaGetOrCreateVRepl(&hdr_sid, hdr.deployment_id);
            if (v->offset > v->durable_offset) v->durable_offset = v->offset;
            if (v->last_applied_hlc > v->last_durable_hlc) v->last_durable_hlc = v->last_applied_hlc;
            if (v->last_contig_hlc > v->last_contig_durable_hlc) v->last_contig_durable_hlc = v->last_contig_hlc;
        }
    }
    if (!is_aof_replay) {
        if (!is_slot_migration) {
            aaBacklogAppendSetEx(&hdr_sid, canon_hdr.deployment_id, canon_frame, canon_len, canon_hdr.hlc,
                                 canon_hdr.origin_offset, replid_str, canon_hdr.failover_epoch, &ov);
            if (canon_hdr.origin_offset == 0 && !aaShardIdEq(&hdr_sid, &server.aa_shard_id)) {
                aaOriginBacklog *ob = aaFindOriginBacklog(&hdr_sid);
                if (ob && replid_str[0] != '\0') {
                    if (ob->active_replid[0] == '\0' || aaIsAllZeroHex40(ob->active_replid)) {
                        aaCopyReplid(ob->active_replid, replid_str);
                    }
                    if (strcmp(ob->active_replid, replid_str) == 0 && hdr.failover_epoch > ob->failover_epoch) {
                        ob->failover_epoch = hdr.failover_epoch;
                    }
                }
            }
            if (!is_local_ha_repl) {
                aaSendFrameToOutboundPeersSetEx(canon_frame, canon_len, canon_hdr.seen_mask,
                                                &hdr_sid, canon_hdr.deployment_id, canon_hdr.origin_offset,
                                                canon_hdr.hlc, &ov);
                if (!slot_filtered) {
                    aaFeedLocalHaReplicasFrame(canon_hdr.dbid, &canon_hdr, prev_hlc, val_hlc,
                                               sub_argv, sub_argc, !lost_frame, batch_slot);
                } else if (!db_filtered && hdr.op_type == AA_OP_DB_EPOCH) {
                    /* Pass rare unowned flushslot markers through so replica flush fences
                     * stay aligned without triggering slot-export forwarding. */
                    aaFeedLocalHaReplicasFrame(canon_hdr.dbid, &canon_hdr, prev_hlc, val_hlc,
                                               sub_argv, sub_argc, 0, -1);
                } else if (ha_cursor_advanced) {
                    aaOriginOffset *hv = aaFindVRepl(&hdr_sid);
                    if (hv) aaFeedLocalHaLineageBookmark(hv, canon_hdr.hlc);
                }
            }
        } else if (!db_filtered && !is_local_ha_repl && !lost_frame && hdr.op_type == AA_OP_DB_EPOCH) {
            /* Forward migrated slot flush fences (flushslot/FLUSHDB/FLUSHALL) to target's local HA replicas. */
            aaFeedLocalHaReplicasFrame(canon_hdr.dbid, &canon_hdr, prev_hlc, val_hlc,
                                       sub_argv, sub_argc, 0, -1);
        }
        if (server.aof_state == AOF_ON ||
            (server.aof_state == AOF_WAIT_REWRITE && server.child_type == CHILD_TYPE_AOF)) {
            if (!db_filtered && (!slot_filtered || hdr.op_type == AA_OP_DB_EPOCH)) {
                server.aof_buf = sdscatlen(server.aof_buf, canon_frame, canon_len);
            } else {
                /* Mark dirty even when an out-of-order frame did not advance the cursor
                 * so aaSendFrameToOutboundPeers' hold-queue batch seq still flushes. */
                server.aa_aof_lineage_dirty = 1;
            }
        }
    }
    sdsfree(canon_frame);

done:
    latencyAddSampleIfNeeded(hdr.op_type == AA_OP_MULTI ? "aa_multi_apply" : "aa_frame_apply",
                             ustime() - aa_frame_start_us);
    aaOverflowSetFree(&ov);
    if (multi_ops) {
        aaMultiFreeSubOps(multi_ops, multi_cnt);
        multi_ops = NULL;
        multi_cnt = 0;
    }
    if (key_dec) {
        decrRefCount(key_dec);
        key_dec = NULL;
    }
    if (!c->flag.reply_off && c->id != CLIENT_ID_AOF) {
        addReply(c, shared.ok);
    }
    return;

cleanup_noreply:
    aaOverflowSetFree(&ov);
    if (multi_ops) {
        aaMultiFreeSubOps(multi_ops, multi_cnt);
        multi_ops = NULL;
        multi_cnt = 0;
    }
    if (key_dec) {
        decrRefCount(key_dec);
        key_dec = NULL;
    }
}

static void aaPurgeSupersededInSlot(serverDb *db,
                                    int slot,
                                    uint64_t flush_hlc,
                                    uint16_t flush_reg,
                                    int notify) {
    if (db->keys && kvstoreHashtableSize(db->keys, slot) > 0) {
        kvstoreHashtableIterator *it =
            kvstoreGetHashtableIterator(db->keys, slot, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreHashtableIteratorNext(it, &entry)) {
            robj *o = entry;
            aaKeyMeta *km = aaGetKeyMeta(o);
            if (!km || aaHlcCompare(km->hlc, km->deployment_id, flush_hlc, flush_reg) <= 0) {
                sds ksds = objectGetKey(o);
                sds key_dup = notify ? sdsdup(ksds) : NULL;
                robj kobj;
                initStaticStringObject(kobj, ksds);
                signalModifiedKey(NULL, db, &kobj);
                dbSyncDelete(db, &kobj);
                if (key_dup) {
                    robj nkobj;
                    initStaticStringObject(nkobj, key_dup);
                    notifyKeyspaceEvent(NOTIFY_GENERIC, "del", &nkobj, db->id);
                    sdsfree(key_dup);
                }
            }
        }
        kvstoreReleaseHashtableIterator(it);
    }
    if (db->tombstones && kvstoreHashtableSize(db->tombstones, slot) > 0) {
        kvstoreHashtableIterator *tit =
            kvstoreGetHashtableIterator(db->tombstones, slot, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreHashtableIteratorNext(tit, &entry)) {
            aaTombstone *t = entry;
            sds ksds = t->key_data + t->key_hdr_size;
            if (aaHlcCompare(t->delete_hlc, t->deployment_id, flush_hlc, flush_reg) <= 0) {
                kvstoreHashtableDelete(db->tombstones, slot, ksds);
            }
        }
        kvstoreReleaseHashtableIterator(tit);
    }
    if (db->ttl_meta && kvstoreHashtableSize(db->ttl_meta, slot) > 0) {
        kvstoreHashtableIterator *mit =
            kvstoreGetHashtableIterator(db->ttl_meta, slot, HASHTABLE_ITER_SAFE);
        void *entry;
        while (kvstoreHashtableIteratorNext(mit, &entry)) {
            aaTtlMeta *m = entry;
            sds ksds = m->key_data + m->key_hdr_size;
            if (aaHlcCompare(m->ttl_hlc, m->deployment_id, flush_hlc, flush_reg) <= 0) {
                kvstoreHashtableDelete(db->ttl_meta, slot, ksds);
            }
        }
        kvstoreReleaseHashtableIterator(mit);
    }
}

void aaPurgeSupersededInSlots(serverDb *db,
                              const uint8_t *slot_bmp,
                              uint64_t flush_hlc,
                              uint16_t flush_reg,
                              int notify) {
    if (slot_bmp && server.cluster_enabled) {
        /* Iterate only matching slot buckets (O(bucket)) instead of scanning the full DB. */
        for (int slot = 0; slot < CLUSTER_SLOTS; slot++) {
            if (!aaSlotBitmapTest(slot_bmp, slot)) continue;
            aaPurgeSupersededInSlot(db, slot, flush_hlc, flush_reg, notify);
        }
        return;
    }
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
        if (!km || aaHlcCompare(km->hlc, km->deployment_id, flush_hlc, flush_reg) <= 0) {
            sds key_dup = notify ? sdsdup(ksds) : NULL;
            robj kobj;
            initStaticStringObject(kobj, ksds);
            signalModifiedKey(NULL, db, &kobj);
            dbSyncDelete(db, &kobj);
            if (key_dup) {
                robj nkobj;
                initStaticStringObject(nkobj, key_dup);
                notifyKeyspaceEvent(NOTIFY_GENERIC, "del", &nkobj, db->id);
                sdsfree(key_dup);
            }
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
            if (aaHlcCompare(t->delete_hlc, t->deployment_id, flush_hlc, flush_reg) <= 0) {
                int didx = aaKeyIndex(ksds, sdslen(ksds));
                kvstoreHashtableDelete(db->tombstones, didx, ksds);
            }
        }
        kvstoreIteratorRelease(tit);
    }

    if (db->ttl_meta && kvstoreSize(db->ttl_meta) > 0) {
        kvstoreIterator *mit = kvstoreIteratorInit(db->ttl_meta, HASHTABLE_ITER_SAFE);
        while (kvstoreIteratorNext(mit, &entry)) {
            aaTtlMeta *m = entry;
            sds ksds = m->key_data + m->key_hdr_size;
            if (slot_bmp && server.cluster_enabled) {
                int slot = (int)keyHashSlot(ksds, (int)sdslen(ksds));
                if (!aaSlotBitmapTest(slot_bmp, slot)) continue;
            }
            if (aaHlcCompare(m->ttl_hlc, m->deployment_id, flush_hlc, flush_reg) <= 0) {
                int didx = aaKeyIndex(ksds, sdslen(ksds));
                kvstoreHashtableDelete(db->ttl_meta, didx, ksds);
            }
        }
        kvstoreIteratorRelease(mit);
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
        {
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
            aaPutLE16(hdr + 16, db->aa_flush_deployment);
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
                        aaPutLE16(tup + 12, sm->flush_deployment);
                        aaPutLE64(tup + 14, sm->flush_epoch);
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
            aaPutLE16(tbuf + 8, t->deployment_id);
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
    /* Suppressed because RDB opcode 236 supersedes opcode 239. */
    UNUSED(rdb);
    return 0;
}

int aaRdbLoadTombstoneEx(rio *rdb, serverDb *db, int rdbflags, int *out_is_load_err) {
    if (out_is_load_err) *out_is_load_err = 0;
    sds key = rdbGenericLoadStringObject(rdb, RDB_LOAD_SDS, NULL);
    if (!key) return C_ERR;
    uint8_t tbuf[8 + 2 + 1];
    if (rioRead(rdb, tbuf, sizeof(tbuf)) == 0) {
        sdsfree(key);
        return C_ERR;
    }
    uint64_t delete_hlc = aaGetLE64(tbuf);
    uint16_t deployment_id = aaGetLE16(tbuf + 8);
    uint8_t flags = tbuf[10];
    if (deployment_id == 0 || deployment_id > 65534) {
        serverLog(LL_WARNING, "AA: Invalid RDB_OPCODE_AA_TOMBSTONE deployment_id=%u", (unsigned)deployment_id);
        if (out_is_load_err) *out_is_load_err = 1;
        sdsfree(key);
        return C_ERR;
    }

    if (rdbflags & RDBFLAGS_AA_MERGE) {
        int crdt_reset = 0;
        if (aa_hooks.on_tombstone_apply) {
            crdt_reset = aa_hooks.on_tombstone_apply(db, key, sdslen(key), delete_hlc, deployment_id);
        }
        robj *cur = dbFind(db, key);
        if (cur != NULL) {
            aaKeyMeta *km = aaGetKeyMeta(cur);
            if (!km || km->hlc == 0 || aaHlcCompare(delete_hlc, deployment_id, km->hlc, km->deployment_id) >= 0) {
                if (km && km->hlc != 0 && aaHlcCompare(delete_hlc, deployment_id, km->hlc, km->deployment_id) == 0) {
                    aaLogSameDeploymentTie("rdb-tombstone-vs-live", NULL, deployment_id, 0, NULL, delete_hlc, key);
                }
                if (crdt_reset == 1) {
                    aaClearSupersededExpiryOnCrdtReset(db, key, sdslen(key), cur, km, delete_hlc, deployment_id, 0);
                    if (km) {
                        km->hlc = delete_hlc;
                        km->deployment_id = deployment_id;
                    }
                    robj keyobj;
                    initStaticStringObject(keyobj, key);
                    signalModifiedKey(NULL, db, &keyobj);
                } else {
                    robj keyobj;
                    initStaticStringObject(keyobj, key);
                    if (dbSyncDelete(db, &keyobj)) {
                        signalModifiedKey(NULL, db, &keyobj);
                        notifyKeyspaceEvent(NOTIFY_GENERIC, "del", &keyobj, db->id);
                    }
                    aaTtlMetaDelete(db, key, sdslen(key));
                    aaTombstoneRecord(db, key, sdslen(key), delete_hlc, deployment_id, flags);
                }
            } else if (crdt_reset == 1) {
                aaClearSupersededExpiryOnCrdtReset(db, key, sdslen(key), cur, km, delete_hlc, deployment_id, 1);
            }
        } else {
            aaTombstoneRecord(db, key, sdslen(key), delete_hlc, deployment_id, flags);
        }
    } else {
        aaTombstoneRecord(db, key, sdslen(key), delete_hlc, deployment_id, flags);
    }
    sdsfree(key);
    return C_OK;
}

int aaRdbLoadTombstone(rio *rdb, serverDb *db, int rdbflags) {
    return aaRdbLoadTombstoneEx(rdb, db, rdbflags, NULL);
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
    uint16_t flush_reg = aaGetLE16(hdr + 16);
    uint32_t slot_cnt = aaGetLE32(hdr + 18);
    if (slot_cnt > CLUSTER_SLOTS) return C_ERR;

    if (hlc_flush > 0 && aaHlcCompare(hlc_flush, flush_reg, db->aa_hlc_flush, db->aa_flush_deployment) > 0) {
        if (!server.cluster_enabled || !(rdbflags & RDBFLAGS_AA_MERGE)) {
            db->aa_hlc_flush = hlc_flush;
            db->aa_flush_deployment = flush_reg;
            if (epoch > db->aa_db_epoch) db->aa_db_epoch = epoch;
        }
        if (rdbflags & RDBFLAGS_AA_MERGE) {
            if (server.cluster_enabled) {
                if (has_bmp) aaPurgeSupersededInSlots(db, eff_bmp, hlc_flush, flush_reg, 1);
            } else {
                aaPurgeSupersededInSlots(db, NULL, hlc_flush, flush_reg, 1);
            }
        }
    }

    for (uint32_t i = 0; i < slot_cnt; i++) {
        uint32_t s = 0;
        uint64_t shlc = 0;
        uint16_t sreg = flush_reg;
        uint64_t sepoch = epoch;
        if (is_v2) {
            uint8_t tup[4 + 8 + 2 + 8];
            if (rioRead(rdb, tup, sizeof(tup)) == 0) return C_ERR;
            s = aaGetLE32(tup);
            shlc = aaGetLE64(tup + 4);
            sreg = aaGetLE16(tup + 12);
            sepoch = aaGetLE64(tup + 14);
        } else {
            uint8_t tup[4 + 8];
            if (rioRead(rdb, tup, sizeof(tup)) == 0) return C_ERR;
            s = aaGetLE32(tup);
            shlc = aaGetLE64(tup + 4);
        }
        if (shlc > 0 && s < CLUSTER_SLOTS && (!server.cluster_enabled || !has_bmp || aaSlotBitmapTest(eff_bmp, (int)s))) {
            if (aaSetSlotFlushMeta(db, (int)s, shlc, sreg, sepoch) && (rdbflags & RDBFLAGS_AA_MERGE)) {
                aaPurgeSupersededInSlot(db, (int)s, shlc, sreg, 1);
            }
        }
    }
    return C_OK;
}

int aaRdbLoadReplVector(rio *rdb, int rdbflags) {
    /* Legacy RDB opcode 239 carries uint16_t origin IDs only; skip safely under v3. */
    UNUSED(rdbflags);
    uint8_t hdr[2 + 4];
    if (rioRead(rdb, hdr, sizeof(hdr)) == 0) return C_ERR;
    uint32_t cnt = aaGetLE32(hdr + 2);
    if (cnt > AA_MAX_RDB_VECTOR_ENTRIES) return C_ERR;
    for (uint32_t i = 0; i < cnt; i++) {
        uint8_t ent[2 + 8];
        if (rioRead(rdb, ent, sizeof(ent)) == 0) return C_ERR;
    }
    return C_OK;
}

void aaParseVReplHeaderField(const char *val, size_t len) {
    if (!val || len == 0) return;
    sds copy = sdsnewlen(val, len);
    int cnt = 0;
    sds *parts = sdssplitlen(copy, (int)sdslen(copy), ",", 1, &cnt);
    for (int i = 0; i < cnt; i++) {
        char *eq = strchr(parts[i], '=');
        if (!eq) continue;
        aaShardId u;
        uint64_t off = 0;
        if (aaShardIdFromStr(parts[i], (size_t)(eq - parts[i]), &u) == C_OK && aaShardIdIsValid(&u) &&
            aaParseU64(eq + 1, strlen(eq + 1), &off) == C_OK) {
            aaSetVReplDurable(&u, 0, off);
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
        char *at = memchr(parts[i], '@', (size_t)(eq - parts[i]));
        if (!at) continue;
        aaShardId u;
        uint64_t reg = 0;
        if (aaShardIdFromStr(parts[i], (size_t)(at - parts[i]), &u) != C_OK || !aaShardIdIsValid(&u)) continue;
        if (aaParseU64(at + 1, (size_t)(eq - (at + 1)), &reg) != C_OK || reg == 0 || reg > 65534) continue;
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

        if (rlen != AA_REPLID_SIZE) continue;
        char rbuf[AA_REPLID_SIZE + 1];
        memcpy(rbuf, eq + 1, AA_REPLID_SIZE);
        rbuf[AA_REPLID_SIZE] = '\0';

        /* Mirror aaAdvanceVReplEx() lineage transition rules: ignore stale epochs,
         * reset byte offsets when a higher epoch switches to a new valid replid,
         * populate an unset replid at the same epoch, and never advance offsets from
         * mismatched or synthetic all-zero replids over an established lineage. */
        aaOriginOffset *v = aaGetOrCreateVRepl(&u, (uint16_t)reg);
        if (ep < v->epoch) continue;
        int new_valid = !aaIsAllZeroHex40(rbuf);
        int had_valid = (v->origin_replid[0] != '\0' && !aaIsAllZeroHex40(v->origin_replid));
        if (ep > v->epoch) {
            if (new_valid && had_valid && strcmp(v->origin_replid, rbuf) != 0) {
                v->offset = 0;
                v->durable_offset = 0;
                v->last_contig_hlc = 0;
                v->last_contig_durable_hlc = 0;
            }
            v->epoch = ep;
            if (new_valid) {
                memcpy(v->origin_replid, rbuf, AA_REPLID_SIZE + 1);
            }
        } else if (!had_valid && new_valid) {
            memcpy(v->origin_replid, rbuf, AA_REPLID_SIZE + 1);
        }
        if (!had_valid || (new_valid && strcmp(v->origin_replid, rbuf) == 0)) {
            if (app_off > v->offset) v->offset = app_off;
            if (dur_off > v->durable_offset) v->durable_offset = dur_off;
        }
        if (aaShardIdEq(&u, &server.aa_shard_id) && ep > server.aa_aof_hdr_max_epoch) {
            server.aa_aof_hdr_max_epoch = ep;
        }
    }
    sdsfreesplitres(parts, cnt);
    sdsfree(copy);
}

/* Capture the target's per-stream cursor watermark at slot-import establish time.
 * Includes the source shard and all foreign streams (excluding self), and fails
 * closed if any dedup ring contains entries from a divergent origin_replid. */
int aaCaptureVReplWatermark(aaVReplWatermarkEntry **out_entries,
                            size_t *out_count,
                            const char **out_err) {
    if (out_entries) *out_entries = NULL;
    if (out_count) *out_count = 0;
    if (out_err) *out_err = NULL;
    if (!out_entries || !out_count) {
        if (out_err) *out_err = "invalid watermark output arguments";
        return C_ERR;
    }
    if (!server.aa_v_repl || listLength(server.aa_v_repl) == 0) return C_OK;

    aaVReplWatermarkEntry *arr = NULL;
    size_t cap = 0, cnt = 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_v_repl, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaOriginOffset *v = ln->value;
        if (aaShardIdEq(&v->shard_id, &server.aa_shard_id)) continue;

        int has_active_replid = (v->origin_replid[0] != '\0' && !aaIsAllZeroHex40(v->origin_replid));
        uint64_t max_off = v->offset;
        if (v->seen_count > 0) {
            if (!has_active_replid) {
                zfree(arr);
                if (out_err) *out_err = "dedup ring non-empty with unknown origin_replid";
                return C_ERR;
            }
            uint64_t active_rhash = aaReplidHash64(v->origin_replid);
            for (size_t i = 0; i < v->seen_count; i++) {
                size_t idx = (v->seen_head + i) % v->seen_cap;
                const aaDedupEntry *e = &v->seen_entries[idx];
                if (e->replid_hash != active_rhash) {
                    zfree(arr);
                    if (out_err) *out_err = "foreign-replid orphan entry present in dedup ring";
                    return C_ERR;
                }
                if (e->offset > max_off) max_off = e->offset;
            }
        }
        if (cnt >= AA_MAX_WATERMARK_ENTRIES) {
            zfree(arr);
            if (out_err) *out_err = "watermark stream count exceeds limit";
            return C_ERR;
        }
        if (cnt == cap) {
            size_t ncap = (cap == 0) ? 16 : cap * 2;
            if (ncap > AA_MAX_WATERMARK_ENTRIES) ncap = AA_MAX_WATERMARK_ENTRIES;
            arr = zrealloc(arr, ncap * sizeof(*arr));
            cap = ncap;
        }
        aaVReplWatermarkEntry *ent = &arr[cnt++];
        ent->shard_id = v->shard_id;
        ent->deployment_id = v->deployment_id;
        aaCopyReplid(ent->origin_replid, v->origin_replid);
        ent->epoch = v->epoch;
        ent->target_offset = max_off;
    }
    *out_entries = arr;
    *out_count = cnt;
    return C_OK;
}

/* Verify on the migrating source that every stream applied on the target has been
 * applied locally up to W_target before pausing writes and cutting over ownership. */
aaWatermarkCheckResult aaCheckSourceCaughtUpToWatermark(const aaVReplWatermarkEntry *entries,
                                                        size_t count,
                                                        const char **out_err) {
    if (out_err) *out_err = NULL;
    for (size_t i = 0; i < count; i++) {
        const aaVReplWatermarkEntry *w = &entries[i];
        if (aaShardIdEq(&w->shard_id, &server.aa_shard_id)) {
            if (aaIsAllZeroHex40(w->origin_replid) && w->epoch == 0 && w->target_offset == 0) {
                continue;
            }
            if (w->deployment_id != (uint16_t)server.aa_deployment_id) {
                if (out_err) *out_err = "self stream deployment_id mismatch";
                return AA_WM_FATAL;
            }
            if (aaCurrentEpoch() != w->epoch) {
                if (out_err) *out_err = "self stream failover_epoch mismatch";
                return AA_WM_FATAL;
            }
            if (strncmp(server.replid, w->origin_replid, AA_REPLID_SIZE) != 0) {
                if (out_err) *out_err = "self stream origin_replid mismatch";
                return AA_WM_FATAL;
            }
            aaOriginBacklog *sb = aaFindOriginBacklog(&server.aa_shard_id);
            uint64_t self_end = sb ? sb->end_offset : 0;
            if (self_end < w->target_offset) {
                if (out_err) *out_err = "self stream origin backlog behind target watermark";
                return AA_WM_FATAL;
            }
            continue;
        }
        if (aaIsAllZeroHex40(w->origin_replid) && w->target_offset == 0) {
            continue;
        }
        aaOriginOffset *v = aaFindVRepl(&w->shard_id);
        if (!v ||
            ((v->origin_replid[0] == '\0' || aaIsAllZeroHex40(v->origin_replid)) &&
             v->epoch == 0 && v->offset == 0)) {
            return AA_WM_WAIT;
        }
        if (v->deployment_id != w->deployment_id) {
            if (out_err) *out_err = "stream deployment_id mismatch";
            return AA_WM_FATAL;
        }
        if (v->epoch != w->epoch) {
            if (out_err) *out_err = "stream failover_epoch mismatch";
            return AA_WM_FATAL;
        }
        if (strncmp(v->origin_replid, w->origin_replid, AA_REPLID_SIZE) != 0) {
            if (out_err) *out_err = "stream origin_replid mismatch";
            return AA_WM_FATAL;
        }
        if (v->offset < w->target_offset) {
            return AA_WM_WAIT;
        }
    }
    return AA_WM_OK;
}

/* Remove per-slot tombstones and TTL metadata after an aborted slot import while
 * preserving the bounded aa_slot_flush_meta fence. */
void aaClearSlotAuxMeta(int slot) {
    if (!server.aa_enabled || slot < 0 || slot >= CLUSTER_SLOTS) return;
    serverDb *db;
    forEachCreatedDb(db) {
        if (db->tombstones && kvstoreHashtableSize(db->tombstones, slot) > 0) {
            kvstoreHashtableIterator *it =
                kvstoreGetHashtableIterator(db->tombstones, slot, HASHTABLE_ITER_SAFE);
            void *entry;
            while (kvstoreHashtableIteratorNext(it, &entry)) {
                aaTombstone *t = entry;
                sds ksds = t->key_data + t->key_hdr_size;
                kvstoreHashtableDelete(db->tombstones, slot, ksds);
            }
            kvstoreReleaseHashtableIterator(it);
        }
        if (db->ttl_meta && kvstoreHashtableSize(db->ttl_meta, slot) > 0) {
            kvstoreHashtableIterator *it =
                kvstoreGetHashtableIterator(db->ttl_meta, slot, HASHTABLE_ITER_SAFE);
            void *entry;
            while (kvstoreHashtableIteratorNext(it, &entry)) {
                aaTtlMeta *m = entry;
                sds ksds = m->key_data + m->key_hdr_size;
                kvstoreHashtableDelete(db->ttl_meta, slot, ksds);
            }
            kvstoreReleaseHashtableIterator(it);
        }
    }
}

void aaClearSlotTtlMeta(int slot) {
    if (!server.aa_enabled || slot < 0 || slot >= CLUSTER_SLOTS) return;
    serverDb *db;
    forEachCreatedDb(db) {
        if (db->ttl_meta && kvstoreHashtableSize(db->ttl_meta, slot) > 0) {
            kvstoreHashtableIterator *it =
                kvstoreGetHashtableIterator(db->ttl_meta, slot, HASHTABLE_ITER_SAFE);
            void *entry;
            while (kvstoreHashtableIteratorNext(it, &entry)) {
                aaTtlMeta *m = entry;
                sds ksds = m->key_data + m->key_hdr_size;
                kvstoreHashtableDelete(db->ttl_meta, slot, ksds);
            }
            kvstoreReleaseHashtableIterator(it);
        }
    }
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
    /* Fail closed on missing metadata during merge: never fabricate deployment_id or mint HLC. */
    if (!has_meta || !meta || meta->hlc == 0 || meta->deployment_id == 0) {
        serverLog(LL_WARNING, "AA: Rejecting RDB merge entry '%s' missing valid aaKeyMeta", key);
        decrRefCount(val);
        *valref = NULL;
        return -1;
    }
    uint64_t remote_hlc = meta->hlc;
    uint16_t remote_reg = meta->deployment_id;
    uint16_t remote_flags = meta->flags;
    size_t key_len = sdslen(key);
    mstime_t now = mstime();

    uint64_t flush_hlc = 0;
    uint16_t flush_reg = 0;
    aaMaxFlushMetaForKey(db, key, &flush_hlc, &flush_reg);
    if (flush_hlc != 0 && aaHlcCompare(remote_hlc, remote_reg, flush_hlc, flush_reg) <= 0) {
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    uint64_t tomb_hlc = 0;
    uint16_t tomb_reg = 0;
    if (aaTombstoneFind(db, key, key_len, &tomb_hlc, &tomb_reg, NULL)) {
        int tcmp = aaHlcCompare(remote_hlc, remote_reg, tomb_hlc, tomb_reg);
        if (tcmp <= 0) {
            if (tcmp == 0) {
                aaLogSameDeploymentTie("rdb-vs-tombstone", NULL, remote_reg, 0, NULL, remote_hlc, key);
            }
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
        uint16_t exp_reg = (has_ttl_meta && ttl_meta->ttl_hlc > remote_hlc) ? ttl_meta->deployment_id : remote_reg;
        if (cur != NULL && cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(exp_hlc, exp_reg, cur_meta->hlc, cur_meta->deployment_id) < 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        if (cur_is_crdt && aa_hooks.on_tombstone_apply) {
            aa_hooks.on_tombstone_apply(db, key, key_len, exp_hlc, exp_reg);
        }
        if (cur != NULL) {
            robj keyobj;
            initStaticStringObject(keyobj, key);
            if (dbSyncDelete(db, &keyobj)) {
                signalModifiedKey(NULL, db, &keyobj);
                notifyKeyspaceEvent(NOTIFY_GENERIC, "del", &keyobj, db->id);
            }
        }
        aaTombstoneRecord(db, key, key_len, exp_hlc, exp_reg, 0);
        aaTtlMetaDelete(db, key, key_len);
        decrRefCount(val);
        *valref = NULL;
        return 0;
    }

    /* Handle non-CRDT incoming values against an existing CRDT directly so
     * on_fullsync_merge() never receives an OBJ_STRING and aborts FULLSYNC_AA. */
    if (!val_is_crdt && cur_is_crdt) {
        if (cur_meta && cur_meta->hlc != 0) {
            int hcmp = aaHlcCompare(remote_hlc, remote_reg, cur_meta->hlc, cur_meta->deployment_id);
            if (hcmp < 0) {
                /* Mirror aaframeCommand(): apply losing non-CRDT write as a CRDT
                 * reset at remote_hlc so live AAFRAME and FULLSYNC_AA stay symmetric. */
                server.aa_type_clash_total++;
                if (aa_hooks.on_tombstone_apply) {
                    int crdt_survived = aa_hooks.on_tombstone_apply(db, key, key_len, remote_hlc, remote_reg);
                    if (crdt_survived == 1) {
                        robj *surv = dbFind(db, key);
                        if (surv) {
                            aaClearSupersededExpiryOnCrdtReset(db, key, key_len, surv, aaGetKeyMeta(surv),
                                                               remote_hlc, remote_reg, 1);
                        }
                    }
                    robj keyobj;
                    initStaticStringObject(keyobj, key);
                    signalModifiedKey(NULL, db, &keyobj);
                    server.dirty++;
                }
                server.aa_lww_remote_lost_total++;
                decrRefCount(val);
                *valref = NULL;
                return 0;
            }
            if (hcmp == 0) {
                /* CRDT (rank 2) beats LIVE_STR (rank 1) on equal (hlc, deployment_id). */
                aaLogSameDeploymentTie("rdb-str-vs-crdt", NULL, remote_reg, 0, NULL, remote_hlc, key);
                server.aa_lww_remote_lost_total++;
                decrRefCount(val);
                *valref = NULL;
                return 0;
            }
        }
        /* hcmp > 0 (or uninitialized cur_meta): fall through to replace CRDT with string. */
    } else if (val_is_crdt) {
        if (!aa_hooks.on_fullsync_merge) {
            serverLog(LL_WARNING, "AA: CRDT fullsync merge hook missing for key '%s'; rejecting fail-closed", key);
            decrRefCount(val);
            *valref = NULL;
            return -1;
        }
        if (cur != NULL && !cur_is_crdt && cur_meta && cur_meta->hlc != 0 &&
            aaHlcCompare(remote_hlc, remote_reg, cur_meta->hlc, cur_meta->deployment_id) == 0) {
            aaLogSameDeploymentTie("rdb-crdt-vs-str", NULL, remote_reg, 0, NULL, remote_hlc, key);
        }
        int ttl_superseded_by_tomb =
            (has_ttl_meta && tomb_hlc != 0 &&
             aaHlcCompare(ttl_meta->ttl_hlc, ttl_meta->deployment_id, tomb_hlc, tomb_reg) <= 0);
        aaKeyMeta eff_meta = {.hlc = remote_hlc, .deployment_id = remote_reg, .flags = remote_flags};
        if (aa_hooks.on_fullsync_merge(db, key, key_len, val, &eff_meta,
                                       ttl_superseded_by_tomb ? -1 : expiretime) != C_OK) {
            serverLog(LL_WARNING, "AA: CRDT fullsync merge failed for key '%s'; rejecting fail-closed", key);
            decrRefCount(val);
            *valref = NULL;
            return -1;
        }
        if (tomb_hlc != 0 && aa_hooks.on_tombstone_apply) {
            int crdt_survived = aa_hooks.on_tombstone_apply(db, key, key_len, tomb_hlc, tomb_reg);
            if (crdt_survived == 1) {
                robj *merged = dbFind(db, key);
                if (merged) {
                    aaClearSupersededExpiryOnCrdtReset(db, key, key_len, merged, aaGetKeyMeta(merged),
                                                       tomb_hlc, tomb_reg, 1);
                }
            }
        }
        if (has_ttl_meta && !ttl_superseded_by_tomb && dbFind(db, key)) {
            uint64_t cur_ttl_hlc = 0;
            uint16_t cur_ttl_reg = 0;
            if (!aaTtlMetaFind(db, key, key_len, &cur_ttl_hlc, &cur_ttl_reg, NULL) ||
                aaHlcCompare(ttl_meta->ttl_hlc, ttl_meta->deployment_id, cur_ttl_hlc, cur_ttl_reg) > 0) {
                aaTtlMetaSet(db, key, key_len, ttl_meta->ttl_hlc, ttl_meta->deployment_id, ttl_meta->persisted);
            }
        }
        server.aa_lww_remote_won_total++;
        decrRefCount(val);
        *valref = NULL;
        return 1;
    }

    if (cur != NULL && cur_meta && cur_meta->hlc != 0) {
        int hcmp = aaHlcCompare(remote_hlc, remote_reg, cur_meta->hlc, cur_meta->deployment_id);
        if (hcmp < 0) {
            server.aa_lww_remote_lost_total++;
            decrRefCount(val);
            *valref = NULL;
            return 0;
        }
        if (hcmp == 0) {
            int pcmp = 0;
            if (val->type == OBJ_STRING && cur->type == OBJ_STRING) {
                char sb_a[LONG_STR_SIZE], sb_b[LONG_STR_SIZE];
                const char *pa, *pb;
                size_t la, lb;
                aaObjBytesForTie(val, sb_a, &pa, &la);
                aaObjBytesForTie(cur, sb_b, &pb, &lb);
                pcmp = aaCompareLivePayloadForTie(val->type, pa, la, expiretime,
                                                  cur->type, pb, lb, objectGetExpire(cur));
            } else {
                robj keyobj;
                initStaticStringObject(keyobj, key);
                rio da, db_p;
                createDumpPayload(&da, val, &keyobj, db->id);
                createDumpPayload(&db_p, cur, &keyobj, db->id);
                pcmp = aaCompareLivePayloadForTie(val->type, da.io.buffer.ptr, sdslen(da.io.buffer.ptr), expiretime,
                                                  cur->type, db_p.io.buffer.ptr, sdslen(db_p.io.buffer.ptr),
                                                  objectGetExpire(cur));
                sdsfree(da.io.buffer.ptr);
                sdsfree(db_p.io.buffer.ptr);
            }
            if (pcmp != 0) {
                aaLogSameDeploymentTie("rdb-live-tie", NULL, remote_reg, 0, NULL, remote_hlc, key);
            }
            if (pcmp <= 0) {
                server.aa_lww_remote_lost_total++;
                decrRefCount(val);
                *valref = NULL;
                return 0;
            }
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
    aaStampKeyMeta(val, remote_hlc, remote_reg, remote_flags);
    if (has_ttl_meta) {
        aaTtlMetaSet(db, key, key_len, ttl_meta->ttl_hlc, ttl_meta->deployment_id, ttl_meta->persisted);
    } else {
        aaTtlMetaDelete(db, key, key_len);
    }
    signalModifiedKey(NULL, db, &keyobj);
    if (val->type == OBJ_STRING) {
        notifyKeyspaceEvent(NOTIFY_STRING, "set", &keyobj, db->id);
    } else {
        notifyKeyspaceEvent(NOTIFY_GENERIC, "restore", &keyobj, db->id);
    }
    if (expiretime != -1) {
        notifyKeyspaceEvent(NOTIFY_GENERIC, "expire", &keyobj, db->id);
    }
    server.aa_lww_remote_won_total++;
    *valref = val;
    return 1;
}

static void aaFullSyncSenderDestroy(aaFullSyncSender *s, int kill_mode) {
    if (!s) return;
    if (s->aborted) return;
    s->aborted = 1;

    if (server.aa_fullsync_senders) {
        listNode *ln = listSearchKey(server.aa_fullsync_senders, s);
        if (ln) listDelNode(server.aa_fullsync_senders, ln);
    }
    if (s->status_pipe_read_fd != -1) {
        if (server.el) aeDeleteFileEvent(server.el, s->status_pipe_read_fd, AE_READABLE);
        close(s->status_pipe_read_fd);
        s->status_pipe_read_fd = -1;
    }
    if (s->peer) {
        if (s->peer->conn) connSetWriteHandler(s->peer->conn, NULL);
        if (s->peer->aa && s->peer->aa->fullsync_sender == s) {
            s->peer->aa->fullsync_sender = NULL;
        }
        s->peer = NULL;
    }
    if (s->child_pid > 0) {
        int st = 0;
        if (kill_mode == AA_FS_KILL_SYNC) {
            kill(s->child_pid, SIGTERM);
            mstime_t deadline = mstime() + 200;
            pid_t r;
            do {
                while ((r = waitpid(s->child_pid, &st, WNOHANG)) == -1 && errno == EINTR) {}
                if (r != 0 || mstime() >= deadline) break;
                usleep(2000);
            } while (1);
            if (r == 0) {
                kill(s->child_pid, SIGKILL);
                mstime_t kill_deadline = mstime() + 1000;
                do {
                    while ((r = waitpid(s->child_pid, &st, WNOHANG)) == -1 && errno == EINTR) {}
                    if (r != 0 || mstime() >= kill_deadline) break;
                    usleep(2000);
                } while (1);
            }
            s->child_pid = -1;
        } else {
            if (kill_mode == AA_FS_KILL_ASYNC) {
                kill(s->child_pid, SIGTERM);
            }
            pid_t r;
            while ((r = waitpid(s->child_pid, &st, WNOHANG)) == -1 && errno == EINTR) {}
            if (r == 0) {
                aaTrackOrphanFullSyncPid(s->child_pid);
            }
            s->child_pid = -1;
        }
    }
    if (s->tmp_fd != -1) {
        close(s->tmp_fd);
        s->tmp_fd = -1;
    }
    if (s->tmpfile) {
        unlink(s->tmpfile);
        sdsfree(s->tmpfile);
        s->tmpfile = NULL;
    }
    if (s->tail_fd != -1) {
        close(s->tail_fd);
        s->tail_fd = -1;
    }
    if (s->tail_tmpfile) {
        unlink(s->tail_tmpfile);
        sdsfree(s->tail_tmpfile);
        s->tail_tmpfile = NULL;
    }
    if (s->tail_buf) {
        sdsfree(s->tail_buf);
        s->tail_buf = NULL;
    }
    if (s->fork_origins) {
        zfree(s->fork_origins);
        s->fork_origins = NULL;
        s->fork_origin_count = 0;
    }
    if (s->header_buf) {
        sdsfree(s->header_buf);
        s->header_buf = NULL;
    }
    if (server.aa_active_fullsyncs > 0) server.aa_active_fullsyncs--;
    if (server.aa_active_fullsyncs == 0) server.aa_fullsync_current_cow_peak = 0;
    zfree(s);
}

int aaHasActiveFullSyncChild(void) {
    if (orphan_fullsync_count > 0) return 1;
    if (!server.aa_fullsync_senders) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_fullsync_senders, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaFullSyncSender *s = ln->value;
        if (s && !s->aborted && s->child_pid > 0) return 1;
    }
    return 0;
}

/* Reap leftover temp-aa-{send,tail,fullsync}-* regular files post-loadDataFromDisk().
 * Assumes single valkey-server instance per configured dir (matching temp-rewriteaof-*). */
void aaCleanupTempFiles(void) {
    DIR *dir = opendir(".");
    if (!dir) return;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (strncmp(name, "temp-aa-send-", 13) != 0 &&
            strncmp(name, "temp-aa-tail-", 13) != 0 &&
            strncmp(name, "temp-aa-fullsync-", 17) != 0) {
            continue;
        }
        struct stat st;
        if (lstat(name, &st) == 0 && S_ISREG(st.st_mode)) {
            if (unlink(name) == 0) {
                serverLog(LL_NOTICE, "AA: Removed stale temp file %s on startup", name);
            }
        }
    }
    closedir(dir);
}

void aaAbortActiveFullSyncSenders(void) {
    if (!server.aa_fullsync_senders) return;
    while (listLength(server.aa_fullsync_senders) > 0) {
        listNode *ln = listFirst(server.aa_fullsync_senders);
        aaFullSyncSender *s = ln->value;
        client *peer = s->peer;
        aaFullSyncSenderDestroy(s, AA_FS_KILL_SYNC);
        if (peer && !peer->flag.close_asap) freeClientAsync(peer);
    }
}

int aaTryReapFullSyncChild(pid_t pid, int exitcode, int bysignal) {
    if (pid <= 0) return 0;
    if (aaRemoveOrphanFullSyncPid(pid)) return 1;
    if (!server.aa_fullsync_senders) return 0;
    listIter li;
    listNode *ln;
    listRewind(server.aa_fullsync_senders, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaFullSyncSender *s = ln->value;
        if (s->child_pid == pid) {
            s->child_pid = -1; /* Already reaped by checkChildrenDone(). */
            if ((bysignal || exitcode != 0) && s->status_read < sizeof(s->status_buf)) {
                client *peer = s->peer;
                serverLog(LL_WARNING, "AA: FULLSYNC_AA child pid=%ld exited abnormally (exitcode=%d signal=%d)",
                          (long)pid, exitcode, bysignal);
                aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
                if (peer && !peer->flag.close_asap) freeClientAsync(peer);
            }
            return 1;
        }
    }
    return 0;
}

#define AA_TAIL_SPOOL_HDR_BYTES 93U /* 21+2+8+40+8+8+4+2 */

static void aaDisableTailSpool(aaFullSyncSender *s, const char *reason) {
    if (!s) return;
    s->tail_failed = 1;
    if (s->tail_buf) {
        sdsfree(s->tail_buf);
        s->tail_buf = NULL;
    }
    if (s->tail_fd != -1) {
        close(s->tail_fd);
        s->tail_fd = -1;
    }
    if (s->tail_tmpfile) {
        unlink(s->tail_tmpfile);
        sdsfree(s->tail_tmpfile);
        s->tail_tmpfile = NULL;
    }
    char ustr[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&s->peer_shard_id, ustr);
    serverLog(LL_WARNING, "AA: Disabled FULLSYNC_AA tail spool for uuid=%s (%s)",
              ustr, reason ? reason : "io-error");
}

int aaFlushFullSyncTailSpool(aaFullSyncSender *s) {
    if (!s || s->aborted || s->tail_failed || s->tail_fd == -1) {
        return (s && s->tail_failed) ? C_ERR : C_OK;
    }
    if (!s->tail_buf || sdslen(s->tail_buf) == 0) return C_OK;
    size_t len = sdslen(s->tail_buf);
    if (s->tail_bytes > (uint64_t)INT64_MAX - len) {
        aaDisableTailSpool(s, "spool-cap-exceeded");
        return C_ERR;
    }
    if (aaWriteAllFd(s->tail_fd, s->tail_buf, len) != C_OK) {
        aaDisableTailSpool(s, strerror(errno));
        return C_ERR;
    }
    s->tail_bytes += (uint64_t)len;
    sdsclear(s->tail_buf);
    return C_OK;
}

void aaFlushAllFullSyncTailSpools(void) {
    if (!server.aa_fullsync_senders) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_fullsync_senders, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaFullSyncSender *s = ln->value;
        if (s && !s->aborted && !s->tail_failed && s->tail_fd != -1 &&
            s->tail_buf && sdslen(s->tail_buf) > 0) {
            (void)aaFlushFullSyncTailSpool(s);
        }
    }
}

static void aaDisableAllActiveTailSpools(const char *reason) {
    if (!server.aa_fullsync_senders) return;
    listIter dli;
    listNode *dln;
    listRewind(server.aa_fullsync_senders, &dli);
    while ((dln = listNext(&dli)) != NULL) {
        aaFullSyncSender *s = dln->value;
        if (s && !s->aborted && !s->tail_failed && s->tail_fd != -1) {
            aaDisableTailSpool(s, reason);
        }
    }
}

static void aaFullSyncSpoolAppend(const aaShardId *shard_id,
                                  uint16_t deployment_id,
                                  const char *origin_replid,
                                  uint64_t failover_epoch,
                                  uint64_t end_offset,
                                  uint64_t hlc,
                                  const char *canon_frame,
                                  size_t canon_len,
                                  const aaDeploymentOverflowSet *ov) {
    if (!server.aa_fullsync_senders || !shard_id || !canon_frame || canon_len == 0) return;
    if (canon_len > UINT32_MAX) {
        aaDisableAllActiveTailSpools("frame-too-large");
        return;
    }
    uint16_t ov_len = 0;
    uint8_t stack_ov[AA_MAX_DEPLOYMENT_OVERFLOW * 2];
    const uint8_t *ov_bytes = NULL;
    if (ov && ov->len > 0) {
        if (ov->is_bitmap && ov->bitmap) {
            ov_len = (uint16_t)AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES;
            ov_bytes = ov->bitmap;
        } else {
            ov_len = (uint16_t)(ov->len * 2);
            for (size_t i = 0; i < ov->len; i++) {
                aaPutLE16(stack_ov + i * 2, ov->list[i]);
            }
            ov_bytes = stack_ov;
        }
    }
    uint64_t rec_len = (uint64_t)AA_TAIL_SPOOL_HDR_BYTES;
    if ((uint64_t)canon_len > UINT64_MAX - rec_len) {
        aaDisableAllActiveTailSpools("record-length-overflow");
        return;
    }
    rec_len += (uint64_t)canon_len;
    if ((uint64_t)ov_len > UINT64_MAX - rec_len) {
        aaDisableAllActiveTailSpools("record-length-overflow");
        return;
    }
    rec_len += (uint64_t)ov_len;

    uint8_t hdr[AA_TAIL_SPOOL_HDR_BYTES];
    hdr[0] = shard_id->kind;
    memcpy(hdr + 1, shard_id->raw, AA_SHARD_ID_RAW_BYTES);
    aaPutLE16(hdr + 21, deployment_id);
    aaPutLE64(hdr + 23, failover_epoch);
    aaCopyReplidWire((char *)(hdr + 31), origin_replid);
    aaPutLE64(hdr + 71, end_offset);
    aaPutLE64(hdr + 79, hlc);
    aaPutLE32(hdr + 87, (uint32_t)canon_len);
    aaPutLE16(hdr + 91, ov_len);

    aaFrameHdrV4 sp_fhdr;
    int is_multi_frame = (aaExtractHdrFromRawFrame(canon_frame, canon_len, NULL, &sp_fhdr) &&
                          sp_fhdr.op_type == AA_OP_MULTI);

    listIter li;
    listNode *ln;
    listRewind(server.aa_fullsync_senders, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaFullSyncSender *s = ln->value;
        if (!s || s->aborted || s->tail_failed || s->tail_fd == -1) continue;
        if (is_multi_frame) s->has_multi_frame = 1;
        size_t pending = s->tail_buf ? sdslen(s->tail_buf) : 0;
        if (pending > (uint64_t)INT64_MAX - s->tail_bytes ||
            s->tail_bytes + pending > (uint64_t)INT64_MAX - rec_len ||
            (server.aa_max_fullsync_rdb_bytes > 0 &&
             s->tail_bytes + pending + rec_len > server.aa_max_fullsync_rdb_bytes)) {
            aaDisableTailSpool(s, "spool-cap-exceeded");
            continue;
        }
        if (rec_len >= AA_TAIL_SPOOL_FLUSH_THRESHOLD ||
            pending + rec_len > AA_TAIL_SPOOL_BUF_MAX) {
            if (aaFlushFullSyncTailSpool(s) != C_OK) continue;
            if (rec_len >= AA_TAIL_SPOOL_FLUSH_THRESHOLD) {
                if (aaWriteAllFd(s->tail_fd, (const char *)hdr, sizeof(hdr)) != C_OK ||
                    aaWriteAllFd(s->tail_fd, canon_frame, canon_len) != C_OK ||
                    (ov_len > 0 && aaWriteAllFd(s->tail_fd, (const char *)ov_bytes, ov_len) != C_OK)) {
                    aaDisableTailSpool(s, strerror(errno));
                    continue;
                }
                s->tail_bytes += rec_len;
                continue;
            }
        }
        if (!s->tail_buf) s->tail_buf = sdsempty();
        s->tail_buf = sdscatlen(s->tail_buf, hdr, sizeof(hdr));
        s->tail_buf = sdscatlen(s->tail_buf, canon_frame, canon_len);
        if (ov_len > 0) s->tail_buf = sdscatlen(s->tail_buf, ov_bytes, ov_len);
        if (sdslen(s->tail_buf) >= AA_TAIL_SPOOL_FLUSH_THRESHOLD) {
            (void)aaFlushFullSyncTailSpool(s);
        }
    }
}

static int aaPreadAllFd(int fd, void *buf, size_t len, off_t off) {
    uint8_t *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, p + done, len - done, off + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return C_ERR;
        }
        if (n == 0) return C_ERR;
        done += (size_t)n;
    }
    return C_OK;
}

static int aaReplayFromTailSpool(aaFullSyncSender *s, client *peer, aaKnownPeer *kp, uint16_t peer_reg) {
    if (aaFlushFullSyncTailSpool(s) != C_OK || s->tail_failed) return C_ERR;
    if (s->has_multi_frame &&
        (!peer || !peer->aa || !peer->aa->peer_has_caps || !(peer->aa->peer_negotiated_caps & AA_CAP_MULTI))) {
        static const char cap_err[] = "-AA_CAP_REQUIRED AA_CAP_MULTI\r\n";
        aaWritePeerProto(peer, cap_err, sizeof(cap_err) - 1);
        if (peer) peer->flag.close_after_reply = 1;
        return C_ERR;
    }
    typedef struct aaSpoolTrack {
        aaShardId shard_id;
        char active_replid[AA_REPLID_SIZE + 1];
        uint64_t failover_epoch;
        uint64_t orig_end_offset;
        uint64_t cur_end;
        int seeded_from_fork;
        int seen_any;
        int durable_stopped;
    } aaSpoolTrack;

    const char *peer_replid = (peer && peer->aa) ? peer->aa->peer_replid : "";
    size_t tcap = s->fork_origin_count + 8;
    aaSpoolTrack *tracks = zcalloc(tcap * sizeof(*tracks));
    size_t tcnt = 0;

    /* Fail closed on mid-sync active_replid / failover_epoch rotation of fork origins. */
    for (size_t i = 0; i < s->fork_origin_count; i++) {
        const aaFullSyncForkOrigin *fo = &s->fork_origins[i];
        aaOriginBacklog *b = aaFindOriginBacklog(&fo->shard_id);
        if (fo->end_offset > 0) {
            if (!b) {
                int ok_self = 0;
                if (aaShardIdEq(&fo->shard_id, &server.aa_shard_id)) {
                    aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
                    if (sv && sv->offset == fo->end_offset && sv->epoch == fo->failover_epoch &&
                        strcmp(sv->origin_replid, fo->active_replid) == 0) {
                        ok_self = 1;
                    }
                }
                if (!ok_self) {
                    zfree(tracks);
                    return C_ERR;
                }
            } else if (!aaBacklogMatchesLineage(b, fo->active_replid, fo->failover_epoch, fo->end_offset)) {
                zfree(tracks);
                return C_ERR;
            }
        }
        aaSpoolTrack *tr = &tracks[tcnt++];
        tr->shard_id = fo->shard_id;
        aaCopyReplid(tr->active_replid, fo->active_replid);
        tr->failover_epoch = fo->failover_epoch;
        tr->orig_end_offset = fo->end_offset;
        tr->cur_end = fo->end_offset;
        tr->seeded_from_fork = 1;
        tr->seen_any = (fo->end_offset > 0 || (fo->active_replid[0] != '\0' && !aaIsAllZeroHex40(fo->active_replid)));
    }

    int rc = C_OK;
    char *frame_buf = NULL;
    size_t frame_cap = 0;
    uint8_t *ov_buf = zmalloc(AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES);
    uint64_t pos = 0;
    int fsync_gated = aaIsFsyncGated();

    while (pos < s->tail_bytes) {
        if (s->tail_bytes - pos < AA_TAIL_SPOOL_HDR_BYTES) { rc = C_ERR; break; }
        uint8_t hdr[AA_TAIL_SPOOL_HDR_BYTES];
        if (aaPreadAllFd(s->tail_fd, hdr, sizeof(hdr), (off_t)pos) != C_OK) { rc = C_ERR; break; }
        pos += AA_TAIL_SPOOL_HDR_BYTES;

        aaShardId sid;
        sid.kind = hdr[0];
        memcpy(sid.raw, hdr + 1, AA_SHARD_ID_RAW_BYTES);
        uint64_t rec_epoch = aaGetLE64(hdr + 23);
        char rec_replid[AA_REPLID_SIZE + 1];
        aaCopyReplidRaw(rec_replid, (const char *)(hdr + 31));
        uint64_t end_off = aaGetLE64(hdr + 71);
        uint32_t flen = aaGetLE32(hdr + 87);
        uint16_t ov_len = aaGetLE16(hdr + 91);

        if (!aaShardIdIsValid(&sid) || flen == 0 || end_off < flen) { rc = C_ERR; break; }
        if (ov_len != 0 && ov_len != AA_DEPLOYMENT_OVERFLOW_BITMAP_BYTES &&
            (ov_len < 2 || ov_len > AA_MAX_DEPLOYMENT_OVERFLOW * 2 || (ov_len % 2) != 0)) {
            rc = C_ERR;
            break;
        }
        uint64_t payload_sz = (uint64_t)flen + (uint64_t)ov_len;
        if (s->tail_bytes - pos < payload_sz) { rc = C_ERR; break; }

        if (flen > frame_cap) {
            frame_cap = flen;
            frame_buf = zrealloc(frame_buf, frame_cap);
        }
        if (aaPreadAllFd(s->tail_fd, frame_buf, flen, (off_t)pos) != C_OK) { rc = C_ERR; break; }
        pos += flen;
        if (ov_len > 0) {
            if (aaPreadAllFd(s->tail_fd, ov_buf, ov_len, (off_t)pos) != C_OK) { rc = C_ERR; break; }
            pos += ov_len;
        }

        aaSpoolTrack *tr = NULL;
        for (size_t i = 0; i < tcnt; i++) {
            if (aaShardIdEq(&tracks[i].shard_id, &sid)) { tr = &tracks[i]; break; }
        }
        if (!tr) {
            if (tcnt == tcap) {
                tcap *= 2;
                tracks = zrealloc(tracks, tcap * sizeof(*tracks));
            }
            tr = &tracks[tcnt++];
            memset(tr, 0, sizeof(*tr));
            tr->shard_id = sid;
        }

        int is_self = aaShardIdEq(&sid, &server.aa_shard_id);
        if (!is_self && aaShardIdEq(&sid, &s->peer_shard_id) &&
            (!peer_replid[0] || !strcmp(rec_replid, peer_replid))) {
            continue;
        }

        uint64_t frame_start = end_off - flen;
        if (!tr->seen_any) {
            if (frame_start > tr->cur_end) { rc = C_ERR; break; }
            aaCopyReplid(tr->active_replid, rec_replid);
            tr->failover_epoch = rec_epoch;
            tr->seen_any = 1;
        } else {
            if (strcmp(rec_replid, tr->active_replid) != 0 || rec_epoch > tr->failover_epoch) {
                rc = C_ERR;
                break;
            }
        }
        if (tr->durable_stopped) continue;
        if (frame_start < tr->cur_end) continue;
        if (frame_start > tr->cur_end) { rc = C_ERR; break; }

        if (fsync_gated) {
            aaOriginOffset *v = aaFindVRepl(&sid);
            if (!v ||
                (!is_self && (v->epoch != tr->failover_epoch || strcmp(v->origin_replid, tr->active_replid) != 0)) ||
                end_off > v->durable_offset) {
                tr->durable_stopped = 1;
                continue;
            }
        }

        aaDeploymentOverflowSet side_ov;
        aaOverflowSetInit(&side_ov);
        if (ov_len > 0 && aaOverflowParseWire(ov_buf, ov_len, &side_ov) != C_OK) {
            aaOverflowSetFree(&side_ov);
            rc = C_ERR;
            break;
        }
        int rrc = aaReplayRawFrameWithOverflow(frame_buf, flen, &side_ov, peer, kp, is_self, peer_reg);
        aaOverflowSetFree(&side_ov);
        if (rrc != C_OK) { rc = C_ERR; break; }
        tr->cur_end = end_off;
    }

    zfree(ov_buf);
    zfree(frame_buf);
    zfree(tracks);
    return rc;
}

static int aaReplayFromForkSnapshot(aaFullSyncSender *s, client *peer, aaKnownPeer *kp, uint16_t peer_reg) {
    if (s->tail_failed) return C_ERR;
    if (s->has_multi_frame &&
        (!peer || !peer->aa || !peer->aa->peer_has_caps || !(peer->aa->peer_negotiated_caps & AA_CAP_MULTI))) {
        static const char cap_err[] = "-AA_CAP_REQUIRED AA_CAP_MULTI\r\n";
        aaWritePeerProto(peer, cap_err, sizeof(cap_err) - 1);
        if (peer) peer->flag.close_after_reply = 1;
        return C_ERR;
    }
    if (s->tail_fd != -1) {
        return aaReplayFromTailSpool(s, peer, kp, peer_reg);
    }
    const char *peer_replid = (peer && peer->aa) ? peer->aa->peer_replid : "";
    for (size_t i = 0; i < s->fork_origin_count; i++) {
        const aaFullSyncForkOrigin *fo = &s->fork_origins[i];
        aaOriginBacklog *b = aaFindOriginBacklog(&fo->shard_id);
        if (!b) {
            if (aaShardIdEq(&fo->shard_id, &server.aa_shard_id)) {
                aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
                if (sv && sv->offset == fo->end_offset && sv->epoch == fo->failover_epoch &&
                    strcmp(sv->origin_replid, fo->active_replid) == 0) {
                    continue;
                }
            }
            if (fo->end_offset > 0) return C_ERR;
            continue;
        }
        if (fo->end_offset < b->start_offset) return C_ERR;
        if (fo->end_offset > 0 &&
            !aaBacklogMatchesLineage(b, fo->active_replid, fo->failover_epoch, fo->end_offset)) {
            return C_ERR;
        }
        if (aaShardIdEq(&fo->shard_id, &server.aa_shard_id)) {
            uint64_t replay_cap = b->end_offset;
            if (aaIsFsyncGated()) {
                aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
                replay_cap = sv ? sv->durable_offset : 0;
            }
            if (replay_cap > fo->end_offset) {
                if (aaReplayBacklogFromOffset(b, peer, kp, fo->end_offset, replay_cap, 1, peer_reg) != C_OK) return C_ERR;
            }
        } else {
            if (aaShardIdEq(&fo->shard_id, &s->peer_shard_id) &&
                (!peer_replid[0] || !strcmp(b->active_replid, peer_replid))) {
                continue;
            }
            uint64_t replay_cap = b->end_offset;
            if (aaIsFsyncGated()) {
                /* Do not replay un-fsynced foreign-origin frames ahead of durable_offset. */
                aaOriginOffset *fv = aaFindVRepl(&fo->shard_id);
                replay_cap = fv ? fv->durable_offset : 0;
                if (replay_cap > b->end_offset) replay_cap = b->end_offset;
            }
            if (replay_cap > fo->end_offset) {
                if (aaReplayBacklogFromOffset(b, peer, kp, fo->end_offset, replay_cap, 0, peer_reg) != C_OK) return C_ERR;
            }
        }
    }
    /* Replay any shard stream backlogs created after fork(). */
    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            int seen = 0;
            for (size_t i = 0; i < s->fork_origin_count; i++) {
                if (aaShardIdEq(&s->fork_origins[i].shard_id, &b->shard_id)) {
                    seen = 1;
                    break;
                }
            }
            if (seen) continue;
            if (b->start_offset > 0) return C_ERR;
            if (aaShardIdEq(&b->shard_id, &server.aa_shard_id)) {
                uint64_t replay_cap = b->end_offset;
                if (aaIsFsyncGated()) {
                    aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
                    replay_cap = sv ? sv->durable_offset : 0;
                }
                if (aaReplayBacklogFromOffset(b, peer, kp, 0, replay_cap, 1, peer_reg) != C_OK) return C_ERR;
            } else {
                if (aaShardIdEq(&b->shard_id, &s->peer_shard_id) &&
                    (!peer_replid[0] || !strcmp(b->active_replid, peer_replid))) {
                    continue;
                }
                uint64_t replay_cap = b->end_offset;
                if (aaIsFsyncGated()) {
                    aaOriginOffset *fv = aaFindVRepl(&b->shard_id);
                    if (!fv || fv->epoch != b->failover_epoch ||
                        strcmp(fv->origin_replid, b->active_replid) != 0) {
                        replay_cap = 0;
                    } else if (fv->durable_offset < replay_cap) {
                        replay_cap = fv->durable_offset;
                    }
                }
                if (aaBacklogReplayOtherUnseen(b, peer, kp, peer_reg, replay_cap) != C_OK) return C_ERR;
            }
        }
    }
    return C_OK;
}

static void aaFullSyncSendChunkHandler(connection *conn) {
    client *peer = connGetPrivateData(conn);
    aaFullSyncSender *s = (peer && peer->aa) ? peer->aa->fullsync_sender : NULL;
    if (!s || s->aborted) {
        connSetWriteHandler(conn, NULL);
        return;
    }
    if (peer->flag.close_asap || connGetState(conn) != CONN_STATE_CONNECTED) {
        aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
        if (!peer->flag.close_asap) freeClientAsync(peer);
        return;
    }
    if (clientHasPendingReplies(peer)) {
        serverLog(LL_WARNING, "AA: Unexpected pending replies in FULLSYNC_AA chunk handler; closing peer");
        aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
        freeClientAsync(peer);
        return;
    }

    if (!s->header_sent && s->header_buf) {
        size_t hlen = sdslen(s->header_buf);
        while (s->header_sent_bytes < hlen) {
            int w = connWrite(conn, s->header_buf + s->header_sent_bytes, hlen - s->header_sent_bytes);
            if (w > 0) {
                s->header_sent_bytes += (size_t)w;
                s->last_progress_mstime = mstime();
            } else if (w == 0 || (w == -1 && connGetState(conn) == CONN_STATE_CONNECTED)) {
                return; /* Wait for next AE_WRITABLE. */
            } else {
                aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
                freeClientAsync(peer);
                return;
            }
        }
        s->header_sent = 1;
        sdsfree(s->header_buf);
        s->header_buf = NULL;
    }

    char buf[PROTO_IOBUF_LEN];
    size_t sent_this_tick = 0;
    const size_t max_per_tick = 1024 * 1024;
    while (s->rdb_sent < s->rdb_size && sent_this_tick < max_per_tick) {
        uint64_t rem = s->rdb_size - s->rdb_sent;
        size_t to_read = (rem > sizeof(buf)) ? sizeof(buf) : (size_t)rem;
        ssize_t nread;
        while ((nread = pread(s->tmp_fd, buf, to_read, (off_t)s->rdb_sent)) == -1 && errno == EINTR) {}
        if (nread <= 0) {
            serverLog(LL_WARNING, "AA: Failed reading FULLSYNC_AA temp file %s: %s",
                      s->tmpfile ? s->tmpfile : "?", strerror(errno));
            aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
            freeClientAsync(peer);
            return;
        }
        ssize_t w = connWrite(conn, buf, (size_t)nread);
        if (w > 0) {
            s->rdb_sent += (uint64_t)w;
            sent_this_tick += (size_t)w;
            s->last_progress_mstime = mstime();
            if (w < nread) return; /* Short write; wait for AE_WRITABLE. */
        } else if (w == 0 || (w == -1 && connGetState(conn) == CONN_STATE_CONNECTED)) {
            return;
        } else {
            aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
            freeClientAsync(peer);
            return;
        }
    }

    if (s->rdb_sent < s->rdb_size) return; /* Yield to event loop; AE_WRITABLE remains armed. */

    /* Snapshot fully transmitted; detach write handler before backlog catch-up & online promotion. */
    connSetWriteHandler(conn, NULL);
    aaKnownPeer *kp = aaShardIdIsValid(&s->peer_shard_id) ? aaFindKnownPeer(&s->peer_shard_id) : NULL;
    uint64_t fs_sync_gen = s->sync_gen;
    uint16_t peer_reg = kp && kp->deployment_id ? kp->deployment_id : (peer->aa ? peer->aa->peer_deployment_id : 0);
    int replay_ok = aaReplayFromForkSnapshot(s, peer, kp, peer_reg);
    char peer_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&s->peer_shard_id, peer_uuid_str);
    aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
    if (replay_ok != C_OK) {
        if (peer->flag.close_after_reply) {
            serverLog(LL_WARNING, "AA: FULLSYNC_AA replay hit overflow cap for peer uuid=%s; closing after reply",
                      peer_uuid_str);
        } else {
            server.aa_fullsync_backlog_evicted_total++;
            serverLog(LL_WARNING, "AA: Fork-time backlog evicted before FULLSYNC_AA EOF; closing peer uuid=%s to force PSYNC_AA",
                      peer_uuid_str);
            freeClientAsync(peer);
        }
        return;
    }
    if (kp && (kp->retired || (kp->reintegration_fenced && fs_sync_gen == 0))) {
        serverLog(LL_WARNING, "AA: Peer shard_id=%s %s during FULLSYNC_AA; closing outbound stream",
                  peer_uuid_str, kp->retired ? "retired" : "fenced");
        freeClientAsync(peer);
        return;
    }
    if (kp && !kp->reintegration_fenced && kp->force_fullsync_persisted) {
        if (aaLineageSetPeerForceFullsync(&kp->shard_id, kp->deployment_id, 0) != C_OK) {
            serverLog(LL_WARNING,
                      "AA: Failed to clear persisted force_fullsync for shard_id=%s after FULLSYNC_AA",
                      peer_uuid_str);
        }
    }
    if (listSearchKey(server.aa_outbound_peers, peer) == NULL) {
        listAddNodeTail(server.aa_outbound_peers, peer);
    }
}

static void aaFullSyncPipeReadyHandler(aeEventLoop *el, int fd, void *privdata, int mask) {
    UNUSED(el);
    UNUSED(mask);
    aaFullSyncSender *s = privdata;
    if (!s || s->aborted) return;

    while (s->status_read < sizeof(s->status_buf)) {
        ssize_t n = read(fd, s->status_buf + s->status_read, sizeof(s->status_buf) - s->status_read);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            break;
        }
        if (n == 0) break;
        s->status_read += (size_t)n;
    }

    if (s->status_read < sizeof(s->status_buf)) {
        client *peer = s->peer;
        serverLog(LL_WARNING, "AA: FULLSYNC_AA child status pipe closed early");
        aaFullSyncSenderDestroy(s, AA_FS_KILL_ASYNC);
        if (peer && !peer->flag.close_asap) freeClientAsync(peer);
        return;
    }

    aeDeleteFileEvent(server.el, fd, AE_READABLE);
    close(fd);
    s->status_pipe_read_fd = -1;

    /* Reap child non-blockingly if not already reaped by checkChildrenDone(). */
    if (s->child_pid > 0) {
        int st = 0;
        pid_t r = waitpid(s->child_pid, &st, WNOHANG);
        if (r == s->child_pid || (r == -1 && errno == ECHILD)) {
            s->child_pid = -1;
        }
    }

    uint8_t status = s->status_buf[0];
    uint64_t rdb_size = aaGetLE64(s->status_buf + 1);
    uint64_t cow_bytes = aaGetLE64(s->status_buf + 9);
    s->cow_bytes = (size_t)cow_bytes;
    server.aa_fullsync_last_cow_size = (size_t)cow_bytes;
    if ((size_t)cow_bytes > server.aa_fullsync_current_cow_peak) {
        server.aa_fullsync_current_cow_peak = (size_t)cow_bytes;
    }
    if (status != 0 || !s->peer || s->peer->flag.close_asap || !s->peer->conn) {
        client *peer = s->peer;
        serverLog(LL_WARNING, "AA: FULLSYNC_AA background child failed (status=%u)", status);
        aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
        if (peer && !peer->flag.close_asap) freeClientAsync(peer);
        return;
    }

    s->tmp_fd = open(s->tmpfile, O_RDONLY | O_CLOEXEC);
    if (s->tmp_fd < 0) {
        client *peer = s->peer;
        serverLog(LL_WARNING, "AA: Failed to reopen FULLSYNC_AA temp file %s: %s",
                  s->tmpfile ? s->tmpfile : "?", strerror(errno));
        aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
        if (peer && !peer->flag.close_asap) freeClientAsync(peer);
        return;
    }
    s->rdb_size = rdb_size;
    s->rdb_sent = 0;
    s->last_progress_mstime = mstime();
    s->header_buf = sdscatprintf(s->header_buf, "$%llu\r\n", (unsigned long long)rdb_size);

    /* Drain pending control replies (e.g. pipelined +OK) before replacing the write handler. */
    if (clientHasPendingReplies(s->peer)) {
        if (writeToClient(s->peer) == C_ERR || s->peer->flag.close_asap || clientHasPendingReplies(s->peer)) {
            client *peer = s->peer;
            serverLog(LL_WARNING, "AA: Failed draining pending replies before FULLSYNC_AA stream; closing peer");
            aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
            if (peer && !peer->flag.close_asap) freeClientAsync(peer);
            return;
        }
    }

    if (connSetWriteHandler(s->peer->conn, aaFullSyncSendChunkHandler) == C_ERR) {
        client *peer = s->peer;
        aaFullSyncSenderDestroy(s, AA_FS_KILL_NONE);
        if (peer && !peer->flag.close_asap) freeClientAsync(peer);
        return;
    }
    aaFullSyncSendChunkHandler(s->peer->conn);
}

static int aaMakeTempPath(const char *prefix, char *out, size_t out_len) {
    static uint64_t tmp_seq = 0;
    int n = snprintf(out, out_len, "%s-%d-%llu-XXXXXX",
                     prefix, (int)getpid(), (unsigned long long)(++tmp_seq));
    if (n <= 0 || (size_t)n >= out_len) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return mkostemp(out, O_CLOEXEC);
}

static int aaCanStartFullSync(client *c, const char **out_err) {
    if (!c || !c->conn) {
        if (out_err) *out_err = NULL;
        return 0;
    }
    if ((c->aa && c->aa->fullsync_sender) ||
        c->flag.aa_outbound_peer ||
        (server.aa_outbound_peers && listSearchKey(server.aa_outbound_peers, c) != NULL)) {
        if (out_err) *out_err = NULL; /* Never inject -TRYAGAIN mid-stream into raw RDB or AAFRAME bytes. */
        return 0;
    }
    if (server.aa_active_fullsyncs >= server.aa_max_concurrent_fullsyncs) {
        if (out_err) *out_err = "-TRYAGAIN max concurrent FULLSYNC_AA reached\r\n";
        return 0;
    }
    return 1;
}

static void aaSendFullSyncRdb(client *c, const uint8_t *slot_filter_bmp, const char *mode, uint64_t sync_gen) {
    const char *err = NULL;
    if (!aaCanStartFullSync(c, &err)) {
        if (err && (!c->aa || !c->aa->fullsync_sender)) {
            aaWritePeerProto(c, err, strlen(err));
        } else if (!c->conn) {
            freeClientAsync(c);
        }
        return;
    }
    aaClientState *aas = aaEnsureClientState(c);
    if (!server.aa_fullsync_senders) server.aa_fullsync_senders = listCreate();

    aaFullSyncSender *s = zcalloc(sizeof(*s));
    s->peer = c;
    s->child_pid = -1;
    s->status_pipe_read_fd = -1;
    s->tmp_fd = -1;
    s->tail_fd = -1;
    s->last_progress_mstime = mstime();
    s->sync_gen = sync_gen;
    s->peer_shard_id = aas->peer_shard_id;
    s->peer_deployment_id = aas->peer_deployment_id;
    if (slot_filter_bmp) {
        memcpy(s->slot_filter_bmp, slot_filter_bmp, AA_SLOT_BITMAP_BYTES);
        if (server.cluster_enabled) {
            uint8_t sender_bmp[AA_SLOT_BITMAP_BYTES];
            aaSlotBitmapGetSelfWithMigrations(sender_bmp);
            for (int bi = 0; bi < AA_SLOT_BITMAP_BYTES; bi++) {
                s->slot_filter_bmp[bi] &= sender_bmp[bi];
            }
        }
        s->has_slot_filter = 1;
    }

    /* Capture full per-stream fork-time vector (COW point-in-time). */
    size_t bl_cnt = server.aa_origin_backlogs ? listLength(server.aa_origin_backlogs) : 0;
    s->fork_origins = zcalloc(sizeof(aaFullSyncForkOrigin) * (bl_cnt + 1));
    int saw_self = 0;
    if (server.aa_origin_backlogs) {
        listIter li;
        listNode *ln;
        listRewind(server.aa_origin_backlogs, &li);
        while ((ln = listNext(&li)) != NULL) {
            aaOriginBacklog *b = ln->value;
            aaFullSyncForkOrigin *fo = &s->fork_origins[s->fork_origin_count++];
            fo->shard_id = b->shard_id;
            fo->deployment_id = b->deployment_id;
            fo->end_offset = b->end_offset;
            fo->failover_epoch = b->failover_epoch;
            aaCopyReplid(fo->active_replid, b->active_replid);
            if (aaShardIdEq(&b->shard_id, &server.aa_shard_id)) {
                saw_self = 1;
                s->self_end_offset = b->end_offset;
            }
        }
    }
    if (!saw_self) {
        aaFullSyncForkOrigin *fo = &s->fork_origins[s->fork_origin_count++];
        fo->shard_id = server.aa_shard_id;
        fo->deployment_id = (uint16_t)server.aa_deployment_id;
        uint64_t self_off = 0;
        uint64_t cur_ep = aaCurrentEpoch();
        aaOriginOffset *sv = aaFindVRepl(&server.aa_shard_id);
        if (sv && sv->epoch == cur_ep &&
            aaIsHex40(sv->origin_replid, AA_REPLID_SIZE) &&
            !aaIsAllZeroHex40(sv->origin_replid) &&
            strcmp(sv->origin_replid, server.replid) == 0) {
            self_off = sv->offset;
        }
        fo->end_offset = self_off;
        fo->failover_epoch = cur_ep;
        aaCopyReplid(fo->active_replid, server.replid);
        s->self_end_offset = self_off;
    }

    char path[256];
    int tmp_fd = aaMakeTempPath("temp-aa-send", path, sizeof(path));
    if (tmp_fd < 0) {
        serverLog(LL_WARNING, "AA: Failed to create FULLSYNC_AA temp file: %s", strerror(errno));
        zfree(s->fork_origins);
        zfree(s);
        freeClientAsync(c);
        return;
    }
    s->tmpfile = sdsnew(path);

    char tail_path[256];
    int tail_fd = aaMakeTempPath("temp-aa-tail", tail_path, sizeof(tail_path));
    if (tail_fd >= 0) {
        s->tail_fd = tail_fd;
        s->tail_tmpfile = sdsnew(tail_path);
    } else {
        serverLog(LL_WARNING, "AA: Failed to create FULLSYNC_AA tail spool file: %s; falling back to backlog ring",
                  strerror(errno));
    }

    int pfds[2] = {-1, -1};
    if (anetPipe(pfds, O_NONBLOCK | O_CLOEXEC, O_CLOEXEC) != 0) {
        serverLog(LL_WARNING, "AA: Failed to create FULLSYNC_AA status pipe: %s", strerror(errno));
        close(tmp_fd);
        unlink(s->tmpfile);
        sdsfree(s->tmpfile);
        if (s->tail_fd != -1) { close(s->tail_fd); s->tail_fd = -1; }
        if (s->tail_tmpfile) { unlink(s->tail_tmpfile); sdsfree(s->tail_tmpfile); }
        zfree(s->fork_origins);
        zfree(s);
        freeClientAsync(c);
        return;
    }

    /* Promote icr_peer, aa_outbound_peer, reply_off, and quorum activation atomically
     * after temp-file and status-pipe setup succeed. */
    c->flag.icr_peer = 1;
    c->flag.aa_outbound_peer = 1;
    c->flag.reply_off = 1;
    if (aaShardIdIsValid(&s->peer_shard_id)) {
        aaKnownPeer *skp = aaFindKnownPeer(&s->peer_shard_id);
        if (skp && !skp->retired && !skp->reintegration_fenced) {
            skp->active_in_quorum = 1;
        }
    }
    server.aa_active_fullsyncs++;

    /* Pre-format header prefix before fork so parent only appends $<rdb_size>\r\n. */
    uint64_t self_end = s->self_end_offset;
    char self_uuid_str[AA_SHARD_ID_STR_MAX + 1];
    aaShardIdToStr(&server.aa_shard_id, self_uuid_str);
    sds hdr_prefix = sdscatprintf(sdsempty(),
                                  "+FULLRESYNC_AA %s %s %llu %llu %s 1 %s:%s:%llu:%llu SYNCGEN %llu\r\n",
                                  self_uuid_str,
                                  server.replid,
                                  (unsigned long long)aaCurrentEpoch(),
                                  (unsigned long long)self_end,
                                  mode ? mode : "SYNC",
                                  self_uuid_str,
                                  server.replid,
                                  (unsigned long long)aaCurrentEpoch(),
                                  (unsigned long long)self_end,
                                  (unsigned long long)sync_gen);

    pid_t pid = fork();
    if (pid == 0) {
        /* Child: isolate completely from parent sockets, child_info_pipe, and other senders. */
        setupChildSignalHandlers();
        closeChildUnusedResourceAfterFork();
        setOOMScoreAdj(CONFIG_OOM_BGCHILD);
        updateDictResizePolicy();
        dismissMemoryInChild();
        if (server.child_info_pipe[0] != -1) {
            close(server.child_info_pipe[0]);
            server.child_info_pipe[0] = -1;
        }
        if (server.child_info_pipe[1] != -1) {
            close(server.child_info_pipe[1]);
            server.child_info_pipe[1] = -1;
        }
        if (c->conn && c->conn->fd != -1) {
            close(c->conn->fd);
            c->conn->fd = -1;
        }
        close(pfds[0]);
        if (s->tail_fd != -1) {
            close(s->tail_fd);
            s->tail_fd = -1;
        }
        if (server.aa_fullsync_senders) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_fullsync_senders, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaFullSyncSender *other = ln->value;
                if (other->status_pipe_read_fd != -1) {
                    close(other->status_pipe_read_fd);
                    other->status_pipe_read_fd = -1;
                }
                if (other->tmp_fd != -1) {
                    close(other->tmp_fd);
                    other->tmp_fd = -1;
                }
                if (other->tail_fd != -1) {
                    close(other->tail_fd);
                    other->tail_fd = -1;
                }
                if (other->peer && other->peer->conn && other->peer->conn->fd != -1) {
                    close(other->peer->conn->fd);
                    other->peer->conn->fd = -1;
                }
            }
        }
        if (server.aa_peer_links) {
            listIter li;
            listNode *ln;
            listRewind(server.aa_peer_links, &li);
            while ((ln = listNext(&li)) != NULL) {
                aaPeerLink *link = ln->value;
                if (link->conn && link->conn->fd != -1) {
                    close(link->conn->fd);
                    link->conn->fd = -1;
                }
                if (link->icr_client && link->icr_client->conn && link->icr_client->conn->fd != -1) {
                    close(link->icr_client->conn->fd);
                    link->icr_client->conn->fd = -1;
                }
                if (link->rdb_fd != -1) {
                    close(link->rdb_fd);
                    link->rdb_fd = -1;
                }
            }
        }
        if (server.clients) {
            listIter li;
            listNode *ln;
            listRewind(server.clients, &li);
            while ((ln = listNext(&li)) != NULL) {
                client *cl = ln->value;
                if (cl && cl->conn && cl->conn->fd != -1) {
                    close(cl->conn->fd);
                    cl->conn->fd = -1;
                }
            }
        }
        if (server.aa_incr_load && server.aa_incr_load->rdb_state && server.aa_incr_load->rdb_state->fp) {
            close(fileno(server.aa_incr_load->rdb_state->fp));
        }
        serverSetProcTitle("valkey-aa-rdb-sender");

        int rc = C_ERR;
        uint64_t rdb_size = 0;
        FILE *fp = fdopen(tmp_fd, "w");
        if (fp) {
            rio rdb;
            int error = 0;
            rioInitWithFile(&rdb, fp);
            rc = rdbSaveRioWithSlotFilter(ALGO_NONE, REPLICA_REQ_NONE, RDB_VERSION_AA,
                                          &rdb, &error, RDBFLAGS_AA_SENDER, NULL,
                                          s->has_slot_filter ? s->slot_filter_bmp : NULL);
            if (rc == C_OK && fflush(fp) == 0) {
                struct stat stbuf;
                if (fstat(fileno(fp), &stbuf) == 0 && stbuf.st_size >= 0) {
                    rdb_size = (uint64_t)stbuf.st_size;
                } else {
                    rc = C_ERR;
                }
            } else {
                rc = C_ERR;
            }
            fclose(fp);
        } else {
            close(tmp_fd);
        }

        size_t cow_bytes = zmalloc_get_private_dirty(-1);
        uint8_t msg[17];
        msg[0] = (rc == C_OK) ? 0 : 1;
        aaPutLE64(msg + 1, rdb_size);
        aaPutLE64(msg + 9, (uint64_t)cow_bytes);
        (void)aaWriteAllFd(pfds[1], (const char *)msg, sizeof(msg));
        close(pfds[1]);
        exitFromChild(rc == C_OK ? 0 : 1);
    }

    if (pid < 0) {
        serverLog(LL_WARNING, "AA: fork() failed for FULLSYNC_AA: %s", strerror(errno));
        sdsfree(hdr_prefix);
        close(tmp_fd);
        close(pfds[0]);
        close(pfds[1]);
        unlink(s->tmpfile);
        sdsfree(s->tmpfile);
        if (s->tail_buf) { sdsfree(s->tail_buf); s->tail_buf = NULL; }
        if (s->tail_fd != -1) { close(s->tail_fd); s->tail_fd = -1; }
        if (s->tail_tmpfile) { unlink(s->tail_tmpfile); sdsfree(s->tail_tmpfile); }
        zfree(s->fork_origins);
        zfree(s);
        if (server.aa_active_fullsyncs > 0) server.aa_active_fullsyncs--;
        if (server.aa_active_fullsyncs == 0) server.aa_fullsync_current_cow_peak = 0;
        const char *ferr = "-ERR fork failed for FULLSYNC_AA\r\n";
        aaWritePeerProto(c, ferr, strlen(ferr));
        freeClientAsync(c);
        return;
    }

    close(tmp_fd);
    close(pfds[1]);
    s->child_pid = pid;
    s->status_pipe_read_fd = pfds[0];
    s->header_buf = hdr_prefix;
    aas->fullsync_sender = s;
    listAddNodeTail(server.aa_fullsync_senders, s);

    if (aeCreateFileEvent(server.el, pfds[0], AE_READABLE, aaFullSyncPipeReadyHandler, s) == AE_ERR) {
        aaFullSyncSenderDestroy(s, AA_FS_KILL_ASYNC);
        freeClientAsync(c);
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

static void aaTriggerReverseForkPull(const aaShardId *peer_uuid, uint16_t peer_deployment_id) {
    if (!server.aa_peer_links || !peer_uuid || !aaShardIdIsValid(peer_uuid)) return;
    listIter li;
    listNode *ln;
    listRewind(server.aa_peer_links, &li);
    while ((ln = listNext(&li)) != NULL) {
        aaPeerLink *link = ln->value;
        if (link->has_peer_uuid && aaShardIdEq(&link->peer_shard_id, peer_uuid)) {
            link->force_fullsync = 1;
            if (aaLineageSetPeerForceFullsync(peer_uuid, peer_deployment_id, 1) != C_OK) {
                char ustr[AA_SHARD_ID_STR_MAX + 1];
                aaShardIdToStr(peer_uuid, ustr);
                serverLog(LL_WARNING, "AA: Failed to persist force_fullsync for uuid=%s on reverse fork pull",
                          ustr);
            }
            return;
        }
    }
}

void fullsyncAACommand(client *c) {
    if (!server.aa_enabled) {
        addReplyError(c, "Active-Active is not enabled");
        return;
    }
    if (aaCheckInboundPeerPrincipal(c, "FULLSYNC_AA") != C_OK) {
        return;
    }
    if (!iAmPrimary()) {
        addReplyError(c, "FULLSYNC_AA is only allowed on primary");
        return;
    }
    if (aaIsNodeFenced()) {
        if (aaIsHardFenced()) {
            freeClientAsync(c);
        } else {
            static const char qsf_msg[] = "-TRYAGAIN quorum self-fenced\r\n";
            aaWritePeerProto(c, qsf_msg, sizeof(qsf_msg) - 1);
            c->flag.close_after_reply = 1;
        }
        return;
    }
    aaCheckClusterTopology();
    if (aaIsTopologyFenced()) {
        static const char topo_msg[] = "-DUPLICATE_SHARD_ID intra-deployment multi-primary\r\n";
        aaWritePeerProto(c, topo_msg, sizeof(topo_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }
    if (!c->aa || !c->aa->has_peer_uuid || c->aa->peer_deployment_id == 0) {
        addReplyError(c, "REPLCONF aa-peer and deployment-id (or region-id) required before FULLSYNC_AA");
        return;
    }

    aaClientState *aas = c->aa;
    uint8_t slot_bmp[AA_SLOT_BITMAP_BYTES];
    const uint8_t *filter_ptr = NULL;
    aaShardId peer_uuid;
    uint64_t peer_epoch = 0;
    int has_peer_epoch = 0;
    int arg_idx = 2;

    if (c->argc < 2) {
        addReplyErrorObject(c, shared.syntaxerr);
        return;
    }
    sds arg1 = objectGetVal(c->argv[1]);
    if (aaShardIdFromStr(arg1, sdslen(arg1), &peer_uuid) != C_OK || !aaShardIdIsValid(&peer_uuid)) {
        addReplyError(c, "invalid peer shard_id");
        return;
    }
    if (!aaShardIdEq(&peer_uuid, &aas->peer_shard_id)) {
        addReplyError(c, "peer shard_id mismatch with REPLCONF");
        return;
    }
    if (c->argc >= 4 && aaIsHex40(objectGetVal(c->argv[2]), sdslen(objectGetVal(c->argv[2]))) &&
        aaParseU64(objectGetVal(c->argv[3]), sdslen(objectGetVal(c->argv[3])), &peer_epoch) == C_OK) {
        aaCopyReplid(aas->peer_replid, objectGetVal(c->argv[2]));
        aas->peer_epoch = peer_epoch;
        has_peer_epoch = 1;
        arg_idx = 4;
    }
    /* Check cross-deployment shard_id collisions before self zombie-epoch fencing.
     * Zombie-fence checks compare shard_id (never deployment_id) because multiple
     * active shards in the same deployment legitimately share deployment_id with
     * independent failover epochs. */
    aaKnownPeer *existing_kp = aaFindKnownPeer(&peer_uuid);
    if ((aaShardIdEq(&peer_uuid, &server.aa_shard_id) && aas->peer_deployment_id != (uint16_t)server.aa_deployment_id) ||
        (existing_kp && existing_kp->deployment_id != 0 && existing_kp->deployment_id != aas->peer_deployment_id)) {
        server.aa_duplicate_shard_id_total++;
        char pstr[AA_SHARD_ID_STR_MAX + 1];
        aaShardIdToStr(&peer_uuid, pstr);
        serverLog(LL_WARNING, "AA: Rejecting sync due to cross-deployment duplicate shard_id=%s deployment=%u",
                  pstr, (unsigned)aas->peer_deployment_id);
        static const char dup_msg[] = "-DUPLICATE_SHARD_ID cross-deployment shard_id collision\r\n";
        aaWritePeerProto(c, dup_msg, sizeof(dup_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }
    if (aaShardIdEq(&peer_uuid, &server.aa_shard_id)) {
        if (has_peer_epoch && peer_epoch > aaCurrentEpoch()) {
            if ((!c->conn || !connIsTLS(c->conn)) &&
                (!server.aa_peer_user || server.aa_peer_user[0] == '\0')) {
                addReplyError(c, "-NOPERM self-shard zombie fence requires TLS mTLS or configured aa-peer-user");
                return;
            }
            server.aa_zombie_write_fenced = 1;
            server.aa_zombie_fenced = 1;
            sds zerr = sdscatprintf(sdsempty(), "-AAFENCED_ZOMBIE %d %llu\r\n",
                                    server.aa_deployment_id, (unsigned long long)peer_epoch);
            aaWritePeerProto(c, zerr, sdslen(zerr));
            sdsfree(zerr);
            c->flag.close_after_reply = 1;
            aaCheckFencedClients();
            if (aaLineageConfSaveAtomic() != C_OK) {
                serverLog(LL_WARNING, "AA: Failed to persist zombie fence to aa-lineage.conf");
            }
            return;
        }
        addReplyError(c, "cannot sync with self shard_id");
        return;
    }
    if (aaIsShardIdRetired(&peer_uuid)) {
        static const char retired_msg[] = "-AARETIRED stream retired\r\n";
        aaWritePeerProto(c, retired_msg, sizeof(retired_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }

    if (arg_idx + 1 < c->argc && aaStrEq(c->argv[arg_idx], "SLOTS")) {
        sds rle = objectGetVal(c->argv[arg_idx + 1]);
        if (aaSlotBitmapDecodeRle(rle, sdslen(rle), slot_bmp) != C_OK) {
            addReplyError(c, "invalid SLOTS bitmap");
            return;
        }
        memcpy(aas->peer_slots, slot_bmp, AA_SLOT_BITMAP_BYTES);
        aas->peer_has_slots = 1;
        filter_ptr = slot_bmp;
    } else {
        aas->peer_has_slots = 0;
    }

    const char *fs_err = NULL;
    if (!aaCanStartFullSync(c, &fs_err)) {
        if (fs_err) {
            aaWritePeerProto(c, fs_err, strlen(fs_err));
        } else if (!c->conn) {
            freeClientAsync(c);
        }
        return;
    }

    uint64_t sync_gen = 0;
    aaKnownPeer *kp = aaGetOrCreateKnownPeerEx(&peer_uuid, aas->peer_deployment_id, 0, AA_KP_CAP_SOFT);
    if (!kp) {
        static const char cap_msg[] = "-ERR max known peers cap reached\r\n";
        aaWritePeerProto(c, cap_msg, sizeof(cap_msg) - 1);
        c->flag.close_after_reply = 1;
        return;
    }

    if (kp->reintegration_fenced) {
        sync_gen = aaBumpPendingSyncGen(kp);
        if (sync_gen == 0) {
            freeClientAsync(c);
            return;
        }
    }
    kp->last_ack_mstime = mstime();
    aaSendFullSyncRdb(c, filter_ptr, "SYNC", sync_gen);
}
