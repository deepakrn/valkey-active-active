#ifndef VALKEY_AA_H
#define VALKEY_AA_H

#include "aa_contract.h"
#include "hlc.h"
#include "sds.h"
#include "kvstore.h"

struct client;
struct serverCommand;
struct serverDb;
struct serverObject;
typedef struct serverObject robj;

/* Embedded-key tombstone in db->tombstones (12 B header + inline sds key) */
typedef struct aaTombstone {
    uint64_t delete_hlc;
    uint16_t deployment_id;
    uint8_t flags;
    uint8_t key_hdr_size;
    char key_data[];
} aaTombstone;

/* Sparse standalone-TTL metadata in db->ttl_meta (12 B header + inline sds key) */
typedef struct aaTtlMeta {
    uint64_t ttl_hlc;
    uint16_t deployment_id;
    uint8_t persisted;
    uint8_t key_hdr_size;
    char key_data[];
} aaTtlMeta;

extern hashtableType aaTombstoneKVStoreType;
extern hashtableType aaTtlMetaKVStoreType;

/* Heap-allocated per-client Active-Active state (NULL when AA disabled/inactive) */
struct aaFullSyncSender;
struct rdbIncrLoadState;

typedef struct aaMultiSubOp {
    uint8_t sub_op_type;
    uint8_t sub_crdt_type_id;
    uint16_t sub_flags;
    uint64_t sub_val_hlc;
    uint16_t sub_argc;
    robj **sub_argv;
    int is_maintenance;
    int is_restore;
    long long restore_rttl;
    robj *restore_newval;
    int is_keepttl;
} aaMultiSubOp;

typedef struct aaClientState {
    aaShardId peer_shard_id;
    uint16_t peer_deployment_id;
    int has_peer_uuid;
    long long prev_expire;
    struct aaPeerLink *peer_link;
    char peer_replid[AA_REPLID_SIZE + 1];
    uint64_t peer_epoch;
    uint8_t peer_slots[AA_SLOT_BITMAP_BYTES];
    int peer_has_slots;
    uint64_t peer_proto_ver;
    uint64_t peer_remote_caps;
    uint64_t peer_negotiated_caps;
    int peer_has_caps;
    struct aaFullSyncSender *fullsync_sender;
    uint8_t *del_exists_bmp;
    size_t del_exists_count;
    sds *optin_keys;
    uint8_t *optin_was_present;
    size_t optin_count;
    int optin_has_snapshot;
    struct serverCommand *pre_call_cmd;
    aaMultiSubOp *multi_batch;
    size_t multi_batch_count;
    size_t multi_batch_cap;
    uint64_t multi_batch_hlc;
    int multi_batch_active;
    int multi_batch_overflowed;
} aaClientState;

/* Global hooks table (defined in aa.c; CRDT modules bind callbacks here) */
extern valkey_aa_hooks aa_hooks;

/* UUIDv4 & unified aaShardId helpers */
void aaUuidGenerateV4(uint8_t out[AA_UUID_BYTES]);
void aaUuidToStr(const uint8_t uuid[AA_UUID_BYTES], char out[AA_UUID_STR_LEN + 1]);
int aaUuidFromStr(const char *s, size_t len, uint8_t out[AA_UUID_BYTES]);
int aaUuidIsV4Str(const char *s, size_t len);
uint64_t aaUuidHash64(const uint8_t uuid[AA_UUID_BYTES]);
void aaShardIdToStr(const aaShardId *id, char out[AA_SHARD_ID_STR_MAX + 1]);
int aaShardIdFromStr(const char *s, size_t len, aaShardId *out);

/* Server lifecycle, identity, epoch, and startup validation */
void aaInitServer(void);
void aaFreeServerState(void);
void aaInitDb(struct serverDb *db);
void aaFreeDb(struct serverDb *db);
void aaResetDbState(struct serverDb *db, int clear_kvstores, int async);
void aaCheckPreClusterStartupConfig(void);
void aaCheckStartupConfig(void);
uint64_t aaCurrentEpoch(void);
typedef struct aaGcHorizon {
    uint64_t version; /* 2 */
    uint64_t global_floor_hlc;
    uint64_t (*query_deployment)(const void *ctx, uint16_t deployment_id);
    uint64_t (*query_global_floor)(const void *ctx);
    uint64_t (*query_writer_retired)(const void *ctx,
                                     uint16_t deployment_id,
                                     uint64_t writer_epoch,
                                     uint64_t replid_tag);
    int (*alloc_fold_hlc)(const void *ctx, uint64_t *out_fold_hlc);
    int (*emit_archive_delta)(const void *ctx,
                              int dbid,
                              const char *key,
                              size_t key_len,
                              uint8_t crdt_type_id,
                              const char *delta,
                              size_t delta_len,
                              uint64_t fold_hlc);
    int (*is_canonical_folder)(const void *ctx);
    int (*is_canonical_for_writer)(const void *ctx,
                                   uint16_t deployment_id,
                                   uint64_t writer_epoch,
                                   uint64_t replid_tag);
    int is_canonical;
    void (*mark_fold_incomplete)(void);
    const void *ctx;
    void (*mark_writer_fold_incomplete)(const void *ctx,
                                        uint16_t deployment_id,
                                        uint64_t writer_epoch,
                                        uint64_t replid_tag);
} aaGcHorizon;
void aaGcNoteFoldIncompleteKey(void);

int aaIsHardFenced(void);
int aaIsNodeFenced(void);
void aaMarkPeerForceFullsyncDirty(void);
int aaIsTopologyFenced(void);
void aaCheckFencedClients(void);
int aaIsFencedCommandBlocked(struct client *c);
void aaCheckClusterTopology(void);
int aaOnSelfClusterShardIdChanged(const char *old_hex40, const char *new_hex40);
int aaOnConfigEpochBump(uint64_t old_epoch, uint64_t new_epoch);
int aaOnClusterReset(int hard);
void aaSetTakeoverPending(int pending, uint64_t prev_epoch);
int aaIsTakeoverPending(void);
uint64_t aaGetTakeoverPrevEpoch(void);
void aaSetResetInProgress(int in_progress);
int aaIsResetInProgress(void);
aaClientState *aaEnsureClientState(struct client *c);
void aaFreeClientState(struct client *c);
aaCmdGateAction aaCommandGateCore(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
aaCmdGateAction aaCommandGate(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
void aaBeforeCommandCall(struct client *c);
void aaAfterCommandCall(struct client *c, long long dirty_delta, int propagate_flags);
void aaPropagateLocalOnly(struct serverDb *db, robj **argv, int argc);
#define AA_PULL_PAUSE_HOLD_CAP (1U << 0)
#define AA_PULL_PAUSE_OOM (1U << 1)
#define AA_PULL_PAUSE_FENCED (1U << 2)
#define AA_QUORUM_HEAL_STABLE_MS 2000
#define AA_TAIL_SPOOL_FLUSH_THRESHOLD 65536U
#define AA_TAIL_SPOOL_BUF_MAX 4194304U
#define AA_PEER_HANDSHAKE_TIMEOUT_MS 10000

void aaSdsFreeSecure(sds s);
void aaGetKvstoreOverheadBytes(size_t *out_tombstone_kv, size_t *out_ttl_meta_kv);
void aaSetPullPauseReason(uint32_t mask, int on);
int aaShouldResumeOomPause(void);
void aaOnTlsContextReload(void);
void aaOnPeerAuthConfigChanged(int sans_changed);
int aaValidateAllowedSansConfig(const char *allowed_csv, const char **err);
int aaIsAuthorizedAaFrameClient(struct client *c);
int aaIsAllowedOutboundPeerCommand(struct client *c);
int aaCheckInboundPeerPrincipal(struct client *c, const char *cmdname);
sds aaFormatAuthReq(sds user, sds pass);
int aaIsInboundTlsAllowed(struct client *c);
void aaframeCommand(struct client *c);
void aaHandleExpiredKey(struct serverDb *db, robj *keyobj, const aaKeyMeta *meta, uint64_t ttl_hlc, uint16_t ttl_deployment_id);

/* Key metadata and HLC wrappers */
aaKeyMeta *aaGetKeyMeta(const robj *o);
void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags);
uint64_t aaNextLocalHlc(int *out_stalled);
int aaAdvanceLocalHlcPast(uint64_t max_hlc);
int aaHlcBorrowExhausted(void);
int aaCollectMutatedKeys(struct serverCommand *cmd, robj **argv, int argc, sds **out_keys, size_t *out_count);
uint64_t aaEstimateCommandHlcTicks(struct client *c);
int aaCanReserveCommandHlc(struct client *c, int is_exec);
int aaCanEmitMultiBatch(struct client *c);
void aaMultiBeginClientBatch(struct client *c);
int aaMultiEnsureBatchHlc(aaClientState *aas, uint64_t *out_hlc);
void aaMultiBatchAppendCrdt(struct client *c, uint8_t op_type, uint8_t crdt_type_id, robj *key, robj *delta_frame);
void aaMultiFlushClientBatch(struct client *c);
void aaMultiFreeClientBatch(struct client *c);
int aaMultiEncode(const aaMultiSubOp *ops, size_t count, sds *out_payload);
int aaMultiDecodeAndValidate(const char *data, size_t len, aaMultiSubOp **out_ops, size_t *out_count);
void aaMultiFreeSubOps(aaMultiSubOp *ops, size_t count);
long long aaGetTlsCertExpirySeconds(void);
size_t aaGetPausedIcrPeerCount(void);
size_t aaComputeMetadataMemTotalBytes(void);
int aaGetSlotFlushMeta(struct serverDb *db, int slot, aaSlotFlushMeta *out);
int aaSetSlotFlushMeta(struct serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch);
void aaClearSlotTtlMeta(int slot);
void aaPurgeSupersededInSlots(struct serverDb *db, const uint8_t *slot_bmp, uint64_t flush_hlc, uint16_t flush_reg, int notify);
void aaMaxFlushMetaForKey(struct serverDb *db, sds key, uint64_t *out_hlc, uint16_t *out_deployment);

/* Tombstone & TTL-meta APIs */
void aaTombstoneRecord(struct serverDb *db, const char *key, size_t key_len, uint64_t delete_hlc, uint16_t deployment_id, uint8_t flags);
int aaTombstoneFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_hlc, uint16_t *out_deployment_id, uint8_t *out_flags);
void aaTombstoneRemove(struct serverDb *db, const char *key, size_t key_len);
void aaTtlMetaSet(struct serverDb *db, const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t deployment_id, uint8_t persisted);
int aaTtlMetaFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_ttl_hlc, uint16_t *out_deployment_id, uint8_t *out_persisted);
void aaTtlMetaDelete(struct serverDb *db, const char *key, size_t key_len);

/* Same-deployment equal-(hlc, deployment_id) tie-break helpers */
void aaObjBytesForTie(robj *o, char sbuf[LONG_STR_SIZE], const char **out_ptr, size_t *out_len);
int aaCompareLivePayloadForTie(int type_a,
                               const char *ptr_a,
                               size_t len_a,
                               long long exp_a,
                               int type_b,
                               const char *ptr_b,
                               size_t len_b,
                               long long exp_b);
void aaLogSameDeploymentTie(const char *kind,
                        const aaShardId *shard_uuid,
                        uint16_t deployment_id,
                        uint64_t epoch,
                        const char *replid,
                        uint64_t hlc,
                        const char *key);

/* Wire header codec & AAFRAME v4 RESP builders */
void aaEncodeFrameHdrV4(const aaFrameHdrV4 *hdr, uint8_t out[sizeof(aaFrameHdrV4)]);
void aaDecodeFrameHdrV4(const uint8_t in[sizeof(aaFrameHdrV4)], aaFrameHdrV4 *hdr);
sds aaBuildFrameRespV4(const aaFrameHdrV4 *hdr,
                       uint64_t prev_hlc,
                       uint64_t val_hlc,
                       const uint16_t *deployment_overflow,
                       size_t deployment_overflow_len,
                       robj **sub_argv,
                       int sub_argc);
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
                     int sub_argc);

/* Wire-only seen-region overflow helpers (regions >= 65) */
typedef struct aaDeploymentOverflowSet {
    uint16_t list[AA_MAX_DEPLOYMENT_OVERFLOW]; /* Used when !is_bitmap (0..64 entries) */
    size_t len;                                /* 0..64 when !is_bitmap; popcount (>=65) when is_bitmap */
    uint8_t *bitmap;                           /* Heap 8,192 B when is_bitmap == 1; byte = id>>3, bit = 1<<(id&7) */
    int is_bitmap;
} aaDeploymentOverflowSet;

void aaOverflowSetInit(aaDeploymentOverflowSet *set);
void aaOverflowSetFree(aaDeploymentOverflowSet *set);
int aaOverflowSetContains(const aaDeploymentOverflowSet *set, uint16_t target);
int aaOverflowSetMerge(const aaDeploymentOverflowSet *a,
                       const uint16_t *b_list,
                       size_t b_len,
                       uint16_t extra_reg,
                       aaDeploymentOverflowSet *out);
void aaOverflowSetRemove(aaDeploymentOverflowSet *set, uint16_t target);
int aaOverflowParseWire(const uint8_t *buf, size_t len, aaDeploymentOverflowSet *out);
int aaDeploymentOverflowContains(const uint16_t *ov, size_t count, uint16_t target);
int aaDeploymentOverflowMerge(const uint16_t *a,
                          size_t a_len,
                          const uint16_t *b,
                          size_t b_len,
                          uint16_t extra_reg,
                          uint16_t out[AA_MAX_DEPLOYMENT_OVERFLOW],
                          size_t *out_len);
int aaExtractHdrFromRawFrame(const char *buf, size_t len, size_t *out_hdr_off, aaFrameHdrV4 *out_hdr);
int aaAppendDeploymentOverflowSetToFrame(const char *canon,
                                         size_t len,
                                         const aaDeploymentOverflowSet *in_ov,
                                         uint16_t extra_reg,
                                         sds *out_wire);
int aaAppendDeploymentOverflowToFrame(const char *canon,
                                  size_t len,
                                  const uint16_t *in_overflow,
                                  size_t in_count,
                                  uint16_t extra_reg,
                                  sds *out_wire);
size_t aaEstimateCommandHoldBytes(struct serverCommand *cmd,
                                  robj **argv,
                                  int argc,
                                  size_t argv_len_sum,
                                  struct serverDb *db);

/* Rolling canonical frame backlog per origin shard stream */
typedef struct aaOriginBacklog {
    aaShardId shard_id;
    uint16_t deployment_id;
    char active_replid[AA_REPLID_SIZE + 1];
    uint64_t failover_epoch;
    aaLineageHistEntry history[AA_LINEAGE_HISTORY_CAP];
    int hist_head;
    int hist_count;
    char *buf;
    size_t cap;
    uint64_t start_offset;
    uint64_t end_offset;
    uint64_t multi_high_end_offset;
    uint64_t latest_hlc;
    uint64_t *bounds;
    uint16_t **bound_overflow;   /* Lazily allocated on first >=65-deployment frame (0 B for <=64 deployments) */
    uint8_t *bound_overflow_len; /* Parallel counts (0..AA_MAX_DEPLOYMENT_OVERFLOW) or 0xFF bitmap sentinel */
    size_t bound_head;
    size_t bound_count;
    size_t bound_cap;
    size_t tracked_bytes;        /* Exact requested sum: cap + bounds + overflow arrays + overflow_entry_bytes */
    size_t overflow_entry_bytes; /* Sum of per-slot bytes (mlen*2 or 8192 for bitmap sentinel) */
} aaOriginBacklog;

aaOriginBacklog *aaFindOriginBacklog(const aaShardId *shard_uuid);
aaOriginBacklog *aaGetOrCreateOriginBacklog(const aaShardId *shard_uuid, uint16_t deployment_id);
int aaBacklogMatchesLineage(const aaOriginBacklog *b, const char *replid, uint64_t epoch, uint64_t off);
int aaBacklogHasBoundary(const aaOriginBacklog *b, uint64_t off);
void aaResizeBacklogRing(aaOriginBacklog *b, size_t target_cap);
void aaApplyBacklogLimits(void);
void aaBacklogAppendSetEx(const aaShardId *shard_uuid,
                          uint16_t deployment_id,
                          const char *data,
                          size_t len,
                          uint64_t hlc,
                          uint64_t canon_end_offset,
                          const char *origin_replid,
                          uint64_t failover_epoch,
                          const aaDeploymentOverflowSet *overflow);
void aaBacklogAppendEx(const aaShardId *shard_uuid,
                       uint16_t deployment_id,
                       const char *data,
                       size_t len,
                       uint64_t hlc,
                       uint64_t canon_end_offset,
                       const char *origin_replid,
                       uint64_t failover_epoch,
                       const uint16_t *overflow,
                       size_t overflow_len);
void aaBacklogAppend(const aaShardId *shard_uuid, uint16_t deployment_id, const char *data, size_t len, uint64_t hlc);
void aaBacklogCopyBytes(const aaOriginBacklog *b, uint64_t off, char *dst, size_t len);
int aaWriteAllFd(int fd, const char *buf, size_t len);

/* Bounded out-of-order FIFO dedup entry keyed by (origin_replid, origin_offset, is_split_reconciled) */
typedef struct aaDedupEntry {
    uint64_t replid_hash;
    uint64_t offset;
    uint8_t is_split_reconciled;
} aaDedupEntry;

/* Contiguous-prefix replication vector entry per known shard stream */
typedef struct aaOriginOffset {
    aaShardId shard_id;
    uint16_t deployment_id;
    char origin_replid[AA_REPLID_SIZE + 1];
    uint64_t epoch;
    uint64_t offset;                  /* Contiguous applied/received offset */
    uint64_t durable_offset;          /* Confirmed fsynced offset */
    uint64_t last_applied_hlc;
    uint64_t last_durable_hlc;
    uint64_t last_contig_hlc;         /* Highest HLC applied at contiguous offset prefix */
    uint64_t last_contig_durable_hlc; /* Highest HLC durable at contiguous durable_offset prefix */
    aaDedupEntry *seen_entries;       /* Lazily allocated FIFO ring buffer (len = seen_cap) */
    uint32_t *seen_idx;               /* Open-addressed index into seen_entries; UINT32_MAX = empty */
    size_t seen_cap;                  /* Allocated ring capacity (0 or 1..AA_DEDUP_MAX_ENTRIES_LIMIT) */
    size_t seen_idx_cap;              /* Power of 2 >= 2 * seen_cap (0 when unallocated) */
    size_t seen_head;                 /* Index of oldest live entry in seen_entries (0 when empty) */
    size_t seen_count;                /* Number of live entries (0 <= seen_count <= seen_cap) */
} aaOriginOffset;

aaOriginOffset *aaFindVRepl(const aaShardId *shard_uuid);
aaOriginOffset *aaFindVReplByDeployment(uint16_t deployment_id);
aaOriginOffset *aaGetOrCreateVRepl(const aaShardId *shard_uuid, uint16_t deployment_id);
void aaDropStreamState(const aaShardId *shard_uuid);
int aaDedupContains(const aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split);
int aaDedupInsert(aaOriginOffset *v, const char *replid, uint64_t offset, uint8_t is_split);
void aaDedupReset(aaOriginOffset *v);
void aaResizeAllDedupTables(void);
int aaIsCoveredByContigOffset(const aaOriginOffset *v,
                              const char *replid,
                              uint64_t epoch,
                              uint64_t offset,
                              uint8_t is_split,
                              int is_orphan);
void aaAdvanceVReplEx(const aaShardId *shard_uuid,
                      uint16_t deployment_id,
                      const char *origin_replid,
                      uint64_t epoch,
                      uint64_t hdr_origin_offset,
                      uint64_t canon_len,
                      uint64_t hlc,
                      int advance_offset);
void aaSetVReplDurable(const aaShardId *shard_uuid, uint16_t deployment_id, uint64_t durable_offset);
uint64_t aaComputeStableHorizon(void);
uint64_t aaComputeOriginStableHorizon(const aaShardId *shard_id);
uint64_t aaComputeDeploymentStableHorizon(uint16_t deployment_id);
uint64_t aaComputeGlobalCausalFloor(void);
void aaBuildGcHorizon(aaGcHorizon *out);
int aaIsFsyncGated(void);
int aaEvaluateLocalAckOverflow(void);
void aaRecordPeerAck(const aaShardId *shard_id,
                     uint16_t deployment_id,
                     uint64_t acked_hlc,
                     const char *v_repl_str,
                     const char *ack_replid,
                     uint64_t ack_epoch,
                     uint64_t sync_gen,
                     uint32_t ack_ver,
                     const char *fwd_str,
                     const char *obs_deps_str);
void aaWritePeerProto(client *c, const char *buf, size_t len);
void aaPeerOnDisconnect(client *c);

/* Outbound relay, backlog replay, and canonical frame emission */
void aaSendSingleFrameToPeersSetEx(const char *frame,
                                   size_t len,
                                   uint64_t hdr_seen_mask,
                                   const aaDeploymentOverflowSet *in_ov);
void aaSendSingleFrameToPeers(const char *frame,
                              size_t len,
                              uint64_t hdr_seen_mask,
                              const uint16_t *in_overflow,
                              size_t in_overflow_len);
struct aaKnownPeer;
int aaReplayFrameWithOverflow(const aaOriginBacklog *b,
                              size_t slot_idx,
                              const char *raw,
                              size_t flen,
                              client *c,
                              struct aaKnownPeer *kp,
                              int is_self,
                              uint16_t peer_reg);
int aaBacklogReplayOtherUnseen(const aaOriginBacklog *b,
                               client *c,
                               struct aaKnownPeer *kp,
                               uint16_t peer_reg,
                               uint64_t max_end_off);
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
                int sub_argc);
int aaDbHasSlotData(struct serverDb *db, int hashslot);
int aaRewriteSlotExtrasRio(rio *aof, int db_num, int hashslot, size_t *key_count);
int aaEmitSlotFlushEpoch(struct serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch);
typedef struct aaFwdPairKey {
    aaShardId observer_id;
    aaShardId origin_id;
} aaFwdPairKey;

typedef struct aaPeerFwdAck {
    aaFwdPairKey key;
    uint64_t epoch;
    uint64_t replid_tag;
    uint64_t acked_offset;
    uint64_t acked_hlc;
    uint8_t hops;     /* 1..AA_MAX_ACK_HOPS (16) */
    uint8_t conflict; /* 1 on equal-epoch distinct non-zero tag */
} aaPeerFwdAck;

typedef struct aaPeerObsDep {
    aaShardId observer_id;
    uint16_t deployment_id; /* 0 = conflicting cross-sender disagreement (fail-closed) */
} aaPeerObsDep;

typedef struct aaPostSyncPromoteEntry {
    aaShardId shard_id;
    char origin_replid[AA_REPLID_SIZE + 1];
    uint64_t epoch;
    uint64_t offset;
    uint64_t last_contig_hlc;
    uint64_t merge_gen;
} aaPostSyncPromoteEntry;

void aaStagePendingPostSyncPromote(const aaShardId *shard_id,
                                   const char *origin_replid,
                                   uint64_t epoch,
                                   uint64_t offset,
                                   uint64_t last_contig_hlc);
void aaRdbCommitPendingPostSyncPromote(void);
void aaRdbDiscardPendingPostSyncPromote(void);
void aaSchedulePostFullSyncAofRewrite(void);
void aaOnPostFullSyncAofRewriteDone(int success);
int aaIsOriginPendingPostSyncPromote(const aaShardId *shard_id);

/* Retired CRDT writer identity persisted until post-retirement GC sweep completes */
typedef struct aaRetiredWriter {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t retired_hlc;
    uint64_t sweep_gen;           /* 0 while awaiting a full CRDT GC sweep generation */
    uint64_t fold_incomplete_gen; /* == next_sweep_gen while this writer failed to fold */
    uint8_t self_owned;           /* 1 when locally retired; owning primary may fold without global canonicality */
    uint8_t pending_prune;        /* 1 while awaiting save-first aaLineageConfSaveAtomic() */
} aaRetiredWriter;

/* Per-stream acknowledged watermark received from a specific peer */
typedef struct aaPeerOriginAck {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t epoch;
    uint64_t replid_tag; /* 0 only when acked_offset == 0 */
    uint64_t acked_offset;
    uint64_t acked_hlc;
    uint8_t conflict;    /* 1 on equal-epoch distinct non-zero tag (non-self) */
} aaPeerOriginAck;

/* Known active/fenced/retired peer shard state for stable-horizon GC and ejection */
typedef struct aaKnownPeer {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t last_acked_hlc;
    long long last_ack_mstime;
    long long last_direct_ack_recv_mstime; /* Updated strictly in aaRecordPeerAck(), never handshake */
    long long last_quorum_probe_mstime;    /* Updated strictly on verified REPLCONF aa-probe */
    int active_in_quorum;
    int reintegration_fenced;
    int retired;
    uint64_t retired_hlc;
    uint64_t sync_gen;
    uint64_t pending_sync_gen;
    uint64_t last_ack_epoch;
    char last_ack_replid[AA_REPLID_SIZE + 1];
    int force_fullsync_persisted;
    long long last_error_mstime;
    sds last_error;
    aaPeerOriginAck *acked_origins;
    size_t acked_origin_count;
    size_t acked_origin_cap;
    int has_direct_ack;         /* 1 iff >= 1 direct aa-ack received from this peer */
    int fwd_overflow;           /* 1 iff latest ack carried "fwd overflow:<src>|<hops>" */
    aaShardId fwd_overflow_src; /* Originator of active overflow sentinel */
    uint8_t fwd_overflow_hops;  /* 1..AA_MAX_ACK_HOPS (16) */
    long long last_fwd_mstime;      /* Last time an active direct sender reported this peer in fwd */
    long long last_progress_mstime; /* Updated strictly on forward progress or caught-up state */
    int pending_gc;                 /* Step 5 save-first flag before deleting retired stream */
    uint64_t frame_bytes_sent_total;
    hashtable *fwd_acks;            /* Lazily allocated on ack-ver 2 fwd; key = aaFwdPairKey */
    hashtable *obs_deps;            /* Lazily allocated on ack-ver 2 obs-deps; key = aaShardId */
} aaKnownPeer;

/* Outbound-initiated TCP connection to pull from a remote AA primary */
typedef enum aaPeerConnState {
    AA_PEER_STATE_NONE = 0,
    AA_PEER_STATE_CONNECTING,
    AA_PEER_STATE_WAIT_PING,
    AA_PEER_STATE_WAIT_AUTH,
    AA_PEER_STATE_WAIT_REPLCONF,
    AA_PEER_STATE_WAIT_PSYNC,
    AA_PEER_STATE_RECV_RDB,
    AA_PEER_STATE_WAIT_LOAD_SLOT,
    AA_PEER_STATE_LOADING_RDB,
    AA_PEER_STATE_ONLINE,
    /* Append new state at end so AA_PEER_STATE_ONLINE stays 9 across CLI/tests. */
    AA_PEER_STATE_WAIT_PROBE,
    AA_PEER_STATE_WAIT_CAPS
} aaPeerConnState;

typedef struct aaPeerLink {
    sds host;
    int port;
    aaShardId peer_shard_id;
    uint16_t peer_deployment_id;
    int has_peer_uuid;
    int retired;
    aaPeerConnState state;
    struct connection *conn;
    struct client *icr_client;
    sds recv_buf;
    off_t rdb_expected;
    off_t rdb_read;
    int rdb_fd;
    sds rdb_tmpfile;
    int force_fullsync;
    int has_synced_once;
    int has_hlc_probed;
    int probe_inflight;
    long long last_probe_sent;
    long long last_probe_recv;
    long long last_connect_try;
    long long next_connect_mstime;
    long long auth_backoff_ms;
    long long skew_backoff_ms;
    long long apply_fail_backoff_ms;
    long long last_online_mstime;
    aaShardId last_fail_shard_id;
    uint64_t last_fail_offset;
    uint32_t consecutive_apply_fails;
    long long last_ack_sent;
    sds auth_user;
    sds auth_pass;
    uint64_t remote_epoch;
    char remote_replid[AA_REPLID_SIZE + 1];
    uint8_t filter_slots[AA_SLOT_BITMAP_BYTES];
    int has_filter_slots;
    uint8_t last_requested_slots[AA_SLOT_BITMAP_BYTES];
    uint8_t last_received_slots[AA_SLOT_BITMAP_BYTES];
    int has_last_requested_slots;
    int has_last_received_slots;
    int ack_missing_warned;
    uint64_t awaiting_sync_gen;
    uint64_t sync_gen_counter;
    sds last_error;
    uint64_t *stream_origins;
    uint64_t *stream_start_offsets;
    size_t stream_origin_count;
    /* Non-blocking handshake send buffer */
    sds send_buf;
    size_t send_off;
    /* Negotiated capabilities (cleared on disconnect/reset) */
    uint64_t remote_caps;
    uint64_t negotiated_caps;
    int has_caps_negotiated;
    /* Lifetime observability counters (persist across reconnects) */
    long long last_frame_recv_mstime;
    uint64_t ctrl_bytes_sent_total;
    uint64_t bytes_recv_total;
    uint64_t reconnect_count;
    int has_connected_once;
    /* Stashed +FULLRESYNC_AA start vector committed post-EOF */
    aaShardId *pending_sync_ids;
    uint16_t *pending_sync_deployments;
    char (*pending_sync_replids)[AA_REPLID_SIZE + 1];
    uint64_t *pending_sync_epochs;
    uint64_t *pending_sync_offsets;
    size_t pending_sync_count;
} aaPeerLink;

/* Retired writer registry */
typedef enum aaRwCapMode {
    AA_RW_CAP_SOFT = 0,       /* server.aa_max_retired_writers (0 = HARD) */
    AA_RW_CAP_PROMOTION = 1,  /* soft + AA_RETIRED_WRITERS_PROMO_HEADROOM, capped at HARD */
    AA_RW_CAP_HARD = 2        /* AA_MAX_RETIRED_WRITERS_HARD (load/restore) */
} aaRwCapMode;

size_t aaGetRetiredWriterSoftCap(void);
aaRetiredWriter *aaFindRetiredWriter(uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag);
int aaRegisterRetiredWriter(uint16_t deployment_id,
                            uint64_t writer_epoch,
                            uint64_t replid_tag,
                            uint64_t retired_hlc,
                            aaRwCapMode cap_mode,
                            uint8_t self_owned);
int aaDeleteRetiredWriter(uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag);
int aaIsShardIdRetired(const aaShardId *shard_id);

/* Known peer & outbound peer-link lifecycle */
typedef enum aaKpCapMode {
    AA_KP_CAP_SOFT = 0, /* Admission: server.aa_max_known_peers (0 = HARD) */
    AA_KP_CAP_HARD = 1  /* Recovery / persisted lineage / retire / dialed link */
} aaKpCapMode;

size_t aaGetKnownPeersSoftCap(void);
size_t aaGetAckedOriginsSoftCap(void);
int aaHostEq(const char *a, const char *b);
void aaRefreshPeerLinkFilterSlots(aaPeerLink *link);
const char *aaPeerAckHealthState(const aaPeerLink *link, const aaKnownPeer *kp, mstime_t now);
aaKnownPeer *aaFindKnownPeer(const aaShardId *shard_uuid);
aaKnownPeer *aaGetOrCreateKnownPeerEx(const aaShardId *shard_uuid,
                                      uint16_t deployment_id,
                                      int activate_in_quorum,
                                      aaKpCapMode cap_mode);
aaKnownPeer *aaGetOrCreateKnownPeer(const aaShardId *shard_uuid, uint16_t deployment_id, int activate_in_quorum);
void aaRegisterPeerMeta(const aaShardId *shard_id, uint16_t deployment_id);
void aaFreeKnownPeer(aaKnownPeer *p);
void aaFreePendingSync(aaPeerLink *link);
void aaPeerLinkResetConn(aaPeerLink *link);
void aaFreePeerLink(aaPeerLink *link);
void aaSeedClusterPeersConfig(void);
void aaSetLinkError(aaPeerLink *link, aaKnownPeer *kp, const char *msg);
long long aaNextJitteredBackoff(long long *cur_ms);
ssize_t aaRespNextMultibulkLen(const char *buf, size_t len);
int aaPeerDrainOnlineRecvBuf(aaPeerLink *link);
void aaParseStreamStartHeader(aaPeerLink *link, const char *line_after_uuid, int is_fullsync);
void aaPeerTriggerOverflowCapBackoff(aaPeerLink *link, const char *detail);
void aaConnectPeerLink(aaPeerLink *link);
void aaCron(void);

int aaMergeRdbEntry(struct serverDb *db,
                    sds key,
                    robj **valref,
                    long long expiretime,
                    const aaKeyMeta *meta,
                    int has_meta,
                    const aaTtlMeta *ttl_meta,
                    int has_ttl_meta);
int aaRdbSaveDbExtras(rio *rdb, struct serverDb *db, int rdbver, const uint8_t *slot_filter_bmp);
int aaRdbSaveReplVector(rio *rdb);
int aaRdbLoadTombstoneEx(rio *rdb, struct serverDb *db, int rdbflags, int *out_is_load_err);
int aaRdbLoadTombstone(rio *rdb, struct serverDb *db, int rdbflags);
int aaRdbLoadDbEpoch(rio *rdb, struct serverDb *db, int rdbflags, int is_v2);
int aaRdbLoadReplVector(rio *rdb, int rdbflags);

sds aaFormatVReplString(int durable_only);
sds aaFormatVRepl2String(int durable_only);
sds aaFormatVRepl2StringForFlush(int promote_durable);
void aaApplyAofLineageHeader(const char *vrepl, size_t vrepl_len, const char *vrepl2, size_t vrepl2_len);
void aaOnDurableCommit(uint64_t committed_seq, int partial_err);

#define AA_MAX_WATERMARK_ENTRIES 4096U

typedef struct aaVReplWatermarkEntry {
    aaShardId shard_id;
    uint16_t deployment_id;
    char origin_replid[AA_REPLID_SIZE + 1];
    uint64_t epoch;
    uint64_t target_offset;
} aaVReplWatermarkEntry;

typedef enum aaWatermarkCheckResult {
    AA_WM_OK = 0,
    AA_WM_WAIT = 1,
    AA_WM_FATAL = 2,
} aaWatermarkCheckResult;

int aaCaptureVReplWatermark(aaVReplWatermarkEntry **out_entries,
                            size_t *out_count,
                            const char **out_err);
aaWatermarkCheckResult aaCheckSourceCaughtUpToWatermark(const aaVReplWatermarkEntry *entries,
                                                        size_t count,
                                                        const char **out_err);
void aaClearSlotAuxMeta(int slot);

typedef struct aaFullSyncForkOrigin {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t end_offset;
    uint64_t failover_epoch;
    char active_replid[AA_REPLID_SIZE + 1];
} aaFullSyncForkOrigin;

typedef struct aaFullSyncSender {
    struct client *peer;
    pid_t child_pid;
    int status_pipe_read_fd;
    uint8_t status_buf[17];
    size_t status_read;
    size_t cow_bytes;
    int tmp_fd;
    sds tmpfile;
    uint64_t rdb_size;
    uint64_t rdb_sent;
    uint64_t sync_gen;
    uint64_t self_end_offset;
    aaShardId peer_shard_id;
    uint16_t peer_deployment_id;
    uint8_t slot_filter_bmp[AA_SLOT_BITMAP_BYTES];
    int has_slot_filter;
    aaFullSyncForkOrigin *fork_origins;
    size_t fork_origin_count;
    int header_sent;
    sds header_buf;
    size_t header_sent_bytes;
    int aborted;
    long long last_progress_mstime;
    int tail_fd;
    sds tail_tmpfile;
    sds tail_buf;
    uint64_t tail_bytes;
    int tail_failed;
    int has_multi_frame;
} aaFullSyncSender;

int aaHasActiveFullSyncChild(void);
int aaFlushFullSyncTailSpool(aaFullSyncSender *s);
void aaFlushAllFullSyncTailSpools(void);
void aaCleanupTempFiles(void);
void aaMaybeClearRestoreAwaitingHlcSync(void);
int aaOnNonSyncReloadLineageRotate(const char *reason);
void aaAbortActiveFullSyncSenders(void);
int aaTryReapFullSyncChild(pid_t pid, int exitcode, int bysignal);
void fullsyncAACommand(struct client *c);

typedef struct aaIncrRdbLoadState {
    aaPeerLink *link;
    aaShardId peer_shard_id;
    uint16_t peer_deployment_id;
    sds tmpfile;
    struct rdbIncrLoadState *rdb_state;
    long long timer_id;
    int is_destructive;
    int aborted;
} aaIncrRdbLoadState;

void aaCancelIncrRdbLoad(void);
void aaCommand(client *c);
void aaFetchMissingCommand(struct client *c);
int aaCrdtExecuteCommand(struct client *c, uint8_t crdt_type_id);
int aaCrdtTryGetReply(struct client *c, robj *o, robj *key_obj);
const char *aaCrdtGetTypeName(const robj *o);
uint8_t aaCrdtCheckNonAaModuleRead(struct client *c);
sds aaCrdtEncodeObjStateForAA(robj *val, uint8_t *out_crdt_type_id);
int aaCrdtCronGc(const aaGcHorizon *horizon);
int aaCrdtBuildSlotMigrateFrame(robj *o, int db_num, sds *out_frame);
void aaCrdtPropagateLocalState(struct serverDb *db, robj *key_obj, robj *crdt_val);
void psyncAACommand(client *c);

#endif /* VALKEY_AA_H */
