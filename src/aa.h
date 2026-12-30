#ifndef VALKEY_AA_H
#define VALKEY_AA_H

#include "aa_contract.h"
#include "hlc.h"
#include "sds.h"
#include "kvstore.h"

struct client;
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
    char peer_replid[AA_REPLID_SIZE + 1];
    uint64_t peer_epoch;
    uint8_t peer_slots[AA_SLOT_BITMAP_BYTES];
    int peer_has_slots;
    uint64_t peer_proto_ver;
    uint64_t peer_remote_caps;
    uint64_t peer_negotiated_caps;
    int peer_has_caps;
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
int aaIsTopologyFenced(void);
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
void aaOnTlsContextReload(void);
void aaOnPeerAuthConfigChanged(int sans_changed);
int aaValidateAllowedSansConfig(const char *allowed_csv, const char **err);
int aaIsAuthorizedAaFrameClient(struct client *c);
int aaIsAllowedOutboundPeerCommand(struct client *c);
int aaCheckInboundPeerPrincipal(struct client *c, const char *cmdname);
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
void aaMultiFreeClientBatch(struct client *c);
void aaMultiFreeSubOps(aaMultiSubOp *ops, size_t count);
int aaGetSlotFlushMeta(struct serverDb *db, int slot, aaSlotFlushMeta *out);
int aaSetSlotFlushMeta(struct serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch);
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
int aaReplayFrameWithOverflow(const aaOriginBacklog *b,
                              size_t slot_idx,
                              const char *raw,
                              size_t flen,
                              client *c,
                              int is_self,
                              uint16_t peer_reg);
int aaBacklogReplayOtherUnseen(const aaOriginBacklog *b,
                               client *c,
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
int aaEmitSlotFlushEpoch(struct serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch);
void psyncAACommand(client *c);

#endif /* VALKEY_AA_H */
