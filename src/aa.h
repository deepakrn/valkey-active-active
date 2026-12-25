#ifndef VALKEY_AA_H
#define VALKEY_AA_H

#include "aa_contract.h"
#include "hlc.h"
#include "sds.h"
#include "kvstore.h"
#include "adlist.h"
#include "rio.h"

struct client;
struct serverDb;
struct serverObject;
typedef struct serverObject robj;
struct rdbIncrLoadState;
struct aaPeerLink;
struct aaFullSyncSender;

/* Heap-allocated per-client Active-Active state (NULL when AA disabled/inactive) */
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
    struct aaFullSyncSender *fullsync_sender;
    uint8_t *del_exists_bmp;
    size_t del_exists_count;
} aaClientState;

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

/* Retired CRDT writer identity persisted until post-retirement GC sweep completes */
typedef struct aaRetiredWriter {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t retired_hlc;
    uint64_t sweep_gen; /* 0 while awaiting a full CRDT GC sweep generation */
    uint8_t self_owned; /* 1 when locally retired; owning primary may fold without global canonicality */
} aaRetiredWriter;

/* Per-shard-stream ring buffer storing canonical AAFRAME v4 commands */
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
    uint64_t latest_hlc;
    uint64_t *bounds;
    uint16_t **bound_overflow;   /* Lazily allocated on first >=65-deployment frame (0 B for <=64 deployments) */
    uint8_t *bound_overflow_len; /* Parallel counts (0..AA_MAX_DEPLOYMENT_OVERFLOW) */
    size_t bound_head;
    size_t bound_count;
    size_t bound_cap;
} aaOriginBacklog;

/* Bounded out-of-order frame dedup entry keyed by (origin_replid, origin_offset, is_split_reconciled) */
typedef struct aaDedupEntry {
    uint64_t replid_hash;
    uint64_t offset;
    uint8_t is_split_reconciled;
    uint8_t used;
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
    aaDedupEntry *seen_entries;       /* Bounded open-addressed dedup table */
    size_t seen_cap;
    size_t seen_count;
} aaOriginOffset;

/* Per-stream acknowledged watermark received from a specific peer */
typedef struct aaPeerOriginAck {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t acked_offset;
    uint64_t acked_hlc;
} aaPeerOriginAck;

/* Known active/fenced/retired peer shard state for stable-horizon GC and ejection */
typedef struct aaKnownPeer {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t last_acked_hlc;
    long long last_ack_mstime;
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
} aaKnownPeer;

/* Per-deployment and global causal stability GC horizon passed into CRDT GC & compaction */
typedef struct aaGcHorizon {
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
} aaGcHorizon;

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
    AA_PEER_STATE_ONLINE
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
    long long last_connect_try;
    long long next_connect_mstime;
    long long auth_backoff_ms;
    long long skew_backoff_ms;
    long long last_ack_sent;
    sds auth_user;
    sds auth_pass;
    uint64_t remote_epoch;
    char remote_replid[AA_REPLID_SIZE + 1];
    uint8_t filter_slots[AA_SLOT_BITMAP_BYTES];
    int has_filter_slots;
    uint64_t awaiting_sync_gen;
    uint64_t sync_gen_counter;
    sds last_error;
    uint64_t *stream_origins;
    uint64_t *stream_start_offsets;
    size_t stream_origin_count;
    /* Non-blocking handshake send buffer */
    sds send_buf;
    size_t send_off;
    /* Stashed +FULLRESYNC_AA start vector committed post-EOF */
    aaShardId *pending_sync_ids;
    uint16_t *pending_sync_deployments;
    char (*pending_sync_replids)[AA_REPLID_SIZE + 1];
    uint64_t *pending_sync_epochs;
    uint64_t *pending_sync_offsets;
    size_t pending_sync_count;
} aaPeerLink;

/* Fork-time per-stream snapshot cursor captured for async FULLSYNC_AA replay */
typedef struct aaFullSyncForkOrigin {
    aaShardId shard_id;
    uint16_t deployment_id;
    uint64_t end_offset;
    uint64_t failover_epoch;
    char active_replid[AA_REPLID_SIZE + 1];
} aaFullSyncForkOrigin;

/* Async forked FULLSYNC_AA sender (temp file + status pipe + AE_WRITABLE chunks) */
typedef struct aaFullSyncSender {
    struct client *peer;
    pid_t child_pid;
    int status_pipe_read_fd;
    uint8_t status_buf[9];
    size_t status_read;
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
} aaFullSyncSender;

/* Cooperative time-sliced incremental RDB merge-loader state */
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

/* Retired writer registry */
aaRetiredWriter *aaFindRetiredWriter(uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag);
int aaRegisterRetiredWriter(uint16_t deployment_id,
                            uint64_t writer_epoch,
                            uint64_t replid_tag,
                            uint64_t retired_hlc,
                            int check_cap,
                            uint8_t self_owned);
int aaIsShardIdRetired(const aaShardId *shard_id);

/* Server/DB/client lifecycle & cluster coordination */
void aaInitServer(void);
void aaFreeServerState(void);
void aaInitDb(struct serverDb *db);
void aaFreeDb(struct serverDb *db);
void aaResetDbState(struct serverDb *db, int clear_kvstores, int async);
void aaCheckPreClusterStartupConfig(void);
void aaCheckStartupConfig(void);
void aaCron(void);
aaClientState *aaEnsureClientState(struct client *c);
void aaFreeClientState(struct client *c);
uint64_t aaCurrentEpoch(void);
int aaIsNodeFenced(void);
int aaIsTopologyFenced(void);
void aaCheckClusterTopology(void);
int aaOnConfigEpochBump(uint64_t old_epoch, uint64_t new_epoch);
int aaOnClusterReset(int hard);
int aaOnSelfClusterShardIdChanged(const char *old_hex40, const char *new_hex40);
void aaSetTakeoverPending(int pending, uint64_t prev_epoch);
int aaIsTakeoverPending(void);
uint64_t aaGetTakeoverPrevEpoch(void);
void aaSetResetInProgress(int in_progress);
int aaIsResetInProgress(void);
void aaMarkPeerForceFullsyncDirty(void);
void aaCancelIncrRdbLoad(void);
void aaAbortActiveFullSyncSenders(void);
int aaTryReapFullSyncChild(pid_t pid, int exitcode, int bysignal);

/* Key metadata & HLC helpers */
aaKeyMeta *aaGetKeyMeta(const robj *o);
void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags);
uint64_t aaNextLocalHlc(int *out_stalled);
int aaAdvanceLocalHlcPast(uint64_t max_hlc);
int aaHlcBorrowExhausted(void);
int aaGetSlotFlushMeta(struct serverDb *db, int slot, aaSlotFlushMeta *out);
void aaSetSlotFlushMeta(struct serverDb *db, int slot, uint64_t hlc, uint16_t deployment_id, uint64_t epoch);
void aaMaxFlushMetaForKey(struct serverDb *db, sds key, uint64_t *out_hlc, uint16_t *out_deployment);

/* Tombstone & TTL-meta APIs */
void aaTombstoneRecord(struct serverDb *db, const char *key, size_t key_len, uint64_t delete_hlc, uint16_t deployment_id, uint8_t flags);
int aaTombstoneFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_hlc, uint16_t *out_deployment_id, uint8_t *out_flags);
void aaTombstoneRemove(struct serverDb *db, const char *key, size_t key_len);

void aaTtlMetaSet(struct serverDb *db, const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t deployment_id, uint8_t persisted);
int aaTtlMetaFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_ttl_hlc, uint16_t *out_deployment_id, uint8_t *out_persisted);
void aaTtlMetaDelete(struct serverDb *db, const char *key, size_t key_len);

/* Backlogs, replication vectors, and peer mesh */
aaOriginBacklog *aaFindOriginBacklog(const aaShardId *shard_id);
aaOriginBacklog *aaGetOrCreateOriginBacklog(const aaShardId *shard_id, uint16_t deployment_id);
void aaBacklogAppend(const aaShardId *shard_id, uint16_t deployment_id, const char *data, size_t len, uint64_t hlc);
void aaBacklogAppendEx(const aaShardId *shard_id,
                       uint16_t deployment_id,
                       const char *data,
                       size_t len,
                       uint64_t hlc,
                       const uint16_t *overflow,
                       size_t overflow_len);
aaOriginOffset *aaFindVRepl(const aaShardId *shard_id);
aaOriginOffset *aaFindVReplByDeployment(uint16_t deployment_id);
aaOriginOffset *aaGetOrCreateVRepl(const aaShardId *shard_id, uint16_t deployment_id);
aaKnownPeer *aaFindKnownPeer(const aaShardId *shard_id);
aaKnownPeer *aaGetOrCreateKnownPeer(const aaShardId *shard_id, uint16_t deployment_id, int activate_in_quorum);
void aaDropStreamState(const aaShardId *shard_id);
void aaSetVReplDurable(const aaShardId *shard_id, uint16_t deployment_id, uint64_t durable_offset);
uint64_t aaComputeStableHorizon(void);
uint64_t aaComputeOriginStableHorizon(const aaShardId *shard_id);
uint64_t aaComputeDeploymentStableHorizon(uint16_t deployment_id);
uint64_t aaComputeGlobalCausalFloor(void);
void aaBuildGcHorizon(aaGcHorizon *out);
void aaRecordPeerAck(const aaShardId *shard_id,
                     uint16_t deployment_id,
                     uint64_t acked_hlc,
                     const char *v_repl_str,
                     const char *replid,
                     uint64_t epoch,
                     uint64_t sync_gen);

/* Frame emission & durable hold */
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
sds aaBuildFrameRespV4(const aaFrameHdrV4 *hdr,
                       uint64_t prev_hlc,
                       uint64_t val_hlc,
                       const uint16_t *deployment_overflow,
                       size_t deployment_overflow_len,
                       robj **sub_argv,
                       int sub_argc);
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
void aaWritePeerProto(struct client *c, const char *buf, size_t len);
void aaOnDurableCommit(uint64_t committed_seq, int partial_err);
void aaCheckFencedClients(void);
void aaPeerOnDisconnect(struct client *c);
sds aaFormatVReplString(int durable_only);
sds aaFormatVRepl2String(int durable_only);
void aaParseVReplHeaderField(const char *val, size_t len);
void aaApplyAofLineageHeader(const char *vrepl, size_t vrepl_len, const char *vrepl2, size_t vrepl2_len);
int aaHasRegisteredPNCounter(void);
int aaIsFencedCommandBlocked(struct client *c);
int aaIsInboundTlsAllowed(struct client *c);

/* Deterministic expiration & RDB merge hooks */
void aaHandleExpiredKey(struct serverDb *db, robj *keyobj, const aaKeyMeta *meta, uint64_t ttl_hlc);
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
int aaRdbLoadTombstone(rio *rdb, struct serverDb *db, int rdbflags);
int aaRdbLoadDbEpoch(rio *rdb, struct serverDb *db, int rdbflags, int is_v2);
int aaRdbLoadReplVector(rio *rdb, int rdbflags);

/* Slot migration (SYNCSLOTS) AA helpers */
int aaRewriteSlotExtrasRio(rio *aof, int db_num, int hashslot, size_t *key_count);
int aaDbHasSlotData(struct serverDb *db, int hashslot);

/* Command gating & replication handlers */
void aaRegisterPeerMeta(const aaShardId *shard_id, uint16_t deployment_id);
aaCmdGateAction aaCommandGateCore(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
aaCmdGateAction aaCommandGate(struct client *c, bool is_multi_queue, uint8_t *out_crdt_type_id);
void aaBeforeCommandCall(struct client *c);
void aaAfterCommandCall(struct client *c, long long dirty_delta, int propagate_flags);
void aaPropagateLocalOnly(struct serverDb *db, robj **argv, int argc);
void aaframeCommand(struct client *c);
void psyncAACommand(struct client *c);
void fullsyncAACommand(struct client *c);
void aaCommand(struct client *c);
void aaFetchMissingCommand(struct client *c);

/* Active-Active CRDT Module ABI hooks (implemented in module.c) */
int aaCrdtExecuteCommand(struct client *c, uint8_t crdt_type_id);
int aaCrdtTryGetReply(struct client *c, robj *o, robj *key_obj);
const char *aaCrdtGetTypeName(const robj *o);
uint8_t aaCrdtCheckNonAaModuleRead(struct client *c);
int aaCrdtCronGc(const aaGcHorizon *horizon);
int aaCrdtBuildSlotMigrateFrame(robj *o, int db_num, sds *out_frame);
sds aaCrdtEncodeObjStateForAA(robj *val, uint8_t *out_crdt_type_id);
void aaCrdtPropagateLocalState(struct serverDb *db, robj *key_obj, robj *crdt_val);
int aaCrdtHasPNCounter(void);

/* Unit / test kvstore types */
extern hashtableType aaTombstoneKVStoreType;
extern hashtableType aaTtlMetaKVStoreType;

#endif /* VALKEY_AA_H */
