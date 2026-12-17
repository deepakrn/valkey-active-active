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

/* Embedded-key tombstone in db->tombstones (12 B header + inline sds key) */
typedef struct aaTombstone {
    uint64_t delete_hlc;
    uint16_t origin_id;
    uint8_t flags;
    uint8_t key_hdr_size;
    char key_data[];
} aaTombstone;

/* Sparse standalone-TTL metadata in db->ttl_meta (12 B header + inline sds key) */
typedef struct aaTtlMeta {
    uint64_t ttl_hlc;
    uint16_t origin_id;
    uint8_t persisted;
    uint8_t key_hdr_size;
    char key_data[];
} aaTtlMeta;

/* Per-origin ring buffer storing serialized AAFRAME commands */
typedef struct aaOriginBacklog {
    uint16_t origin_id;
    char *buf;
    size_t cap;
    uint64_t start_offset;
    uint64_t end_offset;
    uint64_t latest_hlc;
    uint64_t *bounds;
    size_t bound_head;
    size_t bound_count;
    size_t bound_cap;
} aaOriginBacklog;

/* Contiguous-prefix replication vector entry per known origin */
typedef struct aaOriginOffset {
    uint16_t origin_id;
    uint64_t offset;         /* Contiguous applied/received offset */
    uint64_t durable_offset; /* V_repl^fsync: confirmed fsynced offset */
    uint64_t last_applied_hlc;
    uint64_t *seen_hlcs; /* Open-addressed hash set of applied HLCs (0 = empty) */
    size_t seen_cap;
    size_t seen_count;
} aaOriginOffset;

/* Known active/fenced peer state for H_stable^Q tombstone GC and tau_eject */
typedef struct aaKnownPeer {
    uint16_t origin_id;
    uint8_t hop_slot;
    uint64_t last_acked_hlc;
    long long last_ack_mstime;
    int active_in_quorum;
    int reintegration_fenced;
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
    AA_PEER_STATE_ONLINE
} aaPeerConnState;

typedef struct aaPeerLink {
    sds host;
    int port;
    uint16_t peer_origin_id;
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
    long long last_ack_sent;
    uint64_t *stream_origins;
    uint64_t *stream_start_offsets;
    size_t stream_origin_count;
} aaPeerLink;

/* Global hooks table (defined in aa.c; CRDT modules bind callbacks here) */
extern valkey_aa_hooks aa_hooks;

/* Server/DB lifecycle */
void aaInitServer(void);
void aaInitDb(struct serverDb *db);
void aaFreeDb(struct serverDb *db);
void aaResetDbState(struct serverDb *db, int clear_kvstores, int async);
void aaCron(void);

/* Key metadata & HLC helpers */
aaKeyMeta *aaGetKeyMeta(const robj *o);
void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t origin_id, uint16_t flags);
uint64_t aaNextLocalHlc(int *out_stalled);
uint64_t aaMaxFlushHlcForKey(struct serverDb *db, sds key);
uint64_t aaGetSlotFlushHlc(struct serverDb *db, int slot);
void aaSetSlotFlushHlc(struct serverDb *db, int slot, uint64_t hlc);

/* Tombstone & TTL-meta APIs */
void aaTombstoneRecord(struct serverDb *db, const char *key, size_t key_len, uint64_t delete_hlc, uint16_t origin_id, uint8_t flags);
int aaTombstoneFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_hlc, uint16_t *out_origin_id, uint8_t *out_flags);
void aaTombstoneRemove(struct serverDb *db, const char *key, size_t key_len);

void aaTtlMetaSet(struct serverDb *db, const char *key, size_t key_len, uint64_t ttl_hlc, uint16_t origin_id, uint8_t persisted);
int aaTtlMetaFind(struct serverDb *db, const char *key, size_t key_len, uint64_t *out_ttl_hlc, uint16_t *out_origin_id, uint8_t *out_persisted);
void aaTtlMetaDelete(struct serverDb *db, const char *key, size_t key_len);

/* Backlogs, replication vectors, and peer mesh */
aaOriginBacklog *aaFindOriginBacklog(uint16_t origin_id);
aaOriginBacklog *aaGetOrCreateOriginBacklog(uint16_t origin_id);
void aaBacklogAppend(uint16_t origin_id, const char *data, size_t len, uint64_t hlc);
aaOriginOffset *aaGetOrCreateVRepl(uint16_t origin_id);
aaOriginOffset *aaFindVRepl(uint16_t origin_id);
void aaAdvanceVRepl(uint16_t origin_id, uint64_t delta_bytes, uint64_t hlc);
void aaSetVReplDurable(uint16_t origin_id, uint64_t durable_offset);
uint64_t aaComputeStableHorizon(void);
void aaRecordPeerAck(uint16_t origin_id, uint8_t hop_slot, uint64_t acked_hlc, const char *v_repl_str);

/* Frame emission & durable hold */
sds aaBuildFrameResp(uint8_t op_type,
                     uint16_t dbid,
                     uint16_t flags,
                     uint64_t hlc,
                     uint16_t origin_id,
                     uint64_t seen_mask,
                     uint64_t prev_hlc,
                     uint64_t val_hlc,
                     robj **sub_argv,
                     int sub_argc);
int aaEmitFrame(uint8_t op_type,
                uint16_t dbid,
                uint16_t flags,
                uint64_t hlc,
                uint16_t origin_id,
                uint64_t seen_mask,
                uint64_t prev_hlc,
                uint64_t val_hlc,
                robj **sub_argv,
                int sub_argc);
void aaWritePeerProto(struct client *c, const char *buf, size_t len);
void aaOnDurableCommit(void);
void aaCheckFencedClients(void);
void aaPeerOnDisconnect(struct client *c);
sds aaFormatVReplString(int durable_only);
void aaParseVReplHeaderField(const char *val, size_t len);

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
int aaRdbSaveDbExtras(rio *rdb, struct serverDb *db, int rdbver);
int aaRdbSaveReplVector(rio *rdb);
int aaRdbLoadTombstone(rio *rdb, struct serverDb *db, int rdbflags);
int aaRdbLoadDbEpoch(rio *rdb, struct serverDb *db, int rdbflags);
int aaRdbLoadReplVector(rio *rdb);

/* Slot migration (SYNCSLOTS) AA helpers */
int aaRewriteSlotExtrasRio(rio *aof, int db_num, int hashslot, size_t *key_count);
int aaDbHasSlotData(struct serverDb *db, int hashslot);

/* Command gating & replication handlers */
void aaRegisterPeerMeta(uint16_t origin_id, uint8_t hop_slot);
sds aaBuildFrameResp(uint8_t op_type,
                     uint16_t dbid,
                     uint16_t flags,
                     uint64_t hlc,
                     uint16_t origin_id,
                     uint64_t seen_mask,
                     uint64_t prev_hlc,
                     uint64_t val_hlc,
                     robj **sub_argv,
                     int sub_argc);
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
void aaCrdtCronGc(uint64_t horizon);
int aaCrdtBuildSlotMigrateFrame(robj *o, int db_num, sds *out_frame);
void aaCrdtPropagateLocalState(struct serverDb *db, robj *key_obj, robj *crdt_val);

/* Unit / test kvstore types */
extern hashtableType aaTombstoneKVStoreType;
extern hashtableType aaTtlMetaKVStoreType;

#endif /* VALKEY_AA_H */
