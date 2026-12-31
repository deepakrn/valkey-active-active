#ifndef VALKEY_AA_LINEAGE_H
#define VALKEY_AA_LINEAGE_H

#include "aa_contract.h"
#include "rio.h"

/* Lineage CSV parser record types (exported for direct unit testing). */
typedef struct tmpShardIdRec {
    aaShardId id;
} tmpShardIdRec;

typedef struct tmpRetiredStreamRec {
    aaShardId id;
    uint16_t deployment_id;
    uint64_t retired_hlc;
} tmpRetiredStreamRec;

typedef struct tmpRetiredWriterRec {
    uint16_t deployment_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t retired_hlc;
    uint8_t self_owned;
} tmpRetiredWriterRec;

int aaIsValidHex40(const char *s, size_t len);
int aaParseLowerHexU64Fixed16(const char *s, size_t len, uint64_t *out);
void aaCopyReplId40(char out[AA_REPLID_SIZE], const char *in);
int aaParsePeerShardIdCsv(const char *s, size_t len, tmpShardIdRec **out_ids, size_t *out_cnt);
int aaParseRetiredStreamsCsv(const char *s, size_t len, tmpRetiredStreamRec **out_arr, size_t *out_cnt);
int aaParseRetiredWritersCsv(const char *s, size_t len, tmpRetiredWriterRec **out_arr, size_t *out_cnt);

/* Data directory check shared by startup and lineage reconciliation. */
int aaCheckNonEmptyDataDir(void);

/* Atomic aa-lineage.conf v3 persistence (write-tmp -> fsync -> rename -> dirfsync). */
int aaLineageConfSaveAtomic(void);
int aaLineageConfLoadAndReconcile(int data_dir_nonempty);
int aaVerifyLoadedRdbIdentity(const char *context);
void aaClearLoadedRdbIdentity(void);
int aaStashLoadedIdentity(uint16_t deployment_id, const aaShardId *shard_id, uint8_t epoch_mode);
int aaLineageSetPeerForceFullsync(const aaShardId *shard_id, uint16_t deployment_id, int force);
int aaOnLocalPromotionPersist(uint64_t base_epoch,
                              const char *prev_replid,
                              uint64_t cutover_off,
                              const char *new_replid);
int aaOnNonSyncReloadLineageRotate(const char *reason);

/* RDB opcode 236 preamble (written BEFORE any DBs load; explicit LE encoding). */
int aaRdbSaveOriginLineage(rio *rdb, const uint8_t *slot_filter_bmp);
int aaRdbLoadOriginLineageEx(rio *rdb, int rdbflags, int *out_has_filter, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
int aaRdbLoadOriginLineage(rio *rdb, int rdbflags);
/* Deferred standby shard_id adoption (committed strictly after RDB EOF/CRC). */
int aaRdbHasPendingStandbyAdopt(void);
int aaRdbCommitPendingStandbyAdopt(void);
void aaRdbDiscardPendingStandbyAdopt(void);
/* Deferred standalone global_hlc_flush commit (strictly after RDB EOF/CRC). */
void aaRdbCommitPendingGlobalFlush(void);
void aaRdbDiscardPendingGlobalFlush(void);

/* RLE slot bitmap helpers (16384 slots; canonical grammar). */
sds aaSlotBitmapEncodeRle(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapDecodeRle(const char *rle, size_t len, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
void aaSlotBitmapGetSelf(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
void aaSlotBitmapGetSelfWithMigrations(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapCoversSelf(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapTest(const uint8_t bmp[AA_SLOT_BITMAP_BYTES], int slot);

#endif /* VALKEY_AA_LINEAGE_H */
