#ifndef VALKEY_AA_LINEAGE_H
#define VALKEY_AA_LINEAGE_H

#include "aa_contract.h"
#include "rio.h"

/* Atomic aa-lineage.conf persistence (write-tmp -> fsync -> rename -> dirfsync). */
int aaLineageConfSaveAtomic(void);
int aaLineageConfLoadAndReconcile(int data_dir_nonempty);
int aaLineageSetPeerForceFullsync(const uint8_t shard_uuid[AA_UUID_BYTES], uint16_t region_id, int force);
int aaOnLocalPromotionPersist(uint64_t base_epoch,
                              const char *prev_replid,
                              uint64_t cutover_off,
                              const char *new_replid);
int aaOnNonSyncReloadLineageRotate(const char *reason);

/* RDB opcode 236 preamble (written BEFORE any DBs load; explicit LE encoding). */
int aaRdbSaveOriginLineage(rio *rdb, const uint8_t *slot_filter_bmp);
int aaRdbLoadOriginLineage(rio *rdb, int rdbflags);
/* Deferred standby shard_uuid adoption (committed strictly after RDB EOF/CRC). */
int aaRdbHasPendingStandbyAdopt(void);
int aaRdbCommitPendingStandbyAdopt(void);
void aaRdbDiscardPendingStandbyAdopt(void);

/* RLE slot bitmap helpers (16384 slots; canonical grammar). */
sds aaSlotBitmapEncodeRle(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapDecodeRle(const char *rle, size_t len, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
void aaSlotBitmapGetSelf(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapTest(const uint8_t bmp[AA_SLOT_BITMAP_BYTES], int slot);

#endif
