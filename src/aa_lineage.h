#ifndef VALKEY_AA_LINEAGE_H
#define VALKEY_AA_LINEAGE_H

#include "aa_contract.h"

/* RLE slot bitmap helpers (16384 slots; canonical grammar). */
sds aaSlotBitmapEncodeRle(const uint8_t bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapDecodeRle(const char *rle, size_t len, uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
void aaSlotBitmapGetSelf(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
void aaSlotBitmapGetSelfWithMigrations(uint8_t out_bmp[AA_SLOT_BITMAP_BYTES]);
int aaSlotBitmapTest(const uint8_t bmp[AA_SLOT_BITMAP_BYTES], int slot);

#endif /* VALKEY_AA_LINEAGE_H */
