#ifndef VALKEY_AA_H
#define VALKEY_AA_H

#include "aa_contract.h"
#include "hlc.h"

struct serverObject;
typedef struct serverObject robj;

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

/* Key metadata and HLC wrappers */
aaKeyMeta *aaGetKeyMeta(const robj *o);
void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags);
uint64_t aaNextLocalHlc(int *out_stalled);
int aaAdvanceLocalHlcPast(uint64_t max_hlc);
int aaHlcBorrowExhausted(void);

#endif /* VALKEY_AA_H */
