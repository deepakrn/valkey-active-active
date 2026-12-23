#ifndef VALKEY_AA_H
#define VALKEY_AA_H

#include "aa_contract.h"
#include "hlc.h"

struct serverObject;
typedef struct serverObject robj;

/* Server lifecycle and startup validation */
void aaInitServer(void);
void aaCheckStartupConfig(void);

/* Key metadata and HLC wrappers */
aaKeyMeta *aaGetKeyMeta(const robj *o);
void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags);
uint64_t aaNextLocalHlc(int *out_stalled);
int aaAdvanceLocalHlcPast(uint64_t max_hlc);
int aaHlcBorrowExhausted(void);

#endif /* VALKEY_AA_H */
