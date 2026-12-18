#ifndef CRDT_PNCOUNTER_H
#define CRDT_PNCOUNTER_H

#include "crdt_common.h"

#if defined(__GNUC__) || defined(__clang__)
__extension__ typedef __int128 crdt_i128;
__extension__ typedef unsigned __int128 crdt_u128;
#else
typedef __int128 crdt_i128;
typedef unsigned __int128 crdt_u128;
#endif

#define PN_FP_SCALE 1000000000000000000ULL /* 10^18 fixed-point scale */

typedef struct aaPNWriterKey {
    uint16_t origin_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
} aaPNWriterKey; /* 24 B in-memory; 18 B packed LE on wire/disk */

typedef struct aaPNSlot {
    uint16_t origin_id;
    uint64_t writer_epoch;
    uint64_t replid_tag;
    uint64_t p_hlc;
    uint64_t n_hlc;
    crdt_u128 p_val; /* raw int when !is_float; scaled by 10^18 when is_float */
    crdt_u128 n_val;
} aaPNSlot;

typedef struct aaPNCounter {
    uint64_t reset_hlc;
    uint16_t reset_origin;
    uint8_t is_float;
    uint8_t has_base;
    uint64_t base_hlc;
    uint16_t base_origin;
    crdt_i128 base_val; /* raw int when !is_float; scaled by 10^18 when is_float */
    aaPNSlot *slots;
    uint16_t num_slots;
    uint16_t cap_slots;
} aaPNCounter;

aaPNCounter *pnCounterCreate(void);
aaPNCounter *pnCounterClone(const aaPNCounter *src);
void pnCounterFree(aaPNCounter *c);
size_t pnCounterMemUsage(const aaPNCounter *c);

/* Parse existing OBJ_STRING into PN-Counter base; returns 1 on success, 0 on syntax/range err. */
int pnCounterInitFromString(aaPNCounter *c,
                            const char *s,
                            size_t len,
                            uint64_t base_hlc,
                            uint16_t base_orig,
                            int as_float);

/* Parse decimal integer or float string into scaled/unscaled 128-bit integer. */
int pnParseInt64(const char *s, size_t len, int64_t *out);
int pnParseFixed128(const char *s, size_t len, crdt_i128 *out_scaled);

/* Format current counter value into buf (must hold >= 128 bytes). Returns formatted length. */
size_t pnCounterFormatValue(const aaPNCounter *c, char *buf, size_t buf_sz);

/* Apply local integer increment (delta can be negative). Returns 1 on success (delta_buf populated),
 * 0 on overflow/not-an-int error (err_msg set). */
int pnCounterApplyInt(aaPNCounter *c,
                      int64_t delta,
                      uint64_t hlc,
                      uint16_t origin_id,
                      uint64_t writer_epoch,
                      uint64_t replid_tag,
                      crdtBuf *out_delta,
                      const char **err_msg);

/* Apply local float increment (string token). Returns 1 on success, 0 on parse/overflow error. */
int pnCounterApplyFloatStr(aaPNCounter *c,
                           const char *incr_str,
                           size_t incr_len,
                           uint64_t hlc,
                           uint16_t origin_id,
                           uint64_t writer_epoch,
                           uint64_t replid_tag,
                           crdtBuf *out_delta,
                           const char **err_msg);

/* Encode/decode full state (for OP_CRDT_STATE and RDB save/load). Always writes v2; decodes v1 & v2. */
int pnCounterEncodeState(const aaPNCounter *c, crdtBuf *out);
aaPNCounter *pnCounterDecodeState(const char *buf, size_t len);

/* Merge incoming OP_CRDT_DELTA or OP_CRDT_STATE; returns 1 if state changed, 0 if no-op/stale, -1 on corrupt. */
int pnCounterMergeDelta(aaPNCounter *c,
                        const char *delta,
                        size_t delta_len,
                        uint64_t remote_hlc,
                        uint16_t remote_origin,
                        uint64_t writer_epoch,
                        uint64_t replid_tag);
int pnCounterMergeState(aaPNCounter *c,
                        const char *state,
                        size_t state_len,
                        uint64_t remote_hlc,
                        uint16_t remote_origin);
int pnCounterMergeObject(aaPNCounter *dst, const aaPNCounter *src);

/* Causal reset epoch (DEL@200 vs INCR@250 / SET@105 vs INCR@110). Returns 1 if anything changed. */
int pnCounterOnReset(aaPNCounter *c, uint64_t reset_hlc, uint16_t reset_origin);

/* Returns 1 if counter has zero surviving slots/base (still logically "0" if existing key). */
int pnCounterIsEmptyAfterReset(const aaPNCounter *c);

#endif /* CRDT_PNCOUNTER_H */
