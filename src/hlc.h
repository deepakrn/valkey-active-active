#ifndef VALKEY_HLC_H
#define VALKEY_HLC_H

#include <stdint.h>
#include "aa_contract.h"

/* Hybrid Logical Clock (HLC-64): 48-bit physical ms + 16-bit logical counter.
 * local_borrowed_ms is decoupled from remote skew advances. */
typedef struct hlcClock {
    uint64_t last_hlc;
    int64_t local_borrowed_ms;
    uint64_t local_ticks_total;
    uint64_t borrow_stalls_total;
    uint64_t skew_rejections_total;
} hlcClock;

void hlcInit(hlcClock *clk, int64_t now_ms);
int hlcCanReserveLocal(const hlcClock *clk, int64_t now_ms, int64_t max_borrow_ms, uint64_t count);
uint64_t hlcTickLocal(hlcClock *clk, int64_t now_ms, int64_t max_borrow_ms, int *out_stalled);
int hlcReceive(hlcClock *clk, uint64_t remote_hlc, int64_t now_ms, int64_t max_skew_ms, uint64_t *out_hlc);

#endif /* VALKEY_HLC_H */
