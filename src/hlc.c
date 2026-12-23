#include "hlc.h"
#include <stddef.h>

#ifndef C_OK
#define C_OK 0
#define C_ERR -1
#endif

void hlcInit(hlcClock *clk, int64_t now_ms) {
    uint64_t ms = (now_ms > 0) ? (uint64_t)now_ms : 0ULL;
    clk->last_hlc = AA_HLC_PACK(ms, 0);
    clk->local_borrowed_ms = 0;
    clk->local_ticks_total = 0;
    clk->borrow_stalls_total = 0;
    clk->skew_rejections_total = 0;
}

uint64_t hlcTickLocal(hlcClock *clk, int64_t now_ms, int64_t max_borrow_ms, int *out_stalled) {
    uint64_t prev_ms = AA_HLC_MS(clk->last_hlc);
    uint16_t prev_log = AA_HLC_LOGICAL(clk->last_hlc);
    uint64_t now_u = (now_ms > 0) ? (uint64_t)now_ms : 0ULL;
    uint64_t next_ms;
    uint32_t next_log;

    if (out_stalled) *out_stalled = 0;

    if (now_u > prev_ms) {
        next_ms = now_u;
        next_log = 0;
        clk->local_borrowed_ms = 0;
    } else {
        next_ms = prev_ms;
        next_log = (uint32_t)prev_log + 1U;
        if (next_log > AA_HLC_LOGICAL_MASK) {
            if (max_borrow_ms >= 0 && clk->local_borrowed_ms >= max_borrow_ms) {
                if (out_stalled) *out_stalled = 1;
                clk->borrow_stalls_total++;
                return clk->last_hlc;
            }
            next_ms++;
            next_log = 0;
            clk->local_borrowed_ms++;
        }
    }

    clk->last_hlc = AA_HLC_PACK(next_ms, next_log);
    clk->local_ticks_total++;
    return clk->last_hlc;
}

int hlcReceive(hlcClock *clk, uint64_t remote_hlc, int64_t now_ms, int64_t max_skew_ms, uint64_t *out_hlc) {
    uint64_t remote_ms = AA_HLC_MS(remote_hlc);
    uint16_t remote_log = AA_HLC_LOGICAL(remote_hlc);
    uint64_t now_u = (now_ms > 0) ? (uint64_t)now_ms : 0ULL;

    if (max_skew_ms >= 0 && remote_ms > now_u && (remote_ms - now_u) > (uint64_t)max_skew_ms) {
        clk->skew_rejections_total++;
        return C_ERR;
    }

    uint64_t l_local = AA_HLC_MS(clk->last_hlc);
    uint16_t c_local = AA_HLC_LOGICAL(clk->last_hlc);

    uint64_t l_new = l_local;
    if (remote_ms > l_new) l_new = remote_ms;
    if (now_u > l_new) l_new = now_u;

    uint32_t c_new = 0;
    int reset_borrow = 0;
    if (l_new == l_local && l_new == remote_ms) {
        c_new = (uint32_t)(c_local > remote_log ? c_local : remote_log) + 1U;
    } else if (l_new == l_local) {
        c_new = (uint32_t)c_local + 1U;
    } else if (l_new == remote_ms) {
        c_new = (uint32_t)remote_log + 1U;
    } else {
        c_new = 0;
        reset_borrow = 1;
    }

    if (c_new > AA_HLC_LOGICAL_MASK) {
        l_new++;
        c_new = 0;
    }

    /* Re-check skew bound after logical carry without mutating clock state. */
    if (max_skew_ms >= 0 && l_new > now_u && (l_new - now_u) > (uint64_t)max_skew_ms) {
        clk->skew_rejections_total++;
        return C_ERR;
    }

    if (reset_borrow) clk->local_borrowed_ms = 0;
    clk->last_hlc = AA_HLC_PACK(l_new, c_new);
    if (out_hlc) *out_hlc = clk->last_hlc;
    return C_OK;
}
