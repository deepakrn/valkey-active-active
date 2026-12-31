/* Standalone unit test for HLC-64 clock (src/hlc.c).
 *
 * Run from repository root (no external test framework required):
 *   cc -std=gnu11 -Wall -Wextra -Wstrict-prototypes -Werror \
 *     -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 \
 *     -Isrc tests/aa/unit/test_hlc.c src/hlc.c -o /tmp/test_hlc
 *   ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 /tmp/test_hlc
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "hlc.h"

#ifndef C_OK
#define C_OK 0
#define C_ERR -1
#endif

static void test_pack_unpack_and_init(void) {
    uint64_t h = AA_HLC_PACK(0x123456789ABCULL, 0xBEEFU);
    assert(AA_HLC_MS(h) == 0x123456789ABCULL);
    assert(AA_HLC_LOGICAL(h) == 0xBEEFU);

    uint64_t masked = AA_HLC_PACK(100ULL, 0x10042U);
    assert(AA_HLC_MS(masked) == 100ULL);
    assert(AA_HLC_LOGICAL(masked) == 0x0042U);

    hlcClock clk;
    hlcInit(&clk, 1000);
    assert(AA_HLC_MS(clk.last_hlc) == 1000ULL);
    assert(AA_HLC_LOGICAL(clk.last_hlc) == 0U);
    assert(clk.local_borrowed_ms == 0);
    assert(clk.local_ticks_total == 0);
    assert(clk.borrow_stalls_total == 0);
    assert(clk.skew_rejections_total == 0);

    hlcInit(&clk, 0);
    assert(clk.last_hlc == 0ULL);

    hlcInit(&clk, -42);
    assert(clk.last_hlc == 0ULL);
}

static void test_monotonic_tick_and_backward_wall_clock(void) {
    hlcClock clk;
    int stalled = -1;
    hlcInit(&clk, 5000);

    uint64_t t1 = hlcTickLocal(&clk, 5000, AA_MAX_BORROW_MS_DEFAULT, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t1) == 5000ULL && AA_HLC_LOGICAL(t1) == 1U);

    /* Backward wall clock jump keeps advancing monotonically. */
    uint64_t t2 = hlcTickLocal(&clk, 4000, AA_MAX_BORROW_MS_DEFAULT, &stalled);
    assert(stalled == 0);
    assert(t2 > t1);
    assert(AA_HLC_MS(t2) == 5000ULL && AA_HLC_LOGICAL(t2) == 2U);

    /* Negative wall clock clamps to 0 and still advances monotonically. */
    uint64_t t3 = hlcTickLocal(&clk, -10, AA_MAX_BORROW_MS_DEFAULT, NULL);
    assert(t3 > t2);
    assert(AA_HLC_MS(t3) == 5000ULL && AA_HLC_LOGICAL(t3) == 3U);

    /* Wall clock catching up resets logical counter and borrowed ms. */
    uint64_t t4 = hlcTickLocal(&clk, 5001, AA_MAX_BORROW_MS_DEFAULT, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t4) == 5001ULL && AA_HLC_LOGICAL(t4) == 0U);
    assert(clk.local_borrowed_ms == 0);
    assert(clk.local_ticks_total == 4);
}

static void test_borrow_cap_stall_and_recovery(void) {
    hlcClock clk;
    int stalled = 0;
    hlcInit(&clk, 1000);

    /* Force logical counter to max (0xFFFF) with max_borrow_ms = 2. */
    clk.last_hlc = AA_HLC_PACK(1000ULL, AA_HLC_LOGICAL_MASK);

    uint64_t t1 = hlcTickLocal(&clk, 1000, 2, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t1) == 1001ULL && AA_HLC_LOGICAL(t1) == 0U);
    assert(clk.local_borrowed_ms == 1);

    clk.last_hlc = AA_HLC_PACK(1001ULL, AA_HLC_LOGICAL_MASK);
    uint64_t t2 = hlcTickLocal(&clk, 1000, 2, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t2) == 1002ULL && AA_HLC_LOGICAL(t2) == 0U);
    assert(clk.local_borrowed_ms == 2);

    /* Next rollover hits borrow cap and stalls without advancing last_hlc. */
    clk.last_hlc = AA_HLC_PACK(1002ULL, AA_HLC_LOGICAL_MASK);
    uint64_t before_stall = clk.last_hlc;
    uint64_t ticks_before = clk.local_ticks_total;
    uint64_t t3 = hlcTickLocal(&clk, 1000, 2, &stalled);
    assert(stalled == 1);
    assert(t3 == before_stall);
    assert(clk.last_hlc == before_stall);
    assert(clk.local_borrowed_ms == 2);
    assert(clk.borrow_stalls_total == 1);
    assert(clk.local_ticks_total == ticks_before);

    /* max_borrow_ms < 0 disables the borrow cap. */
    uint64_t t4 = hlcTickLocal(&clk, 1000, -1, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t4) == 1003ULL && AA_HLC_LOGICAL(t4) == 0U);
    assert(clk.local_borrowed_ms == 3);

    /* max_borrow_ms == 0 stalls on first rollover. */
    hlcInit(&clk, 2000);
    clk.last_hlc = AA_HLC_PACK(2000ULL, AA_HLC_LOGICAL_MASK);
    uint64_t t5 = hlcTickLocal(&clk, 2000, 0, &stalled);
    assert(stalled == 1);
    assert(t5 == AA_HLC_PACK(2000ULL, AA_HLC_LOGICAL_MASK));
    assert(clk.local_borrowed_ms == 0);

    /* Wall clock advancing past last_hlc recovers and resets local_borrowed_ms. */
    clk.local_borrowed_ms = 2;
    uint64_t t6 = hlcTickLocal(&clk, 2005, 0, &stalled);
    assert(stalled == 0);
    assert(AA_HLC_MS(t6) == 2005ULL && AA_HLC_LOGICAL(t6) == 0U);
    assert(clk.local_borrowed_ms == 0);
}

static void test_receive_merge_and_borrow_decoupling(void) {
    hlcClock clk;
    uint64_t out = 0;
    hlcInit(&clk, 1000);
    clk.local_borrowed_ms = 3;

    /* Remote ms > local ms and > now, within skew: advances last_hlc, keeps local_borrowed_ms. */
    uint64_t r1 = AA_HLC_PACK(1500ULL, 7U);
    assert(hlcReceive(&clk, r1, 1000, 5000, &out) == C_OK);
    assert(out == AA_HLC_PACK(1500ULL, 8U));
    assert(clk.last_hlc == out);
    assert(clk.local_borrowed_ms == 3);

    /* Equal ms chooses max(local_log, remote_log) + 1. */
    assert(hlcReceive(&clk, AA_HLC_PACK(1500ULL, 20U), 1000, 5000, &out) == C_OK);
    assert(out == AA_HLC_PACK(1500ULL, 21U));
    assert(hlcReceive(&clk, AA_HLC_PACK(1500ULL, 5U), 1000, 5000, &out) == C_OK);
    assert(out == AA_HLC_PACK(1500ULL, 22U));

    /* Local ms > remote ms increments local logical. */
    assert(hlcReceive(&clk, AA_HLC_PACK(1200ULL, 99U), 1000, 5000, NULL) == C_OK);
    assert(clk.last_hlc == AA_HLC_PACK(1500ULL, 23U));

    /* Exact skew boundary (remote_ms - now_ms == max_skew_ms) succeeds. */
    assert(hlcReceive(&clk, AA_HLC_PACK(6000ULL, 4U), 1000, 5000, &out) == C_OK);
    assert(out == AA_HLC_PACK(6000ULL, 5U));
    assert(clk.local_borrowed_ms == 3);

    /* Wall clock strictly ahead of both resets logical and local_borrowed_ms. */
    assert(hlcReceive(&clk, AA_HLC_PACK(5900ULL, 99U), 7000, 5000, &out) == C_OK);
    assert(out == AA_HLC_PACK(7000ULL, 0U));
    assert(clk.local_borrowed_ms == 0);
}

static void test_receive_skew_rejection_no_mutation(void) {
    hlcClock clk;
    uint64_t out = 0xDEADBEEFDEADBEEFULL;
    hlcInit(&clk, 1000);
    clk.last_hlc = AA_HLC_PACK(1050ULL, 12U);
    clk.local_borrowed_ms = 4;

    /* Direct skew rejection leaves last_hlc, local_borrowed_ms, and out untouched. */
    uint64_t too_far = AA_HLC_PACK(6001ULL, 0U);
    assert(hlcReceive(&clk, too_far, 1000, 5000, &out) == C_ERR);
    assert(clk.last_hlc == AA_HLC_PACK(1050ULL, 12U));
    assert(clk.local_borrowed_ms == 4);
    assert(clk.skew_rejections_total == 1);
    assert(out == 0xDEADBEEFDEADBEEFULL);

    /* Logical carry pushes remote_ms == now + max_skew_ms to now + max_skew_ms + 1. */
    uint64_t carry_remote = AA_HLC_PACK(6000ULL, AA_HLC_LOGICAL_MASK);
    assert(hlcReceive(&clk, carry_remote, 1000, 5000, &out) == C_ERR);
    assert(clk.last_hlc == AA_HLC_PACK(1050ULL, 12U));
    assert(clk.local_borrowed_ms == 4);
    assert(clk.skew_rejections_total == 2);
    assert(out == 0xDEADBEEFDEADBEEFULL);

    /* Same logical-carry rejection driven by local logical at max. */
    clk.last_hlc = AA_HLC_PACK(6000ULL, AA_HLC_LOGICAL_MASK);
    assert(hlcReceive(&clk, AA_HLC_PACK(5999ULL, 1U), 1000, 5000, &out) == C_ERR);
    assert(clk.last_hlc == AA_HLC_PACK(6000ULL, AA_HLC_LOGICAL_MASK));
    assert(clk.local_borrowed_ms == 4);
    assert(clk.skew_rejections_total == 3);
    assert(out == 0xDEADBEEFDEADBEEFULL);

    /* Negative now_ms clamps to 0 for skew check. */
    hlcInit(&clk, 0);
    assert(hlcReceive(&clk, AA_HLC_PACK(5001ULL, 0U), -50, 5000, &out) == C_ERR);
    assert(clk.last_hlc == 0ULL);
    assert(clk.skew_rejections_total == 1);

    /* max_skew_ms < 0 disables skew cap. */
    assert(hlcReceive(&clk, AA_HLC_PACK(999999ULL, 1U), 1000, -1, &out) == C_OK);
    assert(out == AA_HLC_PACK(999999ULL, 2U));
}

int main(void) {
    test_pack_unpack_and_init();
    test_monotonic_tick_and_backward_wall_clock();
    test_borrow_cap_stall_and_recovery();
    test_receive_merge_and_borrow_decoupling();
    test_receive_skew_rejection_no_mutation();
    printf("PASS test_hlc (5/5 test groups)\n");
    return 0;
}
