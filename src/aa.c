#include "server.h"
#include <stdlib.h>

/* ---------- Lifecycle & Startup Validation ---------- */

void aaInitServer(void) {
    hlcInit(&server.aa_clock, mstime());
    if (server.aa_enabled) {
        /* Slot 0 MUST register before Slot 1 (BgIteration) so aaKeyMeta stays at offset 0. */
        objectRegisterMetadataSlot(AA_META_SLOT_KEY, sizeof(aaKeyMeta));
    }
}

void aaCheckStartupConfig(void) {
    if (!server.aa_enabled) return;
    if (server.maxmemory_policy != MAXMEMORY_NO_EVICTION) {
        serverLog(LL_WARNING,
                  "AA: Active-Active requires maxmemory-policy noeviction; aborting");
        exit(1);
    }
    if (server.aa_deployment_id_conflict) {
        serverLog(LL_WARNING, "AA: Conflicting aa-deployment-id values; aborting");
        exit(1);
    }
    if (server.aa_deployment_id <= 0 || server.aa_deployment_id > 65534) {
        serverLog(LL_WARNING, "AA: Invalid aa-deployment-id=%d (must be 1..65534); aborting", server.aa_deployment_id);
        exit(1);
    }
}

/* ---------- Key Metadata & HLC ---------- */

aaKeyMeta *aaGetKeyMeta(const robj *o) {
    if (!server.aa_enabled || o == NULL) return NULL;
    return (aaKeyMeta *)objectGetMetadataSlot(o, AA_META_SLOT_KEY);
}

void aaStampKeyMeta(robj *o, uint64_t hlc, uint16_t deployment_id, uint16_t flags) {
    aaKeyMeta *km = aaGetKeyMeta(o);
    if (!km) return;
    km->hlc = hlc;
    km->deployment_id = deployment_id;
    km->flags = flags;
}

uint64_t aaNextLocalHlc(int *out_stalled) {
    int stalled = 0;
    uint64_t hlc = hlcTickLocal(&server.aa_clock, mstime(), server.aa_max_hlc_borrow_ms, &stalled);
    if (out_stalled) *out_stalled = stalled;
    return hlc;
}

int aaAdvanceLocalHlcPast(uint64_t max_hlc) {
    if (max_hlc == UINT64_MAX) return C_ERR;
    mstime_t now = mstime();
    if (max_hlc > 0) {
        if (hlcReceive(&server.aa_clock, max_hlc, now, server.aa_max_clock_skew_ms, NULL) != C_OK) {
            return C_ERR;
        }
    }
    int stalled = 0;
    uint64_t next = hlcTickLocal(&server.aa_clock, now, server.aa_max_hlc_borrow_ms, &stalled);
    if (stalled || next <= max_hlc) return C_ERR;
    return C_OK;
}

int aaHlcBorrowExhausted(void) {
    if (server.aa_max_hlc_borrow_ms < 0) return 0;
    uint64_t now_u = (mstime() > 0) ? (uint64_t)mstime() : 0ULL;
    uint64_t prev_ms = AA_HLC_MS(server.aa_clock.last_hlc);
    uint16_t prev_log = AA_HLC_LOGICAL(server.aa_clock.last_hlc);
    return (now_u <= prev_ms && prev_log >= AA_HLC_LOGICAL_MASK &&
            server.aa_clock.local_borrowed_ms >= server.aa_max_hlc_borrow_ms);
}
