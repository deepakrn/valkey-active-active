#include "server.h"
#include <stdlib.h>

/* ---------- UUIDv4 & Unified Shard ID Helpers ---------- */

AA_STATIC_ASSERT(AA_REPLID_SIZE == CONFIG_RUN_ID_SIZE, "AA_REPLID_SIZE must match CONFIG_RUN_ID_SIZE");

static int aaHexNibbleLower(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    return -1;
}

void aaUuidGenerateV4(uint8_t out[AA_UUID_BYTES]) {
    getRandomBytes(out, AA_UUID_BYTES);
    out[6] = (uint8_t)((out[6] & 0x0FU) | 0x40U);
    out[8] = (uint8_t)((out[8] & 0x3FU) | 0x80U);
}

void aaUuidToStr(const uint8_t uuid[AA_UUID_BYTES], char out[AA_UUID_STR_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    static const uint8_t zero[AA_UUID_BYTES] = {0};
    const uint8_t *src = uuid ? uuid : zero;
    size_t pos = 0;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[pos++] = '-';
        out[pos++] = hex[(src[i] >> 4) & 0x0FU];
        out[pos++] = hex[src[i] & 0x0FU];
    }
    out[pos] = '\0';
}

int aaUuidFromStr(const char *s, size_t len, uint8_t out[AA_UUID_BYTES]) {
    if (!s || len != AA_UUID_STR_LEN) return C_ERR;
    uint8_t tmp[AA_UUID_BYTES];
    size_t bi = 0;
    for (size_t i = 0; i < AA_UUID_STR_LEN; ) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return C_ERR;
            i++;
            continue;
        }
        int hi = aaHexNibbleLower(s[i]);
        int lo = aaHexNibbleLower(s[i + 1]);
        if (hi < 0 || lo < 0 || bi >= AA_UUID_BYTES) return C_ERR;
        tmp[bi++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    if (bi != AA_UUID_BYTES || aaUuidIsZero(tmp)) return C_ERR;
    if (out) memcpy(out, tmp, AA_UUID_BYTES);
    return C_OK;
}

int aaUuidIsV4Str(const char *s, size_t len) {
    uint8_t tmp[AA_UUID_BYTES];
    if (aaUuidFromStr(s, len, tmp) != C_OK) return 0;
    return ((tmp[6] >> 4) == 4 && (tmp[8] >> 6) == 2);
}

uint64_t aaUuidHash64(const uint8_t uuid[AA_UUID_BYTES]) {
    if (!uuid) return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < AA_UUID_BYTES; i++) {
        h ^= (uint64_t)uuid[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

void aaShardIdToStr(const aaShardId *id, char out[AA_SHARD_ID_STR_MAX + 1]) {
    static const char hex[] = "0123456789abcdef";
    if (!out) return;
    if (!id || id->kind == AA_SHARD_ID_KIND_NONE) {
        out[0] = '\0';
        return;
    }
    if (id->kind == AA_SHARD_ID_UUID4) {
        aaUuidToStr(id->raw, out);
        return;
    }
    if (id->kind == AA_SHARD_ID_CLUSTER_HEX40) {
        size_t pos = 0;
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            out[pos++] = hex[(id->raw[i] >> 4) & 0x0FU];
            out[pos++] = hex[id->raw[i] & 0x0FU];
        }
        out[pos] = '\0';
        return;
    }
    out[0] = '\0';
}

int aaShardIdFromStr(const char *s, size_t len, aaShardId *out) {
    if (!s) return C_ERR;
    aaShardId tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (len == AA_UUID_STR_LEN) {
        if (aaUuidFromStr(s, len, tmp.raw) != C_OK) return C_ERR;
        tmp.kind = AA_SHARD_ID_UUID4;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    if (len == AA_CLUSTER_SHARD_HEX) {
        for (size_t i = 0; i < AA_SHARD_ID_RAW_BYTES; i++) {
            int hi = aaHexNibbleLower(s[i * 2]);
            int lo = aaHexNibbleLower(s[i * 2 + 1]);
            if (hi < 0 || lo < 0) return C_ERR;
            tmp.raw[i] = (uint8_t)((hi << 4) | lo);
        }
        tmp.kind = AA_SHARD_ID_CLUSTER_HEX40;
        if (!aaShardIdIsValid(&tmp)) return C_ERR;
        if (out) *out = tmp;
        return C_OK;
    }
    return C_ERR;
}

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
