#include "valkeymodule.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Synthetic type-agnostic test CRDT module proving zero hardcoded IDs/names in core.
 *
 * Type A: crdt_type_id=200, type_name="widget_maint"
 *         capabilities = CAP_REQUIRES_DESTRUCTIVE_REJOIN | CAP_LAZY_GET_REPLY
 *         Exact 16-byte maintenance frame: [0]=0xAA, [1]=0x01 (ver), [2..3]=0x00, [4..15]=tag/mode.
 *         mode byte [4]:
 *           0x00: valid maintenance fold (no-op on missing key, leaves meta/expire untouched)
 *           0x01: fault-inject VALKEYMODULE_ERR on MAINTENANCE
 *           0x02: fault-inject CREATE_ON_MAINT (creates missing key, returns OK)
 *           0x03: fault-inject DELETE_ON_MAINT (deletes live key, returns OK)
 *           0x04: fault-inject MUTATE_META_ON_MAINT (bumps aaKeyMeta, returns OK)
 *           0x05: fault-inject MUTATE_EXPIRE_ON_MAINT (changes PTTL, returns OK)
 *           0x06: fault-inject REPLACE_TYPE_ON_MAINT (switches moduleType*, returns OK)
 *         Mutation payloads:
 *           "FAIL_APPLY": returns VALKEYMODULE_ERR
 *           "BAD_CLASS_2" / "BAD_CLASS_NEG5" / "BAD_CLASS_99": classify_delta returns out-of-range int
 *           "BAD_DELTA": classify_delta returns INVALID (-1)
 *           any other non-empty bytes: MUTATION (0)
 *
 * Type B: crdt_type_id=201, type_name="widget_plain"
 *         capabilities = CAP_NONE, classify_delta = NULL
 */

static ValkeyModuleType *g_maint_type = NULL;
static ValkeyModuleType *g_plain_type = NULL;
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV3 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds) = NULL;
static int (*AA_SetKeyAAMeta)(ValkeyModuleKey *key,
                              uint64_t hlc,
                              uint16_t deployment_id,
                              uint16_t flags) = NULL;

typedef struct probeVal {
    char *data;
    size_t len;
    long long maint_folds;
    long long mutations;
    long long states;
    long long resets;
} probeVal;

static void *p_load(ValkeyModuleIO *io, int encver) { (void)io; (void)encver; return NULL; }
static void p_save(ValkeyModuleIO *io, void *v) { (void)io; (void)v; }
static void p_free(void *v) {
    probeVal *pv = v;
    if (!pv) return;
    ValkeyModule_Free(pv->data);
    ValkeyModule_Free(pv);
}

static probeVal *p_alloc(const char *s, size_t len) {
    probeVal *pv = ValkeyModule_Calloc(1, sizeof(*pv));
    pv->data = ValkeyModule_Alloc(len + 1);
    if (len > 0 && s) memcpy(pv->data, s, len);
    pv->data[len] = '\0';
    pv->len = len;
    return pv;
}

static long long g_gc_calls = 0;
static long long g_slot_export_calls = 0;

static int maint_classify(const char *d, size_t len) {
    if (!d || len == 0) return VALKEYMODULE_AACRDT_DELTA_INVALID;
    if ((uint8_t)d[0] == 0xAAU) {
        if (len != 16 || (uint8_t)d[1] != 0x01U || d[2] != 0 || d[3] != 0) {
            return VALKEYMODULE_AACRDT_DELTA_INVALID;
        }
        return VALKEYMODULE_AACRDT_DELTA_MAINTENANCE;
    }
    if (len == 11 && memcmp(d, "BAD_CLASS_2", 11) == 0) return 2;
    if (len == 14 && memcmp(d, "BAD_CLASS_NEG5", 14) == 0) return -5;
    if (len == 12 && memcmp(d, "BAD_CLASS_99", 12) == 0) return 99;
    if (len == 9 && memcmp(d, "BAD_DELTA", 9) == 0) return VALKEYMODULE_AACRDT_DELTA_INVALID;
    return VALKEYMODULE_AACRDT_DELTA_MUTATION;
}

static int maint_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                           ValkeyModuleString **argv, int argc,
                           uint64_t hlc, uint16_t deployment_id,
                           uint64_t epoch, const char *replid,
                           ValkeyModuleString **out_delta) {
    (void)epoch; (void)replid;
    if (argc < 2) return AA_INTERCEPT_PASSTHROUGH;
    size_t clen = 0;
    const char *cmd = ValkeyModule_StringPtrLen(argv[0], &clen);
    if (clen == 10 && strncasecmp(cmd, "widget.set", 10) == 0 && argc == 3) {
        size_t len = 0;
        const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
        probeVal *pv = p_alloc(s, len);
        pv->mutations = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_maint_type, pv);
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, deployment_id, 0x0100U | 200U);
        *out_delta = ValkeyModule_CreateString(ctx, s, len);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        return AA_INTERCEPT_EMIT_DELTA;
    }
    if (clen == 3 && strncasecmp(cmd, "GET", 3) == 0) {
        if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_MODULE &&
            ValkeyModule_ModuleTypeGetType(key) == g_maint_type) {
            probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
            ValkeyModule_ReplyWithStringBuffer(ctx, pv->data, pv->len);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
    }
    return AA_INTERCEPT_PASSTHROUGH;
}

static int maint_merge_delta(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                             const char *d, size_t len,
                             uint64_t hlc, uint16_t dep, uint64_t epoch, const char *rid) {
    (void)ctx; (void)epoch; (void)rid;
    if (!d || len == 0) return VALKEYMODULE_ERR;
    if ((uint8_t)d[0] == 0xAAU && len == 16 && (uint8_t)d[1] == 0x01U) {
        uint8_t mode = (uint8_t)d[4];
        if (mode == 0x01U) return VALKEYMODULE_ERR;
        if (mode == 0x02U) {
            probeVal *pv = p_alloc("created", 7);
            ValkeyModule_ModuleTypeSetValue(key, g_maint_type, pv);
            if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 200U);
            return VALKEYMODULE_OK;
        }
        if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
            return VALKEYMODULE_OK;
        }
        if (ValkeyModule_KeyType(key) != VALKEYMODULE_KEYTYPE_MODULE ||
            ValkeyModule_ModuleTypeGetType(key) != g_maint_type) {
            return VALKEYMODULE_OK;
        }
        if (mode == 0x03U) {
            ValkeyModule_DeleteKey(key);
            return VALKEYMODULE_OK;
        }
        if (mode == 0x04U) {
            if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc + 1000, dep, 0x0100U | 200U);
            return VALKEYMODULE_OK;
        }
        if (mode == 0x05U) {
            ValkeyModule_SetExpire(key, 999999);
            return VALKEYMODULE_OK;
        }
        if (mode == 0x06U) {
            probeVal *pv = p_alloc("swapped", 7);
            ValkeyModule_ModuleTypeSetValue(key, g_plain_type, pv);
            return VALKEYMODULE_OK;
        }
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        pv->maint_folds++;
        return VALKEYMODULE_OK;
    }
    if (len == 10 && memcmp(d, "FAIL_APPLY", 10) == 0) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
        probeVal *pv = p_alloc(d, len);
        pv->mutations = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_maint_type, pv);
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 200U);
    } else if (ValkeyModule_ModuleTypeGetType(key) == g_maint_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        ValkeyModule_Free(pv->data);
        pv->data = ValkeyModule_Alloc(len + 1);
        memcpy(pv->data, d, len);
        pv->data[len] = '\0';
        pv->len = len;
        pv->mutations++;
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 200U);
    }
    return VALKEYMODULE_OK;
}

static int maint_merge_state(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                             const char *s, size_t len,
                             uint64_t hlc, uint16_t dep, uint64_t epoch, const char *rid) {
    (void)ctx; (void)epoch; (void)rid;
    if (len == 10 && memcmp(s, "FAIL_APPLY", 10) == 0) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
        probeVal *pv = p_alloc(s, len);
        pv->states = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_maint_type, pv);
    } else if (ValkeyModule_ModuleTypeGetType(key) == g_maint_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        ValkeyModule_Free(pv->data);
        pv->data = ValkeyModule_Alloc(len + 1);
        memcpy(pv->data, s, len);
        pv->data[len] = '\0';
        pv->len = len;
        pv->states++;
    }
    if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 200U);
    return VALKEYMODULE_OK;
}

static int maint_encode(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out) {
    probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
    *out = ValkeyModule_CreateString(ctx, pv ? pv->data : "", pv ? pv->len : 0);
    return VALKEYMODULE_OK;
}

static int maint_reset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                       uint64_t hlc, uint16_t dep, uint64_t epoch, const char *rid) {
    (void)ctx; (void)hlc; (void)dep; (void)epoch; (void)rid;
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_MODULE &&
        ValkeyModule_ModuleTypeGetType(key) == g_maint_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        pv->resets++;
        ValkeyModule_DeleteKey(key);
    }
    return VALKEYMODULE_OK;
}

static size_t maint_gc(void *v, const ValkeyModuleAAGcHorizon *hz) {
    (void)v;
    if (hz && hz->version == 1 && hz->query_global_floor) {
        (void)hz->query_global_floor(hz->ctx);
    }
    g_gc_calls++;
    return 0;
}

static void maint_slot_export(ValkeyModuleIO *io, void *v) {
    (void)io; (void)v;
    g_slot_export_calls++;
}

static int plain_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                           ValkeyModuleString **argv, int argc,
                           uint64_t hlc, uint16_t dep, uint64_t epoch, const char *rid,
                           ValkeyModuleString **out_delta) {
    (void)epoch; (void)rid; (void)out_delta;
    if (argc == 3) {
        size_t len = 0;
        const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
        probeVal *pv = p_alloc(s, len);
        pv->mutations = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_plain_type, pv);
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 201U);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    return AA_INTERCEPT_PASSTHROUGH;
}

static int plain_merge(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                       const char *d, size_t len,
                       uint64_t hlc, uint16_t dep, uint64_t epoch, const char *rid) {
    (void)ctx; (void)epoch; (void)rid;
    if (len == 10 && memcmp(d, "FAIL_APPLY", 10) == 0) return VALKEYMODULE_ERR;
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
        probeVal *pv = p_alloc(d, len);
        pv->mutations = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_plain_type, pv);
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 201U);
    } else if (ValkeyModule_ModuleTypeGetType(key) == g_plain_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        ValkeyModule_Free(pv->data);
        pv->data = ValkeyModule_Alloc(len + 1);
        memcpy(pv->data, d, len);
        pv->data[len] = '\0';
        pv->len = len;
        pv->mutations++;
        if (AA_SetKeyAAMeta) AA_SetKeyAAMeta(key, hlc, dep, 0x0100U | 201U);
    }
    return VALKEYMODULE_OK;
}

static int cmd_widget_set(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 3) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    size_t len = 0;
    const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
    probeVal *pv = p_alloc(s, len);
    pv->mutations = 1;
    ValkeyModule_ModuleTypeSetValue(k, g_maint_type, pv);
    ValkeyModule_CloseKey(k);
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

static int cmd_plain_set(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 3) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    size_t len = 0;
    const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
    probeVal *pv = p_alloc(s, len);
    pv->mutations = 1;
    ValkeyModule_ModuleTypeSetValue(k, g_plain_type, pv);
    ValkeyModule_CloseKey(k);
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

static int cmd_stat(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 2) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_READ);
    if (ValkeyModule_KeyType(k) != VALKEYMODULE_KEYTYPE_MODULE) {
        ValkeyModule_CloseKey(k);
        return ValkeyModule_ReplyWithNull(ctx);
    }
    probeVal *pv = ValkeyModule_ModuleTypeGetValue(k);
    ValkeyModule_ReplyWithArray(ctx, 5);
    ValkeyModule_ReplyWithStringBuffer(ctx, pv->data, pv->len);
    ValkeyModule_ReplyWithLongLong(ctx, pv->maint_folds);
    ValkeyModule_ReplyWithLongLong(ctx, pv->mutations);
    ValkeyModule_ReplyWithLongLong(ctx, pv->states);
    ValkeyModule_ReplyWithLongLong(ctx, pv->resets);
    ValkeyModule_CloseKey(k);
    return VALKEYMODULE_OK;
}

static int cmd_unreg(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    if (ValkeyModule_UnregisterAACRDTType(ctx) == VALKEYMODULE_OK) {
        return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
    }
    return ValkeyModule_ReplyWithError(ctx, "ERR live-crdt-keys");
}

static int cmd_gc_stats(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    ValkeyModule_ReplyWithArray(ctx, 2);
    ValkeyModule_ReplyWithLongLong(ctx, g_gc_calls);
    ValkeyModule_ReplyWithLongLong(ctx, g_slot_export_calls);
    return VALKEYMODULE_OK;
}

/* argv[0] optional mode: "both" (default), "maint", or "plain" */
int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (ValkeyModule_Init(ctx, "crdt_agnostic_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    int load_maint = 1, load_plain = 1;
    if (argc >= 1) {
        size_t l = 0;
        const char *m = ValkeyModule_StringPtrLen(argv[0], &l);
        if (l == 5 && memcmp(m, "maint", 5) == 0) load_plain = 0;
        else if (l == 5 && memcmp(m, "plain", 5) == 0) load_maint = 0;
    }
    ValkeyModuleTypeMethods tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = p_load,
        .rdb_save = p_save,
        .free = p_free,
    };
    g_maint_type = ValkeyModule_CreateDataType(ctx, "aa_wmaint", 0, &tm);
    g_plain_type = ValkeyModule_CreateDataType(ctx, "aa_wplain", 0, &tm);
    if (!g_maint_type || !g_plain_type) return VALKEYMODULE_ERR;

    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    (void)ValkeyModule_GetApi("ValkeyModule_SetKeyAAMeta", (void **)&AA_SetKeyAAMeta);

    if (ValkeyModule_CreateCommand(ctx, "widget.set", cmd_widget_set, "write", 1, 1, 1) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "wplain.set", cmd_plain_set, "write", 1, 1, 1) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "widget.stat", cmd_stat, "readonly", 1, 1, 1) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "widget.gcstats", cmd_gc_stats, "readonly", 0, 0, 0) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "widget.unreg", cmd_unreg, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (load_maint) {
        static const char *const w_maint[] = {"widget.set"};
        ValkeyModuleAACRDTMethodsV3 m = {
            .version = VALKEYMODULE_AACRDT_VERSION,
            .crdt_type_id = 200,
            .capabilities = VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN |
                            VALKEYMODULE_AACRDT_CAP_LAZY_GET_REPLY,
            .type_name = "widget_maint",
            .intercept_cmd = maint_intercept,
            .merge_delta = maint_merge_delta,
            .merge_state = maint_merge_state,
            .classify_delta = maint_classify,
            .gc_tombstones = maint_gc,
            .slot_export_meta = maint_slot_export,
            .on_tombstone_reset = maint_reset,
            .encode_state = maint_encode,
        };
        if (AA_RegisterAACRDTType(ctx, g_maint_type, &m, w_maint, 1, NULL, 0) != VALKEYMODULE_OK) {
            return VALKEYMODULE_ERR;
        }
    }
    if (load_plain) {
        static const char *const w_plain[] = {"wplain.set"};
        ValkeyModuleAACRDTMethodsV3 m = {
            .version = VALKEYMODULE_AACRDT_VERSION,
            .crdt_type_id = 201,
            .capabilities = VALKEYMODULE_AACRDT_CAP_NONE,
            .type_name = "widget_plain",
            .intercept_cmd = plain_intercept,
            .merge_delta = plain_merge,
            .merge_state = plain_merge,
            .classify_delta = NULL,
            .gc_tombstones = maint_gc,
            .slot_export_meta = maint_slot_export,
            .on_tombstone_reset = NULL,
            .encode_state = maint_encode,
        };
        if (AA_RegisterAACRDTType(ctx, g_plain_type, &m, w_plain, 1, NULL, 0) != VALKEYMODULE_OK) {
            return VALKEYMODULE_ERR;
        }
    }
    return VALKEYMODULE_OK;
}
