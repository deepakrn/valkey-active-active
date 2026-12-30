#include "valkeymodule.h"
#include <stdlib.h>
#include <string.h>

static ValkeyModuleType *g_type = NULL;
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV3 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds) = NULL;

typedef struct probeVal {
    char *data;
    size_t len;
    int merged_deltas;
    int merged_states;
    int reset_calls;
} probeVal;

static void *t_load(ValkeyModuleIO *io, int encver) { (void)io; (void)encver; return NULL; }
static void t_save(ValkeyModuleIO *io, void *v) { (void)io; (void)v; }
static void t_free(void *v) {
    probeVal *pv = v;
    if (!pv) return;
    ValkeyModule_Free(pv->data);
    ValkeyModule_Free(pv);
}

static probeVal *make_val(const char *s, size_t l) {
    probeVal *pv = ValkeyModule_Calloc(1, sizeof(*pv));
    pv->data = ValkeyModule_Alloc(l + 1);
    memcpy(pv->data, s, l);
    pv->data[l] = '\0';
    pv->len = l;
    return pv;
}

static int t_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                       ValkeyModuleString **argv, int argc,
                       uint64_t hlc, uint16_t deployment_id,
                       uint64_t epoch, const char *replid,
                       ValkeyModuleString **out_delta) {
    (void)ctx; (void)key; (void)argv; (void)argc;
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid; (void)out_delta;
    return AA_INTERCEPT_PASSTHROUGH;
}

static int t_merge_delta(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                         const char *d, size_t l,
                         uint64_t h, uint16_t r, uint64_t e, const char *rid) {
    (void)ctx; (void)h; (void)r; (void)e; (void)rid;
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
        probeVal *pv = make_val(d, l);
        pv->merged_deltas = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_type, pv);
    } else if (ValkeyModule_ModuleTypeGetType(key) == g_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        ValkeyModule_Free(pv->data);
        pv->data = ValkeyModule_Alloc(l + 1);
        memcpy(pv->data, d, l);
        pv->data[l] = '\0';
        pv->len = l;
        pv->merged_deltas++;
    }
    return VALKEYMODULE_OK;
}

static int t_merge_state(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                         const char *s, size_t l,
                         uint64_t h, uint16_t r, uint64_t e, const char *rid) {
    (void)ctx; (void)h; (void)r; (void)e; (void)rid;
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_EMPTY) {
        probeVal *pv = make_val(s, l);
        pv->merged_states = 1;
        ValkeyModule_ModuleTypeSetValue(key, g_type, pv);
    } else if (ValkeyModule_ModuleTypeGetType(key) == g_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        ValkeyModule_Free(pv->data);
        pv->data = ValkeyModule_Alloc(l + 1);
        memcpy(pv->data, s, l);
        pv->data[l] = '\0';
        pv->len = l;
        pv->merged_states++;
    }
    return VALKEYMODULE_OK;
}

static int t_on_tomb_reset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                           uint64_t del_hlc, uint16_t reg, uint64_t epoch, const char *rid) {
    (void)ctx; (void)del_hlc; (void)reg; (void)epoch; (void)rid;
    if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_MODULE &&
        ValkeyModule_ModuleTypeGetType(key) == g_type) {
        probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
        pv->reset_calls++;
        return 1; /* Keep key alive to exercise aaCrdtPropagateLocalState */
    }
    return 0;
}

static int t_encode(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out) {
    probeVal *pv = ValkeyModule_ModuleTypeGetValue(key);
    *out = ValkeyModule_CreateString(ctx, pv ? pv->data : "", pv ? pv->len : 0);
    return VALKEYMODULE_OK;
}

static int cmd_stat(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 2) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_READ);
    if (ValkeyModule_KeyType(k) != VALKEYMODULE_KEYTYPE_MODULE ||
        ValkeyModule_ModuleTypeGetType(k) != g_type) {
        ValkeyModule_CloseKey(k);
        return ValkeyModule_ReplyWithNull(ctx);
    }
    probeVal *pv = ValkeyModule_ModuleTypeGetValue(k);
    ValkeyModule_ReplyWithArray(ctx, 4);
    ValkeyModule_ReplyWithStringBuffer(ctx, pv->data, pv->len);
    ValkeyModule_ReplyWithLongLong(ctx, pv->merged_deltas);
    ValkeyModule_ReplyWithLongLong(ctx, pv->merged_states);
    ValkeyModule_ReplyWithLongLong(ctx, pv->reset_calls);
    ValkeyModule_CloseKey(k);
    return VALKEYMODULE_OK;
}

int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    if (ValkeyModule_Init(ctx, "crdt_merge_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    ValkeyModuleTypeMethods tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = t_load,
        .rdb_save = t_save,
        .free = t_free,
    };
    g_type = ValkeyModule_CreateDataType(ctx, "crdtmerg2", 0, &tm);
    if (!g_type) return VALKEYMODULE_ERR;

    ValkeyModuleAACRDTMethodsV3 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION;
    m.crdt_type_id = 2;
    m.type_name = "mergeprobe";
    m.intercept_cmd = t_intercept;
    m.merge_delta = t_merge_delta;
    m.merge_state = t_merge_state;
    m.on_tombstone_reset = t_on_tomb_reset;
    m.encode_state = t_encode;
    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    return ValkeyModule_CreateCommand(ctx, "mergeprobe.stat", cmd_stat, "readonly", 1, 1, 1);
}
