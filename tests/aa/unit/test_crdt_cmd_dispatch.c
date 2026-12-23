#include "valkeymodule.h"
#include <stdlib.h>
#include <string.h>

static ValkeyModuleType *g_lazy_type = NULL;
static ValkeyModuleType *g_plain_type = NULL;
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV3 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds) = NULL;

static void *t_load(ValkeyModuleIO *io, int encver) { (void)io; (void)encver; return NULL; }
static void t_save(ValkeyModuleIO *io, void *v) { (void)io; (void)v; }
static void t_free(void *v) { ValkeyModule_Free(v); }

static int lazy_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                          ValkeyModuleString **argv, int argc,
                          uint64_t hlc, uint16_t deployment_id,
                          uint64_t epoch, const char *replid,
                          ValkeyModuleString **out_delta) {
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid;
    if (argc < 2) return AA_INTERCEPT_PASSTHROUGH;
    size_t clen = 0;
    const char *cmd = ValkeyModule_StringPtrLen(argv[0], &clen);
    if (clen == 12 && strncasecmp(cmd, "crdtdisp.set", 12) == 0 && argc == 3) {
        size_t len = 0;
        const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
        char *copy = ValkeyModule_Alloc(len + 1);
        memcpy(copy, s, len);
        copy[len] = '\0';
        ValkeyModule_ModuleTypeSetValue(key, g_lazy_type, copy);
        *out_delta = ValkeyModule_CreateString(ctx, s, len);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        return AA_INTERCEPT_EMIT_DELTA;
    }
    if (clen == 3 && strncasecmp(cmd, "GET", 3) == 0) {
        if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_MODULE &&
            ValkeyModule_ModuleTypeGetType(key) == g_lazy_type) {
            const char *val = ValkeyModule_ModuleTypeGetValue(key);
            ValkeyModule_ReplyWithStringBuffer(ctx, val, strlen(val));
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        return AA_INTERCEPT_PASSTHROUGH;
    }
    return AA_INTERCEPT_PASSTHROUGH;
}

static int plain_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                           ValkeyModuleString **argv, int argc,
                           uint64_t hlc, uint16_t deployment_id,
                           uint64_t epoch, const char *replid,
                           ValkeyModuleString **out_delta) {
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid; (void)out_delta;
    if (argc < 2) return AA_INTERCEPT_PASSTHROUGH;
    size_t clen = 0;
    const char *cmd = ValkeyModule_StringPtrLen(argv[0], &clen);
    if (clen == 14 && strncasecmp(cmd, "crdtdisp.plain", 14) == 0 && argc == 3) {
        size_t len = 0;
        const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
        char *copy = ValkeyModule_Alloc(len + 1);
        memcpy(copy, s, len);
        copy[len] = '\0';
        ValkeyModule_ModuleTypeSetValue(key, g_plain_type, copy);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (clen == 3 && strncasecmp(cmd, "GET", 3) == 0) {
        /* Must never be invoked via lazy GET because CAP_LAZY_GET_REPLY is unset. */
        ValkeyModule_ReplyWithSimpleString(ctx, "SHOULD_NOT_HAPPEN");
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    return AA_INTERCEPT_PASSTHROUGH;
}

static int t_merge(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                   const char *d, size_t l,
                   uint64_t h, uint16_t r, uint64_t e, const char *rid) {
    (void)ctx; (void)key; (void)d; (void)l; (void)h; (void)r; (void)e; (void)rid;
    return VALKEYMODULE_OK;
}

static int t_encode(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out) {
    const char *val = ValkeyModule_ModuleTypeGetValue(key);
    *out = ValkeyModule_CreateString(ctx, val ? val : "", val ? strlen(val) : 0);
    return VALKEYMODULE_OK;
}

static int cmd_set_lazy(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 3) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    size_t len = 0;
    const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
    char *copy = ValkeyModule_Alloc(len + 1);
    memcpy(copy, s, len);
    copy[len] = '\0';
    ValkeyModule_ModuleTypeSetValue(k, g_lazy_type, copy);
    ValkeyModule_CloseKey(k);
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

static int cmd_set_plain(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 3) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    size_t len = 0;
    const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
    char *copy = ValkeyModule_Alloc(len + 1);
    memcpy(copy, s, len);
    copy[len] = '\0';
    ValkeyModule_ModuleTypeSetValue(k, g_plain_type, copy);
    ValkeyModule_CloseKey(k);
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    if (ValkeyModule_Init(ctx, "crdt_dispatch_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    ValkeyModuleTypeMethods tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = t_load,
        .rdb_save = t_save,
        .free = t_free,
    };
    g_lazy_type = ValkeyModule_CreateDataType(ctx, "crdtdisp1", 0, &tm);
    g_plain_type = ValkeyModule_CreateDataType(ctx, "crdtdisp2", 0, &tm);
    if (!g_lazy_type || !g_plain_type) return VALKEYMODULE_ERR;

    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "crdtdisp.set", cmd_set_lazy, "write", 1, 1, 1) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "crdtdisp.plain", cmd_set_plain, "write", 1, 1, 1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    /* Non-"string" type_name with CAP_LAZY_GET_REPLY and NO get/mget in read_cmds. */
    static const char *const lazy_writes[] = {"crdtdisp.set"};
    ValkeyModuleAACRDTMethodsV3 m_lazy;
    memset(&m_lazy, 0, sizeof(m_lazy));
    m_lazy.version = VALKEYMODULE_AACRDT_VERSION;
    m_lazy.crdt_type_id = 200;
    m_lazy.capabilities = VALKEYMODULE_AACRDT_CAP_LAZY_GET_REPLY;
    m_lazy.type_name = "widget_maint";
    m_lazy.intercept_cmd = lazy_intercept;
    m_lazy.merge_delta = t_merge;
    m_lazy.merge_state = t_merge;
    m_lazy.encode_state = t_encode;
    if (AA_RegisterAACRDTType(ctx, g_lazy_type, &m_lazy, lazy_writes, 1, NULL, 0) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }

    /* Control type with CAP_NONE: GET/MGET must return WRONGTYPE/nil. */
    static const char *const plain_writes[] = {"crdtdisp.plain"};
    ValkeyModuleAACRDTMethodsV3 m_plain;
    memset(&m_plain, 0, sizeof(m_plain));
    m_plain.version = VALKEYMODULE_AACRDT_VERSION;
    m_plain.crdt_type_id = 201;
    m_plain.capabilities = VALKEYMODULE_AACRDT_CAP_NONE;
    m_plain.type_name = "widget_plain";
    m_plain.intercept_cmd = plain_intercept;
    m_plain.merge_delta = t_merge;
    m_plain.merge_state = t_merge;
    m_plain.encode_state = t_encode;
    return AA_RegisterAACRDTType(ctx, g_plain_type, &m_plain, plain_writes, 1, NULL, 0);
}
