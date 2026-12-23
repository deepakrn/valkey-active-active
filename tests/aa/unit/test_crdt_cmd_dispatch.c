#include "valkeymodule.h"
#include <stdlib.h>
#include <string.h>

static ValkeyModuleType *g_type = NULL;
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV2 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds) = NULL;

static void *t_load(ValkeyModuleIO *io, int encver) { (void)io; (void)encver; return NULL; }
static void t_save(ValkeyModuleIO *io, void *v) { (void)io; (void)v; }
static void t_free(void *v) { ValkeyModule_Free(v); }

static int t_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                       ValkeyModuleString **argv, int argc,
                       uint64_t hlc, uint16_t deployment_id,
                       uint64_t epoch, const char *replid,
                       ValkeyModuleString **out_delta) {
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid; (void)out_delta;
    if (argc < 2) return AA_INTERCEPT_PASSTHROUGH;
    size_t clen = 0;
    const char *cmd = ValkeyModule_StringPtrLen(argv[0], &clen);
    if (clen == 12 && strncasecmp(cmd, "crdtdisp.set", 12) == 0 && argc == 3) {
        size_t len = 0;
        const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
        char *copy = ValkeyModule_Alloc(len + 1);
        memcpy(copy, s, len);
        copy[len] = '\0';
        ValkeyModule_ModuleTypeSetValue(key, g_type, copy);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (clen == 3 && strncasecmp(cmd, "GET", 3) == 0) {
        if (ValkeyModule_KeyType(key) == VALKEYMODULE_KEYTYPE_MODULE &&
            ValkeyModule_ModuleTypeGetType(key) == g_type) {
            const char *val = ValkeyModule_ModuleTypeGetValue(key);
            ValkeyModule_ReplyWithStringBuffer(ctx, val, strlen(val));
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        return AA_INTERCEPT_PASSTHROUGH;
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

static int cmd_set(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 3) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    size_t len = 0;
    const char *s = ValkeyModule_StringPtrLen(argv[2], &len);
    char *copy = ValkeyModule_Alloc(len + 1);
    memcpy(copy, s, len);
    copy[len] = '\0';
    ValkeyModule_ModuleTypeSetValue(k, g_type, copy);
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
    g_type = ValkeyModule_CreateDataType(ctx, "crdtdisp1", 0, &tm);
    if (!g_type) return VALKEYMODULE_ERR;

    static const char *const write_cmds[] = {"crdtdisp.set"};
    static const char *const read_cmds[] = {"get", "mget"};
    ValkeyModuleAACRDTMethodsV2 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION;
    m.crdt_type_id = 1;
    m.type_name = "string";
    m.intercept_cmd = t_intercept;
    m.merge_delta = t_merge;
    m.merge_state = t_merge;
    m.encode_state = t_encode;
    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "crdtdisp.set", cmd_set, "write", 1, 1, 1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    return AA_RegisterAACRDTType(ctx, g_type, &m, write_cmds, 1, read_cmds, 2);
}
