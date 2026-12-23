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

static void *test_rdb_load(ValkeyModuleIO *io, int encver) {
    (void)io;
    (void)encver;
    return NULL;
}

static void test_rdb_save(ValkeyModuleIO *io, void *value) {
    (void)io;
    (void)value;
}

static void test_free(void *value) {
    ValkeyModule_Free(value);
}

static int test_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                          ValkeyModuleString **argv, int argc,
                          uint64_t hlc, uint16_t deployment_id,
                          uint64_t epoch, const char *replid,
                          ValkeyModuleString **out_delta) {
    (void)ctx; (void)key; (void)argv; (void)argc;
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid; (void)out_delta;
    return AA_INTERCEPT_PASSTHROUGH;
}

static int test_merge_delta(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                            const char *delta, size_t len,
                            uint64_t hlc, uint16_t deployment_id,
                            uint64_t epoch, const char *replid) {
    (void)ctx; (void)key; (void)delta; (void)len;
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid;
    return VALKEYMODULE_OK;
}

static int test_merge_state(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                            const char *state, size_t len,
                            uint64_t hlc, uint16_t deployment_id,
                            uint64_t epoch, const char *replid) {
    (void)ctx; (void)key; (void)state; (void)len;
    (void)hlc; (void)deployment_id; (void)epoch; (void)replid;
    return VALKEYMODULE_OK;
}

static int test_encode_state(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                             ValkeyModuleString **out_state) {
    (void)key;
    *out_state = ValkeyModule_CreateString(ctx, "ok", 2);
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

static int cmd_unreg(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv;
    (void)argc;
    if (ValkeyModule_UnregisterAACRDTType(ctx) == VALKEYMODULE_OK) {
        return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
    }
    return ValkeyModule_ReplyWithError(ctx, "ERR live-crdt-keys");
}

static int cmd_bad_abi(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv;
    (void)argc;
    ValkeyModuleAACRDTMethodsV2 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION - 1;
    m.crdt_type_id = 3;
    m.type_name = "badabi";
    m.intercept_cmd = test_intercept;
    m.merge_delta = test_merge_delta;
    m.merge_state = test_merge_state;
    m.encode_state = test_encode_state;
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv;
    (void)argc;
    if (ValkeyModule_Init(ctx, "crdt_abi_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    ValkeyModuleTypeMethods tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = test_rdb_load,
        .rdb_save = test_rdb_save,
        .aof_rewrite = NULL,
        .free = test_free,
    };
    g_type = ValkeyModule_CreateDataType(ctx, "aabiprobe", 0, &tm);
    if (!g_type) return VALKEYMODULE_ERR;

    ValkeyModuleAACRDTMethodsV2 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION;
    m.crdt_type_id = 2;
    m.type_name = "abiprobe";
    m.intercept_cmd = test_intercept;
    m.merge_delta = test_merge_delta;
    m.merge_state = test_merge_state;
    m.encode_state = test_encode_state;
    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.set", cmd_set, "write", 1, 1, 1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.unreg", cmd_unreg, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.badabi", cmd_bad_abi, "readonly", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    return VALKEYMODULE_OK;
}
