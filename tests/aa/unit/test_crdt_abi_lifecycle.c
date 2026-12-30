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

static ValkeyModuleAACRDTMethodsV3 make_base(uint8_t id, uint64_t caps, const char *name) {
    ValkeyModuleAACRDTMethodsV3 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION;
    m.crdt_type_id = id;
    m.capabilities = caps;
    m.type_name = name;
    m.intercept_cmd = test_intercept;
    m.merge_delta = test_merge_delta;
    m.merge_state = test_merge_state;
    m.encode_state = test_encode_state;
    return m;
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

static int cmd_rereg(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    long long id = 0, caps = 0;
    if (argc != 3 ||
        ValkeyModule_StringToLongLong(argv[1], &id) != VALKEYMODULE_OK ||
        ValkeyModule_StringToLongLong(argv[2], &caps) != VALKEYMODULE_OK) {
        return ValkeyModule_WrongArity(ctx);
    }
    ValkeyModuleAACRDTMethodsV3 m = make_base((uint8_t)id, (uint64_t)caps, "widget_re");
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

static int cmd_bad_abi(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    long long ver = 0;
    if (argc != 2 || ValkeyModule_StringToLongLong(argv[1], &ver) != VALKEYMODULE_OK) {
        return ValkeyModule_WrongArity(ctx);
    }
    ValkeyModuleAACRDTMethodsV3 m = make_base(3, VALKEYMODULE_AACRDT_CAP_NONE, "badabi");
    m.version = (uint64_t)ver;
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

static int cmd_bad_cap(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    ValkeyModuleAACRDTMethodsV3 m = make_base(202, (1ULL << 62), "badcap");
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

static int cmd_missing_cb(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    long long which = 0;
    if (argc != 2 || ValkeyModule_StringToLongLong(argv[1], &which) != VALKEYMODULE_OK) {
        return ValkeyModule_WrongArity(ctx);
    }
    ValkeyModuleAACRDTMethodsV3 m = make_base(203, VALKEYMODULE_AACRDT_CAP_NONE, "miss");
    if (which == 0) m.intercept_cmd = NULL;
    else if (which == 1) m.merge_delta = NULL;
    else if (which == 2) m.merge_state = NULL;
    else if (which == 3) m.encode_state = NULL;
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

static int cmd_reg_id(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    long long id = 0;
    if (argc != 2 || ValkeyModule_StringToLongLong(argv[1], &id) != VALKEYMODULE_OK) {
        return ValkeyModule_WrongArity(ctx);
    }
    ValkeyModuleAACRDTMethodsV3 m = make_base((uint8_t)id, VALKEYMODULE_AACRDT_CAP_NONE, "bid");
    int rc = AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0);
    return ValkeyModule_ReplyWithLongLong(ctx, rc);
}

int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (ValkeyModule_Init(ctx, "crdt_abi_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    uint8_t init_id = 2;
    uint64_t init_caps = VALKEYMODULE_AACRDT_CAP_NONE;
    if (argc >= 1) {
        long long v = 0;
        if (ValkeyModule_StringToLongLong(argv[0], &v) == VALKEYMODULE_OK) init_id = (uint8_t)v;
    }
    if (argc >= 2) {
        long long c = 0;
        if (ValkeyModule_StringToLongLong(argv[1], &c) == VALKEYMODULE_OK) init_caps = (uint64_t)c;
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

    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    ValkeyModuleAACRDTMethodsV3 m = make_base(init_id, init_caps, "widget_abi");
    if (AA_RegisterAACRDTType(ctx, g_type, &m, NULL, 0, NULL, 0) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.set", cmd_set, "write", 1, 1, 1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.unreg", cmd_unreg, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.rereg", cmd_rereg, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.badabi", cmd_bad_abi, "readonly", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.badcap", cmd_bad_cap, "readonly", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.misscb", cmd_missing_cb, "readonly", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    if (ValkeyModule_CreateCommand(ctx, "abiprobe.regid", cmd_reg_id, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    return VALKEYMODULE_OK;
}
