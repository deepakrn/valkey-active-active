#include "valkeymodule.h"
#include <stdlib.h>
#include <string.h>

/* Synthetic GC & rejoin-capability probe using id=200 ("widget_maint") with
 * CAP_REQUIRES_DESTRUCTIVE_REJOIN vs id=201 ("widget_plain") with CAP_NONE. */

static ValkeyModuleType *g_type = NULL;
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV3 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds) = NULL;
static long long g_gc_calls = 0;
static long long g_slot_export_calls = 0;

static void *t_load(ValkeyModuleIO *io, int encver) { (void)io; (void)encver; return NULL; }
static void t_save(ValkeyModuleIO *io, void *v) { (void)io; (void)v; }
static void t_free(void *v) { ValkeyModule_Free(v); }

static int t_intercept(ValkeyModuleCtx *ctx, ValkeyModuleKey *key,
                       ValkeyModuleString **argv, int argc,
                       uint64_t hlc, uint16_t deployment_id,
                       uint64_t epoch, const char *replid,
                       ValkeyModuleString **out_delta) {
    (void)argv; (void)hlc; (void)deployment_id; (void)epoch; (void)replid; (void)out_delta;
    if (argc == 2 && key) {
        char *v = ValkeyModule_Alloc(2);
        v[0] = '1';
        v[1] = '\0';
        ValkeyModule_ModuleTypeSetValue(key, g_type, v);
        ValkeyModule_ReplyWithSimpleString(ctx, "OK");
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
    (void)key;
    *out = ValkeyModule_CreateString(ctx, "1", 1);
    return VALKEYMODULE_OK;
}

static size_t t_gc(void *crdt_val, const ValkeyModuleAAGcHorizon *hz) {
    (void)crdt_val;
    if (hz && hz->version == 1 && hz->query_global_floor) {
        (void)hz->query_global_floor(hz->ctx);
    }
    g_gc_calls++;
    return 0;
}

static void t_slot_export(ValkeyModuleIO *io, void *crdt_val) {
    (void)io; (void)crdt_val;
    g_slot_export_calls++;
}

static int cmd_set(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (argc != 2) return ValkeyModule_WrongArity(ctx);
    ValkeyModuleKey *k = ValkeyModule_OpenKey(ctx, argv[1], VALKEYMODULE_WRITE);
    char *v = ValkeyModule_Alloc(2);
    v[0] = '1';
    v[1] = '\0';
    ValkeyModule_ModuleTypeSetValue(k, g_type, v);
    ValkeyModule_CloseKey(k);
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

static int cmd_stats(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    ValkeyModule_ReplyWithArray(ctx, 2);
    ValkeyModule_ReplyWithLongLong(ctx, g_gc_calls);
    ValkeyModule_ReplyWithLongLong(ctx, g_slot_export_calls);
    return VALKEYMODULE_OK;
}

static int cmd_unreg(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    (void)argv; (void)argc;
    if (ValkeyModule_UnregisterAACRDTType(ctx) == VALKEYMODULE_OK) {
        return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
    }
    return ValkeyModule_ReplyWithError(ctx, "ERR live-crdt-keys");
}

/* argv[0]: "maint" (id=200, widget_maint, CAP_REQUIRES_DESTRUCTIVE_REJOIN) or
 *          "plain" (id=201, widget_plain, CAP_NONE). */
int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    if (ValkeyModule_Init(ctx, "crdt_gc_probe", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    int is_plain = 0;
    if (argc >= 1) {
        size_t l = 0;
        const char *m = ValkeyModule_StringPtrLen(argv[0], &l);
        if (l == 5 && memcmp(m, "plain", 5) == 0) is_plain = 1;
    }
    ValkeyModuleTypeMethods tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = t_load,
        .rdb_save = t_save,
        .free = t_free,
    };
    g_type = ValkeyModule_CreateDataType(ctx, "crdtgcpr1", 0, &tm);
    if (!g_type) return VALKEYMODULE_ERR;

    if (ValkeyModule_CreateCommand(ctx, "gcprobe.set", cmd_set, "write", 1, 1, 1) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "gcprobe.stats", cmd_stats, "readonly", 0, 0, 0) == VALKEYMODULE_ERR ||
        ValkeyModule_CreateCommand(ctx, "gcprobe.unreg", cmd_unreg, "admin", 0, 0, 0) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }
    static const char *const write_cmds[] = {"gcprobe.set"};
    ValkeyModuleAACRDTMethodsV3 m;
    memset(&m, 0, sizeof(m));
    m.version = VALKEYMODULE_AACRDT_VERSION;
    m.crdt_type_id = is_plain ? 201 : 200;
    m.capabilities = is_plain ? VALKEYMODULE_AACRDT_CAP_NONE
                              : VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN;
    m.type_name = is_plain ? "widget_plain" : "widget_maint";
    m.intercept_cmd = t_intercept;
    m.merge_delta = t_merge;
    m.merge_state = t_merge;
    m.gc_tombstones = t_gc;
    m.slot_export_meta = t_slot_export;
    m.encode_state = t_encode;
    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK) {
        return VALKEYMODULE_ERR;
    }
    return AA_RegisterAACRDTType(ctx, g_type, &m, write_cmds, 1, NULL, 0);
}
