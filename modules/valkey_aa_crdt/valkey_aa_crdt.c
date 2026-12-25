#include "../../src/valkeymodule.h"
#include "../../src/aa_contract.h"

#include "crdt_common.h"
#include "crdt_pncounter.h"
#include "crdt_orset.h"
#include "crdt_hash.h"
#include "crdt_zset.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Core Active-Active CRDT ABI functions registered in src/module.c */
static int (*AA_RegisterAACRDTType)(ValkeyModuleCtx *ctx,
                                    ValkeyModuleType *mt,
                                    const ValkeyModuleAACRDTMethodsV3 *methods,
                                    const char *const *write_cmds,
                                    size_t num_write_cmds,
                                    const char *const *read_cmds,
                                    size_t num_read_cmds);
static int (*AA_UnregisterAACRDTType)(ValkeyModuleCtx *ctx);
static int (*AA_GetKeyAAMeta)(ValkeyModuleCtx *ctx,
                              ValkeyModuleString *key_name,
                              aaKeyMeta *out_meta,
                              uint64_t *out_tomb_hlc,
                              uint16_t *out_tomb_deployment);
static int (*AA_GetKeyAAMetaDb)(ValkeyModuleCtx *ctx,
                                int dbid,
                                ValkeyModuleString *key_name,
                                aaKeyMeta *out_meta,
                                uint64_t *out_tomb_hlc,
                                uint16_t *out_tomb_deployment);
static int (*AA_SetKeyAAMeta)(ValkeyModuleKey *key,
                              uint64_t hlc,
                              uint16_t deployment_id,
                              uint16_t flags);
static int (*AA_EmitAAFrame)(ValkeyModuleCtx *ctx,
                             ValkeyModuleString *key_name,
                             uint8_t op_type,
                             uint8_t crdt_type_id,
                             uint64_t hlc,
                             uint16_t deployment_id,
                             uint16_t flags,
                             const char *payload,
                             size_t payload_len);

static ValkeyModuleType *PNType = NULL;
static ValkeyModuleType *ORSetType = NULL;
static ValkeyModuleType *HashType = NULL;
static ValkeyModuleType *ZSetType = NULL;

/* Allocator wiring to Valkey's jemalloc via ValkeyModule_* */
static void *vm_alloc_wrap(size_t sz) { return ValkeyModule_Alloc(sz); }
static void *vm_calloc_wrap(size_t n, size_t sz) { return ValkeyModule_Calloc(n, sz); }
static void *vm_realloc_wrap(void *p, size_t sz) { return ValkeyModule_Realloc(p, sz); }
static void vm_free_wrap(void *p) { ValkeyModule_Free(p); }
static size_t vm_usable_wrap(void *p) { return ValkeyModule_MallocUsableSize(p); }

crdtAllocators g_crdt_alloc = {
    .alloc = vm_alloc_wrap,
    .calloc_fn = vm_calloc_wrap,
    .realloc_fn = vm_realloc_wrap,
    .free_fn = vm_free_wrap,
    .usable_size = vm_usable_wrap,
};

static int strEqCase(ValkeyModuleString *s, const char *lit) {
    size_t len = 0;
    const char *p = ValkeyModule_StringPtrLen(s, &len);
    return len == strlen(lit) && strncasecmp(p, lit, len) == 0;
}

static void stampCrdtMeta(ValkeyModuleKey *key, uint64_t hlc, uint16_t orig, uint8_t crdt_id) {
    if (!AA_SetKeyAAMeta || !key) return;
    AA_SetKeyAAMeta(key, hlc, orig, (uint16_t)(AA_KEY_FLAG_IS_CRDT | (crdt_id & AA_KEY_CRDT_TYPE_MASK)));
}

static uint64_t getActiveResetEpoch(ValkeyModuleCtx *ctx, ValkeyModuleString *key_name, uint16_t *out_orig) {
    if (out_orig) *out_orig = 0;
    if (!AA_GetKeyAAMeta) return 0;
    aaKeyMeta meta;
    uint64_t tomb_hlc = 0;
    uint16_t tomb_orig = 0;
    int rc = AA_GetKeyAAMeta(ctx, key_name, &meta, &tomb_hlc, &tomb_orig);
    if (rc == 2 || tomb_hlc > 0) {
        if (out_orig) *out_orig = tomb_orig;
        return tomb_hlc;
    }
    return 0;
}

static int addExpireChecked(int64_t now_ms, long long t, int scale_sec, int is_rel, int64_t *out_ms) {
    int64_t val = 0;
    if (scale_sec) {
        if (t > INT64_MAX / 1000LL || t < INT64_MIN / 1000LL) return 0;
        val = (int64_t)t * 1000LL;
    } else {
        val = (int64_t)t;
    }
    if (is_rel) {
        if ((val > 0 && now_ms > INT64_MAX - val) || (val < 0 && now_ms < INT64_MIN - val)) return 0;
        *out_ms = now_ms + val;
    } else {
        *out_ms = val;
    }
    return 1;
}

/* ==================== Module Type Serialization Callbacks ================= */

static void *pnRdbLoad(ValkeyModuleIO *rdb, int encver) {
    if (encver != 0) return NULL;
    size_t len = 0;
    char *buf = ValkeyModule_LoadStringBuffer(rdb, &len);
    if (!buf) return NULL;
    aaPNCounter *c = pnCounterDecodeState(buf, len);
    ValkeyModule_Free(buf);
    return c;
}

static void pnRdbSave(ValkeyModuleIO *rdb, void *value) {
    crdtBuf b;
    if (pnCounterEncodeState((const aaPNCounter *)value, &b)) {
        ValkeyModule_SaveStringBuffer(rdb, (const char *)b.data, b.len);
        crdtBufFree(&b);
    }
}

static void crdtDeriveFallbackMeta(uint8_t crdt_id, const void *value, uint64_t *out_hlc, uint16_t *out_orig) {
    uint64_t h = 0;
    uint16_t o = 0;
    if (crdt_id == CRDT_TYPE_PNCOUNTER && value) {
        const aaPNCounter *c = (const aaPNCounter *)value;
        crdtMaxHlcUpdate(&h, &o, c->reset_hlc, c->reset_deployment);
        if (c->has_base) crdtMaxHlcUpdate(&h, &o, c->base_hlc, c->base_deployment);
        for (uint16_t i = 0; i < c->num_slots; i++) {
            crdtMaxHlcUpdate(&h, &o, c->slots[i].p_hlc, c->slots[i].deployment_id);
            crdtMaxHlcUpdate(&h, &o, c->slots[i].n_hlc, c->slots[i].deployment_id);
        }
        for (uint16_t i = 0; i < c->num_folded; i++) {
            crdtMaxHlcUpdate(&h, &o, c->folded[i].max_writer_hlc, c->folded[i].deployment_id);
            if (c->folded[i].folded_at_hlc > h) h = c->folded[i].folded_at_hlc;
        }
    } else if (crdt_id == CRDT_TYPE_ORSET && value) {
        const aaORSet *s = (const aaORSet *)value;
        crdtMaxHlcUpdate(&h, &o, s->reset_hlc, s->reset_deployment);
        crdtMaxHlcUpdate(&h, &o, s->base_hlc, s->base_deployment);
        if (s->is_hash && s->u.ht) {
            const aaORHash *ht = s->u.ht;
            for (size_t i = 0; i < ht->num_buckets; i++) {
                for (const aaORHashEntry *e = ht->buckets[i]; e; e = e->next) {
                    for (uint32_t d = 0; d < e->num_dots; d++) {
                        crdtMaxHlcUpdate(&h, &o, e->dots[d].hlc, e->dots[d].deployment_id);
                    }
                    for (uint32_t t = 0; t < e->num_tombs; t++) {
                        crdtMaxHlcUpdate(&h, &o, e->tombs[t].del_hlc, e->tombs[t].del_deployment);
                        crdtMaxHlcUpdate(&h, &o, e->tombs[t].dot_hlc, e->tombs[t].dot_deployment);
                    }
                }
            }
        } else if (!s->is_hash && s->u.is && s->u.is->delta_len > 0) {
            /* Decode compact sparse tail via state codec to avoid duplicating internal layout */
            crdtBuf sb;
            if (orSetEncodeState(s, &sb)) {
                aaORSet *tmp = orSetDecodeState((const char *)sb.data, sb.len);
                crdtBufFree(&sb);
                if (tmp) {
                    if (tmp->is_hash && tmp->u.ht) {
                        crdtDeriveFallbackMeta(CRDT_TYPE_ORSET, tmp, &h, &o);
                    }
                    orSetFree(tmp);
                }
            }
        }
    } else if (crdt_id == CRDT_TYPE_HASH && value) {
        const aaHash *hs = (const aaHash *)value;
        crdtMaxHlcUpdate(&h, &o, hs->reset_hlc, hs->reset_deployment);
        crdtMaxHlcUpdate(&h, &o, hs->base_hlc, hs->base_deployment);
        if (hs->is_dict && hs->u.dict) {
            const aaHashDict *d = hs->u.dict;
            for (size_t i = 0; i < d->num_buckets; i++) {
                for (const aaHashField *f = d->buckets[i]; f; f = f->next) {
                    crdtMaxHlcUpdate(&h, &o, f->tomb_hlc, f->tomb_deployment);
                    crdtMaxHlcUpdate(&h, &o, f->val_hlc, f->val_deployment);
                    crdtMaxHlcUpdate(&h, &o, f->ttl_hlc, f->ttl_deployment);
                    if (f->kind == HF_PN && f->pn) {
                        uint64_t ph = 0; uint16_t po = 0;
                        crdtDeriveFallbackMeta(CRDT_TYPE_PNCOUNTER, f->pn, &ph, &po);
                        crdtMaxHlcUpdate(&h, &o, ph, po);
                    }
                }
            }
        } else if (!hs->is_dict && hs->u.lp && hs->u.lp->used > 0) {
            crdtBuf sb;
            if (aaHashEncodeState(hs, &sb)) {
                crdtReader r;
                crdtReaderInit(&r, sb.data, sb.len);
                uint8_t ver = 0; uint64_t rh = 0, cnt = 0; uint16_t ro = 0;
                if (crdtReadU8(&r, &ver) && crdtReadU64(&r, &rh) && crdtReadU16(&r, &ro) &&
                    crdtReadULEB128(&r, &cnt)) {
                    for (uint64_t i = 0; i < cnt; i++) {
                        const char *fp = NULL, *vp = NULL; size_t fl = 0, vl = 0;
                        uint8_t kind = 0; uint64_t th = 0, vh = 0, ttlh = 0;
                        uint16_t to = 0, vo = 0, ttlo = 0; int64_t exp = -1;
                        if (!crdtReadLenBytes(&r, &fp, &fl) || !crdtReadU8(&r, &kind) ||
                            !crdtReadU64(&r, &th) || !crdtReadU16(&r, &to)) break;
                        crdtMaxHlcUpdate(&h, &o, th, to);
                        if (kind == HF_STR || kind == HF_PN) {
                            if (!crdtReadU64(&r, &vh) || !crdtReadU16(&r, &vo) ||
                                !crdtReadI64(&r, &exp) || !crdtReadU64(&r, &ttlh) ||
                                !crdtReadU16(&r, &ttlo) || !crdtReadLenBytes(&r, &vp, &vl)) break;
                            crdtMaxHlcUpdate(&h, &o, vh, vo);
                            crdtMaxHlcUpdate(&h, &o, ttlh, ttlo);
                        }
                    }
                }
                crdtBufFree(&sb);
            }
        }
    } else if (crdt_id == CRDT_TYPE_ZSET && value) {
        const aaZSet *z = (const aaZSet *)value;
        crdtMaxHlcUpdate(&h, &o, z->reset_hlc, z->reset_deployment);
        for (size_t i = 0; i < z->num_buckets; i++) {
            for (const aaZSetEntry *e = z->buckets[i]; e; e = e->next) {
                crdtMaxHlcUpdate(&h, &o, e->tomb_hlc, e->tomb_deployment);
                if (!e->is_deleted && e->pn) {
                    uint64_t ph = 0;
                    uint16_t po = 0;
                    crdtDeriveFallbackMeta(CRDT_TYPE_PNCOUNTER, e->pn, &ph, &po);
                    crdtMaxHlcUpdate(&h, &o, ph, po);
                }
            }
        }
    }
    *out_hlc = h;
    *out_orig = o;
}

static void crdtCommonAofRewrite(ValkeyModuleIO *io,
                                 ValkeyModuleString *key,
                                 const void *value,
                                 uint8_t crdt_id) {
    if (!io || !key || !value) return;
    ValkeyModuleCtx *ctx = ValkeyModule_GetContextFromIO(io);
    int dbid = ValkeyModule_GetDbIdFromIO(io);
    aaKeyMeta meta = {0};
    if (ctx && dbid >= 0) {
        if (AA_GetKeyAAMetaDb) {
            AA_GetKeyAAMetaDb(ctx, dbid, key, &meta, NULL, NULL);
        } else if (AA_GetKeyAAMeta && dbid == 0) {
            AA_GetKeyAAMeta(ctx, key, &meta, NULL, NULL);
        }
    }
    uint64_t hlc = meta.hlc;
    uint16_t deployment_id = meta.deployment_id;
    if (hlc == 0) crdtDeriveFallbackMeta(crdt_id, value, &hlc, &deployment_id);

    crdtBuf b;
    int ok = 0;
    if (crdt_id == CRDT_TYPE_PNCOUNTER) ok = pnCounterEncodeState((const aaPNCounter *)value, &b);
    else if (crdt_id == CRDT_TYPE_ORSET) ok = orSetEncodeState((const aaORSet *)value, &b);
    else if (crdt_id == CRDT_TYPE_HASH) ok = aaHashEncodeState((const aaHash *)value, &b);
    else if (crdt_id == CRDT_TYPE_ZSET) ok = aaZSetEncodeState((const aaZSet *)value, &b);
    if (!ok) return;

    char hbuf[32];
    snprintf(hbuf, sizeof(hbuf), "%llu", (unsigned long long)hlc);
    ValkeyModule_EmitAOF(io, "AACRDT.REPLAY", "llclsb",
                         (long long)crdt_id,
                         (long long)AA_OP_CRDT_STATE,
                         hbuf,
                         (long long)deployment_id,
                         key,
                         (const char *)b.data,
                         (size_t)b.len);
    crdtBufFree(&b);
}

static void pnAofRewrite(ValkeyModuleIO *aof, ValkeyModuleString *key, void *value) {
    crdtCommonAofRewrite(aof, key, value, CRDT_TYPE_PNCOUNTER);
}
static void orSetAofRewrite(ValkeyModuleIO *aof, ValkeyModuleString *key, void *value) {
    crdtCommonAofRewrite(aof, key, value, CRDT_TYPE_ORSET);
}
static void hashAofRewrite(ValkeyModuleIO *aof, ValkeyModuleString *key, void *value) {
    crdtCommonAofRewrite(aof, key, value, CRDT_TYPE_HASH);
}

static void crdtCommonSlotExportMeta(ValkeyModuleIO *io, void *crdt_val, uint8_t crdt_id) {
    ValkeyModuleString *key = io ? (ValkeyModuleString *)ValkeyModule_GetKeyNameFromIO(io) : NULL;
    if (key && crdt_val) crdtCommonAofRewrite(io, key, crdt_val, crdt_id);
}
static void pnSlotExportMeta(ValkeyModuleIO *io, void *val) {
    crdtCommonSlotExportMeta(io, val, CRDT_TYPE_PNCOUNTER);
}
static void orSetSlotExportMeta(ValkeyModuleIO *io, void *val) {
    crdtCommonSlotExportMeta(io, val, CRDT_TYPE_ORSET);
}
static void hashSlotExportMeta(ValkeyModuleIO *io, void *val) {
    crdtCommonSlotExportMeta(io, val, CRDT_TYPE_HASH);
}
static void zsetAofRewrite(ValkeyModuleIO *aof, ValkeyModuleString *key, void *value) {
    crdtCommonAofRewrite(aof, key, value, CRDT_TYPE_ZSET);
}
static void zsetSlotExportMeta(ValkeyModuleIO *io, void *val) {
    crdtCommonSlotExportMeta(io, val, CRDT_TYPE_ZSET);
}

static size_t pnMemUsage(const void *value) { return pnCounterMemUsage((const aaPNCounter *)value); }
static void pnFree(void *value) { pnCounterFree((aaPNCounter *)value); }
static void *pnCopy(ValkeyModuleString *fk, ValkeyModuleString *tk, const void *val) {
    VALKEYMODULE_NOT_USED(fk);
    VALKEYMODULE_NOT_USED(tk);
    return pnCounterClone((const aaPNCounter *)val);
}
static void *pnCopy2(ValkeyModuleKeyOptCtx *ctx, const void *val) {
    VALKEYMODULE_NOT_USED(ctx);
    return pnCounterClone((const aaPNCounter *)val);
}

static void *orSetRdbLoad(ValkeyModuleIO *rdb, int encver) {
    if (encver != 0) return NULL;
    size_t len = 0;
    char *buf = ValkeyModule_LoadStringBuffer(rdb, &len);
    if (!buf) return NULL;
    aaORSet *s = orSetDecodeState(buf, len);
    ValkeyModule_Free(buf);
    return s;
}

static void orSetRdbSave(ValkeyModuleIO *rdb, void *value) {
    crdtBuf b;
    if (orSetEncodeState((const aaORSet *)value, &b)) {
        ValkeyModule_SaveStringBuffer(rdb, (const char *)b.data, b.len);
        crdtBufFree(&b);
    }
}

static size_t orSetMem(const void *value) { return orSetMemUsage((const aaORSet *)value); }
static void orSetFreeWrap(void *value) { orSetFree((aaORSet *)value); }
static void *orSetCopy(ValkeyModuleString *fk, ValkeyModuleString *tk, const void *val) {
    VALKEYMODULE_NOT_USED(fk);
    VALKEYMODULE_NOT_USED(tk);
    return orSetClone((const aaORSet *)val);
}
static void *orSetCopy2(ValkeyModuleKeyOptCtx *ctx, const void *val) {
    VALKEYMODULE_NOT_USED(ctx);
    return orSetClone((const aaORSet *)val);
}

static void *hashRdbLoad(ValkeyModuleIO *rdb, int encver) {
    if (encver != 0) return NULL;
    size_t len = 0;
    char *buf = ValkeyModule_LoadStringBuffer(rdb, &len);
    if (!buf) return NULL;
    aaHash *h = aaHashDecodeState(buf, len);
    ValkeyModule_Free(buf);
    return h;
}

static void hashRdbSave(ValkeyModuleIO *rdb, void *value) {
    crdtBuf b;
    if (aaHashEncodeState((const aaHash *)value, &b)) {
        ValkeyModule_SaveStringBuffer(rdb, (const char *)b.data, b.len);
        crdtBufFree(&b);
    }
}

static size_t hashMem(const void *value) { return aaHashMemUsage((const aaHash *)value); }
static void hashFreeWrap(void *value) { aaHashFree((aaHash *)value); }
static void *hashCopy(ValkeyModuleString *fk, ValkeyModuleString *tk, const void *val) {
    VALKEYMODULE_NOT_USED(fk);
    VALKEYMODULE_NOT_USED(tk);
    return aaHashClone((const aaHash *)val);
}
static void *hashCopy2(ValkeyModuleKeyOptCtx *ctx, const void *val) {
    VALKEYMODULE_NOT_USED(ctx);
    return aaHashClone((const aaHash *)val);
}

static void *zsetRdbLoad(ValkeyModuleIO *rdb, int encver) {
    if (encver != 0) return NULL;
    size_t len = 0;
    char *buf = ValkeyModule_LoadStringBuffer(rdb, &len);
    if (!buf) return NULL;
    aaZSet *z = aaZSetDecodeState(buf, len);
    ValkeyModule_Free(buf);
    return z;
}

static void zsetRdbSave(ValkeyModuleIO *rdb, void *value) {
    crdtBuf b;
    if (aaZSetEncodeState((const aaZSet *)value, &b)) {
        ValkeyModule_SaveStringBuffer(rdb, (const char *)b.data, b.len);
        crdtBufFree(&b);
    }
}

static size_t zsetMem(const void *value) { return aaZSetMemUsage((const aaZSet *)value); }
static void zsetFreeWrap(void *value) { aaZSetFree((aaZSet *)value); }
static void *zsetCopy(ValkeyModuleString *fk, ValkeyModuleString *tk, const void *val) {
    VALKEYMODULE_NOT_USED(fk);
    VALKEYMODULE_NOT_USED(tk);
    return aaZSetClone((const aaZSet *)val);
}
static void *zsetCopy2(ValkeyModuleKeyOptCtx *ctx, const void *val) {
    VALKEYMODULE_NOT_USED(ctx);
    return aaZSetClone((const aaZSet *)val);
}

/* ======================== PN-Counter CRDT Handlers ======================== */

static int pnInterceptCmd(ValkeyModuleCtx *ctx,
                          ValkeyModuleKey *key,
                          ValkeyModuleString **argv,
                          int argc,
                          uint64_t hlc,
                          uint16_t deployment_id,
                          uint64_t failover_epoch,
                          const char *origin_replid,
                          ValkeyModuleString **out_delta_frame) {
    *out_delta_frame = NULL;
    if (argc < 2) {
        ValkeyModule_WrongArity(ctx);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    int is_get = strEqCase(argv[0], "GET");
    int ktype = ValkeyModule_KeyType(key);

    if (is_get) {
        if (ktype != VALKEYMODULE_KEYTYPE_MODULE || ValkeyModule_ModuleTypeGetType(key) != PNType) {
            return AA_INTERCEPT_PASSTHROUGH;
        }
        if (argc != 2) {
            ValkeyModule_WrongArity(ctx);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        aaPNCounter *c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
        char buf[128];
        size_t len = pnCounterFormatValue(c, buf, sizeof(buf));
        if (len == 0) {
            ValkeyModule_ReplyWithError(ctx, "ERR increment or decrement would overflow");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        ValkeyModule_ReplyWithStringBuffer(ctx, buf, len);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    int is_incr = strEqCase(argv[0], "INCR");
    int is_decr = strEqCase(argv[0], "DECR");
    int is_incrby = strEqCase(argv[0], "INCRBY");
    int is_decrby = strEqCase(argv[0], "DECRBY");
    int is_float = strEqCase(argv[0], "INCRBYFLOAT");

    if ((is_incr || is_decr) && argc != 2) {
        ValkeyModule_WrongArity(ctx);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if ((is_incrby || is_decrby || is_float) && argc != 3) {
        ValkeyModule_WrongArity(ctx);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    long long delta_ll = 1;
    if (is_decr) delta_ll = -1;
    if (is_incrby || is_decrby) {
        if (ValkeyModule_StringToLongLong(argv[2], &delta_ll) != VALKEYMODULE_OK) {
            ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (is_decrby) {
            if (delta_ll == LLONG_MIN) {
                ValkeyModule_ReplyWithError(ctx, "ERR decrement would overflow");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            delta_ll = -delta_ll;
        }
    }

    if (ktype != VALKEYMODULE_KEYTYPE_EMPTY &&
        ktype != VALKEYMODULE_KEYTYPE_STRING &&
        !(ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == PNType)) {
        ValkeyModule_ReplyWithError(ctx, VALKEYMODULE_ERRORMSG_WRONGTYPE);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    aaPNCounter *c = NULL;
    int promoted_from_string = 0;
    mstime_t saved_exp = VALKEYMODULE_NO_EXPIRE;
    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    uint16_t tomb_orig = 0;
    uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);

    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY) {
        c = pnCounterCreate();
        if (tomb_hlc > 0) pnCounterOnReset(c, tomb_hlc, tomb_orig);
    } else if (ktype == VALKEYMODULE_KEYTYPE_STRING) {
        size_t slen = 0;
        const char *sptr = ValkeyModule_StringDMA(key, &slen, VALKEYMODULE_READ);
        aaKeyMeta base_meta = {0};
        if (AA_GetKeyAAMeta) AA_GetKeyAAMeta(ctx, argv[1], &base_meta, NULL, NULL);
        saved_exp = ValkeyModule_GetAbsExpire(key);

        c = pnCounterCreate();
        if (!pnCounterInitFromString(c, sptr, slen, base_meta.hlc, base_meta.deployment_id, is_float)) {
            pnCounterFree(c);
            ValkeyModule_ReplyWithError(ctx, is_float ? "ERR value is not a valid float"
                                                     : "ERR value is not an integer or out of range");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        promoted_from_string = 1;
    } else {
        c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
    }

    crdtBuf delta_buf;
    crdtBufInit(&delta_buf);
    const char *err_msg = NULL;
    int ok = 0;
    if (is_float) {
        size_t flen = 0;
        const char *fptr = ValkeyModule_StringPtrLen(argv[2], &flen);
        ok = pnCounterApplyFloatStr(c, fptr, flen, hlc, deployment_id, failover_epoch, replid_tag, &delta_buf, &err_msg);
    } else {
        ok = pnCounterApplyInt(c, (int64_t)delta_ll, hlc, deployment_id, failover_epoch, replid_tag, &delta_buf, &err_msg);
    }

    if (!ok) {
        crdtBufFree(&delta_buf);
        if (ktype == VALKEYMODULE_KEYTYPE_EMPTY || promoted_from_string) pnCounterFree(c);
        ValkeyModule_ReplyWithErrorFormat(ctx, "ERR %s", err_msg ? err_msg : "counter error");
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY || promoted_from_string) {
        ValkeyModule_ModuleTypeSetValue(key, PNType, c);
        if (saved_exp != VALKEYMODULE_NO_EXPIRE) ValkeyModule_SetAbsExpire(key, saved_exp);
    }
    stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_PNCOUNTER);
    ValkeyModule_SignalModifiedKey(ctx, argv[1]);

    char outbuf[128];
    size_t outlen = pnCounterFormatValue(c, outbuf, sizeof(outbuf));
    if (is_float) {
        ValkeyModule_ReplyWithStringBuffer(ctx, outbuf, outlen);
    } else {
        int64_t iv = 0;
        pnParseInt64(outbuf, outlen, &iv);
        ValkeyModule_ReplyWithLongLong(ctx, (long long)iv);
    }

    if (promoted_from_string) {
        crdtBuf st;
        pnCounterEncodeState(c, &st);
        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)st.data, st.len);
        crdtBufFree(&st);
    } else {
        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta_buf.data, delta_buf.len);
    }
    crdtBufFree(&delta_buf);
    return promoted_from_string ? AA_INTERCEPT_EMIT_STATE : AA_INTERCEPT_EMIT_DELTA;
}

static int pnMergeImpl(ValkeyModuleCtx *ctx,
                       ValkeyModuleKey *key,
                       const char *payload,
                       size_t payload_len,
                       uint64_t remote_hlc,
                       uint16_t remote_deployment,
                       uint64_t failover_epoch,
                       const char *origin_replid,
                       int is_state) {
    int ktype = ValkeyModule_KeyType(key);
    ValkeyModuleString *key_name = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
    aaKeyMeta cur_meta = {0};
    uint64_t tomb_hlc = 0;
    uint16_t tomb_deployment = 0;
    if (AA_GetKeyAAMeta && key_name) {
        AA_GetKeyAAMeta(ctx, key_name, &cur_meta, &tomb_hlc, &tomb_deployment);
    }

    int is_pn_archive = (!is_state && payload_len >= 1 && (uint8_t)payload[0] == PN_DELTA_OP_ARCHIVE);
    if (is_pn_archive) {
        /* OP_ARCHIVE only compacts an existing live PN-Counter; never resurrect or promote LWW meta. */
        if (ktype != VALKEYMODULE_KEYTYPE_MODULE || ValkeyModule_ModuleTypeGetType(key) != PNType) {
            return VALKEYMODULE_OK;
        }
        aaPNCounter *c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
        uint64_t replid_tag = crdtReplidTag64(origin_replid);
        int changed = pnCounterMergeDelta(c, payload, payload_len, remote_hlc, remote_deployment,
                                          failover_epoch, replid_tag);
        if (changed < 0) return VALKEYMODULE_ERR;
        if (changed && key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
        return VALKEYMODULE_OK;
    }

    aaPNCounter *c = NULL;
    int created_new = 0;
    mstime_t saved_exp = VALKEYMODULE_NO_EXPIRE;

    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY) {
        if (tomb_hlc != 0 && aaHlcCompare(remote_hlc, remote_deployment, tomb_hlc, tomb_deployment) <= 0) {
            return VALKEYMODULE_OK; /* Tombstone (rank 3) beats CRDT (rank 2) on equal tie. */
        }
        c = pnCounterCreate();
        if (tomb_hlc != 0) pnCounterOnReset(c, tomb_hlc, tomb_deployment);
        created_new = 1;
    } else if (ktype == VALKEYMODULE_KEYTYPE_STRING) {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        if (cmp < 0) {
            return VALKEYMODULE_OK; /* Lost whole-key LWW to newer SET */
        }
        saved_exp = ValkeyModule_GetAbsExpire(key);
        c = pnCounterCreate();
        if (is_state) {
            aaPNCounter *src = pnCounterDecodeState(payload, payload_len);
            if (!src) {
                pnCounterFree(c);
                return VALKEYMODULE_ERR;
            }
            /* Only reset if local SET happened strictly AFTER src's base (and cmp > 0;
             * on cmp == 0, CRDT rank 2 beats LIVE_STR rank 1). */
            if (cmp > 0 &&
                (!src->has_base ||
                 aaHlcCompare(cur_meta.hlc, cur_meta.deployment_id, src->base_hlc, src->base_deployment) > 0)) {
                pnCounterOnReset(c, cur_meta.hlc, cur_meta.deployment_id);
            }
            int mres = pnCounterMergeObject(c, src);
            pnCounterFree(src);
            if (mres < 0) {
                pnCounterFree(c);
                return VALKEYMODULE_ERR;
            }
            ValkeyModule_ModuleTypeSetValue(key, PNType, c);
            if (saved_exp != VALKEYMODULE_NO_EXPIRE) ValkeyModule_SetAbsExpire(key, saved_exp);
            stampCrdtMeta(key, remote_hlc, remote_deployment, CRDT_TYPE_PNCOUNTER);
            if (key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
            return VALKEYMODULE_OK;
        } else {
            /* OP_CRDT_DELTA never saw local SET@cur_meta.hlc; reset only when cmp > 0. */
            if (cmp > 0) pnCounterOnReset(c, cur_meta.hlc, cur_meta.deployment_id);
        }
        created_new = 1;
    } else if (ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == PNType) {
        c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
    } else {
        /* Different CRDT type or non-string native type: CRDT (rank 2) > LIVE_STR (rank 1),
         * and higher crdt_type_id wins on equal (hlc, deployment_id) CRDT clash. */
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint8_t cur_crdt_id = (uint8_t)(cur_meta.flags & AA_KEY_CRDT_TYPE_MASK);
        if (cmp < 0) {
            return VALKEYMODULE_OK;
        }
        if (cmp == 0 && cur_crdt_id != 0 && CRDT_TYPE_PNCOUNTER <= cur_crdt_id) {
            return VALKEYMODULE_OK;
        }
        c = pnCounterCreate();
        if (cmp > 0) pnCounterOnReset(c, cur_meta.hlc, cur_meta.deployment_id);
        created_new = 1;
    }

    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    int changed = is_state ? pnCounterMergeState(c, payload, payload_len, remote_hlc, remote_deployment)
                           : pnCounterMergeDelta(c, payload, payload_len, remote_hlc, remote_deployment,
                                                 failover_epoch, replid_tag);
    if (changed < 0) {
        if (created_new) pnCounterFree(c);
        return VALKEYMODULE_ERR;
    }
    if (created_new) {
        if (pnCounterIsEmptyAfterReset(c)) {
            pnCounterFree(c);
            return VALKEYMODULE_OK;
        }
        ValkeyModule_ModuleTypeSetValue(key, PNType, c);
        if (saved_exp != VALKEYMODULE_NO_EXPIRE) ValkeyModule_SetAbsExpire(key, saved_exp);
    }
    if (changed || created_new) {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint64_t new_hlc = (cmp > 0) ? remote_hlc : cur_meta.hlc;
        uint16_t new_deployment = (cmp > 0) ? remote_deployment : cur_meta.deployment_id;
        stampCrdtMeta(key, new_hlc, new_deployment, CRDT_TYPE_PNCOUNTER);
        if (key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
    }
    return VALKEYMODULE_OK;
}

static int pnMergeDelta(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, const char *d, size_t l,
                        uint64_t h, uint16_t r, uint64_t epoch, const char *replid) {
    return pnMergeImpl(ctx, key, d, l, h, r, epoch, replid, 0);
}
static int pnMergeState(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, const char *s, size_t l,
                        uint64_t h, uint16_t r, uint64_t epoch, const char *replid) {
    return pnMergeImpl(ctx, key, s, l, h, r, epoch, replid, 1);
}

typedef struct vmGcAdaptCtx {
    const ValkeyModuleAAGcHorizon *horizon;
    uint8_t crdt_type_id;
} vmGcAdaptCtx;

static uint64_t vmAdaptQueryDeployment(const void *ctx, uint16_t deployment_id) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->query_deployment)
               ? ac->horizon->query_deployment(ac->horizon->ctx, deployment_id)
               : 0;
}
static uint64_t vmAdaptQueryGlobalFloor(const void *ctx) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->query_global_floor)
               ? ac->horizon->query_global_floor(ac->horizon->ctx)
               : 0;
}
static uint64_t vmAdaptQueryWriterRetired(const void *ctx,
                                          uint16_t deployment_id,
                                          uint64_t writer_epoch,
                                          uint64_t replid_tag) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->query_writer_retired)
               ? ac->horizon->query_writer_retired(ac->horizon->ctx, deployment_id, writer_epoch, replid_tag)
               : 0;
}
static int vmAdaptIsCanonicalFolder(const void *ctx) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->is_canonical_folder)
               ? ac->horizon->is_canonical_folder(ac->horizon->ctx)
               : 0;
}
static int vmAdaptIsCanonicalForWriter(const void *ctx,
                                       uint16_t deployment_id,
                                       uint64_t writer_epoch,
                                       uint64_t replid_tag) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->is_canonical_for_writer)
               ? ac->horizon->is_canonical_for_writer(ac->horizon->ctx, deployment_id, writer_epoch, replid_tag)
               : 0;
}
static void vmAdaptMarkFoldIncomplete(const void *ctx) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    if (ac && ac->horizon && ac->horizon->mark_fold_incomplete) {
        ac->horizon->mark_fold_incomplete();
    }
}
static int vmAdaptAllocFoldHlc(const void *ctx, uint64_t *out_fold_hlc) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    return (ac && ac->horizon && ac->horizon->alloc_fold_hlc)
               ? ac->horizon->alloc_fold_hlc(ac->horizon->ctx, out_fold_hlc)
               : -1;
}
static int vmAdaptEmitArchiveDelta(const void *ctx,
                                   const char *delta,
                                   size_t delta_len,
                                   uint64_t fold_hlc) {
    const vmGcAdaptCtx *ac = (const vmGcAdaptCtx *)ctx;
    if (!ac || !ac->horizon || !ac->horizon->emit_archive_delta) return -1;
    /* Pass (0, NULL, 0) so core module.c adapter supplies per-key {dbid, key, key_len}. */
    return ac->horizon->emit_archive_delta(ac->horizon->ctx, 0, NULL, 0,
                                             ac->crdt_type_id, delta, delta_len, fold_hlc);
}

static size_t pnGcCB(void *val, const ValkeyModuleAAGcHorizon *horizon) {
    if (!val || !horizon) return 0;
    vmGcAdaptCtx ac = {.horizon = horizon, .crdt_type_id = CRDT_TYPE_PNCOUNTER};
    aaPNCounterGcOps ops = {
        .query_global_floor = horizon->query_global_floor ? vmAdaptQueryGlobalFloor : NULL,
        .query_writer_retired = horizon->query_writer_retired ? vmAdaptQueryWriterRetired : NULL,
        .is_canonical_folder = horizon->is_canonical_folder ? vmAdaptIsCanonicalFolder : NULL,
        .is_canonical_for_writer = horizon->is_canonical_for_writer ? vmAdaptIsCanonicalForWriter : NULL,
        .alloc_fold_hlc = horizon->alloc_fold_hlc ? vmAdaptAllocFoldHlc : NULL,
        .emit_archive_delta = horizon->emit_archive_delta ? vmAdaptEmitArchiveDelta : NULL,
        .mark_fold_incomplete = horizon->mark_fold_incomplete ? vmAdaptMarkFoldIncomplete : NULL,
        .ctx = &ac,
    };
    return pnCounterGcArchive((aaPNCounter *)val, &ops);
}
static int pnOnTombstoneReset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, uint64_t del_hlc,
                              uint16_t remote_deployment, uint64_t epoch, const char *replid) {
    VALKEYMODULE_NOT_USED(epoch);
    VALKEYMODULE_NOT_USED(replid);
    if (ValkeyModule_ModuleTypeGetType(key) != PNType) return VALKEYMODULE_OK;
    aaPNCounter *c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
    /* Guard > 0 so a fail-closed (-1) reset is never treated as truthy. */
    if (pnCounterOnReset(c, del_hlc, remote_deployment) > 0) {
        ValkeyModuleString *kn = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
        if (pnCounterIsEmptyAfterReset(c)) {
            ValkeyModule_DeleteKey(key);
        }
        if (kn) ValkeyModule_SignalModifiedKey(ctx, kn);
    }
    return VALKEYMODULE_OK;
}
static int pnEncodeStateCB(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out_state) {
    if (ValkeyModule_ModuleTypeGetType(key) != PNType) return VALKEYMODULE_ERR;
    aaPNCounter *c = (aaPNCounter *)ValkeyModule_ModuleTypeGetValue(key);
    crdtBuf b;
    if (!pnCounterEncodeState(c, &b)) return VALKEYMODULE_ERR;
    *out_state = ValkeyModule_CreateString(ctx, (const char *)b.data, b.len);
    crdtBufFree(&b);
    return VALKEYMODULE_OK;
}

/* ========================= OR-Set CRDT Handlers =========================== */

static int orSetInterceptCmd(ValkeyModuleCtx *ctx,
                             ValkeyModuleKey *key,
                             ValkeyModuleString **argv,
                             int argc,
                             uint64_t hlc,
                             uint16_t deployment_id,
                             uint64_t failover_epoch,
                             const char *origin_replid,
                             ValkeyModuleString **out_delta_frame) {
    *out_delta_frame = NULL;
    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    if (argc < 2) {
        ValkeyModule_WrongArity(ctx);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    int ktype = ValkeyModule_KeyType(key);
    if (ktype != VALKEYMODULE_KEYTYPE_EMPTY &&
        !(ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == ORSetType)) {
        ValkeyModule_ReplyWithError(ctx, VALKEYMODULE_ERRORMSG_WRONGTYPE);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    aaORSet *s = (ktype == VALKEYMODULE_KEYTYPE_EMPTY) ? NULL : (aaORSet *)ValkeyModule_ModuleTypeGetValue(key);

    if (strEqCase(argv[0], "SCARD")) {
        if (argc != 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        ValkeyModule_ReplyWithLongLong(ctx, (long long)orSetCard(s));
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "SISMEMBER")) {
        if (argc != 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t ml = 0; const char *mp = ValkeyModule_StringPtrLen(argv[2], &ml);
        ValkeyModule_ReplyWithLongLong(ctx, orSetIsMember(s, mp, ml));
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "SMISMEMBER")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        ValkeyModule_ReplyWithArray(ctx, argc - 2);
        for (int i = 2; i < argc; i++) {
            size_t ml = 0; const char *mp = ValkeyModule_StringPtrLen(argv[i], &ml);
            ValkeyModule_ReplyWithLongLong(ctx, orSetIsMember(s, mp, ml));
        }
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "SMEMBERS")) {
        if (argc != 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        aaORMemberSlice *list = NULL;
        size_t n = orSetMembers(s, &list);
        ValkeyModule_ReplyWithSet(ctx, (long)n);
        for (size_t i = 0; i < n; i++) {
            ValkeyModule_ReplyWithStringBuffer(ctx, list[i].ptr, list[i].len);
        }
        orSetFreeMembersList(list, n);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "SRANDMEMBER")) {
        if (argc < 2 || argc > 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        long long cnt = 1;
        int has_cnt = (argc == 3);
        if (has_cnt && ValkeyModule_StringToLongLong(argv[2], &cnt) != VALKEYMODULE_OK) {
            ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        aaORMemberSlice *list = NULL;
        size_t n = orSetMembers(s, &list);
        if (!has_cnt) {
            if (n == 0) ValkeyModule_ReplyWithNull(ctx);
            else ValkeyModule_ReplyWithStringBuffer(ctx, list[0].ptr, list[0].len);
        } else if (cnt == 0 || n == 0) {
            ValkeyModule_ReplyWithEmptyArray(ctx);
        } else {
            size_t out_n = (cnt > 0 && (size_t)cnt < n) ? (size_t)cnt : (cnt < 0 ? (size_t)(-cnt) : n);
            ValkeyModule_ReplyWithArray(ctx, (long)out_n);
            for (size_t i = 0; i < out_n; i++) {
                size_t idx = (cnt < 0) ? (i % n) : i;
                ValkeyModule_ReplyWithStringBuffer(ctx, list[idx].ptr, list[idx].len);
            }
        }
        orSetFreeMembersList(list, n);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "SADD")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t n = (size_t)(argc - 2);
        const char **ptrs = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *lens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) ptrs[i] = ValkeyModule_StringPtrLen(argv[2 + i], &lens[i]);

        int created_new = 0;
        if (!s) {
            s = orSetCreate();
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0) orSetOnReset(s, tomb_hlc, tomb_orig);
            created_new = 1;
        }
        crdtBuf delta;
        crdtBufInit(&delta);
        int added = orSetLocalAdd(s, ptrs, lens, n, hlc, deployment_id, failover_epoch, replid_tag, &delta);
        ValkeyModule_Free(ptrs);
        ValkeyModule_Free(lens);

        if (created_new) ValkeyModule_ModuleTypeSetValue(key, ORSetType, s);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ORSET);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        ValkeyModule_ReplyWithLongLong(ctx, added);

        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "SREM")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        if (!s) {
            ValkeyModule_ReplyWithLongLong(ctx, 0);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)(argc - 2);
        const char **ptrs = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *lens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) ptrs[i] = ValkeyModule_StringPtrLen(argv[2 + i], &lens[i]);
        crdtBuf delta;
        crdtBufInit(&delta);
        int rem = orSetLocalRem(s, ptrs, lens, n, hlc, deployment_id, failover_epoch, replid_tag, &delta);
        ValkeyModule_Free(ptrs);
        ValkeyModule_Free(lens);

        ValkeyModule_ReplyWithLongLong(ctx, rem);
        if (rem > 0) {
            stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ORSET);
            ValkeyModule_SignalModifiedKey(ctx, argv[1]);
            *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
            crdtBufFree(&delta);
            return AA_INTERCEPT_EMIT_DELTA;
        }
        crdtBufFree(&delta);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "SPOP")) {
        if (argc < 2 || argc > 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        long long cnt = 1;
        int has_cnt = (argc == 3);
        if (has_cnt && (ValkeyModule_StringToLongLong(argv[2], &cnt) != VALKEYMODULE_OK || cnt < 0)) {
            ValkeyModule_ReplyWithError(ctx, "ERR value is out of range, must be positive");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (!s || orSetCard(s) == 0 || (has_cnt && cnt == 0)) {
            if (has_cnt) ValkeyModule_ReplyWithEmptyArray(ctx);
            else ValkeyModule_ReplyWithNull(ctx);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        aaORMemberSlice *popped = NULL;
        size_t pn = 0;
        crdtBuf delta;
        crdtBufInit(&delta);
        orSetLocalPop(s, (size_t)cnt, hlc, deployment_id, failover_epoch, replid_tag, &popped, &pn, &delta);
        if (!has_cnt) {
            if (pn == 0) ValkeyModule_ReplyWithNull(ctx);
            else ValkeyModule_ReplyWithStringBuffer(ctx, popped[0].ptr, popped[0].len);
        } else {
            ValkeyModule_ReplyWithArray(ctx, (long)pn);
            for (size_t i = 0; i < pn; i++) {
                ValkeyModule_ReplyWithStringBuffer(ctx, popped[i].ptr, popped[i].len);
            }
        }
        orSetFreeMembersList(popped, pn);
        if (pn > 0) {
            stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ORSET);
            ValkeyModule_SignalModifiedKey(ctx, argv[1]);
            *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
            crdtBufFree(&delta);
            return AA_INTERCEPT_EMIT_DELTA;
        }
        crdtBufFree(&delta);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    return AA_INTERCEPT_PASSTHROUGH;
}

static int orSetMergeImpl(ValkeyModuleCtx *ctx,
                          ValkeyModuleKey *key,
                          const char *payload,
                          size_t payload_len,
                          uint64_t remote_hlc,
                          uint16_t remote_deployment,
                          uint64_t failover_epoch,
                          const char *origin_replid,
                          int is_state) {
    int ktype = ValkeyModule_KeyType(key);
    ValkeyModuleString *key_name = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
    aaKeyMeta cur_meta = {0};
    uint64_t tomb_hlc = 0;
    uint16_t tomb_orig = 0;
    if (AA_GetKeyAAMeta && key_name) {
        AA_GetKeyAAMeta(ctx, key_name, &cur_meta, &tomb_hlc, &tomb_orig);
    }

    aaORSet *s = NULL;
    int created_new = 0;
    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY) {
        if (tomb_hlc != 0 && aaHlcCompare(remote_hlc, remote_deployment, tomb_hlc, tomb_orig) <= 0) {
            return VALKEYMODULE_OK;
        }
        s = orSetCreate();
        if (tomb_hlc != 0) orSetOnReset(s, tomb_hlc, tomb_orig);
        created_new = 1;
    } else if (ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == ORSetType) {
        s = (aaORSet *)ValkeyModule_ModuleTypeGetValue(key);
    } else {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint8_t cur_crdt_id = (uint8_t)(cur_meta.flags & AA_KEY_CRDT_TYPE_MASK);
        if (cmp < 0) {
            return VALKEYMODULE_OK;
        }
        if (cmp == 0 && cur_crdt_id != 0 && CRDT_TYPE_ORSET <= cur_crdt_id) {
            return VALKEYMODULE_OK;
        }
        s = orSetCreate();
        if (cmp > 0) orSetOnReset(s, cur_meta.hlc, cur_meta.deployment_id);
        created_new = 1;
    }

    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    int changed = is_state ? orSetMergeState(s, payload, payload_len, remote_hlc, remote_deployment)
                           : orSetMergeDelta(s, payload, payload_len, remote_hlc, remote_deployment,
                                             failover_epoch, replid_tag);
    if (changed < 0) {
        if (created_new) orSetFree(s);
        return VALKEYMODULE_ERR;
    }
    if (created_new) {
        if (orSetIsLogicallyEmpty(s) && !orSetHasPendingTombstones(s)) {
            orSetFree(s);
            return VALKEYMODULE_OK;
        }
        ValkeyModule_ModuleTypeSetValue(key, ORSetType, s);
    }
    if (changed || created_new) {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint64_t nh = (cmp > 0) ? remote_hlc : cur_meta.hlc;
        uint16_t no = (cmp > 0) ? remote_deployment : cur_meta.deployment_id;
        stampCrdtMeta(key, nh, no, CRDT_TYPE_ORSET);
        if (key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
    }
    return VALKEYMODULE_OK;
}

static int orSetMergeDeltaCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *d, size_t l,
                             uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return orSetMergeImpl(c, k, d, l, h, o, epoch, replid, 0);
}
static int orSetMergeStateCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *s, size_t l,
                             uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return orSetMergeImpl(c, k, s, l, h, o, epoch, replid, 1);
}
static size_t orSetGcCB(void *val, const ValkeyModuleAAGcHorizon *horizon) {
    if (!horizon || !horizon->query_deployment) return 0;
    return orSetGcTombstones((aaORSet *)val, horizon->query_deployment, horizon->ctx);
}
static int orSetOnTombstoneReset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, uint64_t del_hlc,
                                 uint16_t remote_deployment, uint64_t epoch, const char *replid) {
    VALKEYMODULE_NOT_USED(epoch);
    VALKEYMODULE_NOT_USED(replid);
    if (ValkeyModule_ModuleTypeGetType(key) != ORSetType) return VALKEYMODULE_OK;
    aaORSet *s = (aaORSet *)ValkeyModule_ModuleTypeGetValue(key);
    /* Guard > 0 so a fail-closed (-1) reset is never treated as truthy. */
    if (orSetOnReset(s, del_hlc, remote_deployment) > 0) {
        ValkeyModuleString *kn = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
        if (orSetIsLogicallyEmpty(s) && !orSetHasPendingTombstones(s)) {
            ValkeyModule_DeleteKey(key);
        }
        if (kn) ValkeyModule_SignalModifiedKey(ctx, kn);
    }
    return VALKEYMODULE_OK;
}
static int orSetEncodeStateCB(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out_state) {
    if (ValkeyModule_ModuleTypeGetType(key) != ORSetType) return VALKEYMODULE_ERR;
    aaORSet *s = (aaORSet *)ValkeyModule_ModuleTypeGetValue(key);
    crdtBuf b;
    if (!orSetEncodeState(s, &b)) return VALKEYMODULE_ERR;
    *out_state = ValkeyModule_CreateString(ctx, (const char *)b.data, b.len);
    crdtBufFree(&b);
    return VALKEYMODULE_OK;
}

/* ========================= Hash CRDT Handlers ============================= */

static int hashInterceptCmd(ValkeyModuleCtx *ctx,
                            ValkeyModuleKey *key,
                            ValkeyModuleString **argv,
                            int argc,
                            uint64_t hlc,
                            uint16_t deployment_id,
                            uint64_t failover_epoch,
                            const char *origin_replid,
                            ValkeyModuleString **out_delta_frame) {
    *out_delta_frame = NULL;
    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    if (argc < 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }

    int ktype = ValkeyModule_KeyType(key);
    if (ktype != VALKEYMODULE_KEYTYPE_EMPTY &&
        !(ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == HashType)) {
        ValkeyModule_ReplyWithError(ctx, VALKEYMODULE_ERRORMSG_WRONGTYPE);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    aaHash *h = (ktype == VALKEYMODULE_KEYTYPE_EMPTY) ? NULL : (aaHash *)ValkeyModule_ModuleTypeGetValue(key);
    int64_t now_ms = (int64_t)ValkeyModule_Milliseconds();

    if (strEqCase(argv[0], "HLEN")) {
        if (argc != 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        ValkeyModule_ReplyWithLongLong(ctx, (long long)aaHashLen(h, now_ms));
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "HEXISTS")) {
        if (argc != 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t fl = 0; const char *fp = ValkeyModule_StringPtrLen(argv[2], &fl);
        ValkeyModule_ReplyWithLongLong(ctx, aaHashExists(h, fp, fl, now_ms));
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "HGET")) {
        if (argc != 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t fl = 0; const char *fp = ValkeyModule_StringPtrLen(argv[2], &fl);
        char *val = NULL; size_t vl = 0;
        if (aaHashGet(h, fp, fl, now_ms, &val, &vl)) {
            ValkeyModule_ReplyWithStringBuffer(ctx, val, vl);
            crdt_free(val);
        } else {
            ValkeyModule_ReplyWithNull(ctx);
        }
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "HMGET")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        ValkeyModule_ReplyWithArray(ctx, argc - 2);
        for (int i = 2; i < argc; i++) {
            size_t fl = 0; const char *fp = ValkeyModule_StringPtrLen(argv[i], &fl);
            char *val = NULL; size_t vl = 0;
            if (aaHashGet(h, fp, fl, now_ms, &val, &vl)) {
                ValkeyModule_ReplyWithStringBuffer(ctx, val, vl);
                crdt_free(val);
            } else {
                ValkeyModule_ReplyWithNull(ctx);
            }
        }
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "HGETALL") || strEqCase(argv[0], "HKEYS") || strEqCase(argv[0], "HVALS")) {
        if (argc != 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        int is_all = strEqCase(argv[0], "HGETALL");
        int is_keys = strEqCase(argv[0], "HKEYS");
        aaHashPair *pairs = NULL;
        size_t np = aaHashGetAll(h, now_ms, &pairs);
        if (is_all) {
            ValkeyModule_ReplyWithMap(ctx, (long)np);
            for (size_t i = 0; i < np; i++) {
                ValkeyModule_ReplyWithStringBuffer(ctx, pairs[i].field, pairs[i].field_len);
                ValkeyModule_ReplyWithStringBuffer(ctx, pairs[i].val, pairs[i].val_len);
            }
        } else {
            ValkeyModule_ReplyWithArray(ctx, (long)np);
            for (size_t i = 0; i < np; i++) {
                if (is_keys) ValkeyModule_ReplyWithStringBuffer(ctx, pairs[i].field, pairs[i].field_len);
                else ValkeyModule_ReplyWithStringBuffer(ctx, pairs[i].val, pairs[i].val_len);
            }
        }
        aaHashFreePairs(pairs, np);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    if (strEqCase(argv[0], "HTTL") || strEqCase(argv[0], "HPTTL")) {
        int in_ms = strEqCase(argv[0], "HPTTL");
        if (argc < 5 || !strEqCase(argv[2], "FIELDS")) {
            ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        long long nf = 0;
        if (ValkeyModule_StringToLongLong(argv[3], &nf) != VALKEYMODULE_OK || nf <= 0 || nf != argc - 4) {
            ValkeyModule_ReplyWithError(ctx, "ERR numfields should be greater than 0 and match the provided number of fields");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        ValkeyModule_ReplyWithArray(ctx, (long)nf);
        for (int i = 4; i < argc; i++) {
            size_t fl = 0; const char *fp = ValkeyModule_StringPtrLen(argv[i], &fl);
            ValkeyModule_ReplyWithLongLong(ctx, (long long)aaHashFieldTTL(h, fp, fl, now_ms, in_ms));
        }
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "HSET") || strEqCase(argv[0], "HMSET")) {
        int is_hmset = strEqCase(argv[0], "HMSET");
        if ((argc % 2) != 0 || argc < 4) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t n = (size_t)((argc - 2) / 2);
        const char **fls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *flens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        const char **vls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *vlens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) {
            fls[i] = ValkeyModule_StringPtrLen(argv[2 + 2 * i], &flens[i]);
            vls[i] = ValkeyModule_StringPtrLen(argv[2 + 2 * i + 1], &vlens[i]);
        }
        int created_new = 0;
        if (!h) {
            h = aaHashCreate();
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0) aaHashOnReset(h, tomb_hlc, tomb_orig);
            created_new = 1;
        }
        crdtBuf delta; crdtBufInit(&delta);
        int fields_created = 0;
        aaHashLocalSet(h, fls, flens, vls, vlens, n, -1, now_ms, hlc, deployment_id, &delta, &fields_created);
        ValkeyModule_Free(fls); ValkeyModule_Free(flens); ValkeyModule_Free(vls); ValkeyModule_Free(vlens);

        if (created_new) ValkeyModule_ModuleTypeSetValue(key, HashType, h);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_HASH);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        if (is_hmset) ValkeyModule_ReplyWithSimpleString(ctx, "OK");
        else ValkeyModule_ReplyWithLongLong(ctx, fields_created);

        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "HSETEX")) {
        int idx = 2;
        int64_t exp_ms = -1;
        int keepttl = 0;
        while (idx < argc && !strEqCase(argv[idx], "FIELDS")) {
            if (strEqCase(argv[idx], "KEEPTTL")) {
                keepttl = 1;
                idx++;
            } else if ((strEqCase(argv[idx], "EX") || strEqCase(argv[idx], "PX") ||
                        strEqCase(argv[idx], "EXAT") || strEqCase(argv[idx], "PXAT")) && idx + 1 < argc) {
                long long t = 0;
                if (ValkeyModule_StringToLongLong(argv[idx + 1], &t) != VALKEYMODULE_OK || t <= 0) {
                    ValkeyModule_ReplyWithError(ctx, "ERR invalid expire time");
                    return AA_INTERCEPT_HANDLED_NO_SYNC;
                }
                int ok_exp = 0;
                if (strEqCase(argv[idx], "EX")) ok_exp = addExpireChecked(now_ms, t, 1, 1, &exp_ms);
                else if (strEqCase(argv[idx], "PX")) ok_exp = addExpireChecked(now_ms, t, 0, 1, &exp_ms);
                else if (strEqCase(argv[idx], "EXAT")) ok_exp = addExpireChecked(now_ms, t, 1, 0, &exp_ms);
                else ok_exp = addExpireChecked(now_ms, t, 0, 0, &exp_ms);
                if (!ok_exp) {
                    ValkeyModule_ReplyWithError(ctx, "ERR invalid expire time");
                    return AA_INTERCEPT_HANDLED_NO_SYNC;
                }
                idx += 2;
            } else if (strEqCase(argv[idx], "NX") || strEqCase(argv[idx], "XX") ||
                       strEqCase(argv[idx], "FNX") || strEqCase(argv[idx], "FXX")) {
                ValkeyModule_ReplyWithError(ctx, "ERR conditional HSETEX flags not convergent in active-active mode");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            } else {
                ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
        }
        if (idx + 2 >= argc || !strEqCase(argv[idx], "FIELDS")) {
            ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        long long nf = 0;
        if (ValkeyModule_StringToLongLong(argv[idx + 1], &nf) != VALKEYMODULE_OK || nf <= 0 ||
            nf * 2 != argc - (idx + 2)) {
            ValkeyModule_ReplyWithError(ctx, "ERR numfields should be greater than 0 and match the provided number of fields");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)nf;
        const char **fls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *flens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        const char **vls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *vlens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) {
            fls[i] = ValkeyModule_StringPtrLen(argv[idx + 2 + 2 * i], &flens[i]);
            vls[i] = ValkeyModule_StringPtrLen(argv[idx + 2 + 2 * i + 1], &vlens[i]);
        }
        int created_new = 0;
        if (!h) {
            h = aaHashCreate();
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0) aaHashOnReset(h, tomb_hlc, tomb_orig);
            created_new = 1;
        }
        crdtBuf delta; crdtBufInit(&delta);
        int fields_created = 0;
        aaHashLocalSet(h, fls, flens, vls, vlens, n, keepttl ? -2 : exp_ms, now_ms, hlc, deployment_id, &delta, &fields_created);
        ValkeyModule_Free(fls); ValkeyModule_Free(flens); ValkeyModule_Free(vls); ValkeyModule_Free(vlens);

        if (created_new) ValkeyModule_ModuleTypeSetValue(key, HashType, h);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_HASH);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        ValkeyModule_ReplyWithLongLong(ctx, 1);

        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "HDEL")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        if (!h) {
            ValkeyModule_ReplyWithLongLong(ctx, 0);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)(argc - 2);
        const char **fls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *flens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) fls[i] = ValkeyModule_StringPtrLen(argv[2 + i], &flens[i]);
        crdtBuf delta; crdtBufInit(&delta);
        int del = aaHashLocalDel(h, fls, flens, n, now_ms, hlc, deployment_id, &delta);
        ValkeyModule_Free(fls); ValkeyModule_Free(flens);

        ValkeyModule_ReplyWithLongLong(ctx, del);
        if (del > 0) {
            stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_HASH);
            ValkeyModule_SignalModifiedKey(ctx, argv[1]);
            *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
            crdtBufFree(&delta);
            return AA_INTERCEPT_EMIT_DELTA;
        }
        crdtBufFree(&delta);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "HINCRBY") || strEqCase(argv[0], "HINCRBYFLOAT")) {
        int is_float = strEqCase(argv[0], "HINCRBYFLOAT");
        if (argc != 4) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        long long inc = 0;
        if (!is_float && ValkeyModule_StringToLongLong(argv[3], &inc) != VALKEYMODULE_OK) {
            ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        int created_new = 0;
        if (!h) {
            h = aaHashCreate();
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0) aaHashOnReset(h, tomb_hlc, tomb_orig);
            created_new = 1;
        }
        size_t fl = 0; const char *fp = ValkeyModule_StringPtrLen(argv[2], &fl);
        crdtBuf delta; crdtBufInit(&delta);
        char outbuf[128]; size_t outlen = 0;
        const char *err = NULL;
        int ok = 0;
        if (is_float) {
            size_t il = 0; const char *ip = ValkeyModule_StringPtrLen(argv[3], &il);
            ok = aaHashLocalIncrByFloat(h, fp, fl, ip, il, now_ms, hlc, deployment_id,
                                        failover_epoch, replid_tag, &delta, outbuf, sizeof(outbuf), &outlen, &err);
        } else {
            ok = aaHashLocalIncrBy(h, fp, fl, (int64_t)inc, now_ms, hlc, deployment_id,
                                   failover_epoch, replid_tag, &delta, outbuf, sizeof(outbuf), &outlen, &err);
        }
        if (!ok) {
            crdtBufFree(&delta);
            if (created_new) aaHashFree(h);
            ValkeyModule_ReplyWithErrorFormat(ctx, "ERR %s", err ? err : "hash counter error");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (created_new) ValkeyModule_ModuleTypeSetValue(key, HashType, h);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_HASH);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        if (is_float) {
            ValkeyModule_ReplyWithStringBuffer(ctx, outbuf, outlen);
        } else {
            int64_t iv = 0; pnParseInt64(outbuf, outlen, &iv);
            ValkeyModule_ReplyWithLongLong(ctx, (long long)iv);
        }
        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "HEXPIRE") || strEqCase(argv[0], "HPEXPIRE") ||
        strEqCase(argv[0], "HEXPIREAT") || strEqCase(argv[0], "HPEXPIREAT") ||
        strEqCase(argv[0], "HPERSIST")) {
        int is_persist = strEqCase(argv[0], "HPERSIST");
        int64_t abs_exp = -1;
        unsigned cond = 0;
        int idx = 2;

        if (!is_persist) {
            if (argc < 6) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
            long long t = 0;
            if (ValkeyModule_StringToLongLong(argv[2], &t) != VALKEYMODULE_OK) {
                ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            int ok_exp = 0;
            if (strEqCase(argv[0], "HEXPIRE")) ok_exp = addExpireChecked(now_ms, t, 1, 1, &abs_exp);
            else if (strEqCase(argv[0], "HPEXPIRE")) ok_exp = addExpireChecked(now_ms, t, 0, 1, &abs_exp);
            else if (strEqCase(argv[0], "HEXPIREAT")) ok_exp = addExpireChecked(now_ms, t, 1, 0, &abs_exp);
            else ok_exp = addExpireChecked(now_ms, t, 0, 0, &abs_exp);
            if (!ok_exp) {
                ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            idx = 3;
            while (idx < argc && !strEqCase(argv[idx], "FIELDS")) {
                if (strEqCase(argv[idx], "NX")) cond |= AA_HEXPIRE_NX;
                else if (strEqCase(argv[idx], "XX")) cond |= AA_HEXPIRE_XX;
                else if (strEqCase(argv[idx], "GT")) cond |= AA_HEXPIRE_GT;
                else if (strEqCase(argv[idx], "LT")) cond |= AA_HEXPIRE_LT;
                else {
                    ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
                    return AA_INTERCEPT_HANDLED_NO_SYNC;
                }
                idx++;
            }
        }
        if (idx + 2 >= argc || !strEqCase(argv[idx], "FIELDS")) {
            ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        long long nf = 0;
        if (ValkeyModule_StringToLongLong(argv[idx + 1], &nf) != VALKEYMODULE_OK || nf <= 0 ||
            nf != argc - (idx + 2)) {
            ValkeyModule_ReplyWithError(ctx, "ERR numfields should be greater than 0 and match the provided number of fields");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)nf;
        if (!h) {
            ValkeyModule_ReplyWithArray(ctx, (long)n);
            for (size_t i = 0; i < n; i++) ValkeyModule_ReplyWithLongLong(ctx, -2);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        const char **fls = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *flens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        int *res = (int *)ValkeyModule_Alloc(n * sizeof(int));
        for (size_t i = 0; i < n; i++) fls[i] = ValkeyModule_StringPtrLen(argv[idx + 2 + i], &flens[i]);
        crdtBuf delta; crdtBufInit(&delta);
        int changed = aaHashLocalExpire(h, fls, flens, n, abs_exp, cond, now_ms, hlc, deployment_id, res, &delta);

        ValkeyModule_ReplyWithArray(ctx, (long)n);
        for (size_t i = 0; i < n; i++) ValkeyModule_ReplyWithLongLong(ctx, res[i]);
        ValkeyModule_Free(fls); ValkeyModule_Free(flens); ValkeyModule_Free(res);

        if (changed > 0) {
            stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_HASH);
            ValkeyModule_SignalModifiedKey(ctx, argv[1]);
            *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
            crdtBufFree(&delta);
            return AA_INTERCEPT_EMIT_DELTA;
        }
        crdtBufFree(&delta);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    return AA_INTERCEPT_PASSTHROUGH;
}

static int hashMergeImpl(ValkeyModuleCtx *ctx,
                         ValkeyModuleKey *key,
                         const char *payload,
                         size_t payload_len,
                         uint64_t remote_hlc,
                         uint16_t remote_deployment,
                         uint64_t failover_epoch,
                         const char *origin_replid,
                         int is_state) {
    int ktype = ValkeyModule_KeyType(key);
    ValkeyModuleString *key_name = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
    aaKeyMeta cur_meta = {0};
    uint64_t tomb_hlc = 0;
    uint16_t tomb_orig = 0;
    if (AA_GetKeyAAMeta && key_name) {
        AA_GetKeyAAMeta(ctx, key_name, &cur_meta, &tomb_hlc, &tomb_orig);
    }

    if (!is_state && hashClassifyDelta(payload, payload_len) == VALKEYMODULE_AACRDT_DELTA_MAINTENANCE) {
        /* OP_ARCHIVE only compacts an existing live Hash HF_PN field; never resurrect
         * missing/tombstoned keys, never promote listpack, and never bump key meta HLC. */
        if (ktype != VALKEYMODULE_KEYTYPE_MODULE || ValkeyModule_ModuleTypeGetType(key) != HashType) {
            return VALKEYMODULE_OK;
        }
        aaHash *hh = (aaHash *)ValkeyModule_ModuleTypeGetValue(key);
        if (!hh || !hh->is_dict) return VALKEYMODULE_OK;
        uint64_t rtag = crdtReplidTag64(origin_replid);
        int changed = aaHashMergeDelta(hh, payload, payload_len, remote_hlc, remote_deployment,
                                       failover_epoch, rtag);
        if (changed < 0) return VALKEYMODULE_ERR;
        if (changed && key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
        return VALKEYMODULE_OK;
    }

    aaHash *h = NULL;
    int created_new = 0;
    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY) {
        if (tomb_hlc != 0 && aaHlcCompare(remote_hlc, remote_deployment, tomb_hlc, tomb_orig) <= 0) {
            return VALKEYMODULE_OK;
        }
        h = aaHashCreate();
        if (tomb_hlc != 0) aaHashOnReset(h, tomb_hlc, tomb_orig);
        created_new = 1;
    } else if (ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == HashType) {
        h = (aaHash *)ValkeyModule_ModuleTypeGetValue(key);
    } else {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint8_t cur_crdt_id = (uint8_t)(cur_meta.flags & AA_KEY_CRDT_TYPE_MASK);
        if (cmp < 0) {
            return VALKEYMODULE_OK;
        }
        if (cmp == 0 && cur_crdt_id != 0 && CRDT_TYPE_HASH <= cur_crdt_id) {
            return VALKEYMODULE_OK;
        }
        h = aaHashCreate();
        if (cmp > 0) aaHashOnReset(h, cur_meta.hlc, cur_meta.deployment_id);
        created_new = 1;
    }

    uint64_t replid_tag = crdtReplidTag64(origin_replid);
    int changed = is_state ? aaHashMergeState(h, payload, payload_len, remote_hlc, remote_deployment)
                           : aaHashMergeDelta(h, payload, payload_len, remote_hlc, remote_deployment,
                                              failover_epoch, replid_tag);
    if (changed < 0) {
        if (created_new) aaHashFree(h);
        return VALKEYMODULE_ERR;
    }
    int64_t now_ms = (int64_t)ValkeyModule_Milliseconds();
    if (created_new) {
        if (aaHashIsLogicallyEmpty(h, now_ms) && (!h->is_dict || h->u.dict->total_entries == 0)) {
            aaHashFree(h);
            return VALKEYMODULE_OK;
        }
        ValkeyModule_ModuleTypeSetValue(key, HashType, h);
    }
    if (changed || created_new) {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint64_t nh = (cmp > 0) ? remote_hlc : cur_meta.hlc;
        uint16_t no = (cmp > 0) ? remote_deployment : cur_meta.deployment_id;
        stampCrdtMeta(key, nh, no, CRDT_TYPE_HASH);
        if (key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
    }
    return VALKEYMODULE_OK;
}

static int hashMergeDeltaCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *d, size_t l,
                            uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return hashMergeImpl(c, k, d, l, h, o, epoch, replid, 0);
}
static int hashMergeStateCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *s, size_t l,
                            uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return hashMergeImpl(c, k, s, l, h, o, epoch, replid, 1);
}
static size_t hashGcCB(void *val, const ValkeyModuleAAGcHorizon *horizon) {
    if (!val || !horizon) return 0;
    vmGcAdaptCtx ac = {.horizon = horizon, .crdt_type_id = CRDT_TYPE_HASH};
    aaPNCounterGcOps ops = {
        .query_global_floor = horizon->query_global_floor ? vmAdaptQueryGlobalFloor : NULL,
        .query_writer_retired = horizon->query_writer_retired ? vmAdaptQueryWriterRetired : NULL,
        .is_canonical_folder = horizon->is_canonical_folder ? vmAdaptIsCanonicalFolder : NULL,
        .is_canonical_for_writer = horizon->is_canonical_for_writer ? vmAdaptIsCanonicalForWriter : NULL,
        .alloc_fold_hlc = horizon->alloc_fold_hlc ? vmAdaptAllocFoldHlc : NULL,
        .emit_archive_delta = horizon->emit_archive_delta ? vmAdaptEmitArchiveDelta : NULL,
        .mark_fold_incomplete = horizon->mark_fold_incomplete ? vmAdaptMarkFoldIncomplete : NULL,
        .ctx = &ac,
    };
    return aaHashGcWithArchive((aaHash *)val, horizon->query_deployment ? vmAdaptQueryDeployment : NULL, &ops);
}
static int hashOnTombstoneReset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, uint64_t del_hlc,
                                uint16_t remote_deployment, uint64_t epoch, const char *replid) {
    VALKEYMODULE_NOT_USED(epoch);
    VALKEYMODULE_NOT_USED(replid);
    if (ValkeyModule_ModuleTypeGetType(key) != HashType) return VALKEYMODULE_OK;
    aaHash *h = (aaHash *)ValkeyModule_ModuleTypeGetValue(key);
    /* Guard > 0 so a fail-closed (-1) reset is never treated as truthy. */
    if (aaHashOnReset(h, del_hlc, remote_deployment) > 0) {
        ValkeyModuleString *kn = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
        int64_t now_ms = (int64_t)ValkeyModule_Milliseconds();
        if (aaHashIsLogicallyEmpty(h, now_ms) && (!h->is_dict || h->u.dict->total_entries == 0)) {
            ValkeyModule_DeleteKey(key);
        }
        if (kn) ValkeyModule_SignalModifiedKey(ctx, kn);
    }
    return VALKEYMODULE_OK;
}
static int hashEncodeStateCB(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out_state) {
    if (ValkeyModule_ModuleTypeGetType(key) != HashType) return VALKEYMODULE_ERR;
    aaHash *h = (aaHash *)ValkeyModule_ModuleTypeGetValue(key);
    crdtBuf b;
    if (!aaHashEncodeState(h, &b)) return VALKEYMODULE_ERR;
    *out_state = ValkeyModule_CreateString(ctx, (const char *)b.data, b.len);
    crdtBufFree(&b);
    return VALKEYMODULE_OK;
}

/* ========================= ZSet CRDT Handlers (Draft B) =================== */

static const char *zsetParseErrMsg(int err_code, int is_incr) {
    if (err_code == ZSET_PARSE_ERR_PREC) return "ERR score precision exceeds 18 fractional digits";
    if (err_code == ZSET_PARSE_ERR_RANGE) {
        return is_incr ? "ERR increment would overflow" : "ERR score out of range [-1e18, 1e18]";
    }
    return "ERR value is not a valid finite decimal";
}

static int zsetInterceptCmd(ValkeyModuleCtx *ctx,
                            ValkeyModuleKey *key,
                            ValkeyModuleString **argv,
                            int argc,
                            uint64_t hlc,
                            uint16_t deployment_id,
                            uint64_t failover_epoch,
                            const char *origin_replid,
                            ValkeyModuleString **out_delta_frame) {
    *out_delta_frame = NULL;
    if (argc < 2) {
        ValkeyModule_WrongArity(ctx);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    /* Fail closed on unsupported Z* write commands so none fall through to native OBJ_ZSET. */
    if (!strEqCase(argv[0], "ZADD") && !strEqCase(argv[0], "ZREM") &&
        !strEqCase(argv[0], "ZINCRBY") &&
        !strEqCase(argv[0], "ZSCORE") && !strEqCase(argv[0], "ZRANGE") &&
        !strEqCase(argv[0], "ZCARD")) {
        size_t clen = 0;
        const char *cname = ValkeyModule_StringPtrLen(argv[0], &clen);
        ValkeyModule_ReplyWithErrorFormat(ctx,
                                          "ERR %.*s is not supported in Draft B active-active sorted set POC",
                                          (int)clen, cname);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    int ktype = ValkeyModule_KeyType(key);
    if (ktype != VALKEYMODULE_KEYTYPE_EMPTY &&
        !(ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == ZSetType)) {
        ValkeyModule_ReplyWithError(ctx, VALKEYMODULE_ERRORMSG_WRONGTYPE);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }
    aaZSet *z = (ktype == VALKEYMODULE_KEYTYPE_EMPTY) ? NULL : (aaZSet *)ValkeyModule_ModuleTypeGetValue(key);

    if (strEqCase(argv[0], "ZCARD")) {
        if (argc != 2) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        ValkeyModule_ReplyWithLongLong(ctx, (long long)aaZSetCard(z));
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "ZSCORE")) {
        if (argc != 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t ml = 0;
        const char *mp = ValkeyModule_StringPtrLen(argv[2], &ml);
        char buf[128];
        if (aaZSetScoreFormat(z, mp, ml, buf, sizeof(buf))) {
            ValkeyModule_ReplyWithStringBuffer(ctx, buf, strlen(buf));
        } else {
            ValkeyModule_ReplyWithNull(ctx);
        }
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "ZRANGE")) {
        if (argc < 4) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        int withscores = 0;
        if (argc == 5) {
            if (!strEqCase(argv[4], "WITHSCORES")) {
                ValkeyModule_ReplyWithError(ctx, "ERR unsupported ZRANGE option in active-active sorted set POC");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            withscores = 1;
        } else if (argc > 5) {
            ValkeyModule_ReplyWithError(ctx, "ERR unsupported ZRANGE option in active-active sorted set POC");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        long long start = 0, stop = 0;
        if (ValkeyModule_StringToLongLong(argv[2], &start) != VALKEYMODULE_OK ||
            ValkeyModule_StringToLongLong(argv[3], &stop) != VALKEYMODULE_OK) {
            ValkeyModule_ReplyWithError(ctx, "ERR value is not an integer or out of range");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        aaZSetItem *items = NULL;
        size_t n = aaZSetRange(z, start, stop, &items);
        ValkeyModule_ReplyWithArray(ctx, (long)(withscores ? n * 2 : n));
        for (size_t i = 0; i < n; i++) {
            ValkeyModule_ReplyWithStringBuffer(ctx, items[i].member, items[i].member_len);
            if (withscores) {
                char buf[128];
                size_t bl = aaZSetFormatScore(items[i].pn, buf, sizeof(buf));
                ValkeyModule_ReplyWithStringBuffer(ctx, buf, bl);
            }
        }
        crdt_free(items);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    if (strEqCase(argv[0], "ZINCRBY")) {
        if (argc != 4) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        size_t ilen = 0;
        const char *iptr = ValkeyModule_StringPtrLen(argv[2], &ilen);
        crdt_i128 scaled_delta = 0;
        int perr = ZSET_PARSE_OK;
        if (!aaZSetParseFixed128(iptr, ilen, &scaled_delta, &perr)) {
            ValkeyModule_ReplyWithError(ctx, zsetParseErrMsg(perr, 1));
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        int created_new = 0;
        if (!z) {
            z = aaZSetCreate();
            if (!z) {
                ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0 && aaZSetOnReset(z, tomb_hlc, tomb_orig) < 0) {
                aaZSetFree(z);
                ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            created_new = 1;
        }
        size_t mlen = 0;
        const char *mptr = ValkeyModule_StringPtrLen(argv[3], &mlen);
        char outbuf[128];
        size_t outlen = 0;
        crdtBuf delta;
        crdtBufInit(&delta);
        const char *err_msg = NULL;
        uint64_t rtag = crdtReplidTag64(origin_replid);
        int rc = aaZSetLocalIncrBy(z, mptr, mlen, scaled_delta, hlc, deployment_id,
                                   failover_epoch, rtag, outbuf, sizeof(outbuf), &outlen,
                                   &delta, &err_msg);
        if (rc <= 0 || delta.len == 0) {
            crdtBufFree(&delta);
            if (created_new) aaZSetFree(z);
            ValkeyModule_ReplyWithErrorFormat(ctx, "ERR %s", err_msg ? err_msg : "increment would overflow");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (created_new) ValkeyModule_ModuleTypeSetValue(key, ZSetType, z);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ZSET);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        ValkeyModule_ReplyWithStringBuffer(ctx, outbuf, outlen);
        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "ZADD")) {
        if (argc < 4) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        /* Reject unsupported ZADD modifiers before parsing score/member pairs. */
        int idx = 2;
        if (strEqCase(argv[idx], "NX") || strEqCase(argv[idx], "XX") ||
            strEqCase(argv[idx], "GT") || strEqCase(argv[idx], "LT") ||
            strEqCase(argv[idx], "CH") || strEqCase(argv[idx], "INCR")) {
            ValkeyModule_ReplyWithError(ctx, "ERR unsupported ZADD option in active-active sorted set POC");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (((argc - 2) % 2) != 0) {
            ValkeyModule_ReplyWithError(ctx, "ERR syntax error");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)((argc - 2) / 2);
        const char **mems = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *mlens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        crdt_i128 *scores = (crdt_i128 *)ValkeyModule_Alloc(n * sizeof(crdt_i128));
        if (!mems || !mlens || !scores) {
            if (mems) ValkeyModule_Free(mems);
            if (mlens) ValkeyModule_Free(mlens);
            if (scores) ValkeyModule_Free(scores);
            ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        for (size_t i = 0; i < n; i++) {
            size_t slen = 0;
            const char *sptr = ValkeyModule_StringPtrLen(argv[2 + 2 * i], &slen);
            int perr = ZSET_PARSE_OK;
            if (!aaZSetParseFixed128(sptr, slen, &scores[i], &perr)) {
                ValkeyModule_Free(mems);
                ValkeyModule_Free(mlens);
                ValkeyModule_Free(scores);
                ValkeyModule_ReplyWithError(ctx, zsetParseErrMsg(perr, 0));
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            mems[i] = ValkeyModule_StringPtrLen(argv[2 + 2 * i + 1], &mlens[i]);
        }

        int created_new = 0;
        if (!z) {
            z = aaZSetCreate();
            if (!z) {
                ValkeyModule_Free(mems);
                ValkeyModule_Free(mlens);
                ValkeyModule_Free(scores);
                ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            uint16_t tomb_orig = 0;
            uint64_t tomb_hlc = getActiveResetEpoch(ctx, argv[1], &tomb_orig);
            if (tomb_hlc > 0 && aaZSetOnReset(z, tomb_hlc, tomb_orig) < 0) {
                aaZSetFree(z);
                ValkeyModule_Free(mems);
                ValkeyModule_Free(mlens);
                ValkeyModule_Free(scores);
                ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
                return AA_INTERCEPT_HANDLED_NO_SYNC;
            }
            created_new = 1;
        }
        crdtBuf delta;
        crdtBufInit(&delta);
        const char *err_msg = NULL;
        int added = aaZSetLocalAdd(z, mems, mlens, scores, n, hlc, deployment_id, &delta, &err_msg);
        ValkeyModule_Free(mems);
        ValkeyModule_Free(mlens);
        ValkeyModule_Free(scores);
        if (added < 0) {
            crdtBufFree(&delta);
            if (created_new) aaZSetFree(z);
            ValkeyModule_ReplyWithErrorFormat(ctx, "ERR %s", err_msg ? err_msg : "out of memory");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        if (delta.len == 0) {
            crdtBufFree(&delta);
            if (created_new && aaZSetIsLogicallyEmpty(z) && !aaZSetHasPendingTombstones(z)) {
                aaZSetFree(z);
            }
            ValkeyModule_ReplyWithLongLong(ctx, 0);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }

        if (created_new) ValkeyModule_ModuleTypeSetValue(key, ZSetType, z);
        stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ZSET);
        ValkeyModule_SignalModifiedKey(ctx, argv[1]);
        ValkeyModule_ReplyWithLongLong(ctx, added);
        *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
        crdtBufFree(&delta);
        return AA_INTERCEPT_EMIT_DELTA;
    }

    if (strEqCase(argv[0], "ZREM")) {
        if (argc < 3) { ValkeyModule_WrongArity(ctx); return AA_INTERCEPT_HANDLED_NO_SYNC; }
        if (!z) {
            ValkeyModule_ReplyWithLongLong(ctx, 0);
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        size_t n = (size_t)(argc - 2);
        const char **mems = (const char **)ValkeyModule_Alloc(n * sizeof(char *));
        size_t *mlens = (size_t *)ValkeyModule_Alloc(n * sizeof(size_t));
        if (!mems || !mlens) {
            if (mems) ValkeyModule_Free(mems);
            if (mlens) ValkeyModule_Free(mlens);
            ValkeyModule_ReplyWithError(ctx, "ERR out of memory");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }
        for (size_t i = 0; i < n; i++) {
            mems[i] = ValkeyModule_StringPtrLen(argv[2 + i], &mlens[i]);
        }
        crdtBuf delta;
        crdtBufInit(&delta);
        const char *err_msg = NULL;
        int rem = aaZSetLocalRem(z, mems, mlens, n, hlc, deployment_id, &delta, &err_msg);
        ValkeyModule_Free(mems);
        ValkeyModule_Free(mlens);
        if (rem < 0) {
            crdtBufFree(&delta);
            ValkeyModule_ReplyWithErrorFormat(ctx, "ERR %s", err_msg ? err_msg : "out of memory");
            return AA_INTERCEPT_HANDLED_NO_SYNC;
        }

        ValkeyModule_ReplyWithLongLong(ctx, rem);
        if (delta.len > 0) {
            stampCrdtMeta(key, hlc, deployment_id, CRDT_TYPE_ZSET);
            ValkeyModule_SignalModifiedKey(ctx, argv[1]);
            *out_delta_frame = ValkeyModule_CreateString(ctx, (const char *)delta.data, delta.len);
            crdtBufFree(&delta);
            return AA_INTERCEPT_EMIT_DELTA;
        }
        crdtBufFree(&delta);
        return AA_INTERCEPT_HANDLED_NO_SYNC;
    }

    ValkeyModule_ReplyWithError(ctx, "ERR unsupported sorted set command");
    return AA_INTERCEPT_HANDLED_NO_SYNC;
}

static int zsetMergeImpl(ValkeyModuleCtx *ctx,
                         ValkeyModuleKey *key,
                         const char *payload,
                         size_t payload_len,
                         uint64_t remote_hlc,
                         uint16_t remote_deployment,
                         uint64_t failover_epoch,
                         const char *origin_replid,
                         int is_state) {
    int ktype = ValkeyModule_KeyType(key);
    ValkeyModuleString *key_name = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
    aaKeyMeta cur_meta = {0};
    uint64_t tomb_hlc = 0;
    uint16_t tomb_orig = 0;
    if (AA_GetKeyAAMeta && key_name) {
        AA_GetKeyAAMeta(ctx, key_name, &cur_meta, &tomb_hlc, &tomb_orig);
    }

    uint64_t rtag = crdtReplidTag64(origin_replid);
    if (!is_state && aaZSetClassifyDelta(payload, payload_len) == VALKEYMODULE_AACRDT_DELTA_MAINTENANCE) {
        /* ZSET_V2_OP_PN_ARCHIVE compacts only an existing live member; never create keys,
         * resurrect tombstones, bump aaKeyMeta, or alter expiry. */
        if (ktype != VALKEYMODULE_KEYTYPE_MODULE || ValkeyModule_ModuleTypeGetType(key) != ZSetType) {
            return VALKEYMODULE_OK;
        }
        aaZSet *zz = (aaZSet *)ValkeyModule_ModuleTypeGetValue(key);
        if (!zz) return VALKEYMODULE_OK;
        int changed = aaZSetMergeDelta(zz, payload, payload_len, remote_hlc, remote_deployment,
                                       failover_epoch, rtag);
        if (changed < 0) return VALKEYMODULE_ERR;
        if (changed && key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
        return VALKEYMODULE_OK;
    }

    aaZSet *z = NULL;
    int created_new = 0;
    if (ktype == VALKEYMODULE_KEYTYPE_EMPTY) {
        if (tomb_hlc != 0 && aaHlcCompare(remote_hlc, remote_deployment, tomb_hlc, tomb_orig) <= 0) {
            return VALKEYMODULE_OK;
        }
        z = aaZSetCreate();
        if (!z) return VALKEYMODULE_ERR;
        if (tomb_hlc != 0 && aaZSetOnReset(z, tomb_hlc, tomb_orig) < 0) {
            aaZSetFree(z);
            return VALKEYMODULE_ERR;
        }
        created_new = 1;
    } else if (ktype == VALKEYMODULE_KEYTYPE_MODULE && ValkeyModule_ModuleTypeGetType(key) == ZSetType) {
        z = (aaZSet *)ValkeyModule_ModuleTypeGetValue(key);
    } else {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint8_t cur_crdt_id = (uint8_t)(cur_meta.flags & AA_KEY_CRDT_TYPE_MASK);
        if (cmp < 0) return VALKEYMODULE_OK;
        if (cmp == 0 && cur_crdt_id != 0 && CRDT_TYPE_ZSET <= cur_crdt_id) return VALKEYMODULE_OK;
        z = aaZSetCreate();
        if (!z) return VALKEYMODULE_ERR;
        if (cmp > 0 && aaZSetOnReset(z, cur_meta.hlc, cur_meta.deployment_id) < 0) {
            aaZSetFree(z);
            return VALKEYMODULE_ERR;
        }
        created_new = 1;
    }

    int changed = is_state ? aaZSetMergeState(z, payload, payload_len, remote_hlc, remote_deployment)
                           : aaZSetMergeDelta(z, payload, payload_len, remote_hlc, remote_deployment,
                                              failover_epoch, rtag);
    if (changed < 0) {
        if (created_new) aaZSetFree(z);
        return VALKEYMODULE_ERR;
    }
    if (created_new) {
        if (aaZSetIsLogicallyEmpty(z) && !aaZSetHasPendingTombstones(z)) {
            aaZSetFree(z);
            return VALKEYMODULE_OK;
        }
        ValkeyModule_ModuleTypeSetValue(key, ZSetType, z);
    }
    if (changed || created_new) {
        int cmp = aaHlcCompare(remote_hlc, remote_deployment, cur_meta.hlc, cur_meta.deployment_id);
        uint64_t nh = (cmp > 0) ? remote_hlc : cur_meta.hlc;
        uint16_t no = (cmp > 0) ? remote_deployment : cur_meta.deployment_id;
        stampCrdtMeta(key, nh, no, CRDT_TYPE_ZSET);
        if (key_name) ValkeyModule_SignalModifiedKey(ctx, key_name);
    }
    return VALKEYMODULE_OK;
}

static int zsetMergeDeltaCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *d, size_t l,
                            uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return zsetMergeImpl(c, k, d, l, h, o, epoch, replid, 0);
}
static int zsetMergeStateCB(ValkeyModuleCtx *c, ValkeyModuleKey *k, const char *s, size_t l,
                            uint64_t h, uint16_t o, uint64_t epoch, const char *replid) {
    return zsetMergeImpl(c, k, s, l, h, o, epoch, replid, 1);
}
static size_t zsetGcCB(void *val, const ValkeyModuleAAGcHorizon *horizon) {
    if (!val || !horizon) return 0;
    vmGcAdaptCtx ac = {.horizon = horizon, .crdt_type_id = CRDT_TYPE_ZSET};
    aaPNCounterGcOps ops = {
        .query_global_floor = horizon->query_global_floor ? vmAdaptQueryGlobalFloor : NULL,
        .query_writer_retired = horizon->query_writer_retired ? vmAdaptQueryWriterRetired : NULL,
        .is_canonical_folder = horizon->is_canonical_folder ? vmAdaptIsCanonicalFolder : NULL,
        .is_canonical_for_writer = horizon->is_canonical_for_writer ? vmAdaptIsCanonicalForWriter : NULL,
        .alloc_fold_hlc = horizon->alloc_fold_hlc ? vmAdaptAllocFoldHlc : NULL,
        .emit_archive_delta = horizon->emit_archive_delta ? vmAdaptEmitArchiveDelta : NULL,
        .mark_fold_incomplete = horizon->mark_fold_incomplete ? vmAdaptMarkFoldIncomplete : NULL,
        .ctx = &ac,
    };
    return aaZSetGcWithArchive((aaZSet *)val, horizon->query_deployment ? vmAdaptQueryDeployment : NULL, &ops);
}
static int zsetOnTombstoneReset(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, uint64_t del_hlc,
                                uint16_t remote_deployment, uint64_t epoch, const char *replid) {
    VALKEYMODULE_NOT_USED(epoch);
    VALKEYMODULE_NOT_USED(replid);
    if (ValkeyModule_ModuleTypeGetType(key) != ZSetType) return VALKEYMODULE_OK;
    aaZSet *z = (aaZSet *)ValkeyModule_ModuleTypeGetValue(key);
    /* Guard > 0 so a fail-closed (-1) reset is never treated as truthy. */
    if (aaZSetOnReset(z, del_hlc, remote_deployment) > 0) {
        ValkeyModuleString *kn = (ValkeyModuleString *)ValkeyModule_GetKeyNameFromModuleKey(key);
        if (aaZSetIsLogicallyEmpty(z) && !aaZSetHasPendingTombstones(z)) {
            ValkeyModule_DeleteKey(key);
        }
        if (kn) ValkeyModule_SignalModifiedKey(ctx, kn);
    }
    return VALKEYMODULE_OK;
}
static int zsetEncodeStateCB(ValkeyModuleCtx *ctx, ValkeyModuleKey *key, ValkeyModuleString **out_state) {
    if (ValkeyModule_ModuleTypeGetType(key) != ZSetType) return VALKEYMODULE_ERR;
    aaZSet *z = (aaZSet *)ValkeyModule_ModuleTypeGetValue(key);
    crdtBuf b;
    if (!aaZSetEncodeState(z, &b)) return VALKEYMODULE_ERR;
    *out_state = ValkeyModule_CreateString(ctx, (const char *)b.data, b.len);
    crdtBufFree(&b);
    return VALKEYMODULE_OK;
}

/* ================= Local HA / AOF Deterministic Replay Command =========== */

static int aacrdtReplayCommand(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    /* Defense-in-depth alongside "admin deny-script": allow replicated/AOF/RDB/slot-import/admin only. */
    int cflags = ValkeyModule_GetContextFlags(ctx);
    int allowed = (cflags & (VALKEYMODULE_CTX_FLAGS_REPLICATED |
                             VALKEYMODULE_CTX_FLAGS_AOF |
                             VALKEYMODULE_CTX_FLAGS_RDB |
                             VALKEYMODULE_CTX_FLAGS_SLOT_IMPORT_CLIENT)) != 0 ||
                  (ValkeyModule_MustObeyClient && ValkeyModule_MustObeyClient(ctx));
    if (!allowed) {
        ValkeyModuleString *uname = ValkeyModule_GetCurrentUserName(ctx);
        if (uname) {
            ValkeyModuleUser *u = ValkeyModule_GetModuleUserFromUserName(uname);
            if (u) {
                if (ValkeyModule_ACLCheckCommandPermissions(u, argv, argc) == VALKEYMODULE_OK) {
                    allowed = 1;
                }
                ValkeyModule_FreeModuleUser(u);
            }
            ValkeyModule_FreeString(ctx, uname);
        }
    }
    if (!allowed) {
        return ValkeyModule_ReplyWithError(ctx, "NOPERM AACRDT.REPLAY requires replication/AOF/admin context");
    }
    if (argc != 7 && argc != 9) return ValkeyModule_WrongArity(ctx);
    long long crdt_id = 0, op_type = 0, orig = 0;
    unsigned long long hlc = 0;
    unsigned long long epoch = 0;
    const char *replid = NULL;
    if (ValkeyModule_StringToLongLong(argv[1], &crdt_id) != VALKEYMODULE_OK ||
        ValkeyModule_StringToLongLong(argv[2], &op_type) != VALKEYMODULE_OK ||
        ValkeyModule_StringToULongLong(argv[3], &hlc) != VALKEYMODULE_OK ||
        ValkeyModule_StringToLongLong(argv[4], &orig) != VALKEYMODULE_OK) {
        return ValkeyModule_ReplyWithError(ctx, "ERR invalid AACRDT.REPLAY args");
    }
    if (argc == 9) {
        if (ValkeyModule_StringToULongLong(argv[7], &epoch) != VALKEYMODULE_OK) {
            return ValkeyModule_ReplyWithError(ctx, "ERR invalid AACRDT.REPLAY args");
        }
        replid = ValkeyModule_StringPtrLen(argv[8], NULL);
    }
    size_t plen = 0;
    const char *pptr = ValkeyModule_StringPtrLen(argv[6], &plen);
    ValkeyModuleKey *key = ValkeyModule_OpenKey(ctx, argv[5], VALKEYMODULE_READ | VALKEYMODULE_WRITE | VALKEYMODULE_OPEN_KEY_NOEFFECTS);
    int is_state = (op_type == AA_OP_CRDT_STATE);
    int rc = VALKEYMODULE_ERR;
    if (crdt_id == CRDT_TYPE_PNCOUNTER) {
        rc = pnMergeImpl(ctx, key, pptr, plen, (uint64_t)hlc, (uint16_t)orig, (uint64_t)epoch, replid, is_state);
    } else if (crdt_id == CRDT_TYPE_ORSET) {
        rc = orSetMergeImpl(ctx, key, pptr, plen, (uint64_t)hlc, (uint16_t)orig, (uint64_t)epoch, replid, is_state);
    } else if (crdt_id == CRDT_TYPE_HASH) {
        rc = hashMergeImpl(ctx, key, pptr, plen, (uint64_t)hlc, (uint16_t)orig, (uint64_t)epoch, replid, is_state);
    } else if (crdt_id == CRDT_TYPE_ZSET) {
        rc = zsetMergeImpl(ctx, key, pptr, plen, (uint64_t)hlc, (uint16_t)orig, (uint64_t)epoch, replid, is_state);
    }
    ValkeyModule_CloseKey(key);
    if (rc != VALKEYMODULE_OK) return ValkeyModule_ReplyWithError(ctx, "ERR AACRDT.REPLAY failed");
    return ValkeyModule_ReplyWithSimpleString(ctx, "OK");
}

/* ========================= Module Entrypoint ============================== */

int ValkeyModule_OnLoad(ValkeyModuleCtx *ctx, ValkeyModuleString **argv, int argc) {
    VALKEYMODULE_NOT_USED(argv);
    VALKEYMODULE_NOT_USED(argc);

    if (ValkeyModule_Init(ctx, "valkey_aa_crdt", 1, VALKEYMODULE_APIVER_1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    /* Disable implicit signalModifiedKey in VM_CloseKey and declare IO error + ASM support. */
    ValkeyModule_SetModuleOptions(ctx, VALKEYMODULE_OPTION_NO_IMPLICIT_SIGNAL_MODIFIED |
                                           VALKEYMODULE_OPTIONS_HANDLE_IO_ERRORS |
                                           VALKEYMODULE_OPTIONS_HANDLE_ATOMIC_SLOT_MIGRATION);

    ValkeyModuleTypeMethods pn_tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = pnRdbLoad,
        .rdb_save = pnRdbSave,
        .aof_rewrite = pnAofRewrite,
        .mem_usage = pnMemUsage,
        .free = pnFree,
        .copy = pnCopy,
        .copy2 = pnCopy2,
    };
    PNType = ValkeyModule_CreateDataType(ctx, "aa_pncnt1", 0, &pn_tm);

    ValkeyModuleTypeMethods set_tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = orSetRdbLoad,
        .rdb_save = orSetRdbSave,
        .aof_rewrite = orSetAofRewrite,
        .mem_usage = orSetMem,
        .free = orSetFreeWrap,
        .copy = orSetCopy,
        .copy2 = orSetCopy2,
    };
    ORSetType = ValkeyModule_CreateDataType(ctx, "aa_orset1", 0, &set_tm);

    ValkeyModuleTypeMethods hash_tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = hashRdbLoad,
        .rdb_save = hashRdbSave,
        .aof_rewrite = hashAofRewrite,
        .mem_usage = hashMem,
        .free = hashFreeWrap,
        .copy = hashCopy,
        .copy2 = hashCopy2,
    };
    HashType = ValkeyModule_CreateDataType(ctx, "aa_fhash1", 0, &hash_tm);

    ValkeyModuleTypeMethods zset_tm = {
        .version = VALKEYMODULE_TYPE_METHOD_VERSION,
        .rdb_load = zsetRdbLoad,
        .rdb_save = zsetRdbSave,
        .aof_rewrite = zsetAofRewrite,
        .mem_usage = zsetMem,
        .free = zsetFreeWrap,
        .copy = zsetCopy,
        .copy2 = zsetCopy2,
    };
    ZSetType = ValkeyModule_CreateDataType(ctx, "aa_lzset1", 0, &zset_tm);

    if (!PNType || !ORSetType || !HashType || !ZSetType) return VALKEYMODULE_ERR;

    if (ValkeyModule_CreateCommand(ctx, "AACRDT.REPLAY", aacrdtReplayCommand, "write deny-oom admin deny-script", 5, 5, 1) == VALKEYMODULE_ERR) {
        return VALKEYMODULE_ERR;
    }

    /* Verify shared AA core contract version at compile time before resolving APIs. */
    AA_STATIC_ASSERT(VALKEY_AA_CONTRACT_VERSION == 4,
                     "valkey_aa_crdt requires VALKEY_AA_CONTRACT_VERSION == 4");

    /* Resolve AA CRDT Core ABI pointers (graceful error if loaded on non-AA server) */
    if (ValkeyModule_GetApi("ValkeyModule_RegisterAACRDTType", (void **)&AA_RegisterAACRDTType) != VALKEYMODULE_OK ||
        ValkeyModule_GetApi("ValkeyModule_GetKeyAAMeta", (void **)&AA_GetKeyAAMeta) != VALKEYMODULE_OK ||
        ValkeyModule_GetApi("ValkeyModule_SetKeyAAMeta", (void **)&AA_SetKeyAAMeta) != VALKEYMODULE_OK ||
        ValkeyModule_GetApi("ValkeyModule_EmitAAFrame", (void **)&AA_EmitAAFrame) != VALKEYMODULE_OK) {
        ValkeyModule_Log(ctx, VALKEYMODULE_LOGLEVEL_WARNING, "valkey_aa_crdt requires server with valkey_aa_hooks ABI");
        return VALKEYMODULE_ERR;
    }
    /* Optional v2 lifecycle/DB helpers (resolved when supported by core server). */
    (void)ValkeyModule_GetApi("ValkeyModule_UnregisterAACRDTType", (void **)&AA_UnregisterAACRDTType);
    (void)ValkeyModule_GetApi("ValkeyModule_GetKeyAAMetaDb", (void **)&AA_GetKeyAAMetaDb);

    static const char *pn_writes[] = {"INCR", "DECR", "INCRBY", "DECRBY", "INCRBYFLOAT"};
    ValkeyModuleAACRDTMethodsV3 pn_m = {
        .version = VALKEYMODULE_AACRDT_VERSION,
        .crdt_type_id = CRDT_TYPE_PNCOUNTER,
        .capabilities = VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN |
                        VALKEYMODULE_AACRDT_CAP_LAZY_GET_REPLY,
        .type_name = "string",
        .intercept_cmd = pnInterceptCmd,
        .merge_delta = pnMergeDelta,
        .merge_state = pnMergeState,
        .classify_delta = pnClassifyDelta,
        .gc_tombstones = pnGcCB,
        .slot_export_meta = pnSlotExportMeta,
        .on_tombstone_reset = pnOnTombstoneReset,
        .encode_state = pnEncodeStateCB,
    };
    /* GET/MGET are routed lazily only when key->type == OBJ_MODULE so baseline GET pays 0 overhead. */
    if (AA_RegisterAACRDTType(ctx, PNType, &pn_m, pn_writes, 5, NULL, 0) != VALKEYMODULE_OK) return VALKEYMODULE_ERR;

    static const char *set_writes[] = {"SADD", "SREM", "SPOP"};
    static const char *set_reads[] = {"SMEMBERS", "SCARD", "SISMEMBER", "SMISMEMBER", "SRANDMEMBER"};
    ValkeyModuleAACRDTMethodsV3 set_m = {
        .version = VALKEYMODULE_AACRDT_VERSION,
        .crdt_type_id = CRDT_TYPE_ORSET,
        .capabilities = VALKEYMODULE_AACRDT_CAP_NONE,
        .type_name = "set",
        .intercept_cmd = orSetInterceptCmd,
        .merge_delta = orSetMergeDeltaCB,
        .merge_state = orSetMergeStateCB,
        .classify_delta = NULL,
        .gc_tombstones = orSetGcCB,
        .slot_export_meta = orSetSlotExportMeta,
        .on_tombstone_reset = orSetOnTombstoneReset,
        .encode_state = orSetEncodeStateCB,
    };
    if (AA_RegisterAACRDTType(ctx, ORSetType, &set_m, set_writes, 3, set_reads, 5) != VALKEYMODULE_OK) {
        if (AA_UnregisterAACRDTType) AA_UnregisterAACRDTType(ctx);
        return VALKEYMODULE_ERR;
    }

    static const char *hash_writes[] = {
        "HSET", "HMSET", "HSETEX", "HDEL", "HINCRBY", "HINCRBYFLOAT",
        "HEXPIRE", "HPEXPIRE", "HEXPIREAT", "HPEXPIREAT", "HPERSIST"
    };
    static const char *hash_reads[] = {
        "HGET", "HMGET", "HGETALL", "HKEYS", "HVALS", "HLEN", "HEXISTS", "HTTL", "HPTTL"
    };
    ValkeyModuleAACRDTMethodsV3 hash_m = {
        .version = VALKEYMODULE_AACRDT_VERSION,
        .crdt_type_id = CRDT_TYPE_HASH,
        .capabilities = VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN,
        .type_name = "hash",
        .intercept_cmd = hashInterceptCmd,
        .merge_delta = hashMergeDeltaCB,
        .merge_state = hashMergeStateCB,
        .classify_delta = hashClassifyDelta,
        .gc_tombstones = hashGcCB,
        .slot_export_meta = hashSlotExportMeta,
        .on_tombstone_reset = hashOnTombstoneReset,
        .encode_state = hashEncodeStateCB,
    };
    if (AA_RegisterAACRDTType(ctx, HashType, &hash_m, hash_writes, 11, hash_reads, 9) != VALKEYMODULE_OK) {
        if (AA_UnregisterAACRDTType) AA_UnregisterAACRDTType(ctx);
        return VALKEYMODULE_ERR;
    }

    static const char *zset_writes[] = {
        "ZADD", "ZREM",
        "ZINCRBY", "ZPOPMIN", "ZPOPMAX", "BZPOPMIN", "BZPOPMAX",
        "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE", "ZREMRANGEBYLEX",
        "ZRANGESTORE", "ZUNIONSTORE", "ZINTERSTORE", "ZDIFFSTORE",
        "ZMPOP", "BZMPOP",
    };
    static const char *zset_reads[] = {"ZSCORE", "ZRANGE", "ZCARD"};
    ValkeyModuleAACRDTMethodsV3 zset_m = {
        .version = VALKEYMODULE_AACRDT_VERSION,
        .crdt_type_id = CRDT_TYPE_ZSET,
        .capabilities = VALKEYMODULE_AACRDT_CAP_REQUIRES_DESTRUCTIVE_REJOIN,
        .type_name = "zset",
        .intercept_cmd = zsetInterceptCmd,
        .merge_delta = zsetMergeDeltaCB,
        .merge_state = zsetMergeStateCB,
        .classify_delta = aaZSetClassifyDelta,
        .gc_tombstones = zsetGcCB,
        .slot_export_meta = zsetSlotExportMeta,
        .on_tombstone_reset = zsetOnTombstoneReset,
        .encode_state = zsetEncodeStateCB,
    };
    if (AA_RegisterAACRDTType(ctx, ZSetType, &zset_m, zset_writes, 16, zset_reads, 3) != VALKEYMODULE_OK) {
        if (AA_UnregisterAACRDTType) AA_UnregisterAACRDTType(ctx);
        return VALKEYMODULE_ERR;
    }

    ValkeyModule_Log(ctx, VALKEYMODULE_LOGLEVEL_NOTICE,
                     "Loaded valkey_aa_crdt.so (PN-Counter, Add-Wins OR-Set crdt_intset, Field-LWW Hash crdt_listpack, Sorted Set v2 Draft B)");
    return VALKEYMODULE_OK;
}

int ValkeyModule_OnUnload(ValkeyModuleCtx *ctx) {
    if (AA_UnregisterAACRDTType) {
        return AA_UnregisterAACRDTType(ctx);
    }
    return VALKEYMODULE_OK;
}
