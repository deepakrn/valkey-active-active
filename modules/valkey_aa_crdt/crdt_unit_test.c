#include "crdt_common.h"
#include "crdt_pncounter.h"
#include "crdt_orset.h"
#include "crdt_hash.h"
#include "crdt_zset.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

typedef struct testVecGcState {
    uint64_t horizon[8];
    uint64_t global_floor;
    int force_zero;
} testVecGcState;

static uint64_t testVecGcQuery(const void *ctx, uint16_t deployment_id) {
    const testVecGcState *st = (const testVecGcState *)ctx;
    if (!st || st->force_zero || deployment_id == 0 || deployment_id >= 8) return 0;
    uint64_t oh = st->horizon[deployment_id];
    if (oh == 0 || st->global_floor == 0) return 0;
    return (oh < st->global_floor) ? oh : st->global_floor;
}

static void test_pncounter_reset_and_float(void) {
    /* 1. DEL@200 vs INCR@250 causal reset convergence across two DCs */
    aaPNCounter *a = pnCounterCreate();
    aaPNCounter *b = pnCounterCreate();
    crdtBuf d1, d2;
    const char *err = NULL;

    /* Initial: A does INCRBY 10 @ hlc=50 */
    assert(pnCounterApplyInt(a, 10, 50, 1, 7, 0x1111ULL, &d1, &err));
    assert(d1.len == 44); /* Exact 44B v2 OP_CRDT_DELTA */
    assert(pnCounterMergeDelta(b, (const char *)d1.data, d1.len, 50, 1, 7, 0x1111ULL) >= 0);
    crdtBufFree(&d1);

    /* Concurrent: A gets DEL@200 (simulated as key deleted -> later INCR@250 arrives on A with reset_hlc=200);
     * B runs INCRBY 5 @ 250 BEFORE receiving DEL@200. */
    assert(pnCounterApplyInt(b, 5, 250, 2, 3, 0x2222ULL, &d2, &err));
    assert(d2.len == 44);

    /* A applies B's delta with reset_hlc=200 from db->tombstones */
    pnCounterFree(a);
    a = pnCounterCreate();
    pnCounterOnReset(a, 200, 1);
    assert(pnCounterMergeDelta(a, (const char *)d2.data, d2.len, 250, 2, 3, 0x2222ULL) >= 0);
    crdtBufFree(&d2);

    /* B receives OP_TOMBSTONE(del_hlc=200 < key.hlc=250) */
    assert(pnCounterOnReset(b, 200, 1) == 1);

    char ba[64], bb[64];
    pnCounterFormatValue(a, ba, sizeof(ba));
    pnCounterFormatValue(b, bb, sizeof(bb));
    assert(strcmp(ba, "5") == 0);
    assert(strcmp(bb, "5") == 0);

    /* 2. OBJ_STRING promotion + SET type clash ("10"@100 -> INCR@110 vs SET "99"@105) */
    aaPNCounter *p1 = pnCounterCreate();
    assert(pnCounterInitFromString(p1, "10", 2, 100, 1, 0));
    crdtBuf d_inc, st1;
    assert(pnCounterApplyInt(p1, 5, 110, 1, 1, 0xaaULL, &d_inc, &err));
    crdtBufFree(&d_inc);
    assert(pnCounterEncodeState(p1, &st1));
    assert(st1.data[0] == 3); /* PN_STATE_VERSION == 3 */

    /* Peer 2 had SET "99"@105, receives OP_CRDT_STATE(base=10@100, P[1]=5@110) */
    aaPNCounter *p2 = pnCounterCreate();
    pnCounterOnReset(p2, 105, 2);
    assert(pnCounterMergeState(p2, (const char *)st1.data, st1.len, 110, 1) >= 0);
    crdtBufFree(&st1);

    /* Peer 1 receives OP_LWW_BLIND("99"@105 < 110) -> on_tombstone_reset(105) */
    assert(pnCounterOnReset(p1, 105, 2) == 1);

    pnCounterFormatValue(p1, ba, sizeof(ba));
    pnCounterFormatValue(p2, bb, sizeof(bb));
    assert(strcmp(ba, "5") == 0);
    assert(strcmp(bb, "5") == 0);
    pnCounterFree(p1);
    pnCounterFree(p2);

    /* 3. INCRBYFLOAT 128-bit x10^18 associativity + overflow -ERR */
    aaPNCounter *fa = pnCounterCreate();
    aaPNCounter *fb = pnCounterCreate();
    crdtBuf fd1, fd2, fd3;
    assert(pnCounterApplyFloatStr(fa, "0.1", 3, 300, 1, 2, 0x10ULL, &fd1, &err));
    assert(fd1.len == 44);
    assert(pnCounterApplyFloatStr(fb, "0.2", 3, 301, 2, 2, 0x20ULL, &fd2, &err));
    assert(fd2.len == 44);
    assert(pnCounterApplyFloatStr(fa, "-0.05", 5, 302, 1, 2, 0x10ULL, &fd3, &err));
    assert(fd3.len == 44);

    assert(pnCounterMergeDelta(fa, (const char *)fd2.data, fd2.len, 301, 2, 2, 0x20ULL) >= 0);
    assert(pnCounterMergeDelta(fb, (const char *)fd1.data, fd1.len, 300, 1, 2, 0x10ULL) >= 0);
    assert(pnCounterMergeDelta(fb, (const char *)fd3.data, fd3.len, 302, 1, 2, 0x10ULL) >= 0);
    crdtBufFree(&fd1); crdtBufFree(&fd2); crdtBufFree(&fd3);

    pnCounterFormatValue(fa, ba, sizeof(ba));
    pnCounterFormatValue(fb, bb, sizeof(bb));
    assert(strcmp(ba, "0.25") == 0);
    assert(strcmp(bb, "0.25") == 0);

    /* Overflow check */
    assert(pnCounterApplyFloatStr(fa, "1e30", 4, 305, 1, 2, 0x10ULL, NULL, &err) == 0);
    assert(err != NULL);
    assert(pnCounterApplyFloatStr(fa, "nan", 3, 306, 1, 2, 0x10ULL, NULL, &err) == 0);

    /* 4. Same-base promotion ("10"@100 -> INCR@110) + concurrent SET ("99"@105 + INCR@102) */
    aaPNCounter *s1 = pnCounterCreate();
    assert(pnCounterInitFromString(s1, "10", 2, 100, 1, 0));
    assert(pnCounterApplyInt(s1, 5, 102, 1, 0, 0, &d1, &err));
    crdtBufFree(&d1);

    aaPNCounter *s2 = pnCounterCreate();
    assert(pnCounterInitFromString(s2, "99", 2, 105, 2, 0));
    assert(pnCounterApplyInt(s2, 3, 120, 2, 0, 0, &d2, &err));
    crdtBufFree(&d2);

    crdtBuf enc1, enc2;
    assert(pnCounterEncodeState(s1, &enc1));
    assert(pnCounterEncodeState(s2, &enc2));
    assert(pnCounterMergeState(s1, (const char *)enc2.data, enc2.len, 120, 2) >= 0);
    assert(pnCounterMergeState(s2, (const char *)enc1.data, enc1.len, 102, 1) >= 0);
    crdtBufFree(&enc1); crdtBufFree(&enc2);
    pnCounterFormatValue(s1, ba, sizeof(ba));
    pnCounterFormatValue(s2, bb, sizeof(bb));
    assert(strcmp(ba, "102") == 0 && strcmp(bb, "102") == 0);
    pnCounterFree(s1);
    pnCounterFree(s2);

    pnCounterFree(a);
    pnCounterFree(b);
    pnCounterFree(fa);
    pnCounterFree(fb);
    printf("[PASS] test_pncounter_reset_and_float\n");
}

static void test_orset_intset_and_add_wins(void) {
    /* 1. 500-int bulk SADD memory footprint (crdt_intset vs 48KB naive dict) */
    aaORSet *big = orSetCreate();
    const char *mems[500];
    size_t lens[500];
    char bufs[500][32];
    for (int i = 0; i < 500; i++) {
        /* Use 64-bit ints (> INT32_MAX) to match 8-byte intset encoding worst-case */
        int n = snprintf(bufs[i], sizeof(bufs[i]), "%lld", (long long)(10000000000LL + i));
        mems[i] = bufs[i];
        lens[i] = (size_t)n;
    }
    crdtBuf d;
    int added = orSetLocalAdd(big, mems, lens, 500, 1000, 1, 0, 0, &d);
    assert(added == 500);
    crdtBufFree(&d);
    assert(big->is_hash == 0);
    size_t mem500 = orSetMemUsage(big);
    printf("  500-int64 crdt_intset mem_usage = %zu B (<= 4500 B vs 48000 B dict)\n", mem500);
    assert(mem500 <= 4500);

    /* 2. Concurrent SADD vs SREM Add-Wins convergence */
    aaORSet *s1 = orSetCreate();
    aaORSet *s2 = orSetCreate();
    const char *x = "item_x";
    size_t xl = strlen(x);
    crdtBuf d_init, d_rem, d_add;
    assert(orSetLocalAdd(s1, &x, &xl, 1, 100, 1, 1, 0xaaaULL, &d_init) == 1);
    assert(orSetMergeDelta(s2, (const char *)d_init.data, d_init.len, 100, 1, 1, 0xaaaULL) >= 0);
    crdtBufFree(&d_init);

    assert(orSetLocalRem(s1, &x, &xl, 1, 150, 1, 1, 0xaaaULL, &d_rem) == 1);
    assert(orSetLocalAdd(s2, &x, &xl, 1, 160, 2, 1, 0xbbbULL, &d_add) == 0);
    assert(d_add.len > 0);

    assert(orSetMergeDelta(s1, (const char *)d_add.data, d_add.len, 160, 2, 1, 0xbbbULL) >= 0);
    assert(orSetMergeDelta(s2, (const char *)d_rem.data, d_rem.len, 150, 1, 1, 0xaaaULL) >= 0);
    crdtBufFree(&d_rem);
    crdtBufFree(&d_add);

    assert(orSetIsMember(s1, x, xl) == 1);
    assert(orSetIsMember(s2, x, xl) == 1);

    /* 3. GC tombstones at per-origin causal stability horizon (fail-closed + 3-region C lagging) */
    const char *y = "42";
    size_t yl = 2;
    assert(orSetLocalAdd(s1, &y, &yl, 1, 200, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetLocalRem(s1, &y, &yl, 1, 210, 1, 1, 0xaaaULL, &d) == 1);
    crdtBufFree(&d);
    assert(orSetGcTombstones(s1, NULL, NULL) == 0);
    testVecGcState gs = {0};
    gs.horizon[1] = 210;
    gs.horizon[3] = 50;
    gs.global_floor = 50;
    assert(orSetGcTombstones(s1, testVecGcQuery, &gs) == 0);
    assert(orSetHasPendingTombstones(s1) == 1);
    /* Strict < boundary: at horizon 210, "item_x"@150 purges (1) while "42"@210 stays pending. */
    gs.horizon[3] = 210;
    gs.global_floor = 210;
    assert(orSetGcTombstones(s1, testVecGcQuery, &gs) == 1);
    assert(orSetHasPendingTombstones(s1) == 1);
    gs.horizon[1] = 211;
    gs.horizon[3] = 211;
    gs.global_floor = 211;
    assert(orSetGcTombstones(s1, testVecGcQuery, &gs) == 1);
    assert(orSetHasPendingTombstones(s1) == 0);

    /* 4. 500 individual sequential SADD calls check */
    aaORSet *seq = orSetCreate();
    for (int i = 0; i < 500; i++) {
        crdtBuf ds;
        assert(orSetLocalAdd(seq, &mems[i], &lens[i], 1, (uint64_t)(1000 + i), 1, 0, 0, &ds) == 1);
        crdtBufFree(&ds);
    }
    assert(seq->is_hash == 0);
    size_t seq_mem = orSetMemUsage(seq);
    printf("  500-int64 sequential crdt_intset mem_usage = %zu B (<= 8500 B vs 48000 B dict)\n", seq_mem);
    assert(seq_mem <= 8500);
    orSetFree(seq);

    /* 5. SPOP deterministic delta replay & 513-int crdt_intset -> aaORHash upgrade */
    aaORSet *pop1 = orSetCreate();
    aaORSet *pop2 = orSetCreate();
    for (int i = 0; i < 513; i++) {
        char mb[16];
        size_t ml = (size_t)snprintf(mb, sizeof(mb), "%d", i + 1);
        const char *mp = mb;
        crdtBuf dp;
        orSetLocalAdd(pop1, &mp, &ml, 1, (uint64_t)(100 + i), 1, 0, 0, &dp);
        orSetMergeDelta(pop2, (const char *)dp.data, dp.len, (uint64_t)(100 + i), 1, 0, 0);
        crdtBufFree(&dp);
    }
    assert(pop1->is_hash == 1 && pop2->is_hash == 1);
    assert(orSetCard(pop1) == 513 && orSetCard(pop2) == 513);
    aaORMemberSlice *popped = NULL;
    size_t pn = 0;
    crdtBuf dpop;
    orSetLocalPop(pop1, 10, 900, 1, 0, 0, &popped, &pn, &dpop);
    assert(pn == 10);
    assert(orSetMergeDelta(pop2, (const char *)dpop.data, dpop.len, 900, 1, 0, 0) >= 0);
    assert(orSetCard(pop1) == 503 && orSetCard(pop2) == 503);
    for (size_t i = 0; i < pn; i++) {
        assert(!orSetIsMember(pop2, popped[i].ptr, popped[i].len));
    }
    orSetFreeMembersList(popped, pn);
    crdtBufFree(&dpop);
    orSetFree(pop1);
    orSetFree(pop2);

    orSetFree(big);
    orSetFree(s1);
    orSetFree(s2);

    /* 6. Regression: crdtIntset multi-origin concurrent same-member SADD -> SREM convergence */
    aaORSet *ms1 = orSetCreate();
    aaORSet *ms2 = orSetCreate();
    const char *m10 = "10";
    size_t m10l = 2;
    crdtBuf dms1, dms2, dms_rem;
    assert(orSetLocalAdd(ms1, &m10, &m10l, 1, 500, 1, 0, 0, &dms1) == 1);
    assert(orSetLocalAdd(ms2, &m10, &m10l, 1, 510, 2, 0, 0, &dms2) == 1);
    assert(orSetMergeDelta(ms1, (const char *)dms2.data, dms2.len, 510, 2, 0, 0) >= 0);
    assert(orSetMergeDelta(ms2, (const char *)dms1.data, dms1.len, 500, 1, 0, 0) >= 0);
    crdtBufFree(&dms1);
    crdtBufFree(&dms2);
    assert(orSetLocalRem(ms1, &m10, &m10l, 1, 520, 1, 0, 0, &dms_rem) == 1);
    assert(orSetMergeDelta(ms2, (const char *)dms_rem.data, dms_rem.len, 520, 1, 0, 0) >= 0);
    crdtBufFree(&dms_rem);
    assert(orSetCard(ms1) == 0 && orSetCard(ms2) == 0);
    assert(orSetIsMember(ms1, m10, m10l) == 0 && orSetIsMember(ms2, m10, m10l) == 0);
    orSetFree(ms1);
    orSetFree(ms2);

    printf("[PASS] test_orset_intset_and_add_wins\n");
}

static void test_hash_listpack_ttl_and_clash(void) {
    /* 1. 50-field crdt_listpack RSS check */
    aaHash *lh = aaHashCreate();
    const char *flds[50], *vals[50];
    size_t fls[50], vls[50];
    char fb[50][16], vb[50][32];
    for (int i = 0; i < 50; i++) {
        fls[i] = (size_t)snprintf(fb[i], sizeof(fb[i]), "field_%04d", i);
        vls[i] = (size_t)snprintf(vb[i], sizeof(vb[i]), "value_payload_%06d", i);
        flds[i] = fb[i]; vals[i] = vb[i];
    }
    crdtBuf hd;
    int cr = 0;
    aaHashLocalSet(lh, flds, fls, vals, vls, 50, -1, 1000, 500, 1, &hd, &cr);
    assert(cr == 50);
    assert(lh->is_dict == 0);
    size_t lp_mem = aaHashMemUsage(lh);
    printf("  50-field crdt_listpack mem_usage = %zu B (<= 2200 B vs 4800 B dict)\n", lp_mem);
    assert(lp_mem <= 2200);
    crdtBufFree(&hd);
    aaHashFree(lh);

    /* 2. Type clash SET@105 vs HSET f0@100 + HSET f1@110 */
    aaHash *h1 = aaHashCreate();
    aaHash *h2 = aaHashCreate();
    const char *f0 = "f0", *v0 = "v0", *f1 = "f1", *v1 = "v1";
    size_t fl0 = 2, vl0 = 2, fl1 = 2, vl1 = 2;
    crdtBuf d0, d1;
    aaHashLocalSet(h1, &f0, &fl0, &v0, &vl0, 1, -1, 100, 100, 1, &d0, &cr);
    aaHashLocalSet(h1, &f1, &fl1, &v1, &vl1, 1, -1, 110, 110, 1, &d1, &cr);
    crdtBufFree(&d0);

    /* DC-2 had SET "str"@105 -> receives d1@110 */
    aaHashOnReset(h2, 105, 2);
    assert(aaHashMergeDelta(h2, (const char *)d1.data, d1.len, 110, 1, 0, 0) >= 0);
    crdtBufFree(&d1);

    /* DC-1 receives SET "str"@105 -> on_tombstone_reset(105) */
    assert(aaHashOnReset(h1, 105, 2) == 1);

    assert(aaHashLen(h1, 200) == 1 && !aaHashExists(h1, f0, 2, 200) && aaHashExists(h1, f1, 2, 200));
    assert(aaHashLen(h2, 200) == 1 && !aaHashExists(h2, f0, 2, 200) && aaHashExists(h2, f1, 2, 200));

    /* 3. Field PN-Counter + Field TTL HPERSIST revival */
    char outv[64];
    size_t outl = 0;
    const char *err = NULL;
    crdtBuf pd1;
    assert(aaHashLocalIncrBy(h1, "cnt", 3, 7, 200, 120, 1, 2, 0x33ULL, &pd1, outv, sizeof(outv), &outl, &err));
    assert(strcmp(outv, "7") == 0);
    assert(aaHashMergeDelta(h2, (const char *)pd1.data, pd1.len, 120, 1, 2, 0x33ULL) >= 0);
    crdtBufFree(&pd1);
    char *got = NULL;
    size_t gl = 0;
    assert(aaHashGet(h2, "cnt", 3, 200, &got, &gl) && strcmp(got, "7") == 0);
    crdt_free(got);

    /* Field TTL set on f1 to 300ms, expires at 300ms on h2, persisted at hlc=150 on h1 -> resurrects on h2! */
    int exp_res = 0;
    crdtBuf td1, td2;
    aaHashLocalExpire(h1, &f1, &fl1, 1, 300, 0, 200, 130, 1, &exp_res, &td1);
    assert(exp_res == 1);
    assert(aaHashMergeDelta(h2, (const char *)td1.data, td1.len, 130, 1, 0, 0) >= 0);
    crdtBufFree(&td1);

    /* At now=350ms, h2 lazily expires f1 (tomb_hlc = 130); h1 runs HPERSIST at hlc=150 */
    assert(aaHashExists(h2, f1, 2, 350) == 0);
    aaHashLocalExpire(h1, &f1, &fl1, 1, -1, 0, 250, 150, 1, &exp_res, &td2);
    assert(exp_res == 1);
    assert(aaHashMergeDelta(h2, (const char *)td2.data, td2.len, 150, 1, 0, 0) >= 0);
    crdtBufFree(&td2);
    assert(aaHashExists(h2, f1, 2, 400) == 1);

    /* State roundtrip & 10 MB Hash 1-field HSET delta size */
    crdtBuf st;
    assert(aaHashEncodeState(h1, &st));
    assert(st.data[0] == 2); /* HASH_STATE_VERSION == 2 */
    aaHash *h3 = aaHashDecodeState((const char *)st.data, st.len);
    assert(h3 != NULL && aaHashLen(h3, 400) == 2);
    crdtBufFree(&st);

    aaHash *big_h = aaHashCreate();
    char *big_val = (char *)malloc(1024);
    memset(big_val, 'A', 1024);
    char kbuf[32];
    for (int i = 0; i < 10000; i++) {
        size_t kl = (size_t)snprintf(kbuf, sizeof(kbuf), "bf_%05d", i);
        const char *kp = kbuf, *vp = big_val;
        size_t vl = 1024;
        int cr1 = 0;
        aaHashLocalSet(big_h, &kp, &kl, &vp, &vl, 1, -1, 1000, 100, 1, NULL, &cr1);
    }
    const char *one_f = "hot_fld", *one_v = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    size_t one_fl = 7, one_vl = 64;
    crdtBuf one_delta;
    int cr_one = 0;
    aaHashLocalSet(big_h, &one_f, &one_fl, &one_v, &one_vl, 1, -1, 1000, 200, 1, &one_delta, &cr_one);
    printf("  10 MB Hash 1-field (64B) HSET OP_CRDT_DELTA payload = %zu B (total AAFRAME ~ %zu B)\n",
           one_delta.len, one_delta.len + 76);
    assert(one_delta.len < 128);
    crdtBufFree(&one_delta);
    free(big_val);
    aaHashFree(big_h);

    /* 4. Regression: HSETEX KEEPTTL preserves field TTL in dict locally + remotely,
     * and TTL promote with val_hlc < f->val_hlc still applies newer ttl_hlc. */
    aaHash *kh1 = aaHashCreate();
    aaHash *kh2 = aaHashCreate();
    const char *kf = "kf", *kv1 = "v1", *kv2 = "v2", *kv3 = "v3";
    size_t kfl = 2, kvl = 2;
    crdtBuf kd1, kd2, kd3, kp1;
    assert(aaHashLocalSet(kh1, &kf, &kfl, &kv1, &kvl, 1, 5000, 1000, 200, 1, &kd1, &cr) == 1);
    assert(aaHashMergeDelta(kh2, (const char *)kd1.data, kd1.len, 200, 1, 0, 0) >= 0);
    crdtBufFree(&kd1);
    assert(aaHashFieldTTL(kh1, kf, kfl, 1000, 1) > 0);
    assert(aaHashFieldTTL(kh2, kf, kfl, 1000, 1) > 0);

    /* HSETEX KEEPTTL (expire_at_ms == -2) */
    assert(aaHashLocalSet(kh1, &kf, &kfl, &kv2, &kvl, 1, -2, 1100, 220, 1, &kd2, &cr) == 1);
    assert(aaHashMergeDelta(kh2, (const char *)kd2.data, kd2.len, 220, 1, 0, 0) >= 0);
    crdtBufFree(&kd2);
    assert(aaHashGet(kh1, kf, kfl, 1100, &got, &gl) && strcmp(got, "v2") == 0);
    crdt_free(got);
    assert(aaHashGet(kh2, kf, kfl, 1100, &got, &gl) && strcmp(got, "v2") == 0);
    crdt_free(got);
    assert(aaHashFieldTTL(kh1, kf, kfl, 1100, 1) == 3900);
    assert(aaHashFieldTTL(kh2, kf, kfl, 1100, 1) == 3900);

    /* Concurrent higher-HLC HSET v3 on kh2 vs HPERSIST on kh1 (ttl_hlc=240 > val_hlc=230) */
    assert(aaHashLocalSet(kh2, &kf, &kfl, &kv3, &kvl, 1, 5000, 1200, 230, 2, &kd3, &cr) == 1);
    assert(aaHashLocalExpire(kh1, &kf, &kfl, 1, -1, 0, 1200, 240, 1, &exp_res, &kp1) == 1);
    assert(aaHashMergeDelta(kh1, (const char *)kd3.data, kd3.len, 230, 2, 0, 0) >= 0);
    assert(aaHashMergeDelta(kh2, (const char *)kp1.data, kp1.len, 240, 1, 0, 0) >= 0);
    crdtBufFree(&kd3);
    crdtBufFree(&kp1);
    assert(aaHashGet(kh1, kf, kfl, 6000, &got, &gl) && strcmp(got, "v3") == 0);
    crdt_free(got);
    assert(aaHashGet(kh2, kf, kfl, 6000, &got, &gl) && strcmp(got, "v3") == 0);
    crdt_free(got);
    assert(aaHashFieldTTL(kh1, kf, kfl, 6000, 1) == -1);
    assert(aaHashFieldTTL(kh2, kf, kfl, 6000, 1) == -1);
    aaHashFree(kh1);
    aaHashFree(kh2);

    aaHashFree(h1);
    aaHashFree(h2);
    aaHashFree(h3);
    printf("[PASS] test_hash_listpack_ttl_and_clash\n");
}

static void test_v2_codecs_overflow_lineage_and_tiebreaks(void) {
    /* 1. FNV-1a 64-bit replid_tag contract */
    assert(crdtReplidTag64(NULL) == 0);
    assert(crdtReplidTag64("") == 0);
    assert(crdtReplidTag64("-") == 0);
    assert(crdtReplidTag64("0000000000000000000000000000000000000000") == 0);
    const char *rid_a = "0123456789abcdef0123456789abcdef01234567";
    const char *rid_b = "fedcba9876543210fedcba9876543210fedcba98";
    uint64_t expected_a = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < 40; i++) {
        expected_a ^= (unsigned char)rid_a[i];
        expected_a *= 0x100000001b3ULL;
    }
    uint64_t tag_a = crdtReplidTag64(rid_a);
    uint64_t tag_b = crdtReplidTag64(rid_b);
    assert(tag_a == expected_a && tag_a != 0 && tag_a != tag_b);

    /* 2. PN-Counter 128-bit accumulator past UINT64_MAX + split-brain writer isolation + overflow guard */
    aaPNCounter *pn = pnCounterCreate();
    aaPNCounter *pn_peer = pnCounterCreate();
    const char *err = NULL;
    crdtBuf d;
    for (int i = 0; i < 3; i++) {
        assert(pnCounterApplyInt(pn, INT64_MAX, (uint64_t)(100 + i * 2), 1, 1, tag_a, &d, &err));
        assert(d.len == 44);
        assert(pnCounterMergeDelta(pn_peer, (const char *)d.data, d.len, (uint64_t)(100 + i * 2), 1, 1, tag_a) >= 0);
        crdtBufFree(&d);
        assert(pnCounterApplyInt(pn, -INT64_MAX, (uint64_t)(101 + i * 2), 1, 1, tag_a, &d, &err));
        assert(d.len == 44);
        assert(pnCounterMergeDelta(pn_peer, (const char *)d.data, d.len, (uint64_t)(101 + i * 2), 1, 1, tag_a) >= 0);
        crdtBufFree(&d);
    }
    assert(pn->num_slots == 1);
    assert(pn->slots[0].p_val > (crdt_u128)UINT64_MAX);
    assert(pn->slots[0].n_val > (crdt_u128)UINT64_MAX);
    char buf[128];
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    pnCounterFormatValue(pn_peer, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);

    /* v3 state round-trip keeps full 128-bit slot and writer lineage */
    crdtBuf st;
    assert(pnCounterEncodeState(pn, &st));
    assert(st.data[0] == 3);
    aaPNCounter *pn_rt = pnCounterDecodeState((const char *)st.data, st.len);
    crdtBufFree(&st);
    assert(pn_rt != NULL && pn_rt->num_slots == 1);
    assert(pn_rt->slots[0].writer_epoch == 1 && pn_rt->slots[0].replid_tag == tag_a);
    assert(pn_rt->slots[0].p_val == pn->slots[0].p_val);
    pnCounterFree(pn_rt);

    /* Split-brain writer with same deployment_id=1 but different (writer_epoch, replid_tag) gets its own slot */
    assert(pnCounterApplyInt(pn, 42, 200, 1, 2, tag_b, &d, &err));
    assert(pn->num_slots == 2);
    assert(pnCounterMergeDelta(pn_peer, (const char *)d.data, d.len, 200, 1, 2, tag_b) >= 0);
    crdtBufFree(&d);
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "42") == 0);
    pnCounterFormatValue(pn_peer, buf, sizeof(buf));
    assert(strcmp(buf, "42") == 0);

    /* Reserved opcode 7 must be rejected */
    uint8_t op7[44] = {0};
    op7[0] = 7;
    assert(pnCounterMergeDelta(pn, (const char *)op7, sizeof(op7), 300, 1, 2, tag_b) == -1);

    /* Overflow guard: p_val == INT128_MAX fails closed without mutating slot */
    aaPNCounter *ov = pnCounterCreate();
    crdt_u128 i128_max = ((~(crdt_u128)0) >> 1);
    assert(pnCounterApplyInt(ov, 1, 10, 1, 1, tag_a, NULL, &err));
    ov->slots[0].p_val = i128_max;
    ov->slots[0].n_val = i128_max;
    err = NULL;
    assert(pnCounterApplyInt(ov, 1, 11, 1, 1, tag_a, NULL, &err) == 0);
    assert(err && strcmp(err, "increment or decrement would overflow") == 0);
    assert(ov->slots[0].p_val == i128_max);

    /* pnU128ToI128 guard inside pnEvalRawChecked: p_val == INT128_MAX + 1 fails closed */
    ov->slots[0].p_val = i128_max + 1;
    ov->slots[0].n_val = 0;
    assert(pnCounterApplyInt(ov, 1, 12, 1, 1, tag_a, NULL, &err) == 0);
    assert(pnCounterFormatValue(ov, buf, sizeof(buf)) == 0);
    pnCounterFree(ov);

    /* Live E2E regression: merging INT128_MAX delta into non-zero counter fails closed without corruption */
    aaPNCounter *ov_live = pnCounterCreate();
    assert(pnCounterApplyInt(ov_live, 1, 10, 1, 1, tag_a, NULL, &err));
    crdtBuf ov_d;
    crdtBufInit(&ov_d);
    crdtBufPutU8(&ov_d, 5); /* PN_DELTA_OP_P_INT128 */
    crdtBufPutU8(&ov_d, 0);
    crdtBufPutU64(&ov_d, UINT64_MAX);
    crdtBufPutU64(&ov_d, 0x7FFFFFFFFFFFFFFFULL); /* INT128_MAX */
    crdtBufPutU64(&ov_d, 0); crdtBufPutU16(&ov_d, 0);
    crdtBufPutU64(&ov_d, 1); crdtBufPutU64(&ov_d, tag_b);
    assert(pnCounterMergeDelta(ov_live, (const char *)ov_d.data, ov_d.len, 20, 2, 1, tag_b) == -1);
    crdtBufFree(&ov_d);
    assert(ov_live->num_slots == 1);
    assert(pnCounterFormatValue(ov_live, buf, sizeof(buf)) == 1 && strcmp(buf, "1") == 0);
    pnCounterFree(ov_live);

    /* pnUpgradeToFloat must NOT mutate int counter when float delta overflows */
    aaPNCounter *uf = pnCounterCreate();
    assert(pnCounterApplyInt(uf, 42, 10, 1, 1, tag_a, NULL, &err));
    assert(pnCounterApplyFloatStr(uf, "1e30", 4, 11, 1, 1, tag_a, NULL, &err) == 0);
    assert(uf->is_float == 0);
    assert(pnCounterFormatValue(uf, buf, sizeof(buf)) == 2 && strcmp(buf, "42") == 0);
    /* Reject non-zero fractional digit past 18 decimal places; allow trailing zeros */
    crdt_i128 ftmp = 0;
    assert(pnParseFixed128("0.1234567890123456789", 21, &ftmp) == 0);
    assert(pnParseFixed128("0.12345678901234567800", 22, &ftmp) == 1);
    /* Clone round-trip */
    aaPNCounter *uf_copy = pnCounterClone(uf);
    assert(uf_copy != NULL && uf_copy->slots[0].p_val == 42);
    assert(pnCounterApplyInt(uf_copy, 8, 12, 1, 1, tag_a, NULL, &err));
    pnCounterFormatValue(uf, buf, sizeof(buf));
    assert(strcmp(buf, "42") == 0);
    pnCounterFormatValue(uf_copy, buf, sizeof(buf));
    assert(strcmp(buf, "50") == 0);
    pnCounterFree(uf);
    pnCounterFree(uf_copy);

    /* Legacy v1 PN delta (18 B op=1) & v1 PN state (ver=1) read-only compat */
    crdtBuf v1d;
    crdtBufInit(&v1d);
    crdtBufPutU8(&v1d, 1); /* PN_DELTA_OP_P_INT */
    crdtBufPutU8(&v1d, 0);
    crdtBufPutU64(&v1d, 9);
    crdtBufPutU64(&v1d, 0);
    assert(v1d.len == 18);
    aaPNCounter *v1c = pnCounterCreate();
    assert(pnCounterMergeDelta(v1c, (const char *)v1d.data, v1d.len, 10, 3, 5, tag_a) == 1);
    crdtBufFree(&v1d);
    pnCounterFormatValue(v1c, buf, sizeof(buf));
    assert(strcmp(buf, "9") == 0);
    assert(v1c->slots[0].writer_epoch == 5 && v1c->slots[0].replid_tag == tag_a);

    crdtBuf v1st;
    crdtBufInit(&v1st);
    crdtBufPutU8(&v1st, 1); /* ver=1 */
    crdtBufPutU8(&v1st, 0x02U); /* HAS_BASE */
    crdtBufPutU64(&v1st, 0);
    crdtBufPutU16(&v1st, 0);
    crdtBufPutU64(&v1st, 50);
    crdtBufPutU16(&v1st, 1);
    crdtBufPutI64(&v1st, 100);
    crdtBufPutU16(&v1st, 1);
    crdtBufPutU16(&v1st, 2);
    crdtBufPutU64(&v1st, 60);
    crdtBufPutU64(&v1st, 0);
    crdtBufPutU64(&v1st, 7);
    crdtBufPutU64(&v1st, 0);
    aaPNCounter *v1dec = pnCounterDecodeState((const char *)v1st.data, v1st.len);
    crdtBufFree(&v1st);
    assert(v1dec != NULL);
    pnCounterFormatValue(v1dec, buf, sizeof(buf));
    assert(strcmp(buf, "107") == 0);
    pnCounterFree(v1dec);
    pnCounterFree(v1c);

    /* 3. Equal-HLC reset tie-break on PN-Counter (200, 2) > (200, 1) */
    pnCounterFree(pn);
    pnCounterFree(pn_peer);
    pn = pnCounterCreate();
    pnCounterOnReset(pn, 200, 1);
    assert(pnCounterApplyInt(pn, 11, 200, 2, 1, tag_a, NULL, &err)); /* survives (200,1) */
    crdtBuf rd_lo, rd_hi;
    crdtBufInit(&rd_lo);
    crdtBufPutU8(&rd_lo, 5); /* PN_DELTA_OP_P_INT128 */
    crdtBufPutU8(&rd_lo, 0x01U); /* HAS_RESET */
    crdtBufPutU64(&rd_lo, 1); crdtBufPutU64(&rd_lo, 0);
    crdtBufPutU64(&rd_lo, 200); crdtBufPutU16(&rd_lo, 0); /* lower origin: no reset */
    crdtBufPutU64(&rd_lo, 1); crdtBufPutU64(&rd_lo, tag_b);
    assert(pnCounterMergeDelta(pn, (const char *)rd_lo.data, rd_lo.len, 190, 3, 1, tag_b) == 0);
    assert(pn->reset_deployment == 1);
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "11") == 0);
    crdtBufFree(&rd_lo);

    crdtBufInit(&rd_hi);
    crdtBufPutU8(&rd_hi, 5);
    crdtBufPutU8(&rd_hi, 0x01U);
    crdtBufPutU64(&rd_hi, 1); crdtBufPutU64(&rd_hi, 0);
    crdtBufPutU64(&rd_hi, 200); crdtBufPutU16(&rd_hi, 2); /* equal HLC, higher region: resets (200,2)! */
    crdtBufPutU64(&rd_hi, 1); crdtBufPutU64(&rd_hi, tag_b);
    assert(pnCounterMergeDelta(pn, (const char *)rd_hi.data, rd_hi.len, 190, 3, 1, tag_b) == 1);
    assert(pn->reset_deployment == 2);
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    crdtBufFree(&rd_hi);
    pnCounterFree(pn);

    /* 4. OR-Set v2 state round-trip + del_deployment reset tie-break + split-brain dots + v1 compat */
    aaORSet *os = orSetCreate();
    const char *m_str = "alpha";
    size_t m_len = 5;
    assert(orSetLocalAdd(os, &m_str, &m_len, 1, 100, 1, 3, tag_a, &d) == 1);
    crdtBufFree(&d);
    /* Split-brain dot: same (hlc=100, orig=1), different (epoch=4, tag_b) */
    assert(orSetLocalAdd(os, &m_str, &m_len, 1, 100, 1, 4, tag_b, &d) == 0);
    crdtBufFree(&d);
    assert(os->u.ht->buckets[crdtHashBytes(m_str, m_len) & (os->u.ht->num_buckets - 1)]->num_dots == 2);

    /* Rem records del_deployment=5, del_epoch=9, del_replid_tag=tag_b */
    assert(orSetLocalRem(os, &m_str, &m_len, 1, 150, 5, 9, tag_b, &d) == 1);
    crdtBufFree(&d);
    assert(orSetHasPendingTombstones(os) == 1);

    /* Encode/decode v2 state preserves is_hash=1, dot/del epoch & tag, and del_deployment=5 */
    crdtBuf ost;
    assert(orSetEncodeState(os, &ost));
    assert(ost.data[0] == 2 && ost.data[11] == 1); /* ver=2, is_hash=1 */
    aaORSet *os_rt = orSetDecodeState((const char *)ost.data, ost.len);
    crdtBufFree(&ost);
    assert(os_rt != NULL && os_rt->is_hash == 1);
    /* Reset at (150, 3): tomb del=(150, 5) MUST survive (hardcoded 0 bug regression!) */
    orSetOnReset(os_rt, 150, 3);
    assert(orSetHasPendingTombstones(os_rt) == 1);
    /* Reset at (150, 5): tomb del=(150, 5) MUST now be pruned */
    orSetOnReset(os_rt, 150, 5);
    assert(orSetHasPendingTombstones(os_rt) == 0);
    orSetFree(os_rt);
    orSetFree(os);

    /* OR-Set intset v2 extra_tombs round-trip */
    aaORSet *ois = orSetCreate();
    const char *m_int = "77";
    size_t mi_len = 2;
    assert(orSetLocalAdd(ois, &m_int, &mi_len, 1, 100, 1, 2, tag_a, &d) == 1);
    crdtBufFree(&d);
    assert(orSetLocalRem(ois, &m_int, &mi_len, 1, 120, 6, 4, tag_b, &d) == 1);
    crdtBufFree(&d);
    assert(ois->is_hash == 0);
    assert(orSetEncodeState(ois, &ost));
    assert(ost.data[0] == 2 && ost.data[11] == 0); /* ver=2, is_hash=0 */
    aaORSet *ois_rt = orSetDecodeState((const char *)ost.data, ost.len);
    crdtBufFree(&ost);
    assert(ois_rt != NULL && orSetHasPendingTombstones(ois_rt) == 1);
    orSetOnReset(ois_rt, 120, 5);
    assert(orSetHasPendingTombstones(ois_rt) == 1);
    orSetOnReset(ois_rt, 120, 6);
    assert(orSetHasPendingTombstones(ois_rt) == 0);
    orSetFree(ois_rt);
    orSetFree(ois);

    /* OR-Set equal-HLC reset tie-break via v2 delta header (opcode 3) */
    aaORSet *or_tie = orSetCreate();
    orSetOnReset(or_tie, 200, 1);
    assert(orSetLocalAdd(or_tie, &m_str, &m_len, 1, 200, 2, 1, tag_a, NULL) == 1);
    crdtBuf ord;
    crdtBufInit(&ord);
    crdtBufPutU8(&ord, 3); /* ORSET_DELTA_ADD_V2 */
    crdtBufPutU64(&ord, 200);
    crdtBufPutU16(&ord, 2); /* delta_reset_orig=2 > reset_deployment=1 */
    crdtBufPutULEB128(&ord, 1);
    crdtBufPutLenBytes(&ord, "beta", 4);
    assert(orSetMergeDelta(or_tie, (const char *)ord.data, ord.len, 210, 3, 1, tag_b) == 1);
    crdtBufFree(&ord);
    assert(or_tie->reset_deployment == 2);
    assert(orSetIsMember(or_tie, m_str, m_len) == 0);
    assert(orSetIsMember(or_tie, "beta", 4) == 1);
    orSetFree(or_tie);

    /* Unambiguous v2 delta: malformed ORSET_DELTA_ADD_V2 must fail (-1), never fall back to v1 */
    aaORSet *or_bad = orSetCreate();
    crdtBufInit(&ord);
    crdtBufPutU8(&ord, 3); /* ORSET_DELTA_ADD_V2 missing 2-byte delta_reset_orig */
    crdtBufPutU64(&ord, 0);
    crdtBufPutULEB128(&ord, 1);
    crdtBufPutLenBytes(&ord, "x", 1);
    assert(orSetMergeDelta(or_bad, (const char *)ord.data, ord.len, 50, 1, 0, 0) == -1);
    crdtBufFree(&ord);
    orSetFree(or_bad);

    /* Out-of-order ORSET_DELTA_REM_V2 preserves (dot_epoch, dot_replid_tag) and prevents resurrection */
    aaORSet *or_a = orSetCreate();
    aaORSet *or_b = orSetCreate();
    crdtBuf d_sadd, d_srem;
    const char *oo_mem = "ghost";
    size_t oo_len = 5;
    assert(orSetLocalAdd(or_a, &oo_mem, &oo_len, 1, 300, 1, 7, tag_a, &d_sadd) == 1);
    assert(orSetLocalRem(or_a, &oo_mem, &oo_len, 1, 310, 1, 7, tag_a, &d_srem) == 1);
    assert(d_srem.data[0] == 4); /* ORSET_DELTA_REM_V2 */
    /* Deliver REM_V2 BEFORE ADD_V2 on or_b */
    assert(orSetMergeDelta(or_b, (const char *)d_srem.data, d_srem.len, 310, 1, 7, tag_a) == 1);
    assert(orSetMergeDelta(or_b, (const char *)d_sadd.data, d_sadd.len, 300, 1, 7, tag_a) == 0);
    assert(orSetIsMember(or_b, oo_mem, oo_len) == 0);
    /* Same out-of-order check on crdtIntset path */
    aaORSet *oi_a = orSetCreate();
    aaORSet *oi_b = orSetCreate();
    const char *oo_int = "42";
    size_t ooi_len = 2;
    crdtBuf di_add, di_rem;
    assert(orSetLocalAdd(oi_a, &oo_int, &ooi_len, 1, 300, 1, 9, tag_b, &di_add) == 1);
    assert(orSetLocalRem(oi_a, &oo_int, &ooi_len, 1, 310, 1, 9, tag_b, &di_rem) == 1);
    assert(orSetMergeDelta(oi_b, (const char *)di_rem.data, di_rem.len, 310, 1, 9, tag_b) == 1);
    assert(orSetMergeDelta(oi_b, (const char *)di_add.data, di_add.len, 300, 1, 9, tag_b) == 0);
    assert(orSetIsMember(oi_b, oo_int, ooi_len) == 0);
    crdtBufFree(&d_sadd); crdtBufFree(&d_srem);
    crdtBufFree(&di_add); crdtBufFree(&di_rem);
    orSetFree(or_a); orSetFree(or_b);
    orSetFree(oi_a); orSetFree(oi_b);

    /* OR-Set intset sparse-tail reset when base_hlc > reset_hlc */
    aaORSet *oi_rst = orSetCreate();
    const char *i1 = "10", *i2 = "20";
    size_t i1l = 2, i2l = 2;
    assert(orSetLocalAdd(oi_rst, &i1, &i1l, 1, 500, 1, 1, tag_a, NULL) == 1);
    assert(orSetLocalAdd(oi_rst, &i2, &i2l, 1, 100, 2, 1, tag_b, NULL) == 1);
    assert(oi_rst->is_hash == 0 && oi_rst->base_hlc == 500);
    orSetOnReset(oi_rst, 200, 1);
    assert(orSetIsMember(oi_rst, i1, i1l) == 1);
    assert(orSetIsMember(oi_rst, i2, i2l) == 0);
    orSetFree(oi_rst);

    /* OR-Set clone deep copy */
    aaORSet *or_orig = orSetCreate();
    assert(orSetLocalAdd(or_orig, &m_str, &m_len, 1, 100, 1, 3, tag_a, NULL) == 1);
    aaORSet *or_copy = orSetClone(or_orig);
    assert(or_copy != NULL && orSetIsMember(or_copy, m_str, m_len) == 1);
    orSetLocalRem(or_copy, &m_str, &m_len, 1, 110, 1, 3, tag_a, NULL);
    assert(orSetIsMember(or_orig, m_str, m_len) == 1);
    assert(orSetIsMember(or_copy, m_str, m_len) == 0);
    orSetFree(or_orig);
    orSetFree(or_copy);

    /* OR-Set legacy v1 delta read-only compat */
    aaORSet *or_v1 = orSetCreate();
    crdtBufInit(&ord);
    crdtBufPutU8(&ord, 1);
    crdtBufPutU64(&ord, 0); /* no delta_reset_orig in v1 */
    crdtBufPutULEB128(&ord, 1);
    crdtBufPutLenBytes(&ord, "old", 3);
    assert(orSetMergeDelta(or_v1, (const char *)ord.data, ord.len, 50, 1, 0, 0) == 1);
    crdtBufFree(&ord);
    assert(orSetIsMember(or_v1, "old", 3) == 1);
    orSetFree(or_v1);

    /* 5. Hash self-base equality guard (crdt_hash.c:545) + equal-HLC reset tie-break + v1 delta compat */
    aaHash *hh = aaHashCreate();
    const char *hf = "score", *hval10 = "10", *hval99 = "99";
    size_t hfl = 5, hvl = 2;
    int cr = 0;
    crdtBuf hset10, hset99;
    aaHashLocalSet(hh, &hf, &hfl, &hval10, &hvl, 1, -1, 1000, 100, 1, &hset10, &cr);
    char hov[64]; size_t ol = 0;
    assert(aaHashLocalIncrBy(hh, hf, hfl, 5, 1001, 110, 2, 1, tag_a, NULL, hov, sizeof(hov), &ol, &err));
    assert(strcmp(hov, "15") == 0);

    /* Re-deliver losing self-base HSET@100,1 -> MUST preserve base=10 (value stays 15) */
    assert(aaHashMergeDelta(hh, (const char *)hset10.data, hset10.len, 100, 1, 0, 0) == 0);
    crdtBufFree(&hset10);
    char *got = NULL; size_t gl = 0;
    assert(aaHashGet(hh, hf, hfl, 1002, &got, &gl) && strcmp(got, "15") == 0);
    crdt_free(got);

    /* Different concurrent losing HSET "99"@(105,3) -> resets base=10, leaving +5 */
    aaHash *tmp_h = aaHashCreate();
    aaHashLocalSet(tmp_h, &hf, &hfl, &hval99, &hvl, 1, -1, 1000, 105, 3, &hset99, &cr);
    aaHashFree(tmp_h);
    assert(aaHashMergeDelta(hh, (const char *)hset99.data, hset99.len, 105, 3, 0, 0) == 1);
    crdtBufFree(&hset99);
    assert(aaHashGet(hh, hf, hfl, 1003, &got, &gl) && strcmp(got, "5") == 0);
    crdt_free(got);

    /* Hash equal-HLC reset tie-break: reset=(200,1), field@(200,2), delta_reset=(200,2) drops it */
    aaHashOnReset(hh, 200, 1);
    const char *hf2 = "k2", *hv2 = "v2";
    size_t hf2l = 2, hv2l = 2;
    aaHashLocalSet(hh, &hf2, &hf2l, &hv2, &hv2l, 1, -1, 1004, 200, 2, NULL, &cr);
    assert(aaHashExists(hh, hf2, hf2l, 1005) == 1);
    crdtBuf hd;
    crdtBufInit(&hd);
    crdtBufPutU8(&hd, 0x11U); /* HASH_DELTA_SET | HASH_DELTA_V2_FLAG */
    crdtBufPutU64(&hd, 200);
    crdtBufPutU16(&hd, 2); /* equal HLC, higher origin */
    crdtBufPutULEB128(&hd, 1);
    crdtBufPutLenBytes(&hd, "k3", 2);
    crdtBufPutLenBytes(&hd, "v3", 2);
    assert(aaHashMergeDelta(hh, (const char *)hd.data, hd.len, 210, 3, 1, tag_b) == 1);
    crdtBufFree(&hd);
    assert(hh->reset_deployment == 2);
    assert(aaHashExists(hh, hf2, hf2l, 1006) == 0);
    assert(aaHashExists(hh, "k3", 2, 1006) == 1);

    /* Unambiguous v2 delta: malformed HASH_DELTA_SET_V2 (0x11) fails (-1), never falls back to v1 */
    crdtBufInit(&hd);
    crdtBufPutU8(&hd, 0x11U); /* missing 2-byte delta_reset_orig */
    crdtBufPutU64(&hd, 0);
    crdtBufPutULEB128(&hd, 1);
    crdtBufPutLenBytes(&hd, "a", 1);
    crdtBufPutLenBytes(&hd, "b", 1);
    assert(aaHashMergeDelta(hh, (const char *)hd.data, hd.len, 300, 1, 0, 0) == -1);
    crdtBufFree(&hd);

    /* Equal-(val_hlc, val_deployment) HSET vs HF_PN preserves HF_PN */
    const char *pf = "pf", *pv = "10";
    size_t pfl = 2, pvl = 2;
    crdtBuf hset_eq;
    aaHash *tmp_eq = aaHashCreate();
    aaHashLocalSet(tmp_eq, &pf, &pfl, &pv, &pvl, 1, -1, 1000, 310, 1, &hset_eq, &cr);
    aaHashFree(tmp_eq);
    assert(aaHashLocalIncrBy(hh, pf, pfl, 7, 1001, 310, 1, 1, tag_a, NULL, hov, sizeof(hov), &ol, &err));
    assert(aaHashMergeDelta(hh, (const char *)hset_eq.data, hset_eq.len, 310, 1, 0, 0) >= 0);
    crdtBufFree(&hset_eq);
    assert(aaHashGet(hh, pf, pfl, 1002, &got, &gl));
    crdt_free(got);

    /* HASH_DELTA_TTL* must ignore stale remote_hlc <= reset_hlc */
    crdtBuf httl;
    crdtBufInit(&httl);
    crdtBufPutU8(&httl, 0x16U); /* HASH_DELTA_TTL_PROMOTE | HASH_DELTA_V2_FLAG */
    crdtBufPutU64(&httl, 0); crdtBufPutU16(&httl, 0);
    crdtBufPutULEB128(&httl, 1);
    crdtBufPutLenBytes(&httl, "k3", 2);
    crdtBufPutU8(&httl, 1); /* set ttl */
    crdtBufPutI64(&httl, 2000);
    crdtBufPutU8(&httl, 0); /* no inline val */
    assert(aaHashMergeDelta(hh, (const char *)httl.data, httl.len, 150, 1, 0, 0) == 0);
    assert(aaHashFieldTTL(hh, "k3", 2, 1006, 1) == -1);
    crdtBufFree(&httl);

    /* aaHashClone deep copy */
    aaHash *hh_copy = aaHashClone(hh);
    assert(hh_copy != NULL && aaHashExists(hh_copy, "k3", 2, 1006) == 1);
    aaHashFree(hh_copy);
    aaHashFree(hh);

    /* aaHashMergeObject tombstone respects hashFieldEffectiveHlc(df) (ttl_hlc > tomb_hlc survives) */
    aaHash *m_dst = aaHashCreate();
    aaHash *m_src = aaHashCreate();
    const char *mf = "mf", *mv = "mv";
    size_t mfl = 2, mvl = 2;
    aaHashLocalSet(m_dst, &mf, &mfl, &mv, &mvl, 1, -1, 1000, 100, 1, NULL, &cr);
    int er = 0;
    aaHashLocalExpire(m_dst, &mf, &mfl, 1, 5000, 0, 1000, 200, 1, &er, NULL);
    aaHashLocalSet(m_src, &mf, &mfl, &mv, &mvl, 1, -1, 1000, 120, 2, NULL, &cr);
    aaHashLocalDel(m_src, &mf, &mfl, 1, 1000, 150, 2, NULL);
    aaHashMergeObject(m_dst, m_src);
    assert(aaHashExists(m_dst, mf, mfl, 1001) == 1);
    aaHashFree(m_dst);
    aaHashFree(m_src);

    /* Hash legacy v1 delta read-only compat */
    aaHash *hv1 = aaHashCreate();
    crdtBufInit(&hd);
    crdtBufPutU8(&hd, 1); /* HASH_DELTA_SET */
    crdtBufPutU64(&hd, 0); /* no delta_reset_orig in v1 */
    crdtBufPutULEB128(&hd, 1);
    crdtBufPutLenBytes(&hd, "a", 1);
    crdtBufPutLenBytes(&hd, "b", 1);
    assert(aaHashMergeDelta(hv1, (const char *)hd.data, hd.len, 50, 1, 0, 0) == 1);
    crdtBufFree(&hd);
    assert(aaHashExists(hv1, "a", 1, 100) == 1);
    aaHashFree(hv1);

    printf("[PASS] test_v2_codecs_overflow_lineage_and_tiebreaks\n");
}

static void test_remediation_regressions(void) {
    const char *err = NULL;
    char outv[128];
    size_t outl = 0;

    /* 1. 3-region vector GC anti-resurrection on OR-Set (hash + intset) and Hash */
    testVecGcState gs = {0};
    gs.horizon[1] = 200; /* A saw A=200 */
    gs.horizon[2] = 200; /* B saw B=200 */
    gs.horizon[3] = 50;  /* C lagging at 50 -> global_floor = 50 */
    gs.global_floor = 50;

    /* OR-Set hash path: A deletes "k" at (hlc=150, orig=1) while C lags at 50 */
    aaORSet *os = orSetCreate();
    const char *k = "alpha";
    size_t kl = 5;
    crdtBuf d_add, d_rem;
    assert(orSetLocalAdd(os, &k, &kl, 1, 100, 1, 1, 0x11ULL, &d_add) == 1);
    assert(orSetLocalRem(os, &k, &kl, 1, 150, 1, 1, 0x11ULL, &d_rem) == 1);
    crdtBufFree(&d_add);
    crdtBufFree(&d_rem);
    assert(orSetGcTombstones(os, NULL, NULL) == 0);
    gs.force_zero = 1;
    assert(orSetGcTombstones(os, testVecGcQuery, &gs) == 0);
    gs.force_zero = 0;
    assert(orSetGcTombstones(os, testVecGcQuery, &gs) == 0);
    assert(orSetHasPendingTombstones(os) == 1);
    /* deployment_id == 0 tombstone must never be GC'd (fail-closed) */
    os->u.ht->buckets[crdtHashBytes(k, kl) & (os->u.ht->num_buckets - 1)]->tombs[0].del_deployment = 0;
    gs.horizon[3] = 300;
    gs.global_floor = 200;
    assert(orSetGcTombstones(os, testVecGcQuery, &gs) == 0);
    assert(orSetHasPendingTombstones(os) == 1);
    /* Restore origin=1: now C caught up past 150, tombstone safely purged */
    os->u.ht->buckets[crdtHashBytes(k, kl) & (os->u.ht->num_buckets - 1)]->tombs[0].del_deployment = 1;
    assert(orSetGcTombstones(os, testVecGcQuery, &gs) == 1);
    assert(orSetHasPendingTombstones(os) == 0);
    orSetFree(os);

    /* Hash path: A deletes field "f" at (hlc=150, orig=1) while C lags at 50 */
    aaHash *gh = aaHashCreate();
    const char *gf = "f", *gv = "v";
    size_t gfl = 1, gvl = 1;
    int cr = 0;
    assert(aaHashLocalSet(gh, &gf, &gfl, &gv, &gvl, 1, -1, 1000, 100, 1, NULL, &cr) == 1);
    assert(aaHashLocalDel(gh, &gf, &gfl, 1, 1001, 150, 1, NULL) == 1);
    gs.horizon[3] = 50;
    gs.global_floor = 50;
    assert(aaHashGcTombstones(gh, NULL, NULL) == 0);
    assert(aaHashGcTombstones(gh, testVecGcQuery, &gs) == 0);
    assert(gh->u.dict->total_entries == 1);
    /* Simulate zero origin -> fail-closed */
    aaHashField *tf = NULL;
    for (size_t i = 0; i < gh->u.dict->num_buckets; i++) {
        if (gh->u.dict->buckets[i]) { tf = gh->u.dict->buckets[i]; break; }
    }
    assert(tf != NULL);
    tf->tomb_deployment = 0;
    gs.horizon[3] = 200;
    gs.global_floor = 200;
    assert(aaHashGcTombstones(gh, testVecGcQuery, &gs) == 0);
    tf->tomb_deployment = 1;
    assert(aaHashGcTombstones(gh, testVecGcQuery, &gs) == 1);
    assert(gh->u.dict->total_entries == 0);
    aaHashFree(gh);

    /* 2. HINCRBYFLOAT nan atomic rollback (missing field, tombstoned field with TTL meta, existing HF_STR) */
    aaHash *rh = aaHashCreate();
    assert(aaHashLocalIncrByFloat(rh, "phantom", 7, "nan", 3, 1000, 100, 1, 1, 0xaaULL,
                                  NULL, outv, sizeof(outv), &outl, &err) == 0);
    assert(aaHashLen(rh, 1000) == 0);
    assert(aaHashExists(rh, "phantom", 7, 1000) == 0);
    assert(rh->u.dict->active_count == 0 && rh->u.dict->total_entries == 0);

    /* Tombstoned field with preserved ttl_hlc & expire_at_ms */
    const char *rf = "tf", *rv = "5";
    size_t rfl = 2, rvl = 1;
    int er = 0;
    assert(aaHashLocalSet(rh, &rf, &rfl, &rv, &rvl, 1, -1, 1000, 110, 1, NULL, &cr) == 1);
    assert(aaHashLocalDel(rh, &rf, &rfl, 1, 1001, 120, 1, NULL) == 1);
    aaHashField *rtf = NULL;
    for (size_t i = 0; i < rh->u.dict->num_buckets; i++) {
        for (aaHashField *p = rh->u.dict->buckets[i]; p; p = p->next) {
            if (p->field_len == rfl && memcmp(p->field, rf, rfl) == 0) rtf = p;
        }
    }
    assert(rtf != NULL && rtf->kind == HF_TOMB);
    rtf->expire_at_ms = 9999;
    rtf->ttl_hlc = 123;
    rtf->ttl_deployment = 2;
    size_t act_before = rh->u.dict->active_count;
    assert(aaHashLocalIncrByFloat(rh, rf, rfl, "nan", 3, 1002, 130, 1, 1, 0xaaULL,
                                  NULL, outv, sizeof(outv), &outl, &err) == 0);
    assert(rtf->kind == HF_TOMB && rtf->pn == NULL);
    assert(rtf->expire_at_ms == 9999 && rtf->ttl_hlc == 123 && rtf->ttl_deployment == 2);
    assert(rh->u.dict->active_count == act_before);

    /* Existing HF_STR promoted then failing HINCRBYFLOAT nan restores HF_STR intact */
    const char *sf = "sf", *sv = "10";
    size_t sfl = 2, svl = 2;
    assert(aaHashLocalSet(rh, &sf, &sfl, &sv, &svl, 1, -1, 1000, 140, 1, NULL, &cr) == 1);
    assert(aaHashLocalIncrByFloat(rh, sf, sfl, "nan", 3, 1003, 150, 1, 1, 0xaaULL,
                                  NULL, outv, sizeof(outv), &outl, &err) == 0);
    char *got = NULL;
    size_t gl = 0;
    assert(aaHashLen(rh, 1003) == 1);
    assert(aaHashGet(rh, sf, sfl, 1003, &got, &gl) && strcmp(got, "10") == 0);
    crdt_free(got);
    (void)er;
    aaHashFree(rh);

    /* 3. aaHashDecodeState val_hlc == 0 rejection + HF_PN duplicate / inactive active_count fix */
    crdtBuf enc;
    crdtBufInit(&enc);
    crdtBufPutU8(&enc, 2); /* HASH_STATE_VERSION */
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutULEB128(&enc, 1);
    crdtBufPutLenBytes(&enc, "z", 1);
    crdtBufPutU8(&enc, HF_STR);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 1); /* val_hlc == 0 -> reject! */
    crdtBufPutI64(&enc, -1);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutLenBytes(&enc, "v", 1);
    assert(aaHashDecodeState((const char *)enc.data, enc.len) == NULL);
    crdtBufFree(&enc);

    aaPNCounter *p_enc = pnCounterCreate();
    assert(pnCounterApplyInt(p_enc, 5, 100, 1, 1, 0xaaULL, NULL, &err));
    crdtBuf pnb;
    assert(pnCounterEncodeState(p_enc, &pnb));
    pnCounterFree(p_enc);

    /* HF_PN with val_hlc == 0 -> reject */
    crdtBufInit(&enc);
    crdtBufPutU8(&enc, 2);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutULEB128(&enc, 1);
    crdtBufPutLenBytes(&enc, "p", 1);
    crdtBufPutU8(&enc, HF_PN);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 1); /* val_hlc == 0 */
    crdtBufPutI64(&enc, -1);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutLenBytes(&enc, pnb.data, pnb.len);
    assert(aaHashDecodeState((const char *)enc.data, enc.len) == NULL);
    crdtBufFree(&enc);

    /* Duplicate HF_PN must not double-count active_count or leak; inactive HF_PN (thlc >= vhlc) stays tomb */
    crdtBufInit(&enc);
    crdtBufPutU8(&enc, 2);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutULEB128(&enc, 3);
    for (int dup = 0; dup < 2; dup++) {
        crdtBufPutLenBytes(&enc, "dup", 3);
        crdtBufPutU8(&enc, HF_PN);
        crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
        crdtBufPutU64(&enc, 100); crdtBufPutU16(&enc, 1);
        crdtBufPutI64(&enc, -1);
        crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
        crdtBufPutLenBytes(&enc, pnb.data, pnb.len);
    }
    crdtBufPutLenBytes(&enc, "dead", 4);
    crdtBufPutU8(&enc, HF_PN);
    crdtBufPutU64(&enc, 200); crdtBufPutU16(&enc, 1); /* tomb_hlc > val_hlc */
    crdtBufPutU64(&enc, 100); crdtBufPutU16(&enc, 1);
    crdtBufPutI64(&enc, -1);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutLenBytes(&enc, pnb.data, pnb.len);
    crdtBufFree(&pnb);
    aaHash *dec = aaHashDecodeState((const char *)enc.data, enc.len);
    crdtBufFree(&enc);
    assert(dec != NULL && dec->is_dict);
    assert(dec->u.dict->active_count == 1);
    assert(aaHashLen(dec, 1000) == 1);
    assert(aaHashExists(dec, "dup", 3, 1000) == 1);
    assert(aaHashExists(dec, "dead", 4, 1000) == 0);
    aaHashFree(dec);

    /* 4. Net > 2^64 PN-Counter via 3 concurrent origins each adding INT64_MAX (local INCR stays int64-bounded) */
    aaPNCounter *big_a = pnCounterCreate();
    aaPNCounter *big_b = pnCounterCreate();
    for (int i = 0; i < 3; i++) {
        aaPNCounter *peer = pnCounterCreate();
        crdtBuf bd;
        assert(pnCounterApplyInt(peer, INT64_MAX, (uint64_t)(500 + i), (uint16_t)(i + 1), 1, (uint64_t)(0x77ULL + i), &bd, &err));
        assert(pnCounterMergeDelta(big_a, (const char *)bd.data, bd.len, (uint64_t)(500 + i), (uint16_t)(i + 1), 1, (uint64_t)(0x77ULL + i)) >= 0);
        assert(pnCounterMergeDelta(big_b, (const char *)bd.data, bd.len, (uint64_t)(500 + i), (uint16_t)(i + 1), 1, (uint64_t)(0x77ULL + i)) >= 0);
        crdtBufFree(&bd);
        pnCounterFree(peer);
    }
    pnCounterFormatValue(big_a, outv, sizeof(outv));
    assert(strcmp(outv, "27670116110564327421") == 0);
    pnCounterFormatValue(big_b, outv, sizeof(outv));
    assert(strcmp(outv, "27670116110564327421") == 0);
    crdtBuf bst;
    assert(pnCounterEncodeState(big_a, &bst));
    aaPNCounter *big_rt = pnCounterDecodeState((const char *)bst.data, bst.len);
    crdtBufFree(&bst);
    assert(big_rt != NULL);
    pnCounterFormatValue(big_rt, outv, sizeof(outv));
    assert(strcmp(outv, "27670116110564327421") == 0);
    /* Single-origin local overflow check (net > INT64_MAX rejected cleanly) */
    assert(pnCounterApplyInt(big_a, 1, 600, 1, 1, 0x77ULL, NULL, &err) == 0);
    pnCounterFree(big_a);
    pnCounterFree(big_b);
    pnCounterFree(big_rt);

    /* Duplicate listpack HF_STR must not inflate active_count or overwrite newer HLC */
    crdtBufInit(&enc);
    crdtBufPutU8(&enc, 2);
    crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
    crdtBufPutULEB128(&enc, 3);
    const uint64_t lp_hlcs[3] = {100, 120, 110};
    const char *lp_vals[3] = {"v1", "v2", "v0"};
    for (int i = 0; i < 3; i++) {
        crdtBufPutLenBytes(&enc, "lf", 2);
        crdtBufPutU8(&enc, HF_STR);
        crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
        crdtBufPutU64(&enc, lp_hlcs[i]); crdtBufPutU16(&enc, 1);
        crdtBufPutI64(&enc, -1);
        crdtBufPutU64(&enc, 0); crdtBufPutU16(&enc, 0);
        crdtBufPutLenBytes(&enc, lp_vals[i], 2);
    }
    aaHash *lp_dec = aaHashDecodeState((const char *)enc.data, enc.len);
    crdtBufFree(&enc);
    assert(lp_dec != NULL && !lp_dec->is_dict);
    assert(lp_dec->u.lp->num_entries == 1 && lp_dec->u.lp->active_count == 1);
    assert(aaHashLen(lp_dec, 1000) == 1);
    assert(aaHashGet(lp_dec, "lf", 2, 1000, &got, &gl) && strcmp(got, "v2") == 0);
    crdt_free(got);
    aaHashFree(lp_dec);

    printf("[PASS] test_remediation_regressions\n");
}

typedef struct testArchiveFrameRec {
    uint8_t *data;
    size_t len;
    uint64_t fold_hlc;
} testArchiveFrameRec;

typedef struct testArchiveGcCtx {
    uint64_t global_floor;
    uint64_t next_hlc;
    int is_canonical;
    int fail_alloc;
    int fail_emit;
    uint64_t retire_cutoff_epoch; /* retire writers with 1 <= epoch <= cutoff */
    uint64_t retired_hlc_val;
    int check_exact_78;
    int fold_incomplete_calls;
    testArchiveFrameRec *frames;
    size_t nframes;
    size_t capframes;
} testArchiveGcCtx;

static uint64_t testArchGlobalFloor(const void *ctx) {
    return ((const testArchiveGcCtx *)ctx)->global_floor;
}
static uint64_t testArchWriterRetired(const void *ctx, uint16_t deployment_id, uint64_t writer_epoch, uint64_t replid_tag) {
    const testArchiveGcCtx *ac = (const testArchiveGcCtx *)ctx;
    (void)deployment_id;
    (void)replid_tag;
    if (ac->retire_cutoff_epoch == 0) return 0;
    if (writer_epoch >= 1 && writer_epoch <= ac->retire_cutoff_epoch) {
        return ac->retired_hlc_val;
    }
    return 0;
}
static int testArchIsCanonical(const void *ctx) {
    return ((const testArchiveGcCtx *)ctx)->is_canonical;
}
static int testArchAllocFoldHlc(const void *ctx, uint64_t *out_hlc) {
    testArchiveGcCtx *ac = (testArchiveGcCtx *)ctx;
    if (ac->fail_alloc) return -1;
    *out_hlc = ac->next_hlc++;
    return 0;
}
static void testArchMarkFoldIncomplete(const void *ctx) {
    ((testArchiveGcCtx *)ctx)->fold_incomplete_calls++;
}
static int testArchEmitDelta(const void *ctx, const char *delta, size_t delta_len, uint64_t fold_hlc) {
    testArchiveGcCtx *ac = (testArchiveGcCtx *)ctx;
    if (ac->fail_emit) return -1;
    if (ac->check_exact_78) {
        assert(delta_len == PN_DELTA_ARCHIVE_BYTES && (uint8_t)delta[0] == PN_DELTA_OP_ARCHIVE);
        assert((uint8_t)delta[77] <= 1);
    }
    if (ac->nframes == ac->capframes) {
        size_t nc = ac->capframes ? ac->capframes * 2 : 64;
        ac->frames = (testArchiveFrameRec *)realloc(ac->frames, nc * sizeof(testArchiveFrameRec));
        assert(ac->frames != NULL);
        ac->capframes = nc;
    }
    uint8_t *cp = (uint8_t *)malloc(delta_len);
    assert(cp != NULL);
    memcpy(cp, delta, delta_len);
    ac->frames[ac->nframes++] = (testArchiveFrameRec){cp, delta_len, fold_hlc};
    return 0;
}
static void testArchFreeFrames(testArchiveGcCtx *ac) {
    for (size_t i = 0; i < ac->nframes; i++) free(ac->frames[i].data);
    free(ac->frames);
    ac->frames = NULL;
    ac->nframes = 0;
    ac->capframes = 0;
}
static uint64_t testArchDeploymentQuery(const void *ctx, uint16_t deployment_id) {
    (void)deployment_id;
    return ((const testArchiveGcCtx *)ctx)->global_floor;
}

static void format_i128_dec(crdt_i128 val, char *buf, size_t sz) {
    int neg = val < 0;
    crdt_u128 mag = neg ? ((crdt_u128)0 - (crdt_u128)val) : (crdt_u128)val;
    char tmp[64];
    size_t pos = sizeof(tmp);
    if (mag == 0) tmp[--pos] = '0';
    else {
        while (mag > 0) { tmp[--pos] = (char)('0' + (mag % 10)); mag /= 10; }
        if (neg) tmp[--pos] = '-';
    }
    size_t n = sizeof(tmp) - pos;
    assert(n < sz);
    memcpy(buf, tmp + pos, n);
    buf[n] = '\0';
}

static void test_archived_base_compaction_and_tiebreak(void) {
    const char *err = NULL;
    char ba[128], bb[128], expected[128];

    /* 1. 1,000-cycle integer PN-Counter compaction (> 2^64 exact sum, 998 retired -> 2 active, 0 folded). */
    aaPNCounter *a = pnCounterCreate();
    aaPNCounter *b = pnCounterCreate();
    crdt_i128 expected_sum = 0;
    for (uint32_t i = 0; i < 1000; i++) {
        uint16_t rid = (uint16_t)(1 + (i % 10));
        uint64_t epoch = (uint64_t)(i + 1);
        uint64_t tag = 0x100000ULL + i;
        uint64_t hlc = 1000ULL + i;
        int64_t delta;
        if (i < 3) delta = INT64_MAX;
        else delta = (i % 2 == 0) ? (int64_t)(i + 1) : -(int64_t)i;
        expected_sum += (crdt_i128)delta;

        aaPNCounter *w = pnCounterCreate();
        crdtBuf d;
        assert(pnCounterApplyInt(w, delta, hlc, rid, epoch, tag, &d, &err));
        assert(pnCounterMergeDelta(a, (const char *)d.data, d.len, hlc, rid, epoch, tag) >= 0);
        assert(pnCounterMergeDelta(b, (const char *)d.data, d.len, hlc, rid, epoch, tag) >= 0);
        crdtBufFree(&d);
        pnCounterFree(w);
    }
    assert(expected_sum > (crdt_i128)UINT64_MAX);
    format_i128_dec(expected_sum, expected, sizeof(expected));
    assert(pnCounterSlotCount(a) == 1000 && pnCounterSlotCount(b) == 1000);

    testArchiveGcCtx ac = {
        .global_floor = 5000,
        .next_hlc = 6000,
        .is_canonical = 0,
        .retire_cutoff_epoch = 998,
        .retired_hlc_val = 4000,
        .check_exact_78 = 1,
    };
    aaPNCounterGcOps ops = {
        .query_global_floor = testArchGlobalFloor,
        .query_writer_retired = testArchWriterRetired,
        .is_canonical_folder = testArchIsCanonical,
        .alloc_fold_hlc = testArchAllocFoldHlc,
        .emit_archive_delta = testArchEmitDelta,
        .mark_fold_incomplete = testArchMarkFoldIncomplete,
        .ctx = &ac,
    };
    /* Non-canonical folder must NOT fold any slots. */
    assert(pnCounterGcArchive(b, &ops) == 0);
    assert(pnCounterSlotCount(b) == 1000 && ac.nframes == 0 && ac.fold_incomplete_calls == 0);

    /* Fail-closed on borrow exhaustion and emit failure (must mark fold incomplete). */
    ac.is_canonical = 1;
    ac.fail_alloc = 1;
    assert(pnCounterGcArchive(a, &ops) == 0);
    assert(pnCounterSlotCount(a) == 1000 && pnCounterFoldedCount(a) == 0 && ac.fold_incomplete_calls == 1);
    ac.fail_alloc = 0;
    ac.fail_emit = 1;
    assert(pnCounterGcArchive(a, &ops) == 0);
    assert(pnCounterSlotCount(a) == 1000 && pnCounterFoldedCount(a) == 0 && ac.fold_incomplete_calls == 2);
    ac.fail_emit = 0;

    /* Canonical folder folds 998 retired writers into exact 78 B OP_ARCHIVE frames. */
    assert(pnCounterGcArchive(a, &ops) == 998);
    assert(ac.nframes == 998 && ac.fold_incomplete_calls == 2);
    assert(pnCounterSlotCount(a) == 2 && pnCounterFoldedCount(a) == 998);

    /* Deliver all 998 OP_ARCHIVE frames to peer b. */
    uint64_t max_fold_hlc = 0;
    for (size_t i = 0; i < ac.nframes; i++) {
        if (ac.frames[i].fold_hlc > max_fold_hlc) max_fold_hlc = ac.frames[i].fold_hlc;
        assert(pnCounterMergeDelta(b, (const char *)ac.frames[i].data, ac.frames[i].len,
                                   ac.frames[i].fold_hlc, 1, 0, 0) == 1);
    }
    assert(pnCounterSlotCount(b) == 2 && pnCounterFoldedCount(b) == 998);
    pnCounterFormatValue(a, ba, sizeof(ba));
    pnCounterFormatValue(b, bb, sizeof(bb));
    assert(strcmp(ba, expected) == 0 && strcmp(bb, expected) == 0);

    /* Delayed pre-fold delta for folded writer (epoch=1) must NOT recreate a slot. */
    {
        aaPNCounter *stale = pnCounterCreate();
        crdtBuf sd;
        assert(pnCounterApplyInt(stale, 999, 3000, 1, 1, 0x100000ULL, &sd, &err));
        assert(pnCounterMergeDelta(a, (const char *)sd.data, sd.len, 3000, 1, 1, 0x100000ULL) == 0);
        assert(pnCounterSlotCount(a) == 2);
        crdtBufFree(&sd);
        pnCounterFree(stale);
    }

    /* PN_STATE_VERSION 3 round-trip preserves archived_base + folded[]. */
    crdtBuf st3;
    assert(pnCounterEncodeState(a, &st3));
    assert(st3.data[0] == 3);
    aaPNCounter *a_rt = pnCounterDecodeState((const char *)st3.data, st3.len);
    assert(a_rt != NULL && pnCounterSlotCount(a_rt) == 2 && pnCounterFoldedCount(a_rt) == 998);
    pnCounterFormatValue(a_rt, ba, sizeof(ba));
    assert(strcmp(ba, expected) == 0);
    pnCounterFree(a_rt);
    crdtBufFree(&st3);

    /* Equal global_floor_hlc == max_fold_hlc must NOT purge last marker (strict >). */
    ac.global_floor = max_fold_hlc;
    assert(pnCounterGcArchive(a, &ops) == 997);
    assert(pnCounterFoldedCount(a) == 1);

    /* global_floor_hlc == max_fold_hlc + 1 purges all folded[] markers on both a & b. */
    ac.global_floor = max_fold_hlc + 1;
    assert(pnCounterGcArchive(a, &ops) == 1);
    assert(pnCounterGcArchive(b, &ops) == 998);
    assert(pnCounterSlotCount(a) == 2 && pnCounterFoldedCount(a) == 0);
    assert(pnCounterSlotCount(b) == 2 && pnCounterFoldedCount(b) == 0);
    pnCounterFormatValue(a, ba, sizeof(ba));
    pnCounterFormatValue(b, bb, sizeof(bb));
    assert(strcmp(ba, expected) == 0 && strcmp(bb, expected) == 0);
    testArchFreeFrames(&ac);
    pnCounterFree(a);
    pnCounterFree(b);

    /* 2. 1,000-cycle 10^18-float PN-Counter compaction + pnFpMaxMag() overflow fail-closed. */
    aaPNCounter *fa = pnCounterCreate();
    aaPNCounter *fb = pnCounterCreate();
    for (uint32_t i = 0; i < 1000; i++) {
        uint16_t rid = (uint16_t)(1 + (i % 5));
        uint64_t epoch = (uint64_t)(i + 1);
        uint64_t tag = 0x200000ULL + i;
        uint64_t hlc = 2000ULL + i;
        const char *tok = (i % 2 == 0) ? "1.000000000000000001" : "-0.500000000000000001";
        aaPNCounter *w = pnCounterCreate();
        crdtBuf d;
        assert(pnCounterApplyFloatStr(w, tok, strlen(tok), hlc, rid, epoch, tag, &d, &err));
        assert(pnCounterMergeDelta(fa, (const char *)d.data, d.len, hlc, rid, epoch, tag) >= 0);
        assert(pnCounterMergeDelta(fb, (const char *)d.data, d.len, hlc, rid, epoch, tag) >= 0);
        crdtBufFree(&d);
        pnCounterFree(w);
    }
    /* 500 * 1.000000000000000001 + 500 * (-0.500000000000000001) = 250 */
    ac = (testArchiveGcCtx){
        .global_floor = 5000,
        .next_hlc = 9000,
        .is_canonical = 1,
        .retire_cutoff_epoch = 998,
        .retired_hlc_val = 4000,
        .check_exact_78 = 1,
    };
    assert(pnCounterGcArchive(fa, &ops) == 998);
    uint64_t fmax_hlc = 0;
    for (size_t i = 0; i < ac.nframes; i++) {
        if (ac.frames[i].fold_hlc > fmax_hlc) fmax_hlc = ac.frames[i].fold_hlc;
        assert(pnCounterMergeDelta(fb, (const char *)ac.frames[i].data, ac.frames[i].len,
                                   ac.frames[i].fold_hlc, 1, 0, 0) == 1);
    }
    ac.global_floor = fmax_hlc + 1;
    assert(pnCounterGcArchive(fa, &ops) == 998);
    assert(pnCounterGcArchive(fb, &ops) == 998);
    assert(pnCounterSlotCount(fa) == 2 && pnCounterFoldedCount(fa) == 0);
    assert(pnCounterSlotCount(fb) == 2 && pnCounterFoldedCount(fb) == 0);
    pnCounterFormatValue(fa, ba, sizeof(ba));
    pnCounterFormatValue(fb, bb, sizeof(bb));
    assert(strcmp(ba, "250") == 0 && strcmp(bb, "250") == 0);
    testArchFreeFrames(&ac);
    pnCounterFree(fa);
    pnCounterFree(fb);

    /* Float pnFpMaxMag() (10^36) overflow on OP_ARCHIVE fails closed without mutating counter. */
    {
        aaPNCounter *fov = pnCounterCreate();
        crdt_u128 fp_max = (crdt_u128)1000000000000000000ULL * (crdt_u128)1000000000000000000ULL;
        assert(pnCounterApplyFloatStr(fov, "1.0", 3, 10, 1, 1, 0x1ULL, NULL, &err));
        fov->has_archived = 1;
        fov->archived_base = (crdt_i128)fp_max;
        crdtBuf bad_arch;
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 1, 0, 20, 50, 1, &bad_arch));
        assert(pnCounterMergeDelta(fov, (const char *)bad_arch.data, bad_arch.len, 50, 1, 0, 0) == -1);
        crdtBufFree(&bad_arch);
        assert(fov->archived_base == (crdt_i128)fp_max && pnCounterFoldedCount(fov) == 0 && pnCounterSlotCount(fov) == 1);
        /* Overflow during pnCounterGcArchive() must also call mark_fold_incomplete. */
        testArchiveGcCtx ovc = {
            .global_floor = 0,
            .next_hlc = 100,
            .is_canonical = 1,
            .retire_cutoff_epoch = 1,
            .retired_hlc_val = 50,
            .check_exact_78 = 1,
        };
        aaPNCounterGcOps ovops = {
            .query_global_floor = testArchGlobalFloor,
            .query_writer_retired = testArchWriterRetired,
            .is_canonical_folder = testArchIsCanonical,
            .alloc_fold_hlc = testArchAllocFoldHlc,
            .emit_archive_delta = testArchEmitDelta,
            .mark_fold_incomplete = testArchMarkFoldIncomplete,
            .ctx = &ovc,
        };
        assert(pnCounterGcArchive(fov, &ovops) == 0);
        assert(ovc.fold_incomplete_calls == 1 && pnCounterSlotCount(fov) == 1);
        pnCounterFree(fov);
    }

    /* 3. 1,000-cycle HF_PN Hash field compaction + tombstone/HF_STR safety. */
    {
        aaHash *ha = aaHashCreate();
        aaHash *hb = aaHashCreate();
        const char *hf = "metric", *sf = "label", *sv = "keep";
        size_t hfl = 6, sfl = 5, svl = 4;
        int cr = 0;
        assert(aaHashLocalSet(ha, &sf, &sfl, &sv, &svl, 1, -1, 1000, 10, 1, NULL, &cr) == 1);
        assert(aaHashLocalSet(hb, &sf, &sfl, &sv, &svl, 1, -1, 1000, 10, 1, NULL, &cr) == 1);
        int64_t hsum = 0;
        for (uint32_t i = 0; i < 1000; i++) {
            uint16_t rid = (uint16_t)(1 + (i % 8));
            uint64_t epoch = (uint64_t)(i + 1);
            uint64_t tag = 0x300000ULL + i;
            uint64_t hlc = 3000ULL + i;
            int64_t delta = (i % 3 == 0) ? -2 : 5;
            hsum += delta;
            aaHash *tmp = aaHashCreate();
            crdtBuf hd;
            char ov[64]; size_t ol = 0;
            assert(aaHashLocalIncrBy(tmp, hf, hfl, delta, 1000, hlc, rid, epoch, tag, &hd, ov, sizeof(ov), &ol, &err));
            assert(aaHashMergeDelta(ha, (const char *)hd.data, hd.len, hlc, rid, epoch, tag) >= 0);
            assert(aaHashMergeDelta(hb, (const char *)hd.data, hd.len, hlc, rid, epoch, tag) >= 0);
            crdtBufFree(&hd);
            aaHashFree(tmp);
        }
        ac = (testArchiveGcCtx){
            .global_floor = 6000,
            .next_hlc = 7000,
            .is_canonical = 1,
            .retire_cutoff_epoch = 998,
            .retired_hlc_val = 5000,
            .check_exact_78 = 0,
        };
        assert(aaHashGcWithArchive(ha, testArchDeploymentQuery, &ops) == 998);
        assert(ac.nframes == 998);
        uint64_t hmax_hlc = 0;
        for (size_t i = 0; i < ac.nframes; i++) {
            if (ac.frames[i].fold_hlc > hmax_hlc) hmax_hlc = ac.frames[i].fold_hlc;
            assert(ac.frames[i].data[0] == 0x13U); /* HASH_DELTA_PN_DELTA | V2 */
            assert(aaHashMergeDelta(hb, (const char *)ac.frames[i].data, ac.frames[i].len,
                                    ac.frames[i].fold_hlc, 1, 0, 0) == 1);
        }
        /* Deliver a wrapped Hash OP_ARCHIVE to an empty Hash & to an HF_STR field -> no resurrection/clobber. */
        aaHash *hempty = aaHashCreate();
        assert(aaHashMergeDelta(hempty, (const char *)ac.frames[0].data, ac.frames[0].len,
                                ac.frames[0].fold_hlc, 1, 0, 0) == 0);
        assert(aaHashLen(hempty, 2000) == 0);
        aaHashFree(hempty);
        aaHash *hstr = aaHashCreate();
        const char *stv = "strval"; size_t stvl = 6;
        assert(aaHashLocalSet(hstr, &hf, &hfl, &stv, &stvl, 1, -1, 1000, 50, 1, NULL, &cr) == 1);
        assert(aaHashMergeDelta(hstr, (const char *)ac.frames[0].data, ac.frames[0].len,
                                ac.frames[0].fold_hlc, 1, 0, 0) == 0);
        char *got = NULL; size_t gl = 0;
        assert(aaHashGet(hstr, hf, hfl, 2000, &got, &gl) && strcmp(got, "strval") == 0);
        crdt_free(got);
        aaHashFree(hstr);

        ac.global_floor = hmax_hlc + 1;
        assert(aaHashGcWithArchive(ha, testArchDeploymentQuery, &ops) == 998);
        assert(aaHashGcWithArchive(hb, testArchDeploymentQuery, &ops) == 998);
        /* Verify field val_hlc was NOT bumped to fold_hlc (~7000..7997). */
        aaHashField *mfa = NULL, *mfb = NULL;
        for (size_t i = 0; i < ha->u.dict->num_buckets; i++) {
            for (aaHashField *p = ha->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == hfl && memcmp(p->field, hf, hfl) == 0) mfa = p;
            }
        }
        for (size_t i = 0; i < hb->u.dict->num_buckets; i++) {
            for (aaHashField *p = hb->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == hfl && memcmp(p->field, hf, hfl) == 0) mfb = p;
            }
        }
        assert(mfa && mfb && mfa->kind == HF_PN && mfb->kind == HF_PN);
        assert(mfa->val_hlc == 3999 && mfb->val_hlc == 3999);
        assert(pnCounterSlotCount(mfa->pn) == 2 && pnCounterFoldedCount(mfa->pn) == 0);
        assert(pnCounterSlotCount(mfb->pn) == 2 && pnCounterFoldedCount(mfb->pn) == 0);
        snprintf(expected, sizeof(expected), "%lld", (long long)hsum);
        assert(aaHashGet(ha, hf, hfl, 2000, &got, &gl) && strcmp(got, expected) == 0);
        crdt_free(got);
        assert(aaHashGet(hb, hf, hfl, 2000, &got, &gl) && strcmp(got, expected) == 0);
        crdt_free(got);
        testArchFreeFrames(&ac);
        aaHashFree(ha);
        aaHashFree(hb);
    }

    /* 4. Concurrent skewed A/C folds (fold_hlc 100 vs 90) + crossing OP_ARCHIVE race (100 vs 110). */
    {
        aaPNCounter *na = pnCounterCreate();
        crdtBuf arch_w1, arch_w2;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 10, 0, 50, 100, 0, &arch_w1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0xbbULL, 25, 0, 40, 90, 0, &arch_w2));
        /* A folds W1 at 100 and purges W1 at gfloor=101 -> num_folded == 0! */
        assert(pnCounterMergeDelta(na, (const char *)arch_w1.data, arch_w1.len, 100, 1, 0, 0) == 1);
        testArchiveGcCtx g1 = {.global_floor = 101};
        aaPNCounterGcOps p2ops = {.query_global_floor = testArchGlobalFloor, .ctx = &g1};
        assert(pnCounterGcArchive(na, &p2ops) == 1 && pnCounterFoldedCount(na) == 0);
        /* C's skewed fold of DISTINCT W2 at fold_hlc=90 arrives -> MUST NOT be dropped! */
        assert(pnCounterMergeDelta(na, (const char *)arch_w2.data, arch_w2.len, 90, 2, 0, 0) == 1);
        pnCounterFormatValue(na, ba, sizeof(ba));
        assert(strcmp(ba, "35") == 0);
        crdtBufFree(&arch_w1);
        crdtBufFree(&arch_w2);
        pnCounterFree(na);

        /* Crossing race: A folds W1@100, B folds W1@110 -> both hold until global_floor > 110! */
        aaPNCounter *xa = pnCounterCreate();
        aaPNCounter *xb = pnCounterCreate();
        crdtBuf xa_f, xb_f;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 15, 0, 50, 100, 0, &xa_f));
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 15, 0, 50, 110, 0, &xb_f));
        assert(pnCounterMergeDelta(xa, (const char *)xa_f.data, xa_f.len, 100, 1, 0, 0) == 1);
        assert(pnCounterMergeDelta(xb, (const char *)xb_f.data, xb_f.len, 110, 2, 0, 0) == 1);
        assert(pnCounterMergeDelta(xa, (const char *)xb_f.data, xb_f.len, 110, 2, 0, 0) == 1);
        assert(pnCounterMergeDelta(xb, (const char *)xa_f.data, xa_f.len, 100, 1, 0, 0) == 0);
        assert(xa->folded[0].folded_at_hlc == 110 && xb->folded[0].folded_at_hlc == 110);
        g1.global_floor = 105;
        assert(pnCounterGcArchive(xa, &p2ops) == 0 && pnCounterFoldedCount(xa) == 1);
        g1.global_floor = 111;
        assert(pnCounterGcArchive(xa, &p2ops) == 1 && pnCounterFoldedCount(xa) == 0);
        pnCounterFormatValue(xa, ba, sizeof(ba));
        pnCounterFormatValue(xb, bb, sizeof(bb));
        assert(strcmp(ba, "15") == 0 && strcmp(bb, "15") == 0);
        crdtBufFree(&xa_f);
        crdtBufFree(&xb_f);

        /* Same crossing race via pnCounterMergeObject, plus settled archived_base mismatch fail-closed. */
        aaPNCounter *oa = pnCounterCreate();
        aaPNCounter *ob = pnCounterCreate();
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 7, 0, 50, 100, 0, &xa_f));
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 7, 0, 50, 110, 0, &xb_f));
        assert(pnCounterMergeDelta(oa, (const char *)xa_f.data, xa_f.len, 100, 1, 0, 0) == 1);
        assert(pnCounterMergeDelta(ob, (const char *)xb_f.data, xb_f.len, 110, 2, 0, 0) == 1);
        assert(pnCounterMergeObject(oa, ob) == 1 && oa->folded[0].folded_at_hlc == 110);
        crdtBufFree(&xa_f);
        crdtBufFree(&xb_f);
        pnCounterFree(oa);
        pnCounterFree(ob);

        /* Settled archived_base mismatch (num_folded==0 on both sides, signed negative) fails closed. */
        aaPNCounter *ma = pnCounterCreate();
        aaPNCounter *mb = pnCounterCreate();
        ma->has_archived = 1; ma->archived_base = -5;
        mb->has_archived = 1; mb->archived_base = -1;
        assert(pnCounterMergeObject(ma, mb) == -1);
        assert(ma->archived_base == -5);
        pnCounterFree(ma);
        pnCounterFree(mb);
        pnCounterFree(xa);
        pnCounterFree(xb);
    }

    /* 5. Fold-vs-reset resurrection blocked (max_writer_hlc <= reset_hlc even when fold_hlc > reset_hlc). */
    {
        aaPNCounter *rc = pnCounterCreate();
        pnCounterOnReset(rc, 80, 1);
        crdtBuf stale_arch, eq_lose, eq_win;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 10, 0, 50, 90, 0, &stale_arch));
        assert(pnCounterMergeDelta(rc, (const char *)stale_arch.data, stale_arch.len, 90, 1, 0, 0) == 0);
        pnCounterFormatValue(rc, ba, sizeof(ba));
        assert(strcmp(ba, "0") == 0 && pnCounterFoldedCount(rc) == 0);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 2, 0xbbULL, 10, 0, 80, 95, 0, &eq_lose));
        assert(pnCounterMergeDelta(rc, (const char *)eq_lose.data, eq_lose.len, 95, 1, 0, 0) == 0);
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 3, 0xccULL, 12, 0, 80, 96, 0, &eq_win));
        assert(pnCounterMergeDelta(rc, (const char *)eq_win.data, eq_win.len, 96, 2, 0, 0) == 1);
        pnCounterFormatValue(rc, ba, sizeof(ba));
        assert(strcmp(ba, "12") == 0 && pnCounterFoldedCount(rc) == 1);
        crdtBufFree(&stale_arch);
        crdtBufFree(&eq_lose);
        crdtBufFree(&eq_win);
        pnCounterFree(rc);

        /* Reset with mixed purged W1(max=50,+100) + active folded W3(max=250,+5) preserves W3. */
        aaPNCounter *mr = pnCounterCreate();
        crdtBuf f1, f3;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 100, 0, 50, 60, 0, &f1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 3, 0x3ULL, 5, 0, 250, 260, 0, &f3));
        assert(pnCounterMergeDelta(mr, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        testArchiveGcCtx gx = {.global_floor = 70};
        aaPNCounterGcOps gxo = {.query_global_floor = testArchGlobalFloor, .ctx = &gx};
        assert(pnCounterGcArchive(mr, &gxo) == 1);
        assert(pnCounterMergeDelta(mr, (const char *)f3.data, f3.len, 260, 2, 0, 0) == 1);
        pnCounterFormatValue(mr, ba, sizeof(ba));
        assert(strcmp(ba, "105") == 0);
        assert(pnCounterOnReset(mr, 200, 1) == 1);
        pnCounterFormatValue(mr, ba, sizeof(ba));
        assert(strcmp(ba, "5") == 0 && pnCounterFoldedCount(mr) == 1);
        crdtBufFree(&f1);
        crdtBufFree(&f3);
        pnCounterFree(mr);
    }

    /* 6. has_archived == 1 && archived_base == 0 decode round-trip. */
    {
        aaPNCounter *zc = pnCounterCreate();
        crdtBuf zf;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 42, 42, 50, 60, 0, &zf));
        assert(pnCounterMergeDelta(zc, (const char *)zf.data, zf.len, 60, 1, 0, 0) == 1);
        crdtBufFree(&zf);
        testArchiveGcCtx gz = {.global_floor = 61};
        aaPNCounterGcOps gzo = {.query_global_floor = testArchGlobalFloor, .ctx = &gz};
        assert(pnCounterGcArchive(zc, &gzo) == 1);
        assert(zc->has_archived == 1 && zc->archived_base == 0 && pnCounterFoldedCount(zc) == 0);
        assert(zc->archived_max_writer_hlc == 50 && zc->archived_max_writer_deployment == 1);
        assert(zc->purged_max_folded_at_hlc == 60);
        crdtBuf zst;
        assert(pnCounterEncodeState(zc, &zst));
        /* ver(1)+flags(1)+reset(10)+HAS_ARCHIVED(34)+num_slots(2) == 48 B */
        assert(zst.len == 48 && zst.data[0] == 3 && (zst.data[1] & 0x08U) != 0);
        aaPNCounter *zdec = pnCounterDecodeState((const char *)zst.data, zst.len);
        crdtBufFree(&zst);
        assert(zdec != NULL && zdec->has_archived == 1 && zdec->archived_base == 0);
        assert(zdec->archived_max_writer_hlc == 50 && zdec->archived_max_writer_deployment == 1);
        assert(zdec->purged_max_folded_at_hlc == 60);
        pnCounterFormatValue(zdec, ba, sizeof(ba));
        assert(strcmp(ba, "0") == 0);
        pnCounterFree(zc);
        pnCounterFree(zdec);
    }

    /* 7. Strict v1/v2/v3 malformed codec rejections & OP_ARCHIVE wire checks. */
    {
        crdtBuf bad;
        /* Unknown flag bit */
        crdtBufInit(&bad);
        crdtBufPutU8(&bad, 3); crdtBufPutU8(&bad, 0x10U);
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutU16(&bad, 0);
        assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
        crdtBufFree(&bad);

        /* ver=1 and ver=2 with HAS_FOLDED / HAS_ARCHIVED rejected */
        for (uint8_t ver = 1; ver <= 2; ver++) {
            for (uint8_t fl = 0x04U; fl <= 0x08U; fl <<= 1) {
                crdtBufInit(&bad);
                crdtBufPutU8(&bad, ver); crdtBufPutU8(&bad, fl);
                crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutU16(&bad, 0);
                assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
                crdtBufFree(&bad);
            }
        }

        /* ver=3 HAS_FOLDED=1 without HAS_ARCHIVED rejected */
        crdtBufInit(&bad);
        crdtBufPutU8(&bad, 3); crdtBufPutU8(&bad, 0x04U);
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
        crdtBufPutU16(&bad, 0); /* num_slots=0 */
        crdtBufPutU16(&bad, 1); /* num_folded=1 */
        crdtBufPutU16(&bad, 1); crdtBufPutU64(&bad, 1); crdtBufPutU64(&bad, 0x1ULL);
        crdtBufPutU64(&bad, 10); crdtBufPutU64(&bad, 20);
        crdtBufPutU64(&bad, 1); crdtBufPutU64(&bad, 0);
        crdtBufPutU64(&bad, 0); crdtBufPutU64(&bad, 0);
        assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
        crdtBufFree(&bad);

        /* ver=3 HAS_FOLDED=1|HAS_ARCHIVED=1 with num_folded=0 rejected */
        crdtBufInit(&bad);
        crdtBufPutU8(&bad, 3); crdtBufPutU8(&bad, 0x0CU);
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
        crdtBufPutU64(&bad, 0); crdtBufPutU64(&bad, 0); /* archived_base=0 */
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); /* archived_max_writer */
        crdtBufPutU64(&bad, 0); /* purged_max_folded_at_hlc */
        crdtBufPutU16(&bad, 0); /* num_slots=0 */
        crdtBufPutU16(&bad, 0); /* num_folded=0 -> reject */
        assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
        crdtBufFree(&bad);

        /* ver=3 slot/folded key overlap rejected */
        crdtBufInit(&bad);
        crdtBufPutU8(&bad, 3); crdtBufPutU8(&bad, 0x0CU);
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
        crdtBufPutU64(&bad, 5); crdtBufPutU64(&bad, 0); /* archived_base=5 */
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); /* archived_max_writer */
        crdtBufPutU64(&bad, 0); /* purged_max_folded_at_hlc */
        crdtBufPutU16(&bad, 1); /* num_slots=1 */
        crdtBufPutU16(&bad, 1); crdtBufPutU64(&bad, 7); crdtBufPutU64(&bad, 0x77ULL);
        crdtBufPutU64(&bad, 10); crdtBufPutU64(&bad, 0);
        crdtBufPutU64(&bad, 5); crdtBufPutU64(&bad, 0);
        crdtBufPutU64(&bad, 0); crdtBufPutU64(&bad, 0);
        crdtBufPutU16(&bad, 1); /* num_folded=1 overlapping same writer key */
        crdtBufPutU16(&bad, 1); crdtBufPutU64(&bad, 7); crdtBufPutU64(&bad, 0x77ULL);
        crdtBufPutU64(&bad, 10); crdtBufPutU64(&bad, 20);
        crdtBufPutU64(&bad, 5); crdtBufPutU64(&bad, 0);
        crdtBufPutU64(&bad, 0); crdtBufPutU64(&bad, 0);
        assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
        crdtBufFree(&bad);

        /* ver=3 trailing byte rejected (and v1/v2 trailing byte rejected) */
        for (uint8_t ver = 1; ver <= 3; ver++) {
            crdtBufInit(&bad);
            crdtBufPutU8(&bad, ver); crdtBufPutU8(&bad, 0);
            crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
            crdtBufPutU16(&bad, 0); /* num_slots=0 */
            crdtBufPutU8(&bad, 0xFFU); /* trailing garbage */
            assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
            crdtBufFree(&bad);
        }

        /* num_slots > 4096 rejected */
        crdtBufInit(&bad);
        crdtBufPutU8(&bad, 3); crdtBufPutU8(&bad, 0);
        crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
        crdtBufPutU16(&bad, AA_MAX_PN_SLOTS + 1);
        assert(pnCounterDecodeState((const char *)bad.data, bad.len) == NULL);
        crdtBufFree(&bad);

        /* Truncated (77 B), overlong (79 B), invalid is_float (2), and zero region/fold_hlc rejected */
        aaPNCounter *tc = pnCounterCreate();
        crdtBuf af;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 5, 0, 10, 20, 2, &af) == 0);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 5, 0, 10, 20, 0, &af));
        assert(af.len == 78U);
        assert(pnCounterMergeDelta(tc, (const char *)af.data, af.len - 1, 20, 1, 0, 0) == -1);
        af.data[77] = 2;
        assert(pnCounterMergeDelta(tc, (const char *)af.data, af.len, 20, 1, 0, 0) == -1);
        af.data[77] = 0;
        crdtBufPutU8(&af, 0);
        assert(pnCounterMergeDelta(tc, (const char *)af.data, af.len, 20, 1, 0, 0) == -1);
        crdtBufFree(&af);
        assert(pnCounterEncodeArchiveDelta(0, 0, 0, 1, 0xaaULL, 5, 0, 10, 20, 0, &af));
        assert(pnCounterMergeDelta(tc, (const char *)af.data, af.len, 20, 1, 0, 0) == -1);
        crdtBufFree(&af);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 5, 0, 10, 0, 0, &af));
        assert(pnCounterMergeDelta(tc, (const char *)af.data, af.len, 20, 1, 0, 0) == -1);
        crdtBufFree(&af);
        pnCounterFree(tc);
    }

    /* 8. Tie-break rank invariants + pnCounterMergeObject empty/base + purged+folded (no double count). */
    assert(AA_TIE_RANK_FLUSH == 4 && AA_TIE_RANK_TOMBSTONE == 3 &&
           AA_TIE_RANK_CRDT == 2 && AA_TIE_RANK_LIVE_STR == 1);
    assert(CRDT_TYPE_HASH > CRDT_TYPE_ORSET && CRDT_TYPE_ORSET > CRDT_TYPE_PNCOUNTER);
    {
        aaPNCounter *src = pnCounterCreate();
        crdtBuf f1, f2;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 10, 0, 20, 30, 0, &f1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 25, 0, 21, 50, 0, &f2));
        assert(pnCounterMergeDelta(src, (const char *)f1.data, f1.len, 30, 1, 0, 0) == 1);
        testArchiveGcCtx g = {.global_floor = 40};
        aaPNCounterGcOps go = {.query_global_floor = testArchGlobalFloor, .ctx = &g};
        assert(pnCounterGcArchive(src, &go) == 1);
        assert(pnCounterMergeDelta(src, (const char *)f2.data, f2.len, 50, 2, 0, 0) == 1);
        assert(src->archived_base == 35 && pnCounterFoldedCount(src) == 1);

        /* Merge into empty dst -> 35 (no double count of f2=25). */
        aaPNCounter *d_empty = pnCounterCreate();
        assert(pnCounterMergeObject(d_empty, src) == 1);
        pnCounterFormatValue(d_empty, ba, sizeof(ba));
        assert(strcmp(ba, "35") == 0 && pnCounterFoldedCount(d_empty) == 1);
        pnCounterFree(d_empty);

        /* Merge into non-empty dst holding base=10 + slot W2=25 -> 45 (no double count of f2=25). */
        aaPNCounter *d_base = pnCounterCreate();
        assert(pnCounterInitFromString(d_base, "10", 2, 5, 1, 0));
        assert(pnCounterInitFromString(src, "10", 2, 5, 1, 0));
        aaPNCounter *w2 = pnCounterCreate();
        crdtBuf dw2;
        assert(pnCounterApplyInt(w2, 25, 21, 2, 2, 0x2ULL, &dw2, &err));
        assert(pnCounterMergeDelta(d_base, (const char *)dw2.data, dw2.len, 21, 2, 2, 0x2ULL) == 1);
        crdtBufFree(&dw2);
        pnCounterFree(w2);
        assert(pnCounterMergeObject(d_base, src) == 1);
        pnCounterFormatValue(d_base, ba, sizeof(ba));
        assert(strcmp(ba, "45") == 0 && pnCounterSlotCount(d_base) == 0 && pnCounterFoldedCount(d_base) == 1);

        /* Strict < on Hash tombstone GC. */
        aaHash *ht = aaHashCreate();
        const char *hf = "t", *hv = "v"; size_t hfl = 1, hvl = 1; int cr = 0;
        assert(aaHashLocalSet(ht, &hf, &hfl, &hv, &hvl, 1, -1, 100, 10, 1, NULL, &cr) == 1);
        assert(aaHashLocalDel(ht, &hf, &hfl, 1, 101, 50, 1, NULL) == 1);
        g.global_floor = 50;
        assert(aaHashGcTombstones(ht, testArchDeploymentQuery, &g) == 0);
        g.global_floor = 51;
        assert(aaHashGcTombstones(ht, testArchDeploymentQuery, &g) == 1);
        aaHashFree(ht);

        crdtBufFree(&f1);
        crdtBufFree(&f2);
        pnCounterFree(d_base);
        pnCounterFree(src);
    }

    /* 9. base_hlc floor guard in pnMergeArchiveDelta & pnCounterMergeDelta (reset_hlc == 0). */
    {
        aaPNCounter *bc = pnCounterCreate();
        assert(pnCounterInitFromString(bc, "10", 2, 80, 1, 0));
        assert(bc->reset_hlc == 0 && bc->has_base == 1 && bc->base_hlc == 80);

        /* Pre-SET OP_ARCHIVE (max_writer_hlc=50 <= base_hlc=80) rejected despite fold_hlc=90. */
        crdtBuf pre_arch;
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 1, 0xaaULL, 5, 0, 50, 90, 0, &pre_arch));
        assert(pnCounterMergeDelta(bc, (const char *)pre_arch.data, pre_arch.len, 90, 2, 0, 0) == 0);
        pnCounterFormatValue(bc, ba, sizeof(ba));
        assert(strcmp(ba, "10") == 0 && pnCounterFoldedCount(bc) == 0);
        crdtBufFree(&pre_arch);

        /* Equal-(base_hlc, base_deployment) OP_ARCHIVE rejected; strictly greater accepted. */
        crdtBuf eq_arch, gt_arch;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 2, 0xbbULL, 7, 0, 80, 91, 0, &eq_arch));
        assert(pnCounterMergeDelta(bc, (const char *)eq_arch.data, eq_arch.len, 91, 1, 0, 0) == 0);
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 3, 0xccULL, 7, 0, 80, 92, 0, &gt_arch));
        assert(pnCounterMergeDelta(bc, (const char *)gt_arch.data, gt_arch.len, 92, 2, 0, 0) == 1);
        pnCounterFormatValue(bc, ba, sizeof(ba));
        assert(strcmp(ba, "17") == 0);
        crdtBufFree(&eq_arch);
        crdtBufFree(&gt_arch);

        /* Late regular delta with remote_hlc <= base_hlc rejected cleanly. */
        aaPNCounter *tmp = pnCounterCreate();
        crdtBuf late_d, ok_d;
        assert(pnCounterApplyInt(tmp, 99, 50, 2, 4, 0xddULL, &late_d, &err));
        assert(pnCounterMergeDelta(bc, (const char *)late_d.data, late_d.len, 50, 2, 4, 0xddULL) == 0);
        assert(pnCounterMergeDelta(bc, (const char *)late_d.data, late_d.len, 80, 1, 4, 0xddULL) == 0);
        assert(pnCounterApplyInt(tmp, 3, 81, 1, 4, 0xddULL, &ok_d, &err));
        assert(pnCounterMergeDelta(bc, (const char *)ok_d.data, ok_d.len, 81, 1, 4, 0xddULL) == 1);
        pnCounterFormatValue(bc, ba, sizeof(ba));
        assert(strcmp(ba, "20") == 0);
        crdtBufFree(&late_d);
        crdtBufFree(&ok_d);
        pnCounterFree(tmp);
        pnCounterFree(bc);
    }

    /* 10. pnResetArchivedAndFolded() exact canceling sum & fail-closed true overflow (no silent drop). */
    {
        crdt_u128 fp_max = (crdt_u128)1000000000000000000ULL * (crdt_u128)1000000000000000000ULL;

        /* Case A: intermediate positive overflow canceled by a later negative entry keeps all 3. */
        aaPNCounter *fc = pnCounterCreate();
        fc->is_float = 1;
        fc->has_archived = 1;
        fc->archived_base = (crdt_i128)(fp_max - 100);
        fc->folded = (aaPNFoldedKey *)crdt_calloc(3, sizeof(aaPNFoldedKey));
        fc->cap_folded = 3;
        fc->num_folded = 3;
        fc->folded[0] = (aaPNFoldedKey){1, 1, 0x1ULL, 100, 150, fp_max, 0};
        fc->folded[1] = (aaPNFoldedKey){2, 1, 0x2ULL, 100, 150, 100, 0};
        fc->folded[2] = (aaPNFoldedKey){3, 1, 0x3ULL, 100, 150, 0, 200};
        assert(pnCounterOnReset(fc, 50, 1) == 1);
        assert(pnCounterFoldedCount(fc) == 3);
        assert(fc->has_archived == 1 && fc->archived_base == (crdt_i128)(fp_max - 100));
        pnCounterFree(fc);

        /* Case B: true final overflow fails closed (-1) without mutating reset_hlc or folded[]. */
        aaPNCounter *ov = pnCounterCreate();
        ov->is_float = 1;
        ov->has_archived = 1;
        ov->archived_base = (crdt_i128)fp_max;
        ov->folded = (aaPNFoldedKey *)crdt_calloc(2, sizeof(aaPNFoldedKey));
        ov->cap_folded = 2;
        ov->num_folded = 2;
        ov->folded[0] = (aaPNFoldedKey){1, 1, 0x1ULL, 100, 150, fp_max, 0};
        ov->folded[1] = (aaPNFoldedKey){2, 1, 0x2ULL, 100, 150, 100, 0};
        assert(pnCounterOnReset(ov, 50, 1) == -1);
        assert(ov->reset_hlc == 0 && ov->num_folded == 2 && ov->has_archived == 1);
        assert(ov->archived_base == (crdt_i128)fp_max);
        assert(ov->folded[0].folded_p == fp_max && ov->folded[1].folded_p == 100);
        pnCounterFree(ov);
    }

    printf("[PASS] test_archived_base_compaction_and_tiebreak\n");
}

static void build_hash_pn_frame(crdtBuf *out,
                                uint8_t raw_op,
                                uint64_t reset_hlc,
                                uint16_t reset_orig,
                                const char *fld,
                                size_t flen,
                                const char *pbuf,
                                size_t plen) {
    crdtBufInit(out);
    crdtBufPutU8(out, raw_op);
    crdtBufPutU64(out, reset_hlc);
    crdtBufPutU16(out, reset_orig);
    crdtBufPutLenBytes(out, fld, flen);
    crdtBufPutLenBytes(out, pbuf, plen);
}

static void test_crdt_edge_regressions(void) {
    const char *err = NULL;
    char buf[128];
    char *got = NULL;
    size_t gl = 0;

    /* 1. HSET "42" -> HINCRBY 5 preserves base 42 via both HASH_DELTA_PN_STATE and aaHashMergeObject. */
    {
        const char *fld = "cnt", *v42 = "42", *v99 = "99";
        size_t flen = 3, v42l = 2, v99l = 2;
        int cr = 0;
        aaHash *src_h = aaHashCreate();
        assert(aaHashLocalSet(src_h, &fld, &flen, &v42, &v42l, 1, -1, 1000, 100, 1, NULL, &cr) == 1);
        crdtBuf hd;
        char ov[64]; size_t ol = 0;
        assert(aaHashLocalIncrBy(src_h, fld, flen, 5, 1000, 200, 1, 1, 0x11ULL, &hd, ov, sizeof(ov), &ol, &err));
        crdtBufFree(&hd);

        aaHashField *sf = NULL;
        for (size_t i = 0; i < src_h->u.dict->num_buckets; i++) {
            for (aaHashField *p = src_h->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == flen && memcmp(p->field, fld, flen) == 0) sf = p;
            }
        }
        assert(sf && sf->kind == HF_PN && sf->pn->has_base);
        crdtBuf pns, hst;
        assert(pnCounterEncodeState(sf->pn, &pns));
        build_hash_pn_frame(&hst, 0x14U, 0, 0, fld, flen, (const char *)pns.data, pns.len);

        aaHash *dst_state = aaHashCreate();
        assert(aaHashLocalSet(dst_state, &fld, &flen, &v42, &v42l, 1, -1, 1000, 100, 1, NULL, &cr) == 1);
        assert(aaHashMergeDelta(dst_state, (const char *)hst.data, hst.len, 200, 1, 1, 0x11ULL) >= 0);
        assert(aaHashGet(dst_state, fld, flen, 1000, &got, &gl) && strcmp(got, "47") == 0);
        crdt_free(got);

        aaHash *dst_obj = aaHashCreate();
        assert(aaHashLocalSet(dst_obj, &fld, &flen, &v42, &v42l, 1, -1, 1000, 100, 1, NULL, &cr) == 1);
        assert(aaHashMergeObject(dst_obj, src_h) >= 0);
        assert(aaHashGet(dst_obj, fld, flen, 1000, &got, &gl) && strcmp(got, "47") == 0);
        crdt_free(got);

        /* Concurrent newer HSET "99"@(150,2) must still reset old base "42"@(100,1) -> "5". */
        aaHash *dst_conc = aaHashCreate();
        assert(aaHashLocalSet(dst_conc, &fld, &flen, &v99, &v99l, 1, -1, 1000, 150, 2, NULL, &cr) == 1);
        assert(aaHashMergeDelta(dst_conc, (const char *)hst.data, hst.len, 200, 1, 1, 0x11ULL) >= 0);
        assert(aaHashGet(dst_conc, fld, flen, 1000, &got, &gl) && strcmp(got, "5") == 0);
        crdt_free(got);

        crdtBufFree(&pns);
        crdtBufFree(&hst);
        aaHashFree(src_h);
        aaHashFree(dst_state);
        aaHashFree(dst_obj);
        aaHashFree(dst_conc);
    }

    /* 2. Hash-wrapped OP_ARCHIVE on compact listpack Hash leaves it un-upgraded and un-reset. */
    {
        aaHash *hlp = aaHashCreate();
        const char *fld = "a", *val = "1";
        size_t flen = 1, vlen = 1;
        int cr = 0;
        assert(aaHashLocalSet(hlp, &fld, &flen, &val, &vlen, 1, -1, 1000, 100, 1, NULL, &cr) == 1);
        assert(!hlp->is_dict);
        crdtBuf af, hf;
        assert(pnCounterEncodeArchiveDelta(500, 1, 1, 1, 0xaaULL, 5, 0, 120, 600, 0, &af));
        build_hash_pn_frame(&hf, 0x13U, 500, 1, fld, flen, (const char *)af.data, af.len);
        assert(aaHashMergeDelta(hlp, (const char *)hf.data, hf.len, 600, 1, 0, 0) == 0);
        assert(!hlp->is_dict && hlp->reset_hlc == 0);
        assert(aaHashGet(hlp, fld, flen, 1000, &got, &gl) && strcmp(got, "1") == 0);
        crdt_free(got);
        crdtBufFree(&af);
        crdtBufFree(&hf);
        aaHashFree(hlp);
    }

    /* 3. OP_ARCHIVE is_float mismatches (missing-slot and existing-slot). */
    {
        crdt_u128 scale = (crdt_u128)PN_FP_SCALE;
        crdt_u128 max_unscaled = (crdt_u128)PN_FP_SCALE;
        /* Float archive onto int counter (missing slot) upgrades counter to float. */
        aaPNCounter *c_i2f_miss = pnCounterCreate();
        assert(pnCounterApplyInt(c_i2f_miss, 2, 10, 1, 1, 0x1ULL, NULL, &err));
        crdtBuf af;
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, scale + scale / 2, 0, 20, 50, 1, &af));
        assert(pnCounterMergeDelta(c_i2f_miss, (const char *)af.data, af.len, 50, 2, 0, 0) == 1);
        assert(c_i2f_miss->is_float == 1);
        pnCounterFormatValue(c_i2f_miss, buf, sizeof(buf));
        assert(strcmp(buf, "3.5") == 0);
        crdtBufFree(&af);
        pnCounterFree(c_i2f_miss);

        /* Float archive onto int counter (existing slot) upgrades slot in-place cleanly. */
        aaPNCounter *c_i2f_hit = pnCounterCreate();
        assert(pnCounterApplyInt(c_i2f_hit, 2, 10, 1, 1, 0x1ULL, NULL, &err));
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 2 * scale, 0, 10, 50, 1, &af));
        assert(pnCounterMergeDelta(c_i2f_hit, (const char *)af.data, af.len, 50, 1, 0, 0) == 1);
        assert(c_i2f_hit->is_float == 1 && pnCounterSlotCount(c_i2f_hit) == 0 && pnCounterFoldedCount(c_i2f_hit) == 1);
        pnCounterFormatValue(c_i2f_hit, buf, sizeof(buf));
        assert(strcmp(buf, "2") == 0);
        crdtBufFree(&af);
        pnCounterFree(c_i2f_hit);

        /* Int archive onto float counter (missing slot) scales by PN_FP_SCALE. */
        aaPNCounter *c_f2i_miss = pnCounterCreate();
        assert(pnCounterApplyFloatStr(c_f2i_miss, "1.5", 3, 10, 1, 1, 0x1ULL, NULL, &err));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 3, 0, 20, 50, 0, &af));
        assert(pnCounterMergeDelta(c_f2i_miss, (const char *)af.data, af.len, 50, 2, 0, 0) == 1);
        pnCounterFormatValue(c_f2i_miss, buf, sizeof(buf));
        assert(strcmp(buf, "4.5") == 0);
        crdtBufFree(&af);
        pnCounterFree(c_f2i_miss);

        /* Int archive onto float counter (existing slot) keeps scaled slot & validates max_unscaled. */
        aaPNCounter *c_f2i_hit = pnCounterCreate();
        assert(pnCounterApplyFloatStr(c_f2i_hit, "2.5", 3, 10, 1, 1, 0x1ULL, NULL, &err));
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 2, 0, 10, 50, 0, &af));
        assert(pnCounterMergeDelta(c_f2i_hit, (const char *)af.data, af.len, 50, 1, 0, 0) == 1);
        pnCounterFormatValue(c_f2i_hit, buf, sizeof(buf));
        assert(strcmp(buf, "2.5") == 0 && pnCounterSlotCount(c_f2i_hit) == 0);
        crdtBufFree(&af);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, max_unscaled + 1, 0, 10, 51, 0, &af));
        assert(pnCounterMergeDelta(c_f2i_hit, (const char *)af.data, af.len, 51, 1, 0, 0) == -1);
        crdtBufFree(&af);
        pnCounterFree(c_f2i_hit);
    }

    /* 4. Purged-total reconciliation & healthy active-slot merge in pnCounterMergeObject. */
    {
        aaPNCounter *da = pnCounterCreate();
        aaPNCounter *sa = pnCounterCreate();
        crdtBuf f1, f2, f3;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 10, 0, 20, 30, 0, &f1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 20, 0, 21, 50, 0, &f2));
        assert(pnCounterEncodeArchiveDelta(0, 0, 3, 3, 0x3ULL, 15, 0, 22, 35, 0, &f3));
        assert(pnCounterMergeDelta(da, (const char *)f1.data, f1.len, 30, 1, 0, 0) == 1);
        testArchiveGcCtx g = {.global_floor = 40};
        aaPNCounterGcOps go = {.query_global_floor = testArchGlobalFloor, .ctx = &g};
        assert(pnCounterGcArchive(da, &go) == 1);
        assert(pnCounterMergeDelta(da, (const char *)f2.data, f2.len, 50, 2, 0, 0) == 1);
        /* sa has num_folded == 0 and purged 15 != da's purged 10 -> fail closed (-1). */
        assert(pnCounterMergeDelta(sa, (const char *)f3.data, f3.len, 35, 3, 0, 0) == 1);
        assert(pnCounterGcArchive(sa, &go) == 1 && pnCounterFoldedCount(sa) == 0);
        assert(pnCounterMergeObject(da, sa) == -1);
        assert(da->archived_base == 30 && pnCounterFoldedCount(da) == 1);

        /* Healthy !dst->has_archived with active non-retired slot merges src with src_purged != 0. */
        aaPNCounter *dlive = pnCounterCreate();
        assert(pnCounterApplyInt(dlive, 7, 100, 4, 4, 0x4ULL, NULL, &err));
        aaPNCounter *sfull = pnCounterCreate();
        assert(pnCounterMergeDelta(sfull, (const char *)f1.data, f1.len, 30, 1, 0, 0) == 1);
        assert(pnCounterGcArchive(sfull, &go) == 1);
        assert(pnCounterMergeDelta(sfull, (const char *)f2.data, f2.len, 50, 2, 0, 0) == 1);
        assert(pnCounterMergeObject(dlive, sfull) == 1);
        pnCounterFormatValue(dlive, buf, sizeof(buf));
        assert(strcmp(buf, "37") == 0 && pnCounterSlotCount(dlive) == 1 && pnCounterFoldedCount(dlive) == 1);
        assert(dlive->archived_max_writer_hlc == 20 && dlive->archived_max_writer_deployment == 1);

        crdtBufFree(&f1); crdtBufFree(&f2); crdtBufFree(&f3);
        pnCounterFree(da); pnCounterFree(sa); pnCounterFree(dlive); pnCounterFree(sfull);
    }

    /* 5. archived_max_writer_hlc guards settled and mixed resets. */
    {
        aaPNCounter *sc = pnCounterCreate();
        crdtBuf f1, f2;
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 1, 0x1ULL, 10, 0, 250, 260, 0, &f1));
        assert(pnCounterMergeDelta(sc, (const char *)f1.data, f1.len, 260, 2, 0, 0) == 1);
        testArchiveGcCtx g = {.global_floor = 261};
        aaPNCounterGcOps go = {.query_global_floor = testArchGlobalFloor, .ctx = &g};
        assert(pnCounterGcArchive(sc, &go) == 1 && pnCounterFoldedCount(sc) == 0);
        /* Advancing reset_hlc 0 -> 200 returns 1, yet preserves settled archived_base (max=250). */
        assert(pnCounterOnReset(sc, 200, 1) == 1);
        pnCounterFormatValue(sc, buf, sizeof(buf));
        assert(strcmp(buf, "10") == 0 && sc->has_archived == 1 && sc->reset_hlc == 200 &&
               sc->archived_max_writer_hlc == 250 && sc->archived_max_writer_deployment == 2);
        assert(pnCounterOnReset(sc, 250, 2) == 1);
        pnCounterFormatValue(sc, buf, sizeof(buf));
        assert(strcmp(buf, "0") == 0 && sc->has_archived == 0 && sc->archived_max_writer_hlc == 0);

        /* Non-empty folded[] with purged_part != 0 and archived_max_writer_hlc > floor fails closed. */
        sc->reset_hlc = 0; sc->reset_deployment = 0;
        assert(pnCounterMergeDelta(sc, (const char *)f1.data, f1.len, 260, 2, 0, 0) == 1);
        assert(pnCounterGcArchive(sc, &go) == 1);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 2, 0x2ULL, 5, 0, 300, 310, 0, &f2));
        assert(pnCounterMergeDelta(sc, (const char *)f2.data, f2.len, 310, 1, 0, 0) == 1);
        assert(pnCounterOnReset(sc, 200, 1) == -1);
        assert(sc->reset_hlc == 0 && sc->archived_base == 15 && pnCounterFoldedCount(sc) == 1);
        crdtBufFree(&f1); crdtBufFree(&f2);
        pnCounterFree(sc);
    }

    /* 6. aaHashDecodeState preserves HPERSIST provenance (exp == -1 && ttl_hlc > 0) in dict form. */
    {
        crdtBuf hs;
        crdtBufInit(&hs);
        crdtBufPutU8(&hs, 2); /* HASH_STATE_VERSION */
        crdtBufPutU64(&hs, 0); crdtBufPutU16(&hs, 0);
        crdtBufPutULEB128(&hs, 1);
        crdtBufPutLenBytes(&hs, "k", 1);
        crdtBufPutU8(&hs, HF_STR);
        crdtBufPutU64(&hs, 0); crdtBufPutU16(&hs, 0);
        crdtBufPutU64(&hs, 100); crdtBufPutU16(&hs, 1);
        crdtBufPutI64(&hs, -1);
        crdtBufPutU64(&hs, 500); crdtBufPutU16(&hs, 2);
        crdtBufPutLenBytes(&hs, "v", 1);
        aaHash *dec = aaHashDecodeState((const char *)hs.data, hs.len);
        crdtBufFree(&hs);
        assert(dec != NULL && dec->is_dict == 1);
        aaHashField *f = NULL;
        for (size_t i = 0; i < dec->u.dict->num_buckets; i++) {
            for (aaHashField *p = dec->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == 1 && p->field[0] == 'k') f = p;
            }
        }
        assert(f && f->kind == HF_STR && f->expire_at_ms == -1 && f->ttl_hlc == 500 && f->ttl_deployment == 2);
        aaHashFree(dec);
    }

    /* 7. Failed HF_STR / HF_TOMB -> HF_PN conversions leave fields and active_count untouched. */
    {
        const char *fld = "f", *val = "keep";
        size_t flen = 1, vlen = 4;
        int cr = 0;
        aaHash *hs = aaHashCreate();
        /* Non-persistent expire_at_ms promotes hs into dict form without needing internal helpers. */
        assert(aaHashLocalSet(hs, &fld, &flen, &val, &vlen, 1, 5000, 1000, 100, 1, NULL, &cr) == 1);
        assert(hs->is_dict == 1 && hs->u.dict->active_count == 1);
        crdtBuf bad_pn;
        build_hash_pn_frame(&bad_pn, 0x14U, 0, 0, fld, flen, "\xFF", 1);
        assert(aaHashMergeDelta(hs, (const char *)bad_pn.data, bad_pn.len, 200, 1, 0, 0) == -1);
        assert(hs->u.dict->active_count == 1);
        assert(aaHashGet(hs, fld, flen, 1000, &got, &gl) && strcmp(got, "keep") == 0);
        crdt_free(got);

        /* Also test aaHashMergeObject rollback on HF_STR and HF_TOMB. */
        aaHash *bad_src = aaHashCreate();
        assert(aaHashLocalIncrBy(bad_src, fld, flen, 1, 1000, 300, 1, 1, 0x1ULL, NULL, buf, sizeof(buf), &gl, &err));
        aaHashField *bf = NULL;
        for (size_t i = 0; i < bad_src->u.dict->num_buckets; i++) {
            for (aaHashField *p = bad_src->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == flen && memcmp(p->field, fld, flen) == 0) bf = p;
            }
        }
        assert(bf && bf->kind == HF_PN);
        pnCounterFree(bf->pn);
        bf->pn = pnCounterCreate();
        crdtBuf f1, f2;
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 1, 0x1ULL, 10, 0, 200, 210, 0, &f1));
        assert(pnCounterMergeDelta(bf->pn, (const char *)f1.data, f1.len, 210, 2, 0, 0) == 1);
        testArchiveGcCtx g = {.global_floor = 211};
        aaPNCounterGcOps go = {.query_global_floor = testArchGlobalFloor, .ctx = &g};
        assert(pnCounterGcArchive(bf->pn, &go) == 1);
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 2, 0x2ULL, 5, 0, 300, 310, 0, &f2));
        assert(pnCounterMergeDelta(bf->pn, (const char *)f2.data, f2.len, 310, 1, 0, 0) == 1);
        assert(aaHashMergeObject(hs, bad_src) == -1);
        assert(hs->u.dict->active_count == 1);
        assert(aaHashGet(hs, fld, flen, 1000, &got, &gl) && strcmp(got, "keep") == 0);
        crdt_free(got);

        aaHash *ht = aaHashCreate();
        assert(aaHashLocalSet(ht, &fld, &flen, &val, &vlen, 1, -1, 1000, 50, 1, NULL, &cr) == 1);
        assert(aaHashLocalDel(ht, &fld, &flen, 1, 1000, 100, 1, NULL) == 1);
        assert(ht->is_dict && ht->u.dict->active_count == 0);
        assert(aaHashMergeDelta(ht, (const char *)bad_pn.data, bad_pn.len, 200, 1, 0, 0) == -1);
        assert(ht->u.dict->active_count == 0);
        assert(aaHashMergeObject(ht, bad_src) == -1);
        assert(ht->u.dict->active_count == 0);

        crdtBufFree(&bad_pn); crdtBufFree(&f1); crdtBufFree(&f2);
        aaHashFree(hs); aaHashFree(bad_src); aaHashFree(ht);
    }

    /* 8. Async GC purge skew (wm_d > wm_s, wm_s > wm_d), reset skew, and prefix mismatch fail-closed. */
    {
        crdtBuf f1, f2, f3, f4, ftamp;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x1ULL, 10, 0, 20, 60, 0, &f1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 20, 0, 25, 80, 0, &f2));
        assert(pnCounterEncodeArchiveDelta(0, 0, 3, 3, 0x3ULL, 5, 0, 30, 120, 0, &f3));
        assert(pnCounterEncodeArchiveDelta(0, 0, 4, 4, 0x4ULL, 9, 0, 35, 250, 0, &f4));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0x2ULL, 99, 0, 25, 80, 0, &ftamp));

        /* (a) wm_d (80) > wm_s (60): exact sum 35, zero double-count, W3 stays folded. */
        aaPNCounter *dst_hi = pnCounterCreate();
        aaPNCounter *src_lo = pnCounterCreate();
        testArchiveGcCtx g = {.global_floor = 81};
        aaPNCounterGcOps go = {.query_global_floor = testArchGlobalFloor, .ctx = &g};
        assert(pnCounterMergeDelta(dst_hi, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        assert(pnCounterMergeDelta(dst_hi, (const char *)f2.data, f2.len, 80, 2, 0, 0) == 1);
        assert(pnCounterGcArchive(dst_hi, &go) == 2 && dst_hi->purged_max_folded_at_hlc == 80);
        assert(pnCounterMergeDelta(dst_hi, (const char *)f3.data, f3.len, 120, 3, 0, 0) == 1);

        g.global_floor = 61;
        assert(pnCounterMergeDelta(src_lo, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        assert(pnCounterGcArchive(src_lo, &go) == 1 && src_lo->purged_max_folded_at_hlc == 60);
        assert(pnCounterMergeDelta(src_lo, (const char *)f2.data, f2.len, 80, 2, 0, 0) == 1);
        assert(pnCounterMergeDelta(src_lo, (const char *)f3.data, f3.len, 120, 3, 0, 0) == 1);

        assert(pnCounterMergeObject(dst_hi, src_lo) == 0);
        pnCounterFormatValue(dst_hi, buf, sizeof(buf));
        assert(strcmp(buf, "35") == 0 && pnCounterFoldedCount(dst_hi) == 1 &&
               dst_hi->purged_max_folded_at_hlc == 80);

        /* (b) wm_s (80) > wm_d (60) with extra dst-only W4@250 (+9): exact sum 44, W2 dropped, W3/W4 kept. */
        aaPNCounter *dst_lo = pnCounterCreate();
        aaPNCounter *src_hi = pnCounterCreate();
        assert(pnCounterMergeDelta(dst_lo, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        assert(pnCounterGcArchive(dst_lo, &go) == 1 && dst_lo->purged_max_folded_at_hlc == 60);
        assert(pnCounterMergeDelta(dst_lo, (const char *)f2.data, f2.len, 80, 2, 0, 0) == 1);
        assert(pnCounterMergeDelta(dst_lo, (const char *)f3.data, f3.len, 120, 3, 0, 0) == 1);
        assert(pnCounterMergeDelta(dst_lo, (const char *)f4.data, f4.len, 250, 4, 0, 0) == 1);

        g.global_floor = 81;
        assert(pnCounterMergeDelta(src_hi, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        assert(pnCounterMergeDelta(src_hi, (const char *)f2.data, f2.len, 80, 2, 0, 0) == 1);
        assert(pnCounterGcArchive(src_hi, &go) == 2 && src_hi->purged_max_folded_at_hlc == 80);
        assert(pnCounterMergeDelta(src_hi, (const char *)f3.data, f3.len, 120, 3, 0, 0) == 1);

        assert(pnCounterMergeObject(dst_lo, src_hi) == 1);
        pnCounterFormatValue(dst_lo, buf, sizeof(buf));
        assert(strcmp(buf, "44") == 0 && pnCounterFoldedCount(dst_lo) == 2 &&
               dst_lo->purged_max_folded_at_hlc == 80);

        /* (c) Reset skew: src behind dst reset_hlc with archived_max_writer <= floor skips cleanly. */
        aaPNCounter *rdst = pnCounterCreate();
        aaPNCounter *rsrc = pnCounterCreate();
        crdtBuf fw_old, fw_new;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0xaaULL, 10, 0, 100, 110, 0, &fw_old));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 2, 0xbbULL, 50, 0, 250, 260, 0, &fw_new));
        assert(pnCounterMergeDelta(rdst, (const char *)fw_new.data, fw_new.len, 260, 2, 0, 0) == 1);
        g.global_floor = 261;
        assert(pnCounterGcArchive(rdst, &go) == 1);
        assert(pnCounterOnReset(rdst, 200, 1) == 1);
        assert(pnCounterMergeDelta(rsrc, (const char *)fw_old.data, fw_old.len, 110, 1, 0, 0) == 1);
        assert(pnCounterGcArchive(rsrc, &go) == 1);
        assert(pnCounterMergeObject(rdst, rsrc) == 0);
        pnCounterFormatValue(rdst, buf, sizeof(buf));
        assert(strcmp(buf, "50") == 0);

        /* (d) Tampered/bypassed-fenced mismatches still fail closed (-1). */
        aaPNCounter *src_tamp = pnCounterCreate();
        g.global_floor = 61;
        assert(pnCounterMergeDelta(src_tamp, (const char *)f1.data, f1.len, 60, 1, 0, 0) == 1);
        assert(pnCounterGcArchive(src_tamp, &go) == 1);
        assert(pnCounterMergeDelta(src_tamp, (const char *)ftamp.data, ftamp.len, 80, 2, 0, 0) == 1);
        assert(pnCounterMergeObject(dst_hi, src_tamp) == -1);
        pnCounterFormatValue(dst_hi, buf, sizeof(buf));
        assert(strcmp(buf, "35") == 0);

        aaPNCounter *eq_a = pnCounterCreate();
        aaPNCounter *eq_b = pnCounterCreate();
        eq_a->has_archived = 1; eq_a->archived_base = 10; eq_a->purged_max_folded_at_hlc = 80;
        eq_b->has_archived = 1; eq_b->archived_base = 11; eq_b->purged_max_folded_at_hlc = 80;
        assert(pnCounterMergeObject(eq_a, eq_b) == -1 && eq_a->archived_base == 10);

        /* (e) Reset skew + stale src->folded[] containing already-purged W3 must not double-count. */
        aaPNCounter *sk_dst = pnCounterCreate();
        aaPNCounter *sk_src = pnCounterCreate();
        crdtBuf sk_w1, sk_w3;
        assert(pnCounterEncodeArchiveDelta(0, 0, 1, 1, 0x11ULL, 10, 0, 50, 60, 0, &sk_w1));
        assert(pnCounterEncodeArchiveDelta(0, 0, 2, 3, 0x33ULL, 50, 0, 700, 750, 0, &sk_w3));
        assert(pnCounterMergeDelta(sk_dst, (const char *)sk_w3.data, sk_w3.len, 750, 2, 0, 0) == 1);
        g.global_floor = 751;
        assert(pnCounterGcArchive(sk_dst, &go) == 1);
        assert(pnCounterOnReset(sk_dst, 500, 1) == 1);
        assert(sk_dst->has_archived == 1 && sk_dst->archived_base == 50 &&
               pnCounterFoldedCount(sk_dst) == 0 && sk_dst->purged_max_folded_at_hlc == 750);

        assert(pnCounterMergeDelta(sk_src, (const char *)sk_w1.data, sk_w1.len, 60, 1, 0, 0) == 1);
        g.global_floor = 61;
        assert(pnCounterGcArchive(sk_src, &go) == 1);
        assert(pnCounterMergeDelta(sk_src, (const char *)sk_w3.data, sk_w3.len, 750, 2, 0, 0) == 1);
        assert(sk_src->reset_hlc == 0 && sk_src->archived_base == 60 &&
               sk_src->archived_max_writer_hlc == 50 && pnCounterFoldedCount(sk_src) == 1);

        assert(pnCounterMergeObject(sk_dst, sk_src) == 0);
        pnCounterFormatValue(sk_dst, buf, sizeof(buf));
        assert(strcmp(buf, "50") == 0 && pnCounterFoldedCount(sk_dst) == 0 &&
               sk_dst->purged_max_folded_at_hlc == 750);

        crdtBufFree(&sk_w1); crdtBufFree(&sk_w3);
        pnCounterFree(sk_dst); pnCounterFree(sk_src);

        crdtBufFree(&f1); crdtBufFree(&f2); crdtBufFree(&f3); crdtBufFree(&f4); crdtBufFree(&ftamp);
        crdtBufFree(&fw_old); crdtBufFree(&fw_new);
        pnCounterFree(dst_hi); pnCounterFree(src_lo); pnCounterFree(dst_lo); pnCounterFree(src_hi);
        pnCounterFree(rdst); pnCounterFree(rsrc); pnCounterFree(src_tamp);
        pnCounterFree(eq_a); pnCounterFree(eq_b);
    }

    printf("[PASS] test_crdt_edge_regressions\n");
}

typedef struct testTargetedWriterCtx {
    testArchiveGcCtx base;
    uint16_t owned_deployment;
    uint64_t owned_epoch;
    uint64_t owned_tag;
    uint16_t other_retired_deployment;
    uint64_t other_retired_epoch;
    uint64_t other_retired_tag;
    int canonical_for_writer_calls;
} testTargetedWriterCtx;

static uint64_t testTargetedGlobalFloor(const void *ctx) {
    return ((const testTargetedWriterCtx *)ctx)->base.global_floor;
}
static uint64_t testTargetedWriterRetired(const void *ctx,
                                          uint16_t deployment_id,
                                          uint64_t writer_epoch,
                                          uint64_t replid_tag) {
    const testTargetedWriterCtx *tc = (const testTargetedWriterCtx *)ctx;
    if (deployment_id == tc->owned_deployment &&
        writer_epoch == tc->owned_epoch &&
        replid_tag == tc->owned_tag) {
        return tc->base.retired_hlc_val;
    }
    if (deployment_id == tc->other_retired_deployment &&
        writer_epoch == tc->other_retired_epoch &&
        replid_tag == tc->other_retired_tag) {
        return tc->base.retired_hlc_val;
    }
    return 0;
}
static int testTargetedIsCanonical(const void *ctx) {
    return ((const testTargetedWriterCtx *)ctx)->base.is_canonical;
}
static int testTargetedIsCanonicalForWriter(const void *ctx,
                                            uint16_t deployment_id,
                                            uint64_t writer_epoch,
                                            uint64_t replid_tag) {
    testTargetedWriterCtx *tc = (testTargetedWriterCtx *)ctx;
    tc->canonical_for_writer_calls++;
    return (deployment_id == tc->owned_deployment &&
            writer_epoch == tc->owned_epoch &&
            replid_tag == tc->owned_tag);
}
static int testTargetedAllocFoldHlc(const void *ctx, uint64_t *out_hlc) {
    return testArchAllocFoldHlc(&((testTargetedWriterCtx *)ctx)->base, out_hlc);
}
static void testTargetedMarkFoldIncomplete(const void *ctx) {
    testArchMarkFoldIncomplete(&((testTargetedWriterCtx *)ctx)->base);
}
static int testTargetedEmitDelta(const void *ctx,
                                 const char *delta,
                                 size_t delta_len,
                                 uint64_t fold_hlc) {
    return testArchEmitDelta(&((testTargetedWriterCtx *)ctx)->base, delta, delta_len, fold_hlc);
}

static void test_epoch_bump_self_owned_archive_and_deployment_mask(void) {
    const char *err = NULL;
    char ba[128], bb[128];

    /* 1. Non-failover writer_epoch bump (10 -> 11, same replid_tag) coexists,
     *    merges out-of-order and idempotently, and archives only epoch 10
     *    without double-counting or resurrecting the retired slot. */
    {
        const uint64_t tag = 0xCAFEBABE12345678ULL;
        aaPNCounter *a = pnCounterCreate();
        aaPNCounter *b = pnCounterCreate();
        aaPNCounter *w10 = pnCounterCreate();
        aaPNCounter *w11 = pnCounterCreate();
        crdtBuf d10, d10_late, d11_p, d11_n;

        assert(pnCounterApplyInt(w10, 10, 1000, 1, 10, tag, &d10, &err));
        assert(pnCounterApplyInt(w10, 2, 1002, 1, 10, tag, &d10_late, &err));
        assert(pnCounterApplyInt(w11, 25, 1010, 1, 11, tag, &d11_p, &err));
        assert(pnCounterApplyInt(w11, -4, 1020, 1, 11, tag, &d11_n, &err));

        /* Apply d10, d11_p, d11_n to a; apply in reverse order + duplicates to b. */
        assert(pnCounterMergeDelta(a, (const char *)d10.data, d10.len, 1000, 1, 10, tag) == 1);
        assert(pnCounterMergeDelta(a, (const char *)d11_p.data, d11_p.len, 1010, 1, 11, tag) == 1);
        assert(pnCounterMergeDelta(a, (const char *)d11_n.data, d11_n.len, 1020, 1, 11, tag) == 1);

        assert(pnCounterMergeDelta(b, (const char *)d11_n.data, d11_n.len, 1020, 1, 11, tag) == 1);
        assert(pnCounterMergeDelta(b, (const char *)d11_p.data, d11_p.len, 1010, 1, 11, tag) == 1);
        assert(pnCounterMergeDelta(b, (const char *)d10.data, d10.len, 1000, 1, 10, tag) == 1);
        assert(pnCounterMergeDelta(b, (const char *)d10.data, d10.len, 1000, 1, 10, tag) == 0);
        assert(pnCounterMergeDelta(b, (const char *)d11_p.data, d11_p.len, 1010, 1, 11, tag) == 0);

        assert(pnCounterSlotCount(a) == 2 && pnCounterSlotCount(b) == 2);
        pnCounterFormatValue(a, ba, sizeof(ba));
        pnCounterFormatValue(b, bb, sizeof(bb));
        assert(strcmp(ba, "31") == 0 && strcmp(bb, "31") == 0);

        /* Encode/decode round-trip keeps both same-tag slots distinct. */
        crdtBuf st;
        assert(pnCounterEncodeState(a, &st));
        aaPNCounter *rt = pnCounterDecodeState((const char *)st.data, st.len);
        crdtBufFree(&st);
        assert(rt != NULL && pnCounterSlotCount(rt) == 2);
        pnCounterFormatValue(rt, ba, sizeof(ba));
        assert(strcmp(ba, "31") == 0);
        pnCounterFree(rt);

        /* Archive strictly epoch 10 (with is_canonical_for_writer), leaving epoch 11 active. */
        testTargetedWriterCtx tc = {
            .base = {
                .global_floor = 0,
                .next_hlc = 2000,
                .is_canonical = 0,
                .retired_hlc_val = 1005,
                .check_exact_78 = 1,
            },
            .owned_deployment = 1,
            .owned_epoch = 10,
            .owned_tag = tag,
        };
        aaPNCounterGcOps ops = {
            .query_global_floor = testTargetedGlobalFloor,
            .query_writer_retired = testTargetedWriterRetired,
            .is_canonical_folder = testTargetedIsCanonical,
            .is_canonical_for_writer = testTargetedIsCanonicalForWriter,
            .alloc_fold_hlc = testTargetedAllocFoldHlc,
            .emit_archive_delta = testTargetedEmitDelta,
            .mark_fold_incomplete = testTargetedMarkFoldIncomplete,
            .ctx = &tc,
        };
        assert(pnCounterGcArchive(a, &ops) == 1);
        assert(tc.base.nframes == 1);
        assert(pnCounterSlotCount(a) == 1 && pnCounterFoldedCount(a) == 1);
        assert(a->has_archived == 1 && a->archived_base == 10);
        pnCounterFormatValue(a, ba, sizeof(ba));
        assert(strcmp(ba, "31") == 0);

        /* Verify emitted OP_ARCHIVE frame names writer (region=1, epoch=10, tag). */
        crdtReader ar;
        crdtReaderInit(&ar, tc.base.frames[0].data, tc.base.frames[0].len);
        uint8_t op = 0; uint64_t rhlc = 0, wep = 0, wtag = 0; uint16_t rreg = 0, wreg = 0;
        assert(crdtReadU8(&ar, &op) && op == PN_DELTA_OP_ARCHIVE);
        assert(crdtReadU64(&ar, &rhlc) && crdtReadU16(&ar, &rreg));
        assert(crdtReadU16(&ar, &wreg) && crdtReadU64(&ar, &wep) && crdtReadU64(&ar, &wtag));
        assert(wreg == 1 && wep == 10 && wtag == tag);

        /* Deliver OP_ARCHIVE twice to b; late delta from retired epoch 10 must not resurrect a slot. */
        assert(pnCounterMergeDelta(b, (const char *)tc.base.frames[0].data,
                                   tc.base.frames[0].len, tc.base.frames[0].fold_hlc, 1, 0, 0) == 1);
        assert(pnCounterMergeDelta(b, (const char *)tc.base.frames[0].data,
                                   tc.base.frames[0].len, tc.base.frames[0].fold_hlc, 1, 0, 0) == 0);
        assert(pnCounterMergeDelta(b, (const char *)d10_late.data, d10_late.len, 1002, 1, 10, tag) == 0);
        assert(pnCounterSlotCount(b) == 1 && pnCounterFoldedCount(b) == 1);
        pnCounterFormatValue(b, bb, sizeof(bb));
        assert(strcmp(bb, "31") == 0);

        /* Advance global_floor strictly past fold_hlc to purge transient folded[] markers. */
        tc.base.global_floor = tc.base.frames[0].fold_hlc + 1;
        assert(pnCounterGcArchive(a, &ops) == 1);
        assert(pnCounterGcArchive(b, &ops) == 1);
        assert(pnCounterSlotCount(a) == 1 && pnCounterFoldedCount(a) == 0);
        assert(pnCounterSlotCount(b) == 1 && pnCounterFoldedCount(b) == 0);
        pnCounterFormatValue(a, ba, sizeof(ba));
        pnCounterFormatValue(b, bb, sizeof(bb));
        assert(strcmp(ba, "31") == 0 && strcmp(bb, "31") == 0);

        testArchFreeFrames(&tc.base);
        crdtBufFree(&d10);
        crdtBufFree(&d10_late);
        crdtBufFree(&d11_p);
        crdtBufFree(&d11_n);
        pnCounterFree(w10);
        pnCounterFree(w11);
        pnCounterFree(a);
        pnCounterFree(b);
    }

    /* 2. is_canonical_for_writer folds strictly self_owned slot when is_canonical == 0,
     *    leaving non-owned retired and active slots untouched (PN-Counter + Hash HF_PN),
     *    and overrides is_canonical_folder when non-NULL; NULL falls back cleanly.
     *    Also exercises writer_epoch == 0 (fresh cluster configEpoch == 0) folding. */
    {
        const uint64_t self_tag = 0x1111111111111111ULL;
        const uint64_t other_tag = 0x2222222222222222ULL;
        aaPNCounter *c = pnCounterCreate();
        assert(pnCounterApplyInt(c, 17, 2000, 1, 0, self_tag, NULL, &err));
        assert(pnCounterApplyInt(c, 23, 2001, 2, 20, other_tag, NULL, &err));
        assert(pnCounterApplyInt(c, 5, 2010, 1, 1, self_tag, NULL, &err));
        assert(pnCounterSlotCount(c) == 3);

        testTargetedWriterCtx tc = {
            .base = {
                .global_floor = 0,
                .next_hlc = 3000,
                .is_canonical = 0,
                .retired_hlc_val = 2005,
                .check_exact_78 = 1,
            },
            .owned_deployment = 1,
            .owned_epoch = 0,
            .owned_tag = self_tag,
            .other_retired_deployment = 2,
            .other_retired_epoch = 20,
            .other_retired_tag = other_tag,
        };
        aaPNCounterGcOps ops = {
            .query_global_floor = testTargetedGlobalFloor,
            .query_writer_retired = testTargetedWriterRetired,
            .is_canonical_folder = testTargetedIsCanonical,
            .is_canonical_for_writer = testTargetedIsCanonicalForWriter,
            .alloc_fold_hlc = testTargetedAllocFoldHlc,
            .emit_archive_delta = testTargetedEmitDelta,
            .mark_fold_incomplete = testTargetedMarkFoldIncomplete,
            .ctx = &tc,
        };
        assert(pnCounterGcArchive(c, &ops) == 1);
        assert(tc.canonical_for_writer_calls == 3);
        assert(tc.base.nframes == 1);
        assert(c->has_archived == 1 && c->archived_base == 17);
        assert(pnCounterSlotCount(c) == 2 && pnCounterFoldedCount(c) == 1);
        pnCounterFormatValue(c, ba, sizeof(ba));
        assert(strcmp(ba, "45") == 0);

        /* Confirm other retired slot (2, 20, other_tag) and active slot (1, 1, self_tag) stayed intact. */
        int saw_other = 0, saw_active = 0;
        for (uint16_t i = 0; i < c->num_slots; i++) {
            if (c->slots[i].deployment_id == 2 && c->slots[i].writer_epoch == 20 &&
                c->slots[i].replid_tag == other_tag) saw_other = 1;
            if (c->slots[i].deployment_id == 1 && c->slots[i].writer_epoch == 1 &&
                c->slots[i].replid_tag == self_tag) saw_active = 1;
        }
        assert(saw_other && saw_active);

        /* Precedence: non-NULL is_canonical_for_writer blocks non-owned slot even when is_canonical == 1. */
        tc.base.is_canonical = 1;
        assert(pnCounterGcArchive(c, &ops) == 0);
        assert(pnCounterSlotCount(c) == 2 && tc.base.nframes == 1);

        /* Legacy fallback: NULL is_canonical_for_writer uses is_canonical_folder == 1. */
        ops.is_canonical_for_writer = NULL;
        assert(pnCounterGcArchive(c, &ops) == 1);
        assert(tc.base.nframes == 2 && c->archived_base == 40);
        assert(pnCounterSlotCount(c) == 1 && pnCounterFoldedCount(c) == 2);
        pnCounterFormatValue(c, ba, sizeof(ba));
        assert(strcmp(ba, "45") == 0);

        testArchFreeFrames(&tc.base);
        pnCounterFree(c);

        /* Hash HF_PN forwarding path (exercises hashWrapIsCanonicalForWriter). */
        aaHash *ha = aaHashCreate();
        aaHash *hb = aaHashCreate();
        const char *fld = "hits";
        size_t flen = 4;
        char ov[64]; size_t ol = 0;
        crdtBuf d1, d2, d3;
        assert(aaHashLocalIncrBy(ha, fld, flen, 17, 1000, 2000, 1, 0, self_tag, &d1, ov, sizeof(ov), &ol, &err));
        assert(aaHashLocalIncrBy(ha, fld, flen, 23, 1000, 2001, 2, 20, other_tag, &d2, ov, sizeof(ov), &ol, &err));
        assert(aaHashLocalIncrBy(ha, fld, flen, 5, 1000, 2010, 1, 1, self_tag, &d3, ov, sizeof(ov), &ol, &err));
        assert(aaHashMergeDelta(hb, (const char *)d1.data, d1.len, 2000, 1, 0, self_tag) == 1);
        assert(aaHashMergeDelta(hb, (const char *)d2.data, d2.len, 2001, 2, 20, other_tag) == 1);
        assert(aaHashMergeDelta(hb, (const char *)d3.data, d3.len, 2010, 1, 1, self_tag) == 1);
        crdtBufFree(&d1); crdtBufFree(&d2); crdtBufFree(&d3);

        testTargetedWriterCtx htc = {
            .base = {
                .global_floor = 0,
                .next_hlc = 4000,
                .is_canonical = 0,
                .retired_hlc_val = 2005,
                .check_exact_78 = 0,
            },
            .owned_deployment = 1,
            .owned_epoch = 0,
            .owned_tag = self_tag,
            .other_retired_deployment = 2,
            .other_retired_epoch = 20,
            .other_retired_tag = other_tag,
        };
        aaPNCounterGcOps hops = {
            .query_global_floor = testTargetedGlobalFloor,
            .query_writer_retired = testTargetedWriterRetired,
            .is_canonical_folder = testTargetedIsCanonical,
            .is_canonical_for_writer = testTargetedIsCanonicalForWriter,
            .alloc_fold_hlc = testTargetedAllocFoldHlc,
            .emit_archive_delta = testTargetedEmitDelta,
            .mark_fold_incomplete = testTargetedMarkFoldIncomplete,
            .ctx = &htc,
        };
        assert(aaHashGcWithArchive(ha, NULL, &hops) == 1);
        assert(htc.base.nframes == 1 && htc.canonical_for_writer_calls == 3);
        assert(aaHashMergeDelta(hb, (const char *)htc.base.frames[0].data,
                                htc.base.frames[0].len, htc.base.frames[0].fold_hlc, 1, 0, 0) == 1);

        char *ga = NULL, *gb = NULL; size_t gla = 0, glb = 0;
        assert(aaHashGet(ha, fld, flen, 1000, &ga, &gla) && strcmp(ga, "45") == 0);
        assert(aaHashGet(hb, fld, flen, 1000, &gb, &glb) && strcmp(gb, "45") == 0);
        crdt_free(ga); crdt_free(gb);

        /* Inspect the underlying HF_PN field directly to verify only self_owned slot folded. */
        aaHashField *hf = NULL;
        for (size_t i = 0; i < ha->u.dict->num_buckets; i++) {
            for (aaHashField *p = ha->u.dict->buckets[i]; p; p = p->next) {
                if (p->field_len == flen && memcmp(p->field, fld, flen) == 0) hf = p;
            }
        }
        assert(hf && hf->kind == HF_PN);
        assert(hf->pn->has_archived == 1 && hf->pn->archived_base == 17);
        assert(pnCounterSlotCount(hf->pn) == 2 && pnCounterFoldedCount(hf->pn) == 1);

        testArchFreeFrames(&htc.base);
        aaHashFree(ha);
        aaHashFree(hb);
    }

    /* 3. AA_DEPLOYMENT_MASK_BIT / AA_DEPLOYMENT_HAS_MASK_BIT / AA_SEEN_MASK_MAX_DEPLOYMENT boundary checks. */
    {
        assert(VALKEY_AA_CONTRACT_VERSION == 4);
        assert(AA_SHARD_ID_WIRE_BYTES == 21U);
        assert(AA_SEEN_MASK_MAX_DEPLOYMENT == 64U);

        assert(!AA_DEPLOYMENT_HAS_MASK_BIT(0U));
        assert(AA_DEPLOYMENT_HAS_MASK_BIT(1U));
        assert(AA_DEPLOYMENT_HAS_MASK_BIT(64U));
        assert(!AA_DEPLOYMENT_HAS_MASK_BIT(65U));
        assert(!AA_DEPLOYMENT_HAS_MASK_BIT(65534U));
        assert(!AA_DEPLOYMENT_HAS_MASK_BIT(65535U));

        assert(AA_DEPLOYMENT_MASK_BIT(1U) == (1ULL << 0));
        assert(AA_DEPLOYMENT_MASK_BIT(64U) == (1ULL << 63));
        assert((AA_DEPLOYMENT_MASK_BIT(1U) & AA_DEPLOYMENT_MASK_BIT(64U)) == 0ULL);

        uint64_t combined = 0ULL;
        for (uint32_t r = 1U; r <= AA_SEEN_MASK_MAX_DEPLOYMENT; r++) {
            assert(AA_DEPLOYMENT_HAS_MASK_BIT(r));
            uint64_t bit = AA_DEPLOYMENT_MASK_BIT(r);
            assert(bit != 0ULL && (bit & (bit - 1ULL)) == 0ULL);
            assert((combined & bit) == 0ULL);
            combined |= bit;
        }
        assert(combined == UINT64_MAX);
    }

    /* 4. Backward-clock retirement guard (max_w_hlc > retired_hlc): hold and
     *    latch mark_fold_incomplete until global_floor strictly passes max_w_hlc,
     *    then fold once without stranding or double-counting. */
    {
        const uint64_t tag = 0x3333333333333333ULL;
        aaPNCounter *a = pnCounterCreate();
        aaPNCounter *b = pnCounterCreate();
        crdtBuf dw;
        assert(pnCounterApplyInt(a, 19, 5000, 1, 1, tag, &dw, &err));
        assert(pnCounterMergeDelta(b, (const char *)dw.data, dw.len, 5000, 1, 1, tag) == 1);
        crdtBufFree(&dw);

        testTargetedWriterCtx tc = {
            .base = {
                .global_floor = 2000, /* > retired_hlc (1000) but <= max_w_hlc (5000) */
                .next_hlc = 6000,
                .is_canonical = 0,
                .retired_hlc_val = 1000,
                .check_exact_78 = 1,
            },
            .owned_deployment = 1,
            .owned_epoch = 1,
            .owned_tag = tag,
        };
        aaPNCounterGcOps ops = {
            .query_global_floor = testTargetedGlobalFloor,
            .query_writer_retired = testTargetedWriterRetired,
            .is_canonical_folder = testTargetedIsCanonical,
            .is_canonical_for_writer = testTargetedIsCanonicalForWriter,
            .alloc_fold_hlc = testTargetedAllocFoldHlc,
            .emit_archive_delta = testTargetedEmitDelta,
            .mark_fold_incomplete = testTargetedMarkFoldIncomplete,
            .ctx = &tc,
        };

        /* (a) Floor <= max_w_hlc: must not fold, must latch incomplete. */
        assert(pnCounterGcArchive(a, &ops) == 0);
        assert(tc.base.nframes == 0 && tc.base.fold_incomplete_calls == 1);
        assert(pnCounterSlotCount(a) == 1 && pnCounterFoldedCount(a) == 0 && a->has_archived == 0);

        /* (b) Missing query_global_floor: fail closed and latch incomplete. */
        ops.query_global_floor = NULL;
        assert(pnCounterGcArchive(a, &ops) == 0);
        assert(tc.base.nframes == 0 && tc.base.fold_incomplete_calls == 2);
        assert(pnCounterSlotCount(a) == 1 && pnCounterFoldedCount(a) == 0 && a->has_archived == 0);

        /* (c) Floor strictly past max_w_hlc: folds cleanly and converges on peer b. */
        ops.query_global_floor = testTargetedGlobalFloor;
        tc.base.global_floor = 5001;
        assert(pnCounterGcArchive(a, &ops) == 1);
        assert(tc.base.nframes == 1 && tc.base.fold_incomplete_calls == 2);
        assert(a->has_archived == 1 && a->archived_base == 19);
        assert(pnCounterSlotCount(a) == 0 && pnCounterFoldedCount(a) == 1);
        pnCounterFormatValue(a, ba, sizeof(ba));
        assert(strcmp(ba, "19") == 0);

        assert(pnCounterMergeDelta(b, (const char *)tc.base.frames[0].data,
                                   tc.base.frames[0].len, tc.base.frames[0].fold_hlc, 1, 0, 0) == 1);
        assert(pnCounterSlotCount(b) == 0 && pnCounterFoldedCount(b) == 1);
        pnCounterFormatValue(b, bb, sizeof(bb));
        assert(strcmp(bb, "19") == 0);

        tc.base.global_floor = tc.base.frames[0].fold_hlc + 1;
        assert(pnCounterGcArchive(a, &ops) == 1);
        assert(pnCounterGcArchive(b, &ops) == 1);
        assert(pnCounterFoldedCount(a) == 0 && pnCounterFoldedCount(b) == 0);
        pnCounterFormatValue(a, ba, sizeof(ba));
        pnCounterFormatValue(b, bb, sizeof(bb));
        assert(strcmp(ba, "19") == 0 && strcmp(bb, "19") == 0);

        testArchFreeFrames(&tc.base);
        pnCounterFree(a);
        pnCounterFree(b);
    }

    printf("[PASS] test_epoch_bump_self_owned_archive_and_deployment_mask\n");
}

static void test_pn_classify_delta_and_no_forward_reset(void) {
    /* Empty, null, unknown opcode, and spoofed archive frames classify INVALID (-1). */
    assert(pnClassifyDelta(NULL, 0) == -1);
    assert(pnClassifyDelta("", 0) == -1);
    assert(pnClassifyDelta("\x07garbage", 8) == -1);
    assert(pnClassifyDelta("\x7f\x00", 2) == -1);

    /* Valid 78 B OP_ARCHIVE classifies MAINTENANCE (1). */
    crdtBuf af;
    assert(pnCounterEncodeArchiveDelta(100, 1, 2, 3, 0xaaULL, 10, 4, 50, 200, 0, &af));
    assert(af.len == PN_DELTA_ARCHIVE_BYTES);
    assert(pnClassifyDelta((const char *)af.data, af.len) == 1);
    /* Truncated 77 B and trailing-byte 79 B reject. */
    assert(pnClassifyDelta((const char *)af.data, af.len - 1) == -1);
    uint8_t extra[80];
    memcpy(extra, af.data, af.len);
    extra[af.len] = 0;
    assert(pnClassifyDelta((const char *)extra, af.len + 1) == -1);
    /* N1 symmetry: delta_reset_hlc=0 with nonzero delta_reset_deployment rejects. */
    crdtBuf bad_rst;
    assert(pnCounterEncodeArchiveDelta(0, 9, 2, 3, 0xaaULL, 10, 4, 50, 200, 0, &bad_rst));
    assert(pnClassifyDelta((const char *)bad_rst.data, bad_rst.len) == -1);
    crdtBufFree(&bad_rst);
    /* is_float=2, writer_deployment_id=0, fold_hlc=0, p>ulim all reject. */
    uint8_t bad[78];
    memcpy(bad, af.data, 78);
    bad[77] = 2;
    assert(pnClassifyDelta((const char *)bad, 78) == -1);
    memcpy(bad, af.data, 78);
    bad[11] = 0; bad[12] = 0; /* writer_deployment_id=0 */
    assert(pnClassifyDelta((const char *)bad, 78) == -1);
    memcpy(bad, af.data, 78);
    memset(bad + 69, 0, 8); /* fold_hlc=0 */
    assert(pnClassifyDelta((const char *)bad, 78) == -1);
    memcpy(bad, af.data, 78);
    bad[29 + 15] = 0x80; /* frame_p > CRDT_I128_MAX */
    assert(pnClassifyDelta((const char *)bad, 78) == -1);
    crdtBufFree(&af);

    /* Valid ordinary mutation classifies MUTATION (0); truncated rejects (-1). */
    aaPNCounter *c = pnCounterCreate();
    crdtBuf md;
    const char *err = NULL;
    assert(pnCounterApplyInt(c, 5, 100, 1, 1, 0x11ULL, &md, &err));
    assert(pnClassifyDelta((const char *)md.data, md.len) == 0);
    assert(pnClassifyDelta((const char *)md.data, md.len - 1) == -1);
    crdtBufFree(&md);

    /* MAINT-07: forward reset via OP_ARCHIVE (delta_reset_hlc > c->reset_hlc) rejected
     * without mutating live slots or reset watermark; once reset arrives, archive succeeds. */
    assert(pnCounterEncodeArchiveDelta(500, 2, 3, 4, 0x33ULL, 9, 0, 600, 700, 0, &af));
    assert(pnCounterMergeDelta(c, (const char *)af.data, af.len, 700, 3, 4, 0x33ULL) == -1);
    assert(c->reset_hlc == 0 && c->num_slots == 1 && c->num_folded == 0);
    char buf[64];
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "5") == 0);
    /* Once DEL tombstone advances reset_hlc to (500, 2), the same OP_ARCHIVE applies cleanly. */
    assert(pnCounterOnReset(c, 500, 2) == 1);
    assert(pnCounterMergeDelta(c, (const char *)af.data, af.len, 700, 3, 4, 0x33ULL) == 1);
    pnCounterFormatValue(c, buf, sizeof(buf));
    assert(strcmp(buf, "9") == 0);
    crdtBufFree(&af);
    pnCounterFree(c);
    printf("[PASS] test_pn_classify_delta_and_no_forward_reset\n");
}

static void test_hash_classify_delta(void) {
    assert(hashClassifyDelta(NULL, 0) == -1);
    assert(hashClassifyDelta("", 0) == -1);

    /* Build valid 78 B inner OP_ARCHIVE and wrap in v1 (0x03) and v2 (0x13). */
    crdtBuf af;
    assert(pnCounterEncodeArchiveDelta(10, 1, 2, 3, 0xaaULL, 7, 1, 50, 90, 0, &af));
    assert(af.len == PN_DELTA_ARCHIVE_BYTES);

    crdtBuf w1, w2, bad;
    crdtBufInit(&w1);
    crdtBufPutU8(&w1, 0x03U);
    crdtBufPutU64(&w1, 0);
    crdtBufPutLenBytes(&w1, "cnt", 3);
    crdtBufPutLenBytes(&w1, (const char *)af.data, af.len);
    assert(hashClassifyDelta((const char *)w1.data, w1.len) == 1);

    crdtBufInit(&w2);
    crdtBufPutU8(&w2, 0x13U);
    crdtBufPutU64(&w2, 50);
    crdtBufPutU16(&w2, 1);
    crdtBufPutLenBytes(&w2, "cnt", 3);
    crdtBufPutLenBytes(&w2, (const char *)af.data, af.len);
    assert(hashClassifyDelta((const char *)w2.data, w2.len) == 1);

    /* BAD-03: trailing byte after inner OP_ARCHIVE rejected. */
    crdtBufInit(&bad);
    crdtBufPutBytes(&bad, w2.data, w2.len);
    crdtBufPutU8(&bad, 0);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    /* BAD-03: N1 outer delta_reset==0 with delta_reset_orig!=0 rejected. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x13U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 9);
    crdtBufPutLenBytes(&bad, "cnt", 3);
    crdtBufPutLenBytes(&bad, (const char *)af.data, af.len);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    /* BAD-03: invalid outer flags 0x23, truncated 77 B inner, is_float=2, ULEB128 overflow. */
    crdtBufInit(&bad);
    crdtBufPutBytes(&bad, w2.data, w2.len);
    bad.data[0] = 0x23U;
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x13U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 0);
    crdtBufPutLenBytes(&bad, "cnt", 3);
    crdtBufPutLenBytes(&bad, (const char *)af.data, af.len - 1);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    uint8_t af_bad[78];
    memcpy(af_bad, af.data, 78);
    af_bad[77] = 2;
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x13U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 0);
    crdtBufPutLenBytes(&bad, "cnt", 3);
    crdtBufPutLenBytes(&bad, (const char *)af_bad, 78);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    /* BAD-03: nested 0x13 inside 0x13 rejected. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x13U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 0);
    crdtBufPutLenBytes(&bad, "cnt", 3);
    crdtBufPutLenBytes(&bad, (const char *)w2.data, w2.len);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    /* BAD-03: ULEB128 overflow in field length rejected. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x13U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 0);
    for (int i = 0; i < 11; i++) crdtBufPutU8(&bad, 0xFFU);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);

    /* Ordinary HSET delta classifies MUTATION (0). */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 0x11U);
    crdtBufPutU64(&bad, 0);
    crdtBufPutU16(&bad, 0);
    crdtBufPutULEB128(&bad, 1);
    crdtBufPutLenBytes(&bad, "f", 1);
    crdtBufPutLenBytes(&bad, "v", 1);
    assert(hashClassifyDelta((const char *)bad.data, bad.len) == 0);
    crdtBufFree(&bad);

    crdtBufFree(&w1);
    crdtBufFree(&w2);
    crdtBufFree(&af);
    printf("[PASS] test_hash_classify_delta\n");
}

typedef struct zsetTestGcCtx {
    uint64_t dep_horizon[8];
    uint64_t global_floor;
    uint64_t retired[8];
    int canonical;
    uint64_t next_fold_hlc;
    size_t nframes;
    uint8_t *frames[8];
    size_t frame_lens[8];
    uint64_t frame_hlcs[8];
} zsetTestGcCtx;

static uint64_t zset_test_query_dep(const void *ctx, uint16_t dep) {
    const zsetTestGcCtx *st = (const zsetTestGcCtx *)ctx;
    return (dep < 8) ? st->dep_horizon[dep] : 0;
}

static uint64_t zset_test_global_floor(const void *ctx) {
    return ((const zsetTestGcCtx *)ctx)->global_floor;
}

static uint64_t zset_test_writer_retired(const void *ctx, uint16_t dep, uint64_t ep, uint64_t tag) {
    (void)ep;
    (void)tag;
    const zsetTestGcCtx *st = (const zsetTestGcCtx *)ctx;
    return (dep < 8) ? st->retired[dep] : 0;
}

static int zset_test_is_canonical(const void *ctx) {
    return ((const zsetTestGcCtx *)ctx)->canonical;
}

static int zset_test_alloc_fold_hlc(const void *ctx, uint64_t *out) {
    zsetTestGcCtx *st = (zsetTestGcCtx *)ctx;
    *out = st->next_fold_hlc++;
    return 0;
}

static int zset_test_emit_archive(const void *ctx, const char *d, size_t len, uint64_t fold_hlc) {
    zsetTestGcCtx *st = (zsetTestGcCtx *)ctx;
    if (st->nframes >= 8) return -1;
    st->frames[st->nframes] = (uint8_t *)malloc(len);
    assert(st->frames[st->nframes]);
    memcpy(st->frames[st->nframes], d, len);
    st->frame_lens[st->nframes] = len;
    st->frame_hlcs[st->nframes] = fold_hlc;
    st->nframes++;
    return 0;
}

static void zset_test_free_frames(zsetTestGcCtx *st) {
    for (size_t i = 0; i < st->nframes; i++) {
        free(st->frames[i]);
        st->frames[i] = NULL;
    }
    st->nframes = 0;
}

static void zset_test_put_u128(crdtBuf *b, crdt_u128 v) {
    crdtBufPutU64(b, (uint64_t)v);
    crdtBufPutU64(b, (uint64_t)(v >> 64));
}

static void zset_test_encode_pn_delta_op(crdtBuf *out,
                                         uint64_t hlc,
                                         uint16_t dep,
                                         uint64_t mrh,
                                         uint16_t mrd,
                                         const char *mem,
                                         size_t mlen,
                                         const uint8_t *inner,
                                         size_t ilen) {
    crdtBufInit(out);
    crdtBufPutU8(out, ZSET_DELTA_VERSION);
    crdtBufPutULEB128(out, 1);
    crdtBufPutU8(out, ZSET_V2_OP_PN_DELTA);
    crdtBufPutU64(out, hlc);
    crdtBufPutU16(out, dep);
    crdtBufPutU64(out, mrh);
    crdtBufPutU16(out, mrd);
    crdtBufPutLenBytes(out, mem, mlen);
    crdtBufPutLenBytes(out, inner, ilen);
}

static void zset_test_encode_pn_archive_op(crdtBuf *out,
                                           const char *mem,
                                           size_t mlen,
                                           const uint8_t *inner,
                                           size_t ilen) {
    crdtBufInit(out);
    crdtBufPutU8(out, ZSET_DELTA_VERSION);
    crdtBufPutULEB128(out, 1);
    crdtBufPutU8(out, ZSET_V2_OP_PN_ARCHIVE);
    crdtBufPutLenBytes(out, mem, mlen);
    crdtBufPutLenBytes(out, inner, ilen);
}

static void test_zset_incr_v2_crdt(void) {
    crdt_i128 sc = 0;
    crdt_i128 scale = (crdt_i128)PN_FP_SCALE;
    crdt_i128 max_mag = pnFpMaxMagValue();
    int perr = -1;

    /* 1. Strict direct fixed-point parser acceptance & rejection matrix (spec §2.3). */
    const struct {
        const char *s;
        crdt_i128 want;
    } ok_parse[] = {
        {"10", 10 * scale},
        {"-3.5", -3 * scale - scale / 2},
        {".25", scale / 4},
        {"5.", 5 * scale},
        {"1e5", 100000 * scale},
        {"1.5e-17", 15},
        {"1e-18", 1},
        {"-0e99", 0},
        {"-0e-99", 0},
        {"-0.0", 0},
        {"+0.000", 0},
        {"0.0000000000000000001e1", 1},
        {"10000000000000000000e-1", max_mag},
        {"0.00000000000000000000000000000000000000001e41", scale},
        {"0.0000000000000000000", 0},
        {"1000000000000000000", max_mag},
        {"-1000000000000000000", -max_mag},
    };
    for (size_t i = 0; i < sizeof(ok_parse) / sizeof(ok_parse[0]); i++) {
        sc = 123;
        assert(aaZSetParseFixed128(ok_parse[i].s, strlen(ok_parse[i].s), &sc, &perr) == 1);
        assert(perr == ZSET_PARSE_OK);
        assert(sc == ok_parse[i].want);
    }

    const struct {
        const char *s;
        int want_err;
    } bad_parse[] = {
        {"NaN", ZSET_PARSE_ERR_SYNTAX},
        {"nan", ZSET_PARSE_ERR_SYNTAX},
        {"inf", ZSET_PARSE_ERR_SYNTAX},
        {"-inf", ZSET_PARSE_ERR_SYNTAX},
        {"0x1p2", ZSET_PARSE_ERR_SYNTAX},
        {" 1", ZSET_PARSE_ERR_SYNTAX},
        {"1 ", ZSET_PARSE_ERR_SYNTAX},
        {"0e999", ZSET_PARSE_ERR_SYNTAX},
        {"0e-999", ZSET_PARSE_ERR_SYNTAX},
        {"0e", ZSET_PARSE_ERR_SYNTAX},
        {"0e+", ZSET_PARSE_ERR_SYNTAX},
        {"1e", ZSET_PARSE_ERR_SYNTAX},
        {"", ZSET_PARSE_ERR_SYNTAX},
        {".", ZSET_PARSE_ERR_SYNTAX},
        {"1e-19", ZSET_PARSE_ERR_PREC},
        {"1.5e-18", ZSET_PARSE_ERR_PREC},
        {"1.0000000000000000001", ZSET_PARSE_ERR_PREC},
        {"1000000000000000001", ZSET_PARSE_ERR_RANGE},
        {"2e18", ZSET_PARSE_ERR_RANGE},
        {"1e19", ZSET_PARSE_ERR_RANGE},
    };
    for (size_t i = 0; i < sizeof(bad_parse) / sizeof(bad_parse[0]); i++) {
        assert(aaZSetParseFixed128(bad_parse[i].s, strlen(bad_parse[i].s), &sc, &perr) == 0);
        assert(perr == bad_parse[i].want_err);
    }
    assert(aaZSetParseFixed128(NULL, 1, &sc, &perr) == 0);

    /* Reject pnCounterApplyFixed128 on integer counter or out-of-range delta. */
    aaPNCounter *int_pn = pnCounterCreate();
    crdtBuf tmpd;
    const char *err = NULL;
    assert(pnCounterApplyFixed128(int_pn, 1, 10, 1, 1, 0x1, &tmpd, &err) == 0);
    int_pn->is_float = 1;
    assert(pnCounterApplyFixed128(int_pn, max_mag + 1, 10, 1, 1, 0x1, &tmpd, &err) == 0);
    assert(pnCounterApplyFixed128(int_pn, -max_mag - 1, 10, 1, 1, 0x1, &tmpd, &err) == 0);
    pnCounterFree(int_pn);

    /* 2. Cancellation, signed zero, ZINCRBY z 0 m, exact 128-bit ordering & formatting. */
    aaZSet *a = aaZSetCreate();
    aaZSet *b = aaZSetCreate();
    char fbuf[128];
    size_t flen = 0;
    crdtBuf d1, d2, d3, d4, d5;

    crdt_i128 p01 = 0, p02 = 0, p03 = 0, m03 = 0;
    assert(aaZSetParseFixed128("0.1", 3, &p01, &perr));
    assert(aaZSetParseFixed128("0.2", 3, &p02, &perr));
    assert(aaZSetParseFixed128("0.3", 3, &p03, &perr));
    assert(aaZSetParseFixed128("-0.3", 4, &m03, &perr));
    assert(aaZSetLocalIncrBy(a, "dec", 3, p01, 10, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(strcmp(fbuf, "0.1") == 0);
    assert(aaZSetClassifyDelta((const char *)d1.data, d1.len) == 0);
    assert(aaZSetLocalIncrBy(a, "dec", 3, p02, 11, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d2, &err) == 1);
    assert(strcmp(fbuf, "0.3") == 0);
    assert(aaZSetLocalIncrBy(a, "dec", 3, m03, 12, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d3, &err) == 1);
    assert(strcmp(fbuf, "0") == 0);
    crdtBufFree(&d1); crdtBufFree(&d2); crdtBufFree(&d3);

    /* ZINCRBY 0 inserts missing member with score "0". */
    assert(aaZSetLocalIncrBy(a, "z0", 2, 0, 13, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(strcmp(fbuf, "0") == 0 && aaZSetCard(a) == 2);
    assert(aaZSetScoreFormat(a, "z0", 2, fbuf, sizeof(fbuf)) && strcmp(fbuf, "0") == 0);
    crdtBufFree(&d1);

    /* Exact crdt_i128 ordering beyond IEEE-754 double precision. */
    crdt_i128 hi_a = 0, hi_b = 0;
    assert(aaZSetParseFixed128("100000000000000000", 18, &hi_a, &perr));
    assert(aaZSetParseFixed128("100000000000000000.000000000000000001", 37, &hi_b, &perr));
    const char *m_hi[] = {"hi_b", "hi_a"};
    size_t l_hi[] = {4, 4};
    crdt_i128 s_hi[] = {hi_b, hi_a};
    assert(aaZSetLocalAdd(a, m_hi, l_hi, s_hi, 2, 15, 1, &d1, &err) == 2);
    aaZSetItem *items = NULL;
    assert(aaZSetRange(a, 0, -1, &items) == 4);
    assert(memcmp(items[2].member, "hi_a", 4) == 0 && memcmp(items[3].member, "hi_b", 4) == 0);
    crdt_free(items);
    crdtBufFree(&d1);

    /* Single-writer monotone ceiling (+6e17, -6e17, +6e17) & cumulative overflow fail closed. */
    aaZSet *ov = aaZSetCreate();
    crdt_i128 six_17 = 6 * (max_mag / 10);
    assert(aaZSetLocalIncrBy(ov, "m", 1, six_17, 10, 1, 1, 0x1, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetLocalIncrBy(ov, "m", 1, -six_17, 11, 1, 1, 0x1, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(strcmp(fbuf, "0") == 0);
    crdtBufFree(&d1);
    assert(aaZSetLocalIncrBy(ov, "m", 1, six_17, 12, 1, 1, 0x1, fbuf, sizeof(fbuf), &flen, &d1, &err) == -1);
    assert(aaZSetScoreFormat(ov, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "0") == 0);
    assert(d1.len == 0);
    crdtBufFree(&d1);

    /* Cumulative overflow rollback on local ZINCRBY. */
    const char *m_ov[] = {"cap"};
    size_t l_ov[] = {3};
    crdt_i128 s_ov[] = {max_mag};
    assert(aaZSetLocalAdd(ov, m_ov, l_ov, s_ov, 1, 20, 1, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetLocalIncrBy(ov, "cap", 3, 1, 21, 1, 1, 0x1, fbuf, sizeof(fbuf), &flen, &d1, &err) == -1);
    assert(aaZSetScoreFormat(ov, "cap", 3, fbuf, sizeof(fbuf)) && strcmp(fbuf, "1000000000000000000") == 0);
    assert(d1.len == 0);
    crdtBufFree(&d1);
    aaZSetFree(ov);

    /* 3. ZADD reset, equal-(base_hlc,base_dep) max-base_val tie without wiping post-base slots,
     *    and same-writer monotone-slot 63 vs 53 behavior. */
    aaZSet *t1 = aaZSetCreate();
    aaZSet *t2 = aaZSetCreate();
    const char *mm[] = {"m"};
    size_t ml[] = {1};
    crdt_i128 s50[] = {50 * scale}, s80[] = {80 * scale}, s10[] = {10 * scale};
    assert(aaZSetLocalAdd(t1, mm, ml, s50, 1, 200, 1, &d1, &err) == 1);
    assert(aaZSetLocalAdd(t2, mm, ml, s80, 1, 200, 1, &d2, &err) == 1);
    assert(aaZSetLocalIncrBy(t1, "m", 1, 10 * scale, 250, 2, 2, 0x22, fbuf, sizeof(fbuf), &flen, &d3, &err) == 1);
    assert(strcmp(fbuf, "60") == 0);
    /* Merge t2 (base=80@200,1) into t1 (base=50@200,1 + post-base slot +10@250,2) -> 90! */
    assert(aaZSetMergeObject(t1, t2) == 1);
    assert(aaZSetScoreFormat(t1, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "90") == 0);
    assert(aaZSetMergeObject(t2, t1) == 1);
    assert(aaZSetScoreFormat(t2, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "90") == 0);
    crdtBufFree(&d1); crdtBufFree(&d2); crdtBufFree(&d3);
    aaZSetFree(t1); aaZSetFree(t2);

    /* Same-writer monotone-slot convergence: concurrent ZADD@200=50 vs D1 +10@100,+3@250 -> 63. */
    aaZSet *w1 = aaZSetCreate();
    aaZSet *w2 = aaZSetCreate();
    assert(aaZSetLocalIncrBy(w1, "m", 1, 10 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(aaZSetLocalIncrBy(w1, "m", 1, 3 * scale, 250, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d2, &err) == 1);
    assert(aaZSetLocalAdd(w2, mm, ml, s50, 1, 200, 2, &d3, &err) == 1);
    assert(aaZSetMergeDelta(w1, (const char *)d3.data, d3.len, 200, 2, 2, 0x22) == 1);
    assert(aaZSetMergeDelta(w2, (const char *)d1.data, d1.len, 100, 1, 1, 0x11) == 0); /* 100 <= base 200 */
    assert(aaZSetMergeDelta(w2, (const char *)d2.data, d2.len, 250, 1, 1, 0x11) == 1);
    assert(aaZSetScoreFormat(w1, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "63") == 0);
    assert(aaZSetScoreFormat(w2, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "63") == 0);
    crdtBufFree(&d1); crdtBufFree(&d2); crdtBufFree(&d3);
    aaZSetFree(w1); aaZSetFree(w2);

    /* 4. ZREM + recreate + delayed old-lifetime ZINCRBY stays 10 (never 15),
     *    and ZINCRBY@250 overtaking ZREM@200 carries member_reset=200. */
    aaZSet *l1 = aaZSetCreate();
    aaZSet *l2 = aaZSetCreate();
    aaZSet *l3 = aaZSetCreate();
    assert(aaZSetLocalIncrBy(l1, "m", 1, 5 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(aaZSetLocalRem(l2, mm, ml, 1, 200, 2, &d2, &err) == 0);
    assert(aaZSetMergeDelta(l3, (const char *)d1.data, d1.len, 100, 1, 1, 0x11) == 1);
    assert(aaZSetLocalRem(l3, mm, ml, 1, 200, 2, &d2, &err) == 1);
    assert(aaZSetLocalAdd(l3, mm, ml, s10, 1, 300, 1, &d3, &err) == 1);
    assert(aaZSetMergeDelta(l3, (const char *)d1.data, d1.len, 100, 1, 1, 0x11) == 0);
    assert(aaZSetScoreFormat(l3, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "10") == 0);
    /* ZINCRBY@250 overtaking ZREM@200 onto fresh peer l2 */
    assert(aaZSetLocalIncrBy(l3, "m2", 2, 1 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d4, &err) == 1);
    const char *mm2[] = {"m2"};
    size_t ml2[] = {2};
    assert(aaZSetLocalRem(l3, mm2, ml2, 1, 200, 2, &d5, &err) == 1);
    crdtBuf d6;
    assert(aaZSetLocalIncrBy(l3, "m2", 2, 5 * scale, 250, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d6, &err) == 1);
    assert(aaZSetMergeDelta(l2, (const char *)d4.data, d4.len, 100, 1, 1, 0x11) == 1);
    assert(aaZSetMergeDelta(l2, (const char *)d6.data, d6.len, 250, 1, 1, 0x11) == 1); /* overtakes ZREM@200 */
    assert(aaZSetMergeDelta(l2, (const char *)d5.data, d5.len, 200, 2, 2, 0x22) == 0); /* late ZREM is no-op */
    assert(aaZSetScoreFormat(l2, "m2", 2, fbuf, sizeof(fbuf)) && strcmp(fbuf, "5") == 0);
    /* Local ZINCRBY behind reset floor fails closed (-1). */
    assert(aaZSetOnReset(l2, 500, 2) == 1);
    crdtBuf d_stale;
    assert(aaZSetLocalIncrBy(l2, "m2", 2, scale, 500, 2, 2, 0x22, fbuf, sizeof(fbuf), &flen, &d_stale, &err) == -1);
    assert(d_stale.len == 0);
    crdtBufFree(&d_stale);
    crdtBufFree(&d1); crdtBufFree(&d2); crdtBufFree(&d3);
    crdtBufFree(&d4); crdtBufFree(&d5); crdtBufFree(&d6);
    aaZSetFree(l1); aaZSetFree(l2); aaZSetFree(l3);

    /* 5. aaZSetMergeObject 5-case matrix + tombstone GC + aaZSetOnReset(-1) / ZREM(-1) rollback. */
    aaZSet *m1 = aaZSetCreate();
    aaZSet *m2 = aaZSetCreate();
    const char *mnames[] = {"live_live", "tomb_live", "live_tomb", "tomb_tomb"};
    size_t mlens[] = {9, 9, 9, 9};
    crdt_i128 ms1[] = {10 * scale, 1 * scale, 2 * scale, 3 * scale};
    assert(aaZSetLocalAdd(m1, mnames, mlens, ms1, 4, 100, 1, &d1, &err) == 4);
    crdtBufFree(&d1);
    assert(aaZSetLocalRem(m1, &mnames[1], &mlens[1], 1, 200, 1, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetLocalRem(m1, &mnames[3], &mlens[3], 1, 200, 1, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetLocalAdd(m2, mnames, mlens, ms1, 4, 100, 2, &d1, &err) == 4);
    crdtBufFree(&d1);
    assert(aaZSetLocalAdd(m2, &mnames[1], &mlens[1], s50, 1, 300, 2, &d1, &err) == 1 || aaZSetScore(m2, "tomb_live", 9, &sc));
    crdtBufFree(&d1);
    assert(aaZSetLocalRem(m2, &mnames[2], &mlens[2], 1, 250, 2, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetLocalRem(m2, &mnames[3], &mlens[3], 1, 250, 2, &d1, &err) == 1);
    crdtBufFree(&d1);
    assert(aaZSetMergeObject(m1, m2) == 1);
    assert(aaZSetScoreFormat(m1, "tomb_live", 9, fbuf, sizeof(fbuf)) && strcmp(fbuf, "50") == 0);
    assert(!aaZSetScore(m1, "live_tomb", 9, &sc));
    assert(!aaZSetScore(m1, "tomb_tomb", 9, &sc));

    /* Purged-prefix rollback on ZREM & aaZSetOnReset when folded[] marker has archived_max_writer_hlc > floor. */
    aaZSet *rb = aaZSetCreate();
    assert(aaZSetLocalIncrBy(rb, "keep", 4, 5 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    crdtBufFree(&d1);
    const char *m_rb[] = {"bad_rb"};
    size_t l_rb[] = {6};
    assert(aaZSetLocalIncrBy(rb, "bad_rb", 6, 7 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    crdtBufFree(&d1);
    zsetTestGcCtx gc;
    memset(&gc, 0, sizeof(gc));
    gc.canonical = 1;
    gc.next_fold_hlc = 400;
    gc.retired[1] = 200;
    aaPNCounterGcOps gops = {
        .query_global_floor = zset_test_global_floor,
        .query_writer_retired = zset_test_writer_retired,
        .is_canonical_folder = zset_test_is_canonical,
        .alloc_fold_hlc = zset_test_alloc_fold_hlc,
        .emit_archive_delta = zset_test_emit_archive,
        .ctx = &gc,
    };
    assert(aaZSetGcWithArchive(rb, zset_test_query_dep, &gops) == 2);
    assert(gc.nframes == 2);
    for (size_t i = 0; i < gc.nframes; i++) {
        assert(aaZSetClassifyDelta((const char *)gc.frames[i], gc.frame_lens[i]) == 1);
    }
    /* Force purged_part != 0 with archived_max_writer_hlc = 100 > reset 50 -> ZREM & OnReset return -1 and preserve keep! */
    uint64_t h_bad = crdtHashBytes("bad_rb", 6);
    aaZSetEntry *rbe = NULL;
    for (size_t i = 0; i < rb->num_buckets; i++) {
        for (aaZSetEntry *cur = rb->buckets[i]; cur; cur = cur->next) {
            if (cur->hash == h_bad && cur->member_len == 6 && memcmp(cur->member, "bad_rb", 6) == 0) rbe = cur;
        }
    }
    assert(rbe && rbe->pn && rbe->pn->num_folded == 1);
    rbe->pn->archived_base += scale; /* nonzero purged_part while folded[] is non-empty */
    rbe->pn->archived_max_writer_hlc = 100;
    rbe->pn->archived_max_writer_deployment = 1;
    assert(aaZSetLocalRem(rb, m_rb, l_rb, 1, 50, 2, &d1, &err) == -1);
    assert(aaZSetScoreFormat(rb, "keep", 4, fbuf, sizeof(fbuf)) && strcmp(fbuf, "5") == 0);
    assert(aaZSetOnReset(rb, 50, 2) == -1);
    assert(aaZSetScoreFormat(rb, "keep", 4, fbuf, sizeof(fbuf)) && strcmp(fbuf, "5") == 0);
    assert(aaZSetScoreFormat(rb, "bad_rb", 6, fbuf, sizeof(fbuf)) && strcmp(fbuf, "8") == 0);
    crdtBufFree(&d1);
    zset_test_free_frames(&gc);
    aaZSetFree(rb);

    /* Tombstone GC strictly past query_deployment(dep). */
    aaPNCounterGcOps tomb_ops;
    memset(&tomb_ops, 0, sizeof(tomb_ops));
    tomb_ops.ctx = &gc;
    gc.dep_horizon[1] = 200;
    assert(aaZSetGcWithArchive(m1, zset_test_query_dep, &tomb_ops) == 0);
    gc.dep_horizon[2] = 250; /* == tomb_hlc -> must NOT reclaim */
    assert(aaZSetGcWithArchive(m1, zset_test_query_dep, &tomb_ops) == 0);
    gc.dep_horizon[2] = 251; /* > tomb_hlc -> reclaims live_tomb & tomb_tomb */
    assert(aaZSetGcWithArchive(m1, zset_test_query_dep, &tomb_ops) == 2);
    aaZSetFree(m1);
    aaZSetFree(m2);

    /* 6. aaZSetClassifyDelta, ZSET_V2_OP_PN_ARCHIVE (4), MAINT-07 forward-reset, batch smuggling,
     *    inner[1] flag mismatch, is_float=0, Draft A v1 rejection. */
    crdtBuf af_f, af_i, wrap, bad;
    assert(pnCounterEncodeArchiveDelta(0, 0, 2, 1, 0x22, (crdt_u128)(7 * scale), 0, 150, 200, 1, &af_f));
    assert(pnCounterEncodeArchiveDelta(0, 0, 2, 1, 0x22, 7, 0, 150, 200, 0, &af_i));
    zset_test_encode_pn_archive_op(&wrap, "m", 1, af_f.data, af_f.len);
    assert(aaZSetClassifyDelta((const char *)wrap.data, wrap.len) == 1);

    /* Missing key / tombstoned member: OP_PN_ARCHIVE returns 0 without resurrecting. */
    aaZSet *mt = aaZSetCreate();
    assert(aaZSetMergeDelta(mt, (const char *)wrap.data, wrap.len, 200, 2, 1, 0x22) == 0);
    assert(aaZSetCard(mt) == 0);
    assert(aaZSetLocalIncrBy(mt, "dead", 4, 2 * scale, 10, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    crdtBufFree(&d1);
    const char *m_dead[] = {"dead"};
    size_t l_dead[] = {4};
    assert(aaZSetLocalRem(mt, m_dead, l_dead, 1, 20, 1, &d1, &err) == 1);
    crdtBufFree(&d1);
    crdtBuf wrap_dead;
    zset_test_encode_pn_archive_op(&wrap_dead, "dead", 4, af_f.data, af_f.len);
    assert(aaZSetMergeDelta(mt, (const char *)wrap_dead.data, wrap_dead.len, 200, 2, 1, 0x22) == 0);
    assert(aaZSetCard(mt) == 0 && !aaZSetScore(mt, "dead", 4, &sc));
    crdtBufFree(&wrap_dead);
    /* Live member receives archive cleanly. */
    assert(aaZSetLocalIncrBy(mt, "m", 1, 3 * scale, 100, 1, 1, 0x11, fbuf, sizeof(fbuf), &flen, &d1, &err) == 1);
    assert(aaZSetMergeDelta(mt, (const char *)wrap.data, wrap.len, 200, 2, 1, 0x22) == 1);
    assert(aaZSetScoreFormat(mt, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "10") == 0);
    /* MAINT-07: forward reset in OP_PN_ARCHIVE rejects (-1) without mutation. */
    crdtBuf af_fwd, wrap_fwd;
    assert(pnCounterEncodeArchiveDelta(500, 2, 3, 1, 0x33, (crdt_u128)(9 * scale), 0, 501, 600, 1, &af_fwd));
    zset_test_encode_pn_archive_op(&wrap_fwd, "m", 1, af_fwd.data, af_fwd.len);
    assert(aaZSetClassifyDelta((const char *)wrap_fwd.data, wrap_fwd.len) == 1);
    assert(aaZSetMergeDelta(mt, (const char *)wrap_fwd.data, wrap_fwd.len, 600, 3, 1, 0x33) == -1);
    assert(aaZSetScoreFormat(mt, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "10") == 0);
    crdtBufFree(&af_fwd); crdtBufFree(&wrap_fwd);

    /* Reject is_float=0, truncated, trailing, op_count=2 smuggling, OP_ARCHIVE inside OP_PN_DELTA. */
    zset_test_encode_pn_archive_op(&bad, "m", 1, af_i.data, af_i.len);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    assert(aaZSetClassifyDelta((const char *)wrap.data, wrap.len - 1) == -1);
    crdtBufInit(&bad);
    crdtBufPutBytes(&bad, wrap.data, wrap.len);
    crdtBufPutU8(&bad, 0);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    /* op_count=2 smuggling [SET, OP_PN_ARCHIVE] */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_DELTA_VERSION);
    crdtBufPutULEB128(&bad, 2);
    crdtBufPutU8(&bad, ZSET_V2_OP_SET);
    crdtBufPutU64(&bad, 10); crdtBufPutU16(&bad, 1); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0);
    crdtBufPutLenBytes(&bad, "x", 1); zset_test_put_u128(&bad, (crdt_u128)scale);
    crdtBufPutU8(&bad, ZSET_V2_OP_PN_ARCHIVE);
    crdtBufPutLenBytes(&bad, "m", 1); crdtBufPutLenBytes(&bad, af_f.data, af_f.len);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    /* OP_ARCHIVE smuggled inside OP_PN_DELTA (3) */
    zset_test_encode_pn_delta_op(&bad, 200, 2, 0, 0, "m", 1, af_f.data, af_f.len);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    /* inner[1] flag mismatches (0x00 w/ drh=200, 0x01 w/ drh=0, 0xFE) & int opcode & Draft A v1. */
    uint8_t inner_bad[44];
    memset(inner_bad, 0, sizeof(inner_bad));
    inner_bad[0] = 8; inner_bad[1] = 0x00;
    uint64_t drh200 = 200; uint16_t drd1 = 1;
    memcpy(inner_bad + 18, &drh200, 8); memcpy(inner_bad + 26, &drd1, 2);
    zset_test_encode_pn_delta_op(&bad, 300, 1, 200, 1, "m", 1, inner_bad, 44);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    memset(inner_bad, 0, sizeof(inner_bad));
    inner_bad[0] = 8; inner_bad[1] = 0x01;
    zset_test_encode_pn_delta_op(&bad, 300, 1, 0, 0, "m", 1, inner_bad, 44);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    inner_bad[1] = 0xFE;
    zset_test_encode_pn_delta_op(&bad, 300, 1, 0, 0, "m", 1, inner_bad, 44);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    /* Draft A v1 raw delta rejected fail-closed. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 1); crdtBufPutULEB128(&bad, 1); crdtBufPutU8(&bad, 1);
    crdtBufPutU64(&bad, 100); crdtBufPutU16(&bad, 1);
    crdtBufPutLenBytes(&bad, "m", 1); crdtBufPutU64(&bad, 0x3ff0000000000000ULL);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    assert(aaZSetMergeDelta(mt, (const char *)bad.data, bad.len, 100, 1, 1, 0x11) == -1);
    crdtBufFree(&bad);
    /* Unpaired (member_reset_hlc == 0) != (member_reset_dep == 0) rejected. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_DELTA_VERSION); crdtBufPutULEB128(&bad, 1); crdtBufPutU8(&bad, ZSET_V2_OP_SET);
    crdtBufPutU64(&bad, 100); crdtBufPutU16(&bad, 1); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 5);
    crdtBufPutLenBytes(&bad, "m", 1); zset_test_put_u128(&bad, (crdt_u128)scale);
    assert(aaZSetClassifyDelta((const char *)bad.data, bad.len) == -1);
    crdtBufFree(&bad);
    crdtBufFree(&af_f); crdtBufFree(&af_i); crdtBufFree(&wrap); crdtBufFree(&d1);

    /* 7. State codec round-trip + reject Draft A v1, inner PN v1/v2, unequal reset, zeroed shell, is_float=0, dup. */
    crdtBuf st;
    assert(aaZSetEncodeState(mt, &st));
    aaZSet *dec = aaZSetDecodeState((const char *)st.data, st.len);
    assert(dec && aaZSetScoreFormat(dec, "m", 1, fbuf, sizeof(fbuf)) && strcmp(fbuf, "10") == 0);
    assert(aaZSetDecodeState((const char *)st.data, st.len - 1) == NULL);
    aaZSetFree(dec);
    /* Draft A v1 state rejected. */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, 1); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutULEB128(&bad, 0);
    assert(aaZSetDecodeState((const char *)bad.data, bad.len) == NULL);
    crdtBufFree(&bad);
    /* Inner PN v2 rejected (must be strict v3). */
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_STATE_VERSION); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutULEB128(&bad, 1);
    crdtBufPutU8(&bad, 0); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutLenBytes(&bad, "m", 1);
    uint8_t fake_v2[2] = {2, 0};
    crdtBufPutLenBytes(&bad, fake_v2, sizeof(fake_v2));
    assert(aaZSetDecodeState((const char *)bad.data, bad.len) == NULL);
    crdtBufFree(&bad);
    /* Inner PN unequal reset / zeroed shell / is_float=0 rejected. */
    aaPNCounter *bad_pn = pnCounterCreate();
    bad_pn->is_float = 0; bad_pn->has_base = 1; bad_pn->base_hlc = 10; bad_pn->base_deployment = 1; bad_pn->base_val = 1;
    crdtBuf pnb;
    assert(pnCounterEncodeState(bad_pn, &pnb));
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_STATE_VERSION); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutULEB128(&bad, 1);
    crdtBufPutU8(&bad, 0); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutLenBytes(&bad, "m", 1);
    crdtBufPutLenBytes(&bad, pnb.data, pnb.len);
    assert(aaZSetDecodeState((const char *)bad.data, bad.len) == NULL);
    crdtBufFree(&bad); crdtBufFree(&pnb);
    bad_pn->is_float = 1; bad_pn->reset_hlc = 50; bad_pn->reset_deployment = 1; bad_pn->base_hlc = 60;
    assert(pnCounterEncodeState(bad_pn, &pnb));
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_STATE_VERSION); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutULEB128(&bad, 1);
    crdtBufPutU8(&bad, 0); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutLenBytes(&bad, "m", 1);
    crdtBufPutLenBytes(&bad, pnb.data, pnb.len);
    assert(aaZSetDecodeState((const char *)bad.data, bad.len) == NULL);
    crdtBufFree(&bad); crdtBufFree(&pnb);
    bad_pn->reset_hlc = 0; bad_pn->reset_deployment = 0; bad_pn->has_base = 0;
    assert(pnCounterEncodeState(bad_pn, &pnb));
    crdtBufInit(&bad);
    crdtBufPutU8(&bad, ZSET_STATE_VERSION); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutULEB128(&bad, 1);
    crdtBufPutU8(&bad, 0); crdtBufPutU64(&bad, 0); crdtBufPutU16(&bad, 0); crdtBufPutLenBytes(&bad, "m", 1);
    crdtBufPutLenBytes(&bad, pnb.data, pnb.len);
    assert(aaZSetDecodeState((const char *)bad.data, bad.len) == NULL);
    crdtBufFree(&bad); crdtBufFree(&pnb);
    pnCounterFree(bad_pn);
    crdtBufFree(&st);

    /* Deep clone + mem usage + NULL safety. */
    aaZSet *cl = aaZSetClone(mt);
    assert(cl && aaZSetMemUsage(cl) > 0);
    assert(aaZSetLocalAdd(NULL, mm, ml, s10, 1, 10, 1, &d1, &err) == -1);
    assert(aaZSetLocalRem(NULL, mm, ml, 1, 10, 1, &d1, &err) == -1);
    assert(aaZSetLocalIncrBy(NULL, "m", 1, scale, 10, 1, 1, 1, fbuf, sizeof(fbuf), &flen, &d1, &err) == -1);
    aaZSetFree(cl);
    aaZSetFree(mt);
    aaZSetFree(a);
    aaZSetFree(b);
    printf("[PASS] test_zset_incr_v2_crdt\n");
}

int main(void) {
    test_pncounter_reset_and_float();
    test_orset_intset_and_add_wins();
    test_hash_listpack_ttl_and_clash();
    test_v2_codecs_overflow_lineage_and_tiebreaks();
    test_remediation_regressions();
    test_archived_base_compaction_and_tiebreak();
    test_crdt_edge_regressions();
    test_epoch_bump_self_owned_archive_and_deployment_mask();
    test_pn_classify_delta_and_no_forward_reset();
    test_hash_classify_delta();
    test_zset_incr_v2_crdt();
    printf("ALL CRDT UNIT TESTS PASSED\n");
    return 0;
}
