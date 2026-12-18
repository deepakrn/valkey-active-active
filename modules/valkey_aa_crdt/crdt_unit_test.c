#include "crdt_common.h"
#include "crdt_pncounter.h"
#include "crdt_orset.h"
#include "crdt_hash.h"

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

static uint64_t testVecGcQuery(const void *ctx, uint16_t origin_id) {
    const testVecGcState *st = (const testVecGcState *)ctx;
    if (!st || st->force_zero || origin_id == 0 || origin_id >= 8) return 0;
    uint64_t oh = st->horizon[origin_id];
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
    assert(st1.data[0] == 2); /* PN_STATE_VERSION == 2 */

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
    gs.horizon[3] = 210;
    gs.global_floor = 210;
    assert(orSetGcTombstones(s1, testVecGcQuery, &gs) >= 1);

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

    /* v2 state round-trip keeps full 128-bit slot and writer lineage */
    crdtBuf st;
    assert(pnCounterEncodeState(pn, &st));
    assert(st.data[0] == 2);
    aaPNCounter *pn_rt = pnCounterDecodeState((const char *)st.data, st.len);
    crdtBufFree(&st);
    assert(pn_rt != NULL && pn_rt->num_slots == 1);
    assert(pn_rt->slots[0].writer_epoch == 1 && pn_rt->slots[0].replid_tag == tag_a);
    assert(pn_rt->slots[0].p_val == pn->slots[0].p_val);
    pnCounterFree(pn_rt);

    /* Split-brain writer with same origin_id=1 but different (writer_epoch, replid_tag) gets its own slot */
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
    assert(pn->reset_origin == 1);
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "11") == 0);
    crdtBufFree(&rd_lo);

    crdtBufInit(&rd_hi);
    crdtBufPutU8(&rd_hi, 5);
    crdtBufPutU8(&rd_hi, 0x01U);
    crdtBufPutU64(&rd_hi, 1); crdtBufPutU64(&rd_hi, 0);
    crdtBufPutU64(&rd_hi, 200); crdtBufPutU16(&rd_hi, 2); /* equal HLC, higher origin: resets (200,2)! */
    crdtBufPutU64(&rd_hi, 1); crdtBufPutU64(&rd_hi, tag_b);
    assert(pnCounterMergeDelta(pn, (const char *)rd_hi.data, rd_hi.len, 190, 3, 1, tag_b) == 1);
    assert(pn->reset_origin == 2);
    pnCounterFormatValue(pn, buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    crdtBufFree(&rd_hi);
    pnCounterFree(pn);

    /* 4. OR-Set v2 state round-trip + del_origin reset tie-break + split-brain dots + v1 compat */
    aaORSet *os = orSetCreate();
    const char *m_str = "alpha";
    size_t m_len = 5;
    assert(orSetLocalAdd(os, &m_str, &m_len, 1, 100, 1, 3, tag_a, &d) == 1);
    crdtBufFree(&d);
    /* Split-brain dot: same (hlc=100, orig=1), different (epoch=4, tag_b) */
    assert(orSetLocalAdd(os, &m_str, &m_len, 1, 100, 1, 4, tag_b, &d) == 0);
    crdtBufFree(&d);
    assert(os->u.ht->buckets[crdtHashBytes(m_str, m_len) & (os->u.ht->num_buckets - 1)]->num_dots == 2);

    /* Rem records del_origin=5, del_epoch=9, del_replid_tag=tag_b */
    assert(orSetLocalRem(os, &m_str, &m_len, 1, 150, 5, 9, tag_b, &d) == 1);
    crdtBufFree(&d);
    assert(orSetHasPendingTombstones(os) == 1);

    /* Encode/decode v2 state preserves is_hash=1, dot/del epoch & tag, and del_origin=5 */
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
    crdtBufPutU16(&ord, 2); /* delta_reset_orig=2 > reset_origin=1 */
    crdtBufPutULEB128(&ord, 1);
    crdtBufPutLenBytes(&ord, "beta", 4);
    assert(orSetMergeDelta(or_tie, (const char *)ord.data, ord.len, 210, 3, 1, tag_b) == 1);
    crdtBufFree(&ord);
    assert(or_tie->reset_origin == 2);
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
    assert(hh->reset_origin == 2);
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

    /* Equal-(val_hlc, val_origin) HSET vs HF_PN preserves HF_PN */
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
    /* origin_id == 0 tombstone must never be GC'd (fail-closed) */
    os->u.ht->buckets[crdtHashBytes(k, kl) & (os->u.ht->num_buckets - 1)]->tombs[0].del_origin = 0;
    gs.horizon[3] = 300;
    gs.global_floor = 200;
    assert(orSetGcTombstones(os, testVecGcQuery, &gs) == 0);
    assert(orSetHasPendingTombstones(os) == 1);
    /* Restore origin=1: now C caught up past 150, tombstone safely purged */
    os->u.ht->buckets[crdtHashBytes(k, kl) & (os->u.ht->num_buckets - 1)]->tombs[0].del_origin = 1;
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
    tf->tomb_origin = 0;
    gs.horizon[3] = 200;
    gs.global_floor = 200;
    assert(aaHashGcTombstones(gh, testVecGcQuery, &gs) == 0);
    tf->tomb_origin = 1;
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
    rtf->ttl_origin = 2;
    size_t act_before = rh->u.dict->active_count;
    assert(aaHashLocalIncrByFloat(rh, rf, rfl, "nan", 3, 1002, 130, 1, 1, 0xaaULL,
                                  NULL, outv, sizeof(outv), &outl, &err) == 0);
    assert(rtf->kind == HF_TOMB && rtf->pn == NULL);
    assert(rtf->expire_at_ms == 9999 && rtf->ttl_hlc == 123 && rtf->ttl_origin == 2);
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

int main(void) {
    test_pncounter_reset_and_float();
    test_orset_intset_and_add_wins();
    test_hash_listpack_ttl_and_clash();
    test_v2_codecs_overflow_lineage_and_tiebreaks();
    test_remediation_regressions();
    printf("ALL CRDT UNIT TESTS PASSED\n");
    return 0;
}
