#include "crdt_common.h"
#include "crdt_pncounter.h"
#include "crdt_orset.h"
#include "crdt_hash.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

crdtAllocators g_crdt_alloc = {0};

static void test_pncounter_reset_and_float(void) {
    /* 1. DEL@200 vs INCR@250 causal reset convergence across two DCs */
    aaPNCounter *a = pnCounterCreate();
    aaPNCounter *b = pnCounterCreate();
    crdtBuf d1, d2;
    const char *err = NULL;

    /* Initial: A does INCRBY 10 @ hlc=50 */
    assert(pnCounterApplyInt(a, 10, 50, 1, &d1, &err));
    assert(d1.len == 18); /* Exact 18B OP_CRDT_DELTA */
    assert(pnCounterMergeDelta(b, (const char *)d1.data, d1.len, 50, 1) >= 0);
    crdtBufFree(&d1);

    /* Concurrent: A gets DEL@200 (simulated as key deleted -> later INCR@250 arrives on A with reset_hlc=200);
     * B runs INCRBY 5 @ 250 BEFORE receiving DEL@200. */
    assert(pnCounterApplyInt(b, 5, 250, 2, &d2, &err));
    assert(d2.len == 18);

    /* A applies B's delta with reset_hlc=200 from db->tombstones */
    pnCounterFree(a);
    a = pnCounterCreate();
    pnCounterOnReset(a, 200, 1);
    assert(pnCounterMergeDelta(a, (const char *)d2.data, d2.len, 250, 2) >= 0);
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
    assert(pnCounterApplyInt(p1, 5, 110, 1, &d_inc, &err));
    crdtBufFree(&d_inc);
    assert(pnCounterEncodeState(p1, &st1));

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
    assert(pnCounterApplyFloatStr(fa, "0.1", 3, 300, 1, &fd1, &err));
    assert(pnCounterApplyFloatStr(fb, "0.2", 3, 301, 2, &fd2, &err));
    assert(pnCounterApplyFloatStr(fa, "-0.05", 5, 302, 1, &fd3, &err));

    assert(pnCounterMergeDelta(fa, (const char *)fd2.data, fd2.len, 301, 2) >= 0);
    assert(pnCounterMergeDelta(fb, (const char *)fd1.data, fd1.len, 300, 1) >= 0);
    assert(pnCounterMergeDelta(fb, (const char *)fd3.data, fd3.len, 302, 1) >= 0);
    crdtBufFree(&fd1); crdtBufFree(&fd2); crdtBufFree(&fd3);

    pnCounterFormatValue(fa, ba, sizeof(ba));
    pnCounterFormatValue(fb, bb, sizeof(bb));
    assert(strcmp(ba, "0.25") == 0);
    assert(strcmp(bb, "0.25") == 0);

    /* Overflow check */
    assert(pnCounterApplyFloatStr(fa, "1e30", 4, 305, 1, NULL, &err) == 0);
    assert(err != NULL);
    assert(pnCounterApplyFloatStr(fa, "nan", 3, 306, 1, NULL, &err) == 0);

    /* 4. Same-base promotion ("10"@100 -> INCR@110) + concurrent SET ("99"@105 + INCR@102) */
    aaPNCounter *s1 = pnCounterCreate();
    assert(pnCounterInitFromString(s1, "10", 2, 100, 1, 0));
    assert(pnCounterApplyInt(s1, 5, 102, 1, &d1, &err));
    crdtBufFree(&d1);

    aaPNCounter *s2 = pnCounterCreate();
    assert(pnCounterInitFromString(s2, "99", 2, 105, 2, 0));
    assert(pnCounterApplyInt(s2, 3, 120, 2, &d2, &err));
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
    int added = orSetLocalAdd(big, mems, lens, 500, 1000, 1, &d);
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
    assert(orSetLocalAdd(s1, &x, &xl, 1, 100, 1, &d_init) == 1);
    assert(orSetMergeDelta(s2, (const char *)d_init.data, d_init.len, 100, 1) >= 0);
    crdtBufFree(&d_init);

    assert(orSetLocalRem(s1, &x, &xl, 1, 150, 1, &d_rem) == 1);
    assert(orSetLocalAdd(s2, &x, &xl, 1, 160, 2, &d_add) == 0);
    assert(d_add.len > 0);

    assert(orSetMergeDelta(s1, (const char *)d_add.data, d_add.len, 160, 2) >= 0);
    assert(orSetMergeDelta(s2, (const char *)d_rem.data, d_rem.len, 150, 1) >= 0);
    crdtBufFree(&d_rem);
    crdtBufFree(&d_add);

    assert(orSetIsMember(s1, x, xl) == 1);
    assert(orSetIsMember(s2, x, xl) == 1);

    /* 3. GC tombstones at H_stable^Q */
    const char *y = "42";
    size_t yl = 2;
    assert(orSetLocalAdd(s1, &y, &yl, 1, 200, 1, &d) == 1);
    crdtBufFree(&d);
    assert(orSetLocalRem(s1, &y, &yl, 1, 210, 1, &d) == 1);
    crdtBufFree(&d);
    assert(orSetGcTombstones(s1, 210) >= 1);

    /* 4. 500 individual sequential SADD calls check */
    aaORSet *seq = orSetCreate();
    for (int i = 0; i < 500; i++) {
        crdtBuf ds;
        assert(orSetLocalAdd(seq, &mems[i], &lens[i], 1, (uint64_t)(1000 + i), 1, &ds) == 1);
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
        orSetLocalAdd(pop1, &mp, &ml, 1, (uint64_t)(100 + i), 1, &dp);
        orSetMergeDelta(pop2, (const char *)dp.data, dp.len, (uint64_t)(100 + i), 1);
        crdtBufFree(&dp);
    }
    assert(pop1->is_hash == 1 && pop2->is_hash == 1);
    assert(orSetCard(pop1) == 513 && orSetCard(pop2) == 513);
    aaORMemberSlice *popped = NULL;
    size_t pn = 0;
    crdtBuf dpop;
    orSetLocalPop(pop1, 10, 900, 1, &popped, &pn, &dpop);
    assert(pn == 10);
    assert(orSetMergeDelta(pop2, (const char *)dpop.data, dpop.len, 900, 1) >= 0);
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
    assert(orSetLocalAdd(ms1, &m10, &m10l, 1, 500, 1, &dms1) == 1);
    assert(orSetLocalAdd(ms2, &m10, &m10l, 1, 510, 2, &dms2) == 1);
    assert(orSetMergeDelta(ms1, (const char *)dms2.data, dms2.len, 510, 2) >= 0);
    assert(orSetMergeDelta(ms2, (const char *)dms1.data, dms1.len, 500, 1) >= 0);
    crdtBufFree(&dms1);
    crdtBufFree(&dms2);
    assert(orSetLocalRem(ms1, &m10, &m10l, 1, 520, 1, &dms_rem) == 1);
    assert(orSetMergeDelta(ms2, (const char *)dms_rem.data, dms_rem.len, 520, 1) >= 0);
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
    assert(aaHashMergeDelta(h2, (const char *)d1.data, d1.len, 110, 1) >= 0);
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
    assert(aaHashLocalIncrBy(h1, "cnt", 3, 7, 200, 120, 1, &pd1, outv, sizeof(outv), &outl, &err));
    assert(strcmp(outv, "7") == 0);
    assert(aaHashMergeDelta(h2, (const char *)pd1.data, pd1.len, 120, 1) >= 0);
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
    assert(aaHashMergeDelta(h2, (const char *)td1.data, td1.len, 130, 1) >= 0);
    crdtBufFree(&td1);

    /* At now=350ms, h2 lazily expires f1 (tomb_hlc = 130); h1 runs HPERSIST at hlc=150 */
    assert(aaHashExists(h2, f1, 2, 350) == 0);
    aaHashLocalExpire(h1, &f1, &fl1, 1, -1, 0, 250, 150, 1, &exp_res, &td2);
    assert(exp_res == 1);
    assert(aaHashMergeDelta(h2, (const char *)td2.data, td2.len, 150, 1) >= 0);
    crdtBufFree(&td2);
    assert(aaHashExists(h2, f1, 2, 400) == 1);

    /* State roundtrip & 10 MB Hash 1-field HSET delta size */
    crdtBuf st;
    assert(aaHashEncodeState(h1, &st));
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
    assert(aaHashMergeDelta(kh2, (const char *)kd1.data, kd1.len, 200, 1) >= 0);
    crdtBufFree(&kd1);
    assert(aaHashFieldTTL(kh1, kf, kfl, 1000, 1) > 0);
    assert(aaHashFieldTTL(kh2, kf, kfl, 1000, 1) > 0);

    /* HSETEX KEEPTTL (expire_at_ms == -2) */
    assert(aaHashLocalSet(kh1, &kf, &kfl, &kv2, &kvl, 1, -2, 1100, 220, 1, &kd2, &cr) == 1);
    assert(aaHashMergeDelta(kh2, (const char *)kd2.data, kd2.len, 220, 1) >= 0);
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
    assert(aaHashMergeDelta(kh1, (const char *)kd3.data, kd3.len, 230, 2) >= 0);
    assert(aaHashMergeDelta(kh2, (const char *)kp1.data, kp1.len, 240, 1) >= 0);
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

int main(void) {
    test_pncounter_reset_and_float();
    test_orset_intset_and_add_wins();
    test_hash_listpack_ttl_and_clash();
    printf("ALL CRDT UNIT TESTS PASSED\n");
    return 0;
}
