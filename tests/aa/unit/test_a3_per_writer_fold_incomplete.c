/* Standalone ASan/UBSan test for per-writer incomplete CRDT fold tracking (A3). */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crdt_common.h"
#include "crdt_pncounter.h"
#include "crdt_hash.h"

crdtAllocators g_crdt_alloc = {0};

typedef struct markRec {
    uint16_t dep;
    uint64_t ep;
    uint64_t tag;
} markRec;

typedef struct mockCtx {
    uint64_t retired_tag_mask; /* bit i for tag i (1..63) */
    uint64_t canonical_tag_mask;
    uint64_t global_floor;
    int fail_alloc_hlc;
    int legacy_calls;
    markRec marks[64];
    int mark_cnt;
    uint64_t next_hlc;
} mockCtx;

static uint64_t mock_floor(const void *ctx) {
    return ((const mockCtx *)ctx)->global_floor;
}

static uint64_t mock_retired(const void *ctx, uint16_t dep, uint64_t ep, uint64_t tag) {
    (void)dep; (void)ep;
    const mockCtx *m = ctx;
    if (tag > 0 && tag < 64 && (m->retired_tag_mask & (1ULL << tag))) return 100;
    if (tag >= 1000) return 100;
    return 0;
}

static int mock_can_writer(const void *ctx, uint16_t dep, uint64_t ep, uint64_t tag) {
    (void)dep; (void)ep;
    const mockCtx *m = ctx;
    if (m->canonical_tag_mask == UINT64_MAX) return 1;
    return (tag > 0 && tag < 64 && (m->canonical_tag_mask & (1ULL << tag))) ? 1 : 0;
}

static int mock_alloc_hlc(const void *ctx, uint64_t *out) {
    mockCtx *m = (mockCtx *)ctx;
    if (m->fail_alloc_hlc) return -1;
    *out = ++m->next_hlc;
    return 0;
}

static int mock_emit(const void *ctx, const char *d, size_t l, uint64_t h) {
    (void)ctx; (void)d; (void)l; (void)h;
    return 0;
}

static void mock_legacy_mark(const void *ctx) {
    ((mockCtx *)ctx)->legacy_calls++;
}

static void mock_writer_mark(const void *ctx, uint16_t dep, uint64_t ep, uint64_t tag) {
    mockCtx *m = (mockCtx *)ctx;
    if (m->mark_cnt < 64) {
        m->marks[m->mark_cnt++] = (markRec){dep, ep, tag};
    }
}

static int has_mark(const mockCtx *m, uint64_t tag) {
    for (int i = 0; i < m->mark_cnt; i++) {
        if (m->marks[i].tag == tag) return 1;
    }
    return 0;
}

static void test_pn_overflow_marks_only_affected_writer(void) {
    aaPNCounter *c = pnCounterCreate();
    crdtBuf d;
    assert(pnCounterApplyInt(c, 50, 10, 2, 1, 3, &d, NULL));
    crdtBufFree(&d);
    c->has_archived = 1;
    c->archived_base = (((crdt_i128)0x7FFFFFFFFFFFFFFFULL) << 64) | 0xFFFFFFFFFFFFFFFFULL;

    mockCtx m = {
        .retired_tag_mask = (1ULL << 2) | (1ULL << 3),
        .canonical_tag_mask = UINT64_MAX,
        .global_floor = 500,
        .next_hlc = 1000,
    };
    aaPNCounterGcOps ops = {
        .query_global_floor = mock_floor,
        .query_writer_retired = mock_retired,
        .is_canonical_for_writer = mock_can_writer,
        .alloc_fold_hlc = mock_alloc_hlc,
        .emit_archive_delta = mock_emit,
        .mark_fold_incomplete = mock_legacy_mark,
        .mark_writer_fold_incomplete = mock_writer_mark,
        .ctx = &m,
    };
    pnCounterGcArchive(c, &ops);
    assert(m.legacy_calls == 0);
    assert(has_mark(&m, 3) && !has_mark(&m, 2));
    pnCounterFree(c);
    printf("  PASS pn_overflow_marks_only_affected_writer\n");
}

static void test_pn_borrow_exhaustion_marks_remaining_and_legacy(void) {
    aaPNCounter *c = pnCounterCreate();
    crdtBuf d;
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 3, &d, NULL)); crdtBufFree(&d);
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 4, &d, NULL)); crdtBufFree(&d);
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 5, &d, NULL)); crdtBufFree(&d);

    mockCtx m = {
        .retired_tag_mask = (1ULL << 3) | (1ULL << 4), /* 5 is NOT retired */
        .canonical_tag_mask = UINT64_MAX,
        .global_floor = 500,
        .fail_alloc_hlc = 1,
        .next_hlc = 1000,
    };
    aaPNCounterGcOps ops = {
        .query_global_floor = mock_floor,
        .query_writer_retired = mock_retired,
        .is_canonical_for_writer = mock_can_writer,
        .alloc_fold_hlc = mock_alloc_hlc,
        .emit_archive_delta = mock_emit,
        .mark_fold_incomplete = mock_legacy_mark,
        .mark_writer_fold_incomplete = mock_writer_mark,
        .ctx = &m,
    };
    pnCounterGcArchive(c, &ops);
    assert(m.legacy_calls == 1);
    assert(has_mark(&m, 3) && has_mark(&m, 4) && !has_mark(&m, 5));
    pnCounterFree(c);
    printf("  PASS pn_borrow_exhaustion_marks_remaining_and_legacy\n");
}

static void test_pn_folded_cap_break_marks_remaining_retired_only(void) {
    aaPNCounter *c = pnCounterCreate();
    /* Pre-fill folded[] to AA_MAX_PN_FOLDED so pnReserveFolded() fails and breaks immediately. */
    c->cap_folded = 4096;
    c->num_folded = 4096;
    c->folded = calloc(4096, sizeof(aaPNFoldedKey));
    for (uint16_t i = 0; i < 4096; i++) {
        c->folded[i].deployment_id = 9;
        c->folded[i].writer_epoch = 1;
        c->folded[i].replid_tag = (uint64_t)i + 10000;
        c->folded[i].folded_at_hlc = 999999; /* keep all markers pinned */
    }
    crdtBuf d;
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 10, &d, NULL)); crdtBufFree(&d);
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 11, &d, NULL)); crdtBufFree(&d);
    assert(pnCounterApplyInt(c, 1, 10, 2, 1, 12, &d, NULL)); crdtBufFree(&d);

    mockCtx m = {
        .retired_tag_mask = (1ULL << 10) | (1ULL << 11),
        .canonical_tag_mask = (1ULL << 10) | (1ULL << 11),
        .global_floor = 500,
        .next_hlc = 1000,
    };
    aaPNCounterGcOps ops = {
        .query_global_floor = mock_floor,
        .query_writer_retired = mock_retired,
        .is_canonical_for_writer = mock_can_writer,
        .alloc_fold_hlc = mock_alloc_hlc,
        .emit_archive_delta = mock_emit,
        .mark_fold_incomplete = mock_legacy_mark,
        .mark_writer_fold_incomplete = mock_writer_mark,
        .ctx = &m,
    };
    pnCounterGcArchive(c, &ops);
    assert(m.legacy_calls == 0);
    assert(has_mark(&m, 10) && has_mark(&m, 11) && !has_mark(&m, 12));
    pnCounterFree(c);
    printf("  PASS pn_folded_cap_break_marks_remaining_retired_only\n");
}

static void test_hash_embedded_pn_forwards_writer_mark(void) {
    aaHash *h = aaHashCreate();
    crdtBuf d;
    char out_buf[128];
    size_t out_len = 0;
    const char *err = NULL;
    assert(aaHashLocalIncrBy(h, "f", 1, 10, 1000, 10, 2, 1, 3, &d, out_buf, sizeof(out_buf), &out_len, &err));
    crdtBufFree(&d);
    assert(aaHashLocalIncrBy(h, "f", 1, 10, 1000, 10, 2, 1, 4, &d, out_buf, sizeof(out_buf), &out_len, &err));
    crdtBufFree(&d);
    /* Force folded[] full on embedded PN counter. */
    assert(h->is_dict && h->u.dict);
    aaHashField *f = NULL;
    for (size_t i = 0; i < h->u.dict->num_buckets && !f; i++) {
        for (aaHashField *cur = h->u.dict->buckets[i]; cur; cur = cur->next) {
            if (cur->kind == HF_PN) { f = cur; break; }
        }
    }
    assert(f && f->pn);
    f->pn->cap_folded = 4096;
    f->pn->num_folded = 4096;
    f->pn->folded = calloc(4096, sizeof(aaPNFoldedKey));
    for (uint16_t i = 0; i < 4096; i++) {
        f->pn->folded[i].deployment_id = 9;
        f->pn->folded[i].writer_epoch = 1;
        f->pn->folded[i].replid_tag = (uint64_t)i + 10000;
        f->pn->folded[i].folded_at_hlc = 999999;
    }

    mockCtx m = {
        .retired_tag_mask = (1ULL << 3) | (1ULL << 4),
        .canonical_tag_mask = (1ULL << 3) | (1ULL << 4),
        .global_floor = 500,
        .next_hlc = 1000,
    };
    aaPNCounterGcOps ops = {
        .query_global_floor = mock_floor,
        .query_writer_retired = mock_retired,
        .is_canonical_for_writer = mock_can_writer,
        .alloc_fold_hlc = mock_alloc_hlc,
        .emit_archive_delta = mock_emit,
        .mark_fold_incomplete = mock_legacy_mark,
        .mark_writer_fold_incomplete = mock_writer_mark,
        .ctx = &m,
    };
    aaHashGcWithArchive(h, NULL, &ops);
    assert(m.legacy_calls == 0);
    assert(has_mark(&m, 3) && has_mark(&m, 4));
    aaHashFree(h);
    printf("  PASS hash_embedded_pn_forwards_writer_mark\n");
}

int main(void) {
    test_pn_overflow_marks_only_affected_writer();
    test_pn_borrow_exhaustion_marks_remaining_and_legacy();
    test_pn_folded_cap_break_marks_remaining_retired_only();
    test_hash_embedded_pn_forwards_writer_mark();
    printf("PASS test_a3_per_writer_fold_incomplete (4/4)\n");
    return 0;
}
