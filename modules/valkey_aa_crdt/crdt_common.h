#ifndef CRDT_COMMON_H
#define CRDT_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

#include "../../src/aa_contract.h"

/* CRDT type IDs matching aaKeyMeta.flags[7:0] and aaFrameHdr.flags[15:8] */
#define CRDT_TYPE_PNCOUNTER 1
#define CRDT_TYPE_ORSET     2
#define CRDT_TYPE_HASH      3

/* Pluggable allocator hooks so CRDT engines use ValkeyModule_Alloc in .so
 * and libc malloc in standalone ASan unit tests without multi-TU globals. */
typedef struct crdtAllocators {
    void *(*alloc)(size_t size);
    void *(*calloc_fn)(size_t nmemb, size_t size);
    void *(*realloc_fn)(void *ptr, size_t size);
    void (*free_fn)(void *ptr);
    size_t (*usable_size)(void *ptr);
} crdtAllocators;

extern crdtAllocators g_crdt_alloc;

static inline void *crdt_malloc(size_t sz) {
    return g_crdt_alloc.alloc ? g_crdt_alloc.alloc(sz) : malloc(sz);
}
static inline void *crdt_calloc(size_t n, size_t sz) {
    return g_crdt_alloc.calloc_fn ? g_crdt_alloc.calloc_fn(n, sz) : calloc(n, sz);
}
static inline void *crdt_realloc(void *p, size_t sz) {
    return g_crdt_alloc.realloc_fn ? g_crdt_alloc.realloc_fn(p, sz) : realloc(p, sz);
}
static inline void crdt_free(void *p) {
    if (!p) return;
    if (g_crdt_alloc.free_fn) g_crdt_alloc.free_fn(p);
    else free(p);
}
static inline size_t crdt_usable(void *p, size_t fallback) {
    if (!p) return 0;
    return g_crdt_alloc.usable_size ? g_crdt_alloc.usable_size(p) : fallback;
}

static inline void *crdt_memdup(const void *src, size_t len) {
    void *dst = crdt_malloc(len ? len : 1);
    if (len && dst) memcpy(dst, src, len);
    return dst;
}

static inline char *crdt_strdup_n(const char *src, size_t len) {
    char *dst = (char *)crdt_malloc(len + 1);
    if (len) memcpy(dst, src, len);
    dst[len] = '\0';
    return dst;
}

/* Growable binary buffer for delta/state wire encoding. */
typedef struct crdtBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
} crdtBuf;

static inline void crdtBufInit(crdtBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static inline void crdtBufFree(crdtBuf *b) {
    crdt_free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static inline int crdtBufReserve(crdtBuf *b, size_t extra) {
    if (b->len + extra <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap * 2 : 64;
    while (ncap < b->len + extra) ncap *= 2;
    uint8_t *nd = (uint8_t *)crdt_realloc(b->data, ncap);
    if (!nd) return 0;
    b->data = nd;
    b->cap = ncap;
    return 1;
}

static inline int crdtBufPutBytes(crdtBuf *b, const void *p, size_t n) {
    if (!crdtBufReserve(b, n)) return 0;
    if (n) memcpy(b->data + b->len, p, n);
    b->len += n;
    return 1;
}

static inline int crdtBufPutU8(crdtBuf *b, uint8_t v) {
    return crdtBufPutBytes(b, &v, 1);
}

static inline int crdtBufPutU16(crdtBuf *b, uint16_t v) {
    uint8_t tmp[2] = {(uint8_t)(v & 0xFFU), (uint8_t)((v >> 8) & 0xFFU)};
    return crdtBufPutBytes(b, tmp, 2);
}

static inline int crdtBufPutU32(crdtBuf *b, uint32_t v) {
    uint8_t tmp[4] = {
        (uint8_t)(v & 0xFFU),
        (uint8_t)((v >> 8) & 0xFFU),
        (uint8_t)((v >> 16) & 0xFFU),
        (uint8_t)((v >> 24) & 0xFFU),
    };
    return crdtBufPutBytes(b, tmp, 4);
}

static inline int crdtBufPutU64(crdtBuf *b, uint64_t v) {
    uint8_t tmp[8];
    for (int i = 0; i < 8; i++) tmp[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
    return crdtBufPutBytes(b, tmp, 8);
}

static inline int crdtBufPutI64(crdtBuf *b, int64_t v) {
    return crdtBufPutU64(b, (uint64_t)v);
}

static inline int crdtBufPutULEB128(crdtBuf *b, uint64_t v) {
    uint8_t tmp[10];
    size_t n = 0;
    do {
        uint8_t byte = (uint8_t)(v & 0x7FU);
        v >>= 7;
        if (v != 0) byte |= 0x80U;
        tmp[n++] = byte;
    } while (v != 0);
    return crdtBufPutBytes(b, tmp, n);
}

static inline int crdtBufPutSLEB128(crdtBuf *b, int64_t v) {
    /* ZigZag encode signed 64-bit integer cleanly without UB on signed shift */
    uint64_t sign_mask = (uint64_t)-(v < 0);
    uint64_t uv = ((uint64_t)v << 1) ^ sign_mask;
    return crdtBufPutULEB128(b, uv);
}

static inline int crdtBufPutLenBytes(crdtBuf *b, const void *p, size_t n) {
    if (!crdtBufPutULEB128(b, (uint64_t)n)) return 0;
    return crdtBufPutBytes(b, p, n);
}

/* Cursor reader for binary delta/state payloads */
typedef struct crdtReader {
    const uint8_t *p;
    const uint8_t *end;
} crdtReader;

static inline void crdtReaderInit(crdtReader *r, const void *buf, size_t len) {
    r->p = (const uint8_t *)buf;
    r->end = r->p + len;
}

static inline int crdtReadU8(crdtReader *r, uint8_t *out) {
    if (r->p + 1 > r->end) return 0;
    *out = *r->p++;
    return 1;
}

static inline int crdtReadU16(crdtReader *r, uint16_t *out) {
    if (r->p + 2 > r->end) return 0;
    *out = (uint16_t)r->p[0] | ((uint16_t)r->p[1] << 8);
    r->p += 2;
    return 1;
}

static inline int crdtReadU32(crdtReader *r, uint32_t *out) {
    if (r->p + 4 > r->end) return 0;
    *out = (uint32_t)r->p[0] | ((uint32_t)r->p[1] << 8) |
           ((uint32_t)r->p[2] << 16) | ((uint32_t)r->p[3] << 24);
    r->p += 4;
    return 1;
}

static inline int crdtReadU64(crdtReader *r, uint64_t *out) {
    if (r->p + 8 > r->end) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)r->p[i]) << (i * 8);
    r->p += 8;
    *out = v;
    return 1;
}

static inline int crdtReadI64(crdtReader *r, int64_t *out) {
    uint64_t u = 0;
    if (!crdtReadU64(r, &u)) return 0;
    *out = (int64_t)u;
    return 1;
}

static inline int crdtReadULEB128(crdtReader *r, uint64_t *out) {
    uint64_t v = 0;
    unsigned shift = 0;
    while (r->p < r->end && shift < 64) {
        uint8_t byte = *r->p++;
        v |= (uint64_t)(byte & 0x7FU) << shift;
        if ((byte & 0x80U) == 0) {
            *out = v;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

static inline int crdtReadSLEB128(crdtReader *r, int64_t *out) {
    uint64_t uv = 0;
    if (!crdtReadULEB128(r, &uv)) return 0;
    *out = (int64_t)((uv >> 1) ^ (~(uv & 1ULL) + 1ULL));
    return 1;
}

static inline int crdtReadLenBytes(crdtReader *r, const char **out_ptr, size_t *out_len) {
    uint64_t n = 0;
    if (!crdtReadULEB128(r, &n)) return 0;
    if (n > (uint64_t)(r->end - r->p)) return 0;
    *out_ptr = (const char *)r->p;
    *out_len = (size_t)n;
    r->p += n;
    return 1;
}

/* FNV-1a 64-bit hash for internal module hash tables */
static inline uint64_t crdtHashBytes(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

static inline int crdtMaxHlcUpdate(uint64_t *dst_hlc, uint16_t *dst_orig, uint64_t src_hlc, uint16_t src_orig) {
    if (aaHlcCompare(src_hlc, src_orig, *dst_hlc, *dst_orig) > 0) {
        *dst_hlc = src_hlc;
        *dst_orig = src_orig;
        return 1;
    }
    return 0;
}

static inline int64_t crdtHlcDelta(uint64_t hlc, uint64_t base_hlc) {
    uint64_t u = hlc - base_hlc;
    int64_t d;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline uint64_t crdtHlcApplyDelta(uint64_t base_hlc, int64_t delta) {
    uint64_t u;
    memcpy(&u, &delta, sizeof(u));
    return base_hlc + u;
}

#endif /* CRDT_COMMON_H */
