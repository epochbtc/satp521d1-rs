/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_SCALAR_IMPL_H
#define SECP256K1_SCALAR_IMPL_H

#include "scalar.h"
#include "util.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
#include "scalar_low_impl.h"
#else

#if defined(SECP256K1_WIDEMUL_INT128)
#include "int128.h"
#include "int128_impl.h"
#include "modinv64_impl.h"
#elif defined(SECP256K1_WIDEMUL_INT64)
#include "modinv32_impl.h"
#else
#error "Please select wide multiplication implementation"
#endif

/* Portable 64x64->128 multiply-accumulate: returns low 64 bits of a*b + add1 + add2, sets *hi. */
SECP256K1_INLINE static uint64_t satp_umul128(uint64_t a, uint64_t b, uint64_t *hi) {
#if defined(SECP256K1_INT128_NATIVE)
    uint128_t p = (uint128_t)a * b;
    *hi = (uint64_t)(p >> 64);
    return (uint64_t)p;
#elif defined(SECP256K1_INT128_STRUCT)
    secp256k1_uint128 p;
    secp256k1_u128_mul(&p, a, b);
    *hi = secp256k1_u128_hi_u64(&p);
    return secp256k1_u128_to_u64(&p);
#else
    uint64_t a0 = a & 0xffffffffULL, a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffULL) + (p10 & 0xffffffffULL);
    *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (p00 & 0xffffffffULL) | (mid << 32);
#endif
}

#if defined(__has_feature)
#  if __has_feature(memory_sanitizer)
#    define SATP_MSAN_ENABLED 1
#  endif
#endif

/* Constant-time value barrier: prevents compilers (notably Clang at -O1 and
 * on 32-bit targets) from proving a mask is {0, ~0} and turning bitwise
 * selects into branches or secret-dependent pointers. Uses a zero-instruction
 * register barrier on 64-bit GCC/Clang (except under MSan, where inline asm
 * triggers shadow checks on secret inputs) and volatile elsewhere. */
static SECP256K1_INLINE uint64_t satp_ct_barrier_u64(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128) && (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER) && !defined(SATP_MSAN_ENABLED)
    __asm__ __volatile__("" : "+r"(x));
    return x;
#else
    volatile uint64_t vx = x;
    return vx;
#endif
}

/* Constant-time 64-bit carry/borrow/zero helpers: on 64-bit targets use native
 * comparisons (single adc/sbb/cmp); on 32-bit targets use purely bitwise ops so
 * GCC/Clang never emit conditional jumps on 64-bit secret comparisons. */
SECP256K1_INLINE static uint64_t satp_u64_add_carry(uint64_t a, uint64_t b, uint64_t s) {
#if defined(SECP256K1_WIDEMUL_INT128)
    (void)b;
    return (uint64_t)(s < a);
#else
    return ((a & b) | ((a | b) & ~s)) >> 63;
#endif
}

SECP256K1_INLINE static uint64_t satp_u64_sub_borrow(uint64_t a, uint64_t b, uint64_t d) {
#if defined(SECP256K1_WIDEMUL_INT128)
    (void)d;
    return (uint64_t)(a < b);
#else
    return ((~a & b) | ((~a | b) & d)) >> 63;
#endif
}

SECP256K1_INLINE static uint64_t satp_u64_nonzero_mask(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128)
    return 0ULL - (uint64_t)(x != 0);
#else
    uint32_t z = (uint32_t)(x | (x >> 32));
    uint32_t nz = (z | (0U - z)) >> 31;
    return 0ULL - (uint64_t)nz;
#endif
}

SECP256K1_INLINE static int satp_u64_is_zero(uint64_t x) {
#if defined(SECP256K1_WIDEMUL_INT128)
    return x == 0;
#else
    uint32_t z = (uint32_t)(x | (x >> 32));
    return (int)(((z | (0U - z)) >> 31) ^ 1U);
#endif
}

SECP256K1_INLINE static uint64_t satp_muladd_u64(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2, uint64_t *hi) {
#if defined(SECP256K1_INT128_NATIVE)
    uint128_t p = (uint128_t)a * b + add1 + add2;
    *hi = (uint64_t)(p >> 64);
    return (uint64_t)p;
#else
    uint64_t lo, h, s1, s2;
    lo = satp_umul128(a, b, &h);
    s1 = lo + add1;
    h += satp_u64_add_carry(lo, add1, s1);
    s2 = s1 + add2;
    h += satp_u64_add_carry(s1, add2, s2);
    *hi = h;
    return s2;
#endif
}

/* Generic scalars modulo n = 2^BITS - NC, as SATP_SC_WORDS 64-bit words.
 * This replaces upstream's scalar_4x64 / scalar_8x32 / scalar_low. NC is
 * below 2^260, so reduction folds the bits above
 * BITS with NC in a fixed number of rounds (secp256k1_scalar_reduce_wide). */

#define SATP_SC_BYTES SATP_FE_BYTES
#define SATP_SC_TOPBITS (SATP_SC_BITS - 64 * (SATP_SC_WORDS - 1))

static const uint64_t satp_sc_n[SATP_SC_WORDS] = SATP_SC_N;
static const uint64_t satp_sc_nc[SATP_SC_NC_WORDS] = SATP_SC_NC;

static const secp256k1_scalar secp256k1_scalar_one = {{1}};
static const secp256k1_scalar secp256k1_scalar_zero = {{0}};

/* r = a - b over SATP_SC_WORDS words. Returns 1 iff a >= b, 0 otherwise. */
static uint64_t satp_sc_sub(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    uint64_t bw = 0;
    int i;
    for (i = 0; i < SATP_SC_WORDS; i++) {
        uint64_t d = a[i] - b[i];
        uint64_t d2 = d - bw;
        bw = satp_u64_sub_borrow(a[i], b[i], d) | satp_u64_sub_borrow(d, bw, d2);
        r[i] = d2;
    }
    return 1 - bw;
}

/* Constant time: if a >= n, a -= n. Returns 1 if it subtracted. */
static int satp_sc_reduce_once(uint64_t *a) {
    uint64_t t[SATP_SC_WORDS], sub, mask;
    int i;
    sub = satp_sc_sub(t, a, satp_sc_n);
    mask = satp_ct_barrier_u64(0ULL - sub);
    for (i = 0; i < SATP_SC_WORDS; i++) a[i] = (t[i] & mask) | (a[i] & ~mask);
    return (int)sub;
}

SECP256K1_INLINE static void secp256k1_scalar_clear(secp256k1_scalar *r) {
    secp256k1_memclear_explicit(r, sizeof(secp256k1_scalar));
}

static void secp256k1_scalar_verify(const secp256k1_scalar *r) {
#ifdef VERIFY
    uint64_t t[SATP_SC_WORDS];
    VERIFY_CHECK(satp_sc_sub(t, r->d, satp_sc_n) == 0); /* r < n */
#endif
    (void)r;
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_limb32(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK((offset + count - 1) >> 6 == offset >> 6);
    return (a->d[offset >> 6] >> (offset & 0x3F)) & (0xFFFFFFFF >> (32 - count));
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_var(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset + count <= 64 * SATP_SC_WORDS);
    if ((offset + count - 1) >> 6 == offset >> 6) {
        return secp256k1_scalar_get_bits_limb32(a, offset, count);
    } else {
        VERIFY_CHECK((offset >> 6) + 1 < SATP_SC_WORDS);
        return ((a->d[offset >> 6] >> (offset & 0x3F)) | (a->d[(offset >> 6) + 1] << (64 - (offset & 0x3F)))) & (0xFFFFFFFF >> (32 - count));
    }
}

/* Reduce a 2*WORDS-word value below 2^(2*BITS) modulo n, in constant time.
 * Each round replaces hi*2^BITS + lo by lo + hi*NC. NC is below 2^(BITS/2 + 2)
 * (2^260 < 2^(521/2 + 2)), so:
 *   round 0: w < 2^(2*BITS), hi < 2^BITS,     v < 2^BITS + 2^(BITS + BITS/2 + 2);
 *   round 1: hi < 2^(BITS/2 + 3),             v < 2^(BITS + 1) + ...;
 *   round 2: hi <= 1 (at most 2 words),       v < 2^BITS + NC < 2n,
 * (tests.c covers the maximum product (n-1)^2), and one conditional
 * subtraction finishes. */
static void secp256k1_scalar_reduce_wide(secp256k1_scalar *r, const uint64_t *w) {
    uint64_t v[2 * SATP_SC_WORDS], hi[SATP_SC_WORDS + 1];
    int round, i, j, hilen;
    STATIC_ASSERT(64 * (SATP_SC_WORDS - 1) < SATP_SC_BITS && SATP_SC_BITS < 64 * SATP_SC_WORDS);
    STATIC_ASSERT(SATP_SC_BYTES == (SATP_SC_BITS + 7) / 8);
    STATIC_ASSERT(SATP_SC_NC_WORDS + 1 <= SATP_SC_WORDS);
#ifdef VERIFY
    /* w < 2^(2*BITS). */
    for (i = (2 * SATP_SC_BITS) >> 6; i < 2 * SATP_SC_WORDS; i++) {
        uint64_t above = w[i];
        if (i == ((2 * SATP_SC_BITS) >> 6) && ((2 * SATP_SC_BITS) & 63) != 0) above >>= (2 * SATP_SC_BITS) & 63;
        VERIFY_CHECK(above == 0);
    }
#endif
    for (i = 0; i < 2 * SATP_SC_WORDS; i++) v[i] = w[i];
    /* Round 0: hi has at most SATP_SC_WORDS words (w < 2^(2*BITS) => w >> BITS < 2^BITS).
     * Round 1: hi has at most SATP_SC_NC_WORDS + 1 words.
     * Round 2: hi has at most 2 words. */
    for (round = 0; round < 3; round++) {
        if (round == 0) hilen = SATP_SC_WORDS;
        else if (round == 1) hilen = SATP_SC_NC_WORDS + 1;
        else hilen = 2;
        if (hilen > SATP_SC_WORDS) hilen = SATP_SC_WORDS;
        /* hi = v >> BITS, v = v mod 2^BITS */
        for (i = 0; i < hilen; i++) {
            int s = SATP_SC_BITS + 64 * i, k = s >> 6, sh = s & 63;
            uint64_t x = 0;
            if (k < 2 * SATP_SC_WORDS) x = v[k] >> sh;
            if (sh != 0 && k + 1 < 2 * SATP_SC_WORDS) x |= v[k + 1] << (64 - sh);
            hi[i] = x;
        }
        for (i = SATP_SC_WORDS; i < 2 * SATP_SC_WORDS; i++) v[i] = 0;
        v[SATP_SC_WORDS - 1] &= (UINT64_MAX >> (64 - SATP_SC_TOPBITS));
        /* v += hi * NC */
        for (j = 0; j < SATP_SC_NC_WORDS; j++) {
            uint64_t cy = 0;
            uint64_t ncj = satp_sc_nc[j];
            for (i = 0; i < hilen && i + j < 2 * SATP_SC_WORDS; i++) {
                v[i + j] = satp_muladd_u64(hi[i], ncj, v[i + j], cy, &cy);
            }
            for (; i + j < 2 * SATP_SC_WORDS; i++) {
                uint64_t s = v[i + j] + cy;
                cy = satp_u64_add_carry(v[i + j], cy, s);
                v[i + j] = s;
            }
            VERIFY_CHECK(cy == 0);
        }
    }
    for (i = SATP_SC_WORDS; i < 2 * SATP_SC_WORDS; i++) VERIFY_CHECK(v[i] == 0);
    satp_sc_reduce_once(v);
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = v[i];
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_set_bytes(secp256k1_scalar *r, const unsigned char *bin, int *overflow) {
    int i, over;
#if 8 * SATP_SC_BYTES == SATP_SC_BITS + 1
    uint64_t w[SATP_SC_WORDS];
    STATIC_ASSERT(SATP_SC_BYTES == 8 * SATP_SC_WORDS);
    for (i = 0; i < SATP_SC_WORDS; i++) {
        const unsigned char *p = bin + 8 * (SATP_SC_WORDS - 1 - i);
        w[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
             | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
             | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
             | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
    }
    /* w < 2^(64*WORDS) = 2^(BITS+1) < 3*n, so at most two subtractions of n. */
    over = satp_sc_reduce_once(w);
    satp_sc_reduce_once(w);
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = w[i];
#else
    /* More than one spare bit (528 bits for 521-bit n): the value can be many
     * times n. Report overflow as value >= n, and reduce with reduce_wide (the
     * value is below 2^(8*BYTES) < 2^(2*BITS)). */
    uint64_t w[2 * SATP_SC_WORDS], t[SATP_SC_WORDS];
    STATIC_ASSERT(8 * SATP_SC_BYTES < 2 * SATP_SC_BITS && 8 * SATP_SC_BYTES <= 64 * SATP_SC_WORDS);
    for (i = 0; i < 2 * SATP_SC_WORDS; i++) w[i] = 0;
    for (i = 0; i < SATP_SC_BYTES; i++) {
        int bit = 8 * (SATP_SC_BYTES - 1 - i);
        w[bit >> 6] |= (uint64_t)bin[i] << (bit & 63);
    }
    over = (int)satp_sc_sub(t, w, satp_sc_n);
    secp256k1_scalar_reduce_wide(r, w);
    secp256k1_memclear_explicit(t, sizeof(t));
#endif
    secp256k1_memclear_explicit(w, sizeof(w));
    if (overflow) *overflow = over;
    SECP256K1_SCALAR_VERIFY(r);
}

static int secp256k1_scalar_set_bytes_seckey(secp256k1_scalar *r, const unsigned char *bin) {
    int overflow;
    secp256k1_scalar_set_bytes(r, bin, &overflow);
    SECP256K1_SCALAR_VERIFY(r);
    return (!overflow) & (!secp256k1_scalar_is_zero(r));
}

SECP256K1_INLINE static void secp256k1_scalar_set_int(secp256k1_scalar *r, unsigned int v) {
    int i;
    r->d[0] = v;
    for (i = 1; i < SATP_SC_WORDS; i++) r->d[i] = 0;
}

static void secp256k1_scalar_get_bytes(unsigned char *bin, const secp256k1_scalar *a) {
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < SATP_SC_BYTES; i++) {
        int bit = 8 * (SATP_SC_BYTES - 1 - i);
        bin[i] = (unsigned char)(a->d[bit >> 6] >> (bit & 63));
    }
}

static int secp256k1_scalar_add(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t cy = 0;
    uint64_t t[SATP_SC_WORDS];
    int i, over;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    /* a + b < 2n < 2^(64*WORDS), as BITS < 64*WORDS for both curves. */
    for (i = 0; i < SATP_SC_WORDS; i++) {
        uint64_t s1 = a->d[i] + b->d[i];
        uint64_t c1 = satp_u64_add_carry(a->d[i], b->d[i], s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | satp_u64_add_carry(s1, cy, s2);
        t[i] = s2;
    }
    VERIFY_CHECK(cy == 0);
    over = satp_sc_reduce_once(t);
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = t[i];
    SECP256K1_SCALAR_VERIFY(r);
    return over;
}

static void secp256k1_scalar_cadd_bit(secp256k1_scalar *r, unsigned int bit, int flag) {
    uint64_t cy = 0;
    uint64_t add_word;
    unsigned int target;
    int i;
    volatile int vflag = flag;
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(bit < 64 * SATP_SC_WORDS);
    VERIFY_CHECK(flag == 0 || flag == 1);
    target = bit >> 6;
    add_word = ((uint64_t)(vflag & 1)) << (bit & 63);
    for (i = 0; i < SATP_SC_WORDS; i++) {
        uint64_t a = ((unsigned int)i == target) ? add_word : 0;
        uint64_t s1 = r->d[i] + a;
        uint64_t c1 = satp_u64_add_carry(r->d[i], a, s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | satp_u64_add_carry(s1, cy, s2);
        r->d[i] = s2;
    }
    VERIFY_CHECK(cy == 0);
    SECP256K1_SCALAR_VERIFY(r);
}

static int secp256k1_scalar_shr_int(secp256k1_scalar *r, int n) {
    int ret;
    int i;
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(n > 0);
    VERIFY_CHECK(n < 16);
    ret = (int)(r->d[0] & ((1U << n) - 1));
    for (i = 0; i < SATP_SC_WORDS - 1; i++) {
        r->d[i] = (r->d[i] >> n) | (r->d[i + 1] << (64 - n));
    }
    r->d[SATP_SC_WORDS - 1] >>= n;
    SECP256K1_SCALAR_VERIFY(r);
    return ret;
}

static void satp_sc_mul_wide(uint64_t *w, const uint64_t *a, int an, const uint64_t *b, int bn) {
    int i, j;
    for (i = 0; i < an + bn; i++) w[i] = 0;
    for (i = 0; i < an; i++) {
        uint64_t ai = a[i];
        uint64_t cy = 0;
        for (j = 0; j < bn; j++) {
            w[i + j] = satp_muladd_u64(ai, b[j], w[i + j], cy, &cy);
        }
        w[i + bn] = cy;
    }
}

static void secp256k1_scalar_mul(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t w[2 * SATP_SC_WORDS];
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    satp_sc_mul_wide(w, a->d, SATP_SC_WORDS, b->d, SATP_SC_WORDS);
    secp256k1_scalar_reduce_wide(r, w);
}

static void secp256k1_scalar_negate(secp256k1_scalar *r, const secp256k1_scalar *a) {
    uint64_t t[SATP_SC_WORDS], nonzero = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < SATP_SC_WORDS; i++) nonzero |= a->d[i];
    nonzero = satp_ct_barrier_u64(satp_u64_nonzero_mask(nonzero));
    satp_sc_sub(t, satp_sc_n, a->d);
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = t[i] & nonzero;
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_half(secp256k1_scalar *r, const secp256k1_scalar *a) {
    uint64_t mask = 0ULL - (a->d[0] & 1);
    uint64_t cy = 0;
    uint64_t t[SATP_SC_WORDS];
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < SATP_SC_WORDS; i++) {
        uint64_t add = satp_sc_n[i] & mask;
        uint64_t s1 = a->d[i] + add;
        uint64_t c1 = satp_u64_add_carry(a->d[i], add, s1);
        uint64_t s2 = s1 + cy;
        cy = c1 | satp_u64_add_carry(s1, cy, s2);
        t[i] = s2;
    }
    for (i = 0; i < SATP_SC_WORDS - 1; i++) {
        r->d[i] = (t[i] >> 1) | (t[i + 1] << 63);
    }
    r->d[SATP_SC_WORDS - 1] = (t[SATP_SC_WORDS - 1] >> 1) | (cy << 63);
    secp256k1_memclear_explicit(t, sizeof(t));
    SECP256K1_SCALAR_VERIFY(r);
}

#if defined(SECP256K1_WIDEMUL_INT128)
static void satp_scalar_to_signed62(secp256k1_modinv64_signed62 *r, const secp256k1_scalar *a) {
    int i;
    STATIC_ASSERT(62 * SATP_MODINV64_LIMBS >= SATP_SC_BITS);
    for (i = 0; i < SATP_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < SATP_SC_WORDS) v = a->d[j] >> sh;
        if (sh > 2 && j + 1 < SATP_SC_WORDS) v |= a->d[j + 1] << (64 - sh);
        r->v[i] = (int64_t)(v & (UINT64_MAX >> 2));
    }
}

static void satp_scalar_from_signed62(secp256k1_scalar *r, const secp256k1_modinv64_signed62 *a) {
    int i;
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = 0;
    for (i = 0; i < SATP_MODINV64_LIMBS; i++) {
        int s = 62 * i, j = s >> 6, sh = s & 63;
        uint64_t v = (uint64_t)a->v[i];
        if (j < SATP_SC_WORDS) r->d[j] |= v << sh;
        if (sh > 2 && j + 1 < SATP_SC_WORDS) r->d[j + 1] |= v >> (64 - sh);
    }
}

static const secp256k1_modinv64_modinfo satp_const_modinfo_scalar = {
    {SATP_MODINV64_N},
    SATP_MODINV64_N_INV62
};

static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv64_signed62 s;
    SECP256K1_SCALAR_VERIFY(x);
    satp_scalar_to_signed62(&s, x);
    secp256k1_modinv64(&s, &satp_const_modinfo_scalar);
    satp_scalar_from_signed62(r, &s);
    secp256k1_memclear_explicit(&s, sizeof(s));
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv64_signed62 s;
    SECP256K1_SCALAR_VERIFY(x);
    satp_scalar_to_signed62(&s, x);
    secp256k1_modinv64_var(&s, &satp_const_modinfo_scalar);
    satp_scalar_from_signed62(r, &s);
    SECP256K1_SCALAR_VERIFY(r);
}
#elif defined(SECP256K1_WIDEMUL_INT64)
static void satp_scalar_to_signed30(secp256k1_modinv32_signed30 *r, const secp256k1_scalar *a) {
    int i;
    STATIC_ASSERT(30 * SATP_MODINV32_LIMBS >= SATP_SC_BITS);
    for (i = 0; i < SATP_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 6, sh = s & 63;
        uint64_t v = 0;
        if (j < SATP_SC_WORDS) v = a->d[j] >> sh;
        if (sh > 34 && j + 1 < SATP_SC_WORDS) v |= a->d[j + 1] << (64 - sh);
        r->v[i] = (int32_t)(v & (UINT32_MAX >> 2));
    }
}

static void satp_scalar_from_signed30(secp256k1_scalar *r, const secp256k1_modinv32_signed30 *a) {
    int i;
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = 0;
    for (i = 0; i < SATP_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 6, sh = s & 63;
        uint64_t v = (uint64_t)(uint32_t)a->v[i];
        if (j < SATP_SC_WORDS) r->d[j] |= v << sh;
        if (sh > 34 && j + 1 < SATP_SC_WORDS) r->d[j + 1] |= v >> (64 - sh);
    }
}

static const secp256k1_modinv32_modinfo satp_const_modinfo_scalar = {
    {SATP_MODINV32_N},
    SATP_MODINV32_N_INV30
};

static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv32_signed30 s;
    SECP256K1_SCALAR_VERIFY(x);
    satp_scalar_to_signed30(&s, x);
    secp256k1_modinv32(&s, &satp_const_modinfo_scalar);
    satp_scalar_from_signed30(r, &s);
    secp256k1_memclear_explicit(&s, sizeof(s));
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_modinv32_signed30 s;
    SECP256K1_SCALAR_VERIFY(x);
    satp_scalar_to_signed30(&s, x);
    secp256k1_modinv32_var(&s, &satp_const_modinfo_scalar);
    satp_scalar_from_signed30(r, &s);
    SECP256K1_SCALAR_VERIFY(r);
}
#endif

SECP256K1_INLINE static int secp256k1_scalar_is_zero(const secp256k1_scalar *a) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 0; i < SATP_SC_WORDS; i++) z |= a->d[i];
    return satp_u64_is_zero(z);
}

SECP256K1_INLINE static int secp256k1_scalar_is_one(const secp256k1_scalar *a) {
    uint64_t z = a->d[0] ^ 1;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = 1; i < SATP_SC_WORDS; i++) z |= a->d[i];
    return satp_u64_is_zero(z);
}

SECP256K1_INLINE static int secp256k1_scalar_is_even(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return !(a->d[0] & 1);
}

static int secp256k1_scalar_is_high(const secp256k1_scalar *a) {
    /* a > (n-1)/2  <=>  2a >= n (n is odd). 2a < 2^(64*WORDS). */
    uint64_t t[SATP_SC_WORDS], u[SATP_SC_WORDS];
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    for (i = SATP_SC_WORDS - 1; i > 0; i--) t[i] = (a->d[i] << 1) | (a->d[i - 1] >> 63);
    t[0] = a->d[0] << 1;
    return (int)satp_sc_sub(u, t, satp_sc_n);
}

static int secp256k1_scalar_cond_negate(secp256k1_scalar *r, int flag) {
    secp256k1_scalar neg;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_SCALAR_VERIFY(r);
    secp256k1_scalar_negate(&neg, r);
    secp256k1_scalar_cmov(r, &neg, flag);
    secp256k1_scalar_clear(&neg);
#if defined(SECP256K1_WIDEMUL_INT128)
    return 2 * (flag == 0) - 1;
#else
    {
        volatile int vflag = flag;
        uint32_t f = (uint32_t)vflag;
        uint32_t nz = (f | (0U - f)) >> 31;
        return 1 - 2 * (int)nz;
    }
#endif
}

SECP256K1_INLINE static int secp256k1_scalar_eq(const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint64_t z = 0;
    int i;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    for (i = 0; i < SATP_SC_WORDS; i++) z |= a->d[i] ^ b->d[i];
    return satp_u64_is_zero(z);
}

static void secp256k1_scalar_split_half(secp256k1_scalar *r1, secp256k1_scalar *r2, const secp256k1_scalar *k) {
    int i;
    SECP256K1_SCALAR_VERIFY(k);
    for (i = 0; i < SATP_SC_WORDS; i++) {
        int s = SATP_SC_SPLIT_G + 64 * i, j = s >> 6, sh = s & 63;
        uint64_t x = 0;
        if (j < SATP_SC_WORDS) x = k->d[j] >> sh;
        if (sh != 0 && j + 1 < SATP_SC_WORDS) x |= k->d[j + 1] << (64 - sh);
        r2->d[i] = x;
    }
    for (i = 0; i < SATP_SC_WORDS; i++) {
        int lo = 64 * i;
        if (lo + 64 <= SATP_SC_SPLIT_G) r1->d[i] = k->d[i];
        else if (lo < SATP_SC_SPLIT_G) r1->d[i] = k->d[i] & (UINT64_MAX >> (64 - (SATP_SC_SPLIT_G - lo)));
        else r1->d[i] = 0;
    }
    SECP256K1_SCALAR_VERIFY(r1);
    SECP256K1_SCALAR_VERIFY(r2);
}

SECP256K1_INLINE static void secp256k1_scalar_cmov(secp256k1_scalar *r, const secp256k1_scalar *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->d, sizeof(r->d));
    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    for (i = 0; i < SATP_SC_WORDS; i++) r->d[i] = (r->d[i] & mask0) | (a->d[i] & mask1);
    SECP256K1_SCALAR_VERIFY(r);
}


/* Half-GCD for 2D (Antipa et al.) Schnorr verification: given e != 0, find
 * u, v with 0 < v < 2^SPLIT_G, 0 <= u < 2^SPLIT_G and v*e == +-u (mod n).
 * Ported from libsecp521r1 (rbitcoin-org/libsecp521r1, MIT) p521/src/scalar_impl.h;
 * the result is checked algebraically before it is returned, and callers fall
 * back to the full-width verification when it returns 0. */

static int satp_hgcd_bitlen(const uint32_t *a, int n) {
    int i;
    for (i = n - 1; i >= 0; i--) {
        if (a[i] != 0) {
            uint32_t v = a[i];
            int b = 0;
            while (v != 0) {
                v >>= 1;
                b++;
            }
            return i * 32 + b;
        }
    }
    return 0;
}

static uint64_t satp_hgcd_rshift64(const uint32_t *a, int n, int shift) {
    int w = shift >> 5;
    int b = shift & 31;
    uint64_t lo = (w < n) ? (uint64_t)a[w] : 0;
    uint64_t mid = (w + 1 < n) ? (uint64_t)a[w + 1] : 0;
    uint64_t hi = (w + 2 < n) ? (uint64_t)a[w + 2] : 0;
    uint64_t res = (lo >> b) | (mid << (32 - b));
    if (b != 0) {
        res |= (hi << (64 - b));
    }
    return res;
}

static int satp_hgcd_cmp(const uint32_t *a, const uint32_t *b, int n) {
    int i;
    for (i = n - 1; i >= 0; i--) {
        if (a[i] != b[i]) return (a[i] > b[i]) ? 1 : -1;
    }
    return 0;
}

/* Compute out = a - (b << s), returns 1 if underflow (should never happen when called properly). */
static void satp_hgcd_sub_shl(uint32_t *a, const uint32_t *b, int n, int s) {
    int ws = s >> 5;
    int bs = s & 31;
    uint64_t borrow = 0;
    int i;
    for (i = ws; i < n; i++) {
        uint64_t bval = ((uint64_t)b[i - ws]) << bs;
        if (bs != 0 && i > ws) {
            bval |= ((uint64_t)b[i - ws - 1]) >> (32 - bs);
        }
        bval &= 0xffffffffULL;
        {
            uint64_t ai = a[i];
            uint64_t sub = ai - bval - borrow;
            a[i] = (uint32_t)sub;
            borrow = (sub >> 63) & 1ULL;
        }
    }
    VERIFY_CHECK(borrow == 0);
}

static void satp_hgcd_add_shl(uint32_t *a, const uint32_t *b, int n, int s) {
    int ws = s >> 5;
    int bs = s & 31;
    uint64_t carry = 0;
    int i;
    for (i = ws; i < n; i++) {
        uint64_t bval = ((uint64_t)b[i - ws]) << bs;
        if (bs != 0 && i > ws) {
            bval |= ((uint64_t)b[i - ws - 1]) >> (32 - bs);
        }
        bval &= 0xffffffffULL;
        {
            uint64_t sum = (uint64_t)a[i] + bval + carry;
            a[i] = (uint32_t)sum;
            carry = sum >> 32;
        }
    }
    VERIFY_CHECK(carry == 0);
}

/* Compare a against (b << s). Returns >= 0 iff a >= (b << s). */
static int satp_hgcd_cmp_shl(const uint32_t *a, const uint32_t *b, int n, int s) {
    int ws = s >> 5;
    int bs = s & 31;
    int i;
    for (i = n - 1; i >= 0; i--) {
        uint32_t bv = 0;
        if (i >= ws) {
            bv = (uint32_t)(((uint64_t)b[i - ws]) << bs);
            if (bs != 0 && i > ws) {
                bv |= (uint32_t)(((uint64_t)b[i - ws - 1]) >> (32 - bs));
            }
        }
        if (a[i] != bv) return (a[i] > bv) ? 1 : -1;
    }
    return 0;
}

/* Compute out = u*x - v*y (guaranteed >= 0; u, v < 2^30). */
static void satp_hgcd_lincomb_sub(uint32_t *out, const uint32_t *x, uint64_t u, const uint32_t *y, uint64_t v, int n) {
    int64_t carry = 0;
    int i;
    for (i = 0; i < n; i++) {
        /* |u*x[i] - v*y[i]| < 2^62; carry fits easily in int64_t. */
        int64_t prod = (int64_t)(u * (uint64_t)x[i]) - (int64_t)(v * (uint64_t)y[i]) + carry;
        out[i] = (uint32_t)((uint64_t)prod & 0xffffffffULL);
        carry = (prod - (int64_t)out[i]) / ((int64_t)1 << 32);
    }
    VERIFY_CHECK(carry == 0);
}

/* Compute out = u*x + v*y (u, v < 2^30). */
static void satp_hgcd_lincomb_add(uint32_t *out, const uint32_t *x, uint64_t u, const uint32_t *y, uint64_t v, int n) {
    uint64_t carry = 0;
    int i;
    for (i = 0; i < n; i++) {
        uint64_t prod = u * (uint64_t)x[i] + v * (uint64_t)y[i] + carry;
        out[i] = (uint32_t)(prod & 0xffffffffULL);
        carry = prod >> 32;
    }
    VERIFY_CHECK(carry == 0);
}

static void satp_hgcd_to_scalar(secp256k1_scalar *r, const uint32_t *a, int n) {
    int i;
    for (i = 0; i < 9; i++) r->d[i] = 0;
    for (i = 0; i < n && i < 17; i++) {
        r->d[i >> 1] |= ((uint64_t)a[i]) << ((i & 1) ? 32 : 0);
    }
}

static int secp256k1_scalar_half_gcd(secp256k1_scalar *u, int *u_neg, secp256k1_scalar *v, const secp256k1_scalar *e) {
    uint32_t a[17], b[17], na[17], nb[17];
    uint32_t ta[9], tb[9], nta[9], ntb[9];
    int sign_b = 0; /* invariant: b == (-1)^sign_b * tb * e (mod n) */
    int i, iter;
    secp256k1_scalar lhs, rhs;

    SECP256K1_SCALAR_VERIFY(e);
    if (secp256k1_scalar_is_zero(e)) {
        return 0;
    }

    for (i = 0; i < 8; i++) {
        a[2 * i] = (uint32_t)(satp_sc_n[i] & 0xffffffffULL);
        a[2 * i + 1] = (uint32_t)(satp_sc_n[i] >> 32);
        b[2 * i] = (uint32_t)(e->d[i] & 0xffffffffULL);
        b[2 * i + 1] = (uint32_t)(e->d[i] >> 32);
    }
    a[16] = (uint32_t)satp_sc_n[8];
    b[16] = (uint32_t)e->d[8];

    memset(ta, 0, sizeof(ta));
    memset(tb, 0, sizeof(tb));
    tb[0] = 1;

    /* Loop until bitlen(b) <= SATP_SC_SPLIT_G (i.e. b < 2^261). */
    for (iter = 0; iter < 600; iter++) {
        int ba, bb, shift, steps = 0, even = 0;
        uint64_t x, y, u00 = 1, u01 = 0, u10 = 0, u11 = 1;

        bb = satp_hgcd_bitlen(b, 17);
        if (bb <= SATP_SC_SPLIT_G) {
            break;
        }
        ba = satp_hgcd_bitlen(a, 17);
        VERIFY_CHECK(ba >= bb);

        /* Choose shift >= 261 so ah, bh fit in <= 61 bits and every committed
         * Lehmer step operates on numbers >= 2^261. */
        shift = (ba > 322) ? (ba - 61) : SATP_SC_SPLIT_G;
        x = satp_hgcd_rshift64(a, 17, shift);
        y = satp_hgcd_rshift64(b, 17, shift);

        while (1) {
            uint64_t q_lo, q_hi, nu00, nu01, nx;
            if (even == 0) {
                if (y <= u10 || x < u01) break;
                q_lo = (x - u01) / (y + u11);
                q_hi = (x + u00) / (y - u10);
            } else {
                if (y <= u11 || x < u00) break;
                q_lo = (x - u00) / (y + u10);
                q_hi = (x + u01) / (y - u11);
            }
            if (q_lo == 0 || q_lo != q_hi || q_lo >= (1ULL << 30)) break;
            nu00 = u00 + q_lo * u10;
            nu01 = u01 + q_lo * u11;
            if (nu00 >= (1ULL << 30) || nu01 >= (1ULL << 30)) break;
            nx = x - q_lo * y;
            if (even == 0 && nx < nu01) break;
            if (even == 1 && nx < nu00) break;

            u00 = u10; u01 = u11;
            u10 = nu00; u11 = nu01;
            x = y; y = nx;
            even ^= 1;
            steps++;
            /* Stop immediately if new y could already be < 2^261 (guarantees a_prev >= 2^261). */
            if (even == 0 && y <= u10) break;
            if (even == 1 && y <= u11) break;
        }

        if (steps > 0) {
            if (even == 0) {
                satp_hgcd_lincomb_sub(na, a, u00, b, u01, 17);
                satp_hgcd_lincomb_sub(nb, b, u11, a, u10, 17);
            } else {
                satp_hgcd_lincomb_sub(na, b, u01, a, u00, 17);
                satp_hgcd_lincomb_sub(nb, a, u10, b, u11, 17);
            }
            satp_hgcd_lincomb_add(nta, ta, u00, tb, u01, 9);
            satp_hgcd_lincomb_add(ntb, ta, u10, tb, u11, 9);
            memcpy(a, na, sizeof(a));
            memcpy(b, nb, sizeof(b));
            memcpy(ta, nta, sizeof(ta));
            memcpy(tb, ntb, sizeof(tb));
            sign_b ^= even;
        } else {
            /* Single exact Euclid step via binary shift-subtract. */
            while (satp_hgcd_cmp(a, b, 17) >= 0) {
                int s = satp_hgcd_bitlen(a, 17) - bb;
                if (s > 0 && satp_hgcd_cmp_shl(a, b, 17, s) < 0) {
                    s--;
                }
                satp_hgcd_sub_shl(a, b, 17, s);
                satp_hgcd_add_shl(ta, tb, 9, s);
            }
            /* Swap (a, b) and (ta, tb), flip sign_b. */
            memcpy(na, a, sizeof(a));
            memcpy(a, b, sizeof(a));
            memcpy(b, na, sizeof(b));
            memcpy(nta, ta, sizeof(ta));
            memcpy(ta, tb, sizeof(ta));
            memcpy(tb, nta, sizeof(tb));
            sign_b ^= 1;
        }
    }

    /* Check strict half-width bounds: 0 < v < 2^261 and 0 <= u < 2^261.
     * Compute into local temporaries first so aliasing u/v with e cannot corrupt the post-check. */
    {
        secp256k1_scalar u_cand, v_cand;
        if (satp_hgcd_bitlen(b, 17) > SATP_SC_SPLIT_G || satp_hgcd_bitlen(tb, 9) > SATP_SC_SPLIT_G) {
            return 0;
        }
        satp_hgcd_to_scalar(&u_cand, b, 9);
        satp_hgcd_to_scalar(&v_cand, tb, 9);
        if (secp256k1_scalar_is_zero(&v_cand)) {
            return 0;
        }
        /* Exact runtime algebraic post-check: v * e == (sign_b ? -u : +u) (mod n). */
        secp256k1_scalar_mul(&lhs, &v_cand, e);
        rhs = u_cand;
        if (sign_b) {
            secp256k1_scalar_negate(&rhs, &rhs);
        }
        if (!secp256k1_scalar_eq(&lhs, &rhs)) {
            return 0;
        }
        *u = u_cand;
        *v = v_cand;
        *u_neg = sign_b;
    }
    return 1;
}

#endif /* !defined(EXHAUSTIVE_TEST_ORDER) */

#endif /* SECP256K1_SCALAR_IMPL_H */
