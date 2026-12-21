/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_IMPL_H
#define SECP256K1_FIELD_IMPL_H

#include "field.h"
#include "util.h"

#if defined(SECP256K1_WIDEMUL_INT128)
#include "field_nxr_impl.h"
#elif defined(SECP256K1_WIDEMUL_INT64)
#include "field_nxr32_impl.h"
#else
#error "Please select wide multiplication implementation"
#endif

SECP256K1_INLINE static void secp256k1_fe_clear(secp256k1_fe *a) {
    secp256k1_memclear_explicit(a, sizeof(secp256k1_fe));
}

SECP256K1_INLINE static int secp256k1_fe_equal(const secp256k1_fe *a, const secp256k1_fe *b) {
    secp256k1_fe na;
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(b);
    SECP256K1_FE_VERIFY_MAGNITUDE(a, 1);
    SECP256K1_FE_VERIFY_MAGNITUDE(b, 30);

    secp256k1_fe_negate(&na, a, 1);
    secp256k1_fe_add(&na, b);
    return secp256k1_fe_normalizes_to_zero(&na);
}

static int secp256k1_fe_sqrt(secp256k1_fe * SECP256K1_RESTRICT r, const secp256k1_fe * SECP256K1_RESTRICT a) {
    /** Given that p is congruent to 3 mod 4, we can compute the square root of
     *  a mod p as the (p+1)/4'th power of a.
     *
     *  If a is not a square, the result squares to -a instead, so we test at
     *  the end by squaring and comparing to the input.
     */
    secp256k1_fe t1;
    int ret;

    VERIFY_CHECK(r != a);
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY_MAGNITUDE(a, 8);

    /** (p+1)/4 = (2^ONES - 1) * 2^LOWBITS + LOW; see satp_fe_pow_schedule. */
    satp_fe_pow_schedule(r, a, SATP_FE_POW_SQRT_ONES, SATP_FE_POW_SQRT_LOWBITS, SATP_FE_POW_SQRT_LOW);

    /* Check that a square root was actually calculated */

    satp_fe_sqr_low(&t1, r);
    ret = secp256k1_fe_equal(&t1, a);

#ifdef VERIFY
    if (!ret) {
        secp256k1_fe_negate(&t1, &t1, 1);
        secp256k1_fe_normalize_var(&t1);
        VERIFY_CHECK(secp256k1_fe_equal(&t1, a));
    }
#endif
    return ret;
}

#ifndef VERIFY
static void secp256k1_fe_verify(const secp256k1_fe *a) { (void)a; }
static void secp256k1_fe_verify_magnitude(const secp256k1_fe *a, int m) { (void)a; (void)m; }
#else
static void secp256k1_fe_impl_verify(const secp256k1_fe *a);
static void secp256k1_fe_verify(const secp256k1_fe *a) {
    /* Magnitude between 0 and 32. */
    SECP256K1_FE_VERIFY_MAGNITUDE(a, 32);
    /* Normalized is 0 or 1. */
    VERIFY_CHECK((a->normalized == 0) || (a->normalized == 1));
    /* If normalized, magnitude must be 0 or 1. */
    if (a->normalized) SECP256K1_FE_VERIFY_MAGNITUDE(a, 1);
    /* Invoke implementation-specific checks. */
    secp256k1_fe_impl_verify(a);
}

static void secp256k1_fe_verify_magnitude(const secp256k1_fe *a, int m) {
    VERIFY_CHECK(m >= 0);
    VERIFY_CHECK(m <= 32);
    VERIFY_CHECK(a->magnitude <= m);
}

static void secp256k1_fe_impl_normalize(secp256k1_fe *r);
SECP256K1_INLINE static void secp256k1_fe_normalize(secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);

    secp256k1_fe_impl_normalize(r);
    r->magnitude = 1;
    r->normalized = 1;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_normalize_weak(secp256k1_fe *r);
SECP256K1_INLINE static void secp256k1_fe_normalize_weak(secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);

    secp256k1_fe_impl_normalize_weak(r);
    r->magnitude = 1;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_normalize_var(secp256k1_fe *r);
SECP256K1_INLINE static void secp256k1_fe_normalize_var(secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);

    secp256k1_fe_impl_normalize_var(r);
    r->magnitude = 1;
    r->normalized = 1;

    SECP256K1_FE_VERIFY(r);
}

static int secp256k1_fe_impl_normalizes_to_zero(const secp256k1_fe *r);
SECP256K1_INLINE static int secp256k1_fe_normalizes_to_zero(const secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);

    return secp256k1_fe_impl_normalizes_to_zero(r);
}

static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r);
SECP256K1_INLINE static int secp256k1_fe_normalizes_to_zero_var(const secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);

    return secp256k1_fe_impl_normalizes_to_zero_var(r);
}

static void secp256k1_fe_impl_set_int(secp256k1_fe *r, int a);
SECP256K1_INLINE static void secp256k1_fe_set_int_unchecked(secp256k1_fe *r, int a) {
    VERIFY_CHECK(0 <= a && a <= 0x7FFF);

    secp256k1_fe_impl_set_int(r, a);
    r->magnitude = (a != 0);
    r->normalized = 1;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_add_int(secp256k1_fe *r, int a);
SECP256K1_INLINE static void secp256k1_fe_add_int(secp256k1_fe *r, int a) {
    VERIFY_CHECK(0 <= a && a <= 0x7FFF);
    SECP256K1_FE_VERIFY(r);

    secp256k1_fe_impl_add_int(r, a);
    r->magnitude += 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static int secp256k1_fe_impl_is_zero(const secp256k1_fe *a);
SECP256K1_INLINE static int secp256k1_fe_is_zero(const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    return secp256k1_fe_impl_is_zero(a);
}

static int secp256k1_fe_impl_is_odd(const secp256k1_fe *a);
SECP256K1_INLINE static int secp256k1_fe_is_odd(const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    return secp256k1_fe_impl_is_odd(a);
}

static int secp256k1_fe_impl_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b);
SECP256K1_INLINE static int secp256k1_fe_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b) {
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(b);
    VERIFY_CHECK(a->normalized);
    VERIFY_CHECK(b->normalized);

    return secp256k1_fe_impl_cmp_var(a, b);
}

static void secp256k1_fe_impl_set_bytes_mod(secp256k1_fe *r, const unsigned char *a);
SECP256K1_INLINE static void secp256k1_fe_set_bytes_mod(secp256k1_fe *r, const unsigned char *a) {
    secp256k1_fe_impl_set_bytes_mod(r, a);
    r->magnitude = 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a);
SECP256K1_INLINE static int secp256k1_fe_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    if (secp256k1_fe_impl_set_bytes_limit(r, a)) {
        r->magnitude = 1;
        r->normalized = 1;
        SECP256K1_FE_VERIFY(r);
        return 1;
    } else {
        /* Mark the output field element as invalid. */
        r->magnitude = -1;
        return 0;
    }
}

static void secp256k1_fe_impl_get_bytes(unsigned char *r, const secp256k1_fe *a);
SECP256K1_INLINE static void secp256k1_fe_get_bytes(unsigned char *r, const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    secp256k1_fe_impl_get_bytes(r, a);
}

static void secp256k1_fe_impl_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m);
SECP256K1_INLINE static void secp256k1_fe_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m) {
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(m >= 0 && m <= 31);
    SECP256K1_FE_VERIFY_MAGNITUDE(a, m);

    secp256k1_fe_impl_negate_unchecked(r, a, m);
    r->magnitude = m + 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a);
SECP256K1_INLINE static void secp256k1_fe_mul_int_unchecked(secp256k1_fe *r, int a) {
    SECP256K1_FE_VERIFY(r);

    VERIFY_CHECK(a >= 0 && a <= 32);
    VERIFY_CHECK(a*r->magnitude <= 32);
    secp256k1_fe_impl_mul_int_unchecked(r, a);
    r->magnitude *= a;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_add(secp256k1_fe *r, const secp256k1_fe *a);
SECP256K1_INLINE static void secp256k1_fe_add(secp256k1_fe *r, const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(r);
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(r->magnitude + a->magnitude <= 32);

    secp256k1_fe_impl_add(r, a);
    r->magnitude += a->magnitude;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b);
SECP256K1_INLINE static void secp256k1_fe_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(b);
    SECP256K1_FE_VERIFY_MAGNITUDE(a, 8);
    SECP256K1_FE_VERIFY_MAGNITUDE(b, 8);
    VERIFY_CHECK(r != b);
    VERIFY_CHECK(a != b);

    secp256k1_fe_impl_mul(r, a, b);
    r->magnitude = 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_sqr(secp256k1_fe *r, const secp256k1_fe *a);
SECP256K1_INLINE static void secp256k1_fe_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY_MAGNITUDE(a, 8);

    secp256k1_fe_impl_sqr(r, a);
    r->magnitude = 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag);
SECP256K1_INLINE static void secp256k1_fe_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag) {
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(r);

    secp256k1_fe_impl_cmov(r, a, flag);
    if (a->magnitude > r->magnitude) r->magnitude = a->magnitude;
    if (!a->normalized) r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a);
SECP256K1_INLINE static void secp256k1_fe_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a) {
    SECP256K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    secp256k1_fe_impl_to_storage(r, a);
}

static void secp256k1_fe_impl_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a);
SECP256K1_INLINE static void secp256k1_fe_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    secp256k1_fe_impl_from_storage(r, a);
    r->magnitude = 1;
    r->normalized = 1;

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_inv(secp256k1_fe *r, const secp256k1_fe *x);
SECP256K1_INLINE static void secp256k1_fe_inv(secp256k1_fe *r, const secp256k1_fe *x) {
    int input_is_zero = secp256k1_fe_normalizes_to_zero(x);
    SECP256K1_FE_VERIFY(x);

    secp256k1_fe_impl_inv(r, x);
    r->magnitude = x->magnitude > 0;
    r->normalized = 1;

    VERIFY_CHECK(secp256k1_fe_normalizes_to_zero(r) == input_is_zero);
    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_inv_var(secp256k1_fe *r, const secp256k1_fe *x);
SECP256K1_INLINE static void secp256k1_fe_inv_var(secp256k1_fe *r, const secp256k1_fe *x) {
    int input_is_zero = secp256k1_fe_normalizes_to_zero(x);
    SECP256K1_FE_VERIFY(x);

    secp256k1_fe_impl_inv_var(r, x);
    r->magnitude = x->magnitude > 0;
    r->normalized = 1;

    VERIFY_CHECK(secp256k1_fe_normalizes_to_zero(r) == input_is_zero);
    SECP256K1_FE_VERIFY(r);
}

static int secp256k1_fe_impl_is_square_var(const secp256k1_fe *x);
SECP256K1_INLINE static int secp256k1_fe_is_square_var(const secp256k1_fe *x) {
    int ret;
    secp256k1_fe tmp = *x, sqrt;
    SECP256K1_FE_VERIFY(x);

    ret = secp256k1_fe_impl_is_square_var(x);
    secp256k1_fe_normalize_weak(&tmp);
    VERIFY_CHECK(ret == secp256k1_fe_sqrt(&sqrt, &tmp));
    return ret;
}

static void secp256k1_fe_impl_get_bounds(secp256k1_fe* r, int m);
SECP256K1_INLINE static void secp256k1_fe_get_bounds(secp256k1_fe* r, int m) {
    VERIFY_CHECK(m >= 0);
    VERIFY_CHECK(m <= 32);

    secp256k1_fe_impl_get_bounds(r, m);
    r->magnitude = m;
    r->normalized = (m == 0);

    SECP256K1_FE_VERIFY(r);
}

static void secp256k1_fe_impl_half(secp256k1_fe *r);
SECP256K1_INLINE static void secp256k1_fe_half(secp256k1_fe *r) {
    SECP256K1_FE_VERIFY(r);
    SECP256K1_FE_VERIFY_MAGNITUDE(r, 31);

    secp256k1_fe_impl_half(r);
    r->magnitude = (r->magnitude >> 1) + 1;
    r->normalized = 0;

    SECP256K1_FE_VERIFY(r);
}

#endif /* defined(VERIFY) */

static void secp256k1_fe_impl_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m);
SECP256K1_INLINE static void secp256k1_fe_sub_unchecked(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
#ifdef VERIFY
    int mag = a->magnitude + m + 1;
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(b);
    VERIFY_CHECK(m >= 0 && m <= 31);
    SECP256K1_FE_VERIFY_MAGNITUDE(b, m);
    VERIFY_CHECK(mag <= 32);
#endif
    secp256k1_fe_impl_sub(r, a, b, m);
#ifdef VERIFY
    r->magnitude = mag;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
}

static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m);
SECP256K1_INLINE static void secp256k1_fe_sub2_unchecked(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
#ifdef VERIFY
    int mag = a->magnitude + 2 * m + 1;
    SECP256K1_FE_VERIFY(a);
    SECP256K1_FE_VERIFY(b);
    VERIFY_CHECK(m >= 0 && m <= 15);
    SECP256K1_FE_VERIFY_MAGNITUDE(b, m);
    VERIFY_CHECK(mag <= 32);
#endif
    secp256k1_fe_impl_sub2(r, a, b, m);
#ifdef VERIFY
    r->magnitude = mag;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
}

static void secp256k1_fe_impl_mul_3_half(secp256k1_fe *r);
SECP256K1_INLINE static void secp256k1_fe_mul_3_half(secp256k1_fe *r) {
#ifdef VERIFY
    SECP256K1_FE_VERIFY(r);
    VERIFY_CHECK(3 * r->magnitude <= 32);
#endif
    secp256k1_fe_impl_mul_3_half(r);
#ifdef VERIFY
    r->magnitude = ((3 * r->magnitude) >> 1) + 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
}

/* Fast multiplication covering two bound regimes:
 *  (1) a[0..N-2] <= M+256, a[N-1] <= 2*TOPM; b[0..N-2] <= 15*M+256, b[N-1] <= 15*TOPM+256
 *  (2) a[0..N-2] <= 5*M/2+256, a[N-1] <= 5*TOPM/2+256; b[0..N-2] <= 5*M+768, b[N-1] <= 5*TOPM+3*SATP_FE_FRESH_TOP_EXCESS
 * r must not alias b. */
SECP256K1_INLINE static void satp_fe_mul_low(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
#ifdef SATP_FE_HAS_MUL_LOW
#ifdef VERIFY
    {
        int i, r1 = 1, r2 = 1;
        VERIFY_CHECK(r != b);
        SECP256K1_FE_VERIFY(a);
        SECP256K1_FE_VERIFY(b);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            if (a->n[i] > SATP_FE_M + 256 || b->n[i] > 15 * SATP_FE_M + 256) r1 = 0;
            if (a->n[i] > (5 * SATP_FE_M) / 2 + 256 || b->n[i] > 5 * SATP_FE_M + 768) r2 = 0;
        }
        if (a->n[SATP_FE_N - 1] > 2 * SATP_FE_TOPM || b->n[SATP_FE_N - 1] > 15 * SATP_FE_TOPM + 256) r1 = 0;
        if (a->n[SATP_FE_N - 1] > (5 * SATP_FE_TOPM) / 2 + 256 || b->n[SATP_FE_N - 1] > 5 * SATP_FE_TOPM + 3 * SATP_FE_FRESH_TOP_EXCESS) r2 = 0;
        VERIFY_CHECK(r1 || r2);
    }
#endif
    satp_fe_mul_low_inner(r, a, b);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
#else
    secp256k1_fe_mul(r, a, b);
#endif
}

/* Fast squaring for low-magnitude inputs (limbs <= 3*M+256, top <= 4*TOPM;
 * covers all mag <= 1 inputs, fe_mul_3_half of mag <= 1, and tight-sub r->y). */
SECP256K1_INLINE static void satp_fe_sqr_low(secp256k1_fe *r, const secp256k1_fe *a) {
#ifdef SATP_FE_HAS_SQR_LOW
#ifdef VERIFY
    {
        int i;
        SECP256K1_FE_VERIFY(a);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(a->n[i] <= 3 * SATP_FE_M + 256);
        }
        VERIFY_CHECK(a->n[SATP_FE_N - 1] <= 4 * SATP_FE_TOPM);
    }
#endif
    satp_fe_sqr_low_inner(r, a);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
#else
    secp256k1_fe_sqr(r, a);
#endif
}

SECP256K1_INLINE static void satp_fe_sqr_n(secp256k1_fe *r, int n) {
#ifdef VERIFY
    {
        int i;
        VERIFY_CHECK(n >= 1);
        SECP256K1_FE_VERIFY(r);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(r->n[i] <= 3 * SATP_FE_M + 256);
        }
        VERIFY_CHECK(r->n[SATP_FE_N - 1] <= 4 * SATP_FE_TOPM);
    }
#endif
    satp_fe_sqr_n_inner(r, n);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
}

static int secp256k1_fe_impl_from_storage_checked(secp256k1_fe *r, const secp256k1_fe_storage *a);
SECP256K1_INLINE static int satp_fe_from_storage_checked(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    if (!secp256k1_fe_impl_from_storage_checked(r, a)) {
        return 0;
    }
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 1;
    SECP256K1_FE_VERIFY(r);
#endif
    return 1;
}

SECP256K1_INLINE static void satp_fe_sub_m1_tight(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
#ifdef SATP_FE_HAS_TIGHT_OPS
#ifdef VERIFY
    int mag = a->magnitude + 1;
    {
        int i;
        VERIFY_CHECK(r != b);
        SECP256K1_FE_VERIFY(a);
        SECP256K1_FE_VERIFY(b);
        VERIFY_CHECK(mag <= 32);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(b->n[i] <= SATP_FE_M + 256);
        }
        VERIFY_CHECK(b->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
    }
#endif
    satp_fe_impl_sub_m1_tight(r, a, b);
#ifdef VERIFY
    r->magnitude = mag;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
#else
    secp256k1_fe_sub(r, a, b, 1);
#endif
}

SECP256K1_INLINE static void satp_fe_neg_m1_tight(secp256k1_fe *r, const secp256k1_fe *a) {
#ifdef SATP_FE_HAS_TIGHT_OPS
#ifdef VERIFY
    {
        int i;
        SECP256K1_FE_VERIFY(a);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(a->n[i] <= SATP_FE_M + 256);
        }
        VERIFY_CHECK(a->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
    }
#endif
    satp_fe_impl_neg_m1_tight(r, a);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
#else
    secp256k1_fe_negate(r, a, 1);
#endif
}

SECP256K1_INLINE static void satp_fe_double_x_t(secp256k1_fe *rx, secp256k1_fe *t) {
#ifdef SATP_FE_HAS_TIGHT_OPS
#ifdef VERIFY
    {
        int i;
        SECP256K1_FE_VERIFY(rx);
        SECP256K1_FE_VERIFY(t);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(rx->n[i] <= SATP_FE_M + 256);
            VERIFY_CHECK(t->n[i] <= SATP_FE_M + 256);
        }
        VERIFY_CHECK(rx->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
        VERIFY_CHECK(t->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
    }
#endif
    satp_fe_impl_double_x_t(rx, t);
#ifdef VERIFY
    rx->magnitude = 1;
    rx->normalized = 0;
    t->magnitude = 3;
    t->normalized = 0;
    SECP256K1_FE_VERIFY(rx);
    SECP256K1_FE_VERIFY(t);
#endif
#else
    secp256k1_fe_sub2(rx, rx, t, 1);
    secp256k1_fe_sub(t, t, rx, 4);
#endif
}

SECP256K1_INLINE static void satp_fe_add_x_t(secp256k1_fe *rx, secp256k1_fe *t, const secp256k1_fe *h3) {
#ifdef SATP_FE_HAS_TIGHT_OPS
#ifdef VERIFY
    {
        int i;
        SECP256K1_FE_VERIFY(rx);
        SECP256K1_FE_VERIFY(t);
        SECP256K1_FE_VERIFY(h3);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(rx->n[i] <= SATP_FE_M + 256);
            VERIFY_CHECK(t->n[i] <= SATP_FE_M + 256);
            VERIFY_CHECK(h3->n[i] <= SATP_FE_M + 256);
        }
        VERIFY_CHECK(rx->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
        VERIFY_CHECK(t->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
        VERIFY_CHECK(h3->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
    }
#endif
    satp_fe_impl_add_x_t(rx, t, h3);
#ifdef VERIFY
    rx->magnitude = 1;
    rx->normalized = 0;
    t->magnitude = 4;
    t->normalized = 0;
    SECP256K1_FE_VERIFY(rx);
    SECP256K1_FE_VERIFY(t);
#endif
#else
    secp256k1_fe_sub2(rx, rx, t, 1);
    secp256k1_fe_sub(rx, rx, h3, 1);
    secp256k1_fe_sub(t, rx, t, 1);
#endif
}

SECP256K1_INLINE static void satp_fe_double_z3(secp256k1_fe *r, const secp256k1_fe *yz, const secp256k1_fe *s, const secp256k1_fe *zz) {
#ifdef SATP_FE_HAS_TIGHT_OPS
#ifdef VERIFY
    {
        int i;
        SECP256K1_FE_VERIFY(yz);
        SECP256K1_FE_VERIFY(s);
        SECP256K1_FE_VERIFY(zz);
        for (i = 0; i < SATP_FE_N - 1; i++) {
            VERIFY_CHECK(yz->n[i] <= SATP_FE_M + 256);
            VERIFY_CHECK(s->n[i] <= SATP_FE_M + 256);
            VERIFY_CHECK(zz->n[i] <= SATP_FE_M + 256);
        }
        VERIFY_CHECK(yz->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
        VERIFY_CHECK(s->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
        VERIFY_CHECK(zz->n[SATP_FE_N - 1] <= SATP_FE_TOPM + SATP_FE_FRESH_TOP_EXCESS);
    }
#endif
    satp_fe_impl_double_z3(r, yz, s, zz);
#ifdef VERIFY
    r->magnitude = 1;
    r->normalized = 0;
    SECP256K1_FE_VERIFY(r);
#endif
#else
    secp256k1_fe tmp = *yz;
    secp256k1_fe_sub(&tmp, &tmp, s, 1);
    secp256k1_fe_sub(&tmp, &tmp, zz, 1);
    secp256k1_fe_half(&tmp);
    secp256k1_fe_normalize_weak(&tmp);
    *r = tmp;
#endif
}

#endif /* SECP256K1_FIELD_IMPL_H */
