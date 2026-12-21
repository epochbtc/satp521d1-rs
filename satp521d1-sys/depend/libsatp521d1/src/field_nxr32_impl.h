/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_FIELD_REPR_IMPL_H
#define SECP256K1_FIELD_REPR_IMPL_H

#include "checkmem.h"
#include "util.h"
#include "field.h"
#include "modinv32_impl.h"

/* Generic 32-bit radix-2^R field arithmetic for p = 2^K - C (see field_nxr32.h).
 * Uses only 32x32->64-bit multiplication (SECP256K1_WIDEMUL_INT64). */

static const uint32_t satp_fe_p[SATP_FE_N] = SATP_FE_P_LIMBS;

#ifdef VERIFY
static void secp256k1_fe_impl_verify(const secp256k1_fe *a) {
    const uint32_t *d = a->n;
    uint32_t m = (uint32_t)(a->normalized ? 1 : 2 * a->magnitude);
    int i;
    for (i = 0; i < SATP_FE_N - 1; i++) {
        VERIFY_CHECK(d[i] <= SATP_FE_M * m);
    }
    VERIFY_CHECK(d[SATP_FE_N - 1] <= SATP_FE_TOPM * m);
    if (a->normalized) {
        for (i = SATP_FE_N - 1; i >= 0; i--) {
            if (d[i] != satp_fe_p[i]) {
                VERIFY_CHECK(d[i] < satp_fe_p[i]);
                break;
            }
        }
        VERIFY_CHECK(i >= 0);
    }
}
#endif

static void secp256k1_fe_impl_get_bounds(secp256k1_fe *r, int m) {
    int i;
    uint32_t mul = (uint32_t)(2 * m);
    for (i = 0; i < SATP_FE_N - 1; i++) r->n[i] = SATP_FE_M * mul;
    r->n[SATP_FE_N - 1] = SATP_FE_TOPM * mul;
}

/* Fold bits of top limb above TOP into limb 0 with C, then carry once. */
SECP256K1_INLINE static void satp_fe_fold_carry(uint32_t *t) {
    int i;
    uint32_t x = t[SATP_FE_N - 1] >> SATP_FE_TOP;
    uint64_t acc;
    t[SATP_FE_N - 1] &= SATP_FE_TOPM;
    acc = (uint64_t)t[0] + (uint64_t)x * SATP_FE_C;
    t[0] = (uint32_t)acc & SATP_FE_M;
    for (i = 1; i < SATP_FE_N - 1; i++) {
        acc = (acc >> SATP_FE_R) + t[i];
        t[i] = (uint32_t)acc & SATP_FE_M;
    }
    t[SATP_FE_N - 1] += (uint32_t)(acc >> SATP_FE_R);
}

static void secp256k1_fe_impl_normalize(secp256k1_fe *r) {
    uint32_t t[SATP_FE_N], x, gt = 0, lt = 0;
    uint64_t acc;
    int i;
    for (i = 0; i < SATP_FE_N; i++) t[i] = r->n[i];
    satp_fe_fold_carry(t);
    satp_fe_fold_carry(t);
    VERIFY_CHECK(t[SATP_FE_N - 1] >> SATP_FE_TOP == 0);
    /* Constant-time check: x = (t >= p). */
    for (i = SATP_FE_N - 1; i >= 0; i--) {
        gt |= (uint32_t)(t[i] > satp_fe_p[i]) & ~lt;
        lt |= (uint32_t)(t[i] < satp_fe_p[i]) & ~gt;
    }
    x = (~lt) & 1;
    acc = (uint64_t)t[0] + (uint64_t)x * SATP_FE_C;
    t[0] = (uint32_t)acc & SATP_FE_M;
    for (i = 1; i < SATP_FE_N - 1; i++) {
        acc = (acc >> SATP_FE_R) + t[i];
        t[i] = (uint32_t)acc & SATP_FE_M;
    }
    t[SATP_FE_N - 1] = (t[SATP_FE_N - 1] + (uint32_t)(acc >> SATP_FE_R)) & SATP_FE_TOPM;
    for (i = 0; i < SATP_FE_N; i++) r->n[i] = t[i];
}

static void secp256k1_fe_impl_normalize_weak(secp256k1_fe *r) {
    satp_fe_fold_carry(r->n);
}

static void secp256k1_fe_impl_normalize_var(secp256k1_fe *r) {
    uint32_t t[SATP_FE_N];
    int i, ge = 1;
    for (i = 0; i < SATP_FE_N; i++) t[i] = r->n[i];
    satp_fe_fold_carry(t);
    satp_fe_fold_carry(t);
    VERIFY_CHECK(t[SATP_FE_N - 1] >> SATP_FE_TOP == 0);
    for (i = SATP_FE_N - 1; i >= 0; i--) {
        if (t[i] != satp_fe_p[i]) {
            ge = t[i] > satp_fe_p[i];
            break;
        }
    }
    if (ge) {
        uint64_t acc = (uint64_t)t[0] + SATP_FE_C;
        t[0] = (uint32_t)acc & SATP_FE_M;
        for (i = 1; i < SATP_FE_N - 1; i++) {
            acc = (acc >> SATP_FE_R) + t[i];
            t[i] = (uint32_t)acc & SATP_FE_M;
        }
        t[SATP_FE_N - 1] = (t[SATP_FE_N - 1] + (uint32_t)(acc >> SATP_FE_R)) & SATP_FE_TOPM;
    }
    for (i = 0; i < SATP_FE_N; i++) r->n[i] = t[i];
}

static int secp256k1_fe_impl_normalizes_to_zero(const secp256k1_fe *r) {
    uint32_t t[SATP_FE_N], z0, z1;
    int i;
    for (i = 0; i < SATP_FE_N; i++) t[i] = r->n[i];
    satp_fe_fold_carry(t);
    satp_fe_fold_carry(t);
    z0 = t[0];
    z1 = t[0] ^ satp_fe_p[0];
    for (i = 1; i < SATP_FE_N; i++) {
        z0 |= t[i];
        z1 |= t[i] ^ satp_fe_p[i];
    }
    return (z0 == 0) | (z1 == 0);
}

static int satp_fe_normalizes_to_zero_var_slow(const secp256k1_fe *r, uint64_t t0, uint32_t tN, uint32_t z0, uint32_t z1) {
    uint64_t acc = t0 >> SATP_FE_R;
    int i;
    tN &= SATP_FE_TOPM;
    for (i = 1; i < SATP_FE_N - 1; i++) {
        acc += r->n[i];
        {
            uint32_t ti = (uint32_t)acc & SATP_FE_M;
            acc >>= SATP_FE_R;
            z0 |= ti;
            z1 |= ti ^ satp_fe_p[i];
        }
    }
    tN += (uint32_t)acc;
    z0 |= tN;
    z1 |= tN ^ satp_fe_p[SATP_FE_N - 1];
    return (z0 == 0) | (z1 == 0);
}

SECP256K1_INLINE static int secp256k1_fe_impl_normalizes_to_zero_var(const secp256k1_fe *r) {
    uint32_t tN = r->n[SATP_FE_N - 1];
    uint32_t x = tN >> SATP_FE_TOP;
    uint64_t t0 = (uint64_t)r->n[0] + (uint64_t)x * SATP_FE_C;
    uint32_t z0 = (uint32_t)t0 & SATP_FE_M;
    uint32_t z1 = z0 ^ satp_fe_p[0];
    /* Fast return path catches almost all non-zero values without a call. */
    if (EXPECT((z0 != 0) & (z1 != 0), 1)) {
        return 0;
    }
    return satp_fe_normalizes_to_zero_var_slow(r, t0, tN, z0, z1);
}

SECP256K1_INLINE static void secp256k1_fe_impl_set_int(secp256k1_fe *r, int a) {
    int i;
    r->n[0] = (uint32_t)a;
    for (i = 1; i < SATP_FE_N; i++) r->n[i] = 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_zero(const secp256k1_fe *a) {
    uint32_t z = 0;
    int i;
    for (i = 0; i < SATP_FE_N; i++) z |= a->n[i];
    return z == 0;
}

SECP256K1_INLINE static int secp256k1_fe_impl_is_odd(const secp256k1_fe *a) {
    return (int)(a->n[0] & 1);
}

static int secp256k1_fe_impl_cmp_var(const secp256k1_fe *a, const secp256k1_fe *b) {
    int i;
    for (i = SATP_FE_N - 1; i >= 0; i--) {
        if (a->n[i] > b->n[i]) return 1;
        if (a->n[i] < b->n[i]) return -1;
    }
    return 0;
}

/* Pack canonical limbs into SATP_FE_WORDS little-endian 32-bit words. */
static void satp_fe_words_from_limbs(uint32_t *w, const uint32_t *n) {
    int i;
    for (i = 0; i < SATP_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < SATP_FE_N; i++) {
        int bit = i * SATP_FE_R;
        int j = bit >> 5, sh = bit & 31;
        w[j] |= n[i] << sh;
        if (sh != 0 && j + 1 < SATP_FE_WORDS) w[j + 1] |= n[i] >> (32 - sh);
    }
}

/* Unpack SATP_FE_WORDS little-endian 32-bit words into canonical limbs. */
SECP256K1_INLINE static void satp_fe_limbs_from_words(uint32_t *n, const uint32_t *w) {
    int i;
    for (i = 0; i < SATP_FE_N; i++) {
        int bit = i * SATP_FE_R;
        int j = bit >> 5, sh = bit & 31;
        uint32_t v = w[j] >> sh;
        if (sh != 0 && j + 1 < SATP_FE_WORDS) v |= w[j + 1] << (32 - sh);
        n[i] = v & (i == SATP_FE_N - 1 ? SATP_FE_TOPM : SATP_FE_M);
    }
}

static void secp256k1_fe_impl_set_bytes_mod(secp256k1_fe *r, const unsigned char *a) {
    uint32_t w[SATP_FE_WORDS];
    int i;
    /* Byte-wise, so SATP_FE_BYTES need not be a multiple of 4 (66 for 2^521 - 1). */
    for (i = 0; i < SATP_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < SATP_FE_BYTES; i++) {
        int bit = 8 * (SATP_FE_BYTES - 1 - i);
        w[bit >> 5] |= (uint32_t)a[i] << (bit & 31);
    }
    satp_fe_limbs_from_words(r->n, w);
#if SATP_FE_K < 8 * SATP_FE_BYTES
    {
        uint32_t top = (uint32_t)(a[0] >> (SATP_FE_K - 8 * (SATP_FE_BYTES - 1)));
        uint64_t acc = (uint64_t)r->n[0] + (uint64_t)top * SATP_FE_C;
        r->n[0] = (uint32_t)acc & SATP_FE_M;
        for (i = 1; i < SATP_FE_N - 1; i++) {
            acc = (acc >> SATP_FE_R) + r->n[i];
            r->n[i] = (uint32_t)acc & SATP_FE_M;
        }
        r->n[SATP_FE_N - 1] += (uint32_t)(acc >> SATP_FE_R);
    }
#endif
}

static int secp256k1_fe_impl_set_bytes_limit(secp256k1_fe *r, const unsigned char *a) {
    uint32_t w[SATP_FE_WORDS];
    uint32_t too_big = 0, lt = 0, gt = 0;
    int i;
#if SATP_FE_K < 8 * SATP_FE_BYTES
    too_big = (uint32_t)((a[0] >> (SATP_FE_K - 8 * (SATP_FE_BYTES - 1))) != 0);
#endif
    /* Byte-wise, so SATP_FE_BYTES need not be a multiple of 4 (66 for 2^521 - 1). */
    for (i = 0; i < SATP_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < SATP_FE_BYTES; i++) {
        int bit = 8 * (SATP_FE_BYTES - 1 - i);
        w[bit >> 5] |= (uint32_t)a[i] << (bit & 31);
    }
    satp_fe_limbs_from_words(r->n, w);
    for (i = SATP_FE_N - 1; i >= 0; i--) {
        gt |= (uint32_t)(r->n[i] > satp_fe_p[i]) & ~lt;
        lt |= (uint32_t)(r->n[i] < satp_fe_p[i]) & ~gt;
    }
    return (int)(lt & ~too_big);
}

static void secp256k1_fe_impl_get_bytes(unsigned char *r, const secp256k1_fe *a) {
    uint32_t w[SATP_FE_WORDS];
    int i;
    satp_fe_words_from_limbs(w, a->n);
    for (i = 0; i < SATP_FE_BYTES; i++) {
        int bit = 8 * (SATP_FE_BYTES - 1 - i);
        r[i] = (unsigned char)(w[bit >> 5] >> (bit & 31));
    }
}

SECP256K1_INLINE static void secp256k1_fe_impl_negate_unchecked(secp256k1_fe *r, const secp256k1_fe *a, int m) {
    uint32_t k = (uint32_t)(2 * (m + 1));
    int i;
#if SATP_FE_NEG_BORROW
    r->n[0] = satp_fe_p[0] * k + (k - 1) * ((uint32_t)1 << SATP_FE_R) - a->n[0];
    r->n[1] = SATP_FE_M * k - (k - 1) - a->n[1];
    for (i = 2; i < SATP_FE_N - 1; i++) r->n[i] = SATP_FE_M * k - a->n[i];
#else
    for (i = 0; i < SATP_FE_N - 1; i++) r->n[i] = satp_fe_p[i] * k - a->n[i];
#endif
    r->n[SATP_FE_N - 1] = k * SATP_FE_TOPM - a->n[SATP_FE_N - 1];
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_int_unchecked(secp256k1_fe *r, int a) {
    uint32_t ua = (uint32_t)a;
    int i;
    for (i = 0; i < SATP_FE_N; i++) r->n[i] *= ua;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add_int(secp256k1_fe *r, int a) {
    r->n[0] += (uint32_t)a;
}

SECP256K1_INLINE static void secp256k1_fe_impl_add(secp256k1_fe *r, const secp256k1_fe *a) {
    int i;
    for (i = 0; i < SATP_FE_N; i++) r->n[i] += a->n[i];
}

SECP256K1_INLINE static void secp256k1_fe_impl_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint32_t k = (uint32_t)(2 * (m + 1));
    int i;
#if SATP_FE_NEG_BORROW
    r->n[0] = a->n[0] + (satp_fe_p[0] * k + (k - 1) * ((uint32_t)1 << SATP_FE_R) - b->n[0]);
    r->n[1] = a->n[1] + (SATP_FE_M * k - (k - 1) - b->n[1]);
    for (i = 2; i < SATP_FE_N - 1; i++) r->n[i] = a->n[i] + (SATP_FE_M * k - b->n[i]);
#else
    for (i = 0; i < SATP_FE_N - 1; i++) r->n[i] = a->n[i] + (satp_fe_p[i] * k - b->n[i]);
#endif
    r->n[SATP_FE_N - 1] = a->n[SATP_FE_N - 1] + (k * SATP_FE_TOPM - b->n[SATP_FE_N - 1]);
}

SECP256K1_INLINE static void secp256k1_fe_impl_sub2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b, int m) {
    uint32_t k = (uint32_t)(2 * (2 * m + 1));
    int i;
#if SATP_FE_NEG_BORROW
    r->n[0] = a->n[0] + (satp_fe_p[0] * k + (k - 1) * ((uint32_t)1 << SATP_FE_R) - 2 * b->n[0]);
    r->n[1] = a->n[1] + (SATP_FE_M * k - (k - 1) - 2 * b->n[1]);
    for (i = 2; i < SATP_FE_N - 1; i++) r->n[i] = a->n[i] + (SATP_FE_M * k - 2 * b->n[i]);
#else
    for (i = 0; i < SATP_FE_N - 1; i++) r->n[i] = a->n[i] + (satp_fe_p[i] * k - 2 * b->n[i]);
#endif
    r->n[SATP_FE_N - 1] = a->n[SATP_FE_N - 1] + (k * SATP_FE_TOPM - 2 * b->n[SATP_FE_N - 1]);
}


#include SATP_FE_MUL_HEADER

SECP256K1_INLINE static void secp256k1_fe_impl_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
    satp_fe_mul_inner(r, a, b);
}

SECP256K1_INLINE static void secp256k1_fe_impl_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
    satp_fe_sqr_inner(r, a);
}

static SECP256K1_INLINE void secp256k1_fe_impl_cmov(secp256k1_fe *r, const secp256k1_fe *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = (uint32_t)vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < SATP_FE_N; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static SECP256K1_INLINE void secp256k1_fe_storage_cmov(secp256k1_fe_storage *r, const secp256k1_fe_storage *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = (uint32_t)vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < SATP_FE_WORDS; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static void secp256k1_fe_impl_to_storage(secp256k1_fe_storage *r, const secp256k1_fe *a) {
    satp_fe_words_from_limbs(r->n, a->n);
}

static SECP256K1_INLINE void secp256k1_fe_impl_from_storage(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    satp_fe_limbs_from_words(r->n, a->n);
}

static int secp256k1_fe_impl_from_storage_checked(secp256k1_fe *r, const secp256k1_fe_storage *a) {
    int i;
#if SATP_FE_K < 32 * SATP_FE_WORDS
    if ((a->n[SATP_FE_WORDS - 1] >> (SATP_FE_K - 32 * (SATP_FE_WORDS - 1))) != 0) {
        return 0;
    }
#endif
    satp_fe_limbs_from_words(r->n, a->n);
    for (i = SATP_FE_N - 1; i >= 0; i--) {
        if (r->n[i] != satp_fe_p[i]) {
            return r->n[i] < satp_fe_p[i];
        }
    }
    return 0;
}

SECP256K1_INLINE static void secp256k1_fe_impl_half(secp256k1_fe *r) {
    uint32_t mask = -(r->n[0] & 1);
    uint32_t cur = r->n[0] + (satp_fe_p[0] & mask);
    int i;
    for (i = 1; i < SATP_FE_N; i++) {
        uint32_t nxt = r->n[i] + (satp_fe_p[i] & mask);
        r->n[i - 1] = (cur >> 1) + ((nxt & 1) << (SATP_FE_R - 1));
        cur = nxt;
    }
    r->n[SATP_FE_N - 1] = cur >> 1;
}

SECP256K1_INLINE static void secp256k1_fe_impl_mul_3_half(secp256k1_fe *r) {
    uint32_t mask = -(r->n[0] & 1);
    int i;
    uint32_t cur = 3 * r->n[0] + (satp_fe_p[0] & mask);
    for (i = 1; i < SATP_FE_N; i++) {
        uint32_t nxt = 3 * r->n[i] + (satp_fe_p[i] & mask);
        r->n[i - 1] = (cur >> 1) + ((nxt & 1) << (SATP_FE_R - 1));
        cur = nxt;
    }
    r->n[SATP_FE_N - 1] = cur >> 1;
}

/* a^e for e = (2^ones - 1) * 2^lowbits + low. The exponent is public. */
static void satp_fe_pow_schedule(secp256k1_fe *r, const secp256k1_fe *a, int ones, int lowbits, uint64_t low) {
    secp256k1_fe x, t, a2, odd[4];
    int i;
    odd[0] = *a;
    secp256k1_fe_normalize_weak(&odd[0]);
    if (ones == 485) {
        /* Optimal addition chain for 485 = 5 * 97 (11 muls instead of 13):
         * 1 -> 2 -> 3 -> 5 -> 10 -> 15 -> 30 -> 60 -> 120 -> 240 -> 480 -> 485. */
        secp256k1_fe x5;
        satp_fe_sqr_low(&a2, &odd[0]);              /* a^2 */
        satp_fe_mul_low(&odd[1], &a2, &odd[0]);     /* x2 = a^3 */
        satp_fe_mul_low(&odd[2], &odd[1], &a2);     /* a^5 */
        satp_fe_sqr_low(&t, &odd[1]);
        satp_fe_mul_low(&odd[3], &t, &odd[0]);      /* x3 = a^7 */
        t = odd[3]; satp_fe_sqr_n(&t, 2);
        satp_fe_mul_low(&x5, &t, &odd[1]);          /* x5 = a^(2^5 - 1) */
        t = x5; satp_fe_sqr_n(&t, 5);
        satp_fe_mul_low(&x, &t, &x5);               /* x10 */
        t = x; satp_fe_sqr_n(&t, 5);
        satp_fe_mul_low(&x, &t, &x5);               /* x15 */
        t = x; satp_fe_sqr_n(&t, 15);
        satp_fe_mul_low(&x, &x, &t);                /* x30 */
        t = x; satp_fe_sqr_n(&t, 30);
        satp_fe_mul_low(&x, &x, &t);                /* x60 */
        t = x; satp_fe_sqr_n(&t, 60);
        satp_fe_mul_low(&x, &x, &t);                /* x120 */
        t = x; satp_fe_sqr_n(&t, 120);
        satp_fe_mul_low(&x, &x, &t);                /* x240 */
        t = x; satp_fe_sqr_n(&t, 240);
        satp_fe_mul_low(&x, &x, &t);                /* x480 */
        satp_fe_sqr_n(&x, 5);
        satp_fe_mul_low(&x, &x, &x5);               /* x485 */
    } else {
        int j = 1, b, top;
        satp_fe_sqr_low(&a2, &odd[0]);             /* a^2 */
        satp_fe_mul_low(&odd[1], &a2, &odd[0]);    /* a^3 */
        satp_fe_mul_low(&odd[2], &odd[1], &a2);    /* a^5 */
        satp_fe_mul_low(&odd[3], &odd[2], &a2);    /* a^7 */
        x = odd[0];
        for (top = 0; (ones >> (top + 1)) != 0; top++) {}
        if (top > 0) {
            if ((ones >> (top - 1)) & 1) {
                x = odd[3];
                j = 3;
            } else {
                x = odd[1];
                j = 2;
            }
        }
        for (b = top - 2; b >= 0; b--) {
            /* x = a^(2^j - 1) -> a^(2^(2j) - 1) */
            t = x;
            satp_fe_sqr_n(&t, j);
            satp_fe_mul_low(&x, &x, &t);
            j *= 2;
            if ((ones >> b) & 1) {
                satp_fe_sqr_low(&x, &x);
                satp_fe_mul_low(&x, &x, &odd[0]);
                j += 1;
            }
        }
        VERIFY_CHECK(j == ones);
    }
    /* Sliding 3-bit window for low. A zero low (one run of lowbits squarings,
     * as for (p+1)/4 = 2^519 when p = 2^521 - 1) may have lowbits > 64. */
    VERIFY_CHECK(low == 0 || lowbits <= 64);
    if (low == 0 && lowbits > 0) {
        satp_fe_sqr_low(&x, &x);
        if (lowbits > 1) {
            satp_fe_sqr_n(&x, lowbits - 1);
        }
        lowbits = 0;
    }
    i = lowbits - 1;
    while (i >= 0) {
        if (!((low >> i) & 1)) {
            int zeros = 1;
            while (i - zeros >= 0 && !((low >> (i - zeros)) & 1)) zeros++;
            satp_fe_sqr_n(&x, zeros);
            i -= zeros;
        } else {
            int wlen = i >= 2 ? 3 : (i + 1);
            unsigned int w = (unsigned int)((low >> (i - wlen + 1)) & ((1U << wlen) - 1));
            while ((w & 1) == 0) {
                w >>= 1;
                wlen--;
            }
            satp_fe_sqr_n(&x, wlen);
            satp_fe_mul_low(&x, &x, &odd[w >> 1]);
            i -= wlen;
        }
    }
    *r = x;
}

static void satp_fe_to_signed30(secp256k1_modinv32_signed30 *r, const secp256k1_fe *a) {
    uint32_t w[SATP_FE_WORDS];
    int i;
    satp_fe_words_from_limbs(w, a->n);
    for (i = 0; i < SATP_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 5, sh = s & 31;
        uint32_t v = 0;
        if (j < SATP_FE_WORDS) v = w[j] >> sh;
        if (sh != 0 && j + 1 < SATP_FE_WORDS) v |= w[j + 1] << (32 - sh);
        r->v[i] = (int32_t)(v & (UINT32_MAX >> 2));
    }
}

static void satp_fe_from_signed30(secp256k1_fe *r, const secp256k1_modinv32_signed30 *a) {
    uint32_t w[SATP_FE_WORDS];
    int i;
    for (i = 0; i < SATP_FE_WORDS; i++) w[i] = 0;
    for (i = 0; i < SATP_MODINV32_LIMBS; i++) {
        int s = 30 * i, j = s >> 5, sh = s & 31;
        uint32_t v = (uint32_t)a->v[i];
        if (j < SATP_FE_WORDS) w[j] |= v << sh;
        if (sh != 0 && sh + 30 > 32 && j + 1 < SATP_FE_WORDS) w[j + 1] |= v >> (32 - sh);
    }
    satp_fe_limbs_from_words(r->n, w);
}

static const secp256k1_modinv32_modinfo satp_const_modinfo_fe = {
    {SATP_MODINV32_P},
    SATP_MODINV32_P_INV30
};

static void secp256k1_fe_impl_inv(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv32_signed30 s;
    secp256k1_fe_impl_normalize(&tmp);
    satp_fe_to_signed30(&s, &tmp);
    secp256k1_modinv32(&s, &satp_const_modinfo_fe);
    satp_fe_from_signed30(r, &s);
    secp256k1_memclear_explicit(&tmp, sizeof(tmp));
    secp256k1_memclear_explicit(&s, sizeof(s));
}

static void secp256k1_fe_impl_inv_var(secp256k1_fe *r, const secp256k1_fe *x) {
    secp256k1_fe tmp = *x;
    secp256k1_modinv32_signed30 s;
    secp256k1_fe_impl_normalize_var(&tmp);
    satp_fe_to_signed30(&s, &tmp);
    secp256k1_modinv32_var(&s, &satp_const_modinfo_fe);
    satp_fe_from_signed30(r, &s);
}

static int secp256k1_fe_impl_is_square_var(const secp256k1_fe *x) {
    secp256k1_fe tmp;
    secp256k1_modinv32_signed30 s;
    int jac, ret;

    tmp = *x;
    secp256k1_fe_normalize_var(&tmp);
    /* secp256k1_jacobi32_maybe_var cannot deal with input 0. */
    if (secp256k1_fe_is_zero(&tmp)) return 1;
    satp_fe_to_signed30(&s, &tmp);
    jac = secp256k1_jacobi32_maybe_var(&s, &satp_const_modinfo_fe);
    if (jac == 0) {
        /* secp256k1_jacobi32_maybe_var failed to compute the Jacobi symbol. Fall back
         * to computing a square root. This should be extremely rare with random
         * input (except in VERIFY mode, where a lower iteration count is used). */
        secp256k1_fe dummy;
        ret = secp256k1_fe_sqrt(&dummy, &tmp);
    } else {
        ret = jac >= 0;
    }
    return ret;
}

#endif /* SECP256K1_FIELD_REPR_IMPL_H */
