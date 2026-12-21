/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_SCALAR_REPR_IMPL_H
#define SECP256K1_SCALAR_REPR_IMPL_H

#include "util.h"
#include "scalar.h"
#include "curves/exhaustive_groups.h"

#include <string.h>

static const secp256k1_scalar secp256k1_scalar_zero = 0;
static const secp256k1_scalar secp256k1_scalar_one = 1;

static void secp256k1_scalar_verify(const secp256k1_scalar *r) {
    VERIFY_CHECK(*r < EXHAUSTIVE_TEST_ORDER);
    (void)r;
}

SECP256K1_INLINE static int secp256k1_scalar_is_even(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return !(*a & 1);
}

SECP256K1_INLINE static void secp256k1_scalar_clear(secp256k1_scalar *r) {
    *r = 0;
}

SECP256K1_INLINE static void secp256k1_scalar_set_int(secp256k1_scalar *r, unsigned int v) {
    *r = (secp256k1_scalar)(v % EXHAUSTIVE_TEST_ORDER);
    SECP256K1_SCALAR_VERIFY(r);
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_limb32(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count >= 1 && count <= 32);
    if (offset >= 32) {
        return 0;
    }
    return ((*a) >> offset) & (0xFFFFFFFFUL >> (32 - count));
}

SECP256K1_INLINE static uint32_t secp256k1_scalar_get_bits_var(const secp256k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP256K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count >= 1 && count <= 32);
    if (offset >= 32) {
        return 0;
    }
    return ((*a) >> offset) & (0xFFFFFFFFUL >> (32 - count));
}

SECP256K1_INLINE static int secp256k1_scalar_check_overflow(const secp256k1_scalar *a) {
    return *a >= EXHAUSTIVE_TEST_ORDER;
}

static int secp256k1_scalar_add(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    uint32_t sum;
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    sum = *a + *b;
    *r = sum % EXHAUSTIVE_TEST_ORDER;
    SECP256K1_SCALAR_VERIFY(r);
    return sum >= EXHAUSTIVE_TEST_ORDER;
}

static void secp256k1_scalar_cadd_bit(secp256k1_scalar *r, unsigned int bit, int flag) {
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(flag == 0 || flag == 1);
    if (flag && bit < 32) {
        *r += (1U << bit);
    }
    VERIFY_CHECK(*r < EXHAUSTIVE_TEST_ORDER);
}

static void secp256k1_scalar_set_bytes(secp256k1_scalar *r, const unsigned char *b, int *overflow) {
    int i;
    int over = 0;
    uint32_t acc = 0;
    for (i = 0; i < SATP_FE_BYTES; i++) {
        acc = (acc * 256U) + b[i];
        if (acc >= EXHAUSTIVE_TEST_ORDER) {
            over = 1;
            acc %= EXHAUSTIVE_TEST_ORDER;
        }
    }
    *r = acc;
    if (overflow) {
        *overflow = over;
    }
    SECP256K1_SCALAR_VERIFY(r);
}

static int secp256k1_scalar_set_bytes_seckey(secp256k1_scalar *r, const unsigned char *bin) {
    int overflow;
    secp256k1_scalar_set_bytes(r, bin, &overflow);
    return (!overflow) & (!(*r == 0));
}

static void secp256k1_scalar_get_bytes(unsigned char *bin, const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    memset(bin, 0, SATP_FE_BYTES);
    bin[SATP_FE_BYTES - 4] = (unsigned char)((*a) >> 24);
    bin[SATP_FE_BYTES - 3] = (unsigned char)((*a) >> 16);
    bin[SATP_FE_BYTES - 2] = (unsigned char)((*a) >> 8);
    bin[SATP_FE_BYTES - 1] = (unsigned char)(*a);
}

SECP256K1_INLINE static int secp256k1_scalar_is_zero(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return *a == 0;
}

static void secp256k1_scalar_negate(secp256k1_scalar *r, const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    if (*a == 0) {
        *r = 0;
    } else {
        *r = EXHAUSTIVE_TEST_ORDER - *a;
    }
    SECP256K1_SCALAR_VERIFY(r);
}

SECP256K1_INLINE static int secp256k1_scalar_is_one(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return *a == 1;
}

static int secp256k1_scalar_is_high(const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    return *a > EXHAUSTIVE_TEST_ORDER / 2;
}

static int secp256k1_scalar_cond_negate(secp256k1_scalar *r, int flag) {
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(flag == 0 || flag == 1);
    if (flag) {
        secp256k1_scalar_negate(r, r);
    }
    return flag ? -1 : 1;
}

static void secp256k1_scalar_mul(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b) {
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    *r = (secp256k1_scalar)(((uint64_t)(*a) * (*b)) % EXHAUSTIVE_TEST_ORDER);
    SECP256K1_SCALAR_VERIFY(r);
}

static int secp256k1_scalar_shr_int(secp256k1_scalar *r, int n) {
    int ret;
    SECP256K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(n > 0);
    VERIFY_CHECK(n < 16);
    ret = (int)(*r & ((1U << n) - 1U));
    *r >>= n;
    SECP256K1_SCALAR_VERIFY(r);
    return ret;
}

static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *x) {
    uint32_t i;
    SECP256K1_SCALAR_VERIFY(x);
    *r = 0;
    for (i = 1; i < EXHAUSTIVE_TEST_ORDER; i++) {
        if ((i * (*x)) % EXHAUSTIVE_TEST_ORDER == 1) {
            *r = i;
            break;
        }
    }
    VERIFY_CHECK(*x == 0 || *r != 0);
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *x) {
    secp256k1_scalar_inverse(r, x);
}

static void secp256k1_scalar_half(secp256k1_scalar *r, const secp256k1_scalar *a) {
    SECP256K1_SCALAR_VERIFY(a);
    *r = (*a + ((-(uint32_t)(*a & 1)) & EXHAUSTIVE_TEST_ORDER)) >> 1;
    SECP256K1_SCALAR_VERIFY(r);
}

SECP256K1_INLINE static int secp256k1_scalar_eq(const secp256k1_scalar *a, const secp256k1_scalar *b) {
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_SCALAR_VERIFY(b);
    return *a == *b;
}

static SECP256K1_INLINE void secp256k1_scalar_cmov(secp256k1_scalar *r, const secp256k1_scalar *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP256K1_SCALAR_VERIFY(a);
    SECP256K1_CHECKMEM_CHECK_VERIFY(r, sizeof(*r));
    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    *r = (*r & mask0) | (*a & mask1);
    SECP256K1_SCALAR_VERIFY(r);
}

static void secp256k1_scalar_split_half(secp256k1_scalar *r1, secp256k1_scalar *r2, const secp256k1_scalar *k) {
    SECP256K1_SCALAR_VERIFY(k);
    {
        /* Non-trivial split r1 + r2 * 2^SATP_SC_SPLIT_G == k (mod order), so the
         * Strauss code also uses its 2^SPLIT_G * G table. */
        uint32_t t = 1;
        int i;
        for (i = 0; i < SATP_SC_SPLIT_G; i++) {
            t = (2 * t) % EXHAUSTIVE_TEST_ORDER;
        }
        *r2 = (*k + 3U) % EXHAUSTIVE_TEST_ORDER;
        *r1 = (*k + (EXHAUSTIVE_TEST_ORDER - *r2) * t) % EXHAUSTIVE_TEST_ORDER;
    }
    SECP256K1_SCALAR_VERIFY(r1);
    SECP256K1_SCALAR_VERIFY(r2);
}


#endif /* SECP256K1_SCALAR_REPR_IMPL_H */
