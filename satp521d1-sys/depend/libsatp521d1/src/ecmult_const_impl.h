/***********************************************************************
 * Copyright (c) 2015, 2022 Pieter Wuille, Andrew Poelstra             *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECMULT_CONST_IMPL_H
#define SECP256K1_ECMULT_CONST_IMPL_H

#include "scalar.h"
#include "group.h"
#include "ecmult_const.h"
#include "ecmult_impl.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
/* We need 2^ECMULT_CONST_GROUP_SIZE - 1 < EXHAUSTIVE_TEST_ORDER so tables never hit infinity. */
#  undef ECMULT_CONST_GROUP_SIZE
#  if EXHAUSTIVE_TEST_ORDER >= 19
#    define ECMULT_CONST_GROUP_SIZE 4
#  elif EXHAUSTIVE_TEST_ORDER == 7 || EXHAUSTIVE_TEST_ORDER == 13
#    define ECMULT_CONST_GROUP_SIZE 2
#  else
#    error "Unknown EXHAUSTIVE_TEST_ORDER"
#  endif
#  define ECMULT_CONST_TABLE_SIZE (1L << (ECMULT_CONST_GROUP_SIZE - 1))
#  define ECMULT_CONST_GROUPS (8 / ECMULT_CONST_GROUP_SIZE)
#  define ECMULT_CONST_BITS (ECMULT_CONST_GROUPS * ECMULT_CONST_GROUP_SIZE)
#else
/* Group size 4 or 5 appears optimal. */
#  ifndef ECMULT_CONST_GROUP_SIZE
#    define ECMULT_CONST_GROUP_SIZE 5
#  endif
#  define ECMULT_CONST_TABLE_SIZE (1L << (ECMULT_CONST_GROUP_SIZE - 1))
#    define ECMULT_CONST_GROUPS ((SATP_SC_BITS + ECMULT_CONST_GROUP_SIZE - 1) / ECMULT_CONST_GROUP_SIZE)
#  define ECMULT_CONST_BITS (ECMULT_CONST_GROUPS * ECMULT_CONST_GROUP_SIZE)
#endif

/* Given a table 'pre' with odd multiples of a point, put in r the signed-bit multiplication of n with that point.
 *
 * If ECMULT_CONST_GROUP_SIZE is l, pre contains 2^(l-1) entries [1*P, 3*P, ..., (2^l - 1)*P],
 * and n is an l-bit integer whose bits are interpreted as signs (+1 or -1) of powers of two.
 */
#define ECMULT_CONST_TABLE_GET_GE(r, pre, n) do { \
    unsigned int m = 0; \
    /* If the top bit of n is 0, we want the negation. */ \
    volatile unsigned int negative = ((n) >> (ECMULT_CONST_GROUP_SIZE - 1)) ^ 1U; \
    unsigned int index = ((0U - negative) ^ (n)) & ((1U << (ECMULT_CONST_GROUP_SIZE - 1)) - 1U); \
    secp256k1_fe neg_y; \
    VERIFY_CHECK((n) < (1U << ECMULT_CONST_GROUP_SIZE)); \
    VERIFY_CHECK(index < (1U << (ECMULT_CONST_GROUP_SIZE - 1))); \
    /* Unconditionally set r->x = (pre)[0].x and r->y = (pre)[0].y to ensure r is initialized. */ \
    secp256k1_ge_set_xy((r), &(pre)[m].x, &(pre)[m].y); \
    for (m = 1; m < ECMULT_CONST_TABLE_SIZE; m++) { \
        /* Constant-time table lookup via cmov to avoid secret-dependent indexing. */ \
        secp256k1_fe_cmov(&(r)->x, &(pre)[m].x, m == index); \
        secp256k1_fe_cmov(&(r)->y, &(pre)[m].y, m == index); \
    } \
    secp256k1_fe_negate(&neg_y, &(r)->y, 1); \
    secp256k1_fe_cmov(&(r)->y, &neg_y, (int)negative); \
    secp256k1_fe_clear(&neg_y); \
} while (0)

/* Precomputed K = 2^ECMULT_CONST_BITS - 1 (mod n). */
#if defined(EXHAUSTIVE_TEST_ORDER)
static const secp256k1_scalar secp256k1_ecmult_const_K =
    (((1U << ECMULT_CONST_BITS) - 1U) % EXHAUSTIVE_TEST_ORDER);
#elif SATP_CURVE == 521
#  if ECMULT_CONST_BITS == 521
static const secp256k1_scalar secp256k1_ecmult_const_K = {SATP_ECMULT_CONST_K_521};
#  elif ECMULT_CONST_BITS == 522
static const secp256k1_scalar secp256k1_ecmult_const_K = {SATP_ECMULT_CONST_K_522};
#  elif ECMULT_CONST_BITS == 524
static const secp256k1_scalar secp256k1_ecmult_const_K = {SATP_ECMULT_CONST_K_524};
#  elif ECMULT_CONST_BITS == 525
static const secp256k1_scalar secp256k1_ecmult_const_K = {SATP_ECMULT_CONST_K_525};
#  else
#    error "Unknown ECMULT_CONST_BITS for satp521d1"
#  endif
#else
#  error "ecmult_const_impl.h needs SATP_CURVE 521"
#endif

static void secp256k1_ecmult_const(secp256k1_gej *r, const secp256k1_ge *a, const secp256k1_scalar *q) {
    /* Mike Hamburg's signed-digit comb (https://eprint.iacr.org/2012/309,
     * Section 3.3) without an endomorphism. Let l = ECMULT_CONST_BITS >= BITS.
     * For v in [0, 2^l) with bits v_i, sum_i (2*v_i - 1) * 2^i = 2v + 1 - 2^l, so
     *   v = (q + K) / 2 (mod n), K = 2^l - 1 (mod n)
     * gives C_l(v, A) = (2v + 1 - 2^l) * A = q * A. v < n < 2^l, so every group of
     * ECMULT_CONST_GROUP_SIZE bits of v selects an odd multiple +-(2j + 1) * A,
     * j < 2^(GROUP_SIZE - 1), by a constant-time table scan.
     *
     * The table is in true affine coordinates (upstream's a = 0 code uses the
     * "global Z" isomorphic curve instead, where a = -3 doublings would be
     * wrong). It
     * depends only on the public point, so it is computed with a variable-time
     * inversion. The scalar is handled in constant time: GROUPS - 1 runs of
     * GROUP_SIZE doublings and 2 * GROUPS - 1 table scans and additions
     * (secp256k1_gej_add_ge, which handles r == +-t without branches). */
    secp256k1_scalar s;
    secp256k1_ge pre_a[ECMULT_CONST_TABLE_SIZE];
    secp256k1_fe zr[ECMULT_CONST_TABLE_SIZE];
    secp256k1_fe global_z;
    secp256k1_gej aj;
    int group;

    if (secp256k1_ge_is_infinity(a)) {
        secp256k1_gej_set_infinity(r);
        return;
    }

    /* s = (q + K) / 2. */
    secp256k1_scalar_add(&s, q, &secp256k1_ecmult_const_K);
    secp256k1_scalar_half(&s, &s);

    /* Odd multiples of A in true affine coordinates (single backward pass,
     * constant-time inversion so timing does not leak information about A). */
    secp256k1_gej_set_ge(&aj, a);
    secp256k1_ecmult_odd_multiples_table(ECMULT_CONST_TABLE_SIZE, pre_a, zr, &global_z, &aj);
    secp256k1_fe_inv(&global_z, &global_z);
    satp_ge_table_set_globalz_inv(ECMULT_CONST_TABLE_SIZE, pre_a, zr, &global_z);

    for (group = ECMULT_CONST_GROUPS - 1; group >= 0; --group) {
        /* get_bits_var is constant-time in the scalar, variable only in offset/count. */
        unsigned int bits = secp256k1_scalar_get_bits_var(&s, (unsigned int)(group * ECMULT_CONST_GROUP_SIZE), ECMULT_CONST_GROUP_SIZE);
        secp256k1_ge t;
        int j;

        ECMULT_CONST_TABLE_GET_GE(&t, pre_a, bits);
        if (group == ECMULT_CONST_GROUPS - 1) {
            secp256k1_gej_set_ge(r, &t);
        } else {
            for (j = 0; j < ECMULT_CONST_GROUP_SIZE; ++j) {
                secp256k1_gej_double(r, r);
            }
            secp256k1_gej_add_ge(r, r, &t);
        }
        secp256k1_ge_clear(&t);
    }

    secp256k1_scalar_clear(&s);
}

#endif /* SECP256K1_ECMULT_CONST_IMPL_H */
