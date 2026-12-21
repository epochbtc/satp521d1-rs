/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_CURVE_H
#define SATP_CURVE_H

#include "util.h"

/* Selects the generated curve header. Each translation unit is compiled for
 * one curve: SATP_CURVE=521 (satp521d1), or 256 (secp256k1, field and scalar
 * only, for cross-checking the generic code against upstream). */
#if SATP_CURVE == 521
#include "curves/satp521d1.h"
#define SATP_FE_MUL_HEADER "curves/satp521d1_field_mul.h"
#elif SATP_CURVE == 256
#include "curves/secp256k1.h"
#define SATP_FE_MUL_HEADER "curves/secp256k1_field_mul.h"
#else
#error "Define SATP_CURVE as 521 (or 256 for the secp256k1 field cross-check)"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define SATP_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define SATP_NOINLINE __declspec(noinline)
#else
#define SATP_NOINLINE
#endif

#endif /* SATP_CURVE_H */
