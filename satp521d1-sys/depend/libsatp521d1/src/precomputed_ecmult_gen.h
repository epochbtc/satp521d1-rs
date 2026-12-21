/*********************************************************************************
 * Copyright (c) 2013, 2014, 2015, 2021 Thomas Daede, Cory Fields, Pieter Wuille *
 * Distributed under the MIT software license, see the accompanying              *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.          *
 *********************************************************************************/

#ifndef SECP256K1_PRECOMPUTED_ECMULT_GEN_H
#define SECP256K1_PRECOMPUTED_ECMULT_GEN_H

#ifdef __cplusplus
extern "C" {
#endif

#include "curve.h"
#include "group.h"
#include "ecmult_gen.h"
#include "util_local_visibility.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
static secp256k1_ge_storage satp_ecmult_gen_prec_table[COMB_BLOCKS][COMB_POINTS];
#else
#  if SATP_CURVE == 521
#    define satp_ecmult_gen_prec_table satp521d1_ecmult_gen_prec_table
#  else
#    error "precomputed_ecmult_gen.h needs SATP_CURVE 521"
#  endif
SECP256K1_LOCAL_VAR const secp256k1_ge_storage satp_ecmult_gen_prec_table[COMB_BLOCKS][COMB_POINTS];
#endif /* defined(EXHAUSTIVE_TEST_ORDER) */

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_PRECOMPUTED_ECMULT_GEN_H */
