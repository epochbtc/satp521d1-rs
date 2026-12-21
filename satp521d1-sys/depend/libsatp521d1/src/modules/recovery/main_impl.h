/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_MODULE_RECOVERY_MAIN_H
#define SATP_MODULE_RECOVERY_MAIN_H

#if SATP_CURVE == 521
#include "../../../include/satp521d1_recovery.h"
#define SATP_ECDSA_RECOVERABLE_SIGNATURE satp521d1_ecdsa_recoverable_signature
#else
#error "recovery requires SATP_CURVE 521"
#endif

static void secp256k1_ecdsa_recoverable_signature_load(
    const SATP_CONTEXT *ctx,
    secp256k1_scalar *r,
    secp256k1_scalar *s,
    int *recid,
    const SATP_ECDSA_RECOVERABLE_SIGNATURE *sig
) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * SATP_L + 1);
    (void)ctx;
    secp256k1_scalar_set_bytes(r, &sig->data[0], NULL);
    secp256k1_scalar_set_bytes(s, &sig->data[SATP_L], NULL);
    *recid = sig->data[2 * SATP_L];
}

static void secp256k1_ecdsa_recoverable_signature_save(
    SATP_ECDSA_RECOVERABLE_SIGNATURE *sig,
    const secp256k1_scalar *r,
    const secp256k1_scalar *s,
    int recid
) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * SATP_L + 1);
    secp256k1_scalar_get_bytes(&sig->data[0], r);
    secp256k1_scalar_get_bytes(&sig->data[SATP_L], s);
    sig->data[2 * SATP_L] = (unsigned char)recid;
}

int SATP_FN(ecdsa_recoverable_signature_parse_compact)(
    const SATP_CONTEXT *ctx,
    SATP_ECDSA_RECOVERABLE_SIGNATURE *sig,
    const unsigned char *input,
    int recid
) {
    secp256k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);
    ARG_CHECK(recid >= 0 && recid <= 3);

    secp256k1_scalar_set_bytes(&r, &input[0], &overflow);
    ret &= !overflow;
    secp256k1_scalar_set_bytes(&s, &input[SATP_L], &overflow);
    ret &= !overflow;
    if (ret) {
        secp256k1_ecdsa_recoverable_signature_save(sig, &r, &s, recid);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int SATP_FN(ecdsa_recoverable_signature_serialize_compact)(
    const SATP_CONTEXT *ctx,
    unsigned char *output,
    int *recid,
    const SATP_ECDSA_RECOVERABLE_SIGNATURE *sig
) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(recid != NULL);

    secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, recid, sig);
    secp256k1_scalar_get_bytes(&output[0], &r);
    secp256k1_scalar_get_bytes(&output[SATP_L], &s);
    return 1;
}

int SATP_FN(ecdsa_recoverable_signature_convert)(
    const SATP_CONTEXT *ctx,
    SATP_ECDSA_SIGNATURE *sig,
    const SATP_ECDSA_RECOVERABLE_SIGNATURE *sigin
) {
    secp256k1_scalar r, s;
    int recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(sigin != NULL);

    secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, sigin);
    secp256k1_ecdsa_signature_save(sig, &r, &s);
    return 1;
}

static int secp256k1_ecdsa_sig_recover(
    const secp256k1_scalar *sigr,
    const secp256k1_scalar *sigs,
    secp256k1_ge *pubkey,
    const secp256k1_scalar *message,
    int recid
) {
    unsigned char brx[SATP_L];
    secp256k1_fe fx;
    secp256k1_ge x;
    secp256k1_gej xj;
    secp256k1_scalar rn, u1, u2;
    secp256k1_gej qj;
    int r;

    if (secp256k1_scalar_is_zero(sigr) || secp256k1_scalar_is_zero(sigs)) {
        return 0;
    }

    secp256k1_scalar_get_bytes(brx, sigr);
    r = secp256k1_fe_set_bytes_limit(&fx, brx);
    (void)r;
    VERIFY_CHECK(r); /* brx comes from a scalar (< n < p). */
    if (recid & 2) {
        if (secp256k1_fe_cmp_var(&fx, &secp256k1_ecdsa_const_p_minus_order) >= 0) {
            return 0;
        }
        secp256k1_fe_add(&fx, &secp256k1_ecdsa_const_order_as_fe);
        secp256k1_fe_normalize_var(&fx);
    }
    if (!secp256k1_ge_set_xo_var(&x, &fx, recid & 1)) {
        return 0;
    }
    secp256k1_gej_set_ge(&xj, &x);
    secp256k1_scalar_inverse_var(&rn, sigr);
    secp256k1_scalar_mul(&u1, &rn, message);
    secp256k1_scalar_negate(&u1, &u1);
    secp256k1_scalar_mul(&u2, &rn, sigs);
    secp256k1_ecmult(&qj, &xj, &u2, &u1);
    secp256k1_ge_set_gej_var(pubkey, &qj);
    return !secp256k1_gej_is_infinity(&qj);
}

int SATP_FN(ecdsa_sign_recoverable)(
    const SATP_CONTEXT *ctx,
    SATP_ECDSA_RECOVERABLE_SIGNATURE *signature,
    const unsigned char *msghash,
    const unsigned char *seckey,
    SATP_NONCE_FUNCTION noncefp,
    const void *noncedata
) {
    secp256k1_scalar r, s;
    int ret, recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ecdsa_sign_inner(ctx, &r, &s, &recid, msghash, seckey, noncefp, noncedata);
    secp256k1_ecdsa_recoverable_signature_save(signature, &r, &s, recid);
    return ret;
}

int SATP_FN(ecdsa_recover)(
    const SATP_CONTEXT *ctx,
    SATP_PUBKEY *pubkey,
    const SATP_ECDSA_RECOVERABLE_SIGNATURE *signature,
    const unsigned char *msghash
) {
    secp256k1_ge q;
    secp256k1_scalar r, s;
    secp256k1_scalar m;
    unsigned char m_trunc[SATP_L];
    int recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(pubkey != NULL);

    secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, signature);
    ARG_CHECK(recid >= 0 && recid < 4);
    satp_ecdsa_msg_bits2int(m_trunc, msghash);
    secp256k1_scalar_set_bytes(&m, m_trunc, NULL);
    if (secp256k1_ecdsa_sig_recover(&r, &s, &q, &m, recid)) {
        secp256k1_pubkey_save(pubkey, &q);
        return 1;
    } else {
        memset(pubkey, 0, sizeof(*pubkey));
        return 0;
    }
}

#endif /* SATP_MODULE_RECOVERY_MAIN_H */
