/***********************************************************************
 * Copyright (c) 2020 Jonas Nick                                       *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_MODULE_EXTRAKEYS_MAIN_H
#define SATP_MODULE_EXTRAKEYS_MAIN_H

#if SATP_CURVE == 521
#include "../../../include/satp521d1_extrakeys.h"
#define SATP_KEYPAIR satp521d1_keypair
#else
#error "extrakeys requires SATP_CURVE 521"
#endif

static void secp256k1_keypair_save(SATP_KEYPAIR *keypair, const secp256k1_scalar *sk, secp256k1_ge *pk) {
    STATIC_ASSERT(sizeof(SATP_PUBKEY) == 2 * SATP_L);
    STATIC_ASSERT(sizeof(keypair->data) == 3 * SATP_L);
    secp256k1_scalar_get_bytes(&keypair->data[0], sk);
    secp256k1_pubkey_save((SATP_PUBKEY *)&keypair->data[SATP_L], pk);
}

static int secp256k1_keypair_seckey_load(const SATP_CONTEXT *ctx, secp256k1_scalar *sk, const SATP_KEYPAIR *keypair) {
    int ret;

    ret = secp256k1_scalar_set_bytes_seckey(sk, &keypair->data[0]);
    /* We can declassify ret here because sk is only zero if a keypair function
     * failed (which zeroes the keypair) and its return value is ignored. */
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    ARG_CHECK(ret);
    return ret;
}

/* Load a keypair into pk and sk (if non-NULL). This function declassifies pk
 * and ARG_CHECKs that the keypair is not invalid. It always initializes sk and
 * pk with dummy values on failure. */
static int secp256k1_keypair_load(const SATP_CONTEXT *ctx, secp256k1_scalar *sk, secp256k1_ge *pk, const SATP_KEYPAIR *keypair) {
    int ret;
    const SATP_PUBKEY *pubkey = (const SATP_PUBKEY *)&keypair->data[SATP_L];

    /* Need to declassify the pubkey because pubkey_load ARG_CHECKs if it's
     * invalid. */
    secp256k1_declassify(ctx, pubkey, sizeof(*pubkey));
    ret = secp256k1_pubkey_load(ctx, pk, pubkey);
    if (sk != NULL) {
        ret = ret && secp256k1_keypair_seckey_load(ctx, sk, keypair);
    }
    if (!ret) {
        *pk = secp256k1_ge_const_g;
        if (sk != NULL) {
            *sk = secp256k1_scalar_one;
        }
    }
    return ret;
}

int SATP_FN(keypair_create)(const SATP_CONTEXT *ctx, SATP_KEYPAIR *keypair, const unsigned char *seckey) {
    secp256k1_scalar sk;
    secp256k1_ge pk;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(keypair != NULL);
    memset(keypair, 0, sizeof(*keypair));
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &sk, &pk, seckey);
    secp256k1_keypair_save(keypair, &sk, &pk);
    secp256k1_memczero(keypair, sizeof(*keypair), !ret);

    secp256k1_scalar_clear(&sk);
    secp256k1_ge_clear(&pk);
    return ret;
}

int SATP_FN(keypair_sec)(const SATP_CONTEXT *ctx, unsigned char *seckey, const SATP_KEYPAIR *keypair) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    memset(seckey, 0, SATP_L);
    ARG_CHECK(keypair != NULL);

    memcpy(seckey, &keypair->data[0], SATP_L);
    return 1;
}

int SATP_FN(keypair_pub)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey, const SATP_KEYPAIR *keypair) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(keypair != NULL);

    memcpy(pubkey->data, &keypair->data[SATP_L], sizeof(*pubkey));
    return 1;
}

int SATP_FN(keypair_tweak_add)(const SATP_CONTEXT *ctx, SATP_KEYPAIR *keypair, const unsigned char *tweak) {
    secp256k1_ge pk;
    secp256k1_scalar sk;
    int ret, ret_sk, ret_pk;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(tweak != NULL);

    ret = secp256k1_keypair_load(ctx, &sk, &pk, keypair);
    memset(keypair, 0, sizeof(*keypair));

    /* Unlike secp256k1_keypair_xonly_tweak_add, the keys are full xy keys so
     * no even-y negation is performed. ret_sk depends only on tweak overflow
     * and whether sk + tweak == 0, which matches the public pubkey tweak
     * result for valid keypairs and is returned by this function. Declassify
     * ret_sk before combining with ret_pk so optimizers cannot branch on
     * secret ret_sk to skip or reorder the pubkey tweak. */
    ret_sk = secp256k1_ec_seckey_tweak_add_helper(&sk, tweak);
    secp256k1_declassify(ctx, &ret_sk, sizeof(ret_sk));
    ret_pk = secp256k1_ec_pubkey_tweak_add_helper(&pk, tweak);
    ret &= ret_sk;
    ret &= ret_pk;

    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        secp256k1_keypair_save(keypair, &sk, &pk);
    }

    secp256k1_scalar_clear(&sk);
    secp256k1_ge_clear(&pk);
    return ret;
}

#endif /* SATP_MODULE_EXTRAKEYS_MAIN_H */
