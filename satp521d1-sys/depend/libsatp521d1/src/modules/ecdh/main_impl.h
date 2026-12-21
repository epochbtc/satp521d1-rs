/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_MODULE_ECDH_MAIN_H
#define SATP_MODULE_ECDH_MAIN_H

#if SATP_CURVE == 521
#include "../../../include/satp521d1_ecdh.h"
#define SATP_ECDH_HASH_FUNCTION satp521d1_ecdh_hash_function
#else
#error "ecdh requires SATP_CURVE 521"
#endif

/* SHA-512 of the compressed point (64-byte output). The public name follows
 * the hash. The internal names keep "sha256" so the code below is shared. */
#define ecdh_hash_function_sha256_impl ecdh_hash_function_sha512_impl
#define ecdh_hash_function_sha256 ecdh_hash_function_sha512
#define SATP_ECDH_HASH_FN_PUBLIC SATP_FN(ecdh_hash_function_sha512)

static int ecdh_hash_function_sha256_impl(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *output,
    const unsigned char *x,
    const unsigned char *y,
    void *data
) {
    unsigned char comp[SATP_L];
    satp_sha512 sha;
    (void)hash_ctx;
    (void)data;

    /* Hash the bip-bk-curves compressed public key encoding (x big-endian
     * with y parity in bit 7 of byte 0). */
    memcpy(comp, x, SATP_L);
    comp[0] = (unsigned char)((comp[0] & 0x7f) | ((y[SATP_L - 1] & 0x01) << 7));

    satp_sha512_initialize(&sha);
    satp_sha512_write(&sha, comp, SATP_L);
    satp_sha512_finalize(&sha, output);
    satp_sha512_clear(&sha);
    secp256k1_memclear_explicit(comp, sizeof(comp));

    return 1;
}

static int ecdh_hash_function_sha256(
    unsigned char *output,
    const unsigned char *x,
    const unsigned char *y,
    void *data
) {
    return ecdh_hash_function_sha256_impl(
        secp256k1_get_hash_context(SATP_FN(context_static)), output, x, y, data
    );
}

const SATP_ECDH_HASH_FUNCTION SATP_ECDH_HASH_FN_PUBLIC = ecdh_hash_function_sha256;
const SATP_ECDH_HASH_FUNCTION SATP_FN(ecdh_hash_function_default) = ecdh_hash_function_sha256;

int SATP_FN(ecdh)(
    const SATP_CONTEXT *ctx,
    unsigned char *output,
    const SATP_PUBKEY *point,
    const unsigned char *scalar,
    SATP_ECDH_HASH_FUNCTION hashfp,
    void *data
) {
    int ret = 0;
    int overflow = 0;
    secp256k1_gej res;
    secp256k1_ge pt;
    secp256k1_scalar s;
    unsigned char x[SATP_L];
    unsigned char y[SATP_L];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(point != NULL);
    ARG_CHECK(scalar != NULL);

    if (!secp256k1_pubkey_load(ctx, &pt, point)) {
        return 0;
    }
    secp256k1_scalar_set_bytes(&s, scalar, &overflow);

    overflow |= secp256k1_scalar_is_zero(&s);
    secp256k1_scalar_cmov(&s, &secp256k1_scalar_one, overflow);

    secp256k1_ecmult_const(&res, &pt, &s);
    secp256k1_ge_set_gej(&pt, &res);

    /* Compute a hash of the point. */
    secp256k1_fe_normalize(&pt.x);
    secp256k1_fe_normalize(&pt.y);
    secp256k1_fe_get_bytes(x, &pt.x);
    secp256k1_fe_get_bytes(y, &pt.y);

    if (hashfp == NULL || hashfp == SATP_ECDH_HASH_FN_PUBLIC) {
        /* Use ctx-aware function by default. */
        ret = ecdh_hash_function_sha256_impl(secp256k1_get_hash_context(ctx), output, x, y, data);
    } else {
        ret = hashfp(output, x, y, data);
    }

    secp256k1_memclear_explicit(x, sizeof(x));
    secp256k1_memclear_explicit(y, sizeof(y));
    secp256k1_scalar_clear(&s);
    secp256k1_ge_clear(&pt);
    secp256k1_gej_clear(&res);

    return !!ret & !overflow;
}

#endif /* SATP_MODULE_ECDH_MAIN_H */
