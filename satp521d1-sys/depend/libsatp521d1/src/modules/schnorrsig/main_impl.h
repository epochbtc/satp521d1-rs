/***********************************************************************
 * Copyright (c) 2018-2020 Andrew Poelstra, Jonas Nick                 *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SATP_MODULE_SCHNORRSIG_MAIN_H
#define SATP_MODULE_SCHNORRSIG_MAIN_H

#ifndef ENABLE_MODULE_EXTRAKEYS
# error "schnorrsig module requires ENABLE_MODULE_EXTRAKEYS"
#endif

#if SATP_CURVE == 521
#include "../../../include/satp521d1_schnorrsig.h"
#define SATP_NONCE_FUNCTION_HARDENED satp521d1_nonce_function_hardened
#define SATP_SCHNORRSIG_EXTRAPARAMS satp521d1_schnorrsig_extraparams
#define SATP_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC
#else
#error "schnorrsig requires SATP_CURVE 521"
#endif

static const unsigned char satp_schnorr_aux_tag[] = SATP_NAME "/aux";
static const unsigned char satp_schnorr_nonce_algo[] = SATP_NAME "/nonce";
static const unsigned char schnorrsig_extraparams_magic[4] = SATP_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT;

/* Precomputed SHA-256 midstates after the 64-byte tag block
 * SHA256(t) || SHA256(t) for t = SATP_NAME "/<tag>/0", "/1" and "/2", one
 * per hash_wide piece (written by tools/gen_curve.py into the curve header). */
static const uint32_t satp_midstate_aux[SATP_HASH_WIDE_PIECES][8] = SATP_SCHNORR_MIDSTATE_AUX;
static const uint32_t satp_midstate_nonce[SATP_HASH_WIDE_PIECES][8] = SATP_SCHNORR_MIDSTATE_NONCE;
static const uint32_t satp_midstate_challenge[SATP_HASH_WIDE_PIECES][8] = SATP_SCHNORR_MIDSTATE_CHALLENGE;

static int nonce_function_bkschnorr_impl(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *nonce,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key,
    const unsigned char *pk,
    const unsigned char *algo,
    size_t algolen,
    void *data
) {
    static const unsigned char zero_aux[32] = { 0 };
    unsigned char mask[SATP_L];
    unsigned char masked_key[SATP_L];
    const unsigned char *aux_piece;
    size_t aux_len = 32;
    const unsigned char *piece[3];
    size_t len[3];
    size_t i;

    STATIC_ASSERT(SATP_SC_BITS == 8 * SATP_L - SATP_SPARE_BITS);

    if (nonce == NULL || key == NULL || pk == NULL) {
        return 0;
    }
    if (algo == NULL || algolen == 0) {
        return 0;
    }
    if (msg == NULL && msglen != 0) {
        return 0;
    }

    aux_piece = (data != NULL) ? (const unsigned char *)data : zero_aux;
    satp_hash_wide_midstate(hash_ctx, mask, satp_midstate_aux, &aux_piece, &aux_len, 1);
    for (i = 0; i < SATP_L; i++) {
        masked_key[i] = (unsigned char)(key[i] ^ mask[i]);
    }

    piece[0] = masked_key; len[0] = SATP_L;
    piece[1] = pk;         len[1] = SATP_L;
    piece[2] = msg;        len[2] = msglen;
    if (algolen == sizeof(satp_schnorr_nonce_algo) - 1 &&
        memcmp(algo, satp_schnorr_nonce_algo, algolen) == 0) {
        satp_hash_wide_midstate(hash_ctx, nonce, satp_midstate_nonce,
                                piece, len, msglen ? 3 : 2);
    } else {
        satp_hash_wide(hash_ctx, nonce, algo, algolen, piece, len, msglen ? 3 : 2);
    }
    /* Mask to SATP_SC_BITS bits to match bip-bk-schnorr hash_to_scalar (the
     * top seven bits are cleared). The curve order satisfies
     * 2^SATP_SC_BITS - n < 2^260, so reducing mod n has statistical bias
     * < 2^-260. The SATP_SC_BITS bits come from three independent tagged
     * SHA-256 outputs of the full input, never from a single hash shorter
     * than the scalar. */
    nonce[0] &= SATP_TOP_BYTE_MASK;

    secp256k1_memclear_explicit(mask, sizeof(mask));
    secp256k1_memclear_explicit(masked_key, sizeof(masked_key));
    return 1;
}

static int nonce_function_bkschnorr(
    unsigned char *nonce,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key,
    const unsigned char *pk,
    const unsigned char *algo,
    size_t algolen,
    void *data
) {
    return nonce_function_bkschnorr_impl(
        secp256k1_get_hash_context(SATP_FN(context_static)),
        nonce, msg, msglen, key, pk, algo, algolen, data
    );
}

const SATP_NONCE_FUNCTION_HARDENED SATP_FN(nonce_function_bkschnorr) = nonce_function_bkschnorr;

/* hash_to_scalar("challenge", r || pk || msg): first L bytes of three BIP340
 * tagged SHA-256 hashes (SATP_NAME "/challenge/0", "/1" and "/2"), masked to
 * SATP_SC_BITS bits, reduced mod n. */
static void satp_schnorrsig_challenge(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_scalar *e,
    const unsigned char *r,
    const unsigned char *pk,
    const unsigned char *msg,
    size_t msglen
) {
    const unsigned char *piece[3];
    size_t len[3];
    unsigned char buf[SATP_L];

    STATIC_ASSERT(SATP_SC_BITS == 8 * SATP_L - SATP_SPARE_BITS);
    piece[0] = r;   len[0] = SATP_L;
    piece[1] = pk;  len[1] = SATP_L;
    piece[2] = msg; len[2] = msglen;
    satp_hash_wide_midstate(hash_ctx, buf, satp_midstate_challenge,
                            piece, len, msglen ? 3 : 2);
    buf[0] &= SATP_TOP_BYTE_MASK;
    secp256k1_scalar_set_bytes(e, buf, NULL);
}

static int satp_schnorrsig_sign_internal(
    const SATP_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const SATP_KEYPAIR *keypair,
    SATP_NONCE_FUNCTION_HARDENED noncefp,
    void *ndata
) {
    secp256k1_scalar sk;
    secp256k1_scalar e;
    secp256k1_scalar k;
    secp256k1_ge pk;
    secp256k1_ge r;
    unsigned char nonce[SATP_L] = { 0 };
    unsigned char pk_buf[SATP_L];
    unsigned char seckey[SATP_L];
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(sig != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(keypair != NULL);

    ret &= secp256k1_keypair_load(ctx, &sk, &pk, keypair);

    /* Full xy public key: no even-y negation of sk or pk. */
    secp256k1_scalar_get_bytes(seckey, &sk);
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_buf);

    /* Compute nonce. */
    if (noncefp == NULL || noncefp == SATP_FN(nonce_function_bkschnorr)) {
        ret &= nonce_function_bkschnorr_impl(
            secp256k1_get_hash_context(ctx), nonce, msg, msglen, seckey, pk_buf,
            satp_schnorr_nonce_algo, sizeof(satp_schnorr_nonce_algo) - 1, ndata
        );
    } else {
        /* Fill with a non-zero sentinel before invoking a custom noncefp so we
         * catch (in constant time) a 32-byte callback that leaves either
         * [0, SATP_L - 32) or [32, SATP_L) untouched, or a callback that leaves
         * either 32-byte half [0, 32) or [SATP_L - 32, SATP_L) all zero. */
        const unsigned char sentinel = 0xA5;
        int sentinel_ok, hi_ok, lo_ok;

        memset(nonce, sentinel, sizeof(nonce));
        ret &= !!noncefp(
            nonce, msg, msglen, seckey, pk_buf,
            satp_schnorr_nonce_algo, sizeof(satp_schnorr_nonce_algo) - 1, ndata
        );
        sentinel_ok = satp_custom_nonce_sentinel_ok_ct(nonce, sentinel);
        hi_ok = !secp256k1_is_zero_array(nonce, 32);
        lo_ok = !secp256k1_is_zero_array(nonce + SATP_L - 32, 32);
        ret &= sentinel_ok & hi_ok & lo_ok;
    }

    secp256k1_scalar_set_bytes(&k, nonce, NULL);
    ret &= !secp256k1_scalar_is_zero(&k);
    secp256k1_scalar_cmov(&k, &secp256k1_scalar_one, !ret);

    secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r, &k);

    /* Declassify R before serializing it; R is public (the first half of sig).
     * Unlike BIP-340, bip-bk-schnorr encodes full (x, y-parity) so k is not
     * negated for odd R.y. */
    secp256k1_declassify(ctx, &r, sizeof(r));
    secp256k1_eckey_pubkey_serialize_compressed(&r, &sig[0]);

    satp_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, &sig[0], pk_buf, msg, msglen);
    secp256k1_scalar_mul(&e, &e, &sk);
    secp256k1_scalar_add(&e, &e, &k);
    secp256k1_scalar_get_bytes(&sig[SATP_L], &e);

    /* Note: omits BIP 340's final post-sign Verify step, as upstream
     * libsecp256k1 does; callers needing fault-attack protection can verify sig. */
    secp256k1_memczero(sig, 2 * SATP_L, !ret);
    secp256k1_scalar_clear(&k);
    secp256k1_scalar_clear(&sk);
    secp256k1_scalar_clear(&e);
    secp256k1_ge_clear(&r);
    secp256k1_memclear_explicit(seckey, sizeof(seckey));
    secp256k1_memclear_explicit(nonce, sizeof(nonce));

    return ret;
}

int SATP_FN(schnorrsig_sign32)(
    const SATP_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg32,
    const SATP_KEYPAIR *keypair,
    const unsigned char *aux_rand32
) {
    /* Cast away const from aux_rand32; the default nonce function does not modify it. */
    return satp_schnorrsig_sign_internal(
        ctx, sig, msg32, 32, keypair, SATP_FN(nonce_function_bkschnorr), (unsigned char *)aux_rand32
    );
}

int SATP_FN(schnorrsig_sign_custom)(
    const SATP_CONTEXT *ctx,
    unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const SATP_KEYPAIR *keypair,
    SATP_SCHNORRSIG_EXTRAPARAMS *extraparams
) {
    SATP_NONCE_FUNCTION_HARDENED noncefp = NULL;
    void *ndata = NULL;

    VERIFY_CHECK(ctx != NULL);
    if (extraparams != NULL) {
        ARG_CHECK(memcmp(
            extraparams->magic, schnorrsig_extraparams_magic, sizeof(extraparams->magic)
        ) == 0);
        noncefp = extraparams->noncefp;
        ndata = extraparams->ndata;
    }
    return satp_schnorrsig_sign_internal(ctx, sig, msg, msglen, keypair, noncefp, ndata);
}

/* Verification without the square root: R' = s*G - e*P with one Strauss
 * ecmult. Since G and P are valid curve points, R' is on the curve (and in the
 * subgroup), so matching x(R') == rx and parity(y(R')) == r_odd is equivalent
 * to decoding R and checking R' == R. Used when the 2D path below does not
 * apply (e == 0, or no half-GCD pair). */
static int satp_schnorr_verify_full(
    const secp256k1_fe *rx,
    int r_odd,
    const secp256k1_ge *pk,
    const secp256k1_scalar *e_in,
    const secp256k1_scalar *s
) {
    secp256k1_scalar e;
    secp256k1_gej pkj, rj;
    secp256k1_fe zinv, z2, z3, ry;

    secp256k1_scalar_negate(&e, e_in);
    secp256k1_gej_set_ge(&pkj, pk);
    secp256k1_ecmult(&rj, &pkj, &e, s);
    if (secp256k1_gej_is_infinity(&rj)) {
        return 0;
    }
    if (!secp256k1_gej_eq_x_var(rx, &rj)) {
        return 0;
    }
    secp256k1_fe_inv_var(&zinv, &rj.z);
    satp_fe_sqr_low(&z2, &zinv);
    satp_fe_mul_low(&z3, &z2, &zinv);
    satp_fe_mul_low(&ry, &z3, &rj.y);
    secp256k1_fe_normalize_var(&ry);
    return secp256k1_fe_is_odd(&ry) == r_odd;
}

/* 2D verification (Antipa, Brown, Gallant, Lambert, Struik, Vanstone, "Accelerated
 * verification of ECDSA signatures", SAC 2005), as libsecp521r1 does it.
 *
 * Decode R from (rx, r_odd); if rx is not the x-coordinate of a curve point no
 * R' can match, so the signature is invalid either way. Find u, v of at most
 * SPLIT_G bits with v*e == su*u (mod n), su = +-1. Then
 *     v*(R - s*G + e*P) = v*R + su*u*P - (v*s)*G,
 * and since n is prime and 0 < v < n, the left side is the point at infinity
 * exactly when R == s*G - e*P, which is the full check (R is a decoded point,
 * so that R' is never infinity). The right side needs about SPLIT_G doublings
 * instead of 521: v and u are half width, and v*s is split across the G and
 * 2^SPLIT_G*G tables. The cost is one square root for R. */
static SATP_NOINLINE int satp_schnorr_verify_xo(
    const secp256k1_fe *rx,
    int r_odd,
    const secp256k1_ge *pk,
    const secp256k1_scalar *e,
    const secp256k1_scalar *s
) {
#ifndef EXHAUSTIVE_TEST_ORDER
    secp256k1_scalar u, v, w;
    int u_neg;

    if (secp256k1_scalar_half_gcd(&u, &u_neg, &v, e)) {
        secp256k1_ge r, pkeff;
        secp256k1_gej pts[2], rj;
        secp256k1_scalar sc[2];
        secp256k1_fe aux[2 * ECMULT_TABLE_SIZE(WINDOW_A)];
        secp256k1_ge pre_a[2 * ECMULT_TABLE_SIZE(WINDOW_A)];
        struct secp256k1_strauss_point_state ps[2];
        struct secp256k1_strauss_state state;

        if (!secp256k1_ge_set_xo_var(&r, rx, r_odd)) {
            return 0;
        }
        pkeff = *pk;
        if (u_neg) {
            secp256k1_ge_neg(&pkeff, pk);
        }
        secp256k1_scalar_mul(&w, &v, s);
        secp256k1_scalar_negate(&w, &w);
        secp256k1_gej_set_ge(&pts[0], &r);
        secp256k1_gej_set_ge(&pts[1], &pkeff);
        sc[0] = v;
        sc[1] = u;
        state.aux = aux;
        state.pre_a = pre_a;
        state.ps = ps;
        secp256k1_ecmult_strauss_wnaf(&state, &rj, 2, pts, sc, &w);
        return secp256k1_gej_is_infinity(&rj);
    }
#endif
    return satp_schnorr_verify_full(rx, r_odd, pk, e, s);
}

static SATP_NOINLINE int satp_schnorr_verify_2d(
    const secp256k1_ge *rge,
    const secp256k1_ge *pk,
    const secp256k1_scalar *e_in,
    const secp256k1_scalar *s
) {
    secp256k1_fe rx = rge->x;
    secp256k1_fe ry = rge->y;
    secp256k1_fe_normalize_var(&rx);
    secp256k1_fe_normalize_var(&ry);
    return satp_schnorr_verify_xo(&rx, secp256k1_fe_is_odd(&ry), pk, e_in, s);
}

int SATP_FN(schnorrsig_verify)(
    const SATP_CONTEXT *ctx,
    const unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const SATP_PUBKEY *pubkey
) {
    secp256k1_scalar s, e;
    secp256k1_ge pk;
    secp256k1_fe rx;
    unsigned char rbuf[SATP_L];
    unsigned char pk_enc[SATP_L];
    int over, r_odd;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(pubkey != NULL);

    secp256k1_scalar_set_bytes(&s, sig + SATP_L, &over);
    if (over) {
        return 0;
    }
    r_odd = sig[0] >> 7;
    memcpy(rbuf, sig, SATP_L);
    rbuf[0] &= 0x7f;
    if (!secp256k1_fe_set_bytes_limit(&rx, rbuf)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_enc);

    satp_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, sig, pk_enc, msg, msglen);

    return satp_schnorr_verify_xo(&rx, r_odd, &pk, &e, &s);
}

#endif /* SATP_MODULE_SCHNORRSIG_MAIN_H */
