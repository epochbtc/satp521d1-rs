/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* The public API of the curve. Include after defining SATP_CURVE (521);
 * satp521d1.c, test_verify.c, and ctime_tests.c include it. Every internal
 * function is static, and precomputed table objects use curve-prefixed
 * symbols with hidden visibility (SECP256K1_LOCAL_VAR) so satp521d1 and
 * upstream libsecp256k1 can be linked together. */

#ifndef SATP_IMPL_H
#define SATP_IMPL_H

#if defined(__cplusplus) && !defined(SECP256K1_CPLUSPLUS_TEST_OVERRIDE)
#error Trying to compile a C project with a C++ compiler.
#endif

#define SECP256K1_BUILD

#if SATP_CURVE == 521
#define SATP521D1_BUILD
#include "../include/satp521d1.h"
#include "../include/satp521d1_preallocated.h"
#ifdef SATP521D1_NO_BUILD
# error "satp521d1.h processed without SATP521D1_BUILD defined while building satp521d1.c"
#endif
#define SATP_FN(x) satp521d1_##x
#define SATP_CONTEXT_STRUCT satp521d1_context_struct
#define SATP_CONTEXT satp521d1_context
#define SATP_PUBKEY satp521d1_pubkey
#define SATP_ECDSA_SIGNATURE satp521d1_ecdsa_signature
#define SATP_NONCE_FUNCTION satp521d1_nonce_function
#define SATP_SHA256_COMPRESSION_FUNCTION satp521d1_sha256_compression_function
#define SATP_FLAGS_TYPE_MASK SATP521D1_FLAGS_TYPE_MASK
#define SATP_FLAGS_TYPE_CONTEXT SATP521D1_FLAGS_TYPE_CONTEXT
#define SATP_FLAGS_TYPE_COMPRESSION SATP521D1_FLAGS_TYPE_COMPRESSION
#define SATP_FLAGS_BIT_CONTEXT_VERIFY SATP521D1_FLAGS_BIT_CONTEXT_VERIFY
#define SATP_FLAGS_BIT_CONTEXT_SIGN SATP521D1_FLAGS_BIT_CONTEXT_SIGN
#define SATP_FLAGS_BIT_CONTEXT_DECLASSIFY SATP521D1_FLAGS_BIT_CONTEXT_DECLASSIFY
#define SATP_FLAGS_BIT_COMPRESSION SATP521D1_FLAGS_BIT_COMPRESSION
#define SATP_EC_COMPRESSED SATP521D1_EC_COMPRESSED
#define SATP_EC_UNCOMPRESSED SATP521D1_EC_UNCOMPRESSED
#define SATP_NAME "SATP521D1"
#else
#error "satp521d1_impl.h needs SATP_CURVE 521"
#endif

#include <string.h>

#include "assumptions.h"
#include "curve.h"
#include "checkmem.h"
#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "scratch.h"
#include "scratch_impl.h"
#include "ecmult_impl.h"
#include "ecmult_gen_impl.h"
#include "ecmult_const_impl.h"
#include "eckey_impl.h"
#include "ecdsa_impl.h"
#include "selftest.h"
#include "hsort_impl.h"

#if !defined(SATP_FIELD_H) || !defined(SATP_SCALAR_H) || !defined(SATP_GROUP_H) || !defined(SATP_ECMULT_H) || !defined(SATP_SCRATCH_H)
#error "src must precede ../src in the include search path (-Isrc -I../src)"
#endif

#define SATP_L SATP_FE_BYTES

/* Mask for byte 0 of a SATP_L-byte big-endian hash output that keeps the low
 * SATP_SC_BITS bits (hash_to_scalar): 0x01 for satp521d1. */
#define SATP_TOP_BYTE_MASK ((unsigned char)(0xff >> SATP_SPARE_BITS))

/* satp521d1: BIP340 tagged SHA-256 for the Schnorr, MuSig2 and Silent
 * Payments hashes (hash_wide, below); SHA-512 for ECDSA (RFC 6979 with
 * HMAC-SHA512), ECDH and the public tagged_sha512. The SHA-256 context
 * (secp256k1_hash_ctx) also drives ecmult_gen blinding. */
#include "hash512_impl.h"
/* Length of a single tagged hash (SHA-256), e.g. the MuSig2 key list hash. */
#define SATP_HASH_BYTES 32
typedef satp_rfc6979_hmac_sha512 satp_rfc6979;
#define satp_rfc6979_initialize(hash_ctx, rng, key, keylen) ((void)(hash_ctx), satp_rfc6979_hmac_sha512_initialize(rng, key, keylen))
#define satp_rfc6979_generate(hash_ctx, rng, out, outlen) ((void)(hash_ctx), satp_rfc6979_hmac_sha512_generate(rng, out, outlen))
#define satp_rfc6979_finalize(rng) satp_rfc6979_hmac_sha512_finalize(rng)
#define satp_rfc6979_clear(rng) satp_rfc6979_hmac_sha512_clear(rng)

/* SEC1 section 4.1.3 / FIPS 186 / RFC 6979 section 2.3.2 bits2int for
 * qlen = SATP_SC_BITS on an 8*SATP_L-bit big-endian input: take the leftmost
 * qlen bits (logical right shift by 8*SATP_L - qlen = SATP_SPARE_BITS = 7 bits).
 * Constant-time; works in-place. */
static void satp_bits2int_bytes(unsigned char *out, const unsigned char *in) {
    size_t i;
    STATIC_ASSERT(SATP_SC_BITS == 8 * SATP_L - SATP_SPARE_BITS && SATP_SPARE_BITS >= 1 && SATP_SPARE_BITS <= 7);
    for (i = SATP_L - 1; i > 0; i--) {
        out[i] = (unsigned char)((in[i] >> SATP_SPARE_BITS) | (in[i - 1] << (8 - SATP_SPARE_BITS)));
    }
    out[0] = (unsigned char)(in[0] >> SATP_SPARE_BITS);
}

/* bits2int of the SATP_ECDSA_MSG_BYTES-byte ECDSA message, as SATP_L big-endian
 * bytes. The 64-byte message is shorter than qlen = 521 bits, so it is used
 * as is (RFC 6979 2.3.2: no truncation when blen <= qlen). */
static void satp_ecdsa_msg_bits2int(unsigned char *out, const unsigned char *msg) {
#if 8 * SATP_ECDSA_MSG_BYTES > SATP_SC_BITS
    STATIC_ASSERT(SATP_ECDSA_MSG_BYTES == SATP_L);
    satp_bits2int_bytes(out, msg);
#else
    STATIC_ASSERT(SATP_ECDSA_MSG_BYTES < SATP_L);
    memset(out, 0, SATP_L - SATP_ECDSA_MSG_BYTES);
    memcpy(out + SATP_L - SATP_ECDSA_MSG_BYTES, msg, SATP_ECDSA_MSG_BYTES);
#endif
}

#define ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp256k1_callback_call(&ctx->illegal_callback, #cond); \
        return 0; \
    } \
} while (0)

#define ARG_CHECK_VOID(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp256k1_callback_call(&ctx->illegal_callback, #cond); \
        return; \
    } \
} while (0)

struct SATP_CONTEXT_STRUCT {
    secp256k1_ecmult_gen_context ecmult_gen_ctx;
    secp256k1_hash_ctx hash_ctx;
    secp256k1_callback illegal_callback;
    secp256k1_callback error_callback;
    int declassify;
};

static const SATP_CONTEXT satp_context_static_ = {
    { 0 },
    { secp256k1_sha256_transform },
    { secp256k1_default_illegal_callback_fn, 0 },
    { secp256k1_default_error_callback_fn, 0 },
    0
};
const SATP_CONTEXT * const SATP_FN(context_static) = &satp_context_static_;

/* Helper function that determines if a context is proper, i.e., is not the static context or a copy thereof.
 *
 * This is intended for "context" functions such as context_clone. Functions that need specific
 * features of a context should still check for these features directly. For example, a function that needs
 * ecmult_gen should directly check for the existence of the ecmult_gen context. */
static int secp256k1_context_is_proper(const SATP_CONTEXT *ctx) {
    return secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx);
}

/* SHA-512 known answer (FIPS 180-4 example "abc"), fed in two writes. */
static int satp_selftest_sha512(void) {
    static const unsigned char want[64] = {
        0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
        0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
        0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
        0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
    };
    unsigned char out[64];
    satp_sha512 sha;
    satp_sha512_initialize(&sha);
    satp_sha512_write(&sha, (const unsigned char *)"a", 1);
    satp_sha512_write(&sha, (const unsigned char *)"bc", 2);
    satp_sha512_finalize(&sha, out);
    return memcmp(out, want, sizeof(out)) == 0;
}

void SATP_FN(selftest)(void) {
    if (!secp256k1_selftest_passes() || !satp_selftest_sha512()) {
        secp256k1_callback_call(&default_error_callback, "self test failed");
    }
}

size_t SATP_FN(context_preallocated_size)(unsigned int flags) {
    size_t ret = sizeof(SATP_CONTEXT);
    /* A return value of 0 is reserved as an indicator for errors when we call this function internally. */
    VERIFY_CHECK(ret != 0);

    if (EXPECT((flags & SATP_FLAGS_TYPE_MASK) != SATP_FLAGS_TYPE_CONTEXT, 0)) {
        secp256k1_callback_call(&default_illegal_callback,
                                "Invalid flags");
        return 0;
    }

    if (EXPECT(!SECP256K1_CHECKMEM_RUNNING() && (flags & SATP_FLAGS_BIT_CONTEXT_DECLASSIFY), 0)) {
        secp256k1_callback_call(&default_illegal_callback,
                                "Declassify flag requires running with memory checking");
        return 0;
    }

    return ret;
}

size_t SATP_FN(context_preallocated_clone_size)(const SATP_CONTEXT *ctx) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));
    return sizeof(SATP_CONTEXT);
}

SATP_CONTEXT *SATP_FN(context_preallocated_create)(void *prealloc, unsigned int flags) {
    size_t prealloc_size;
    SATP_CONTEXT *ret;

    SATP_FN(selftest)();

    prealloc_size = SATP_FN(context_preallocated_size)(flags);
    if (prealloc_size == 0) {
        return NULL;
    }
    VERIFY_CHECK(prealloc != NULL);
    ret = (SATP_CONTEXT *)prealloc;
    ret->illegal_callback = default_illegal_callback;
    ret->error_callback = default_error_callback;
    secp256k1_hash_ctx_init(&ret->hash_ctx);

    /* Flags have been checked by context_preallocated_size. */
    VERIFY_CHECK((flags & SATP_FLAGS_TYPE_MASK) == SATP_FLAGS_TYPE_CONTEXT);
    secp256k1_ecmult_gen_context_build(&ret->ecmult_gen_ctx, &ret->hash_ctx);
    ret->declassify = !!(flags & SATP_FLAGS_BIT_CONTEXT_DECLASSIFY);

    return ret;
}

SATP_CONTEXT *SATP_FN(context_create)(unsigned int flags) {
    size_t const prealloc_size = SATP_FN(context_preallocated_size)(flags);
    SATP_CONTEXT *ctx;
    if (EXPECT(prealloc_size == 0, 0)) {
        return NULL;
    }
    ctx = (SATP_CONTEXT *)checked_malloc(&default_error_callback, prealloc_size);
    if (EXPECT(SATP_FN(context_preallocated_create)(ctx, flags) == NULL, 0)) {
        free(ctx);
        return NULL;
    }

    return ctx;
}

SATP_CONTEXT *SATP_FN(context_preallocated_clone)(const SATP_CONTEXT *ctx, void *prealloc) {
    SATP_CONTEXT *ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prealloc != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    ret = (SATP_CONTEXT *)prealloc;
    *ret = *ctx;
    return ret;
}

SATP_CONTEXT *SATP_FN(context_clone)(const SATP_CONTEXT *ctx) {
    SATP_CONTEXT *ret;
    size_t prealloc_size;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    prealloc_size = SATP_FN(context_preallocated_clone_size)(ctx);
    ret = (SATP_CONTEXT *)checked_malloc(&ctx->error_callback, prealloc_size);
    ret = SATP_FN(context_preallocated_clone)(ctx, ret);
    return ret;
}

void SATP_FN(context_preallocated_destroy)(SATP_CONTEXT *ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp256k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp256k1_ecmult_gen_context_clear(&ctx->ecmult_gen_ctx);
}

void SATP_FN(context_destroy)(SATP_CONTEXT *ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp256k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    SATP_FN(context_preallocated_destroy)(ctx);
    free(ctx);
}

void SATP_FN(context_set_illegal_callback)(SATP_CONTEXT *ctx, void (*fun)(const char *message, void *data), const void *data) {
    /* We compare pointers instead of checking secp256k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != SATP_FN(context_static));
    if (fun == NULL) {
        fun = secp256k1_default_illegal_callback_fn;
    }
    ctx->illegal_callback.fn = fun;
    ctx->illegal_callback.data = data;
}

void SATP_FN(context_set_error_callback)(SATP_CONTEXT *ctx, void (*fun)(const char *message, void *data), const void *data) {
    /* We compare pointers instead of checking secp256k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != SATP_FN(context_static));
    if (fun == NULL) {
        fun = secp256k1_default_error_callback_fn;
    }
    ctx->error_callback.fn = fun;
    ctx->error_callback.data = data;
}

void SATP_FN(context_set_sha256_compression)(SATP_CONTEXT *ctx, SATP_SHA256_COMPRESSION_FUNCTION fn_compression) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(secp256k1_context_is_proper(ctx));
    if (!fn_compression) { /* Reset hash context */
        secp256k1_hash_ctx_init(&ctx->hash_ctx);
        return;
    }
    /* Check and set */
    ARG_CHECK_VOID(secp256k1_selftest_sha256(fn_compression));
    ctx->hash_ctx.fn_sha256_compression = fn_compression;
}

static SECP256K1_INLINE const secp256k1_hash_ctx *secp256k1_get_hash_context(const SATP_CONTEXT *ctx) {
    return &ctx->hash_ctx;
}

/* Mark memory as no-longer-secret for the purpose of analysing constant-time behaviour
 * of the software. */
static SECP256K1_INLINE void secp256k1_declassify(const SATP_CONTEXT *ctx, const void *p, size_t len) {
    if (EXPECT(ctx->declassify, 0)) SECP256K1_CHECKMEM_DEFINE(p, len);
}

static int secp256k1_pubkey_load(const SATP_CONTEXT *ctx, secp256k1_ge *ge, const SATP_PUBKEY *pubkey) {
    STATIC_ASSERT(sizeof(pubkey->data) == 2 * SATP_L);
    secp256k1_ge_from_bytes(ge, pubkey->data);
    /* b is a non-square mod p, so x == 0 is never on the curve. */
    ARG_CHECK(!secp256k1_fe_is_zero(&ge->x));
    return 1;
}

static void secp256k1_pubkey_save(SATP_PUBKEY *pubkey, secp256k1_ge *ge) {
    STATIC_ASSERT(sizeof(pubkey->data) == 2 * SATP_L);
    secp256k1_ge_to_bytes(pubkey->data, ge);
}

int SATP_FN(ec_pubkey_parse)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey, const unsigned char *input, size_t inputlen) {
    secp256k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input != NULL);
    if (!secp256k1_eckey_pubkey_parse(&Q, input, inputlen)) {
        return 0;
    }
    if (!secp256k1_ge_is_in_correct_subgroup(&Q)) {
        return 0;
    }
    secp256k1_pubkey_save(pubkey, &Q);
    secp256k1_ge_clear(&Q);
    return 1;
}

int SATP_FN(ec_pubkey_serialize)(const SATP_CONTEXT *ctx, unsigned char *output, size_t *outputlen, const SATP_PUBKEY *pubkey, unsigned int flags) {
    secp256k1_ge Q;
    size_t len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(*outputlen >= ((flags & SATP_FLAGS_BIT_COMPRESSION) ? (size_t)SATP_L : (size_t)(2 * SATP_L + 1)));
    len = *outputlen;
    *outputlen = 0;
    ARG_CHECK(output != NULL);
    memset(output, 0, len);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK((flags & SATP_FLAGS_TYPE_MASK) == SATP_FLAGS_TYPE_COMPRESSION);
    if (secp256k1_pubkey_load(ctx, &Q, pubkey)) {
        if (flags & SATP_FLAGS_BIT_COMPRESSION) {
            secp256k1_eckey_pubkey_serialize_compressed(&Q, output);
            *outputlen = SATP_L;
        } else {
            secp256k1_eckey_pubkey_serialize_uncompressed(&Q, output);
            *outputlen = 2 * SATP_L + 1;
        }
        return 1;
    }
    return 0;
}

int SATP_FN(ec_pubkey_cmp)(const SATP_CONTEXT *ctx, const SATP_PUBKEY *pubkey0, const SATP_PUBKEY *pubkey1) {
    unsigned char out[2][SATP_L];
    const SATP_PUBKEY *pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pubkey0;
    pk[1] = pubkey1;
    for (i = 0; i < 2; i++) {
        size_t out_size = sizeof(out[i]);
        /* If the public key is NULL or invalid, ec_pubkey_serialize will call
         * the illegal_callback and return 0. In that case we serialize the key
         * as all zeros, which is strictly less than any valid public key (since
         * x == 0 is never on the curve, even with y even). This guarantees a
         * consistent strict weak ordering for sorting algorithms. */
        if (!SATP_FN(ec_pubkey_serialize)(ctx, out[i], &out_size, pk[i], SATP_EC_COMPRESSED)) {
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return memcmp(out[0], out[1], sizeof(out[0]));
}

static int secp256k1_ec_pubkey_sort_cmp(const void *pk1, const void *pk2, void *ctx) {
    return SATP_FN(ec_pubkey_cmp)((const SATP_CONTEXT *)ctx,
                                *(const SATP_PUBKEY * const *)pk1,
                                *(const SATP_PUBKEY * const *)pk2);
}

int SATP_FN(ec_pubkey_sort)(const SATP_CONTEXT *ctx, const SATP_PUBKEY **pubkeys, size_t n_pubkeys) {
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    /* Casting away const is fine because neither secp256k1_hsort nor
     * secp256k1_ec_pubkey_sort_cmp modify the data pointed to by the cmp_data
     * argument. */
    secp256k1_hsort(pubkeys, n_pubkeys, sizeof(*pubkeys), secp256k1_ec_pubkey_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif

    return 1;
}

static void secp256k1_ecdsa_signature_load(const SATP_CONTEXT *ctx, secp256k1_scalar *r, secp256k1_scalar *s, const SATP_ECDSA_SIGNATURE *sig) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * SATP_L);
    (void)ctx;
    secp256k1_scalar_set_bytes(r, &sig->data[0], NULL);
    secp256k1_scalar_set_bytes(s, &sig->data[SATP_L], NULL);
}

static void secp256k1_ecdsa_signature_save(SATP_ECDSA_SIGNATURE *sig, const secp256k1_scalar *r, const secp256k1_scalar *s) {
    STATIC_ASSERT(sizeof(sig->data) == 2 * SATP_L);
    secp256k1_scalar_get_bytes(&sig->data[0], r);
    secp256k1_scalar_get_bytes(&sig->data[SATP_L], s);
}

int SATP_FN(ecdsa_signature_parse_der)(const SATP_CONTEXT *ctx, SATP_ECDSA_SIGNATURE *sig, const unsigned char *input, size_t inputlen) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    if (secp256k1_ecdsa_sig_parse(&r, &s, input, inputlen)) {
        secp256k1_ecdsa_signature_save(sig, &r, &s);
        return 1;
    } else {
        memset(sig, 0, sizeof(*sig));
        return 0;
    }
}

int SATP_FN(ecdsa_signature_parse_compact)(const SATP_CONTEXT *ctx, SATP_ECDSA_SIGNATURE *sig, const unsigned char *input) {
    secp256k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    secp256k1_scalar_set_bytes(&r, &input[0], &overflow);
    ret &= !overflow;
    secp256k1_scalar_set_bytes(&s, &input[SATP_L], &overflow);
    ret &= !overflow;
    if (ret) {
        secp256k1_ecdsa_signature_save(sig, &r, &s);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int SATP_FN(ecdsa_signature_serialize_der)(const SATP_CONTEXT *ctx, unsigned char *output, size_t *outputlen, const SATP_ECDSA_SIGNATURE *sig) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(sig != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return secp256k1_ecdsa_sig_serialize(output, outputlen, &r, &s);
}

int SATP_FN(ecdsa_signature_serialize_compact)(const SATP_CONTEXT *ctx, unsigned char *output, const SATP_ECDSA_SIGNATURE *sig) {
    secp256k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(sig != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    secp256k1_scalar_get_bytes(&output[0], &r);
    secp256k1_scalar_get_bytes(&output[SATP_L], &s);
    return 1;
}

int SATP_FN(ecdsa_signature_normalize)(const SATP_CONTEXT *ctx, SATP_ECDSA_SIGNATURE *sigout, const SATP_ECDSA_SIGNATURE *sigin) {
    secp256k1_scalar r, s;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigin != NULL);

    secp256k1_ecdsa_signature_load(ctx, &r, &s, sigin);
    ret = secp256k1_scalar_is_high(&s);
    if (sigout != NULL) {
        if (ret) {
            secp256k1_scalar_negate(&s, &s);
        }
        secp256k1_ecdsa_signature_save(sigout, &r, &s);
    }

    return ret;
}

int SATP_FN(ecdsa_verify)(const SATP_CONTEXT *ctx, const SATP_ECDSA_SIGNATURE *sig, const unsigned char *msghash, const SATP_PUBKEY *pubkey) {
    secp256k1_ge q;
    secp256k1_scalar r, s;
    secp256k1_scalar m;
    unsigned char m_trunc[SATP_L];
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(pubkey != NULL);

    satp_ecdsa_msg_bits2int(m_trunc, msghash);
    secp256k1_scalar_set_bytes(&m, m_trunc, NULL);
    secp256k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return (!secp256k1_scalar_is_high(&s) &&
            secp256k1_pubkey_load(ctx, &q, pubkey) &&
            secp256k1_ecdsa_sig_verify(&r, &s, &q, &m));
}

static SECP256K1_INLINE void buffer_append(unsigned char *buf, unsigned int *offset, const void *data, unsigned int len) {
    memcpy(buf + *offset, data, len);
    *offset += len;
}

static int nonce_function_rfc6979_impl(const secp256k1_hash_ctx *hash_ctx, unsigned char *nonce, const unsigned char *msg, const unsigned char *key, const unsigned char *algo16, void *data, unsigned int counter) {
    unsigned char keydata[2 * SATP_L + 48];
    unsigned int offset = 0;
    satp_rfc6979 rng;
    unsigned int i;
    secp256k1_scalar msg_scalar;
    unsigned char msgmod[SATP_L];
    /* RFC 6979 section 2.3.4 bits2octets(h1) = int2octets(bits2int(h1) mod n). */
    satp_ecdsa_msg_bits2int(msgmod, msg);
    secp256k1_scalar_set_bytes(&msg_scalar, msgmod, NULL);
    secp256k1_scalar_get_bytes(msgmod, &msg_scalar);
    /* We feed a byte array to the PRNG as input, consisting of:
     * - the private key (SATP_L bytes) and reduced message (SATP_L bytes), see RFC 6979 3.2d.
     * - optionally 32 extra bytes of data, see RFC 6979 3.6 Additional Data.
     * - optionally 16 extra bytes with the algorithm name.
     * Because the arguments have distinct fixed lengths it is not possible for
     * different argument mixtures to emulate each other and result in the same
     * nonces.
     */
    buffer_append(keydata, &offset, key, SATP_L);
    buffer_append(keydata, &offset, msgmod, SATP_L);
    if (data != NULL) {
        buffer_append(keydata, &offset, data, 32);
    }
    if (algo16 != NULL) {
        buffer_append(keydata, &offset, algo16, 16);
    }
    satp_rfc6979_initialize(hash_ctx, &rng, keydata, offset);
    for (i = 0; ; i++) {
        /* RFC 6979 section 3.2.h: T is the leftmost SATP_L bytes of
         * V_1 || V_2 (two 64-byte HMAC-SHA512 outputs), and bits2int(T)
         * takes its leftmost SATP_SC_BITS bits, so the candidate nonce is
         * uniform in [0, 2^SATP_SC_BITS - 1]: overflow probability below
         * 2^-260. */
        satp_rfc6979_generate(hash_ctx, &rng, nonce, SATP_L);
        satp_bits2int_bytes(nonce, nonce);
        if (i == counter) {
            break;
        }
    }
    satp_rfc6979_finalize(&rng);

    secp256k1_memclear_explicit(keydata, sizeof(keydata));
    secp256k1_memclear_explicit(msgmod, sizeof(msgmod));
    secp256k1_scalar_clear(&msg_scalar);
    satp_rfc6979_clear(&rng);
    return 1;
}

static int nonce_function_rfc6979(unsigned char *nonce, const unsigned char *msg, const unsigned char *key, const unsigned char *algo16, void *data, unsigned int counter) {
    return nonce_function_rfc6979_impl(secp256k1_get_hash_context(SATP_FN(context_static)), nonce, msg, key, algo16, data, counter);
}

const SATP_NONCE_FUNCTION SATP_FN(nonce_function_rfc6979) = nonce_function_rfc6979;
const SATP_NONCE_FUNCTION SATP_FN(nonce_function_default) = nonce_function_rfc6979;

/* Verify in constant time that a custom nonce callback overwrote both
 * non-overlapping ends of the SATP_L-byte buffer (catching both leading 32-byte
 * callbacks that leave [32, SATP_L) untouched and trailing 32-byte callbacks
 * that leave [0, SATP_L - 32) untouched). */
static int satp_custom_nonce_sentinel_ok_ct(const unsigned char *nonce, unsigned char sentinel) {
    unsigned char head_diff = 0;
    unsigned char tail_diff = 0;
    int head_ok, tail_ok;
    size_t i;

    for (i = 0; i < SATP_L - 32; i++) {
        head_diff |= (unsigned char)(nonce[i] ^ sentinel);
    }
    for (i = 32; i < SATP_L; i++) {
        tail_diff |= (unsigned char)(nonce[i] ^ sentinel);
    }
    head_ok = (head_diff != 0);
    tail_ok = (tail_diff != 0);
    secp256k1_memclear_explicit(&head_diff, sizeof(head_diff));
    secp256k1_memclear_explicit(&tail_diff, sizeof(tail_diff));
    return head_ok & tail_ok;
}

static int secp256k1_ecdsa_sign_inner(const SATP_CONTEXT *ctx, secp256k1_scalar *r, secp256k1_scalar *s, int *recid, const unsigned char *msg_bytes, const unsigned char *seckey, SATP_NONCE_FUNCTION noncefp, const void *noncedata) {
    secp256k1_scalar sec, non, msg;
    int ret = 0;
    int is_sec_valid;
    unsigned char nonce[SATP_L];
    unsigned char m_trunc[SATP_L];
    unsigned int count = 0;
    /* Default initialization here is important so we won't pass uninit values to the cmov in the end */
    *r = secp256k1_scalar_zero;
    *s = secp256k1_scalar_zero;
    if (recid) {
        *recid = 0;
    }

    /* Fail if the secret key is invalid. */
    is_sec_valid = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_one, !is_sec_valid);
    satp_ecdsa_msg_bits2int(m_trunc, msg_bytes);
    secp256k1_scalar_set_bytes(&msg, m_trunc, NULL);
    secp256k1_memclear_explicit(m_trunc, sizeof(m_trunc));
    while (1) {
        int is_nonce_valid;

        if (noncefp == NULL || noncefp == SATP_FN(nonce_function_rfc6979)) {
            /* Use ctx-aware function by default */
            ret = nonce_function_rfc6979_impl(secp256k1_get_hash_context(ctx), nonce, msg_bytes, seckey, NULL, (void *)noncedata, count);
        } else {
            const unsigned char sentinel = 0xA5;
            memset(nonce, sentinel, sizeof(nonce));
            ret = !!noncefp(nonce, msg_bytes, seckey, NULL, (void *)noncedata, count);
            ret &= satp_custom_nonce_sentinel_ok_ct(nonce, sentinel);
            /* Whether the custom nonce callback failed or left either
             * (SATP_L - 32)-byte sentinel region untouched (34 bytes;
             * probability about 2^-271 for a uniform full-width nonce) is
             * public. */
            secp256k1_declassify(ctx, &ret, sizeof(ret));
        }

        if (!ret) {
            break;
        }
        is_nonce_valid = secp256k1_scalar_set_bytes_seckey(&non, nonce);
        /* The nonce is still secret here, but it being invalid is less likely than
         * 1:2^260. */
        secp256k1_declassify(ctx, &is_nonce_valid, sizeof(is_nonce_valid));
        if (is_nonce_valid) {
            ret = secp256k1_ecdsa_sig_sign(&ctx->ecmult_gen_ctx, r, s, &sec, &msg, &non, recid);
            /* The final signature is no longer a secret, nor is the fact that we were successful or not. */
            secp256k1_declassify(ctx, &ret, sizeof(ret));
            if (ret) {
                break;
            }
        }
        count++;
    }
    /* We don't want to declassify is_sec_valid and therefore the range of
     * seckey. As a result is_sec_valid is included in ret only after ret was
     * used as a branching variable. */
    ret &= is_sec_valid;
    secp256k1_memclear_explicit(nonce, sizeof(nonce));
    secp256k1_scalar_clear(&msg);
    secp256k1_scalar_clear(&non);
    secp256k1_scalar_clear(&sec);
    secp256k1_scalar_cmov(r, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_cmov(s, &secp256k1_scalar_zero, !ret);
    if (recid) {
        const int zero = 0;
        secp256k1_int_cmov(recid, &zero, !ret);
    }
    return ret;
}

int SATP_FN(ecdsa_sign)(const SATP_CONTEXT *ctx, SATP_ECDSA_SIGNATURE *signature, const unsigned char *msghash, const unsigned char *seckey, SATP_NONCE_FUNCTION noncefp, const void *noncedata) {
    secp256k1_scalar r, s;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ecdsa_sign_inner(ctx, &r, &s, NULL, msghash, seckey, noncefp, noncedata);
    secp256k1_ecdsa_signature_save(signature, &r, &s);
    return ret;
}

int SATP_FN(ec_seckey_verify)(const SATP_CONTEXT *ctx, const unsigned char *seckey) {
    secp256k1_scalar sec;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_clear(&sec);
    return ret;
}

static int secp256k1_ec_pubkey_create_helper(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_scalar *seckey_scalar, secp256k1_ge *p, const unsigned char *seckey) {
    int ret;

    ret = secp256k1_scalar_set_bytes_seckey(seckey_scalar, seckey);
    secp256k1_scalar_cmov(seckey_scalar, &secp256k1_scalar_one, !ret);

    secp256k1_ecmult_gen_ge(ecmult_gen_ctx, p, seckey_scalar);
    return ret;
}

int SATP_FN(ec_pubkey_create)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey, const unsigned char *seckey) {
    secp256k1_ge p;
    secp256k1_scalar seckey_scalar;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    secp256k1_pubkey_save(pubkey, &p);
    secp256k1_memczero(pubkey, sizeof(*pubkey), !ret);

    secp256k1_scalar_clear(&seckey_scalar);
    secp256k1_ge_clear(&p);
    return ret;
}

int SATP_FN(ec_seckey_negate)(const SATP_CONTEXT *ctx, unsigned char *seckey) {
    secp256k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_negate(&sec, &sec);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    return ret;
}

int SATP_FN(ec_pubkey_negate)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey) {
    int ret = 0;
    secp256k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);

    ret = secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        secp256k1_ge_neg(&p, &p);
        secp256k1_pubkey_save(pubkey, &p);
    }
    return ret;
}

static int secp256k1_ec_seckey_tweak_add_helper(secp256k1_scalar *sec, const unsigned char *tweak) {
    secp256k1_scalar term;
    int overflow = 0;
    int ret = 0;

    secp256k1_scalar_set_bytes(&term, tweak, &overflow);
    ret = (!overflow) & secp256k1_eckey_privkey_tweak_add(sec, &term);
    secp256k1_scalar_clear(&term);
    return ret;
}

int SATP_FN(ec_seckey_tweak_add)(const SATP_CONTEXT *ctx, unsigned char *seckey, const unsigned char *tweak) {
    secp256k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak != NULL);

    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    ret &= secp256k1_ec_seckey_tweak_add_helper(&sec, tweak);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    return ret;
}

static int secp256k1_ec_pubkey_tweak_add_helper(secp256k1_ge *p, const unsigned char *tweak) {
    secp256k1_scalar term;
    int overflow = 0;
    secp256k1_scalar_set_bytes(&term, tweak, &overflow);
    return !overflow && secp256k1_eckey_pubkey_tweak_add(p, &term);
}

int SATP_FN(ec_pubkey_tweak_add)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey, const unsigned char *tweak) {
    secp256k1_ge p;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak != NULL);

    ret = secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    ret = ret && secp256k1_ec_pubkey_tweak_add_helper(&p, tweak);
    if (ret) {
        secp256k1_pubkey_save(pubkey, &p);
    }

    return ret;
}

int SATP_FN(ec_seckey_tweak_mul)(const SATP_CONTEXT *ctx, unsigned char *seckey, const unsigned char *tweak) {
    secp256k1_scalar factor;
    secp256k1_scalar sec;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak != NULL);

    secp256k1_scalar_set_bytes(&factor, tweak, &overflow);
    ret = secp256k1_scalar_set_bytes_seckey(&sec, seckey);
    ret &= (!overflow) & secp256k1_eckey_privkey_tweak_mul(&sec, &factor);
    secp256k1_scalar_cmov(&sec, &secp256k1_scalar_zero, !ret);
    secp256k1_scalar_get_bytes(seckey, &sec);

    secp256k1_scalar_clear(&sec);
    secp256k1_scalar_clear(&factor);
    return ret;
}

int SATP_FN(ec_pubkey_tweak_mul)(const SATP_CONTEXT *ctx, SATP_PUBKEY *pubkey, const unsigned char *tweak) {
    secp256k1_ge p;
    secp256k1_scalar factor;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak != NULL);

    secp256k1_scalar_set_bytes(&factor, tweak, &overflow);
    ret = !overflow && secp256k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        if (secp256k1_eckey_pubkey_tweak_mul(&p, &factor)) {
            secp256k1_pubkey_save(pubkey, &p);
        } else {
            ret = 0;
        }
    }

    return ret;
}

int SATP_FN(context_randomize)(SATP_CONTEXT *ctx, const unsigned char *seed32) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_context_is_proper(ctx));

    if (secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx)) {
        secp256k1_ecmult_gen_blind(&ctx->ecmult_gen_ctx, secp256k1_get_hash_context(ctx), seed32);
    }
    return 1;
}

int SATP_FN(ec_pubkey_combine)(const SATP_CONTEXT *ctx, SATP_PUBKEY *out, const SATP_PUBKEY * const *ins, size_t n) {
    size_t i;
    secp256k1_gej Qj;
    secp256k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, sizeof(*out));
    ARG_CHECK(n >= 1);
    ARG_CHECK(ins != NULL);

    secp256k1_gej_set_infinity(&Qj);

    for (i = 0; i < n; i++) {
        ARG_CHECK(ins[i] != NULL);
        if (!secp256k1_pubkey_load(ctx, &Q, ins[i])) {
            return 0;
        }
        secp256k1_gej_add_ge(&Qj, &Qj, &Q);
    }
    if (secp256k1_gej_is_infinity(&Qj)) {
        return 0;
    }
    secp256k1_ge_set_gej(&Q, &Qj);
    secp256k1_pubkey_save(out, &Q);
    return 1;
}

int SATP_FN(tagged_sha512)(const SATP_CONTEXT *ctx, unsigned char *hash64, const unsigned char *tag, size_t taglen, const unsigned char *msg, size_t msglen) {
    satp_sha512 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash64 != NULL);
    ARG_CHECK(tag != NULL);
    ARG_CHECK(msg != NULL);

    satp_sha512_initialize_tagged(&sha, tag, taglen);
    satp_sha512_write(&sha, msg, msglen);
    satp_sha512_finalize(&sha, hash64);
    satp_sha512_clear(&sha);
    return 1;
}

/* ---- hash_wide over tagged SHA-256 (bip-bk-schnorr, 66-byte scalars) ---- */

/* Number of 32-byte tagged SHA-256 outputs hash_wide concatenates. */
#define SATP_HASH_WIDE_PIECES ((SATP_L + 31) / 32)

/* Initialize SHA-256 with the BIP340 tagged-hash prefix for
 * (tag || "/" || digit): SHA256(t) || SHA256(t), one 64-byte block. */
static void satp_sha256_init_tagged_piece(
    const secp256k1_hash_ctx *hash_ctx,
    secp256k1_sha256 *sha,
    const unsigned char *tag,
    size_t taglen,
    unsigned char digit
) {
    unsigned char taghash[32];
    unsigned char suffix[2];

    suffix[0] = '/';
    suffix[1] = digit;
    secp256k1_sha256_initialize(sha);
    secp256k1_sha256_write(hash_ctx, sha, tag, taglen);
    secp256k1_sha256_write(hash_ctx, sha, suffix, sizeof(suffix));
    secp256k1_sha256_finalize(hash_ctx, sha, taghash);

    secp256k1_sha256_initialize(sha);
    secp256k1_sha256_write(hash_ctx, sha, taghash, sizeof(taghash));
    secp256k1_sha256_write(hash_ctx, sha, taghash, sizeof(taghash));
    secp256k1_memclear_explicit(taghash, sizeof(taghash));
}

/* Finish hash_wide from SATP_HASH_WIDE_PIECES SHA-256 states, each already
 * past its 64-byte tag block: write msg (n pieces) to each, and set out
 * (SATP_L bytes) to the first SATP_L bytes of H_0 || H_1 || H_2. */
static void satp_hash_wide_finish(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *out,
    secp256k1_sha256 *sha,
    const unsigned char *const *piece,
    const size_t *piecelen,
    size_t n
) {
    unsigned char h[32];
    size_t i, j;

    STATIC_ASSERT(SATP_L > 64 && SATP_L <= 96);
    STATIC_ASSERT(SATP_HASH_WIDE_PIECES == 3);

    for (j = 0; j < SATP_HASH_WIDE_PIECES; j++) {
        size_t take = (SATP_L - 32 * j < 32) ? SATP_L - 32 * j : 32;
        for (i = 0; i < n; i++) {
            secp256k1_sha256_write(hash_ctx, &sha[j], piece[i], piecelen[i]);
        }
        secp256k1_sha256_finalize(hash_ctx, &sha[j], h);
        memcpy(out + 32 * j, h, take);
        secp256k1_sha256_clear(&sha[j]);
    }
    secp256k1_memclear_explicit(h, sizeof(h));
}

/* out (SATP_L = 66 bytes) = (H(tag "/0", msg) || H(tag "/1", msg) ||
 * H(tag "/2", msg))[0..SATP_L-1], H the BIP340 tagged SHA-256 and msg the
 * concatenation of n pieces. Three independent tagged hashes of the full
 * input, so the output is not a function of any single 256-bit value (see
 * the nonce width note in doc/satp521d1.md). */
static void satp_hash_wide(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *out,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *const *piece,
    const size_t *piecelen,
    size_t n
) {
    secp256k1_sha256 sha[SATP_HASH_WIDE_PIECES];
    size_t j;

    for (j = 0; j < SATP_HASH_WIDE_PIECES; j++) {
        satp_sha256_init_tagged_piece(hash_ctx, &sha[j], tag, taglen, (unsigned char)('0' + j));
    }
    satp_hash_wide_finish(hash_ctx, out, sha, piece, piecelen, n);
}

/* satp_hash_wide for a fixed tag, from the precomputed midstates of its
 * SATP_HASH_WIDE_PIECES tag blocks (after 64 bytes each). */
static void satp_hash_wide_midstate(
    const secp256k1_hash_ctx *hash_ctx,
    unsigned char *out,
    const uint32_t mid[SATP_HASH_WIDE_PIECES][8],
    const unsigned char *const *piece,
    const size_t *piecelen,
    size_t n
) {
    secp256k1_sha256 sha[SATP_HASH_WIDE_PIECES];
    size_t j;

    for (j = 0; j < SATP_HASH_WIDE_PIECES; j++) {
        secp256k1_sha256_initialize_midstate(&sha[j], 64, mid[j]);
    }
    satp_hash_wide_finish(hash_ctx, out, sha, piece, piecelen, n);
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/main_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/main_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/main_impl.h"
#endif


#ifdef ENABLE_MODULE_SILENTPAYMENTS
# ifndef ENABLE_MODULE_EXTRAKEYS
#  error "ENABLE_MODULE_SILENTPAYMENTS requires ENABLE_MODULE_EXTRAKEYS"
# endif
# include "modules/silentpayments/main_impl.h"
#endif

#endif /* SATP_IMPL_H */
