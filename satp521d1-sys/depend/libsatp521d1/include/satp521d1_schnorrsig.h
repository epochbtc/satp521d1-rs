#ifndef SATP521D1_SCHNORRSIG_H
#define SATP521D1_SCHNORRSIG_H

#include "satp521d1.h"
#include "satp521d1_extrakeys.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module implements Schnorr signatures for satp521d1 as specified in
 *  bip-bk-schnorr (full xy public keys and nonces encoded in 66 bytes with
 *  y-parity in bit 7 of byte 0, and BIP340 tagged SHA-256 hashes, three per
 *  66-byte scalar).
 */

/** Serialized byte length of a satp521d1 Schnorr signature
 *  (66-byte R || 66-byte s). */
#define SATP521D1_SCHNORRSIG_BYTES 132

/** A pointer to a function to deterministically generate a nonce.
 *
 *  Same as satp521d1_nonce_function with the exception of accepting an
 *  additional
 *  compressed pubkey argument and not requiring an attempt argument. The
 *  pubkey argument protects signature schemes with key-prefixed challenge hash
 *  inputs against reusing the nonce when signing with the wrong precomputed
 *  pubkey.
 *
 *  Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *           return an error.
 *  Out: nonce66: pointer to a 66-byte array to be filled by the function.
 *                Custom nonce functions MUST write the full 66 bytes with
 *                full-width entropy; satp521d1_schnorrsig_sign_custom rejects
 *                callbacks that leave bytes [0, 16) or [32, 66) untouched or
 *                leave either 32-byte half ([0, 32) or [16, 66)) all zero.
 *  In:      msg: the message being signed. May be NULL only if msglen is 0.
 *        msglen: the length of the message.
 *         key66: pointer to a 66-byte secret key (will not be NULL).
 *          pk66: the 66-byte compressed public key corresponding to key66
 *                (will not be NULL).
 *          algo: pointer to an array describing the signature algorithm / base
 *                domain separation tag (will not be NULL).
 *       algolen: the length of the algo array (must be at least 1).
 *          data: arbitrary data pointer that is passed through.
 */
typedef int (*satp521d1_nonce_function_hardened)(
    unsigned char *nonce66,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *key66,
    const unsigned char *pk66,
    const unsigned char *algo,
    size_t algolen,
    void *data
);

/** An implementation of the nonce generation function as defined in
 *  bip-bk-schnorr for satp521d1 (using BIP340 tagged SHA-256 hashes).
 *
 *  If a data pointer is passed, it is assumed to be a pointer to 32 bytes of
 *  auxiliary random data, masked with the first 66 bytes of
 *  TaggedSHA256("SATP521D1/aux/0", aux) || TaggedSHA256("SATP521D1/aux/1",
 *  aux) || TaggedSHA256("SATP521D1/aux/2", aux).
 *  If the data pointer is NULL, 32 zero bytes are used as auxiliary random
 *  data. The nonce is derived as the first 66 bytes of
 *  TaggedSHA256(algo || "/0", m) || TaggedSHA256(algo || "/1", m) ||
 *  TaggedSHA256(algo || "/2", m) with bits
 *  7 to 1 of byte 0 cleared (521 bits), where m is the masked key, the
 *  compressed public key and the message. The algo argument must be non-NULL
 *  with algolen >= 1, otherwise the function fails and returns 0. To create
 *  bip-bk-schnorr compliant signatures, algo must be set to
 *  "SATP521D1/nonce" and algolen to 15.
 *  Because 2^521 - n < 2^260, reducing the 521-bit hash output modulo n has
 *  statistical bias below 2^-260.
 */
SATP521D1_API const satp521d1_nonce_function_hardened satp521d1_nonce_function_bkschnorr;

/** Data structure that contains additional arguments for
 *  satp521d1_schnorrsig_sign_custom.
 *
 *  A satp521d1_schnorrsig_extraparams structure object can be initialized
 *  correctly by setting it to SATP521D1_SCHNORRSIG_EXTRAPARAMS_INIT.
 *
 *  Members:
 *      magic: set to SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC at initialization
 *             and has no other function than making sure the object is
 *             initialized.
 *    noncefp: pointer to a nonce generation function. If NULL,
 *             satp521d1_nonce_function_bkschnorr is used. A custom noncefp must
 *             write all 66 bytes; leaving the first or last 34 bytes equal to
 *             0xA5 is rejected as a truncated callback.
 *      ndata: pointer to arbitrary data used by the nonce generation function
 *             (can be NULL). If it is non-NULL and
 *             satp521d1_nonce_function_bkschnorr is used, then ndata must be a
 *             pointer to 32-byte auxiliary randomness as per bip-bk-schnorr.
 */
typedef struct satp521d1_schnorrsig_extraparams {
    unsigned char magic[4];
    satp521d1_nonce_function_hardened noncefp;
    void *ndata;
} satp521d1_schnorrsig_extraparams;

#define SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC { 0x52, 0x1d, 0xda, 0x6f }
#define SATP521D1_SCHNORRSIG_EXTRAPARAMS_INIT {\
    SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC,\
    NULL,\
    NULL\
}

/** Create a satp521d1 Schnorr signature for a 32-byte message.
 *
 *  Does _not_ verify the resulting signature automatically; callers that want
 *  fault-attack protection can manually call satp521d1_schnorrsig_verify.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not satp521d1_context_static).
 *  Out:      sig132: pointer to a 132-byte array to store the serialized
 *                   signature.
 *  In:       msg32: the 32-byte message being signed.
 *          keypair: pointer to an initialized keypair.
 *       aux_rand32: 32 bytes of fresh randomness. Supplemental to security and
 *                   can be NULL (treated the same as 32 zero bytes).
 */
SATP521D1_API int satp521d1_schnorrsig_sign32(
    const satp521d1_context *ctx,
    unsigned char *sig132,
    const unsigned char *msg32,
    const satp521d1_keypair *keypair,
    const unsigned char *aux_rand32
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Create a satp521d1 Schnorr signature with a more flexible API.
 *
 *  Same arguments as satp521d1_schnorrsig_sign32 except that it allows signing
 *  variable-length messages and accepts a pointer to an extraparams object
 *  that allows customizing signing by passing additional arguments.
 *
 *  Returns: 1 on success, 0 on failure.
 *  Args:       ctx: pointer to a context object (not satp521d1_context_static).
 *  Out:      sig132: pointer to a 132-byte array to store the serialized
 *                   signature.
 *  In:         msg: the message being signed. Can only be NULL if msglen is 0.
 *           msglen: length of the message.
 *          keypair: pointer to an initialized keypair.
 *      extraparams: pointer to an extraparams object (can be NULL).
 */
SATP521D1_API int satp521d1_schnorrsig_sign_custom(
    const satp521d1_context *ctx,
    unsigned char *sig132,
    const unsigned char *msg,
    size_t msglen,
    const satp521d1_keypair *keypair,
    satp521d1_schnorrsig_extraparams *extraparams
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(5);

/** Verify a satp521d1 Schnorr signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect signature
 *  Args:   ctx: pointer to a context object.
 *  In:   sig132: pointer to the 132-byte signature to verify.
 *          msg: the message being verified. Can only be NULL if msglen is 0.
 *       msglen: length of the message.
 *       pubkey: pointer to a satp521d1_pubkey to verify with.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_schnorrsig_verify(
    const satp521d1_context *ctx,
    const unsigned char *sig132,
    const unsigned char *msg,
    size_t msglen,
    const satp521d1_pubkey *pubkey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_SCHNORRSIG_H */
