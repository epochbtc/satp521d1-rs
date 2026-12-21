#ifndef SATP521D1_RECOVERY_H
#define SATP521D1_RECOVERY_H

#include "satp521d1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque data structure that holds a parsed ECDSA signature supporting
 *  public key recovery.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 133 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use satp521d1_ecdsa_recoverable_signature_serialize_compact and
 *  satp521d1_ecdsa_recoverable_signature_parse_compact.
 *
 *  Furthermore, identical signatures (including their recoverability) are
 *  guaranteed to have identical representations, so they can be memcmp'ed.
 */
typedef struct satp521d1_ecdsa_recoverable_signature {
    unsigned char data[133];
} satp521d1_ecdsa_recoverable_signature;

/** Size in bytes of a satp521d1_ecdsa_recoverable_signature structure. */
#define SATP521D1_ECDSA_RECOVERABLE_SIG_BYTES 133

/** Parse a compact ECDSA signature (132 bytes + recovery id).
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:     pointer to a context object.
 *  Out:  sig:     pointer to a signature object.
 *  In:   input132: pointer to a 132-byte compact signature.
 *        recid:   the recovery id (0, 1, 2 or 3).
 */
SATP521D1_API int satp521d1_ecdsa_recoverable_signature_parse_compact(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_recoverable_signature *sig,
    const unsigned char *input132,
    int recid
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Convert a recoverable signature into a normal signature.
 *
 *  Returns: 1 always.
 *  Args: ctx:   pointer to a context object.
 *  Out:  sig:   pointer to a normal signature.
 *  In:   sigin: pointer to a recoverable signature.
 */
SATP521D1_API int satp521d1_ecdsa_recoverable_signature_convert(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_signature *sig,
    const satp521d1_ecdsa_recoverable_signature *sigin
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Serialize an ECDSA signature in compact format (132 bytes + recovery id).
 *
 *  Returns: 1 always.
 *  Args: ctx:      pointer to a context object.
 *  Out:  output132: pointer to a 132-byte array for the compact signature.
 *        recid:    pointer to an integer to hold the recovery id.
 *  In:   sig:      pointer to an initialized recoverable signature object.
 */
SATP521D1_API int satp521d1_ecdsa_recoverable_signature_serialize_compact(
    const satp521d1_context *ctx,
    unsigned char *output132,
    int *recid,
    const satp521d1_ecdsa_recoverable_signature *sig
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Create a recoverable ECDSA signature.
 *
 *  msghash64 is used as a big-endian integer without truncation (it is
 *  shorter than the group order). The created signature is always in lower-S
 *  form.
 *
 *  Returns: 1: signature created.
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not satp521d1_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash64: the 64-byte message hash being signed.
 *        seckey:    pointer to a 66-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   satp521d1_nonce_function_default).
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL for
 *                   satp521d1_nonce_function_default).
 */
SATP521D1_API int satp521d1_ecdsa_sign_recoverable(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey,
    satp521d1_nonce_function noncefp,
    const void *ndata
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Recover an ECDSA public key from a signature.
 *
 *  msghash64 is used as a big-endian integer without truncation (it is
 *  shorter than the group order).
 *
 *  Successful public key recovery guarantees that the signature, after
 *  normalization, passes satp521d1_ecdsa_verify. However, a recoverable
 *  signature that succeeds here is not guaranteed to be normalized when
 *  converted via satp521d1_ecdsa_recoverable_signature_convert; call
 *  satp521d1_ecdsa_signature_normalize if a normalized signature is required.
 *
 *  Returns: 1: public key successfully recovered.
 *           0: otherwise.
 *  Args: ctx:       pointer to a context object.
 *  Out:  pubkey:    pointer to the recovered public key.
 *  In:   sig:       pointer to an initialized recoverable signature.
 *        msghash64: the 64-byte message hash assumed to be signed.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ecdsa_recover(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const satp521d1_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_RECOVERY_H */
