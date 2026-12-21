#ifndef SATP521D1_EXTRAKEYS_H
#define SATP521D1_EXTRAKEYS_H

#include "satp521d1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** This module provides the satp521d1_keypair type and operations for pairing a
 *  secret key with its precomputed public key (used by schnorrsig and musig).
 *
 *  Unlike secp256k1 (which defines x-only public keys for BIP-340), satp521d1
 *  uses full (x, y) public keys (satp521d1_pubkey, serialized in 66 bytes with
 *  the y parity in bit 7 of byte 0), so no separate x-only key type is needed.
 */

/** Opaque data structure that holds a keypair consisting of a secret and a
 *  public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 198 bytes in size, and can be safely copied/moved.
 */
typedef struct satp521d1_keypair {
    unsigned char data[198];
} satp521d1_keypair;

/** Size in bytes of a satp521d1_keypair structure. */
#define SATP521D1_KEYPAIR_BYTES 198

/** Compute the keypair for a valid secret key.
 *
 *  See the documentation of satp521d1_ec_seckey_verify for more information
 *  about the validity of secret keys.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args:    ctx: pointer to a context object (not satp521d1_context_static).
 *  Out: keypair: pointer to the created keypair.
 *  In:   seckey: pointer to a 66-byte secret key.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_keypair_create(
    const satp521d1_context *ctx,
    satp521d1_keypair *keypair,
    const unsigned char *seckey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Get the secret key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: seckey: pointer to a 66-byte buffer for the secret key.
 *  In: keypair: pointer to a keypair.
 */
SATP521D1_API int satp521d1_keypair_sec(
    const satp521d1_context *ctx,
    unsigned char *seckey,
    const satp521d1_keypair *keypair
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Get the public key from a keypair.
 *
 *  Returns: 1 always.
 *  Args:   ctx: pointer to a context object.
 *  Out: pubkey: pointer to a pubkey object, set to the keypair public key.
 *  In: keypair: pointer to a keypair.
 */
SATP521D1_API int satp521d1_keypair_pub(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const satp521d1_keypair *keypair
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Tweak a keypair by adding tweak66 to the secret key and updating the public
 *  key accordingly.
 *
 *  Calling this function and then satp521d1_keypair_pub results in the same
 *  public key as calling satp521d1_keypair_pub and then
 *  satp521d1_ec_pubkey_tweak_add.
 *
 *  Returns: 0 if the arguments are invalid or the resulting keypair would be
 *           invalid (only when the tweak is the negation of the keypair's
 *           secret key). 1 otherwise.
 *
 *  Args:       ctx: pointer to a context object.
 *  In/Out: keypair: pointer to a keypair to apply the tweak to. Will be set to
 *                   an invalid value if this function returns 0.
 *  In:     tweak66: pointer to a 66-byte tweak, which must be valid according
 *                   to satp521d1_ec_seckey_verify or 66 zero bytes.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_keypair_tweak_add(
    const satp521d1_context *ctx,
    satp521d1_keypair *keypair,
    const unsigned char *tweak66
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_EXTRAKEYS_H */
