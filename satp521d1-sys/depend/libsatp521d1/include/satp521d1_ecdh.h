#ifndef SATP521D1_ECDH_H
#define SATP521D1_ECDH_H

#include "satp521d1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A pointer to a function that hashes an EC point to obtain an ECDH secret.
 *
 *  Returns: 1 if the point was successfully hashed.
 *           0 will cause satp521d1_ecdh to fail and return 0.
 *           Other return values are not allowed, and the behavior of
 *           satp521d1_ecdh is undefined for other return values.
 *  Out: output: pointer to an array to be filled by the function.
 *  In:     x66: pointer to a 66-byte big-endian x coordinate.
 *          y66: pointer to a 66-byte big-endian y coordinate.
 *         data: arbitrary data pointer that is passed through.
 */
typedef int (*satp521d1_ecdh_hash_function)(
    unsigned char *output,
    const unsigned char *x66,
    const unsigned char *y66,
    void *data
);

/** An implementation of a SHA-512 hash function that hashes the 66-byte
 *  compressed satp521d1 public key encoding (x big-endian with y parity in
 *  bit 7 of byte 0). Populates the output parameter with 64 bytes.
 */
SATP521D1_API const satp521d1_ecdh_hash_function satp521d1_ecdh_hash_function_sha512;

/** A default ECDH hash function (currently equal to
 *  satp521d1_ecdh_hash_function_sha512). Populates output with 64 bytes.
 */
SATP521D1_API const satp521d1_ecdh_hash_function satp521d1_ecdh_hash_function_default;

/** Compute an EC Diffie-Hellman secret in constant time.
 *
 *  Returns: 1: exponentiation was successful.
 *           0: scalar was invalid (zero or overflow) or hashfp returned 0.
 *  Args:   ctx: pointer to a context object.
 *  Out: output: pointer to an array to be filled by hashfp.
 *  In:  pubkey: pointer to a satp521d1_pubkey containing an initialized public
 *  key.
 *       seckey: a 66-byte scalar with which to multiply the point.
 *       hashfp: pointer to a hash function. If NULL,
 *               satp521d1_ecdh_hash_function_sha512 is used (in which case
 *               64 bytes will be written to output).
 *         data: arbitrary data pointer passed through to hashfp (can be NULL
 *               for satp521d1_ecdh_hash_function_sha512).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ecdh(
    const satp521d1_context *ctx,
    unsigned char *output,
    const satp521d1_pubkey *pubkey,
    const unsigned char *seckey,
    satp521d1_ecdh_hash_function hashfp,
    void *data
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_ECDH_H */
