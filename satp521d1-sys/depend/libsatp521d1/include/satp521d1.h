#ifndef SATP521D1_H
#define SATP521D1_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/** Unless explicitly stated all pointer arguments must not be NULL.
 *
 * The following rules specify the order of arguments in API calls:
 *
 * 1. Context pointers go first, followed by output arguments, combined
 *    output/input arguments, and finally input-only arguments.
 * 2. Array lengths always immediately follow the argument whose length
 *    they describe, even if this violates rule 1.
 * 3. Within the OUT/OUTIN/IN groups, pointers to data that is typically
 *    generated later go first. This means: signatures, public nonces, secret
 *    nonces, messages, public keys, secret keys, tweaks.
 * 4. Arguments that are not data pointers go last, from more complex to less
 *    complex: function pointers, algorithm names, messages, void pointers,
 *    counts, flags, booleans.
 * 5. Opaque data pointers follow the function pointer they are to be passed to.
 */

/** Opaque data structure that holds context information.
 *
 *  The primary purpose of context objects is to store randomization data for
 *  enhanced protection against side-channel leakage. This protection is only
 *  effective if the context is randomized after its creation. See
 *  satp521d1_context_create for creation of contexts and
 *  satp521d1_context_randomize for randomization.
 *
 *  A secondary purpose of context objects is to store pointers to callback
 *  functions that the library will call when certain error states arise. See
 *  satp521d1_context_set_error_callback as well as
 *  satp521d1_context_set_illegal_callback for details.
 *
 *  A constructed context can safely be used from multiple threads
 *  simultaneously, but API calls that take a non-const pointer to a context
 *  need exclusive access to it. In particular this is the case for
 *  satp521d1_context_destroy, satp521d1_context_preallocated_destroy, and
 *  satp521d1_context_randomize.
 */
typedef struct satp521d1_context_struct satp521d1_context;

/** Opaque data structure that holds a parsed and valid public key.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 132 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission,
 *  use satp521d1_ec_pubkey_serialize and satp521d1_ec_pubkey_parse. To compare
 *  keys, use satp521d1_ec_pubkey_cmp.
 */
typedef struct satp521d1_pubkey {
    unsigned char data[132];
} satp521d1_pubkey;

/** Opaque data structure that holds a parsed ECDSA signature.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 132 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage, transmission, or
 *  comparison, use the satp521d1_ecdsa_signature_serialize_* and
 *  satp521d1_ecdsa_signature_parse_* functions.
 */
typedef struct satp521d1_ecdsa_signature {
    unsigned char data[132];
} satp521d1_ecdsa_signature;

/** A pointer to a function to deterministically generate a nonce.
 *
 * Returns: 1 if a nonce was successfully generated. 0 will cause signing to
 *          fail.
 * Out:     nonce66:   pointer to a 66-byte array to be filled by the function.
 *                     Custom nonce functions MUST write the full 66 bytes;
 *                     32-byte callbacks such as upstream
 *                     secp256k1_nonce_function_rfc6979 are NOT compatible and
 *                     will be rejected if they leave either end untouched.
 * In:      msg64:     the 64-byte message hash being signed (will not be NULL).
 *          key66:     pointer to a 66-byte secret key (will not be NULL).
 *          algo16:    pointer to a 16-byte array describing the signature
 *                     algorithm (will be NULL for ECDSA for compatibility).
 *          data:      Arbitrary data pointer that is passed through.
 *          attempt:   how many iterations we have tried to find a nonce.
 *                     This will almost always be 0, but different attempt
 *                     values are required to result in a different nonce.
 *
 * Except for test cases, this function should compute some cryptographic hash
 * of the message, the algorithm, the key and the attempt.
 */
typedef int (*satp521d1_nonce_function)(
    unsigned char *nonce66,
    const unsigned char *msg64,
    const unsigned char *key66,
    const unsigned char *algo16,
    void *data,
    unsigned int attempt
);

/* When this header is used at build-time the SATP521D1_BUILD define needs to be
 * set to correctly setup export attributes and nullness checks. */
#ifndef SATP521D1_BUILD
# define SATP521D1_NO_BUILD
#endif

/* Symbol visibility. */
#if !defined(SATP521D1_API) && defined(SATP521D1_NO_API_VISIBILITY_ATTRIBUTES)
#    define SATP521D1_API extern
#endif
#if !defined(SATP521D1_API)
#    if defined(SATP521D1_BUILD)
#        if defined(_WIN32) && (defined(SATP521D1_DLL_EXPORT) || defined(DLL_EXPORT))
#            define SATP521D1_API extern __declspec(dllexport)
#        elif !defined(_WIN32) && defined(__GNUC__) && (__GNUC__ >= 4)
#            define SATP521D1_API extern __attribute__ ((visibility("default")))
#        else
#            define SATP521D1_API extern
#        endif
#    else
#        if defined(_WIN32) && !defined(SATP521D1_STATIC)
#            define SATP521D1_API extern __declspec(dllimport)
#        else
#            define SATP521D1_API extern
#        endif
#    endif
#endif

/* Warning attributes. NONNULL is not used if SATP521D1_BUILD is set to avoid
 * the compiler optimizing out paranoid null checks. */
#if defined(__GNUC__)
# define SATP521D1_WARN_UNUSED_RESULT __attribute__ ((__warn_unused_result__))
#else
# define SATP521D1_WARN_UNUSED_RESULT
#endif
#if !defined(SATP521D1_BUILD) && defined(__GNUC__)
# define SATP521D1_ARG_NONNULL(_x) __attribute__ ((__nonnull__(_x)))
#else
# define SATP521D1_ARG_NONNULL(_x)
#endif

/* Attribute for marking functions, types, and variables as deprecated. */
#if !defined(SATP521D1_BUILD) && defined(__has_attribute)
# if __has_attribute(__deprecated__)
#  define SATP521D1_DEPRECATED(_msg) __attribute__ ((__deprecated__(_msg)))
# else
#  define SATP521D1_DEPRECATED(_msg)
# endif
#else
# define SATP521D1_DEPRECATED(_msg)
#endif

/* All flags' lower 8 bits indicate what they're for. Do not use directly. */
#define SATP521D1_FLAGS_TYPE_MASK ((1 << 8) - 1)
#define SATP521D1_FLAGS_TYPE_CONTEXT (1 << 0)
#define SATP521D1_FLAGS_TYPE_COMPRESSION (1 << 1)
/* The higher bits contain the actual data. Do not use directly. */
#define SATP521D1_FLAGS_BIT_CONTEXT_VERIFY (1 << 8)
#define SATP521D1_FLAGS_BIT_CONTEXT_SIGN (1 << 9)
#define SATP521D1_FLAGS_BIT_CONTEXT_DECLASSIFY (1 << 10)
#define SATP521D1_FLAGS_BIT_COMPRESSION (1 << 8)

/** Context flags to pass to satp521d1_context_create,
 *  satp521d1_context_preallocated_size, and
 *  satp521d1_context_preallocated_create. */
#define SATP521D1_CONTEXT_NONE (SATP521D1_FLAGS_TYPE_CONTEXT)

/** Deprecated context flags, treated equivalent to SATP521D1_CONTEXT_NONE. */
#define SATP521D1_CONTEXT_VERIFY (SATP521D1_FLAGS_TYPE_CONTEXT | SATP521D1_FLAGS_BIT_CONTEXT_VERIFY)
#define SATP521D1_CONTEXT_SIGN (SATP521D1_FLAGS_TYPE_CONTEXT | SATP521D1_FLAGS_BIT_CONTEXT_SIGN)

/* Testing flag. Do not use. */
#define SATP521D1_CONTEXT_DECLASSIFY (SATP521D1_FLAGS_TYPE_CONTEXT | SATP521D1_FLAGS_BIT_CONTEXT_DECLASSIFY)

/** Flag to pass to satp521d1_ec_pubkey_serialize. */
#define SATP521D1_EC_COMPRESSED (SATP521D1_FLAGS_TYPE_COMPRESSION | SATP521D1_FLAGS_BIT_COMPRESSION)
#define SATP521D1_EC_UNCOMPRESSED (SATP521D1_FLAGS_TYPE_COMPRESSION)

/** Prefix bytes used for uncompressed and hybrid public key encodings. */
#define SATP521D1_TAG_PUBKEY_UNCOMPRESSED 0x04
#define SATP521D1_TAG_PUBKEY_HYBRID_EVEN 0x06
#define SATP521D1_TAG_PUBKEY_HYBRID_ODD 0x07

/** Serialized byte sizes for satp521d1 keys and signatures. */
#define SATP521D1_SECKEY_BYTES 66
#define SATP521D1_PUBKEY_COMPRESSED_BYTES 66
#define SATP521D1_PUBKEY_UNCOMPRESSED_BYTES 133
#define SATP521D1_ECDSA_SIG_COMPACT_BYTES 132
#define SATP521D1_ECDSA_SIG_DER_MAX_BYTES 139
/** ECDSA message hash length (for example a SHA-512 digest). */
#define SATP521D1_ECDSA_MSG_BYTES 64

/** A built-in constant satp521d1 context object with static storage duration,
 *  to be used in conjunction with satp521d1_selftest.
 *
 *  This context object offers *only limited functionality*, i.e., it cannot be
 *  used for API functions that perform computations involving secret keys,
 *  e.g., signing and public key generation. See satp521d1_context_create if you
 *  need a full context object that supports all functionality offered by the
 *  library.
 *
 *  It is highly recommended to call satp521d1_selftest before using this
 *  context.
 */
SATP521D1_API const satp521d1_context * const satp521d1_context_static;

/** Perform basic self tests (to be used in conjunction with
 *  satp521d1_context_static).
 *
 *  It is highly recommended to call this before using satp521d1_context_static.
 *  It is not necessary to call this function before using a context created
 *  with satp521d1_context_create (or satp521d1_context_preallocated_create),
 *  which performs the self tests automatically.
 *
 *  If the tests fail, this function calls the default error callback to abort
 *  the program.
 */
SATP521D1_API void satp521d1_selftest(void);

/** Create a satp521d1 context object (in dynamically allocated memory).
 *
 *  This function uses malloc at most once per call. If you need to avoid
 *  dynamic memory allocation entirely, see satp521d1_context_static and the
 *  functions in satp521d1_preallocated.h.
 *
 *  Returns: pointer to a newly created context object.
 *  In:      flags: Always set to SATP521D1_CONTEXT_NONE.
 */
SATP521D1_API satp521d1_context *satp521d1_context_create(
    unsigned int flags
) SATP521D1_WARN_UNUSED_RESULT;

/** Copy a satp521d1 context object (into dynamically allocated memory).
 *
 *  Cloning satp521d1_context_static is not possible.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx: pointer to a context to copy (not satp521d1_context_static).
 */
SATP521D1_API satp521d1_context *satp521d1_context_clone(
    const satp521d1_context *ctx
) SATP521D1_ARG_NONNULL(1) SATP521D1_WARN_UNUSED_RESULT;

/** Destroy a satp521d1 context object (created in dynamically allocated
 *  memory).
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using satp521d1_context_create
 *  or satp521d1_context_clone. Passing a context created with
 *  satp521d1_context_preallocated_create or
 *  satp521d1_context_preallocated_clone
 *  results in undefined behavior; use satp521d1_context_preallocated_destroy
 *  instead.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             satp521d1_context_create or satp521d1_context_clone (not
 *             satp521d1_context_static).
 */
SATP521D1_API void satp521d1_context_destroy(
    satp521d1_context *ctx
) SATP521D1_ARG_NONNULL(1);

/** Set a callback function to be called when an illegal argument is passed to
 *  an API call. It will only trigger for violations that are mentioned
 *  explicitly in the header.
 *
 *  The philosophy is that these shouldn't be dealt with through a specific
 *  return value, as calling code should not have branches to deal with the case
 *  that this code itself is broken.
 *
 *  On the other hand, during debug stage, one would want to be informed about
 *  such mistakes, and the default (crashing) may be inadvisable. Should this
 *  callback return instead of crashing, the return value and output arguments
 *  of the API function call are undefined. Moreover, the same API call may
 *  trigger the callback again in this case.
 *
 *  When this function has not been called (or called with fun==NULL), then the
 *  default callback will be used. The library provides a default callback which
 *  writes the message to stderr and calls abort.
 *
 *  Args: ctx:  pointer to a context object (not satp521d1_context_static).
 *  In:   fun:  pointer to a function to call when an illegal argument is
 *              passed to the API (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also satp521d1_context_set_error_callback.
 */
SATP521D1_API void satp521d1_context_set_illegal_callback(
    satp521d1_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) SATP521D1_ARG_NONNULL(1);

/** Set a callback function to be called when an internal consistency check
 *  fails.
 *
 *  The default callback writes an error message to stderr and calls abort
 *  to abort the program.
 *
 *  This can only trigger in case of a hardware failure, miscompilation,
 *  memory corruption, serious bug in the library, or other error that would
 *  result in undefined behaviour. It will not trigger due to mere incorrect
 *  usage of the API (see satp521d1_context_set_illegal_callback for that).
 *  After this callback returns, anything may happen, including crashing.
 *
 *  Args: ctx:  pointer to a context object (not satp521d1_context_static).
 *  In:   fun:  pointer to a function to call when an internal error occurs
 *              (NULL restores the default callback).
 *        data: opaque pointer to pass to fun, must be NULL for default.
 *
 *  See also satp521d1_context_set_illegal_callback.
 */
SATP521D1_API void satp521d1_context_set_error_callback(
    satp521d1_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) SATP521D1_ARG_NONNULL(1);

/** A pointer to a function implementing SHA256's internal compression
 *  function.
 *
 *  This function processes one or more contiguous 64-byte message blocks and
 *  updates the internal SHA256 state accordingly. The function is not
 *  responsible for counting consumed blocks or bytes, nor for performing
 *  padding.
 *
 * In/Out: state:    pointer to eight 32-bit words representing the current
 *                   internal state; updated in place.
 * In:     blocks64: pointer to n_blocks contiguous 64-byte blocks (no
 *                   alignment guarantees).
 *         n_blocks: number of contiguous 64-byte blocks to process.
 */
typedef void (*satp521d1_sha256_compression_function)(
    uint32_t *state,
    const unsigned char *blocks64,
    size_t n_blocks
);

/** Set a callback function to override the internal SHA256 compression
 *  function.
 *
 *  This installs a callback to replace the built-in block-compression step
 *  used by the library's internal SHA256 implementation. The provided callback
 *  must exactly implement the effect of n_blocks repeated applications of the
 *  SHA256 compression function.
 *
 *  The callback processes secrets such as secret keys, so it must run in
 *  constant time with respect to its input and must not keep or log it.
 *
 *  This API exists to support environments that wish to route the SHA256
 *  compression step through a hardware-accelerated or otherwise specialized
 *  implementation. It is NOT meant for replacing SHA256 with a different hash
 *  function.
 *
 *  satp521d1 uses SHA-256 (BIP340 tagged hashes) for the Schnorr nonces and
 *  challenges, MuSig2 and Silent Payments, and in the derivation of the
 *  signing context's blinding values (satp521d1_context_randomize); this
 *  callback applies to all of them. ECDSA (RFC 6979 with HMAC-SHA512), ECDH
 *  and satp521d1_tagged_sha512 use SHA-512 and are not affected.
 *
 *  Note: The provided function is tested against a set of known SHA256
 *  digests; invokes the context's illegal callback on any mismatch (which
 *  aborts by default), in order to catch basic misbehavior early. This is NOT
 *  a substitute for having proper test coverage of the supplied function
 *  outside this library.
 *
 *  Args: ctx:            pointer to a context object (not
 *                        satp521d1_context_static).
 *  In:   fn_compression: pointer to a compression function; passing NULL
 *                        restores the default implementation.
 */
SATP521D1_API void satp521d1_context_set_sha256_compression(
    satp521d1_context *ctx,
    satp521d1_sha256_compression_function fn_compression
) SATP521D1_ARG_NONNULL(1);

/** Parse a variable-length public key into the pubkey object.
 *
 *  Returns: 1 if the public key was fully valid.
 *           0 if the public key could not be parsed or is invalid.
 *  Args: ctx:      pointer to a context object.
 *  Out:  pubkey:   pointer to a pubkey object. If 1 is returned, it is set to
 *                  a parsed version of input. If not, its value is undefined.
 *  In:   input:    pointer to a serialized public key.
 *        inputlen: length of the array pointed to by input.
 *
 *  This function supports parsing compressed (66 bytes, big-endian x with y
 *  parity in bit 7 of byte 0; bits 6 to 1 of byte 0 must be zero, as x is
 *  below 2^521 - 1), uncompressed (133 bytes, header byte 0x04), or hybrid
 *  (133 bytes, header byte 0x06 or 0x07) public keys.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_parse(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const unsigned char *input,
    size_t inputlen
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Serialize a pubkey object into a serialized byte sequence.
 *
 *  Returns: 1 always.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to a 133-byte (if uncompressed) or 66-byte (if
 *                     compressed) byte array to place the serialized key in.
 *  In/Out: outputlen: pointer to an integer initially set to the size of
 *                     output, overwritten with the written size.
 *  In:     pubkey:    pointer to a satp521d1_pubkey containing an initialized
 *                     public key.
 *          flags:     SATP521D1_EC_COMPRESSED for compressed 66-byte format, or
 *                     SATP521D1_EC_UNCOMPRESSED for 133-byte uncompressed
 *  format.
 */
SATP521D1_API int satp521d1_ec_pubkey_serialize(
    const satp521d1_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const satp521d1_pubkey *pubkey,
    unsigned int flags
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Compare two public keys using lexicographic (of compressed serialization)
 *  order. Because the y-parity bit occupies bit 7 of byte 0 in compressed
 *  serialization, all even-y keys sort before all odd-y keys.
 *
 *  Returns: <0 if the first public key is less than the second
 *           >0 if the first public key is greater than the second
 *            0 if the two public keys are equal
 *  Args: ctx:     pointer to a context object.
 *  In:   pubkey1: first public key to compare.
 *        pubkey2: second public key to compare.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_cmp(
    const satp521d1_context *ctx,
    const satp521d1_pubkey *pubkey1,
    const satp521d1_pubkey *pubkey2
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Sort public keys using lexicographic (of compressed serialization) order.
 *  See satp521d1_ec_pubkey_cmp for the ordering details.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  In/Out: pubkeys:   array of pointers to pubkeys to sort.
 *  In:     n_pubkeys: number of elements in the pubkeys array.
 */
SATP521D1_API int satp521d1_ec_pubkey_sort(
    const satp521d1_context *ctx,
    const satp521d1_pubkey **pubkeys,
    size_t n_pubkeys
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2);

/** Parse an ECDSA signature in compact (132 bytes) format.
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:     pointer to a context object.
 *  Out:  sig:     pointer to a signature object.
 *  In:   input132: pointer to the 132-byte array to parse (66-byte big-endian R
 *                 followed by 66-byte big-endian S).
 *
 *  After the call, sig will always be initialized. If parsing failed or R or S
 *  are zero, the resulting sig is guaranteed to fail verification.
 */
SATP521D1_API int satp521d1_ecdsa_signature_parse_compact(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_signature *sig,
    const unsigned char *input132
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Parse a DER ECDSA signature.
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise.
 *  Args: ctx:      pointer to a context object.
 *  Out:  sig:      pointer to a signature object.
 *  In:   input:    pointer to the signature to be parsed.
 *        inputlen: length of the array pointed to by input.
 *
 *  This function accepts any valid DER encoded signature (including ASN.1 DER
 *  long-form sequence lengths >= 128), even if the encoded numbers are out of
 *  range (in which case verification is guaranteed to fail).
 */
SATP521D1_API int satp521d1_ecdsa_signature_parse_der(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_signature *sig,
    const unsigned char *input,
    size_t inputlen
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Serialize an ECDSA signature in DER format (at most 139 bytes).
 *
 *  Returns: 1 if enough space was available to serialize, 0 otherwise.
 *  Args:   ctx:       pointer to a context object.
 *  Out:    output:    pointer to an array to store the DER serialization.
 *  In/Out: outputlen: pointer to a length integer, initially set to the length
 *                     of output and overwritten with the serialization length
 *                     (even if 0 was returned).
 *  In:     sig:       pointer to an initialized signature object.
 */
SATP521D1_API int satp521d1_ecdsa_signature_serialize_der(
    const satp521d1_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const satp521d1_ecdsa_signature *sig
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Serialize an ECDSA signature in compact (132-byte) format.
 *
 *  Returns: 1 always.
 *  Args: ctx:      pointer to a context object.
 *  Out:  output132: pointer to a 132-byte array to store the compact
 *                  serialization.
 *  In:   sig:      pointer to an initialized signature object.
 */
SATP521D1_API int satp521d1_ecdsa_signature_serialize_compact(
    const satp521d1_context *ctx,
    unsigned char *output132,
    const satp521d1_ecdsa_signature *sig
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Verify an ECDSA signature.
 *
 *  Returns: 1: correct signature
 *           0: incorrect or unparseable signature
 *  Args:    ctx:       pointer to a context object.
 *  In:      sig:       the signature being verified.
 *           msghash64: the 64-byte message hash being verified (for
 *                      example SHA-512 of the message).
 *                      The verifier must make sure to apply a cryptographic
 *                      hash function to the message by itself and not accept
 *                      an msghash64 value directly. Otherwise, it would be
 *                      easy to create a "valid" signature without knowledge of
 *                      the secret key.
 *           pubkey:    pointer to an initialized public key to verify with.
 *
 *  The 512-bit msghash64 is shorter than the 521-bit group order, so per
 *  SEC1 section 4.1.3 / FIPS 186 it is used as a big-endian integer without
 *  truncation; it is always below the group order.
 *
 *  Only ECDSA signatures in lower-S form are accepted. See
 *  satp521d1_ecdsa_signature_normalize for details.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ecdsa_verify(
    const satp521d1_context *ctx,
    const satp521d1_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const satp521d1_pubkey *pubkey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Convert a signature to a normalized lower-S form.
 *
 *  Returns: 1 if sigin was not normalized, 0 if it already was.
 *  Args: ctx:    pointer to a context object.
 *  Out:  sigout: pointer to a signature to fill with the normalized form (can
 *                be NULL to only check, or identical to sigin).
 *  In:   sigin:  pointer to a signature to check/normalize.
 *
 *  The lower S value is always between 0x1 and
 *  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
 *  89CBA2843D41F23B1AB9C88AD2665ED7C386BCE681ECE0D4EC8FB7018BECA5C04,
 *  inclusive.
 */
SATP521D1_API int satp521d1_ecdsa_signature_normalize(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_signature *sigout,
    const satp521d1_ecdsa_signature *sigin
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(3);

/** An implementation of RFC 6979 section 3.2 with HMAC-SHA512 and qlen = 521
 *  as nonce generation function. The key material is the 66-byte secret key
 *  followed by the 66-byte int2octets(bits2int(msghash64) mod n) (that is,
 *  two zero bytes and msghash64). Each candidate T is two HMAC outputs (128
 *  bytes); its leftmost 521 bits (the first 66 bytes shifted right by 7 bits)
 *  are the nonce, retried if zero or not below n. If a data pointer is
 *  passed, it is assumed to be a pointer to 32 bytes of extra entropy, which
 *  is appended to the key material (RFC 6979 section 3.6).
 */
SATP521D1_API const satp521d1_nonce_function satp521d1_nonce_function_rfc6979;

/** A default safe nonce generation function (equal to
 *  satp521d1_nonce_function_rfc6979). */
SATP521D1_API const satp521d1_nonce_function satp521d1_nonce_function_default;

/** Create an ECDSA signature.
 *
 *  Returns: 1: signature created
 *           0: the nonce generation function failed, or the secret key was
 *              invalid.
 *  Args: ctx:       pointer to a context object (not satp521d1_context_static).
 *  Out:  sig:       pointer to a signature object.
 *  In:   msghash64: the 64-byte message hash being signed.
 *        seckey:    pointer to a 66-byte secret key.
 *        noncefp:   pointer to a nonce generation function (NULL uses
 *                   satp521d1_nonce_function_default). A custom noncefp must
 *                   write all 66 bytes; leaving the first or last 34 bytes
 *                   equal to 0xA5 is rejected as a truncated callback.
 *        ndata:     pointer to arbitrary data for noncefp (can be NULL; if
 *                   non-NULL with default noncefp, must point to 32 bytes).
 *
 *  msghash64 is used as a big-endian integer without truncation (it is
 *  shorter than the group order). The created signature is always in lower-S
 *  form.
 */
SATP521D1_API int satp521d1_ecdsa_sign(
    const satp521d1_context *ctx,
    satp521d1_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey,
    satp521d1_nonce_function noncefp,
    const void *ndata
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(4);

/** Verify an elliptic curve secret key.
 *
 *  A secret key is valid if it is not 0 and less than the satp521d1 curve order
 *  when interpreted as a 66-byte big-endian integer.
 *
 *  Returns: 1: secret key is valid
 *           0: secret key is invalid
 *  Args: ctx:    pointer to a context object.
 *  In:   seckey: pointer to a 66-byte secret key.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_seckey_verify(
    const satp521d1_context *ctx,
    const unsigned char *seckey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2);

/** Compute the public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key stored.
 *           0: secret was invalid, try again.
 *  Args: ctx:    pointer to a context object (not satp521d1_context_static).
 *  Out:  pubkey: pointer to the created public key.
 *  In:   seckey: pointer to a 66-byte secret key.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_create(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const unsigned char *seckey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Negates a secret key in place.
 *
 *  Returns: 0 if the given secret key is invalid according to
 *           satp521d1_ec_seckey_verify. 1 otherwise.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: seckey: pointer to the 66-byte secret key to be negated.
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_seckey_negate(
    const satp521d1_context *ctx,
    unsigned char *seckey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2);

/** Negates a public key in place.
 *
 *  Returns: 1 always.
 *  Args:   ctx:    pointer to a context object.
 *  In/Out: pubkey: pointer to the public key to be negated.
 */
SATP521D1_API int satp521d1_ec_pubkey_negate(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2);

/** Tweak a secret key by adding tweak to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting secret key would
 *           be invalid (zero). 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 66-byte secret key.
 *  In:     tweak66: pointer to a 66-byte tweak (valid seckey or 66 zero bytes).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_seckey_tweak_add(
    const satp521d1_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak66
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Tweak a public key by adding tweak times the generator to it.
 *
 *  Returns: 0 if the arguments are invalid or the resulting public key would
 *           be infinity. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak66: pointer to a 66-byte tweak (valid seckey or 66 zero bytes).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_tweak_add(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const unsigned char *tweak66
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Tweak a secret key by multiplying it by a tweak.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: seckey:  pointer to a 66-byte secret key.
 *  In:     tweak66: pointer to a 66-byte tweak (must be valid seckey).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_seckey_tweak_mul(
    const satp521d1_context *ctx,
    unsigned char *seckey,
    const unsigned char *tweak66
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Tweak a public key by multiplying it by a tweak value.
 *
 *  Returns: 0 if the arguments are invalid. 1 otherwise.
 *  Args:   ctx:     pointer to a context object.
 *  In/Out: pubkey:  pointer to a public key object.
 *  In:     tweak66: pointer to a 66-byte tweak (must be valid seckey).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_tweak_mul(
    const satp521d1_context *ctx,
    satp521d1_pubkey *pubkey,
    const unsigned char *tweak66
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Randomizes the context to provide enhanced protection against side-channel
 *  leakage.
 *
 *  Returns: 1: randomization successful
 *           0: error
 *  Args: ctx:    pointer to a context object (not satp521d1_context_static).
 *  In:   seed32: pointer to a 32-byte random seed (NULL resets to initial
 *                state).
 *
 *  While satp521d1 code is written and tested to be constant-time no matter
 *  what secret values are, it is possible that a compiler may output code which
 *  is not, and also that the CPU may not emit the same radio frequencies or
 *  draw the same amount of power for all values. Randomization of the context
 *  shields against side-channel observations which aim to exploit
 *  secret-dependent behaviour in certain computations which involve secret
 *  keys.
 *
 *  It is highly recommended to call this function on contexts returned from
 *  satp521d1_context_create or satp521d1_context_clone (or from the
 *  corresponding
 *  functions in satp521d1_preallocated.h) before using these contexts to call
 *  API functions that perform computations involving secret keys, e.g., signing
 *  and public key generation. It is possible to call this function more than
 *  once on the same context, and doing so before every few computations
 *  involving secret keys is recommended as a defense-in-depth measure.
 *  Randomization of the static context satp521d1_context_static is not
 *  supported.
 *
 *  Currently, the random seed is mainly used for blinding multiplications of a
 *  secret scalar with the elliptic curve base point. Multiplications of this
 *  kind are performed by those API functions which are documented to require a
 *  context that is not satp521d1_context_static (as a rule of thumb, functions
 *  taking a secret key or keypair, except ECDH which multiplies a caller
 *  point rather than the base point).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_context_randomize(
    satp521d1_context *ctx,
    const unsigned char *seed32
) SATP521D1_ARG_NONNULL(1);

/** Add a number of public keys together.
 *
 *  Returns: 1: the sum of the public keys is valid.
 *           0: the sum of the public keys is not valid (infinity).
 *  Args: ctx: pointer to a context object.
 *  Out:  out: pointer to a public key object for the resulting public key.
 *  In:   ins: pointer to array of pointers to public keys.
 *        n:   number of public keys to add together (must be at least 1).
 */
SATP521D1_API SATP521D1_WARN_UNUSED_RESULT int satp521d1_ec_pubkey_combine(
    const satp521d1_context *ctx,
    satp521d1_pubkey *out,
    const satp521d1_pubkey * const *ins,
    size_t n
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3);

/** Compute a tagged hash in the style of BIP-340, with SHA-512:
 *  SHA512(SHA512(tag)||SHA512(tag)||msg).
 *
 *  Returns: 1 always.
 *  Args: ctx:    pointer to a context object.
 *  Out:  hash64: pointer to a 64-byte array to store the resulting hash.
 *  In:   tag:    pointer to an array containing the tag.
 *        taglen: length of the tag array.
 *        msg:    pointer to an array containing the message.
 *        msglen: length of the message array.
 */
SATP521D1_API int satp521d1_tagged_sha512(
    const satp521d1_context *ctx,
    unsigned char *hash64,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *msg,
    size_t msglen
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_ARG_NONNULL(3) SATP521D1_ARG_NONNULL(5);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_H */
