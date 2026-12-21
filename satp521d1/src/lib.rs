//! Keys, Schnorr signatures, MuSig2 and ECDH on the satp521d1 curve,
//! y² = x³ − 3x + 167884 over 2^521 − 1.
//!
//! This crate is a safe API over libsatp521d1 (C), vendored in
//! `satp521d1-sys`. Signatures follow bip-satp521d1-tapscript: 66-byte keys,
//! 132-byte signatures, BIP 340 tagged SHA-256 hashes widened to 521 bits.
//!
//! **Research code. Unaudited. Do not use it to secure funds.**
//!
//! ```
//! use satp521d1::{Keypair, SecretKey};
//!
//! let sk = SecretKey::from_bytes(&[1; 66]).unwrap();
//! let keypair = Keypair::from_secret_key(&sk);
//! let sig = keypair.sign_with_aux(b"hello", &[0; 32]);
//! keypair.public_key().verify(b"hello", &sig).unwrap();
//! ```

#![forbid(unsafe_op_in_unsafe_fn)]

use core::fmt;
use std::sync::OnceLock;

use satp521d1_sys as ffi;
use zeroize::Zeroize;

pub mod compat;
pub mod ecdh;
pub mod musig;
#[cfg(feature = "pure")]
pub mod pure;

/// Length of a secret key or scalar.
pub const SECRET_KEY_LEN: usize = 66;
/// Length of a compressed public key.
pub const PUBLIC_KEY_LEN: usize = 66;
/// Length of an uncompressed public key.
pub const UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 133;
/// Length of a Schnorr signature.
pub const SIGNATURE_LEN: usize = 132;

/// Errors returned by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Zero, or not below the group order.
    InvalidSecretKey,
    /// Not a valid point encoding, or the point at infinity.
    InvalidPublicKey,
    /// The signature does not verify.
    InvalidSignature,
    /// A tweak was out of range or gave the point at infinity.
    InvalidTweak,
    /// A MuSig2 nonce failed to parse or aggregate.
    InvalidNonce,
    /// A MuSig2 partial signature failed to parse or verify.
    InvalidPartialSignature,
    /// An input had the wrong length.
    InvalidLength,
    /// The operating system's random number generator failed.
    Rng,
    /// The C library refused the call for another reason.
    Failed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidSecretKey => "invalid secret key",
            Error::InvalidPublicKey => "invalid public key",
            Error::InvalidSignature => "invalid signature",
            Error::InvalidTweak => "invalid tweak",
            Error::InvalidNonce => "invalid nonce",
            Error::InvalidPartialSignature => "invalid partial signature",
            Error::InvalidLength => "invalid length",
            Error::Rng => "random number generator failed",
            Error::Failed => "operation failed",
        })
    }
}

impl std::error::Error for Error {}

/// A signing context, created and randomized once per process.
struct Context(*mut ffi::satp521d1_context);

// SAFETY: after creation and randomization the context is only passed as a
// const pointer, which libsatp521d1 (like libsecp256k1) allows from several
// threads at once.
unsafe impl Send for Context {}
unsafe impl Sync for Context {}

fn ctx() -> *const ffi::satp521d1_context {
    static CTX: OnceLock<Context> = OnceLock::new();
    CTX.get_or_init(|| {
        // SAFETY: valid flags; the result is checked for NULL.
        let ctx = unsafe { ffi::satp521d1_context_create(ffi::SATP521D1_CONTEXT_NONE) };
        assert!(!ctx.is_null(), "satp521d1_context_create failed");
        // Blinding protects signing and key generation against side
        // channels, so refuse to run without it rather than degrade silently.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS randomness is needed to blind the satp521d1 context");
        // SAFETY: ctx is a valid, non-static context; seed is 32 bytes.
        let ok = unsafe { ffi::satp521d1_context_randomize(ctx, seed.as_ptr()) };
        seed.zeroize();
        assert_eq!(ok, 1, "satp521d1_context_randomize failed");
        Context(ctx)
    })
    .0
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Rng)?;
    Ok(out)
}

fn check(ok: i32, err: Error) -> Result<(), Error> {
    if ok == 1 { Ok(()) } else { Err(err) }
}

/// A secret key: a scalar in [1, n − 1], 66 bytes big-endian.
#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    /// Parses a 66-byte big-endian secret key.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        // SAFETY: ctx and a 66-byte input.
        check(
            unsafe { ffi::satp521d1_ec_seckey_verify(ctx(), bytes.as_ptr()) },
            Error::InvalidSecretKey,
        )?;
        Ok(Self(*bytes))
    }

    /// Parses a secret key from a slice of 66 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes.try_into().map_err(|_| Error::InvalidLength)?)
    }

    /// Draws a secret key from the operating system's random number generator.
    pub fn generate() -> Result<Self, Error> {
        loop {
            let mut bytes = random::<SECRET_KEY_LEN>()?;
            // Clear the seven spare bits so most draws are below n.
            bytes[0] &= 0x01;
            let key = Self::from_bytes(&bytes);
            bytes.zeroize();
            if let Ok(key) = key {
                return Ok(key);
            }
        }
    }

    /// The 66 big-endian bytes of the key.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        self.0
    }

    /// Borrows the 66 big-endian bytes of the key.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// The public key `sk·G`.
    pub fn public_key(&self) -> PublicKey {
        let mut pk = ffi::satp521d1_pubkey::new();
        // SAFETY: a valid key (checked on construction) and output buffer.
        let ok = unsafe { ffi::satp521d1_ec_pubkey_create(ctx(), &mut pk, self.0.as_ptr()) };
        assert_eq!(ok, 1, "valid secret key");
        PublicKey(pk)
    }

    /// `n − sk`.
    pub fn negate(&self) -> Self {
        let mut out = self.clone();
        // SAFETY: valid key buffer.
        let ok = unsafe { ffi::satp521d1_ec_seckey_negate(ctx(), out.0.as_mut_ptr()) };
        assert_eq!(ok, 1, "valid secret key");
        out
    }

    /// `sk + t mod n`. Fails if `t ≥ n` or the sum is zero.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let mut out = self.clone();
        // SAFETY: valid key buffer and 66-byte tweak.
        let ok = unsafe {
            ffi::satp521d1_ec_seckey_tweak_add(ctx(), out.0.as_mut_ptr(), tweak.as_ptr())
        };
        check(ok, Error::InvalidTweak)?;
        Ok(out)
    }

    /// `sk · t mod n`. Fails if `t` is zero or `t ≥ n`.
    pub fn mul_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let mut out = self.clone();
        // SAFETY: valid key buffer and 66-byte tweak.
        let ok = unsafe {
            ffi::satp521d1_ec_seckey_tweak_mul(ctx(), out.0.as_mut_ptr(), tweak.as_ptr())
        };
        check(ok, Error::InvalidTweak)?;
        Ok(out)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// A public key: a point on the curve other than infinity.
#[derive(Clone, Copy)]
pub struct PublicKey(pub(crate) ffi::satp521d1_pubkey);

impl PublicKey {
    /// Parses a 66-byte compressed key (x with the parity of y in bit 7 of
    /// byte 0) or a 133-byte uncompressed key.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN && bytes.len() != UNCOMPRESSED_PUBLIC_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let mut pk = ffi::satp521d1_pubkey::new();
        // SAFETY: input pointer and length match.
        let ok =
            unsafe { ffi::satp521d1_ec_pubkey_parse(ctx(), &mut pk, bytes.as_ptr(), bytes.len()) };
        check(ok, Error::InvalidPublicKey)?;
        Ok(Self(pk))
    }

    /// Parses a 66-byte compressed key.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, Error> {
        Self::from_slice(bytes)
    }

    /// The 66-byte compressed encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        let mut len = out.len();
        // SAFETY: 66-byte output buffer with its length.
        let ok = unsafe {
            ffi::satp521d1_ec_pubkey_serialize(
                ctx(),
                out.as_mut_ptr(),
                &mut len,
                &self.0,
                ffi::SATP521D1_EC_COMPRESSED,
            )
        };
        assert!(ok == 1 && len == PUBLIC_KEY_LEN, "serializing a parsed key");
        out
    }

    /// The 133-byte uncompressed encoding (0x04 || x || y).
    pub fn to_uncompressed(&self) -> [u8; UNCOMPRESSED_PUBLIC_KEY_LEN] {
        let mut out = [0u8; UNCOMPRESSED_PUBLIC_KEY_LEN];
        let mut len = out.len();
        // SAFETY: 133-byte output buffer with its length.
        let ok = unsafe {
            ffi::satp521d1_ec_pubkey_serialize(
                ctx(),
                out.as_mut_ptr(),
                &mut len,
                &self.0,
                ffi::SATP521D1_EC_UNCOMPRESSED,
            )
        };
        assert!(
            ok == 1 && len == UNCOMPRESSED_PUBLIC_KEY_LEN,
            "serializing a parsed key"
        );
        out
    }

    /// Verifies a Schnorr signature on a message of any length.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        // SAFETY: 132-byte signature, message pointer and length, parsed key.
        let ok = unsafe {
            ffi::satp521d1_schnorrsig_verify(
                ctx(),
                sig.0.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                &self.0,
            )
        };
        check(ok, Error::InvalidSignature)
    }

    /// `−P`.
    pub fn negate(&self) -> Self {
        let mut out = *self;
        // SAFETY: parsed key.
        let ok = unsafe { ffi::satp521d1_ec_pubkey_negate(ctx(), &mut out.0) };
        assert_eq!(ok, 1, "parsed key");
        out
    }

    /// `P + t·G`. Fails if `t ≥ n` or the sum is infinity.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let mut out = *self;
        // SAFETY: parsed key and 66-byte tweak.
        let ok = unsafe { ffi::satp521d1_ec_pubkey_tweak_add(ctx(), &mut out.0, tweak.as_ptr()) };
        check(ok, Error::InvalidTweak)?;
        Ok(out)
    }

    /// `t·P`. Fails if `t` is zero or `t ≥ n`.
    pub fn mul_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let mut out = *self;
        // SAFETY: parsed key and 66-byte tweak.
        let ok = unsafe { ffi::satp521d1_ec_pubkey_tweak_mul(ctx(), &mut out.0, tweak.as_ptr()) };
        check(ok, Error::InvalidTweak)?;
        Ok(out)
    }

    /// The sum of several keys. Fails on an empty list or if the sum is
    /// infinity.
    pub fn combine(keys: &[&PublicKey]) -> Result<Self, Error> {
        let ptrs: Vec<*const ffi::satp521d1_pubkey> =
            keys.iter().map(|k| &k.0 as *const _).collect();
        let mut out = ffi::satp521d1_pubkey::new();
        if ptrs.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        // SAFETY: an array of valid key pointers with its length.
        let ok =
            unsafe { ffi::satp521d1_ec_pubkey_combine(ctx(), &mut out, ptrs.as_ptr(), ptrs.len()) };
        check(ok, Error::InvalidPublicKey)?;
        Ok(Self(out))
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: two parsed keys.
        unsafe { ffi::satp521d1_ec_pubkey_cmp(ctx(), &self.0, &other.0) == 0 }
    }
}

impl Eq for PublicKey {}

impl core::hash::Hash for PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(")?;
        for b in self.to_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A 132-byte Schnorr signature: the encoded nonce point R, then s.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature(pub(crate) [u8; SIGNATURE_LEN]);

impl Signature {
    /// Wraps 132 bytes. The encoding is checked when the signature is
    /// verified.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(*bytes)
    }

    /// Wraps a slice of 132 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(bytes.try_into().map_err(|_| Error::InvalidLength)?))
    }

    /// The 132 signature bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }

    /// Borrows the 132 signature bytes.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A secret key with its public key precomputed, for signing.
pub struct Keypair(pub(crate) ffi::satp521d1_keypair);

impl Keypair {
    /// Builds a keypair from a secret key.
    pub fn from_secret_key(sk: &SecretKey) -> Self {
        let mut kp = ffi::satp521d1_keypair::new();
        // SAFETY: a valid key and an output buffer.
        let ok = unsafe { ffi::satp521d1_keypair_create(ctx(), &mut kp, sk.0.as_ptr()) };
        assert_eq!(ok, 1, "valid secret key");
        Self(kp)
    }

    /// Draws a fresh keypair.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_secret_key(&SecretKey::generate()?))
    }

    /// The secret key.
    pub fn secret_key(&self) -> SecretKey {
        let mut sk = SecretKey([0; SECRET_KEY_LEN]);
        // SAFETY: valid keypair and 66-byte output.
        let ok = unsafe { ffi::satp521d1_keypair_sec(ctx(), sk.0.as_mut_ptr(), &self.0) };
        assert_eq!(ok, 1, "valid keypair");
        sk
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        let mut pk = ffi::satp521d1_pubkey::new();
        // SAFETY: valid keypair and output buffer.
        let ok = unsafe { ffi::satp521d1_keypair_pub(ctx(), &mut pk, &self.0) };
        assert_eq!(ok, 1, "valid keypair");
        PublicKey(pk)
    }

    /// Adds `t` to the secret key and `t·G` to the public key.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let mut out = Self(self.0);
        // SAFETY: valid keypair and 66-byte tweak.
        let ok = unsafe { ffi::satp521d1_keypair_tweak_add(ctx(), &mut out.0, tweak.as_ptr()) };
        check(ok, Error::InvalidTweak)?;
        Ok(out)
    }

    /// Signs a message of any length with 32 bytes of auxiliary randomness
    /// (bip-satp521d1-tapscript's default signing).
    pub fn sign_with_aux(&self, msg: &[u8], aux_rand: &[u8; 32]) -> Signature {
        let mut sig = [0u8; SIGNATURE_LEN];
        let mut params = ffi::satp521d1_schnorrsig_extraparams {
            magic: ffi::SATP521D1_SCHNORRSIG_EXTRAPARAMS_MAGIC,
            noncefp: None,
            ndata: aux_rand.as_ptr() as *mut _,
        };
        // SAFETY: 132-byte output, message pointer and length, valid keypair,
        // extraparams whose ndata points at 32 bytes that the default nonce
        // function only reads.
        let ok = unsafe {
            ffi::satp521d1_schnorrsig_sign_custom(
                ctx(),
                sig.as_mut_ptr(),
                msg.as_ptr(),
                msg.len(),
                &self.0,
                &mut params,
            )
        };
        assert_eq!(ok, 1, "signing with a valid keypair");
        Signature(sig)
    }

    /// Signs a message with fresh auxiliary randomness from the operating
    /// system.
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        Ok(self.sign_with_aux(msg, &random::<32>()?))
    }
}

impl Clone for Keypair {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.0.data.zeroize();
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Keypair").field(&self.public_key()).finish()
    }
}

#[allow(dead_code)]
fn _assert_traits() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<SecretKey>();
    send_sync::<PublicKey>();
    send_sync::<Keypair>();
}
