//! A pure-Rust implementation of satp521d1 keys and Schnorr signatures
//! (feature `pure`).
//!
//! It produces the same keys and signatures as the C-backed types at the
//! crate root, and accepts and rejects exactly the same signatures. It covers
//! key derivation, signing and verification only; MuSig2, ECDH and tweaks
//! remain C-only.
//!
//! Operations on secrets (public key derivation, signing) are written to run
//! in constant time: fixed-window multiplication of G with masked table
//! reads and complete addition formulas, no branches or table indexes that
//! depend on secret data. That is by construction only; no tool has checked
//! the compiled code. Verification is variable time, as it only handles
//! public data.
//!
//! ```
//! use satp521d1::pure::{Keypair, SecretKey};
//!
//! let sk = SecretKey::from_bytes(&[1; 66]).unwrap();
//! let keypair = Keypair::from_secret_key(&sk);
//! let sig = keypair.sign_with_aux(b"hello", &[0; 32]);
//! keypair.public_key().verify(b"hello", &sig).unwrap();
//! ```

#![forbid(unsafe_code)]

use core::fmt;

use zeroize::Zeroize;

use crate::{Error, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN, Signature};

mod ct;
mod field;
mod group;
mod hash;
mod scalar;
#[doc(hidden)]
pub mod testing;

use field::Fe;
use group::{Affine, Jac};
use scalar::Scalar;

/// A secret key: a scalar in [1, n − 1], 66 bytes big-endian.
#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

impl SecretKey {
    /// Parses a 66-byte big-endian secret key.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let (mut d, overflow) = Scalar::from_bytes(bytes);
        let bad = overflow | d.is_zero_mask();
        d.zeroize();
        if bad != 0 {
            return Err(Error::InvalidSecretKey);
        }
        Ok(Self(*bytes))
    }

    /// Parses a secret key from a slice of 66 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes.try_into().map_err(|_| Error::InvalidLength)?)
    }

    /// Draws a secret key from the operating system's random number generator.
    pub fn generate() -> Result<Self, Error> {
        loop {
            let mut bytes = crate::random::<SECRET_KEY_LEN>()?;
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

    fn scalar(&self) -> Scalar {
        Scalar::from_bytes(&self.0).0
    }

    /// The public key `sk·G`.
    pub fn public_key(&self) -> PublicKey {
        let mut d = self.scalar();
        let pk = PublicKey::from_point(group::mul_gen_ct(&d).to_affine());
        d.zeroize();
        pk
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
pub struct PublicKey {
    point: Affine,
    bytes: [u8; PUBLIC_KEY_LEN],
}

impl PublicKey {
    fn from_point(point: Affine) -> Self {
        Self {
            bytes: point.encode(),
            point,
        }
    }

    /// Parses a 66-byte compressed key (x with the parity of y in bit 7 of
    /// byte 0).
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, Error> {
        let point = Affine::decode(bytes).ok_or(Error::InvalidPublicKey)?;
        Ok(Self {
            point,
            bytes: *bytes,
        })
    }

    /// Parses a 66-byte compressed key from a slice. (The 133-byte
    /// uncompressed form is not supported here.)
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes.try_into().map_err(|_| Error::InvalidLength)?)
    }

    /// The 66-byte compressed encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.bytes
    }

    /// Verifies a Schnorr signature on a message of any length.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        let (rx, r_odd, e, s) = self.parse_sig(msg, sig).ok_or(Error::InvalidSignature)?;
        if verify_xo(&rx, r_odd, &self.point, &e, &s) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// The checks every verification path shares: s below n, the x of R
    /// below p; then the challenge e.
    fn parse_sig(&self, msg: &[u8], sig: &Signature) -> Option<(Fe, bool, Scalar, Scalar)> {
        let sig: &[u8; SIGNATURE_LEN] = &sig.0;
        let (r, s) = sig.split_at(66);
        let (s, overflow) = Scalar::from_bytes(s.try_into().unwrap());
        if overflow != 0 {
            return None;
        }
        let r: &[u8; 66] = r.try_into().unwrap();
        let mut rx = *r;
        rx[0] &= 0x7f;
        let rx = Fe::from_bytes(&rx)?;
        let e = challenge(r, &self.bytes, msg);
        Some((rx, r[0] >> 7 == 1, e, s))
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl core::hash::Hash for PublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(")?;
        for b in self.bytes {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A secret key with its public key precomputed, for signing.
pub struct Keypair {
    sk: Scalar,
    sk_bytes: [u8; SECRET_KEY_LEN],
    pk: PublicKey,
}

impl Keypair {
    /// Builds a keypair from a secret key.
    pub fn from_secret_key(sk: &SecretKey) -> Self {
        Self {
            sk: sk.scalar(),
            sk_bytes: sk.0,
            pk: sk.public_key(),
        }
    }

    /// Draws a fresh keypair.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_secret_key(&SecretKey::generate()?))
    }

    /// The secret key.
    pub fn secret_key(&self) -> SecretKey {
        SecretKey(self.sk_bytes)
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.pk
    }

    /// Signs a message of any length with 32 bytes of auxiliary randomness
    /// (bip-satp521d1-tapscript's default signing).
    pub fn sign_with_aux(&self, msg: &[u8], aux_rand: &[u8; 32]) -> Signature {
        let pk = &self.pk.bytes;
        let mut t = hash::aux().hash(&[aux_rand]);
        for (t, k) in t.iter_mut().zip(&self.sk_bytes) {
            *t ^= k;
        }
        let mut nonce = hash::nonce().hash(&[&t, pk, msg]);
        nonce[0] &= 0x01;
        let (mut k, _) = Scalar::from_bytes(&nonce);
        // k = 0 has probability about 2^-521; like libsatp521d1, compute with
        // k = 1 in constant time and refuse at the end.
        let k_zero = k.is_zero_mask();
        k = k.select(&Scalar::ONE, k_zero);
        let r = group::mul_gen_ct(&k).to_affine().encode();
        let e = challenge(&r, pk, msg);
        let s = k.add(&e.mul(&self.sk));
        t.zeroize();
        nonce.zeroize();
        k.zeroize();
        assert!(k_zero == 0, "signing nonce is zero");
        let mut sig = [0u8; SIGNATURE_LEN];
        sig[..66].copy_from_slice(&r);
        sig[66..].copy_from_slice(&s.to_bytes());
        Signature(sig)
    }

    /// Signs a message with fresh auxiliary randomness from the operating
    /// system.
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        Ok(self.sign_with_aux(msg, &crate::random::<32>()?))
    }
}

impl Clone for Keypair {
    fn clone(&self) -> Self {
        Self {
            sk: self.sk,
            sk_bytes: self.sk_bytes,
            pk: self.pk,
        }
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.sk.zeroize();
        self.sk_bytes.zeroize();
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Keypair").field(&self.pk).finish()
    }
}

/// hash_to_scalar("challenge", r || pk || msg).
fn challenge(r: &[u8; 66], pk: &[u8; 66], msg: &[u8]) -> Scalar {
    let mut h = hash::challenge().hash(&[r, pk, msg]);
    h[0] &= 0x01;
    Scalar::from_bytes(&h).0
}

/// R' = s·G − e·P computed at full width, compared with (rx, parity).
fn verify_full(rx: &Fe, r_odd: bool, pk: &Affine, e: &Scalar, s: &Scalar) -> bool {
    match group::ecmult_vartime(&[(*pk, e.neg())], s).to_affine() {
        None => false,
        Some(r) => r.x.eq_vartime(rx) && r.y.is_odd() == r_odd,
    }
}

/// 2D verification (Antipa et al.), as libsatp521d1's `satp_schnorr_verify_xo`.
///
/// With v·e ≡ ±u (mod n) and 0 < v < 2^261, u < 2^261 from the half-GCD,
/// v·(R − s·G + e·P) = v·R ± u·P − (v·s)·G. Since n is prime and 0 < v < n,
/// it is infinity exactly when R = s·G − e·P. R must decode: if rx is not on
/// the curve no R' can match. Falls back to the full-width check when the
/// half-GCD returns nothing.
fn verify_xo(rx: &Fe, r_odd: bool, pk: &Affine, e: &Scalar, s: &Scalar) -> bool {
    let Some((u, u_neg, v)) = scalar::half_gcd(e) else {
        return verify_full(rx, r_odd, pk, e, s);
    };
    let Some(r) = Affine::decompress(rx, r_odd) else {
        return false;
    };
    let pk = if u_neg { pk.neg() } else { *pk };
    let w = v.mul(s).neg();
    group::ecmult_vartime(&[(r, v), (pk, u)], &w).is_infinity()
}

#[allow(dead_code)]
fn _assert_traits() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<SecretKey>();
    send_sync::<PublicKey>();
    send_sync::<Keypair>();
    let _ = Jac::INF;
}
