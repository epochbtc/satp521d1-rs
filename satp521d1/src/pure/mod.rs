//! A pure-Rust implementation of satp521d1 keys, Schnorr signatures, key
//! tweaks, ECDH and MuSig2 (feature `pure`).
//!
//! It produces the same keys, signatures, tweaked keys, shared secrets and
//! MuSig2 nonces and partial signatures as the C-backed types at the crate
//! root, and accepts and rejects exactly the same signatures, tweaks and
//! encodings.
//!
//! Operations on secrets (public key derivation, signing, secret-key tweaks,
//! ECDH, MuSig2 nonce generation and partial signing) are written to run in constant time: fixed-window multiplication
//! with masked table reads and complete addition and doubling formulas, no
//! branches or table indexes that depend on secret data. That is by
//! construction only; no tool has checked the compiled code. Verification
//! and public-key tweaks are variable time, as they only handle public data.
//!
//! Secret intermediates (scalars, nonces, the points and field elements of
//! the constant-time multiplications, hash states and digests that absorbed
//! a secret) are overwritten with zeros when they are no longer needed, on
//! error paths too, and the stack the multiplications used is overwritten
//! after they return. The compiler may still leave copies in registers, in
//! stack slots of the caller's frame, or behind a move; Rust gives no way to
//! reach those.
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

use zeroize::{Zeroize, Zeroizing};

use crate::{Error, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN, Signature};

mod ct;
pub mod ecdh;
mod field;
mod group;
mod hash;
pub mod musig;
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
        let d = Zeroizing::new(self.scalar());
        PublicKey::from_point(mul_gen_affine(&d))
    }

    /// `n − sk`.
    pub fn negate(&self) -> Self {
        let d = Zeroizing::new(self.scalar());
        let neg = Zeroizing::new(d.neg());
        Self(neg.to_bytes())
    }

    /// `sk + t mod n`. Fails if `t ≥ n` or the sum is zero.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let (t, overflow) = Scalar::from_bytes(tweak);
        let t = Zeroizing::new(t);
        let d = Zeroizing::new(self.scalar());
        let sum = Zeroizing::new(d.add(&t));
        let bad = overflow | sum.is_zero_mask();
        let bytes = Zeroizing::new(sum.to_bytes());
        if bad != 0 {
            return Err(Error::InvalidTweak);
        }
        Ok(Self(*bytes))
    }

    /// `sk · t mod n`. Fails if `t` is zero or `t ≥ n`.
    pub fn mul_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let (t, overflow) = Scalar::from_bytes(tweak);
        let t = Zeroizing::new(t);
        let bad = overflow | t.is_zero_mask();
        let d = Zeroizing::new(self.scalar());
        let prod = Zeroizing::new(d.mul(&t));
        let bytes = Zeroizing::new(prod.to_bytes());
        if bad != 0 {
            return Err(Error::InvalidTweak);
        }
        Ok(Self(*bytes))
    }
}

/// k·G in constant time, as an affine point, with the projective
/// intermediate wiped. k must not be zero.
fn mul_gen_affine(k: &Scalar) -> Affine {
    group::mul_gen_ct_affine(k)
}

/// A tweak below n, or `InvalidTweak`.
fn parse_tweak(tweak: &[u8; SECRET_KEY_LEN]) -> Result<Scalar, Error> {
    let (t, overflow) = Scalar::from_bytes(tweak);
    if overflow != 0 {
        return Err(Error::InvalidTweak);
    }
    Ok(t)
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

    /// `−P`.
    pub fn negate(&self) -> Self {
        Self::from_point(self.point.neg())
    }

    /// `P + t·G`. Fails if `t ≥ n` or the sum is infinity. Variable time:
    /// the key and the tweak are taken to be public, as in libsatp521d1.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let t = parse_tweak(tweak)?;
        group::ecmult_vartime(&[(self.point, Scalar::ONE)], &t)
            .to_affine()
            .map(Self::from_point)
            .ok_or(Error::InvalidTweak)
    }

    /// `t·P`. Fails if `t` is zero or `t ≥ n`. Variable time, as
    /// `add_tweak`.
    pub fn mul_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let t = parse_tweak(tweak)?;
        if t.is_zero_vartime() {
            return Err(Error::InvalidTweak);
        }
        // t·P is never infinity: P has prime order n and 0 < t < n.
        group::ecmult_vartime(&[(self.point, t)], &Scalar::ZERO)
            .to_affine()
            .map(Self::from_point)
            .ok_or(Error::InvalidTweak)
    }

    /// The sum of several keys. Fails on an empty list or if the sum is
    /// infinity. Variable time.
    pub fn combine(keys: &[&PublicKey]) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        keys.iter()
            .fold(Jac::INF, |acc, k| acc.add_affine(&k.point))
            .to_affine()
            .map(Self::from_point)
            .ok_or(Error::InvalidPublicKey)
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

    /// Adds `t` to the secret key and `t·G` to the public key. Fails if
    /// `t ≥ n` or the new key is zero.
    pub fn add_tweak(&self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<Self, Error> {
        let (t, overflow) = Scalar::from_bytes(tweak);
        let t = Zeroizing::new(t);
        let mut out = Self {
            sk: self.sk.add(&t),
            sk_bytes: [0; SECRET_KEY_LEN],
            pk: self.pk,
        };
        out.sk_bytes = out.sk.to_bytes();
        // The result is public, as in libsatp521d1 (keypair_tweak_add
        // declassifies it): sk + t = 0 exactly when pk + t·G is infinity.
        if overflow | out.sk.is_zero_mask() != 0 {
            return Err(Error::InvalidTweak);
        }
        out.pk = self.pk.add_tweak(tweak)?;
        Ok(out)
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
        let r = mul_gen_affine(&k).encode();
        let e = challenge(&r, pk, msg);
        let mut esk = e.mul(&self.sk);
        let s = k.add(&esk);
        esk.zeroize();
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
