//! Elliptic-curve Diffie–Hellman, as `crate::ecdh`.

use zeroize::{Zeroize, Zeroizing};

use super::{PublicKey, SecretKey, group, hash};
use crate::Error;

/// A 64-byte shared secret: SHA-512 of the compressed shared point.
#[derive(Clone)]
pub struct SharedSecret([u8; 64]);

impl SharedSecret {
    /// Computes SHA-512(compress(sk·P)) in constant time in `sk`. Never
    /// fails for a parsed key and a valid secret key; the `Result` matches
    /// the C-backed API.
    pub fn new(point: &PublicKey, sk: &SecretKey) -> Result<Self, Error> {
        let d = Zeroizing::new(sk.scalar());
        let mut q = group::mul_ct(&point.point, &d);
        // sk·P is not infinity: P has prime order n and 0 < sk < n.
        let mut a = q.to_affine();
        q.zeroize();
        let comp = Zeroizing::new(a.encode());
        a.zeroize();
        Ok(Self(hash::sha512(&comp[..])))
    }

    /// The 64 secret bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}
