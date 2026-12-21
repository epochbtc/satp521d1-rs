//! Elliptic-curve Diffie–Hellman.

use satp521d1_sys as ffi;
use zeroize::Zeroize;

use crate::{Error, PublicKey, SecretKey, ctx};

/// A 64-byte shared secret: SHA-512 of the compressed shared point.
#[derive(Clone)]
pub struct SharedSecret([u8; 64]);

impl SharedSecret {
    /// Computes SHA-512(compress(sk·P)) in constant time.
    pub fn new(point: &PublicKey, sk: &SecretKey) -> Result<Self, Error> {
        let mut out = [0u8; 64];
        // SAFETY: 64-byte output, a parsed key, a valid 66-byte secret key and
        // the library's SHA-512 hash, which needs no data pointer.
        let ok = unsafe {
            ffi::satp521d1_ecdh(
                ctx(),
                out.as_mut_ptr(),
                &point.0,
                sk.as_bytes().as_ptr(),
                ffi::satp521d1_ecdh_hash_function_sha512,
                core::ptr::null_mut(),
            )
        };
        if ok != 1 {
            return Err(Error::Failed);
        }
        Ok(Self(out))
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
