//! MuSig2 multi-signatures (BIP 327 adapted to satp521d1).
//!
//! A two-round session for signers `A` and `B` on a 32-byte message:
//!
//! ```
//! use satp521d1::Keypair;
//! use satp521d1::musig::{AggregatedNonce, KeyAggCache, Session};
//!
//! let (a, b) = (Keypair::generate().unwrap(), Keypair::generate().unwrap());
//! let cache = KeyAggCache::new(&[a.public_key(), b.public_key()]).unwrap();
//! let msg = [7u8; 32];
//!
//! // Round 1: each signer draws a nonce and sends the public half.
//! let (sec_a, pub_a) = cache.nonce_gen(&a, Some(&msg)).unwrap();
//! let (sec_b, pub_b) = cache.nonce_gen(&b, Some(&msg)).unwrap();
//! let agg = AggregatedNonce::new(&[&pub_a, &pub_b]).unwrap();
//!
//! // Round 2: each signer signs; anyone combines.
//! let session = Session::new(&cache, &agg, &msg).unwrap();
//! let part_a = session.partial_sign(&cache, sec_a, &a).unwrap();
//! let part_b = session.partial_sign(&cache, sec_b, &b).unwrap();
//! assert!(session.partial_verify(&cache, &part_b, &pub_b, &b.public_key()));
//! let sig = session.aggregate(&[&part_a, &part_b]).unwrap();
//! cache.agg_pk().verify(&msg, &sig).unwrap();
//! ```

use satp521d1_sys as ffi;
use zeroize::Zeroize;

use crate::{Error, Keypair, PublicKey, SECRET_KEY_LEN, Signature, ctx, random};

/// The aggregate key of a set of signers, with the data signers need.
#[derive(Clone)]
pub struct KeyAggCache(ffi::satp521d1_musig_keyagg_cache);

impl KeyAggCache {
    /// Aggregates keys in the order given. Sort them first if the protocol
    /// calls for it.
    pub fn new(keys: &[PublicKey]) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        let ptrs: Vec<*const ffi::satp521d1_pubkey> =
            keys.iter().map(|k| &k.0 as *const _).collect();
        let mut cache = ffi::satp521d1_musig_keyagg_cache::new();
        // SAFETY: an array of parsed keys with its length; agg_pk may be NULL.
        let ok = unsafe {
            ffi::satp521d1_musig_pubkey_agg(
                ctx(),
                core::ptr::null_mut(),
                &mut cache,
                ptrs.as_ptr(),
                ptrs.len(),
            )
        };
        if ok != 1 {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(cache))
    }

    /// The aggregate public key, after any tweaks.
    pub fn agg_pk(&self) -> PublicKey {
        let mut pk = ffi::satp521d1_pubkey::new();
        // SAFETY: an initialized cache.
        let ok = unsafe { ffi::satp521d1_musig_pubkey_get(ctx(), &mut pk, &self.0) };
        assert_eq!(ok, 1, "initialized keyagg cache");
        PublicKey(pk)
    }

    /// Adds `t·G` to the aggregate key and returns the new key.
    pub fn add_tweak(&mut self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<PublicKey, Error> {
        let mut pk = ffi::satp521d1_pubkey::new();
        // SAFETY: an initialized cache and a 66-byte tweak.
        let ok = unsafe {
            ffi::satp521d1_musig_pubkey_ec_tweak_add(ctx(), &mut pk, &mut self.0, tweak.as_ptr())
        };
        if ok != 1 {
            return Err(Error::InvalidTweak);
        }
        Ok(PublicKey(pk))
    }

    /// Draws a nonce pair for `keypair` with fresh randomness. Pass the
    /// message if it is known, for extra protection against nonce reuse.
    pub fn nonce_gen(
        &self,
        keypair: &Keypair,
        msg: Option<&[u8; 32]>,
    ) -> Result<(SecretNonce, PublicNonce), Error> {
        nonce_gen(keypair, Some(self), msg)
    }
}

/// Draws a nonce pair for `keypair` with fresh randomness, before the key set
/// is known if `cache` is `None`. Pass the key set and the message when they
/// are known, for extra protection against nonce reuse.
pub fn nonce_gen(
    keypair: &Keypair,
    cache: Option<&KeyAggCache>,
    msg: Option<&[u8; 32]>,
) -> Result<(SecretNonce, PublicNonce), Error> {
    let mut secrand = random::<66>()?;
    let sk = keypair.secret_key();
    let pk = keypair.public_key();
    // Wrapped at once so that Drop zeroes it on every path.
    let mut sec = SecretNonce(ffi::satp521d1_musig_secnonce::new(), pk);
    let mut public = ffi::satp521d1_musig_pubnonce::new();
    // SAFETY: output buffers; a 66-byte random input the call clears; the
    // keypair's secret and public key; optional 32-byte message and cache.
    let ok = unsafe {
        ffi::satp521d1_musig_nonce_gen(
            ctx(),
            &mut sec.0,
            &mut public,
            secrand.as_mut_ptr(),
            sk.as_bytes().as_ptr(),
            &pk.0,
            msg.map_or(core::ptr::null(), |m| m.as_ptr()),
            cache.map_or(core::ptr::null(), |c| &c.0 as *const _),
            core::ptr::null(),
        )
    };
    secrand.zeroize();
    if ok != 1 {
        return Err(Error::Failed);
    }
    Ok((sec, PublicNonce(public)))
}

/// `satp521d1_musig_nonce_gen` with every input exposed and a caller-chosen
/// `session_secrand`, for tests that compare nonces byte for byte with
/// another implementation. Reusing a `session_secrand` reuses the nonce:
/// never call this outside tests.
#[doc(hidden)]
pub fn nonce_gen_with_secrand(
    session_secrand: &[u8; 66],
    seckey: Option<&crate::SecretKey>,
    pubkey: &PublicKey,
    msg: Option<&[u8; 32]>,
    cache: Option<&KeyAggCache>,
    extra_input: Option<&[u8; 32]>,
) -> Result<(SecretNonce, PublicNonce), Error> {
    let mut secrand = *session_secrand;
    let mut sec = SecretNonce(ffi::satp521d1_musig_secnonce::new(), *pubkey);
    let mut public = ffi::satp521d1_musig_pubnonce::new();
    // SAFETY: output buffers; a 66-byte input the call may clear; optional
    // 66-byte secret key, 32-byte message, initialized cache and 32-byte
    // extra input, each NULL when absent; a parsed public key.
    let ok = unsafe {
        ffi::satp521d1_musig_nonce_gen(
            ctx(),
            &mut sec.0,
            &mut public,
            secrand.as_mut_ptr(),
            seckey.map_or(core::ptr::null(), |k| k.as_bytes().as_ptr()),
            &pubkey.0,
            msg.map_or(core::ptr::null(), |m| m.as_ptr()),
            cache.map_or(core::ptr::null(), |c| &c.0 as *const _),
            extra_input.map_or(core::ptr::null(), |e| e.as_ptr()),
        )
    };
    secrand.zeroize();
    if ok != 1 {
        return Err(Error::Failed);
    }
    Ok((sec, PublicNonce(public)))
}

/// A secret nonce. It is consumed by [`Session::partial_sign`] and cannot be
/// copied, so it cannot be used twice. It remembers the public key it was
/// drawn for, so that signing with another keypair is refused.
pub struct SecretNonce(ffi::satp521d1_musig_secnonce, PublicKey);

impl Drop for SecretNonce {
    fn drop(&mut self) {
        self.0.data.zeroize();
    }
}

impl core::fmt::Debug for SecretNonce {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretNonce(..)")
    }
}

/// A public nonce, 132 bytes on the wire.
#[derive(Clone, Copy)]
pub struct PublicNonce(ffi::satp521d1_musig_pubnonce);

impl PublicNonce {
    /// Parses 132 bytes.
    pub fn from_bytes(bytes: &[u8; 132]) -> Result<Self, Error> {
        let mut n = ffi::satp521d1_musig_pubnonce::new();
        // SAFETY: 132-byte input and an output buffer.
        let ok = unsafe { ffi::satp521d1_musig_pubnonce_parse(ctx(), &mut n, bytes.as_ptr()) };
        if ok != 1 {
            return Err(Error::InvalidNonce);
        }
        Ok(Self(n))
    }

    /// The 132-byte encoding.
    pub fn to_bytes(&self) -> [u8; 132] {
        let mut out = [0u8; 132];
        // SAFETY: 132-byte output and a parsed nonce.
        let ok =
            unsafe { ffi::satp521d1_musig_pubnonce_serialize(ctx(), out.as_mut_ptr(), &self.0) };
        assert_eq!(ok, 1, "parsed public nonce");
        out
    }
}

/// The sum of all signers' public nonces, 132 bytes on the wire.
#[derive(Clone, Copy)]
pub struct AggregatedNonce(ffi::satp521d1_musig_aggnonce);

impl AggregatedNonce {
    /// Sums the signers' public nonces.
    pub fn new(nonces: &[&PublicNonce]) -> Result<Self, Error> {
        if nonces.is_empty() {
            return Err(Error::InvalidNonce);
        }
        let ptrs: Vec<*const ffi::satp521d1_musig_pubnonce> =
            nonces.iter().map(|n| &n.0 as *const _).collect();
        let mut agg = ffi::satp521d1_musig_aggnonce::new();
        // SAFETY: an array of parsed nonces with its length.
        let ok =
            unsafe { ffi::satp521d1_musig_nonce_agg(ctx(), &mut agg, ptrs.as_ptr(), ptrs.len()) };
        if ok != 1 {
            return Err(Error::InvalidNonce);
        }
        Ok(Self(agg))
    }

    /// Parses 132 bytes.
    pub fn from_bytes(bytes: &[u8; 132]) -> Result<Self, Error> {
        let mut n = ffi::satp521d1_musig_aggnonce::new();
        // SAFETY: 132-byte input and an output buffer.
        let ok = unsafe { ffi::satp521d1_musig_aggnonce_parse(ctx(), &mut n, bytes.as_ptr()) };
        if ok != 1 {
            return Err(Error::InvalidNonce);
        }
        Ok(Self(n))
    }

    /// The 132-byte encoding.
    pub fn to_bytes(&self) -> [u8; 132] {
        let mut out = [0u8; 132];
        // SAFETY: 132-byte output and a parsed nonce.
        let ok =
            unsafe { ffi::satp521d1_musig_aggnonce_serialize(ctx(), out.as_mut_ptr(), &self.0) };
        assert_eq!(ok, 1, "parsed aggregate nonce");
        out
    }
}

/// A partial signature, 66 bytes on the wire.
#[derive(Clone, Copy)]
pub struct PartialSignature(ffi::satp521d1_musig_partial_sig);

impl PartialSignature {
    /// Parses 66 bytes.
    pub fn from_bytes(bytes: &[u8; 66]) -> Result<Self, Error> {
        let mut s = ffi::satp521d1_musig_partial_sig::new();
        // SAFETY: 66-byte input and an output buffer.
        let ok = unsafe { ffi::satp521d1_musig_partial_sig_parse(ctx(), &mut s, bytes.as_ptr()) };
        if ok != 1 {
            return Err(Error::InvalidPartialSignature);
        }
        Ok(Self(s))
    }

    /// The 66-byte encoding.
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut out = [0u8; 66];
        // SAFETY: 66-byte output and a parsed partial signature.
        let ok =
            unsafe { ffi::satp521d1_musig_partial_sig_serialize(ctx(), out.as_mut_ptr(), &self.0) };
        assert_eq!(ok, 1, "parsed partial signature");
        out
    }
}

/// One signing session: an aggregate nonce bound to a message and key set.
#[derive(Clone, Copy)]
pub struct Session(ffi::satp521d1_musig_session);

impl Session {
    /// Starts a session for a 32-byte message.
    pub fn new(cache: &KeyAggCache, agg: &AggregatedNonce, msg: &[u8; 32]) -> Result<Self, Error> {
        let mut s = ffi::satp521d1_musig_session::new();
        // SAFETY: output buffer, parsed nonce, 32-byte message, initialized cache.
        let ok = unsafe {
            ffi::satp521d1_musig_nonce_process(ctx(), &mut s, &agg.0, msg.as_ptr(), &cache.0)
        };
        if ok != 1 {
            return Err(Error::Failed);
        }
        Ok(Self(s))
    }

    /// Signs with this signer's secret nonce, which is consumed even on
    /// failure. The keypair must be the one the nonce was drawn for.
    pub fn partial_sign(
        &self,
        cache: &KeyAggCache,
        mut secnonce: SecretNonce,
        keypair: &Keypair,
    ) -> Result<PartialSignature, Error> {
        // libsatp521d1 treats a mismatch as an illegal argument and aborts
        // the process, so refuse it here. Dropping the nonce zeroes it.
        if keypair.public_key() != secnonce.1 {
            return Err(Error::InvalidSecretKey);
        }
        let mut s = ffi::satp521d1_musig_partial_sig::new();
        // SAFETY: output buffer; the secret nonce, which the call zeroes;
        // valid keypair, cache and session.
        let ok = unsafe {
            ffi::satp521d1_musig_partial_sign(
                ctx(),
                &mut s,
                &mut secnonce.0,
                &keypair.0,
                &cache.0,
                &self.0,
            )
        };
        if ok != 1 {
            return Err(Error::Failed);
        }
        Ok(PartialSignature(s))
    }

    /// Checks one signer's partial signature against their nonce and key.
    pub fn partial_verify(
        &self,
        cache: &KeyAggCache,
        sig: &PartialSignature,
        nonce: &PublicNonce,
        key: &PublicKey,
    ) -> bool {
        // SAFETY: all inputs are initialized library objects.
        unsafe {
            ffi::satp521d1_musig_partial_sig_verify(
                ctx(),
                &sig.0,
                &nonce.0,
                &key.0,
                &cache.0,
                &self.0,
            ) == 1
        }
    }

    /// Combines the partial signatures into a Schnorr signature. It verifies
    /// under the aggregate key only if every partial signature was valid.
    pub fn aggregate(&self, sigs: &[&PartialSignature]) -> Result<Signature, Error> {
        // An empty list is an illegal argument to libsatp521d1, which aborts.
        if sigs.is_empty() {
            return Err(Error::InvalidPartialSignature);
        }
        let ptrs: Vec<*const ffi::satp521d1_musig_partial_sig> =
            sigs.iter().map(|s| &s.0 as *const _).collect();
        let mut out = [0u8; 132];
        // SAFETY: 132-byte output, a valid session, an array of partial
        // signatures with its length.
        let ok = unsafe {
            ffi::satp521d1_musig_partial_sig_agg(
                ctx(),
                out.as_mut_ptr(),
                &self.0,
                ptrs.as_ptr(),
                ptrs.len(),
            )
        };
        if ok != 1 {
            return Err(Error::InvalidPartialSignature);
        }
        Ok(Signature(out))
    }
}
