//! `hash_wide`: the first 66 bytes of three BIP 340 tagged SHA-256 hashes
//! with tags "SATP521D1/<tag>/0", "/1" and "/2".
//!
//! Some of these hashes absorb secrets (the signing nonce's inputs). sha2 is
//! built with its `zeroize` feature, which clears a hasher's state and block
//! buffer when it is dropped, including the one `finalize` consumes; the
//! digests are cleared here once copied out.

use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

// Fails to compile if sha2 loses its `zeroize` feature.
const _: fn() = || {
    fn wiped_on_drop<T: ZeroizeOnDrop>() {}
    wiped_on_drop::<Sha256>();
    wiped_on_drop::<Sha512>();
};

/// The three hashers of one tag, each already fed its 64-byte tag prefix.
pub struct WideTag([Sha256; 3]);

impl WideTag {
    fn new(tag: &str) -> Self {
        WideTag(core::array::from_fn(|i| {
            let t = Sha256::digest(format!("SATP521D1/{tag}/{i}").as_bytes());
            let mut h = Sha256::new();
            h.update(t);
            h.update(t);
            h
        }))
    }

    /// Hashes the concatenation of `pieces`.
    pub fn hash(&self, pieces: &[&[u8]]) -> [u8; 66] {
        let mut out = [0u8; 66];
        for (i, prefix) in self.0.iter().enumerate() {
            let mut h = prefix.clone();
            for p in pieces {
                h.update(p);
            }
            let mut d = h.finalize();
            let start = 32 * i;
            let len = (66 - start).min(32);
            out[start..start + len].copy_from_slice(&d[..len]);
            d.as_mut_slice().zeroize();
        }
        out
    }
}

/// SHA-512 of `data`.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    let mut d = h.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&d);
    d.as_mut_slice().zeroize();
    out
}

macro_rules! tag {
    ($name:ident, $tag:literal) => {
        pub fn $name() -> &'static WideTag {
            static T: OnceLock<WideTag> = OnceLock::new();
            T.get_or_init(|| WideTag::new($tag))
        }
    };
}

tag!(aux, "aux");
tag!(nonce, "nonce");
tag!(challenge, "challenge");
tag!(keyagg_coef, "KeyAgg coefficient");
tag!(musig_aux, "MuSig/aux");
tag!(musig_nonce, "MuSig/nonce");
tag!(musig_noncecoef, "MuSig/noncecoef");

/// The BIP 340 tagged SHA-256 with tag "SATP521D1/<tag>" of the
/// concatenation of `pieces`. Only used on public data.
pub fn tagged_sha256(tag: &str, pieces: &[&[u8]]) -> [u8; 32] {
    let t = Sha256::digest(format!("SATP521D1/{tag}").as_bytes());
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in pieces {
        h.update(p);
    }
    h.finalize().into()
}
