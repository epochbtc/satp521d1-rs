//! `hash_wide`: the first 66 bytes of three BIP 340 tagged SHA-256 hashes
//! with tags "SATP521D1/<tag>/0", "/1" and "/2".

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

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
            let d = h.finalize();
            let start = 32 * i;
            let len = (66 - start).min(32);
            out[start..start + len].copy_from_slice(&d[..len]);
        }
        out
    }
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
