//! The API of [libp521-rs](https://github.com/darioAnongba/libp521-rs)
//! (`p521-bitcoin`, draft 4 at its crate root), over satp521d1.
//!
//! Code written against `p521_bitcoin::{SigningKey, PublicKey, Verifier,
//! Signature, Error}` and `p521_bitcoin::musig2` compiles against this module
//! after changing the `use` lines. The signatures it makes are satp521d1
//! signatures (bip-satp521d1-tapscript), not packed P-521 ones, so values do
//! not carry over between the two libraries.
//!
//! Covered: keys, Schnorr signing and verification, and ordered MuSig2
//! (`Roster`, `Reservation`, `Pending`, `Session`). Not covered:
//! `from_compressed`/`to_compressed` (a P-521 SEC1 form), and the `hd`,
//! `adaptor`, `batch` and `compact` modules.
//!
//! ```
//! use satp521d1::compat::{SigningKey, musig2::Roster};
//!
//! let alice = SigningKey::generate().unwrap();
//! let bob = SigningKey::generate().unwrap();
//! let msg = [7u8; 32];
//! let sig = alice.sign(&msg, &[0; 32]).unwrap();
//! alice.public_key().verify(&msg, &sig).unwrap();
//!
//! let roster = Roster::new(&[alice.public_key(), bob.public_key()]).unwrap();
//! let sessions = [&alice, &bob].map(|k| roster.start(k, msg).unwrap());
//! let pairs = sessions.each_ref().map(|s| s.public_nonce());
//! let shares = sessions.map(|s| s.sign(&pairs).unwrap());
//! let sig = roster.combine(&msg, &pairs, &shares).unwrap();
//! roster.public_key().verify(&msg, &sig).unwrap();
//! ```

use zeroize::Zeroizing;

/// A 132-byte Schnorr signature.
pub type Signature = [u8; 132];

/// Failure to parse, derive, sign or verify. The variants are those of
/// libp521-rs; `Seed`, `Envelope`, `Depth` and `Hardened` belong to HD
/// derivation and are never returned here.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Noncanonical scalar or a forbidden zero.
    Scalar,
    /// Invalid point encoding or infinity.
    Point,
    /// Invalid seed length.
    Seed,
    /// Wrong envelope magic, profile, key kind or root metadata.
    Envelope,
    /// A child at depth 256 cannot be encoded.
    Depth,
    /// Hardened derivation requires a private key.
    Hardened,
    /// Inconsistent participants, nonces or shares.
    Session,
    /// Operating system entropy unavailable.
    Random,
    /// Signature equation failed.
    Verification,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "satp521d1 error: {self:?}")
    }
}

impl std::error::Error for Error {}

impl From<crate::Error> for Error {
    fn from(e: crate::Error) -> Self {
        match e {
            crate::Error::InvalidSecretKey | crate::Error::InvalidTweak => Error::Scalar,
            crate::Error::InvalidPublicKey | crate::Error::InvalidNonce => Error::Point,
            crate::Error::InvalidSignature | crate::Error::InvalidPartialSignature => {
                Error::Verification
            }
            crate::Error::Rng => Error::Random,
            _ => Error::Session,
        }
    }
}

type Result<T> = core::result::Result<T, Error>;

/// A public key: a finite point, 66 bytes packed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey(crate::PublicKey);

impl PublicKey {
    /// Parses a packed 66-byte point.
    pub fn from_bytes(bytes: &[u8; 66]) -> Result<Self> {
        Ok(Self(
            crate::PublicKey::from_bytes(bytes).map_err(|_| Error::Point)?,
        ))
    }

    /// The packed 66-byte encoding.
    pub fn to_bytes(self) -> [u8; 66] {
        self.0.to_bytes()
    }

    /// Verifies a 132-byte signature.
    pub fn verify(self, msg: &[u8], signature: &Signature) -> Result<()> {
        self.0
            .verify(msg, &crate::Signature::from_bytes(signature))
            .map_err(|_| Error::Verification)
    }

    /// A verifier for this key. libp521-rs precomputes a table here;
    /// satp521d1 verification needs none, so this only wraps the key.
    pub fn prepare_verifier(self) -> Verifier {
        Verifier { key: self }
    }

    /// The key in the native API.
    pub fn inner(&self) -> &crate::PublicKey {
        &self.0
    }
}

impl From<crate::PublicKey> for PublicKey {
    fn from(pk: crate::PublicKey) -> Self {
        Self(pk)
    }
}

/// Verifies signatures under one key.
#[derive(Clone, Debug)]
pub struct Verifier {
    key: PublicKey,
}

impl Verifier {
    /// Verifies a 132-byte signature.
    pub fn verify(&self, msg: &[u8], signature: &Signature) -> Result<()> {
        self.key.verify(msg, signature)
    }

    /// The key this verifier checks against.
    pub fn public_key(&self) -> PublicKey {
        self.key
    }
}

/// A nonzero secret scalar.
pub struct SigningKey {
    keypair: crate::Keypair,
    verifier: Verifier,
}

impl SigningKey {
    /// Draws a key from OS randomness.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_secret(&crate::SecretKey::generate()?))
    }

    /// Parses a canonical big-endian scalar in [1, n − 1].
    pub fn from_bytes(bytes: &[u8; 66]) -> Result<Self> {
        Ok(Self::from_secret(
            &crate::SecretKey::from_bytes(bytes).map_err(|_| Error::Scalar)?,
        ))
    }

    fn from_secret(sk: &crate::SecretKey) -> Self {
        let keypair = crate::Keypair::from_secret_key(sk);
        let verifier = Verifier {
            key: PublicKey(keypair.public_key()),
        };
        Self { keypair, verifier }
    }

    /// Exports the secret scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 66]> {
        Zeroizing::new(self.keypair.secret_key().to_bytes())
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.verifier.key
    }

    /// The verifier for this key.
    pub fn prepare_verifier(&self) -> &Verifier {
        &self.verifier
    }

    /// Signs with 32 bytes of auxiliary randomness, then verifies the
    /// signature before returning it, as libp521-rs does.
    pub fn sign(&self, msg: &[u8], aux: &[u8; 32]) -> Result<Signature> {
        let sig = self.keypair.sign_with_aux(msg, aux).to_bytes();
        self.verifier.verify(msg, &sig)?;
        Ok(sig)
    }

    /// The keypair in the native API.
    pub fn keypair(&self) -> &crate::Keypair {
        &self.keypair
    }
}

/// Ordered MuSig2 with single-use nonces, in the shape of libp521-rs's
/// `musig2` module. Key aggregation, nonces and shares are BIP 327 as
/// libsatp521d1 implements it for satp521d1.
pub mod musig2 {
    use super::{Error, PublicKey, Result, Signature, SigningKey, Verifier};
    use crate::musig::{self, AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce};

    /// Ordered signer list with its aggregate key.
    pub struct Roster {
        keys: Vec<PublicKey>,
        cache: KeyAggCache,
        verifier: Verifier,
    }

    /// Two fresh nonces bound to a signer before the roster is known.
    /// Dropping it abandons both nonces.
    pub struct Reservation<'a> {
        signer: &'a SigningKey,
        secret: musig::SecretNonce,
        public: [u8; 132],
    }

    /// Roster is fixed. Bind the message once before signing.
    pub struct Pending<'a> {
        roster: &'a Roster,
        index: usize,
        pair: Reservation<'a>,
    }

    /// One message-bound signing attempt. Neither cloneable nor serializable.
    pub struct Session<'a> {
        pending: Pending<'a>,
        msg: [u8; 32],
    }

    fn reserve<'a>(
        signer: &'a SigningKey,
        cache: Option<&KeyAggCache>,
        msg: Option<&[u8; 32]>,
    ) -> Result<Reservation<'a>> {
        let (secret, public) = musig::nonce_gen(signer.keypair(), cache, msg)?;
        Ok(Reservation {
            signer,
            secret,
            public: public.to_bytes(),
        })
    }

    impl<'a> Reservation<'a> {
        /// Draws fresh nonces for `signer` before the roster is known.
        pub fn new(signer: &'a SigningKey) -> Result<Self> {
            reserve(signer, None, None)
        }

        /// The public pair, which may be shared before the roster is known.
        pub fn public_nonce(&self) -> [u8; 132] {
            self.public
        }

        /// Consumes the reservation even if the signer is not in the roster.
        pub fn claim(self, roster: &'a Roster) -> Result<Pending<'a>> {
            let index = roster.index(self.signer.public_key())?;
            Ok(Pending {
                roster,
                index,
                pair: self,
            })
        }
    }

    impl<'a> Pending<'a> {
        /// Send this pair to peers before the message is available.
        pub fn public_nonce(&self) -> [u8; 132] {
            self.pair.public
        }

        /// Fixes the message without recomputing the announced pair.
        pub fn bind(self, msg: [u8; 32]) -> Session<'a> {
            Session { pending: self, msg }
        }
    }

    /// The nonces of one round, aggregated and bound to the message.
    struct Round {
        nonces: Vec<PublicNonce>,
        session: musig::Session,
    }

    impl Round {
        fn new(roster: &Roster, msg: &[u8; 32], pairs: &[[u8; 132]]) -> Result<Self> {
            if pairs.len() != roster.keys.len() {
                return Err(Error::Session);
            }
            let mut seen = std::collections::HashSet::new();
            let mut nonces = Vec::with_capacity(pairs.len());
            for pair in pairs {
                if !seen.insert(pair) {
                    return Err(Error::Session);
                }
                nonces.push(PublicNonce::from_bytes(pair).map_err(|_| Error::Point)?);
            }
            let agg = AggregatedNonce::new(&nonces.iter().collect::<Vec<_>>())?;
            let session = musig::Session::new(&roster.cache, &agg, msg)?;
            Ok(Self { nonces, session })
        }

        fn verify(&self, roster: &Roster, i: usize, share: &PartialSignature) -> Result<()> {
            if self.session.partial_verify(
                &roster.cache,
                share,
                &self.nonces[i],
                roster.keys[i].inner(),
            ) {
                Ok(())
            } else {
                Err(Error::Verification)
            }
        }
    }

    impl Roster {
        /// Aggregates two or more distinct keys in the order given.
        pub fn new(keys: &[PublicKey]) -> Result<Self> {
            if keys.len() < 2 {
                return Err(Error::Session);
            }
            let mut seen = std::collections::HashSet::new();
            if !keys.iter().all(|k| seen.insert(k.to_bytes())) {
                return Err(Error::Session);
            }
            let inner: Vec<crate::PublicKey> = keys.iter().map(|k| *k.inner()).collect();
            let cache = KeyAggCache::new(&inner).map_err(|_| Error::Point)?;
            let verifier = Verifier {
                key: cache.agg_pk().into(),
            };
            Ok(Self {
                keys: keys.to_vec(),
                cache,
                verifier,
            })
        }

        /// Aggregates in lexicographic order of the packed keys. Nonces and
        /// shares must follow [`Self::signing_keys`].
        pub fn sorted(keys: &[PublicKey]) -> Result<Self> {
            let mut ordered = keys.to_vec();
            ordered.sort_by_cached_key(|key| key.to_bytes());
            Self::new(&ordered)
        }

        /// Individual signing keys in protocol order, unaffected by tweaks.
        pub fn signing_keys(&self) -> impl ExactSizeIterator<Item = PublicKey> + '_ {
            self.keys.iter().copied()
        }

        /// Adds tweaks `t·G` to the aggregate key, in order. A tweak must be
        /// below n, and no intermediate key may be infinity.
        pub fn with_tweaks(mut self, tweaks: &[[u8; 66]]) -> Result<Self> {
            for t in tweaks {
                let key = self.cache.add_tweak(t).map_err(|_| Error::Scalar)?;
                self.verifier = Verifier { key: key.into() };
            }
            Ok(self)
        }

        /// The key the final signature verifies under.
        pub fn public_key(&self) -> PublicKey {
            self.verifier.key
        }

        /// The verifier for the final signature.
        pub fn prepare_verifier(&self) -> &Verifier {
            &self.verifier
        }

        /// Draws fresh nonces for a known message.
        pub fn start<'a>(&'a self, signer: &'a SigningKey, msg: [u8; 32]) -> Result<Session<'a>> {
            let index = self.index(signer.public_key())?;
            let pair = reserve(signer, Some(&self.cache), Some(&msg))?;
            Ok(Pending {
                roster: self,
                index,
                pair,
            }
            .bind(msg))
        }

        /// Draws fresh nonces for this roster before the message is known.
        pub fn preprocess<'a>(&'a self, signer: &'a SigningKey) -> Result<Pending<'a>> {
            let index = self.index(signer.public_key())?;
            let pair = reserve(signer, Some(&self.cache), None)?;
            Ok(Pending {
                roster: self,
                index,
                pair,
            })
        }

        fn index(&self, key: PublicKey) -> Result<usize> {
            self.keys
                .iter()
                .position(|k| *k == key)
                .ok_or(Error::Session)
        }

        /// Verifies one share against the complete nonce list, by its
        /// zero-based roster index.
        pub fn verify_share(
            &self,
            msg: &[u8; 32],
            pairs: &[[u8; 132]],
            index: usize,
            share: &[u8; 66],
        ) -> Result<()> {
            if index >= self.keys.len() {
                return Err(Error::Session);
            }
            let share = PartialSignature::from_bytes(share).map_err(|_| Error::Scalar)?;
            Round::new(self, msg, pairs)?.verify(self, index, &share)
        }

        /// Checks every share in roster order, combines them and verifies
        /// the resulting signature.
        pub fn combine(
            &self,
            msg: &[u8; 32],
            pairs: &[[u8; 132]],
            shares: &[[u8; 66]],
        ) -> Result<Signature> {
            if shares.len() != self.keys.len() {
                return Err(Error::Session);
            }
            let round = Round::new(self, msg, pairs)?;
            let mut parsed = Vec::with_capacity(shares.len());
            for (i, share) in shares.iter().enumerate() {
                let share = PartialSignature::from_bytes(share).map_err(|_| Error::Scalar)?;
                round.verify(self, i, &share)?;
                parsed.push(share);
            }
            let sig = round
                .session
                .aggregate(&parsed.iter().collect::<Vec<_>>())?
                .to_bytes();
            self.verifier.verify(msg, &sig)?;
            Ok(sig)
        }
    }

    impl Session<'_> {
        /// Send this nonce pair to the other signers.
        pub fn public_nonce(&self) -> [u8; 132] {
            self.pending.pair.public
        }

        /// Supply all nonce pairs in roster order, including our own.
        /// Consumes the session, and its secret nonce, even on failure.
        pub fn sign(self, pairs: &[[u8; 132]]) -> Result<[u8; 66]> {
            let Pending {
                roster,
                index,
                pair,
            } = self.pending;
            if pairs.get(index) != Some(&pair.public) {
                return Err(Error::Session);
            }
            let round = Round::new(roster, &self.msg, pairs)?;
            let share = round
                .session
                .partial_sign(&roster.cache, pair.secret, pair.signer.keypair())
                .map_err(|_| Error::Session)?;
            round.verify(roster, index, &share)?;
            Ok(share.to_bytes())
        }
    }
}
