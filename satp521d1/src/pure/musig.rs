//! MuSig2 multi-signatures, as `crate::musig`: the same key aggregation,
//! nonces, sessions and partial signatures as libsatp521d1, byte for byte.
//!
//! ```
//! use satp521d1::pure::Keypair;
//! use satp521d1::pure::musig::{AggregatedNonce, KeyAggCache, Session};
//!
//! let (a, b) = (Keypair::generate().unwrap(), Keypair::generate().unwrap());
//! let cache = KeyAggCache::new(&[a.public_key(), b.public_key()]).unwrap();
//! let msg = [7u8; 32];
//!
//! let (sec_a, pub_a) = cache.nonce_gen(&a, Some(&msg)).unwrap();
//! let (sec_b, pub_b) = cache.nonce_gen(&b, Some(&msg)).unwrap();
//! let agg = AggregatedNonce::new(&[&pub_a, &pub_b]).unwrap();
//!
//! let session = Session::new(&cache, &agg, &msg).unwrap();
//! let part_a = session.partial_sign(&cache, sec_a, &a).unwrap();
//! let part_b = session.partial_sign(&cache, sec_b, &b).unwrap();
//! assert!(session.partial_verify(&cache, &part_b, &pub_b, &b.public_key()));
//! let sig = session.aggregate(&[&part_a, &part_b]).unwrap();
//! cache.agg_pk().verify(&msg, &sig).unwrap();
//! ```
//!
//! Keys are full (x, y) keys, as in libsatp521d1's MuSig2: no even-y
//! negation anywhere. Nonce generation and partial signing are constant time
//! in the secret key and nonces; everything else handles public data and is
//! variable time.

use zeroize::{Zeroize, Zeroizing};

use super::group::{self, Affine, G, Jac};
use super::scalar::Scalar;
use super::{Keypair, PublicKey, SecretKey, challenge, hash, mul_gen_affine, parse_tweak};
use crate::{Error, SECRET_KEY_LEN, Signature};

/// The aggregate key of a set of signers, with the data signers need.
#[derive(Clone)]
pub struct KeyAggCache {
    /// The aggregate key, after tweaks.
    pk: Affine,
    /// The first key that differs from the first key in the list; its
    /// coefficient is 1.
    second_pk: Option<[u8; 66]>,
    /// Tagged SHA-256 ("KeyAgg list") of all the keys in order.
    pks_hash: [u8; 32],
    /// The sum of the tweaks added.
    tweak: Scalar,
}

impl KeyAggCache {
    /// Aggregates keys in the order given. Sort them first if the protocol
    /// calls for it.
    pub fn new(keys: &[PublicKey]) -> Result<Self, Error> {
        let first = keys.first().ok_or(Error::InvalidPublicKey)?;
        let second_pk = keys.iter().map(|k| k.bytes).find(|b| *b != first.bytes);
        let pieces: Vec<&[u8]> = keys.iter().map(|k| &k.bytes[..]).collect();
        let pks_hash = hash::tagged_sha256("KeyAgg list", &pieces);
        let mut cache = Self {
            pk: group::G,
            second_pk,
            pks_hash,
            tweak: Scalar::ZERO,
        };
        let terms: Vec<(Affine, Scalar)> = keys
            .iter()
            .map(|k| (k.point, cache.coefficient(&k.bytes)))
            .collect();
        // Infinity only with negligible probability (or crafted keys).
        cache.pk = group::ecmult_vartime(&terms, &Scalar::ZERO)
            .to_affine()
            .ok_or(Error::InvalidPublicKey)?;
        Ok(cache)
    }

    /// The KeyAgg coefficient of a key: 1 for the second key, else
    /// hash_to_scalar("KeyAgg coefficient", pks_hash || key).
    fn coefficient(&self, key: &[u8; 66]) -> Scalar {
        if self.second_pk.as_ref() == Some(key) {
            return Scalar::ONE;
        }
        let mut h = hash::keyagg_coef().hash(&[&self.pks_hash, key]);
        h[0] &= 0x01;
        Scalar::from_bytes(&h).0
    }

    /// The aggregate public key, after any tweaks.
    pub fn agg_pk(&self) -> PublicKey {
        PublicKey::from_point(self.pk)
    }

    /// Adds `t·G` to the aggregate key and returns the new key. Fails, and
    /// leaves the cache as it was, if `t ≥ n` or the sum is infinity.
    pub fn add_tweak(&mut self, tweak: &[u8; SECRET_KEY_LEN]) -> Result<PublicKey, Error> {
        let t = parse_tweak(tweak)?;
        let pk = self.agg_pk().add_tweak(tweak)?;
        self.tweak = self.tweak.add(&t);
        self.pk = pk.point;
        Ok(pk)
    }

    /// Draws a nonce pair for `keypair` with fresh randomness. Pass the
    /// message if it is known, for extra protection against nonce reuse.
    pub fn nonce_gen(
        &self,
        keypair: &Keypair,
        msg: Option<&[u8; 32]>,
    ) -> Result<(SecretNonce, PublicNonce), Error> {
        let secrand = Zeroizing::new(crate::random::<66>()?);
        let sk = keypair.secret_key();
        nonce_gen_with_secrand(&secrand, Some(&sk), &keypair.pk, msg, Some(self), None)
    }
}

/// `satp521d1_musig_nonce_gen` with every input exposed and a caller-chosen
/// `session_secrand`, for tests that compare nonces byte for byte with the
/// C. Reusing a `session_secrand` reuses the nonce: never call this outside
/// tests.
#[doc(hidden)]
pub fn nonce_gen_with_secrand(
    session_secrand: &[u8; 66],
    seckey: Option<&SecretKey>,
    pubkey: &PublicKey,
    msg: Option<&[u8; 32]>,
    cache: Option<&KeyAggCache>,
    extra_input: Option<&[u8; 32]>,
) -> Result<(SecretNonce, PublicNonce), Error> {
    // The C refuses an all-zero session_secrand (a broken RNG), checked in
    // constant time and then made public.
    if session_secrand.iter().fold(0u8, |a, &b| a | b) == 0 {
        return Err(Error::Failed);
    }
    // rand || 66 || pk || (66 || agg_pk | 0) || (1 || 0^7 || 32 || msg | 0)
    // || 0^3 || (32 || extra | 0) || index.
    let mut input = Zeroizing::new([0u8; 3 * 66 + 80]);
    match seckey {
        Some(sk) => {
            let mut r = Zeroizing::new(hash::musig_aux().hash(&[session_secrand]));
            for (r, k) in r.iter_mut().zip(sk.as_bytes()) {
                *r ^= k;
            }
            input[..66].copy_from_slice(&r[..]);
        }
        None => input[..66].copy_from_slice(session_secrand),
    }
    let mut off = 66;
    let mut put = |input: &mut [u8], bytes: &[u8]| {
        input[off..off + bytes.len()].copy_from_slice(bytes);
        off += bytes.len();
    };
    put(&mut input[..], &[66]);
    put(&mut input[..], &pubkey.bytes);
    match cache {
        Some(c) => {
            put(&mut input[..], &[66]);
            put(&mut input[..], &c.agg_pk().bytes);
        }
        None => put(&mut input[..], &[0]),
    }
    match msg {
        Some(m) => {
            put(&mut input[..], &[1, 0, 0, 0, 0, 0, 0, 0, 32]);
            put(&mut input[..], m);
        }
        None => put(&mut input[..], &[0]),
    }
    put(&mut input[..], &[0, 0, 0]);
    match extra_input {
        Some(e) => {
            put(&mut input[..], &[32]);
            put(&mut input[..], e);
        }
        None => put(&mut input[..], &[0]),
    }
    put(&mut input[..], &[0]);
    let len = off;

    let mut k = Zeroizing::new([Scalar::ZERO; 2]);
    for (i, k) in k.iter_mut().enumerate() {
        input[len - 1] = i as u8;
        let mut buf = Zeroizing::new(hash::musig_nonce().hash(&[&input[..len]]));
        buf[0] &= 0x01;
        *k = Scalar::from_bytes(&buf).0;
    }
    // As in the C: compute with 1 in place of a zero nonce (probability
    // about 2^-520), in constant time, and refuse at the end.
    let bad = k[0].is_zero_mask() | k[1].is_zero_mask();
    k[0] = k[0].select(&Scalar::ONE, bad);
    k[1] = k[1].select(&Scalar::ONE, bad);
    let points = [mul_gen_affine(&k[0]), mul_gen_affine(&k[1])];
    if bad != 0 {
        return Err(Error::Failed);
    }
    let sec = SecretNonce {
        k: Box::new(*k),
        pk: *pubkey,
    };
    Ok((sec, PublicNonce(points)))
}

/// A secret nonce. It is consumed by [`Session::partial_sign`] and cannot be
/// copied, so it cannot be used twice. The two scalars live on the heap, so
/// moving the nonce leaves no copy of them behind; they are zeroed on drop.
pub struct SecretNonce {
    k: Box<[Scalar; 2]>,
    /// The signer's public key, checked against the signing keypair.
    pk: PublicKey,
}

impl SecretNonce {
    /// Zeroes the two scalars, which marks the nonce as used.
    pub(super) fn wipe(&mut self) {
        self.k.zeroize();
    }

    pub(super) fn scalars(&self) -> &[Scalar; 2] {
        &self.k
    }

    /// A nonce that reads as already used, for tests.
    pub(super) fn zeroed(pk: PublicKey) -> Self {
        Self {
            k: Box::new([Scalar::ZERO; 2]),
            pk,
        }
    }
}

impl Drop for SecretNonce {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl core::fmt::Debug for SecretNonce {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretNonce(..)")
    }
}

/// A public nonce, 132 bytes on the wire: two points, neither infinity.
#[derive(Clone, Copy)]
pub struct PublicNonce([Affine; 2]);

impl PublicNonce {
    /// Parses 132 bytes: two 66-byte compressed points.
    pub fn from_bytes(bytes: &[u8; 132]) -> Result<Self, Error> {
        let (a, b) = bytes.split_at(66);
        let parse = |s: &[u8]| Affine::decode(s.try_into().unwrap()).ok_or(Error::InvalidNonce);
        Ok(Self([parse(a)?, parse(b)?]))
    }

    /// The 132-byte encoding.
    pub fn to_bytes(&self) -> [u8; 132] {
        let mut out = [0u8; 132];
        out[..66].copy_from_slice(&self.0[0].encode());
        out[66..].copy_from_slice(&self.0[1].encode());
        out
    }
}

/// The sum of all signers' public nonces, 132 bytes on the wire. Either
/// point may be infinity, encoded as 66 zero bytes.
#[derive(Clone, Copy)]
pub struct AggregatedNonce([Option<Affine>; 2]);

/// 66 zero bytes for infinity, else the compressed point. No point has
/// x = 0 (b is not a square mod p), so the two never collide.
fn encode_ext(p: &Option<Affine>) -> [u8; 66] {
    p.map_or([0; 66], |p| p.encode())
}

impl AggregatedNonce {
    /// Sums the signers' public nonces.
    pub fn new(nonces: &[&PublicNonce]) -> Result<Self, Error> {
        if nonces.is_empty() {
            return Err(Error::InvalidNonce);
        }
        let sum = |i: usize| {
            nonces
                .iter()
                .fold(Jac::INF, |acc, n| acc.add_affine(&n.0[i]))
                .to_affine()
        };
        Ok(Self([sum(0), sum(1)]))
    }

    /// Parses 132 bytes: two compressed points, each possibly 66 zeros for
    /// infinity.
    pub fn from_bytes(bytes: &[u8; 132]) -> Result<Self, Error> {
        let parse = |s: &[u8]| {
            let s: &[u8; 66] = s.try_into().unwrap();
            if *s == [0; 66] {
                Ok(None)
            } else {
                Affine::decode(s).map(Some).ok_or(Error::InvalidNonce)
            }
        };
        let (a, b) = bytes.split_at(66);
        Ok(Self([parse(a)?, parse(b)?]))
    }

    /// The 132-byte encoding.
    pub fn to_bytes(&self) -> [u8; 132] {
        let mut out = [0u8; 132];
        out[..66].copy_from_slice(&encode_ext(&self.0[0]));
        out[66..].copy_from_slice(&encode_ext(&self.0[1]));
        out
    }
}

/// A partial signature, 66 bytes on the wire: a scalar below n.
#[derive(Clone, Copy)]
pub struct PartialSignature(Scalar);

impl PartialSignature {
    /// Parses 66 bytes.
    pub fn from_bytes(bytes: &[u8; 66]) -> Result<Self, Error> {
        let (s, overflow) = Scalar::from_bytes(bytes);
        if overflow != 0 {
            return Err(Error::InvalidPartialSignature);
        }
        Ok(Self(s))
    }

    /// The 66-byte encoding.
    pub fn to_bytes(&self) -> [u8; 66] {
        self.0.to_bytes()
    }
}

/// One signing session: an aggregate nonce bound to a message and key set.
#[derive(Clone, Copy)]
pub struct Session {
    /// The final nonce R, compressed.
    fin_nonce: [u8; 66],
    /// The nonce coefficient b.
    b: Scalar,
    /// The challenge e.
    e: Scalar,
    /// e·tweak, added to the sum of the partial signatures.
    s_part: Scalar,
}

impl Session {
    /// Starts a session for a 32-byte message. Never fails for parsed
    /// inputs; the `Result` matches the C-backed API.
    pub fn new(cache: &KeyAggCache, agg: &AggregatedNonce, msg: &[u8; 32]) -> Result<Self, Error> {
        let agg_pk = cache.agg_pk().bytes;
        let mut h = hash::musig_noncecoef().hash(&[
            &encode_ext(&agg.0[0]),
            &encode_ext(&agg.0[1]),
            &agg_pk,
            msg,
        ]);
        h[0] &= 0x01;
        let b = Scalar::from_bytes(&h).0;
        // R = R1 + b·R2; G if that is infinity.
        let mut r = match agg.0[1] {
            Some(p) => group::ecmult_vartime(&[(p, b)], &Scalar::ZERO),
            None => Jac::INF,
        };
        if let Some(p) = agg.0[0] {
            r = r.add_affine(&p);
        }
        let fin_nonce = r.to_affine().unwrap_or(G).encode();
        let e = challenge(&fin_nonce, &agg_pk, msg);
        Ok(Self {
            fin_nonce,
            b,
            e,
            s_part: e.mul(&cache.tweak),
        })
    }

    /// Signs with this signer's secret nonce, which is consumed and wiped.
    /// Fails if the nonce was already used (zeroed) or was drawn for
    /// another key than the keypair's. (Both are API misuse that the C
    /// reports through its illegal-argument callback, which aborts by
    /// default.)
    pub fn partial_sign(
        &self,
        cache: &KeyAggCache,
        mut secnonce: SecretNonce,
        keypair: &Keypair,
    ) -> Result<PartialSignature, Error> {
        let k = Zeroizing::new(*secnonce.scalars());
        secnonce.wipe();
        if (k[0].is_zero_mask() & k[1].is_zero_mask()) != 0 || secnonce.pk != keypair.pk {
            return Err(Error::Failed);
        }
        // s = e·mu·sk + k1 + b·k2.
        let mu = cache.coefficient(&keypair.pk.bytes);
        let sk = Zeroizing::new(keypair.sk.mul(&mu));
        let esk = Zeroizing::new(self.e.mul(&sk));
        let bk = Zeroizing::new(self.b.mul(&k[1]));
        let kk = Zeroizing::new(k[0].add(&bk));
        Ok(PartialSignature(esk.add(&kk)))
    }

    /// Checks one signer's partial signature against their nonce and key:
    /// s·G = R1 + b·R2 + e·mu·P.
    pub fn partial_verify(
        &self,
        cache: &KeyAggCache,
        sig: &PartialSignature,
        nonce: &PublicNonce,
        key: &PublicKey,
    ) -> bool {
        let emu = self.e.mul(&cache.coefficient(&key.bytes));
        group::ecmult_vartime(&[(nonce.0[1], self.b), (key.point, emu)], &sig.0.neg())
            .add_affine(&nonce.0[0])
            .is_infinity()
    }

    /// Combines the partial signatures into a Schnorr signature. It verifies
    /// under the aggregate key only if every partial signature was valid.
    /// Fails on an empty list (which the C treats as an illegal argument).
    pub fn aggregate(&self, sigs: &[&PartialSignature]) -> Result<Signature, Error> {
        if sigs.is_empty() {
            return Err(Error::InvalidPartialSignature);
        }
        let s = sigs.iter().fold(self.s_part, |acc, p| acc.add(&p.0));
        let mut sig = [0u8; 132];
        sig[..66].copy_from_slice(&self.fin_nonce);
        sig[66..].copy_from_slice(&s.to_bytes());
        Ok(Signature(sig))
    }
}
