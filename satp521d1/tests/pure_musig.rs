//! MuSig2 in the pure-Rust backend (`satp521d1::pure::musig`) against the C
//! backend (`satp521d1::musig`), byte for byte, with nonces drawn from fixed
//! `session_secrand` values through the hidden `nonce_gen_with_secrand`.

#![cfg(feature = "pure")]

use satp521d1::musig as cm;
use satp521d1::pure;
use satp521d1::pure::musig as rm;
use satp521d1::pure::testing as t;
use satp521d1::{Error, Keypair, PublicKey, SecretKey};

fn scaled(release: usize) -> usize {
    if cfg!(debug_assertions) {
        release / 10
    } else {
        release
    }
}

/// splitmix64, as in tests/pure.rs.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

/// A random scalar below n (most draws of 521 random bits are).
fn random_scalar(rng: &mut Rng) -> [u8; 66] {
    loop {
        let mut b: [u8; 66] = rng.bytes();
        b[0] &= 0x01;
        if SecretKey::from_bytes(&b).is_ok() {
            return b;
        }
    }
}

/// One signer in both backends.
struct Signer {
    sk: [u8; 66],
    c: Keypair,
    r: pure::Keypair,
}

impl Signer {
    fn new(rng: &mut Rng) -> Self {
        let sk = random_scalar(rng);
        Self {
            sk,
            c: Keypair::from_secret_key(&SecretKey::from_bytes(&sk).unwrap()),
            r: pure::Keypair::from_secret_key(&pure::SecretKey::from_bytes(&sk).unwrap()),
        }
    }
    fn pk(&self) -> [u8; 66] {
        self.c.public_key().to_bytes()
    }
}

/// Key lists of 1 to 5 signers, some with repeated keys.
fn signers(rng: &mut Rng, case: usize) -> Vec<Signer> {
    let count = 1 + case % 5;
    let mut v: Vec<Signer> = (0..count).map(|_| Signer::new(rng)).collect();
    if count > 1 {
        match case % 7 {
            // The first key again: still not the "second" key.
            1 => v[count - 1] = Signer::new(&mut Rng(0)).with_sk(v[0].sk),
            // The first key repeated at position 1: the second key is later.
            2 if count > 2 => v[1] = Signer::new(&mut Rng(0)).with_sk(v[0].sk),
            // Every key the same: no second key at all.
            3 => {
                let sk = v[0].sk;
                for s in v.iter_mut() {
                    *s = Signer::new(&mut Rng(0)).with_sk(sk);
                }
            }
            _ => {}
        }
    }
    v
}

impl Signer {
    fn with_sk(self, sk: [u8; 66]) -> Self {
        Self {
            sk,
            c: Keypair::from_secret_key(&SecretKey::from_bytes(&sk).unwrap()),
            r: pure::Keypair::from_secret_key(&pure::SecretKey::from_bytes(&sk).unwrap()),
        }
    }
}

fn caches(signers: &[Signer]) -> (cm::KeyAggCache, rm::KeyAggCache) {
    let c: Vec<PublicKey> = signers.iter().map(|s| s.c.public_key()).collect();
    let r: Vec<pure::PublicKey> = signers.iter().map(|s| s.r.public_key()).collect();
    (
        cm::KeyAggCache::new(&c).unwrap(),
        rm::KeyAggCache::new(&r).unwrap(),
    )
}

/// Random tweaks applied to both caches; the returned keys must agree.
fn tweak_both(rng: &mut Rng, c: &mut cm::KeyAggCache, r: &mut rm::KeyAggCache, count: usize) {
    for j in 0..count {
        let tw = random_scalar(rng);
        let kc = c.add_tweak(&tw).unwrap().to_bytes();
        let kr = r.add_tweak(&tw).unwrap().to_bytes();
        assert_eq!(kr, kc, "tweak {j}");
    }
}

#[test]
fn key_aggregation_and_tweaks_match_c() {
    let mut rng = Rng(21);
    for case in 0..scaled(300) {
        let s = signers(&mut rng, case);
        let (mut c, mut r) = caches(&s);
        assert_eq!(r.agg_pk().to_bytes(), c.agg_pk().to_bytes(), "{case}");
        tweak_both(&mut rng, &mut c, &mut r, case % 4);
        assert_eq!(r.agg_pk().to_bytes(), c.agg_pk().to_bytes(), "{case}");
        // Tweaks at or above n fail and change nothing.
        for bad in [[0xff; 66], order(), bump(&order(), 1)] {
            assert_eq!(
                c.add_tweak(&bad).map(|k| k.to_bytes()),
                Err(Error::InvalidTweak)
            );
            assert_eq!(
                r.add_tweak(&bad).map(|k| k.to_bytes()),
                Err(Error::InvalidTweak)
            );
        }
        assert_eq!(r.agg_pk().to_bytes(), c.agg_pk().to_bytes(), "{case}");
    }
}

/// n, big-endian.
fn order() -> [u8; 66] {
    let mut n = [0u8; 66];
    hex::decode_to_slice(
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
         f139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b809",
        &mut n,
    )
    .unwrap();
    n
}

/// Nonces from both backends for the same inputs.
#[allow(clippy::type_complexity)]
fn nonce_both(
    secrand: &[u8; 66],
    signer: &Signer,
    use_sk: bool,
    msg: Option<&[u8; 32]>,
    caches: Option<(&cm::KeyAggCache, &rm::KeyAggCache)>,
    extra: Option<&[u8; 32]>,
) -> Result<
    (
        (cm::SecretNonce, cm::PublicNonce),
        (rm::SecretNonce, rm::PublicNonce),
    ),
    Error,
> {
    let skc = signer.c.secret_key();
    let skr = signer.r.secret_key();
    let c = cm::nonce_gen_with_secrand(
        secrand,
        use_sk.then_some(&skc),
        &signer.c.public_key(),
        msg,
        caches.map(|c| c.0),
        extra,
    );
    let r = rm::nonce_gen_with_secrand(
        secrand,
        use_sk.then_some(&skr),
        &signer.r.public_key(),
        msg,
        caches.map(|c| c.1),
        extra,
    );
    match (c, r) {
        (Ok(c), Ok(r)) => {
            assert_eq!(r.1.to_bytes(), c.1.to_bytes(), "public nonces");
            Ok((c, r))
        }
        (Err(c), Err(r)) => {
            assert_eq!(c, r);
            Err(c)
        }
        (c, r) => panic!("C {:?}, pure {:?}", c.is_ok(), r.is_ok()),
    }
}

#[test]
fn nonce_generation_matches_c_for_every_input_combination() {
    let mut rng = Rng(22);
    let mut seen = std::collections::HashSet::new();
    for case in 0..scaled(64) {
        let s = signers(&mut rng, case);
        let (mut c, mut r) = caches(&s);
        tweak_both(&mut rng, &mut c, &mut r, case % 2);
        let msg: [u8; 32] = rng.bytes();
        let extra: [u8; 32] = rng.bytes();
        let secrand: [u8; 66] = rng.bytes();
        for combo in 0..16 {
            let ((_, pc), _) = nonce_both(
                &secrand,
                &s[0],
                combo & 1 != 0,
                (combo & 2 != 0).then_some(&msg),
                (combo & 4 != 0).then_some((&c, &r)),
                (combo & 8 != 0).then_some(&extra),
            )
            .unwrap();
            // Each input changes the nonce.
            assert!(seen.insert(pc.to_bytes()), "{case}/{combo}");
        }
    }
    // An all-zero session_secrand is refused by both.
    let s = Signer::new(&mut rng);
    assert_eq!(
        nonce_both(&[0; 66], &s, true, None, None, None).err(),
        Some(Error::Failed)
    );
    // One non-zero byte anywhere is enough.
    let mut one = [0u8; 66];
    one[65] = 1;
    assert!(nonce_both(&one, &s, true, None, None, None).is_ok());
}

/// A full session in both backends with deterministic nonces; every
/// intermediate and the final signature must match.
#[test]
fn signing_sessions_match_c() {
    let mut rng = Rng(23);
    for case in 0..scaled(150) {
        let s = signers(&mut rng, case);
        let (mut c, mut r) = caches(&s);
        tweak_both(&mut rng, &mut c, &mut r, case % 3);
        let msg: [u8; 32] = rng.bytes();
        let mut secs_c = Vec::new();
        let mut secs_r = Vec::new();
        let mut pubs_c = Vec::new();
        let mut pubs_r = Vec::new();
        for signer in &s {
            let secrand: [u8; 66] = rng.bytes();
            let ((sc, pc), (sr, pr)) =
                nonce_both(&secrand, signer, true, Some(&msg), Some((&c, &r)), None).unwrap();
            secs_c.push(sc);
            secs_r.push(sr);
            pubs_c.push(pc);
            pubs_r.push(pr);
        }
        let agg_c = cm::AggregatedNonce::new(&pubs_c.iter().collect::<Vec<_>>()).unwrap();
        let agg_r = rm::AggregatedNonce::new(&pubs_r.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!(agg_r.to_bytes(), agg_c.to_bytes(), "{case}: aggnonce");
        let ses_c = cm::Session::new(&c, &agg_c, &msg).unwrap();
        let ses_r = rm::Session::new(&r, &agg_r, &msg).unwrap();
        let mut parts_c = Vec::new();
        let mut parts_r = Vec::new();
        for (i, ((signer, sc), sr)) in s.iter().zip(secs_c).zip(secs_r).enumerate() {
            let pc = ses_c.partial_sign(&c, sc, &signer.c).unwrap();
            let pr = ses_r.partial_sign(&r, sr, &signer.r).unwrap();
            assert_eq!(pr.to_bytes(), pc.to_bytes(), "{case}: partial {i}");
            assert!(ses_r.partial_verify(&r, &pr, &pubs_r[i], &signer.r.public_key()));
            assert!(ses_c.partial_verify(&c, &pc, &pubs_c[i], &signer.c.public_key()));
            parts_c.push(pc);
            parts_r.push(pr);
        }
        let sig_c = ses_c
            .aggregate(&parts_c.iter().collect::<Vec<_>>())
            .unwrap();
        let sig_r = ses_r
            .aggregate(&parts_r.iter().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(sig_r.to_bytes(), sig_c.to_bytes(), "{case}: signature");
        c.agg_pk().verify(&msg, &sig_c).unwrap();
        r.agg_pk().verify(&msg, &sig_r).unwrap();
    }
}

/// Signers on different backends in one session, everything passed as bytes.
#[test]
fn mixed_backend_sessions_verify() {
    let mut rng = Rng(24);
    for case in 0..scaled(100) {
        let s = signers(&mut rng, case + 1);
        let (c, r) = caches(&s);
        let msg: [u8; 32] = rng.bytes();
        let on_c: Vec<bool> = s.iter().map(|_| rng.coin()).collect();
        // Round 1, each signer on its own backend with fresh randomness.
        let mut secs = Vec::new();
        let mut pubs = Vec::new();
        for (signer, &uc) in s.iter().zip(&on_c) {
            if uc {
                let (sec, p) = c.nonce_gen(&signer.c, Some(&msg)).unwrap();
                secs.push((Some(sec), None));
                pubs.push(p.to_bytes());
            } else {
                let (sec, p) = r.nonce_gen(&signer.r, Some(&msg)).unwrap();
                secs.push((None, Some(sec)));
                pubs.push(p.to_bytes());
            }
        }
        let pc: Vec<_> = pubs
            .iter()
            .map(|b| cm::PublicNonce::from_bytes(b).unwrap())
            .collect();
        let pr: Vec<_> = pubs
            .iter()
            .map(|b| rm::PublicNonce::from_bytes(b).unwrap())
            .collect();
        let agg_c = cm::AggregatedNonce::new(&pc.iter().collect::<Vec<_>>()).unwrap();
        let agg_r = rm::AggregatedNonce::from_bytes(&agg_c.to_bytes()).unwrap();
        let ses_c = cm::Session::new(&c, &agg_c, &msg).unwrap();
        let ses_r = rm::Session::new(&r, &agg_r, &msg).unwrap();
        // Round 2.
        let mut parts = Vec::new();
        for (signer, sec) in s.iter().zip(secs) {
            parts.push(match sec {
                (Some(sec), _) => ses_c.partial_sign(&c, sec, &signer.c).unwrap().to_bytes(),
                (_, Some(sec)) => ses_r.partial_sign(&r, sec, &signer.r).unwrap().to_bytes(),
                _ => unreachable!(),
            });
        }
        let parts_c: Vec<_> = parts
            .iter()
            .map(|b| cm::PartialSignature::from_bytes(b).unwrap())
            .collect();
        let parts_r: Vec<_> = parts
            .iter()
            .map(|b| rm::PartialSignature::from_bytes(b).unwrap())
            .collect();
        for (i, signer) in s.iter().enumerate() {
            assert!(ses_c.partial_verify(&c, &parts_c[i], &pc[i], &signer.c.public_key()));
            assert!(ses_r.partial_verify(&r, &parts_r[i], &pr[i], &signer.r.public_key()));
        }
        let sig_c = ses_c
            .aggregate(&parts_c.iter().collect::<Vec<_>>())
            .unwrap();
        let sig_r = ses_r
            .aggregate(&parts_r.iter().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(sig_c.to_bytes(), sig_r.to_bytes(), "{case}");
        c.agg_pk().verify(&msg, &sig_c).unwrap();
        r.agg_pk().verify(&msg, &sig_r).unwrap();
    }
}

/// Adds `delta` (small) to a 66-byte big-endian scalar, wrapping.
fn bump(s: &[u8; 66], delta: u8) -> [u8; 66] {
    let mut out = *s;
    let mut carry = delta as u16;
    for b in out.iter_mut().rev() {
        let v = *b as u16 + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    out
}

#[test]
fn partial_verify_matches_c_on_valid_and_corrupted_shares() {
    let mut rng = Rng(25);
    let (mut accepted, mut rejected) = (0, 0);
    for case in 0..scaled(60) {
        let s = signers(&mut rng, case + 1);
        let (mut c, mut r) = caches(&s);
        tweak_both(&mut rng, &mut c, &mut r, case % 2);
        let msg: [u8; 32] = rng.bytes();
        let mut nonces = Vec::new();
        for signer in &s {
            let secrand: [u8; 66] = rng.bytes();
            nonces.push(nonce_both(&secrand, signer, true, None, Some((&c, &r)), None).unwrap());
        }
        let agg_c =
            cm::AggregatedNonce::new(&nonces.iter().map(|n| &n.0.1).collect::<Vec<_>>()).unwrap();
        let agg_r =
            rm::AggregatedNonce::new(&nonces.iter().map(|n| &n.1.1).collect::<Vec<_>>()).unwrap();
        let ses_c = cm::Session::new(&c, &agg_c, &msg).unwrap();
        let ses_r = rm::Session::new(&r, &agg_r, &msg).unwrap();
        let pubs: Vec<[u8; 132]> = nonces.iter().map(|n| n.0.1.to_bytes()).collect();
        let mut shares = Vec::new();
        for (signer, ((sc, _), _)) in s.iter().zip(nonces) {
            shares.push(ses_c.partial_sign(&c, sc, &signer.c).unwrap().to_bytes());
        }
        let other = Signer::new(&mut rng);
        for i in 0..s.len() {
            let j = (i + 1) % s.len();
            let random = random_scalar(&mut rng);
            // (share, nonce, key): the right one, then corruptions.
            let tries: [([u8; 66], [u8; 132], [u8; 66]); 6] = [
                (shares[i], pubs[i], s[i].pk()),
                (bump(&shares[i], 1), pubs[i], s[i].pk()),
                (random, pubs[i], s[i].pk()),
                (shares[i], pubs[j], s[i].pk()),
                (shares[i], pubs[i], other.pk()),
                (shares[i], pubs[i], s[j].pk()),
            ];
            for (k, (share, nonce, key)) in tries.iter().enumerate() {
                let Ok(sh_c) = cm::PartialSignature::from_bytes(share) else {
                    continue;
                };
                let sh_r = rm::PartialSignature::from_bytes(share).unwrap();
                let vc = ses_c.partial_verify(
                    &c,
                    &sh_c,
                    &cm::PublicNonce::from_bytes(nonce).unwrap(),
                    &PublicKey::from_bytes(key).unwrap(),
                );
                let vr = ses_r.partial_verify(
                    &r,
                    &sh_r,
                    &rm::PublicNonce::from_bytes(nonce).unwrap(),
                    &pure::PublicKey::from_bytes(key).unwrap(),
                );
                assert_eq!(vr, vc, "{case}/{i}/{k}");
                // The same key twice in the list makes a swapped key or nonce
                // legitimately valid; otherwise only the first try is.
                if k == 0 {
                    assert!(vc);
                }
                if vc {
                    accepted += 1;
                } else {
                    rejected += 1;
                }
            }
        }
    }
    assert!(accepted > 0 && rejected > 0);
}

#[test]
fn parsing_and_serialization_match_c() {
    let mut rng = Rng(26);
    let s = Signer::new(&mut rng);
    let (c, _) = caches(std::slice::from_ref(&s));
    let (_, valid) = c.nonce_gen(&s.c, None).unwrap();
    let valid = valid.to_bytes();
    let n = order();
    let n_minus_1 = {
        let mut m = n;
        m[65] -= 1;
        m
    };
    assert!(rm::PartialSignature::from_bytes(&n_minus_1).is_ok());
    assert!(rm::PartialSignature::from_bytes(&n).is_err());
    let mut inputs: Vec<[u8; 132]> = vec![[0; 132], [0xff; 132], valid];
    let mut half_zero = valid;
    half_zero[..66].fill(0);
    inputs.push(half_zero);
    let mut other_half_zero = valid;
    other_half_zero[66..].fill(0);
    inputs.push(other_half_zero);
    for _ in 0..scaled(400) {
        let mut b = valid;
        match rng.below(4) {
            0 => b = rng.bytes(),
            1 => {
                let i = rng.below(132);
                b[i] ^= 1 << rng.below(8);
            }
            2 => {
                // x of the first point replaced, parity kept.
                let x: [u8; 66] = rng.bytes();
                b[1..66].copy_from_slice(&x[1..]);
                b[0] = (b[0] & 0x80) | (x[0] & 0x01);
            }
            _ => {
                // An x of p or above.
                b[66] = (b[66] & 0x80) | 0x01;
                b[67..132].fill(0xff);
            }
        }
        inputs.push(b);
    }
    let (mut ok, mut bad) = (0, 0);
    for (i, b) in inputs.iter().enumerate() {
        let pc = cm::PublicNonce::from_bytes(b).map(|n| n.to_bytes());
        let pr = rm::PublicNonce::from_bytes(b).map(|n| n.to_bytes());
        assert_eq!(pr, pc, "{i}: pubnonce");
        let ac = cm::AggregatedNonce::from_bytes(b).map(|n| n.to_bytes());
        let ar = rm::AggregatedNonce::from_bytes(b).map(|n| n.to_bytes());
        assert_eq!(ar, ac, "{i}: aggnonce");
        if let Ok(p) = pc {
            assert_eq!(&p, b);
            ok += 1;
        } else {
            bad += 1;
        }
        let half: [u8; 66] = b[..66].try_into().unwrap();
        for sc in [half, n, bump(&n, 1), bump(&n, 0xff), n_minus_1] {
            let c = cm::PartialSignature::from_bytes(&sc).map(|p| p.to_bytes());
            let r = rm::PartialSignature::from_bytes(&sc).map(|p| p.to_bytes());
            assert_eq!(r, c, "{i}: partial signature");
        }
    }
    assert!(ok > 0 && bad > 0);
}

/// Nonces that cancel: the aggregate holds infinity, which serializes as
/// zeros, and a session on an infinite final nonce uses G.
#[test]
fn infinite_aggregate_nonces_match_c() {
    let mut rng = Rng(27);
    let s = Signer::new(&mut rng);
    let (c, r) = caches(std::slice::from_ref(&s));
    let msg: [u8; 32] = rng.bytes();
    let (_, p) = c.nonce_gen(&s.c, None).unwrap();
    let p = p.to_bytes();
    let (_, q) = c.nonce_gen(&s.c, None).unwrap();
    let q = q.to_bytes();
    let mut neg = p;
    neg[0] ^= 0x80;
    neg[66] ^= 0x80;
    let mut neg_first = q;
    neg_first[..66].copy_from_slice(&neg[..66]);
    let mut neg_second = q;
    neg_second[66..].copy_from_slice(&neg[66..]);
    let share: [u8; 66] = random_scalar(&mut rng);
    for (what, other) in [("both", neg), ("first", neg_first), ("second", neg_second)] {
        let nc = [p, other].map(|b| cm::PublicNonce::from_bytes(&b).unwrap());
        let nr = [p, other].map(|b| rm::PublicNonce::from_bytes(&b).unwrap());
        let ac = cm::AggregatedNonce::new(&[&nc[0], &nc[1]]).unwrap();
        let ar = rm::AggregatedNonce::new(&[&nr[0], &nr[1]]).unwrap();
        assert_eq!(ar.to_bytes(), ac.to_bytes(), "{what}");
        assert!(ac.to_bytes().chunks(66).any(|h| h == [0; 66]), "{what}");
        let sc = cm::Session::new(&c, &ac, &msg).unwrap();
        let sr = rm::Session::new(&r, &ar, &msg).unwrap();
        let pc = cm::PartialSignature::from_bytes(&share).unwrap();
        let pr = rm::PartialSignature::from_bytes(&share).unwrap();
        let sig_c = sc.aggregate(&[&pc]).unwrap().to_bytes();
        assert_eq!(sr.aggregate(&[&pr]).unwrap().to_bytes(), sig_c, "{what}");
        if what == "both" {
            assert_eq!(sig_c[..66], t::generator(), "R falls back to G");
        }
    }
}

#[test]
fn refusals() {
    let mut rng = Rng(28);
    assert_eq!(
        rm::KeyAggCache::new(&[]).err(),
        Some(Error::InvalidPublicKey)
    );
    assert_eq!(
        cm::KeyAggCache::new(&[]).err(),
        Some(Error::InvalidPublicKey)
    );
    assert_eq!(
        rm::AggregatedNonce::new(&[]).err(),
        Some(Error::InvalidNonce)
    );
    assert_eq!(
        cm::AggregatedNonce::new(&[]).err(),
        Some(Error::InvalidNonce)
    );

    let (a, b) = (Signer::new(&mut rng), Signer::new(&mut rng));
    let r = rm::KeyAggCache::new(&[a.r.public_key(), b.r.public_key()]).unwrap();
    let msg = [9u8; 32];
    let (sa, pa) = r.nonce_gen(&a.r, Some(&msg)).unwrap();
    let (sb, pb) = r.nonce_gen(&b.r, Some(&msg)).unwrap();
    let session =
        rm::Session::new(&r, &rm::AggregatedNonce::new(&[&pa, &pb]).unwrap(), &msg).unwrap();
    // The aggregate of no partial signatures.
    assert_eq!(
        session.aggregate(&[]).err(),
        Some(Error::InvalidPartialSignature)
    );
    // A nonce drawn for A, used with B's keypair (the C aborts here).
    assert_eq!(
        session.partial_sign(&r, sa, &b.r).err(),
        Some(Error::Failed)
    );
    // A nonce whose scalars were zeroed, as after use.
    let used = t::used_secnonce(&b.r.public_key());
    assert_eq!(
        session.partial_sign(&r, used, &b.r).err(),
        Some(Error::Failed)
    );
    // B's own nonce still signs.
    let part = session.partial_sign(&r, sb, &b.r).unwrap();
    assert!(session.partial_verify(&r, &part, &pb, &b.r.public_key()));
    // Wiping a fresh nonce clears both scalars.
    let (fresh, _) = r.nonce_gen(&a.r, None).unwrap();
    assert!(t::secnonce_wipe_clears(fresh));
}
