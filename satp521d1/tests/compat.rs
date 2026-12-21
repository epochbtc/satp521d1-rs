//! The libp521-rs-shaped API. The first two tests are libp521-rs's own
//! README and benchmark code with only the `use` lines changed.

use satp521d1::compat::musig2::{Reservation, Roster};
use satp521d1::compat::{Error, PublicKey, SigningKey};

#[test]
fn libp521_rs_readme_reusing_a_key() {
    let key = SigningKey::from_bytes(&[1; 66]).unwrap();
    let verifier = key.prepare_verifier();
    for msg in [b"first".as_slice(), b"second"] {
        let sig = key.sign(msg, &[0; 32]).unwrap();
        verifier.verify(msg, &sig).unwrap();
    }
}

#[test]
fn libp521_rs_bench_musig2_round() {
    let key = SigningKey::from_bytes(&[1; 66]).unwrap();
    let mut b = [1u8; 66];
    b[65] = 2;
    let other = SigningKey::from_bytes(&b).unwrap();
    let pk = key.public_key();
    let msg = [7; 32];
    let roster = Roster::new(&[pk, other.public_key()]).unwrap();
    let sessions = [&key, &other].map(|k| roster.start(k, msg).unwrap());
    let pairs = sessions.each_ref().map(|s| s.public_nonce());
    let shares = sessions.map(|s| s.sign(&pairs).unwrap());
    let sig = roster.combine(&msg, &pairs, &shares).unwrap();
    roster.public_key().verify(&msg, &sig).unwrap();
}

#[test]
fn keys_and_signatures() {
    let key = SigningKey::generate().unwrap();
    let pk = PublicKey::from_bytes(&key.public_key().to_bytes()).unwrap();
    assert_eq!(pk, key.public_key());
    assert_eq!(
        SigningKey::from_bytes(&key.to_bytes())
            .unwrap()
            .public_key(),
        pk
    );
    let sig = key.sign(b"msg", &[3; 32]).unwrap();
    // Same bytes as the native API.
    let native = key.keypair().sign_with_aux(b"msg", &[3; 32]);
    assert_eq!(&sig, native.as_bytes());
    pk.verify(b"msg", &sig).unwrap();
    pk.prepare_verifier().verify(b"msg", &sig).unwrap();
    assert_eq!(pk.verify(b"msh", &sig), Err(Error::Verification));
    let mut bad = sig;
    bad[131] ^= 1;
    assert_eq!(pk.verify(b"msg", &bad), Err(Error::Verification));
    assert_eq!(SigningKey::from_bytes(&[0; 66]).err(), Some(Error::Scalar));
    assert_eq!(
        SigningKey::from_bytes(&[0xff; 66]).err(),
        Some(Error::Scalar)
    );
    assert_eq!(PublicKey::from_bytes(&[0; 66]).err(), Some(Error::Point));
}

fn signers(n: usize) -> Vec<SigningKey> {
    (0..n).map(|_| SigningKey::generate().unwrap()).collect()
}

fn keys(s: &[SigningKey]) -> Vec<PublicKey> {
    s.iter().map(|k| k.public_key()).collect()
}

#[test]
fn roster_rules() {
    let s = signers(3);
    let k = keys(&s);
    assert_eq!(Roster::new(&k[..1]).err().map(|_| ()), Some(()));
    assert!(matches!(Roster::new(&[k[0], k[0]]), Err(Error::Session)));
    let r = Roster::new(&k).unwrap();
    assert_eq!(r.signing_keys().collect::<Vec<_>>(), k);
    let sorted = Roster::sorted(&k).unwrap();
    let mut by_bytes = k.clone();
    by_bytes.sort_by_key(|p| p.to_bytes());
    assert_eq!(sorted.signing_keys().collect::<Vec<_>>(), by_bytes);
    // An outsider cannot start a session.
    let outsider = SigningKey::generate().unwrap();
    assert!(matches!(r.start(&outsider, [0; 32]), Err(Error::Session)));
    assert!(matches!(
        Reservation::new(&outsider).unwrap().claim(&r),
        Err(Error::Session)
    ));
}

fn round(
    roster: &Roster,
    s: &[SigningKey],
    msg: [u8; 32],
) -> ([u8; 132], Vec<[u8; 132]>, Vec<[u8; 66]>) {
    let sessions: Vec<_> = roster
        .signing_keys()
        .map(|pk| s.iter().find(|k| k.public_key() == pk).unwrap())
        .map(|k| roster.start(k, msg).unwrap())
        .collect();
    let pairs: Vec<[u8; 132]> = sessions.iter().map(|x| x.public_nonce()).collect();
    let shares: Vec<[u8; 66]> = sessions
        .into_iter()
        .map(|x| x.sign(&pairs).unwrap())
        .collect();
    for (i, share) in shares.iter().enumerate() {
        roster.verify_share(&msg, &pairs, i, share).unwrap();
    }
    (
        roster.combine(&msg, &pairs, &shares).unwrap(),
        pairs,
        shares,
    )
}

#[test]
fn musig2_sorted_and_tweaked() {
    let s = signers(4);
    let roster = Roster::sorted(&keys(&s)).unwrap();
    let before = roster.public_key();
    let roster = roster
        .with_tweaks(&[[0; 66], {
            let mut t = [0u8; 66];
            t[65] = 9;
            t
        }])
        .unwrap();
    assert_ne!(roster.public_key(), before);
    let msg = [5; 32];
    let (sig, _, _) = round(&roster, &s, msg);
    roster.public_key().verify(&msg, &sig).unwrap();
    roster.prepare_verifier().verify(&msg, &sig).unwrap();
    assert!(before.verify(&msg, &sig).is_err());
    assert!(matches!(
        Roster::new(&keys(&s)).unwrap().with_tweaks(&[[0xff; 66]]),
        Err(Error::Scalar)
    ));
}

#[test]
fn musig2_bad_inputs_are_refused() {
    let s = signers(3);
    let roster = Roster::new(&keys(&s)).unwrap();
    let msg = [1; 32];
    let (_, pairs, shares) = round(&roster, &s, msg);
    // A share under the wrong index, a tampered share, a missing share.
    assert_eq!(
        roster.verify_share(&msg, &pairs, 1, &shares[0]),
        Err(Error::Verification)
    );
    assert_eq!(
        roster.verify_share(&msg, &pairs, 3, &shares[0]),
        Err(Error::Session)
    );
    let mut t = shares.clone();
    t[2][65] ^= 1;
    assert_eq!(roster.combine(&msg, &pairs, &t), Err(Error::Verification));
    assert_eq!(
        roster.combine(&msg, &pairs, &shares[..2]),
        Err(Error::Session)
    );
    // Another message.
    assert_eq!(
        roster.combine(&[2; 32], &pairs, &shares),
        Err(Error::Verification)
    );
    // Duplicate or wrong-length nonce lists.
    let dup = [pairs[0], pairs[0], pairs[2]];
    assert_eq!(roster.combine(&msg, &dup, &shares), Err(Error::Session));
    assert_eq!(
        roster.combine(&msg, &pairs[..2], &shares),
        Err(Error::Session)
    );

    // A signer whose own pair is not at its index refuses to sign.
    let sessions: Vec<_> = s.iter().map(|k| roster.start(k, msg).unwrap()).collect();
    let mut p: Vec<[u8; 132]> = sessions.iter().map(|x| x.public_nonce()).collect();
    p.swap(0, 1);
    let mut it = sessions.into_iter();
    assert_eq!(it.next().unwrap().sign(&p), Err(Error::Session));
}

#[test]
fn musig2_preprocess_and_early_reservation() {
    let s = signers(2);
    let roster = Roster::new(&keys(&s)).unwrap();
    let msg = [8; 32];
    // Signer 0 reserves before the roster exists; signer 1 preprocesses
    // before the message is known.
    let early = Reservation::new(&s[0]).unwrap();
    let a = early.claim(&roster).unwrap();
    let b = roster.preprocess(&s[1]).unwrap();
    let pairs = [a.public_nonce(), b.public_nonce()];
    let (a, b) = (a.bind(msg), b.bind(msg));
    assert_eq!(a.public_nonce(), pairs[0]);
    let shares = [a.sign(&pairs).unwrap(), b.sign(&pairs).unwrap()];
    let sig = roster.combine(&msg, &pairs, &shares).unwrap();
    roster.public_key().verify(&msg, &sig).unwrap();
}

#[test]
fn compat_signatures_verify_natively() {
    let s = signers(2);
    let roster = Roster::new(&keys(&s)).unwrap();
    let (sig, _, _) = round(&roster, &s, [4; 32]);
    let native = satp521d1::PublicKey::from_bytes(&roster.public_key().to_bytes()).unwrap();
    native
        .verify(&[4; 32], &satp521d1::Signature::from_bytes(&sig))
        .unwrap();
    let native_cache =
        satp521d1::musig::KeyAggCache::new(&[*keys(&s)[0].inner(), *keys(&s)[1].inner()]).unwrap();
    assert_eq!(native_cache.agg_pk(), *roster.public_key().inner());
}
