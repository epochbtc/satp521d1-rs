use satp521d1::ecdh::SharedSecret;
use satp521d1::musig::{AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, Session};
use satp521d1::{Error, Keypair, PublicKey, SecretKey, Signature};

const N_MINUS_1: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b808";

fn bytes66(h: &str) -> [u8; 66] {
    hex::decode(h).unwrap().try_into().unwrap()
}

fn plus_one(mut b: [u8; 66]) -> [u8; 66] {
    for i in (0..66).rev() {
        let (v, c) = b[i].overflowing_add(1);
        b[i] = v;
        if !c {
            break;
        }
    }
    b
}

#[test]
fn secret_key_range() {
    assert_eq!(
        SecretKey::from_bytes(&[0; 66]).unwrap_err(),
        Error::InvalidSecretKey
    );
    let top = bytes66(N_MINUS_1);
    assert!(SecretKey::from_bytes(&top).is_ok());
    assert_eq!(
        SecretKey::from_bytes(&plus_one(top)).unwrap_err(),
        Error::InvalidSecretKey
    );
    assert_eq!(
        SecretKey::from_slice(&[1; 65]).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn public_key_encodings_round_trip() {
    for _ in 0..8 {
        let pk = SecretKey::generate().unwrap().public_key();
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        assert_eq!(PublicKey::from_slice(&pk.to_uncompressed()).unwrap(), pk);
        assert_eq!(pk.to_uncompressed()[0], 4);
        assert_eq!(pk.negate().negate(), pk);
        assert_ne!(pk.negate(), pk);
    }
    assert_eq!(
        PublicKey::from_bytes(&[0; 66]).unwrap_err(),
        Error::InvalidPublicKey
    );
    assert_eq!(
        PublicKey::from_slice(&[2; 65]).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn sign_and_verify() {
    let kp = Keypair::generate().unwrap();
    let pk = kp.public_key();
    for len in [0usize, 1, 32, 100, 1000] {
        let msg = vec![0xa5; len];
        let sig = kp.sign(&msg).unwrap();
        pk.verify(&msg, &sig).unwrap();
        let mut bad = sig.to_bytes();
        bad[131] ^= 1;
        assert_eq!(
            pk.verify(&msg, &Signature::from_bytes(&bad)).unwrap_err(),
            Error::InvalidSignature
        );
        let other = Keypair::generate().unwrap().public_key();
        assert!(other.verify(&msg, &sig).is_err());
        if len > 0 {
            assert!(pk.verify(&msg[1..], &sig).is_err());
        }
    }
    // Deterministic for fixed aux.
    assert_eq!(
        kp.sign_with_aux(b"m", &[9; 32]),
        kp.sign_with_aux(b"m", &[9; 32])
    );
    assert_ne!(
        kp.sign_with_aux(b"m", &[9; 32]),
        kp.sign_with_aux(b"m", &[8; 32])
    );
}

#[test]
fn tweaks_commute_with_public_keys() {
    let sk = SecretKey::generate().unwrap();
    let t = SecretKey::generate().unwrap().to_bytes();
    assert_eq!(
        sk.add_tweak(&t).unwrap().public_key(),
        sk.public_key().add_tweak(&t).unwrap()
    );
    assert_eq!(
        sk.mul_tweak(&t).unwrap().public_key(),
        sk.public_key().mul_tweak(&t).unwrap()
    );
    assert_eq!(sk.negate().public_key(), sk.public_key().negate());
    let kp = Keypair::from_secret_key(&sk).add_tweak(&t).unwrap();
    assert_eq!(kp.public_key(), sk.add_tweak(&t).unwrap().public_key());
    assert_eq!(
        kp.secret_key().to_bytes(),
        sk.add_tweak(&t).unwrap().to_bytes()
    );
    // sk + (n - sk) = 0 is refused.
    assert_eq!(
        sk.add_tweak(&sk.negate().to_bytes()).unwrap_err(),
        Error::InvalidTweak
    );
    assert_eq!(sk.mul_tweak(&[0; 66]).unwrap_err(), Error::InvalidTweak);
}

#[test]
fn combine() {
    let (a, b) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let sum = PublicKey::combine(&[&a.public_key(), &b.public_key()]).unwrap();
    assert_eq!(sum, a.public_key().add_tweak(&b.to_bytes()).unwrap());
    assert!(PublicKey::combine(&[&a.public_key(), &a.public_key().negate()]).is_err());
    assert!(PublicKey::combine(&[]).is_err());
}

#[test]
fn ecdh_is_symmetric() {
    let (a, b) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let ab = SharedSecret::new(&b.public_key(), &a).unwrap();
    let ba = SharedSecret::new(&a.public_key(), &b).unwrap();
    assert_eq!(ab.as_bytes(), ba.as_bytes());
    let c = SecretKey::generate().unwrap();
    assert_ne!(
        SharedSecret::new(&c.public_key(), &a).unwrap().as_bytes(),
        ab.as_bytes()
    );
}

fn musig_round(n: usize, tweak: Option<[u8; 66]>) {
    let signers: Vec<Keypair> = (0..n).map(|_| Keypair::generate().unwrap()).collect();
    let keys: Vec<PublicKey> = signers.iter().map(|k| k.public_key()).collect();
    let mut cache = KeyAggCache::new(&keys).unwrap();
    if let Some(t) = tweak {
        let before = cache.agg_pk();
        let after = cache.add_tweak(&t).unwrap();
        assert_eq!(after, before.add_tweak(&t).unwrap());
    }
    let msg = [0x42; 32];
    let (secs, pubs): (Vec<_>, Vec<_>) = signers
        .iter()
        .map(|k| cache.nonce_gen(k, Some(&msg)).unwrap())
        .unzip();
    // Nonces survive the wire.
    let pubs: Vec<PublicNonce> = pubs
        .iter()
        .map(|p| PublicNonce::from_bytes(&p.to_bytes()).unwrap())
        .collect();
    let agg = AggregatedNonce::new(&pubs.iter().collect::<Vec<_>>()).unwrap();
    let agg = AggregatedNonce::from_bytes(&agg.to_bytes()).unwrap();
    let session = Session::new(&cache, &agg, &msg).unwrap();
    let parts: Vec<PartialSignature> = secs
        .into_iter()
        .zip(&signers)
        .map(|(s, k)| session.partial_sign(&cache, s, k).unwrap())
        .map(|p| PartialSignature::from_bytes(&p.to_bytes()).unwrap())
        .collect();
    for i in 0..n {
        assert!(session.partial_verify(&cache, &parts[i], &pubs[i], &keys[i]));
        assert!(!session.partial_verify(&cache, &parts[i], &pubs[(i + 1) % n], &keys[i]) || n == 1);
    }
    let sig = session
        .aggregate(&parts.iter().collect::<Vec<_>>())
        .unwrap();
    cache.agg_pk().verify(&msg, &sig).unwrap();
    assert!(cache.agg_pk().verify(&[0x43; 32], &sig).is_err());
}

#[test]
fn musig_two_signers() {
    musig_round(2, None);
}

#[test]
fn musig_three_signers_tweaked() {
    musig_round(3, Some(SecretKey::generate().unwrap().to_bytes()));
}

#[test]
fn musig_missing_share_fails() {
    let (a, b) = (Keypair::generate().unwrap(), Keypair::generate().unwrap());
    let cache = KeyAggCache::new(&[a.public_key(), b.public_key()]).unwrap();
    let msg = [1; 32];
    let (sa, pa) = cache.nonce_gen(&a, None).unwrap();
    let (_sb, pb) = cache.nonce_gen(&b, None).unwrap();
    let session = Session::new(&cache, &AggregatedNonce::new(&[&pa, &pb]).unwrap(), &msg).unwrap();
    let part = session.partial_sign(&cache, sa, &a).unwrap();
    let sig = session.aggregate(&[&part]).unwrap();
    assert!(cache.agg_pk().verify(&msg, &sig).is_err());
}

// Both cases reach an illegal-argument check in libsatp521d1, whose default
// handler aborts the process; the wrapper must refuse them first.
#[test]
fn musig_partial_sign_with_another_keypair_is_refused() {
    let (a, b) = (Keypair::generate().unwrap(), Keypair::generate().unwrap());
    let cache = KeyAggCache::new(&[a.public_key(), b.public_key()]).unwrap();
    let msg = [3; 32];
    let (sa, pa) = cache.nonce_gen(&a, Some(&msg)).unwrap();
    let (sb, pb) = cache.nonce_gen(&b, Some(&msg)).unwrap();
    let session = Session::new(&cache, &AggregatedNonce::new(&[&pa, &pb]).unwrap(), &msg).unwrap();
    assert_eq!(
        session.partial_sign(&cache, sa, &b).err(),
        Some(Error::InvalidSecretKey)
    );
    // The right keypair still works with its own nonce.
    session.partial_sign(&cache, sb, &b).unwrap();
}

#[test]
fn musig_aggregate_of_no_shares_is_refused() {
    let a = Keypair::generate().unwrap();
    let cache = KeyAggCache::new(&[a.public_key()]).unwrap();
    let (_, pa) = cache.nonce_gen(&a, None).unwrap();
    let session = Session::new(&cache, &AggregatedNonce::new(&[&pa]).unwrap(), &[0; 32]).unwrap();
    assert_eq!(
        session.aggregate(&[]).err(),
        Some(Error::InvalidPartialSignature)
    );
}
