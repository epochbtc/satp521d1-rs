//! The same wallet operations in each library, on synthetic inputs: a 32-byte
//! message of 7s and 32 zero bytes of auxiliary randomness. Names are
//! `<operation>/<library>`; scripts/compare.py turns them into a table.

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const MSG: [u8; 32] = [7; 32];
const AUX: [u8; 32] = [0; 32];
/// Two secret keys below both group orders: 0x0101…01 and 0x0101…02.
const KEY_A: [u8; 66] = [1; 66];
const KEY_B: [u8; 66] = {
    let mut k = [1; 66];
    k[65] = 2;
    k
};

fn satp521d1(c: &mut Criterion) {
    use satp521d1::musig::{AggregatedNonce, KeyAggCache, Session};
    use satp521d1::{Keypair, PublicKey, SecretKey, Signature};

    let sk = SecretKey::from_bytes(&KEY_A).unwrap();
    let kp = Keypair::from_secret_key(&sk);
    let other = Keypair::from_secret_key(&SecretKey::from_bytes(&KEY_B).unwrap());
    let pk = kp.public_key();
    let pk_bytes = pk.to_bytes();
    let sig = kp.sign_with_aux(&MSG, &AUX).to_bytes();

    c.bench_function("keys/public-key/satp521d1", |b| {
        b.iter(|| {
            SecretKey::from_bytes(black_box(&KEY_A))
                .unwrap()
                .public_key()
        })
    });
    c.bench_function("schnorr/sign/satp521d1", |b| {
        b.iter(|| kp.sign_with_aux(black_box(&MSG), &AUX))
    });
    c.bench_function("schnorr/sign+self-verify/satp521d1", |b| {
        b.iter(|| {
            let s = kp.sign_with_aux(black_box(&MSG), &AUX);
            pk.verify(&MSG, &s).unwrap();
            s
        })
    });
    c.bench_function("schnorr/verify/satp521d1", |b| {
        b.iter(|| {
            pk.verify(&MSG, &Signature::from_bytes(black_box(&sig)))
                .unwrap()
        })
    });
    c.bench_function("schnorr/parse+verify/satp521d1", |b| {
        b.iter(|| {
            let pk = PublicKey::from_bytes(black_box(&pk_bytes)).unwrap();
            pk.verify(&MSG, &Signature::from_bytes(black_box(&sig)))
                .unwrap()
        })
    });
    let cache = KeyAggCache::new(&[pk, other.public_key()]).unwrap();
    let agg_pk = cache.agg_pk();
    c.bench_function("musig2/two-party-round/satp521d1", |b| {
        b.iter(|| {
            let (sa, pa) = cache.nonce_gen(&kp, Some(&MSG)).unwrap();
            let (sb, pb) = cache.nonce_gen(&other, Some(&MSG)).unwrap();
            let session =
                Session::new(&cache, &AggregatedNonce::new(&[&pa, &pb]).unwrap(), &MSG).unwrap();
            let a = session.partial_sign(&cache, sa, &kp).unwrap();
            let b = session.partial_sign(&cache, sb, &other).unwrap();
            let sig = session.aggregate(&[&a, &b]).unwrap();
            agg_pk.verify(&MSG, &sig).unwrap();
            sig
        })
    });
    let other_pk = other.public_key();
    c.bench_function("ecdh/satp521d1", |b| {
        b.iter(|| satp521d1::ecdh::SharedSecret::new(black_box(&other_pk), &sk).unwrap())
    });
}

fn satp521d1_pure(c: &mut Criterion) {
    use satp521d1::Signature;
    use satp521d1::pure::musig::{AggregatedNonce, KeyAggCache, Session};
    use satp521d1::pure::{Keypair, PublicKey, SecretKey};

    let sk = SecretKey::from_bytes(&KEY_A).unwrap();
    let kp = Keypair::from_secret_key(&sk);
    let pk = kp.public_key();
    let pk_bytes = pk.to_bytes();
    let sig = kp.sign_with_aux(&MSG, &AUX).to_bytes();

    c.bench_function("keys/public-key/satp521d1-pure", |b| {
        b.iter(|| {
            SecretKey::from_bytes(black_box(&KEY_A))
                .unwrap()
                .public_key()
        })
    });
    c.bench_function("schnorr/sign/satp521d1-pure", |b| {
        b.iter(|| kp.sign_with_aux(black_box(&MSG), &AUX))
    });
    c.bench_function("schnorr/sign+self-verify/satp521d1-pure", |b| {
        b.iter(|| {
            let s = kp.sign_with_aux(black_box(&MSG), &AUX);
            pk.verify(&MSG, &s).unwrap();
            s
        })
    });
    c.bench_function("schnorr/verify/satp521d1-pure", |b| {
        b.iter(|| {
            pk.verify(&MSG, &Signature::from_bytes(black_box(&sig)))
                .unwrap()
        })
    });
    c.bench_function("schnorr/parse+verify/satp521d1-pure", |b| {
        b.iter(|| {
            let pk = PublicKey::from_bytes(black_box(&pk_bytes)).unwrap();
            pk.verify(&MSG, &Signature::from_bytes(black_box(&sig)))
                .unwrap()
        })
    });
    let other = Keypair::from_secret_key(&SecretKey::from_bytes(&KEY_B).unwrap());
    let cache = KeyAggCache::new(&[pk, other.public_key()]).unwrap();
    let agg_pk = cache.agg_pk();
    c.bench_function("musig2/two-party-round/satp521d1-pure", |b| {
        b.iter(|| {
            let (sa, pa) = cache.nonce_gen(&kp, Some(&MSG)).unwrap();
            let (sb, pb) = cache.nonce_gen(&other, Some(&MSG)).unwrap();
            let session =
                Session::new(&cache, &AggregatedNonce::new(&[&pa, &pb]).unwrap(), &MSG).unwrap();
            let a = session.partial_sign(&cache, sa, &kp).unwrap();
            let b = session.partial_sign(&cache, sb, &other).unwrap();
            let sig = session.aggregate(&[&a, &b]).unwrap();
            agg_pk.verify(&MSG, &sig).unwrap();
            sig
        })
    });
    let other_pk = other.public_key();
    c.bench_function("ecdh/satp521d1-pure", |b| {
        b.iter(|| satp521d1::pure::ecdh::SharedSecret::new(black_box(&other_pk), &sk).unwrap())
    });
}

fn p521_rs(c: &mut Criterion) {
    use p521_bitcoin::musig2::Roster;
    use p521_bitcoin::{PublicKey, SigningKey};

    let key = SigningKey::from_bytes(&KEY_A).unwrap();
    let other = SigningKey::from_bytes(&KEY_B).unwrap();
    let pk = key.public_key();
    let pk_bytes = pk.to_bytes();
    let sig = key.sign(&MSG, &AUX).unwrap();
    let prepared = pk.prepare_verifier();

    c.bench_function("keys/public-key/libp521-rs", |b| {
        b.iter(|| {
            SigningKey::from_bytes(black_box(&KEY_A))
                .unwrap()
                .public_key()
        })
    });
    c.bench_function("schnorr/sign+self-verify/libp521-rs", |b| {
        b.iter(|| key.sign(black_box(&MSG), &AUX).unwrap())
    });
    c.bench_function("schnorr/verify/libp521-rs", |b| {
        b.iter(|| pk.verify(&MSG, black_box(&sig)).unwrap())
    });
    c.bench_function("schnorr/verify/libp521-rs-prepared", |b| {
        b.iter(|| prepared.verify(&MSG, black_box(&sig)).unwrap())
    });
    c.bench_function("schnorr/parse+verify/libp521-rs", |b| {
        b.iter(|| {
            PublicKey::from_bytes(black_box(&pk_bytes))
                .unwrap()
                .verify(&MSG, black_box(&sig))
                .unwrap()
        })
    });
    let roster = Roster::new(&[pk, other.public_key()]).unwrap();
    c.bench_function("musig2/two-party-round/libp521-rs", |b| {
        b.iter(|| {
            let sessions = [&key, &other].map(|k| roster.start(k, MSG).unwrap());
            let pairs = sessions.each_ref().map(|s| s.public_nonce());
            let shares = sessions.map(|s| s.sign(&pairs).unwrap());
            roster.combine(&MSG, &pairs, &shares).unwrap()
        })
    });
}

fn bip340(c: &mut Criterion) {
    use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey, schnorr::Signature};

    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &SecretKey::from_byte_array([1; 32]).unwrap());
    let (pk, _) = kp.x_only_public_key();
    let pk_bytes = pk.serialize();
    let sig = secp
        .sign_schnorr_with_aux_rand(&MSG, &kp, &AUX)
        .to_byte_array();
    c.bench_function("schnorr/verify/bip340", |b| {
        b.iter(|| {
            secp.verify_schnorr(&Signature::from_byte_array(*black_box(&sig)), &MSG, &pk)
                .unwrap()
        })
    });
    c.bench_function("schnorr/parse+verify/bip340", |b| {
        b.iter(|| {
            let pk = XOnlyPublicKey::from_byte_array(*black_box(&pk_bytes)).unwrap();
            secp.verify_schnorr(&Signature::from_byte_array(*black_box(&sig)), &MSG, &pk)
                .unwrap()
        })
    });
}

criterion_group!(benches, satp521d1, satp521d1_pure, p521_rs, bip340);
criterion_main!(benches);
