//! The pure-Rust backend (`satp521d1::pure`): the BIP vectors, agreement
//! with the C backend, and its arithmetic against big-integer references.

#![cfg(feature = "pure")]

use num_bigint::BigUint;
use satp521d1::pure;
use satp521d1::pure::testing as t;
use satp521d1::{Keypair, PublicKey, SecretKey, Signature};

/// Fewer iterations in unoptimised builds.
fn scaled(release: usize) -> usize {
    if cfg!(debug_assertions) {
        release / 20
    } else {
        release
    }
}

/// splitmix64: a small deterministic generator, so failures reproduce.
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
    fn vec(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn big(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}

fn to66(x: &BigUint) -> [u8; 66] {
    let b = x.to_bytes_be();
    let mut out = [0u8; 66];
    out[66 - b.len()..].copy_from_slice(&b);
    out
}

fn p() -> BigUint {
    (BigUint::from(1u8) << 521) - 1u8
}

fn n() -> BigUint {
    BigUint::parse_bytes(
        b"1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b809",
        16,
    )
    .unwrap()
}

// ---------------------------------------------------------------- vectors

struct Row {
    index: String,
    sk: Vec<u8>,
    pk: Vec<u8>,
    aux: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    ok: bool,
    comment: String,
}

fn rows() -> Vec<Row> {
    include_str!("data/satp521d1-schnorr.csv")
        .lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.splitn(9, ',').collect();
            Row {
                index: f[1].into(),
                sk: hex::decode(f[2]).unwrap(),
                pk: hex::decode(f[3]).unwrap(),
                aux: hex::decode(f[4]).unwrap(),
                msg: hex::decode(f[5]).unwrap(),
                sig: hex::decode(f[6]).unwrap(),
                ok: f[7] == "TRUE",
                comment: f[8].into(),
            }
        })
        .collect()
}

#[test]
fn schnorr_vectors() {
    let rows = rows();
    assert_eq!(rows.len(), 33);
    let (mut valid, mut invalid) = (0, 0);
    for r in rows {
        let ctx = format!("vector {} ({})", r.index, r.comment);
        let result = pure::PublicKey::from_slice(&r.pk)
            .and_then(|pk| Signature::from_slice(&r.sig).map(|s| (pk, s)))
            .and_then(|(pk, sig)| pk.verify(&r.msg, &sig));
        assert_eq!(result.is_ok(), r.ok, "{ctx}");
        if r.ok {
            valid += 1
        } else {
            invalid += 1
        }
        if !r.sk.is_empty() {
            let sk = pure::SecretKey::from_slice(&r.sk).expect(&ctx);
            assert_eq!(
                sk.public_key().to_bytes().as_slice(),
                r.pk.as_slice(),
                "{ctx}"
            );
            let kp = pure::Keypair::from_secret_key(&sk);
            let aux: [u8; 32] = r.aux.as_slice().try_into().expect(&ctx);
            assert_eq!(
                kp.sign_with_aux(&r.msg, &aux).as_bytes().as_slice(),
                r.sig.as_slice(),
                "{ctx}"
            );
        }
    }
    assert!(valid > 0 && invalid > 0);
}

// ------------------------------------------------------ against the C backend

/// A random secret key below n (most draws of 521 random bits are).
fn random_sk(rng: &mut Rng) -> [u8; 66] {
    loop {
        let mut b: [u8; 66] = rng.bytes();
        b[0] &= 0x01;
        if SecretKey::from_bytes(&b).is_ok() {
            return b;
        }
    }
}

fn verify_c(pk: &[u8; 66], msg: &[u8], sig: &[u8; 132]) -> bool {
    PublicKey::from_bytes(pk)
        .and_then(|pk| pk.verify(msg, &Signature::from_bytes(sig)))
        .is_ok()
}

fn verify_pure(pk: &[u8; 66], msg: &[u8], sig: &[u8; 132]) -> bool {
    pure::PublicKey::from_bytes(pk)
        .and_then(|pk| pk.verify(msg, &Signature::from_bytes(sig)))
        .is_ok()
}

/// Both backends give `expect` for this input, and so do the pure backend's
/// 2D and full-width paths.
fn agree(pk: &[u8; 66], msg: &[u8], sig: &[u8; 132], expect: Option<bool>, what: &str) {
    let c = verify_c(pk, msg, sig);
    let r = verify_pure(pk, msg, sig);
    assert_eq!(c, r, "{what}: C {c}, pure {r}");
    if let Some(e) = expect {
        assert_eq!(c, e, "{what}");
    }
    if let Ok(p) = pure::PublicKey::from_bytes(pk)
        && let Some((d2, full)) = t::verify_both(&p, msg, &Signature::from_bytes(sig))
    {
        assert_eq!(d2, full, "{what}: 2D and full-width paths disagree");
        assert_eq!(d2, r, "{what}");
    }
}

#[test]
fn keys_and_signatures_match_c() {
    let mut rng = Rng(1);
    for i in 0..scaled(2000) {
        let skb = random_sk(&mut rng);
        let sk_c = SecretKey::from_bytes(&skb).unwrap();
        let sk_r = pure::SecretKey::from_bytes(&skb).unwrap();
        let pk = sk_c.public_key().to_bytes();
        assert_eq!(sk_r.public_key().to_bytes(), pk, "key {i}");
        let len = [0, 1, 32, 33, 64, 65, 200][i % 7] + rng.below(3);
        let msg = rng.vec(len);
        let aux: [u8; 32] = rng.bytes();
        let sig = Keypair::from_secret_key(&sk_c)
            .sign_with_aux(&msg, &aux)
            .to_bytes();
        let sig_r = pure::Keypair::from_secret_key(&sk_r).sign_with_aux(&msg, &aux);
        assert_eq!(sig_r.to_bytes(), sig, "signature {i}");
        agree(&pk, &msg, &sig, Some(true), "valid");
    }
}

#[test]
fn verification_matches_c_on_mutations() {
    let mut rng = Rng(2);
    let nb = n();
    let other = SecretKey::from_bytes(&random_sk(&mut rng))
        .unwrap()
        .public_key()
        .to_bytes();
    for i in 0..scaled(400) {
        let sk = SecretKey::from_bytes(&random_sk(&mut rng)).unwrap();
        let pk = sk.public_key().to_bytes();
        let len = 1 + rng.below(80);
        let msg = rng.vec(len);
        let sig = Keypair::from_secret_key(&sk)
            .sign_with_aux(&msg, &rng.bytes())
            .to_bytes();
        let what = |m: &str| format!("signature {i}: {m}");

        let mut s = sig;
        s[0] ^= 0x80;
        agree(&pk, &msg, &s, Some(false), &what("R parity flipped"));

        let mut s = sig;
        let bit = 520 - rng.below(521); // a bit of x
        s[65 - bit / 8] ^= 1 << (bit % 8);
        agree(&pk, &msg, &s, Some(false), &what("R x bit flipped"));

        let mut s = sig;
        s[1 + rng.below(65)] = rng.next() as u8;
        agree(&pk, &msg, &s, None, &what("R x byte replaced"));

        for spare in 1..7 {
            let mut s = sig;
            s[0] |= 1 << spare;
            agree(&pk, &msg, &s, Some(false), &what("R spare bit set"));
        }

        let mut s = sig;
        let bit = rng.below(521);
        s[131 - bit / 8] ^= 1 << (bit % 8);
        agree(&pk, &msg, &s, None, &what("s bit flipped"));

        for spare in 1..8 {
            let mut s = sig;
            s[66] |= 1 << spare;
            agree(&pk, &msg, &s, Some(false), &what("s spare bit set"));
        }

        let mut s = sig;
        s[66..].copy_from_slice(&to66(&nb));
        agree(&pk, &msg, &s, Some(false), &what("s = n"));

        let mut s = sig;
        s[66..].copy_from_slice(&to66(&(big(&sig[66..]) + &nb)));
        agree(&pk, &msg, &s, Some(false), &what("s + n"));

        let mut s = sig;
        s[66..].copy_from_slice(&to66(&(&nb - 1u8)));
        agree(&pk, &msg, &s, Some(false), &what("s = n − 1"));

        let mut m = msg.clone();
        let at = rng.below(m.len());
        m[at] ^= 1 << rng.below(8);
        agree(&pk, &m, &sig, Some(false), &what("message changed"));
        let mut m = msg.clone();
        m.push(0);
        agree(&pk, &m, &sig, Some(false), &what("message extended"));

        agree(&other, &msg, &sig, Some(false), &what("wrong key"));

        // R with an x below p that is not on the curve (chosen with the C
        // parser, so a broken pure decoder cannot hide it).
        let mut s = sig;
        for _ in 0..1000 {
            let mut x: [u8; 66] = rng.bytes();
            x[0] &= 0x01;
            x[0] |= sig[0] & 0x80;
            if x[1..] != [0xff; 65] && PublicKey::from_bytes(&x).is_err() {
                s[..66].copy_from_slice(&x);
                break;
            }
        }
        assert_ne!(s, sig);
        agree(&pk, &msg, &s, Some(false), &what("R x not on the curve"));

        // R replaced by another valid point (s·G − e·P no longer matches).
        let mut s = sig;
        s[..66].copy_from_slice(&other);
        agree(&pk, &msg, &s, Some(false), &what("R another point"));
    }
}

#[test]
fn public_key_parsing_matches_c() {
    let mut rng = Rng(3);
    let mut valid = 0;
    let total = scaled(4000);
    for i in 0..total {
        let mut b: [u8; 66] = rng.bytes();
        match i % 4 {
            0 => b[0] &= 0x81,
            1 => b[0] &= 0x80 | (1 << (1 + rng.below(6))) | 1,
            2 => b[1..].fill(0xff), // x ≥ p for these
            _ => {}
        }
        let c = PublicKey::from_bytes(&b);
        let r = pure::PublicKey::from_bytes(&b);
        assert_eq!(c.is_ok(), r.is_ok(), "{}", hex::encode(b));
        if let (Ok(c), Ok(r)) = (c, r) {
            assert_eq!(c.to_bytes(), r.to_bytes());
            valid += 1;
        }
    }
    // About half of the in-range x values are on the curve.
    assert!(valid > total / 16, "{valid}");
    // x = p − 1 and x = 0 at both parities.
    for top in [0u8, 0x80] {
        for x in [p() - 1u8, BigUint::from(0u8), BigUint::from(4u8)] {
            let mut b = to66(&x);
            b[0] |= top;
            assert_eq!(
                PublicKey::from_bytes(&b).is_ok(),
                pure::PublicKey::from_bytes(&b).is_ok()
            );
        }
    }
}

#[test]
fn secret_key_range_matches_c() {
    let nb = n();
    for v in [
        BigUint::from(0u8),
        BigUint::from(1u8),
        &nb - 1u8,
        nb.clone(),
        &nb + 1u8,
        (BigUint::from(1u8) << 521) - 1u8,
        (BigUint::from(1u8) << 521),
        (BigUint::from(1u8) << 528) - 1u8,
    ] {
        let b = to66(&v);
        assert_eq!(
            SecretKey::from_bytes(&b).is_ok(),
            pure::SecretKey::from_bytes(&b).is_ok(),
            "{v:x}"
        );
    }
    let sk = pure::SecretKey::from_bytes(&to66(&(&nb - 1u8))).unwrap();
    let c = SecretKey::from_bytes(&to66(&(&nb - 1u8))).unwrap();
    assert_eq!(sk.public_key().to_bytes(), c.public_key().to_bytes());
    // (n − 1)·G = −G.
    let mut g = t::generator();
    assert_eq!(g[0] & 0x80, 0);
    g[0] |= 0x80;
    assert_eq!(sk.public_key().to_bytes(), g);
}

#[test]
fn constant_time_and_variable_time_generator_multiples_agree() {
    let mut rng = Rng(4);
    let nb = n();
    let mut ks = vec![
        BigUint::from(1u8),
        BigUint::from(2u8),
        BigUint::from(16u8),
        BigUint::from(17u8),
        BigUint::from(31u8),
        BigUint::from(32u8),
        &nb - 1u8,
        &nb - 2u8,
        (BigUint::from(1u8) << 520) + 1u8,
        (BigUint::from(1u8) << 521) - (BigUint::from(1u8) << 300) - 1u8,
        BigUint::parse_bytes(&[b'f'; 130], 16).unwrap() >> 7u32, // 2^513 − 1
    ];
    // Runs of ones and of 0x10 patterns exercise digit carries.
    ks.push(big(&[0x10; 65]));
    ks.push(big(&[0x0f; 65]));
    for _ in 0..scaled(200) {
        ks.push(big(&random_sk(&mut rng)));
    }
    for k in ks {
        let k = k % &nb;
        let (ct, vt) = t::mul_gen_both(&to66(&k));
        assert_eq!(Some(ct), vt, "{k:x}");
    }
}

#[test]
fn complete_addition_matches_jacobian() {
    let mut rng = Rng(5);
    let g = t::generator();
    for _ in 0..scaled(200) {
        let a = SecretKey::from_bytes(&random_sk(&mut rng))
            .unwrap()
            .public_key()
            .to_bytes();
        let b = SecretKey::from_bytes(&random_sk(&mut rng))
            .unwrap()
            .public_key()
            .to_bytes();
        t::check_complete_add(&a, &b);
        t::check_complete_add(&a, &g);
    }
    t::check_complete_add(&g, &g);
}

// ------------------------------------------------------------- field

const M58: u64 = (1 << 58) - 1;
const MUL_BOUND: u64 = 3 << 60;

fn fe_val(l: &[u64; 9]) -> BigUint {
    let mut v = BigUint::from(0u8);
    for (i, &x) in l.iter().enumerate() {
        v += BigUint::from(x) << (58 * i);
    }
    v
}

fn assert_tight(l: &[u64; 9]) {
    for &x in &l[..8] {
        assert!(x < (1 << 58) + (1 << 14), "{l:x?}");
    }
    assert!(l[8] < (1 << 57) + (1 << 14), "{l:x?}");
}

fn assert_canonical(l: &[u64; 9], v: &BigUint) {
    for &x in &l[..8] {
        assert!(x <= M58);
    }
    assert!(l[8] < 1 << 57);
    assert!(fe_val(l) < p());
    assert_eq!(fe_val(l), v % p());
}

fn fe_edges() -> Vec<[u64; 9]> {
    let pl = [M58, M58, M58, M58, M58, M58, M58, M58, M58 >> 1];
    let mut pm1 = pl;
    pm1[0] -= 1;
    let mut two521 = [0u64; 9];
    two521[8] = 1 << 57;
    vec![
        [0; 9],
        [1, 0, 0, 0, 0, 0, 0, 0, 0],
        pl,  // p, a non-canonical zero
        pm1, // p − 1
        two521,
        [M58; 9],           // every limb full: above p
        [MUL_BOUND - 1; 9], // the largest limbs mul accepts
        [1 << 60; 9],
        [
            MUL_BOUND - 1,
            0,
            MUL_BOUND - 1,
            0,
            MUL_BOUND - 1,
            0,
            MUL_BOUND - 1,
            0,
            MUL_BOUND - 1,
        ],
    ]
}

fn fe_random(rng: &mut Rng) -> [u64; 9] {
    match rng.below(4) {
        0 => core::array::from_fn(|_| rng.next() % MUL_BOUND),
        1 => core::array::from_fn(|_| rng.next() & M58),
        2 => {
            let mut l: [u64; 9] = core::array::from_fn(|_| M58 - (rng.next() & 3));
            l[8] >>= 1;
            l
        }
        _ => {
            let mut l: [u64; 9] = core::array::from_fn(|_| rng.next() & M58);
            l[8] >>= 1;
            l
        }
    }
}

#[test]
fn field_against_bigint() {
    let mut rng = Rng(6);
    let pb = p();
    let mut values = fe_edges();
    for _ in 0..scaled(3000) {
        values.push(fe_random(&mut rng));
    }
    for (i, a) in values.iter().enumerate() {
        let b = values[(i * 7 + 3) % values.len()];
        let av = fe_val(a);
        let bv = fe_val(&b);
        let r = t::fe_mul(*a, b);
        assert_tight(&r);
        assert_eq!(fe_val(&r) % &pb, (&av * &bv) % &pb, "mul {a:x?} {b:x?}");
        let r = t::fe_sqr(*a);
        assert_tight(&r);
        assert_eq!(fe_val(&r) % &pb, (&av * &av) % &pb, "sqr {a:x?}");
        let r = t::fe_mul_small(*a, 167884);
        assert_tight(&r);
        assert_eq!(fe_val(&r) % &pb, (&av * 167884u32) % &pb);
        let n = t::fe_normalize(*a);
        assert_canonical(&n, &av);
        assert_eq!(t::fe_is_zero(*a), (&av % &pb) == BigUint::from(0u8));
        let c = t::fe_carry(*a);
        assert_tight(&c);
        assert_eq!(fe_val(&c) % &pb, &av % &pb);
        // sub takes a subtrahend of tight limbs.
        let bt = t::fe_carry(b);
        let r = t::fe_sub(c, bt);
        assert_eq!(fe_val(&r) % &pb, ((&av % &pb) + &pb - (&bv % &pb)) % &pb);
        let bytes = t::fe_to_bytes(*a);
        assert_eq!(big(&bytes), &av % &pb);
        assert_eq!(t::fe_from_bytes(&bytes), Some(n));
    }
}

#[test]
fn field_inverse_sqrt_and_bytes() {
    let mut rng = Rng(7);
    let pb = p();
    let mut values = fe_edges();
    for _ in 0..scaled(100) {
        values.push(fe_random(&mut rng));
    }
    for a in &values {
        let av = fe_val(a) % &pb;
        let inv = fe_val(&t::fe_invert(*a)) % &pb;
        if av == BigUint::from(0u8) {
            assert_eq!(inv, BigUint::from(0u8));
        } else {
            assert_eq!((&av * &inv) % &pb, BigUint::from(1u8));
        }
        let sq = t::fe_sqr(*a);
        let root = t::fe_sqrt(sq).expect("a square has a root");
        let rv = fe_val(&root) % &pb;
        assert!(rv == av || rv == (&pb - &av) % &pb);
        // p ≡ 3 mod 4, so −a² is a non-square unless a = 0.
        let neg = t::fe_sub([0; 9], sq);
        assert_eq!(t::fe_sqrt(neg).is_some(), av == BigUint::from(0u8));
    }
    // Encodings: below p only, no spare bits.
    assert!(t::fe_from_bytes(&to66(&pb)).is_none());
    assert!(t::fe_from_bytes(&to66(&(&pb - 1u8))).is_some());
    assert!(t::fe_from_bytes(&to66(&(BigUint::from(1u8) << 521))).is_none());
    for bit in 1..8 {
        let mut b = [0u8; 66];
        b[0] = 1 << bit;
        assert!(t::fe_from_bytes(&b).is_none());
    }
}

// ------------------------------------------------------------- scalars

#[test]
fn scalar_against_bigint() {
    let mut rng = Rng(8);
    let nb = n();
    let one = BigUint::from(1u8);
    let mut inputs: Vec<BigUint> = vec![
        BigUint::from(0u8),
        one.clone(),
        &nb - 1u8,
        nb.clone(),
        &nb + 1u8,
        (&one << 521) - 1u8,
        &one << 521,
        (&one << 528) - 1u8,
        &nb * 2u8,
        (&nb * 2u8) - 1u8,
    ];
    for _ in 0..scaled(2000) {
        inputs.push(big(&rng.bytes::<66>()));
        let mut b: [u8; 66] = rng.bytes();
        b[0] &= 1;
        inputs.push(big(&b));
    }
    let mut reduced = Vec::new();
    for v in &inputs {
        let (r, over) = t::sc_from_bytes(&to66(v));
        assert_eq!(big(&r), v % &nb, "{v:x}");
        assert_eq!(over, *v >= nb, "{v:x}");
        reduced.push(v % &nb);
    }
    for (i, a) in reduced.iter().enumerate() {
        let b = &reduced[(i * 5 + 1) % reduced.len()];
        let (ab, bb) = (to66(a), to66(b));
        assert_eq!(big(&t::sc_mul(&ab, &bb)), (a * b) % &nb);
        assert_eq!(big(&t::sc_add(&ab, &bb)), (a + b) % &nb);
        assert_eq!(big(&t::sc_neg(&ab)), (&nb - a) % &nb);
    }
    let m = to66(&(&nb - 1u8));
    assert_eq!(big(&t::sc_mul(&m, &m)), one);
}

#[test]
fn half_gcd_bounds_and_relation() {
    let mut rng = Rng(9);
    let nb = n();
    let one = BigUint::from(1u8);
    let bound = &one << 261;
    let mut es = vec![
        one.clone(),
        BigUint::from(2u8),
        &nb - 1u8,
        &nb - 2u8,
        &one << 260,
        &one << 261,
        (&one << 261) - 1u8,
        (&one << 261) + 1u8,
        &one << 520,
        (&one << 520) - 1u8,
        nb.clone() >> 1u32,
        (&nb >> 1u32) + 1u8,
    ];
    for _ in 0..scaled(3000) {
        let mut b: [u8; 66] = rng.bytes();
        b[0] &= 1;
        es.push(big(&b) % &nb);
    }
    let mut found = 0;
    for e in es {
        let Some((u, u_neg, v)) = t::half_gcd(&to66(&e)) else {
            continue;
        };
        found += 1;
        let (u, v) = (big(&u), big(&v));
        assert!(v > BigUint::from(0u8) && v < bound, "e {e:x}");
        assert!(u < bound, "e {e:x}");
        let lhs = (&v * &e) % &nb;
        let rhs = if u_neg { (&nb - &u) % &nb } else { u.clone() };
        assert_eq!(lhs, rhs, "e {e:x}");
    }
    // Every e here has a pair; the fallback is for e = 0 only in practice.
    assert!(found >= scaled(3000), "{found}");
    assert!(t::half_gcd(&[0; 66]).is_none());
}

// ------------------------------------------------------------- tweaks

/// Tweaks worth trying against `sk`: the edges of the range, values with
/// spare bits set, and the two that make a sum or product degenerate.
fn edge_tweaks(sk: &[u8; 66], rng: &mut Rng) -> Vec<[u8; 66]> {
    let nb = n();
    let skb = big(sk);
    let mut ts = vec![
        [0u8; 66],
        to66(&BigUint::from(1u8)),
        to66(&BigUint::from(2u8)),
        to66(&(&nb - 1u8)),
        to66(&nb),
        to66(&(&nb + 1u8)),
        to66(&((BigUint::from(1u8) << 521) - 1u8)),
        [0xff; 66],
        // sk + t = 0, and sk + t = n − 1 + 1 wrapped.
        to66(&(&nb - &skb)),
        to66(&(&nb - &skb + 1u8)),
        // A tweak equal to the key.
        *sk,
    ];
    let mut top = rng.bytes::<66>();
    top[0] = 0x02;
    ts.push(top);
    for _ in 0..4 {
        ts.push(random_sk(rng));
    }
    ts
}

fn same<T: PartialEq + core::fmt::Debug>(
    c: Result<T, satp521d1::Error>,
    r: Result<T, satp521d1::Error>,
    what: &str,
) -> bool {
    assert_eq!(c, r, "{what}");
    c.is_ok()
}

#[test]
fn tweaks_match_c() {
    let mut rng = Rng(6);
    let (mut ok, mut err) = (0, 0);
    for i in 0..scaled(200) {
        let skb = if i == 0 {
            to66(&BigUint::from(1u8))
        } else if i == 1 {
            to66(&(n() - 1u8))
        } else {
            random_sk(&mut rng)
        };
        let sk_c = SecretKey::from_bytes(&skb).unwrap();
        let sk_r = pure::SecretKey::from_bytes(&skb).unwrap();
        let pk_c = sk_c.public_key();
        let pk_r = sk_r.public_key();
        let kp_c = Keypair::from_secret_key(&sk_c);
        let kp_r = pure::Keypair::from_secret_key(&sk_r);

        assert_eq!(
            sk_r.negate().to_bytes(),
            sk_c.negate().to_bytes(),
            "{i}: sk negate"
        );
        assert_eq!(
            pk_r.negate().to_bytes(),
            pk_c.negate().to_bytes(),
            "{i}: pk negate"
        );
        assert_eq!(sk_r.negate().public_key(), pk_r.negate());

        for (j, t) in edge_tweaks(&skb, &mut rng).iter().enumerate() {
            let what = format!("{i}/{j}");
            let r = same(
                sk_c.add_tweak(t).map(|k| k.to_bytes()),
                sk_r.add_tweak(t).map(|k| k.to_bytes()),
                &format!("{what}: sk add"),
            );
            same(
                pk_c.add_tweak(t).map(|k| k.to_bytes()),
                pk_r.add_tweak(t).map(|k| k.to_bytes()),
                &format!("{what}: pk add"),
            );
            same(
                kp_c.add_tweak(t)
                    .map(|k| (k.secret_key().to_bytes(), k.public_key().to_bytes())),
                kp_r.add_tweak(t)
                    .map(|k| (k.secret_key().to_bytes(), k.public_key().to_bytes())),
                &format!("{what}: keypair add"),
            );
            same(
                sk_c.mul_tweak(t).map(|k| k.to_bytes()),
                sk_r.mul_tweak(t).map(|k| k.to_bytes()),
                &format!("{what}: sk mul"),
            );
            same(
                pk_c.mul_tweak(t).map(|k| k.to_bytes()),
                pk_r.mul_tweak(t).map(|k| k.to_bytes()),
                &format!("{what}: pk mul"),
            );
            if r {
                ok += 1;
            } else {
                err += 1;
            }
        }
        // The tweak n − sk zeroes the key and sends the public key to
        // infinity.
        let zero = to66(&(n() - big(&skb)));
        assert!(sk_r.add_tweak(&zero).is_err());
        assert!(pk_r.add_tweak(&zero).is_err());
        assert!(kp_r.add_tweak(&zero).is_err());
    }
    assert!(ok > 0 && err > 0);
}

#[test]
fn combine_matches_c() {
    let mut rng = Rng(7);
    for i in 0..scaled(200) {
        let count = 1 + rng.below(5);
        let mut keys: Vec<[u8; 66]> = (0..count)
            .map(|_| {
                SecretKey::from_bytes(&random_sk(&mut rng))
                    .unwrap()
                    .public_key()
                    .to_bytes()
            })
            .collect();
        match i % 4 {
            // A repeated key (the sum doubles it).
            1 => keys.push(keys[0]),
            // A key and its negation: infinity if they are the only two.
            2 => {
                let neg = PublicKey::from_bytes(&keys[0]).unwrap().negate();
                keys.push(neg.to_bytes());
                if i % 8 == 2 {
                    keys.truncate(1);
                    keys.push(neg.to_bytes());
                }
            }
            _ => {}
        }
        let c: Vec<PublicKey> = keys
            .iter()
            .map(|k| PublicKey::from_bytes(k).unwrap())
            .collect();
        let r: Vec<pure::PublicKey> = keys
            .iter()
            .map(|k| pure::PublicKey::from_bytes(k).unwrap())
            .collect();
        same(
            PublicKey::combine(&c.iter().collect::<Vec<_>>()).map(|k| k.to_bytes()),
            pure::PublicKey::combine(&r.iter().collect::<Vec<_>>()).map(|k| k.to_bytes()),
            &format!("{i}: combine of {}", keys.len()),
        );
    }
    let p = pure::SecretKey::from_bytes(&random_sk(&mut rng))
        .unwrap()
        .public_key();
    assert_eq!(
        pure::PublicKey::combine(&[&p, &p.negate()]),
        Err(satp521d1::Error::InvalidPublicKey)
    );
    assert_eq!(
        pure::PublicKey::combine(&[]),
        Err(satp521d1::Error::InvalidPublicKey)
    );
    assert_eq!(
        PublicKey::combine(&[]),
        Err(satp521d1::Error::InvalidPublicKey)
    );
}

// --------------------------------------------------------------- ECDH

/// Secret keys that stress the signed-digit recoding of the variable-base
/// multiplication, then random ones.
fn ecdh_scalars(rng: &mut Rng, random: usize) -> Vec<[u8; 66]> {
    let nb = n();
    let mut ks = vec![
        BigUint::from(1u8),
        BigUint::from(2u8),
        BigUint::from(15u8),
        BigUint::from(16u8),
        BigUint::from(17u8),
        BigUint::from(31u8),
        BigUint::from(32u8),
        BigUint::from(33u8),
        &nb - 1u8,
        &nb - 2u8,
        &nb - 16u8,
        &nb - 17u8,
        (BigUint::from(1u8) << 520) + 1u8,
        BigUint::from(1u8) << 520,
        big(&[0x10; 65]),
        big(&[0x0f; 65]),
        big(&[0x84; 65]), // 10000100…: alternating digit signs in base 32
        big(&[0xff; 65]),
    ];
    for _ in 0..random {
        ks.push(big(&random_sk(rng)));
    }
    ks.into_iter().map(|k| to66(&(k % &nb))).collect()
}

#[test]
fn ecdh_matches_c_and_is_symmetric() {
    use satp521d1::ecdh::SharedSecret as CShared;
    use satp521d1::pure::ecdh::SharedSecret as RShared;
    let mut rng = Rng(8);
    let others = ecdh_scalars(&mut rng, scaled(100));
    let mut seen = std::collections::HashSet::new();
    for (i, b) in others.iter().enumerate() {
        let a = random_sk(&mut rng);
        let (sa_c, sb_c) = (
            SecretKey::from_bytes(&a).unwrap(),
            SecretKey::from_bytes(b).unwrap(),
        );
        let (sa_r, sb_r) = (
            pure::SecretKey::from_bytes(&a).unwrap(),
            pure::SecretKey::from_bytes(b).unwrap(),
        );
        let (pa_r, pb_r) = (sa_r.public_key(), sb_r.public_key());
        let c = CShared::new(&sa_c.public_key(), &sb_c).unwrap();
        let r = RShared::new(&pa_r, &sb_r).unwrap();
        assert_eq!(r.as_bytes(), c.as_bytes(), "{i}: pure and C");
        let back = RShared::new(&pb_r, &sa_r).unwrap();
        assert_eq!(back.as_bytes(), r.as_bytes(), "{i}: symmetry");
        assert!(seen.insert(*r.as_bytes()), "{i}: repeated secret");
    }
    // The generator as the peer key: the secret hashes sk·G, the public key.
    let g = pure::PublicKey::from_bytes(&t::generator()).unwrap();
    let sk = pure::SecretKey::from_bytes(&random_sk(&mut rng)).unwrap();
    let c = CShared::new(
        &PublicKey::from_bytes(&t::generator()).unwrap(),
        &SecretKey::from_bytes(sk.as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(RShared::new(&g, &sk).unwrap().as_bytes(), c.as_bytes());
}

#[test]
fn constant_time_variable_base_matches_variable_time() {
    let mut rng = Rng(9);
    let points: Vec<[u8; 66]> = std::iter::once(t::generator())
        .chain((0..4).map(|_| {
            SecretKey::from_bytes(&random_sk(&mut rng))
                .unwrap()
                .public_key()
                .to_bytes()
        }))
        .collect();
    for (i, k) in ecdh_scalars(&mut rng, scaled(100)).iter().enumerate() {
        let p = &points[i % points.len()];
        let (ct, vt) = t::mul_ct_both(p, k);
        assert_ne!(ct, [0; 66], "{i}");
        assert_eq!(ct, vt, "{i}");
    }
}

#[test]
fn complete_doubling_matches_jacobian() {
    let mut rng = Rng(10);
    t::check_complete_double(&t::generator());
    for _ in 0..scaled(200) {
        let p = SecretKey::from_bytes(&random_sk(&mut rng))
            .unwrap()
            .public_key()
            .to_bytes();
        t::check_complete_double(&p);
    }
}

// ------------------------------------------------------------- wiping

#[test]
fn zeroize_clears_field_elements_scalars_and_points() {
    for seed in [1, 0x0123_4567_89ab_cdef, u64::MAX] {
        let v = t::zeroized_values(seed);
        assert_eq!(v.len(), 7 * 9);
        assert!(v.iter().all(|&w| w == 0), "{v:x?}");
    }
}

/// Bytes of `h` before and after its destructor runs.
fn bytes_around_drop<H>(h: H) -> (Vec<u8>, Vec<u8>) {
    let mut h = core::mem::ManuallyDrop::new(h);
    let ptr = &mut *h as *mut H as *const u8;
    let len = core::mem::size_of::<H>();
    // SAFETY: `ptr` points at `len` initialized bytes owned by `h`, which
    // stays allocated (ManuallyDrop) after `drop_in_place`; the bytes are
    // only read as plain u8 and the value is never used again.
    unsafe {
        let before = core::slice::from_raw_parts(ptr, len).to_vec();
        core::ptr::drop_in_place(&mut *h as *mut H);
        let after = core::slice::from_raw_parts(ptr, len).to_vec();
        (before, after)
    }
}

fn has_run(bytes: &[u8], b: u8, len: usize) -> bool {
    bytes.windows(len).any(|w| w.iter().all(|&x| x == b))
}

#[test]
fn hashers_clear_their_state_on_drop() {
    use sha2::{Digest, Sha256, Sha512};
    // A full block (so the chaining state moves) then 40 bytes of 0xa5 that
    // stay in the block buffer.
    let secret = [0xa5u8; 64 + 40];
    let mut h = Sha256::new();
    h.update(secret);
    let (before, after) = bytes_around_drop(h);
    assert!(has_run(&before, 0xa5, 40), "the buffer holds the secret");
    assert!(!has_run(&after, 0xa5, 8), "SHA-256 buffer cleared");
    assert!(after.iter().all(|&b| b == 0), "SHA-256 state cleared");

    let secret = [0xa5u8; 128 + 40];
    let mut h = Sha512::new();
    h.update(secret);
    let (before, after) = bytes_around_drop(h);
    assert!(has_run(&before, 0xa5, 40));
    assert!(after.iter().all(|&b| b == 0), "SHA-512 state cleared");
}
