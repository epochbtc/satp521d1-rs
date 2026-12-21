//! Hooks into the internals for the crate's own tests. Not a stable API.

use super::field::Fe;
use super::group::{self, Affine};
use super::scalar::{self, Scalar};
use super::{PublicKey, verify_full, verify_xo};
use crate::Signature;

/// Field multiplication on raw limbs (radix 2^58; limbs below 3·2^60).
pub fn fe_mul(a: [u64; 9], b: [u64; 9]) -> [u64; 9] {
    Fe(a).mul(&Fe(b)).0
}

pub fn fe_sqr(a: [u64; 9]) -> [u64; 9] {
    Fe(a).sqr().0
}

pub fn fe_mul_small(a: [u64; 9], c: u32) -> [u64; 9] {
    Fe(a).mul_small(c).0
}

/// `a − b` (b within three tight values).
pub fn fe_sub(a: [u64; 9], b: [u64; 9]) -> [u64; 9] {
    Fe(a).sub(&Fe(b)).0
}

pub fn fe_carry(a: [u64; 9]) -> [u64; 9] {
    Fe(a).carry().0
}

pub fn fe_normalize(a: [u64; 9]) -> [u64; 9] {
    Fe(a).normalize().0
}

pub fn fe_invert(a: [u64; 9]) -> [u64; 9] {
    Fe(a).invert().0
}

pub fn fe_sqrt(a: [u64; 9]) -> Option<[u64; 9]> {
    Fe(a).sqrt().map(|r| r.0)
}

pub fn fe_is_zero(a: [u64; 9]) -> bool {
    let m = Fe(a).is_zero_mask();
    assert!(m == 0 || m == u64::MAX);
    m != 0
}

pub fn fe_to_bytes(a: [u64; 9]) -> [u8; 66] {
    Fe(a).to_bytes()
}

pub fn fe_from_bytes(b: &[u8; 66]) -> Option<[u64; 9]> {
    Fe::from_bytes(b).map(|f| f.0)
}

/// The scalar's value mod n and whether the input was at least n.
pub fn sc_from_bytes(b: &[u8; 66]) -> ([u8; 66], bool) {
    let (s, o) = Scalar::from_bytes(b);
    assert!(o == 0 || o == u64::MAX);
    (s.to_bytes(), o != 0)
}

fn sc(b: &[u8; 66]) -> Scalar {
    let (s, o) = Scalar::from_bytes(b);
    assert_eq!(o, 0, "scalar input must be below n");
    s
}

pub fn sc_mul(a: &[u8; 66], b: &[u8; 66]) -> [u8; 66] {
    sc(a).mul(&sc(b)).to_bytes()
}

pub fn sc_add(a: &[u8; 66], b: &[u8; 66]) -> [u8; 66] {
    sc(a).add(&sc(b)).to_bytes()
}

pub fn sc_neg(a: &[u8; 66]) -> [u8; 66] {
    sc(a).neg().to_bytes()
}

/// `(u, u_neg, v)` from the half-GCD.
pub fn half_gcd(e: &[u8; 66]) -> Option<([u8; 66], bool, [u8; 66])> {
    scalar::half_gcd(&sc(e)).map(|(u, n, v)| (u.to_bytes(), n, v.to_bytes()))
}

/// The verification result by the 2D path (which may itself fall back) and
/// by the full-width path, or `None` if the signature fails parsing.
pub fn verify_both(pk: &PublicKey, msg: &[u8], sig: &Signature) -> Option<(bool, bool)> {
    let (rx, odd, e, s) = pk.parse_sig(msg, sig)?;
    Some((
        verify_xo(&rx, odd, &pk.point, &e, &s),
        verify_full(&rx, odd, &pk.point, &e, &s),
    ))
}

/// k·G by the constant-time path and by the variable-time path, encoded.
pub fn mul_gen_both(k: &[u8; 66]) -> ([u8; 66], Option<[u8; 66]>) {
    let k = sc(k);
    let ct = group::mul_gen_ct(&k);
    let vt = group::ecmult_vartime(&[], &k)
        .to_affine()
        .map(|a| a.encode());
    let ct = if ct.z.is_zero_vartime() {
        [0; 66]
    } else {
        ct.to_affine().encode()
    };
    (ct, vt)
}

/// Checks the complete projective addition against the Jacobian formulas on
/// P + Q, P + P, P + (−P) and O + P for the encoded points.
pub fn check_complete_add(p: &[u8; 66], q: &[u8; 66]) {
    let p = Affine::decode(p).expect("p");
    let q = Affine::decode(q).expect("q");
    let pp = group::Proj {
        x: p.x,
        y: p.y,
        z: super::field::Fe::ONE,
    };
    for other in [q, p, p.neg()] {
        let complete = pp.add_affine(&other);
        let jac = group::Jac::from_affine(&p).add_affine(&other);
        match jac.to_affine() {
            None => assert!(complete.z.is_zero_vartime(), "P + (−P) must be infinity"),
            Some(a) => {
                assert!(!complete.z.is_zero_vartime());
                assert_eq!(complete.to_affine().encode(), a.encode());
                assert!(a.is_on_curve_vartime());
            }
        }
    }
    let from_inf = group::Proj::INF.add_affine(&q).to_affine();
    assert_eq!(from_inf.encode(), q.encode());
}

/// The generator's encoding.
pub fn generator() -> [u8; 66] {
    group::G.encode()
}
