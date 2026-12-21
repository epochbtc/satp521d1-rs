//! Arithmetic modulo p = 2^521 − 1.
//!
//! An element is nine unsigned limbs in radix 2^58 (the top limb holds 57
//! bits): value = Σ limb[i]·2^(58·i). Limbs may exceed their width between
//! reductions. Because 2^522 ≡ 2 (mod p), a product's limbs at weight
//! 2^(58·(9 + k)) fold onto limb k with a factor of 2.
//!
//! Bounds, in this file's terms:
//! * *tight*: what `mul`, `sqr`, `mul_small` and `carry` return: limbs 0..=7
//!   below 2^58 + 2^14, limb 8 below 2^57 + 2^14.
//! * `mul` and `sqr` accept limbs below `MUL_BOUND` = 3·2^60 (about twelve
//!   tight values added together), checked by `debug_assert!`.
//! * `sub` and `neg` add 4p, so the subtrahend must have limbs at most
//!   2^60 − 4 (2^59 − 4 for limb 8): up to three tight values added together.
//!   `sub_wide` adds 16p and takes up to fifteen.
//!
//! Every function here runs in time independent of the limb values, except
//! the ones named `*_vartime`.

use super::ct;
use zeroize::Zeroize;

const M58: u64 = (1 << 58) - 1;
const M57: u64 = (1 << 57) - 1;

/// Largest limb `mul` and `sqr` accept (exclusive).
pub const MUL_BOUND: u64 = 3 << 60;

/// 4p, limb by limb: subtracting from it never underflows a limb whose
/// subtrahend is within the bound documented above.
const FOUR_P: [u64; 9] = [
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M57,
];

/// p, limb by limb (canonical limbs).
const P: [u64; 9] = [M58, M58, M58, M58, M58, M58, M58, M58, M57];

/// An element of GF(2^521 − 1).
#[derive(Clone, Copy, Debug)]
pub struct Fe(pub [u64; 9]);

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

/// Adds the carry out of limb 8 (2^521 ≡ 1) to limb 0 and carries once.
#[inline(always)]
fn fold_top(mut r: [u64; 9], c: u128) -> Fe {
    let s = r[0] as u128 + c;
    r[0] = s as u64 & M58;
    r[1] += (s >> 58) as u64;
    Fe(r)
}

impl Fe {
    pub const ZERO: Fe = Fe([0; 9]);
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// A small constant (below 2^58).
    pub const fn from_u64(v: u64) -> Fe {
        Fe([v, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    #[inline(always)]
    pub fn add(&self, b: &Fe) -> Fe {
        let mut r = [0u64; 9];
        for (i, r) in r.iter_mut().enumerate() {
            *r = self.0[i] + b.0[i];
        }
        Fe(r)
    }

    /// `self − b + 4p`. See the module notes for the bound on `b`.
    #[inline(always)]
    pub fn sub(&self, b: &Fe) -> Fe {
        let mut r = [0u64; 9];
        for (i, r) in r.iter_mut().enumerate() {
            debug_assert!(b.0[i] <= FOUR_P[i]);
            *r = self.0[i] + (FOUR_P[i] - b.0[i]);
        }
        Fe(r)
    }

    /// `self − b + 16p`, for a subtrahend of up to fifteen tight values
    /// (limbs at most 2^62 − 16, limb 8 at most 2^61 − 16). The result is
    /// only fit for `carry` (with `self` tight).
    #[inline(always)]
    pub fn sub_wide(&self, b: &Fe) -> Fe {
        let mut r = [0u64; 9];
        for (i, r) in r.iter_mut().enumerate() {
            debug_assert!(b.0[i] <= 4 * FOUR_P[i]);
            *r = self.0[i] + (4 * FOUR_P[i] - b.0[i]);
        }
        Fe(r)
    }

    /// `4p − self`.
    #[inline(always)]
    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// `self + self`.
    #[inline(always)]
    pub fn dbl(&self) -> Fe {
        self.add(self)
    }

    /// Carries every limb into its width (limbs must be below 2^63).
    #[inline(always)]
    pub fn carry(&self) -> Fe {
        let mut r = self.0;
        for i in 0..8 {
            debug_assert!(r[i] < 1 << 63);
            r[i + 1] += r[i] >> 58;
            r[i] &= M58;
        }
        debug_assert!(r[8] < 1 << 63);
        r[0] += r[8] >> 57;
        r[8] &= M57;
        Fe(r)
    }

    /// `self · b`.
    #[inline]
    pub fn mul(&self, b: &Fe) -> Fe {
        let a = &self.0;
        let b = &b.0;
        debug_assert!(a.iter().chain(b.iter()).all(|&l| l < MUL_BOUND));
        // Column k: Σ_{i+j=k} a_i·b_j + 2·Σ_{i+j=k+9} a_i·b_j.
        let t0 = m(a[0], b[0])
            + ((m(a[1], b[8])
                + m(a[2], b[7])
                + m(a[3], b[6])
                + m(a[4], b[5])
                + m(a[5], b[4])
                + m(a[6], b[3])
                + m(a[7], b[2])
                + m(a[8], b[1]))
                << 1);
        let r0 = t0 as u64 & M58;
        let c = t0 >> 58;
        let t1 = m(a[0], b[1])
            + m(a[1], b[0])
            + ((m(a[2], b[8])
                + m(a[3], b[7])
                + m(a[4], b[6])
                + m(a[5], b[5])
                + m(a[6], b[4])
                + m(a[7], b[3])
                + m(a[8], b[2]))
                << 1)
            + c;
        let r1 = t1 as u64 & M58;
        let c = t1 >> 58;
        let t2 = m(a[0], b[2])
            + m(a[1], b[1])
            + m(a[2], b[0])
            + ((m(a[3], b[8])
                + m(a[4], b[7])
                + m(a[5], b[6])
                + m(a[6], b[5])
                + m(a[7], b[4])
                + m(a[8], b[3]))
                << 1)
            + c;
        let r2 = t2 as u64 & M58;
        let c = t2 >> 58;
        let t3 = m(a[0], b[3])
            + m(a[1], b[2])
            + m(a[2], b[1])
            + m(a[3], b[0])
            + ((m(a[4], b[8]) + m(a[5], b[7]) + m(a[6], b[6]) + m(a[7], b[5]) + m(a[8], b[4]))
                << 1)
            + c;
        let r3 = t3 as u64 & M58;
        let c = t3 >> 58;
        let t4 = m(a[0], b[4])
            + m(a[1], b[3])
            + m(a[2], b[2])
            + m(a[3], b[1])
            + m(a[4], b[0])
            + ((m(a[5], b[8]) + m(a[6], b[7]) + m(a[7], b[6]) + m(a[8], b[5])) << 1)
            + c;
        let r4 = t4 as u64 & M58;
        let c = t4 >> 58;
        let t5 = m(a[0], b[5])
            + m(a[1], b[4])
            + m(a[2], b[3])
            + m(a[3], b[2])
            + m(a[4], b[1])
            + m(a[5], b[0])
            + ((m(a[6], b[8]) + m(a[7], b[7]) + m(a[8], b[6])) << 1)
            + c;
        let r5 = t5 as u64 & M58;
        let c = t5 >> 58;
        let t6 = m(a[0], b[6])
            + m(a[1], b[5])
            + m(a[2], b[4])
            + m(a[3], b[3])
            + m(a[4], b[2])
            + m(a[5], b[1])
            + m(a[6], b[0])
            + ((m(a[7], b[8]) + m(a[8], b[7])) << 1)
            + c;
        let r6 = t6 as u64 & M58;
        let c = t6 >> 58;
        let t7 = m(a[0], b[7])
            + m(a[1], b[6])
            + m(a[2], b[5])
            + m(a[3], b[4])
            + m(a[4], b[3])
            + m(a[5], b[2])
            + m(a[6], b[1])
            + m(a[7], b[0])
            + ((m(a[8], b[8])) << 1)
            + c;
        let r7 = t7 as u64 & M58;
        let c = t7 >> 58;
        let t8 = m(a[0], b[8])
            + m(a[1], b[7])
            + m(a[2], b[6])
            + m(a[3], b[5])
            + m(a[4], b[4])
            + m(a[5], b[3])
            + m(a[6], b[2])
            + m(a[7], b[1])
            + m(a[8], b[0])
            + c;
        let r8 = t8 as u64 & M57;
        let c = t8 >> 57;
        fold_top([r0, r1, r2, r3, r4, r5, r6, r7, r8], c)
    }

    /// `self²`.
    #[inline]
    pub fn sqr(&self) -> Fe {
        let a = &self.0;
        debug_assert!(a.iter().all(|&l| l < MUL_BOUND));
        let mut d = [0u64; 9];
        let mut q = [0u64; 9];
        for i in 0..9 {
            d[i] = a[i] << 1;
            q[i] = a[i] << 2;
        }
        let t0 = m(a[0], a[0]) + m(a[1], q[8]) + m(a[2], q[7]) + m(a[3], q[6]) + m(a[4], q[5]);
        let r0 = t0 as u64 & M58;
        let c = t0 >> 58;
        let t1 = m(a[0], d[1]) + m(a[2], q[8]) + m(a[3], q[7]) + m(a[4], q[6]) + m(a[5], d[5]) + c;
        let r1 = t1 as u64 & M58;
        let c = t1 >> 58;
        let t2 = m(a[0], d[2]) + m(a[1], a[1]) + m(a[3], q[8]) + m(a[4], q[7]) + m(a[5], q[6]) + c;
        let r2 = t2 as u64 & M58;
        let c = t2 >> 58;
        let t3 = m(a[0], d[3]) + m(a[1], d[2]) + m(a[4], q[8]) + m(a[5], q[7]) + m(a[6], d[6]) + c;
        let r3 = t3 as u64 & M58;
        let c = t3 >> 58;
        let t4 = m(a[0], d[4]) + m(a[1], d[3]) + m(a[2], a[2]) + m(a[5], q[8]) + m(a[6], q[7]) + c;
        let r4 = t4 as u64 & M58;
        let c = t4 >> 58;
        let t5 = m(a[0], d[5]) + m(a[1], d[4]) + m(a[2], d[3]) + m(a[6], q[8]) + m(a[7], d[7]) + c;
        let r5 = t5 as u64 & M58;
        let c = t5 >> 58;
        let t6 = m(a[0], d[6]) + m(a[1], d[5]) + m(a[2], d[4]) + m(a[3], a[3]) + m(a[7], q[8]) + c;
        let r6 = t6 as u64 & M58;
        let c = t6 >> 58;
        let t7 = m(a[0], d[7]) + m(a[1], d[6]) + m(a[2], d[5]) + m(a[3], d[4]) + m(a[8], d[8]) + c;
        let r7 = t7 as u64 & M58;
        let c = t7 >> 58;
        let t8 = m(a[0], d[8]) + m(a[1], d[7]) + m(a[2], d[6]) + m(a[3], d[5]) + m(a[4], a[4]) + c;
        let r8 = t8 as u64 & M57;
        let c = t8 >> 57;
        fold_top([r0, r1, r2, r3, r4, r5, r6, r7, r8], c)
    }

    /// `self²ᵏ`.
    #[inline]
    pub fn sqr_n(&self, k: usize) -> Fe {
        let mut r = *self;
        for _ in 0..k {
            r = r.sqr();
        }
        r
    }

    /// `self · c` for a small constant (limbs of `self` below 2^63).
    #[inline]
    pub fn mul_small(&self, c: u32) -> Fe {
        let mut r = [0u64; 9];
        let mut carry = 0u128;
        for (i, r) in r.iter_mut().enumerate() {
            let t = m(self.0[i], c as u64) + carry;
            let w = if i == 8 { 57 } else { 58 };
            *r = t as u64 & ((1 << w) - 1);
            carry = t >> w;
        }
        fold_top(r, carry)
    }

    /// The canonical representative: limbs within their widths and the value
    /// below p. Constant time.
    pub fn normalize(&self) -> Fe {
        // Two carry passes leave the value below 2^521 with canonical limb
        // widths: after the first, the fold into limb 0 is small; if the
        // second carries out of limb 8, every limb above 0 has wrapped to 0
        // and limb 0 is small, so adding that carry cannot carry again.
        let mut r = self.carry().0;
        for i in 0..8 {
            r[i + 1] += r[i] >> 58;
            r[i] &= M58;
        }
        r[0] += r[8] >> 57;
        r[8] &= M57;
        // The only value in [p, 2^521) is p itself, which is 0.
        let mut diff = 0;
        for i in 0..9 {
            diff |= r[i] ^ P[i];
        }
        let keep = !ct::is_zero_mask(diff);
        for l in r.iter_mut() {
            *l &= keep;
        }
        Fe(r)
    }

    /// All ones if the element is 0 mod p, else 0. Constant time.
    pub fn is_zero_mask(&self) -> u64 {
        let r = self.normalize();
        let mut acc = 0;
        for l in r.0 {
            acc |= l;
        }
        ct::is_zero_mask(acc)
    }

    pub fn is_zero_vartime(&self) -> bool {
        self.normalize().0.iter().all(|&l| l == 0)
    }

    pub fn eq_vartime(&self, b: &Fe) -> bool {
        self.sub(&b.carry()).is_zero_vartime()
    }

    /// Whether the canonical value is odd.
    pub fn is_odd(&self) -> bool {
        self.normalize().0[0] & 1 == 1
    }

    /// `self` if `mask` is 0, `b` if `mask` is all ones.
    #[inline(always)]
    pub fn select(&self, b: &Fe, mask: u64) -> Fe {
        let mut r = [0u64; 9];
        for (i, r) in r.iter_mut().enumerate() {
            *r = self.0[i] ^ ((self.0[i] ^ b.0[i]) & mask);
        }
        Fe(r)
    }

    /// 66 big-endian bytes of the canonical value.
    pub fn to_bytes(self) -> [u8; 66] {
        let l = self.normalize().0;
        let mut w = [0u64; 9];
        for (i, &limb) in l.iter().enumerate() {
            let bit = 58 * i;
            w[bit / 64] |= limb << (bit % 64);
            if bit % 64 > 6 && bit / 64 + 1 < 9 {
                w[bit / 64 + 1] |= limb >> (64 - bit % 64);
            }
        }
        let mut out = [0u8; 66];
        for (i, o) in out.iter_mut().enumerate() {
            let bit = 8 * (65 - i);
            *o = (w[bit / 64] >> (bit % 64)) as u8;
        }
        out
    }

    /// Parses 66 big-endian bytes; `None` unless the value is below p (no
    /// bit at or above 2^521 set, and not p itself).
    pub fn from_bytes(bytes: &[u8; 66]) -> Option<Fe> {
        let mut w = [0u64; 9];
        for (i, &b) in bytes.iter().enumerate() {
            let bit = 8 * (65 - i);
            w[bit / 64] |= (b as u64) << (bit % 64);
        }
        if w[8] >> 9 != 0 {
            return None;
        }
        let mut l = [0u64; 9];
        for (i, l) in l.iter_mut().enumerate() {
            let bit = 58 * i;
            let mut v = w[bit / 64] >> (bit % 64);
            if bit % 64 > 6 && bit / 64 + 1 < 9 {
                v |= w[bit / 64 + 1] << (64 - bit % 64);
            }
            *l = v & if i == 8 { M57 } else { M58 };
        }
        if l == P {
            return None;
        }
        Some(Fe(l))
    }

    /// `r[i] = self^(2^(2^i) − 1)`: x, x^3, x^15, x^255, ..., x^(2^512 − 1).
    fn pow_2k_minus_1(&self) -> [Fe; 10] {
        let mut r = [*self; 10];
        for i in 1..10 {
            let k = 1 << (i - 1);
            r[i] = r[i - 1].sqr_n(k).mul(&r[i - 1]);
        }
        r
    }

    /// `x^(2^519 − 1)`, shared by the inverse and the square root.
    fn pow_2_519_minus_1(&self) -> Fe {
        let mut r = self.pow_2k_minus_1();
        // 519 = 512 + 4 + 2 + 1.
        let mut t = r[9]; // 2^512 − 1
        t = t.sqr_n(4).mul(&r[2]); // 2^516 − 1
        t = t.sqr_n(2).mul(&r[1]); // 2^518 − 1
        t = t.sqr().mul(&r[0]); // 2^519 − 1
        // The powers of a secret (a projective Z) are secret too.
        r.zeroize();
        t
    }

    /// `self^(p − 2)`: the inverse, or 0 for 0. Constant time.
    pub fn invert(&self) -> Fe {
        // p − 2 = 2^521 − 3 = (2^519 − 1)·4 + 1.
        let mut t = self.pow_2_519_minus_1();
        let r = t.sqr_n(2).mul(self);
        t.zeroize();
        r
    }

    /// `self^(2^519)`, a square root when one exists (p ≡ 3 mod 4, so the
    /// root is self^((p + 1)/4) = self^(2^519)).
    pub fn sqrt_candidate(&self) -> Fe {
        self.sqr_n(519)
    }

    /// A square root, or `None` if `self` is not a square. Variable time in
    /// the answer only.
    pub fn sqrt(&self) -> Option<Fe> {
        let y = self.sqrt_candidate();
        if y.sqr().eq_vartime(self) {
            Some(y)
        } else {
            None
        }
    }
}

/// Inverts every element (none may be zero) with one field inversion.
pub fn batch_invert(xs: &mut [Fe]) {
    if xs.is_empty() {
        return;
    }
    let mut acc = Vec::with_capacity(xs.len());
    let mut run = Fe::ONE;
    for x in xs.iter() {
        acc.push(run);
        run = run.mul(x);
    }
    let mut inv = run.invert();
    for i in (0..xs.len()).rev() {
        let xi = xs[i];
        xs[i] = inv.mul(&acc[i]);
        inv = inv.mul(&xi);
    }
}
