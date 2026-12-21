//! Arithmetic modulo the group order n (521 bits).
//!
//! A scalar is nine little-endian 64-bit words holding a value below n. All
//! functions run in time independent of the values, except `half_gcd` and
//! those named `*_vartime`, which only ever see public values.

use super::ct;
use zeroize::Zeroize;

/// The group order n.
pub const N: [u64; 9] = [
    0x91f6e0317d94b809,
    0x70d79cd03d9c1a9d,
    0x5739115a4ccbdaf8,
    0x39745087a83e4763,
    0xfffffffffffffff1,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x00000000000001ff,
];

/// 2^521 − n (260 bits).
const NC: [u64; 5] = [
    0x6e091fce826b47f7,
    0x8f28632fc263e562,
    0xa8c6eea5b3342507,
    0xc68baf7857c1b89c,
    0x000000000000000e,
];

/// The scalar is split at this bit for the G and 2^SPLIT·G tables, and the
/// half-GCD returns values below 2^SPLIT.
pub const SPLIT: usize = 261;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scalar(pub [u64; 9]);

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// `a − b` and the borrow (0 or 1).
#[inline(always)]
fn sub_words(a: &[u64; 9], b: &[u64; 9]) -> ([u64; 9], u64) {
    let mut r = [0u64; 9];
    let mut borrow = 0u64;
    for i in 0..9 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (b1 | b2) as u64;
    }
    (r, borrow)
}

/// Subtracts n once if `a ≥ n` (requires a < 2n).
#[inline(always)]
fn reduce_once(a: &[u64; 9]) -> [u64; 9] {
    let (t, borrow) = sub_words(a, &N);
    let keep_a = ct::bit_mask(borrow);
    let mut r = [0u64; 9];
    for i in 0..9 {
        r[i] = t[i] ^ ((t[i] ^ a[i]) & keep_a);
    }
    r
}

/// `lo + hi·(2^521 − n)` where `v = hi·2^521 + lo`, taking `hilen` words of hi.
fn fold(v: &[u64; 18], hilen: usize) -> [u64; 18] {
    let mut hi = [0u64; 9];
    for (i, h) in hi.iter_mut().enumerate().take(hilen) {
        let mut x = v[8 + i] >> 9;
        if 9 + i < 18 {
            x |= v[9 + i] << 55;
        }
        *h = x;
    }
    let mut r = [0u64; 18];
    r[..9].copy_from_slice(&v[..9]);
    r[8] &= 0x1ff;
    for (i, &h) in hi.iter().enumerate().take(hilen) {
        let mut carry = 0u128;
        for (j, &nc) in NC.iter().enumerate() {
            let t = r[i + j] as u128 + (h as u128) * (nc as u128) + carry;
            r[i + j] = t as u64;
            carry = t >> 64;
        }
        for x in r.iter_mut().skip(i + 5) {
            let t = *x as u128 + carry;
            *x = t as u64;
            carry = t >> 64;
        }
        debug_assert_eq!(carry, 0);
    }
    r
}

/// Reduces a value below 2^1042 modulo n. Three folds by 2^521 ≡ 2^521 − n
/// bring it below 2n (as in libsatp521d1's `scalar_reduce_wide`).
fn reduce_wide(w: &[u64; 18]) -> Scalar {
    let mut v = fold(w, 9);
    v = fold(&v, 6);
    v = fold(&v, 2);
    debug_assert!(v[9..].iter().all(|&x| x == 0));
    let mut lo = [0u64; 9];
    lo.copy_from_slice(&v[..9]);
    let r = reduce_once(&lo);
    v.zeroize();
    lo.zeroize();
    Scalar(r)
}

impl Scalar {
    pub const ZERO: Scalar = Scalar([0; 9]);
    pub const ONE: Scalar = Scalar([1, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// Parses 66 big-endian bytes. Returns the value mod n and a mask that
    /// is all ones if the value was at least n (including any of the seven
    /// spare top bits being set).
    pub fn from_bytes(bytes: &[u8; 66]) -> (Scalar, u64) {
        let mut w = [0u64; 9];
        for (i, &b) in bytes.iter().enumerate() {
            let bit = 8 * (65 - i);
            w[bit / 64] |= (b as u64) << (bit % 64);
        }
        let (_, borrow) = sub_words(&w, &N);
        let overflow = !ct::bit_mask(borrow);
        // w < 2^528: fold the seven bits above 2^521 once, then one
        // conditional subtraction.
        let mut wide = [0u64; 18];
        wide[..9].copy_from_slice(&w);
        let folded = fold(&wide, 1);
        let mut lo = [0u64; 9];
        lo.copy_from_slice(&folded[..9]);
        let r = reduce_once(&lo);
        w.zeroize();
        wide.zeroize();
        lo.zeroize();
        (Scalar(r), overflow)
    }

    /// 66 big-endian bytes.
    pub fn to_bytes(self) -> [u8; 66] {
        let mut out = [0u8; 66];
        for (i, o) in out.iter_mut().enumerate() {
            let bit = 8 * (65 - i);
            *o = (self.0[bit / 64] >> (bit % 64)) as u8;
        }
        out
    }

    pub fn add(&self, b: &Scalar) -> Scalar {
        // Both below n < 2^521, so the sum fits in nine words.
        let mut s = [0u64; 9];
        let mut carry = 0u64;
        for (i, s) in s.iter_mut().enumerate() {
            let (t1, c1) = self.0[i].overflowing_add(b.0[i]);
            let (t2, c2) = t1.overflowing_add(carry);
            *s = t2;
            carry = (c1 | c2) as u64;
        }
        debug_assert_eq!(carry, 0);
        let r = reduce_once(&s);
        s.zeroize();
        Scalar(r)
    }

    pub fn neg(&self) -> Scalar {
        let (mut r, _) = sub_words(&N, &self.0);
        let nonzero = !self.is_zero_mask();
        for x in r.iter_mut() {
            *x &= nonzero;
        }
        Scalar(r)
    }

    pub fn mul(&self, b: &Scalar) -> Scalar {
        let mut w = [0u64; 18];
        for i in 0..9 {
            let mut carry = 0u128;
            for j in 0..9 {
                let t = w[i + j] as u128 + (self.0[i] as u128) * (b.0[j] as u128) + carry;
                w[i + j] = t as u64;
                carry = t >> 64;
            }
            w[i + 9] = carry as u64;
        }
        let r = reduce_wide(&w);
        w.zeroize();
        r
    }

    /// All ones if zero, else 0.
    pub fn is_zero_mask(&self) -> u64 {
        let mut acc = 0;
        for x in self.0 {
            acc |= x;
        }
        ct::is_zero_mask(acc)
    }

    pub fn is_zero_vartime(&self) -> bool {
        self.0.iter().all(|&x| x == 0)
    }

    /// `self` if `mask` is 0, `b` if all ones.
    pub fn select(&self, b: &Scalar, mask: u64) -> Scalar {
        let mut r = [0u64; 9];
        for (i, r) in r.iter_mut().enumerate() {
            *r = self.0[i] ^ ((self.0[i] ^ b.0[i]) & mask);
        }
        Scalar(r)
    }

    /// `count` (at most 32) bits from `offset`; bits at or above 576 read as 0.
    #[inline(always)]
    pub fn bits(&self, offset: usize, count: usize) -> u64 {
        bits_of(&self.0, offset, count)
    }

    /// The low `SPLIT` bits and the rest.
    pub fn split(&self) -> ([u64; 9], [u64; 9]) {
        let mut lo = self.0;
        let w = SPLIT / 64;
        let b = SPLIT % 64;
        for x in lo.iter_mut().skip(w + 1) {
            *x = 0;
        }
        lo[w] &= (1u64 << b) - 1;
        let mut hi = [0u64; 9];
        for (i, h) in hi.iter_mut().enumerate() {
            let k = i + w;
            if k < 9 {
                *h = self.0[k] >> b;
            }
            if b != 0 && k + 1 < 9 {
                *h |= self.0[k + 1] << (64 - b);
            }
        }
        (lo, hi)
    }
}

/// `count` (at most 32) bits of a little-endian word array from `offset`.
#[inline(always)]
pub fn bits_of(w: &[u64; 9], offset: usize, count: usize) -> u64 {
    let i = offset / 64;
    let s = offset % 64;
    let mut v = if i < 9 { w[i] >> s } else { 0 };
    if s != 0 && s + count > 64 && i + 1 < 9 {
        v |= w[i + 1] << (64 - s);
    }
    v & ((1u64 << count) - 1)
}

// Half-GCD for 2D verification (Antipa, Brown, Gallant, Lambert, Struik,
// Vanstone, SAC 2005): given e ≠ 0, find u, v with 0 < v < 2^SPLIT,
// 0 ≤ u < 2^SPLIT and v·e ≡ ±u (mod n). A port of libsatp521d1's
// `secp256k1_scalar_half_gcd` (Lehmer steps on 32-bit words), including its
// final algebraic check: a pair that fails it is never returned, and the
// caller falls back to the full-width verification.

const HW: usize = 17;

fn hg_bitlen(a: &[u32]) -> usize {
    for i in (0..a.len()).rev() {
        if a[i] != 0 {
            return i * 32 + (32 - a[i].leading_zeros() as usize);
        }
    }
    0
}

fn hg_rshift64(a: &[u32], shift: usize) -> u64 {
    let n = a.len();
    let w = shift >> 5;
    let b = shift & 31;
    let lo = if w < n { a[w] as u64 } else { 0 };
    let mid = if w + 1 < n { a[w + 1] as u64 } else { 0 };
    let hi = if w + 2 < n { a[w + 2] as u64 } else { 0 };
    let mut res = (lo >> b) | (mid << (32 - b));
    if b != 0 {
        res |= hi << (64 - b);
    }
    res
}

fn hg_cmp(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

/// Word `i` of `b << s` (truncated to `n` words).
fn hg_shl_word(b: &[u32], i: usize, s: usize) -> u64 {
    let ws = s >> 5;
    let bs = s & 31;
    if i < ws {
        return 0;
    }
    let mut v = (b[i - ws] as u64) << bs;
    if bs != 0 && i > ws {
        v |= (b[i - ws - 1] as u64) >> (32 - bs);
    }
    v & 0xffff_ffff
}

/// `a −= b << s`.
fn hg_sub_shl(a: &mut [u32], b: &[u32], s: usize) {
    let mut borrow = 0u64;
    for (i, a) in a.iter_mut().enumerate().skip(s >> 5) {
        let sub = (*a as u64)
            .wrapping_sub(hg_shl_word(b, i, s))
            .wrapping_sub(borrow);
        *a = sub as u32;
        borrow = (sub >> 63) & 1;
    }
    debug_assert_eq!(borrow, 0);
}

/// `a += b << s`.
fn hg_add_shl(a: &mut [u32], b: &[u32], s: usize) {
    let mut carry = 0u64;
    for (i, a) in a.iter_mut().enumerate().skip(s >> 5) {
        let sum = *a as u64 + hg_shl_word(b, i, s) + carry;
        *a = sum as u32;
        carry = sum >> 32;
    }
    debug_assert_eq!(carry, 0);
}

/// Compares `a` with `b << s`.
fn hg_cmp_shl(a: &[u32], b: &[u32], s: usize) -> core::cmp::Ordering {
    for i in (0..a.len()).rev() {
        let bv = hg_shl_word(b, i, s) as u32;
        if a[i] != bv {
            return a[i].cmp(&bv);
        }
    }
    core::cmp::Ordering::Equal
}

/// `out = u·x − v·y` (non-negative; u, v < 2^30).
fn hg_lincomb_sub(out: &mut [u32], x: &[u32], u: u64, y: &[u32], v: u64) {
    let mut carry = 0i64;
    for i in 0..out.len() {
        let prod = (u * x[i] as u64) as i64 - (v * y[i] as u64) as i64 + carry;
        out[i] = prod as u32;
        carry = (prod - (prod as u32) as i64) >> 32;
    }
    debug_assert_eq!(carry, 0);
}

/// `out = u·x + v·y` (u, v < 2^30).
fn hg_lincomb_add(out: &mut [u32], x: &[u32], u: u64, y: &[u32], v: u64) {
    let mut carry = 0u64;
    for i in 0..out.len() {
        let prod = u * x[i] as u64 + v * y[i] as u64 + carry;
        out[i] = prod as u32;
        carry = prod >> 32;
    }
    debug_assert_eq!(carry, 0);
}

fn hg_to_scalar(a: &[u32]) -> Scalar {
    let mut r = [0u64; 9];
    for (i, &x) in a.iter().enumerate().take(17) {
        r[i >> 1] |= (x as u64) << if i & 1 == 1 { 32 } else { 0 };
    }
    Scalar(r)
}

fn to_u32s(w: &[u64; 9]) -> [u32; HW] {
    let mut a = [0u32; HW];
    for i in 0..8 {
        a[2 * i] = w[i] as u32;
        a[2 * i + 1] = (w[i] >> 32) as u32;
    }
    a[16] = w[8] as u32;
    a
}

/// Returns `(u, u_neg, v)` with `v·e ≡ (−1)^u_neg · u (mod n)`, `0 < v <
/// 2^SPLIT`, `u < 2^SPLIT`; `None` when e is zero or the search fails.
/// Variable time: e is public.
pub fn half_gcd(e: &Scalar) -> Option<(Scalar, bool, Scalar)> {
    if e.is_zero_vartime() {
        return None;
    }
    let mut a = to_u32s(&N);
    let mut b = to_u32s(&e.0);
    let mut na = [0u32; HW];
    let mut nb = [0u32; HW];
    let mut ta = [0u32; 9];
    let mut tb = [0u32; 9];
    let mut nta = [0u32; 9];
    let mut ntb = [0u32; 9];
    tb[0] = 1;
    // Invariant: b ≡ (−1)^sign_b · tb · e (mod n).
    let mut sign_b = false;

    for _ in 0..600 {
        let bb = hg_bitlen(&b);
        if bb <= SPLIT {
            break;
        }
        let ba = hg_bitlen(&a);
        debug_assert!(ba >= bb);
        // shift ≥ SPLIT keeps the leading words below 2^61 and every committed
        // Lehmer step on numbers of at least 2^SPLIT.
        let shift = if ba > SPLIT + 61 { ba - 61 } else { SPLIT };
        let mut x = hg_rshift64(&a, shift);
        let mut y = hg_rshift64(&b, shift);
        let (mut u00, mut u01, mut u10, mut u11) = (1u64, 0u64, 0u64, 1u64);
        let mut steps = 0;
        let mut even = false;
        loop {
            let (q_lo, q_hi);
            if !even {
                if y <= u10 || x < u01 {
                    break;
                }
                q_lo = (x - u01) / (y + u11);
                q_hi = (x + u00) / (y - u10);
            } else {
                if y <= u11 || x < u00 {
                    break;
                }
                q_lo = (x - u00) / (y + u10);
                q_hi = (x + u01) / (y - u11);
            }
            if q_lo == 0 || q_lo != q_hi || q_lo >= 1 << 30 {
                break;
            }
            let nu00 = u00 + q_lo * u10;
            let nu01 = u01 + q_lo * u11;
            if nu00 >= 1 << 30 || nu01 >= 1 << 30 {
                break;
            }
            let nx = x - q_lo * y;
            if !even && nx < nu01 {
                break;
            }
            if even && nx < nu00 {
                break;
            }
            u00 = u10;
            u01 = u11;
            u10 = nu00;
            u11 = nu01;
            x = y;
            y = nx;
            even = !even;
            steps += 1;
            // Stop as soon as the new y could be below 2^SPLIT.
            if !even && y <= u10 {
                break;
            }
            if even && y <= u11 {
                break;
            }
        }

        if steps > 0 {
            if !even {
                hg_lincomb_sub(&mut na, &a, u00, &b, u01);
                hg_lincomb_sub(&mut nb, &b, u11, &a, u10);
            } else {
                hg_lincomb_sub(&mut na, &b, u01, &a, u00);
                hg_lincomb_sub(&mut nb, &a, u10, &b, u11);
            }
            hg_lincomb_add(&mut nta, &ta, u00, &tb, u01);
            hg_lincomb_add(&mut ntb, &ta, u10, &tb, u11);
            a = na;
            b = nb;
            ta = nta;
            tb = ntb;
            sign_b ^= even;
        } else {
            // One exact Euclid step by binary shift-and-subtract.
            while hg_cmp(&a, &b).is_ge() {
                let mut s = hg_bitlen(&a) - bb;
                if s > 0 && hg_cmp_shl(&a, &b, s).is_lt() {
                    s -= 1;
                }
                hg_sub_shl(&mut a, &b, s);
                hg_add_shl(&mut ta, &tb, s);
            }
            core::mem::swap(&mut a, &mut b);
            core::mem::swap(&mut ta, &mut tb);
            sign_b = !sign_b;
        }
    }

    if hg_bitlen(&b) > SPLIT || hg_bitlen(&tb) > SPLIT {
        return None;
    }
    let u = hg_to_scalar(&b[..9]);
    let v = hg_to_scalar(&tb);
    if v.is_zero_vartime() {
        return None;
    }
    // The algebraic check: v·e ≡ ±u.
    let lhs = v.mul(e);
    let rhs = if sign_b { u.neg() } else { u };
    if lhs != rhs {
        return None;
    }
    Some((u, sign_b, v))
}
