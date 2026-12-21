//! Points on y² = x³ − 3x + b over GF(2^521 − 1).
//!
//! * `Affine`: a finite point with canonical coordinates.
//! * `Jac`: Jacobian coordinates (x = X/Z², y = Y/Z³) with an infinity flag,
//!   for verification. Its formulas branch on their inputs (variable time)
//!   and handle every exceptional case exactly.
//! * `Proj`: projective coordinates (x = X/Z, y = Y/Z) for the constant-time
//!   multiplications (fixed base G, and a variable base for ECDH), with the
//!   complete mixed addition and doubling of Renes, Costello and Batina
//!   (Eurocrypt 2016, algorithms 5 and 6, a = −3), which have no exceptional
//!   cases and so no branches.

use super::ct;
use super::field::{Fe, batch_invert};
use super::scalar::{SPLIT, Scalar, bits_of};
use std::sync::OnceLock;
use zeroize::Zeroize;

/// The curve constant b.
pub const B: u32 = 167884;

/// The generator: x = 4, even y.
pub const G: Affine = Affine {
    x: Fe::from_u64(4),
    y: Fe([
        0x0054dcf41e25bb58,
        0x03e4040764d5e1ee,
        0x02d6c7ac51f3c6d6,
        0x029d70d2531517ac,
        0x00632852a186df1d,
        0x0286a1dec7e35280,
        0x03b3841bcf8bbb6f,
        0x005926b369f959a6,
        0x01e214fa6332bee9,
    ]),
};

/// x³ − 3x + b.
pub fn curve_rhs(x: &Fe) -> Fe {
    x.sqr()
        .mul(x)
        .sub(&x.mul_small(3))
        .add(&Fe::from_u64(B as u64))
}

#[derive(Clone, Copy, Debug)]
pub struct Affine {
    pub x: Fe,
    pub y: Fe,
}

impl Zeroize for Affine {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

impl Affine {
    /// The point with this x and y parity, if x is on the curve.
    pub fn decompress(x: &Fe, odd: bool) -> Option<Affine> {
        let y = curve_rhs(x).sqrt()?.normalize();
        let y = if y.is_odd() != odd {
            y.neg().normalize()
        } else {
            y
        };
        Some(Affine {
            x: x.normalize(),
            y,
        })
    }

    /// Parses the 66-byte encoding: parity of y in bit 7 of byte 0, x (below
    /// p) in the rest.
    pub fn decode(bytes: &[u8; 66]) -> Option<Affine> {
        let odd = bytes[0] >> 7 == 1;
        let mut xb = *bytes;
        xb[0] &= 0x7f;
        let x = Fe::from_bytes(&xb)?;
        Affine::decompress(&x, odd)
    }

    pub fn encode(&self) -> [u8; 66] {
        let mut out = self.x.to_bytes();
        out[0] |= (self.y.is_odd() as u8) << 7;
        out
    }

    pub fn neg(&self) -> Affine {
        Affine {
            x: self.x,
            y: self.y.neg().normalize(),
        }
    }

    pub fn is_on_curve_vartime(&self) -> bool {
        self.y.sqr().eq_vartime(&curve_rhs(&self.x))
    }
}

/// Jacobian coordinates, variable time.
#[derive(Clone, Copy, Debug)]
pub struct Jac {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub inf: bool,
}

impl Jac {
    pub const INF: Jac = Jac {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
        inf: true,
    };

    pub fn from_affine(a: &Affine) -> Jac {
        Jac {
            x: a.x,
            y: a.y,
            z: Fe::ONE,
            inf: false,
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.inf || self.z.is_zero_vartime()
    }

    pub fn neg(&self) -> Jac {
        Jac {
            y: self.y.neg().carry(),
            ..*self
        }
    }

    /// 2·self, with a = −3 (3M + 5S; dbl-2001-b).
    pub fn double(&self) -> Jac {
        if self.inf {
            return *self;
        }
        let delta = self.z.sqr();
        let gamma = self.y.sqr();
        let beta = self.x.mul(&gamma);
        // alpha = 3·(X − δ)·(X + δ): three tight values.
        let t = self.x.sub(&delta).mul(&self.x.add(&delta));
        let alpha = t.dbl().add(&t);
        let beta4 = beta.dbl().dbl();
        let x3 = alpha.sqr().sub_wide(&beta4.dbl()).carry();
        let z3 = self.y.add(&self.z).sqr().sub(&gamma.add(&delta)).carry();
        let gamma2 = gamma.sqr();
        let y3 = alpha
            .mul(&beta4.sub(&x3))
            .sub_wide(&gamma2.dbl().dbl().dbl())
            .carry();
        Jac {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    /// self + b, exactly, for any inputs (12M + 4S).
    pub fn add(&self, b: &Jac) -> Jac {
        if self.inf {
            return *b;
        }
        if b.inf {
            return *self;
        }
        let z1z1 = self.z.sqr();
        let z2z2 = b.z.sqr();
        let u1 = self.x.mul(&z2z2);
        let u2 = b.x.mul(&z1z1);
        let s1 = self.y.mul(&b.z).mul(&z2z2);
        let s2 = b.y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1);
        if h.is_zero_vartime() {
            return if r.is_zero_vartime() {
                self.double()
            } else {
                Jac::INF
            };
        }
        let z3 = self.z.mul(&b.z).mul(&h);
        finish_add(&h, &r, &u1, &s1, z3)
    }

    /// self + b for an affine b, exactly (8M + 3S).
    pub fn add_affine(&self, b: &Affine) -> Jac {
        if self.inf {
            return Jac::from_affine(b);
        }
        let z1z1 = self.z.sqr();
        let u2 = b.x.mul(&z1z1);
        let s2 = b.y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let r = s2.sub(&self.y);
        if h.is_zero_vartime() {
            return if r.is_zero_vartime() {
                self.double()
            } else {
                Jac::INF
            };
        }
        let z3 = self.z.mul(&h);
        finish_add(&h, &r, &self.x, &self.y, z3)
    }

    /// The affine point, or `None` for infinity. Variable time.
    pub fn to_affine(self) -> Option<Affine> {
        if self.is_infinity() {
            return None;
        }
        let zi = self.z.invert();
        let zi2 = zi.sqr();
        Some(Affine {
            x: self.x.mul(&zi2).normalize(),
            y: self.y.mul(&zi2.mul(&zi)).normalize(),
        })
    }
}

/// The common tail of Jacobian addition: X3 = R² − H³ − 2·U1·H²,
/// Y3 = R·(U1·H² − X3) − S1·H³.
#[inline(always)]
fn finish_add(h: &Fe, r: &Fe, u1: &Fe, s1: &Fe, z3: Fe) -> Jac {
    let hh = h.sqr();
    let hhh = h.mul(&hh);
    let v = u1.mul(&hh);
    let x3 = r.sqr().sub(&hhh).sub(&v.dbl()).carry();
    let y3 = r.mul(&v.sub(&x3)).sub(&s1.mul(&hhh)).carry();
    Jac {
        x: x3,
        y: y3,
        z: z3,
        inf: false,
    }
}

/// Converts Jacobian points (none at infinity) to affine with one inversion.
pub fn batch_to_affine(points: &[Jac]) -> Vec<Affine> {
    let mut zs: Vec<Fe> = points.iter().map(|p| p.z).collect();
    batch_invert(&mut zs);
    points
        .iter()
        .zip(zs)
        .map(|(p, zi)| {
            let zi2 = zi.sqr();
            Affine {
                x: p.x.mul(&zi2).normalize(),
                y: p.y.mul(&zi2.mul(&zi)).normalize(),
            }
        })
        .collect()
}

/// Projective coordinates for the constant-time path.
#[derive(Clone, Copy, Debug)]
pub struct Proj {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
}

impl Zeroize for Proj {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl Proj {
    pub const INF: Proj = Proj {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    /// self + q, complete: correct for every self (infinity included) and
    /// every affine q. Renes–Costello–Batina algorithm 5 (11M + 2 mul by b),
    /// with carries placed to keep limbs inside the field's bounds.
    #[inline]
    pub fn add_affine(&self, q: &Affine) -> Proj {
        let (x1, y1, z1) = (&self.x, &self.y, &self.z);
        let (x2, y2) = (&q.x, &q.y);
        let t0 = x1.mul(x2);
        let t1 = y1.mul(y2);
        let t3 = x2.add(y2);
        let t4 = x1.add(y1);
        let t3 = t3.mul(&t4);
        let t4 = t0.add(&t1);
        let t3 = t3.sub(&t4);
        let t4 = y2.mul(z1).add(y1);
        let y3 = x2.mul(z1).add(x1);
        let z3 = z1.mul_small(B);
        let x3 = y3.sub(&z3).carry();
        let z3 = x3.dbl();
        let x3 = x3.add(&z3);
        let z3 = t1.sub(&x3);
        let x3 = t1.add(&x3);
        let y3 = y3.mul_small(B);
        let t2 = z1.dbl().add(z1);
        let y3 = y3.sub(&t2).sub(&t0).carry();
        let y3 = y3.dbl().add(&y3);
        let t0 = t0.dbl().add(&t0);
        let t0 = t0.sub(&t2);
        let t1 = t4.mul(&y3);
        let t2 = t0.mul(&y3);
        let y3 = x3.mul(&z3).add(&t2);
        let x3 = t3.mul(&x3).sub(&t1);
        let z3 = t4.mul(&z3).add(&t3.mul(&t0));
        Proj {
            x: x3.carry(),
            y: y3.carry(),
            z: z3.carry(),
        }
    }

    /// 2·self, complete: correct for every input, infinity included.
    /// Renes–Costello–Batina algorithm 6 (8M + 3S + 2 mul by b). The comments
    /// give limb bounds in tight values (see field.rs); a carry goes wherever
    /// a sum would pass the bounds of `sub` or `mul`.
    #[inline]
    pub fn double(&self) -> Proj {
        let (x, y, z) = (&self.x, &self.y, &self.z);
        let t0 = x.sqr();
        let t1 = y.sqr();
        let t2 = z.sqr();
        let t3 = x.mul(y).dbl(); // 2
        let z3 = x.mul(z).dbl(); // 2
        let y3 = t2.mul_small(B).sub(&z3).carry(); // 1
        let x3 = y3.dbl(); // 2
        let y3 = x3.add(&y3); // 3
        let x3 = t1.sub(&y3); // 5
        let y3 = t1.add(&y3); // 4
        let y3 = x3.mul(&y3);
        let x3 = x3.mul(&t3);
        let t3 = t2.dbl(); // 2
        let t2 = t2.add(&t3); // 3
        let z3 = z3.mul_small(B).sub(&t2).sub(&t0).carry(); // 1
        let t3 = z3.dbl();
        let z3 = z3.add(&t3); // 3
        let t3 = t0.dbl();
        let t0 = t3.add(&t0); // 3
        let t0 = t0.sub(&t2); // 7
        let t0 = t0.mul(&z3);
        let y3 = y3.add(&t0); // 2
        let t0 = y.mul(z).dbl(); // 2
        let z3 = t0.mul(&z3);
        let x3 = x3.sub(&z3);
        let z3 = t0.mul(&t1).dbl().dbl(); // 4
        Proj {
            x: x3.carry(),
            y: y3.carry(),
            z: z3.carry(),
        }
    }

    pub fn select(&self, b: &Proj, mask: u64) -> Proj {
        Proj {
            x: self.x.select(&b.x, mask),
            y: self.y.select(&b.y, mask),
            z: self.z.select(&b.z, mask),
        }
    }

    /// The affine point (constant time). The point must not be infinity.
    pub fn to_affine(self) -> Affine {
        let mut zi = self.z.invert();
        let a = Affine {
            x: self.x.mul(&zi).normalize(),
            y: self.y.mul(&zi).normalize(),
        };
        zi.zeroize();
        a
    }
}

// Constant-time fixed-base multiplication: signed base-2^6 digits, one table
// of 32 affine multiples d·64^i·G (d = 1..32) per digit (87 tables, about
// 400 KB, built on first use), no doublings.

const CT_W: usize = 6;
const CT_ENTRIES: usize = 1 << (CT_W - 1);
const CT_WINDOWS: usize = 521usize.div_ceil(CT_W);
// The top window holds fewer than CT_W bits of the scalar, so with the carry
// from below its digit is at most 2^(W−1) and nothing carries out of it.
const _: () = assert!(521 % CT_W != 0);

type CtTable = Vec<[Affine; CT_ENTRIES]>;

fn ct_table() -> &'static CtTable {
    static T: OnceLock<CtTable> = OnceLock::new();
    T.get_or_init(|| {
        let mut jac = Vec::with_capacity(CT_WINDOWS * CT_ENTRIES);
        let mut base = Jac::from_affine(&G);
        for _ in 0..CT_WINDOWS {
            let mut p = base;
            for _ in 0..CT_ENTRIES {
                jac.push(p);
                p = p.add(&base);
            }
            // 2^W·base = 2·(2^(W−1)·base).
            base = jac[jac.len() - 1].double();
        }
        let aff = batch_to_affine(&jac);
        aff.as_chunks::<CT_ENTRIES>().0.to_vec()
    })
}

/// k·G in constant time as an affine point. The projective result and the
/// temporaries of its inversion (functions of the secret) are produced inside
/// one non-inlined call and scrubbed with it. k must not be zero.
pub fn mul_gen_ct_affine(k: &Scalar) -> Affine {
    let a = mul_gen_ct_affine_inner(k);
    ct::scrub_stack();
    a
}

#[inline(never)]
fn mul_gen_ct_affine_inner(k: &Scalar) -> Affine {
    let mut p = mul_gen_ct_inner(k);
    let a = p.to_affine();
    p.zeroize();
    a
}

/// k·P in constant time as an affine point, scrubbed as
/// [`mul_gen_ct_affine`] is. k·P must not be infinity.
pub fn mul_ct_affine(point: &Affine, k: &Scalar) -> Affine {
    let a = mul_ct_affine_inner(point, k);
    ct::scrub_stack();
    a
}

#[inline(never)]
fn mul_ct_affine_inner(point: &Affine, k: &Scalar) -> Affine {
    let mut p = mul_ct_inner(point, k);
    let a = p.to_affine();
    p.zeroize();
    a
}

/// k·G in constant time: the table index, the sign and whether a digit is
/// zero are all handled with masks; every table entry is read for every
/// digit. The caller should wipe the result once it has its affine form
/// (its Z depends on k).
pub fn mul_gen_ct(k: &Scalar) -> Proj {
    let r = mul_gen_ct_inner(k);
    ct::scrub_stack();
    r
}

#[inline(never)]
fn mul_gen_ct_inner(k: &Scalar) -> Proj {
    let table = ct_table();
    let mut acc = Proj::INF;
    let mut carry = 0u64;
    let mut p = table[0][0];
    let mut sum = Proj::INF;
    for (i, row) in table.iter().enumerate() {
        // bits ∈ [0, 2^W]; digit = bits − 2^W·carry ∈ [1 − 2^(W−1), 2^(W−1)].
        let bits = k.bits(CT_W * i, CT_W) + carry;
        carry = (bits + CT_ENTRIES as u64 - 1) >> CT_W;
        let digit = bits.wrapping_sub(carry << CT_W);
        let abs = select_entry(row, digit, &mut p);
        sum = acc.add_affine(&p);
        acc = sum.select(&acc, ct::is_zero_mask(abs));
    }
    debug_assert_eq!(carry, 0);
    p.zeroize();
    sum.zeroize();
    acc
}

/// Sets `out` to sign(digit)·row[|digit| − 1] (row[0] if the digit is 0)
/// with masks only, reading every entry, and returns |digit|. `digit` is a
/// two's-complement value in [−len, len].
#[inline(always)]
fn select_entry(row: &[Affine], digit: u64, out: &mut Affine) -> u64 {
    let neg = ct::bit_mask(digit >> 63);
    let abs = (digit ^ neg).wrapping_sub(neg);
    *out = row[0];
    for (j, e) in row.iter().enumerate().skip(1) {
        let m = ct::eq_mask(abs, j as u64 + 1);
        out.x = out.x.select(&e.x, m);
        out.y = out.y.select(&e.y, m);
    }
    out.y = out.y.select(&out.y.neg().carry(), neg);
    abs
}

// Constant-time variable-base multiplication (ECDH): signed base-2^5 digits,
// a per-call table of P, 2P, ..., 16P, five complete doublings and one
// complete addition per digit, from the top digit down.

const VB_W: usize = 5;
const VB_ENTRIES: usize = 1 << (VB_W - 1);
const VB_WINDOWS: usize = 521usize.div_ceil(VB_W);
// As for CT_W: the top window holds fewer than VB_W bits, so nothing carries
// out of it.
const _: () = assert!(521 % VB_W != 0);

/// k·P in constant time in k. P is public, so its table is built in variable
/// time; every later step (digit recoding, masked reads of the whole table,
/// complete doubling and addition, the masked skip of a zero digit) runs the
/// same instructions whatever k is. Intermediate sums may be infinity (as
/// when a partial sum equals minus the entry added to it); the complete
/// formulas give the right answer there without a branch. The caller should
/// wipe the result once it has its affine form.
pub fn mul_ct(point: &Affine, k: &Scalar) -> Proj {
    let r = mul_ct_inner(point, k);
    ct::scrub_stack();
    r
}

#[inline(never)]
fn mul_ct_inner(point: &Affine, k: &Scalar) -> Proj {
    let base = Jac::from_affine(point);
    let mut jac = [base; VB_ENTRIES];
    for i in 1..VB_ENTRIES {
        jac[i] = jac[i - 1].add(&base);
    }
    // d·P for d ≤ 16 < n is never infinity.
    let table = batch_to_affine(&jac);

    // Digits from the bottom up, as in `mul_gen_ct`; they are secret.
    let mut digits = [0u64; VB_WINDOWS];
    let mut carry = 0u64;
    for (i, d) in digits.iter_mut().enumerate() {
        let bits = k.bits(VB_W * i, VB_W) + carry;
        carry = (bits + VB_ENTRIES as u64 - 1) >> VB_W;
        *d = bits.wrapping_sub(carry << VB_W);
    }
    debug_assert_eq!(carry, 0);

    let mut acc = Proj::INF;
    let mut p = table[0];
    let mut sum = Proj::INF;
    for &digit in digits.iter().rev() {
        for _ in 0..VB_W {
            acc = acc.double();
        }
        let abs = select_entry(&table, digit, &mut p);
        sum = acc.add_affine(&p);
        acc = sum.select(&acc, ct::is_zero_mask(abs));
    }
    digits.zeroize();
    p.zeroize();
    sum.zeroize();
    acc
}

// Variable-time multi-scalar multiplication (Strauss with wNAF digits) for
// verification. G uses precomputed odd multiples of G and of 2^SPLIT·G, so a
// full-width G scalar costs only SPLIT doublings.

const WA: usize = 5;
const WA_ENTRIES: usize = 1 << (WA - 2);
const WG: usize = 12;
const WG_ENTRIES: usize = 1 << (WG - 2);
const WNAF_MAX: usize = 522;

struct GenTables {
    lo: Vec<Affine>,
    hi: Vec<Affine>,
}

fn odd_multiples(p: &Jac, count: usize) -> Vec<Jac> {
    let d = p.double();
    let mut out = Vec::with_capacity(count);
    let mut cur = *p;
    for _ in 0..count {
        out.push(cur);
        cur = cur.add(&d);
    }
    out
}

fn gen_tables() -> &'static GenTables {
    static T: OnceLock<GenTables> = OnceLock::new();
    T.get_or_init(|| {
        let g = Jac::from_affine(&G);
        let mut g_hi = g;
        for _ in 0..SPLIT {
            g_hi = g_hi.double();
        }
        let mut all = odd_multiples(&g, WG_ENTRIES);
        all.extend(odd_multiples(&g_hi, WG_ENTRIES));
        let aff = batch_to_affine(&all);
        GenTables {
            lo: aff[..WG_ENTRIES].to_vec(),
            hi: aff[WG_ENTRIES..].to_vec(),
        }
    })
}

/// Width-`w` NAF digits of `s` (below 2^(len − 1)); returns the number of
/// digits up to and including the last non-zero one.
fn wnaf(s: &[u64; 9], len: usize, w: usize, out: &mut [i32; WNAF_MAX]) -> usize {
    let mut carry = 0u64;
    let mut bit = 0;
    let mut used = 0;
    while bit < len {
        if bits_of(s, bit, 1) == carry {
            bit += 1;
            continue;
        }
        let now = w.min(len - bit);
        let mut word = (bits_of(s, bit, now) + carry) as i32;
        carry = ((word >> (w - 1)) & 1) as u64;
        word -= (carry as i32) << w;
        out[bit] = word;
        used = bit + 1;
        bit += now;
    }
    debug_assert_eq!(carry, 0);
    used
}

/// Σ kᵢ·Pᵢ + g·G, variable time. The scalars `ks` may be full width.
pub fn ecmult_vartime(points: &[(Affine, Scalar)], g: &Scalar) -> Jac {
    let gt = gen_tables();
    let mut tables = Vec::with_capacity(points.len());
    let mut digits = Vec::with_capacity(points.len());
    let mut top = 0;
    for (p, k) in points {
        let mut d = [0i32; WNAF_MAX];
        let used = wnaf(&k.0, WNAF_MAX, WA, &mut d);
        top = top.max(used);
        digits.push(d);
        tables.push(odd_multiples(&Jac::from_affine(p), WA_ENTRIES));
    }
    let (lo, hi) = g.split();
    let mut dlo = [0i32; WNAF_MAX];
    let mut dhi = [0i32; WNAF_MAX];
    top = top.max(wnaf(&lo, SPLIT + 1, WG, &mut dlo));
    top = top.max(wnaf(&hi, SPLIT + 1, WG, &mut dhi));

    let mut acc = Jac::INF;
    for i in (0..top).rev() {
        acc = acc.double();
        for (t, d) in tables.iter().zip(&digits) {
            let n = d[i];
            if n > 0 {
                acc = acc.add(&t[(n as usize - 1) / 2]);
            } else if n < 0 {
                acc = acc.add(&t[((-n) as usize - 1) / 2].neg());
            }
        }
        for (t, d) in [(&gt.lo, &dlo), (&gt.hi, &dhi)] {
            let n = d[i];
            if n > 0 {
                acc = acc.add_affine(&t[(n as usize - 1) / 2]);
            } else if n < 0 {
                acc = acc.add_affine(&t[((-n) as usize - 1) / 2].neg());
            }
        }
    }
    acc
}
