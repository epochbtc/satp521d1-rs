//! Masks for constant-time selection. A mask is 0 or all ones.
//!
//! `black_box` hides the mask's origin from the optimiser so that it does not
//! turn a select back into a branch. That is a best effort, not a guarantee:
//! nothing here has been checked with a constant-time verification tool.

use core::hint::black_box;

/// All ones if `x == 0`, else 0.
#[inline(always)]
pub fn is_zero_mask(x: u64) -> u64 {
    let x = black_box(x);
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// All ones if `a == b`, else 0.
#[inline(always)]
pub fn eq_mask(a: u64, b: u64) -> u64 {
    is_zero_mask(a ^ b)
}

/// All ones if `bit` is 1, 0 if it is 0.
#[inline(always)]
pub fn bit_mask(bit: u64) -> u64 {
    black_box(bit & 1).wrapping_neg()
}

/// Bytes of stack that `scrub_stack` overwrites.
const SCRUB_BYTES: usize = 16 * 1024;

/// Overwrites the stack below the caller's frame with zeros.
///
/// Called right after a constant-time routine returns, its frame lands on the
/// memory where that routine's frames (and those of the field arithmetic it
/// called) just were, and clears the copies of secret-dependent values the
/// compiler spilled there. It is a best effort: it cannot reach registers, a
/// frame deeper than `SCRUB_BYTES`, or copies the compiler made in the
/// caller's own frame.
#[inline(never)]
pub fn scrub_stack() {
    let mut buf = [0u64; SCRUB_BYTES / 8];
    zeroize::Zeroize::zeroize(&mut buf);
    black_box(&buf);
}
