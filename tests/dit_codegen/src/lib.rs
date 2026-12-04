//! Small pure closures under `with_dit` and `with_dit_unchecked`. Each probe
//! is `#[no_mangle]` so check.py can find it, and computes something the
//! compiler would happily move: before the fix of the 2026-12-03 external
//! review (finding M01), `probe_mul` came out as enable, restore, multiply.
//!
//! `TARGET` in check.py names the instruction each probe must run inside
//! the interval.

#![allow(clippy::missing_safety_doc)]

use moduletto::{dit, ConstantTimeOps, ModN};

type F = ModN<3329>;

#[no_mangle]
pub fn probe_mul(x: u64, y: u64) -> u64 {
    dit::with_dit(|| x.wrapping_mul(y))
}

#[no_mangle]
pub fn probe_mulhi(x: u64, y: u64) -> u64 {
    dit::with_dit(|| ((x as u128 * y as u128) >> 64) as u64)
}

#[no_mangle]
pub fn probe_div(x: u64, y: u64) -> u64 {
    dit::with_dit(|| x / (y | 1))
}

#[no_mangle]
pub fn probe_ct_mul(a: i64, b: i64) -> i64 {
    dit::with_dit(|| F::ct_new(a).ct_mul(F::ct_new(b)).value())
}

#[no_mangle]
pub fn probe_move_closure(x: u64, y: u64) -> u64 {
    dit::with_dit(move || x.wrapping_mul(y) ^ y)
}

#[no_mangle]
pub fn probe_by_ref(xs: &[u64; 4]) -> u64 {
    dit::with_dit(|| {
        xs[0]
            .wrapping_mul(xs[1])
            .wrapping_mul(xs[2])
            .wrapping_mul(xs[3])
    })
}

#[no_mangle]
pub unsafe fn probe_unchecked_mul(x: u64, y: u64) -> u64 {
    dit::with_dit_unchecked(|| x.wrapping_mul(y))
}

#[no_mangle]
pub unsafe fn probe_unchecked_ct_mul(a: i64, b: i64) -> i64 {
    dit::with_dit_unchecked(|| F::ct_new(a).ct_mul(F::ct_new(b)).value())
}
