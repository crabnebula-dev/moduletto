//! Data Independent Timing (AArch64 `PSTATE.DIT`).
//!
//! Branch-free code is constant-time only if the instructions it runs take
//! the same time for every operand. On AArch64 that is not guaranteed by
//! default: the architecture lists the instructions whose timing becomes
//! data-independent once `PSTATE.DIT` is set (FEAT_DIT, ARMv8.4), and
//! measurements on Apple M5 show the difference. A dependent chain of 64-bit
//! multiplies takes about 25% longer on all-zero operands than on random
//! ones with DIT clear, and the same time for every operand class with DIT
//! set (`examples/ct_dudect.rs`, `hw_mul64_*`). On Apple M3 and later, DIT
//! also disables the data-memory-dependent prefetcher (GoFetch).
//!
//! The ML-KEM entry points in [`crate::kem`], the ML-DSA entry points in
//! [`crate::dsa`] and the SLH-DSA entry points in [`crate::slh`] run under
//! [`with_dit`]. Code that uses the `ct_*`
//! primitives of [`crate::modn_ct`] and [`crate::ntt`] on secrets should
//! wrap the whole computation in [`with_dit`] as well; the per-operation
//! cost of toggling the bit would dwarf the operations.
//!
//! On other architectures [`with_dit`] just calls the closure. x86-64 has no
//! user-settable equivalent (Intel's DOITM is a kernel-controlled MSR).

#[cfg(target_arch = "aarch64")]
mod imp {
    /// Bit 24 of the DIT system register.
    pub const BIT: u64 = 1 << 24;

    // The register is named by its encoding, S3_3_C4_C2_5 (op0 3, op1 3,
    // CRn 4, CRm 2, op2 5), not as `DIT`: assemblers accept the name only
    // when the target CPU declares FEAT_DIT, which Apple's targets do and
    // generic ARMv8 targets such as aarch64-unknown-linux-gnu do not, so the
    // crate did not build there. Whether the instructions may run is decided
    // at run time by `available`.

    /// # Safety
    /// The core must implement FEAT_DIT; otherwise the instruction is undefined.
    #[inline(always)]
    pub unsafe fn read() -> u64 {
        let v: u64;
        core::arch::asm!("mrs {0}, S3_3_C4_C2_5", out(reg) v, options(nomem, nostack, preserves_flags));
        v
    }

    /// # Safety
    /// As for [`read`].
    ///
    /// Not `nomem`: the write is also a compiler memory barrier, so loads and
    /// stores of the protected computation cannot move across it.
    #[inline(always)]
    pub unsafe fn write(v: u64) {
        core::arch::asm!("msr S3_3_C4_C2_5, {0}", in(reg) v, options(nostack, preserves_flags));
    }

    /// Hide `x` from the optimiser at this point in the program: the empty
    /// asm receives its address and may, as far as the compiler knows, read
    /// and rewrite it. A value that passes through here after the DIT write
    /// cannot be computed before it, and one that passes through before the
    /// restoring write must be fully computed by then. Both asm blocks have
    /// side effects, so the compiler keeps them in program order.
    #[inline(always)]
    pub fn opaque<T>(mut x: T) -> T {
        // SAFETY: an empty instruction string; it reads and writes nothing.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                in(reg) core::ptr::addr_of_mut!(x),
                options(nostack, preserves_flags)
            );
        }
        x
    }
}

/// Whether this core implements FEAT_DIT. Detected once and cached. Without
/// `std` there is no safe way to detect it, so this returns `false` and
/// [`with_dit`] runs the closure unchanged; callers who know their core can
/// use [`with_dit_unchecked`].
#[cfg(all(target_arch = "aarch64", feature = "std"))]
pub fn available() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    static CACHE: AtomicU8 = AtomicU8::new(0);
    match CACHE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let ok = std::arch::is_aarch64_feature_detected!("dit");
            CACHE.store(if ok { 1 } else { 2 }, Ordering::Relaxed);
            ok
        }
    }
}

/// Whether this core implements FEAT_DIT (always `false` here: not AArch64,
/// or no `std` to detect it with).
#[cfg(not(all(target_arch = "aarch64", feature = "std")))]
pub fn available() -> bool {
    false
}

/// Run `f` with `PSTATE.DIT` set, restoring the previous state afterwards.
///
/// A plain call to `f` when the core has no FEAT_DIT, when it cannot be
/// detected (no `std`), or off AArch64. If `f` panics the bit stays set,
/// which is harmless.
///
/// The closure, what it captures and its result pass through optimisation
/// barriers on both sides of the interval, so the compiler cannot move `f`'s
/// work before the bit is set or after it is restored. `tests/dit_codegen`
/// checks the emitted code for small pure closures at every optimisation
/// level, on the toolchains CI uses; that is evidence for those builds, not
/// a guarantee for every compiler.
#[inline]
pub fn with_dit<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(all(target_arch = "aarch64", feature = "std"))]
    if available() {
        // SAFETY: FEAT_DIT confirmed by `available`.
        return unsafe { with_dit_unchecked(f) };
    }
    f()
}

/// Run `f` with `PSTATE.DIT` set, without checking for FEAT_DIT.
///
/// # Safety
/// The core must implement FEAT_DIT (every Apple Silicon core does; on other
/// AArch64 cores check ID_AA64PFR0_EL1.DIT or the OS's feature report).
#[cfg(target_arch = "aarch64")]
#[inline]
pub unsafe fn with_dit_unchecked<R>(f: impl FnOnce() -> R) -> R {
    let prev = imp::read();
    imp::write(prev | imp::BIT);
    // The closure (with everything it captures) and its result pass through
    // opaque barriers on both sides of the protected interval. Without them
    // the compiler may compute a pure closure before the first write or after
    // the second, even with both writes in place (the 2026-12-03 external
    // review, finding M01, showed a multiply moved past the restore).
    // tests/dit_codegen checks the emitted code.
    let f = imp::opaque(f);
    let r = imp::opaque(f());
    imp::write(prev);
    r
}

/// Whether `PSTATE.DIT` is currently set. `false` where it cannot be read.
pub fn is_set() -> bool {
    #[cfg(all(target_arch = "aarch64", feature = "std"))]
    if available() {
        // SAFETY: FEAT_DIT confirmed by `available`.
        return unsafe { imp::read() } & imp::BIT != 0;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_previous_state() {
        let before = is_set();
        let inside = with_dit(is_set);
        assert_eq!(is_set(), before);
        if available() {
            assert!(inside, "DIT not set inside with_dit on a core that has it");
        } else {
            assert!(!inside);
        }
    }
}
