//! Fuzz target: SLH-DSA signature and public key decoding (FIPS 205
//! Algorithm 20), for SLH-DSA-SHAKE-256f and SLH-DSA-SHAKE-256s
//!
//! Feeds arbitrary bytes to verification over a fixed key and message, in
//! three ways: the whole input as the signature, the input spliced into a
//! valid signature at an offset it chooses, and the input spliced into the
//! valid public key. Every byte of a signature (R, the FORS secret values
//! and authentication paths, the WOTS+ chains and the XMSS authentication
//! paths) and of the public key enters a hash whose output is compared with
//! PK.root, so verification must accept exactly the original and nothing
//! else. It must never panic.
//!
//! The fixtures are signed once at start-up: about 50 ms for the "f" set and
//! under a second for the "s" set.

#![no_main]

use libfuzzer_sys::fuzz_target;
use moduletto::slh::{slh_dsa_shake_256f, slh_dsa_shake_256s};
use std::sync::OnceLock;

const MSG: &[u8] = b"moduletto fuzz message";
const CTX: &[u8] = b"fuzz";

/// `base` with the input after its first three bytes written at the offset
/// those three bytes name (a signature is longer than 2^16 bytes can index
/// evenly).
fn splice(base: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if data.len() >= 3 {
        let at =
            (data[0] as usize | (data[1] as usize) << 8 | (data[2] as usize) << 16) % base.len();
        let patch = &data[3..data.len().min(3 + base.len() - at)];
        out[at..at + patch.len()].copy_from_slice(patch);
    }
    out
}

macro_rules! target {
    ($set:ident, $data:expr) => {{
        static F: OnceLock<([u8; $set::PK_BYTES], Vec<u8>)> = OnceLock::new();
        let (pk, sig) = F.get_or_init(|| {
            let (pk, sk) = $set::keygen_internal(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
            let sig = $set::sign(&sk, MSG, CTX, None).unwrap();
            (pk, sig)
        });
        let data: &[u8] = $data;

        // The whole input as a signature, of any length.
        let ok = $set::verify(pk, MSG, CTX, data);
        assert_eq!(ok, data == sig.as_slice(), "a different signature verified");

        // The input spliced into the valid signature.
        let spliced = splice(sig, data);
        let ok = $set::verify(pk, MSG, CTX, &spliced);
        assert_eq!(ok, spliced == *sig, "a spliced signature verified");

        // The whole input, and the input spliced into the valid key, as a
        // public key.
        let ok = $set::verify(data, MSG, CTX, sig);
        assert_eq!(ok, data == pk.as_slice(), "a different public key verified");
        let key = splice(pk, data);
        let ok = $set::verify(&key, MSG, CTX, sig);
        assert_eq!(ok, key == pk.as_slice(), "a spliced public key verified");

        // The whole input as a private key: refused unless 128 bytes long.
        if data.len() != $set::SK_BYTES {
            assert!($set::sign(data, MSG, CTX, None).is_err());
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    target!(slh_dsa_shake_256f, data);
    target!(slh_dsa_shake_256s, data);
});
