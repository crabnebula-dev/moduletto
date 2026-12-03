//! Node.js native addon for the TypeScript package (`bindings/typescript`).
//!
//! The same functions, names and conventions as the WebAssembly build
//! (the `wasm` feature, `src/wasm/pq.rs`): numeric parameter-set ids, concatenated results, and
//! errors thrown as `Error("moduletto error <code>: <message>")`. On
//! AArch64 the native build keeps the core library's DIT protection, which
//! WebAssembly cannot have.
//!
//! Secrets are produced in a zeroized buffer, copied into a fresh
//! `Uint8Array` that the caller owns, and wiped.

#![deny(unsafe_code)] // `#[napi]` expands to code that allows it locally

use moduletto::bindings as b;
use moduletto::bindings::{Error, Set};
use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use zeroize::Zeroizing;

fn js_error(e: Error) -> napi::Error {
    napi::Error::from_reason(format!("moduletto error {}: {}", e.code(), e.message()))
}

fn set(id: u32) -> napi::Result<Set> {
    Set::from_id(id).ok_or_else(|| js_error(Error::UnknownSet))
}

fn out(v: &[u8]) -> Uint8Array {
    Uint8Array::new(v.to_vec())
}

/// The sizes of a set: [public key, secret key, ciphertext or signature,
/// shared secret, seed].
#[napi]
pub fn sizes(id: u32) -> napi::Result<Vec<u32>> {
    let z = set(id)?.sizes();
    Ok([
        z.public_key,
        z.secret_key,
        z.ciphertext_or_signature,
        z.shared_secret,
        z.seed,
    ]
    .iter()
    .map(|&n| n as u32)
    .collect())
}

#[napi]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// The name of the backend, for diagnostics.
#[napi]
pub fn backend() -> String {
    "native".into()
}

#[napi]
pub fn kem_keygen(id: u32) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (ek, dk) = buf.split_at_mut(z.public_key);
    b::kem_keygen(s, ek, dk).map_err(js_error)?;
    Ok(out(&buf))
}

#[napi]
pub fn kem_keygen_from_seed(id: u32, seed: Uint8Array) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (ek, dk) = buf.split_at_mut(z.public_key);
    b::kem_keygen_from_seed(s, &seed, ek, dk).map_err(js_error)?;
    Ok(out(&buf))
}

#[napi]
pub fn kem_encaps(id: u32, ek: Uint8Array) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.ciphertext_or_signature + z.shared_secret]);
    let (ct, ss) = buf.split_at_mut(z.ciphertext_or_signature);
    b::kem_encaps(s, &ek, ct, ss).map_err(js_error)?;
    Ok(out(&buf))
}

#[napi]
pub fn kem_decaps(id: u32, dk: Uint8Array, ct: Uint8Array) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let mut ss = Zeroizing::new(vec![0u8; s.sizes().shared_secret]);
    b::kem_decaps(s, &dk, &ct, &mut ss).map_err(js_error)?;
    Ok(out(&ss))
}

#[napi]
pub fn kem_check_encapsulation_key(id: u32, ek: Uint8Array) -> napi::Result<()> {
    b::kem_check_encapsulation_key(set(id)?, &ek).map_err(js_error)
}

#[napi]
pub fn kem_check_decapsulation_key(id: u32, dk: Uint8Array) -> napi::Result<()> {
    b::kem_check_decapsulation_key(set(id)?, &dk).map_err(js_error)
}

#[napi]
pub fn sig_keygen(id: u32) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (pk, sk) = buf.split_at_mut(z.public_key);
    b::sig_keygen(s, pk, sk).map_err(js_error)?;
    Ok(out(&buf))
}

#[napi]
pub fn sig_keygen_from_seed(id: u32, seed: Uint8Array) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (pk, sk) = buf.split_at_mut(z.public_key);
    b::sig_keygen_from_seed(s, &seed, pk, sk).map_err(js_error)?;
    Ok(out(&buf))
}

#[napi]
pub fn sig_sign(
    id: u32,
    sk: Uint8Array,
    msg: Uint8Array,
    ctx: Uint8Array,
    deterministic: bool,
) -> napi::Result<Uint8Array> {
    let s = set(id)?;
    let mut sig = vec![0u8; s.sizes().ciphertext_or_signature];
    b::sig_sign(s, &sk, &msg, &ctx, deterministic, &mut sig).map_err(js_error)?;
    Ok(Uint8Array::new(sig))
}

/// `true` if the signature verifies, `false` if it does not; throws for an
/// unknown set, a key or signature of the wrong size, or a context string
/// over 255 bytes.
#[napi]
pub fn sig_verify(
    id: u32,
    pk: Uint8Array,
    msg: Uint8Array,
    ctx: Uint8Array,
    sig: Uint8Array,
) -> napi::Result<bool> {
    match b::sig_verify(set(id)?, &pk, &msg, &ctx, &sig) {
        Ok(()) => Ok(true),
        Err(Error::Verify) => Ok(false),
        Err(e) => Err(js_error(e)),
    }
}
