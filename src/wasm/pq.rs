//! KEM and signature exports for WebAssembly, used by the TypeScript
//! package (`bindings/typescript`) and by any JavaScript that loads this
//! crate's `wasm` build.
//!
//! Every function takes the numeric parameter-set id of
//! `crate::bindings::Set`. Results that are several values come back
//! concatenated in one `Uint8Array` (ek ‖ dk, ct ‖ ss, pk ‖ sk); the
//! TypeScript wrapper splits them by the set's sizes. Errors are thrown as
//! `Error("moduletto error <code>: <message>")` with the codes of the C ABI.
//!
//! Secrets are produced in a zeroized buffer in WebAssembly memory, copied
//! into a fresh JavaScript `Uint8Array`, and wiped. The copy is the caller's
//! to wipe (`fill(0)`); JavaScript gives no guarantee beyond that.

use crate::bindings as b;
use crate::bindings::{Error, Set};
use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn js_error(e: Error) -> JsValue {
    js_sys::Error::new(&format!("moduletto error {}: {}", e.code(), e.message())).into()
}

fn set(id: u32) -> Result<Set, JsValue> {
    Set::from_id(id).ok_or_else(|| js_error(Error::UnknownSet))
}

fn out(v: &[u8]) -> Uint8Array {
    Uint8Array::from(v)
}

/// The sizes of a set: [public key, secret key, ciphertext or signature,
/// shared secret, seed].
#[wasm_bindgen(js_name = sizes)]
pub fn sizes(id: u32) -> Result<Vec<u32>, JsValue> {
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

#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// The name of the backend, for diagnostics.
#[wasm_bindgen(js_name = backend)]
pub fn backend() -> String {
    "wasm".into()
}

#[wasm_bindgen(js_name = kemKeygen)]
pub fn kem_keygen(id: u32) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (ek, dk) = buf.split_at_mut(z.public_key);
    b::kem_keygen(s, ek, dk).map_err(js_error)?;
    Ok(out(&buf))
}

#[wasm_bindgen(js_name = kemKeygenFromSeed)]
pub fn kem_keygen_from_seed(id: u32, seed: &[u8]) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (ek, dk) = buf.split_at_mut(z.public_key);
    b::kem_keygen_from_seed(s, seed, ek, dk).map_err(js_error)?;
    Ok(out(&buf))
}

#[wasm_bindgen(js_name = kemEncaps)]
pub fn kem_encaps(id: u32, ek: &[u8]) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.ciphertext_or_signature + z.shared_secret]);
    let (ct, ss) = buf.split_at_mut(z.ciphertext_or_signature);
    b::kem_encaps(s, ek, ct, ss).map_err(js_error)?;
    Ok(out(&buf))
}

#[wasm_bindgen(js_name = kemDecaps)]
pub fn kem_decaps(id: u32, dk: &[u8], ct: &[u8]) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let mut ss = Zeroizing::new(vec![0u8; s.sizes().shared_secret]);
    b::kem_decaps(s, dk, ct, &mut ss).map_err(js_error)?;
    Ok(out(&ss))
}

#[wasm_bindgen(js_name = kemCheckEncapsulationKey)]
pub fn kem_check_encapsulation_key(id: u32, ek: &[u8]) -> Result<(), JsValue> {
    b::kem_check_encapsulation_key(set(id)?, ek).map_err(js_error)
}

#[wasm_bindgen(js_name = kemCheckDecapsulationKey)]
pub fn kem_check_decapsulation_key(id: u32, dk: &[u8]) -> Result<(), JsValue> {
    b::kem_check_decapsulation_key(set(id)?, dk).map_err(js_error)
}

#[wasm_bindgen(js_name = sigKeygen)]
pub fn sig_keygen(id: u32) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (pk, sk) = buf.split_at_mut(z.public_key);
    b::sig_keygen(s, pk, sk).map_err(js_error)?;
    Ok(out(&buf))
}

#[wasm_bindgen(js_name = sigKeygenFromSeed)]
pub fn sig_keygen_from_seed(id: u32, seed: &[u8]) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let z = s.sizes();
    let mut buf = Zeroizing::new(vec![0u8; z.public_key + z.secret_key]);
    let (pk, sk) = buf.split_at_mut(z.public_key);
    b::sig_keygen_from_seed(s, seed, pk, sk).map_err(js_error)?;
    Ok(out(&buf))
}

#[wasm_bindgen(js_name = sigSign)]
pub fn sig_sign(
    id: u32,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    deterministic: bool,
) -> Result<Uint8Array, JsValue> {
    let s = set(id)?;
    let mut sig = vec![0u8; s.sizes().ciphertext_or_signature];
    b::sig_sign(s, sk, msg, ctx, deterministic, &mut sig).map_err(js_error)?;
    Ok(out(&sig))
}

/// `true` if the signature verifies, `false` if it does not; throws for an
/// unknown set, a key or signature of the wrong size, or a context string
/// over 255 bytes.
#[wasm_bindgen(js_name = sigVerify)]
pub fn sig_verify(id: u32, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<bool, JsValue> {
    match b::sig_verify(set(id)?, pk, msg, ctx, sig) {
        Ok(()) => Ok(true),
        Err(Error::Verify) => Ok(false),
        Err(e) => Err(js_error(e)),
    }
}
