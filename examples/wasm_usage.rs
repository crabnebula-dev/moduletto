//! The Rust calls behind the WebAssembly exports.
//!
//! The `wasm` feature exports ML-KEM, ML-DSA and SLH-DSA to JavaScript
//! (`src/wasm/pq.rs`) next to the arithmetic of the browser demo
//! (`src/wasm.rs`). This example makes the same calls natively, in the order
//! of the sections of `examples/wasm_demo`, so that the two can be read side
//! by side. Each step names the export that wraps it.
//!
//! Run it natively:
//!   cargo run --release --example wasm_usage --features getrandom
//!
//! Build the WebAssembly module and open the browser demo:
//!   examples/wasm_demo/build.sh && examples/wasm_demo/serve.sh
//!
//! Randomness comes from the operating system here and from
//! `Crypto.getRandomValues` in a browser, through `getrandom` in both cases.

use moduletto::dsa::ml_dsa_65;
use moduletto::kem::{ml_kem_1024, ml_kem_512, ml_kem_768};
use moduletto::slh::slh_dsa_shake_256f;
use moduletto::{ConstantTimeOps, KyberCoeff, ModN, NTTPoly, KYBER_N, KYBER_Q};
use zeroize::Zeroizing;

fn hex(bytes: &[u8]) -> String {
    let shown: String = bytes.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("{shown}… ({} bytes)", bytes.len())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("moduletto {}\n", env!("CARGO_PKG_VERSION"));

    // ── Parameter sets: `sizes(id)` ─────────────────────────────────────────
    println!("== Parameter sets (bytes) ==");
    println!("  set          public key  secret key  ciphertext");
    for (name, ek, dk, ct) in [
        (
            "ML-KEM-512",
            ml_kem_512::EK_BYTES,
            ml_kem_512::DK_BYTES,
            ml_kem_512::CT_BYTES,
        ),
        (
            "ML-KEM-768",
            ml_kem_768::EK_BYTES,
            ml_kem_768::DK_BYTES,
            ml_kem_768::CT_BYTES,
        ),
        (
            "ML-KEM-1024",
            ml_kem_1024::EK_BYTES,
            ml_kem_1024::DK_BYTES,
            ml_kem_1024::CT_BYTES,
        ),
    ] {
        println!("  {name:<12} {ek:>10}  {dk:>10}  {ct:>10}");
    }
    println!();

    // ── ML-KEM: `kemKeygen`, `kemEncaps`, `kemDecaps` ───────────────────────
    println!("== ML-KEM-768 key encapsulation ==");
    // The decapsulation key and the shared secrets are plain arrays: hold
    // them in `Zeroizing` so that they are wiped when dropped.
    let (ek, dk) = ml_kem_768::keygen()?;
    let dk = Zeroizing::new(dk);
    // `kemCheckEncapsulationKey` and `kemCheckDecapsulationKey`. `encaps`
    // and `decaps` run these checks themselves; a caller can run them when
    // a key arrives.
    ml_kem_768::check_encapsulation_key(&ek)?;
    ml_kem_768::check_decapsulation_key(&dk[..])?;
    let (mut ct, k_sender) = ml_kem_768::encaps(&ek)?;
    let k_sender = Zeroizing::new(k_sender);
    let k_receiver = Zeroizing::new(ml_kem_768::decaps(&dk[..], &ct)?);
    println!("  encapsulation key  {}", hex(&ek));
    println!("  ciphertext         {}", hex(&ct));
    println!("  sender's secret    {}", hex(&k_sender[..]));
    println!("  receiver's secret  {}", hex(&k_receiver[..]));
    assert_eq!(*k_sender, *k_receiver);
    // A tampered ciphertext is not an error: decapsulation returns an
    // unrelated secret (implicit rejection).
    ct[0] ^= 1;
    let k_rejected = Zeroizing::new(ml_kem_768::decaps(&dk[..], &ct)?);
    assert_ne!(*k_sender, *k_rejected);
    println!("  one ciphertext bit flipped: the receiver gets an unrelated secret\n");

    // ── ML-DSA: `sigKeygen`, `sigSign`, `sigVerify` ─────────────────────────
    println!("== ML-DSA-65 signature ==");
    let message = b"The release ships at noon.";
    let context = b"moduletto-demo";
    // `keygen_into` writes the private key straight into storage we own.
    let mut pk = [0u8; ml_dsa_65::PK_BYTES];
    let mut sk = Zeroizing::new([0u8; ml_dsa_65::SK_BYTES]);
    ml_dsa_65::keygen_into(&mut pk, &mut sk)?;
    // `sigSign` with `deterministic = false` is the hedged variant.
    let hedged = ml_dsa_65::sign_hedged(&sk[..], message, context)?;
    // `deterministic = true`: rnd is 32 zero bytes, and signing twice gives
    // the same signature.
    let fixed = ml_dsa_65::sign(&sk[..], message, context, &[0u8; 32])?;
    assert_eq!(
        fixed[..],
        ml_dsa_65::sign(&sk[..], message, context, &[0u8; 32])?[..]
    );
    println!("  public key         {}", hex(&pk));
    println!("  hedged signature   {}", hex(&hedged));
    assert!(ml_dsa_65::verify(&pk, message, context, &hedged));
    assert!(ml_dsa_65::verify(&pk, message, context, &fixed));
    assert!(!ml_dsa_65::verify(
        &pk,
        b"another message",
        context,
        &hedged
    ));
    assert!(!ml_dsa_65::verify(
        &pk,
        message,
        b"another context",
        &hedged
    ));
    println!("  verifies; rejected for another message and for another context\n");

    // ── SLH-DSA: the same three exports, by set id ──────────────────────────
    println!("== SLH-DSA-SHAKE-256f signature ==");
    let (pk, sk) = slh_dsa_shake_256f::keygen()?;
    let sk = Zeroizing::new(sk);
    let signature = slh_dsa_shake_256f::sign_hedged(&sk[..], message, context)?;
    println!("  public key         {}", hex(&pk));
    println!("  signature          {}", hex(&signature));
    assert!(slh_dsa_shake_256f::verify(
        &pk, message, context, &signature
    ));
    let mut altered = signature.clone();
    altered[100] ^= 1;
    assert!(!slh_dsa_shake_256f::verify(&pk, message, context, &altered));
    println!("  verifies; rejected with one signature bit flipped\n");

    // ── Arithmetic: `mod_add`, `mod_sub`, `mod_mul`, `mod_neg` ──────────────
    println!("== Arithmetic mod {KYBER_Q} ==");
    type Mod3329 = ModN<3329>;
    // `ct_new` reduces without a division, unlike `new`; the exports use it.
    let a = Mod3329::ct_new(1234);
    let b = Mod3329::ct_new(5678);
    println!("  1234 + 5678 = {}", a.ct_add(b).value());
    println!("  1234 - 5678 = {}", a.ct_sub(b).value());
    println!("  1234 * 5678 = {}", a.ct_mul(b).value());
    println!("  -1234       = {}", a.ct_neg().value());
    // `mod_inverse` and `mod_pow` are variable-time: not for secret values.
    let inverse = a.inverse().expect("1234 is not a multiple of 3329");
    assert_eq!(a.ct_mul(inverse).value(), 1);
    println!("  1234^-1     = {}", inverse.value());
    println!("  3^100       = {}\n", Mod3329::ct_new(3).pow(100).value());

    // ── NTT: `poly_ntt`, `poly_intt`, `poly_mul_ntt`, `poly_add`, `poly_sub` ─
    println!("== NTT over {KYBER_N} coefficients ==");
    let mut f = NTTPoly::zero();
    let mut g = NTTPoly::zero();
    for (i, (x, y)) in f.coeffs.iter_mut().zip(g.coeffs.iter_mut()).enumerate() {
        *x = KyberCoeff::ct_new(i as i64 * 17 + 42);
        *y = KyberCoeff::ct_new(i as i64 * 23 + 7);
    }
    let round_trip = f.ct_ntt().ct_intt();
    assert!(f
        .coeffs
        .iter()
        .zip(&round_trip.coeffs)
        .all(|(x, y)| x.value() == y.value()));
    println!("  INTT(NTT(f)) = f");

    // The product in Z_q[X]/(X^256 + 1), against the schoolbook definition.
    let product = f.ct_mul_ntt(&g);
    let mut expected = [0i64; KYBER_N];
    for (i, x) in f.coeffs.iter().enumerate() {
        for (j, y) in g.coeffs.iter().enumerate() {
            let term = x.value() * y.value() % KYBER_Q;
            let k = (i + j) % KYBER_N;
            // X^256 = -1: terms that wrap around change sign.
            let sign = if i + j < KYBER_N { 1 } else { -1 };
            expected[k] = (expected[k] + sign * term).rem_euclid(KYBER_Q);
        }
    }
    assert!(product
        .coeffs
        .iter()
        .zip(&expected)
        .all(|(x, &y)| x.value() == y));
    println!("  f * g via the NTT equals the schoolbook product");

    let restored = f.add(&g).sub(&g);
    assert!(f
        .coeffs
        .iter()
        .zip(&restored.coeffs)
        .all(|(x, y)| x.value() == y.value()));
    println!("  (f + g) - g = f");

    Ok(())
}
