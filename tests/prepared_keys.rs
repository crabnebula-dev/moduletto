//! The prepared-key types give the same results as the byte-slice API.

use moduletto::dsa::{ml_dsa_65, ml_dsa_87};
use moduletto::kem::{ml_kem_1024, ml_kem_512, ml_kem_768};

macro_rules! kem_tests {
    ($name:ident, $m:ident) => {
        #[test]
        fn $name() {
            for seed in 0u8..8 {
                let (ek, dk) = $m::keygen_derand(&[seed; 32], &[seed ^ 0x5a; 32]);
                let pek = $m::EncapsulationKey::from_bytes(&ek).unwrap();
                let pdk = $m::DecapsulationKey::from_bytes(&dk).unwrap();
                assert_eq!(pek.to_bytes(), ek);
                assert_eq!(pdk.encapsulation_key().to_bytes(), ek);

                let m = [seed.wrapping_mul(31); 32];
                let (ct, ss) = $m::encaps_derand(&ek, &m).unwrap();
                assert_eq!(pek.encaps_derand(&m), (ct, ss));
                assert_eq!(pdk.decaps(&ct).unwrap(), ss);

                // Implicit rejection matches too.
                let mut bad = ct;
                bad[seed as usize] ^= 1;
                assert_eq!(pdk.decaps(&bad).unwrap(), $m::decaps(&dk, &bad).unwrap());
                assert_ne!(pdk.decaps(&bad).unwrap(), ss);
                assert!(pdk.decaps(&ct[1..]).is_err());
            }
            // The input checks of FIPS 203 sections 7.2 and 7.3.
            let (ek, dk) = $m::keygen_derand(&[1; 32], &[2; 32]);
            assert!($m::EncapsulationKey::from_bytes(&ek[1..]).is_err());
            let mut bad_ek = ek;
            bad_ek[0] = 0xff;
            bad_ek[1] |= 0x0f;
            assert!($m::EncapsulationKey::from_bytes(&bad_ek).is_err());
            let mut bad_dk = dk;
            bad_dk[$m::DK_BYTES - 40] ^= 1;
            assert!($m::DecapsulationKey::from_bytes(&bad_dk).is_err());
        }
    };
}

kem_tests!(kem_512_prepared_matches_bytes, ml_kem_512);
kem_tests!(kem_768_prepared_matches_bytes, ml_kem_768);
kem_tests!(kem_1024_prepared_matches_bytes, ml_kem_1024);

macro_rules! dsa_tests {
    ($name:ident, $m:ident) => {
        #[test]
        fn $name() {
            for seed in 0u8..4 {
                let (pk, sk) = $m::keygen_internal(&[seed; 32]);
                let psk = $m::SigningKey::from_bytes(&sk).unwrap();
                let pvk = $m::VerifyingKey::from_bytes(&pk).unwrap();
                let msg = [seed; 33];
                let ctx = b"ctx";
                for r in 0u8..4 {
                    let rnd = [r; 32];
                    let sig = $m::sign(&sk, &msg, ctx, &rnd).unwrap();
                    assert_eq!(psk.sign(&msg, ctx, &rnd).unwrap(), sig);
                    assert!(pvk.verify(&msg, ctx, &sig));
                    assert!(!pvk.verify(&msg, b"other", &sig));
                    assert!(!pvk.verify(&msg[1..], ctx, &sig));
                    let mut bad = sig;
                    bad[r as usize] ^= 1;
                    assert!(!pvk.verify(&msg, ctx, &bad));
                    assert!(!pvk.verify(&msg, ctx, &sig[1..]));

                    let mu = $m::external_mu(&pk, &msg, ctx).unwrap();
                    let sig_mu = psk.sign_mu(&mu, &rnd);
                    assert_eq!(sig_mu, $m::sign_mu(&sk, &mu, &rnd).unwrap());
                    assert_eq!(sig_mu, sig);
                    assert!(pvk.verify_mu(&mu, &sig_mu));
                    assert!($m::verify_mu(&pk, &mu, &sig_mu));
                }
                assert!(psk.sign(&msg, &[0; 256], &[0; 32]).is_err());
                assert!(!pvk.verify(&msg, &[0; 256], &[0; $m::SIG_BYTES]));
            }
            assert!($m::SigningKey::from_bytes(&[0; 10]).is_err());
            assert!($m::VerifyingKey::from_bytes(&[0; 10]).is_err());
        }
    };
}

dsa_tests!(dsa_65_prepared_matches_bytes, ml_dsa_65);
dsa_tests!(dsa_87_prepared_matches_bytes, ml_dsa_87);
