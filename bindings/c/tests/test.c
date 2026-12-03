/* Round trips and error cases for every parameter set, through the C ABI.
 * Build and run with bindings/c/tests/run.sh. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "moduletto.h"

static int failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                  \
            failures++;                                                      \
        }                                                                    \
    } while (0)

#define KEM_TEST(P, NAME)                                                     \
    do {                                                                      \
        static uint8_t ek[P##_ENCAPSULATION_KEY_BYTES];                       \
        static uint8_t dk[P##_DECAPSULATION_KEY_BYTES];                       \
        static uint8_t ek2[P##_ENCAPSULATION_KEY_BYTES];                      \
        static uint8_t dk2[P##_DECAPSULATION_KEY_BYTES];                      \
        static uint8_t ct[P##_CIPHERTEXT_BYTES];                              \
        uint8_t ss[P##_SHARED_SECRET_BYTES], ss2[P##_SHARED_SECRET_BYTES];    \
        uint8_t seed[P##_SEED_BYTES];                                         \
        for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)i;        \
        CHECK(NAME##_keygen(ek, sizeof ek, dk, sizeof dk) == MODULETTO_OK);   \
        CHECK(NAME##_check_encapsulation_key(ek, sizeof ek) == MODULETTO_OK); \
        CHECK(NAME##_check_decapsulation_key(dk, sizeof dk) == MODULETTO_OK); \
        CHECK(NAME##_encaps(ek, sizeof ek, ct, sizeof ct, ss, sizeof ss) ==   \
              MODULETTO_OK);                                                  \
        CHECK(NAME##_decaps(dk, sizeof dk, ct, sizeof ct, ss2, sizeof ss2) == \
              MODULETTO_OK);                                                  \
        CHECK(memcmp(ss, ss2, sizeof ss) == 0);                               \
        /* An altered ciphertext gives the implicit-rejection secret. */      \
        ct[0] ^= 1;                                                           \
        CHECK(NAME##_decaps(dk, sizeof dk, ct, sizeof ct, ss2, sizeof ss2) == \
              MODULETTO_OK);                                                  \
        CHECK(memcmp(ss, ss2, sizeof ss) != 0);                               \
        /* Seeded key generation is deterministic. */                         \
        CHECK(NAME##_keygen_from_seed(seed, sizeof seed, ek, sizeof ek, dk,   \
                                      sizeof dk) == MODULETTO_OK);            \
        CHECK(NAME##_keygen_from_seed(seed, sizeof seed, ek2, sizeof ek2,     \
                                      dk2, sizeof dk2) == MODULETTO_OK);      \
        CHECK(memcmp(ek, ek2, sizeof ek) == 0);                               \
        CHECK(memcmp(dk, dk2, sizeof dk) == 0);                               \
        /* Errors. */                                                         \
        CHECK(NAME##_keygen(ek, sizeof ek - 1, dk, sizeof dk) ==              \
              MODULETTO_ERR_LENGTH);                                          \
        CHECK(NAME##_keygen(NULL, sizeof ek, dk, sizeof dk) ==                \
              MODULETTO_ERR_NULL);                                            \
        CHECK(NAME##_encaps(ek, sizeof ek, ek, sizeof ct, ss, sizeof ss) ==   \
              MODULETTO_ERR_OVERLAP);                                         \
        dk[P##_DECAPSULATION_KEY_BYTES - 64] ^= 1; /* H(ek) */                \
        CHECK(NAME##_check_decapsulation_key(dk, sizeof dk) ==                \
              MODULETTO_ERR_INVALID_KEY);                                     \
        CHECK(NAME##_decaps(dk, sizeof dk, ct, sizeof ct, ss2, sizeof ss2) == \
              MODULETTO_ERR_INVALID_KEY);                                     \
        memset(ek, 0xff, sizeof ek); /* coefficients >= q */                  \
        CHECK(NAME##_check_encapsulation_key(ek, sizeof ek) ==                \
              MODULETTO_ERR_INVALID_KEY);                                     \
        printf("ok %s\n", #P);                                                \
    } while (0)

#define SIG_TEST(P, NAME)                                                       \
    do {                                                                        \
        static uint8_t pk[P##_PUBLIC_KEY_BYTES], sk[P##_SECRET_KEY_BYTES];      \
        static uint8_t sig[P##_SIGNATURE_BYTES], sig2[P##_SIGNATURE_BYTES];     \
        static uint8_t ctx_long[256];                                           \
        uint8_t seed[P##_SEED_BYTES];                                           \
        const uint8_t msg[] = "moduletto", ctx[] = "c";                         \
        for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)i;          \
        CHECK(NAME##_keygen(pk, sizeof pk, sk, sizeof sk) == MODULETTO_OK);     \
        CHECK(NAME##_sign(sk, sizeof sk, msg, sizeof msg - 1, ctx,              \
                          sizeof ctx - 1, sig, sizeof sig) == MODULETTO_OK);    \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 1, ctx,            \
                            sizeof ctx - 1, sig, sizeof sig) == MODULETTO_OK);  \
        /* Another context or message does not verify. */                       \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 1, NULL, 0, sig,   \
                            sizeof sig) == MODULETTO_ERR_VERIFY);               \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 2, ctx,            \
                            sizeof ctx - 1, sig, sizeof sig) ==                 \
              MODULETTO_ERR_VERIFY);                                            \
        /* An empty message and context, with NULL pointers. */                 \
        CHECK(NAME##_sign(sk, sizeof sk, NULL, 0, NULL, 0, sig, sizeof sig) ==  \
              MODULETTO_OK);                                                    \
        CHECK(NAME##_verify(pk, sizeof pk, NULL, 0, NULL, 0, sig,               \
                            sizeof sig) == MODULETTO_OK);                       \
        /* Deterministic signing from a seeded key. */                          \
        CHECK(NAME##_keygen_from_seed(seed, sizeof seed, pk, sizeof pk, sk,     \
                                      sizeof sk) == MODULETTO_OK);              \
        CHECK(NAME##_sign_deterministic(sk, sizeof sk, msg, sizeof msg - 1,     \
                                        ctx, sizeof ctx - 1, sig,               \
                                        sizeof sig) == MODULETTO_OK);           \
        CHECK(NAME##_sign_deterministic(sk, sizeof sk, msg, sizeof msg - 1,     \
                                        ctx, sizeof ctx - 1, sig2,              \
                                        sizeof sig2) == MODULETTO_OK);          \
        CHECK(memcmp(sig, sig2, sizeof sig) == 0);                              \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 1, ctx,            \
                            sizeof ctx - 1, sig, sizeof sig) == MODULETTO_OK);  \
        /* Errors. */                                                           \
        CHECK(NAME##_sign(sk, sizeof sk, msg, sizeof msg - 1, ctx_long,         \
                          sizeof ctx_long, sig, sizeof sig) ==                  \
              MODULETTO_ERR_CONTEXT);                                           \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 1, ctx_long,       \
                            sizeof ctx_long, sig, sizeof sig) ==                \
              MODULETTO_ERR_CONTEXT);                                           \
        CHECK(NAME##_verify(pk, sizeof pk, msg, sizeof msg - 1, ctx,            \
                            sizeof ctx - 1, sig, sizeof sig - 1) ==             \
              MODULETTO_ERR_LENGTH);                                            \
        CHECK(NAME##_sign(sk, sizeof sk, msg, sizeof msg - 1, NULL, 1, sig,     \
                          sizeof sig) == MODULETTO_ERR_NULL);                   \
        CHECK(NAME##_sign(sk, sizeof sk, sig, 16, NULL, 0, sig, sizeof sig) ==  \
              MODULETTO_ERR_OVERLAP);                                           \
        printf("ok %s\n", #P);                                                  \
    } while (0)

int main(void) {
    printf("moduletto %s\n", moduletto_version());
    CHECK(strcmp(moduletto_error_message(MODULETTO_ERR_VERIFY),
                 "signature did not verify") == 0);
    CHECK(strcmp(moduletto_error_message(42), "unknown error") == 0);

    KEM_TEST(MODULETTO_ML_KEM_512, moduletto_ml_kem_512);
    KEM_TEST(MODULETTO_ML_KEM_768, moduletto_ml_kem_768);
    KEM_TEST(MODULETTO_ML_KEM_1024, moduletto_ml_kem_1024);
    SIG_TEST(MODULETTO_ML_DSA_65, moduletto_ml_dsa_65);
    SIG_TEST(MODULETTO_ML_DSA_87, moduletto_ml_dsa_87);
    SIG_TEST(MODULETTO_SLH_DSA_SHAKE_256S, moduletto_slh_dsa_shake_256s);
    SIG_TEST(MODULETTO_SLH_DSA_SHAKE_256F, moduletto_slh_dsa_shake_256f);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
