<?php

declare(strict_types=1);

namespace Moduletto;

/** An ML-KEM parameter set (FIPS 203). Keys, ciphertexts and secrets are binary strings. */
final class Kem
{
    /** @internal Use Moduletto::mlKem512() and the like. */
    public function __construct(
        private readonly string $sym,
        public readonly string $name,
        public readonly int $encapsulationKeySize,
        public readonly int $decapsulationKeySize,
        public readonly int $ciphertextSize,
        public readonly int $sharedSecretSize,
        public readonly int $seedSize,
    ) {
    }

    private function call(string $suffix, string|int ...$args): array
    {
        return Library::call("moduletto_{$this->sym}_$suffix", $args);
    }

    /** @return array{0: string, 1: string} [encapsulation key, decapsulation key] */
    public function keygen(): array
    {
        return $this->call('keygen', $this->encapsulationKeySize, $this->decapsulationKeySize);
    }

    /**
     * The key pair of a 64-byte seed d || z (FIPS 203 ML-KEM.KeyGen_internal).
     *
     * @return array{0: string, 1: string}
     */
    public function keygenFromSeed(string $seed): array
    {
        return $this->call('keygen_from_seed', $seed, $this->encapsulationKeySize, $this->decapsulationKeySize);
    }

    /** @return array{0: string, 1: string} [ciphertext, shared secret] */
    public function encaps(string $ek): array
    {
        return $this->call('encaps', $ek, $this->ciphertextSize, $this->sharedSecretSize);
    }

    /** The shared secret of $ct; an invalid ciphertext gives the implicit-rejection secret. */
    public function decaps(string $dk, string $ct): string
    {
        return $this->call('decaps', $dk, $ct, $this->sharedSecretSize)[0];
    }

    /** Throws ModulettoException unless $ek passes the FIPS 203 7.2 check. */
    public function checkEncapsulationKey(string $ek): void
    {
        $this->call('check_encapsulation_key', $ek);
    }

    /** Throws ModulettoException unless $dk passes the FIPS 203 7.3 check. */
    public function checkDecapsulationKey(string $dk): void
    {
        $this->call('check_decapsulation_key', $dk);
    }
}
