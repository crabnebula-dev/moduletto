<?php

declare(strict_types=1);

namespace Moduletto;

/** An ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) parameter set. Keys and signatures are binary strings. */
final class Signature
{
    /** @internal Use Moduletto::mlDsa65() and the like. */
    public function __construct(
        private readonly string $sym,
        public readonly string $name,
        public readonly int $publicKeySize,
        public readonly int $secretKeySize,
        public readonly int $signatureSize,
        public readonly int $seedSize,
    ) {
    }

    private function call(string $suffix, string|int ...$args): array
    {
        return Library::call("moduletto_{$this->sym}_$suffix", $args);
    }

    /** @return array{0: string, 1: string} [public key, secret key] */
    public function keygen(): array
    {
        return $this->call('keygen', $this->publicKeySize, $this->secretKeySize);
    }

    /**
     * The key pair of a seed: 32 bytes xi for ML-DSA, 96 bytes
     * SK.seed || SK.prf || PK.seed for SLH-DSA.
     *
     * @return array{0: string, 1: string}
     */
    public function keygenFromSeed(string $seed): array
    {
        return $this->call('keygen_from_seed', $seed, $this->publicKeySize, $this->secretKeySize);
    }

    /**
     * Sign $msg under the context string $ctx (at most 255 bytes), hedged with
     * fresh randomness unless $deterministic is set.
     */
    public function sign(string $sk, string $msg, string $ctx = '', bool $deterministic = false): string
    {
        $suffix = $deterministic ? 'sign_deterministic' : 'sign';
        return $this->call($suffix, $sk, $msg, $ctx, $this->signatureSize)[0];
    }

    /**
     * True if $sig is a valid signature of $msg under $ctx and $pk. Throws
     * ModulettoException for a key or signature of the wrong size or a context
     * string over 255 bytes.
     */
    public function verify(string $pk, string $msg, string $sig, string $ctx = ''): bool
    {
        try {
            $this->call('verify', $pk, $msg, $ctx, $sig);
            return true;
        } catch (ModulettoException $e) {
            if ($e->getCode() === Moduletto::ERR_VERIFY) {
                return false;
            }
            throw $e;
        }
    }
}
