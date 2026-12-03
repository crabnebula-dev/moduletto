# moduletto for PHP

ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) from
[moduletto](../../README.md), through its C ABI with PHP's FFI extension
(PHP 8.1 or later, `ffi.enable` set for the SAPI in use).

```sh
cargo build --release -p moduletto-ffi      # from the repository root
cd bindings/php && php -d ffi.enable=1 tests/run.php
```

```php
use Moduletto\Moduletto;

$kem = Moduletto::mlKem768();
[$ek, $dk] = $kem->keygen();
[$ct, $ss] = $kem->encaps($ek);
assert($kem->decaps($dk, $ct) === $ss);

$dsa = Moduletto::mlDsa65();
[$pk, $sk] = $dsa->keygen();
$sig = $dsa->sign($sk, 'message', 'app');
assert($dsa->verify($pk, 'message', $sig, 'app'));
sodium_memzero($sk);
```

The parameter sets are `Moduletto::mlKem512()`, `mlKem768()`, `mlKem1024()`,
`mlDsa65()`, `mlDsa87()`, `slhDsaShake256s()` and `slhDsaShake256f()`. All
values are binary strings. Errors throw `ModulettoException`, whose code is
one of `Moduletto::ERR_*`; `verify` returns `false` for a signature that
does not verify.

Inputs are copied into C memory for the call and wiped after it. PHP
strings cannot be wiped by the library: use `sodium_memzero` on secrets you
are done with. The library is loaded from `$MODULETTO_LIB`, from `lib/` in
this package, or from the repository's `target/release`.
