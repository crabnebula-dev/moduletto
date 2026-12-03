# moduletto for Python

ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) from
[moduletto](../../README.md), through its C ABI with `ctypes`. No compiler
or third-party package is needed at install time; the shared library
`libmoduletto_ffi` is.

```sh
cargo build --release -p moduletto-ffi      # from the repository root
cd bindings/python
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

```python
from moduletto import ML_KEM_768, ML_DSA_65, wipe

ek, dk = ML_KEM_768.keygen()
ct, ss = ML_KEM_768.encaps(ek)
assert ML_KEM_768.decaps(dk, ct) == ss

pk, sk = ML_DSA_65.keygen()
sig = ML_DSA_65.sign(sk, b"message", ctx=b"app")
assert ML_DSA_65.verify(pk, b"message", sig, ctx=b"app")
wipe(sk)
```

The parameter sets are `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`,
`ML_DSA_65`, `ML_DSA_87`, `SLH_DSA_SHAKE_256S` and `SLH_DSA_SHAKE_256F`.
Secrets come back as `bytearray`, which `wipe` overwrites; public values as
`bytes`. Errors raise `ModulettoError` with the C ABI's `code` and `name`;
`verify` returns `False` for a signature that does not verify.

The library is loaded from `$MODULETTO_LIB`, from next to the package, from
the repository's `target/release`, or from the system library path.
