# moduletto for Go

ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) from
[moduletto](../../README.md), through its C ABI with cgo. The package links
the static library from the repository's `target/release`, so build it
first:

```sh
cargo build --release -p moduletto-ffi      # from the repository root
cd bindings/go && go test ./...
```

```go
import moduletto "github.com/crabnebula-dev/moduletto/bindings/go"

ek, dk, err := moduletto.MLKEM768.GenerateKey()
ct, ss, err := moduletto.MLKEM768.Encapsulate(ek)
ss2, err := moduletto.MLKEM768.Decapsulate(dk, ct)

pk, sk, err := moduletto.MLDSA65.GenerateKey()
sig, err := moduletto.MLDSA65.Sign(sk, msg, []byte("app"))
err = moduletto.MLDSA65.Verify(pk, msg, sig, []byte("app")) // nil, or ErrVerify
```

The parameter sets are `MLKEM512`, `MLKEM768`, `MLKEM1024` (`*KEM`) and
`MLDSA65`, `MLDSA87`, `SLHDSASHAKE256s`, `SLHDSASHAKE256f` (`*Signer`).
Errors are of type `Error`, comparable with `errors.Is` against `ErrLength`,
`ErrInvalidKey`, `ErrContext`, `ErrVerify` and the rest. Slices go to the
library without copying; clear returned secrets with `clear(dk)` when done.
