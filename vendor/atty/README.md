# atty (vendored replacement)

`atty` 0.2.14 is unmaintained ([RUSTSEC-2024-0375]) and has a potential
unaligned read on Windows ([RUSTSEC-2021-0145], [GHSA-g98v-hv3f-hcfr]). No
fixed release exists. moduletto reaches it only through a dev-dependency:

```
moduletto (dev) -> dudect-bencher 0.7 -> clap 2.34 -> atty 0.2.14
```

so it is part of the timing test (`examples/ct_dudect.rs`), never of the
library or the bindings.

This directory replaces it, through `[patch.crates-io]` in the root
`Cargo.toml`, with a crate that keeps atty's interface (`Stream`, `is`,
`isnt`) and answers with `std::io::IsTerminal`. It has no unsafe code and no
dependencies, so `hermit-abi` 0.1 leaves the lock file too. clap uses atty
only to decide whether to colour its error messages.

It is numbered 0.2.15, which is not on crates.io, so that it is out of the
advisory's affected range (`<= 0.2.14`) and still matches clap's `^0.2`.

Remove this directory and the patch, with `vendor/ansi_term`, once
`dudect-bencher` no longer depends on clap 2.

The original is © 2015-2019 Doug Tangren, MIT licence (`LICENSE`).

[RUSTSEC-2024-0375]: https://rustsec.org/advisories/RUSTSEC-2024-0375
[RUSTSEC-2021-0145]: https://rustsec.org/advisories/RUSTSEC-2021-0145
[GHSA-g98v-hv3f-hcfr]: https://github.com/advisories/GHSA-g98v-hv3f-hcfr
