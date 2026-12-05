# ansi_term (vendored replacement)

`ansi_term` 0.12.1 is unmaintained ([RUSTSEC-2021-0139]); no maintained
release exists. moduletto reaches it only through a dev-dependency:

```
moduletto (dev) -> dudect-bencher 0.7 -> clap 2.34 -> ansi_term 0.12.1
```

so it is part of the timing test (`examples/ct_dudect.rs`), never of the
library or the bindings. clap 2 uses it to colour its error messages red,
yellow or green, on targets other than Windows and only on a terminal.

This directory replaces it, through `[patch.crates-io]` in the root
`Cargo.toml`, with a crate that keeps the part of ansi_term's interface clap
uses (`Colour` and its eight basic colours, `bold`, `paint`, `Style`,
`ANSIString`) and writes the same bytes. The tests in `src/lib.rs` hold the
output of ansi_term 0.12.1, which was taken from the original crate. Its
Windows console code (`winapi`, unsafe) is not needed by clap and is gone.
The crate has no unsafe code and no dependencies.

It is numbered 0.12.2, which is not on crates.io, so that it still matches
clap's `^0.12`.

Remove this directory and the patch, with `vendor/atty`, once
`dudect-bencher` no longer depends on clap 2.

The original is © 2014 Benjamin Sago, MIT licence (`LICENCE`).

[RUSTSEC-2021-0139]: https://rustsec.org/advisories/RUSTSEC-2021-0139
