//! Replacement for atty 0.2.14 (<https://github.com/softprops/atty>), with
//! the same public interface, answered by the standard library's
//! [`std::io::IsTerminal`] (Rust 1.70).
//!
//! atty 0.2.14 is unmaintained (RUSTSEC-2024-0375) and, on Windows, could
//! dereference an unaligned pointer while reading the file name of a console
//! handle (RUSTSEC-2021-0145, GHSA-g98v-hv3f-hcfr). The standard library's
//! implementation does the same checks, including the MSYS and Cygwin pty
//! detection on Windows, without that read, and this crate has no unsafe code
//! and no dependencies of its own.
//!
//! ```
//! if atty::is(atty::Stream::Stdout) {
//!     println!("i'm a tty")
//! }
//! if atty::isnt(atty::Stream::Stdout) {
//!     println!("i'm not a tty")
//! }
//! ```

#![forbid(unsafe_code)]

use std::io::IsTerminal;

/// possible stream sources
#[derive(Clone, Copy, Debug)]
pub enum Stream {
    Stdout,
    Stderr,
    Stdin,
}

/// returns true if this is a tty
pub fn is(stream: Stream) -> bool {
    match stream {
        Stream::Stdout => std::io::stdout().is_terminal(),
        Stream::Stderr => std::io::stderr().is_terminal(),
        Stream::Stdin => std::io::stdin().is_terminal(),
    }
}

/// returns true if this is _not_ a tty
pub fn isnt(stream: Stream) -> bool {
    !is(stream)
}

#[cfg(test)]
mod tests {
    use super::{is, isnt, Stream};

    #[test]
    fn is_and_isnt_disagree() {
        for s in [Stream::Stdout, Stream::Stderr, Stream::Stdin] {
            assert_ne!(is(s), isnt(s));
        }
    }

    #[test]
    fn agrees_with_std() {
        use std::io::IsTerminal;
        assert_eq!(is(Stream::Stdout), std::io::stdout().is_terminal());
        assert_eq!(is(Stream::Stderr), std::io::stderr().is_terminal());
        assert_eq!(is(Stream::Stdin), std::io::stdin().is_terminal());
    }
}
