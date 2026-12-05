//! Replacement for ansi_term 0.12.1 (<https://github.com/ogham/rust-ansi-term>),
//! reduced to the part of its interface that clap 2 uses: the eight basic
//! foreground colours, bold, [`Colour::paint`], [`Style::paint`] and
//! [`ANSIString`], with byte-identical output.
//!
//! ansi_term is unmaintained (RUSTSEC-2021-0139). clap 2 colours its error
//! messages with it, on targets other than Windows only, and only when
//! the stream is a terminal. This crate writes the same escape sequences
//! (`ESC [ 1 ; 31 m` ... `ESC [ 0 m`) and has no unsafe code and no
//! dependencies.
//!
//! ```
//! use ansi_term::Colour::{Green, Red};
//! assert_eq!(Red.bold().paint("error").to_string(), "\x1b[1;31merror\x1b[0m");
//! assert_eq!(Green.paint("ok").to_string(), "\x1b[32mok\x1b[0m");
//! assert_eq!(ansi_term::ANSIString::from("plain").to_string(), "plain");
//! ```

#![forbid(unsafe_code)]

use std::fmt;

/// A foreground colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Colour {
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Purple,
    Cyan,
    White,
}

/// The American spelling, as in ansi_term.
pub use Colour as Color;

impl Colour {
    fn code(self) -> u8 {
        match self {
            Colour::Black => 30,
            Colour::Red => 31,
            Colour::Green => 32,
            Colour::Yellow => 33,
            Colour::Blue => 34,
            Colour::Purple => 35,
            Colour::Cyan => 36,
            Colour::White => 37,
        }
    }

    /// A style with this foreground colour and nothing else.
    pub fn normal(self) -> Style {
        Style {
            foreground: Some(self),
            bold: false,
        }
    }

    /// A bold style with this foreground colour.
    pub fn bold(self) -> Style {
        Style {
            foreground: Some(self),
            bold: true,
        }
    }

    /// Paints `input` in this colour.
    pub fn paint<'a>(self, input: &'a str) -> ANSIString<'a> {
        self.normal().paint(input)
    }
}

/// A foreground colour and a bold flag; the default is plain text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Style {
    foreground: Option<Colour>,
    bold: bool,
}

impl Style {
    /// Plain text.
    pub fn new() -> Style {
        Style::default()
    }

    /// This style, bold.
    pub fn bold(self) -> Style {
        Style { bold: true, ..self }
    }

    /// This style with the foreground colour `colour`.
    pub fn fg(self, colour: Colour) -> Style {
        Style {
            foreground: Some(colour),
            ..self
        }
    }

    /// Whether the style changes nothing (then no escape sequence is written).
    pub fn is_plain(self) -> bool {
        self == Style::default()
    }

    /// Paints `input` in this style.
    pub fn paint<'a>(self, input: &'a str) -> ANSIString<'a> {
        ANSIString { style: self, input }
    }
}

/// A string with a style, written with the escape sequences around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ANSIString<'a> {
    style: Style,
    input: &'a str,
}

/// The ansi_term name for the same type.
pub type AnsiString<'a> = ANSIString<'a>;

impl<'a> From<&'a str> for ANSIString<'a> {
    fn from(input: &'a str) -> Self {
        Style::new().paint(input)
    }
}

impl ANSIString<'_> {
    /// The style.
    pub fn style_ref(&self) -> &Style {
        &self.style
    }
}

impl fmt::Display for ANSIString<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.style.is_plain() {
            return f.write_str(self.input);
        }
        // ansi_term writes the attributes first, then the colour.
        f.write_str("\x1b[")?;
        let mut sep = "";
        if self.style.bold {
            f.write_str("1")?;
            sep = ";";
        }
        if let Some(c) = self.style.foreground {
            write!(f, "{sep}{}", c.code())?;
        }
        f.write_str("m")?;
        f.write_str(self.input)?;
        f.write_str("\x1b[0m")
    }
}

#[cfg(test)]
mod tests {
    use super::Colour::*;
    use super::{ANSIString, Style};

    // Byte for byte the output of ansi_term 0.12.1 (vendor/ansi_term/README.md).
    #[test]
    fn same_bytes_as_ansi_term_0_12_1() {
        let cases: [(String, &str); 7] = [
            (
                Red.bold().paint("error").to_string(),
                "\x1b[1;31merror\x1b[0m",
            ),
            (Yellow.paint("warn").to_string(), "\x1b[33mwarn\x1b[0m"),
            (Green.paint("good").to_string(), "\x1b[32mgood\x1b[0m"),
            (ANSIString::from("none").to_string(), "none"),
            (
                Style::new().bold().paint("b").to_string(),
                "\x1b[1mb\x1b[0m",
            ),
            (White.normal().paint("").to_string(), "\x1b[37m\x1b[0m"),
            (Style::new().paint("p").to_string(), "p"),
        ];
        for (got, want) in cases {
            assert_eq!(got, want);
        }
    }

    #[test]
    fn codes() {
        let all = [Black, Red, Green, Yellow, Blue, Purple, Cyan, White];
        for (i, c) in all.into_iter().enumerate() {
            assert_eq!(
                c.paint("x").to_string(),
                format!("\x1b[{}mx\x1b[0m", 30 + i)
            );
        }
    }
}
