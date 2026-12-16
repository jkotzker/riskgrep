//! Reading the text of a PDF document in a process of its own.
//!
//! A PDF library works through data that whoever made the file controls: it
//! can loop, overflow its stack, or inflate a few kilobytes into gigabytes,
//! and none of that can be stopped from inside the process it happens in. So
//! the library runs only in a helper program ([`helper`]), which limits its
//! own time and memory, opens no file, and writes to nothing but the pipe it
//! answers on. The scanning program ([`client`]) sends it the document's bytes
//! and reads pages of text back; however the helper ends, only that document
//! is affected.
//!
//! The helper is a small program installed beside each program that scans
//! (`riskgrep-pdf-reader`, `riskgrep-claude-pdf-reader`), so the scanning
//! programs do not contain the library. A program names its helper with
//! [`use_helper`]; until one is named, PDFs are not scanned.
//!
//! This module holds what the two sides share, the messages:
//!
//! - The helper first writes [`GREETING`], which changes with each release.
//! - The program writes a [`Request`] and the document.
//! - The helper writes one frame for the number of pages, then one for each
//!   page in order, then one that says it is done; or one that says why the
//!   document cannot be read. Each begins with a byte of [`frame`]. No frame
//!   holds text that is not a page's: reasons are codes.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub mod client;
#[cfg(feature = "pdf-reader")]
mod content;
#[cfg(feature = "pdf-reader")]
mod cover;
#[cfg(feature = "pdf-reader")]
pub mod helper;
#[cfg(feature = "pdf-reader")]
mod text;

/// Bumped whenever the text read from some document changes, so that cached
/// evidence of the old text is not used. A new version of the library may change
/// it too.
pub const VERSION: u8 = 3;

/// The helper's first bytes. They name the release, so that a helper left over
/// from another one is never used.
pub(crate) const GREETING: &[u8] =
    concat!("riskgrep pdf reader ", env!("CARGO_PKG_VERSION"), "\n").as_bytes();

/// The helper's only argument, without which it explains itself and exits.
pub(crate) const SERVE: &str = "--serve";

/// The first byte of each frame, and what follows it. Numbers are `u32` in
/// little-endian order.
pub(crate) mod frame {
    /// The number of pages, of pages missing, and of attached files, then the
    /// length of the text that is on no page, and the text. Comes first, unless
    /// the document is refused.
    pub const PAGES: u8 = b'N';
    /// A page with text: a byte of [`super::flag`]s, the length, the text.
    pub const TEXT: u8 = b'T';
    /// A page with no text.
    pub const EMPTY: u8 = b'E';
    /// A page that could not be read.
    pub const FAILED: u8 = b'X';
    /// The document cannot be read: a [`super::Refusal`] as a byte.
    pub const REFUSED: u8 = b'R';
    /// Every page was read, or the text limit was reached.
    pub const DONE: u8 = b'D';
}

/// What a page's text leaves out.
pub mod flag {
    /// More than [`super::UNMAPPED_MAX_PERCENT`] of the page's glyphs stand
    /// for no character that the document names.
    pub const UNMAPPED: u8 = 1;
    /// Text in a font that could not be loaded.
    pub const MISSING: u8 = 2;
    /// Content that is cut, corrupt, or in a format that is not known.
    pub const DAMAGED: u8 = 4;
    /// Content the document refers to but does not have.
    pub const ABSENT: u8 = 8;
    /// Content after an operator with operands that make no sense.
    pub const STOPPED: u8 = 16;
    /// Text where no font is set, or none by that name, so that the font it was
    /// read in is a guess.
    pub const UNNAMED: u8 = 32;
    /// A form drawn again after the limit on reading such forms again.
    pub const CAPPED: u8 = 64;
    /// No text, but images that cover much of the page. Never with another
    /// flag.
    pub const IMAGES: u8 = 128;
}

/// The share of a page's glyphs, in percent, that may stand for no character
/// before the page counts as read in part.
pub const UNMAPPED_MAX_PERCENT: usize = 10;

/// What the program asks of the helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Request {
    /// Milliseconds until the helper ends itself.
    pub wall_ms: u64,
    /// Bytes of heap the helper may hold.
    pub heap: u64,
    /// Bytes of text after which it reads no further page.
    pub text: u64,
    /// Length of the document that follows.
    pub size: u64,
}

impl Request {
    pub const LEN: usize = 32;

    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        let fields = [self.wall_ms, self.heap, self.text, self.size];
        for (i, v) in fields.into_iter().enumerate() {
            out[i * 8..][..8].copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[cfg(feature = "pdf-reader")]
    pub fn from_bytes(b: &[u8; Self::LEN]) -> Request {
        let n = |i: usize| {
            let mut v = [0; 8];
            v.copy_from_slice(&b[i * 8..][..8]);
            u64::from_le_bytes(v)
        };
        Request {
            wall_ms: n(0),
            heap: n(1),
            text: n(2),
            size: n(3),
        }
    }
}

/// Why the helper could not read a document that it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It is encrypted, and not with an empty password.
    Encrypted = 1,
    /// Its structure could not be read.
    Structure = 2,
}

impl Refusal {
    pub(crate) fn from_byte(b: u8) -> Option<Refusal> {
        [Refusal::Encrypted, Refusal::Structure]
            .into_iter()
            .find(|r| *r as u8 == b)
    }
}

/// The exit statuses of a helper that did not finish.
pub(crate) mod exit {
    pub const USAGE: i32 = 2;
    /// As any other status: the program does not look for it.
    #[cfg(feature = "pdf-reader")]
    pub const CRASHED: i32 = 70;
    pub const MEMORY: i32 = 71;
    pub const TIME: i32 = 72;
}

/// The helper program of the running process.
enum Helper {
    /// Its name, in the running program's directory.
    Beside(&'static str),
    At(PathBuf),
}

static HELPER: OnceLock<Helper> = OnceLock::new();

/// Read PDFs with the helper program `name` in the directory of the running
/// program, following symbolic links to it. `PATH` is never searched. The
/// first call in a process counts; later ones, and [`use_helper_at`], do
/// nothing.
pub fn use_helper(name: &'static str) {
    HELPER.get_or_init(|| Helper::Beside(name));
}

/// [`use_helper`] with the helper's absolute path.
pub fn use_helper_at(path: &Path) {
    HELPER.get_or_init(|| Helper::At(path.to_path_buf()));
}

/// The helper's path, or why there is none. Looked up for each document, so
/// that naming one costs a run without PDFs nothing.
pub(crate) fn helper_path() -> Result<PathBuf, client::Fault> {
    match HELPER.get() {
        None => Err(client::Fault::NotSet),
        Some(Helper::At(path)) => Ok(path.clone()),
        Some(Helper::Beside(name)) => std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map(|program| program.with_file_name(name))
            // Never the bare name, which would be looked for in `PATH`.
            .map_err(|_| client::Fault::NotFound),
    }
}

#[cfg(test)]
mod tests {
    /// Cached evidence is kept as long as `VERSION` stays the same, so a new
    /// version of one of the library's crates needs a new one. Change both
    /// here, never the library alone.
    const CHECKED: (u8, &str) = (
        3,
        "ccitt 0.6.0, cmap 0.1.2, font 0.6.0, interpret 0.10.0, jbig2 0.5.0, \
         jpeg2000 0.6.0, postscript 0.2.0, syntax 0.10.0",
    );

    #[test]
    fn a_new_library_needs_a_new_version() {
        let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
        let lock = std::fs::read_to_string(lock).unwrap().replace('"', "");
        let library: Vec<String> = lock
            .split("name = hayro-")
            .skip(1)
            .map(|p| p.lines().take(2).collect::<String>())
            .map(|p| p.replace("version = ", " "))
            .collect();
        assert_eq!((super::VERSION, library.join(", ").as_str()), CHECKED);
    }
}
