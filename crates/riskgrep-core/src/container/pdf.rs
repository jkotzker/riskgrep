//! PDF documents. The text of each page is one region named by the page's
//! number, counting from 1 (`statement.pdf!/page/3`). A page with no text is
//! no region, and a document with no text on any page is not scanned: text in
//! images needs OCR and is not read. Beside pages with text, those that show
//! only images count as members that were not read.
//!
//! The values of form fields that no page shows are a region too (`form`), and
//! attached files count as members that were not read.
//!
//! The text is read by a helper program, in a process of its own with limits
//! on its time and memory (see [`crate::pdf`]). Pages it read before it failed
//! are scanned, and the rest are reported as not read.

use super::{Cause, ContainerError, Extractor, Flow, Hidden, MemberMeta, NotRead, Region, Walk};
use crate::classify::{pdf_header, Source};
use crate::pdf::client::{self, End, Limits, Page};
use crate::pdf::{flag, Refusal, VERSION};
use std::io;
use std::time::Instant;

/// Largest document read, in bytes. The helper holds it in memory.
pub const FILE_MAX: u64 = 256 << 20;

/// Heap the helper may use, the document included.
pub const HEAP_MAX: u64 = 512 << 20;

const NOT_READABLE: &str = "pdf structure not readable";

/// The reason a document whose structure gives no page gets.
const NO_PAGE: &str = "pdf has no readable page";

/// The reason a document with no text on any page gets.
pub const NO_TEXT: &str = "pdf has no text layer (text in images is not read)";

/// The reason a document gets when it has no text that could be read, and
/// something of it could not.
pub const NOTHING_READ: &str = "pdf content missing or damaged";

/// What each flag of a page leaves out of it.
const LEFT_OUT: [(u8, Hidden); 7] = [
    (flag::UNMAPPED, Hidden::TextUnmapped),
    (flag::MISSING, Hidden::TextNotRead),
    (flag::DAMAGED, Hidden::Damaged),
    (flag::ABSENT, Hidden::ContentMissing),
    (flag::STOPPED, Hidden::ContentNotRead),
    (flag::UNNAMED, Hidden::TextFontUnnamed),
    (flag::CAPPED, Hidden::TextRepeated),
];

pub struct Pdf;

pub static PDF: Pdf = Pdf;

/// A PDF whose header is not at the start of the file.
pub struct Inside;

pub static INSIDE: Inside = Inside;

impl Extractor for Inside {
    fn id(&self) -> &'static str {
        PDF.id()
    }

    fn version(&self) -> u32 {
        PDF.version()
    }

    fn slow(&self) -> bool {
        PDF.slow()
    }

    fn guess(&self) -> bool {
        true
    }

    /// Read from the header on. The library finds the objects by itself when
    /// the offsets in the document count what is ahead of it.
    fn extract(
        &self,
        src: &dyn Source,
        size: u64,
        walk: &mut dyn Walk,
    ) -> Result<(), ContainerError> {
        let at = pdf_header(src, size).ok_or(ContainerError(NOT_READABLE.into()))?;
        PDF.extract(&From { src, at }, size - at, walk)
    }
}

/// `src` without its first `at` bytes.
struct From<'a> {
    src: &'a dyn Source,
    at: u64,
}

impl Source for From<'_> {
    fn range(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        self.src.range(self.at.saturating_add(offset), len)
    }

    fn lent(&self, offset: u64, len: u64) -> Option<&[u8]> {
        self.src.lent(self.at.saturating_add(offset), len)
    }
}

impl Extractor for Pdf {
    fn id(&self) -> &'static str {
        "pdf"
    }

    fn version(&self) -> u32 {
        VERSION.into()
    }

    /// A small document can keep its reader busy for ever.
    fn slow(&self) -> bool {
        true
    }

    fn extract(
        &self,
        src: &dyn Source,
        size: u64,
        walk: &mut dyn Walk,
    ) -> Result<(), ContainerError> {
        if size > FILE_MAX {
            let mib = FILE_MAX >> 20;
            return Err(ContainerError(format!("pdf over {mib} MiB not read")));
        }
        // Half of the time left: the text read still has to be scanned, as do
        // the other members of an archive the document is in.
        let now = Instant::now();
        let limits = Limits {
            heap: HEAP_MAX,
            // One byte more than fits, so that pages after a text that just
            // fits are still read, and found to be empty or too much.
            text: walk.bytes_left().saturating_add(1),
            deadline: now + walk.deadline().saturating_duration_since(now) / 2,
        };
        let answer = client::read(src, size, limits);
        let why = match answer.end {
            End::Done if answer.besides.pages == 0 => Some(NO_PAGE),
            End::Done => None,
            End::Refused(Refusal::Encrypted) => Some("pdf is encrypted"),
            End::Refused(Refusal::Structure) => Some(NOT_READABLE),
            End::Failed(fault) => Some(fault.reason()),
        };
        let has_text = |page: &Page| matches!(page, Page::Text(at, _) if !answer.text(at).trim_ascii().is_empty());
        let besides = &answer.besides;
        if besides.text.is_empty() && !answer.pages.iter().any(has_text) {
            let no_text = |p: &Page| matches!(p, Page::Empty | Page::Text(_, flag::IMAGES));
            let whole = besides.missing == 0 && answer.pages.iter().all(no_text);
            let none = if whole { NO_TEXT } else { NOTHING_READ };
            return Err(ContainerError(why.unwrap_or(none).into()));
        }
        let total = u64::from(besides.pages);
        let mut left = total;
        let mut stopped = false;
        // Pages that show only images, and the first.
        let (mut images, mut first) = (0, 0);
        for (page, n) in answer.pages.iter().zip(1u64..) {
            let name = format!("page/{n}");
            let flow = match page {
                Page::Empty => continue,
                Page::Text(_, flag::IMAGES) => {
                    images += 1;
                    if images == 1 {
                        first = n;
                    }
                    continue;
                }
                Page::Failed => walk.not_read(
                    MemberMeta {
                        name,
                        declared_size: None,
                        compressed_size: None,
                    },
                    NotRead::Corrupt,
                ),
                Page::Text(at, flags) => {
                    let flow = walk.region(Region::Stored(&name), &mut answer.text(at));
                    for (flag, what) in LEFT_OUT {
                        if flags & flag != 0 {
                            walk.hidden(what);
                        }
                    }
                    flow
                }
            };
            left = total - n;
            if flow == Flow::Stop {
                stopped = true;
                break;
            }
        }
        if stopped {
            walk.rest(left + u64::from(!besides.text.is_empty()));
        } else {
            // Without a reason the text limit was reached, or no page is left.
            let cause = match why {
                Some(why) => Cause::Scan(why.into()),
                None => Cause::Limit("limits.container_bytes".into()),
            };
            walk.rest_because(total - answer.pages.len() as u64, cause);
            if !besides.text.is_empty() {
                // Nothing is offered after this, whatever the walk answers.
                walk.region(Region::Stored("form"), &mut answer.text(&besides.text));
            }
        }
        let shown = match images {
            1 => format!("page {first} shows only images"),
            n => format!("{n} pages show only images, page {first} the first"),
        };
        for (n, why) in [
            (images, format!("{shown}; text in images is not read")),
            (
                besides.missing.into(),
                "page missing from the document".into(),
            ),
            (besides.attached.into(), "attached file".into()),
        ] {
            walk.rest_because(n, Cause::Scan(why));
        }
        Ok(())
    }
}
