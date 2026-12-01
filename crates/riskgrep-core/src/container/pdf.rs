//! PDF documents. The text layer of each page, as hayro-interpret draws it, is
//! one region named by the page's number, counting from 1
//! (`statement.pdf!/page/3`). Pages with no text are not regions, and a
//! document with no text on any page is not scanned: text in images needs OCR
//! and is not read, and images are never decoded. Annotations, form fields
//! among them, are read as they are drawn, from their appearance streams; a
//! field value with no appearance, attached files, and metadata are not read.
//! An encrypted document is not read, even one that opens without a password.
//!
//! Drawing a page is bounded too: the deadline is checked every few hundred
//! device calls, and forms may nest only as deep as [`NESTING_MEMORY`] holds
//! the largest stream that often, since each level keeps its stream decoded.
//!
//! hayro has no limit on how far a stream may inflate, so before the document
//! is parsed every stream in the file is inflated here, counted, and stopped
//! at the limits: each stream within `limits.container_ratio` (past
//! [`RATIO_FLOOR`]) and [`STREAM_MAX`], all of them within [`DOCUMENT_MAX`]. A
//! document past them is not read. Every stream counts, image or not, since
//! nothing in the file stops a stream that says it is an image from being drawn
//! as a page's content.
//!
//! Panics in hayro are caught: one while the document is parsed makes it
//! unreadable, one while a page is drawn leaves that page unread. Drawing a
//! page is bounded as it goes: the deadline is checked at every clip pushed
//! (each form drawn pushes one), every string drawn, and every 256th other
//! device call; clips nest at most as deep as [`NESTING_MEMORY`] holds the
//! largest form decoded; and a document whose `Do` operators and annotations,
//! each of which may decode a form without any device call, would decode more
//! than [`FORM_WORK_MAX`] of forms is not read.

use super::{ContainerError, Extractor, Flow, Hidden, Region, Walk, RATIO_FLOOR};
use crate::classify::Source;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use hayro_interpret::font::{Glyph, GlyphRun};
use hayro_interpret::hayro_cmap::BfString;
use hayro_interpret::hayro_syntax::object::{Array, Name, Object};
use hayro_interpret::hayro_syntax::{Filter, LoadPdfError, Pdf as Document};
use hayro_interpret::kurbo::{Affine, BezPath, Rect, Shape};
use hayro_interpret::{
    interpret_page, BlendMode, CacheKey, ClipPath, Context, Device, DrawMode, DrawProps, Image,
    ImageDrawProps, InterpreterCache, InterpreterSettings, SoftMask,
};
use regex::bytes::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::LazyLock;

/// Largest file read, in bytes.
pub const FILE_MAX: u64 = 64 << 20;

/// Bytes one stream may inflate to, whatever its ratio.
pub const STREAM_MAX: u64 = 64 << 20;

/// Bytes all of a document's streams may inflate to together.
pub const DOCUMENT_MAX: u64 = 256 << 20;

/// The reason a document with no text on any page gets.
pub const NO_TEXT: &str = "pdf has no text layer (text in images is not read)";

/// Opens no encrypted document: every one, even one with an empty user
/// password, fails to open with it.
const NOT_A_PASSWORD: &str = "\u{0}riskgrep: not a password\u{0}";

/// Filter layers followed in one stream, as a filter array may name.
const LAYERS_MAX: usize = 8;

/// How far before a `stream` keyword its dictionary is looked for.
const DICT_SPAN: usize = 1 << 20;

pub struct Pdf;

pub static PDF: Pdf = Pdf;

impl Extractor for Pdf {
    fn id(&self) -> &'static str {
        "pdf"
    }

    fn version(&self) -> u32 {
        1
    }

    fn extract(
        &self,
        src: &dyn Source,
        size: u64,
        walk: &mut dyn Walk,
    ) -> Result<(), ContainerError> {
        if size > FILE_MAX {
            return Err(ContainerError(format!(
                "pdf larger than {} MiB not read",
                FILE_MAX >> 20
            )));
        }
        let data = src
            .range(0, size)
            .map_err(|_| ContainerError("pdf not readable".into()))?;
        check_streams(&data, &*walk)?;
        let doc = match catch_unwind(AssertUnwindSafe(|| {
            Document::new_with_password(data, NOT_A_PASSWORD)
        })) {
            Ok(Ok(doc)) => doc,
            Ok(Err(LoadPdfError::Decryption(_))) => {
                return Err(ContainerError("encrypted pdf not read".into()))
            }
            Ok(Err(_)) | Err(_) => return Err(ContainerError("pdf structure not readable".into())),
        };
        // Every stream once more, as the parsed document holds it: its own
        // filters and data, which a name escape, a repeated key, or a value
        // inside an object stream can hide from the first pass.
        let forms = match catch_unwind(AssertUnwindSafe(|| check_objects(&doc, &*walk))) {
            Ok(r) => r?,
            Err(_) => return Err(ContainerError("pdf structure not readable".into())),
        };
        let annotations: u64 = doc
            .pages()
            .iter()
            .map(|p| {
                p.raw()
                    .get::<Array<'_>>(b"Annots")
                    .map_or(0, |a| a.iter::<Object<'_>>().count() as u64)
            })
            .sum();
        // A `Do` or an annotation may decode a form with no device call
        // between, so the deadline cannot stop that work: bound it here.
        if forms
            .draws
            .saturating_add(annotations)
            .saturating_mul(forms.largest)
            > FORM_WORK_MAX
        {
            return Err(ContainerError(format!(
                "pdf draws forms past {} MiB of decoding",
                FORM_WORK_MAX >> 20
            )));
        }
        // Each nested form holds its stream decoded while it is drawn.
        let depth_max = u32::try_from(NESTING_MEMORY / forms.largest.max(1))
            .unwrap_or(u32::MAX)
            .clamp(4, 64);
        let pages = doc.pages();
        let n = pages.len();
        let mut cache = InterpreterCache::new();
        let mut regions = 0u64;
        for (i, page) in pages.iter().enumerate() {
            if walk.expired() {
                walk.rest((n - i) as u64);
                return Ok(());
            }
            let cap = usize::try_from(walk.bytes_left())
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let drawn = catch_unwind(AssertUnwindSafe(|| {
                let mut layer = TextLayer::new(cap, &*walk, depth_max);
                let mut ctx = Context::new(
                    Affine::IDENTITY,
                    Rect::new(-1e9, -1e9, 1e9, 1e9),
                    &cache,
                    page.xref(),
                    InterpreterSettings::default(),
                );
                interpret_page(page, &mut ctx, &mut layer);
                layer.finish()
            }));
            let name = format!("page/{}", i + 1);
            let flow = match drawn {
                Ok(text) if text.trim().is_empty() => continue,
                Ok(text) => walk.region(Region::Stored(&name), &mut text.as_bytes()),
                Err(e) if matches!(e.downcast_ref::<Halt>(), Some(Halt::Deadline)) => {
                    walk.rest((n - i) as u64);
                    return Ok(());
                }
                Err(_) => {
                    // The cache may hold state the panic left half-made.
                    cache = InterpreterCache::new();
                    let flow = walk.region(Region::Stored(&name), &mut &[][..]);
                    walk.hidden(Hidden::PagesUnreadable);
                    flow
                }
            };
            regions += 1;
            if flow == Flow::Stop {
                walk.rest((n - i - 1) as u64);
                return Ok(());
            }
        }
        if regions == 0 {
            return Err(ContainerError(NO_TEXT.into()));
        }
        Ok(())
    }
}

// Streams, counted before the document is parsed.

/// A `stream` keyword, not part of a longer word, with what may follow it
/// before the data.
static STREAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?:^|[^A-Za-z0-9_])stream[ \t]*(?:\r\n|\r|\n)?").expect("valid regex")
});

/// A name, without its slash.
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)/([^\x00\t\n\x0c\r /\[\]<>(){}%]+)").expect("valid regex"));

/// An indirect reference.
static REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)^[\x00\t\n\x0c\r ]*(\d+)[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+R")
        .expect("valid regex")
});

/// An integer.
static INT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)^[\x00\t\n\x0c\r ]*(\d+)").expect("valid regex"));

/// Filters tried on a stream whose `/Filter` cannot be found in the file
/// (a reference to an object inside an object stream).
const GUESSES: [&[u8]; 3] = [b"FlateDecode", b"LZWDecode", b"RunLengthDecode"];

/// Decoded form streams held at once while forms nest, which sets how deep
/// they may nest: four of the largest stream at least, 64 at most.
const NESTING_MEMORY: u64 = 256 << 20;

/// Bytes of forms the `Do` operators and annotations of a document may
/// decode, counting the largest form for each.
const FORM_WORK_MAX: u64 = 1 << 30;

/// A `Do` operator.
static DO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?:^|[\x00\t\n\x0c\r ])Do(?:[\x00\t\n\x0c\r /\[<(%]|$)").expect("valid regex")
});

/// What drawing a document's forms may cost.
struct Forms {
    /// The most bytes one form (appearance streams included) decodes to.
    largest: u64,
    /// `Do` operators in the content and form streams.
    draws: u64,
}

/// Object definitions indexed at most, which bounds the index's memory.
const OBJECTS_MAX: usize = 200_000;

/// A reference anywhere in a value.
static ANY_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)\d+[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R").expect("valid regex")
});

/// An object's number and generation, before `obj`.
static OBJ: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?:^|[^0-9])(\d+)[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+obj")
        .expect("valid regex")
});

/// Every object defined in the file, by number and generation, with what
/// follows each definition's `obj`; an updated file defines some twice.
fn index_objects(data: &[u8]) -> HashMap<(u32, u32), Vec<&[u8]>> {
    let mut objects: HashMap<(u32, u32), Vec<&[u8]>> = HashMap::new();
    for (k, c) in OBJ.captures_iter(data).enumerate() {
        // Past this many, an object is not found and is taken at its worst.
        if k >= OBJECTS_MAX {
            break;
        }
        let num = |i: usize| std::str::from_utf8(&c[i]).ok()?.parse::<u32>().ok();
        if let (Some(n), Some(g)) = (num(1), num(2)) {
            let end = c.get(0).map_or(0, |m| m.end());
            objects.entry((n, g)).or_default().push(&data[end..]);
        }
    }
    objects
}

/// Inflate every stream in `data` as its filters may ask, within the limits.
/// What cannot be resolved is taken at its worst: every guessed filter, and
/// data running to the end of the file.
fn check_streams(data: &[u8], walk: &dyn Walk) -> Result<(), ContainerError> {
    let ratio = walk.stream_limits().ratio;
    let objects = index_objects(data);
    let mut total = 0u64;
    for m in STREAM.find_iter(data) {
        if walk.expired() {
            return Err(ContainerError("timeout".into()));
        }
        let keyword = m.start() + usize::from(!data[m.start()..].starts_with(b"stream"));
        let rest = &data[m.end()..];
        let dict = dictionary(data, keyword);
        let by_keyword = find(rest, b"endstream").unwrap_or(rest.len());
        let mut declared = 0;
        for v in dict.map(|d| entries(d, b"Length")).unwrap_or_default() {
            match resolve(&objects, v) {
                Some(values) => {
                    declared = values
                        .iter()
                        .filter_map(|v| int(v))
                        .fold(declared, usize::max);
                }
                None => declared = rest.len(),
            }
        }
        let encoded = by_keyword.max(declared.min(rest.len()));
        let mut chains: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        for v in dict.map(|d| entries(d, b"Filter")).unwrap_or_default() {
            match resolve(&objects, v) {
                Some(values) => {
                    for v in values {
                        chains.push(names(v));
                        // An array of references names filters this pass
                        // does not follow.
                        if ANY_REF.is_match(v) {
                            chains.extend(GUESSES.iter().map(|g| vec![g.to_vec()]));
                        }
                    }
                }
                None => chains.extend(GUESSES.iter().map(|g| vec![g.to_vec()])),
            }
        }
        total = total.saturating_add(count(chains, rest, encoded, ratio, walk)?);
        if total > DOCUMENT_MAX {
            return Err(over_document());
        }
    }
    Ok(())
}

/// Inflate every stream of the parsed document with its own filters and data,
/// then size its forms and count the `Do` operators that draw them.
fn check_objects(doc: &Document, walk: &dyn Walk) -> Result<Forms, ContainerError> {
    let ratio = walk.stream_limits().ratio;
    let mut total = 0u64;
    let mut forms = Forms {
        largest: 0,
        draws: 0,
    };
    for object in doc.objects() {
        if walk.expired() {
            return Err(ContainerError("timeout".into()));
        }
        let Object::Stream(stream) = object else {
            continue;
        };
        let chain: Vec<Vec<u8>> = stream
            .filters()
            .iter()
            .map(|f| filter_name(*f).to_vec())
            .collect();
        let raw = stream.raw_data();
        let n = count(vec![chain], &raw, raw.len(), ratio, walk)?;
        total = total.saturating_add(n);
        if total > DOCUMENT_MAX {
            return Err(over_document());
        }
        let dict = stream.dict();
        let subtype = dict.get::<Name<'_>>(b"Subtype");
        let form = subtype.as_ref().is_some_and(|t| t.as_ref() == b"Form");
        if form {
            forms.largest = forms.largest.max(n);
        }
        // Content streams have no type; forms are the other streams drawn.
        let drawn = form || (subtype.is_none() && !dict.contains_key(b"Type"));
        if drawn {
            // Within the limits just checked, so decoding it is bounded.
            if let Ok(data) = stream.decoded_data() {
                forms.draws += DO.find_iter(&data).count() as u64;
            }
        }
    }
    Ok(forms)
}

fn filter_name(f: Filter) -> &'static [u8] {
    match f {
        Filter::AsciiHexDecode => b"ASCIIHexDecode",
        Filter::Ascii85Decode => b"ASCII85Decode",
        Filter::LzwDecode => b"LZWDecode",
        Filter::FlateDecode => b"FlateDecode",
        Filter::RunLengthDecode => b"RunLengthDecode",
        // Image filters and encryption: decoding stops there.
        _ => b"",
    }
}

fn over_document() -> ContainerError {
    ContainerError(format!(
        "pdf streams inflate past {} MiB",
        DOCUMENT_MAX >> 20
    ))
}

/// The most bytes one stream inflates to under any of `chains`, or the
/// reason it is refused.
fn count(
    mut chains: Vec<Vec<Vec<u8>>>,
    data: &[u8],
    encoded: usize,
    ratio: u64,
    walk: &dyn Walk,
) -> Result<u64, ContainerError> {
    let cap = (encoded as u64)
        .saturating_mul(ratio)
        .clamp(RATIO_FLOOR, STREAM_MAX);
    chains.sort();
    chains.dedup();
    // No filters guesses Flate from the data; a declared Flate already reads it.
    let flate = |c: &Vec<Vec<u8>>| c.first().is_some_and(|f| f == b"FlateDecode" || f == b"Fl");
    if chains.iter().any(flate) {
        chains.retain(|c| !c.is_empty());
    }
    let mut most = 0u64;
    for chain in &chains {
        if walk.expired() {
            return Err(ContainerError("timeout".into()));
        }
        match decode_chain(chain, data, encoded, cap) {
            Some(n) => most = most.max(n),
            None if cap == STREAM_MAX => {
                return Err(ContainerError(format!(
                    "pdf stream inflates past {} MiB",
                    STREAM_MAX >> 20
                )))
            }
            None => {
                return Err(ContainerError(
                    "pdf stream inflates past limits.container_ratio".into(),
                ))
            }
        }
    }
    Ok(most)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The dictionary just before the `stream` keyword at `keyword`, between
/// its `<<` and `>>`.
fn dictionary(data: &[u8], keyword: usize) -> Option<&[u8]> {
    let from = keyword.saturating_sub(DICT_SPAN);
    let before = &data[from..keyword];
    let end = before
        .iter()
        .rposition(|b| !b.is_ascii_whitespace() && *b != 0)?;
    if end == 0 || &before[end - 1..=end] != b">>" {
        return None;
    }
    // Back to the matching `<<`; strings holding `<<` or `>>` can mislead
    // this, which only changes which filters are tried.
    let mut depth = 0usize;
    let mut i = end + 1;
    while i >= 2 {
        match &before[i - 2..i] {
            b">>" => {
                depth += 1;
                i -= 2;
            }
            b"<<" => {
                depth -= 1;
                if depth == 0 {
                    return Some(&before[i..end - 1]);
                }
                i -= 2;
            }
            _ => i -= 1,
        }
    }
    None
}

/// The values of the top-level key `key` in a dictionary's inside, as written
/// (a key may repeat), each running to the end of the dictionary.
fn entries<'a>(dict: &'a [u8], key: &[u8]) -> Vec<&'a [u8]> {
    let mut found = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < dict.len() {
        match dict[i] {
            b'(' => i = skip_string(dict, i),
            b'%' => {
                while i < dict.len() && dict[i] != b'\n' && dict[i] != b'\r' {
                    i += 1;
                }
            }
            b'<' if dict.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if dict.get(i + 1) == Some(&b'>') => {
                depth = depth.saturating_sub(1);
                i += 2;
            }
            b'/' if depth == 0 => {
                let Some(m) = NAME.find_at(dict, i).filter(|m| m.start() == i) else {
                    // An empty name.
                    i += 1;
                    continue;
                };
                i = m.end();
                if decode_name(&dict[m.start() + 1..m.end()]) == key {
                    found.push(&dict[i..]);
                }
                // Skip the value, so a name inside it is never taken for a key.
                i = skip_value(dict, i);
            }
            _ => i += 1,
        }
    }
    found
}

/// The index just past the literal string starting at `i`.
fn skip_string(s: &[u8], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    s.len()
}

/// The index just past the value starting at or after `i`.
fn skip_value(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let Some(&c) = s.get(i) else { return i };
    match c {
        b'(' => skip_string(s, i),
        b'[' | b'<' => {
            let (open, close) = if c == b'[' {
                (b'[', b']')
            } else {
                (b'<', b'>')
            };
            let mut depth = 0usize;
            while i < s.len() {
                if s[i] == b'(' {
                    i = skip_string(s, i);
                    continue;
                }
                if s[i] == open {
                    depth += 1;
                } else if s[i] == close {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                i += 1;
            }
            i
        }
        b'/' => NAME.find_at(s, i).map_or(i + 1, |m| m.end()),
        _ => {
            if let Some(m) = REF.find(&s[i..]) {
                return i + m.end();
            }
            while i < s.len() && !s[i].is_ascii_whitespace() && !b"/[<(".contains(&s[i]) {
                i += 1;
            }
            i
        }
    }
}

/// A value as written, or every definition of the object an indirect
/// reference names; `None` for a reference to an object not in the file.
fn resolve<'a>(
    objects: &HashMap<(u32, u32), Vec<&'a [u8]>>,
    value: &'a [u8],
) -> Option<Vec<&'a [u8]>> {
    let Some(c) = REF.captures(value) else {
        return Some(vec![&value[..skip_value(value, 0)]]);
    };
    let num = |i: usize| std::str::from_utf8(&c[i]).ok()?.parse::<u32>().ok();
    let defs = objects.get(&(num(1)?, num(2)?))?;
    Some(defs.iter().map(|d| &d[..skip_value(d, 0)]).collect())
}

fn int(value: &[u8]) -> Option<usize> {
    let c = INT.captures(value)?;
    std::str::from_utf8(&c[1]).ok()?.parse().ok()
}

/// The names in a value, with `#xx` escapes decoded.
fn names(value: &[u8]) -> Vec<Vec<u8>> {
    NAME.captures_iter(value)
        .map(|c| decode_name(&c[1]))
        .collect()
}

/// A name with its `#xx` escapes decoded, as PDF readers decode them.
fn decode_name(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let hex = raw
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (raw[i], hex) {
            (b'#', Some(b)) => {
                out.push(b);
                i += 3;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// The most bytes any step of decoding `data` with `filters` produces, then
/// inflating while the result looks like a zlib stream, or `None` past `cap`.
/// Filters that end at a marker or the end of their data read up to `encoded`
/// bytes; inflating reads to the end of `data`, since a deflate stream ends by
/// itself however much the file says it holds. Every declared filter is
/// followed; only the guessed zlib layers after them are limited.
fn decode_chain(filters: &[Vec<u8>], data: &[u8], encoded: usize, cap: u64) -> Option<u64> {
    let mut cur: Cow<[u8]> = Cow::Borrowed(data);
    let mut first = true;
    let mut most = 0u64;
    let mut guessed = 0;
    let mut steps = filters.iter().map(Vec::as_slice);
    loop {
        let step = match steps.next() {
            Some(s) => s,
            None if guessed < LAYERS_MAX && looks_like_zlib(&cur) => {
                guessed += 1;
                b"FlateDecode".as_slice()
            }
            None => break,
        };
        let input: &[u8] = if first && step != b"FlateDecode" && step != b"Fl" {
            &cur[..encoded.min(cur.len())]
        } else {
            &cur
        };
        let mut out = Vec::new();
        let over = match step {
            b"FlateDecode" | b"Fl" => {
                let span = if first {
                    encoded.min(input.len())
                } else {
                    input.len()
                };
                inflate(input, span, cap, &mut out)
            }
            b"LZWDecode" | b"LZW" => {
                // Early change is a decode parameter; count the larger.
                let mut late = Vec::new();
                let over = lzw(input, cap, &mut out, true) | lzw(input, cap, &mut late, false);
                if late.len() > out.len() {
                    out = late;
                }
                over
            }
            b"RunLengthDecode" | b"RL" => run_length(input, cap, &mut out),
            b"ASCIIHexDecode" | b"AHx" => {
                ascii_hex(input, &mut out);
                false
            }
            b"ASCII85Decode" | b"A85" => {
                ascii_85(input, &mut out);
                false
            }
            // Image filters, which content is never decoded with, and
            // filters hayro does not know.
            _ => break,
        };
        if over {
            return None;
        }
        most = most.max(out.len() as u64);
        cur = Cow::Owned(out);
        first = false;
    }
    Some(most)
}

fn looks_like_zlib(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] & 0x0F == 8 && (u16::from(b[0]) << 8 | u16::from(b[1])) % 31 == 0
}

/// Most bytes deflate can produce from one byte of input.
const DEFLATE_RATIO: u64 = 1032;

/// Bytes read from a decoder at a time; a read that fails drops at most this.
const CHUNK: usize = 16 << 10;

/// Read `r` into `out` a chunk at a time, stopping past `cap` bytes.
fn read_capped(r: &mut impl Read, cap: u64, out: &mut Vec<u8>) -> Option<std::io::Error> {
    let mut buf = vec![0u8; CHUNK];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() as u64 > cap {
                    return None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Some(e),
        }
    }
}

/// Inflate `input` into `out`, as a zlib stream or else raw deflate. True when
/// it would produce more than `cap` bytes. hayro's decoder goes on past a
/// stored block whose length check fails, and flate2 reports that failure in
/// the same words as any other, so a stream that fails before its first
/// `span` bytes are used is counted as if the rest inflated at deflate's
/// largest ratio, plus the chunk the failure dropped.
fn inflate(input: &[u8], span: usize, cap: u64, out: &mut Vec<u8>) -> bool {
    let mut z = ZlibDecoder::new(input);
    let mut failed = read_capped(&mut z, cap, out);
    let mut used = z.total_in();
    if out.is_empty() {
        let mut d = DeflateDecoder::new(input);
        failed = read_capped(&mut d, cap, out);
        used = d.total_in();
    }
    // The zlib trailer and slack for a decoder that reads ahead.
    let left = (span as u64).saturating_sub(used).saturating_sub(16);
    let worst = match failed {
        None => 0,
        Some(_) => left.saturating_mul(DEFLATE_RATIO) + CHUNK as u64,
    };
    out.len() as u64 + worst > cap
}

/// LZW, with early change (as PDF writes it by default) or without.
fn lzw(input: &[u8], cap: u64, out: &mut Vec<u8>, early: bool) -> bool {
    const NONE: u16 = u16::MAX;
    let reset = || -> Vec<(u16, u8)> {
        let mut t: Vec<(u16, u8)> = (0..=255u8).map(|b| (NONE, b)).collect();
        t.extend([(NONE, 0), (NONE, 0)]);
        t
    };
    let mut table = reset();
    let (mut acc, mut nbits, mut width, mut pos) = (0u32, 0u32, 9u32, 0usize);
    let mut prev: Option<u16> = None;
    let mut s = Vec::new();
    loop {
        while nbits < width {
            let Some(&b) = input.get(pos) else {
                return false;
            };
            acc = (acc << 8) | u32::from(b);
            pos += 1;
            nbits += 8;
        }
        let code = ((acc >> (nbits - width)) & ((1 << width) - 1)) as u16;
        nbits -= width;
        acc &= (1 << nbits) - 1;
        match code {
            256 => {
                table = reset();
                width = 9;
                prev = None;
                continue;
            }
            257 => return false,
            _ => {}
        }
        let string_of = |c: u16, s: &mut Vec<u8>| {
            s.clear();
            let mut c = c;
            loop {
                let (p, b) = table[usize::from(c)];
                s.push(b);
                if p == NONE {
                    break;
                }
                c = p;
            }
            s.reverse();
        };
        if usize::from(code) < table.len() {
            string_of(code, &mut s);
        } else if usize::from(code) == table.len() {
            let Some(p) = prev else { return false };
            string_of(p, &mut s);
            s.push(s[0]);
        } else {
            return false;
        }
        if (out.len() + s.len()) as u64 > cap {
            return true;
        }
        out.extend_from_slice(&s);
        if let Some(p) = prev {
            if table.len() < 4096 {
                table.push((p, s[0]));
            }
        }
        prev = Some(code);
        if table.len() + usize::from(early) >= 1 << width && width < 12 {
            width += 1;
        }
    }
}

fn run_length(input: &[u8], cap: u64, out: &mut Vec<u8>) -> bool {
    let mut i = 0;
    while let Some(&l) = input.get(i) {
        i += 1;
        if l == 128 {
            break;
        }
        let n = if l < 128 {
            usize::from(l) + 1
        } else {
            257 - usize::from(l)
        };
        if (out.len() + n) as u64 > cap {
            return true;
        }
        if l < 128 {
            let end = (i + n).min(input.len());
            out.extend_from_slice(&input[i..end]);
            i = end;
        } else {
            let Some(&b) = input.get(i) else { break };
            i += 1;
            out.resize(out.len() + n, b);
        }
    }
    false
}

fn ascii_hex(input: &[u8], out: &mut Vec<u8>) {
    let mut high = None;
    for &b in input {
        if b == b'>' {
            break;
        }
        let Some(v) = (b as char).to_digit(16) else {
            continue;
        };
        let v = v as u8;
        match high.take() {
            None => high = Some(v),
            Some(h) => out.push(h << 4 | v),
        }
    }
    if let Some(h) = high {
        out.push(h << 4);
    }
}

fn ascii_85(input: &[u8], out: &mut Vec<u8>) {
    let mut group = [0u8; 5];
    let mut n = 0;
    let word = |g: &[u8; 5]| g.iter().fold(0u64, |a, &d| a * 85 + u64::from(d)) as u32;
    for &b in input {
        match b {
            b'~' => break,
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[n] = b - b'!';
                n += 1;
                if n == 5 {
                    out.extend_from_slice(&word(&group).to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
    }
    if n > 1 {
        group[n..].fill(84);
        out.extend_from_slice(&word(&group).to_be_bytes()[..n - 1]);
    }
}

// The text layer.

/// The last glyph drawn: where, how big, and what it stands for.
struct Placed {
    x: f64,
    y: f64,
    /// Unit vector along the baseline.
    dir: (f64, f64),
    /// The em in device units.
    em: f64,
    key: u128,
    /// Where the glyph's ink ends along the baseline, in ems; unknown for a
    /// Type 3 glyph.
    ink: Option<f64>,
    run: u32,
    space: bool,
}

/// A device that writes the text glyphs stand for as they are drawn: a line
/// feed where the line changes, and a space where the gap after a glyph is
/// wider than its advance. A glyph's advance is the smallest step seen after
/// it inside one string so far, or else where its ink ends plus a margin. Only
/// the last glyph is kept, so memory grows with the text alone.
struct TextLayer<'w> {
    out: String,
    walk: &'w dyn Walk,
    /// Device calls so far, for checking the deadline every so often.
    work: u32,
    /// Clips pushed and not popped; each nested form pushes one.
    depth: u32,
    depth_max: u32,
    /// A hash of the last run drawn filled (each glyph's code and place), so
    /// the stroke of the same run in render modes 2 and 6 is not read twice.
    filled: Option<u64>,
    cap: usize,
    run: u32,
    last: Option<Placed>,
    step: HashMap<u128, f64>,
    ink: HashMap<u128, f64>,
}

/// Why drawing a page was cut short, carried by the unwind (which, from
/// `resume_unwind`, prints nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Halt {
    Deadline,
    /// Forms nested deeper than the memory for their streams allows.
    Depth,
}

impl<'w> TextLayer<'w> {
    fn new(cap: usize, walk: &'w dyn Walk, depth_max: u32) -> Self {
        TextLayer {
            out: String::new(),
            walk,
            work: 0,
            depth: 0,
            depth_max,
            filled: None,
            cap,
            run: 0,
            last: None,
            step: HashMap::new(),
            ink: HashMap::new(),
        }
    }

    /// Stop drawing once the deadline has passed.
    fn check(&self) {
        if self.walk.expired() {
            std::panic::resume_unwind(Box::new(Halt::Deadline));
        }
    }

    /// Count a device call, checking the deadline every 256th.
    fn tick(&mut self) {
        self.work = self.work.wrapping_add(1);
        if self.work.is_multiple_of(256) {
            self.check();
        }
    }

    fn finish(self) -> String {
        self.out
    }

    /// What goes between the last glyph and `g`, learning from the step.
    fn separate(&mut self, g: &Placed) {
        let Some(p) = &self.last else { return };
        match offset(p, g) {
            None => self.out.push('\n'),
            Some((along, across)) if across.abs() > 0.5 || along < -0.5 => self.out.push('\n'),
            Some((along, across)) => {
                let ink = p.ink.map_or(0.5, |e| e + 0.08);
                let advance = self.step.get(&p.key).map_or(ink, |s| s.min(ink));
                if along - advance > 0.15 && !p.space && !g.space {
                    self.out.push(' ');
                }
                if p.run == g.run && across.abs() < 0.1 && along > 0.0 {
                    let s = self.step.entry(p.key).or_insert(along);
                    *s = s.min(along);
                }
            }
        }
    }
}

/// Where `g` sits from `p`, along `p`'s baseline and across it, in `p`'s ems;
/// `None` when they run in different directions or have no size.
fn offset(p: &Placed, g: &Placed) -> Option<(f64, f64)> {
    if p.em <= 0.0 || g.em <= 0.0 || p.dir.0 * g.dir.0 + p.dir.1 * g.dir.1 < 0.99 {
        return None;
    }
    let (dx, dy) = (g.x - p.x, g.y - p.y);
    let along = (dx * p.dir.0 + dy * p.dir.1) / p.em;
    let across = (dy * p.dir.0 - dx * p.dir.1) / p.em;
    Some((along, across))
}

/// Where a glyph outline's ink ends, in ems (outlines are 1000 units to the em).
fn ink_end(path: &BezPath) -> f64 {
    let r = path.bounding_box();
    if r.x1.is_finite() {
        (r.x1 / 1000.0).max(0.0)
    } else {
        0.0
    }
}

impl<'a> Device<'a> for TextLayer<'_> {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {
        self.tick();
    }
    fn push_clip_path(&mut self, _: &ClipPath) {
        self.check();
        self.depth += 1;
        if self.depth > self.depth_max {
            std::panic::resume_unwind(Box::new(Halt::Depth));
        }
    }
    fn push_transparency_group(&mut self, _: f32, _: Option<SoftMask<'a>>, _: BlendMode) {
        self.tick();
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {
        self.tick();
    }
    fn pop_clip(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
    fn pop_transparency_group(&mut self) {}

    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        self.check();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for g in run.glyphs() {
            std::hash::Hash::hash(&g.char_code(), &mut h);
            for c in (props.transform * g.transform()).as_coeffs() {
                std::hash::Hash::hash(&c.to_bits(), &mut h);
            }
        }
        let print = std::hash::Hasher::finish(&h);
        match mode {
            DrawMode::Stroke(_) if self.filled == Some(print) => {
                self.filled = None;
                return;
            }
            DrawMode::Fill(_) => self.filled = Some(print),
            _ => self.filled = None,
        }
        self.run += 1;
        for g in run.glyphs() {
            self.tick();
            if self.out.len() > self.cap {
                return;
            }
            let [a, b, _, _, x, y] = (props.transform * g.transform()).as_coeffs();
            let scale = a.hypot(b);
            let (key, ink) = match &**g {
                Glyph::Outline(o) => {
                    let key = o.identifier().cache_key();
                    let ink = *self.ink.entry(key).or_insert_with(|| ink_end(&o.outline()));
                    (key, Some(ink))
                }
                Glyph::Type3(t) => (CacheKey::cache_key(&**t), None),
            };
            let text: Cow<str> = match g.as_unicode() {
                Some(BfString::Char(c)) => Cow::Owned(c.to_string()),
                Some(BfString::String(s)) => Cow::Owned(s.to_string()),
                None => Cow::Borrowed("\u{FFFD}"),
            };
            let placed = Placed {
                x,
                y,
                dir: if scale > 0.0 {
                    (a / scale, b / scale)
                } else {
                    (1.0, 0.0)
                },
                em: scale * 1000.0,
                key,
                ink,
                run: self.run,
                space: text.chars().all(char::is_whitespace),
            };
            self.separate(&placed);
            self.out.push_str(&text);
            self.last = Some(placed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzw_decodes_the_example_in_the_pdf_reference() {
        let mut out = Vec::new();
        let input = [0x80, 0x0B, 0x60, 0x50, 0x22, 0x0C, 0x0C, 0x85, 0x01];
        assert!(!lzw(&input, 1 << 20, &mut out, true));
        assert_eq!(out, b"-----A---B");
        out.clear();
        assert!(lzw(&input, 4, &mut out, true), "past the cap");
    }

    #[test]
    fn run_length_and_ascii_filters_decode() {
        let mut out = Vec::new();
        assert!(!run_length(
            &[2, b'a', b'b', b'c', 254, b'x', 128],
            100,
            &mut out
        ));
        assert_eq!(out, b"abcxxx");
        out.clear();
        ascii_hex(b"41 42 4>", &mut out);
        assert_eq!(out, b"AB@");
        out.clear();
        ascii_85(b"87cURD]j7BEbo80~>", &mut out);
        assert_eq!(out, b"Hello world!");
    }

    #[test]
    fn only_top_level_keys_are_read_from_a_dictionary_with_escapes_and_repeats() {
        let d = b" / /Length 5 /DecodeParms << /Filter /Decoy >> /Fil#74er [/AHx /Fl#61teDecode] /Filter /LZW ";
        let lengths = entries(d, b"Length");
        assert_eq!(lengths.len(), 1);
        assert_eq!(int(lengths[0]), Some(5));
        let filters = entries(d, b"Filter");
        assert_eq!(filters.len(), 2);
        let first = &filters[0][..skip_value(filters[0], 0)];
        assert_eq!(names(first), vec![b"AHx".to_vec(), b"FlateDecode".to_vec()]);
        assert!(entries(b" /Length 5 /X << /Filter /FlateDecode >> ", b"Filter").is_empty());
    }

    #[test]
    fn a_reference_resolves_to_every_definition_and_a_missing_one_to_none() {
        let data = b"7 0 obj [/LZWDecode] endobj 7 0 obj /FlateDecode endobj";
        let objects = index_objects(data);
        let defs = resolve(&objects, b" 7 0 R").unwrap();
        assert_eq!(defs.len(), 2);
        assert_eq!(names(defs[0]), vec![b"LZWDecode".to_vec()]);
        assert_eq!(resolve(&objects, b" 8 0 R"), None);
    }

    #[test]
    fn a_long_declared_chain_is_followed_to_its_end() {
        use flate2::write::ZlibEncoder;
        use std::io::Write;
        let mut data = vec![b' '; 4 << 20];
        for _ in 0..10 {
            let mut e = ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(&data).unwrap();
            data = e.finish().unwrap();
        }
        let chain = vec![b"FlateDecode".to_vec(); 10];
        assert_eq!(decode_chain(&chain, &data, data.len(), 1 << 20), None);
    }

    #[test]
    fn a_flate_stream_that_fails_early_is_counted_at_its_worst() {
        // A stored block whose length check fails, then data hayro's decoder
        // would go on reading.
        let mut data = vec![0x78, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00];
        data.resize(64 << 10, b'A');
        let mut out = Vec::new();
        assert!(inflate(&data, data.len(), 1 << 20, &mut out));
        // A whole stream with a bad checksum at its end is counted as read.
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut e, &[b' '; 4096]).unwrap();
        let mut whole = e.finish().unwrap();
        let last = whole.len() - 1;
        whole[last] ^= 0xFF;
        out.clear();
        assert!(!inflate(&whole, whole.len(), 1 << 20, &mut out));
    }

    #[test]
    fn a_flate_stream_with_a_bad_block_type_is_also_counted_at_its_worst() {
        // flate2 words this failure as it does a stored block's, so it cannot
        // be told from one that hayro would read past.
        let mut data = vec![0x78, 0x01, 0x07];
        data.resize(64 << 10, b'A');
        let mut out = Vec::new();
        assert!(inflate(&data, data.len(), 1 << 20, &mut out));
        let small = [0x78, 0x01, 0x07];
        out.clear();
        assert!(!inflate(&small, small.len(), 1 << 20, &mut out));
    }
}
