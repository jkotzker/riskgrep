//! What of a document is not drawn text: its content streams before they are
//! read, and what it holds besides its pages.
//!
//! The library passes over a stream that is cut or missing as if it ended
//! there. Each function here that gives content says what is wrong with it in
//! [`super::flag`]s.

use super::flag;
use super::helper::Document;
use hayro_interpret::hayro_syntax::object::{
    Array, Dict, MaybeRef, Name, Object, ObjectIdentifier, Stream,
};
use hayro_interpret::hayro_syntax::page::Page;
use hayro_interpret::hayro_syntax::xref::XRef;
use hayro_interpret::hayro_syntax::{Filter, Pdf};
use std::borrow::Cow;
use std::collections::HashSet;

/// How far up a field's ancestors are looked at.
const ANCESTORS_MAX: usize = 64;

/// The page's own content stream, its parts joined.
pub fn of_page(page: &Page<'_>) -> (Vec<u8>, u8) {
    let key = b"Contents";
    let raw = page.raw();
    match raw.get::<Object<'_>>(key) {
        Some(Object::Stream(s)) => decode(&s),
        Some(Object::Array(parts)) => {
            let (mut data, mut flags) = (Vec::new(), 0);
            for part in parts.raw_iter() {
                match resolve(part, page.xref()) {
                    Some(Object::Stream(s)) => {
                        let (part, more) = decode(&s);
                        data.extend_from_slice(&part);
                        data.push(b' ');
                        flags |= more;
                    }
                    _ => flags |= flag::ABSENT,
                }
            }
            (data, flags)
        }
        _ if raw.get_ref(key).is_some() => (Vec::new(), flag::ABSENT),
        _ => (Vec::new(), 0),
    }
}

fn resolve<'a>(object: MaybeRef<Object<'a>>, xref: &'a XRef) -> Option<Object<'a>> {
    match object {
        MaybeRef::Ref(id) => xref.get(id.into()),
        MaybeRef::NotRef(object) => Some(object),
    }
}

/// The data of a content stream.
pub fn decode(stream: &Stream<'_>) -> (Vec<u8>, u8) {
    match stream.decoded_data() {
        Ok(data) if whole(stream) => (data.into_owned(), 0),
        Ok(data) => (data.into_owned(), flag::DAMAGED),
        Err(_) => (Vec::new(), flag::DAMAGED),
    }
}

/// Whether all of the stream was decoded, as far as its filters can show it: a
/// deflated stream has an end.
fn whole(stream: &Stream<'_>) -> bool {
    let dict = stream.dict();
    let named = match dict.get::<Object<'_>>(b"Filter") {
        Some(Object::Array(names)) => names.raw_iter().count(),
        Some(Object::Name(_)) => 1,
        _ => 0,
    };
    let filters = stream.filters();
    if filters.len() < named {
        // One the library does not know, and leaves out.
        return false;
    }
    let mut data = stream.raw_data();
    if data.is_empty() {
        // Also what is left of a stream that could not be decrypted. Nothing,
        // encrypted, is up to two blocks long.
        return dict.get::<u32>(b"Length").unwrap_or(0) <= 32;
    }
    let mut filters = filters.iter().peekable();
    while let Some(filter) = filters.next() {
        data = match filter {
            Filter::Crypt => data,
            Filter::Ascii85Decode => Cow::Owned(ascii85(&data)),
            Filter::AsciiHexDecode => Cow::Owned(ascii_hex(&data)),
            Filter::FlateDecode => match inflate(&data, filters.peek().is_some()) {
                Some(inner) => Cow::Owned(inner),
                None => return false,
            },
            _ => return true,
        };
    }
    true
}

/// What a deflated stream holds after everything so far has been written out.
const FLUSHED: [u8; 4] = [0, 0, 0xff, 0xff];

/// What `data` inflates to (nothing, unless `keep`), if it is deflated data
/// with its end and, if it has one, the right checksum: corrupt data can read
/// as other data. Some writers leave out the checksum, and some stop after
/// writing everything out, without an end.
fn inflate(data: &[u8], keep: bool) -> Option<Vec<u8>> {
    use flate2::{Decompress, FlushDecompress, Status};
    let header = matches!(data, [a, b, ..]
        if a & 0x0f == 8 && (u16::from(*a) << 8 | u16::from(*b)) % 31 == 0 && b & 0x20 == 0);
    let mut rest = if header { &data[2..] } else { data };
    let mut inflater = Decompress::new(false);
    let mut out = [0; 32 << 10];
    let mut sum = (1, 0);
    let mut kept = Vec::new();
    loop {
        let (read, written) = (inflater.total_in(), inflater.total_out());
        let Ok(status) = inflater.decompress(rest, &mut out, FlushDecompress::None) else {
            return None;
        };
        let read = (inflater.total_in() - read) as usize;
        let written = (inflater.total_out() - written) as usize;
        rest = &rest[read..];
        sum = adler32(sum, &out[..written]);
        if keep {
            kept.extend_from_slice(&out[..written]);
        }
        if status == Status::StreamEnd {
            let want = (sum.1 << 16 | sum.0).to_be_bytes();
            let right = !header || rest.len() < 4 || rest.starts_with(&want);
            return right.then_some(kept);
        }
        if read == 0 && written == 0 {
            let flushed = data.trim_ascii_end().ends_with(&FLUSHED);
            return flushed.then_some(kept);
        }
    }
}

/// The two halves of zlib's checksum after `data`.
fn adler32((mut a, mut b): (u32, u32), data: &[u8]) -> (u32, u32) {
    // As many bytes as cannot overflow the sums.
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        (a, b) = (a % 65521, b % 65521);
    }
    (a, b)
}

fn ascii85(data: &[u8]) -> Vec<u8> {
    let data = data.trim_ascii_start();
    let data = data.strip_prefix(b"<~").unwrap_or(data);
    let mut out = Vec::with_capacity(data.len() / 5 * 4);
    let (mut group, mut n) = (0u32, 0);
    let digits = data.iter().take_while(|b| **b != b'~');
    for &b in digits.filter(|b| !b.is_ascii_whitespace() && **b != 0) {
        match b {
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group = group.wrapping_mul(85).wrapping_add(u32::from(b - b'!'));
                n += 1;
                if n == 5 {
                    out.extend_from_slice(&group.to_be_bytes());
                    (group, n) = (0, 0);
                }
            }
            _ => break,
        }
    }
    if n > 1 {
        for _ in n..5 {
            group = group.wrapping_mul(85).wrapping_add(84);
        }
        out.extend_from_slice(&group.to_be_bytes()[..n - 1]);
    }
    out
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = data
        .iter()
        .take_while(|b| **b != b'>')
        .filter_map(|b| char::from(*b).to_digit(16))
        .map(|d| d as u8)
        .collect();
    let byte = |pair: &[u8]| pair[0] << 4 | pair.get(1).unwrap_or(&0);
    digits.chunks(2).map(byte).collect()
}

pub fn annotations<'a>(page: &Page<'a>) -> Vec<Dict<'a>> {
    let all = page.raw().get::<Array<'a>>(b"Annots").unwrap_or_default();
    all.filter_iter().collect()
}

/// What `dict` has by the name `key`. The library takes an object for missing
/// that it came through on the way to `dict`, as through resources that a page
/// and a form share, so a reference is followed afresh.
pub fn follow<'a>(dict: &Dict<'a>, key: &[u8], xref: &'a XRef) -> Option<Object<'a>> {
    match dict.get_ref(key) {
        Some(id) => xref.get(id.into()),
        None => dict.get(key),
    }
}

/// The streams that draw the annotation as it is now: the one for its state, or
/// all of them when it does not say which that is.
pub fn appearances<'a>(annotation: &Dict<'a>) -> Vec<Stream<'a>> {
    let looks = annotation.get::<Dict<'a>>(b"AP");
    match looks.and_then(|l| l.get::<Object<'a>>(b"N")) {
        Some(Object::Stream(s)) => vec![s],
        Some(Object::Dict(states)) => match annotation.get::<Name<'_>>(b"AS") {
            Some(state) => {
                let now = states.get::<Stream<'a>>(state);
                now.or_else(|| states.get::<Stream<'a>>(b"Off"))
                    .into_iter()
                    .collect()
            }
            None => {
                let mut names: Vec<_> = states.keys().collect();
                names.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
                let streams = names.iter().filter_map(|n| states.get::<Stream<'a>>(n));
                streams.collect()
            }
        },
        _ => Vec::new(),
    }
}

/// What was typed into the annotation's field, and the annotation's text.
pub fn values(annotation: &Dict<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = Some(annotation.clone());
    for _ in 0..ANCESTORS_MAX {
        let Some(f) = field else { break };
        if f.contains_key(b"V") {
            strings(f.get(b"V"), &mut out);
            break;
        }
        field = f.get::<Dict<'_>>(b"Parent");
    }
    strings(annotation.get(b"Contents"), &mut out);
    let mut rich = Vec::new();
    strings(annotation.get(b"RC"), &mut rich);
    out.extend(rich.iter().map(|r| without_markup(r)));
    out.retain(|v| !v.trim().is_empty());
    out
}

/// The address the annotation links to.
pub fn link(annotation: &Dict<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(action) = annotation.get::<Dict<'_>>(b"A") {
        strings(action.get(b"URI"), &mut out);
    }
    out.retain(|v| !v.trim().is_empty());
    out
}

/// The text of a note written as XHTML: without its tags, a line for each
/// paragraph, and with its character references resolved.
fn without_markup(rich: &str) -> String {
    let mut out = String::new();
    let mut rest = rich;
    while let Some(at) = rest.find(['<', '&']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if rest.starts_with('<') {
            let Some(end) = rest.find('>') else { break };
            let mut name = rest[1..end].split(|c: char| c == '/' || c.is_whitespace());
            let name = name.find(|n| !n.is_empty());
            let line = matches!(name, Some("p" | "br" | "div" | "li"));
            if line && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            rest = &rest[end + 1..];
            continue;
        }
        // No reference is longer than this.
        let end = rest.bytes().take(12).position(|b| b == b';');
        let found = end.and_then(|end| Some((character(&rest[1..end])?, end + 1)));
        let (c, len) = found.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[len..];
    }
    out.push_str(rest);
    out.trim().to_string()
}

/// The character `&reference;` stands for.
fn character(reference: &str) -> Option<char> {
    match reference {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let digits = reference.strip_prefix('#')?;
            let code = match digits.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => digits.parse(),
            };
            char::from_u32(code.ok()?)
        }
    }
}

/// Add the text in `value`: a string, several in an array, or a stream. Names
/// are the states of a checkbox and say nothing.
fn strings(value: Option<Object<'_>>, out: &mut Vec<String>) {
    let mut add = |bytes: &[u8]| {
        let text = decode_text(bytes);
        if !text.trim().is_empty() {
            out.push(text);
        }
    };
    match value {
        Some(Object::String(s)) => add(s.as_bytes()),
        Some(Object::Stream(s)) => add(&decode(&s).0),
        Some(Object::Array(several)) => {
            for item in several.filter_iter::<Object<'_>>() {
                if let Object::String(s) = item {
                    add(s.as_bytes());
                }
            }
        }
        _ => {}
    }
}

/// A text string: UTF-16 or UTF-8 with its mark, or else PDFDocEncoding, which
/// is Latin-1 but for a few signs.
fn decode_text(bytes: &[u8]) -> String {
    let text = match bytes {
        [0xfe, 0xff, rest @ ..] => {
            let units = rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => bytes.iter().map(|b| char::from(*b)).collect::<String>(),
    };
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// What the document holds besides the pages that were found.
pub fn document(doc: &Pdf) -> Document {
    let xref = doc.xref();
    let catalog = xref.get::<Dict<'_>>(xref.root_id()).unwrap_or_default();
    // Fields and files that annotations on pages show.
    let mut on_page = HashSet::new();
    let mut files = HashSet::new();
    let mut attached = 0;
    // A file specification may also name a file elsewhere, which has no `EF`.
    let mut attach = |item: MaybeRef<Object<'_>>| {
        let new = match &item {
            MaybeRef::Ref(id) => files.insert(ObjectIdentifier::from(*id)),
            MaybeRef::NotRef(_) => true,
        };
        let is_file = match resolve(item, xref) {
            Some(Object::Dict(d)) => d.contains_key(b"EF"),
            Some(_) => false,
            None => true,
        };
        attached += u32::from(new && is_file);
    };
    for annotation in doc.pages().iter().flat_map(annotations) {
        match annotation.get_ref(b"FS") {
            Some(id) => attach(MaybeRef::Ref(id)),
            None => {
                if let Some(file) = annotation.get::<Object<'_>>(b"FS") {
                    attach(MaybeRef::NotRef(file));
                }
            }
        }
        let mut field = Some(annotation);
        while let Some(f) = field {
            match f.obj_id() {
                Some(id) if on_page.insert(id) => field = f.get::<Dict<'_>>(b"Parent"),
                _ => break,
            }
        }
    }
    let names = catalog.get::<Dict<'_>>(b"Names");
    if let Some(tree) = names.and_then(|n| n.get::<Dict<'_>>(b"EmbeddedFiles")) {
        for node in nodes(tree, b"Kids", xref) {
            let Some(Object::Array(pairs)) = node.get::<Object<'_>>(b"Names") else {
                continue;
            };
            pairs.raw_iter().for_each(&mut attach);
        }
    }
    // Files that the document, or a page, says belong to it.
    for of in doc.pages().iter().map(Page::raw).chain([&catalog]) {
        let files = of.get::<Array<'_>>(b"AF").unwrap_or_default();
        files.raw_iter().for_each(&mut attach);
    }
    let mut text = Vec::new();
    let fields = catalog.get::<Dict<'_>>(b"AcroForm").unwrap_or_default();
    for node in nodes(fields, b"Fields", xref) {
        if node.obj_id().is_some_and(|id| !on_page.contains(&id)) {
            strings(node.get(b"V"), &mut text);
        }
    }
    Document {
        missing: missing_pages(&catalog, xref),
        attached,
        text: text.join("\n"),
    }
}

/// `root` and every dictionary below it, through the arrays under `first` in
/// the root and `Kids` in the others.
fn nodes<'a>(root: Dict<'a>, first: &'static [u8], xref: &'a XRef) -> Vec<Dict<'a>> {
    let mut seen = HashSet::new();
    let mut out = vec![root];
    let mut at = 0;
    while at < out.len() {
        let key = if at == 0 { first } else { b"Kids" };
        let kids = out[at].get::<Array<'a>>(key).unwrap_or_default();
        for kid in kids.raw_iter() {
            let new = match &kid {
                MaybeRef::Ref(id) => seen.insert(ObjectIdentifier::from(*id)),
                MaybeRef::NotRef(_) => true,
            };
            if let Some(Object::Dict(d)) = resolve(kid, xref).filter(|_| new) {
                out.push(d);
            }
        }
        at += 1;
    }
    out
}

/// Pages the document says it has that the library does not find.
fn missing_pages(catalog: &Dict<'_>, xref: &XRef) -> u32 {
    let Some(tree) = catalog.get::<Dict<'_>>(b"Pages") else {
        // The library looked through the objects for pages instead.
        return 1;
    };
    let declared = tree.get::<u32>(b"Count").unwrap_or(0);
    let mut seen = HashSet::new();
    let mut waiting = vec![tree];
    let (mut found, mut lost) = (0u32, 0u32);
    while let Some(node) = waiting.pop() {
        let Some(kids) = node.get::<Array<'_>>(b"Kids") else {
            lost += 1;
            continue;
        };
        for kid in kids.raw_iter() {
            let again = match &kid {
                MaybeRef::Ref(id) => !seen.insert(ObjectIdentifier::from(*id)),
                MaybeRef::NotRef(_) => false,
            };
            match resolve(kid, xref) {
                // A page shown twice is read once.
                Some(Object::Dict(_)) if again => found += 1,
                Some(Object::Dict(d)) => match d.get::<Name<'_>>(b"Type") {
                    Some(t) if t.as_ref() == b"Pages" => waiting.push(d),
                    _ => found += 1,
                },
                _ => lost += 1,
            }
        }
    }
    lost.max(declared.saturating_sub(found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth;
    use flate2::{Compress, Compression, FlushCompress};

    fn inflates(data: &[u8]) -> bool {
        inflate(data, false).is_some()
    }

    #[test]
    fn deflated_data_without_its_end_is_told_from_data_with_it() {
        let text: String = (0..9000).map(|i| format!("{} ", i * 7919)).collect();
        let whole = synth::zlib(text.as_bytes());
        assert!(inflates(&whole));
        // Without the header, the checksum, or either.
        assert!(inflates(&whole[2..]));
        assert!(inflates(&whole[..whole.len() - 4]));
        assert!(inflates(&whole[2..whole.len() - 4]));
        for cut in [3, 100, whole.len() / 2, whole.len() - 6] {
            assert!(!inflates(&whole[..cut]), "{cut}");
        }
        let mut corrupt = whole.clone();
        corrupt[whole.len() / 2..][..40].fill(0xff);
        assert!(!inflates(&corrupt));
        // Written out, but never ended.
        let mut flushed = Vec::with_capacity(text.len());
        let mut c = Compress::new(Compression::default(), true);
        c.compress_vec(text.as_bytes(), &mut flushed, FlushCompress::Sync)
            .unwrap();
        assert!(flushed.ends_with(&FLUSHED));
        assert!(inflates(&flushed));
        assert!(!inflates(&flushed[..flushed.len() / 2]));
    }

    #[test]
    fn the_text_encodings_of_streams_are_undone() {
        // From Python's `base64.a85encode`, whose padding rule is the same.
        for (encoded, plain) in [
            ("<~87cURD]i,\"Ebo80~>", "Hello World!"),
            (" 87cUR\nD]i,\"Ebo7~> x", "Hello World"),
            ("z!!~>", "\0\0\0\0\0"),
            ("", ""),
        ] {
            assert_eq!(ascii85(encoded.as_bytes()), plain.as_bytes(), "{encoded}");
        }
        assert_eq!(ascii_hex(b"48 65\n6C6c 6F2>41"), b"Hello ");
    }

    #[test]
    fn text_strings_are_read_in_each_encoding() {
        assert_eq!(decode_text(b"\xfe\xff\0H\xd8\x3d\xde\0"), "H\u{1f600}");
        assert_eq!(decode_text(b"\xef\xbb\xbfH\xc3\xa9"), "H\u{e9}");
        assert_eq!(decode_text(b"H\xe9\r\nx\ry"), "H\u{e9}\nx\ny");
    }
}
