//! Binary formats an archive member may have without its archive being
//! reported `partial`.
//!
//! The first bytes of a member say what it claims to be, and bytes that only
//! start like a format can hold anything after them. So a member is recognised
//! here only when the structure its format declares accounts for every byte of
//! it: sequential formats (PNG, class files) are walked to their end, which
//! must be the member's end, and formats that point at their parts by offset
//! (executables, fonts, TIFF, icons) must leave nothing but zero padding
//! outside the parts. The walks follow declared lengths and do not decode what
//! is inside a part, so text placed inside one (a PNG text chunk, a string
//! constant) is not looked for, as it is not in a file of the same kind.

use std::collections::BTreeSet;

/// The format of `bytes`, a whole member, when its structure accounts for all
/// of them.
pub(crate) fn recognise(bytes: &[u8]) -> Option<&'static str> {
    let b = Bytes(bytes);
    type Check = (&'static str, fn(Bytes) -> Option<()>);
    let checks: &[Check] = match bytes.get(..4)? {
        // A class file and a universal Mach-O file share their magic.
        [0xCA, 0xFE, 0xBA, 0xBE] => &[("class", class), ("macho", universal)],
        [0xCA, 0xFE, 0xBA, 0xBF] => &[("macho", universal)],
        [0xCE | 0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCE | 0xCF] => &[("macho", macho)],
        [0x7F, b'E', b'L', b'F'] => &[("elf", elf)],
        [b'M', b'Z', ..] => &[("pe", pe)],
        [0, b'a', b's', b'm'] => &[("wasm", wasm)],
        [0x89, b'P', b'N', b'G'] => &[("png", png)],
        [0xFF, 0xD8, 0xFF, _] => &[("jpeg", jpeg)],
        b"GIF8" => &[("gif", gif)],
        b"RIFF" => &[("webp", webp)],
        b"II*\0" | b"MM\0*" => &[("tiff", tiff)],
        // An icon or a cursor.
        [0, 0, 1 | 2, 0] => &[("ico", ico)],
        [0, 1, 0, 0] | b"OTTO" | b"true" => &[("sfnt", sfnt)],
        b"wOFF" => &[("woff", woff)],
        b"wOF2" => &[("woff2", woff2)],
        // Video, audio, and AVIF have the same structure under other brands.
        _ if matches!(
            bytes.get(4..12),
            Some(b"ftypheic" | b"ftypheix" | b"ftypmif1")
        ) =>
        {
            &[("heic", heic)]
        }
        _ => &[],
    };
    checks
        .iter()
        .find(|(_, check)| check(b).is_some())
        .map(|(name, _)| *name)
}

/// Bounds-checked reads: `None` past the end.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn len(self) -> usize {
        self.0.len()
    }

    fn get(self, at: usize, n: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(n)?)
    }

    fn u8(self, at: usize) -> Option<usize> {
        self.0.get(at).map(|&b| usize::from(b))
    }

    /// The `n`-byte integer at `at`, big-endian when `be`.
    fn int(self, at: usize, n: usize, be: bool) -> Option<usize> {
        let b = self.get(at, n)?;
        let join = |a: u64, &x: &u8| (a << 8) | u64::from(x);
        let v = if be {
            b.iter().fold(0, join)
        } else {
            b.iter().rev().fold(0, join)
        };
        usize::try_from(v).ok()
    }

    fn be16(self, at: usize) -> Option<usize> {
        self.int(at, 2, true)
    }

    fn be32(self, at: usize) -> Option<usize> {
        self.int(at, 4, true)
    }

    fn le16(self, at: usize) -> Option<usize> {
        self.int(at, 2, false)
    }

    fn le32(self, at: usize) -> Option<usize> {
        self.int(at, 4, false)
    }
}

fn ensure(ok: bool) -> Option<()> {
    ok.then_some(())
}

/// The parts a format points at by offset, as it declares them.
#[derive(Default)]
struct Parts(Vec<(usize, usize)>);

impl Parts {
    /// `n` bytes at `at`, which must lie inside `b`.
    fn add(&mut self, b: Bytes, at: usize, n: usize) -> Option<()> {
        let end = at.checked_add(n)?;
        ensure(end <= b.len())?;
        self.0.push((at, end));
        Some(())
    }

    /// Every byte of `b` outside the parts is zero.
    fn cover(mut self, b: Bytes) -> Option<()> {
        self.0.sort_unstable();
        let mut at = 0;
        for (start, end) in self.0 {
            if start > at {
                ensure(b.0[at..start].iter().all(|&x| x == 0))?;
            }
            at = at.max(end);
        }
        ensure(b.0[at..].iter().all(|&x| x == 0))
    }
}

/// Signature, then chunks of a length, a type, the data, and a checksum, the
/// last of them `IEND`.
fn png(b: Bytes) -> Option<()> {
    ensure(b.get(0, 8)? == b"\x89PNG\r\n\x1a\n")?;
    let mut at = 8;
    loop {
        let len = b.be32(at)?;
        let kind = b.get(at + 4, 4)?;
        ensure(kind.iter().all(u8::is_ascii_alphabetic))?;
        at = at.checked_add(12)?.checked_add(len)?;
        ensure(at <= b.len())?;
        if kind == b"IEND" {
            return ensure(at == b.len());
        }
    }
}

/// Marker segments to the end-of-image marker. Entropy-coded data after a scan
/// header has no length: it runs to the next marker that is neither a stuffed
/// byte nor a restart. An image has a frame header ahead of its first scan:
/// without one the data after a scan header is of nothing. More images may
/// follow the first (the multi-picture format phones write), and zero padding.
fn jpeg(b: Bytes) -> Option<()> {
    let mut at = 0;
    loop {
        ensure(b.get(at, 2)? == [0xFF, 0xD8])?;
        at += 2;
        let (mut frame, mut scan) = (false, false);
        loop {
            ensure(b.u8(at)? == 0xFF)?;
            // Any number of fill bytes may precede a marker.
            while b.u8(at + 1)? == 0xFF {
                at += 1;
            }
            let marker = b.u8(at + 1)?;
            at += 2;
            match marker {
                0xD9 => {
                    ensure(scan)?;
                    break;
                }
                0x01 | 0xD0..=0xD7 => continue,
                0x00 | 0xD8 => return None,
                _ => {}
            }
            let len = b.be16(at)?;
            ensure(len >= 2)?;
            at += len;
            frame |= matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
            if marker == 0xDA {
                ensure(frame)?;
                scan = true;
                loop {
                    at += b.0.get(at..)?.iter().position(|&x| x == 0xFF)?;
                    match b.u8(at + 1)? {
                        0x00 | 0xD0..=0xD7 => at += 2,
                        _ => break,
                    }
                }
            }
        }
        let rest = &b.0[at..];
        at += rest.iter().position(|&x| x != 0).unwrap_or(rest.len());
        if at == b.len() {
            return Some(());
        }
    }
}

/// Screen descriptor and color table, then blocks to the trailer.
fn gif(b: Bytes) -> Option<()> {
    ensure(matches!(b.get(0, 6)?, b"GIF87a" | b"GIF89a"))?;
    let table = |packed: usize| {
        if packed & 0x80 != 0 {
            3 * (2 << (packed & 7))
        } else {
            0
        }
    };
    // Data sub-blocks: a length byte and that many bytes, until a length of 0.
    let sub_blocks = |mut at: usize| loop {
        let n = b.u8(at)?;
        at += 1 + n;
        if n == 0 {
            return Some(at);
        }
    };
    let mut at = 13 + table(b.u8(10)?);
    loop {
        at = match b.u8(at)? {
            0x21 => sub_blocks(at + 2)?,
            0x2C => sub_blocks(at + 11 + table(b.u8(at + 9)?))?,
            0x3B => return ensure(at + 1 == b.len()),
            _ => return None,
        };
    }
}

/// `RIFF`, the size of the rest, `WEBP`, and chunks padded to an even length.
fn webp(b: Bytes) -> Option<()> {
    ensure(b.get(8, 4)? == b"WEBP" && b.le32(4)?.checked_add(8)? == b.len())?;
    let mut at: usize = 12;
    while at < b.len() {
        let n = b.le32(at + 4)?;
        at = at.checked_add(8)?.checked_add(n)?.checked_add(n % 2)?;
    }
    ensure(at == b.len())
}

/// Boxes of a size and a type to the end; a size of 1 is followed by a 64-bit
/// one, and 0 means the rest of the file. One of them says what the file holds:
/// `meta` for images, `moov` for a sequence of them.
fn heic(b: Bytes) -> Option<()> {
    let (mut at, mut described) = (0usize, false);
    while at < b.len() {
        let kind = b.get(at + 4, 4)?;
        ensure(kind.iter().all(|c| (0x20..0x7F).contains(c)))?;
        let n = match b.be32(at)? {
            0 => {
                // Only media data runs to the end of the file.
                ensure(kind == b"mdat")?;
                b.len() - at
            }
            1 => b.int(at + 8, 8, true).filter(|n| *n >= 16)?,
            n => Some(n).filter(|n| *n >= 8)?,
        };
        described |= matches!(kind, b"meta" | b"moov");
        at = at.checked_add(n)?;
    }
    ensure(described && at == b.len())
}

/// Directories of 12-byte entries, the values too long for an entry, and the
/// strips or tiles that hold the image. Each directory is read once: one that
/// is reached twice is refused. Directories can overlap, so the entries and
/// values looked at are bounded too, by the most that fit in the file (a value
/// takes two bytes or more).
fn tiff(b: Bytes) -> Option<()> {
    let be = b.0[0] == b'M';
    let mut parts = Parts::default();
    parts.add(b, 0, 8)?;
    let mut todo = vec![b.int(4, 4, be)?];
    let mut left = b.len() / 2;
    let mut seen = BTreeSet::new();
    while let Some(dir) = todo.pop() {
        ensure(seen.insert(dir))?;
        let n = b.int(dir, 2, be)?;
        ensure(n > 0 && dir >= 8)?;
        left = left.checked_sub(n)?;
        parts.add(b, dir, 2 + 12 * n + 4)?;
        let (mut offsets, mut lengths) = (Vec::new(), Vec::new());
        for e in (0..n).map(|i| dir + 2 + 12 * i) {
            let (tag, kind) = (b.int(e, 2, be)?, b.int(e + 2, 2, be)?);
            let size = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => return None,
            };
            let count = b.int(e + 4, 4, be)?;
            let len = count.checked_mul(size)?;
            let mut at = e + 8;
            if len > 4 {
                at = b.int(at, 4, be)?;
                parts.add(b, at, len)?;
            }
            let mut values = || {
                left = left.checked_sub(count)?;
                (0..count)
                    .map(|i| b.int(at + i * size, size, be))
                    .collect::<Option<Vec<_>>>()
            };
            match tag {
                // Strip and tile offsets, then their byte counts.
                273 | 324 => offsets = values()?,
                279 | 325 => lengths = values()?,
                // Sub-images, Exif, GPS, and interoperability directories.
                330 | 34665 | 34853 | 40965 => {
                    let dirs = values()?;
                    todo.extend(dirs);
                }
                _ => {}
            }
        }
        ensure(offsets.len() == lengths.len())?;
        for (at, len) in offsets.into_iter().zip(lengths) {
            parts.add(b, at, len)?;
        }
        todo.extend(Some(b.int(dir + 2 + 12 * n, 4, be)?).filter(|next| *next != 0));
    }
    parts.cover(b)
}

/// A directory of 16-byte entries, and the images they point at.
fn ico(b: Bytes) -> Option<()> {
    let n = b.le16(4)?;
    ensure(n > 0)?;
    let mut parts = Parts::default();
    parts.add(b, 0, 6 + 16 * n)?;
    for e in (0..n).map(|i| 6 + 16 * i) {
        parts.add(b, b.le32(e + 12)?, b.le32(e + 8)?)?;
    }
    parts.cover(b)
}

/// A Java class file (JVM specification, chapter 4): the constant pool, the
/// fields and methods, and their attributes, to the end.
fn class(b: Bytes) -> Option<()> {
    let attributes = |mut at: usize| {
        let n = b.be16(at)?;
        at += 2;
        for _ in 0..n {
            at = at.checked_add(6)?.checked_add(b.be32(at + 2)?)?;
        }
        Some(at)
    };
    let mut at = 10;
    let mut left = b.be16(8)?.checked_sub(1)?;
    while left > 0 {
        let (bytes, entries) = match b.u8(at)? {
            1 => (3 + b.be16(at + 1)?, 1),
            3 | 4 | 9..=12 | 17 | 18 => (5, 1),
            // A long or a double takes two entries.
            5 | 6 => (9, 2),
            7 | 8 | 16 | 19 | 20 => (3, 1),
            15 => (4, 1),
            _ => return None,
        };
        at += bytes;
        left = left.checked_sub(entries)?;
    }
    at += 6;
    at += 2 + 2 * b.be16(at)?;
    // Fields, then methods: flags, name, and type, then attributes.
    for _ in 0..2 {
        let n = b.be16(at)?;
        at += 2;
        for _ in 0..n {
            at = attributes(at + 6)?;
        }
    }
    ensure(attributes(at)? == b.len())
}

/// Sections of an id byte and a LEB128 length.
fn wasm(b: Bytes) -> Option<()> {
    ensure(matches!(b.get(4, 4)?, [1, 0, 0, 0] | [0x0D, 0, 1, 0]))?;
    let mut at = 8usize;
    while at < b.len() {
        ensure(b.u8(at)? <= 13)?;
        at += 1;
        let (mut n, mut shift) = (0usize, 0);
        loop {
            let x = b.u8(at)?;
            at += 1;
            n |= (x & 0x7F) << shift;
            shift += 7;
            if x & 0x80 == 0 {
                break;
            }
            ensure(shift < 35)?;
        }
        at = at.checked_add(n)?;
    }
    ensure(at == b.len())
}

/// The file header, and the segments and sections its two tables list.
fn elf(b: Bytes) -> Option<()> {
    let wide = match b.u8(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let be = match b.u8(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let half = |at| b.int(at, 2, be);
    let word = |at| b.int(at, if wide { 8 } else { 4 }, be);
    let mut parts = Parts::default();
    let (tables, counts) = if wide { (32, 52) } else { (28, 40) };
    let header = half(counts)?;
    ensure(header >= if wide { 64 } else { 52 })?;
    parts.add(b, 0, header)?;
    let (programs, sections) = (word(tables)?, word(tables + if wide { 8 } else { 4 })?);
    let (program_size, program_count) = (half(counts + 2)?, half(counts + 4)?);
    let (section_size, mut section_count) = (half(counts + 6)?, half(counts + 8)?);
    // Offsets, within an entry, of a segment's place and size in the file,
    // and of a section's.
    let (segment_at, segment_len) = if wide { (8, 32) } else { (4, 16) };
    let (section_at, section_len) = if wide { (24, 32) } else { (16, 20) };
    if sections > 0 {
        ensure(section_size >= if wide { 64 } else { 40 })?;
        if section_count == 0 {
            // Too many for the header: the first section's size holds it.
            section_count = word(sections.checked_add(section_len)?)?;
        }
        parts.add(b, sections, section_size.checked_mul(section_count)?)?;
        for i in 0..section_count {
            let s = sections + i * section_size;
            // SHT_NULL and SHT_NOBITS take no bytes in the file.
            if !matches!(b.int(s + 4, 4, be)?, 0 | 8) {
                parts.add(b, word(s + section_at)?, word(s + section_len)?)?;
            }
        }
    }
    if programs > 0 && program_count > 0 {
        ensure(program_size >= if wide { 56 } else { 32 })?;
        parts.add(b, programs, program_size.checked_mul(program_count)?)?;
        for p in (0..program_count).map(|i| programs + i * program_size) {
            // PT_NULL describes nothing.
            if b.int(p, 4, be)? != 0 {
                parts.add(b, word(p + segment_at)?, word(p + segment_len)?)?;
            }
        }
    }
    ensure(parts.0.len() > 1)?;
    parts.cover(b)
}

/// The headers, the sections, the COFF symbols and strings, and the
/// certificates of a signed file.
fn pe(b: Bytes) -> Option<()> {
    let coff = b.le32(0x3C)?;
    ensure(b.get(coff, 4)? == b"PE\0\0")?;
    let coff = coff + 4;
    let (sections, symbols) = (b.le16(coff + 2)?, b.le32(coff + 8)?);
    let optional = coff + 20;
    let table = optional + b.le16(coff + 16)?;
    let directories = match b.le16(optional)? {
        0x10B => optional + 96,
        0x20B => optional + 112,
        _ => return None,
    };
    let mut parts = Parts::default();
    parts.add(b, 0, b.le32(optional + 60)?.max(table + 40 * sections))?;
    for s in (0..sections).map(|i| table + 40 * i) {
        if b.le32(s + 16)? > 0 {
            parts.add(b, b.le32(s + 20)?, b.le32(s + 16)?)?;
        }
    }
    if symbols > 0 {
        let strings = symbols.checked_add(18 * b.le32(coff + 12)?)?;
        parts.add(b, symbols, strings - symbols)?;
        parts.add(b, strings, b.le32(strings)?)?;
    }
    // The fifth data directory, which unlike the others holds a file offset.
    if b.le32(directories - 4)? > 4 && directories + 40 <= table && b.le32(directories + 36)? > 0 {
        parts.add(b, b.le32(directories + 32)?, b.le32(directories + 36)?)?;
    }
    parts.cover(b)
}

/// The header, its load commands, and the parts of the file they map.
fn macho(b: Bytes) -> Option<()> {
    let (wide, be) = match b.get(0, 4)? {
        [0xCE, ..] => (false, false),
        [0xCF, ..] => (true, false),
        [.., 0xCE] => (false, true),
        _ => (true, true),
    };
    let word = |at| b.int(at, 4, be);
    let header = if wide { 32 } else { 28 };
    let (count, size) = (word(16)?, word(20)?);
    let mut parts = Parts::default();
    parts.add(b, 0, header + size)?;
    let mut at = header;
    for _ in 0..count {
        let len = word(at + 4)?;
        ensure(len >= 8 && at + len <= header + size)?;
        let pair = |parts: &mut Parts, i: usize, each: usize| {
            parts.add(b, word(at + i)?, word(at + i + 4)?.checked_mul(each)?)
        };
        match word(at)? {
            // A segment, then, for an object file, the relocations of its
            // sections, which lie outside it.
            0x1 => {
                parts.add(b, word(at + 32)?, word(at + 36)?)?;
                for s in (0..word(at + 48)?).map(|i| 56 + 68 * i) {
                    ensure(s + 68 <= len)?;
                    pair(&mut parts, s + 48, 8)?;
                }
            }
            0x19 => {
                let long = |i| b.int(at + i, 8, be);
                parts.add(b, long(40)?, long(48)?)?;
                for s in (0..word(at + 64)?).map(|i| 72 + 80 * i) {
                    ensure(s + 80 <= len)?;
                    pair(&mut parts, s + 56, 8)?;
                }
            }
            // The symbol table, and its strings.
            0x2 => {
                pair(&mut parts, 8, if wide { 16 } else { 12 })?;
                pair(&mut parts, 16, 1)?;
            }
            // The dynamic symbol table's indirect symbols.
            0xB => pair(&mut parts, 56, 4)?,
            // Linker data: a signature, function starts, and so on.
            0x1D | 0x1E | 0x26 | 0x29 | 0x2B | 0x2E | 0x8000_0033 | 0x8000_0034 => {
                pair(&mut parts, 8, 1)?
            }
            _ => {}
        }
        at += len;
    }
    parts.cover(b)
}

/// A universal file: a table of Mach-O files, one for each architecture.
/// Static libraries can be inside one too; those are not recognised. The
/// programs cannot overlap, so together they are read once.
fn universal(b: Bytes) -> Option<()> {
    let wide = b.0[3] == 0xBF;
    let count = b.be32(4)?;
    let entry = if wide { 32 } else { 20 };
    let mut parts = Parts::default();
    ensure((1..=64).contains(&count))?;
    parts.add(b, 0, 8 + entry * count)?;
    let mut left = b.len();
    for e in (0..count).map(|i| 8 + entry * i) {
        let (at, len) = if wide {
            (b.int(e + 8, 8, true)?, b.int(e + 16, 8, true)?)
        } else {
            (b.be32(e + 8)?, b.be32(e + 12)?)
        };
        parts.add(b, at, len)?;
        left = left.checked_sub(len)?;
        let inner = Bytes(b.get(at, len)?);
        ensure(matches!(
            inner.get(0, 4)?,
            [0xCE | 0xCF, 0xFA, 0xED, 0xFE] | [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
        ))?;
        macho(inner)?;
    }
    parts.cover(b)
}

/// The tables a TrueType or OpenType font's directory lists.
fn sfnt(b: Bytes) -> Option<()> {
    let n = b.be16(4)?;
    ensure(n > 0)?;
    let mut parts = Parts::default();
    parts.add(b, 0, 12 + 16 * n)?;
    for e in (0..n).map(|i| 12 + 16 * i) {
        ensure(b.get(e, 4)?.iter().all(|c| (0x20..0x7F).contains(c)))?;
        parts.add(b, b.be32(e + 8)?, b.be32(e + 12)?)?;
    }
    parts.cover(b)
}

/// The tables, metadata, and private data of a WOFF 1.0 font, whose header
/// also holds the file's length.
fn woff(b: Bytes) -> Option<()> {
    ensure(b.be32(8)? == b.len())?;
    let n = b.be16(12)?;
    let mut parts = Parts::default();
    parts.add(b, 0, 44 + 20 * n)?;
    for e in (0..n).map(|i| 44 + 20 * i) {
        parts.add(b, b.be32(e + 4)?, b.be32(e + 8)?)?;
    }
    parts.add(b, b.be32(24)?, b.be32(28)?)?;
    parts.add(b, b.be32(36)?, b.be32(40)?)?;
    parts.cover(b)
}

/// A WOFF 2.0 font: the header, whose fields include the file's length, the
/// table directory, the compressed font data right after it, and the metadata
/// and private data the header points at. The directory's entries are of
/// variable length, so they are walked; the data is one Brotli stream, which is
/// not decompressed.
fn woff2(b: Bytes) -> Option<()> {
    ensure(b.be32(8)? == b.len())?;
    let (tables, data) = (b.be16(12)?, b.be32(20)?);
    ensure(tables > 0 && data > 0)?;
    let mut at = 48;
    for _ in 0..tables {
        let flags = b.u8(at)?;
        at += 1;
        // 63: the tag is spelled out. 10 and 11 are `glyf` and `loca`.
        let outlines = match flags & 63 {
            63 => {
                at += 4;
                matches!(b.get(at - 4, 4)?, b"glyf" | b"loca")
            }
            known => matches!(known, 10 | 11),
        };
        at = base128(b, at)?;
        // Version 3 is the null transform for those two, and 0 for others.
        let transformed = flags >> 6 != if outlines { 3 } else { 0 };
        if transformed {
            at = base128(b, at)?;
        }
    }
    if b.get(4, 4)? == b"ttcf" {
        // A collection: its version, then for each font its tables and flavor.
        at += 4;
        let (fonts, next) = short(b, at)?;
        at = next;
        for _ in 0..fonts {
            let (n, next) = short(b, at)?;
            at = next + 4;
            for _ in 0..n {
                at = short(b, at)?.1;
            }
        }
    }
    let mut parts = Parts::default();
    parts.add(b, 0, at)?;
    parts.add(b, at, data)?;
    parts.add(b, b.be32(28)?, b.be32(32)?)?;
    parts.add(b, b.be32(40)?, b.be32(44)?)?;
    parts.cover(b)
}

/// The end of the `UIntBase128` number at `at`: up to 5 bytes of 7 bits, all
/// but the last with the high bit set.
fn base128(b: Bytes, at: usize) -> Option<usize> {
    let n = (0..5).find(|i| b.u8(at + i).is_none_or(|x| x & 0x80 == 0))?;
    b.u8(at + n)?;
    Some(at + n + 1)
}

/// The `255UInt16` number at `at`, and its end.
fn short(b: Bytes, at: usize) -> Option<(usize, usize)> {
    Some(match b.u8(at)? {
        253 => (b.be16(at + 1)?, at + 3),
        254 => (b.u8(at + 1)? + 506, at + 2),
        255 => (b.u8(at + 1)? + 253, at + 2),
        n => (n, at + 1),
    })
}

#[cfg(test)]
mod tests;
