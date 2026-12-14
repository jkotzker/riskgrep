//! Each format is built here as small as its layout allows. The same three
//! facts hold for all of them: the whole file is recognised, one with text
//! after it is not, and a header with text after it is not.

use super::recognise;

fn be(n: usize, v: u64) -> Vec<u8> {
    v.to_be_bytes()[8 - n..].to_vec()
}

fn le(n: usize, v: u64) -> Vec<u8> {
    v.to_le_bytes()[..n].to_vec()
}

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn jpeg() -> Vec<u8> {
    cat(&[
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, b'J', b'F'],
        // A frame header, with no components.
        vec![0xFF, 0xC0, 0, 8, 8, 0, 1, 0, 1, 0],
        // A scan: its header, data with a stuffed byte and a restart, then a
        // second scan, then the end.
        vec![0xFF, 0xDA, 0, 4, 1, 2, 9, 0xFF, 0x00, 9, 0xFF, 0xD0, 9],
        vec![0xFF, 0xFF, 0xDA, 0, 2, 7, 0xFF, 0xD9],
    ])
}

fn gif() -> Vec<u8> {
    cat(&[
        b"GIF89a\x01\0\x01\0\x80\0\0".to_vec(),
        vec![0; 6],
        vec![0x21, 0xF9, 4, 0, 0, 0, 0, 0],
        vec![0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 1, 0],
        vec![0x3B],
    ])
}

fn webp() -> Vec<u8> {
    cat(&[
        b"RIFF".to_vec(),
        le(4, 4 + 8 + 4),
        b"WEBPVP8L".to_vec(),
        le(4, 3),
        vec![0x2F, 0, 0, 0],
    ])
}

fn heic() -> Vec<u8> {
    cat(&[
        be(4, 20),
        b"ftypheic\0\0\0\0mif1".to_vec(),
        be(4, 8),
        b"meta".to_vec(),
        be(4, 1),
        b"mdat".to_vec(),
        be(8, 18),
        vec![1, 2],
    ])
}

fn tiff() -> Vec<u8> {
    let entry = |tag, kind, count, value| cat(&[le(2, tag), le(2, kind), le(4, count), value]);
    cat(&[
        b"II*\0".to_vec(),
        le(4, 8),
        le(2, 4),
        entry(256, 3, 1, le(4, 1)),
        // Two strips, their offsets and sizes held in the entry and outside.
        entry(273, 4, 2, le(4, 62)),
        entry(279, 3, 2, cat(&[le(2, 3), le(2, 2)])),
        entry(305, 2, 6, le(4, 70)),
        le(4, 0),
        le(4, 76),
        le(4, 79),
        b"maker\0".to_vec(),
        vec![1, 2, 3, 4, 5],
    ])
}

fn ico() -> Vec<u8> {
    cat(&[
        vec![0, 0, 1, 0, 2, 0],
        cat(&[vec![16, 16, 0, 0, 1, 0, 32, 0], le(4, 3), le(4, 38)]),
        cat(&[vec![32, 32, 0, 0, 1, 0, 32, 0], le(4, 2), le(4, 41)]),
        vec![1, 2, 3, 4, 5],
    ])
}

fn wasm() -> Vec<u8> {
    cat(&[
        b"\0asm\x01\0\0\0".to_vec(),
        vec![1, 1, 0],
        // A two-byte length.
        vec![0, 0x80, 0x01],
        vec![7; 128],
    ])
}

fn elf64() -> Vec<u8> {
    let section = |kind, at, n| {
        cat(&[
            le(4, 0),
            le(4, kind),
            le(8, 0),
            le(8, 0),
            le(8, at),
            le(8, n),
            vec![0; 24],
        ])
    };
    cat(&[
        b"\x7FELF\x02\x01\x01".to_vec(),
        vec![0; 9],
        cat(&[le(2, 3), le(2, 62), le(4, 1), le(8, 0)]),
        cat(&[le(8, 64), le(8, 128), le(4, 0)]),
        cat(&[
            le(2, 64),
            le(2, 56),
            le(2, 1),
            le(2, 64),
            le(2, 3),
            le(2, 0),
        ]),
        // One segment, at 120.
        cat(&[le(4, 1), le(4, 5), le(8, 120), vec![0; 16], le(8, 5)]),
        vec![0; 16],
        b"\x90\x90\x90\x90\xC3".to_vec(),
        // Padding, then the sections; the last takes no bytes in the file.
        vec![0; 3],
        section(0, 0, 0),
        section(1, 120, 5),
        section(8, 4096, 1 << 30),
    ])
}

fn elf32_be() -> Vec<u8> {
    cat(&[
        b"\x7FELF\x01\x02\x01".to_vec(),
        vec![0; 9],
        cat(&[be(2, 2), be(2, 20), be(4, 1), be(4, 0)]),
        cat(&[be(4, 52), be(4, 0), be(4, 0)]),
        cat(&[be(2, 52), be(2, 32), be(2, 1), be(2, 0), be(2, 0), be(2, 0)]),
        cat(&[be(4, 1), be(4, 84), vec![0; 8], be(4, 4), vec![0; 12]]),
        vec![1, 2, 3, 4],
    ])
}

/// `certificate` is what a signature appends.
fn pe(certificate: &[u8]) -> Vec<u8> {
    let mut b = b"MZ".to_vec();
    b.resize(0x3C, 0x11);
    b.extend(le(4, 0x40));
    b.extend(b"PE\0\0");
    b.extend(cat(&[le(2, 0x8664), le(2, 1), le(4, 0), le(4, 0)]));
    b.extend(cat(&[le(4, 0), le(2, 240), le(2, 0x22)]));
    let optional = b.len();
    b.resize(optional + 240, 0);
    let table = b.len();
    b.resize(512, 0);
    b.extend([0xC3; 16]);
    let mut put = |at: usize, v: Vec<u8>| b[at..at + v.len()].copy_from_slice(&v);
    put(optional, le(2, 0x20B));
    put(optional + 60, le(4, 512));
    put(optional + 108, le(4, 16));
    if !certificate.is_empty() {
        put(optional + 112 + 32, le(4, 528));
        put(optional + 112 + 36, le(4, certificate.len() as u64));
    }
    put(table, b".text\0\0\0".to_vec());
    put(table + 16, le(4, 16));
    put(table + 20, le(4, 512));
    b.extend(certificate);
    b
}

fn macho() -> Vec<u8> {
    cat(&[
        vec![0xCF, 0xFA, 0xED, 0xFE],
        cat(&[le(4, 0x0100_000C), le(4, 0), le(4, 2), le(4, 2), le(4, 96)]),
        vec![0; 8],
        // A segment with no sections that maps four bytes at 128.
        cat(&[le(4, 0x19), le(4, 72), b"__TEXT".to_vec(), vec![0; 10]]),
        cat(&[le(8, 0), le(8, 0), le(8, 128), le(8, 4), vec![0; 16]]),
        // A symbol table: no symbols, and five bytes of strings.
        cat(&[
            le(4, 2),
            le(4, 24),
            le(4, 132),
            le(4, 0),
            le(4, 132),
            le(4, 5),
        ]),
        vec![1, 2, 3, 4],
        b"\0main".to_vec(),
    ])
}

fn universal() -> Vec<u8> {
    let inner = macho();
    let n = inner.len() as u64;
    cat(&[
        vec![0xCA, 0xFE, 0xBA, 0xBE],
        be(4, 1),
        cat(&[be(4, 0x0100_000C), be(4, 0), be(4, 64), be(4, n), be(4, 6)]),
        vec![0; 36],
        inner,
    ])
}

fn sfnt() -> Vec<u8> {
    cat(&[
        vec![0, 1, 0, 0],
        cat(&[be(2, 2), vec![0; 6]]),
        cat(&[b"cmap".to_vec(), be(4, 0), be(4, 44), be(4, 3)]),
        cat(&[b"glyf".to_vec(), be(4, 0), be(4, 48), be(4, 4)]),
        vec![1, 2, 3, 0],
        vec![1, 2, 3, 4],
    ])
}

fn woff() -> Vec<u8> {
    cat(&[
        b"wOFF\0\x01\0\0".to_vec(),
        cat(&[be(4, 68), be(2, 1), be(2, 0), be(4, 0), be(4, 0)]),
        vec![0; 20],
        cat(&[b"cmap".to_vec(), be(4, 64), be(4, 4), be(4, 4), be(4, 0)]),
        vec![1, 2, 3, 4],
    ])
}

fn woff2() -> Vec<u8> {
    woff2_font(&[9; 41], b"")
}

fn samples() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("class", crate::synth::class_file("A")),
        ("png", crate::synth::png_1x1()),
        ("jpeg", jpeg()),
        ("gif", gif()),
        ("webp", webp()),
        ("heic", heic()),
        ("tiff", tiff()),
        ("ico", ico()),
        ("wasm", wasm()),
        ("elf", elf64()),
        ("elf", elf32_be()),
        ("pe", pe(b"")),
        ("pe", pe(b"signature")),
        ("macho", macho()),
        ("macho", universal()),
        ("sfnt", sfnt()),
        ("woff", woff()),
        ("woff2", woff2()),
    ]
}

const LINE: &[u8] = b"password = not-a-real-value\n";

#[test]
fn whole_files_are_recognised() {
    for (kind, b) in samples() {
        assert_eq!(recognise(&b), Some(kind));
    }
}

#[test]
fn text_after_a_whole_file_is_not_accounted_for() {
    for (kind, b) in samples() {
        assert_eq!(recognise(&[&b, LINE].concat()), None, "{kind}");
        assert_eq!(
            recognise(&[&b, &b"\0\0\0\0"[..], LINE].concat()),
            None,
            "{kind}"
        );
    }
}

#[test]
fn a_cut_file_or_a_header_and_text_is_not_recognised() {
    for (kind, b) in samples() {
        for n in 0..b.len() {
            // Cut where a section or a box ends, these are whole files still.
            let whole = matches!((kind, n), ("wasm", 8 | 11) | ("heic", 28));
            let want = whole.then_some(kind);
            assert_eq!(recognise(&b[..n]), want, "{kind} cut at {n}");
        }
        for n in 4..b.len().min(64) {
            assert_eq!(
                recognise(&[&b[..n], &LINE.repeat(40)].concat()),
                None,
                "{kind} header of {n}"
            );
        }
    }
}

#[test]
fn bytes_between_parts_must_be_zero() {
    for (kind, mut b, at) in [
        ("elf", elf64(), 125),
        ("macho", universal(), 40),
        ("sfnt", sfnt(), 47),
    ] {
        assert_eq!(b[at], 0);
        b[at] = b'x';
        assert_eq!(recognise(&b), None, "{kind}");
    }
}

#[test]
fn more_images_and_padding_may_follow_a_jpeg() {
    let one = jpeg();
    assert_eq!(recognise(&one.repeat(3)), Some("jpeg"));
    assert_eq!(
        recognise(&[&one[..], &[0; 9], &one, &[0; 5]].concat()),
        Some("jpeg")
    );
}

#[test]
fn damaged_files_end_without_a_panic_or_a_long_walk() {
    let start = std::time::Instant::now();
    for (_, b) in samples() {
        for i in 0..b.len() {
            for v in [0, 1, 0x7F, 0x80, 0xFF] {
                let mut c = b.clone();
                c[i] = v;
                recognise(&c);
            }
        }
    }
    // TIFF directories that point at each other, and at themselves.
    let mut t = tiff();
    let next = t.len() - 23;
    t[next..next + 4].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(recognise(&t), None);
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn other_media_in_the_same_boxes_are_not_images() {
    // Video, audio, and AVIF share HEIC's structure; only the brand differs.
    assert_eq!(recognise(&heic()), Some("heic"));
    for brand in [b"isom", b"mp42", b"qt  ", b"M4A ", b"avif"] {
        let mut b = heic();
        b[8..12].copy_from_slice(brand);
        assert_eq!(recognise(&b), None, "{}", String::from_utf8_lossy(brand));
    }
}

/// A directory that repeats, or overlaps others, costs no more than the bytes
/// it is made of.
#[test]
fn small_files_take_little_work() {
    let start = std::time::Instant::now();
    // A TIFF of one directory followed by itself, 30 bytes.
    let mut tiff = b"II*\0\x08\0\0\0\x01\0".to_vec();
    tiff.extend([0, 1, 3, 0, 1, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0]);
    for _ in 0..300 {
        assert_eq!(recognise(&tiff), None);
    }
    // A universal file that lists one large program 64 times.
    let commands = 100_000u32;
    let mut inner = Vec::new();
    for v in [0xFEED_FACE, 7, 3, 2, commands, commands * 8, 0] {
        inner.extend(v.to_le_bytes());
    }
    for _ in 0..commands {
        inner.extend([0x99, 0, 0, 0, 8, 0, 0, 0]);
    }
    let mut fat = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 64];
    for _ in 0..64 {
        for v in [7u32, 3, 8 + 64 * 20, inner.len() as u32, 0] {
            fat.extend(v.to_be_bytes());
        }
    }
    fat.extend(inner);
    assert_eq!(recognise(&fat), None);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn a_jpeg_needs_a_frame_and_a_scan() {
    let text = b"plain text with no image in it\0";
    let mut scan_only = b"\xFF\xD8\xFF\xDA\0\x02".to_vec();
    scan_only.extend(text);
    scan_only.extend(b"\xFF\xD9");
    let mut comment_only = b"\xFF\xD8\xFF\xFE".to_vec();
    comment_only.extend((text.len() as u16 + 2).to_be_bytes());
    comment_only.extend(text);
    comment_only.extend(b"\xFF\xD9");
    assert_eq!(recognise(&scan_only), None);
    assert_eq!(recognise(&comment_only), None);
}

/// A WOFF2 font of two tables, one of them a transformed `glyf`, with `data`
/// as its compressed stream.
fn woff2_font(data: &[u8], after: &[u8]) -> Vec<u8> {
    // `cmap`, 300 bytes; `glyf`, 1,000 bytes transformed to 200.
    let mut body = vec![0, 0x82, 0x2C, 10, 0x87, 0x68, 0x81, 0x48];
    body.extend(data);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body.extend(after);
    let mut b = b"wOF2\0\x01\0\0".to_vec();
    b.extend((48 + body.len() as u32).to_be_bytes());
    b.extend([0, 2, 0, 0]);
    b.extend(1400u32.to_be_bytes());
    b.extend((data.len() as u32).to_be_bytes());
    b.extend([0; 24]);
    b.extend(body);
    b
}

#[test]
fn every_byte_of_a_woff2_font_is_in_a_declared_part() {
    assert_eq!(recognise(&woff2_font(&[7; 41], b"")), Some("woff2"));
    assert_eq!(recognise(&woff2_font(b"", b"")), None);
    assert_eq!(recognise(&woff2_font(b"", b"plain text\0")), None);
    assert_eq!(recognise(&woff2_font(&[7; 41], b"plain text\0")), None);
    // A metadata block the header points at is a part.
    let mut b = woff2_font(&[7; 40], b"metadata");
    let at = b.len() as u32 - 8;
    b[28..32].copy_from_slice(&at.to_be_bytes());
    b[32..36].copy_from_slice(&8u32.to_be_bytes());
    assert_eq!(recognise(&b), Some("woff2"));
}
