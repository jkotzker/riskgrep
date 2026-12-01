//! PDF documents: the text layer of each page is a region named `page/N`.
//! Documents are built at run time from synthetic text; secrets are generated
//! and never printed.

use flate2::write::ZlibEncoder;
use flate2::Compression;
use riskgrep_core::classify::Limits;
use riskgrep_core::config::Config;
use riskgrep_core::container::pdf::PDF;
use riskgrep_core::container::{self, Extracted};
use riskgrep_core::model::{Category, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::synth;
use std::fs;
use std::io::Write;
use std::time::{Duration, Instant};

/// A PDF written object by object, with a correct cross-reference table.
#[derive(Default)]
struct Doc {
    objs: Vec<Vec<u8>>,
}

impl Doc {
    fn add(&mut self, body: impl Into<Vec<u8>>) -> usize {
        self.objs.push(body.into());
        self.objs.len()
    }

    fn reserve(&mut self) -> usize {
        self.add(Vec::new())
    }

    fn set(&mut self, n: usize, body: impl Into<Vec<u8>>) {
        self.objs[n - 1] = body.into();
    }

    fn stream(&mut self, extra: &str, data: &[u8]) -> usize {
        let mut b = format!("<< /Length {}{extra} >>\nstream\n", data.len()).into_bytes();
        b.extend_from_slice(data);
        b.extend_from_slice(b"\nendstream");
        self.add(b)
    }

    fn build(&self, root: usize, trailer: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in self.objs.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        let size = self.objs.len() + 1;
        out.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
        for o in offsets {
            out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {size} /Root {root} 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]{trailer} >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    }
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A document of one page per content stream, in Helvetica, with `extra`
/// in each content stream's dictionary and `resources` added to each page's.
fn pages_with(contents: &[Vec<u8>], compress: bool, extra: &str, trailer: &str) -> Vec<u8> {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let font =
        d.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
    let mut kids = Vec::new();
    for c in contents {
        let s = if compress {
            d.stream(&format!(" /Filter /FlateDecode{extra}"), &deflate(c))
        } else {
            d.stream(extra, c)
        };
        kids.push(d.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {s} 0 R >>"
        )));
    }
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let kids_list: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    d.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids_list.join(" "),
            kids.len()
        ),
    );
    d.build(catalog, trailer)
}

fn pages(contents: &[Vec<u8>]) -> Vec<u8> {
    pages_with(contents, true, "", "")
}

/// A content stream drawing each of `lines` on its own line.
fn lines(lines: &[&str]) -> Vec<u8> {
    let mut s = b"BT /F1 12 Tf 72 720 Td 16 TL\n".to_vec();
    for l in lines {
        s.extend_from_slice(format!("({l}) Tj T*\n").as_bytes());
    }
    s.extend_from_slice(b"ET\n");
    s
}

fn extract_with(bytes: &[u8], limits: &Limits) -> Extracted {
    container::extract(
        &PDF,
        &bytes,
        bytes.len() as u64,
        limits,
        Instant::now() + Duration::from_secs(30),
    )
}

fn extract(bytes: &[u8]) -> Extracted {
    extract_with(bytes, &Limits::default())
}

/// Each member's path and text.
fn texts(x: &Extracted) -> Vec<(String, String)> {
    x.members
        .iter()
        .map(|m| {
            (
                m.path.clone(),
                String::from_utf8_lossy(&m.content.bytes).into_owned(),
            )
        })
        .collect()
}

fn unscanned(x: &Extracted) -> String {
    match x.status() {
        TargetStatus::Unscanned { reason } => reason,
        other => panic!("expected unscanned, got {other:?}"),
    }
}

fn scan_file(name: &str, bytes: &[u8]) -> TargetReport {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    fs::write(&p, bytes).unwrap();
    let mut g =
        RiskGrep::with_cache_dir(Config::default(), None, Some(d.path().join("cache"))).unwrap();
    let r = g.scan_paths(&[p]);
    assert_eq!(r.targets.len(), 1);
    r.targets[0].clone()
}

fn aws_line(seed: u64) -> String {
    format!("id = {}", synth::fake_secret("aws_access_key", seed))
}

// Text.

#[test]
fn each_page_with_text_is_a_region_named_by_its_number() {
    let x = extract(&pages(&[
        lines(&["Quarterly statement", "Reference TOKENONE issued"]),
        lines(&["Second page TOKENTWO"]),
    ]));
    assert_eq!(x.status(), TargetStatus::Scanned);
    assert_eq!(x.format, "pdf");
    let t = texts(&x);
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].0, "page/1");
    assert_eq!(t[1].0, "page/2");
    assert!(t[0].1.contains("Reference TOKENONE issued"), "{:?}", t[0].1);
    assert!(t[0].1.contains("Quarterly statement\n"), "{:?}", t[0].1);
    assert!(t[1].1.contains("Second page TOKENTWO"), "{:?}", t[1].1);
}

#[test]
fn text_split_across_operators_is_joined_and_word_gaps_become_spaces() {
    let content = b"BT /F1 12 Tf 72 720 Td\n\
        [(SPLI) -5 (TTOK) 3 (EN7731)] TJ\n\
        0 -20 Td (ABUT) Tj 32.004 0 Td (TOKEN9902) Tj\n\
        0 -20 Td [(key) -333 (VALUE4410)] TJ\n\
        0 -20 Td [(1) (1) (1) (1)] TJ\n\
        ET\n"
        .to_vec();
    let t = texts(&extract(&pages(&[content])));
    let text = &t[0].1;
    assert!(text.contains("SPLITTOKEN7731"), "{text:?}");
    assert!(text.contains("ABUTTOKEN9902"), "{text:?}");
    assert!(text.contains("key VALUE4410"), "{text:?}");
    assert!(text.contains("1111"), "{text:?}");
}

#[test]
fn columns_drawn_row_by_row_keep_their_words_apart() {
    let mut s = b"BT /F1 11 Tf\n".to_vec();
    for i in 1..=3 {
        let y = 720 - 16 * i;
        s.extend_from_slice(format!("1 0 0 1 72 {y} Tm (Left LEFTA{i}) Tj\n").as_bytes());
        s.extend_from_slice(format!("1 0 0 1 330 {y} Tm (Right RIGHTB{i}) Tj\n").as_bytes());
    }
    s.extend_from_slice(b"ET\n");
    let t = texts(&extract(&pages(&[s])));
    let words: Vec<&str> = t[0].1.split_whitespace().collect();
    for i in 1..=3 {
        assert!(words.contains(&format!("LEFTA{i}").as_str()), "{words:?}");
        assert!(words.contains(&format!("RIGHTB{i}").as_str()), "{words:?}");
    }
}

#[test]
fn text_drawn_by_a_form_xobject_is_read() {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let font = d.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let form = d.stream(
        &format!(" /Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >>"),
        b"BT /F1 12 Tf 72 600 Td (FORMTOKEN8181) Tj ET",
    );
    let content = d.stream("", b"BT /F1 12 Tf 72 700 Td (PAGEBODY) Tj ET /X1 Do");
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> /XObject << /X1 {form} 0 R >> >> /Contents {content} 0 R >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let t = texts(&extract(&d.build(catalog, "")));
    assert!(t[0].1.contains("FORMTOKEN8181"), "{:?}", t[0].1);
    assert!(t[0].1.contains("PAGEBODY"), "{:?}", t[0].1);
}

#[test]
fn invisible_text_over_a_scanned_page_is_read() {
    let content = b"BT 3 Tr /F1 12 Tf 72 700 Td (OCRLAYER5521) Tj ET".to_vec();
    let t = texts(&extract(&pages(&[content])));
    assert!(t[0].1.contains("OCRLAYER5521"), "{:?}", t[0].1);
}

#[test]
fn pages_without_text_are_not_regions_and_a_document_without_text_is_unscanned() {
    let drawing = b"0 0 1 rg 72 72 200 200 re f\n".to_vec();
    let x = extract(&pages(&[drawing.clone(), lines(&["Only page TOKENTHREE"])]));
    let t = texts(&x);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].0, "page/2");
    assert_eq!(x.status(), TargetStatus::Scanned);

    let x = extract(&pages(&[drawing]));
    assert!(x.members.is_empty());
    assert_eq!(
        unscanned(&x),
        "pdf has no text layer (text in images is not read)"
    );
}

// Refusals.

#[test]
fn an_encrypted_document_is_unscanned_even_without_a_user_password() {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let enc = d.add(format!(
        "<< /Filter /Standard /V 1 /R 2 /O <{o}> /U <{u}> /P -4 >>",
        o = "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a",
        u = "00000000000000000000000000000000000000000000000000000000000000ff"
    ));
    let content = d.stream("", b"BT /F1 12 Tf 72 700 Td (x) Tj ET");
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Contents {content} 0 R >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let x = extract(&d.build(catalog, &format!(" /Encrypt {enc} 0 R")));
    assert!(x.members.is_empty());
    assert_eq!(unscanned(&x), "encrypted pdf not read");
}

#[test]
fn a_document_whose_structure_cannot_be_read_is_unscanned() {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    bytes.extend_from_slice(&[0u8; 512]);
    assert_eq!(unscanned(&extract(&bytes)), "pdf structure not readable");
}

#[test]
fn a_stream_that_inflates_past_the_ratio_is_refused_before_parsing() {
    let mut big = lines(&["BOMBTOKEN"]);
    big.resize(24 << 20, b' ');
    for extra in ["", " /Subtype /Image /Width 1 /Height 1"] {
        let x = extract(&pages_with(&[big.clone()], true, extra, ""));
        assert!(x.members.is_empty(), "{extra}");
        assert_eq!(
            unscanned(&x),
            "pdf stream inflates past limits.container_ratio",
            "{extra}"
        );
    }
}

#[test]
fn nested_and_encoded_compression_is_counted() {
    let mut big = lines(&["BOMBTOKEN"]);
    big.resize(24 << 20, b' ');
    // Inflated twice, as `[/FlateDecode /FlateDecode]` asks.
    let twice = deflate(&deflate(&big));
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let s = d.stream(" /Filter [/FlateDecode /FlateDecode]", &twice);
    // ASCII-hex around a deflated stream, as `[/AHx /Fl]` asks.
    let hex: String = deflate(&big).iter().map(|b| format!("{b:02x}")).collect();
    let h = d.stream(
        " /Filter [/ASCIIHexDecode /FlateDecode]",
        format!("{hex}>").as_bytes(),
    );
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Contents [{s} 0 R {h} 0 R] >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    assert_eq!(
        unscanned(&extract(&d.build(catalog, ""))),
        "pdf stream inflates past limits.container_ratio"
    );
}

#[test]
fn deeply_nested_content_does_not_crash() {
    let mut content = b"BT /F1 12 Tf 72 700 Td (DEEPTOKEN) Tj ET\n".to_vec();
    content.extend(std::iter::repeat_n(b'[', 200_000));
    content.extend(std::iter::repeat_n(b']', 200_000));
    let x = extract(&pages(&[content]));
    assert!(matches!(
        x.status(),
        TargetStatus::Scanned | TargetStatus::Partial { .. }
    ));
}

#[test]
fn pages_past_the_member_limit_are_counted_as_not_read() {
    let contents: Vec<Vec<u8>> = (1..=5)
        .map(|i| lines(&[&format!("Page TOKEN{i}")]))
        .collect();
    let limits = Limits {
        container_members: 2,
        ..Limits::default()
    };
    let x = extract_with(&pages(&contents), &limits);
    assert_eq!(x.members.len(), 2);
    assert!(
        matches!(x.status(), TargetStatus::Partial { .. }),
        "{:?}",
        x.status()
    );
}

// Through the scanner.

#[test]
fn a_secret_on_a_page_is_found_and_named_by_its_page() {
    let doc = pages(&[
        lines(&["Cover page"]),
        lines(&["Settings", &aws_line(41), "End"]),
    ]);
    let t = scan_file("statement.pdf", &doc);
    assert_eq!(t.status, TargetStatus::Scanned);
    let secret = Category("secret".into());
    assert!(t.scores[&secret] >= 95.0, "{:?}", t.scores);
    let members: Vec<String> = t.evidence.iter().filter_map(|e| e.member.clone()).collect();
    assert!(members.iter().any(|m| m == "page/2"), "{members:?}");
    assert!(members.iter().all(|m| m != "page/1"), "{members:?}");
}

#[test]
fn a_filter_named_with_escapes_is_still_counted() {
    let mut big = lines(&["BOMBTOKEN"]);
    big.resize(24 << 20, b' ');
    let doc = pages_with(&[deflate(&big)], false, " /Fil#74er /Fl#61teDecode", "");
    assert_eq!(
        unscanned(&extract(&doc)),
        "pdf stream inflates past limits.container_ratio"
    );
}

/// Each of `depth` forms draws the next one twice, so drawing the page would
/// take 2^depth form draws.
fn form_fan_out(depth: usize) -> Vec<u8> {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let font = d.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let mut next = d.stream(
        &format!(" /Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >>"),
        b"BT /F1 12 Tf 72 600 Td (LEAF) Tj ET",
    );
    for _ in 0..depth {
        next = d.stream(
            &format!(" /Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /XObject << /X {next} 0 R >> >>"),
            b"/X Do /X Do",
        );
    }
    let content = d.stream("", b"BT /F1 12 Tf 72 700 Td (PAGEBODY) Tj ET /X Do");
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> /XObject << /X {next} 0 R >> >> /Contents {content} 0 R >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    d.build(catalog, "")
}

#[test]
fn a_page_that_draws_forms_without_end_stops_at_the_deadline() {
    let doc = form_fan_out(40);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let x = container::extract(
            &PDF,
            &doc.as_slice(),
            doc.len() as u64,
            &Limits::default(),
            Instant::now() + Duration::from_secs(2),
        );
        let _ = tx.send((x.status(), started.elapsed()));
    });
    let (status, took) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the page's drawing is not stopped at the deadline");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(
        !matches!(status, TargetStatus::Scanned),
        "a page not drawn to its end is not scanned whole: {status:?}"
    );
}

#[test]
fn a_filter_repeated_many_times_is_counted_once() {
    let mut body = lines(&["REPEATED"]);
    body.resize(900 << 10, b' ');
    let doc = pages_with(&[body], true, &" /Filter /FlateDecode".repeat(20_000), "");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let x = extract(&doc);
        let _ = tx.send((texts(&x), started.elapsed()));
    });
    let (t, took) = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("each repeat is inflated again");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(t[0].1.contains("REPEATED"), "{:?}", t[0].1);
}

#[test]
fn text_both_filled_and_stroked_is_read_once() {
    for mode in [2, 6] {
        let content = format!("BT {mode} Tr /F1 12 Tf 72 700 Td (FAUXBOLD7) Tj ET").into_bytes();
        let t = texts(&extract(&pages(&[content])));
        assert_eq!(
            t[0].1.matches("FAUXBOLD7").count(),
            1,
            "mode {mode}: {:?}",
            t[0].1
        );
    }
}

#[test]
fn text_in_an_annotation_appearance_is_read() {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let font = d.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let ap = d.stream(
        &format!(" /Type /XObject /Subtype /Form /BBox [0 0 200 20] /Resources << /Font << /F1 {font} 0 R >> >>"),
        b"BT /F1 10 Tf 2 5 Td (FIELDVALUE6060) Tj ET",
    );
    let page = d.reserve();
    let widget = d.add(format!(
        "<< /Type /Annot /Subtype /Widget /Rect [72 600 272 620] /FT /Tx /T (account) /P {page} 0 R /AP << /N {ap} 0 R >> >>"
    ));
    let content = d.stream("", b"BT /F1 12 Tf 72 700 Td (PAGEBODY) Tj ET");
    d.set(
        page,
        format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R /Annots [{widget} 0 R] >>"
        ),
    );
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let t = texts(&extract(&d.build(catalog, "")));
    assert!(t[0].1.contains("FIELDVALUE6060"), "{:?}", t[0].1);
}

/// A page that sets the colour space `cs` (made by `make` from its own
/// object number, with `extra` objects after it) and paints with it.
fn colour_page(make: impl Fn(usize) -> String, paint: &str) -> Vec<u8> {
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let cs = d.reserve();
    d.set(cs, make(cs));
    let content = d.stream(
        "",
        format!("/CS0 cs {paint} 0 0 10 10 re f BT /F1 12 Tf 72 700 Td (RECURSE) Tj ET").as_bytes(),
    );
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> /ColorSpace << /CS0 {cs} 0 R >> >> /Contents {content} 0 R >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    d.build(catalog, "")
}

#[test]
fn colour_spaces_and_functions_that_refer_to_themselves_do_not_crash() {
    let docs = [
        colour_page(|n| format!("[/Pattern {n} 0 R]"), "1 0 0 sc"),
        colour_page(|n| format!("[/Indexed {n} 0 R 1 <000000ffffff>]"), "1 sc"),
        // The colour space's tint transform is a stitching function that
        // lists the colour space's own object as its functions.
        colour_page(
            |n| {
                format!("[/Separation /Spot /DeviceRGB << /FunctionType 3 /Domain [0 1] /Functions [{n} 0 R {n} 0 R] /Bounds [0.5] /Encode [0 1 0 1] >>]")
            },
            "0.5 scn",
        ),
    ];
    for doc in docs {
        let t = texts(&extract(&doc));
        assert!(t[0].1.contains("RECURSE"), "{:?}", t[0].1);
    }
}

/// Runs `f` on its own thread and fails when it takes longer than `limit`.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).expect("did not finish in time")
}

#[test]
fn a_form_drawn_many_times_without_device_calls_is_bounded() {
    // A form with no bounding box is decoded on every `Do`, then not drawn,
    // so no device call comes between the decodes.
    let mut d = Doc::default();
    let catalog = d.reserve();
    let pages = d.reserve();
    let font = d.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let mut body = b"BT /F1 12 Tf 72 600 Td (X) Tj ET".to_vec();
    body.resize(1000 << 10, b' ');
    let form = d.stream(
        " /Type /XObject /Subtype /Form /Filter /FlateDecode",
        &deflate(&body),
    );
    let mut content = b"BT /F1 12 Tf 72 700 Td (PAGEBODY) Tj ET\n".to_vec();
    content.extend(b"/X Do\n".repeat(150_000));
    let c = d.stream(" /Filter /FlateDecode", &deflate(&content));
    let page = d.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> /XObject << /X {form} 0 R >> >> /Contents {c} 0 R >>"
    ));
    d.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    d.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let doc = d.build(catalog, "");
    let started = Instant::now();
    let status = within(Duration::from_secs(60), move || extract(&doc).status());
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    assert!(!matches!(status, TargetStatus::Scanned), "{status:?}");
}

#[test]
fn a_stroked_string_after_a_filled_one_of_the_same_shape_is_read() {
    let content = b"BT /F1 12 Tf 72 700 Td (DECOYDECOYDECOYDECOY) Tj 1 Tr 0 0 Td (SECRETSECRETSECRET99) Tj ET".to_vec();
    let t = texts(&extract(&pages(&[content])));
    assert!(t[0].1.contains("SECRETSECRETSECRET99"), "{:?}", t[0].1);
}

#[test]
fn clips_nested_past_the_limit_leave_the_page_unread() {
    let mut deep = b"BT /F1 12 Tf 72 700 Td (DEEPCLIP) Tj ET\n".to_vec();
    // Each clip narrows the last, so each reaches the device.
    for i in 0..70 {
        deep.extend(format!("q 0 0 {} 792 re W n\n", 600 - i).as_bytes());
    }
    let x = extract(&pages(&[deep, lines(&["OTHERPAGE"])]));
    assert!(
        matches!(x.status(), TargetStatus::Partial { .. }),
        "{:?}",
        x.status()
    );
    let mut shallow = Vec::new();
    for i in 0..20 {
        shallow.extend(format!("q 0 0 {} 792 re W n\n", 600 - i).as_bytes());
    }
    shallow.extend(lines(&["SHALLOWCLIP"]));
    let x = extract(&pages(&[shallow]));
    assert_eq!(x.status(), TargetStatus::Scanned);
}
