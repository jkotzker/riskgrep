//! PDF documents, read by the helper program this package installs: the text
//! of each page is a region named `page/N`, and whatever happens to the helper
//! concerns only the document it was reading. Documents are built at run time;
//! secrets are generated and never printed.

use riskgrep_core::classify::Limits;
use riskgrep_core::config::Config;
use riskgrep_core::container::pdf::{NO_TEXT, PDF};
use riskgrep_core::container::{self, Cause, ContainerKind, Extracted};
use riskgrep_core::model::{TargetReport, TargetStatus};
use riskgrep_core::pdf::helper::{self, Answer, Document, PageText};
use riskgrep_core::pdf::use_helper_at;
use riskgrep_core::scanner::{RiskGrep, Stage, BEFORE_STAGE};
use riskgrep_core::synth::{self, pdf_lines, PdfDoc};
use serde_json::Value;
use std::fs;
use std::io::Write;
#[cfg(target_os = "macos")]
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant};

const HELPER: &str = env!("CARGO_BIN_EXE_riskgrep-pdf-reader");

/// Run both programs once, where they were built. macOS checks a program the
/// first time it runs, which on a busy machine can outlast a reader's time.
fn warm_up() {
    static DONE: Once = Once::new();
    DONE.call_once(|| {
        for program in [env!("CARGO_BIN_EXE_riskgrep"), HELPER] {
            Command::new(program).arg("--version").output().unwrap();
        }
    });
}

/// The helper limits its heap in the allocator, so a program that stands in
/// for one needs it too (see `faulty_helper`).
#[global_allocator]
static HEAP: helper::Heap = helper::Heap;

fn extract_within(bytes: &[u8], limits: &Limits, budget: Duration) -> Extracted {
    warm_up();
    use_helper_at(Path::new(HELPER));
    let deadline = Instant::now() + budget;
    container::extract(&PDF, &bytes, bytes.len() as u64, limits, deadline)
}

fn extract(bytes: &[u8]) -> Extracted {
    extract_within(bytes, &Limits::default(), Duration::from_secs(60))
}

/// Each page's name and text.
fn texts(x: &Extracted) -> Vec<(String, String)> {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    x.members
        .iter()
        .map(|m| (m.path.clone(), text(&m.content.bytes)))
        .collect()
}

/// The text of a document's only page, read whole.
fn page_text(bytes: &[u8]) -> String {
    let x = extract(bytes);
    assert_eq!(x.status(), TargetStatus::Scanned);
    let mut t = texts(&x);
    assert_eq!(t.len(), 1);
    t.remove(0).1
}

fn unscanned(x: &Extracted) -> String {
    match x.status() {
        TargetStatus::Unscanned { reason } => reason,
        other => panic!("expected unscanned, got {other:?}"),
    }
}

fn partial(x: &Extracted) -> String {
    match x.status() {
        TargetStatus::Partial { not_read } => not_read,
        other => panic!("expected partial, got {other:?}"),
    }
}

/// A page drawn by `content` with Helvetica as `/F1` and `resources` besides,
/// and `entries` in its dictionary.
fn page(d: &mut PdfDoc, content: &[u8], resources: &str, entries: &str) -> String {
    let font = d.helvetica();
    let c = d.deflated("", content);
    format!("/Resources << /Font << /F1 {font} 0 R >> {resources} >> /Contents {c} 0 R {entries}")
}

fn drawn(content: &[u8]) -> Vec<u8> {
    let mut d = PdfDoc::default();
    let p = page(&mut d, content, "", "");
    d.finish(&[p], "")
}

const FORM: &str = "/Type /XObject /Subtype /Form /BBox [0 0 612 792]";

// Text.

#[test]
fn each_page_with_text_is_a_region_named_by_its_number() {
    let x = extract(&synth::pdf(&[
        "Quarterly statement\nReference (TOKENONE) issued",
        "",
        "Third page TOKENTHREE",
    ]));
    assert_eq!(x.status(), TargetStatus::Scanned);
    assert_eq!(
        texts(&x),
        [
            (
                "page/1".into(),
                "Quarterly statement\nReference (TOKENONE) issued".into()
            ),
            ("page/3".into(), "Third page TOKENTHREE".to_string()),
        ]
    );
}

#[test]
fn text_split_across_operators_is_joined_and_gaps_become_spaces() {
    let t = page_text(&drawn(
        b"BT /F1 12 Tf 72 720 Td\n\
          [(SPLI) -5 (TTOK) 3 (EN7731)] TJ\n\
          0 -20 Td (ABUT) Tj 32.004 0 Td (TOKEN9902) Tj\n\
          0 -20 Td [(key) -333 (VALUE4410)] TJ\n\
          0 -20 Td [(1) (1) (1) (1)] TJ\n\
          ET\n",
    ));
    let lines: Vec<&str> = t.lines().collect();
    let want = ["SPLITTOKEN7731", "ABUTTOKEN9902", "key VALUE4410", "1111"];
    assert_eq!(lines, want);
}

#[test]
fn columns_drawn_row_by_row_keep_their_words_apart() {
    let mut s = b"BT /F1 11 Tf\n".to_vec();
    for y in [700, 680] {
        s.extend_from_slice(format!("1 0 0 1 72 {y} Tm (LEFT{y}) Tj\n").as_bytes());
        s.extend_from_slice(format!("1 0 0 1 330 {y} Tm (RIGHT{y}) Tj\n").as_bytes());
    }
    s.extend_from_slice(b"ET\n");
    assert_eq!(page_text(&drawn(&s)), "LEFT700 RIGHT700\nLEFT680 RIGHT680");
}

#[test]
fn every_operator_that_places_text_is_followed() {
    // In Helvetica at 10, `A` and `B` are 6.67 wide and a space 2.78. Each of
    // these puts the last letter right after the one before it, or leaves a
    // gap, only if the operator does what it should.
    for (what, show, want) in [
        ("size", "/F1 20 Tf (A) Tj 13.34 0 Td (B) Tj", "AB"),
        ("Td", "(A) Tj 3 9 Td 3.67 -9 Td (B) Tj", "AB"),
        ("TD", "(A) Tj 0 -20 TD T* 6.67 40 Td (B) Tj", "AB"),
        ("TL", "(A) Tj 20 TL T* 6.67 20 Td (B) Tj", "AB"),
        ("Tm", "(A) Tj 1 0 0 1 78.67 700 Tm (B) Tj", "AB"),
        ("'", "(A) Tj 20 TL 6.67 20 Td (B) '", "AB"),
        ("\"", "(A) Tj 20 TL 6.67 20 Td 0 3 (BA) \"", "AB A"),
        ("Tc", "3 Tc (AB) Tj", "A B"),
        ("Tw", "5 Tw (A B) Tj 21.12 0 Td (A) Tj", "A BA"),
        ("Tz", "200 Tz (A) Tj 13.34 0 Td (B) Tj", "AB"),
        ("Ts", "9 Ts (A) Tj 0 Ts (B) Tj", "A\nB"),
        (
            "cm",
            "(A) Tj ET 1 0 0 1 6.67 0 cm BT 72 700 Td (B) Tj",
            "AB",
        ),
        (
            "Q",
            "(A) Tj ET q 3 0 0 3 9 9 cm 5 Tc /F1 99 Tf Q BT 78.67 700 Td (BA) Tj",
            "ABA",
        ),
    ] {
        let content = format!("/F1 10 Tf BT 72 700 Td {show} ET");
        assert_eq!(page_text(&drawn(content.as_bytes())), want, "{what}");
    }
}

#[test]
fn text_is_read_however_it_is_drawn() {
    for (how, content) in [
        ("invisibly", "BT 3 Tr /F1 12 Tf 72 700 Td (MARK) Tj ET"),
        ("as a clip", "BT 7 Tr /F1 12 Tf 72 700 Td (MARK) Tj ET"),
        ("in white", "1 1 1 rg BT /F1 12 Tf 72 700 Td (MARK) Tj ET"),
        ("tiny", "BT /F1 0.1 Tf 72 700 Td (MARK) Tj ET"),
        ("off the page", "BT /F1 12 Tf 9000 -9000 Td (MARK) Tj ET"),
        (
            "outside a clip",
            "0 0 9 9 re W n BT /F1 12 Tf 72 700 Td (MARK) Tj ET",
        ),
        (
            "turned",
            "0 1 -1 0 300 100 cm BT /F1 12 Tf 0 0 Td (MARK) Tj ET",
        ),
        (
            "letter by letter",
            "BT /F1 10 Tf 72 700 Td (M) Tj 8.33 0 Td (A) Tj 6.67 0 Td (R) Tj 7.22 0 Td (K) Tj ET",
        ),
    ] {
        assert_eq!(page_text(&drawn(content.as_bytes())), "MARK", "{how}");
    }
}

#[test]
fn text_both_filled_and_stroked_is_read_once() {
    for mode in [2, 6] {
        let content = format!("BT {mode} Tr /F1 12 Tf 72 700 Td (FAUX) Tj (BOLD7) Tj ET");
        let t = page_text(&drawn(content.as_bytes()));
        assert_eq!(t, "FAUXBOLD7", "mode {mode}");
    }
    // Stroked text that only lies where filled text did is other text.
    let t = page_text(&drawn(
        b"BT /F1 12 Tf 72 700 Td (DECOY) Tj 1 Tr 0 0 Td (OTHER) Tj ET",
    ));
    assert_eq!(t, "DECOY\nOTHER");
}

#[test]
fn text_in_forms_and_annotations_is_read() {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
    let form = d.stream(
        &format!("{FORM} {fonts}"),
        b"BT /F1 12 Tf 72 600 Td (FORM8181) Tj ET",
    );
    let look = d.stream(
        &format!("/Type /XObject /Subtype /Form /BBox [0 0 200 20] {fonts}"),
        b"BT /F1 10 Tf 2 5 Td (FIELD6060) Tj ET",
    );
    let field = d.add(format!(
        "<< /Type /Annot /Subtype /Widget /Rect [72 500 272 520] /FT /Tx /T (account) /AP << /N {look} 0 R >> >>"
    ));
    let p = page(
        &mut d,
        b"BT /F1 12 Tf 72 700 Td (BODY) Tj ET /X1 Do",
        &format!("/XObject << /X1 {form} 0 R >>"),
        &format!("/Annots [{field} 0 R]"),
    );
    assert_eq!(page_text(&d.finish(&[p], "")), "BODY\nFORM8181\nFIELD6060");
}

/// A font with two-byte codes that names the characters `unicode` gives
/// (`<code> <character>` pairs) and no others.
fn mapped_font(d: &mut PdfDoc, unicode: &str) -> usize {
    let n = unicode.lines().count();
    let map = d.stream(
        "",
        format!(
            "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n\
             /CMapName /X def /CMapType 2 def\n\
             1 begincodespacerange <0000> <ffff> endcodespacerange\n\
             {n} beginbfchar\n{unicode}\nendbfchar\nendcmap end end"
        )
        .as_bytes(),
    );
    let descriptor = d.add("<< /Type /FontDescriptor /FontName /X /Flags 4 /FontBBox [0 0 1000 1000] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 >>");
    let cid = d.add(format!(
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /X /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {descriptor} 0 R /DW 600 >>"
    ));
    d.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [{cid} 0 R] /ToUnicode {map} 0 R >>"
    ))
}

/// A document whose only page draws `codes` in a [`mapped_font`].
fn mapped(codes: &[u8], unicode: &str) -> Vec<u8> {
    let mut d = PdfDoc::default();
    let font = mapped_font(&mut d, unicode);
    let hex: String = codes.iter().map(|c| format!("00{c:02x}")).collect();
    let c = d.stream(
        "",
        format!("BT /F2 12 Tf 72 700 Td <{hex}> Tj ET").as_bytes(),
    );
    let p = format!("/Resources << /Font << /F2 {font} 0 R >> >> /Contents {c} 0 R");
    d.finish(&[p], "")
}

#[test]
fn a_page_mostly_in_characters_the_font_does_not_name_is_read_in_part() {
    // One glyph in ten may go unnamed.
    let named = "<0001> <0041>\n<0002> <00AD>";
    let x = extract(&mapped(&[1, 1, 1, 1, 1, 1, 1, 1, 2, 3], named));
    assert_eq!(x.status(), TargetStatus::Scanned);
    assert_eq!(texts(&x)[0].1, "AAAAAAAA\u{ad}\u{fffd}");
    // Two in ten may not: one unnamed, one given a private code. Where the
    // font names nothing, an ASCII code is taken for its character.
    let named = "<0001> <0041>\n<0002> <E001>";
    let x = extract(&mapped(&[1, 1, 1, 1, 1, 1, 1, 1, 2, b'z'], named));
    let why = "text in a font that does not say which characters it holds";
    assert!(partial(&x).contains(why), "{}", partial(&x));
    assert_eq!(texts(&x)[0].1, "AAAAAAAA\u{fffd}z");
}

#[test]
fn a_page_with_text_in_a_broken_font_is_read_in_part() {
    let mut d = PdfDoc::default();
    let broken = d.add("<< /Type /Font /Subtype /Type0 /BaseFont /X >>");
    let c = d.stream(
        "",
        b"BT /F2 12 Tf 72 700 Td (MARK) Tj 0 -20 Td <8182> Tj ET",
    );
    let p = format!("/Resources << /Font << /F2 {broken} 0 R >> >> /Contents {c} 0 R");
    let x = extract(&d.finish(&[p], ""));
    let why = "member 1 read only in part (text in a font that could not be loaded)";
    assert_eq!(partial(&x), why);
    assert_eq!(texts(&x)[0].1, "MARK");
}

#[test]
fn text_is_read_in_patterns_masks_glyphs_and_hidden_layers() {
    let body = "BT /F1 12 Tf 72 700 Td (BODY) Tj ET";
    type Case = fn(&mut PdfDoc, &str) -> (String, &'static str);
    let cases: [(&str, Case); 4] = [
        ("tiling pattern", |d, fonts| {
            let entries = format!("/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 600 100] /XStep 600 /YStep 100 {fonts}");
            let p = d.stream(&entries, b"BT /F1 12 Tf 72 50 Td (MARK) Tj ET");
            (
                format!("/Pattern << /P1 {p} 0 R >>"),
                "/Pattern cs /P1 scn 0 0 612 792 re f",
            )
        }),
        ("soft mask", |d, fonts| {
            let entries = format!("{FORM} /Group << /S /Transparency /CS /DeviceGray >> {fonts}");
            let g = d.stream(&entries, b"BT /F1 12 Tf 72 50 Td (MARK) Tj ET");
            let state = format!(
                "/ExtGState << /G1 << /SMask << /Type /Mask /S /Luminosity /G {g} 0 R >> >> >>"
            );
            (state, "/G1 gs 0 0 612 792 re f")
        }),
        ("glyph", |d, fonts| {
            let g = d.stream("", b"600 0 d0 BT /F1 1 Tf 72 50 Td (MARK) Tj ET");
            let font = d.add(format!("<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {g} 0 R >> /Encoding << /Type /Encoding /Differences [97 /a] >> /FirstChar 97 /LastChar 97 /Widths [600] {fonts} >>"));
            // The fonts of a page are one dictionary, so this one comes by way
            // of a form.
            let form = d.stream(
                &format!("{FORM} /Resources << /Font << /F3 {font} 0 R >> >>"),
                b"/F3 12 Tf",
            );
            (format!("/XObject << /X {form} 0 R >>"), "/X Do")
        }),
        ("layer", |d, _| {
            let layer = d.add("<< /Type /OCG /Name (Hidden) >>");
            (
                format!("/Properties << /L {layer} 0 R >>"),
                "/OC /L BDC BT /F1 12 Tf 72 50 Td (MARK) Tj ET EMC",
            )
        }),
    ];
    for (what, case) in cases {
        let mut d = PdfDoc::default();
        let font = d.helvetica();
        let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
        let (resources, draw) = case(&mut d, &fonts);
        let layers = match what {
            "layer" => {
                let n = d.add("null") - 1;
                format!("/OCProperties << /OCGs [{n} 0 R] /D << /OFF [{n} 0 R] >> >>")
            }
            _ => String::new(),
        };
        let p = page(&mut d, format!("{body} {draw}").as_bytes(), &resources, "");
        assert_eq!(
            page_text(&d.finish_with(&[p], "", &layers, "")),
            "BODY\nMARK",
            "{what}"
        );
    }
}

#[test]
fn values_of_fields_and_notes_are_read_when_they_are_not_drawn() {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
    let look = d.stream(
        &format!("{FORM} {fonts}"),
        b"BT /F1 10 Tf 2 5 Td (DRAWN11) Tj ET",
    );
    let parent = d.add("<< /FT /Tx /T (group) /V (INHERITED22) >>");
    let annotations = [
        format!("/Subtype /Widget /FT /Tx /V (DRAWN11) /AP << /N {look} 0 R >>"),
        "/Subtype /Widget /FT /Tx /V (TYPED33) /AP << /N 999 0 R >>".into(),
        format!("/Subtype /Widget /Parent {parent} 0 R"),
        // UTF-16, an array, and a hidden note.
        "/Subtype /Widget /FT /Ch /V [<FEFF00570049004400450034> (CHOICE55)]".into(),
        "/Subtype /Text /F 2 /Contents (NOTE66\\rline)".into(),
        // Nothing was entered in these.
        "/Subtype /Widget /FT /Tx /V ()".into(),
        "/Subtype /Widget /FT /Btn /V /Off".into(),
    ];
    let annotations: Vec<String> = annotations
        .iter()
        .map(|a| {
            format!(
                "{} 0 R",
                d.add(format!("<< /Type /Annot /Rect [72 500 272 520] {a} >>"))
            )
        })
        .collect();
    let shown = annotations.join(" ");
    // A field that no page shows.
    let alone = d.add("<< /FT /Tx /T (alone) /V (NOWHERE77) >>");
    let form = format!("/AcroForm << /Fields [{shown} {parent} 0 R {alone} 0 R] >>");
    let p = page(
        &mut d,
        &pdf_lines("BODY"),
        "",
        &format!("/Annots [{shown}]"),
    );
    let x = extract(&d.finish_with(&[p], "", &form, ""));
    assert_eq!(x.status(), TargetStatus::Scanned);
    let want = "BODY\nDRAWN11\nTYPED33\nINHERITED22\nWIDE4\nCHOICE55\nNOTE66\nline";
    assert_eq!(
        texts(&x),
        [
            ("page/1".into(), want.into()),
            ("form".into(), "NOWHERE77".to_string())
        ]
    );
}

// Text that depends on what draws it.

/// A document whose only page draws `content` with Helvetica as `/F1` and a
/// [`mapped_font`] as `/F2`, in which `<00010002>` and `(ABCD)` read `HI`. `add` gives its
/// other resources.
fn with_fonts(content: &str, add: impl FnOnce(&mut PdfDoc, usize) -> String) -> Vec<u8> {
    let mut d = PdfDoc::default();
    let f1 = d.helvetica();
    let f2 = mapped_font(
        &mut d,
        "<0001> <0048>\n<0002> <0049>\n<4142> <0048>\n<4344> <0049>",
    );
    let rest = add(&mut d, f2);
    let c = d.deflated("", content.as_bytes());
    let p =
        format!("/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> {rest} >> /Contents {c} 0 R");
    d.finish(&[p], "")
}

#[test]
fn a_form_that_names_no_font_is_read_in_the_one_it_is_drawn_with() {
    let show = b"BT 72 600 Td <00010002> Tj ET";
    // With no resources of its own, and with some that have no font.
    for entries in [FORM.to_string(), format!("{FORM} /Resources << >>")] {
        for (set, why) in [("/F2 12 Tf", "by name"), ("/G1 gs", "by graphics state")] {
            let content = format!("BT /F1 9 Tf 72 700 Td (BODY) Tj ET {set} /X1 Do");
            let bytes = with_fonts(&content, |d, f2| {
                let form = d.stream(&entries, show);
                format!(
                    "/XObject << /X1 {form} 0 R >> /ExtGState << /G1 << /Font [{f2} 0 R 12] >> >>"
                )
            });
            assert_eq!(page_text(&bytes), "BODY\nHI", "{why}");
        }
    }
    // Through a form between them, and deeper than forms are read in place.
    let bytes = with_fonts("/F2 12 Tf /X1 Do /F1 12 Tf /X1 Do", |d, _| {
        let mut form = d.stream(FORM, b"BT 72 600 Td <00010002> Tj <4142> Tj ET");
        for _ in 0..90 {
            let own = format!("{FORM} /Resources << /XObject << /X {form} 0 R >> >>");
            form = d.stream(&own, b"/X Do");
        }
        format!("/XObject << /X1 {form} 0 R >>")
    });
    let text = &texts(&extract(&bytes))[0].1;
    assert!(text.contains("HI") && text.contains("AB"), "{text:?}");
}

#[test]
fn a_form_is_read_again_for_each_font_and_resources_it_is_drawn_with() {
    // The same codes are other characters in the other font.
    let bytes = with_fonts("/F2 9 Tf /X1 Do /F1 9 Tf /X1 Do", |d, _| {
        let form = d.stream(FORM, b"BT 72 600 Td <00010002> Tj <4142> Tj ET");
        format!("/XObject << /X1 {form} 0 R >>")
    });
    let text = &texts(&extract(&bytes))[0].1;
    assert!(text.contains("HI") && text.contains("AB"), "{text:?}");
    // A form without resources takes those of the form that draws it.
    let bytes = with_fonts("/A Do /B Do", |d, f2| {
        let shared = d.stream(FORM, b"BT /F 9 Tf 72 600 Td <00010002> Tj ET");
        let other = mapped_font(d, "<0001> <004C>\n<0002> <004F>");
        let mut caller = |font: usize| {
            d.stream(
                &format!(
                    "{FORM} /Resources << /Font << /F {font} 0 R >> /XObject << /S {shared} 0 R >> >>"
                ),
                b"/S Do",
            )
        };
        let (a, b) = (caller(f2), caller(other));
        format!("/XObject << /A {a} 0 R /B {b} 0 R >>")
    });
    assert_eq!(page_text(&bytes), "HI\nLO");
}

/// The text of a document whose only page draws `content` with the forms
/// `forms`, the first as `/A`, the second as `/B`, and so on. Each names all
/// of them, and has the entries and the content given; `FONTS` in the entries
/// stands for the fonts of [`with_fonts`], which the page has too.
fn with_forms(content: &str, forms: &[(&str, &str)]) -> String {
    let bytes = with_fonts(content, |d, f2| {
        let first = d.add("null") + 1;
        let all: String = (0..forms.len())
            .map(|i| format!("/{} {} 0 R ", char::from(b'A' + i as u8), first + i))
            .collect();
        for (entries, content) in forms {
            let entries = entries.replace("FONTS", &format!("/Font << /F2 {f2} 0 R >>"));
            let own = format!("{FORM} /Resources << /XObject << {all} >> {entries} >>");
            d.stream(&own, content.as_bytes());
        }
        format!("/XObject << {all} >>")
    });
    let x = extract(&bytes);
    assert_eq!(x.status(), TargetStatus::Scanned, "{content} {forms:?}");
    texts(&x).remove(0).1
}

/// Reads `ABCD` in Helvetica and `HI` in `/F2`.
const HI: &str = "BT 72 600 Td (ABCD) Tj ET";

#[test]
fn a_form_passed_over_still_counts_for_the_forms_around_it() {
    // `/A` has the text, and is passed over inside the others because it was
    // just read at that place in that font. They have text all the same.
    let (one, two, three) = (("", "/A Do"), ("", "/B Do"), ("", "/C Do"));
    for (content, forms) in [
        ("/A Do /B Do /F2 9 Tf /B Do", vec![("", HI), one]),
        ("/A Do /C Do /F2 9 Tf /C Do", vec![("", HI), one, two]),
        (
            "/B Do /D Do /F2 9 Tf /D Do",
            vec![("", HI), one, two, three],
        ),
    ] {
        let t = with_forms(&format!("/F1 9 Tf {content}"), &forms);
        assert!(t.contains("HI"), "{content}: {t:?}");
    }
    // The same for a place, where only the text tells.
    let half = ("FONTS", "BT /F2 10 Tf 0 0 Td <00020001> Tj ET");
    let page = "/A Do /B Do BT /F2 10 Tf 72 700 Td <00010002> Tj ET 1 0 0 1 84 700 cm /B Do";
    assert!(with_forms(page, &[half, one]).contains("HIIH"));
}

#[test]
fn forms_that_draw_each_other_are_read_in_every_font_and_place() {
    let set = "/F1 9 Tf";
    let text = format!("{HI} /B Do");
    for (what, content, forms) in [
        (
            "seen in the cycle first",
            "/A Do /F2 9 Tf /B Do",
            vec![("", text.as_str()), ("", "/A Do")],
        ),
        (
            "a longer one",
            "/A Do /F2 9 Tf /C Do",
            vec![("", text.as_str()), ("", "/C Do"), ("", "/A Do")],
        ),
        (
            "text at its end",
            "/B Do /F2 9 Tf /A Do",
            vec![
                ("", "/B Do"),
                ("", "/C Do"),
                ("", "/A Do BT 72 600 Td (ABCD) Tj ET"),
            ],
        ),
        (
            "by itself, in another font",
            "/A Do",
            vec![("FONTS", "BT 72 600 Td (ABCD) Tj ET /F2 9 Tf /A Do")],
        ),
        (
            "by way of another, in another font",
            "/A Do",
            vec![("", text.as_str()), ("FONTS", "/F2 9 Tf /A Do")],
        ),
    ] {
        let t = with_forms(&format!("{set} {content}"), &forms);
        assert!(t.contains("HI"), "{what}: {t:?}");
    }
    // What a cycle leaves out because it has no end is read where the form is
    // drawn without it: `/B` draws `/A` right after the text of `/A`, at the
    // place and with the font and names it had inside of `/A`.
    let page = "/F2 10 Tf 1 0 0 1 72 600 cm /A Do 1 0 0 1 0 -50 cm /B Do";
    let bytes = with_fonts(page, |d, _| {
        let a = d.add("null") + 1;
        d.stream(FORM, b"BT <00010002> Tj ET 1 0 0 1 0 -50 cm /B Do");
        d.stream(FORM, b"1 0 0 1 12 50 cm /A Do");
        format!("/XObject << /A {a} 0 R /B {} 0 R >>", a + 1)
    });
    assert_eq!(page_text(&bytes), "HIHI");
    // Forms that draw each other without end are read to an end.
    let twice = "BT /F2 9 Tf (ABCD) Tj ET 1 0 0 1 9 9 cm /A Do /B Do 1 0 0 1 0 9 cm /A Do /B Do";
    assert!(with_forms("/A Do /B Do", &[("FONTS", twice), ("FONTS", twice)]).contains("HI"));
}

#[test]
fn objects_that_lead_back_to_themselves_are_found() {
    // The page's resources are also those of `/B`, inside of `/A`, which has
    // another font by the name.
    let mut d = PdfDoc::default();
    let f1 = d.helvetica();
    let f2 = mapped_font(&mut d, "<0001> <0048>\n<0002> <0049>");
    let shared = d.add("null") + 3;
    let b = d.stream(
        &format!("{FORM} /Resources {shared} 0 R"),
        b"BT /F 9 Tf 72 600 Td <00010002> Tj ET",
    );
    let a = d.stream(
        &format!("{FORM} /Resources << /Font << /F {f1} 0 R >> /XObject << /B {b} 0 R >> >>"),
        b"/B Do",
    );
    let own = format!("<< /Font << /F {f2} 0 R >> /XObject << /A {a} 0 R >> >>");
    assert_eq!(d.add(own), shared);
    let c = d.stream("", b"/A Do");
    let p = format!("/Resources {shared} 0 R /Contents {c} 0 R");
    assert_eq!(page_text(&d.finish(&[p], "")), "HI");

    // The pattern of a form draws the form, in another font.
    let bytes = with_fonts("/F1 9 Tf /A Do", |d, f2| {
        let pattern = d.add("null") + 2;
        let form = d.stream(
            &format!("{FORM} /Resources << /Pattern << /P {pattern} 0 R >> >>"),
            format!("{HI} /Pattern cs /P scn").as_bytes(),
        );
        let entries = format!("/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 9 9] /XStep 9 /YStep 9 /Resources << /Font << /F2 {f2} 0 R >> /XObject << /A {form} 0 R >> >>");
        assert_eq!(d.stream(&entries, b"/F2 9 Tf /A Do"), pattern);
        format!("/XObject << /A {form} 0 R >>")
    });
    assert!(texts(&extract(&bytes))[0].1.contains("HI"));
}

#[test]
fn a_form_for_each_character_is_read_at_any_scale() {
    for scale in ["1", "0.001", "0.00004", "0.0000001"] {
        let mut content = format!("{scale} 0 0 {scale} 0 0 cm\n");
        for i in 0..6 {
            content.push_str(&format!("q 1 0 0 1 {} 700 cm /A Do Q\n", 72 + 6 * i));
        }
        let form = ("FONTS", "BT /F2 10 Tf <0001> Tj ET");
        assert_eq!(with_forms(&content, &[form]), "HHHHHH", "{scale}");
    }
}

#[test]
fn a_form_with_nothing_to_draw_on_one_page_is_read_on_another() {
    // It has no resources, and only the second page has the mask it names.
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let form = d.stream(FORM, b"/G1 gs 0 0 9 9 re f");
    let mask = format!("{FORM} /Group << /S /Transparency /CS /DeviceGray >> /Resources << /Font << /F1 {font} 0 R >> >>");
    let mask = d.stream(&mask, b"BT /F1 9 Tf 72 600 Td (MASKED) Tj ET");
    let state =
        format!("/ExtGState << /G1 << /SMask << /Type /Mask /S /Luminosity /G {mask} 0 R >> >> >>");
    let pages = ["", state.as_str()].map(|state| {
        let resources = format!("/XObject << /X1 {form} 0 R >> {state}");
        page(&mut d, b"/X1 Do", &resources, "")
    });
    let want = [("page/2".to_string(), "MASKED".to_string())];
    assert_eq!(texts(&extract(&d.finish(&pages, ""))), want);
}

#[test]
fn text_in_a_font_that_is_not_given_makes_the_page_partial() {
    let why = "member 1 read only in part (text in a font that is not given)";
    for (what, show) in [
        ("no font by the name", "/F9 12 Tf (MARK) Tj"),
        ("no font", "(MARK) Tj"),
        ("no font in the state", "/G1 gs (MARK) Tj"),
    ] {
        let x = extract(&with_fonts(&format!("BT 72 700 Td {show} ET"), |_, _| {
            "/ExtGState << /G1 << /Font [999 0 R 12] >> >>".into()
        }));
        assert_eq!(partial(&x), why, "{what}");
        assert_eq!(texts(&x)[0].1, "MARK", "{what}");
    }
    // A pattern may or may not mean the font in use where it is set.
    let pattern = "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 600 100] /XStep 600 /YStep 100 /Resources << >>";
    let content = "/F2 12 Tf /Pattern cs /P1 scn 0 0 612 792 re f";
    let x = extract(&with_fonts(content, |d, _| {
        let p = d.stream(pattern, b"BT 5 5 Td <00010002> Tj ET");
        format!("/Pattern << /P1 {p} 0 R >>")
    }));
    assert_eq!((partial(&x).as_str(), texts(&x)[0].1.as_str()), (why, "HI"));
    // Nothing is drawn without a font here.
    let bytes = with_fonts("BT () Tj [-9 ()] TJ /F1 9 Tf (BODY) Tj ET", |_, _| {
        "".into()
    });
    assert_eq!(page_text(&bytes), "BODY");
}

#[test]
fn text_that_goes_on_in_a_form_stays_in_one_piece() {
    let fonts = |d: &mut PdfDoc| format!("/Resources << /Font << /F1 {} 0 R >> >>", d.helvetica());
    // Half on the page and half in a form. `HALF` is 2.5 em wide.
    let halves = |content: &str| {
        with_fonts(content, |d, _| {
            let entries = format!("{FORM} /Matrix [1 0 0 1 107 0] {}", fonts(d));
            let form = d.stream(&entries, b"BT /F1 10 Tf (9901) Tj ET");
            format!("/XObject << /X1 {form} 0 R >>")
        })
    };
    let place = "q 1 0 0 1 -10 700 cm /X1 Do Q";
    let half = "BT /F1 10 Tf 72 700 Td (HALF) Tj ET";
    assert_eq!(page_text(&halves(&format!("{half} {place}"))), "HALF9901");
    let label = "BT /F1 10 Tf 60 700 Td (key:) Tj ET";
    assert_eq!(page_text(&halves(&format!("{label} {place}"))), "key: 9901");
    let above = "q 1 0 0 1 -10 720 cm /X1 Do Q";
    assert_eq!(page_text(&halves(&format!("{half} {above}"))), "HALF\n9901");

    // A form for each character, as it is drawn: some twice, none lost.
    let word = "ABBACAB";
    let mut content = String::new();
    for (i, c) in word.chars().enumerate() {
        content.push_str(&format!("q 1 0 0 1 {} 700 cm /{c} Do Q\n", 72 + 7 * i));
    }
    let bytes = with_fonts(&content, |d, _| {
        let entries = format!("{FORM} {}", fonts(d));
        let mut forms = String::new();
        for c in ["A", "B", "C"] {
            let show = format!("BT /F1 10 Tf ({c}) Tj ET");
            let form = d.stream(&entries, show.as_bytes());
            forms.push_str(&format!("/{c} {form} 0 R "));
        }
        format!("/XObject << {forms} >>")
    });
    assert_eq!(page_text(&bytes), word);

    // A label drawn again where it was, with another value after it.
    let content = "/F2 10 Tf 1 0 0 1 72 700 cm /A Do q 1 0 0 1 12 0 cm /B Do Q /A Do /A Do 1 0 0 1 12 0 cm /C Do";
    let show = ["0001", "0002", "00020001"].map(|codes| format!("BT <0001{codes}> Tj ET"));
    let forms = show.each_ref().map(|s| ("", s.as_str()));
    assert_eq!(with_forms(content, &forms), "HHHI\nHHHIH");

    // A form, a saved state, or a matrix in the middle of a line of text does
    // not lose the place where it goes on, nor the gap before it.
    let far = "q 1 0 0 1 300 100 cm /X1 Do Q";
    for (between, want) in [
        (far, "ONE\n9901\nTWO"),
        ("/X1 Do", "ONE\n9901\nTWO"),
        ("q /F1 99 Tf 5 Tc Q", "ONETWO"),
        ("[-900] TJ q Q", "ONE TWO"),
        ("1 0 0 1 0 0 cm", "ONETWO"),
        ("1 0 0 1 0 40 cm", "ONE\nTWO"),
    ] {
        let line = format!("BT /F1 10 Tf 6 Ts 72 700 Td (ONE) Tj {between} (TWO) Tj ET");
        assert_eq!(page_text(&halves(&line)), want, "{between}");
    }

    // What a pattern draws is read by itself, wherever it is.
    let content = format!("{half} /Pattern cs /P1 scn 0 0 612 792 re f");
    let bytes = with_fonts(&content, |d, _| {
        let entries = format!("/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 600 800] /XStep 600 /YStep 800 {}", fonts(d));
        let p = d.stream(&entries, b"BT /F1 10 Tf 97.5 700 Td (9901) Tj ET");
        format!("/Pattern << /P1 {p} 0 R >>")
    });
    assert_eq!(page_text(&bytes), "HALF\n9901");
}

#[test]
fn a_form_drawn_too_often_to_be_read_each_time_makes_the_page_partial() {
    // Drawn 2^40 times, each at another place.
    let nested = |text: &[u8]| {
        let mut d = PdfDoc::default();
        let font = d.helvetica();
        let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
        let mut next = d.stream(&format!("{FORM} {fonts}"), text);
        for i in 0..40u64 {
            let own = format!("{FORM} /Resources << /XObject << /X {next} 0 R >> >>");
            let draw = format!("/X Do 1 0 0 1 0 {} cm /X Do", 1u64 << i);
            next = d.stream(&own, draw.as_bytes());
        }
        let xobject = format!("/XObject << /X {next} 0 R >>");
        let p = page(
            &mut d,
            &[&pdf_lines("BODY"), &b" /X Do"[..]].concat(),
            &xobject,
            "",
        );
        d.finish(&[p], "")
    };
    let start = Instant::now();
    let x = extract(&nested(b"BT /F1 12 Tf 72 600 Td (DEEPTEXT) Tj ET"));
    let why = "member 1 read only in part (a form drawn too many times)";
    assert_eq!(partial(&x), why);
    assert!(texts(&x)[0].1.contains("DEEPTEXT"));
    // Without text it adds nothing, however often it is drawn.
    assert_eq!(page_text(&nested(b"0 0 9 9 re f")), "BODY");
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn links_rich_text_and_every_look_without_a_state_are_read() {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
    let mut look = |text: &str| {
        d.stream(
            &format!("{FORM} {fonts}"),
            format!("BT /F1 9 Tf 2 5 Td ({text}) Tj ET").as_bytes(),
        )
    };
    let (on, off) = (look("LOOKON"), look("LOOKOFF"));
    let looks = format!("/AP << /N << /On {on} 0 R /Off {off} 0 R >> >>");
    let rich = d.stream(
        "",
        b"<?xml version=\"1.0\"?><body><p>RICH<b>STREAM</b></p><p\ndir=\"ltr\">two &lt;&#65;&#x42;&amp; R&D</p></body>",
    );
    let annotations = [
        "/Subtype /Link /A << /S /URI /URI (https://example.test/?id=LINK11) >>".into(),
        format!("/Subtype /Widget {looks}"),
        "/Subtype /FreeText /RC (<p>RICHTEXT</p>)".into(),
        format!("/Subtype /FreeText /RC {rich} 0 R"),
    ];
    let annotations =
        annotations.map(|a: String| format!("<< /Type /Annot /Rect [0 0 9 9] {a} >>"));
    let annots = format!("/Annots [{}]", annotations.join(" "));
    let p = page(&mut d, &pdf_lines("BODY"), "", &annots);
    let text = page_text(&d.finish(&[p], ""));
    let want = "BODY\nLOOKOFF\nLOOKON\nhttps://example.test/?id=LINK11\nRICHTEXT\nRICHSTREAM\ntwo <AB& R&D";
    assert_eq!(text, want);
}

// Documents that cannot be read, or not whole.

/// Why a document is partial whose page draws the text `BODY` and then what
/// `contents` adds after it, as a further entry of the page's contents.
fn partial_with(contents: impl FnOnce(&mut PdfDoc) -> String) -> String {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let first = d.deflated("", &pdf_lines("BODY"));
    let more = contents(&mut d);
    let p = format!("/Resources << /Font << /F1 {font} 0 R >> >> /Contents [{first} 0 R {more}]");
    let x = extract(&d.finish(&[p], ""));
    let why = partial(&x);
    assert!(texts(&x)[0].1.starts_with("BODY"));
    why.strip_prefix("member 1 read only in part (")
        .unwrap_or(&why)
        .to_string()
}

#[test]
fn content_that_is_damaged_or_missing_is_never_passed_over() {
    let damaged = "its data ends early or is corrupt)";
    let long: String = (0..400)
        .map(|i| format!("BT /F1 9 Tf (line {}) Tj ET\n", i * 7919))
        .collect();
    let z = synth::zlib(long.as_bytes());
    let half = z.len() / 2;
    let mut corrupt = z.clone();
    corrupt[half..half + 40].fill(0xff);
    let flate = "/Filter /FlateDecode";
    for (what, entries, data) in [
        ("cut", flate, &z[..half]),
        ("corrupt", flate, &corrupt[..]),
        (
            "not deflated",
            flate,
            &[0x78, 0x9c, 0xff, 0xff, 0xff, 0xff][..],
        ),
        (
            "cut in base 16",
            "/Filter [/ASCIIHexDecode /FlateDecode]",
            &hex(&z[..half])[..],
        ),
        (
            "cut inside another deflated stream",
            "/Filter [/FlateDecode /FlateDecode]",
            &synth::zlib(&z[..half])[..],
        ),
        ("unknown filter", "/Filter /Foo", &b"q Q"[..]),
    ] {
        let why = partial_with(|d| format!("{} 0 R", d.stream(entries, data)));
        assert_eq!(why, damaged, "{what}");
    }
    let missing = "content it refers to is missing)";
    assert_eq!(partial_with(|_| "998 0 R".into()), missing);
    let resources = |kind: fn(&mut PdfDoc) -> usize| {
        let mut d = PdfDoc::default();
        let of = kind(&mut d);
        let form = d.stream(&format!("{FORM} /Resources {of} 0 R"), b"0 0 9 9 re f");
        let xobject = format!("/XObject << /X {form} 0 R >>");
        let content = [&pdf_lines("BODY"), &b" /X Do"[..]].concat();
        let p = page(&mut d, &content, &xobject, "");
        extract(&d.finish(&[p], "")).status()
    };
    let why = format!("member 1 read only in part ({missing}");
    assert_eq!(resources(|_| 999), TargetStatus::Partial { not_read: why });
    // Of the wrong kind, but there.
    assert_eq!(resources(|d| d.stream("", b"")), TargetStatus::Scanned);
    let why = partial_with(|d| {
        format!(
            "{} 0 R",
            d.stream("", b"BT /F1 12 Tf 72 600 Td <<<< (x ] ) >> (LOST) Tj ET")
        )
    });
    assert_eq!(why, "content after a malformed operator)");
    // The checksum, and a few bytes of it, are often left out.
    let mut d = PdfDoc::default();
    let z = synth::zlib(&pdf_lines("WHOLE"));
    let font = d.helvetica();
    let c = d.stream(flate, &z[..z.len() - 4]);
    let p = format!("/Resources << /Font << /F1 {font} 0 R >> >> /Contents {c} 0 R");
    assert_eq!(page_text(&d.finish(&[p], "")), "WHOLE");
}

fn hex(data: &[u8]) -> Vec<u8> {
    data.iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

#[test]
fn pages_and_files_that_are_not_read_are_counted() {
    let one = |kids: &str, catalog: &str| {
        let mut d = PdfDoc::default();
        let p = page(&mut d, &pdf_lines("BODY"), "", "");
        extract(&d.finish_with(&[p], kids, catalog, ""))
    };
    let x = one("997 0 R 998 0 R", "");
    assert_eq!(
        partial(&x),
        "members 2..3 not scanned (page missing from the document)"
    );
    // Nothing in the tree is missing, but it claims more pages than it has.
    let mut bytes = synth::pdf(&["BODY"]);
    let count = bytes.windows(8).position(|w| w == b"/Count 1").unwrap();
    bytes[count + 7] = b'4';
    assert_eq!(
        partial(&extract(&bytes)),
        "members 2..4 not scanned (page missing from the document)"
    );
    let files = "/Names << /EmbeddedFiles << /Names [(a) 990 0 R (b) 991 0 R] >> >>";
    assert_eq!(
        partial(&one("", files)),
        "members 2..3 not scanned (attached file)"
    );
    // One in the annotation itself, one by reference, and a link to a file
    // that is not in the document.
    let mut d = PdfDoc::default();
    let spec = |file: &str| format!("<< /Type /Filespec /F (a.txt) {file} >>");
    let inside = "/EF << /F 990 0 R >>";
    let by_reference = d.add(spec(inside));
    let annots: Vec<String> = [spec(inside), format!("{by_reference} 0 R"), spec("")]
        .iter()
        .map(|fs| format!("<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 9 9] /FS {fs} >>"))
        .collect();
    let annots = format!("/Annots [{}]", annots.join(" "));
    let p = page(&mut d, &pdf_lines("BODY"), "", &annots);
    assert_eq!(
        partial(&extract(&d.finish(&[p], ""))),
        "members 2..3 not scanned (attached file)"
    );
    // One that only the catalog says belongs to the document, and one that the
    // page and the list of files both name.
    let mut d = PdfDoc::default();
    let alone = d.add(spec(inside));
    let both = d.add(spec(inside));
    let p = page(&mut d, &pdf_lines("BODY"), "", &format!("/AF [{both} 0 R]"));
    let catalog =
        format!("/AF [{alone} 0 R] /Names << /EmbeddedFiles << /Names [(a) {both} 0 R] >> >>");
    assert_eq!(
        partial(&extract(&d.finish_with(&[p], "", &catalog, ""))),
        "members 2..3 not scanned (attached file)"
    );
    // A page whose only content is missing, and no other text.
    let mut d = PdfDoc::default();
    let p = page(&mut d, b"", "", "").replace("/Contents ", "/Contents 99");
    assert_eq!(
        unscanned(&extract(&d.finish(&[p], ""))),
        "pdf content missing or damaged"
    );
}

#[test]
fn a_document_without_text_is_unscanned() {
    let x = extract(&drawn(b"0 0 1 rg 72 72 200 200 re f\n"));
    let why = "pdf has no text layer (text in images is not read)";
    assert_eq!(unscanned(&x), why);
    let x = extract(&PdfDoc::default().finish(&[], ""));
    assert_eq!(unscanned(&x), "pdf has no readable page");
}

/// A document with a page for each of `pages`: what it draws, and the entries
/// of its dictionary. It can draw with Helvetica as `/F1`, an image as `/I`, a
/// stencil as `/S`, a pattern of the image as `/P`, and forms that draw the
/// image on the unit square: `/F`, `/N` by way of `/F`, `/M` with a matrix that
/// makes it as large as the page, `/B` with bounds that leave a hundredth of
/// it, `/G`, which takes the image from the page, `/T`, which draws it on a
/// twentieth, and `/C`, which shows a hundredth of it.
fn pictures(pages: &[(&str, &str)]) -> Vec<u8> {
    let mut d = PdfDoc::default();
    let image = "/Type /XObject /Subtype /Image /Width 1 /Height 1";
    let i = d.stream(
        &format!("{image} /BitsPerComponent 8 /ColorSpace /DeviceGray"),
        b"x",
    );
    let s = d.stream(&format!("{image} /ImageMask true"), b"\0");
    let own = |name: &str, n: usize| format!("/Resources << /XObject << /{name} {n} 0 R >> >>");
    let of_image = own("I", i);
    let f = d.stream(&format!("{FORM} {of_image}"), b"/I Do");
    let n = d.stream(
        &format!("{FORM} {}", own("F", f)),
        b"q 1 0 0 1 0 0 cm /F Do Q",
    );
    let m = d.stream(
        &format!("{FORM} /Matrix [612 0 0 792 0 0] {of_image}"),
        b"/I Do",
    );
    let small = FORM.replace("612 792", ".1 .1");
    let b = d.stream(&format!("{small} {of_image}"), b"/I Do");
    let g = d.stream(FORM, b"/I Do");
    let t = d.stream(&format!("{FORM} {of_image}"), b"q .05 0 0 1 0 0 cm /I Do Q");
    let c = d.stream(&format!("{FORM} {of_image}"), b"0 0 .1 .1 re W n /I Do");
    let tile = "/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1";
    let size = "/BBox [0 0 1 1] /XStep 1 /YStep 1";
    let p = d.stream(&format!("{tile} {size} {of_image}"), b"/I Do");
    let forms =
        format!("/F {f} 0 R /N {n} 0 R /M {m} 0 R /B {b} 0 R /G {g} 0 R /T {t} 0 R /C {c} 0 R");
    let named = format!("/XObject << /I {i} 0 R /S {s} 0 R {forms} >> /Pattern << /P {p} 0 R >>");
    let pages: Vec<String> = pages
        .iter()
        .map(|(c, entries)| page(&mut d, c.as_bytes(), &named, entries))
        .collect();
    d.finish(&pages, "")
}

const TEXT: (&str, &str) = ("BT /F1 12 Tf 72 700 Td (TOKEN) Tj ET", "");
const SCAN: (&str, &str) = ("q 612 0 0 792 0 0 cm /I Do Q", "");

/// Text in images is not read, so a page that shows nothing else is not passed
/// over in a document that has text.
#[test]
fn pages_that_show_only_images_make_a_document_partial() {
    let tiles: String = (0..40)
        .flat_map(|x| (0..40).map(move |y| (x * 8, y * 8)))
        .map(|(x, y)| format!("q 8 0 0 8 {x} {y} cm /I Do Q\n"))
        .collect();
    for shown in [
        SCAN,
        ("q 612 0 0 792 0 0 cm /S Do Q", ""),
        (
            "q 612 0 0 792 0 0 cm BI /W 1 /H 1 /BPC 8 /CS /G ID x EI Q",
            "",
        ),
        // With lines and shapes, turned, and upside down.
        (
            "9 9 m 90 90 l S q 612 0 0 792 0 0 cm /I Do Q 5 5 20 20 re f",
            "",
        ),
        ("q 0 792 -612 0 612 0 cm /I Do Q", ""),
        ("q 612 0 0 -792 0 792 cm /I Do Q", ""),
        // Just enough, whole and in pieces.
        ("q 612 0 0 80 0 300 cm /I Do Q", ""),
        ("q 200 200 -200 200 300 100 cm /I Do Q", ""),
        // 410 of the 4,096 cells, the fewest that count.
        (
            "q 612 0 0 74.25 0 0 cm /I Do Q q 248.625 0 0 9 0 396 cm /I Do Q",
            "",
        ),
        (
            "q 306 0 0 88 0 0 cm /I Do Q q 306 0 0 88 306 0 cm /I Do Q",
            "",
        ),
        (&tiles, ""),
        // In forms, also one that was drawn before, here or on another page.
        ("q 612 0 0 792 0 0 cm /F Do Q", ""),
        ("q 612 0 0 792 0 0 cm /N Do Q", ""),
        ("/M Do", ""),
        ("q 612 0 0 792 0 0 cm /G Do Q", ""),
        (
            "q 306 0 0 88 0 0 cm /F Do Q q 306 0 0 88 306 0 cm /F Do Q",
            "",
        ),
        (
            "q 306 0 0 88 0 0 cm /N Do Q q 306 0 0 88 306 0 cm /N Do Q",
            "",
        ),
        (
            "q 306 0 0 88 0 0 cm /G Do Q q 306 0 0 88 306 0 cm /G Do Q",
            "",
        ),
        // Under a clip that leaves enough, and one that is over.
        ("q 0 0 612 100 re W n 612 0 0 792 0 0 cm /I Do Q", ""),
        (
            "0 0 m 612 0 l 612 99 l 9 9 9 9 0 99 c h W* n q 612 0 0 792 0 0 cm /I Do Q",
            "",
        ),
        ("0 0 m 9 9 612 99 v W n q 612 0 0 792 0 0 cm /I Do Q", ""),
        ("0 0 m 9 9 612 99 y W n q 612 0 0 792 0 0 cm /I Do Q", ""),
        ("q 0 0 9 9 re W n Q q 612 0 0 792 0 0 cm /I Do Q", ""),
        (
            "0 0 9 9 re f 0 0 612 792 re W n q 612 0 0 792 0 0 cm /I Do Q",
            "",
        ),
        (
            "q 400 500 200 250 re W n 200 0 0 250 400 500 cm /F Do Q",
            "",
        ),
        // Pages of another shape.
        (SCAN.0, "/Rotate 90"),
        (SCAN.0, "/UserUnit 10"),
        (
            "q 80 0 0 80 300 300 cm /I Do Q",
            "/CropBox [300 300 400 400]",
        ),
        (SCAN.0, "/CropBox [300 300 300 300]"),
    ] {
        let x = extract(&pictures(&[shown, TEXT, shown, ("", ""), shown]));
        assert_eq!(
            texts(&x),
            [("page/2".to_string(), "TOKEN".to_string())],
            "{shown:?}"
        );
        let why = "3 pages show only images, page 1 the first; text in images is not read";
        assert_eq!(
            partial(&x),
            format!("members 2..4 not scanned ({why})"),
            "{shown:?}"
        );
    }
    let x = extract(&pictures(&[TEXT, SCAN]));
    let why = "page 2 shows only images; text in images is not read";
    assert_eq!(partial(&x), format!("member 2 not scanned ({why})"));

    // Without any text, the document is what it was.
    let no_text = extract(&pictures(&[SCAN, ("", ""), SCAN]));
    assert_eq!(unscanned(&no_text), NO_TEXT);
}

#[test]
fn pages_with_no_image_to_speak_of_do_not() {
    let most = "1000000 0 0 1000000 0 0 cm ".repeat(60);
    let most = format!("q {most} /I Do Q");
    for other in [
        ("", ""),
        ("9 9 m 90 90 l S 5 5 500 700 re f", ""),
        // A logo, an ornament, and not quite enough.
        ("q 90 0 0 40 72 700 cm /I Do Q", ""),
        ("q 90 0 0 40 72 700 cm /F Do Q", ""),
        ("q 612 0 0 9 0 400 cm /I Do Q", ""),
        ("q 612 0 0 60 0 400 cm /I Do Q", ""),
        (
            "q 612 0 0 74.25 0 0 cm /I Do Q q 239 0 0 9 0 396 cm /I Do Q",
            "",
        ),
        // Turned by 45 degrees.
        ("q 90 90 -90 90 300 300 cm /I Do Q", ""),
        // More than can be seen: under a clip, in bounds, and off the page.
        ("q 400 500 50 50 re W n 200 0 0 250 400 500 cm /F Do Q", ""),
        ("q 0 0 50 50 re W n 612 0 0 792 0 0 cm /I Do Q", ""),
        ("q 0 0 50 50 re W n 612 0 0 792 0 0 cm /F Do /N Do Q", ""),
        (
            "q 0 0 99 792 re W n 300 0 99 792 re W n 612 0 0 792 0 0 cm /I Do Q",
            "",
        ),
        (
            "q 612 0 0 792 0 0 cm /B Do Q q 612 0 0 792 0 0 cm /B Do Q",
            "",
        ),
        ("q 612 0 0 792 2000 2000 cm /I Do Q", ""),
        ("q 612 0 0 792 2000 0 cm /F Do Q", ""),
        ("q 612 0 0 792 0 0 cm /T Do /T Do Q", ""),
        ("q 612 0 0 792 0 0 cm /C Do Q", ""),
        // Larger than any number.
        (&most, ""),
        ("q 500 0 0 792 0 0 cm /I Do Q", "/CropBox [501 0 612 792]"),
        // One over the other.
        (&"q 200 0 0 200 9 9 cm /I Do Q ".repeat(7), ""),
        (&"q 200 0 0 200 9 9 cm /F Do Q ".repeat(7), ""),
        // Behind text, or under a text layer.
        (
            "q 612 0 0 792 0 0 cm /I Do Q BT /F1 12 Tf 3 Tr 72 700 Td (TOKEN) Tj ET",
            "",
        ),
        // Known limits.
        ("/Pattern cs /P scn 0 0 612 792 re f", ""),
    ] {
        let x = extract(&pictures(&[TEXT, other, other]));
        assert_eq!(x.status(), TargetStatus::Scanned, "{other:?}");
    }

    // What is wrong with the page says more.
    let x = extract(&pictures(&[TEXT, (&format!("{} /Nothing Do", SCAN.0), "")]));
    let why = "content it refers to is missing";
    assert_eq!(partial(&x), format!("member 2 read only in part ({why})"));
}

/// In an archive the reason says which document it is about.
#[test]
fn an_archive_names_the_documents_that_show_images() {
    let one = pictures(&[TEXT, SCAN]);
    let whole = pictures(&[TEXT]);
    let files = [("a.pdf", &whole), ("in/b.pdf", &one), ("c.pdf", &one)];
    let files = files.map(|(n, b)| (n, b.clone()));
    let nested = synth::zip(&[("n.zip", synth::zip(&files[1..2]))]);
    let targets = scan_all(&[("a.zip", synth::zip(&files)), ("b.zip", nested)]);
    let reason = |t: &TargetReport| match &t.status {
        TargetStatus::Partial { not_read } => not_read.clone(),
        other => panic!("{other:?}"),
    };
    let why = "page 2 shows only images; text in images is not read";
    let (b, c) = (format!("in/b.pdf: {why}"), format!("c.pdf: {why}"));
    let want = format!("member 6 not scanned ({b}); member 8 not scanned ({c})");
    assert_eq!(reason(&targets[0]), want);
    let want = format!("member 4 not scanned (n.zip!/{b})");
    assert_eq!(reason(&targets[1]), want);

    // It stays short however many there are.
    let names: Vec<String> = (0..30).map(|i| format!("{i}.pdf")).collect();
    let many: Vec<_> = names.iter().map(|n| (&n[..], one.clone())).collect();
    let t = scan_all(&[("many.zip", synth::zip(&many))]).remove(0);
    let said = reason(&t);
    assert!(
        said.contains("0.pdf: ") && said.ends_with("; 20 more reasons"),
        "{said}"
    );
}

/// What a form covers does not depend on where it was drawn first.
#[test]
fn images_of_a_form_count_for_what_they_show_where_it_is_drawn() {
    let full = "q 612 0 0 792 0 0 cm /F Do Q";
    // Smaller than any number.
    let least = format!("0.{}1", "0".repeat(400));
    let least = format!("q 612 0 0 792 0 0 cm {least} 0 0 {least} 0 0 cm /F Do Q");
    for first in [
        "q 612 0 0 792 0 0 cm 0 0 0 0 0 0 cm /F Do Q",
        &least,
        "q 612 0 0 792 5000 5000 cm /F Do Q",
        "q 0 0 9 9 re W n 61200 0 0 79200 0 0 cm /F Do Q",
        "q 0.001 0 0 0.001 0 0 cm /F Do Q",
    ] {
        let first = format!("{} {first}", TEXT.0);
        let x = extract(&pictures(&[(&first, ""), (full, "")]));
        let why = "page 2 shows only images; text in images is not read";
        assert_eq!(
            partial(&x),
            format!("member 2 not scanned ({why})"),
            "{first}"
        );
        // The other way round, it shows nothing of itself.
        let x = extract(&pictures(&[
            (full, ""),
            (&first, ""),
            (&first[TEXT.0.len()..], ""),
        ]));
        let why = why.replace('2', "1");
        assert_eq!(
            partial(&x),
            format!("member 2 not scanned ({why})"),
            "{first}"
        );
    }
    // One with more images than are kept apart, drawn twice. Those that are do
    // not cover a tenth.
    let many: String = (0..400)
        .map(|i| format!("q 0 .0025 1 0 0 {} cm /F Do Q\n", f64::from(i) / 400.0))
        .collect();
    let mut d = PdfDoc::default();
    let image = "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8";
    let i = d.stream(&format!("{image} /ColorSpace /DeviceGray"), b"x");
    let own = format!("/Resources << /XObject << /F {i} 0 R >> >>");
    let f = d.stream(&format!("{FORM} {own}"), many.as_bytes());
    let named = format!("/XObject << /F {f} 0 R >>");
    let text = page(&mut d, TEXT.0.as_bytes(), "", "");
    let scan = page(&mut d, full.as_bytes(), &named, "");
    let x = extract(&d.finish(&[text, scan.clone(), scan], ""));
    let why = "2 pages show only images, page 2 the first; text in images is not read";
    assert_eq!(partial(&x), format!("members 2..3 not scanned ({why})"));
}

/// Measuring an image takes as long whatever its shape. Compared with images
/// that touch one cell, so that a slow machine is slow for both.
#[test]
fn many_images_of_any_shape_take_the_time_of_small_ones() {
    let time = |matrix: &str| {
        let images = format!("q {matrix} cm /I Do Q\n").repeat(30_000);
        let doc = pictures(&[(&images, ""), TEXT]);
        let runs = (0..3).map(|_| {
            let start = Instant::now();
            assert_eq!(texts(&extract(&doc)).last().unwrap().1, "TOKEN", "{matrix}");
            start.elapsed()
        });
        runs.min().unwrap()
    };
    let small = time("1 0 0 1 3 3");
    for matrix in [
        "612 792 0.01 -0.01 3 0",
        "612 0 0 792 0 0",
        "0.01 0 0 792 3 0",
    ] {
        let took = time(matrix);
        assert!(took < small * 4, "{matrix}: {took:?}, small ones {small:?}");
    }
}

/// The address of a link is read, but is not what the page says.
#[test]
fn a_page_that_shows_an_image_with_links_is_not_read() {
    let to = "/Subtype /Link /Rect [0 0 9 9] /A << /S /URI /URI (https://example.org/a) >>";
    let links = format!("/Annots [<< /Type /Annot {to} >>]");
    let scan = (SCAN.0, &links[..]);
    let x = extract(&pictures(&[scan, scan, scan]));
    let address = "https://example.org/a".to_string();
    let pages = ["page/1", "page/2", "page/3"];
    assert_eq!(texts(&x), pages.map(|p| (p.to_string(), address.clone())));
    let why = "3 pages show only images, page 1 the first; text in images is not read";
    assert_eq!(partial(&x), format!("members 4..6 not scanned ({why})"));

    let x = extract(&pictures(&[TEXT, ("", &links[..])]));
    assert_eq!(x.status(), TargetStatus::Scanned);
    // What is written in a note is.
    let note = "/Annots [<< /Type /Annot /Subtype /Text /Contents (Paid) >>]";
    let x = extract(&pictures(&[TEXT, (SCAN.0, note)]));
    assert_eq!(x.status(), TargetStatus::Scanned);
}

#[test]
fn a_document_whose_structure_cannot_be_read_is_unscanned() {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    bytes.extend_from_slice(&[0u8; 512]);
    assert_eq!(unscanned(&extract(&bytes)), "pdf structure not readable");
}

#[test]
fn a_document_that_needs_a_password_is_unscanned() {
    let mut d = PdfDoc::default();
    let p = page(&mut d, &pdf_lines("HIDDEN"), "", "");
    let o = "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a";
    let bytes = d.finish(
        &[p],
        &format!("/Encrypt << /Filter /Standard /V 1 /R 2 /O <{o}> /U <{o}> /P -4 >>"),
    );
    assert_eq!(unscanned(&extract(&bytes)), "pdf is encrypted");
}

#[test]
fn pages_past_a_limit_are_counted_as_not_read() {
    let pages: Vec<String> = (1..=6).map(|i| format!("{i}{}", "x".repeat(99))).collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    let doc = synth::pdf(&pages);
    let minute = Duration::from_secs(60);
    let limits = Limits {
        container_members: 2,
        ..Limits::default()
    };
    let x = extract_within(&doc, &limits, minute);
    assert_eq!(x.members.len(), 2);
    assert_eq!(
        partial(&x),
        "members 3..6 not read (limits.container_members)"
    );
    // The text limit falls inside the third page.
    let limits = Limits {
        container_bytes: 250,
        ..Limits::default()
    };
    let x = extract_within(&doc, &limits, minute);
    assert_eq!(x.members.len(), 3);
    assert_eq!(x.members[2].content.bytes.len(), 50);
    assert_eq!(x.total, 6);
    let want = "member 3 read only in part (limits.container_bytes); members 4..6 not read (limits.container_bytes)";
    assert_eq!(partial(&x), want);
    // A text that just fits is whole, whatever empty pages follow it.
    let limits = Limits {
        container_bytes: 100,
        ..Limits::default()
    };
    let x = extract_within(&synth::pdf(&[pages[0], "", ""]), &limits, minute);
    assert_eq!(x.status(), TargetStatus::Scanned);
    let x = extract_within(&synth::pdf(&[pages[0], "", "y"]), &limits, minute);
    assert!(partial(&x).contains("limits.container_bytes"));
}

#[test]
fn a_document_over_the_size_limit_is_not_read() {
    struct Large;
    impl riskgrep_core::classify::Source for Large {
        fn range(&self, _: u64, _: u64) -> std::io::Result<Vec<u8>> {
            panic!("read");
        }
    }
    let (limits, soon) = (Limits::default(), Instant::now() + Duration::from_secs(60));
    let x = container::extract(&PDF, &Large, container::pdf::FILE_MAX + 1, &limits, soon);
    assert_eq!(unscanned(&x), "pdf over 256 MiB not read");
}

// Hostile documents.

#[test]
fn a_stream_that_inflates_without_end_runs_out_of_memory() {
    // 600 MiB of spaces, deflated twice to a few kilobytes.
    let twice = synth::zlib(&synth::zlib_mebibytes(b" ", 600));
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let c = d.stream("/Filter [/FlateDecode /FlateDecode]", &twice);
    let p = format!("/Resources << /Font << /F1 {font} 0 R >> >> /Contents {c} 0 R");
    let x = extract(&d.finish(&[p], ""));
    assert_eq!(unscanned(&x), "pdf reader ran out of memory");
}

#[test]
fn forms_that_draw_each_other_are_each_read_once() {
    // Drawing this as a viewer does would take 2^60 steps.
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let text = b"BT /F1 12 Tf 72 600 Td (DEEPTEXT) Tj ET";
    let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
    let mut next = d.stream(&format!("{FORM} {fonts}"), text);
    for _ in 0..60 {
        next = d.stream(
            &format!("{FORM} /Resources << /XObject << /X {next} 0 R >> >>"),
            b"/X Do /X Do",
        );
    }
    let xobject = format!("/XObject << /X {next} 0 R >>");
    let p = page(&mut d, b"/X Do", &xobject, "");
    assert_eq!(page_text(&d.finish(&[p], "")), "DEEPTEXT");
}

#[test]
fn a_page_that_draws_without_end_is_stopped_and_earlier_pages_are_kept() {
    let start = Instant::now();
    let x = extract_within(
        &synth::pdf_endless("FIRSTPAGE"),
        &Limits::default(),
        Duration::from_secs(8),
    );
    // Half of the budget, so that what was read can still be scanned.
    let took = start.elapsed().as_secs_f64();
    assert!((3.0..8.0).contains(&took), "{took}");
    let want = "member 2 not scanned (pdf reader ran out of time)";
    assert_eq!(partial(&x), want);
    assert_eq!(texts(&x), [("page/1".to_string(), "FIRSTPAGE".to_string())]);
}

#[test]
fn a_form_that_draws_itself_is_not_missing() {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let form = d.reserve();
    let text = "BT /F1 12 Tf 72 600 Td (MARK) Tj ET /X Do";
    let entries =
        format!("{FORM} /Resources << /Font << /F1 {font} 0 R >> /XObject << /X {form} 0 R >> >>");
    let body = format!(
        "<< /Length {} {entries} >>\nstream\n{text}\nendstream",
        text.len()
    );
    d.set(form, body);
    let xobject = format!("/XObject << /X {form} 0 R >>");
    let p = page(&mut d, b"/X Do", &xobject, "");
    // Once as the page draws it, and once in the font it sets itself.
    assert_eq!(page_text(&d.finish(&[p], "")), "MARK\nMARK");
}

#[test]
fn a_form_read_for_one_page_is_read_again_for_the_next() {
    let mut d = PdfDoc::default();
    let font = d.helvetica();
    let fonts = format!("/Resources << /Font << /F1 {font} 0 R >> >>");
    let text = d.stream(
        &format!("{FORM} {fonts}"),
        b"BT /F1 12 Tf 72 600 Td (MARK) Tj ET",
    );
    let x = format!("/XObject << /X {text} 0 R >>");
    let outer = d.stream(&format!("{FORM} /Resources << {x} >>"), b"/X Do");
    // The first page draws the inner form before the one around it.
    let both = format!("/XObject << /X {text} 0 R /Y {outer} 0 R >>");
    let one = page(&mut d, b"/X Do /Y Do", &both, "");
    let two = page(&mut d, b"/Y Do", &both, "");
    let x = extract(&d.finish(&[one, two], ""));
    let want = ["page/1", "page/2"].map(|p| (p.to_string(), "MARK".to_string()));
    assert_eq!(texts(&x), want);
}

#[test]
fn a_value_past_the_text_limit_leaves_the_rest_of_the_document() {
    let limits = Limits {
        container_bytes: 1 << 20,
        ..Limits::default()
    };
    let long = "x y ".repeat(1 << 20);
    for on_page in [true, false] {
        let mut d = PdfDoc::default();
        let first = page(&mut d, &pdf_lines("FIRST"), "", "");
        let (annots, fields) = if on_page {
            let note = "/Type /Annot /Subtype /Text /Rect [0 0 9 9]";
            (
                format!("/Annots [<< {note} /Contents ({long}) >>]"),
                String::new(),
            )
        } else {
            let field = d.add(format!("<< /FT /Tx /T (a) /V ({long}) >>"));
            (
                String::new(),
                format!("/AcroForm << /Fields [{field} 0 R] >>"),
            )
        };
        let second = page(&mut d, &pdf_lines("SECOND"), "", &annots);
        let bytes = d.finish_with(&[first, second], "", &fields, "");
        let x = extract_within(&bytes, &limits, Duration::from_secs(60));
        assert!(
            partial(&x).contains("limits.container_bytes"),
            "{on_page}: {}",
            partial(&x)
        );
        // The text of fields on no page comes first, and here takes it all.
        let first = if on_page { "FIRST" } else { "F" };
        assert_eq!(texts(&x)[0].1, first);
    }
}

#[test]
fn structures_nested_or_referring_to_themselves_do_no_harm() {
    let tint = |function: &str, d: &mut PdfDoc, data: &[u8]| {
        let f = d.deflated(function, data);
        format!("/ColorSpace << /CS0 [/Separation /Spot /DeviceRGB {f} 0 R] >>")
    };
    let paint: &[u8] = b"/CS0 cs 0.5 scn 0 0 9 9 re f BT /F1 12 Tf 72 700 Td (MARK) Tj ET";
    let calculator = "/FunctionType 4 /Domain [0 1] /Range [0 1 0 1 0 1]";
    let deep = 1 << 20;
    for (what, braces) in [
        ("closed", ["{".repeat(deep), "}".repeat(deep)].concat()),
        ("open", "{".repeat(deep)),
    ] {
        let mut d = PdfDoc::default();
        let r = tint(calculator, &mut d, braces.as_bytes());
        let p = page(&mut d, paint, &r, "");
        assert_eq!(page_text(&d.finish(&[p], "")), "MARK", "{what}");
    }
    for space in [
        "[/Pattern SELF]",
        "[/Indexed SELF 1 <000000ffffff>]",
        "[/Separation /Spot /DeviceRGB << /FunctionType 3 /Domain [0 1] /Functions [SELF SELF] /Bounds [0.5] /Encode [0 1 0 1] >>]",
    ] {
        let mut d = PdfDoc::default();
        let n = d.reserve();
        d.set(n, space.replace("SELF", &format!("{n} 0 R")));
        let p = page(&mut d, paint, &format!("/ColorSpace << /CS0 {n} 0 R >>"), "");
        assert_eq!(page_text(&d.finish(&[p], "")), "MARK", "{space}");
    }
    let mut d = PdfDoc::default();
    let form = d.reserve();
    d.set(
        form,
        format!("<< /Length 5 {FORM} /Resources << /XObject << /X {form} 0 R >> >> >>\nstream\n/X Do\nendstream"),
    );
    let xobject = format!("/XObject << /X {form} 0 R >>");
    let p = page(
        &mut d,
        b"BT /F1 12 Tf 72 700 Td (MARK) Tj ET /X Do",
        &xobject,
        "",
    );
    assert_eq!(page_text(&d.finish(&[p], "")), "MARK");
    let nested = [vec![b'['; 400_000], vec![b']'; 400_000]].concat();
    let content = [&pdf_lines("MARK")[..], &nested].concat();
    let x = extract(&drawn(&content));
    assert!(partial(&x).contains("content after a malformed operator"));
    assert_eq!(texts(&x)[0].1, "MARK");
}

#[test]
fn damaged_documents_are_read_or_refused_but_never_stop_the_scan() {
    // Changed bytes reach the parser, the fonts, and the page's operators.
    let doc = synth::pdf(&["First page of text", "Second page of text"]);
    let mut rng = synth::Rng::new(20);
    let mut below = |n: usize| (rng.next_u64() % n as u64) as usize;
    for _ in 0..60 {
        let mut bad = doc.clone();
        for _ in 0..4 {
            let at = 8 + below(bad.len() - 8);
            bad[at] = below(256) as u8;
        }
        let why = format!("{:?}", extract(&bad).status());
        for fault in ["ran out", "no answer", "version"] {
            assert!(!why.contains(fault), "{why}");
        }
    }
}

// The programs, with the helper that belongs to them and with faulty ones.

/// A directory with the program in it, and the shell script `helper` as its
/// helper.
fn installed(helper: Option<&str>) -> tempfile::TempDir {
    warm_up();
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let program = dir.path().join("riskgrep");
    let built = env!("CARGO_BIN_EXE_riskgrep");
    if cfg!(target_os = "macos") {
        // macOS now and then kills a new program of which another path, such
        // as a link in another test's directory, has just been removed.
        fs::copy(built, program).unwrap();
    } else {
        // Linux refuses to run a file that is open for writing, as a copy
        // would be in each process that another test starts meanwhile.
        fs::hard_link(built, program).unwrap();
    }
    if let Some(script) = helper {
        // Written by a process of its own: Linux refuses to run a file that is
        // open for writing, as it would be for a moment in each process that
        // another test starts while this one writes it.
        let write = r#"printf '%s\n' "$1" > "$0" && chmod 755 "$0""#;
        let status = Command::new("sh")
            .args(["-c", write])
            .arg(dir.path().join("riskgrep-pdf-reader"))
            .arg(format!("#!/bin/sh\n{script}"))
            .status();
        assert!(status.unwrap().success());
    }
    dir
}

/// What a scan may take, in milliseconds. Half of it is the reader's, which
/// has to start on a loaded machine, so only a test that waits for it to pass
/// uses the short one.
const LONG: u32 = 60_000;
const SHORT: u32 = 8_000;

/// `riskgrep scan` of `files` in `dir` within `budget`, with the evidence cache
/// when `cached`.
fn scan_files(dir: &Path, budget: u32, cached: bool, files: &[&str]) -> Output {
    let mut scan = scan_command(dir, budget, files);
    scan.args((!cached).then_some("--no-cache"));
    scan.output().unwrap()
}

/// That scan, with the evidence cache.
fn scan_command(dir: &Path, budget: u32, files: &[&str]) -> Command {
    // Compiling the rules takes longer than everything else here, so the runs
    // with one budget share one cache of them.
    static HOMES: OnceLock<tempfile::TempDir> = OnceLock::new();
    let homes = HOMES.get_or_init(|| {
        let homes = tempfile::tempdir().unwrap();
        for budget in [LONG, SHORT] {
            let config = homes.path().join(format!("{budget}/.config/riskgrep"));
            fs::create_dir_all(&config).unwrap();
            let limits = format!("path_allowlist = false\n[limits]\ntime_budget_ms = {budget}\n");
            fs::write(config.join("config.toml"), limits).unwrap();
        }
        homes
    });
    let home = homes.path().join(budget.to_string());
    let mut scan = Command::new(dir.join("riskgrep"));
    scan.arg("scan")
        .args(files)
        .args(["--format", "json"])
        .current_dir(dir)
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", home.join(".cache"));
    scan
}

/// The report in the output of a scan.
fn report(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        let said = String::from_utf8_lossy(&out.stderr);
        panic!("{}: {said}", out.status)
    })
}

/// The reports on a PDF with a secret on each of two pages and on a text file
/// with one.
fn scan(dir: &Path, budget: u32, cached: bool) -> (Value, Value, Output) {
    let key = |seed| format!("id = {}", synth::fake_secret("aws_access_key", seed));
    let doc = synth::pdf(&[&key(1), &key(2)]);
    fs::write(dir.join("a.pdf"), doc).unwrap();
    fs::write(dir.join("b.txt"), key(3)).unwrap();
    let out = scan_files(dir, budget, cached, &["a.pdf", "b.txt"]);
    let report = report(&out);
    let target = |i: usize| report["targets"][i].clone();
    (target(0), target(1), out)
}

#[test]
fn a_secret_is_found_on_its_page_and_the_result_is_cached() {
    let dir = installed(Some(&format!("exec '{HELPER}' \"$@\"")));
    let (pdf, _, _) = scan(dir.path(), LONG, true);
    assert_eq!(pdf["status"], "scanned");
    assert!(pdf["scores"]["secret"].as_f64().unwrap() >= 95.0);
    let mut members: Vec<&str> = pdf["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["member"].as_str().unwrap())
        .collect();
    members.dedup();
    assert_eq!(members, ["page/1", "page/2"]);
    // A cached document needs no helper.
    fs::remove_file(dir.path().join("riskgrep-pdf-reader")).unwrap();
    assert_eq!(scan(dir.path(), LONG, true).0["evidence"], pdf["evidence"]);
}

/// Stands in for the helper, run by the script `fault` writes: it fails in the
/// way `PDF_FAULT` names. Reading its limits from this test's own program
/// keeps every fault out of the programs that are installed.
#[test]
#[ignore = "run as a helper program"]
fn faulty_helper() {
    if std::env::var_os("PDF_FAULT").is_none() {
        return;
    }
    // The harness writes to standard output, which is the null device here.
    // SAFETY: plain system calls on this process's own descriptors.
    unsafe {
        libc::dup2(3, 1);
    }
    helper::serve(fail)
}

fn fault(name: &str) -> String {
    let me = std::env::current_exe().unwrap();
    format!(
        "PDF_FAULT={name} exec '{}' faulty_helper --exact --ignored --nocapture 3>&1 1>/dev/null 7</dev/null",
        me.display()
    )
}

fn fail(_: Vec<u8>, answer: &mut Answer) {
    #[allow(unconditional_recursion)]
    fn deeper(n: u64) -> u64 {
        let a = std::hint::black_box([n; 64]);
        deeper(n + 1) + a[(n % 64) as usize]
    }
    let fault = std::env::var("PDF_FAULT").unwrap();
    let page = PageText::from(format!("id = {}", synth::fake_secret("aws_access_key", 1)));
    answer.pages(2, &Document::default());
    if let "abort-later" | "skip" = fault.as_str() {
        answer.page(Some(&page));
    }
    match fault.as_str() {
        "stack" => drop(std::hint::black_box(deeper(0))),
        "abort" | "abort-later" => std::process::abort(),
        // SAFETY: none; the invalid write is the fault under test.
        "memory-access" => unsafe { std::ptr::write_volatile(8 as *mut u8, 1) },
        "panic" => panic!("injected"),
        "loop" => loop {
            std::hint::spin_loop();
        },
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        "allocate" => {
            let mut held = Vec::new();
            loop {
                held.push(vec![1u8; 1 << 20]);
            }
        }
        "silent" => {}
        "skip" => {
            answer.page(None);
            answer.done();
        }
        // Reads its own program, then says whether that worked as a page.
        "open" => {
            let file = fs::read(std::env::current_exe().unwrap()).is_ok();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").is_ok();
            // A descriptor the program left open, and the core dump limit.
            let mut core: libc::rlimit = unsafe { std::mem::zeroed() };
            // SAFETY: plain system calls; `core` lives through its call.
            let left_open = unsafe {
                libc::getrlimit(libc::RLIMIT_CORE, &mut core);
                libc::fcntl(7, libc::F_GETFD) != -1
            };
            let core = core.rlim_max;
            let told = format!("file {file} socket {socket} left open {left_open} core {core}");
            answer.page(Some(&told.into()));
            answer.page(None);
            answer.done();
        }
        other => panic!("no fault {other}"),
    }
}

#[test]
fn whatever_the_reader_does_the_next_target_is_scanned() {
    let crashed = "pdf reader crashed";
    for (name, reason) in [
        ("stack", crashed),
        ("abort", crashed),
        ("memory-access", crashed),
        ("panic", crashed),
        ("loop", "pdf reader ran out of time"),
        ("sleep", "pdf reader ran out of time"),
        ("allocate", "pdf reader ran out of memory"),
        ("silent", "pdf reader gave no answer"),
    ] {
        let dir = installed(Some(&fault(name)));
        let budget = if reason.contains("time") { SHORT } else { LONG };
        let (pdf, next, out) = scan(dir.path(), budget, false);
        assert_eq!(pdf["status"], "unscanned", "{name}: {pdf}");
        assert_eq!(pdf["reason"], reason, "{name}");
        assert_eq!(next["status"], "scanned", "{name}");
        assert!(next["scores"]["secret"].as_f64().unwrap() >= 95.0, "{name}");
        assert!(out.stderr.is_empty(), "{name}");
    }
}

#[test]
fn pages_read_before_a_failure_are_scanned_and_nothing_is_cached() {
    let key = synth::fake_secret("aws_access_key", 1);
    for (name, not_read) in [
        ("abort-later", "member 2 not scanned (pdf reader crashed)"),
        ("skip", "member 2 unreadable"),
    ] {
        let dir = installed(Some(&fault(name)));
        fs::write(dir.path().join("a.pdf"), synth::pdf(&[&key, name])).unwrap();
        let scan = || {
            let out = scan_files(dir.path(), LONG, true, &["a.pdf"]);
            let report = report(&out);
            report["targets"][0].clone()
        };
        let pdf = scan();
        assert_eq!(pdf["status"], "partial", "{name}: {pdf}");
        assert_eq!(pdf["not_read"], not_read, "{name}");
        assert!(pdf["scores"]["secret"].as_f64().unwrap() >= 95.0, "{name}");
        fs::remove_file(dir.path().join("riskgrep-pdf-reader")).unwrap();
        assert_eq!(scan()["reason"], "pdf reader not found beside the program");
    }
}

#[test]
fn an_archive_with_a_document_whose_reader_failed_is_not_cached() {
    let key = format!("id = {}", synth::fake_secret("aws_access_key", 1));
    let dir = installed(Some(&fault("abort-later")));
    let members = [
        ("a.pdf", synth::pdf(&[&key, "abort-later"])),
        ("b.txt", b"notes".to_vec()),
    ];
    fs::write(dir.path().join("docs.zip"), synth::zip(&members)).unwrap();
    let scan = || {
        let out = scan_files(dir.path(), LONG, true, &["docs.zip"]);
        report(&out)["targets"][0].clone()
    };
    let zip = scan();
    assert_eq!(zip["status"], "partial", "{zip}");
    assert!(zip["not_read"].as_str().unwrap().contains("crashed"));
    assert!(zip["scores"]["secret"].as_f64().unwrap() >= 95.0);
    fs::remove_file(dir.path().join("riskgrep-pdf-reader")).unwrap();
    let why = scan()["not_read"].to_string();
    assert!(why.contains("reader not found beside"), "{why}");
}

// Documents among other files, read by the real helper.

fn key(seed: u64) -> String {
    format!("id = {}", synth::fake_secret("aws_access_key", seed))
}

/// The targets of one scan of `files`, in order.
fn scan_all(files: &[(&str, Vec<u8>)]) -> Vec<TargetReport> {
    warm_up();
    use_helper_at(Path::new(HELPER));
    static CACHE: OnceLock<tempfile::TempDir> = OnceLock::new();
    let cache = CACHE.get_or_init(|| tempfile::tempdir().unwrap());
    let d = tempfile::tempdir().unwrap();
    let paths: Vec<_> = files.iter().map(|(n, _)| d.path().join(n)).collect();
    for (path, (_, data)) in paths.iter().zip(files) {
        fs::write(path, data).unwrap();
    }
    let cfg = Config {
        no_cache: true,
        // The rules leave out files named `.pdf`, so text in one has no key.
        path_allowlist: false,
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(cache.path().into())).unwrap();
    g.scan_paths(&paths).targets
}

/// The members of `t` with a key in them.
fn with_key(t: &TargetReport) -> Vec<&str> {
    let keys = t.evidence.iter().filter(|e| e.rule == "aws_access_token");
    keys.map(|e| e.member.as_deref().unwrap_or("")).collect()
}

/// A page whose note has a key with an invisible character in it.
fn split_key_in_a_note(seed: u64) -> Vec<u8> {
    let key = key(seed);
    let text = format!("{}\u{200b}{}", &key[..12], &key[12..]);
    let units: String = text.encode_utf16().map(|u| format!("{u:04X}")).collect();
    let mut d = PdfDoc::default();
    let note = format!("/Annots [<< /Type /Annot /Subtype /Text /Contents <FEFF{units}> >>]");
    let p = page(&mut d, &pdf_lines("BODY"), "", &note);
    d.finish(&[p], "")
}

#[test]
fn documents_are_read_wherever_they_are() {
    let pdf = |seed| synth::pdf(&["Cover", &key(seed)]);
    let inner = synth::zip(&[("in.pdf", pdf(3)), ("in.txt", key(4).into_bytes())]);
    let text = "a line of text\n".repeat(1000).into_bytes();
    let targets = scan_all(&[
        ("a.pdf", pdf(1)),
        (
            "b.zip",
            synth::zip(&[
                ("b.pdf", pdf(2)),
                ("c.zip", inner.clone()),
                ("note.pdf", split_key_in_a_note(5)),
                ("z.txt", key(6).into_bytes()),
            ]),
        ),
        // Behind a text, and compressed by itself.
        ("d.txt", [&text[..], &inner].concat()),
        ("e.pdf.gz", synth::gzip(&pdf(7))),
        ("note.pdf", split_key_in_a_note(8)),
    ]);
    let want: [&[&str]; 5] = [
        &["page/2"],
        &[
            "b.pdf!/page/2",
            "c.zip!/in.pdf!/page/2",
            "c.zip!/in.txt",
            "note.pdf!/page/1",
            "z.txt",
        ],
        &["in.pdf!/page/2", "in.txt"],
        &["e.pdf!/page/2"],
        &["page/1"],
    ];
    for (t, want) in targets.iter().zip(want) {
        let mut found = with_key(t);
        found.sort_unstable();
        assert_eq!(found, want, "{}", t.target);
        assert_eq!(t.status, TargetStatus::Scanned, "{}", t.target);
    }
}

/// A document with `text` on its second page behind `ahead`, for each way to
/// count offsets (from the header, or from the start of the file) and to write
/// the cross-reference table.
fn behind(ahead: &[u8], text: &str) -> Vec<Vec<u8>> {
    let doc = |(counted, table_in_stream)| {
        let mut d = PdfDoc::default();
        let cover = page(&mut d, &pdf_lines("Cover"), "", "");
        let second = page(&mut d, &pdf_lines(text), "", "");
        d.table_in_stream = table_in_stream;
        if counted {
            d.ahead = ahead.to_vec();
            d.finish(&[cover, second], "")
        } else {
            [ahead, &d.finish(&[cover, second], "")].concat()
        }
    };
    let ways = [(false, false), (false, true), (true, false), (true, true)];
    ways.map(doc).to_vec()
}

/// `data` as a file called `name` and in each kind of archive.
fn stored(name: &str, data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let data = data.to_vec();
    vec![
        (name.into(), data.clone()),
        (
            format!("{name}.zip"),
            synth::zip(&[(name, data.clone()), ("z.txt", b"text".to_vec())]),
        ),
        (
            format!("{name}.tar"),
            synth::tar(&[(name, data.clone()), ("z.txt", b"text".to_vec())]),
        ),
        (format!("{name}.gz"), synth::gzip(&data)),
    ]
}

fn scan_stored(files: &[(String, Vec<u8>)]) -> Vec<TargetReport> {
    let files: Vec<_> = files.iter().map(|(n, b)| (&n[..], b.clone())).collect();
    scan_all(&files)
}

/// Readers of the format accept a header in the first 1,024 bytes.
#[test]
fn a_document_whose_header_is_not_at_the_start_is_read() {
    let http = b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n";
    let far = [&b"a line\n".repeat(145)[..], b"\n\n\n\n"].concat();
    assert_eq!(far.len() + b"%PDF-".len(), 1024);
    let aheads: [&[u8]; 6] = [
        b"\xef\xbb\xbf",
        b"\n",
        b"stray line\r\n",
        http,
        &far,
        b"\0\0\x01",
    ];
    let mut files = Vec::new();
    for (i, ahead) in aheads.iter().enumerate() {
        for (j, doc) in behind(ahead, &key(20)).iter().enumerate() {
            files.extend(stored(&format!("{i}-{j}.pdf"), doc));
        }
    }
    for (t, (file, _)) in scan_stored(&files).iter().zip(&files) {
        let want = match file.split_once(".pdf.") {
            Some((name, _)) => format!("{name}.pdf!/page/2"),
            None => "page/2".into(),
        };
        assert_eq!(with_key(t), [want], "{file}");
        assert_eq!(t.status, TargetStatus::Scanned, "{file}");
    }

    // One byte further, it is what it was.
    let far = [&far[..], b"\n"].concat();
    for doc in behind(&far, &key(21)) {
        let t = scan_all(&[("a.pdf", doc)]).remove(0);
        assert_eq!((with_key(&t).len(), t.container.is_none()), (0, true));
    }
}

/// A document that has no byte in its first 8 KiB that text does not have.
fn like_text(pages: &[&[u8]], trailer: &str) -> Vec<u8> {
    let mut d = PdfDoc::default();
    d.stream("", &[b' '; 9000]);
    let pages: Vec<String> = pages.iter().map(|c| page(&mut d, c, "", "")).collect();
    d.finish(&pages, trailer)
}

fn encrypted() -> Vec<u8> {
    let o = "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a";
    let filter = "/Filter /Standard /V 1 /R 2";
    let trailer = format!("/Encrypt << {filter} /O <{o}> /U <{o}> /P -4 >>");
    like_text(&[&pdf_lines("HIDDEN")], &trailer)
}

/// Text with a key of its own that has a header in it, and more or less of a
/// document.
fn texts_with_a_header() -> Vec<(&'static str, Vec<u8>)> {
    let own = key(30);
    let mentioned = format!("if head.startswith(b'%PDF-'):\n    {own}\n");
    let quoted = format!("PDF = '%PDF-1.4\\n1 0 obj << /Type /Catalog >> endobj'\n{own}\n");
    let with = |pdf: &[u8]| [own.as_bytes(), b"\n", pdf].concat();
    vec![
        ("mentioned.py", mentioned.into_bytes()),
        ("quoted.py", quoted.into_bytes()),
        ("cut.sh", with(&like_text(&[b""], "")[..9500])),
        ("images.sh", with(&like_text(&[b"0 0 9 9 re f"], ""))),
        ("encrypted.sh", with(&encrypted())),
    ]
}

/// Only the name says that a file with other data ahead of a header is a
/// document. Under any other it is what it would be without one.
#[test]
fn a_pdf_header_after_other_data_means_nothing_without_the_name() {
    let readable = like_text(&[&pdf_lines(&key(32))], "");
    let readable = [key(30).as_bytes(), b"\n", &readable].concat();
    let binary = [&b"\0\x01"[..], &synth::pdf(&[&key(32)])].concat();
    let mut files = texts_with_a_header();
    files.push(("readable.sh", readable));
    files.push(("binary.bin", binary));
    for (name, data) in files {
        let at = data.windows(5).position(|w| w == b"%PDF-").unwrap();
        let mut plain = data.clone();
        plain[at + 3] = b'X';
        let with = scan_stored(&stored(name, &data));
        let without = scan_stored(&stored(name, &plain));
        for (with, without) in with.iter().zip(&without) {
            let shown = |t: &TargetReport| {
                format!(
                    "{:?} {:?} {:?} {:?}",
                    t.status, t.scores, t.evidence, t.container
                )
            };
            assert_eq!(shown(with), shown(without), "{}", with.target);
        }
    }
}

/// The status is the document's, with the reason, and a finding in the text
/// around it counts besides.
#[test]
fn a_document_behind_text_has_the_status_it_has_without_it() {
    let mut d = PdfDoc::default();
    d.stream("", &[b' '; 9000]);
    let one = page(&mut d, &pdf_lines("Cover"), "", "");
    let in_part = d.finish_with(&[one], "99 0 R", "", "");
    let documents = [
        ("whole", like_text(&[b"", &pdf_lines("Cover")], "")),
        ("in part", in_part),
        ("no text", like_text(&[b"0 0 9 9 re f"], "")),
        ("encrypted", encrypted()),
        ("cut", like_text(&[b""], "")[..9500].to_vec()),
        ("nothing", [&b"%PDF-1.4 "[..], &[b'x'; 9000]].concat()),
    ];
    let store = |data: &[u8]| {
        let mut files = stored("a.PDF", data);
        files.push(("alone.zip".into(), synth::zip(&[("a.PDF", data.to_vec())])));
        files
    };
    for (what, doc) in documents {
        let ahead = [b"a line\n", key(31).as_bytes(), b"\n"].concat();
        let plain = scan_stored(&store(&doc));
        let behind = scan_stored(&store(&[&ahead[..], &doc].concat()));
        for (t, plain) in behind.iter().zip(&plain) {
            assert_eq!(t.status, plain.status, "{what} {}", t.target);
            assert_eq!(with_key(t).len(), 1, "{what} {}", t.target);
            assert!(t.scores.values().any(|s| *s >= 95.0), "{what} {}", t.target);
        }
        // Without one, and for data that is no text.
        for ahead in [&b"a line\n"[..], b"\0\n"] {
            let t = scan_stored(&store(&[ahead, &doc].concat()));
            let status =
                |t: &[TargetReport]| -> Vec<_> { t.iter().map(|t| t.status.clone()).collect() };
            assert_eq!(status(&t), status(&plain), "{what}");
        }
    }
    // Both the text and the document.
    let doc = like_text(&[b"", &pdf_lines(&key(32))], "");
    let t = scan_stored(&stored(
        "a.pdf",
        &[key(31).as_bytes(), b"\n", &doc].concat(),
    ));
    assert_eq!(with_key(&t[0]), ["", "page/2"]);
    for t in &t[1..] {
        assert_eq!(with_key(t), ["a.pdf", "a.pdf!/page/2"], "{}", t.target);
    }
}

/// No file loses what an archive at its end gives, whatever is ahead of it.
#[test]
fn an_archive_behind_a_document_is_read() {
    let archive = synth::zip(&[("in.txt", key(35).into_bytes())]);
    for doc in [like_text(&[b""], ""), synth::pdf(&["Cover"])] {
        let data = [b"stray line\n", &doc[..], &archive].concat();
        assert_eq!(data[..8192.min(doc.len())].contains(&0), doc.len() < 9000);
        for (named, other) in scan_stored(&stored("a.pdf", &data))
            .iter()
            .zip(&scan_stored(&stored("a.dat", &data)))
        {
            let found: Vec<String> = with_key(other)
                .iter()
                .map(|m| m.replace("a.dat", "a.pdf"))
                .collect();
            assert!(
                found.len() == 1 && found[0].ends_with("in.txt"),
                "{found:?}"
            );
            assert_eq!(with_key(named), found, "{}", named.target);
            assert_eq!(named.status, other.status, "{}", named.target);
        }
    }
}

/// The header at the start makes a file a document, whatever follows it. An
/// archive there is not read, and a document is not whole without it.
#[test]
fn an_archive_behind_a_document_that_starts_the_file_is_counted_as_not_read() {
    let archive = synth::zip(&[("in.txt", key(36).into_bytes())]);
    let doc = synth::pdf(&["Cover"]);
    for name in ["a.pdf", "a.zip", "a.dat"] {
        let whole = scan_stored(&stored(name, &doc));
        let with = scan_stored(&stored(name, &[&doc[..], &archive].concat()));
        for (t, whole) in with.iter().zip(&whole) {
            assert_eq!(whole.status, TargetStatus::Scanned, "{}", t.target);
            let TargetStatus::Partial { not_read } = &t.status else {
                panic!("{}: {:?}", t.target, t.status);
            };
            assert!(
                not_read.contains("zip archive behind the document"),
                "{not_read}"
            );
        }
    }
    // A document without text stays what it is.
    let t = scan_all(&[("a.pdf", [&synth::pdf(&[""])[..], &archive].concat())]).remove(0);
    assert!(
        matches!(t.status, TargetStatus::Unscanned { .. }),
        "{:?}",
        t.status
    );
}

/// A file that the scan reads as a document is never shown as the text it also
/// is: the page's text can hold a secret that the stored bytes hide.
#[test]
fn show_prints_nothing_of_a_document_behind_text() {
    let secret = key(37);
    let (name, value) = secret.split_once('=').unwrap_or(("", &secret));
    let half = value.len() / 2;
    let split = format!(
        "BT /F1 10 Tf 72 700 Td [({name}={}) ({})] TJ ET",
        &value[..half],
        &value[half..]
    );
    let doc = like_text(&[&pdf_lines(&key(38)), split.as_bytes()], "");
    let ahead = [b"a line\n", key(39).as_bytes(), b"\n"].concat();
    let zip = synth::zip(&[("in.txt", b"plain\n".to_vec())]);
    let dir = tempfile::tempdir().unwrap();
    for (name, data, code) in [
        ("a.pdf", [&ahead[..], &doc].concat(), 0),
        ("b.PDF", [&b"a line\n"[..], &doc].concat(), 0),
        // No document after all, and one with an archive behind it.
        (
            "c.pdf",
            [&ahead[..], b"%PDF- is how one starts\n"].concat(),
            2,
        ),
        ("d.pdf", [&ahead[..], &doc, &zip].concat(), 0),
    ] {
        fs::write(dir.path().join(name), &data).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_riskgrep"))
            .args(["show", name])
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said).into_owned();
        assert_eq!(out.status.code(), Some(code), "{name}: exit status");
        for part in [&value[..half], &value[half..], "a line", "Td"] {
            assert!(!said.contains(part), "{name}: some of the file is shown");
        }
        assert!(!said.contains("read the file directly"), "{name}");
    }
}

/// `riskgrep show` names the format by the same rule as the scan. It refuses
/// the archive for the document in front of it, which is not read.
#[test]
fn show_names_the_format_of_a_document_behind_other_data() {
    let doc = [b"\0\n", &synth::pdf(&["Cover"])[..]].concat();
    let zip = [&doc[..], &synth::zip(&[("in.txt", b"plain\n".to_vec())])].concat();
    let dir = tempfile::tempdir().unwrap();
    for (name, data, says) in [
        ("a.pdf", &doc, "format: pdf container\n"),
        ("B.PDF", &doc, "format: pdf container\n"),
        ("c.pdf", &zip, "not shown: zip container: part of"),
        ("d.bin", &doc, "not shown: binary file of unknown format"),
    ] {
        fs::write(dir.path().join(name), data).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_riskgrep"))
            .args(["show", name])
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(said.contains(says), "{name}: {said}");
    }
}

/// An image or a binary file of unknown format is one by the same rule, and a
/// member cut short is not read.
#[test]
fn other_data_named_pdf_with_a_header_is_a_document() {
    let png = [
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR",
        &b"\0%PDF-1.7 "[..],
        &[0; 99],
    ]
    .concat();
    let binary = [&b"\0\x01 %PDF-1.7 "[..], &[0; 99]].concat();
    for data in [png, binary] {
        let t = scan_all(&[("a.pdf", data.clone()), ("a.bin", data)]);
        let reason = "pdf structure not readable".into();
        assert_eq!(t[0].status, TargetStatus::Unscanned { reason });
        assert!(matches!(t[1].status, TargetStatus::Skipped { .. }));
    }
    let doc = [b"\0\n", &synth::pdf(&["Cover"])[..]].concat();
    let zip = synth::zip(&[("a.pdf", doc)]);
    let limits = Limits {
        member_bytes: 600,
        ..Limits::default()
    };
    let ext = container::extractor(ContainerKind::Zip).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let x = container::extract(ext, &&zip[..], zip.len() as u64, &limits, until);
    assert_eq!(unscanned(&x), "member 1 not read (limits.member_bytes)");
}

#[test]
fn a_reader_that_fails_is_reported_for_a_document_behind_text() {
    let doc = like_text(&[b""], "");
    let behind = [b"a line\n", key(33).as_bytes(), b"\n", &doc].concat();
    let (doc, behind) = (stored("a.pdf", &doc), stored("a.pdf", &behind));
    for script in [Some("kill -SEGV $$"), Some("sleep 60"), None] {
        let run = |files: &[(String, Vec<u8>)]| {
            let dir = installed(script);
            for (file, data) in files {
                fs::write(dir.path().join(file), data).unwrap();
            }
            let names: Vec<&str> = files.iter().map(|(n, _)| &n[..]).collect();
            report(&scan_files(dir.path(), SHORT, true, &names))["targets"].clone()
        };
        let (plain, with) = (run(&doc), run(&behind));
        for (t, plain) in with
            .as_array()
            .unwrap()
            .iter()
            .zip(plain.as_array().unwrap())
        {
            assert_ne!(t["status"], "scanned", "{script:?}: {t}");
            for k in ["status", "reason"] {
                assert_eq!(t[k], plain[k], "{script:?}: {t}");
            }
            assert!(
                t["scores"]["secret"].as_f64().unwrap() >= 95.0,
                "{script:?}: {t}"
            );
        }
    }
}

#[test]
fn a_document_behind_other_data_is_read_in_git_and_not_on_stdin() {
    warm_up();
    use_helper_at(Path::new(HELPER));
    let cache = tempfile::tempdir().unwrap();
    let mut g =
        RiskGrep::with_cache_dir(Config::default(), None, Some(cache.path().into())).unwrap();
    let (_, text) = texts_with_a_header().remove(1);
    let t = g.scan_bytes("<stdin>", &text).targets.remove(0);
    assert_eq!((&t.status, with_key(&t).len()), (&TargetStatus::Scanned, 1));
    let t = g.scan_blob("a.py", b"1", &text, None);
    assert_eq!(
        (&t.status, with_key(&t)),
        (&TargetStatus::Scanned, vec![""])
    );
    for (i, doc) in behind(b"\0\n", &key(34)).iter().enumerate() {
        // Standard input has no name.
        let t = g.scan_bytes("<stdin>", doc).targets.remove(0);
        assert_eq!(t.status, TargetStatus::Scanned);
        let t = g.scan_blob("a.pdf", &[b'2', i as u8], doc, None);
        assert_eq!(
            (&t.status, with_key(&t)),
            (&TargetStatus::Scanned, vec!["page/2"])
        );
    }
}

#[test]
fn a_document_is_not_started_on_when_its_archive_is_at_a_limit() {
    warm_up();
    use_helper_at(Path::new(HELPER));
    let pdf = synth::pdf(&["TEXT"]);
    let zip = synth::zip(&[("a.pdf", pdf.clone()), ("z.txt", vec![b'a'; 5000])]);
    for (bytes, members, why) in [
        (pdf.len() as u64 + 100, 1000, "limits.container_bytes"),
        (1 << 20, 2, "limits.container_members"),
    ] {
        let limits = Limits {
            container_bytes: bytes,
            container_members: members,
            ..Limits::default()
        };
        let until = Instant::now() + Duration::from_secs(60);
        let ext = container::extractor(ContainerKind::Zip).unwrap();
        let x = container::extract(ext, &&zip[..], zip.len() as u64, &limits, until);
        let a = x.unread.iter().find(|u| u.path.as_deref() == Some("a.pdf"));
        assert_eq!(a.unwrap().cause, Cause::Limit(why.into()));
        assert_eq!(x.opened, 0, "{why}");
    }
}

#[test]
fn a_panic_while_reading_a_document_costs_that_document() {
    let _ = BEFORE_STAGE.set(|stage, name| {
        assert!(stage != Stage::Archive || !name.ends_with("panics.pdf"));
    });
    let pdf = |seed| synth::pdf(&[&key(seed)]);
    let zip = synth::zip(&[
        ("a.pdf", pdf(11)),
        ("panics.pdf", pdf(12)),
        ("z.pdf", pdf(13)),
        ("z.txt", key(14).into_bytes()),
    ]);
    let targets = scan_all(&[
        ("a.pdf", pdf(15)),
        ("panics.pdf", pdf(16)),
        ("b.zip", zip),
        ("z.pdf", pdf(17)),
    ]);
    let failed = "scan failed unexpectedly";
    let want = TargetStatus::Unscanned {
        reason: failed.into(),
    };
    assert_eq!(targets[1].status, want);
    assert_eq!(with_key(&targets[0]), ["page/1"]);
    assert_eq!(with_key(&targets[3]), ["page/1"]);
    let mut found = with_key(&targets[2]);
    found.sort_unstable();
    assert_eq!(found, ["a.pdf!/page/1", "z.pdf!/page/1", "z.txt"]);
    let want = TargetStatus::Partial {
        not_read: format!("member 2 not scanned ({failed})"),
    };
    assert_eq!(targets[2].status, want);
}

#[test]
fn show_and_baselines_take_documents() {
    let dir = installed(Some(&format!("exec '{HELPER}' \"$@\"")));
    let run = |args: &[&str]| {
        // Makes the homes and fills the cache of rules.
        static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
        let home = HOME.get_or_init(|| tempfile::tempdir().unwrap());
        Command::new(dir.path().join("riskgrep"))
            .args(args)
            .current_dir(dir.path())
            .env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join(".cache"))
            .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
            .output()
            .unwrap()
    };
    let said = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .status();
    assert!(git.unwrap().success());
    let key = key(21);
    fs::write(dir.path().join("a.pdf"), synth::pdf(&["SHOWN", &key])).unwrap();
    let mut d = PdfDoc::default();
    let whole = page(&mut d, &pdf_lines("SHOWN"), "", "");
    let missing = page(&mut d, b"", "", "").replace("/Contents ", "/Contents 99");
    fs::write(dir.path().join("part.pdf"), d.finish(&[whole, missing], "")).unwrap();

    // A summary of a whole document, and nothing of one read in part.
    let out = run(&["show", "a.pdf"]);
    let shown = said(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", said(&out.stderr));
    assert!(shown.contains("pdf") && shown.contains("secret"), "{shown}");
    assert!(!shown.contains("SHOWN") && !shown.contains(&key[5..]));
    let out = run(&["show", "part.pdf"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{} {}",
        out.status,
        said(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(!said(&out.stderr).contains("SHOWN"));

    let gate = ["scan", "a.pdf", "--fail-at", "secret=80"];
    assert_eq!(run(&gate).status.code(), Some(1));
    let out = run(&["baseline", "a.pdf", "part.pdf"]);
    assert!(said(&out.stdout).contains("1 fingerprint"));
    let note = "1 target(s) were not read or checked whole";
    assert!(said(&out.stderr).contains(note), "{}", said(&out.stderr));
    assert_eq!(run(&gate).status.code(), Some(0));
    // The key is known on its page only.
    fs::write(
        dir.path().join("a.pdf"),
        synth::pdf(&[&key, &self::key(22)]),
    )
    .unwrap();
    assert_eq!(run(&gate).status.code(), Some(1));
}

#[test]
fn the_reader_ends_itself_without_leaving_a_crash_report() {
    // Each of these would end a program by a signal, for which the system may
    // write parts of its memory to disk.
    for (name, wall_ms, status) in [
        ("stack", 60_000u64, 70),
        ("abort", 60_000, 70),
        ("memory-access", 60_000, 70),
        // With nobody left to stop it, its own timer does.
        ("sleep", 200, 72),
        ("loop", 200, 72),
        ("allocate", 60_000, 71),
    ] {
        let dir = installed(Some(&fault(name)));
        let mut child = Command::new(dir.path().join("riskgrep-pdf-reader"))
            .arg("--serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let fields = [wall_ms, 64 << 20, 1 << 20, 0];
        let request: Vec<u8> = fields.iter().flat_map(|v| v.to_le_bytes()).collect();
        child.stdin.take().unwrap().write_all(&request).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(status), "{name}");
    }
}

#[test]
fn the_reader_can_open_no_file_and_no_socket() {
    use_helper_at(Path::new(HELPER));
    let dir = installed(Some(&fault("open")));
    let limits = riskgrep_core::pdf::client::Limits {
        heap: 64 << 20,
        text: 1 << 20,
        deadline: Instant::now() + Duration::from_secs(60),
    };
    let helper = dir.path().join("riskgrep-pdf-reader");
    let a = riskgrep_core::pdf::client::read_with(&helper, &&b"x"[..], 1, limits);
    let riskgrep_core::pdf::client::Page::Text(at, _) = &a.pages[0] else {
        panic!("{:?}", a.end)
    };
    assert_eq!(
        a.text(at),
        b"file false socket false left open false core 0"
    );
}

/// Whether the process `pid` is there and has not ended.
fn runs(pid: &str) -> bool {
    let out = Command::new("ps").args(["-o", "stat=", "-p", pid]).output();
    let state = String::from_utf8(out.unwrap().stdout).unwrap();
    !state.trim().is_empty() && !state.trim().starts_with('Z')
}

/// The program can be killed at any time, as a hook is when its agent waits no
/// longer. The reader has 30 s for the document, which never ends.
#[test]
fn the_reader_ends_with_the_program_that_started_it() {
    let dir = installed(Some(&format!(
        "echo $$ > \"${{0%/*}}/pid\"; exec '{HELPER}' \"$@\""
    )));
    fs::write(dir.path().join("a.pdf"), synth::pdf_endless("Cover")).unwrap();
    // The rules are there, so that the reader starts soon.
    fs::write(dir.path().join("b.txt"), "notes").unwrap();
    scan_files(dir.path(), LONG, false, &["b.txt"]);
    let pid_file = dir.path().join("pid");
    let wait = |what: &str, until: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !until() {
            assert!(start.elapsed() < Duration::from_secs(15), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    for after in [0, 50, 500] {
        let mut program = scan_command(dir.path(), LONG, &["a.pdf"])
            .arg("--no-cache")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = || fs::read_to_string(&pid_file).unwrap_or_default();
        wait("no reader", &|| pid().ends_with('\n'));
        let pid = pid().trim().to_string();
        std::thread::sleep(Duration::from_millis(after));
        assert!(after == 0 || runs(&pid), "{after} ms");
        program.kill().unwrap();
        program.wait().unwrap();
        wait("the reader goes on", &|| !runs(&pid));
        fs::remove_file(&pid_file).unwrap();
    }
}

/// For a moment after the kill the program is no longer there to be watched,
/// and still the reader's parent. When a reader starts just then, the pipes
/// that break with the program can hide that it was not told, so here the test
/// holds them, and a shell is the program. A slower machine has that moment
/// later and for longer, so each delay is a part longer than the one before it.
/// On Linux nothing but the pipes tells a reader that starts so late.
#[cfg(target_os = "macos")]
#[test]
fn a_reader_that_starts_while_its_program_ends_does_too() {
    warm_up();
    let start = "exec 3<&0; \"$0\" --serve <&3 2>/dev/null & echo $! >&2; wait";
    for trial in 0..310 {
        let after = Duration::from_micros(500).mul_f64(1.055f64.powi(trial / 5));
        let mut program = Command::new("/bin/sh")
            .args(["-c", start, HELPER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _pipes = (program.stdin.take(), program.stdout.take());
        let mut pid = String::new();
        BufReader::new(program.stderr.take().unwrap())
            .read_line(&mut pid)
            .unwrap();
        let pid: libc::pid_t = pid.trim().parse().unwrap();
        std::thread::sleep(after);
        program.kill().unwrap();
        program.wait().unwrap();
        let killed = Instant::now();
        // SAFETY: signal 0 only asks whether the process is there.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                killed.elapsed() < Duration::from_secs(15),
                "the reader goes on after a kill at {after:?}"
            );
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

#[test]
fn a_missing_helper_and_one_of_another_version_are_reported() {
    for (helper, reason) in [
        (None, "pdf reader not found beside the program"),
        (
            Some("printf 'riskgrep pdf reader 1.3.0\\n'"),
            "pdf reader is of another version",
        ),
    ] {
        let dir = installed(helper);
        let (pdf, next, _) = scan(dir.path(), LONG, false);
        assert_eq!(pdf["reason"], reason);
        assert_eq!(next["status"], "scanned");
    }
}

#[test]
fn the_helper_is_found_beside_the_program_a_link_leads_to() {
    let dir = installed(Some(&format!("exec '{HELPER}' \"$@\"")));
    let elsewhere = tempfile::tempdir().unwrap();
    let link = elsewhere.path().join("riskgrep");
    std::os::unix::fs::symlink(dir.path().join("riskgrep"), link).unwrap();
    assert_eq!(scan(elsewhere.path(), LONG, false).0["status"], "scanned");
}

#[test]
fn a_slow_document_in_an_archive_leaves_its_neighbours_scanned() {
    let key = format!("id = {}", synth::fake_secret("aws_access_key", 4));
    let zip = synth::zip(&[
        ("slow.pdf", synth::pdf_endless("FIRSTPAGE")),
        ("notes.txt", key.into_bytes()),
    ]);
    let dir = installed(Some(&format!("exec '{HELPER}' \"$@\"")));
    fs::write(dir.path().join("docs.zip"), zip).unwrap();
    let out = scan_files(dir.path(), SHORT, false, &["docs.zip"]);
    let report = report(&out);
    let zip = &report["targets"][0];
    assert_eq!(zip["status"], "partial", "{zip}");
    assert!(zip["scores"]["secret"].as_f64().unwrap() >= 95.0, "{zip}");
}

#[test]
fn run_by_hand_the_helper_explains_itself() {
    let out = Command::new(HELPER).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("riskgrep"));
}
