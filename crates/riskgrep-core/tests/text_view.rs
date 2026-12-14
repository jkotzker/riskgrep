//! Text holding invisible or typographic characters: the rules also see a
//! normalized view of it, and evidence still points into the file as stored.
//! Secrets are generated at run time and never printed; assertions use
//! statuses, scores, counts, offsets, and lines.

use riskgrep_core::config::{Config, ShowConfig};
use riskgrep_core::model::{Category, Evidence, Location, Report, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::show::{show_file, ShowOptions, Shown, FIXED_MARKER};
use riskgrep_core::synth;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tempfile::TempDir;

/// Dropped from the view.
const INVISIBLE: [char; 6] = [
    '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
];
/// Read as `-`.
const DASHES: [char; 7] = [
    '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
];
/// Read as a space.
const SPACES: [char; 2] = ['\u{a0}', '\u{202f}'];

fn cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| tempfile::tempdir().unwrap())
        .path()
        .to_path_buf()
}

fn scanner_with(cfg: Config) -> RiskGrep {
    let cfg = Config {
        no_cache: true,
        ..cfg
    };
    RiskGrep::with_cache_dir(cfg, None, Some(cache())).unwrap()
}

fn scanner() -> RiskGrep {
    scanner_with(Config::default())
}

fn cat(name: &str) -> Category {
    Category(name.into())
}

fn only(r: &Report) -> &TargetReport {
    assert_eq!(r.targets.len(), 1, "one target");
    &r.targets[0]
}

fn scan(g: &mut RiskGrep, text: &[u8]) -> TargetReport {
    only(&g.scan_bytes("a.txt", text)).clone()
}

fn secret(t: &TargetReport) -> f64 {
    t.scores[&cat("secret")]
}

fn of<'t>(t: &'t TargetReport, rule: &str) -> Option<&'t Evidence> {
    t.evidence.iter().find(|e| e.rule == rule)
}

fn locations(t: &TargetReport, rule: &str) -> Vec<Location> {
    of(t, rule).map_or(Vec::new(), |e| e.locations.clone())
}

fn spans(t: &TargetReport, rule: &str) -> Vec<(u64, u64)> {
    locations(t, rule)
        .iter()
        .map(|l| (l.start, l.end))
        .collect()
}

/// `s` with `c` put in after its `at`th character.
fn insert(s: &str, at: usize, c: char) -> String {
    let mut out: String = s.chars().take(at).collect();
    out.push(c);
    out.extend(s.chars().skip(at));
    out
}

fn key(seed: u64) -> String {
    let line = synth::fake_secret("generic_api_key_assignment", seed);
    line.split('"').nth(1).unwrap().to_string()
}

fn write(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.path().join(name);
    fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn an_invisible_character_inside_a_secret_does_not_hide_it() {
    let mut g = scanner();
    let value = key(1);
    let clean = scan(&mut g, format!("a\napi_key = \"{value}\"\n").as_bytes());
    assert_eq!(secret(&clean), 80.0);
    for c in INVISIBLE {
        let split = insert(&value, 16, c);
        let text = format!("a\napi_key = \"{split}\"\n");
        let t = scan(&mut g, text.as_bytes());
        assert_eq!(secret(&t), 80.0, "{c:?}");
        // The whole value as stored, with the character in it, on its line.
        let start = text.find(&split).unwrap() as u64;
        assert_eq!(
            locations(&t, "generic_api_key"),
            vec![Location {
                start,
                end: start + split.len() as u64,
                line_start: 2,
                line_end: 2,
            }],
            "{c:?}"
        );
        // The same value has the same digest as without the character.
        assert_eq!(
            of(&t, "generic_api_key").unwrap().fingerprints,
            of(&clean, "generic_api_key").unwrap().fingerprints,
            "{c:?}"
        );
    }
}

#[test]
fn several_invisible_characters_and_a_split_label_are_read_through() {
    let mut g = scanner();
    let value = key(2);
    // Between every character, in the label, and beside the quotes.
    let spread: String = value.chars().flat_map(|c| [c, '\u{200b}']).collect();
    let text = format!("ap\u{ad}i_key\u{2060} = \"\u{feff}{spread}\"\n");
    let t = scan(&mut g, text.as_bytes());
    assert_eq!(secret(&t), 80.0);
    // Tight: the characters around the value are not part of it.
    let start = text.find(&spread).unwrap() as u64;
    let end = start + spread.trim_end_matches('\u{200b}').len() as u64;
    assert_eq!(spans(&t, "generic_api_key"), vec![(start, end)]);
}

#[test]
fn typographic_dashes_stand_for_a_hyphen() {
    let mut g = scanner();
    let token = synth::fake_secret("slack_bot_token", 3);
    let clean = scan(&mut g, format!("t: {token}\n").as_bytes());
    let want = secret(&clean);
    assert!(want >= 95.0);
    for c in DASHES {
        let text = format!("t: {}\n", token.replace('-', &c.to_string()));
        let t = scan(&mut g, text.as_bytes());
        assert_eq!(secret(&t), want, "{c:?}");
        assert_eq!(
            spans(&t, "slack_bot_token"),
            vec![(3, text.len() as u64 - 1)],
            "{c:?}"
        );
    }
}

#[test]
fn non_breaking_spaces_stand_for_a_space() {
    let mut g = scanner();
    let value = key(4);
    for c in SPACES {
        let text = format!("api_key{c}={c}{value}{c}\n");
        let t = scan(&mut g, text.as_bytes());
        assert_eq!(secret(&t), 80.0, "{c:?}");
        let start = text.find(&value).unwrap() as u64;
        assert_eq!(
            spans(&t, "generic_api_key"),
            vec![(start, start + value.len() as u64)],
            "{c:?}"
        );
    }
}

#[test]
fn a_private_key_under_typographic_dashes_is_found() {
    let mut g = scanner();
    let pem = synth::fake_secret("pem_private_key", 5);
    let text = format!("x\n{}\ny\n", pem.replace("-----", &"\u{2011}".repeat(5)));
    let t = scan(&mut g, text.as_bytes());
    assert_eq!(secret(&t), 95.0);
    let l = locations(&t, "private_key");
    assert_eq!(l.len(), 1);
    assert_eq!((l[0].start, l[0].end), (2, text.len() as u64 - 3));
    assert_eq!(l[0].line_start, 2);
    assert_eq!(l[0].line_end as usize, 1 + pem.lines().count());
}

/// What the text as stored gives is kept: dropping a character can join a
/// secret to the word beside it, where its rule no longer matches.
#[test]
fn a_finding_of_the_text_as_stored_is_kept() {
    let mut g = scanner();
    let aws = synth::fake_secret("aws_access_key", 6);
    for text in [
        format!("id\u{200b}{aws}\u{200b}next\n"),
        // The same next to another secret that only the view shows.
        format!(
            "id\u{200b}{aws}\u{200b}next\napi_key = \"{}\"\n",
            insert(&key(6), 9, '\u{ad}')
        ),
    ] {
        let t = scan(&mut g, text.as_bytes());
        let start = text.find(&aws).unwrap() as u64;
        assert_eq!(spans(&t, "aws_access_token"), vec![(start, start + 20)]);
        assert_eq!(of(&t, "aws_access_token").unwrap().count, 1);
    }
}

/// A finding both texts give is reported once, as in text without any of
/// the characters.
#[test]
fn a_finding_of_both_texts_is_reported_once() {
    let mut g = scanner();
    let body = format!(
        "api_key = \"{}\"\nid = {}\n{}\n",
        key(9),
        synth::fake_secret("aws_access_key", 9),
        synth::fake_secret("pem_private_key", 9)
    );
    let clean = scan(&mut g, format!("{body}a --- b\n").as_bytes());
    assert!(clean.evidence.len() >= 3);
    // An em dash is three bytes long, as the hyphens it replaces.
    let t = scan(&mut g, format!("{body}a \u{2014} b\n").as_bytes());
    assert_eq!(t.evidence, clean.evidence);
    assert_eq!(t.scores, clean.scores);
}

/// The text as stored matches up to the character, the view the whole
/// value: one finding, covering the whole value.
#[test]
fn a_finding_cut_short_by_the_character_covers_the_whole_value() {
    let mut g = scanner();
    let value = key(10);
    let token = synth::fake_secret("github_pat", 10);
    // `ghp_` and 36 characters, then a run that only the view attaches.
    let text = format!("password = {token}\u{ad}{value}\n");
    let t = scan(&mut g, text.as_bytes());
    let at = text.find(&token).unwrap() as u64;
    let whole = (at, at + (token.len() + 2 + value.len()) as u64);
    assert_eq!(spans(&t, "generic_api_key"), vec![whole]);
    assert_eq!(spans(&t, "github_pat"), vec![(at, at + 40)]);
}

#[test]
fn printed_embeddings_with_typographic_signs_and_spaces_are_found() {
    let mut g = scanner();
    let floats = |minus: &str, space: &str| {
        let row: Vec<String> = (0..192)
            .map(|i| {
                format!(
                    "{}0.{:06}",
                    if i % 3 == 0 { minus } else { "" },
                    1234 + i * 7
                )
            })
            .collect();
        format!("x = [{}]\n", row.join(&format!(",{space}")))
    };
    let clean = scan(&mut g, floats("-", " ").as_bytes());
    assert!(clean.scores[&cat("biometric")] >= 60.0);
    for (minus, space) in [("\u{2212}", " "), ("-", "\u{a0}"), ("\u{2212}", "\u{202f}")] {
        let text = floats(minus, space);
        let t = scan(&mut g, text.as_bytes());
        assert_eq!(t.scores, clean.scores);
        let span = (4, text.len() as u64 - 1);
        assert_eq!(spans(&t, "printed_embedding_array"), vec![span]);
    }
}

#[test]
fn a_card_number_grouped_with_typographic_characters_is_found() {
    let mut g = scanner_with(Config {
        categories: Some(vec![cat("financial")]),
        ..Config::default()
    });
    let card = synth::fake_card("visa", 11);
    let text = |sep: &str| format!("Card number: {}\n", synth::group_card(&card, sep));
    let clean = scan(&mut g, text(" ").as_bytes());
    assert!(clean.scores[&cat("financial")] >= 60.0);
    for sep in ["\u{a0}", "\u{2011}", "\u{202f}"] {
        let t = scan(&mut g, text(sep).as_bytes());
        assert_eq!(t.scores, clean.scores, "{sep:?}");
        for e in t.evidence.iter().filter(|e| e.low_entropy) {
            for f in &e.fingerprints {
                assert_eq!(*f, riskgrep_core::engine::LOW_ENTROPY_PLACEHOLDER);
            }
        }
    }
}

#[test]
fn decoded_text_is_normalized_and_mapped_to_the_file() {
    let mut g = scanner();
    let split = insert(&key(12), 16, '\u{ad}');
    let text = format!("caf\u{e9} \u{2014} \u{1f600}\r\napi_key = \"{split}\"\r\n");
    let before = &text[..text.find(&split).unwrap()];
    type Encode = fn(&str) -> Vec<u8>;
    let encoders: [(&str, Encode); 4] = [
        ("utf-16le", |s| {
            s.encode_utf16().flat_map(u16::to_le_bytes).collect()
        }),
        ("utf-16be", |s| {
            s.encode_utf16().flat_map(u16::to_be_bytes).collect()
        }),
        ("utf-32le", |s| {
            s.chars().flat_map(|c| (c as u32).to_le_bytes()).collect()
        }),
        ("utf-32be", |s| {
            s.chars().flat_map(|c| (c as u32).to_be_bytes()).collect()
        }),
    ];
    for (name, enc) in encoders {
        let mark = enc("\u{feff}");
        let mut bytes = mark.clone();
        bytes.extend(enc(&text));
        let t = scan(&mut g, &bytes);
        assert_eq!(t.status, TargetStatus::Scanned, "{name}");
        assert_eq!(secret(&t), 80.0, "{name}");
        let start = (mark.len() + enc(before).len()) as u64;
        assert_eq!(
            locations(&t, "generic_api_key"),
            vec![Location {
                start,
                end: start + enc(&split).len() as u64,
                line_start: 2,
                line_end: 2,
            }],
            "{name}"
        );
    }
}

#[test]
fn container_members_are_normalized() {
    let dir = tempfile::tempdir().unwrap();
    let mut g = scanner();
    let split = insert(&key(13), 16, '\u{200b}');
    let text = format!("x\napi_key = \"{split}\"\n");
    let start = text.find(&split).unwrap() as u64;
    let zip = synth::zip(&[("notes/a.txt", text.clone().into_bytes())]);
    let db = synth::sqlite("notes", "body", text.as_bytes());
    let inner = synth::gzip(&synth::tar(&[("b.txt", text.clone().into_bytes())]));
    for (name, bytes, exact) in [
        ("a.zip", zip, true),
        ("a.tar.gz", inner, true),
        ("a.sqlite", db, false),
    ] {
        let r = g.scan_paths(&[write(&dir, name, &bytes)]);
        let t = only(&r);
        assert_eq!(t.status, TargetStatus::Scanned, "{name}");
        assert_eq!(secret(t), 80.0, "{name}");
        let l = locations(t, "generic_api_key");
        assert_eq!(l.len(), 1, "{name}");
        assert_eq!(l[0].end - l[0].start, split.len() as u64, "{name}");
        if exact {
            assert_eq!((l[0].start, l[0].line_start), (start, 2), "{name}");
        }
    }
}

/// A binary format read by structure is never normalized: its bytes can hold
/// the same sequences, and its offsets and shapes are the file's.
#[test]
fn binary_formats_are_scanned_as_stored() {
    let dir = tempfile::tempdir().unwrap();
    let mut g = scanner();
    let aws = synth::fake_secret("aws_access_key", 21);
    let file = |name: &str| synth::safetensors(&[(name, "F32", &[1, 192])]);
    let mut found = |file_name: &str, tensor: &str| {
        let p = write(&dir, file_name, &file(tensor));
        let r = g.scan_paths(&[p]);
        of(only(&r), "aws_access_token").is_some()
    };
    assert!(found("a.safetensors", &aws));
    assert!(!found("b.safetensors", &insert(&aws, 9, '\u{200b}')));
}

#[test]
fn added_lines_of_a_blob_are_matched_on_the_stored_lines() {
    let mut g = scanner();
    let split = insert(&key(14), 16, '\u{ad}');
    let text = format!("one \u{2014}\ntwo\u{200b}\napi_key = \"{split}\"\nfour\n");
    for (lines, want) in [(3..=3, 80.0), (1..=2, 0.0), (4..=4, 0.0)] {
        let t = g.scan_blob(
            "a.txt",
            format!("{lines:?}").as_bytes(),
            text.as_bytes(),
            Some(std::slice::from_ref(&lines)),
        );
        assert_eq!(secret(&t), want, "{lines:?}");
    }
}

#[test]
fn a_sampled_file_maps_view_findings_in_both_samples() {
    let mut cfg = Config::default();
    cfg.limits.text_max = 4096;
    cfg.limits.sample = 1000;
    let mut g = scanner_with(cfg);
    let (a, b) = (
        insert(&key(15), 16, '\u{ad}'),
        insert(&key(16), 16, '\u{200b}'),
    );
    let text = format!(
        "\u{200b}x\napi_key = \"{a}\"\n{}api_key = \"{b}\"\n",
        "line of filler text\n".repeat(400)
    );
    let t = scan(&mut g, text.as_bytes());
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    let at = |s: &str| text.find(s).unwrap() as u64;
    let found: Vec<(u64, u64, u32)> = locations(&t, "generic_api_key")
        .iter()
        .map(|l| (l.start, l.end, l.line_start))
        .collect();
    assert_eq!(
        found,
        vec![
            (at(&a), at(&a) + a.len() as u64, 2),
            (at(&b), at(&b) + b.len() as u64, 0)
        ]
    );
}

/// With the time budget spent on the text as stored, its findings stay and
/// the target says that the view was not scanned.
#[test]
fn findings_stay_when_no_time_is_left_for_the_view() {
    let mut cfg = Config::default();
    // YARA-X rounds its limit up to a second; any scan takes over 1 us.
    cfg.limits.time_budget = std::time::Duration::from_micros(1);
    let mut g = scanner_with(cfg);
    let aws = synth::fake_secret("aws_access_key", 20);
    let t = scan(&mut g, format!("id = {aws}\na \u{2014} b\n").as_bytes());
    assert_eq!(secret(&t), 95.0);
    match &t.status {
        TargetStatus::Partial { not_read } => assert!(not_read.ends_with("timeout")),
        other => panic!("not partial: {other:?}"),
    }
    // Text without such characters needs no second scan.
    let t = scan(&mut g, format!("id = {aws}\n").as_bytes());
    assert_eq!(t.status, TargetStatus::Scanned);
}

#[test]
fn the_masked_view_covers_the_span_as_stored() {
    let dir = tempfile::tempdir().unwrap();
    let shown = |name: &str, text: &str| {
        let p = write(&dir, name, text.as_bytes());
        let r = show_file(
            &ShowConfig::default(),
            Path::new(&p),
            &ShowOptions::default(),
            Some(cache()),
        );
        match r {
            Ok(Shown::Masked { text, .. }) => String::from_utf8(text).unwrap(),
            Ok(Shown::Summary(_)) => panic!("expected a masked view"),
            Err(r) => panic!("refused: {}", r.reason),
        }
    };
    for c in INVISIBLE {
        let text = format!(
            "a \u{2014} b\napi_key = \"{}\" \u{2013}\n",
            insert(&key(17), 16, c)
        );
        let want = format!("a \u{2014} b\napi_key = \"{FIXED_MARKER}\" \u{2013}\n");
        assert!(shown("inv.txt", &text) == want, "{c:?}: not masked whole");
    }
    for c in DASHES {
        let token = synth::fake_secret("slack_bot_token", 18).replace('-', &c.to_string());
        let want = format!("t: {FIXED_MARKER}\n");
        assert!(
            shown("dash.txt", &format!("t: {token}\n")) == want,
            "{c:?}: not masked whole"
        );
    }
}

/// The evidence of a file comes back from the cache as it went in.
#[test]
fn cached_evidence_keeps_the_stored_offsets() {
    let dir = tempfile::tempdir().unwrap();
    let own = tempfile::tempdir().unwrap();
    let split = insert(&key(19), 16, '\u{ad}');
    let p = write(&dir, "a.txt", format!("api_key = \"{split}\"\n").as_bytes());
    let run = || {
        let mut g =
            RiskGrep::with_cache_dir(Config::default(), None, Some(own.path().into())).unwrap();
        only(&g.scan_paths(std::slice::from_ref(&p)))
            .evidence
            .clone()
    };
    let first = run();
    assert_eq!(first.len(), 1);
    assert_eq!(run(), first);
}
