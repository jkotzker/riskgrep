//! Views share a time budget with the scans of stored text, and only take
//! what those leave. Time here is simulated ([`crate::clock`]): each scan
//! takes what its test says, on any machine.

use crate::bundle::compile_uncached;
use crate::classify::Limits;
use crate::clock::with_cost;
use crate::config::Config;
use crate::engine::{Engine, Scan, UNCHECKED};
use crate::model::{Category, TargetReport, TargetStatus};
use crate::ruleset::builtin_rulesets;
use crate::scanner::RiskGrep;
use crate::synth::fake_secret;
use std::cell::Cell;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tempfile::TempDir;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A line the rules flag as stored.
fn key(seed: u64) -> String {
    format!("id = {}\n", fake_secret("aws_access_key", seed))
}

/// A line they flag in the view only.
fn split_key(seed: u64) -> String {
    let k = key(seed);
    format!("{}\u{200b}{}", &k[..15], &k[15..])
}

const DASH: &str = "notes \u{2014} more\n";

/// A configuration whose targets have 1000 simulated seconds each.
fn config() -> Config {
    Config {
        limits: Limits {
            time_budget: secs(1000),
            ..Limits::default()
        },
        no_cache: true,
        ..Config::default()
    }
}

fn cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| tempfile::tempdir().unwrap()).path().into()
}

fn scanner() -> RiskGrep {
    RiskGrep::with_cache_dir(config(), None, Some(cache())).unwrap()
}

fn secret(t: &TargetReport) -> f64 {
    t.scores[&Category("secret".into())]
}

fn zip_of(members: &[(String, String)]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, text) in members {
        z.start_file(name.as_str(), zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(text.as_bytes()).unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// Nine members of 95 seconds each: there is time for every stored text. The
/// views have a budget of their own, and three of 330 seconds fit in it.
#[test]
fn members_are_all_read_before_any_view() {
    let mut members: Vec<(String, String)> =
        (0..8).map(|i| (format!("m{i}.txt"), DASH.into())).collect();
    members.push(("zz.ini".into(), key(21)));
    let bytes = zip_of(&members);
    let mut g = scanner();
    let (t, scans) = with_cost(
        |_, view| secs(if view { 330 } else { 95 }),
        || g.scan_blob("a.zip", b"members", &bytes, None),
    );
    assert!(secret(&t) >= 80.0, "the last member's key is found");
    assert!(scans[..9].iter().all(|s| !s.1), "stored texts come first");
    assert_eq!(scans.len(), 9 + 3);
    let c = t.container.as_ref().unwrap();
    assert_eq!((c.scanned, c.read_in_part, c.not_read), (4, 5, 0));
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
}

/// A target may take its whole budget for its stored text and as much again
/// for its view.
#[test]
fn a_view_has_a_budget_of_its_own() {
    let text = split_key(27);
    let mut g = scanner();
    let (t, scans) = with_cost(
        |_, _| secs(900),
        || g.scan_blob("a.txt", b"own", text.as_bytes(), None),
    );
    assert_eq!(scans.len(), 2);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(&t) >= 80.0);
}

/// What only a view gives is found in a member when there is time for it.
#[test]
fn members_views_are_scanned_in_the_time_left() {
    let members = [
        ("a.txt".to_string(), split_key(22)),
        ("b.txt".to_string(), DASH.to_string()),
    ];
    let bytes = zip_of(&members);
    let mut g = scanner();
    let (t, scans) = with_cost(
        |_, _| secs(20),
        || g.scan_blob("a.zip", b"views", &bytes, None),
    );
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(&t) >= 80.0);
    assert_eq!(scans.len(), 4);
}

/// A view that would run past its budget stops, and the findings
/// of the stored text stay.
#[test]
fn a_view_far_dearer_than_its_text_is_stopped() {
    let text = format!("{}{}", key(23), split_key(24));
    let mut g = scanner();
    let (t, _) = with_cost(
        |_, view| secs(if view { 100_000 } else { 1 }),
        || g.scan_blob("a.txt", b"dear", text.as_bytes(), None),
    );
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    assert_eq!(t.evidence.iter().map(|e| e.count).sum::<u32>(), 1);
    assert!(secret(&t) >= 80.0);
}

/// The time limit of a view also holds for what the post-processors do with
/// its matches, which the rule scanner's own limit does not cover.
#[test]
fn post_processing_is_stopped_between_matches() {
    let rulesets = builtin_rulesets();
    let core = rulesets.iter().find(|r| r.id == "secrets_core").unwrap();
    let engine = Engine::new(compile_uncached(&[core]).unwrap()).unwrap();
    let mut text: String = (0..20)
        .map(|i| fake_secret("generic_api_key_assignment", i) + "\n")
        .collect();
    text.push_str(&key(40));
    let asked = Cell::new(0);
    let scan = |limit: usize| {
        asked.set(0);
        let mut scanner = yara_x::Scanner::new(engine.rules());
        engine.scan_content_until(&mut scanner, "a.txt", text.as_bytes(), &|| {
            asked.set(asked.get() + 1);
            asked.get() > limit
        })
    };
    let count = |s: &Scan| s.evidence.iter().map(|e| e.count).sum::<u32>();
    let whole = scan(usize::MAX).unwrap();
    assert_eq!((count(&whole), &whole.not_read), (21, &None));
    let all = asked.get();
    assert!(all > 21, "asked for each of 21 matches");
    assert_eq!(scan(all).unwrap(), whole);
    let cut = scan(all - 1).unwrap();
    assert_eq!(cut.not_read.as_deref(), Some(UNCHECKED));
    assert_eq!(count(&cut), 20, "what was found before stays");
    // The one match of the rule for a single format comes before the many of
    // the generic one, though it stands last in the text.
    let first = (1..all).map(|n| scan(n).unwrap()).find(|s| count(s) > 0);
    assert_eq!(first.unwrap().evidence[0].rule, "aws_access_token");
}

/// Text with one key among `n` values that a rule for any key matches.
fn many(n: u64) -> String {
    let mut text: String = (0..n)
        .map(|i| fake_secret("generic_api_key_assignment", i) + "\n")
        .collect();
    text.insert_str(0, &key(60));
    text
}

fn found(t: &TargetReport, rule: &str) -> u32 {
    t.evidence
        .iter()
        .find(|e| e.rule == rule)
        .map_or(0, |e| e.count)
}

/// A stored text whose matches cannot all be checked in time keeps what was
/// found, says why it is `partial`, and keeps its lines.
#[test]
fn matches_past_the_budget_are_left_and_said_so() {
    let text = many(1500);
    let mut g = scanner();
    let mut scan = |only: Option<std::ops::RangeInclusive<u32>>| {
        let only = only.as_ref().map(std::slice::from_ref);
        with_cost(
            |_, _| secs(2000),
            || g.scan_blob("a.txt", b"many", text.as_bytes(), only),
        )
        .0
    };
    let t = scan(None);
    assert_eq!(
        t.status,
        TargetStatus::Partial {
            not_read: "matches not all checked (limits.time_budget_ms)".into()
        }
    );
    assert_eq!(found(&t, "aws_access_token"), 1);
    let generic = found(&t, "generic_api_key");
    assert!((900..1000).contains(&generic), "{generic} of 1500");
    assert_eq!(found(&scan(Some(2..=2)), "aws_access_token"), 0);
}

/// Past the budget too, the matches of an ordinary file are all checked: the
/// search for them may itself end a little late.
#[test]
fn a_file_with_few_matches_is_never_cut() {
    let text = many(900);
    let mut g = scanner();
    let mut scan = |cost: fn(&str, bool) -> Duration| {
        with_cost(cost, || g.scan_blob("a.txt", b"few", text.as_bytes(), None)).0
    };
    let late = scan(|_, _| secs(2000));
    assert_eq!(late.status, TargetStatus::Scanned);
    assert!(found(&late, "generic_api_key") > 850);
    assert_eq!(late.evidence, scan(|_, _| secs(0)).evidence);
}

/// In a call that shares a deadline, that deadline also ends the checks.
#[cfg(feature = "agent")]
#[test]
fn matches_past_a_calls_deadline_are_left_and_said_so() {
    use crate::agent::scan::{scan_telling, Job};
    use crate::clock;
    use crate::scanner::Call;
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("many.txt");
    std::fs::write(&file, many(1500)).unwrap();
    let (report, _) = with_cost(
        |_, _| secs(50),
        || {
            let until = clock::now() + secs(40);
            let call = Call {
                until,
                end: until,
                tell: &mut |_| until,
            };
            scan_telling(config(), None, d.path(), Job::Files(vec![file]), call).unwrap()
        },
    );
    let t = &report.targets[0];
    assert_eq!(
        t.unseen_part(),
        Some("matches not all checked (the call's time budget)")
    );
    assert_eq!(found(t, "aws_access_token"), 1);
}

/// The stored text of a blob was read whole, so its lines are known whatever
/// became of its view, and a key on a line the commit does not add is left.
#[test]
fn a_blob_keeps_its_line_filter_without_its_view() {
    let text = format!("{}{DASH}new\n{}", key(25), key(26));
    let mut g = scanner();
    let mut scan = |line: u32| {
        let only = line..=line;
        let (t, scans) = with_cost(
            |_, view| secs(if view { 2000 } else { 600 }),
            || {
                g.scan_blob(
                    "a.txt",
                    b"lines",
                    text.as_bytes(),
                    Some(std::slice::from_ref(&only)),
                )
            },
        );
        assert_eq!(scans.len(), 2);
        assert!(matches!(t.status, TargetStatus::Partial { .. }));
        t
    };
    assert_eq!(secret(&scan(3)), 0.0);
    let added = scan(4);
    assert!(secret(&added) >= 80.0);
    assert_eq!(added.evidence[0].locations.len(), 1);
    assert_eq!(added.evidence[0].locations[0].line_start, 4);
}

/// The files of one hook call share its deadline. Its report is handed over
/// before any view is scanned, views stop at the deadline it then sets, and
/// what they find is added.
#[cfg(feature = "agent")]
#[test]
fn files_of_one_call_are_all_read_before_any_view() {
    use crate::agent::scan::{scan_telling, Job};
    use crate::clock;
    use crate::scanner::{Call, Progress};
    let d = tempfile::tempdir().unwrap();
    let mut files: Vec<PathBuf> = (0..8).map(|i| d.path().join(format!("m{i}.md"))).collect();
    for f in &files {
        std::fs::write(f, split_key(30)).unwrap();
    }
    files.push(d.path().join("zz.md"));
    std::fs::write(&files[8], key(31)).unwrap();
    let mut early = None;
    let mut viewed = Vec::new();
    let mut until = clock::now();
    let (report, scans) = with_cost(
        |_, _| secs(10),
        || {
            let mut tell = |p| {
                match p {
                    Progress::Stored(r) => {
                        early = Some(r);
                        until = clock::now() + secs(35);
                    }
                    Progress::Viewed(at, t) => viewed.push((at, secret(&t) >= 80.0)),
                    Progress::Begun(_) => {}
                }
                until
            };
            let call = Call {
                until: clock::now() + secs(1000),
                end: clock::now() + secs(1000),
                tell: &mut tell,
            };
            scan_telling(config(), None, d.path(), Job::Files(files), call).unwrap()
        },
    );
    let early = early.expect("a report of the stored texts");
    assert!(secret(&early.targets[8]) >= 80.0);
    assert_eq!((early.summary.scanned, early.summary.partial), (1, 8));
    assert!(scans[..9].iter().all(|s| !s.1), "stored texts come first");
    assert_eq!(scans.len(), 9 + 3, "three views fit in 35 seconds");
    let found: Vec<(usize, bool)> = (0..8).map(|i| (i, i < 3)).collect();
    assert_eq!(viewed, found);
    assert!(secret(&report.targets[8]) >= 80.0);
    assert_eq!((report.summary.scanned, report.summary.partial), (4, 5));
}

/// Targets that share no deadline each have their own budget, so nothing is
/// held back for later.
#[test]
fn files_without_a_shared_deadline_are_finished_in_turn() {
    let d = tempfile::tempdir().unwrap();
    let files: Vec<PathBuf> = (0..3).map(|i| d.path().join(format!("m{i}.md"))).collect();
    for f in &files {
        std::fs::write(f, split_key(32)).unwrap();
    }
    let mut g = scanner();
    let (report, scans) = with_cost(|_, _| secs(400), || g.scan_paths(&files));
    assert_eq!(report.summary.scanned, 3);
    assert!(report.targets.iter().all(|t| secret(t) >= 80.0));
    assert!(scans.iter().enumerate().all(|(i, s)| s.1 == (i % 2 == 1)));
}
