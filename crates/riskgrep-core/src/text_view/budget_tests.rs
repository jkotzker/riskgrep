//! Views share a time budget with the scans of stored text, and only take
//! what those leave. Time here is simulated ([`crate::clock`]): each scan
//! takes what its test says, on any machine.

use crate::bundle::compile_uncached;
use crate::classify::Limits;
use crate::clock::with_cost;
use crate::config::Config;
use crate::engine::{Engine, ScanError};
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

/// Nine members of 95 seconds each: there is time for every stored text, and
/// for one view.
#[test]
fn members_are_all_read_before_any_view() {
    let mut members: Vec<(String, String)> =
        (0..8).map(|i| (format!("m{i}.txt"), DASH.into())).collect();
    members.push(("zz.ini".into(), key(21)));
    let bytes = zip_of(&members);
    let mut g = scanner();
    let (t, scans) = with_cost(
        |_, _| secs(95),
        || g.scan_blob("a.zip", b"members", &bytes, None),
    );
    assert!(secret(&t) >= 80.0, "the last member's key is found");
    assert!(scans[..9].iter().all(|s| !s.1), "stored texts come first");
    let c = t.container.as_ref().unwrap();
    assert_eq!((c.scanned, c.read_in_part, c.not_read), (2, 7, 0));
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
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

/// A view that would run past its target's budget stops, and the findings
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
    let text: String = (40..60).map(key).collect();
    let asked = Cell::new(0);
    let scan = |limit: usize| {
        asked.set(0);
        let mut scanner = yara_x::Scanner::new(engine.rules());
        engine.scan_content_until(&mut scanner, "a.txt", text.as_bytes(), &|| {
            asked.set(asked.get() + 1);
            asked.get() > limit
        })
    };
    assert!(scan(usize::MAX).is_ok());
    let all = asked.get();
    assert!(all > 20, "asked for each of 20 matches");
    assert!(matches!(scan(all - 1), Err(ScanError::Timeout)));
    assert!(scan(all).is_ok());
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
            |_, _| secs(600),
            || {
                g.scan_blob(
                    "a.txt",
                    b"lines",
                    text.as_bytes(),
                    Some(std::slice::from_ref(&only)),
                )
            },
        );
        assert_eq!(scans.len(), 1, "no time for the view");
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
    use crate::scanner::Progress;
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
            scan_telling(config(), None, d.path(), Job::Files(files), &mut |p| {
                match p {
                    Progress::Stored(r) => {
                        early = Some(r);
                        until = clock::now() + secs(35);
                    }
                    Progress::Viewed(at, t) => viewed.push((at, secret(&t) >= 80.0)),
                }
                until
            })
            .unwrap()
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
