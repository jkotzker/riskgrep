//! A panic in one target's work ends that target's scan and no other's.
//! Panics are injected through the library's test hooks, for the names in
//! `ARMED`. Secrets are generated at run time and never printed.

use riskgrep_core::config::{Config, ShowConfig};
use riskgrep_core::model::{Category, Report, TargetReport, TargetStatus};
use riskgrep_core::scanner::{RiskGrep, Stage, AFTER_READ, BEFORE_STAGE};
use riskgrep_core::show::{show_file, ShowOptions};
use riskgrep_core::synth;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Load,
    Read,
    Scan,
    View,
    Score,
    Mask,
}

/// Names that panic, and where. Every test uses names of its own, since the
/// tests of this binary share the hooks.
static ARMED: Mutex<Vec<(At, &'static str)>> = Mutex::new(Vec::new());

fn arm(at: At, name: &'static str) {
    let _ = AFTER_READ.set(|p: &Path| trip(At::Read, &p.to_string_lossy()));
    let _ = BEFORE_STAGE.set(|stage, name| {
        let at = match stage {
            Stage::Load => At::Load,
            Stage::Scan => At::Scan,
            Stage::View => At::View,
            Stage::Score => At::Score,
            Stage::Mask => At::Mask,
        };
        trip(at, name);
    });
    ARMED.lock().unwrap().push((at, name));
}

fn disarm(name: &str) {
    ARMED.lock().unwrap().retain(|(_, n)| *n != name);
}

fn trip(at: At, name: &str) {
    let armed = ARMED
        .lock()
        .unwrap()
        .iter()
        .any(|(a, n)| *a == at && name.ends_with(n));
    assert!(!armed, "injected");
}

/// One cache directory for the whole test binary, warmed once, so each test
/// loads the compiled bundle instead of compiling it.
fn shared_cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let mut g = RiskGrep::with_cache_dir(Config::default(), None, Some(d.path().into()))
            .expect("scanner builds");
        let r = g.scan_bytes("warm", b"nothing here\n");
        assert_eq!(r.targets[0].status, TargetStatus::Scanned);
        d
    })
    .path()
    .to_path_buf()
}

fn scanner() -> RiskGrep {
    RiskGrep::with_cache_dir(Config::default(), None, Some(shared_cache())).unwrap()
}

fn aws_line(seed: u64) -> String {
    format!(
        "    let id = \"{}\";\n",
        synth::fake_secret("aws_access_key", seed)
    )
}

fn secret(t: &TargetReport) -> Option<f64> {
    t.scores.get(&Category("secret".into())).copied()
}

fn found(t: &TargetReport) {
    assert_eq!(t.status, TargetStatus::Scanned, "{}", t.target);
    assert_eq!(secret(t), Some(95.0), "{}", t.target);
}

/// The target's scan ended in a panic: no score that could read as clean.
fn failed(t: &TargetReport) {
    assert_eq!(
        t.status,
        TargetStatus::Unscanned {
            reason: "scan failed unexpectedly".into()
        },
        "{}",
        t.target
    );
    assert!(t.scores.is_empty() && t.evidence.is_empty() && t.container.is_none());
}

/// Scans three files of which the second panics, then scans it again
/// without the panic.
fn middle_file_panics(at: At, name: &'static str, seed: u64, bytes: &[u8]) {
    let d = tempfile::tempdir().unwrap();
    let files = ["a-first.rs", name, "z-last.rs"].map(|n| d.path().join(n));
    fs::write(&files[0], aws_line(seed)).unwrap();
    fs::write(&files[1], bytes).unwrap();
    fs::write(&files[2], aws_line(seed + 1)).unwrap();
    arm(at, name);
    let mut g = scanner();
    let r = g.scan_paths(&files);
    assert_eq!(r.targets.len(), 3);
    found(&r.targets[0]);
    failed(&r.targets[1]);
    found(&r.targets[2]);
    assert_eq!((r.summary.scanned, r.summary.unscanned), (2, 1));
    // The same instance still works, and nothing cached hides the finding.
    disarm(name);
    let again = g.scan_paths(&files[1..2]);
    found(&again.targets[0]);
}

#[test]
fn a_panic_while_reading_one_file_leaves_the_others_scanned() {
    middle_file_panics(At::Read, "m-read.rs", 100, aws_line(102).as_bytes());
}

#[test]
fn a_panic_while_scanning_one_file_leaves_the_others_scanned() {
    middle_file_panics(At::Scan, "m-scan.rs", 110, aws_line(112).as_bytes());
}

#[test]
fn a_panic_while_scoring_one_file_leaves_the_others_scored() {
    middle_file_panics(At::Score, "m-score.rs", 120, aws_line(122).as_bytes());
}

#[test]
fn a_panic_while_reading_one_archive_leaves_the_others_scanned() {
    let z = synth::zip(&[("k.rs", aws_line(132).into_bytes())]);
    middle_file_panics(At::Read, "m-read.zip", 130, &z);
}

/// The archive is `unscanned` as a whole, though its first member was
/// already scanned: how much of it was read is not known after a panic.
#[test]
fn a_panic_in_one_archive_member_leaves_other_targets_scanned() {
    let z = synth::zip(&[
        ("ok.rs", aws_line(142).into_bytes()),
        ("member-panics.rs", b"fn main() {}\n".to_vec()),
    ]);
    let d = tempfile::tempdir().unwrap();
    let files = ["a.rs", "m.zip", "z.rs"].map(|n| d.path().join(n));
    fs::write(&files[0], aws_line(140)).unwrap();
    fs::write(&files[1], &z).unwrap();
    fs::write(&files[2], aws_line(141)).unwrap();
    arm(At::Scan, "member-panics.rs");
    let mut g = scanner();
    let r = g.scan_paths(&files);
    found(&r.targets[0]);
    failed(&r.targets[1]);
    found(&r.targets[2]);
    disarm("member-panics.rs");
    found(&g.scan_paths(&files[1..2]).targets[0]);
}

/// A key as stored, and one that only the normalized view of the text gives.
fn both_keys(seed: u64) -> String {
    let split = aws_line(seed + 1);
    let (a, b) = split.split_at(25);
    format!("{}{a}\u{200b}{b}", aws_line(seed))
}

fn keys(t: &TargetReport) -> u32 {
    t.evidence.iter().map(|e| e.count).sum()
}

/// The scan of the view panicked: what the stored text gave is kept, and the
/// target is not reported as scanned.
fn view_failed(t: &TargetReport) {
    let Some(why) = t.unseen_part() else {
        panic!("{} is not partial", t.target);
    };
    assert!(
        why.contains("not scanned: scan failed unexpectedly"),
        "{why}"
    );
    assert_eq!((secret(t), keys(t)), (Some(95.0), 1), "{}", t.target);
}

#[test]
fn a_panic_in_a_view_keeps_what_the_stored_text_gave() {
    let d = tempfile::tempdir().unwrap();
    let files = ["a.rs", "view-panics.rs", "z.rs"].map(|n| d.path().join(n));
    for (f, seed) in files.iter().zip([200, 202, 204]) {
        fs::write(f, both_keys(seed)).unwrap();
    }
    let z = synth::zip(&[
        ("ok.rs", both_keys(205).into_bytes()),
        ("view-panics.rs", both_keys(207).into_bytes()),
    ]);
    arm(At::View, "view-panics.rs");
    let mut g = scanner();
    let r = g.scan_paths(&files);
    view_failed(&r.targets[1]);
    for i in [0, 2] {
        assert_eq!(r.targets[i].status, TargetStatus::Scanned);
        assert_eq!(keys(&r.targets[i]), 2);
    }
    let text = both_keys(209);
    view_failed(&g.scan_blob("view-panics.rs", b"view-1", text.as_bytes(), None));
    let archive = g.scan_blob("a.zip", b"view-2", &z, None);
    let why = archive.unseen_part().expect("partial");
    assert!(why.contains("scan failed unexpectedly"), "{why}");
    assert_eq!(keys(&archive), 3, "the other member's view still counts");
    // Nothing of it was cached: the next scan has the view's finding too.
    disarm("view-panics.rs");
    let again = g.scan_paths(&files[1..2]);
    assert_eq!(again.targets[0].status, TargetStatus::Scanned);
    assert_eq!(keys(&again.targets[0]), 2);
    assert_eq!(keys(&g.scan_blob("a.zip", b"view-2", &z, None)), 4);
}

/// In a tool call the views are a pass of their own after all files. A panic
/// in either pass, or in scoring, costs what it costs outside of one.
#[cfg(feature = "agent")]
#[test]
fn a_panic_in_either_pass_of_a_call_keeps_the_rest() {
    use riskgrep_core::agent::scan::{scan, Job};
    let d = tempfile::tempdir().unwrap();
    let names = [
        "a.rs",
        "call-view.rs",
        "call-scan.rs",
        "call-score.rs",
        "z.rs",
    ];
    let files = names.map(|n| d.path().join(n));
    for (f, seed) in files.iter().zip((210..).step_by(2)) {
        fs::write(f, both_keys(seed)).unwrap();
    }
    arm(At::View, "call-view.rs");
    arm(At::Scan, "call-scan.rs");
    arm(At::Score, "call-score.rs");
    let cfg = Config {
        no_cache: true,
        ..Config::default()
    };
    let r = scan(cfg, None, d.path(), Job::Files(files.to_vec())).unwrap();
    view_failed(&r.targets[1]);
    failed(&r.targets[2]);
    failed(&r.targets[3]);
    for i in [0, 4] {
        assert_eq!(r.targets[i].status, TargetStatus::Scanned);
        assert_eq!(keys(&r.targets[i]), 2);
    }
}

#[test]
fn the_first_and_only_file_may_panic() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("only.rs");
    fs::write(&f, aws_line(150)).unwrap();
    arm(At::Scan, "only.rs");
    let r = scanner().scan_paths(&[f]);
    assert_eq!(r.targets.len(), 1);
    failed(&r.targets[0]);
}

#[test]
fn a_panic_in_one_git_blob_leaves_the_next_blob_scanned() {
    for (at, name, id) in [
        (At::Scan, "blob-scan.rs", b"contain-1"),
        (At::Score, "blob-score.rs", b"contain-2"),
    ] {
        let bytes = aws_line(160);
        arm(at, name);
        let mut g = scanner();
        failed(&g.scan_blob(name, id, bytes.as_bytes(), None));
        found(&g.scan_blob("src/next.rs", b"contain-3", bytes.as_bytes(), None));
        disarm(name);
        found(&g.scan_blob(name, id, bytes.as_bytes(), None));
    }
}

fn one(r: Report) -> TargetReport {
    assert_eq!(r.targets.len(), 1);
    r.targets.into_iter().next().unwrap()
}

#[test]
fn a_panic_in_bytes_is_reported_for_them() {
    for (at, name) in [(At::Scan, "stdin-scan"), (At::Score, "stdin-score")] {
        arm(at, name);
        let mut g = scanner();
        let bytes = aws_line(170);
        failed(&one(g.scan_bytes(name, bytes.as_bytes())));
        disarm(name);
        found(&one(g.scan_bytes(name, bytes.as_bytes())));
    }
}

#[test]
fn a_panic_for_one_name_leaves_the_others_scored() {
    arm(At::Scan, "names-panic");
    let names = ["names-a", "names-panic", "names-z"].map(String::from);
    let r = scanner().scan_names(&names);
    assert_eq!(r.targets[0].status, TargetStatus::Scanned);
    failed(&r.targets[1]);
    assert_eq!(r.targets[2].status, TargetStatus::Scanned);
}

/// `show` refuses a file that panics at any step: while its type is
/// settled, which opens an `.npz`'s directory, while it is scanned, and
/// while its text is masked.
#[test]
fn a_panic_refuses_the_masked_view() {
    let d = tempfile::tempdir().unwrap();
    let npz = synth::npz(&[("a.npy", synth::npy("<f4", &[4]))]);
    for (at, name, bytes) in [
        (At::Read, "shown.npz", npz),
        (At::Read, "shown-read.rs", aws_line(180).into_bytes()),
        (At::Scan, "shown-scan.rs", aws_line(181).into_bytes()),
        (At::Mask, "shown-mask.rs", aws_line(182).into_bytes()),
    ] {
        let f = d.path().join(name);
        fs::write(&f, bytes).unwrap();
        let show = || {
            let (cfg, opts) = (ShowConfig::default(), ShowOptions::default());
            show_file(&cfg, &f, &opts, Some(shared_cache()))
        };
        arm(at, name);
        let Err(refusal) = show() else {
            panic!("{name} was shown");
        };
        assert_eq!(refusal.reason, "could not scan (scan failed unexpectedly)");
        disarm(name);
        assert!(show().is_ok(), "{name}");
    }
}

type Entry<'a> = (&'a str, &'a dyn Fn(&mut RiskGrep));

/// A panic while the rules are loaded is about every target, so no entry
/// point reports it as one target's failure, which `on_error = "allow"`
/// would let pass.
#[test]
fn a_panic_while_loading_the_rules_ends_the_run() {
    let d = tempfile::tempdir().unwrap();
    let cache = d.path().join("load-panics");
    let f = d.path().join("f.rs");
    let text = aws_line(190);
    fs::write(&f, &text).unwrap();
    arm(At::Load, "load-panics");
    let entries: [Entry; 4] = [
        ("scan_paths", &|g| {
            drop(g.scan_paths(std::slice::from_ref(&f)))
        }),
        ("scan_names", &|g| drop(g.scan_names(&["n".into()]))),
        ("scan_bytes", &|g| {
            drop(g.scan_bytes("load-stdin", text.as_bytes()));
        }),
        ("scan_blob", &|g| {
            drop(g.scan_blob("load.rs", b"load-1", text.as_bytes(), None));
        }),
    ];
    let mut g = RiskGrep::with_cache_dir(Config::default(), None, Some(cache)).unwrap();
    for (entry, scan) in entries {
        let ended = catch_unwind(AssertUnwindSafe(|| scan(&mut g))).is_err();
        assert!(ended, "{entry} went on without rules");
    }
    // A later panic in one target is still that target's alone.
    disarm("load-panics");
    arm(At::Scan, "after-load");
    failed(&one(g.scan_bytes("after-load", text.as_bytes())));
    found(&one(g.scan_bytes("load-stdin", text.as_bytes())));
}
