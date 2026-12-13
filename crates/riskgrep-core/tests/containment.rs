//! A panic in one target's work ends that target's scan and no other's.
//! Panics are injected through the library's test hooks, for the names in
//! `ARMED`. Secrets are generated at run time and never printed.

use riskgrep_core::config::{Config, ShowConfig};
use riskgrep_core::model::{Category, Report, TargetReport, TargetStatus};
use riskgrep_core::scanner::{RiskGrep, Stage, AFTER_READ, BEFORE_STAGE};
use riskgrep_core::show::{show_file, ShowOptions};
use riskgrep_core::synth;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    Read,
    Scan,
    Score,
}

/// Names that panic, and where. Every test uses names of its own, since the
/// tests of this binary share the hooks.
static ARMED: Mutex<Vec<(At, &'static str)>> = Mutex::new(Vec::new());

fn arm(at: At, name: &'static str) {
    let _ = AFTER_READ.set(|p: &Path| trip(At::Read, &p.to_string_lossy()));
    let _ = BEFORE_STAGE.set(|stage, name| match stage {
        Stage::Scan => trip(At::Scan, name),
        Stage::Score => trip(At::Score, name),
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

#[test]
fn a_panic_refuses_the_masked_view() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("shown.rs");
    fs::write(&f, aws_line(180)).unwrap();
    arm(At::Scan, "shown.rs");
    let opts = ShowOptions::default();
    let cfg = ShowConfig::default();
    let Err(refusal) = show_file(&cfg, &f, &opts, Some(shared_cache())) else {
        panic!("a file whose scan panicked was shown");
    };
    assert!(refusal.reason.contains("scan failed unexpectedly"));
    disarm("shown.rs");
    assert!(show_file(&cfg, &f, &opts, Some(shared_cache())).is_ok());
}
