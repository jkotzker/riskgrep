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
    Archive,
    Score,
    /// From the second time on.
    ScoreAgain,
    /// The third time only.
    ScoreThird,
    Mask,
}

/// Names that panic, and where. Every test uses names of its own, since the
/// tests of this binary share the hooks.
static ARMED: Mutex<Vec<(At, &'static str)>> = Mutex::new(Vec::new());

/// The targets scored so far.
static SCORED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn arm(at: At, name: &'static str) {
    let _ = AFTER_READ.set(|p: &Path| trip(At::Read, &p.to_string_lossy()));
    let _ = BEFORE_STAGE.set(|stage, name| {
        let at = match stage {
            Stage::Load => At::Load,
            Stage::Scan => At::Scan,
            Stage::View => At::View,
            Stage::Archive => At::Archive,
            Stage::Score => At::Score,
            Stage::Mask => At::Mask,
        };
        trip(at, name);
        if at == At::Score {
            let mut scored = SCORED.lock().unwrap();
            let times = scored.iter().filter(|s| *s == name).count();
            scored.push(name.to_string());
            drop(scored);
            if times > 0 {
                trip(At::ScoreAgain, name);
            }
            if times == 2 {
                trip(At::ScoreThird, name);
            }
        }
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

/// The target is `partial` because something in it panicked, with `n` keys
/// from the rest of it.
fn in_part(t: &TargetReport, n: u32) {
    let why = t.unseen_part().unwrap_or_else(|| panic!("{:?}", t.status));
    assert!(why.contains("scan failed unexpectedly"), "{why}");
    assert_eq!((secret(t), keys(t)), (Some(95.0), n), "{}", t.target);
}

/// What the other members of the archive gave is kept, and the member that
/// panicked counts as not read.
#[test]
fn a_panic_in_one_archive_member_costs_that_member() {
    let z = synth::zip(&[
        ("ok.rs", aws_line(142).into_bytes()),
        ("member-panics.rs", aws_line(143).into_bytes()),
        ("z.rs", aws_line(144).into_bytes()),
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
    in_part(&r.targets[1], 2);
    let c = r.targets[1].container.as_ref().unwrap();
    assert_eq!((c.scanned, c.not_read), (2, 1));
    found(&r.targets[2]);
    disarm("member-panics.rs");
    let again = g.scan_paths(&files[1..2]);
    found(&again.targets[0]);
    assert_eq!(keys(&again.targets[0]), 3);
}

/// Text with a key, long enough that its first bytes show nothing of the
/// archive of `members` behind it.
fn ahead_of(seed: u64, members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let pad = "// notes\n".repeat(2000);
    [
        pad.as_bytes(),
        aws_line(seed).as_bytes(),
        &synth::zip(members),
    ]
    .concat()
}

/// An archive behind a text is read last. A panic there, in one of its
/// members, or in a member's view costs that much and nothing of the text,
/// in one scan, in a call of several files, and for a git blob.
#[test]
fn a_panic_in_a_late_archive_keeps_the_rest() {
    let cases = [
        (At::Archive, "late-read.rs", "late-read.rs", 1),
        (At::Scan, "late-scan.rs", "late-scan-panics.rs", 3),
        (At::View, "late-view.rs", "late-view-panics.rs", 4),
        (At::Archive, "late-inner.rs", "late-inner-panics.rs", 4),
    ];
    for (i, (at, name, armed, n)) in cases.into_iter().enumerate() {
        let seed = 300 + 20 * i as u64;
        let member = match armed {
            "late-inner-panics.rs" => ahead_of(seed + 1, &[("x.rs", aws_line(seed + 2).into())]),
            _ => both_keys(seed + 1).into_bytes(),
        };
        // The text has one key, each of the others one more, and the member
        // that panics two: one it keeps, and one of its view or archive.
        let members = [
            ("ok.rs", aws_line(seed + 3).into_bytes()),
            (if armed == name { "m.rs" } else { armed }, member),
            ("z.rs", aws_line(seed + 4).into_bytes()),
        ];
        let data = ahead_of(seed, &members);
        let d = tempfile::tempdir().unwrap();
        let files = ["a.rs", name, "z.rs"].map(|n| d.path().join(n));
        fs::write(&files[0], aws_line(seed + 5)).unwrap();
        fs::write(&files[1], &data).unwrap();
        // Read after the one that panics, with the same scanner.
        let last = ahead_of(seed + 6, &[("k.rs", both_keys(seed + 7).into_bytes())]);
        fs::write(&files[2], last).unwrap();
        arm(at, armed);
        let mut g = scanner();
        let check = |targets: &[TargetReport]| {
            found(&targets[0]);
            in_part(&targets[1], n);
            assert!(targets[1].text, "{name}");
            found(&targets[2]);
            assert_eq!(keys(&targets[2]), 3);
        };
        check(&g.scan_paths(&files).targets);
        #[cfg(feature = "agent")]
        {
            use riskgrep_core::agent::scan::{scan, Job};
            let cfg = Config {
                no_cache: true,
                ..Config::default()
            };
            let job = Job::Files(files.to_vec());
            check(&scan(cfg, None, d.path(), job).unwrap().targets);
        }
        in_part(&g.scan_blob(name, name.as_bytes(), &data, None), n);
        // Nothing of it was cached.
        disarm(armed);
        let again = g.scan_paths(&files[1..2]);
        found(&again.targets[0]);
        assert_eq!(keys(&again.targets[0]), 5, "{name}");
        found(&g.scan_blob(name, name.as_bytes(), &data, None));
    }
}

/// The other way round, a panic in the scan of the text keeps what the
/// archive behind it gives. The file then counts as the archive alone.
#[test]
fn a_panic_in_a_text_keeps_the_archive_behind_it() {
    let late = [("k.rs", aws_line(421).into_bytes())];
    let data = ahead_of(420, &late);
    let d = tempfile::tempdir().unwrap();
    let files = ["text-panics.rs", "z.rs"].map(|n| d.path().join(n));
    fs::write(&files[0], &data).unwrap();
    fs::write(&files[1], aws_line(422)).unwrap();
    arm(At::Scan, "text-panics.rs");
    let mut g = scanner();
    let r = g.scan_paths(&files);
    in_part(&r.targets[0], 1);
    assert!(!r.targets[0].text);
    assert!(r.targets[0].evidence.iter().all(|e| e.member.is_some()));
    found(&r.targets[1]);
    for lines in [None, Some(&[500..=600, 700..=800][..])] {
        in_part(&g.scan_blob("text-panics.rs", b"late-9", &data, lines), 1);
    }
    disarm("text-panics.rs");
    let again = g.scan_paths(&files[..1]);
    found(&again.targets[0]);
    assert_eq!(keys(&again.targets[0]), 2);
}

/// A panic while the late result of a call is scored leaves the one before.
#[cfg(feature = "agent")]
#[test]
fn a_panic_in_scoring_a_late_archive_keeps_the_first_result() {
    use riskgrep_core::agent::scan::{scan, Job};
    let d = tempfile::tempdir().unwrap();
    let files = ["late-score.rs", "z.rs"].map(|n| d.path().join(n));
    let late = [("k.rs", aws_line(411).into_bytes())];
    fs::write(&files[0], ahead_of(410, &late)).unwrap();
    fs::write(&files[1], ahead_of(412, &late)).unwrap();
    arm(At::ScoreAgain, "late-score.rs");
    let cfg = Config {
        no_cache: true,
        ..Config::default()
    };
    let r = scan(cfg, None, d.path(), Job::Files(files.to_vec())).unwrap();
    in_part(&r.targets[0], 1);
    found(&r.targets[1]);
    assert_eq!(keys(&r.targets[1]), 2);
}

/// Documents are read in a pass of their own, after the archives behind other
/// data: a panic there costs nothing that those gave.
#[cfg(feature = "agent")]
#[test]
fn a_panic_after_the_documents_keeps_what_late_archives_gave() {
    use riskgrep_core::agent::scan::{scan, Job};
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("third-score.rs");
    let late = [
        ("k.rs", aws_line(421).into_bytes()),
        ("in.pdf", synth::pdf(&["text"])),
    ];
    fs::write(&file, ahead_of(420, &late)).unwrap();
    arm(At::ScoreThird, "third-score.rs");
    let cfg = Config {
        no_cache: true,
        ..Config::default()
    };
    let r = scan(cfg, None, d.path(), Job::Files(vec![file])).unwrap();
    in_part(&r.targets[0], 2);
}

/// Without any text of its own, the file has nothing left to report when its
/// archive panics.
#[test]
fn a_panic_in_the_archive_of_a_program_leaves_it_unscanned() {
    let z = synth::zip(&[("k.rs", aws_line(400).into_bytes())]);
    let data = [&b"\0\x01\x02\x03"[..], &z].concat();
    let d = tempfile::tempdir().unwrap();
    let files = ["late-program.bin", "z.rs"].map(|n| d.path().join(n));
    fs::write(&files[0], data).unwrap();
    fs::write(&files[1], aws_line(401)).unwrap();
    arm(At::Archive, "late-program.bin");
    let r = scanner().scan_paths(&files);
    let TargetStatus::Unscanned { reason } = &r.targets[0].status else {
        panic!("{:?}", r.targets[0].status);
    };
    assert!(reason.contains("scan failed unexpectedly"), "{reason}");
    found(&r.targets[1]);
    #[cfg(feature = "agent")]
    {
        use riskgrep_core::agent::scan::{scan, Job};
        let cfg = Config {
            no_cache: true,
            ..Config::default()
        };
        let call = scan(cfg, None, d.path(), Job::Files(files.to_vec())).unwrap();
        assert_eq!(call.targets[0].status, r.targets[0].status);
        found(&call.targets[1]);
    }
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
