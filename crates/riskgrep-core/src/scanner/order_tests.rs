//! The order in which the parts of a target, and the files of one call, are
//! read. Time here is simulated ([`crate::clock`]): each scan takes what its
//! test says, on any machine.

use super::*;
use crate::clock::with_cost;
use crate::synth::fake_secret;
use std::io::Write;
use std::sync::OnceLock;
use tempfile::TempDir;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A line the rules flag as stored.
fn key(seed: u64) -> String {
    format!("id = {}\n", fake_secret("aws_access_key", seed))
}

/// A line they flag in its view only.
fn split_key(seed: u64) -> String {
    let k = key(seed);
    format!("{}\u{200b}{}", &k[..15], &k[15..])
}

const PLAIN: &str = "notes\n";
const DASH: &str = "notes \u{2014} more\n";

fn zip_of(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    for (name, data) in members {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// Text, long enough that a file's first bytes show nothing else, and an
/// archive of `members` behind it.
fn behind(ahead: &str, members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let pad = PLAIN.repeat(config().limits.sniff / PLAIN.len() + 1);
    [pad.as_bytes(), ahead.as_bytes(), &zip_of(members)].concat()
}

fn text(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| tempfile::tempdir().unwrap()).path().into()
}

/// Targets have 1000 simulated seconds each.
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

fn scanner() -> RiskGrep {
    RiskGrep::with_cache_dir(config(), None, Some(cache())).unwrap()
}

fn secret(t: &TargetReport) -> f64 {
    let secret = Category("secret".into());
    t.scores.get(&secret).copied().unwrap_or_default()
}

fn partial(t: &TargetReport) -> bool {
    matches!(t.status, TargetStatus::Partial { .. })
}

/// What a scan was of: `name` or `name!/member`, with `+` for its view.
fn named(scans: &[(String, bool)]) -> Vec<String> {
    let tail = |p: &str| {
        let (file, rest) = p.split_once("!/").map_or((p, None), |(f, m)| (f, Some(m)));
        let file = file.rsplit('/').next().unwrap().to_string();
        rest.map_or(file.clone(), |m| format!("{file}!/{m}"))
    };
    let view = |v: &bool| if *v { "+" } else { "" };
    scans.iter().map(|(p, v)| tail(p) + view(v)).collect()
}

/// A scan of several files that share a deadline: the report after the first
/// pass, the final one, and the scans made, each of 10 seconds. `left` is the
/// time after the first pass.
fn call(files: &[(&str, Vec<u8>)], left: Duration) -> (Report, Report, Vec<String>) {
    let d = tempfile::tempdir().unwrap();
    let paths: Vec<PathBuf> = files.iter().map(|(n, _)| d.path().join(n)).collect();
    for (p, (_, data)) in paths.iter().zip(files) {
        fs::write(p, data).unwrap();
    }
    let mut early = None;
    let mut until = clock::now();
    let mut g = scanner();
    let mut tell = |p: Progress| {
        if let Progress::Stored(r) = p {
            early = Some(r);
            until = clock::now() + left;
        }
        until
    };
    let (last, scans) = with_cost(|_, _| secs(10), || g.scan_files(&paths, Some(&mut tell)));
    (early.expect("a first report"), last, named(&scans))
}

/// Every kind of file with an archive that is read late, ahead of a file with
/// a key.
fn mixed() -> Vec<(&'static str, Vec<u8>)> {
    let inner = behind(PLAIN, &[("in.txt", text(&key(1)))]);
    vec![
        (
            "a.txt",
            behind(
                DASH,
                &[("a1.txt", text(&split_key(2))), ("a2.txt", text(PLAIN))],
            ),
        ),
        (
            "b.bin",
            [
                &b"\0\x01\x02\x03"[..],
                &zip_of(&[("b1.txt", text(&key(3)))]),
            ]
            .concat(),
        ),
        (
            "c.zip",
            zip_of(&[("c1.txt", inner), ("c2.txt", text(DASH))]),
        ),
        ("z.ini", text(&key(4))),
    ]
}

/// The content of every file and the members of ordinary archives, then their
/// views, then archives behind other data, then the views of their members.
#[test]
fn archives_behind_other_data_are_read_last() {
    let (early, last, scans) = call(&mixed(), secs(500));
    assert_eq!(
        scans,
        [
            "a.txt",
            "c.zip!/c1.txt",
            "c.zip!/c2.txt",
            "z.ini", // as stored
            "a.txt+",
            "c.zip!/c2.txt+", // views
            "a.txt!/a1.txt",
            "a.txt!/a2.txt",
            "b.bin!/b1.txt",
            "c.zip!/c1.txt!/in.txt",
            "a.txt!/a1.txt+",
        ]
    );
    assert!(secret(&early.targets[3]) >= 80.0);
    assert!(partial(&early.targets[0]) && partial(&early.targets[2]));
    assert!(matches!(
        early.targets[1].status,
        TargetStatus::Unscanned { .. }
    ));
    for t in &last.targets {
        assert!(secret(t) >= 80.0, "{}: {:?}", t.target, t.status);
        assert!(t.target.ends_with("b.bin") == partial(t), "{:?}", t.status);
    }
}

/// With no time left after the first pass, its report stands; with some, what
/// is read by then is added and nothing is taken away.
#[test]
fn an_archive_not_read_in_time_costs_no_finding() {
    let slow: Vec<String> = (0..20).map(|i| format!("m{i}.txt")).collect();
    let slow: Vec<(&str, Vec<u8>)> = slow.iter().map(|n| (n.as_str(), text(PLAIN))).collect();
    let files = [
        ("a.txt", behind(&key(5), &slow)),
        ("b.txt", behind(PLAIN, &slow)),
        ("z.ini", text(&key(6))),
    ];
    for (left, read) in [(0, 0), (35, 4), (205, 21)] {
        let (early, last, scans) = call(&files, secs(left));
        assert_eq!(scans.len(), 3 + read, "{left} s");
        assert_eq!(&scans[..3], ["a.txt", "b.txt", "z.ini"]);
        for r in [&early, &last] {
            assert!(secret(&r.targets[0]) >= 80.0 && r.targets[0].text);
            assert!(secret(&r.targets[2]) >= 80.0);
            assert!(partial(&r.targets[1]), "{left} s");
        }
        assert_eq!(partial(&last.targets[0]), left < 205);
        if left == 0 {
            assert_eq!(early, last);
        }
    }
}

/// The time an archive is given past its target's budget ends where the
/// deadline of the call does.
#[test]
fn a_call_deadline_bounds_the_time_for_an_archive() {
    let members: Vec<(&str, Vec<u8>)> = vec![("m.txt", text(PLAIN)); 1];
    let data = behind(PLAIN, &members);
    let run = |until: Option<Duration>| {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("a.txt");
        fs::write(&file, &data).unwrap();
        let mut g = scanner();
        // The text takes all of the target's budget.
        let cost = |p: &str, _: bool| secs(if p.contains("!/") { 10 } else { 1000 });
        with_cost(cost, || match until {
            None => g.scan_paths(&[file]),
            Some(left) => {
                let mut until = clock::now();
                g.scan_files(
                    &[file],
                    Some(&mut |p| {
                        if let Progress::Stored(_) = p {
                            until = clock::now() + left;
                        }
                        until
                    }),
                )
            }
        })
        .1
        .len()
    };
    assert_eq!(run(None), 2, "the archive has time of its own");
    assert_eq!(run(Some(secs(100))), 2);
    assert_eq!(run(Some(secs(0))), 1);
}

/// Files whose archives wait are not all kept in memory, and are read all the
/// same.
#[test]
fn archives_that_wait_are_opened_again() {
    let pad = "x\n".repeat(HELD_MAX as usize / 2);
    let files: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| {
            let data = behind(&pad, &[("k.ini", text(&key(10 + i)))]);
            (format!("f{i}.txt"), data)
        })
        .collect();
    let files: Vec<(&str, Vec<u8>)> = files.iter().map(|(n, d)| (&n[..], d.clone())).collect();
    let (early, last, _) = call(&files, secs(500));
    assert!(early.targets.iter().all(|t| secret(t) == 0.0 && partial(t)));
    for t in &last.targets {
        assert_eq!(t.status, TargetStatus::Scanned);
        assert!(secret(t) >= 80.0);
    }
}

/// Text whose scan is final is not kept while its archive waits.
#[test]
fn text_is_dropped_once_its_scan_is_final() {
    let d = tempfile::tempdir().unwrap();
    let mut g = scanner();
    g.load_engine();
    let engine = g.engine().unwrap();
    let mut yara = new_scanner(engine, &g.cfg);
    for (ahead, waits) in [(PLAIN, false), (DASH, true)] {
        let file = d.path().join("a.txt");
        fs::write(&file, behind(ahead, &[("k.ini", text(&key(20)))])).unwrap();
        let job = Job::File {
            target: "a.txt".into(),
            input: file,
            explicit: true,
        };
        let Step::Scan(p) = g.prepare(job, true) else {
            panic!("the text is to be scanned");
        };
        let mut started = g.start(engine, &mut yara, *p);
        assert_eq!(!started.p.content.bytes.is_empty(), waits);
        for work in REST {
            g.go_on(engine, &mut yara, &mut started, work, None);
        }
        assert!(started.p.content.bytes.is_empty());
        let raw = g.settle(started);
        assert_eq!(raw.status, TargetStatus::Scanned);
    }
}

/// What ends up read whole is the same whether or not files share a deadline.
#[test]
fn a_call_with_time_reports_what_a_scan_does() {
    let files = mixed();
    let d = tempfile::tempdir().unwrap();
    let paths: Vec<PathBuf> = files.iter().map(|(n, _)| d.path().join(n)).collect();
    for (p, (_, data)) in paths.iter().zip(&files) {
        fs::write(p, data).unwrap();
    }
    let alone = scanner().scan_paths(&paths);
    let far = clock::now() + secs(1000);
    let call = scanner().scan_files(&paths, Some(&mut |_| far));
    assert_eq!(alone, call);
}
