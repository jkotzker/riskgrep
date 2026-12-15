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
    let (last, scans) = with_cost(
        |_, _| secs(10),
        || {
            let call = Call {
                until: clock::now() + secs(1000),
                end: clock::now() + secs(1000),
                tell: &mut tell,
            };
            g.scan_files(&paths, Some(call))
        },
    );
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
                let call = Call {
                    until: until + secs(10_000),
                    end: until + secs(10_000),
                    tell: &mut |p| {
                        if let Progress::Stored(_) = p {
                            until = clock::now() + left;
                        }
                        until
                    },
                };
                g.scan_files(&[file], Some(call))
            }
        })
        .1
        .len()
    };
    assert_eq!(run(None), 2, "the archive has time of its own");
    assert_eq!(run(Some(secs(100))), 2);
    assert_eq!(run(Some(secs(0))), 1);
}

/// A key among more values than are checked whatever the time.
fn many(seed: u64) -> String {
    let value = |i| fake_secret("generic_api_key_assignment", i) + "\n";
    key(seed) + &(0..1500).map(value).collect::<String>()
}

/// The keys found in the file itself and in members of it.
fn keys(t: &TargetReport) -> (u32, u32) {
    let of = |member: bool| {
        let found = t.evidence.iter().filter(|e| e.rule == "aws_access_token");
        let found = found.filter(|e| e.member.is_some() == member);
        found.map(|e| e.count).sum()
    };
    (of(false), of(true))
}

/// When time runs out for the matches of a text, what was found stays and the
/// archive behind it is still read. The lines of the text stay known.
#[test]
fn matches_left_unchecked_do_not_hide_the_archive_behind() {
    let data = behind(&many(30), &[("k.ini", text(&key(31)))]);
    let cost = |p: &str, _: bool| secs(if p.contains("!/") { 10 } else { 2000 });
    let mut g = scanner();
    let mut scan = |only: Option<RangeInclusive<u32>>| {
        let only = only.as_ref().map(std::slice::from_ref);
        with_cost(cost, || g.scan_blob("a.txt", b"many", &data, only)).0
    };
    let t = scan(None);
    assert_eq!(
        t.unseen_part(),
        Some("matches not all checked (limits.time_budget_ms)")
    );
    assert_eq!(keys(&t), (1, 1));
    assert_eq!(keys(&scan(Some(1..=1))), (0, 1));
}

/// The same for the matches of a member of such an archive, in a scan of one
/// file and in a call, whose deadline ends the checks.
#[test]
fn matches_of_a_late_member_are_left_and_said_so() {
    let data = behind(&key(32), &[("m.txt", text(&many(33)))]);
    let cost = |p: &str, _: bool| secs(if p.contains("!/") { 2000 } else { 10 });
    let why =
        |limit: &str| format!("member 1 read only in part (matches not all checked ({limit}))");
    let d = tempfile::tempdir().unwrap();
    let file = [d.path().join("a.txt")];
    fs::write(&file[0], &data).unwrap();
    let alone = with_cost(cost, || scanner().scan_paths(&file)).0;
    let call = with_cost(cost, || {
        let until = clock::now() + secs(100);
        let call = Call {
            until,
            end: until,
            tell: &mut |_| until,
        };
        scanner().scan_files(&file, Some(call))
    });
    let limits = ["limits.time_budget_ms", "the call's time budget"];
    for (r, limit) in [alone, call.0].iter().zip(limits) {
        assert_eq!(r.targets[0].unseen_part(), Some(&why(limit)[..]));
        assert_eq!(keys(&r.targets[0]), (1, 1));
    }
}

/// Views take nothing of the time for what is stored, an archive behind a
/// text included, and those of its members share one budget with the text's.
#[test]
fn views_have_one_budget_beside_the_archives() {
    let members = [("a.txt", text(&split_key(34))), ("b.txt", text(DASH))];
    let data = behind(DASH, &members);
    let mut g = scanner();
    let mut scan = |cost: fn(&str, bool) -> Duration| {
        let (t, scans) = with_cost(cost, || g.scan_blob("t.txt", b"views", &data, None));
        (t, named(&scans))
    };
    let order = ["t.txt", "t.txt+", "t.txt!/a.txt", "t.txt!/b.txt"];
    let (t, scans) = scan(|_, _| secs(330));
    assert_eq!(scans[..4], order);
    assert_eq!(scans[4..], ["t.txt!/a.txt+", "t.txt!/b.txt+"]);
    assert_eq!(
        (t.status.clone(), keys(&t)),
        (TargetStatus::Scanned, (0, 1))
    );
    let (t, scans) = scan(|_, view| secs(if view { 600 } else { 330 }));
    assert_eq!(scans[..4], order);
    assert_eq!(scans[4..], ["t.txt!/a.txt+"], "400 s are left for views");
    assert!(partial(&t));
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
        let mut started = g.start(engine, &mut yara, *p, None);
        assert_eq!(!started.p.content.bytes.is_empty(), waits);
        for work in REST {
            g.work(engine, &mut yara, &mut started, work, None);
        }
        assert!(started.p.content.bytes.is_empty());
        let raw = g.settle(&started);
        assert_eq!(raw.status, TargetStatus::Scanned);
    }
}

/// A call on `paths` that its caller stops waiting for after `time`, with every
/// scan taking 10 seconds: the best report by then, if any, and the scans made.
fn cut_short(g: &mut RiskGrep, paths: &[PathBuf], time: Duration) -> (Option<Report>, Vec<String>) {
    let mut best: Option<Report> = None;
    let (_, scans) = with_cost(
        |_, _| secs(10),
        || {
            let end = clock::now() + time;
            let mut tell = |p: Progress| {
                if clock::now() <= end {
                    match p {
                        Progress::Begun(r) | Progress::Stored(r) => best = Some(r),
                        Progress::Viewed(at, t) => best.as_mut().unwrap().targets[at] = *t,
                    }
                }
                end
            };
            let call = Call {
                until: end,
                end,
                tell: &mut tell,
            };
            g.scan_files(paths, Some(call));
        },
    );
    let within = time.as_secs() as usize / 10;
    assert!(scans.len() <= within, "a scan begun after the call's end");
    (best, named(&scans))
}

/// Files called `0.txt` and so on, last changed some time ago: the cache does
/// not trust one changed just now.
fn old_files(d: &Path, texts: &[String]) -> Vec<PathBuf> {
    let old = SystemTime::now() - secs(3600);
    let file = |(i, t): (usize, &String)| {
        let p = d.join(format!("{i}.txt"));
        fs::write(&p, t).unwrap();
        File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(old)
            .unwrap();
        p
    };
    texts.iter().enumerate().map(file).collect()
}

/// A finding of the files scanned in time counts when others are not reached,
/// and those say so.
#[test]
fn a_call_too_short_for_its_files_has_the_findings_made() {
    let d = tempfile::tempdir().unwrap();
    for at in 0..6 {
        let mut texts: Vec<String> = (0..9).map(|i| format!("{i} {PLAIN}")).collect();
        texts[at] = key(50);
        let paths = old_files(d.path(), &texts);
        let (report, _) = cut_short(&mut scanner(), &paths, secs(60));
        let targets = report.expect("what was found in half of the time").targets;
        assert_eq!(targets.len(), texts.len());
        for (i, t) in targets.iter().enumerate() {
            assert_eq!(secret(t) >= 95.0, i == at, "{at}: {i}");
            let reached = i < 6;
            assert_eq!(t.status == TargetStatus::Scanned, reached, "{at}: {i}");
            let late = TargetStatus::Unscanned {
                reason: "timeout".into(),
            };
            assert_eq!(t.status == late, !reached, "{at}: {i}");
        }
    }
}

/// A call that ends before its files are scanned as stored leaves what it
/// found to the next, so that calls on the same files end up reading them all,
/// also when every one has a view. The result is that of one scan.
#[test]
fn calls_too_short_for_their_files_get_through_them_in_time() {
    let d = tempfile::tempdir().unwrap();
    let mut texts: Vec<String> = (0..9).map(|i| format!("{i} {DASH}")).collect();
    texts.push(split_key(51));
    texts.push(key(52));
    let paths = old_files(d.path(), &texts);
    let own_cache = || {
        let cfg = Config {
            no_cache: false,
            ..config()
        };
        RiskGrep::with_cache_dir(cfg, None, Some(d.path().join("cache"))).unwrap()
    };
    let mut last = None;
    for n in 0.. {
        assert!(n < 12, "no progress");
        // Dropped after each call, which writes the rows.
        let (report, scans) = cut_short(&mut own_cache(), &paths, secs(60));
        if scans.is_empty() {
            last = report;
            break;
        }
    }
    let whole = scanner().scan_paths(&paths);
    let cached = own_cache().scan_paths(&paths);
    assert_eq!(last, None, "nothing was left to tell early");
    assert_eq!(cached, whole);
    assert!(whole.targets[9..].iter().all(|t| secret(t) >= 80.0));
}

/// What is saved of a text whose view is still to be scanned is no result: a
/// scan with time reads the view.
#[test]
fn what_a_call_leaves_to_the_next_is_not_taken_for_a_result() {
    let d = tempfile::tempdir().unwrap();
    let texts: Vec<String> = (0..9).map(|i| split_key(60 + i)).collect();
    let paths = old_files(d.path(), &texts);
    let scan = |financial: bool| {
        let mut cfg = Config {
            no_cache: false,
            ..config()
        };
        if financial {
            cfg.rulesets.push("financial_core".into());
        }
        RiskGrep::with_cache_dir(cfg, None, Some(d.path().join("cache"))).unwrap()
    };
    let rows = || {
        let c = rusqlite::Connection::open(d.path().join("cache/evidence.sqlite")).unwrap();
        let sql = "SELECT count(*) FROM evidence WHERE bundle LIKE '%:as-stored//%'";
        c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
    };
    // The content of a file may be a card number that only its view shows, and
    // then no digest of it is kept.
    cut_short(&mut scan(true), &paths, secs(60));
    assert_eq!(rows(), 0);
    cut_short(&mut scan(false), &paths, secs(60));
    assert!(rows() > 0);
    let report = scan(false).scan_paths(&paths);
    for t in &report.targets {
        assert_eq!(t.status, TargetStatus::Scanned);
        assert!(secret(t) >= 80.0, "{}", t.target);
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
    let call = Call {
        until: far,
        end: far,
        tell: &mut |_| far,
    };
    let call = scanner().scan_files(&paths, Some(call));
    assert_eq!(alone, call);
}

/// A document whose reader, a script, finds one page with this text in it.
const PDF: &[u8] = b"%PDF-1.7\n";

fn use_script() {
    static HELPER: OnceLock<TempDir> = OnceLock::new();
    HELPER.get_or_init(|| {
        use std::os::unix::fs::PermissionsExt;
        let page = split_key(40);
        let octal = |b: &[u8]| b.iter().map(|b| format!("\\{b:03o}")).collect::<String>();
        let mut answer = crate::pdf::GREETING.to_vec();
        answer.extend(b"N\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0T\0");
        answer.extend((page.len() as u32).to_le_bytes());
        answer.extend(page.as_bytes());
        answer.push(b'D');
        let d = tempfile::tempdir().unwrap();
        let script = d.path().join("helper");
        let body = format!("#!/bin/sh\nprintf '{}'\n", octal(&answer));
        fs::write(&script, body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        crate::pdf::use_helper_at(&script);
        d
    });
}

/// Documents come after everything else, the views of late archives included,
/// and the members of each are scanned before the next document is read.
#[test]
fn documents_are_read_after_everything_else() {
    use_script();
    let files = [
        ("a.pdf", PDF.to_vec()),
        (
            "b.zip",
            zip_of(&[
                ("b1.pdf", PDF.to_vec()),
                ("b2.pdf", PDF.to_vec()),
                ("b3.txt", text(DASH)),
            ]),
        ),
        (
            "c.txt",
            behind(
                PLAIN,
                &[("c1.pdf", PDF.to_vec()), ("c2.txt", text(&split_key(41)))],
            ),
        ),
        ("z.ini", text(&key(42))),
    ];
    let order = [
        "b.zip!/b3.txt",
        "c.txt",
        "z.ini",
        "b.zip!/b3.txt+",
        "c.txt!/c2.txt",
        "c.txt!/c2.txt+",
        "a.pdf!/page/1",
        "b.zip!/b1.pdf!/page/1",
        "b.zip!/b2.pdf!/page/1",
        "c.txt!/c1.pdf!/page/1",
        "a.pdf!/page/1+",
        "b.zip!/b1.pdf!/page/1+",
        "b.zip!/b2.pdf!/page/1+",
        "c.txt!/c1.pdf!/page/1+",
    ];
    let (early, last, scans) = call(&files, secs(500));
    assert_eq!(scans, order);
    let timeout = TargetStatus::Unscanned {
        reason: "timeout".into(),
    };
    assert_eq!(early.targets[0].status, timeout);
    assert!(partial(&early.targets[1]) && partial(&early.targets[2]));
    for t in &last.targets {
        assert_eq!(t.status, TargetStatus::Scanned, "{}", t.target);
        assert!(secret(t) >= 80.0, "{}", t.target);
    }
    // Time ends after the second document: what was found before stays.
    let (_, last, scans) = call(&files, secs(50));
    assert_eq!(scans, order[..8]);
    assert!(partial(&last.targets[0]) && partial(&last.targets[1]));
    assert!(secret(&last.targets[2]) >= 80.0 && partial(&last.targets[2]));
    // Without a deadline to share, the result is the same.
    let d = tempfile::tempdir().unwrap();
    let paths: Vec<PathBuf> = files.iter().map(|(n, _)| d.path().join(n)).collect();
    for (p, (_, data)) in paths.iter().zip(&files) {
        fs::write(p, data).unwrap();
    }
    let alone = scanner().scan_paths(&paths);
    let call = call(&files, secs(500)).1;
    for (a, b) in alone.targets.iter().zip(&call.targets) {
        assert_eq!((&a.status, &a.evidence), (&b.status, &b.evidence));
    }
}

/// The documents in archives are held until their turn, so only as many as
/// [`HELD_MAX`] allows. Those of the other archives are not read, and it is
/// said so.
#[test]
fn documents_in_archives_are_held_up_to_a_size() {
    use_script();
    let pdf = [PDF, &vec![b' '; HELD_MAX as usize / 2]].concat();
    let names = ["a.zip", "b.zip", "c.zip", "d.zip"];
    let files = names.map(|n| {
        let members = [("in.pdf", pdf.clone()), ("in.txt", text(&key(50)))];
        (n, zip_of(&members))
    });
    let (_, last, _) = call(&files, secs(500));
    let released = TargetStatus::Partial {
        not_read: "member 1 not read (the call's memory limit)".into(),
    };
    let whole = last
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Scanned);
    assert_eq!(whole.count(), 1);
    assert_eq!(last.targets[0].status, TargetStatus::Scanned);
    for t in &last.targets[1..] {
        assert_eq!(t.status, released);
        assert!(secret(t) >= 80.0);
    }
}
