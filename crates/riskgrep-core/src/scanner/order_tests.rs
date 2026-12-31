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
        let mut started = g.texts(engine).start(&mut yara, *p, None);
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

/// A document whose reader, a script, finds one page with a key, and one more
/// that only the page's view shows.
const PDF: &[u8] = b"%PDF-1.7\n";

/// One of two pages that never ends. The first reader gives the one with the
/// keys. The next gives none, or the file is gone when its `path` is given. A
/// reader notes that the page was given only once it has given it: one that is
/// stopped before then, on a busy machine, leaves the page to the next.
fn shrinking_pdf(name: &str, path: Option<&Path>) -> Vec<u8> {
    let path = path.map_or("", |p| p.to_str().unwrap());
    [PDF, format!("SHRINKS:{name}:{path};").as_bytes()].concat()
}

/// One with a MiB of text that takes about as long to scan as to read.
const HEAVY: &[u8] = b"%PDF-1.7\nHEAVY";

/// One whose first reader never ends.
fn late_pdf(name: &str) -> Vec<u8> {
    [PDF, format!("LATE:{name};").as_bytes()].concat()
}

/// One whose first reader is killed.
fn unlucky_pdf(name: &str) -> Vec<u8> {
    [PDF, format!("ONCE:{name};").as_bytes()].concat()
}

/// One whose reader takes `seconds` for that, or never ends.
fn slow_pdf(seconds: Option<f64>) -> Vec<u8> {
    let takes = seconds.map_or("ENDLESS".into(), |s| format!("TAKES:{s};"));
    [PDF, takes.as_bytes()].concat()
}

fn use_script() {
    static HELPER: OnceLock<TempDir> = OnceLock::new();
    HELPER.get_or_init(|| {
        use std::os::unix::fs::PermissionsExt;
        let page = key(39) + &split_key(40);
        let octal = |b: &[u8]| b.iter().map(|b| format!("\\{b:03o}")).collect::<String>();
        let answer = |pages: u8, page: &str, end: &[u8]| {
            let mut answer = crate::pdf::GREETING.to_vec();
            answer.extend([b'N', pages, 0, 0, 0]);
            answer.extend([0; 12]);
            answer.extend(b"T\0");
            answer.extend((page.len() as u32).to_le_bytes());
            [&answer, page.as_bytes(), end].concat()
        };
        let (whole, part) = (answer(1, &page, b"D"), answer(2, &page, b""));
        let (whole, part) = (octal(&whole), octal(&part));
        let d = tempfile::tempdir().unwrap();
        let heavy: String = (0..40_000).map(key).collect();
        fs::write(d.path().join("heavy"), answer(1, &heavy, b"D")).unwrap();
        let script = d.path().join("helper");
        let takes = "doc=$(tr -cd 'A-Za-z0-9.:;/_-')
case $doc in
*HEAVY*) exec cat \"${0%/*}/heavy\" ;;
*ENDLESS*) exec sleep 60 ;;
*ONCE:*) doc=${doc#*ONCE:}; mkdir \"$0.${doc%%;*}\" && kill -KILL $$ ;;
*LEAVES:*) doc=${doc#*LEAVES:}; rm \"${doc%%;*}\"; sleep 1.5 ;;
*EARLY:*) doc=${doc#*EARLY:}; mkdir \"$0.${doc%%;*}\" || exec sleep 60 ;;
*LATE:*) doc=${doc#*LATE:}; mkdir \"$0.${doc%%;*}\" && exec sleep 60 ;;
*TAKES:*) doc=${doc#*TAKES:}; sleep \"${doc%%;*}\" ;;
*SHRINKS:*) doc=${doc#*SHRINKS:}; doc=${doc%%;*}
  if ! test -d \"$0.${doc%%:*}\"; then
    printf \"$1\"; rm -f \"${doc#*:}\"; mkdir \"$0.${doc%%:*}\"
  fi
  exec sleep 60 ;;
esac";
        let body = format!("#!/bin/sh\nset -- '{part}'\n{takes}\nprintf '{whole}'\n");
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

/// A call on `files` that has `time` for its documents, on the real clock.
fn documents(files: &[(String, Vec<u8>)], time: Duration) -> Report {
    documents_in(&tempfile::tempdir().unwrap(), files, time)
}

fn documents_in(d: &TempDir, files: &[(String, Vec<u8>)], time: Duration) -> Report {
    use_script();
    let paths: Vec<PathBuf> = files.iter().map(|(n, _)| d.path().join(n)).collect();
    for (p, (_, data)) in paths.iter().zip(files) {
        fs::write(p, data).unwrap();
    }
    // Compiling the rules is not what takes the time here.
    let mut g = scanner();
    g.load_engine();
    g.ensure_meta();
    let until = Instant::now() + time;
    let call = Call {
        until,
        end: until,
        tell: &mut |_| until,
    };
    let report = g.scan_files(&paths, Some(call));
    let late = Instant::now().saturating_duration_since(until);
    assert!(late < secs(1), "{late:?} over the time of the call");
    report
}

/// Documents that take all the time they get leave some for each of the
/// others, wherever it is, and take none that it had before from one that is
/// slow and does end: half of what is left when its turn comes.
#[test]
fn a_document_is_read_among_others_that_never_end() {
    let among = |at: usize| {
        let mut files: Vec<_> = (0..13)
            .map(|i| (format!("{i}.pdf"), slow_pdf(None)))
            .collect();
        files[at].1 = PDF.to_vec();
        // Of 16 seconds the third in turn gets 2, and an equal share is 1.27.
        let slow = if at == 0 { 3 } else { 2 };
        files[slow].1 = slow_pdf(Some(1.4));
        let report = documents(&files, secs(16));
        for (i, t) in report.targets.iter().enumerate() {
            if i == at || i == slow {
                assert_eq!(t.status, TargetStatus::Scanned, "{at}: {i}");
                assert!(secret(t) >= 80.0, "{at}: {i}");
            } else {
                let TargetStatus::Unscanned { reason } = &t.status else {
                    panic!("{at}: {i}: {:?}", t.status);
                };
                assert_eq!(reason, "pdf reader ran out of time", "{at}: {i}");
            }
        }
    };
    // Together, since each of them waits for most of its 16 seconds.
    std::thread::scope(|s| {
        for at in [0, 6, 12] {
            s.spawn(move || among(at));
        }
    });
}

/// A document that needs more than an equal share of the time is read again
/// when its turn comes, as long as others leave it.
#[test]
fn a_document_cut_short_has_its_turn_in_the_order_of_the_call() {
    let mut files: Vec<_> = (0..13)
        .map(|i| (format!("{i}.pdf"), PDF.to_vec()))
        .collect();
    files[0].1 = slow_pdf(None);
    // Of 8 seconds it gets 2, and an equal share is 0.5.
    files[12].1 = slow_pdf(Some(1.0));
    let report = documents(&files, secs(8));
    for (i, t) in report.targets.iter().enumerate().skip(1) {
        assert_eq!(t.status, TargetStatus::Scanned, "{i}");
        assert!(secret(t) >= 80.0, "{i}");
    }
}

/// An archive of documents that never end does not hold up the scan of one
/// after it, nor is what it gave lost.
#[test]
fn a_document_is_scanned_while_those_of_an_archive_are_read() {
    let mut members: Vec<(&str, Vec<u8>)> = vec![("first.pdf", PDF.to_vec())];
    let names: Vec<String> = (0..12).map(|i| format!("{i}.pdf")).collect();
    members.extend(names.iter().map(|n| (n.as_str(), slow_pdf(None))));
    let files = [
        ("docs.zip".to_string(), zip_of(&members)),
        ("key.pdf".to_string(), PDF.to_vec()),
    ];
    for t in &documents(&files, secs(8)).targets {
        assert!(secret(t) >= 80.0, "{}: {:?}", t.target, t.status);
    }
}

/// Only the thread that scans reads the documents of an archive, so they have
/// all of the time they would have without another document in the call.
#[test]
fn a_document_beside_an_archive_takes_no_time_from_it() {
    let names: Vec<String> = (0..5).map(|i| format!("{i}.pdf")).collect();
    let mut members: Vec<(&str, Vec<u8>)> =
        names.iter().map(|n| (n.as_str(), slow_pdf(None))).collect();
    // Of 20 seconds, 0.6 are left for it.
    members.push(("last.pdf", PDF.to_vec()));
    let files = [
        ("docs.zip".to_string(), zip_of(&members)),
        ("b.pdf".to_string(), PDF.to_vec()),
    ];
    for t in &documents(&files, secs(20)).targets {
        assert!(secret(t) >= 80.0, "{}: {:?}", t.target, t.status);
    }
}

/// Documents read by either thread give what a scan of each alone does, and
/// are cached.
#[test]
fn documents_of_a_call_are_cached_whoever_reads_them() {
    use_script();
    let d = tempfile::tempdir().unwrap();
    let texts: Vec<String> = (0..9).map(|i| format!("%PDF-1.7\n{i}")).collect();
    let paths = old_files(d.path(), &texts);
    let open = || {
        let cfg = Config {
            no_cache: false,
            ..config()
        };
        RiskGrep::with_cache_dir(cfg, None, Some(d.path().join("cache"))).unwrap()
    };
    let until = clock::now() + secs(600);
    let scan = |g: &mut RiskGrep| {
        let call = Call {
            until,
            end: until,
            tell: &mut |_| until,
        };
        g.scan_files(&paths, Some(call))
    };
    let mut g = open();
    let report = scan(&mut g);
    drop(g);
    let alone = scanner().scan_paths(&paths);
    assert_eq!(report.targets, alone.targets);
    let mut g = open();
    let (again, scans) = with_cost(|_, _| secs(1), || scan(&mut g));
    assert_eq!(again.targets, alone.targets);
    assert_eq!(scans, []);
    assert!(!g.bundle_loaded(), "a document was not cached");
}

/// A document that was cut short has its turn in the order of the call when
/// that is as long, as it is when the time budget of a target sets both.
#[test]
fn a_document_cut_short_is_read_again_in_a_turn_as_long() {
    use_script();
    let d = tempfile::tempdir().unwrap();
    let paths = ["0.pdf", "1.pdf", "2.pdf"].map(|n| d.path().join(n));
    for (path, doc) in paths
        .iter()
        .zip([slow_pdf(None), slow_pdf(None), late_pdf("B")])
    {
        fs::write(path, doc).unwrap();
    }
    let mut cfg = config();
    cfg.limits.time_budget = secs(3);
    let mut g = RiskGrep::new(cfg, None).unwrap();
    g.load_engine();
    g.ensure_meta();
    let until = Instant::now() + secs(12);
    let call = Call {
        until,
        end: until,
        tell: &mut |_| until,
    };
    let t = &g.scan_files(&paths, Some(call)).targets[2];
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(t) >= 80.0);
}

/// What the cache has of a document counts however short its turn is, when
/// only the file's time has changed and the other thread cut it short.
#[test]
fn a_cached_document_cut_short_is_answered_from_the_cache() {
    use_script();
    let d = tempfile::tempdir().unwrap();
    // Only its first reader ever ends.
    let early = "%PDF-1.7\nEARLY:D;".to_string();
    let doc = old_files(d.path(), &[early]).remove(0);
    let cfg = Config {
        no_cache: false,
        ..config()
    };
    let cache = Some(d.path().join("cache"));
    let mut g = RiskGrep::with_cache_dir(cfg, None, cache).unwrap();
    assert!(secret(&g.scan_paths(std::slice::from_ref(&doc)).targets[0]) >= 80.0);
    let file = File::options().write(true).open(&doc).unwrap();
    file.set_modified(SystemTime::now() - secs(1800)).unwrap();
    let mut paths: Vec<PathBuf> = (0..4).map(|i| d.path().join(format!("{i}.pdf"))).collect();
    for p in &paths {
        fs::write(p, slow_pdf(None)).unwrap();
    }
    paths.push(doc);
    let until = Instant::now() + secs(8);
    let call = Call {
        until,
        end: until,
        tell: &mut |_| until,
    };
    let t = &g.scan_files(&paths, Some(call)).targets[4];
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(t) >= 80.0);
}

/// Two readers at once can be more than the machine has memory for. One that
/// is killed then costs no document: it is read again in its turn.
#[test]
fn a_document_whose_reader_was_killed_beside_another_is_read_again() {
    let files = [
        ("0.pdf".to_string(), slow_pdf(Some(1.0))),
        ("1.pdf".to_string(), unlucky_pdf("A")),
    ];
    for t in &documents(&files, secs(20)).targets {
        assert_eq!(t.status, TargetStatus::Scanned, "{}", t.target);
        assert!(secret(t) >= 80.0, "{}", t.target);
    }
}

/// Scanning what was read ahead does not take the time of a document before it.
#[test]
fn much_text_read_ahead_takes_no_time_from_a_document_before_it() {
    let mut files: Vec<_> = (0..14)
        .map(|i| (format!("{i}.pdf"), HEAVY.to_vec()))
        .collect();
    // Of 12 seconds it gets 6, the next one 3, and an equal share is 0.9.
    files[0].1 = slow_pdf(None);
    files[1].1 = slow_pdf(Some(1.5));
    let t = &documents(&files, secs(12)).targets[1];
    assert!(secret(t) >= 80.0, "{:?}", t.status);
}

/// What a document gave when it was read ahead stays when it gives less, or
/// is gone, in its own turn.
#[test]
fn what_was_read_ahead_stays_when_a_longer_turn_gives_less() {
    let check = |gone: bool| {
        let d = tempfile::tempdir().unwrap();
        // Read ahead, the last one gets a sixth of the 8 seconds, which is
        // enough to start its reader on a busy machine. Its own turn is 2.
        let mut files: Vec<_> = (0..7).map(|i| (format!("{i}.pdf"), PDF.to_vec())).collect();
        files[0].1 = slow_pdf(None);
        let path = d.path().join("6.pdf");
        let name = if gone { "GONE" } else { "LESS" };
        files[6].1 = shrinking_pdf(name, gone.then_some(&path));
        let t = &documents_in(&d, &files, secs(8)).targets[6];
        assert_eq!(path.exists(), !gone);
        assert!(partial(t) && secret(t) >= 80.0, "{gone}: {:?}", t.status);
    };
    std::thread::scope(|s| {
        s.spawn(|| check(false));
        s.spawn(|| check(true));
    });
}

/// What the second thread is still reading counts when the first finds the
/// file gone meanwhile.
#[test]
fn a_document_being_read_ahead_counts_when_its_file_is_gone() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("1.pdf");
    let leaves = format!("LEAVES:{};", path.to_str().unwrap());
    let files = [
        ("0.pdf".to_string(), slow_pdf(Some(0.7))),
        ("1.pdf".to_string(), [PDF, leaves.as_bytes()].concat()),
    ];
    let t = &documents_in(&d, &files, secs(12)).targets[1];
    assert!(!path.exists());
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(t) >= 80.0);
}

/// What the first thread has read whole stays when the second was cut short
/// at the same document.
#[test]
fn a_document_read_whole_stays_when_the_other_thread_is_cut_short() {
    let files = [
        ("0.pdf".to_string(), slow_pdf(Some(0.7))),
        ("1.pdf".to_string(), late_pdf("C")),
    ];
    // The second thread begins first, and never has an end of it.
    let t = &documents(&files, secs(6)).targets[1];
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(t) >= 80.0);
}

/// Each document has an equal share of the time left, but enough for a reader
/// among very many, and never more than its turn alone would be.
#[test]
fn a_document_read_ahead_has_an_equal_share() {
    let (all, most) = (secs(32), secs(100));
    assert_eq!(ahead::share(all, all, 4, most), secs(8));
    assert_eq!(ahead::share(secs(9), all, 3, most), secs(3));
    assert_eq!(ahead::share(all, all, 320, most), secs(1));
    assert_eq!(ahead::share(all, all, 1, most), secs(16));
    assert_eq!(ahead::share(all, all, 4, secs(10)), secs(5));
}

/// The thread that scans as stored has the same room, so what it can scan the
/// other one can.
#[test]
fn the_second_reader_has_the_stack_of_the_first() {
    /// Goes down the stack from `top` until `room` bytes of it are used.
    #[inline(never)]
    fn deep(top: usize, room: usize) -> usize {
        let frame = [0u8; 1024];
        let here = std::hint::black_box(&frame).as_ptr() as usize;
        match top.abs_diff(here) {
            used if used < room => deep(top, room).max(used),
            used => used,
        }
    }
    // The rest is for what is in use already.
    let room = WORKER_STACK / 4 * 3;
    std::thread::scope(|scope| {
        let work = move || {
            let top = 0u8;
            let top = std::hint::black_box(&top) as *const u8 as usize;
            assert!(deep(top, room) >= room);
        };
        assert!(ahead::start(scope, work).unwrap().join().is_ok());
    });
}
