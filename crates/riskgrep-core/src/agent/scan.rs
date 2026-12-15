//! Scanning what a tool call reads, within the hook's deadline.

use crate::agent::decide::{error_decision, Decision};
use crate::agent::resolve;
use crate::agent::WORKER_STACK;
use crate::cache::cache_wait;
use crate::clock;
use crate::config::{Action, Config};
use crate::mcp::McpPlan;
use crate::scanner::{Call, Progress};
use crate::{Report, RiskGrep, TargetReport, TargetStatus};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a tool call has scanned.
#[derive(Debug, Clone)]
pub enum Job {
    Files(Vec<PathBuf>),
    /// The files a `Grep`-like search would search ([`resolve::grep_files`]).
    Grep {
        path: Option<String>,
        glob: Option<String>,
        kind: Option<String>,
    },
    /// The files under these paths (an MCP content search).
    Walk(Vec<PathBuf>),
    /// The names under these paths, judged without their content.
    Names {
        roots: Vec<PathBuf>,
        glob: Option<String>,
        max_depth: Option<usize>,
    },
}

impl Job {
    /// Whether the job judges names without their content
    /// ([`crate::agent::decide::decide_names`]).
    pub fn names(&self) -> bool {
        matches!(self, Job::Names { .. })
    }
}

/// The job for an MCP call named `name` whose entry gave `plan`: `Ok(None)`
/// when it reads nothing, `Err` with the decision when its files cannot be
/// determined or its entry sets one.
pub fn plan_job(plan: McpPlan, name: &str) -> Result<Option<Job>, Decision> {
    let unresolved = |a| {
        error_decision(
            a,
            &format!("RiskGrep: could not determine the files {name} reads"),
        )
    };
    Ok(Some(match plan {
        McpPlan::Nothing => return Ok(None),
        McpPlan::Read(files) => Job::Files(files),
        McpPlan::Walk(roots) => Job::Walk(roots),
        McpPlan::Names { roots, max_depth } => Job::Names {
            roots,
            glob: None,
            max_depth,
        },
        McpPlan::Unresolved(a) => return Err(unresolved(a)),
        McpPlan::Decision(a) => {
            let what = if a == Action::Ask {
                format!("asks before {name}")
            } else {
                format!("denies {name}")
            };
            return Err(error_decision(
                a,
                &format!("RiskGrep: the MCP configuration {what}"),
            ));
        }
    }))
}

/// What the scanning thread sends. It ends when nothing is left to do.
enum Sent {
    /// [`Progress::Begun`].
    Begun(Report),
    /// [`Progress::Stored`], or the finished report, and when the work after
    /// it must end. Sent together, so that the shorter wait never starts
    /// without the report.
    Report(Report, Instant),
    /// [`Progress::Viewed`].
    Viewed(usize, Box<TargetReport>),
    Failed(String),
}

/// [`scan`] on a thread of its own, waited for until `deadline`. The error
/// is the reason to give with the integration's `on_error` action.
///
/// Every file is scanned as stored before the normalized view of any text
/// is, and before any archive behind other data is read, so neither costs a
/// finding: when they do not end in time, the report has what was found until
/// then, with the files that miss one `partial`, or `unscanned` when nothing
/// of them was scanned. Nor do the caches cost one: no scan waits for a write
/// to them, and the report is handed over before they are finished, which
/// another process or a busy disk can hold up. `decides` says whether the
/// findings of a report already give a decision to explain (see
/// [`views_end`]). When not every file is scanned as stored in time, the
/// findings of those that are count if they do, and there is no report
/// otherwise.
pub fn scan_within(
    cfg: Config,
    root: Option<PathBuf>,
    cwd: &Path,
    job: Job,
    deadline: Instant,
    decides: impl Fn(&Report) -> bool + Send + Sync + 'static,
) -> Result<Report, String> {
    let (tx, rx) = mpsc::channel();
    let decides = Arc::new(decides);
    let spawned = {
        let decides = Arc::clone(&decides);
        let cwd = cwd.to_path_buf();
        std::thread::Builder::new()
            .name("riskgrep-scan".into())
            .stack_size(WORKER_STACK)
            .spawn(move || {
                let mut until = deadline;
                let mut tell = |p| {
                    let _ = tx.send(match p {
                        Progress::Begun(report) => Sent::Begun(report),
                        Progress::Stored(report) => {
                            let now = clock::now();
                            let end = views_end(decides(&report), now, deadline);
                            until = checks_end(now, end);
                            Sent::Report(report, end)
                        }
                        Progress::Viewed(at, target) => Sent::Viewed(at, target),
                    });
                    until
                };
                let call = Call {
                    until: checks_end(clock::now(), deadline),
                    end: deadline,
                    tell: &mut tell,
                };
                match scan_unfinished(cfg, root.as_deref(), &cwd, job, call) {
                    Ok((report, rest)) => {
                        let creates = rest.creates_cache().then(|| decides(&report));
                        let end = caches_end(creates, clock::now(), deadline);
                        let _ = tx.send(Sent::Report(report, end));
                        rest.finish();
                    }
                    Err(reason) => {
                        let _ = tx.send(Sent::Failed(reason));
                    }
                }
            })
    };
    if spawned.is_err() {
        return Err("RiskGrep: could not start scan".to_string());
    }
    receive(&rx, deadline, &*decides)
}

/// When the last match must be checked by work that starts at `now` and is
/// waited for until `deadline`: a twentieth of its time is left to report the
/// findings and decide on them.
fn checks_end(now: Instant, deadline: Instant) -> Instant {
    deadline - deadline.saturating_duration_since(now) / 20
}

/// When the views, and the archives behind other data, must end, once the
/// stored texts are scanned at `now`. When those already give a decision
/// (`decided`), there is still work to do on it before `deadline`, such as
/// trying the masked view it may offer, so half of the time left stays free
/// for that.
fn views_end(decided: bool, now: Instant, deadline: Instant) -> Instant {
    if decided {
        now + deadline.saturating_duration_since(now) / 2
    } else {
        deadline
    }
}

/// When the caches must be finished, for a call that ends at `deadline` and
/// whose report is there at `now`. A cache that this call has to create gets as
/// long as the views ([`views_end`]), because every later call waits longer
/// without it: `creates` then says whether the report gives a decision.
fn caches_end(creates: Option<bool>, now: Instant, deadline: Instant) -> Instant {
    match creates {
        Some(decided) => views_end(decided, now, deadline),
        None => now + cache_wait(deadline.saturating_duration_since(now)),
    }
}

/// The report of the scanning thread, or the best it sent in time.
fn receive(
    rx: &Receiver<Sent>,
    deadline: Instant,
    decides: &dyn Fn(&Report) -> bool,
) -> Result<Report, String> {
    let mut until = deadline;
    let mut best: Option<Report> = None;
    let mut all_begun = false;
    let failed = loop {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Sent::Report(report, end)) => {
                best = Some(report);
                all_begun = true;
                until = end.min(deadline);
            }
            Ok(Sent::Begun(report)) => best = Some(report),
            Ok(Sent::Viewed(at, t)) => {
                if let Some(target) = best.as_mut().and_then(|r| r.targets.get_mut(at)) {
                    *target = *t;
                }
            }
            Ok(Sent::Failed(reason)) => return Err(format!("RiskGrep: {reason}")),
            Err(RecvTimeoutError::Timeout) => break "RiskGrep: scan exceeded time budget",
            Err(RecvTimeoutError::Disconnected) => break "RiskGrep: scan failed unexpectedly",
        }
    };
    match best.filter(|r| all_begun || decides(r)) {
        Some(r) => Ok(Report::from_targets(
            &r.riskgrep_version,
            &r.rules_bundle,
            r.targets,
        )),
        None => Err(failed.to_string()),
    }
}

/// Scores each name with the path rules alone (`RiskGrep::scan_names`). Names are
/// relative to `cwd`, as the scanner names files it reads.
fn scan_names(
    cfg: Config,
    root: Option<&Path>,
    cwd: &Path,
    names: &[PathBuf],
    until: Instant,
) -> Result<(Report, Unfinished), String> {
    if names.is_empty() {
        let report = Report::from_targets("", "", Vec::new());
        return Ok((report, Unfinished(None)));
    }
    let cfg = Config {
        no_cache: true,
        ..cfg
    };
    let mut rg = start(cfg, root, until)?;
    let names: Vec<String> = names
        .iter()
        .map(|p| {
            p.strip_prefix(cwd)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let report = rg.scan_names(&names);
    Ok((report, Unfinished(Some(rg))))
}

fn start(cfg: Config, root: Option<&Path>, until: Instant) -> Result<RiskGrep, String> {
    RiskGrep::for_call(cfg, root, crate::paths::cache_dir(), until)
        .map_err(|e| format!("could not start scanner ({})", e.0))
}

/// Scans what `job` reads. A walk that reaches `limits.walk_files` adds an
/// `unscanned` target (`walk limit`) for the root it stopped in.
pub fn scan(cfg: Config, root: Option<&Path>, cwd: &Path, job: Job) -> Result<Report, String> {
    let far = clock::now() + Duration::from_secs(24 * 60 * 60);
    let call = Call {
        until: far,
        end: far,
        tell: &mut |_| far,
    };
    scan_telling(cfg, root, cwd, job, call)
}

/// [`scan`] for files that share the deadline of `call`
/// ([`RiskGrep::scan_call`]).
pub(crate) fn scan_telling(
    cfg: Config,
    root: Option<&Path>,
    cwd: &Path,
    job: Job,
    call: Call,
) -> Result<Report, String> {
    let (report, rest) = scan_unfinished(cfg, root, cwd, job, call)?;
    rest.finish();
    Ok(report)
}

/// What is left to do once a report is there.
struct Unfinished(Option<RiskGrep>);

impl Unfinished {
    fn creates_cache(&self) -> bool {
        self.0.as_ref().is_some_and(RiskGrep::creates_cache)
    }

    /// Write what is left to the caches and close the evidence cache normally (the
    /// SQLite close checkpoints the WAL), then skip the rules and scanner
    /// destructors: the process exits right after the decision and the OS
    /// reclaims their memory.
    fn finish(self) {
        if let Some(mut rg) = self.0 {
            rg.close_cache();
            std::mem::forget(rg);
        }
    }
}

/// [`scan_telling`] up to the report.
fn scan_unfinished(
    cfg: Config,
    root: Option<&Path>,
    cwd: &Path,
    job: Job,
    call: Call,
) -> Result<(Report, Unfinished), String> {
    let limit = cfg.limits.walk_files;
    let mut limit_hit = None;
    let files = match job {
        Job::Files(f) => f,
        Job::Grep { path, glob, kind } => {
            let g = resolve::grep_files(
                path.as_deref(),
                cwd,
                glob.as_deref(),
                kind.as_deref(),
                limit,
            );
            if g.limit_hit {
                limit_hit = Some(path.unwrap_or_else(|| cwd.display().to_string()));
            }
            g.files
        }
        Job::Walk(roots) => {
            let w = resolve::walk_entries(&roots, None, None, true, limit);
            limit_hit = w.limit_at.map(|r| r.display().to_string());
            w.entries
        }
        Job::Names {
            roots,
            glob,
            max_depth,
        } => {
            let w = resolve::walk_entries(&roots, glob.as_deref(), max_depth, false, limit);
            return scan_names(cfg, root, cwd, &w.entries, call.until);
        }
    };
    if files.is_empty() {
        let report = Report::from_targets("", "", Vec::new());
        return Ok((with_limit(report, limit_hit), Unfinished(None)));
    }
    let rg = start(cfg, root, call.until)?;
    Ok(scan_files(rg, &files, limit_hit, call))
}

/// The report on `files`, with a target for the root in which a walk for them
/// stopped.
fn scan_files(
    mut rg: RiskGrep,
    files: &[PathBuf],
    limit_hit: Option<String>,
    call: Call,
) -> (Report, Unfinished) {
    let mut tell = |p| {
        (call.tell)(match p {
            Progress::Begun(r) => Progress::Begun(with_limit(r, limit_hit.clone())),
            Progress::Stored(r) => Progress::Stored(with_limit(r, limit_hit.clone())),
            viewed => viewed,
        })
    };
    let call = Call {
        until: call.until,
        end: call.end,
        tell: &mut tell,
    };
    let report = rg.scan_call(files, call);
    (with_limit(report, limit_hit), Unfinished(Some(rg)))
}

/// `report` with an `unscanned` target for `dir`, the root a walk stopped in.
fn with_limit(report: Report, dir: Option<String>) -> Report {
    let Some(dir) = dir else {
        return report;
    };
    let mut targets = report.targets;
    targets.push(TargetReport {
        target: dir,
        status: TargetStatus::Unscanned {
            reason: "walk limit".to_string(),
        },
        scores: Default::default(),
        evidence: Vec::new(),
        suppressed: 0,
        text: false,
        container: None,
        read_failed: false,
        path_allowlisted: false,
    });
    Report::from_targets(&report.riskgrep_version, &report.rules_bundle, targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::Cache;
    use crate::Category;

    fn target(name: &str, partial: bool, secret: f64) -> TargetReport {
        TargetReport {
            target: name.into(),
            status: if partial {
                TargetStatus::Partial {
                    not_read: "x".into(),
                }
            } else {
                TargetStatus::Scanned
            },
            scores: [(Category("secret".into()), secret)].into(),
            evidence: Vec::new(),
            suppressed: 0,
            text: true,
            container: None,
            read_failed: partial,
            path_allowlisted: false,
        }
    }

    fn stored() -> Report {
        Report::from_targets(
            "0",
            "b",
            vec![target("a", true, 0.0), target("b", true, 95.0)],
        )
    }

    /// The deadline has passed and the scanning thread is still at a view:
    /// the report has all it sent before.
    #[test]
    fn a_view_that_does_not_end_costs_no_finding() {
        let (tx, rx) = mpsc::channel();
        let now = Instant::now();
        tx.send(Sent::Report(stored(), now)).unwrap();
        tx.send(Sent::Viewed(0, Box::new(target("a", false, 80.0))))
            .unwrap();
        let r = receive(&rx, now + Duration::from_secs(60), &|_| false).unwrap();
        assert!(now.elapsed() < Duration::from_secs(60), "waited for views");
        assert_eq!(
            r.targets,
            [target("a", false, 80.0), target("b", true, 95.0)]
        );
        assert_eq!((r.summary.scanned, r.summary.partial), (1, 1));
    }

    /// A thread that ends without a report, as after a panic in a view.
    #[test]
    fn a_thread_that_fails_in_a_view_costs_no_finding() {
        let far = Instant::now() + Duration::from_secs(1000);
        let (tx, rx) = mpsc::channel();
        tx.send(Sent::Report(stored(), far)).unwrap();
        drop(tx);
        assert_eq!(receive(&rx, far, &|_| false), Ok(stored()));
        let (tx, rx) = mpsc::channel();
        drop(tx);
        assert_eq!(
            receive(&rx, far, &|_| false),
            Err("RiskGrep: scan failed unexpectedly".into())
        );
    }

    /// Another process writes to the cache, or the disk is busy, while files
    /// are scanned: the report is there all the same, and the rows are written
    /// once they can be.
    #[test]
    fn a_report_does_not_wait_for_the_cache() {
        for n in [1, 4] {
            let d = tempfile::tempdir().unwrap();
            let cache = d.path().join("cache");
            let files = key_files(d.path(), n);
            drop(Cache::open(&cache).unwrap());
            let other = rusqlite::Connection::open(cache.join("evidence.sqlite")).unwrap();
            other.execute_batch("BEGIN IMMEDIATE").unwrap();

            let (report, rest) = scan_files(for_call(&cache), &files, None, far_call());
            assert_eq!(report.targets.len(), n as usize);
            for t in &report.targets {
                assert_eq!(t.status, TargetStatus::Scanned);
                assert!(t.scores[&Category("secret".into())] >= 95.0);
            }
            assert_eq!(rows(&other), (0, 0));
            other.execute_batch("ROLLBACK").unwrap();
            rest.finish();
            assert_eq!(rows(&other), (n as i64, n as i64));
        }
    }

    /// The first call after an install, a change of the rules, or a cleared
    /// cache: the report does not wait for the tables. The rules are there once
    /// the call is finished.
    #[test]
    fn a_report_does_not_wait_for_a_new_cache() {
        for n in [1, 4] {
            let d = tempfile::tempdir().unwrap();
            let cache = d.path().join("cache");
            let files = key_files(d.path(), n);
            let (report, rest) = scan_files(for_call(&cache), &files, None, far_call());
            for t in &report.targets {
                assert!(t.scores[&Category("secret".into())] >= 95.0);
            }
            assert!(rest.creates_cache());
            let db = cache.join("evidence.sqlite");
            if n == 1 {
                // More files than one have a thread that writes meanwhile.
                assert_eq!(std::fs::metadata(&db).unwrap().len(), 0);
            }
            rest.finish();
            assert_eq!(saved_rules(&cache), 2);
            let conn = rusqlite::Connection::open(&db).unwrap();
            assert_eq!(rows(&conn), (n as i64, n as i64));
            assert!(!for_call(&cache).creates_cache());
        }
    }

    fn for_call(cache: &Path) -> RiskGrep {
        let until = clock::now() + Duration::from_secs(600);
        RiskGrep::for_call(Config::default(), None, Some(cache.into()), until).unwrap()
    }

    /// The files of the rules cache: the rules and their metadata.
    fn saved_rules(cache: &Path) -> usize {
        std::fs::read_dir(cache.join("bundles")).map_or(0, Iterator::count)
    }

    /// `n` files with a key each.
    fn key_files(dir: &Path, n: u64) -> Vec<PathBuf> {
        let file = |i| {
            let f = dir.join(format!("{i}.env"));
            let key = crate::synth::fake_secret("aws_access_key", i);
            std::fs::write(&f, format!("id = \"{key}\"\n")).unwrap();
            f
        };
        (0..n).map(file).collect()
    }

    /// The rows of `evidence` and `stat`.
    fn rows(conn: &rusqlite::Connection) -> (i64, i64) {
        let count = |table| {
            let sql = format!("SELECT count(*) FROM {table}");
            conn.query_row(&sql, [], |r| r.get(0)).unwrap()
        };
        (count("evidence"), count("stat"))
    }

    fn far_call() -> Call<'static> {
        let far = clock::now() + Duration::from_secs(600);
        Call {
            until: far,
            end: far,
            tell: Box::leak(Box::new(move |_| far)),
        }
    }

    /// The disk gets more time to create the tables ([`caches_end`]), but a
    /// process that holds the database does not.
    #[test]
    fn creating_a_held_cache_is_given_up_soon() {
        for n in [1, 4] {
            let d = tempfile::tempdir().unwrap();
            let cache = d.path().join("cache");
            let files = key_files(d.path(), n);
            let mut rg = for_call(&cache);
            rg.scan_names(&["rules.txt".to_string()]);
            rg.close_cache();
            let until = clock::now() + Duration::from_secs(5);
            let dir = Some(cache.clone());
            let rg = RiskGrep::for_call(Config::default(), None, dir, until).unwrap();
            let other = rusqlite::Connection::open(cache.join("evidence.sqlite")).unwrap();
            other.execute_batch("BEGIN IMMEDIATE").unwrap();
            let (report, rest) = scan_files(rg, &files, None, far_call());
            assert_eq!(report.targets.len(), n as usize);
            let start = Instant::now();
            rest.finish();
            assert!(start.elapsed() < Duration::from_millis(1900));
            other.execute_batch("ROLLBACK").unwrap();
        }
    }

    #[test]
    fn caches_get_a_share_of_the_time_left() {
        let now = Instant::now();
        let secs = |n| now + Duration::from_secs(n);
        assert_eq!(caches_end(None, now, secs(10)), secs(1));
        assert_eq!(caches_end(None, now, secs(1000)), secs(2));
        assert_eq!(caches_end(Some(true), now, secs(10)), secs(5));
        assert_eq!(caches_end(Some(false), now, secs(10)), secs(10));
    }

    /// Opening waits for a share of the call's time, not for two seconds.
    #[test]
    fn opening_a_held_cache_leaves_time_to_scan() {
        let d = tempfile::tempdir().unwrap();
        drop(Cache::open(d.path()).unwrap());
        let other = rusqlite::Connection::open(d.path().join("evidence.sqlite")).unwrap();
        other
            .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; CREATE TABLE held(a)")
            .unwrap();
        let start = Instant::now();
        assert!(Cache::open_for_call(d.path(), Duration::from_millis(500)).is_none());
        assert!(start.elapsed() < Duration::from_millis(2000));
    }

    /// The report is there and the cache is not finished in its time.
    #[test]
    fn a_cache_that_does_not_end_costs_no_report() {
        let (tx, rx) = mpsc::channel();
        let now = Instant::now();
        let far = now + Duration::from_secs(1000);
        tx.send(Sent::Report(stored(), now)).unwrap();
        assert_eq!(receive(&rx, far, &|_| false), Ok(stored()));
        assert!(now.elapsed() < Duration::from_secs(1000));
    }

    /// Time runs out with files still to be scanned as stored.
    #[test]
    fn findings_made_before_all_files_are_scanned_count_if_they_decide() {
        let found = |r: &Report| {
            r.targets
                .iter()
                .any(|t| t.scores.values().any(|s| *s > 90.0))
        };
        for (late, want) in [
            (0.0, Err("RiskGrep: scan exceeded time budget".into())),
            (95.0, Ok(95.0)),
        ] {
            let (tx, rx) = mpsc::channel();
            let begun = vec![target("a", false, 0.0), target("b", true, 0.0)];
            tx.send(Sent::Begun(Report::from_targets("0", "b", begun)))
                .unwrap();
            tx.send(Sent::Viewed(1, Box::new(target("b", false, late))))
                .unwrap();
            let got = receive(&rx, Instant::now() + Duration::from_millis(50), &found);
            let score = |r: Report| *r.targets[1].scores.values().next().unwrap();
            assert_eq!(got.map(score), want);
        }
    }

    #[test]
    fn nothing_sent_in_time_is_an_error() {
        let (_tx, rx) = mpsc::channel();
        assert_eq!(
            receive(&rx, Instant::now(), &|_| false),
            Err("RiskGrep: scan exceeded time budget".into())
        );
    }

    #[test]
    fn views_leave_time_for_a_decision_already_made() {
        let now = Instant::now();
        let secs = |n| now + Duration::from_secs(n);
        assert_eq!(views_end(true, now, secs(10)), secs(5));
        assert_eq!(views_end(false, now, secs(10)), secs(10));
        assert_eq!(views_end(true, secs(3), secs(2)), secs(3));
    }

    /// What the last checks found is still reported before the wait ends.
    #[test]
    fn checks_end_before_the_wait_for_them_does() {
        let now = Instant::now();
        let secs = |n| now + Duration::from_secs(n);
        assert_eq!(checks_end(now, secs(20)), secs(19));
        assert_eq!(checks_end(secs(3), secs(2)), secs(2));
    }
}
