//! Scanning what a tool call reads, within the hook's deadline.

use crate::agent::decide::{error_decision, Decision};
use crate::agent::resolve;
use crate::agent::WORKER_STACK;
use crate::clock;
use crate::config::{Action, Config};
use crate::mcp::McpPlan;
use crate::scanner::{Call, Progress};
use crate::{Report, RiskGrep, TargetReport, TargetStatus};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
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

/// What the scanning thread sends.
enum Sent {
    /// [`Progress::Stored`], and when the rest must end. Sent together, so
    /// that the shorter wait never starts without the report.
    Stored(Report, Instant),
    /// [`Progress::Viewed`].
    Viewed(usize, Box<TargetReport>),
    Done(Result<Report, String>),
}

/// [`scan`] on a thread of its own, waited for until `deadline`. The error
/// is the reason to give with the integration's `on_error` action.
///
/// Every file is scanned as stored before the normalized view of any text
/// is, and before any archive behind other data is read, so neither costs a
/// finding: when they do not end in time, the report has what was found until
/// then, with the files that miss one `partial`, or `unscanned` when nothing
/// of them was scanned. `decides` says whether the findings of a report already give a
/// decision to explain (see [`views_end`]).
pub fn scan_within(
    cfg: Config,
    root: Option<PathBuf>,
    cwd: &Path,
    job: Job,
    deadline: Instant,
    decides: impl Fn(&Report) -> bool + Send + 'static,
) -> Result<Report, String> {
    let (tx, rx) = mpsc::channel();
    let spawned = {
        let cwd = cwd.to_path_buf();
        std::thread::Builder::new()
            .name("riskgrep-scan".into())
            .stack_size(WORKER_STACK)
            .spawn(move || {
                let mut until = deadline;
                let mut tell = |p| {
                    let _ = tx.send(match p {
                        Progress::Stored(report) => {
                            let now = clock::now();
                            let end = views_end(decides(&report), now, deadline);
                            until = checks_end(now, end);
                            Sent::Stored(report, end)
                        }
                        Progress::Viewed(at, target) => Sent::Viewed(at, target),
                    });
                    until
                };
                let call = Call {
                    until: checks_end(clock::now(), deadline),
                    tell: &mut tell,
                };
                let done = scan_telling(cfg, root.as_deref(), &cwd, job, call);
                let _ = tx.send(Sent::Done(done));
            })
    };
    if spawned.is_err() {
        return Err("RiskGrep: could not start scan".to_string());
    }
    receive(&rx, deadline)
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

/// The report of the scanning thread, or the best it sent in time.
fn receive(rx: &Receiver<Sent>, deadline: Instant) -> Result<Report, String> {
    let mut until = deadline;
    let mut best: Option<Report> = None;
    let failed = loop {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Sent::Stored(report, end)) => {
                best = Some(report);
                until = end.min(deadline);
            }
            Ok(Sent::Viewed(at, t)) => {
                if let Some(target) = best.as_mut().and_then(|r| r.targets.get_mut(at)) {
                    *target = *t;
                }
            }
            Ok(Sent::Done(Ok(report))) => return Ok(report),
            Ok(Sent::Done(Err(reason))) => return Err(format!("RiskGrep: {reason}")),
            Err(RecvTimeoutError::Timeout) => break "RiskGrep: scan exceeded time budget",
            Err(RecvTimeoutError::Disconnected) => break "RiskGrep: scan failed unexpectedly",
        }
    };
    match best {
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
) -> Result<Report, String> {
    if names.is_empty() {
        return Ok(Report::from_targets("", "", Vec::new()));
    }
    let cfg = Config {
        no_cache: true,
        ..cfg
    };
    let mut rg =
        RiskGrep::new(cfg, root).map_err(|e| format!("could not start scanner ({})", e.0))?;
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
    std::mem::forget(rg);
    Ok(report)
}

/// Scans what `job` reads. A walk that reaches `limits.walk_files` adds an
/// `unscanned` target (`walk limit`) for the root it stopped in.
pub fn scan(cfg: Config, root: Option<&Path>, cwd: &Path, job: Job) -> Result<Report, String> {
    let far = clock::now() + Duration::from_secs(24 * 60 * 60);
    let call = Call {
        until: far,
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
            return scan_names(cfg, root, cwd, &w.entries);
        }
    };
    if files.is_empty() {
        return Ok(with_limit(
            Report::from_targets("", "", Vec::new()),
            limit_hit,
        ));
    }
    let mut rg =
        RiskGrep::new(cfg, root).map_err(|e| format!("could not start scanner ({})", e.0))?;
    let mut tell = |p| {
        (call.tell)(match p {
            Progress::Stored(r) => Progress::Stored(with_limit(r, limit_hit.clone())),
            viewed => viewed,
        })
    };
    let call = Call {
        until: call.until,
        tell: &mut tell,
    };
    let report = rg.scan_call(&files, call);
    // Close the evidence cache normally (the SQLite close checkpoints
    // the WAL), then skip the rules and scanner destructors: the process
    // exits right after the decision and the OS reclaims their memory.
    rg.close_cache();
    std::mem::forget(rg);
    Ok(with_limit(report, limit_hit))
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
        tx.send(Sent::Stored(stored(), now)).unwrap();
        tx.send(Sent::Viewed(0, Box::new(target("a", false, 80.0))))
            .unwrap();
        let r = receive(&rx, now + Duration::from_secs(60)).unwrap();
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
        tx.send(Sent::Stored(stored(), far)).unwrap();
        drop(tx);
        assert_eq!(receive(&rx, far), Ok(stored()));
        let (tx, rx) = mpsc::channel();
        drop(tx);
        assert_eq!(
            receive(&rx, far),
            Err("RiskGrep: scan failed unexpectedly".into())
        );
    }

    #[test]
    fn nothing_sent_in_time_is_an_error() {
        let (_tx, rx) = mpsc::channel();
        assert_eq!(
            receive(&rx, Instant::now()),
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
