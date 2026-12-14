//! Scanning what a tool call reads, within the hook's deadline.

use crate::agent::decide::{error_decision, Decision};
use crate::agent::resolve;
use crate::agent::WORKER_STACK;
use crate::config::{Action, Config};
use crate::mcp::McpPlan;
use crate::{Report, RiskGrep, TargetReport, TargetStatus};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Instant;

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

/// [`scan`] on a thread of its own, waited for until `deadline`. The error
/// is the reason to give with the integration's `on_error` action.
pub fn scan_within(
    cfg: Config,
    root: Option<PathBuf>,
    cwd: &Path,
    job: Job,
    deadline: Instant,
) -> Result<Report, String> {
    let (tx, rx) = mpsc::channel();
    let spawned = {
        let cwd = cwd.to_path_buf();
        std::thread::Builder::new()
            .name("riskgrep-scan".into())
            .stack_size(WORKER_STACK)
            .spawn(move || {
                let _ = tx.send(scan_until(cfg, root.as_deref(), &cwd, job, Some(deadline)));
            })
    };
    if spawned.is_err() {
        return Err("RiskGrep: could not start scan".to_string());
    }
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(report)) => Ok(report),
        Ok(Err(reason)) => Err(format!("RiskGrep: {reason}")),
        Err(RecvTimeoutError::Timeout) => Err("RiskGrep: scan exceeded time budget".to_string()),
        Err(RecvTimeoutError::Disconnected) => {
            Err("RiskGrep: scan failed unexpectedly".to_string())
        }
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
    scan_until(cfg, root, cwd, job, None)
}

/// [`scan`] for a caller that waits until `until`.
fn scan_until(
    cfg: Config,
    root: Option<&Path>,
    cwd: &Path,
    job: Job,
    until: Option<Instant>,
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
    let mut report = if files.is_empty() {
        Report::from_targets("", "", Vec::new())
    } else {
        let mut rg =
            RiskGrep::new(cfg, root).map_err(|e| format!("could not start scanner ({})", e.0))?;
        if let Some(until) = until {
            rg.stop_reading_at(until);
        }
        let report = rg.scan_paths(&files);
        // Close the evidence cache normally (the SQLite close checkpoints
        // the WAL), then skip the rules and scanner destructors: the process
        // exits right after the decision and the OS reclaims their memory.
        rg.close_cache();
        std::mem::forget(rg);
        report
    };
    if let Some(dir) = limit_hit {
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
        report = Report::from_targets(&report.riskgrep_version, &report.rules_bundle, targets);
    }
    Ok(report)
}
