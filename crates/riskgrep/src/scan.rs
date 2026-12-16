//! The `scan` and `baseline` commands.

use crate::cli::{threshold_map, BaselineArgs, Format, OnError, ScanArgs, Switch};
use crate::{sarif, text, CliError};
use riskgrep_core::config::{self, Config, Mode, Overrides};
use riskgrep_core::model::meets_threshold;
use riskgrep_core::scanner::{available_categories, resolve_rulesets};
use riskgrep_core::suppress::{Baseline, IgnoreRules};
use riskgrep_core::{Category, Report, RiskGrep, TargetStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const STDIN_NAME: &str = "<stdin>";
/// Standard input beyond this many bytes is not read.
const STDIN_MAX: u64 = 64 << 20;

pub const EXIT_OK: i32 = 0;
pub const EXIT_THRESHOLD: i32 = 1;
pub const EXIT_UNSCANNED: i32 = 2;

/// `git rev-parse --show-toplevel` in the working directory; `None` when git
/// is missing or the directory is not in a work tree. Used where the exact
/// work tree matters (the pre-commit hook, which runs git anyway).
pub fn repo_root_git() -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim_end_matches('\n');
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// The repository root of the working directory, found without spawning git
/// (a spawn costs about 7 ms, a third of a small scan); see
/// [`riskgrep_core::repo`] for the rules. With `GIT_DIR` or `GIT_WORK_TREE`
/// set the layout is not discoverable by walking up, so git is asked.
pub fn repo_root() -> Option<PathBuf> {
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return repo_root_git();
    }
    riskgrep_core::repo::repo_root_from_env(&std::env::current_dir().ok()?)
}

/// Load the layered configuration for the CLI.
pub fn load_config(overrides: Overrides) -> Result<(Config, Option<PathBuf>), CliError> {
    let root = repo_root();
    let cfg = config::load(Mode::Cli, root.as_deref(), overrides)?;
    Ok((cfg, root))
}

/// Category names scored by the rulesets this configuration can enable,
/// ignoring any category filter: the rulesets `rulesets` names, or when it
/// names none every available ruleset, whether or not it is on by default,
/// so `--category` can name a category that is off by default.
fn known_categories(cfg: &Config, root: Option<&Path>) -> Result<BTreeSet<String>, CliError> {
    let cwd = std::env::current_dir().ok();
    let base = root.map(Path::to_path_buf).or(cwd);
    if cfg.rulesets.is_empty() {
        return Ok(available_categories(cfg, base.as_deref())?
            .into_iter()
            .map(|c| c.0)
            .collect());
    }
    let mut named = cfg.clone();
    named.categories = None;
    Ok(resolve_rulesets(&named, base.as_deref())?
        .iter()
        .flat_map(|r| r.categories.iter().map(|c| c.0.clone()))
        .collect())
}

fn check_known<'a>(
    known: &BTreeSet<String>,
    names: impl Iterator<Item = &'a String>,
) -> Result<(), CliError> {
    for n in names {
        if !known.contains(n) {
            let list: Vec<&str> = known.iter().map(String::as_str).collect();
            return Err(CliError(format!(
                "unknown category `{n}` (known: {})",
                list.join(", ")
            )));
        }
    }
    Ok(())
}

fn read_stdin() -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    io::stdin()
        .lock()
        .take(STDIN_MAX + 1)
        .read_to_end(&mut buf)?;
    let truncated = buf.len() as u64 > STDIN_MAX;
    buf.truncate(STDIN_MAX as usize);
    Ok((buf, truncated))
}

/// Say that standard input went on past [`STDIN_MAX`]: the limit cuts the
/// input before the text limits sample it, so a sampled target's note covers
/// only the bytes that reached the scan.
fn note_stdin_cut(r: &mut Report) {
    let beyond = format!("standard input beyond {STDIN_MAX} bytes not read");
    let Some(t) = r.targets.first_mut() else {
        return;
    };
    match &mut t.status {
        TargetStatus::Scanned => {
            t.status = TargetStatus::Partial { not_read: beyond };
            r.summary.scanned -= 1;
            r.summary.partial += 1;
        }
        TargetStatus::Partial { not_read } => *not_read = format!("{not_read}, {beyond}"),
        // `skipped` and `unscanned` already say the content was not read.
        _ => {}
    }
}

pub fn scan(a: ScanArgs) -> Result<i32, CliError> {
    let thresholds = threshold_map(&a.fail_at);
    let on_error = a.on_error.unwrap_or(if thresholds.is_empty() {
        OnError::Allow
    } else {
        OnError::Block
    });
    let overrides = Overrides {
        categories: (!a.category.is_empty())
            .then(|| a.category.iter().cloned().map(Category).collect()),
        rulesets: (!a.ruleset.is_empty()).then(|| a.ruleset.clone()),
        no_cache: a.no_cache,
        path_allowlist: a.path_allowlist.map(|s| s == Switch::On),
    };
    let (cfg, root) = load_config(overrides)?;
    let known = known_categories(&cfg, root.as_deref())?;
    check_known(&known, a.category.iter().chain(thresholds.keys()))?;

    let stdin = a.paths.iter().any(|p| p == "-");
    let mut paths: Vec<PathBuf> = a
        .paths
        .iter()
        .filter(|p| *p != "-")
        .map(PathBuf::from)
        .collect();
    if paths.is_empty() && !stdin {
        paths.push(PathBuf::from("."));
    }

    let mut rg = RiskGrep::new(cfg, root.as_deref())?;
    let mut parts: Vec<Report> = Vec::new();
    if stdin {
        let (bytes, truncated) = read_stdin()?;
        let mut r = rg.scan_bytes(STDIN_NAME, &bytes);
        if truncated {
            note_stdin_cut(&mut r);
        }
        parts.push(r);
    }
    if !paths.is_empty() {
        parts.push(rg.scan_paths(&paths));
    }
    let report = merge(parts);

    let on_partial = a.on_partial.action(on_error);
    let actions = Actions {
        on_error,
        on_partial,
        on_skipped: a.on_skipped,
    };
    let code = exit_code(&report, &thresholds, actions);
    let mut stdout = io::stdout().lock();
    let written = match a.format {
        Format::Json => write_json(&mut stdout, &report),
        Format::Text => stdout.write_all(text::render(&report).as_bytes()),
        Format::Sarif => {
            let cx = sarif::Context {
                base: base_dir(root.as_deref()),
                rules: rg.scoring_rules(),
                thresholds: &thresholds,
                actions,
                exit_code: code,
                stdin,
            };
            write_json(&mut stdout, &sarif::log(&report, &cx))
        }
    };
    match written.and_then(|()| stdout.flush()) {
        // The reader closed the pipe on purpose: no message, and the exit
        // code the scan computed still applies (a gate must not pass).
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => std::process::exit(code),
        r => r?,
    }
    Ok(code)
}

fn write_json(out: &mut impl Write, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)
}

/// The canonical repository root, else the canonical working directory: what
/// baselines and SARIF paths are relative to.
fn base_dir(root: Option<&Path>) -> Option<PathBuf> {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    root.map(canon)
        .or_else(|| std::env::current_dir().ok().map(|d| canon(&d)))
}

fn merge(mut parts: Vec<Report>) -> Report {
    if parts.len() == 1 {
        return parts.remove(0);
    }
    let (version, bundle) = (
        parts[0].riskgrep_version.clone(),
        parts[0].rules_bundle.clone(),
    );
    let targets = parts.into_iter().flat_map(|r| r.targets).collect();
    Report::from_targets(&version, &bundle, targets)
}

/// What each status of a target that was not read whole does to the exit
/// status, unless a score already met its threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Actions {
    /// A target that could not be scanned (status unscanned).
    pub on_error: OnError,
    /// A target with content that was not read (status partial).
    pub on_partial: OnError,
    /// A target that was not read (status skipped).
    pub on_skipped: OnError,
}

/// 1 when a score meets its threshold (`meets_threshold`), else 2 when a target is
/// unscanned and `on_error` blocks, part of a target's content was not read
/// ([`riskgrep_core::TargetReport::unseen_part`]) and `on_partial` blocks, or a
/// target was skipped and `on_skipped` blocks, else 0.
pub fn exit_code(report: &Report, thresholds: &BTreeMap<String, f64>, actions: Actions) -> i32 {
    let exceeded = report.targets.iter().any(|t| {
        thresholds.iter().any(|(cat, n)| {
            t.scores
                .get(&Category(cat.clone()))
                .is_some_and(|&s| meets_threshold(s, *n))
        })
    });
    if exceeded {
        return EXIT_THRESHOLD;
    }
    if actions.on_error == OnError::Block && report.summary.unscanned > 0 {
        return EXIT_UNSCANNED;
    }
    if actions.on_partial == OnError::Block && report.summary.partial > 0 {
        return EXIT_UNSCANNED;
    }
    if actions.on_skipped == OnError::Block && report.summary.skipped > 0 {
        return EXIT_UNSCANNED;
    }
    EXIT_OK
}

/// The path suppression and baselines use for a target: its canonical path
/// relative to the repository root (else the working directory).
fn relative_to(base: Option<&Path>, target: &str) -> String {
    let real = std::fs::canonicalize(target).unwrap_or_else(|_| PathBuf::from(target));
    base.and_then(|b| real.strip_prefix(b).ok())
        .filter(|r| !r.as_os_str().is_empty())
        .unwrap_or(&real)
        .display()
        .to_string()
}

pub fn baseline(a: BaselineArgs) -> Result<i32, CliError> {
    let (mut cfg, root) = load_config(Overrides::default())?;
    // Existing ignores and baselines must not hide findings from the new one.
    // `Mode::ClaudeCode` with no trusted repositories loads no baseline.
    cfg.ignore = IgnoreRules::default();
    cfg.mode = Mode::ClaudeCode;
    cfg.trusted_repos.clear();

    let paths: Vec<PathBuf> = if a.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        a.paths.iter().map(PathBuf::from).collect()
    };
    let base = base_dir(root.as_deref());
    let out = match &a.out {
        Some(p) => p.clone(),
        None => root
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(config::BASELINE_FILE),
    };

    let mut rg = RiskGrep::new(cfg, root.as_deref())?;
    let report = rg.scan_paths(&paths);
    let b = Baseline::create(&report.targets, |t| relative_to(base.as_deref(), t))?;
    b.save(&out)?;
    let left_out: usize = report
        .targets
        .iter()
        .flat_map(|t| &t.evidence)
        .filter(|e| e.low_entropy)
        .map(|e| e.locations.len().max(1))
        .sum();
    if left_out > 0 {
        eprintln!(
            "riskgrep: {left_out} finding(s) of rules marked low_entropy (such as card, IBAN, routing, and account numbers) are not in the baseline: their values have few possible forms, so a fingerprint could reveal them; they are reported on every scan"
        );
    }
    if report.summary.unscanned > 0 {
        eprintln!(
            "riskgrep: {} target(s) could not be scanned and are not in the baseline",
            report.summary.unscanned
        );
    }
    if report.summary.partial > 0 {
        eprintln!(
            "riskgrep: {} target(s) were not read or checked whole: findings in the rest of them are not in the baseline",
            report.summary.partial
        );
    }
    if root.is_none() {
        eprintln!("riskgrep: not in a git repository: scans apply a baseline only inside one");
    }
    outln!(
        "wrote {} fingerprint{} to {}",
        b.fingerprints.len(),
        if b.fingerprints.len() == 1 { "" } else { "s" },
        out.display()
    )?;
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::OnError::{Allow, Block};
    use riskgrep_core::TargetReport;

    fn t(status: TargetStatus, secret: f64) -> TargetReport {
        TargetReport {
            target: "x".into(),
            status,
            scores: BTreeMap::from([(Category("secret".into()), secret)]),
            evidence: vec![],
            suppressed: 0,
            text: true,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    /// Every action `allow`; a test names the ones it sets to `block`.
    const ALLOW: Actions = Actions {
        on_error: Allow,
        on_partial: Allow,
        on_skipped: Allow,
    };
    const BLOCK_ERROR: Actions = Actions {
        on_error: Block,
        ..ALLOW
    };
    const BLOCK_PARTIAL: Actions = Actions {
        on_partial: Block,
        ..ALLOW
    };
    const BLOCK_SKIPPED: Actions = Actions {
        on_skipped: Block,
        ..ALLOW
    };
    const BLOCK_ERROR_PARTIAL: Actions = Actions {
        on_error: Block,
        on_partial: Block,
        ..ALLOW
    };

    fn th(n: f64) -> BTreeMap<String, f64> {
        BTreeMap::from([("secret".to_string(), n)])
    }

    #[test]
    fn exit_codes() {
        let un = TargetStatus::Unscanned { reason: "r".into() };
        let r = Report::from_targets("0", "b", vec![t(TargetStatus::Scanned, 80.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 1);
        assert_eq!(exit_code(&r, &th(80.1), BLOCK_ERROR), 0);
        assert_eq!(exit_code(&r, &BTreeMap::new(), BLOCK_ERROR), 0);
        let r = Report::from_targets("0", "b", vec![t(un.clone(), 0.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 2);
        assert_eq!(exit_code(&r, &th(80.0), ALLOW), 0);
        let r = Report::from_targets("0", "b", vec![t(un, 0.0), t(TargetStatus::Scanned, 90.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 1);
    }

    #[test]
    fn partial_targets_follow_on_partial() {
        let p = TargetStatus::Partial {
            not_read: "member 2 encrypted".into(),
        };
        let mut c = t(p.clone(), 0.0);
        c.container = Some(riskgrep_core::model::ContainerReport {
            format: "zip".into(),
            members: 2,
            scanned: 1,
            read_in_part: 0,
            skipped: 0,
            not_read: 1,
            opened: 0,
            path_allowlisted: 0,
            skipped_kinds: BTreeMap::new(),
            opened_formats: BTreeMap::new(),
            listed: vec![],
            text_lines_known: false,
        });
        let r = Report::from_targets("0", "b", vec![c]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_PARTIAL), 2);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 0);
        // So is a file with content that could not be read, such as an `.npz`.
        let mut gap = t(p.clone(), 0.0);
        gap.read_failed = true;
        let r = Report::from_targets("0", "b", vec![gap]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_PARTIAL), 2);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 0);
        // So is a file read in part, such as sampled text.
        let r = Report::from_targets("0", "b", vec![t(p.clone(), 0.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_PARTIAL), 2);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 0);
        // A score at its threshold keeps its status either way.
        let r = Report::from_targets("0", "b", vec![t(p, 90.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR_PARTIAL), 1);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 1);
    }

    #[test]
    fn skipped_targets_follow_on_skipped() {
        let s = TargetStatus::Skipped {
            reason: "png image not scanned in v1".into(),
        };
        let r = Report::from_targets("0", "b", vec![t(s.clone(), 0.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_SKIPPED), 2);
        assert_eq!(exit_code(&r, &BTreeMap::new(), BLOCK_SKIPPED), 2);
        // on_error and on_partial do not reach a skipped target.
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR_PARTIAL), 0);
        // A score at its threshold keeps its status.
        let r = Report::from_targets("0", "b", vec![t(s, 0.0), t(TargetStatus::Scanned, 90.0)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_SKIPPED), 1);
    }

    #[test]
    fn a_cut_in_standard_input_is_noted_on_any_target_it_reached() {
        let beyond = "standard input beyond 67108864 bytes not read";
        let cut = |status| {
            let mut r = Report::from_targets("0", "b", vec![t(status, 0.0)]);
            note_stdin_cut(&mut r);
            r
        };
        // Limits raised past the cut: the input was otherwise read whole.
        let r = cut(TargetStatus::Scanned);
        let want = TargetStatus::Partial {
            not_read: beyond.into(),
        };
        assert_eq!(r.targets[0].status, want);
        assert_eq!((r.summary.scanned, r.summary.partial), (0, 1));
        // Default limits: the input was already sampled.
        let r = cut(TargetStatus::Partial {
            not_read: "bytes 1..2 not read".into(),
        });
        let want = format!("bytes 1..2 not read, {beyond}");
        assert_eq!(r.targets[0].unseen_part(), Some(want.as_str()));
        assert_eq!((r.summary.scanned, r.summary.partial), (0, 1));
        // A target that was not scanned keeps its own reason.
        let un = TargetStatus::Unscanned { reason: "r".into() };
        let r = cut(un.clone());
        assert_eq!(r.targets[0].status, un);
        assert_eq!(r.summary.unscanned, 1);
    }

    #[test]
    fn exit_code_uses_the_rounded_score() {
        let r = Report::from_targets("0", "b", vec![t(TargetStatus::Scanned, 79.96)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 1);
        assert_eq!(exit_code(&r, &th(80.1), BLOCK_ERROR), 0);
        let r = Report::from_targets("0", "b", vec![t(TargetStatus::Scanned, 79.94)]);
        assert_eq!(exit_code(&r, &th(80.0), BLOCK_ERROR), 0);
    }

    #[test]
    fn relative_paths() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let inside = base.join("riskgrep-no-such-file");
        assert_eq!(
            relative_to(Some(&base), inside.to_str().unwrap()),
            "riskgrep-no-such-file"
        );
        assert_eq!(relative_to(None, "/x/y"), "/x/y");
    }
}
