//! `riskgrep-claude`: a Claude Code `PreToolUse` hook.
//!
//! Reads the hook input on stdin, finds the files the tool call would read,
//! scans them, and prints an `ask` or `deny` decision when a category crosses
//! its threshold. Prints nothing otherwise and never emits `allow`. The exit
//! status is always 0: Claude Code documents an exit other than 0 or 2
//! without a JSON decision as a non-blocking error that lets the call
//! proceed (fail-open), though the handling depends on its version. Failures
//! here must ask, which only a JSON decision does reliably.

use riskgrep_claude::bash::bash_targets_within;
use riskgrep_claude::decide::{
    decide, decide_names, decide_offering, error_decision, findings_decide, Decision,
};
use riskgrep_claude::input::{self, HookInput};
use riskgrep_claude::mcp;
use riskgrep_claude::resolve;
use riskgrep_claude::show::{masked_view, trusted_riskgrep};
use riskgrep_core::agent::scan::{plan_job, scan_within, Job};
use riskgrep_core::agent::view::{masked_view_decision, masked_view_for};
use riskgrep_core::config::{self, Action, Config, Mode, Overrides};
use riskgrep_core::Report;
use serde_json::json;
use std::cell::OnceCell;
use std::io::{Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Standard input beyond this many bytes is not read.
const STDIN_MAX: u64 = 16 << 20;
/// Longest total time budget honoured; keeps deadline arithmetic far from
/// overflow.
const MAX_BUDGET: Duration = Duration::from_secs(3600);
/// Bash analysis gets this share of the budget, but never less than
/// [`MIN_BASH_BUDGET`].
const BASH_SHARE: u32 = 4;
const MIN_BASH_BUDGET: Duration = Duration::from_millis(50);
/// This build's version, which the `riskgrep` a reason offers must report.
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The `print-config` matcher. A matcher with characters other than
/// letters, digits, `_`, `-`, spaces, `,`, and `|` is an unanchored
/// regular expression in Claude Code, so it is anchored here.
const MATCHER: &str = "^(Read|NotebookRead|Grep|Glob|Bash|mcp__.*)$";

fn main() {
    let start = Instant::now();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "print-config") {
        let block = match &args[1..] {
            [] => true,
            [a] if a == "--no-block-on-failure" => false,
            _ => {
                eprintln!("usage: riskgrep-claude print-config [--no-block-on-failure]");
                std::process::exit(3);
            }
        };
        print_config(block);
        return;
    }
    // A panic must not print the default message or end in a non-zero exit,
    // which Claude Code treats as a non-blocking error (fail-open).
    panic::set_hook(Box::new(|_| {}));
    let decision = panic::catch_unwind(|| run(start)).unwrap_or_else(|_| {
        error_decision(
            Config::default().claude_code.on_error,
            "RiskGrep: internal error",
        )
    });
    emit(&decision);
}

fn emit(d: &Decision) {
    let (word, reason) = match d {
        Decision::NoOpinion => return,
        Decision::Ask(r) => ("ask", r),
        Decision::Deny(r) => ("deny", r),
    };
    let out = json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": word,
        "permissionDecisionReason": reason,
    }});
    let mut so = std::io::stdout().lock();
    let _ = writeln!(so, "{out}");
    let _ = so.flush();
}

/// The settings block. With `block`, the hook entry sets
/// `"onFailure": "block"` (Claude Code 2.1.295 or later), so a hook that
/// cannot start, crashes, or times out blocks the call instead of letting
/// it through.
fn print_config(block: bool) {
    eprintln!(
        "# Merge this into ~/.claude/settings.json by hand: add the hook entry to \
         hooks.PreToolUse and the deny rules to permissions.deny."
    );
    let mut hook = json!({"type": "command", "command": "riskgrep-claude", "timeout": 5});
    if block {
        hook["onFailure"] = json!("block");
    }
    let cfg = json!({
        "hooks": {"PreToolUse": [{
            "matcher": MATCHER,
            "hooks": [hook],
        }]},
        "permissions": {"deny": [
            "Edit(~/.config/riskgrep/**)",
            "Write(~/.config/riskgrep/**)",
        ]},
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&cfg).expect("static json")
    );
}

fn run(start: Instant) -> Decision {
    let mut buf = Vec::new();
    let read = std::io::stdin()
        .lock()
        .take(STDIN_MAX)
        .read_to_end(&mut buf);
    let parsed = read
        .map_err(|_| ())
        .and_then(|_| input::parse(&buf).map_err(|_| ()));
    let Ok(hook) = parsed else {
        let on_error = config::load(Mode::ClaudeCode, None, Overrides::default())
            .map_or(Action::Ask, |c| c.claude_code.on_error);
        return error_decision(on_error, "RiskGrep: unreadable hook input");
    };
    let gated = matches!(
        hook.tool_name.as_str(),
        "Read" | "NotebookRead" | "Grep" | "Glob" | "Bash"
    ) || hook.tool_name.starts_with(mcp::PREFIX);
    if !gated || hook.event.as_deref().is_some_and(|e| e != "PreToolUse") {
        return Decision::NoOpinion;
    }
    let cwd = hook
        .cwd
        .clone()
        .filter(|c| c.is_dir())
        .or_else(|| std::env::current_dir().ok());
    let Some(cwd) = cwd else {
        return error_decision(
            Config::default().claude_code.on_error,
            "RiskGrep: no working directory",
        );
    };
    // The scanner resolves relative paths against the process directory.
    let _ = std::env::set_current_dir(&cwd);
    let root = riskgrep_core::repo::repo_root_from_env(&cwd);
    let cfg = match config::load(Mode::ClaudeCode, root.as_deref(), Overrides::default()) {
        Ok(c) => c,
        Err(e) => {
            return Decision::Ask(format!(
                "RiskGrep: configuration error ({})",
                config_error_summary(&e.0)
            ));
        }
    };
    let cc = cfg.claude_code.clone();
    let total = Duration::from_millis(cc.time_budget_ms).min(MAX_BUDGET);
    let deadline = start + total;
    match panic::catch_unwind(AssertUnwindSafe(|| {
        work(&hook, cfg, root, &cwd, deadline, total)
    })) {
        Ok(d) => d,
        Err(_) => error_decision(cc.on_error, "RiskGrep: internal error"),
    }
}

/// A configuration error without configuration text: a TOML error becomes
/// `<what> <path> at line L, column C` (its snippet and message, which
/// quote the file, are dropped); any other error keeps its first line.
fn config_error_summary(msg: &str) -> String {
    let first = msg.lines().next().unwrap_or_default();
    match first.split_once(": TOML parse error at ") {
        Some((head, position)) => format!("{head} at {position}"),
        None => first.to_string(),
    }
}

fn work(
    hook: &HookInput,
    cfg: Config,
    root: Option<PathBuf>,
    cwd: &Path,
    deadline: Instant,
    total: Duration,
) -> Decision {
    let cc = cfg.claude_code.clone();
    let mut unresolved = false;
    let job = match hook.tool_name.as_str() {
        "Bash" => {
            let Some(cmd) = hook.str_field("command") else {
                return Decision::NoOpinion;
            };
            // `riskgrep show` prints only a masked view, but values the
            // rules miss are printed with it, so the user decides. The one
            // shape of it that surely runs the trusted binary is not
            // analysed, which would deny the flagged file it names.
            if let Some(view) = masked_view(cmd) {
                if trusted_riskgrep().is_some_and(|t| t == view.binary) {
                    return masked_view_decision(&view, VERSION, root.as_deref(), deadline);
                }
            }
            let budget = (total / BASH_SHARE).max(MIN_BASH_BUDGET);
            let t = bash_targets_within(cmd, cwd, budget);
            unresolved = t.unresolved;
            if t.files.is_empty() {
                return decide(
                    &Report::from_targets("", "", Vec::new()),
                    unresolved,
                    &cc,
                    None,
                );
            }
            Job::Files(t.files)
        }
        "Grep" => Job::Grep {
            path: hook.str_field("path").map(str::to_string),
            glob: hook.str_field("glob").map(str::to_string),
            kind: hook.str_field("type").map(str::to_string),
        },
        "Glob" => {
            let home = std::env::var("HOME").ok();
            let Some((root, pattern)) = resolve::glob_root(hook, cwd, home.as_deref()) else {
                return Decision::NoOpinion;
            };
            Job::Names {
                roots: vec![root],
                glob: Some(pattern),
                max_depth: None,
            }
        }
        name if name.starts_with(mcp::PREFIX) => match mcp_job(hook, &cfg, cwd) {
            Ok(Some(job)) => job,
            Ok(None) => return Decision::NoOpinion,
            Err(d) => return d,
        },
        _ => match resolve::read_target(hook, cwd) {
            Some(p) => Job::Files(vec![p]),
            None => return Decision::NoOpinion,
        },
    };
    let names = job.names();
    let show_root = root.clone();
    let show_bin = OnceCell::new();
    let lines = input::requested_lines(hook);
    let decides = {
        let cc = cc.clone();
        move |r: &Report| findings_decide(r, unresolved, &cc, lines)
    };
    match scan_within(cfg, root, cwd, job, deadline, decides) {
        Ok(report) if names => decide_names(&report, &cc),
        Ok(report) => decide_offering(&report, unresolved, &cc, lines, &|target| {
            masked_view_for(target, VERSION, show_root.as_deref(), deadline, &show_bin)
        }),
        Err(reason) => error_decision(cc.on_error, &reason),
    }
}

/// The job for an MCP call ([`plan_job`]), with its entry found by Claude
/// Code's name for the tool.
fn mcp_job(hook: &HookInput, cfg: &Config, cwd: &Path) -> Result<Option<Job>, Decision> {
    let table = mcp::table(cfg);
    let home = std::env::var("HOME").ok();
    let plan = table.plan_entry(
        mcp::entry(cfg, &table, &hook.tool_name),
        &hook.tool_input,
        cwd,
        home.as_deref(),
    );
    plan_job(plan, &hook.tool_name)
}
