//! Drives `bash_targets` through every case in `fixtures/bash_cases.json`.
//!
//! Each case names the files to create in a fresh temporary directory, the
//! command to analyse with that directory as the working directory, and the
//! files (relative to it) the command is expected to read.

#![cfg(feature = "agent")]

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use riskgrep_core::agent::bash::{bash_targets, bash_targets_within, BashTargets};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    name: String,
    command: String,
    cwd_files: Vec<String>,
    expect_files: Vec<String>,
    expect_unresolved: bool,
}

fn load_cases() -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bash_cases.json");
    let text = std::fs::read_to_string(&path).expect("read bash_cases.json");
    serde_json::from_str(&text).expect("parse bash_cases.json")
}

fn populate(dir: &Path, files: &[String]) {
    for rel in files {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture directory");
        }
        std::fs::write(&path, b"").expect("create fixture file");
    }
}

/// The returned files as strings relative to the canonical `root`; anything
/// outside it is kept absolute so a failure message shows where it pointed.
fn relative_set(targets: &BashTargets, root: &Path) -> BTreeSet<String> {
    targets
        .files
        .iter()
        .map(|p| {
            let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            match canon.strip_prefix(root) {
                Ok(rel) => rel.to_string_lossy().into_owned(),
                Err(_) => canon.to_string_lossy().into_owned(),
            }
        })
        .collect()
}

fn run_case(case: &Case) -> Result<(), String> {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &case.cwd_files);
    let root = std::fs::canonicalize(tmp.path()).expect("canonical tempdir");
    let got = bash_targets(&case.command, tmp.path());
    let got_files = relative_set(&got, &root);
    let want_files: BTreeSet<String> = case.expect_files.iter().cloned().collect();
    if got_files == want_files && got.unresolved == case.expect_unresolved {
        Ok(())
    } else {
        Err(format!(
            "{}\n    command: {:?}\n    files: got {:?}, want {:?}\n    unresolved: got {}, want {}",
            case.name, case.command, got_files, want_files, got.unresolved, case.expect_unresolved
        ))
    }
}

#[test]
fn fixture_cases() {
    let cases = load_cases();
    assert!(cases.len() >= 100, "fixture set shrank to {}", cases.len());
    let failures: Vec<String> = cases.iter().filter_map(|c| run_case(c).err()).collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases failed:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn returned_paths_are_absolute() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["a.txt".to_string()]);
    let got = bash_targets("cat a.txt", tmp.path());
    assert_eq!(got.files.len(), 1);
    assert!(got.files[0].is_absolute());
}

#[test]
fn absolute_path_is_tested_as_given() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["abs.txt".to_string()]);
    let other = tempfile::tempdir().expect("second tempdir");
    let abs = std::fs::canonicalize(tmp.path().join("abs.txt")).expect("canonical");
    let command = format!("cat '{}'", abs.display());
    let got = bash_targets(&command, other.path());
    assert_eq!(got.files, vec![abs]);
    assert!(!got.unresolved);
}

#[test]
fn home_and_tilde_expand_with_home() {
    // The only test that sets HOME; no fixture case uses `~` or `$HOME`, so
    // nothing else in this binary reads it.
    let home = tempfile::tempdir().expect("home tempdir");
    populate(home.path(), &[".netrc".to_string()]);
    std::env::set_var("HOME", home.path());
    let cwd = tempfile::tempdir().expect("cwd tempdir");
    let want = std::fs::canonicalize(home.path().join(".netrc")).expect("canonical");
    for command in [
        "cat ~/.netrc",
        "cat $HOME/.netrc",
        "cat ${HOME}/.netrc",
        "cat \"$HOME\"/.netrc",
        "cat \"${HOME}/.netrc\"",
        "cd /; cat ~/.netrc",
    ] {
        let got = bash_targets(command, cwd.path());
        assert_eq!(got.files, vec![want.clone()], "{command}");
        assert_eq!(got.unresolved, command.starts_with("cd"), "{command}");
    }
    for command in [
        "HOME=/x cat $HOME/.netrc",
        "HOME=/x; cat ~/.netrc",
        "export HOME=/x; cat ~/.netrc",
        "unset HOME; cat \"$HOME/.netrc\"",
        "read -r HOME < f; cat $HOME/.netrc",
        "for HOME in /x; do cat ~/.netrc; done",
        "cat ~/.netrc; declare HOME=/x",
        "source env.sh; cat ~/.netrc",
        "env -i sh -c 'cat $HOME/.netrc'",
        "su bob -c 'cat ~/.netrc'",
        "cat ~bob/.netrc",
        "cat ${HOME%/}/.netrc",
    ] {
        let got = bash_targets(command, cwd.path());
        assert!(got.files.is_empty(), "{command}: {:?}", got.files);
        assert!(got.unresolved, "{command}");
    }
    // HOME changes do not affect $PWD, and cd does not affect $HOME.
    populate(cwd.path(), &["a.txt".to_string()]);
    let got = bash_targets("export HOME=/x; cat \"$PWD/a.txt\"", cwd.path());
    assert_eq!(got.files.len(), 1);
    assert!(!got.unresolved);
}

#[test]
fn unquoted_pwd_with_a_space_is_not_split() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path().join("my dir");
    populate(&cwd, &["a.txt".to_string()]);
    let got = bash_targets("cat $PWD/a.txt", &cwd);
    assert!(got.files.is_empty());
    assert!(got.unresolved);
    let got = bash_targets("cat \"$PWD/a.txt\"", &cwd);
    assert_eq!(got.files.len(), 1);
    assert!(!got.unresolved);
}

#[test]
fn unbounded_budget_does_not_panic() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["a.txt".to_string()]);
    let got = bash_targets_within("cat a.txt", tmp.path(), Duration::MAX);
    assert_eq!(got.files.len(), 1);
    assert!(!got.unresolved);
}

#[test]
fn glob_walk_limit_stops_and_marks_unresolved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for i in 0..10_001 {
        std::fs::write(tmp.path().join(format!("f{i:05}.log")), b"").expect("create file");
    }
    let got = bash_targets("cat *.log", tmp.path());
    assert!(got.unresolved);
    assert!(
        got.files.len() <= 10_000,
        "returned {} files",
        got.files.len()
    );
}

#[test]
fn deep_nesting_does_not_overflow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut command = "cat x".to_string();
    for _ in 0..200 {
        command = format!("echo $({command})");
    }
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
}

#[test]
fn nesting_at_the_parse_limit_still_parses() {
    // 64 levels is the deepest nesting `bash_targets` hands to the parser;
    // this runs on a test thread's default stack.
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["x".to_string()]);
    let mixed = format!("{}cat x{}", "( { ".repeat(32), " ; } )".repeat(32));
    let got = bash_targets(&mixed, tmp.path());
    assert!(!got.unresolved, "64 nested subshells and groups fell back");
    assert_eq!(got.files.len(), 1);
    let groups = format!("{}cat x;{}", "{ ".repeat(64), " }".repeat(64));
    let got = bash_targets(&groups, tmp.path());
    assert!(!got.unresolved, "64 nested groups fell back");
    assert_eq!(got.files.len(), 1);
}

// The two keyword-nesting tests run on the default test thread: the
// dedicated analysis thread lives inside `bash_targets`.
#[test]
fn if_nesting_5000_returns_unresolved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let command = format!(
        "{}cat x{}",
        "if true; then ".repeat(5_000),
        "; fi".repeat(5_000)
    );
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
}

#[test]
fn while_nesting_5000_returns_unresolved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let command = format!(
        "{}cat x{}",
        "while true; do ".repeat(5_000),
        "; done".repeat(5_000)
    );
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
}

/// Nesting shapes the estimate does not see (`(]` closes nothing in the
/// estimate; `#)` is a comment to bash) reach the parser; at these debug
/// sizes they must return rather than abort. Release-size runs are
/// `stress::worst_case_nesting_at_twice_the_cap` in `src/agent/bash.rs`.
#[test]
fn unestimated_nesting_returns() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let n = 3_000;
    let shapes = [
        format!("{}cat x{}", "(];".repeat(n), ")".repeat(n)),
        format!("{}cat x{}", "(#)\n".repeat(n), ")".repeat(n)),
        format!("(({}1))", "!".repeat(20_000)),
        format!("{}cat x{}", "echo $(".repeat(n), ")".repeat(n)),
    ];
    for command in &shapes {
        let _ = bash_targets(command, tmp.path());
    }
}

#[test]
fn nesting_estimate_is_linear() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let command = format!("{}{}", "{".repeat(32_000), ")".repeat(32_000));
    let start = Instant::now();
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn glob_walk_counts_entries_visited_not_matches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for i in 0..10_001 {
        std::fs::write(tmp.path().join(format!("f{i:05}.log")), b"").expect("create file");
    }
    let got = bash_targets("cat *.zzz", tmp.path());
    assert!(
        got.unresolved,
        "a walk over 10,001 entries with no match must stop"
    );
    assert!(got.files.is_empty());
}

#[test]
fn oversized_command_scans_its_head_and_is_unresolved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["a.txt".to_string(), "tail.txt".to_string()]);
    let mut command = "cat a.txt; ".repeat(10_000); // 110,000 bytes
    command.push_str("cat tail.txt");
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
    let names: Vec<String> = got
        .files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        vec!["a.txt".to_string()],
        "only the first 64 KiB is scanned"
    );
}

#[test]
fn spent_budget_returns_unresolved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["a.txt".to_string()]);
    let got = bash_targets_within("cat a.txt", tmp.path(), Duration::ZERO);
    assert!(got.unresolved);
}

/// The wall-clock bound holds even while the worker is inside one parse:
/// 63,000 bytes take longer to parse than the 20 ms budget.
#[test]
fn hard_time_bound_during_a_parse() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Analysed without a deadline this command resolves (about 37 ms on an
    // M4 Max). With a 5 ms budget the deadline fires first, so `unresolved`
    // proves the bound cut it short; the wall-clock check is only a hang
    // guard, with slack for a busy CI runner.
    let command = "cat x; ".repeat(9_000);
    let budget = Duration::from_millis(5);
    let start = Instant::now();
    let got = bash_targets_within(&command, tmp.path(), budget);
    let elapsed = start.elapsed();
    assert!(
        got.unresolved,
        "the deadline did not cut the analysis short"
    );
    assert!(
        elapsed <= budget + Duration::from_secs(1),
        "took {elapsed:?}"
    );
}

/// `cat <<E` + `$(`×k + `E` + `cat id_rsa`: brush-parser's here-doc word
/// parser is exponential in k, so here-doc bodies are scanned linearly.
fn unclosed_heredoc_substitutions(k: usize) -> String {
    format!("cat <<E\n{}\nE\ncat id_rsa", "$(".repeat(k))
}

fn assert_heredoc_within_budget(k: usize) {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate(tmp.path(), &["id_rsa".to_string()]);
    let budget = Duration::from_millis(500);
    let start = Instant::now();
    let got = bash_targets_within(&unclosed_heredoc_substitutions(k), tmp.path(), budget);
    let elapsed = start.elapsed();
    // An exponential parse takes seconds; the slack only absorbs CI thread
    // scheduling.
    assert!(
        elapsed <= budget + Duration::from_secs(1),
        "took {elapsed:?}"
    );
    assert!(got.unresolved);
}

#[test]
fn unclosed_heredoc_substitutions_stay_within_budget() {
    assert_heredoc_within_budget(12);
}

/// The 55-byte input from review (k = 17), in release:
/// `cargo test --release -p riskgrep-core --features agent --test agent_bash -- --ignored`.
#[test]
#[ignore]
fn unclosed_heredoc_substitutions_55_bytes_release() {
    assert_eq!(unclosed_heredoc_substitutions(17).len(), 55);
    assert_heredoc_within_budget(17);
}

#[test]
fn brace_words_are_capped_across_a_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Each word is within the per-word cap; together they exceed the total.
    let command = format!("cat{}", " {1..999}".repeat(20));
    let start = Instant::now();
    let got = bash_targets(&command, tmp.path());
    assert!(got.unresolved);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn garbage_input_never_panics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for command in [
        "",
        "(((",
        "$(",
        "<<",
        "'",
        "\"",
        "`",
        "a | | b",
        "if then fi",
        "\0\u{1}",
        "{a,",
        "$'\\x",
        "cat <(",
        "case",
    ] {
        let _ = bash_targets(command, tmp.path());
    }
}

/// Median wall time of `bash_targets` over the fixture set (files created
/// beforehand, so the figure includes the filesystem checks but not setup).
/// Run with `cargo test --release -p riskgrep-core --features agent --test agent_bash -- --ignored --nocapture`.
#[test]
#[ignore]
fn timing_median_over_cases() {
    let cases = load_cases();
    let mut samples: Vec<Duration> = Vec::new();
    for case in &cases {
        let tmp = tempfile::tempdir().expect("tempdir");
        populate(tmp.path(), &case.cwd_files);
        let mut best = Duration::MAX;
        for _ in 0..20 {
            let start = Instant::now();
            let _ = bash_targets(&case.command, tmp.path());
            best = best.min(start.elapsed());
        }
        samples.push(best);
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    println!(
        "cases: {}, median per command: {:?}, max: {:?}",
        samples.len(),
        median,
        samples[samples.len() - 1]
    );
}
