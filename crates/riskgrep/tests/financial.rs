//! The `financial` category from the command line: off by default, enabled
//! by naming it, and kept out of baselines. Numbers are generated at run time
//! and never printed.

use assert_cmd::Command;
use predicates::prelude::*;
use riskgrep_core::synth;
use std::fs;
use std::path::Path;

fn riskgrep(home: &Path, cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("riskgrep").unwrap();
    c.current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("GIT_CEILING_DIRECTORIES", cwd.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    c
}

fn work() -> (tempfile::TempDir, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("order.txt"),
        synth::financial_file("card_labelled", 21),
    )
    .unwrap();
    (home, dir)
}

#[test]
fn financial_is_scored_only_when_named() {
    let (home, dir) = work();
    // By default the category is not scored, so its threshold never fails.
    riskgrep(home.path(), dir.path())
        .args(["scan", "order.txt", "--fail-at", "financial=60"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("financial").not());
    riskgrep(home.path(), dir.path())
        .args([
            "scan",
            "order.txt",
            "--category",
            "financial",
            "--fail-at",
            "financial=60",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("payment_card_labelled"));
    riskgrep(home.path(), dir.path())
        .args([
            "scan",
            "order.txt",
            "--ruleset",
            "financial_core",
            "--fail-at",
            "financial=60",
        ])
        .assert()
        .code(1);
}

#[test]
fn rules_list_shows_financial_rules_once_enabled() {
    let (home, dir) = work();
    riskgrep(home.path(), dir.path())
        .args(["rules", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("financial_core").not());
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(
        cfg.join("config.toml"),
        "categories = [\"secret\", \"biometric\", \"financial\"]\n",
    )
    .unwrap();
    riskgrep(home.path(), dir.path())
        .args(["rules", "list"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("payment_card_labelled"));
}

#[test]
fn baseline_leaves_out_card_and_account_numbers() {
    let (home, dir) = work();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .status()
        .unwrap();
    fs::write(
        dir.path().join("statement.ofx"),
        synth::financial_file("ofx_sgml", 21),
    )
    .unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "categories = [\"financial\"]\n").unwrap();
    // The OFX statement's finding is baselined; the card number is not.
    riskgrep(home.path(), dir.path())
        .args(["baseline", "order.txt", "statement.ofx"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("wrote 1 fingerprint "))
        .stderr(predicate::str::contains(
            "finding(s) of rules marked low_entropy (such as card, IBAN, routing, and account numbers) are not in the baseline",
        ));
    riskgrep(home.path(), dir.path())
        .args([
            "scan",
            "order.txt",
            "statement.ofx",
            "--fail-at",
            "financial=60",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("payment_card_labelled"))
        .stdout(predicate::str::contains("ofx_statement").not());
}

#[test]
fn rules_test_runs_the_cases_of_a_ruleset_off_by_default() {
    let (home, dir) = work();
    riskgrep(home.path(), dir.path())
        .args(["rules", "test"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "ok  financial_core  payment_card_labelled",
        ))
        .stdout(predicate::str::contains(
            "ok  financial_core  statement_csv_header",
        ));
}

#[test]
fn a_named_ruleset_limits_the_categories_a_threshold_may_name() {
    let (home, dir) = work();
    riskgrep(home.path(), dir.path())
        .args([
            "scan",
            "order.txt",
            "--ruleset",
            "secrets_core",
            "--fail-at",
            "financial=60",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("unknown category `financial`"));
}
