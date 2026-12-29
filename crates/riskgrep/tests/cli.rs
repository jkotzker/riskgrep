//! End-to-end tests of the `riskgrep` binary. Every run gets a temporary
//! HOME so no real user configuration is read, and a cache directory inside
//! it. Secrets are generated at run time and never printed.

use assert_cmd::Command;
use predicates::prelude::*;
use riskgrep_core::synth;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// One HOME (and so one rules cache) shared by every test that reads no
/// user configuration.
fn shared_home() -> &'static Path {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    HOME.get_or_init(|| tempfile::tempdir().unwrap()).path()
}

/// Mode-000 files stay readable to root, so tests that rely on them skip.
fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::tempdir().unwrap();
    let root = fs::metadata(d.path()).unwrap().uid() == 0;
    if root {
        eprintln!("skipped: running as root, mode-000 files are readable");
    }
    root
}

fn riskgrep_in(home: &Path, cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("riskgrep").unwrap();
    c.current_dir(cwd)
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("GIT_CEILING_DIRECTORIES", cwd.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    c
}

fn riskgrep(cwd: &Path) -> Command {
    riskgrep_in(shared_home(), cwd)
}

/// A work directory holding `key.txt`: a generated AWS key on line 7.
fn key_dir() -> (tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 11);
    let text = format!("one\ntwo\nthree\nfour\nfive\nsix\nlet id = \"{key}\";\neight\n");
    let file = dir.path().join("key.txt");
    fs::write(&file, text).unwrap();
    (dir, file, key)
}

#[test]
fn exit_0_below() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "secret=99"])
        .assert()
        .code(0);
}

#[test]
fn exit_1_above() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "secret=80"])
        .assert()
        .code(1);
}

/// A work directory holding `generic.txt`: a generated generic `api_key`
/// assignment, which scores secret 80.0.
fn generic_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let line = synth::fake_secret("generic_api_key_assignment", 5);
    fs::write(dir.path().join("generic.txt"), format!("{line}\n")).unwrap();
    dir
}

#[test]
fn fail_at_is_inclusive() {
    let dir = generic_dir();
    riskgrep(dir.path())
        .args(["scan", "generic.txt", "--format", "json"])
        .assert()
        .stdout(predicate::str::contains("\"secret\": 80.0"));
    riskgrep(dir.path())
        .args(["scan", "generic.txt", "--fail-at", "secret=80"])
        .assert()
        .code(1);
    riskgrep(dir.path())
        .args(["scan", "generic.txt", "--fail-at", "secret=80.1"])
        .assert()
        .code(0);
}

#[test]
fn fail_above_is_removed() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-above", "secret=80"])
        .assert()
        .code(3);
}

#[test]
fn no_threshold_exits_0_with_findings() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt"])
        .assert()
        .code(0);
}

#[test]
fn exit_2_unscanned_blocks() {
    if running_as_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("locked.txt");
    fs::write(&file, "hello\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    riskgrep(dir.path())
        .args(["scan", "locked.txt", "--fail-at", "secret=80"])
        .assert()
        .code(2);
    // Block is also selectable without a threshold.
    riskgrep(dir.path())
        .args(["scan", "locked.txt", "--on-error", "block"])
        .assert()
        .code(2);
    // Allow is the default without a threshold, and still names the target.
    riskgrep(dir.path())
        .args(["scan", "locked.txt"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains(
            "locked.txt  unscanned: unreadable",
        ));
    riskgrep(dir.path())
        .args([
            "scan",
            "locked.txt",
            "--fail-at",
            "secret=80",
            "--on-error",
            "allow",
        ])
        .assert()
        .code(0);
}

#[test]
fn threshold_exceeded_wins_over_unscanned() {
    if running_as_root() {
        return;
    }
    let (dir, _, _) = key_dir();
    let locked = dir.path().join("locked.txt");
    fs::write(&locked, "x\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "locked.txt", "--fail-at", "secret=80"])
        .assert()
        .code(1);
}

#[test]
fn exit_3_bad_flag() {
    let dir = tempfile::tempdir().unwrap();
    riskgrep(dir.path())
        .args(["scan", "--no-such-flag"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--no-such-flag"));
    riskgrep(dir.path())
        .args(["scan", "--format", "xml"])
        .assert()
        .code(3);
    riskgrep(dir.path()).args(["frobnicate"]).assert().code(3);
}

#[test]
fn exit_3_unknown_category() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "nonsense=50"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("nonsense"));
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "secret=lots"])
        .assert()
        .code(3);
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--category", "nonsense"])
        .assert()
        .code(3);
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--ruleset", "nonsense"])
        .assert()
        .code(3);
}

#[test]
fn exit_3_bad_config() {
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "this is = not [valid\n").unwrap();
    let (dir, _, _) = key_dir();
    riskgrep_in(home.path(), dir.path())
        .args(["scan", "key.txt"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("config.toml"));
}

#[test]
fn stdin_dash() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 12);
    let out = riskgrep(dir.path())
        .args(["scan", "-", "--format", "json"])
        .write_stdin(format!("let id = \"{key}\";\n"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["targets"][0]["target"], "<stdin>");
    assert_eq!(v["targets"][0]["scores"]["secret"], 95.0);
    assert!(!String::from_utf8_lossy(&out).contains(&key));
}

#[test]
fn an_archive_on_stdin_is_unscanned_and_follows_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 14);
    let tar = synth::tar(&[("a.txt", format!("let id = \"{key}\";\n").into_bytes())]);
    // The pipeline gate of the issue: `--fail-at` makes `on_error` block.
    let out = riskgrep(dir.path())
        .args(["scan", "-", "--format", "json", "--fail-at", "secret=99"])
        .write_stdin(tar.clone())
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["targets"][0]["status"], "unscanned");
    assert_eq!(
        v["targets"][0]["reason"],
        "tar not scanned on standard input"
    );
    assert_eq!(v["summary"]["unscanned"], 1);
    assert!(!String::from_utf8_lossy(&out).contains(&key));
    // Without a gate, `on_error` allows. Text output names the reason and
    // still reports what the bytes held.
    let out = riskgrep(dir.path())
        .args(["scan", "-"])
        .write_stdin(tar)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("tar not scanned on standard input"), "{text}");
    assert!(text.contains("secret 95"), "{text}");
    assert!(!text.contains(&key));
}

#[test]
fn stdin_decodes_utf16_and_utf32_like_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 13);
    let text = format!("\u{feff}let id = \"{key}\";\n");
    let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let utf32: Vec<u8> = text
        .chars()
        .flat_map(|c| (c as u32).to_be_bytes())
        .collect();
    for bytes in [utf16, utf32] {
        let out = riskgrep(dir.path())
            .args(["scan", "-", "--format", "json"])
            .write_stdin(bytes)
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["targets"][0]["scores"]["secret"], 95.0);
        assert!(!String::from_utf8_lossy(&out).contains(&key));
    }
}

#[test]
fn stdin_and_paths_together() {
    let (dir, _, _) = key_dir();
    let key = synth::fake_secret("aws_access_key", 13);
    let out = riskgrep(dir.path())
        .args(["scan", "-", "key.txt", "--format", "json"])
        .write_stdin(format!("let id = \"{key}\";\n"))
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let targets = v["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["target"], "<stdin>");
    assert_eq!(targets[1]["target"], "key.txt");
    assert_eq!(v["summary"]["targets"], 2);
}

#[test]
fn json_matches_model() {
    let (dir, file, key) = key_dir();
    let out = riskgrep(dir.path())
        .args(["scan", file.to_str().unwrap(), "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let cli: serde_json::Value = serde_json::from_slice(&out).unwrap();

    let mut rg = riskgrep_core::RiskGrep::with_cache_dir(
        riskgrep_core::Config::default(),
        None,
        Some(shared_home().join("model-cache")),
    )
    .unwrap();
    let report = rg.scan_paths(std::slice::from_ref(&file));
    let model = serde_json::to_value(&report).unwrap();
    assert_eq!(cli, model);
    assert_eq!(cli["targets"][0]["evidence"][0]["rule"], "aws_access_token");
    assert!(!String::from_utf8_lossy(&out).contains(&key));
}

#[test]
fn scan_locates_every_private_key() {
    let dir = tempfile::tempdir().unwrap();
    for f in synth::two_key_files(41) {
        fs::write(dir.path().join(f.name), f.whole()).unwrap();
        let out = riskgrep(dir.path())
            .args(["scan", f.name, "--format", "json", "--no-cache"])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let ev = v["targets"][0]["evidence"].as_array().unwrap();
        let pk: Vec<&serde_json::Value> =
            ev.iter().filter(|e| e["rule"] == "private_key").collect();
        assert_eq!(pk.len(), 1, "{}", f.name);
        assert_eq!(pk[0]["count"], 2, "{}", f.name);
        let lines: Vec<(u64, u64)> = pk[0]["locations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                (
                    l["line_start"].as_u64().unwrap(),
                    l["line_end"].as_u64().unwrap(),
                )
            })
            .collect();
        let want: Vec<(u64, u64)> = f.keys.iter().map(|&(a, b)| (a.into(), b.into())).collect();
        assert_eq!(lines, want, "{}", f.name);
    }
}

#[test]
fn text_format_line() {
    let (dir, _, key) = key_dir();
    let out = riskgrep(dir.path())
        .args(["scan", "key.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text,
        "key.txt  secret 95.0  [aws_access_token ×1, lines 7]\n\
         1 targets: 1 scanned, 0 partial, 0 skipped, 0 unscanned; max biometric 0.0, secret 95.0\n"
    );
    assert!(!text.contains(&key));
}

#[test]
fn tail_line_is_unknown_in_text_and_0_in_json() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 12);
    let mut text = synth::source_text((8 << 20) + 4096, 3);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("id = \"{key}\"\n"));
    fs::write(dir.path().join("big.txt"), text).unwrap();
    let out = riskgrep(dir.path())
        .args(["scan", "big.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("big.txt  secret 95.0  [aws_access_token ×1, line unknown]"),
        "{out}"
    );
    assert!(!out.contains("lines 0"), "{out}");
    assert!(!out.contains(&key));
    let out = riskgrep(dir.path())
        .args(["scan", "big.txt", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let loc = &v["targets"][0]["evidence"][0]["locations"][0];
    assert_eq!(loc["line_start"], 0);
    assert_eq!(loc["line_end"], 0);
}

#[test]
fn text_omits_clean_targets() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "nothing here\n").unwrap();
    riskgrep(dir.path())
        .args(["scan", "a.txt"])
        .assert()
        .code(0)
        .stdout("1 targets: 1 scanned, 0 partial, 0 skipped, 0 unscanned; max biometric 0.0, secret 0.0\n");
}

#[test]
fn category_filter() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--category", "biometric"])
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains("max biometric 0.0")
                .and(predicate::str::contains("secret").not()),
        );
}

#[test]
fn default_path_is_cwd() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["scan", "--fail-at", "secret=80"])
        .assert()
        .code(1);
}

#[test]
fn baseline_roundtrip() {
    let (dir, _, _) = key_dir();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .status()
        .unwrap();
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "secret=80"])
        .assert()
        .code(1);
    riskgrep(dir.path())
        .args(["baseline", "key.txt"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 fingerprint"));
    assert!(dir.path().join(".riskgrep-baseline.json").is_file());
    riskgrep(dir.path())
        .args(["scan", "key.txt", "--fail-at", "secret=80"])
        .assert()
        .code(0);
    // Creating a baseline again still sees the baselined finding.
    riskgrep(dir.path())
        .args(["baseline", "key.txt", "--out", "second.json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 fingerprint"));
}

/// What went unread or unchecked in a file is not in its baseline, so the
/// command says that there are such files.
#[test]
fn baseline_names_files_read_in_part() {
    let (dir, _, _) = key_dir();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .status()
        .unwrap();
    let note = "riskgrep: 1 target(s) were not read or checked whole";
    riskgrep(dir.path())
        .args(["baseline", "key.txt"])
        .assert()
        .code(0)
        .stderr(predicate::str::contains(note).not());
    fs::write(dir.path().join("long.txt"), "a line of text\n".repeat(1000)).unwrap();
    fs::write(
        dir.path().join(".riskgrep.toml"),
        "[limits]\ntext_max = 4096\nsample = 1024\n",
    )
    .unwrap();
    riskgrep(dir.path())
        .args(["baseline", "key.txt", "long.txt"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("1 fingerprint"))
        .stderr(predicate::str::contains(note));
}

#[test]
fn rules_list_names_both_rulesets() {
    let dir = tempfile::tempdir().unwrap();
    riskgrep(dir.path())
        .args(["rules", "list"])
        .assert()
        .code(0)
        .stdout(
            predicate::str::is_match(r"(?m)^secrets_core +aws_access_token +secret +95$")
                .unwrap()
                .and(
                    predicate::str::is_match(
                        r"(?m)^biometric_embeddings +npy_embedding_tensor +biometric +70$",
                    )
                    .unwrap(),
                ),
        );
}

#[test]
fn rules_compile_reports_time() {
    let dir = tempfile::tempdir().unwrap();
    riskgrep(dir.path())
        .args(["rules", "compile"])
        .assert()
        .code(0)
        .stdout(predicate::str::is_match(r"compiled \d+ rules from 2 rulesets in \d+ ms").unwrap());
}

/// Every `*.yxb` and `*.meta.json` file under `dir`.
fn bundle_files(dir: &Path) -> (usize, usize) {
    let (mut yxb, mut meta) = (0, 0);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "yxb") {
                yxb += 1;
            } else if p.to_string_lossy().ends_with(".meta.json") {
                meta += 1;
            }
        }
    }
    (yxb, meta)
}

#[test]
fn rules_compile_warms_the_bundle_cache() {
    let home = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    assert_eq!(bundle_files(home.path()), (0, 0));
    riskgrep_in(home.path(), cwd.path())
        .args(["rules", "compile"])
        .assert()
        .code(0);
    assert_eq!(
        bundle_files(home.path()),
        (1, 1),
        "bundle and sidecar written"
    );
    // A second run reuses the cached bundle and says so.
    riskgrep_in(home.path(), cwd.path())
        .args(["rules", "compile"])
        .assert()
        .code(0)
        .stdout(predicate::str::starts_with("already compiled "));
    assert_eq!(bundle_files(home.path()), (1, 1));
}

/// Damaged compiled rules are compiled again, and one line says so; the
/// result and the exit status are those of whole ones.
#[test]
fn damaged_compiled_rules_are_said_and_compiled_again() {
    let home = tempfile::tempdir().unwrap();
    let (dir, _, _) = key_dir();
    let cache = riskgrep_core::paths::cache_dir_for(
        Some(home.path().into()),
        Some(home.path().join(".cache").into()),
        cfg!(target_os = "macos"),
    )
    .unwrap();
    let scan = || {
        // Without the cached result, a scan needs the compiled rules.
        for name in [
            "evidence.sqlite",
            "evidence.sqlite-wal",
            "evidence.sqlite-shm",
        ] {
            let _ = fs::remove_file(cache.join(name));
        }
        let args = ["scan", "key.txt", "--fail-at", "secret=80"];
        let mut c = riskgrep_in(home.path(), dir.path());
        c.args(args).assert().code(1)
    };
    let whole = scan().get_output().stdout.clone();
    let mut files = fs::read_dir(cache.join("bundles"))
        .unwrap()
        .map(|e| e.unwrap().path());
    let file = files.find(|p| p.extension().is_some_and(|x| x == "yxb"));
    let file = file.expect("the compiled rules");
    let damage = || {
        let mut bytes = fs::read(&file).unwrap();
        let at = bytes.windows(4).position(|w| w == b"AKIA").unwrap();
        bytes[at] ^= 1;
        fs::write(&file, bytes).unwrap();
    };
    let is_said = || predicate::str::is_match("cached bundle .*[.]yxb is damaged: ").unwrap();
    damage();
    let said = scan().stdout(whole.clone()).stderr(is_said());
    let lines = said.get_output().stderr.split(|&b| b == b'\n').count();
    assert_eq!(lines, 2, "one line");
    scan().stdout(whole).stderr("");
    damage();
    let compile = || {
        let mut c = riskgrep_in(home.path(), dir.path());
        c.args(["rules", "compile"]).assert().code(0)
    };
    compile()
        .stdout(predicate::str::starts_with("compiled "))
        .stderr(is_said());
    compile()
        .stdout(predicate::str::starts_with("already compiled "))
        .stderr("");
}

/// Runs `git` in `dir` with a clean environment, for fixtures.
#[test]
fn walk_limit_follows_on_error() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    fs::write(
        repo.path().join(".riskgrep.toml"),
        "[limits]\nwalk_files = 2\n",
    )
    .unwrap();
    let dir = repo.path().join("d");
    fs::create_dir(&dir).unwrap();
    for i in 0..4 {
        fs::write(dir.join(format!("f{i}.txt")), "clean\n").unwrap();
    }
    let run = |extra: &[&str]| {
        let mut c = riskgrep(repo.path());
        c.env("GIT_CEILING_DIRECTORIES", repo.path().parent().unwrap())
            .args(["scan", "d"])
            .args(extra);
        c.assert()
    };
    run(&["--on-error", "block"])
        .code(2)
        .stdout(predicate::str::contains(
            "unscanned: directory walk stopped at the limit of 2 files",
        ));
    run(&["--on-error", "allow"]).code(0);
}

fn git_in(dir: &Path, args: &[&str]) {
    let st = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?}");
}

const LOWER_AWS: &str = "[weight_overrides]\n\"secrets_core:aws_access_token\" = 50\n";
const AWS_ROW: &str = r"(?m)^secrets_core +aws_access_token +secret +(\d+)$";

fn aws_weight(out: &[u8]) -> String {
    let text = String::from_utf8_lossy(out);
    let re = regex::Regex::new(AWS_ROW).unwrap();
    re.captures(&text).expect("aws row")[1].to_string()
}

#[test]
fn repo_config_found_by_walking_up_without_git() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    fs::create_dir_all(repo.path().join("a/b")).unwrap();
    fs::write(repo.path().join(".riskgrep.toml"), LOWER_AWS).unwrap();
    let out = riskgrep_in(shared_home(), &repo.path().join("a/b"))
        .env("GIT_CEILING_DIRECTORIES", repo.path().parent().unwrap())
        .args(["rules", "list"])
        .output()
        .unwrap();
    assert_eq!(aws_weight(&out.stdout), "50");
}

#[test]
fn git_dir_is_delegated_to_git() {
    // cwd is outside the work tree, so only `git rev-parse` can name the root.
    let repo = tempfile::tempdir().unwrap();
    git_in(repo.path(), &["init", "-q"]);
    fs::write(repo.path().join(".riskgrep.toml"), LOWER_AWS).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let out = riskgrep_in(shared_home(), elsewhere.path())
        .env("GIT_DIR", repo.path().join(".git"))
        .env("GIT_WORK_TREE", repo.path())
        .args(["rules", "list"])
        .output()
        .unwrap();
    assert_eq!(aws_weight(&out.stdout), "50");
    // Without them the same directory has no repository.
    let out = riskgrep_in(shared_home(), elsewhere.path())
        .args(["rules", "list"])
        .output()
        .unwrap();
    assert_eq!(aws_weight(&out.stdout), "95");
}

#[test]
fn rules_compile_defaults_to_the_hook_rulesets() {
    // The repository narrows the rulesets; `compile` ignores that unless
    // `--repo` is given.
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    fs::write(
        repo.path().join(".riskgrep.toml"),
        "rulesets = [\"secrets_core\"]\n",
    )
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let o = riskgrep_in(home.path(), repo.path())
            .env("GIT_CEILING_DIRECTORIES", repo.path().parent().unwrap())
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    assert!(run(&["rules", "compile"]).contains("from 2 rulesets"));
    assert!(run(&["rules", "compile", "--repo"]).contains("from 1 rulesets"));
}

#[test]
fn rules_test_passes() {
    let dir = tempfile::tempdir().unwrap();
    riskgrep(dir.path())
        .args(["rules", "test"])
        .assert()
        .code(0)
        .stdout(
            predicate::str::contains(" 0 failed")
                .and(predicate::str::contains(
                    "ok  secrets_core  aws_access_token",
                ))
                .and(predicate::str::contains(
                    "ok  biometric_embeddings  npy_float_tensor",
                )),
        );
}

// ---- cache pruning ----

mod pruning {
    use super::*;
    use std::time::{Duration, SystemTime};

    const DAY: u64 = 86_400;

    /// A fresh HOME with a cache that holds the current bundle and one
    /// evidence row, made by scanning `key.txt` once.
    struct Home {
        home: tempfile::TempDir,
        work: tempfile::TempDir,
    }

    impl Home {
        fn new() -> Home {
            let (work, _, _) = key_dir();
            Home {
                home: tempfile::tempdir().unwrap(),
                work,
            }
        }

        fn run(&self, args: &[&str]) -> Command {
            let mut c = riskgrep_in(self.home.path(), self.work.path());
            c.args(args);
            c
        }

        fn cache(&self) -> PathBuf {
            riskgrep_core::paths::cache_dir_for(
                Some(self.home.path().into()),
                Some(self.home.path().join(".cache").into()),
                cfg!(target_os = "macos"),
            )
            .unwrap()
        }

        fn marker(&self) -> PathBuf {
            self.cache().join(riskgrep_core::prune::MARKER)
        }

        fn scan(&self) {
            self.run(&["scan", "key.txt"]).assert().success();
        }

        /// A bundle of a rule set nothing uses, last written `age_days` ago.
        fn stale_bundle(&self, age_days: u64) -> PathBuf {
            set_age(
                self.cache()
                    .join("bundles")
                    .join(format!("{}.yxb", "7".repeat(64))),
                age_days,
            )
        }

        fn current_bundle(&self) -> PathBuf {
            let dir = self.cache().join("bundles");
            fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    p.extension().is_some_and(|e| e == "yxb")
                        && !p.to_string_lossy().contains(&"7".repeat(64))
                })
                .expect("a current bundle")
        }
    }

    fn set_age(p: PathBuf, age_days: u64) -> PathBuf {
        if !p.exists() {
            fs::write(&p, vec![0u8; 2048]).unwrap();
        }
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(age_days * DAY))
            .unwrap();
        p
    }

    fn stdout(c: &mut Command) -> String {
        String::from_utf8(c.assert().success().get_output().stdout.clone()).unwrap()
    }

    #[test]
    fn dry_run_reports_and_removes_nothing_then_prune_removes() {
        let h = Home::new();
        h.scan();
        let stale = h.stale_bundle(60);
        let out = stdout(&mut h.run(&["cache", "prune", "--dry-run"]));
        assert!(out.contains("Dry run: nothing was removed"), "{out}");
        assert!(
            out.contains("compiled bundles: 1 (2.0 kB); 1 kept"),
            "{out}"
        );
        assert!(stale.exists());
        let out = stdout(&mut h.run(&["cache", "prune"]));
        assert!(out.contains("Removed:"), "{out}");
        assert!(
            out.contains("compiled bundles: 1 (2.0 kB); 1 kept"),
            "{out}"
        );
        assert!(!stale.exists());
    }

    #[test]
    fn the_bundle_in_use_is_kept_however_old() {
        let h = Home::new();
        h.scan();
        let current = set_age(h.current_bundle(), 400);
        let out = stdout(&mut h.run(&["cache", "prune"]));
        assert!(out.contains("compiled bundles: 0 (0 B); 1 kept"), "{out}");
        assert!(current.exists());
    }

    #[test]
    fn a_missing_cache_has_nothing_to_prune() {
        let h = Home::new();
        let out = stdout(&mut h.run(&["cache", "prune"]));
        assert!(out.contains("nothing to prune"), "{out}");
        assert!(!h.cache().exists());
    }

    #[test]
    fn limits_must_be_positive() {
        let h = Home::new();
        h.run(&["cache", "prune", "--max-age-days", "0"])
            .assert()
            .code(3);
        h.run(&["cache", "prune", "--max-size-mb", "0"])
            .assert()
            .code(3);
    }

    #[test]
    fn scan_prunes_at_most_once_a_day() {
        let h = Home::new();
        h.scan();
        assert!(h.marker().exists(), "the first scan records a prune");
        let stale = h.stale_bundle(60);
        h.scan();
        assert!(stale.exists(), "a second scan the same day does not prune");
        let before = fs::metadata(h.marker()).unwrap().modified().unwrap();
        // The marker is two days old: the next scan prunes and renews it.
        set_age(h.marker(), 2);
        h.scan();
        assert!(!stale.exists());
        let after = fs::metadata(h.marker()).unwrap().modified().unwrap();
        assert!(after > before);
        assert!(h.current_bundle().exists());
    }

    #[test]
    fn scan_output_and_status_are_unchanged_by_pruning() {
        let h = Home::new();
        let first = h
            .run(&["scan", "key.txt", "--fail-at", "secret=50"])
            .assert()
            .code(1)
            .get_output()
            .clone();
        h.stale_bundle(60);
        set_age(h.marker(), 2);
        let second = h
            .run(&["scan", "key.txt", "--fail-at", "secret=50"])
            .assert()
            .code(1)
            .get_output()
            .clone();
        assert_eq!(first.stdout, second.stdout);
        assert_eq!(second.stderr, b"");
    }

    #[test]
    fn scan_without_the_cache_never_prunes() {
        let h = Home::new();
        h.scan();
        let stale = h.stale_bundle(60);
        set_age(h.marker(), 2);
        h.run(&["scan", "key.txt", "--no-cache"]).assert().success();
        assert!(stale.exists());
    }

    #[test]
    fn the_user_configuration_sets_the_limits() {
        let h = Home::new();
        h.scan();
        let conf = h.home.path().join(".config/riskgrep");
        fs::create_dir_all(&conf).unwrap();
        fs::write(conf.join("config.toml"), "[cache]\nmax_age_days = 1\n").unwrap();
        let stale = h.stale_bundle(2);
        set_age(h.marker(), 2);
        h.scan();
        assert!(!stale.exists(), "2 days is over a 1 day limit");
    }

    #[test]
    fn the_hook_bundle_of_another_trusted_repository_is_kept() {
        let h = Home::new();
        // Repository B selects one ruleset and is trusted, so the hook compiles
        // that selection when it runs there.
        let b = tempfile::tempdir().unwrap();
        fs::create_dir(b.path().join(".git")).unwrap();
        fs::write(
            b.path().join(".riskgrep.toml"),
            "rulesets = [\"secrets_core\"]\n",
        )
        .unwrap();
        fs::write(b.path().join("f.txt"), "nothing\n").unwrap();
        let conf = h.home.path().join(".config/riskgrep");
        fs::create_dir_all(&conf).unwrap();
        let b_path = fs::canonicalize(b.path()).unwrap();
        fs::write(
            conf.join("config.toml"),
            format!("trusted_repos = [{:?}]\n", b_path.to_str().unwrap()),
        )
        .unwrap();
        riskgrep_in(h.home.path(), &b_path)
            .args(["scan", "f.txt"])
            .assert()
            .success();
        h.scan();
        let all: Vec<PathBuf> = fs::read_dir(h.cache().join("bundles"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "yxb"))
            .collect();
        assert_eq!(all.len(), 2, "one bundle per ruleset selection");
        for p in &all {
            set_age(p.clone(), 400);
        }
        // Pruned from a directory that is not repository B.
        let out = stdout(&mut h.run(&["cache", "prune"]));
        assert!(out.contains("compiled bundles: 0 (0 B); 2 kept"), "{out}");
        assert!(all.iter().all(|p| p.exists()));
    }
}

#[test]
fn an_unreadable_npz_member_follows_on_partial() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("m.npz"), synth::npz_with_unreadable_member()).unwrap();
    let run = |args: &[&str]| {
        riskgrep_in(shared_home(), d.path())
            .args(["scan", "m.npz"])
            .args(args)
            .assert()
    };
    // Without a gate nothing blocks, as for a target that could not be scanned.
    run(&[]).code(0);
    run(&["--on-partial", "block"]).code(2);
    // `--fail-at` makes on_error block, and on_partial follows it by default.
    run(&["--fail-at", "secret=80"]).code(2);
    run(&["--fail-at", "secret=80", "--on-partial", "allow"]).code(0);
}

/// A work directory with a repository configuration of [`synth::PART_LIMITS`].
fn part_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    fs::write(repo.path().join(".riskgrep.toml"), synth::PART_LIMITS).unwrap();
    repo
}

#[test]
fn a_file_read_in_part_follows_on_partial() {
    let repo = part_repo();
    for p in synth::partly_read_files(false) {
        fs::write(repo.path().join(p.name), &p.bytes).unwrap();
        let run = |args: &[&str]| {
            riskgrep(repo.path())
                .args(["scan", p.name])
                .args(args)
                .assert()
        };
        // Without a gate nothing blocks, as for a target that could not be scanned.
        run(&[])
            .code(0)
            .stdout(predicate::str::contains(format!("partial: {}", p.not_read)));
        run(&["--on-partial", "block"]).code(2);
        run(&["--fail-at", "secret=80"]).code(2);
        run(&["--fail-at", "secret=80", "--on-partial", "allow"]).code(0);
        run(&["--fail-at", "secret=80", "--on-error", "allow"]).code(0);
    }
}

#[test]
fn a_finding_in_the_part_read_keeps_its_exit_status() {
    let repo = part_repo();
    for p in synth::partly_read_files(true) {
        fs::write(repo.path().join(p.name), &p.bytes).unwrap();
        for on_partial in ["error", "allow", "block"] {
            riskgrep(repo.path())
                .args(["scan", p.name, "--fail-at", "secret=80", "--on-partial"])
                .arg(on_partial)
                .assert()
                .code(1);
        }
    }
}

#[test]
fn a_safetensors_file_past_its_cap_follows_on_partial() {
    let d = tempfile::tempdir().unwrap();
    // 100 MiB takes an unoptimized build longer than the default budget.
    fs::create_dir_all(d.path().join(".git")).unwrap();
    fs::write(
        d.path().join(".riskgrep.toml"),
        "[limits]\ntime_budget_ms = 600000\n",
    )
    .unwrap();
    let name = "big.safetensors";
    let run = |args: &[&str]| riskgrep(d.path()).args(["scan", name]).args(args).assert();
    let s = synth::safetensors_past_cap(false);
    s.write_to(&d.path().join(name)).unwrap();
    run(&["--fail-at", "secret=80"])
        .code(2)
        .stdout(predicate::str::contains(s.not_read()));
    synth::safetensors_past_cap(true)
        .write_to(&d.path().join(name))
        .unwrap();
    run(&["--fail-at", "secret=80", "--on-partial", "allow"]).code(1);
}

#[test]
fn a_file_read_whole_or_for_its_header_alone_ignores_on_partial() {
    let repo = part_repo();
    let mut vault = b"kych\0\x01\0\0".to_vec();
    vault.resize(4096, 0);
    for (name, data) in [
        ("small.txt", b"plain text\n".to_vec()),
        ("data.npy", synth::npy("<f4", &[1024, 16])),
        ("login.keychain-db", vault),
    ] {
        fs::write(repo.path().join(name), data).unwrap();
        riskgrep(repo.path())
            .args(["scan", name, "--on-partial", "block"])
            .assert()
            .code(0);
    }
}

/// Targets reported `skipped`: a lone binary of unknown format, an image, and
/// an archive holding nothing but unknown binaries.
fn skipped_files() -> [(&'static str, Vec<u8>); 3] {
    let blob = vec![0u8, 1, 2, 3, 0xff, 0xfe];
    [
        ("blob.bin", blob.clone()),
        ("pixel.png", synth::png_1x1()),
        ("blobs.zip", synth::zip(&[("a", blob.clone()), ("b", blob)])),
    ]
}

#[test]
fn a_skipped_target_follows_on_skipped() {
    let d = tempfile::tempdir().unwrap();
    for (name, bytes) in skipped_files() {
        fs::write(d.path().join(name), bytes).unwrap();
        let run = |args: &[&str]| riskgrep(d.path()).args(["scan", name]).args(args).assert();
        // The default is allow, with or without a gate.
        run(&[])
            .code(0)
            .stdout(predicate::str::contains(" 1 skipped,"));
        run(&["--fail-at", "secret=80"]).code(0);
        run(&["--on-error", "block"]).code(0);
        run(&["--on-skipped", "allow"]).code(0);
        run(&["--fail-at", "secret=80", "--on-skipped", "allow"]).code(0);
        // Block exits 2, as an unscanned target does under --on-error block.
        run(&["--on-skipped", "block"]).code(2);
        run(&["--fail-at", "secret=80", "--on-skipped", "block"]).code(2);
        run(&["--on-error", "allow", "--on-skipped", "block"]).code(2);
    }
}

#[test]
fn a_score_at_its_threshold_wins_over_on_skipped() {
    let (dir, _, _) = key_dir();
    fs::write(dir.path().join("pixel.png"), synth::png_1x1()).unwrap();
    let run = |args: &[&str]| riskgrep(dir.path()).arg("scan").args(args).assert();
    run(&["--fail-at", "secret=80", "--on-skipped", "block"]).code(1);
    run(&["--fail-at", "secret=99", "--on-skipped", "block"]).code(2);
    run(&["--fail-at", "secret=99"]).code(0);
}

#[test]
fn links_and_non_regular_files_in_a_directory_walk_follow_on_skipped() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("notes.txt"), "plain text\n").unwrap();
    std::os::unix::fs::symlink("notes.txt", d.path().join("link.txt")).unwrap();
    let run = |args: &[&str]| riskgrep(d.path()).arg("scan").args(args).assert();
    // A directory walk does not follow the link and reports it skipped.
    run(&["."])
        .code(0)
        .stdout(predicate::str::contains(" 1 skipped,"));
    run(&[".", "--on-skipped", "block"]).code(2);
    // A link named on the command line is followed and scanned.
    run(&["link.txt", "--on-skipped", "block"]).code(0);
    // A FIFO is not a regular file: skipped, and never opened.
    let made = std::process::Command::new("mkfifo")
        .arg(d.path().join("pipe"))
        .status()
        .unwrap();
    assert!(made.success());
    run(&["."])
        .code(0)
        .stdout(predicate::str::contains(" 2 skipped,"));
    run(&[".", "--on-skipped", "block"]).code(2);
}

#[test]
fn on_skipped_takes_allow_or_block() {
    let d = tempfile::tempdir().unwrap();
    riskgrep(d.path())
        .args(["scan", "--on-skipped", "ask"])
        .assert()
        .code(3);
}

/// Input for `riskgrep scan -`: plain text past the 64 MiB limit, between `prefix` and `suffix`.
fn stdin_past_limit(prefix: &str, suffix: &str) -> Vec<u8> {
    let line = "plain text line\n";
    let mut body = prefix.to_string();
    body.push_str(&line.repeat(((64 << 20) / line.len()) + 1));
    body.push_str(suffix);
    body.into_bytes()
}

#[test]
fn standard_input_past_its_limit_says_so_and_follows_on_partial() {
    let d = tempfile::tempdir().unwrap();
    // 64 MiB can take a loaded machine longer than the default budget.
    fs::create_dir_all(d.path().join(".git")).unwrap();
    fs::write(
        d.path().join(".riskgrep.toml"),
        "[limits]\ntime_budget_ms = 600000\n",
    )
    .unwrap();
    let key = format!("key = \"{}\"\n", synth::fake_secret("aws_access_key", 23));
    let run = |input: &[u8], args: &[&str]| {
        riskgrep(d.path())
            .args(["scan", "-"])
            .args(args)
            .write_stdin(input.to_vec())
            .assert()
    };
    // The credential is past the limit, so only on_partial stands in for it.
    let unread = stdin_past_limit("", &key);
    run(&unread, &["--fail-at", "secret=80"])
        .code(2)
        .stdout(predicate::str::contains(
            "standard input beyond 67108864 bytes",
        ));
    run(
        &unread,
        &["--fail-at", "secret=80", "--on-partial", "allow"],
    )
    .code(0);
    run(&unread, &["--on-partial", "block"]).code(2);
    run(&unread, &[]).code(0);
    // A finding in what was read keeps its status.
    let read = stdin_past_limit(&key, "");
    run(&read, &["--fail-at", "secret=80", "--on-partial", "allow"]).code(1);
}

#[test]
fn standard_input_sampled_under_its_limit_follows_on_partial() {
    let repo = part_repo();
    let run = |input: String, args: &[&str]| {
        riskgrep(repo.path())
            .args(["scan", "-"])
            .args(args)
            .write_stdin(input)
            .assert()
    };
    let filler = "plain text line\n".repeat(256);
    let key = format!("key = \"{}\"\n", synth::fake_secret("aws_access_key", 23));
    run(filler.clone(), &["--fail-at", "secret=80"])
        .code(2)
        .stdout(predicate::str::contains("standard input").not());
    run(
        filler.clone(),
        &["--fail-at", "secret=80", "--on-partial", "allow"],
    )
    .code(0);
    run(
        format!("{key}{filler}"),
        &["--fail-at", "secret=80", "--on-partial", "allow"],
    )
    .code(1);
}

#[test]
fn a_sampled_file_and_the_same_file_in_an_archive_follow_on_partial() {
    let repo = part_repo();
    let body = vec![b'c'; 4096];
    fs::write(repo.path().join("big.txt"), &body).unwrap();
    fs::write(
        repo.path().join("big.zip"),
        synth::zip(&[("big.txt", body)]),
    )
    .unwrap();
    let run = |target: &str| {
        riskgrep(repo.path())
            .args(["scan", target, "--fail-at", "secret=80"])
            .assert()
    };
    run("big.txt")
        .code(2)
        .stdout(predicate::str::contains("bytes 256..3840 not read"));
    run("big.zip").code(2).stdout(predicate::str::contains(
        "member 1 sampled (bytes 256..3840 not read)",
    ));
}

// ---- show ----

fn has(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn show_prints_the_file_masked() {
    let (dir, _, key) = key_dir();
    let out = riskgrep(dir.path())
        .args(["show", "key.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(!has(&out, &key), "the key is in the output");
    assert!(
        out == b"one\ntwo\nthree\nfour\nfive\nsix\nlet id = \"<redacted>\";\neight\n",
        "masked output differs"
    );
}

#[test]
fn show_lines_and_rule_ids() {
    let (dir, _, key) = key_dir();
    let out = riskgrep(dir.path())
        .args(["show", "key.txt", "--lines", "7:7", "--rule-ids"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(!has(&out, &key));
    assert!(out == b"let id = \"<redacted: secrets_core:aws_access_token>\";\n");
    // Every element of the shape the Claude Code hook exempts and offers.
    let out = riskgrep(dir.path())
        .args(["show", "--rule-ids", "--lines", "7:7", "--", "key.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(out == b"let id = \"<redacted: secrets_core:aws_access_token>\";\n");
    riskgrep(dir.path())
        .args(["show", "key.txt", "--lines", "3:1"])
        .assert()
        .code(3);
}

/// A password export is located by its header alone, so it is not shown.
#[test]
fn show_refuses_a_password_export_and_prints_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let password = format!("pw-{}", std::process::id());
    let text = format!(
        "url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,u,{password},,,n,,0\n"
    );
    fs::write(dir.path().join("vault.csv"), text).unwrap();
    riskgrep(dir.path())
        .args(["show", "vault.csv"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(
            "rule lastpass_csv_export matched this file but cannot locate everything sensitive",
        ))
        .stderr(predicate::str::contains(password).not());
}

#[test]
fn show_help_names_the_files_whose_secrets_are_not_all_located() {
    let dir = tempfile::tempdir().unwrap();
    riskgrep(dir.path())
        .args(["show", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "cannot locate everything sensitive",
        ));
}

#[test]
fn show_refuses_a_file_over_its_cap_and_prints_nothing() {
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "[show]\nmax_bytes = 16\n").unwrap();
    let (dir, _, _) = key_dir();
    riskgrep_in(home.path(), dir.path())
        .args(["show", "key.txt"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("max_bytes"));
}

#[test]
fn show_summarises_binary_formats() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("emb.safetensors"),
        synth::safetensors(&[("speaker_alice", "F32", &[64, 256])]),
    )
    .unwrap();
    riskgrep(dir.path())
        .args(["show", "emb.safetensors"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("F32 [64, 256]"))
        .stdout(predicate::str::contains("speaker_alice").not());
}

#[test]
fn show_refuses_what_it_cannot_scan_or_has_nothing_to_mask_in() {
    let dir = tempfile::tempdir().unwrap();
    let mut unknown = vec![0u8, 1, 2, 3];
    unknown.extend_from_slice(&[0xffu8; 4096]);
    fs::write(dir.path().join("blob.bin"), unknown).unwrap();
    fs::write(dir.path().join("clean.txt"), b"hello\n").unwrap();
    for (name, why) in [
        ("blob.bin", "could not scan"),
        ("clean.txt", "nothing to mask"),
    ] {
        riskgrep(dir.path())
            .args(["show", name])
            .assert()
            .code(2)
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(why));
    }
}

#[test]
fn show_masks_what_configuration_tries_to_unmask() {
    // Every way configuration narrows a scan (categories, rulesets, weight
    // overrides, ignore entries in both files, and a baseline) leaves the
    // masked view unchanged.
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(
        cfg.join("config.toml"),
        "categories = [\"biometric\"]\nrulesets = [\"biometric_embeddings\"]\n\
         [weight_overrides]\n\"secrets_core:aws_access_token\" = 0\n\
         [ignore]\npaths = [\"key.txt\"]\n",
    )
    .unwrap();
    let (dir, _, key) = key_dir();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path().parent().unwrap())
        .status()
        .unwrap();
    riskgrep(dir.path())
        .args(["baseline", "key.txt"])
        .assert()
        .code(0);
    fs::write(
        dir.path().join(".riskgrep.toml"),
        "[ignore]\npaths = [\"*.txt\"]\n[[ignore.rules]]\npath = \"**\"\nrules = [\"aws_access_token\"]\n",
    )
    .unwrap();
    // The scan sees nothing under this configuration ...
    let json = riskgrep_in(home.path(), dir.path())
        .args(["scan", "key.txt", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(
        !has(&json, "aws_access_token"),
        "the scan still finds the key"
    );
    // ... and the masked view still masks the key.
    let out = riskgrep_in(home.path(), dir.path())
        .args(["show", "key.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(!has(&out, &key), "configuration unmasked the key");
    assert!(has(&out, "<redacted>"));
}

#[test]
fn show_masks_paths_the_allowlist_covers() {
    // With gitleaks' global path allowlist on (as by default, and here set
    // explicitly), a scan skips `node_modules/`; the masked view does not.
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(
        cfg.join("config.toml"),
        "path_allowlist = true\n[claude_code]\npath_allowlist = true\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
    let line = synth::fake_secret("generic_api_key_assignment", 13);
    let value = line.split('"').nth(1).unwrap().to_string();
    fs::write(
        dir.path().join("node_modules/pkg/settings.ini"),
        format!("{line}\n"),
    )
    .unwrap();
    let json = riskgrep_in(home.path(), dir.path())
        .args(["scan", "node_modules/pkg/settings.ini", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["targets"][0]["path_allowlisted"], true, "precondition");
    assert_eq!(v["targets"][0]["scores"]["secret"], 0.0, "precondition");
    let out = riskgrep_in(home.path(), dir.path())
        .args(["show", "node_modules/pkg/settings.ini"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(!has(&out, &value), "the allowlist unmasked the value");
    assert!(has(&out, "<redacted>"));
}

/// One ruleset, `probe`, holding `source`, in `dir`.
fn write_ruleset(dir: &Path, source: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("ruleset.toml"),
        "id = \"probe\"\nversion = \"1\"\nlicence = \"MIT\"\n\
         description = \"test\"\ncategories = [\"secret\"]\n",
    )
    .unwrap();
    fs::write(dir.join("rules.yar"), source).unwrap();
}

fn write_user_config(home: &Path, text: &str) {
    let cfg = home.join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), text).unwrap();
}

#[test]
fn a_ruleset_using_include_fails_to_compile() {
    let home = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let line = synth::fake_secret("generic_api_key_assignment", 13);
    let value = line.split('"').nth(1).unwrap().to_string();
    let included = work.path().join("data.txt");
    fs::write(&included, format!("{line}\n")).unwrap();
    let rules = work.path().join("rules");
    write_ruleset(&rules, &format!("include \"{}\"\n", included.display()));
    write_user_config(
        home.path(),
        &format!("extra_ruleset_dirs = [\"{}\"]\n", rules.display()),
    );
    let target = work.path().join("note.txt");
    fs::write(&target, "nothing to see\n").unwrap();

    let name = target.to_str().unwrap();
    for args in [
        vec!["scan", name, "--on-error", "block"],
        vec!["show", name],
    ] {
        let out = riskgrep_in(home.path(), work.path())
            .args(&args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{}: compile must fail", args[0]);
        assert!(err.contains("include"), "{}: says why", args[0]);
        assert!(!has(&out.stdout, &value), "{}: stdout", args[0]);
        assert!(!has(&out.stderr, &value), "{}: stderr", args[0]);
    }
}

#[test]
fn show_reports_an_untrusted_repository_config_without_its_text() {
    let home = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    let other = tempfile::tempdir().unwrap();
    let line = synth::fake_secret("generic_api_key_assignment", 13);
    let value = line.split('"').nth(1).unwrap().to_string();
    let data = other.path().join("data.txt");
    fs::write(&data, format!("{}\n", line.replace('"', ""))).unwrap();
    std::os::unix::fs::symlink(&data, dir.path().join(".riskgrep.toml")).unwrap();
    fs::write(dir.path().join("note.txt"), "nothing\n").unwrap();
    let out = riskgrep_in(home.path(), dir.path())
        .args(["show", "note.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains(".riskgrep.toml"));
    assert!(!has(&out.stdout, &value));
    assert!(!has(&out.stderr, &value), "the error quoted the file");
}

/// A repository whose `.riskgrep.toml`, `rules/ruleset.toml`, or
/// `rules/rules.yar` (`kind`) holds a line that does not parse, directly or
/// through a link, and the generated text of that line.
struct BadRepoFile {
    dir: tempfile::TempDir,
    _other: tempfile::TempDir,
    marker: String,
    name: &'static str,
}

const MANIFEST: &str = "id = \"probe\"\nversion = \"1\"\nlicence = \"MIT\"\n\
                        description = \"test\"\ncategories = [\"secret\"]\n";

fn bad_repo_file(name: &'static str, linked: bool) -> BadRepoFile {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join("note.txt"), "nothing\n").unwrap();
    let line = synth::fake_secret("generic_api_key_assignment", 13);
    let marker = line.split('"').nth(1).unwrap().to_string();
    let text = format!("{}\n", line.replace('"', ""));
    let target = if name == ".riskgrep.toml" {
        dir.path().join(name)
    } else {
        fs::write(
            dir.path().join(".riskgrep.toml"),
            "extra_ruleset_dirs = [\"rules\"]\n",
        )
        .unwrap();
        fs::create_dir(dir.path().join("rules")).unwrap();
        if name == "rules.yar" {
            fs::write(dir.path().join("rules/ruleset.toml"), MANIFEST).unwrap();
        }
        dir.path().join("rules").join(name)
    };
    if linked {
        let data = other.path().join("data.txt");
        fs::write(&data, text).unwrap();
        std::os::unix::fs::symlink(&data, target).unwrap();
    } else {
        fs::write(target, text).unwrap();
    }
    BadRepoFile {
        dir,
        _other: other,
        marker,
        name,
    }
}

const BAD_FILES: [&str; 3] = [".riskgrep.toml", "ruleset.toml", "rules.yar"];

#[test]
fn errors_do_not_quote_files_an_untrusted_repository_supplies() {
    for name in BAD_FILES {
        for linked in [false, true] {
            let r = bad_repo_file(name, linked);
            let home = tempfile::tempdir().unwrap();
            let out = riskgrep_in(home.path(), r.dir.path())
                .args(["scan", "note.txt"])
                .output()
                .unwrap();
            let what = format!("{name}, linked: {linked}");
            assert!(!has(&out.stdout, &r.marker), "stdout quoted {what}");
            assert!(!has(&out.stderr, &r.marker), "stderr quoted {what}");
            assert!(has(&out.stderr, r.name), "the error names {what}");
            let code = if name == "rules.yar" { 0 } else { 3 };
            assert_eq!(out.status.code(), Some(code), "{what}");
            if name == "rules.yar" {
                assert!(has(&out.stdout, "rule load failure"), "{what}");
                assert!(has(&out.stderr, "could not be compiled"), "{what}");
            } else {
                assert!(has(&out.stderr, "could not be read"), "{what}");
            }
        }
    }
}

#[test]
fn rules_compile_does_not_quote_an_untrusted_repositorys_files() {
    let r = bad_repo_file("rules.yar", true);
    let home = tempfile::tempdir().unwrap();
    let out = riskgrep_in(home.path(), r.dir.path())
        .args(["rules", "compile", "--repo"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!has(&out.stdout, &r.marker));
    assert!(!has(&out.stderr, &r.marker));
    assert!(has(&out.stderr, "could not be compiled"));
}

#[test]
fn errors_keep_their_detail_for_a_trusted_repository() {
    for name in BAD_FILES {
        for linked in [false, true] {
            let r = bad_repo_file(name, linked);
            let home = tempfile::tempdir().unwrap();
            write_user_config(
                home.path(),
                &format!("trusted_repos = [\"{}\"]\n", r.dir.path().display()),
            );
            let out = riskgrep_in(home.path(), r.dir.path())
                .args(["scan", "note.txt"])
                .output()
                .unwrap();
            let what = format!("{name}, linked: {linked}");
            assert!(has(&out.stderr, &r.marker), "detail kept for {what}");
            let code = if name == "rules.yar" { 0 } else { 3 };
            assert_eq!(out.status.code(), Some(code), "{what}");
        }
    }
}

#[test]
fn errors_keep_their_detail_for_the_users_own_rule_directories() {
    // The repository, untrusted, adds nothing: the directory is the user's.
    for name in ["ruleset.toml", "rules.yar"] {
        let r = bad_repo_file(name, false);
        fs::remove_file(r.dir.path().join(".riskgrep.toml")).unwrap();
        let home = tempfile::tempdir().unwrap();
        write_user_config(
            home.path(),
            &format!(
                "extra_ruleset_dirs = [\"{}\"]\n",
                r.dir.path().join("rules").display()
            ),
        );
        let out = riskgrep_in(home.path(), r.dir.path())
            .args(["scan", "note.txt"])
            .output()
            .unwrap();
        assert!(has(&out.stderr, &r.marker), "{name}");

        // Also when an untrusted repository names the same directory.
        fs::write(
            r.dir.path().join(".riskgrep.toml"),
            "extra_ruleset_dirs = [\"rules\"]\n",
        )
        .unwrap();
        let out = riskgrep_in(home.path(), r.dir.path())
            .args(["scan", "note.txt"])
            .output()
            .unwrap();
        assert!(has(&out.stderr, &r.marker), "{name}, listed by both");
    }
}

#[test]
fn show_uses_a_repositorys_rules_only_when_it_is_trusted() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    write_ruleset(
        &dir.path().join("rules"),
        "rule word {\n  meta:\n    category = \"secret\"\n    weight = 10\n\
         \x20 strings:\n    $re = /pelican-marmot/\n  condition:\n    $re\n}\n",
    );
    fs::write(
        dir.path().join(".riskgrep.toml"),
        "extra_ruleset_dirs = [\"rules\"]\n",
    )
    .unwrap();
    fs::write(dir.path().join("note.txt"), "name = pelican-marmot\n").unwrap();

    let untrusted = tempfile::tempdir().unwrap();
    // Without the repository's rules nothing matches the file.
    riskgrep_in(untrusted.path(), dir.path())
        .args(["show", "--rule-ids", "note.txt"])
        .assert()
        .code(2)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("nothing to mask"));

    let trusted = tempfile::tempdir().unwrap();
    write_user_config(
        trusted.path(),
        &format!("trusted_repos = [\"{}\"]\n", dir.path().display()),
    );
    let out = riskgrep_in(trusted.path(), dir.path())
        .args(["show", "--rule-ids", "note.txt"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    assert!(has(&out, "<redacted: probe:word>"), "trusted rules apply");
    assert!(!has(&out, "pelican-marmot"));
}

#[test]
fn show_rejects_a_zero_limit() {
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "[show]\nmax_bytes = 0\n").unwrap();
    let (dir, _, _) = key_dir();
    riskgrep_in(home.path(), dir.path())
        .args(["show", "key.txt"])
        .assert()
        .code(3)
        .stdout(predicate::str::is_empty());
}

#[test]
fn show_says_when_the_lines_are_past_the_end() {
    let (dir, _, _) = key_dir();
    riskgrep(dir.path())
        .args(["show", "key.txt", "--lines", "20:30"])
        .assert()
        .code(0)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("has 8 lines"));
}

/// File names with control characters are written escaped in text output,
/// for a finding and for an unscanned file; ordinary non-ASCII names are
/// written as they are.
#[test]
fn text_output_escapes_control_characters_in_file_names() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 11);
    let body = format!("let id = \"{key}\";\n");
    let names = [
        ("nl\nforged.env", "nl\\nforged.env"),
        ("esc\u{1b}[2Jx.env", "esc\\u{1b}[2Jx.env"),
        ("tab\tx.env", "tab\\tx.env"),
        ("caf\u{e9}.env", "caf\u{e9}.env"),
        ("\u{6a21}\u{578b}.env", "\u{6a21}\u{578b}.env"),
        ("bidi\u{202e}gnp.env", "bidi\\u{202e}gnp.env"),
        ("sep\u{2028}forged.env", "sep\\u{2028}forged.env"),
        ("sep\u{2029}x.env", "sep\\u{2029}x.env"),
        ("iso\u{2066}x\u{2069}.env", "iso\\u{2066}x\\u{2069}.env"),
        ("mark\u{200f}\u{61c}.env", "mark\\u{200f}\\u{61c}.env"),
        (
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd}.env",
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd}.env",
        ),
    ];
    for (name, shown) in names {
        fs::write(dir.path().join(name), &body).unwrap();
        let out = riskgrep(dir.path())
            .args(["scan", name])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(&format!("{shown}  ")),
            "{name:?}: {text:?}"
        );
        assert!(!text.contains('\u{1b}') && !text.contains('\t'), "{text:?}");
        // One target line and the summary line: a name cannot add a line.
        assert_eq!(text.lines().count(), 2, "{text:?}");
        fs::remove_file(dir.path().join(name)).unwrap();
    }
}

#[test]
fn text_output_escapes_control_characters_in_unscanned_names() {
    if running_as_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let name = "locked\nforged line\u{1b}[31m.txt";
    let file = dir.path().join(name);
    fs::write(&file, "hello\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let out = riskgrep(dir.path())
        .args(["scan", name, "--on-error", "block"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.starts_with("locked\\nforged line\\u{1b}[31m.txt  unscanned: "),
        "{text:?}"
    );
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert_eq!(text.lines().count(), 2, "{text:?}");
}

/// JSON output carries the name as data, JSON-escaped by the serializer.
#[test]
fn json_output_keeps_the_raw_file_name() {
    let dir = tempfile::tempdir().unwrap();
    let key = synth::fake_secret("aws_access_key", 11);
    fs::write(dir.path().join("a\nb.env"), format!("x = \"{key}\"\n")).unwrap();
    let out = riskgrep(dir.path())
        .args(["scan", "a\nb.env", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["targets"][0]["target"], "a\nb.env");
}

/// `riskgrep scan --format json` of `arg` from `cwd`, with the ceiling above
/// `top` so the repository search can reach every root under it: the
/// target's `secret` score and `path_allowlisted` field.
fn secret_from(top: &Path, cwd: &Path, args: &[&str]) -> (f64, bool) {
    let out = riskgrep(cwd)
        .env("GIT_CEILING_DIRECTORIES", top.parent().unwrap())
        .args(["scan", "--format", "json", "--no-cache"])
        .args(args)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let t = &v["targets"][0];
    (
        t["scores"]["secret"].as_f64().unwrap(),
        t["path_allowlisted"].as_bool().unwrap_or(false),
    )
}

#[test]
fn the_working_directory_does_not_change_a_files_result() {
    let top = tempfile::tempdir().unwrap();
    let top = fs::canonicalize(top.path()).unwrap();
    let line = format!("{}\n", synth::fake_secret("generic_api_key_assignment", 5));
    // A repository whose vendored tree is allowlisted, and a tree outside
    // any repository whose parents' names are.
    let tree = top.join("tree");
    fs::create_dir_all(tree.join(".git")).unwrap();
    let vendored = tree.join("node_modules/pkg/settings.ini");
    let app = tree.join("app/settings.ini");
    let loose = top.join("srv/lib/python3.13/app/settings.ini");
    for f in [&vendored, &app, &loose] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, &line).unwrap();
    }
    let cases: &[(&Path, &[&Path], (f64, bool))] = &[
        (
            &vendored,
            &[
                &tree,
                &tree.join("node_modules"),
                &tree.join("node_modules/pkg"),
                &top,
            ],
            (0.0, true),
        ),
        (&app, &[&tree, &tree.join("app"), &top], (80.0, false)),
        (
            &loose,
            &[
                &top,
                &top.join("srv/lib"),
                &top.join("srv/lib/python3.13/app"),
            ],
            (0.0, true),
        ),
    ];
    for (file, cwds, want) in cases {
        for cwd in *cwds {
            let rel = file.strip_prefix(cwd).unwrap_or(file);
            for arg in [file.to_str().unwrap(), rel.to_str().unwrap()] {
                assert_eq!(
                    secret_from(&top, cwd, &[arg]),
                    *want,
                    "{} from {}",
                    arg,
                    cwd.display()
                );
            }
        }
    }
    // With the allowlist off the converted rules read every one of them.
    for file in [&vendored, &app, &loose] {
        assert_eq!(
            secret_from(
                &top,
                &top,
                &["--path-allowlist", "off", file.to_str().unwrap()]
            ),
            (80.0, false)
        );
    }
}

#[test]
fn text_output_says_when_the_path_allowlist_applied() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    let key = synth::fake_secret("generic_api_key_assignment", 5);
    let value = key.split('"').nth(1).unwrap().to_string();
    // Found by a rule that ignores the allowlist, on an allowlisted path.
    fs::write(
        dir.path().join("config.svg"),
        format!("<Config>\n  <ApiKey>{value}</ApiKey>\n</Config>\n"),
    )
    .unwrap();
    fs::write(dir.path().join("yarn.lock"), format!("{key}\n")).unwrap();
    riskgrep(dir.path())
        .args(["scan", "--no-cache", "config.svg", "yarn.lock"])
        .assert()
        .stdout(predicate::str::contains("(path allowlist applied)"))
        .stdout(predicate::str::contains("2 under a path allowlist"))
        .stdout(predicate::str::contains(&value).not());
}
