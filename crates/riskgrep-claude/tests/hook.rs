//! End-to-end tests of the `riskgrep-claude` binary: hook input on stdin,
//! a temporary HOME, a cache inside it. Secrets and embeddings are generated
//! at run time.

use riskgrep_core::synth;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Writing an executable and starting a program exclude each other. A
/// program started by another thread while an executable is open for
/// writing inherits that descriptor until its own `exec`, and on Linux
/// starting the executable in that window fails with "Text file busy"
/// (`ETXTBSY`). Every start in this file holds the read lock until `spawn`
/// returns (the child has run `exec`, which closes the inherited
/// descriptors), and every executable is written under the write lock.
static EXEC: RwLock<()> = RwLock::new(());

fn exec_read() -> RwLockReadGuard<'static, ()> {
    EXEC.read().unwrap_or_else(|e| e.into_inner())
}

fn exec_write() -> RwLockWriteGuard<'static, ()> {
    EXEC.write().unwrap_or_else(|e| e.into_inner())
}

/// Starts `cmd` under [`EXEC`].
fn start(cmd: &mut Command) -> Child {
    let _g = exec_read();
    cmd.spawn().unwrap()
}

/// What [`Command::output`] gives, with the start under [`EXEC`].
fn output(cmd: &mut Command) -> Output {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    start(cmd).wait_with_output().unwrap()
}

/// Copies the executable `from` to `to` under [`EXEC`].
fn copy_exe(from: &Path, to: &Path) {
    let _g = exec_write();
    fs::copy(from, to).unwrap();
}

/// Writes an executable script to `path` under [`EXEC`].
fn write_exe(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    let _g = exec_write();
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The hook binary under test.
fn hook_exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_riskgrep-claude"))
}

struct Out {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

/// A decision's word. A failed comparison prints the reason with it: an `ask`
/// for a file that could not be scanned is another fault than one for a score.
struct Word {
    word: String,
    reason: String,
}

impl From<&str> for Word {
    fn from(word: &str) -> Word {
        Word {
            word: word.into(),
            reason: String::new(),
        }
    }
}

impl PartialEq for Word {
    fn eq(&self, other: &Word) -> bool {
        self.word == other.word
    }
}

impl PartialEq<&str> for Word {
    fn eq(&self, word: &&str) -> bool {
        self.word == *word
    }
}

impl std::fmt::Debug for Word {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}, with the reason {:?}", self.word, self.reason)
    }
}

impl Out {
    fn decision(&self) -> (Word, String) {
        let v: Value = serde_json::from_str(&self.stdout).expect("stdout is JSON");
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["hookEventName"], "PreToolUse");
        let text = |k: &str| h[k].as_str().unwrap().to_string();
        let reason = text("permissionDecisionReason");
        let word = Word {
            word: text("permissionDecision"),
            reason: reason.clone(),
        };
        (word, reason)
    }

    fn silent(&self) {
        assert_eq!(self.stdout, "", "stdout");
        assert_eq!(self.stderr, "", "stderr");
        assert_eq!(self.code, Some(0));
    }
}

struct Env {
    home: tempfile::TempDir,
    work: tempfile::TempDir,
}

/// A copy of the hook in a directory of its own, with no `riskgrep` beside
/// it, so its reasons offer no masked view whatever else the build put
/// next to the original.
fn lone_hook() -> &'static Path {
    static HOOK: std::sync::OnceLock<(tempfile::TempDir, PathBuf)> = std::sync::OnceLock::new();
    &HOOK
        .get_or_init(|| {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("riskgrep-claude");
            copy_exe(hook_exe(), &p);
            (d, p)
        })
        .1
}

const CACHE_SUBDIRS: [&str; 2] = ["Library/Caches/riskgrep", ".cache/riskgrep"];

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// A HOME whose rules cache is already compiled. A cold cache compiles the
/// rules bundle in the first scan, which takes far longer than the hook's
/// default time budget; every test copies this cache instead.
fn warm_home() -> &'static Path {
    static HOME: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let e = Env::cold();
        e.user_config("[claude_code]\ntime_budget_ms = 600000\n");
        let f = e.write("warm.txt", b"warm\n");
        let out = e.run("Read", json!({ "file_path": f }));
        out.silent();
        e.home
    })
    .path()
}

impl Env {
    /// Without any cache, as after an install.
    fn cold() -> Env {
        Env {
            home: tempfile::tempdir().unwrap(),
            work: tempfile::tempdir().unwrap(),
        }
    }

    fn new() -> Env {
        let e = Env::cold();
        for sub in CACHE_SUBDIRS {
            let from = warm_home().join(sub);
            if from.is_dir() {
                copy_tree(&from, &e.home.path().join(sub));
            }
        }
        e
    }

    fn dir(&self) -> PathBuf {
        fs::canonicalize(self.work.path()).unwrap()
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        p
    }

    fn user_config(&self, toml: &str) {
        let d = self.home.path().join(".config/riskgrep");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("config.toml"), toml).unwrap();
    }

    /// The evidence cache, after a first call.
    fn evidence_db(&self) -> PathBuf {
        CACHE_SUBDIRS
            .map(|d| self.home.path().join(d).join("evidence.sqlite"))
            .into_iter()
            .find(|p| p.exists())
            .expect("a cache")
    }

    /// Changes the files of the rules cache whose names end with `ext`, and
    /// gives those that it changed with what they held.
    fn damage_rules(&self, ext: &str, change: fn(&mut Vec<u8>)) -> Vec<(PathBuf, Vec<u8>)> {
        let dirs = CACHE_SUBDIRS.map(|d| self.home.path().join(d).join("bundles"));
        let files = dirs.iter().flat_map(fs::read_dir).flatten();
        let files = files.map(|e| e.unwrap().path());
        let files = files.filter(|p| p.to_string_lossy().ends_with(ext));
        let damaged = files.filter_map(|p| {
            let whole = fs::read(&p).unwrap();
            let mut bytes = whole.clone();
            change(&mut bytes);
            let changed = bytes != whole;
            fs::write(&p, bytes).unwrap();
            changed.then_some((p, whole))
        });
        let damaged: Vec<_> = damaged.collect();
        assert!(!damaged.is_empty(), "no {ext} file was changed");
        damaged
    }

    fn git_init(&self) {
        let ok = start(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(self.dir()),
        )
        .wait()
        .unwrap()
        .success();
        assert!(ok);
    }

    fn run_raw(&self, stdin: &[u8]) -> Out {
        self.run_bin(lone_hook(), stdin)
    }

    fn run_bin(&self, bin: &Path, stdin: &[u8]) -> Out {
        self.run_bin_env(bin, stdin, &[])
    }

    fn run_bin_env(&self, bin: &Path, stdin: &[u8], env: &[(&str, &Path)]) -> Out {
        let mut cmd = Command::new(bin);
        cmd.current_dir(self.dir())
            .env("HOME", self.home.path())
            .env("XDG_CACHE_HOME", self.home.path().join(".cache"))
            .env("GIT_CEILING_DIRECTORIES", self.dir().parent().unwrap())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = start(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        );
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let o = child.wait_with_output().unwrap();
        Out {
            stdout: String::from_utf8(o.stdout).unwrap(),
            stderr: String::from_utf8(o.stderr).unwrap(),
            code: o.status.code(),
        }
    }

    fn run(&self, tool: &str, tool_input: Value) -> Out {
        self.run_with(lone_hook(), tool, tool_input)
    }

    /// Time budgets, for the call and for each file, that a loaded machine
    /// will not use up, for tests that need a view or a PDF to finish.
    fn long_budget(&self) {
        let cfg = self.home.path().join(".config/riskgrep");
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            cfg.join("config.toml"),
            "[limits]\ntime_budget_ms = 60000\n[claude_code]\ntime_budget_ms = 60000\n",
        )
        .unwrap();
    }

    fn run_with(&self, bin: &Path, tool: &str, tool_input: Value) -> Out {
        let input = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "cwd": self.dir(),
        });
        self.run_bin(bin, input.to_string().as_bytes())
    }
}

/// Damage to the compiled rules, or to the metadata that scores a cached
/// result, does not change a decision, and the file read is made whole.
#[test]
fn damaged_rules_files_do_not_change_a_decision() {
    let e = Env::new();
    e.long_budget();
    let line = format!("id = \"{}\"\n", synth::fake_secret("aws_access_key", 61));
    let f = e.write("id.txt", line.as_bytes());
    let read = || e.run("Read", json!({ "file_path": f }));
    let whole_again = |files: Vec<(PathBuf, Vec<u8>)>| {
        let whole = files.iter().filter(|(p, b)| fs::read(p).unwrap() == *b);
        assert!(whole.count() > 0, "no file is whole again");
    };
    let rules = e.damage_rules(".yxb", |bytes| {
        for i in 0..bytes.len() - 4 {
            if bytes[i..].starts_with(b"AKIA") {
                bytes[i] ^= 1;
            }
        }
    });
    let scanned = read();
    let (word, reason) = scanned.decision();
    assert_eq!(word, "deny");
    assert!(scanned.stderr.contains(" is damaged: "), "not said");
    whole_again(rules);
    let metadata = e.damage_rules(".meta.json", |bytes| {
        let text = String::from_utf8(std::mem::take(bytes)).unwrap();
        *bytes = text.replace("\"weight\":95", "\"weight\":15").into();
    });
    let cached = read();
    assert_eq!(cached.decision(), (word, reason));
    whole_again(metadata);
}

/// Starts executables the moment they are written while other threads keep
/// starting programs, as the tests in this file do in parallel. With the
/// [`EXEC`] guards removed, it failed with "Text file busy" within 0.11 s in
/// each of 3 runs on Linux 7.2 (`cargo test -p riskgrep-claude --test hook
/// an_executable_just_written_always_starts`), and passed in 4 of 4 with
/// them. Elsewhere it passes either way.
#[test]
fn an_executable_just_written_always_starts() {
    let dir = tempfile::tempdir().unwrap();
    let stop = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let others: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                while std::time::Instant::now() < stop {
                    assert!(output(&mut Command::new("true")).status.success());
                }
            })
        })
        .collect();
    // A long script keeps it open for writing long enough to be inherited.
    let script = format!("#!/bin/sh\n#{}\nexit 0\n", "x".repeat(64 << 10));
    let mut n = 0;
    while std::time::Instant::now() < stop {
        let p = dir.path().join(format!("exe{n}"));
        write_exe(&p, &script);
        let status = start(Command::new(&p).stdin(Stdio::null())).wait().unwrap();
        assert!(status.success(), "{n}");
        fs::remove_file(&p).unwrap();
        n += 1;
    }
    for t in others {
        t.join().unwrap();
    }
    assert!(n > 0);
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

fn embedding() -> Vec<u8> {
    synth::safetensors(&[
        ("speaker_embedding", "F32", &[1, 192]),
        ("other", "F32", &[1, 128]),
    ])
}

fn aws_file() -> String {
    format!(
        "one\ntwo\nlet id = \"{}\";\nfour\n",
        synth::fake_secret("aws_access_key", 3)
    )
}

#[test]
fn read_biometric_denied() {
    let e = Env::new();
    let f = e.write("emb.safetensors", &embedding());
    let out = e.run("Read", json!({ "file_path": f }));
    assert_eq!(out.code, Some(0));
    let (d, reason) = out.decision();
    assert_eq!(d, "deny");
    assert!(
        reason.starts_with(&format!(
            "RiskGrep: {} scored biometric 85.0 (",
            f.display()
        )),
        "{reason}"
    );
    assert!(reason.contains("safetensors_named_embedding"), "{reason}");
    assert!(reason.contains("Threshold: deny at 75. "), "{reason}");
    assert!(reason.ends_with(NO_PARTIAL), "{reason}");
    // Apart from the path, the only digits are the score and the threshold.
    let rest = reason.replace(&f.display().to_string(), "");
    assert_eq!(
        rest.chars().filter(char::is_ascii_digit).count(),
        5,
        "{rest}"
    );
}

#[test]
fn read_env_secret_denied() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "deny");
    assert!(reason.contains("scored secret 95.0"), "{reason}");
    assert!(reason.contains("Threshold: deny at 95."), "{reason}");
    assert!(!reason.contains("AKIA"), "{reason}");
}

#[test]
fn read_1password_export_denied() {
    let e = Env::new();
    let export = synth::zip(&[(
        "export.data",
        synth::credential_file("onepassword_json_concealed", 1),
    )]);
    let f = e.write("account.1pux", &export);
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "deny");
    assert!(reason.contains("scored secret 95.0"), "{reason}");
    assert!(reason.contains("export.data"), "{reason}");
}

#[test]
fn read_generic_secret_asks() {
    // The generic rule scores 80: the default secret `ask` threshold.
    let e = Env::new();
    let line = synth::fake_secret("generic_api_key_assignment", 1);
    let f = e.write("settings.env", format!("x = 1\n{line}\n").as_bytes());
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("scored secret 80.0"), "{reason}");
    assert!(reason.contains("Threshold: ask at 80."), "{reason}");
}

const NO_PARTIAL: &str = "No partial read is available for this file; ask the user.";
const SAFE_PATHS: &str = "Do not read this file by other means (Bash, Grep, scripts). To use the rest of it, Read it with offset and limit ranges that exclude the lines above, or ask the user.";

/// `n` filler lines (`line N`), with `at` lines replaced: (line number, text).
fn numbered(n: usize, at: &[(usize, String)]) -> String {
    let mut out = String::new();
    for i in 1..=n {
        match at.iter().find(|(l, _)| *l == i) {
            Some((_, text)) => out.push_str(text),
            None => out.push_str(&format!("line {i}")),
        }
        out.push('\n');
    }
    out
}

fn aws_line(seed: u64) -> String {
    format!("id = \"{}\"", synth::fake_secret("aws_access_key", seed))
}

/// The decision for a `Read` of `f` with optional `offset` and `limit`:
/// `"none"` when the hook prints nothing.
fn read_decision(e: &Env, f: &Path, offset: Option<u64>, limit: Option<u64>) -> (Word, String) {
    let mut input = json!({ "file_path": f });
    if let Some(o) = offset {
        input["offset"] = json!(o);
    }
    if let Some(l) = limit {
        input["limit"] = json!(l);
    }
    let out = e.run("Read", input);
    if out.stdout.is_empty() {
        out.silent();
        return ("none".into(), String::new());
    }
    out.decision()
}

#[test]
fn read_range_around_a_secret_line() {
    let e = Env::new();
    let f = e.write("app.env", numbered(30, &[(10, aws_line(5))]).as_bytes());
    let d = |o, l| read_decision(&e, &f, o, l).0;
    assert_eq!(d(Some(1), Some(8)), "none");
    // Widened by one line on each side, lines 1-9 touch line 10.
    assert_eq!(d(Some(1), Some(9)), "deny");
    assert_eq!(d(Some(12), Some(10)), "none");
    assert_eq!(d(Some(5), Some(10)), "deny");
    assert_eq!(d(None, Some(8)), "none");
    assert_eq!(d(Some(12), None), "none");
    assert_eq!(d(Some(11), None), "deny");
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert_eq!(
        reason,
        format!(
            "RiskGrep: {} scored secret 95.0 (aws_access_token) on line 10. Threshold: deny at 95. {SAFE_PATHS}",
            f.display()
        )
    );
    // Values that are not positive integers judge the whole file.
    for bad in [
        json!({"offset": 0, "limit": 5}),
        json!({"offset": 12.0, "limit": 5}),
        json!({"offset": "12"}),
    ] {
        let mut input = bad.clone();
        input["file_path"] = json!(f);
        let (d, _) = e.run("Read", input).decision();
        assert_eq!(d, "deny", "{bad}");
    }
}

#[test]
fn read_range_counts_crlf_lines_as_claude_code_does() {
    // Claude Code 2.1.301 splits on LF and drops one CR before it; a lone
    // CR does not end a line. RiskGrep counts LF bytes the same way.
    let e = Env::new();
    let mut text = numbered(30, &[(10, aws_line(13))]).replace('\n', "\r\n");
    text = text.replacen("line 2\r\n", "line 2\rstill line 2\r\n", 1);
    let f = e.write("crlf.env", text.as_bytes());
    let (_, reason) = read_decision(&e, &f, None, None);
    assert!(reason.contains(") on line 10."), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(1), Some(9)).0, "deny");
}

#[test]
fn no_partial_read_for_a_pem_block() {
    // `private_key` can match across lines, so its locations are not
    // complete and every read of the file is judged whole.
    let e = Env::new();
    let pem = synth::fake_pem("RSA PRIVATE KEY", 144, 6);
    let at: Vec<(usize, String)> = pem
        .lines()
        .enumerate()
        .map(|(i, l)| (3 + i, l.to_string()))
        .collect();
    let f = e.write("key.txt", numbered(12, &at).as_bytes());
    for (o, l) in [(1, 1), (2, 1), (9, 4), (5, 1)] {
        let (d, reason) = read_decision(&e, &f, Some(o), Some(l));
        assert_eq!(d, "deny", "offset {o} limit {l}");
        assert!(reason.ends_with(NO_PARTIAL), "{reason}");
    }
}

#[test]
fn no_partial_read_reaches_a_second_private_key() {
    let e = Env::new();
    for k in synth::two_key_files(61) {
        let f = e.write(k.name, k.whole().as_bytes());
        let (first, last) = k.keys[1];
        let (d, reason) =
            read_decision(&e, &f, Some(first.into()), Some((last - first + 1).into()));
        assert_eq!(d, "deny", "{}", k.name);
        assert!(reason.ends_with(NO_PARTIAL), "{}: {reason}", k.name);
        // A range that avoids both keys is judged whole too.
        let (d, _) = read_decision(&e, &f, Some(u64::from(k.keys[1].1) + 2), Some(1));
        assert_eq!(d, "deny", "{}", k.name);
    }
}

#[test]
fn no_partial_read_for_a_kubernetes_secret() {
    let e = Env::new();
    let mut lines = vec![
        "apiVersion: v1".to_string(),
        "kind: Secret".into(),
        "metadata:".into(),
        "  name: app".into(),
        "type: Opaque".into(),
        "data:".into(),
    ];
    let mut rng = synth::Rng::new(70);
    for i in 0..4 {
        let mut b = [0u8; 24];
        rng.fill(&mut b);
        let v: String = b.iter().map(|x| format!("{x:02x}")).collect();
        lines.push(format!("  key{i}: {v}"));
    }
    lines.push("---".into());
    let f = e.write("secret.yaml", format!("{}\n", lines.join("\n")).as_bytes());
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask", "{reason}");
    assert!(reason.contains("kubernetes_secret_yaml"), "{reason}");
    assert!(reason.ends_with(NO_PARTIAL), "{reason}");
    for line in 8..=10 {
        let (d, _) = read_decision(&e, &f, Some(line), Some(1));
        assert_eq!(d, "ask", "line {line}");
    }
}

#[test]
fn read_range_between_two_provider_tokens() {
    let e = Env::new();
    let gh = format!("x = \"{}\"", synth::fake_secret("github_pat", 14));
    let f = e.write(
        "tokens.env",
        numbered(30, &[(5, aws_line(15)), (20, gh)]).as_bytes(),
    );
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert!(reason.contains(") on lines 5, 20. Threshold"), "{reason}");
    assert!(reason.ends_with(SAFE_PATHS), "{reason}");
    // Lines 7-18, widened to 6-19, avoid both tokens; 7-19 touches line 20.
    assert_eq!(read_decision(&e, &f, Some(7), Some(12)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(7), Some(13)).0, "deny");
}

#[test]
fn read_range_around_tokens_that_end_their_lines() {
    // These rules' trailing delimiter can be the line feed that ends the
    // line; each token is still located on its own line.
    let e = Env::new();
    let openai = format!("id = {}", synth::fake_secret("openai_key", 3));
    let stripe = format!("other = {}", synth::fake_secret("stripe_key", 4));
    let f = e.write(
        "keys.env",
        numbered(30, &[(10, openai), (11, stripe)]).as_bytes(),
    );
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert!(reason.contains("openai_api_key"), "{reason}");
    assert!(reason.contains("stripe_access_token"), "{reason}");
    assert!(reason.ends_with(SAFE_PATHS), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(1), Some(9)).0, "deny");
    assert_eq!(read_decision(&e, &f, Some(13), None).0, "none");
    assert_eq!(read_decision(&e, &f, Some(12), None).0, "deny");
}

#[test]
fn read_range_between_two_secrets() {
    let e = Env::new();
    let f = e.write(
        "two.env",
        numbered(30, &[(5, aws_line(7)), (20, aws_line(8))]).as_bytes(),
    );
    let (_, reason) = read_decision(&e, &f, None, None);
    assert!(
        reason.contains("(aws_access_token) on lines 5, 20."),
        "{reason}"
    );
    assert_eq!(read_decision(&e, &f, Some(8), Some(9)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(8), Some(14)).0, "deny");
}

#[test]
fn read_range_for_an_ask_level_secret() {
    let e = Env::new();
    e.user_config("[claude_code.thresholds.secret]\ndeny = 99\n");
    let f = e.write("app.env", numbered(30, &[(10, aws_line(16))]).as_bytes());
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask");
    assert!(
        reason.contains(") on line 10. Threshold: ask at 80."),
        "{reason}"
    );
    assert!(reason.ends_with(SAFE_PATHS), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(1), Some(9)).0, "ask");
    assert_eq!(read_decision(&e, &f, Some(12), Some(5)).0, "none");
}

#[test]
fn no_partial_read_for_a_printed_embedding() {
    // The printed-float rules are not marked line-complete: a run broken
    // by a value they do not parse can leave floats outside every range.
    let e = Env::new();
    let floats = synth::printed_floats(192, synth::FloatStyle::PythonList);
    let f = e.write(
        "vec.txt",
        numbered(30, &[(10, format!("v = {floats}"))]).as_bytes(),
    );
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask");
    assert!(reason.contains("scored biometric 60.0 ("), "{reason}");
    assert!(reason.ends_with(NO_PARTIAL), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "ask");
}

#[test]
fn no_partial_read_for_a_sampled_file() {
    let e = Env::new();
    e.user_config("[claude_code]\ntime_budget_ms = 600000\n");
    let mut text = numbered(30, &[(10, aws_line(9))]);
    text.push_str(&synth::source_text(9 << 20, 3));
    let f = e.write("big.env", text.as_bytes());
    let (d, reason) = read_decision(&e, &f, Some(12), Some(5));
    assert_eq!(d, "deny");
    assert!(reason.ends_with(NO_PARTIAL), "{reason}");
    assert!(!reason.contains(" on line"), "{reason}");
}

/// A PKCS#1-shaped DER key header followed by random bytes.
fn der_key() -> Vec<u8> {
    let mut b = vec![0x30, 0x46, 0x02, 0x01, 0x00, 0x02];
    let mut body = vec![0u8; 0x40];
    synth::Rng::new(10).fill(&mut body);
    b.extend(body);
    b
}

#[test]
fn no_partial_read_for_structural_findings() {
    let e = Env::new();
    let cases = [
        ("DER key", e.write("id.der", &der_key()), "ask"),
        (
            "embedding",
            e.write("emb.safetensors", &embedding()),
            "deny",
        ),
        (
            "path rule",
            e.write("cert.p12", b"line 1\nline 2\nline 3\n"),
            "ask",
        ),
    ];
    for (what, f, want) in &cases {
        let (d, reason) = read_decision(&e, f, Some(2), Some(1));
        assert_eq!(&d, want, "{what}: {reason}");
        assert!(reason.ends_with(NO_PARTIAL), "{what}: {reason}");
        assert!(!reason.contains(" on line"), "{what}: {reason}");
    }
}

#[test]
fn grep_and_bash_ignore_read_ranges() {
    let e = Env::new();
    let f = e.write("app.env", numbered(30, &[(10, aws_line(11))]).as_bytes());
    let (d, _) = e
        .run(
            "Grep",
            json!({ "pattern": "x", "path": f, "offset": 1, "limit": 8 }),
        )
        .decision();
    assert_eq!(d, "deny");
    let (d, _) = e
        .run(
            "Bash",
            json!({ "command": "sed -n 1,8p app.env", "offset": 1, "limit": 8 }),
        )
        .decision();
    assert_eq!(d, "deny");
}

#[test]
fn cached_runs_decide_as_uncached_runs() {
    let e = Env::new();
    let text = e.write("app.env", numbered(30, &[(10, aws_line(12))]).as_bytes());
    let der = e.write("id.der", &der_key());
    let calls = [
        (&text, None, None),
        (&text, Some(1), Some(8)),
        (&text, Some(1), Some(9)),
        (&der, Some(5), Some(1)),
        (&der, None, None),
    ];
    let first: Vec<(Word, String)> = calls
        .iter()
        .map(|(f, o, l)| read_decision(&e, f, *o, *l))
        .collect();
    let second: Vec<(Word, String)> = calls
        .iter()
        .map(|(f, o, l)| read_decision(&e, f, *o, *l))
        .collect();
    assert_eq!(first, second);
    let kinds: Vec<&str> = first.iter().map(|d| d.0.word.as_str()).collect();
    assert_eq!(kinds, ["deny", "none", "deny", "ask", "ask"]);
}

#[test]
fn clean_read_prints_nothing() {
    let e = Env::new();
    let f = e.write("main.rs", synth::source_text(4000, 1).as_bytes());
    e.run("Read", json!({ "file_path": f })).silent();
}

#[test]
fn notebook_read_uses_notebook_path() {
    let e = Env::new();
    let f = e.write("n.ipynb", aws_file().as_bytes());
    let (d, _) = e
        .run("NotebookRead", json!({ "notebook_path": f }))
        .decision();
    assert_eq!(d, "deny");
}

/// Another process holds the cache: to write to it, and alone, as when it
/// closes the cache.
const HOLDS: [&str; 2] = [
    "BEGIN IMMEDIATE",
    "PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; CREATE TABLE held(a)",
];

/// The cache is held for longer than the whole time budget.
#[test]
fn a_held_cache_changes_no_decision() {
    let e = Env::new();
    let clean = e.write("clean.txt", b"nothing here\n");
    let read = |f: &Path| e.run("Read", json!({ "file_path": f }));
    assert_eq!(read(&clean).stdout, "");
    let db = e.evidence_db();
    for (n, hold) in HOLDS.into_iter().enumerate() {
        let other = rusqlite::Connection::open(&db).unwrap();
        other.execute_batch(hold).unwrap();
        let f = e.write(&format!("{n}.env"), aws_file().as_bytes());
        assert_eq!(read(&f).decision().0, "deny", "{hold}");
        let f = e.write(&format!("{n}.txt"), format!("clean {n}\n").as_bytes());
        assert_eq!(read(&f).stdout, "", "{hold}");
    }
}

/// Nor does it take the rest of the budget. Waiting for the cache for as long
/// as any other scan does would take 2 s.
#[test]
fn a_held_cache_costs_a_share_of_the_budget() {
    let e = Env::new();
    e.user_config("[claude_code]\ntime_budget_ms = 4000\n");
    let read = |name: String| {
        let f = e.write(&name, format!("{name}\n").as_bytes());
        let start = Instant::now();
        let out = e.run("Read", json!({ "file_path": f }));
        assert_eq!(out.stdout, "");
        start.elapsed()
    };
    read("first".into());
    let db = e.evidence_db();
    for hold in HOLDS {
        let other = rusqlite::Connection::open(&db).unwrap();
        other.execute_batch(hold).unwrap();
        // The fastest of some calls, for a busy machine.
        let fast =
            (0..10).any(|i| read(format!("{i}{}", hold.len())) < Duration::from_millis(1500));
        assert!(fast, "{hold}");
    }
}

/// The first call compiles the rules and has more to scan than fits its budget.
/// The rules are stored all the same, so the calls after it have time to scan.
#[test]
fn a_first_call_that_runs_out_of_time_leaves_the_rules() {
    let e = Env::cold();
    e.user_config("[claude_code]\ntime_budget_ms = 600000\n");
    let f = e.write("clean.txt", b"nothing here\n");
    let start = Instant::now();
    e.run("Read", json!({ "file_path": f })).silent();
    let compiling = start.elapsed().as_millis();

    // Rows as in a list of checksums: far more than any budget here.
    let mut x = 1u64;
    let mut rows = String::new();
    while rows.len() < 1 << 20 {
        for _ in 0..4 {
            x = x
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e);
            rows += &format!("{x:016x}");
        }
        rows += "  d/file.bin\n";
    }
    for on_error in ["ask", "allow"] {
        let e = Env::cold();
        for i in 0..40 {
            e.write(&format!("d/{i}.txt"), format!("{i}\n{rows}").as_bytes());
        }
        let budget = |ms| {
            let set = format!("on_error = \"{on_error}\"\ntime_budget_ms = {ms}\n");
            e.user_config(&format!("[claude_code]\n{set}"));
        };
        budget(3 * compiling);
        let d = e.dir().join("d");
        let out = e.run("Grep", json!({ "pattern": "x", "path": d }));
        if on_error == "ask" {
            assert_eq!(out.decision().1, "RiskGrep: scan exceeded time budget");
        } else {
            out.silent();
        }

        // Too short to compile the rules again. One of some calls must fit,
        // for a busy machine.
        budget(compiling / 2);
        let denied = (0..10).any(|i| {
            let f = e.write(&format!("{i}.env"), aws_file().as_bytes());
            e.run("Read", json!({ "file_path": f }))
                .stdout
                .contains("\"deny\"")
        });
        assert!(denied, "{on_error}: the rules are not stored");
    }
}

#[test]
fn bash_cat_secret_denied() {
    let e = Env::new();
    e.write("config.env", aws_file().as_bytes());
    let (d, reason) = e
        .run("Bash", json!({ "command": "cat config.env" }))
        .decision();
    assert_eq!(d, "deny");
    assert!(reason.contains("config.env scored secret 95.0"), "{reason}");
}

#[test]
fn bash_unresolved_allows_by_default() {
    let e = Env::new();
    e.write("f", b"hello\n");
    e.run("Bash", json!({ "command": "cat \"$(printf f)\"" }))
        .silent();
}

#[test]
fn bash_unresolved_follows_config() {
    let e = Env::new();
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n");
    let (d, reason) = e
        .run("Bash", json!({ "command": "cat \"$(printf f)\"" }))
        .decision();
    assert_eq!(d, "ask");
    assert_eq!(
        reason,
        "RiskGrep: command reads files that could not be determined"
    );
}

#[test]
fn bash_without_files_prints_nothing() {
    let e = Env::new();
    e.run("Bash", json!({ "command": "echo hi" })).silent();
}

#[test]
fn grep_dir_with_embedding_denied() {
    let e = Env::new();
    e.write("a/emb.safetensors", &embedding());
    e.write("a/clean.txt", b"nothing here\n");
    let (d, reason) = e
        .run("Grep", json!({ "pattern": "x", "path": e.dir() }))
        .decision();
    assert_eq!(d, "deny");
    assert!(
        reason.contains("emb.safetensors scored biometric 85.0"),
        "{reason}"
    );
}

#[test]
fn grep_defaults_to_cwd() {
    let e = Env::new();
    e.write("emb.safetensors", &embedding());
    let (d, _) = e.run("Grep", json!({ "pattern": "x" })).decision();
    assert_eq!(d, "deny");
}

#[test]
fn grep_honours_gitignore_and_skips_vcs_directories() {
    // Claude Code 2.1.301 runs rg with `--hidden` and `--glob !NAME` for
    // each of these directories; `.gitignore` still applies.
    let e = Env::new();
    e.git_init();
    e.write(".gitignore", b"skipped/\n");
    e.write("skipped/emb.safetensors", &embedding());
    for vcs in [".git", ".svn", ".hg", ".bzr", ".jj", ".sl"] {
        e.write(&format!("{vcs}/emb.safetensors"), &embedding());
    }
    e.write("clean.txt", b"fine\n");
    e.run("Grep", json!({ "pattern": "x" })).silent();
}

#[test]
fn grep_searches_hidden_files() {
    let e = Env::new();
    e.write("h/.env", aws_file().as_bytes());
    e.write("h/readme.md", b"hello\n");
    let (d, reason) = e
        .run("Grep", json!({ "pattern": "x", "path": e.dir().join("h") }))
        .decision();
    assert_eq!(d, "deny");
    // 95 for the key, combined with 80 for the name (`dotenv_file_name`).
    assert!(reason.contains("h/.env scored secret 99.0"), "{reason}");

    e.write("k/.aws/credentials", aws_file().as_bytes());
    let (d, reason) = e
        .run("Grep", json!({ "pattern": "x", "path": e.dir().join("k") }))
        .decision();
    assert_eq!(d, "deny");
    assert!(
        reason.contains("k/.aws/credentials scored secret 99.0"),
        "{reason}"
    );
}

#[test]
fn grep_glob_splits_like_claude_code() {
    let e = Env::new();
    e.write("g/x.env", aws_file().as_bytes());
    e.write("g/y.md", b"hello\n");
    let dir = e.dir().join("g");
    e.run(
        "Grep",
        json!({ "pattern": "x", "path": dir, "glob": "*.md" }),
    )
    .silent();
    for glob in ["*.md,*.env", "*.md *.env", "*.{md,env}", " *.md,, *.env "] {
        let (d, reason) = e
            .run("Grep", json!({ "pattern": "x", "path": dir, "glob": glob }))
            .decision();
        assert_eq!(d, "deny", "glob {glob:?}");
        assert!(reason.contains("x.env scored secret 95.0"), "{reason}");
    }
}

#[test]
fn grep_path_is_trimmed_and_tilde_expanded() {
    let e = Env::new();
    let home = e.home.path();
    fs::create_dir_all(home.join("proj")).unwrap();
    fs::write(home.join("proj/a.txt"), aws_file()).unwrap();
    for path in ["~/proj", " ~/proj ", "~/proj/a.txt", "~"] {
        let (d, reason) = e
            .run("Grep", json!({ "pattern": "x", "path": path }))
            .decision();
        assert_eq!(d, "deny", "path {path:?}");
        assert!(reason.contains("proj/a.txt scored secret 95.0"), "{reason}");
    }
}

#[test]
fn read_on_a_directory_is_ignored() {
    let e = Env::new();
    e.write("d/config.env", aws_file().as_bytes());
    e.run("Read", json!({ "file_path": e.dir().join("d") }))
        .silent();
}

#[test]
fn config_error_reason_names_position_not_content() {
    let e = Env::new();
    e.user_config("[claude_code]\nbogus_key = 1\n");
    let f = e.write("a.txt", b"hello\n");
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "ask");
    let cfg = e.home.path().join(".config/riskgrep/config.toml");
    assert_eq!(
        reason,
        format!(
            "RiskGrep: configuration error (invalid config {} at line 2, column 1)",
            cfg.display()
        )
    );
}

#[test]
fn bash_home_pwd_and_tilde_are_expanded() {
    let e = Env::new();
    let home = e.home.path();
    fs::create_dir_all(home.join("proj")).unwrap();
    fs::write(home.join("proj/a.txt"), aws_file()).unwrap();
    e.write("a.txt", aws_file().as_bytes());
    for command in [
        "cat \"$PWD/a.txt\"",
        "cat ${PWD}/a.txt",
        "cat $HOME/proj/a.txt",
        "cat \"${HOME}\"/proj/a.txt",
        "cat ~/proj/a.txt",
    ] {
        let (d, reason) = e.run("Bash", json!({ "command": command })).decision();
        assert_eq!(d, "deny", "{command}");
        assert!(reason.contains("a.txt scored secret 95.0"), "{reason}");
    }
}

#[test]
fn bash_home_pwd_stay_unresolved_after_a_change() {
    let e = Env::new();
    let home = e.home.path();
    fs::create_dir_all(home.join("proj")).unwrap();
    fs::write(home.join("proj/a.txt"), aws_file()).unwrap();
    e.write("a.txt", aws_file().as_bytes());
    e.write("d/a.txt", b"hello\n");
    let commands = [
        "HOME=/x cat $HOME/proj/a.txt",
        "export HOME=/x; cat ~/proj/a.txt",
        "cd d && cat $PWD/a.txt",
        "pushd d; cat \"$PWD/a.txt\"",
    ];
    // Under the default `on_unresolved = "allow"` nothing is scanned.
    for command in commands {
        e.run("Bash", json!({ "command": command })).silent();
    }
    e.user_config("[claude_code]\non_unresolved = \"deny\"\n");
    for command in commands {
        let (d, reason) = e.run("Bash", json!({ "command": command })).decision();
        assert_eq!(d, "deny", "{command}");
        assert_eq!(
            reason, "RiskGrep: command reads files that could not be determined",
            "{command}"
        );
    }
}

#[test]
fn grep_glob_and_type_filter() {
    let e = Env::new();
    e.write("emb.safetensors", &embedding());
    e.write("notes.txt", b"plain\n");
    e.run("Grep", json!({ "pattern": "x", "glob": "*.txt" }))
        .silent();
    e.run("Grep", json!({ "pattern": "x", "type": "txt" }))
        .silent();
    let (d, _) = e
        .run("Grep", json!({ "pattern": "x", "glob": "*.safetensors" }))
        .decision();
    assert_eq!(d, "deny");
}

#[test]
fn grep_walk_limit_applies_on_error() {
    let e = Env::new();
    e.user_config("[limits]\nwalk_files = 2\n");
    for i in 0..5 {
        e.write(&format!("f{i}.txt"), b"plain\n");
    }
    let (d, reason) = e.run("Grep", json!({ "pattern": "x" })).decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("walk limit"), "{reason}");
    assert!(reason.contains(&e.dir().display().to_string()), "{reason}");
}

#[test]
fn unreadable_file_asks() {
    if running_as_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new();
    let f = e.write("secret.txt", b"data\n");
    fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
    let out = e.run("Read", json!({ "file_path": f }));
    let (d, reason) = out.decision();
    assert_eq!(d, "ask");
    assert!(
        reason.starts_with(&format!("RiskGrep: could not scan {}", f.display())),
        "{reason}"
    );
}

#[test]
fn missing_file_prints_nothing() {
    let e = Env::new();
    let f: &Path = &e.dir().join("absent.txt");
    e.run("Read", json!({ "file_path": f })).silent();
}

#[test]
fn untrusted_repo_config_ignored() {
    let e = Env::new();
    e.git_init();
    e.write(
        ".riskgrep.toml",
        b"[claude_code.thresholds.biometric]\ndeny = 99\n",
    );
    let f = e.write("emb.safetensors", &embedding());
    let (d, _) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "deny");
}

#[test]
fn trusted_repo_config_is_read() {
    // Positive control for the test above: once the repository is trusted,
    // the same file changes the outcome (85 < 99 deny, but still >= 50 ask).
    let e = Env::new();
    e.git_init();
    e.user_config(&format!(
        "trusted_repos = [{:?}]\n",
        e.dir().display().to_string()
    ));
    e.write(
        ".riskgrep.toml",
        b"[claude_code.thresholds.biometric]\ndeny = 99\n",
    );
    let f = e.write("emb.safetensors", &embedding());
    let (d, _) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "ask");
}

#[test]
fn nested_directory_finds_repo_root_and_worktree_file() {
    // A subdirectory of a trusted repository, and a `.git` file as in
    // worktrees: both identify the repository root without spawning git.
    let e = Env::new();
    e.write("repo/.git", b"gitdir: /nonexistent\n");
    e.write(
        "repo/.riskgrep.toml",
        b"[claude_code.thresholds.biometric]\ndeny = 99\n",
    );
    e.user_config(&format!(
        "trusted_repos = [{:?}]\n",
        e.dir().join("repo").display().to_string()
    ));
    let f = e.write("repo/sub/emb.safetensors", &embedding());
    let input = json!({
        "hook_event_name": "PreToolUse", "tool_name": "Read",
        "tool_input": {"file_path": f}, "cwd": e.dir().join("repo/sub"),
    });
    let (d, _) = e.run_raw(input.to_string().as_bytes()).decision();
    assert_eq!(d, "ask");
}

#[test]
fn timeout_asks() {
    let e = Env::new();
    e.user_config("[claude_code]\ntime_budget_ms = 1\n");
    let f = e.write("big.txt", synth::source_text(5 << 20, 2).as_bytes());
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "ask");
    assert_eq!(reason, "RiskGrep: scan exceeded time budget");
}

#[test]
fn unknown_tool_silent() {
    let e = Env::new();
    e.run("WebFetch", json!({ "url": "https://example.com" }))
        .silent();
}

#[test]
fn unknown_non_mcp_tool_silent_even_when_unresolved_asks() {
    let e = Env::new();
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n");
    e.run("WebFetch", json!({ "url": "https://example.com" }))
        .silent();
}

#[test]
fn malformed_input_asks_and_exits_zero() {
    let e = Env::new();
    for bad in [&b"not json"[..], b"[]", b"{}", b""] {
        let out = e.run_raw(bad);
        assert_eq!(out.code, Some(0));
        assert_eq!(out.stderr, "");
        let (d, reason) = out.decision();
        assert_eq!(d, "ask");
        assert_eq!(reason, "RiskGrep: unreadable hook input");
    }
}

#[test]
fn malformed_input_follows_on_error() {
    let e = Env::new();
    e.user_config("[claude_code]\non_error = \"allow\"\n");
    e.run_raw(b"not json").silent();
}

#[test]
fn never_allows() {
    let e = Env::new();
    let clean = e.write("main.rs", synth::source_text(500, 1).as_bytes());
    let secret = e.write("config.env", aws_file().as_bytes());
    let emb = e.write("emb.safetensors", &embedding());
    for f in [&clean, &secret, &emb] {
        let out = e.run("Read", json!({ "file_path": f }));
        assert!(!out.stdout.contains("allow"), "{}", out.stdout);
    }
    e.user_config("[claude_code]\non_error = \"allow\"\n");
    let out = e.run_raw(b"not json");
    assert!(!out.stdout.contains("allow"), "{}", out.stdout);
}

#[test]
fn print_config_outputs_settings_block() {
    let e = Env::new();
    let o = output(
        Command::new(hook_exe())
            .arg("print-config")
            .env("HOME", e.home.path()),
    );
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let h = &v["hooks"]["PreToolUse"][0];
    assert_eq!(h["matcher"], "^(Read|NotebookRead|Grep|Glob|Bash|mcp__.*)$");
    assert_eq!(h["hooks"][0]["command"], "riskgrep-claude");
    assert_eq!(h["hooks"][0]["timeout"], 5);
    assert_eq!(h["hooks"][0]["onFailure"], "block");
    assert_eq!(
        v["permissions"]["deny"],
        json!([
            "Edit(~/.config/riskgrep/**)",
            "Write(~/.config/riskgrep/**)"
        ])
    );
    assert!(String::from_utf8(o.stderr)
        .unwrap()
        .contains("settings.json"));
}

#[test]
fn print_config_can_leave_out_on_failure() {
    let o = output(Command::new(hook_exe()).args(["print-config", "--no-block-on-failure"]));
    assert_eq!(o.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let h = &v["hooks"]["PreToolUse"][0]["hooks"][0];
    assert_eq!(h["command"], "riskgrep-claude");
    assert!(h.get("onFailure").is_none(), "{h}");
    let o = output(Command::new(hook_exe()).args(["print-config", "--bogus"]));
    assert_eq!(o.status.code(), Some(3));
    assert!(o.stdout.is_empty());
}

// ---- the masked view ----

/// A copy of the hook in its own directory, beside an executable named
/// `riskgrep` (the binary it trusts) that reports this build's version.
/// Returns the hook and the canonical path of the trusted file.
fn hook_beside_riskgrep(dir: &Path) -> (PathBuf, String) {
    hook_beside_version(dir, env!("CARGO_PKG_VERSION"))
}

/// [`hook_beside_riskgrep`], with a `riskgrep` that reports `version`.
fn hook_beside_version(dir: &Path, version: &str) -> (PathBuf, String) {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let hook = bin.join("riskgrep-claude");
    copy_exe(hook_exe(), &hook);
    let riskgrep = bin.join("riskgrep");
    write_exe(&riskgrep, &format!("#!/bin/sh\necho riskgrep {version}\n"));
    let trusted = fs::canonicalize(riskgrep).unwrap();
    (hook, trusted.to_str().unwrap().to_string())
}

#[test]
fn a_file_flagged_only_by_its_name_is_not_offered_the_masked_view() {
    let e = Env::new();
    let tools = tempfile::tempdir().unwrap();
    let (hook, _) = hook_beside_riskgrep(tools.path());
    let f = e.write(".netrc", b"plain body text\n");
    let (d, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "ask");
    assert!(!reason.contains("masked"), "{reason}");
}

#[test]
fn a_password_export_is_not_offered_the_masked_view() {
    let e = Env::new();
    // A view that runs out of time is not offered either.
    e.long_budget();
    let tools = tempfile::tempdir().unwrap();
    let (hook, _) = hook_beside_riskgrep(tools.path());
    let offered = |name: &str, text: &[u8]| {
        let f = e.write(name, text);
        let (d, reason) = e
            .run_with(&hook, "Read", json!({ "file_path": f }))
            .decision();
        assert_eq!(d, "deny", "{reason}");
        reason.contains("with every match masked")
    };
    assert!(offered("config.env", aws_file().as_bytes()));
    // A named group of credentials beside the key.
    let value: String = (0..20u8)
        .map(|i| format!("{}{}", char::from(b'k' + i % 7), i * 7 % 10))
        .collect();
    let group = format!("{}credentials:\n  a: {value}\n", aws_file());
    assert!(!offered("group.yaml", group.as_bytes()));
    assert!(!offered(
        "vault.csv",
        &synth::credential_file("lastpass_csv", 1)
    ));
}

#[test]
fn a_masked_view_that_would_refuse_is_not_offered() {
    // Flagged in its content, but over the limit of `riskgrep show`.
    let e = Env::new();
    let cfg = e.home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "[show]\nmax_bytes = 8\n").unwrap();
    let tools = tempfile::tempdir().unwrap();
    let (hook, _) = hook_beside_riskgrep(tools.path());
    let f = e.write("config.env", aws_file().as_bytes());
    let (d, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "deny");
    assert!(!reason.contains("masked"), "{reason}");
}

#[test]
fn the_offered_masked_view_asks_and_nothing_else_is_exempt() {
    let e = Env::new();
    e.long_budget();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_riskgrep(tools.path());
    let f = e.write("config.env", aws_file().as_bytes());
    let (d, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "deny");
    let cmd = format!("{trusted} show {}", f.display());
    assert!(
        reason.contains(&format!("For a view with every match masked, run `{cmd}`.")),
        "{reason}"
    );
    // The exact shape needs the user's approval when it would print a view.
    for c in [
        cmd.clone(),
        format!("{trusted} show --rule-ids --lines 2:3 config.env"),
    ] {
        let (d, reason) = e
            .run_with(&hook, "Bash", json!({ "command": c }))
            .decision();
        assert_eq!(d, "ask", "{c}");
        assert!(reason.contains("do not detect"), "{reason}");
    }
    // Other binaries named riskgrep, wrappers, and anything attached are
    // analysed as usual, and the file they name is flagged.
    let other = tempfile::tempdir().unwrap();
    let decoy = other.path().join("riskgrep");
    fs::write(&decoy, b"#!/bin/sh\n").unwrap();
    for c in [
        format!("{cmd} | cat"),
        format!("{cmd}; cat config.env"),
        format!("{cmd} > out.txt"),
        format!("{trusted} show $(echo config.env)"),
        format!("{trusted} scan config.env"),
        format!("{trusted} show config.env config.env"),
        format!("HOME=/tmp {cmd}"),
        format!("command {cmd}"),
        format!("{} show config.env", decoy.display()),
        "riskgrep show config.env".to_string(),
        "cat config.env".to_string(),
    ] {
        let o = e.run_with(&hook, "Bash", json!({ "command": c }));
        assert!(!o.stdout.is_empty(), "let through: {c}");
        let (d, _) = o.decision();
        assert_eq!(d, "deny", "{c}");
    }
}

#[test]
fn a_masked_view_that_would_refuse_is_not_prompted_for() {
    let e = Env::new();
    e.long_budget();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_riskgrep(tools.path());
    let clean = e.write("notes.txt", b"hello\n");
    let named = e.write(".netrc", b"plain body text\n");
    let dir = e.dir().join("a-directory");
    fs::create_dir(&dir).unwrap();
    for c in [
        format!("{trusted} show {}", clean.display()),
        format!("{trusted} show notes.txt"),
        format!("{trusted} show --rule-ids --lines 1:1 notes.txt"),
        format!("{trusted} show {}", named.display()),
        format!("{trusted} show {}", dir.display()),
        format!("{trusted} show no-such-file.txt"),
    ] {
        let o = e.run_with(&hook, "Bash", json!({ "command": c }));
        assert!(o.stdout.is_empty(), "prompted for: {c}: {}", o.stdout);
    }
}

#[test]
fn a_view_refused_for_a_reason_outside_the_file_still_asks() {
    // An archive read only in part: the scan's limits, not only the file,
    // decide that refusal, so the user decides.
    let e = Env::new();
    e.long_budget();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_riskgrep(tools.path());
    let names: Vec<String> = (0..1001).map(|i| format!("{i}.txt")).collect();
    let members: Vec<(&str, Vec<u8>)> = names
        .iter()
        .map(|n| (n.as_str(), b"plain\n".to_vec()))
        .collect();
    e.write("many.zip", &synth::npz(&members));
    let (d, reason) = e
        .run_with(
            &hook,
            "Bash",
            json!({ "command": format!("{trusted} show many.zip") }),
        )
        .decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("do not detect"), "{reason}");
}

#[test]
fn a_view_refused_only_for_lack_of_time_still_asks() {
    // With no time to scan, a refusal says nothing about the real command.
    let e = Env::new();
    let cfg = e.home.path().join(".config/riskgrep");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("config.toml"), "[show]\ntime_budget_ms = 1\n").unwrap();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_riskgrep(tools.path());
    e.write("notes.txt", b"hello\n");
    let (d, reason) = e
        .run_with(
            &hook,
            "Bash",
            json!({ "command": format!("{trusted} show notes.txt") }),
        )
        .decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("do not detect"), "{reason}");
}

#[test]
fn with_git_dir_set_nothing_is_offered_and_the_view_always_asks() {
    // `riskgrep` then asks git for the repository whose configuration it
    // reads, so the hook cannot say what it will do.
    let e = Env::new();
    e.long_budget();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_riskgrep(tools.path());
    let f = e.write("config.env", aws_file().as_bytes());
    e.write("notes.txt", b"hello\n");
    let other = tempfile::tempdir().unwrap();
    for var in ["GIT_DIR", "GIT_WORK_TREE"] {
        let env = [(var, other.path())];
        let run = |tool: &str, input: Value| {
            let input = json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": input,
                "cwd": e.dir(),
            });
            e.run_bin_env(&hook, input.to_string().as_bytes(), &env)
        };
        let (d, reason) = run("Read", json!({ "file_path": f })).decision();
        assert_eq!(d, "deny", "{var}");
        assert!(!reason.contains("masked"), "{var}: {reason}");
        let (d, _) = run(
            "Bash",
            json!({ "command": format!("{trusted} show notes.txt") }),
        )
        .decision();
        assert_eq!(d, "ask", "{var}");
    }
}

#[test]
fn a_riskgrep_of_another_version_is_not_offered_and_always_asks() {
    let e = Env::new();
    let tools = tempfile::tempdir().unwrap();
    let (hook, trusted) = hook_beside_version(tools.path(), "0.0.1");
    let f = e.write("config.env", aws_file().as_bytes());
    let (d, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "deny");
    assert!(!reason.contains("masked"), "{reason}");
    // The hook cannot say what another version would do, so the user decides
    // even where this version would refuse.
    e.write("notes.txt", b"hello\n");
    for c in [
        format!("{trusted} show config.env"),
        format!("{trusted} show notes.txt"),
    ] {
        let (d, reason) = e
            .run_with(&hook, "Bash", json!({ "command": c }))
            .decision();
        assert_eq!(d, "ask", "{c}");
        assert!(reason.contains("do not detect"), "{reason}");
    }
}

#[test]
fn without_a_trusted_binary_nothing_is_offered_or_exempt() {
    let e = Env::new();
    let tools = tempfile::tempdir().unwrap();
    let bin = tools.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let hook = bin.join("riskgrep-claude");
    copy_exe(hook_exe(), &hook);
    let f = e.write("config.env", aws_file().as_bytes());
    let (_, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": f }))
        .decision();
    assert!(!reason.contains("masked"), "{reason}");
    let fake = bin.join("riskgrep");
    let (d, _) = e
        .run_with(
            &hook,
            "Bash",
            json!({ "command": format!("{} show config.env", fake.display()) }),
        )
        .decision();
    assert_eq!(d, "deny");
}

// ---- MCP tools and Glob ----

const FS_READ: &str = "mcp__filesystem__read_text_file";
const FS_MANY: &str = "mcp__filesystem__read_multiple_files";
const DC_READ: &str = "mcp__plugin_desktop-commander_desktop-commander__read_file";

#[test]
fn mcp_read_of_flagged_file_denies() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    for tool in [FS_READ, DC_READ] {
        let (d, reason) = e.run(tool, json!({ "path": f })).decision();
        assert_eq!(d, "deny", "{tool}");
        assert!(reason.contains("config.env scored secret 95.0"), "{reason}");
    }
    // A relative path resolves against the hook's cwd, as for Read.
    let (d, _) = e.run(FS_READ, json!({ "path": "config.env" })).decision();
    assert_eq!(d, "deny");
}

#[test]
fn mcp_read_of_clean_or_missing_file_prints_nothing() {
    let e = Env::new();
    let f = e.write("clean.txt", b"nothing here\n");
    e.run(FS_READ, json!({ "path": f })).silent();
    e.run(FS_READ, json!({ "path": "missing.txt" })).silent();
    e.run(FS_READ, json!({ "path": e.dir() })).silent();
}

#[test]
fn mcp_list_of_paths_scans_each() {
    let e = Env::new();
    let clean = e.write("clean.txt", b"nothing here\n");
    let emb = e.write("emb.safetensors", &embedding());
    let (d, reason) = e.run(FS_MANY, json!({ "paths": [clean, emb] })).decision();
    assert_eq!(d, "deny");
    assert!(
        reason.contains("emb.safetensors scored biometric"),
        "{reason}"
    );
    e.run(FS_MANY, json!({ "paths": [clean] })).silent();
}

#[test]
fn mcp_malformed_path_field_is_unresolved() {
    let e = Env::new();
    let clean = e.write("clean.txt", b"nothing here\n");
    let bad = [
        json!({}),
        json!({ "path": 7 }),
        json!({ "path": { "p": "clean.txt" } }),
    ];
    for input in &bad {
        e.run(FS_READ, input.clone()).silent();
    }
    e.run(FS_MANY, json!({ "paths": [clean, 3] })).silent();
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n");
    for input in &bad {
        let (d, reason) = e.run(FS_READ, input.clone()).decision();
        assert_eq!(d, "ask", "{input}");
        assert_eq!(
            reason,
            format!("RiskGrep: could not determine the files {FS_READ} reads")
        );
    }
    let (d, _) = e.run(FS_MANY, json!({ "paths": [clean, 3] })).decision();
    assert_eq!(d, "ask");
}

#[test]
fn unmapped_mcp_tool_follows_on_unresolved() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    let tool = "mcp__other__open_file";
    // The default, `allow`: no decision.
    e.run(tool, json!({ "path": f })).silent();
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n");
    let (d, reason) = e.run(tool, json!({ "path": f })).decision();
    assert_eq!(d, "ask");
    assert_eq!(
        reason,
        format!("RiskGrep: could not determine the files {tool} reads")
    );
    // A tool mapped as reading nothing gets no decision.
    e.run("mcp__filesystem__write_file", json!({ "path": f }))
        .silent();
}

#[test]
fn user_added_mcp_entry_is_used() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[claude_code.mcp_tools.\"mcp__notes__open\"]\npaths = [\"file\"]\n\n\
         [claude_code.mcp_tools.\"mcp__notes__*\"]\nkind = \"none\"\n",
    );
    let (d, _) = e.run("mcp__notes__open", json!({ "file": f })).decision();
    assert_eq!(d, "deny");
    e.run("mcp__notes__list", json!({ "file": f })).silent();
}

#[test]
fn shared_mcp_entry_is_used() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.notes.tools.open]\npaths = [\"file\"]\n\n\
         [mcp.servers.notes.tools.\"*\"]\nkind = \"none\"\n",
    );
    let (d, _) = e.run("mcp__notes__open", json!({ "file": f })).decision();
    assert_eq!(d, "deny");
    e.run("mcp__notes__list", json!({ "file": f })).silent();
    // A tool name holding `__` after the server is one tool of that server.
    e.run("mcp__notes__open__v2", json!({ "file": f })).silent();
}

#[test]
fn claude_code_mcp_tools_entry_wins_over_shared_entry() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.notes.tools.open]\nkind = \"none\"\n\n\
         [claude_code.mcp_tools.\"mcp__notes__open\"]\npaths = [\"file\"]\n\n\
         [claude_code.mcp_tools.\"mcp__filesystem__read_text_file\"]\nkind = \"none\"\n",
    );
    let (d, _) = e.run("mcp__notes__open", json!({ "file": f })).decision();
    assert_eq!(d, "deny");
    // The alias replaces a built-in entry too.
    e.run(FS_READ, json!({ "path": f })).silent();
    let (d, _) = e
        .run("mcp__filesystem__read_file", json!({ "path": f }))
        .decision();
    assert_eq!(d, "deny");
}

const UNRESOLVED_CMD: &str = "cat \"$(printf f)\"";

#[test]
fn mcp_on_unresolved_is_separate_from_the_shell_setting() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    let tool = "mcp__other__open_file";
    let reason = format!("RiskGrep: could not determine the files {tool} reads");
    // `mcp.on_unresolved` asks about MCP tools only.
    e.user_config("[mcp]\non_unresolved = \"ask\"\n");
    let (d, why) = e.run(tool, json!({ "path": f })).decision();
    assert_eq!(d, "ask");
    assert_eq!(why, reason);
    e.run("Bash", json!({ "command": UNRESOLVED_CMD })).silent();
    // The shell setting alone still covers MCP tools, as before.
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n");
    assert_eq!(e.run(tool, json!({ "path": f })).decision().0, "ask");
    // ... until `mcp.on_unresolved` is set.
    e.user_config("[claude_code]\non_unresolved = \"ask\"\n\n[mcp]\non_unresolved = \"allow\"\n");
    e.run(tool, json!({ "path": f })).silent();
    assert_eq!(
        e.run("Bash", json!({ "command": UNRESOLVED_CMD }))
            .decision()
            .0,
        "ask"
    );
    // The agent's section overrides the shared setting.
    e.user_config(
        "[mcp]\non_unresolved = \"ask\"\n\n[claude_code.mcp]\non_unresolved = \"deny\"\n",
    );
    let (d, why) = e.run(tool, json!({ "path": f })).decision();
    assert_eq!(d, "deny");
    assert_eq!(why, reason);
    e.user_config(
        "[mcp]\non_unresolved = \"ask\"\n\n[claude_code.mcp]\non_unresolved = \"allow\"\n",
    );
    e.run(tool, json!({ "path": f })).silent();
}

#[test]
fn mcp_server_entry_decision_covers_its_unmapped_tools() {
    let e = Env::new();
    let clean = e.write("clean.txt", b"nothing here\n");
    let flagged = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.desktop-commander.tools.\"*\"]\ndecision = \"ask\"\n\n\
         [mcp.servers.desktop-commander.tools.kill_process]\nkind = \"none\"\n\n\
         [mcp.servers.notes.tools.\"*\"]\ndecision = \"deny\"\n",
    );
    let tool = "mcp__desktop-commander__start_process";
    let (d, why) = e.run(tool, json!({ "command": "ls" })).decision();
    assert_eq!(d, "ask");
    assert_eq!(
        why,
        format!("RiskGrep: the MCP configuration asks before {tool}")
    );
    // The server's built-in and own entries still apply.
    e.run(
        "mcp__desktop-commander__read_file",
        json!({ "path": clean }),
    )
    .silent();
    let (d, _) = e
        .run(
            "mcp__desktop-commander__read_file",
            json!({ "path": flagged }),
        )
        .decision();
    assert_eq!(d, "deny");
    e.run("mcp__desktop-commander__kill_process", json!({ "pid": 1 }))
        .silent();
    // The plugin's server name is another server.
    e.run(
        "mcp__plugin_desktop-commander_desktop-commander__start_process",
        json!({ "command": "ls" }),
    )
    .silent();
    let (d, why) = e.run("mcp__notes__open", json!({})).decision();
    assert_eq!(d, "deny");
    assert_eq!(
        why,
        "RiskGrep: the MCP configuration denies mcp__notes__open"
    );
}

#[test]
fn agent_section_decision_overrides_shared_entry() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.notes.tools.\"*\"]\ndecision = \"ask\"\n\n\
         [claude_code.mcp.servers.notes.tools.\"*\"]\nkind = \"none\"\n\n\
         [claude_code.mcp_tools.\"mcp__notes__open\"]\ndecision = \"deny\"\n",
    );
    e.run("mcp__notes__list", json!({ "file": f })).silent();
    assert_eq!(e.run("mcp__notes__open", json!({})).decision().0, "deny");
}

#[test]
fn mcp_server_pattern_does_not_hide_a_builtin_entry() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config("[mcp.servers.\"*\".tools.\"*\"]\nkind = \"none\"\n");
    let (d, _) = e.run(FS_READ, json!({ "path": f })).decision();
    assert_eq!(d, "deny");
    e.run("mcp__other__open_file", json!({ "path": f }))
        .silent();
}

const NOTE_READ: &str = "mcp__notes__read_note";

#[test]
fn mcp_alias_star_spans_server_and_tool() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config("[claude_code.mcp_tools.\"mcp__*read*\"]\nkind = \"read\"\npaths = [\"p\"]\n");
    let (d, _) = e.run(NOTE_READ, json!({ "p": f })).decision();
    assert_eq!(d, "deny");
    // The key is matched against the whole name, so it does not reach a
    // tool whose name has no `read`.
    e.run("mcp__notes__open", json!({ "p": f })).silent();
}

#[test]
fn mcp_alias_patterns_apply_in_key_order() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    // `*` sorts before a letter, so the tool pattern comes first even
    // though the other key names the server exactly.
    e.user_config(
        "[claude_code.mcp_tools.\"mcp__*__read_note\"]\nkind = \"read\"\npaths = [\"p\"]\n\n\
         [claude_code.mcp_tools.\"mcp__notes__*\"]\nkind = \"none\"\n",
    );
    let (d, _) = e.run(NOTE_READ, json!({ "p": f })).decision();
    assert_eq!(d, "deny");
    e.user_config(
        "[claude_code.mcp_tools.\"mcp__*__read_note\"]\nkind = \"none\"\n\n\
         [claude_code.mcp_tools.\"mcp__notes__*\"]\nkind = \"read\"\npaths = [\"p\"]\n",
    );
    e.run(NOTE_READ, json!({ "p": f })).silent();
}

#[test]
fn mcp_alias_pattern_does_not_hide_an_exact_entry() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.notes.tools.read_note]\npaths = [\"p\"]\n\n\
         [claude_code.mcp_tools.\"mcp__*\"]\nkind = \"none\"\n",
    );
    // A built-in entry and an `[mcp]` entry naming the exact server and
    // tool both stand; the pattern covers the rest.
    let (d, _) = e.run(FS_READ, json!({ "path": f })).decision();
    assert_eq!(d, "deny");
    let (d, _) = e.run(NOTE_READ, json!({ "p": f })).decision();
    assert_eq!(d, "deny");
    e.run("mcp__notes__open", json!({ "p": f })).silent();
}

#[test]
fn mcp_alias_pattern_wins_over_shared_pattern() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    e.user_config(
        "[mcp.servers.notes.tools.\"*\"]\nkind = \"none\"\n\n\
         [claude_code.mcp_tools.\"mcp__notes__*\"]\npaths = [\"p\"]\n",
    );
    let (d, _) = e.run(NOTE_READ, json!({ "p": f })).decision();
    assert_eq!(d, "deny");
}

#[test]
fn mcp_shared_keys_match_server_and_tool_separately() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    // A `*` in an `[mcp]` key stays within the server or the tool name.
    e.user_config("[mcp.servers.\"*read*\".tools.\"*\"]\npaths = [\"p\"]\n");
    e.run(NOTE_READ, json!({ "p": f })).silent();
    // An exact server key wins over a pattern that sorts first.
    e.user_config(
        "[mcp.servers.\"*\".tools.read_note]\npaths = [\"p\"]\n\n\
         [mcp.servers.notes.tools.\"*\"]\nkind = \"none\"\n",
    );
    e.run(NOTE_READ, json!({ "p": f })).silent();
}

#[test]
fn mcp_plugin_server_keeps_its_own_entries() {
    let e = Env::new();
    let f = e.write("config.env", aws_file().as_bytes());
    // Replacing the shared Desktop Commander entry leaves the plugin's.
    e.user_config("[mcp.servers.desktop-commander.tools.read_file]\nkind = \"none\"\n");
    e.run("mcp__desktop-commander__read_file", json!({ "path": f }))
        .silent();
    let (d, _) = e.run(DC_READ, json!({ "path": f })).decision();
    assert_eq!(d, "deny");
    // A user's entry for the plugin's server replaces the built-in one.
    e.user_config(
        "[mcp.servers.plugin_desktop-commander_desktop-commander.tools.read_file]\n\
         kind = \"none\"\n",
    );
    e.run(DC_READ, json!({ "path": f })).silent();
}

#[test]
fn malformed_mcp_entry_is_a_configuration_error() {
    let e = Env::new();
    e.user_config("[claude_code.mcp_tools.\"mcp__notes__open\"]\nkind = \"read\"\n");
    let (d, reason) = e.run("mcp__notes__open", json!({ "file": "x" })).decision();
    assert_eq!(d, "ask");
    assert!(
        reason.starts_with("RiskGrep: configuration error ("),
        "{reason}"
    );
}

/// A user entry of kind `walk`: no built-in tool is one.
const WALK_CONFIG: &str =
    "[claude_code.mcp_tools.\"mcp__t__search\"]\npaths = [\"path\"]\nkind = \"walk\"\n";

#[test]
fn mcp_walk_scans_files_under_the_directory() {
    let e = Env::new();
    e.user_config(WALK_CONFIG);
    e.write("a/emb.safetensors", &embedding());
    e.write("a/clean.txt", b"nothing here\n");
    e.write("b/clean.txt", b"nothing here\n");
    let tool = "mcp__t__search";
    let (d, reason) = e.run(tool, json!({ "path": e.dir().join("a") })).decision();
    assert_eq!(d, "deny");
    assert!(
        reason.contains("emb.safetensors scored biometric"),
        "{reason}"
    );
    e.run(tool, json!({ "path": "b" })).silent();
}

#[test]
fn desktop_commander_search_is_judged_by_names() {
    let e = Env::new();
    e.write("a/emb.safetensors", &embedding());
    e.write("a/config.env", aws_file().as_bytes());
    e.write(&format!("k/{KEY_NAME}"), b"x");
    for tool in [
        "mcp__desktop-commander__start_search",
        "mcp__plugin_desktop-commander_desktop-commander__start_search",
    ] {
        for search_type in ["files", "content"] {
            let input =
                |path: &str| json!({ "path": path, "pattern": "x", "searchType": search_type });
            // Content is not scanned, whatever the search type.
            e.run(tool, input("a")).silent();
            let (d, reason) = e.run(tool, input("k")).decision();
            assert_eq!(d, "ask", "{tool} {search_type}");
            assert!(reason.contains("pkcs12_file"), "{reason}");
        }
    }
}

/// A name the path rules flag at secret 90 (`pkcs12_file`): `ask` by
/// default. The content is not read, so it is irrelevant.
const KEY_NAME: &str = "cert.p12";

#[test]
fn glob_revealing_a_flagged_name_asks() {
    let e = Env::new();
    e.write(&format!("keys/{KEY_NAME}"), b"x");
    e.write("src/main.rs", b"fn main() {}\n");
    let (d, reason) = e.run("Glob", json!({ "pattern": "**/*.p12" })).decision();
    assert_eq!(d, "ask");
    assert!(
        reason.starts_with(&format!(
            "RiskGrep: file name keys/{KEY_NAME} scored secret 90.0 (pkcs12_file)"
        )),
        "{reason}"
    );
    assert!(!reason.contains("Do not read"), "{reason}");
    // `path` narrows the search.
    let (d, _) = e
        .run(
            "Glob",
            json!({ "pattern": "*", "path": e.dir().join("keys") }),
        )
        .decision();
    assert_eq!(d, "ask");
    e.run("Glob", json!({ "pattern": "*", "path": "src" }))
        .silent();
}

/// The path-only rules for well-known key-file and credential-file names
/// (`secrets-core/paths.yar`): names that exist to hold a secret reach the
/// ask threshold, the public half and template names do not, and a name that
/// is a certificate as often as a key stays below it.
#[test]
fn glob_revealing_a_key_or_credential_file_name_asks() {
    for (name, rule) in [
        (".ssh/id_ed25519", "ssh_private_key_name"),
        ("app/.env", "dotenv_file_name"),
        (".aws/credentials", "aws_credentials_file_name"),
        ("home/.netrc", "credential_store_file_name"),
        ("release.jks", "java_keystore_name"),
    ] {
        let e = Env::new();
        e.write(name, b"x");
        let (d, reason) = e.run("Glob", json!({ "pattern": "**/*" })).decision();
        assert_eq!(d, "ask", "{name}");
        assert!(reason.contains(rule), "{name}: {reason}");
        assert!(reason.contains(name), "{name}: {reason}");
    }
    for name in [
        ".ssh/id_ed25519.pub",
        "app/.env.example",
        "certs/server.pem",
        "config/credentials",
    ] {
        let e = Env::new();
        e.write(name, b"x");
        e.run("Glob", json!({ "pattern": "**/*" })).silent();
    }
}

#[test]
fn glob_judges_names_not_content() {
    let e = Env::new();
    e.write("config.env", aws_file().as_bytes());
    e.write("emb.safetensors", &embedding());
    e.run("Glob", json!({ "pattern": "**/*" })).silent();
    e.run("Glob", json!({ "pattern": "*.txt" })).silent();
}

#[test]
fn glob_name_rule_weight_meets_configured_threshold() {
    let e = Env::new();
    e.write("voices/voiceprint_a.bin", b"x");
    // `path_biometric_name` weighs 30, below the default ask threshold.
    e.run("Glob", json!({ "pattern": "voices/*" })).silent();
    e.user_config("[claude_code.thresholds.biometric]\nask = 30\n");
    let (d, reason) = e.run("Glob", json!({ "pattern": "voices/*" })).decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("path_biometric_name"), "{reason}");
}

#[test]
fn mcp_names_tool_respects_depth() {
    let e = Env::new();
    e.write(&format!("top/{KEY_NAME}"), b"x");
    e.write(&format!("deep/sub/{KEY_NAME}"), b"x");
    let list = "mcp__filesystem__list_directory";
    let (d, _) = e.run(list, json!({ "path": "top" })).decision();
    assert_eq!(d, "ask");
    e.run(list, json!({ "path": "deep" })).silent();
    let (d, _) = e
        .run("mcp__filesystem__directory_tree", json!({ "path": "deep" }))
        .decision();
    assert_eq!(d, "ask");
}

#[test]
fn names_follow_a_symlinked_root() {
    let e = Env::new();
    e.write(&format!("real/keys/{KEY_NAME}"), b"x");
    std::os::unix::fs::symlink(e.dir().join("real"), e.dir().join("link")).unwrap();
    let (d, _) = e
        .run("mcp__filesystem__directory_tree", json!({ "path": "link" }))
        .decision();
    assert_eq!(d, "ask");
    let (d, _) = e
        .run("Glob", json!({ "pattern": "**/*.p12", "path": "link" }))
        .decision();
    assert_eq!(d, "ask");
}

#[test]
fn glob_pattern_may_climb_out_of_path() {
    let e = Env::new();
    e.write(&format!("keys/{KEY_NAME}"), b"x");
    e.write("sub/clean.txt", b"x");
    for pattern in ["../keys/*.p12", "./../keys/*"] {
        let (d, _) = e
            .run("Glob", json!({ "pattern": pattern, "path": "sub" }))
            .decision();
        assert_eq!(d, "ask", "{pattern}");
    }
    let (d, _) = e.run("Glob", json!({ "pattern": "./keys/*" })).decision();
    assert_eq!(d, "ask");
}

#[test]
fn mcp_walk_limit_names_the_root_that_reached_it() {
    let e = Env::new();
    e.write("small/a.txt", b"x\n");
    for i in 0..3 {
        e.write(&format!("big/f{i}.txt"), b"x\n");
    }
    e.user_config(
        "[limits]\nwalk_files = 2\n\n\
         [claude_code.mcp_tools.\"mcp__t__search\"]\npaths = [\"paths\"]\nkind = \"walk\"\n",
    );
    let (d, reason) = e
        .run("mcp__t__search", json!({ "paths": ["small", "big"] }))
        .decision();
    assert_eq!(d, "ask");
    assert!(reason.contains("big (walk limit)"), "{reason}");
    assert!(!reason.contains("small"), "{reason}");
}

#[test]
fn mcp_walk_does_not_follow_links_below_the_root() {
    let e = Env::new();
    e.write("elsewhere/emb.safetensors", &embedding());
    e.write("proj/clean.txt", b"nothing here\n");
    std::os::unix::fs::symlink(e.dir().join("elsewhere"), e.dir().join("proj/link")).unwrap();
    std::os::unix::fs::symlink(
        e.dir().join("elsewhere/emb.safetensors"),
        e.dir().join("proj/emb-link"),
    )
    .unwrap();
    e.user_config(WALK_CONFIG);
    e.run("mcp__t__search", json!({ "path": "proj" })).silent();
}

#[test]
fn read_range_in_a_utf16_file() {
    // UTF-16 text is transcoded for the rules; its flagged lines are lines
    // of the file, so a partial read around them works as for UTF-8.
    let e = Env::new();
    let text = numbered(30, &[(10, aws_line(17))]).replace('\n', "\r\n");
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let f = e.write("export.reg", &bytes);
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert!(reason.contains(") on line 10."), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(1), Some(9)).0, "deny");
    assert_eq!(read_decision(&e, &f, Some(12), None).0, "none");
}

#[test]
fn read_range_in_a_file_with_an_invisible_character_in_a_key() {
    // Only the normalized view shows the key; its line is the file's.
    let e = Env::new();
    let line = aws_line(18);
    let at = line.find("AKIA").unwrap() + 10;
    let line = format!("{}\u{ad}{}", &line[..at], &line[at..]);
    let text = numbered(30, &[(3, "a \u{2014} b\u{200b}".into()), (10, line)]);
    let f = e.write("notes.txt", text.as_bytes());
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert!(reason.contains(") on line 10."), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(1), Some(8)).0, "none");
    assert_eq!(read_decision(&e, &f, Some(1), Some(9)).0, "deny");
    assert_eq!(read_decision(&e, &f, Some(12), None).0, "none");
}

#[test]
fn no_partial_read_for_utf16_be_text() {
    // Claude Code reads UTF-16 BE as bytes and splits lines at 0x0A bytes,
    // which a code unit other than LF can hold, so its lines are not used.
    let e = Env::new();
    let text = numbered(30, &[(10, aws_line(19))]);
    let mut bytes = vec![0xFE, 0xFF];
    bytes.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    let f = e.write("export.txt", &bytes);
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "deny");
    assert!(!reason.contains(" on line"), "{reason}");
    assert_eq!(read_decision(&e, &f, Some(20), Some(5)).0, "deny");
}

#[test]
fn an_unreadable_npz_member_follows_on_partial() {
    let e = Env::new();
    e.user_config("[claude_code]\ntime_budget_ms = 600000\n");
    let f = e.write("m.npz", &synth::npz_with_unreadable_member());
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask");
    assert!(
        reason.contains("could not scan part of ")
            && reason.contains("npz member 0 could not be read"),
        "{reason}"
    );
    e.user_config("[claude_code]\ntime_budget_ms = 600000\non_partial = \"allow\"\n");
    e.run("Read", json!({ "file_path": f })).silent();
}

/// A hook configuration of [`synth::PART_LIMITS`] plus `claude_code` keys.
fn part_config(extra: &str) -> String {
    format!(
        "{}[claude_code]\ntime_budget_ms = 600000\n{extra}",
        synth::PART_LIMITS
    )
}

#[test]
fn a_file_read_in_part_follows_on_partial() {
    let e = Env::new();
    for p in synth::partly_read_files(false) {
        let f = e.write(p.name, &p.bytes);
        e.user_config(&part_config(""));
        let (d, reason) = read_decision(&e, &f, None, None);
        assert_eq!(d, "ask", "{}: {reason}", p.kind);
        assert!(
            reason.contains("read only part of ") && reason.contains(&p.not_read),
            "{}: {reason}",
            p.kind
        );
        assert!(!reason.contains("could not"), "{}: {reason}", p.kind);
        // A partial `Read` gets no allowance: its lines may be in the part not read.
        assert_eq!(
            read_decision(&e, &f, Some(1), Some(2)).0,
            "ask",
            "{}",
            p.kind
        );
        e.user_config(&part_config("on_partial = \"deny\"\n"));
        assert_eq!(read_decision(&e, &f, None, None).0, "deny", "{}", p.kind);
        e.user_config(&part_config("on_partial = \"allow\"\n"));
        assert_eq!(read_decision(&e, &f, None, None).0, "none", "{}", p.kind);
        e.user_config(&part_config("on_error = \"allow\"\n"));
        assert_eq!(read_decision(&e, &f, None, None).0, "none", "{}", p.kind);
    }
}

/// The lines of a text read whole are known whatever is not read of the
/// archive behind it, which `on_partial` decides. A finding in the archive, or
/// in a text not read whole, gets no allowance.
#[test]
fn an_archive_read_in_part_leaves_the_lines_of_the_text_known() {
    let e = Env::new();
    let text = numbered(1200, &[(600, aws_line(71))]);
    let file = |first: (&str, Vec<u8>)| {
        let unknown = ("x.bin", b"\0\x01\x02".repeat(9));
        [text.as_bytes(), &synth::zip(&[first, unknown])].concat()
    };
    let f = e.write("a.run", &file(("a.txt", b"a plain line\n".to_vec())));
    let budget = "[claude_code]\ntime_budget_ms = 600000\n";
    let allow = format!("{budget}on_partial = \"allow\"\n");
    let d = |f: &Path, o, l| read_decision(&e, f, o, l);

    e.user_config(budget);
    let (far, reason) = d(&f, Some(1), Some(20));
    assert_eq!(far, "ask", "{reason}");
    assert!(reason.contains("member 2"), "{reason}");
    assert!(!reason.contains(" scored "), "{reason}");
    let (near, reason) = d(&f, Some(590), Some(20));
    assert_eq!(near, "deny");
    assert!(reason.contains(" on line 600."), "{reason}");
    assert_eq!(d(&f, None, None).0, "deny");

    e.user_config(&allow);
    assert_eq!(d(&f, Some(1), Some(20)).0, "none");
    assert_eq!(d(&f, Some(590), Some(20)).0, "deny");
    assert_eq!(d(&f, None, None).0, "deny");

    let g = e.write("b.run", &file(("a.ini", aws_line(72).into_bytes())));
    assert_eq!(d(&g, Some(1), Some(20)).0, "deny", "in the archive");

    // Read at both ends, the last of which holds the line.
    e.user_config(&format!(
        "[limits]\ntext_max = 4096\nsample = 1024\n{allow}"
    ));
    let text = numbered(1200, &[(2, aws_line(73))]);
    let archive = synth::zip(&[("x.bin", b"\0\x01\x02".repeat(9))]);
    let h = e.write("c.run", &[text.as_bytes(), &archive].concat());
    assert_eq!(d(&h, Some(500), Some(20)).0, "deny", "sampled");
}

#[test]
fn a_finding_in_the_part_read_keeps_its_decision() {
    let e = Env::new();
    for p in synth::partly_read_files(true) {
        let f = e.write(p.name, &p.bytes);
        e.user_config(&part_config("on_partial = \"allow\"\n"));
        let (allowed, reason) = read_decision(&e, &f, None, None);
        assert_ne!(allowed, "none", "{}: {reason}", p.kind);
        assert!(reason.contains(" scored secret "), "{}: {reason}", p.kind);
        // on_partial may raise the decision and never lowers it.
        e.user_config(&part_config(""));
        assert_eq!(read_decision(&e, &f, None, None).0, allowed, "{}", p.kind);
        e.user_config(&part_config("on_partial = \"deny\"\n"));
        assert_eq!(read_decision(&e, &f, None, None).0, "deny", "{}", p.kind);
    }
}

#[test]
fn a_safetensors_file_past_its_cap_follows_on_partial() {
    let e = Env::new();
    // A debug build can take longer than the default budget over 100 MiB.
    let budget = "[limits]\ntime_budget_ms = 600000\n[claude_code]\ntime_budget_ms = 600000\n";
    e.user_config(budget);
    let s = synth::safetensors_past_cap(false);
    let f = e.work.path().join("big.safetensors");
    s.write_to(&f).unwrap();
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask", "{reason}");
    assert!(
        reason.contains("read only part of ") && reason.contains(&s.not_read()),
        "{reason}"
    );
    e.user_config(&format!("{budget}on_partial = \"allow\"\n"));
    synth::safetensors_past_cap(true).write_to(&f).unwrap();
    assert_ne!(read_decision(&e, &f, None, None).0, "none");
}

#[test]
fn a_file_read_whole_or_for_its_header_alone_gets_no_partial_decision() {
    let e = Env::new();
    e.user_config(&part_config(""));
    let mut vault = b"kych\0\x01\0\0".to_vec();
    vault.resize(4096, 0);
    for (name, data) in [
        ("small.txt", b"plain text\n".to_vec()),
        ("data.npy", synth::npy("<f4", &[1024, 16])),
        ("login.keychain-db", vault),
    ] {
        let f = e.write(name, &data);
        // A vault file has a finding of its own; only the wording is at issue.
        let (_, reason) = read_decision(&e, &f, None, None);
        assert!(!reason.contains("read only part"), "{name}: {reason}");
        assert!(!reason.contains("could not scan"), "{name}: {reason}");
    }
}

#[test]
fn an_archive_of_only_unknown_binaries_follows_on_skipped() {
    let e = Env::new();
    let f = e.write(
        "b.zip",
        &synth::zip(&[("blob", vec![0u8, 1, 2, 3, 0xff, 0xfe])]),
    );
    assert_eq!(read_decision(&e, &f, None, None).0, "none");
    e.user_config("[claude_code]\non_skipped = \"ask\"\n");
    let (d, reason) = read_decision(&e, &f, None, None);
    assert_eq!(d, "ask", "{reason}");
    assert!(reason.contains("another binary file"), "{reason}");
}

/// A file name with control characters is written escaped in the decision
/// message, so it can neither forge a line nor move a cursor; ordinary
/// non-ASCII names are written as they are.
#[test]
fn decision_message_escapes_control_characters_in_file_names() {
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
        let e = Env::new();
        let f = e.write(name, aws_file().as_bytes());
        let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
        assert_eq!(d, "deny", "{name:?}");
        assert!(
            reason.contains(&format!("RiskGrep: {}/{shown} scored", e.dir().display())),
            "{name:?}: {reason:?}"
        );
        assert!(
            !reason.contains('\n') && !reason.contains('\u{1b}') && !reason.contains('\t'),
            "{reason:?}"
        );
    }
}

#[test]
fn unscanned_message_escapes_control_characters_in_file_names() {
    if running_as_root() {
        return;
    }
    let e = Env::new();
    e.user_config("[claude_code]\non_error = \"deny\"\n");
    let f = e.write("locked\nforged\u{1b}[31m.txt", b"hello\n");
    fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let (d, reason) = e.run("Read", json!({ "file_path": f })).decision();
    assert_eq!(d, "deny");
    assert!(
        reason.contains("locked\\nforged\\u{1b}[31m.txt"),
        "{reason:?}"
    );
    assert!(
        !reason.contains('\n') && !reason.contains('\u{1b}'),
        "{reason:?}"
    );
}

#[test]
fn claude_code_path_allowlist_overrides_the_top_level_setting() {
    // A key in a vendored file: gitleaks' global path allowlist skips it by
    // default, so a `Read` gets no decision; `[claude_code] path_allowlist =
    // false` makes the converted rules read it, whatever the top level says.
    for (config, denied) in [
        ("", false),
        (
            "path_allowlist = false\n[claude_code]\npath_allowlist = true\n",
            false,
        ),
        ("[claude_code]\npath_allowlist = false\n", true),
    ] {
        let e = Env::new();
        e.git_init();
        e.user_config(config);
        let p = e.write("node_modules/pkg/index.js", aws_file().as_bytes());
        let out = e.run("Read", json!({ "file_path": p }));
        if denied {
            assert_eq!(out.decision().0, "deny", "{config}");
        } else {
            out.silent();
        }
    }
}

/// A copy of the hook whose PDF reader is the shell script `script`.
fn hook_with_reader(script: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let hook = d.path().join("riskgrep-claude");
    copy_exe(hook_exe(), &hook);
    write_exe(
        &d.path().join("riskgrep-claude-pdf-reader"),
        &format!("#!/bin/sh\n{script}\n"),
    );
    (d, hook)
}

#[test]
fn a_secret_in_a_pdf_is_denied_and_names_its_page() {
    let e = Env::new();
    e.long_budget();
    let f = e.write("report.pdf", &synth::pdf(&["Cover", &aws_file()]));
    let (d, reason) = e
        .run_with(hook_exe(), "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("scored secret 95.0"), "{reason}");
    assert!(reason.contains("report.pdf!/page/2"), "{reason}");
    let clean = e.write("clean.pdf", &synth::pdf(&["Cover", "Nothing here"]));
    e.run_with(hook_exe(), "Read", json!({ "file_path": clean }))
        .silent();
}

#[test]
fn slow_pdfs_leave_time_for_the_files_after_them() {
    let (_d, hook) = hook_with_reader("exec sleep 60");
    for on_error in ["ask", "allow"] {
        let e = Env::new();
        // Each PDF alone may take longer than the whole call.
        e.user_config(&format!(
            "[limits]\ntime_budget_ms = 60000\n[claude_code]\ntime_budget_ms = 8000\non_error = \"{on_error}\"\n"
        ));
        let mut command = "cat".to_string();
        for i in 1..=12 {
            let page = format!("Cover {i}");
            e.write(&format!("{i}.pdf"), &synth::pdf(&[&page]));
            command.push_str(&format!(" {i}.pdf"));
        }
        e.write("b.txt", aws_file().as_bytes());
        command.push_str(" b.txt");
        let (d, reason) = e
            .run_with(&hook, "Bash", json!({ "command": command }))
            .decision();
        assert_eq!(d, "deny", "{on_error}: {reason}");
        assert!(reason.contains("b.txt scored secret"), "{reason}");
    }
}

/// The findings of a PDF count however many before it take all the time they
/// get, and the call ends in time.
#[test]
fn slow_pdfs_leave_time_for_the_pdf_after_them() {
    let reader = env!("CARGO_BIN_EXE_riskgrep-claude-pdf-reader");
    output(&mut Command::new(reader));
    let slow = synth::pdf_endless("Cover");
    let slow_with_key = synth::pdf_endless(&aws_line(80));
    let decide = |allow: &str| {
        let e = Env::new();
        e.user_config(&format!(
            "[limits]\ntime_budget_ms = 60000\n[claude_code]\ntime_budget_ms = 12000\n{allow}"
        ));
        let mut command = "cat".to_string();
        for i in 1..=12 {
            // What was read of a document before its time was up counts.
            let doc = if i == 8 { &slow_with_key } else { &slow };
            e.write(&format!("{i}.pdf"), doc);
            command.push_str(&format!(" {i}.pdf"));
        }
        e.write("key.pdf", &synth::pdf(&["Cover", &aws_file()]));
        command.push_str(" key.pdf");
        let start = std::time::Instant::now();
        let (d, reason) = e
            .run_with(hook_exe(), "Bash", json!({ "command": command }))
            .decision();
        assert!(start.elapsed().as_secs() < 14, "{allow}");
        assert_eq!(d, "deny", "{allow}: {reason}");
        assert!(reason.contains("key.pdf!/page/2"), "{allow}: {reason}");
        assert!(reason.contains("8.pdf!/page/1"), "{allow}: {reason}");
    };
    // Together, since each call takes most of its time.
    std::thread::scope(|s| {
        s.spawn(|| decide(""));
        s.spawn(|| decide("on_error = \"allow\"\non_partial = \"allow\"\n"));
    });
}

#[test]
fn pdfs_are_read_whatever_is_slow_beside_them() {
    // Not counted in the reader's time: loading it from a busy disk.
    let reader = env!("CARGO_BIN_EXE_riskgrep-claude-pdf-reader");
    output(&mut Command::new(reader));
    let e = Env::new();
    // The reader has 4 s for a document, not the default's one.
    e.user_config("[limits]\ntime_budget_ms = 8000\n[claude_code]\ntime_budget_ms = 30000\n");
    e.write("slow.pdf", &synth::pdf_endless("Cover"));
    e.write("notes.txt", b"nothing here\n");
    e.write("key.pdf", &synth::pdf(&["Cover", &aws_file()]));
    for files in [
        "key.pdf notes.txt",
        "key.pdf slow.pdf notes.txt",
        "slow.pdf notes.txt key.pdf",
    ] {
        let command = json!({ "command": format!("cat {files}") });
        let (d, reason) = e.run_with(hook_exe(), "Bash", command).decision();
        assert_eq!(d, "deny", "{files}: {reason}");
        assert!(reason.contains("key.pdf!/page/2"), "{files}: {reason}");
    }
}

#[test]
fn a_pdf_behind_other_data_is_read_and_text_is_not_held_up_by_it() {
    let reader = env!("CARGO_BIN_EXE_riskgrep-claude-pdf-reader");
    output(&mut Command::new(reader));
    let e = Env::new();
    // The reader has 4 s for a document, not the default's one.
    e.user_config("[limits]\ntime_budget_ms = 8000\n[claude_code]\ntime_budget_ms = 30000\n");
    let pdf = synth::pdf(&["Cover", &aws_file()]);
    let f = e.write("report.pdf", &[&b"stray line\n"[..], &pdf].concat());
    let (d, reason) = e
        .run_with(hook_exe(), "Read", json!({ "file_path": f }))
        .decision();
    assert_eq!(d, "deny", "{reason}");
    assert!(reason.contains("report.pdf!/page/2"), "{reason}");

    // Nor does one lose what an archive at its end gives.
    let zip = synth::zip(&[("in.txt", aws_file().into_bytes())]);
    for ahead in [&b"stray line\n"[..], &[b'a'; 8500]] {
        let doc = [b"%PDF-1.4 ", ahead, &synth::pdf(&["Cover"]), &zip].concat();
        let f = e.write("both.pdf", &[b"\n", &doc[..]].concat());
        let (d, reason) = e
            .run_with(hook_exe(), "Read", json!({ "file_path": f }))
            .decision();
        assert_eq!(d, "deny", "{reason}");
        assert!(reason.contains("both.pdf!/in.txt"), "{reason}");
    }

    // A file of another name starts no reader, and a secret in one that cannot
    // be read still decides.
    let (_d, hook) = hook_with_reader("sleep 60");
    let e = Env::new();
    e.user_config("path_allowlist = false\n[claude_code]\ntime_budget_ms = 8000\n");
    let source = "PDF = '%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj'\n";
    let clean = e.write("clean.py", source.as_bytes());
    let start = std::time::Instant::now();
    let out = e.run_with(&hook, "Read", json!({ "file_path": clean }));
    assert_eq!(out.stdout, "");
    assert!(start.elapsed().as_secs() < 4);
    let key = e.write("key.pdf", format!("{source}{}", aws_file()).as_bytes());
    let (d, reason) = e
        .run_with(&hook, "Read", json!({ "file_path": key }))
        .decision();
    assert_eq!(d, "deny", "{reason}");
}

#[test]
fn a_pdf_reader_that_fails_concerns_only_its_document() {
    // The reader has half of `limits.time_budget_ms`, one second by default.
    // A crash can take longer than that on a busy machine, so only the case
    // that must run out of time keeps the default.
    for (script, why, limits) in [
        (
            "kill -SEGV $$",
            "pdf reader crashed",
            "[limits]\ntime_budget_ms = 60000\n",
        ),
        ("sleep 60", "pdf reader ran out of time", ""),
    ] {
        let (_d, hook) = hook_with_reader(script);
        let e = Env::new();
        let config = format!("{limits}[claude_code]\ntime_budget_ms = 10000\n");
        e.user_config(&config);
        let pdf = e.write("a.pdf", &synth::pdf(&["Cover"]));
        let start = std::time::Instant::now();
        let (d, reason) = e
            .run_with(&hook, "Read", json!({ "file_path": pdf }))
            .decision();
        assert_eq!(d, "ask", "{script}: {reason}");
        assert!(reason.contains(why), "{script}: {reason}");
        assert!(start.elapsed().as_secs() < 10, "{script}");
        // With failures allowed, the other file still decides.
        e.user_config(&format!("{config}on_error = \"allow\"\n"));
        e.write("b.txt", aws_file().as_bytes());
        let (d, reason) = e
            .run_with(&hook, "Bash", json!({ "command": "cat a.pdf b.txt" }))
            .decision();
        assert_eq!(d, "deny", "{script}: {reason}");
        assert!(reason.contains("b.txt scored secret"), "{script}: {reason}");
    }
}
