//! End-to-end tests of `riskgrep git`. Each test builds its own temporary
//! repository with an isolated HOME; secrets and tensors are generated at run
//! time and never printed.

use assert_cmd::Command as AssertCommand;
use predicates::prelude::*;
use riskgrep_core::synth;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn shared_home() -> &'static Path {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    HOME.get_or_init(|| tempfile::tempdir().unwrap()).path()
}

struct Repo {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn isolate(c: &mut Command, root: &Path) {
    let home = shared_home();
    c.current_dir(root)
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", root.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
}

impl Repo {
    fn new() -> Repo {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap().join("repo");
        fs::create_dir(&root).unwrap();
        let r = Repo { _tmp: tmp, root };
        r.git(&["init", "-q"]);
        r.git(&["config", "user.name", "Test"]);
        r.git(&["config", "user.email", "test@example.com"]);
        r.git(&["config", "commit.gpgsign", "false"]);
        r.git(&["config", "tag.gpgsign", "false"]);
        r
    }

    fn git(&self, args: &[&str]) {
        let mut c = Command::new("git");
        isolate(&mut c, &self.root);
        let out = c.args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write(&self, name: impl AsRef<OsStr>, bytes: impl AsRef<[u8]>) {
        let p = self.root.join(name.as_ref());
        fs::write(p, bytes).unwrap();
    }

    fn stage(&self, name: &str) {
        let mut c = Command::new("git");
        isolate(&mut c, &self.root);
        let out = c
            .args(["--literal-pathspecs", "add", "--"])
            .arg(OsStr::from_bytes(name.as_bytes()))
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    fn riskgrep(&self, args: &[&str]) -> AssertCommand {
        let home = shared_home();
        let mut c = AssertCommand::cargo_bin("riskgrep").unwrap();
        c.current_dir(&self.root)
            .env("HOME", home)
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CEILING_DIRECTORIES", self.root.parent().unwrap())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .args(args);
        c
    }

    fn pre_commit(&self) -> AssertCommand {
        self.riskgrep(&["git", "pre-commit"])
    }
}

fn key(seed: u64) -> String {
    synth::fake_secret("aws_access_key", seed)
}

fn keyed_text(key: &str) -> String {
    format!("one\ntwo\nthree\nfour\nfive\nsix\nid = \"{key}\"\neight\n")
}

#[test]
fn blocks_a_1password_export() {
    let r = Repo::new();
    let export = synth::zip(&[(
        "export.data",
        synth::credential_file("onepassword_json_concealed", 1),
    )]);
    r.write("account.1pux", export);
    r.stage("account.1pux");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: account.1pux: secret 95.0 (onepassword_export_values in export.data)",
        ));
}

/// The rule for passwords outside a login field reports no line, so an edit
/// anywhere in a tracked export reports it again, baselined or not.
#[test]
fn an_edited_1password_export_is_reported_again() {
    let r = Repo::new();
    let compact =
        String::from_utf8(synth::credential_file("onepassword_json_concealed", 1)).unwrap();
    // One key per line, so that an edit adds one line.
    let export = compact.replace(",\"", ",\n\"");
    r.write("export.data", &export);
    r.stage("export.data");
    r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
    let edit = |from: &str, to: &str| {
        let edited = export.replacen(from, to, 1);
        assert_ne!(edited, export);
        r.write("export.data", edited);
        r.stage("export.data");
    };
    let reported =
        predicate::str::contains("riskgrep: export.data: secret 95.0 (onepassword_export_values");

    edit("\"favIndex\":0", "\"favIndex\":1");
    r.pre_commit().assert().code(1).stderr(reported.clone());

    r.riskgrep(&["baseline", "export.data"]).assert().code(0);
    r.stage(".riskgrep-baseline.json");
    r.pre_commit().assert().code(0).stderr("");

    edit("\"favIndex\":0", "\"favIndex\":2");
    r.pre_commit().assert().code(1).stderr(reported);
}

#[test]
fn blocks_new_secret() {
    let r = Repo::new();
    let k = key(1);
    r.write("conf.txt", keyed_text(&k));
    r.stage("conf.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: conf.txt: secret 95.0 (aws_access_token, line 7)",
        ))
        .stderr(predicate::str::contains("riskgrep baseline"))
        .stderr(predicate::str::contains("[ignore] in .riskgrep.toml"))
        .stderr(predicate::str::contains(k.as_str()).not())
        .stdout("");
}

#[test]
fn allows_clean_commit() {
    let r = Repo::new();
    r.write("a.txt", "hello\nworld\n");
    r.stage("a.txt");
    r.pre_commit().assert().code(0).stdout("").stderr("");
}

#[test]
fn allows_empty_stage() {
    let r = Repo::new();
    r.pre_commit().assert().code(0).stdout("").stderr("");
}

#[test]
fn old_secret_in_touched_file_allowed() {
    let r = Repo::new();
    r.write("conf.txt", keyed_text(&key(2)));
    r.stage("conf.txt");
    r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
    // Edit a different line.
    let edited = keyed_text(&key(2)).replace("three", "THREE");
    r.write("conf.txt", edited);
    r.stage("conf.txt");
    r.pre_commit().assert().code(0).stderr("");
    r.riskgrep(&["git", "pre-commit", "--full-files"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("conf.txt: secret 95.0"));
}

#[test]
fn edited_secret_line_is_blocked() {
    let r = Repo::new();
    r.write("conf.txt", keyed_text(&key(3)));
    r.stage("conf.txt");
    r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
    r.write("conf.txt", keyed_text(&key(4)));
    r.stage("conf.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("(aws_access_token, line 7)"));
}

/// Filler text just over the 8 MiB text limit, so only its first and last
/// MiB are read.
fn big_text() -> String {
    synth::source_text((8 << 20) + 4096, 3)
}

#[test]
fn secret_appended_past_text_limit_is_blocked() {
    let r = Repo::new();
    let mut text = big_text();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    r.write("big.txt", &text);
    r.stage("big.txt");
    r.git(&["commit", "-q", "--no-verify", "-m", "big"]);
    // Only the appended line is new; it lies in the tail sample.
    text.push_str(&format!("id = \"{}\"\n", key(40)));
    r.write("big.txt", &text);
    r.stage("big.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("big.txt: secret 95.0"));
}

#[test]
fn new_file_with_secret_past_text_limit_is_blocked() {
    let r = Repo::new();
    let mut text = big_text();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("id = \"{}\"\n", key(41)));
    r.write("new.txt", &text);
    r.stage("new.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("new.txt: secret 95.0"));
}

#[test]
fn tail_secret_line_is_shown_as_unknown() {
    // Lines in the tail sample of a partly read file are not counted.
    let r = Repo::new();
    let mut text = big_text();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("id = \"{}\"\n", key(42)));
    r.write("tail.txt", &text);
    r.stage("tail.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "tail.txt: secret 95.0 (aws_access_token, line unknown)",
        ))
        .stderr(predicate::str::contains("line 0").not());
}

#[test]
fn deletions_only_allowed() {
    let r = Repo::new();
    r.write("conf.txt", keyed_text(&key(5)));
    r.stage("conf.txt");
    r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
    r.write("conf.txt", "one\ntwo\nthree\nfour\nfive\nsix\neight\n");
    r.stage("conf.txt");
    r.pre_commit().assert().code(0).stderr("");
}

#[test]
fn rename_is_scored_whole() {
    // Path-dependent rules change with the name, so a rename or copy is
    // judged on the whole file, not on its (empty) diff.
    let r = Repo::new();
    r.write("old.txt", keyed_text(&key(6)));
    r.stage("old.txt");
    r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
    r.git(&["mv", "old.txt", "new.txt"]);
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: new.txt: secret 95.0 (aws_access_token, line 7)",
        ));
}

#[test]
fn symlink_replaced_by_a_file_with_a_secret_blocks() {
    let r = Repo::new();
    r.write("target.txt", "clean\n");
    std::os::unix::fs::symlink("target.txt", r.root.join("conf.txt")).unwrap();
    r.stage("target.txt");
    r.stage("conf.txt");
    commit_all(&r, "link");
    fs::remove_file(r.root.join("conf.txt")).unwrap();
    r.write("conf.txt", keyed_text(&key(40)));
    r.stage("conf.txt");
    for args in [
        &["git", "pre-commit"][..],
        &["git", "pre-commit", "--full-files"],
    ] {
        r.riskgrep(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "riskgrep: conf.txt: secret 95.0 (aws_access_token, line 7)",
            ));
    }
}

#[test]
fn file_replaced_by_a_symlink_is_not_scanned() {
    // The new blob is only the link's target path.
    let r = Repo::new();
    r.write("conf.txt", "clean\n");
    r.stage("conf.txt");
    commit_all(&r, "file");
    fs::remove_file(r.root.join("conf.txt")).unwrap();
    std::os::unix::fs::symlink(format!("{}.txt", key(41)), r.root.join("conf.txt")).unwrap();
    r.stage("conf.txt");
    r.pre_commit().assert().code(0).stderr("");
}

/// A PKCS#1-shaped DER key: a SEQUENCE header and random bytes.
fn der_key(seed: u64) -> Vec<u8> {
    let mut body = vec![0u8; 0x40];
    synth::Rng::new(seed).fill(&mut body);
    let mut b = vec![0x30, 0x46, 0x02, 0x01, 0x00, 0x02];
    b.extend(body);
    b
}

#[test]
fn pure_rename_into_a_key_extension_blocks() {
    let r = Repo::new();
    r.write("blob.bin", der_key(30));
    r.stage("blob.bin");
    commit_all(&r, "bin");
    r.git(&["mv", "blob.bin", "blob.der"]);
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: blob.der: secret 90.0 (der_key_file",
        ));
}

/// A SEC1 P-256 private key without its public key and with no NUL byte,
/// so git diffs it as text. Its line 2 starts after the `0a` length byte of
/// the curve parameters.
fn sec1_without_nul(seed: u64, last: u8) -> Vec<u8> {
    let mut scalar = vec![0u8; 32];
    synth::Rng::new(seed).fill(&mut scalar);
    for b in &mut scalar {
        if *b == 0 || *b == b'\n' {
            *b = 0x5a;
        }
    }
    let mut k = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
    k.extend(scalar);
    k.extend([
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, last,
    ]);
    assert!(!k.contains(&0));
    k
}

#[test]
fn text_diffed_binary_key_is_scored_whole() {
    let r = Repo::new();
    r.write("a.der", sec1_without_nul(31, 0x07));
    r.stage("a.der");
    commit_all(&r, "key");
    // Only line 2 changes, so the diff's added lines exclude the header.
    r.write("a.der", sec1_without_nul(31, 0x08));
    r.stage("a.der");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: a.der: secret 90.0 (der_key_file",
        ));
}

#[test]
fn second_private_key_appended_to_a_file_blocks() {
    for f in synth::two_key_files(51) {
        let r = Repo::new();
        r.write(f.name, &f.head);
        r.stage(f.name);
        commit_all(&r, "first key");
        r.write(f.name, f.whole());
        r.stage(f.name);
        r.pre_commit()
            .assert()
            .code(1)
            .stderr(predicate::str::contains(format!(
                "riskgrep: {}: secret 95.0 (private_key, line {})",
                f.name, f.keys[1].0
            )));
    }
}

#[test]
fn baseline_allows_known() {
    let r = Repo::new();
    r.write("conf.txt", keyed_text(&key(7)));
    r.riskgrep(&["baseline", "conf.txt"]).assert().code(0);
    r.stage("conf.txt");
    r.stage(".riskgrep-baseline.json");
    r.pre_commit().assert().code(0).stderr("");
}

#[test]
fn biometric_npy_blocked() {
    // The tensor rule scores 70; the filename rule lifts it to 79, which is
    // at or above the default block_at of 75.
    let r = Repo::new();
    r.write("voiceprints.npy", synth::npy("<f4", &[10, 192]));
    r.stage("voiceprints.npy");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: voiceprints.npy: biometric 79.0 (",
        ));
}

#[test]
fn unnamed_npy_below_block_at_allowed() {
    let r = Repo::new();
    r.write("data.npy", synth::npy("<f4", &[10, 192]));
    r.stage("data.npy");
    r.pre_commit().assert().code(0).stderr("");
    r.write(".riskgrep.toml", "[git.block_at]\nbiometric = 70\n");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: data.npy: biometric 70.0",
        ));
}

#[test]
fn image_allowed() {
    let r = Repo::new();
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    png.extend((0..4096u32).map(|i| (i * 31 % 251) as u8));
    r.write("pic.png", png);
    r.stage("pic.png");
    r.pre_commit().assert().code(0).stderr("");
}

#[test]
fn paths_with_space_and_newline() {
    let r = Repo::new();
    r.write("a b.env", keyed_text(&key(8)));
    r.write("new\nline.env", keyed_text(&key(9)));
    r.stage("a b.env");
    r.stage("new\nline.env");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("riskgrep: a b.env: secret 95.0"))
        .stderr(predicate::str::contains(
            "riskgrep: new\\nline.env: secret 95.0",
        ));
}

#[test]
fn non_utf8_path_reported() {
    // The filesystem may refuse such a name, so stage the blob by plumbing.
    let r = Repo::new();
    let mut c = Command::new("git");
    isolate(&mut c, &r.root);
    c.args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    std::io::Write::write_all(
        child.stdin.as_mut().unwrap(),
        keyed_text(&key(10)).as_bytes(),
    )
    .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let sha = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let mut c = Command::new("git");
    isolate(&mut c, &r.root);
    let mut spec = format!("100644,{sha},").into_bytes();
    spec.extend_from_slice(b"bad\xffname.env");
    assert!(c
        .args(["update-index", "--add", "--cacheinfo"])
        .arg(OsStr::from_bytes(&spec))
        .status()
        .unwrap()
        .success());
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "secret 95.0 (aws_access_token, line 7)",
        ));
}

#[test]
fn block_at_comes_from_repo_config() {
    let r = Repo::new();
    r.write(".riskgrep.toml", "[git.block_at]\nsecret = 100\n");
    r.write("conf.txt", keyed_text(&key(11)));
    r.stage("conf.txt");
    r.pre_commit().assert().code(0).stderr("");
}

#[test]
fn block_at_is_inclusive() {
    let r = Repo::new();
    r.write(".riskgrep.toml", "[git.block_at]\nsecret = 95\n");
    r.write("conf.txt", keyed_text(&key(12)));
    r.stage("conf.txt");
    r.pre_commit().assert().code(1);
}

#[test]
fn block_at_agrees_with_fail_at_at_the_boundary() {
    // A generic `api_key` assignment scores secret 80.0; `scan --fail-at`
    // and the hook treat 80 as met and 80.1 as not met.
    let line = synth::fake_secret("generic_api_key_assignment", 5);
    for (limit, code) in [("80", 1), ("80.1", 0)] {
        let r = Repo::new();
        r.write(
            ".riskgrep.toml",
            format!("[git.block_at]\nsecret = {limit}\n"),
        );
        r.write("conf.txt", format!("{line}\n"));
        r.stage("conf.txt");
        r.pre_commit().assert().code(code);
        r.riskgrep(&["scan", "conf.txt", "--fail-at", &format!("secret={limit}")])
            .assert()
            .code(code);
    }
}

#[test]
fn install_hook_refuses_overwrite() {
    let r = Repo::new();
    r.riskgrep(&["git", "install-hook"]).assert().code(0);
    let hook = r.root.join(".git/hooks/pre-commit");
    assert_eq!(
        fs::read_to_string(&hook).unwrap(),
        "#!/bin/sh\nexec riskgrep git pre-commit \"$@\"\n"
    );
    assert_eq!(
        fs::metadata(&hook).unwrap().permissions().mode() & 0o777,
        0o755
    );
    r.riskgrep(&["git", "install-hook"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("--force"));
    fs::write(&hook, "other").unwrap();
    r.riskgrep(&["git", "install-hook", "--force"])
        .assert()
        .code(0);
    assert!(fs::read_to_string(&hook)
        .unwrap()
        .contains("riskgrep git pre-commit"));
}

#[test]
fn install_hook_respects_hooks_path() {
    let r = Repo::new();
    r.git(&["config", "core.hooksPath", "myhooks"]);
    r.riskgrep(&["git", "install-hook"]).assert().code(0);
    assert!(r.root.join("myhooks/pre-commit").exists());
    assert!(!r.root.join(".git/hooks/pre-commit").exists());
}

#[test]
fn installed_hook_blocks_commit() {
    let r = Repo::new();
    r.riskgrep(&["git", "install-hook"]).assert().code(0);
    let bin = assert_cmd::cargo::cargo_bin("riskgrep");
    let path = format!(
        "{}:{}",
        bin.parent().unwrap().display(),
        std::env::var("PATH").unwrap()
    );
    r.write("conf.txt", keyed_text(&key(13)));
    r.stage("conf.txt");
    let mut c = Command::new("git");
    isolate(&mut c, &r.root);
    let out = c
        .env("PATH", &path)
        .args(["commit", "-q", "-m", "x"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("secret 95.0"));
    let mut c = Command::new("git");
    isolate(&mut c, &r.root);
    let log = c.args(["rev-parse", "--verify", "HEAD"]).output().unwrap();
    assert!(!log.status.success(), "commit must not have been created");
}

#[test]
fn outside_repository_is_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap().join("plain");
    fs::create_dir(&dir).unwrap();
    let mut c = AssertCommand::cargo_bin("riskgrep").unwrap();
    c.current_dir(&dir)
        .env("HOME", shared_home())
        .env("XDG_CACHE_HOME", shared_home().join(".cache"))
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args(["git", "pre-commit"])
        .assert()
        .code(3);
}

#[test]
fn pre_commit_yaml_declares_hook() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.pre-commit-hooks.yaml");
    let t = fs::read_to_string(p).unwrap();
    for needle in [
        "id: riskgrep",
        "name: RiskGrep",
        "entry: riskgrep git pre-commit",
        "language: system",
        "pass_filenames: false",
        "stages: [pre-commit]",
    ] {
        assert!(t.contains(needle), "missing `{needle}`");
    }
}

fn commit_all(r: &Repo, msg: &str) {
    r.git(&["commit", "-q", "--no-verify", "-m", msg]);
}

#[test]
fn many_modified_files_use_bounded_git_processes() {
    let r = Repo::new();
    for i in 0..200 {
        r.write(format!("f{i}.txt"), format!("a\nb\n{i}\n"));
    }
    r.git(&["add", "."]);
    commit_all(&r, "base");
    for i in 0..200 {
        r.write(format!("f{i}.txt"), format!("a\nB\n{i}\n"));
    }
    r.git(&["add", "."]);
    // A wrapper that logs each git invocation, then runs the real git.
    let real = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let bin = r._tmp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let log = r._tmp.path().join("calls.log");
    let wrapper = bin.join("git");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho x >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real.trim()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    // Warm the rules bundle (compiled on the first scan) with a trivial run so
    // the timed run measures per-file overhead.
    let warm = Repo::new();
    warm.write("w.txt", "x\n");
    warm.stage("w.txt");
    warm.pre_commit().assert().code(0);
    let start = std::time::Instant::now();
    r.pre_commit().env("PATH", path).assert().code(0).stderr("");
    assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    let calls = fs::read_to_string(&log).unwrap().lines().count();
    assert!(calls <= 8, "{calls} git processes");
}

#[test]
fn rename_with_edit_of_secret_line_blocks() {
    let r = Repo::new();
    r.write("old.txt", keyed_text(&key(20)));
    r.stage("old.txt");
    commit_all(&r, "old");
    r.git(&["mv", "old.txt", "new.txt"]);
    r.write("new.txt", keyed_text(&key(21)));
    r.stage("new.txt");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: new.txt: secret 95.0 (aws_access_token, line 7)",
        ));
}

#[test]
fn modified_binary_npy_is_scored_whole() {
    let r = Repo::new();
    r.write("voiceprints.npy", synth::npy("<f4", &[10, 192]));
    r.stage("voiceprints.npy");
    commit_all(&r, "old");
    r.write("voiceprints.npy", synth::npy("<f4", &[11, 192]));
    r.stage("voiceprints.npy");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: voiceprints.npy: biometric 79.0",
        ));
}

#[test]
fn missing_blob_follows_on_error() {
    let r = Repo::new();
    let bogus = "1234567890123456789012345678901234567890";
    let mut c = Command::new("git");
    isolate(&mut c, &r.root);
    assert!(c
        .args([
            "update-index",
            "--add",
            "--info-only",
            "--cacheinfo",
            &format!("100644,{bogus},gone.txt"),
        ])
        .status()
        .unwrap()
        .success());
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: gone.txt: not scanned (staged blob missing)",
        ));
    r.write(".riskgrep.toml", "[git]\non_error = \"allow\"\n");
    r.pre_commit().assert().code(0);
}

#[test]
fn too_large_blob_follows_on_error() {
    let r = Repo::new();
    let f = fs::File::create(r.root.join("huge.bin")).unwrap();
    f.set_len((128 << 20) + 1).unwrap();
    drop(f);
    r.stage("huge.bin");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: huge.bin: not scanned (staged blob larger than 134217728 bytes)",
        ));
}

#[test]
fn pre_commit_prunes_the_cache_at_most_once_a_day() {
    let home = tempfile::tempdir().unwrap();
    let cache = riskgrep_core::paths::cache_dir_for(
        Some(home.path().into()),
        Some(home.path().join(".cache").into()),
        cfg!(target_os = "macos"),
    )
    .unwrap();
    let stale = cache
        .join("bundles")
        .join(format!("{}.yxb", "7".repeat(64)));
    let run = |r: &Repo| {
        let mut c = r.pre_commit();
        c.env("HOME", home.path())
            .env("XDG_CACHE_HOME", home.path().join(".cache"));
        c.assert().code(0).stdout("").stderr("");
    };
    let r = Repo::new();
    r.write("a.txt", "hello\nworld\n");
    r.stage("a.txt");
    run(&r);
    let marker = cache.join(riskgrep_core::prune::MARKER);
    assert!(marker.exists());
    let age = |p: &Path, days: u64| {
        if !p.exists() {
            fs::write(p, vec![0u8; 100]).unwrap();
        }
        fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(
                std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400),
            )
            .unwrap();
    };
    age(&stale, 60);
    run(&r);
    assert!(stale.exists(), "the marker is fresh");
    age(&marker, 2);
    run(&r);
    assert!(!stale.exists());
}

#[test]
fn an_unreadable_npz_member_follows_on_partial() {
    let r = Repo::new();
    r.write("m.npz", synth::npz_with_unreadable_member());
    r.stage("m.npz");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "riskgrep: m.npz: partial (npz member 0 could not be read)",
        ));
    r.write(".riskgrep.toml", "[git]\non_partial = \"allow\"\n");
    r.pre_commit().assert().code(0);
}

#[test]
fn a_file_read_in_part_follows_on_partial() {
    for p in synth::partly_read_files(false) {
        let r = Repo::new();
        r.write(".riskgrep.toml", synth::PART_LIMITS);
        r.write(p.name, &p.bytes);
        r.stage(p.name);
        let line = format!("riskgrep: {}: read only in part ({})", p.name, p.not_read);
        r.pre_commit()
            .assert()
            .code(1)
            .stderr(predicate::str::contains(line))
            .stderr(predicate::str::contains("could not").not())
            .stderr(predicate::str::contains(
                "To accept every target read in part",
            ))
            .stderr(predicate::str::contains("time_budget_ms").not());
        r.write(
            ".riskgrep.toml",
            format!("{}[git]\non_partial = \"allow\"\n", synth::PART_LIMITS),
        );
        r.pre_commit().assert().code(0);
    }
}

/// More time reads such a file whole and loses nothing, while `on_partial`
/// would let a key added to it pass, so the budget is named first.
#[test]
fn a_file_out_of_time_is_told_to_raise_the_budget_before_on_partial() {
    let keys: String = (0..1500)
        .map(|i| synth::fake_secret("generic_api_key_assignment", i) + "\n")
        .collect();
    for (text, not_read) in [
        (
            keys,
            "partial (matches not all checked (limits.time_budget_ms))",
        ),
        ("a \u{2014} b\n".to_string(), "not scanned: timeout)"),
    ] {
        let r = Repo::new();
        r.write("data.txt", &text);
        r.stage("data.txt");
        r.git(&["commit", "-q", "--no-verify", "-m", "data"]);
        r.write("data.txt", text + "one harmless line\n");
        r.stage("data.txt");

        r.write(".riskgrep.toml", "[limits]\ntime_budget_ms = 1\n");
        let out = r.pre_commit().assert().code(1).get_output().stderr.clone();
        let err = String::from_utf8(out).unwrap();
        assert!(err.contains(not_read), "{err}");
        let raise = "raise time_budget_ms (now 1) under [limits] in .riskgrep.toml";
        let accept = "findings can then be missed: set on_partial = \"allow\" under [git]";
        let (raise, accept) = (err.find(raise), err.find(accept));
        assert!(raise.is_some() && accept.is_some(), "{err}");
        assert!(raise < accept, "{err}");

        // The advice holds: with more time the same commit passes.
        r.write(".riskgrep.toml", "[limits]\ntime_budget_ms = 600000\n");
        r.pre_commit().assert().code(0);
    }
}

#[test]
fn a_finding_in_the_part_read_still_blocks_with_on_partial_allow() {
    for p in synth::partly_read_files(true) {
        let r = Repo::new();
        r.write(
            ".riskgrep.toml",
            format!("{}[git]\non_partial = \"allow\"\n", synth::PART_LIMITS),
        );
        r.write(p.name, &p.bytes);
        r.stage(p.name);
        r.pre_commit()
            .assert()
            .code(1)
            .stderr(predicate::str::contains(format!(
                "riskgrep: {}: secret ",
                p.name
            )))
            .stderr(predicate::str::contains("read only in part").not())
            .stderr(predicate::str::contains("To accept every target").not());
    }
}

/// An archive that is read in part makes the file `partial`, which
/// `on_partial` decides. The text ahead of it was read whole, so a secret
/// committed there before blocks nothing new, as without the archive; one in
/// the archive, or in a text that was not read whole, always counts.
#[test]
fn an_archive_read_in_part_leaves_old_findings_of_the_text_out() {
    let key = |seed| format!("id = \"{}\"\n", synth::fake_secret("aws_access_key", seed));
    let text = key(61) + &"# an ordinary line of text\n".repeat(400);
    let file = |added: &str, members: &[(&str, Vec<u8>)]| {
        let mut members = members.to_vec();
        members.push(("x.bin", b"\0\x01\x02".repeat(9)));
        [text.as_bytes(), added.as_bytes(), &synth::zip(&members)].concat()
    };
    let plain = [("a.txt", b"a plain line\n".to_vec())];
    let found = [("a.ini", key(62).into_bytes())];
    let allow = "[git]\non_partial = \"allow\"\n";
    let sampled = format!("[limits]\ntext_max = 4096\nsample = 1024\n{allow}");
    for (what, config, members, added, code, says) in [
        ("default", "", &plain, "a new line\n", 1, "member 2"),
        ("allowed", allow, &plain, "a new line\n", 0, ""),
        ("new key", allow, &plain, &*key(63), 1, "secret "),
        (
            "in the archive",
            allow,
            &found,
            "a new line\n",
            1,
            "secret ",
        ),
        ("sampled", &*sampled, &plain, "a new line\n", 1, "secret "),
    ] {
        let r = Repo::new();
        r.write("install.run", file("", members));
        r.stage("install.run");
        r.git(&["commit", "-q", "--no-verify", "-m", "old"]);
        r.write("install.run", file(added, members));
        r.stage("install.run");
        r.write(".riskgrep.toml", config);
        let out = r.pre_commit().output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{what}: {err}");
        assert!(err.contains(says), "{what}: {err}");
        assert_eq!(err.contains("secret "), says == "secret ", "{what}: {err}");
    }
}

#[test]
fn a_safetensors_file_past_its_cap_follows_on_partial() {
    // 100 MiB takes an unoptimized build longer than the default budget.
    let limits = "[limits]\ntime_budget_ms = 600000\n";
    let r = Repo::new();
    let name = "big.safetensors";
    let s = synth::safetensors_past_cap(false);
    r.write(".riskgrep.toml", limits);
    s.write_to(&r.root.join(name)).unwrap();
    r.stage(name);
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains(format!(
            "riskgrep: {name}: read only in part ({})",
            s.not_read()
        )));
    r.write(
        ".riskgrep.toml",
        format!("{limits}[git]\non_partial = \"allow\"\n"),
    );
    synth::safetensors_past_cap(true)
        .write_to(&r.root.join(name))
        .unwrap();
    r.stage(name);
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("read only in part").not());
}

#[test]
fn a_file_read_whole_or_for_its_header_alone_does_not_block() {
    let mut vault = b"kych\0\x01\0\0".to_vec();
    vault.resize(4096, 0);
    for (name, data) in [
        ("small.txt", b"plain text\n".to_vec()),
        ("data.npy", synth::npy("<f4", &[1024, 16])),
        ("login.keychain-db", vault),
    ] {
        let r = Repo::new();
        r.write(".riskgrep.toml", synth::PART_LIMITS);
        r.write(name, data);
        r.stage(name);
        // A vault file has a finding of its own; only the wording is at issue.
        r.pre_commit()
            .assert()
            .stderr(predicate::str::contains("read only in part").not())
            .stderr(predicate::str::contains(": partial (").not());
    }
}

#[test]
fn an_archive_of_only_unknown_binaries_follows_on_skipped() {
    let r = Repo::new();
    r.write(
        "b.zip",
        synth::zip(&[("blob", vec![0u8, 1, 2, 3, 0xff, 0xfe])]),
    );
    r.stage("b.zip");
    r.pre_commit().assert().code(0);
    r.write(".riskgrep.toml", "[git]\non_skipped = \"block\"\n");
    r.pre_commit()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("riskgrep: b.zip: skipped ("));
}
