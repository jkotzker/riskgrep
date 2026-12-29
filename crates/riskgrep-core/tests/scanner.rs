//! The `RiskGrep` facade. Secrets are generated at run time and never
//! printed; assertions use statuses, scores, rule ids, and counts.

use riskgrep_core::config::{Config, Mode};
use riskgrep_core::model::{Category, Report, TargetReport, TargetStatus};
use riskgrep_core::scanner::{RiskGrep, AFTER_READ};
use riskgrep_core::synth;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

/// One cache directory for the whole test binary, warmed once, so each test
/// loads the compiled bundle instead of compiling it.
fn shared_cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let mut g = RiskGrep::with_cache_dir(Config::default(), None, Some(d.path().into()))
            .expect("scanner builds");
        let r = g.scan_bytes("warm", b"nothing here\n");
        assert_eq!(r.targets[0].status, TargetStatus::Scanned);
        d
    })
    .path()
    .to_path_buf()
}

fn scanner_in(cache: &Path) -> RiskGrep {
    RiskGrep::with_cache_dir(Config::default(), None, Some(cache.into())).unwrap()
}

fn scanner() -> RiskGrep {
    scanner_in(&shared_cache())
}

fn secret() -> Category {
    Category("secret".into())
}

fn aws_line(seed: u64) -> String {
    format!(
        "    let id = \"{}\";\n",
        synth::fake_secret("aws_access_key", seed)
    )
}

/// Set a file's mtime well into the past so a fresh stat entry is not racy.
fn age(path: &Path) {
    let f = File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
}

fn only(r: &Report) -> &TargetReport {
    assert_eq!(r.targets.len(), 1, "one target");
    &r.targets[0]
}

fn skipped(reason: &str) -> TargetStatus {
    TargetStatus::Skipped {
        reason: reason.into(),
    }
}

#[test]
fn fifo_skipped_not_opened() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("pipe");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let mut g = scanner();
    let t0 = Instant::now();
    let r = g.scan_paths(&[p]);
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(only(&r).status, skipped("not a regular file"));
}

#[test]
fn explicit_symlink_scanned() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("creds.rs");
    fs::write(&real, aws_line(11)).unwrap();
    let link = d.path().join("link.rs");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut g = scanner();
    let r = g.scan_paths(std::slice::from_ref(&link));
    let t = only(&r);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert_eq!(t.scores.get(&secret()).copied(), Some(95.0));
    assert!(t.evidence.iter().any(|e| e.rule == "aws_access_token"));
    assert_eq!(t.target, link.display().to_string());
    assert_eq!(r.summary.scores.get(&secret()).copied(), Some(95.0));
    assert_eq!(r.riskgrep_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(r.rules_bundle.len(), 64);
}

#[test]
fn walk_does_not_follow_symlinks() {
    let outside = tempfile::tempdir().unwrap();
    let secret_file = outside.path().join("creds.rs");
    fs::write(&secret_file, aws_line(12)).unwrap();
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("plain.txt"), "hello\n").unwrap();
    std::os::unix::fs::symlink(&secret_file, d.path().join("file_link.rs")).unwrap();
    std::os::unix::fs::symlink(outside.path(), d.path().join("dir_link")).unwrap();
    let mut g = scanner();
    let r = g.scan_paths(&[d.path().to_path_buf()]);
    let names: Vec<&str> = r.targets.iter().map(|t| t.target.as_str()).collect();
    assert!(!names.iter().any(|n| n.contains("dir_link/")), "{names:?}");
    for t in &r.targets {
        assert!(t.evidence.is_empty(), "no evidence through a symlink");
        if t.target.ends_with("_link.rs") || t.target.ends_with("dir_link") {
            assert_eq!(t.status, skipped("symlink not followed"));
        }
    }
    assert_eq!(r.targets.len(), 3);
    assert_eq!(r.summary.scores.get(&secret()).copied(), Some(0.0));
}

#[test]
fn walk_sorted_and_recursive() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("sub")).unwrap();
    fs::write(d.path().join("b.txt"), "b\n").unwrap();
    fs::write(d.path().join("a.txt"), "a\n").unwrap();
    fs::write(d.path().join("sub/c.rs"), aws_line(13)).unwrap();
    let mut g = scanner();
    let r = g.scan_paths(&[d.path().to_path_buf()]);
    let names: Vec<String> = r.targets.iter().map(|t| t.target.clone()).collect();
    let base = d.path().display().to_string();
    assert_eq!(
        names,
        vec![
            format!("{base}/a.txt"),
            format!("{base}/b.txt"),
            format!("{base}/sub/c.rs"),
        ]
    );
    assert_eq!(r.summary.scores.get(&secret()).copied(), Some(95.0));
}

#[test]
fn walk_limit_unscanned() {
    let d = tempfile::tempdir().unwrap();
    for i in 0..5 {
        fs::write(d.path().join(format!("f{i}.txt")), "x\n").unwrap();
    }
    let mut cfg = Config::default();
    cfg.limits.walk_files = 3;
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    let r = g.scan_paths(&[d.path().to_path_buf()]);
    let dir = r
        .targets
        .iter()
        .find(|t| t.target == d.path().display().to_string())
        .expect("directory target");
    // A truncated walk is an error, so `on_error` applies to it.
    assert_eq!(
        dir.status,
        TargetStatus::Unscanned {
            reason: "directory walk stopped at the limit of 3 files (limits.walk_files)".into()
        }
    );
    let files = r
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Scanned)
        .count();
    assert_eq!(files, 3);
    let scanned: Vec<String> = r
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Scanned)
        .map(|t| t.target.clone())
        .collect();
    let base = d.path().display().to_string();
    assert_eq!(
        scanned,
        (0..3)
            .map(|i| format!("{base}/f{i}.txt"))
            .collect::<Vec<_>>()
    );
    assert_eq!(r.summary.unscanned, 1);
    assert_eq!(r.summary.partial, 0);
}

#[test]
fn walk_skips_fifo_and_completes() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), "a\n").unwrap();
    fs::write(d.path().join("z.txt"), "z\n").unwrap();
    let p = d.path().join("m_pipe");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let t0 = Instant::now();
    let r = scanner().scan_paths(&[d.path().to_path_buf()]);
    assert!(t0.elapsed() < Duration::from_secs(1));
    let statuses: Vec<(String, TargetStatus)> = r
        .targets
        .iter()
        .map(|t| (t.target.clone(), t.status.clone()))
        .collect();
    let base = d.path().display().to_string();
    assert_eq!(
        statuses,
        vec![
            (format!("{base}/a.txt"), TargetStatus::Scanned),
            (format!("{base}/m_pipe"), skipped("not a regular file")),
            (format!("{base}/z.txt"), TargetStatus::Scanned),
        ]
    );
}

#[test]
fn cache_hit_loads_no_bundle() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(14)).unwrap();
    age(&f);
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    let mut g = scanner();
    let second = g.scan_paths(std::slice::from_ref(&f));
    assert_eq!(first, second);
    assert_eq!(only(&second).scores.get(&secret()).copied(), Some(95.0));
    assert!(!g.bundle_loaded(), "a cache hit must not load the bundle");
}

/// A DER private key layout (PKCS#1 version 0) with random bytes after the
/// header, generated at run time.
fn der_key_bytes(seed: u64) -> Vec<u8> {
    let mut body = vec![0u8; 0x40];
    synth::Rng::new(seed).fill(&mut body);
    let mut b = vec![0x30, 0x46, 0x02, 0x01, 0x00, 0x02];
    b.extend(body);
    b
}

#[test]
fn text_flag_marks_line_addressable_content() {
    let d = tempfile::tempdir().unwrap();
    let txt = d.path().join("creds.rs");
    fs::write(&txt, aws_line(21)).unwrap();
    let der = d.path().join("id.der");
    fs::write(&der, der_key_bytes(22)).unwrap();
    let emb = d.path().join("emb.safetensors");
    fs::write(
        &emb,
        synth::safetensors(&[("speaker_embedding", "F32", &[1, 192])]),
    )
    .unwrap();
    let png = d.path().join("a.png");
    fs::write(&png, synth::png_1x1()).unwrap();
    for f in [&txt, &der, &emb, &png] {
        age(f);
    }
    let files = [txt.clone(), der.clone(), emb.clone(), png.clone()];
    let first = scanner().scan_paths(&files);
    let mut g = scanner();
    let second = g.scan_paths(&files);
    assert!(!g.bundle_loaded(), "second run is served from the cache");
    for r in [&first, &second] {
        let text: Vec<bool> = r.targets.iter().map(|t| t.text).collect();
        assert_eq!(text, [true, false, false, false]);
        assert!(r.targets[1].scores[&secret()] >= 90.0, "DER key found");
    }
    assert!(
        scanner()
            .scan_bytes("<stdin>", aws_line(23).as_bytes())
            .targets[0]
            .text
    );
    assert!(
        scanner()
            .scan_blob("a.rs", b"blob-text", aws_line(24).as_bytes(), None)
            .text
    );
    assert!(
        !scanner()
            .scan_blob("k.der", b"blob-der", &der_key_bytes(25), None)
            .text
    );
    let gone = scanner().scan_paths(&[d.path().join("absent.txt")]);
    assert!(!only(&gone).text);
}

#[test]
fn evidence_carries_its_rules_line_completeness() {
    let d = tempfile::tempdir().unwrap();
    let tok = d.path().join("creds.rs");
    fs::write(&tok, aws_line(26)).unwrap();
    let pem = d.path().join("key.txt");
    fs::write(&pem, synth::fake_pem("RSA PRIVATE KEY", 144, 27)).unwrap();
    for f in [&tok, &pem] {
        age(f);
    }
    let files = [tok.clone(), pem.clone()];
    let first = scanner().scan_paths(&files);
    let mut g = scanner();
    let second = g.scan_paths(&files);
    assert!(!g.bundle_loaded());
    for r in [&first, &second] {
        let flags = |i: usize| -> Vec<(String, bool)> {
            r.targets[i]
                .evidence
                .iter()
                .map(|e| (e.rule.clone(), e.line_complete))
                .collect()
        };
        assert_eq!(flags(0), [("aws_access_token".to_string(), true)]);
        assert_eq!(flags(1), [("private_key".to_string(), false)]);
    }
}

#[test]
fn content_hit_after_racy_stat_loads_no_bundle() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(15)).unwrap();
    // mtime is now: the stat entry is racy, so the next run re-hashes.
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    let mut g = scanner();
    let second = g.scan_paths(std::slice::from_ref(&f));
    assert_eq!(first, second);
    assert!(!g.bundle_loaded());
}

#[test]
fn missing_sidecar_falls_back_to_full_load() {
    let cache = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(16)).unwrap();
    age(&f);
    // Copy the warmed bundle (not its sidecar) into a fresh cache.
    let bundles = cache.path().join("bundles");
    fs::create_dir_all(&bundles).unwrap();
    fs::set_permissions(
        cache.path(),
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    fs::set_permissions(
        &bundles,
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    for e in fs::read_dir(shared_cache().join("bundles")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "yxb") {
            fs::copy(&p, bundles.join(p.file_name().unwrap())).unwrap();
        }
    }
    let first = scanner_in(cache.path()).scan_paths(std::slice::from_ref(&f));
    // The full load wrote the sidecar; remove it again.
    for e in fs::read_dir(&bundles).unwrap() {
        let p = e.unwrap().path();
        if p.to_string_lossy().ends_with(".meta.json") {
            fs::remove_file(p).unwrap();
        }
    }
    let mut g = scanner_in(cache.path());
    let second = g.scan_paths(std::slice::from_ref(&f));
    assert_eq!(first, second);
    assert!(
        g.bundle_loaded(),
        "no sidecar: scoring needs the full bundle"
    );
    let mut h = scanner_in(cache.path());
    assert_eq!(h.scan_paths(std::slice::from_ref(&f)), first);
    assert!(!h.bundle_loaded(), "the full load rewrote the sidecar");
}

/// A private copy of the default rules in the shared cache, where other tests
/// leave rules of their own, without cached evidence.
fn copied_rules() -> TempDir {
    let key = scanner()
        .scan_bytes("a.txt", b"nothing here\n")
        .rules_bundle;
    let cache = tempfile::tempdir().unwrap();
    let to = cache.path().join("bundles");
    fs::create_dir(&to).unwrap();
    for e in fs::read_dir(shared_cache().join("bundles")).unwrap() {
        let e = e.unwrap();
        if [".yxb", ".meta.json"]
            .map(|x| format!("{key}{x}").into())
            .contains(&e.file_name())
        {
            fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
    cache
}

fn rules_file(cache: &Path, ext: &str) -> PathBuf {
    let files = fs::read_dir(cache.join("bundles")).unwrap();
    let mut files = files.map(|e| e.unwrap().path());
    let file = files.find(|p| p.to_string_lossy().ends_with(ext));
    file.expect("a file of the rules cache")
}

/// A flipped bit in a rule's text in the cached file kept the rule from
/// matching, and the file with the secret scored 0 as `scanned`. The text is
/// there more than once, and each is damaged here.
#[test]
fn a_secret_is_found_with_damaged_compiled_rules() {
    for (text, kind) in [("ghp_", "github_pat"), ("AKIA", "aws_access_key")] {
        let line = format!("let id = \"{}\";\n", synth::fake_secret(kind, 41));
        let cache = copied_rules();
        let file = rules_file(cache.path(), ".yxb");
        let whole = fs::read(&file).unwrap();
        let mut damaged = whole.clone();
        for i in 0..whole.len() {
            if whole[i..].starts_with(text.as_bytes()) {
                damaged[i] ^= 1;
            }
        }
        assert!(damaged != whole, "{text} is not in the rules");
        fs::write(&file, &damaged).unwrap();
        let r = scanner_in(cache.path()).scan_bytes("id.rs", line.as_bytes());
        let t = only(&r);
        assert_eq!(t.status, TargetStatus::Scanned);
        assert_eq!(t.scores[&secret()], 95.0, "{text}");
    }
}

/// A cached result is scored with the stored metadata alone, so damage to a
/// weight there would change the score of a file scanned before.
#[test]
fn a_cached_result_keeps_its_score_with_damaged_metadata() {
    let cache = copied_rules();
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(42)).unwrap();
    age(&f);
    let first = scanner_in(cache.path()).scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&first).scores[&secret()], 95.0);
    let side = rules_file(cache.path(), ".meta.json");
    let whole = fs::read_to_string(&side).unwrap();
    let damaged = whole.replace("\"weight\":95", "\"weight\":15");
    assert!(damaged != whole, "no weight of 95");
    fs::write(&side, damaged).unwrap();
    let mut g = scanner_in(cache.path());
    assert_eq!(g.scan_paths(std::slice::from_ref(&f)), first);
    assert!(g.bundle_loaded(), "the metadata came from the rules");
    let mut h = scanner_in(cache.path());
    assert_eq!(h.scan_paths(std::slice::from_ref(&f)), first);
    assert!(!h.bundle_loaded(), "the metadata was written again");
}

static HOOK_TARGET: Mutex<Option<PathBuf>> = Mutex::new(None);
/// Path whose read time the hook records, and the recorded time.
static TIME_TARGET: Mutex<Option<(PathBuf, Option<SystemTime>)>> = Mutex::new(None);

/// The one `AFTER_READ` hook of this test binary.
fn test_hook(p: &Path) {
    if let Some((path, at)) = TIME_TARGET.lock().unwrap().as_mut() {
        if path == p {
            *at = Some(SystemTime::now());
        }
    }
    append_hook(p);
}

fn append_hook(p: &Path) {
    let mut t = HOOK_TARGET.lock().unwrap();
    if t.as_deref() == Some(p) {
        *t = None;
        let mut f = File::options().append(true).open(p).unwrap();
        f.write_all(aws_line(17).as_bytes()).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(30))
            .unwrap();
    }
}

#[test]
fn modified_during_scan_not_cached() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("notes.rs");
    fs::write(&f, "fn main() {}\n").unwrap();
    age(&f);
    let real = fs::canonicalize(&f).unwrap();
    *HOOK_TARGET.lock().unwrap() = Some(real);
    let _ = AFTER_READ.set(test_hook);
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&first).status, TargetStatus::Scanned);
    assert_eq!(only(&first).scores.get(&secret()).copied(), Some(0.0));
    // The file now holds a key; a later scan must see it, not a stale hit.
    let second = scanner().scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&second).scores.get(&secret()).copied(), Some(95.0));
}

#[test]
fn stat_entry_time_is_taken_before_the_read() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("timed.rs");
    fs::write(&f, aws_line(26)).unwrap();
    age(&f);
    let real = fs::canonicalize(&f).unwrap();
    *TIME_TARGET.lock().unwrap() = Some((real.clone(), None));
    let _ = AFTER_READ.set(test_hook);
    let r = scanner().scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&r).scores[&secret()], 95.0);
    let read_at = TIME_TARGET
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .1
        .expect("hook ran");
    let read_at_ns = read_at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let db = rusqlite::Connection::open(shared_cache().join("evidence.sqlite")).unwrap();
    let written: i64 = db
        .query_row(
            "SELECT written_at_ns FROM stat WHERE realpath = ?1",
            [std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str())],
            |row| row.get(0),
        )
        .expect("stat row written");
    assert!(
        written <= read_at_ns,
        "stat write time must precede the read, not follow the scan"
    );
}

#[test]
fn archive_unscanned() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a.7z");
    fs::write(&f, b"7z\xbc\xaf\x27\x1crest of a 7z archive").unwrap();
    let r = scanner().scan_paths(&[f]);
    assert_eq!(
        only(&r).status,
        TargetStatus::Unscanned {
            reason: "7z not scanned in v1".into()
        }
    );
    assert_eq!(r.summary.unscanned, 1);
}

#[test]
fn image_skipped() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a.png");
    fs::write(&f, b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").unwrap();
    let r = scanner().scan_paths(&[f]);
    assert!(matches!(only(&r).status, TargetStatus::Skipped { .. }));
    assert!(only(&r).scores.is_empty());
}

fn skipped_reason(t: &TargetReport) -> &str {
    match &t.status {
        TargetStatus::Skipped { reason } => reason,
        s => panic!("expected skipped, got {s:?}"),
    }
}

#[test]
fn a_valid_image_is_skipped_as_an_image() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("pixel");
    fs::write(&f, synth::png_1x1()).unwrap();
    let r = scanner().scan_paths(&[f]);
    assert_eq!(skipped_reason(only(&r)), "png image not scanned in v1");
}

#[test]
fn text_that_starts_like_an_image_is_scanned() {
    let d = tempfile::tempdir().unwrap();
    let key = aws_line(31);
    let mut g = scanner();
    for (name, prefix) in [
        ("gif8.txt", &b"GIF8 notes for the rollout\n"[..]),
        ("gif89a", b"GIF89a\n"),
        ("png4", b"\x89PNG"),
        ("jpeg3", b"\xFF\xD8\xFF"),
    ] {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(key.as_bytes());
        let f = d.path().join(name);
        fs::write(&f, &bytes).unwrap();
        let r = g.scan_paths(&[f]);
        let t = only(&r);
        assert_eq!(t.status, TargetStatus::Scanned, "{name}");
        assert!(t.scores[&secret()] >= 95.0, "{name}");
    }
}

#[test]
fn an_image_prefix_followed_by_nul_bytes_is_skipped_as_unknown_binary() {
    let d = tempfile::tempdir().unwrap();
    let mut g = scanner();
    for (name, mut bytes) in [
        ("png", b"\x89PNG\r\n\x1a\n".to_vec()),
        ("webp", b"RIFF\0\0\0\0WEBP".to_vec()),
        ("tiff", b"II*\0".to_vec()),
    ] {
        bytes.resize(bytes.len() + 64, 0);
        let f = d.path().join(name);
        fs::write(&f, &bytes).unwrap();
        let r = g.scan_paths(&[f]);
        assert_eq!(
            skipped_reason(only(&r)),
            "binary file of unknown format",
            "{name}"
        );
    }
}

#[test]
fn git_blobs_are_classified_by_structure_too() {
    let mut g = scanner();
    let key = aws_line(32);
    let mut text = b"GIF8 notes\n".to_vec();
    text.extend_from_slice(key.as_bytes());
    let t = g.scan_blob("gif8.txt", b"b1", &text, None);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(t.scores[&secret()] >= 95.0);
    let t = g.scan_blob("pixel", b"b2", &synth::png_1x1(), None);
    assert_eq!(skipped_reason(&t), "png image not scanned in v1");
}

fn padded(magic: &[u8]) -> Vec<u8> {
    let mut v = magic.to_vec();
    v.resize(magic.len() + 32, 1);
    v
}

fn bzip2_head() -> Vec<u8> {
    let mut v = b"BZh9\x31\x41\x59\x26\x53\x59".to_vec();
    v.extend_from_slice(&[0x5A; 64]);
    v
}

#[test]
fn archives_and_compressed_streams_on_standard_input_are_unscanned() {
    let member = || vec![("a.txt", aws_line(33).into_bytes())];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("zip", synth::zip(&member())),
        ("gzip", synth::gzip(aws_line(33).as_bytes())),
        ("tar", synth::tar(&member())),
        ("bzip2", bzip2_head()),
        ("xz", padded(&[0xFD, b'7', b'z', b'X', b'Z', 0])),
        ("7z", padded(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])),
        ("pdf", b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec()),
        ("sqlite", synth::sqlite("t", "c", aws_line(33).as_bytes())),
    ];
    for (format, bytes) in cases {
        let r = scanner().scan_bytes("<stdin>", &bytes);
        let t = only(&r);
        assert_eq!(
            t.status,
            TargetStatus::Unscanned {
                reason: format!("{format} not scanned on standard input")
            },
            "{format}"
        );
        assert_eq!(r.summary.unscanned, 1, "{format}");
        assert_eq!(r.summary.scanned, 0, "{format}");
    }
}

#[test]
fn an_archive_on_standard_input_is_still_scanned_as_bytes() {
    // An uncompressed tar holds its member's text as it is.
    let tar = synth::tar(&[("a.txt", aws_line(34).into_bytes())]);
    let r = scanner().scan_bytes("<stdin>", &tar);
    let t = only(&r);
    assert!(matches!(t.status, TargetStatus::Unscanned { .. }));
    assert!(t.scores[&secret()] >= 95.0, "{:?}", t.scores);
    assert!(!t.text, "an unscanned target has no line numbers to match");
    assert!(!t.evidence.is_empty());
}

#[test]
fn standard_input_of_no_known_container_keeps_its_status() {
    let mut g = scanner();
    let text = g.scan_bytes("<stdin>", aws_line(35).as_bytes());
    assert_eq!(only(&text).status, TargetStatus::Scanned);
    assert!(only(&text).scores[&secret()] >= 95.0);
    // Bytes of no known format, text that starts like an image or like
    // bzip2, and an image itself are scanned as before.
    let mut lookalike = b"GIF8 notes\n".to_vec();
    lookalike.extend_from_slice(aws_line(36).as_bytes());
    let mut bzh = b"BZh9 is a note\n".to_vec();
    bzh.extend_from_slice(aws_line(37).as_bytes());
    let mut binary = b"\0\x01\x02 ".to_vec();
    binary.extend_from_slice(aws_line(38).as_bytes());
    for (what, bytes) in [
        ("text that starts like a GIF", lookalike),
        ("text that starts like bzip2", bzh),
        ("binary of no known format", binary),
        ("a PNG", synth::png_1x1()),
    ] {
        let r = g.scan_bytes("<stdin>", &bytes);
        assert_eq!(only(&r).status, TargetStatus::Scanned, "{what}");
    }
}

#[test]
fn unreadable_reports_error_kind() {
    let d = tempfile::tempdir().unwrap();
    let r = scanner().scan_paths(&[d.path().join("missing.txt")]);
    match &only(&r).status {
        TargetStatus::Unscanned { reason } => assert!(reason.contains("NotFound"), "{reason}"),
        s => panic!("unexpected {s:?}"),
    }
}

#[test]
fn stdin_never_cached() {
    let text = aws_line(18);
    let r = scanner().scan_bytes("<stdin>", text.as_bytes());
    let t = only(&r);
    assert_eq!(t.target, "<stdin>");
    assert_eq!(t.scores.get(&secret()).copied(), Some(95.0));
    let mut g = scanner();
    let again = g.scan_bytes("<stdin>", text.as_bytes());
    assert_eq!(again, r);
    assert!(
        g.bundle_loaded(),
        "raw text is always scanned, never cached"
    );
}

#[test]
fn stdin_over_limit_partial() {
    let mut cfg = Config::default();
    cfg.limits.text_max = 1024;
    cfg.limits.sample = 256;
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    let r = g.scan_bytes("<stdin>", synth::source_text(4096, 1).as_bytes());
    assert!(matches!(only(&r).status, TargetStatus::Partial { .. }));
}

#[test]
fn blob_only_lines() {
    let text = format!("fn main() {{}}\n{}// end\n", aws_line(19));
    let mut g = scanner();
    let all = g.scan_blob("src/a.rs", b"blob-1", text.as_bytes(), None);
    assert_eq!(all.scores.get(&secret()).copied(), Some(95.0));
    let some = g.scan_blob(
        "src/a.rs",
        b"blob-1",
        text.as_bytes(),
        Some(std::slice::from_ref(&(5..=9))),
    );
    assert!(some.evidence.is_empty());
    assert_eq!(some.scores.get(&secret()).copied(), Some(0.0));
    let hit = g.scan_blob(
        "src/a.rs",
        b"blob-1",
        text.as_bytes(),
        Some(std::slice::from_ref(&(2..=2))),
    );
    assert_eq!(hit.scores.get(&secret()).copied(), Some(95.0));
}

#[test]
fn blob_cached_by_id() {
    let text = aws_line(20);
    let a = scanner().scan_blob("src/b.rs", b"blob-2", text.as_bytes(), None);
    let mut g = scanner();
    let b = g.scan_blob("src/b.rs", b"blob-2", text.as_bytes(), None);
    assert_eq!(a, b);
    assert!(!g.bundle_loaded());
}

#[test]
fn ignore_rules_suppress_before_scoring() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(21)).unwrap();
    let ignore = riskgrep_core::suppress::IgnoreRules::new(riskgrep_core::suppress::IgnoreSpec {
        paths: vec![],
        rules: vec![riskgrep_core::suppress::RuleIgnore {
            path: "**/creds.rs".into(),
            rules: vec!["aws_access_token".into()],
        }],
    })
    .unwrap();
    let cfg = Config {
        ignore,
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    let r = g.scan_paths(&[f]);
    let t = only(&r);
    // The key line matches only `aws_access_token`; with it ignored, nothing
    // is left to score.
    assert!(t.evidence.is_empty());
    assert_eq!(t.suppressed, 1);
    assert_eq!(t.scores.get(&secret()).copied(), Some(0.0));
}

#[test]
fn weight_override_changes_score() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(22)).unwrap();
    age(&f);
    let _ = scanner().scan_paths(std::slice::from_ref(&f));
    let mut cfg = Config::default();
    cfg.weight_overrides
        .insert("secrets_core:aws_access_token".into(), 10.0);
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    let r = g.scan_paths(&[f]);
    let t = only(&r);
    let ev = t
        .evidence
        .iter()
        .find(|e| e.rule == "aws_access_token")
        .unwrap();
    assert_eq!(ev.weight, 10.0);
    assert!(t.scores[&secret()] < 95.0);
}

#[test]
fn unknown_ruleset_is_an_error() {
    let cfg = Config {
        rulesets: vec!["no_such_ruleset".into()],
        ..Config::default()
    };
    let err = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache()))
        .err()
        .expect("error");
    assert!(err.to_string().contains("no_such_ruleset"));
}

#[test]
fn category_filter_limits_scores() {
    let cfg = Config {
        categories: Some(vec![Category("biometric".into())]),
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    let r = g.scan_bytes("<stdin>", aws_line(23).as_bytes());
    let t = only(&r);
    assert!(t.evidence.is_empty());
    assert!(!t.scores.contains_key(&secret()));
}

#[test]
fn no_cache_directory_still_scans() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(24)).unwrap();
    let mut g = RiskGrep::with_cache_dir(Config::default(), None, None).unwrap();
    let r = g.scan_paths(&[f]);
    assert_eq!(only(&r).scores.get(&secret()).copied(), Some(95.0));
}

/// Wall time of `RiskGrep::new` plus `scan_paths`, in-process. Run with
/// `cargo test --release -p riskgrep-core --test scanner -- --ignored --nocapture`.
#[test]
#[ignore]
fn perf_timings() {
    let cache = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let small = d.path().join("small.rs");
    fs::write(&small, synth::source_text(4096, 2)).unwrap();
    age(&small);
    let t0 = Instant::now();
    let _ = scanner_in(cache.path()).scan_paths(std::slice::from_ref(&small));
    eprintln!("cold (bundle compile + 4 KB): {:?}", t0.elapsed());
    let mut cached = Vec::new();
    let mut uncached = Vec::new();
    for i in 0..50u64 {
        let t = Instant::now();
        let mut g = scanner_in(cache.path());
        let _ = g.scan_paths(std::slice::from_ref(&small));
        cached.push(t.elapsed());
        assert!(!g.bundle_loaded());
        let big = d.path().join(format!("big{i}.rs"));
        fs::write(&big, synth::source_text(65_536, 100 + i)).unwrap();
        let t = Instant::now();
        let mut g = scanner_in(cache.path());
        let _ = g.scan_paths(std::slice::from_ref(&big));
        uncached.push(t.elapsed());
    }
    for (name, mut v) in [("cached 4 KB", cached), ("uncached 64 KB", uncached)] {
        v.sort();
        eprintln!(
            "{name}: median {:?}, p95 {:?}",
            v[v.len() / 2],
            v[v.len() * 95 / 100]
        );
    }
}

#[test]
fn repository_baseline_suppresses() {
    let repo = tempfile::tempdir().unwrap();
    let f = repo.path().join("creds.rs");
    fs::write(&f, aws_line(25)).unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&first).scores[&secret()], 95.0);
    let rel = |t: &str| {
        fs::canonicalize(t)
            .unwrap()
            .strip_prefix(&root)
            .unwrap()
            .display()
            .to_string()
    };
    let b = riskgrep_core::suppress::Baseline::create(&first.targets, rel).unwrap();
    b.save(&repo.path().join(".riskgrep-baseline.json"))
        .unwrap();
    let mut g =
        RiskGrep::with_cache_dir(Config::default(), Some(repo.path()), Some(shared_cache()))
            .unwrap();
    let r = g.scan_paths(&[f]);
    let t = only(&r);
    assert!(t.evidence.is_empty());
    assert!(t.suppressed >= 1);
    assert_eq!(t.scores[&secret()], 0.0);
    assert_eq!(r.summary.suppressed, t.suppressed);
}

fn baseline_repo(seed: u64) -> (TempDir, PathBuf) {
    let repo = tempfile::tempdir().unwrap();
    let f = repo.path().join("creds.rs");
    fs::write(&f, aws_line(seed)).unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    let rel = |t: &str| {
        fs::canonicalize(t)
            .unwrap()
            .strip_prefix(&root)
            .unwrap()
            .display()
            .to_string()
    };
    let b = riskgrep_core::suppress::Baseline::create(&first.targets, rel).unwrap();
    b.save(&repo.path().join(".riskgrep-baseline.json"))
        .unwrap();
    (repo, f)
}

#[test]
fn untrusted_baseline_ignored_for_claude_code_honoured_for_git() {
    let (repo, f) = baseline_repo(27);
    let scan = |mode: Mode| {
        let cfg = Config {
            mode,
            ..Config::default()
        };
        let mut g = RiskGrep::with_cache_dir(cfg, Some(repo.path()), Some(shared_cache())).unwrap();
        g.scan_paths(std::slice::from_ref(&f))
    };
    let claude = scan(Mode::ClaudeCode);
    assert_eq!(only(&claude).scores[&secret()], 95.0);
    assert_eq!(only(&claude).suppressed, 0);
    let git = scan(Mode::Git);
    assert!(only(&git).evidence.is_empty());
    assert_eq!(only(&git).scores[&secret()], 0.0);
    // Trusted in the user config: Claude Code honours it too.
    let cfg = Config {
        mode: Mode::ClaudeCode,
        trusted_repos: vec![repo.path().to_path_buf()],
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, Some(repo.path()), Some(shared_cache())).unwrap();
    let trusted = g.scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&trusted).scores[&secret()], 0.0);
}

#[test]
fn close_cache_checkpoints_and_keeps_scanning() {
    let cache = copied_rules();
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("creds.rs");
    fs::write(&f, aws_line(34)).unwrap();
    age(&f);
    let mut g = scanner_in(cache.path());
    let first = g.scan_paths(std::slice::from_ref(&f));
    let wal = cache.path().join("evidence.sqlite-wal");
    assert!(
        fs::metadata(&wal).is_ok_and(|m| m.len() > 0),
        "the scan wrote to the WAL"
    );
    g.close_cache();
    // Closing the last connection checkpoints the WAL into the database.
    assert!(
        fs::metadata(&wal).map_or(true, |m| m.len() == 0),
        "WAL left with {} bytes",
        fs::metadata(&wal).map_or(0, |m| m.len())
    );
    // Still usable, uncached.
    assert_eq!(g.scan_paths(std::slice::from_ref(&f)), first);
    assert!(fs::metadata(&wal).map_or(true, |m| m.len() == 0));
    // The checkpointed rows are there for the next process.
    let mut h = scanner_in(cache.path());
    assert_eq!(h.scan_paths(std::slice::from_ref(&f)), first);
    assert!(!h.bundle_loaded(), "evidence was persisted before close");
}

fn biometric() -> Category {
    Category("biometric".into())
}

/// A scanner whose limits are small enough that a few KB is "large".
fn small_limits() -> RiskGrep {
    let mut cfg = Config::default();
    cfg.limits.text_max = 1024;
    cfg.limits.sample = 256;
    RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap()
}

#[test]
fn npz_over_text_limit_scores_like_small() {
    let d = tempfile::tempdir().unwrap();
    let small = d.path().join("small.npz");
    let large = d.path().join("large.npz");
    fs::write(
        &small,
        synth::npz(&[("vectors.npy", synth::npy("<f4", &[100, 192]))]),
    )
    .unwrap();
    let big = synth::npz(&[("vectors.npy", synth::npy("<f4", &[12_000, 192]))]);
    assert!(big.len() > 8 << 20, "{}", big.len());
    fs::write(&large, big).unwrap();
    let r = scanner().scan_paths(&[small, large]);
    for t in &r.targets {
        assert_eq!(t.status, TargetStatus::Scanned, "{}", t.target);
        assert_eq!(t.scores[&biometric()], 70.0, "{}", t.target);
    }
}

#[test]
fn npz_over_text_limit_with_a_thousand_members_scores_like_small() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("manymembers.npz");
    let names: Vec<String> = (0..1000).map(|i| format!("m{i:05}.npy")).collect();
    let members: Vec<(&str, Vec<u8>)> = names
        .iter()
        .map(|n| (n.as_str(), synth::npy("<f4", &[5, 512])))
        .collect();
    let big = synth::npz(&members);
    assert!(big.len() > 8 << 20, "{}", big.len());
    fs::write(&f, big).unwrap();
    let r = scanner().scan_paths(&[f]);
    let t = only(&r);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert_eq!(t.scores[&biometric()], 94.0);
}

/// Offsets of the central and local headers of the member called `name`.
fn member_headers(data: &[u8], name: &str) -> (usize, usize) {
    let mut at = 0;
    while let Some(i) = data[at..].windows(4).position(|w| w == b"PK\x01\x02") {
        let cd = at + i;
        let len = u16::from_le_bytes([data[cd + 28], data[cd + 29]]) as usize;
        if &data[cd + 46..cd + 46 + len] == name.as_bytes() {
            let local = u32::from_le_bytes(data[cd + 42..cd + 46].try_into().unwrap());
            return (cd, local as usize);
        }
        at = cd + 4;
    }
    panic!("no member {name}");
}

fn put_u32(data: &mut [u8], at: usize, v: u32) {
    data[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

type Damage = fn(&mut [u8], usize, usize);

fn wrong_crc(data: &mut [u8], cd: usize, local: usize) {
    put_u32(data, cd + 16, 0);
    put_u32(data, local + 14, 0);
}

fn understated_size(data: &mut [u8], cd: usize, local: usize) {
    put_u32(data, cd + 24, 64);
    put_u32(data, local + 22, 64);
}

/// An `.npz` of 128-wide embeddings named `names`, with member `damaged`
/// damaged; with `large` a trailing member makes it exceed the 1 KiB limit of
/// [`small_limits`].
fn damaged_npz(names: &[&str], damaged: &str, damage: Damage, large: bool) -> Vec<u8> {
    let mut members: Vec<(&str, Vec<u8>)> = names
        .iter()
        .map(|n| (*n, synth::npy("<f4", &[1, 128])))
        .collect();
    if large {
        members.push(("zz_noise.npy", synth::npy("<i4", &[5000])));
    }
    let mut data = synth::npz(&members);
    let (cd, local) = member_headers(&data, damaged);
    damage(&mut data, cd, local);
    data
}

fn scan_npz(large: bool, data: Vec<u8>) -> (TargetStatus, f64) {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("m.npz");
    assert!(!large || data.len() > 1024, "{}", data.len());
    fs::write(&f, data).unwrap();
    age(&f);
    let mut g = if large { small_limits() } else { scanner() };
    let r = g.scan_paths(&[f]);
    let t = only(&r);
    (t.status.clone(), t.scores[&biometric()])
}

fn unread(i: usize) -> TargetStatus {
    TargetStatus::Partial {
        not_read: format!("npz member {i} could not be read"),
    }
}

#[test]
fn npz_with_unreadable_npy_member_is_partial() {
    for large in [false, true] {
        for damage in [wrong_crc as Damage, understated_size] {
            let data = damaged_npz(&["bad.npy"], "bad.npy", damage, large);
            let (status, score) = scan_npz(large, data);
            assert_eq!(status, unread(0), "large {large}");
            assert_eq!(score, 0.0);
        }
    }
}

#[test]
fn npz_unreadable_member_keeps_the_score_of_readable_ones() {
    // One qualifying readable member and one unreadable, in either order,
    // read whole and over the limit: the score of the readable one is kept
    // and the file is partial in both.
    for large in [false, true] {
        for (names, bad, index) in [
            (["alice.npy", "bad.npy"], "bad.npy", 1),
            (["bad.npy", "alice.npy"], "bad.npy", 0),
        ] {
            let data = damaged_npz(&names, bad, wrong_crc, large);
            let (status, score) = scan_npz(large, data);
            assert_eq!(status, unread(index), "large {large}");
            assert_eq!(score, 70.0, "large {large}");
        }
    }
}

#[test]
fn npz_unreadable_member_that_is_not_npy_is_reported_as_in_any_zip() {
    for large in [false, true] {
        for damage in [wrong_crc as Damage, understated_size] {
            let data = damaged_npz(&["alice.npy", "notes.txt"], "notes.txt", damage, large);
            let (status, score) = scan_npz(large, data);
            assert_eq!(
                status,
                TargetStatus::Partial {
                    not_read: "member 2 unreadable".into()
                },
                "large {large}"
            );
            assert_eq!(score, 70.0, "large {large}");
        }
    }
}

#[test]
fn npz_wrong_checksum_on_a_member_past_the_bytes_read_is_not_noticed() {
    // Only the first 4,096 bytes of a member are read, so its checksum is not
    // checked; the documentation says so.
    let mut data = synth::npz(&[("big.npy", synth::npy("<f4", &[40, 128]))]);
    let (cd, local) = member_headers(&data, "big.npy");
    wrong_crc(&mut data, cd, local);
    assert!(data.len() > 4096);
    let (status, score) = scan_npz(false, data);
    assert_eq!(status, TargetStatus::Scanned);
    assert_eq!(score, 70.0);
}

#[test]
fn npz_with_unreadable_member_is_never_cached_as_scanned() {
    let data = damaged_npz(&["alice.npy", "bad.npy"], "bad.npy", wrong_crc, false);
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("cached.npz");
    fs::write(&f, data).unwrap();
    age(&f);
    // Separate scanners over one cache directory: the second run would read
    // the first run's row if one were written.
    for run in 0..2 {
        let r = scanner().scan_paths(std::slice::from_ref(&f));
        let t = only(&r);
        assert_eq!(t.status, unread(1), "run {run}");
        assert_eq!(t.scores[&biometric()], 70.0, "run {run}");
    }
}

/// An `.npz` of `count` members named `.npy`, small integer arrays except an
/// embedding-shaped float array at index `tensor_at`.
fn npz_with_a_tensor_at(count: usize, tensor_at: usize) -> Vec<u8> {
    let names: Vec<String> = (0..count).map(|i| format!("m{i:05}.npy")).collect();
    let members: Vec<(&str, Vec<u8>)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let npy = if i == tensor_at {
                synth::npy("<f4", &[1, 512])
            } else {
                synth::npy("<i4", &[4])
            };
            (n.as_str(), npy)
        })
        .collect();
    synth::npz(&members)
}

fn past_the_cap(count: usize) -> TargetStatus {
    TargetStatus::Partial {
        not_read: format!("npz members past the first 1024 not read ({count} members)"),
    }
}

#[test]
fn npz_with_members_past_the_cap_is_partial() {
    // Read whole and over the text limit, the tensor in the last member read
    // and in the first one not read.
    for large in [false, true] {
        let (status, score) = scan_npz(large, npz_with_a_tensor_at(1024, 1023));
        assert_eq!(status, TargetStatus::Scanned, "large {large}");
        assert_eq!(score, 70.0, "large {large}");
        let (status, score) = scan_npz(large, npz_with_a_tensor_at(1025, 1023));
        assert_eq!(status, past_the_cap(1025), "large {large}");
        assert_eq!(score, 70.0, "large {large}");
        let (status, score) = scan_npz(large, npz_with_a_tensor_at(1025, 1024));
        assert_eq!(status, past_the_cap(1025), "large {large}");
        assert_eq!(score, 0.0, "large {large}");
    }
}

#[test]
fn npz_past_the_cap_follows_on_partial_and_is_never_cached_as_scanned() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("many.npz");
    fs::write(&f, npz_with_a_tensor_at(1030, 1029)).unwrap();
    age(&f);
    for run in 0..2 {
        let r = scanner().scan_paths(std::slice::from_ref(&f));
        let t = only(&r);
        assert_eq!(t.status, past_the_cap(1030), "run {run}");
        assert!(t.unseen_part().is_some(), "run {run}");
    }
}

#[test]
fn npz_with_an_unreadable_member_names_that_before_the_cap() {
    // Both apply: the first note stays, as for several unreadable members.
    let mut data = npz_with_a_tensor_at(1030, 5);
    let (cd, local) = member_headers(&data, "m00003.npy");
    wrong_crc(&mut data, cd, local);
    for large in [false, true] {
        let (status, score) = scan_npz(large, data.clone());
        assert_eq!(status, unread(3), "large {large}");
        assert_eq!(score, 70.0, "large {large}");
    }
}

#[test]
fn npz_over_text_limit_bank_before_large_member() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("largebank.npz");
    let big = synth::npz(&[
        ("alice.npy", synth::npy("<f4", &[192])),
        ("bob.npy", synth::npy("<f4", &[192])),
        ("carol.npy", synth::npy("<f4", &[192])),
        ("zz_noise.npy", synth::npy("<f4", &[2_400_000])),
    ]);
    assert!(big.len() > 8 << 20, "{}", big.len());
    fs::write(&f, big).unwrap();
    let r = scanner().scan_paths(&[f]);
    let t = only(&r);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert_eq!(t.scores[&biometric()], 94.0);
}

#[test]
fn npz_over_text_limit_unreadable_is_unscanned() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("broken.npz");
    let mut data = synth::npz(&[("a.npy", synth::npy("<f4", &[4096]))]);
    data.truncate(data.len() - 100);
    fs::write(&f, data).unwrap();
    let r = small_limits().scan_paths(&[f]);
    assert_eq!(
        only(&r).status,
        TargetStatus::Unscanned {
            reason: "npz central directory unreadable".into()
        }
    );
    assert_eq!(r.summary.unscanned, 1);
}

/// About 4 KB of filler text ending in a key line, and the key's offset.
fn text_with_tail_key(seed: u64) -> (String, u64) {
    let mut text = synth::source_text(4000, seed);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let key = synth::fake_secret("aws_access_key", seed);
    let at = (text.len() + "id = \"".len()) as u64;
    text.push_str(&format!("id = \"{key}\"\n"));
    (text, at)
}

#[test]
fn partial_text_tail_evidence_has_file_offsets_and_no_lines() {
    let (text, at) = text_with_tail_key(31);
    let head_key = aws_line(32);
    let text = format!("{head_key}{text}");
    let at = at + head_key.len() as u64;
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("big.txt");
    fs::write(&f, &text).unwrap();
    let r = small_limits().scan_paths(&[f]);
    let t = only(&r);
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    let ev = t
        .evidence
        .iter()
        .find(|e| e.rule == "aws_access_token")
        .expect("aws evidence");
    assert_eq!(ev.locations.len(), 2);
    let head = &ev.locations[0];
    assert_eq!((head.line_start, head.line_end), (1, 1));
    let tail = &ev.locations[1];
    assert_eq!(tail.start, at);
    assert_eq!(tail.end, at + 20);
    // Lines of the unread middle are unknown, so tail lines are 0.
    assert_eq!((tail.line_start, tail.line_end), (0, 0));
}

#[test]
fn partial_blob_ignores_only_lines() {
    let (text, _) = text_with_tail_key(33);
    let lines = text.lines().count() as u32;
    let mut g = small_limits();
    // Only the last line was added; its line number within the sample is
    // far below `lines`, so filtering by line would drop it.
    let t = g.scan_blob(
        "big.txt",
        b"blob-partial",
        text.as_bytes(),
        Some(std::slice::from_ref(&(lines..=lines))),
    );
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    assert_eq!(t.scores[&secret()], 95.0);
}

fn rel_to(root: &Path) -> impl Fn(&str) -> String + '_ {
    move |t: &str| {
        fs::canonicalize(t)
            .unwrap()
            .strip_prefix(root)
            .unwrap()
            .display()
            .to_string()
    }
}

fn scan_in_repo(repo: &Path, f: &Path) -> Report {
    let mut g =
        RiskGrep::with_cache_dir(Config::default(), Some(repo), Some(shared_cache())).unwrap();
    g.scan_paths(&[f.to_path_buf()])
}

#[test]
fn baseline_of_header_evidence_follows_content() {
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let f = repo.path().join("vectors.npy");
    fs::write(&f, synth::npy_header("<f4", &[10, 192])).unwrap();
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    assert_eq!(only(&first).scores[&biometric()], 70.0);
    let b = riskgrep_core::suppress::Baseline::create(&first.targets, rel_to(&root)).unwrap();
    b.save(&repo.path().join(".riskgrep-baseline.json"))
        .unwrap();
    let known = scan_in_repo(repo.path(), &f);
    assert_eq!(only(&known).scores[&biometric()], 0.0, "unchanged: known");
    fs::write(&f, synth::npy_header("<f4", &[2000, 512])).unwrap();
    let after = scan_in_repo(repo.path(), &f);
    assert_eq!(only(&after).suppressed, 0);
    assert_eq!(only(&after).scores[&biometric()], 70.0, "changed: new");
}

#[test]
fn baseline_of_location_free_evidence_follows_content() {
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    let f = repo.path().join("speaker_notes.txt");
    fs::write(&f, "agenda\n").unwrap();
    let first = scanner().scan_paths(std::slice::from_ref(&f));
    let ev = only(&first)
        .evidence
        .iter()
        .find(|e| e.rule == "path_biometric_name")
        .expect("path rule");
    assert!(ev.locations.is_empty());
    let b = riskgrep_core::suppress::Baseline::create(&first.targets, rel_to(&root)).unwrap();
    b.save(&repo.path().join(".riskgrep-baseline.json"))
        .unwrap();
    let known = scan_in_repo(repo.path(), &f);
    assert!(only(&known).evidence.is_empty(), "unchanged: known");
    fs::write(&f, "agenda, revised\n").unwrap();
    let after = scan_in_repo(repo.path(), &f);
    assert!(only(&after)
        .evidence
        .iter()
        .any(|e| e.rule == "path_biometric_name"));
}

/// A ruleset whose one rule flags `token_[a-z]+` unless the match holds a
/// word of the `probe_words` stopword list.
fn stopword_ruleset(dir: &Path, words: &str) {
    fs::create_dir_all(dir.join("stopwords")).unwrap();
    fs::write(
        dir.join("ruleset.toml"),
        "id = \"stopword_probe\"\nversion = \"1\"\nlicence = \"MIT\"\n\
         description = \"t\"\ncategories = [\"probe\"]\n",
    )
    .unwrap();
    fs::write(
        dir.join("a.yar"),
        "rule probe_token { meta:\n category = \"probe\"\n weight = 60\n \
         post = \"stopwords\"\n stopwords = \"probe_words\"\n \
         strings: $re = /token_[a-z]+/\n condition: $re }\n",
    )
    .unwrap();
    fs::write(dir.join("stopwords/probe_words.txt"), words).unwrap();
}

#[test]
fn stopword_change_invalidates_cached_evidence() {
    let rules = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("probe.txt");
    fs::write(&f, "value = token_example\n").unwrap();
    age(&f);
    let probe = Category("probe".into());
    let score = |words: &str| {
        stopword_ruleset(rules.path(), words);
        let cfg = Config {
            rulesets: vec!["stopword_probe".into()],
            extra_ruleset_dirs: vec![rules.path().to_path_buf()],
            ..Config::default()
        };
        let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
        only(&g.scan_paths(std::slice::from_ref(&f))).scores[&probe]
    };
    assert_eq!(score("unrelated\n"), 60.0);
    assert_eq!(score("unrelated\n"), 60.0, "cached");
    assert_eq!(score("example\n"), 0.0, "stopword added");
    assert_eq!(score("unrelated\n"), 60.0, "stopword removed");
}

#[test]
fn an_unreadable_npz_member_is_a_read_failure_and_a_sample_is_not() {
    let note = Some("npz member 0 could not be read");
    let d = tempfile::tempdir().unwrap();
    for (large, data) in [
        (false, synth::npz_with_unreadable_member()),
        (true, damaged_npz(&["bad.npy"], "bad.npy", wrong_crc, true)),
    ] {
        let f = d.path().join("m.npz");
        fs::write(&f, &data).unwrap();
        age(&f);
        let mut g = if large { small_limits() } else { scanner() };
        let r = g.scan_paths(&[f]);
        assert_eq!(only(&r).unseen_part(), note, "file, large {large}");
        assert!(only(&r).read_failed, "file, large {large}");
        let t = g.scan_blob("m.npz", b"blob", &data, None);
        assert_eq!(t.unseen_part(), note, "blob, large {large}");
        assert!(t.read_failed, "blob, large {large}");
    }
}

#[test]
fn every_file_read_in_part_has_an_unseen_part() {
    let d = tempfile::tempdir().unwrap();
    for secret_read in [false, true] {
        for p in synth::partly_read_files(secret_read) {
            let f = d.path().join(p.name);
            fs::write(&f, &p.bytes).unwrap();
            age(&f);
            let mut g = small_limits();
            let want = TargetStatus::Partial {
                not_read: p.not_read.clone(),
            };
            let r = g.scan_paths(std::slice::from_ref(&f));
            let t = only(&r);
            assert_eq!(t.status, want, "{}", p.kind);
            assert_eq!(t.unseen_part(), Some(p.not_read.as_str()), "{}", p.kind);
            assert!(!t.read_failed, "{}", p.kind);
            let found = t.scores.get(&secret()).copied().unwrap_or(0.0) >= 80.0;
            assert_eq!(found, secret_read, "{}: score", p.kind);
            let t = g.scan_blob(p.name, p.name.as_bytes(), &p.bytes, None);
            assert_eq!(t.unseen_part(), Some(p.not_read.as_str()), "{}", p.kind);
            assert!(!t.read_failed, "{}", p.kind);
        }
    }
}

#[test]
fn a_safetensors_file_past_its_cap_has_an_unseen_part() {
    let d = tempfile::tempdir().unwrap();
    for secret_read in [false, true] {
        let s = synth::safetensors_past_cap(secret_read);
        let f = d.path().join("big.safetensors");
        s.write_to(&f).unwrap();
        age(&f);
        // 100 MiB takes an unoptimized build longer than the default budget.
        let mut cfg = Config::default();
        cfg.limits.time_budget = Duration::from_secs(600);
        let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
        let r = g.scan_paths(&[f]);
        let t = only(&r);
        assert_eq!(t.unseen_part(), Some(s.not_read().as_str()));
        assert!(!t.read_failed);
        let found = t.scores.get(&secret()).copied().unwrap_or(0.0) >= 80.0;
        assert_eq!(found, secret_read);
    }
}

#[test]
fn a_file_read_whole_or_for_its_header_alone_has_no_unseen_part() {
    let d = tempfile::tempdir().unwrap();
    let mut vault = b"kych\0\x01\0\0".to_vec();
    vault.resize(4096, 0);
    for (name, data) in [
        ("small.txt", b"plain text\n".to_vec()),
        ("data.npy", synth::npy("<f4", &[1024, 16])),
        ("login.keychain-db", vault),
    ] {
        let f = d.path().join(name);
        fs::write(&f, &data).unwrap();
        age(&f);
        let r = small_limits().scan_paths(&[f]);
        assert_eq!(only(&r).status, TargetStatus::Scanned, "{name}");
        assert_eq!(only(&r).unseen_part(), None, "{name}");
    }
}
