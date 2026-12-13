//! Zip archives with data ahead of their first entry: self-extracting
//! archives, zip applications, and an archive behind a single byte. Ordinary
//! tools find such an archive from its end record, so it is read as the
//! archive it is, and what is ahead of it is read like a member. Archives are
//! built at run time; secrets are generated and never printed.

use riskgrep_core::config::Config;
use riskgrep_core::model::{Category, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::synth;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

fn shared_cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let mut g = RiskGrep::with_cache_dir(Config::default(), None, Some(d.path().into()))
            .expect("scanner builds");
        g.scan_bytes("warm", b"nothing here\n");
        d
    })
    .path()
    .to_path_buf()
}

fn scanner() -> RiskGrep {
    RiskGrep::with_cache_dir(Config::default(), None, Some(shared_cache())).unwrap()
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, bytes).unwrap();
    let f = File::options().write(true).open(&p).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
    p
}

fn scan_with(cfg: Config, name: &str, bytes: &[u8]) -> TargetReport {
    let d = tempfile::tempdir().unwrap();
    let p = write(d.path(), name, bytes);
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap();
    g.scan_paths(&[p]).targets.remove(0)
}

fn scan(name: &str, bytes: &[u8]) -> TargetReport {
    scan_with(Config::default(), name, bytes)
}

fn secret(t: &TargetReport) -> f64 {
    t.scores
        .get(&Category("secret".into()))
        .copied()
        .unwrap_or(-1.0)
}

fn aws_file(seed: u64) -> Vec<u8> {
    format!(
        "# settings\nlet id = \"{}\";\n",
        synth::fake_secret("aws_access_key", seed)
    )
    .into_bytes()
}

fn members(t: &TargetReport) -> Vec<&str> {
    t.evidence
        .iter()
        .filter_map(|e| e.member.as_deref())
        .collect()
}

fn find_all(b: &[u8], sig: &[u8; 4]) -> Vec<usize> {
    (0..b.len().saturating_sub(3))
        .filter(|&i| &b[i..i + 4] == sig)
        .collect()
}

/// `zip` behind `stub`, its offsets counted from the start of the file when
/// `adjusted` (as `zip -A` leaves them), else from the start of `zip`.
fn behind(stub: &[u8], zip: &[u8], adjusted: bool) -> Vec<u8> {
    let mut zip = zip.to_vec();
    if adjusted {
        let by = stub.len() as u32;
        let ends = find_all(&zip, b"PK\x05\x06").into_iter().map(|e| e + 16);
        let heads = find_all(&zip, b"PK\x01\x02").into_iter().map(|c| c + 42);
        for at in heads.chain(ends).collect::<Vec<_>>() {
            let v = u32::from_le_bytes(zip[at..at + 4].try_into().unwrap());
            zip[at..at + 4].copy_from_slice(&(v + by).to_le_bytes());
        }
    }
    [stub, &zip].concat()
}

/// A stub with NUL bytes, of no format.
fn binary_stub(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

#[test]
fn members_behind_any_prefix_are_read() {
    let inner = synth::zip(&[("a.ini", aws_file(1))]);
    for (what, stub) in [
        ("one byte", vec![1u8]),
        ("binary", binary_stub(4096)),
        ("script", b"#!/bin/sh\nexit 0\n".to_vec()),
        // Past the bytes classification sees, so the file looks like text.
        ("long script", b"# a line of a script\n".repeat(1000)),
        ("image", synth::png_1x1()),
    ] {
        for adjusted in [false, true] {
            let t = scan("app.bin", &behind(&stub, &inner, adjusted));
            assert!(
                matches!(
                    t.status,
                    TargetStatus::Scanned | TargetStatus::Partial { .. }
                ),
                "{what} {adjusted}: {:?}",
                t.status
            );
            assert!(secret(&t) >= 95.0, "{what} {adjusted}");
            assert_eq!(members(&t), ["a.ini"], "{what} {adjusted}");
            assert_eq!(t.container.unwrap().format, "zip");
        }
    }
}

#[test]
fn a_text_prefix_is_scanned_under_a_reserved_name() {
    let inner = synth::zip(&[("a.txt", b"plain\n".to_vec())]);
    let clean = scan(
        "app.pyz",
        &behind(b"#!/usr/bin/env python3\n", &inner, true),
    );
    assert_eq!(clean.status, TargetStatus::Scanned);
    assert_eq!(clean.container.unwrap().members, 2);

    let mut script = b"#!/bin/sh\n".to_vec();
    script.extend(aws_file(2));
    let t = scan("install.run", &behind(&script, &inner, false));
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(&t) >= 95.0);
    assert_eq!(members(&t), ["prefix!"]);
}

#[test]
fn a_prefix_follows_the_rule_for_members() {
    let inner = synth::zip(&[("a.txt", b"plain\n".to_vec())]);
    // A whole image is a format that is not scanned: nothing is in doubt.
    let t = scan("pic.png", &behind(&synth::png_1x1(), &inner, false));
    assert_eq!(t.status, TargetStatus::Scanned);
    assert_eq!(t.container.unwrap().skipped_kinds["png"], 1);
    // Bytes of no format are.
    let t = scan("setup.exe", &behind(&binary_stub(4096), &inner, false));
    assert_eq!(
        t.status,
        TargetStatus::Partial {
            not_read: "member 2 not read (binary of unknown format)".into()
        }
    );
}

#[test]
fn members_come_before_a_binary_prefix_in_the_byte_budget() {
    let inner = synth::zip(&[("a.ini", aws_file(3))]);
    let mut cfg = Config::default();
    cfg.limits.container_bytes = 4096;
    let t = scan_with(
        cfg,
        "setup.exe",
        &behind(&binary_stub(20_000), &inner, false),
    );
    assert!(secret(&t) >= 95.0);
    assert_eq!(members(&t), ["a.ini"]);
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
}

/// A script too long for the archive behind it to show in the first bytes,
/// with a secret in it: a file that is scanned as text when nothing follows.
fn long_script(seed: u64) -> Vec<u8> {
    let mut s = b"#!/bin/sh\n".to_vec();
    s.extend(aws_file(seed));
    s.extend(b"# a line of a script\n".repeat(1000));
    s
}

#[test]
fn a_text_prefix_is_read_whatever_limit_the_members_reach() {
    let many: Vec<(String, Vec<u8>)> = (0..20)
        .map(|i| (format!("{i}.txt"), b"plain\n".to_vec()))
        .collect();
    let many: Vec<(&str, Vec<u8>)> = many.iter().map(|(n, d)| (&n[..], d.clone())).collect();
    let z = behind(&long_script(11), &synth::zip(&many), false);
    let mut cfg = Config::default();
    cfg.limits.container_members = 10;
    let t = scan_with(cfg, "install.run", &z);
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
}

#[test]
fn a_text_prefix_is_read_when_the_archive_does_not_open() {
    let mut inner = synth::zip(&[
        ("a.txt", b"plain\n".to_vec()),
        ("b.txt", b"plain\n".to_vec()),
    ]);
    // Damage the second directory header; the first still says a zip is there.
    let second = inner
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .expect("two headers");
    inner[second] = 0;
    let z = behind(&long_script(12), &inner, false);
    let t = scan("install.run", &z);
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert_eq!(members(&t), ["prefix!"]);
    assert_eq!(
        t.status,
        TargetStatus::Partial {
            not_read: "container structure: zip central directory unreadable".into()
        }
    );
    // As a member of another archive too.
    let t = scan("outer.zip", &synth::zip(&[("install.run", z)]));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    // Nothing is read of a program ahead of one, as before.
    let t = scan("setup.exe", &behind(&binary_stub(9000), &inner, false));
    assert_eq!(
        t.status,
        TargetStatus::Unscanned {
            reason: "zip central directory unreadable".into()
        }
    );
}

#[test]
fn an_encoded_text_prefix_is_read_when_the_archive_does_not_open() {
    let mut inner = synth::zip(&[
        ("a.txt", b"plain\n".to_vec()),
        ("b.txt", b"plain\n".to_vec()),
    ]);
    let second = inner
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .expect("two headers");
    inner[second] = 0;
    let mut text = vec![0xFE, 0xFF];
    for b in long_script(13) {
        text.extend([0, b]);
    }
    let t = scan("notes.txt", &behind(&text, &inner, false));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
}

#[test]
fn text_ahead_of_an_archive_past_the_depth_limit_is_read() {
    let inner = synth::zip(&[("a.txt", b"plain\n".to_vec())]);
    let z = behind(&long_script(14), &inner, false);
    let mut cfg = Config::default();
    cfg.limits.container_depth = 1;
    let t = scan_with(cfg, "outer.zip", &synth::zip(&[("install.run", z)]));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert_eq!(members(&t), ["install.run"]);
    assert_eq!(
        t.status,
        TargetStatus::Partial {
            not_read: "member 1 read only in part (limits.container_depth)".into()
        }
    );
}

#[test]
fn a_commented_or_followed_archive_is_found() {
    let mut inner = synth::zip(&[("a.ini", aws_file(4))]);
    let end = inner.len();
    inner[end - 2..].copy_from_slice(&5u16.to_le_bytes());
    inner.extend(b"hello");
    let t = scan("c.bin", &behind(&[1], &inner, false));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    // Bytes after the end record, as a signature leaves them.
    let mut z = behind(&[1], &synth::zip(&[("a.ini", aws_file(5))]), false);
    z.extend([0u8; 300]);
    let t = scan("signed.bin", &z);
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert!(matches!(&t.status, TargetStatus::Partial { not_read }
        if not_read.contains("300 bytes outside")));
}

#[test]
fn a_chance_signature_does_not_make_a_file_an_archive() {
    let end = |entries: u16, size: u32, offset: u32| {
        let mut e = b"PK\x05\x06\0\0\0\0".to_vec();
        e.extend(entries.to_le_bytes());
        e.extend(entries.to_le_bytes());
        e.extend(size.to_le_bytes());
        e.extend(offset.to_le_bytes());
        e.extend([0, 0]);
        e
    };
    for (what, tail) in [
        ("signature alone", b"PK\x05\x06".to_vec()),
        ("signature in other bytes", {
            let mut b = b"PK\x05\x06".to_vec();
            b.extend(binary_stub(500));
            b
        }),
        ("no entries", end(0, 0, 0)),
        ("no directory there", end(1, 60, 100)),
        (
            "directory past the file",
            end(1, u32::MAX - 1, u32::MAX - 1),
        ),
        (
            "zip64 without its record",
            end(u16::MAX, u32::MAX, u32::MAX),
        ),
    ] {
        let b = [binary_stub(2000), tail].concat();
        assert!(
            matches!(scan("lib.bin", &b).status, TargetStatus::Skipped { .. }),
            "{what}"
        );
    }
    // A signature that a directory header follows, but not a whole one.
    let mut cut = binary_stub(2000);
    cut.extend(b"PK\x01\x02");
    cut.extend([0xFF; 42]);
    cut.extend(end(1, 46, 2000));
    assert!(matches!(
        scan("lib.bin", &cut).status,
        TargetStatus::Skipped { .. }
    ));
    // Text that quotes the signature is still text.
    let mut t = aws_file(6);
    t.extend(b"sig = PK\x05\x06\n");
    let t = scan("notes.txt", &t);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(t.container.is_none() && secret(&t) >= 95.0);
}

#[test]
fn a_prefixed_npz_is_read_as_an_archive() {
    let npz = synth::npz(&[("emb.npy", synth::npy("<f4", &[4, 256]))]);
    for adjusted in [false, true] {
        let t = scan("e.npz", &behind(b"# note\n", &npz, adjusted));
        assert_eq!(t.status, TargetStatus::Scanned, "{adjusted}");
        assert_eq!(t.scores[&Category("biometric".into())], 70.0, "{adjusted}");
        assert_eq!(t.container.unwrap().members, 2, "{adjusted}");
    }
}

#[test]
fn prefixed_archives_in_archives_blobs_and_input_are_found_too() {
    let z = behind(&[1], &synth::zip(&[("a.ini", aws_file(7))]), false);
    for (name, outer) in [
        ("o.zip", synth::zip(&[("in.bin", z.clone())])),
        ("o.tar", synth::tar(&[("in.bin", z.clone())])),
    ] {
        let t = scan(name, &outer);
        assert_eq!(members(&t), ["in.bin!/a.ini"], "{name}");
    }
    let t = scanner().scan_blob("in.bin", b"prefixed-blob", &z, None);
    assert_eq!(members(&t), ["a.ini"]);
    // Members are not read on standard input, so it must not say `scanned`.
    let r = scanner().scan_bytes("-", &z);
    assert_eq!(
        r.targets[0].status,
        TargetStatus::Unscanned {
            reason: "zip not scanned on standard input".into()
        }
    );
}

#[test]
fn a_prefixed_zip64_archive_is_found() {
    let zip = synth::zip(&[("a.ini", aws_file(8))]);
    let end = *find_all(&zip, b"PK\x05\x06").last().unwrap();
    let le32 = |at: usize| u64::from(u32::from_le_bytes(zip[at..at + 4].try_into().unwrap()));
    let mut z = zip[..end].to_vec();
    z.extend(b"PK\x06\x06");
    z.extend(44u64.to_le_bytes());
    z.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for v in [1, 1, le32(end + 12), le32(end + 16)] {
        z.extend(v.to_le_bytes());
    }
    z.extend(b"PK\x06\x07\0\0\0\0");
    z.extend((end as u64).to_le_bytes());
    z.extend(1u32.to_le_bytes());
    z.extend(b"PK\x05\x06\0\0\0\0");
    z.extend([0xFF; 12]);
    z.extend([0, 0]);
    let t = scan("z64.bin", &behind(&[1], &z, false));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
}

#[test]
fn a_prefixed_archive_read_whole_is_cached() {
    let cache = tempfile::tempdir().unwrap();
    let d = tempfile::tempdir().unwrap();
    let inner = synth::zip(&[("a.ini", aws_file(9))]);
    let p = write(d.path(), "app.pyz", &behind(b"#!/bin/sh\n", &inner, true));
    let mk = || RiskGrep::with_cache_dir(Config::default(), None, Some(cache.path().into()));
    let first = mk().unwrap().scan_paths(std::slice::from_ref(&p));
    assert_eq!(first.targets[0].status, TargetStatus::Scanned);
    assert_eq!(members(&first.targets[0]), ["a.ini"]);
    let mut g = mk().unwrap();
    assert_eq!(g.scan_paths(&[p]), first);
    assert!(!g.bundle_loaded());
}
