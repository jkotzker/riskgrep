//! What members that are not scanned do to an archive's status: one whose
//! bytes are all accounted for by a format RiskGrep recognises leaves the
//! archive `scanned`, any other binary makes it `partial`, and an archive of
//! nothing but such members stays `skipped`. Archives are built at run time.

use riskgrep_core::config::Config;
use riskgrep_core::model::{Category, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::synth;
use std::fs::{self, File};
use std::path::PathBuf;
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

/// Scan `bytes` twice, so the second answer is the cached one if any is.
fn scan_with(cfg: &Config, name: &str, bytes: &[u8]) -> TargetReport {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    fs::write(&p, bytes).unwrap();
    File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
    let mut g = RiskGrep::with_cache_dir(cfg.clone(), None, Some(shared_cache())).unwrap();
    let first = g.scan_paths(std::slice::from_ref(&p)).targets.remove(0);
    assert_eq!(g.scan_paths(&[p]).targets.remove(0), first, "{name}");
    first
}

fn scan(name: &str, bytes: &[u8]) -> TargetReport {
    scan_with(&Config::default(), name, bytes)
}

fn secret_line() -> Vec<u8> {
    format!("id = \"{}\"\n", synth::fake_secret("aws_access_key", 70)).into_bytes()
}

fn then_secret(head: &[u8]) -> Vec<u8> {
    [head, &secret_line()].concat()
}

fn note() -> (&'static str, Vec<u8>) {
    ("a.txt", b"plain\n".to_vec())
}

fn partial(t: &TargetReport) -> &str {
    match &t.status {
        TargetStatus::Partial { not_read } => not_read,
        other => panic!("expected partial, got {other:?}"),
    }
}

/// members, scanned, read in part, skipped, not read, opened.
fn buckets(t: &TargetReport) -> (u64, u64, u64, u64, u64, u64) {
    let c = t.container.as_ref().expect("container");
    assert_eq!(
        c.scanned + c.read_in_part + c.skipped + c.not_read + c.opened,
        c.members
    );
    assert_eq!(c.skipped_kinds.values().sum::<u64>(), c.skipped);
    (
        c.members,
        c.scanned,
        c.read_in_part,
        c.skipped,
        c.not_read,
        c.opened,
    )
}

const UNKNOWN: &str = "member 2 not read (binary of unknown format)";

#[test]
fn recognised_members_leave_an_archive_scanned() {
    for (kind, name, bytes) in [
        ("class", "A.class", synth::class_file("A")),
        ("png", "p.png", synth::png_1x1()),
    ] {
        for (outer, z) in [
            ("o.zip", synth::zip(&[note(), (name, bytes.clone())])),
            ("o.tar", synth::tar(&[note(), (name, bytes.clone())])),
        ] {
            let t = scan(outer, &z);
            assert_eq!(t.status, TargetStatus::Scanned, "{kind} {outer}");
            assert_eq!(buckets(&t), (2, 1, 0, 1, 0, 0));
            assert_eq!(t.container.unwrap().skipped_kinds[kind], 1);
        }
    }
}

#[test]
fn a_header_that_the_rest_contradicts_makes_an_archive_partial() {
    let png_head = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    for (what, bytes) in [
        ("png header", then_secret(&png_head)),
        ("whole png", then_secret(&synth::png_1x1())),
        ("nul byte", then_secret(&[0])),
        ("class header", then_secret(b"\xCA\xFE\xBA\xBE\0\0\0\x41")),
        ("whole class", then_secret(&synth::class_file("A"))),
    ] {
        for (outer, z) in [
            ("o.zip", synth::zip(&[note(), ("m.bin", bytes.clone())])),
            ("o.tar", synth::tar(&[note(), ("m.bin", bytes.clone())])),
        ] {
            let t = scan(outer, &z);
            assert_eq!(partial(&t), UNKNOWN, "{what} {outer}");
            assert!(t.unseen_part().is_some(), "{what}: on_partial applies");
            assert_eq!(buckets(&t), (2, 1, 0, 1, 0, 0), "{what}");
            let c = t.container.unwrap();
            assert_eq!(c.skipped_kinds["unknown"], 1, "{what}");
            // The member is named, as one not read for any other reason is.
            assert_eq!(c.listed[0].path, "m.bin", "{what}");
        }
    }
}

#[test]
fn an_archive_of_nothing_else_stays_skipped() {
    let blob = then_secret(&[0]);
    for (name, z) in [
        ("one.zip", synth::zip(&[("m.bin", blob.clone())])),
        (
            "two.zip",
            synth::zip(&[("m.bin", blob.clone()), ("p.png", synth::png_1x1())]),
        ),
        (
            "nested.zip",
            synth::zip(&[("i.zip", synth::zip(&[("m.bin", blob.clone())]))]),
        ),
        ("m.gz", synth::gzip(&blob)),
    ] {
        let t = scan(name, &z);
        assert!(
            matches!(t.status, TargetStatus::Skipped { .. }),
            "{name}: {:?}",
            t.status
        );
        assert_eq!(t.container.unwrap().skipped_kinds["unknown"], 1, "{name}");
    }
}

#[test]
fn an_unknown_member_in_a_nested_archive_makes_the_outer_one_partial() {
    let z = synth::zip(&[
        note(),
        ("i.zip", synth::zip(&[("m.bin", then_secret(&[0]))])),
    ]);
    let t = scan("o.zip", &z);
    assert_eq!(partial(&t), "member 3 not read (binary of unknown format)");
    assert_eq!(
        t.container.unwrap().listed[0].path,
        "i.zip!/m.bin",
        "named through its archive"
    );
}

#[test]
fn a_binary_member_cut_at_a_limit_is_not_taken_on_its_header() {
    // A whole PNG, larger than the member limit: what is past the limit was
    // never looked at.
    let mut png = synth::png_1x1();
    let end = png.split_off(png.len() - 12);
    let body = vec![0u8; 20_000];
    png.extend((body.len() as u32).to_be_bytes());
    png.extend(b"IDAT");
    png.extend(&body);
    png.extend([0u8; 4]);
    png.extend(end);
    let mut cfg = Config::default();
    let z = synth::npz(&[note(), ("p.png", png.clone())]);
    assert_eq!(scan("whole.zip", &z).status, TargetStatus::Scanned);
    cfg.limits.member_bytes = 4096;
    let t = scan_with(&cfg, "cut.zip", &z);
    assert_eq!(partial(&t), "member 2 not read (limits.member_bytes)");
    assert_eq!(buckets(&t), (2, 1, 0, 1, 0, 0));
    // Alone it is what the file itself would be.
    let t = scan_with(&cfg, "alone.zip", &synth::npz(&[("p.png", png)]));
    assert!(matches!(t.status, TargetStatus::Skipped { .. }));
}

#[test]
fn unknown_members_are_reported_with_the_other_reasons() {
    let mut cfg = Config::default();
    cfg.limits.member_bytes = 64;
    let z = synth::npz(&[
        ("long.txt", vec![b'a'; 100]),
        ("b.bin", vec![0, 1, 2, 3]),
        ("c.bin", vec![0, 1, 2, 3]),
    ]);
    let t = scan_with(&cfg, "o.zip", &z);
    assert_eq!(
        partial(&t),
        "member 1 read only in part (limits.member_bytes); \
         members 2..3 not read (binary of unknown format)"
    );
    assert_eq!(buckets(&t), (3, 0, 1, 2, 0, 0));
    assert!(t.scores.contains_key(&Category("secret".into())));
}
