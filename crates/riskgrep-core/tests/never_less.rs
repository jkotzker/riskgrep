//! Reading more of a file never finds less in it. A file that starts as text
//! is scanned as text, whole or at both ends, whatever archive it ends with,
//! and an archive's members are scanned before anything that only says more
//! about the archive: what a member's binary format is, and what is in the
//! archives found behind other data. Archives are built at run time; secrets
//! are generated and never printed.

use riskgrep_core::config::Config;
use riskgrep_core::model::{Category, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::synth;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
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

fn scanner(cfg: Config) -> RiskGrep {
    RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap()
}

fn scan_with(cfg: Config, name: &str, bytes: &[u8]) -> TargetReport {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    fs::write(&p, bytes).unwrap();
    scanner(cfg).scan_paths(&[p]).targets.remove(0)
}

/// The report of a scan, after checking that two more scans with the same
/// cache give it again: one that looks the file up by its content, and one by
/// its path and times.
fn scan(name: &str, bytes: &[u8]) -> TargetReport {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    fs::write(&p, bytes).unwrap();
    let run = || {
        let mut g = scanner(Config::default());
        let t = g.scan_paths(std::slice::from_ref(&p)).targets.remove(0);
        (t, g.bundle_loaded())
    };
    let (first, _) = run();
    let f = fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
        .unwrap();
    for _ in 0..2 {
        same(name, &first, run());
    }
    first
}

/// As [`scan`], for a git blob.
fn scan_blob(name: &str, id: &str, bytes: &[u8]) -> TargetReport {
    let run = || {
        let mut g = scanner(Config::default());
        let t = g.scan_blob(name, id.as_bytes(), bytes, None);
        (t, g.bundle_loaded())
    };
    let (first, _) = run();
    same(name, &first, run());
    first
}

/// What a report says of a target, whether or not the cache answered; a whole
/// scan must be answered by it.
fn same(name: &str, first: &TargetReport, (again, loaded): (TargetReport, bool)) {
    let whole = matches!(
        first.status,
        TargetStatus::Scanned | TargetStatus::Skipped { .. }
    );
    assert!(!(whole && loaded), "{name}: not answered from the cache");
    let json = |t: &TargetReport| serde_json::to_value(t).unwrap();
    assert_eq!(first.status, again.status, "{name}");
    assert_eq!(first.text, again.text, "{name}");
    // Evidence holds no matched content, so a difference can be printed.
    assert_eq!(json(first), json(&again), "{name}");
}

fn secret(t: &TargetReport) -> f64 {
    t.scores
        .get(&Category("secret".into()))
        .copied()
        .unwrap_or(-1.0)
}

fn key(seed: u64) -> Vec<u8> {
    format!(
        "\nlet id = \"{}\";\n",
        synth::fake_secret("aws_access_key", seed)
    )
    .into_bytes()
}

/// Lines of text, at least `n` bytes of them: past the bytes classification
/// sees when `n` is over 8 KiB.
fn text(n: usize) -> Vec<u8> {
    let line = b"# an ordinary line of text\n";
    line.repeat(n / line.len() + 1)
}

fn le16(v: usize) -> [u8; 2] {
    (v as u16).to_le_bytes()
}

fn le32(v: usize) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

/// A zip written part by part, so that a layout can hold what no encoder
/// writes. Every member is stored, and offsets count from `base` bytes ahead
/// of the archive.
#[derive(Default, Clone)]
struct Zip {
    base: usize,
    /// Ahead of the directory, after the last member.
    gap: Vec<u8>,
    /// An extra field of the first directory header.
    extra: Vec<u8>,
    /// Zip64 records between the directory and the end record, which states
    /// its own numbers all the same.
    zip64: bool,
    /// Written over the first local header's signature.
    damaged: bool,
    /// The numbers of entries stated, when they are not the real ones.
    counts: Option<usize>,
    comment: Vec<u8>,
}

impl Zip {
    fn build(&self, members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut dir = Vec::new();
        for (i, (name, data)) in members.iter().enumerate() {
            let at = out.len();
            let mut common = Vec::new();
            common.extend([20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x5A]);
            common.extend(crc(data).to_le_bytes());
            common.extend(le32(data.len()));
            common.extend(le32(data.len()));
            common.extend(le16(name.len()));
            let damaged = self.damaged && i == 0;
            out.extend(if damaged { b"XXXX" } else { b"PK\x03\x04" });
            out.extend(&common);
            out.extend([0, 0]);
            out.extend(name.as_bytes());
            out.extend(data);
            let mut extra = Vec::new();
            if i == 0 && !self.extra.is_empty() {
                extra.extend([0x99, 0x99]);
                extra.extend(le16(self.extra.len()));
                extra.extend(&self.extra);
            }
            dir.extend(b"PK\x01\x02\x14\0");
            dir.extend(&common);
            dir.extend(le16(extra.len()));
            dir.extend([0; 10]);
            dir.extend(le32(self.base + at));
            dir.extend(name.as_bytes());
            dir.extend(extra);
        }
        out.extend(&self.gap);
        let start = out.len();
        out.extend(&dir);
        let n = members.len();
        if self.zip64 {
            let record = out.len();
            out.extend(b"PK\x06\x06");
            out.extend(44u64.to_le_bytes());
            out.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            for v in [n, n, dir.len(), self.base + start] {
                out.extend((v as u64).to_le_bytes());
            }
            out.extend(b"PK\x06\x07\0\0\0\0");
            out.extend((record as u64).to_le_bytes());
            out.extend(1u32.to_le_bytes());
        }
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend(le16(self.counts.unwrap_or(n)));
        out.extend(le16(self.counts.unwrap_or(n)));
        out.extend(le32(dir.len()));
        out.extend(le32(self.base + start));
        out.extend(le16(self.comment.len()));
        out.extend(&self.comment);
        out
    }
}

fn crc(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

fn plain() -> Vec<(&'static str, Vec<u8>)> {
    vec![("a.txt", b"plain\n".to_vec())]
}

const EMPTY_END: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// The rule, over layouts of text and a zip in one file: the score is never
/// under that of the same bytes scanned as text alone, and a secret that scan
/// finds is never in a file reported unread.
#[test]
fn a_file_that_starts_as_text_scores_no_less_than_its_text() {
    let long = text(9000);
    let zip = Zip::default();
    let with = |z: Zip| z.build(&plain());
    let long_behind = |z: Zip| [&long[..], &with(z)].concat();
    let mut dead = with(zip.clone());
    let directory = find(&dead, b"PK\x01\x02");
    dead[directory + 4..directory + 20].fill(0xFF);
    let layouts: Vec<(&str, Vec<u8>)> = vec![
        (
            "ahead of the archive",
            [&long[..], &key(1), &with(zip.clone())].concat(),
        ),
        (
            "after it",
            [&long_behind(zip.clone())[..], &text(300), &key(2)].concat(),
        ),
        (
            "between a member and the directory",
            long_behind(Zip {
                gap: key(3),
                ..zip.clone()
            }),
        ),
        (
            "in a directory extra field",
            long_behind(Zip {
                extra: key(4),
                ..zip.clone()
            }),
        ),
        (
            "in the archive comment",
            long_behind(Zip {
                comment: key(5),
                ..zip.clone()
            }),
        ),
        (
            "in a stored member",
            [&long[..], &zip.build(&[("a.ini", key(6))])].concat(),
        ),
        (
            "in a member of a binary format",
            [
                &long[..],
                &zip.build(&[
                    ("a.txt", b"x\n".to_vec()),
                    ("x.bin", {
                        let mut b = vec![0u8; 16];
                        b.extend(key(7));
                        b
                    }),
                ]),
            ]
            .concat(),
        ),
        (
            "ahead of an unreadable local header",
            [
                &long[..],
                &key(8),
                &with(Zip {
                    damaged: true,
                    ..zip.clone()
                }),
            ]
            .concat(),
        ),
        (
            "ahead of an unreadable directory",
            [&long[..], &key(9), &dead].concat(),
        ),
        (
            "ahead of a second, empty end record",
            [&long[..], &key(10), &with(zip.clone()), EMPTY_END].concat(),
        ),
        ("in the comment of the first of two end records", {
            let first = with(Zip {
                comment: [&key(11)[..], EMPTY_END].concat(),
                ..zip.clone()
            });
            [&long[..], &first].concat()
        }),
        (
            "at the end of more text than is read whole",
            [&text(9 << 20)[..], &key(12), &with(zip.clone())].concat(),
        ),
        (
            "at the start of it",
            [&key(13)[..], &text(9 << 20), &with(zip.clone())].concat(),
        ),
        (
            "ahead of an archive of nothing but an image",
            [
                &long[..],
                &key(15),
                &zip.build(&[("a.png", synth::png_1x1())]),
            ]
            .concat(),
        ),
        ("in UTF-16 text", {
            let mut b = vec![0xFE, 0xFF];
            b.extend([&long[..], &key(14)].concat().iter().flat_map(|&c| [0, c]));
            b.extend(with(zip.clone()));
            b
        }),
    ];
    for (what, b) in &layouts {
        let alone = scanner(Config::default())
            .scan_bytes("notes.txt", b)
            .targets
            .remove(0);
        assert!(secret(&alone) >= 95.0, "{what}: the fixture has no finding");
        let blob = scan_blob("notes.txt", what, b);
        for t in [scan("notes.txt", b), blob] {
            assert!(
                secret(&t) >= secret(&alone),
                "{what}: {} {:?}",
                secret(&t),
                t.status
            );
            assert!(
                matches!(
                    t.status,
                    TargetStatus::Scanned | TargetStatus::Partial { .. }
                ),
                "{what}: {:?}",
                t.status
            );
        }
        // And as a member of an archive.
        if b.len() < 1 << 20 {
            let t = scan("outer.zip", &synth::zip(&[("notes.txt", b.clone())]));
            assert!(secret(&t) >= 95.0, "{what}, a member: {:?}", t.status);
        }
    }
}

fn find(b: &[u8], sig: &[u8]) -> usize {
    b.windows(sig.len())
        .position(|w| w == sig)
        .expect("the signature is there")
}

#[test]
fn the_archive_behind_long_text_is_read_too() {
    let z = Zip::default().build(&[("a.ini", key(20))]);
    // Deflated, so that only opening the archive finds it.
    let deflated = synth::zip(&[("b.ini", key(21))]);
    for (what, b) in [
        ("stored", [&text(9 << 20)[..], &z].concat()),
        ("deflated", [&text(9 << 20)[..], &deflated].concat()),
    ] {
        let t = scan("server.log", &b);
        assert!(secret(&t) >= 95.0, "{what}: {:?}", t.status);
        assert!(
            t.evidence.iter().any(|e| e.member.is_some()),
            "{what}: no member read"
        );
        assert!(matches!(&t.status, TargetStatus::Partial { not_read }
            if not_read.starts_with("bytes 1048576..")));
    }
}

/// Rules that apply to some paths only see the file's own path.
#[test]
fn a_path_scoped_rule_still_applies_to_text_with_an_archive_behind_it() {
    let letters = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let value: String = (0..18usize)
        .map(|i| letters[(i * 31 + i * i * 7 + 5) % letters.len()] as char)
        .collect();
    let mut tf = format!("administrator_login_password = \"{value}\"\n").into_bytes();
    tf.extend(text(9000));
    let alone = scan("main.tf", &tf);
    assert!(secret(&alone) > 0.0, "the fixture has no finding");
    let t = scan(
        "main.tf",
        &[&tf[..], &Zip::default().build(&plain())].concat(),
    );
    assert!(secret(&t) >= secret(&alone), "{}", secret(&t));
}

/// The evidence is the file's own, at the lines the text has.
#[test]
fn the_text_is_reported_as_the_file_not_as_a_member() {
    let b = [&text(9000)[..], &key(30), &Zip::default().build(&plain())].concat();
    let t = scan("install.run", &b);
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(t.text);
    let e = &t.evidence[0];
    assert!(e.member.is_none());
    let line = b[..e.locations[0].start as usize]
        .iter()
        .filter(|&&c| c == b'\n')
        .count() as u32
        + 1;
    assert_eq!(e.locations[0].line_start, line);
    let c = t.container.expect("the archive is read");
    assert_eq!((c.format.as_str(), c.members, c.scanned), ("zip", 1, 1));
}

#[test]
fn git_lines_select_text_evidence_and_keep_the_members() {
    let b = [
        &key(31)[..],
        &text(9000),
        &synth::zip(&[("a.ini", key(32))]),
    ]
    .concat();
    let mut g = scanner(Config::default());
    // The finding in the text is on line 2, outside the lines asked for; the
    // member's lines are not the file's.
    let t = g.scan_blob("install.run", b"lines", &b, Some(&[90..=99, 100..=200]));
    assert!(t.evidence.iter().all(|e| e.member.is_some()));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    let t = g.scan_blob("install.run", b"lines", &b, Some(&[1..=1, 2..=3]));
    assert!(t.evidence.iter().any(|e| e.member.is_none()));
}

/// A member of no known format: the archive it is in is never read whole.
fn unknown_member() -> (&'static str, Vec<u8>) {
    ("x.bin", b"\0\x01\x02".repeat(9))
}

/// What is not read of an archive says nothing about the lines of the text
/// ahead of it, which was read whole.
#[test]
fn git_lines_select_text_evidence_ahead_of_an_archive_read_in_part() {
    let text = [&key(33)[..], &text(9000)].concat();
    let two = [plain(), vec![("b.txt", b"another plain line\n".to_vec())]].concat();
    for (what, archive) in [
        ("member", synth::zip(&[plain().remove(0), unknown_member()])),
        (
            "structure",
            Zip {
                damaged: true,
                ..Zip::default()
            }
            .build(&plain()),
        ),
        ("limit", synth::zip(&two)),
    ] {
        let b = [&text[..], &archive].concat();
        let mut cfg = Config::default();
        if what == "limit" {
            cfg.limits.container_members = 1;
        }
        let mut g = scanner(cfg);
        let t = g.scan_blob(
            "install.run",
            what.as_bytes(),
            &b,
            Some(&[1..=1, 100..=200]),
        );
        assert!(
            matches!(t.status, TargetStatus::Partial { .. }),
            "{what}: {:?}",
            t.status
        );
        assert!(t.evidence.is_empty(), "{what}: the finding is on line 2");
        let t = g.scan_blob(
            "install.run",
            what.as_bytes(),
            &b,
            Some(&[2..=2, 100..=200]),
        );
        assert!(secret(&t) >= 95.0, "{what}");
    }
}

/// The lines of a member are not the file's, and those of a text read only at
/// its ends are not known, so neither is left out for the lines asked for.
#[test]
fn git_lines_leave_out_nothing_whose_lines_are_unknown() {
    let far = &[100..=150, 160..=200][..];
    let b = [
        &key(34)[..],
        &text(9000),
        &synth::zip(&[("a.ini", key(35)), unknown_member()]),
    ]
    .concat();
    let t = scanner(Config::default()).scan_blob("install.run", b"in-member", &b, Some(far));
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert!(t.evidence.iter().all(|e| e.member.is_some()));

    let mut cfg = Config::default();
    cfg.limits.text_max = 4096;
    cfg.limits.sample = 1024;
    for archive in [plain(), vec![plain().remove(0), unknown_member()]] {
        let b = [&key(36)[..], &text(9000), &synth::zip(&archive)].concat();
        let t = scanner(cfg.clone()).scan_blob("install.run", b"sampled", &b, Some(far));
        let TargetStatus::Partial { not_read } = &t.status else {
            panic!("{:?}", t.status)
        };
        assert!(not_read.starts_with("bytes "), "{not_read}");
        assert!(t.evidence.iter().any(|e| e.member.is_none()), "{not_read}");
    }
}

/// Every container answers from the cache as it did when it was read,
/// whatever its members are: [`scan`] and [`scan_blob`] compare the two.
#[test]
fn a_container_is_reported_alike_from_the_cache() {
    let image = ("a.png", synth::png_1x1());
    let secret_text = ("a.ini", key(50));
    let long = text(9000);
    for (what, members) in [
        ("image", vec![image.clone()]),
        ("text", vec![secret_text.clone()]),
        ("both", vec![image, secret_text]),
    ] {
        let zip = synth::zip(&members);
        let tar = synth::tar(&members);
        let files = [
            ("a.zip", zip.clone()),
            ("a.tar", tar.clone()),
            ("a.tar.gz", synth::gzip(&tar)),
            ("a.gz", synth::gzip(&members[0].1)),
            ("a.db", synth::sqlite("t", "c", &members[0].1)),
            ("a.bin", [&[1u8, 0, 2, 0][..], &zip].concat()),
            ("a.run", [&long[..], &zip].concat()),
        ];
        for (name, b) in files {
            scan(name, &b);
            scan_blob(name, &format!("{what} {name}"), &b);
        }
    }
}

/// Text that takes all the time there is does not keep the archive behind it
/// from being read.
#[test]
fn a_slow_text_scan_leaves_time_for_the_archive_behind_it() {
    let mut rng = synth::Rng::new(51);
    let mut raw = vec![0u8; 3 << 20];
    rng.fill(&mut raw);
    let hex: String = raw
        .chunks(32)
        .flat_map(|c| c.iter().map(|b| format!("{b:02x}")).chain(["\n".into()]))
        .collect();
    let b = [hex.as_bytes(), &synth::zip(&[("a.ini", key(52))])].concat();
    let mut cfg = Config::default();
    cfg.limits.time_budget = std::time::Duration::from_secs(1);
    let start = std::time::Instant::now();
    let t = scan_with(cfg, "sums.txt", &b);
    eprintln!("{:?} {:?}", start.elapsed(), t.status);
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert!(t.evidence.iter().any(|e| e.member.is_some()));
}

/// Text longer than is read whole, with two archives behind it: the start of
/// the text is read once, and what it holds is reported once.
#[test]
fn long_text_ahead_of_two_archives_is_read_once() {
    let one = [
        &key(53)[..],
        &text(9 << 20),
        &Zip::default().build(&plain()),
    ]
    .concat();
    let t = scan(
        "notes.txt",
        &[&one[..], &Zip::default().build(&plain())].concat(),
    );
    assert!(secret(&t) >= 95.0);
    assert!(matches!(t.status, TargetStatus::Partial { .. }));
    assert!(t.evidence.iter().all(|e| e.member.is_none()));
}

/// 30 bytes: a TIFF whose one directory is followed by itself.
fn endless_tiff() -> Vec<u8> {
    let mut b = b"II*\0\x08\0\0\0\x01\0".to_vec();
    b.extend([0, 1, 3, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
    b.extend([8, 0, 0, 0]);
    b
}

#[test]
fn members_of_binary_formats_take_no_time_from_text_members() {
    let names: Vec<String> = (0..900).map(|i| format!("{i}.tif")).collect();
    for first in [true, false] {
        let mut m: Vec<(&str, Vec<u8>)> = names.iter().map(|n| (&n[..], endless_tiff())).collect();
        m.insert(if first { 0 } else { m.len() }, ("a.ini", key(40)));
        let t = scan("images.zip", &synth::zip(&m));
        assert!(secret(&t) >= 95.0, "{first}: {:?}", t.status);
    }
}

/// An archive found behind other data in a member is opened when every member
/// of the archives around it has been read, so it cannot spend their limits.
#[test]
fn an_archive_found_in_a_member_takes_no_limit_from_the_members_after_it() {
    let many: Vec<String> = (0..40).map(|i| format!("{i}.txt")).collect();
    let many: Vec<(&str, Vec<u8>)> = many.iter().map(|n| (&n[..], text(4000))).collect();
    let inner = synth::zip(&many);
    for (what, ahead) in [("text", text(9000)), ("binary", vec![1, 0, 2, 0])] {
        let outer = synth::zip(&[
            ("install.run", [&ahead[..], &inner].concat()),
            ("a.ini", key(41)),
        ]);
        for set in [
            (|c: &mut Config| c.limits.container_members = 20) as fn(&mut Config),
            |c| c.limits.container_bytes = 40_000,
        ] {
            let mut cfg = Config::default();
            set(&mut cfg);
            let t = scan_with(cfg, "outer.zip", &outer);
            assert!(secret(&t) >= 95.0, "{what}: {:?}", t.status);
            assert!(matches!(t.status, TargetStatus::Partial { .. }), "{what}");
        }
    }
}

#[test]
fn a_text_member_cut_where_an_archive_ends_is_still_read() {
    let z = Zip::default().build(&plain());
    let member = [&key(42)[..], &text(9000), &z, b"\n", &text(9000)].concat();
    let mut cfg = Config::default();
    cfg.limits.member_bytes = (key(42).len() + text(9000).len() + z.len() + 1) as u64;
    let outer = synth::zip(&[("big.log", member), ("b.txt", b"plain\n".to_vec())]);
    let t = scan_with(cfg, "outer.zip", &outer);
    assert!(secret(&t) >= 95.0, "{:?}", t.status);
    assert_eq!(
        t.status,
        TargetStatus::Partial {
            not_read: "member 1 read only in part (limits.member_bytes)".into()
        }
    );
}

/// Layouts of an archive behind a few binary bytes, which nothing was read of
/// before and ordinary tools open.
#[test]
fn archives_behind_a_binary_stub_are_found_in_every_layout() {
    let stub = b"\0stub\0\0\0";
    let secret_member = || vec![("a.ini", key(50))];
    let z = Zip::default();
    let empty_name = [("", b"x\n".to_vec()), ("a.ini", key(51))];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("plain", z.build(&secret_member())),
        (
            "zip64 records beside a plain end record",
            Zip {
                zip64: true,
                ..z.clone()
            }
            .build(&secret_member()),
        ),
        ("a first entry with an empty name", z.build(&empty_name)),
        (
            "an empty end record after it",
            [&z.build(&secret_member())[..], EMPTY_END].concat(),
        ),
        (
            "an end record's signature in its comment",
            Zip {
                comment: [b"see ", EMPTY_END, b" for more"].concat(),
                ..z.clone()
            }
            .build(&secret_member()),
        ),
    ];
    let adjusted = Zip {
        base: stub.len(),
        ..z.clone()
    };
    let two = [&adjusted.build(&plain())[..], &z.build(&secret_member())].concat();
    for (what, zip) in cases.into_iter().chain([("after another", two)]) {
        let t = scan("setup.bin", &[&stub[..], &zip].concat());
        assert!(secret(&t) >= 95.0, "{what}: {:?}", t.status);
    }
    // Tools differ on an end record that states no entries; it is not skipped
    // as if nothing were there.
    let none = Zip {
        counts: Some(0),
        ..z.clone()
    };
    let t = scan(
        "setup.bin",
        &[&stub[..], &none.build(&secret_member())].concat(),
    );
    assert_eq!(
        t.status,
        TargetStatus::Unscanned {
            reason: "zip end record states no entries, but a directory is there".into()
        }
    );
}

/// The kinds of binary file that are scanned by what they hold themselves.
fn known_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a.npy", synth::npy("<f4", &[4, 512])),
        (
            "a.safetensors",
            synth::safetensors(&[("speaker_embedding", "F32", &[4, 512])]),
        ),
        ("a.der", [&[0x30, 0x82, 0x01, 0x00][..], &[7; 256]].concat()),
        (
            "a.kdbx",
            [&b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5"[..], &[0; 120]].concat(),
        ),
    ]
}

/// A tensor file, a key store, or a vault says nothing about what follows its
/// own content, so an archive behind one is read as it is behind text, and
/// what the file is by itself is still found.
#[test]
fn an_archive_behind_a_known_binary_file_is_read() {
    for (name, file) in known_files() {
        let alone = scan(name, &file);
        let zip = Zip::default().build(&[("a.ini", key(82))]);
        let with = [&file[..], &zip].concat();
        let blob = scan_blob(name, &format!("behind {name}"), &with);
        let archive = synth::zip(&[(name, with.clone()), ("b.txt", text(100))]);
        for (t, at) in [
            (scan(name, &with), "a.ini".to_string()),
            (blob, "a.ini".to_string()),
            (scan("outer.zip", &archive), format!("{name}!/a.ini")),
        ] {
            assert_eq!(t.status, TargetStatus::Scanned, "{name}");
            let in_member = |e: &&riskgrep_core::Evidence| e.member.as_deref() == Some(&at);
            assert!(t.evidence.iter().any(|e| in_member(&e)), "{name}");
            for e in &alone.evidence {
                assert!(t.evidence.iter().any(|w| w.rule == e.rule), "{name}");
            }
            for (category, score) in &alone.scores {
                assert!(t.scores[category] >= *score, "{name}");
            }
        }
    }
}

/// An end record that states too small a directory, as no encoder writes, is
/// still the one that tools read.
#[test]
fn two_archives_are_both_read_when_the_last_record_is_damaged() {
    for (name, ahead) in [("a.txt", text(9000)), ("a.bin", vec![0, 1, 2, 3])] {
        let mut b = ahead;
        for (member, seed) in [("one.ini", 83), ("two.ini", 84)] {
            let z = Zip {
                base: b.len(),
                ..Zip::default()
            };
            b.extend(z.build(&[(member, key(seed))]));
        }
        let size = b.len() - 10;
        for short in [1, 20, 46] {
            let mut b = b.clone();
            b[size] -= short;
            let t = scan(name, &b);
            for member in ["prefix!!!/one.ini", "two.ini"] {
                let found = |e: &riskgrep_core::Evidence| e.member.as_deref() == Some(member);
                assert!(t.evidence.iter().any(found), "{name}, {short}: {member}");
            }
        }
    }
}

/// A comment is counted as read only when it is the one that was read.
#[test]
fn the_comment_of_another_end_record_is_not_counted_as_read() {
    let hidden = [&key(60)[..], EMPTY_END].concat();
    let mut z = Zip {
        comment: hidden,
        ..Zip::default()
    }
    .build(&plain());
    // The second record says what the first one does, without a comment.
    let first = find(&z, b"PK\x05\x06");
    let says = z[first + 8..first + 20].to_vec();
    let second = z.len() - 22;
    z[second + 8..second + 20].copy_from_slice(&says);
    let t = scan("a.zip", &z);
    assert!(
        matches!(t.status, TargetStatus::Partial { .. }) || secret(&t) >= 95.0,
        "{:?}",
        t.status
    );
}
