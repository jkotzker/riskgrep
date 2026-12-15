//! 1Password `.1pux` exports: a zip whose `export.data` member holds every
//! exported item unencrypted
//! (<https://support.1password.com/1pux-format/>). Fixtures are generated at
//! run time after that page's layout, with synthetic values.

use riskgrep_core::config::{Config, ShowConfig};
use riskgrep_core::model::{Category, TargetReport, TargetStatus};
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::show::{show_file, ShowOptions};
use riskgrep_core::synth;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tempfile::TempDir;

fn shared_cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| tempfile::tempdir().unwrap())
        .path()
        .to_path_buf()
}

fn scanner_with(cfg: Config) -> RiskGrep {
    RiskGrep::with_cache_dir(cfg, None, Some(shared_cache())).unwrap()
}

/// Write `bytes` as `name` and scan the file.
fn scan_with(cfg: Config, name: &str, bytes: &[u8]) -> TargetReport {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    fs::write(&path, bytes).unwrap();
    scanner_with(cfg).scan_paths(&[path]).targets[0].clone()
}

fn scan(name: &str, bytes: &[u8]) -> TargetReport {
    scan_with(Config::default(), name, bytes)
}

fn secret(t: &TargetReport) -> f64 {
    t.scores
        .get(&Category("secret".into()))
        .copied()
        .unwrap_or(0.0)
}

fn data(kind: &str) -> Vec<u8> {
    synth::credential_file(kind, 1)
}

fn attributes() -> Vec<u8> {
    br#"{"version":3,"description":"1Password Unencrypted Export","createdAt":1600000000}"#.to_vec()
}

/// A `.1pux` archive in the documented order, with `export_data` and an empty
/// attachment folder.
fn pux(export_data: Vec<u8>) -> Vec<u8> {
    synth::zip(&[
        ("export.attributes", attributes()),
        ("export.data", export_data),
    ])
}

/// At least 95, all of it from the `export.data` member.
fn assert_export(t: &TargetReport, member: &str) {
    assert_eq!(t.status, TargetStatus::Scanned);
    assert!(secret(t) >= 95.0, "{:?}", t.evidence);
    assert!(
        t.evidence
            .iter()
            .all(|e| e.member.as_deref() == Some(member)),
        "{:?}",
        t.evidence
    );
}

fn assert_clean(t: &TargetReport) {
    assert_eq!(t.status, TargetStatus::Scanned);
    assert_eq!(secret(t), 0.0, "{:?}", t.evidence);
}

/// Never `scanned` without evidence: content that was not read says so.
fn assert_not_clean(t: &TargetReport) {
    assert!(
        matches!(
            t.status,
            TargetStatus::Partial { .. } | TargetStatus::Unscanned { .. }
        ),
        "{:?}",
        t.status
    );
}

#[test]
fn a_login_export_is_scored_wherever_the_archive_is() {
    let export = pux(data("onepassword_json"));
    assert_export(&scan("account.1pux", &export), "export.data");
    assert_export(&scan("ACCOUNT.1PUX", &export), "export.data");
    let outer = synth::zip(&[("backup/account.1pux", export)]);
    assert_export(
        &scan("outer.zip", &outer),
        "backup/account.1pux!/export.data",
    );
}

#[test]
fn an_export_without_a_login_field_is_still_an_export() {
    for kind in [
        "onepassword_json_password_item",
        "onepassword_json_concealed",
        "onepassword_json_history",
        "onepassword_json_typed_field",
        "onepassword_json_totp",
    ] {
        assert_export(&scan("account.1pux", &pux(data(kind))), "export.data");
    }
}

#[test]
fn an_export_that_holds_no_password_does_not_score() {
    assert_clean(&scan(
        "account.1pux",
        &pux(data("onepassword_json_no_password")),
    ));
}

/// The name and the member identify the export, so the order in which the
/// JSON writes its keys does not matter there. Without the name, only the
/// documented layout does.
#[test]
fn the_1pux_name_and_member_need_no_documented_key_order() {
    let export = pux(data("onepassword_json_reordered"));
    assert_export(&scan("account.1pux", &export), "export.data");
    assert_clean(&scan("account.zip", &export));
    let outer = synth::zip(&[("account.1pux", export)]);
    assert_export(&scan("outer.zip", &outer), "account.1pux!/export.data");
}

#[test]
fn a_1pux_renamed_to_zip_is_read_by_its_layout() {
    for kind in ["onepassword_json", "onepassword_json_concealed"] {
        assert_export(&scan("account.zip", &pux(data(kind))), "export.data");
    }
}

#[test]
fn a_member_named_export_data_does_not_score_by_its_name() {
    for other in [
        r#"{"accounts":[{"attrs":{"name":"Example"},"balance":10}]}"#,
        r#"{"vaults":[{"name":"Example","password":""}],"items":[]}"#,
        r#"{"accounts":[{"attrs":{},"vaults":[{"items":[]}]}]}"#,
        r#"{"rows":[{"password":"Example-Value-1"}]}"#,
    ] {
        let z = synth::zip(&[("export.data", other.as_bytes().to_vec())]);
        assert_clean(&scan("other.zip", &z));
        assert_clean(&scan("other.1pux", &z));
    }
}

/// Without an `export.data` member the file is a zip like any other: every
/// member is read, so nothing is left unread.
#[test]
fn a_1pux_without_export_data_is_an_ordinary_zip() {
    let z = synth::zip(&[("export.attributes", attributes())]);
    let t = scan("account.1pux", &z);
    assert_clean(&t);
    assert_eq!(t.container.as_ref().unwrap().format, "zip");
}

#[test]
fn an_unknown_binary_attachment_makes_the_export_partial() {
    let z = synth::zip(&[
        ("export.attributes", attributes()),
        ("export.data", data("onepassword_json")),
        ("files/abc123___notes.bin", vec![0, 1, 2, 3, 0, 9, 8, 7]),
    ]);
    let t = scan("account.1pux", &z);
    assert!(matches!(t.status, TargetStatus::Partial { .. }), "{t:?}");
    assert!(secret(&t) >= 95.0);
}

/// An attachment stored ahead of the export takes from the same byte budget.
#[test]
fn an_attachment_that_uses_the_budget_first_leaves_the_export_not_clean() {
    let z = synth::zip(&[
        ("files/abc123___notes.txt", vec![b'a'; 4096]),
        ("export.data", data("onepassword_json")),
    ]);
    let mut cfg = Config::default();
    cfg.limits.container_bytes = 4096;
    cfg.limits.container_ratio = 1000;
    assert_not_clean(&scan_with(cfg, "account.1pux", &z));
}

/// An export rule locates the layout at most, not the passwords, so `show`
/// refuses the file wherever they sit.
#[test]
fn show_refuses_an_export_whose_passwords_it_cannot_mask() {
    let login = String::from_utf8(data("onepassword_json")).unwrap();
    // A login export that also holds a concealed section field.
    let mixed = login.replacen(
        r#""sections":[]"#,
        r#""sections":[{"fields":[{"value":{"concealed":"Example-Value-1"}}]}]"#,
        1,
    );
    assert_ne!(mixed, login);
    // A login export is located by its header alone; the other rule locates
    // nothing.
    let by_login = "rule onepassword_json_export matched this file but cannot locate";
    let by_values = "rule onepassword_export_values matched the content without a location";
    for (export, why) in [
        (data("onepassword_json"), by_login),
        (data("onepassword_json_password_item"), by_values),
        (data("onepassword_json_concealed"), by_values),
        (data("onepassword_json_history"), by_values),
        (data("onepassword_json_typed_field"), by_values),
        (data("onepassword_json_totp"), by_values),
        (mixed.into_bytes(), by_login),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.data");
        fs::write(&path, export).unwrap();
        let shown = show_file(
            &ShowConfig::default(),
            &path,
            &ShowOptions::default(),
            Some(shared_cache()),
        );
        // The view is not printed here: it may hold the values.
        let Err(refusal) = shown else {
            panic!("a masked view was produced");
        };
        assert!(refusal.reason.starts_with(why), "{why}: {}", refusal.reason);
    }
}

#[test]
fn an_export_both_rules_match_scores_them_together() {
    let login = String::from_utf8(data("onepassword_json")).unwrap();
    let both = login.replacen(
        r#""sections":[]"#,
        r#""sections":[{"fields":[{"value":{"concealed":"x y"}}]}]"#,
        1,
    );
    assert_ne!(both, login);
    let score = secret(&scan("export.data", both.as_bytes()));
    assert!((99.7..99.8).contains(&score), "{score}");
}

/// A weight override of the login rule is what such an export scores.
#[test]
fn a_weight_override_of_the_login_rule_is_not_capped() {
    let mut cfg = Config::default();
    cfg.weight_overrides
        .insert("secrets_core:onepassword_json_export".into(), 99.0);
    let t = scan_with(cfg, "export.data", &data("onepassword_json"));
    assert_eq!(secret(&t), 99.0, "{:?}", t.evidence);
}

/// A `loginFields` entry of `export.data`, its keys in the documented order or
/// in reverse.
fn typed_field(field_type: &str, value: &str, reversed: bool) -> Vec<u8> {
    let mut keys = [
        format!(r#""value":"{value}""#),
        r#""id":"""#.to_string(),
        r#""name":"pass""#.to_string(),
        format!(r#""fieldType":"{field_type}""#),
        r#""designation":"""#.to_string(),
    ];
    if reversed {
        keys.reverse();
    }
    format!(
        r#"{{"accounts":[{{"attrs":{{}},"vaults":[{{"attrs":{{}},"items":[{{"details":{{"loginFields":[{{{}}}]}}}}]}}]}}]}}"#,
        keys.join(",")
    )
    .into_bytes()
}

#[test]
fn a_password_typed_field_with_a_value_is_a_password() {
    // As JSON spells it, a value holding a quote, braces, and a backslash: the
    // characters that end a JSON string or object.
    let value = r#"ab\"{cd}\\"#;
    serde_json::from_slice::<serde_json::Value>(&typed_field("P", value, false)).unwrap();
    for reversed in [false, true] {
        assert_export(
            &scan("account.1pux", &pux(typed_field("P", value, reversed))),
            "export.data",
        );
        assert_clean(&scan("account.1pux", &pux(typed_field("P", "", reversed))));
        assert_clean(&scan(
            "account.1pux",
            &pux(typed_field("T", value, reversed)),
        ));
    }
}

#[test]
fn the_1pux_extension_is_matched_in_any_case() {
    let export = pux(data("onepassword_json_reordered"));
    assert_export(&scan("ACCOUNT.1PUX", &export), "export.data");
}

/// The layout counts at the start of a file only, so a document that quotes an
/// export is not one.
#[test]
fn a_document_that_quotes_the_layout_is_not_an_export() {
    let mut doc =
        b"# The export format\n\nAn export starts like the one below, followed by each item.\n\n"
            .to_vec();
    doc.extend(data("onepassword_json_concealed"));
    let t = scan("format.md", &doc);
    assert!(
        t.evidence
            .iter()
            .all(|e| !e.rule.starts_with("onepassword_")),
        "{:?}",
        t.evidence
    );
}

/// Offsets of the zip records that start with `sig`.
fn records(zip: &[u8], sig: &[u8; 4]) -> Vec<usize> {
    zip.windows(4)
        .enumerate()
        .filter_map(|(i, w)| (w == sig).then_some(i))
        .collect()
}

#[test]
fn an_export_data_that_cannot_be_read_is_never_reported_clean() {
    let export = pux(data("onepassword_json"));
    // `export.data` is the second entry, in both the local headers and the
    // central directory. Encrypted: general purpose flag bit 0.
    let mut encrypted = export.clone();
    let (local, central) = (
        records(&export, b"PK\x03\x04")[1],
        records(&export, b"PK\x01\x02")[1],
    );
    encrypted[local + 6] |= 1;
    encrypted[central + 8] |= 1;
    assert_not_clean(&scan("account.1pux", &encrypted));
    // Damaged: a checksum the data does not have.
    let mut damaged = export.clone();
    damaged[local + 14] ^= 0xFF;
    damaged[central + 16] ^= 0xFF;
    assert_not_clean(&scan("account.1pux", &damaged));
    // Cut off: no central directory.
    assert_not_clean(&scan("account.1pux", &export[..export.len() / 2]));
}

#[test]
fn an_export_data_over_a_limit_or_out_of_time_is_never_reported_clean() {
    let export = pux(data("onepassword_json"));
    let mut member = Config::default();
    member.limits.member_bytes = 100;
    let mut total = Config::default();
    total.limits.container_bytes = 100;
    let mut time = Config::default();
    time.limits.time_budget = Duration::ZERO;
    for cfg in [member, total, time] {
        assert_not_clean(&scan_with(cfg, "account.1pux", &export));
    }
}

#[test]
fn standard_input_named_1pux_is_unscanned() {
    let export = pux(data("onepassword_json"));
    let report = scanner_with(Config::default()).scan_bytes("account.1pux", &export);
    assert!(
        matches!(report.targets[0].status, TargetStatus::Unscanned { .. }),
        "{:?}",
        report.targets[0].status
    );
}

#[test]
fn a_1pux_blob_is_read_like_the_file() {
    let export = pux(data("onepassword_json_concealed"));
    let t = scanner_with(Config::default()).scan_blob("account.1pux", &[7; 20], &export, None);
    assert_export(&t, "export.data");
}
