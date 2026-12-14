//! `show` refuses a file matched by a rule whose locations do not cover its
//! secrets (rule meta `unmaskable = true`): a header, a layout, or some of
//! several values. Values are made at run time, and a view that comes back
//! is never printed.

use riskgrep_core::config::{Config, ShowConfig};
use riskgrep_core::show::{show_file, ShowOptions, Shown};
use riskgrep_core::{synth, RiskGrep};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use tempfile::TempDir;

fn cache() -> PathBuf {
    static D: OnceLock<TempDir> = OnceLock::new();
    D.get_or_init(|| tempfile::tempdir().unwrap())
        .path()
        .to_path_buf()
}

/// A value no rule finds by itself, so only the rule under test stands
/// between it and the view.
fn value(n: u32) -> String {
    format!("pw-{}-{n}", std::process::id())
}

/// A value only the config rules find: letters and digits in turn, so that
/// no listed word or run of digits can be in it.
fn secret(seed: u64) -> String {
    const LETTERS: &[u8] = b"kQxTmZvLpWsHnyBdfJcgRtuMaeVo";
    let mut x = seed.wrapping_add(u64::from(std::process::id()));
    (0..40)
        .map(|i| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let r = (x >> 33) as usize;
            match i % 2 {
                0 => char::from(LETTERS[r % LETTERS.len()]),
                _ => char::from(b'0' + (r % 10) as u8),
            }
        })
        .collect()
}

/// The refusal reason for `text` written as `name`; a view fails the test.
fn refusal(name: &str, text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join(name);
    fs::write(&p, text).unwrap();
    match show_file(
        &ShowConfig::default(),
        &p,
        &ShowOptions::default(),
        Some(cache()),
    ) {
        Err(r) => r.reason,
        Ok(Shown::Masked { .. }) => panic!("{name}: shown, not refused"),
        Ok(Shown::Summary(_)) => panic!("{name}: summarised, not refused"),
    }
}

fn unmaskable(rule: &str) -> String {
    format!(
        "rule {rule} matched this file but cannot locate everything sensitive in it, so a \
         masked view could print some; open the file in your own editor if you need it"
    )
}

/// One file per format, holding `@` as its password or other private value.
const EXPORTS: &[(&str, &str, &str)] = &[
    (
        "lastpass_csv_export",
        "a.csv",
        "url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,u,@,,,n,,0\n",
    ),
    (
        "chrome_csv_export",
        "a.csv",
        "name,url,username,password,note\nn,https://a.example,u,@,\n",
    ),
    (
        "apple_csv_export",
        "a.csv",
        "Title,URL,Username,Password,Notes,OTPAuth\nn,https://a.example,u,@,,\n",
    ),
    (
        "bitwarden_csv_export",
        "a.csv",
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,n,,,0,https://a.example,u,@,\n",
    ),
    (
        "bitwarden_json_export",
        "a.json",
        r#"{"encrypted": false, "folders": [], "items": [{"login": {"username": "u", "password": "@"}}]}"#,
    ),
    (
        "onepassword_json_export",
        "export.data",
        r#"{"accounts":[{"attrs":{},"vaults":[{"attrs":{},"items":[{"details":{"loginFields":[{"value":"@","designation":"password"}]}}]}]}]}"#,
    ),
    (
        "onepassword_1pif_export",
        "a.1pif",
        "{\"secureContents\":{\"password\":\"@\"}}\n***5642bee8-a5ff-11dc-8314-0800200c9a66***\n",
    ),
    (
        "firefox_csv_export",
        "logins.csv",
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://a.example\",\"u\",\"@\",,,,,,\n",
    ),
    (
        "keepass_xml_export",
        "a.xml",
        "<?xml version=\"1.0\"?>\n<KeePassFile><Root><Group><Entry><String><Key>Password</Key><Value>@</Value></String></Entry></Group></Root></KeePassFile>\n",
    ),
    (
        "keepass_csv_export",
        "a.csv",
        "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"n\",\"u\",\"@\",\"\",\"\"\n",
    ),
    (
        "keepassxc_csv_export",
        "a.csv",
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n\"g\",\"n\",\"u\",\"@\",\"\",\"\"\n",
    ),
    (
        "dashlane_csv_export",
        "credentials.csv",
        "username,username2,username3,title,password,note,url,category,otpSecret\nu,,,n,@,,https://a.example,,\n",
    ),
    (
        "dashlane_json_export",
        "a.json",
        r#"{"AUTHENTIFIANT":[{"password":"@"}]}"#,
    ),
    (
        "keeper_json_export",
        "a.json",
        r#"{"records":[{"title":"n","login":"u","password":"@","login_url":"https://a.example"}]}"#,
    ),
    (
        "protonpass_csv_export",
        "a.csv",
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,n,https://a.example,,u,@,,,0,0,v\n",
    ),
    (
        "protonpass_json_export",
        "a.json",
        r#"{"version":"1","userId":"x","encrypted":false,"vaults":{"a":{"items":[{"data":{"content":{"password":"@"}}}]}}}"#,
    ),
    (
        "keepass_xml_key_file",
        "a.keyx",
        "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>@</Data></Key></KeyFile>\n",
    ),
    (
        "ofx_statement",
        "a.ofx",
        "OFXHEADER:100\nDATA:OFXSGML\n\n<OFX><BANKACCTFROM><ACCTID>@</BANKACCTFROM></OFX>\n",
    ),
    ("qif_file", "a.qif", "!Type:Bank\nD01/02/2026\nT-12.00\nP@\n^\n"),
    (
        "statement_csv_header",
        "a.csv",
        "Date,Description,Amount,Balance\n2026-01-02,@,-1.00,2.00\n",
    ),
];

#[test]
fn a_rule_that_locates_only_the_layout_refuses_the_view() {
    for (n, (rule, name, template)) in EXPORTS.iter().enumerate() {
        let text = template.replace('@', &value(n as u32));
        assert_eq!(refusal(name, &text), unmaskable(rule), "{rule}");
    }
}

#[test]
fn another_secret_in_the_file_does_not_unlock_it() {
    let (rule, name, template) = EXPORTS[0];
    let text = format!(
        "{}aws_access_key_id = {}\n",
        template.replace('@', &value(0)),
        synth::fake_secret("aws_access_key", 1)
    );
    assert_eq!(refusal(name, &text), unmaskable(rule));
}

/// `name:` over one indented member per value.
fn mapping(name: &str, values: &[String]) -> String {
    let body: String = (values.iter().enumerate())
        .map(|(i, v)| format!("  k{i}: {v}\n"))
        .collect();
    format!("{name}:\n{body}")
}

/// A group a credential rule matches is not shown, whatever its size: the
/// rule reads a bounded part of it, in the layouts it has patterns for.
#[test]
fn a_named_group_of_credentials_is_not_shown() {
    let v: Vec<String> = (1..=40).map(secret).collect();
    for (name, rule, text) in [
        (
            "one.yaml",
            "yaml_credential_mapping_member",
            mapping("credentials", &v[..1]),
        ),
        (
            "forty.yaml",
            "yaml_credential_mapping_member",
            mapping("secrets", &v),
        ),
        (
            "comment.yaml",
            "yaml_credential_mapping_member",
            mapping("secrets: # public", &v),
        ),
        (
            "one.json",
            "json_credential_object_member",
            format!("{{\"secrets\": {{\"a\": \"{}\"}}}}\n", v[0]),
        ),
        (
            "manifest.yaml",
            "kubernetes_secret_yaml",
            format!("apiVersion: v1\nkind: Secret\ndata:\n  a: {}\n", v[0]),
        ),
    ] {
        assert_eq!(refusal(name, &text), unmaskable(rule), "{name}");
    }
}

/// A `password:` field is one value, which its rules locate.
#[test]
fn a_config_with_a_password_field_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("app.yaml");
    let password = secret(7);
    fs::write(
        &p,
        format!("database:\n  host: db\n  password: {password}\n"),
    )
    .unwrap();
    let shown = show_file(
        &ShowConfig::default(),
        &p,
        &ShowOptions::default(),
        Some(cache()),
    );
    let Ok(Shown::Masked { text, .. }) = shown else {
        panic!("not shown: {:?}", shown.err().map(|r| r.reason));
    };
    let view = String::from_utf8(text).unwrap();
    assert!(view.contains("host: db") && !view.contains(&password));
}

/// A code of another shape in a recognised list is not located.
#[test]
fn a_list_of_recovery_codes_is_not_shown() {
    let hex: String = (0..8u32)
        .map(|i| format!("{:05x}-{:05x}\n", std::process::id() % 0xfff + i, i * 7919))
        .collect();
    let others = "qwertzuiop\n1234-5678-9012\n";
    assert_eq!(
        refusal("recovery-codes.txt", &format!("{hex}{others}")),
        unmaskable("recovery_codes_named_file")
    );
    assert_eq!(
        refusal("notes.txt", &format!("Recovery codes\n{hex}{others}")),
        unmaskable("recovery_codes_headed_file")
    );
}

/// `unmaskable` is read by `show` alone: a scan reports the same findings,
/// digests, and scores with it and without it.
#[test]
fn the_unmaskable_mark_changes_neither_findings_nor_scores() {
    let rules = |keys: &str| {
        let dir = tempfile::tempdir().unwrap();
        let set = dir.path().join("t");
        fs::create_dir(&set).unwrap();
        fs::write(
            set.join("ruleset.toml"),
            "id = \"t\"\nversion = \"1\"\nlicence = \"MIT\"\ndescription = \"t\"\ncategories = [\"secrets\"]\n",
        )
        .unwrap();
        fs::write(
            set.join("t.yar"),
            format!(
                "rule t {{ meta: category = \"secret\" weight = 90 {keys} \
                 strings: $re = /ZZ[0-9a-z]{{8}}/ condition: $re }}\n"
            ),
        )
        .unwrap();
        dir
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.txt");
    fs::write(&file, "one ZZ0a1b2c3d two\n").unwrap();
    let scan = |keys: &str| {
        let set = rules(keys);
        let cfg = Config {
            extra_ruleset_dirs: vec![set.path().join("t")],
            no_cache: true,
            ..Config::default()
        };
        let mut rg = RiskGrep::with_cache_dir(cfg, None, Some(cache())).unwrap();
        rg.scan_paths(std::slice::from_ref(&file)).targets.remove(0)
    };
    let (plain, marked) = (scan(""), scan("unmaskable = true"));
    assert!(!marked.evidence.is_empty());
    assert_eq!(marked.scores, plain.scores);
    assert_eq!(marked.evidence, plain.evidence);
    // A baseline holds a fingerprint of these digests and nothing else.
    let digests = |t: &riskgrep_core::TargetReport| t.evidence[0].fingerprints.clone();
    assert!(!digests(&plain).is_empty());
    assert_eq!(digests(&marked), digests(&plain));
}

/// Rules that are neither `line_complete` nor `unmaskable`, each with why the
/// view of a file it matches is safe. A new rule fails the test below until
/// it is marked or listed here.
const LOCATES_ITS_SECRETS: &[(&str, &str)] = &[
    // Each match is one secret, located whole.
    ("otpauth_totp_seed", "every seed"),
    ("otpauth_migration_export", "the whole URI"),
    ("atlassian_api_token", "the token"),
    ("azure_ad_client_secret", "the secret"),
    (
        "curl_auth_header",
        "one header each; rescans find the others",
    ),
    (
        "curl_auth_user",
        "one credential each; rescans find the others",
    ),
    ("freemius_secret_key", "the key"),
    ("jwt_base64", "the token"),
    ("nuget_config_password", "each password"),
    ("private_key", "the whole block"),
    ("sentry_org_token", "the token"),
    // A shorter run is below the rule's threshold, so it is not a vector.
    ("printed_float_run", "every run of 64 floats or more"),
    ("printed_embedding_array", "every array"),
    // No location: `show` refuses these already.
    ("onepassword_export_values", "no location"),
    ("npy_embedding_tensor", "reports a shape"),
    ("npy_float_tensor", "reports a shape"),
    ("npz_embedding_tensor", "reports a shape"),
    ("npz_embedding_bank", "reports a shape"),
    ("npz_float_tensor", "reports a shape"),
    ("safetensors_named_embedding", "reports a shape"),
    ("safetensors_embedding_tensor", "reports a shape"),
    ("safetensors_embedding_bank", "reports a shape"),
    ("safetensors_float_tensor", "reports a shape"),
    // About the file's name, not its content.
    ("path_biometric_name", "a name"),
    ("ssh_private_key_name", "a name"),
    ("dotenv_file_name", "a name"),
    ("aws_credentials_file_name", "a name"),
    ("credentials_file_name", "a name"),
    ("credential_store_file_name", "a name"),
    ("java_keystore_name", "a name"),
    ("putty_private_key_name", "a name"),
    ("gpg_secret_key_name", "a name"),
    ("pem_file_name", "a name"),
    ("pkcs12_file", "a name"),
    // Classified as a key store or vault, which is summarised, not shown.
    ("keepass_database", "not text"),
    ("macos_keychain_file", "not text"),
    ("password_safe_database", "not text"),
    ("pkcs12_keystore", "not text"),
    ("der_key_file", "not text"),
    ("opvault_bundle_file", "a name; the contents are encrypted"),
    ("gitleaks_global_path_allowlist", "no evidence"),
    // A column name in a database, which is summarised, not shown.
    ("sqlite_credential_column", "not text"),
    // One phrase of a tax form is ordinary prose, so refusing would refuse
    // ordinary files: `docs/known-limitations.md`.
    ("tax_payroll_labels", "labels, not a record"),
];

#[test]
fn every_rule_says_whether_its_locations_cover_its_secrets() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rulesets");
    let mut marked = BTreeMap::new();
    for set in fs::read_dir(root).unwrap() {
        let set = set.unwrap().path();
        if !set.is_dir() {
            continue;
        }
        for file in fs::read_dir(set).unwrap() {
            let file = file.unwrap().path();
            if file.extension().is_none_or(|e| e != "yar") {
                continue;
            }
            let source = fs::read_to_string(file).unwrap();
            let mut rule: Option<String> = None;
            let mut covered = false;
            for line in source.lines() {
                let head = line.strip_prefix("private ").unwrap_or(line);
                if let Some(name) = head.strip_prefix("rule ") {
                    let name = name.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                    rule = name.take(1).map(str::to_string).next();
                    covered = false;
                }
                covered |= matches!(line.trim(), "line_complete = true" | "unmaskable = true");
                if line == "}" {
                    if let Some(name) = rule.take() {
                        marked.insert(name, covered);
                    }
                }
            }
        }
    }
    let listed = |n: &str| LOCATES_ITS_SECRETS.iter().any(|(l, _)| *l == n);
    let unjudged: Vec<&String> = marked
        .iter()
        .filter(|(n, covered)| !**covered && !listed(n))
        .map(|(n, _)| n)
        .collect();
    assert!(unjudged.is_empty(), "mark or list: {unjudged:?}");
    let stale: Vec<&str> = LOCATES_ITS_SECRETS
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| marked.get(*n) != Some(&false))
        .collect();
    assert!(stale.is_empty(), "no longer an unmarked rule: {stale:?}");
}
