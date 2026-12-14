use riskgrep_core::config::{
    baseline_path, load, Action, Config, Mode, OnPartial, Overrides, Threshold,
};
use riskgrep_core::meta::RuleMeta;
use riskgrep_core::model::Category;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

static ENV: Mutex<()> = Mutex::new(());

fn cat(s: &str) -> Category {
    Category(s.into())
}

struct Env {
    _guard: std::sync::MutexGuard<'static, ()>,
    home: tempfile::TempDir,
    repo: tempfile::TempDir,
}

fn env(user: Option<&str>, repo: Option<&str>) -> Env {
    let guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let home = tempfile::tempdir().unwrap();
    let repo_dir = tempfile::tempdir().unwrap();
    if let Some(u) = user {
        let dir = home.path().join(".config/riskgrep");
        std::fs::create_dir_all(&dir).unwrap();
        // `{repo}` stands for the repository directory.
        let text = u.replace("{repo}", repo_dir.path().to_str().unwrap());
        std::fs::write(dir.join("config.toml"), text).unwrap();
    }
    if let Some(r) = repo {
        std::fs::write(repo_dir.path().join(".riskgrep.toml"), r).unwrap();
    }
    std::env::set_var("HOME", home.path());
    Env {
        _guard: guard,
        home,
        repo: repo_dir,
    }
}

impl Env {
    fn root(&self) -> &Path {
        self.repo.path()
    }
}

#[test]
fn defaults_match_design() {
    let e = env(None, None);
    let _ = &e.home;
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    assert_eq!(c.categories, None);
    assert!(c.rulesets.is_empty());
    let t = &c.claude_code.thresholds;
    assert_eq!(
        t[&cat("biometric")],
        Threshold {
            ask: Some(50.0),
            deny: Some(75.0)
        }
    );
    assert_eq!(
        t[&cat("secret")],
        Threshold {
            ask: Some(80.0),
            deny: Some(95.0)
        }
    );
    assert_eq!(
        t[&cat("financial")],
        Threshold {
            ask: Some(60.0),
            deny: Some(85.0)
        }
    );
    assert_eq!(c.claude_code.on_error, Action::Ask);
    assert_eq!(c.claude_code.on_skipped, Action::Allow);
    assert_eq!(c.claude_code.on_unresolved, Action::Allow);
    assert_eq!(c.claude_code.time_budget_ms, 2000);
    assert_eq!(c.git.block_at[&cat("secret")], 80.0);
    assert_eq!(c.git.block_at[&cat("biometric")], 75.0);
    assert_eq!(c.git.block_at[&cat("financial")], 70.0);
    assert_eq!(c.git.on_error, Action::Block);
    assert_eq!(c.git.on_skipped, Action::Allow);
    assert!(!c.git.full_files);
    assert_eq!(c.limits.text_max, 8_388_608);
    assert_eq!(c.limits.walk_files, 10_000);
    assert!(!c.no_cache);
}

#[test]
fn layering_order() {
    let e = env(
        Some(
            r#"
categories = ["secret"]
rulesets = ["user-set"]
weight_overrides = { "a:one" = 1.0, "a:two" = 2.0 }
[limits]
text_max = 100
time_budget_ms = 500
[git]
block_at = { secret = 60 }
on_skipped = "ask"
"#,
        ),
        Some(
            r#"
rulesets = ["repo-set"]
weight_overrides = { "a:two" = 9.0 }
[limits]
text_max = 200
[git]
block_at = { biometric = 10 }
"#,
        ),
    );
    let c = load(
        Mode::Git,
        Some(e.root()),
        Overrides {
            categories: Some(vec![cat("biometric")]),
            rulesets: None,
            no_cache: true,
            path_allowlist: None,
        },
    )
    .unwrap();
    // CLI replaces the user's categories; rulesets list: repo replaces user.
    assert_eq!(c.categories, Some(vec![cat("biometric")]));
    assert_eq!(c.rulesets, vec!["repo-set".to_string()]);
    // Scalars: repo over user; untouched user scalar survives.
    assert_eq!(c.limits.text_max, 200);
    assert_eq!(c.limits.time_budget, Duration::from_millis(500));
    // Maps merge key by key, later wins per key.
    assert_eq!(c.weight_overrides["a:one"], 1.0);
    assert_eq!(c.weight_overrides["a:two"], 9.0);
    assert_eq!(c.git.block_at[&cat("secret")], 60.0);
    assert_eq!(c.git.block_at[&cat("biometric")], 10.0);
    assert_eq!(c.git.on_skipped, Action::Ask);
    assert!(c.no_cache);

    let c = load(
        Mode::Git,
        Some(e.root()),
        Overrides {
            rulesets: Some(vec!["cli-set".into()]),
            ..Overrides::default()
        },
    )
    .unwrap();
    assert_eq!(c.rulesets, vec!["cli-set".to_string()]);
}

const WEAKEN: &str = r#"
[claude_code]
thresholds = { biometric = { deny = 99 } }
on_error = "allow"
[ignore]
paths = ["**"]
"#;

#[test]
fn claude_mode_ignores_untrusted_repo_config() {
    let e = env(None, Some(WEAKEN));
    let c = load(Mode::ClaudeCode, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.claude_code.thresholds[&cat("biometric")].deny, Some(75.0));
    assert_eq!(c.claude_code.on_error, Action::Ask);
    assert!(!c.ignore.ignores("any/file", "any_rule"));
    assert_eq!(baseline_path(Mode::ClaudeCode, Some(e.root()), &c), None);
}

#[test]
fn repo_config_cannot_trust_itself() {
    let repo = r#"trusted_repos = ["/"]"#;
    let e = env(None, Some(repo));
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert!(c.trusted_repos.is_empty());
}

#[test]
fn claude_mode_honours_trusted_repo() {
    let e = env(Some(r#"trusted_repos = ["{repo}"]"#), Some(WEAKEN));
    let c = load(Mode::ClaudeCode, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.claude_code.thresholds[&cat("biometric")].deny, Some(99.0));
    // Field-wise merge: the repo set only `deny`, so `ask` stays.
    assert_eq!(c.claude_code.thresholds[&cat("biometric")].ask, Some(50.0));
    assert_eq!(c.claude_code.on_error, Action::Allow);
    assert!(c.ignore.ignores("any/file", "any_rule"));
    assert_eq!(
        baseline_path(Mode::ClaudeCode, Some(e.root()), &c),
        Some(e.root().join(".riskgrep-baseline.json"))
    );
}

#[test]
fn git_mode_reads_repo_config() {
    let e = env(None, Some(WEAKEN));
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.claude_code.thresholds[&cat("biometric")].deny, Some(99.0));
    assert_eq!(
        baseline_path(Mode::Git, Some(e.root()), &c),
        Some(e.root().join(".riskgrep-baseline.json"))
    );
    assert_eq!(baseline_path(Mode::Git, None, &c), None);
}

#[test]
fn unknown_key_is_error() {
    let repo = "[claude_code]\non_eror = \"allow\"\n";
    let e = env(Some("trusted_repos = [\"{repo}\"]\n"), Some(repo));
    let err = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("on_eror"), "{msg}");
    assert!(msg.contains(".riskgrep.toml"), "{msg}");
    drop(e);

    // An untrusted repository's file is named and not quoted.
    let e = env(None, Some(repo));
    let err = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("on_eror"), "{msg}");
    assert!(msg.contains(".riskgrep.toml"), "{msg}");
    drop(e);

    let e = env(Some("bogus_top = 1\n"), None);
    let err = load(Mode::Cli, None, Overrides::default()).unwrap_err();
    assert!(err.to_string().contains("bogus_top"));
    assert!(err.to_string().contains("config.toml"));
    let _ = e.root();
}

#[test]
fn malformed_toml_is_error_naming_file() {
    let e = env(Some("categories = [\n"), None);
    let err = load(Mode::Cli, None, Overrides::default()).unwrap_err();
    assert!(err.to_string().contains("config.toml"));
    let _ = e.root();
}

#[test]
fn action_serializes_lowercase_and_rejects_others() {
    let e = env(Some("[git]\non_error = \"Block\"\n"), None);
    assert!(load(Mode::Cli, None, Overrides::default()).is_err());
    let _ = e.root();
}

#[test]
fn ignore_lists_layer_independently() {
    let e = env(
        Some("[ignore]\nrules = [{ path = \"docs/**\", rules = [\"generic_api_key\"] }]\n"),
        Some("[ignore]\npaths = [\"vendor/**\"]\n"),
    );
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert!(c.ignore.ignores("vendor/x.rs", "any"));
    assert!(c.ignore.ignores("docs/a.md", "generic_api_key"));
    assert!(!c.ignore.ignores("docs/a.md", "other"));
}

fn meta(weight: f64) -> RuleMeta {
    RuleMeta {
        category: cat("secret"),
        weight,
        tiers: None,
        family: None,
        family_cap: None,
        post: vec![],
        line_complete: false,
        low_entropy: false,
        path_allowlist: false,
        unmaskable: false,
        show_group: None,
    }
}

fn with_weights(w: &str) -> riskgrep_core::config::Config {
    let e = env(Some(&format!("weight_overrides = {w}\n")), None);
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    drop(e);
    c
}

fn bundle_meta() -> HashMap<String, RuleMeta> {
    HashMap::from([("secrets-core:aws".to_string(), meta(5.0))])
}

#[test]
fn weight_override_applies_and_skips_unloaded_namespace() {
    let c = with_weights(r#"{ "secrets-core:aws" = 7.5, "other-set:x" = 1.0 }"#);
    let mut m = bundle_meta();
    c.apply_weight_overrides(&mut m).unwrap();
    assert_eq!(m["secrets-core:aws"].weight, 7.5);
    assert_eq!(m.len(), 1);
}

#[test]
fn weight_override_errors() {
    let mut m = bundle_meta();
    let c = with_weights(r#"{ "secrets-core:nope" = 1.0 }"#);
    let err = c.apply_weight_overrides(&mut m).unwrap_err();
    assert!(err.to_string().contains("secrets-core:nope"));
    let c = with_weights(r#"{ "secrets-core:aws" = 100.5 }"#);
    assert!(c.apply_weight_overrides(&mut m).is_err());
    let c = with_weights(r#"{ "secrets-core:aws" = nan }"#);
    assert!(c.apply_weight_overrides(&mut m).is_err());
    let c = with_weights(r#"{ "noprefix" = 1.0 }"#);
    assert!(c.apply_weight_overrides(&mut m).is_err());
    assert_eq!(m["secrets-core:aws"].weight, 5.0);
}

#[test]
fn relative_paths_resolve_against_the_declaring_config() {
    let user = "extra_ruleset_dirs = [\"r\", \"/abs/rules\"]\ntrusted_repos = [\"proj\"]\n";
    let e = env(Some(user), None);
    let user_dir = e.home.path().join(".config/riskgrep");
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    assert_eq!(
        c.extra_ruleset_dirs,
        vec![user_dir.join("r"), Path::new("/abs/rules").to_path_buf()]
    );
    assert_eq!(c.trusted_repos, vec![user_dir.join("proj")]);
    drop(e);

    let e = env(None, Some("extra_ruleset_dirs = [\"rules\"]\n"));
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.extra_ruleset_dirs, vec![e.root().join("rules")]);
}

/// A ruleset directory with one `secret` rule of `weight` matching `text`.
fn rule_dir(dir: &Path, id: &str, weight: i32, text: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("ruleset.toml"),
        format!(
            "id = \"{id}\"\nversion = \"1\"\nlicence = \"MIT\"\ndescription = \"t\"\n\
             categories = [\"secret\"]\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("a.yar"),
        format!(
            "rule {id}_rule {{ meta:\n category = \"secret\"\n weight = {weight}\n \
             strings: $hit = \"{text}\"\n condition: $hit }}\n"
        ),
    )
    .unwrap();
}

#[test]
fn claude_mode_never_resolves_user_paths_in_an_untrusted_repo() {
    let e = env(Some("extra_ruleset_dirs = [\"r\"]\n"), None);
    // The untrusted repository supplies `r/` with a rule that would cancel
    // every secret finding.
    rule_dir(&e.root().join("r"), "planted", -100, "AKIA");
    std::fs::create_dir(e.root().join(".git")).unwrap();
    rule_dir(
        &e.home.path().join(".config/riskgrep/r"),
        "user_extra",
        10,
        "riskgrep-user-extra-probe",
    );
    let cfg = load(Mode::ClaudeCode, Some(e.root()), Overrides::default()).unwrap();
    let ids: Vec<String> = riskgrep_core::scanner::resolve_rulesets(&cfg, Some(e.root()))
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert!(ids.contains(&"user_extra".to_string()), "{ids:?}");
    assert!(!ids.contains(&"planted".to_string()), "{ids:?}");
    let cache = tempfile::tempdir().unwrap();
    let mut g =
        riskgrep_core::RiskGrep::with_cache_dir(cfg, Some(e.root()), Some(cache.path().into()))
            .unwrap();
    let key = riskgrep_core::synth::fake_secret("aws_access_key", 5);
    let r = g.scan_bytes("k.txt", format!("id = \"{key}\"\n").as_bytes());
    assert_eq!(r.targets[0].scores[&cat("secret")], 95.0);
}

#[test]
fn load_records_mode() {
    let _e = env(None, None);
    for mode in [Mode::Cli, Mode::Git, Mode::ClaudeCode] {
        assert_eq!(load(mode, None, Overrides::default()).unwrap().mode, mode);
    }
}

#[test]
fn mcp_defaults_cover_common_servers() {
    use riskgrep_core::config::McpKind;
    let _e = env(None, None);
    let c = load(Mode::ClaudeCode, None, Overrides::default()).unwrap();
    let m = &c.mcp;
    let read = m.entry("filesystem", "read_text_file").unwrap();
    assert_eq!(read.kind, McpKind::Read);
    assert_eq!(read.paths, ["path"]);
    let many = m.entry("desktop-commander", "read_multiple_files").unwrap();
    assert_eq!(many.paths, ["paths"]);
    assert_eq!(
        m.entry("desktop-commander", "start_search").unwrap().kind,
        McpKind::Names
    );
    // One agent's name for a server is that agent's adapter's concern.
    assert!(m
        .entry("plugin_desktop-commander_desktop-commander", "read_file")
        .is_none());
    let list = m.entry("filesystem", "list_directory").unwrap();
    assert_eq!((list.kind, list.max_depth), (McpKind::Names, Some(1)));
    assert_eq!(
        m.entry("filesystem", "write_file").unwrap().kind,
        McpKind::None
    );
    assert!(m.entry("other", "read_file").is_none());
    // The built-in entries are shared, not under any agent's section.
    assert!(c.claude_code.mcp_tools.is_empty());
}

#[test]
fn mcp_user_entry_adds_and_replaces() {
    use riskgrep_core::config::McpKind;
    let _e = env(
        Some(
            "[mcp.servers.notes.tools.open]\npaths = [\"file\", \"files\"]\n\n\
             [mcp.servers.\"db_*\".tools.query]\nkind = \"none\"\n\n\
             [mcp.servers.filesystem.tools.read_file]\npaths = [\"other\"]\n",
        ),
        None,
    );
    let c = load(Mode::ClaudeCode, None, Overrides::default()).unwrap();
    let m = &c.mcp;
    let open = m.entry("notes", "open").unwrap();
    assert_eq!(
        (open.kind, open.paths.as_slice()),
        (
            McpKind::Read,
            &["file".to_string(), "files".to_string()][..]
        )
    );
    assert_eq!(m.entry("db_main", "query").unwrap().kind, McpKind::None);
    assert!(m.entry("db_main", "drop").is_none());
    assert_eq!(m.entry("filesystem", "read_file").unwrap().paths, ["other"]);
    // Built-in entries the user did not name stay.
    assert!(m.entry("filesystem", "read_text_file").is_some());
}

#[test]
fn mcp_repo_entry_layers_over_user_entry() {
    use riskgrep_core::config::McpKind;
    let e = env(
        Some(
            "trusted_repos = [\"{repo}\"]\n\
             [mcp.servers.notes.tools.open]\npaths = [\"file\"]\n\
             [mcp.servers.notes.tools.list]\npaths = [\"dir\"]\nkind = \"names\"\n",
        ),
        Some("[mcp.servers.notes.tools.open]\nkind = \"none\"\n"),
    );
    let c = load(Mode::ClaudeCode, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.mcp.entry("notes", "open").unwrap().kind, McpKind::None);
    assert_eq!(c.mcp.entry("notes", "list").unwrap().kind, McpKind::Names);
}

#[test]
fn mcp_tools_alias_is_read_as_written() {
    use riskgrep_core::config::McpKind;
    let _e = env(
        Some(
            "[claude_code.mcp_tools.\"mcp__notes__open\"]\npaths = [\"file\", \"files\"]\n\n\
             [claude_code.mcp_tools.\"mcp__db_*__query\"]\nkind = \"none\"\n",
        ),
        None,
    );
    let c = load(Mode::ClaudeCode, None, Overrides::default()).unwrap();
    let a = &c.claude_code.mcp_tools;
    assert_eq!(a.len(), 2);
    assert_eq!(a["mcp__notes__open"].paths, ["file", "files"]);
    assert_eq!(a["mcp__db_*__query"].kind, McpKind::None);
}

#[test]
fn mcp_tool_malformed_entries_rejected() {
    for bad in [
        // Not an MCP tool name.
        "[claude_code.mcp_tools.Read]\npaths = [\"file_path\"]\n",
        // A reading kind without fields.
        "[claude_code.mcp_tools.\"mcp__x__y\"]\nkind = \"read\"\n",
        "[claude_code.mcp_tools.\"mcp__x__y\"]\npaths = []\n",
        // Unknown kind, unknown key, wrong type.
        "[claude_code.mcp_tools.\"mcp__x__y\"]\npaths = [\"p\"]\nkind = \"write\"\n",
        "[claude_code.mcp_tools.\"mcp__x__y\"]\npaths = [\"p\"]\nfield = \"p\"\n",
        "[claude_code.mcp_tools.\"mcp__x__y\"]\npaths = \"p\"\n",
    ] {
        let _e = env(Some(bad), None);
        let err = load(Mode::ClaudeCode, None, Overrides::default()).unwrap_err();
        assert!(
            err.0.contains("config") || err.0.contains("mcp_tools"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn mcp_malformed_entries_rejected() {
    for (bad, what) in [
        (
            "[mcp.servers.x.tools.y]\nkind = \"read\"\n",
            "mcp.servers.\"x\".tools.\"y\"",
        ),
        (
            "[mcp.servers.x.tools.y]\npaths = [\"\"]\n",
            "mcp.servers.\"x\".tools.\"y\"",
        ),
        (
            "[mcp.servers.\"\".tools.y]\nkind = \"none\"\n",
            "mcp.servers",
        ),
        (
            "[mcp.servers.x.tools.\"\"]\nkind = \"none\"\n",
            "mcp.servers.\"x\"",
        ),
        (
            "[mcp.servers.x.tools.y]\npaths = [\"p\"]\nkind = \"write\"\n",
            "invalid config",
        ),
        ("[mcp.servers.x]\nfield = 1\n", "invalid config"),
        ("[mcp]\nfield = 1\n", "invalid config"),
    ] {
        let _e = env(Some(bad), None);
        let err = load(Mode::ClaudeCode, None, Overrides::default()).unwrap_err();
        assert!(err.0.contains(what), "{bad}: {err}");
    }
}

#[test]
fn mcp_on_unresolved_and_decisions_load() {
    use riskgrep_core::config::Action;
    let _e = env(
        Some(
            "[mcp]\non_unresolved = \"ask\"\n\n\
             [mcp.servers.shell.tools.\"*\"]\ndecision = \"deny\"\n\n\
             [claude_code.mcp]\non_unresolved = \"allow\"\n\n\
             [claude_code.mcp.servers.shell.tools.run]\ndecision = \"ask\"\n",
        ),
        None,
    );
    let c = load(Mode::ClaudeCode, None, Overrides::default()).unwrap();
    assert_eq!(c.mcp.on_unresolved, Some(Action::Ask));
    assert_eq!(
        c.mcp.entry("shell", "x").unwrap().decision,
        Some(Action::Deny)
    );
    assert_eq!(c.claude_code.mcp.on_unresolved, Some(Action::Allow));
    assert_eq!(
        c.claude_code.mcp.entry("shell", "run").unwrap().decision,
        Some(Action::Ask)
    );
    // Unset by default: the shell setting is separate. `env` holds the
    // environment lock, so the first guard is dropped before the second.
    drop(_e);
    let _e = env(None, None);
    let c = load(Mode::ClaudeCode, None, Overrides::default()).unwrap();
    assert_eq!(c.mcp.on_unresolved, None);
    assert_eq!(c.claude_code.mcp.on_unresolved, None);
}

#[test]
fn mcp_decision_entries_rejected_when_mixed() {
    let mixed = "an entry with `decision` takes no `paths`, `kind`, or `max_depth`";
    for (bad, why) in [
        (
            "[mcp.servers.x.tools.y]\ndecision = \"ask\"\npaths = [\"p\"]\n",
            mixed,
        ),
        (
            "[mcp.servers.x.tools.y]\ndecision = \"ask\"\nkind = \"none\"\n",
            mixed,
        ),
        (
            "[mcp.servers.x.tools.y]\ndecision = \"ask\"\nmax_depth = 1\n",
            mixed,
        ),
        (
            "[claude_code.mcp_tools.\"mcp__x__y\"]\ndecision = \"ask\"\npaths = [\"p\"]\n",
            mixed,
        ),
        (
            "[mcp.servers.x.tools.y]\ndecision = \"maybe\"\n",
            "unknown variant `maybe`",
        ),
        (
            "[mcp]\non_unresolved = \"maybe\"\n",
            "unknown variant `maybe`",
        ),
        (
            "[claude_code.mcp.servers.x.tools.y]\nkind = \"read\"\n",
            "claude_code.mcp.servers.\"x\".tools.\"y\": needs `paths`",
        ),
    ] {
        let _e = env(Some(bad), None);
        let err = load(Mode::ClaudeCode, None, Overrides::default()).unwrap_err();
        assert!(err.0.contains(why), "{bad}: {err}");
    }
}

// ---- [cache] ----

#[test]
fn cache_defaults() {
    let e = env(None, None);
    let _ = &e.home;
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    assert_eq!((c.cache.max_age_days, c.cache.max_size_mb), (30, 256));
    assert_eq!(c.cache.max_age(), Duration::from_secs(30 * 86_400));
    assert_eq!(c.cache.max_db_bytes(), 256_000_000);
}

#[test]
fn cache_section_is_read_from_the_user_file() {
    let e = env(Some("[cache]\nmax_age_days = 7\nmax_size_mb = 64\n"), None);
    let c = load(Mode::Cli, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!((c.cache.max_age_days, c.cache.max_size_mb), (7, 64));
    // `env` holds a lock until the previous one is dropped.
    drop(e);
    let e = env(Some("[cache]\nmax_size_mb = 10\n"), None);
    let c = load(Mode::Cli, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!((c.cache.max_age_days, c.cache.max_size_mb), (30, 10));
}

#[test]
fn cache_section_in_a_repository_file_is_ignored() {
    // The cache is shared by every repository, so one repository cannot size it.
    let e = env(None, Some("[cache]\nmax_age_days = 1\nmax_size_mb = 1\n"));
    let c = load(Mode::Cli, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!((c.cache.max_age_days, c.cache.max_size_mb), (30, 256));
}

#[test]
fn a_zero_cache_limit_in_a_repository_file_is_ignored_with_the_section() {
    let e = env(None, Some("[cache]\nmax_age_days = 0\n"));
    let c = load(Mode::Cli, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.cache.max_age_days, 30);
}

#[test]
fn cache_limits_must_be_positive_and_keys_known() {
    for bad in [
        "[cache]\nmax_age_days = 0\n",
        "[cache]\nmax_size_mb = 0\n",
        "[cache]\nmax_age = 3\n",
    ] {
        let e = env(Some(bad), None);
        let err = load(Mode::Cli, None, Overrides::default()).unwrap_err();
        assert!(err.0.contains("config.toml"), "{err}");
        drop(e);
    }
}

#[test]
fn container_limits_and_on_partial() {
    let d = Config::default();
    assert_eq!(d.limits.container_bytes, 8_388_608);
    assert_eq!(d.limits.member_bytes, 8_388_608);
    assert_eq!(d.limits.container_members, 1000);
    assert_eq!(d.limits.container_depth, 3);
    assert_eq!(d.limits.container_ratio, 100);
    assert_eq!(d.claude_code.on_partial, OnPartial::Error);
    assert_eq!(d.git.on_partial, OnPartial::Error);
    assert_eq!(OnPartial::Error.action(Action::Block), Action::Block);
    assert_eq!(OnPartial::Allow.action(Action::Block), Action::Allow);
    let e = env(
        Some(
            r#"
[limits]
container_bytes = 100
member_bytes = 50
container_members = 7
container_depth = 2
container_ratio = 20
[claude_code]
on_partial = "deny"
[git]
on_partial = "allow"
"#,
        ),
        None,
    );
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert_eq!(c.limits.container_bytes, 100);
    assert_eq!(c.limits.member_bytes, 50);
    assert_eq!(c.limits.container_members, 7);
    assert_eq!(c.limits.container_depth, 2);
    assert_eq!(c.limits.container_ratio, 20);
    assert_eq!(c.claude_code.on_partial, OnPartial::Deny);
    assert_eq!(c.git.on_partial, OnPartial::Allow);
    drop(e);
    let bad = env(Some("[git]\non_partial = \"sometimes\"\n"), None);
    assert!(load(Mode::Git, Some(bad.root()), Overrides::default()).is_err());
}

#[test]
fn show_config_adds_rule_dirs_from_every_file_and_reads_its_limits() {
    use riskgrep_core::config::{load_show, ShowConfig, SHOW_MAX_BYTES};
    let e = env(
        Some("extra_ruleset_dirs = [\"user-rules\"]\n[show]\nmax_bytes = 4096\n"),
        Some(
            "extra_ruleset_dirs = []\ncategories = [\"biometric\"]\n\
             [show]\ntime_budget_ms = 1500\n[ignore]\npaths = [\"*\"]\n",
        ),
    );
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(
        c.extra_ruleset_dirs,
        vec![e.home.path().join(".config/riskgrep/user-rules")],
    );
    assert_eq!(c.max_bytes, 4096);
    assert_eq!(c.time_budget, Duration::from_millis(1500));
    drop(e);
    let e = env(None, Some("extra_ruleset_dirs = [\"r\"]\n"));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(c.max_bytes, SHOW_MAX_BYTES);
    assert_eq!(ShowConfig::default().max_bytes, 64 << 20);
}

#[test]
fn an_untrusted_repository_can_only_lower_the_show_limits() {
    use riskgrep_core::config::{load_show, SHOW_MAX_BYTES, SHOW_TIME_BUDGET_MS};
    let raise = "[show]\nmax_bytes = 999999999\ntime_budget_ms = 999999\n";

    let e = env(None, Some(raise));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(c.max_bytes, SHOW_MAX_BYTES);
    assert_eq!(c.time_budget, Duration::from_millis(SHOW_TIME_BUDGET_MS));
    drop(e);

    let user = "[show]\nmax_bytes = 4096\ntime_budget_ms = 2000\n";
    let e = env(Some(user), Some(raise));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(c.max_bytes, 4096);
    assert_eq!(c.time_budget, Duration::from_millis(2000));
    drop(e);

    let lower = "[show]\nmax_bytes = 1024\ntime_budget_ms = 500\n";
    let e = env(Some(user), Some(lower));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(c.max_bytes, 1024);
    assert_eq!(c.time_budget, Duration::from_millis(500));
    drop(e);

    // A repository the user trusts sets them as the user file does.
    let e = env(Some("trusted_repos = [\"{repo}\"]\n"), Some(raise));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(c.max_bytes, 999_999_999);
    assert_eq!(c.time_budget, Duration::from_millis(999_999));
}

#[test]
fn show_takes_a_repositorys_rules_only_when_it_is_trusted() {
    use riskgrep_core::config::load_show;
    let repo = "extra_ruleset_dirs = [\"r\"]\n[show]\nmax_bytes = 2048\n";

    let e = env(None, Some(repo));
    let c = load_show(Some(e.root())).unwrap();
    assert!(c.extra_ruleset_dirs.is_empty(), "no user file: not trusted");
    assert_eq!(c.max_bytes, 2048, "its limits still apply");
    drop(e);

    // Listed by another repository only.
    let e = env(Some("trusted_repos = [\"/elsewhere\"]\n"), Some(repo));
    let c = load_show(Some(e.root())).unwrap();
    assert!(c.extra_ruleset_dirs.is_empty());
    drop(e);

    // A repository cannot trust itself.
    let own = "trusted_repos = [\".\"]\nextra_ruleset_dirs = [\"r\"]\n";
    let e = env(None, Some(own));
    let c = load_show(Some(e.root())).unwrap();
    assert!(c.extra_ruleset_dirs.is_empty());
    drop(e);

    // The user file's own rules apply whether or not it is trusted.
    let e = env(Some("extra_ruleset_dirs = [\"mine\"]\n"), Some(repo));
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(
        c.extra_ruleset_dirs,
        vec![e.home.path().join(".config/riskgrep/mine")]
    );
    drop(e);

    let e = env(
        Some("extra_ruleset_dirs = [\"mine\"]\ntrusted_repos = [\"{repo}\"]\n"),
        Some(repo),
    );
    let c = load_show(Some(e.root())).unwrap();
    assert_eq!(
        c.extra_ruleset_dirs,
        vec![
            e.home.path().join(".config/riskgrep/mine"),
            e.root().join("r")
        ],
        "a trusted repository's list adds to the user list"
    );
    assert_eq!(c.max_bytes, 2048);
}

#[test]
fn show_quotes_a_config_error_only_from_a_file_the_user_vouches_for() {
    use riskgrep_core::config::load_show;
    const QUIET: &str = "could not be read as configuration";
    let e = env(None, Some("not toml =\n"));
    assert!(load_show(Some(e.root())).unwrap_err().0.contains(QUIET));
    drop(e);
    let e = env(Some("trusted_repos = [\"{repo}\"]\n"), Some("not toml =\n"));
    assert!(!load_show(Some(e.root())).unwrap_err().0.contains(QUIET));
    drop(e);
    let e = env(Some("not toml =\n"), None);
    assert!(!load_show(Some(e.root())).unwrap_err().0.contains(QUIET));
}

#[test]
fn show_limits_of_zero_are_errors() {
    use riskgrep_core::config::load_show;
    for t in ["[show]\nmax_bytes = 0\n", "[show]\ntime_budget_ms = 0\n"] {
        let e = env(Some(t), None);
        assert!(load_show(Some(e.root())).is_err(), "{t}");
    }
    {
        let e = env(Some("[show]\nunknown = 1\n"), None);
        assert!(load_show(Some(e.root())).is_err());
    }
    // The table is accepted by the other commands' loader.
    let e = env(Some("[show]\nmax_bytes = 10\n"), None);
    assert!(load(Mode::Cli, Some(e.root()), Overrides::default()).is_ok());
}

#[test]
fn path_allowlist_is_on_by_default_and_each_integration_may_override_it() {
    let e = env(None, None);
    for mode in [Mode::Cli, Mode::Git, Mode::ClaudeCode] {
        let c = load(mode, Some(e.root()), Overrides::default()).unwrap();
        assert!(c.path_allowlist);
        assert!(c.path_allowlist_applies(), "{mode:?}");
    }
    drop(e);

    // Off at the top level; `[git]` turns it back on for the git hook only.
    let e = env(
        Some("path_allowlist = false\n[git]\npath_allowlist = true\n"),
        None,
    );
    let applies = |mode| {
        load(mode, Some(e.root()), Overrides::default())
            .unwrap()
            .path_allowlist_applies()
    };
    assert!(!applies(Mode::Cli));
    assert!(applies(Mode::Git));
    assert!(!applies(Mode::ClaudeCode));
    drop(e);

    // `[claude_code]` alone: only the Claude Code hook changes.
    let e = env(Some("[claude_code]\npath_allowlist = false\n"), None);
    let applies = |mode| {
        load(mode, Some(e.root()), Overrides::default())
            .unwrap()
            .path_allowlist_applies()
    };
    assert!(applies(Mode::Cli));
    assert!(applies(Mode::Git));
    assert!(!applies(Mode::ClaudeCode));

    // `riskgrep scan --path-allowlist` replaces the top-level setting.
    let c = load(
        Mode::Cli,
        Some(e.root()),
        Overrides {
            path_allowlist: Some(false),
            ..Overrides::default()
        },
    )
    .unwrap();
    assert!(!c.path_allowlist_applies());
    drop(e);

    // A repository file may set it too, as it may `on_partial`.
    let e = env(None, Some("path_allowlist = false\n"));
    let c = load(Mode::Git, Some(e.root()), Overrides::default()).unwrap();
    assert!(!c.path_allowlist_applies());
    drop(e);
    let bad = env(Some("path_allowlist = \"off\"\n"), None);
    assert!(load(Mode::Cli, Some(bad.root()), Overrides::default()).is_err());
}

fn enabled_ids(cfg: &Config, base: Option<&Path>) -> Vec<String> {
    riskgrep_core::scanner::resolve_rulesets(cfg, base)
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect()
}

#[test]
fn a_ruleset_off_by_default_runs_only_when_named() {
    // `financial_core` ships with `enabled_by_default = false`: a default
    // run leaves it out, and naming its category or its id enables it.
    let e = env(None, None);
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    assert_eq!(
        enabled_ids(&c, None),
        ["biometric_embeddings", "secrets_core"]
    );
    let only = |o: Overrides| enabled_ids(&load(Mode::Cli, None, o).unwrap(), None);
    assert_eq!(
        only(Overrides {
            categories: Some(vec![cat("financial")]),
            ..Default::default()
        }),
        ["financial_core"]
    );
    assert_eq!(
        only(Overrides {
            rulesets: Some(vec!["financial_core".into()]),
            ..Default::default()
        }),
        ["financial_core"]
    );
    drop(e);
    let _e = env(Some("categories = [\"secret\", \"financial\"]\n"), None);
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    assert_eq!(enabled_ids(&c, None), ["financial_core", "secrets_core"]);
}

#[test]
fn an_extra_ruleset_may_be_off_by_default() {
    let e = env(Some("extra_ruleset_dirs = [\"on\", \"off\"]\n"), None);
    let dir = e.home.path().join(".config/riskgrep");
    rule_dir(&dir.join("on"), "extra_on", 10, "probe-on");
    rule_dir(&dir.join("off"), "extra_off", 10, "probe-off");
    let manifest = dir.join("off/ruleset.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, format!("{text}enabled_by_default = false\n")).unwrap();
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    let ids = enabled_ids(&c, None);
    assert!(ids.contains(&"extra_on".to_string()), "{ids:?}");
    assert!(!ids.contains(&"extra_off".to_string()), "{ids:?}");
    let c = load(
        Mode::Cli,
        None,
        Overrides {
            rulesets: Some(vec!["extra_off".into()]),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(enabled_ids(&c, None), ["extra_off"]);
}

#[test]
fn every_rulesets_categories_are_available_whatever_is_enabled() {
    let _e = env(None, None);
    let c = load(Mode::Cli, None, Overrides::default()).unwrap();
    let cats: std::collections::BTreeSet<String> =
        riskgrep_core::scanner::available_rulesets(&c, None)
            .unwrap()
            .iter()
            .flat_map(|r| r.categories.iter().map(|c| c.0.clone()))
            .collect();
    assert!(cats.contains("financial"), "{cats:?}");
    assert!(cats.contains("secret"), "{cats:?}");
    // The manifests alone give the same categories.
    let from_manifests: std::collections::BTreeSet<String> =
        riskgrep_core::scanner::available_categories(&c, None)
            .unwrap()
            .into_iter()
            .map(|c| c.0)
            .collect();
    assert_eq!(from_manifests, cats);
}
