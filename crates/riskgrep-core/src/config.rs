//! Layered configuration: defaults, user file, repository file, CLI
//! overrides. A repository file is untrusted input for the Claude Code hook
//! (the gated agent can write it), so that mode reads it only for
//! repositories the user config lists in `trusted_repos`.

use crate::classify::Limits;
use crate::mcp::McpTable;
pub use crate::mcp::{McpKind, McpTool};
use crate::meta::RuleMeta;
use crate::model::Category;
use crate::suppress::{IgnoreRules, IgnoreSpec, RuleIgnore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub const REPO_CONFIG: &str = ".riskgrep.toml";
pub const BASELINE_FILE: &str = ".riskgrep-baseline.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Action {
    Allow,
    Ask,
    Deny,
    Block,
}

/// What a target does when part of its content was not read, as with text
/// sampled at its ends, a key store or tensor header past its limit, a
/// container's members not read whole, or an `.npz`'s unreadable member
/// (`on_partial`; a file read for its header alone by design is `scanned` and
/// not affected): `error` applies the integration's `on_error` action, as for
/// a target that could not be scanned; the other values are actions of their
/// own. It adds to what the part read scores and never lowers that decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum OnPartial {
    #[default]
    Error,
    Allow,
    Ask,
    Deny,
    Block,
}

impl OnPartial {
    /// The action for a target with content that was not read, given
    /// `on_error`.
    pub fn action(self, on_error: Action) -> Action {
        match self {
            OnPartial::Error => on_error,
            OnPartial::Allow => Action::Allow,
            OnPartial::Ask => Action::Ask,
            OnPartial::Deny => Action::Deny,
            OnPartial::Block => Action::Block,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub ask: Option<f64>,
    pub deny: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClaudeCodeConfig {
    pub thresholds: BTreeMap<Category, Threshold>,
    pub on_error: Action,
    pub on_skipped: Action,
    /// A target with content that was not read (see [`OnPartial`]).
    pub on_partial: OnPartial,
    /// Shell commands whose files cannot be determined; MCP tools too
    /// while neither `mcp.on_unresolved` nor `claude_code.mcp.on_unresolved`
    /// is set.
    pub on_unresolved: Action,
    /// Overrides [`Config::path_allowlist`] for the Claude Code hook.
    pub path_allowlist: Option<bool>,
    pub time_budget_ms: u64,
    /// `[claude_code.mcp_tools."mcp__<server>__<tool>"]` entries: MCP
    /// entries keyed by Claude Code tool name, the form 1.2.0 shipped. The
    /// Claude Code adapter matches each key against the whole tool name and
    /// consults them beside [`Config::mcp`]. Empty by default; the built-in
    /// entries are in [`McpTable::builtin`].
    pub mcp_tools: BTreeMap<String, McpTool>,
    /// `[claude_code.mcp]`: MCP settings for Claude Code only, laid over
    /// [`Config::mcp`] by the Claude Code adapter (same shape as `[mcp]`).
    pub mcp: McpTable,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GitConfig {
    pub block_at: BTreeMap<Category, f64>,
    pub on_error: Action,
    pub on_skipped: Action,
    /// A target with content that was not read (see [`OnPartial`]).
    pub on_partial: OnPartial,
    /// Overrides [`Config::path_allowlist`] for the git hook.
    pub path_allowlist: Option<bool>,
    pub full_files: bool,
}

/// Limits for pruning the cache directory (`riskgrep cache prune`, and the
/// automatic daily prune of `riskgrep scan` and the git pre-commit hook).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Compiled bundles and cache rows older than this many days are removed.
    pub max_age_days: u64,
    /// The evidence database is kept under this many megabytes (10^6 bytes).
    pub max_size_mb: u64,
}

impl CacheConfig {
    pub fn max_age(&self) -> Duration {
        Duration::from_secs(self.max_age_days.saturating_mul(24 * 60 * 60))
    }

    pub fn max_db_bytes(&self) -> u64 {
        self.max_size_mb.saturating_mul(1_000_000)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub categories: Option<Vec<Category>>,
    pub rulesets: Vec<String>,
    pub extra_ruleset_dirs: Vec<PathBuf>,
    /// The entries of `extra_ruleset_dirs` that only a repository outside
    /// `trusted_repos` names (set by [`load`]): an error about their files
    /// names the file and does not quote it.
    pub untrusted_ruleset_dirs: Vec<PathBuf>,
    pub weight_overrides: BTreeMap<String, f64>,
    pub limits: Limits,
    pub ignore: IgnoreRules,
    /// MCP entries keyed by server and tool name (`[mcp]`), shared by every
    /// agent integration: the built-in entries, then each file's.
    pub mcp: McpTable,
    /// Whether rulesets' path allowlists apply (gitleaks' global path
    /// allowlist, which the converted secret rules and the rules written to
    /// match them skip): the `path_allowlist_enabled` rule global. On by
    /// default; `[claude_code]` and `[git]` may override it, and
    /// [`Config::path_allowlist_applies`] gives the value for [`Config::mode`].
    pub path_allowlist: bool,
    pub claude_code: ClaudeCodeConfig,
    pub git: GitConfig,
    pub trusted_repos: Vec<PathBuf>,
    /// Read from the user file only: the cache is shared by every repository.
    pub cache: CacheConfig,
    /// Set by the `--no-cache` override; the cache is on otherwise.
    pub no_cache: bool,
    /// The integration this configuration was loaded for (set by [`load`]);
    /// decides whether a repository baseline is trusted. `Config::default()`
    /// is `Mode::Cli`, which trusts repository baselines, so Claude Code
    /// callers must build their config with `config::load(Mode::ClaudeCode, …)`.
    pub mode: Mode,
}

#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub categories: Option<Vec<Category>>,
    pub rulesets: Option<Vec<String>>,
    pub no_cache: bool,
    /// `riskgrep scan --path-allowlist`: replaces [`Config::path_allowlist`].
    pub path_allowlist: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    Cli,
    Git,
    ClaudeCode,
}

fn cat(s: &str) -> Category {
    Category(s.to_string())
}

impl Default for Config {
    fn default() -> Self {
        Config {
            categories: None,
            rulesets: Vec::new(),
            extra_ruleset_dirs: Vec::new(),
            untrusted_ruleset_dirs: Vec::new(),
            weight_overrides: BTreeMap::new(),
            limits: Limits::default(),
            ignore: IgnoreRules::default(),
            mcp: McpTable::builtin(),
            path_allowlist: true,
            claude_code: ClaudeCodeConfig {
                thresholds: BTreeMap::from([
                    (
                        cat("biometric"),
                        Threshold {
                            ask: Some(50.0),
                            deny: Some(75.0),
                        },
                    ),
                    (
                        cat("secret"),
                        Threshold {
                            ask: Some(80.0),
                            deny: Some(95.0),
                        },
                    ),
                    // Off by default (the `financial_core` ruleset): these
                    // apply once it is enabled.
                    (
                        cat("financial"),
                        Threshold {
                            ask: Some(60.0),
                            deny: Some(85.0),
                        },
                    ),
                ]),
                on_error: Action::Ask,
                on_skipped: Action::Allow,
                on_partial: OnPartial::Error,
                on_unresolved: Action::Allow,
                path_allowlist: None,
                time_budget_ms: 2000,
                mcp_tools: BTreeMap::new(),
                mcp: McpTable::default(),
            },
            git: GitConfig {
                block_at: BTreeMap::from([
                    (cat("secret"), 80.0),
                    (cat("biometric"), 75.0),
                    (cat("financial"), 70.0),
                ]),
                on_error: Action::Block,
                on_skipped: Action::Allow,
                on_partial: OnPartial::Error,
                path_allowlist: None,
                full_files: false,
            },
            trusted_repos: Vec::new(),
            cache: CacheConfig {
                max_age_days: 30,
                max_size_mb: 256,
            },
            no_cache: false,
            mode: Mode::Cli,
        }
    }
}

// ---- file layers: every field optional ----

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsLayer {
    text_max: Option<u64>,
    sample: Option<u64>,
    sniff: Option<usize>,
    walk_files: Option<usize>,
    time_budget_ms: Option<u64>,
    container_bytes: Option<u64>,
    member_bytes: Option<u64>,
    container_members: Option<u32>,
    container_depth: Option<u32>,
    container_ratio: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaudeLayer {
    thresholds: Option<BTreeMap<Category, Threshold>>,
    on_error: Option<Action>,
    on_skipped: Option<Action>,
    on_partial: Option<OnPartial>,
    on_unresolved: Option<Action>,
    path_allowlist: Option<bool>,
    time_budget_ms: Option<u64>,
    mcp_tools: Option<BTreeMap<String, McpTool>>,
    mcp: Option<McpTable>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitLayer {
    block_at: Option<BTreeMap<Category, f64>>,
    on_error: Option<Action>,
    on_skipped: Option<Action>,
    on_partial: Option<OnPartial>,
    path_allowlist: Option<bool>,
    full_files: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheLayer {
    max_age_days: Option<u64>,
    max_size_mb: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShowLayer {
    max_bytes: Option<u64>,
    time_budget_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IgnoreLayer {
    paths: Option<Vec<String>>,
    rules: Option<Vec<RuleIgnore>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Layer {
    categories: Option<Vec<Category>>,
    rulesets: Option<Vec<String>>,
    extra_ruleset_dirs: Option<Vec<PathBuf>>,
    weight_overrides: Option<BTreeMap<String, f64>>,
    trusted_repos: Option<Vec<PathBuf>>,
    path_allowlist: Option<bool>,
    limits: Option<LimitsLayer>,
    ignore: Option<IgnoreLayer>,
    mcp: Option<McpTable>,
    claude_code: Option<ClaudeLayer>,
    git: Option<GitLayer>,
    cache: Option<CacheLayer>,
    show: Option<ShowLayer>,
}

fn read_layer(path: &Path) -> Result<Option<Layer>, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ConfigError(format!(
                "cannot read config {}: {e}",
                path.display()
            )))
        }
    };
    let invalid = |e: String| ConfigError(format!("invalid config {}: {e}", path.display()));
    let layer: Layer = toml::from_str(&text).map_err(|e| invalid(e.to_string()))?;
    Ok(Some(layer))
}

/// [`read_layer`] for a repository's file. When `quote` is false, because
/// the repository is not trusted, the error names the file and leaves out
/// what the parser would quote from it.
fn read_repo_layer(path: &Path, quote: bool) -> Result<Option<Layer>, ConfigError> {
    read_layer(path).map_err(|e| {
        if quote {
            e
        } else {
            ConfigError(format!(
                "invalid config {}: could not be read as configuration",
                path.display()
            ))
        }
    })
}

impl Layer {
    /// Make the layer's relative paths absolute against `base`, the
    /// directory the layer's own file belongs to; never the working
    /// directory, whose contents may be untrusted.
    fn resolve_paths(&mut self, base: &Path) {
        for paths in [&mut self.extra_ruleset_dirs, &mut self.trusted_repos]
            .into_iter()
            .flatten()
        {
            for p in paths.iter_mut() {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        }
    }
}

fn merge_map<K: Ord, V>(into: &mut BTreeMap<K, V>, from: BTreeMap<K, V>) {
    into.extend(from);
}

impl Config {
    fn merge(&mut self, l: Layer, trust: bool, spec: &mut IgnoreSpec) {
        if let Some(v) = l.categories {
            self.categories = Some(v);
        }
        if let Some(v) = l.rulesets {
            self.rulesets = v;
        }
        if let Some(v) = l.extra_ruleset_dirs {
            self.extra_ruleset_dirs = v;
        }
        if let Some(v) = l.weight_overrides {
            merge_map(&mut self.weight_overrides, v);
        }
        if trust {
            if let Some(v) = l.trusted_repos {
                self.trusted_repos = v;
            }
        }
        if let Some(v) = l.path_allowlist {
            self.path_allowlist = v;
        }
        if let Some(x) = l.limits {
            if let Some(v) = x.text_max {
                self.limits.text_max = v;
            }
            if let Some(v) = x.sample {
                self.limits.sample = v;
            }
            if let Some(v) = x.sniff {
                self.limits.sniff = v;
            }
            if let Some(v) = x.walk_files {
                self.limits.walk_files = v;
            }
            if let Some(v) = x.time_budget_ms {
                self.limits.time_budget = Duration::from_millis(v);
            }
            if let Some(v) = x.container_bytes {
                self.limits.container_bytes = v;
            }
            if let Some(v) = x.member_bytes {
                self.limits.member_bytes = v;
            }
            if let Some(v) = x.container_members {
                self.limits.container_members = v;
            }
            if let Some(v) = x.container_depth {
                self.limits.container_depth = v;
            }
            if let Some(v) = x.container_ratio {
                self.limits.container_ratio = v;
            }
        }
        if let Some(x) = l.ignore {
            if let Some(v) = x.paths {
                spec.paths = v;
            }
            if let Some(v) = x.rules {
                spec.rules = v;
            }
        }
        if let Some(v) = l.mcp {
            self.mcp.merge(v);
        }
        if let Some(x) = l.claude_code {
            if let Some(map) = x.thresholds {
                for (k, t) in map {
                    let e = self.claude_code.thresholds.entry(k).or_default();
                    if t.ask.is_some() {
                        e.ask = t.ask;
                    }
                    if t.deny.is_some() {
                        e.deny = t.deny;
                    }
                }
            }
            if let Some(v) = x.on_error {
                self.claude_code.on_error = v;
            }
            if let Some(v) = x.on_skipped {
                self.claude_code.on_skipped = v;
            }
            if let Some(v) = x.on_partial {
                self.claude_code.on_partial = v;
            }
            if let Some(v) = x.on_unresolved {
                self.claude_code.on_unresolved = v;
            }
            if let Some(v) = x.path_allowlist {
                self.claude_code.path_allowlist = Some(v);
            }
            if let Some(v) = x.time_budget_ms {
                self.claude_code.time_budget_ms = v;
            }
            if let Some(v) = x.mcp_tools {
                merge_map(&mut self.claude_code.mcp_tools, v);
            }
            if let Some(v) = x.mcp {
                self.claude_code.mcp.merge(v);
            }
        }
        if let Some(x) = l.cache.filter(|_| trust) {
            if let Some(v) = x.max_age_days {
                self.cache.max_age_days = v;
            }
            if let Some(v) = x.max_size_mb {
                self.cache.max_size_mb = v;
            }
        }
        if let Some(x) = l.git {
            if let Some(v) = x.block_at {
                merge_map(&mut self.git.block_at, v);
            }
            if let Some(v) = x.on_error {
                self.git.on_error = v;
            }
            if let Some(v) = x.on_skipped {
                self.git.on_skipped = v;
            }
            if let Some(v) = x.on_partial {
                self.git.on_partial = v;
            }
            if let Some(v) = x.path_allowlist {
                self.git.path_allowlist = Some(v);
            }
            if let Some(v) = x.full_files {
                self.git.full_files = v;
            }
        }
    }

    /// Whether path allowlists apply for this configuration's integration:
    /// `[claude_code]` or `[git]` `path_allowlist` when set, else the
    /// top-level `path_allowlist`.
    pub fn path_allowlist_applies(&self) -> bool {
        let integration = match self.mode {
            Mode::ClaudeCode => self.claude_code.path_allowlist,
            Mode::Git => self.git.path_allowlist,
            Mode::Cli => None,
        };
        integration.unwrap_or(self.path_allowlist)
    }

    /// Set `weight` on each bundle rule named in `weight_overrides`
    /// (`namespace:rule` keys). A key whose namespace is not loaded this run
    /// is skipped; an unknown rule in a loaded namespace, a key without a
    /// namespace, or a weight outside -100..=100 (or NaN) is an error.
    pub fn apply_weight_overrides(
        &self,
        meta: &mut HashMap<String, RuleMeta>,
    ) -> Result<(), ConfigError> {
        for (key, w) in &self.weight_overrides {
            if !(-100.0..=100.0).contains(w) {
                return Err(ConfigError(format!(
                    "weight_overrides: `{key}` weight is outside -100..=100"
                )));
            }
        }
        let loaded: std::collections::HashSet<&str> = meta
            .keys()
            .filter_map(|k| k.split_once(':').map(|(ns, _)| ns))
            .collect();
        let mut updates = Vec::new();
        for (key, w) in &self.weight_overrides {
            let Some((ns, _)) = key.split_once(':') else {
                return Err(ConfigError(format!(
                    "weight_overrides: `{key}` is not a `namespace:rule` key"
                )));
            };
            if !loaded.contains(ns) {
                continue;
            }
            if !meta.contains_key(key) {
                return Err(ConfigError(format!(
                    "weight_overrides: no rule `{key}` in loaded ruleset `{ns}`"
                )));
            }
            updates.push((key.clone(), *w));
        }
        for (key, w) in updates {
            if let Some(m) = meta.get_mut(&key) {
                m.weight = w;
            }
        }
        Ok(())
    }
}

/// `~/.config/riskgrep/config.toml`; `None` unless `HOME` is absolute, so
/// the user file is never looked up relative to the working directory.
fn user_config_path() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    home.is_absolute()
        .then(|| home.join(".config/riskgrep/config.toml"))
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn is_trusted(repo_root: &Path, trusted: &[PathBuf]) -> bool {
    let root = canonical(repo_root);
    trusted.iter().any(|t| canonical(t) == root)
}

/// Defaults, then the user file, then the repository file, then `cli`.
/// `Mode::ClaudeCode` reads the repository file only when `repo_root` is in
/// the user file's `trusted_repos`; `trusted_repos` in a repository file is
/// ignored in every mode. In the other modes an error about the file of a
/// repository not in that list does not quote it. Relative paths in a file (`extra_ruleset_dirs`,
/// `trusted_repos`) resolve against that file's directory: the user file's
/// own directory, or the repository root for the repository file.
pub fn load(
    mode: Mode,
    repo_root: Option<&Path>,
    cli_overrides: Overrides,
) -> Result<Config, ConfigError> {
    let mut cfg = Config {
        mode,
        ..Config::default()
    };
    let mut spec = IgnoreSpec::default();
    if let Some(path) = user_config_path() {
        if let Some(mut layer) = read_layer(&path)? {
            // Only the user file sizes the cache, so only it is checked.
            if let Some(c) = &layer.cache {
                for (name, v) in [
                    ("max_age_days", c.max_age_days),
                    ("max_size_mb", c.max_size_mb),
                ] {
                    if v == Some(0) {
                        return Err(ConfigError(format!(
                            "invalid config {}: [cache] {name} must be at least 1",
                            path.display()
                        )));
                    }
                }
            }
            if let Some(dir) = path.parent() {
                layer.resolve_paths(dir);
            }
            cfg.merge(layer, true, &mut spec);
        }
    }
    if let Some(root) = repo_root {
        let trusted = is_trusted(root, &cfg.trusted_repos);
        if mode != Mode::ClaudeCode || trusted {
            if let Some(mut layer) = read_repo_layer(&root.join(REPO_CONFIG), trusted)? {
                layer.resolve_paths(root);
                if !trusted {
                    cfg.untrusted_ruleset_dirs = layer
                        .extra_ruleset_dirs
                        .iter()
                        .flatten()
                        .filter(|d| {
                            let dir = canonical(d);
                            !cfg.extra_ruleset_dirs.iter().any(|u| canonical(u) == dir)
                        })
                        .cloned()
                        .collect();
                }
                cfg.merge(layer, false, &mut spec);
            }
        }
    }
    cfg.ignore = IgnoreRules::new(spec).map_err(|e| ConfigError(e.0))?;
    validate_mcp(&cfg)?;
    if let Some(c) = cli_overrides.categories {
        cfg.categories = Some(c);
    }
    if let Some(r) = cli_overrides.rulesets {
        cfg.rulesets = r;
    }
    if cli_overrides.no_cache {
        cfg.no_cache = true;
    }
    if let Some(v) = cli_overrides.path_allowlist {
        cfg.path_allowlist = v;
    }
    Ok(cfg)
}

/// Baseline file location, or `None` when there is no repository or, for
/// the Claude Code hook, the repository is not trusted.
pub fn baseline_path(mode: Mode, repo_root: Option<&Path>, cfg: &Config) -> Option<PathBuf> {
    let root = repo_root?;
    if mode == Mode::ClaudeCode && !is_trusted(root, &cfg.trusted_repos) {
        return None;
    }
    Some(root.join(BASELINE_FILE))
}

// ---- `riskgrep show` ----

/// Largest file `riskgrep show` reads, by default (64 MiB).
pub const SHOW_MAX_BYTES: u64 = 64 << 20;
/// Time `riskgrep show` gives each scan, by default.
pub const SHOW_TIME_BUDGET_MS: u64 = 60_000;

/// What `riskgrep show` takes from configuration. It is deliberately
/// narrow: the masked view masks every match of every built-in rule, so
/// configuration may only add rules (`extra_ruleset_dirs`) and set the
/// command's own limits, which decide only when it refuses. `categories`,
/// `rulesets`, `weight_overrides`, `[ignore]`, baselines, `path_allowlist`,
/// and `[limits]` never apply to it: path allowlists are always off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowConfig {
    /// `[show] max_bytes`: files larger than this are refused.
    pub max_bytes: u64,
    /// `[show] time_budget_ms`: the time limit of each scan, and of the
    /// command: no rescan starts once it is spent. Running out refuses.
    pub time_budget: Duration,
    /// Every `extra_ruleset_dirs` entry of the user file and, when the
    /// repository is in the user file's `trusted_repos`, of the repository
    /// file, in that order, without duplicates: a later file adds to an
    /// earlier one's list instead of replacing it.
    pub extra_ruleset_dirs: Vec<PathBuf>,
}

impl Default for ShowConfig {
    fn default() -> Self {
        ShowConfig {
            max_bytes: SHOW_MAX_BYTES,
            time_budget: Duration::from_millis(SHOW_TIME_BUDGET_MS),
            extra_ruleset_dirs: Vec::new(),
        }
    }
}

/// The `riskgrep show` configuration: defaults, then the user file, then
/// the repository file. A repository file's `[show]` limits can only lower
/// the values so far unless the repository is in the user file's
/// `trusted_repos`, since a higher limit lets an untrusted repository make
/// the command read more for longer; its `extra_ruleset_dirs` apply only
/// when it is trusted, since rules decide what the command masks and
/// refuses. `trusted_repos` in a repository file is ignored. A file that
/// does not parse is an error, as for every other command; for an untrusted
/// repository's file, the error does not quote the text.
pub fn load_show(repo_root: Option<&Path>) -> Result<ShowConfig, ConfigError> {
    let mut out = ShowConfig::default();
    let mut paths: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    if let Some(p) = user_config_path() {
        if let Some(dir) = p.parent() {
            paths.push((p.clone(), dir.to_path_buf(), false));
        }
    }
    if let Some(root) = repo_root {
        paths.push((root.join(REPO_CONFIG), root.to_path_buf(), true));
    }
    let mut trusted = Vec::new();
    for (path, base, from_repo) in paths {
        let untrusted = from_repo && !repo_root.is_some_and(|r| is_trusted(r, &trusted));
        let Some(mut layer) = read_repo_layer(&path, !untrusted)? else {
            continue;
        };
        layer.resolve_paths(&base);
        if !from_repo {
            trusted = layer.trusted_repos.take().unwrap_or_default();
        }
        if !untrusted {
            for d in layer.extra_ruleset_dirs.unwrap_or_default() {
                if !out.extra_ruleset_dirs.contains(&d) {
                    out.extra_ruleset_dirs.push(d);
                }
            }
        }
        if let Some(s) = layer.show {
            for (name, v) in [
                ("max_bytes", s.max_bytes),
                ("time_budget_ms", s.time_budget_ms),
            ] {
                if v == Some(0) {
                    return Err(ConfigError(format!(
                        "invalid config {}: [show] {name} must be at least 1",
                        path.display()
                    )));
                }
            }
            if let Some(v) = s.max_bytes {
                out.max_bytes = if untrusted { v.min(out.max_bytes) } else { v };
            }
            if let Some(v) = s.time_budget_ms {
                let v = Duration::from_millis(v);
                out.time_budget = if untrusted { v.min(out.time_budget) } else { v };
            }
        }
    }
    Ok(out)
}

// ---- MCP entries ----

fn validate_mcp(cfg: &Config) -> Result<(), ConfigError> {
    if let Some(p) = cfg.mcp.problems().into_iter().next() {
        return Err(ConfigError(p));
    }
    if let Some(p) = cfg.claude_code.mcp.problems().into_iter().next() {
        return Err(ConfigError(format!("claude_code.{p}")));
    }
    for (name, t) in &cfg.claude_code.mcp_tools {
        if !name.starts_with("mcp__") {
            return Err(ConfigError(format!(
                "claude_code.mcp_tools: `{name}` is not an MCP tool name (mcp__<server>__<tool>)"
            )));
        }
        if let Some(p) = t.problem() {
            return Err(ConfigError(format!("claude_code.mcp_tools: `{name}` {p}")));
        }
    }
    Ok(())
}
