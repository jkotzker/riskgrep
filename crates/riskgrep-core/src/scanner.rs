//! The library facade: one [`RiskGrep`] built from configuration and reused
//! for every scan. It ties together classification, the evidence cache, the
//! lazily loaded rules bundle, suppression, and scoring.
//!
//! The bundle is compiled or loaded only when some target misses the cache;
//! scoring cached evidence reads the rule-metadata sidecar instead.

use crate::bundle::{self, Sidecar};
use crate::cache::{Cache, ContainerRow, Entry, StatKey};
use crate::classify::{self, Content, FileClass, Known, Source, Tail};
use crate::clock;
use crate::config::{self, Config};
use crate::container::{self, Cause, Extracted, Extractor, Unread};
use crate::engine::{Engine, Scan, ScanError};
use crate::meta::RuleMeta;
use crate::model::{
    Category, ContainerReport, Evidence, MemberReport, Report, TargetReport, TargetStatus,
};
use crate::repo::SearchEnv;
use crate::ruleset::{builtin_manifests, BuiltinManifest, Ruleset};
use crate::score::{score_container, score_target};
use crate::suppress::{self, Baseline};
use crate::text_view::{self, Missing};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::ops::RangeInclusive;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

/// Test hook: called with the resolved path after a file's content has been
/// read and before the file is re-examined for changes.
#[doc(hidden)]
pub static AFTER_READ: OnceLock<fn(&Path)> = OnceLock::new();

/// A step of the work that [`BEFORE_STAGE`] announces.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The rules are loaded or compiled, once for all targets.
    Load,
    /// The rules run over the target's content, or over a member's.
    Scan,
    /// They run over the normalized view of it ([`crate::text_view`]).
    View,
    /// Its evidence is suppressed and scored.
    Score,
    /// [`crate::show`] masks its text.
    Mask,
}

/// Test hook: called before each [`Stage`] of a target with the target's
/// name, before each member of a container is scanned with its path, and
/// before the rules are loaded with the cache directory they come from.
#[doc(hidden)]
pub static BEFORE_STAGE: OnceLock<fn(Stage, &str)> = OnceLock::new();

pub(crate) fn announce(stage: Stage, name: &str) {
    if let Some(hook) = BEFORE_STAGE.get() {
        hook(stage, name);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskGrepError(pub String);

impl fmt::Display for RiskGrepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RiskGrepError {}

fn error(msg: impl fmt::Display) -> RiskGrepError {
    RiskGrepError(msg.to_string())
}

enum EngineState {
    NotLoaded,
    Loaded(Box<Engine>),
    Failed,
}

/// Scoring metadata after weight overrides, plus bare rule id to
/// `namespace:rule` key.
struct ScoringMeta {
    meta: HashMap<String, RuleMeta>,
    keys: HashMap<String, String>,
}

/// No longer time budget is honoured; keeps deadline arithmetic far from
/// overflow.
const BUDGET_MAX: Duration = Duration::from_secs(24 * 60 * 60);

enum MetaState {
    NotLoaded,
    Loaded(ScoringMeta),
    Failed,
}

pub struct RiskGrep {
    cfg: Config,
    rulesets: Vec<Ruleset>,
    /// `bundle::bundle_key` of `rulesets`; also the evidence-cache key prefix.
    key: String,
    categories: BTreeSet<Category>,
    cache_dir: Option<PathBuf>,
    cache: Option<Cache>,
    engine: EngineState,
    /// True from when one target's work starts loading the rules until its
    /// scanner is ready: see [`RiskGrep::contain`].
    loading: bool,
    meta: MetaState,
    /// Set when the rule-metadata sidecar was found unusable, so the next
    /// bundle load rewrites it.
    sidecar_bad: bool,
    baseline: Option<Baseline>,
    /// Suppression paths are relative to this (repository root, else cwd).
    rel_base: Option<PathBuf>,
    /// Canonical working directory, against which `scan_names` resolves a
    /// relative name.
    cwd: Option<PathBuf>,
    /// Finds the repository holding a file: the `path` rule global is
    /// relative to its root, else absolute (see [`RiskGrep::rules_path`]).
    search: SearchEnv,
    /// Repository root by canonical directory, as found by `search`.
    roots: RefCell<HashMap<PathBuf, Option<PathBuf>>>,
    /// [`Config::path_allowlist_applies`].
    allowlist: bool,
}

/// A target before suppression and scoring.
struct Raw {
    target: String,
    status: TargetStatus,
    evidence: Vec<Evidence>,
    /// Path used for ignore globs and baseline fingerprints.
    rel: String,
    /// False for targets that are not content (a directory that hit the walk
    /// limit): they get no scores.
    content: bool,
    /// The content was scanned as text (see [`TargetReport::text`]).
    text: bool,
    /// Set for a container whose members were read.
    container: Option<Box<ContainerInfo>>,
    /// See [`TargetReport::read_failed`].
    read_failed: bool,
    /// See [`TargetReport::path_allowlisted`].
    path_allowlisted: bool,
}

/// What a container's walk and scan found besides evidence.
struct ContainerInfo {
    /// `scanned` counts members read whole and scanned; `path_allowlisted`
    /// counts members a path allowlist applied to, and
    /// `allowlisted_listed` names those with evidence.
    counts: ContainerRow,
    read_in_part: u64,
    not_read: u64,
    opened: u64,
    /// Members not read whole (empty for a cached container).
    unread: Vec<Unread>,
}

impl ContainerInfo {
    /// Members were counted, none was scanned, and every one is a skipped
    /// file or a nested container of them. Only meaningful for a container
    /// with nothing unread.
    fn all_skipped(&self) -> bool {
        self.counts.scanned == 0 && self.read_in_part == 0 && self.counts.skipped > 0
    }

    fn report(self, listed: Vec<MemberReport>) -> ContainerReport {
        ContainerReport {
            format: self.counts.format,
            members: self.counts.members,
            scanned: self.counts.scanned,
            read_in_part: self.read_in_part,
            skipped: self.counts.skipped,
            skipped_kinds: self.counts.skipped_kinds,
            not_read: self.not_read,
            opened: self.opened,
            opened_formats: self.counts.opened_formats,
            path_allowlisted: self.counts.path_allowlisted,
            listed,
        }
    }
}

impl Raw {
    fn status(target: String, status: TargetStatus) -> Raw {
        Raw {
            rel: target.clone(),
            target,
            status,
            evidence: Vec::new(),
            content: false,
            text: false,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    /// A container read whole with nothing in it scanned: it is what a lone
    /// file of its members' kind would be, so `on_skipped` applies.
    fn all_skipped(target: String, info: ContainerInfo) -> Raw {
        let mut raw = Raw::status(
            target,
            TargetStatus::Skipped {
                reason: container::ALL_SKIPPED.to_string(),
            },
        );
        raw.container = Some(Box::new(info));
        raw
    }

    /// A target answered from the cache.
    fn cached(target: String, rel: String, entry: Entry, text: bool) -> Raw {
        // Only a container read whole is cached, and the row does not count
        // the nested containers: they are the members left over.
        let container = entry.container.map(|counts| ContainerInfo {
            read_in_part: 0,
            not_read: 0,
            opened: counts
                .members
                .saturating_sub(counts.scanned + counts.skipped),
            counts,
            unread: Vec::new(),
        });
        let container = match container {
            Some(info) if info.all_skipped() => return Raw::all_skipped(target, info),
            other => other.map(Box::new),
        };
        Raw {
            target,
            status: TargetStatus::Scanned,
            evidence: entry.evidence,
            rel,
            content: true,
            text: text && container.is_none(),
            container,
            read_failed: false,
            path_allowlisted: entry.path_allowlisted,
        }
    }

    fn scanned(
        target: String,
        rel: String,
        status: TargetStatus,
        evidence: Vec<Evidence>,
        text: bool,
    ) -> Raw {
        Raw {
            target,
            status,
            evidence,
            rel,
            content: true,
            text,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }
}

/// Content read and ready for the scan engine.
struct Pending {
    target: String,
    rel: String,
    path_ext: String,
    ekey: String,
    content: Content,
    /// The content is text (see [`TargetReport::text`]).
    text: bool,
    /// Evidence-cache key; `None` when the result must not be cached.
    hash: Option<[u8; 32]>,
    /// Stat entry to record, with the time the file was examined (taken
    /// before the read, so the racy-edit window measures from it); `None`
    /// when the file changed while being read.
    stat: Option<(StatKey, SystemTime)>,
    /// Set for a container: its members, scanned in place of `content`.
    container: Option<Box<Walked>>,
}

/// A container read and classified, waiting for its members' scans.
struct Walked {
    extracted: Extracted,
    /// Time the walk took: the members' scans get the rest of the target's
    /// time budget. Loading the rules between the walk and the scans is not
    /// counted.
    spent: Duration,
}

/// A target scanned as stored. The views of its texts ([`text_view`]) may
/// still be to scan.
struct Started {
    p: Pending,
    /// One for the content, or one for each member of a container, in order.
    texts: Vec<Result<text_view::Stored, Cause>>,
}

impl Started {
    fn waits(&self) -> bool {
        self.texts.iter().flatten().any(text_view::Stored::waits)
    }
}

/// What a scan of several files on one deadline tells its caller on the way
/// ([`RiskGrep::scan_call`]).
#[cfg_attr(not(feature = "agent"), allow(dead_code))]
pub(crate) enum Progress {
    /// Every file is scanned as stored, and some of their texts have a view
    /// still to be scanned. They are `partial` for now.
    Stored(Report),
    /// The target at this index of that report, with its views.
    Viewed(usize, Box<TargetReport>),
}

/// The deadline that the files of one tool call share.
pub(crate) struct Call<'t> {
    /// No more matches of a stored text are checked after this, so that the
    /// report of them is done in time.
    pub(crate) until: Instant,
    /// Takes the call's progress and returns when its views must end.
    pub(crate) tell: &'t mut dyn FnMut(Progress) -> Instant,
}

enum Step {
    Done(Raw),
    Scan(Box<Pending>),
}

enum Job {
    Done(Raw),
    File {
        target: String,
        input: PathBuf,
        explicit: bool,
    },
}

fn unreadable(e: &io::Error) -> TargetStatus {
    TargetStatus::Unscanned {
        reason: format!("unreadable: {:?}", e.kind()),
    }
}

fn skipped(reason: &str) -> TargetStatus {
    TargetStatus::Skipped {
        reason: reason.into(),
    }
}

fn unscanned(reason: &str) -> TargetStatus {
    TargetStatus::Unscanned {
        reason: reason.into(),
    }
}

/// Runs one step of a target's work; `None` when it panicked, so that a
/// defect in a parser costs the target that met it and no other. The rule
/// scanner is the one thing the step can leave half-changed for a later
/// target, and callers that share one replace it; a cache row is written by
/// one statement, and everything else a step builds is dropped with it.
///
/// The panic is still announced to the process's panic hook. A program
/// should set its own: the default one prints the panic's message, which can
/// quote the content being read. Stack overflow and aborts are not caught.
pub(crate) fn contained<T>(step: impl FnOnce() -> T) -> Option<T> {
    panic::catch_unwind(AssertUnwindSafe(step)).ok()
}

/// The `unscanned` reason of a target whose scan panicked.
pub const PANICKED: &str = "scan failed unexpectedly";

/// A target whose scan panicked. Not a score of 0 and not a partial result:
/// how much of it was read is not known.
fn panicked(target: String) -> Raw {
    Raw::status(target, unscanned(PANICKED))
}

/// `p` with `.` components dropped and each `..` removing the component
/// before it, without reading the filesystem.
fn lexical(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// A kind count with owned keys, for the report and the cache.
fn owned(m: &BTreeMap<&'static str, u64>) -> BTreeMap<String, u64> {
    m.iter().map(|(k, n)| (k.to_string(), *n)).collect()
}

/// Classification of a container member, as for a file.
pub(crate) fn classify_member(name: &str, head: &[u8], size: u64) -> FileClass {
    classify(name, head, size)
}

/// The largest container file whose result is cached: such a file is read
/// into memory whole, hashed, and walked from that copy.
const CONTAINER_HASH_MAX: u64 = 64 << 20;

/// The most bytes, other than ASCII whitespace, that content may hold
/// outside the locations of `low_entropy` rules and still be kept out of the
/// cache (see [`mostly_low_entropy`]). It covers one record with its labels:
/// `Card number: … Exp: 12/27 CVV: 123`, a JSON object of a card number,
/// expiry, and code, or `Routing number: … Account number: …`.
pub(crate) const LOW_ENTROPY_REST_MAX: usize = 64;

/// `bytes` is almost all values of `low_entropy` rules, so a digest of the
/// whole of it can be reversed by trying each value, as for the values
/// themselves: `ev` holds evidence of such a rule, and either one of them has
/// no location (taken to cover all of `bytes`) or at most
/// [`LOW_ENTROPY_REST_MAX`] bytes outside their locations are not ASCII
/// whitespace. Such content is neither cached nor given a stat row, so the
/// cache holds no digest of it. `ev`'s locations must be offsets in `bytes`.
pub(crate) fn mostly_low_entropy(bytes: &[u8], ev: &[Evidence]) -> bool {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for e in ev.iter().filter(|e| e.low_entropy) {
        if e.locations.is_empty() {
            return true;
        }
        for l in &e.locations {
            let start = (l.start as usize).min(bytes.len());
            ranges.push((start, (l.end as usize).clamp(start, bytes.len())));
        }
    }
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_unstable();
    let mut rest = 0usize;
    let mut at = 0usize;
    let gaps = ranges
        .iter()
        .map(|&(s, e)| {
            let gap = (at, s.max(at));
            at = at.max(e);
            gap
        })
        .collect::<Vec<_>>();
    for (s, e) in gaps.into_iter().chain([(at, bytes.len())]) {
        rest += bytes[s..e]
            .iter()
            .filter(|b| !b.is_ascii_whitespace())
            .count();
        if rest > LOW_ENTROPY_REST_MAX {
            return false;
        }
    }
    true
}

/// The extractor that reads `class`, when it is a container with one.
fn container_of(class: &FileClass) -> Option<&'static dyn Extractor> {
    match class {
        FileClass::Container(kind) => container::extractor(*kind),
        _ => None,
    }
}

/// The evidence-cache key of a target: the bundle key, the extractor and
/// its version for a container, whether path allowlists apply (marked only
/// when they do not, so the default keeps its keys), and the path the rules
/// see.
fn evidence_key(
    bundle: &str,
    ext: Option<&dyn Extractor>,
    allowlist: bool,
    path_ext: &str,
) -> String {
    let off = if allowlist { "" } else { "no-path-allowlist:" };
    match ext {
        Some(x) => format!("{bundle}:{}@{}:{off}{path_ext}", x.id(), x.version()),
        None => format!("{bundle}:{off}{path_ext}"),
    }
}

/// Classification with the safetensors size check applied.
pub(crate) fn classify(name: &str, head: &[u8], size: u64) -> FileClass {
    match classify::classify_sized(name, head, size) {
        FileClass::KnownBinary(Known::Safetensors)
            if !classify::safetensors_header_fits(head, size) =>
        {
            FileClass::UnknownBinary
        }
        c => c,
    }
}

/// The status for classes v1 does not scan.
fn not_scanned(class: &FileClass) -> Option<TargetStatus> {
    match class {
        FileClass::Container(kind) if container::extractor(*kind).is_none() => {
            Some(unscanned(&container::not_scanned_reason(*kind)))
        }
        FileClass::Container(_) => None,
        FileClass::Image(kind) => Some(skipped(&format!("{kind} image not scanned in v1"))),
        FileClass::UnknownBinary => Some(skipped("binary file of unknown format")),
        FileClass::Text | FileClass::EncodedText(_) | FileClass::KnownBinary(_) => None,
    }
}

fn relative_to(base: Option<&Path>, p: &Path) -> String {
    base.and_then(|b| p.strip_prefix(b).ok())
        .filter(|r| !r.as_os_str().is_empty())
        .unwrap_or(p)
        .display()
        .to_string()
}

/// Keep only locations whose lines meet `only`; evidence left with none is
/// dropped. Location-free evidence (path and whole-file rules) is kept.
fn keep_lines(evidence: &mut Vec<Evidence>, only: &[RangeInclusive<u32>]) {
    let hit = |a: u32, b: u32| only.iter().any(|r| a <= *r.end() && *r.start() <= b);
    evidence.retain_mut(|e| {
        if e.locations.is_empty() {
            return true;
        }
        let keep: Vec<bool> = e
            .locations
            .iter()
            .map(|l| hit(l.line_start, l.line_end))
            .collect();
        let mut i = 0;
        e.locations.retain(|_| {
            i += 1;
            keep[i - 1]
        });
        if e.fingerprints.len() == keep.len() {
            let mut i = 0;
            e.fingerprints.retain(|_| {
                i += 1;
                keep[i - 1]
            });
        }
        e.count = e.locations.len() as u32;
        e.count > 0
    });
}

/// Move evidence found in the tail sample of a partly read text file to its
/// offsets in the file. Its line numbers are unknown (0): the lines of the
/// unread middle were never counted. A range across the joint keeps its
/// start and also loses its lines.
fn place_tail(evidence: &mut [Evidence], tail: Tail) {
    let to_file = |o: u64| o - tail.at + tail.file_offset;
    for l in evidence.iter_mut().flat_map(|e| e.locations.iter_mut()) {
        if l.end < tail.at {
            continue;
        }
        if l.start >= tail.at {
            l.start = to_file(l.start);
        }
        l.end = to_file(l.end.max(tail.at));
        l.line_start = 0;
        l.line_end = 0;
    }
}

/// The path the rules see for a member of a container.
fn member_path(p: &Pending, m: &container::Member) -> String {
    format!("{}!/{}", p.path_ext, m.path)
}

fn new_scanner<'r>(engine: &'r Engine, cfg: &Config) -> yara_x::Scanner<'r> {
    let mut s = yara_x::Scanner::new(engine.rules());
    s.set_timeout(cfg.limits.time_budget);
    // Defined by every bundle (`bundle::compile`), so this cannot fail.
    let set = s.set_global(bundle::PATH_ALLOWLIST_GLOBAL, cfg.path_allowlist_applies());
    debug_assert!(set.is_ok());
    s
}

/// Every ruleset this configuration can enable: the built-ins, then the
/// `extra_ruleset_dirs` rulesets, whether or not they are enabled by default
/// or selected by `rulesets` and `categories`. [`config::load`] makes every
/// directory absolute (relative to the config file that named it); `base`
/// anchors a relative directory only in a configuration built by hand.
pub fn available_rulesets(
    cfg: &Config,
    base: Option<&Path>,
) -> Result<Vec<Ruleset>, RiskGrepError> {
    rulesets_with(cfg, base, |_| true)
}

/// The categories of every ruleset this configuration can enable (see
/// [`available_rulesets`]), read from the built-ins' manifests without
/// assembling them.
pub fn available_categories(
    cfg: &Config,
    base: Option<&Path>,
) -> Result<BTreeSet<Category>, RiskGrepError> {
    let mut cats: BTreeSet<Category> = builtin_manifests()
        .into_iter()
        .flat_map(|m| m.categories)
        .collect();
    for rs in rulesets_with(cfg, base, |_| false)? {
        cats.extend(rs.categories);
    }
    Ok(cats)
}

/// The built-in rulesets `keep` accepts (the others are not assembled),
/// then every `extra_ruleset_dirs` ruleset. An extra ruleset may not reuse
/// any built-in's id, assembled or not.
fn rulesets_with(
    cfg: &Config,
    base: Option<&Path>,
    keep: impl Fn(&BuiltinManifest) -> bool,
) -> Result<Vec<Ruleset>, RiskGrepError> {
    let manifests = builtin_manifests();
    let mut all: Vec<Ruleset> = manifests
        .iter()
        .filter(|m| keep(m))
        .map(BuiltinManifest::load)
        .collect();
    for d in &cfg.extra_ruleset_dirs {
        let dir = match base {
            Some(b) if d.is_relative() => b.join(d),
            _ => d.clone(),
        };
        let load = if cfg.untrusted_ruleset_dirs.contains(d) {
            Ruleset::load_untrusted_dir
        } else {
            Ruleset::load_dir
        };
        let rs = load(&dir).map_err(|e| error(format!("ruleset: {e}")))?;
        if manifests.iter().any(|m| m.id == rs.id) || all.iter().any(|r| r.id == rs.id) {
            return Err(error(format!(
                "ruleset id `{}` in {} is already defined",
                rs.id,
                dir.display()
            )));
        }
        all.push(rs);
    }
    Ok(all)
}

/// Resolve the enabled rulesets from [`available_rulesets`]: those named in
/// `cfg.rulesets` when it names any, else every one, narrowed to rulesets
/// scoring a category in `cfg.categories` when that is set. With neither
/// set, only the rulesets enabled by default run
/// ([`Ruleset::enabled_by_default`]): naming a category or a ruleset is
/// what turns on one that is off by default.
pub fn resolve_rulesets(cfg: &Config, base: Option<&Path>) -> Result<Vec<Ruleset>, RiskGrepError> {
    // Built-ins the selection below would drop are not assembled at all.
    let all = rulesets_with(cfg, base, |m| {
        if !cfg.rulesets.is_empty() {
            cfg.rulesets.contains(&m.id)
        } else {
            match &cfg.categories {
                Some(cats) => m.categories.iter().any(|c| cats.contains(c)),
                None => m.enabled_by_default,
            }
        }
    })?;
    let mut selected = if cfg.rulesets.is_empty() {
        all
    } else {
        let mut out: Vec<Ruleset> = Vec::new();
        for id in &cfg.rulesets {
            if out.iter().any(|r| &r.id == id) {
                continue;
            }
            let rs = all
                .iter()
                .find(|r| &r.id == id)
                .ok_or_else(|| error(format!("unknown ruleset `{id}`")))?;
            out.push(rs.clone());
        }
        out
    };
    match &cfg.categories {
        Some(cats) => selected.retain(|r| r.categories.iter().any(|c| cats.contains(c))),
        None if cfg.rulesets.is_empty() => selected.retain(|r| r.enabled_by_default),
        None => {}
    }
    if selected.is_empty() {
        return Err(error("no rulesets enabled"));
    }
    Ok(selected)
}

impl RiskGrep {
    /// Opens the evidence cache and resolves the enabled rulesets; the rules
    /// bundle is loaded on the first cache miss. `repo_root` anchors the
    /// baseline and suppression paths (and, in a hand-built configuration,
    /// relative `extra_ruleset_dirs`; see [`resolve_rulesets`]).
    pub fn new(cfg: Config, repo_root: Option<&Path>) -> Result<RiskGrep, RiskGrepError> {
        let dir = crate::paths::cache_dir();
        if dir.is_none() {
            eprintln!("riskgrep: cache disabled: no absolute cache directory");
        }
        Self::with_cache_dir(cfg, repo_root, dir)
    }

    /// [`RiskGrep::new`] with an explicit cache directory (`None`: no cache).
    #[doc(hidden)]
    pub fn with_cache_dir(
        cfg: Config,
        repo_root: Option<&Path>,
        cache_dir: Option<PathBuf>,
    ) -> Result<RiskGrep, RiskGrepError> {
        let cwd = std::env::current_dir().and_then(fs::canonicalize).ok();
        let root = repo_root.map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));
        let base = root.clone().or_else(|| cwd.clone());
        let rulesets = resolve_rulesets(&cfg, base.as_deref())?;
        let refs: Vec<&Ruleset> = rulesets.iter().collect();
        let key = bundle::bundle_key(&refs);
        let categories: BTreeSet<Category> = rulesets
            .iter()
            .flat_map(|r| r.categories.iter().cloned())
            .filter(|c| cfg.categories.as_ref().is_none_or(|cs| cs.contains(c)))
            .collect();
        let baseline = match config::baseline_path(cfg.mode, root.as_deref(), &cfg) {
            Some(p) if fs::symlink_metadata(&p).is_ok() => {
                Some(Baseline::load(&p).map_err(|e| error(e.0))?)
            }
            _ => None,
        };
        let cache = match &cache_dir {
            Some(d) if !cfg.no_cache => Cache::open(d),
            _ => None,
        };
        let allowlist = cfg.path_allowlist_applies();
        Ok(RiskGrep {
            cfg,
            rulesets,
            key,
            categories,
            cache_dir,
            cache,
            engine: EngineState::NotLoaded,
            loading: false,
            meta: MetaState::NotLoaded,
            sidecar_bad: false,
            baseline,
            rel_base: base,
            cwd,
            search: SearchEnv::from_env(),
            roots: RefCell::new(HashMap::new()),
            allowlist,
        })
    }

    /// The path the rules see (the `path` global) for the canonical path
    /// `real`: relative to the root of the repository holding it, else
    /// absolute, so it does not depend on the working directory. The
    /// repository is the nearest ancestor of the file's directory with a
    /// `.git` entry, found with the checks of the configuration's repository
    /// search ([`crate::repo::find_repo_root`]: ownership, ceilings, the
    /// parent of `$HOME`, filesystem boundaries).
    fn rules_path(&self, real: &Path) -> String {
        let root = real.parent().and_then(|dir| {
            self.search
                .repo_root_cached(dir, &mut self.roots.borrow_mut())
        });
        relative_to(root.as_deref(), real)
    }

    /// [`RiskGrep::rules_path`] for a name that may not exist: relative to
    /// the working directory when relative, with the existing part
    /// canonicalized.
    fn rules_path_of_name(&self, name: &str) -> String {
        let p = Path::new(name);
        let abs = match &self.cwd {
            Some(cwd) if p.is_relative() => cwd.join(p),
            _ => p.to_path_buf(),
        };
        let real = fs::canonicalize(&abs).ok().or_else(|| {
            let parent = fs::canonicalize(abs.parent()?).ok()?;
            Some(parent.join(abs.file_name()?))
        });
        // Not canonical: drop `.` and resolve `..` by the text, so the
        // repository search walks the directories the path names.
        self.rules_path(&real.unwrap_or_else(|| lexical(&abs)))
    }

    /// Close the evidence cache now: its SQLite connection closes, which
    /// checkpoints the write-ahead log into the database. Later scans on this
    /// instance still work, uncached (the compiled-rules cache is unaffected).
    /// For callers that end the process without running destructors.
    pub fn close_cache(&mut self) {
        self.cache = None;
    }

    /// True once the compiled rules bundle has been loaded.
    pub fn bundle_loaded(&self) -> bool {
        matches!(self.engine, EngineState::Loaded(_))
    }

    /// Scan files and directories. Explicit paths follow symlinks; directory
    /// walks do not, ignore `.gitignore`, and stop at `limits.walk_files`
    /// (the directory is then reported unscanned).
    pub fn scan_paths(&mut self, paths: &[PathBuf]) -> Report {
        self.scan_files(paths, None)
    }

    /// [`RiskGrep::scan_paths`] for files that share one deadline, as those of
    /// one tool call do: no view is scanned until every file has been scanned
    /// as stored and `call.tell` has the report of that.
    #[cfg(feature = "agent")]
    pub(crate) fn scan_call(&mut self, paths: &[PathBuf], call: Call) -> Report {
        self.scan_files(paths, Some(call))
    }

    fn scan_files(&mut self, paths: &[PathBuf], call: Option<Call>) -> Report {
        let jobs = self.expand(paths);
        let mut raws = Vec::with_capacity(jobs.len());
        let mut jobs = jobs.into_iter();
        let mut first = None;
        for job in jobs.by_ref() {
            match self.prepare(job) {
                Step::Done(r) => raws.push(r),
                Step::Scan(p) => {
                    first = Some(*p);
                    break;
                }
            }
        }
        let mut waiting: Vec<(usize, Started)> = Vec::new();
        if let Some(p) = first {
            self.load_engine();
            let engine = match &self.engine {
                EngineState::Loaded(e) => Some(&**e),
                _ => None,
            };
            let mut scanner = engine.map(|e| new_scanner(e, &self.cfg));
            let until = call.as_ref().map(|c| c.until);
            let mut finish = |p: Pending, at: usize| {
                let (Some(engine), Some(_)) = (engine, until) else {
                    return self.finish_contained(engine, &mut scanner, p);
                };
                let target = p.target.clone();
                let scanner = scanner.get_or_insert_with(|| new_scanner(engine, &self.cfg));
                let step = contained(|| {
                    announce(Stage::Scan, &p.target);
                    let started = self.start(engine, scanner, p, until);
                    let raw = if started.waits() {
                        self.without_views(&started, Missing::Timeout)
                    } else {
                        self.complete(engine, scanner, &started, None)
                    };
                    (raw, started)
                });
                match step {
                    Some((raw, started)) => {
                        if started.waits() {
                            waiting.push((at, started));
                        }
                        raw
                    }
                    None => {
                        *scanner = new_scanner(engine, &self.cfg);
                        panicked(target)
                    }
                }
            };
            raws.push(finish(p, raws.len()));
            for job in jobs {
                let raw = match self.prepare(job) {
                    Step::Done(r) => r,
                    Step::Scan(p) => finish(*p, raws.len()),
                };
                raws.push(raw);
            }
        }
        let mut targets = self.finalize(raws);
        if let (Some(Call { tell, .. }), false) = (call, waiting.is_empty()) {
            let until = tell(Progress::Stored(self.report(targets.clone())));
            if let EngineState::Loaded(engine) = &self.engine {
                let mut scanner = new_scanner(engine, &self.cfg);
                for (at, started) in waiting {
                    // A panic in scoring what the views gave leaves what the
                    // stored texts gave.
                    let viewed = contained(|| {
                        self.finalize_one(self.complete_contained(
                            engine,
                            &mut scanner,
                            &started,
                            Some(until),
                        ))
                    })
                    .or_else(|| {
                        contained(|| {
                            self.finalize_one(self.without_views(&started, Missing::Panic))
                        })
                    });
                    if let Some(target) = viewed {
                        targets[at] = target;
                        tell(Progress::Viewed(at, Box::new(targets[at].clone())));
                    }
                }
            }
        }
        self.report(targets)
    }

    /// Scan raw text (stdin). Never cached; text limits apply. UTF-16 and
    /// UTF-32 text is recognised from the first bytes as for a file and
    /// transcoded, with evidence offsets in the input's bytes. Any other
    /// input is scanned as text, including bytes a file of that kind would
    /// skip as binary of unknown format. Input that starts like an archive,
    /// a database, or a compressed stream is scanned as bytes too, since its
    /// members are not read, and is reported `unscanned` with the format's
    /// name, so that a gate which treats `unscanned` as an error does not
    /// take the word `scanned` to mean that the members were read.
    pub fn scan_bytes(&mut self, name: &str, bytes: &[u8]) -> Report {
        let raw = self.contain(name, |g| g.read_bytes(name, bytes));
        let targets = self.finalize(vec![raw]);
        self.report(targets)
    }

    /// [`RiskGrep::scan_bytes`] up to scoring.
    fn read_bytes(&mut self, name: &str, bytes: &[u8]) -> Raw {
        let head = &bytes[..bytes.len().min(self.cfg.limits.sniff)];
        let (class, container) = match classify(name, head, bytes.len() as u64) {
            c @ FileClass::EncodedText(_) => (c, None),
            FileClass::Container(kind) => (FileClass::Text, Some(kind)),
            _ => (FileClass::Text, None),
        };
        let mut raw = match classify::slice_for_scan(bytes, &class, &self.cfg.limits) {
            Err(e) => Raw::status(name.to_string(), unreadable(&e)),
            Ok(content) => self.scan_now(Pending {
                target: name.to_string(),
                rel: name.to_string(),
                path_ext: "<stdin>".into(),
                ekey: String::new(),
                content,
                text: class.is_text(),
                hash: None,
                stat: None,
                container: None,
            }),
        };
        if let (Some(kind), TargetStatus::Scanned | TargetStatus::Partial { .. }) =
            (container, &raw.status)
        {
            raw.status = unscanned(&format!("{} not scanned on standard input", kind.name()));
            raw.text = false;
        }
        raw
    }

    /// Scan `bytes`, the whole content of the file at `path`, as text, for
    /// [`crate::show`]: UTF-16 and UTF-32 text is recognised from its first
    /// bytes and transcoded (evidence offsets are in `bytes`), anything else
    /// is scanned as UTF-8 text. `path` must be canonical; the rules see
    /// it as for a file read from disk ([`RiskGrep::rules_path`]: from the
    /// root of its repository, else absolute). `limits.text_max`
    /// applies as for a file; never cached. With `utf8`, the content is
    /// scanned as UTF-8 text whatever its first bytes look like.
    pub(crate) fn scan_text_file(
        &mut self,
        target: &str,
        path: &Path,
        bytes: &[u8],
        utf8: bool,
    ) -> Report {
        let raw = self.contain(target, |g| g.read_text_file(target, path, bytes, utf8));
        let targets = self.finalize(vec![raw]);
        self.report(targets)
    }

    /// [`RiskGrep::scan_text_file`] up to scoring.
    fn read_text_file(&mut self, target: &str, path: &Path, bytes: &[u8], utf8: bool) -> Raw {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let head = &bytes[..bytes.len().min(self.cfg.limits.sniff)];
        let class = match classify(&name, head, bytes.len() as u64) {
            c @ FileClass::EncodedText(_) if !utf8 => c,
            _ => FileClass::Text,
        };
        let path_ext = self.rules_path(path);
        match classify::slice_for_scan(bytes, &class, &self.cfg.limits) {
            Err(e) => Raw::status(target.to_string(), unreadable(&e)),
            Ok(content) => self.scan_now(Pending {
                target: target.to_string(),
                rel: path_ext.clone(),
                path_ext,
                ekey: String::new(),
                content,
                text: class.is_text(),
                hash: None,
                stat: None,
                container: None,
            }),
        }
    }

    /// The `namespace:rule` key of the bare rule id `rule` in the loaded
    /// rules (the namespace is the ruleset id); `None` before rules are
    /// loaded or for an unknown rule.
    pub(crate) fn rule_key(&self, rule: &str) -> Option<&str> {
        match &self.meta {
            MetaState::Loaded(sm) => sm.keys.get(rule).map(String::as_str),
            _ => None,
        }
    }

    /// Every rule that scores in this scanner, keyed `namespace:rule` (the
    /// namespace is the ruleset id), in key order, with weight overrides
    /// applied: the enabled rulesets' rules in the scored categories. Path
    /// allowlist rules, which yield no evidence, are left out. Loads the
    /// rules if no scan has; empty when they cannot be loaded.
    pub fn scoring_rules(&mut self) -> Vec<(String, RuleMeta)> {
        self.ensure_meta();
        let MetaState::Loaded(sm) = &self.meta else {
            return Vec::new();
        };
        let mut rules: Vec<(String, RuleMeta)> = sm
            .meta
            .iter()
            .filter(|(_, m)| !m.path_allowlist && self.categories.contains(&m.category))
            .map(|(k, m)| (k.clone(), m.clone()))
            .collect();
        rules.sort_by(|a, b| a.0.cmp(&b.0));
        rules
    }

    /// Score file names without their content: each name is scanned as an
    /// empty text file of that name, so only rules that need no content
    /// (path rules) can match. One scan engine serves every name; never
    /// cached.
    pub fn scan_names(&mut self, names: &[String]) -> Report {
        self.load_engine();
        let engine = match &self.engine {
            EngineState::Loaded(e) => Some(&**e),
            _ => None,
        };
        let mut scanner = engine.map(|e| new_scanner(e, &self.cfg));
        let mut raws = Vec::with_capacity(names.len());
        for name in names {
            let raw = match classify::slice_for_scan(b"", &FileClass::Text, &self.cfg.limits) {
                Err(e) => Raw::status(name.clone(), unreadable(&e)),
                Ok(content) => self.finish_contained(
                    engine,
                    &mut scanner,
                    Pending {
                        target: name.clone(),
                        rel: name.clone(),
                        path_ext: self.rules_path_of_name(name),
                        ekey: String::new(),
                        content,
                        text: true,
                        hash: None,
                        stat: None,
                        container: None,
                    },
                ),
            };
            raws.push(raw);
        }
        // The scanner borrows the engine until it is dropped.
        drop(scanner);
        let targets = self.finalize(raws);
        self.report(targets)
    }

    /// Scan one git blob. `name` is its repository-relative path; results are
    /// cached by `blob_id`. With `only_lines`, evidence located outside those
    /// lines is dropped before scoring, unless the blob was only partly read
    /// (line numbers of its tail are unknown) or is not text (a key store or
    /// tensor file, whose offsets are not lines of a diff): then all evidence
    /// is kept. A blob that is `partial` only because its view was not scanned
    /// ([`text_view`]), or because time ran out before all matches were
    /// checked, was read whole, and keeps the filter.
    pub fn scan_blob(
        &mut self,
        name: &str,
        blob_id: &[u8],
        bytes: &[u8],
        only_lines: Option<&[RangeInclusive<u32>]>,
    ) -> TargetReport {
        let mut raw = self.contain(name, |g| g.prepare_blob(name, blob_id, bytes));
        if let Some(only) = only_lines {
            if raw.text && text_view::lines_known(&raw.status) {
                keep_lines(&mut raw.evidence, only);
            }
        }
        self.finalize(vec![raw]).remove(0)
    }

    fn prepare_blob(&mut self, name: &str, blob_id: &[u8], bytes: &[u8]) -> Raw {
        let size = bytes.len() as u64;
        let head = &bytes[..bytes.len().min(self.cfg.limits.sniff)];
        let class = classify::settle_npz(classify(name, head, size), bytes, size, &self.cfg.limits);
        if let Some(s) = not_scanned(&class) {
            return Raw::status(name.to_string(), s);
        }
        // Git numbers a blob's lines at 0x0A bytes, which a UTF-16 or
        // UTF-32 code unit other than LF can hold, so only UTF-8 text has
        // lines a diff's line ranges can be matched against.
        let blob_text = class == FileClass::Text;
        let ext = container_of(&class);
        let ekey = evidence_key(&self.key, ext, self.allowlist, name);
        let mut h = blake3::Hasher::new();
        h.update(b"riskgrep-git-blob\0");
        h.update(blob_id);
        let blob_key = *h.finalize().as_bytes();
        if let Some(entry) = self.cache.as_ref().and_then(|c| c.entry(blob_key, &ekey)) {
            return Raw::cached(name.into(), name.into(), entry, blob_text);
        }
        if let Some(ext) = ext {
            let start = Instant::now();
            let x = container::extract_named(
                ext,
                name,
                &bytes,
                size,
                &self.cfg.limits,
                start + self.cfg.limits.time_budget,
            );
            if let s @ TargetStatus::Unscanned { .. } = x.status() {
                return Raw::status(name.to_string(), s);
            }
            return self.scan_now(Pending {
                target: name.to_string(),
                rel: name.to_string(),
                path_ext: name.to_string(),
                ekey,
                hash: (x.status() == TargetStatus::Scanned).then_some(blob_key),
                content: Content::default(),
                text: false,
                stat: None,
                container: Some(Box::new(Walked {
                    extracted: x,
                    spent: start.elapsed(),
                })),
            });
        }
        match classify::slice_for_scan(bytes, &class, &self.cfg.limits) {
            Err(e) => Raw::status(name.to_string(), unreadable(&e)),
            Ok(Content {
                unscanned: Some(reason),
                ..
            }) => Raw::status(name.to_string(), unscanned(&reason)),
            Ok(content) => self.scan_now(Pending {
                target: name.to_string(),
                rel: name.to_string(),
                path_ext: name.to_string(),
                ekey,
                hash: content.partial.is_none().then_some(blob_key),
                content,
                text: blob_text,
                stat: None,
                container: None,
            }),
        }
    }

    /// [`contained`] for a whole target whose work loads the rules when it
    /// needs them. A panic while they load is not this target's: every later
    /// target would fail the same way, and `on_error` set to `allow` would
    /// pass them all unscanned. It goes on and ends the run, as it does in
    /// [`RiskGrep::scan_paths`], which loads the rules between targets.
    fn contain(&mut self, target: &str, work: impl FnOnce(&mut Self) -> Raw) -> Raw {
        self.loading = false;
        match panic::catch_unwind(AssertUnwindSafe(|| work(self))) {
            Ok(raw) => raw,
            Err(panic) if self.loading => panic::resume_unwind(panic),
            Err(_) => panicked(target.to_string()),
        }
    }

    /// Load the engine if needed and scan one pending target.
    fn scan_now(&mut self, p: Pending) -> Raw {
        self.loading = true;
        self.load_engine();
        let engine = match &self.engine {
            EngineState::Loaded(e) => Some(&**e),
            _ => None,
        };
        let mut scanner = engine.map(|e| new_scanner(e, &self.cfg));
        self.loading = false;
        announce(Stage::Scan, &p.target);
        self.finish(engine.zip(scanner.as_mut()), p)
    }

    fn report(&self, targets: Vec<TargetReport>) -> Report {
        Report::from_targets(env!("CARGO_PKG_VERSION"), &self.key, targets)
    }

    /// Turn the requested paths into file jobs and finished targets.
    fn expand(&self, paths: &[PathBuf]) -> Vec<Job> {
        let mut jobs = Vec::new();
        let mut budget = self.cfg.limits.walk_files;
        for p in paths {
            let target = p.display().to_string();
            let md = match fs::symlink_metadata(p) {
                Ok(m) if m.file_type().is_symlink() => fs::metadata(p),
                other => other,
            };
            match md {
                Err(e) => jobs.push(Job::Done(Raw::status(target, unreadable(&e)))),
                Ok(m) if m.is_dir() => {
                    if walk(p, &mut jobs, &mut budget) {
                        // An error, not a partial read: files were left out.
                        jobs.push(Job::Done(Raw::status(
                            target,
                            unscanned(&format!(
                                "directory walk stopped at the limit of {} files \
                                 (limits.walk_files)",
                                self.cfg.limits.walk_files
                            )),
                        )));
                    }
                }
                Ok(_) => jobs.push(Job::File {
                    target,
                    input: p.clone(),
                    explicit: true,
                }),
            }
        }
        jobs
    }

    /// Everything up to the engine scan: type checks, classification, cache
    /// lookups, and the bounded read. Never loads the bundle.
    fn prepare(&self, job: Job) -> Step {
        let (target, input, explicit) = match job {
            Job::Done(r) => return Step::Done(r),
            Job::File {
                target,
                input,
                explicit,
            } => (target, input, explicit),
        };
        match contained(|| self.prepare_file(&target, &input, explicit)) {
            Some(Ok(step)) => step,
            Some(Err(e)) => Step::Done(Raw::status(target, unreadable(&e))),
            None => Step::Done(panicked(target)),
        }
    }

    fn prepare_file(&self, target: &str, input: &Path, explicit: bool) -> io::Result<Step> {
        let done = |s: TargetStatus| Ok(Step::Done(Raw::status(target.to_string(), s)));
        let mut md = fs::symlink_metadata(input)?;
        if md.file_type().is_symlink() {
            if !explicit {
                return done(skipped("symlink not followed"));
            }
            md = fs::metadata(input)?;
        }
        if !md.is_file() {
            return done(skipped("not a regular file"));
        }
        let real = fs::canonicalize(input)?;
        // Non-blocking, so a file swapped for a FIFO after the check above
        // cannot hang the open (reads of regular files are unaffected); no
        // follow, so a symlink swapped in after `canonicalize` is refused.
        let file: File = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&real)?;
        let fmd = file.metadata()?;
        // Taken with the stat: recorded as the stat entry's write time, so
        // the racy-edit window is not narrowed by read or scan time.
        let now = SystemTime::now();
        if !fmd.is_file() {
            return done(skipped("not a regular file"));
        }
        // The opened file must be the one checked above: a walk entry
        // replaced by a symlink (which `canonicalize` would follow) or any
        // other swap is not scanned.
        if (fmd.dev(), fmd.ino()) != (md.dev(), md.ino()) {
            return done(unscanned("file replaced during scan"));
        }
        let size = fmd.len();
        let key = StatKey::from_metadata(&real, &fmd);
        let mut head = vec![0u8; size.min(self.cfg.limits.sniff as u64) as usize];
        file.read_exact_at(&mut head, 0)?;
        let name = real
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let class =
            classify::settle_npz(classify(&name, &head, size), &file, size, &self.cfg.limits);
        if let Some(s) = not_scanned(&class) {
            return done(s);
        }

        let path_ext = self.rules_path(&real);
        let ext = container_of(&class);
        let ekey = evidence_key(&self.key, ext, self.allowlist, &path_ext);
        let rel = relative_to(self.rel_base.as_deref(), &real);
        let beside = ext.map_or_else(Vec::new, |x| x.beside(&real));
        let cache = self.cache.as_ref().filter(|_| beside.is_empty());
        let text = class.is_text();
        let hit = |entry: Entry| {
            Ok(Step::Done(Raw::cached(
                target.to_string(),
                rel.clone(),
                entry,
                text,
            )))
        };
        if let Some(c) = cache {
            if let Some(entry) = c
                .content_hash_for(&key, now)
                .and_then(|h| c.entry(h, &ekey))
            {
                return hit(entry);
            }
        }
        if let Some(ext) = ext {
            let start = Instant::now();
            // A container small enough to cache is read once into memory,
            // hashed, and walked from that copy, so the cache key is the
            // hash of exactly the bytes whose members were scanned.
            let whole = if size <= CONTAINER_HASH_MAX {
                Some(file.range(0, size)?)
            } else {
                None
            };
            let hash = whole.as_deref().map(|b| *blake3::hash(b).as_bytes());
            if let (Some(c), Some(h)) = (cache, hash) {
                if let Some(entry) = c.entry(h, &ekey) {
                    // As for other files: the stat row only when the file
                    // did not change while it was read.
                    let stable = fs::metadata(&real)
                        .map(|m| StatKey::from_metadata(&real, &m) == key)
                        .unwrap_or(false);
                    if stable {
                        c.put_stat(&key, h, now);
                    }
                    return hit(entry);
                }
            }
            let deadline = start + self.cfg.limits.time_budget;
            let mut x = match &whole {
                Some(b) => container::extract_named(
                    ext,
                    &name,
                    &b.as_slice(),
                    size,
                    &self.cfg.limits,
                    deadline,
                ),
                None => {
                    container::extract_named(ext, &name, &file, size, &self.cfg.limits, deadline)
                }
            };
            drop(whole);
            for (member, what) in beside {
                x.beside_not_read(member, what);
            }
            if let Some(hook) = AFTER_READ.get() {
                hook(&real);
            }
            let status = x.status();
            if let TargetStatus::Unscanned { reason } = status {
                return done(unscanned(&reason));
            }
            // As for other files, the content-addressed row is cached even
            // if the file changed; the stat row only if it did not.
            let stable = fs::metadata(&real)
                .map(|m| StatKey::from_metadata(&real, &m) == key)
                .unwrap_or(false);
            let hash = hash.filter(|_| status == TargetStatus::Scanned);
            return Ok(Step::Scan(Box::new(Pending {
                target: target.to_string(),
                rel,
                path_ext,
                ekey,
                content: Content::default(),
                text: false,
                hash,
                stat: stable.then_some((key, now)),
                container: Some(Box::new(Walked {
                    extracted: x,
                    spent: start.elapsed(),
                })),
            })));
        }

        let content = classify::read_for_scan(&file, size, &class, &self.cfg.limits)?;
        if let Some(hook) = AFTER_READ.get() {
            hook(&real);
        }
        if let Some(reason) = &content.unscanned {
            return done(unscanned(reason));
        }
        // A file that changed while being read still gets its evidence
        // cached: that row is content-addressed (keyed by the hash of the
        // bytes actually scanned), so it is correct for that content. Only
        // the stat row, which would tie the pre-read identity to this
        // content, is withheld.
        let stable = fs::metadata(&real)
            .map(|m| StatKey::from_metadata(&real, &m) == key)
            .unwrap_or(false);
        // Partial reads are never cached, so a hit always means a full scan.
        let hash = content
            .partial
            .is_none()
            .then(|| *blake3::hash(content.cache_bytes()).as_bytes());
        if let (Some(c), Some(h)) = (cache, hash) {
            if let Some(entry) = c.entry(h, &ekey) {
                if stable {
                    c.put_stat(&key, h, now);
                }
                return hit(entry);
            }
        }
        Ok(Step::Scan(Box::new(Pending {
            target: target.to_string(),
            rel,
            path_ext,
            ekey,
            content,
            text,
            hash,
            stat: stable.then_some((key, now)),
            container: None,
        })))
    }

    /// [`RiskGrep::finish`] for one of several targets that share `scanner`.
    /// A panic can leave the scanner with the timeout or the matches of the
    /// target that caused it, so the next target gets a new one.
    fn finish_contained<'e>(
        &self,
        engine: Option<&'e Engine>,
        scanner: &mut Option<yara_x::Scanner<'e>>,
        p: Pending,
    ) -> Raw {
        let target = p.target.clone();
        let finish = || {
            announce(Stage::Scan, &p.target);
            self.finish(engine.zip(scanner.as_mut()), p)
        };
        contained(finish).unwrap_or_else(|| {
            *scanner = engine.map(|e| new_scanner(e, &self.cfg));
            panicked(target)
        })
    }

    /// Run the engine over pending content and record the result in the
    /// cache. `None` for the engine means the rules could not be loaded.
    fn finish<'e>(
        &self,
        engine: Option<(&'e Engine, &mut yara_x::Scanner<'e>)>,
        p: Pending,
    ) -> Raw {
        let Some((engine, scanner)) = engine else {
            return Raw::status(p.target, unscanned("rule load failure"));
        };
        let started = self.start(engine, scanner, p, None);
        self.complete_contained(engine, scanner, &started, None)
    }

    /// [`RiskGrep::complete`], with a panic outside a view's scan, such as in
    /// placing what the views gave, costing only the views: the target is then
    /// what its stored texts gave, and `partial`.
    fn complete_contained<'e>(
        &self,
        engine: &'e Engine,
        scanner: &mut yara_x::Scanner<'e>,
        started: &Started,
        until: Option<Instant>,
    ) -> Raw {
        contained(|| self.complete(engine, scanner, started, until)).unwrap_or_else(|| {
            *scanner = new_scanner(engine, &self.cfg);
            self.without_views(started, Missing::Panic)
        })
    }

    /// Scan a target's content, or each member of a walked container, as
    /// stored. Members are scanned in the time left before the container's
    /// deadline. `until` is the end of the time that the target shares with
    /// others, if it does: no more matches are checked after it.
    fn start(
        &self,
        engine: &Engine,
        scanner: &mut yara_x::Scanner<'_>,
        p: Pending,
        until: Option<Instant>,
    ) -> Started {
        let budget = self.cfg.limits.time_budget;
        let spent = p.container.as_ref().map_or(Duration::ZERO, |w| w.spent);
        let own = clock::now() + budget.saturating_sub(spent).min(BUDGET_MAX);
        let limit = match until {
            Some(until) if until < own => (until, "the call's time budget"),
            _ => (own, "limits.time_budget_ms"),
        };
        let failed = |e| {
            Cause::Scan(match e {
                ScanError::Timeout => "timeout".into(),
                ScanError::Yara(_) => "scan error".into(),
            })
        };
        let texts = match &p.container {
            None => {
                let content = &p.content;
                let text = p.text || content.decoded.is_some();
                let (path, bytes) = (&p.path_ext, &content.bytes);
                let scan = text_view::Stored::of(engine, scanner, path, bytes, text, limit);
                vec![scan.map_err(failed)]
            }
            Some(w) => {
                let member = |m: &container::Member| {
                    let left = own.saturating_duration_since(clock::now());
                    if left.is_zero() {
                        return Err(Cause::Limit("limits.time_budget_ms".into()));
                    }
                    scanner.set_timeout(left);
                    announce(Stage::Scan, &m.path);
                    let path = member_path(&p, m);
                    let text = m.text || m.content.decoded.is_some();
                    let bytes = &m.content.bytes;
                    text_view::Stored::of(engine, scanner, &path, bytes, text, limit)
                        .map_err(failed)
                };
                w.extracted.members.iter().map(member).collect()
            }
        };
        scanner.set_timeout(budget);
        Started { p, texts }
    }

    /// Scan the views of a started target and settle it. The views have a
    /// time budget of their own, as long as the one the stored texts had, and
    /// end before `until` if the target shares a deadline with others. A view
    /// whose scan panics is missing like one that ran out of time, and the
    /// scanner is replaced.
    fn complete<'e>(
        &self,
        engine: &'e Engine,
        scanner: &mut yara_x::Scanner<'e>,
        started: &Started,
        until: Option<Instant>,
    ) -> Raw {
        let Started { p, texts } = started;
        let own = clock::now() + self.cfg.limits.time_budget.min(BUDGET_MAX);
        let until = until.map_or(own, |u| u.min(own));
        let mut view = |text: &Result<text_view::Stored, Cause>, path: &str, content: &Content| {
            let text = text.as_ref().map_err(Cause::clone)?;
            let viewed = contained(|| {
                let bytes = &content.bytes;
                text.with_view(engine, scanner, path, bytes, until)
            });
            Ok(viewed.unwrap_or_else(|| {
                *scanner = new_scanner(engine, &self.cfg);
                text.without_view(Missing::Panic)
            }))
        };
        let scans = match &p.container {
            None => texts
                .iter()
                .map(|t| view(t, &p.path_ext, &p.content))
                .collect(),
            Some(w) => texts
                .iter()
                .zip(&w.extracted.members)
                .map(|(t, m)| view(t, &member_path(p, m), &m.content))
                .collect(),
        };
        scanner.set_timeout(self.cfg.limits.time_budget);
        self.settle(p, scans)
    }

    /// A started target by its stored texts alone, its views being `missing`.
    fn without_views(&self, started: &Started, missing: Missing) -> Raw {
        let scans = started
            .texts
            .iter()
            .map(|t| match t {
                Ok(t) => Ok(t.without_view(missing)),
                Err(cause) => Err(cause.clone()),
            })
            .collect();
        self.settle(&started.p, scans)
    }

    /// The result of a target whose content, or whose members in order, gave
    /// `scans`, recorded in the cache when all of it was scanned.
    fn settle(&self, p: &Pending, mut scans: Vec<Result<Scan, Cause>>) -> Raw {
        if let Some(w) = &p.container {
            return self.settle_container(p, &w.extracted, scans);
        }
        let scan = match scans.pop().expect("one for the content") {
            Ok(scan) => scan,
            Err(Cause::Scan(why)) => return Raw::status(p.target.clone(), unscanned(&why)),
            Err(cause) => return Raw::status(p.target.clone(), unscanned(&cause.phrase())),
        };
        let (mut ev, engine_not_read) = (scan.evidence, scan.not_read);
        let allowlisted = scan.path_allowlisted;
        // Measured before the offsets are moved to the file's: they are
        // offsets in the scanned bytes here.
        let uncached = mostly_low_entropy(&p.content.bytes, &ev);
        if let Some(d) = &p.content.decoded {
            d.place(&mut ev);
        } else if let Some(tail) = p.content.tail {
            place_tail(&mut ev, tail);
        }
        // Evidence from content a processor could not fully inspect is not
        // cached: a hit means a full scan, as with partial reads. Content
        // that is almost all low-entropy values is not cached either, and
        // since its evidence row is never written, the stat-row lookup in
        // `prepare_file` cannot find a hit for it.
        let hash = p.hash.filter(|_| !uncached);
        if let (Some(c), Some(h), None) = (self.cache.as_ref(), hash, &engine_not_read) {
            c.put_entry(h, &p.ekey, &ev, None, allowlisted);
            if let Some((k, examined)) = &p.stat {
                c.put_stat(k, h, *examined);
            }
        }
        let read_failed = p.content.read_failed || engine_not_read.is_some();
        let not_read = text_view::note_with(p.content.partial.clone(), engine_not_read);
        let status = match not_read {
            Some(not_read) => TargetStatus::Partial { not_read },
            None => TargetStatus::Scanned,
        };
        let mut raw = Raw::scanned(p.target.clone(), p.rel.clone(), status, ev, p.text);
        raw.read_failed = read_failed;
        raw.path_allowlisted = allowlisted;
        raw
    }

    /// [`RiskGrep::settle`] for a walked container: attribute the evidence of
    /// each member to it, and record the result in the cache when the
    /// container was read whole.
    fn settle_container(&self, p: &Pending, x: &Extracted, scans: Vec<Result<Scan, Cause>>) -> Raw {
        let mut unread = x.unread.clone();
        let mut ev_all: Vec<Evidence> = Vec::new();
        let mut scanned: Vec<u64> = Vec::new();
        // Paths of the members a path allowlist applied to.
        let mut allowlisted: BTreeSet<String> = BTreeSet::new();
        // Set when a member's content is almost all low-entropy values: the
        // container is then not cached, as a file of that content would not
        // be (the container's digest can be as guessable as the member's).
        let mut uncached = false;
        for (m, scan) in x.members.iter().zip(scans) {
            let cause = match scan {
                Ok(scan) => {
                    if scan.path_allowlisted {
                        allowlisted.insert(m.path.clone());
                    }
                    let mut ev = scan.evidence;
                    uncached |= mostly_low_entropy(&m.content.bytes, &ev);
                    if let Some(note) = scan.not_read {
                        unread.push(Unread {
                            seq: m.seq,
                            last: m.seq,
                            path: Some(m.path.clone()),
                            cause: Cause::Scan(note),
                            partly: true,
                        });
                    }
                    if let Some(d) = &m.content.decoded {
                        d.place(&mut ev);
                    } else if let Some(tail) = m.content.tail {
                        place_tail(&mut ev, tail);
                    }
                    for e in &mut ev {
                        e.member = Some(m.path.clone());
                    }
                    ev_all.extend(ev);
                    scanned.push(m.seq);
                    None
                }
                Err(cause) => Some(cause),
            };
            if let Some(cause) = cause {
                unread.push(Unread {
                    seq: m.seq,
                    last: m.seq,
                    path: Some(m.path.clone()),
                    cause,
                    partly: false,
                });
            }
        }
        let any = !scanned.is_empty();
        let status = container::status(
            any,
            &unread,
            x.uncovered,
            &x.directories,
            x.error.as_deref(),
        );
        if let TargetStatus::Unscanned { reason } = status {
            return Raw::status(p.target.clone(), TargetStatus::Unscanned { reason });
        }
        let (not_read, in_part) = container::unread_counts(&unread);
        let counts = ContainerRow {
            format: x.format.to_string(),
            members: x.total,
            scanned: scanned.iter().filter(|s| !in_part.contains(s)).count() as u64,
            skipped: x.skipped,
            path_allowlisted: allowlisted.len() as u64,
            skipped_kinds: owned(&x.skipped_kinds),
            opened_formats: owned(&x.opened_formats),
            // Only members a report lists: with evidence, or not read whole.
            allowlisted_listed: allowlisted
                .iter()
                .filter(|m| {
                    ev_all
                        .iter()
                        .any(|e| e.member.as_deref() == Some(m.as_str()))
                        || unread.iter().any(|u| u.path.as_deref() == Some(m.as_str()))
                })
                .cloned()
                .collect(),
        };
        let any_allowlisted = !allowlisted.is_empty();
        if status == TargetStatus::Scanned && !uncached {
            if let (Some(c), Some(h)) = (self.cache.as_ref(), p.hash) {
                c.put_entry(h, &p.ekey, &ev_all, Some(&counts), any_allowlisted);
                if let Some((k, examined)) = &p.stat {
                    c.put_stat(k, h, *examined);
                }
            }
        }
        let info = ContainerInfo {
            counts,
            read_in_part: in_part.len() as u64,
            not_read,
            opened: x.opened,
            unread,
        };
        if status == TargetStatus::Scanned && info.all_skipped() {
            return Raw::all_skipped(p.target.clone(), info);
        }
        let mut raw = Raw::scanned(p.target.clone(), p.rel.clone(), status, ev_all, false);
        raw.container = Some(Box::new(info));
        raw.path_allowlisted = any_allowlisted;
        raw
    }

    fn load_engine(&mut self) {
        if !matches!(self.engine, EngineState::NotLoaded) {
            return;
        }
        let dir = self.cache_dir.as_deref().unwrap_or(Path::new(""));
        announce(Stage::Load, &dir.to_string_lossy());
        let refs: Vec<&Ruleset> = self.rulesets.iter().collect();
        let sidecar = if self.sidecar_bad {
            Sidecar::Rewrite
        } else {
            Sidecar::IfMissing
        };
        let loaded = match &self.cache_dir {
            Some(d) => bundle::load_or_compile_keyed(&refs, d, &self.key, sidecar),
            None => bundle::compile_uncached(&refs),
        };
        let b = match loaded {
            Ok(b) => b,
            Err(e) => {
                eprintln!("riskgrep: rules: {e}");
                self.engine = EngineState::Failed;
                return;
            }
        };
        if self.cache_dir.is_some() {
            if let Some(w) = &b.cache_warning {
                eprintln!("riskgrep: rules cache: {w}");
            }
        }
        if matches!(self.meta, MetaState::NotLoaded) {
            self.meta = self.scoring_meta(b.meta.clone());
        }
        self.engine = match Engine::new(b) {
            Ok(e) => EngineState::Loaded(Box::new(e)),
            Err(e) => {
                eprintln!("riskgrep: rules: {e}");
                EngineState::Failed
            }
        };
    }

    /// Apply weight overrides and index rules by bare id.
    fn scoring_meta(&self, mut meta: HashMap<String, RuleMeta>) -> MetaState {
        if let Err(e) = self.cfg.apply_weight_overrides(&mut meta) {
            eprintln!("riskgrep: config: {e}");
            return MetaState::Failed;
        }
        let mut keys: HashMap<String, String> = HashMap::new();
        let mut sorted: Vec<&String> = meta.keys().collect();
        sorted.sort();
        for k in sorted {
            let Some((_, rule)) = k.split_once(':') else {
                continue;
            };
            if let Some(prev) = keys.insert(rule.to_string(), k.clone()) {
                eprintln!(
                    "riskgrep: rules: rule id `{rule}` is defined by both `{prev}` and `{k}`"
                );
                return MetaState::Failed;
            }
        }
        MetaState::Loaded(ScoringMeta { meta, keys })
    }

    /// Scoring metadata: the sidecar when it is usable, else the full bundle.
    fn ensure_meta(&mut self) {
        if !matches!(self.meta, MetaState::NotLoaded) {
            return;
        }
        if let Some(m) = self
            .cache_dir
            .as_deref()
            .and_then(|d| bundle::load_meta_sidecar(d, &self.key))
        {
            self.meta = self.scoring_meta(m);
            return;
        }
        self.sidecar_bad = self.cache_dir.is_some();
        self.load_engine();
        if matches!(self.meta, MetaState::NotLoaded) {
            self.meta = MetaState::Failed;
        }
    }

    /// Category filter, weight overrides, suppression, then scoring.
    fn finalize(&mut self, raws: Vec<Raw>) -> Vec<TargetReport> {
        if raws.iter().any(|r| r.content) {
            self.ensure_meta();
        }
        raws.into_iter()
            .map(|r| {
                let target = r.target.clone();
                contained(|| self.finalize_one(r))
                    .unwrap_or_else(|| self.finalize_one(panicked(target)))
            })
            .collect()
    }

    fn finalize_one(&self, raw: Raw) -> TargetReport {
        let mut t = TargetReport {
            target: raw.target,
            status: raw.status,
            scores: BTreeMap::new(),
            evidence: raw.evidence,
            suppressed: 0,
            text: raw.text,
            container: None,
            read_failed: raw.read_failed,
            path_allowlisted: raw.path_allowlisted,
        };
        let info = raw.container;
        if !raw.content {
            // A skipped container keeps its counts; it has nothing to list.
            t.container = info.map(|i| i.report(Vec::new()));
            return t;
        }
        announce(Stage::Score, &t.target);
        let sm = match &self.meta {
            MetaState::Loaded(sm) => sm,
            _ => {
                t.status = unscanned("rule load failure");
                t.evidence.clear();
                t.text = false;
                return t;
            }
        };
        t.evidence.retain(|e| self.categories.contains(&e.category));
        for e in &mut t.evidence {
            let m = sm.keys.get(&e.rule).and_then(|k| sm.meta.get(k));
            if let Some(m) = m {
                e.weight = m.weight;
            }
            e.line_complete = m.is_some_and(|m| m.line_complete);
            e.low_entropy = m.is_some_and(|m| m.low_entropy);
        }
        let rel = raw.rel;
        suppress::apply(
            std::slice::from_mut(&mut t),
            &self.cfg.ignore,
            self.baseline.as_ref(),
            |_| rel.clone(),
        );
        let zero = |mut s: BTreeMap<Category, f64>| {
            for c in &self.categories {
                s.entry(c.clone()).or_insert(0.0);
            }
            s
        };
        match info {
            Some(info) => {
                t.scores = zero(score_container(&t.evidence, &sm.meta));
                t.container = Some(self.container_report(&t.evidence, *info, &sm.meta, zero));
            }
            None => t.scores = zero(score_target(&t.evidence, &sm.meta)),
        }
        t
    }

    /// The member table of a container target: members with evidence
    /// (their own scores) in path order, then members not read whole.
    fn container_report(
        &self,
        evidence: &[Evidence],
        info: ContainerInfo,
        meta: &HashMap<String, RuleMeta>,
        zero: impl Fn(BTreeMap<Category, f64>) -> BTreeMap<Category, f64>,
    ) -> ContainerReport {
        let mut by_member: BTreeMap<&str, Vec<Evidence>> = BTreeMap::new();
        for e in evidence {
            if let Some(m) = &e.member {
                by_member.entry(m).or_default().push(e.clone());
            }
        }
        let unread_status = |u: &Unread| {
            if u.partly {
                TargetStatus::Partial {
                    not_read: u.cause.truncated_phrase(),
                }
            } else {
                TargetStatus::Unscanned {
                    reason: u.cause.phrase(),
                }
            }
        };
        let mut listed: Vec<MemberReport> = Vec::new();
        for (path, ev) in &by_member {
            let status = info
                .unread
                .iter()
                .find(|u| u.path.as_deref() == Some(*path))
                .map_or(TargetStatus::Scanned, unread_status);
            listed.push(MemberReport {
                path: path.to_string(),
                status,
                scores: zero(score_target(ev, meta)),
                path_allowlisted: info.counts.allowlisted_listed.iter().any(|m| m == path),
            });
        }
        for u in &info.unread {
            let Some(path) = &u.path else { continue };
            if listed.iter().any(|l| &l.path == path) {
                continue;
            }
            listed.push(MemberReport {
                path: path.clone(),
                status: unread_status(u),
                scores: zero(BTreeMap::new()),
                path_allowlisted: info.counts.allowlisted_listed.iter().any(|m| m == path),
            });
        }
        listed.truncate(container::LISTED_MAX);
        info.report(listed)
    }
}

/// Walk `dir` without following symlinks, sorted per directory. Every
/// non-directory entry spends one unit of `budget`; returns true when the
/// walk stopped because the budget ran out.
fn walk(dir: &Path, jobs: &mut Vec<Job>, budget: &mut usize) -> bool {
    let target = dir.display().to_string();
    let entries = match fs::read_dir(dir).and_then(|rd| rd.collect::<io::Result<Vec<_>>>()) {
        Ok(e) => e,
        Err(e) => {
            jobs.push(Job::Done(Raw::status(target, unreadable(&e))));
            return false;
        }
    };
    let mut entries: Vec<(std::ffi::OsString, io::Result<fs::FileType>)> = entries
        .into_iter()
        .map(|e| (e.file_name(), e.file_type()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, ft) in entries {
        let p = dir.join(&name);
        let target = p.display().to_string();
        match ft {
            Ok(ft) if ft.is_dir() => {
                if walk(&p, jobs, budget) {
                    return true;
                }
                continue;
            }
            _ if *budget == 0 => return true,
            _ => *budget -= 1,
        }
        jobs.push(match ft {
            Err(e) => Job::Done(Raw::status(target, unreadable(&e))),
            Ok(ft) if ft.is_symlink() => {
                Job::Done(Raw::status(target, skipped("symlink not followed")))
            }
            Ok(ft) if ft.is_file() => Job::File {
                target,
                input: p,
                explicit: false,
            },
            Ok(_) => Job::Done(Raw::status(target, skipped("not a regular file"))),
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Versioned(u32);

    impl Extractor for Versioned {
        fn id(&self) -> &'static str {
            "fake"
        }

        fn version(&self) -> u32 {
            self.0
        }

        fn extract(
            &self,
            _: &dyn Source,
            _: u64,
            _: &mut dyn container::Walk,
        ) -> Result<(), container::ContainerError> {
            Ok(())
        }
    }

    /// A scan stopped by a panic leaves its scanner as it was at that
    /// moment, here with the time left for an archive's last member.
    #[test]
    fn a_panic_replaces_the_shared_scanner() {
        let _ = BEFORE_STAGE.set(|_, name| assert!(name != "panics.rs", "injected"));
        let d = tempfile::tempdir().unwrap();
        let mut g =
            RiskGrep::with_cache_dir(Config::default(), None, Some(d.path().into())).unwrap();
        g.load_engine();
        let EngineState::Loaded(engine) = &g.engine else {
            panic!("rules load");
        };
        let text = |target: &str| Pending {
            target: target.into(),
            rel: target.into(),
            path_ext: target.into(),
            ekey: String::new(),
            content: Content {
                bytes: b"fn main() {}\n".repeat(1000),
                ..Content::default()
            },
            text: true,
            hash: None,
            stat: None,
            container: None,
        };
        let mut scanner = Some(new_scanner(engine, &g.cfg));
        scanner.as_mut().unwrap().set_timeout(Duration::ZERO);
        let used = g.finish_contained(Some(engine), &mut scanner, text("before.rs"));
        assert_eq!(used.status, unscanned("timeout"));
        let raw = g.finish_contained(Some(engine), &mut scanner, text("panics.rs"));
        assert_eq!(raw.status, unscanned("scan failed unexpectedly"));
        let next = g.finish_contained(Some(engine), &mut scanner, text("next.rs"));
        assert_eq!(next.status, TargetStatus::Scanned);
    }

    /// Evidence cached from an older extractor's output must not be used.
    #[test]
    fn a_missing_name_is_normalized_before_the_search() {
        let g = RiskGrep::with_cache_dir(Config::default(), None, None).unwrap();
        let seen = g.rules_path_of_name("/riskgrep-missing-7f3a/a/../b/./x/.env");
        assert_eq!(seen, "/riskgrep-missing-7f3a/b/x/.env");
    }

    #[test]
    fn a_missing_name_is_seen_by_its_absolute_path() {
        // Neither the name nor its parent exists: the rules see the path
        // made absolute, as for a file outside any repository, never the
        // name relative to the working directory.
        let g = RiskGrep::with_cache_dir(Config::default(), None, None).unwrap();
        let seen = g.rules_path_of_name("riskgrep-missing-dir-7f3a/x/.env");
        assert!(Path::new(&seen).is_absolute(), "{seen}");
        assert!(seen.ends_with("riskgrep-missing-dir-7f3a/x/.env"), "{seen}");
    }

    #[test]
    fn evidence_key_changes_with_the_extractor_version() {
        let key = |v| evidence_key("bundle", Some(&Versioned(v)), true, "a.zip");
        assert_ne!(key(1), key(2));
        assert_ne!(key(1), evidence_key("bundle", None, true, "a.zip"));
        assert_ne!(
            evidence_key("bundle", None, true, "a.txt"),
            evidence_key("bundle", None, false, "a.txt")
        );
    }

    fn ev(low: bool, at: &[(u64, u64)]) -> Evidence {
        Evidence {
            rule: "r".into(),
            category: Category("financial".into()),
            weight: 1.0,
            count: at.len() as u32,
            locations: at
                .iter()
                .map(|&(start, end)| crate::model::Location {
                    start,
                    end,
                    line_start: 1,
                    line_end: 1,
                })
                .collect(),
            shape: vec![],
            fingerprints: vec![[0; 32]; at.len()],
            line_complete: false,
            low_entropy: low,
            member: None,
        }
    }

    #[test]
    fn content_is_mostly_low_entropy_up_to_the_threshold() {
        let value = b"4000000000000000";
        let with_rest = |n: usize| {
            let mut b = value.to_vec();
            b.extend(b" \n\t".repeat(10));
            b.extend(vec![b'x'; n]);
            b
        };
        let at = [(0, value.len() as u64)];
        for (n, expect) in [
            (0, true),
            (LOW_ENTROPY_REST_MAX, true),
            (LOW_ENTROPY_REST_MAX + 1, false),
        ] {
            assert_eq!(
                mostly_low_entropy(&with_rest(n), &[ev(true, &at)]),
                expect,
                "{n}"
            );
        }
        // Evidence of other rules does not count, nor covers the rest.
        assert!(!mostly_low_entropy(value, &[ev(false, &at)]));
        assert!(!mostly_low_entropy(
            &with_rest(LOW_ENTROPY_REST_MAX + 1),
            &[ev(true, &at), ev(false, &[(0, 200)])]
        ));
        // Overlapping and out-of-range locations, and none at all.
        let b = with_rest(LOW_ENTROPY_REST_MAX + 1);
        assert!(mostly_low_entropy(&b, &[ev(true, &[(0, 10), (5, 200)])]));
        assert!(mostly_low_entropy(&b, &[ev(true, &[])]));
        assert!(!mostly_low_entropy(&b, &[]));
    }
}
