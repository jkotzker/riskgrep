//! The library facade: one [`RiskGrep`] built from configuration and reused
//! for every scan. It ties together classification, the evidence cache, the
//! lazily loaded rules bundle, suppression, and scoring.
//!
//! The bundle is compiled or loaded only when some target misses the cache;
//! scoring cached evidence reads the rule-metadata sidecar instead.

use crate::bundle::{self, Sidecar, Unsaved};
use crate::cache::{Cache, ContainerRow, Entry, StatKey};
use crate::classify::{self, Content, FileClass, Known, Limits, Source, Tail};
use crate::clock;
use crate::config::{self, Config};
use crate::container::{self, Cause, Extracted, Extractor, Late, Unfinished, Unread};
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
use std::sync::{mpsc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

mod ahead;
mod rest;

use rest::{Documents, Rest};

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
    /// An archive behind its data, or behind a member's, is read.
    Archive,
    /// Its evidence is suppressed and scored.
    Score,
    /// [`crate::show`] masks its text.
    Mask,
}

/// Test hook: called before each [`Stage`] of a target with the target's
/// name, before each member of a container is scanned, or an archive behind
/// one is read, with its path, and before the rules are loaded with the cache
/// directory they come from.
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

/// The stack size of the threads that scan for an agent hook, and of the one
/// that reads documents ahead for them.
pub(crate) const WORKER_STACK: usize = 16 << 20;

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
    /// Rules are saved to their cache on a thread ([`RiskGrep::for_call`]).
    save_aside: bool,
    /// That thread, from when the rules are loaded until
    /// [`RiskGrep::close_cache`] waits for it.
    saving: Option<JoinHandle<Result<(), String>>>,
}

/// A target before suppression and scoring.
#[derive(Clone)]
struct Raw {
    target: String,
    status: TargetStatus,
    evidence: Vec<Evidence>,
    /// Path used for ignore globs and baseline fingerprints.
    rel: String,
    /// False for targets that are not content (a directory that hit the walk
    /// limit): they get no scores.
    content: bool,
    /// The content was scanned as text (see [`TargetReport::text`]), besides
    /// its members when it is a container too.
    text: bool,
    /// Set for a container whose members were read.
    container: Option<Box<ContainerInfo>>,
    /// See [`TargetReport::read_failed`].
    read_failed: bool,
    /// See [`TargetReport::path_allowlisted`].
    path_allowlisted: bool,
}

/// What a container's walk and scan found besides evidence.
#[derive(Clone)]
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
    /// See [`ContainerReport::text_lines_known`].
    text_lines_known: bool,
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
            text_lines_known: self.text_lines_known,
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

    /// A target answered from the cache; `first` is its class from its first
    /// bytes. A container found behind content that was scanned as well is not
    /// skipped for what its members are.
    fn cached(target: String, rel: String, entry: Entry, text: bool, first: &FileClass) -> Raw {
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
            text_lines_known: text,
        });
        let container = match container {
            Some(info) if !first.is_scanned_itself() && info.all_skipped() => {
                return Raw::all_skipped(target, info)
            }
            other => other.map(Box::new),
        };
        Raw {
            target,
            status: TargetStatus::Scanned,
            evidence: entry.evidence,
            rel,
            content: true,
            text,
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
    /// What an earlier call found in the content as stored, when it ended
    /// before the view was scanned ([`RiskGrep::save_stored`]).
    seen: Option<Scan>,
    /// The file's path without symlinks, for an archive read later.
    real: Option<PathBuf>,
    /// Set for a container: its members, scanned in place of `content`, or
    /// besides it when they were found behind it.
    container: Option<Box<Walked>>,
    /// Set when an archive was found at the end of the file, behind data of
    /// another format: read once that data is scanned, if it is, and once
    /// every other file of the same call is ([`RiskGrep::scan_call`]). Also for
    /// a container of a slow format ([`Extractor::slow`]), with no data ahead.
    behind: Option<Box<Behind>>,
}

/// A container that is read late: the whole file, since offsets can count from
/// its start.
struct Behind {
    ext: &'static dyn Extractor,
    name: String,
    /// The data ahead of it is [`Pending::content`], scanned by itself.
    after_content: bool,
    bytes: Bytes,
    size: u64,
}

enum Bytes {
    Read(Vec<u8>),
    /// Too large to cache, so not read into memory whole.
    File(File),
    /// Opened again when the archive is read (see [`Behind::release`]).
    At(PathBuf),
}

/// The most bytes of files kept in memory while their archives wait for the
/// other files of a call.
const HELD_MAX: u64 = if cfg!(test) { 64 << 10 } else { 64 << 20 };

/// When a container behind other data, or one that is not, is read.
fn late(ext: &dyn Extractor) -> Late {
    match ext.slow() {
        true => Late::Slow,
        false => Late::Behind,
    }
}

impl Behind {
    fn read(&self, limits: &Limits, deadline: Instant) -> Extracted {
        let read = |source: &dyn Source, size| {
            container::extract_first(
                self.ext,
                &self.name,
                source,
                size,
                self.after_content,
                limits,
                deadline,
            )
        };
        match &self.bytes {
            Bytes::Read(b) => read(&b.as_slice(), self.size),
            Bytes::File(f) => read(f, self.size),
            Bytes::At(path) => match open_regular(path) {
                Ok((f, size)) => read(&f, size),
                Err(e) => Extracted::failed(self.ext.id(), format!("unreadable: {:?}", e.kind())),
            },
        }
    }

    /// Hold neither the bytes nor an open file until the archive is read, but
    /// open `path` again then. The file can change until then, so what is
    /// found is not to be cached.
    fn release(&mut self, path: PathBuf) {
        self.bytes = Bytes::At(path);
    }
}

/// The regular file at `path`, a path without symlinks, and its size.
fn open_regular(path: &Path) -> io::Result<(File, u64)> {
    let file = open_no_follow(path)?;
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((file, md.len()))
}

/// Opened non-blocking, so that a FIFO put in the file's place cannot hang the
/// open (reads of regular files are unaffected), and never through a symlink.
fn open_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
}

/// A container read and classified, waiting for its members' scans.
struct Walked {
    extracted: Extracted,
    /// Time the walk took: the members' scans get the rest of the target's
    /// time budget. Loading the rules between the walk and the scans is not
    /// counted.
    spent: Duration,
}

/// What scanning a target's own content found, besides any container's
/// members.
#[derive(Clone, Default)]
struct OwnScan {
    /// Set when the scan did not finish: why, and nothing below is set.
    failed: Option<String>,
    evidence: Vec<Evidence>,
    /// What of the content was not read, or a processor could not inspect.
    not_read: Option<String>,
    read_failed: bool,
    allowlisted: bool,
    uncached: bool,
}

/// One text of a target, as far as it is scanned.
enum Text {
    Stored {
        text: text_view::Stored,
        /// What the text and its view ([`text_view`]) gave, once the view is
        /// scanned or known to be missing.
        viewed: Option<Scan>,
    },
    Failed(Cause),
}

impl Text {
    /// Its view is still to scan.
    fn waits(&self) -> bool {
        matches!(self, Text::Stored { text, viewed: None } if text.waits())
    }

    /// What it has given until now.
    fn scan(&self) -> Result<Scan, Cause> {
        match self {
            Text::Stored { text, viewed } => Ok(viewed
                .clone()
                .unwrap_or_else(|| text.without_view(Missing::Timeout))),
            Text::Failed(cause) => Err(cause.clone()),
        }
    }

    /// Leave out what its view gave.
    fn fail_view(&mut self) {
        if let Text::Stored { text, viewed } = self {
            *viewed = Some(text.without_view(Missing::Panic));
        }
    }
}

/// The scan of a target's own content.
enum Own {
    Text(Text),
    /// Final, so that [`Pending::content`] is dropped and takes no memory
    /// while an archive behind it waits.
    Done(OwnScan),
}

/// A target whose scan has begun. [`Texts::start`] scans its content and
/// the members of an ordinary container as stored. What is left to do is
/// [`Work`] that never takes away from what that found.
struct Started {
    p: Pending,
    /// The target's own content, unless it is a container and nothing else.
    own: Option<Own>,
    /// One for each member of the container read so far, in order.
    members: Vec<Text>,
    /// How many of them are from work that is done: a panic later leaves them.
    kept: usize,
    /// What is left of the target's time budget for what is stored.
    left: Duration,
    /// And of the one for views, which is as long.
    views_left: Duration,
}

/// What can be left to do for a target that was scanned as stored.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    /// Scan the views of the texts read so far.
    Views,
    /// Read the containers put off for this reason, and scan their members.
    Read(Late),
}

/// The order the rest of the work is done in, for all files of a call. The
/// views come before the archives because all of them take about as long as
/// the scans already made, while one archive can take all the time there is.
/// The members of the archives have views too, after all of the archives.
/// Containers of a slow format come after all of that, so that one which takes
/// all the time left costs nothing but others of its kind, which a second
/// thread reads meanwhile ([`ahead`]).
const REST: [Work; 5] = [
    Work::Views,
    Work::Read(Late::Behind),
    Work::Views,
    Work::Read(Late::Slow),
    Work::Views,
];

impl Started {
    fn has(&self, work: Work) -> bool {
        match work {
            Work::Views => {
                let own = matches!(&self.own, Some(Own::Text(t)) if t.waits());
                own || self.members.iter().any(Text::waits)
            }
            Work::Read(kind) => {
                let of_file = |b: &Behind| late(b.ext) == kind;
                let of_members = |w: &Walked| w.extracted.has(kind);
                self.p.behind.as_deref().is_some_and(of_file)
                    || self.p.container.as_deref().is_some_and(of_members)
            }
        }
    }

    fn waits(&self) -> bool {
        REST.into_iter().any(|work| self.has(work))
    }

    /// Settle the target's own content, if nothing is left to do for it.
    fn settle_own(&mut self) {
        if let Some(Own::Text(text)) = &self.own {
            if !text.waits() {
                self.own = Some(Own::Done(own_scan(&self.p, text.scan())));
                self.p.content = Content::default();
            }
        }
    }

    /// Leave out what `work` gave, after a panic outside the scans and reads
    /// that are contained each on their own, and say so.
    fn fail(&mut self, work: Work) {
        match work {
            Work::Views => {
                if let Some(Own::Text(text)) = &mut self.own {
                    text.fail_view();
                }
                self.members.iter_mut().for_each(Text::fail_view);
            }
            Work::Read(_) => {
                if let Some(behind) = self.p.behind.take() {
                    self.p.container = Some(Box::new(Walked {
                        extracted: Extracted::failed(behind.ext.id(), PANICKED.into()),
                        spent: Duration::ZERO,
                    }));
                }
                self.members.truncate(self.kept);
                if let Some(w) = &mut self.p.container {
                    w.extracted.fail(self.kept);
                }
            }
        }
    }

    /// What the target's own content has given until now.
    fn own_scan(&self) -> Option<OwnScan> {
        self.own.as_ref().map(|own| match own {
            Own::Text(text) => own_scan(&self.p, text.scan()),
            Own::Done(own) => own.clone(),
        })
    }
}

/// A file of a call whose result is not final yet.
enum Waiting {
    /// Nothing of it is read but that it holds a container to read late (see
    /// [`PutOff`]).
    Job(Job, Late, Option<Box<Pending>>),
    Started(Box<Started>),
    No,
}

/// What a scan of several files on one deadline tells its caller on the way
/// ([`RiskGrep::scan_call`]).
#[cfg_attr(not(feature = "agent"), allow(dead_code))]
pub(crate) enum Progress {
    /// Half of the call's time is gone and files are still to be scanned as
    /// stored: they are `unscanned` for now, and each is sent as
    /// [`Progress::Viewed`] once it is.
    Begun(Report),
    /// Every file is scanned as stored, and some have a view still to be
    /// scanned, or a container that is read late. They are
    /// `partial`, or `unscanned` when nothing else in them is scanned, for now.
    Stored(Report),
    /// The target at this index of that report, with more of that done.
    Viewed(usize, Box<TargetReport>),
}

/// The deadline that the files of one tool call share.
pub(crate) struct Call<'t> {
    /// No more matches of a stored text are checked after this, so that the
    /// report of them is done in time.
    pub(crate) until: Instant,
    /// Nobody waits for the report of them after this, so no file is begun.
    pub(crate) end: Instant,
    /// Takes the call's progress and returns when the rest must end.
    pub(crate) tell: &'t mut dyn FnMut(Progress) -> Instant,
}

/// When a container is read, and for one of a slow format what is known of it,
/// so that another thread can open it at its path ([`ahead`]).
type PutOff = (Late, Option<Box<Pending>>);

enum Step {
    Done(Raw),
    /// A container to read late, and no content to scan before it.
    Wait(Job, PutOff),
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

impl Job {
    fn target(&self) -> &str {
        match self {
            Job::Done(raw) => &raw.target,
            Job::File { target, .. } => target,
        }
    }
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

/// Say in `status`, of a target with work left to do, that this work panicked.
fn note_panic(status: &mut TargetStatus) {
    *status = match std::mem::replace(status, TargetStatus::Scanned) {
        TargetStatus::Partial { not_read } => TargetStatus::Partial {
            not_read: format!("{not_read}; {PANICKED}"),
        },
        _ => unscanned(PANICKED),
    };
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

/// The key of what was found in a text as stored whose view is still to be
/// scanned, beside `ekey`, that of its whole result. No path that the rules
/// see holds `//`.
fn stored_key(ekey: &str) -> String {
    ekey.replacen(':', ":as-stored//", 1)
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
/// dropped. Location-free evidence (path and whole-file rules) is kept, and
/// so is a container member's, whose lines are the member's.
fn keep_lines(evidence: &mut Vec<Evidence>, only: &[RangeInclusive<u32>]) {
    let hit = |a: u32, b: u32| only.iter().any(|r| a <= *r.end() && *r.start() <= b);
    evidence.retain_mut(|e| {
        if e.locations.is_empty() || e.member.is_some() {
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

/// What `scan`, of the content of `p`, gave, with its locations moved to the
/// file's bytes.
fn own_scan(p: &Pending, scan: Result<Scan, Cause>) -> OwnScan {
    let scan = match scan {
        Ok(scan) => scan,
        Err(cause) => {
            return OwnScan {
                failed: Some(match cause {
                    Cause::Scan(why) => why,
                    other => other.phrase(),
                }),
                ..OwnScan::default()
            }
        }
    };
    let mut evidence = scan.evidence;
    // Measured before the offsets are moved to the file's: they are offsets
    // in the scanned bytes here.
    let uncached = mostly_low_entropy(&p.content.bytes, &evidence);
    if let Some(d) = &p.content.decoded {
        d.place(&mut evidence);
    } else if let Some(tail) = p.content.tail {
        place_tail(&mut evidence, tail);
    }
    OwnScan {
        failed: None,
        evidence,
        read_failed: p.content.read_failed || scan.not_read.is_some(),
        not_read: text_view::note_with(p.content.partial.clone(), scan.not_read),
        allowlisted: scan.path_allowlisted,
        uncached,
    }
}

/// The path the rules see for a member of a container.
fn member_path(p: &Pending, m: &container::Member) -> String {
    format!("{}!/{}", p.path_ext, m.path)
}

/// The end of a target's own time, or of the time it shares with others when
/// that is sooner, and what a result says of the one that ran out.
fn first_of(own: Instant, shared: Option<Instant>) -> (Instant, &'static str) {
    match shared {
        Some(until) if until < own => (until, "the call's time budget"),
        _ => (own, "limits.time_budget_ms"),
    }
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

fn warn_rules_cache(w: &str) {
    eprintln!("riskgrep: rules cache: {w}");
}

fn rules_saved(result: Result<(), String>) {
    if let Err(w) = result {
        warn_rules_cache(&w);
    }
}

const NO_CACHE_DIR: &str = "riskgrep: cache disabled: no absolute cache directory";

/// Scans texts as stored. Holds nothing that only one thread may use, unlike
/// [`RiskGrep`] with its caches.
#[derive(Clone, Copy)]
struct Texts<'c, 'e> {
    cfg: &'c Config,
    engine: &'e Engine,
}

impl<'e> Texts<'_, 'e> {
    /// Scan a target's content, or each member of a walked container, as
    /// stored. Members are scanned in the time left before the container's
    /// deadline. `until` is the end of the time that the target shares with
    /// others, if it does: no more matches are checked after it.
    fn start(
        &self,
        scanner: &mut yara_x::Scanner<'e>,
        p: Pending,
        until: Option<Instant>,
    ) -> Started {
        let budget = self.cfg.limits.time_budget.min(BUDGET_MAX);
        let spent = p.container.as_ref().map_or(Duration::ZERO, |w| w.spent);
        let own = clock::now() + budget.saturating_sub(spent);
        let limit = first_of(own, until);
        let is_text = match (&p.container, &p.behind) {
            (Some(_), _) => false,
            (None, behind) => behind.as_ref().is_none_or(|b| b.after_content),
        };
        let mut s = Started {
            own: is_text.then(|| {
                let (name, path) = (&p.target, &p.path_ext);
                Own::Text(match &p.seen {
                    Some(scan) => Text::Stored {
                        text: text_view::Stored::seen(scan.clone()),
                        viewed: None,
                    },
                    None => self.stored(scanner, name, path, &p.content, p.text, limit),
                })
            }),
            p,
            members: Vec::new(),
            kept: 0,
            left: Duration::ZERO,
            views_left: budget,
        };
        if s.p.container.is_some() {
            announce(Stage::Scan, &s.p.target);
            self.scan_members(scanner, &mut s, own, limit);
            s.kept = s.members.len();
            if let Some(w) = &mut s.p.container {
                w.extracted.tell_formats(&self.cfg.limits, own);
            }
        }
        s.settle_own();
        s.left = own.saturating_duration_since(clock::now());
        s
    }

    /// Scan one text as stored. `name` is the one to announce it by, and
    /// `limit` the end of the time for its matches, with what sets it. A panic
    /// costs this text alone.
    fn stored(
        &self,
        scanner: &mut yara_x::Scanner<'e>,
        name: &str,
        path: &str,
        content: &Content,
        is_text: bool,
        limit: (Instant, &str),
    ) -> Text {
        let scan = contained(|| {
            announce(Stage::Scan, name);
            let is_text = is_text || content.decoded.is_some();
            text_view::Stored::of(self.engine, scanner, path, &content.bytes, is_text, limit)
        });
        let failed = |why: &str| Text::Failed(Cause::Scan(why.into()));
        match scan {
            Some(Ok(text)) => Text::Stored { text, viewed: None },
            Some(Err(ScanError::Timeout)) => failed("timeout"),
            Some(Err(ScanError::Yara(_))) => failed("scan error"),
            None => {
                *scanner = new_scanner(self.engine, self.cfg);
                failed(PANICKED)
            }
        }
    }

    /// Scan the members of a started target that are not scanned yet, as
    /// stored, until `deadline`.
    fn scan_members(
        &self,
        scanner: &mut yara_x::Scanner<'e>,
        s: &mut Started,
        deadline: Instant,
        limit: (Instant, &str),
    ) {
        let Some(w) = &s.p.container else {
            return;
        };
        for m in &w.extracted.members[s.members.len()..] {
            let left = deadline.saturating_duration_since(clock::now());
            s.members.push(if left.is_zero() {
                Text::Failed(Cause::Limit("limits.time_budget_ms".into()))
            } else {
                scanner.set_timeout(left);
                let path = member_path(&s.p, m);
                self.stored(scanner, &m.path, &path, &m.content, m.text, limit)
            });
        }
        scanner.set_timeout(self.cfg.limits.time_budget);
    }
}

impl RiskGrep {
    /// Opens the evidence cache and resolves the enabled rulesets; the rules
    /// bundle is loaded on the first cache miss. `repo_root` anchors the
    /// baseline and suppression paths (and, in a hand-built configuration,
    /// relative `extra_ruleset_dirs`; see [`resolve_rulesets`]).
    pub fn new(cfg: Config, repo_root: Option<&Path>) -> Result<RiskGrep, RiskGrepError> {
        let dir = crate::paths::cache_dir();
        if dir.is_none() {
            eprintln!("{NO_CACHE_DIR}");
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
        Self::open(cfg, repo_root, cache_dir, Cache::open)
    }

    /// [`RiskGrep::with_cache_dir`] for a call that must end by `until`,
    /// in which no scan waits for a write to the caches: neither of evidence
    /// ([`Cache::open_for_call`]) nor of rules it had to compile
    /// ([`RiskGrep::save_rules`]). [`RiskGrep::close_cache`] waits for both.
    #[cfg(feature = "agent")]
    pub(crate) fn for_call(
        cfg: Config,
        repo_root: Option<&Path>,
        cache_dir: Option<PathBuf>,
        until: Instant,
    ) -> Result<RiskGrep, RiskGrepError> {
        if cache_dir.is_none() {
            eprintln!("{NO_CACHE_DIR}");
        }
        let mut rg = Self::open(cfg, repo_root, cache_dir, |d| {
            Cache::open_for_call(d, until.saturating_duration_since(clock::now()))
        })?;
        rg.save_aside = true;
        Ok(rg)
    }

    /// True when [`RiskGrep::close_cache`] has to create a cache, which later
    /// calls save more by than by the rows of this one.
    #[cfg(feature = "agent")]
    pub(crate) fn creates_cache(&self) -> bool {
        self.saving.as_ref().is_some_and(|t| !t.is_finished())
            || self.cache.as_ref().is_some_and(Cache::is_new)
    }

    fn open(
        cfg: Config,
        repo_root: Option<&Path>,
        cache_dir: Option<PathBuf>,
        open_cache: impl FnOnce(&Path) -> Option<Cache>,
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
            Some(d) if !cfg.no_cache => open_cache(d),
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
            save_aside: false,
            saving: None,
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
        if let Some(saved) = self.saving.take().map(JoinHandle::join) {
            rules_saved(saved.unwrap_or_else(|_| Err("cache not written".into())));
        }
    }

    /// Write loaded rules to their cache. A call starts at once and does not
    /// wait: a scan that outlasts it must still leave the rules behind, or the
    /// next call compiles them again and runs out of time too. The process may
    /// end at any moment of it ([`Unsaved::save`]).
    fn save_rules(&mut self, rules: Unsaved) {
        if !self.save_aside {
            return rules_saved(rules.save());
        }
        let thread = std::thread::Builder::new().name("riskgrep-rules".into());
        match thread.spawn(move || rules.save()) {
            Ok(t) => self.saving = Some(t),
            Err(e) => rules_saved(Err(format!("cache not written: {e}"))),
        }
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
    /// one tool call do: no view is scanned, and no archive behind other data
    /// read, until every file has been scanned as stored and `call.tell` has
    /// the report of that.
    #[cfg(feature = "agent")]
    pub(crate) fn scan_call(&mut self, paths: &[PathBuf], call: Call) -> Report {
        self.scan_files(paths, Some(call))
    }

    fn scan_files(&mut self, paths: &[PathBuf], mut call: Option<Call>) -> Report {
        let until = call.as_ref().map(|c| c.until);
        let shared = until.is_some();
        let half = until.map(|u| {
            let now = clock::now();
            now + u.saturating_duration_since(now) / 2
        });
        let mut waiting: Vec<(usize, Waiting)> = Vec::new();
        let wait = |job: Job, (kind, known): PutOff, waiting: &mut Vec<_>, at: usize| {
            let raw = Raw::status(job.target().to_string(), unscanned("timeout"));
            waiting.push((at, Waiting::Job(job, kind, known)));
            raw
        };
        let jobs = self.expand(paths);
        let mut raws = Vec::with_capacity(jobs.len());
        let mut jobs = jobs.into_iter();
        let mut first = None;
        for job in jobs.by_ref() {
            match self.prepare(job, shared) {
                Step::Done(r) => raws.push(r),
                Step::Wait(job, why) => raws.push(wait(job, why, &mut waiting, raws.len())),
                Step::Scan(p) => {
                    first = Some(*p);
                    break;
                }
            }
        }
        if let Some(p) = first {
            self.load_engine();
            if shared {
                self.ensure_meta();
            }
            let engine = self.engine();
            let mut scanner = engine.map(|e| new_scanner(e, &self.cfg));
            let mut held = 0;
            let mut finish = |p: Pending, at: usize, waiting: &mut Vec<(usize, Waiting)>| {
                let (engine, scanner) = match engine.zip(scanner.as_mut()) {
                    Some(e) if shared => e,
                    e => return self.finish(e, p),
                };
                let (mut started, mut raw) = match self.begin(engine, scanner, p, until) {
                    Ok(begun) => begun,
                    Err(raw) => return raw,
                };
                if !started.waits() {
                    return raw;
                }
                if let Some(behind) = &mut started.p.behind {
                    held += behind.size;
                    if held > HELD_MAX {
                        held -= behind.size;
                        if let Some(path) = started.p.real.take() {
                            behind.release(path);
                            started.p.hash = None;
                        }
                    }
                }
                if let Some(w) = &mut started.p.container {
                    held += w.extracted.slow_bytes();
                    if held > HELD_MAX {
                        held -= w.extracted.slow_bytes();
                        let cause = Cause::Limit("the call's memory limit".into());
                        w.extracted.release_slow(&cause);
                        let target = started.p.target.clone();
                        raw =
                            contained(|| self.settle(&started)).unwrap_or_else(|| panicked(target));
                        if !started.waits() {
                            return raw;
                        }
                    }
                }
                waiting.push((at, Waiting::Started(Box::new(started))));
                raw
            };
            raws.push(finish(p, raws.len(), &mut waiting));
            // Once half of the call's time is gone, what is found is told and
            // saved file by file, so that a call that ends before all files
            // are scanned as stored has the findings of those that are, and the
            // next one goes on from there.
            let mut begun = false;
            let mut saved = 0;
            let final_one = |raw: &Raw| {
                let target = raw.target.clone();
                contained(|| self.finalize_one(raw.clone()))
                    .unwrap_or_else(|| self.finalize_one(panicked(target)))
            };
            let end = call.as_ref().map(|c| c.end);
            while let Some(job) = jobs.next() {
                let at = raws.len();
                if end.is_some_and(|end| clock::now() >= end) {
                    let left = std::iter::once(&job).chain(jobs.as_slice());
                    let late = |j: &Job| Raw::status(j.target().into(), unscanned("timeout"));
                    raws.extend(left.map(late));
                    break;
                }
                if half.is_some_and(|half| clock::now() >= half) {
                    if let (Some(call), false) = (&mut call, begun) {
                        let left = std::iter::once(&job).chain(jobs.as_slice());
                        let left = left.map(|j| {
                            let raw = Raw::status(j.target().to_string(), unscanned("timeout"));
                            self.finalize_one(raw)
                        });
                        let targets = raws.iter().map(final_one).chain(left).collect();
                        (call.tell)(Progress::Begun(self.report(targets)));
                        begun = true;
                    }
                    for (_, w) in &waiting[saved..] {
                        if let Waiting::Started(s) = w {
                            self.save_stored(s);
                        }
                    }
                    saved = waiting.len();
                }
                let raw = match self.prepare(job, shared) {
                    Step::Done(r) => r,
                    Step::Wait(job, why) => wait(job, why, &mut waiting, at),
                    Step::Scan(p) => finish(*p, at, &mut waiting),
                };
                if let (Some(call), true) = (&mut call, begun) {
                    (call.tell)(Progress::Viewed(at, Box::new(final_one(&raw))));
                }
                raws.push(raw);
            }
        }
        let mut targets = self.finalize(raws);
        if let (Some(Call { tell, .. }), false) = (call, waiting.is_empty()) {
            let until = tell(Progress::Stored(self.report(targets.clone())));
            self.rest(&mut targets, waiting, until, tell);
        }
        self.report(targets)
    }

    /// Save what was found in the text of `s` as stored, for a later call to go
    /// on with its view. Whether the content is almost all low-entropy values,
    /// which are never saved, shows only with the view, so nothing is saved
    /// while a rule finds such values.
    fn save_stored(&self, s: &Started) {
        let p = &s.p;
        let Some(Own::Text(Text::Stored { text, viewed: None })) = &s.own else {
            return;
        };
        let (Some(c), Some(scan), Some(hash), Some((key, examined))) =
            (&self.cache, text.found(), p.hash, &p.stat)
        else {
            return;
        };
        let low = self.engine().is_none_or(Engine::has_low_entropy);
        if low || p.seen.is_some() || p.behind.is_some() || p.container.is_some() {
            return;
        }
        let allowlisted = scan.path_allowlisted;
        c.put_entry(
            hash,
            &stored_key(&p.ekey),
            &scan.evidence,
            None,
            allowlisted,
        );
        c.put_stat(key, hash, *examined);
    }

    /// Do the rest of the work on `targets`, those of one call, until `until`.
    /// What is not begun by then stays as `targets` has it.
    fn rest(
        &mut self,
        targets: &mut [TargetReport],
        mut waiting: Vec<(usize, Waiting)>,
        until: Instant,
        tell: &mut dyn FnMut(Progress) -> Instant,
    ) {
        // Both may be needed first by an archive behind data not scanned.
        self.load_engine();
        self.ensure_meta();
        let engine = self.engine();
        let mut rest = Rest {
            g: self,
            engine: engine.map(|e| (e, new_scanner(e, &self.cfg))),
            targets,
            tell,
        };
        for work in REST {
            let slow = work == Work::Read(Late::Slow) && engine.is_some();
            if let Some(docs) = slow.then(|| Documents::of(&mut waiting)).flatten() {
                rest.documents(&mut waiting, docs, until);
                continue;
            }
            for (at, w) in &mut waiting {
                if clock::now() >= until {
                    return;
                }
                rest.step(*at, w, work, until);
            }
        }
    }

    fn engine(&self) -> Option<&Engine> {
        match &self.engine {
            EngineState::Loaded(e) => Some(e),
            _ => None,
        }
    }

    /// Scan raw text (stdin). Never cached; text limits apply. UTF-16 and
    /// UTF-32 text is recognised from the first bytes as for a file and
    /// transcoded, with evidence offsets in the input's bytes. Any other
    /// input is scanned as text, including bytes a file of that kind would
    /// skip as binary of unknown format. Input that starts like an archive,
    /// a database, or a compressed stream, or ends as a zip archive does, is
    /// scanned as bytes too, since its members are not read, and is reported
    /// `unscanned` with the format's name, so that a gate which treats
    /// `unscanned` as an error does not take the word `scanned` to mean that
    /// the members were read.
    pub fn scan_bytes(&mut self, name: &str, bytes: &[u8]) -> Report {
        let raw = self.contain(name, |g| g.read_bytes(name, bytes));
        let targets = self.finalize(vec![raw]);
        self.report(targets)
    }

    /// [`RiskGrep::scan_bytes`] up to scoring.
    fn read_bytes(&mut self, name: &str, bytes: &[u8]) -> Raw {
        let head = &bytes[..bytes.len().min(self.cfg.limits.sniff)];
        let size = bytes.len() as u64;
        let first = classify(name, head, size);
        let container = match classify::settle(first.clone(), bytes, size, &self.cfg.limits) {
            FileClass::Container(kind) => Some(kind),
            _ => None,
        };
        let class = match first {
            c @ FileClass::EncodedText(_) => c,
            _ => FileClass::Text,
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
                seen: None,
                real: None,
                container: None,
                behind: None,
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
                seen: None,
                real: None,
                container: None,
                behind: None,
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

    /// Whether rule `rule` is marked `unmaskable`
    /// ([`crate::meta::RuleMeta::unmaskable`]).
    pub(crate) fn unmaskable(&self, rule: &str) -> bool {
        match &self.meta {
            MetaState::Loaded(sm) => (sm.keys.get(rule))
                .and_then(|k| sm.meta.get(k))
                .is_some_and(|m| m.unmaskable),
            _ => false,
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
        let engine = self.engine();
        let mut scanner = engine.map(|e| new_scanner(e, &self.cfg));
        let mut raws = Vec::with_capacity(names.len());
        for name in names {
            let raw = match classify::slice_for_scan(b"", &FileClass::Text, &self.cfg.limits) {
                Err(e) => Raw::status(name.clone(), unreadable(&e)),
                Ok(content) => self.finish(
                    engine.zip(scanner.as_mut()),
                    Pending {
                        target: name.clone(),
                        rel: name.clone(),
                        path_ext: self.rules_path_of_name(name),
                        ekey: String::new(),
                        content,
                        text: true,
                        hash: None,
                        stat: None,
                        seen: None,
                        real: None,
                        container: None,
                        behind: None,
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
    /// ([`text_view`]), because time ran out before all matches were checked,
    /// or because an archive behind its text was not read whole, keeps the
    /// filter: the text was read whole. Evidence in the archive is kept.
    pub fn scan_blob(
        &mut self,
        name: &str,
        blob_id: &[u8],
        bytes: &[u8],
        only_lines: Option<&[RangeInclusive<u32>]>,
    ) -> TargetReport {
        let mut raw = self.contain(name, |g| g.prepare_blob(name, blob_id, bytes));
        if let Some(only) = only_lines {
            let known = raw.container.as_ref().is_some_and(|c| c.text_lines_known);
            if raw.text && text_view::target_lines_known(&raw.status, known) {
                keep_lines(&mut raw.evidence, only);
            }
        }
        self.finalize(vec![raw]).remove(0)
    }

    fn prepare_blob(&mut self, name: &str, blob_id: &[u8], bytes: &[u8]) -> Raw {
        let size = bytes.len() as u64;
        let head = &bytes[..bytes.len().min(self.cfg.limits.sniff)];
        let first = classify(name, head, size);
        let named = (name, head);
        let class = classify::settle_named(named, first.clone(), bytes, size, &self.cfg.limits);
        if let Some(s) = not_scanned(&class) {
            return Raw::status(name.to_string(), s);
        }
        // Git numbers a blob's lines at 0x0A bytes, which a UTF-16 or
        // UTF-32 code unit other than LF can hold, so only UTF-8 text has
        // lines a diff's line ranges can be matched against.
        let blob_text = first == FileClass::Text;
        let ext = container_of(&class);
        let ekey = evidence_key(&self.key, ext, self.allowlist, name);
        let mut h = blake3::Hasher::new();
        h.update(b"riskgrep-git-blob\0");
        h.update(blob_id);
        let blob_key = *h.finalize().as_bytes();
        if let Some(entry) = self.cache.as_ref().and_then(|c| c.entry(blob_key, &ekey)) {
            return Raw::cached(name.into(), name.into(), entry, blob_text, &first);
        }
        let own = first.is_scanned_itself();
        let found = ext.filter(|x| x.slow() || first.may_end_as_zip());
        if let (Some(ext), None) = (ext, found) {
            let start = Instant::now();
            let x = container::extract_first(
                ext,
                name,
                &bytes,
                size,
                false,
                &self.cfg.limits,
                start + self.cfg.limits.time_budget,
            );
            if let (false, s @ TargetStatus::Unscanned { .. }) = (x.is_pending(), x.status()) {
                return Raw::status(name.to_string(), s);
            }
            return self.scan_now(Pending {
                target: name.to_string(),
                rel: name.to_string(),
                path_ext: name.to_string(),
                ekey,
                hash: Some(blob_key),
                content: Content::default(),
                text: false,
                stat: None,
                seen: None,
                real: None,
                container: Some(Box::new(Walked {
                    extracted: x,
                    spent: start.elapsed(),
                })),
                behind: None,
            });
        }
        let behind = found.map(|ext| {
            Box::new(Behind {
                ext,
                name: name.to_string(),
                after_content: own,
                bytes: Bytes::Read(bytes.to_vec()),
                size,
            })
        });
        let class = if own { first } else { class };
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
                seen: None,
                real: None,
                container: None,
                behind,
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
    /// lookups, and the bounded read. Never loads the bundle. `shared`: the
    /// file shares a deadline with others, so a container that is read late
    /// with nothing to scan before it is left ([`Step::Wait`]) unread.
    fn prepare(&self, job: Job, shared: bool) -> Step {
        let (target, input, explicit) = match job {
            Job::Done(r) => return Step::Done(r),
            Job::File {
                target,
                input,
                explicit,
            } => (target, input, explicit),
        };
        match contained(|| self.prepare_file(&target, &input, explicit, shared)) {
            Some(Ok(Ok(step))) => step,
            Some(Ok(Err(why))) => {
                let job = Job::File {
                    target,
                    input,
                    explicit,
                };
                Step::Wait(job, why)
            }
            Some(Err(e)) => Step::Done(Raw::status(target, unreadable(&e))),
            None => Step::Done(panicked(target)),
        }
    }

    /// The error within is for a container to read late.
    fn prepare_file(
        &self,
        target: &str,
        input: &Path,
        explicit: bool,
        shared: bool,
    ) -> io::Result<Result<Step, PutOff>> {
        let done = |s: TargetStatus| Ok(Ok(Step::Done(Raw::status(target.to_string(), s))));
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
        // Something else may have taken the file's place since the checks above.
        let file = open_no_follow(&real)?;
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
        let first = classify(&name, &head, size);
        let named = (&name[..], &head[..]);
        let class = classify::settle_named(named, first.clone(), &file, size, &self.cfg.limits);
        if let Some(s) = not_scanned(&class) {
            return done(s);
        }

        let path_ext = self.rules_path(&real);
        let ext = container_of(&class);
        let ekey = evidence_key(&self.key, ext, self.allowlist, &path_ext);
        let rel = relative_to(self.rel_base.as_deref(), &real);
        let beside = ext.map_or_else(Vec::new, |x| x.beside(&real));
        let cache = self.cache.as_ref().filter(|_| beside.is_empty());
        let text = first.is_text();
        let hit = |entry: Entry| {
            Ok(Ok(Step::Done(Raw::cached(
                target.to_string(),
                rel.clone(),
                entry,
                text,
                &first,
            ))))
        };
        let known = cache.and_then(|c| c.content_hash_for(&key, now));
        if let Some(entry) = cache.zip(known).and_then(|(c, h)| c.entry(h, &ekey)) {
            return hit(entry);
        }
        let own = first.is_scanned_itself();
        let put_off = ext.filter(|x| x.slow() || first.may_end_as_zip()).map(late);
        if let (Some(kind), false, true) = (put_off, own, shared) {
            let slow = ext.filter(|x| x.slow() && beside.is_empty());
            let known = slow.map(|ext| {
                Box::new(Pending {
                    target: target.to_string(),
                    rel,
                    path_ext,
                    ekey,
                    content: Content::default(),
                    text,
                    hash: None,
                    stat: Some((key, now)),
                    seen: None,
                    real: None,
                    container: None,
                    behind: Some(Box::new(Behind {
                        ext,
                        name,
                        after_content: false,
                        bytes: Bytes::At(real),
                        size,
                    })),
                })
            });
            return Ok(Err((kind, known)));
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
            if put_off.is_some() {
                // Nothing is read of data that is not scanned.
                let content = match &whole {
                    Some(b) => classify::slice_for_scan(b, &first, &self.cfg.limits)?,
                    None => classify::read_for_scan(&file, size, &first, &self.cfg.limits)?,
                };
                if let Some(hook) = AFTER_READ.get() {
                    hook(&real);
                }
                if let Some(reason) = &content.unscanned {
                    return done(unscanned(reason));
                }
                let stable = fs::metadata(&real)
                    .map(|m| StatKey::from_metadata(&real, &m) == key)
                    .unwrap_or(false);
                return Ok(Ok(Step::Scan(Box::new(Pending {
                    target: target.to_string(),
                    rel,
                    path_ext,
                    ekey,
                    content,
                    text,
                    hash,
                    stat: stable.then_some((key, now)),
                    seen: None,
                    real: Some(real),
                    container: None,
                    behind: Some(Box::new(Behind {
                        ext,
                        name,
                        after_content: own,
                        bytes: whole.map_or(Bytes::File(file), Bytes::Read),
                        size,
                    })),
                }))));
            }
            let deadline = start + self.cfg.limits.time_budget;
            let source: &dyn Source = match &whole {
                Some(b) => &b.as_slice(),
                None => &file,
            };
            let limits = &self.cfg.limits;
            let mut x = container::extract_first(ext, &name, source, size, false, limits, deadline);
            drop(whole);
            for (member, what) in beside {
                x.beside_not_read(member, what);
            }
            if let Some(hook) = AFTER_READ.get() {
                hook(&real);
            }
            if let (false, TargetStatus::Unscanned { reason }) = (x.is_pending(), x.status()) {
                return done(unscanned(&reason));
            }
            // As for other files, the content-addressed row is cached even
            // if the file changed; the stat row only if it did not.
            let stable = fs::metadata(&real)
                .map(|m| StatKey::from_metadata(&real, &m) == key)
                .unwrap_or(false);
            return Ok(Ok(Step::Scan(Box::new(Pending {
                target: target.to_string(),
                rel,
                path_ext,
                ekey,
                content: Content::default(),
                text: false,
                hash,
                stat: stable.then_some((key, now)),
                seen: None,
                real: None,
                container: Some(Box::new(Walked {
                    extracted: x,
                    spent: start.elapsed(),
                })),
                behind: None,
            }))));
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
        let seen = (cache.zip(hash))
            .filter(|_| shared && known == hash)
            .and_then(|(c, h)| c.entry(h, &stored_key(&ekey)))
            .map(|entry| Scan {
                evidence: entry.evidence,
                not_read: None,
                path_allowlisted: entry.path_allowlisted,
            });
        Ok(Ok(Step::Scan(Box::new(Pending {
            target: target.to_string(),
            rel,
            path_ext,
            ekey,
            content,
            text,
            hash,
            stat: stable.then_some((key, now)),
            seen,
            real: None,
            container: None,
            behind: None,
        }))))
    }

    /// Run the engine over pending content and record the result in the
    /// cache. `None` for the engine means the rules could not be loaded. A
    /// panic costs at most this target: see [`RiskGrep::begin`].
    fn finish<'e>(
        &self,
        engine: Option<(&'e Engine, &mut yara_x::Scanner<'e>)>,
        p: Pending,
    ) -> Raw {
        let Some((engine, scanner)) = engine else {
            return Raw::status(p.target, unscanned("rule load failure"));
        };
        let (mut started, mut raw) = match self.begin(engine, scanner, p, None) {
            Ok(begun) => begun,
            Err(raw) => return raw,
        };
        for work in REST {
            if started.has(work) {
                match self.go_on(engine, scanner, &mut started, work, None, |raw| raw) {
                    Some(more) => raw = more,
                    None => note_panic(&mut raw.status),
                }
            }
        }
        raw
    }

    /// [`Texts::start`], with the result so far, or the result of a target
    /// whose start panicked. A panic can leave the scanner with the timeout or
    /// the matches of the text that caused it, so here and wherever else one
    /// is contained the next text gets a new one.
    fn begin<'e>(
        &self,
        engine: &'e Engine,
        scanner: &mut yara_x::Scanner<'e>,
        p: Pending,
        until: Option<Instant>,
    ) -> Result<(Started, Raw), Raw> {
        let target = p.target.clone();
        let begun = contained(|| {
            let started = self.texts(engine).start(scanner, p, until);
            let raw = self.settle(&started);
            (started, raw)
        });
        begun.ok_or_else(|| {
            *scanner = new_scanner(engine, &self.cfg);
            panicked(target)
        })
    }

    /// Whether the result of an earlier scan of these bytes is cached.
    fn has_cached(&self, p: &Pending) -> bool {
        let found = self.cache.as_ref().zip(p.hash);
        found.is_some_and(|(c, hash)| c.entry(hash, &p.ekey).is_some())
    }

    fn texts<'e>(&self, engine: &'e Engine) -> Texts<'_, 'e> {
        let cfg = &self.cfg;
        Texts { cfg, engine }
    }

    /// Do `work` for a started target and give what `then` makes of the result
    /// so far. A panic, in `then` too, costs what this work gave, and what was
    /// found before stays; `None` when even that cannot be settled.
    fn go_on<'e, T>(
        &self,
        engine: &'e Engine,
        scanner: &mut yara_x::Scanner<'e>,
        s: &mut Started,
        work: Work,
        until: Option<Instant>,
        then: impl Fn(Raw) -> T,
    ) -> Option<T> {
        if contained(|| self.work(engine, scanner, s, work, until)).is_none() {
            *scanner = new_scanner(engine, &self.cfg);
            s.fail(work);
        }
        contained(|| then(self.settle(s))).or_else(|| {
            s.fail(work);
            contained(|| then(self.settle(s)))
        })
    }

    /// Do `work` for a started target in what is left of its time budget, and
    /// before `until` if the target shares a deadline with others. Only adds
    /// to what its texts gave. A view whose scan panics is missing like one
    /// that ran out of time, and so is an archive whose reading does.
    ///
    /// The views have a time budget of their own, as long as the one for what
    /// is stored. An archive has at least a quarter of the latter, on top of
    /// it if need be, so that a slow scan of the text ahead of it does not
    /// leave it unread. Neither has any time after `until`. Work is stopped up
    /// to a second late: the rule engine counts time in whole seconds.
    fn work<'e>(
        &self,
        engine: &'e Engine,
        scanner: &mut yara_x::Scanner<'e>,
        s: &mut Started,
        work: Work,
        until: Option<Instant>,
    ) {
        let limits = &self.cfg.limits;
        match work {
            Work::Views => {
                let (deadline, _) = first_of(clock::now() + s.views_left, until);
                let mut view = |t: &mut Text, path: &str, content: &Content| {
                    let Text::Stored { text, viewed } = t else {
                        return;
                    };
                    let bytes = &content.bytes;
                    let scan = contained(|| text.with_view(engine, scanner, path, bytes, deadline));
                    *viewed = Some(scan.unwrap_or_else(|| {
                        *scanner = new_scanner(engine, &self.cfg);
                        text.without_view(Missing::Panic)
                    }));
                };
                let p = &s.p;
                if let Some(Own::Text(t)) = &mut s.own {
                    if t.waits() {
                        view(t, &p.path_ext, &p.content);
                    }
                }
                if let Some(w) = &p.container {
                    for (t, m) in s.members.iter_mut().zip(&w.extracted.members) {
                        if t.waits() {
                            view(t, &member_path(p, m), &m.content);
                        }
                    }
                }
                scanner.set_timeout(limits.time_budget);
                s.views_left = deadline.saturating_duration_since(clock::now());
                s.settle_own();
            }
            Work::Read(kind) => {
                if s.p.behind.is_some() {
                    s.left = s.left.max(limits.time_budget.min(BUDGET_MAX) / 4);
                }
                let limit = first_of(clock::now() + s.left, until);
                let (deadline, _) = limit;
                if let Some(behind) = &s.p.behind {
                    let read = contained(|| {
                        announce(Stage::Archive, &s.p.target);
                        behind.read(limits, deadline)
                    });
                    let extracted =
                        read.unwrap_or_else(|| Extracted::failed(behind.ext.id(), PANICKED.into()));
                    s.p.container = Some(Box::new(Walked {
                        extracted,
                        spent: Duration::ZERO,
                    }));
                    s.p.behind = None;
                    self.texts(engine).scan_members(scanner, s, deadline, limit);
                }
                while let Some(w) = (s.p.container.as_mut()).filter(|w| w.extracted.has(kind)) {
                    w.extracted.resume(limits, deadline, kind);
                    self.texts(engine).scan_members(scanner, s, deadline, limit);
                }
                if let Some(w) = &mut s.p.container {
                    w.extracted.tell_formats(limits, deadline);
                }
                s.kept = s.members.len();
                s.left = deadline.saturating_duration_since(clock::now());
            }
        }
    }

    /// The result of a started target so far. Whatever of its work is not done
    /// counts as not read, for lack of time.
    fn settle(&self, s: &Started) -> Raw {
        let members = s.members.iter().map(Text::scan).collect();
        self.settle_scans(&s.p, s.own_scan(), members)
    }

    /// The result of a target whose own content gave `own` and whose members,
    /// in order, `members`, recorded in the cache when all of it was scanned.
    fn settle_scans(
        &self,
        p: &Pending,
        own: Option<OwnScan>,
        members: Vec<Result<Scan, Cause>>,
    ) -> Raw {
        if let Some(w) = &p.container {
            return self.settle_container(p, &w.extracted, own, members);
        }
        if let Some(behind) = &p.behind {
            let unread = Extracted::failed(behind.ext.id(), "timeout".into());
            return self.settle_container(p, &unread, own, members);
        }
        let own = own.expect("a target without members is its content");
        if let Some(why) = own.failed {
            return Raw::status(p.target.clone(), unscanned(&why));
        }
        // Evidence from content that was not read whole, or that a processor
        // could not fully inspect, is not cached: a hit means a full scan.
        // Content that is almost all low-entropy values is not cached either,
        // and since its evidence row is never written, the stat-row lookup in
        // `prepare_file` cannot find a hit for it.
        let hash = p.hash.filter(|_| !own.uncached);
        if let (Some(c), Some(h), None) = (self.cache.as_ref(), hash, &own.not_read) {
            c.put_entry(h, &p.ekey, &own.evidence, None, own.allowlisted);
            if let Some((k, examined)) = &p.stat {
                c.put_stat(k, h, *examined);
            }
        }
        let status = match own.not_read {
            Some(not_read) => TargetStatus::Partial { not_read },
            None => TargetStatus::Scanned,
        };
        let (target, rel) = (p.target.clone(), p.rel.clone());
        let mut raw = Raw::scanned(target, rel, status, own.evidence, p.text);
        raw.read_failed = own.read_failed;
        raw.path_allowlisted = own.allowlisted;
        raw
    }

    /// [`RiskGrep::settle_scans`] for a walked container: attribute the
    /// evidence of each member to it, and record the result in the cache when
    /// the container was read whole. `own` is the scan of the content a
    /// container was found behind, whose evidence is the file's own.
    fn settle_container(
        &self,
        p: &Pending,
        x: &Extracted,
        own: Option<OwnScan>,
        scans: Vec<Result<Scan, Cause>>,
    ) -> Raw {
        let own_scanned = own.as_ref().is_some_and(|t| t.failed.is_none());
        let own = own.unwrap_or_default();
        let mut unread = x.unread.clone();
        unread.extend(x.waiting());
        let mut ev_all: Vec<Evidence> = own.evidence;
        let mut scanned: Vec<u64> = Vec::new();
        // Paths of the members a path allowlist applied to.
        let mut allowlisted: BTreeSet<String> = BTreeSet::new();
        // Set when a member's content is almost all low-entropy values: the
        // container is then not cached, as a file of that content would not
        // be (the container's digest can be as guessable as the member's).
        let mut uncached = own.uncached;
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
        // The text of a document that was not read does not make it read.
        let whole: Vec<_> = (unread.iter())
            .filter(|u| !u.partly)
            .map(|u| u.seq..=u.last)
            .collect();
        scanned.retain(|s| !whole.iter().any(|r| r.contains(s)));
        let own_counts = own_scanned && x.format != container::pdf::PDF.id();
        if let (Some(why), true) = (&own.failed, scanned.is_empty()) {
            return Raw::status(p.target.clone(), unscanned(why));
        }
        let mut status = container::status(
            own_counts || !scanned.is_empty(),
            &unread,
            x.uncovered,
            &x.directories,
            x.error.as_deref(),
        );
        // What was found in the text of such a document counts all the same.
        let not_read = matches!(status, TargetStatus::Unscanned { .. });
        if not_read && ev_all.is_empty() {
            return Raw::status(p.target.clone(), status);
        }
        let text = p.text && own_scanned && !not_read;
        let text_lines_known = text && text_view::lines_known(own.not_read.as_deref());
        let failed = (own.failed.as_ref()).map(|why| format!("text not scanned ({why})"));
        let read_failed = own.read_failed || failed.is_some();
        if let Some(not_read) = failed.or(own.not_read).filter(|_| !not_read) {
            status = TargetStatus::Partial {
                not_read: match status {
                    TargetStatus::Partial { not_read: more } => format!("{not_read}; {more}"),
                    _ => not_read,
                },
            };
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
        let any_allowlisted = own.allowlisted || !allowlisted.is_empty();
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
            text_lines_known,
        };
        if status == TargetStatus::Scanned && !own_scanned && info.all_skipped() {
            return Raw::all_skipped(p.target.clone(), info);
        }
        let mut raw = Raw::scanned(p.target.clone(), p.rel.clone(), status, ev_all, text);
        raw.read_failed = read_failed;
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
            Some(d) => bundle::load_or_compile_unsaved(&refs, d, &self.key, sidecar),
            None => bundle::compile_uncached(&refs).map(|b| (b, None)),
        };
        let b = match loaded {
            Ok((b, unsaved)) => {
                if let Some(rules) = unsaved {
                    self.save_rules(rules);
                }
                b
            }
            Err(e) => {
                eprintln!("riskgrep: rules: {e}");
                self.engine = EngineState::Failed;
                return;
            }
        };
        if self.cache_dir.is_some() {
            if let Some(w) = &b.cache_warning {
                warn_rules_cache(w);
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
mod order_tests;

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
        let engine = g.engine().expect("rules load");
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
            seen: None,
            real: None,
            container: None,
            behind: None,
        };
        let mut scanner = new_scanner(engine, &g.cfg);
        scanner.set_timeout(Duration::ZERO);
        let used = g.finish(Some((engine, &mut scanner)), text("before.rs"));
        assert_eq!(used.status, unscanned("timeout"));
        let raw = g.finish(Some((engine, &mut scanner)), text("panics.rs"));
        assert_eq!(raw.status, unscanned("scan failed unexpectedly"));
        let next = g.finish(Some((engine, &mut scanner)), text("next.rs"));
        assert_eq!(next.status, TargetStatus::Scanned);
    }

    /// A scan, here of a name, does not wait for the rules it had to compile
    /// to be saved, and one that its call does not wait for leaves them behind.
    #[cfg(feature = "agent")]
    #[test]
    fn a_call_saves_new_rules_while_it_scans() {
        let d = tempfile::tempdir().unwrap();
        let far = clock::now() + Duration::from_secs(600);
        let call = || {
            let dir = Some(d.path().into());
            let mut g = RiskGrep::for_call(Config::default(), None, dir, far).unwrap();
            g.scan_names(&["a.env".to_string()]);
            assert!(g.bundle_loaded());
            g
        };
        let g = call();
        assert!(g.saving.is_some());
        // Never closed. The metadata comes last.
        let saved = bundle::load_meta_sidecar;
        let start = Instant::now();
        while saved(d.path(), &g.key).is_none() {
            assert!(start.elapsed() < Duration::from_secs(60), "not saved");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut g = call();
        assert!(g.saving.is_none());
        g.close_cache();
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
