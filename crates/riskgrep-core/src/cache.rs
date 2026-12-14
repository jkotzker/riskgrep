//! SQLite evidence cache: lets a caller skip rescanning unchanged files.
//!
//! Two tables. `stat` maps a file's identity (realpath plus stat fields) to
//! the BLAKE3 of its content; `evidence` maps (content hash, rules bundle) to
//! the evidence produced by scanning it. Rows hold rule ids, offsets,
//! structural facts, and digests only, never matched bytes. Every failure
//! degrades to a cache miss or a swallowed write with one stderr line, after
//! which the handle stops using the database for the rest of its life.

use crate::model::Evidence;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{Metadata, OpenOptions, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Version 2 drops pre-release rows that could hold tensor names. Version 3
/// adds the time an `evidence` row was written, which pruning needs.
/// Version 4 stores each row as an object that can also describe a
/// container's members, and evidence that names its member. Version 5 adds
/// whether a path allowlist applied, and a container's counts by kind.
const SCHEMA_VERSION: i64 = 5;
const DB_NAME: &str = "evidence.sqlite";
/// A stat entry written less than this long after the file's mtime may predate
/// a further edit within the same timestamp granularity; it is not trusted.
const RACY_WINDOW_NS: i128 = 2_000_000_000;

/// File identity used to detect change without reading content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatKey {
    pub realpath: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl StatKey {
    pub fn from_metadata(path: &Path, m: &Metadata) -> StatKey {
        let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
        StatKey {
            realpath: path.to_path_buf(),
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_ns: ns(m.mtime(), m.mtime_nsec()),
            ctime_ns: ns(m.ctime(), m.ctime_nsec()),
        }
    }
}

/// One evidence item of a row. `Evidence` skips its fingerprints when
/// serialized, so they are carried alongside as hex.
#[derive(Serialize, Deserialize)]
struct CachedEvidence {
    evidence: Evidence,
    fingerprints: Vec<String>,
}

/// Row payload.
#[derive(Serialize, Deserialize)]
struct Row {
    evidence: Vec<CachedEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<ContainerRow>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    path_allowlisted: bool,
}

/// Member counts of a container read whole (only those are cached): member
/// names live in its evidence, never anything a member holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRow {
    pub format: String,
    pub members: u64,
    pub scanned: u64,
    pub skipped: u64,
    /// Members a path allowlist applied to.
    #[serde(default)]
    pub path_allowlisted: u64,
    /// `skipped` by kind (see [`crate::model::ContainerReport::skipped_kinds`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_kinds: BTreeMap<String, u64>,
    /// Nested containers opened, by format.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub opened_formats: BTreeMap<String, u64>,
    /// Those of them with evidence: the members a report lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowlisted_listed: Vec<String>,
}

/// A cached scan result.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub evidence: Vec<Evidence>,
    pub container: Option<ContainerRow>,
    /// A path allowlist applied to the target (for a container, to a member).
    pub path_allowlisted: bool,
}

pub struct Cache {
    conn: Connection,
    file: PathBuf,
    /// Set by the first read or write error; every later call is a no-op.
    failed: Cell<bool>,
    /// Where writes go instead of `conn` ([`Cache::open_for_call`]).
    writer: Option<Writer>,
    /// The tables are there. If not, every read is a miss, and the writer
    /// creates them before its first row.
    ready: bool,
}

/// How long to wait for another process holding the database.
const BUSY_WAIT: Duration = Duration::from_millis(2000);

/// How long a call with `left` of its time may wait for the cache, which only
/// saves time: a tenth of it, and no longer than any other scan.
#[cfg(feature = "agent")]
pub(crate) fn cache_wait(left: Duration) -> Duration {
    (left / 10).min(BUSY_WAIT)
}

/// A row to write.
enum Write {
    Stat {
        key: StatKey,
        mtime: i64,
        ctime: i64,
        hash: [u8; 32],
        written: i64,
    },
    Evidence {
        hash: [u8; 32],
        bundle: String,
        json: String,
        written: i64,
    },
}

impl Write {
    fn run(&self, conn: &Connection) -> rusqlite::Result<usize> {
        match self {
            Write::Stat {
                key,
                mtime,
                ctime,
                hash,
                written,
            } => conn.execute(
                "INSERT OR REPLACE INTO stat(realpath, dev, ino, size, mtime_ns, ctime_ns, hash, written_at_ns)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    key.realpath.as_os_str().as_bytes(),
                    key.dev as i64,
                    key.ino as i64,
                    key.size as i64,
                    mtime,
                    ctime,
                    &hash[..],
                    written
                ],
            ),
            Write::Evidence {
                hash,
                bundle,
                json,
                written,
            } => conn.execute(
                "INSERT OR REPLACE INTO evidence(hash, bundle, json, written_at_ns) VALUES (?1,?2,?3,?4)",
                params![&hash[..], bundle, json, written],
            ),
        }
    }
}

/// The rows of a call, written where its scan does not wait for them. Those of
/// one file are held until the cache is dropped, because a second connection
/// costs more than they do. Any more go to a thread with a connection of its
/// own, so that a call that runs out of time keeps the rows it had.
struct Writer {
    /// How long to wait for another process holding the database.
    wait: Duration,
    held: RefCell<Vec<Write>>,
    thread: RefCell<Option<(Sender<Write>, JoinHandle<()>)>>,
}

/// An `evidence` row and a `stat` row.
const ROWS_HELD: usize = 2;

impl Writer {
    fn send(&self, row: Write, file: &Path) -> std::io::Result<()> {
        let mut held = self.held.borrow_mut();
        let mut thread = self.thread.borrow_mut();
        if thread.is_none() {
            if held.len() < ROWS_HELD {
                held.push(row);
                return Ok(());
            }
            *thread = Some(Self::start(file.to_path_buf(), self.wait)?);
        }
        // The thread ends early only after a warning of its own.
        if let Some((tx, _)) = &*thread {
            for row in held.drain(..).chain([row]) {
                let _ = tx.send(row);
            }
        }
        Ok(())
    }

    fn start(file: PathBuf, wait: Duration) -> std::io::Result<(Sender<Write>, JoinHandle<()>)> {
        let (tx, rx) = mpsc::channel::<Write>();
        let thread = std::thread::Builder::new()
            .name("riskgrep-cache".into())
            .spawn(move || {
                let write_all = || {
                    let conn = Connection::open(&file)?;
                    conn.busy_timeout(wait)?;
                    retry_busy(wait, || Cache::init(&conn))?;
                    rx.iter().try_for_each(|row| row.run(&conn).map(drop))
                };
                if let Err(e) = write_all() {
                    warn("write", e);
                }
            })?;
        Ok((tx, thread))
    }

    /// Write the rows held through `conn`, and wait for the thread. `ready` is
    /// [`Cache::ready`].
    fn finish(self, conn: &Connection, ready: bool) -> rusqlite::Result<()> {
        if let Some((tx, thread)) = self.thread.into_inner() {
            drop(tx);
            let _ = thread.join();
        }
        let held = self.held.into_inner();
        if held.is_empty() {
            return Ok(());
        }
        conn.busy_timeout(self.wait)?;
        if !ready {
            retry_busy(self.wait, || Cache::init(conn))?;
        }
        held.iter().try_for_each(|row| row.run(conn).map(drop))
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(Err(e)) = self.writer.take().map(|w| w.finish(&self.conn, self.ready)) {
            self.warn("write", e);
        }
    }
}

fn warn(what: &str, reason: impl std::fmt::Display) {
    eprintln!("riskgrep: cache {what}: {reason}; cache bypassed for the rest of this run");
}

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(
                f.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

/// Run `f` again while it finds the database busy, for up to `wait`. The busy
/// handler does not cover every step of the WAL switch.
fn retry_busy<T>(
    wait: Duration,
    mut f: impl FnMut() -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    let started = std::time::Instant::now();
    loop {
        match f() {
            Err(e) if is_busy(&e) && started.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(5));
            }
            done => return done,
        }
    }
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn ns_since_epoch(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

impl Cache {
    /// Open or create `dir/evidence.sqlite`. `None` (with one stderr line) on
    /// any failure: the caller proceeds uncached.
    pub fn open(dir: &Path) -> Option<Cache> {
        Self::open_waiting(dir, BUSY_WAIT, Self::init)
    }

    /// [`Cache::open`] for a call that has `left` to answer and must not lose
    /// its answer to the cache. Another process can hold the database, and a
    /// write waits for the disk while others fill it, so opening it waits for
    /// a short time ([`cache_wait`]), and no write holds up the scan
    /// ([`Writer`]), the one that creates the tables included. Dropping the
    /// cache waits until all are done.
    #[cfg(feature = "agent")]
    pub(crate) fn open_for_call(dir: &Path, left: Duration) -> Option<Cache> {
        let mut ready = false;
        let wait = cache_wait(left);
        let mut cache = Self::open_waiting(dir, wait, |conn| {
            ready = Self::version(conn)? == SCHEMA_VERSION;
            conn.pragma_update(None, "synchronous", "NORMAL")
        })?;
        cache.ready = ready;
        cache.writer = Some(Writer {
            // The call gives the disk more time to create the tables, which
            // a process that holds the database would use up.
            wait: if ready { BUSY_WAIT } else { wait },
            held: RefCell::default(),
            thread: RefCell::default(),
        });
        Some(cache)
    }

    /// True when the writer has the tables to create.
    #[cfg(feature = "agent")]
    pub(crate) fn is_new(&self) -> bool {
        !self.ready
    }

    fn open_waiting(
        dir: &Path,
        wait: Duration,
        setup: impl FnMut(&Connection) -> rusqlite::Result<()>,
    ) -> Option<Cache> {
        match Self::try_open(dir, wait, setup) {
            Ok(c) => Some(c),
            Err(reason) => {
                eprintln!("riskgrep: cache bypassed: {reason}");
                None
            }
        }
    }

    fn try_open(
        dir: &Path,
        wait: Duration,
        mut setup: impl FnMut(&Connection) -> rusqlite::Result<()>,
    ) -> Result<Cache, String> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        // One stat on the common path (the directory exists); create it only
        // when missing.
        let meta = match std::fs::metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::paths::ensure_private_dir(dir).map_err(|e| format!("directory: {e}"))?;
                std::fs::metadata(dir)
            }
            other => other,
        }
        .map_err(|e| format!("directory: {e}"))?;
        if !meta.is_dir() {
            return Err("directory: not a directory".into());
        }
        if meta.uid() != euid {
            return Err("directory is not owned by the current user".into());
        }
        if meta.mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, Permissions::from_mode(0o700))
                .map_err(|e| format!("directory: {e}"))?;
        }
        let file = dir.join(DB_NAME);
        // Create the file private before SQLite does; the -wal/-shm siblings
        // inherit the main file's mode. An existing private file of ours
        // needs neither an open nor a chmod.
        let private = std::fs::symlink_metadata(&file)
            .is_ok_and(|m| m.file_type().is_file() && m.uid() == euid && m.mode() & 0o077 == 0);
        if !private {
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&file)
                .map_err(|e| format!("database file: {e}"))?;
            std::fs::set_permissions(&file, Permissions::from_mode(0o600))
                .map_err(|e| format!("database file mode: {e}"))?;
        }
        let conn = Connection::open(&file).map_err(|e| format!("open: {e}"))?;
        // Wait for other first-time openers.
        conn.busy_timeout(wait).map_err(|e| format!("open: {e}"))?;
        retry_busy(wait, || setup(&conn)).map_err(|e| format!("schema: {e}"))?;
        Ok(Cache {
            conn,
            file,
            failed: Cell::new(false),
            writer: None,
            ready: true,
        })
    }

    /// Report the first error (one stderr line) and stop using the cache.
    fn warn(&self, what: &str, reason: impl std::fmt::Display) {
        if !self.failed.replace(true) {
            warn(what, reason);
        }
    }

    fn write(&self, row: Write) {
        let done = match &self.writer {
            Some(w) => w.send(row, &self.file).map_err(|e| e.to_string()),
            None => row.run(&self.conn).map(drop).map_err(|e| e.to_string()),
        };
        if let Err(e) = done {
            self.warn("write", e);
        }
    }

    /// True once an error has disabled this handle.
    pub fn is_disabled(&self) -> bool {
        self.failed.get()
    }

    fn version(conn: &Connection) -> rusqlite::Result<i64> {
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
    }

    /// Creates what is missing, which waits for the disk.
    fn init(conn: &Connection) -> rusqlite::Result<()> {
        // Reads the header first, so a non-database file fails here.
        conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        if Self::version(conn)? != SCHEMA_VERSION {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let r = (|| {
                if Self::version(conn)? != SCHEMA_VERSION {
                    conn.execute_batch(
                        "DROP TABLE IF EXISTS stat; DROP TABLE IF EXISTS evidence;
                         CREATE TABLE stat(
                           realpath BLOB NOT NULL, dev INTEGER NOT NULL, ino INTEGER NOT NULL,
                           size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
                           ctime_ns INTEGER NOT NULL, hash BLOB NOT NULL,
                           written_at_ns INTEGER NOT NULL, PRIMARY KEY(realpath));
                         CREATE TABLE evidence(
                           hash BLOB NOT NULL, bundle TEXT NOT NULL, json TEXT NOT NULL,
                           written_at_ns INTEGER NOT NULL, PRIMARY KEY(hash, bundle));",
                    )?;
                    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                }
                Ok(())
            })();
            match r {
                Ok(()) => conn.execute_batch("COMMIT")?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// The content hash recorded for `key`, if the file is unchanged and the
    /// entry is not racy (written within 2 s of the file's mtime).
    pub fn content_hash_for(&self, key: &StatKey, _now: SystemTime) -> Option<[u8; 32]> {
        if self.failed.get() || !self.ready {
            return None;
        }
        let (mtime, ctime) = (
            i64::try_from(key.mtime_ns).ok()?,
            i64::try_from(key.ctime_ns).ok()?,
        );
        let row = self
            .conn
            .query_row(
                "SELECT hash, written_at_ns FROM stat WHERE realpath=?1 AND dev=?2 AND ino=?3
                 AND size=?4 AND mtime_ns=?5 AND ctime_ns=?6",
                params![
                    key.realpath.as_os_str().as_bytes(),
                    key.dev as i64,
                    key.ino as i64,
                    key.size as i64,
                    mtime,
                    ctime
                ],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional();
        let (hash, written) = match row {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                self.warn("read", e);
                return None;
            }
        };
        if i128::from(written) - key.mtime_ns < RACY_WINDOW_NS {
            return None;
        }
        hash.try_into().ok()
    }

    pub fn put_stat(&self, key: &StatKey, hash: [u8; 32], now: SystemTime) {
        if self.failed.get() {
            return;
        }
        let (Ok(mtime), Ok(ctime), Ok(written)) = (
            i64::try_from(key.mtime_ns),
            i64::try_from(key.ctime_ns),
            i64::try_from(ns_since_epoch(now)),
        ) else {
            return;
        };
        self.write(Write::Stat {
            key: key.clone(),
            mtime,
            ctime,
            hash,
            written,
        });
    }

    /// Cached evidence for (`hash`, `bundle`); `None` on a miss or an
    /// unreadable row.
    pub fn evidence(&self, hash: [u8; 32], bundle: &str) -> Option<Vec<Evidence>> {
        self.entry(hash, bundle).map(|e| e.evidence)
    }

    /// The cached result for (`hash`, `bundle`); `None` on a miss or an
    /// unreadable row.
    pub fn entry(&self, hash: [u8; 32], bundle: &str) -> Option<Entry> {
        if self.failed.get() || !self.ready {
            return None;
        }
        let json: String = match self
            .conn
            .query_row(
                "SELECT json FROM evidence WHERE hash=?1 AND bundle=?2",
                params![&hash[..], bundle],
                |r| r.get(0),
            )
            .optional()
        {
            Ok(Some(j)) => j,
            Ok(None) => return None,
            Err(e) => {
                self.warn("read", e);
                return None;
            }
        };
        let row: Row = match serde_json::from_str(&json) {
            Ok(r) => r,
            Err(_) => {
                self.warn("read", "stored evidence is unreadable");
                return None;
            }
        };
        let container = row.container;
        let path_allowlisted = row.path_allowlisted;
        row.evidence
            .into_iter()
            .map(|c| {
                let fps = c
                    .fingerprints
                    .iter()
                    .map(|h| unhex(h))
                    .collect::<Option<Vec<_>>>()?;
                let mut e = c.evidence;
                e.fingerprints = fps;
                Some(e)
            })
            .collect::<Option<Vec<_>>>()
            .or_else(|| {
                self.warn("read", "stored fingerprints are unreadable");
                None
            })
            .map(|evidence| Entry {
                evidence,
                container,
                path_allowlisted,
            })
    }

    pub fn put_evidence(&self, hash: [u8; 32], bundle: &str, ev: &[Evidence]) {
        self.put_evidence_at(hash, bundle, ev, SystemTime::now());
    }

    /// [`Cache::put_evidence`] recording `now` as the time the row was
    /// written. The time is set only here, on a miss; a cache hit never
    /// writes, so the Claude Code hook's cached-read path stays read-only.
    pub fn put_evidence_at(&self, hash: [u8; 32], bundle: &str, ev: &[Evidence], now: SystemTime) {
        self.put_entry_at(hash, bundle, ev, None, false, now);
    }

    /// [`Cache::put_evidence`] with a container's member counts (for a
    /// container read whole) and whether a path allowlist applied.
    pub fn put_entry(
        &self,
        hash: [u8; 32],
        bundle: &str,
        ev: &[Evidence],
        container: Option<&ContainerRow>,
        path_allowlisted: bool,
    ) {
        self.put_entry_at(
            hash,
            bundle,
            ev,
            container,
            path_allowlisted,
            SystemTime::now(),
        );
    }

    fn put_entry_at(
        &self,
        hash: [u8; 32],
        bundle: &str,
        ev: &[Evidence],
        container: Option<&ContainerRow>,
        path_allowlisted: bool,
        now: SystemTime,
    ) {
        if self.failed.get() {
            return;
        }
        let Ok(written) = i64::try_from(ns_since_epoch(now)) else {
            return;
        };
        let row = Row {
            evidence: ev
                .iter()
                .map(|e| CachedEvidence {
                    fingerprints: e.fingerprints.iter().map(hex).collect(),
                    evidence: e.clone(),
                })
                .collect(),
            container: container.cloned(),
            path_allowlisted,
        };
        let json = match serde_json::to_string(&row) {
            Ok(j) => j,
            Err(_) => {
                self.warn("write", "evidence could not be encoded");
                return;
            }
        };
        self.write(Write::Evidence {
            hash,
            bundle: bundle.to_string(),
            json,
            written,
        });
    }

    /// Open an existing database for pruning; `None` when there is no
    /// database file (nothing is created) or it cannot be opened.
    pub fn open_existing(dir: &Path) -> Option<Cache> {
        std::fs::symlink_metadata(dir.join(DB_NAME))
            .is_ok_and(|m| m.file_type().is_file())
            .then(|| Self::open(dir))
            .flatten()
    }

    /// True when the database in `dir` exists with the schema this version
    /// uses. Opens without the schema reset [`Cache::open`] performs, so a
    /// dry run can ask without rebuilding a database from another version.
    pub fn schema_matches(dir: &Path) -> bool {
        let file = dir.join(DB_NAME);
        std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_file())
            && Connection::open(&file)
                .and_then(|c| c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)))
                .is_ok_and(|v| v == SCHEMA_VERSION)
    }

    /// Size on disk of the database and its write-ahead log.
    pub fn file_bytes(&self) -> u64 {
        let wal = {
            let mut w = self.file.as_os_str().to_owned();
            w.push("-wal");
            PathBuf::from(w)
        };
        [self.file.as_path(), wal.as_path()]
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .sum()
    }

    /// Remove rows the cache no longer needs; see [`DbPruneOptions`]. With
    /// `dry_run` every step runs inside a transaction that is rolled back, so
    /// the counts match a real run and nothing changes. A row that goes only
    /// costs a rescan; no score depends on a row being present.
    pub fn prune(&self, o: &DbPruneOptions<'_>, now: SystemTime) -> Result<DbPrune, String> {
        let sql = |e: rusqlite::Error| {
            if is_busy(&e) {
                PRUNE_BUSY.to_string()
            } else {
                format!("prune: {e}")
            }
        };
        let mut r = DbPrune {
            bytes_before: self.file_bytes(),
            ..DbPrune::default()
        };
        let cutoff =
            i64::try_from(ns_since_epoch(now) - o.max_age.as_nanos() as i128).unwrap_or(i64::MIN);
        let doomed = self.stat_doomed(cutoff)?;
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(sql)?;
        let stepped = self.prune_steps(o, now, &doomed, &mut r);
        let end = if o.dry_run || stepped.is_err() {
            "ROLLBACK"
        } else {
            "COMMIT"
        };
        let ended = self.conn.execute_batch(end).map_err(sql);
        stepped?;
        ended?;
        if o.dry_run {
            return Ok(r);
        }
        let max = i64::try_from(o.max_bytes).unwrap_or(i64::MAX);
        // Deleting leaves free pages inside the file; only VACUUM returns
        // them, so the size cap is judged on the real file after one. When it
        // is still over, remove the oldest rows by the real size and repeat.
        let mut vacuumed = false;
        if r.removed() > 0 {
            self.vacuum().map_err(sql)?;
            vacuumed = true;
        }
        for pass in 0..SIZE_PASSES {
            r.bytes_after = self.file_bytes();
            if i64::try_from(r.bytes_after).unwrap_or(i64::MAX) <= max {
                break;
            }
            if !vacuumed {
                self.vacuum().map_err(sql)?;
                vacuumed = true;
                r.bytes_after = self.file_bytes();
                if i64::try_from(r.bytes_after).unwrap_or(i64::MAX) <= max {
                    break;
                }
            }
            if pass + 1 == SIZE_PASSES {
                break;
            }
            self.conn.execute_batch("BEGIN IMMEDIATE").map_err(sql)?;
            let shrunk = self.shrink(
                i64::try_from(r.bytes_after).unwrap_or(i64::MAX),
                max,
                &mut r,
            );
            let end = if shrunk.is_ok() { "COMMIT" } else { "ROLLBACK" };
            self.conn.execute_batch(end).map_err(sql)?;
            shrunk.map_err(sql)?;
            self.vacuum().map_err(sql)?;
        }
        r.bytes_after = self.file_bytes();
        (r.evidence_rows, r.stat_rows) = self.row_counts().map_err(sql)?;
        Ok(r)
    }

    /// Rewrite the database file without its free pages and empty the
    /// write-ahead log.
    fn vacuum(&self) -> rusqlite::Result<()> {
        self.conn.execute_batch("VACUUM")?;
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
    }

    fn row_counts(&self) -> rusqlite::Result<(u64, u64)> {
        let n = |t: &str| {
            self.conn
                .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|n| n as u64)
        };
        Ok((n("evidence")?, n("stat")?))
    }

    /// Approximate bytes held by the rows of both tables (payload plus a
    /// fixed per-row overhead), used to scale the file size to a smaller
    /// row set before VACUUM can show the real figure.
    fn row_bytes(&self) -> rusqlite::Result<i64> {
        self.conn.query_row(
            "SELECT (SELECT COALESCE(SUM(length(json) + length(hash) + length(bundle) + 24), 0) FROM evidence)
                  + (SELECT COALESCE(SUM(length(realpath) + length(hash) + 64), 0) FROM stat)",
            [],
            |r| r.get(0),
        )
    }

    fn used_bytes(&self) -> rusqlite::Result<i64> {
        let pragma = |p: &str| {
            self.conn
                .query_row(&format!("PRAGMA {p}"), [], |r| r.get::<_, i64>(0))
        };
        Ok((pragma("page_count")? - pragma("freelist_count")?) * pragma("page_size")?)
    }

    /// The `stat` rows to remove as `(rowid, written_at_ns, aged)`: older than
    /// `cutoff`, or (not aged) for a path that no longer exists. Any error but
    /// "not found" (permissions, a slow mount) keeps the row. Runs outside the
    /// write transaction: a slow file system must not hold the lock that
    /// other scans write under.
    fn stat_doomed(&self, cutoff: i64) -> Result<Vec<(i64, i64, bool)>, String> {
        let sql = |e: rusqlite::Error| format!("prune: {e}");
        let mut st = self
            .conn
            .prepare("SELECT rowid, realpath, written_at_ns FROM stat")
            .map_err(sql)?;
        let rows = st
            .query_map([], |row| {
                // A path is a blob; a malformed row of another type reads as
                // an empty path, which does not exist.
                let path = match row.get_ref(1)? {
                    rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => {
                        b.to_vec()
                    }
                    _ => Vec::new(),
                };
                Ok((row.get::<_, i64>(0)?, path, row.get::<_, i64>(2)?))
            })
            .map_err(sql)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, path, written) = row.map_err(sql)?;
            if written < cutoff {
                out.push((id, written, true));
                continue;
            }
            let path = Path::new(std::ffi::OsStr::from_bytes(&path));
            if std::fs::symlink_metadata(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                out.push((id, written, false));
            }
        }
        Ok(out)
    }

    fn prune_steps(
        &self,
        o: &DbPruneOptions<'_>,
        now: SystemTime,
        doomed: &[(i64, i64, bool)],
        r: &mut DbPrune,
    ) -> Result<(), String> {
        let sql = |e: rusqlite::Error| format!("prune: {e}");
        let cutoff =
            i64::try_from(ns_since_epoch(now) - o.max_age.as_nanos() as i128).unwrap_or(i64::MIN);
        // Only the dry-run estimate of the size cap needs these.
        let (used, rows_before) = if o.dry_run {
            (
                self.used_bytes().map_err(sql)?,
                self.row_bytes().map_err(sql)?,
            )
        } else {
            (0, 0)
        };

        // Rows written under a bundle key that has no bundle.
        let keys: Vec<String> = {
            let mut st = self
                .conn
                .prepare("SELECT DISTINCT substr(bundle, 1, instr(bundle || ':', ':') - 1) FROM evidence")
                .map_err(sql)?;
            let rows = st
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sql)?;
            rows.collect::<rusqlite::Result<_>>().map_err(sql)?
        };
        for k in keys.iter().filter(|k| !o.live_keys.contains(*k)) {
            r.evidence_stranded += self
                .conn
                .execute(
                    "DELETE FROM evidence WHERE substr(bundle, 1, instr(bundle || ':', ':') - 1) = ?1",
                    params![k],
                )
                .map_err(sql)? as u64;
        }
        r.evidence_aged += self
            .conn
            .execute(
                "DELETE FROM evidence WHERE written_at_ns < ?1",
                params![cutoff],
            )
            .map_err(sql)? as u64;

        // Paths that were not written recently, or that no longer exist
        // (decided before the transaction, see [`Cache::stat_doomed`]).
        let mut del = self
            .conn
            .prepare("DELETE FROM stat WHERE rowid = ?1 AND written_at_ns = ?2")
            .map_err(sql)?;
        for &(id, written, aged) in doomed {
            // A row replaced since it was read has a new rowid and stays.
            if del.execute(params![id, written]).map_err(sql)? > 0 {
                if aged {
                    r.stat_aged += 1;
                } else {
                    r.stat_missing += 1;
                }
            }
        }
        drop(del);

        // A dry run estimates the size cap from the file size scaled to the
        // rows that remain. A real run judges the cap on the file after VACUUM
        // instead (see [`Cache::prune`]), which a dry run cannot do.
        if o.dry_run {
            let rows_now = self.row_bytes().map_err(sql)?;
            let estimate = if rows_before > 0 {
                (used as f64 * rows_now as f64 / rows_before as f64) as i64
            } else {
                used
            };
            let max = i64::try_from(o.max_bytes).unwrap_or(i64::MAX);
            let after = self.shrink(estimate, max, r).map_err(sql)?;
            r.bytes_after = u64::try_from(after).unwrap_or(0);
        }
        (r.evidence_rows, r.stat_rows) = self.row_counts().map_err(sql)?;
        Ok(())
    }

    /// Delete the oldest rows so a file of `current` bytes shrinks to about
    /// 90 % of `max`. Returns the estimated size afterwards.
    fn shrink(&self, current: i64, max: i64, r: &mut DbPrune) -> rusqlite::Result<i64> {
        if current <= max || current <= 0 {
            return Ok(current);
        }
        let keep = (max as f64 * SIZE_TARGET / current as f64).clamp(0.0, 1.0);
        for (table, counter) in [
            ("evidence", &mut r.evidence_size),
            ("stat", &mut r.stat_size),
        ] {
            let n: i64 =
                self.conn
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
            let drop = n - (n as f64 * keep).floor() as i64;
            if drop > 0 {
                *counter += self.conn.execute(
                    &format!(
                        "DELETE FROM {table} WHERE rowid IN
                         (SELECT rowid FROM {table} ORDER BY written_at_ns ASC LIMIT ?1)"
                    ),
                    params![drop],
                )? as u64;
            }
        }
        Ok((current as f64 * keep) as i64)
    }
}

/// The error [`Cache::prune`] returns when another process holds the
/// database; the caller decides whether that is worth reporting.
pub const PRUNE_BUSY: &str = "prune: the database is in use by another process";

/// Passes [`Cache::prune`] may make to bring the file under its size cap.
const SIZE_PASSES: u32 = 3;
/// Fraction of the size cap a pass aims for, so the cap is not hit again by
/// the next few scans.
const SIZE_TARGET: f64 = 0.9;

/// Inputs to [`Cache::prune`].
pub struct DbPruneOptions<'a> {
    /// Bundle keys that have a bundle (or are in use); `evidence` rows
    /// written under any other key are removed.
    pub live_keys: &'a BTreeSet<String>,
    /// Rows written longer ago than this are removed.
    pub max_age: Duration,
    /// Target ceiling for the database file after VACUUM.
    pub max_bytes: u64,
    pub dry_run: bool,
}

/// What [`Cache::prune`] removed (or, in a dry run, would remove).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct DbPrune {
    pub evidence_stranded: u64,
    pub evidence_aged: u64,
    pub evidence_size: u64,
    pub stat_missing: u64,
    pub stat_aged: u64,
    pub stat_size: u64,
    /// Rows left in each table. In a dry run, the count after the deletes.
    pub evidence_rows: u64,
    pub stat_rows: u64,
    /// Database plus write-ahead log, before and after. In a dry run the
    /// second is an estimate scaled from the rows that would remain.
    pub bytes_before: u64,
    pub bytes_after: u64,
}

impl DbPrune {
    pub fn removed(&self) -> u64 {
        self.evidence_stranded
            + self.evidence_aged
            + self.evidence_size
            + self.stat_missing
            + self.stat_aged
            + self.stat_size
    }
}
