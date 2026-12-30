//! Reading the documents of one call on a second thread.
//!
//! A document can take all the time it gets, so the thread that scans gives
//! each one half of what is left, in the order of the call: the first ones can
//! take long, and after a few that never end there is nothing left for the
//! next. Time taken from the first ones instead would cost what is found in
//! them today. So a second thread reads the documents from the last one on,
//! gives each an equal share of the time, and scans what it read. The first
//! thread skips what the second has done whole, and reads a document that was
//! cut short again if it has more time for it.

use super::*;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender};
use std::thread::{Scope, ScopedJoinHandle};

/// The least a document gets is the time of all divided by this: less may not
/// be enough to start the reader. Of more documents than this that never end,
/// the first in the call are left to the other thread.
const SHARES: u32 = 32;

/// A document to be read ahead, as it was looked at, by its place among the
/// files that wait.
pub(super) struct Doc {
    pub(super) at: usize,
    pub(super) p: Pending,
}

/// One that was read and scanned.
pub(super) struct Read {
    pub(super) at: usize,
    pub(super) started: Started,
    /// How long the reading could take.
    pub(super) turn: Duration,
}

/// What the two threads tell each other.
#[derive(Default)]
pub(super) struct Shared {
    /// The place that the first thread has come to. It has done those before.
    reached: AtomicUsize,
    /// The bytes of the texts that the first thread has not taken yet.
    held: AtomicU64,
}

impl Shared {
    /// The first thread has come to the file at `at`. It has at least as much
    /// time for it as the second would have from now on.
    pub(super) fn reaches(&self, at: usize) {
        self.reached.store(at, Relaxed);
    }

    /// The next document read ahead, waited for until `until`.
    pub(super) fn next(&self, rx: &Receiver<Read>, until: Option<Instant>) -> Option<Read> {
        let read = match until {
            None => rx.try_recv().ok()?,
            Some(until) => rx
                .recv_timeout(until.saturating_duration_since(clock::now()))
                .ok()?,
        };
        self.held.fetch_sub(held(&read.started), Relaxed);
        Some(read)
    }

    fn send(&self, tx: &Sender<Read>, read: Read) -> bool {
        self.held.fetch_add(held(&read.started), Relaxed);
        tx.send(read).is_ok()
    }
}

fn held(s: &Started) -> u64 {
    let members = s.p.container.iter().flat_map(|w| &w.extracted.members);
    members.map(|m| m.content.bytes.len() as u64).sum()
}

/// Start the thread that does `work` ahead, with the stack of the one that
/// scans the rest.
pub(super) fn start<'s, 'e>(
    scope: &'s Scope<'s, 'e>,
    work: impl FnOnce() + Send + 's,
) -> io::Result<ScopedJoinHandle<'s, ()>> {
    std::thread::Builder::new()
        .name("riskgrep-ahead".into())
        .stack_size(WORKER_STACK)
        .spawn_scoped(scope, work)
}

/// Read and scan `docs` from the last one on until `end`. One that could not be
/// read the way it was looked at is left to the first thread, which looks again.
pub(super) fn read_all(
    mut docs: Vec<Doc>,
    texts: Texts,
    end: Instant,
    shared: &Shared,
    tx: Sender<Read>,
) {
    let left = || end.saturating_duration_since(clock::now());
    let all = left();
    let mut scanner = new_scanner(texts.engine, texts.cfg);
    loop {
        // The first thread takes what is read when it is between documents.
        while shared.held.load(Relaxed) > HELD_MAX && !left().is_zero() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let reached = shared.reached.load(Relaxed);
        docs.retain(|d| d.at > reached);
        let (left, others) = (left(), docs.len() as u32);
        let Some(Doc { at, p }) = docs.pop().filter(|_| !left.is_zero()) else {
            return;
        };
        let turn = share(left, all, others, texts.cfg.limits.time_budget);
        match contained(|| read(p, texts, &mut scanner, turn)) {
            Some(Some(started)) => {
                if !shared.send(&tx, Read { at, started, turn }) {
                    return;
                }
            }
            Some(None) => {}
            None => scanner = new_scanner(texts.engine, texts.cfg),
        }
    }
}

/// How long one of `docs` documents may take of the time `left`, of which there
/// was `all` in the beginning. At most half of what a target has, as in
/// `Pdf::extract`.
pub(super) fn share(left: Duration, all: Duration, docs: u32, budget: Duration) -> Duration {
    let least = all / SHARES;
    (left / docs).max(least).min(left.min(budget) / 2)
}

/// Read one document within `turn`, and scan it in as much time again, as
/// [`RiskGrep::work`] does.
fn read<'e>(
    mut p: Pending,
    texts: Texts<'_, 'e>,
    scanner: &mut yara_x::Scanner<'e>,
    turn: Duration,
) -> Option<Started> {
    let limits = &texts.cfg.limits;
    let behind = p.behind.take()?;
    let Bytes::At(path) = &behind.bytes else {
        return None;
    };
    let (key, _) = p.stat.as_ref()?;
    let same =
        |md: io::Result<fs::Metadata>| md.is_ok_and(|md| StatKey::from_metadata(path, &md) == *key);
    let (file, size) = open_regular(path).ok()?;
    if !same(file.metadata()) {
        return None;
    }
    let whole = match size <= CONTAINER_HASH_MAX {
        true => Some(file.range(0, size).ok()?),
        false => None,
    };
    let source: &dyn Source = match &whole {
        Some(b) => &b.as_slice(),
        None => &file,
    };
    let deadline = clock::now() + turn * 2;
    announce(Stage::Archive, &p.target);
    let (ext, name) = (behind.ext, &behind.name);
    let extracted = container::extract_first(ext, name, source, size, false, limits, deadline);
    if let Some(hook) = AFTER_READ.get() {
        hook(path);
    }
    let stable = same(fs::metadata(path));
    p.hash = whole.as_deref().map(|b| *blake3::hash(b).as_bytes());
    p.stat = p.stat.filter(|_| stable);
    // What is left until the deadline is what the scans may take.
    let budget = limits.time_budget.min(BUDGET_MAX);
    let spent = budget.saturating_sub(deadline.saturating_duration_since(clock::now()));
    p.container = Some(Box::new(Walked { extracted, spent }));
    Some(texts.start(scanner, p, Some(deadline)))
}
