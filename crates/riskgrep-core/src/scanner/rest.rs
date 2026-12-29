//! What is left to do for the targets of one call once each of them is scanned
//! as stored ([`RiskGrep::rest`]).

use super::ahead::{self, Doc, Shared};
use super::*;

const SLOW: Work = Work::Read(Late::Slow);

/// The rest of one call.
pub(super) struct Rest<'e, 't> {
    pub(super) g: &'e RiskGrep,
    pub(super) engine: Option<(&'e Engine, yara_x::Scanner<'e>)>,
    pub(super) targets: &'t mut [TargetReport],
    pub(super) tell: &'t mut dyn FnMut(Progress) -> Instant,
}

/// What a step has read of a container.
#[derive(Clone, Copy)]
struct Got {
    /// Members scanned.
    members: usize,
    /// Set for a document of which there can be more.
    cut: Option<Unfinished>,
}

impl Got {
    fn of(s: &Started) -> Got {
        let late = |t: &Text| match t {
            Text::Stored { text, .. } => text.unchecked().then_some(Unfinished::Time),
            Text::Failed(cause) => Unfinished::of(cause),
        };
        let read =
            s.p.container
                .as_ref()
                .and_then(|c| c.extracted.unfinished());
        let scanned = |t: &&Text| matches!(t, Text::Stored { .. });
        Got {
            members: s.members.iter().filter(scanned).count(),
            cut: read.or_else(|| s.members.iter().find_map(late)),
        }
    }
}

/// What one thread got of a document that the other can have a turn at.
struct Had {
    /// To read it again; `None` when it was the first thread's turn, which is
    /// the last one.
    job: Option<Job>,
    /// How long it could take; zero when reading it failed or the caches have
    /// it, so that any other turn is worth more.
    turn: Duration,
    got: Got,
}

/// The documents of a call that a second thread reads.
pub(super) struct Documents(Vec<Doc>);

impl Documents {
    /// The documents among `waiting` that come after another, or after an
    /// archive with one: those that a slow one can hold up. `None` when there
    /// are none, or when the machine has one processor, where a second reader
    /// would take its time from the first.
    pub(super) fn of(waiting: &mut [(usize, Waiting)]) -> Option<Documents> {
        let slow = |w: &Waiting| match w {
            Waiting::Job(_, kind, _) => *kind == Late::Slow,
            Waiting::Started(s) => s.has(SLOW),
            Waiting::No => false,
        };
        let first = waiting.iter().position(|(_, w)| slow(w))?;
        let mut docs = Vec::new();
        for (at, (_, w)) in waiting.iter_mut().enumerate().skip(first + 1) {
            let Waiting::Job(_, Late::Slow, pending) = w else {
                continue;
            };
            if let Some(p) = pending.take() {
                docs.push(Doc { at, p: *p });
            }
        }
        let parallel = || std::thread::available_parallelism().is_ok_and(|n| n.get() > 1);
        (!docs.is_empty() && parallel()).then_some(Documents(docs))
    }
}

impl Rest<'_, '_> {
    /// Do `work` for the target at `at`, if it has any of that kind.
    pub(super) fn step(&mut self, at: usize, w: &mut Waiting, work: Work, until: Instant) {
        if let Some((target, _)) = self.read(w, work, until) {
            self.tell(at, target);
        }
    }

    /// [`Rest::step`], with the result to tell and what it read; `None` when
    /// there was nothing to do.
    fn read(
        &mut self,
        w: &mut Waiting,
        work: Work,
        until: Instant,
    ) -> Option<(Option<TargetReport>, Got)> {
        let g = self.g;
        let begun = match std::mem::replace(w, Waiting::No) {
            Waiting::Job(job, kind, _) if work == Work::Read(kind) => {
                match (g.prepare(job, false), &mut self.engine) {
                    (Step::Done(raw), _) => Err(raw),
                    (Step::Wait(..), _) => return None,
                    (Step::Scan(p), None) => Err(g.finish(None, *p)),
                    (Step::Scan(p), Some((engine, scanner))) => g
                        .begin(engine, scanner, *p, Some(until))
                        .map(|(started, _)| Box::new(started)),
                }
            }
            Waiting::Started(started) if started.has(work) => Ok(started),
            other => {
                *w = other;
                return None;
            }
        };
        let report = |raw| g.finalize_one(raw);
        let (target, got) = match (begun, &mut self.engine) {
            (Ok(mut s), Some((engine, scanner))) => {
                let t = g.go_on(engine, scanner, &mut s, work, Some(until), report);
                let got = Got::of(&s);
                if s.waits() {
                    *w = Waiting::Started(s);
                }
                (t, got)
            }
            (Ok(_), None) => return None,
            (Err(raw), _) => {
                // What the caches had, or nothing.
                let whole = matches!(raw.status, TargetStatus::Scanned);
                let cut = (!whole).then_some(Unfinished::Failed);
                (contained(|| report(raw)), Got { members: 0, cut })
            }
        };
        Some((target, got))
    }

    /// `None` for a target whose result could not be settled.
    fn tell(&mut self, at: usize, target: Option<TargetReport>) {
        match target {
            Some(target) => self.targets[at] = target,
            None => note_panic(&mut self.targets[at].status),
        }
        let target = Box::new(self.targets[at].clone());
        (self.tell)(Progress::Viewed(at, target));
    }

    /// Read the documents that `waiting` holds and scan them, with a second
    /// thread that does so `ahead` (see [`super::ahead`]). That one leaves a
    /// twentieth of the time for what else there is to do with them. The first
    /// one only settles what the second found, which takes little of the time
    /// it has for its own turns.
    pub(super) fn documents(
        &mut self,
        waiting: &mut [(usize, Waiting)],
        Documents(docs): Documents,
        until: Instant,
    ) {
        let Some((engine, _)) = &self.engine else {
            return;
        };
        let texts = self.g.texts(engine);
        let end = until - until.saturating_duration_since(clock::now()) / 20;
        let shared = &Shared::default();
        let (tx, rx) = mpsc::channel();
        let mut had = HashMap::new();
        std::thread::scope(|scope| {
            // Without the thread the documents are read in their order alone.
            let _ = std::thread::Builder::new()
                .name("riskgrep-ahead".into())
                .spawn_scoped(scope, move || ahead::read_all(docs, texts, end, shared, tx));
            for at in 0..waiting.len() {
                shared.reaches(at);
                while let Some(read) = shared.next(&rx, None) {
                    self.take(waiting, &mut had, read);
                }
                if clock::now() >= until {
                    break;
                }
                self.document(at, waiting, &mut had, until);
            }
            while let Some(read) = shared.next(&rx, Some(until)) {
                self.take(waiting, &mut had, read);
            }
        });
    }

    /// Read what is slow in the file at `at` of `waiting`.
    fn document(
        &mut self,
        at: usize,
        waiting: &mut [(usize, Waiting)],
        had: &mut HashMap<usize, Had>,
        until: Instant,
    ) {
        let (target, w) = &mut waiting[at];
        if matches!(w, Waiting::Started(s) if s.has(SLOW)) {
            self.step(*target, w, SLOW, until);
            return;
        }
        // As in `Pdf::extract`: half of the time that `RiskGrep::work` gives.
        let left = until.saturating_duration_since(clock::now());
        let turn = left.min(self.g.cfg.limits.time_budget) / 2;
        let mut before = None;
        if let Some(Had { job, turn: t, got }) = had.remove(&at) {
            let Some(job) = job.filter(|_| t <= turn) else {
                return;
            };
            let w = std::mem::replace(w, Waiting::Job(job, Late::Slow, None));
            before = Some((got, w));
        }
        if !matches!(w, Waiting::Job(_, Late::Slow, _)) {
            return;
        }
        let Some((report, mut got)) = self.read(w, SLOW, until) else {
            return;
        };
        match before {
            // Another turn can give less: on a machine that is busier now, or
            // of a file that is gone.
            Some((first, before)) if got.cut.is_some() && got.members < first.members => {
                *w = before;
                got = first;
            }
            _ => self.tell(*target, report),
        }
        let job = None;
        had.insert(at, Had { job, turn, got });
    }

    /// Settle what the second thread gave, unless the first has more.
    fn take(
        &mut self,
        waiting: &mut [(usize, Waiting)],
        had: &mut HashMap<usize, Had>,
        ahead::Read { at, started, turn }: ahead::Read,
    ) {
        let got = Got::of(&started);
        let less = |had: &Had| {
            had.got.cut.is_none() || got.cut.is_some() && got.members <= had.got.members
        };
        if had.get(&at).is_some_and(less) {
            return;
        }
        let (target, w) = &mut waiting[at];
        // Not settled, it is left as it was.
        let g = self.g;
        let Some(report) = contained(|| g.finalize_one(g.settle(&started))) else {
            return;
        };
        let cached = got.cut.is_some() && g.has_cached(&started.p);
        let next = match started.waits() {
            true => Waiting::Started(Box::new(started)),
            false => Waiting::No,
        };
        if let (Waiting::Job(job, ..), Some(why)) = (std::mem::replace(w, next), got.cut) {
            let job = Some(job);
            let turn = match why {
                Unfinished::Time if !cached => turn,
                _ => Duration::ZERO,
            };
            had.insert(at, Had { job, turn, got });
        }
        self.tell(*target, Some(report));
    }
}
