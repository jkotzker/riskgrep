//! The clock that scans are measured by. In unit tests it can be one that
//! moves only by what a test says each scan takes, so that a test of a time
//! budget gives the same result on any machine.

#[cfg(not(test))]
pub(crate) use real::*;
#[cfg(test)]
pub(crate) use simulated::*;

#[cfg(not(test))]
mod real {
    use std::time::Instant;

    pub(crate) fn now() -> Instant {
        Instant::now()
    }

    /// A scan of `path` begins: of its view ([`crate::text_view`]) or of the
    /// text as stored.
    pub(crate) fn scan_begins(_path: &str, _view: bool) {}
}

#[cfg(test)]
mod simulated {
    use std::cell::RefCell;
    use std::time::{Duration, Instant};

    /// What a scan takes, by its path and whether it is of a view.
    type Cost = fn(&str, bool) -> Duration;

    struct Clock {
        now: Instant,
        cost: Cost,
        scans: Vec<(String, bool)>,
    }

    thread_local! {
        static CLOCK: RefCell<Option<Clock>> = const { RefCell::new(None) };
    }

    /// The simulated time when this thread runs [`with_cost`], else the real.
    pub(crate) fn now() -> Instant {
        CLOCK.with_borrow(|c| c.as_ref().map_or_else(Instant::now, |c| c.now))
    }

    /// Counts the whole of the scan as soon as it begins, so whatever looks
    /// at the clock during the scan sees when it would have ended.
    pub(crate) fn scan_begins(path: &str, view: bool) {
        CLOCK.with_borrow_mut(|c| {
            if let Some(c) = c {
                c.now += (c.cost)(path, view);
                c.scans.push((path.to_string(), view));
            }
        });
    }

    /// Runs `f` with a clock on this thread that only scans move, and
    /// returns with its result every scan in the order they began.
    pub(crate) fn with_cost<T>(cost: Cost, f: impl FnOnce() -> T) -> (T, Vec<(String, bool)>) {
        CLOCK.set(Some(Clock {
            now: Instant::now(),
            cost,
            scans: Vec::new(),
        }));
        let out = f();
        (out, CLOCK.take().expect("set above").scans)
    }
}
