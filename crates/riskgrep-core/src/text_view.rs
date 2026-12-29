//! Text with invisible or typographic characters in it. Copying from rich
//! text, a word processor, or HTML can put a soft hyphen inside a key, turn
//! `-` into a dash, or a space into a no-break space, and no rule matches
//! what is left. Text holding any of these characters is scanned twice: as
//! stored, and as a normalized [`View`] without them, whose findings are
//! placed back on the bytes as stored.
//!
//! Both texts are scanned because each gives findings the other does not.
//! An invisible character between a word and a key separates them for a rule
//! that needs a word boundary; the view joins them. [`merge`] keeps every
//! finding of the stored text and adds what only the view gives.

use crate::clock;
use crate::engine::{Engine, Scan, ScanError, UNCHECKED};
use crate::model::{Evidence, Location, TargetStatus};
use crate::scanner::{announce, Stage, PANICKED};
use std::cell::Cell;
use std::time::{Duration, Instant};

/// The character at the start of `b`, when the view changes it: its length
/// in bytes, and the byte standing for it (`None`: nothing does).
///
/// - Dropped: soft hyphen (U+00AD), zero-width space, non-joiner, and joiner
///   (U+200B to U+200D), word joiner (U+2060), byte-order mark (U+FEFF).
/// - Read as `-`: hyphens and dashes (U+2010 to U+2015), minus sign (U+2212).
/// - Read as a space: no-break spaces (U+00A0, U+202F).
fn changed(b: &[u8]) -> Option<(usize, Option<u8>)> {
    Some(match *b {
        [0xC2, 0xAD, ..] => (2, None),
        [0xC2, 0xA0, ..] => (2, Some(b' ')),
        [0xE2, 0x80, 0x8B..=0x8D, ..] | [0xE2, 0x81, 0xA0, ..] | [0xEF, 0xBB, 0xBF, ..] => {
            (3, None)
        }
        [0xE2, 0x80, 0x90..=0x95, ..] | [0xE2, 0x88, 0x92, ..] => (3, Some(b'-')),
        [0xE2, 0x80, 0xAF, ..] => (3, Some(b' ')),
        _ => return None,
    })
}

/// The offset of the first character at or after `from` that the view
/// changes. Only three bytes start one, so text without them, in most scripts,
/// is stepped over a block at a time.
fn next_change(text: &[u8], from: usize) -> Option<usize> {
    const BLOCK: usize = 64;
    let mut at = from;
    while at < text.len() {
        let end = text.len().min(at + BLOCK);
        let block = &text[at..end];
        // The second test has no early exit and works on bytes, so that it
        // compiles to vector instructions.
        let any = |b: u8| u8::from(b == 0xC2) | u8::from(b == 0xE2) | u8::from(b == 0xEF);
        if !block.is_ascii() && block.iter().fold(0, |a, &b| a | any(b)) != 0 {
            let found = (at..end).find(|&i| any(text[i]) != 0 && changed(&text[i..]).is_some());
            if found.is_some() {
                return found;
            }
        }
        at = end;
    }
    None
}

/// The offset of the first character of `text` that its view changes. A
/// byte-order mark at the very start is not inside the text and stays.
fn first_change(text: &[u8]) -> Option<usize> {
    let start = if text.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    next_change(text, start)
}

/// One changed character.
#[derive(Debug, Clone, Copy)]
struct Change {
    /// Offset in the view of what stands for it, or of what follows it.
    view: usize,
    /// Bytes standing for it: 0 or 1.
    kept: usize,
    /// Its offset and length in the text as stored.
    stored: usize,
    len: usize,
}

/// Text without its invisible characters, and with `-` and a space for the
/// typographic forms of them.
#[derive(Debug)]
struct View {
    text: Vec<u8>,
    /// In order.
    changes: Vec<Change>,
}

impl View {
    /// The view of `text`, or `None` when it would be the same text.
    fn of(text: &[u8]) -> Option<View> {
        let mut next = first_change(text)?;
        let mut v = View {
            text: Vec::with_capacity(text.len()),
            changes: Vec::new(),
        };
        let mut at = 0;
        loop {
            v.text.extend_from_slice(&text[at..next]);
            let (len, stands) = changed(&text[next..]).expect("found by next_change");
            v.changes.push(Change {
                view: v.text.len(),
                kept: usize::from(stands.is_some()),
                stored: next,
                len,
            });
            v.text.extend(stands);
            at = next + len;
            match next_change(text, at) {
                Some(n) => next = n,
                None => break,
            }
        }
        v.text.extend_from_slice(&text[at..]);
        Some(v)
    }

    /// The bytes as stored of the view's byte at `i`: its start and end.
    fn stored_byte(&self, i: usize) -> (usize, usize) {
        match self.changes.partition_point(|c| c.view <= i).checked_sub(1) {
            None => (i, i + 1),
            Some(k) => {
                let c = self.changes[k];
                if i < c.view + c.kept {
                    (c.stored, c.stored + c.len)
                } else {
                    let s = c.stored + c.len + (i - c.view - c.kept);
                    (s, s + 1)
                }
            }
        }
    }

    /// Move a location from the view to the text as stored: from its first
    /// byte to its last, with every dropped character between them. Lines
    /// are the same in both, since no line feed is ever changed.
    fn place(&self, l: &mut Location) {
        if l.start < l.end {
            let end = self.stored_byte(l.end as usize - 1).1;
            l.start = self.stored_byte(l.start as usize).0 as u64;
            l.end = end as u64;
        }
    }
}

/// What [`Scan::not_read`] says first when the view was not scanned.
pub(crate) const NOT_SCANNED: &str =
    "text without its invisible and typographic characters not scanned";

/// Why a view was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    Timeout,
    Failed,
    Panic,
}

/// Whether the lines of a text's findings are those of the whole text, given
/// what of it was not read: it was read whole, even if time ran out for its
/// view or for some matches.
pub(crate) fn lines_known(not_read: Option<&str>) -> bool {
    not_read.is_none_or(|n| n.starts_with(NOT_SCANNED) || n.starts_with(UNCHECKED))
}

/// [`lines_known`] for the findings a target's own text gave, outside the
/// members of any archive behind it. `beside_archive` is what its container
/// says of the text ([`ContainerReport::text_lines_known`]).
///
/// [`ContainerReport::text_lines_known`]: crate::model::ContainerReport::text_lines_known
pub(crate) fn target_lines_known(status: &TargetStatus, beside_archive: bool) -> bool {
    match status {
        TargetStatus::Partial { not_read } => beside_archive || lines_known(Some(not_read)),
        _ => *status == TargetStatus::Scanned,
    }
}

/// About as many matches of a stored text are checked whatever the time (each
/// rule that matches counts as one too). The search
/// for matches may itself end past the budget, and this many, checked in some
/// hundredths of a second, are more than almost any file has.
const ALWAYS_CHECKED: usize = 1000;

/// The scan of a text as stored. Its view, if it has one, is scanned in a
/// second step, [`Stored::with_view`], so that whatever shares a time budget
/// is first all scanned as stored and no finding is lost to a view.
#[derive(Debug)]
pub(crate) struct Stored {
    scan: Scan,
    took: Duration,
    waits: bool,
}

impl Stored {
    /// [`Engine::scan_content_until`]: matches are checked until `until`,
    /// the end of the time `limit` names, and the first
    /// [`ALWAYS_CHECKED`] in any case. Only text (`is_text`) has a view.
    pub(crate) fn of(
        engine: &Engine,
        scanner: &mut yara_x::Scanner<'_>,
        path: &str,
        content: &[u8],
        is_text: bool,
        (until, limit): (Instant, &str),
    ) -> Result<Stored, ScanError> {
        let started = clock::now();
        clock::scan_begins(path, false);
        let checked = Cell::new(0);
        let expired = || {
            checked.set(checked.get() + 1);
            checked.get() > ALWAYS_CHECKED && clock::now() > until
        };
        let mut scan = engine.scan_content_until(scanner, path, content, &expired)?;
        if scan.not_read.as_deref() == Some(UNCHECKED) {
            scan.not_read = Some(format!("{UNCHECKED} ({limit})"));
        }
        Ok(Stored {
            scan,
            took: clock::now().saturating_duration_since(started),
            waits: is_text && first_change(content).is_some(),
        })
    }

    /// What an earlier call found in the text as stored ([`Stored::found`]),
    /// with the view still to be scanned.
    pub(crate) fn seen(scan: Scan) -> Stored {
        Stored {
            scan,
            took: Duration::ZERO,
            waits: true,
        }
    }

    /// What was found in the text as stored, if all of that was checked and
    /// only the view is left.
    pub(crate) fn found(&self) -> Option<&Scan> {
        (self.waits && self.scan.not_read.is_none()).then_some(&self.scan)
    }

    /// Whether time ended before all of its matches were checked.
    pub(crate) fn unchecked(&self) -> bool {
        let note = self.scan.not_read.as_deref();
        note.is_some_and(|n| n.starts_with(UNCHECKED))
    }

    /// Whether the text has a view that is still to be scanned.
    pub(crate) fn waits(&self) -> bool {
        self.waits
    }

    /// The findings of the stored text, whose view, if any, is `missing`.
    pub(crate) fn without_view(&self, missing: Missing) -> Scan {
        let mut scan = self.scan.clone();
        if self.waits {
            not_scanned(&mut scan, missing);
        }
        scan
    }

    /// The findings of the stored text and of its view, scanned before
    /// `until`; `path` and `content` are those given to [`Stored::of`].
    /// Evidence offsets are in `content`. The view never takes a finding of
    /// the stored text away: with too little time left for it
    /// ([`time_left`]), or should it run out of time or fail, the result
    /// keeps those findings and says in `not_read` that the view was not
    /// scanned. `self` stays as it is, for use should this panic. Changes the
    /// scanner's timeout.
    pub(crate) fn with_view(
        &self,
        engine: &Engine,
        scanner: &mut yara_x::Scanner<'_>,
        path: &str,
        content: &[u8],
        until: Instant,
    ) -> Scan {
        if !self.waits {
            return self.scan.clone();
        }
        let left = until.saturating_duration_since(clock::now());
        let (Some(left), Some(view)) = (time_left(left, self.took), View::of(content)) else {
            return self.without_view(Missing::Timeout);
        };
        scanner.set_timeout(left + BEAT);
        announce(Stage::View, path);
        clock::scan_begins(path, true);
        let expired = || clock::now() > until;
        match engine.scan_content_until(scanner, path, &view.text, &expired) {
            Ok(normalized) => merge(self.scan.clone(), normalized, &view),
            Err(ScanError::Timeout) => self.without_view(Missing::Timeout),
            Err(ScanError::Yara(_)) => self.without_view(Missing::Failed),
        }
    }
}

/// YARA-X measures its limit in beats of one clock for the whole process, a
/// second apart, so that a limit of two seconds ends one to two after the scan
/// began. A view, which never begins on a beat, is given one more. What it
/// finds past its time is not used, so one that is stopped ends at most this
/// late.
const BEAT: Duration = Duration::from_secs(1);

/// The time for the scan of a view with `left` to spare whose stored text
/// took `took`, or `None` when that is more: the view takes about as long, so
/// a scan begun with less would run past the budget for nothing.
fn time_left(left: Duration, took: Duration) -> Option<Duration> {
    (!left.is_zero() && left >= took).then_some(left)
}

/// One note for what `first` and `second` say went unread: the first of them,
/// but a panic is never left unsaid, since it is a defect and not a limit.
pub(crate) fn note_with(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(a), Some(b)) if b.contains(PANICKED) => Some(format!("{a}; {b}")),
        (a, b) => a.or(b),
    }
}

/// Note in `stored` that its view is `missing`.
fn not_scanned(stored: &mut Scan, missing: Missing) {
    let why = match missing {
        Missing::Timeout => "timeout",
        Missing::Failed => "scan error",
        Missing::Panic => PANICKED,
    };
    let note = format!("{NOT_SCANNED}: {why}");
    stored.not_read = note_with(stored.not_read.take(), Some(note));
}

/// The findings of the stored text and of its view, each once. A view whose
/// matches were not all checked counts as not scanned, and what it gave is
/// kept.
fn merge(mut stored: Scan, normalized: Scan, view: &View) -> Scan {
    if normalized.not_read.as_deref() == Some(UNCHECKED) {
        not_scanned(&mut stored, Missing::Timeout);
    }
    for mut ev in normalized.evidence {
        // A rule that lowers the score counts only what it matches in the
        // stored text, so that the view never lowers that text's score.
        if ev.weight < 0.0 {
            continue;
        }
        for l in &mut ev.locations {
            view.place(l);
        }
        match stored.evidence.iter_mut().find(|e| e.rule == ev.rule) {
            Some(have) => add(have, ev),
            None => stored.evidence.push(ev),
        }
    }
    stored.not_read = stored.not_read.or(normalized.not_read);
    stored
}

/// Add to `have`, one rule's evidence in the stored text, the same rule's
/// evidence in the view. A match inside one `have` holds is the same finding.
/// One that overlaps such a match without lying inside it is the same finding
/// read further: the first match it overlaps grows to cover both and takes
/// its digest, which is that of the whole value. A match of the stored text
/// grows at most once and is never dropped, so the count is never lower than
/// the stored text's.
fn add(have: &mut Evidence, ev: Evidence) {
    if have.locations.is_empty() || have.fingerprints.len() != have.locations.len() {
        return;
    }
    let of_stored: Vec<(u64, u64)> = have.locations.iter().map(|l| (l.start, l.end)).collect();
    // The furthest end among each match and those before it: they are in
    // order of their starts, so a search back from a match of the view can
    // stop where nothing earlier reaches it.
    let mut reach = 0;
    let reach: Vec<u64> = of_stored
        .iter()
        .map(|&(_, end)| {
            reach = end.max(reach);
            reach
        })
        .collect();
    let mut grown = vec![false; of_stored.len()];
    let mut more = false;
    for (l, digest) in ev.locations.into_iter().zip(ev.fingerprints) {
        let before = of_stored.partition_point(|&(start, _)| start < l.end);
        let mut first = None;
        let mut held = false;
        for i in (0..before).rev().take_while(|&i| reach[i] > l.start) {
            let (start, end) = of_stored[i];
            held |= start <= l.start && l.end <= end;
            if end > l.start && !grown[i] {
                first = Some(i);
            }
        }
        if held {
            continue;
        }
        more = true;
        match first {
            Some(i) => {
                grown[i] = true;
                let h = &mut have.locations[i];
                h.start = h.start.min(l.start);
                h.end = h.end.max(l.end);
                h.line_start = h.line_start.min(l.line_start);
                h.line_end = h.line_end.max(l.line_end);
                have.fingerprints[i] = digest;
            }
            None => {
                have.locations.push(l);
                have.fingerprints.push(digest);
            }
        }
    }
    if !more {
        return;
    }
    let mut both: Vec<(Location, [u8; 32])> = have
        .locations
        .drain(..)
        .zip(have.fingerprints.drain(..))
        .collect();
    both.sort_by_key(|(l, _)| (l.start, l.end));
    (have.locations, have.fingerprints) = both.into_iter().unzip();
    have.count = have.locations.len() as u32;
    for s in ev.shape {
        if !have.shape.contains(&s) {
            have.shape.push(s);
        }
    }
}

#[cfg(test)]
mod budget_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Category;

    const ALL: [(char, Option<u8>); 15] = [
        ('\u{ad}', None),
        ('\u{200b}', None),
        ('\u{200c}', None),
        ('\u{200d}', None),
        ('\u{2060}', None),
        ('\u{feff}', None),
        ('\u{2010}', Some(b'-')),
        ('\u{2011}', Some(b'-')),
        ('\u{2012}', Some(b'-')),
        ('\u{2013}', Some(b'-')),
        ('\u{2014}', Some(b'-')),
        ('\u{2015}', Some(b'-')),
        ('\u{2212}', Some(b'-')),
        ('\u{a0}', Some(b' ')),
        ('\u{202f}', Some(b' ')),
    ];

    #[test]
    fn exactly_the_listed_characters_are_changed() {
        for c in (0..=0x10_ffff).filter_map(char::from_u32) {
            let want = ALL.iter().find(|(a, _)| *a == c);
            let text = format!("a{c}b");
            let view = View::of(text.as_bytes());
            assert_eq!(
                view.as_ref().map(|v| v.text.clone()),
                want.map(|(_, b)| [&b"a"[..], b.as_slice(), b"b"].concat()),
                "U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn text_without_them_has_no_view() {
        let long = "x".repeat(1000);
        for t in [
            "",
            "plain\n",
            &long,
            "caf\u{e9} \u{65e5}\u{672c} \u{1f600} \u{201c}q\u{201d} \u{2026}\n",
            // A byte-order mark at the start only.
            "\u{feff}plain\n",
        ] {
            assert!(View::of(t.as_bytes()).is_none());
        }
        // Cut characters, as at the joint of a sampled file, are no change.
        assert!(View::of(b"a\xC2").is_none());
        assert!(View::of(b"a\xE2\x80").is_none());
    }

    #[test]
    fn a_leading_mark_stays_and_a_second_one_goes() {
        let v = View::of("\u{feff}a\u{feff}b".as_bytes()).unwrap();
        assert_eq!(v.text, "\u{feff}ab".as_bytes());
    }

    /// Every byte of the view maps to the character it came from, whatever
    /// stands before, between, and after, across the blocks of the search.
    #[test]
    fn every_byte_of_the_view_maps_to_its_source() {
        let mut text = String::new();
        let mut want = Vec::new();
        let mut r = crate::synth::Rng::new(155);
        let mut below = |n: usize| (r.next_f64() * n as f64) as usize;
        for _ in 0..4000 {
            let (c, kept) = match below(6) {
                0 => ALL[below(ALL.len())],
                1 => ('\u{e9}', None),
                _ => ((b'a' + below(26) as u8) as char, None),
            };
            let at = text.len();
            text.push(c);
            let end = text.len();
            if kept.is_some() {
                want.push((at, end));
            } else if ALL.iter().all(|(a, _)| *a != c) {
                want.extend((at..end).map(|i| (i, i + 1)));
            }
        }
        let v = View::of(text.as_bytes()).unwrap();
        assert_eq!(v.text.len(), want.len());
        for (i, w) in want.iter().enumerate() {
            assert_eq!(v.stored_byte(i), *w, "byte {i}");
        }
    }

    fn at(start: u64, end: u64) -> Location {
        Location {
            start,
            end,
            line_start: start as u32 / 100 + 1,
            line_end: end as u32 / 100 + 1,
        }
    }

    fn evidence(rule: &str, weight: f64, found: &[(u64, u64)], digest: u8) -> Evidence {
        Evidence {
            rule: rule.into(),
            category: Category("secret".into()),
            weight,
            count: found.len() as u32,
            locations: found.iter().map(|&(s, e)| at(s, e)).collect(),
            shape: Vec::new(),
            fingerprints: vec![[digest; 32]; found.len()],
            line_complete: false,
            low_entropy: false,
            member: None,
        }
    }

    /// Spans and digests after adding the view's matches to the stored ones.
    fn added(stored: &[(u64, u64)], view: &[(u64, u64)]) -> Vec<(u64, u64, u8)> {
        let mut have = evidence("r", 80.0, stored, 1);
        add(&mut have, evidence("r", 80.0, view, 2));
        assert_eq!(have.count as usize, have.locations.len());
        have.locations
            .iter()
            .zip(&have.fingerprints)
            .map(|(l, f)| (l.start, l.end, f[0]))
            .collect()
    }

    #[test]
    fn matches_of_both_texts_are_joined_by_overlap() {
        // The same match, and one inside it.
        assert_eq!(added(&[(10, 20)], &[(10, 20)]), [(10, 20, 1)]);
        assert_eq!(added(&[(10, 20)], &[(12, 18)]), [(10, 20, 1)]);
        // Apart, or only touching: a new match, in order.
        assert_eq!(added(&[(10, 20)], &[(2, 5)]), [(2, 5, 2), (10, 20, 1)]);
        assert_eq!(added(&[(10, 20)], &[(20, 30)]), [(10, 20, 1), (20, 30, 2)]);
        // Read further on either side.
        assert_eq!(added(&[(10, 20)], &[(10, 30)]), [(10, 30, 2)]);
        assert_eq!(added(&[(10, 20)], &[(5, 15)]), [(5, 20, 2)]);
        // One match of the view over two stored ones: still two.
        assert_eq!(
            added(&[(10, 20), (25, 35)], &[(8, 40)]),
            [(8, 40, 2), (25, 35, 1)]
        );
        // Two matches of the view over one stored one: two.
        assert_eq!(
            added(&[(10, 40)], &[(5, 15), (35, 50)]),
            [(5, 40, 2), (35, 50, 2)]
        );
        // Inside a wide stored match that starts before a narrower one.
        assert_eq!(
            added(&[(0, 100), (10, 120)], &[(60, 90), (110, 115)]),
            [(0, 100, 1), (10, 120, 1)]
        );
    }

    #[test]
    fn shape_facts_of_a_new_match_are_added_once() {
        use crate::model::ShapeFacts;
        let shape = |n: u64| ShapeFacts::Tensor {
            dtype: "F32".into(),
            shape: vec![n],
            name: None,
        };
        let mut have = evidence("r", 80.0, &[(10, 20)], 1);
        have.shape = vec![shape(1)];
        let mut view = evidence("r", 80.0, &[(30, 40)], 2);
        view.shape = vec![shape(1), shape(2)];
        add(&mut have, view);
        assert_eq!(have.shape, [shape(1), shape(2)]);
    }

    #[test]
    fn a_grown_match_covers_the_lines_of_both() {
        let mut have = evidence("r", 80.0, &[(150, 190)], 1);
        add(&mut have, evidence("r", 80.0, &[(150, 350)], 2));
        assert_eq!(have.locations, [at(150, 350)]);
    }

    #[test]
    fn evidence_without_a_location_is_not_added_to() {
        let mut have = evidence("r", 80.0, &[], 1);
        have.count = 1;
        have.fingerprints = vec![[1; 32]];
        let before = have.clone();
        let mut view = before.clone();
        view.fingerprints = vec![[2; 32]];
        add(&mut have, view);
        assert_eq!(have, before);
    }

    fn scan_of(evidence: Vec<Evidence>, not_read: Option<&str>) -> Scan {
        Scan {
            evidence,
            not_read: not_read.map(str::to_string),
            path_allowlisted: false,
        }
    }

    #[test]
    fn a_missing_view_keeps_the_findings_and_says_so() {
        let stored = |not_read| Stored {
            scan: scan_of(vec![evidence("r", 80.0, &[(0, 1)], 1)], not_read),
            took: Duration::ZERO,
            waits: true,
        };
        for (missing, why) in [
            (Missing::Timeout, "timeout"),
            (Missing::Failed, "scan error"),
            (Missing::Panic, "scan failed unexpectedly"),
        ] {
            let got = stored(None).without_view(missing);
            assert_eq!(got.evidence, stored(None).scan.evidence);
            assert_eq!(got.not_read, Some(format!("{NOT_SCANNED}: {why}")));
            // A note of the stored text's own scan stays, and a panic is
            // said as well.
            let noted = stored(Some("first")).without_view(missing);
            let panic = format!("first; {NOT_SCANNED}: {why}");
            let both = missing == Missing::Panic;
            assert_eq!(noted.not_read.unwrap(), if both { &panic } else { "first" });
        }
        let lone = Stored {
            waits: false,
            ..stored(None)
        };
        assert_eq!(lone.without_view(Missing::Timeout), lone.scan);
    }

    /// What the view gave before time ran out counts, and the view is still
    /// reported as not scanned.
    #[test]
    fn a_view_checked_in_part_adds_what_it_gave() {
        let view = View::of("a\u{ad}bc".as_bytes()).unwrap();
        let got = merge(
            scan_of(Vec::new(), None),
            scan_of(vec![evidence("r", 80.0, &[(0, 2)], 1)], Some(UNCHECKED)),
            &view,
        );
        assert_eq!(got.evidence.len(), 1);
        assert_eq!(got.not_read, Some(format!("{NOT_SCANNED}: timeout")));
    }

    #[test]
    fn a_dampening_rule_of_the_view_alone_is_left_out() {
        let view = View::of("a\u{ad}bcdef".as_bytes()).unwrap();
        let stored = scan_of(vec![evidence("r", 80.0, &[(0, 1)], 1)], None);
        let normalized = scan_of(
            vec![
                evidence("low", -50.0, &[(1, 2)], 2),
                evidence("new", 40.0, &[(0, 2)], 2),
            ],
            Some("note"),
        );
        let got = merge(stored, normalized, &view);
        let rules: Vec<&str> = got.evidence.iter().map(|e| e.rule.as_str()).collect();
        assert_eq!(rules, ["r", "new"]);
        // Placed on the text as stored: `a`, the soft hyphen, and `b`.
        assert_eq!(got.evidence[1].locations, [at(0, 4)]);
        assert_eq!(got.not_read.as_deref(), Some("note"));
    }

    #[test]
    fn a_dampening_rule_of_both_texts_counts_the_stored_text_only() {
        let view = View::of("a\u{ad}bcdef".as_bytes()).unwrap();
        let stored = scan_of(vec![evidence("low", -50.0, &[(0, 1)], 1)], None);
        let normalized = scan_of(vec![evidence("low", -50.0, &[(0, 1), (3, 5)], 2)], None);
        let got = merge(stored.clone(), normalized, &view);
        assert_eq!(got.evidence, stored.evidence);
    }

    #[test]
    fn the_second_scan_starts_only_when_as_much_time_is_left() {
        let ms = Duration::from_millis;
        assert_eq!(time_left(ms(2000), ms(0)), Some(ms(2000)));
        assert_eq!(time_left(ms(1000), ms(1000)), Some(ms(1000)));
        assert_eq!(time_left(ms(999), ms(1000)), None);
        assert_eq!(time_left(ms(0), ms(0)), None);
    }
}
