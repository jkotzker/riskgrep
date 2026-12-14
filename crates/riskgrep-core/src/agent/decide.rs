//! The hook decision: a pure function of the scan report, the config, and
//! the lines a `Read` call asks for.

use crate::agent::show::{masked_view_command, shell_word};
use crate::config::{Action, ClaudeCodeConfig, OnPartial};
use crate::model::{escape_controls, meets_threshold, round1};
use crate::text_view::target_lines_known;
use crate::{Category, Report, TargetReport, TargetStatus};

/// The lines a call asks to read: 1-based and inclusive, `last` `None` for
/// the end of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lines {
    pub first: u64,
    pub last: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    NoOpinion,
    Ask(String),
    Deny(String),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sev {
    Ask,
    Deny,
}

struct Item {
    sev: Sev,
    score: f64,
    text: String,
    /// For a category finding: its target, and whether that target's
    /// flagged lines are known (a partial read is possible).
    finding: Option<(usize, bool)>,
}

/// How many reasons are listed before `and N more`.
const LISTED: usize = 3;
/// Rule ids named per finding.
const RULES_NAMED: usize = 5;
/// Line ranges named per finding.
const RANGES_NAMED: usize = 50;

const OTHER_MEANS_ONE: &str = "Do not read this file by other means (Bash, Grep, scripts).";
const OTHER_MEANS_MANY: &str = "Do not read these files by other means (Bash, Grep, scripts).";
const RANGE_ONE: &str = "To use the rest of it, Read it with offset and limit ranges that exclude the lines above, or ask the user.";
const RANGE_MANY: &str = "To use the rest of them, Read each with offset and limit ranges that exclude the lines above, or ask the user.";
const NO_PARTIAL_ONE: &str = "No partial read is available for this file; ask the user.";
const NO_PARTIAL_MANY: &str = "No partial read is available for these files; ask the user.";
const MIXED: &str = "Read a file with listed lines using offset and limit ranges that exclude them; no partial read is available for the others; ask the user.";

fn severity(a: Action) -> Option<Sev> {
    match a {
        Action::Allow => None,
        Action::Ask => Some(Sev::Ask),
        // `Deny`, `Block`, and any action added later: refuse rather than pass.
        _ => Some(Sev::Deny),
    }
}

/// The decision for `action` when something went wrong, with `reason`.
pub fn error_decision(action: Action, reason: &str) -> Decision {
    match severity(action) {
        None => Decision::NoOpinion,
        Some(Sev::Ask) => Decision::Ask(reason.to_string()),
        Some(Sev::Deny) => Decision::Deny(reason.to_string()),
    }
}

fn num(n: f64) -> String {
    format!("{n}")
}

/// Claude Code 2.1.301 ignores `offset` and `limit` for notebooks: `Read`
/// of an `.ipynb` file (any case) returns every cell.
fn is_notebook(target: &str) -> bool {
    let n = target.len();
    n >= 6 && target.is_char_boundary(n - 6) && target[n - 6..].eq_ignore_ascii_case(".ipynb")
}

/// The merged line ranges (1-based, inclusive) of `t`'s evidence in
/// `cats`, or `None` when they cannot bound what a partial read would show:
/// the target is not text, is a notebook, or its text was not read whole (an
/// archive behind it may be read in part), or some of that evidence is an
/// archive member's, comes from a rule not marked line-complete (whose
/// matches may span lines or go unlocated), has no location, an unknown line
/// (0), or structural facts.
fn flagged_lines(t: &TargetReport, cats: &[&Category]) -> Option<Vec<(u32, u32)>> {
    let known = t.container.as_ref().is_some_and(|c| c.text_lines_known);
    if !target_lines_known(&t.status, known) || !t.text || is_notebook(&t.target) {
        return None;
    }
    let mut ranges = Vec::new();
    for e in t.evidence.iter().filter(|e| cats.contains(&&e.category)) {
        let located = e.member.is_none() && !e.locations.is_empty();
        if !e.line_complete || !located || !e.shape.is_empty() {
            return None;
        }
        for l in &e.locations {
            if l.line_start == 0 || l.line_end < l.line_start {
                return None;
            }
            ranges.push((l.line_start, l.line_end));
        }
    }
    if ranges.is_empty() {
        return None;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last) if u64::from(a) <= u64::from(last.1) + 1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    Some(merged)
}

/// ` in backup.zip!/config/.env, and 2 more members`: the container member
/// with the highest score in `cat` among those with evidence in it, and how
/// many others have some; `None` when the file itself has some too.
fn top_member(t: &TargetReport, cat: &Category) -> Option<String> {
    let mut members: Vec<&str> = Vec::new();
    for e in t.evidence.iter().filter(|e| &e.category == cat) {
        let m = e.member.as_deref()?;
        if !members.contains(&m) {
            members.push(m);
        }
    }
    let score = |m: &str| {
        t.container
            .as_ref()
            .and_then(|c| c.listed.iter().find(|l| l.path == m))
            .and_then(|l| l.scores.get(cat).copied())
            .unwrap_or(0.0)
    };
    let top = members
        .iter()
        .copied()
        .max_by(|a, b| score(a).total_cmp(&score(b)).then(b.cmp(a)))?;
    let mut s = format!(" in {}!/{top}", escape_controls(&t.target));
    match members.len() - 1 {
        0 => {}
        1 => s.push_str(", and 1 more member"),
        n => s.push_str(&format!(", and {n} more members")),
    }
    Some(s)
}

/// Whether the requested lines, widened by one line on each side, touch
/// any of `ranges`.
fn overlaps(req: Lines, ranges: &[(u32, u32)]) -> bool {
    let lo = req.first.saturating_sub(1);
    let hi = req.last.map_or(u64::MAX, |l| l.saturating_add(1));
    ranges
        .iter()
        .any(|&(a, b)| u64::from(a) <= hi && lo <= u64::from(b))
}

/// `line 10`, `lines 3–7, 20`, with at most [`RANGES_NAMED`] ranges named.
fn describe(ranges: &[(u32, u32)]) -> String {
    let plural = ranges.len() > 1 || ranges.first().is_some_and(|r| r.0 != r.1);
    let mut parts: Vec<String> = ranges
        .iter()
        .take(RANGES_NAMED)
        .map(|&(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}\u{2013}{b}")
            }
        })
        .collect();
    let extra = ranges.len().saturating_sub(RANGES_NAMED);
    if extra > 0 {
        parts.push(format!("and {extra} more"));
    }
    format!(
        "{} {}",
        if plural { "lines" } else { "line" },
        parts.join(", ")
    )
}

/// Make `reason`, when it holds anything, ready for another sentence.
fn end_sentence(reason: &mut String) {
    if !reason.is_empty() {
        if !reason.ends_with('.') {
            reason.push('.');
        }
        reason.push(' ');
    }
}

/// Whether `riskgrep show` can be expected to mask `t`: text read as text
/// (whole or in part; the command reads it whole), no evidence with
/// structural facts, and at least one match located in the content (a file
/// flagged by its name alone has nothing to mask), none in a member of an
/// archive behind the text, whose stored bytes the command prints. This
/// only selects candidates: the caller's `show` confirms the view.
fn maskable(t: &TargetReport) -> bool {
    t.text
        && matches!(
            t.status,
            TargetStatus::Scanned | TargetStatus::Partial { .. }
        )
        && (t.evidence.iter()).all(|e| e.shape.is_empty() && e.member.is_none())
        && t.evidence.iter().any(|e| !e.locations.is_empty())
}

/// The sentence offering the masked view of the files among `files` that
/// `show` confirms can be shown. The generic form is used only when every
/// listed file can be, so an offer never leads to a refusal. A reason lists
/// at most `LISTED` files, which bounds the views tried.
fn masked_view_offer(
    files: &[(usize, bool)],
    report: &Report,
    show: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let listed: Vec<&TargetReport> = files
        .iter()
        .filter_map(|f| report.targets.get(f.0))
        .collect();
    let offers: Vec<(String, String)> = listed
        .iter()
        .filter(|t| maskable(t))
        .filter_map(|t| {
            let bin = show(&t.target)?;
            let cmd = masked_view_command(&bin, &t.target)?;
            Some((cmd, bin))
        })
        .collect();
    if offers.len() > 1 && offers.len() == listed.len() {
        let b = shell_word(&offers[0].1)?;
        return Some(format!(
            "For a view with every match masked, run `{b} show FILE` on a listed file."
        ));
    }
    let (cmd, _) = offers.first()?;
    Some(format!("For a view with every match masked, run `{cmd}`."))
}

/// What the agent may do instead, for the category findings listed.
fn guidance(
    listed: &[&Item],
    report: &Report,
    show: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let mut files: Vec<(usize, bool)> = listed.iter().filter_map(|i| i.finding).collect();
    files.sort_unstable();
    files.dedup();
    if files.is_empty() {
        return None;
    }
    let partial = files.iter().filter(|f| f.1).count();
    let (other, then) = match (files.len(), partial) {
        (1, 1) => (OTHER_MEANS_ONE, RANGE_ONE),
        (1, _) => (OTHER_MEANS_ONE, NO_PARTIAL_ONE),
        (n, p) if p == n => (OTHER_MEANS_MANY, RANGE_MANY),
        (_, 0) => (OTHER_MEANS_MANY, NO_PARTIAL_MANY),
        _ => (OTHER_MEANS_MANY, MIXED),
    };
    match masked_view_offer(&files, report, show) {
        Some(offer) => Some(format!("{other} {offer} {then}")),
        None => Some(format!("{other} {then}")),
    }
}

/// The decision for `report`. `lines` is what a call asks to read (for
/// Claude Code, a `Read` call's `offset` and `limit`): a category whose
/// flagged lines it avoids, after widening by one line on each side, is
/// dropped. A target
/// whose flagged lines are not all known gets no such allowance.
pub fn decide(
    report: &Report,
    unresolved: bool,
    cfg: &ClaudeCodeConfig,
    lines: Option<Lines>,
) -> Decision {
    decide_targets(report, unresolved, cfg, lines, false, &|_| None)
}

/// Whether `report` gives a decision whatever the content not read yet
/// holds, so [`decide`] with `on_partial` left out, and `on_error` too: a file
/// of which nothing is read may still be read.
pub fn findings_decide(
    report: &Report,
    unresolved: bool,
    cfg: &ClaudeCodeConfig,
    lines: Option<Lines>,
) -> bool {
    let cfg = ClaudeCodeConfig {
        on_partial: OnPartial::Allow,
        on_error: Action::Allow,
        ..cfg.clone()
    };
    decide(report, unresolved, &cfg, lines) != Decision::NoOpinion
}

/// [`decide`], with the reason also offering `riskgrep show` for a flagged
/// text file. `show` returns the trusted `riskgrep` binary
/// ([`crate::agent::show::trusted_riskgrep`]) when the command would show
/// the file it is given rather than refuse; it is called only for files a
/// reason would offer the command for.
pub fn decide_offering(
    report: &Report,
    unresolved: bool,
    cfg: &ClaudeCodeConfig,
    lines: Option<Lines>,
    show: &dyn Fn(&str) -> Option<String>,
) -> Decision {
    decide_targets(report, unresolved, cfg, lines, false, show)
}

/// The decision for a report of file names scanned without content
/// (`Glob`, and MCP tools of kind `names`): a name that could not be
/// scanned (the rules did not load) follows `on_error`, `on_skipped` does
/// not apply, and the reason offers no reading guidance.
pub fn decide_names(report: &Report, cfg: &ClaudeCodeConfig) -> Decision {
    decide_targets(report, false, cfg, None, true, &|_| None)
}

fn decide_targets(
    report: &Report,
    unresolved: bool,
    cfg: &ClaudeCodeConfig,
    lines: Option<Lines>,
    names: bool,
    show: &dyn Fn(&str) -> Option<String>,
) -> Decision {
    let mut items: Vec<Item> = Vec::new();
    for (ti, t) in report.targets.iter().enumerate() {
        let not_scanned = match &t.status {
            TargetStatus::Skipped { .. } if names => None,
            TargetStatus::Unscanned { reason } => severity(cfg.on_error).map(|s| (s, reason)),
            TargetStatus::Skipped { reason } => severity(cfg.on_skipped).map(|s| (s, reason)),
            _ => None,
        };
        if let Some((sev, reason)) = not_scanned {
            items.push(Item {
                sev,
                score: -1.0,
                text: format!(
                    "RiskGrep: could not scan {} ({reason})",
                    escape_controls(&t.target)
                ),
                finding: None,
            });
        }
        // Part of what the call would read was never scanned.
        if let Some(not_read) = t.unseen_part() {
            if let Some(sev) = severity(cfg.on_partial.action(cfg.on_error)) {
                let target = escape_controls(&t.target);
                let what = match t
                    .container
                    .as_ref()
                    .map(|c| (c.not_read, c.read_in_part, c))
                {
                    None if !t.read_failed => format!("read only part of {target}"),
                    Some((0, 0, _)) | None => format!("could not scan part of {target}"),
                    Some((n, 0, c)) => {
                        format!("could not scan {n} of {} members of {target}", c.members)
                    }
                    Some((0, k, c)) => {
                        format!("read only part of {k} of {} members of {target}", c.members)
                    }
                    Some((n, k, c)) => format!(
                        "could not scan {n} and read only part of {k} of {} members of {target}",
                        c.members
                    ),
                };
                items.push(Item {
                    sev,
                    score: -1.0,
                    text: format!("RiskGrep: {what} ({not_read})"),
                    finding: None,
                });
            }
        }
        let mut hits: Vec<(&Category, f64, Sev, f64)> = Vec::new();
        for (cat, &raw) in &t.scores {
            let Some(th) = cfg.thresholds.get(cat) else {
                continue;
            };
            if let Some(d) = th.deny.filter(|d| meets_threshold(raw, *d)) {
                hits.push((cat, raw, Sev::Deny, d));
            } else if let Some(a) = th.ask.filter(|a| meets_threshold(raw, *a)) {
                hits.push((cat, raw, Sev::Ask, a));
            }
        }
        let cats: Vec<&Category> = hits.iter().map(|h| h.0).collect();
        let partial = !hits.is_empty() && flagged_lines(t, &cats).is_some();
        for (cat, raw, sev, at) in hits {
            let own = if partial {
                flagged_lines(t, &[cat])
            } else {
                None
            };
            if let (Some(req), Some(ranges)) = (lines, &own) {
                if !overlaps(req, ranges) {
                    continue;
                }
            }
            let mut rules: Vec<&str> = Vec::new();
            for e in t.evidence.iter().filter(|e| &e.category == cat) {
                if !rules.contains(&e.rule.as_str()) {
                    rules.push(&e.rule);
                }
            }
            let extra = rules.len().saturating_sub(RULES_NAMED);
            rules.truncate(RULES_NAMED);
            let mut named = rules.join(", ");
            if extra > 0 {
                named.push_str(&format!(", and {extra} more"));
            }
            if let Some(m) = top_member(t, cat) {
                named.push_str(&m);
            }
            let located = own
                .as_deref()
                .map_or_else(String::new, |r| format!(" on {}", describe(r)));
            let level = if sev == Sev::Deny { "deny" } else { "ask" };
            let score = round1(raw);
            let what = if names { "file name " } else { "" };
            items.push(Item {
                sev,
                score,
                text: format!(
                    "RiskGrep: {what}{} scored {} {:.1} ({}){located}. Threshold: {level} at {}.",
                    escape_controls(&t.target),
                    cat.0,
                    score,
                    named,
                    num(at)
                ),
                finding: (!names).then_some((ti, partial)),
            });
        }
    }
    if unresolved {
        if let Some(sev) = severity(cfg.on_unresolved) {
            items.push(Item {
                sev,
                score: -1.0,
                text: "RiskGrep: command reads files that could not be determined".to_string(),
                finding: None,
            });
        }
    }
    let Some(top) = items.iter().map(|i| i.sev).max() else {
        return Decision::NoOpinion;
    };
    let mut chosen: Vec<&Item> = items.iter().filter(|i| i.sev == top).collect();
    chosen.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.text.cmp(&b.text)));
    let more = chosen.len().saturating_sub(LISTED);
    chosen.truncate(LISTED);
    let mut reason = String::new();
    for text in chosen.iter().map(|i| i.text.as_str()) {
        end_sentence(&mut reason);
        reason.push_str(text);
    }
    if more > 0 {
        if reason.ends_with('.') {
            reason.pop();
        }
        reason.push_str(&format!(", and {more} more."));
    }
    if let Some(g) = guidance(&chosen, report, show) {
        end_sentence(&mut reason);
        reason.push_str(&g);
    }
    match top {
        Sev::Ask => Decision::Ask(reason),
        Sev::Deny => Decision::Deny(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::{Category, Evidence, Location, TargetReport};
    use std::collections::BTreeMap;

    fn target(path: &str, cat: &str, score: f64) -> TargetReport {
        TargetReport {
            target: path.to_string(),
            status: TargetStatus::Scanned,
            scores: BTreeMap::from([(Category(cat.to_string()), score)]),
            evidence: vec![Evidence {
                rule: "r1".into(),
                category: Category(cat.to_string()),
                weight: 1.0,
                count: 1,
                locations: vec![],
                shape: vec![],
                fingerprints: vec![],
                line_complete: false,
                low_entropy: false,
                member: None,
            }],
            suppressed: 0,
            text: true,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    fn report(ts: Vec<TargetReport>) -> Report {
        Report::from_targets("0", "b", ts)
    }

    const NP1: &str = " Do not read this file by other means (Bash, Grep, scripts). No partial read is available for this file; ask the user.";
    const RANGE1: &str = " Do not read this file by other means (Bash, Grep, scripts). To use the rest of it, Read it with offset and limit ranges that exclude the lines above, or ask the user.";

    fn ev(rule: &str, cat: &str, lines: &[(u32, u32)]) -> Evidence {
        Evidence {
            rule: rule.into(),
            category: Category(cat.to_string()),
            weight: 1.0,
            count: lines.len() as u32,
            locations: lines
                .iter()
                .map(|&(a, b)| Location {
                    start: 0,
                    end: 1,
                    line_start: a,
                    line_end: b,
                })
                .collect(),
            shape: vec![],
            fingerprints: vec![],
            line_complete: true,
            low_entropy: false,
            member: None,
        }
    }

    /// A scanned text target with evidence at known lines.
    fn lined(path: &str, scores: &[(&str, f64)], evidence: Vec<Evidence>) -> TargetReport {
        TargetReport {
            target: path.to_string(),
            status: TargetStatus::Scanned,
            scores: scores
                .iter()
                .map(|&(c, s)| (Category(c.to_string()), s))
                .collect(),
            evidence,
            suppressed: 0,
            text: true,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    fn secret_at(lines: &[(u32, u32)]) -> TargetReport {
        lined(
            "/a",
            &[("secret", 95.0)],
            vec![ev("aws_access_token", "secret", lines)],
        )
    }

    fn read(first: u64, last: Option<u64>) -> Option<Lines> {
        Some(Lines { first, last })
    }

    fn deny_or_none(t: &TargetReport, lines: Option<Lines>) -> &'static str {
        let cfg = Config::default().claude_code;
        match decide(&report(vec![t.clone()]), false, &cfg, lines) {
            Decision::NoOpinion => "none",
            Decision::Ask(_) => "ask",
            Decision::Deny(_) => "deny",
        }
    }

    /// A file of which nothing is read yet may still be read, so what
    /// `on_error` makes of it is no decision to leave time for.
    #[test]
    fn a_file_not_read_yet_decides_nothing() {
        let cfg = Config::default().claude_code;
        let mut t = secret_at(&[]);
        t.evidence.clear();
        t.scores.clear();
        t.status = TargetStatus::Unscanned {
            reason: "timeout".into(),
        };
        let one = report(vec![t.clone()]);
        assert_ne!(decide(&one, false, &cfg, None), Decision::NoOpinion);
        assert!(!findings_decide(&one, false, &cfg, None));
        let both = report(vec![t, secret_at(&[(1, 1)])]);
        assert!(findings_decide(&both, false, &cfg, None));
    }

    /// Time that ran out for the view of a text, or for some of its matches,
    /// leaves part of it unjudged, which `on_partial` decides, but the lines
    /// of what was found are known. Any other `partial` target's are not.
    #[test]
    fn time_running_out_leaves_the_flagged_lines_known() {
        let mut t = secret_at(&[(10, 10)]);
        t.read_failed = true;
        for not_read in [
            format!("{}: timeout", crate::text_view::NOT_SCANNED),
            format!("{} (limits.time_budget_ms)", crate::engine::UNCHECKED),
        ] {
            t.status = TargetStatus::Partial { not_read };
            assert_eq!(deny_or_none(&t, read(100, Some(120))), "ask");
            assert_eq!(deny_or_none(&t, read(1, Some(20))), "deny");
            assert_eq!(deny_or_none(&t, None), "deny");
            let cfg = Config::default().claude_code;
            let decided = |lines| findings_decide(&report(vec![t.clone()]), false, &cfg, lines);
            assert!(decided(None) && !decided(read(100, Some(120))));
        }
        t.status = TargetStatus::Partial {
            not_read: "npz member 0 could not be read".into(),
        };
        assert_eq!(deny_or_none(&t, read(100, Some(120))), "deny");
    }

    /// What is not read of an archive behind a text is for `on_partial`; the
    /// lines of the text count as known only when the report says so, and a
    /// finding in the archive has none.
    #[test]
    fn an_archive_read_in_part_leaves_the_flagged_lines_known() {
        let status = TargetStatus::Partial {
            not_read: "member 2 not read (binary of unknown format)".into(),
        };
        let mut t = zip_target(&[], status);
        t.text = true;
        t.evidence = secret_at(&[(10, 10)]).evidence;
        assert_eq!(deny_or_none(&t, read(100, Some(120))), "deny");
        t.container.as_mut().unwrap().text_lines_known = true;
        assert_eq!(deny_or_none(&t, read(100, Some(120))), "ask");
        assert_eq!(deny_or_none(&t, read(1, Some(20))), "deny");
        assert_eq!(deny_or_none(&t, None), "deny");
        let mut inside = t.clone();
        let mut e = ev("aws_access_token", "secret", &[(4, 4)]);
        e.member = Some("a.ini".into());
        inside.evidence.push(e);
        assert_eq!(deny_or_none(&inside, read(100, Some(120))), "deny");
        t.text = false;
        assert_eq!(deny_or_none(&t, read(100, Some(120))), "deny");
    }

    #[test]
    fn reason_lists_lines_and_the_safe_paths() {
        let cfg = Config::default().claude_code;
        let d = decide(&report(vec![secret_at(&[(10, 10)])]), false, &cfg, None);
        assert_eq!(
            d,
            Decision::Deny(format!(
                "RiskGrep: /a scored secret 95.0 (aws_access_token) on line 10. Threshold: deny at 95.{RANGE1}"
            ))
        );
        let t = secret_at(&[(20, 20), (3, 7), (21, 22), (5, 6)]);
        let Decision::Deny(text) = decide(&report(vec![t]), false, &cfg, None) else {
            panic!("expected deny")
        };
        assert!(
            text.contains("(aws_access_token) on lines 3\u{2013}7, 20\u{2013}22."),
            "{text}"
        );
    }

    #[test]
    fn many_ranges_are_capped_in_the_text_but_all_count() {
        let cfg = Config::default().claude_code;
        let lines: Vec<(u32, u32)> = (1..=60).map(|i| (2 * i, 2 * i)).collect();
        let t = secret_at(&lines);
        let Decision::Deny(text) = decide(&report(vec![t.clone()]), false, &cfg, None) else {
            panic!("expected deny")
        };
        assert!(text.contains("on lines 2, 4, "), "{text}");
        assert!(text.contains(", 100, and 10 more. Threshold"), "{text}");
        assert!(!text.contains(" 102,"), "{text}");
        // The unlisted ranges still count: line 120 is flagged.
        assert_eq!(deny_or_none(&t, read(119, Some(119))), "deny");
        assert_eq!(deny_or_none(&t, read(123, None)), "none");
    }

    #[test]
    fn read_range_avoiding_flagged_lines_gets_no_decision() {
        let t = secret_at(&[(10, 10)]);
        assert_eq!(deny_or_none(&t, read(1, Some(8))), "none");
        // Widened by one line on each side, 1-9 touches line 10.
        assert_eq!(deny_or_none(&t, read(1, Some(9))), "deny");
        assert_eq!(deny_or_none(&t, read(11, Some(20))), "deny");
        assert_eq!(deny_or_none(&t, read(12, Some(21))), "none");
        assert_eq!(deny_or_none(&t, read(5, Some(14))), "deny");
        assert_eq!(deny_or_none(&t, read(12, None)), "none");
        assert_eq!(deny_or_none(&t, read(1, None)), "deny");
        assert_eq!(deny_or_none(&t, None), "deny");
        // A block of lines 3-7: anything within 2-8 overlaps once widened.
        let pem = secret_at(&[(3, 7)]);
        for (first, last) in [(1, 1), (2, 2), (8, 8), (9, 9), (5, 5), (1, 100)] {
            let expect = if first <= 8 && last >= 2 {
                "deny"
            } else {
                "none"
            };
            assert_eq!(
                deny_or_none(&pem, read(first, Some(last))),
                expect,
                "{first}-{last}"
            );
        }
        let two = secret_at(&[(5, 5), (20, 20)]);
        assert_eq!(deny_or_none(&two, read(8, Some(16))), "none");
        assert_eq!(deny_or_none(&two, read(8, Some(21))), "deny");
    }

    #[test]
    fn ask_level_findings_get_the_same_allowance() {
        let t = lined(
            "/e.txt",
            &[("biometric", 60.0)],
            vec![ev("printed_embedding_array", "biometric", &[(10, 10)])],
        );
        assert_eq!(deny_or_none(&t, None), "ask");
        assert_eq!(deny_or_none(&t, read(1, Some(9))), "ask");
        assert_eq!(deny_or_none(&t, read(1, Some(8))), "none");
    }

    #[test]
    fn no_partial_read_when_lines_cannot_be_trusted() {
        let cfg = Config::default().claude_code;
        let mut cases: Vec<(&str, TargetReport)> = Vec::new();
        let mut t = secret_at(&[(10, 10)]);
        t.status = TargetStatus::Partial {
            not_read: "bytes 1..2 not read".into(),
        };
        cases.push(("partial", t));
        cases.push(("unknown line", secret_at(&[(10, 10), (0, 0)])));
        let mut t = secret_at(&[(10, 10)]);
        t.evidence.push(ev("pkcs12_file", "secret", &[]));
        cases.push(("location-free rule", t));
        let mut t = secret_at(&[(1, 1)]);
        t.evidence[0].shape.push(crate::model::ShapeFacts::Tensor {
            dtype: "F32".into(),
            shape: vec![1, 192],
            name: None,
        });
        cases.push(("structural shape", t));
        let mut t = secret_at(&[(1, 1)]);
        t.text = false;
        cases.push(("binary file", t));
        let mut t = secret_at(&[(10, 10)]);
        t.target = "/nb/Analysis.IPYNB".into();
        cases.push(("notebook", t));
        let mut t = secret_at(&[(10, 10)]);
        t.evidence[0].line_complete = false;
        cases.push(("rule not line-complete", t));
        for (what, t) in cases {
            let d = decide(&report(vec![t.clone()]), false, &cfg, read(1, Some(2)));
            let Decision::Deny(text) = d else {
                panic!("{what}: expected deny, got {d:?}")
            };
            assert!(text.ends_with(NP1), "{what}: {text}");
            assert!(!text.contains(" on line"), "{what}: {text}");
        }
    }

    #[test]
    fn below_threshold_structural_evidence_does_not_block_the_allowance() {
        // A biometric path hit scoring 30 asks for nothing; the secret's
        // lines alone decide.
        let mut t = secret_at(&[(10, 10)]);
        t.scores.insert(Category("biometric".into()), 30.0);
        t.evidence.push(ev("path_biometric_name", "biometric", &[]));
        assert_eq!(deny_or_none(&t, read(1, Some(8))), "none");
    }

    #[test]
    fn each_category_is_dropped_on_its_own_lines() {
        let t = lined(
            "/a",
            &[("secret", 95.0), ("biometric", 60.0)],
            vec![
                ev("aws_access_token", "secret", &[(10, 10)]),
                ev("printed_embedding_array", "biometric", &[(30, 30)]),
            ],
        );
        assert_eq!(deny_or_none(&t, None), "deny");
        assert_eq!(deny_or_none(&t, read(1, Some(8))), "none");
        // Lines 25-35 avoid the secret but hold the embedding.
        let cfg = Config::default().claude_code;
        let d = decide(&report(vec![t.clone()]), false, &cfg, read(25, Some(35)));
        assert_eq!(
            d,
            Decision::Ask(format!(
                "RiskGrep: /a scored biometric 60.0 (printed_embedding_array) on line 30. Threshold: ask at 50.{RANGE1}"
            ))
        );
        // A structural finding in either category removes the allowance.
        let mut s = t.clone();
        s.evidence.push(ev("path_biometric_name", "biometric", &[]));
        assert_eq!(deny_or_none(&s, read(1, Some(8))), "deny");
    }

    #[test]
    fn unscanned_items_survive_a_range() {
        let mut cfg = Config::default().claude_code;
        cfg.on_error = Action::Deny;
        let mut bad = target("/u", "secret", 0.0);
        bad.status = TargetStatus::Unscanned {
            reason: "timeout".into(),
        };
        let d = decide(&report(vec![bad]), false, &cfg, read(1, Some(2)));
        assert_eq!(
            d,
            Decision::Deny("RiskGrep: could not scan /u (timeout)".into())
        );
    }

    #[test]
    fn several_files_get_plural_or_mixed_guidance() {
        let cfg = Config::default().claude_code;
        let mut b = secret_at(&[(4, 4)]);
        b.target = "/b".into();
        let Decision::Deny(text) =
            decide(&report(vec![secret_at(&[(10, 10)]), b]), false, &cfg, None)
        else {
            panic!("expected deny")
        };
        assert!(text.ends_with(" Do not read these files by other means (Bash, Grep, scripts). To use the rest of them, Read each with offset and limit ranges that exclude the lines above, or ask the user."), "{text}");
        let Decision::Deny(text) = decide(
            &report(vec![secret_at(&[(10, 10)]), target("/c", "secret", 95.0)]),
            false,
            &cfg,
            None,
        ) else {
            panic!("expected deny")
        };
        assert!(text.ends_with(" Do not read these files by other means (Bash, Grep, scripts). Read a file with listed lines using offset and limit ranges that exclude them; no partial read is available for the others; ask the user."), "{text}");
    }

    #[test]
    fn deny_beats_ask_and_text_is_exact() {
        let cfg = Config::default().claude_code;
        let r = report(vec![
            target("/a", "biometric", 85.0),
            target("/b", "secret", 90.0),
        ]);
        assert_eq!(
            decide(&r, false, &cfg, None),
            Decision::Deny(
                "RiskGrep: /a scored biometric 85.0 (r1). Threshold: deny at 75. Do not read this file by other means (Bash, Grep, scripts). No partial read is available for this file; ask the user."
                    .into()
            )
        );
    }

    #[test]
    fn default_secret_thresholds_ask_at_80_and_deny_at_95() {
        let cfg = Config::default().claude_code;
        let d = |score| {
            decide(
                &report(vec![target("/a", "secret", score)]),
                false,
                &cfg,
                None,
            )
        };
        assert_eq!(d(79.9), Decision::NoOpinion);
        assert_eq!(
            d(80.0),
            Decision::Ask(format!(
                "RiskGrep: /a scored secret 80.0 (r1). Threshold: ask at 80.{NP1}"
            ))
        );
        assert!(matches!(d(94.9), Decision::Ask(_)));
        assert_eq!(
            d(95.0),
            Decision::Deny(format!(
                "RiskGrep: /a scored secret 95.0 (r1). Threshold: deny at 95.{NP1}"
            ))
        );
    }

    #[test]
    fn thresholds_use_the_rounded_score() {
        let cfg = Config::default().claude_code;
        // Raw 74.96 shows as 75.0, which meets the biometric deny at 75.
        let r = report(vec![target("/a", "biometric", 74.96)]);
        assert!(matches!(decide(&r, false, &cfg, None), Decision::Deny(_)));
        let r = report(vec![target("/a", "biometric", 74.94)]);
        assert!(!matches!(decide(&r, false, &cfg, None), Decision::Deny(_)));
    }

    #[test]
    fn lists_three_then_counts_the_rest() {
        let cfg = Config::default().claude_code;
        let ts = (0..6)
            .map(|i| target(&format!("/f{i}"), "secret", 85.0 + i as f64))
            .collect();
        let Decision::Ask(text) = decide(&report(ts), false, &cfg, None) else {
            panic!("expected ask")
        };
        assert!(
            text.starts_with("RiskGrep: /f5 scored secret 90.0"),
            "{text}"
        );
        assert!(
            text.ends_with(", and 3 more. Do not read these files by other means (Bash, Grep, scripts). No partial read is available for these files; ask the user."),
            "{text}"
        );
        assert!(!text.contains("/f0"));
    }

    #[test]
    fn below_threshold_and_allowed_statuses_are_silent() {
        let cfg = Config::default().claude_code;
        let mut skipped = target("/s", "secret", 0.0);
        skipped.status = TargetStatus::Skipped {
            reason: "binary".into(),
        };
        let r = report(vec![target("/a", "secret", 79.9), skipped]);
        assert_eq!(decide(&r, true, &cfg, None), Decision::NoOpinion);
    }

    #[test]
    fn highest_severity_wins_across_items() {
        let mut cfg = Config::default().claude_code;
        cfg.on_error = Action::Deny;
        let mut bad = target("/u", "secret", 0.0);
        bad.status = TargetStatus::Unscanned {
            reason: "unreadable: PermissionDenied".into(),
        };
        let r = report(vec![target("/a", "secret", 90.0), bad]);
        assert_eq!(
            decide(&r, false, &cfg, None),
            Decision::Deny("RiskGrep: could not scan /u (unreadable: PermissionDenied)".into())
        );
    }

    #[test]
    fn many_rule_ids_are_counted() {
        let cfg = Config::default().claude_code;
        let mut t = target("/a", "secret", 90.0);
        let proto = t.evidence[0].clone();
        t.evidence = (0..8)
            .map(|i| Evidence {
                rule: format!("r{i}"),
                ..proto.clone()
            })
            .collect();
        assert_eq!(
            decide(&report(vec![t]), false, &cfg, None),
            Decision::Ask(
                format!("RiskGrep: /a scored secret 90.0 (r0, r1, r2, r3, r4, and 3 more). Threshold: ask at 80.{NP1}")
            )
        );
    }

    #[test]
    fn unscanned_and_unresolved_follow_config() {
        let mut cfg = Config::default().claude_code;
        let mut bad = target("/u", "secret", 0.0);
        bad.status = TargetStatus::Unscanned {
            reason: "unreadable: PermissionDenied".into(),
        };
        let r = report(vec![bad]);
        assert_eq!(
            decide(&r, false, &cfg, None),
            Decision::Ask("RiskGrep: could not scan /u (unreadable: PermissionDenied)".into())
        );
        cfg.on_error = Action::Allow;
        cfg.on_unresolved = Action::Deny;
        assert_eq!(
            decide(&r, true, &cfg, None),
            Decision::Deny("RiskGrep: command reads files that could not be determined".into())
        );
    }

    #[test]
    fn names_follow_on_error_for_unscanned_and_ignore_skipped() {
        let mut cfg = Config::default().claude_code;
        let mut bad = target("k/a.p12", "secret", 0.0);
        bad.status = TargetStatus::Unscanned {
            reason: "rule load failure".into(),
        };
        let mut skipped = target("k/b.png", "secret", 0.0);
        skipped.status = TargetStatus::Skipped {
            reason: "image".into(),
        };
        cfg.on_skipped = Action::Deny;
        assert_eq!(
            decide_names(&report(vec![bad.clone(), skipped.clone()]), &cfg),
            Decision::Ask("RiskGrep: could not scan k/a.p12 (rule load failure)".into())
        );
        assert_eq!(
            decide_names(&report(vec![skipped]), &cfg),
            Decision::NoOpinion
        );
        cfg.on_error = Action::Allow;
        assert_eq!(decide_names(&report(vec![bad]), &cfg), Decision::NoOpinion);
    }

    #[test]
    fn names_reason_has_no_reading_guidance() {
        let cfg = Config::default().claude_code;
        let d = decide_names(&report(vec![target("k/a.p12", "secret", 90.0)]), &cfg);
        assert_eq!(
            d,
            Decision::Ask(
                "RiskGrep: file name k/a.p12 scored secret 90.0 (r1). Threshold: ask at 80.".into()
            )
        );
    }

    /// A zip target whose `members` hold `secret` evidence, with member
    /// scores in its member table.
    fn zip_target(members: &[(&str, f64)], status: TargetStatus) -> TargetReport {
        use crate::model::{ContainerReport, MemberReport};
        let evidence = members
            .iter()
            .map(|(m, _)| {
                let mut e = ev("aws_access_token", "secret", &[(4, 4)]);
                e.member = Some(m.to_string());
                e
            })
            .collect();
        let mut t = lined("/w/backup.zip", &[("secret", 95.0)], evidence);
        t.text = false;
        t.status = status;
        t.container = Some(ContainerReport {
            format: "zip".into(),
            members: 12,
            scanned: 10,
            read_in_part: 0,
            skipped: 0,
            not_read: 2,
            opened: 0,
            path_allowlisted: 0,
            skipped_kinds: BTreeMap::new(),
            opened_formats: BTreeMap::new(),
            text_lines_known: false,
            listed: members
                .iter()
                .map(|(m, score)| MemberReport {
                    path: m.to_string(),
                    status: TargetStatus::Scanned,
                    scores: BTreeMap::from([(Category("secret".into()), *score)]),
                    path_allowlisted: false,
                })
                .collect(),
        });
        t
    }

    #[test]
    fn findings_in_members_name_the_top_member_and_offer_no_partial_read() {
        let cfg = Config::default().claude_code;
        let one = zip_target(&[("config/.env", 95.0)], TargetStatus::Scanned);
        assert_eq!(
            decide(&report(vec![one]), false, &cfg, read(1, Some(2))),
            Decision::Deny(format!(
                "RiskGrep: /w/backup.zip scored secret 95.0 (aws_access_token in \
                 /w/backup.zip!/config/.env). Threshold: deny at 95.{NP1}"
            ))
        );
        let three = zip_target(
            &[("a.txt", 80.0), ("inner.zip!/b.env", 95.0), ("c.txt", 80.0)],
            TargetStatus::Scanned,
        );
        let Decision::Deny(reason) = decide(&report(vec![three]), false, &cfg, None) else {
            panic!("expected deny");
        };
        assert!(
            reason.contains(
                "(aws_access_token in /w/backup.zip!/inner.zip!/b.env, and 2 more members)"
            ),
            "{reason}"
        );
    }

    #[test]
    fn a_finding_in_text_is_not_placed_in_the_archive_behind_it() {
        let cfg = Config::default().claude_code;
        let mut t = zip_target(&[("config/.env", 95.0)], TargetStatus::Scanned);
        t.text = true;
        t.evidence.push(ev("own", "secret", &[(3, 3)]));
        let Decision::Deny(reason) = decide(&report(vec![t]), false, &cfg, read(9, Some(2))) else {
            panic!("expected deny");
        };
        assert!(!reason.contains("config/.env"), "{reason}");
        assert!(reason.contains(NP1), "{reason}");
    }

    /// A partial zip target with these (not read, read in part) counts.
    fn counted(not_read: u64, read_in_part: u64) -> TargetReport {
        let mut t = zip_target(
            &[],
            TargetStatus::Partial {
                not_read: "what".into(),
            },
        );
        t.scores.clear();
        let c = t.container.as_mut().unwrap();
        (c.not_read, c.read_in_part) = (not_read, read_in_part);
        t
    }

    #[test]
    fn a_partial_container_says_what_happened_to_its_members() {
        let cfg = Config::default().claude_code;
        let text = |t: TargetReport| match decide(&report(vec![t]), false, &cfg, None) {
            Decision::Ask(s) => s,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            text(counted(2, 0)),
            "RiskGrep: could not scan 2 of 12 members of /w/backup.zip (what)"
        );
        assert_eq!(
            text(counted(0, 1)),
            "RiskGrep: read only part of 1 of 12 members of /w/backup.zip (what)"
        );
        assert_eq!(
            text(counted(2, 1)),
            "RiskGrep: could not scan 2 and read only part of 1 of 12 members of \
             /w/backup.zip (what)"
        );
        assert_eq!(
            text(counted(0, 0)),
            "RiskGrep: could not scan part of /w/backup.zip (what)"
        );
    }

    #[test]
    fn a_partial_reason_ends_its_sentence_before_what_follows() {
        let cfg = Config::default().claude_code;
        let mut t = zip_target(
            &[("a.env", 95.0)],
            TargetStatus::Partial {
                not_read: "member 2 sampled (bytes 1..2 not read)".into(),
            },
        );
        t.scores.insert(Category("secret".into()), 85.0);
        let c = t.container.as_mut().unwrap();
        (c.not_read, c.read_in_part) = (0, 1);
        let Decision::Ask(reason) = decide(&report(vec![t]), false, &cfg, None) else {
            panic!("expected ask");
        };
        assert!(
            reason.contains("(member 2 sampled (bytes 1..2 not read)). Do not read"),
            "{reason}"
        );
    }

    #[test]
    fn partial_targets_follow_on_partial() {
        let p = TargetStatus::Partial {
            not_read: "members 11..12 encrypted".into(),
        };
        let mut t = zip_target(&[], p.clone());
        t.scores = BTreeMap::from([(Category("secret".into()), 0.0)]);
        let mut cfg = Config::default().claude_code;
        assert_eq!(
            decide(&report(vec![t.clone()]), false, &cfg, None),
            Decision::Ask(
                "RiskGrep: could not scan 2 of 12 members of /w/backup.zip \
                 (members 11..12 encrypted)"
                    .into()
            )
        );
        cfg.on_partial = crate::config::OnPartial::Allow;
        assert_eq!(
            decide(&report(vec![t.clone()]), false, &cfg, None),
            Decision::NoOpinion
        );
        cfg.on_partial = crate::config::OnPartial::Deny;
        assert!(matches!(
            decide(&report(vec![t]), false, &cfg, None),
            Decision::Deny(_)
        ));
        // So is a file with content that could not be read.
        let mut gap = target("/m.npz", "secret", 0.0);
        gap.status = TargetStatus::Partial {
            not_read: "npz member 0 could not be read".into(),
        };
        gap.read_failed = true;
        assert_eq!(
            decide(
                &report(vec![gap.clone()]),
                false,
                &Config::default().claude_code,
                None
            ),
            Decision::Ask(
                "RiskGrep: could not scan part of /m.npz (npz member 0 could not be read)".into()
            )
        );
        let mut allow = Config::default().claude_code;
        allow.on_partial = crate::config::OnPartial::Allow;
        assert_eq!(
            decide(&report(vec![gap]), false, &allow, None),
            Decision::NoOpinion
        );
        // So is a file read in part, in words of its own.
        let mut sampled = target("/big.txt", "secret", 0.0);
        sampled.status = TargetStatus::Partial {
            not_read: "bytes 1048576..8388608 not read".into(),
        };
        assert_eq!(
            decide(
                &report(vec![sampled.clone()]),
                false,
                &Config::default().claude_code,
                None
            ),
            Decision::Ask(
                "RiskGrep: read only part of /big.txt (bytes 1048576..8388608 not read)".into()
            )
        );
        // A partial `Read` gets no allowance for it.
        let lines = Some(Lines {
            first: 1,
            last: Some(2),
        });
        assert!(matches!(
            decide(
                &report(vec![sampled.clone()]),
                false,
                &Config::default().claude_code,
                lines
            ),
            Decision::Ask(_)
        ));
        assert_eq!(
            decide(&report(vec![sampled.clone()]), false, &allow, None),
            Decision::NoOpinion
        );
        // A score at a threshold keeps its decision with on_partial allow.
        sampled.scores = BTreeMap::from([(Category("secret".into()), 95.0)]);
        assert!(matches!(
            decide(&report(vec![sampled]), false, &allow, None),
            Decision::Deny(_)
        ));
    }

    fn reason(d: Decision) -> String {
        match d {
            Decision::Ask(r) | Decision::Deny(r) => r,
            Decision::NoOpinion => panic!("no decision"),
        }
    }

    const BIN: &str = "/opt/rg/bin/riskgrep";

    /// [`target`], its evidence located in the content.
    fn located(path: &str, cat: &str, score: f64) -> TargetReport {
        let mut t = target(path, cat, score);
        t.evidence[0].locations = ev("r1", cat, &[(1, 1)]).locations;
        t
    }

    #[test]
    fn a_flagged_text_file_is_offered_the_masked_view() {
        let cfg = Config::default().claude_code;
        let r = report(vec![located("/w/app.env", "secret", 95.0)]);
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
            Some(BIN.into())
        }));
        assert!(
            got.contains(
                "(Bash, Grep, scripts). For a view with every match masked, run \
                 `/opt/rg/bin/riskgrep show /w/app.env`. No partial read"
            ),
            "{got}"
        );
        // Without a trusted binary, or through `decide`, nothing is offered.
        assert_eq!(
            reason(decide_offering(&r, false, &cfg, None, &|_| None)),
            reason(decide(&r, false, &cfg, None))
        );
        assert!(!reason(decide(&r, false, &cfg, None)).contains("masked"));
        // A path that needs quoting is quoted; one that cannot be is not offered.
        let r = report(vec![located("/w/my app.env", "secret", 95.0)]);
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
            Some(BIN.into())
        }));
        assert!(got.contains("show '/w/my app.env'`"), "{got}");
        let r = report(vec![located("/w/it's.env", "secret", 95.0)]);
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
            Some(BIN.into())
        }));
        assert!(!got.contains("masked"), "{got}");
    }

    #[test]
    fn files_that_cannot_be_masked_are_not_offered_it() {
        let cfg = Config::default().claude_code;
        let mut binary = located("/w/emb.npy", "biometric", 90.0);
        binary.text = false;
        let mut shaped = located("/w/t.txt", "biometric", 90.0);
        shaped.evidence[0].shape = vec![crate::model::ShapeFacts::Tensor {
            dtype: "f4".into(),
            shape: vec![2, 3],
            name: None,
        }];
        // Flagged by its name alone: `riskgrep show` has nothing to mask.
        let name_only = target("/w/.netrc", "secret", 80.0);
        for t in [binary, shaped, name_only] {
            let r = report(vec![t]);
            let called = std::cell::Cell::new(false);
            let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
                called.set(true);
                Some(BIN.into())
            }));
            assert!(!got.contains("masked"), "{got}");
            assert!(!called.get(), "the binary is looked up only to offer it");
        }
        // Several maskable files get the generic form.
        let r = report(vec![
            located("/w/a.env", "secret", 95.0),
            located("/w/b.env", "secret", 95.0),
        ]);
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
            Some(BIN.into())
        }));
        assert!(
            got.contains("run `/opt/rg/bin/riskgrep show FILE` on a listed file."),
            "{got}"
        );
    }

    #[test]
    fn the_masked_view_covers_text_but_not_the_archive_behind_it() {
        let cfg = Config::default().claude_code;
        let offered = |members: &[(&str, f64)]| {
            let mut t = zip_target(members, TargetStatus::Scanned);
            t.text = true;
            t.evidence.push(ev("own", "secret", &[(3, 3)]));
            reason(decide_offering(
                &report(vec![t]),
                false,
                &cfg,
                None,
                &|_| Some(BIN.into()),
            ))
            .contains("masked")
        };
        assert!(offered(&[]));
        assert!(!offered(&[("a.ini", 95.0)]));
    }

    #[test]
    fn only_files_the_command_would_show_are_offered() {
        let cfg = Config::default().claude_code;
        let r = report(vec![
            located("/w/a.env", "secret", 95.0),
            located("/w/b.env", "secret", 95.0),
        ]);
        // One of two would refuse: that one is not covered by the offer.
        let got = reason(decide_offering(&r, false, &cfg, None, &|t: &str| {
            (t == "/w/b.env").then(|| BIN.to_string())
        }));
        assert!(
            got.contains("`/opt/rg/bin/riskgrep show /w/b.env`"),
            "{got}"
        );
        assert!(!got.contains("show FILE"), "{got}");
        // A path that cannot be written as a word is not covered either.
        let q = report(vec![
            located("/w/a.env", "secret", 95.0),
            located("/w/it's.env", "secret", 95.0),
        ]);
        let got = reason(decide_offering(&q, false, &cfg, None, &|_| {
            Some(BIN.into())
        }));
        assert!(
            got.contains("`/opt/rg/bin/riskgrep show /w/a.env`"),
            "{got}"
        );
        assert!(!got.contains("show FILE"), "{got}");
        // Every one would refuse: nothing is offered.
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| None));
        assert!(!got.contains("masked"), "{got}");
    }

    #[test]
    fn the_number_of_views_tried_for_an_offer_is_bounded() {
        let cfg = Config::default().claude_code;
        let targets: Vec<TargetReport> = (0..40)
            .map(|i| located(&format!("/w/{i}.env"), "secret", 95.0))
            .collect();
        let r = report(targets);
        let tried = std::cell::Cell::new(0u32);
        let got = reason(decide_offering(&r, false, &cfg, None, &|_| {
            tried.set(tried.get() + 1);
            Some(BIN.into())
        }));
        assert_eq!(tried.get() as usize, LISTED);
        assert!(got.contains("show FILE"), "{got}");
    }
}
