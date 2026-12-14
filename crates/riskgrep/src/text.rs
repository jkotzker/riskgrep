//! Text output: one line per target with findings, then a summary line.
//! Reports carry no matched content, so neither does this output.

use riskgrep_core::model::{escape_controls, round1};
use riskgrep_core::{Evidence, Report, TargetReport, TargetStatus};
use std::fmt::Write;

/// At most this many line numbers are listed per rule.
const MAX_LINES: usize = 5;

pub fn render(report: &Report) -> String {
    let mut out = String::new();
    for t in &report.targets {
        if let Some(mut line) = target_line(t) {
            if t.path_allowlisted {
                line.push_str("  (path allowlist applied)");
            }
            out.push_str(&line);
            out.push('\n');
        }
    }
    let mut summary = summary_line(report);
    let allowlisted = report.targets.iter().filter(|t| t.path_allowlisted).count();
    if allowlisted > 0 {
        let _ = write!(summary, "; {allowlisted} under a path allowlist");
    }
    let members: u64 = report
        .targets
        .iter()
        .filter_map(|t| t.container.as_ref())
        .map(|c| c.skipped)
        .sum();
    if members > 0 {
        let noun = if members == 1 { "member" } else { "members" };
        let _ = write!(summary, "; {members} archive {noun} skipped");
    }
    out.push_str(&summary);
    out.push('\n');
    out
}

fn target_line(t: &TargetReport) -> Option<String> {
    let target = escape_controls(&t.target);
    let scores: Vec<String> = t
        .scores
        .iter()
        .filter(|(_, s)| **s > 0.0)
        .map(|(c, s)| format!("{} {:.1}", c.0, round1(*s)))
        .collect();
    match &t.status {
        TargetStatus::Unscanned { reason } if scores.is_empty() => {
            Some(format!("{target}  unscanned: {reason}"))
        }
        _ if scores.is_empty() => match &t.status {
            TargetStatus::Partial { not_read } => Some(format!("{target}  partial: {not_read}")),
            _ => None,
        },
        status => {
            let evidence: Vec<String> = t.evidence.iter().map(evidence_text).collect();
            let mut line = format!(
                "{}  {}  [{}]",
                target,
                scores.join("  "),
                evidence.join("; ")
            );
            match status {
                TargetStatus::Partial { not_read } => {
                    let _ = write!(line, "  (partial: {not_read})");
                }
                // Standard input that starts like an archive is scanned as bytes.
                TargetStatus::Unscanned { reason } => {
                    let _ = write!(line, "  (unscanned: {reason})");
                }
                _ => {}
            }
            Some(line)
        }
    }
}

fn evidence_text(e: &Evidence) -> String {
    let mut s = format!("{} ×{}", e.rule, e.count);
    if let Some(m) = &e.member {
        let _ = write!(s, " in {m}");
    }
    let mut lines: Vec<(u32, u32)> = e
        .locations
        .iter()
        .map(|l| (l.line_start, l.line_end))
        .collect();
    lines.sort_unstable();
    lines.dedup();
    // Line 0: a finding in the tail sample of a partly read file, whose
    // line is not known.
    let unknown = lines.iter().any(|&(a, b)| a == 0 || b == 0);
    lines.retain(|&(a, b)| a != 0 && b != 0);
    if !lines.is_empty() {
        let shown: Vec<String> = lines
            .iter()
            .take(MAX_LINES)
            .map(|&(a, b)| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}-{b}")
                }
            })
            .collect();
        let more = if lines.len() > MAX_LINES { ",…" } else { "" };
        let _ = write!(s, ", lines {}{more}", shown.join(","));
    }
    if unknown {
        s.push_str(", line unknown");
    }
    s
}

fn summary_line(report: &Report) -> String {
    let s = &report.summary;
    let mut line = format!(
        "{} targets: {} scanned, {} partial, {} skipped, {} unscanned",
        s.targets, s.scanned, s.partial, s.skipped, s.unscanned
    );
    if !s.scores.is_empty() {
        let max: Vec<String> = s
            .scores
            .iter()
            .map(|(c, v)| format!("{} {:.1}", c.0, round1(*v)))
            .collect();
        let _ = write!(line, "; max {}", max.join(", "));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use riskgrep_core::{Category, Location};
    use std::collections::BTreeMap;

    fn loc(a: u32, b: u32) -> Location {
        Location {
            start: 0,
            end: 1,
            line_start: a,
            line_end: b,
        }
    }

    fn ev(rule: &str, locs: Vec<Location>) -> Evidence {
        Evidence {
            rule: rule.into(),
            category: Category("secret".into()),
            weight: 95.0,
            count: locs.len().max(1) as u32,
            locations: locs,
            shape: vec![],
            fingerprints: vec![],
            line_complete: false,
            low_entropy: false,
            member: None,
        }
    }

    fn target(
        name: &str,
        status: TargetStatus,
        score: f64,
        evidence: Vec<Evidence>,
    ) -> TargetReport {
        TargetReport {
            target: name.into(),
            status,
            scores: BTreeMap::from([(Category("secret".into()), score)]),
            evidence,
            suppressed: 0,
            text: true,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    #[test]
    fn evidence_lines() {
        let e = ev("r", vec![loc(7, 7), loc(3, 5), loc(7, 7)]);
        assert_eq!(evidence_text(&e), "r ×3, lines 3-5,7");
        assert_eq!(evidence_text(&ev("path_rule", vec![])), "path_rule ×1");
        let many = ev("m", (1..=8).map(|n| loc(n, n)).collect());
        assert_eq!(evidence_text(&many), "m ×8, lines 1,2,3,4,5,…");
    }

    #[test]
    fn an_unscanned_target_with_scores_escapes_its_name() {
        let t = target(
            "a\nforged\u{1b}[31m",
            TargetStatus::Unscanned {
                reason: "tar not scanned on standard input".into(),
            },
            95.0,
            vec![ev("r", vec![loc(1, 1)])],
        );
        let line = target_line(&t).unwrap();
        assert_eq!(
            line,
            "a\\nforged\\u{1b}[31m  secret 95.0  [r ×1, lines 1]  (unscanned: tar not scanned on standard input)"
        );
        assert!(!line.contains('\n') && !line.contains('\u{1b}'), "{line:?}");
    }

    #[test]
    fn evidence_in_a_member_names_it() {
        let mut e = ev("r", vec![loc(4, 4)]);
        e.member = Some("inner.zip!/config/.env".into());
        assert_eq!(evidence_text(&e), "r ×1 in inner.zip!/config/.env, lines 4");
    }

    #[test]
    fn line_0_is_unknown() {
        let tail = ev("t", vec![loc(0, 0)]);
        assert_eq!(evidence_text(&tail), "t ×1, line unknown");
        let mixed = ev("m", vec![loc(4, 4), loc(0, 0)]);
        assert_eq!(evidence_text(&mixed), "m ×2, lines 4, line unknown");
    }

    #[test]
    fn lines_and_summary() {
        let r = Report::from_targets(
            "0",
            "b",
            vec![
                target(
                    "a",
                    TargetStatus::Scanned,
                    94.96,
                    vec![ev("x", vec![loc(2, 2)])],
                ),
                target("b", TargetStatus::Scanned, 0.0, vec![]),
                target(
                    "c",
                    TargetStatus::Unscanned {
                        reason: "nope".into(),
                    },
                    0.0,
                    vec![],
                ),
                target(
                    "d",
                    TargetStatus::Skipped {
                        reason: "bin".into(),
                    },
                    0.0,
                    vec![],
                ),
            ],
        );
        assert_eq!(
            render(&r),
            "a  secret 95.0  [x ×1, lines 2]\n\
             c  unscanned: nope\n\
             4 targets: 2 scanned, 0 partial, 1 skipped, 1 unscanned; max secret 95.0\n"
        );
    }

    #[test]
    fn partial_targets() {
        let p = TargetStatus::Partial {
            not_read: "tail".into(),
        };
        let r = Report::from_targets(
            "0",
            "b",
            vec![
                target("a", p.clone(), 50.0, vec![ev("x", vec![loc(1, 1)])]),
                target("b", p, 0.0, vec![]),
            ],
        );
        assert_eq!(
            render(&r),
            "a  secret 50.0  [x ×1, lines 1]  (partial: tail)\n\
             b  partial: tail\n\
             2 targets: 0 scanned, 2 partial, 0 skipped, 0 unscanned; max secret 50.0\n"
        );
    }

    #[test]
    fn skipped_members_are_counted_in_the_summary() {
        let archive = |skipped| {
            let mut t = target("a", TargetStatus::Scanned, 0.0, vec![]);
            t.container = Some(riskgrep_core::model::ContainerReport {
                format: "zip".into(),
                members: skipped + 1,
                scanned: 1,
                read_in_part: 0,
                skipped,
                skipped_kinds: BTreeMap::new(),
                not_read: 0,
                opened: 0,
                opened_formats: BTreeMap::new(),
                path_allowlisted: 0,
                listed: vec![],
                text_lines_known: false,
            });
            t
        };
        let summary = |targets| render(&Report::from_targets("0", "b", targets));
        assert!(summary(vec![archive(2), archive(1)]).ends_with("; 3 archive members skipped\n"));
        assert!(summary(vec![archive(1)]).ends_with("; 1 archive member skipped\n"));
        assert!(!summary(vec![archive(0)]).contains("archive"));
    }

    #[test]
    fn empty_report() {
        let r = Report::from_targets("0", "b", vec![]);
        assert_eq!(
            render(&r),
            "0 targets: 0 scanned, 0 partial, 0 skipped, 0 unscanned\n"
        );
    }
}
