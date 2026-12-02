//! SARIF 2.1.0 output of `riskgrep scan`, in the shape GitHub code scanning
//! reads: one rule per RiskGrep rule, one result per match, and the targets
//! that were not read as tool execution notifications.
//!
//! Like every report, the log carries no matched content: no `snippet`, no
//! context region, and messages built from rule ids, categories, scores, line
//! numbers, and the names of files and archive members. The match digests that
//! baselines use ([`Evidence::fingerprints`]) are not written either.

use crate::cli::OnError;
use crate::scan::Actions;
use riskgrep_core::meta::RuleMeta;
use riskgrep_core::model::{escape_controls, meets_threshold, round1};
use riskgrep_core::score::merged_by_rule;
use riskgrep_core::{Category, Evidence, Location, Report, TargetReport, TargetStatus};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
/// The URI base id of paths relative to [`Context::base`].
const SRCROOT: &str = "%SRCROOT%";
/// The `target` of standard input, as a URI.
const STDIN_URI: &str = "%3Cstdin%3E";

/// The notification descriptors, one per status of a target not read whole.
const NOTIFICATIONS: [(&str, &str); 3] = [
    ("target-partial", "Part of a target's content was not read"),
    ("target-skipped", "A target was skipped"),
    ("target-unscanned", "A target could not be scanned"),
];

/// What the log says beyond the report.
pub struct Context<'a> {
    /// The canonical repository root, else the canonical working directory:
    /// paths inside it are written relative to it.
    pub base: Option<PathBuf>,
    /// Every rule that scores in this scan, keyed `ruleset:rule`, with weight
    /// overrides applied.
    pub rules: Vec<(String, RuleMeta)>,
    /// The `--fail-at` thresholds.
    pub thresholds: &'a BTreeMap<String, f64>,
    pub actions: Actions,
    /// The exit status of the command.
    pub exit_code: i32,
    /// The report's first target is standard input.
    pub stdin: bool,
}

/// The SARIF log of `report`.
pub fn log(report: &Report, cx: &Context) -> Value {
    let rules: Vec<Value> = cx.rules.iter().map(|(k, m)| rule(k, m)).collect();
    // Bare rule ids are unique across rulesets.
    let by_rule: HashMap<&str, usize> = cx
        .rules
        .iter()
        .enumerate()
        .filter_map(|(i, (k, _))| Some((k.split_once(':')?.1, i)))
        .collect();
    let mut artifacts = Artifacts::default();
    let mut results = Vec::new();
    let mut notifications: Vec<Value> = Vec::new();
    // One notification per place and text: a target named twice adds one.
    let mut noted: HashSet<(String, String)> = HashSet::new();
    let mut seen: HashMap<String, u32> = HashMap::new();
    // A target that was not read, and whose action blocks.
    let mut blocked = false;

    for (n, t) in report.targets.iter().enumerate() {
        let status = not_read(t, cx.actions);
        if t.evidence.is_empty() && status.is_none() && !t.path_allowlisted {
            continue;
        }
        let stdin = cx.stdin && n == 0;
        let (uri, base_id) = if stdin {
            (STDIN_URI.to_string(), None)
        } else {
            // Code scanning matches a result against the file a link leads
            // to. A target without findings keeps its own name, so a skipped
            // link is not reported as the file it points at.
            file_uri(&t.target, !t.evidence.is_empty(), cx.base.as_deref())
        };
        let mut location = object([("uri", json!(uri))]);
        if let Some(b) = base_id {
            location.insert("uriBaseId".into(), json!(b));
        }
        let index = artifacts.add(None, &uri, || {
            let mut a = object([
                ("location", Value::Object(location.clone())),
                ("properties", target_properties(t)),
            ]);
            if stdin {
                a.insert("roles".into(), json!(["standardStream"]));
            }
            a
        });
        location.insert("index".into(), json!(index));

        if let Some((id, level, text)) = status {
            blocked |= level == "error";
            if noted.insert((uri.clone(), text.clone())) {
                notifications.push(json!({
                    "descriptor": {"id": id},
                    "level": level,
                    "message": {"text": message_text(&text)},
                    "locations": [{"physicalLocation": {"artifactLocation": location}}],
                }));
            }
        }

        // Matches of each rule as the target's score counts them for tiers.
        let counts: HashMap<String, u32> = merged_by_rule(&t.evidence)
            .into_iter()
            .map(|e| (e.rule, e.count))
            .collect();

        for e in &t.evidence {
            let found = by_rule.get(e.rule.as_str()).map(|&i| (i, &cx.rules[i]));
            let id = found.map_or(e.rule.as_str(), |(_, (key, _))| key.as_str());
            let count = counts.get(e.rule.as_str()).copied().unwrap_or(e.count);
            let adds = adds_to_score(e, count, found.map(|(_, (_, m))| m));
            let level = level(t, &e.category, adds, cx.thresholds);
            let matches: Vec<Option<&Location>> = if e.locations.is_empty() {
                vec![None]
            } else {
                e.locations.iter().map(Some).collect()
            };
            for at in matches {
                // Lines count only where they are the lines a reader of the
                // file numbers: not in a binary format, and not where a partly
                // read file left them unknown (line 0).
                let lines = at
                    .filter(|l| (e.member.is_some() || t.text) && l.line_start > 0)
                    .map(|l| (l.line_start, l.line_end.max(l.line_start)));
                let mut properties = object([
                    ("category", json!(e.category.0)),
                    ("count", json!(e.count)),
                    ("scores", scores(&t.scores)),
                ]);
                if lines.is_none() {
                    properties.insert("lineKnown".into(), json!(false));
                }
                let mut result = object([
                    ("ruleId", json!(id)),
                    ("level", json!(level)),
                    ("message", json!({"text": result_text(t, e, id, lines)})),
                ]);
                if let Some((i, _)) = found {
                    result.insert("ruleIndex".into(), json!(i));
                }
                let primary = match &e.member {
                    None => region(lines, at),
                    // The lines and offsets are the member's, which the
                    // archive does not have.
                    Some(_) => json!({"startLine": 1}),
                };
                result.insert(
                    "locations".into(),
                    json!([{"physicalLocation": {"artifactLocation": location, "region": primary}}]),
                );
                if let Some(member) = &e.member {
                    properties.insert("member".into(), json!(member));
                    let (member_uri, member_index) = artifacts.add_member(index, t, member);
                    result.insert(
                        "relatedLocations".into(),
                        json!([{
                            "message": {"text": "The member holding the match"},
                            "physicalLocation": {
                                "artifactLocation": {"uri": member_uri, "index": member_index},
                                "region": region(lines, at),
                            },
                        }]),
                    );
                    // Without this, an uploader would hash the archive's first
                    // line, which is the same for every member and changes
                    // with every rewrite of the archive.
                    let place = format!("{uri}\0{id}\0{member}");
                    let nth = seen.entry(place.clone()).or_insert(0);
                    *nth += 1;
                    result.insert(
                        "partialFingerprints".into(),
                        json!({"primaryLocationLineHash": format!("{:016x}:{nth}", fnv1a(&place))}),
                    );
                }
                result.insert("properties".into(), Value::Object(properties));
                results.push(Value::Object(result));
            }
        }
    }

    let descriptors: Vec<Value> = NOTIFICATIONS
        .iter()
        .map(|(id, text)| json!({"id": id, "shortDescription": {"text": text}}))
        .collect();
    let s = &report.summary;
    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RiskGrep",
                "version": report.riskgrep_version,
                "semanticVersion": report.riskgrep_version,
                "informationUri": env!("CARGO_PKG_HOMEPAGE"),
                "rules": rules,
                "notifications": descriptors,
            }},
            "invocations": [{
                // False when a target that was not read blocks, with exit
                // status 2, or 1 when a threshold was met as well: the
                // results are then not the whole answer.
                "executionSuccessful": !blocked,
                "exitCode": cx.exit_code,
                "toolExecutionNotifications": notifications,
            }],
            "originalUriBaseIds": {SRCROOT: {"description": {"text":
                "The root of the repository holding the working directory, or the working directory outside a repository"
            }}},
            "artifacts": artifacts.list,
            "results": results,
            "properties": {
                "rulesBundle": report.rules_bundle,
                "scores": scores(&s.scores),
                "targets": s.targets,
                "scanned": s.scanned,
                "partial": s.partial,
                "skipped": s.skipped,
                "unscanned": s.unscanned,
                "suppressed": s.suppressed,
            },
        }],
    })
}

fn object<const N: usize>(entries: [(&str, Value); N]) -> Map<String, Value> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

fn scores(m: &BTreeMap<Category, f64>) -> Value {
    Value::Object(
        m.iter()
            .map(|(c, s)| (c.0.clone(), json!(round1(*s))))
            .collect(),
    )
}

/// The descriptor of one rule. It has no `security-severity`: with one, code
/// scanning would judge an alert by it and no longer by the result's level,
/// which follows `--fail-at`.
fn rule(key: &str, m: &RuleMeta) -> Value {
    let name = key.split_once(':').map_or(key, |(_, rule)| rule);
    let category = &m.category.0;
    let short = format!("{category} finding by {key}");
    let mut full = format!(
        "RiskGrep rule {key}, weight {} toward the {category} score",
        m.weight
    );
    // A ruleset may name its category anything, and tags must not repeat.
    let mut tags = vec![category.as_str(), "sensitive-data"];
    tags.dedup();
    let mut properties = object([
        ("category", json!(category)),
        ("weight", json!(m.weight)),
        ("tags", json!(tags)),
    ]);
    if let Some(t) = &m.tiers {
        let _ = write!(full, ", by number of matches {t}");
        properties.insert("tiers".into(), json!(t.to_string()));
    }
    full.push('.');
    let help = format!(
        "{full} Matched values are never reported. `riskgrep baseline` records a finding as known, and the `ignore` table of `.riskgrep.toml` excludes a path."
    );
    json!({
        "id": key,
        "name": name,
        "shortDescription": {"text": short},
        "fullDescription": {"text": full},
        "help": {"text": help},
        "properties": properties,
    })
}

/// Whether the rule raises its category's score here: its weight, or the tier
/// for the `count` of its matches in the target, is above zero.
fn adds_to_score(e: &Evidence, count: u32, m: Option<&RuleMeta>) -> bool {
    match m {
        Some(m) => match &m.tiers {
            Some(tiers) => tiers.weight_for(count) > 0.0,
            None => m.weight > 0.0,
        },
        None => e.weight > 0.0,
    }
}

/// `error` when the finding raised a score that met its category's
/// `--fail-at` threshold, so exactly the findings behind exit status 1 are
/// errors; `warning` when no threshold covers the category; else `note`.
fn level(
    t: &TargetReport,
    category: &Category,
    adds: bool,
    thresholds: &BTreeMap<String, f64>,
) -> &'static str {
    let score = t.scores.get(category).copied().unwrap_or(0.0);
    if !adds {
        return "note";
    }
    match thresholds.get(&category.0) {
        Some(&n) if meets_threshold(score, n) => "error",
        Some(_) => "note",
        None if round1(score) > 0.0 => "warning",
        None => "note",
    }
}

/// The notification for a target that was not read whole: its descriptor,
/// level, and text. `error` when its status blocks.
fn not_read(t: &TargetReport, actions: Actions) -> Option<(&'static str, &'static str, String)> {
    let level = |action: OnError, otherwise: &'static str| match action {
        OnError::Block => "error",
        OnError::Allow => otherwise,
    };
    match &t.status {
        TargetStatus::Scanned => None,
        TargetStatus::Partial { not_read } => Some((
            NOTIFICATIONS[0].0,
            level(actions.on_partial, "warning"),
            format!("partial: {not_read}"),
        )),
        TargetStatus::Skipped { reason } => Some((
            NOTIFICATIONS[1].0,
            level(actions.on_skipped, "note"),
            format!("skipped: {reason}"),
        )),
        TargetStatus::Unscanned { reason } => Some((
            NOTIFICATIONS[2].0,
            level(actions.on_error, "warning"),
            format!("unscanned: {reason}"),
        )),
        // A status added to the report later is not a clean result either.
        _ => Some((
            NOTIFICATIONS[2].0,
            level(actions.on_error, "warning"),
            "not scanned".into(),
        )),
    }
}

fn target_properties(t: &TargetReport) -> Value {
    let mut p = match serde_json::to_value(&t.status) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    p.insert("scores".into(), scores(&t.scores));
    p.insert("suppressed".into(), json!(t.suppressed));
    if t.path_allowlisted {
        p.insert("pathAllowlisted".into(), json!(true));
    }
    Value::Object(p)
}

/// A region with the match's lines, or line 1 when they are not known, since
/// code scanning shows a result only with a start line. The match's byte
/// offsets are properties of the region, not its `byteOffset` and
/// `byteLength`: SARIF requires those to cover the same text as the line
/// properties, and whole lines and a match do not.
fn region(lines: Option<(u32, u32)>, at: Option<&Location>) -> Value {
    let mut r = match lines {
        Some((a, b)) => object([("startLine", json!(a)), ("endLine", json!(b))]),
        None => object([("startLine", json!(1))]),
    };
    if let Some(l) = at {
        r.insert(
            "properties".into(),
            json!({"byteStart": l.start, "byteEnd": l.end}),
        );
    }
    Value::Object(r)
}

fn result_text(t: &TargetReport, e: &Evidence, id: &str, lines: Option<(u32, u32)>) -> String {
    let category = &e.category.0;
    let mut s = format!("{category} finding by {id}");
    if let Some(m) = &e.member {
        let _ = write!(s, " in member {}", escape_controls(m));
        match lines {
            Some((a, b)) if a == b => {
                let _ = write!(s, ", line {a}");
            }
            Some((a, b)) => {
                let _ = write!(s, ", lines {a}-{b}");
            }
            None => s.push_str(", line unknown"),
        }
    } else if lines.is_none() {
        s.push_str(" in this file, line unknown");
    }
    let score = t.scores.get(&e.category).copied().unwrap_or(0.0);
    let _ = write!(
        s,
        ". The target's {category} score is {:.1}.",
        round1(score)
    );
    message_text(&s)
}

/// `s` as the text of a SARIF message, where brackets would form a link,
/// braces a placeholder, and a backslash escapes either.
fn message_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '[' | ']' => out.push('\\'),
            '{' | '}' => out.push(c),
            _ => {}
        }
        out.push(c);
    }
    out
}

/// The artifacts of the run: the targets with something to report, and the
/// archive members holding findings, each linked to its parent.
#[derive(Default)]
struct Artifacts {
    list: Vec<Value>,
    index: HashMap<(Option<usize>, String), usize>,
}

impl Artifacts {
    /// The index of the artifact `key` names under `parent`: a target's URI,
    /// or a member's name as written.
    fn add(
        &mut self,
        parent: Option<usize>,
        key: &str,
        new: impl FnOnce() -> Map<String, Value>,
    ) -> usize {
        *self
            .index
            .entry((parent, key.to_string()))
            .or_insert_with(|| {
                self.list.push(Value::Object(new()));
                self.list.len() - 1
            })
    }

    /// Add the member at `member`, a path as in [`Evidence::member`], and the
    /// nested archives holding it; its URI and index. Members are told apart
    /// by the names as written, since the name a stored member is written for
    /// can be one the scanner gives (`comment!`).
    fn add_member(&mut self, archive: usize, t: &TargetReport, member: &str) -> (String, usize) {
        let mut parent = archive;
        let mut uri = String::new();
        let parts = split_member(member);
        for (i, &written) in parts.iter().enumerate() {
            let name = unescape_name(written);
            uri = member_uri(&name);
            parent = self.add(Some(parent), written, || {
                let mut a = object([
                    ("location", json!({"uri": uri})),
                    ("parentIndex", json!(parent)),
                ]);
                let mut properties = Map::new();
                if name != written {
                    properties.insert("writtenName".into(), json!(written));
                }
                let listed = (i + 1 == parts.len())
                    .then_some(t.container.as_ref())
                    .flatten()
                    .and_then(|c| c.listed.iter().find(|m| m.path == member));
                if let Some(m) = listed {
                    properties.insert("scores".into(), scores(&m.scores));
                }
                if !properties.is_empty() {
                    a.insert("properties".into(), Value::Object(properties));
                }
                a
            });
        }
        (uri, parent)
    }
}

/// A member's name as a URI reference. A name starting `//` would name a host,
/// so its first slash is encoded.
fn member_uri(name: &str) -> String {
    let uri = encode(name.as_bytes());
    match uri.strip_prefix('/') {
        Some(rest) if rest.starts_with('/') => format!("%2F{rest}"),
        _ => uri,
    }
}

/// The names along a member path, outermost archive first, as written. `!/`
/// joins names, and a `!/` inside a name is written `!!/`, so `!/` after any
/// other character separates two names and `!!/` is part of one. A longer run
/// of `!` is written both by a name holding one and by an archive whose name
/// ends in `!`; it is read as part of a name.
fn split_member(member: &str) -> Vec<&str> {
    let b = member.as_bytes();
    let mut parts = Vec::new();
    let mut from = 0;
    for (i, _) in member.match_indices("!/") {
        if i == 0 || b[i - 1] != b'!' {
            parts.push(&member[from..i]);
            from = i + 2;
        }
    }
    parts.push(&member[from..]);
    parts
}

/// The name `written` stands for, undoing
/// [`riskgrep_core::container::escape_name`] (control characters stay escaped,
/// as the report shows them). A stored name ending in `!` is written with one
/// more, so with two or more; the names the scanner gives comments and unused
/// database space end in exactly one and are as written.
fn unescape_name(written: &str) -> String {
    let mut name = written.replace("!!/", "!/");
    if name.ends_with("!!") {
        name.pop();
    }
    name
}

/// A path as a URI reference: relative to `base` with the `%SRCROOT%` base
/// id when it is inside it, else a `file:` URI. With `follow`, a symbolic
/// link in the last component is followed.
fn file_uri(target: &str, follow: bool, base: Option<&Path>) -> (String, Option<&'static str>) {
    let real = resolve(Path::new(target), follow);
    match base.and_then(|b| real.strip_prefix(b).ok()) {
        Some(r) if r.as_os_str().is_empty() => ("./".into(), Some(SRCROOT)),
        Some(r) => (encode(r.as_os_str().as_bytes()), Some(SRCROOT)),
        None => (
            format!("file://{}", encode(real.as_os_str().as_bytes())),
            None,
        ),
    }
}

/// The canonical form of `p`; for a path that cannot be resolved (it does not
/// exist, or its name is not UTF-8 and so was changed in the report), the
/// path made absolute with `.` and `..` removed.
fn resolve(p: &Path, follow: bool) -> PathBuf {
    let canon = |p: &Path| std::fs::canonicalize(p).ok();
    let parent = || {
        let dir = p.parent().filter(|d| !d.as_os_str().is_empty());
        let name: &OsStr = p.file_name()?;
        Some(canon(dir.unwrap_or(Path::new(".")))?.join(name))
    };
    let found = if follow {
        canon(p).or_else(parent)
    } else {
        parent().or_else(|| canon(p))
    };
    found.unwrap_or_else(|| {
        let cwd = std::env::current_dir().ok().and_then(|d| canon(&d));
        let mut out = cwd.unwrap_or_default();
        for c in p.components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                c => out.push(c),
            }
        }
        out
    })
}

/// Percent-encode a path for a URI reference. `:` is encoded too, so a first
/// segment holding one is not read as a scheme.
fn encode(path: &[u8]) -> String {
    let mut s = String::with_capacity(path.len());
    for &b in path {
        if b.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=@".contains(&b) {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "%{b:02X}");
        }
    }
    s
}

/// 64-bit FNV-1a: a stable digest of a place, never of matched content.
fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
#[path = "../tests/support/schema.rs"]
mod schema;

#[cfg(test)]
mod tests {
    use super::*;
    use riskgrep_core::container::sqlite::UNUSED_MEMBER;
    use riskgrep_core::container::{escape_name, COMMENT_MEMBER, ENTRY_COMMENT};
    use std::collections::BTreeSet;

    /// The names along a member path.
    fn member_parts(member: &str) -> Vec<String> {
        split_member(member)
            .into_iter()
            .map(unescape_name)
            .collect()
    }

    /// Members as the report writes them: each name escaped, joined by `!/`.
    fn joined(names: &[&str]) -> String {
        let escaped: Vec<String> = names.iter().map(|n| escape_name(n, 0)).collect();
        escaped.join("!/")
    }

    #[test]
    fn member_paths_split_between_archives_only() {
        assert_eq!(member_parts("a/b.env"), ["a/b.env"]);
        assert_eq!(
            member_parts(&joined(&["in.zip", "deeper.zip", "x"])),
            ["in.zip", "deeper.zip", "x"]
        );
    }

    #[test]
    fn a_name_is_recovered_whatever_run_of_marks_it_holds() {
        for n in 1..=5 {
            let marks = "!".repeat(n);
            for name in [
                format!("x{marks}/y"),
                format!("x{marks}"),
                format!("{marks}/y"),
                format!("x{marks}y"),
            ] {
                let one = std::slice::from_ref(&name);
                assert_eq!(member_parts(&joined(&[&name])), one, "{name}");
                assert_eq!(
                    member_parts(&joined(&["in.zip", &name])),
                    ["in.zip".to_string(), name.clone()],
                    "{name}"
                );
            }
        }
    }

    /// An archive whose own name ends in `!` is written as a name holding `!!/`
    /// or more is, so it reads as that one name.
    #[test]
    fn an_archive_name_ending_in_a_mark_reads_as_one_name() {
        for n in 1..=5 {
            let marks = "!".repeat(n);
            let nested = joined(&[&format!("a{marks}"), "y"]);
            let one = format!("a{marks}!/y");
            assert_eq!(nested, joined(&[&one]), "the two are written alike");
            assert_eq!(member_parts(&nested), [one]);
        }
    }

    /// The names the scanner gives comments and unused database space end in
    /// one `!`, which no stored name is written with.
    #[test]
    fn the_scanners_own_member_names_are_kept() {
        let entry = format!("{}{ENTRY_COMMENT}", escape_name("x.txt", 0));
        for name in [COMMENT_MEMBER, entry.as_str(), UNUSED_MEMBER] {
            assert_eq!(member_parts(name), [name]);
            assert_eq!(member_parts(&format!("in.zip!/{name}")), ["in.zip", name]);
        }
    }

    #[test]
    fn a_stored_name_and_the_scanners_own_stay_apart() {
        let t = target(Vec::new());
        let mut artifacts = Artifacts::default();
        let members = [
            COMMENT_MEMBER.to_string(),
            escape_name("comment", 0),
            // A stored member named as the archive comment is.
            escape_name(COMMENT_MEMBER, 0),
        ];
        let indices: BTreeSet<usize> = members
            .iter()
            .map(|m| artifacts.add_member(0, &t, m).1)
            .collect();
        assert_eq!(indices.len(), 3);
        for (i, a) in artifacts.list.iter().enumerate() {
            assert!(!artifacts.list[..i].contains(a), "{a} repeats");
        }
    }

    fn target(evidence: Vec<Evidence>) -> TargetReport {
        TargetReport {
            target: "a.txt".into(),
            status: TargetStatus::Scanned,
            scores: BTreeMap::from([(Category("secret".into()), 95.0)]),
            evidence,
            suppressed: 0,
            text: true,
            container: None,
            read_failed: false,
            path_allowlisted: false,
        }
    }

    #[test]
    fn findings_without_loaded_rules_have_no_rule_index() {
        let report = Report::from_targets(
            "0.0.0",
            "bundle",
            vec![target(vec![Evidence {
                rule: "some_rule".into(),
                category: Category("secret".into()),
                weight: 95.0,
                count: 1,
                locations: vec![],
                shape: vec![],
                fingerprints: vec![],
                line_complete: false,
                low_entropy: false,
                member: None,
            }])],
        );
        let thresholds = BTreeMap::new();
        let cx = Context {
            base: None,
            rules: Vec::new(),
            thresholds: &thresholds,
            actions: Actions {
                on_error: OnError::Allow,
                on_partial: OnError::Allow,
                on_skipped: OnError::Allow,
            },
            exit_code: 0,
            stdin: false,
        };
        let log = log(&report, &cx);
        let result = &log["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "some_rule");
        assert!(result.get("ruleIndex").is_none());
        let published = include_str!("../tests/data/sarif/sarif-schema-2.1.0.json");
        let published: Value = serde_json::from_str(published).unwrap();
        assert_eq!(schema::validate(&published, &log), Vec::<String>::new());
    }

    #[test]
    fn message_text_cannot_form_links_or_placeholders() {
        assert_eq!(message_text("a[1](x) {0}"), "a\\[1\\](x) {{0}}");
        // A backslash cannot free the bracket after it.
        assert_eq!(message_text("a\\[x"), "a\\\\\\[x");
    }

    #[test]
    fn a_member_name_cannot_name_a_host() {
        assert_eq!(member_uri("//host/x"), "%2F/host/x");
        assert_eq!(member_uri("/etc/x"), "/etc/x");
    }

    #[test]
    fn a_name_cannot_pass_for_a_scheme_or_a_query() {
        assert_eq!(encode(b"c:x?y#z %\xff"), "c%3Ax%3Fy%23z%20%25%FF");
    }

    #[test]
    fn a_missing_path_is_made_absolute_without_dots() {
        let base = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        assert_eq!(
            file_uri("./no/such/../file", true, Some(&base)),
            ("no/file".to_string(), Some(SRCROOT))
        );
    }
}
