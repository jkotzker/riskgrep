//! Credential groups that a rule reads through a bounded window (rule meta
//! `show_group`). Each group is found whole in the content, however long, so
//! that [`super::show_file`] can ask whether the masked text still holds a
//! value the rule would report. In doubt a group is taken to be longer.

use crate::meta::ShowGroup;
use regex::bytes::Regex;
use std::ops::Range;
use std::sync::OnceLock;

/// The names the JSON and YAML credential rules read (`config.yar`).
const NAME: &str = r"[\w.-]{0,40}(?:(?:api|access|secret|private|auth|client|encryption|decryption|signing|master|network|security|session|app|application|account|admin|shared|license|hmac|aes|psk)[_.-]?keys|(?:access|api|auth|bearer|refresh|session|bot|app|user|personal|private|secret|security|oauth)[_.-]?tokens|secrets?|credentials?|creds|passwords|passphrases)";

struct Patterns {
    yaml: Regex,
    json: Regex,
    document: Regex,
    secret_kind: Regex,
    data: Regex,
    /// A `data` entry as the Kubernetes rule takes it, group 1.
    entry: Regex,
    /// A line that is one value, as in a wrapped block scalar.
    wrapped: Regex,
    /// A line of `stringData` that shows no value.
    empty: Regex,
    /// A YAML line holding one token, whatever its layout: a list item, a
    /// block scalar's line, a value under or beside any key. Group 1. No
    /// upper length: the rules stop at 200 characters, and a longer value
    /// must not be shown for it.
    line: Regex,
    /// A token that ends an element of a flow collection or an array, group 1.
    element: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    let re = |p: &str| Regex::new(p).expect("a fixed pattern");
    P.get_or_init(|| Patterns {
        yaml: re(&format!(
            r#"(?im)^([ \t]*(?:- )?)["']?{NAME}["']?:[ \t]*(?:[&!][^ \t\r\n]*[ \t]*)?(?:#[^\r\n]*)?\r?$"#
        )),
        json: re(&format!(r#"(?i)"{NAME}"[ \t\r\n]*:[ \t\r\n]*\{{"#)),
        document: re(r"(?m)^---"),
        secret_kind: re(r#"(?i)\bkind["']?[ \t]*:[ \t]*["']?secret\b"#),
        data: re(r#"(?m)^([ \t]*(?:- )?)["']?(data|stringData)["']?:"#),
        entry: re(
            r#"([\w.-]+:(?:[ \t]*(?:\||>[-+]?))?\s*["']?[A-Za-z0-9+/]{10,}={0,3}["']?)(?:[\s,}\]]|$)"#,
        ),
        wrapped: re(r"(?m)^[ \t]+([A-Za-z0-9+/]+={0,3})[ \t]*\r?$"),
        empty: re(
            r#"^[ \t]*(?:#.*|[^:#]+:[ \t]*(?:""|''|\{\}|\{\{.*|\$\{.*|<redacted[^>]*>|["']<redacted[^>]*>["'])?)?[ \t\r]*$"#,
        ),
        line: re(
            r#"(?m)^[ \t]*(?:- )?(?:["']?[\w. -]{1,64}["']?:[ \t]+)?["']?([A-Za-z0-9+/=_.-]{16,})["']?[ \t]*(?:#[^\r\n]*)?\r?$"#,
        ),
        element: re(r#"([A-Za-z0-9+/=_.-]{16,})["']?[ \t\r\n]*[,\]}]"#),
    })
}

/// The end of the block under a key at column `indent` whose line ends at
/// `from`: the lines indented deeper, list items at the key's column, and the
/// blank and comment lines among them.
fn block_end(text: &[u8], from: usize, indent: usize) -> usize {
    let mut end = from;
    let mut at = from;
    for line in text[from..].split_inclusive(|&b| b == b'\n') {
        at += line.len();
        // `from` is at the key line's end, so the first piece is its feed.
        let column = line
            .iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
        let rest = &line[column..];
        if rest.trim_ascii().is_empty() || rest.starts_with(b"#") {
            continue;
        }
        if column > indent || (column == indent && rest.starts_with(b"- ")) {
            end = at;
            continue;
        }
        break;
    }
    end
}

/// Past the brace that closes the object whose opening brace ends at `from`,
/// or the end of the text. Braces in strings and comments do not count.
fn object_end(text: &[u8], from: usize) -> usize {
    let skip_to = |at: usize, stop: &[u8]| {
        text[at..]
            .windows(stop.len())
            .position(|w| w == stop)
            .map_or(text.len(), |i| at + i + stop.len())
    };
    let mut depth = 1u32;
    let mut at = from;
    while at < text.len() {
        match text[at] {
            q @ (b'"' | b'\'') => {
                at += 1;
                while at < text.len() && text[at] != q {
                    at += 1 + usize::from(text[at] == b'\\');
                }
            }
            b'#' => at = skip_to(at, b"\n") - 1,
            b'/' if text.get(at + 1) == Some(&b'/') => at = skip_to(at, b"\n") - 1,
            b'/' if text.get(at + 1) == Some(&b'*') => at = skip_to(at + 2, b"*/") - 1,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return at + 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
    text.len()
}

/// The key lines `header` finds, each with the block under it.
fn blocks<'t>(
    header: &'t Regex,
    text: &'t [u8],
) -> impl Iterator<Item = (regex::bytes::Captures<'t>, Range<usize>)> + 't {
    header.captures_iter(text).map(|c| {
        let key = c.get(0).expect("the whole match");
        let line_end = text[key.end()..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(text.len(), |i| key.end() + i);
        let end = block_end(text, line_end, c[1].len());
        let range = key.start()..end;
        (c, range)
    })
}

/// What a group holds that may be a value of the rule's.
pub(super) enum Candidate {
    /// Read as the rule reads its match: every post-processor.
    Match(Range<usize>),
    /// Already one value: the post-processors that filter it.
    Value(Range<usize>),
    /// A value no filter of the rule judges.
    Unread,
}

/// Bytes of groups that may be read, over twice the text's length: groups
/// nested a few deep, not a file of unclosed ones, whose walk would grow with
/// the square of its length.
const WALK: usize = 1 << 20;

/// The candidates of every group of `text` laid out as `layout`; one that
/// cannot be told when the groups are too many to walk.
pub(super) fn candidates(layout: ShowGroup, text: &[u8]) -> Vec<Candidate> {
    let p = patterns();
    let mut left = 2 * text.len() + WALK;
    let mut walked = |r: &Range<usize>| {
        let within = r.len() <= left;
        left = left.saturating_sub(r.len());
        within
    };
    let mut out = Vec::new();
    // A group the rules leave out by its name is left out here too.
    let public = |name: &[u8]| name.to_ascii_lowercase().windows(6).any(|w| w == b"public");
    // The values of a group in layouts the rule has no pattern for.
    let tokens = |re: &Regex, r: &Range<usize>, out: &mut Vec<Candidate>| {
        out.extend(re.captures_iter(&text[r.clone()]).map(|c| {
            let v = c.get(1).expect("group 1");
            Candidate::Value(r.start + v.start()..r.start + v.end())
        }));
    };
    match layout {
        ShowGroup::YamlMapping => {
            for (key, r) in blocks(&p.yaml, text) {
                if !walked(&r) {
                    return vec![Candidate::Unread];
                }
                if public(&key[0]) {
                    continue;
                }
                // Past the key line.
                let body = (r.start + key[0].len()).min(r.end)..r.end;
                tokens(&p.line, &body, &mut out);
                tokens(&p.element, &body, &mut out);
                out.push(Candidate::Match(r));
            }
        }
        ShowGroup::JsonObject => {
            for m in p.json.find_iter(text) {
                let r = m.start()..object_end(text, m.end());
                if !walked(&r) {
                    return vec![Candidate::Unread];
                }
                if public(m.as_bytes()) {
                    continue;
                }
                tokens(&p.element, &(m.end()..r.end), &mut out);
                out.push(Candidate::Match(r));
            }
        }
        ShowGroup::KubernetesSecret => return kubernetes(p, text),
    }
    out
}

fn kubernetes(p: &Patterns, text: &[u8]) -> Vec<Candidate> {
    let mut out = Vec::new();
    let cuts: Vec<usize> = (p.document.find_iter(text).map(|m| m.start()))
        .chain([text.len()])
        .collect();
    let mut start = 0;
    for end in cuts {
        let document = &text[start..end];
        if p.secret_kind.is_match(document) {
            for (key, block) in blocks(&p.data, document) {
                let at = start + block.start;
                let group = &document[block.clone()];
                if &key[2] == b"data" {
                    let values = p.entry.captures_iter(group);
                    let wrapped = p.wrapped.captures_iter(group);
                    out.extend(values.chain(wrapped).map(|c| {
                        let v = c.get(1).expect("group 1");
                        Candidate::Value(at + v.start()..at + v.end())
                    }));
                } else {
                    let after = group.split(|&b| b == b'\n').skip(1);
                    let first = &group[(key[0].len()).min(group.len())..];
                    let inline = first.split(|&b| b == b'\n').next().unwrap_or_default();
                    let inline = inline.trim_ascii();
                    let shown = !matches!(inline, b"" | b"{}" | b"|" | b"|-" | b">" | b">-")
                        || after.into_iter().any(|line| !p.empty.is_match(line));
                    if shown {
                        out.push(Candidate::Unread);
                    }
                }
            }
        }
        start = end;
    }
    out
}
