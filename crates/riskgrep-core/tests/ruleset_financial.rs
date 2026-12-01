//! The shipped `financial_core` ruleset against synthetic data. Card and
//! account numbers are generated at run time; nothing here prints file
//! content or matched values. Assertions use rule ids, counts, and scores.

use riskgrep_core::bundle::{compile_uncached, Bundle};
use riskgrep_core::config::{Config, Overrides};
use riskgrep_core::engine::Engine;
use riskgrep_core::meta::RuleMeta;
use riskgrep_core::model::{Category, Evidence};
use riskgrep_core::post::{Checksum, Scheme};
use riskgrep_core::ruleset::builtin_rulesets;
use riskgrep_core::scanner::RiskGrep;
use riskgrep_core::score::score_target;
use riskgrep_core::suppress::Baseline;
use riskgrep_core::synth;
use std::collections::{BTreeSet, HashMap};
use std::fs;

const NS: &str = "financial_core";

struct Fixture {
    engine: Engine,
    meta: HashMap<String, RuleMeta>,
    allow: Vec<String>,
}

fn fixture() -> Fixture {
    let all = builtin_rulesets();
    let rs: Vec<_> = all.iter().filter(|r| r.id == NS).collect();
    assert_eq!(rs.len(), 1, "ruleset {NS} is embedded");
    let allow = rs[0].stopwords["financial_core_published_examples"].clone();
    let bundle: Bundle = compile_uncached(&rs).unwrap();
    let meta = bundle.meta.clone();
    Fixture {
        engine: Engine::new(bundle).unwrap(),
        meta,
        allow,
    }
}

fn scan(f: &Fixture, path: &str, content: &[u8]) -> Vec<Evidence> {
    let mut sc = yara_x::Scanner::new(f.engine.rules());
    f.engine.scan_content(&mut sc, path, content).unwrap()
}

fn financial(f: &Fixture, ev: &[Evidence]) -> f64 {
    score_target(ev, &f.meta)
        .get(&Category("financial".into()))
        .copied()
        .unwrap_or(0.0)
}

fn rules(ev: &[Evidence]) -> BTreeSet<String> {
    ev.iter().map(|e| e.rule.clone()).collect()
}

fn file(f: &Fixture, kind: &str, seed: u64) -> (BTreeSet<String>, f64) {
    let bytes = synth::financial_file(kind, seed);
    let ev = scan(f, "sample.txt", &bytes);
    (rules(&ev), financial(f, &ev))
}

#[test]
fn every_financial_file_kind_generates() {
    for kind in synth::FINANCIAL_FILE_KINDS {
        for seed in 0..3 {
            assert!(!synth::financial_file(kind, seed).is_empty(), "{kind}");
        }
    }
}

#[test]
fn each_positive_kind_fires_its_rule_and_scores_at_least_70() {
    let f = fixture();
    let want: &[(&str, &str)] = &[
        ("card_labelled", "payment_card_labelled"),
        ("card_json", "payment_card_labelled"),
        ("card_with_expiry", "payment_card_with_expiry"),
        ("iban_text", "iban"),
        ("iban_csv", "iban"),
        ("ofx_sgml", "ofx_statement"),
        ("ofx_xml", "ofx_statement"),
        ("qif_bank", "qif_file"),
        ("qif_ccard", "qif_file"),
        ("statement_csv_en", "statement_csv_header"),
        ("statement_csv_de", "statement_csv_header"),
        ("statement_csv_nl", "statement_csv_header"),
        ("statement_csv_fintech", "statement_csv_header"),
    ];
    for (kind, rule) in want {
        for seed in 0..20 {
            let (got, score) = file(&f, kind, seed);
            assert!(got.contains(*rule), "{kind} seed {seed}: {got:?}");
            assert!(score >= 70.0, "{kind} seed {seed}: {score}");
        }
    }
}

#[test]
fn weak_signals_score_below_a_strong_one() {
    let f = fixture();
    // Five bare numbers: the 2-99 tier.
    let (got, score) = file(&f, "cards_bare", 1);
    assert_eq!(got, BTreeSet::from(["payment_card_number".to_string()]));
    assert!((score - 40.0).abs() < 1e-9, "{score}");
    // A routing and an account number together.
    let (got, score) = file(&f, "routing_account", 1);
    assert!(got.contains("us_routing_number") && got.contains("bank_account_number"));
    assert!((score - 67.0).abs() < 1e-9, "{score}");
    // Form labels count: a W-2 holds several.
    let (got, score) = file(&f, "tax_w2", 1);
    assert_eq!(got, BTreeSet::from(["tax_payroll_labels".to_string()]));
    assert!((score - 35.0).abs() < 1e-9, "{score}");
}

/// The lowest default threshold for `financial`: a file at or above it is
/// flagged by some integration.
fn flag_at() -> f64 {
    let c = Config::default();
    let t = &c.claude_code.thresholds[&Category("financial".into())];
    [
        t.ask,
        t.deny,
        c.git.block_at.get(&Category("financial".into())).copied(),
    ]
    .into_iter()
    .flatten()
    .reduce(f64::min)
    .unwrap()
}

#[test]
fn hard_negatives_stay_below_every_default_threshold() {
    let f = fixture();
    let at = flag_at();
    for kind in synth::FINANCIAL_FILE_KINDS
        .iter()
        .filter(|k| k.starts_with("near_") || k.starts_with("plain_"))
    {
        for seed in 0..20 {
            let (got, score) = file(&f, kind, seed);
            assert!(score < at, "{kind} seed {seed}: {score} {got:?}");
        }
    }
    // A wrong check digit never fires a card rule, whatever the label.
    for seed in 0..20 {
        let (got, _) = file(&f, "near_card_bad_check", seed);
        assert!(got.is_empty(), "seed {seed}: {got:?}");
        let (got, _) = file(&f, "near_iban_bad_check", seed);
        assert!(got.is_empty(), "seed {seed}: {got:?}");
    }
}

#[test]
fn every_card_network_is_found_with_any_separator() {
    let f = fixture();
    for net in synth::CARD_NETWORKS {
        for sep in ["", " ", "-"] {
            let c = synth::group_card(&synth::fake_card(net, 3), sep);
            let ev = scan(&f, "a.txt", format!("card: {c}\n").as_bytes());
            assert!(
                rules(&ev).contains("payment_card_labelled"),
                "{net} {sep:?}"
            );
        }
    }
}

#[test]
fn published_examples_are_dropped_and_every_listed_value_is_valid() {
    let f = fixture();
    let card = Checksum::new(Scheme::Card, &[]);
    let iban = Checksum::new(Scheme::Iban, &[]);
    assert!(f.allow.len() > 300, "{}", f.allow.len());
    for v in &f.allow {
        // Each entry is a number the rules would otherwise report.
        let valid = card.valid(v.as_bytes()).is_some() || iban.valid(v.as_bytes()).is_some();
        assert!(
            valid,
            "listed value {} is not a valid card or IBAN",
            v.len()
        );
        let ev = scan(
            &f,
            "a.txt",
            format!("card number: {v}\nIBAN: {v}\n").as_bytes(),
        );
        assert!(
            ev.is_empty(),
            "a listed value is reported: {:?}",
            rules(&ev)
        );
    }
}

#[test]
fn identifier_rules_are_low_entropy_and_structure_rules_are_not() {
    let f = fixture();
    let low: BTreeSet<&str> = f
        .meta
        .iter()
        .filter(|(_, m)| m.low_entropy)
        .filter_map(|(k, _)| k.strip_prefix("financial_core:"))
        .collect();
    assert_eq!(
        low,
        BTreeSet::from([
            "bank_account_number",
            "iban",
            "payment_card_labelled",
            "payment_card_number",
            "payment_card_with_expiry",
            "us_routing_number",
        ])
    );
    // No rule of the other shipped rulesets is marked.
    let all = builtin_rulesets();
    let refs: Vec<_> = all.iter().filter(|r| r.id != NS).collect();
    let b = compile_uncached(&refs).unwrap();
    assert!(b.meta.values().all(|m| !m.low_entropy));
}

#[test]
fn the_category_is_off_by_default() {
    let cache = tempfile::tempdir().unwrap();
    let text = synth::financial_file("card_labelled", 4);
    let mut g =
        RiskGrep::with_cache_dir(Config::default(), None, Some(cache.path().into())).unwrap();
    let r = g.scan_bytes("a.txt", &text);
    assert!(!r.targets[0]
        .scores
        .contains_key(&Category("financial".into())));
    let cfg = Config {
        categories: Some(vec![Category("financial".into())]),
        ..Config::default()
    };
    let _ = Overrides::default();
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(cache.path().into())).unwrap();
    let r = g.scan_bytes("a.txt", &text);
    assert!(r.targets[0].scores[&Category("financial".into())] >= 85.0);
}

#[test]
fn low_entropy_findings_are_never_written_to_a_baseline() {
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    // One file with a card, an IBAN, and account numbers, beside an AWS key
    // and an OFX statement, whose findings may be baselined.
    let mut text = String::from_utf8(synth::financial_file("card_labelled", 9)).unwrap();
    text.push_str(&String::from_utf8(synth::financial_file("iban_text", 9)).unwrap());
    text.push_str(&String::from_utf8(synth::financial_file("routing_account", 9)).unwrap());
    let key = synth::fake_secret("aws_access_key", 9);
    text.push_str(&format!("let id = \"{key}\";\n"));
    fs::write(root.join("mixed.txt"), &text).unwrap();
    fs::write(
        root.join("statement.ofx"),
        synth::financial_file("ofx_sgml", 9),
    )
    .unwrap();
    let cfg = Config {
        categories: Some(vec![
            Category("financial".into()),
            Category("secret".into()),
        ]),
        ..Config::default()
    };
    let cache = tempfile::tempdir().unwrap();
    let mut g =
        RiskGrep::with_cache_dir(cfg.clone(), Some(&root), Some(cache.path().into())).unwrap();
    let first = g.scan_paths(&[root.join("mixed.txt"), root.join("statement.ofx")]);
    let fired: BTreeSet<String> = first
        .targets
        .iter()
        .flat_map(|t| t.evidence.iter().map(|e| e.rule.clone()))
        .collect();
    let low: BTreeSet<String> = first
        .targets
        .iter()
        .flat_map(|t| t.evidence.iter().filter(|e| e.low_entropy))
        .map(|e| e.rule.clone())
        .collect();
    for r in [
        "payment_card_labelled",
        "iban",
        "us_routing_number",
        "bank_account_number",
        "ofx_statement",
    ] {
        assert!(fired.contains(r), "{r} did not fire: {fired:?}");
    }
    let rel = |t: &str| {
        fs::canonicalize(t)
            .unwrap()
            .strip_prefix(&root)
            .unwrap()
            .display()
            .to_string()
    };
    let b = Baseline::create(&first.targets, rel).unwrap();
    let file = root.join(".riskgrep-baseline.json");
    b.save(&file).unwrap();
    // Only the key and the statement are in the file.
    let kept: usize = first
        .targets
        .iter()
        .flat_map(|t| &t.evidence)
        .filter(|e| !e.low_entropy)
        .map(|e| e.locations.len().max(1))
        .sum();
    assert_eq!(Baseline::load(&file).unwrap().fingerprints.len(), kept);
    assert!(kept >= 2);
    // A later scan reports every low-entropy finding again and suppresses
    // the rest.
    let mut g = RiskGrep::with_cache_dir(cfg, Some(&root), Some(cache.path().into())).unwrap();
    let r = g.scan_paths(&[root.join("mixed.txt"), root.join("statement.ofx")]);
    let again: BTreeSet<String> = r
        .targets
        .iter()
        .flat_map(|t| t.evidence.iter().map(|e| e.rule.clone()))
        .collect();
    assert_eq!(again, low);
    assert!(low.contains("payment_card_labelled") && low.contains("iban"));
    assert!(r
        .targets
        .iter()
        .all(|t| t.evidence.iter().all(|e| e.low_entropy)));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether any file under `dir` holds `needle`.
fn any_file_holds(dir: &std::path::Path, needle: &[u8]) -> bool {
    fs::read_dir(dir).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() {
            any_file_holds(&p, needle)
        } else {
            let b = fs::read(&p).unwrap_or_default();
            b.windows(needle.len()).any(|w| w == needle)
        }
    })
}

#[test]
fn the_cache_holds_no_digest_of_a_low_entropy_match() {
    // An unkeyed digest of a card or routing number can be reversed by
    // trying every candidate, so evidence of `low_entropy` rules is cached
    // without one. A high-entropy key's digest is cached, as before, which
    // shows the search below would find a digest.
    let dir = tempfile::tempdir().unwrap();
    let card = synth::fake_card("visa", 77);
    let routing = synth::fake_routing(77);
    let key = synth::fake_secret("aws_access_key", 77);
    let path = dir.path().join("mixed.txt");
    fs::write(
        &path,
        format!("Card number: {card}\nRouting number: {routing}\nlet id = \"{key}\";\n"),
    )
    .unwrap();
    let cache = tempfile::tempdir().unwrap();
    let cfg = Config {
        categories: Some(vec![
            Category("financial".into()),
            Category("secret".into()),
        ]),
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(cache.path().into())).unwrap();
    let r = g.scan_paths(std::slice::from_ref(&path));
    let fired = rules(&r.targets[0].evidence);
    assert!(fired.contains("payment_card_labelled") && fired.contains("us_routing_number"));
    g.close_cache();
    drop(g);
    let digest = |v: &str| hex(blake3::hash(v.as_bytes()).as_bytes());
    assert!(
        any_file_holds(cache.path(), digest(&key).as_bytes()),
        "control: the key's digest is cached"
    );
    for (what, v) in [
        ("card", card.as_str()),
        ("routing number", routing.as_str()),
    ] {
        assert!(
            !any_file_holds(cache.path(), digest(v).as_bytes()),
            "the cache holds a digest of the {what}"
        );
    }
    // A second run is answered from the cache (a hit needs no rules
    // bundle) and reports the same findings.
    let cfg = Config {
        categories: Some(vec![
            Category("financial".into()),
            Category("secret".into()),
        ]),
        ..Config::default()
    };
    let mut g = RiskGrep::with_cache_dir(cfg, None, Some(cache.path().into())).unwrap();
    let again = g.scan_paths(&[path]);
    assert!(!g.bundle_loaded(), "the second scan was not a cache hit");
    assert_eq!(rules(&again.targets[0].evidence), fired);
}
