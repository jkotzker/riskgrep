//! End-to-end tests of `riskgrep scan --format sarif`. Every run gets a
//! temporary HOME so no real user configuration is read. Secrets are
//! generated at run time, and no assertion message holds one.

#[path = "support/schema.rs"]
mod schema;

use assert_cmd::Command;
use riskgrep_core::synth;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const SCHEMA: &str = include_str!("data/sarif/sarif-schema-2.1.0.json");

/// One HOME (and so one rules cache) for every run: no test writes a user
/// configuration.
fn home() -> &'static Path {
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    HOME.get_or_init(|| tempfile::tempdir().unwrap()).path()
}

/// A git repository in a temporary directory.
struct Repo {
    dir: tempfile::TempDir,
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    /// The SARIF log, after it has passed the SARIF 2.1.0 schema.
    fn sarif(&self) -> Value {
        let log: Value = serde_json::from_str(&self.stdout).expect("stdout is JSON");
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let errors = schema::validate(&schema, &log);
        assert!(errors.is_empty(), "schema errors: {errors:#?}");
        log
    }
}

impl Repo {
    fn new() -> Repo {
        let repo = Repo {
            dir: tempfile::tempdir().unwrap(),
        };
        let out = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo.dir.path())
            .env("HOME", home())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap();
        assert!(out.status.success(), "git init failed");
        repo
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let p = self.dir.path().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn run_in(&self, sub: &str, args: &[&str], stdin: Option<&[u8]>) -> Run {
        let cwd = self.dir.path().join(sub);
        let mut c = Command::cargo_bin("riskgrep").unwrap();
        c.current_dir(&cwd)
            .env("HOME", home())
            .env("XDG_CACHE_HOME", home().join(".cache"))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(args);
        if let Some(bytes) = stdin {
            c.write_stdin(bytes.to_vec());
        }
        let out = c.output().unwrap();
        Run {
            code: out.status.code().expect("exit code"),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    fn sarif(&self, args: &[&str]) -> Run {
        let mut a = vec!["scan", "--format", "sarif"];
        a.extend_from_slice(args);
        self.run_in("", &a, None)
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut a = vec!["scan", "--format", "json"];
        a.extend_from_slice(args);
        let r = self.run_in("", &a, None);
        (r.code, serde_json::from_str(&r.stdout).unwrap())
    }
}

fn aws(seed: u64) -> String {
    synth::fake_secret("aws_access_key", seed)
}

/// A key on line 3.
fn key_text(key: &str) -> String {
    format!("one\ntwo\nlet id = \"{key}\";\nfour\n")
}

fn results(log: &Value) -> &Vec<Value> {
    log["runs"][0]["results"].as_array().unwrap()
}

fn rules(log: &Value) -> &Vec<Value> {
    log["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
}

fn artifacts(log: &Value) -> &Vec<Value> {
    log["runs"][0]["artifacts"].as_array().unwrap()
}

fn notifications(log: &Value) -> Vec<Value> {
    log["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn physical(result: &Value) -> &Value {
    &result["locations"][0]["physicalLocation"]
}

fn uri(result: &Value) -> &str {
    physical(result)["artifactLocation"]["uri"]
        .as_str()
        .unwrap()
}

fn results_at<'a>(log: &'a Value, at: &str) -> Vec<&'a Value> {
    results(log).iter().filter(|r| uri(r) == at).collect()
}

/// Every object key anywhere in `v`.
fn keys(v: &Value, into: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                into.insert(k.clone());
                keys(v, into);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| keys(v, into)),
        _ => {}
    }
}

#[test]
fn log_names_the_tool_and_one_rule_per_riskgrep_rule() {
    let repo = Repo::new();
    // One ruleset: `rules list` compiles without the cache.
    repo.write(".riskgrep.toml", "rulesets = [\"biometric_embeddings\"]\n");
    repo.write("voiceprint.npy", synth::npy("<f4", &[192]));
    let log = repo.sarif(&["voiceprint.npy"]).sarif();
    assert_eq!(log["version"], "2.1.0");
    let driver = &log["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "RiskGrep");
    assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));

    let listed = repo.run_in("", &["rules", "list"], None).stdout;
    // `ruleset  rule  category  weight`, one line per enabled rule.
    let listed: BTreeMap<String, (String, f64)> = listed
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (
                format!("{}:{}", f[0], f[1]),
                (f[2].to_string(), f[3].parse().unwrap()),
            )
        })
        .collect();
    assert!(!results(&log).is_empty());
    assert_eq!(rules(&log).len(), listed.len());
    let mut ids = BTreeSet::new();
    for r in rules(&log) {
        let id = r["id"].as_str().unwrap();
        assert!(ids.insert(id), "rule {id} listed twice");
        let (category, weight) = &listed[id];
        assert_eq!(r["properties"]["category"], category.as_str(), "{id}");
        assert_eq!(r["properties"]["weight"].as_f64(), Some(*weight), "{id}");
        // What GitHub code scanning requires of a rule.
        for field in ["shortDescription", "fullDescription", "help"] {
            assert!(!r[field]["text"].as_str().unwrap().is_empty(), "{id}");
        }
        // Literal brackets would read as a link.
        assert!(!r["help"]["text"].as_str().unwrap().contains('['), "{id}");
        // A security severity would replace the level in GitHub's checks.
        assert!(r["properties"].get("security-severity").is_none());
    }
    for result in results(&log) {
        let i = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules(&log)[i]["id"], result["ruleId"]);
    }
}

#[test]
fn rules_follow_the_category_filter() {
    let repo = Repo::new();
    repo.write("key.txt", key_text(&aws(2)));
    let log = repo.sarif(&["--category", "secret", "key.txt"]).sarif();
    let listed = repo.run_in("", &["rules", "list"], None).stdout;
    let want: BTreeSet<String> = listed
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // A path allowlist yields no findings, so it is not a SARIF rule.
            (f[2] == "secret" && f[1] != "gitleaks_global_path_allowlist")
                .then(|| format!("{}:{}", f[0], f[1]))
        })
        .collect();
    let got: BTreeSet<String> = rules(&log)
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert!(!got.is_empty());
    assert_eq!(got, want);
    assert!(rules(&log)
        .iter()
        .all(|r| r["properties"]["category"] == "secret"));
}

#[test]
fn rules_that_cannot_be_loaded_leave_a_valid_log() {
    let repo = Repo::new();
    repo.write(
        ".riskgrep.toml",
        "[weight_overrides]\n\"secrets_core:no_such_rule\" = 1\n",
    );
    repo.write("key.txt", key_text(&aws(25)));
    let log = repo.sarif(&["key.txt"]).sarif();
    assert!(rules(&log).is_empty());
    assert!(results(&log).is_empty());
    assert_eq!(
        notifications(&log)[0]["descriptor"]["id"],
        "target-unscanned"
    );
}

#[test]
fn a_result_has_a_repository_relative_location_with_lines_and_offsets() {
    let repo = Repo::new();
    let key = aws(3);
    let text = key_text(&key);
    repo.write("sub/dir/key.txt", &text);
    // Run from a subdirectory: paths are still from the repository root.
    let run = repo.run_in("sub", &["scan", "dir/key.txt", "--format", "sarif"], None);
    assert_eq!(run.code, 0);
    let log = run.sarif();
    assert_eq!(results(&log).len(), 1);
    let r = &results(&log)[0];
    assert_eq!(r["ruleId"], "secrets_core:aws_access_token");
    let at = &physical(r)["artifactLocation"];
    assert_eq!(at["uri"], "sub/dir/key.txt");
    assert_eq!(at["uriBaseId"], "%SRCROOT%");
    let i = at["index"].as_u64().unwrap() as usize;
    assert_eq!(artifacts(&log)[i]["location"]["uri"], "sub/dir/key.txt");
    assert!(log["runs"][0]["originalUriBaseIds"]["%SRCROOT%"].is_object());
    // No absolute path of this machine for a file inside the repository.
    assert!(!run.stdout.contains("file:"));

    let region = &physical(r)["region"];
    assert_eq!(region["startLine"], 3);
    assert_eq!(region["endLine"], 3);
    let start = region["properties"]["byteStart"].as_u64().unwrap() as usize;
    let end = region["properties"]["byteEnd"].as_u64().unwrap() as usize;
    assert!(text[start..end].contains(&key), "offsets cover the match");
    // SARIF requires a region's byte and line properties to describe the
    // same range, which whole lines and a match's offsets do not.
    assert!(region.get("byteOffset").is_none());

    assert!(r["properties"]["scores"]["secret"].as_f64().unwrap() > 0.0);
    assert_eq!(r["properties"]["category"], "secret");
    let run_scores = &log["runs"][0]["properties"]["scores"];
    assert_eq!(run_scores["secret"], r["properties"]["scores"]["secret"]);
}

#[test]
fn every_match_is_its_own_result() {
    let repo = Repo::new();
    repo.write(
        "two.txt",
        format!("a = \"{}\"\n\nb = \"{}\"\n", aws(4), aws(5)),
    );
    let log = repo.sarif(&["two.txt"]).sarif();
    let lines: Vec<u64> = results(&log)
        .iter()
        .map(|r| physical(r)["region"]["startLine"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [1, 3]);
    assert!(results(&log)
        .iter()
        .all(|r| r["locations"].as_array().unwrap().len() == 1));
}

#[test]
fn uris_are_percent_encoded() {
    let repo = Repo::new();
    repo.write("a dir/k\u{e9}y 100%#?:[1].txt", key_text(&aws(6)));
    let log = repo.sarif(&["a dir"]).sarif();
    assert_eq!(
        uri(&results(&log)[0]),
        "a%20dir/k%C3%A9y%20100%25%23%3F%3A%5B1%5D.txt"
    );
}

#[test]
fn a_file_outside_the_repository_has_an_absolute_uri() {
    let repo = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("key.txt");
    fs::write(&file, key_text(&aws(7))).unwrap();
    let log = repo.sarif(&[file.to_str().unwrap()]).sarif();
    let at = &physical(&results(&log)[0])["artifactLocation"];
    let u = at["uri"].as_str().unwrap();
    assert!(u.starts_with("file:///") && u.ends_with("/key.txt"), "{u}");
    assert!(at.get("uriBaseId").is_none());
}

/// The category's `level` for each target: `error` exactly when the target
/// meets the category's `--fail-at` threshold.
#[test]
fn levels_follow_fail_at() {
    let repo = Repo::new();
    repo.write("key.txt", key_text(&aws(8)));
    let generic = synth::fake_secret("generic_api_key_assignment", 5);
    repo.write("generic.txt", format!("{generic}\n"));
    let (_, json) = repo.json(&["."]);
    let score = |name: &str| {
        json["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["target"].as_str().unwrap().ends_with(name))
            .unwrap()["scores"]["secret"]
            .as_f64()
            .unwrap()
    };
    assert!(score("key.txt") > score("generic.txt"));
    let between = format!("secret={}", score("key.txt"));

    let levels = |args: &[&str]| {
        let mut a = args.to_vec();
        a.push(".");
        let run = repo.sarif(&a);
        let (json_code, _) = repo.json(&a);
        assert_eq!(run.code, json_code, "exit status is the format's own");
        let log = run.sarif();
        assert_eq!(
            log["runs"][0]["invocations"][0]["exitCode"].as_i64(),
            Some(i64::from(run.code))
        );
        let of = |at: &str| {
            let l: BTreeSet<String> = results_at(&log, at)
                .iter()
                .map(|r| r["level"].as_str().unwrap().to_string())
                .collect();
            l.into_iter().collect::<Vec<_>>().join(",")
        };
        (run.code, of("key.txt"), of("generic.txt"))
    };
    assert_eq!(
        levels(&["--fail-at", &between]),
        (1, "error".into(), "note".into())
    );
    assert_eq!(
        levels(&["--fail-at", "secret=50"]),
        (1, "error".into(), "error".into())
    );
    assert_eq!(
        levels(&["--fail-at", "secret=100"]),
        (0, "note".into(), "note".into())
    );
    // A threshold on another category gates nothing here.
    assert_eq!(
        levels(&["--fail-at", "biometric=1"]),
        (0, "warning".into(), "warning".into())
    );
    assert_eq!(levels(&[]), (0, "warning".into(), "warning".into()));
}

#[test]
fn a_rule_that_adds_nothing_to_a_score_is_a_note() {
    let repo = Repo::new();
    repo.write(
        ".riskgrep.toml",
        "[weight_overrides]\n\"secrets_core:aws_access_token\" = 0\n",
    );
    repo.write("key.txt", key_text(&aws(9)));
    let log = repo.sarif(&["key.txt"]).sarif();
    assert_eq!(results(&log)[0]["level"], "note");
}

/// An archive with a member, a nested archive, and an image.
fn archive(first: &str, second: &str) -> Vec<u8> {
    let inner = synth::zip(&[("k.txt", key_text(second).into_bytes())]);
    synth::zip(&[
        ("dir/con fig.env", key_text(first).into_bytes()),
        ("inner.zip", inner),
    ])
}

#[test]
fn a_member_result_points_at_the_archive_and_nests_the_member() {
    let repo = Repo::new();
    repo.write("b.zip", archive(&aws(10), &aws(11)));
    let log = repo.sarif(&["b.zip"]).sarif();
    let all = results(&log);
    assert_eq!(all.len(), 2);
    for (member, chain) in [
        ("dir/con fig.env", vec!["dir/con%20fig.env"]),
        ("inner.zip!/k.txt", vec!["inner.zip", "k.txt"]),
    ] {
        let r = all
            .iter()
            .find(|r| r["properties"]["member"] == member)
            .unwrap();
        // The primary location is the file in the repository, on a line it
        // has: the member's lines are not the archive's.
        assert_eq!(uri(r), "b.zip");
        assert_eq!(physical(r)["region"]["startLine"], 1);
        assert!(physical(r)["region"].get("properties").is_none());
        let message = r["message"]["text"].as_str().unwrap();
        assert!(message.contains(member), "{message}");
        assert!(message.contains("line 3"), "{message}");

        // The related location is the member, nested under the archive.
        let related = &r["relatedLocations"][0]["physicalLocation"];
        assert_eq!(related["region"]["startLine"], 3);
        assert!(related["region"]["properties"]["byteEnd"].is_u64());
        assert!(related["artifactLocation"].get("uriBaseId").is_none());
        let mut i = related["artifactLocation"]["index"].as_u64().unwrap() as usize;
        for part in chain.iter().rev() {
            let a = &artifacts(&log)[i];
            assert_eq!(a["location"]["uri"], *part);
            assert!(a["location"].get("uriBaseId").is_none());
            i = a["parentIndex"].as_u64().unwrap() as usize;
        }
        assert_eq!(artifacts(&log)[i]["location"]["uri"], "b.zip");
        assert!(artifacts(&log)[i].get("parentIndex").is_none());
    }
}

#[test]
fn member_fingerprints_depend_on_the_place_not_the_secret() {
    let repo = Repo::new();
    let prints = |first: u64, second: u64| {
        repo.write("b.zip", archive(&aws(first), &aws(second)));
        let log = repo.sarif(&["b.zip"]).sarif();
        results(&log)
            .iter()
            .map(|r| {
                r["partialFingerprints"]["primaryLocationLineHash"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect::<Vec<_>>()
    };
    let before = prints(12, 13);
    assert_eq!(before.iter().collect::<BTreeSet<_>>().len(), 2);
    assert_eq!(before, prints(14, 15));
    // A file's results are left for the uploader to fingerprint from source.
    repo.write("key.txt", key_text(&aws(16)));
    let log = repo.sarif(&["key.txt"]).sarif();
    assert!(results(&log)[0].get("partialFingerprints").is_none());
}

#[test]
fn a_finding_without_a_line_says_so() {
    let repo = Repo::new();
    repo.write("voiceprint.npy", synth::npy("<f4", &[192]));
    let log = repo.sarif(&["voiceprint.npy"]).sarif();
    assert!(!results(&log).is_empty());
    for r in results(&log) {
        assert_eq!(r["properties"]["category"], "biometric");
        assert_eq!(physical(r)["region"]["startLine"], 1);
        assert_eq!(r["properties"]["lineKnown"], false);
    }
}

#[test]
fn targets_not_read_are_notifications_not_clean_results() {
    let repo = Repo::new();
    repo.write(".riskgrep.toml", synth::PART_LIMITS);
    let part = synth::partly_read_files(false).remove(0);
    repo.write(part.name, &part.bytes);
    repo.write("image.png", synth::png_1x1());
    let run = repo.sarif(&[part.name, "image.png", "missing.txt"]);
    assert_eq!(run.code, 0);
    let log = run.sarif();
    assert!(results(&log).is_empty());
    let invocation = &log["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], true);
    let seen: BTreeMap<String, (String, String)> = notifications(&log)
        .iter()
        .map(|n| {
            let at = n["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap();
            assert!(!n["message"]["text"].as_str().unwrap().is_empty());
            (
                at.to_string(),
                (
                    n["descriptor"]["id"].as_str().unwrap().to_string(),
                    n["level"].as_str().unwrap().to_string(),
                ),
            )
        })
        .collect();
    let want = |id: &str, level: &str| (id.to_string(), level.to_string());
    assert_eq!(seen[part.name], want("target-partial", "warning"));
    assert_eq!(seen["image.png"], want("target-skipped", "note"));
    assert_eq!(seen["missing.txt"], want("target-unscanned", "warning"));
    let declared: BTreeSet<&str> = log["runs"][0]["tool"]["driver"]["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert!(seen.values().all(|(id, _)| declared.contains(id.as_str())));
    let summary = &log["runs"][0]["properties"];
    assert_eq!(summary["partial"], 1);
    assert_eq!(summary["skipped"], 1);
    assert_eq!(summary["unscanned"], 1);
}

#[test]
fn a_blocked_target_is_an_error_notification() {
    let repo = Repo::new();
    repo.write("image.png", synth::png_1x1());
    let run = repo.sarif(&["--on-skipped", "block", "image.png"]);
    assert_eq!(run.code, 2);
    let log = run.sarif();
    assert_eq!(notifications(&log)[0]["level"], "error");
    let invocation = &log["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    assert_eq!(invocation["exitCode"], 2);
}

/// A met threshold exits 1 whatever else happened; a target that was not read
/// and blocks still makes the run incomplete.
#[test]
fn a_blocked_target_beside_a_met_threshold_is_not_a_successful_run() {
    let repo = Repo::new();
    repo.write("key.txt", key_text(&aws(26)));
    let run = repo.sarif(&["--fail-at", "secret=80", "key.txt", "missing.txt"]);
    assert_eq!(run.code, 1);
    let log = run.sarif();
    assert_eq!(notifications(&log)[0]["level"], "error");
    let invocation = &log["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    // The same target, allowed, leaves the run successful.
    let run = repo.sarif(&[
        "--fail-at",
        "secret=80",
        "--on-error",
        "allow",
        "key.txt",
        "missing.txt",
    ]);
    assert_eq!(run.code, 1);
    let log = run.sarif();
    assert_eq!(
        log["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );
}

/// A ruleset with a rule on member names whose weight depends on how many
/// matches count, and a rule that always scores.
fn tiered(repo: &Repo, tiers: &str) {
    repo.write(
        "rules/mine/ruleset.toml",
        "id = \"mine\"\nversion = \"0.1.0\"\nlicence = \"MIT\"\ndescription = \"test\"\ncategories = [\"mine\"]\n",
    );
    repo.write(
        "rules/mine/mine.yar",
        format!(
            "rule named {{ meta: category = \"mine\" weight = 40 tiers = \"{tiers}\" condition: path matches /\\.marked$/ }}\nrule word {{ meta: category = \"mine\" weight = 50 strings: $a = \"marker-word\" condition: $a }}\n"
        ),
    );
    repo.write(
        ".riskgrep.toml",
        "extra_ruleset_dirs = [\"rules/mine\"]\nrulesets = [\"mine\"]\n",
    );
    let member = || b"marker-word\n".to_vec();
    repo.write(
        "b.zip",
        synth::zip(&[
            ("a.marked", member()),
            ("b.marked", member()),
            ("c.marked", member()),
        ]),
    );
}

/// Findings about a member as a whole count once toward a tier however many
/// members they name, as in the container's score.
#[test]
fn tiers_count_matches_as_the_container_score_does() {
    // One counted match: below the tier, then in the tier that scores.
    for (tiers, score, level) in [("3:40", 50.0, "note"), ("1:40,3:0", 70.0, "warning")] {
        let repo = Repo::new();
        tiered(&repo, tiers);
        let log = repo.sarif(&["b.zip"]).sarif();
        assert_eq!(
            log["runs"][0]["properties"]["scores"]["mine"], score,
            "{tiers}"
        );
        let levels: Vec<&str> = results(&log)
            .iter()
            .filter(|r| r["ruleId"] == "mine:named")
            .map(|r| r["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, [level; 3], "{tiers}");
    }
}

#[test]
fn standard_input_is_reported() {
    let repo = Repo::new();
    let key = aws(17);
    let run = repo.run_in(
        "",
        &["scan", "--format", "sarif", "-"],
        Some(key_text(&key).as_bytes()),
    );
    let log = run.sarif();
    let r = &results(&log)[0];
    let at = &physical(r)["artifactLocation"];
    assert_eq!(at["uri"], "%3Cstdin%3E");
    assert!(at.get("uriBaseId").is_none());
    let i = at["index"].as_u64().unwrap() as usize;
    assert_eq!(artifacts(&log)[i]["roles"], json!(["standardStream"]));
}

#[test]
fn the_same_path_twice_still_validates() {
    let repo = Repo::new();
    repo.write("key.txt", key_text(&aws(18)));
    let log = repo.sarif(&["key.txt", "./key.txt"]).sarif();
    assert_eq!(artifacts(&log).len(), 1);
    assert_eq!(results(&log).len(), 2);
}

#[test]
fn an_empty_scan_validates() {
    let repo = Repo::new();
    fs::create_dir(repo.dir.path().join("empty")).unwrap();
    let log = repo.sarif(&["empty"]).sarif();
    assert!(results(&log).is_empty());
    assert!(notifications(&log).is_empty());
}

#[test]
fn output_never_holds_matched_values() {
    let repo = Repo::new();
    let secrets = [aws(19), aws(20), aws(21), aws(22)];
    let github = synth::fake_secret("github_pat", 23);
    let generic = synth::fake_secret("generic_api_key_assignment", 24);
    let generic_value = generic.split('"').nth(1).unwrap().to_string();
    repo.write("key.txt", key_text(&secrets[0]));
    repo.write("more.env", format!("TOKEN={github}\n{generic}\n"));
    repo.write("b.zip", archive(&secrets[1], &secrets[2]));
    let run = repo.run_in(
        "",
        &[
            "scan",
            "--format",
            "sarif",
            "--fail-at",
            "secret=1",
            ".",
            "-",
        ],
        Some(key_text(&secrets[3]).as_bytes()),
    );
    assert_eq!(run.code, 1);
    let log = run.sarif();
    assert!(results(&log).len() >= 6, "{}", results(&log).len());
    let mut values: Vec<&str> = secrets.iter().map(String::as_str).collect();
    values.push(&github);
    values.push(&generic_value);
    for (i, value) in values.iter().enumerate() {
        // Any twelve characters of a value, past a provider's fixed prefix.
        for part in value.as_bytes()[4..].windows(12) {
            let part = std::str::from_utf8(part).unwrap();
            assert!(!run.stdout.contains(part), "value {i} in the output");
            assert!(!run.stderr.contains(part), "value {i} on standard error");
        }
    }
    let mut seen = BTreeSet::new();
    keys(&log, &mut seen);
    for banned in ["snippet", "contextRegion", "contents", "rendered"] {
        assert!(!seen.contains(banned), "{banned} in the output");
    }
}

/// A custom ruleset's category may be any name, the fixed tag's included.
#[test]
fn a_category_named_like_the_fixed_tag_still_validates() {
    let repo = Repo::new();
    repo.write(
        "rules/mine/ruleset.toml",
        "id = \"mine\"\nversion = \"0.1.0\"\nlicence = \"MIT\"\ndescription = \"test\"\ncategories = [\"sensitive-data\"]\n",
    );
    repo.write(
        "rules/mine/mine.yar",
        "rule marker { meta: category = \"sensitive-data\" weight = 50 strings: $a = \"marker-word\" condition: $a }\n",
    );
    repo.write(
        ".riskgrep.toml",
        "extra_ruleset_dirs = [\"rules/mine\"]\nrulesets = [\"mine\"]\n",
    );
    repo.write("a.txt", "marker-word\n");
    let log = repo.sarif(&["a.txt"]).sarif();
    assert_eq!(rules(&log)[0]["id"], "mine:marker");
    assert_eq!(
        rules(&log)[0]["properties"]["tags"],
        json!(["sensitive-data"])
    );
    assert_eq!(results(&log).len(), 1);
}

/// The validator rejects what the schema forbids, so a passing log means
/// something.
#[test]
fn the_validator_rejects_invalid_logs() {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let valid = json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "t", "rules": [{"id": "r"}]}},
            "results": [{"message": {"text": "m"}, "level": "note", "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "a/b"}, "region": {"startLine": 1}}}
            ]}]
        }]
    });
    assert_eq!(schema::validate(&schema, &valid), Vec::<String>::new());
    let broken = |pointer: &str, value: Value| {
        let mut v = valid.clone();
        *v.pointer_mut(pointer).unwrap() = value;
        !schema::validate(&schema, &v).is_empty()
    };
    assert!(broken("/version", json!("2.0.0")), "enum");
    assert!(broken("/runs", json!(5)), "type");
    assert!(broken("/runs/0/tool", json!({})), "required");
    assert!(
        broken("/runs/0/tool/driver", json!({"name": "t", "nmae": 1})),
        "additionalProperties"
    );
    assert!(
        broken("/runs/0/results/0/level", json!("fatal")),
        "enum in a definition"
    );
    let physical = "/runs/0/results/0/locations/0/physicalLocation";
    assert!(
        broken(&format!("{physical}/region/startLine"), json!(0)),
        "minimum"
    );
    assert!(
        broken(&format!("{physical}/region/startLine"), json!(1.5)),
        "integer"
    );
    assert!(
        broken(physical, json!({})),
        "anyOf: a physical location names an artifact or an address"
    );
    assert!(
        broken(&format!("{physical}/artifactLocation/uri"), json!("a b")),
        "uri-reference"
    );
    assert!(
        broken(
            "/runs/0/tool/driver/rules",
            json!([{"id": "r"}, {"id": "r"}])
        ),
        "uniqueItems"
    );
}

#[test]
fn the_schema_is_the_published_one() {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    assert_eq!(
        schema["id"],
        "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
    );
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/sarif/NOTICE.md")
        .is_file());
}
