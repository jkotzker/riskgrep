use riskgrep_core::bundle::{
    bundle_key, bundle_key_for_version, load_or_compile, load_or_compile_keyed, Sidecar,
};
use riskgrep_core::paths::ensure_private_dir;
use riskgrep_core::ruleset::{builtin_rulesets, Ruleset};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const RULE: &str = r#"rule tok { meta:
 category = "secrets"
 weight = 50
 strings: $a = "AKIA" condition: $a }"#;

fn write_ruleset(dir: &Path, id: &str, src: &str) -> Ruleset {
    fs::write(
        dir.join("ruleset.toml"),
        format!(
            "id = \"{id}\"\nversion = \"1\"\nlicence = \"MIT\"\ndescription = \"t\"\ncategories = [\"secrets\"]\n"
        ),
    )
    .unwrap();
    fs::write(dir.join("a.yar"), src).unwrap();
    fs::create_dir_all(dir.join("stopwords")).unwrap();
    fs::write(dir.join("stopwords/common.txt"), "foo\n\nbar\n").unwrap();
    Ruleset::load_dir(dir).unwrap()
}

#[test]
fn load_dir_reads_files() {
    let d = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    assert_eq!(rs.id, "t1");
    assert_eq!(rs.categories[0].0, "secrets");
    assert_eq!(rs.sources.len(), 1);
    assert_eq!(rs.stopwords["common"], vec!["foo", "bar"]);
}

#[test]
fn builtin_rulesets_embed_shipped_rulesets() {
    let ids: Vec<String> = builtin_rulesets().into_iter().map(|r| r.id).collect();
    assert!(ids.iter().any(|i| i == "biometric_embeddings"));
}

#[test]
fn bundle_cached_second_load() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b1 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b1.compiled);
    assert!(b1.meta.contains_key("t1:tok"));
    assert_eq!(b1.stopwords["common"].len(), 2);
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(!b2.compiled);
    assert_eq!(b1.hash, b2.hash);
    assert!(b2.meta.contains_key("t1:tok"));
    let file = c.path().join("bundles").join(format!("{}.yxb", b1.hash));
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn bundle_key_changes_with_source() {
    let d = tempfile::tempdir().unwrap();
    let rs1 = write_ruleset(d.path(), "t1", RULE);
    let rs2 = write_ruleset(d.path(), "t1", &RULE.replace("AKIA", "ASIA"));
    assert_ne!(bundle_key(&[&rs1]), bundle_key(&[&rs2]));
    assert_eq!(bundle_key(&[&rs1]), bundle_key(&[&rs1]));
}

#[test]
fn bundle_key_changes_with_stopwords() {
    let d = tempfile::tempdir().unwrap();
    let rs1 = write_ruleset(d.path(), "t1", RULE);
    fs::write(d.path().join("stopwords/common.txt"), "foo\nbaz\n").unwrap();
    let rs2 = Ruleset::load_dir(d.path()).unwrap();
    assert_ne!(bundle_key(&[&rs1]), bundle_key(&[&rs2]));
    // A new list changes it too.
    fs::write(d.path().join("stopwords/more.txt"), "foo\nbar\n").unwrap();
    fs::write(d.path().join("stopwords/common.txt"), "foo\n\nbar\n").unwrap();
    let rs3 = Ruleset::load_dir(d.path()).unwrap();
    assert_ne!(bundle_key(&[&rs1]), bundle_key(&[&rs3]));
}

#[test]
fn bundle_key_includes_riskgrep_version() {
    let d = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    assert_eq!(
        bundle_key(&[&rs]),
        bundle_key_for_version(env!("CARGO_PKG_VERSION"), &[&rs])
    );
    assert_ne!(
        bundle_key_for_version("0.1.0", &[&rs]),
        bundle_key_for_version("0.1.1", &[&rs])
    );
    let builtin = builtin_rulesets();
    let refs: Vec<&Ruleset> = builtin.iter().collect();
    assert_ne!(
        bundle_key_for_version("0.1.0", &refs),
        bundle_key_for_version("0.1.1", &refs)
    );
}

#[test]
fn builtin_sources_are_borrowed() {
    for rs in builtin_rulesets() {
        assert!(!rs.sources.is_empty());
        for (name, src) in &rs.sources {
            assert!(
                matches!(src, std::borrow::Cow::Borrowed(_)),
                "{} {name} was copied",
                rs.id
            );
        }
    }
}

#[test]
fn sidecar_policies() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let key = bundle_key(&[&rs]);
    let b = load_or_compile_keyed(&[&rs], c.path(), &key, Sidecar::IfMissing).unwrap();
    assert!(b.compiled);
    assert_eq!(b.hash, key);
    let side = c.path().join("bundles").join(format!("{key}.meta.json"));
    let load = |policy| {
        let b = load_or_compile_keyed(&[&rs], c.path(), &key, policy).unwrap();
        assert!(!b.compiled);
    };
    // IfMissing: an existing sidecar is not parsed again, even when corrupt.
    fs::write(&side, b"{not json").unwrap();
    load(Sidecar::IfMissing);
    assert_eq!(fs::read(&side).unwrap(), b"{not json");
    // Known bad (the caller failed to read it): rewritten.
    load(Sidecar::Rewrite);
    assert!(riskgrep_core::bundle::load_meta_sidecar(c.path(), &key).is_some());
    // Missing: rewritten under either policy.
    fs::remove_file(&side).unwrap();
    load(Sidecar::IfMissing);
    assert!(riskgrep_core::bundle::load_meta_sidecar(c.path(), &key).is_some());
}

#[test]
fn corrupt_bundle_recompiles() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b1 = load_or_compile(&[&rs], c.path()).unwrap();
    let file = c.path().join("bundles").join(format!("{}.yxb", b1.hash));
    fs::write(&file, b"garbage").unwrap();
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b2.compiled);
    assert!(!load_or_compile(&[&rs], c.path()).unwrap().compiled);
}

#[test]
fn invalid_metadata_fails_load_naming_rule() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", &RULE.replace("weight = 50", "weight = 500"));
    let e = load_or_compile(&[&rs], c.path()).err().unwrap();
    assert!(e.to_string().contains("tok"), "{e}");
}

#[test]
fn missing_stopword_list_fails_load() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let src = RULE.replace(
        "weight = 50",
        "weight = 50\n post = \"stopwords\"\n stopwords = \"nolist\"",
    );
    let rs = write_ruleset(d.path(), "t1", &src);
    let e = load_or_compile(&[&rs], c.path()).err().unwrap();
    assert!(e.to_string().contains("nolist"), "{e}");
}

#[test]
fn cache_dir_private() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("sub");
    fs::create_dir(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    ensure_private_dir(&p).unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let q = d.path().join("new/deeper");
    ensure_private_dir(&q).unwrap();
    assert_eq!(
        fs::metadata(&q).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn unwritable_cache_is_bypassed_with_warning() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let not_a_dir = c.path().join("file");
    fs::write(&not_a_dir, b"x").unwrap();
    let b = load_or_compile(&[&rs], &not_a_dir).unwrap();
    assert!(b.compiled);
    assert!(b.cache_warning.is_some());
}

#[test]
fn loose_mode_bundle_not_used() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b1 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b1.cache_warning.is_none());
    let file = c.path().join("bundles").join(format!("{}.yxb", b1.hash));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b2.compiled);
    assert!(b2.cache_warning.is_some());
}

#[test]
fn symlinked_bundle_not_used() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b1 = load_or_compile(&[&rs], c.path()).unwrap();
    let file = c.path().join("bundles").join(format!("{}.yxb", b1.hash));
    let real = c.path().join("bundles").join("real");
    fs::rename(&file, &real).unwrap();
    std::os::unix::fs::symlink(&real, &file).unwrap();
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b2.compiled);
    assert!(b2.cache_warning.is_some());
}

#[test]
fn corrupt_bundle_sets_warning() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b1 = load_or_compile(&[&rs], c.path()).unwrap();
    let file = c.path().join("bundles").join(format!("{}.yxb", b1.hash));
    fs::write(&file, b"garbage").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(b2.compiled && b2.cache_warning.is_some());
}

#[test]
fn concurrent_compiles_same_key() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                load_or_compile(&[&rs], c.path()).unwrap();
            });
        }
    });
}

#[test]
fn compile_uncached_sets_warning() {
    let d = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b = riskgrep_core::bundle::compile_uncached(&[&rs]).unwrap();
    assert!(b.compiled);
    assert_eq!(
        b.cache_warning.as_deref(),
        Some("cache disabled: no absolute cache directory")
    );
}

#[test]
fn meta_sidecar_written_private_and_read_back() {
    let d = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let rs = write_ruleset(d.path(), "t1", RULE);
    let b = load_or_compile(&[&rs], c.path()).unwrap();
    let side = c
        .path()
        .join("bundles")
        .join(format!("{}.meta.json", b.hash));
    assert_eq!(
        fs::metadata(&side).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let m = riskgrep_core::bundle::load_meta_sidecar(c.path(), &b.hash).unwrap();
    assert_eq!(m, b.meta);
    // A loose mode or a corrupt sidecar is not used.
    fs::set_permissions(&side, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(riskgrep_core::bundle::load_meta_sidecar(c.path(), &b.hash).is_none());
    fs::set_permissions(&side, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&side, b"{not json").unwrap();
    assert!(riskgrep_core::bundle::load_meta_sidecar(c.path(), &b.hash).is_none());
    // A cached load with a bad sidecar rewrites it.
    let b2 = load_or_compile(&[&rs], c.path()).unwrap();
    assert!(!b2.compiled);
    assert!(riskgrep_core::bundle::load_meta_sidecar(c.path(), &b.hash).is_some());
}

// ---- damage to the cached files ----

mod damage {
    use super::{write_ruleset, RULE};
    use riskgrep_core::bundle::{load_meta_sidecar, load_or_compile, Bundle};
    use riskgrep_core::meta::RuleMeta;
    use riskgrep_core::ruleset::Ruleset;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// One rule compiled into a cache of its own, and the two files written.
    struct Cached {
        dir: TempDir,
        _source: TempDir,
        ruleset: Ruleset,
        first: Bundle,
        rules: Vec<u8>,
        metadata: Vec<u8>,
    }

    impl Cached {
        fn new() -> Cached {
            Cached::of(RULE)
        }

        fn of(rule: &str) -> Cached {
            let source = tempfile::tempdir().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let ruleset = write_ruleset(source.path(), "t1", rule);
            let first = load_or_compile(&[&ruleset], dir.path()).unwrap();
            assert!(first.compiled && first.cache_warning.is_none());
            let file = |ext| {
                dir.path()
                    .join("bundles")
                    .join(format!("{}.{ext}", first.hash))
            };
            let rules = fs::read(file("yxb")).unwrap();
            let metadata = fs::read(file("meta.json")).unwrap();
            Cached {
                dir,
                _source: source,
                ruleset,
                first,
                rules,
                metadata,
            }
        }

        fn load(&self) -> Bundle {
            load_or_compile(&[&self.ruleset], self.dir.path()).unwrap()
        }

        fn file(&self, ext: &str) -> PathBuf {
            let name = format!("{}.{ext}", self.first.hash);
            self.dir.path().join("bundles").join(name)
        }

        /// With `bytes` as the compiled rules, a load compiles them again and
        /// says so, and both files are those of the first load: nothing of
        /// `bytes` was used.
        fn recompiles(&self, bytes: &[u8], what: &str) {
            fs::write(self.file("yxb"), bytes).unwrap();
            let b = self.load();
            assert!(b.compiled, "{what}: used as it was");
            assert!(b.cache_warning.is_some(), "{what}: not said");
            let written = |ext, first: &[u8]| fs::read(self.file(ext)).unwrap() == first;
            assert!(written("yxb", &self.rules), "{what}: other rules");
            assert!(written("meta.json", &self.metadata), "{what}: metadata");
            let again = self.load();
            assert!(!again.compiled, "{what}: compiled each time");
            assert!(again.cache_warning.is_none(), "{what}");
        }

        fn metadata(&self) -> Option<HashMap<String, RuleMeta>> {
            load_meta_sidecar(self.dir.path(), &self.first.hash)
        }

        /// With `bytes` as the metadata, none is read.
        fn ignores_metadata(&self, bytes: &[u8], what: &str) {
            fs::write(self.file("meta.json"), bytes).unwrap();
            assert!(self.metadata().is_none(), "{what}: used as it was");
        }

        /// Then a load writes it again from the compiled rules.
        fn rewrites_metadata(&self, bytes: &[u8], what: &str) {
            self.ignores_metadata(bytes, what);
            assert!(!self.load().compiled, "{what}: the rules are whole");
            assert_eq!(self.metadata().as_ref(), Some(&self.first.meta), "{what}");
        }
    }

    /// `bytes` with `mask` flipped at `at`.
    fn flipped(bytes: &[u8], at: usize, mask: u8) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[at] ^= mask;
        out
    }

    #[test]
    fn a_flipped_bit_in_the_text_of_a_rule_recompiles() {
        let c = Cached::new();
        let whole = &c.rules;
        let places: Vec<usize> = (0..whole.len() - 4)
            .filter(|&i| &whole[i..i + 4] == b"AKIA")
            .collect();
        assert!(!places.is_empty());
        for at in places {
            c.recompiles(&flipped(whole, at, 1), &format!("bit at {at}"));
        }
    }

    #[test]
    fn an_inverted_byte_anywhere_recompiles() {
        let c = Cached::new();
        let whole = &c.rules;
        let spread = (0..whole.len()).step_by(whole.len() / 40);
        // The last bytes are the checksum.
        for at in spread.chain(whole.len() - 20..whole.len()) {
            c.recompiles(&flipped(whole, at, 0xff), &format!("byte at {at}"));
        }
    }

    #[test]
    fn a_bundle_cut_short_or_grown_recompiles() {
        let c = Cached::new();
        let whole = &c.rules;
        for len in [0, 1, whole.len() / 2, whole.len() - 1] {
            c.recompiles(&whole[..len], &format!("first {len} bytes"));
        }
        let grown = [&whole[..], &[0; 512]].concat();
        c.recompiles(&grown, "zeros behind it");
        let mut zeros = whole.clone();
        zeros.fill(0);
        c.recompiles(&zeros, "all zeros");
    }

    #[test]
    fn a_bundle_without_a_checksum_recompiles() {
        // What 1.5.0 and earlier wrote: the serialized rules and nothing else.
        let c = Cached::new();
        c.recompiles(&c.first.rules.serialize().unwrap(), "no checksum");
    }

    #[test]
    fn damage_to_both_files_leaves_two_whole_ones() {
        let c = Cached::new();
        fs::write(c.file("meta.json"), &c.metadata[..9]).unwrap();
        c.recompiles(&flipped(&c.rules, 99, 1), "both");
    }

    #[test]
    fn the_whole_files_of_other_rules_are_not_used() {
        let c = Cached::new();
        let other = Cached::of(&RULE.replace("AKIA", "ASIA").replace("50", "10"));
        c.recompiles(&other.rules, "other rules");
        c.rewrites_metadata(&other.metadata, "metadata of other rules");
    }

    #[test]
    fn damaged_metadata_is_not_used_and_written_again() {
        let c = Cached::new();
        let whole = &c.metadata;
        // Still metadata that parses, with another weight.
        let weight = b"\"weight\":50";
        let at = (0..whole.len())
            .find(|&i| whole[i..].starts_with(weight))
            .expect("the weight of the rule");
        let lower = flipped(whole, at + weight.len() - 2, b'5' ^ b'1');
        c.rewrites_metadata(&lower, "another weight");
        for at in 0..whole.len() {
            c.ignores_metadata(&flipped(whole, at, 1), &format!("bit at {at}"));
        }
        for len in 0..whole.len() {
            c.ignores_metadata(&whole[..len], &format!("first {len} bytes"));
        }
    }

    #[test]
    fn metadata_without_a_checksum_is_written_again() {
        // What 1.5.0 and earlier wrote: the JSON and nothing else.
        let c = Cached::new();
        let sorted: BTreeMap<_, _> = c.first.meta.iter().collect();
        c.rewrites_metadata(&serde_json::to_vec(&sorted).unwrap(), "no checksum");
    }
}

// ---- pruning ----

mod pruning {
    use riskgrep_core::bundle::prune_bundles;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    const DAY: u64 = 86_400;

    fn key(c: char) -> String {
        c.to_string().repeat(64)
    }

    /// Write `name` in `bundles/` with `bytes` bytes, last modified `age_days` ago.
    fn put(cache: &Path, name: &str, bytes: usize, age_days: f64, now: SystemTime) -> PathBuf {
        let dir = cache.join("bundles");
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        fs::write(&p, vec![0u8; bytes]).unwrap();
        let f = fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(now - Duration::from_secs_f64(age_days * DAY as f64))
            .unwrap();
        p
    }

    fn set(keys: &[String]) -> BTreeSet<String> {
        keys.iter().cloned().collect()
    }

    #[test]
    fn removes_old_unprotected_bundles_with_their_metadata() {
        let d = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let (cur, old, young) = (key('a'), key('b'), key('c'));
        let kept = [
            put(d.path(), &format!("{cur}.yxb"), 100, 90.0, now),
            put(d.path(), &format!("{cur}.meta.json"), 10, 90.0, now),
            put(d.path(), &format!("{young}.yxb"), 100, 5.0, now),
        ];
        let gone = [
            put(d.path(), &format!("{old}.yxb"), 100, 40.0, now),
            put(d.path(), &format!("{old}.meta.json"), 10, 40.0, now),
        ];
        let r = prune_bundles(
            d.path(),
            &set(std::slice::from_ref(&cur)),
            Duration::from_secs(30 * DAY),
            now,
            false,
        )
        .unwrap();
        assert_eq!(r.removed_keys, vec![old]);
        assert_eq!((r.removed_files, r.removed_bytes), (2, 110));
        assert_eq!(r.kept_keys, set(&[cur, young]));
        assert_eq!(r.kept_bytes, 210);
        assert!(kept.iter().all(|p| p.exists()));
        assert!(gone.iter().all(|p| !p.exists()));
    }

    #[test]
    fn a_recent_metadata_file_keeps_the_bundle() {
        let d = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let k = key('d');
        let bundle = put(d.path(), &format!("{k}.yxb"), 100, 90.0, now);
        put(d.path(), &format!("{k}.meta.json"), 10, 1.0, now);
        let r = prune_bundles(
            d.path(),
            &set(&[]),
            Duration::from_secs(30 * DAY),
            now,
            false,
        )
        .unwrap();
        assert!(r.removed_keys.is_empty());
        assert!(bundle.exists());
    }

    #[test]
    fn removes_stray_temporary_files_after_a_day_and_ignores_other_names() {
        let d = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let k = key('e');
        let old_tmp = put(d.path(), &format!("{k}.yxb.tmp-1-0"), 50, 2.0, now);
        let new_tmp = put(d.path(), &format!("{k}.yxb.tmp-2-0"), 50, 0.1, now);
        let other = put(d.path(), "notes.txt", 50, 400.0, now);
        let short = put(d.path(), "abc.yxb", 50, 400.0, now);
        let r = prune_bundles(
            d.path(),
            &set(&[]),
            Duration::from_secs(30 * DAY),
            now,
            false,
        )
        .unwrap();
        assert_eq!((r.removed_files, r.removed_bytes), (1, 50));
        assert!(r.removed_keys.is_empty());
        assert!(!old_tmp.exists());
        assert!([new_tmp, other, short].iter().all(|p| p.exists()));
    }

    #[test]
    fn dry_run_reports_and_deletes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let k = key('f');
        let p = put(d.path(), &format!("{k}.yxb"), 100, 90.0, now);
        let r = prune_bundles(
            d.path(),
            &set(&[]),
            Duration::from_secs(30 * DAY),
            now,
            true,
        )
        .unwrap();
        assert_eq!((r.removed_keys.len(), r.removed_bytes), (1, 100));
        assert!(p.exists());
    }

    #[test]
    fn a_missing_bundle_directory_is_nothing_to_prune() {
        let d = tempfile::tempdir().unwrap();
        let r = prune_bundles(
            d.path(),
            &set(&[]),
            Duration::ZERO,
            SystemTime::now(),
            false,
        )
        .unwrap();
        assert_eq!(r.removed_files, 0);
        assert!(!d.path().join("bundles").exists());
    }
}
