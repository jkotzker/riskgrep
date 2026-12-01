//! Computes the digest of each built-in ruleset (the crate's `rulesets/`
//! directory, which the library embeds) so that the rules-bundle key needs no
//! hashing of the embedded sources at run time.

#[path = "src/ruleset_digest.rs"]
mod ruleset_digest;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// `(path relative to dir, bytes)` of every file a ruleset in `dir` loads.
fn ruleset_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).expect("read ruleset directory") {
            let p = entry.expect("ruleset directory entry").path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(dir)
                .expect("inside ruleset")
                .to_str()
                .expect("UTF-8 ruleset file name")
                .to_string();
            if ruleset_digest::is_ruleset_file(&rel) {
                out.push((rel, fs::read(&p).expect("read ruleset file")));
            }
        }
    }
    out
}

/// `id`, `categories`, and `enabled_by_default` (default `true`) of the
/// ruleset in `dir`, which the library also reads at run time when it
/// assembles the ruleset; a unit test checks the two agree.
/// A manifest's `id`, `categories`, and `enabled_by_default`.
type ManifestFields = (String, Vec<String>, bool);

fn manifest_fields(dir: &Path) -> ManifestFields {
    let text = fs::read_to_string(dir.join("ruleset.toml")).expect("read ruleset.toml");
    let t: toml::Table = toml::from_str(&text).expect("parse ruleset.toml");
    let id = t["id"].as_str().expect("manifest id").to_string();
    let cats = t["categories"]
        .as_array()
        .expect("manifest categories")
        .iter()
        .map(|c| c.as_str().expect("category name").to_string())
        .collect();
    let enabled = t
        .get("enabled_by_default")
        .is_none_or(|v| v.as_bool().expect("enabled_by_default is a boolean"));
    (id, cats, enabled)
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest.join("rulesets");
    println!("cargo:rerun-if-changed={}", root.display());
    println!("cargo:rerun-if-changed=src/ruleset_digest.rs");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
        .expect("read rulesets")
        .map(|e| e.expect("rulesets entry").path())
        .filter(|p| p.join("ruleset.toml").is_file())
        .collect();
    dirs.sort();
    let mut manifests: Vec<(String, ManifestFields)> = Vec::new();
    let mut out = String::from(
        "/// Digest of each built-in ruleset's files, by directory name.\n\
         pub(crate) static BUILTIN_DIGESTS: &[(&str, [u8; 32])] = &[\n",
    );
    for d in dirs {
        let name = d
            .file_name()
            .and_then(|n| n.to_str())
            .expect("UTF-8 ruleset directory name");
        let files = ruleset_files(&d);
        let digest =
            ruleset_digest::files_digest(files.iter().map(|(p, b)| (p.clone(), b.as_slice())));
        writeln!(out, "    ({name:?}, {digest:?}),").expect("write to string");
        manifests.push((name.to_string(), manifest_fields(&d)));
    }
    out.push_str("];\n");
    out.push_str(
        "/// Each built-in ruleset's manifest fields, by directory name: id,\n\
         /// categories, and `enabled_by_default`.\n\
         pub(crate) static BUILTIN_MANIFESTS: &[(&str, &str, &[&str], bool)] = &[\n",
    );
    for (name, (id, cats, enabled)) in &manifests {
        writeln!(out, "    ({name:?}, {id:?}, &{cats:?}, {enabled}),").expect("write to string");
    }
    out.push_str("];\n");
    let dest = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("builtin_digests.rs");
    fs::write(dest, out).expect("write builtin_digests.rs");
}
