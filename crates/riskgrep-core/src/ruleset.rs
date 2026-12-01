//! Rulesets: a directory with `ruleset.toml`, `*.yar` sources, and optional
//! `stopwords/*.txt` lists.

use crate::model::Category;
use crate::ruleset_digest::files_digest;
use include_dir::{include_dir, Dir};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

static BUILTIN: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/rulesets");

include!(concat!(env!("OUT_DIR"), "/builtin_digests.rs"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq)]
pub struct Ruleset {
    pub id: String,
    pub version: String,
    pub licence: String,
    pub description: String,
    pub categories: Vec<Category>,
    /// Manifest `enabled_by_default` (default `true`): whether a run that
    /// names neither categories nor rulesets enables this ruleset. A ruleset
    /// that is off by default runs only when its id is in `rulesets` or one
    /// of its categories is in `categories`.
    pub enabled_by_default: bool,
    /// `(file name, source text)`, sorted by file name. Built-in sources
    /// borrow the embedded text.
    pub sources: Vec<(String, Cow<'static, str>)>,
    /// List name (file stem) to non-empty trimmed lines.
    pub stopwords: BTreeMap<String, Vec<String>>,
    /// Digest of the files this ruleset was loaded from (manifest, sources,
    /// stopword lists), taken at load time; computed at build time for the
    /// built-in rulesets. Changing the public fields afterwards does not
    /// change it.
    digest: [u8; 32],
    /// The directory, when an untrusted repository supplied this ruleset:
    /// errors about its files name them and do not quote them.
    untrusted_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
struct Manifest {
    id: String,
    version: String,
    licence: String,
    description: String,
    categories: Vec<String>,
    #[serde(default = "enabled")]
    enabled_by_default: bool,
}

fn enabled() -> bool {
    true
}

impl Ruleset {
    pub fn load_dir(path: &Path) -> Result<Ruleset> {
        Self::load_from(path, false)
    }

    /// [`Ruleset::load_dir`] for a directory an untrusted repository
    /// supplies: an error about one of its files, now or when the ruleset
    /// compiles, names the file and does not quote it.
    pub(crate) fn load_untrusted_dir(path: &Path) -> Result<Ruleset> {
        Self::load_from(path, true)
    }

    /// The directory an untrusted repository supplied this ruleset from.
    pub(crate) fn untrusted_dir(&self) -> Option<&Path> {
        self.untrusted_dir.as_deref()
    }

    fn load_from(path: &Path, untrusted: bool) -> Result<Ruleset> {
        let io = |p: &Path, e: std::io::Error| Error(format!("{}: {e}", p.display()));
        let manifest_path = path.join("ruleset.toml");
        let manifest = fs::read_to_string(&manifest_path).map_err(|e| io(&manifest_path, e))?;
        let mut sources = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| io(path, e))? {
            let p = entry.map_err(|e| io(path, e))?.path();
            if p.extension().is_some_and(|x| x == "yar") {
                let text = fs::read_to_string(&p).map_err(|e| io(&p, e))?;
                sources.push((file_name(&p), Cow::Owned(text)));
            }
        }
        let mut lists = Vec::new();
        let sw = path.join("stopwords");
        if sw.is_dir() {
            for entry in fs::read_dir(&sw).map_err(|e| io(&sw, e))? {
                let p = entry.map_err(|e| io(&sw, e))?.path();
                if p.extension().is_some_and(|x| x == "txt") {
                    let text = fs::read_to_string(&p).map_err(|e| io(&p, e))?;
                    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned());
                    lists.push((stem.unwrap_or_default(), Cow::Owned(text)));
                }
            }
        }
        let mut rs = Self::assemble(&manifest, None, sources, lists, None).map_err(|e| {
            Error(if untrusted {
                format!(
                    "{}: could not be read as a manifest",
                    manifest_path.display()
                )
            } else {
                format!("{}: {e}", path.display())
            })
        })?;
        rs.untrusted_dir = untrusted.then(|| path.to_path_buf());
        Ok(rs)
    }

    /// The digest of the files this ruleset was loaded from.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Build a ruleset from its files' text. `digest` is the files' digest
    /// when already known (built-ins); otherwise it is computed here.
    /// `parsed` is the manifest when the caller has already parsed it.
    fn assemble(
        manifest: &str,
        parsed: Option<Manifest>,
        mut sources: Vec<(String, Cow<'static, str>)>,
        lists: Vec<(String, Cow<'static, str>)>,
        digest: Option<[u8; 32]>,
    ) -> Result<Ruleset> {
        let m: Manifest = match parsed {
            Some(m) => m,
            None => toml::from_str(manifest).map_err(|e| Error(format!("ruleset.toml: {e}")))?,
        };
        sources.sort();
        let digest = digest.unwrap_or_else(|| {
            files_digest(
                std::iter::once(("ruleset.toml".to_string(), manifest.as_bytes()))
                    .chain(sources.iter().map(|(n, t)| (n.clone(), t.as_bytes())))
                    .chain(
                        lists
                            .iter()
                            .map(|(n, t)| (format!("stopwords/{n}.txt"), t.as_bytes())),
                    ),
            )
        });
        let stopwords = lists
            .into_iter()
            .map(|(name, text)| {
                let words = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect();
                (name, words)
            })
            .collect();
        Ok(Ruleset {
            id: m.id,
            version: m.version,
            licence: m.licence,
            description: m.description,
            categories: m.categories.into_iter().map(Category).collect(),
            enabled_by_default: m.enabled_by_default,
            sources,
            stopwords,
            digest,
            untrusted_dir: None,
        })
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Embedded file text, borrowed unless it is not UTF-8.
fn embedded_text(f: &'static include_dir::File<'static>) -> Cow<'static, str> {
    String::from_utf8_lossy(f.contents())
}

/// The ruleset embedded in `dir` with `digest` (`None`: compute it from the
/// text), or `None` when `dir` holds no `ruleset.toml`.
fn embedded(
    dir: &'static Dir<'static>,
    parsed: Option<Manifest>,
    digest: Option<[u8; 32]>,
) -> Option<Ruleset> {
    let manifest = dir.get_file(dir.path().join("ruleset.toml"))?;
    let sources = dir
        .files()
        .filter(|f| f.path().extension().is_some_and(|x| x == "yar"))
        .map(|f| (file_name(f.path()), embedded_text(f)))
        .collect();
    let lists = dir
        .get_dir(dir.path().join("stopwords"))
        .into_iter()
        .flat_map(|d| d.files())
        .filter(|f| f.path().extension().is_some_and(|x| x == "txt"))
        .map(|f| {
            let stem = f
                .path()
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned());
            (stem.unwrap_or_default(), embedded_text(f))
        })
        .collect();
    Some(
        Ruleset::assemble(&embedded_text(manifest), parsed, sources, lists, digest)
            .unwrap_or_else(|e| panic!("embedded ruleset {}: {e}", dir.path().display())),
    )
}

/// The build script's digest of the embedded ruleset directory `name`.
fn build_digest(name: &str) -> Option<[u8; 32]> {
    BUILTIN_DIGESTS
        .iter()
        .find(|(d, _)| *d == name)
        .map(|(_, digest)| *digest)
}

/// The manifest of an embedded ruleset, read without assembling the ruleset
/// (its sources and stopword lists), so a run can decide which rulesets to
/// build: assembling one costs more than reading its manifest, most of all
/// for long stopword lists.
#[derive(Debug, Clone)]
pub struct BuiltinManifest {
    pub id: String,
    pub categories: Vec<Category>,
    pub enabled_by_default: bool,
    manifest: Manifest,
    dir: &'static Dir<'static>,
}

impl BuiltinManifest {
    /// Assemble the ruleset this manifest belongs to.
    pub fn load(&self) -> Ruleset {
        let name = self.dir.path().to_str().unwrap_or_default();
        let digest = build_digest(name)
            .unwrap_or_else(|| panic!("embedded ruleset {name} has no build-time digest"));
        embedded(self.dir, Some(self.manifest.clone()), Some(digest))
            .unwrap_or_else(|| panic!("embedded ruleset {name} has no manifest"))
    }
}

/// The manifests of the embedded rulesets, sorted by id.
pub fn builtin_manifests() -> Vec<BuiltinManifest> {
    let mut out: Vec<BuiltinManifest> = BUILTIN
        .dirs()
        .filter_map(|dir| {
            let file = dir.get_file(dir.path().join("ruleset.toml"))?;
            let m: Manifest = toml::from_str(&embedded_text(file))
                .unwrap_or_else(|e| panic!("embedded ruleset {}: {e}", dir.path().display()));
            Some(BuiltinManifest {
                id: m.id.clone(),
                categories: m.categories.iter().cloned().map(Category).collect(),
                enabled_by_default: m.enabled_by_default,
                manifest: m,
                dir,
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Rulesets embedded from the crate's `rulesets/` directory: every
/// subdirectory that contains a `ruleset.toml`. Their digests come from the
/// build script, so nothing is hashed here.
pub fn builtin_rulesets() -> Vec<Ruleset> {
    builtin_manifests()
        .iter()
        .map(BuiltinManifest::load)
        .collect()
}

/// The test cases of one embedded ruleset directory, as raw bytes.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinTestFile {
    /// The directory name under `rulesets/`.
    pub dir: &'static str,
    /// The directory's `ruleset.toml`, if it has one.
    pub manifest: Option<&'static [u8]>,
    /// The directory's `tests.toml`.
    pub tests: &'static [u8],
}

/// Every embedded ruleset directory that holds a `tests.toml`. Used by
/// `riskgrep rules test`.
pub fn builtin_test_files() -> Vec<BuiltinTestFile> {
    BUILTIN
        .dirs()
        .filter_map(|dir| {
            let tests = dir.get_file(dir.path().join("tests.toml"))?;
            let manifest = dir.get_file(dir.path().join("ruleset.toml"));
            Some(BuiltinTestFile {
                dir: dir.path().to_str().unwrap_or_default(),
                manifest: manifest.map(|f| f.contents()),
                tests: tests.contents(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_test_files_cover_the_shipped_rulesets() {
        // `riskgrep rules test` reads the test cases through this list, so
        // it must reach every shipped ruleset's `tests.toml` and manifest.
        let files = builtin_test_files();
        let mut dirs: Vec<&str> = files.iter().map(|f| f.dir).collect();
        dirs.sort();
        assert_eq!(
            dirs,
            ["biometric-embeddings", "financial-core", "secrets-core"]
        );
        assert!(files
            .iter()
            .all(|f| f.manifest.is_some() && !f.tests.is_empty()));
    }

    #[test]
    fn manifests_describe_the_rulesets_they_load() {
        let manifests = builtin_manifests();
        let rulesets = builtin_rulesets();
        assert_eq!(manifests.len(), rulesets.len());
        for (m, r) in manifests.iter().zip(&rulesets) {
            assert_eq!(m.id, r.id);
            assert_eq!(m.categories, r.categories);
            assert_eq!(m.enabled_by_default, r.enabled_by_default);
            assert_eq!(m.load(), *r);
        }
    }

    #[test]
    fn runtime_digest_matches_the_build_time_one() {
        // The digest computed from the embedded text (as for a ruleset loaded
        // at run time) equals the build script's, for every built-in.
        let mut checked = 0;
        for dir in BUILTIN.dirs() {
            let Some(computed) = embedded(dir, None, None) else {
                continue;
            };
            let name = dir.path().to_str().unwrap();
            assert_eq!(Some(*computed.digest()), build_digest(name), "{name}");
            checked += 1;
        }
        assert_eq!(checked, BUILTIN_DIGESTS.len());
        assert!(checked >= 2);
    }
}
