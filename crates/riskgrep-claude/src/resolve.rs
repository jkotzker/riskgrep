//! Which files a Claude Code tool call would read: the fields of its
//! `tool_input` mapped onto [`riskgrep_core::agent::resolve`], whose other
//! items are re-exported here.

use crate::input::HookInput;
use riskgrep_core::agent::resolve as shared;
use std::path::{Path, PathBuf};

pub use shared::{grep_path, split_grep_glob, walk_entries, GrepFiles, Walk, GREP_VCS_EXCLUDES};

/// The file a `Read` or `NotebookRead` call names (`notebook_path` first
/// for `NotebookRead`, then `file_path`), as [`shared::read_target`]
/// resolves it.
pub fn read_target(input: &HookInput, cwd: &Path) -> Option<PathBuf> {
    let field = match input.tool_name.as_str() {
        "NotebookRead" => input
            .str_field("notebook_path")
            .or_else(|| input.str_field("file_path")),
        _ => input.str_field("file_path"),
    }?;
    shared::read_target(field, cwd)
}

/// The files a `Grep` call would search under its `path`
/// ([`shared::grep_files`]).
pub fn grep_files(
    input: &HookInput,
    cwd: &Path,
    glob: Option<&str>,
    kind: Option<&str>,
    limit: usize,
) -> GrepFiles {
    shared::grep_files(input.str_field("path"), cwd, glob, kind, limit)
}

/// A `Glob` call's search root and pattern from its `pattern` and `path`
/// ([`shared::glob_root`]); `None` without a `pattern`.
pub fn glob_root(input: &HookInput, cwd: &Path, home: Option<&str>) -> Option<(PathBuf, String)> {
    let pattern = input.str_field("pattern")?;
    Some(shared::glob_root(
        pattern,
        input.str_field("path"),
        cwd,
        home,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(input: serde_json::Value) -> HookInput {
        HookInput {
            tool_name: "Glob".into(),
            tool_input: input,
            cwd: None,
            event: None,
        }
    }

    #[test]
    fn glob_root_splits_absolute_patterns() {
        use serde_json::json;
        let cwd = Path::new("/w");
        let g = |v| glob_root(&hook(v), cwd, Some("/h"));
        let r = |a: &str, b: &str| Some((PathBuf::from(a), b.to_string()));
        assert_eq!(g(json!({"pattern": "**/*.p12"})), r("/w", "**/*.p12"));
        assert_eq!(g(json!({"pattern": "*", "path": "~/k"})), r("/h/k", "*"));
        assert_eq!(g(json!({"pattern": "/a/b/*.key"})), r("/a/b", "*.key"));
        assert_eq!(g(json!({"pattern": "/a/**/x"})), r("/a", "**/x"));
        assert_eq!(g(json!({"pattern": "/*"})), r("/", "*"));
        assert_eq!(g(json!({"pattern": "/a/b"})), r("/a", "b"));
        // Leading `.` and `..` segments move into the root.
        assert_eq!(g(json!({"pattern": "./k/*.p12"})), r("/w", "k/*.p12"));
        assert_eq!(g(json!({"pattern": "../k/*"})), r("/", "k/*"));
        assert_eq!(
            g(json!({"pattern": ".././../x/*", "path": "/a/b/c"})),
            r("/a", "x/*")
        );
        assert_eq!(g(json!({"pattern": "../*", "path": "/"})), r("/", "*"));
        assert_eq!(g(json!({"path": "x"})), None);
    }
}
