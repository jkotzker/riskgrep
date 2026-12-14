//! `riskgrep`: scan files for sensitive data and score them per category.

/// `println!` returning `Result<(), CliError>`: a closed standard output
/// ends the process quietly (see [`stdout_result`]).
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::stdout_result(::std::io::Write::write_fmt(
            &mut ::std::io::stdout().lock(),
            format_args!("{}\n", format_args!($($arg)*)),
        ))
    };
}

mod cache;
mod cli;
mod git;
mod rules;
mod sarif;
mod scan;
mod show;
mod spec;
mod text;

use std::fmt;
use std::io::Write as _;

/// A failure reported on stderr with exit status 3.
#[derive(Debug)]
pub struct CliError(pub String);

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<riskgrep_core::config::ConfigError> for CliError {
    fn from(e: riskgrep_core::config::ConfigError) -> Self {
        CliError(e.0)
    }
}

impl From<riskgrep_core::RiskGrepError> for CliError {
    fn from(e: riskgrep_core::RiskGrepError) -> Self {
        CliError(e.0)
    }
}

impl From<riskgrep_core::suppress::SuppressError> for CliError {
    fn from(e: riskgrep_core::suppress::SuppressError) -> Self {
        CliError(e.0)
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError(e.to_string())
    }
}

/// The result of a write to standard output. A closed pipe (`riskgrep
/// rules list | head -1`) means the reader stopped on purpose: the process
/// exits at once with status 0 and prints nothing. Other errors are
/// returned. (`scan` handles a closed pipe itself so that the exit code it
/// computed is kept.)
pub fn stdout_result<T>(r: std::io::Result<T>) -> Result<T, CliError> {
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        r => Ok(r?),
    }
}

fn main() {
    riskgrep_core::pdf::use_helper("riskgrep-pdf-reader");
    std::process::exit(start(cli::parse()));
}

/// The command's exit status.
fn start(args: cli::Cli) -> i32 {
    quiet_panics();
    match run(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("riskgrep: {e}");
            cli::EXIT_USAGE
        }
    }
}

/// Reports a panic by its place in the source alone. The default message
/// adds the panic's payload, which can quote the content being scanned. The
/// scanner catches a panic in one target's work and goes on with the rest.
fn quiet_panics() {
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map(|l| format!(" at {l}"));
        // Not `eprintln!`: it panics when standard error is closed, and a
        // panic in this hook ends the process.
        let _ = writeln!(
            std::io::stderr(),
            "riskgrep: internal error{}",
            at.unwrap_or_default()
        );
    }));
}

fn run(args: cli::Cli) -> Result<i32, CliError> {
    match args.command {
        cli::Command::Scan(a) => {
            let uses_cache = !a.no_cache;
            let code = scan::scan(a)?;
            if uses_cache {
                cache::auto_prune();
            }
            Ok(code)
        }
        cli::Command::Baseline(a) => scan::baseline(a),
        cli::Command::Show(a) => show::show(a),
        cli::Command::Git { command } => git::run(command),
        cli::Command::Rules { command } => rules::run(command),
        cli::Command::Cache { command } => cache::run(command),
    }
}

#[cfg(test)]
mod tests {
    //! The whole command with a panic in one target's scan. The scanner's
    //! test hooks are set in process, so this test binary starts itself with
    //! [`ARGS`] set and [`child`] stands in for `main`: nothing that injects
    //! a fault is in the installed command.

    use super::*;
    use clap::Parser;
    use riskgrep_core::scanner::{Stage, AFTER_READ, BEFORE_STAGE};
    use riskgrep_core::synth;
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};

    const ARGS: &str = "RISKGREP_TEST_CHILD_ARGS";
    /// Set to make loading the rules panic.
    const LOAD_PANICS: &str = "RISKGREP_TEST_LOAD_PANICS";

    /// Not a test by itself: does nothing unless [`run_in`] started it.
    #[test]
    fn child() {
        let Ok(args) = std::env::var(ARGS) else {
            return;
        };
        // Each panic quotes the content, as a string-slice panic can.
        let _ = AFTER_READ.set(|p| {
            if p.ends_with("read-panics.rs") {
                panic!("{}", fs::read_to_string(p).unwrap());
            }
        });
        let _ = BEFORE_STAGE.set(|stage, name| {
            if stage == Stage::Scan && name == "scan-panics.rs" {
                panic!("{}", fs::read_to_string(name).unwrap());
            }
            if stage == Stage::Load && std::env::var_os(LOAD_PANICS).is_some() {
                panic!("rules");
            }
        });
        let args = cli::Cli::try_parse_from(args.split(' ')).unwrap();
        std::process::exit(start(args));
    }

    fn command(dir: &Path, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.current_dir(dir)
            .env("HOME", dir.join("home"))
            .env("XDG_CACHE_HOME", dir.join("home/cache"))
            .env("XDG_CONFIG_HOME", dir.join("home/config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(Stdio::null());
        c
    }

    /// `riskgrep <args>` in `dir`.
    fn run_in(dir: &Path, args: &str) -> Output {
        command(dir, &std::env::current_exe().unwrap())
            .args(["--exact", "tests::child", "--nocapture"])
            .env(ARGS, format!("riskgrep {args}"))
            .output()
            .unwrap()
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = command(dir, Path::new("git")).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}");
    }

    const FILES: [&str; 4] = ["first.rs", "read-panics.rs", "scan-panics.rs", "zlast.rs"];

    /// [`FILES`], each with a generated key, and the keys.
    fn files() -> (tempfile::TempDir, Vec<String>) {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("home")).unwrap();
        let keys: Vec<String> = (0..FILES.len() as u64)
            .map(|n| synth::fake_secret("aws_access_key", 200 + n))
            .collect();
        for (f, k) in FILES.iter().zip(&keys) {
            fs::write(d.path().join(f), format!("let id = \"{k}\";\n")).unwrap();
        }
        (d, keys)
    }

    /// Both output streams, checked to hold none of `keys`.
    fn texts(out: &Output, keys: &[String]) -> (String, String) {
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        for (f, k) in FILES.iter().zip(keys) {
            assert!(!stdout.contains(k), "stdout quotes {f}");
            assert!(!stderr.contains(k), "stderr quotes {f}");
        }
        (stdout, stderr)
    }

    #[test]
    fn a_scan_goes_on_after_a_panic_and_on_error_applies() {
        let (d, keys) = files();
        let paths = FILES.join(" ");
        for (on_error, code) in [("block", 2), ("allow", 0)] {
            let out = run_in(d.path(), &format!("scan {paths} --on-error {on_error}"));
            let (stdout, stderr) = texts(&out, &keys);
            assert_eq!(out.status.code(), Some(code), "{on_error}");
            for f in [FILES[1], FILES[2]] {
                let line = format!("{f}  unscanned: scan failed unexpectedly");
                assert!(stdout.contains(&line), "{f}");
            }
            assert_eq!(stdout.matches("aws_access_token").count(), 2);
            // One line per panic: where it happened, and nothing else.
            let lines: Vec<&str> = stderr.lines().collect();
            assert_eq!(lines.len(), 2);
            for l in lines {
                assert!(l.starts_with("riskgrep: internal error at "));
                assert!(l.contains("src/main.rs:"));
            }
        }
    }

    #[test]
    fn a_commit_is_checked_past_a_panic_and_on_error_applies() {
        let (d, keys) = files();
        git(d.path(), &["init", "-q"]);
        git(d.path(), &["add", "--", FILES[2]]);
        let failed = "riskgrep: scan-panics.rs: not scanned (scan failed unexpectedly)";
        let out = run_in(d.path(), "git pre-commit");
        assert_eq!(out.status.code(), Some(1));
        assert!(texts(&out, &keys).1.contains(failed));

        fs::write(
            d.path().join(".riskgrep.toml"),
            "[git]\non_error = \"allow\"\n",
        )
        .unwrap();
        let out = run_in(d.path(), "git pre-commit");
        texts(&out, &keys);
        assert_eq!(out.status.code(), Some(0));

        // A key staged after the file that panics still blocks.
        git(d.path(), &["add", "--", FILES[3]]);
        let out = run_in(d.path(), "git pre-commit");
        assert_eq!(out.status.code(), Some(1));
        let stderr = texts(&out, &keys).1;
        assert!(stderr.contains("riskgrep: zlast.rs: "));
        assert!(!stderr.contains(failed));
    }

    #[test]
    fn a_panic_while_loading_the_rules_stops_the_commit() {
        let (d, keys) = files();
        git(d.path(), &["init", "-q"]);
        git(d.path(), &["add", "--", FILES[3]]);
        let allow = "[git]\non_error = \"allow\"\n";
        fs::write(d.path().join(".riskgrep.toml"), allow).unwrap();
        for args in ["git pre-commit", "scan --on-error allow zlast.rs"] {
            let out = command(d.path(), &std::env::current_exe().unwrap())
                .args(["--exact", "tests::child", "--nocapture"])
                .env(ARGS, format!("riskgrep {args}"))
                .env(LOAD_PANICS, "1")
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(101), "{args}");
            let (stdout, stderr) = texts(&out, &keys);
            assert!(!stdout.contains("unscanned"), "{args}");
            assert!(stderr.contains("riskgrep: internal error at "), "{args}");
        }
    }

    #[test]
    fn show_refuses_a_file_that_panics() {
        let (d, keys) = files();
        let out = run_in(d.path(), &format!("show {}", FILES[1]));
        let (stdout, stderr) = texts(&out, &keys);
        assert_eq!(out.status.code(), Some(2));
        assert!(!stdout.contains("let id"), "part of the file was printed");
        assert!(stderr.ends_with(
            "riskgrep show: read-panics.rs: not shown: could not scan (scan failed unexpectedly)\n"
        ));
    }
}
