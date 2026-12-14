//! `cargo xtask bench`: latency benchmarks of the release binaries.
//!
//! Each case runs under `hyperfine --warmup 5 --runs 60` in an isolated HOME
//! whose rules bundle is already compiled. The p95 of the 60 runs is compared
//! with `bench/targets.toml` and, when present, with
//! `bench/baseline-<os>.json`. The one-time bundle compile is timed and
//! reported separately. Inputs are generated text (two cases read a zip and a
//! gzip-compressed tar of such text) without secret-like or embedding-like content, and no output
//! ever contains file content.

use crate::eval::workspace_root;
use riskgrep_core::scanner::PANICKED;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: cargo xtask bench [--write-baseline] [--runs N]";
const WARMUP: u32 = 5;
const DEFAULT_RUNS: u32 = 60;
/// A p95 more than this fraction above the baseline is a regression.
const REGRESSION: f64 = 0.25;
/// Pause between writing fixtures and measuring: the evidence cache ignores
/// entries written within 2 s of a file's mtime.
const SETTLE: Duration = Duration::from_secs(3);

#[derive(Deserialize)]
struct Targets {
    case: BTreeMap<String, Case>,
}

#[derive(Deserialize)]
struct Case {
    description: String,
    p95_ms: f64,
}

/// Nearest-rank 95th percentile of `times` (seconds), in milliseconds.
pub fn p95_ms(times: &[f64]) -> f64 {
    assert!(!times.is_empty(), "no timings");
    let mut v = times.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite timings"));
    let rank = (0.95 * v.len() as f64).ceil() as usize;
    v[rank.clamp(1, v.len()) - 1] * 1000.0
}

/// The verdict for one case: `Err` carries the reasons it failed.
pub fn judge(p95: f64, target: f64, baseline: Option<f64>) -> Result<(), Vec<String>> {
    let mut why = Vec::new();
    if p95 > target {
        why.push(format!("p95 {p95:.2} ms is over the {target:.1} ms target"));
    }
    if let Some(b) = baseline {
        let limit = b * (1.0 + REGRESSION);
        if p95 > limit {
            why.push(format!(
                "p95 {p95:.2} ms is more than 25% over the baseline {b:.2} ms (limit {limit:.2} ms)"
            ));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why)
    }
}

/// Deterministic source-like text of at most `bytes` bytes (whole lines, so
/// slightly fewer). It contains no long random strings, so it triggers no
/// rule.
fn filler(bytes: usize, seed: usize) -> String {
    const WORDS: [&str; 12] = [
        "handler", "context", "buffer", "result", "request", "index", "record", "stream", "cursor",
        "window", "offset", "length",
    ];
    let mut out = String::with_capacity(bytes + 128);
    let mut i = seed;
    loop {
        let (a, b) = (WORDS[i % 12], WORDS[(i / 12 + 5) % 12]);
        out.push_str(&format!(
            "fn {a}_{b}_{i}(ctx: &Context, items: &[Item]) -> usize {{ items.len() + {a}_count(ctx) }}\n"
        ));
        i += 7;
        if out.len() > bytes {
            break;
        }
    }
    // Drop the line that crossed the limit.
    let keep = out[..bytes].rfind('\n').map_or(0, |n| n + 1);
    out.truncate(keep);
    out
}

/// Members of the `claude_read_zip_uncached` and
/// `claude_read_tar_gz_uncached` archives.
const ZIP_MEMBERS: usize = 100;

/// [`ZIP_MEMBERS`] filler text members, about 1 MiB in all, for an archive read
/// whole under the default container limits.
fn archive_members() -> Vec<(String, Vec<u8>)> {
    (0..ZIP_MEMBERS)
        .map(|i| {
            (
                format!("src/module{i:03}.rs"),
                filler((1 << 20) / ZIP_MEMBERS, 100 + i).into_bytes(),
            )
        })
        .collect()
}

fn borrowed(members: &[(String, Vec<u8>)]) -> Vec<(&str, Vec<u8>)> {
    members
        .iter()
        .map(|(n, b)| (n.as_str(), b.clone()))
        .collect()
}

/// A deflated zip of [`archive_members`].
fn zip_fixture() -> Vec<u8> {
    riskgrep_core::synth::zip(&borrowed(&archive_members()))
}

/// Pages of the `claude_read_pdf_uncached` document.
const PDF_PAGES: usize = 20;

/// A PDF of [`PDF_PAGES`] pages of filler text, about 64 KiB of text in all.
fn pdf_fixture() -> Vec<u8> {
    let pages: Vec<String> = (0..PDF_PAGES)
        .map(|i| filler((64 << 10) / PDF_PAGES, 300 + i))
        .collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    riskgrep_core::synth::pdf(&pages)
}

/// A gzip-compressed tar of [`archive_members`].
fn tar_gz_fixture() -> Vec<u8> {
    let tar = riskgrep_core::synth::tar(&borrowed(&archive_members()));
    riskgrep_core::synth::gzip(&tar)
}

/// `s` as one single-quoted shell word.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn os_name() -> &'static str {
    std::env::consts::OS
}

fn run_checked(cmd: &mut Command, what: &str) -> Result<(), String> {
    let status = cmd
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("{what}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what}: {status}"))
    }
}

fn build_release(root: &Path) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    run_checked(
        Command::new(cargo)
            .args([
                "build",
                "--release",
                "-p",
                "riskgrep",
                "-p",
                "riskgrep-claude",
            ])
            .current_dir(root),
        "cargo build --release",
    )
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
}

pub(crate) struct Bench {
    riskgrep: PathBuf,
    claude: PathBuf,
    home: PathBuf,
    cache: PathBuf,
    work: PathBuf,
    repo: PathBuf,
    pub out: PathBuf,
    runs: u32,
}

impl Bench {
    /// The isolated environment every benchmarked command runs in.
    pub(crate) fn env(&self, c: &mut Command) {
        c.env("HOME", &self.home)
            .env("XDG_CACHE_HOME", self.home.join(".cache"))
            .env(
                "GIT_CEILING_DIRECTORIES",
                self.work.parent().unwrap_or(&self.work),
            )
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("CLAUDE_CODE");
    }

    /// The evidence database and its WAL files.
    fn evidence_files(&self) -> [PathBuf; 3] {
        let db = self.cache.join("evidence.sqlite");
        let name = db.display().to_string();
        [
            db,
            PathBuf::from(format!("{name}-wal")),
            PathBuf::from(format!("{name}-shm")),
        ]
    }

    /// Wipes the evidence cache but keeps the bundles, like
    /// [`Bench::wipe_command`].
    pub(crate) fn wipe(&self) -> Result<(), String> {
        for f in self.evidence_files() {
            match fs::remove_file(&f) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", f.display())),
            }
        }
        Ok(())
    }

    /// Writes the isolated user configuration file.
    pub(crate) fn write_config(&self, toml: &str) -> Result<(), String> {
        let dir = self.home.join(".config/riskgrep");
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let file = dir.join("config.toml");
        fs::write(&file, toml).map_err(|e| format!("{}: {e}", file.display()))
    }

    /// Compiles the rules bundle again, with `riskgrep rules compile` run as
    /// the last argument of `wrapper` (for example under Valgrind, whose
    /// emulated CPU can lack features of the real one, so that native code
    /// compiled outside it is not used inside it).
    pub(crate) fn recompile_bundle(&self, wrapper: &[&str]) -> Result<(), String> {
        let bundles = self.cache.join("bundles");
        if bundles.exists() {
            fs::remove_dir_all(&bundles).map_err(|e| format!("{}: {e}", bundles.display()))?;
        }
        let (program, pre) = wrapper.split_first().ok_or("empty wrapper")?;
        let mut c = Command::new(program);
        c.args(pre)
            .arg(&self.riskgrep)
            .args(["rules", "compile"])
            .current_dir(&self.work);
        self.env(&mut c);
        run_checked(
            c.stdout(Stdio::null()),
            "riskgrep rules compile (recompile)",
        )
    }

    /// Shell command that wipes the evidence cache but keeps the bundles.
    fn wipe_command(&self) -> String {
        let files: Vec<String> = self
            .evidence_files()
            .iter()
            .map(|f| shell_quote(&f.display().to_string()))
            .collect();
        format!("rm -f {}", files.join(" "))
    }

    /// Proves the wipe works before it is relied on: one hook call creates
    /// the evidence database, the wipe command removes it.
    fn check_wipe(&self, input: &Path) -> Result<(), String> {
        let db = self.cache.join("evidence.sqlite");
        let mut probe = Command::new(&self.claude);
        probe
            .current_dir(&self.work)
            .stdin(fs::File::open(input).map_err(|e| e.to_string())?)
            .stdout(Stdio::null());
        self.env(&mut probe);
        let status = probe
            .status()
            .map_err(|e| format!("probe hook call: {e}"))?;
        if !status.success() {
            return Err(format!("probe hook call: {status}"));
        }
        if !db.exists() {
            return Err(format!("probe run did not create {}", db.display()));
        }
        run_checked(
            Command::new("sh").arg("-c").arg(self.wipe_command()),
            "wipe command",
        )?;
        if db.exists() {
            return Err(format!("wipe command left {} behind", db.display()));
        }
        Ok(())
    }

    /// Runs `case` once, unmeasured, and fails when its scan did not end as
    /// it should (see [`check_output`]).
    pub(crate) fn check_case(&self, case: &CaseSpec) -> Result<(), String> {
        if case.wipe {
            self.wipe()?;
        }
        let mut c = Command::new(&case.program);
        c.args(&case.args).current_dir(&case.cwd);
        match &case.input {
            Some(i) => c.stdin(fs::File::open(i).map_err(|e| format!("{}: {e}", i.display()))?),
            None => c.stdin(Stdio::null()),
        };
        self.env(&mut c);
        let out = c.output().map_err(|e| format!("{}: {e}", case.name))?;
        check_output(case.name, &out)
    }

    /// Runs one case and returns the p95 in milliseconds.
    fn measure(
        &self,
        name: &str,
        cwd: &Path,
        command: &str,
        input: Option<&Path>,
        prepare: Option<&str>,
    ) -> Result<f64, String> {
        let json = self.out.join(format!("{name}.json"));
        let mut c = Command::new("hyperfine");
        c.args([
            "-N",
            "--warmup",
            &WARMUP.to_string(),
            "--runs",
            &self.runs.to_string(),
        ])
        .arg("--export-json")
        .arg(&json);
        if let Some(i) = input {
            c.arg("--input").arg(i);
        }
        if let Some(p) = prepare {
            c.arg("--prepare").arg(p);
        }
        c.arg(command)
            .current_dir(cwd)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .stdin(Stdio::null());
        self.env(&mut c);
        let status = c.status().map_err(|e| {
            format!("hyperfine: {e} (install it: `brew install hyperfine` or `cargo install hyperfine`)")
        })?;
        if !status.success() {
            return Err(format!("hyperfine failed for {name}: {status}"));
        }
        let v: serde_json::Value = serde_json::from_slice(
            &fs::read(&json).map_err(|e| format!("{}: {e}", json.display()))?,
        )
        .map_err(|e| format!("{}: {e}", json.display()))?;
        let r = &v["results"][0];
        // hyperfine 1.x lists `times` (seconds); 2.x lists `measurements`.
        let times: Vec<f64> = if let Some(t) = r["times"].as_array() {
            t.iter().filter_map(|t| t.as_f64()).collect()
        } else {
            r["measurements"]
                .as_array()
                .ok_or("hyperfine output has neither times nor measurements")?
                .iter()
                .filter_map(|m| m["time_wall_clock"]["value"].as_f64())
                .collect()
        };
        if times.len() != self.runs as usize {
            return Err(format!(
                "{name}: expected {} timings, got {}",
                self.runs,
                times.len()
            ));
        }
        Ok(p95_ms(&times))
    }
}

/// An error when a case's run failed, or when its scan panicked or its PDF was
/// not read: that can leave the exit status at 0, and the work left out would
/// be measured as a faster run.
fn check_output(name: &str, out: &Output) -> Result<(), String> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("{name}: {} ({})", out.status, stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for failure in [PANICKED, "pdf reader"] {
        if stderr.contains(failure) || stdout.contains(failure) {
            return Err(format!("{name}: {failure}"));
        }
    }
    Ok(())
}

fn hook_input(tool_cwd: &Path, file: &Path) -> String {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": file },
        "cwd": tool_cwd,
    })
    .to_string()
}

/// The cases, in run order. Every case in `bench/targets.toml` must be here,
/// and nothing else (`cases_match_targets` checks it).
pub(crate) const CASE_NAMES: [&str; 8] = [
    "claude_read_cached",
    "claude_read_uncached",
    "claude_read_zip_uncached",
    "claude_read_tar_gz_uncached",
    "scan_stdin_4kb",
    "scan_stdin_1mb",
    "git_pre_commit_20_files",
    "claude_read_pdf_uncached",
];

/// Cases that `cargo xtask instructions` leaves out. Reading a PDF is the work
/// of a second process, which the counters do not follow, and how often the
/// first one wakes to collect the answer depends on timing.
pub(crate) const NOT_COUNTED: [&str; 1] = ["claude_read_pdf_uncached"];

/// One benchmark case: a release binary run in `cwd` with `args`, standard
/// input from `input`, after an evidence-cache wipe when `wipe` is set.
pub(crate) struct CaseSpec {
    pub name: &'static str,
    pub cwd: PathBuf,
    pub program: PathBuf,
    pub args: Vec<&'static str>,
    pub input: Option<PathBuf>,
    pub wipe: bool,
}

impl CaseSpec {
    /// The command line as hyperfine runs it with `-N` (split on spaces).
    fn command_line(&self) -> String {
        let mut words = vec![self.program.display().to_string()];
        words.extend(self.args.iter().map(|a| a.to_string()));
        words.join(" ")
    }
}

/// The benchmark environment, ready to run: binaries built (unless
/// `build` is false), an isolated HOME with a compiled rules bundle, and the
/// fixtures written and settled.
pub(crate) struct Prepared {
    pub root: PathBuf,
    /// The cargo target directory the binaries are in.
    pub target: PathBuf,
    pub bench: Bench,
    pub cases: Vec<CaseSpec>,
}

pub(crate) fn prepare(build: bool) -> Result<Prepared, String> {
    let root = workspace_root();
    if build {
        build_release(&root)?;
    }
    let tdir = target_dir(&root);
    let base = tdir.join("bench");
    if base.exists() {
        fs::remove_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
    }
    let home = base.join("home");
    let work = base.join("work");
    let repo = base.join("repo");
    let out = base.join("out");
    for d in [&home, &work, &repo, &out] {
        fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let cache = riskgrep_core::paths::cache_dir_for(
        Some(home.clone().into()),
        Some(home.join(".cache").into()),
        cfg!(target_os = "macos"),
    )
    .ok_or("no cache directory")?;
    let b = Bench {
        riskgrep: tdir.join("release/riskgrep"),
        claude: tdir.join("release/riskgrep-claude"),
        home,
        cache,
        work,
        repo,
        out,
        runs: DEFAULT_RUNS,
    };
    for bin in [&b.riskgrep, &b.claude] {
        if !bin.is_file() {
            return Err(format!(
                "{} not found: build it with `cargo build --release -p riskgrep -p riskgrep-claude`",
                bin.display()
            ));
        }
    }

    // One-time bundle compile, timed apart from the cases.
    let mut compile = Command::new(&b.riskgrep);
    compile.args(["rules", "compile"]).current_dir(&b.work);
    b.env(&mut compile);
    let started = Instant::now();
    run_checked(compile.stdout(Stdio::null()), "riskgrep rules compile")?;
    let compile_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!("bundle compile (once, cold cache): {compile_ms:.0} ms (not part of any case)");

    // Fixtures.
    let read_cached = b.work.join("cached.rs");
    let read_uncached = b.work.join("uncached.rs");
    let read_zip = b.work.join("uncached.zip");
    let read_tar_gz = b.work.join("uncached.tar.gz");
    let read_pdf = b.work.join("uncached.pdf");
    let stdin_4k = b.work.join("stdin-4kb.txt");
    let stdin_1m = b.work.join("stdin-1mb.txt");
    fs::write(&read_cached, filler(8 * 1024, 2)).map_err(|e| e.to_string())?;
    fs::write(&read_uncached, filler(64 * 1024, 3)).map_err(|e| e.to_string())?;
    fs::write(&read_zip, zip_fixture()).map_err(|e| e.to_string())?;
    fs::write(&read_tar_gz, tar_gz_fixture()).map_err(|e| e.to_string())?;
    fs::write(&read_pdf, pdf_fixture()).map_err(|e| e.to_string())?;
    fs::write(&stdin_4k, filler(4 * 1024, 4)).map_err(|e| e.to_string())?;
    fs::write(&stdin_1m, filler(1024 * 1024, 5)).map_err(|e| e.to_string())?;
    let hook_cached = b.out.join("hook-cached.json");
    let hook_uncached = b.out.join("hook-uncached.json");
    let hook_zip = b.out.join("hook-zip.json");
    let hook_tar_gz = b.out.join("hook-tar-gz.json");
    let hook_pdf = b.out.join("hook-pdf.json");
    fs::write(&hook_cached, hook_input(&b.work, &read_cached)).map_err(|e| e.to_string())?;
    fs::write(&hook_uncached, hook_input(&b.work, &read_uncached)).map_err(|e| e.to_string())?;
    fs::write(&hook_zip, hook_input(&b.work, &read_zip)).map_err(|e| e.to_string())?;
    fs::write(&hook_tar_gz, hook_input(&b.work, &read_tar_gz)).map_err(|e| e.to_string())?;
    fs::write(&hook_pdf, hook_input(&b.work, &read_pdf)).map_err(|e| e.to_string())?;

    let git = |args: &[&str]| -> Result<(), String> {
        let mut c = Command::new("git");
        c.args(args).current_dir(&b.repo);
        b.env(&mut c);
        run_checked(c.stdout(Stdio::null()), &format!("git {}", args.join(" ")))
    };
    git(&["init", "-q"])?;
    for i in 0..20 {
        fs::write(
            b.repo.join(format!("file{i:02}.rs")),
            filler(3 * 1024, 10 + i),
        )
        .map_err(|e| e.to_string())?;
    }
    git(&["add", "."])?;

    println!("settling fixtures for {} s", SETTLE.as_secs());
    std::thread::sleep(SETTLE);
    b.check_wipe(&hook_uncached)?;

    let case = |name: &'static str,
                cwd: &Path,
                program: &Path,
                args: &[&'static str],
                input: Option<&Path>,
                wipe: bool| CaseSpec {
        name,
        cwd: cwd.to_path_buf(),
        program: program.to_path_buf(),
        args: args.to_vec(),
        input: input.map(Path::to_path_buf),
        wipe,
    };
    let cases = vec![
        case(
            CASE_NAMES[0],
            &b.work,
            &b.claude,
            &[],
            Some(&hook_cached),
            false,
        ),
        case(
            CASE_NAMES[1],
            &b.work,
            &b.claude,
            &[],
            Some(&hook_uncached),
            true,
        ),
        case(
            CASE_NAMES[2],
            &b.work,
            &b.claude,
            &[],
            Some(&hook_zip),
            true,
        ),
        case(
            CASE_NAMES[3],
            &b.work,
            &b.claude,
            &[],
            Some(&hook_tar_gz),
            true,
        ),
        case(
            CASE_NAMES[4],
            &b.work,
            &b.riskgrep,
            &["scan", "-"],
            Some(&stdin_4k),
            false,
        ),
        case(
            CASE_NAMES[5],
            &b.work,
            &b.riskgrep,
            &["scan", "-"],
            Some(&stdin_1m),
            false,
        ),
        case(
            CASE_NAMES[6],
            &b.repo,
            &b.riskgrep,
            &["git", "pre-commit"],
            None,
            true,
        ),
        case(
            CASE_NAMES[7],
            &b.work,
            &b.claude,
            &[],
            Some(&hook_pdf),
            true,
        ),
    ];
    debug_assert!(cases.iter().map(|c| c.name).eq(CASE_NAMES));
    Ok(Prepared {
        root,
        target: tdir,
        bench: b,
        cases,
    })
}

/// Reads `bench/targets.toml`.
fn load_targets(root: &Path) -> Result<Targets, String> {
    toml::from_str(
        &fs::read_to_string(root.join("bench/targets.toml"))
            .map_err(|e| format!("bench/targets.toml: {e}"))?,
    )
    .map_err(|e| format!("bench/targets.toml: {e}"))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let mut write_baseline = false;
    let mut runs = DEFAULT_RUNS;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--write-baseline" => write_baseline = true,
            "--runs" => {
                runs = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| *n >= 20)
                    .ok_or_else(|| format!("--runs needs a number of at least 20\n{USAGE}"))?
            }
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    let targets = load_targets(&workspace_root())?;
    let Prepared {
        root,
        bench: mut b,
        cases,
        ..
    } = prepare(true)?;
    b.runs = runs;

    let wipe = b.wipe_command();
    let mut measured: BTreeMap<&str, f64> = BTreeMap::new();
    for c in &cases {
        b.check_case(c)?;
        let p95 = b.measure(
            c.name,
            &c.cwd,
            &c.command_line(),
            c.input.as_deref(),
            c.wipe.then_some(wipe.as_str()),
        )?;
        measured.insert(c.name, p95);
    }

    let baseline_path = root.join(format!("bench/baseline-{}.json", os_name()));
    if write_baseline {
        let rounded: BTreeMap<&str, f64> = measured
            .iter()
            .map(|(k, v)| (*k, (v * 100.0).round() / 100.0))
            .collect();
        let json = serde_json::to_string_pretty(&rounded).map_err(|e| e.to_string())?;
        fs::write(&baseline_path, format!("{json}\n"))
            .map_err(|e| format!("{}: {e}", baseline_path.display()))?;
        println!("wrote {}", baseline_path.display());
    }
    let baseline: Option<BTreeMap<String, f64>> = match fs::read_to_string(&baseline_path) {
        Ok(s) => Some(
            serde_json::from_str(&s).map_err(|e| format!("{}: {e}", baseline_path.display()))?,
        ),
        Err(_) => {
            println!(
                "no baseline at bench/baseline-{}.json: regression check skipped (targets still enforced)",
                os_name()
            );
            None
        }
    };

    println!(
        "\n{:<26} {:>9} {:>9} {:>10}  result",
        "case", "p95 ms", "target", "baseline"
    );
    let mut failures = Vec::new();
    for (name, case) in &targets.case {
        let p95 = *measured
            .get(name.as_str())
            .ok_or_else(|| format!("targets.toml case `{name}` has no benchmark"))?;
        let base = baseline.as_ref().and_then(|m| m.get(name)).copied();
        let verdict = judge(p95, case.p95_ms, base);
        println!(
            "{:<26} {:>9.2} {:>9.1} {:>10}  {}  ({})",
            name,
            p95,
            case.p95_ms,
            base.map_or("-".into(), |b| format!("{b:.2}")),
            if verdict.is_ok() { "pass" } else { "FAIL" },
            case.description
        );
        if let Err(why) = verdict {
            failures.extend(why.into_iter().map(|w| format!("{name}: {w}")));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("benchmark failed:\n  {}", failures.join("\n  ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_case_whose_scan_panicked_is_not_measured() {
        use std::os::unix::process::ExitStatusExt;
        let out = |code: i32, stdout: &str, stderr: &str| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        };
        let scanned = "<stdin>  secret 0.0\n";
        assert!(check_output("c", &out(0, scanned, "")).is_ok());
        assert!(check_output("c", &out(2, scanned, "")).is_err());
        let panicked = "<stdin>  unscanned: scan failed unexpectedly\n";
        assert!(check_output("c", &out(0, panicked, "")).is_err());
        let hook = r#"{"permissionDecisionReason":"RiskGrep: scan failed unexpectedly"}"#;
        assert!(check_output("c", &out(0, hook, "")).is_err());
        let pdf =
            r#"{"permissionDecisionReason":"RiskGrep: could not scan a.pdf (pdf reader crashed)"}"#;
        assert!(check_output("c", &out(0, pdf, "")).is_err());
        let commit = "riskgrep: a.rs: not scanned (scan failed unexpectedly)\n";
        assert!(check_output("c", &out(0, "", commit)).is_err());
    }

    #[test]
    fn cases_match_targets() {
        let mut names: Vec<String> = load_targets(&workspace_root())
            .unwrap()
            .case
            .into_keys()
            .collect();
        names.sort();
        let mut ours: Vec<&str> = CASE_NAMES.to_vec();
        ours.sort();
        assert_eq!(names, ours);
    }

    #[test]
    fn p95_is_nearest_rank() {
        let t: Vec<f64> = (1..=60).map(|i| i as f64 / 1000.0).collect();
        // ceil(0.95 * 60) = 57th value.
        assert!((p95_ms(&t) - 57.0).abs() < 1e-9);
        assert!((p95_ms(&[0.002]) - 2.0).abs() < 1e-9);
    }

    #[test]
    fn target_miss_fails() {
        assert!(judge(5.1, 5.0, None).is_err());
        assert!(judge(5.0, 5.0, None).is_ok());
    }

    #[test]
    fn regression_over_25_percent_fails() {
        assert!(judge(3.8, 5.0, Some(3.0)).is_err());
        assert!(judge(3.75, 5.0, Some(3.0)).is_ok());
        let both = judge(7.0, 5.0, Some(3.0)).unwrap_err();
        assert_eq!(both.len(), 2);
    }

    #[test]
    fn filler_has_the_requested_size() {
        let s = filler(4096, 1);
        assert!(s.len() <= 4096 && s.len() > 4096 - 256, "{}", s.len());
        assert!(s.ends_with('\n'));
        assert!(filler(64 * 1024, 3).len() <= 65_536);
        assert_eq!(s, filler(4096, 1));
    }

    #[test]
    fn zip_fixture_is_read_whole_within_the_container_limits() {
        use riskgrep_core::classify::Limits;
        let z = zip_fixture();
        let x = riskgrep_core::container::extract(
            &riskgrep_core::container::zip::ZIP,
            &&z[..],
            z.len() as u64,
            &Limits::default(),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(x.status(), riskgrep_core::TargetStatus::Scanned);
        assert_eq!(x.members.len(), ZIP_MEMBERS);
        let total: usize = x.members.iter().map(|m| m.content.bytes.len()).sum();
        assert!(
            total <= 1 << 20 && total > (1 << 20) - ZIP_MEMBERS * 256,
            "{total}"
        );
        assert!(x.members.iter().all(|m| m.text));
    }

    #[test]
    fn tar_gz_fixture_is_read_whole_within_the_container_limits() {
        use riskgrep_core::classify::Limits;
        let z = tar_gz_fixture();
        let x = riskgrep_core::container::extract(
            &riskgrep_core::container::gzip::GZIP,
            &&z[..],
            z.len() as u64,
            &Limits::default(),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(x.status(), riskgrep_core::TargetStatus::Scanned);
        assert_eq!(x.members.len(), ZIP_MEMBERS);
        assert!(x.members.iter().all(|m| m.text));
    }
}
