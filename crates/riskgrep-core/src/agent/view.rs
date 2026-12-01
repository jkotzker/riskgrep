//! Deciding on the masked view: whether a reason may offer `riskgrep show`
//! for a file, and the decision for a command of the exempt shape
//! ([`crate::agent::show`]).

use crate::agent::decide::Decision;
use crate::agent::show::{reports_version, trusted_riskgrep, MaskedView};
use crate::agent::WORKER_STACK;
use crate::config;
use crate::show::{show_file, RefusalKind, ShowOptions};
use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;

/// The reason given when an agent asks to run the masked view.
pub const MASKED_VIEW_ASK: &str =
    "RiskGrep: this prints the file with every detected match masked; \
                                   values the rules do not detect are printed.";

/// What `riskgrep show` would do with a file.
#[derive(PartialEq, Eq)]
enum Preview {
    Shows,
    Refuses,
    /// Not known: the view could not be made, or ran out of time.
    Unknown,
}

/// What `riskgrep show` on `target` would do, found by making the view here
/// and dropping it, in what is left of the hook's budget. A refusal counts
/// only when the file and the rules decided it ([`RefusalKind::File`]),
/// since anything else may go the other way when the command runs, and
/// only when it came before this check's budget ran out: the command has
/// its own, longer budget.
fn preview(target: &str, opts: ShowOptions, root: Option<&Path>, deadline: Instant) -> Preview {
    // With either set, `riskgrep` asks git for the repository whose
    // configuration it reads, which the hook does not.
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return Preview::Unknown;
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Preview::Unknown;
    }
    let Ok(mut cfg) = config::load_show(root) else {
        return Preview::Unknown;
    };
    cfg.time_budget = cfg.time_budget.min(left);
    let budget = cfg.time_budget;
    let path = PathBuf::from(target);
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("riskgrep-show".into())
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let shown = show_file(&cfg, &path, &opts, crate::paths::cache_dir())
                .map(|_| ())
                .map_err(|r| r.kind);
            let _ = tx.send(shown);
        });
    if spawned.is_err() {
        return Preview::Unknown;
    }
    match rx.recv_timeout(left) {
        Ok(Ok(())) => Preview::Shows,
        Ok(Err(RefusalKind::File)) if started.elapsed() < budget => Preview::Refuses,
        _ => Preview::Unknown,
    }
}

/// Whether the binary at `bin` reports `version`, the hook's own, checked
/// in what is left of the hook's budget.
fn same_version(bin: &str, version: &str, deadline: Instant) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    reports_version(bin, version, left)
}

/// The trusted `riskgrep` binary, when `riskgrep show` on `target` gives a
/// view instead of refusing, so a reason never offers a command that would
/// refuse. `version` is the hook's own. `bin` holds the binary once its
/// version has been checked, which is done once per decision.
pub fn masked_view_for(
    target: &str,
    version: &str,
    root: Option<&Path>,
    deadline: Instant,
    bin: &OnceCell<Option<String>>,
) -> Option<String> {
    let bin = bin
        .get_or_init(|| trusted_riskgrep().filter(|b| same_version(b, version, deadline)))
        .clone()?;
    (preview(target, ShowOptions::default(), root, deadline) == Preview::Shows).then_some(bin)
}

/// The decision for a masked view by the trusted binary: no decision when
/// it would refuse, since it then prints only the refusal, and otherwise
/// the user's. A `riskgrep` of another version than `version`, the hook's
/// own, may not do what the hook expects, so it always asks.
pub fn masked_view_decision(
    view: &MaskedView,
    version: &str,
    root: Option<&Path>,
    deadline: Instant,
) -> Decision {
    if same_version(&view.binary, version, deadline)
        && preview(&view.file, view.options(), root, deadline) == Preview::Refuses
    {
        return Decision::NoOpinion;
    }
    Decision::Ask(MASKED_VIEW_ASK.to_string())
}
