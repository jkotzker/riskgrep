//! The harness-neutral parts of an agent hook, behind the `agent` feature.
//!
//! A hook for a coding agent maps its harness's tool call onto these
//! functions and maps the [`decide::Decision`] back to the harness's output:
//!
//! - [`resolve`]: the files a file-reading or search tool call would read,
//!   and the entries a listing reveals.
//! - [`bash`]: the files a shell command would read, or that it could read
//!   files no parse can name.
//! - [`decide`]: the ask or deny decision, and its reason, for the report of
//!   a scan of those files.
//! - [`scan`]: scanning those files within the hook's deadline.
//! - [`show`]: the `riskgrep show` command shape a reason may offer, and the
//!   `riskgrep` binary trusted to run it.
//! - [`view`]: whether a reason offers that command, and the decision for
//!   a command of that shape.
//!
//! These are written for a hook process that exits once it has decided:
//! the scanner is not dropped after a scan, so a long-running process
//! would keep its memory.
//!
//! The settings these read are the `[claude_code]` section
//! ([`crate::config::ClaudeCodeConfig`]), and repository configuration is
//! trusted as [`crate::config::load`] decides for
//! [`crate::config::Mode::ClaudeCode`]. Some behaviour here still mirrors
//! Claude Code's own tools (the `Grep` walk and glob splitting in
//! [`resolve`], the notebook rule and tool names in [`decide`]'s reasons),
//! as noted where it is defined.

pub mod bash;
pub mod decide;
pub mod resolve;
pub mod scan;
pub mod show;
pub mod view;

/// The stack size of the threads that scan and make views.
pub const WORKER_STACK: usize = crate::scanner::WORKER_STACK;
