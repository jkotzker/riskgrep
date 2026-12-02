//! Claude Code integration for RiskGrep: the mapping from Claude Code's
//! `PreToolUse` hook input to the shared hook code in
//! [`riskgrep_core::agent`], and from its decision back to the hook output.
//!
//! [`bash`], [`decide`], and [`show`] are that shared code, re-exported
//! under their earlier paths.

pub use riskgrep_core::agent::{bash, decide, show};
pub mod input;
pub mod mcp;
pub mod resolve;
