//! Shell command approval & risk analyzer (RFC-0001 §4.3, R6).
//!
//! Modeled on `bash-approval-policy.ts`: detects non-POSIX control characters,
//! privilege escalation & launcher wrappers, pipe-to-shell patterns, destructive
//! operations, command substitution, output redirections, and backgrounding.
//!
//! Produces an immutable [`ShellCommandAnalysis`] with user-facing
//! [`oms_contracts::ApprovalSeverity`] (UX ordering only) alongside derived resource-scoped
//! [`oms_contracts::CapabilitySpec`] requirements.

mod analysis;
mod control_chars;
mod destructive;
mod git_command;
mod host_system;
mod inline_code;
mod launcher;
mod risk;
mod simple_command;
mod structure_scan;
mod tokenizer;

pub use self::{
    analysis::{POSIX_SHELL_PROGRAM_HANDLE, WORKSPACE_ROOT_HANDLE, analyze_shell_command},
    risk::{ShellCommandAnalysis, ShellRisk},
};
