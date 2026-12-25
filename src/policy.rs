//! Shell command approval & risk analyzer (RFC-0001 §4.3, R6).
//!
//! Detects non-POSIX control characters, privilege escalation & launcher wrappers, pipe-to-shell
//! patterns, destructive operations, command substitution, output redirections, and backgrounding.
//!
//! Produces an immutable [`ShellCommandAnalysis`] with user-facing
//! [`oms_contracts::ApprovalSeverity`] (UX ordering only) alongside derived resource-scoped
//! [`oms_contracts::CapabilitySpec`] requirements.

mod analysis;
mod apply_patch;
mod command_walk;
mod control_chars;
mod destructive;
mod git_command;
mod git_guard;
mod host_system;
mod inline_code;
mod interceptor;
mod launcher;
mod patterns;
mod risk;
mod session_guard;
mod simple_command;
mod structure_scan;
mod tokenizer;
mod worktree_rewrite;

pub use self::{
    analysis::{POSIX_SHELL_PROGRAM_HANDLE, WORKSPACE_ROOT_HANDLE, analyze_shell_command},
    apply_patch::{ApplyPatchDetection, ApplyPatchPolicy, detect_apply_patch},
    git_guard::{
        GitGuardDecision, GitGuardMode, GitGuardPolicy, GitGuardViolation, GitGuardViolationKind,
    },
    interceptor::{
        InterceptorMode, MAX_INTERCEPTOR_RULES, ToolRedirectDecision, ToolRedirectMatch,
        ToolRedirectPolicy, ToolRedirectRule, default_tool_redirect_rules,
    },
    patterns::{
        BashPatternApproval, BashPatternDecision, BashPatternPolicy, BashPatternRule,
        MAX_PATTERN_RULES, glob_star_matches,
    },
    risk::{ShellCommandAnalysis, ShellRisk},
    worktree_rewrite::{
        WorktreeRewriteMode, WorktreeRewriteOutcome, WorktreeRewritePolicy,
        rewrite_git_worktree_add,
    },
};
pub(crate) use self::{
    control_chars::detect_blocked_control_chars,
    session_guard::{
        detect_persistent_session_hijack, evaluated_texts, extract_inline_aliases,
        is_read_with_certainty, unset_function_names,
    },
    tokenizer::read_ansi_quote,
};
