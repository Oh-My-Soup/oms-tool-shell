//! Risk signals of a shell command, the finished analysis, and the state collected during it.

use std::collections::{BTreeSet, HashMap};

use oms_contracts::{ApprovalSeverity, CapabilitySpec};
use serde::{Deserialize, Serialize};

use super::host_system::HostSystem;

/// Maximum number of bytes that one analysis scans and copies, counting text again each time it is
/// repeated in a nested payload. A command that needs more is reported as
/// [`ShellRisk::AnalysisLimitReached`]. Linux runs at most 128 KiB as one `sh -c` argument.
const MAX_ANALYSIS_BYTES: usize = 1024 * 1024;

/// Maximum recursion depth when inspecting nested `-c` / launcher payloads. A command that goes
/// deeper is reported as [`ShellRisk::AnalysisLimitReached`].
const MAX_NESTED_ANALYSIS_DEPTH: usize = 6;

pub(super) const TOO_LONG: &str = "command is too long or too deeply nested to analyze fully";

pub(super) const UNCLEAR_END: &str = "command has a quote, substitution or here-document without a clear end, so it cannot be analyzed fully";

pub(super) const AMBIGUOUS_ANSI_ESCAPE: &str = "command has an ANSI-C escape sequence that shells decode differently, so it cannot be analyzed fully";

/// Categorized risk signal discovered during shell command analysis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShellRisk {
    /// No elevated risk signals detected (e.g., `ls`, `echo`, `pwd`).
    Benign,
    /// Output redirection (`>`, `>>`, `>|`, `&>`) writing to filesystem paths.
    OutputRedirection,
    /// Asynchronous background execution (`&`).
    BackgroundExecution,
    /// Nested shell command substitution (`` `...` `` or `$(...)`).
    CommandSubstitution,
    /// Command wrapper or inline-code interpreter (`env`, `sh -c`, `python -c`, `find -exec`, etc.).
    LauncherWrapper { wrapper: String },
    /// Privilege escalation wrapper (`sudo`, `su`, `doas`, `pkexec`, `runuser`).
    PrivilegeEscalation { wrapper: String },
    /// A shell with another syntax (`cmd`, `powershell`, `wsl`), whose commands are not analyzed.
    ForeignShell { shell: String },
    /// Pipe into a shell or script interpreter (`curl ... | sh`, `... | bash`).
    PipeToShell { target: String },
    /// High-impact destructive command (`rm -rf`, `mkfs`, `dd of=/dev/...`, etc.).
    DestructiveCommand { pattern: String },
    /// Forbidden non-POSIX control characters (NUL, raw ESC, C0/C1 controls, bidi overrides).
    BlockedControlChars { description: String },
    /// The command is too long or too deeply nested, or a quote or a substitution in it has no clear
    /// end, so part of it was not analyzed.
    AnalysisLimitReached,
}

impl ShellRisk {
    /// Inherent approval UX severity rank of this risk variant.
    pub const fn severity(&self) -> ApprovalSeverity {
        match self {
            Self::Benign => ApprovalSeverity::Low,
            Self::OutputRedirection | Self::BackgroundExecution => ApprovalSeverity::Medium,
            Self::CommandSubstitution | Self::LauncherWrapper { .. } => ApprovalSeverity::High,
            Self::PrivilegeEscalation { .. }
            | Self::ForeignShell { .. }
            | Self::PipeToShell { .. }
            | Self::DestructiveCommand { .. }
            | Self::BlockedControlChars { .. }
            | Self::AnalysisLimitReached => ApprovalSeverity::Critical,
        }
    }

    /// Whether this risk requires an explicit interactive operator prompt.
    pub const fn requires_explicit_prompt(&self) -> bool {
        !matches!(self, Self::Benign)
    }
}

/// Complete risk, severity, and capability analysis for a shell command string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCommandAnalysis {
    pub command: String,
    pub primary_risk: ShellRisk,
    pub risks: Vec<ShellRisk>,
    pub blocked_control_chars: bool,
    pub severity: ApprovalSeverity,
    pub requires_explicit_prompt: bool,
    pub derived_capabilities: Vec<CapabilitySpec>,
    pub reasons: Vec<String>,
    /// First program found that needs the network, such as `curl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_program: Option<String>,
}

impl ShellCommandAnalysis {
    /// Returns `true` if the command contains blocked control characters and must be
    /// refused before process spawning.
    pub fn is_blocked(&self) -> bool {
        self.blocked_control_chars
            || self
                .risks
                .iter()
                .any(|risk| matches!(risk, ShellRisk::BlockedControlChars { .. }))
    }

    /// Returns `true` if any detected risk satisfies `predicate`.
    pub fn has_risk(&self, predicate: impl Fn(&ShellRisk) -> bool) -> bool {
        self.risks.iter().any(predicate)
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent finding"
)]
#[derive(Default)]
pub(super) struct AnalysisAccumulator {
    /// Where the command runs.
    pub(super) system: HostSystem,
    pub(super) risks: BTreeSet<ShellRisk>,
    pub(super) reasons: Vec<String>,
    pub(super) needs_fs_write: bool,
    pub(super) needs_network: bool,
    pub(super) network_program: Option<String>,
    pub(super) blocked_control_chars: bool,
    /// Whether a `case` came up, so that a word before `)` or `|` can be one of its patterns.
    pub(super) has_case: bool,
    /// Bytes scanned and copied so far, see [`MAX_ANALYSIS_BYTES`].
    used_bytes: usize,
    /// Text that was already analyzed, with the shallowest depth it was analyzed at.
    pub(super) analyzed: HashMap<String, usize>,
}

impl AnalysisAccumulator {
    pub(super) fn on_system(system: HostSystem) -> Self {
        Self {
            system,
            ..Self::default()
        }
    }

    pub(super) fn add_risk(&mut self, risk: ShellRisk, reason: impl Into<String>) {
        if matches!(risk, ShellRisk::BlockedControlChars { .. }) {
            self.blocked_control_chars = true;
        }
        // A known risk adds nothing new, and its first reason is enough.
        if self.risks.insert(risk) {
            self.reasons.push(reason.into());
        }
    }

    /// Counts `bytes` of work. Returns `false` once the analysis has used up its limit. The
    /// scanner passes a character count, which is never more than the byte count.
    pub(super) fn charge(&mut self, bytes: usize) -> bool {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        if self.used_bytes <= MAX_ANALYSIS_BYTES {
            return true;
        }
        self.reach_limit(TOO_LONG);
        false
    }

    /// Whether this analysis has already exhausted [`MAX_ANALYSIS_BYTES`].
    pub(super) const fn is_budget_exhausted(&self) -> bool {
        self.used_bytes > MAX_ANALYSIS_BYTES
    }

    /// Whether part of the command was not analyzed, see [`Self::reach_limit`].
    pub(super) fn has_reached_limit(&self) -> bool {
        self.risks.contains(&ShellRisk::AnalysisLimitReached)
    }

    /// Whether text at this depth is still analyzed.
    pub(super) fn may_nest(&mut self, depth: usize) -> bool {
        let may_nest = depth < MAX_NESTED_ANALYSIS_DEPTH;
        if !may_nest {
            self.reach_limit(TOO_LONG);
        }
        may_nest
    }

    /// Records that part of the command was not analyzed, so it could do anything.
    pub(super) fn reach_limit(&mut self, reason: &str) {
        self.needs_fs_write = true;
        self.needs_network = true;
        self.add_risk(ShellRisk::AnalysisLimitReached, reason);
    }
}
