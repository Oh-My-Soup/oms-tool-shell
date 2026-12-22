//! Shell command approval & risk analyzer (RFC-0001 §4.3, R6).
//!
//! Modeled on `bash-approval-policy.ts`: detects non-POSIX control characters,
//! privilege escalation & launcher wrappers, pipe-to-shell patterns, destructive
//! operations, command substitution, output redirections, and backgrounding.
//!
//! Produces an immutable [`ShellCommandAnalysis`] with user-facing [`ApprovalSeverity`]
//! (UX ordering only) alongside derived resource-scoped [`CapabilitySpec`] requirements.

use std::collections::{BTreeSet, HashMap};

use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, NetworkProtocol, RedirectPolicy,
    ResourceHandleId,
};
use serde::{Deserialize, Serialize};

/// Default opaque handle representing the authorized workspace root.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default opaque handle representing the POSIX shell program.
pub const POSIX_SHELL_PROGRAM_HANDLE: &str = "posix-shell";

/// Maximum recursion depth when inspecting nested `-c` / launcher payloads. A command that goes
/// deeper is reported as [`ShellRisk::AnalysisLimitReached`].
const MAX_NESTED_ANALYSIS_DEPTH: usize = 6;

/// Maximum number of bytes that one analysis scans and copies, counting text again each time it is
/// repeated in a nested payload. A command that needs more is reported as
/// [`ShellRisk::AnalysisLimitReached`]. Linux runs at most 128 KiB as one `sh -c` argument.
const MAX_ANALYSIS_BYTES: usize = 1024 * 1024;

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
    /// Pipe into a shell or script interpreter (`curl ... | sh`, `... | bash`).
    PipeToShell { target: String },
    /// High-impact destructive command (`rm -rf`, `mkfs`, `dd of=/dev/...`, etc.).
    DestructiveCommand { pattern: String },
    /// Forbidden non-POSIX control characters (NUL, raw ESC, C0/C1 controls, bidi overrides).
    BlockedControlChars { description: String },
    /// The command is too long or too deeply nested, so part of it was not analyzed.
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

#[derive(Default)]
struct AnalysisAccumulator {
    risks: BTreeSet<ShellRisk>,
    reasons: Vec<String>,
    needs_fs_write: bool,
    needs_network: bool,
    blocked_control_chars: bool,
    /// Bytes scanned and copied so far, see [`MAX_ANALYSIS_BYTES`].
    used_bytes: usize,
    /// Text that was already analyzed, with the shallowest depth it was analyzed at.
    analyzed: HashMap<String, usize>,
}

impl AnalysisAccumulator {
    fn add_risk(&mut self, risk: ShellRisk, reason: impl Into<String>) {
        if matches!(risk, ShellRisk::BlockedControlChars { .. }) {
            self.blocked_control_chars = true;
        }
        // Every risk value has one fixed reason, so a known risk adds nothing new.
        if self.risks.insert(risk) {
            self.reasons.push(reason.into());
        }
    }

    /// Counts `bytes` of work. Returns `false` once the analysis has used up its limit. The
    /// scanner passes a character count, which is never more than the byte count.
    fn charge(&mut self, bytes: usize) -> bool {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        if self.used_bytes <= MAX_ANALYSIS_BYTES {
            return true;
        }
        self.reach_limit();
        false
    }

    /// Records that part of the command was not analyzed, so it could do anything.
    fn reach_limit(&mut self) {
        self.needs_fs_write = true;
        self.needs_network = true;
        self.add_risk(
            ShellRisk::AnalysisLimitReached,
            "command is too long or too deeply nested to analyze fully",
        );
    }
}

/// Analyze a POSIX shell command string for control-character smuggling, launcher/privilege
/// wrappers, pipe-to-shell, destructive operations, command substitution, redirections,
/// and backgrounding.
pub fn analyze_shell_command(cmd: &str) -> ShellCommandAnalysis {
    let mut acc = AnalysisAccumulator::default();

    // 1. Check for forbidden non-POSIX control chars (NUL, raw ESC, C0/C1, Unicode bidi).
    if let Some(desc) = detect_blocked_control_chars(cmd) {
        acc.add_risk(
            ShellRisk::BlockedControlChars {
                description: desc.clone(),
            },
            format!("command contains forbidden control characters: {desc}"),
        );
    }

    // 2. Analyze shell syntax and command structure (even if control chars were flagged,
    //    so diagnostics remain comprehensive).
    if !acc.blocked_control_chars {
        analyze_recursive(cmd, 0, &mut acc);
    }

    // 3. Determine highest severity and primary risk.
    let mut primary_risk = ShellRisk::Benign;
    let mut severity = ApprovalSeverity::Low;
    let mut requires_explicit_prompt = false;

    for risk in &acc.risks {
        let r_sev = risk.severity();
        if r_sev > severity || (r_sev == severity && primary_risk == ShellRisk::Benign) {
            severity = r_sev;
            primary_risk = risk.clone();
        }
        if risk.requires_explicit_prompt() {
            requires_explicit_prompt = true;
        }
    }

    // 4. Derive resource-scoped capabilities.
    let mut derived_capabilities = Vec::new();
    #[expect(
        clippy::expect_used,
        reason = "the constant is a short, non-empty handle without NUL bytes"
    )]
    let shell_handle =
        ResourceHandleId::new(POSIX_SHELL_PROGRAM_HANDLE).expect("static handle is valid");
    #[expect(
        clippy::expect_used,
        reason = "the constant is a short, non-empty handle without NUL bytes"
    )]
    let workspace_handle =
        ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle is valid");

    derived_capabilities.push(CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![shell_handle],
        allow_network: acc.needs_network,
    });
    derived_capabilities.push(CapabilitySpec::FsRead {
        root_handle: workspace_handle.clone(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    });
    if acc.needs_fs_write {
        derived_capabilities.push(CapabilitySpec::FsWrite {
            root_handle: workspace_handle,
            subpath: None,
            max_write_bytes: None,
        });
    }
    if acc.needs_network {
        derived_capabilities.push(CapabilitySpec::NetworkConnect {
            origin: "https://external".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        });
    }

    let risks = if acc.risks.is_empty() {
        vec![ShellRisk::Benign]
    } else {
        acc.risks.into_iter().collect()
    };

    ShellCommandAnalysis {
        command: cmd.to_owned(),
        primary_risk,
        risks,
        blocked_control_chars: acc.blocked_control_chars,
        severity,
        requires_explicit_prompt,
        derived_capabilities,
        reasons: acc.reasons,
    }
}

/// Detect forbidden control characters: NUL, raw ESC, non-whitespace C0/C1 controls,
/// and Unicode bidirectional override/isolate/embedding characters.
fn detect_blocked_control_chars(cmd: &str) -> Option<String> {
    for ch in cmd.chars() {
        let cp = ch as u32;
        if ch == '\0' {
            return Some("NUL byte (U+0000)".to_owned());
        }
        if ch == '\x1b' {
            return Some("raw ESC escape character (U+001B)".to_owned());
        }
        if is_bidi_control(ch) {
            return Some(format!(
                "Unicode bidirectional control character (U+{cp:04X})"
            ));
        }
        if (cp < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || cp == 0x7F {
            return Some(format!("non-POSIX C0 control character (U+{cp:04X})"));
        }
        if (0x80..=0x9F).contains(&cp) {
            return Some(format!("C1 control character (U+{cp:04X})"));
        }
    }
    None
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn analyze_recursive(cmd: &str, depth: usize, acc: &mut AnalysisAccumulator) {
    // One scan returns the payloads of every nesting level, so the same text comes up many times.
    if acc.analyzed.get(cmd).is_some_and(|seen| *seen <= depth) {
        return;
    }
    if depth >= MAX_NESTED_ANALYSIS_DEPTH {
        acc.reach_limit();
        return;
    }
    if !acc.charge(cmd.len()) {
        return;
    }
    acc.analyzed.insert(cmd.to_owned(), depth);

    // Check fork bomb signature early.
    let compact: String = cmd.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.contains(":(){:|:&};:") || compact.contains(":(){:|:&};") {
        acc.add_risk(
            ShellRisk::DestructiveCommand {
                pattern: "fork-bomb".to_owned(),
            },
            "detected shell fork bomb pattern",
        );
    }

    let scan = scan_shell_structure(cmd, acc);

    if scan.has_command_substitution {
        acc.add_risk(
            ShellRisk::CommandSubstitution,
            "detected shell command substitution (`...`, $(...), or <(...))",
        );
    }
    if scan.has_output_redirection {
        acc.needs_fs_write = true;
        acc.add_risk(
            ShellRisk::OutputRedirection,
            "detected shell output redirection (> or >>)",
        );
    }
    if scan.has_backgrounding {
        acc.add_risk(
            ShellRisk::BackgroundExecution,
            "detected background command execution (&)",
        );
    }

    for payload in &scan.nested_payloads {
        if !payload.trim().is_empty() {
            analyze_recursive(payload, depth + 1, acc);
        }
    }

    for pipeline in &scan.pipelines {
        // Analyze each pipeline stage independently.
        for stage in pipeline {
            let tokenized = tokenize_command(stage);
            if !tokenized.tokens.is_empty() {
                analyze_simple_command(stage, &tokenized, depth, acc);
            }
        }

        // Detect pipe-to-shell / pipe-to-interpreter across multi-stage pipelines.
        if pipeline.len() >= 2 {
            for downstream in pipeline.iter().skip(1) {
                let tokenized = tokenize_command(downstream);
                if let Some(target) = unwrap_pipe_shell_target(&tokenized.tokens) {
                    acc.add_risk(
                        ShellRisk::PipeToShell {
                            target: target.clone(),
                        },
                        format!("detected pipe-to-shell/interpreter execution (`| {target}`)"),
                    );
                }
            }
        }
    }
}

struct ShellScan {
    pipelines: Vec<Vec<String>>,
    nested_payloads: Vec<String>,
    has_command_substitution: bool,
    has_output_redirection: bool,
    has_backgrounding: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFrame {
    SingleQuote,
    DoubleQuote,
    CmdSubst {
        start_idx: usize,
        paren_depth: usize,
    },
    ArithSubst {
        paren_depth: usize,
    },
    Backtick {
        start_idx: usize,
    },
}

fn previous_char(chars: &[char], idx: usize) -> Option<char> {
    idx.checked_sub(1)
        .and_then(|previous| chars.get(previous))
        .copied()
}

/// Stack-based quote- and substitution-aware scan splitting a command line into list clauses
/// (`;`, `&&`, `||`, `\n`) and pipelines (`|`, `|&`), tracking nested `$(...)` quote stacks,
/// and extracting `$(...)`, `` `...` ``, `<(...)`/`>(...)`, and `<<<` payloads for recursive analysis.
/// Nested payloads come innermost first. Payloads that exceed the work limit of `acc` are left out.
fn scan_shell_structure(cmd: &str, acc: &mut AnalysisAccumulator) -> ShellScan {
    let chars: Vec<char> = cmd.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut stack: Vec<ScanFrame> = Vec::new();

    let mut pipelines: Vec<Vec<String>> = Vec::new();
    let mut current_pipeline: Vec<String> = Vec::new();
    let mut current_stage = String::new();
    let mut nested_payloads: Vec<String> = Vec::new();

    let mut has_command_substitution = false;
    let mut has_output_redirection = false;
    let mut has_backgrounding = false;

    while let Some(&ch) = chars.get(i) {
        match stack.last().copied() {
            Some(ScanFrame::SingleQuote) => {
                current_stage.push(ch);
                if ch == '\'' {
                    stack.pop();
                }
                i += 1;
                continue;
            }
            Some(ScanFrame::DoubleQuote) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    stack.pop();
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::Backtick { start_idx }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '`' {
                    if acc.charge(i - start_idx) {
                        #[expect(
                            clippy::indexing_slicing,
                            reason = "start_idx is where the scan resumed after the opener, and i never moves back and stays below len"
                        )]
                        let payload: String = chars[start_idx..i].iter().collect();
                        nested_payloads.push(payload);
                    }
                    stack.pop();
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::ArithSubst { paren_depth }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '\'' {
                    stack.push(ScanFrame::SingleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    stack.push(ScanFrame::DoubleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                if ch == '(' {
                    if let Some(ScanFrame::ArithSubst { paren_depth: depth }) = stack.last_mut() {
                        *depth += 1;
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ')' {
                    if paren_depth > 0 {
                        if let Some(ScanFrame::ArithSubst { paren_depth: depth }) = stack.last_mut()
                        {
                            *depth -= 1;
                        }
                        current_stage.push(ch);
                        i += 1;
                    } else if chars.get(i + 1) == Some(&')') {
                        stack.pop();
                        current_stage.push_str("))");
                        i += 2;
                    } else {
                        stack.pop();
                        current_stage.push(ch);
                        i += 1;
                    }
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::CmdSubst {
                start_idx,
                paren_depth,
            }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '\'' {
                    stack.push(ScanFrame::SingleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    stack.push(ScanFrame::DoubleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
                    has_command_substitution = true;
                    stack.push(ScanFrame::CmdSubst {
                        start_idx: i + 2,
                        paren_depth: 0,
                    });
                    current_stage.push(ch);
                    current_stage.push('(');
                    i += 2;
                    continue;
                }
                if ch == '(' {
                    if let Some(ScanFrame::CmdSubst {
                        paren_depth: depth, ..
                    }) = stack.last_mut()
                    {
                        *depth += 1;
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ')' {
                    if paren_depth > 0 {
                        if let Some(ScanFrame::CmdSubst {
                            paren_depth: depth, ..
                        }) = stack.last_mut()
                        {
                            *depth -= 1;
                        }
                    } else {
                        if acc.charge(i - start_idx) {
                            #[expect(
                                clippy::indexing_slicing,
                                reason = "start_idx is where the scan resumed after the opener, and i never moves back and stays below len"
                            )]
                            let payload: String = chars[start_idx..i].iter().collect();
                            nested_payloads.push(payload);
                        }
                        stack.pop();
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            None => {}
        }

        // Top-level unquoted context (`stack.is_empty()`).
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            current_stage.push(ch);
            current_stage.push(next);
            i += 2;
            continue;
        }

        if ch == '\'' {
            stack.push(ScanFrame::SingleQuote);
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '"' {
            stack.push(ScanFrame::DoubleQuote);
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '#' && previous_char(&chars, i).is_none_or(char::is_whitespace) {
            // Comment until newline.
            while chars.get(i).is_some_and(|next| *next != '\n') {
                i += 1;
            }
            continue;
        }

        if ch == '`' {
            has_command_substitution = true;
            stack.push(ScanFrame::Backtick { start_idx: i + 1 });
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '$' && chars.get(i + 1) == Some(&'(') {
            if chars.get(i + 2) == Some(&'(') {
                stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                current_stage.push_str("$((");
                i += 3;
            } else {
                has_command_substitution = true;
                stack.push(ScanFrame::CmdSubst {
                    start_idx: i + 2,
                    paren_depth: 0,
                });
                current_stage.push_str("$(");
                i += 2;
            }
            continue;
        }

        // Process substitution: `<(...)` or `>(...)`
        if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
            has_command_substitution = true;
            stack.push(ScanFrame::CmdSubst {
                start_idx: i + 2,
                paren_depth: 0,
            });
            current_stage.push(ch);
            current_stage.push('(');
            i += 2;
            continue;
        }

        // Here-string `<<<`: capture its payload for recursive classification!
        if ch == '<' && chars.get(i + 1) == Some(&'<') && chars.get(i + 2) == Some(&'<') {
            current_stage.push_str("<<<");
            i += 3;
            let (raw_slice, payload, next_i) = extract_herestring_word(&chars, i);
            current_stage.push_str(&raw_slice);
            if !payload.trim().is_empty() {
                nested_payloads.push(payload);
            }
            i = next_i;
            continue;
        }

        // Output redirection: `>`, `>>`, `>|`, `&>`, `&>>` (excluding harmless fd dups like `2>&1`, `>&2`, `>&-`).
        if ch == '>' {
            let is_fd_dup = chars.get(i + 1) == Some(&'&')
                && chars
                    .get(i + 2)
                    .is_some_and(|next| next.is_ascii_digit() || *next == '-');
            if !is_fd_dup {
                has_output_redirection = true;
            }
            current_stage.push(ch);
            i += 1;
            continue;
        }

        // Pipe (`|` or `|&`) vs logical OR (`||`).
        if ch == '|' {
            if chars.get(i + 1) == Some(&'|') {
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 2;
                continue;
            }
            let trimmed = current_stage.trim().to_owned();
            if !trimmed.is_empty() {
                current_pipeline.push(trimmed);
            }
            current_stage.clear();
            i += if chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
            continue;
        }

        // Background (`&`) vs logical AND (`&&`) vs combined redirect (`&>`).
        if ch == '&' {
            if chars.get(i + 1) == Some(&'&') {
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'>') {
                has_output_redirection = true;
                current_stage.push(ch);
                current_stage.push('>');
                i += 2;
                continue;
            }
            let prev_is_redir = matches!(previous_char(&chars, i), Some('>' | '<'));
            if !prev_is_redir {
                has_backgrounding = true;
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 1;
                continue;
            }
        }

        // Clause separators (`;` and `\n`).
        if ch == ';' || ch == '\n' {
            push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
            i += 1;
            continue;
        }

        current_stage.push(ch);
        i += 1;
    }

    // Extract any unclosed substitutions so malformed payloads are still analyzed fail-closed.
    for frame in stack.into_iter().rev() {
        let (ScanFrame::CmdSubst { start_idx, .. } | ScanFrame::Backtick { start_idx }) = frame
        else {
            continue;
        };
        if start_idx < len && acc.charge(len - start_idx) {
            nested_payloads.push(chars.iter().skip(start_idx).collect());
        }
    }

    push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);

    ShellScan {
        pipelines,
        nested_payloads,
        has_command_substitution,
        has_output_redirection,
        has_backgrounding,
    }
}

/// Extract a single here-string word following `<<<`, returning `(raw_chars, unquoted_payload, next_idx)`.
fn extract_herestring_word(chars: &[char], start: usize) -> (String, String, usize) {
    let mut i = start;
    let mut raw = String::new();
    let mut payload = String::new();

    while let Some(&blank @ (' ' | '\t')) = chars.get(i) {
        raw.push(blank);
        i += 1;
    }

    let mut in_single = false;
    let mut in_double = false;
    while let Some(&ch) = chars.get(i) {
        if in_single {
            raw.push(ch);
            if ch == '\'' {
                in_single = false;
            } else {
                payload.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                raw.push(ch);
                raw.push(next);
                payload.push(next);
                i += 2;
                continue;
            }
            raw.push(ch);
            if ch == '"' {
                in_double = false;
            } else {
                payload.push(ch);
            }
            i += 1;
            continue;
        }
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            raw.push(ch);
            raw.push(next);
            payload.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            raw.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            raw.push(ch);
            i += 1;
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '>' | '<' | ')') {
            break;
        }
        raw.push(ch);
        payload.push(ch);
        i += 1;
    }
    (raw, payload, i)
}

fn push_stage_and_pipeline(
    current_stage: &mut String,
    current_pipeline: &mut Vec<String>,
    pipelines: &mut Vec<Vec<String>>,
) {
    let trimmed = current_stage.trim().to_owned();
    if !trimmed.is_empty() {
        current_pipeline.push(trimmed);
    }
    current_stage.clear();
    if !current_pipeline.is_empty() {
        pipelines.push(std::mem::take(current_pipeline));
    }
}

#[derive(Debug, Clone)]
struct ShellToken {
    text: String,
    has_var_expansion: bool,
    has_unquoted_ifs: bool,
}

struct TokenizedStage {
    tokens: Vec<ShellToken>,
    has_herestring: bool,
}

fn starts_ifs_expansion(chars: &[char], idx: usize) -> bool {
    let is_name_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    match chars.get(idx..) {
        // `$IFS` (not followed by alphanumeric or `_`)
        Some(['$', 'I', 'F', 'S', rest @ ..]) => {
            rest.first().is_none_or(|next| !is_name_char(*next))
        }
        // `${IFS}` or `${IFS:...}` / `${IFS-...}`
        Some(['$', '{', 'I', 'F', 'S', next, ..]) => !is_name_char(*next),
        _ => false,
    }
}

fn starts_var_expansion(chars: &[char], idx: usize) -> bool {
    let Some(&['$', next, ..]) = chars.get(idx..) else {
        return false;
    };
    next == '{'
        || next == '('
        || next.is_ascii_alphabetic()
        || next == '_'
        || next.is_ascii_digit()
        || matches!(next, '@' | '*' | '?' | '#' | '!' | '-')
}

/// Replace unquoted `$IFS` / `${IFS}` with ASCII spaces so obfuscated commands like
/// `rm${IFS}-rf${IFS}/` can be recursively re-classified as `rm -rf /`.
fn expand_unquoted_ifs(stage: &str) -> String {
    let chars: Vec<char> = stage.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(stage.len());
    let mut in_single = false;
    let mut in_double = false;

    while let Some(&ch) = chars.get(i) {
        if in_single {
            out.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                out.push(ch);
                out.push(next);
                i += 2;
                continue;
            }
            out.push(ch);
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            out.push(ch);
            out.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if starts_ifs_expansion(&chars, i) {
            out.push(' ');
            if chars.get(i + 1) == Some(&'{') {
                i += 2;
                while chars.get(i).is_some_and(|next| *next != '}') {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            } else {
                i += 4; // `$IFS`
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Tokenize a single shell command stage into arguments with expansion metadata,
/// splitting unquoted grouping parentheses `(`, `)` and skipping redirection operators
/// and their immediate target tokens so command/arg inspection stays accurate.
fn tokenize_command(stage: &str) -> TokenizedStage {
    let chars: Vec<char> = stage.chars().collect();
    let mut i = 0usize;
    let mut raw_tokens: Vec<ShellToken> = Vec::new();
    let mut cur = String::new();
    let mut cur_var = false;
    let mut cur_ifs = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut subst_paren_depth = 0usize;
    let mut has_herestring = false;

    let flush_cur =
        |raw: &mut Vec<ShellToken>, text: &mut String, has_var: &mut bool, has_ifs: &mut bool| {
            if !text.is_empty() {
                raw.push(ShellToken {
                    text: std::mem::take(text),
                    has_var_expansion: *has_var,
                    has_unquoted_ifs: *has_ifs,
                });
                *has_var = false;
                *has_ifs = false;
            }
        };

    while let Some(&ch) = chars.get(i) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                cur.push(next);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                if starts_var_expansion(&chars, i) {
                    cur_var = true;
                }
                cur.push(ch);
            }
            i += 1;
            continue;
        }

        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            cur.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() && subst_paren_depth == 0 {
            flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
            i += 1;
            continue;
        }

        // Preserve `$(...)`, `<(...)`, `>(...)` as part of the current token rather than splitting parens.
        if (ch == '$' || ch == '<' || ch == '>') && chars.get(i + 1) == Some(&'(') {
            if ch == '$' {
                cur_var = true;
            }
            subst_paren_depth += 1;
            cur.push(ch);
            cur.push('(');
            i += 2;
            continue;
        }

        // Split unquoted subshell grouping parentheses `(` and `)` into standalone tokens!
        if ch == '(' {
            if subst_paren_depth > 0 {
                subst_paren_depth += 1;
                cur.push(ch);
            } else {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
                raw_tokens.push(ShellToken {
                    text: "(".to_owned(),
                    has_var_expansion: false,
                    has_unquoted_ifs: false,
                });
            }
            i += 1;
            continue;
        }
        if ch == ')' {
            if subst_paren_depth > 0 {
                subst_paren_depth -= 1;
                cur.push(ch);
            } else {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
                raw_tokens.push(ShellToken {
                    text: ")".to_owned(),
                    has_var_expansion: false,
                    has_unquoted_ifs: false,
                });
            }
            i += 1;
            continue;
        }

        if matches!(ch, '>' | '<') && subst_paren_depth == 0 {
            if !cur.is_empty() && !cur.chars().all(|digit| digit.is_ascii_digit()) {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
            } else {
                cur.clear();
                cur_var = false;
                cur_ifs = false;
            }
            // Consume redirection operator token (`>`, `>>`, `<<<`, `2>&1`, etc.)
            let mut op = String::new();
            op.push(ch);
            i += 1;
            while let Some(&next @ ('>' | '<' | '&' | '|' | '-')) = chars.get(i) {
                op.push(next);
                i += 1;
            }
            if op == "<<<" {
                has_herestring = true;
            }
            raw_tokens.push(ShellToken {
                text: op,
                has_var_expansion: false,
                has_unquoted_ifs: false,
            });
            continue;
        }

        if ch == '$' {
            if starts_ifs_expansion(&chars, i) {
                cur_ifs = true;
                cur_var = true;
            } else if starts_var_expansion(&chars, i) {
                cur_var = true;
            }
        }

        cur.push(ch);
        i += 1;
    }

    flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);

    // Filter out redirection operators and their target filenames.
    let mut filtered = Vec::with_capacity(raw_tokens.len());
    let mut idx = 0usize;
    while let Some(tok) = raw_tokens.get(idx) {
        if tok.text.starts_with('>') || tok.text.starts_with('<') || tok.text.starts_with("&>") {
            // If redirection has no attached target (like `>` followed by `out.txt`), skip target too.
            if matches!(
                tok.text.as_str(),
                ">" | ">>" | ">|" | "<" | "<<" | "<<<" | "&>" | "&>>"
            ) {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        filtered.push(tok.clone());
        idx += 1;
    }

    // Trim trailing standalone grouping delimiters `)` / `}` so `(rm -rf /)` exposes `/` cleanly.
    while matches!(
        filtered.last().map(|tok| tok.text.as_str()),
        Some(")" | "}")
    ) {
        filtered.pop();
    }

    TokenizedStage {
        tokens: filtered,
        has_herestring,
    }
}

fn is_grouping_or_shell_prefix_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "(" | ")"
            | "{"
            | "}"
            | "!"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "do"
            | "while"
            | "until"
            | "time"
            | "coproc"
    )
}

fn command_basename(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _val)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn is_posix_shell(bin: &str) -> bool {
    matches!(
        bin,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "ksh93"
            | "mksh"
            | "pdksh"
            | "csh"
            | "tcsh"
            | "fish"
            | "rbash"
            | "osh"
            | "ysh"
            | "nu"
    )
}

fn is_python_bin(bin: &str) -> bool {
    if bin == "python" {
        return true;
    }
    if let Some(rest) = bin.strip_prefix("python") {
        !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
    } else {
        false
    }
}

fn is_privilege_wrapper(bin: &str) -> bool {
    matches!(bin, "sudo" | "su" | "doas" | "pkexec" | "runuser")
}

fn is_pipe_interpreter(bin: &str) -> bool {
    is_posix_shell(bin)
        || is_python_bin(bin)
        || matches!(
            bin,
            "perl" | "ruby" | "node" | "nodejs" | "bun" | "php" | "lua" | "luajit"
        )
}

/// Inspect a downstream pipeline stage (unwrapping grouping tokens, shell keywords,
/// `sudo`/`env`/`command`/`builtin`/`exec`/`nice`) to check if stdin is being piped
/// directly into a shell or script interpreter.
fn unwrap_pipe_shell_target(tokens: &[ShellToken]) -> Option<String> {
    let text_tokens: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let Some(tok) = text_tokens.get(idx) {
        if is_env_assignment(tok) || is_grouping_or_shell_prefix_keyword(tok) {
            idx += 1;
            continue;
        }
        let bin = command_basename(tok);
        if is_pipe_interpreter(bin) {
            return Some(bin.to_owned());
        }
        if let Some(next_idx) = skip_launcher_prefix(bin, &text_tokens, idx) {
            idx = next_idx;
            continue;
        }
        break;
    }
    None
}

/// Advance past a known launcher/privilege wrapper and its flags to the wrapped command index.
fn skip_launcher_prefix(bin: &str, tokens: &[String], start_idx: usize) -> Option<usize> {
    let mut i = start_idx + 1;
    match bin {
        "sudo" | "doas" | "su" | "pkexec" | "runuser" => {
            while let Some(arg) = tokens.get(i) {
                if arg == "--" {
                    i += 1;
                    break;
                }
                if is_env_assignment(arg) {
                    i += 1;
                    continue;
                }
                if arg.starts_with('-') {
                    let takes_val = matches!(
                        arg.as_str(),
                        "-u" | "-g"
                            | "-C"
                            | "-D"
                            | "-h"
                            | "-p"
                            | "-R"
                            | "-r"
                            | "-T"
                            | "-t"
                            | "-U"
                            | "--user"
                            | "--group"
                            | "--chdir"
                            | "--host"
                            | "--prompt"
                    );
                    i += if takes_val { 2 } else { 1 };
                    continue;
                }
                break;
            }
            (i < tokens.len()).then_some(i)
        }
        "env" => {
            while let Some(arg) = tokens.get(i) {
                if arg == "--" || arg == "-" {
                    i += 1;
                    break;
                }
                if is_env_assignment(arg) {
                    i += 1;
                    continue;
                }
                if arg.starts_with('-') {
                    let takes_val = matches!(
                        arg.as_str(),
                        "-a" | "--argv0" | "-u" | "--unset" | "-C" | "--chdir" | "-P"
                    );
                    i += if takes_val { 2 } else { 1 };
                    continue;
                }
                break;
            }
            (i < tokens.len()).then_some(i)
        }
        "timeout" | "gtimeout" => {
            while let Some(flag) = tokens.get(i).filter(|token| token.starts_with('-')) {
                let takes_val = matches!(flag.as_str(), "-s" | "--signal" | "-k" | "--kill-after");
                i += if takes_val { 2 } else { 1 };
            }
            // Skip duration positional.
            i += 1;
            (i < tokens.len()).then_some(i)
        }
        "nice" => {
            while let Some(flag) = tokens.get(i).filter(|token| token.starts_with('-')) {
                let takes_val = matches!(flag.as_str(), "-n" | "--adjustment");
                i += if takes_val { 2 } else { 1 };
            }
            (i < tokens.len()).then_some(i)
        }
        "stdbuf" => {
            while let Some(flag) = tokens.get(i).filter(|token| token.starts_with('-')) {
                let takes_val = matches!(
                    flag.as_str(),
                    "-i" | "-o" | "-e" | "--input" | "--output" | "--error"
                );
                i += if takes_val { 2 } else { 1 };
            }
            (i < tokens.len()).then_some(i)
        }
        "nohup" | "setsid" | "command" | "builtin" | "noglob" | "nocorrect" | "busybox"
        | "time" => {
            while tokens.get(i).is_some_and(|token| token.starts_with('-')) {
                i += 1;
            }
            (i < tokens.len()).then_some(i)
        }
        "exec" => {
            while let Some(flag) = tokens.get(i).filter(|token| token.starts_with('-')) {
                let takes_val = flag == "-a";
                i += if takes_val { 2 } else { 1 };
            }
            (i < tokens.len()).then_some(i)
        }
        _ => None,
    }
}

fn analyze_simple_command(
    raw_stage: &str,
    tokenized: &TokenizedStage,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let shell_tokens = &tokenized.tokens;

    // Escalate unquoted `$IFS` / `${IFS}` obfuscation to at least High and re-classify
    // after expanding `$IFS` into word separators so `rm${IFS}-rf${IFS}/` classifies as Critical!
    if shell_tokens.iter().any(|tok| tok.has_unquoted_ifs) {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: "$IFS".to_owned(),
            },
            "detected unquoted `$IFS`/`${IFS}` word-splitting obfuscation",
        );
        let expanded = expand_unquoted_ifs(raw_stage);
        if expanded != raw_stage {
            analyze_recursive(&expanded, depth + 1, acc);
        }
    }

    let tokens: Vec<String> = shell_tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let (Some(shell_token), Some((token, args))) = (
        shell_tokens.get(idx),
        tokens.get(idx..).and_then(<[String]>::split_first),
    ) {
        if is_env_assignment(token) || is_grouping_or_shell_prefix_keyword(token) {
            idx += 1;
            continue;
        }

        // Dynamic variable expansion in command-head position (`$cmd ...`, `${CMD} ...`) -> escalate to High!
        if shell_token.has_var_expansion {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "dynamic-command".to_owned(),
                },
                "detected dynamic variable expansion in command-head position",
            );
            return;
        }

        let bin = command_basename(token);

        // Track network-capable commands.
        if matches!(
            bin,
            "curl" | "wget" | "fetch" | "nc" | "ncat" | "netcat" | "ssh" | "scp" | "sftp" | "rsync"
        ) {
            acc.needs_network = true;
        }

        // Track filesystem-mutating commands.
        if is_mutating_command(bin, args) {
            acc.needs_fs_write = true;
        }

        // Privilege escalation wrappers (`sudo`, `su`, `doas`, `pkexec`, `runuser`).
        if is_privilege_wrapper(bin) {
            acc.add_risk(
                ShellRisk::PrivilegeEscalation {
                    wrapper: bin.to_owned(),
                },
                format!("detected privilege escalation wrapper `{bin}`"),
            );
            if let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) {
                idx = next_idx;
                continue;
            }
            return;
        }

        // `env` launcher wrapper (when wrapping a target command or using `-S`/`--split-string`).
        if bin == "env" {
            let next_cmd = skip_launcher_prefix(bin, &tokens, idx);
            // Look for the flag only when no command follows, so that a long chain of `env` does
            // not read all remaining arguments at every step.
            if next_cmd.is_some()
                || args.iter().any(|arg| {
                    arg == "-S"
                        || arg == "--split-string"
                        || arg.starts_with("--split-string=")
                        || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('S'))
                })
            {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "env".to_owned(),
                    },
                    "detected `env` launcher wrapper",
                );
            }
            if let Some(next_idx) = next_cmd {
                idx = next_idx;
                continue;
            }
            return;
        }

        // `eval` / `exec` / `xargs` launcher wrappers.
        if bin == "eval" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "eval".to_owned(),
                },
                "detected dynamic shell `eval` execution",
            );
            let joined = args.join(" ");
            if !joined.is_empty() {
                analyze_recursive(&joined, depth + 1, acc);
            }
            return;
        }
        if bin == "exec" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "exec".to_owned(),
                },
                "detected process-replacing `exec` wrapper",
            );
            if let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) {
                idx = next_idx;
                continue;
            }
            return;
        }
        if bin == "xargs" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "xargs".to_owned(),
                },
                "detected `xargs` indirect command launcher",
            );
            return;
        }

        // Other transparent launchers (`timeout`, `nice`, `nohup`, `setsid`, `stdbuf`, `busybox`, `command`, `builtin`).
        if matches!(
            bin,
            "timeout"
                | "gtimeout"
                | "nice"
                | "nohup"
                | "setsid"
                | "stdbuf"
                | "busybox"
                | "command"
                | "builtin"
        ) {
            if let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) {
                idx = next_idx;
                continue;
            }
            return;
        }

        // Feeding a here-string `<<<` into a shell or script interpreter executes inline code!
        if tokenized.has_herestring && is_pipe_interpreter(bin) {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: format!("{bin} <<<"),
                },
                format!("detected here-string execution into interpreter `{bin} <<<`"),
            );
        }

        // POSIX shells with `-c` / `--command`.
        if is_posix_shell(bin) {
            if let Some(payload) = find_shell_c_payload(args) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: format!("{bin} -c"),
                    },
                    format!("detected nested shell wrapper `{bin} -c`"),
                );
                if let ShellCodeArg::Code(code) = payload {
                    analyze_recursive(code, depth + 1, acc);
                }
            }
            return;
        }

        // Python inline execution (`python -c`, `python3 -W ignore -c`).
        if is_python_bin(bin) {
            if has_short_or_long_exec_flag(
                args,
                &['c'],
                &[],
                &['W', 'X', 'Q'],
                &["--check-hash-based-pycs"],
            ) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: format!("{bin} -c"),
                    },
                    format!("detected inline interpreter execution `{bin} -c`"),
                );
            }
            return;
        }

        // Perl inline execution (`perl -e`, `perl -E`).
        if bin == "perl" {
            if has_short_or_long_exec_flag(
                args,
                &['e', 'E'],
                &[],
                &['I', 'M', 'm', 'x', 'C', 'd'],
                &[],
            ) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "perl -e".to_owned(),
                    },
                    "detected inline interpreter execution `perl -e`",
                );
            }
            return;
        }

        // Node/Bun/Ruby/Lua/PHP inline execution (`node -r fs -e`, `node --eval`, etc.).
        if matches!(bin, "node" | "nodejs" | "bun") {
            if has_short_or_long_exec_flag(
                args,
                &['e', 'p'],
                &["--eval", "--print"],
                &['r', 'C'],
                &[
                    "--require",
                    "--import",
                    "--loader",
                    "--experimental-loader",
                    "--conditions",
                    "--env-file",
                    "--env-file-if-exists",
                    "--inspect",
                    "--inspect-brk",
                    "--max-old-space-size",
                    "--openssl-config",
                    "--redirect-warnings",
                    "--title",
                    "--v8-pool-size",
                    "--watch-path",
                    "--preload",
                    "--cwd",
                    "--config",
                ],
            ) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: format!("{bin} -e"),
                    },
                    format!("detected inline interpreter execution `{bin} -e`"),
                );
            }
            return;
        }
        if matches!(bin, "ruby" | "lua" | "luajit") {
            if has_short_or_long_exec_flag(
                args,
                &['e'],
                &["--eval"],
                &['I', 'r', 'C', 'E', 'F', 'K', 'l'],
                &["--encoding", "--external-encoding", "--internal-encoding"],
            ) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: format!("{bin} -e"),
                    },
                    format!("detected inline interpreter execution `{bin} -e`"),
                );
            }
            return;
        }
        if bin == "php" {
            if has_short_or_long_exec_flag(
                args,
                &['r', 'R', 'B', 'E'],
                &[],
                &['c', 'd', 'z'],
                &["--define", "--php-ini"],
            ) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "php -r".to_owned(),
                    },
                    "detected inline interpreter execution `php -r`",
                );
            }
            return;
        }

        // `find ... -exec / -execdir / -ok / -okdir`
        if bin == "find" {
            if args
                .iter()
                .any(|arg| matches!(arg.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "find -exec".to_owned(),
                    },
                    "detected `find -exec` command launcher",
                );
            }
            return;
        }

        // Destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/`, etc.).
        inspect_destructive_command(bin, args, acc);
        return;
    }
}

enum ShellCodeArg<'a> {
    Code(&'a str),
    Missing,
}

impl<'a> ShellCodeArg<'a> {
    fn at(args: &'a [String], idx: usize) -> Self {
        args.get(idx).map_or(Self::Missing, |code| Self::Code(code))
    }
}

fn find_shell_c_payload(args: &[String]) -> Option<ShellCodeArg<'_>> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            break;
        }
        if arg == "-c" || arg == "--command" {
            return Some(ShellCodeArg::at(args, i + 1));
        }
        if let Some(rest) = arg.strip_prefix("--command=") {
            return Some(ShellCodeArg::Code(rest));
        }
        if short_flag_cluster(arg).is_some_and(|flags| flags.contains('c')) {
            return Some(ShellCodeArg::at(args, i + 1));
        }
        // Stop scanning options at first non-option positional.
        if !arg.starts_with('-') && !arg.starts_with('+') {
            break;
        }
        if matches!(
            arg.as_str(),
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
        ) {
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

fn short_flag_cluster(arg: &str) -> Option<&str> {
    arg.strip_prefix('-')
        .filter(|flags| !flags.starts_with('-'))
}

fn has_short_or_long_exec_flag(
    args: &[String],
    short_flags: &[char],
    long_flags: &[&str],
    value_taking_short_flags: &[char],
    value_taking_long_flags: &[&str],
) -> bool {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if long_flags
            .iter()
            .any(|lf| arg == lf || arg.starts_with(&format!("{lf}=")))
        {
            return true;
        }
        if arg.starts_with("--") {
            let takes_next =
                !arg.contains('=') && value_taking_long_flags.iter().any(|vf| arg == vf);
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        // Short flag cluster (e.g. `-W`, `-Wignore`, `-r`, `-uc`)
        let flag_chars: Vec<char> = arg.chars().skip(1).collect();
        let mut consumes_next = false;
        for (pos, flag) in flag_chars.iter().enumerate() {
            if short_flags.contains(flag) {
                return true;
            }
            if value_taking_short_flags.contains(flag) {
                // If this value-taking flag is the last char in the token (e.g. `-W ignore`),
                // the following argument belongs to this option rather than being a script file;
                // otherwise the remainder of this token is its attached value (e.g. `-Wignore`).
                if pos + 1 == flag_chars.len() {
                    consumes_next = true;
                }
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}

fn is_mutating_command(bin: &str, args: &[String]) -> bool {
    if matches!(
        bin,
        "rm" | "rmdir"
            | "mv"
            | "cp"
            | "mkdir"
            | "touch"
            | "truncate"
            | "chmod"
            | "chown"
            | "chgrp"
            | "ln"
            | "install"
            | "tee"
            | "dd"
            | "shred"
            | "wipefs"
            | "mkfs"
            | "fdisk"
            | "parted"
    ) || bin.starts_with("mkfs.")
    {
        return true;
    }
    if bin == "sed" && args.iter().any(|arg| arg == "-i" || arg.starts_with("-i")) {
        return true;
    }
    if bin == "git" {
        if let Some(sub) = args.iter().find(|arg| !arg.starts_with('-')) {
            return matches!(
                sub.as_str(),
                "reset" | "clean" | "checkout" | "switch" | "commit" | "push" | "merge" | "rebase"
            );
        }
    }
    false
}

fn inspect_destructive_command(bin: &str, args: &[String], acc: &mut AnalysisAccumulator) {
    // 1. `rm -rf` / recursive forced delete / deleting root or home.
    if bin == "rm" {
        acc.needs_fs_write = true;
        let mut recursive = false;
        let mut force = false;
        let mut dangerous_target = false;

        for arg in args {
            if arg == "--" {
                continue;
            }
            if arg == "--recursive" {
                recursive = true;
            } else if arg == "--force" {
                force = true;
            } else if let Some(flags) = short_flag_cluster(arg) {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
                if flags.contains('f') {
                    force = true;
                }
            } else if matches!(arg.as_str(), "/" | "/*" | "~" | "~/" | "$HOME" | "${HOME}") {
                dangerous_target = true;
            }
        }

        if (recursive && force) || dangerous_target {
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: "rm -rf".to_owned(),
                },
                "detected destructive recursive/forced `rm` operation",
            );
        }
        return;
    }

    // 2. Filesystem/disk formatting & shredding tools (`mkfs`, `mkfs.*`, `wipefs`, `fdisk`, `parted`, `shred`).
    if bin == "mkfs"
        || bin.starts_with("mkfs.")
        || matches!(
            bin,
            "mke2fs" | "wipefs" | "fdisk" | "parted" | "sfdisk" | "shred"
        )
    {
        acc.needs_fs_write = true;
        acc.add_risk(
            ShellRisk::DestructiveCommand {
                pattern: bin.to_owned(),
            },
            format!("detected destructive disk/filesystem utility `{bin}`"),
        );
        return;
    }

    // 3. Raw block-device writes via `dd of=/dev/...`
    if bin == "dd" {
        acc.needs_fs_write = true;
        if args
            .iter()
            .any(|arg| arg.starts_with("of=/dev/") || arg == "of=/")
        {
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: "dd of=/dev/".to_owned(),
                },
                "detected destructive raw device write (`dd of=/dev/...`)",
            );
        }
        return;
    }

    // 4. Recursive `chmod` / `chown` targeting root `/`.
    if matches!(bin, "chmod" | "chown") {
        let recursive = args.iter().any(|arg| {
            arg == "-R"
                || arg == "--recursive"
                || short_flag_cluster(arg).is_some_and(|flags| flags.contains('R'))
        });
        let targets_root = args.iter().any(|arg| arg == "/" || arg == "/*");
        if recursive && targets_root {
            acc.needs_fs_write = true;
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: format!("{bin} -R /"),
                },
                format!("detected destructive recursive `{bin}` on root filesystem"),
            );
        }
    }
}
