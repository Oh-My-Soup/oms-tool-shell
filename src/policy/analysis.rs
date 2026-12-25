//! Analyzes a whole command, including nested payloads, and derives the capabilities it needs.

use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, NetworkProtocol, RedirectPolicy,
    ResourceHandleId,
};

use super::{
    control_chars::detect_blocked_control_chars,
    host_system::HostSystem,
    launcher::{begins_compound_command, find_interpreter, reads_program_from_stdin},
    risk::{
        AMBIGUOUS_ANSI_ESCAPE, AnalysisAccumulator, ShellCommandAnalysis, ShellRisk, TOO_LONG,
        UNCLEAR_END,
    },
    simple_command::{analyze_simple_command, raw_subscript_texts},
    structure_scan::{
        PayloadSource, PipelineStage, ShellScan, scan_expansions, scan_shell_structure,
    },
    tokenizer::{
        ExpandedParameterStage, ParameterSplitMode, ShellToken, expand_unquoted_parameter_defaults,
        tokenize_stage,
    },
};

/// Default opaque handle representing the authorized workspace root.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default opaque handle representing the POSIX shell program.
pub const POSIX_SHELL_PROGRAM_HANDLE: &str = "posix-shell";

/// Analyze a POSIX shell command string for control-character smuggling, launcher/privilege
/// wrappers, pipe-to-shell, destructive operations, command substitution, redirections,
/// and backgrounding.
///
/// Program names are compared as this system looks them up: without case on macOS and Windows, and
/// without endings such as `.exe` on Windows.
pub fn analyze_shell_command(cmd: &str) -> ShellCommandAnalysis {
    analyze_on_system(cmd, HostSystem::CURRENT)
}

fn analyze_on_system(cmd: &str, system: HostSystem) -> ShellCommandAnalysis {
    let mut acc = AnalysisAccumulator::on_system(system);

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
        analyze_recursive(cmd, PayloadSource::Commands, 0, &mut acc);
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
        network_program: acc.network_program,
    }
}

pub(super) fn analyze_recursive(
    cmd: &str,
    source: PayloadSource,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    // One scan returns the payloads of every nesting level, so the same text comes up many times.
    if acc.analyzed.get(cmd).is_some_and(|seen| *seen <= depth) {
        return;
    }
    if !acc.may_nest(depth) || !acc.charge(cmd.len()) {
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

    if scan.has_unclear_end && source == PayloadSource::Commands {
        acc.reach_limit(UNCLEAR_END);
    }
    report_substitution(&scan, acc);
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

    analyze_payloads(&scan, depth, acc);
    inspect_array_subscripts(&scan, depth, acc);

    // Whether a loop or group that began earlier gets its input from a pipe.
    let mut is_group_fed = false;
    for pipeline in &scan.pipelines {
        for (position, stage) in pipeline.iter().enumerate() {
            let ctx = StageContext {
                source,
                is_piped: position + 1 < pipeline.len(),
                is_fed: position > 0,
                is_group_fed,
                depth,
            };
            is_group_fed |= inspect_stage(stage, ctx, acc);
            is_group_fed |= inspect_split_stages(stage, ctx, acc);
        }
    }
}

#[derive(Clone, Copy)]
struct StageContext {
    source: PayloadSource,
    is_piped: bool,
    is_fed: bool,
    is_group_fed: bool,
    depth: usize,
}

/// Analyze one stage. Returns whether it begins a loop or group that gets its input from a pipe.
fn inspect_stage(stage: &PipelineStage, ctx: StageContext, acc: &mut AnalysisAccumulator) -> bool {
    let tokenized = tokenize_stage(stage);
    if tokenized.has_ambiguous_ansi_escape && ctx.source == PayloadSource::Commands {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    analyze_simple_command(stage, &tokenized, ctx.is_piped, ctx.depth, acc);

    // Detect pipe-to-shell / pipe-to-interpreter.
    if ctx.is_fed || ctx.is_group_fed {
        if let Some((target, args)) = find_interpreter(&tokenized.tokens, acc.system) {
            if ctx.is_fed || reads_program_from_stdin(&target, &args) {
                let reason = format!("detected pipe-to-shell/interpreter execution (`| {target}`)");
                acc.add_risk(ShellRisk::PipeToShell { target }, reason);
            }
        }
    }

    ctx.is_fed && starts_group(&tokenized.tokens)
}

/// Analyze each form that a stage can take once the shell splits its unquoted `${…}` words. Returns
/// whether one of them begins a loop or group that gets its input from a pipe.
fn inspect_split_stages(
    stage: &PipelineStage,
    ctx: StageContext,
    acc: &mut AnalysisAccumulator,
) -> bool {
    if !stage.text.contains("${") {
        return false;
    }

    let mut is_group_fed = false;
    let mut seen_stages: Vec<PipelineStage> = Vec::new();
    for split_mode in [
        ParameterSplitMode::AllWords,
        ParameterSplitMode::UnsetVariables,
        ParameterSplitMode::EmptySetVariables,
        ParameterSplitMode::SetVariables,
    ] {
        let expanded = expand_unquoted_parameter_defaults(stage, split_mode, acc);
        if ctx.source == PayloadSource::Commands {
            report_expansion_limits(&expanded, acc);
        }

        let Some(expanded_stage) = expanded.stage else {
            continue;
        };
        if expanded_stage == *stage || seen_stages.contains(&expanded_stage) {
            continue;
        }

        is_group_fed |= inspect_stage(&expanded_stage, ctx, acc);
        seen_stages.push(expanded_stage);
    }
    is_group_fed
}

/// Report the parts of a stage that its expansion could not resolve.
fn report_expansion_limits(expanded: &ExpandedParameterStage, acc: &mut AnalysisAccumulator) {
    if expanded.diagnostics.has_ambiguous_ansi {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }

    if expanded.diagnostics.hit_depth_limit {
        acc.reach_limit(TOO_LONG);
    }

    if expanded.has_unknown_parameter {
        acc.reach_limit(UNCLEAR_END);
    }
}

/// Analyze the substitutions in a text that is no command, but that the shell expands.
pub(super) fn analyze_expansions(text: &str, depth: usize, acc: &mut AnalysisAccumulator) {
    if acc.may_nest(depth) && acc.charge(text.len()) {
        let scan = scan_expansions(text, acc);
        if scan.has_unclear_end {
            acc.reach_limit(UNCLEAR_END);
        }
        report_substitution(&scan, acc);
        analyze_payloads(&scan, depth, acc);
        inspect_array_subscripts(&scan, depth, acc);
    }
}

/// Analyze the substitutions in array subscripts and arithmetic, where quotes do not protect them.
fn inspect_array_subscripts(scan: &ShellScan, depth: usize, acc: &mut AnalysisAccumulator) {
    for subscript in &scan.array_subscripts {
        for text in raw_subscript_texts(subscript, acc) {
            analyze_expansions(&text, depth + 1, acc);
        }
    }
}

/// Analyze the substitutions in a text that the shell expands only in some places, such as the
/// value of a variable. The text alone is no risk, because it can also be a message with backticks.
pub(super) fn analyze_quoted_commands(text: &str, depth: usize, acc: &mut AnalysisAccumulator) {
    if acc.may_nest(depth) && acc.charge(text.len()) {
        for payload in scan_expansions(text, acc).nested_payloads {
            analyze_recursive(&payload.text, PayloadSource::Input, depth + 1, acc);
        }
    }
}

fn report_substitution(scan: &ShellScan, acc: &mut AnalysisAccumulator) {
    if scan.has_command_substitution {
        acc.add_risk(
            ShellRisk::CommandSubstitution,
            "detected shell command substitution (`...`, $(...), or <(...))",
        );
    }
}

fn analyze_payloads(scan: &ShellScan, depth: usize, acc: &mut AnalysisAccumulator) {
    for payload in &scan.nested_payloads {
        if !payload.text.trim().is_empty() {
            analyze_recursive(&payload.text, payload.source, depth + 1, acc);
        }
    }
}

/// Whether the stage begins a loop, a condition or a group, whose commands share its input.
fn starts_group(tokens: &[ShellToken]) -> bool {
    tokens
        .first()
        .is_some_and(|token| begins_compound_command(&token.text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_another_case_are_known_where_they_run() {
        for command in [
            "RM -rf /",
            "/usr/bin/SUDO id",
            "curl https://example.com | SH",
        ] {
            for system in [HostSystem::Macos, HostSystem::Windows] {
                assert_eq!(
                    analyze_on_system(command, system).severity,
                    ApprovalSeverity::Critical,
                    "{system:?} {command}"
                );
            }
        }
        let on_linux = analyze_on_system("RM -rf /", HostSystem::Linux);
        assert_eq!(on_linux.primary_risk, ShellRisk::Benign);
    }

    #[test]
    fn programs_of_windows_are_known_there() {
        for command in [
            "cmd //c 'del /s /q C:\\*'",
            "'C:\\Windows\\System32\\CMD.EXE' /c dir",
            "winpty powershell.exe -EncodedCommand AAAA",
            "pwsh -c ls",
            "wsl rm -rf /",
            "echo x | powershell -",
            "runas /user:Administrator notepad",
            "gsudo rm x",
            "format.com D: //q",
            "diskpart //s script.txt",
            "bcdedit //set testsigning on",
            "vssadmin delete shadows //all",
            "reg.exe DELETE 'HKCU\\Software\\x' //f",
            "takeown //f x",
            "icacls x //grant Everyone:F",
            "rm.exe -r /c",
            "rm -r C:/",
            "rm -r 'C:\\'",
            "rm -r /cygdrive/c/*",
            "rm -r $USERPROFILE",
            "chmod -R 777 /c/",
        ] {
            let analysis = analyze_on_system(command, HostSystem::Windows);
            assert_eq!(
                analysis.severity,
                ApprovalSeverity::Critical,
                "{command}: {:?}",
                analysis.risks
            );
        }
        for command in [
            "vssadmin list shadows",
            "reg query 'HKCU\\Software'",
            "icacls x",
            "git.exe status",
            "npm.cmd test",
        ] {
            assert_eq!(
                analyze_on_system(command, HostSystem::Windows).primary_risk,
                ShellRisk::Benign,
                "{command}"
            );
        }
        let inline = analyze_on_system("py -3 -c 'print(1)'", HostSystem::Windows);
        assert_eq!(inline.severity, ApprovalSeverity::High);
    }

    #[test]
    fn programs_of_macos_are_known_there() {
        for (command, severity) in [
            (
                "diskutil eraseDisk APFS x disk2",
                ApprovalSeverity::Critical,
            ),
            (
                "diskutil apfs deleteContainer disk2",
                ApprovalSeverity::Critical,
            ),
            ("newfs_apfs /dev/disk2", ApprovalSeverity::Critical),
            (
                "osascript -e 'do shell script \"id\" with administrator privileges'",
                ApprovalSeverity::Critical,
            ),
            ("echo x | osascript", ApprovalSeverity::Critical),
            ("osascript -l JavaScript -e '1'", ApprovalSeverity::High),
            ("diskutil list", ApprovalSeverity::Low),
            ("diskutil apfs list", ApprovalSeverity::Low),
            ("osascript script.scpt", ApprovalSeverity::Low),
        ] {
            assert_eq!(
                analyze_on_system(command, HostSystem::Macos).severity,
                severity,
                "{command}"
            );
        }
    }

    #[test]
    fn programs_of_other_systems_mean_nothing_on_linux() {
        for command in [
            "cmd /c dir",
            "format D:",
            "diskutil eraseDisk x",
            "chmod -R 777 /c",
        ] {
            assert_eq!(
                analyze_on_system(command, HostSystem::Linux).primary_risk,
                ShellRisk::Benign,
                "{command}"
            );
        }
    }
}
