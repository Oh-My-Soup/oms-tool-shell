//! Analyzes a whole command, including nested payloads, and derives the capabilities it needs.

use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, NetworkProtocol, RedirectPolicy,
    ResourceHandleId,
};

use super::{
    control_chars::detect_blocked_control_chars,
    destructive::{inspect_destructive_command, is_mutating_command},
    host_system::HostSystem,
    inline_code::{ShellCodeArg, find_shell_c_payload, has_short_or_long_exec_flag},
    launcher::{
        is_env_assignment, is_foreign_shell, is_grouping_or_shell_prefix_keyword,
        is_pipe_interpreter, is_posix_shell, is_privilege_wrapper, is_python_bin,
        skip_launcher_prefix, unwrap_pipe_shell_target,
    },
    risk::{AnalysisAccumulator, ShellCommandAnalysis, ShellRisk},
    structure_scan::scan_shell_structure,
    tokenizer::{TokenizedStage, expand_unquoted_ifs, tokenize_command},
};

/// Default opaque handle representing the authorized workspace root.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default opaque handle representing the POSIX shell program.
pub const POSIX_SHELL_PROGRAM_HANDLE: &str = "posix-shell";

/// Maximum recursion depth when inspecting nested `-c` / launcher payloads. A command that goes
/// deeper is reported as [`ShellRisk::AnalysisLimitReached`].
const MAX_NESTED_ANALYSIS_DEPTH: usize = 6;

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
        network_program: acc.network_program,
    }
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
                if let Some(target) = unwrap_pipe_shell_target(&tokenized.tokens, acc.system) {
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

/// Whether the command connects to other hosts. `command -v curl` and `curl --version` do not, and
/// neither does `rsync` between local paths.
fn is_network_command(bin: &str, args: &[String]) -> bool {
    match bin {
        "curl" | "wget" | "fetch" | "nc" | "ncat" | "netcat" | "ssh" | "scp" | "sftp" => {
            !args.is_empty()
                && !matches!(args, [only] if matches!(only.as_str(), "--version" | "-V" | "--help" | "-h"))
        }
        "rsync" => args
            .iter()
            .any(|arg| !arg.starts_with('-') && arg.contains(':')),
        _ => false,
    }
}

fn analyze_simple_command(
    raw_stage: &str,
    tokenized: &TokenizedStage,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let shell_tokens = &tokenized.tokens;
    let system = acc.system;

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

        let program_name = system.program_name(token);
        let bin = program_name.as_ref();

        // Track network-capable commands.
        if is_network_command(bin, args) {
            acc.needs_network = true;
            acc.network_program.get_or_insert_with(|| bin.to_owned());
        }

        // Track filesystem-mutating commands.
        if is_mutating_command(bin, args) {
            acc.needs_fs_write = true;
        }

        // Privilege escalation wrappers (`sudo`, `su`, `doas`, `pkexec`, `runuser`).
        if is_privilege_wrapper(bin, system) {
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
        ) || (system == HostSystem::Windows && bin == "winpty")
        {
            if let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) {
                idx = next_idx;
                continue;
            }
            return;
        }

        // Feeding a here-string `<<<` into a shell or script interpreter executes inline code!
        if tokenized.has_herestring && is_pipe_interpreter(bin, system) {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: format!("{bin} <<<"),
                },
                format!("detected here-string execution into interpreter `{bin} <<<`"),
            );
        }

        if is_foreign_shell(bin, system) {
            acc.needs_fs_write = true;
            acc.needs_network = true;
            acc.add_risk(
                ShellRisk::ForeignShell {
                    shell: bin.to_owned(),
                },
                format!("commands for `{bin}` have another syntax and are not analyzed"),
            );
            return;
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
        if is_python_bin(bin, system) {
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

        // AppleScript, which can run shell commands and ask for an administrator password.
        if system == HostSystem::Macos && bin == "osascript" {
            if args.iter().any(|arg| {
                arg.to_ascii_lowercase()
                    .contains("with administrator privileges")
            }) {
                acc.add_risk(
                    ShellRisk::PrivilegeEscalation {
                        wrapper: "osascript".to_owned(),
                    },
                    "detected AppleScript that asks for administrator privileges",
                );
            }
            if has_short_or_long_exec_flag(args, &['e'], &[], &['l', 's'], &[]) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "osascript -e".to_owned(),
                    },
                    "detected inline interpreter execution `osascript -e`",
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
            "rm -r /c",
        ] {
            assert_eq!(
                analyze_on_system(command, HostSystem::Linux).primary_risk,
                ShellRisk::Benign,
                "{command}"
            );
        }
    }
}
