//! Analyzes one command of a pipeline: its launchers, its program and the arguments.

use super::{
    analysis::analyze_recursive,
    destructive::{inspect_destructive_command, is_mutating_command},
    host_system::HostSystem,
    inline_code::{ShellCodeArg, find_shell_c_payload, has_short_or_long_exec_flag},
    launcher::{
        is_env_assignment, is_foreign_shell, is_grouping_or_shell_prefix_keyword,
        is_pipe_interpreter, is_posix_shell, is_privilege_wrapper, is_python_bin,
        skip_launcher_prefix,
    },
    risk::{AnalysisAccumulator, ShellRisk},
    tokenizer::{TokenizedStage, expand_unquoted_ifs},
};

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

pub(super) fn analyze_simple_command(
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
