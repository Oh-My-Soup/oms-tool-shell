//! Analyzes one command of a pipeline: its launchers, its program and the arguments.

use super::{
    analysis::{analyze_expansions, analyze_recursive},
    destructive::{inspect_destructive_command, inspect_output_file, is_mutating_command},
    git_command::{embedded_commands, has_hidden_setting},
    host_system::HostSystem,
    inline_code::{ShellCodeArg, find_inline_code, find_shell_c_payload},
    launcher::{
        begins_compound_command, env_split_string, is_env_assignment, is_foreign_shell,
        is_grouping_or_shell_prefix_keyword, is_pipe_interpreter, is_posix_shell,
        is_privilege_wrapper, skip_launcher_prefix, split_assignment,
    },
    risk::{AnalysisAccumulator, ShellRisk},
    structure_scan::PayloadSource,
    tokenizer::{ShellToken, TokenizedStage, expand_unquoted_ifs},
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

/// Variables that make another program load and run a file.
const CODE_LOADING_VARIABLES: &[&str] = &[
    "BASH_ENV",
    "DYLD_INSERT_LIBRARIES",
    "LD_AUDIT",
    "LD_PRELOAD",
];

/// Whether programs run the value of the variable as a command, as `git` does with `GIT_PAGER`.
fn holds_command(variable: &str) -> bool {
    [
        "ASKPASS", "COMMAND", "DIFF", "EDITOR", "PAGER", "SSH", "VISUAL",
    ]
    .iter()
    .any(|ending| variable.ends_with(ending))
}

fn inspect_assignment(name: &str, value: &str, depth: usize, acc: &mut AnalysisAccumulator) {
    if CODE_LOADING_VARIABLES.contains(&name) {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: name.to_owned(),
            },
            format!("detected `{name}`, which makes programs run the code of a file"),
        );
    } else if holds_command(name) {
        analyze_recursive(value, PayloadSource::Input, depth + 1, acc);
    }
}

/// Analyze one stage of a pipeline: its redirections and the commands in it. `is_piped` tells
/// whether another stage follows.
pub(super) fn analyze_simple_command(
    raw_stage: &str,
    tokenized: &TokenizedStage,
    is_piped: bool,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    // Escalate unquoted `$IFS` / `${IFS}` obfuscation to at least High and re-classify
    // after expanding `$IFS` into word separators so `rm${IFS}-rf${IFS}/` classifies as Critical!
    if tokenized.tokens.iter().any(|tok| tok.has_unquoted_ifs) {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: "$IFS".to_owned(),
            },
            "detected unquoted `$IFS`/`${IFS}` word-splitting obfuscation",
        );
        let expanded = expand_unquoted_ifs(raw_stage);
        if expanded != raw_stage {
            analyze_recursive(&expanded, PayloadSource::Input, depth + 1, acc);
        }
    }

    for file in &tokenized.output_files {
        inspect_output_file(file, acc);
        // `>&'$(command)'` runs the command in spite of the quotes.
        if has_quoted_command(file) {
            analyze_expansions(file, depth + 1, acc);
        }
    }
    for input in &tokenized.here_strings {
        analyze_recursive(input, PayloadSource::Input, depth + 1, acc);
    }
    // A command can follow a `)`, as in `case x in x) command` and `name() { command`.
    let mut parts = tokenized
        .tokens
        .split(|token| token.is_operator && token.text == ")")
        .enumerate()
        .peekable();
    while let Some((index, tokens)) = parts.next() {
        let ends_with_paren = parts.peek().is_some() || tokenized.ends_with_paren;
        // The patterns of a `case` stand before a `)`, as in `*.c|*.h) command`.
        let can_be_pattern = acc.has_case && (ends_with_paren || (index == 0 && is_piped));
        analyze_words(tokens, tokenized, can_be_pattern, depth, acc);
    }
    let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
    while let Some(start) = starts.next() {
        let end = starts.peek().copied().unwrap_or(tokenized.tokens.len());
        let tokens = tokenized.tokens.get(start..end).unwrap_or_default();
        analyze_words(tokens, tokenized, false, depth, acc);
    }
}

/// Analyze a program with its arguments, behind any number of keywords, assignments and launchers.
fn analyze_words(
    shell_tokens: &[ShellToken],
    stage: &TokenizedStage,
    can_be_pattern: bool,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let system = acc.system;
    let tokens: Vec<String> = shell_tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let (Some(shell_token), Some((token, args))) = (
        shell_tokens.get(idx),
        tokens.get(idx..).and_then(<[String]>::split_first),
    ) {
        if let Some((name, value)) = split_assignment(token) {
            inspect_assignment(name, value, depth, acc);
            idx += 1;
            continue;
        }
        // `function name { command` and `coproc NAME if command`.
        let names_group = args
            .get(1)
            .is_some_and(|next| begins_compound_command(next));
        if names_group && matches!(token.as_str(), "function" | "coproc") {
            idx += 2;
            continue;
        }
        if is_grouping_or_shell_prefix_keyword(token) {
            idx += 1;
            continue;
        }

        // The shell chooses the program when it runs (`$cmd ...`, `r? ...`) -> escalate to High!
        if shell_token.has_var_expansion {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "dynamic-command".to_owned(),
                },
                "detected dynamic variable expansion in command-head position",
            );
            return;
        }
        // The first operand of a `[[` on the line before.
        if has_command_in_subscript(token) {
            analyze_expansions(token, depth + 1, acc);
        }
        // `[` is a program of its own.
        acc.has_case |= token == "case";
        let is_case_pattern = can_be_pattern && args.is_empty();
        // The name can still be known, as in `/usr/b?n/sudo`.
        if shell_token.has_pattern && !matches!(token.as_str(), "[" | "[[") && !is_case_pattern {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "pattern".to_owned(),
                },
                "detected a file name pattern in command-head position",
            );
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
            // `su user -c 'command'`
            if matches!(bin, "su" | "runuser") {
                let mut words = args.iter().skip_while(|arg| *arg != "-c");
                if let Some(code) = words.nth(1) {
                    analyze_recursive(code, PayloadSource::Commands, depth + 1, acc);
                }
            }
        }

        // Commands that take the text of another command.
        if inspect_command_text(bin, args, depth, acc) {
            return;
        }

        // `env` launcher wrapper when wrapping a target command.
        if bin == "env" {
            let next_cmd = skip_launcher_prefix(bin, &tokens, idx).filter(|next_idx| {
                tokens
                    .iter()
                    .skip(*next_idx)
                    .any(|token| !is_env_assignment(token))
            });
            let Some(next_idx) = next_cmd else {
                return;
            };
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "env".to_owned(),
                },
                "detected `env` launcher wrapper",
            );
            idx = next_idx;
            continue;
        }
        if bin == "exec" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "exec".to_owned(),
                },
                "detected process-replacing `exec` wrapper",
            );
        }
        if bin == "xargs" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "xargs".to_owned(),
                },
                "detected `xargs` indirect command launcher",
            );
        }

        // The options and the program of a launcher, such as `timeout`, `nice` and `sudo`.
        if let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) {
            // `flock file -c 'command'`
            if let (true, Some([flag, code, ..])) = (bin == "flock", tokens.get(next_idx..)) {
                if flag == "-c" || flag == "--command" {
                    analyze_recursive(code, PayloadSource::Commands, depth + 1, acc);
                    return;
                }
            }
            idx = next_idx;
            continue;
        }

        // Feeding a here-string `<<<` or a here-document `<<` into a shell or script interpreter
        // executes inline code!
        if is_pipe_interpreter(bin, system) {
            for (operator, name, is_used) in [
                ("<<<", "here-string", !stage.here_strings.is_empty()),
                ("<<", "here-document", stage.has_here_document),
            ] {
                if is_used {
                    acc.add_risk(
                        ShellRisk::LauncherWrapper {
                            wrapper: format!("{bin} {operator}"),
                        },
                        format!("detected {name} execution into interpreter `{bin} {operator}`"),
                    );
                }
            }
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
                    analyze_recursive(code, PayloadSource::Commands, depth + 1, acc);
                }
            }
            return;
        }

        // AppleScript, which can run shell commands and ask for an administrator password.
        if system == HostSystem::Macos
            && bin == "osascript"
            && args.iter().any(|arg| {
                arg.to_ascii_lowercase()
                    .contains("with administrator privileges")
            })
        {
            acc.add_risk(
                ShellRisk::PrivilegeEscalation {
                    wrapper: "osascript".to_owned(),
                },
                "detected AppleScript that asks for administrator privileges",
            );
        }

        // Code in an argument (`python -c`, `perl -e`, `node -r fs -e`).
        if let Some(wrapper) = find_inline_code(bin, args, system) {
            let reason = format!("detected inline interpreter execution `{wrapper}`");
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: wrapper.into_owned(),
                },
                reason,
            );
            return;
        }

        if bin == "find" {
            inspect_find_actions(
                shell_tokens.get(idx..).unwrap_or_default(),
                stage,
                depth,
                acc,
            );
        }

        // Destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/`, etc.).
        inspect_destructive_command(bin, args, acc);
        return;
    }
}

/// Analyze the commands that a program takes as text, such as those of `eval`, `trap` and `watch`.
/// Returns `true` if the program does nothing else.
fn inspect_command_text(
    bin: &str,
    args: &[String],
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> bool {
    let analyze = |code: &str, acc: &mut AnalysisAccumulator| {
        analyze_recursive(code, PayloadSource::Commands, depth + 1, acc);
    };
    match bin {
        "eval" => {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "eval".to_owned(),
                },
                "detected dynamic shell `eval` execution",
            );
            let words = args.strip_prefix(&["--".to_owned()]).unwrap_or(args);
            analyze(&words.join(" "), acc);
        }
        "env" => {
            let Some(code) = env_split_string(args) else {
                return false;
            };
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "env".to_owned(),
                },
                "detected `env` launcher wrapper",
            );
            analyze(&code, acc);
        }
        "alias" => {
            for (_, code) in args.iter().filter_map(|arg| arg.split_once('=')) {
                analyze(code, acc);
            }
        }
        "trap" => {
            if let Some(code) = args.iter().find(|arg| !arg.starts_with('-')) {
                analyze(code, acc);
            }
        }
        "script" => {
            if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                analyze(code, acc);
            }
        }
        // They join their arguments and run the text in a shell, on this or another computer.
        "watch" | "ssh" => {
            let words: Vec<String> = [bin.to_owned()]
                .into_iter()
                .chain(args.iter().cloned())
                .collect();
            if let Some(start) = skip_launcher_prefix(bin, &words, 0) {
                analyze(&words.get(start..).unwrap_or_default().join(" "), acc);
            }
            // `ssh -o ProxyCommand=…` runs a command on this computer.
            for arg in args {
                let option = arg.strip_prefix("-o").unwrap_or(arg);
                if let Some((name, code)) = option.split_once(['=', ' ']) {
                    if name.trim().to_ascii_lowercase().ends_with("command") {
                        analyze(code, acc);
                    }
                }
            }
        }
        "git" => {
            if has_hidden_setting(args) {
                acc.add_risk(
                    ShellRisk::LauncherWrapper {
                        wrapper: "git --config-env".to_owned(),
                    },
                    "detected a Git setting from the environment, which can name a command",
                );
            }
            for code in embedded_commands(args) {
                analyze_recursive(&code, PayloadSource::Input, depth + 1, acc);
            }
        }
        // They run the command in a subscript such as `a[$(command)]`, even if quotes protect it.
        "[" | "[[" | "declare" | "export" | "let" | "local" | "mapfile" | "printf" | "read"
        | "readarray" | "readonly" | "test" | "typeset" | "unset" | "wait" => {
            for arg in args.iter().filter(|arg| has_command_in_subscript(arg)) {
                analyze_expansions(arg, depth + 1, acc);
            }
            return false;
        }
        _ => return false,
    }
    true
}

/// Whether the text has a `[` with a substitution behind it.
fn has_command_in_subscript(text: &str) -> bool {
    text.split_once('[')
        .is_some_and(|(_, subscript)| has_quoted_command(subscript))
}

/// Whether the text has a substitution that quotes protected from the shell. One that they did not
/// protect is empty here.
fn has_quoted_command(text: &str) -> bool {
    text.replace("$()", "").contains("$(") || text.replace("``", "").contains('`')
}

/// Analyze the commands behind `-exec`, `-execdir`, `-ok` and `-okdir`.
fn inspect_find_actions(
    tokens: &[ShellToken],
    stage: &TokenizedStage,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let is_action =
        |token: &ShellToken| matches!(token.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
    let mut rest = tokens;
    while let Some(action) = rest.iter().position(is_action) {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: "find -exec".to_owned(),
            },
            "detected `find -exec` command launcher",
        );
        rest = rest.get(action + 1..).unwrap_or_default();
        let end = rest
            .iter()
            .position(|token| matches!(token.text.as_str(), ";" | "+"))
            .unwrap_or(rest.len());
        let (command, after) = rest.split_at(end);
        // The command of a `find` can be another `find`.
        if !acc.may_nest(depth + 1) {
            return;
        }
        analyze_words(command, stage, false, depth + 1, acc);
        rest = after;
    }
}
