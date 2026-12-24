//! Analyzes one command of a pipeline: its launchers, its program and the arguments.

mod assignments;

use self::assignments::{
    has_quoted_command, inspect_array_elements, inspect_assignment_token,
    inspect_subscript_hidden_parameter, inspect_subscript_token, inspect_value_hidden_parameter,
    try_inspect_complex_array_assignment,
};
use super::{
    analysis::{analyze_expansions, analyze_recursive},
    destructive::{inspect_destructive_command, inspect_output_file, is_mutating_command},
    git_command::{embedded_commands, has_hidden_setting},
    host_system::HostSystem,
    inline_code::{ShellCodeArg, find_inline_code, find_shell_c_payload, short_flag_cluster},
    launcher::{
        begins_with_named_group, env_split_string, find_program, is_foreign_shell,
        is_grouping_or_shell_prefix_keyword, is_pipe_interpreter, is_posix_shell,
        is_privilege_wrapper, skip_launcher_prefix, split_assignment,
    },
    risk::{AnalysisAccumulator, ShellRisk},
    structure_scan::PayloadSource,
    tokenizer::{ParenOperator, ShellToken, TokenizedStage, expand_unquoted_ifs, tokenize_command},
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
        inspect_output_file(&file.text, acc);
        // `>&'$(command)'` runs the command in spite of the quotes.
        if has_quoted_command(&file.text) {
            analyze_expansions(&file.text, depth + 1, acc);
        }
        for hidden in &file.hidden_parameters {
            inspect_subscript_hidden_parameter(hidden, depth, acc);
        }
    }
    for input in &tokenized.here_strings {
        analyze_recursive(&input.text, PayloadSource::Input, depth + 1, acc);
        for hidden in &input.hidden_parameters {
            inspect_value_hidden_parameter(None, hidden, depth, acc);
        }
    }
    // A command can follow a `)`, as in `case x in x) command` and `name() { command`.
    let mut parts = tokenized
        .tokens
        .split(|token| token.paren == ParenOperator::Group && token.text == ")")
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
        // A `)` at the end is counted in the positions, but it is not among the tokens.
        let count = tokenized.tokens.len();
        let end = starts.peek().map_or(count, |next| count.min(*next));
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
            inspect_assignment_token(shell_token, name, value, depth, acc);
            if value.is_empty()
                && shell_tokens
                    .get(idx.saturating_add(1))
                    .is_some_and(|next| next.paren == ParenOperator::ArrayOpen)
            {
                let elements = shell_tokens
                    .get(idx.saturating_add(2)..)
                    .unwrap_or_default();
                inspect_array_elements(elements, depth, acc);
                return;
            }
            idx += 1;
            continue;
        }
        if let Some(next_idx) = try_inspect_complex_array_assignment(shell_tokens, idx, depth, acc)
        {
            idx = next_idx;
            continue;
        }
        if tokens.get(idx..).is_some_and(begins_with_named_group) {
            idx += 2;
            continue;
        }
        if is_grouping_or_shell_prefix_keyword(token) {
            idx += 1;
            continue;
        }

        // The shell chooses the program when it runs (`$cmd ...`, `r? ...`) -> escalate to High!
        // The name can still be known, as in `$DIR/bin/sudo`.
        if shell_token.has_var_expansion {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "dynamic-command".to_owned(),
                },
                "detected dynamic variable expansion in command-head position",
            );
        }
        // The first operand of a `[[` on the line before.
        inspect_subscript_token(shell_token, depth, acc);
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

        let shell_args = shell_tokens.get(idx + 1..).unwrap_or_default();
        // Commands that take the text of another command.
        if inspect_command_text(bin, args, shell_args, depth, acc) {
            return;
        }

        // `env` launcher wrapper when wrapping a target command.
        if bin == "env" {
            let Some(next_idx) = skip_launcher_prefix(bin, &tokens, idx) else {
                return;
            };
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "env".to_owned(),
                },
                "detected `env` launcher wrapper",
            );
            let variables = shell_tokens.get(idx + 1..next_idx).unwrap_or_default();
            for var_token in variables {
                if let Some((name, value)) = split_assignment(&var_token.text) {
                    inspect_assignment_token(var_token, name, value, depth, acc);
                }
            }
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

        match bin {
            "fd" | "fdfind" | "find" => inspect_find_actions(bin, shell_args, stage, depth, acc),
            "rm" => inspect_rm_variables(shell_args, acc),
            _ => {}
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
    shell_args: &[ShellToken],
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
            // The text can begin with more options and variables.
            analyze(&format!("env {code}"), acc);
        }
        "alias" => {
            for (name, code) in args.iter().filter_map(|arg| arg.split_once('=')) {
                analyze(code, acc);
                inspect_alias_name(name, code, acc);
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
        "parallel" | "watch" | "ssh" => {
            let words: Vec<String> = [bin.to_owned()]
                .into_iter()
                .chain(args.iter().cloned())
                .collect();
            if let Some(start) = skip_launcher_prefix(bin, &words, 0) {
                let command = words.get(start..).unwrap_or_default();
                // Without a command before the `:::`, `parallel` runs each word behind it.
                let command = command.strip_prefix(&[":::".to_owned()]).unwrap_or(command);
                analyze(&command.join(" "), acc);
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
            return false;
        }
        // They run the command in a subscript such as `a[$(command)]`, even if quotes protect it.
        "[" | "[[" | "declare" | "export" | "let" | "local" | "mapfile" | "printf" | "read"
        | "readarray" | "readonly" | "test" | "typeset" | "unset" | "wait" => {
            for arg in shell_args {
                inspect_subscript_token(arg, depth, acc);
            }
            if matches!(bin, "declare" | "export" | "local" | "readonly" | "typeset") {
                for (arg_idx, arg) in shell_args.iter().enumerate() {
                    if let Some((name, value)) = split_assignment(&arg.text) {
                        inspect_assignment_token(arg, name, value, depth, acc);
                        if value.is_empty()
                            && shell_args
                                .get(arg_idx.saturating_add(1))
                                .is_some_and(|next| next.paren == ParenOperator::ArrayOpen)
                        {
                            let elements = shell_args
                                .get(arg_idx.saturating_add(2)..)
                                .unwrap_or_default();
                            inspect_array_elements(elements, depth, acc);
                        }
                    }
                }
            }
            return false;
        }
        _ => return false,
    }
    true
}

/// Report an alias that hides `rm` or `dd` behind another name. Their arguments come when the alias
/// is used, and there the name says nothing.
fn inspect_alias_name(name: &str, code: &str, acc: &mut AnalysisAccumulator) {
    let words: Vec<String> = tokenize_command(code)
        .tokens
        .into_iter()
        .map(|token| token.text)
        .collect();
    let program = find_program(&words, acc.system).unwrap_or_default();
    if matches!(program.as_ref(), "dd" | "rm") && program != name {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: "alias".to_owned(),
            },
            format!("detected an alias that hides the name of `{program}`"),
        );
    }
}

/// Report `rm` with an argument that can turn out to be `-rf`, as in `rm $FLAGS build` and
/// `rm "$@"`. A single quoted variable cannot be both the option and the file.
fn inspect_rm_variables(args: &[ShellToken], acc: &mut AnalysisAccumulator) {
    let is_alone = args.iter().filter(|arg| !arg.text.starts_with('-')).count() == 1;
    let hides_option = args
        .iter()
        .take_while(|arg| arg.text != "--")
        .filter(|arg| arg.has_var_expansion && can_be_option(&arg.text))
        .any(|arg| arg.has_unquoted_expansion || !is_alone || arg.text.contains('@'));
    if hides_option {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: "dynamic-arguments".to_owned(),
            },
            "detected `rm` with a variable that can hold options such as `-rf`",
        );
    }
}

/// Whether the word begins with a variable and is no path, as `$DIR/file` is.
fn can_be_option(word: &str) -> bool {
    let after_name = match word.strip_prefix("${") {
        Some(parameter) => parameter.split_once('}').map_or("", |(_, rest)| rest),
        None => word,
    };
    word.starts_with('$') && !after_name.contains('/')
}

/// Whether `find` or `fd` runs the words behind the option as a command.
fn is_find_action(bin: &str, option: &str) -> bool {
    if bin == "find" {
        return matches!(option, "-exec" | "-execdir" | "-ok" | "-okdir");
    }
    matches!(option, "--exec" | "--exec-batch")
        || short_flag_cluster(option)
            .and_then(|flags| flags.strip_suffix(['x', 'X']))
            // In `-ex`, the letter is the value of the first option.
            .is_some_and(|flags| !flags.contains(['C', 'E', 'S', 'c', 'd', 'e', 'j', 'o', 't']))
}

/// Analyze the commands behind `-exec`, `-execdir`, `-ok` and `-okdir` of `find`, and behind `-x`
/// and `-X` of `fd`.
fn inspect_find_actions(
    bin: &str,
    tokens: &[ShellToken],
    stage: &TokenizedStage,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let mut rest = tokens;
    while let Some(action) = rest
        .iter()
        .position(|token| is_find_action(bin, &token.text))
    {
        if bin == "find" {
            acc.add_risk(
                ShellRisk::LauncherWrapper {
                    wrapper: "find -exec".to_owned(),
                },
                "detected `find -exec` command launcher",
            );
        }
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
