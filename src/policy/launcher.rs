//! Classifies command names and skips wrappers such as `sudo`, `env` and `timeout`.

use super::{host_system::HostSystem, tokenizer::ShellToken};

pub(super) fn is_grouping_or_shell_prefix_keyword(tok: &str) -> bool {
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

pub(super) fn is_env_assignment(token: &str) -> bool {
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

pub(super) fn is_posix_shell(bin: &str) -> bool {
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

/// Whether the shell has a syntax that this analyzer does not know.
pub(super) fn is_foreign_shell(bin: &str, system: HostSystem) -> bool {
    system == HostSystem::Windows && matches!(bin, "cmd" | "powershell" | "pwsh" | "wsl")
}

pub(super) fn is_python_bin(bin: &str, system: HostSystem) -> bool {
    if bin == "python" || (system == HostSystem::Windows && matches!(bin, "py" | "pythonw")) {
        return true;
    }
    if let Some(rest) = bin.strip_prefix("python") {
        !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
    } else {
        false
    }
}

pub(super) fn is_privilege_wrapper(bin: &str, system: HostSystem) -> bool {
    matches!(bin, "sudo" | "su" | "doas" | "pkexec" | "runuser")
        || (system == HostSystem::Windows && matches!(bin, "runas" | "gsudo"))
}

pub(super) fn is_pipe_interpreter(bin: &str, system: HostSystem) -> bool {
    is_posix_shell(bin)
        || is_foreign_shell(bin, system)
        || is_python_bin(bin, system)
        || (system == HostSystem::Macos && bin == "osascript")
        || matches!(
            bin,
            "perl" | "ruby" | "node" | "nodejs" | "bun" | "php" | "lua" | "luajit"
        )
}

/// Inspect a downstream pipeline stage (unwrapping grouping tokens, shell keywords,
/// `sudo`/`env`/`command`/`builtin`/`exec`/`nice`) to check if stdin is being piped
/// directly into a shell or script interpreter.
pub(super) fn unwrap_pipe_shell_target(
    tokens: &[ShellToken],
    system: HostSystem,
) -> Option<String> {
    let text_tokens: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let Some(tok) = text_tokens.get(idx) {
        if is_env_assignment(tok) || is_grouping_or_shell_prefix_keyword(tok) {
            idx += 1;
            continue;
        }
        let bin = system.program_name(tok);
        if is_pipe_interpreter(&bin, system) {
            return Some(bin.into_owned());
        }
        if let Some(next_idx) = skip_launcher_prefix(&bin, &text_tokens, idx) {
            idx = next_idx;
            continue;
        }
        break;
    }
    None
}

/// Advance past a known launcher/privilege wrapper and its flags to the wrapped command index.
pub(super) fn skip_launcher_prefix(
    bin: &str,
    tokens: &[String],
    start_idx: usize,
) -> Option<usize> {
    let mut i = start_idx + 1;
    match bin {
        "sudo" | "doas" | "su" | "pkexec" | "runuser" | "gsudo" => {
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
        | "time" | "winpty" => {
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
