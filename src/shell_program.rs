//! Finds the POSIX shell that runs the commands, and hands it a command.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::path::{Path, PathBuf};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// The shell chosen in `configured`, or else the one of the system.
///
/// `workspace` is where commands can write, so a program in it is never picked by a search.
///
/// # Errors
///
/// Returns a text for the user that says what is missing or wrong.
pub(crate) fn find(configured: Option<&Path>, workspace: &Path) -> Result<PathBuf, String> {
    let Some(program) = configured else {
        return system::default_shell(workspace);
    };
    if !program.is_absolute() || !program.is_file() {
        return Err(format!(
            "`shell_program` in the user config.toml must be the full path of a POSIX shell, but `{}` is not a file with a full path",
            program.display()
        ));
    }
    system::check_configured(program)?;
    Ok(program.to_path_buf())
}

/// Longest command on Windows, in UTF-16 units. An environment variable holds at most 32,767 with
/// its name.
const MAX_WINDOWS_COMMAND_LENGTH: usize = 32_000;

/// Longest single argument that Linux passes to a program, without the closing NUL byte.
const MAX_LINUX_ARGUMENT_BYTES: usize = 128 * 1024 - 1;

/// Refuse a command that this system cannot pass to a program.
pub(crate) fn check_length(command: &str) -> Result<(), String> {
    if cfg!(target_os = "linux") {
        return check_linux_length(command);
    }

    check_length_on(command, cfg!(windows))
}

fn check_linux_length(command: &str) -> Result<(), String> {
    let length = command.len();
    if length > MAX_LINUX_ARGUMENT_BYTES {
        return Err(format!(
            "the command has {length} bytes, but Linux passes at most {MAX_LINUX_ARGUMENT_BYTES} to a program. Write it to a script file and run that."
        ));
    }

    Ok(())
}

fn check_length_on(command: &str, windows: bool) -> Result<(), String> {
    let length = command.encode_utf16().count();
    if windows && length > MAX_WINDOWS_COMMAND_LENGTH {
        return Err(format!(
            "the command has {length} characters, but Windows passes at most {MAX_WINDOWS_COMMAND_LENGTH} to a program. Write it to a script file and run that."
        ));
    }
    Ok(())
}

/// How the shell gets a command.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShellInvocation<'command> {
    pub(crate) args: [&'command str; 2],
    pub(crate) variable: Option<(&'static str, &'command str)>,
}

const COMMAND_VARIABLE: &str = "OMS_SHELL_COMMAND";

/// Runs the command in [`COMMAND_VARIABLE`], which its programs do not inherit. The space keeps
/// `eval` from reading a leading `-` as an option.
const RUN_COMMAND_VARIABLE: &str =
    r#"oms_command=$OMS_SHELL_COMMAND; unset OMS_SHELL_COMMAND; eval " $oms_command""#;

impl<'command> ShellInvocation<'command> {
    pub(crate) fn new(command: &'command str) -> Self {
        if cfg!(windows) {
            Self::through_variable(command)
        } else {
            Self {
                args: ["-c", command],
                variable: None,
            }
        }
    }

    /// The bash of Git for Windows splits its command line by its own rules: it removes doubled
    /// backslashes and expands `*`, so it could run another command than the one that was analyzed
    /// and approved. A variable reaches it unchanged.
    fn through_variable(command: &'command str) -> Self {
        Self {
            args: ["-c", RUN_COMMAND_VARIABLE],
            variable: Some((COMMAND_VARIABLE, command)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configured_shell_must_be_an_existing_file_with_a_full_path() {
        let dir = tempfile::tempdir().unwrap();
        let shell = dir.path().join("bash");
        std::fs::write(&shell, "").unwrap();
        assert_eq!(find(Some(&shell), dir.path()), Ok(shell));
        for wrong in [Path::new("bash"), dir.path(), &dir.path().join("missing")] {
            let error = find(Some(wrong), dir.path()).unwrap_err();
            assert!(error.contains("shell_program"), "{error}");
        }
    }

    #[test]
    fn a_command_that_windows_cannot_pass_on_is_refused() {
        let longest = "\u{1f980}".repeat(MAX_WINDOWS_COMMAND_LENGTH / 2);
        assert_eq!(check_length_on(&longest, true), Ok(()));
        let longer = format!("{longest}x");
        assert!(check_length_on(&longer, true).is_err());
        assert_eq!(check_length_on(&longer, false), Ok(()));
    }

    #[test]
    fn a_command_that_linux_cannot_pass_on_is_refused() {
        let longest = "x".repeat(MAX_LINUX_ARGUMENT_BYTES);
        assert_eq!(check_linux_length(&longest), Ok(()));
        assert!(check_linux_length(&format!("{longest}x")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_longest_command_starts_on_linux() {
        let run = |length: usize| {
            let command = format!("exit 7{}", " ".repeat(length - "exit 7".len()));
            std::process::Command::new("/bin/sh")
                .args(ShellInvocation::new(&command).args)
                .status()
        };
        let longest = run(MAX_LINUX_ARGUMENT_BYTES).unwrap();
        assert_eq!(longest.code(), Some(7));
        assert!(run(MAX_LINUX_ARGUMENT_BYTES + 1).is_err());
    }

    #[cfg(unix)] // Windows has no shell of its own.
    #[test]
    fn a_command_in_a_variable_runs_like_an_argument() {
        let run = |command: &str, invocation: &ShellInvocation| {
            let output = std::process::Command::new("/bin/sh")
                .args(invocation.args)
                .envs(invocation.variable)
                .output()
                .unwrap();
            assert!(output.stderr.is_empty(), "{command}: {output:?}");
            (output.stdout, output.status.code())
        };
        for command in [
            r#"printf '%s\n' 'a\\b' "c\\d" "e \"f\"" '*'"#,
            "for i in 1 2; do echo $i; done; exit 3",
            "# comment\necho \"$0\" $#\n",
            "cat <<END\nx $HOME\nEND",
            "env | grep -c OMS_SHELL_COMMAND",
            "(exit 4)",
        ] {
            let argument = ShellInvocation {
                args: ["-c", command],
                variable: None,
            };
            assert_eq!(
                run(command, &ShellInvocation::through_variable(command)),
                run(command, &argument),
                "{command}"
            );
        }
    }
}
