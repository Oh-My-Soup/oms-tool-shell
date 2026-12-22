//! What the model is told about the tool.

use super::ShellToolConfig;
use crate::sandbox::{SANDBOX_AVAILABLE, SANDBOX_LIMITS_DESCRIPTION, ShellSandbox};

const SANDBOXED: &str = "Execute a POSIX shell command in the workspace directory. Commands run in a sandbox: they can read and write the workspace and the temporary directory in TMPDIR, and run system programs and installed toolchains. They have no network and cannot see other files of the user, such as SSH keys.";

const SANDBOXED_CALL_RULES: &str = " All processes end with the call, including background jobs. Set `network` for a command that needs the network.";

/// Added if the user is asked about each call.
const UNSANDBOXED_CALLS: &str = " Set `unsandboxed` for a command that needs more, for example to download dependencies to ~/.cargo or to push with an SSH key.";

/// Added if calls are approved automatically.
const SANDBOX_ONLY: &str = " Calls are approved automatically, so `unsandboxed` is refused.";

const UNSANDBOXED: &str = "Execute a POSIX shell command in the workspace directory. The sandbox is off: commands run with all rights of the user, including the network and all files. Background processes keep running after the command exits.";

const NO_SANDBOX_HERE: &str = "Execute a POSIX shell command in the workspace directory. This system has no sandbox for commands, so a call is refused unless it sets `unsandboxed`. The user is then asked, and the command runs with all rights of the user, including the network and all files. Background processes keep running after the command exits.";

const NO_SANDBOX_HERE_AND_NOBODY_ASKED: &str = "Execute a POSIX shell command in the workspace directory. This system has no sandbox for commands and calls are approved automatically, so every call is refused until the user sets `shell_sandbox = \"off\"` in the user config.toml.";

pub(super) const COMMAND_ARGUMENT: &str = if cfg!(windows) {
    "POSIX shell command line to execute via bash -c, in the bash of Git for Windows. Write paths with `/`, such as C:/Users, or in single quotes."
} else {
    "POSIX shell command line to execute via /bin/sh -c."
};

pub(super) fn tool_description(config: &ShellToolConfig) -> String {
    match (config.sandbox, SANDBOX_AVAILABLE) {
        (ShellSandbox::Off, _) => UNSANDBOXED.to_owned(),
        (ShellSandbox::Workspace, true) => [
            SANDBOXED,
            SANDBOX_LIMITS_DESCRIPTION,
            SANDBOXED_CALL_RULES,
            if config.automatic_approval {
                SANDBOX_ONLY
            } else {
                UNSANDBOXED_CALLS
            },
        ]
        .concat(),
        (ShellSandbox::Workspace, false) if config.automatic_approval => {
            NO_SANDBOX_HERE_AND_NOBODY_ASKED.to_owned()
        }
        (ShellSandbox::Workspace, false) => NO_SANDBOX_HERE.to_owned(),
    }
}
