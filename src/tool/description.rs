//! What the model is told about the tool.

use super::{MAX_OUTPUT_BYTES_CAP, MAX_TIMEOUT_MS, ShellToolConfig};
use crate::sandbox::{SANDBOX_AVAILABLE, SANDBOX_LIMITS_DESCRIPTION, ShellSandbox};

const SANDBOXED: &str = "Execute a POSIX shell command in the workspace directory. Commands run in a sandbox: they can read and write the workspace and the temporary directory in TMPDIR, and run system programs and installed toolchains. They have no network and cannot see other files of the user, such as SSH keys.";

const SANDBOXED_CALL_RULES: &str = " All processes end with the call, including background jobs. Set `network` for a command that needs the network.";

const SANDBOXED_WITH_JOBS_CALL_RULES: &str = " Foreground commands end with the call; managed background jobs (`auto_background_ms`) and named services (`name`, optional `ready` probe) continue running until they exit or are stopped with `wait` (`action: \"cancel\"`). Set `network` for a command that needs the network.";

/// Added if the user is asked about each call.
const UNSANDBOXED_CALLS: &str = " Set `unsandboxed` for a command that needs more, for example to download dependencies to ~/.cargo or to push with an SSH key.";

/// Added if calls are approved automatically.
const SANDBOX_ONLY: &str = " Calls are approved automatically, so `unsandboxed` is refused.";

const UNSANDBOXED: &str = "Execute a POSIX shell command in the workspace directory. The sandbox is off: commands run with all rights of the user, including the network and all files. Background processes keep running after the command exits.";

const NO_SANDBOX_HERE: &str = "Execute a POSIX shell command in the workspace directory. This system has no sandbox for commands, so a call is refused unless it sets `unsandboxed`. The user is then asked, and the command runs with all rights of the user, including the network and all files. Background processes keep running after the command exits.";

const NO_SANDBOX_HERE_AND_NOBODY_ASKED: &str = "Execute a POSIX shell command in the workspace directory. This system has no sandbox for commands and calls are approved automatically, so every call is refused until the user sets `shell_sandbox = \"off\"` in the user config.toml.";

const BACKGROUND_JOBS_GUIDE: &str = " Use `name` (with optional `ready`) for long-lived services and `auto_background_ms` to promote slow commands; use the `wait` tool to await completion, read job output (`action: \"read_output\"`), or stop a job (`action: \"cancel\"`).";

const PTY_GUIDE: &str = " Set `pty: true` (unsandboxed only) for interactive terminal programs that need a pseudoterminal.";

const PERSISTENT_SESSION_GUIDE: &str = " Persistent session state is enabled: working directory changes (`cd`), exported environment variables, aliases, and functions carry over between calls in the same session and branch. Sandboxed and unsandboxed calls keep separate session states, so changes in one do not affect the other.";

pub(super) const COMMAND_ARGUMENT: &str = if cfg!(windows) {
    "POSIX shell command line to execute via bash -c, in the bash of Git for Windows. Write paths with `/`, such as C:/Users, or in single quotes."
} else {
    "POSIX shell command line to execute via /bin/sh -c."
};

pub(super) fn tool_description(config: &ShellToolConfig) -> String {
    let mut description = match (config.sandbox, SANDBOX_AVAILABLE) {
        (ShellSandbox::Off, _) => UNSANDBOXED.to_owned(),
        (ShellSandbox::Workspace, true) => [
            SANDBOXED,
            SANDBOX_LIMITS_DESCRIPTION,
            if config.enable_background_jobs {
                SANDBOXED_WITH_JOBS_CALL_RULES
            } else {
                SANDBOXED_CALL_RULES
            },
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
    };

    if config.persistent_session {
        description.push_str(PERSISTENT_SESSION_GUIDE);
    }
    if config.enable_background_jobs {
        description.push_str(BACKGROUND_JOBS_GUIDE);
    }
    if config.enable_pty {
        description.push_str(PTY_GUIDE);
    }
    description
}

/// Build the JSON Schema for [`super::ShellTool`], advertising only arguments enabled by the host.
pub(super) fn tool_input_schema(config: &ShellToolConfig) -> serde_json::Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "command".to_owned(),
        serde_json::json!({
            "type": "string",
            "minLength": 1,
            "description": COMMAND_ARGUMENT
        }),
    );
    properties.insert(
        "timeout_ms".to_owned(),
        serde_json::json!({
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_TIMEOUT_MS,
            "description": "Optional execution timeout in milliseconds (default 30000, max 300000)."
        }),
    );
    properties.insert(
        "max_output_bytes".to_owned(),
        serde_json::json!({
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_OUTPUT_BYTES_CAP,
            "description": "Optional combined stdout/stderr capture cap in bytes (default 65536, max 524288)."
        }),
    );
    properties.insert(
        "working_subdir".to_owned(),
        serde_json::json!({
            "type": "string",
            "description": "Optional relative subdirectory beneath the workspace root."
        }),
    );
    properties.insert(
        "network".to_owned(),
        serde_json::json!({
            "type": "boolean",
            "description": "Set to true only if the command needs the network. It is part of what is approved. No effect if the sandbox is off."
        }),
    );
    properties.insert(
        "unsandboxed".to_owned(),
        serde_json::json!({
            "type": "boolean",
            "description": "Set to true only if the command cannot work in the sandbox. It then runs with all rights of the user, who is asked to approve it. Refused if calls are approved automatically. No effect if the sandbox is off."
        }),
    );
    if config.enable_pty {
        properties.insert(
            "pty".to_owned(),
            serde_json::json!({
                "type": "boolean",
                "description": "Run the command attached to an interactive pseudoterminal (PTY) supporting live resize, input passthrough, and input-wait detection. Requires unsandboxed execution."
            }),
        );
        properties.insert(
            "pty_cols".to_owned(),
            serde_json::json!({
                "type": "integer",
                "minimum": 1,
                "maximum": 32_767,
                "description": "Optional initial PTY width in columns (default 80)."
            }),
        );
        properties.insert(
            "pty_rows".to_owned(),
            serde_json::json!({
                "type": "integer",
                "minimum": 1,
                "maximum": 32_767,
                "description": "Optional initial PTY height in rows (default 24)."
            }),
        );
    }
    if config.enable_background_jobs {
        properties.insert(
            "name".to_owned(),
            serde_json::json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 48,
                "description": "Start a long-lived named background service under this identifier (1-48 chars of [A-Za-z0-9._-])."
            }),
        );
        properties.insert(
            "ready".to_owned(),
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "description": "Optional readiness probe for a named service (`port` loopback TCP probe requiring network access and/or `log` stdout regex).",
                "properties": {
                    "port": { "type": "integer", "minimum": 1, "maximum": 65_535 },
                    "host": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Loopback address to probe (`localhost`, `127.0.0.1`, or `::1`)."
                    },
                    "log": { "type": "string", "minLength": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 50, "maximum": 300_000 }
                }
            }),
        );
        properties.insert(
            "auto_background_ms".to_owned(),
            serde_json::json!({
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_TIMEOUT_MS,
                "description": "Optional foreground wait threshold in milliseconds before promoting a long-running command to a managed background job."
            }),
        );
    }
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": serde_json::Value::Object(properties),
        "required": ["command"]
    })
}
