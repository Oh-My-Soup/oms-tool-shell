//! The sandbox of a shell command: what it can reach, its private directory and its environment.

mod git_config;
#[cfg(target_os = "macos")]
mod macos;
mod toolchains;

use std::{env, io, path::Path};

use oms_confinement::{ConfinementError, ConfinementPolicy, ResourceLimits};
use oms_platform_user::home_dir;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use self::toolchains::Toolchains;
use crate::tool::ShellToolConfig;

/// Whether this system can confine a shell. Windows cannot: the bash of Git needs access to more
/// than an app container allows.
pub(crate) const SANDBOX_AVAILABLE: bool = !cfg!(windows);

/// What sandboxed commands cannot do on this system, for the description of the tool.
pub(crate) const SANDBOX_LIMITS_DESCRIPTION: &str = if cfg!(target_os = "linux") {
    " Shared memory in /dev/shm is not available, so Python multiprocessing locks, queues and process pools fail."
} else if cfg!(target_os = "macos") {
    " Named semaphores and shared memory are not available, so Python multiprocessing locks, queues and process pools fail. ps and other setuid programs do not run."
} else {
    ""
};

/// Whether [`ShellTool`](crate::ShellTool) runs commands in a sandbox.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ShellSandbox {
    /// Commands can read and write the workspace and a private temporary directory, and run system
    /// programs and installed toolchains. They have no network and see no other files of the user.
    /// All of their processes end with the call. A call can ask for the network, or to run without
    /// the sandbox.
    #[default]
    Workspace,
    /// Commands run with all rights of the user and an environment of few variables. Background processes
    /// keep running after a normal exit. A command that prompts on `/dev/tty`, such as `sudo`,
    /// stops until the timeout.
    Off,
}

impl ShellSandbox {
    /// The name used in configuration and results.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Off => "off",
        }
    }
}

/// A policy for one command, and the private directory that must exist while the command runs.
pub(crate) struct PreparedSandbox {
    pub(crate) policy: ConfinementPolicy,
    /// Removed when this is dropped.
    private_dir: TempDir,
}

impl PreparedSandbox {
    /// Path to the private writable temporary directory created for this sandboxed run.
    pub(crate) fn private_dir(&self) -> &Path {
        self.private_dir.path()
    }
}

/// Build the sandbox for one command that `shell` runs in `cwd`, which must be in the workspace.
pub(crate) async fn prepare_sandbox(
    config: &ShellToolConfig,
    shell: &Path,
    cwd: &Path,
    authorization_domain: String,
    allow_network: bool,
) -> Result<PreparedSandbox, SdkError> {
    let private_dir = create_private_dir().map_err(|error| {
        SdkError::Internal(format!(
            "failed to create a temporary directory for the sandbox: {error}"
        ))
    })?;
    let toolchains = Toolchains::of_current_user(allow_network);
    let mut command_env = toolchains.add_to_env(&config.allowed_env);
    let search_path = command_env
        .iter()
        .find(|(name, _)| name == "PATH")
        .map_or("", |(_, value)| value.as_str());
    let user_git = git_config::find_git(search_path, &config.workspace_dir);
    let git_config = git_config::write_private_config(private_dir.path(), cwd, user_git)
        .await
        .map_err(|error| {
            SdkError::Internal(format!(
                "failed to write the Git configuration for the sandbox: {error}"
            ))
        })?;
    for (name, path) in [
        ("TMPDIR", private_dir.path()),
        ("TMP", private_dir.path()),
        ("TEMP", private_dir.path()),
        ("GIT_CONFIG_GLOBAL", git_config.as_path()),
    ] {
        add_if_absent(&mut command_env, name, &path.to_string_lossy());
    }
    // After the Git configuration, because reading it can fill the cache of the user.
    #[cfg(target_os = "macos")]
    {
        let cache = macos::copy_xcrun_cache(private_dir.path()).map_err(|error| {
            SdkError::Internal(format!(
                "failed to copy the xcrun cache for the sandbox: {error}"
            ))
        })?;
        add_if_absent(
            &mut command_env,
            macos::XCRUN_CACHE_VARIABLE,
            &cache.to_string_lossy(),
        );
    }

    // Programs built in the workspace or in a temporary directory must run too.
    let writable = [
        config.workspace_dir.clone(),
        private_dir.path().to_path_buf(),
    ];
    let policy = ConfinementPolicy::new(shell, authorization_domain)
        .with_read_only_paths(toolchains.readable)
        .with_executable_paths(toolchains.executable)
        .with_executable_paths(writable.clone())
        .with_read_write_paths(writable)
        .with_working_dir(cwd)
        .with_allowed_env(command_env)
        .with_rlimits(shell_limits())
        .with_allow_network(allow_network)
        .with_allow_unix_sockets(false)
        .with_allow_subprocess(true)
        .with_allow_process_groups(true)
        .with_allow_standard_devices(true);
    Ok(PreparedSandbox {
        policy,
        private_dir,
    })
}

/// Variables of the user that lead Git and SSH to the identity, credential helpers and agents.
const USER_VARIABLES: &[&str] = &[
    "XDG_CONFIG_HOME",
    "GIT_CONFIG_GLOBAL",
    "SSH_AUTH_SOCK",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// The environment of a command without a sandbox. It finds the same toolchains as a sandboxed
/// one, and the real home directory with the Git identity and credentials of the user.
pub(crate) fn unsandboxed_env(config: &ShellToolConfig, shell: &Path) -> Vec<(String, String)> {
    let home = home_dir().and_then(|home| home.into_os_string().into_string().ok());
    let mut command_env = unsandboxed_env_from(config, home, |name| env::var(name).ok());
    if cfg!(windows) {
        // The programs of the shell, such as `sort`, come before those of Windows.
        if let Some(folder) = shell.parent().and_then(Path::to_str) {
            for (_, search_path) in command_env.iter_mut().filter(|(name, _)| name == "PATH") {
                *search_path = format!("{folder}{PATH_SEPARATOR}{search_path}");
            }
        }
    }
    command_env
}

fn unsandboxed_env_from(
    config: &ShellToolConfig,
    home: Option<String>,
    user_variable: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    let mut command_env = Toolchains::of_current_user(false).add_to_env(&config.allowed_env);
    if let Some(home) = home {
        // The default configuration uses the workspace, which has none of these files.
        let workspace = config.workspace_dir.to_string_lossy();
        command_env.retain(|(name, value)| name != "HOME" || *value != workspace);
        add_if_absent(&mut command_env, "HOME", &home);
    }
    for name in USER_VARIABLES {
        if let Some(value) = user_variable(name) {
            add_if_absent(&mut command_env, name, &value);
        }
    }
    command_env
}

/// Refusal of a sandboxed command on a system where [`SANDBOX_AVAILABLE`] is false.
pub(crate) fn no_sandbox_on_this_system() -> SdkError {
    SdkError::CapabilityDenied(
        "this system cannot run shell commands in a sandbox. Only the user can allow commands without one, with `shell_sandbox = \"off\"` in the user config.toml."
            .to_owned(),
    )
}

/// Explain why a sandboxed command did not start.
pub(crate) fn sandbox_error(error: &ConfinementError) -> SdkError {
    let unsupported = matches!(
        error,
        ConfinementError::UnsupportedPlatform { .. }
            | ConfinementError::UnsupportedArchitecture { .. }
            | ConfinementError::LandlockUnavailable { .. }
            | ConfinementError::SeccompUnavailable { .. }
            | ConfinementError::Unavailable { .. }
            | ConfinementError::UnsupportedPolicy { .. }
    );
    SdkError::CapabilityDenied(if unsupported {
        format!(
            "this system cannot run shell commands in a sandbox: {error}. Only the user can allow commands without one, with `shell_sandbox = \"off\"` in the user config.toml."
        )
    } else {
        format!("failed to start the shell in its sandbox: {error}")
    })
}

/// Compilers and linkers need more memory, files and larger outputs than other confined tools.
const fn shell_limits() -> ResourceLimits {
    ResourceLimits {
        max_open_files: None,
        max_file_size_bytes: None,
        max_address_space_bytes: None,
        disable_core_dumps: true,
        max_cpu_seconds: None,
        max_processes: None,
    }
}

fn create_private_dir() -> io::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("oms-shell-");
    #[cfg(unix)]
    {
        use std::{fs::Permissions, os::unix::fs::PermissionsExt};
        builder.permissions(Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

/// Between the folders of a search path.
const PATH_SEPARATOR: char = if cfg!(windows) { ';' } else { ':' };

fn add_if_absent(env: &mut Vec<(String, String)>, name: &str, value: &str) {
    if !env.iter().any(|(existing, _)| existing == name) {
        env.push((name.to_owned(), value.to_owned()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsupported_system_error_does_not_offer_the_model_a_way_out() {
        let error = sandbox_error(&ConfinementError::LandlockUnavailable {
            source: io::ErrorKind::Unsupported.into(),
        })
        .to_string();
        assert!(error.contains("shell_sandbox = \"off\""), "{error}");
        assert!(!error.contains("unsandboxed"), "{error}");
    }

    #[test]
    fn a_command_without_a_sandbox_gets_the_home_of_the_user() {
        let home = || Some("/home/user".to_owned());
        let user = |name: &str| match name {
            "SSH_AUTH_SOCK" => Some("/run/agent".to_owned()),
            _ => None,
        };
        let value = |env: &[(String, String)], name: &str| {
            let mut values = env.iter().filter(|(existing, _)| existing == name);
            let value = values.next().map(|(_, value)| value.clone());
            assert_eq!(values.next(), None, "{name} is set twice");
            value
        };
        let config = ShellToolConfig::new("/work");
        let env = unsandboxed_env_from(&config, home(), user);
        assert_eq!(value(&env, "HOME").as_deref(), Some("/home/user"));
        assert_eq!(value(&env, "SSH_AUTH_SOCK").as_deref(), Some("/run/agent"));

        let chosen = config.with_allowed_env(vec![("HOME".to_owned(), "/chosen".to_owned())]);
        let env = unsandboxed_env_from(&chosen, home(), user);
        assert_eq!(value(&env, "HOME").as_deref(), Some("/chosen"));
    }
}
