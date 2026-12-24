//! Process spawning and environment overlay helpers for [`super::ShellTool`].

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use oms_confinement::{StdioConfig, spawn_clean_env, spawn_confined_with_stdio};
use oms_contracts::ToolInvocation;
use oms_sdk::{SdkError, ToolExecutionContext};

use super::{
    check_not_cancelled,
    checks::{CallAuthority, CheckedCommand},
    config::ShellToolConfig,
};
use crate::{
    jobs::ManagedProcess,
    sandbox::{prepare_sandbox, sandbox_error, unsandboxed_env},
    session::ShellSessionState,
    shell_program::ShellInvocation,
};

#[expect(
    clippy::too_many_arguments,
    reason = "spawns either a sandboxed or unsandboxed process with optional session and direnv overlays"
)]
pub(super) async fn spawn_managed_process(
    config: &ShellToolConfig,
    command_text: &str,
    checked: &CheckedCommand,
    cwd: &Path,
    extra_env: Option<&[(String, String)]>,
    session_state: Option<&ShellSessionState>,
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
) -> Result<(ManagedProcess, Vec<(String, String)>, Option<PathBuf>), SdkError> {
    let sandboxed = matches!(checked.authority, CallAuthority::Sandboxed { .. });
    match checked.authority {
        CallAuthority::Sandboxed { network } => {
            let domain = format!(
                "oms-tool-shell:session-{}:branch-{}",
                invocation.session_id.as_u64(),
                invocation.branch_id.as_u64()
            );
            let mut sandbox = prepare_sandbox(config, &checked.shell, cwd, domain, network).await?;
            let base_env = sandbox.policy.allowed_env.clone();
            if let Some(overlay) = extra_env {
                merge_env_overlay(&mut sandbox.policy.allowed_env, overlay, true);
            }
            if let Some(state) = session_state {
                sandbox.policy.allowed_env =
                    state.merge_into_env(&sandbox.policy.allowed_env, true);
            }
            let state_file =
                session_state.map(|_| sandbox.private_dir().join(".oms-session-state"));
            let wrapped_command = match (session_state, &state_file) {
                (Some(state), Some(path)) => state.wrap_command_for_persistence(command_text, path),
                _ => command_text.to_owned(),
            };
            let ShellInvocation { args, variable } = ShellInvocation::new(&wrapped_command);
            if let Some((var_name, var_val)) = variable {
                sandbox
                    .policy
                    .allowed_env
                    .push((var_name.to_owned(), var_val.to_owned()));
            }
            check_not_cancelled(ctx)?;
            let child = spawn_confined_with_stdio(
                &sandbox.policy,
                args,
                StdioConfig::NullStdinPipedOutputs,
            )
            .map_err(|error| sandbox_error(&error))?;
            Ok((
                ManagedProcess::Sandboxed {
                    child,
                    sandbox: Box::new(sandbox),
                },
                base_env,
                state_file,
            ))
        }
        CallAuthority::Unsandboxed => {
            check_not_cancelled(ctx)?;
            let base_env = unsandboxed_env(config, &checked.shell);
            let mut env = base_env.clone();
            if let Some(overlay) = extra_env {
                merge_env_overlay(&mut env, overlay, sandboxed);
            }
            if let Some(state) = session_state {
                env = state.merge_into_env(&env, false);
            }
            let state_file = if session_state.is_some() {
                let temp = tempfile::Builder::new()
                    .prefix("oms-session-state-")
                    .tempfile()
                    .map_err(|err| {
                        SdkError::Internal(format!(
                            "failed creating session state capture file: {err}"
                        ))
                    })?;
                let (_, path) = temp.keep().map_err(|err| {
                    SdkError::Internal(format!(
                        "failed persisting session state capture file: {err}"
                    ))
                })?;
                Some(path)
            } else {
                None
            };
            let wrapped_command = match (session_state, &state_file) {
                (Some(state), Some(path)) => state.wrap_command_for_persistence(command_text, path),
                _ => command_text.to_owned(),
            };
            let ShellInvocation { args, variable } = ShellInvocation::new(&wrapped_command);
            env.extend(variable.map(|(name, val)| (name.to_owned(), val.to_owned())));
            let tree = spawn_clean_env(
                &checked.shell,
                args,
                Some(cwd),
                &env,
                StdioConfig::NullStdinPipedOutputs,
            )
            .map_err(|error| {
                SdkError::Internal(format!("failed to spawn shell command: {error}"))
            })?;
            Ok((ManagedProcess::Unsandboxed { tree }, base_env, state_file))
        }
    }
}

pub(super) fn merge_env_overlay(
    target: &mut Vec<(String, String)>,
    overlay: &[(String, String)],
    sandboxed: bool,
) {
    let mut map: BTreeMap<String, String> = target.drain(..).collect();
    for (key, val) in overlay {
        if sandboxed
            && matches!(
                key.as_str(),
                "TMPDIR" | "TMP" | "TEMP" | "GIT_CONFIG_GLOBAL"
            )
        {
            continue;
        }
        map.insert(key.clone(), val.clone());
    }
    target.extend(map);
}

pub(super) fn copy_state_file_to_temp(src: &Path) -> std::io::Result<PathBuf> {
    let bytes = std::fs::read(src)?;
    let mut temp = tempfile::Builder::new()
        .prefix("oms-session-state-copy-")
        .tempfile()?;
    std::io::Write::write_all(&mut temp, &bytes)?;
    let (_, path) = temp.keep().map_err(|err| err.error)?;
    Ok(path)
}
