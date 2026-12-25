//! Process spawning and environment overlay helpers for [`super::ShellTool`].

use std::{borrow::Cow, collections::BTreeMap, path::Path};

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
    session::{
        SessionStateCapture, ShellSessionState,
        env_guard::{is_code_loading_env_var, is_sandbox_protected_env_var},
    },
    shell_program::{self, ShellInvocation},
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
    capture_session_state: bool,
    invocation: &ToolInvocation,
    ctx: &ToolExecutionContext,
) -> Result<
    (
        ManagedProcess,
        Vec<(String, String)>,
        Option<SessionStateCapture>,
    ),
    SdkError,
> {
    match checked.authority {
        CallAuthority::Sandboxed { network } => {
            let domain = format!(
                "oms-tool-shell:session-{}:branch-{}",
                invocation.session_id.as_u64(),
                invocation.branch_id.as_u64()
            );
            let mut sandbox = prepare_sandbox(config, &checked.shell, cwd, domain, network).await?;
            if let Some(overlay) = extra_env {
                merge_env_overlay(&mut sandbox.policy.allowed_env, overlay);
            }
            // Clone `base_env` AFTER merging `.envrc` overlay so `.envrc` variables are not
            // recorded as command-exported persistent session state.
            let base_env = sandbox.policy.allowed_env.clone();
            if let Some(state) = session_state {
                sandbox.policy.allowed_env =
                    state.merge_into_env(&sandbox.policy.allowed_env, true);
            }
            let state_capture = if capture_session_state {
                session_state.map(|_| {
                    SessionStateCapture::sandboxed(sandbox.private_dir().join(".oms-session-state"))
                })
            } else {
                None
            };
            let wrapped_command =
                restore_session(command_text, session_state, state_capture.as_ref());
            shell_program::check_length(&wrapped_command).map_err(SdkError::InvalidArgument)?;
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
                state_capture,
            ))
        }
        CallAuthority::Unsandboxed => {
            check_not_cancelled(ctx)?;
            let mut env = unsandboxed_env(config, &checked.shell);
            if let Some(overlay) = extra_env {
                merge_env_overlay(&mut env, overlay);
            }
            // Clone `base_env` AFTER merging `.envrc` overlay so `.envrc` variables are not
            // recorded as command-exported persistent session state.
            let base_env = env.clone();
            if let Some(state) = session_state {
                env = state.merge_into_env(&env, false);
            }
            let state_capture = if capture_session_state && session_state.is_some() {
                Some(SessionStateCapture::unsandboxed_temp()?)
            } else {
                None
            };
            let wrapped_command =
                restore_session(command_text, session_state, state_capture.as_ref());
            shell_program::check_length(&wrapped_command).map_err(SdkError::InvalidArgument)?;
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
            Ok((
                ManagedProcess::Unsandboxed { tree },
                base_env,
                state_capture,
            ))
        }
    }
}

/// `command` with the aliases and functions of the session, and with the capture of its changes to
/// the session if there is a place for them.
pub(super) fn restore_session<'a>(
    command: &'a str,
    session_state: Option<&ShellSessionState>,
    state_capture: Option<&SessionStateCapture>,
) -> Cow<'a, str> {
    match (session_state, state_capture) {
        (None, _) => Cow::Borrowed(command),
        (Some(state), None) => state.restore_before(command),
        (Some(state), Some(capture)) => Cow::Owned(state.wrap_command_for_persistence_with_nonce(
            command,
            capture.path(),
            capture.nonce(),
        )),
    }
}

/// Overlay `direnv` environment additions onto `target`, refusing sandbox-protected and
/// code-loading variables fail-closed.
pub(super) fn merge_env_overlay(target: &mut Vec<(String, String)>, overlay: &[(String, String)]) {
    let mut map: BTreeMap<String, String> = target.drain(..).collect();
    for (key, val) in overlay {
        if is_sandbox_protected_env_var(key) || is_code_loading_env_var(key) {
            continue;
        }
        map.insert(key.clone(), val.clone());
    }
    target.extend(map);
}
