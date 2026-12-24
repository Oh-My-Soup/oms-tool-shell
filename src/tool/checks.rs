//! Pre-spawn command analysis, authority checks, and policy guards for [`super::ShellTool`].

use std::{path::PathBuf, time::Duration};

use oms_contracts::{
    CapabilitySpec, ContractError, FsConstraints, HOST_FILESYSTEM_HANDLE, ResourceHandleId,
};
use oms_platform_pty::PtySize;
use oms_sdk::SdkError;

use super::{
    config::{ShellInput, ShellToolConfig},
    output::ExtraOutputContext,
};
use crate::{
    jobs::{
        DEFAULT_READINESS_POLL_MS, DEFAULT_READINESS_TIMEOUT_MS, ServiceReadinessSpec,
        TcpReadinessProbe, validate_service_name,
    },
    policy::{
        ApplyPatchPolicy, BashPatternDecision, GitGuardDecision, POSIX_SHELL_PROGRAM_HANDLE,
        ShellCommandAnalysis, ToolRedirectDecision, WORKSPACE_ROOT_HANDLE, analyze_shell_command,
        detect_apply_patch,
    },
    sandbox::{SANDBOX_AVAILABLE, ShellSandbox, no_sandbox_on_this_system},
    shell_program,
};

/// What the command of one call may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallAuthority {
    Sandboxed { network: bool },
    Unsandboxed,
}

impl CallAuthority {
    pub(super) const fn has_network(self) -> bool {
        match self {
            Self::Sandboxed { network } => network,
            Self::Unsandboxed => true,
        }
    }

    pub(super) const fn sandbox(self) -> ShellSandbox {
        match self {
            Self::Sandboxed { .. } => ShellSandbox::Workspace,
            Self::Unsandboxed => ShellSandbox::Off,
        }
    }

    const fn files_handle(self) -> &'static str {
        match self {
            Self::Sandboxed { .. } => WORKSPACE_ROOT_HANDLE,
            Self::Unsandboxed => HOST_FILESYSTEM_HANDLE,
        }
    }

    pub(super) fn capabilities(self) -> Result<Vec<CapabilitySpec>, ContractError> {
        let files = ResourceHandleId::new(self.files_handle())?;
        Ok(vec![
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![ResourceHandleId::new(POSIX_SHELL_PROGRAM_HANDLE)?],
                allow_network: self.has_network(),
            },
            CapabilitySpec::FsRead {
                root_handle: files.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: files,
                subpath: None,
                max_write_bytes: None,
            },
        ])
    }

    /// Refuse a call that asks for more than the runtime granted. An empty list comes from a
    /// caller that does not check capabilities, because the runtime always grants the workspace.
    pub(super) fn check_granted(self, granted: &[CapabilitySpec]) -> Result<(), SdkError> {
        if granted.is_empty() {
            return Ok(());
        }
        let network_granted = granted.iter().any(|capability| {
            matches!(
                capability,
                CapabilitySpec::ProcessSpawn {
                    allow_network: true,
                    ..
                }
            )
        });
        let files_granted = granted.iter().any(|capability| {
            matches!(
                capability,
                CapabilitySpec::FsWrite { root_handle, .. }
                    if root_handle.as_str() == HOST_FILESYSTEM_HANDLE
            )
        });
        if self.has_network() && !network_granted {
            return Err(SdkError::CapabilityDenied(
                "network access was not granted for this shell command".to_owned(),
            ));
        }
        if self == Self::Unsandboxed && !files_granted {
            return Err(SdkError::CapabilityDenied(
                "running without the sandbox was not granted for this shell command".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A command that passed all pre-spawn security, pattern, git-guard, interceptor, and platform checks.
pub(super) struct CheckedCommand {
    pub(super) effective_command: String,
    pub(super) analysis: ShellCommandAnalysis,
    pub(super) authority: CallAuthority,
    pub(super) shell: PathBuf,
    pub(super) pty_size: Option<PtySize>,
    pub(super) service_name: Option<String>,
    pub(super) readiness: Option<ServiceReadinessSpec>,
    pub(super) extra: ExtraOutputContext,
}

pub(super) const fn default_authority(config: &ShellToolConfig) -> CallAuthority {
    match config.sandbox {
        ShellSandbox::Workspace => CallAuthority::Sandboxed {
            network: config.allow_network,
        },
        ShellSandbox::Off => CallAuthority::Unsandboxed,
    }
}

/// Run all pre-spawn security checks and configurable policy guards against `input`.
pub(super) fn check_command(
    config: &ShellToolConfig,
    input: &ShellInput,
) -> Result<CheckedCommand, SdkError> {
    if input.command.trim().is_empty() {
        return Err(SdkError::InvalidArgument(
            "shell command must not be empty".into(),
        ));
    }

    let mut analysis = analyze_shell_command(&input.command);
    if analysis.is_blocked() {
        return Err(SdkError::CapabilityDenied(format!(
            "refused shell command before spawn due to blocked control characters: {}",
            analysis.reasons.join("; ")
        )));
    }

    let mut extra = ExtraOutputContext::default();

    // 1. Configurable `BashPatternPolicy` (`allow` / `deny` / `prompt`, never weakening denials).
    if let Some(policy) = &config.pattern_policy {
        let decision = policy.evaluate(&input.command, &analysis);
        match &decision {
            BashPatternDecision::Deny {
                rule_pattern,
                matched_segment,
            } => {
                return Err(SdkError::CapabilityDenied(format!(
                    "shell command denied by pattern rule `{rule_pattern}` (matched `{matched_segment}`)"
                )));
            }
            BashPatternDecision::Prompt { rule_pattern, .. } => {
                analysis.requires_explicit_prompt = true;
                analysis
                    .reasons
                    .push(format!("matched pattern prompt rule `{rule_pattern}`"));
            }
            BashPatternDecision::Allow { .. } | BashPatternDecision::Unmatched => {}
        }
        extra.pattern_decision = Some(decision);
    }

    // 2. Configurable `GitGuardPolicy` guarding destructive git ops.
    if let GitGuardDecision::Blocked(violation) = config.git_guard.evaluate(&input.command) {
        return Err(SdkError::CapabilityDenied(format!(
            "git guard blocked command: {} ({})",
            violation.reason, violation.suggestion
        )));
    }

    // 3. Codex `apply_patch` heredoc / quoted detection & optional interception.
    let patch_detection = detect_apply_patch(&input.command);
    if patch_detection.is_apply_patch() {
        match config.apply_patch_policy {
            ApplyPatchPolicy::Allow => {}
            ApplyPatchPolicy::InterceptAdvisory => {
                return Err(SdkError::InvalidArgument(
                    "detected Codex-style `apply_patch` shell invocation; use the dedicated structured file edit/patch tool instead"
                        .to_owned(),
                ));
            }
            ApplyPatchPolicy::Reject => {
                return Err(SdkError::CapabilityDenied(
                    "refused `apply_patch` shell invocation under configured apply_patch policy"
                        .to_owned(),
                ));
            }
        }
        extra.apply_patch = Some(patch_detection);
    }

    // 4. Service name & readiness probe validation.
    let service_name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned);
    if let Some(name) = &service_name {
        validate_service_name(name)?;
    }
    let readiness = match &input.ready {
        Some(ready_input) => {
            if service_name.is_none() {
                return Err(SdkError::InvalidArgument(
                    "`ready` probe requires a named service (`name`)".to_owned(),
                ));
            }
            let parsed = ServiceReadinessSpec {
                tcp_port: match ready_input.port {
                    Some(port) => Some(TcpReadinessProbe::new(
                        ready_input
                            .host
                            .clone()
                            .unwrap_or_else(|| "localhost".to_owned()),
                        port,
                    )?),
                    None => None,
                },
                stdout_regex: ready_input.log.as_deref().and_then(|pat| {
                    let trimmed = pat.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                }),
                timeout: Duration::from_millis(
                    ready_input
                        .timeout_ms
                        .unwrap_or(DEFAULT_READINESS_TIMEOUT_MS),
                ),
                poll_interval: Duration::from_millis(DEFAULT_READINESS_POLL_MS),
            };
            let _ = parsed.validate()?;
            Some(parsed)
        }
        None => None,
    };

    // 5. Tool-redirection interceptor (advising dedicated `grep`/`glob`/`read_file`/`edit`).
    match config
        .interceptor
        .evaluate(&input.command, service_name.is_some())
    {
        ToolRedirectDecision::Pass => {}
        ToolRedirectDecision::Advise(matched) => {
            extra.advisories.push(format!(
                "[advisory: {} (prefer `{}`)]",
                matched.message, matched.suggested_tool
            ));
        }
        ToolRedirectDecision::Block(matched) => {
            return Err(SdkError::InvalidArgument(format!(
                "Blocked: {} (use `{}` instead)",
                matched.message, matched.suggested_tool
            )));
        }
    }

    // 6. `git worktree add` clone-first rewrite / suggestion hook.
    let rewrite = config.worktree_rewrite.apply(&input.command);
    let effective_command = if rewrite.changed {
        if let Some(suggestion) = &rewrite.suggestion {
            extra.advisories.push(format!("[{suggestion}]"));
        }
        let cmd = rewrite.effective_command.clone();
        if cmd != input.command {
            let rewritten_analysis = analyze_shell_command(&cmd);
            if rewritten_analysis.is_blocked() {
                return Err(SdkError::CapabilityDenied(format!(
                    "rewritten shell command blocked due to control characters: {}",
                    rewritten_analysis.reasons.join("; ")
                )));
            }
            analysis = rewritten_analysis;
        }
        extra.worktree_rewrite = Some(rewrite);
        cmd
    } else {
        input.command.clone()
    };

    // 7. Sandbox / approval / authority checks (preserving existing hardening!).
    if input.unsandboxed && config.automatic_approval && config.sandbox == ShellSandbox::Workspace {
        return Err(SdkError::CapabilityDenied(
            "calls are approved automatically, so this command cannot leave the sandbox. Only the user can change that, with `shell_sandbox = \"off\"` in the user config.toml."
                .to_owned(),
        ));
    }
    let authority = match default_authority(config) {
        CallAuthority::Sandboxed { .. } if input.unsandboxed => CallAuthority::Unsandboxed,
        CallAuthority::Sandboxed { network } => CallAuthority::Sandboxed {
            network: network || input.network,
        },
        CallAuthority::Unsandboxed => CallAuthority::Unsandboxed,
    };
    if !SANDBOX_AVAILABLE && matches!(authority, CallAuthority::Sandboxed { .. }) {
        return Err(no_sandbox_on_this_system());
    }

    // 8. Interactive PTY validation (fail closed if sandbox is active!).
    let pty_size = if input.pty {
        if service_name.is_some() {
            return Err(SdkError::InvalidArgument(
                "`pty: true` cannot be combined with a named background service in this call"
                    .to_owned(),
            ));
        }
        if matches!(authority, CallAuthority::Sandboxed { .. }) {
            return Err(SdkError::CapabilityDenied(
                "interactive PTY execution cannot run inside the OS sandbox; set `\"unsandboxed\": true` or configure `shell_sandbox = \"off\"`"
                    .to_owned(),
            ));
        }
        Some(input.pty_size()?)
    } else {
        None
    };

    shell_program::check_length(&effective_command).map_err(SdkError::InvalidArgument)?;
    let shell = config.check_shell().map_err(SdkError::NotFound)?;

    Ok(CheckedCommand {
        effective_command,
        analysis,
        authority,
        shell,
        pty_size,
        service_name,
        readiness,
        extra,
    })
}
