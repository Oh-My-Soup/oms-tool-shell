//! Pre-spawn command analysis, authority checks, and policy guards for [`super::ShellTool`].

use std::{collections::BTreeSet, path::PathBuf, time::Duration};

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
        ShellCommandAnalysis, ShellRisk, ToolRedirectDecision, WORKSPACE_ROOT_HANDLE,
        analyze_shell_command, detect_apply_patch, detect_blocked_control_chars,
        detect_persistent_session_hijack, extract_inline_aliases,
    },
    sandbox::{SANDBOX_AVAILABLE, ShellSandbox, no_sandbox_on_this_system},
    session::{
        DirenvMode, DirenvTrustPolicy, ShellSessionState, contains_line_continuation,
        is_safe_alias_name, posix_single_quote,
        replay::{expand_session_aliases, validate_and_extract_function},
    },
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

    // 0. Persistent-session integrity guard (`CS-34`): fail closed before spawn if the command
    //    shadows reserved shell builtins / `__oms_*` helpers or disables builtins via `enable -n`.
    if config.persistent_session {
        if let Some(reason) = detect_persistent_session_hijack(&input.command) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused persistent-session command before spawn: {reason}"
            )));
        }
    }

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

    // 5b. In persistent session mode, `shopt -s expand_aliases` is enabled before Call 1 runs,
    //     so aliases defined inline on Call 1 expand on subsequent lines of the same call.
    //     Expand any Call-1 inline aliases and re-check all policy guards fail-closed.
    if config.persistent_session {
        let inline_aliases = extract_inline_aliases(&input.command);
        if !inline_aliases.is_empty() {
            let inline_expanded = expand_session_aliases(&input.command, &inline_aliases)?;
            if inline_expanded != input.command {
                let expanded_analysis = analyze_shell_command(&inline_expanded);
                if expanded_analysis.is_blocked() {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refused inline-alias-expanded shell command due to blocked control characters: {}",
                        expanded_analysis.reasons.join("; ")
                    )));
                }
                merge_shell_analysis(&mut analysis, &expanded_analysis, None);
                if let Some(policy) = &config.pattern_policy {
                    let expanded_decision = policy.evaluate(&inline_expanded, &expanded_analysis);
                    apply_stricter_pattern_decision(&mut analysis, &mut extra, expanded_decision)?;
                }
                if let GitGuardDecision::Blocked(violation) =
                    config.git_guard.evaluate(&inline_expanded)
                {
                    return Err(SdkError::CapabilityDenied(format!(
                        "git guard blocked inline-alias-expanded command: {} ({})",
                        violation.reason, violation.suggestion
                    )));
                }
                let expanded_patch = detect_apply_patch(&inline_expanded);
                if expanded_patch.is_apply_patch() {
                    match config.apply_patch_policy {
                        ApplyPatchPolicy::Allow => {}
                        ApplyPatchPolicy::InterceptAdvisory => {
                            return Err(SdkError::InvalidArgument(
                                "detected Codex-style `apply_patch` inside inline-alias-expanded command; use the dedicated structured file edit/patch tool instead"
                                    .to_owned(),
                            ));
                        }
                        ApplyPatchPolicy::Reject => {
                            return Err(SdkError::CapabilityDenied(
                                "refused `apply_patch` inside inline-alias-expanded command under configured apply_patch policy"
                                    .to_owned(),
                            ));
                        }
                    }
                }
                match config
                    .interceptor
                    .evaluate(&inline_expanded, service_name.is_some())
                {
                    ToolRedirectDecision::Pass => {}
                    ToolRedirectDecision::Advise(matched) => {
                        let note = format!(
                            "[advisory: {} (prefer `{}`)]",
                            matched.message, matched.suggested_tool
                        );
                        if !extra.advisories.contains(&note) {
                            extra.advisories.push(note);
                        }
                    }
                    ToolRedirectDecision::Block(matched) => {
                        return Err(SdkError::InvalidArgument(format!(
                            "Blocked: {} (use `{}` instead)",
                            matched.message, matched.suggested_tool
                        )));
                    }
                }
            }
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
            // Monotonically merge rewritten analysis so prior prompt flags/reasons are never lost!
            merge_shell_analysis(&mut analysis, &rewritten_analysis, Some(&cmd));

            // Re-run persistent-session guard, BashPatternPolicy, GitGuardPolicy, and ApplyPatchPolicy.
            if config.persistent_session {
                if let Some(reason) = detect_persistent_session_hijack(&cmd) {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refused rewritten persistent-session command before spawn: {reason}"
                    )));
                }
            }
            if let Some(policy) = &config.pattern_policy {
                let rewritten_decision = policy.evaluate(&cmd, &rewritten_analysis);
                apply_stricter_pattern_decision(&mut analysis, &mut extra, rewritten_decision)?;
            }
            if let GitGuardDecision::Blocked(violation) = config.git_guard.evaluate(&cmd) {
                return Err(SdkError::CapabilityDenied(format!(
                    "git guard blocked rewritten command: {} ({})",
                    violation.reason, violation.suggestion
                )));
            }
            let rewritten_patch = detect_apply_patch(&cmd);
            if rewritten_patch.is_apply_patch() {
                match config.apply_patch_policy {
                    ApplyPatchPolicy::Allow => {}
                    ApplyPatchPolicy::InterceptAdvisory => {
                        return Err(SdkError::InvalidArgument(
                            "detected Codex-style `apply_patch` shell invocation after rewrite; use the dedicated structured file edit/patch tool instead"
                                .to_owned(),
                        ));
                    }
                    ApplyPatchPolicy::Reject => {
                        return Err(SdkError::CapabilityDenied(
                            "refused `apply_patch` shell invocation after rewrite under configured apply_patch policy"
                                .to_owned(),
                        ));
                    }
                }
            }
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

    // 8. Interactive PTY validation (fail closed whenever sandbox authority is active, across all
    //    platforms including Windows before the platform-availability check).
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

    // 9. TCP readiness probes execute from the host process and require network authority
    //    (in addition to being restricted to loopback targets).
    if readiness
        .as_ref()
        .is_some_and(|spec| spec.tcp_port.is_some())
        && !authority.has_network()
    {
        return Err(SdkError::CapabilityDenied(
            "TCP readiness probes require network access; set `\"network\": true` or use a `log` readiness probe"
                .to_owned(),
        ));
    }

    // 10. External `direnv_program` must never execute unconfined under `ShellSandbox::Workspace`
    //     and cannot be combined with `AllowDigests` (TOCTOU / unpinned `source_up`).
    if config.direnv.mode == DirenvMode::Auto && config.direnv.direnv_program.is_some() {
        match config.direnv.trust_policy {
            DirenvTrustPolicy::AllowDigests(_) => {
                return Err(SdkError::CapabilityDenied(
                    "external direnv_program cannot be combined with AllowDigests because external execution cannot verify pinned file contents without TOCTOU or unpinned source_up imports"
                        .to_owned(),
                ));
            }
            DirenvTrustPolicy::AllowPaths(_)
                if matches!(authority, CallAuthority::Sandboxed { .. }) =>
            {
                return Err(SdkError::CapabilityDenied(
                    "external direnv_program cannot execute unconfined while ShellSandbox::Workspace is active"
                        .to_owned(),
                ));
            }
            DirenvTrustPolicy::DenyAll
            | DirenvTrustPolicy::WorkspaceDeclarativeOnly
            | DirenvTrustPolicy::AllowPaths(_) => {}
        }
    }

    if !SANDBOX_AVAILABLE && matches!(authority, CallAuthority::Sandboxed { .. }) {
        return Err(no_sandbox_on_this_system());
    }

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

/// Re-evaluate all security & policy guards against persisted session aliases and functions that
/// will replay before `checked.effective_command` (fail closed!).
pub(super) fn check_session_replay(
    config: &ShellToolConfig,
    checked: &mut CheckedCommand,
    session: &ShellSessionState,
) -> Result<(), SdkError> {
    if session.aliases().is_empty() && session.functions().is_empty() {
        return Ok(());
    }

    // 1. Validate every persisted alias and function structurally.
    let mut snippets: Vec<String> = Vec::new();
    let mut function_bodies: Vec<(String, String)> = Vec::new();
    for (name, body) in session.aliases() {
        if !is_safe_alias_name(name) || body.contains('\0') {
            return Err(SdkError::CapabilityDenied(format!(
                "refused replaying invalid persisted shell alias `{name}`"
            )));
        }
        if contains_line_continuation(body) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused replaying persisted shell alias `{name}` with backslash-newline continuation"
            )));
        }
        if let Some(desc) = detect_blocked_control_chars(body) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused replaying persisted shell alias `{name}` with blocked control characters: {desc}"
            )));
        }
        snippets.push(format!("alias {name}={}", posix_single_quote(body)));
        snippets.push(body.clone());
    }
    for (name, def) in session.functions() {
        let (valid_def, inner_body) = validate_and_extract_function(name, def).map_err(|err| {
            SdkError::CapabilityDenied(format!(
                "refused replaying invalid persisted shell function `{name}`: {err}"
            ))
        })?;
        snippets.push(valid_def);
        if !inner_body.is_empty() {
            snippets.push(inner_body.clone());
        }
        function_bodies.push((name.clone(), inner_body));
    }

    // 2. Expand persisted aliases at command-head positions so split alias+arg attacks
    //    (e.g. `alias gp='git push'` followed by `gp --force`) are caught!
    let expanded_command = expand_session_aliases(&checked.effective_command, session.aliases())?;
    let inline_aliases = extract_inline_aliases(&checked.effective_command);
    let combined_inline_expanded = if !inline_aliases.is_empty() && !session.aliases().is_empty() {
        let mut merged_aliases = session.aliases().clone();
        merged_aliases.extend(inline_aliases);
        let merged = expand_session_aliases(&checked.effective_command, &merged_aliases)?;
        (merged != expanded_command).then_some(merged)
    } else {
        None
    };
    let mut expanded_function_bodies: Vec<String> = Vec::new();
    if !session.aliases().is_empty() {
        for (_, fn_body) in &function_bodies {
            if !fn_body.is_empty() {
                let expanded_body = expand_session_aliases(fn_body, session.aliases())?;
                if expanded_body != *fn_body {
                    snippets.push(expanded_body.clone());
                    expanded_function_bodies.push(expanded_body);
                }
            }
        }
    }
    let preamble = session.replay_preamble();
    let combined_replay = format!("{preamble}\n{}", checked.effective_command);
    snippets.push(expanded_command.clone());
    if let Some(merged) = &combined_inline_expanded {
        snippets.push(merged.clone());
    }
    snippets.push(combined_replay);

    // 3. Re-run persistent-session integrity guard, built-in security analysis, GitGuardPolicy,
    //    ApplyPatchPolicy, and BashPatternPolicy across every snippet.
    for snippet in [&expanded_command]
        .into_iter()
        .chain(combined_inline_expanded.iter())
        .chain(expanded_function_bodies.iter())
    {
        if let Some(reason) = detect_persistent_session_hijack(snippet) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused persisted session replay before spawn: {reason}"
            )));
        }
    }
    for snippet in &snippets {
        let snippet_analysis = analyze_shell_command(snippet);
        if snippet_analysis.is_blocked() {
            return Err(SdkError::CapabilityDenied(format!(
                "refused persisted session replay due to blocked control characters: {}",
                snippet_analysis.reasons.join("; ")
            )));
        }
        merge_shell_analysis(&mut checked.analysis, &snippet_analysis, None);

        if let GitGuardDecision::Blocked(violation) = config.git_guard.evaluate(snippet) {
            return Err(SdkError::CapabilityDenied(format!(
                "git guard blocked persisted session replay: {} ({})",
                violation.reason, violation.suggestion
            )));
        }

        let patch = detect_apply_patch(snippet);
        if patch.is_apply_patch() {
            match config.apply_patch_policy {
                ApplyPatchPolicy::Allow => {}
                ApplyPatchPolicy::InterceptAdvisory => {
                    return Err(SdkError::InvalidArgument(
                        "detected Codex-style `apply_patch` inside persisted session replay; use the dedicated structured file edit/patch tool instead"
                            .to_owned(),
                    ));
                }
                ApplyPatchPolicy::Reject => {
                    return Err(SdkError::CapabilityDenied(
                        "refused `apply_patch` inside persisted session replay under configured apply_patch policy"
                            .to_owned(),
                    ));
                }
            }
        }

        if let Some(policy) = &config.pattern_policy {
            let decision = policy.evaluate(snippet, &snippet_analysis);
            match decision {
                BashPatternDecision::Deny {
                    rule_pattern,
                    matched_segment,
                } => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "persisted session replay denied by pattern rule `{rule_pattern}` (matched `{matched_segment}`)"
                    )));
                }
                BashPatternDecision::Prompt {
                    rule_pattern,
                    matched_segment,
                } => {
                    apply_stricter_pattern_decision(
                        &mut checked.analysis,
                        &mut checked.extra,
                        BashPatternDecision::Prompt {
                            rule_pattern,
                            matched_segment,
                        },
                    )?;
                }
                BashPatternDecision::Allow { .. } | BashPatternDecision::Unmatched => {}
            }
        }
    }

    // 4. If `effective_command` previously matched a `BashPatternPolicy::Allow` rule, verify
    //    that persisted aliases/functions cannot weaken or sidestep that allowlist.
    if let Some(policy) = &config.pattern_policy {
        if matches!(
            checked.extra.pattern_decision,
            Some(BashPatternDecision::Allow { .. })
        ) {
            let merged_benign = !checked.analysis.is_blocked()
                && checked.analysis.primary_risk == ShellRisk::Benign
                && !checked.analysis.requires_explicit_prompt;
            if merged_benign {
                if expanded_command != checked.effective_command {
                    let expanded_analysis = analyze_shell_command(&expanded_command);
                    let expanded_decision = policy.evaluate(&expanded_command, &expanded_analysis);
                    if !matches!(expanded_decision, BashPatternDecision::Allow { .. }) {
                        apply_stricter_pattern_decision(
                            &mut checked.analysis,
                            &mut checked.extra,
                            expanded_decision,
                        )?;
                    }
                }
                let reachable_functions =
                    collect_reachable_functions(&expanded_command, &function_bodies);
                for fn_idx in reachable_functions {
                    if let Some((_, fn_body)) = function_bodies.get(fn_idx) {
                        if !fn_body.is_empty() {
                            let body_analysis = analyze_shell_command(fn_body);
                            let body_decision = policy.evaluate(fn_body, &body_analysis);
                            if !matches!(body_decision, BashPatternDecision::Allow { .. }) {
                                apply_stricter_pattern_decision(
                                    &mut checked.analysis,
                                    &mut checked.extra,
                                    body_decision,
                                )?;
                            }
                        }
                    }
                }
            } else {
                checked.extra.pattern_decision = Some(BashPatternDecision::Unmatched);
            }
        }
    }

    // 5. Re-run tool-redirection interceptor when alias expansion changed the command AND across
    //    every persisted function body (including alias-expanded bodies) so persisted functions
    //    cannot bypass `ToolRedirectPolicy::Block`.
    if expanded_command != checked.effective_command {
        apply_tool_redirect(config, checked, &expanded_command)?;
    }
    if let Some(merged) = &combined_inline_expanded {
        apply_tool_redirect(config, checked, merged)?;
    }
    for (_, fn_body) in &function_bodies {
        if !fn_body.is_empty() {
            apply_tool_redirect(config, checked, fn_body)?;
        }
    }
    for expanded_body in &expanded_function_bodies {
        apply_tool_redirect(config, checked, expanded_body)?;
    }

    Ok(())
}

fn apply_tool_redirect(
    config: &ShellToolConfig,
    checked: &mut CheckedCommand,
    command: &str,
) -> Result<(), SdkError> {
    match config
        .interceptor
        .evaluate(command, checked.service_name.is_some())
    {
        ToolRedirectDecision::Pass => Ok(()),
        ToolRedirectDecision::Advise(matched) => {
            let note = format!(
                "[advisory: {} (prefer `{}`)]",
                matched.message, matched.suggested_tool
            );
            if !checked.extra.advisories.contains(&note) {
                checked.extra.advisories.push(note);
            }
            Ok(())
        }
        ToolRedirectDecision::Block(matched) => Err(SdkError::InvalidArgument(format!(
            "Blocked: {} (use `{}` instead)",
            matched.message, matched.suggested_tool
        ))),
    }
}

/// Monotonically merge `incoming` analysis into `target` so elevated severities, risks,
/// `requires_explicit_prompt`, and diagnostic reasons are never dropped.
fn merge_shell_analysis(
    target: &mut ShellCommandAnalysis,
    incoming: &ShellCommandAnalysis,
    updated_command: Option<&str>,
) {
    if let Some(cmd) = updated_command {
        cmd.clone_into(&mut target.command);
    }
    target.blocked_control_chars |= incoming.blocked_control_chars;
    target.requires_explicit_prompt |= incoming.requires_explicit_prompt;
    if incoming.severity > target.severity
        || (incoming.severity == target.severity && target.primary_risk == ShellRisk::Benign)
    {
        target.severity = incoming.severity;
        target.primary_risk = incoming.primary_risk.clone();
    }
    for risk in &incoming.risks {
        if *risk != ShellRisk::Benign && !target.risks.contains(risk) {
            if target.risks.len() == 1 && target.risks.first() == Some(&ShellRisk::Benign) {
                target.risks.clear();
            }
            target.risks.push(risk.clone());
        }
    }
    for reason in &incoming.reasons {
        if !target.reasons.contains(reason) {
            target.reasons.push(reason.clone());
        }
    }
    for cap in &incoming.derived_capabilities {
        if !target.derived_capabilities.contains(cap) {
            target.derived_capabilities.push(cap.clone());
        }
    }
    if target.network_program.is_none() {
        target.network_program.clone_from(&incoming.network_program);
    }
}

/// Apply `incoming` [`BashPatternDecision`] monotonically on top of `extra.pattern_decision`:
/// `Deny > Prompt > Unmatched > Allow` (a prior `Prompt` is never weakened).
fn apply_stricter_pattern_decision(
    analysis: &mut ShellCommandAnalysis,
    extra: &mut ExtraOutputContext,
    incoming: BashPatternDecision,
) -> Result<(), SdkError> {
    match incoming {
        BashPatternDecision::Deny {
            rule_pattern,
            matched_segment,
        } => {
            return Err(SdkError::CapabilityDenied(format!(
                "shell command denied by pattern rule `{rule_pattern}` (matched `{matched_segment}`)"
            )));
        }
        BashPatternDecision::Prompt {
            rule_pattern,
            matched_segment,
        } => {
            analysis.requires_explicit_prompt = true;
            let reason = format!("matched pattern prompt rule `{rule_pattern}`");
            if !analysis.reasons.contains(&reason) {
                analysis.reasons.push(reason);
            }
            if !matches!(
                extra.pattern_decision,
                Some(BashPatternDecision::Prompt { .. })
            ) {
                extra.pattern_decision = Some(BashPatternDecision::Prompt {
                    rule_pattern,
                    matched_segment,
                });
            }
        }
        BashPatternDecision::Unmatched => {
            if matches!(
                extra.pattern_decision,
                Some(BashPatternDecision::Allow { .. })
            ) {
                extra.pattern_decision = Some(BashPatternDecision::Unmatched);
            }
        }
        BashPatternDecision::Allow { .. } => {}
    }
    Ok(())
}

/// Shell builtins invoked by the session wrapper preamble and `__oms_capture_state` EXIT trap.
/// Any persisted function shadowing one of these names is treated as reachable during
/// `BashPatternPolicy::Allow` verification as defense in depth.
const WRAPPER_INVOKED_BUILTINS: &[&str] = &[
    "alias", "builtin", "command", "declare", "exit", "export", "printf", "pwd", "shopt", "trap",
    "true", "typeset", "unset",
];

fn collect_reachable_functions(
    expanded_command: &str,
    function_bodies: &[(String, String)],
) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut queue = Vec::new();
    for (idx, (fn_name, _)) in function_bodies.iter().enumerate() {
        let invoked_by_wrapper = WRAPPER_INVOKED_BUILTINS.contains(&fn_name.as_str());
        if (invoked_by_wrapper || command_references_ident(expanded_command, fn_name))
            && visited.insert(idx)
        {
            queue.push(idx);
        }
    }
    let mut cursor = 0usize;
    while let Some(&current_idx) = queue.get(cursor) {
        cursor = cursor.saturating_add(1);
        let Some((_, current_body)) = function_bodies.get(current_idx) else {
            continue;
        };
        for (next_idx, (fn_name, _)) in function_bodies.iter().enumerate() {
            if !visited.contains(&next_idx)
                && command_references_ident(current_body, fn_name)
                && visited.insert(next_idx)
            {
                queue.push(next_idx);
            }
        }
    }
    queue
}

fn command_references_ident(command: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = command.as_bytes();
    let needle = ident.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = command.get(start..).and_then(|tail| tail.find(ident)) {
        let abs = start.saturating_add(rel);
        let end = abs.saturating_add(needle.len());
        let left_ok = abs == 0
            || bytes
                .get(abs.saturating_sub(1))
                .is_none_or(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'));
        let right_ok = bytes
            .get(end)
            .is_none_or(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'));
        if left_ok && right_ok {
            return true;
        }
        start = abs.saturating_add(1);
    }
    false
}
