//! `ShellTool` (`oms_sdk::Tool`) implementation for bounded, workspace-scoped POSIX shell
//! execution with strict timeouts, bounded stdout/stderr capture, clean environment control,
//! pre-spawn policy guards, optional persistent session state + `direnv` preflight,
//! interactive PTY execution (`pty: true`), live streaming, spill artifacts, and managed
//! background jobs/services (RFC-0001 §4.3, §4.4 Slot 3).

mod checks;
mod config;
mod description;
mod output;
mod spawn;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::capture_output;
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConflictFootprint, LogicalCallId, MountMode,
    RelativeResourcePath, ResourceHandleId, SchedulingClass, SessionId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_platform_fs_safe::WorkspaceBoundary;
use oms_platform_pty::PtySize;
use oms_platform_user::canonicalize;
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use tokio::sync::broadcast;

pub use self::config::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP, MAX_TIMEOUT_MS,
    SHELL_TOOL_ID, ShellExecutionMode, ShellToolConfig,
};
use self::{
    checks::{CheckedCommand, check_command, check_session_replay, default_authority},
    config::ShellInput,
    description::{tool_description, tool_input_schema},
    output::{
        ProcessOutcome, build_background_promoted_output, build_classic_output, build_pty_output,
        build_service_started_output, build_streaming_output, finalize_outcome,
    },
    spawn::{merge_env_overlay, restore_session, spawn_managed_process},
};
use crate::{
    jobs::{ForegroundOrBackground, ManagedProcess, ProcessLaunchSpec, ShellJobController},
    output_sink::{DEFAULT_ARTIFACT_HEAD_BYTES, OutputSinkConfig},
    policy::{GitGuardDecision, WORKSPACE_ROOT_HANDLE, analyze_shell_command},
    pty::{ActivePtySession, PtyControlHandle, PtyExecutionConfig},
    sandbox::unsandboxed_env,
    session::{
        CapturedSessionState, DirenvMode, DirenvPreflight, SessionStateCapture, ShellSessionKey,
        ShellSessionState, ShellSessionStore, StateUpdateReport, apply_direnv_preflight,
        workspace_path::map_workspace_path_error,
    },
    shell_program::{self, ShellInvocation},
};

/// When the capture of a command stops.
#[derive(Debug, Clone, Copy)]
struct CaptureLimits {
    timeout: Duration,
    max_output_bytes: usize,
}

/// Refuse to start a command whose call was cancelled in the meantime.
pub(super) fn check_not_cancelled(ctx: &ToolExecutionContext) -> Result<(), SdkError> {
    if ctx.cancel.is_cancelled() {
        return Err(SdkError::Cancelled(
            "shell command cancelled before execution".into(),
        ));
    }
    Ok(())
}

/// Slot 3 POSIX shell execution tool (`oms_sdk::Tool`).
#[derive(Debug, Clone)]
pub struct ShellTool {
    config: ShellToolConfig,
    sessions: Arc<ShellSessionStore>,
    jobs: Arc<ShellJobController>,
    direnv: Arc<DirenvPreflight>,
    active_ptys: Arc<Mutex<BTreeMap<LogicalCallId, PtyControlHandle>>>,
    pty_started_tx: broadcast::Sender<(LogicalCallId, PtyControlHandle)>,
}

impl ShellTool {
    /// Construct a new [`ShellTool`] with the given [`ShellToolConfig`].
    pub fn new(config: ShellToolConfig) -> Self {
        let jobs = Arc::new(ShellJobController::new(config.job_controller.clone()));
        Self::with_job_controller(config, jobs)
    }

    /// Construct a new [`ShellTool`] sharing an existing [`ShellJobController`]
    /// (for example, shared with [`crate::WaitTool`]).
    pub fn with_job_controller(config: ShellToolConfig, jobs: Arc<ShellJobController>) -> Self {
        let sessions = Arc::new(ShellSessionStore::with_limits(
            &config.workspace_dir,
            config.session_limits,
        ));
        let direnv = Arc::new(DirenvPreflight::new(
            &config.workspace_dir,
            config.direnv.clone(),
        ));
        let (pty_started_tx, _rx) = broadcast::channel(32);
        Self {
            config,
            sessions,
            jobs,
            direnv,
            active_ptys: Arc::new(Mutex::new(BTreeMap::new())),
            pty_started_tx,
        }
    }

    /// Borrow the tool's configuration.
    pub fn config(&self) -> &ShellToolConfig {
        &self.config
    }

    /// Access the persistent shell session store (when `persistent_session` is enabled).
    pub fn session_store(&self) -> &Arc<ShellSessionStore> {
        &self.sessions
    }

    /// Build the [`ShellSessionKey`] used by default calls under this tool's configured sandbox.
    pub fn default_session_key(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> ShellSessionKey {
        ShellSessionKey::new(
            session_id,
            branch_id,
            default_authority(&self.config).sandbox(),
        )
    }

    /// Access the shared [`ShellJobController`] managing background jobs and named services.
    pub fn job_controller(&self) -> &Arc<ShellJobController> {
        &self.jobs
    }

    /// Access the `direnv` `.envrc` preflight loader.
    pub fn direnv_preflight(&self) -> &Arc<DirenvPreflight> {
        &self.direnv
    }

    /// Look up the live [`PtyControlHandle`] for an in-flight `pty: true` invocation by typed
    /// [`LogicalCallId`].
    pub fn active_pty(&self, call_id: LogicalCallId) -> Option<PtyControlHandle> {
        lock_ptys(&self.active_ptys).get(&call_id).cloned()
    }

    /// Subscribe to notifications fired as soon as a `pty: true` invocation spawns its PTY.
    pub fn subscribe_pty_starts(&self) -> broadcast::Receiver<(LogicalCallId, PtyControlHandle)> {
        self.pty_started_tx.subscribe()
    }

    fn resolve_cwd(
        &self,
        working_subdir: Option<&str>,
        session_cwd: Option<&Path>,
    ) -> Result<PathBuf, SdkError> {
        let base = &self.config.workspace_dir;
        if !base.is_dir() {
            return Err(SdkError::InvalidArgument(format!(
                "configured workspace_dir `{}` is not a directory",
                base.display()
            )));
        }
        let abs_base: Cow<'_, Path> = if base.is_absolute() {
            Cow::Borrowed(base.as_path())
        } else {
            Cow::Owned(canonicalize(base).map_err(|error| {
                SdkError::InvalidArgument(format!(
                    "failed canonicalizing workspace_dir `{}`: {error}",
                    base.display()
                ))
            })?)
        };
        let boundary = WorkspaceBoundary::new(&abs_base).map_err(|error| {
            SdkError::InvalidArgument(format!(
                "invalid workspace_dir `{}`: {error}",
                base.display()
            ))
        })?;
        let canon_base = boundary
            .canonical_root()
            .ok_or_else(|| {
                SdkError::InvalidArgument(format!(
                    "configured workspace_dir `{}` does not exist",
                    base.display()
                ))
            })?
            .into_owned();

        match working_subdir {
            None => {
                if let Some(dir) = session_cwd {
                    let contained = boundary.resolve(dir).map_err(|error| {
                        SdkError::CapabilityDenied(format!(
                            "persistent session cwd `{}` escapes workspace_dir: {error}",
                            dir.display()
                        ))
                    })?;
                    let canon_session = canonicalize(&contained.absolute).map_err(|err| {
                        SdkError::CapabilityDenied(format!(
                            "persistent session cwd `{}` is inaccessible: {err}",
                            dir.display()
                        ))
                    })?;
                    return Ok(canon_session);
                }
                Ok(canon_base)
            }
            Some(raw) => {
                let rel = RelativeResourcePath::parse(raw)?;
                if rel.is_root() {
                    return Ok(canon_base);
                }
                let mut rel_path = PathBuf::new();
                for seg in rel.segments() {
                    rel_path.push(seg);
                }
                let contained = boundary.resolve(&rel_path).map_err(|error| {
                    map_workspace_path_error(
                        &error,
                        &format!("working_subdir `{}`", rel.as_str()),
                        SdkError::NotFound,
                    )
                })?;
                let canon_candidate = canonicalize(&contained.absolute).map_err(|error| {
                    SdkError::NotFound(format!(
                        "working_subdir `{}` does not exist within workspace: {error}",
                        rel.as_str()
                    ))
                })?;
                if !canon_candidate.is_dir() {
                    return Err(SdkError::NotFound(format!(
                        "working_subdir `{}` is not a directory within workspace",
                        rel.as_str()
                    )));
                }
                Ok(canon_candidate)
            }
        }
    }

    /// When a command goes on in the background. Never if the host did not enable background jobs,
    /// because then nothing can read or stop such a job.
    fn auto_background_after(&self, input: &ShellInput) -> Option<Duration> {
        if !self.config.enable_background_jobs {
            return None;
        }

        input
            .auto_background_ms
            .map(|ms| Duration::from_millis(ms.min(MAX_TIMEOUT_MS)))
            .or(self.config.auto_background_after)
            .or(self.jobs.config().default_auto_background_after)
    }

    /// Store what a command changed in its session.
    fn save_session(
        &self,
        key: ShellSessionKey,
        state: &mut ShellSessionState,
        captured: &CapturedSessionState,
        base_env: &[(String, String)],
        command: &str,
    ) -> StateUpdateReport {
        let report =
            state.apply_captured_state_str(&captured.raw, &captured.nonce, base_env, command);
        self.sessions.save(key, state.clone());
        report
    }

    fn uses_streaming_pipeline(&self, auto_background_after: Option<Duration>) -> bool {
        auto_background_after.is_some()
            || self.config.scratch_dir.is_some()
            || self.config.output_head_bytes > 0
            || self.config.output_max_columns > 0
            || self.config.stream_progress_chunks
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "classic execution path binds checked command, optional session/direnv state, and limits"
    )]
    async fn run_classic_process(
        &self,
        command_text: &str,
        checked: &CheckedCommand,
        cwd: &Path,
        limits: CaptureLimits,
        extra_env: Option<&[(String, String)]>,
        session_state: Option<&ShellSessionState>,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<
        (
            ProcessOutcome,
            Vec<(String, String)>,
            Option<CapturedSessionState>,
        ),
        SdkError,
    > {
        let CaptureLimits {
            timeout,
            max_output_bytes,
        } = limits;
        let (process, base_env, state_capture) = spawn_managed_process(
            &self.config,
            command_text,
            checked,
            cwd,
            extra_env,
            session_state,
            session_state.is_some(),
            invocation,
            ctx,
        )
        .await?;

        let captured = match process {
            ManagedProcess::Sandboxed { child, sandbox } => {
                let cap = capture_output(child, timeout, max_output_bytes, ctx.cancel.cancelled())
                    .await
                    .map_err(|error| {
                        SdkError::Internal(format!("failed waiting on shell child: {error}"))
                    })?;
                let outcome = finalize_outcome(&cap, max_output_bytes);
                let captured_state = if outcome.cancelled || outcome.timed_out {
                    None
                } else {
                    state_capture.as_ref().and_then(SessionStateCapture::read)
                };
                drop(sandbox);
                drop(state_capture);
                return Ok((outcome, base_env, captured_state));
            }
            ManagedProcess::Unsandboxed { tree } => {
                capture_output(tree, timeout, max_output_bytes, ctx.cancel.cancelled())
                    .await
                    .map_err(|error| {
                        SdkError::Internal(format!("failed waiting on shell child: {error}"))
                    })?
            }
        };
        let outcome = finalize_outcome(&captured, max_output_bytes);
        let captured_state = if outcome.cancelled || outcome.timed_out {
            None
        } else {
            state_capture.as_ref().and_then(SessionStateCapture::read)
        };
        drop(state_capture);
        Ok((outcome, base_env, captured_state))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "interactive PTY run binds size, limits, session/direnv env, and execution context"
    )]
    async fn run_pty_command(
        &self,
        command_text: &str,
        checked: &mut CheckedCommand,
        pty_size: PtySize,
        cwd: &Path,
        limits: CaptureLimits,
        extra_env: Option<&[(String, String)]>,
        mut session: Option<(ShellSessionKey, &mut ShellSessionState)>,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let mut env = unsandboxed_env(&self.config, &checked.shell);
        if let Some(overlay) = extra_env {
            merge_env_overlay(&mut env, overlay);
        }
        let base_env = env.clone();
        let mut state_capture = None;
        if let Some((_, state)) = &session {
            env = state.merge_into_env(&env, false);
            state_capture = Some(SessionStateCapture::unsandboxed_temp()?);
        }
        let wrapped_command = restore_session(
            command_text,
            session.as_ref().map(|(_, state)| &**state),
            state_capture.as_ref(),
        );
        shell_program::check_length(&wrapped_command).map_err(SdkError::InvalidArgument)?;
        let ShellInvocation { args, variable } = ShellInvocation::new(&wrapped_command);
        env.extend(variable.map(|(name, val)| (name.to_owned(), val.to_owned())));
        let args_owned: Vec<String> = args.into_iter().map(ToOwned::to_owned).collect();

        let sink_config = self.build_sink_config(
            limits.max_output_bytes,
            Some(format!("pty-{}", invocation.logical_call_id.as_u64())),
        );
        let pty_cfg = PtyExecutionConfig {
            size: pty_size,
            timeout: limits.timeout,
            input_wait: self.config.pty_input_wait,
            output_sink: sink_config,
            ..PtyExecutionConfig::default()
        };

        check_not_cancelled(ctx)?;
        let session_pty = ActivePtySession::spawn(&checked.shell, &args_owned, cwd, &env, pty_cfg)?;
        let control = session_pty.control();
        let _guard = ActivePtyRegistryGuard::register(
            Arc::clone(&self.active_ptys),
            invocation.logical_call_id,
            control.clone(),
        );
        drop(
            self.pty_started_tx
                .send((invocation.logical_call_id, control)),
        );

        let outcome = session_pty
            .wait_with_progress(ctx.cancel.clone(), Some(&ctx.progress))
            .await?;

        if outcome.cancelled {
            return Err(SdkError::Cancelled(
                "PTY shell command cancelled and terminated".to_owned(),
            ));
        }

        let captured = state_capture
            .as_ref()
            .filter(|_| !outcome.timed_out)
            .and_then(SessionStateCapture::read);
        if let (Some((key, state)), Some(captured)) = (session.as_mut(), captured) {
            let report = self.save_session(*key, state, &captured, &base_env, command_text);
            checked.extra.session_report = Some(report);
        }

        Ok(build_pty_output(
            &outcome,
            &checked.analysis,
            checked.authority,
            session.as_ref().map_or(cwd, |(_, state)| state.cwd()),
            u64::try_from(limits.timeout.as_millis()).unwrap_or(MAX_TIMEOUT_MS),
            limits.max_output_bytes,
            &checked.extra,
        ))
    }

    fn build_sink_config(
        &self,
        max_output_bytes: usize,
        artifact_id: Option<String>,
    ) -> OutputSinkConfig {
        let mut cfg = OutputSinkConfig {
            inline_max_bytes: max_output_bytes,
            head_bytes: self.config.output_head_bytes,
            max_columns: self.config.output_max_columns,
            collapse_carriage_returns: false,
            artifact_max_bytes: self.config.output_artifact_max_bytes,
            artifact_head_bytes: DEFAULT_ARTIFACT_HEAD_BYTES,
            scratch_dir: self.config.scratch_dir.clone(),
            artifact_id,
            redactor: self.config.output_redactor.clone(),
        };
        if cfg.scratch_dir.is_none() || cfg.redactor.is_none() {
            cfg.artifact_max_bytes = 0;
        }
        cfg
    }
}

struct ActivePtyRegistryGuard {
    map: Arc<Mutex<BTreeMap<LogicalCallId, PtyControlHandle>>>,
    call_id: LogicalCallId,
}

impl ActivePtyRegistryGuard {
    fn register(
        map: Arc<Mutex<BTreeMap<LogicalCallId, PtyControlHandle>>>,
        call_id: LogicalCallId,
        handle: PtyControlHandle,
    ) -> Self {
        lock_ptys(&map).insert(call_id, handle);
        Self { map, call_id }
    }
}

impl Drop for ActivePtyRegistryGuard {
    fn drop(&mut self) {
        lock_ptys(&self.map).remove(&self.call_id);
    }
}

fn lock_ptys(
    mutex: &Mutex<BTreeMap<LogicalCallId, PtyControlHandle>>,
) -> MutexGuard<'_, BTreeMap<LogicalCallId, PtyControlHandle>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[async_trait]
impl Tool for ShellTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handles are short, non-empty constants without NUL bytes"
        )]
        let required_capabilities = default_authority(&self.config)
            .capabilities()
            .expect("static handles are valid");

        ToolDescriptor {
            tool_id: SHELL_TOOL_ID.to_owned(),
            description: tool_description(&self.config),
            input_schema_json: tool_input_schema(&self.config),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = ShellInput::parse(arguments)?;
        let cwd_hint = self.resolve_cwd(input.working_subdir.as_deref(), None).ok();
        let checked = check_command(
            &self.config,
            &input,
            cwd_hint
                .as_deref()
                .or(Some(self.config.workspace_dir.as_path())),
        )?;
        Ok(checked.authority.capabilities()?)
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let input = ShellInput::parse(arguments).ok()?;
        let workspace = vec![ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).ok()?];
        let writes = analyze_shell_command(&input.command)
            .derived_capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::FsWrite { .. }));
        let exclusive_lock_keys = if self.config.persistent_session {
            vec!["shell-persistent-session".to_owned()]
        } else {
            Vec::new()
        };
        Some(if writes {
            ConflictFootprint {
                write_resources: workspace,
                exclusive_lock_keys,
                ..ConflictFootprint::default()
            }
        } else {
            ConflictFootprint {
                read_resources: workspace,
                exclusive_lock_keys,
                ..ConflictFootprint::default()
            }
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        check_not_cancelled(&ctx)?;

        let input = ShellInput::parse(&invocation.arguments_json)?;

        // 1. Analyze command risk & apply all policy guards BEFORE spawning any process!
        let cwd_hint = self.resolve_cwd(input.working_subdir.as_deref(), None).ok();
        let mut checked = check_command(
            &self.config,
            &input,
            cwd_hint
                .as_deref()
                .or(Some(self.config.workspace_dir.as_path())),
        )?;
        let authority = checked.authority;
        authority.check_granted(&invocation.granted_capabilities)?;

        // 2. Validate bounded timeout and output cap.
        let timeout_ms = match input.timeout_ms {
            None => self.config.default_timeout_ms,
            Some(0) => {
                return Err(SdkError::InvalidArgument("timeout_ms must be >= 1".into()));
            }
            Some(ms) => ms.min(MAX_TIMEOUT_MS),
        };
        let max_output_bytes = match input.max_output_bytes {
            None => self.config.default_max_output_bytes,
            Some(0) => {
                return Err(SdkError::InvalidArgument(
                    "max_output_bytes must be >= 1".into(),
                ));
            }
            Some(bytes) => bytes.min(MAX_OUTPUT_BYTES_CAP),
        };

        // 3. Load optional persistent shell session state (strictly isolated between sandboxed
        //    and unsandboxed scopes so sandboxed state never replays unsandboxed), resolve
        //    confined `cwd`, and re-evaluate policies against the resolved `cwd` and any
        //    persisted aliases/functions.
        let session_key = ShellSessionKey::new(
            invocation.session_id,
            invocation.branch_id,
            authority.sandbox(),
        );
        let mut session_state = if self.config.persistent_session {
            Some(self.sessions.get_or_create(session_key)?)
        } else {
            None
        };
        let cwd = self.resolve_cwd(
            input.working_subdir.as_deref(),
            session_state.as_ref().map(ShellSessionState::cwd),
        )?;
        if session_state.is_some() {
            if let GitGuardDecision::Blocked(violation) = self
                .config
                .git_guard
                .evaluate(&checked.effective_command, Some(&cwd))
            {
                return Err(SdkError::CapabilityDenied(format!(
                    "git guard blocked command: {} ({})",
                    violation.reason, violation.suggestion
                )));
            }
        }
        if let Some(state) = session_state.as_ref() {
            check_session_replay(&self.config, &mut checked, state, Some(&cwd))?;
        }

        // 4. Optional `direnv` `.envrc` preflight hook.
        let mut command_to_run = checked.effective_command.clone();
        let mut direnv_overlay: Option<Vec<(String, String)>> = None;
        if self.config.direnv.mode == DirenvMode::Auto {
            let preflight_env = self.config.allowed_env.clone();
            let sandboxed = matches!(authority, checks::CallAuthority::Sandboxed { .. });
            if let Some(diff) = self
                .direnv
                .load_for_authority(
                    &cwd,
                    Some(Duration::from_millis(timeout_ms)),
                    &preflight_env,
                    sandboxed,
                    ctx.cancel.cancelled(),
                )
                .await?
            {
                checked.extra.direnv_source = Some(diff.source_file.to_string_lossy().into_owned());
                // Include configured `allowed_env` and session overrides so direnv cannot unset or
                // override configured/session variables, while only overlaying net-new safe keys.
                let mut caller_env = self.config.allowed_env.clone();
                if let Some(state) = session_state.as_ref() {
                    for (key, val) in state.exported_env() {
                        caller_env.push((key.clone(), val.clone()));
                    }
                }
                let (prefixed_cmd, merged_diff_env) =
                    apply_direnv_preflight(&command_to_run, &diff, &caller_env);
                command_to_run = prefixed_cmd;
                let caller_keys: BTreeSet<&str> =
                    caller_env.iter().map(|(key, _)| key.as_str()).collect();
                let overlay_only: Vec<(String, String)> = merged_diff_env
                    .into_iter()
                    .filter(|(key, _)| !caller_keys.contains(key.as_str()))
                    .collect();
                direnv_overlay = Some(overlay_only);
            }
        }

        ctx.progress
            .emit(
                format!("executing shell command (timeout={timeout_ms}ms)"),
                None,
                None,
            )
            .await?;

        let limits = CaptureLimits {
            timeout: Duration::from_millis(timeout_ms),
            max_output_bytes,
        };

        // 5. Route to Named Service / PTY / Streaming+Auto-Background / Classic path.
        if let Some(service_name) = checked.service_name.clone() {
            self.jobs.ensure_service_can_start(
                invocation.session_id,
                invocation.branch_id,
                &service_name,
            )?;
            // Named services do NOT capture foreground session state (avoids wrapping long-lived
            // services in persistence traps or creating leaked state temp files).
            let (process, _base_env, _state_capture) = spawn_managed_process(
                &self.config,
                &command_to_run,
                &checked,
                &cwd,
                direnv_overlay.as_deref(),
                session_state.as_ref(),
                false,
                &invocation,
                &ctx,
            )
            .await?;
            let max_lifetime = input
                .timeout_ms
                .map(|ms| Duration::from_millis(ms.min(MAX_TIMEOUT_MS)));
            let sink_config = self.build_sink_config(max_output_bytes, None);
            let snapshot = self
                .jobs
                .start_named_service(
                    service_name,
                    invocation.session_id,
                    invocation.branch_id,
                    command_to_run,
                    cwd,
                    process,
                    checked.readiness.clone(),
                    max_lifetime,
                    sink_config,
                    ctx.cancel.clone(),
                )
                .await?;
            return Ok(build_service_started_output(
                &snapshot,
                &checked.analysis,
                authority,
                &checked.extra,
            ));
        }

        if let Some(pty_size) = checked.pty_size {
            return self
                .run_pty_command(
                    &command_to_run,
                    &mut checked,
                    pty_size,
                    &cwd,
                    limits,
                    direnv_overlay.as_deref(),
                    session_state.as_mut().map(|state| (session_key, state)),
                    &invocation,
                    &mut ctx,
                )
                .await;
        }

        let auto_bg = self.auto_background_after(&input);
        if self.uses_streaming_pipeline(auto_bg) {
            let (process, base_env, state_capture) = spawn_managed_process(
                &self.config,
                &command_to_run,
                &checked,
                &cwd,
                direnv_overlay.as_deref(),
                session_state.as_ref(),
                session_state.is_some(),
                &invocation,
                &ctx,
            )
            .await?;
            let sink_config = self.build_sink_config(max_output_bytes, None);
            let spec = ProcessLaunchSpec {
                session_id: invocation.session_id,
                branch_id: invocation.branch_id,
                command: command_to_run.clone(),
                cwd: cwd.clone(),
                timeout: limits.timeout,
                auto_background_after: auto_bg,
                sink_config,
                stream_progress: self.config.stream_progress_chunks,
            };
            let result = self
                .jobs
                .run_or_background(
                    process,
                    spec,
                    state_capture,
                    ctx.cancel.clone(),
                    Some(ctx.progress.clone()),
                )
                .await?;

            match result {
                ForegroundOrBackground::Backgrounded(snapshot) => {
                    return Ok(build_background_promoted_output(
                        &snapshot,
                        &checked.analysis,
                        authority,
                        &checked.extra,
                    ));
                }
                ForegroundOrBackground::Completed(outcome) => {
                    if outcome.cancelled {
                        return Err(SdkError::Cancelled(
                            "shell command cancelled and terminated".into(),
                        ));
                    }
                    if let (Some(state), Some(captured)) =
                        (session_state.as_mut(), outcome.captured_state.as_ref())
                    {
                        if !outcome.timed_out {
                            let report = self.save_session(
                                session_key,
                                state,
                                captured,
                                &base_env,
                                &command_to_run,
                            );
                            checked.extra.session_report = Some(report);
                        }
                    }
                    let total_bytes = outcome.stdout_bytes.saturating_add(outcome.stderr_bytes);
                    ctx.progress
                        .emit(
                            format!(
                                "shell command finished (exit={:?}, timed_out={}, truncated={})",
                                outcome.exit_code, outcome.timed_out, outcome.summary.truncated
                            ),
                            Some(total_bytes),
                            None,
                        )
                        .await?;
                    let reported_cwd = session_state
                        .as_ref()
                        .map_or(cwd.as_path(), ShellSessionState::cwd);
                    return Ok(build_streaming_output(
                        &outcome,
                        &checked.analysis,
                        authority,
                        reported_cwd,
                        timeout_ms,
                        max_output_bytes,
                        self.config.automatic_approval,
                        &checked.extra,
                    ));
                }
            }
        }

        // Classic fast path preserving 100% existing behavior for all baseline tests.
        let (outcome, base_env, captured_state) = self
            .run_classic_process(
                &command_to_run,
                &checked,
                &cwd,
                limits,
                direnv_overlay.as_deref(),
                session_state.as_ref(),
                &invocation,
                &mut ctx,
            )
            .await?;

        if outcome.cancelled {
            return Err(SdkError::Cancelled(
                "shell command cancelled and terminated".into(),
            ));
        }

        if let (Some(state), Some(captured)) = (session_state.as_mut(), captured_state.as_ref()) {
            if !outcome.timed_out {
                let report =
                    self.save_session(session_key, state, captured, &base_env, &command_to_run);
                checked.extra.session_report = Some(report);
            }
        }

        let total_bytes = outcome.stdout_bytes.saturating_add(outcome.stderr_bytes);
        ctx.progress
            .emit(
                format!(
                    "shell command finished (exit={:?}, timed_out={}, truncated={})",
                    outcome.exit_code, outcome.timed_out, outcome.truncated
                ),
                Some(total_bytes),
                None,
            )
            .await?;

        let reported_cwd = session_state
            .as_ref()
            .map_or(cwd.as_path(), ShellSessionState::cwd);
        Ok(build_classic_output(
            &outcome,
            &checked.analysis,
            authority,
            reported_cwd,
            timeout_ms,
            max_output_bytes,
            self.config.automatic_approval,
            &checked.extra,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::output::without_cut_character;

    #[test]
    fn a_character_that_the_limit_cut_is_left_out() {
        let text = "a€".as_bytes();
        for (kept, seen_bytes, expected) in [
            (&text[..3], 4, &text[..1]),
            (&text[..4], 9, &text[..4]),
            (&text[..3], 3, &text[..3]),
            (&[b'a', 0xff], 9, &[b'a', 0xff]),
        ] {
            assert_eq!(without_cut_character(kept, seen_bytes), expected);
        }
    }
}
