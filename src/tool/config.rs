//! Configuration and structured input parsing for [`super::ShellTool`].

use std::{fmt, path::PathBuf, sync::Arc, time::Duration};

use oms_confinement::{CHILD_LOCALE, default_search_path};
use oms_platform_pty::PtySize;
use oms_sdk::SdkError;
use serde::Deserialize;

use crate::{
    jobs::JobControllerConfig,
    output_sink::{DEFAULT_ARTIFACT_MAX_BYTES, OutputRedactor},
    policy::{
        ApplyPatchPolicy, BashPatternPolicy, GitGuardPolicy, ToolRedirectPolicy,
        WorktreeRewritePolicy,
    },
    pty::PtyInputWaitConfig,
    sandbox::ShellSandbox,
    session::{DirenvConfig, ShellSessionLimits},
    shell_program,
};

/// Canonical tool identifier advertised by [`super::ShellTool`].
pub const SHELL_TOOL_ID: &str = "shell";

/// Default per-command timeout in milliseconds (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Hard upper bound on per-command timeout in milliseconds (5 minutes).
pub const MAX_TIMEOUT_MS: u64 = 300_000;

/// Default combined stdout+stderr capture budget in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on combined stdout+stderr capture budget in bytes (512 KiB).
pub const MAX_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// How the process of a command is started. [`ShellSandbox`] is the setting that chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellExecutionMode {
    /// Without a sandbox, as with [`ShellSandbox::Off`].
    CleanEnvProcess,
    /// In a sandbox, as with [`ShellSandbox::Workspace`].
    #[default]
    OsConfined,
}

/// Configuration for [`super::ShellTool`].
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each boolean is an independent top-level configuration switch"
)]
pub struct ShellToolConfig {
    /// Authorized workspace root directory where commands execute.
    pub workspace_dir: PathBuf,
    /// Full path of the POSIX shell that runs the commands. `None` stands for `/bin/sh`, and on
    /// Windows for the bash of Git for Windows.
    pub shell_program: Option<PathBuf>,
    /// Default command execution timeout in milliseconds (defaults to 30,000 ms).
    pub default_timeout_ms: u64,
    /// Default bounded output capture limit in bytes (defaults to 64 KiB).
    pub default_max_output_bytes: usize,
    /// Explicit environment variable allowlist passed to spawned shell commands.
    pub allowed_env: Vec<(String, String)>,
    /// Whether commands run in a sandbox (defaults to `ShellSandbox::Workspace`).
    pub sandbox: ShellSandbox,
    /// Whether every sandboxed command has network access without asking (defaults to `false`).
    pub allow_network: bool,
    /// Whether calls are approved without asking the user (defaults to `false`). A call then
    /// cannot leave the sandbox, because nobody would see that it asked to.
    pub automatic_approval: bool,
    /// When `true`, persist `cwd` (strictly confined to `workspace_dir`), exported environment
    /// variables, aliases, and functions across sequential calls per `(SessionId, BranchId, scope)`.
    pub persistent_session: bool,
    /// Explicit bounds applied to persistent shell session state.
    pub session_limits: ShellSessionLimits,
    /// Optional workspace-confined `direnv` `.envrc` preflight configuration.
    pub direnv: DirenvConfig,
    /// Optional ordered glob restriction policy (`deny` / `prompt`).
    pub pattern_policy: Option<BashPatternPolicy>,
    /// Configurable guard protecting against destructive Git commands.
    pub git_guard: GitGuardPolicy,
    /// Configurable interceptor advising or blocking commands that have dedicated tools.
    pub interceptor: ToolRedirectPolicy,
    /// Policy for Codex-style `apply_patch` heredoc/quoted invocations.
    pub apply_patch_policy: ApplyPatchPolicy,
    /// Clone-first rewrite/suggestion policy for `git worktree add`.
    pub worktree_rewrite: WorktreeRewritePolicy,
    /// Expose `name`, `ready`, and `auto_background_ms` in the `shell` schema and allow managed
    /// background jobs/services. Only enable when the host also mounts [`crate::WaitTool`].
    pub enable_background_jobs: bool,
    /// Expose `pty`, `pty_cols`, and `pty_rows` in the `shell` schema and allow interactive PTY
    /// execution. Only enable when the host subscribes to PTY control handles.
    pub enable_pty: bool,
    /// Optional foreground duration after which long-running commands auto-background into
    /// [`crate::ShellJobController`].
    pub auto_background_after: Option<Duration>,
    /// Optional session scratch directory where overflowing output spills to `local://<id>.log`
    /// when [`Self::output_redactor`] is also configured (`CS-55`).
    pub scratch_dir: Option<PathBuf>,
    /// Streaming secret redactor required before overflowing output is spilled to
    /// [`Self::scratch_dir`].
    pub output_redactor: Option<Arc<dyn OutputRedactor>>,
    /// Head retention bytes for [`crate::OutputSink`] middle-elision (`0` disables middle-elision).
    pub output_head_bytes: usize,
    /// Optional per-line column cap in UTF-8 bytes (`0` disables per-line capping).
    pub output_max_columns: usize,
    /// Maximum byte size of spilled `local://<id>.log` artifacts on disk.
    pub output_artifact_max_bytes: usize,
    /// Emit throttled live stdout/stderr chunks through `ToolProgressUpdate`.
    pub stream_progress_chunks: bool,
    /// Input-wait idle detection tuning for `pty: true` executions.
    pub pty_input_wait: PtyInputWaitConfig,
    /// Job controller bounds and defaults.
    pub job_controller: JobControllerConfig,
}

impl fmt::Debug for ShellToolConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShellToolConfig")
            .field("workspace_dir", &self.workspace_dir)
            .field("shell_program", &self.shell_program)
            .field("default_timeout_ms", &self.default_timeout_ms)
            .field("default_max_output_bytes", &self.default_max_output_bytes)
            .field("sandbox", &self.sandbox)
            .field("allow_network", &self.allow_network)
            .field("automatic_approval", &self.automatic_approval)
            .field("persistent_session", &self.persistent_session)
            .field("enable_background_jobs", &self.enable_background_jobs)
            .field("enable_pty", &self.enable_pty)
            .field("auto_background_after", &self.auto_background_after)
            .field("scratch_dir", &self.scratch_dir)
            .field(
                "output_redactor_configured",
                &self.output_redactor.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl ShellToolConfig {
    /// Create a [`ShellToolConfig`] that runs sandboxed commands in `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let workspace_dir = workspace_dir.into();
        let home_str = workspace_dir.to_string_lossy().into_owned();
        Self {
            workspace_dir,
            shell_program: None,
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            default_max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            allowed_env: vec![
                ("PATH".to_owned(), default_search_path()),
                ("HOME".to_owned(), home_str),
                ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
                ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
                ("TERM".to_owned(), "dumb".to_owned()),
            ],
            sandbox: ShellSandbox::default(),
            allow_network: false,
            automatic_approval: false,
            persistent_session: false,
            session_limits: ShellSessionLimits::default(),
            direnv: DirenvConfig::off(),
            pattern_policy: None,
            git_guard: GitGuardPolicy::off(),
            interceptor: ToolRedirectPolicy::off(),
            apply_patch_policy: ApplyPatchPolicy::Allow,
            worktree_rewrite: WorktreeRewritePolicy::off(),
            enable_background_jobs: false,
            enable_pty: false,
            auto_background_after: None,
            scratch_dir: None,
            output_redactor: None,
            output_head_bytes: 0,
            output_max_columns: 0,
            output_artifact_max_bytes: DEFAULT_ARTIFACT_MAX_BYTES,
            stream_progress_chunks: false,
            pty_input_wait: PtyInputWaitConfig::default(),
            job_controller: JobControllerConfig::default(),
        }
    }

    /// Use this POSIX shell instead of the one of the system. The path must be absolute.
    pub fn with_shell_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.shell_program = Some(program.into());
        self
    }

    /// The shell that runs the commands.
    ///
    /// # Errors
    ///
    /// Returns a text for the user that says what to install or to set. Every call fails with it.
    pub fn check_shell(&self) -> Result<PathBuf, String> {
        shell_program::find(self.shell_program.as_deref(), &self.workspace_dir)
    }

    /// Override the default timeout in milliseconds (clamped to `[1, MAX_TIMEOUT_MS]`).
    pub fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = timeout_ms.clamp(1, MAX_TIMEOUT_MS);
        self
    }

    /// Override the default combined output cap in bytes (clamped to `[1, MAX_OUTPUT_BYTES_CAP]`).
    pub fn with_default_max_output_bytes(mut self, max_bytes: usize) -> Self {
        self.default_max_output_bytes = max_bytes.clamp(1, MAX_OUTPUT_BYTES_CAP);
        self
    }

    /// Replace the explicit environment allowlist.
    pub fn with_allowed_env(mut self, env: Vec<(String, String)>) -> Self {
        self.allowed_env = env;
        self
    }

    /// Choose whether commands run in a sandbox.
    pub fn with_sandbox(mut self, sandbox: ShellSandbox) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// State whether calls are approved without asking the user.
    pub fn with_automatic_approval(mut self, automatic: bool) -> Self {
        self.automatic_approval = automatic;
        self
    }

    /// Choose the sandbox by how the process is started. Same as [`Self::with_sandbox`].
    pub fn with_execution_mode(self, mode: ShellExecutionMode) -> Self {
        self.with_sandbox(match mode {
            ShellExecutionMode::CleanEnvProcess => ShellSandbox::Off,
            ShellExecutionMode::OsConfined => ShellSandbox::Workspace,
        })
    }

    /// Enable or disable persistent shell session state (`cwd`, env, aliases, functions).
    pub fn with_persistent_session(mut self, enabled: bool) -> Self {
        self.persistent_session = enabled;
        self
    }

    /// Configure workspace-confined `direnv` `.envrc` preflight loading.
    pub fn with_direnv(mut self, direnv: DirenvConfig) -> Self {
        self.direnv = direnv;
        self
    }

    /// Configure ordered glob restriction pattern rules (`deny` / `prompt`).
    pub fn with_pattern_policy(mut self, policy: BashPatternPolicy) -> Self {
        self.pattern_policy = Some(policy);
        self
    }

    /// Enable or disable managed background jobs and named services (`name`, `ready`,
    /// `auto_background_ms`). Only enable when the host also mounts [`crate::WaitTool`].
    pub const fn with_background_jobs(mut self, enabled: bool) -> Self {
        self.enable_background_jobs = enabled;
        self
    }

    /// Enable or disable interactive PTY execution (`pty`, `pty_cols`, `pty_rows`). Only enable
    /// when the host attaches a PTY controller via [`super::ShellTool::subscribe_pty_starts`].
    pub const fn with_pty(mut self, enabled: bool) -> Self {
        self.enable_pty = enabled;
        self
    }

    /// Configure the destructive Git command guard policy.
    pub fn with_git_guard(mut self, policy: GitGuardPolicy) -> Self {
        self.git_guard = policy;
        self
    }

    /// Configure the dedicated-tool redirection interceptor.
    pub fn with_interceptor(mut self, policy: ToolRedirectPolicy) -> Self {
        self.interceptor = policy;
        self
    }

    /// Configure handling of Codex-style `apply_patch` heredoc/quoted shell invocations.
    pub fn with_apply_patch_policy(mut self, policy: ApplyPatchPolicy) -> Self {
        self.apply_patch_policy = policy;
        self
    }

    /// Configure `git worktree add` clone-first rewrite or suggestion behavior.
    pub fn with_worktree_rewrite(mut self, policy: WorktreeRewritePolicy) -> Self {
        self.worktree_rewrite = policy;
        self
    }

    /// Configure automatic background promotion threshold for long-running commands and enable
    /// background job support.
    pub fn with_auto_background_after(mut self, threshold: Duration) -> Self {
        self.enable_background_jobs = true;
        self.auto_background_after = Some(threshold);
        self.job_controller.default_auto_background_after = Some(threshold);
        self
    }

    /// Configure the session scratch directory for redacted `local://<id>.log` spill artifacts.
    ///
    /// Spill files are only written when [`Self::with_output_redactor`] is also configured.
    pub fn with_scratch_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let path = dir.into();
        self.job_controller.scratch_dir = Some(path.clone());
        self.scratch_dir = Some(path);
        self
    }

    /// Attach the streaming secret redactor required before overflowing output is written to
    /// [`Self::scratch_dir`] (`CS-55`).
    pub fn with_output_redactor(mut self, redactor: Arc<dyn OutputRedactor>) -> Self {
        self.output_redactor = Some(redactor);
        self
    }

    /// Configure middle-elision head budget and optional per-line column cap.
    pub fn with_output_shaping(mut self, head_bytes: usize, max_columns: usize) -> Self {
        self.output_head_bytes = head_bytes;
        self.output_max_columns = max_columns;
        self
    }

    /// Enable or disable live bounded stdout/stderr chunk streaming via `ToolProgress`.
    pub fn with_stream_progress_chunks(mut self, enabled: bool) -> Self {
        self.stream_progress_chunks = enabled;
        self
    }

    /// Configure PTY input-wait idle detection parameters.
    pub fn with_pty_input_wait(mut self, config: PtyInputWaitConfig) -> Self {
        self.pty_input_wait = config;
        self
    }

    /// Configure job controller bounds and defaults.
    pub fn with_job_controller_config(mut self, config: JobControllerConfig) -> Self {
        self.job_controller = config;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServiceReadinessInput {
    #[serde(default)]
    pub(super) port: Option<u16>,
    #[serde(default)]
    pub(super) host: Option<String>,
    #[serde(default)]
    pub(super) log: Option<String>,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ShellInput {
    pub(super) command: String,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) max_output_bytes: Option<usize>,
    #[serde(default)]
    pub(super) working_subdir: Option<String>,
    #[serde(default)]
    pub(super) network: bool,
    #[serde(default)]
    pub(super) unsandboxed: bool,
    #[serde(default)]
    pub(super) pty: bool,
    #[serde(default)]
    pub(super) pty_cols: Option<u16>,
    #[serde(default)]
    pub(super) pty_rows: Option<u16>,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) ready: Option<ServiceReadinessInput>,
    #[serde(default)]
    pub(super) auto_background_ms: Option<u64>,
}

impl ShellInput {
    pub(super) fn parse(arguments: &serde_json::Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid shell tool arguments: {error}"))
        })
    }

    pub(super) fn pty_size(&self) -> Result<PtySize, SdkError> {
        let default = PtySize::default();
        let cols = self.pty_cols.unwrap_or(default.cols);
        let rows = self.pty_rows.unwrap_or(default.rows);
        PtySize::new(cols, rows).map_err(|err| SdkError::InvalidArgument(err.to_string()))
    }
}
