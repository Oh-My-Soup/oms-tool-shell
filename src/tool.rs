//! `ShellTool` (`oms_sdk::Tool`) implementation for bounded, workspace-scoped POSIX shell
//! execution with strict timeouts, bounded stdout/stderr capture, clean environment control,
//! and pre-spawn control-character refusal (RFC-0001 §4.3, §4.4 Slot 3).

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    CaptureEnd, CapturedOutput, ConfinementPolicy, StdioConfig, capture_output, spawn_clean_env,
    spawn_confined_with_stdio,
};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, RelativeResourcePath,
    ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;

use crate::policy::{
    POSIX_SHELL_PROGRAM_HANDLE, ShellCommandAnalysis, WORKSPACE_ROOT_HANDLE, analyze_shell_command,
};

/// Canonical tool identifier advertised by [`ShellTool`].
pub const SHELL_TOOL_ID: &str = "shell";

/// Default per-command timeout in milliseconds (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Hard upper bound on per-command timeout in milliseconds (5 minutes).
pub const MAX_TIMEOUT_MS: u64 = 300_000;

/// Default combined stdout+stderr capture budget in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on combined stdout+stderr capture budget in bytes (512 KiB).
pub const MAX_OUTPUT_BYTES_CAP: usize = 512 * 1024;

/// Execution backend mode for [`ShellTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellExecutionMode {
    /// Clean-environment workspace-scoped process, started with `oms_confinement::spawn_clean_env`.
    /// Allows executing standard workspace tools (e.g. `ls`, `cat`, `git`, `sleep`) inside `workspace_dir`.
    /// The shell leads its own process group, which is killed on timeout, on cancellation and when
    /// the call is dropped. After a normal exit, background processes keep running. A command that
    /// prompts on `/dev/tty`, such as `sudo`, stops until the timeout.
    #[default]
    CleanEnvProcess,
    /// Fail-closed Linux OS confinement via `oms_confinement::spawn_confined_with_stdio`
    /// with process-group `kill_tree()` cleanup and read-write access strictly scoped to `workspace_dir`.
    OsConfined,
}

/// Configuration for [`ShellTool`].
#[derive(Debug, Clone)]
pub struct ShellToolConfig {
    /// Authorized workspace root directory where commands execute.
    pub workspace_dir: PathBuf,
    /// POSIX shell binary used to run `-c <command>` (defaults to `/bin/sh`).
    pub shell_program: PathBuf,
    /// Default command execution timeout in milliseconds (defaults to 30,000 ms).
    pub default_timeout_ms: u64,
    /// Default bounded output capture limit in bytes (defaults to 64 KiB).
    pub default_max_output_bytes: usize,
    /// Explicit environment variable allowlist passed to spawned shell commands.
    pub allowed_env: Vec<(String, String)>,
    /// Execution backend mode (`CleanEnvProcess` or `OsConfined`).
    pub execution_mode: ShellExecutionMode,
    /// Whether OS-confined mode allows network access (defaults to `false`).
    pub allow_network: bool,
}

impl ShellToolConfig {
    /// Create a clean-environment [`ShellToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let workspace_dir = workspace_dir.into();
        let home_str = workspace_dir.to_string_lossy().into_owned();
        Self {
            workspace_dir,
            shell_program: PathBuf::from("/bin/sh"),
            default_timeout_ms: DEFAULT_TIMEOUT_MS,
            default_max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            allowed_env: vec![
                ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
                ("HOME".to_owned(), home_str),
                ("LANG".to_owned(), "C.UTF-8".to_owned()),
                ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
                ("TERM".to_owned(), "dumb".to_owned()),
            ],
            execution_mode: ShellExecutionMode::CleanEnvProcess,
            allow_network: false,
        }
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

    /// Configure the execution backend mode (`CleanEnvProcess` or `OsConfined`).
    pub fn with_execution_mode(mut self, mode: ShellExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellInput {
    command: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
    #[serde(default)]
    working_subdir: Option<String>,
}

/// Slot 3 POSIX shell execution tool (`oms_sdk::Tool`).
#[derive(Debug, Clone)]
pub struct ShellTool {
    config: ShellToolConfig,
}

impl ShellTool {
    /// Construct a new [`ShellTool`] with the given [`ShellToolConfig`].
    pub fn new(config: ShellToolConfig) -> Self {
        Self { config }
    }

    /// Borrow the tool's configuration.
    pub fn config(&self) -> &ShellToolConfig {
        &self.config
    }

    fn resolve_cwd(&self, working_subdir: Option<&str>) -> Result<PathBuf, SdkError> {
        let base = &self.config.workspace_dir;
        if !base.is_dir() {
            return Err(SdkError::InvalidArgument(format!(
                "configured workspace_dir `{}` is not a directory",
                base.display()
            )));
        }
        let canon_base = std::fs::canonicalize(base).map_err(|error| {
            SdkError::InvalidArgument(format!(
                "failed canonicalizing workspace_dir `{}`: {error}",
                base.display()
            ))
        })?;
        match working_subdir {
            None => Ok(canon_base),
            Some(raw) => {
                let rel = RelativeResourcePath::parse(raw)?;
                if rel.is_root() {
                    return Ok(canon_base);
                }
                let mut candidate = base.clone();
                for seg in rel.segments() {
                    candidate.push(seg);
                }
                let meta = std::fs::symlink_metadata(&candidate).map_err(|_| {
                    SdkError::NotFound(format!(
                        "working_subdir `{}` does not exist within workspace",
                        rel.as_str()
                    ))
                })?;
                let canon_candidate = std::fs::canonicalize(&candidate).map_err(|error| {
                    if meta.file_type().is_symlink() {
                        SdkError::CapabilityDenied(format!(
                            "working_subdir `{}` is an unresolvable or escaping symlink: {error}",
                            rel.as_str()
                        ))
                    } else {
                        SdkError::NotFound(format!(
                            "working_subdir `{}` does not exist within workspace: {error}",
                            rel.as_str()
                        ))
                    }
                })?;
                if !canon_candidate.starts_with(&canon_base) {
                    return Err(SdkError::CapabilityDenied(format!(
                        "working_subdir `{}` escapes workspace_dir via symlink",
                        rel.as_str()
                    )));
                }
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

    async fn run_process(
        &self,
        command: &str,
        cwd: &Path,
        timeout: Duration,
        max_output_bytes: usize,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ProcessOutcome, SdkError> {
        match self.config.execution_mode {
            ShellExecutionMode::CleanEnvProcess => {
                self.run_clean_env(command, cwd, timeout, max_output_bytes, ctx)
                    .await
            }
            ShellExecutionMode::OsConfined => {
                self.run_os_confined(command, cwd, timeout, max_output_bytes, invocation, ctx)
                    .await
            }
        }
    }

    async fn run_clean_env(
        &self,
        command: &str,
        cwd: &Path,
        timeout: Duration,
        max_output_bytes: usize,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ProcessOutcome, SdkError> {
        let child = spawn_clean_env(
            &self.config.shell_program,
            ["-c", command],
            Some(cwd),
            &self.config.allowed_env,
            StdioConfig::NullStdinPipedOutputs,
        )
        .map_err(|error| SdkError::Internal(format!("failed to spawn shell command: {error}")))?;
        let captured = capture_output(child, timeout, max_output_bytes, ctx.cancel.cancelled())
            .await
            .map_err(|error| {
                SdkError::Internal(format!("failed waiting on shell child: {error}"))
            })?;
        Ok(finalize_outcome(&captured))
    }

    async fn run_os_confined(
        &self,
        command: &str,
        cwd: &Path,
        timeout: Duration,
        max_output_bytes: usize,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ProcessOutcome, SdkError> {
        let domain = format!(
            "oms-tool-shell:session-{}:branch-{}",
            invocation.session_id.as_u64(),
            invocation.branch_id.as_u64()
        );
        let policy = ConfinementPolicy::new(&self.config.shell_program, domain)
            .with_read_write_path(&self.config.workspace_dir)
            .with_working_dir(cwd)
            .with_allowed_env(self.config.allowed_env.clone())
            .with_allow_network(self.config.allow_network)
            .with_allow_subprocess(true);

        let child =
            spawn_confined_with_stdio(&policy, ["-c", command], StdioConfig::NullStdinPipedOutputs)
                .map_err(|error| {
                    SdkError::CapabilityDenied(format!("confinement spawn failed: {error}"))
                })?;
        let captured = capture_output(child, timeout, max_output_bytes, ctx.cancel.cancelled())
            .await
            .map_err(|error| {
                SdkError::Internal(format!("failed waiting on confined shell: {error}"))
            })?;
        Ok(finalize_outcome(&captured))
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is reported as its own result field"
)]
struct ProcessOutcome {
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    stdout: String,
    stderr: String,
    stdout_bytes: u64,
    stderr_bytes: u64,
    truncated: bool,
    /// A background process still held the output open when collection stopped.
    output_incomplete: bool,
}

fn finalize_outcome(captured: &CapturedOutput) -> ProcessOutcome {
    let (exit_code, timed_out, cancelled, output_incomplete) = match captured.end {
        CaptureEnd::Exited {
            status,
            output_incomplete,
        } => (status.code(), false, false, output_incomplete),
        CaptureEnd::TimedOut => (None, true, false, false),
        CaptureEnd::Cancelled => (None, false, true, false),
    };
    ProcessOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout: String::from_utf8_lossy(&captured.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
        stdout_bytes: captured.stdout_seen_bytes,
        stderr_bytes: captured.stderr_seen_bytes,
        truncated: captured.truncated,
        output_incomplete,
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
fn build_output(
    outcome: &ProcessOutcome,
    analysis: &ShellCommandAnalysis,
    cwd: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> ToolOutput {
    let mut rendered = String::new();
    if !outcome.stdout.is_empty() {
        rendered.push_str(&outcome.stdout);
    }
    if !outcome.stderr.is_empty() {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str("[stderr]\n");
        rendered.push_str(&outcome.stderr);
    }
    if outcome.timed_out {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(
            rendered,
            "[command timed out after {timeout_ms}ms and was terminated]"
        );
    }
    if outcome.truncated {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(rendered, "[output truncated to {max_output_bytes} bytes]");
    }
    let is_error = outcome.timed_out || outcome.exit_code != Some(0);
    if rendered.is_empty() && is_error {
        rendered = format!("shell command exited with code {:?}", outcome.exit_code);
    }
    if outcome.output_incomplete {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str("[output may be incomplete: a background process was still running]");
    }

    let details_json = serde_json::json!({
        "exit_code": outcome.exit_code,
        "timed_out": outcome.timed_out,
        "truncated": outcome.truncated,
        "output_incomplete": outcome.output_incomplete,
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "stdout_bytes": outcome.stdout_bytes,
        "stderr_bytes": outcome.stderr_bytes,
        "max_output_bytes": max_output_bytes,
        "timeout_ms": timeout_ms,
        "cwd": cwd.to_string_lossy(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
    });

    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error,
        artifacts: Vec::new(),
    }
}

#[async_trait]
impl Tool for ShellTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the constant is a short, non-empty handle without NUL bytes"
        )]
        let shell_handle =
            ResourceHandleId::new(POSIX_SHELL_PROGRAM_HANDLE).expect("static handle valid");
        #[expect(
            clippy::expect_used,
            reason = "the constant is a short, non-empty handle without NUL bytes"
        )]
        let root_handle =
            ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle valid");

        ToolDescriptor {
            tool_id: SHELL_TOOL_ID.to_owned(),
            description: "Execute a POSIX shell command inside the configured workspace directory with command risk analysis, bounded output capture, and strict timeout termination."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": {
                        "type": "string",
                        "minLength": 1,
                        "description": "POSIX shell command line to execute via /bin/sh -c."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TIMEOUT_MS,
                        "description": "Optional execution timeout in milliseconds (default 30000, max 300000)."
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_OUTPUT_BYTES_CAP,
                        "description": "Optional combined stdout/stderr capture cap in bytes (default 65536, max 524288)."
                    },
                    "working_subdir": {
                        "type": "string",
                        "description": "Optional relative subdirectory beneath the workspace root."
                    }
                },
                "required": ["command"]
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![shell_handle],
                    allow_network: self.config.allow_network,
                },
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(16 * 1024 * 1024),
                },
            ],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "shell command cancelled before execution".into(),
            ));
        }

        let input: ShellInput =
            serde_json::from_value(invocation.arguments_json.clone()).map_err(|error| {
                SdkError::InvalidArgument(format!("invalid shell tool arguments: {error}"))
            })?;

        if input.command.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "shell command must not be empty".into(),
            ));
        }

        // 1. Analyze command risk BEFORE spawning any process!
        let analysis = analyze_shell_command(&input.command);
        if analysis.is_blocked() {
            return Err(SdkError::CapabilityDenied(format!(
                "refused shell command before spawn due to blocked control characters: {}",
                analysis.reasons.join("; ")
            )));
        }

        // 2. Validate bounded timeout, output cap, and optional relative subdir.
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
        let cwd = self.resolve_cwd(input.working_subdir.as_deref())?;

        ctx.progress
            .emit(
                format!("executing shell command (timeout={timeout_ms}ms)"),
                None,
                None,
            )
            .await?;

        let outcome = self
            .run_process(
                &input.command,
                &cwd,
                Duration::from_millis(timeout_ms),
                max_output_bytes,
                &invocation,
                &mut ctx,
            )
            .await?;

        if outcome.cancelled {
            return Err(SdkError::Cancelled(
                "shell command cancelled and terminated".into(),
            ));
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

        Ok(build_output(
            &outcome,
            &analysis,
            &cwd,
            timeout_ms,
            max_output_bytes,
        ))
    }
}
