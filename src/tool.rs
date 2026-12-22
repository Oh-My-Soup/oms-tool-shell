//! `ShellTool` (`oms_sdk::Tool`) implementation for bounded, workspace-scoped POSIX shell
//! execution with strict timeouts, bounded stdout/stderr capture, clean environment control,
//! and pre-spawn control-character refusal (RFC-0001 §4.3, §4.4 Slot 3).

mod description;

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    CHILD_LOCALE, CaptureEnd, CapturedOutput, StdioConfig, capture_output, default_search_path,
    spawn_clean_env, spawn_confined_with_stdio,
};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, ContractError,
    FsConstraints, HOST_FILESYSTEM_HANDLE, MountMode, RelativeResourcePath, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_platform_user::canonicalize;
use oms_sdk::{SdkError, Tool, ToolExecutionContext, sanitize_terminal_text};
use serde::Deserialize;

use self::description::{COMMAND_ARGUMENT, tool_description};
use crate::{
    policy::{
        POSIX_SHELL_PROGRAM_HANDLE, ShellCommandAnalysis, WORKSPACE_ROOT_HANDLE,
        analyze_shell_command,
    },
    sandbox::{
        SANDBOX_AVAILABLE, ShellSandbox, no_sandbox_on_this_system, prepare_sandbox, sandbox_error,
        unsandboxed_env,
    },
    shell_program::{self, ShellInvocation},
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

/// How the process of a command is started. [`ShellSandbox`] is the setting that chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellExecutionMode {
    /// Without a sandbox, as with [`ShellSandbox::Off`].
    CleanEnvProcess,
    /// In a sandbox, as with [`ShellSandbox::Workspace`].
    #[default]
    OsConfined,
}

/// Configuration for [`ShellTool`].
#[derive(Debug, Clone)]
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
    #[serde(default)]
    network: bool,
    #[serde(default)]
    unsandboxed: bool,
}

impl ShellInput {
    fn parse(arguments: &serde_json::Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid shell tool arguments: {error}"))
        })
    }
}

/// What the command of one call may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallAuthority {
    Sandboxed { network: bool },
    Unsandboxed,
}

impl CallAuthority {
    const fn has_network(self) -> bool {
        match self {
            Self::Sandboxed { network } => network,
            Self::Unsandboxed => true,
        }
    }

    const fn sandbox(self) -> ShellSandbox {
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

    fn capabilities(self) -> Result<Vec<CapabilitySpec>, ContractError> {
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
    fn check_granted(self, granted: &[CapabilitySpec]) -> Result<(), SdkError> {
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

/// A command that may run once it is approved.
struct CheckedCommand {
    analysis: ShellCommandAnalysis,
    authority: CallAuthority,
    /// Full path of the shell that runs it.
    shell: PathBuf,
}

/// When the capture of a command stops.
#[derive(Debug, Clone, Copy)]
struct CaptureLimits {
    timeout: Duration,
    max_output_bytes: usize,
}

/// Refuse to start a command whose call was cancelled in the meantime.
fn check_not_cancelled(ctx: &ToolExecutionContext) -> Result<(), SdkError> {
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

    fn default_authority(&self) -> CallAuthority {
        match self.config.sandbox {
            ShellSandbox::Workspace => CallAuthority::Sandboxed {
                network: self.config.allow_network,
            },
            ShellSandbox::Off => CallAuthority::Unsandboxed,
        }
    }

    /// Analyze the command and decide what it may do. Refuses commands that cannot succeed or must
    /// not run, before the user is asked and before any process starts.
    fn check_command(&self, input: &ShellInput) -> Result<CheckedCommand, SdkError> {
        if input.command.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "shell command must not be empty".into(),
            ));
        }
        let analysis = analyze_shell_command(&input.command);
        if analysis.is_blocked() {
            return Err(SdkError::CapabilityDenied(format!(
                "refused shell command before spawn due to blocked control characters: {}",
                analysis.reasons.join("; ")
            )));
        }

        if input.unsandboxed
            && self.config.automatic_approval
            && self.config.sandbox == ShellSandbox::Workspace
        {
            return Err(SdkError::CapabilityDenied(
                "calls are approved automatically, so this command cannot leave the sandbox. Only the user can change that, with `shell_sandbox = \"off\"` in the user config.toml."
                    .to_owned(),
            ));
        }
        let authority = match self.default_authority() {
            CallAuthority::Sandboxed { .. } if input.unsandboxed => CallAuthority::Unsandboxed,
            CallAuthority::Sandboxed { network } => CallAuthority::Sandboxed {
                network: network || input.network,
            },
            CallAuthority::Unsandboxed => CallAuthority::Unsandboxed,
        };
        if !SANDBOX_AVAILABLE && matches!(authority, CallAuthority::Sandboxed { .. }) {
            return Err(no_sandbox_on_this_system());
        }
        shell_program::check_length(&input.command).map_err(SdkError::InvalidArgument)?;
        let shell = self.config.check_shell().map_err(SdkError::NotFound)?;
        Ok(CheckedCommand {
            analysis,
            authority,
            shell,
        })
    }

    fn resolve_cwd(&self, working_subdir: Option<&str>) -> Result<PathBuf, SdkError> {
        let base = &self.config.workspace_dir;
        if !base.is_dir() {
            return Err(SdkError::InvalidArgument(format!(
                "configured workspace_dir `{}` is not a directory",
                base.display()
            )));
        }
        let canon_base = canonicalize(base).map_err(|error| {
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
                let meta = std::fs::symlink_metadata(&candidate).map_err(|error| {
                    SdkError::NotFound(format!(
                        "working_subdir `{}` does not exist within workspace: {error}",
                        rel.as_str()
                    ))
                })?;
                let canon_candidate = canonicalize(&candidate).map_err(|error| {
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
        input: &ShellInput,
        checked: &CheckedCommand,
        cwd: &Path,
        limits: CaptureLimits,
        invocation: &ToolInvocation,
        ctx: &mut ToolExecutionContext,
    ) -> Result<ProcessOutcome, SdkError> {
        let CaptureLimits {
            timeout,
            max_output_bytes,
        } = limits;
        let ShellInvocation { args, variable } = ShellInvocation::new(&input.command);
        let streams = StdioConfig::NullStdinPipedOutputs;
        let captured = match checked.authority {
            CallAuthority::Sandboxed { network } => {
                let domain = format!(
                    "oms-tool-shell:session-{}:branch-{}",
                    invocation.session_id.as_u64(),
                    invocation.branch_id.as_u64()
                );
                // Keeps the private directory until the command and its processes have ended.
                let sandbox =
                    prepare_sandbox(&self.config, &checked.shell, cwd, domain, network).await?;
                check_not_cancelled(ctx)?;
                let child = spawn_confined_with_stdio(&sandbox.policy, args, streams)
                    .map_err(|error| sandbox_error(&error))?;
                capture_output(child, timeout, max_output_bytes, ctx.cancel.cancelled()).await
            }
            CallAuthority::Unsandboxed => {
                check_not_cancelled(ctx)?;
                let mut env = unsandboxed_env(&self.config, &checked.shell);
                env.extend(variable.map(|(name, command)| (name.to_owned(), command.to_owned())));
                let child = spawn_clean_env(&checked.shell, args, Some(cwd), &env, streams)
                    .map_err(|error| {
                        SdkError::Internal(format!("failed to spawn shell command: {error}"))
                    })?;
                capture_output(child, timeout, max_output_bytes, ctx.cancel.cancelled()).await
            }
        }
        .map_err(|error| SdkError::Internal(format!("failed waiting on shell child: {error}")))?;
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

/// The kept part of a stream without a character that the output limit cut in two.
fn without_cut_character(kept: &[u8], seen_bytes: u64) -> &[u8] {
    let is_cut = u64::try_from(kept.len()).is_ok_and(|kept| kept < seen_bytes);
    let rest = kept
        .utf8_chunks()
        .last()
        .map_or(&[][..], |chunk| chunk.invalid());
    let is_unfinished = str::from_utf8(rest).is_err_and(|error| error.error_len().is_none());
    if is_cut && is_unfinished {
        kept.strip_suffix(rest).unwrap_or(kept)
    } else {
        kept
    }
}

/// Remove terminal control sequences from program output. A carriage return that redraws a line,
/// as in a progress display, becomes a line break so that the texts stay apart.
fn plain_text(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    if text.contains('\r') {
        sanitize_terminal_text(&text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        sanitize_terminal_text(&text)
    }
}

/// Texts in the output of a failed command that can come from the limits of the sandbox.
const SANDBOX_ERROR_TEXTS: &[&str] = &[
    "Permission denied",
    "permission denied",
    "Operation not permitted",
    "EACCES",
    "EPERM",
    "Could not resolve",
    "Couldn't resolve",
    "name resolution",
    "ENOTFOUND",
    "EAI_AGAIN",
];

/// Explain the sandbox after a failure that it may have caused.
fn sandbox_hint(
    outcome: &ProcessOutcome,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    automatic_approval: bool,
) -> Option<String> {
    let CallAuthority::Sandboxed { network } = authority else {
        return None;
    };
    let failed = outcome.exit_code != Some(0) && !outcome.timed_out;
    let may_be_sandbox = (analysis.network_program.is_some() && !network)
        || SANDBOX_ERROR_TEXTS
            .iter()
            .any(|text| outcome.stderr.contains(text) || outcome.stdout.contains(text));
    if !failed || !may_be_sandbox {
        return None;
    }
    let no_network = if network { "" } else { "it has no network, " };
    let advice = match (network, automatic_approval) {
        (false, false) => {
            " If the command needs more, set \"network\": true or \"unsandboxed\": true."
        }
        (false, true) => " If the command needs the network, set \"network\": true.",
        (true, false) => " If the command needs more, set \"unsandboxed\": true.",
        (true, true) => "",
    };
    Some(format!(
        "[the sandbox may have caused this error: {no_network}only the workspace and TMPDIR are writable, and other files of the user are hidden.{advice}]"
    ))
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
        stdout: plain_text(without_cut_character(
            &captured.stdout,
            captured.stdout_seen_bytes,
        )),
        stderr: plain_text(without_cut_character(
            &captured.stderr,
            captured.stderr_seen_bytes,
        )),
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
    authority: CallAuthority,
    cwd: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
    automatic_approval: bool,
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
        rendered.push_str(match authority {
            CallAuthority::Sandboxed { .. } => {
                "[output may be incomplete: a background process was still running and was stopped]"
            }
            CallAuthority::Unsandboxed => {
                "[output may be incomplete: a background process was still running]"
            }
        });
    }
    if let Some(hint) = sandbox_hint(outcome, analysis, authority, automatic_approval) {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(&hint);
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
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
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
            reason = "the handles are short, non-empty constants without NUL bytes"
        )]
        let required_capabilities = self
            .default_authority()
            .capabilities()
            .expect("static handles are valid");

        ToolDescriptor {
            tool_id: SHELL_TOOL_ID.to_owned(),
            description: tool_description(&self.config),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": {
                        "type": "string",
                        "minLength": 1,
                        "description": COMMAND_ARGUMENT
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
                    },
                    "network": {
                        "type": "boolean",
                        "description": "Set to true only if the command needs the network. It is part of what is approved. No effect if the sandbox is off."
                    },
                    "unsandboxed": {
                        "type": "boolean",
                        "description": "Set to true only if the command cannot work in the sandbox. It then runs with all rights of the user, who is asked to approve it. Refused if calls are approved automatically. No effect if the sandbox is off."
                    }
                },
                "required": ["command"]
            }),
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
        let checked = self.check_command(&ShellInput::parse(arguments)?)?;
        Ok(checked.authority.capabilities()?)
    }

    /// A command that is known to write files waits for earlier commands of the batch, and later
    /// ones wait for it. All others run side by side, so that several builds or searches do not
    /// queue up.
    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let input = ShellInput::parse(arguments).ok()?;
        let workspace = vec![ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).ok()?];
        let writes = analyze_shell_command(&input.command)
            .derived_capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::FsWrite { .. }));
        Some(if writes {
            ConflictFootprint {
                write_resources: workspace,
                ..ConflictFootprint::default()
            }
        } else {
            ConflictFootprint {
                read_resources: workspace,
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

        // 1. Analyze command risk BEFORE spawning any process!
        let checked = self.check_command(&input)?;
        let authority = checked.authority;
        authority.check_granted(&invocation.granted_capabilities)?;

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
                &input,
                &checked,
                &cwd,
                CaptureLimits {
                    timeout: Duration::from_millis(timeout_ms),
                    max_output_bytes,
                },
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
            &checked.analysis,
            authority,
            &cwd,
            timeout_ms,
            max_output_bytes,
            self.config.automatic_approval,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_character_that_the_limit_cut_is_left_out() {
        let text = "a€".as_bytes();
        for (kept, seen_bytes, expected) in [
            (&text[..3], 4, &text[..1]),
            (&text[..4], 9, &text[..4]),
            // The program itself wrote half a character, or bytes that are no text.
            (&text[..3], 3, &text[..3]),
            (&[b'a', 0xff], 9, &[b'a', 0xff]),
        ] {
            assert_eq!(without_cut_character(kept, seen_bytes), expected);
        }
    }
}
