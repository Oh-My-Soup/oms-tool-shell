//! `oms-tool-shell` — POSIX shell tool with command approval/risk analyzer, policy guards,
//! persistent shell session state, optional interactive PTY engine, optional background job
//! controller with readiness probes & redacted spill artifacts, `wait` tool, and standalone
//! Protobuf stdio RPC server for OMS (RFC-0001 §4.3, §4.4 Slot 3, R6).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-spawn [`analyze_shell_command`] refuses non-POSIX control characters (`NUL`, `ESC`,
//!   C0/C1 controls, Unicode bidi overrides) before any process is spawned.
//! - Configurable [`BashPatternPolicy`] (`deny` / `prompt`) and [`GitGuardPolicy`] protect
//!   against denied patterns and destructive Git operations across grouped commands, launchers,
//!   and nested shells.
//! - Optional [`ShellSessionState`] strictly confines `cwd` inside the workspace root via
//!   `WorkspaceBoundary`, isolates sandboxed and unsandboxed session states, bounds total replay
//!   size, and redacts exported environment values in [`std::fmt::Debug`].
//! - Commands run in an OS sandbox by default ([`ShellSandbox`]). A call that needs the network,
//!   interactive PTY, or the whole system must ask for it, and the matching capabilities are what
//!   the user approves.
//! - Clean environment control (`env_clear` + explicit allowlist), bounded output capture with
//!   middle-elision and private redacted `local://<id>.log` spill artifacts, and process-group
//!   termination on timeout/cancel/drop.

#![forbid(unsafe_code)]

pub mod jobs;
pub mod output_sink;
pub mod pipe_streams;
pub mod policy;
pub mod pty;
mod sandbox;
pub mod session;
mod shell_program;
pub mod tool;
pub mod wait_tool;

use std::sync::Arc;

pub use jobs::{
    DEFAULT_PROGRESS_CHUNK_MAX_BYTES, DEFAULT_PROGRESS_THROTTLE_MS, DEFAULT_READINESS_POLL_MS,
    DEFAULT_READINESS_TIMEOUT_MS, JobControllerConfig, JobKind, JobStatus,
    MAX_READINESS_TIMEOUT_MS, ServiceReadinessSpec, ServiceReadinessStatus, ShellJobController,
    ShellJobSnapshot, TcpReadinessProbe, validate_service_name,
};
pub use oms_contracts::HOST_FILESYSTEM_HANDLE;
use oms_contracts::{ContractSlot, TrustClass};
pub use oms_platform_pty::PtySize;
use oms_sdk::{RpcToolServer, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use output_sink::{
    ColumnTruncatedRange, DEFAULT_ARTIFACT_HEAD_BYTES, DEFAULT_ARTIFACT_MAX_BYTES,
    DEFAULT_HEAD_BYTES, DEFAULT_INLINE_MAX_BYTES, MAX_ARTIFACT_BYTES_CAP, OutputArtifactError,
    OutputRedactor, OutputSink, OutputSinkConfig, OutputSummary, spill_artifact_uri,
    validate_artifact_id,
};
pub use pipe_streams::{
    DEFAULT_STREAM_RING_BYTES, MAX_STREAM_RING_BYTES, MAX_STREAMS_PER_JOB, PipeStreamInfo,
    PipeStreamKind, PipeStreamPage, PipeStreams, PipeStreamsSnapshot,
};
pub use policy::{
    ApplyPatchDetection, ApplyPatchPolicy, BashPatternApproval, BashPatternDecision,
    BashPatternPolicy, BashPatternRule, GitGuardDecision, GitGuardMode, GitGuardPolicy,
    GitGuardViolation, GitGuardViolationKind, InterceptorMode, MAX_INTERCEPTOR_RULES,
    MAX_PATTERN_RULES, POSIX_SHELL_PROGRAM_HANDLE, ShellCommandAnalysis, ShellRisk,
    ToolRedirectDecision, ToolRedirectMatch, ToolRedirectPolicy, ToolRedirectRule,
    WORKSPACE_ROOT_HANDLE, WorktreeRewriteMode, WorktreeRewriteOutcome, WorktreeRewritePolicy,
    analyze_shell_command, default_tool_redirect_rules, detect_apply_patch, glob_star_matches,
    rewrite_git_worktree_add,
};
pub use pty::{
    ActivePtySession, DEFAULT_INPUT_WAIT_POLL_MS, DEFAULT_INPUT_WAIT_POLLS,
    DEFAULT_INPUT_WAIT_QUIET_MS, DEFAULT_PTY_EVENT_CHANNEL_CAPACITY, DEFAULT_USER_PRESENT_MS,
    PtyControlHandle, PtyEvent, PtyExecutionConfig, PtyInputWaitConfig, PtyOutputChunk,
    PtyRunOutcome,
};
pub use sandbox::ShellSandbox;
pub use session::{
    DEFAULT_MAX_REPLAY_BYTES, DirenvConfig, DirenvExportDiff, DirenvMode, DirenvPreflight,
    DirenvTrustPolicy, ShellSessionKey, ShellSessionLimits, ShellSessionState, ShellSessionStore,
    StateUpdateReport, apply_direnv_preflight, find_envrc, is_safe_posix_ident,
    parse_declarative_envrc,
};
pub use tool::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP, MAX_TIMEOUT_MS,
    SHELL_TOOL_ID, ShellExecutionMode, ShellTool, ShellToolConfig,
};
pub use wait_tool::{
    RPC_WAIT_MAX_WINDOW_MS, WAIT_CACHE_MARGIN_MS, WAIT_LADDER_RESET_MS, WAIT_SETTLE_WINDOW_MS,
    WAIT_SHORT_MS, WAIT_TOOL_ID, WAIT_TOP_MAX_MS, WAIT_TOP_MIN_MS, WaitAction, WaitTarget,
    WaitTimeoutMode, WaitTool, WaitToolConfig,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-shell";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-shell`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-shell`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`ShellTool`] for `config`.
pub fn build_rpc_server(config: ShellToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(ShellTool::new(config)))
}

/// Build a ready-to-serve [`RpcToolServer`] hosting both [`ShellTool`] (with background job
/// arguments enabled) and [`WaitTool`] (with wait windows clamped below the 60-second `oms-wire`
/// invocation deadline) backed by a shared [`ShellJobController`].
pub fn build_rpc_server_with_wait(
    config: ShellToolConfig,
    wait_config: WaitToolConfig,
) -> RpcToolServer {
    let limits = WireLimits::default();
    let shell_tool = Arc::new(ShellTool::new(config.with_background_jobs(true)));
    let wait_tool = Arc::new(WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        wait_config.clamped_for_rpc(),
    ));
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(shell_tool)
        .with_tool(wait_tool)
}
