//! Data types and process handles for [`super::ShellJobController`].

use std::{io, path::PathBuf, process::ExitStatus, time::Duration};

use oms_confinement::{ConfinedChild, ProcessTree};
use oms_contracts::{BranchId, SessionId, ToolArtifact};
use serde::{Deserialize, Serialize};
use tokio::process::{ChildStderr, ChildStdout};

use super::probes::ServiceReadinessStatus;
use crate::{
    output_sink::{OutputSinkConfig, OutputSummary},
    pipe_streams::{DEFAULT_STREAM_RING_BYTES, PipeStreamsSnapshot},
    sandbox::PreparedSandbox,
    session::CapturedSessionState,
};

/// Default maximum bytes carried in one `ToolProgress` streaming chunk.
pub const DEFAULT_PROGRESS_CHUNK_MAX_BYTES: usize = 4 * 1024;

/// Default minimum interval between live `ToolProgress` chunk updates.
pub const DEFAULT_PROGRESS_THROTTLE_MS: u64 = 100;

/// Explicit limits and defaults for [`super::ShellJobController`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobControllerConfig {
    /// Maximum simultaneously active background jobs/services (`CS-37`).
    pub max_concurrent_jobs: usize,
    /// Maximum completed/terminated jobs retained for inspection and `wait` reporting.
    pub max_retained_completed: usize,
    /// Optional foreground window after which a long-running command auto-backgrounds.
    pub default_auto_background_after: Option<Duration>,
    /// Optional session scratch directory for `local://<id>.log` spill artifacts.
    pub scratch_dir: Option<PathBuf>,
    /// Ring buffer size per stream inside [`crate::PipeStreams`].
    pub stream_ring_bytes: usize,
    /// Maximum bytes emitted per `ToolProgress` streaming chunk.
    pub progress_chunk_max_bytes: usize,
    /// Minimum milliseconds between throttled `ToolProgress` updates.
    pub progress_throttle_ms: u64,
}

impl Default for JobControllerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: 32,
            max_retained_completed: 64,
            default_auto_background_after: None,
            scratch_dir: None,
            stream_ring_bytes: DEFAULT_STREAM_RING_BYTES,
            progress_chunk_max_bytes: DEFAULT_PROGRESS_CHUNK_MAX_BYTES,
            progress_throttle_ms: DEFAULT_PROGRESS_THROTTLE_MS,
        }
    }
}

/// Classification of a managed background job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobKind {
    /// A command promoted from foreground execution after exceeding the foreground window.
    BackgroundCommand,
    /// A named long-lived service started with `name`.
    NamedService { name: String },
}

/// Lifecycle state of a managed background job or service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JobStatus {
    Starting,
    Ready,
    Running,
    Exited { code: Option<i32> },
    TimedOut,
    Cancelled,
    Failed { reason: String },
}

impl JobStatus {
    /// Returns `true` if the job is still running (has not reached a terminal state).
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Ready | Self::Running)
    }

    /// Returns `true` if the job has exited, timed out, been cancelled, or failed.
    pub const fn is_terminal(&self) -> bool {
        !self.is_active()
    }
}

/// Immutable point-in-time snapshot of a job or service managed by [`super::ShellJobController`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellJobSnapshot {
    pub job_id: String,
    pub session_id: SessionId,
    pub branch_id: BranchId,
    pub kind: JobKind,
    pub command: String,
    pub cwd: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub status: JobStatus,
    pub readiness: ServiceReadinessStatus,
    pub streams_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_uri: Option<String>,
    pub output_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_summary: Option<OutputSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ToolArtifact>,
    pub started_at_ms: u64,
    /// Whether a background process still had the output open when the command ended, so that its
    /// later output is missing.
    #[serde(default)]
    pub output_incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<u64>,
    /// Monotonic controller event sequence stamped when this job settles or reaches `Ready`.
    #[serde(default)]
    pub last_event_seq: u64,
}

/// A spawned child process owned by the streaming runner or a background job task.
pub(crate) enum ManagedProcess {
    Sandboxed {
        child: ConfinedChild,
        /// Keeps the sandbox private temporary directory alive for the process lifetime.
        sandbox: Box<PreparedSandbox>,
    },
    Unsandboxed {
        tree: ProcessTree,
    },
}

impl ManagedProcess {
    pub(crate) fn id(&self) -> Option<u32> {
        match self {
            Self::Sandboxed { child, .. } => child.id(),
            Self::Unsandboxed { tree } => tree.id(),
        }
    }

    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            Self::Sandboxed { child, .. } => child.take_stdout(),
            Self::Unsandboxed { tree } => tree.take_stdout(),
        }
    }

    pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
        match self {
            Self::Sandboxed { child, .. } => child.take_stderr(),
            Self::Unsandboxed { tree } => tree.take_stderr(),
        }
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Sandboxed { child, .. } => child.wait().await,
            Self::Unsandboxed { tree } => tree.wait().await,
        }
    }

    pub(crate) async fn kill_and_reap(&mut self) -> io::Result<()> {
        match self {
            Self::Sandboxed { child, .. } => {
                let _ = child.kill_tree().await?;
                Ok(())
            }
            Self::Unsandboxed { tree } => {
                let _ = tree.kill().await?;
                Ok(())
            }
        }
    }
}

/// Completion outcome when a streamed execution finishes in the foreground.
pub(crate) struct StreamingProcessOutcome {
    pub(crate) exit_code: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) cancelled: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) stdout_bytes: u64,
    pub(crate) stderr_bytes: u64,
    pub(crate) output_incomplete: bool,
    pub(crate) summary: OutputSummary,
    pub(crate) artifact: Option<ToolArtifact>,
    pub(crate) streams_snapshot: PipeStreamsSnapshot,
    pub(crate) captured_state: Option<CapturedSessionState>,
}

/// Result of launching a process with optional auto-backgrounding.
pub(crate) enum ForegroundOrBackground {
    Completed(StreamingProcessOutcome),
    Backgrounded(ShellJobSnapshot),
}

/// Snapshot plus internal reporting state returned to [`crate::WaitTool`].
pub(crate) struct WaitJobState {
    pub(crate) snapshot: ShellJobSnapshot,
    pub(crate) instance_id: u64,
    pub(crate) unreported: bool,
}

/// Parameters describing one process execution managed by [`super::ShellJobController`].
pub(crate) struct ProcessLaunchSpec {
    pub(crate) session_id: SessionId,
    pub(crate) branch_id: BranchId,
    pub(crate) command: String,
    pub(crate) cwd: PathBuf,
    pub(crate) timeout: Duration,
    pub(crate) auto_background_after: Option<Duration>,
    pub(crate) sink_config: OutputSinkConfig,
    pub(crate) stream_progress: bool,
}
