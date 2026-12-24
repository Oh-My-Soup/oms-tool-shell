//! Background shell job controller: auto-backgrounding, named services with readiness probes,
//! live bounded stdout/stderr streaming (`ToolProgress` compatible), spill artifacts
//! (`OutputSink`), and `PipeStreams` (`proc://<id>/streams`) snapshots.

pub mod probes;
mod runner;

use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use oms_confinement::{ConfinedChild, ProcessTree};
use oms_contracts::{BranchId, SessionId, ToolArtifact};
use oms_sdk::{CancelSignal, ProgressReporter, SdkError};
use serde::{Deserialize, Serialize};
use tokio::{
    process::{ChildStderr, ChildStdout},
    sync::{Notify, mpsc, watch},
};

pub use self::probes::{
    DEFAULT_READINESS_POLL_MS, DEFAULT_READINESS_TIMEOUT_MS, MAX_READINESS_TIMEOUT_MS,
    ServiceReadinessSpec, ServiceReadinessStatus, TcpReadinessProbe, probe_tcp_once,
    validate_service_name,
};
use self::runner::{
    StreamBuffers, StreamChunkMsg, StreamHandles, StreamOrigin, abort_readers,
    drain_remaining_chunks, emit_throttled_progress, spawn_named_service_task,
    spawn_promoted_background_task, spawn_stream_reader, wait_readers,
};
use crate::{
    output_sink::{OutputSinkConfig, OutputSummary},
    pipe_streams::{DEFAULT_STREAM_RING_BYTES, PipeStreamKind, PipeStreams, PipeStreamsSnapshot},
    sandbox::PreparedSandbox,
};

/// Default maximum bytes carried in one `ToolProgress` streaming chunk.
pub const DEFAULT_PROGRESS_CHUNK_MAX_BYTES: usize = 4 * 1024;

/// Default minimum interval between live `ToolProgress` chunk updates.
pub const DEFAULT_PROGRESS_THROTTLE_MS: u64 = 100;

/// Explicit limits and defaults for [`ShellJobController`].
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
    /// Ring buffer size per stream inside [`PipeStreams`].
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

/// Immutable point-in-time snapshot of a job or service managed by [`ShellJobController`].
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<u64>,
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
}

/// Result of launching a process with optional auto-backgrounding.
pub(crate) enum ForegroundOrBackground {
    Completed(StreamingProcessOutcome),
    Backgrounded(ShellJobSnapshot),
}

/// Parameters describing one process execution managed by [`ShellJobController`].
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

struct JobRecord {
    snapshot: ShellJobSnapshot,
    streams: PipeStreams,
    cancel_tx: Option<watch::Sender<bool>>,
    sink_preview: Arc<Mutex<String>>,
    readiness_notify: Arc<Notify>,
}

/// Controller for background shell jobs, named services, live streaming, and `proc://<id>/streams`.
pub struct ShellJobController {
    config: JobControllerConfig,
    next_job_seq: AtomicU64,
    jobs: Mutex<BTreeMap<String, JobRecord>>,
    change_tx: watch::Sender<u64>,
}

impl std::fmt::Debug for ShellJobController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = lock_jobs(&self.jobs).len();
        formatter
            .debug_struct("ShellJobController")
            .field("config", &self.config)
            .field("tracked_jobs", &count)
            .finish_non_exhaustive()
    }
}

impl Default for ShellJobController {
    fn default() -> Self {
        Self::new(JobControllerConfig::default())
    }
}

impl ShellJobController {
    /// Create a new [`ShellJobController`] with explicit bounds and defaults.
    pub fn new(config: JobControllerConfig) -> Self {
        let (change_tx, _rx) = watch::channel(0_u64);
        Self {
            config,
            next_job_seq: AtomicU64::new(1),
            jobs: Mutex::new(BTreeMap::new()),
            change_tx,
        }
    }

    /// Borrow the controller configuration.
    pub fn config(&self) -> &JobControllerConfig {
        &self.config
    }

    /// Subscribe to monotonic state-change notifications (used by [`crate::WaitTool`]).
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    /// Allocate a fresh job identifier (`<prefix>-<seq>`).
    pub fn allocate_job_id(&self, prefix: &str) -> String {
        let seq = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{seq}")
    }

    /// Fetch the latest snapshot for `job_id`, refreshing its live output preview.
    pub fn get_job(&self, job_id: &str) -> Option<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard.get(job_id).map(snapshot_with_live_preview)
    }

    /// List all tracked jobs belonging to `session_id`.
    pub fn list_jobs(&self, session_id: SessionId) -> Vec<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard
            .values()
            .filter(|rec| rec.snapshot.session_id == session_id)
            .map(snapshot_with_live_preview)
            .collect()
    }

    /// Return all tracked jobs across all sessions.
    pub fn list_all_jobs(&self) -> Vec<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard.values().map(snapshot_with_live_preview).collect()
    }

    /// Access the live [`PipeStreams`] recorder (`proc://<id>/streams`) for `job_id`.
    pub fn streams(&self, job_id: &str) -> Option<PipeStreams> {
        lock_jobs(&self.jobs)
            .get(job_id)
            .map(|rec| rec.streams.clone())
    }

    /// Take an immutable `proc://<id>/streams` snapshot for `job_id`.
    pub fn streams_snapshot(&self, job_id: &str) -> Option<PipeStreamsSnapshot> {
        self.streams(job_id).map(|streams| streams.snapshot())
    }

    /// Cancel a running background job or named service by `job_id`.
    ///
    /// Returns `Ok(true)` if a running job was signalled, `Ok(false)` if already terminal.
    pub fn cancel_job(&self, job_id: &str) -> Result<bool, SdkError> {
        let mut guard = lock_jobs(&self.jobs);
        let Some(record) = guard.get_mut(job_id) else {
            return Err(SdkError::NotFound(format!(
                "background job or service `{job_id}` not found"
            )));
        };
        if record.snapshot.status.is_terminal() {
            return Ok(false);
        }
        if let Some(tx) = &record.cancel_tx {
            let _prev = tx.send_replace(true);
            return Ok(true);
        }
        Ok(false)
    }

    /// Cancel all active jobs and services belonging to `session_id`.
    pub fn terminate_session(&self, session_id: SessionId) -> usize {
        let mut guard = lock_jobs(&self.jobs);
        let mut signalled = 0usize;
        for record in guard.values_mut() {
            if record.snapshot.session_id == session_id && record.snapshot.status.is_active() {
                if let Some(tx) = &record.cancel_tx {
                    let _prev = tx.send_replace(true);
                    signalled = signalled.saturating_add(1);
                }
            }
        }
        signalled
    }

    /// Execute `process` with live streaming capture, `OutputSink` middle-elision/spill,
    /// `PipeStreams` recording, and optional auto-background promotion when it outlives
    /// `spec.auto_background_after`.
    pub(crate) async fn run_or_background(
        self: &Arc<Self>,
        mut process: ManagedProcess,
        mut spec: ProcessLaunchSpec,
        mut cancel: CancelSignal,
        progress: Option<ProgressReporter>,
    ) -> Result<ForegroundOrBackground, SdkError> {
        let job_id = self.allocate_job_id("job");
        if spec.sink_config.artifact_id.is_none() {
            spec.sink_config.artifact_id = Some(job_id.clone());
        }
        if spec.sink_config.scratch_dir.is_none() {
            spec.sink_config
                .scratch_dir
                .clone_from(&self.config.scratch_dir);
        }

        let pid = process.id();
        let handles = self.create_stream_handles(&job_id, &spec.command)?;

        let (chunk_tx, mut chunk_rx) = mpsc::channel::<StreamChunkMsg>(256);
        let stdout_reader = process
            .take_stdout()
            .map(|out| spawn_stream_reader(out, StreamOrigin::Stdout, chunk_tx.clone()));
        let stderr_reader = process
            .take_stderr()
            .map(|err| spawn_stream_reader(err, StreamOrigin::Stderr, chunk_tx.clone()));
        drop(chunk_tx);

        let started_instant = tokio::time::Instant::now();
        let started_at_ms = now_epoch_ms();
        let overall_deadline = started_instant + spec.timeout;
        let auto_bg_deadline = spec
            .auto_background_after
            .or(self.config.default_auto_background_after)
            .filter(|window| *window < spec.timeout)
            .map(|window| started_instant + window);

        let mut buffers = StreamBuffers::new(spec.sink_config.clone());
        let mut last_progress_emit = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let throttle = Duration::from_millis(self.config.progress_throttle_ms);
        let mut pipes_closed = false;

        let stop_reason = loop {
            tokio::select! {
                biased;

                () = cancel.cancelled() => {
                    break LoopStop::Cancelled;
                }
                () = tokio::time::sleep_until(overall_deadline) => {
                    break LoopStop::TimedOut;
                }
                () = async {
                    if let Some(bg_at) = auto_bg_deadline {
                        tokio::time::sleep_until(bg_at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    break LoopStop::PromoteToBackground;
                }
                maybe_msg = chunk_rx.recv(), if !pipes_closed => {
                    match maybe_msg {
                        Some(msg) => {
                            buffers.ingest(&msg, &handles);
                            if spec.stream_progress {
                                if let Some(reporter) = &progress {
                                    emit_throttled_progress(
                                        reporter,
                                        &msg.bytes,
                                        buffers.combined.total_bytes(),
                                        self.config.progress_chunk_max_bytes,
                                        throttle,
                                        &mut last_progress_emit,
                                    )
                                    .await?;
                                }
                            }
                        }
                        None => {
                            pipes_closed = true;
                        }
                    }
                }
                status_res = process.wait() => {
                    let status = status_res.map_err(|err| {
                        SdkError::Internal(format!("failed waiting on shell child: {err}"))
                    })?;
                    break LoopStop::Exited(status);
                }
            }
        };

        match stop_reason {
            LoopStop::PromoteToBackground => {
                self.ensure_capacity()?;
                let (job_cancel_tx, job_cancel_rx) = watch::channel(false);
                let live_preview = buffers.combined.preview();
                let preview = Arc::new(Mutex::new(live_preview.clone()));
                let snapshot = ShellJobSnapshot {
                    job_id: job_id.clone(),
                    session_id: spec.session_id,
                    branch_id: spec.branch_id,
                    kind: JobKind::BackgroundCommand,
                    command: spec.command,
                    cwd: spec.cwd,
                    pid,
                    status: JobStatus::Running,
                    readiness: ServiceReadinessStatus::NotConfigured,
                    streams_uri: handles.streams.uri(),
                    artifact_uri: None,
                    output_preview: live_preview,
                    output_summary: None,
                    artifact: None,
                    started_at_ms,
                    ended_at_ms: None,
                };
                self.insert_job(JobRecord {
                    snapshot: snapshot.clone(),
                    streams: handles.streams.clone(),
                    cancel_tx: Some(job_cancel_tx),
                    sink_preview: Arc::clone(&preview),
                    readiness_notify: Arc::new(Notify::new()),
                });

                spawn_promoted_background_task(
                    Arc::clone(self),
                    job_id,
                    process,
                    handles,
                    buffers,
                    chunk_rx,
                    stdout_reader,
                    stderr_reader,
                    job_cancel_rx,
                    overall_deadline,
                    preview,
                    pipes_closed,
                );
                Ok(ForegroundOrBackground::Backgrounded(snapshot))
            }
            LoopStop::Exited(status) => {
                let mut output_incomplete = false;
                if !pipes_closed {
                    let drained =
                        drain_remaining_chunks(&mut chunk_rx, &handles, &mut buffers).await;
                    let readers_done = wait_readers(stdout_reader, stderr_reader).await;
                    output_incomplete = !(drained && readers_done);
                }
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    status.code(),
                    false,
                    false,
                    output_incomplete,
                    &handles,
                    buffers,
                )))
            }
            LoopStop::TimedOut => {
                drop(process.kill_and_reap().await);
                abort_readers(stdout_reader, stderr_reader);
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    None, true, false, false, &handles, buffers,
                )))
            }
            LoopStop::Cancelled => {
                drop(process.kill_and_reap().await);
                abort_readers(stdout_reader, stderr_reader);
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    None, false, true, false, &handles, buffers,
                )))
            }
        }
    }

    /// Start a named background service with optional TCP-port and/or stdout-regex readiness probe.
    #[expect(
        clippy::too_many_arguments,
        reason = "service startup binds typed session identity, process handle, readiness spec, and sink config"
    )]
    pub(crate) async fn start_named_service(
        self: &Arc<Self>,
        name: String,
        session_id: SessionId,
        branch_id: BranchId,
        command: String,
        cwd: PathBuf,
        mut process: ManagedProcess,
        readiness: Option<ServiceReadinessSpec>,
        max_lifetime: Option<Duration>,
        mut sink_config: OutputSinkConfig,
        mut caller_cancel: CancelSignal,
    ) -> Result<ShellJobSnapshot, SdkError> {
        validate_service_name(&name)?;
        let compiled_regex = match &readiness {
            Some(spec) => spec.validate()?,
            None => None,
        };
        self.ensure_capacity()?;
        if lock_jobs(&self.jobs)
            .get(&name)
            .is_some_and(|existing| existing.snapshot.status.is_active())
        {
            return Err(SdkError::InvalidArgument(format!(
                "named service `{name}` is already running"
            )));
        }

        if sink_config.artifact_id.is_none() {
            sink_config.artifact_id = Some(format!("svc-{name}"));
        }
        if sink_config.scratch_dir.is_none() {
            sink_config.scratch_dir.clone_from(&self.config.scratch_dir);
        }

        let pid = process.id();
        let handles = self.create_stream_handles(&name, &command)?;

        let (chunk_tx, chunk_rx) = mpsc::channel::<StreamChunkMsg>(256);
        let stdout_reader = process
            .take_stdout()
            .map(|out| spawn_stream_reader(out, StreamOrigin::Stdout, chunk_tx.clone()));
        let stderr_reader = process
            .take_stderr()
            .map(|err| spawn_stream_reader(err, StreamOrigin::Stderr, chunk_tx.clone()));
        drop(chunk_tx);

        let (service_cancel_tx, service_cancel_rx) = watch::channel(false);
        let preview = Arc::new(Mutex::new(String::new()));
        let readiness_notify = Arc::new(Notify::new());
        let initial_snapshot = ShellJobSnapshot {
            job_id: name.clone(),
            session_id,
            branch_id,
            kind: JobKind::NamedService { name: name.clone() },
            command,
            cwd,
            pid,
            status: if readiness.is_some() {
                JobStatus::Starting
            } else {
                JobStatus::Running
            },
            readiness: if readiness.is_some() {
                ServiceReadinessStatus::Waiting
            } else {
                ServiceReadinessStatus::NotConfigured
            },
            streams_uri: handles.streams.uri(),
            artifact_uri: None,
            output_preview: String::new(),
            output_summary: None,
            artifact: None,
            started_at_ms: now_epoch_ms(),
            ended_at_ms: None,
        };

        self.insert_job(JobRecord {
            snapshot: initial_snapshot.clone(),
            streams: handles.streams.clone(),
            cancel_tx: Some(service_cancel_tx),
            sink_preview: Arc::clone(&preview),
            readiness_notify: Arc::clone(&readiness_notify),
        });

        let wait_for_readiness = readiness.is_some();
        spawn_named_service_task(
            Arc::clone(self),
            name.clone(),
            process,
            handles,
            sink_config,
            chunk_rx,
            stdout_reader,
            stderr_reader,
            service_cancel_rx,
            readiness,
            compiled_regex,
            max_lifetime,
            preview,
            Arc::clone(&readiness_notify),
        );

        if wait_for_readiness {
            loop {
                let notified = readiness_notify.notified();
                if let Some(current) = self.get_job(&name) {
                    if !matches!(current.readiness, ServiceReadinessStatus::Waiting)
                        || current.status.is_terminal()
                    {
                        return Ok(current);
                    }
                } else {
                    return Err(SdkError::Internal(format!(
                        "service `{name}` disappeared while awaiting readiness"
                    )));
                }
                tokio::select! {
                    biased;
                    () = caller_cancel.cancelled() => {
                        drop(self.cancel_job(&name));
                        return Err(SdkError::Cancelled(format!(
                            "cancelled while waiting for service `{name}` readiness"
                        )));
                    }
                    () = notified => {}
                }
            }
        }

        Ok(self.get_job(&name).unwrap_or(initial_snapshot))
    }

    fn create_stream_handles(
        &self,
        job_id: &str,
        command: &str,
    ) -> Result<StreamHandles, SdkError> {
        let streams = PipeStreams::new(job_id, self.config.stream_ring_bytes);
        let stdout_id =
            streams.register_stream(PipeStreamKind::Stdout, "stdout", command, "stdout")?;
        let stderr_id =
            streams.register_stream(PipeStreamKind::Stderr, "stderr", command, "stderr")?;
        let combined_id =
            streams.register_stream(PipeStreamKind::Combined, "combined", command, "output")?;
        Ok(StreamHandles {
            streams,
            stdout_id,
            stderr_id,
            combined_id,
        })
    }

    fn ensure_capacity(&self) -> Result<(), SdkError> {
        let guard = lock_jobs(&self.jobs);
        let active_count = guard
            .values()
            .filter(|rec| rec.snapshot.status.is_active())
            .count();
        if active_count >= self.config.max_concurrent_jobs {
            return Err(SdkError::InvalidArgument(format!(
                "maximum concurrent background jobs ({}) reached; wait for or cancel existing jobs",
                self.config.max_concurrent_jobs
            )));
        }
        Ok(())
    }

    fn insert_job(&self, record: JobRecord) {
        let mut guard = lock_jobs(&self.jobs);
        guard.insert(record.snapshot.job_id.clone(), record);
        self.evict_excess_completed(&mut guard);
        drop(guard);
        self.bump_change();
    }

    pub(super) fn set_readiness(
        &self,
        job_id: &str,
        readiness: ServiceReadinessStatus,
        status: JobStatus,
    ) {
        let mut guard = lock_jobs(&self.jobs);
        if let Some(record) = guard.get_mut(job_id) {
            record.snapshot.readiness = readiness;
            if record.snapshot.status.is_active() {
                record.snapshot.status = status;
            }
        }
        drop(guard);
        self.bump_change();
    }

    pub(super) fn complete_job(
        &self,
        job_id: &str,
        status: JobStatus,
        summary: OutputSummary,
        artifact: Option<ToolArtifact>,
    ) {
        let mut guard = lock_jobs(&self.jobs);
        if let Some(record) = guard.get_mut(job_id) {
            record.snapshot.status = status;
            record.snapshot.ended_at_ms = Some(now_epoch_ms());
            record
                .snapshot
                .artifact_uri
                .clone_from(&summary.artifact_uri);
            record.snapshot.output_preview.clone_from(&summary.output);
            (*lock_str(&record.sink_preview)).clone_from(&summary.output);
            record.snapshot.output_summary = Some(summary);
            record.snapshot.artifact = artifact;
            record.cancel_tx = None;
            record.readiness_notify.notify_waiters();
        }
        self.evict_excess_completed(&mut guard);
        drop(guard);
        self.bump_change();
    }

    fn evict_excess_completed(&self, guard: &mut BTreeMap<String, JobRecord>) {
        let completed_keys: Vec<(u64, String)> = guard
            .iter()
            .filter(|(_, rec)| rec.snapshot.status.is_terminal())
            .map(|(id, rec)| (rec.snapshot.ended_at_ms.unwrap_or(0), id.clone()))
            .collect();
        if completed_keys.len() <= self.config.max_retained_completed {
            return;
        }
        let mut sorted = completed_keys;
        sorted.sort_by_key(|(ended, _)| *ended);
        let to_drop = sorted
            .len()
            .saturating_sub(self.config.max_retained_completed);
        for (_, key) in sorted.into_iter().take(to_drop) {
            guard.remove(&key);
        }
    }

    fn bump_change(&self) {
        self.change_tx.send_modify(|seq| {
            *seq = seq.saturating_add(1);
        });
    }
}

impl Drop for ShellJobController {
    fn drop(&mut self) {
        let guard = lock_jobs(&self.jobs);
        for record in guard.values() {
            if let Some(tx) = &record.cancel_tx {
                let _prev = tx.send_replace(true);
            }
        }
    }
}

enum LoopStop {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
    PromoteToBackground,
}

fn finish_foreground(
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    output_incomplete: bool,
    handles: &StreamHandles,
    buffers: StreamBuffers,
) -> StreamingProcessOutcome {
    handles.streams.close_all();
    let streams_snapshot = handles.streams.snapshot();
    let summary = buffers.combined.finish();
    let artifact = summary.to_tool_artifact();
    let stdout = buffers.stdout.finish().output;
    let stderr = buffers.stderr.finish().output;
    StreamingProcessOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout,
        stderr,
        stdout_bytes: buffers.stdout_bytes,
        stderr_bytes: buffers.stderr_bytes,
        output_incomplete,
        summary,
        artifact,
        streams_snapshot,
    }
}

fn snapshot_with_live_preview(record: &JobRecord) -> ShellJobSnapshot {
    let mut snap = record.snapshot.clone();
    if snap.status.is_active() {
        snap.output_preview
            .clone_from(&lock_str(&record.sink_preview));
    }
    snap
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| u64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}

fn lock_jobs(
    mutex: &Mutex<BTreeMap<String, JobRecord>>,
) -> MutexGuard<'_, BTreeMap<String, JobRecord>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn lock_str(mutex: &Mutex<String>) -> MutexGuard<'_, String> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
