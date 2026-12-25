//! Background shell job controller: auto-backgrounding, named services with readiness probes,
//! live bounded stdout/stderr streaming (`ToolProgress` compatible), spill artifacts
//! (`OutputSink`), and `PipeStreams` (`proc://<id>/streams`) snapshots.

mod exit_drain;
mod probes;
mod runner;
mod types;

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use oms_contracts::{BranchId, SessionId, ToolArtifact};
use oms_sdk::{CancelSignal, Clock, ProgressReporter, SdkError, SystemClock};
use tokio::sync::{Notify, mpsc, watch};

use self::runner::{
    DrainProgress, LoopStop, StreamBuffers, StreamChunkMsg, StreamHandles, StreamOrigin,
    abort_readers, drain_remaining_chunks_with_progress, emit_throttled_progress,
    finish_foreground, service_artifact_id, spawn_named_service_task,
    spawn_promoted_background_task, spawn_stream_reader, wait_readers,
};
pub(crate) use self::{
    exit_drain::{DrainStep, ExitDrain},
    types::{
        ForegroundOrBackground, ManagedProcess, ProcessLaunchSpec, StreamingProcessOutcome,
        WaitJobState,
    },
};
pub use self::{
    probes::{
        DEFAULT_READINESS_POLL_MS, DEFAULT_READINESS_TIMEOUT_MS, MAX_READINESS_TIMEOUT_MS,
        ServiceReadinessSpec, ServiceReadinessStatus, TcpReadinessProbe, validate_service_name,
    },
    types::{
        DEFAULT_PROGRESS_CHUNK_MAX_BYTES, DEFAULT_PROGRESS_THROTTLE_MS, JobControllerConfig,
        JobKind, JobStatus, ShellJobSnapshot,
    },
};
use crate::{
    output_sink::{OutputSinkConfig, OutputSummary},
    pipe_streams::{PipeStreams, PipeStreamsSnapshot},
    session::SessionStateCapture,
};

/// Scoped key isolating jobs and named services by typed `(SessionId, BranchId, job_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct JobKey {
    pub(super) session: SessionId,
    pub(super) branch: BranchId,
    pub(super) job: String,
}

impl JobKey {
    fn new(session: SessionId, branch: BranchId, job: impl Into<String>) -> Self {
        Self {
            session,
            branch,
            job: job.into(),
        }
    }
}

struct JobRecord {
    instance_id: u64,
    snapshot: ShellJobSnapshot,
    streams: PipeStreams,
    cancel_tx: Option<watch::Sender<bool>>,
    sink_preview: Arc<Mutex<String>>,
    readiness_notify: Arc<Notify>,
    /// When `true`, `start_named_service` is synchronously awaiting initial readiness on behalf of
    /// the `shell` call, so reaching `Ready` does not create an unreported event for `wait`.
    initial_readiness_awaited_by_start: bool,
    /// Highest `last_event_seq` of this job that has already been reported by [`crate::WaitTool`].
    reported_event_seq: u64,
}

/// Controller for background shell jobs, named services, live streaming, and `proc://<id>/streams`.
pub struct ShellJobController {
    config: JobControllerConfig,
    clock: Arc<dyn Clock>,
    next_job_seq: AtomicU64,
    event_seq: AtomicU64,
    jobs: Mutex<BTreeMap<JobKey, JobRecord>>,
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
    /// Create a new [`ShellJobController`] with explicit bounds and defaults using [`SystemClock`].
    pub fn new(config: JobControllerConfig) -> Self {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Create a new [`ShellJobController`] using an injected [`Clock`] (`CS-85`).
    pub fn with_clock(config: JobControllerConfig, clock: Arc<dyn Clock>) -> Self {
        let (change_tx, _rx) = watch::channel(0_u64);
        Self {
            config,
            clock,
            next_job_seq: AtomicU64::new(1),
            event_seq: AtomicU64::new(0),
            jobs: Mutex::new(BTreeMap::new()),
            change_tx,
        }
    }

    fn next_event_seq(&self) -> u64 {
        self.event_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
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

    /// Fetch the latest snapshot for `(session_id, branch_id, job_id)`, refreshing its live
    /// output preview.
    pub fn get_job_for(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_id: &str,
    ) -> Option<ShellJobSnapshot> {
        let key = JobKey::new(session_id, branch_id, job_id);
        let guard = lock_jobs(&self.jobs);
        guard.get(&key).map(snapshot_with_live_preview)
    }

    /// Fetch the latest snapshot for `job_id` when uniquely identified across sessions.
    pub fn get_job(&self, job_id: &str) -> Option<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        let mut matches = guard
            .iter()
            .filter(|(key, _)| key.job == job_id)
            .map(|(_, rec)| rec);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(snapshot_with_live_preview(first))
    }

    /// List all tracked jobs belonging to `session_id` (across all branches).
    pub fn list_jobs(&self, session_id: SessionId) -> Vec<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard
            .values()
            .filter(|rec| rec.snapshot.session_id == session_id)
            .map(snapshot_with_live_preview)
            .collect()
    }

    /// List all tracked jobs belonging to a specific `(session_id, branch_id)`.
    pub fn list_jobs_for(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Vec<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard
            .values()
            .filter(|rec| {
                rec.snapshot.session_id == session_id && rec.snapshot.branch_id == branch_id
            })
            .map(snapshot_with_live_preview)
            .collect()
    }

    /// Collect snapshots and per-job unreported flags for [`crate::WaitTool`].
    pub(crate) fn collect_jobs_for_wait(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_ids: &[String],
    ) -> Vec<WaitJobState> {
        let guard = lock_jobs(&self.jobs);
        let to_wait_state = |rec: &JobRecord| WaitJobState {
            snapshot: snapshot_with_live_preview(rec),
            instance_id: rec.instance_id,
            unreported: rec.snapshot.last_event_seq > rec.reported_event_seq,
        };
        if job_ids.is_empty() {
            return guard
                .values()
                .filter(|rec| {
                    rec.snapshot.session_id == session_id && rec.snapshot.branch_id == branch_id
                })
                .map(to_wait_state)
                .collect();
        }
        job_ids
            .iter()
            .filter_map(|id| {
                let key = JobKey::new(session_id, branch_id, id);
                guard.get(&key).map(to_wait_state)
            })
            .collect()
    }

    /// Record that the given `(job_id, instance_id, event_seq)` events have been reported to the
    /// caller, leaving all other jobs in the same branch untouched.
    pub(crate) fn mark_jobs_reported(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        reported: &[(String, u64, u64)],
    ) {
        if reported.is_empty() {
            return;
        }
        let mut guard = lock_jobs(&self.jobs);
        for (job_id, instance_id, event_seq) in reported {
            if *event_seq == 0 {
                continue;
            }
            let key = JobKey::new(session_id, branch_id, job_id);
            if let Some(record) = guard.get_mut(&key) {
                if record.instance_id == *instance_id && *event_seq > record.reported_event_seq {
                    record.reported_event_seq = *event_seq;
                }
            }
        }
    }

    /// Return all tracked jobs across all sessions.
    pub fn list_all_jobs(&self) -> Vec<ShellJobSnapshot> {
        let guard = lock_jobs(&self.jobs);
        guard.values().map(snapshot_with_live_preview).collect()
    }

    /// Access the live [`PipeStreams`] recorder (`proc://<id>/streams`) for a scoped job.
    pub fn streams_for(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_id: &str,
    ) -> Option<PipeStreams> {
        let key = JobKey::new(session_id, branch_id, job_id);
        lock_jobs(&self.jobs)
            .get(&key)
            .map(|rec| rec.streams.clone())
    }

    /// Access the live [`PipeStreams`] recorder (`proc://<id>/streams`) for `job_id` when unique.
    pub fn streams(&self, job_id: &str) -> Option<PipeStreams> {
        let guard = lock_jobs(&self.jobs);
        let mut matches = guard
            .iter()
            .filter(|(key, _)| key.job == job_id)
            .map(|(_, rec)| rec);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(first.streams.clone())
    }

    /// Take an immutable `proc://<id>/streams` snapshot for `job_id`.
    pub fn streams_snapshot(&self, job_id: &str) -> Option<PipeStreamsSnapshot> {
        self.streams(job_id).map(|streams| streams.snapshot())
    }

    /// Cancel a running background job or named service scoped to `(session_id, branch_id)`.
    ///
    /// Returns `Ok(true)` if a running job was signalled, `Ok(false)` if already terminal.
    pub fn cancel_job_for(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_id: &str,
    ) -> Result<bool, SdkError> {
        let key = JobKey::new(session_id, branch_id, job_id);
        let mut guard = lock_jobs(&self.jobs);
        let Some(record) = guard.get_mut(&key) else {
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

    /// Cancel a running background job or named service by `job_id` when uniquely identified.
    ///
    /// Returns `Ok(true)` if a running job was signalled, `Ok(false)` if already terminal.
    pub fn cancel_job(&self, job_id: &str) -> Result<bool, SdkError> {
        let mut guard = lock_jobs(&self.jobs);
        let matching_keys: Vec<JobKey> = guard
            .keys()
            .filter(|key| key.job == job_id)
            .cloned()
            .collect();
        let key = match matching_keys.as_slice() {
            [] => {
                return Err(SdkError::NotFound(format!(
                    "background job or service `{job_id}` not found"
                )));
            }
            [only] => only.clone(),
            _ => {
                return Err(SdkError::InvalidArgument(format!(
                    "job or service `{job_id}` exists in multiple sessions/branches; use cancel_job_for"
                )));
            }
        };
        let Some(record) = guard.get_mut(&key) else {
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

    /// Cancel all active jobs and services belonging to `(session_id, branch_id)`.
    pub fn terminate_branch(&self, session_id: SessionId, branch_id: BranchId) -> usize {
        let mut guard = lock_jobs(&self.jobs);
        let mut signalled = 0usize;
        for record in guard.values_mut() {
            if record.snapshot.session_id == session_id
                && record.snapshot.branch_id == branch_id
                && record.snapshot.status.is_active()
            {
                if let Some(tx) = &record.cancel_tx {
                    let _prev = tx.send_replace(true);
                    signalled = signalled.saturating_add(1);
                }
            }
        }
        signalled
    }

    /// Verify capacity and per-`(session_id, branch_id)` service name uniqueness before spawning.
    pub(crate) fn ensure_service_can_start(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        name: &str,
    ) -> Result<(), SdkError> {
        validate_service_name(name)?;
        let key = JobKey::new(session_id, branch_id, name);
        self.check_can_start(&lock_jobs(&self.jobs), &key)
    }

    /// Execute `process` with live streaming capture, `OutputSink` middle-elision/spill,
    /// `PipeStreams` recording, and optional auto-background promotion when it outlives
    /// `spec.auto_background_after`.
    pub(crate) async fn run_or_background(
        self: &Arc<Self>,
        mut process: ManagedProcess,
        mut spec: ProcessLaunchSpec,
        state_capture: Option<SessionStateCapture>,
        mut cancel: CancelSignal,
        progress: Option<ProgressReporter>,
    ) -> Result<ForegroundOrBackground, SdkError> {
        let (instance_id, job_id) = self.next_job_id(spec.session_id, spec.branch_id);
        if spec.sink_config.artifact_id.is_none() {
            spec.sink_config.artifact_id = Some(job_id.clone());
        }
        if spec.sink_config.scratch_dir.is_none() {
            spec.sink_config
                .scratch_dir
                .clone_from(&self.config.scratch_dir);
        }

        let pid = process.id();
        let handles =
            match StreamHandles::create(&job_id, &spec.command, self.config.stream_ring_bytes) {
                Ok(handles) => handles,
                Err(err) => {
                    drop(process.kill_and_reap().await);
                    return Err(err);
                }
            };

        let (chunk_tx, mut chunk_rx) = mpsc::channel::<StreamChunkMsg>(256);
        let stdout_reader = process
            .take_stdout()
            .map(|out| spawn_stream_reader(out, StreamOrigin::Stdout, chunk_tx.clone()));
        let stderr_reader = process
            .take_stderr()
            .map(|err| spawn_stream_reader(err, StreamOrigin::Stderr, chunk_tx.clone()));
        drop(chunk_tx);

        let started_instant = tokio::time::Instant::now();
        let started_at_ms = self.clock.now_unix_ms();
        let overall_deadline = started_instant + spec.timeout;
        let auto_bg_deadline = spec
            .auto_background_after
            .filter(|window| *window < spec.timeout)
            .map(|window| started_instant + window);

        let mut buffers = StreamBuffers::new(spec.sink_config.clone());
        let mut last_progress_emit = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let mut emitted_progress = false;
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
                status_res = process.wait() => {
                    match status_res {
                        Ok(status) => break LoopStop::Exited(status),
                        Err(err) => {
                            drop(process.kill_and_reap().await);
                            abort_readers(stdout_reader, stderr_reader);
                            return Err(SdkError::Internal(format!(
                                "failed waiting on shell child: {err}"
                            )));
                        }
                    }
                }
                maybe_msg = chunk_rx.recv(), if !pipes_closed => {
                    match maybe_msg {
                        Some(msg) => {
                            let redacted = buffers.ingest(&msg, &handles);
                            if spec.stream_progress {
                                if let Some(reporter) = &progress {
                                    let prev_emit = last_progress_emit;
                                    if let Err(err) = emit_throttled_progress(
                                        reporter,
                                        redacted.as_ref(),
                                        buffers.combined.total_bytes(),
                                        self.config.progress_chunk_max_bytes,
                                        throttle,
                                        &mut last_progress_emit,
                                    )
                                    .await
                                    {
                                        drop(process.kill_and_reap().await);
                                        abort_readers(stdout_reader, stderr_reader);
                                        return Err(err);
                                    }
                                    if last_progress_emit != prev_emit {
                                        emitted_progress = true;
                                    }
                                }
                            }
                        }
                        None => {
                            pipes_closed = true;
                        }
                    }
                }
            }
        };

        match stop_reason {
            LoopStop::PromoteToBackground => {
                let key = JobKey::new(spec.session_id, spec.branch_id, job_id.clone());
                let (job_cancel_tx, job_cancel_rx) = watch::channel(false);
                let live_preview = buffers.combined.preview();
                let preview = Arc::new(Mutex::new(live_preview.clone()));
                let snapshot = ShellJobSnapshot {
                    job_id,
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
                    output_incomplete: false,
                    ended_at_ms: None,
                    last_event_seq: 0,
                };
                let record = JobRecord {
                    instance_id,
                    snapshot: snapshot.clone(),
                    streams: handles.streams.clone(),
                    cancel_tx: Some(job_cancel_tx),
                    sink_preview: Arc::clone(&preview),
                    readiness_notify: Arc::new(Notify::new()),
                    initial_readiness_awaited_by_start: false,
                    reported_event_seq: 0,
                };
                if let Err(err) = self.insert_job(key.clone(), record) {
                    drop(process.kill_and_reap().await);
                    abort_readers(stdout_reader, stderr_reader);
                    return Err(err);
                }

                // Pass `Weak<Self>` (NOT strong `Arc`) so dropping `ShellJobController` triggers
                // `Drop` and cancels active background tasks cleanly! Also move `state_capture`
                // into the task so any unsandboxed temp file is deleted AFTER the background child
                // exits (avoiding recreation by the shell EXIT trap).
                spawn_promoted_background_task(
                    Arc::downgrade(self),
                    key,
                    instance_id,
                    process,
                    state_capture,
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
                    let prev_drain_emit = last_progress_emit;
                    let drain_progress = if spec.stream_progress {
                        progress.as_ref().map(|reporter| DrainProgress {
                            reporter,
                            max_chunk_bytes: self.config.progress_chunk_max_bytes,
                            throttle,
                            last_emit: &mut last_progress_emit,
                        })
                    } else {
                        None
                    };
                    let drained = match drain_remaining_chunks_with_progress(
                        &mut chunk_rx,
                        &handles,
                        &mut buffers,
                        drain_progress,
                    )
                    .await
                    {
                        Ok(drained) => drained,
                        Err(err) => {
                            abort_readers(stdout_reader, stderr_reader);
                            drop(process);
                            drop(state_capture);
                            return Err(err);
                        }
                    };
                    if last_progress_emit != prev_drain_emit {
                        emitted_progress = true;
                    }
                    let readers_done = wait_readers(stdout_reader, stderr_reader).await;
                    output_incomplete = !(drained && readers_done);
                }
                // Read any captured persistent session state BEFORE `process` (and its sandbox
                // `TempDir`) or `state_capture` (`TempPath`) is dropped!
                let captured_state = state_capture.as_ref().and_then(SessionStateCapture::read);
                drop(process);
                drop(state_capture);
                buffers.finish_redactors(&handles);
                if spec.stream_progress && !emitted_progress && buffers.combined.total_bytes() > 0 {
                    if let Some(reporter) = &progress {
                        let preview = buffers.combined.preview();
                        if !preview.is_empty() {
                            emit_throttled_progress(
                                reporter,
                                preview.as_bytes(),
                                buffers.combined.total_bytes(),
                                self.config.progress_chunk_max_bytes,
                                Duration::ZERO,
                                &mut last_progress_emit,
                            )
                            .await?;
                        }
                    }
                }
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    status.code(),
                    false,
                    false,
                    output_incomplete,
                    &handles,
                    buffers,
                    captured_state,
                )))
            }
            LoopStop::TimedOut => {
                drop(process.kill_and_reap().await);
                abort_readers(stdout_reader, stderr_reader);
                drop(process);
                drop(state_capture);
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    None, true, false, false, &handles, buffers, None,
                )))
            }
            LoopStop::Cancelled => {
                drop(process.kill_and_reap().await);
                abort_readers(stdout_reader, stderr_reader);
                drop(process);
                drop(state_capture);
                Ok(ForegroundOrBackground::Completed(finish_foreground(
                    None, false, true, false, &handles, buffers, None,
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
        if let Err(err) = self.ensure_service_can_start(session_id, branch_id, &name) {
            drop(process.kill_and_reap().await);
            return Err(err);
        }
        let compiled_regex = match &readiness {
            Some(spec) => match spec.validate() {
                Ok(regex) => regex,
                Err(err) => {
                    drop(process.kill_and_reap().await);
                    return Err(err);
                }
            },
            None => None,
        };

        let instance_id = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
        if sink_config.artifact_id.is_none() {
            sink_config.artifact_id = Some(service_artifact_id(instance_id, &name));
        }
        if sink_config.scratch_dir.is_none() {
            sink_config.scratch_dir.clone_from(&self.config.scratch_dir);
        }

        let pid = process.id();
        let handles = match StreamHandles::create(&name, &command, self.config.stream_ring_bytes) {
            Ok(handles) => handles,
            Err(err) => {
                drop(process.kill_and_reap().await);
                return Err(err);
            }
        };

        let (chunk_tx, chunk_rx) = mpsc::channel::<StreamChunkMsg>(256);
        let stdout_reader = process
            .take_stdout()
            .map(|out| spawn_stream_reader(out, StreamOrigin::Stdout, chunk_tx.clone()));
        let stderr_reader = process
            .take_stderr()
            .map(|err| spawn_stream_reader(err, StreamOrigin::Stderr, chunk_tx.clone()));
        drop(chunk_tx);

        let key = JobKey::new(session_id, branch_id, name.clone());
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
            started_at_ms: self.clock.now_unix_ms(),
            output_incomplete: false,
            ended_at_ms: None,
            last_event_seq: 0,
        };

        let wait_for_readiness = readiness.is_some();
        let record = JobRecord {
            instance_id,
            snapshot: initial_snapshot.clone(),
            streams: handles.streams.clone(),
            cancel_tx: Some(service_cancel_tx),
            sink_preview: Arc::clone(&preview),
            readiness_notify: Arc::clone(&readiness_notify),
            initial_readiness_awaited_by_start: wait_for_readiness,
            reported_event_seq: 0,
        };
        if let Err(err) = self.insert_job(key.clone(), record) {
            drop(process.kill_and_reap().await);
            abort_readers(stdout_reader, stderr_reader);
            return Err(err);
        }
        // Pass `Weak<Self>` (NOT strong `Arc`) so dropping `ShellJobController` tears down
        // active named services (even those without `max_lifetime`) without reference cycles!
        spawn_named_service_task(
            Arc::downgrade(self),
            key,
            instance_id,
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
                if let Some(current) = self.get_job_for(session_id, branch_id, &name) {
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
                        drop(self.cancel_job_for(session_id, branch_id, &name));
                        return Err(SdkError::Cancelled(format!(
                            "cancelled while waiting for service `{name}` readiness"
                        )));
                    }
                    () = notified => {}
                }
            }
        }

        Ok(self
            .get_job_for(session_id, branch_id, &name)
            .unwrap_or(initial_snapshot))
    }

    /// Number and name for a command that may go on as a job. A service can already have such a
    /// name, and tracking the job must not replace it.
    fn next_job_id(&self, session_id: SessionId, branch_id: BranchId) -> (u64, String) {
        loop {
            let instance_id = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
            let job_id = format!("job-{instance_id}");
            let key = JobKey::new(session_id, branch_id, job_id.clone());
            if !lock_jobs(&self.jobs).contains_key(&key) {
                return (instance_id, job_id);
            }
        }
    }

    /// Whether a job can start under `key`: there is room for one more, and no running job has the
    /// same key.
    fn check_can_start(
        &self,
        jobs: &BTreeMap<JobKey, JobRecord>,
        key: &JobKey,
    ) -> Result<(), SdkError> {
        let active_count = jobs
            .values()
            .filter(|rec| rec.snapshot.status.is_active())
            .count();
        if active_count >= self.config.max_concurrent_jobs {
            return Err(SdkError::InvalidArgument(format!(
                "maximum concurrent background jobs ({}) reached; wait for or cancel existing jobs",
                self.config.max_concurrent_jobs
            )));
        }

        let is_running = jobs
            .get(key)
            .is_some_and(|existing| existing.snapshot.status.is_active());
        if is_running {
            return Err(SdkError::InvalidArgument(format!(
                "named service `{}` is already running",
                key.job
            )));
        }

        Ok(())
    }

    /// Track a started job. Checks again whether it can start, because another call may have
    /// started one since the check before the spawn.
    fn insert_job(&self, key: JobKey, record: JobRecord) -> Result<(), SdkError> {
        let mut guard = lock_jobs(&self.jobs);
        self.check_can_start(&guard, &key)?;
        guard.insert(key, record);
        self.evict_excess_completed(&mut guard);
        drop(guard);
        self.bump_change();
        Ok(())
    }

    pub(super) fn set_readiness(
        &self,
        key: &JobKey,
        instance_id: u64,
        readiness: ServiceReadinessStatus,
        status: JobStatus,
    ) {
        let mut guard = lock_jobs(&self.jobs);
        if let Some(record) = guard.get_mut(key) {
            if record.instance_id == instance_id {
                let became_ready = matches!(readiness, ServiceReadinessStatus::Ready { .. })
                    && !matches!(
                        record.snapshot.readiness,
                        ServiceReadinessStatus::Ready { .. }
                    );
                record.snapshot.readiness = readiness;
                if record.snapshot.status.is_active() {
                    record.snapshot.status = status;
                }
                if became_ready && !record.initial_readiness_awaited_by_start {
                    record.snapshot.last_event_seq = self.next_event_seq();
                }
            }
        }
        drop(guard);
        self.bump_change();
    }

    pub(super) fn complete_job(
        &self,
        key: &JobKey,
        instance_id: u64,
        status: JobStatus,
        output_incomplete: bool,
        summary: OutputSummary,
        artifact: Option<ToolArtifact>,
    ) {
        let mut guard = lock_jobs(&self.jobs);
        if let Some(record) = guard.get_mut(key) {
            if record.instance_id == instance_id {
                record.snapshot.status = status;
                record.snapshot.output_incomplete = output_incomplete;
                record.snapshot.ended_at_ms = Some(self.clock.now_unix_ms());
                record.snapshot.last_event_seq = self.next_event_seq();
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
        }
        self.evict_excess_completed(&mut guard);
        drop(guard);
        self.bump_change();
    }

    fn evict_excess_completed(&self, guard: &mut BTreeMap<JobKey, JobRecord>) {
        let completed_keys: Vec<(u64, JobKey)> = guard
            .iter()
            .filter(|(_, rec)| rec.snapshot.status.is_terminal())
            .map(|(key, rec)| (rec.snapshot.ended_at_ms.unwrap_or(0), key.clone()))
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

fn snapshot_with_live_preview(record: &JobRecord) -> ShellJobSnapshot {
    let mut snap = record.snapshot.clone();
    if snap.status.is_active() {
        snap.output_preview
            .clone_from(&lock_str(&record.sink_preview));
    }
    snap
}

fn lock_jobs(
    mutex: &Mutex<BTreeMap<JobKey, JobRecord>>,
) -> MutexGuard<'_, BTreeMap<JobKey, JobRecord>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn lock_str(mutex: &Mutex<String>) -> MutexGuard<'_, String> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running_service(name: &str) -> (JobKey, JobRecord) {
        let (session, branch) = (SessionId::initial(), BranchId::initial());
        let streams = PipeStreams::new(name, 1024);
        let snapshot = ShellJobSnapshot {
            job_id: name.to_owned(),
            session_id: session,
            branch_id: branch,
            kind: JobKind::NamedService {
                name: name.to_owned(),
            },
            command: "serve".to_owned(),
            cwd: PathBuf::new(),
            pid: None,
            status: JobStatus::Running,
            readiness: ServiceReadinessStatus::NotConfigured,
            streams_uri: streams.uri(),
            artifact_uri: None,
            output_preview: String::new(),
            output_summary: None,
            artifact: None,
            started_at_ms: 0,
            output_incomplete: false,
            ended_at_ms: None,
            last_event_seq: 0,
        };
        let record = JobRecord {
            instance_id: 1,
            snapshot,
            streams,
            cancel_tx: None,
            sink_preview: Arc::new(Mutex::new(String::new())),
            readiness_notify: Arc::new(Notify::new()),
            initial_readiness_awaited_by_start: false,
            reported_event_seq: 0,
        };
        (JobKey::new(session, branch, name), record)
    }

    /// Two calls can both pass the check before the spawn, so tracking the job must decide.
    #[test]
    fn a_job_that_lost_the_race_to_start_is_not_tracked() {
        let controller = ShellJobController::new(JobControllerConfig {
            max_concurrent_jobs: 2,
            ..JobControllerConfig::default()
        });
        let insert = |name: &str| {
            let (key, record) = running_service(name);
            controller.insert_job(key, record)
        };

        assert!(insert("api").is_ok());
        assert!(insert("api").is_err(), "the name is in use");
        assert!(insert("db").is_ok());
        assert!(insert("cache").is_err(), "there is no room for a third job");
    }

    #[test]
    fn a_command_never_gets_the_name_of_a_service() {
        let controller = ShellJobController::new(JobControllerConfig::default());
        let (session, branch) = (SessionId::initial(), BranchId::initial());
        let (first, _) = controller.next_job_id(session, branch);
        let taken = format!("job-{}", first.saturating_add(1));
        let (key, record) = running_service(&taken);
        assert!(controller.insert_job(key, record).is_ok());

        assert_ne!(controller.next_job_id(session, branch).1, taken);
    }
}
