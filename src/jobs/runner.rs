//! Async process stream readers, draining helpers, and background/service event loops.

use std::{
    process::ExitStatus,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use oms_sdk::{ProgressReporter, SdkError, sanitize_terminal_text};
use regex::Regex;
use tokio::{
    io::AsyncReadExt as _,
    sync::{Notify, mpsc, watch},
};

use super::{
    JobKey, JobStatus, ManagedProcess, ShellJobController, StreamingProcessOutcome, lock_str,
    probes::{
        DEFAULT_READINESS_POLL_MS, RegexLineMatcher, ServiceReadinessSpec, ServiceReadinessStatus,
        probe_tcp_once,
    },
};
use crate::{
    output_sink::{OutputSink, OutputSinkConfig},
    pipe_streams::{PipeStreamKind, PipeStreams},
    session::{CapturedSessionState, SessionStateCapture},
};

pub(super) enum LoopStop {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
    PromoteToBackground,
}

pub(super) fn service_artifact_id(instance_id: u64, name: &str) -> String {
    let prefix = format!("svc-{instance_id}-");
    let max_name = 64usize.saturating_sub(prefix.len());
    let truncated = name.get(..name.len().min(max_name)).unwrap_or("");
    let cleaned = truncated.trim_end_matches('.');
    if cleaned.is_empty() {
        format!("svc-{instance_id}")
    } else {
        format!("{prefix}{cleaned}")
    }
}

pub(super) fn finish_foreground(
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    output_incomplete: bool,
    handles: &StreamHandles,
    buffers: StreamBuffers,
    captured_state: Option<CapturedSessionState>,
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
        captured_state,
    }
}

/// Maximum bytes read per single stdout/stderr chunk in streaming capture.
const STREAM_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Grace window to drain remaining pipe bytes after a child process exits.
const STREAM_DRAIN_WINDOW: Duration = Duration::from_millis(200);

#[derive(Clone, Copy)]
pub(super) enum StreamOrigin {
    Stdout,
    Stderr,
}

pub(super) struct StreamChunkMsg {
    pub(super) origin: StreamOrigin,
    pub(super) bytes: Vec<u8>,
}

/// Wait until a `watch::Receiver<bool>` becomes `true` or the sender is dropped (for example,
/// when [`ShellJobController`] drops). Does NOT hold `watch::Ref` across any `.await` so the
/// future stays `Send`.
pub(super) async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

pub(super) struct StreamHandles {
    pub(super) streams: PipeStreams,
    pub(super) stdout_id: u32,
    pub(super) stderr_id: u32,
    pub(super) combined_id: u32,
}

impl StreamHandles {
    pub(super) fn create(
        job_id: &str,
        command: &str,
        stream_ring_bytes: usize,
    ) -> Result<Self, SdkError> {
        let streams = PipeStreams::new(job_id, stream_ring_bytes);
        let stdout_id =
            streams.register_stream(PipeStreamKind::Stdout, "stdout", command, "stdout")?;
        let stderr_id =
            streams.register_stream(PipeStreamKind::Stderr, "stderr", command, "stderr")?;
        let combined_id =
            streams.register_stream(PipeStreamKind::Combined, "combined", command, "output")?;
        Ok(Self {
            streams,
            stdout_id,
            stderr_id,
            combined_id,
        })
    }
}

pub(super) struct StreamBuffers {
    pub(super) combined: OutputSink,
    pub(super) stdout: OutputSink,
    pub(super) stderr: OutputSink,
    pub(super) stdout_bytes: u64,
    pub(super) stderr_bytes: u64,
}

impl StreamBuffers {
    pub(super) fn new(combined_cfg: OutputSinkConfig) -> Self {
        let stream_cap = combined_cfg.inline_max_bytes;
        Self {
            combined: OutputSink::new(combined_cfg),
            stdout: OutputSink::new(plain_stream_sink_config(stream_cap)),
            stderr: OutputSink::new(plain_stream_sink_config(stream_cap)),
            stdout_bytes: 0,
            stderr_bytes: 0,
        }
    }

    pub(super) fn ingest(&mut self, msg: &StreamChunkMsg, handles: &StreamHandles) {
        let len = msg.bytes.len() as u64;
        match msg.origin {
            StreamOrigin::Stdout => {
                self.stdout_bytes = self.stdout_bytes.saturating_add(len);
                handles.streams.push_bytes(handles.stdout_id, &msg.bytes);
                self.stdout.push_bytes(&msg.bytes);
            }
            StreamOrigin::Stderr => {
                self.stderr_bytes = self.stderr_bytes.saturating_add(len);
                handles.streams.push_bytes(handles.stderr_id, &msg.bytes);
                self.stderr.push_bytes(&msg.bytes);
            }
        }
        handles.streams.push_bytes(handles.combined_id, &msg.bytes);
        self.combined.push_bytes(&msg.bytes);
    }
}

fn plain_stream_sink_config(inline_max_bytes: usize) -> OutputSinkConfig {
    OutputSinkConfig {
        inline_max_bytes,
        head_bytes: 0,
        max_columns: 0,
        collapse_carriage_returns: false,
        artifact_max_bytes: 0,
        artifact_head_bytes: 0,
        scratch_dir: None,
        artifact_id: None,
        redactor: None,
    }
}

pub(super) fn spawn_stream_reader<R>(
    mut reader: R,
    origin: StreamOrigin,
    sender: mpsc::Sender<StreamChunkMsg>,
) -> tokio::task::JoinHandle<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0_u8; STREAM_READ_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let Some(slice) = buf.get(..count) else {
                        break;
                    };
                    if sender
                        .send(StreamChunkMsg {
                            origin,
                            bytes: slice.to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    })
}

pub(super) fn abort_readers(
    stdout_reader: Option<tokio::task::JoinHandle<()>>,
    stderr_reader: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(handle) = stdout_reader {
        handle.abort();
    }
    if let Some(handle) = stderr_reader {
        handle.abort();
    }
}

pub(super) async fn wait_readers(
    stdout_reader: Option<tokio::task::JoinHandle<()>>,
    stderr_reader: Option<tokio::task::JoinHandle<()>>,
) -> bool {
    let mut complete = true;
    for handle in [stdout_reader, stderr_reader].into_iter().flatten() {
        if tokio::time::timeout(STREAM_DRAIN_WINDOW, handle)
            .await
            .is_err()
        {
            complete = false;
        }
    }
    complete
}

pub(super) struct DrainProgress<'a> {
    pub(super) reporter: &'a ProgressReporter,
    pub(super) max_chunk_bytes: usize,
    pub(super) throttle: Duration,
    pub(super) last_emit: &'a mut Instant,
}

pub(super) async fn drain_remaining_chunks(
    chunk_rx: &mut mpsc::Receiver<StreamChunkMsg>,
    handles: &StreamHandles,
    buffers: &mut StreamBuffers,
) -> bool {
    let deadline = tokio::time::Instant::now() + STREAM_DRAIN_WINDOW;
    loop {
        match tokio::time::timeout_at(deadline, chunk_rx.recv()).await {
            Ok(Some(msg)) => buffers.ingest(&msg, handles),
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

pub(super) async fn drain_remaining_chunks_with_progress(
    chunk_rx: &mut mpsc::Receiver<StreamChunkMsg>,
    handles: &StreamHandles,
    buffers: &mut StreamBuffers,
    mut progress: Option<DrainProgress<'_>>,
) -> Result<bool, SdkError> {
    let deadline = tokio::time::Instant::now() + STREAM_DRAIN_WINDOW;
    loop {
        match tokio::time::timeout_at(deadline, chunk_rx.recv()).await {
            Ok(Some(msg)) => {
                buffers.ingest(&msg, handles);
                if let Some(emit) = progress.as_mut() {
                    emit_throttled_progress(
                        emit.reporter,
                        &msg.bytes,
                        buffers.combined.total_bytes(),
                        emit.max_chunk_bytes,
                        emit.throttle,
                        emit.last_emit,
                    )
                    .await?;
                }
            }
            Ok(None) => return Ok(true),
            Err(_) => return Ok(false),
        }
    }
}

pub(super) async fn emit_throttled_progress(
    reporter: &ProgressReporter,
    bytes: &[u8],
    total_bytes: u64,
    max_chunk_bytes: usize,
    throttle: Duration,
    last_emit: &mut Instant,
) -> Result<(), SdkError> {
    if bytes.is_empty() || last_emit.elapsed() < throttle {
        return Ok(());
    }
    *last_emit = Instant::now();
    let lossy = String::from_utf8_lossy(bytes);
    let sanitized = sanitize_terminal_text(&lossy);
    let end = sanitized.floor_char_boundary(sanitized.len().min(max_chunk_bytes));
    let slice = sanitized.as_bytes().get(..end).unwrap_or_default().to_vec();
    reporter
        .emit_with_chunk("shell output chunk", Some(total_bytes), None, slice)
        .await
}

/// Spawn the background continuation task for a command promoted past `auto_background_after`.
#[expect(
    clippy::too_many_arguments,
    reason = "transfers ownership of the live process, readers, sinks, and cancellation channel"
)]
pub(super) fn spawn_promoted_background_task(
    controller: Weak<ShellJobController>,
    job_key: JobKey,
    instance_id: u64,
    mut process: ManagedProcess,
    state_capture: Option<SessionStateCapture>,
    handles: StreamHandles,
    mut buffers: StreamBuffers,
    mut chunk_rx: mpsc::Receiver<StreamChunkMsg>,
    stdout_reader: Option<tokio::task::JoinHandle<()>>,
    stderr_reader: Option<tokio::task::JoinHandle<()>>,
    mut cancel_rx: watch::Receiver<bool>,
    overall_deadline: tokio::time::Instant,
    preview: Arc<Mutex<String>>,
    mut pipes_closed: bool,
) {
    tokio::spawn(async move {
        let stop_status = loop {
            tokio::select! {
                biased;

                () = wait_for_cancel(&mut cancel_rx) => {
                    break JobStatus::Cancelled;
                }
                () = tokio::time::sleep_until(overall_deadline) => {
                    break JobStatus::TimedOut;
                }
                status_res = process.wait() => {
                    break match status_res {
                        Ok(status) => JobStatus::Exited { code: status.code() },
                        Err(err) => JobStatus::Failed {
                            reason: format!("wait failed: {err}"),
                        },
                    };
                }
                maybe_msg = chunk_rx.recv(), if !pipes_closed => {
                    match maybe_msg {
                        Some(msg) => {
                            buffers.ingest(&msg, &handles);
                            *lock_str(&preview) = buffers.combined.preview();
                        }
                        None => {
                            pipes_closed = true;
                        }
                    }
                }
            }
        };

        if matches!(stop_status, JobStatus::Cancelled | JobStatus::TimedOut) {
            drop(process.kill_and_reap().await);
            abort_readers(stdout_reader, stderr_reader);
        } else if !pipes_closed {
            let _drained = drain_remaining_chunks(&mut chunk_rx, &handles, &mut buffers).await;
            let _readers = wait_readers(stdout_reader, stderr_reader).await;
        }
        // Drop the child/sandbox BEFORE cleaning up any unsandboxed state file so the child's
        // EXIT trap cannot recreate the temp file after cleanup.
        drop(process);
        drop(state_capture);
        handles.streams.close_all();
        let summary = buffers.combined.finish();
        let artifact = summary.to_tool_artifact();
        if let Some(ctrl) = controller.upgrade() {
            ctrl.complete_job(&job_key, instance_id, stop_status, summary, artifact);
        }
    });
}

/// Spawn the background supervisor task for a named service with optional readiness probes.
#[expect(
    clippy::too_many_arguments,
    reason = "transfers ownership of the live service process, readiness probe spec, and sinks"
)]
pub(super) fn spawn_named_service_task(
    controller: Weak<ShellJobController>,
    job_key: JobKey,
    instance_id: u64,
    mut process: ManagedProcess,
    handles: StreamHandles,
    sink_config: OutputSinkConfig,
    mut chunk_rx: mpsc::Receiver<StreamChunkMsg>,
    stdout_reader: Option<tokio::task::JoinHandle<()>>,
    stderr_reader: Option<tokio::task::JoinHandle<()>>,
    mut cancel_rx: watch::Receiver<bool>,
    readiness: Option<ServiceReadinessSpec>,
    compiled_regex: Option<Regex>,
    max_lifetime: Option<Duration>,
    preview: Arc<Mutex<String>>,
    readiness_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let mut buffers = StreamBuffers::new(sink_config);
        let mut regex_matcher = compiled_regex.map(RegexLineMatcher::new);
        let tcp_probe = readiness.as_ref().and_then(|spec| spec.tcp_port.clone());
        let mut regex_ready = regex_matcher.is_none();
        let mut tcp_ready = tcp_probe.is_none();
        let mut readiness_resolved = readiness.is_none();
        let mut readiness_details: Vec<String> = Vec::new();
        let readiness_deadline = readiness
            .as_ref()
            .map(|spec| tokio::time::Instant::now() + spec.effective_timeout());
        let poll_interval = readiness.as_ref().map_or(
            Duration::from_millis(DEFAULT_READINESS_POLL_MS),
            ServiceReadinessSpec::effective_poll_interval,
        );
        let mut tcp_ticker = tokio::time::interval(poll_interval);
        tcp_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let lifetime_deadline = max_lifetime.map(|dur| tokio::time::Instant::now() + dur);
        let mut pipes_closed = false;

        let final_status = loop {
            tokio::select! {
                biased;

                () = wait_for_cancel(&mut cancel_rx) => {
                    break JobStatus::Cancelled;
                }
                () = async {
                    if let Some(deadline) = lifetime_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    break JobStatus::TimedOut;
                }
                () = async {
                    if !readiness_resolved {
                        if let Some(deadline) = readiness_deadline {
                            tokio::time::sleep_until(deadline).await;
                            return;
                        }
                    }
                    std::future::pending::<()>().await;
                } => {
                    readiness_resolved = true;
                    if let Some(ctrl) = controller.upgrade() {
                        ctrl.set_readiness(
                            &job_key,
                            instance_id,
                            ServiceReadinessStatus::TimedOut,
                            JobStatus::Running,
                        );
                    }
                    readiness_notify.notify_waiters();
                }
                _ = tcp_ticker.tick(), if !readiness_resolved && !tcp_ready => {
                    if let Some(probe) = &tcp_probe {
                        if probe_tcp_once(probe, Duration::from_millis(100)).await {
                            tcp_ready = true;
                            readiness_details.push(format!(
                                "tcp {}:{} listening",
                                probe.host, probe.port
                            ));
                            if regex_ready {
                                readiness_resolved = true;
                                if let Some(ctrl) = controller.upgrade() {
                                    ctrl.set_readiness(
                                        &job_key,
                                        instance_id,
                                        ServiceReadinessStatus::Ready {
                                            detail: readiness_details.join("; "),
                                        },
                                        JobStatus::Ready,
                                    );
                                }
                                readiness_notify.notify_waiters();
                            }
                        }
                    }
                }
                status_res = process.wait() => {
                    break match status_res {
                        Ok(status) => JobStatus::Exited { code: status.code() },
                        Err(err) => JobStatus::Failed {
                            reason: format!("service wait failed: {err}"),
                        },
                    };
                }
                maybe_msg = chunk_rx.recv(), if !pipes_closed => {
                    match maybe_msg {
                        Some(msg) => {
                            buffers.ingest(&msg, &handles);
                            *lock_str(&preview) = buffers.combined.preview();

                            if !readiness_resolved && !regex_ready {
                                let lossy = String::from_utf8_lossy(&msg.bytes);
                                let sanitized = sanitize_terminal_text(&lossy);
                                if let Some(matcher) = &mut regex_matcher {
                                    if let Some(line) = matcher.push_text(&sanitized) {
                                        regex_ready = true;
                                        readiness_details.push(format!(
                                            "matched output line: {line}"
                                        ));
                                        if tcp_ready {
                                            readiness_resolved = true;
                                            if let Some(ctrl) = controller.upgrade() {
                                                ctrl.set_readiness(
                                                    &job_key,
                                                    instance_id,
                                                    ServiceReadinessStatus::Ready {
                                                        detail: readiness_details.join("; "),
                                                    },
                                                    JobStatus::Ready,
                                                );
                                            }
                                            readiness_notify.notify_waiters();
                                        }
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

        if matches!(final_status, JobStatus::Cancelled | JobStatus::TimedOut) {
            drop(process.kill_and_reap().await);
            abort_readers(stdout_reader, stderr_reader);
        } else if !pipes_closed {
            let _drained = drain_remaining_chunks(&mut chunk_rx, &handles, &mut buffers).await;
            let _readers = wait_readers(stdout_reader, stderr_reader).await;
        }
        // Drop the process and any sandbox `TempDir` before finalizing records.
        drop(process);
        handles.streams.close_all();
        if let Some(ctrl) = controller.upgrade() {
            if !readiness_resolved {
                ctrl.set_readiness(
                    &job_key,
                    instance_id,
                    ServiceReadinessStatus::FailedBeforeReady {
                        reason: format!("service ended before readiness: {final_status:?}"),
                    },
                    final_status.clone(),
                );
            }
            let summary = buffers.combined.finish();
            let artifact = summary.to_tool_artifact();
            ctrl.complete_job(&job_key, instance_id, final_status, summary, artifact);
        }
        readiness_notify.notify_waiters();
    });
}
