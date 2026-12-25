//! Async process stream readers, draining helpers, and background/service event loops.

use std::{
    borrow::Cow,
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
    output_sink::{OutputRedactor, OutputSink, OutputSinkConfig},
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
    mut buffers: StreamBuffers,
    captured_state: Option<CapturedSessionState>,
) -> StreamingProcessOutcome {
    buffers.finish_redactors(handles);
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
    stdout_redactor: Option<Box<dyn OutputRedactor>>,
    stderr_redactor: Option<Box<dyn OutputRedactor>>,
    pub(super) stdout_bytes: u64,
    pub(super) stderr_bytes: u64,
}

impl StreamBuffers {
    pub(super) fn new(combined_cfg: OutputSinkConfig) -> Self {
        let stream_cap = combined_cfg.inline_max_bytes;
        let stdout_redactor = combined_cfg
            .redactor
            .as_deref()
            .map(OutputRedactor::new_stream);
        let stderr_redactor = combined_cfg
            .redactor
            .as_deref()
            .map(OutputRedactor::new_stream);
        Self {
            combined: OutputSink::new(combined_cfg),
            stdout: OutputSink::new(plain_stream_sink_config(stream_cap)),
            stderr: OutputSink::new(plain_stream_sink_config(stream_cap)),
            stdout_redactor,
            stderr_redactor,
            stdout_bytes: 0,
            stderr_bytes: 0,
        }
    }

    /// Redact `msg` on its own stream redactor BEFORE combining stdout and stderr so secrets
    /// split across pipe reads are scrubbed even when the other stream interleaves (`CS-55`).
    pub(super) fn ingest<'a>(
        &mut self,
        msg: &'a StreamChunkMsg,
        handles: &StreamHandles,
    ) -> Cow<'a, [u8]> {
        let redacted = match msg.origin {
            StreamOrigin::Stdout => match self.stdout_redactor.as_mut() {
                Some(redactor) => Cow::Owned(redactor.push_chunk(&msg.bytes)),
                None => Cow::Borrowed(msg.bytes.as_slice()),
            },
            StreamOrigin::Stderr => match self.stderr_redactor.as_mut() {
                Some(redactor) => Cow::Owned(redactor.push_chunk(&msg.bytes)),
                None => Cow::Borrowed(msg.bytes.as_slice()),
            },
        };
        self.push_redacted(msg.origin, redacted.as_ref(), handles);
        redacted
    }

    /// Flush any trailing bytes held back by the per-stream redactors before closing streams or
    /// reading final previews. Safe to call more than once.
    pub(super) fn finish_redactors(&mut self, handles: &StreamHandles) {
        if let Some(redactor) = self.stdout_redactor.take() {
            let tail = redactor.finish();
            self.push_redacted(StreamOrigin::Stdout, &tail, handles);
        }
        if let Some(redactor) = self.stderr_redactor.take() {
            let tail = redactor.finish();
            self.push_redacted(StreamOrigin::Stderr, &tail, handles);
        }
    }

    fn push_redacted(&mut self, origin: StreamOrigin, bytes: &[u8], handles: &StreamHandles) {
        if bytes.is_empty() {
            return;
        }
        let len = bytes.len() as u64;
        match origin {
            StreamOrigin::Stdout => {
                self.stdout_bytes = self.stdout_bytes.saturating_add(len);
                handles.streams.push_bytes(handles.stdout_id, bytes);
                self.stdout.push_bytes(bytes);
            }
            StreamOrigin::Stderr => {
                self.stderr_bytes = self.stderr_bytes.saturating_add(len);
                handles.streams.push_bytes(handles.stderr_id, bytes);
                self.stderr.push_bytes(bytes);
            }
        }
        handles.streams.push_bytes(handles.combined_id, bytes);
        self.combined.push_bytes(bytes);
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
            Ok(Some(msg)) => {
                drop(buffers.ingest(&msg, handles));
            }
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
                let redacted = buffers.ingest(&msg, handles);
                if let Some(emit) = progress.as_mut() {
                    emit_throttled_progress(
                        emit.reporter,
                        redacted.as_ref(),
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
                            drop(buffers.ingest(&msg, &handles));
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
        buffers.finish_redactors(&handles);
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
                            let redacted = buffers.ingest(&msg, &handles);
                            *lock_str(&preview) = buffers.combined.preview();

                            if !readiness_resolved && !regex_ready && !redacted.is_empty() {
                                let lossy = String::from_utf8_lossy(redacted.as_ref());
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
        buffers.finish_redactors(&handles);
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[derive(Clone)]
    struct LiteralTestRedactor {
        secret: Vec<u8>,
        pending: Vec<u8>,
    }

    impl LiteralTestRedactor {
        fn shared(secret: &[u8]) -> Arc<dyn OutputRedactor> {
            Arc::new(Self {
                secret: secret.to_vec(),
                pending: Vec::new(),
            })
        }

        fn drain(&mut self, final_flush: bool) -> Vec<u8> {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < self.pending.len() {
                let rest = self.pending.get(pos..).unwrap_or_default();
                if rest.starts_with(&self.secret) {
                    out.extend_from_slice(b"[REDACTED]");
                    pos = pos.saturating_add(self.secret.len());
                    continue;
                }
                if !final_flush && self.secret.len() > rest.len() && self.secret.starts_with(rest) {
                    break;
                }
                if let Some(&byte) = self.pending.get(pos) {
                    out.push(byte);
                }
                pos = pos.saturating_add(1);
            }
            self.pending.drain(..pos);
            out
        }
    }

    impl OutputRedactor for LiteralTestRedactor {
        fn new_stream(&self) -> Box<dyn OutputRedactor> {
            Box::new(Self {
                secret: self.secret.clone(),
                pending: Vec::new(),
            })
        }

        fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
            self.pending.extend_from_slice(chunk);
            self.drain(false)
        }

        fn finish(mut self: Box<Self>) -> Vec<u8> {
            self.drain(true)
        }
    }

    #[test]
    fn stream_buffers_redacts_split_secret_across_interleaved_stderr_before_combining() {
        let scratch = tempfile::tempdir().expect("scratch");
        let secret = b"ghp_Zq81LmN0pQrStUvWxYz4567AbCDEF890";
        let cfg = OutputSinkConfig::default()
            .with_inline_budget(192, 48)
            .with_spill(scratch.path(), "interleaved-secret")
            .with_redactor(LiteralTestRedactor::shared(secret));
        let handles =
            StreamHandles::create("job-interleave", "emit-logs", 64 * 1024).expect("handles");
        let mut buffers = StreamBuffers::new(cfg);

        // Interleave a stderr warning right between the two halves of a stdout secret, plus a
        // reverse split on stderr across an interleaved stdout line, plus enough filler to spill.
        let chunks = [
            (
                StreamOrigin::Stdout,
                b"padding-line-01: filling inline budget so output spills cleanly to disk\n"
                    .as_slice(),
            ),
            (
                StreamOrigin::Stdout,
                b"request 197 authorization=ghp_Zq81LmN0pQrStUvWxYz4567AbC".as_slice(),
            ),
            (StreamOrigin::Stderr, b"WARN slow request 195\n".as_slice()),
            (StreamOrigin::Stdout, b"DEF890\n".as_slice()),
            (
                StreamOrigin::Stderr,
                b"stderr-secret=ghp_Zq81LmN0pQrSt".as_slice(),
            ),
            (
                StreamOrigin::Stdout,
                b"padding-line-02: interleaved stdout while stderr holds prefix\n".as_slice(),
            ),
            (StreamOrigin::Stderr, b"UvWxYz4567AbCDEF890\n".as_slice()),
            (
                StreamOrigin::Stdout,
                b"trailing benign prefix ghp_not_secret".as_slice(),
            ),
        ];

        let mut emitted_progress = Vec::new();
        for (origin, bytes) in chunks {
            let msg = StreamChunkMsg {
                origin,
                bytes: bytes.to_vec(),
            };
            let emitted = buffers.ingest(&msg, &handles);
            emitted_progress.extend_from_slice(emitted.as_ref());
        }

        let outcome = finish_foreground(Some(0), false, false, false, &handles, buffers, None);
        let progress_text = String::from_utf8(emitted_progress).expect("utf8 progress");
        let spill_path = outcome
            .summary
            .artifact_path
            .as_ref()
            .expect("output must spill to disk");
        let disk_text = fs::read_to_string(spill_path).expect("read spill artifact");
        let stdout_page = handles
            .streams
            .read_lines(handles.stdout_id, 1, 50)
            .expect("stdout stream")
            .lines
            .join("\n");
        let stderr_page = handles
            .streams
            .read_lines(handles.stderr_id, 1, 50)
            .expect("stderr stream")
            .lines
            .join("\n");
        let combined_page = handles
            .streams
            .read_lines(handles.combined_id, 1, 50)
            .expect("combined stream")
            .lines
            .join("\n");

        for (label, text) in [
            ("spill_file", disk_text.as_str()),
            ("combined_inline", outcome.summary.output.as_str()),
            ("stdout_summary", outcome.stdout.as_str()),
            ("stderr_summary", outcome.stderr.as_str()),
            ("progress_chunks", progress_text.as_str()),
            ("pipe_stdout", stdout_page.as_str()),
            ("pipe_stderr", stderr_page.as_str()),
            ("pipe_combined", combined_page.as_str()),
        ] {
            assert!(
                !text.contains("ghp_Zq81") && !text.contains("4567AbC") && !text.contains("DEF890"),
                "{label} leaked secret fragment: {text}"
            );
        }

        assert!(
            disk_text.contains("request 197 authorization=")
                && disk_text.contains("[REDACTED]")
                && disk_text.contains("WARN slow request 195")
                && disk_text.contains("trailing benign prefix ghp_not_secret"),
            "spill_file={disk_text}"
        );
        assert!(
            outcome
                .stdout
                .contains("request 197 authorization=[REDACTED]"),
            "stdout={}",
            outcome.stdout
        );
        assert!(
            outcome.stderr.contains("stderr-secret=[REDACTED]"),
            "stderr={}",
            outcome.stderr
        );
    }
}
