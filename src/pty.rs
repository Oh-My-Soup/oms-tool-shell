//! Interactive pseudoterminal (PTY) execution engine (`pty: true`) built on
//! [`oms_platform_pty`] with zero `unsafe` code.
//!
//! Features:
//! - Validated [`PtySize`] creation and live resize via [`PtyControlHandle::resize`]
//! - Bounded live output chunk channel ([`PtyEvent::Output`]) and `ToolProgress` forwarding
//! - Thread-safe keyboard input passthrough ([`PtyControlHandle::send_input`] / `send_text`)
//! - Input-wait idle detection notice ([`PtyEvent::InputWaitNotice`]) when a program pauses
//!   expecting user input
//! - Clean, idempotent process-group teardown on drop, cancellation, or timeout

use std::{
    io::{Read as _, Write as _},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use oms_confinement::system_variables;
use oms_contracts::ToolArtifact;
use oms_platform_pty::{
    PtyChild, PtyCommand, PtyError, PtyExitStatus, PtyMaster, PtySize, PtyWriter, open_pty,
};
use oms_sdk::{CancelSignal, ProgressReporter, SdkError, sanitize_terminal_text};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::output_sink::{OutputSink, OutputSinkConfig, OutputSummary};

/// Default bounded capacity of the live PTY event channel (`CS-37`).
pub const DEFAULT_PTY_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Maximum bytes read per single PTY master read iteration.
const MAX_PTY_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Maximum bytes forwarded per single `ToolProgress` chunk payload.
const MAX_PTY_PROGRESS_CHUNK_BYTES: usize = 4 * 1024;

/// Default quiet period before an interactive PTY command is considered waiting for input.
pub const DEFAULT_INPUT_WAIT_QUIET_MS: u64 = 2_000;

/// Default polling cadence for input-wait idle detection.
pub const DEFAULT_INPUT_WAIT_POLL_MS: u64 = 250;

/// Consecutive quiet polls required before emitting an input-wait notice.
pub const DEFAULT_INPUT_WAIT_POLLS: u32 = 2;

/// Window after user keyboard input during which input-wait notices are suppressed.
pub const DEFAULT_USER_PRESENT_MS: u64 = 10_000;

/// Grace window to drain buffered PTY master bytes after the child exits normally.
const PTY_DRAIN_WINDOW: Duration = Duration::from_millis(200);

/// Maximum retained length of the trailing line examined for input-wait detection.
const MAX_TAIL_LINE_BYTES: usize = 256;

/// Maximum number of input-wait notices accumulated in a single PTY run.
const MAX_INPUT_WAIT_NOTICES: usize = 32;

/// Tuning parameters for PTY input-wait idle detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyInputWaitConfig {
    /// Minimum silence duration since the last output before flagging input wait.
    pub quiet_threshold: Duration,
    /// Interval between input-wait checks.
    pub poll_interval: Duration,
    /// Consecutive checks that must observe quiet prompt state before notifying.
    pub consecutive_polls: u32,
    /// Suppress notices if the user typed within this window.
    pub user_present_window: Duration,
}

impl Default for PtyInputWaitConfig {
    fn default() -> Self {
        Self {
            quiet_threshold: Duration::from_millis(DEFAULT_INPUT_WAIT_QUIET_MS),
            poll_interval: Duration::from_millis(DEFAULT_INPUT_WAIT_POLL_MS),
            consecutive_polls: DEFAULT_INPUT_WAIT_POLLS,
            user_present_window: Duration::from_millis(DEFAULT_USER_PRESENT_MS),
        }
    }
}

/// Configuration for a single interactive PTY execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyExecutionConfig {
    /// Initial terminal dimensions (validated via [`PtySize::validate`]).
    pub size: PtySize,
    /// Overall execution timeout.
    pub timeout: Duration,
    /// Bounded event channel capacity.
    pub event_channel_capacity: usize,
    /// Input-wait idle detection tuning.
    pub input_wait: PtyInputWaitConfig,
    /// Output sink settings for middle-elision and optional spill-to-disk artifacts.
    pub output_sink: OutputSinkConfig,
}

impl Default for PtyExecutionConfig {
    fn default() -> Self {
        Self {
            size: PtySize::default(),
            timeout: Duration::from_secs(30),
            event_channel_capacity: DEFAULT_PTY_EVENT_CHANNEL_CAPACITY,
            input_wait: PtyInputWaitConfig::default(),
            output_sink: OutputSinkConfig::default(),
        }
    }
}

/// One live output chunk read from the PTY master.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOutputChunk {
    /// Strictly increasing sequence number starting at 1.
    pub seq: u64,
    /// Raw bytes received from the PTY master (ANSI sequences preserved for TUI renderers).
    pub raw: Vec<u8>,
    /// Sanitized plain-text representation of this chunk.
    pub sanitized: String,
}

/// Live events emitted over an [`ActivePtySession`]'s bounded channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    /// Raw + sanitized output chunk from the PTY master.
    Output(PtyOutputChunk),
    /// The child appears idle and waiting for keyboard input.
    InputWaitNotice { idle_ms: u64, tail_line: String },
    /// The PTY dimensions were updated via [`PtyControlHandle::resize`].
    Resized { size: PtySize },
    /// The PTY session terminated.
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
        cancelled: bool,
    },
}

/// Final outcome of an interactive PTY run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyRunOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub input_wait_detected: bool,
    pub input_wait_notices: Vec<String>,
    pub summary: OutputSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ToolArtifact>,
}

struct InputWaitTracker {
    last_output_at: Option<Instant>,
    last_input_at: Option<Instant>,
    tail_line: String,
    ended_with_newline: bool,
    quiet_streak: u32,
    waiting_for_input: bool,
    detected_any: bool,
    notices: Vec<String>,
}

impl InputWaitTracker {
    fn new() -> Self {
        Self {
            last_output_at: None,
            last_input_at: None,
            tail_line: String::new(),
            ended_with_newline: true,
            quiet_streak: 0,
            waiting_for_input: false,
            detected_any: false,
            notices: Vec::new(),
        }
    }

    fn record_output(&mut self, sanitized: &str, now: Instant) {
        if sanitized.is_empty() {
            return;
        }
        self.last_output_at = Some(now);
        self.quiet_streak = 0;
        self.waiting_for_input = false;
        self.ended_with_newline = sanitized.ends_with('\n');

        let trimmed_trailing_nl = sanitized.strip_suffix('\n').unwrap_or(sanitized);
        if let Some((_, last_seg)) = trimmed_trailing_nl.rsplit_once('\n') {
            self.tail_line = keep_tail_bytes(last_seg, MAX_TAIL_LINE_BYTES);
        } else if sanitized.contains('\n') {
            self.tail_line = keep_tail_bytes(trimmed_trailing_nl, MAX_TAIL_LINE_BYTES);
        } else {
            self.tail_line.push_str(sanitized);
            if self.tail_line.len() > MAX_TAIL_LINE_BYTES {
                self.tail_line = keep_tail_bytes(&self.tail_line, MAX_TAIL_LINE_BYTES);
            }
        }
    }

    fn record_input(&mut self, now: Instant) {
        self.last_input_at = Some(now);
        self.quiet_streak = 0;
        self.waiting_for_input = false;
    }

    fn poll(&mut self, now: Instant, cfg: PtyInputWaitConfig) -> Option<(u64, String)> {
        let last_output = self.last_output_at?;
        let idle = now.saturating_duration_since(last_output);
        if idle < cfg.quiet_threshold
            || !looks_like_input_wait(&self.tail_line, self.ended_with_newline)
        {
            self.quiet_streak = 0;
            self.waiting_for_input = false;
            return None;
        }
        self.quiet_streak = self.quiet_streak.saturating_add(1);
        if self.quiet_streak < cfg.consecutive_polls.max(1) {
            return None;
        }
        if self
            .last_input_at
            .is_some_and(|typed| now.saturating_duration_since(typed) < cfg.user_present_window)
        {
            return None;
        }
        if self.waiting_for_input {
            return None;
        }
        self.waiting_for_input = true;
        self.detected_any = true;
        let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
        let tail = self.tail_line.trim().to_owned();
        if self.notices.len() < MAX_INPUT_WAIT_NOTICES {
            self.notices.push(format!(
                "[pty waiting for input after {idle_ms}ms idle: {tail}]"
            ));
        }
        Some((idle_ms, tail))
    }
}

fn keep_tail_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    text.get(start..).unwrap_or_default().to_owned()
}

fn looks_like_input_wait(tail_line: &str, ended_with_newline: bool) -> bool {
    let trimmed = tail_line.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Cursor positioned right after printed text on an incomplete line (e.g. `Password: `).
    if !ended_with_newline {
        return true;
    }
    // Explicit prompt indicators even when followed by a newline.
    let lower = trimmed.to_ascii_lowercase();
    trimmed.ends_with('?')
        || trimmed.ends_with(':')
        || trimmed.ends_with('>')
        || lower.ends_with("[y/n]")
        || lower.ends_with("(y/n)")
        || lower.contains("press enter")
        || lower.contains("continue?")
}

struct PtySharedState {
    pid: u32,
    master: Mutex<Option<PtyMaster>>,
    writer: Mutex<Option<PtyWriter>>,
    child: Mutex<PtyChild>,
    terminated: AtomicBool,
    exited: AtomicBool,
    input_wait: Mutex<InputWaitTracker>,
    event_tx: mpsc::Sender<PtyEvent>,
}

impl PtySharedState {
    fn terminate_process_tree(&self) {
        if self.exited.load(Ordering::Acquire) {
            self.close_io();
            return;
        }
        if self.terminated.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(unix)]
        {
            // Kill the current foreground process group (if distinct) AND the child's session
            // process group (`PtySlave::spawn` called `setsid()`, so `pgid == pid`).
            if let Some(master) = lock_mutex(&self.master).as_ref() {
                if let Ok(fg_pgid) = master.foreground_pgid() {
                    if fg_pgid != 0 && fg_pgid != self.pid {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort foreground process-group teardown"
                        )]
                        let _ = oms_confinement::kill_process_group(fg_pgid);
                    }
                }
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort session process-group teardown"
            )]
            let _ = oms_confinement::kill_process_group(self.pid);
        }
        {
            let mut child = lock_mutex(&self.child);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort child termination"
            )]
            let _ = child.kill();
            // Briefly reap to avoid zombies when terminating synchronously on Drop.
            for _ in 0..20 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    self.exited.store(true, Ordering::Release);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        self.close_io();
    }

    fn close_io(&self) {
        let _writer = lock_mutex(&self.writer).take();
        let _master = lock_mutex(&self.master).take();
    }

    fn try_wait_child(&self) -> Result<Option<PtyExitStatus>, PtyError> {
        let mut child = lock_mutex(&self.child);
        let status = child.try_wait()?;
        if status.is_some() {
            self.exited.store(true, Ordering::Release);
        }
        Ok(status)
    }
}

/// Thread-safe handle for interacting with a live PTY execution: resize, send keyboard input,
/// inspect input-wait state, or terminate the process group cleanly.
#[derive(Clone)]
pub struct PtyControlHandle {
    shared: Arc<PtySharedState>,
}

impl std::fmt::Debug for PtyControlHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PtyControlHandle")
            .field("pid", &self.shared.pid)
            .field("exited", &self.shared.exited.load(Ordering::Acquire))
            .field("waiting_for_input", &self.is_waiting_for_input())
            .finish()
    }
}

impl PtyControlHandle {
    /// OS process ID of the PTY session leader.
    pub fn pid(&self) -> u32 {
        self.shared.pid
    }

    /// Resize the pseudoterminal to `size` (validated fail-closed).
    pub fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let validated = size.validate()?;
        let guard = lock_mutex(&self.shared.master);
        let Some(master) = guard.as_ref() else {
            return Err(PtyError::Io {
                context: "resize closed PTY",
                source: std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "PTY master is already closed",
                ),
            });
        };
        master.resize(validated)?;
        drop(guard);
        drop(
            self.shared
                .event_tx
                .try_send(PtyEvent::Resized { size: validated }),
        );
        Ok(())
    }

    /// Query the current pseudoterminal dimensions.
    pub fn size(&self) -> Result<PtySize, PtyError> {
        let guard = lock_mutex(&self.shared.master);
        let Some(master) = guard.as_ref() else {
            return Err(PtyError::Io {
                context: "query size of closed PTY",
                source: std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "PTY master is already closed",
                ),
            });
        };
        master.size()
    }

    /// Send raw keyboard input bytes to the PTY master and reset input-wait state.
    pub fn send_input(&self, bytes: &[u8]) -> Result<usize, SdkError> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut guard = lock_mutex(&self.shared.writer);
        let Some(writer) = guard.as_mut() else {
            return Err(SdkError::InvalidArgument(
                "PTY input stream is already closed".to_owned(),
            ));
        };
        writer
            .write_all(bytes)
            .map_err(|err| SdkError::Internal(format!("failed writing PTY input: {err}")))?;
        writer
            .flush()
            .map_err(|err| SdkError::Internal(format!("failed flushing PTY input: {err}")))?;
        drop(guard);
        lock_mutex(&self.shared.input_wait).record_input(Instant::now());
        Ok(bytes.len())
    }

    /// Send UTF-8 keyboard text to the PTY master.
    pub fn send_text(&self, text: &str) -> Result<usize, SdkError> {
        self.send_input(text.as_bytes())
    }

    /// Returns `true` if input-wait idle detection currently believes the process awaits input.
    pub fn is_waiting_for_input(&self) -> bool {
        lock_mutex(&self.shared.input_wait).waiting_for_input
    }

    /// Forcibly terminate the PTY child and its entire process group cleanly.
    pub fn kill(&self) {
        self.shared.terminate_process_tree();
    }
}

/// RAII handle owning a spawned interactive PTY process.
///
/// Dropping `ActivePtySession` before completion automatically terminates the child and its
/// entire process group and closes master descriptors so no processes or reader threads leak.
pub struct ActivePtySession {
    shared: Arc<PtySharedState>,
    config: PtyExecutionConfig,
    chunk_rx: mpsc::Receiver<Vec<u8>>,
    events_rx: Option<mpsc::Receiver<PtyEvent>>,
    reader_task: Option<tokio::task::JoinHandle<()>>,
    completed: bool,
}

impl std::fmt::Debug for ActivePtySession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActivePtySession")
            .field("pid", &self.shared.pid)
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl ActivePtySession {
    /// Spawn a command attached to a newly allocated cross-platform pseudoterminal.
    pub fn spawn(
        program: &Path,
        args: &[String],
        cwd: &Path,
        env: &[(String, String)],
        config: PtyExecutionConfig,
    ) -> Result<Self, SdkError> {
        let validated_size = config
            .size
            .validate()
            .map_err(|err| SdkError::InvalidArgument(err.to_string()))?;

        let pair = open_pty(validated_size)
            .map_err(|err| SdkError::Internal(format!("failed opening PTY: {err}")))?;
        let (master, slave) = pair.into_parts();
        let mut reader = master
            .try_clone_reader()
            .map_err(|err| SdkError::Internal(format!("failed cloning PTY reader: {err}")))?;
        let writer = master
            .try_clone_writer()
            .map_err(|err| SdkError::Internal(format!("failed cloning PTY writer: {err}")))?;

        let pty_command = build_pty_command(program, args, cwd, env);
        let child = slave
            .spawn(&pty_command)
            .map_err(|err| SdkError::Internal(format!("failed spawning PTY command: {err}")))?;
        let pid = child.id();

        let cap = config.event_channel_capacity.clamp(16, 4096);
        let (event_tx, event_rx) = mpsc::channel(cap);
        let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>(cap);

        let reader_task = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0_u8; MAX_PTY_READ_CHUNK_BYTES];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        let Some(slice) = buf.get(..count) else {
                            break;
                        };
                        if chunk_tx.blocking_send(slice.to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });

        let shared = Arc::new(PtySharedState {
            pid,
            master: Mutex::new(Some(master)),
            writer: Mutex::new(Some(writer)),
            child: Mutex::new(child),
            terminated: AtomicBool::new(false),
            exited: AtomicBool::new(false),
            input_wait: Mutex::new(InputWaitTracker::new()),
            event_tx,
        });

        Ok(Self {
            shared,
            config,
            chunk_rx,
            events_rx: Some(event_rx),
            reader_task: Some(reader_task),
            completed: false,
        })
    }

    /// Obtain a cloneable [`PtyControlHandle`] for live resize, keyboard input, and termination.
    pub fn control(&self) -> PtyControlHandle {
        PtyControlHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Take the bounded live [`PtyEvent`] receiver (output chunks, input-wait notices, resizes,
    /// and exit event). May be called at most once.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<PtyEvent>> {
        self.events_rx.take()
    }

    /// Drive the PTY session until exit, timeout, or cancellation, capturing output into
    /// [`OutputSink`] and optionally streaming bounded chunks/notices to `progress`.
    pub async fn wait_with_progress(
        mut self,
        mut cancel: CancelSignal,
        progress: Option<&ProgressReporter>,
    ) -> Result<PtyRunOutcome, SdkError> {
        let mut sink = OutputSink::new(self.config.output_sink.clone());
        let seq_counter = AtomicU64::new(0);
        let deadline = tokio::time::Instant::now() + self.config.timeout;
        let poll_interval = self
            .config
            .input_wait
            .poll_interval
            .max(Duration::from_millis(10));
        let mut status_ticker = tokio::time::interval(Duration::from_millis(10));
        status_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut wait_ticker = tokio::time::interval(poll_interval);
        wait_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut exit_status: Option<PtyExitStatus> = None;
        let mut timed_out = false;
        let mut cancelled = false;
        let mut reader_eof = false;

        loop {
            tokio::select! {
                biased;

                () = cancel.cancelled() => {
                    cancelled = true;
                    self.shared.terminate_process_tree();
                    break;
                }
                () = tokio::time::sleep_until(deadline) => {
                    timed_out = true;
                    self.shared.terminate_process_tree();
                    break;
                }
                maybe_chunk = self.chunk_rx.recv(), if !reader_eof => {
                    if let Some(raw) = maybe_chunk {
                        self.handle_raw_chunk(&raw, &seq_counter, &mut sink, progress).await?;
                    } else {
                        reader_eof = true;
                        if exit_status.is_some() {
                            break;
                        }
                    }
                }
                _ = status_ticker.tick() => {
                    if let Some(status) = self.shared.try_wait_child().map_err(|err| {
                        SdkError::Internal(format!("failed polling PTY child status: {err}"))
                    })? {
                        exit_status = Some(status);
                        break;
                    }
                }
                _ = wait_ticker.tick() => {
                    let notice = lock_mutex(&self.shared.input_wait)
                        .poll(Instant::now(), self.config.input_wait);
                    if let Some((idle_ms, tail_line)) = notice {
                        drop(self.shared.event_tx.try_send(PtyEvent::InputWaitNotice {
                            idle_ms,
                            tail_line: tail_line.clone(),
                        }));
                        if let Some(reporter) = progress {
                            let msg = format!(
                                "PTY command appears to be waiting for input ({idle_ms}ms idle): {tail_line}"
                            );
                            reporter.emit(msg, Some(sink.total_bytes()), None).await?;
                        }
                    }
                }
            }
        }

        // On normal exit, drain remaining buffered PTY output briefly before closing master.
        if exit_status.is_some() && !reader_eof {
            let drain_deadline = tokio::time::Instant::now() + PTY_DRAIN_WINDOW;
            while let Ok(Some(raw)) =
                tokio::time::timeout_at(drain_deadline, self.chunk_rx.recv()).await
            {
                self.handle_raw_chunk(&raw, &seq_counter, &mut sink, progress)
                    .await?;
            }
        }

        self.shared.close_io();
        if let Some(reader_task) = self.reader_task.take() {
            drop(tokio::time::timeout(Duration::from_millis(200), reader_task).await);
        }
        self.completed = true;

        let exit_code = exit_status.and_then(PtyExitStatus::code);
        let signal = exit_status.and_then(PtyExitStatus::signal);
        drop(self.shared.event_tx.try_send(PtyEvent::Exited {
            exit_code,
            signal,
            timed_out,
            cancelled,
        }));

        let summary = sink.finish();
        let artifact = summary.to_tool_artifact();
        let (input_wait_detected, input_wait_notices) = {
            let tracker = lock_mutex(&self.shared.input_wait);
            (tracker.detected_any, tracker.notices.clone())
        };

        Ok(PtyRunOutcome {
            exit_code,
            signal,
            timed_out,
            cancelled,
            input_wait_detected,
            input_wait_notices,
            summary,
            artifact,
        })
    }

    async fn handle_raw_chunk(
        &self,
        raw: &[u8],
        seq_counter: &AtomicU64,
        sink: &mut OutputSink,
        progress: Option<&ProgressReporter>,
    ) -> Result<(), SdkError> {
        let lossy = String::from_utf8_lossy(raw);
        let normalized = if lossy.contains('\r') {
            lossy.replace("\r\n", "\n").replace('\r', "\n")
        } else {
            lossy.into_owned()
        };
        let sanitized = sanitize_terminal_text(&normalized);
        sink.push_bytes(raw);
        lock_mutex(&self.shared.input_wait).record_output(&sanitized, Instant::now());

        let seq = seq_counter
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        drop(
            self.shared
                .event_tx
                .try_send(PtyEvent::Output(PtyOutputChunk {
                    seq,
                    raw: raw.to_vec(),
                    sanitized: sanitized.clone(),
                })),
        );

        if let Some(reporter) = progress {
            if !sanitized.is_empty() {
                let bytes = sanitized.as_bytes();
                let payload = bytes
                    .get(..bytes.len().min(MAX_PTY_PROGRESS_CHUNK_BYTES))
                    .unwrap_or_default()
                    .to_vec();
                reporter
                    .emit_with_chunk("pty output chunk", Some(sink.total_bytes()), None, payload)
                    .await?;
            }
        }
        Ok(())
    }
}

impl Drop for ActivePtySession {
    fn drop(&mut self) {
        if self.completed {
            self.shared.close_io();
        } else {
            self.shared.terminate_process_tree();
        }
    }
}

fn build_pty_command(
    program: &Path,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> PtyCommand {
    let mut cmd = PtyCommand::new(program);
    cmd.args(args);
    cmd.current_dir(cwd);
    cmd.env_clear();
    for (key, val) in system_variables() {
        cmd.env(key, val);
    }
    let mut has_rich_term = false;
    for (key, val) in env {
        if key == "TERM" && val != "dumb" {
            has_rich_term = true;
        }
        if key == "TERM" && val == "dumb" {
            continue;
        }
        cmd.env(key, val);
    }
    if !has_rich_term {
        cmd.env("TERM", "xterm-256color");
    }
    cmd
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_wait_heuristic_recognizes_prompts_without_false_positives_on_logs() {
        assert!(looks_like_input_wait("Enter password: ", false));
        assert!(looks_like_input_wait("Continue? [y/N]", true));
        assert!(looks_like_input_wait("Proceed?", true));
        assert!(!looks_like_input_wait("Compiling crate v0.1.0", true));
        assert!(!looks_like_input_wait("", false));
    }
}
