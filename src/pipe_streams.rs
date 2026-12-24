//! Bounded live stream ring buffers and `proc://<id>/streams` snapshot inspection.
//!
//! Modeled on `PipeStreams` in `proc-protocol.ts` and `job-output.ts`: each background job or
//! managed shell execution records bounded, UTF-8-safe, sanitized ring buffers per stream
//! (`stdout`, `stderr`, combined output, pipeline stages, or redirected files) addressable via
//! `proc://<id>/streams` and `proc://<id>/streams/<stream_id>`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use oms_sdk::{SdkError, sanitize_terminal_text};
use serde::{Deserialize, Serialize};

use crate::output_sink::truncate_tail_utf8;

/// Default maximum in-memory ring buffer size per recorded stream (256 KiB).
pub const DEFAULT_STREAM_RING_BYTES: usize = 256 * 1024;

/// Hard upper bound on per-stream ring buffer memory (4 MiB).
pub const MAX_STREAM_RING_BYTES: usize = 4 * 1024 * 1024;

/// Maximum distinct streams tracked for a single job (`CS-37`).
pub const MAX_STREAMS_PER_JOB: usize = 32;

/// Stream classification inside [`PipeStreams`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeStreamKind {
    Combined,
    Stdout,
    Stderr,
    Pipe,
    File,
}

impl PipeStreamKind {
    /// Short lowercase name used in `proc://<id>/streams` listings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Combined => "combined",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Pipe => "pipe",
            Self::File => "file",
        }
    }
}

/// Serializable metadata describing one recorded stream inside a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeStreamInfo {
    pub id: u32,
    pub uri: String,
    pub kind: PipeStreamKind,
    pub label: String,
    pub producer: String,
    pub consumer: String,
    pub open: bool,
    pub total_bytes: u64,
    pub dropped_prefix_bytes: u64,
    pub total_lines: u64,
    pub first_kept_line: u64,
    pub binary: bool,
}

/// One paged read from `proc://<id>/streams/<stream_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeStreamPage {
    pub stream_id: u32,
    pub uri: String,
    pub first_kept_line: u64,
    pub from_line: u64,
    pub lines: Vec<String>,
    pub total_lines: u64,
    pub dropped_prefix_bytes: u64,
    pub binary: bool,
    pub open: bool,
}

/// Point-in-time snapshot of all streams owned by a job (`proc://<id>/streams`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeStreamsSnapshot {
    pub job_id: String,
    pub uri: String,
    pub streams: Vec<PipeStreamInfo>,
}

impl PipeStreamsSnapshot {
    /// Render a human-readable `proc://<id>/streams` directory listing.
    pub fn format_listing(&self) -> String {
        if self.streams.is_empty() {
            return format!("{} has no recorded streams yet.", self.job_id);
        }
        self.streams
            .iter()
            .map(|info| {
                let state = if info.kind == PipeStreamKind::File {
                    "file"
                } else if info.open {
                    "open"
                } else {
                    "closed"
                };
                format!(
                    "{} {} {} {} lines, {} B — {} -> {}",
                    info.uri,
                    info.kind.as_str(),
                    state,
                    info.total_lines,
                    info.total_bytes,
                    info.producer,
                    info.consumer
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

struct StreamSlot {
    id: u32,
    kind: PipeStreamKind,
    label: String,
    producer: String,
    consumer: String,
    open: bool,
    binary: bool,
    total_bytes: u64,
    dropped_prefix_bytes: u64,
    total_lines: u64,
    first_kept_line: u64,
    ring: String,
    max_ring_bytes: usize,
}

impl StreamSlot {
    fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);
        if bytes.contains(&0) {
            self.binary = true;
            self.ring.clear();
            return;
        }
        if self.binary {
            return;
        }
        let lossy = String::from_utf8_lossy(bytes);
        let normalized = if lossy.contains('\r') {
            lossy.replace("\r\n", "\n").replace('\r', "\n")
        } else {
            lossy.into_owned()
        };
        let sanitized = sanitize_terminal_text(&normalized);
        let new_newlines = sanitized.bytes().filter(|byte| *byte == b'\n').count() as u64;
        self.total_lines = self.total_lines.saturating_add(new_newlines);

        if sanitized.len() >= self.max_ring_bytes {
            let dropped_old = self.ring.len() as u64;
            let kept = truncate_tail_utf8(&sanitized, self.max_ring_bytes);
            let dropped_new = sanitized.len().saturating_sub(kept.len()) as u64;
            let dropped_old_lines = self.ring.bytes().filter(|byte| *byte == b'\n').count() as u64;
            let dropped_new_lines = sanitized
                .get(..sanitized.len().saturating_sub(kept.len()))
                .unwrap_or_default()
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count() as u64;
            self.dropped_prefix_bytes = self
                .dropped_prefix_bytes
                .saturating_add(dropped_old)
                .saturating_add(dropped_new);
            self.first_kept_line = self
                .first_kept_line
                .saturating_add(dropped_old_lines)
                .saturating_add(dropped_new_lines);
            kept.clone_into(&mut self.ring);
            return;
        }

        self.ring.push_str(&sanitized);
        if self.ring.len() > self.max_ring_bytes {
            let kept = truncate_tail_utf8(&self.ring, self.max_ring_bytes);
            let drop_bytes = self.ring.len().saturating_sub(kept.len());
            let dropped_lines = self
                .ring
                .get(..drop_bytes)
                .unwrap_or_default()
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count() as u64;
            self.dropped_prefix_bytes = self.dropped_prefix_bytes.saturating_add(drop_bytes as u64);
            self.first_kept_line = self.first_kept_line.saturating_add(dropped_lines);
            self.ring = kept.to_owned();
        }
    }

    fn info(&self, job_id: &str) -> PipeStreamInfo {
        let complete_or_partial_lines = if self.total_bytes == 0 {
            0
        } else if self.ring.ends_with('\n') {
            self.total_lines
        } else {
            self.total_lines.saturating_add(1)
        };
        PipeStreamInfo {
            id: self.id,
            uri: format!("proc://{job_id}/streams/{}", self.id),
            kind: self.kind,
            label: self.label.clone(),
            producer: self.producer.clone(),
            consumer: self.consumer.clone(),
            open: self.open,
            total_bytes: self.total_bytes,
            dropped_prefix_bytes: self.dropped_prefix_bytes,
            total_lines: complete_or_partial_lines,
            first_kept_line: self.first_kept_line,
            binary: self.binary,
        }
    }

    fn read_lines(&self, job_id: &str, from_line: u64, max_lines: usize) -> PipeStreamPage {
        let uri = format!("proc://{job_id}/streams/{}", self.id);
        let total_lines = self.info(job_id).total_lines;
        if self.binary || max_lines == 0 {
            return PipeStreamPage {
                stream_id: self.id,
                uri,
                first_kept_line: self.first_kept_line,
                from_line: from_line.max(self.first_kept_line),
                lines: Vec::new(),
                total_lines,
                dropped_prefix_bytes: self.dropped_prefix_bytes,
                binary: self.binary,
                open: self.open,
            };
        }
        let effective_from = from_line.max(self.first_kept_line).max(1);
        let skip = usize::try_from(effective_from.saturating_sub(self.first_kept_line))
            .unwrap_or(usize::MAX);
        let lines: Vec<String> = self
            .ring
            .lines()
            .skip(skip)
            .take(max_lines)
            .map(ToOwned::to_owned)
            .collect();
        PipeStreamPage {
            stream_id: self.id,
            uri,
            first_kept_line: self.first_kept_line,
            from_line: effective_from,
            lines,
            total_lines,
            dropped_prefix_bytes: self.dropped_prefix_bytes,
            binary: false,
            open: self.open,
        }
    }

    fn read_tail_lines(&self, job_id: &str, max_lines: usize) -> PipeStreamPage {
        let total_lines = self.info(job_id).total_lines;
        let from_line = total_lines
            .saturating_sub(max_lines as u64)
            .saturating_add(1)
            .max(self.first_kept_line);
        self.read_lines(job_id, from_line, max_lines)
    }
}

struct PipeStreamsInner {
    job_id: String,
    max_ring_bytes: usize,
    streams: Vec<StreamSlot>,
}

/// Thread-safe collection of bounded live streams for a background job (`proc://<id>/streams`).
#[derive(Clone)]
pub struct PipeStreams {
    inner: Arc<Mutex<PipeStreamsInner>>,
}

impl std::fmt::Debug for PipeStreams {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.snapshot();
        formatter
            .debug_struct("PipeStreams")
            .field("job_id", &snap.job_id)
            .field("uri", &snap.uri)
            .field("stream_count", &snap.streams.len())
            .finish()
    }
}

impl PipeStreams {
    /// Create a new [`PipeStreams`] recorder for `job_id`.
    pub fn new(job_id: impl Into<String>, max_ring_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PipeStreamsInner {
                job_id: job_id.into(),
                max_ring_bytes: max_ring_bytes.clamp(1024, MAX_STREAM_RING_BYTES),
                streams: Vec::new(),
            })),
        }
    }

    /// Canonical `proc://<id>/streams` URI for this job.
    pub fn uri(&self) -> String {
        let guard = lock_streams(&self.inner);
        format!("proc://{}/streams", guard.job_id)
    }

    /// Register a new stream slot and return its 0-based `stream_id`.
    pub fn register_stream(
        &self,
        kind: PipeStreamKind,
        label: impl Into<String>,
        producer: impl Into<String>,
        consumer: impl Into<String>,
    ) -> Result<u32, SdkError> {
        let mut guard = lock_streams(&self.inner);
        if guard.streams.len() >= MAX_STREAMS_PER_JOB {
            return Err(SdkError::InvalidArgument(format!(
                "job `{}` exceeded maximum of {MAX_STREAMS_PER_JOB} streams",
                guard.job_id
            )));
        }
        let id = u32::try_from(guard.streams.len())
            .map_err(|_| SdkError::Internal("stream ID overflow".to_owned()))?;
        let max_ring_bytes = guard.max_ring_bytes;
        guard.streams.push(StreamSlot {
            id,
            kind,
            label: label.into(),
            producer: producer.into(),
            consumer: consumer.into(),
            open: true,
            binary: false,
            total_bytes: 0,
            dropped_prefix_bytes: 0,
            total_lines: 0,
            first_kept_line: 1,
            ring: String::new(),
            max_ring_bytes,
        });
        Ok(id)
    }

    /// Append bytes to stream `stream_id`.
    pub fn push_bytes(&self, stream_id: u32, bytes: &[u8]) {
        let mut guard = lock_streams(&self.inner);
        if let Some(slot) = guard.streams.get_mut(stream_id as usize) {
            slot.push_bytes(bytes);
        }
    }

    /// Mark stream `stream_id` as closed (EOF observed).
    pub fn close_stream(&self, stream_id: u32) {
        let mut guard = lock_streams(&self.inner);
        if let Some(slot) = guard.streams.get_mut(stream_id as usize) {
            slot.open = false;
        }
    }

    /// Mark all streams as closed.
    pub fn close_all(&self) {
        let mut guard = lock_streams(&self.inner);
        for slot in &mut guard.streams {
            slot.open = false;
        }
    }

    /// Take an immutable snapshot of `proc://<id>/streams`.
    pub fn snapshot(&self) -> PipeStreamsSnapshot {
        let guard = lock_streams(&self.inner);
        let streams = guard
            .streams
            .iter()
            .map(|slot| slot.info(&guard.job_id))
            .collect();
        PipeStreamsSnapshot {
            uri: format!("proc://{}/streams", guard.job_id),
            job_id: guard.job_id.clone(),
            streams,
        }
    }

    /// Format the `proc://<id>/streams` directory listing.
    pub fn format_listing(&self) -> String {
        self.snapshot().format_listing()
    }

    /// Read up to `max_lines` starting at 1-indexed `from_line` from stream `stream_id`.
    pub fn read_lines(
        &self,
        stream_id: u32,
        from_line: u64,
        max_lines: usize,
    ) -> Option<PipeStreamPage> {
        let guard = lock_streams(&self.inner);
        let slot = guard.streams.get(stream_id as usize)?;
        Some(slot.read_lines(&guard.job_id, from_line, max_lines))
    }

    /// Read the most recent `max_lines` from stream `stream_id`.
    pub fn read_tail_lines(&self, stream_id: u32, max_lines: usize) -> Option<PipeStreamPage> {
        let guard = lock_streams(&self.inner);
        let slot = guard.streams.get(stream_id as usize)?;
        Some(slot.read_tail_lines(&guard.job_id, max_lines))
    }
}

fn lock_streams(mutex: &Mutex<PipeStreamsInner>) -> MutexGuard<'_, PipeStreamsInner> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_streams_tracks_bounded_ring_and_formats_proc_snapshot() {
        let streams = PipeStreams::new("build-1", 1024);
        let out_id = streams
            .register_stream(PipeStreamKind::Stdout, "stdout", "cargo build", "stdout")
            .expect("register stdout");
        let err_id = streams
            .register_stream(PipeStreamKind::Stderr, "stderr", "cargo build", "stderr")
            .expect("register stderr");

        streams.push_bytes(out_id, b"step 1\nstep 2\n");
        streams.push_bytes(err_id, b"warning: unused\n");
        streams.close_stream(out_id);

        let snap = streams.snapshot();
        assert_eq!(snap.uri, "proc://build-1/streams");
        assert_eq!(snap.streams.len(), 2);
        assert_eq!(snap.streams[0].uri, "proc://build-1/streams/0");
        assert!(!snap.streams[0].open);
        assert!(snap.streams[1].open);
        assert!(snap.format_listing().contains("proc://build-1/streams/0"));

        let page = streams.read_lines(out_id, 1, 10).expect("page");
        assert_eq!(page.lines, vec!["step 1", "step 2"]);

        // Binary detection marks stream binary and omits raw bytes.
        let bin_id = streams
            .register_stream(PipeStreamKind::Pipe, "pipe", "gzip", "out")
            .expect("register bin");
        streams.push_bytes(bin_id, b"abc\0def");
        let bin_page = streams.read_lines(bin_id, 1, 10).expect("bin page");
        assert!(bin_page.binary);
        assert_eq!(bin_page.lines, Vec::<String>::new());
    }
}
