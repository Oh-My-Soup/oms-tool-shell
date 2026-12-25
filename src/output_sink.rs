//! Bounded streaming output capture with middle-elision, per-line column capping, and
//! redacted spill-to-disk artifact creation (`local://<id>.log`) in the session scratch directory.
//!
//! - Retains a configurable head window plus a rolling tail window within `inline_max_bytes`,
//!   eliding the middle on whole-line boundaries when output overflows.
//! - Applies an optional per-line UTF-8 byte cap (`max_columns`) with `…` markers while preserving
//!   the full uncapped stream in the spill artifact.
//! - Lazily allocates a bounded, uniquely named, private spill artifact (`local://<id>.log`,
//!   default cap 16 MiB with head + rolling tail and `[ARTIFACT TRUNCATED: ...]` notice) ONLY when
//!   output overflows the inline view or hits the column cap AND a secret redactor is attached
//!   (`CS-49`, `CS-55`).
//! - Computes the SHA-256 [`ContentDigest`] incrementally over the redacted bytes and builds a
//!   structured [`oms_contracts::ToolArtifact`] with [`oms_contracts::BlobRef`].

mod spill;
#[cfg(test)]
mod tests;
mod text_stream;
mod types;

use std::{collections::VecDeque, fmt, path::PathBuf, sync::Arc};

use oms_contracts::ContentDigest;
use oms_sdk::sanitize_terminal_text;

use self::spill::SpillWriter;
pub(crate) use self::{spill::is_windows_reserved_device_name, text_stream::TextStream};
pub use self::{
    spill::{OutputArtifactError, spill_artifact_uri, validate_artifact_id},
    types::{
        ColumnTruncatedRange, DEFAULT_ARTIFACT_HEAD_BYTES, DEFAULT_ARTIFACT_MAX_BYTES,
        DEFAULT_HEAD_BYTES, DEFAULT_INLINE_MAX_BYTES, MAX_ARTIFACT_BYTES_CAP, OutputRedactor,
        OutputSinkConfig, OutputSummary,
    },
};

const ELLIPSIS: &str = "\u{2026}";
const ELLIPSIS_BYTES: usize = 3;

/// Streaming bounded output sink with middle-elision and bounded spill-to-disk artifacts.
#[expect(
    clippy::struct_excessive_bools,
    reason = "internal streaming parser tracks independent state flags across incremental chunks"
)]
pub struct OutputSink {
    inline_max_bytes: usize,
    head_limit: usize,
    max_columns: usize,
    collapse_carriage_returns: bool,
    artifact_max_bytes: usize,
    artifact_head_budget: usize,
    artifact_tail_budget: usize,
    scratch_dir: Option<PathBuf>,
    artifact_id: Option<String>,
    redactor: Option<Arc<dyn OutputRedactor>>,

    head: String,
    head_lines: u64,
    tail: String,
    total_lines: u64,
    total_bytes: u64,
    saw_data: bool,
    truncated: bool,
    pending_cr: bool,
    pending_utf8: Vec<u8>,

    current_line_bytes: usize,
    column_ellipsis_added: bool,
    column_dropped_bytes: u64,
    column_truncated_lines: u64,
    column_first_cut_line: u64,
    column_last_cut_line: u64,

    spilling: bool,
    spill_writer: Option<SpillWriter>,
    artifact_redactor: Option<Box<dyn OutputRedactor>>,
    artifact_head_written: usize,
    artifact_head_closed: bool,
    artifact_tail_ring: VecDeque<u8>,
    artifact_tail_incoming_bytes: u64,
    artifact_elided_bytes: u64,
    artifact_error: Option<OutputArtifactError>,
    finalized: bool,
}

impl fmt::Debug for OutputSink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutputSink")
            .field("inline_max_bytes", &self.inline_max_bytes)
            .field("head_limit", &self.head_limit)
            .field("total_bytes", &self.total_bytes)
            .field("total_lines", &self.total_lines)
            .field("truncated", &self.truncated)
            .field("spilling", &self.spilling)
            .field("artifact_error", &self.artifact_error)
            .finish_non_exhaustive()
    }
}

impl OutputSink {
    /// Construct a new [`OutputSink`] with the provided configuration.
    pub fn new(config: OutputSinkConfig) -> Self {
        let inline_max_bytes = config.inline_max_bytes.max(1);
        let head_limit = config.head_bytes.min(inline_max_bytes / 2);
        let artifact_max_bytes = config.artifact_max_bytes.min(MAX_ARTIFACT_BYTES_CAP);
        let artifact_head_budget = config
            .artifact_head_bytes
            .min(artifact_max_bytes / 2)
            .min(artifact_max_bytes);
        let artifact_tail_budget = artifact_max_bytes.saturating_sub(artifact_head_budget);

        Self {
            inline_max_bytes,
            head_limit,
            max_columns: config.max_columns,
            collapse_carriage_returns: config.collapse_carriage_returns,
            artifact_max_bytes,
            artifact_head_budget,
            artifact_tail_budget,
            scratch_dir: config.scratch_dir,
            artifact_id: config.artifact_id,
            redactor: config.redactor,
            head: String::new(),
            head_lines: 0,
            tail: String::new(),
            total_lines: 0,
            total_bytes: 0,
            saw_data: false,
            truncated: false,
            pending_cr: false,
            pending_utf8: Vec::new(),
            current_line_bytes: 0,
            column_ellipsis_added: false,
            column_dropped_bytes: 0,
            column_truncated_lines: 0,
            column_first_cut_line: 0,
            column_last_cut_line: 0,
            spilling: false,
            spill_writer: None,
            artifact_redactor: None,
            artifact_head_written: 0,
            artifact_head_closed: false,
            artifact_tail_ring: VecDeque::new(),
            artifact_tail_incoming_bytes: 0,
            artifact_elided_bytes: 0,
            artifact_error: None,
            finalized: false,
        }
    }

    /// Push raw output bytes into the sink, handling UTF-8 sequences split across chunks cleanly.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if self.finalized || bytes.is_empty() {
            return;
        }
        let mut combined;
        let slice = if self.pending_utf8.is_empty() {
            bytes
        } else {
            combined = std::mem::take(&mut self.pending_utf8);
            combined.extend_from_slice(bytes);
            combined.as_slice()
        };

        let mut decoded = String::with_capacity(slice.len());
        let mut remainder: &[u8] = &[];
        let mut consumed_bytes = 0usize;
        for chunk in slice.utf8_chunks() {
            let valid = chunk.valid();
            decoded.push_str(valid);
            consumed_bytes = consumed_bytes.saturating_add(valid.len());
            let invalid = chunk.invalid();
            if !invalid.is_empty() {
                consumed_bytes = consumed_bytes.saturating_add(invalid.len());
                let at_end = consumed_bytes == slice.len();
                if at_end && str::from_utf8(invalid).is_err_and(|err| err.error_len().is_none()) {
                    // Incomplete multi-byte sequence at the very end of this read chunk; defer it.
                    remainder = invalid;
                } else {
                    decoded.push(char::REPLACEMENT_CHARACTER);
                }
            }
        }
        if !remainder.is_empty() {
            self.pending_utf8.extend_from_slice(remainder);
        }
        if !decoded.is_empty() {
            self.push_str(&decoded);
        }
    }

    /// Push a UTF-8 string chunk into the sink.
    pub fn push_str(&mut self, raw_chunk: &str) {
        if self.finalized || raw_chunk.is_empty() {
            return;
        }
        let clean = if self.collapse_carriage_returns {
            self.collapse_cr_and_sanitize(raw_chunk)
        } else {
            let normalized = self.normalize_cr(raw_chunk);
            sanitize_terminal_text(&normalized)
        };
        if clean.is_empty() {
            return;
        }
        self.store_clean_chunk(&clean);
    }

    /// Total sanitized bytes observed so far.
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Whether output has been truncated or elided.
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Current inline preview (with middle-elision marker if overflowed) without finalizing.
    pub fn preview(&self) -> String {
        self.compose_body().body
    }

    /// Finalize the sink, flush/close any spill artifact file, and return the [`OutputSummary`].
    pub fn finish(mut self) -> OutputSummary {
        if !self.pending_utf8.is_empty() {
            let leftover = std::mem::take(&mut self.pending_utf8);
            let lossy = String::from_utf8_lossy(&leftover).into_owned();
            self.push_str(&lossy);
        }
        if self.pending_cr {
            self.pending_cr = false;
            self.store_clean_chunk("\n");
        }
        self.finalized = true;

        let finalized_artifact = self.finalize_spill_writer();
        let composed = self.compose_body();
        if composed.elided_bytes.is_some() {
            self.truncated = true;
        }
        let total_lines = if self.saw_data {
            self.total_lines.saturating_add(1)
        } else {
            0
        };

        let (artifact_id, artifact_uri, artifact_path, artifact_digest, artifact_byte_size) =
            match finalized_artifact {
                Some((id, path, digest, size)) => (
                    Some(id.clone()),
                    Some(spill_artifact_uri(&id)),
                    Some(path),
                    Some(digest),
                    Some(size),
                ),
                None => (None, None, None, None, None),
            };

        let artifact_elided_bytes = if self.artifact_error.is_none()
            && artifact_id.is_some()
            && self.artifact_elided_bytes > 0
        {
            Some(self.artifact_elided_bytes)
        } else {
            None
        };

        OutputSummary {
            output: composed.body,
            truncated: self.truncated,
            total_lines,
            total_bytes: self.total_bytes,
            output_lines: composed.output_lines,
            output_bytes: composed.output_bytes,
            elided_bytes: composed.elided_bytes,
            elided_lines: composed.elided_lines,
            column_dropped_bytes: (self.column_dropped_bytes > 0)
                .then_some(self.column_dropped_bytes),
            column_truncated_lines: (self.column_truncated_lines > 0)
                .then_some(self.column_truncated_lines),
            column_truncated_range: (self.column_first_cut_line > 0).then_some(
                ColumnTruncatedRange {
                    first: self.column_first_cut_line,
                    last: self.column_last_cut_line,
                },
            ),
            column_max: (self.column_truncated_lines > 0).then_some(self.max_columns),
            artifact_id,
            artifact_uri,
            artifact_path,
            artifact_digest,
            artifact_byte_size,
            artifact_elided_bytes,
            artifact_error: self.artifact_error,
        }
    }

    fn normalize_cr(&mut self, text: &str) -> String {
        if !self.pending_cr && !text.contains('\r') {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len().saturating_add(1));
        let mut chars = text.chars().peekable();
        if self.pending_cr {
            self.pending_cr = false;
            out.push('\n');
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
        }
        while let Some(ch) = chars.next() {
            if ch == '\r' {
                if chars.peek().is_none() {
                    self.pending_cr = true;
                } else {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    out.push('\n');
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn collapse_cr_and_sanitize(&mut self, text: &str) -> String {
        let mut clean = if text.contains('\r') {
            text.split('\r')
                .map(sanitize_terminal_text)
                .collect::<Vec<_>>()
                .join("\r")
        } else {
            sanitize_terminal_text(text)
        };
        if self.pending_cr {
            self.pending_cr = false;
            clean.insert(0, '\r');
        }
        if !clean.contains('\r') {
            return clean;
        }
        if clean.ends_with('\r') {
            clean.truncate(clean.trim_end_matches('\r').len());
            self.pending_cr = true;
            if clean.is_empty() {
                return String::new();
            }
        }
        let after_crlf = clean.replace("\r\n", "\n");
        if !after_crlf.contains('\r') {
            return after_crlf;
        }
        let mut lines: Vec<&str> = after_crlf.split('\n').collect();
        if let Some(first) = lines.first_mut() {
            if let Some((_, after)) = first.rsplit_once('\r') {
                self.rewind_uncommitted_line();
                *first = after;
            }
        }
        for line in lines.iter_mut().skip(1) {
            if let Some((_, after)) = line.rsplit_once('\r') {
                *line = after;
            }
        }
        lines.join("\n")
    }

    fn rewind_uncommitted_line(&mut self) {
        if !self.tail.is_empty() {
            let cut = self.tail.rfind('\n').map_or(0, |pos| pos.saturating_add(1));
            let removed = self.tail.len().saturating_sub(cut);
            self.tail.truncate(cut);
            self.total_bytes = self.total_bytes.saturating_sub(removed as u64);
            if cut > 0 || self.head.is_empty() || self.head.ends_with('\n') {
                self.current_line_bytes = 0;
                self.column_ellipsis_added = false;
                return;
            }
        }
        if !self.head.is_empty() && !self.head.ends_with('\n') {
            let cut = self.head.rfind('\n').map_or(0, |pos| pos.saturating_add(1));
            let removed = self.head.len().saturating_sub(cut);
            self.head.truncate(cut);
            self.total_bytes = self.total_bytes.saturating_sub(removed as u64);
        }
        self.current_line_bytes = 0;
        self.column_ellipsis_added = false;
    }

    fn store_clean_chunk(&mut self, chunk: &str) {
        let raw_bytes = chunk.len() as u64;
        let first_line = self.total_lines.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(raw_bytes);
        self.saw_data = true;
        self.total_lines = self.total_lines.saturating_add(count_newlines(chunk));

        let dropped_before = self.column_dropped_bytes;
        let capped = if self.max_columns > 0 {
            self.apply_column_cap(chunk, first_line)
        } else {
            chunk.to_owned()
        };
        // The marker for a cut can be longer than what it replaces, so the lengths prove nothing.
        let capped_this_chunk = self.column_dropped_bytes > dropped_before;
        let tail_budget = self.inline_max_bytes.saturating_sub(self.head.len());
        let will_overflow = self.tail.len().saturating_add(capped.len()) > tail_budget;

        if self.can_spill() && (self.spilling || capped_this_chunk || will_overflow) {
            self.mirror_to_artifact(chunk);
        }

        if capped.is_empty() {
            return;
        }

        let mut remaining_for_tail = capped.as_str();
        // Once the tail holds something, later text in the head would come before it.
        let is_head_open = self.tail.is_empty() && self.head.len() < self.head_limit;
        if is_head_open {
            let room = self.head_limit.saturating_sub(self.head.len());
            if remaining_for_tail.len() <= room {
                self.head.push_str(remaining_for_tail);
                self.head_lines = self
                    .head_lines
                    .saturating_add(count_newlines(remaining_for_tail));
                return;
            }
            let head_prefix = truncate_head_utf8(remaining_for_tail, room);
            if !head_prefix.is_empty() {
                self.head.push_str(head_prefix);
                self.head_lines = self.head_lines.saturating_add(count_newlines(head_prefix));
                remaining_for_tail = remaining_for_tail
                    .get(head_prefix.len()..)
                    .unwrap_or_default();
            }
        }

        self.push_tail(remaining_for_tail);
    }

    fn apply_column_cap(&mut self, chunk: &str, mut line_no: u64) -> String {
        let max_cols = self.max_columns;
        let mut out = String::with_capacity(chunk.len());
        let mut parts = chunk.split('\n').peekable();

        while let Some(segment) = parts.next() {
            if !segment.is_empty() {
                if self.column_ellipsis_added {
                    self.column_dropped_bytes = self
                        .column_dropped_bytes
                        .saturating_add(segment.len() as u64);
                } else {
                    let room = max_cols.saturating_sub(self.current_line_bytes);
                    if segment.len() <= room {
                        out.push_str(segment);
                        self.current_line_bytes =
                            self.current_line_bytes.saturating_add(segment.len());
                    } else {
                        let head_room = room.saturating_sub(ELLIPSIS_BYTES);
                        let kept = truncate_head_utf8(segment, head_room);
                        out.push_str(kept);
                        out.push_str(ELLIPSIS);
                        let dropped = segment.len().saturating_sub(kept.len());
                        self.column_dropped_bytes =
                            self.column_dropped_bytes.saturating_add(dropped as u64);
                        self.column_truncated_lines = self.column_truncated_lines.saturating_add(1);
                        if self.column_first_cut_line == 0 {
                            self.column_first_cut_line = line_no;
                        }
                        self.column_last_cut_line = line_no;
                        self.current_line_bytes = self
                            .current_line_bytes
                            .saturating_add(kept.len())
                            .saturating_add(ELLIPSIS_BYTES);
                        self.column_ellipsis_added = true;
                    }
                }
            }
            if parts.peek().is_some() {
                out.push('\n');
                self.current_line_bytes = 0;
                self.column_ellipsis_added = false;
                line_no = line_no.saturating_add(1);
            }
        }
        out
    }

    fn push_tail(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        let budget = self.inline_max_bytes.saturating_sub(self.head.len());
        if self.tail.len().saturating_add(chunk.len()) <= budget {
            self.tail.push_str(chunk);
            return;
        }
        self.truncated = true;
        if chunk.len() >= budget {
            truncate_tail_utf8(chunk, budget).clone_into(&mut self.tail);
            return;
        }
        self.tail.push_str(chunk);
        if self.tail.len() > budget {
            let trimmed = truncate_tail_utf8(&self.tail, budget).to_owned();
            self.tail = trimmed;
        }
    }

    fn can_spill(&self) -> bool {
        self.artifact_error.is_none()
            && self.artifact_max_bytes > 0
            && self.scratch_dir.is_some()
            && self.artifact_id.is_some()
            && self.redactor.is_some()
    }

    fn mirror_to_artifact(&mut self, chunk: &str) {
        if self.artifact_error.is_some() {
            return;
        }
        if !self.spilling {
            self.spilling = true;
            let (Some(dir), Some(id), Some(redactor)) = (
                self.scratch_dir.as_deref(),
                self.artifact_id.as_deref(),
                self.redactor.as_deref(),
            ) else {
                return;
            };
            match SpillWriter::open(dir, id) {
                Ok(writer) => {
                    self.spill_writer = Some(writer);
                    self.artifact_redactor = Some(redactor.new_stream());
                    // Replay earlier retained bytes verbatim through the streaming redactor before
                    // appending the overflowing chunk so secrets spanning the inline/spill or
                    // head/tail boundaries are always redacted completely (`CS-55`).
                    let head_copy = self.head.clone();
                    let tail_copy = self.tail.clone();
                    self.push_raw_to_artifact(head_copy.as_bytes());
                    self.push_raw_to_artifact(tail_copy.as_bytes());
                }
                Err(err) => {
                    self.record_artifact_error(err);
                    return;
                }
            }
        }
        self.push_raw_to_artifact(chunk.as_bytes());
    }

    fn push_raw_to_artifact(&mut self, raw: &[u8]) {
        if self.artifact_error.is_some() || raw.is_empty() {
            return;
        }
        let redacted = match self.artifact_redactor.as_mut() {
            Some(redactor) => redactor.push_chunk(raw),
            None => return,
        };
        self.write_redacted_to_artifact(&redacted);
    }

    fn write_redacted_to_artifact(&mut self, redacted: &[u8]) {
        if self.artifact_error.is_some() || redacted.is_empty() {
            return;
        }
        let room = if self.artifact_head_closed {
            0
        } else {
            self.artifact_head_budget
                .saturating_sub(self.artifact_head_written)
        };
        if room >= redacted.len() {
            if let Some(writer) = &mut self.spill_writer {
                if let Err(err) = writer.write_bytes(redacted) {
                    self.record_artifact_error(err);
                    return;
                }
            }
            self.artifact_head_written = self.artifact_head_written.saturating_add(redacted.len());
            return;
        }

        let mut overflow = redacted;
        if room > 0 {
            let head_end = utf8_floor_boundary(redacted, room);
            let head_slice = redacted.get(..head_end).unwrap_or_default();
            if !head_slice.is_empty() {
                if let Some(writer) = &mut self.spill_writer {
                    if let Err(err) = writer.write_bytes(head_slice) {
                        self.record_artifact_error(err);
                        return;
                    }
                }
                self.artifact_head_written =
                    self.artifact_head_written.saturating_add(head_slice.len());
            }
            self.artifact_head_closed = true;
            overflow = redacted.get(head_end..).unwrap_or_default();
        }
        if overflow.is_empty() {
            return;
        }
        self.artifact_tail_incoming_bytes = self
            .artifact_tail_incoming_bytes
            .saturating_add(overflow.len() as u64);
        if self.artifact_tail_budget == 0 {
            return;
        }
        if overflow.len() >= self.artifact_tail_budget {
            self.artifact_tail_ring.clear();
            let start = utf8_ceil_boundary(
                overflow,
                overflow.len().saturating_sub(self.artifact_tail_budget),
            );
            if let Some(kept) = overflow.get(start..) {
                self.artifact_tail_ring.extend(kept);
            }
            return;
        }
        self.artifact_tail_ring.extend(overflow);
        if self.artifact_tail_ring.len() > self.artifact_tail_budget {
            let excess = self
                .artifact_tail_ring
                .len()
                .saturating_sub(self.artifact_tail_budget);
            self.artifact_tail_ring.drain(..excess);
            while self
                .artifact_tail_ring
                .front()
                .is_some_and(|byte| (byte & 0b1100_0000) == 0b1000_0000)
            {
                let _ = self.artifact_tail_ring.pop_front();
            }
        }
    }

    fn record_artifact_error(&mut self, error: OutputArtifactError) {
        self.artifact_error.get_or_insert(error);
        self.spill_writer = None;
        self.artifact_redactor = None;
        self.artifact_tail_ring.clear();
    }

    fn finalize_spill_writer(&mut self) -> Option<(String, PathBuf, ContentDigest, u64)> {
        if self.artifact_error.is_some() || self.spill_writer.is_none() {
            self.artifact_redactor = None;
            return None;
        }
        // Flush any held-back prefix from the streaming redactor BEFORE closing the head/tail
        // split so trailing secrets or benign suffixes land in their exact stream position.
        if let Some(redactor) = self.artifact_redactor.take() {
            let trailing = redactor.finish();
            self.write_redacted_to_artifact(&trailing);
        }
        let mut writer = self.spill_writer.take()?;
        if self.artifact_error.is_some() {
            return None;
        }
        let tail_len = self.artifact_tail_ring.len() as u64;
        let dropped = self.artifact_tail_incoming_bytes.saturating_sub(tail_len);
        if dropped > 0 {
            self.artifact_elided_bytes = dropped;
            let total_capped = (self.artifact_head_written as u64)
                .saturating_add(self.artifact_tail_incoming_bytes);
            let head_sep = if self.artifact_head_written > 0 {
                "\n"
            } else {
                ""
            };
            let tail_sep = if !self.artifact_tail_ring.is_empty()
                && self.artifact_tail_ring.front() != Some(&b'\n')
            {
                "\n"
            } else {
                ""
            };
            let notice = format!(
                "{head_sep}[ARTIFACT TRUNCATED: kept first {} B + last {} B of {} B; {} B elided from the middle]{tail_sep}",
                self.artifact_head_written, tail_len, total_capped, dropped
            );
            if let Err(err) = writer.write_bytes(notice.as_bytes()) {
                self.record_artifact_error(err);
                return None;
            }
        }
        if !self.artifact_tail_ring.is_empty() {
            let (first, second) = self.artifact_tail_ring.as_slices();
            if let Err(err) = writer
                .write_bytes(first)
                .and_then(|()| writer.write_bytes(second))
            {
                self.record_artifact_error(err);
                return None;
            }
            self.artifact_tail_ring.clear();
        }
        match writer.finish() {
            Ok(done) => Some(done),
            Err(err) => {
                self.record_artifact_error(err);
                None
            }
        }
    }

    fn compose_body(&self) -> ComposedBody {
        let total_lines = if self.saw_data {
            self.total_lines.saturating_add(1)
        } else {
            0
        };
        let effective_total = self.total_bytes.saturating_sub(self.column_dropped_bytes);
        let head_len = self.head.len() as u64;
        let tail_len = self.tail.len() as u64;

        if !self.head.is_empty() && effective_total > head_len.saturating_add(tail_len) {
            let head_kept = if self.head.ends_with('\n') {
                self.head.as_str()
            } else if let Some(cut) = self.head.rfind('\n') {
                self.head
                    .get(..cut.saturating_add(1))
                    .unwrap_or(self.head.as_str())
            } else {
                self.head.as_str()
            };
            let tail_kept = match self.tail.find('\n') {
                Some(cut) if cut.saturating_add(1) < self.tail.len() => self
                    .tail
                    .get(cut.saturating_add(1)..)
                    .unwrap_or(self.tail.as_str()),
                _ => self.tail.as_str(),
            };
            let kept_head_bytes = head_kept.len() as u64;
            let kept_tail_bytes = tail_kept.len() as u64;
            let kept_head_lines = if head_kept.is_empty() {
                0
            } else if head_kept.ends_with('\n') {
                count_newlines(head_kept)
            } else {
                count_newlines(head_kept).saturating_add(1)
            };
            let kept_tail_lines = if tail_kept.is_empty() {
                0
            } else {
                count_newlines(tail_kept).saturating_add(1)
            };

            let elided_bytes = effective_total
                .saturating_sub(kept_head_bytes)
                .saturating_sub(kept_tail_bytes);
            let elided_lines = total_lines
                .saturating_sub(kept_head_lines)
                .saturating_sub(kept_tail_lines);
            let marker =
                format!("[... {elided_lines} lines / {elided_bytes} bytes elided from middle ...]");
            let head_sep = if head_kept.ends_with('\n') || head_kept.is_empty() {
                ""
            } else {
                "\n"
            };
            let tail_sep = if tail_kept.starts_with('\n') || tail_kept.is_empty() {
                ""
            } else {
                "\n"
            };
            let body = format!("{head_kept}{head_sep}{marker}{tail_sep}{tail_kept}");
            let output_bytes = body.len() as u64;
            let output_lines = kept_head_lines
                .saturating_add(1)
                .saturating_add(kept_tail_lines);
            return ComposedBody {
                body,
                output_bytes,
                output_lines,
                elided_bytes: Some(elided_bytes),
                elided_lines: Some(elided_lines),
            };
        }

        if !self.head.is_empty() {
            let body = format!("{}{}", self.head, self.tail);
            let output_bytes = body.len() as u64;
            let output_lines = if body.is_empty() {
                0
            } else {
                count_newlines(&body).saturating_add(1)
            };
            return ComposedBody {
                body,
                output_bytes,
                output_lines,
                elided_bytes: None,
                elided_lines: None,
            };
        }

        let output_bytes = self.tail.len() as u64;
        let output_lines = if self.tail.is_empty() {
            0
        } else {
            count_newlines(&self.tail).saturating_add(1)
        };
        ComposedBody {
            body: self.tail.clone(),
            output_bytes,
            output_lines,
            elided_bytes: None,
            elided_lines: None,
        }
    }
}

struct ComposedBody {
    body: String,
    output_bytes: u64,
    output_lines: u64,
    elided_bytes: Option<u64>,
    elided_lines: Option<u64>,
}

fn count_newlines(text: &str) -> u64 {
    text.bytes().filter(|byte| *byte == b'\n').count() as u64
}

/// Return the longest valid UTF-8 prefix of `text` whose byte length is `<= max_bytes`.
pub(crate) fn truncate_head_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}

/// Return the longest valid UTF-8 suffix of `text` whose byte length is `<= max_bytes`.
pub(crate) fn truncate_tail_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start = start.saturating_add(1);
    }
    text.get(start..).unwrap_or_default()
}

fn utf8_floor_boundary(bytes: &[u8], max_bytes: usize) -> usize {
    if bytes.len() <= max_bytes {
        return bytes.len();
    }
    let mut end = max_bytes;
    while end > 0
        && bytes
            .get(end)
            .is_some_and(|byte| (byte & 0b1100_0000) == 0b1000_0000)
    {
        end = end.saturating_sub(1);
    }
    end
}

fn utf8_ceil_boundary(bytes: &[u8], min_start: usize) -> usize {
    let mut start = min_start.min(bytes.len());
    while start < bytes.len()
        && bytes
            .get(start)
            .is_some_and(|byte| (byte & 0b1100_0000) == 0b1000_0000)
    {
        start = start.saturating_add(1);
    }
    start
}
