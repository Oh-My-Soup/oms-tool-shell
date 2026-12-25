//! Configuration and summary DTOs for [`super::OutputSink`].

use std::{fmt, path::PathBuf, sync::Arc};

use oms_contracts::{BlobRef, ContentDigest, ToolArtifact};
use serde::{Deserialize, Serialize};

use super::OutputArtifactError;

/// Streaming secret redactor applied to spill-to-disk bytes before head/tail splitting (`CS-55`).
///
/// Implementations hold back any trailing bytes that could be the prefix of a secret until
/// either subsequent bytes resolve the prefix in [`Self::push_chunk`] or the stream ends in
/// [`Self::finish`]. Hosts wrapping `oms_security_runtime::StreamingLiteralRedactor` can delegate
/// [`Self::new_stream`] to `Clone::clone`, [`Self::push_chunk`] to
/// `StreamingLiteralRedactor::push_chunk`, and [`Self::finish`] to
/// `StreamingLiteralRedactor::finish`.
pub trait OutputRedactor: Send + Sync {
    /// Create a fresh, independent streaming redactor instance for a new output stream.
    fn new_stream(&self) -> Box<dyn OutputRedactor>;

    /// Push the next raw output chunk and return only bytes whose redaction cannot change under
    /// any subsequent bytes.
    fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8>;

    /// Signal end-of-stream and flush any remaining held-back bytes.
    fn finish(self: Box<Self>) -> Vec<u8>;
}

/// Default inline body budget in UTF-8 bytes (50 KiB).
pub const DEFAULT_INLINE_MAX_BYTES: usize = 50 * 1024;

/// Default retained head window in bytes when middle-elision is enabled (8 KiB).
pub const DEFAULT_HEAD_BYTES: usize = 8 * 1024;

/// Default maximum spill artifact file size on disk (16 MiB).
pub const DEFAULT_ARTIFACT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Default head budget inside a capped spill artifact file (3 MiB).
pub const DEFAULT_ARTIFACT_HEAD_BYTES: usize = 3 * 1024 * 1024;

/// Hard upper bound on spill artifact file size (64 MiB).
pub const MAX_ARTIFACT_BYTES_CAP: usize = 64 * 1024 * 1024;

/// 1-indexed first and last source lines truncated by the per-line column cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnTruncatedRange {
    pub first: u64,
    pub last: u64,
}

/// Captured inline output plus truncation and spill-artifact metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSummary {
    pub output: String,
    pub truncated: bool,
    pub total_lines: u64,
    pub total_bytes: u64,
    pub output_lines: u64,
    pub output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elided_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elided_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_dropped_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_truncated_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_truncated_range: Option<ColumnTruncatedRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_max: Option<usize>,
    /// Spill artifact identifier (without `local://` prefix or `.log` suffix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Canonical `local://<id>.log` URI when output spilled to disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_uri: Option<String>,
    /// On-disk path inside the session scratch directory when spilled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<PathBuf>,
    /// SHA-256 digest of the persisted spill file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<ContentDigest>,
    /// Exact byte size of the persisted spill file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_byte_size: Option<u64>,
    /// Bytes dropped from the middle of the spill file when the artifact cap was hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_elided_bytes: Option<u64>,
    /// First artifact I/O error, if spill persistence failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_error: Option<OutputArtifactError>,
}

impl OutputSummary {
    /// Convert persisted spill metadata into a typed [`ToolArtifact`] when a spill file succeeded.
    pub fn to_tool_artifact(&self) -> Option<ToolArtifact> {
        let artifact_id = self.artifact_id.as_ref()?;
        let artifact_uri = self.artifact_uri.as_ref()?;
        let digest = self.artifact_digest.clone()?;
        let byte_size = self.artifact_byte_size?;
        let blob_ref = BlobRef::new(artifact_uri.clone()).ok()?;
        Some(ToolArtifact {
            name: format!("{artifact_id}.log"),
            media_type: "text/plain; charset=utf-8".to_owned(),
            blob_ref,
            digest,
            byte_size,
        })
    }
}

/// Configuration for [`super::OutputSink`].
#[derive(Clone)]
pub struct OutputSinkConfig {
    /// Total inline UTF-8 byte budget shared between head and rolling tail windows.
    pub inline_max_bytes: usize,
    /// Bytes reserved for the head window (clamped to `inline_max_bytes / 2`). `0` = tail-only.
    pub head_bytes: usize,
    /// Optional per-line UTF-8 byte cap (`0` disables per-line capping).
    pub max_columns: usize,
    /// When `true`, bare `\r` rewrites the current uncommitted line instead of inserting `\n`.
    pub collapse_carriage_returns: bool,
    /// Maximum bytes written to the spill artifact file on disk (`0` = no spill file written).
    pub artifact_max_bytes: usize,
    /// Bytes reserved for the head window of the spill artifact file.
    pub artifact_head_bytes: usize,
    /// Session scratch directory where spill artifacts (`<id>.log`) are written when needed.
    pub scratch_dir: Option<PathBuf>,
    /// Base artifact identifier (must match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`). A unique
    /// collision-resistant suffix is appended when creating the file.
    pub artifact_id: Option<String>,
    /// Streaming secret redactor required before any bytes are spilled to disk (`CS-55`).
    ///
    /// When `None`, spill-to-disk is disabled fail-closed so raw unredacted output is never
    /// persisted to the scratch directory.
    pub redactor: Option<Arc<dyn OutputRedactor>>,
}

impl fmt::Debug for OutputSinkConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutputSinkConfig")
            .field("inline_max_bytes", &self.inline_max_bytes)
            .field("head_bytes", &self.head_bytes)
            .field("max_columns", &self.max_columns)
            .field("collapse_carriage_returns", &self.collapse_carriage_returns)
            .field("artifact_max_bytes", &self.artifact_max_bytes)
            .field("artifact_head_bytes", &self.artifact_head_bytes)
            .field("scratch_dir", &self.scratch_dir)
            .field("artifact_id", &self.artifact_id)
            .field("redactor_configured", &self.redactor.is_some())
            .finish()
    }
}

impl Default for OutputSinkConfig {
    fn default() -> Self {
        Self {
            inline_max_bytes: DEFAULT_INLINE_MAX_BYTES,
            head_bytes: DEFAULT_HEAD_BYTES,
            max_columns: 0,
            collapse_carriage_returns: false,
            artifact_max_bytes: DEFAULT_ARTIFACT_MAX_BYTES,
            artifact_head_bytes: DEFAULT_ARTIFACT_HEAD_BYTES,
            scratch_dir: None,
            artifact_id: None,
            redactor: None,
        }
    }
}

impl OutputSinkConfig {
    /// Configure the session scratch directory and artifact ID for spill-to-disk output.
    ///
    /// Spill files are only written when [`Self::with_redactor`] is also configured (`CS-55`).
    pub fn with_spill(
        mut self,
        scratch_dir: impl Into<PathBuf>,
        artifact_id: impl Into<String>,
    ) -> Self {
        self.scratch_dir = Some(scratch_dir.into());
        self.artifact_id = Some(artifact_id.into());
        self
    }

    /// Attach the streaming secret redactor required for spill-to-disk output (`CS-55`).
    pub fn with_redactor(mut self, redactor: Arc<dyn OutputRedactor>) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Set the inline byte budget and head retention budget.
    pub const fn with_inline_budget(mut self, inline_max_bytes: usize, head_bytes: usize) -> Self {
        self.inline_max_bytes = inline_max_bytes;
        self.head_bytes = head_bytes;
        self
    }

    /// Set the per-line column cap in UTF-8 bytes.
    pub const fn with_max_columns(mut self, max_columns: usize) -> Self {
        self.max_columns = max_columns;
        self
    }

    /// Set the spill artifact byte cap and head budget.
    pub const fn with_artifact_cap(
        mut self,
        artifact_max_bytes: usize,
        artifact_head_bytes: usize,
    ) -> Self {
        self.artifact_max_bytes = artifact_max_bytes;
        self.artifact_head_bytes = artifact_head_bytes;
        self
    }
}
