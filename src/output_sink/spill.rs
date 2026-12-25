//! Bounded, redacted, private on-disk spill artifact writer (`local://<id>.log`) with
//! incremental SHA-256 hashing (`CS-49`, `CS-55`).

use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::ContentDigest;
use oms_platform_user::private;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::types::OutputRedactor;

/// Maximum buffered incomplete line bytes held before flushing through the redactor (`CS-37`).
const MAX_LINE_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum attempts to allocate a non-colliding private spill file via `create_new_file`.
const MAX_UNIQUE_OPEN_ATTEMPTS: usize = 8;

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(1);

/// First failed artifact I/O step; safe to surface without leaking raw OS details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputArtifactError {
    Open,
    Write,
    Flush,
    End,
}

/// Returns `true` if `name`'s stem before the first `.` is a Windows reserved DOS device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), which Windows treats as a special
/// device even when an extension such as `.log` is appended.
pub(crate) fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a spill artifact identifier (no slashes, traversal, Windows reserved names, or
/// control chars).
pub fn validate_artifact_id(artifact_id: &str) -> Result<(), SdkError> {
    let mut bytes = artifact_id.bytes();
    let Some(first) = bytes.next() else {
        return Err(SdkError::InvalidArgument(
            "artifact_id must not be empty".to_owned(),
        ));
    };
    if artifact_id.len() > 64 {
        return Err(SdkError::InvalidArgument(format!(
            "artifact_id `{artifact_id}` exceeds 64 characters"
        )));
    }
    if !first.is_ascii_alphanumeric()
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(SdkError::InvalidArgument(format!(
            "artifact_id `{artifact_id}` contains invalid characters"
        )));
    }
    if artifact_id.contains("..") {
        return Err(SdkError::InvalidArgument(format!(
            "artifact_id `{artifact_id}` must not contain `..`"
        )));
    }
    if artifact_id.ends_with('.') {
        return Err(SdkError::InvalidArgument(format!(
            "artifact_id `{artifact_id}` must not end with `.`"
        )));
    }
    if is_windows_reserved_device_name(artifact_id) {
        return Err(SdkError::InvalidArgument(format!(
            "artifact_id `{artifact_id}` uses a reserved Windows device name"
        )));
    }
    Ok(())
}

/// Format a spill artifact URI (`local://<id>.log`).
pub fn spill_artifact_uri(artifact_id: &str) -> String {
    format!("local://{artifact_id}.log")
}

fn make_unique_artifact_id(base_id: &str) -> String {
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |dur| {
            u64::try_from(dur.as_nanos() & 0xFFFF_FFFF).unwrap_or(0)
        });
    let suffix = format!("-{pid:x}-{seq:x}-{nanos:08x}");
    let max_prefix = 64usize.saturating_sub(suffix.len());
    let prefix = base_id
        .get(..base_id.len().min(max_prefix))
        .unwrap_or("spill")
        .trim_end_matches('.');
    let candidate = if prefix.is_empty() || is_windows_reserved_device_name(prefix) {
        format!("spill{suffix}")
    } else {
        format!("{prefix}{suffix}")
    };
    candidate
}

pub(super) struct SpillWriter {
    artifact_id: String,
    path: PathBuf,
    writer: BufWriter<File>,
    hasher: Sha256,
    bytes_written: u64,
    redactor: OutputRedactor,
    pending_line: String,
}

impl SpillWriter {
    pub(super) fn open(
        scratch_dir: &Path,
        base_artifact_id: &str,
        redactor: OutputRedactor,
    ) -> Result<Self, OutputArtifactError> {
        validate_artifact_id(base_artifact_id).map_err(|_| OutputArtifactError::Open)?;
        private::create_dir_all(scratch_dir).map_err(|_| OutputArtifactError::Open)?;

        for _ in 0..MAX_UNIQUE_OPEN_ATTEMPTS {
            let unique_id = make_unique_artifact_id(base_artifact_id);
            validate_artifact_id(&unique_id).map_err(|_| OutputArtifactError::Open)?;
            let path = scratch_dir.join(format!("{unique_id}.log"));
            match private::create_new_file(&path) {
                Ok(file) => {
                    return Ok(Self {
                        artifact_id: unique_id,
                        path,
                        writer: BufWriter::new(file),
                        hasher: Sha256::new(),
                        bytes_written: 0,
                        redactor,
                        pending_line: String::new(),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(OutputArtifactError::Open),
            }
        }
        Err(OutputArtifactError::Open)
    }

    /// Buffer input up to newline boundaries so secrets split across read chunks are redacted
    /// completely before writing to disk (`CS-55`).
    pub(super) fn write_str(&mut self, text: &str) -> Result<(), OutputArtifactError> {
        if text.is_empty() {
            return Ok(());
        }
        let mut remaining = text;
        while let Some(nl) = remaining.find('\n') {
            let end = nl.saturating_add(1);
            let segment = remaining.get(..end).unwrap_or_default();
            if self.pending_line.is_empty() {
                self.write_redacted(segment)?;
            } else {
                self.pending_line.push_str(segment);
                let line = std::mem::take(&mut self.pending_line);
                self.write_redacted(&line)?;
            }
            remaining = remaining.get(end..).unwrap_or_default();
        }
        if !remaining.is_empty() {
            self.pending_line.push_str(remaining);
            if self.pending_line.len() >= MAX_LINE_BUFFER_BYTES {
                let flushed = std::mem::take(&mut self.pending_line);
                self.write_redacted(&flushed)?;
            }
        }
        Ok(())
    }

    fn write_redacted(&mut self, raw: &str) -> Result<(), OutputArtifactError> {
        if raw.is_empty() {
            return Ok(());
        }
        let redacted = (self.redactor)(raw);
        let bytes = redacted.as_bytes();
        self.writer
            .write_all(bytes)
            .map_err(|_| OutputArtifactError::Write)?;
        self.hasher.update(bytes);
        self.bytes_written = self.bytes_written.saturating_add(bytes.len() as u64);
        Ok(())
    }

    pub(super) fn finish(
        mut self,
    ) -> Result<(String, PathBuf, ContentDigest, u64), OutputArtifactError> {
        if !self.pending_line.is_empty() {
            let trailing = std::mem::take(&mut self.pending_line);
            self.write_redacted(&trailing)?;
        }
        self.writer
            .flush()
            .map_err(|_| OutputArtifactError::Flush)?;
        let digest_bytes = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest_bytes {
            use std::fmt::Write as _;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing into a String cannot fail"
            )]
            let _ = write!(&mut hex, "{byte:02x}");
        }
        let digest = ContentDigest::from_hex(&hex).map_err(|_| OutputArtifactError::End)?;
        Ok((self.artifact_id, self.path, digest, self.bytes_written))
    }
}
