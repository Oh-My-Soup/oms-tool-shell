//! Bounded on-disk spill artifact writer (`local://<id>.log`) with incremental SHA-256 hashing.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use oms_contracts::ContentDigest;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// First failed artifact I/O step; safe to surface without leaking raw OS details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputArtifactError {
    Open,
    Write,
    Flush,
    End,
}

/// Validate a spill artifact identifier (no slashes, traversal, or control chars).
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
    Ok(())
}

/// Format a spill artifact URI (`local://<id>.log`).
pub fn spill_artifact_uri(artifact_id: &str) -> String {
    format!("local://{artifact_id}.log")
}

pub(super) struct SpillWriter {
    artifact_id: String,
    path: PathBuf,
    writer: BufWriter<File>,
    hasher: Sha256,
    bytes_written: u64,
}

impl SpillWriter {
    pub(super) fn open(scratch_dir: &Path, artifact_id: &str) -> Result<Self, OutputArtifactError> {
        validate_artifact_id(artifact_id).map_err(|_| OutputArtifactError::Open)?;
        fs::create_dir_all(scratch_dir).map_err(|_| OutputArtifactError::Open)?;
        let path = scratch_dir.join(format!("{artifact_id}.log"));
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&path).map_err(|_| OutputArtifactError::Open)?;
        Ok(Self {
            artifact_id: artifact_id.to_owned(),
            path,
            writer: BufWriter::new(file),
            hasher: Sha256::new(),
            bytes_written: 0,
        })
    }

    pub(super) fn write_str(&mut self, text: &str) -> Result<(), OutputArtifactError> {
        if text.is_empty() {
            return Ok(());
        }
        let bytes = text.as_bytes();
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
