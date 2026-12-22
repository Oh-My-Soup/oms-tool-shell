//! Every Unix has a POSIX shell in a fixed place.

use std::path::{Path, PathBuf};

#[expect(clippy::unnecessary_wraps, reason = "the search can fail on Windows")]
pub(super) fn default_shell(_workspace: &Path) -> Result<PathBuf, String> {
    Ok(PathBuf::from("/bin/sh"))
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "some programs are refused on Windows"
)]
pub(super) fn check_configured(_program: &Path) -> Result<(), String> {
    Ok(())
}
