//! The cache of `xcrun`, which finds the developer tools behind `/usr/bin/git`, `cc` and others.
//!
//! It is in the temporary folder of the user, which a sandboxed command cannot use. A lookup
//! without a cache takes seconds if Xcode is selected. Commands must not write the cache of the
//! user, because the paths in it are run outside the sandbox.

use std::{
    ffi::OsStr,
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
};

/// Variable with the path of the cache.
pub(super) const XCRUN_CACHE_VARIABLE: &str = "xcrun_db";
const CACHE_FILE: &str = "xcrun_db";

/// The cache of the user. `TMPDIR` can name another folder, so the system is asked.
static USER_CACHE: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
    let output = Command::new("/usr/bin/getconf")
        .arg("DARWIN_USER_TEMP_DIR")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let folder = Path::new(OsStr::from_bytes(output.stdout.trim_ascii_end()));
    (output.status.success() && folder.is_absolute()).then(|| folder.join(CACHE_FILE))
});

/// Copy the cache of the user into `private_dir` and return the path of the copy. Without a cache
/// to copy, `xcrun` creates one there.
///
/// # Errors
///
/// Returns an error if an existing cache cannot be copied.
pub(super) fn copy_xcrun_cache(private_dir: &Path) -> io::Result<PathBuf> {
    let copy = private_dir.join(CACHE_FILE);
    if let Some(cache) = USER_CACHE.as_deref() {
        match fs::copy(cache, &copy) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(copy)
}
