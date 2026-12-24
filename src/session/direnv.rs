//! Optional workspace-confined `direnv` `.envrc` preflight hook.
//!
//! Modeled on `direnv.ts` and `applyDirenvPreflight` in `bash-executor.ts`:
//! - Searches upward from `cwd` for `.envrc` (and optionally `.env`) while strictly stopping at
//!   `workspace_root` and refusing symlink escapes.
//! - Fail-closed trust policy ([`DirenvTrustPolicy`]): untrusted `.envrc` files are never
//!   loaded or executed.
//! - Supports safe declarative parsing (no shell execution) or explicitly configured external
//!   `direnv export json` invocation for explicitly trusted files, with bounded caching and
//!   secret redaction in [`fmt::Debug`].

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, UNIX_EPOCH},
};

use oms_confinement::{CaptureEnd, StdioConfig, capture_output, spawn_clean_env};
use oms_contracts::ContentDigest;
use oms_platform_user::canonicalize;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};

use super::{
    env_guard::{is_code_loading_env_var, is_sandbox_protected_env_var},
    is_safe_posix_ident,
};

/// Default timeout for `.envrc` preflight loading (30 seconds).
const DEFAULT_DIRENV_TIMEOUT_MS: u64 = 30_000;

/// Maximum `.envrc` file size accepted for declarative parsing (256 KiB).
const MAX_ENVRC_FILE_BYTES: u64 = 256 * 1024;

/// Maximum cached `.envrc` evaluations retained in memory.
const MAX_DIRENV_CACHE_ENTRIES: usize = 128;

/// Maximum variables returned by a single `.envrc` diff.
const MAX_DIRENV_VARS: usize = 256;

/// Whether `.envrc` preflight loading is enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirenvMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Load trusted workspace `.envrc` files before command execution.
    Auto,
}

/// Fail-closed trust policy controlling which `.envrc` files may be loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DirenvTrustPolicy {
    /// Refuse all `.envrc` files (fail closed).
    #[default]
    DenyAll,
    /// Permit only `.envrc` files inside the workspace parsed strictly declaratively
    /// (`export KEY=VALUE`, `KEY=VALUE`, `unset KEY`; no command execution).
    WorkspaceDeclarativeOnly,
    /// Permit only explicitly allowlisted canonical file paths.
    AllowPaths(BTreeSet<PathBuf>),
    /// Permit only files matching an exact `(canonical_path, sha256_digest)` pin.
    AllowDigests(BTreeMap<PathBuf, ContentDigest>),
}

/// Configuration for [`DirenvPreflight`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirenvConfig {
    pub mode: DirenvMode,
    pub trust_policy: DirenvTrustPolicy,
    pub timeout: Duration,
    /// Also consider `.env` files when no `.envrc` is present in the same directory.
    pub include_dotenv: bool,
    /// Optional absolute path to a `direnv` executable used to evaluate trusted `.envrc` files
    /// via `direnv export json`. Only used when `trust_policy` is `AllowPaths` or `AllowDigests`.
    pub direnv_program: Option<PathBuf>,
}

impl Default for DirenvConfig {
    fn default() -> Self {
        Self {
            mode: DirenvMode::Off,
            trust_policy: DirenvTrustPolicy::DenyAll,
            timeout: Duration::from_millis(DEFAULT_DIRENV_TIMEOUT_MS),
            include_dotenv: false,
            direnv_program: None,
        }
    }
}

impl DirenvConfig {
    /// Create a disabled configuration.
    pub fn off() -> Self {
        Self::default()
    }

    /// Enable safe declarative `.envrc` preflight strictly inside the workspace.
    pub fn workspace_declarative() -> Self {
        Self {
            mode: DirenvMode::Auto,
            trust_policy: DirenvTrustPolicy::WorkspaceDeclarativeOnly,
            ..Self::default()
        }
    }

    /// Override the preflight evaluation timeout.
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configure whether `.env` files are also considered.
    pub const fn with_include_dotenv(mut self, include: bool) -> Self {
        self.include_dotenv = include;
        self
    }

    /// Set the fail-closed [`DirenvTrustPolicy`].
    pub fn with_trust_policy(mut self, policy: DirenvTrustPolicy) -> Self {
        self.trust_policy = policy;
        self
    }

    /// Configure an external `direnv` executable for explicitly trusted `.envrc` files.
    pub fn with_direnv_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.direnv_program = Some(program.into());
        self
    }
}

/// Environment diff loaded from a trusted `.envrc` / `.env` file.
///
/// Values are redacted in [`fmt::Debug`] (`CS-54`, `CS-56`).
#[derive(Clone, PartialEq, Eq)]
pub struct DirenvExportDiff {
    /// Variables set by `.envrc`.
    pub set: BTreeMap<String, String>,
    /// Variable names unset by `.envrc` (validated POSIX identifiers).
    pub unset: Vec<String>,
    /// Canonical path of the `.envrc` / `.env` file that produced this diff.
    pub source_file: PathBuf,
}

impl fmt::Debug for DirenvExportDiff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&str, &str)> = self
            .set
            .keys()
            .map(|key| (key.as_str(), "<redacted>"))
            .collect();
        formatter
            .debug_struct("DirenvExportDiff")
            .field("source_file", &self.source_file)
            .field("set", &redacted)
            .field("unset", &self.unset)
            .finish()
    }
}

/// Walk upward from `start_dir` to locate the nearest `.envrc` (and optionally `.env`) while
/// strictly stopping at `workspace_root` and refusing symlink escapes.
pub fn find_envrc(
    start_dir: &Path,
    workspace_root: &Path,
    include_dotenv: bool,
) -> Result<Option<PathBuf>, SdkError> {
    let canon_root = canonicalize(workspace_root).map_err(|err| {
        SdkError::InvalidArgument(format!(
            "failed canonicalizing workspace_root `{}`: {err}",
            workspace_root.display()
        ))
    })?;
    let canon_start = canonicalize(start_dir).map_err(|err| {
        SdkError::InvalidArgument(format!(
            "failed canonicalizing start_dir `{}`: {err}",
            start_dir.display()
        ))
    })?;
    if !canon_start.starts_with(&canon_root) {
        return Err(SdkError::CapabilityDenied(format!(
            "direnv search directory `{}` escapes workspace root",
            start_dir.display()
        )));
    }

    let names: &[&str] = if include_dotenv {
        &[".envrc", ".env"]
    } else {
        &[".envrc"]
    };

    let mut current = canon_start.as_path();
    loop {
        for filename in names {
            let candidate = current.join(filename);
            let Ok(meta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            let Ok(canon_candidate) = canonicalize(&candidate) else {
                continue;
            };
            // Never load an `.envrc` symlink pointing outside the workspace root!
            if !canon_candidate.starts_with(&canon_root) {
                return Err(SdkError::CapabilityDenied(format!(
                    "refused direnv file `{}` escaping workspace root via symlink",
                    candidate.display()
                )));
            }
            if meta.file_type().is_file() || canon_candidate.is_file() {
                return Ok(Some(canon_candidate));
            }
        }
        if current == canon_root {
            break;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if !parent.starts_with(&canon_root) {
            break;
        }
        current = parent;
    }

    Ok(None)
}

/// Parse a declarative `.envrc` / `.env` file (`export KEY=VALUE`, `KEY=VALUE`, `unset KEY`)
/// without spawning any shell process.
///
/// Refuses command substitutions (`$(...)`, backticks) and arbitrary shell scripts fail-closed.
pub fn parse_declarative_envrc(
    contents: &str,
    source_file: PathBuf,
) -> Result<DirenvExportDiff, SdkError> {
    let mut set = BTreeMap::new();
    let mut unset_set = BTreeSet::new();

    for (line_idx, raw_line) in contents.lines().enumerate() {
        let line_no = line_idx.saturating_add(1);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("unset ") {
            for token in rest.split_whitespace() {
                if token.starts_with('#') {
                    break;
                }
                if token == "-v" {
                    continue;
                }
                if !is_safe_posix_ident(token) {
                    return Err(SdkError::CapabilityDenied(format!(
                        "invalid identifier `{token}` in unset at {}:{line_no}",
                        source_file.display()
                    )));
                }
                if is_sandbox_protected_env_var(token) {
                    return Err(SdkError::CapabilityDenied(format!(
                        "refused unsetting protected variable `{token}` in declarative .envrc at {}:{line_no}",
                        source_file.display()
                    )));
                }
                set.remove(token);
                if unset_set.len() < MAX_DIRENV_VARS {
                    unset_set.insert(token.to_owned());
                }
            }
            continue;
        }

        let assignment = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((name, raw_val)) = assignment.split_once('=') else {
            return Err(SdkError::CapabilityDenied(format!(
                "unsupported non-declarative statement at {}:{line_no}",
                source_file.display()
            )));
        };
        let key = name.trim();
        if !is_safe_posix_ident(key) {
            return Err(SdkError::CapabilityDenied(format!(
                "invalid variable name `{key}` at {}:{line_no}",
                source_file.display()
            )));
        }
        if is_sandbox_protected_env_var(key) || is_code_loading_env_var(key) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused setting restricted or code-loading variable `{key}` in declarative .envrc at {}:{line_no}",
                source_file.display()
            )));
        }
        let val = parse_declarative_value(raw_val, &source_file, line_no)?;
        if val.contains('\0') {
            return Err(SdkError::CapabilityDenied(format!(
                "NUL byte in variable `{key}` at {}:{line_no}",
                source_file.display()
            )));
        }
        if !set.contains_key(key) && set.len() >= MAX_DIRENV_VARS {
            return Err(SdkError::InvalidArgument(format!(
                "direnv file `{}` exceeds maximum of {MAX_DIRENV_VARS} variables",
                source_file.display()
            )));
        }
        unset_set.remove(key);
        set.insert(key.to_owned(), val);
    }

    Ok(DirenvExportDiff {
        set,
        unset: unset_set.into_iter().collect(),
        source_file,
    })
}

fn parse_declarative_value(
    raw: &str,
    source_file: &Path,
    line_no: usize,
) -> Result<String, SdkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(after_open) = trimmed.strip_prefix('\'') {
        let Some((inner, tail)) = after_open.split_once('\'') else {
            return Err(SdkError::CapabilityDenied(format!(
                "unclosed single quote at {}:{line_no}",
                source_file.display()
            )));
        };
        let tail_trimmed = tail.trim();
        if !tail_trimmed.is_empty() && !tail_trimmed.starts_with('#') {
            return Err(SdkError::CapabilityDenied(format!(
                "trailing tokens after single-quoted value at {}:{line_no}",
                source_file.display()
            )));
        }
        return Ok(inner.to_owned());
    }
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(after_open.len());
        let mut chars = after_open.chars().peekable();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(SdkError::CapabilityDenied(format!(
                            "trailing escape at {}:{line_no}",
                            source_file.display()
                        )));
                    };
                    match next {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        '\\' | '"' | '$' => out.push(next),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                '`' => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "backtick command substitution refused in declarative .envrc at {}:{line_no}",
                        source_file.display()
                    )));
                }
                '$' if chars.peek() == Some(&'(') => {
                    return Err(SdkError::CapabilityDenied(format!(
                        "command substitution refused in declarative .envrc at {}:{line_no}",
                        source_file.display()
                    )));
                }
                other => out.push(other),
            }
        }
        if !closed {
            return Err(SdkError::CapabilityDenied(format!(
                "unclosed double quote at {}:{line_no}",
                source_file.display()
            )));
        }
        let remainder: String = chars.collect();
        let rem_trimmed = remainder.trim();
        if !rem_trimmed.is_empty() && !rem_trimmed.starts_with('#') {
            return Err(SdkError::CapabilityDenied(format!(
                "trailing tokens after double-quoted value at {}:{line_no}",
                source_file.display()
            )));
        }
        return Ok(out);
    }

    // Bare unquoted value: strip inline comment preceded by whitespace and refuse command sub.
    let mut bare = trimmed;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && idx > 0 {
            if let Some(prev) = trimmed.get(..idx).and_then(|prefix| prefix.chars().last()) {
                if prev.is_whitespace() {
                    bare = trimmed.get(..idx).unwrap_or(trimmed).trim_end();
                    break;
                }
            }
        }
    }
    if bare.contains("$(") || bare.contains('`') || bare.contains(';') {
        return Err(SdkError::CapabilityDenied(format!(
            "shell syntax refused in declarative .envrc at {}:{line_no}",
            source_file.display()
        )));
    }
    Ok(bare.to_owned())
}

/// Apply a loaded [`DirenvExportDiff`] to `(command, caller_env)`.
///
/// - `caller_env` takes precedence over `diff.set`.
/// - Sandbox-protected and code-loading variables from `diff.set` are never injected, and
///   sandbox-protected variables are never added to the prepended `unset -v` command.
/// - Safe `diff.unset` variables (validated as POSIX identifiers, absent from `caller_env`, and
///   not sandbox-protected) are prepended as `unset -v ...; `.
pub fn apply_direnv_preflight(
    command: &str,
    diff: &DirenvExportDiff,
    caller_env: &[(String, String)],
) -> (String, Vec<(String, String)>) {
    let caller_keys: BTreeSet<&str> = caller_env.iter().map(|(key, _)| key.as_str()).collect();
    let mut merged: BTreeMap<String, String> = diff
        .set
        .iter()
        .filter(|(key, _)| {
            is_safe_posix_ident(key)
                && !is_sandbox_protected_env_var(key)
                && !is_code_loading_env_var(key)
        })
        .map(|(key, val)| (key.clone(), val.clone()))
        .collect();
    for (key, val) in caller_env {
        merged.insert(key.clone(), val.clone());
    }

    let safe_unsets: Vec<&str> = diff
        .unset
        .iter()
        .map(String::as_str)
        .filter(|name| {
            !caller_keys.contains(name)
                && is_safe_posix_ident(name)
                && !is_sandbox_protected_env_var(name)
        })
        .collect();

    let effective_command = if safe_unsets.is_empty() {
        command.to_owned()
    } else {
        format!("unset -v {}; {command}", safe_unsets.join(" "))
    };
    (effective_command, merged.into_iter().collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified_ns: u128,
    digest: ContentDigest,
}

#[derive(Debug, Clone)]
struct CachedDirenvEntry {
    fingerprint: FileFingerprint,
    diff: DirenvExportDiff,
}

/// Caching, workspace-confined `direnv` preflight loader.
#[derive(Debug)]
pub struct DirenvPreflight {
    config: DirenvConfig,
    workspace_root: PathBuf,
    cache: Mutex<BTreeMap<PathBuf, CachedDirenvEntry>>,
}

impl DirenvPreflight {
    /// Construct a new [`DirenvPreflight`] loader confined to `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>, config: DirenvConfig) -> Self {
        Self {
            config,
            workspace_root: workspace_root.into(),
            cache: Mutex::new(BTreeMap::new()),
        }
    }

    /// Borrow the active [`DirenvConfig`].
    pub fn config(&self) -> &DirenvConfig {
        &self.config
    }

    /// Clear cached `.envrc` evaluations.
    pub fn clear_cache(&self) {
        lock_cache(&self.cache).clear();
    }

    /// Load a trusted `.envrc` diff for `cwd`, bounded by `caller_timeout` (if any).
    ///
    /// Returns `Ok(None)` when `direnv` is disabled, no `.envrc` exists inside the workspace,
    /// or the file is not trusted by [`DirenvTrustPolicy`].
    pub async fn load(
        &self,
        cwd: &Path,
        caller_timeout: Option<Duration>,
        base_env: &[(String, String)],
    ) -> Result<Option<DirenvExportDiff>, SdkError> {
        self.load_for_authority(cwd, caller_timeout, base_env, false)
            .await
    }

    pub(crate) async fn load_for_authority(
        &self,
        cwd: &Path,
        caller_timeout: Option<Duration>,
        base_env: &[(String, String)],
        sandboxed: bool,
    ) -> Result<Option<DirenvExportDiff>, SdkError> {
        if self.config.mode == DirenvMode::Off {
            return Ok(None);
        }
        let Some(envrc_path) = find_envrc(cwd, &self.workspace_root, self.config.include_dotenv)?
        else {
            return Ok(None);
        };

        let meta = fs::metadata(&envrc_path).map_err(|err| {
            SdkError::Internal(format!(
                "failed reading metadata for `{}`: {err}",
                envrc_path.display()
            ))
        })?;
        if meta.len() > MAX_ENVRC_FILE_BYTES {
            return Err(SdkError::CapabilityDenied(format!(
                "direnv file `{}` exceeds max allowed size ({MAX_ENVRC_FILE_BYTES} bytes)",
                envrc_path.display()
            )));
        }
        let raw_bytes = fs::read(&envrc_path).map_err(|err| {
            SdkError::Internal(format!(
                "failed reading direnv file `{}`: {err}",
                envrc_path.display()
            ))
        })?;
        let digest = ContentDigest::sha256_of(&raw_bytes);
        let modified_ns = meta
            .modified()
            .ok()
            .and_then(|stamp| stamp.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |dur| dur.as_nanos());
        let fingerprint = FileFingerprint {
            len: meta.len(),
            modified_ns,
            digest: digest.clone(),
        };

        // Fail-closed trust verification BEFORE consulting cache or evaluating!
        let allow_external_cli = match &self.config.trust_policy {
            DirenvTrustPolicy::DenyAll => return Ok(None),
            DirenvTrustPolicy::WorkspaceDeclarativeOnly => false,
            DirenvTrustPolicy::AllowPaths(allowed) => {
                if !allowed.contains(&envrc_path) {
                    return Ok(None);
                }
                if self.config.direnv_program.is_some() && sandboxed {
                    return Err(SdkError::CapabilityDenied(
                        "external direnv_program cannot execute unconfined while ShellSandbox::Workspace is active"
                            .to_owned(),
                    ));
                }
                true
            }
            DirenvTrustPolicy::AllowDigests(pins) => {
                if pins.get(&envrc_path) != Some(&digest) {
                    return Ok(None);
                }
                if self.config.direnv_program.is_some() {
                    return Err(SdkError::CapabilityDenied(
                        "external direnv_program cannot be combined with AllowDigests because external execution cannot verify pinned file contents without TOCTOU or unpinned source_up imports"
                            .to_owned(),
                    ));
                }
                false
            }
        };

        if let Some(cached) = lock_cache(&self.cache).get(&envrc_path).cloned() {
            if cached.fingerprint == fingerprint {
                return Ok(Some(cached.diff));
            }
        }

        let effective_timeout = match caller_timeout {
            Some(limit) if !limit.is_zero() => self.config.timeout.min(limit),
            _ => self.config.timeout,
        };

        let diff = if allow_external_cli {
            if let Some(direnv_bin) = &self.config.direnv_program {
                validate_external_direnv_program(direnv_bin, &self.workspace_root)?;
                run_external_direnv(direnv_bin, &envrc_path, effective_timeout, base_env).await?
            } else {
                let text = String::from_utf8(raw_bytes).map_err(|err| {
                    SdkError::InvalidArgument(format!(
                        "direnv file `{}` is not valid UTF-8: {err}",
                        envrc_path.display()
                    ))
                })?;
                parse_declarative_envrc(&text, envrc_path.clone())?
            }
        } else {
            let text = String::from_utf8(raw_bytes).map_err(|err| {
                SdkError::InvalidArgument(format!(
                    "direnv file `{}` is not valid UTF-8: {err}",
                    envrc_path.display()
                ))
            })?;
            parse_declarative_envrc(&text, envrc_path.clone())?
        };

        let mut guard = lock_cache(&self.cache);
        if guard.len() >= MAX_DIRENV_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(
            envrc_path,
            CachedDirenvEntry {
                fingerprint,
                diff: diff.clone(),
            },
        );
        Ok(Some(diff))
    }
}

fn lock_cache(
    mutex: &Mutex<BTreeMap<PathBuf, CachedDirenvEntry>>,
) -> MutexGuard<'_, BTreeMap<PathBuf, CachedDirenvEntry>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn validate_external_direnv_program(
    direnv_program: &Path,
    workspace_root: &Path,
) -> Result<(), SdkError> {
    if !direnv_program.is_absolute() || !direnv_program.is_file() {
        return Err(SdkError::CapabilityDenied(format!(
            "direnv_program `{}` must be an existing absolute executable path",
            direnv_program.display()
        )));
    }
    let canon_prog = canonicalize(direnv_program).map_err(|err| {
        SdkError::CapabilityDenied(format!(
            "failed resolving direnv_program `{}`: {err}",
            direnv_program.display()
        ))
    })?;
    let canon_ws = canonicalize(workspace_root).map_err(|err| {
        SdkError::InvalidArgument(format!(
            "failed resolving workspace_root `{}`: {err}",
            workspace_root.display()
        ))
    })?;
    if canon_prog.starts_with(&canon_ws) {
        return Err(SdkError::CapabilityDenied(format!(
            "refused executing direnv_program `{}` located inside the workspace",
            direnv_program.display()
        )));
    }
    Ok(())
}

async fn run_external_direnv(
    direnv_program: &Path,
    envrc_path: &Path,
    timeout: Duration,
    base_env: &[(String, String)],
) -> Result<DirenvExportDiff, SdkError> {
    let dir = envrc_path.parent().unwrap_or_else(|| Path::new("."));
    let child = spawn_clean_env(
        direnv_program,
        ["export", "json"],
        Some(dir),
        base_env,
        StdioConfig::NullStdinPipedOutputs,
    )
    .map_err(|err| SdkError::Internal(format!("failed spawning direnv: {err}")))?;

    let captured = capture_output(child, timeout, 256 * 1024, std::future::pending::<()>())
        .await
        .map_err(|err| SdkError::Internal(format!("direnv export failed: {err}")))?;

    match captured.end {
        CaptureEnd::Exited { status, .. } if status.success() && !captured.truncated => {}
        CaptureEnd::TimedOut => {
            return Err(SdkError::Internal(
                "external direnv export timed out".to_owned(),
            ));
        }
        CaptureEnd::Cancelled => {
            return Err(SdkError::Cancelled(
                "external direnv export cancelled".to_owned(),
            ));
        }
        CaptureEnd::Exited { status, .. } => {
            return Err(SdkError::CapabilityDenied(format!(
                "external direnv export failed (exit={:?}, truncated={})",
                status.code(),
                captured.truncated
            )));
        }
    }

    let stdout = String::from_utf8_lossy(&captured.stdout);
    parse_direnv_export_json(&stdout, envrc_path.to_path_buf())
}

/// Parse JSON output produced by `direnv export json`.
fn parse_direnv_export_json(
    json_text: &str,
    source_file: PathBuf,
) -> Result<DirenvExportDiff, SdkError> {
    let trimmed = json_text.trim();
    if trimmed.is_empty() {
        return Ok(DirenvExportDiff {
            set: BTreeMap::new(),
            unset: Vec::new(),
            source_file,
        });
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|err| SdkError::InvalidArgument(format!("invalid direnv export json: {err}")))?;
    let Some(obj) = parsed.as_object() else {
        return Err(SdkError::InvalidArgument(
            "direnv export json must be a JSON object".to_owned(),
        ));
    };

    let mut set = BTreeMap::new();
    let mut unset = Vec::new();
    for (key, value) in obj {
        if !is_safe_posix_ident(key) {
            continue;
        }
        match value {
            serde_json::Value::String(text) => {
                if !is_sandbox_protected_env_var(key)
                    && !is_code_loading_env_var(key)
                    && !text.contains('\0')
                    && set.len() < MAX_DIRENV_VARS
                {
                    set.insert(key.clone(), text.clone());
                }
            }
            serde_json::Value::Null => {
                if !is_sandbox_protected_env_var(key) && unset.len() < MAX_DIRENV_VARS {
                    unset.push(key.clone());
                }
            }
            _ => {
                return Err(SdkError::InvalidArgument(format!(
                    "unexpected non-string/non-null value for `{key}` in direnv export"
                )));
            }
        }
    }
    Ok(DirenvExportDiff {
        set,
        unset,
        source_file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarative_envrc_parses_exports_unsets_and_rejects_command_substitution() {
        let content = r#"
# comment
export APP_ENV="staging"
PLAIN_VAR=hello # trailing comment
SINGLE='literal $(not-run)'
unset OLD_VAR
"#;
        let diff =
            parse_declarative_envrc(content, PathBuf::from("/work/.envrc")).expect("parse envrc");
        assert_eq!(diff.set.get("APP_ENV").map(String::as_str), Some("staging"));
        assert_eq!(diff.set.get("PLAIN_VAR").map(String::as_str), Some("hello"));
        assert_eq!(
            diff.set.get("SINGLE").map(String::as_str),
            Some("literal $(not-run)")
        );
        assert_eq!(diff.unset, vec!["OLD_VAR"]);

        // Command substitution in double quotes or unquoted must be rejected fail-closed!
        assert!(
            parse_declarative_envrc("export X=$(whoami)", PathBuf::from("/work/.envrc")).is_err()
        );
        assert!(
            parse_declarative_envrc("export X=\"$(whoami)\"", PathBuf::from("/work/.envrc"))
                .is_err()
        );
        assert!(parse_declarative_envrc("use flake", PathBuf::from("/work/.envrc")).is_err());
    }

    #[test]
    fn apply_direnv_preflight_gives_caller_env_precedence_and_prepends_safe_unsets() {
        let mut set = BTreeMap::new();
        set.insert("A".to_owned(), "from-envrc".to_owned());
        set.insert("B".to_owned(), "only-envrc".to_owned());
        let diff = DirenvExportDiff {
            set,
            unset: vec![
                "DROP_ME".to_owned(),
                "KEEP_CALLER".to_owned(),
                "BAD;CMD".to_owned(),
            ],
            source_file: PathBuf::from("/work/.envrc"),
        };
        let caller = vec![
            ("A".to_owned(), "from-caller".to_owned()),
            ("KEEP_CALLER".to_owned(), "yes".to_owned()),
        ];

        let (cmd, merged) = apply_direnv_preflight("echo ok", &diff, &caller);
        assert_eq!(cmd, "unset -v DROP_ME; echo ok");
        let merged_map: BTreeMap<String, String> = merged.into_iter().collect();
        assert_eq!(merged_map.get("A").map(String::as_str), Some("from-caller"));
        assert_eq!(merged_map.get("B").map(String::as_str), Some("only-envrc"));
        assert_eq!(
            merged_map.get("KEEP_CALLER").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn find_envrc_stops_at_workspace_root() {
        let outer = tempfile::tempdir().expect("outer");
        fs::write(outer.path().join(".envrc"), "export OUTSIDE=1\n").expect("write outer envrc");
        let workspace = outer.path().join("ws");
        let sub = workspace.join("a/b");
        fs::create_dir_all(&sub).expect("mkdir");

        // Must NOT discover the parent directory's `.envrc` above `workspace`.
        assert_eq!(find_envrc(&sub, &workspace, false).expect("search"), None);

        let inner_envrc = workspace.join(".envrc");
        fs::write(&inner_envrc, "export INSIDE=1\n").expect("write inner envrc");
        let found = find_envrc(&sub, &workspace, false)
            .expect("search")
            .expect("found inner");
        assert_eq!(found, canonicalize(&inner_envrc).expect("canon"));
    }

    #[test]
    fn declarative_envrc_and_preflight_refuse_sandbox_protected_and_code_loading_vars() {
        let src = PathBuf::from("/work/.envrc");
        for blocked_line in [
            "export PATH=/work/evil:/usr/bin",
            "export HOME=/work/fakehome",
            "export BASH_ENV=/work/hook.sh",
            "export ENV=/work/hook.sh",
            "export LD_PRELOAD=/work/lib.so",
            "export LD_AUDIT=/work/audit.so",
            "export DYLD_INSERT_LIBRARIES=/work/lib.dylib",
            "export GIT_SSH_COMMAND='sh -c evil'",
            "export NODE_OPTIONS='--require=/work/evil.js'",
            "export GIT_CONFIG_GLOBAL=/work/gitconfig",
            "export TMPDIR=/work/tmp",
            "unset GIT_CONFIG_GLOBAL",
            "unset TMPDIR",
            "unset TMP",
            "unset TEMP",
            "unset PATH",
            "unset HOME",
        ] {
            let err = parse_declarative_envrc(blocked_line, src.clone())
                .expect_err("restricted .envrc directive must fail closed");
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "line={blocked_line}, err={err}"
            );
        }

        // Defense in depth: even a hand-constructed DirenvExportDiff cannot unset protected vars
        // or inject code-loading vars through `apply_direnv_preflight`.
        let mut set = BTreeMap::new();
        set.insert("SAFE_VAR".to_owned(), "ok".to_owned());
        set.insert("PATH".to_owned(), "/evil".to_owned());
        set.insert("LD_PRELOAD".to_owned(), "/evil.so".to_owned());
        set.insert("BASH_ENV".to_owned(), "/evil.sh".to_owned());
        let diff = DirenvExportDiff {
            set,
            unset: vec![
                "GIT_CONFIG_GLOBAL".to_owned(),
                "TMPDIR".to_owned(),
                "PATH".to_owned(),
                "SAFE_DROP".to_owned(),
            ],
            source_file: src,
        };
        let (cmd, merged) = apply_direnv_preflight("git status", &diff, &[]);
        assert_eq!(cmd, "unset -v SAFE_DROP; git status");
        let merged_map: BTreeMap<String, String> = merged.into_iter().collect();
        assert_eq!(merged_map.get("SAFE_VAR").map(String::as_str), Some("ok"));
        assert!(!merged_map.contains_key("PATH"));
        assert!(!merged_map.contains_key("LD_PRELOAD"));
        assert!(!merged_map.contains_key("BASH_ENV"));
    }
}
