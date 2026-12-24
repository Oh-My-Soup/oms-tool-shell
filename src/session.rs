//! Optional persistent POSIX shell session state (`cwd`, exported env vars, aliases,
//! shell functions) across sequential tool calls, with strict workspace-root `cwd` confinement
//! and optional `direnv` `.envrc` preflight loading.

pub mod direnv;
mod snapshot;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use oms_contracts::{BranchId, SessionId};
use oms_platform_user::canonicalize;
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};

pub use self::direnv::{
    DirenvConfig, DirenvExportDiff, DirenvMode, DirenvPreflight, DirenvTrustPolicy,
    apply_direnv_preflight, find_envrc, parse_declarative_envrc,
};
use self::snapshot::{
    extract_posix_function_definitions, extract_unset_function_names, parse_state_snapshot,
};

/// Typed session identity key for [`ShellSessionStore`] (`CS-27`, `CS-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShellSessionKey {
    pub session_id: SessionId,
    pub branch_id: BranchId,
}

impl ShellSessionKey {
    /// Construct a [`ShellSessionKey`] from typed `oms-contracts` IDs.
    pub const fn new(session_id: SessionId, branch_id: BranchId) -> Self {
        Self {
            session_id,
            branch_id,
        }
    }
}

/// Explicit resource bounds on persisted shell session state (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellSessionLimits {
    /// Maximum persisted exported environment variables per session.
    pub max_env_vars: usize,
    /// Maximum UTF-8 byte length of any single persisted environment variable value.
    pub max_env_value_bytes: usize,
    /// Maximum persisted shell aliases per session.
    pub max_aliases: usize,
    /// Maximum persisted shell functions per session.
    pub max_functions: usize,
    /// Maximum UTF-8 byte length of any single persisted function definition.
    pub max_function_body_bytes: usize,
    /// Maximum concurrent sessions retained inside a [`ShellSessionStore`].
    pub max_sessions: usize,
}

impl Default for ShellSessionLimits {
    fn default() -> Self {
        Self {
            max_env_vars: 256,
            max_env_value_bytes: 32 * 1024,
            max_aliases: 128,
            max_functions: 64,
            max_function_body_bytes: 16 * 1024,
            max_sessions: 64,
        }
    }
}

/// Summary of state changes observed after executing a command in a persistent session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateUpdateReport {
    /// `true` when the command moved `cwd` to a different directory inside the workspace.
    pub cwd_changed: bool,
    /// `true` when the command attempted to `cd` outside the workspace root and was confined back.
    pub cwd_escape_refused: bool,
    /// Number of exported environment variables currently persisted.
    pub exported_env_count: usize,
    /// Number of aliases currently persisted.
    pub alias_count: usize,
    /// Number of functions currently persisted.
    pub function_count: usize,
}

/// Environment variables managed by the shell runtime or sandbox that must never be persisted
/// across calls as user session exports.
const EPHEMERAL_ENV_VARS: &[&str] = &[
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "PPID",
    "IFS",
    "OPTIND",
    "OPTARG",
    "PS1",
    "PS2",
    "PS4",
    "LINENO",
    "RANDOM",
    "SECONDS",
    "TMPDIR",
    "TMP",
    "TEMP",
    "GIT_CONFIG_GLOBAL",
    "OMS_SHELL_COMMAND",
    "BASH_EXECUTION_STRING",
    "FUNCNAME",
];

const MAX_STATE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Persistent POSIX shell session state confined strictly to a workspace root directory.
///
/// Tracks:
/// - `cwd` (always canonicalized and strictly confined inside `workspace_root`)
/// - exported environment variables (values redacted in [`fmt::Debug`])
/// - shell aliases
/// - shell function definitions
#[derive(Clone, PartialEq, Eq)]
pub struct ShellSessionState {
    workspace_root: PathBuf,
    cwd: PathBuf,
    exported_env: BTreeMap<String, String>,
    unset_env: BTreeSet<String>,
    aliases: BTreeMap<String, String>,
    functions: BTreeMap<String, String>,
    limits: ShellSessionLimits,
}

impl fmt::Debug for ShellSessionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<(&str, &str)> = self
            .exported_env
            .keys()
            .map(|key| (key.as_str(), "<redacted>"))
            .collect();
        formatter
            .debug_struct("ShellSessionState")
            .field("workspace_root", &self.workspace_root)
            .field("cwd", &self.cwd)
            .field("exported_env", &env_keys)
            .field("unset_env", &self.unset_env)
            .field("alias_count", &self.aliases.len())
            .field("function_count", &self.functions.len())
            .finish_non_exhaustive()
    }
}

impl ShellSessionState {
    /// Create a new [`ShellSessionState`] anchored at `workspace_root`.
    ///
    /// Fails closed if `workspace_root` is not an existing canonicalizable directory.
    pub fn new(workspace_root: impl AsRef<Path>) -> Result<Self, SdkError> {
        Self::with_limits(workspace_root, ShellSessionLimits::default())
    }

    /// Create a new [`ShellSessionState`] with explicit [`ShellSessionLimits`].
    pub fn with_limits(
        workspace_root: impl AsRef<Path>,
        limits: ShellSessionLimits,
    ) -> Result<Self, SdkError> {
        let root = workspace_root.as_ref();
        if !root.is_dir() {
            return Err(SdkError::InvalidArgument(format!(
                "workspace root `{}` is not a directory",
                root.display()
            )));
        }
        let canon_root = canonicalize(root).map_err(|err| {
            SdkError::InvalidArgument(format!(
                "failed canonicalizing workspace root `{}`: {err}",
                root.display()
            ))
        })?;
        Ok(Self {
            cwd: canon_root.clone(),
            workspace_root: canon_root,
            exported_env: BTreeMap::new(),
            unset_env: BTreeSet::new(),
            aliases: BTreeMap::new(),
            functions: BTreeMap::new(),
            limits,
        })
    }

    /// Canonical workspace root confining this session.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Current working directory, guaranteed to lie strictly within [`Self::workspace_root`].
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Borrow persisted exported environment variables.
    pub fn exported_env(&self) -> &BTreeMap<String, String> {
        &self.exported_env
    }

    /// Borrow environment variable names explicitly unset by the session.
    pub fn unset_env(&self) -> &BTreeSet<String> {
        &self.unset_env
    }

    /// Borrow persisted shell aliases (`name -> body`).
    pub fn aliases(&self) -> &BTreeMap<String, String> {
        &self.aliases
    }

    /// Borrow persisted shell function definitions (`name -> definition`).
    pub fn functions(&self) -> &BTreeMap<String, String> {
        &self.functions
    }

    /// Update the session working directory, strictly confining it inside [`Self::workspace_root`].
    ///
    /// Relative paths are resolved against the current `cwd`. Any path or symlink resolving
    /// outside [`Self::workspace_root`] is refused fail-closed with [`SdkError::CapabilityDenied`].
    pub fn set_cwd(&mut self, target: impl AsRef<Path>) -> Result<PathBuf, SdkError> {
        let candidate = if target.as_ref().is_absolute() {
            target.as_ref().to_path_buf()
        } else {
            self.cwd.join(target.as_ref())
        };
        let meta = fs::symlink_metadata(&candidate).map_err(|err| {
            SdkError::NotFound(format!(
                "working directory `{}` does not exist: {err}",
                target.as_ref().display()
            ))
        })?;
        let canon_target = canonicalize(&candidate).map_err(|err| {
            if meta.file_type().is_symlink() {
                SdkError::CapabilityDenied(format!(
                    "working directory `{}` is an unresolvable or escaping symlink: {err}",
                    target.as_ref().display()
                ))
            } else {
                SdkError::NotFound(format!(
                    "working directory `{}` could not be resolved: {err}",
                    target.as_ref().display()
                ))
            }
        })?;
        if !canon_target.starts_with(&self.workspace_root) {
            return Err(SdkError::CapabilityDenied(format!(
                "working directory `{}` escapes workspace root `{}`",
                target.as_ref().display(),
                self.workspace_root.display()
            )));
        }
        if !canon_target.is_dir() {
            return Err(SdkError::NotFound(format!(
                "working directory `{}` is not a directory",
                target.as_ref().display()
            )));
        }
        self.cwd.clone_from(&canon_target);
        Ok(canon_target)
    }

    /// Export or update an environment variable in this session.
    pub fn export_env(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), SdkError> {
        let key = name.into();
        let val = value.into();
        if !is_safe_posix_ident(&key) {
            return Err(SdkError::InvalidArgument(format!(
                "invalid POSIX environment variable name `{key}`"
            )));
        }
        if val.contains('\0') {
            return Err(SdkError::InvalidArgument(format!(
                "environment variable `{key}` value must not contain NUL bytes"
            )));
        }
        if val.len() > self.limits.max_env_value_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "environment variable `{key}` value exceeds limit of {} bytes",
                self.limits.max_env_value_bytes
            )));
        }
        if !self.exported_env.contains_key(&key)
            && self.exported_env.len() >= self.limits.max_env_vars
        {
            return Err(SdkError::InvalidArgument(format!(
                "session exported env limit ({}) exceeded",
                self.limits.max_env_vars
            )));
        }
        self.unset_env.remove(&key);
        self.exported_env.insert(key, val);
        Ok(())
    }

    /// Unset an environment variable in this session.
    pub fn unset_env_var(&mut self, name: &str) -> Result<(), SdkError> {
        if !is_safe_posix_ident(name) {
            return Err(SdkError::InvalidArgument(format!(
                "invalid POSIX environment variable name `{name}`"
            )));
        }
        self.exported_env.remove(name);
        if self.unset_env.len() < self.limits.max_env_vars {
            self.unset_env.insert(name.to_owned());
        }
        Ok(())
    }

    /// Persist a shell alias (`name -> body`).
    pub fn define_alias(
        &mut self,
        name: impl Into<String>,
        body: impl Into<String>,
    ) -> Result<(), SdkError> {
        let key = name.into();
        let val = body.into();
        if !is_safe_alias_name(&key) || val.contains('\0') {
            return Err(SdkError::InvalidArgument(format!(
                "invalid shell alias definition `{key}`"
            )));
        }
        if !self.aliases.contains_key(&key) && self.aliases.len() >= self.limits.max_aliases {
            return Err(SdkError::InvalidArgument(format!(
                "session alias limit ({}) exceeded",
                self.limits.max_aliases
            )));
        }
        self.aliases.insert(key, val);
        Ok(())
    }

    /// Remove a persisted shell alias.
    pub fn remove_alias(&mut self, name: &str) {
        self.aliases.remove(name);
    }

    /// Persist a shell function definition (`name -> full POSIX definition`).
    pub fn define_function(
        &mut self,
        name: impl Into<String>,
        definition: impl Into<String>,
    ) -> Result<(), SdkError> {
        let key = name.into();
        let body = definition.into();
        if !is_safe_posix_ident(&key) || body.contains('\0') {
            return Err(SdkError::InvalidArgument(format!(
                "invalid shell function name `{key}`"
            )));
        }
        if body.len() > self.limits.max_function_body_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "shell function `{key}` exceeds body limit of {} bytes",
                self.limits.max_function_body_bytes
            )));
        }
        if !self.functions.contains_key(&key) && self.functions.len() >= self.limits.max_functions {
            return Err(SdkError::InvalidArgument(format!(
                "session function limit ({}) exceeded",
                self.limits.max_functions
            )));
        }
        self.functions.insert(key, body);
        Ok(())
    }

    /// Remove a persisted shell function.
    pub fn remove_function(&mut self, name: &str) {
        self.functions.remove(name);
    }

    /// Reset `cwd` to workspace root and clear all persisted env vars, aliases, and functions.
    pub fn reset(&mut self) {
        self.cwd.clone_from(&self.workspace_root);
        self.exported_env.clear();
        self.unset_env.clear();
        self.aliases.clear();
        self.functions.clear();
    }

    /// Merge persisted session environment variables onto `base_env`.
    ///
    /// When `sandboxed` is `true`, sandbox-critical variables (`TMPDIR`, `TMP`, `TEMP`,
    /// `GIT_CONFIG_GLOBAL`) are protected from being overridden or unset by session state.
    pub fn merge_into_env(
        &self,
        base_env: &[(String, String)],
        sandboxed: bool,
    ) -> Vec<(String, String)> {
        let mut merged: BTreeMap<String, String> = base_env.iter().cloned().collect();
        for removed in &self.unset_env {
            if sandboxed && is_sandbox_protected_var(removed) {
                continue;
            }
            merged.remove(removed);
        }
        for (key, val) in &self.exported_env {
            if sandboxed && is_sandbox_protected_var(key) {
                continue;
            }
            merged.insert(key.clone(), val.clone());
        }
        merged.into_iter().collect()
    }

    /// Wrap `user_command` with session alias/function restoration and an `EXIT`-trap state
    /// capture epilogue that writes updated `cwd`, exports, aliases, and functions to
    /// `state_file` without polluting `stdout` or `stderr`.
    pub fn wrap_command_for_persistence(&self, user_command: &str, state_file: &Path) -> String {
        let mut script = String::with_capacity(user_command.len().saturating_add(512));
        // Enable alias expansion in bash non-interactive shells; harmless no-op in dash/sh.
        script.push_str("shopt -s expand_aliases 2>/dev/null || true\n");
        for (name, body) in &self.aliases {
            script.push_str("alias ");
            script.push_str(name);
            script.push('=');
            script.push_str(&posix_single_quote(body));
            script.push('\n');
        }
        for definition in self.functions.values() {
            script.push_str(definition);
            if !definition.ends_with('\n') {
                script.push('\n');
            }
        }
        script.push_str("__oms_state_file=");
        script.push_str(&posix_single_quote(&state_file.to_string_lossy()));
        script.push('\n');
        script.push_str("__oms_capture_state() {\n");
        script.push_str("  __oms_ec=$?\n");
        script.push_str("  {\n");
        script.push_str("    printf '===OMS_STATE_%s===\\n' 'CWD_7F3A'\n");
        script.push_str("    pwd -P\n");
        script.push_str("    printf '===OMS_STATE_%s===\\n' 'ENV_7F3A'\n");
        script.push_str("    export -p\n");
        script.push_str("    printf '===OMS_STATE_%s===\\n' 'ALIAS_7F3A'\n");
        script.push_str("    alias 2>/dev/null || true\n");
        script.push_str("    printf '===OMS_STATE_%s===\\n' 'FUNCS_7F3A'\n");
        script.push_str("    (declare -f 2>/dev/null || typeset -f 2>/dev/null || true)\n");
        script.push_str("    printf '===OMS_STATE_%s===\\n' 'END_7F3A'\n");
        script.push_str("  } > \"$__oms_state_file\" 2>/dev/null || true\n");
        script.push_str("  exit \"$__oms_ec\"\n");
        script.push_str("}\n");
        script.push_str("trap '__oms_capture_state' EXIT\n");
        script.push_str(user_command);
        if !user_command.ends_with('\n') {
            script.push('\n');
        }
        script
    }

    /// Parse the captured state file produced by [`Self::wrap_command_for_persistence`] and apply
    /// confined updates to this session.
    pub fn apply_captured_state_file(
        &mut self,
        state_file: &Path,
        base_env: &[(String, String)],
        executed_command: &str,
    ) -> StateUpdateReport {
        let mut report = StateUpdateReport::default();
        let Ok(meta) = fs::metadata(state_file) else {
            return self.finish_report(report);
        };
        if meta.len() > MAX_STATE_FILE_BYTES {
            return self.finish_report(report);
        }
        let Ok(raw) = fs::read_to_string(state_file) else {
            return self.finish_report(report);
        };
        let Some(parsed) = parse_state_snapshot(&raw) else {
            return self.finish_report(report);
        };

        // 1. Confine captured `cwd` strictly within `workspace_root` (fail closed!).
        let prev_cwd = self.cwd.clone();
        if !parsed.cwd.is_empty() {
            let candidate = PathBuf::from(&parsed.cwd);
            match self.set_cwd(&candidate) {
                Ok(new_cwd) => {
                    report.cwd_changed = new_cwd != prev_cwd;
                }
                Err(_) => {
                    report.cwd_escape_refused = true;
                }
            }
        }

        // 2. Reconcile exported environment variables against `base_env`.
        let base_map: BTreeMap<&str, &str> = base_env
            .iter()
            .map(|(key, val)| (key.as_str(), val.as_str()))
            .collect();

        let previous_keys: Vec<String> = self.exported_env.keys().cloned().collect();
        for key in previous_keys {
            if !parsed.env.contains_key(&key) {
                self.exported_env.remove(&key);
                if base_map.contains_key(key.as_str())
                    && self.unset_env.len() < self.limits.max_env_vars
                {
                    self.unset_env.insert(key);
                }
            }
        }
        for &base_key in base_map.keys() {
            if !is_ephemeral_env_var(base_key)
                && !is_sandbox_protected_var(base_key)
                && !parsed.env.contains_key(base_key)
                && self.unset_env.len() < self.limits.max_env_vars
            {
                self.unset_env.insert(base_key.to_owned());
            }
        }
        for (key, val) in parsed.env {
            if is_ephemeral_env_var(&key) || key.starts_with("__oms_") {
                continue;
            }
            let unchanged_from_base = base_map
                .get(key.as_str())
                .is_some_and(|base_val| *base_val == val)
                && !self.exported_env.contains_key(&key);
            if unchanged_from_base {
                self.unset_env.remove(&key);
                continue;
            }
            if val.len() <= self.limits.max_env_value_bytes
                && (self.exported_env.contains_key(&key)
                    || self.exported_env.len() < self.limits.max_env_vars)
            {
                self.unset_env.remove(&key);
                self.exported_env.insert(key, val);
            }
        }

        // 3. Reconcile aliases.
        self.aliases.clear();
        for (name, body) in parsed.aliases {
            if self.aliases.len() >= self.limits.max_aliases {
                break;
            }
            if is_safe_alias_name(&name) && !body.contains('\0') {
                self.aliases.insert(name, body);
            }
        }

        // 4. Reconcile shell functions (use live shell dump when available; fall back to
        //    POSIX-script function extraction for shells like `dash` lacking `declare -f`).
        if parsed.saw_function_dump {
            self.functions.clear();
            for (name, definition) in parsed.functions {
                if name.starts_with("__oms_") || self.functions.len() >= self.limits.max_functions {
                    continue;
                }
                if is_safe_posix_ident(&name)
                    && definition.len() <= self.limits.max_function_body_bytes
                    && !definition.contains('\0')
                {
                    self.functions.insert(name, definition);
                }
            }
        } else {
            for (name, definition) in extract_posix_function_definitions(executed_command) {
                if name.starts_with("__oms_") {
                    continue;
                }
                if is_safe_posix_ident(&name)
                    && definition.len() <= self.limits.max_function_body_bytes
                    && (self.functions.contains_key(&name)
                        || self.functions.len() < self.limits.max_functions)
                {
                    self.functions.insert(name, definition);
                }
            }
            for unset_fn in extract_unset_function_names(executed_command) {
                self.functions.remove(&unset_fn);
            }
        }

        self.finish_report(report)
    }

    fn finish_report(&self, mut report: StateUpdateReport) -> StateUpdateReport {
        report.exported_env_count = self.exported_env.len();
        report.alias_count = self.aliases.len();
        report.function_count = self.functions.len();
        report
    }
}

/// Thread-safe, bounded store of [`ShellSessionState`] instances keyed by [`ShellSessionKey`].
#[derive(Debug)]
pub struct ShellSessionStore {
    workspace_root: PathBuf,
    limits: ShellSessionLimits,
    sessions: Mutex<BTreeMap<ShellSessionKey, ShellSessionState>>,
}

impl ShellSessionStore {
    /// Construct a new session store rooted at `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self::with_limits(workspace_root, ShellSessionLimits::default())
    }

    /// Construct a new session store with explicit [`ShellSessionLimits`].
    pub fn with_limits(workspace_root: impl Into<PathBuf>, limits: ShellSessionLimits) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            limits,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Return a cloned snapshot of the session state for `key`, creating one if absent.
    pub fn get_or_create(&self, key: ShellSessionKey) -> Result<ShellSessionState, SdkError> {
        let mut guard = lock_sessions(&self.sessions);
        if let Some(existing) = guard.get(&key) {
            return Ok(existing.clone());
        }
        if guard.len() >= self.limits.max_sessions {
            // Evict the oldest key deterministically to maintain strict memory bounds.
            if let Some(oldest_key) = guard.keys().next().copied() {
                guard.remove(&oldest_key);
            }
        }
        let created = ShellSessionState::with_limits(&self.workspace_root, self.limits)?;
        guard.insert(key, created.clone());
        Ok(created)
    }

    /// Return a cloned snapshot of the session state for `key` if it exists.
    pub fn get(&self, key: ShellSessionKey) -> Option<ShellSessionState> {
        lock_sessions(&self.sessions).get(&key).cloned()
    }

    /// Replace the persisted session state for `key`.
    pub fn save(&self, key: ShellSessionKey, state: ShellSessionState) {
        let mut guard = lock_sessions(&self.sessions);
        if !guard.contains_key(&key) && guard.len() >= self.limits.max_sessions {
            if let Some(oldest_key) = guard.keys().next().copied() {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, state);
    }

    /// Mutate the session state for `key` atomically under lock.
    pub fn update<T>(
        &self,
        key: ShellSessionKey,
        updater: impl FnOnce(&mut ShellSessionState) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        let mut guard = lock_sessions(&self.sessions);
        if !guard.contains_key(&key) {
            if guard.len() >= self.limits.max_sessions {
                if let Some(oldest_key) = guard.keys().next().copied() {
                    guard.remove(&oldest_key);
                }
            }
            let created = ShellSessionState::with_limits(&self.workspace_root, self.limits)?;
            guard.insert(key, created);
        }
        let Some(state) = guard.get_mut(&key) else {
            return Err(SdkError::Internal(
                "missing newly created shell session".to_owned(),
            ));
        };
        updater(state)
    }

    /// Remove and drop the session state for `key`.
    pub fn remove(&self, key: ShellSessionKey) -> Option<ShellSessionState> {
        lock_sessions(&self.sessions).remove(&key)
    }
}

fn lock_sessions(
    mutex: &Mutex<BTreeMap<ShellSessionKey, ShellSessionState>>,
) -> MutexGuard<'_, BTreeMap<ShellSessionKey, ShellSessionState>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns `true` if `name` is a valid POSIX shell variable/function identifier.
pub fn is_safe_posix_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(super) fn is_safe_alias_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn is_ephemeral_env_var(name: &str) -> bool {
    EPHEMERAL_ENV_VARS.contains(&name)
}

fn is_sandbox_protected_var(name: &str) -> bool {
    matches!(name, "TMPDIR" | "TMP" | "TEMP" | "GIT_CONFIG_GLOBAL")
}

pub(crate) fn posix_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_state_confines_cwd_strictly_inside_workspace_root() {
        let outer = tempfile::tempdir().expect("outer tempdir");
        let workspace = outer.path().join("workspace");
        let sub = workspace.join("sub");
        let outside = outer.path().join("outside");
        fs::create_dir_all(&sub).expect("create sub");
        fs::create_dir_all(&outside).expect("create outside");

        let mut session = ShellSessionState::new(&workspace).expect("session");
        let canon_sub = session.set_cwd("sub").expect("relative subdir allowed");
        assert_eq!(session.cwd(), canon_sub.as_path());

        let err = session
            .set_cwd(&outside)
            .expect_err("outside path must be refused");
        assert!(matches!(err, SdkError::CapabilityDenied(_)));
        assert_eq!(session.cwd(), canon_sub.as_path());

        let parent_err = session
            .set_cwd("../..")
            .expect_err("parent traversal escaping workspace must be refused");
        assert!(matches!(parent_err, SdkError::CapabilityDenied(_)));
    }

    #[test]
    fn session_state_debug_redacts_exported_env_values() {
        let workspace = tempfile::tempdir().expect("tempdir");
        let mut session = ShellSessionState::new(workspace.path()).expect("session");
        session
            .export_env("API_SECRET", "top-secret-token-value")
            .expect("export env");
        let rendered = format!("{session:?}");
        assert!(rendered.contains("API_SECRET"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("top-secret-token-value"));
    }
}
