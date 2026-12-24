//! Optional persistent POSIX shell session state (`cwd`, exported env vars, aliases,
//! shell functions) across sequential tool calls, with strict workspace-root `cwd` confinement
//! and optional `direnv` `.envrc` preflight loading.

mod direnv;
pub(crate) mod env_guard;
mod names;
pub(crate) mod replay;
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

pub(crate) use self::names::{
    contains_line_continuation, is_reserved_oms_name, is_reserved_shell_name, is_safe_alias_name,
};
pub use self::{
    direnv::{
        DirenvConfig, DirenvExportDiff, DirenvMode, DirenvPreflight, DirenvTrustPolicy,
        apply_direnv_preflight, find_envrc, parse_declarative_envrc,
    },
    names::is_safe_posix_ident,
};
use self::{
    env_guard::{is_code_loading_env_var, is_ephemeral_env_var, is_sandbox_protected_env_var},
    replay::validate_function_definition,
    snapshot::{
        extract_posix_function_definitions, extract_unset_function_names, generate_snapshot_nonce,
        parse_state_snapshot,
    },
};
use crate::policy::detect_blocked_control_chars;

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

const MAX_STATE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// RAII handle to a single invocation's session state capture file and per-invocation marker nonce.
///
/// In sandboxed mode the file lives inside the sandbox's private `TempDir` and is removed when the
/// sandbox drops; in unsandboxed mode it uses [`tempfile::TempPath`] (closed handle, deleted on
/// `Drop`) so error, cancel, timeout, and background-promotion paths never leak temporary files.
pub(crate) struct SessionStateCapture {
    kind: SessionStateCaptureKind,
    nonce: String,
}

enum SessionStateCaptureKind {
    SandboxedPath(PathBuf),
    UnsandboxedTemp(tempfile::TempPath),
}

impl SessionStateCapture {
    pub(crate) fn sandboxed(path: PathBuf) -> Self {
        Self {
            kind: SessionStateCaptureKind::SandboxedPath(path),
            nonce: generate_snapshot_nonce(),
        }
    }

    pub(crate) fn unsandboxed_temp() -> Result<Self, SdkError> {
        let temp = tempfile::Builder::new()
            .prefix("oms-session-state-")
            .tempfile()
            .map_err(|err| {
                SdkError::Internal(format!("failed creating session state capture file: {err}"))
            })?;
        Ok(Self {
            kind: SessionStateCaptureKind::UnsandboxedTemp(temp.into_temp_path()),
            nonce: generate_snapshot_nonce(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        match &self.kind {
            SessionStateCaptureKind::SandboxedPath(path) => path.as_path(),
            SessionStateCaptureKind::UnsandboxedTemp(temp) => temp.as_ref(),
        }
    }

    pub(crate) fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Read the captured state file into memory (bounded to `MAX_STATE_FILE_BYTES`) before its
    /// backing `TempDir` or `TempPath` is dropped.
    pub(crate) fn read_bounded(&self) -> Option<String> {
        let path = self.path();
        let meta = fs::metadata(path).ok()?;
        if meta.len() > MAX_STATE_FILE_BYTES {
            return None;
        }
        fs::read_to_string(path).ok()
    }
}

/// Captured raw state snapshot plus the exact per-invocation marker nonce expected by the parser.
pub(crate) struct CapturedSessionState {
    pub(crate) raw: String,
    pub(crate) nonce: String,
}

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
    capture_nonce: String,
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
            capture_nonce: generate_snapshot_nonce(),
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
        if is_code_loading_env_var(&key) || is_sandbox_protected_env_var(&key) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused persisting restricted or code-loading environment variable `{key}`"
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
        if is_sandbox_protected_env_var(name) {
            return Err(SdkError::CapabilityDenied(format!(
                "refused unsetting protected environment variable `{name}`"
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
        if contains_line_continuation(&val) {
            return Err(SdkError::CapabilityDenied(format!(
                "shell alias `{key}` must not contain backslash-newline continuations"
            )));
        }
        if let Some(desc) = detect_blocked_control_chars(&val) {
            return Err(SdkError::CapabilityDenied(format!(
                "shell alias `{key}` contains blocked control characters: {desc}"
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

    /// Persist a validated POSIX shell function definition (`name -> full POSIX definition`).
    pub fn define_function(
        &mut self,
        name: impl Into<String>,
        definition: impl Into<String>,
    ) -> Result<(), SdkError> {
        let key = name.into();
        let raw_body = definition.into();
        if raw_body.len() > self.limits.max_function_body_bytes {
            return Err(SdkError::InvalidArgument(format!(
                "shell function `{key}` exceeds body limit of {} bytes",
                self.limits.max_function_body_bytes
            )));
        }
        let body = validate_function_definition(&key, &raw_body)?;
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
    /// Code-loading variables are never injected; when `sandboxed` is `true`, sandbox-protected
    /// variables (`TMPDIR`, `TMP`, `TEMP`, `PATH`, `HOME`, `GIT_CONFIG_GLOBAL`, etc.) are
    /// protected from being overridden or unset by session state.
    pub fn merge_into_env(
        &self,
        base_env: &[(String, String)],
        sandboxed: bool,
    ) -> Vec<(String, String)> {
        let mut merged: BTreeMap<String, String> = base_env.iter().cloned().collect();
        for removed in &self.unset_env {
            if sandboxed && is_sandbox_protected_env_var(removed) {
                continue;
            }
            merged.remove(removed);
        }
        for (key, val) in &self.exported_env {
            if is_code_loading_env_var(key) || (sandboxed && is_sandbox_protected_env_var(key)) {
                continue;
            }
            merged.insert(key.clone(), val.clone());
        }
        merged.into_iter().collect()
    }

    /// Render validated persisted function definitions (emitted before aliases and
    /// `shopt -s expand_aliases` so persisted aliases cannot alter or break out of function
    /// definitions during replay).
    fn replay_functions_preamble(&self) -> String {
        let mut preamble = String::new();
        for (name, definition) in &self.functions {
            if let Ok(valid) = validate_function_definition(name, definition) {
                preamble.push_str(&valid);
                if !valid.ends_with('\n') {
                    preamble.push('\n');
                }
            }
        }
        preamble
    }

    /// Render validated persisted alias definitions.
    fn replay_aliases_preamble(&self, command_prefix: bool) -> String {
        let mut preamble = String::new();
        for (name, body) in &self.aliases {
            if is_safe_alias_name(name)
                && !body.contains('\0')
                && !contains_line_continuation(body)
                && detect_blocked_control_chars(body).is_none()
            {
                if command_prefix {
                    preamble.push_str("command ");
                }
                preamble.push_str("alias ");
                preamble.push_str(name);
                preamble.push('=');
                preamble.push_str(&posix_single_quote(body));
                preamble.push('\n');
            }
        }
        preamble
    }

    /// Render the validated function and alias restoration preamble replayed before user commands.
    pub(crate) fn replay_preamble(&self) -> String {
        let mut preamble = self.replay_functions_preamble();
        preamble.push_str(&self.replay_aliases_preamble(true));
        preamble
    }

    /// Wrap `user_command` with session alias/function restoration and an `EXIT`-trap state
    /// capture epilogue that writes updated `cwd`, exports, aliases, and functions to
    /// `state_file` without polluting `stdout` or `stderr`.
    pub fn wrap_command_for_persistence(&self, user_command: &str, state_file: &Path) -> String {
        self.wrap_command_for_persistence_with_nonce(user_command, state_file, &self.capture_nonce)
    }

    pub(crate) fn wrap_command_for_persistence_with_nonce(
        &self,
        user_command: &str,
        state_file: &Path,
        nonce: &str,
    ) -> String {
        let mid = nonce.len() / 2;
        let (nonce_head, nonce_tail) = nonce.split_at(mid);
        let pwd_cmd = if cfg!(windows) {
            "command pwd -W 2>/dev/null || command pwd -P"
        } else {
            "command pwd -P"
        };

        let mut script = String::with_capacity(user_command.len().saturating_add(768));
        // Define the state-capture trap BEFORE replaying persisted user functions, enabling alias
        // expansion, or restoring persisted aliases so neither persisted functions (such as
        // `trap`, `pwd`, `printf`, `export`, `alias`, `declare`, `typeset`, `true`, `exit`,
        // `shopt`) nor persisted aliases can hijack the wrapper or EXIT trap.
        script.push_str("__oms_state_file=");
        script.push_str(&posix_single_quote(&state_file.to_string_lossy()));
        script.push('\n');
        script.push_str("__oms_capture_state() {\n");
        script.push_str("  __oms_ec=$?\n");
        // Keep every wrapper invocation strictly redirected away from user stdout/stderr and strip
        // any user-defined functions shadowing wrapper builtins before capturing state so a
        // hijacked builtin can never leak output to stdout on exit.
        script.push_str("  {\n");
        script.push_str(
            "    builtin unset -f command builtin unset enable printf pwd export alias unalias declare typeset true exit return shopt trap || true\n",
        );
        script.push_str(
            "    unset -f command builtin unset enable printf pwd export alias unalias declare typeset true exit return shopt trap || true\n",
        );
        script.push_str("    {\n");
        // Split the per-invocation nonce across two printf arguments so `declare -f` never emits
        // a literal marker line inside the `FUNCS` block. Prefix every builtin with `command` so
        // persisted user functions shadowing shell builtins cannot hijack the EXIT trap.
        script.push_str("      command printf '===OMS_STATE_%s_%s%s===\\n' 'CWD' '");
        script.push_str(nonce_head);
        script.push_str("' '");
        script.push_str(nonce_tail);
        script.push_str("'\n");
        script.push_str("      ");
        script.push_str(pwd_cmd);
        script.push('\n');
        script.push_str("      command printf '===OMS_STATE_%s_%s%s===\\n' 'ENV' '");
        script.push_str(nonce_head);
        script.push_str("' '");
        script.push_str(nonce_tail);
        script.push_str("'\n");
        script.push_str("      command export -p\n");
        script.push_str("      command printf '===OMS_STATE_%s_%s%s===\\n' 'ALIAS' '");
        script.push_str(nonce_head);
        script.push_str("' '");
        script.push_str(nonce_tail);
        script.push_str("'\n");
        script.push_str("      command alias 2>/dev/null || command true\n");
        script.push_str("      command printf '===OMS_STATE_%s_%s%s===\\n' 'FUNCS' '");
        script.push_str(nonce_head);
        script.push_str("' '");
        script.push_str(nonce_tail);
        script.push_str("'\n");
        script.push_str(
            "      (command declare -f 2>/dev/null || command typeset -f 2>/dev/null || command true)\n",
        );
        script.push_str("      command printf '===OMS_STATE_%s_%s%s===\\n' 'END' '");
        script.push_str(nonce_head);
        script.push_str("' '");
        script.push_str(nonce_tail);
        script.push_str("'\n");
        script.push_str("    } > \"$__oms_state_file\" || true\n");
        script.push_str("    return \"$__oms_ec\"\n");
        script.push_str("  } >/dev/null 2>&1\n");
        script.push_str("}\n");
        // Backslash-escape the trap target so a user-defined alias named `__oms_capture_state`
        // cannot hijack the EXIT trap when `shopt -s expand_aliases` is active.
        script.push_str("trap '\\__oms_capture_state' EXIT\n");
        script.push_str(&self.replay_functions_preamble());
        // Replay aliases BEFORE enabling `expand_aliases` so restored alias definitions can never
        // trigger alias expansion during preamble replay.
        script.push_str(&self.replay_aliases_preamble(true));
        // Enable alias expansion in bash non-interactive shells; harmless no-op in dash/sh.
        script.push_str("command shopt -s expand_aliases 2>/dev/null || command true\n");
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
        let nonce = self.capture_nonce.clone();
        self.capture_nonce = generate_snapshot_nonce();
        let Ok(meta) = fs::metadata(state_file) else {
            return self.finish_report(StateUpdateReport::default());
        };
        if meta.len() > MAX_STATE_FILE_BYTES {
            return self.finish_report(StateUpdateReport::default());
        }
        let Ok(raw) = fs::read_to_string(state_file) else {
            return self.finish_report(StateUpdateReport::default());
        };
        self.apply_captured_state_str(&raw, &nonce, base_env, executed_command)
    }

    pub(crate) fn apply_captured_state_str(
        &mut self,
        raw: &str,
        nonce: &str,
        base_env: &[(String, String)],
        executed_command: &str,
    ) -> StateUpdateReport {
        let mut report = StateUpdateReport::default();
        self.capture_nonce = generate_snapshot_nonce();
        let Some(parsed) = parse_state_snapshot(raw, nonce) else {
            return self.finish_report(report);
        };

        // 1. Confine captured `cwd` strictly within `workspace_root` (fail closed!).
        let prev_cwd = self.cwd.clone();
        if !parsed.cwd.is_empty() {
            let candidate = parse_captured_cwd_for_platform(&parsed.cwd, cfg!(windows));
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
                    && !is_sandbox_protected_env_var(&key)
                    && self.unset_env.len() < self.limits.max_env_vars
                {
                    self.unset_env.insert(key);
                }
            }
        }
        for &base_key in base_map.keys() {
            if !is_ephemeral_env_var(base_key)
                && !is_sandbox_protected_env_var(base_key)
                && !is_code_loading_env_var(base_key)
                && !parsed.env.contains_key(base_key)
                && self.unset_env.len() < self.limits.max_env_vars
            {
                self.unset_env.insert(base_key.to_owned());
            }
        }
        for (key, val) in parsed.env {
            if is_ephemeral_env_var(&key)
                || is_sandbox_protected_env_var(&key)
                || is_code_loading_env_var(&key)
                || is_reserved_oms_name(&key)
            {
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
            if !is_reserved_oms_name(&name)
                && is_safe_alias_name(&name)
                && !body.contains('\0')
                && !contains_line_continuation(&body)
                && detect_blocked_control_chars(&body).is_none()
            {
                self.aliases.insert(name, body);
            }
        }

        // 4. Reconcile shell functions (use live shell dump when available; fall back to
        //    POSIX-script function extraction for shells like `dash` lacking `declare -f`).
        if parsed.saw_function_dump {
            self.functions.clear();
            for (name, definition) in parsed.functions {
                if is_reserved_oms_name(&name)
                    || is_reserved_shell_name(&name)
                    || self.functions.len() >= self.limits.max_functions
                {
                    continue;
                }
                if definition.len() <= self.limits.max_function_body_bytes {
                    if let Ok(valid) = validate_function_definition(&name, &definition) {
                        self.functions.insert(name, valid);
                    }
                }
            }
        } else {
            for (name, definition) in extract_posix_function_definitions(executed_command) {
                if is_reserved_oms_name(&name) || is_reserved_shell_name(&name) {
                    continue;
                }
                if definition.len() <= self.limits.max_function_body_bytes
                    && (self.functions.contains_key(&name)
                        || self.functions.len() < self.limits.max_functions)
                {
                    if let Ok(valid) = validate_function_definition(&name, &definition) {
                        self.functions.insert(name, valid);
                    }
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

/// Convert a captured `pwd` line into a native [`PathBuf`], translating MSYS2 (`/c/...`) and
/// Cygwin (`/cygdrive/c/...`) drive paths on Windows so `fs::symlink_metadata` resolves them.
fn parse_captured_cwd_for_platform(raw_cwd: &str, windows: bool) -> PathBuf {
    let trimmed = raw_cwd.trim().trim_end_matches('\r');
    if !windows {
        return PathBuf::from(trimmed);
    }
    let drive_rest = if let Some(after) = trimmed
        .strip_prefix("/cygdrive/")
        .or_else(|| trimmed.strip_prefix("/CYGDRIVE/"))
    {
        Some(after)
    } else {
        trimmed.strip_prefix('/')
    };
    if let Some(after_slash) = drive_rest {
        let mut chars = after_slash.chars();
        if let Some(drive) = chars.next().filter(char::is_ascii_alphabetic) {
            let remainder = chars.as_str();
            if remainder.is_empty() {
                return PathBuf::from(format!("{}:\\", drive.to_ascii_uppercase()));
            }
            if let Some(sub) = remainder.strip_prefix('/') {
                return PathBuf::from(format!(
                    "{}:\\{}",
                    drive.to_ascii_uppercase(),
                    sub.replace('/', "\\")
                ));
            }
        }
    }
    PathBuf::from(trimmed)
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

    #[test]
    fn captured_cwd_parser_translates_msys_and_cygwin_drive_paths_on_windows() {
        assert_eq!(
            parse_captured_cwd_for_platform("/c/Users/dev/project", true),
            PathBuf::from(r"C:\Users\dev\project")
        );
        assert_eq!(
            parse_captured_cwd_for_platform("/d", true),
            PathBuf::from(r"D:\")
        );
        assert_eq!(
            parse_captured_cwd_for_platform("/cygdrive/e/work/repo", true),
            PathBuf::from(r"E:\work\repo")
        );
        assert_eq!(
            parse_captured_cwd_for_platform("C:/Users/dev/project", true),
            PathBuf::from("C:/Users/dev/project")
        );
        assert_eq!(
            parse_captured_cwd_for_platform("/c/Users/dev/project", false),
            PathBuf::from("/c/Users/dev/project")
        );
    }
}
