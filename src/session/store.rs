//! Thread-safe bounded store of [`super::ShellSessionState`] instances keyed by
//! [`super::ShellSessionKey`].

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
};

use oms_sdk::SdkError;

use super::{ShellSessionKey, ShellSessionLimits, ShellSessionState};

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
