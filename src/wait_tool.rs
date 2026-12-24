//! `WaitTool` (`oms_sdk::Tool`) allowing agents to wait on background shell job completion
//! or named service readiness with prompt-cache-aware bounded timeout ladders.
//!
//! Modeled on `wait.ts`:
//! - Uses a prompt-cache-aware ladder (`WAIT_SHORT_MS = 5s` first wake -> `WAIT_TOP_MIN_MS = 4m`
//!   up to `WAIT_TOP_MAX_MS = 30m`, staying `WAIT_CACHE_MARGIN_MS = 60s` inside the active
//!   prompt cache TTL so idle wakeups avoid cold-cache re-reads!).
//! - Coalesces near-simultaneous job settlements briefly (`WAIT_SETTLE_WINDOW_MS = 1.5s`).
//! - Emits periodic `ToolProgressUpdate` heartbeats while blocking and honors cooperative
//!   cancellation immediately.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BranchId, ContentBlock, MountMode, SchedulingClass, SessionId,
    SpeculationClass, ToolArtifact, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};

use crate::jobs::{ServiceReadinessStatus, ShellJobController, ShellJobSnapshot};

/// Canonical tool identifier advertised by [`WaitTool`].
pub const WAIT_TOOL_ID: &str = "wait";

/// First idle wait window in ladder mode (5 seconds).
pub const WAIT_SHORT_MS: u64 = 5_000;

/// Default top idle wait window without a longer prompt-cache TTL (4 minutes — inside 5m cache).
pub const WAIT_TOP_MIN_MS: u64 = 4 * 60_000;

/// Safety margin subtracted from prompt-cache TTL so wakeups hit a warm cache (60 seconds).
pub const WAIT_CACHE_MARGIN_MS: u64 = 60_000;

/// Hard upper bound on any single blocking wait window (30 minutes).
pub const WAIT_TOP_MAX_MS: u64 = 30 * 60_000;

/// Gap since the last idle wait after which the ladder resets to [`WAIT_SHORT_MS`] (60 seconds).
pub const WAIT_LADDER_RESET_MS: u64 = 60_000;

/// Brief coalescing window after a watched job settles (1.5 seconds).
pub const WAIT_SETTLE_WINDOW_MS: u64 = 1_500;

/// Maximum per-session idle streaks tracked in memory (`CS-37`).
const MAX_TRACKED_SESSIONS: usize = 128;

/// Wait timeout policy mode for [`WaitTool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WaitTimeoutMode {
    /// Short initial wake (`short_window`), then prompt-cache-aware `top_window` for
    /// back-to-back idle waits.
    #[default]
    Ladder,
    /// Fixed bounded wait duration (still clamped to `top_max_window`).
    Fixed(Duration),
}

/// Configuration for [`WaitTool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitToolConfig {
    pub timeout_mode: WaitTimeoutMode,
    pub short_window: Duration,
    pub top_min_window: Duration,
    pub cache_margin: Duration,
    pub top_max_window: Duration,
    pub ladder_reset_after: Duration,
    pub settle_window: Duration,
    /// Known prompt-cache TTL of the active model/session (e.g. 5m or 1h).
    pub default_prompt_cache_ttl: Option<Duration>,
    /// Cadence of `ToolProgressUpdate` heartbeats emitted while waiting.
    pub progress_interval: Duration,
}

impl Default for WaitToolConfig {
    fn default() -> Self {
        Self {
            timeout_mode: WaitTimeoutMode::Ladder,
            short_window: Duration::from_millis(WAIT_SHORT_MS),
            top_min_window: Duration::from_millis(WAIT_TOP_MIN_MS),
            cache_margin: Duration::from_millis(WAIT_CACHE_MARGIN_MS),
            top_max_window: Duration::from_millis(WAIT_TOP_MAX_MS),
            ladder_reset_after: Duration::from_millis(WAIT_LADDER_RESET_MS),
            settle_window: Duration::from_millis(WAIT_SETTLE_WINDOW_MS),
            default_prompt_cache_ttl: None,
            progress_interval: Duration::from_millis(500),
        }
    }
}

impl WaitToolConfig {
    /// Compute the prompt-cache-aware top window for `cache_ttl`.
    ///
    /// Without a known cache TTL, returns [`Self::top_min_window`] (4m default, staying inside
    /// the standard 5m prompt cache lifetime). With a longer TTL, stretches to
    /// `(ttl - cache_margin).clamp(top_min_window, top_max_window)`.
    pub fn prompt_cache_top_window(&self, cache_ttl: Option<Duration>) -> Duration {
        match cache_ttl.or(self.default_prompt_cache_ttl) {
            None => self.top_min_window.min(self.top_max_window),
            Some(ttl) => ttl
                .saturating_sub(self.cache_margin)
                .clamp(self.top_min_window, self.top_max_window),
        }
    }
}

/// Condition that satisfies a [`WaitTool`] invocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitTarget {
    /// Wake when any watched job completes OR a watched service reaches `Ready`.
    #[default]
    Any,
    /// Wake only when a watched job or service reaches a terminal state.
    Completion,
    /// Wake when a watched service reaches `Ready` (or terminates before becoming ready).
    Ready,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitInput {
    #[serde(default)]
    job_ids: Vec<String>,
    #[serde(default)]
    wait_for: WaitTarget,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    prompt_cache_ttl_ms: Option<u64>,
}

impl WaitInput {
    fn parse(arguments: &serde_json::Value) -> Result<Self, SdkError> {
        Self::deserialize(arguments)
            .map_err(|err| SdkError::InvalidArgument(format!("invalid wait tool arguments: {err}")))
    }
}

#[derive(Debug, Clone, Copy)]
struct IdleStreak {
    ended_at: Instant,
    consecutive_idle_waits: u32,
}

/// Slot 3 tool allowing agents to wait for background shell jobs and named services.
#[derive(Debug, Clone)]
pub struct WaitTool {
    jobs: Arc<ShellJobController>,
    config: WaitToolConfig,
    streaks: Arc<Mutex<BTreeMap<SessionId, IdleStreak>>>,
}

impl WaitTool {
    /// Create a [`WaitTool`] backed by `jobs` with default prompt-cache-aware settings.
    pub fn new(jobs: Arc<ShellJobController>) -> Self {
        Self::with_config(jobs, WaitToolConfig::default())
    }

    /// Create a [`WaitTool`] backed by `jobs` and explicit [`WaitToolConfig`].
    pub fn with_config(jobs: Arc<ShellJobController>, config: WaitToolConfig) -> Self {
        Self {
            jobs,
            config,
            streaks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Borrow the underlying [`ShellJobController`].
    pub fn job_controller(&self) -> &Arc<ShellJobController> {
        &self.jobs
    }

    /// Borrow this tool's configuration.
    pub fn config(&self) -> &WaitToolConfig {
        &self.config
    }

    fn compute_window(
        &self,
        session_id: SessionId,
        explicit_timeout_ms: Option<u64>,
        cache_ttl_ms: Option<u64>,
    ) -> (Duration, Duration, u32) {
        let cache_ttl = cache_ttl_ms.map(Duration::from_millis);
        let top_window = self.config.prompt_cache_top_window(cache_ttl);

        let now = Instant::now();
        let streak_count = {
            let guard = lock_streaks(&self.streaks);
            guard.get(&session_id).map_or(0, |streak| {
                if now.saturating_duration_since(streak.ended_at) <= self.config.ladder_reset_after
                {
                    streak.consecutive_idle_waits
                } else {
                    0
                }
            })
        };

        let policy_window = match self.config.timeout_mode {
            WaitTimeoutMode::Fixed(dur) => dur.min(self.config.top_max_window),
            WaitTimeoutMode::Ladder => {
                if streak_count == 0 {
                    self.config.short_window.min(top_window)
                } else {
                    top_window
                }
            }
        };

        let effective = match explicit_timeout_ms {
            Some(ms) => Duration::from_millis(ms)
                .clamp(Duration::from_millis(1), top_window)
                .min(self.config.top_max_window),
            None => policy_window,
        };
        (effective, top_window, streak_count)
    }

    fn record_idle_timeout(&self, session_id: SessionId) -> u32 {
        let now = Instant::now();
        let mut guard = lock_streaks(&self.streaks);
        if !guard.contains_key(&session_id) && guard.len() >= MAX_TRACKED_SESSIONS {
            if let Some(oldest) = guard.keys().next().copied() {
                guard.remove(&oldest);
            }
        }
        let next = match guard.get(&session_id) {
            Some(prev)
                if now.saturating_duration_since(prev.ended_at)
                    <= self.config.ladder_reset_after =>
            {
                prev.consecutive_idle_waits.saturating_add(1)
            }
            _ => 1,
        };
        guard.insert(
            session_id,
            IdleStreak {
                ended_at: now,
                consecutive_idle_waits: next,
            },
        );
        next
    }

    fn clear_idle_streak(&self, session_id: SessionId) {
        lock_streaks(&self.streaks).remove(&session_id);
    }

    fn collect_watched(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_ids: &[String],
    ) -> Vec<ShellJobSnapshot> {
        if job_ids.is_empty() {
            return self.jobs.list_jobs_for(session_id, branch_id);
        }
        job_ids
            .iter()
            .filter_map(|id| self.jobs.get_job_for(session_id, branch_id, id))
            .collect()
    }
}

fn satisfies_target(snap: &ShellJobSnapshot, target: WaitTarget) -> bool {
    match target {
        WaitTarget::Completion => snap.status.is_terminal(),
        WaitTarget::Ready => {
            matches!(snap.readiness, ServiceReadinessStatus::Ready { .. })
                || snap.status.is_terminal()
        }
        WaitTarget::Any => {
            snap.status.is_terminal()
                || matches!(snap.readiness, ServiceReadinessStatus::Ready { .. })
        }
    }
}

#[async_trait]
impl Tool for WaitTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: WAIT_TOOL_ID.to_owned(),
            description: "Wait for background shell jobs or named services to complete or become ready, using prompt-cache-aware bounded timeout windows."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "job_ids": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional list of specific background job or service IDs to watch. Omit to watch all jobs/services started in this session."
                    },
                    "wait_for": {
                        "type": "string",
                        "enum": ["any", "completion", "ready"],
                        "description": "Event to wait for: `any` (completion or service readiness), `completion` (terminal exit), or `ready` (service readiness probe)."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": WAIT_TOP_MAX_MS,
                        "description": "Optional upper bound on wait duration in milliseconds, clamped to the active prompt-cache-aware ceiling."
                    },
                    "prompt_cache_ttl_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional active prompt-cache lifetime in milliseconds used to bound idle wakeups before cache expiry."
                    }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "wait cancelled before execution".to_owned(),
            ));
        }

        let input = WaitInput::parse(&invocation.arguments_json)?;
        if input.timeout_ms == Some(0) {
            return Err(SdkError::InvalidArgument(
                "timeout_ms must be >= 1".to_owned(),
            ));
        }

        // Validate explicit job IDs belong to this (session_id, branch_id).
        if !input.job_ids.is_empty() {
            for id in &input.job_ids {
                if self
                    .jobs
                    .get_job_for(invocation.session_id, invocation.branch_id, id)
                    .is_none()
                {
                    return Err(SdkError::NotFound(format!(
                        "background job or service `{id}` not found for this session"
                    )));
                }
            }
        }

        let (window, top_window, _prior_streak) = self.compute_window(
            invocation.session_id,
            input.timeout_ms,
            input.prompt_cache_ttl_ms,
        );
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + window;
        let mut change_rx = self.jobs.subscribe_changes();
        let mut progress_ticker =
            tokio::time::interval(self.config.progress_interval.max(Duration::from_millis(50)));
        progress_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Quick check before blocking.
        let initial_watched =
            self.collect_watched(invocation.session_id, invocation.branch_id, &input.job_ids);
        if initial_watched.is_empty() {
            self.clear_idle_streak(invocation.session_id);
            return Ok(build_wait_output(
                &[],
                input.wait_for,
                started.elapsed(),
                window,
                top_window,
                false,
                0,
            ));
        }
        let has_active_pending = initial_watched
            .iter()
            .any(|snap| !satisfies_target(snap, input.wait_for));
        let already_matched = initial_watched
            .iter()
            .any(|snap| satisfies_target(snap, input.wait_for));

        if already_matched || !has_active_pending {
            self.clear_idle_streak(invocation.session_id);
            return Ok(build_wait_output(
                &initial_watched,
                input.wait_for,
                started.elapsed(),
                window,
                top_window,
                false,
                0,
            ));
        }

        let mut timed_out = false;
        let mut first_settled_at: Option<tokio::time::Instant> = None;

        loop {
            let watched =
                self.collect_watched(invocation.session_id, invocation.branch_id, &input.job_ids);
            let any_matched = watched
                .iter()
                .any(|snap| satisfies_target(snap, input.wait_for));
            let any_still_pending = watched
                .iter()
                .any(|snap| !satisfies_target(snap, input.wait_for));

            if any_matched && !any_still_pending {
                break;
            }
            if any_matched && first_settled_at.is_none() {
                let settle_end =
                    (tokio::time::Instant::now() + self.config.settle_window).min(deadline);
                first_settled_at = Some(settle_end);
            }

            let next_wakeup = first_settled_at.map_or(deadline, |settle| settle.min(deadline));

            tokio::select! {
                biased;

                () = ctx.cancel.cancelled() => {
                    return Err(SdkError::Cancelled("wait cancelled while blocking".to_owned()));
                }
                () = tokio::time::sleep_until(next_wakeup) => {
                    if first_settled_at.is_none() {
                        timed_out = true;
                    }
                    break;
                }
                changed = change_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                _ = progress_ticker.tick() => {
                    let active = watched.iter().filter(|snap| snap.status.is_active()).count();
                    ctx.progress
                        .emit(
                            format!(
                                "waiting on {active} active background job(s) ({}ms elapsed)",
                                started.elapsed().as_millis()
                            ),
                            None,
                            None,
                        )
                        .await?;
                }
            }
        }

        let final_watched =
            self.collect_watched(invocation.session_id, invocation.branch_id, &input.job_ids);
        let idle_streak = if timed_out {
            self.record_idle_timeout(invocation.session_id)
        } else {
            self.clear_idle_streak(invocation.session_id);
            0
        };

        Ok(build_wait_output(
            &final_watched,
            input.wait_for,
            started.elapsed(),
            window,
            top_window,
            timed_out,
            idle_streak,
        ))
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
fn build_wait_output(
    watched: &[ShellJobSnapshot],
    target: WaitTarget,
    elapsed: Duration,
    window: Duration,
    top_window: Duration,
    timed_out: bool,
    idle_streak: u32,
) -> ToolOutput {
    let mut settled: Vec<&ShellJobSnapshot> = Vec::new();
    let mut ready: Vec<&ShellJobSnapshot> = Vec::new();
    let mut running: Vec<&ShellJobSnapshot> = Vec::new();
    let mut artifacts: Vec<ToolArtifact> = Vec::new();

    for snap in watched {
        if let Some(artifact) = &snap.artifact {
            artifacts.push(artifact.clone());
        }
        if snap.status.is_terminal() {
            settled.push(snap);
        } else if matches!(snap.readiness, ServiceReadinessStatus::Ready { .. }) {
            ready.push(snap);
        } else {
            running.push(snap);
        }
    }

    let mut rendered = String::new();
    if watched.is_empty() {
        rendered.push_str("No background jobs or services are currently tracked for this session.");
    } else {
        if !settled.is_empty() {
            let _ = writeln!(rendered, "Settled jobs ({}):", settled.len());
            for snap in &settled {
                let _ = writeln!(
                    rendered,
                    "- {} [{:?}] streams={}{}",
                    snap.job_id,
                    snap.status,
                    snap.streams_uri,
                    snap.artifact_uri
                        .as_deref()
                        .map_or(String::new(), |uri| format!(" artifact={uri}"))
                );
                if !snap.output_preview.is_empty() {
                    let _ = writeln!(rendered, "  output: {}", snap.output_preview.trim_end());
                }
            }
        }
        if !ready.is_empty() {
            let _ = writeln!(rendered, "Ready services ({}):", ready.len());
            for snap in &ready {
                let _ = writeln!(
                    rendered,
                    "- {} [{:?}] streams={}",
                    snap.job_id, snap.readiness, snap.streams_uri
                );
            }
        }
        if !running.is_empty() {
            let _ = writeln!(rendered, "Still running ({}):", running.len());
            for snap in &running {
                let _ = writeln!(
                    rendered,
                    "- {} [{:?}] streams={}",
                    snap.job_id, snap.status, snap.streams_uri
                );
            }
        }
        if timed_out {
            let _ = write!(
                rendered,
                "[wait window elapsed after {}ms with no new completion; call `wait` again to continue watching]",
                window.as_millis()
            );
        }
    }

    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
    let prompt_cache_top_ms = u64::try_from(top_window.as_millis()).unwrap_or(u64::MAX);

    let details_json = serde_json::json!({
        "wait_for": target,
        "timed_out": timed_out,
        "elapsed_ms": elapsed_ms,
        "window_ms": window_ms,
        "prompt_cache_top_ms": prompt_cache_top_ms,
        "idle_streak": idle_streak,
        "settled": settled,
        "ready": ready,
        "running": running,
    });

    ToolOutput {
        content_blocks: vec![ContentBlock::Text {
            text: rendered.trim_end().to_owned(),
        }],
        details_json,
        is_error: false,
        artifacts,
    }
}

fn lock_streaks(
    mutex: &Mutex<BTreeMap<SessionId, IdleStreak>>,
) -> MutexGuard<'_, BTreeMap<SessionId, IdleStreak>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_cache_top_window_respects_margin_floor_and_ceiling() {
        let cfg = WaitToolConfig::default();
        // No known cache TTL -> stays inside standard 5m cache at 4m.
        assert_eq!(
            cfg.prompt_cache_top_window(None),
            Duration::from_millis(WAIT_TOP_MIN_MS)
        );
        // 5m TTL minus 1m margin -> 4m.
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_mins(5))),
            Duration::from_mins(4)
        );
        // 15m TTL minus 1m margin -> 14m.
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_mins(15))),
            Duration::from_mins(14)
        );
        // 2h TTL capped at 30m hard ceiling.
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_hours(2))),
            Duration::from_millis(WAIT_TOP_MAX_MS)
        );
    }

    #[test]
    fn wait_ladder_escalates_from_short_window_to_cache_aware_top_window() {
        let jobs = Arc::new(ShellJobController::default());
        let tool = WaitTool::new(jobs);
        let session = SessionId::initial();

        let (first, top, streak) = tool.compute_window(session, None, Some(15 * 60_000));
        assert_eq!(first, Duration::from_millis(WAIT_SHORT_MS));
        assert_eq!(top, Duration::from_mins(14));
        assert_eq!(streak, 0);

        let recorded = tool.record_idle_timeout(session);
        assert_eq!(recorded, 1);

        let (second, _, streak_after) = tool.compute_window(session, None, Some(15 * 60_000));
        assert_eq!(second, Duration::from_mins(14));
        assert_eq!(streak_after, 1);
    }
}
