//! `WaitTool` (`oms_sdk::Tool`) allowing agents to wait on background shell job completion or
//! named service readiness, inspect live/finished job output, or cancel background jobs/services.
//!
//! - Uses a prompt-cache-aware timeout ladder (`WAIT_SHORT_MS = 5s` first wake ->
//!   `WAIT_TOP_MIN_MS = 4m` up to `WAIT_TOP_MAX_MS = 30m`, staying `WAIT_CACHE_MARGIN_MS = 60s`
//!   inside the active prompt cache TTL; clamped below 60 seconds via [`WaitToolConfig::for_rpc`]
//!   when hosted over stdio RPC).
//! - Tracks per-`(SessionId, BranchId)` monotonic controller event cursors so `wait` without
//!   `job_ids` blocks for newly settled/ready jobs instead of spinning on already-reported ones,
//!   and reports each completed result once.
//! - Supports `action: "cancel"` to stop background jobs/services and `action: "read_output"` to
//!   read bounded pages from a job's captured `stdout`, `stderr`, or `combined` stream.

mod output;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BranchId, ContentBlock, MountMode, SchedulingClass, SessionId,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};

use self::output::{WaitOutputSummary, build_wait_output};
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

/// Upper bound on any single blocking wait window when hosted over stdio RPC (45 seconds, staying
/// safely under `oms-wire`'s 60-second default invocation deadline).
pub const RPC_WAIT_MAX_WINDOW_MS: u64 = 45_000;

/// Gap since the last idle wait after which the ladder resets to [`WAIT_SHORT_MS`] (60 seconds).
pub const WAIT_LADDER_RESET_MS: u64 = 60_000;

/// Brief coalescing window after a watched job settles (1.5 seconds).
pub const WAIT_SETTLE_WINDOW_MS: u64 = 1_500;

/// Default number of lines returned by `action: "read_output"`.
const DEFAULT_READ_OUTPUT_LINES: usize = 200;

/// Hard cap on lines returned by a single `action: "read_output"` call (`CS-37`).
const MAX_READ_OUTPUT_LINES: usize = 1_000;

/// Maximum per-session idle streaks and event cursors tracked in memory (`CS-37`).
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
    /// Return a [`WaitToolConfig`] bounded below the 60-second `oms-wire` RPC invocation deadline.
    pub fn for_rpc() -> Self {
        Self::default().clamped_for_rpc()
    }

    /// Clamp wait windows of this config so no blocking wait exceeds [`RPC_WAIT_MAX_WINDOW_MS`].
    pub fn clamped_for_rpc(mut self) -> Self {
        let cap = Duration::from_millis(RPC_WAIT_MAX_WINDOW_MS);
        self.top_max_window = self.top_max_window.min(cap);
        self.top_min_window = self.top_min_window.min(self.top_max_window);
        self.short_window = self.short_window.min(self.top_max_window);
        self
    }

    /// Compute the prompt-cache-aware top window for `cache_ttl`.
    ///
    /// Without a known cache TTL, returns [`Self::top_min_window`] (capped by `top_max_window`).
    /// With a longer TTL, stretches to `(ttl - cache_margin).clamp(top_min_window, top_max_window)`.
    pub fn prompt_cache_top_window(&self, cache_ttl: Option<Duration>) -> Duration {
        let min_win = self.top_min_window.min(self.top_max_window);
        match cache_ttl.or(self.default_prompt_cache_ttl) {
            None => min_win,
            Some(ttl) => ttl
                .saturating_sub(self.cache_margin)
                .clamp(min_win, self.top_max_window),
        }
    }
}

/// Condition that satisfies a [`WaitTool`] wait invocation.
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

/// Operation performed by [`WaitTool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitAction {
    /// Wait for background job completion or service readiness (default).
    #[default]
    Wait,
    /// Cancel the named background jobs/services (or all active jobs in this branch if omitted).
    Cancel,
    /// Read bounded output lines from one background job or service stream.
    ReadOutput,
}

/// Output stream selector for `action: "read_output"`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WaitStreamSelector {
    Stdout,
    Stderr,
    #[default]
    Combined,
}

impl WaitStreamSelector {
    const fn stream_id(self) -> u32 {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
            Self::Combined => 2,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Combined => "combined",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitInput {
    #[serde(default)]
    action: WaitAction,
    #[serde(default)]
    job_ids: Vec<String>,
    #[serde(default)]
    wait_for: WaitTarget,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    prompt_cache_ttl_ms: Option<u64>,
    #[serde(default)]
    stream: WaitStreamSelector,
    #[serde(default)]
    from_line: Option<u64>,
    #[serde(default)]
    max_lines: Option<usize>,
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

/// Slot 3 tool allowing agents to wait for, inspect, and cancel background shell jobs/services.
#[derive(Debug, Clone)]
pub struct WaitTool {
    jobs: Arc<ShellJobController>,
    config: WaitToolConfig,
    streaks: Arc<Mutex<BTreeMap<SessionId, IdleStreak>>>,
    event_cursors: Arc<Mutex<BTreeMap<(SessionId, BranchId), u64>>>,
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
            event_cursors: Arc::new(Mutex::new(BTreeMap::new())),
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

    fn last_reported_seq(&self, session_id: SessionId, branch_id: BranchId) -> u64 {
        lock_cursors(&self.event_cursors)
            .get(&(session_id, branch_id))
            .copied()
            .unwrap_or(0)
    }

    fn advance_reported_seq(&self, session_id: SessionId, branch_id: BranchId, max_seq: u64) {
        if max_seq == 0 {
            return;
        }
        let mut guard = lock_cursors(&self.event_cursors);
        let key = (session_id, branch_id);
        if !guard.contains_key(&key) && guard.len() >= MAX_TRACKED_SESSIONS {
            if let Some(oldest) = guard.keys().next().copied() {
                guard.remove(&oldest);
            }
        }
        let entry = guard.entry(key).or_insert(0);
        if max_seq > *entry {
            *entry = max_seq;
        }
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

    fn execute_cancel(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        job_ids: &[String],
    ) -> Result<ToolOutput, SdkError> {
        let mut cancelled_ids = Vec::new();
        let mut already_terminal_ids = Vec::new();
        if job_ids.is_empty() {
            let active_before = self.jobs.list_jobs_for(session_id, branch_id);
            let count = self.jobs.terminate_branch(session_id, branch_id);
            for snap in active_before {
                if snap.status.is_active() {
                    cancelled_ids.push(snap.job_id);
                }
            }
            let text = if count == 0 {
                "No active background jobs or services to cancel.".to_owned()
            } else {
                format!(
                    "Signalled cancellation for {count} background job(s): {}",
                    cancelled_ids.join(", ")
                )
            };
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: serde_json::json!({
                    "action": "cancel",
                    "cancelled_count": count,
                    "cancelled_job_ids": cancelled_ids,
                    "already_terminal_job_ids": already_terminal_ids,
                }),
                is_error: false,
                artifacts: Vec::new(),
            });
        }

        for id in job_ids {
            if self.jobs.cancel_job_for(session_id, branch_id, id)? {
                cancelled_ids.push(id.clone());
            } else {
                already_terminal_ids.push(id.clone());
            }
        }
        let text = format!(
            "Cancelled {} job(s) ({}); {} already terminal ({}).",
            cancelled_ids.len(),
            if cancelled_ids.is_empty() {
                "none".to_owned()
            } else {
                cancelled_ids.join(", ")
            },
            already_terminal_ids.len(),
            if already_terminal_ids.is_empty() {
                "none".to_owned()
            } else {
                already_terminal_ids.join(", ")
            }
        );
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json: serde_json::json!({
                "action": "cancel",
                "cancelled_count": cancelled_ids.len(),
                "cancelled_job_ids": cancelled_ids,
                "already_terminal_job_ids": already_terminal_ids,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
    }

    fn execute_read_output(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
        input: &WaitInput,
    ) -> Result<ToolOutput, SdkError> {
        let [job_id] = input.job_ids.as_slice() else {
            return Err(SdkError::InvalidArgument(
                "`action: \"read_output\"` requires exactly one ID in `job_ids`".to_owned(),
            ));
        };
        let snapshot = self
            .jobs
            .get_job_for(session_id, branch_id, job_id)
            .ok_or_else(|| {
                SdkError::NotFound(format!(
                    "background job or service `{job_id}` not found for this session"
                ))
            })?;
        let streams = self
            .jobs
            .streams_for(session_id, branch_id, job_id)
            .ok_or_else(|| {
                SdkError::NotFound(format!(
                    "streams for background job `{job_id}` not found for this session"
                ))
            })?;
        let max_lines = input
            .max_lines
            .unwrap_or(DEFAULT_READ_OUTPUT_LINES)
            .clamp(1, MAX_READ_OUTPUT_LINES);
        let page = match input.from_line {
            Some(from_line) => {
                streams.read_lines(input.stream.stream_id(), from_line.max(1), max_lines)
            }
            None => streams.read_tail_lines(input.stream.stream_id(), max_lines),
        }
        .ok_or_else(|| {
            SdkError::NotFound(format!(
                "stream `{}` not found for background job `{job_id}`",
                input.stream.as_str()
            ))
        })?;
        let mut rendered = format!(
            "Job `{}` [{:?}] stream={} lines={}-{} of {}",
            snapshot.job_id,
            snapshot.status,
            input.stream.as_str(),
            page.from_line,
            page.from_line
                .saturating_add(page.lines.len() as u64)
                .saturating_sub(1),
            page.total_lines
        );
        if page.binary {
            rendered.push_str("\n[binary output omitted]");
        } else if !page.lines.is_empty() {
            rendered.push('\n');
            rendered.push_str(&page.lines.join("\n"));
        }
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: rendered }],
            details_json: serde_json::json!({
                "action": "read_output",
                "job_id": snapshot.job_id,
                "status": snapshot.status,
                "stream": input.stream.as_str(),
                "page": page,
            }),
            is_error: false,
            artifacts: Vec::new(),
        })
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

/// Whether `snap` counts as a match for this `wait` call.
///
/// When `explicit_ids` is `false` (watching all session/branch jobs), only jobs whose
/// `last_event_seq > cursor` count as newly matched so already-reported finished jobs and already-
/// ready services do not cause `wait` to spin immediately.
fn matches_wait(
    snap: &ShellJobSnapshot,
    target: WaitTarget,
    explicit_ids: bool,
    cursor: u64,
) -> bool {
    if !satisfies_target(snap, target) {
        return false;
    }
    explicit_ids || snap.last_event_seq > cursor
}

/// Whether `snap` is still waiting to reach `target`.
fn is_pending_for_target(snap: &ShellJobSnapshot, target: WaitTarget) -> bool {
    !satisfies_target(snap, target)
}

#[async_trait]
impl Tool for WaitTool {
    fn descriptor(&self) -> ToolDescriptor {
        let max_timeout_ms =
            u64::try_from(self.config.top_max_window.as_millis()).unwrap_or(WAIT_TOP_MAX_MS);
        ToolDescriptor {
            tool_id: WAIT_TOOL_ID.to_owned(),
            description: "Wait for background shell jobs or named services to complete or become ready, inspect their captured output (`action: \"read_output\"`), or cancel them (`action: \"cancel\"`)."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["wait", "cancel", "read_output"],
                        "description": "Operation to perform: `wait` (default), `cancel` (stop named or all active branch jobs), or `read_output` (read bounded lines from one job's stream)."
                    },
                    "job_ids": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional list of background job or service IDs. Omit with `wait` to watch all jobs/services in this session/branch, omit with `cancel` to cancel all active jobs, or pass exactly one ID with `read_output`."
                    },
                    "wait_for": {
                        "type": "string",
                        "enum": ["any", "completion", "ready"],
                        "description": "Event to wait for (`action: \"wait\"`): `any` (completion or service readiness), `completion` (terminal exit), or `ready` (service readiness probe)."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": max_timeout_ms,
                        "description": "Optional upper bound on wait duration in milliseconds, clamped to the active ceiling."
                    },
                    "prompt_cache_ttl_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional active prompt-cache lifetime in milliseconds used to bound idle wakeups before cache expiry."
                    },
                    "stream": {
                        "type": "string",
                        "enum": ["combined", "stdout", "stderr"],
                        "description": "Stream to read with `action: \"read_output\"` (default `combined`)."
                    },
                    "from_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-indexed starting line for `action: \"read_output\"` (omitted returns the tail)."
                    },
                    "max_lines": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_READ_OUTPUT_LINES,
                        "description": "Maximum lines to return for `action: \"read_output\"` (default 200, max 1000)."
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
        match input.action {
            WaitAction::Cancel => {
                return self.execute_cancel(
                    invocation.session_id,
                    invocation.branch_id,
                    &input.job_ids,
                );
            }
            WaitAction::ReadOutput => {
                return self.execute_read_output(
                    invocation.session_id,
                    invocation.branch_id,
                    &input,
                );
            }
            WaitAction::Wait => {}
        }

        if input.timeout_ms == Some(0) {
            return Err(SdkError::InvalidArgument(
                "timeout_ms must be >= 1".to_owned(),
            ));
        }

        let explicit_ids = !input.job_ids.is_empty();
        if explicit_ids {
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

        let cursor = self.last_reported_seq(invocation.session_id, invocation.branch_id);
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
                WaitOutputSummary {
                    target: input.wait_for,
                    explicit_ids,
                    cursor,
                    elapsed: started.elapsed(),
                    window,
                    top_window,
                    timed_out: false,
                    idle_streak: 0,
                },
            ));
        }

        let has_active_pending = initial_watched
            .iter()
            .any(|snap| is_pending_for_target(snap, input.wait_for));
        let already_matched = initial_watched
            .iter()
            .any(|snap| matches_wait(snap, input.wait_for, explicit_ids, cursor));

        if already_matched || !has_active_pending {
            self.clear_idle_streak(invocation.session_id);
            let max_seq =
                max_reported_event_seq(&initial_watched, input.wait_for, explicit_ids, cursor);
            self.advance_reported_seq(invocation.session_id, invocation.branch_id, max_seq);
            return Ok(build_wait_output(
                &initial_watched,
                WaitOutputSummary {
                    target: input.wait_for,
                    explicit_ids,
                    cursor,
                    elapsed: started.elapsed(),
                    window,
                    top_window,
                    timed_out: false,
                    idle_streak: 0,
                },
            ));
        }

        let mut timed_out = false;
        let mut first_settled_at: Option<tokio::time::Instant> = None;

        loop {
            let watched =
                self.collect_watched(invocation.session_id, invocation.branch_id, &input.job_ids);
            let any_matched = watched
                .iter()
                .any(|snap| matches_wait(snap, input.wait_for, explicit_ids, cursor));
            let any_still_pending = watched
                .iter()
                .any(|snap| is_pending_for_target(snap, input.wait_for));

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
        let max_seq = max_reported_event_seq(&final_watched, input.wait_for, explicit_ids, cursor);
        self.advance_reported_seq(invocation.session_id, invocation.branch_id, max_seq);

        let idle_streak = if timed_out {
            self.record_idle_timeout(invocation.session_id)
        } else {
            self.clear_idle_streak(invocation.session_id);
            0
        };

        Ok(build_wait_output(
            &final_watched,
            WaitOutputSummary {
                target: input.wait_for,
                explicit_ids,
                cursor,
                elapsed: started.elapsed(),
                window,
                top_window,
                timed_out,
                idle_streak,
            },
        ))
    }
}

fn max_reported_event_seq(
    watched: &[ShellJobSnapshot],
    target: WaitTarget,
    explicit_ids: bool,
    cursor: u64,
) -> u64 {
    watched
        .iter()
        .filter(|snap| matches_wait(snap, target, explicit_ids, cursor))
        .map(|snap| snap.last_event_seq)
        .max()
        .unwrap_or(0)
}

fn lock_streaks(
    mutex: &Mutex<BTreeMap<SessionId, IdleStreak>>,
) -> MutexGuard<'_, BTreeMap<SessionId, IdleStreak>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock_cursors(
    mutex: &Mutex<BTreeMap<(SessionId, BranchId), u64>>,
) -> MutexGuard<'_, BTreeMap<(SessionId, BranchId), u64>> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_cache_top_window_respects_margin_floor_and_ceiling() {
        let cfg = WaitToolConfig::default();
        assert_eq!(
            cfg.prompt_cache_top_window(None),
            Duration::from_millis(WAIT_TOP_MIN_MS)
        );
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_mins(5))),
            Duration::from_mins(4)
        );
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_mins(15))),
            Duration::from_mins(14)
        );
        assert_eq!(
            cfg.prompt_cache_top_window(Some(Duration::from_hours(2))),
            Duration::from_millis(WAIT_TOP_MAX_MS)
        );
    }

    #[test]
    fn rpc_wait_config_clamps_windows_below_sixty_seconds() {
        let cfg = WaitToolConfig::for_rpc();
        assert_eq!(
            cfg.top_max_window,
            Duration::from_millis(RPC_WAIT_MAX_WINDOW_MS)
        );
        assert!(cfg.prompt_cache_top_window(None) < Duration::from_secs(60));
        assert!(
            cfg.prompt_cache_top_window(Some(Duration::from_hours(1))) < Duration::from_secs(60)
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
