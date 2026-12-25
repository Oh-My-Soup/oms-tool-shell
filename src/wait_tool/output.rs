//! Output formatting helpers for [`super::WaitTool`].

use std::{fmt::Write as _, time::Duration};

use oms_contracts::{ContentBlock, ToolArtifact, ToolOutput};

use super::WaitTarget;
use crate::jobs::{ServiceReadinessStatus, ShellJobSnapshot};

/// Summary parameters describing one completed wait pass.
#[derive(Clone, Copy)]
pub(super) struct WaitOutputSummary {
    pub(super) target: WaitTarget,
    pub(super) explicit_ids: bool,
    pub(super) cursor: u64,
    pub(super) elapsed: Duration,
    pub(super) window: Duration,
    pub(super) top_window: Duration,
    pub(super) timed_out: bool,
    pub(super) idle_streak: u32,
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
pub(super) fn build_wait_output(
    watched: &[ShellJobSnapshot],
    meta: WaitOutputSummary,
) -> ToolOutput {
    let mut settled: Vec<&ShellJobSnapshot> = Vec::new();
    let mut ready: Vec<&ShellJobSnapshot> = Vec::new();
    let mut running: Vec<&ShellJobSnapshot> = Vec::new();
    let mut artifacts: Vec<ToolArtifact> = Vec::new();
    let mut already_reported_count = 0usize;

    for snap in watched {
        if snap.status.is_terminal() {
            if meta.explicit_ids || snap.last_event_seq > meta.cursor {
                if let Some(artifact) = &snap.artifact {
                    artifacts.push(artifact.clone());
                }
                settled.push(snap);
            } else {
                already_reported_count = already_reported_count.saturating_add(1);
            }
        } else if matches!(snap.readiness, ServiceReadinessStatus::Ready { .. }) {
            if meta.explicit_ids || snap.last_event_seq > meta.cursor {
                if let Some(artifact) = &snap.artifact {
                    artifacts.push(artifact.clone());
                }
                ready.push(snap);
            } else {
                already_reported_count = already_reported_count.saturating_add(1);
            }
        } else {
            running.push(snap);
        }
    }

    let mut rendered = String::new();
    if watched.is_empty() {
        rendered.push_str("No background jobs or services are currently tracked for this session.");
    } else if settled.is_empty() && ready.is_empty() && running.is_empty() {
        let _ = write!(
            rendered,
            "All {already_reported_count} tracked background job(s)/service(s) have already been reported."
        );
    } else {
        if !settled.is_empty() {
            let _ = writeln!(rendered, "Settled jobs ({}):", settled.len());
            for snap in &settled {
                let _ = writeln!(
                    rendered,
                    "- {} [{:?}]{}",
                    snap.job_id,
                    snap.status,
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
                let _ = writeln!(rendered, "- {} [{:?}]", snap.job_id, snap.readiness);
            }
        }
        if !running.is_empty() {
            let _ = writeln!(rendered, "Still running ({}):", running.len());
            for snap in &running {
                let _ = writeln!(rendered, "- {} [{:?}]", snap.job_id, snap.status);
            }
        }
        if meta.timed_out {
            let _ = write!(
                rendered,
                "[wait window elapsed after {}ms with no new completion; call `wait` again to continue watching or `wait` with `action: \"cancel\"` to stop a job]",
                meta.window.as_millis()
            );
        }
    }

    let elapsed_ms = u64::try_from(meta.elapsed.as_millis()).unwrap_or(u64::MAX);
    let window_ms = u64::try_from(meta.window.as_millis()).unwrap_or(u64::MAX);
    let prompt_cache_top_ms = u64::try_from(meta.top_window.as_millis()).unwrap_or(u64::MAX);

    let details_json = serde_json::json!({
        "action": "wait",
        "wait_for": meta.target,
        "timed_out": meta.timed_out,
        "elapsed_ms": elapsed_ms,
        "window_ms": window_ms,
        "prompt_cache_top_ms": prompt_cache_top_ms,
        "idle_streak": meta.idle_streak,
        "already_reported_count": already_reported_count,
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
