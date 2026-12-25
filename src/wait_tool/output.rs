//! Bounded output formatting helpers for [`super::WaitTool`].
//!
//! Each job's output text appears at most once in the returned [`ToolOutput`] (in the text content
//! block, never duplicated into `details_json`) and the combined inline output across all jobs in
//! one `wait` response is strictly bounded well below `oms-wire`'s 1 MiB RPC frame cap (`CS-37`).
//! Jobs whose output does not fit are still listed with their ID and status so the caller can
//! inspect them via `wait` (`action: "read_output"`).

use std::{fmt::Write as _, path::PathBuf, time::Duration};

use oms_contracts::{ContentBlock, ToolArtifact, ToolOutput};
use serde::Serialize;

use super::WaitTarget;
use crate::{
    jobs::{JobKind, JobStatus, ServiceReadinessStatus, ShellJobSnapshot, WaitJobState},
    output_sink::{truncate_head_utf8, truncate_tail_utf8},
    pipe_streams::PipeStreamPage,
};

/// Maximum total UTF-8 bytes of inline job output included across all jobs in one `wait` response.
///
/// Kept well below `oms_wire::WireLimits::default().max_frame_bytes` (1 MiB) so multi-job waits
/// never overflow the RPC frame limit (`CS-37`).
const MAX_WAIT_TOTAL_OUTPUT_BYTES: usize = 128 * 1024;

/// Maximum UTF-8 bytes of each job's `command` string serialized into `details_json`.
const MAX_WAIT_COMMAND_PREVIEW_BYTES: usize = 512;

/// Maximum UTF-8 bytes of the lines in one `read_output` response, which holds them twice.
const MAX_PAGE_BYTES: usize = 128 * 1024;

/// Which lines stay when a page is too large.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PageEnd {
    First,
    Last,
}

/// Shorten `page` to [`MAX_PAGE_BYTES`]. Returns whether something was left out. One line always
/// stays, cut if it is too long, so that a caller who reads on from the next line gets ahead.
pub(super) fn bound_page(page: &mut PipeStreamPage, keep: PageEnd) -> bool {
    let sizes = page.lines.iter().map(|line| line.len().saturating_add(1));
    let fitting = match keep {
        PageEnd::First => count_fitting(sizes),
        PageEnd::Last => count_fitting(sizes.rev()),
    };
    if fitting == page.lines.len() {
        return false;
    }

    let kept = fitting.max(1);
    match keep {
        PageEnd::First => page.lines.truncate(kept),
        PageEnd::Last => {
            let dropped = page.lines.len().saturating_sub(kept);
            page.lines.drain(..dropped);
            page.from_line = page.from_line.saturating_add(dropped as u64);
        }
    }

    if fitting == 0 {
        for line in &mut page.lines {
            *line = match keep {
                PageEnd::First => truncate_head_utf8(line, MAX_PAGE_BYTES).to_owned(),
                PageEnd::Last => truncate_tail_utf8(line, MAX_PAGE_BYTES).to_owned(),
            };
        }
    }
    true
}

/// How many of the leading `sizes` together stay within [`MAX_PAGE_BYTES`].
fn count_fitting(sizes: impl Iterator<Item = usize>) -> usize {
    let mut total = 0usize;
    sizes
        .take_while(|size| {
            total = total.saturating_add(*size);
            total <= MAX_PAGE_BYTES
        })
        .count()
}

/// Summary parameters describing one completed wait pass.
#[derive(Clone, Copy)]
pub(super) struct WaitOutputSummary {
    pub(super) target: WaitTarget,
    pub(super) explicit_ids: bool,
    pub(super) elapsed: Duration,
    pub(super) window: Duration,
    pub(super) top_window: Duration,
    pub(super) timed_out: bool,
    pub(super) idle_streak: u32,
}

/// Compact per-job metadata serialized into `details_json` without duplicating job output text.
#[derive(Serialize)]
struct WaitJobEntry<'a> {
    job_id: &'a str,
    kind: &'a JobKind,
    command: String,
    cwd: &'a PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    status: &'a JobStatus,
    readiness: &'a ServiceReadinessStatus,
    streams_uri: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_uri: Option<&'a str>,
    started_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ended_at_ms: Option<u64>,
    output_bytes: usize,
    output_truncated: bool,
    output_omitted: bool,
    output_incomplete: bool,
}

impl<'a> WaitJobEntry<'a> {
    fn from_snapshot(snap: &'a ShellJobSnapshot, output_omitted: bool) -> Self {
        let command = if snap.command.len() > MAX_WAIT_COMMAND_PREVIEW_BYTES {
            format!(
                "{}...",
                truncate_head_utf8(&snap.command, MAX_WAIT_COMMAND_PREVIEW_BYTES)
            )
        } else {
            snap.command.clone()
        };
        let output_truncated = snap
            .output_summary
            .as_ref()
            .is_some_and(|summary| summary.truncated);
        Self {
            job_id: &snap.job_id,
            kind: &snap.kind,
            command,
            cwd: &snap.cwd,
            pid: snap.pid,
            status: &snap.status,
            readiness: &snap.readiness,
            streams_uri: &snap.streams_uri,
            artifact_uri: snap.artifact_uri.as_deref(),
            started_at_ms: snap.started_at_ms,
            ended_at_ms: snap.ended_at_ms,
            output_bytes: snap.output_preview.len(),
            output_truncated,
            output_omitted,
            output_incomplete: snap.output_incomplete,
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
pub(super) fn build_wait_output(
    watched: &[WaitJobState],
    meta: WaitOutputSummary,
) -> (ToolOutput, Vec<(String, u64, u64)>) {
    let mut settled: Vec<&WaitJobState> = Vec::new();
    let mut ready: Vec<&WaitJobState> = Vec::new();
    let mut running: Vec<&WaitJobState> = Vec::new();
    let mut artifacts: Vec<ToolArtifact> = Vec::new();
    let mut reported_events: Vec<(String, u64, u64)> = Vec::new();
    let mut already_reported_count = 0usize;

    for state in watched {
        let snap = &state.snapshot;
        if snap.status.is_terminal() {
            if meta.explicit_ids || state.unreported {
                if let Some(artifact) = &snap.artifact {
                    artifacts.push(artifact.clone());
                }
                if snap.last_event_seq > 0 {
                    reported_events.push((
                        snap.job_id.clone(),
                        state.instance_id,
                        snap.last_event_seq,
                    ));
                }
                settled.push(state);
            } else {
                already_reported_count = already_reported_count.saturating_add(1);
            }
        } else if meta.target != WaitTarget::Completion
            && matches!(snap.readiness, ServiceReadinessStatus::Ready { .. })
        {
            if meta.explicit_ids || state.unreported {
                if let Some(artifact) = &snap.artifact {
                    artifacts.push(artifact.clone());
                }
                if snap.last_event_seq > 0 {
                    reported_events.push((
                        snap.job_id.clone(),
                        state.instance_id,
                        snap.last_event_seq,
                    ));
                }
                ready.push(state);
            } else {
                already_reported_count = already_reported_count.saturating_add(1);
            }
        } else {
            running.push(state);
        }
    }

    let mut remaining_output_bytes = MAX_WAIT_TOTAL_OUTPUT_BYTES;
    let mut settled_entries: Vec<WaitJobEntry<'_>> = Vec::with_capacity(settled.len());
    let mut ready_entries: Vec<WaitJobEntry<'_>> = Vec::with_capacity(ready.len());
    let running_entries: Vec<WaitJobEntry<'_>> = running
        .iter()
        .map(|state| WaitJobEntry::from_snapshot(&state.snapshot, false))
        .collect();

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
            for state in &settled {
                let snap = &state.snapshot;
                let _ = writeln!(
                    rendered,
                    "- {} [{:?}]{}",
                    snap.job_id,
                    snap.status,
                    snap.artifact_uri
                        .as_deref()
                        .map_or(String::new(), |uri| format!(" artifact={uri}"))
                );
                let omitted = append_bounded_job_output(
                    &mut rendered,
                    &snap.job_id,
                    &snap.output_preview,
                    &mut remaining_output_bytes,
                );
                if snap.output_incomplete {
                    rendered.push_str(
                        "  [output may be incomplete: a background process was still running]\n",
                    );
                }
                settled_entries.push(WaitJobEntry::from_snapshot(snap, omitted));
            }
        }
        if !ready.is_empty() {
            let _ = writeln!(rendered, "Ready services ({}):", ready.len());
            for state in &ready {
                let snap = &state.snapshot;
                let _ = writeln!(rendered, "- {} [{:?}]", snap.job_id, snap.readiness);
                let omitted = append_bounded_job_output(
                    &mut rendered,
                    &snap.job_id,
                    &snap.output_preview,
                    &mut remaining_output_bytes,
                );
                ready_entries.push(WaitJobEntry::from_snapshot(snap, omitted));
            }
        }
        if !running.is_empty() {
            let _ = writeln!(rendered, "Still running ({}):", running.len());
            for state in &running {
                let snap = &state.snapshot;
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
        "settled": settled_entries,
        "ready": ready_entries,
        "running": running_entries,
    });

    (
        ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: rendered.trim_end().to_owned(),
            }],
            details_json,
            is_error: false,
            artifacts,
        },
        reported_events,
    )
}

fn append_bounded_job_output(
    rendered: &mut String,
    job_id: &str,
    output_preview: &str,
    remaining_budget: &mut usize,
) -> bool {
    let trimmed = output_preview.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() <= *remaining_budget {
        rendered.push_str("  output: ");
        rendered.push_str(trimmed);
        rendered.push('\n');
        *remaining_budget = remaining_budget.saturating_sub(trimmed.len());
        return false;
    }
    rendered.push_str("  output: [omitted (");
    rendered.push_str(&trimmed.len().to_string());
    rendered.push_str(
        " bytes) due to wait response size limit; call `wait` with `action: \"read_output\"` and `job_ids: [\"",
    );
    rendered.push_str(job_id);
    rendered.push_str("\"]]\n");
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(lines: Vec<String>) -> PipeStreamPage {
        PipeStreamPage {
            stream_id: 0,
            uri: String::new(),
            first_kept_line: 1,
            from_line: 5,
            total_lines: 4 + lines.len() as u64,
            lines,
            dropped_prefix_bytes: 0,
            binary: false,
            open: false,
        }
    }

    #[test]
    fn a_line_longer_than_a_page_is_cut_and_still_shown() {
        let long = format!("start{}end", "x".repeat(MAX_PAGE_BYTES));
        for (keep, shown, from_line) in [(PageEnd::First, "start", 5), (PageEnd::Last, "end", 6)] {
            let mut page = page(vec![long.clone(), long.clone()]);
            assert!(bound_page(&mut page, keep));
            assert_eq!(page.lines.len(), 1);
            assert_eq!(page.lines[0].len(), MAX_PAGE_BYTES);
            assert!(page.lines[0].contains(shown));
            assert_eq!(page.from_line, from_line);
        }
    }

    #[test]
    fn a_page_that_fits_is_left_alone() {
        let mut small = page(vec!["a".to_owned(), String::new()]);
        let before = small.clone();
        assert!(!bound_page(&mut small, PageEnd::Last));
        assert_eq!(small, before);
    }
}
