//! Structured `ToolOutput` builders for classic, streaming/spilled, background-promoted,
//! named-service, and interactive PTY shell executions.

use std::{fmt::Write as _, path::Path};

use oms_confinement::{CaptureEnd, CapturedOutput};
use oms_contracts::{ContentBlock, ToolArtifact, ToolOutput};
use oms_sdk::sanitize_terminal_text;

use super::checks::CallAuthority;
use crate::{
    jobs::{ShellJobSnapshot, StreamingProcessOutcome},
    output_sink::truncate_head_utf8,
    policy::{
        ApplyPatchDetection, BashPatternDecision, ShellCommandAnalysis, WorktreeRewriteOutcome,
    },
    pty::PtyRunOutcome,
    session::StateUpdateReport,
};

/// Longest text in `details_json`, as JSON. The output is in the text block in full, up to
/// [`super::MAX_OUTPUT_BYTES_CAP`]. The details repeat it several times, and all of it together
/// must fit into one RPC frame of 1 MiB.
const MAX_DETAIL_TEXT_BYTES: usize = 64 * 1024;

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is reported as its own result field"
)]
pub(super) struct ProcessOutcome {
    pub(super) exit_code: Option<i32>,
    pub(super) timed_out: bool,
    pub(super) cancelled: bool,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) stdout_bytes: u64,
    pub(super) stderr_bytes: u64,
    pub(super) truncated: bool,
    /// A background process still held the output open when collection stopped.
    pub(super) output_incomplete: bool,
}

/// Optional additive metadata gathered during policy checks, session state capture, and direnv.
#[derive(Default)]
pub(super) struct ExtraOutputContext {
    pub(super) advisories: Vec<String>,
    pub(super) pattern_decision: Option<BashPatternDecision>,
    pub(super) apply_patch: Option<ApplyPatchDetection>,
    pub(super) worktree_rewrite: Option<WorktreeRewriteOutcome>,
    pub(super) session_report: Option<StateUpdateReport>,
    pub(super) direnv_source: Option<String>,
}

/// The kept part of a stream without a character that the output limit cut in two.
pub(super) fn without_cut_character(kept: &[u8], seen_bytes: u64) -> &[u8] {
    let is_cut = u64::try_from(kept.len()).is_ok_and(|kept| kept < seen_bytes);
    let rest = kept
        .utf8_chunks()
        .last()
        .map_or(&[][..], |chunk| chunk.invalid());
    let is_unfinished = str::from_utf8(rest).is_err_and(|error| error.error_len().is_none());
    if is_cut && is_unfinished {
        kept.strip_suffix(rest).unwrap_or(kept)
    } else {
        kept
    }
}

/// Remove terminal control sequences from program output. A carriage return that redraws a line,
/// as in a progress display, becomes a line break so that the texts stay apart.
pub(super) fn plain_text(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    if text.contains('\r') {
        sanitize_terminal_text(&text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        sanitize_terminal_text(&text)
    }
}

/// Texts in the output of a failed command that can come from the limits of the sandbox.
const SANDBOX_ERROR_TEXTS: &[&str] = &[
    "Permission denied",
    "permission denied",
    "Operation not permitted",
    "EACCES",
    "EPERM",
    "Could not resolve",
    "Couldn't resolve",
    "name resolution",
    "ENOTFOUND",
    "EAI_AGAIN",
];

fn sandbox_hint(
    exit_code: Option<i32>,
    timed_out: bool,
    stdout: &str,
    stderr: &str,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    automatic_approval: bool,
) -> Option<String> {
    let CallAuthority::Sandboxed { network } = authority else {
        return None;
    };
    let failed = exit_code != Some(0) && !timed_out;
    let may_be_sandbox = (analysis.network_program.is_some() && !network)
        || SANDBOX_ERROR_TEXTS
            .iter()
            .any(|text| stderr.contains(text) || stdout.contains(text));
    if !failed || !may_be_sandbox {
        return None;
    }
    let no_network = if network { "" } else { "it has no network, " };
    let advice = match (network, automatic_approval) {
        (false, false) => {
            " If the command needs more, set \"network\": true or \"unsandboxed\": true."
        }
        (false, true) => " If the command needs the network, set \"network\": true.",
        (true, false) => " If the command needs more, set \"unsandboxed\": true.",
        (true, true) => "",
    };
    Some(format!(
        "[the sandbox may have caused this error: {no_network}only the workspace and TMPDIR are writable, and other files of the user are hidden.{advice}]"
    ))
}

pub(super) fn finalize_outcome(
    captured: &CapturedOutput,
    max_output_bytes: usize,
) -> ProcessOutcome {
    let (exit_code, timed_out, cancelled, output_incomplete) = match captured.end {
        CaptureEnd::Exited {
            status,
            output_incomplete,
        } => (status.code(), false, false, output_incomplete),
        CaptureEnd::TimedOut => (None, true, false, false),
        CaptureEnd::Cancelled => (None, false, true, false),
    };
    let mut stdout = plain_text(without_cut_character(
        &captured.stdout,
        captured.stdout_seen_bytes,
    ));
    let mut stderr = plain_text(without_cut_character(
        &captured.stderr,
        captured.stderr_seen_bytes,
    ));
    // Bytes that are not UTF-8 become longer as text.
    let cut_stdout = cut_text(&mut stdout, max_output_bytes);
    let cut_stderr = cut_text(&mut stderr, max_output_bytes.saturating_sub(stdout.len()));
    ProcessOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout,
        stderr,
        stdout_bytes: captured.stdout_seen_bytes,
        stderr_bytes: captured.stderr_seen_bytes,
        truncated: captured.truncated || cut_stdout || cut_stderr,
        output_incomplete,
    }
}

fn cut_text(text: &mut String, max_bytes: usize) -> bool {
    let kept = truncate_head_utf8(text, max_bytes).len();
    let is_cut = kept < text.len();
    text.truncate(kept);
    is_cut
}

/// Cut every text in `value` to [`MAX_DETAIL_TEXT_BYTES`]. Returns whether one was longer.
fn shorten_texts(value: &mut serde_json::Value) -> bool {
    let mut is_shortened = false;
    match value {
        serde_json::Value::String(text) => is_shortened = shorten_text(text),
        serde_json::Value::Array(items) => {
            for item in items {
                is_shortened |= shorten_texts(item);
            }
        }
        serde_json::Value::Object(fields) => {
            for field in fields.values_mut() {
                is_shortened |= shorten_texts(field);
            }
        }
        _ => {}
    }
    is_shortened
}

fn shorten_text(text: &mut String) -> bool {
    let mut json_bytes = 0usize;
    let cut = text.char_indices().find_map(|(position, ch)| {
        let size = match ch {
            '"' | '\\' | '\n' | '\t' => 2,
            _ if ch.is_ascii_control() => 6,
            _ => ch.len_utf8(),
        };
        json_bytes = json_bytes.saturating_add(size);
        (json_bytes > MAX_DETAIL_TEXT_BYTES).then_some(position)
    });
    let Some(position) = cut else {
        return false;
    };

    text.truncate(position);
    true
}

/// Add what the checks and the session found, and keep the details small enough to send.
fn complete_details(details: &mut serde_json::Value, extra: &ExtraOutputContext) {
    append_extra_details(details, extra);
    if shorten_texts(details) {
        if let Some(fields) = details.as_object_mut() {
            fields.insert("details_shortened".to_owned(), true.into());
        }
    }
}

fn append_extra_details(details: &mut serde_json::Value, extra: &ExtraOutputContext) {
    let Some(map) = details.as_object_mut() else {
        return;
    };
    if !extra.advisories.is_empty() {
        map.insert("advisories".to_owned(), serde_json::json!(extra.advisories));
    }
    if let Some(decision) = &extra.pattern_decision {
        map.insert("pattern_decision".to_owned(), serde_json::json!(decision));
    }
    if let Some(patch) = &extra.apply_patch {
        if patch.is_apply_patch() {
            map.insert("apply_patch".to_owned(), serde_json::json!(patch));
        }
    }
    if let Some(rewrite) = &extra.worktree_rewrite {
        if rewrite.changed {
            map.insert("worktree_rewrite".to_owned(), serde_json::json!(rewrite));
        }
    }
    if let Some(report) = &extra.session_report {
        map.insert("session_state".to_owned(), serde_json::json!(report));
    }
    if let Some(source) = &extra.direnv_source {
        map.insert("direnv_source".to_owned(), serde_json::json!(source));
    }
}

fn append_advisory_lines(rendered: &mut String, extra: &ExtraOutputContext) {
    for note in &extra.advisories {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(note);
    }
    if let Some(report) = &extra.session_report {
        if report.cwd_escape_refused {
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str(
                "[cwd confined to workspace root; refused out-of-workspace directory transition]",
            );
        }
        if !report.omitted_aliases.is_empty() {
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str("[session replay limit omitted aliases: ");
            rendered.push_str(&report.omitted_aliases.join(", "));
            rendered.push(']');
        }
        if !report.omitted_functions.is_empty() {
            if !rendered.is_empty() && !rendered.ends_with('\n') {
                rendered.push('\n');
            }
            rendered.push_str("[session replay limit omitted functions: ");
            rendered.push_str(&report.omitted_functions.join(", "));
            rendered.push(']');
        }
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "assembles the complete structured ToolOutput for classic executions"
)]
pub(super) fn build_classic_output(
    outcome: &ProcessOutcome,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    cwd: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
    automatic_approval: bool,
    extra: &ExtraOutputContext,
) -> ToolOutput {
    let mut rendered = String::new();
    if !outcome.stdout.is_empty() {
        rendered.push_str(&outcome.stdout);
    }
    if !outcome.stderr.is_empty() {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str("[stderr]\n");
        rendered.push_str(&outcome.stderr);
    }
    if outcome.timed_out {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(
            rendered,
            "[command timed out after {timeout_ms}ms and was terminated]"
        );
    }
    if outcome.truncated {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(rendered, "[output truncated to {max_output_bytes} bytes]");
    }
    let is_error = outcome.timed_out || outcome.exit_code != Some(0);
    if rendered.is_empty() && is_error {
        rendered = format!("shell command exited with code {:?}", outcome.exit_code);
    }
    if outcome.output_incomplete {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(match authority {
            CallAuthority::Sandboxed { .. } => {
                "[output may be incomplete: a background process was still running and was stopped]"
            }
            CallAuthority::Unsandboxed => {
                "[output may be incomplete: a background process was still running]"
            }
        });
    }
    if let Some(hint) = sandbox_hint(
        outcome.exit_code,
        outcome.timed_out,
        &outcome.stdout,
        &outcome.stderr,
        analysis,
        authority,
        automatic_approval,
    ) {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(&hint);
    }
    append_advisory_lines(&mut rendered, extra);

    let mut details_json = serde_json::json!({
        "exit_code": outcome.exit_code,
        "timed_out": outcome.timed_out,
        "truncated": outcome.truncated,
        "output_incomplete": outcome.output_incomplete,
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "stdout_bytes": outcome.stdout_bytes,
        "stderr_bytes": outcome.stderr_bytes,
        "max_output_bytes": max_output_bytes,
        "timeout_ms": timeout_ms,
        "cwd": cwd.to_string_lossy(),
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
    });
    complete_details(&mut details_json, extra);

    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error,
        artifacts: Vec::new(),
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "assembles the complete structured ToolOutput for streaming/OutputSink executions"
)]
pub(super) fn build_streaming_output(
    outcome: &StreamingProcessOutcome,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    cwd: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
    automatic_approval: bool,
    extra: &ExtraOutputContext,
) -> ToolOutput {
    let mut rendered = outcome.summary.output.clone();
    if outcome.timed_out {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(
            rendered,
            "[command timed out after {timeout_ms}ms and was terminated]"
        );
    }
    if outcome.summary.truncated {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        if let Some(uri) = &outcome.summary.artifact_uri {
            let _ = write!(
                rendered,
                "[output truncated to {max_output_bytes} bytes; full output spilled to {uri}]"
            );
        } else {
            let _ = write!(rendered, "[output truncated to {max_output_bytes} bytes]");
        }
    }
    let is_error = outcome.timed_out || outcome.exit_code != Some(0);
    if rendered.is_empty() && is_error {
        rendered = format!("shell command exited with code {:?}", outcome.exit_code);
    }
    if outcome.output_incomplete {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(match authority {
            CallAuthority::Sandboxed { .. } => {
                "[output may be incomplete: a background process was still running and was stopped]"
            }
            CallAuthority::Unsandboxed => {
                "[output may be incomplete: a background process was still running]"
            }
        });
    }
    if let Some(hint) = sandbox_hint(
        outcome.exit_code,
        outcome.timed_out,
        &outcome.stdout,
        &outcome.stderr,
        analysis,
        authority,
        automatic_approval,
    ) {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(&hint);
    }
    append_advisory_lines(&mut rendered, extra);

    let mut details_json = serde_json::json!({
        "exit_code": outcome.exit_code,
        "timed_out": outcome.timed_out,
        "truncated": outcome.summary.truncated,
        "output_incomplete": outcome.output_incomplete,
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
        "stdout_bytes": outcome.stdout_bytes,
        "stderr_bytes": outcome.stderr_bytes,
        "max_output_bytes": max_output_bytes,
        "timeout_ms": timeout_ms,
        "cwd": cwd.to_string_lossy(),
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
        "output_summary": outcome.summary,
        "artifact_uri": outcome.summary.artifact_uri,
        "streams_uri": outcome.streams_snapshot.uri,
        "streams": outcome.streams_snapshot,
    });
    complete_details(&mut details_json, extra);

    let artifacts: Vec<ToolArtifact> = outcome.artifact.iter().cloned().collect();
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error,
        artifacts,
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
pub(super) fn build_background_promoted_output(
    snapshot: &ShellJobSnapshot,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    extra: &ExtraOutputContext,
) -> ToolOutput {
    let mut rendered = String::new();
    if !snapshot.output_preview.is_empty() {
        rendered.push_str(&snapshot.output_preview);
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
    }
    let _ = write!(
        rendered,
        "[command promoted to background job `{}`; call `wait` to await completion, read output (`action: \"read_output\"`), or cancel (`action: \"cancel\"`)]",
        snapshot.job_id
    );
    append_advisory_lines(&mut rendered, extra);

    let mut details_json = serde_json::json!({
        "backgrounded": true,
        "job_id": snapshot.job_id,
        "pid": snapshot.pid,
        "status": snapshot.status,
        "streams_uri": snapshot.streams_uri,
        "output_preview": snapshot.output_preview,
        "cwd": snapshot.cwd.to_string_lossy(),
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
    });
    complete_details(&mut details_json, extra);

    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error: false,
        artifacts: Vec::new(),
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
pub(super) fn build_service_started_output(
    snapshot: &ShellJobSnapshot,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    extra: &ExtraOutputContext,
) -> ToolOutput {
    let mut rendered = String::new();
    let _ = write!(
        rendered,
        "Service `{}` status={:?} readiness={:?} (use `wait` to read output or cancel)",
        snapshot.job_id, snapshot.status, snapshot.readiness
    );
    if !snapshot.output_preview.is_empty() {
        rendered.push('\n');
        rendered.push_str(&snapshot.output_preview);
    }
    append_advisory_lines(&mut rendered, extra);

    let is_error = snapshot.status.is_terminal()
        || matches!(
            snapshot.readiness,
            crate::jobs::ServiceReadinessStatus::TimedOut
                | crate::jobs::ServiceReadinessStatus::FailedBeforeReady { .. }
        );

    let mut details_json = serde_json::json!({
        "service": true,
        "service_name": snapshot.job_id,
        "job_id": snapshot.job_id,
        "pid": snapshot.pid,
        "status": snapshot.status,
        "readiness": snapshot.readiness,
        "streams_uri": snapshot.streams_uri,
        "output_preview": snapshot.output_preview,
        "cwd": snapshot.cwd.to_string_lossy(),
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
    });
    complete_details(&mut details_json, extra);

    let artifacts: Vec<ToolArtifact> = snapshot.artifact.iter().cloned().collect();
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error,
        artifacts,
    }
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
pub(super) fn build_pty_output(
    outcome: &PtyRunOutcome,
    analysis: &ShellCommandAnalysis,
    authority: CallAuthority,
    cwd: &Path,
    timeout_ms: u64,
    max_output_bytes: usize,
    extra: &ExtraOutputContext,
) -> ToolOutput {
    let mut rendered = outcome.summary.output.clone();
    if outcome.timed_out {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        let _ = write!(
            rendered,
            "[PTY command timed out after {timeout_ms}ms and was terminated]"
        );
    }
    for notice in &outcome.input_wait_notices {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(notice);
    }
    if outcome.summary.truncated {
        if !rendered.is_empty() && !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        if let Some(uri) = &outcome.summary.artifact_uri {
            let _ = write!(
                rendered,
                "[output truncated to {max_output_bytes} bytes; full output spilled to {uri}]"
            );
        } else {
            let _ = write!(rendered, "[output truncated to {max_output_bytes} bytes]");
        }
    }
    let is_error = outcome.timed_out || outcome.exit_code != Some(0);
    if rendered.is_empty() && is_error {
        rendered = format!("PTY shell command exited with code {:?}", outcome.exit_code);
    }
    append_advisory_lines(&mut rendered, extra);

    let mut details_json = serde_json::json!({
        "pty": true,
        "exit_code": outcome.exit_code,
        "signal": outcome.signal,
        "timed_out": outcome.timed_out,
        "truncated": outcome.summary.truncated,
        "output_incomplete": false,
        "stdout": outcome.summary.output,
        "stderr": "",
        "stdout_bytes": outcome.summary.total_bytes,
        "stderr_bytes": 0,
        "max_output_bytes": max_output_bytes,
        "timeout_ms": timeout_ms,
        "cwd": cwd.to_string_lossy(),
        "sandbox": authority.sandbox().as_str(),
        "network": authority.has_network(),
        "approval_severity": analysis.severity,
        "requires_explicit_prompt": analysis.requires_explicit_prompt,
        "reasons": analysis.reasons,
        "input_wait_detected": outcome.input_wait_detected,
        "input_wait_notices": outcome.input_wait_notices,
        "output_summary": outcome.summary,
        "artifact_uri": outcome.summary.artifact_uri,
    });
    complete_details(&mut details_json, extra);

    let artifacts: Vec<ToolArtifact> = outcome.artifact.iter().cloned().collect();
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: rendered }],
        details_json,
        is_error,
        artifacts,
    }
}
