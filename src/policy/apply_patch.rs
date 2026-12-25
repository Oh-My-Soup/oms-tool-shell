//! Detection of Codex-style `apply_patch` heredoc and quoted shell invocations.
//!
//! Recognizes `apply_patch <<'EOF' ... EOF`, `apply_patch <<-EOF ... EOF`, `apply_patch '...'`,
//! and `apply_patch "..."` so hosts or tool callers can route patch payloads to a dedicated
//! structured patch applier instead of executing raw shell text. An `apply_patch` anywhere else in
//! the command, as in `cd repo && apply_patch ...`, is found too, but its payload is not extracted.

use std::ops::ControlFlow;

use serde::{Deserialize, Serialize};

use super::{
    command_walk::{StageFilter, WalkOptions, walk_simple_commands},
    host_system::HostSystem,
    risk::AnalysisAccumulator,
};

/// Maximum nesting depth inspected while looking for `apply_patch` (`CS-37`).
const MAX_APPLY_PATCH_WALK_DEPTH: usize = 6;

/// How [`ShellTool`](crate::ShellTool) handles a detected `apply_patch` shell command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPatchPolicy {
    /// Do not block; still record detection metadata when present.
    #[default]
    Allow,
    /// Refuse execution and return a structured advisory directing the caller to the patch tool.
    InterceptAdvisory,
    /// Refuse all `apply_patch` shell invocations before spawn.
    Reject,
}

/// Classification result of [`detect_apply_patch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplyPatchDetection {
    /// Command does not invoke `apply_patch`.
    NotApplyPatch,
    /// Command invokes `apply_patch` with an extractable literal patch payload.
    Patch { payload: String },
    /// Command invokes `apply_patch` in an unsupported or non-literal form.
    OtherInvocation,
}

impl ApplyPatchDetection {
    /// Borrow the extracted patch payload when [`Self::Patch`] matched.
    pub fn payload(&self) -> Option<&str> {
        match self {
            Self::Patch { payload } => Some(payload.as_str()),
            Self::NotApplyPatch | Self::OtherInvocation => None,
        }
    }

    /// Returns `true` if the command invokes `apply_patch` in any form.
    pub const fn is_apply_patch(&self) -> bool {
        !matches!(self, Self::NotApplyPatch)
    }
}

/// Detect and extract the patch payload from a Codex-style `apply_patch` shell invocation.
pub fn detect_apply_patch(command: &str) -> ApplyPatchDetection {
    let arguments = command
        .trim_start()
        .strip_prefix("apply_patch")
        .filter(|rest| rest.starts_with(|ch: char| ch.is_whitespace() || ch == '<'));
    let Some(arguments) = arguments else {
        return if runs_apply_patch(command) {
            ApplyPatchDetection::OtherInvocation
        } else {
            ApplyPatchDetection::NotApplyPatch
        };
    };

    let rest = arguments.trim_start_matches([' ', '\t']);
    if let Some(payload) = parse_heredoc_patch(rest) {
        return ApplyPatchDetection::Patch { payload };
    }
    if let Some(payload) = parse_single_quoted_patch(rest) {
        return ApplyPatchDetection::Patch { payload };
    }
    if let Some(payload) = parse_double_quoted_patch(rest) {
        return ApplyPatchDetection::Patch { payload };
    }
    ApplyPatchDetection::OtherInvocation
}

fn runs_apply_patch(command: &str) -> bool {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let options = WalkOptions {
        max_depth: MAX_APPLY_PATCH_WALK_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: true,
        descend_alias_bodies: true,
        unwrap_launchers: true,
    };
    let mut is_found = false;
    let _ = walk_simple_commands(command, options, &mut acc, |cmd| {
        if cmd.program_name().as_deref() != Some("apply_patch") {
            return ControlFlow::Continue(());
        }
        is_found = true;
        ControlFlow::Break(())
    });
    is_found
}

fn parse_heredoc_patch(rest: &str) -> Option<String> {
    let after_op = rest.strip_prefix("<<")?;
    let strips_tabs = after_op.starts_with('-');
    let after_dash = after_op.strip_prefix('-').unwrap_or(after_op);
    let after_ws = after_dash.trim_start_matches([' ', '\t']);

    let (first_line, body_and_end) = after_ws.split_once('\n')?;
    let first_line = first_line.strip_suffix('\r').unwrap_or(first_line);
    let delim_spec = first_line.trim_end_matches([' ', '\t']);
    let delimiter = parse_heredoc_delimiter(delim_spec)?;
    let is_expanded = delimiter == delim_spec;

    let mut body: Vec<&str> = Vec::new();
    let mut lines = body_and_end.split('\n');
    loop {
        let line = lines.next()?;
        let line = if strips_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        if line.strip_suffix('\r').unwrap_or(line) == delimiter {
            break;
        }
        body.push(line);
    }

    // The shell runs what follows after the first line with the delimiter.
    if lines.any(|line| !line.trim().is_empty()) {
        return None;
    }

    let body = body.join("\n");
    if is_expanded && body.contains(['$', '`', '\\']) {
        return None;
    }
    Some(body.strip_suffix('\r').unwrap_or(&body).to_owned())
}

fn parse_heredoc_delimiter(spec: &str) -> Option<&str> {
    let inner = if let Some(quoted) = spec
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        quoted
    } else if let Some(quoted) = spec
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        quoted
    } else {
        spec
    };
    let mut chars = inner.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')) {
        return None;
    }
    Some(inner)
}

fn parse_single_quoted_patch(rest: &str) -> Option<String> {
    let trimmed = rest.trim_end();
    let inner = trimmed
        .strip_prefix('\'')
        .and_then(|tail| tail.strip_suffix('\''))?;
    if inner.contains('\'') {
        return None;
    }
    Some(inner.to_owned())
}

fn parse_double_quoted_patch(rest: &str) -> Option<String> {
    let trimmed = rest.trim_end();
    let inner = trimmed.strip_prefix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                // Closing quote must be the final character of the trimmed string.
                return chars.next().is_none().then_some(out);
            }
            // The shell replaces the expansion, so the text is not the patch.
            '$' | '`' => return None,
            '\\' => {
                let next = chars.next()?;
                match next {
                    '\\' | '"' | '$' | '`' => out.push(next),
                    '\n' => {}
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            }
            other => out.push(other),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_heredoc_single_and_double_quoted_apply_patch_payloads() {
        let heredoc =
            "apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: a.txt\n*** End Patch\nEOF\n";
        assert_eq!(
            detect_apply_patch(heredoc),
            ApplyPatchDetection::Patch {
                payload: "*** Begin Patch\n*** Update File: a.txt\n*** End Patch".to_owned(),
            }
        );

        let indented = "apply_patch <<-PATCH\nhello\n\tPATCH";
        assert_eq!(
            detect_apply_patch(indented),
            ApplyPatchDetection::Patch {
                payload: "hello".to_owned(),
            }
        );

        let single = "apply_patch '*** Begin Patch\n*** End Patch'";
        assert_eq!(
            detect_apply_patch(single),
            ApplyPatchDetection::Patch {
                payload: "*** Begin Patch\n*** End Patch".to_owned(),
            }
        );

        let double = r#"apply_patch "line \"1\" \$HOME""#;
        assert_eq!(
            detect_apply_patch(double),
            ApplyPatchDetection::Patch {
                payload: r#"line "1" $HOME"#.to_owned(),
            }
        );

        assert_eq!(
            detect_apply_patch("apply_patch < file.patch"),
            ApplyPatchDetection::OtherInvocation
        );
        assert_eq!(
            detect_apply_patch("git status"),
            ApplyPatchDetection::NotApplyPatch
        );
    }
}
