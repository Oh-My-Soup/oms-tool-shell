//! Detection of Codex-style `apply_patch` heredoc and quoted shell invocations.
//!
//! Mirrors `bash-apply-patch.ts`: recognizes `apply_patch <<'EOF' ... EOF`,
//! `apply_patch <<-EOF ... EOF`, `apply_patch '...'`, and `apply_patch "..."` so hosts or
//! tool callers can route patch payloads to a dedicated structured patch applier instead of
//! executing raw shell text.

use serde::{Deserialize, Serialize};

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
    let trimmed_start = command.trim_start();
    let Some(after_cmd) = trimmed_start.strip_prefix("apply_patch") else {
        return ApplyPatchDetection::NotApplyPatch;
    };
    if let Some(first) = after_cmd.chars().next() {
        if !first.is_whitespace() && first != '<' {
            return ApplyPatchDetection::NotApplyPatch;
        }
    }

    let rest = after_cmd.trim_start_matches([' ', '\t']);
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

fn parse_heredoc_patch(rest: &str) -> Option<String> {
    let after_op = rest.strip_prefix("<<")?;
    let after_dash = after_op.strip_prefix('-').unwrap_or(after_op);
    let after_ws = after_dash.trim_start_matches([' ', '\t']);

    let (first_line, body_and_end) = after_ws.split_once('\n')?;
    let first_line = first_line.strip_suffix('\r').unwrap_or(first_line);
    let delim_spec = first_line.trim_end_matches([' ', '\t']);
    let delimiter = parse_heredoc_delimiter(delim_spec)?;

    let body_trimmed = body_and_end.trim_end_matches(|ch: char| ch.is_whitespace());
    // Locate the closing delimiter on its own final line.
    let (body, last_line) = body_trimmed.rsplit_once('\n')?;
    let last_line_clean = last_line
        .strip_suffix('\r')
        .unwrap_or(last_line)
        .trim_matches([' ', '\t']);
    if last_line_clean != delimiter {
        return None;
    }
    let body_clean = body.strip_suffix('\r').unwrap_or(body);
    Some(body_clean.to_owned())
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
