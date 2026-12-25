//! Clone-first rewrite and suggestion hook for `git worktree add` commands.
//!
//! Recognizes flat, non-piped, expansion-free
//! `git [-C <dir>] worktree add [-b|-B <branch>] [-d|--detach] [-q|--quiet] [--] <path> [<ref>]`
//! segments and rewrites or suggests the equivalent clone-first helper invocation.

use serde::{Deserialize, Serialize};

use super::{
    host_system::HostSystem, risk::AnalysisAccumulator, structure_scan::scan_shell_structure,
    tokenizer::tokenize_stage,
};

/// Behavior of [`WorktreeRewritePolicy`] when a supported `git worktree add` is detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeRewriteMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Leave the command unchanged and attach a clone-first rewrite suggestion notice.
    Suggest,
    /// Automatically rewrite supported `git worktree add` segments to the configured helper.
    Rewrite,
}

/// Configurable clone-first rewrite policy for `git worktree add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeRewritePolicy {
    #[serde(default)]
    pub mode: WorktreeRewriteMode,
    /// Command prefix replacing `git` for clone-first worktree creation (default: `["oms"]`).
    #[serde(default = "default_clone_command")]
    pub clone_command: Vec<String>,
}

fn default_clone_command() -> Vec<String> {
    vec!["oms".to_owned()]
}

impl Default for WorktreeRewritePolicy {
    fn default() -> Self {
        Self {
            mode: WorktreeRewriteMode::Off,
            clone_command: default_clone_command(),
        }
    }
}

impl WorktreeRewritePolicy {
    /// Disabled policy.
    pub fn off() -> Self {
        Self::default()
    }

    /// Suggest clone-first rewrites without mutating the command.
    pub fn suggesting(clone_command: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            mode: WorktreeRewriteMode::Suggest,
            clone_command: clone_command.into_iter().map(Into::into).collect(),
        }
    }

    /// Rewrite supported `git worktree add` commands automatically.
    pub fn rewriting(clone_command: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            mode: WorktreeRewriteMode::Rewrite,
            clone_command: clone_command.into_iter().map(Into::into).collect(),
        }
    }

    /// Evaluate `command` according to this policy.
    pub fn apply(&self, command: &str) -> WorktreeRewriteOutcome {
        if self.mode == WorktreeRewriteMode::Off || self.clone_command.is_empty() {
            return WorktreeRewriteOutcome::unchanged(command);
        }
        let outcome = rewrite_git_worktree_add(command, &self.clone_command);
        if !outcome.changed {
            return outcome;
        }
        match self.mode {
            WorktreeRewriteMode::Off => WorktreeRewriteOutcome::unchanged(command),
            WorktreeRewriteMode::Suggest => WorktreeRewriteOutcome {
                effective_command: command.to_owned(),
                rewritten_command: outcome.rewritten_command.clone(),
                changed: true,
                suggestion: Some(format!(
                    "Clone-first worktree creation is recommended: `{}`",
                    outcome.rewritten_command
                )),
            },
            WorktreeRewriteMode::Rewrite => WorktreeRewriteOutcome {
                effective_command: outcome.rewritten_command.clone(),
                rewritten_command: outcome.rewritten_command.clone(),
                changed: true,
                suggestion: Some(format!(
                    "Rewrote `git worktree add` to clone-first helper: `{}`",
                    outcome.rewritten_command
                )),
            },
        }
    }
}

/// Outcome of evaluating or rewriting a command for `git worktree add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeRewriteOutcome {
    /// Command that should be executed (equals original in `Suggest`/`Off` modes).
    pub effective_command: String,
    /// Rewritten command text (equals original when unchanged).
    pub rewritten_command: String,
    /// `true` if at least one `git worktree add` segment matched.
    pub changed: bool,
    /// Optional advisory or rewrite notice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

impl WorktreeRewriteOutcome {
    fn unchanged(command: &str) -> Self {
        Self {
            effective_command: command.to_owned(),
            rewritten_command: command.to_owned(),
            changed: false,
            suggestion: None,
        }
    }
}

/// Rewrite supported `git worktree add` segments in `command` to invoke `clone_command`.
///
/// Unsupported flags, piped stages, or segments containing shell expansion metacharacters are
/// left untouched.
pub fn rewrite_git_worktree_add(command: &str, clone_command: &[String]) -> WorktreeRewriteOutcome {
    if clone_command.is_empty() {
        return WorktreeRewriteOutcome::unchanged(command);
    }

    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let scan = scan_shell_structure(command, &mut acc);
    if scan.pipelines.is_empty()
        || scan.has_command_substitution
        || scan.has_output_redirection
        || scan.has_unclear_end
        || scan.pipelines.iter().any(|pipe| pipe.len() > 1)
    {
        return WorktreeRewriteOutcome::unchanged(command);
    }

    let mut cursor = 0usize;
    let mut rebuilt = String::with_capacity(command.len());
    let mut any_changed = false;

    for pipeline in &scan.pipelines {
        let Some(stage) = pipeline.first() else {
            continue;
        };
        let segment_text = stage.text.trim();
        if segment_text.is_empty() {
            continue;
        }
        let Some(tail) = command.get(cursor..) else {
            return WorktreeRewriteOutcome::unchanged(command);
        };
        // The text can also be in a comment before the command.
        let segment_start = skip_separators(tail);
        if !segment_start.starts_with(segment_text) {
            return WorktreeRewriteOutcome::unchanged(command);
        }
        let abs_start = command.len().saturating_sub(segment_start.len());
        if let Some(prefix) = command.get(cursor..abs_start) {
            rebuilt.push_str(prefix);
        }
        if let Some(rewritten) = rewrite_single_segment(stage, segment_text, clone_command) {
            rebuilt.push_str(&rewritten);
            any_changed = true;
        } else {
            rebuilt.push_str(segment_text);
        }
        cursor = abs_start.saturating_add(segment_text.len());
    }

    if let Some(rest) = command.get(cursor..) {
        rebuilt.push_str(rest);
    }

    if !any_changed {
        return WorktreeRewriteOutcome::unchanged(command);
    }

    WorktreeRewriteOutcome {
        effective_command: rebuilt.clone(),
        rewritten_command: rebuilt,
        changed: true,
        suggestion: None,
    }
}

/// The text behind the operators, blanks and comments between two commands.
fn skip_separators(text: &str) -> &str {
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', ';', '&', '|']);
        if !rest.starts_with('#') {
            return rest;
        }
        rest = rest
            .find('\n')
            .and_then(|end| rest.get(end..))
            .unwrap_or("");
    }
}

fn has_shell_expansion_meta(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            '$' | '`' | '~' | '*' | '?' | '[' | ']' | '{' | '}' | '<' | '>'
        )
    })
}

fn rewrite_single_segment(
    stage: &super::structure_scan::PipelineStage,
    raw_text: &str,
    clone_command: &[String],
) -> Option<String> {
    if has_shell_expansion_meta(raw_text) {
        return None;
    }
    let tokenized = tokenize_stage(stage);
    // A `)` at the end closes a group that began before this command.
    if tokenized.ends_with_paren
        || tokenized.has_here_document
        || !tokenized.here_strings.is_empty()
        || !tokenized.output_files.is_empty()
        || tokenized.tokens.len() < 4
    {
        return None;
    }

    let tokens: Vec<&str> = tokenized
        .tokens
        .iter()
        .map(|tok| tok.text.as_str())
        .collect();
    if tokens.first().copied() != Some("git") {
        return None;
    }

    let mut idx = 1usize;
    let mut cwd_arg: Option<&str> = None;
    if tokens.get(idx).copied() == Some("-C") {
        cwd_arg = Some(*tokens.get(idx.saturating_add(1))?);
        idx = idx.saturating_add(2);
    }

    if tokens.get(idx).copied() != Some("worktree")
        || tokens.get(idx.saturating_add(1)).copied() != Some("add")
    {
        return None;
    }
    idx = idx.saturating_add(2);

    let mut branch_opt: Option<(&str, &str)> = None;
    let mut detach = false;
    let mut quiet = false;
    let mut flags_ended = false;
    let mut positionals: Vec<&str> = Vec::new();

    while let Some(&tok) = tokens.get(idx) {
        idx = idx.saturating_add(1);
        if flags_ended || !tok.starts_with('-') {
            positionals.push(tok);
            continue;
        }
        match tok {
            "--" => flags_ended = true,
            "-b" | "-B" => {
                if branch_opt.is_some() {
                    return None;
                }
                let branch_name = *tokens.get(idx)?;
                idx = idx.saturating_add(1);
                branch_opt = Some((tok, branch_name));
            }
            "--detach" | "-d" => detach = true,
            "-q" | "--quiet" => quiet = true,
            _ => return None,
        }
    }

    if positionals.is_empty() || positionals.len() > 2 {
        return None;
    }

    let mut argv: Vec<String> = clone_command.to_vec();
    argv.push("worktree".to_owned());
    argv.push("add".to_owned());
    if let Some(dir) = cwd_arg {
        argv.push("-C".to_owned());
        argv.push(dir.to_owned());
    }
    if let Some((flag, name)) = branch_opt {
        argv.push(flag.to_owned());
        argv.push(name.to_owned());
    }
    if detach {
        argv.push("--detach".to_owned());
    }
    if quiet {
        argv.push("-q".to_owned());
    }
    argv.push("--".to_owned());
    for pos in positionals {
        argv.push(pos.to_owned());
    }

    Some(
        argv.iter()
            .map(|word| shell_quote(word))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn shell_quote(value: &str) -> String {
    let bare_safe = !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'_' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b',' | b'-'
                )
        });
    if bare_safe {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_supported_git_worktree_add_and_leaves_unsupported_forms_untouched() {
        let helper = vec!["oms".to_owned()];
        let basic = rewrite_git_worktree_add("git worktree add ../wt-feat -b feat/x main", &helper);
        assert!(basic.changed);
        assert_eq!(
            basic.rewritten_command,
            "oms worktree add -b feat/x -- ../wt-feat main"
        );

        let with_dir = rewrite_git_worktree_add(
            "git -C repo worktree add --detach -q '../wt space'",
            &helper,
        );
        assert!(with_dir.changed);
        assert_eq!(
            with_dir.rewritten_command,
            "oms worktree add -C repo --detach -q -- '../wt space'"
        );

        // Expansion characters or unsupported flags stay untouched.
        let expanded = rewrite_git_worktree_add("git worktree add $TARGET", &helper);
        assert!(!expanded.changed);
        assert_eq!(expanded.effective_command, "git worktree add $TARGET");

        let unsupported_flag = rewrite_git_worktree_add("git worktree add --orphan ../wt", &helper);
        assert!(!unsupported_flag.changed);
    }
}
