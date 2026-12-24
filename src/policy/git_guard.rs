//! Configurable Git guard policy protecting against destructive repository operations.
//!
//! Guards commands such as `git push --force`, `git reset --hard`, `git clean -fd`,
//! `git branch -D`, `git stash drop/clear`, and working-tree discards across compound
//! commands, pipelines, launcher wrappers, and nested payloads.

use serde::{Deserialize, Serialize};

use super::{
    host_system::HostSystem,
    inline_code::{
        ShellCodeArg, find_shell_c_payload, has_short_flag, is_long_option, short_flag_cluster,
    },
    launcher::{
        begins_with_named_group, env_split_string, is_grouping_or_shell_prefix_keyword,
        is_posix_shell, skip_launcher_prefix, split_assignment,
    },
    risk::AnalysisAccumulator,
    structure_scan::scan_shell_structure,
    tokenizer::{ParenOperator, tokenize_stage},
};

/// Enforcement level of [`GitGuardPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitGuardMode {
    /// Git guard disabled.
    #[default]
    Off,
    /// Guard destructive operations (`push --force`, `reset --hard`, `clean -f`,
    /// `branch -D`, `stash drop/clear`, `checkout --`/`restore` worktree discards).
    Destructive,
    /// Guard destructive operations plus shared-checkout mutations (`commit --amend`,
    /// `rebase`/`merge`/`pull`/`cherry-pick`/`revert` outside `--continue`/`--abort`,
    /// `stash`, and branch switching).
    StrictSharedCheckout,
}

/// Configurable policy guarding destructive or history-rewriting Git commands.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitGuardPolicy {
    /// Guard enforcement mode.
    #[serde(default)]
    pub mode: GitGuardMode,
    /// When `true`, `git push --force-with-lease` is permitted while bare `--force` / `-f`
    /// and `+refspec` remain blocked. Defaults to `false` (fail closed).
    #[serde(default)]
    pub allow_force_with_lease: bool,
}

impl GitGuardPolicy {
    /// Create a disabled [`GitGuardPolicy`].
    pub const fn off() -> Self {
        Self {
            mode: GitGuardMode::Off,
            allow_force_with_lease: false,
        }
    }

    /// Create a policy guarding destructive git operations.
    pub const fn destructive() -> Self {
        Self {
            mode: GitGuardMode::Destructive,
            allow_force_with_lease: false,
        }
    }

    /// Create a strict policy guarding both destructive and shared-checkout mutating git ops.
    pub const fn strict_shared_checkout() -> Self {
        Self {
            mode: GitGuardMode::StrictSharedCheckout,
            allow_force_with_lease: false,
        }
    }

    /// Configure whether `--force-with-lease` is permitted on `git push`.
    pub const fn with_allow_force_with_lease(mut self, allow: bool) -> Self {
        self.allow_force_with_lease = allow;
        self
    }

    /// Evaluate `command` against this Git guard policy.
    pub fn evaluate(&self, command: &str) -> GitGuardDecision {
        if self.mode == GitGuardMode::Off {
            return GitGuardDecision::Allow;
        }
        let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
        if let Some(violation) = self.inspect_command_recursive(command, 0, &mut acc) {
            return GitGuardDecision::Blocked(violation);
        }
        GitGuardDecision::Allow
    }

    fn inspect_command_recursive(
        &self,
        command: &str,
        depth: usize,
        acc: &mut AnalysisAccumulator,
    ) -> Option<GitGuardViolation> {
        const MAX_DEPTH: usize = 6;
        if depth >= MAX_DEPTH {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::NestingLimitExceeded,
                command_segment: command.trim().to_owned(),
                reason: format!(
                    "refused command exceeding git guard nesting depth limit ({MAX_DEPTH})"
                ),
                suggestion: "simplify nested shell wrappers before running git commands".to_owned(),
            });
        }
        let scan = scan_shell_structure(command, acc);
        for pipeline in &scan.pipelines {
            for stage in pipeline {
                let tokenized = tokenize_stage(stage);
                let raw_segment = stage.text.trim();
                for part in tokenized
                    .tokens
                    .split(|token| token.paren == ParenOperator::Group && token.text == ")")
                {
                    let words: Vec<String> = part.iter().map(|tok| tok.text.clone()).collect();
                    if let Some(violation) = self.inspect_words(&words, raw_segment, depth, acc) {
                        return Some(violation);
                    }
                }
                let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
                while let Some(start) = starts.next() {
                    let count = tokenized.tokens.len();
                    let end = starts.peek().map_or(count, |next| count.min(*next));
                    let words: Vec<String> = tokenized
                        .tokens
                        .get(start..end)
                        .unwrap_or_default()
                        .iter()
                        .map(|tok| tok.text.clone())
                        .collect();
                    if let Some(violation) = self.inspect_words(&words, raw_segment, depth, acc) {
                        return Some(violation);
                    }
                }
                for input in &tokenized.here_strings {
                    if !input.text.trim().is_empty() {
                        if let Some(violation) = self.inspect_command_recursive(
                            &input.text,
                            depth.saturating_add(1),
                            acc,
                        ) {
                            return Some(violation);
                        }
                    }
                }
            }
        }
        for payload in &scan.nested_payloads {
            if !payload.text.trim().is_empty() {
                if let Some(violation) =
                    self.inspect_command_recursive(&payload.text, depth.saturating_add(1), acc)
                {
                    return Some(violation);
                }
            }
        }
        None
    }

    fn inspect_words(
        &self,
        words: &[String],
        raw_segment: &str,
        depth: usize,
        acc: &mut AnalysisAccumulator,
    ) -> Option<GitGuardViolation> {
        let mut idx = 0usize;
        while let Some(word) = words.get(idx) {
            if words.get(idx..).is_some_and(begins_with_named_group) {
                idx = idx.saturating_add(2);
                continue;
            }
            if split_assignment(word).is_some() || is_grouping_or_shell_prefix_keyword(word) {
                idx = idx.saturating_add(1);
                continue;
            }
            let bin = HostSystem::CURRENT.program_name(word);
            let args = words.get(idx.saturating_add(1)..).unwrap_or_default();
            if bin.as_ref() == "git" {
                return self.inspect_git_args(args, raw_segment);
            }
            if is_posix_shell(bin.as_ref()) {
                if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                    return self.inspect_command_recursive(code, depth.saturating_add(1), acc);
                }
                return None;
            }
            if bin.as_ref() == "eval" {
                let code = args
                    .strip_prefix(&["--".to_owned()])
                    .unwrap_or(args)
                    .join(" ");
                return self.inspect_command_recursive(&code, depth.saturating_add(1), acc);
            }
            if bin.as_ref() == "env" {
                if let Some(code) = env_split_string(args) {
                    return self.inspect_command_recursive(
                        &format!("env {code}"),
                        depth.saturating_add(1),
                        acc,
                    );
                }
            }
            if matches!(bin.as_ref(), "su" | "runuser") {
                let mut iter = args.iter().skip_while(|arg| *arg != "-c");
                if let Some(code) = iter.nth(1) {
                    return self.inspect_command_recursive(code, depth.saturating_add(1), acc);
                }
            }
            if bin.as_ref() == "script" {
                if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                    return self.inspect_command_recursive(code, depth.saturating_add(1), acc);
                }
            }
            if matches!(bin.as_ref(), "find" | "fd" | "fdfind") {
                if let Some(violation) =
                    self.inspect_find_exec(bin.as_ref(), args, raw_segment, depth, acc)
                {
                    return Some(violation);
                }
            }
            if let Some(next_idx) = skip_launcher_prefix(bin.as_ref(), words, idx) {
                if bin.as_ref() == "flock" {
                    if let Some([flag, code, ..]) = words.get(next_idx..) {
                        if flag == "-c" || flag == "--command" {
                            return self.inspect_command_recursive(
                                code,
                                depth.saturating_add(1),
                                acc,
                            );
                        }
                    }
                }
                if matches!(bin.as_ref(), "ssh" | "watch" | "parallel") {
                    let tail = words.get(next_idx..).unwrap_or_default();
                    let command = tail.strip_prefix(&[":::".to_owned()]).unwrap_or(tail);
                    if !command.is_empty() {
                        return self.inspect_command_recursive(
                            &command.join(" "),
                            depth.saturating_add(1),
                            acc,
                        );
                    }
                }
                idx = next_idx;
                continue;
            }
            return None;
        }
        None
    }

    fn inspect_find_exec(
        &self,
        bin: &str,
        args: &[String],
        raw_segment: &str,
        depth: usize,
        acc: &mut AnalysisAccumulator,
    ) -> Option<GitGuardViolation> {
        let mut rest = args;
        while let Some(action_idx) = rest.iter().position(|tok| {
            if bin == "find" {
                matches!(tok.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
            } else {
                matches!(tok.as_str(), "--exec" | "--exec-batch")
                    || short_flag_cluster(tok)
                        .and_then(|flags| flags.strip_suffix(['x', 'X']))
                        .is_some_and(|flags| {
                            !flags.contains(['C', 'E', 'S', 'c', 'd', 'e', 'j', 'o', 't'])
                        })
            }
        }) {
            rest = rest.get(action_idx.saturating_add(1)..).unwrap_or_default();
            let end = rest
                .iter()
                .position(|tok| matches!(tok.as_str(), ";" | "+"))
                .unwrap_or(rest.len());
            let (exec_cmd, after) = rest.split_at(end);
            if let Some(violation) =
                self.inspect_words(exec_cmd, raw_segment, depth.saturating_add(1), acc)
            {
                return Some(violation);
            }
            rest = after;
        }
        None
    }

    fn inspect_git_args(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let subcmd_slice = skip_git_global_options(args);
        let (subcmd, rest) = subcmd_slice.split_first()?;
        match subcmd.as_str() {
            "push" => self.check_push(rest, raw_segment),
            "reset" => self.check_reset(rest, raw_segment),
            "clean" => check_clean(rest, raw_segment),
            "branch" => check_branch(rest, raw_segment),
            "stash" => self.check_stash(rest, raw_segment),
            "checkout" => self.check_checkout(rest, raw_segment),
            "restore" => check_restore(rest, raw_segment),
            "switch" if self.mode == GitGuardMode::StrictSharedCheckout => {
                Some(GitGuardViolation {
                    kind: GitGuardViolationKind::SharedCheckoutMutation,
                    command_segment: raw_segment.to_owned(),
                    reason: "refused `git switch` in strict shared-checkout guard mode".to_owned(),
                    suggestion:
                        "use a separate linked worktree instead of switching the shared checkout"
                            .to_owned(),
                })
            }
            "commit" if self.mode == GitGuardMode::StrictSharedCheckout => {
                if rest.iter().any(|arg| is_long_option(arg, "--amend")) {
                    Some(GitGuardViolation {
                        kind: GitGuardViolationKind::HistoryRewrite,
                        command_segment: raw_segment.to_owned(),
                        reason: "refused `git commit --amend` in strict shared-checkout guard mode"
                            .to_owned(),
                        suggestion: "create a new commit instead of amending existing history"
                            .to_owned(),
                    })
                } else {
                    None
                }
            }
            "rebase" | "merge" | "pull" | "cherry-pick" | "revert"
                if self.mode == GitGuardMode::StrictSharedCheckout =>
            {
                let continues_or_aborts = rest.iter().any(|arg| {
                    matches!(arg.as_str(), "--continue" | "--abort" | "--skip" | "--quit")
                });
                if continues_or_aborts {
                    None
                } else {
                    Some(GitGuardViolation {
                        kind: GitGuardViolationKind::SharedCheckoutMutation,
                        command_segment: raw_segment.to_owned(),
                        reason: format!(
                            "refused `git {subcmd}` in strict shared-checkout guard mode"
                        ),
                        suggestion: "run history/branch integration inside an isolated worktree"
                            .to_owned(),
                    })
                }
            }
            _ => None,
        }
    }

    fn check_push(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let mut after_double_dash = false;
        let mut skip_next_value = false;
        let mut has_force_with_lease = false;
        let mut has_hard_force = false;
        let mut has_plus_refspec = false;

        for arg in args {
            if skip_next_value {
                skip_next_value = false;
                continue;
            }
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            if !after_double_dash && arg.starts_with('-') {
                if arg == "--force-with-lease" || arg.starts_with("--force-with-lease=") {
                    has_force_with_lease = true;
                } else if arg == "--force"
                    || arg == "--force-if-includes"
                    || short_flag_cluster(arg).is_some_and(|cluster| {
                        let flags = cluster.split('o').next().unwrap_or_default();
                        flags.contains('f')
                    })
                {
                    has_hard_force = true;
                }
                // Options that consume the following token as a value when not using `=`.
                if matches!(
                    arg.as_str(),
                    "--repo" | "--receive-pack" | "--exec" | "--push-option" | "-o"
                ) || short_flag_cluster(arg)
                    .is_some_and(|cluster| cluster.ends_with('o') && !cluster.contains('='))
                {
                    skip_next_value = true;
                }
                continue;
            }
            // Any positional argument starting with `+` (including positional 0, e.g.
            // `git push --repo=origin +main:main` or `git push +main`) is a force refspec.
            if arg.starts_with('+') {
                has_plus_refspec = true;
            }
        }

        if has_hard_force || has_plus_refspec {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::ForcePush,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive force push (`git push --force` / `-f` / `+refspec`)"
                    .to_owned(),
                suggestion: "push without force, or use a dedicated feature branch".to_owned(),
            });
        }
        if has_force_with_lease && !self.allow_force_with_lease {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::ForcePush,
                command_segment: raw_segment.to_owned(),
                reason: "refused `git push --force-with-lease` under git guard policy".to_owned(),
                suggestion:
                    "push a fast-forward commit, or enable `allow_force_with_lease` explicitly"
                        .to_owned(),
            });
        }
        None
    }

    fn check_reset(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let is_hard = args
            .iter()
            .any(|arg| is_long_option(arg, "--hard") || is_long_option(arg, "--merge"));
        if is_hard {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::HardReset,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git reset --hard` / `--merge`".to_owned(),
                suggestion:
                    "inspect changes with `git status` / `git diff` or create a backup branch first"
                        .to_owned(),
            });
        }
        if self.mode == GitGuardMode::StrictSharedCheckout {
            let moves_head = args
                .iter()
                .take_while(|arg| arg.as_str() != "--")
                .filter(|arg| !arg.starts_with('-'))
                .any(|target| target != "HEAD");
            if moves_head {
                return Some(GitGuardViolation {
                    kind: GitGuardViolationKind::HistoryRewrite,
                    command_segment: raw_segment.to_owned(),
                    reason: "refused `git reset` to another commit in strict shared-checkout mode"
                        .to_owned(),
                    suggestion: "use a separate worktree for history manipulation".to_owned(),
                });
            }
        }
        None
    }

    fn check_stash(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let sub = args.first().map(String::as_str);
        if matches!(sub, Some("drop" | "clear")) {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::StashDrop,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git stash drop` / `clear`".to_owned(),
                suggestion: "inspect stashes with `git stash list` before dropping saved work"
                    .to_owned(),
            });
        }
        if self.mode == GitGuardMode::StrictSharedCheckout && !matches!(sub, Some("list" | "show"))
        {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::SharedCheckoutMutation,
                command_segment: raw_segment.to_owned(),
                reason: "refused `git stash` mutation in strict shared-checkout guard mode"
                    .to_owned(),
                suggestion: "use a dedicated worktree instead of stashing shared changes"
                    .to_owned(),
            });
        }
        None
    }

    fn check_checkout(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let has_force = has_short_flag(args, 'f', &['b', 'B', 't'])
            || args.iter().any(|arg| is_long_option(arg, "--force"));
        let discards_paths = args.iter().any(|arg| arg == "--" || arg == ".");
        if has_force || discards_paths {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::DiscardWorktree,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git checkout` discarding working-tree changes"
                    .to_owned(),
                suggestion: "review changes with `git diff` before discarding local edits"
                    .to_owned(),
            });
        }
        if self.mode == GitGuardMode::StrictSharedCheckout {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::SharedCheckoutMutation,
                command_segment: raw_segment.to_owned(),
                reason: "refused `git checkout` in strict shared-checkout guard mode".to_owned(),
                suggestion: "use a separate worktree instead of changing the shared checkout"
                    .to_owned(),
            });
        }
        None
    }
}

fn check_clean(args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
    let is_dry_run = has_short_flag(args, 'n', &['e'])
        || args.iter().any(|arg| is_long_option(arg, "--dry-run"));
    if is_dry_run {
        return None;
    }
    Some(GitGuardViolation {
        kind: GitGuardViolationKind::CleanUntracked,
        command_segment: raw_segment.to_owned(),
        reason: "refused destructive `git clean` removing untracked files".to_owned(),
        suggestion: "preview untracked files first with `git clean -n` / `--dry-run`".to_owned(),
    })
}

fn check_branch(args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
    let force_delete_short = args
        .iter()
        .any(|arg| short_flag_cluster(arg).is_some_and(|cluster| cluster.contains('D')));
    let delete_flag =
        has_short_flag(args, 'd', &[]) || args.iter().any(|arg| is_long_option(arg, "--delete"));
    let force_flag =
        has_short_flag(args, 'f', &[]) || args.iter().any(|arg| is_long_option(arg, "--force"));
    if force_delete_short || (delete_flag && force_flag) {
        return Some(GitGuardViolation {
            kind: GitGuardViolationKind::ForceDeleteBranch,
            command_segment: raw_segment.to_owned(),
            reason: "refused force branch deletion (`git branch -D`)".to_owned(),
            suggestion: "use safe merged deletion (`git branch -d`) instead".to_owned(),
        });
    }
    None
}

fn check_restore(args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
    let has_staged =
        has_short_flag(args, 'S', &['s']) || args.iter().any(|arg| is_long_option(arg, "--staged"));
    let has_worktree = has_short_flag(args, 'W', &['s'])
        || args.iter().any(|arg| is_long_option(arg, "--worktree"));
    // `git restore --staged <file>` only unstages; without `--staged`, or with `--worktree`,
    // it overwrites working-tree files.
    if !has_staged || has_worktree {
        return Some(GitGuardViolation {
            kind: GitGuardViolationKind::DiscardWorktree,
            command_segment: raw_segment.to_owned(),
            reason: "refused destructive `git restore` overwriting working-tree files".to_owned(),
            suggestion: "use `git restore --staged` to unstage without losing working-tree edits"
                .to_owned(),
        });
    }
    None
}

/// Global `git` options that consume the following argument as their value.
const GIT_GLOBAL_VALUE_OPTS: &[&str] = &[
    "-C",
    "-c",
    "--attr-source",
    "--config-env",
    "--git-dir",
    "--namespace",
    "--super-prefix",
    "--work-tree",
];

fn skip_git_global_options(args: &[String]) -> &[String] {
    let mut rest = args;
    while let Some((arg, after)) = rest.split_first().filter(|(arg, _)| arg.starts_with('-')) {
        rest = after;
        if GIT_GLOBAL_VALUE_OPTS.contains(&arg.as_str()) {
            if let Some((_, after_val)) = rest.split_first() {
                rest = after_val;
            }
        }
    }
    rest
}

/// Category of guarded Git operation detected by [`GitGuardPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitGuardViolationKind {
    ForcePush,
    HardReset,
    CleanUntracked,
    DiscardWorktree,
    ForceDeleteBranch,
    StashDrop,
    HistoryRewrite,
    SharedCheckoutMutation,
    NestingLimitExceeded,
}

/// Details of a Git guard violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitGuardViolation {
    pub kind: GitGuardViolationKind,
    pub command_segment: String,
    pub reason: String,
    pub suggestion: String,
}

/// Decision produced by [`GitGuardPolicy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum GitGuardDecision {
    Allow,
    Blocked(GitGuardViolation),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_git_guard_blocks_force_push_hard_reset_and_clean() {
        let guard = GitGuardPolicy::destructive();
        for (cmd, expected_kind) in [
            (
                "git push --force origin main",
                GitGuardViolationKind::ForcePush,
            ),
            ("git -C repo push -f", GitGuardViolationKind::ForcePush),
            (
                "git push origin +main:main",
                GitGuardViolationKind::ForcePush,
            ),
            (
                "git push --force-with-lease",
                GitGuardViolationKind::ForcePush,
            ),
            (
                "cd repo && git reset --hard HEAD~1",
                GitGuardViolationKind::HardReset,
            ),
            ("git clean -fd", GitGuardViolationKind::CleanUntracked),
            ("git clean -xdf", GitGuardViolationKind::CleanUntracked),
            (
                "git branch -D feature",
                GitGuardViolationKind::ForceDeleteBranch,
            ),
            ("git stash drop", GitGuardViolationKind::StashDrop),
            (
                "git checkout -- src/main.rs",
                GitGuardViolationKind::DiscardWorktree,
            ),
            (
                "git restore src/main.rs",
                GitGuardViolationKind::DiscardWorktree,
            ),
        ] {
            let decision = guard.evaluate(cmd);
            assert!(
                matches!(&decision, GitGuardDecision::Blocked(violation) if violation.kind == expected_kind),
                "expected {expected_kind:?} for `{cmd}`, got {decision:?}"
            );
        }
    }

    #[test]
    fn destructive_git_guard_allows_safe_git_commands_and_optional_force_with_lease() {
        let guard = GitGuardPolicy::destructive().with_allow_force_with_lease(true);
        for cmd in [
            "git status",
            "git diff",
            "git log -n 5",
            "git push origin feat/work",
            "git push --force-with-lease origin feat/work",
            "git clean -n",
            "git clean --dry-run -fd",
            "git branch -d merged-branch",
            "git restore --staged src/lib.rs",
            "git stash list",
        ] {
            assert_eq!(guard.evaluate(cmd), GitGuardDecision::Allow, "cmd={cmd}");
        }
    }
}
