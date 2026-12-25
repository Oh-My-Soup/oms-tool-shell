//! Configurable destructive Git command guard (`GitGuardPolicy`).
//!
//! Evaluates simple commands walked via [`super::command_walk::walk_simple_commands`] and Git
//! option/subcommand helpers from [`super::git_command`] (`CS-85`) to refuse destructive Git
//! operations before process spawn, including when wrapped in shell subshells, `bash -c`,
//! `eval`, `find -exec`, `git -c alias.*`, `git submodule foreach`, or `git rebase -x`.

use std::{ops::ControlFlow, path::Path};

use serde::{Deserialize, Serialize};

use super::{
    command_walk::{StageFilter, WalkOptions, walk_simple_commands},
    git_command::{deletes_untracked_files, split_options},
    host_system::HostSystem,
    inline_code::{has_short_flag, is_long_option, short_flag_cluster},
    risk::AnalysisAccumulator,
};

/// Maximum recursion depth across nested shells, substitutions, and Git hooks (`CS-37`).
const MAX_GIT_GUARD_DEPTH: usize = 6;

/// Enforcement level for [`GitGuardPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitGuardMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Block destructive Git commands (force/mirror/delete push, hard reset, clean, checkout/switch
    /// worktree discards, forced branch moves/deletes, stash drop/clear, destructive restore).
    DestructiveOnly,
    /// Block destructive Git commands AND shared-checkout mutations (`git switch`, `git checkout`,
    /// `git commit --amend`, `git rebase`/`merge`/`pull`/`cherry-pick`/`revert`, `git stash` writes,
    /// and `git reset` moving `HEAD`).
    StrictSharedCheckout,
}

/// Configurable pre-spawn guard blocking destructive Git operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitGuardPolicy {
    #[serde(default)]
    pub mode: GitGuardMode,
    /// When `true`, permit `git push --force-with-lease` (including with `--force-if-includes`),
    /// while still blocking `--force`, `-f`, `--mirror`, `--delete`, `+refspec`, and `:refspec`.
    #[serde(default)]
    pub allow_force_with_lease: bool,
}

impl GitGuardPolicy {
    /// Create a disabled Git guard policy.
    pub const fn off() -> Self {
        Self {
            mode: GitGuardMode::Off,
            allow_force_with_lease: false,
        }
    }

    /// Create a policy blocking destructive Git commands.
    pub const fn destructive() -> Self {
        Self {
            mode: GitGuardMode::DestructiveOnly,
            allow_force_with_lease: false,
        }
    }

    /// Create a strict policy blocking both destructive Git commands and shared-checkout mutations.
    pub const fn strict_shared_checkout() -> Self {
        Self {
            mode: GitGuardMode::StrictSharedCheckout,
            allow_force_with_lease: false,
        }
    }

    /// Configure whether `--force-with-lease` (optionally paired with `--force-if-includes`) is
    /// permitted on `git push`.
    pub const fn with_allow_force_with_lease(mut self, allow: bool) -> Self {
        self.allow_force_with_lease = allow;
        self
    }

    /// Inspect `command` (optionally using `working_dir` to detect single-argument
    /// `git checkout <existing-path>` discards) and return [`GitGuardDecision::Blocked`] if any
    /// destructive Git command is detected or if part of the command cannot be read with certainty.
    pub fn evaluate(&self, command: &str, working_dir: Option<&Path>) -> GitGuardDecision {
        if self.mode == GitGuardMode::Off {
            return GitGuardDecision::Allow;
        }
        let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
        let mut violation: Option<GitGuardViolation> = None;
        let options = WalkOptions {
            max_depth: MAX_GIT_GUARD_DEPTH,
            stage_filter: StageFilter::All,
            descend_wrappers: true,
            descend_alias_bodies: true,
            unwrap_launchers: true,
        };

        let outcome = walk_simple_commands(command, options, &mut acc, |cmd| {
            if cmd.program_name().as_deref() == Some("git") {
                if let Some(found) = self.inspect_git_args(cmd.args(), cmd.stage_text, working_dir)
                {
                    violation = Some(found);
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        });

        if let Some(found) = violation {
            return GitGuardDecision::Blocked(found);
        }
        if outcome.is_incomplete {
            return GitGuardDecision::Blocked(GitGuardViolation {
                kind: GitGuardViolationKind::NestingLimitExceeded,
                command_segment: command.trim().to_owned(),
                reason: format!(
                    "git guard could not read all of the command, because it is nested deeper than {MAX_GIT_GUARD_DEPTH} levels, too long, or has a quote, substitution or here-document without a clear end"
                ),
                suggestion:
                    "simplify nested shell wrappers or command substitutions, and close all quotes"
                        .to_owned(),
            });
        }
        GitGuardDecision::Allow
    }

    fn inspect_git_args(
        &self,
        args: &[String],
        raw_segment: &str,
        working_dir: Option<&Path>,
    ) -> Option<GitGuardViolation> {
        let (options, subcmd_slice) = split_options(args);
        let (subcmd, rest) = subcmd_slice.split_first()?;
        let effective_dir = working_dir.map(|base| {
            let mut dir = base.to_path_buf();
            for &(opt, val) in &options {
                if opt == "-C" && !val.is_empty() {
                    dir = dir.join(val);
                } else if let Some(attached) = opt
                    .strip_prefix("-C")
                    .filter(|attached_dir| !attached_dir.is_empty())
                {
                    dir = dir.join(attached);
                }
            }
            dir
        });
        match subcmd.as_str() {
            "push" => self.check_push(rest, raw_segment),
            "reset" => self.check_reset(rest, raw_segment),
            "clean" => deletes_untracked_files(args).then(|| GitGuardViolation {
                kind: GitGuardViolationKind::CleanUntracked,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git clean` removing untracked files".to_owned(),
                suggestion: "preview untracked files first with `git clean -n` / `--dry-run`"
                    .to_owned(),
            }),
            "branch" => check_branch(rest, raw_segment),
            "stash" => self.check_stash(rest, raw_segment),
            "checkout" => self.check_checkout(rest, raw_segment, effective_dir.as_deref()),
            "restore" => check_restore(rest, raw_segment),
            "switch" => self.check_switch(rest, raw_segment),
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
                // Behind another option, it can be the value, as in `git merge -m --abort topic`.
                let continues_or_aborts = rest.first().is_some_and(|arg| {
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
        let mut has_destructive_push_flag = false;
        let mut has_destructive_refspec = false;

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
                let opt_name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
                if opt_name == "--force" {
                    has_hard_force = true;
                } else if opt_name.starts_with("--force-i")
                    && is_long_option(arg, "--force-if-includes")
                {
                    // `--force-if-includes` makes `--force-with-lease` stricter; do not treat it
                    // as `--force`.
                } else if opt_name.starts_with("--force-w")
                    && is_long_option(arg, "--force-with-lease")
                {
                    has_force_with_lease = true;
                } else if is_long_option(arg, "--force") {
                    has_hard_force = true;
                } else if is_long_option(arg, "--mirror")
                    || is_long_option(arg, "--delete")
                    || (opt_name.starts_with("--pru") && is_long_option(arg, "--prune"))
                {
                    has_destructive_push_flag = true;
                } else if let Some(cluster) = short_flag_cluster(arg) {
                    // The rest of the argument, or else the next one, is the value of `-o`.
                    let flags = cluster.split('o').next().unwrap_or_default();
                    has_hard_force |= flags.contains('f');
                    has_destructive_push_flag |= flags.contains('d');
                    skip_next_value = cluster.len() == flags.len() + 1;
                }

                // Options that consume the following token as a value when not using `=`.
                skip_next_value |= matches!(
                    arg.as_str(),
                    "--repo" | "--receive-pack" | "--exec" | "--push-option"
                );
                continue;
            }
            // Any positional argument starting with `+` (force refspec) or `:` (delete refspec,
            // e.g. `git push origin :main`) rewrites or deletes remote refs.
            if arg.starts_with('+') || arg.starts_with(':') {
                has_destructive_refspec = true;
            }
        }

        if has_hard_force || has_destructive_push_flag || has_destructive_refspec {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::ForcePush,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive push (`git push --force`/`-f`/`--mirror`/`--prune`/`--delete`/`+refspec`/`:refspec`)"
                    .to_owned(),
                suggestion: "push without force or remote deletion, or use a dedicated feature branch"
                    .to_owned(),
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

    fn check_checkout(
        &self,
        args: &[String],
        raw_segment: &str,
        working_dir: Option<&Path>,
    ) -> Option<GitGuardViolation> {
        // `-t` takes no value from the next argument, so `-t -f` has both options.
        let has_force = has_short_flag(args, 'f', &['b', 'B'])
            || args.iter().any(|arg| is_long_option(arg, "--force"));
        let has_force_branch = has_short_flag(args, 'B', &['b']);
        if has_force_branch {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::ForceDeleteBranch,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git checkout -B` force-resetting an existing branch"
                    .to_owned(),
                suggestion: "use `git checkout -b <new-branch>` without overwriting existing refs"
                    .to_owned(),
            });
        }

        let creates_branch = has_short_flag(args, 'b', &['B'])
            || args.iter().any(|arg| is_long_option(arg, "--orphan"));
        // `--ours` and `--theirs` only work with paths.
        let mut discards_paths = has_short_flag(args, '2', &['b', 'B'])
            || has_short_flag(args, '3', &['b', 'B'])
            || args.iter().any(|arg| {
                matches!(arg.as_str(), "--" | ".")
                    || is_long_option(arg, "--pathspec-from-file")
                    || is_long_option(arg, "--ours")
                    || is_long_option(arg, "--theirs")
            });
        if !discards_paths && !creates_branch {
            let mut positional_count = 0usize;
            let mut first_positional: Option<&str> = None;
            let mut skip_next = false;
            for arg in args {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if arg == "--" {
                    discards_paths = true;
                    break;
                }
                if arg.starts_with('-') {
                    if matches!(
                        arg.as_str(),
                        "-b" | "-B"
                            | "--orphan"
                            | "--conflict"
                            | "-U"
                            | "--unified"
                            | "--inter-hunk-context"
                            | "--pathspec-from-file"
                    ) {
                        skip_next = true;
                    }
                    continue;
                }
                positional_count = positional_count.saturating_add(1);
                if first_positional.is_none() {
                    first_positional = Some(arg.as_str());
                }
                // `git checkout <tree-ish> <pathspec>...` overwrites working-tree files even
                // without `--`.
                if positional_count >= 2 {
                    discards_paths = true;
                    break;
                }
            }
            if let (1, Some(target)) = (positional_count, first_positional) {
                // Single-argument `git checkout <existing-path>` discards local edits in that path
                // without `--`. The name of a branch cannot have a wildcard, or begin with a `:` as
                // `:(glob)*.rs` does.
                discards_paths |= target.starts_with(':')
                    || target.contains(['*', '?', '['])
                    || working_dir.is_some_and(|dir| dir.join(target).symlink_metadata().is_ok());
            }
        }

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

    fn check_switch(&self, args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
        let discards = has_short_flag(args, 'f', &['c', 'C'])
            || args.iter().any(|arg| {
                is_long_option(arg, "--discard-changes") || is_long_option(arg, "--force")
            });
        if discards {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::DiscardWorktree,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git switch --discard-changes` / `--force`".to_owned(),
                suggestion: "commit or stash changes before switching branches".to_owned(),
            });
        }
        let force_create = has_short_flag(args, 'C', &['c'])
            || args.iter().any(|arg| is_long_option(arg, "--force-create"));
        if force_create {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::ForceDeleteBranch,
                command_segment: raw_segment.to_owned(),
                reason: "refused destructive `git switch -C` / `--force-create` resetting a branch"
                    .to_owned(),
                suggestion: "use `git switch -c <new-branch>` without overwriting existing refs"
                    .to_owned(),
            });
        }
        if self.mode == GitGuardMode::StrictSharedCheckout {
            return Some(GitGuardViolation {
                kind: GitGuardViolationKind::SharedCheckoutMutation,
                command_segment: raw_segment.to_owned(),
                reason: "refused `git switch` in strict shared-checkout guard mode".to_owned(),
                suggestion:
                    "use a separate linked worktree instead of switching the shared checkout"
                        .to_owned(),
            });
        }
        None
    }
}

fn check_branch(args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
    let force_short = args.iter().take_while(|arg| *arg != "--").any(|arg| {
        short_flag_cluster(arg).is_some_and(|cluster| {
            let flags = cluster.split(['u', 'o']).next().unwrap_or_default();
            flags.contains('D') || flags.contains('f') || flags.contains('M') || flags.contains('C')
        })
    });
    let force_long = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| is_long_option(arg, "--force"));
    if force_short || force_long {
        return Some(GitGuardViolation {
            kind: GitGuardViolationKind::ForceDeleteBranch,
            command_segment: raw_segment.to_owned(),
            reason: "refused destructive forced branch operation (`git branch -D`/`-f`/`-M`/`-C`)"
                .to_owned(),
            suggestion: "use non-forced branch operations (`git branch -d` / `-m`) instead"
                .to_owned(),
        });
    }
    None
}

fn check_restore(args: &[String], raw_segment: &str) -> Option<GitGuardViolation> {
    let is_staged = |arg: &String| is_long_option(arg, "--staged");
    // Behind the `--`, it is the name of a file.
    let has_staged = has_short_flag(args, 'S', &['s'])
        || args.iter().take_while(|arg| *arg != "--").any(is_staged);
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
    fn destructive_git_guard_blocks_all_destructive_push_branch_checkout_switch_and_embedded_forms()
    {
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
                "git push --force-with-l origin main",
                GitGuardViolationKind::ForcePush,
            ),
            ("git push --mirror origin", GitGuardViolationKind::ForcePush),
            (
                "git push --delete origin main",
                GitGuardViolationKind::ForcePush,
            ),
            ("git push origin :main", GitGuardViolationKind::ForcePush),
            (
                "git -c alias.p='push --force' p",
                GitGuardViolationKind::ForcePush,
            ),
            (
                "git submodule foreach 'git reset --hard'",
                GitGuardViolationKind::HardReset,
            ),
            (
                "git rebase -x 'git push --force' main",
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
            (
                "git branch -f main HEAD~3",
                GitGuardViolationKind::ForceDeleteBranch,
            ),
            (
                "git checkout -B main HEAD~3",
                GitGuardViolationKind::ForceDeleteBranch,
            ),
            ("git stash drop", GitGuardViolationKind::StashDrop),
            (
                "git checkout -- src/main.rs",
                GitGuardViolationKind::DiscardWorktree,
            ),
            (
                "git checkout HEAD src/main.rs",
                GitGuardViolationKind::DiscardWorktree,
            ),
            (
                "git switch --discard-changes main",
                GitGuardViolationKind::DiscardWorktree,
            ),
            (
                "git restore src/main.rs",
                GitGuardViolationKind::DiscardWorktree,
            ),
        ] {
            let decision = guard.evaluate(cmd, None);
            assert!(
                matches!(&decision, GitGuardDecision::Blocked(violation) if violation.kind == expected_kind),
                "expected {expected_kind:?} for `{cmd}`, got {decision:?}"
            );
        }
    }

    #[test]
    fn destructive_git_guard_allows_safe_git_commands_and_force_with_lease_with_force_if_includes()
    {
        let guard = GitGuardPolicy::destructive().with_allow_force_with_lease(true);
        for cmd in [
            "git status",
            "git diff",
            "git log -n 5",
            "git checkout main",
            "git checkout -b feat/new main",
            "git switch main",
            "git push origin feat/work",
            "git push --force-with-lease origin feat/work",
            "git push --force-with-lease --force-if-includes origin feat/work",
            "git clean -n",
            "git clean --dry-run -fd",
            "git branch -d merged-branch",
            "git restore --staged src/lib.rs",
            "git stash list",
        ] {
            assert_eq!(
                guard.evaluate(cmd, None),
                GitGuardDecision::Allow,
                "cmd={cmd}"
            );
        }
    }
}
