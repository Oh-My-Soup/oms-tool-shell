//! Configurable shell command approval pattern policy (`deny` / `prompt`).
//!
//! Evaluates ordered `*`-glob pattern rules against normalized commands and every simple command
//! extracted by [`super::command_walk::walk_simple_commands`] (stripping assignments, grouping
//! keywords, launchers, and descending into nested shells/wrappers).
//!
//! `deny` rules always take precedence over `prompt` rules across the full command and every
//! extracted simple command.

use std::ops::ControlFlow;

use serde::{Deserialize, Serialize};

use super::{
    command_walk::{StageFilter, WalkOptions, walk_simple_commands},
    git_command,
    host_system::HostSystem,
    risk::{AnalysisAccumulator, ShellCommandAnalysis},
};

/// Maximum number of pattern rules evaluated per policy (explicit `DoS` bound).
pub const MAX_PATTERN_RULES: usize = 512;

/// Maximum nesting depth inspected while extracting simple commands for pattern matching.
const MAX_PATTERN_WALK_DEPTH: usize = 6;

/// Approval disposition configured on a [`BashPatternRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BashPatternApproval {
    /// Refuse matching commands unconditionally before process spawn.
    Deny,
    /// Refuse matching commands before process spawn as well, and tell the user to run them. A tool
    /// cannot ask about a single command, so it cannot run one that needs a confirmation.
    Prompt,
}

/// One ordered glob rule inside a [`BashPatternPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashPatternRule {
    /// Anchored `*`-only glob pattern (whitespace is normalized to single ASCII spaces).
    pub pattern: String,
    /// Disposition applied when this rule matches.
    pub approval: BashPatternApproval,
}

impl BashPatternRule {
    /// Construct a new rule with `pattern` and `approval`.
    pub fn new(pattern: impl Into<String>, approval: BashPatternApproval) -> Self {
        Self {
            pattern: normalize_whitespace(&pattern.into()),
            approval,
        }
    }
}

/// Configurable ordered pattern policy for shell command restriction rules (`deny` / `prompt`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashPatternPolicy {
    /// Ordered restriction pattern rules (truncated to [`MAX_PATTERN_RULES`] on evaluation).
    #[serde(default)]
    pub rules: Vec<BashPatternRule>,
}

impl BashPatternPolicy {
    /// Create an empty pattern policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a [`BashPatternRule`] to this policy.
    pub fn with_rule(mut self, rule: BashPatternRule) -> Self {
        if self.rules.len() < MAX_PATTERN_RULES {
            self.rules.push(rule);
        }
        self
    }

    /// Replace the policy rules list (clamped to [`MAX_PATTERN_RULES`]).
    pub fn with_rules(mut self, rules: impl IntoIterator<Item = BashPatternRule>) -> Self {
        self.rules = rules.into_iter().take(MAX_PATTERN_RULES).collect();
        self
    }

    /// Evaluate `command` against this policy.
    ///
    /// `deny` rules always take precedence over `prompt` rules across the full normalized command
    /// and every simple command extracted through grouping keywords, launchers, and nested shells.
    pub fn evaluate(&self, command: &str, _analysis: &ShellCommandAnalysis) -> BashPatternDecision {
        self.evaluate_on_system(command, HostSystem::CURRENT)
    }

    fn evaluate_on_system(&self, command: &str, system: HostSystem) -> BashPatternDecision {
        let rules = self
            .rules
            .get(..self.rules.len().min(MAX_PATTERN_RULES))
            .unwrap_or(&[]);
        if rules.is_empty() {
            return BashPatternDecision::Unmatched;
        }

        let normalized_full = normalize_whitespace(command);
        if normalized_full.is_empty() {
            return BashPatternDecision::Unmatched;
        }

        let (segments, is_incomplete) = extract_restriction_segments(command, system);

        // 1. `deny` rules ALWAYS take precedence across the full command and every simple command.
        if let Some((pattern, segment)) = find_restriction_match(
            &normalized_full,
            &segments,
            rules,
            BashPatternApproval::Deny,
        ) {
            return BashPatternDecision::Deny {
                rule_pattern: pattern,
                matched_segment: segment,
            };
        }

        if is_incomplete {
            if rules
                .iter()
                .any(|rule| rule.approval == BashPatternApproval::Deny)
            {
                return BashPatternDecision::Deny {
                    rule_pattern: "<nesting-limit>".to_owned(),
                    matched_segment: normalized_full,
                };
            }
            if rules
                .iter()
                .any(|rule| rule.approval == BashPatternApproval::Prompt)
            {
                return BashPatternDecision::Prompt {
                    rule_pattern: "<nesting-limit>".to_owned(),
                    matched_segment: normalized_full,
                };
            }
        }

        // 2. `prompt` rules, whose commands the user has to run.
        if let Some((pattern, segment)) = find_restriction_match(
            &normalized_full,
            &segments,
            rules,
            BashPatternApproval::Prompt,
        ) {
            return BashPatternDecision::Prompt {
                rule_pattern: pattern,
                matched_segment: segment,
            };
        }

        BashPatternDecision::Unmatched
    }
}

/// Result of evaluating a command against [`BashPatternPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BashPatternDecision {
    /// Command matched a `deny` rule and must be refused before spawning.
    Deny {
        rule_pattern: String,
        matched_segment: String,
    },
    /// Command matched a `prompt` rule, so only the user may run it.
    Prompt {
        rule_pattern: String,
        matched_segment: String,
    },
    /// No rule applied; normal approval policy governs execution.
    Unmatched,
}

/// Anchored, case-sensitive `*`-only glob matcher running in linear time.
///
/// `*` matches zero or more arbitrary characters. All other characters match literally.
pub fn glob_star_matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(head) = parts.next() else {
        return text.is_empty();
    };
    let rest: Vec<&str> = parts.collect();
    let Some((&tail, middle)) = rest.split_last() else {
        return text == head;
    };
    if text.len() < head.len().saturating_add(tail.len()) {
        return false;
    }
    if !text.starts_with(head) || !text.ends_with(tail) {
        return false;
    }
    let end = text.len().saturating_sub(tail.len());
    let mut pos = head.len();
    for segment in middle {
        if segment.is_empty() {
            continue;
        }
        let Some(window) = text.get(pos..end) else {
            return false;
        };
        let Some(found) = window.find(segment) else {
            return false;
        };
        pos = pos.saturating_add(found).saturating_add(segment.len());
    }
    true
}

/// Normalize leading/trailing and internal whitespace runs to single ASCII spaces.
fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn push_unique_segment(segments: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && !segments.contains(&candidate) {
        segments.push(candidate);
    }
}

fn extract_restriction_segments(command: &str, system: HostSystem) -> (Vec<String>, bool) {
    let mut acc = AnalysisAccumulator::on_system(system);
    let mut segments = Vec::new();
    let options = WalkOptions {
        max_depth: MAX_PATTERN_WALK_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: true,
        descend_alias_bodies: true,
        unwrap_launchers: true,
    };

    let outcome = walk_simple_commands(command, options, &mut acc, |cmd| {
        if cmd.is_first_in_slice {
            push_unique_segment(&mut segments, normalize_whitespace(cmd.stage_text));
            if !cmd.full_tokens.is_empty() {
                let full_joined = cmd
                    .full_tokens
                    .iter()
                    .map(|tok| tok.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                push_unique_segment(&mut segments, normalize_whitespace(&full_joined));
            }
        }
        if !cmd.words.is_empty() {
            push_unique_segment(&mut segments, normalize_whitespace(&cmd.words.join(" ")));
        }
        if let Some(program) = cmd.program_name() {
            let args = cmd.args();
            if cmd
                .words
                .first()
                .is_some_and(|head| head.as_str() != program.as_ref())
            {
                let normalized_cmd = if args.is_empty() {
                    program.as_ref().to_owned()
                } else {
                    format!("{program} {}", args.join(" "))
                };
                push_unique_segment(&mut segments, normalize_whitespace(&normalized_cmd));
            }
            if program.as_ref() == "git" {
                let (_, subcmd_slice) = git_command::split_options(args);
                if !subcmd_slice.is_empty() {
                    let stripped_git = format!("git {}", subcmd_slice.join(" "));
                    push_unique_segment(&mut segments, normalize_whitespace(&stripped_git));
                }
            }
        }
        ControlFlow::Continue(())
    });

    (segments, outcome.is_incomplete)
}

fn find_restriction_match(
    normalized_full: &str,
    segments: &[String],
    rules: &[BashPatternRule],
    approval: BashPatternApproval,
) -> Option<(String, String)> {
    for rule in rules {
        if rule.approval != approval {
            continue;
        }
        let pattern = normalize_whitespace(&rule.pattern);
        if pattern.is_empty() {
            continue;
        }
        if glob_star_matches(&pattern, normalized_full) {
            return Some((pattern, normalized_full.to_owned()));
        }
        if let Some(matched) = segments.iter().find(|seg| glob_star_matches(&pattern, seg)) {
            return Some((pattern, matched.clone()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_shell_command;

    #[test]
    fn glob_star_matcher_handles_exact_prefix_suffix_and_middle_wildcards() {
        assert!(glob_star_matches("git status", "git status"));
        assert!(!glob_star_matches("git status", "git status -s"));
        assert!(glob_star_matches("cargo *", "cargo test --all-features"));
        assert!(glob_star_matches("*test*", "cargo test --lib"));
        assert!(glob_star_matches("a*b*c", "axxxbyyyc"));
        assert!(!glob_star_matches("a*b*c", "axxxbyyy"));
        assert!(glob_star_matches("*", "anything"));
    }

    #[test]
    fn pattern_deny_blocks_grouping_keywords_launchers_and_inline_shell_wrappers() {
        let policy = BashPatternPolicy::new()
            .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));

        for bypassed_form in [
            "(git push)",
            "{ git push; }",
            "! git push",
            "if true; then git push; fi",
            "for i in 1; do git push; done",
            "env git push",
            "command git push",
            "time git push",
            "timeout 60 git push",
            "bash -c 'git push'",
            "eval 'git push'",
            "git -c alias.p='push --force' p",
            "FOO=1 git push origin main",
            "git status && git push origin main",
        ] {
            let analysis = analyze_shell_command(bypassed_form);
            assert!(
                matches!(
                    policy.evaluate(bypassed_form, &analysis),
                    BashPatternDecision::Deny { .. }
                ),
                "expected Deny for `{bypassed_form}`"
            );
        }

        // Benign non-matching commands stay unmatched.
        for safe in ["git status", "command -v git", "echo 'git push'"] {
            assert_eq!(
                policy.evaluate(safe, &analyze_shell_command(safe)),
                BashPatternDecision::Unmatched,
                "expected Unmatched for `{safe}`"
            );
        }
    }

    #[test]
    fn pattern_deny_overrides_prompt_rules_in_any_order() {
        let policy = BashPatternPolicy::new()
            .with_rule(BashPatternRule::new("git *", BashPatternApproval::Prompt))
            .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));

        assert!(matches!(
            policy.evaluate("git status", &analyze_shell_command("git status")),
            BashPatternDecision::Prompt { .. }
        ));
        assert!(matches!(
            policy.evaluate(
                "git status && git push origin main",
                &analyze_shell_command("git status && git push origin main")
            ),
            BashPatternDecision::Deny { .. }
        ));
    }

    #[test]
    fn macos_pattern_policy_requires_balanced_case_patterns_inside_command_substitution() {
        let policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
            "git push --force*",
            BashPatternApproval::Deny,
        ));

        let balanced = "inner() { local v=$(case $1 in (a) echo A;; esac); echo \"$v\"; }";
        let unbalanced = "inner() { local v=$(case $1 in a) echo A;; esac); echo \"$v\"; }";
        let denied_balanced =
            "inner() { local v=$(case $1 in (a) git push --force;; esac); echo \"$v\"; }";

        // Balanced `(a)` is unambiguous across all POSIX shells, including macOS bash 3.2.
        for system in [HostSystem::Linux, HostSystem::Macos, HostSystem::Windows] {
            assert_eq!(
                policy.evaluate_on_system(balanced, system),
                BashPatternDecision::Unmatched,
                "balanced case in $() should pass on {system:?}"
            );
            assert!(
                matches!(
                    policy.evaluate_on_system(denied_balanced, system),
                    BashPatternDecision::Deny { ref rule_pattern, .. }
                        if rule_pattern == "git push --force*"
                ),
                "denied command inside balanced case in $() must still be caught on {system:?}"
            );
        }

        // Unbalanced `a)` inside `$(...)` must stay fail-closed on macOS (bash 3.2 ends `$(...)`
        // at `)`), while remaining allowed on Linux and Windows.
        assert!(
            matches!(
                policy.evaluate_on_system(unbalanced, HostSystem::Macos),
                BashPatternDecision::Deny { ref rule_pattern, .. }
                    if rule_pattern == "<nesting-limit>"
            ),
            "unbalanced case in $() must fail closed on macOS"
        );
        for system in [HostSystem::Linux, HostSystem::Windows] {
            assert_eq!(
                policy.evaluate_on_system(unbalanced, system),
                BashPatternDecision::Unmatched,
                "unbalanced case in $() should pass on {system:?}"
            );
        }
    }
}
