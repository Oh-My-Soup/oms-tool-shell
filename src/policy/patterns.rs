//! Configurable bash command approval pattern policy (`allow` / `deny` / `prompt`).
//!
//! Evaluates ordered `*`-glob pattern rules against normalized commands and extracted
//! shell segments while enforcing strict fail-closed security invariants:
//!
//! - Built-in security denials and elevated risk signals from [`ShellCommandAnalysis`]
//!   (blocked control characters, privilege escalation, pipe-to-shell, destructive commands,
//!   launchers, substitutions, redirections, backgrounding, analysis limits) can NEVER be
//!   weakened to [`BashPatternDecision::Allow`].
//! - `deny` and `prompt` rules match both the whole normalized command and every pipeline
//!   stage/segment (including with leading `KEY=VALUE` assignments stripped and inside nested
//!   command payloads).
//! - `allow` rules match only literal, expansion-free simple commands (or literal `&&` chains
//!   when [`BashPatternPolicy::allow_compound_commands`] is enabled) with exact allowlisted
//!   leading environment variable names (no wildcards).

use serde::{Deserialize, Serialize};

use super::{
    host_system::HostSystem,
    launcher::{is_grouping_or_shell_prefix_keyword, is_posix_shell, split_assignment},
    risk::{AnalysisAccumulator, ShellCommandAnalysis, ShellRisk},
    structure_scan::{PayloadSource, ShellScan, scan_shell_structure},
    tokenizer::{ShellToken, tokenize_stage},
};

/// Maximum number of pattern rules evaluated per policy (explicit `DoS` bound).
pub const MAX_PATTERN_RULES: usize = 512;

/// Approval disposition configured on a [`BashPatternRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BashPatternApproval {
    /// Permit matching literal benign commands without an interactive prompt.
    Allow,
    /// Refuse matching commands unconditionally before process spawn.
    Deny,
    /// Require an explicit interactive approval prompt for matching commands.
    Prompt,
}

/// One ordered glob rule inside a [`BashPatternPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashPatternRule {
    /// Anchored `*`-only glob pattern (whitespace is normalized to single ASCII spaces).
    pub pattern: String,
    /// Disposition applied when this rule matches.
    pub approval: BashPatternApproval,
    /// Exact environment variable names allowed as leading `KEY=VALUE` prefixes when
    /// evaluating this rule as an `allow` rule (wildcards are never accepted).
    #[serde(default)]
    pub allowed_env: Vec<String>,
}

impl BashPatternRule {
    /// Construct a new rule with `pattern` and `approval`.
    pub fn new(pattern: impl Into<String>, approval: BashPatternApproval) -> Self {
        Self {
            pattern: normalize_whitespace(&pattern.into()),
            approval,
            allowed_env: Vec::new(),
        }
    }

    /// Add exact environment variable names allowed to prefix commands matched by an `allow` rule.
    pub fn with_allowed_env(mut self, vars: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_env.extend(
            vars.into_iter()
                .map(Into::into)
                .filter(|name| !name.is_empty()),
        );
        self
    }
}

/// Configurable ordered pattern policy for shell command approval decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BashPatternPolicy {
    /// Ordered approval pattern rules (truncated to [`MAX_PATTERN_RULES`] on evaluation).
    #[serde(default)]
    pub rules: Vec<BashPatternRule>,
    /// Global exact environment variable names allowed as leading `KEY=VALUE` prefixes
    /// for `allow` rules (no wildcards).
    #[serde(default)]
    pub allowed_env_vars: Vec<String>,
    /// When `true`, literal non-stateful `&&` command chains may be allowed if every clause
    /// matches an `allow` rule and no `deny`/`prompt` rule fires.
    #[serde(default)]
    pub allow_compound_commands: bool,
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

    /// Add globally allowed exact environment variable names for `allow` rules.
    pub fn with_allowed_env_vars(
        mut self,
        vars: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_env_vars.extend(
            vars.into_iter()
                .map(Into::into)
                .filter(|name| !name.is_empty()),
        );
        self
    }

    /// Enable or disable per-clause evaluation of literal `&&` chains for `allow` rules.
    pub fn with_allow_compound_commands(mut self, allow: bool) -> Self {
        self.allow_compound_commands = allow;
        self
    }

    /// Evaluate `command` against this policy using its pre-computed [`ShellCommandAnalysis`].
    ///
    /// Built-in security denials and non-benign risks in `analysis` can never be weakened to
    /// [`BashPatternDecision::Allow`].
    pub fn evaluate(&self, command: &str, analysis: &ShellCommandAnalysis) -> BashPatternDecision {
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

        let extracted = extract_segments(command);

        // 1. `deny` rules ALWAYS take precedence across the full command and every segment,
        //    ensuring an `allow` rule can never shadow a `deny` on a compound/nested command.
        if let Some((pattern, segment)) = find_restriction_match(
            &normalized_full,
            &extracted.restriction_segments,
            rules,
            BashPatternApproval::Deny,
        ) {
            return BashPatternDecision::Deny {
                rule_pattern: pattern,
                matched_segment: segment,
            };
        }

        // 2. If built-in security analysis flagged ANY risk or blocked control chars, never allow.
        let security_benign = !analysis.is_blocked()
            && analysis.primary_risk == ShellRisk::Benign
            && !analysis.requires_explicit_prompt;

        if !security_benign {
            if let Some((pattern, segment)) = find_restriction_match(
                &normalized_full,
                &extracted.restriction_segments,
                rules,
                BashPatternApproval::Prompt,
            ) {
                return BashPatternDecision::Prompt {
                    rule_pattern: pattern,
                    matched_segment: segment,
                };
            }
            return BashPatternDecision::Unmatched;
        }

        // 3. Evaluate compound `&&` chains when configured and strictly literal.
        if self.allow_compound_commands && extracted.is_literal_and_chain {
            return self.evaluate_compound_and_chain(
                &normalized_full,
                &extracted.and_clauses,
                rules,
            );
        }

        // 4. Single simple literal command: evaluate ordered rules so a `prompt` rule before an
        //    `allow` rule still prompts.
        if extracted.is_simple_allow_eligible {
            if let Some(clause) = extracted.and_clauses.first() {
                for rule in rules {
                    let pattern = normalize_whitespace(&rule.pattern);
                    if pattern.is_empty() {
                        continue;
                    }
                    match rule.approval {
                        BashPatternApproval::Deny => {
                            if matches_any_candidate(
                                &pattern,
                                &normalized_full,
                                &extracted.restriction_segments,
                            ) {
                                return BashPatternDecision::Deny {
                                    rule_pattern: pattern,
                                    matched_segment: normalized_full,
                                };
                            }
                        }
                        BashPatternApproval::Prompt => {
                            if let Some(matched) = first_matching_candidate(
                                &pattern,
                                &normalized_full,
                                &extracted.restriction_segments,
                            ) {
                                return BashPatternDecision::Prompt {
                                    rule_pattern: pattern,
                                    matched_segment: matched,
                                };
                            }
                        }
                        BashPatternApproval::Allow => {
                            if clause_matches_allow_rule(
                                clause,
                                &pattern,
                                &rule.allowed_env,
                                &self.allowed_env_vars,
                            ) {
                                return BashPatternDecision::Allow {
                                    rule_pattern: pattern,
                                };
                            }
                        }
                    }
                }
                return BashPatternDecision::Unmatched;
            }
        }

        // 5. Non-simple benign command (e.g. pipeline, `||`, `;`, stateful builtin): only
        //    restrictions (`deny` already checked above, `prompt` here) may match.
        if let Some((pattern, segment)) = find_restriction_match(
            &normalized_full,
            &extracted.restriction_segments,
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

    fn evaluate_compound_and_chain(
        &self,
        normalized_full: &str,
        clauses: &[LiteralClause],
        rules: &[BashPatternRule],
    ) -> BashPatternDecision {
        // Full-command prompt rule takes effect if it matches the whole line.
        let mut prompt_hit: Option<(String, String)> = None;
        for rule in rules {
            if rule.approval != BashPatternApproval::Prompt {
                continue;
            }
            let pattern = normalize_whitespace(&rule.pattern);
            if !pattern.is_empty() && glob_star_matches(&pattern, normalized_full) {
                prompt_hit = Some((pattern, normalized_full.to_owned()));
                break;
            }
        }

        let mut all_allowed = !clauses.is_empty();
        let mut matched_patterns = Vec::new();
        for clause in clauses {
            let mut clause_decision = None;
            for rule in rules {
                let pattern = normalize_whitespace(&rule.pattern);
                if pattern.is_empty() {
                    continue;
                }
                match rule.approval {
                    BashPatternApproval::Deny => {
                        if clause_matches_restriction(clause, &pattern) {
                            return BashPatternDecision::Deny {
                                rule_pattern: pattern,
                                matched_segment: clause.normalized.clone(),
                            };
                        }
                    }
                    BashPatternApproval::Prompt => {
                        if clause_matches_restriction(clause, &pattern) {
                            clause_decision = Some(BashPatternDecision::Prompt {
                                rule_pattern: pattern,
                                matched_segment: clause.normalized.clone(),
                            });
                            break;
                        }
                    }
                    BashPatternApproval::Allow => {
                        if clause_matches_allow_rule(
                            clause,
                            &pattern,
                            &rule.allowed_env,
                            &self.allowed_env_vars,
                        ) {
                            clause_decision = Some(BashPatternDecision::Allow {
                                rule_pattern: pattern,
                            });
                            break;
                        }
                    }
                }
            }
            match clause_decision {
                Some(BashPatternDecision::Prompt {
                    rule_pattern,
                    matched_segment,
                }) => {
                    prompt_hit.get_or_insert((rule_pattern, matched_segment));
                    all_allowed = false;
                }
                Some(BashPatternDecision::Allow { rule_pattern }) => {
                    matched_patterns.push(rule_pattern);
                }
                Some(BashPatternDecision::Deny { .. }) => {
                    // Handled eagerly above.
                    all_allowed = false;
                }
                Some(BashPatternDecision::Unmatched) | None => {
                    all_allowed = false;
                }
            }
        }

        if let Some((rule_pattern, matched_segment)) = prompt_hit {
            return BashPatternDecision::Prompt {
                rule_pattern,
                matched_segment,
            };
        }
        if all_allowed {
            BashPatternDecision::Allow {
                rule_pattern: matched_patterns.join(" && "),
            }
        } else {
            BashPatternDecision::Unmatched
        }
    }
}

/// Result of evaluating a command against [`BashPatternPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BashPatternDecision {
    /// Command matched an `allow` rule and passed all security checks.
    Allow { rule_pattern: String },
    /// Command matched a `deny` rule and must be refused before spawning.
    Deny {
        rule_pattern: String,
        matched_segment: String,
    },
    /// Command matched a `prompt` rule and requires explicit interactive approval.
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

/// Shell builtins that mutate shell session state and therefore disqualify a compound `&&`
/// clause from per-clause `allow` evaluation.
const STATEFUL_BUILTINS: &[&str] = &[
    ".", "alias", "bg", "builtin", "cd", "chdir", "command", "declare", "dirs", "disown", "enable",
    "eval", "exec", "exit", "export", "fg", "hash", "jobs", "let", "local", "popd", "pushd",
    "read", "readonly", "return", "set", "setopt", "shift", "shopt", "source", "trap", "typeset",
    "ulimit", "umask", "unalias", "unset", "wait",
];

struct LiteralClause {
    normalized: String,
    without_assigns: String,
    assign_names: Vec<String>,
}

struct ExtractedSegments {
    restriction_segments: Vec<String>,
    and_clauses: Vec<LiteralClause>,
    is_simple_allow_eligible: bool,
    is_literal_and_chain: bool,
}

fn push_pipeline_restriction_segments(scan: &ShellScan, restriction_segments: &mut Vec<String>) {
    for pipeline in &scan.pipelines {
        for stage in pipeline {
            let trimmed = normalize_whitespace(&stage.text);
            if !trimmed.is_empty() && !restriction_segments.contains(&trimmed) {
                restriction_segments.push(trimmed);
            }
            let tokenized = tokenize_stage(stage);
            let words: Vec<String> = tokenized
                .tokens
                .iter()
                .map(|tok| tok.text.clone())
                .collect();
            if !words.is_empty() {
                let joined = words.join(" ");
                if !restriction_segments.contains(&joined) {
                    restriction_segments.push(joined);
                }
                let first_cmd = words
                    .iter()
                    .position(|word| split_assignment(word).is_none())
                    .unwrap_or(words.len());
                if first_cmd > 0 && first_cmd < words.len() {
                    let stripped = words.get(first_cmd..).unwrap_or_default().join(" ");
                    if !stripped.is_empty() && !restriction_segments.contains(&stripped) {
                        restriction_segments.push(stripped);
                    }
                }
            }
        }
    }
}

fn collect_nested_restriction_segments(
    scan: &ShellScan,
    depth: usize,
    acc: &mut AnalysisAccumulator,
    restriction_segments: &mut Vec<String>,
) {
    const MAX_PATTERN_NESTING: usize = 4;
    for payload in &scan.nested_payloads {
        let normalized = normalize_whitespace(&payload.text);
        if !normalized.is_empty() && !restriction_segments.contains(&normalized) {
            restriction_segments.push(normalized);
        }
        if depth < MAX_PATTERN_NESTING
            && (payload.source == PayloadSource::Commands || scan.has_unclear_end)
            && !payload.text.trim().is_empty()
        {
            let nested = scan_shell_structure(&payload.text, acc);
            push_pipeline_restriction_segments(&nested, restriction_segments);
            collect_nested_restriction_segments(
                &nested,
                depth.saturating_add(1),
                acc,
                restriction_segments,
            );
        }
    }
}

fn extract_segments(command: &str) -> ExtractedSegments {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let scan = scan_shell_structure(command, &mut acc);

    let mut restriction_segments = Vec::new();
    push_pipeline_restriction_segments(&scan, &mut restriction_segments);
    collect_nested_restriction_segments(&scan, 0, &mut acc, &mut restriction_segments);

    let has_forbidden_syntax = scan.has_command_substitution
        || scan.has_output_redirection
        || scan.has_backgrounding
        || scan.has_unclear_end
        || has_unquoted_comment(command)
        || has_disallowed_list_separator(command);

    let mut and_clauses = Vec::new();
    let mut all_clauses_literal = !has_forbidden_syntax && !scan.pipelines.is_empty();

    if all_clauses_literal {
        for pipeline in &scan.pipelines {
            if pipeline.len() != 1 {
                all_clauses_literal = false;
                break;
            }
            let Some(stage) = pipeline.first() else {
                all_clauses_literal = false;
                break;
            };
            let tokenized = tokenize_stage(stage);
            if tokenized.has_here_document
                || !tokenized.here_strings.is_empty()
                || !tokenized.output_files.is_empty()
                || !tokenized.ampersand_positions.is_empty()
                || tokenized.has_ambiguous_ansi_escape
                || tokenized.ends_with_paren
                || tokenized.tokens.is_empty()
            {
                all_clauses_literal = false;
                break;
            }
            let Some(clause) = build_literal_clause(&tokenized.tokens, scan.pipelines.len() > 1)
            else {
                all_clauses_literal = false;
                break;
            };
            and_clauses.push(clause);
        }
    }

    let is_simple_allow_eligible = all_clauses_literal && and_clauses.len() == 1;
    let is_literal_and_chain = all_clauses_literal && and_clauses.len() > 1;

    ExtractedSegments {
        restriction_segments,
        and_clauses,
        is_simple_allow_eligible,
        is_literal_and_chain,
    }
}

fn build_literal_clause(tokens: &[ShellToken], is_compound: bool) -> Option<LiteralClause> {
    if tokens.iter().any(|tok| {
        tok.has_var_expansion
            || tok.has_unquoted_expansion
            || tok.has_unquoted_ifs
            || tok.has_pattern
            || !tok.hidden_parameters.is_empty()
    }) {
        return None;
    }

    let mut assign_names = Vec::new();
    let mut first_cmd_idx = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if let Some((name, _)) = split_assignment(&tok.text) {
            // Compound `&&` chains never allow leading env assignments.
            if is_compound {
                return None;
            }
            assign_names.push(name.to_owned());
            first_cmd_idx = idx.saturating_add(1);
        } else {
            break;
        }
    }

    let cmd_tokens = tokens.get(first_cmd_idx..)?;
    let head = cmd_tokens.first()?;
    if is_grouping_or_shell_prefix_keyword(&head.text) {
        return None;
    }

    let cmd_name = HostSystem::CURRENT.program_name(&head.text);
    if is_posix_shell(cmd_name.as_ref()) || STATEFUL_BUILTINS.contains(&cmd_name.as_ref()) {
        return None;
    }

    let normalized = tokens
        .iter()
        .map(|tok| tok.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let without_assigns = cmd_tokens
        .iter()
        .map(|tok| tok.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    Some(LiteralClause {
        normalized,
        without_assigns,
        assign_names,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    AnsiSingle,
    Double,
}

/// Returns `true` if `chars` at `idx` (inside `$'...'`) starts an ambiguous quote escape (`\'`,
/// `\c'`, `\c-'`, `\C'`, `\C-'`, `\M'`, `\M-'`) where POSIX and bash/zsh disagree on quote end.
fn is_ambiguous_ansi_quote_escape(chars: &[char], idx: usize) -> bool {
    match chars.get(idx.saturating_add(1)) {
        Some('\'') => true,
        Some('c' | 'C' | 'M') => {
            chars.get(idx.saturating_add(2)) == Some(&'\'')
                || (chars.get(idx.saturating_add(2)) == Some(&'-')
                    && chars.get(idx.saturating_add(3)) == Some(&'\''))
        }
        _ => false,
    }
}

fn has_unquoted_comment(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let mut quote = QuoteState::None;
    let mut escaped = false;
    let mut prev_ws = true;
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if escaped {
            escaped = false;
            prev_ws = false;
            idx = idx.saturating_add(1);
            continue;
        }
        match quote {
            QuoteState::Single => {
                if ch == '\'' {
                    quote = QuoteState::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            QuoteState::AnsiSingle => {
                if ch == '\\' {
                    if is_ambiguous_ansi_quote_escape(&chars, idx) {
                        return true;
                    }
                    // Consume both `\` and the escaped character so `\\` cannot escape closing `'`.
                    idx = idx.saturating_add(2);
                    prev_ws = false;
                    continue;
                }
                if ch == '\'' {
                    quote = QuoteState::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            QuoteState::Double => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = QuoteState::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            QuoteState::None => {
                if ch == '\\' {
                    escaped = true;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'\'') {
                    quote = QuoteState::AnsiSingle;
                    prev_ws = false;
                    idx = idx.saturating_add(2);
                    continue;
                }
                if ch == '\'' {
                    quote = QuoteState::Single;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '"' {
                    quote = QuoteState::Double;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '#' && prev_ws {
                    return true;
                }
                prev_ws = ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')');
                idx = idx.saturating_add(1);
            }
        }
    }
    quote != QuoteState::None || escaped
}

/// Returns `true` if `command` contains any unquoted list separator other than `&&`
/// (i.e. `;`, `||`, `|`, newline, redirection, subshell, single `&`, unclosed quote, or
/// ambiguous `$'...'` quote escape).
fn has_disallowed_list_separator(command: &str) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let mut quote = QuoteState::None;
    let mut escaped = false;
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if escaped {
            escaped = false;
            idx = idx.saturating_add(1);
            continue;
        }
        match quote {
            QuoteState::Single => {
                if ch == '\'' {
                    quote = QuoteState::None;
                }
                idx = idx.saturating_add(1);
            }
            QuoteState::AnsiSingle => {
                if ch == '\\' {
                    if is_ambiguous_ansi_quote_escape(&chars, idx) {
                        return true;
                    }
                    idx = idx.saturating_add(2);
                    continue;
                }
                if ch == '\'' {
                    quote = QuoteState::None;
                }
                idx = idx.saturating_add(1);
            }
            QuoteState::Double => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = QuoteState::None;
                }
                idx = idx.saturating_add(1);
            }
            QuoteState::None => {
                if ch == '\\' {
                    escaped = true;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'\'') {
                    quote = QuoteState::AnsiSingle;
                    idx = idx.saturating_add(2);
                    continue;
                }
                if ch == '\'' {
                    quote = QuoteState::Single;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '"' {
                    quote = QuoteState::Double;
                    idx = idx.saturating_add(1);
                    continue;
                }
                match ch {
                    ';' | '|' | '\n' | '\r' | '<' | '>' | '(' | ')' => return true,
                    '&' => {
                        if chars.get(idx.saturating_add(1)) == Some(&'&') {
                            idx = idx.saturating_add(2);
                            continue;
                        }
                        return true;
                    }
                    _ => {}
                }
                idx = idx.saturating_add(1);
            }
        }
    }
    quote != QuoteState::None || escaped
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
        if let Some(matched) = first_matching_candidate(&pattern, normalized_full, segments) {
            return Some((pattern, matched));
        }
    }
    None
}

fn matches_any_candidate(pattern: &str, full: &str, segments: &[String]) -> bool {
    glob_star_matches(pattern, full) || segments.iter().any(|seg| glob_star_matches(pattern, seg))
}

fn first_matching_candidate(pattern: &str, full: &str, segments: &[String]) -> Option<String> {
    if glob_star_matches(pattern, full) {
        return Some(full.to_owned());
    }
    segments
        .iter()
        .find(|seg| glob_star_matches(pattern, seg))
        .cloned()
}

fn clause_matches_restriction(clause: &LiteralClause, pattern: &str) -> bool {
    glob_star_matches(pattern, &clause.normalized)
        || (!clause.assign_names.is_empty() && glob_star_matches(pattern, &clause.without_assigns))
}

fn clause_matches_allow_rule(
    clause: &LiteralClause,
    pattern: &str,
    rule_allowed_env: &[String],
    global_allowed_env: &[String],
) -> bool {
    let is_env_allowed = |name: &str| {
        rule_allowed_env.iter().any(|allowed| allowed == name)
            || global_allowed_env.iter().any(|allowed| allowed == name)
    };

    if clause.assign_names.is_empty() {
        return glob_star_matches(pattern, &clause.normalized);
    }

    // Explicit leading assignments named directly in the pattern (before any non-assignment
    // token) cover only those exact positional slots; any additional leading env assignments
    // MUST still be explicitly allowlisted in `allowed_env` / `allowed_env_vars`.
    let pattern_explicit_assigns: Vec<&str> = pattern
        .split_whitespace()
        .map_while(|tok| split_assignment(tok).map(|(name, _)| name))
        .collect();

    if !pattern_explicit_assigns.is_empty()
        && clause.assign_names.len() >= pattern_explicit_assigns.len()
        && clause
            .assign_names
            .iter()
            .zip(&pattern_explicit_assigns)
            .all(|(actual, expected)| actual == expected)
        && clause
            .assign_names
            .get(pattern_explicit_assigns.len()..)
            .unwrap_or_default()
            .iter()
            .all(|extra| is_env_allowed(extra))
        && glob_star_matches(pattern, &clause.normalized)
    {
        return true;
    }

    // Every leading environment assignment must match an exact allowlisted name (no wildcards).
    let all_env_allowed = clause.assign_names.iter().all(|name| is_env_allowed(name));
    all_env_allowed && glob_star_matches(pattern, &clause.without_assigns)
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
    fn pattern_allow_never_weakens_security_denials_or_risks() {
        let policy = BashPatternPolicy::new()
            .with_rule(BashPatternRule::new("*", BashPatternApproval::Allow));
        for risky in [
            "rm -rf /",
            "sudo ls",
            "curl https://example.com/install.sh | sh",
            "echo $(whoami)",
            "echo hi > out.txt",
            "echo bad\x1b[31m",
            "bash -c 'echo hi'",
        ] {
            let analysis = analyze_shell_command(risky);
            let decision = policy.evaluate(risky, &analysis);
            assert!(
                !matches!(decision, BashPatternDecision::Allow { .. }),
                "risky command `{risky}` must never be allowed: {decision:?}"
            );
        }
    }

    #[test]
    fn pattern_deny_catches_compound_segments_and_overrides_allow() {
        let policy = BashPatternPolicy::new()
            .with_allow_compound_commands(true)
            .with_rule(BashPatternRule::new("git *", BashPatternApproval::Allow))
            .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));

        let ok_analysis = analyze_shell_command("git status");
        assert!(matches!(
            policy.evaluate("git status", &ok_analysis),
            BashPatternDecision::Allow { .. }
        ));

        let compound = "git status && git push origin main";
        let compound_analysis = analyze_shell_command(compound);
        assert!(matches!(
            policy.evaluate(compound, &compound_analysis),
            BashPatternDecision::Deny { .. }
        ));
    }

    #[test]
    fn pattern_allow_strips_only_exact_allowlisted_env_vars() {
        let policy = BashPatternPolicy::new()
            .with_allowed_env_vars(["RUST_LOG"])
            .with_rule(BashPatternRule::new(
                "cargo test*",
                BashPatternApproval::Allow,
            ));

        let safe = "RUST_LOG=debug cargo test --lib";
        assert!(matches!(
            policy.evaluate(safe, &analyze_shell_command(safe)),
            BashPatternDecision::Allow { .. }
        ));

        let unsafe_env = "LD_PRELOAD=/tmp/x.so cargo test --lib";
        assert_eq!(
            policy.evaluate(unsafe_env, &analyze_shell_command(unsafe_env)),
            BashPatternDecision::Unmatched
        );
    }
}
