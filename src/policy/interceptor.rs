//! Shell tool-redirection interceptor advising dedicated tools (`read_file`, `grep`, `glob`,
//! `edit`, `write`, or named background services) when enabled.
//!
//! Modeled on `bash-interceptor.ts`: inspects non-piped command segments (skipping stages that
//! consume piped stdin, stripping leading `KEY=VALUE` assignments), and either advises or blocks
//! when a dedicated tool is available.

use std::collections::BTreeSet;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use super::{
    host_system::HostSystem,
    inline_code::short_flag_cluster,
    launcher::{
        begins_with_named_group, is_grouping_or_shell_prefix_keyword, skip_launcher_prefix,
        split_assignment,
    },
    risk::AnalysisAccumulator,
    structure_scan::{PayloadSource, scan_shell_structure},
    tokenizer::{ParenOperator, ShellToken, tokenize_stage},
};

/// Maximum compiled regex NFA size for interceptor patterns (explicit `DoS` bound).
const MAX_REGEX_SIZE_BYTES: usize = 1024 * 1024;

/// Maximum number of interceptor rules evaluated per policy.
pub const MAX_INTERCEPTOR_RULES: usize = 128;

/// Enforcement behavior of [`ToolRedirectPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptorMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Allow execution and attach a structured advisory notice recommending the dedicated tool.
    Advise,
    /// Refuse execution before spawn with a message recommending the dedicated tool.
    Block,
}

/// One pattern rule mapping a shell command idiom to a preferred dedicated tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRedirectRule {
    /// Linear-time Rust regex matched against non-piped command segments.
    pub pattern: String,
    /// Preferred tool identifier (e.g. `"grep"`, `"glob"`, `"read_file"`, `"edit"`, `"write"`).
    pub tool: String,
    /// Alias tool identifiers that also satisfy `available_tools` (e.g. `"read"` for `"read_file"`).
    #[serde(default)]
    pub tool_aliases: Vec<String>,
    /// Human-readable guidance explaining why the dedicated tool should be used.
    pub message: String,
    /// When `true`, skip this rule if the shell call already runs as a named background service.
    #[serde(default)]
    pub skip_for_named_service: bool,
}

impl ToolRedirectRule {
    fn is_tool_available(&self, available_tools: &BTreeSet<String>) -> bool {
        available_tools.contains(&self.tool)
            || self
                .tool_aliases
                .iter()
                .any(|alias| available_tools.contains(alias))
    }

    fn preferred_available_tool<'a>(&'a self, available_tools: &'a BTreeSet<String>) -> &'a str {
        if available_tools.contains(&self.tool) {
            return &self.tool;
        }
        self.tool_aliases
            .iter()
            .find(|alias| available_tools.contains(alias.as_str()))
            .map_or(self.tool.as_str(), String::as_str)
    }
}

/// Default interceptor rules mirroring `DEFAULT_BASH_INTERCEPTOR_RULES`.
pub fn default_tool_redirect_rules() -> Vec<ToolRedirectRule> {
    vec![
        ToolRedirectRule {
            pattern: r"^\s*(?:head|tail|less|more)\s+".to_owned(),
            tool: "read_file".to_owned(),
            tool_aliases: vec!["read".to_owned()],
            message: "Use the `read_file` tool instead of head/tail/less/more for better context and bounded paging."
                .to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*cat\s+[^<>|]".to_owned(),
            tool: "read_file".to_owned(),
            tool_aliases: vec!["read".to_owned()],
            message: "Use the `read_file` tool instead of `cat` to inspect files cleanly."
                .to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*(?:grep|rg|ripgrep|ag|ack)\s+".to_owned(),
            tool: "grep".to_owned(),
            tool_aliases: vec!["grep_files".to_owned()],
            message: "Use the `grep` tool instead of grep/rg. It respects ignore rules and returns structured matches."
                .to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*(?:find|fd|locate)\s+.*(?:-name|-iname|-type|--type|-glob)".to_owned(),
            tool: "glob".to_owned(),
            tool_aliases: vec!["glob_files".to_owned()],
            message: "Use the `glob` tool instead of find/fd for workspace file discovery."
                .to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*sed\s+(?:-[A-Za-z]*i|--in-place)".to_owned(),
            tool: "edit".to_owned(),
            tool_aliases: vec!["edit_file".to_owned()],
            message: "Use the `edit` tool instead of `sed -i` for safe, reviewable edits."
                .to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*awk\s+.*-i\s+inplace".to_owned(),
            tool: "edit".to_owned(),
            tool_aliases: vec!["edit_file".to_owned()],
            message: "Use the `edit` tool instead of `awk -i inplace`.".to_owned(),
            skip_for_named_service: false,
        },
        ToolRedirectRule {
            pattern: r"^\s*(?:(?:bun|npm|pnpm|yarn)\s+(?:run\s+)?(?:dev|start)(?:\s|$)|(?:vite|next\s+dev|nuxt\s+dev|nodemon|lldb|gdb|tail\s+-f)(?:\s|$))".to_owned(),
            tool: "shell".to_owned(),
            tool_aliases: vec!["bash".to_owned()],
            message: "Pass `name` to run dev servers, watchers, and `tail -f` as managed background services."
                .to_owned(),
            skip_for_named_service: true,
        },
    ]
}

/// Configurable tool-redirection policy for shell commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRedirectPolicy {
    #[serde(default)]
    pub mode: InterceptorMode,
    /// Set of dedicated tools mounted in the session (e.g. `grep`, `glob`, `read_file`).
    #[serde(default)]
    pub available_tools: BTreeSet<String>,
    /// Ordered redirection rules.
    #[serde(default = "default_tool_redirect_rules")]
    pub rules: Vec<ToolRedirectRule>,
    /// First-word commands exempt from redirection (e.g. session custom commands).
    #[serde(default)]
    pub bypass_commands: BTreeSet<String>,
}

impl Default for ToolRedirectPolicy {
    fn default() -> Self {
        Self {
            mode: InterceptorMode::Off,
            available_tools: BTreeSet::new(),
            rules: default_tool_redirect_rules(),
            bypass_commands: BTreeSet::new(),
        }
    }
}

impl ToolRedirectPolicy {
    /// Create a disabled policy.
    pub fn off() -> Self {
        Self::default()
    }

    /// Create an advisory policy for the given `available_tools`.
    pub fn advising(available_tools: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            mode: InterceptorMode::Advise,
            available_tools: available_tools.into_iter().map(Into::into).collect(),
            rules: default_tool_redirect_rules(),
            bypass_commands: BTreeSet::new(),
        }
    }

    /// Create a blocking policy for the given `available_tools`.
    pub fn blocking(available_tools: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            mode: InterceptorMode::Block,
            available_tools: available_tools.into_iter().map(Into::into).collect(),
            rules: default_tool_redirect_rules(),
            bypass_commands: BTreeSet::new(),
        }
    }

    /// Override the ruleset (clamped to [`MAX_INTERCEPTOR_RULES`]).
    pub fn with_rules(mut self, rules: impl IntoIterator<Item = ToolRedirectRule>) -> Self {
        self.rules = rules.into_iter().take(MAX_INTERCEPTOR_RULES).collect();
        self
    }

    /// Add command names that bypass interception.
    pub fn with_bypass_commands(
        mut self,
        commands: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.bypass_commands
            .extend(commands.into_iter().map(Into::into));
        self
    }

    /// Inspect `command` and decide whether to pass, advise, or block.
    pub fn evaluate(&self, command: &str, is_named_service: bool) -> ToolRedirectDecision {
        if self.mode == InterceptorMode::Off || self.available_tools.is_empty() {
            return ToolRedirectDecision::Pass;
        }
        let candidates = non_piped_candidates(command, &self.bypass_commands);
        if candidates.is_empty() {
            return ToolRedirectDecision::Pass;
        }

        let rules = self
            .rules
            .get(..self.rules.len().min(MAX_INTERCEPTOR_RULES))
            .unwrap_or(&[]);
        for rule in rules {
            if is_named_service && rule.skip_for_named_service {
                continue;
            }
            if !rule.is_tool_available(&self.available_tools) {
                continue;
            }
            let Ok(regex) = RegexBuilder::new(&rule.pattern)
                .size_limit(MAX_REGEX_SIZE_BYTES)
                .build()
            else {
                continue;
            };
            for candidate in &candidates {
                if !regex.is_match(&candidate.text) {
                    continue;
                }
                // `cat` with stdout file redirection or heredoc writes rather than reads.
                if rule.tool == "read_file"
                    && is_cat_write_form(&candidate.text, candidate.cat_stdout_redirected)
                {
                    continue;
                }
                let matched = ToolRedirectMatch {
                    suggested_tool: rule
                        .preferred_available_tool(&self.available_tools)
                        .to_owned(),
                    message: rule.message.clone(),
                    matched_segment: candidate.text.clone(),
                };
                return match self.mode {
                    InterceptorMode::Off => ToolRedirectDecision::Pass,
                    InterceptorMode::Advise => ToolRedirectDecision::Advise(matched),
                    InterceptorMode::Block => ToolRedirectDecision::Block(matched),
                };
            }
        }
        ToolRedirectDecision::Pass
    }
}

/// Matched redirection rule details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRedirectMatch {
    pub suggested_tool: String,
    pub message: String,
    pub matched_segment: String,
}

/// Decision returned by [`ToolRedirectPolicy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ToolRedirectDecision {
    Pass,
    Advise(ToolRedirectMatch),
    Block(ToolRedirectMatch),
}

struct RedirectCandidate {
    text: String,
    cat_stdout_redirected: bool,
}

fn non_piped_candidates(
    command: &str,
    bypass_commands: &BTreeSet<String>,
) -> Vec<RedirectCandidate> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let mut candidates = Vec::new();
    collect_non_piped_candidates(command, bypass_commands, 0, &mut acc, &mut candidates);
    candidates
}

fn collect_non_piped_candidates(
    command: &str,
    bypass_commands: &BTreeSet<String>,
    depth: usize,
    acc: &mut AnalysisAccumulator,
    candidates: &mut Vec<RedirectCandidate>,
) {
    const MAX_INTERCEPTOR_NESTING: usize = 4;
    if depth > MAX_INTERCEPTOR_NESTING {
        return;
    }
    let scan = scan_shell_structure(command, acc);

    for pipeline in &scan.pipelines {
        for (stage_idx, stage) in pipeline.iter().enumerate() {
            let trimmed = stage.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let tokenized = tokenize_stage(stage);
            let redirects_stdout = stage_redirects_stdout_to_file(trimmed);

            // Stage 0 never receives piped stdin. Later stages (`stage_idx > 0`) consume piped
            // stdin EXCEPT when `|` was a `case` pattern alternation (`case x in a|b) cmd;; esac`),
            // where the body command follows a grouping `)` token inside that stage.
            for (part_idx, part) in tokenized
                .tokens
                .split(|token| token.paren == ParenOperator::Group && token.text == ")")
                .enumerate()
            {
                if stage_idx > 0 && part_idx == 0 {
                    continue;
                }
                push_candidate_from_tokens(
                    part,
                    (stage_idx == 0 && part_idx == 0).then_some(trimmed),
                    redirects_stdout,
                    bypass_commands,
                    depth,
                    acc,
                    candidates,
                );
            }
            if stage_idx == 0 {
                let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
                while let Some(start) = starts.next() {
                    let count = tokenized.tokens.len();
                    let end = starts.peek().map_or(count, |next| count.min(*next));
                    let slice = tokenized.tokens.get(start..end).unwrap_or_default();
                    push_candidate_from_tokens(
                        slice,
                        None,
                        redirects_stdout,
                        bypass_commands,
                        depth,
                        acc,
                        candidates,
                    );
                }
            }
        }
    }

    for payload in &scan.nested_payloads {
        if (payload.source == PayloadSource::Commands || scan.has_unclear_end)
            && !payload.text.trim().is_empty()
        {
            collect_non_piped_candidates(
                &payload.text,
                bypass_commands,
                depth.saturating_add(1),
                acc,
                candidates,
            );
        }
    }
}

fn push_candidate_from_tokens(
    tokens: &[ShellToken],
    raw_trimmed: Option<&str>,
    redirects_stdout: bool,
    bypass_commands: &BTreeSet<String>,
    depth: usize,
    acc: &mut AnalysisAccumulator,
    candidates: &mut Vec<RedirectCandidate>,
) {
    let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let Some(word) = words.get(idx) {
        if split_assignment(word).is_some() {
            idx = idx.saturating_add(1);
            continue;
        }
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx = idx.saturating_add(2);
            continue;
        }
        if is_grouping_or_shell_prefix_keyword(word) {
            idx = idx.saturating_add(1);
            continue;
        }
        if word == "time" {
            idx = idx.saturating_add(1);
            while let Some(flag) = words.get(idx) {
                if matches!(flag.as_str(), "-p" | "--") {
                    idx = idx.saturating_add(1);
                    if flag == "--" {
                        break;
                    }
                } else {
                    break;
                }
            }
            continue;
        }
        if word == "command" {
            let rest = words.get(idx.saturating_add(1)..).unwrap_or_default();
            let is_query = rest
                .iter()
                .take_while(|arg| arg.as_str() != "--")
                .any(|arg| {
                    short_flag_cluster(arg)
                        .is_some_and(|cluster| cluster.contains('v') || cluster.contains('V'))
                });
            if !is_query {
                if let Some(next_idx) = skip_launcher_prefix("command", &words, idx) {
                    idx = next_idx;
                    continue;
                }
            }
        }
        break;
    }

    if let Some(first_cmd) = words.get(idx) {
        if bypass_commands.contains(first_cmd.as_str()) {
            return;
        }
        if HostSystem::CURRENT.program_name(first_cmd).as_ref() == "alias" {
            let mut after_double_dash = false;
            for arg in words.get(idx.saturating_add(1)..).unwrap_or_default() {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.starts_with('-') {
                    continue;
                }
                if let Some((_, body)) = arg.split_once('=') {
                    if !body.trim().is_empty() {
                        collect_non_piped_candidates(
                            body,
                            bypass_commands,
                            depth.saturating_add(1),
                            acc,
                            candidates,
                        );
                    }
                }
            }
        }
    }

    if let Some(raw) = raw_trimmed {
        push_unique_candidate(candidates, raw.to_owned(), redirects_stdout);
    }

    let stripped = words.get(idx..).unwrap_or_default().join(" ");
    if !stripped.is_empty() {
        push_unique_candidate(candidates, stripped, redirects_stdout);
    }
}

fn push_unique_candidate(
    candidates: &mut Vec<RedirectCandidate>,
    text: String,
    cat_stdout_redirected: bool,
) {
    if let Some(existing) = candidates.iter_mut().find(|item| item.text == text) {
        existing.cat_stdout_redirected &= cat_stdout_redirected;
    } else {
        candidates.push(RedirectCandidate {
            text,
            cat_stdout_redirected,
        });
    }
}

/// Returns `true` when `stage_text` contains an unquoted stdout-to-file redirection (`>`, `>>`,
/// `>|`, `1>`, `1>>`, `&>`, `&>>`, or `>&file` where target is not an fd duplication like `>&2`
/// or `>&-`). Non-stdout fds such as `2>/dev/null` or `{fd}>/dev/null` return `false`.
fn stage_redirects_stdout_to_file(stage_text: &str) -> bool {
    let chars: Vec<char> = stage_text.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_ansi = false;
    let mut word_start = 0usize;

    while let Some(&ch) = chars.get(i) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if in_ansi {
            if ch == '\\' && chars.get(i.saturating_add(1)).is_some() {
                i = i.saturating_add(2);
                continue;
            }
            if ch == '\'' {
                in_ansi = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if in_double {
            if ch == '\\' && chars.get(i.saturating_add(1)).is_some() {
                i = i.saturating_add(2);
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        match ch {
            '\\' if chars.get(i.saturating_add(1)).is_some() => {
                i = i.saturating_add(2);
                continue;
            }
            '\'' => in_single = true,
            '"' => in_double = true,
            '$' if chars.get(i.saturating_add(1)) == Some(&'\'') => {
                in_ansi = true;
                i = i.saturating_add(2);
                continue;
            }
            ' ' | '\t' | '\n' | ';' | '|' | '(' | ')' => {
                word_start = i.saturating_add(1);
            }
            '>' if chars.get(i.saturating_add(1)) != Some(&'(') => {
                let prefix = chars.get(word_start..i).unwrap_or_default();
                let is_stdout_fd = prefix.is_empty() || prefix == ['1'] || prefix == ['&'];
                let next = chars.get(i.saturating_add(1)).copied();
                if is_stdout_fd {
                    if next == Some('&') {
                        if prefix != ['&'] {
                            let mut j = i.saturating_add(2);
                            while matches!(chars.get(j), Some(' ' | '\t')) {
                                j = j.saturating_add(1);
                            }
                            let target_start = j;
                            while chars.get(j).is_some_and(|ch| {
                                !matches!(
                                    ch,
                                    ' ' | '\t' | '\n' | ';' | '|' | '&' | '<' | '>' | '(' | ')'
                                )
                            }) {
                                j = j.saturating_add(1);
                            }
                            let target = chars.get(target_start..j).unwrap_or_default();
                            let is_fd_dup = !target.is_empty()
                                && target.iter().all(|ch| ch.is_ascii_digit() || *ch == '-');
                            if !is_fd_dup {
                                return true;
                            }
                        }
                    } else {
                        return true;
                    }
                }
                word_start = i.saturating_add(1);
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    false
}

fn is_cat_write_form(candidate: &str, stage_redirects_stdout: bool) -> bool {
    let trimmed = candidate.trim_start();
    if !trimmed.starts_with("cat ") && !trimmed.starts_with("cat\t") {
        return false;
    }
    stage_redirects_stdout || trimmed.contains("<<")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interceptor_advises_and_blocks_dedicated_tool_equivalents_but_skips_piped_stdin() {
        let policy = ToolRedirectPolicy::blocking(["grep", "glob", "read_file", "edit"]);

        assert!(matches!(
            policy.evaluate("rg TODO src/", false),
            ToolRedirectDecision::Block(found) if found.suggested_tool == "grep"
        ));
        assert!(matches!(
            policy.evaluate("find . -name '*.rs'", false),
            ToolRedirectDecision::Block(found) if found.suggested_tool == "glob"
        ));
        assert!(matches!(
            policy.evaluate("cat Cargo.toml", false),
            ToolRedirectDecision::Block(found) if found.suggested_tool == "read_file"
        ));
        assert!(matches!(
            policy.evaluate("FOO=1 grep -n pattern src/lib.rs", false),
            ToolRedirectDecision::Block(found) if found.suggested_tool == "grep"
        ));

        // `grep` reading piped stdin must pass!
        assert_eq!(
            policy.evaluate("cargo test | grep FAILED", false),
            ToolRedirectDecision::Pass
        );
        // `cat` writing via redirect or heredoc is not a read_file match.
        assert_eq!(
            policy.evaluate("cat <<'EOF' > out.txt\nhi\nEOF", false),
            ToolRedirectDecision::Pass
        );
        assert_eq!(
            policy.evaluate("cat Cargo.toml > out.txt", false),
            ToolRedirectDecision::Pass
        );
        // `command -v` queries availability rather than reading a file.
        assert_eq!(
            policy.evaluate("command -v cat", false),
            ToolRedirectDecision::Pass
        );
    }

    #[test]
    fn interceptor_catches_compound_bodies_function_definitions_and_non_stdout_redirections() {
        let policy = ToolRedirectPolicy::blocking(["read_file"]);
        for blocked in [
            "builtin() { cat Cargo.toml; }",
            "sneaky_read() { { cat Cargo.toml; } }",
            "sneaky_if() { if true; then cat Cargo.toml; fi; }",
            "{ cat Cargo.toml; }",
            "if true; then cat Cargo.toml; fi",
            "for f in Cargo.toml; do cat \"$f\"; done",
            "while true; do cat Cargo.toml; break; done",
            "case x in a|b) cat Cargo.toml;; esac",
            "function foo { cat Cargo.toml; }",
            "{fd}>/dev/null cat Cargo.toml",
            r#"{a["0"]}>/dev/null cat Cargo.toml"#,
            "{a['0']}>/dev/null cat Cargo.toml",
            "{a[$x]}>/dev/null cat Cargo.toml",
            "{a[$(echo 0)]}>/dev/null cat Cargo.toml",
            "{a[${x:-0}]}>/dev/null cat Cargo.toml",
            "alias r='cat Cargo.toml'",
            "for (( 0; 0; ${x:+)) ; do :; done\ncat Cargo.toml\n} ))",
            "(( ${x:+))\ncat Cargo.toml\n} ))",
            "echo $(( ${x:+))\ncat Cargo.toml\n} ))",
            "2>/dev/null cat Cargo.toml",
            "</dev/null cat Cargo.toml",
            "command cat Cargo.toml",
        ] {
            assert!(
                matches!(
                    policy.evaluate(blocked, false),
                    ToolRedirectDecision::Block(found) if found.suggested_tool == "read_file"
                ),
                "must block compound/function/redirected read command: {blocked:?}"
            );
        }
    }
}
