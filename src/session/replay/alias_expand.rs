//! Input-stack POSIX/Bash alias expander for persistent shell session replay policy checks.
//!
//! Tracks the active recursion chain per expansion site (matching POSIX/Bash semantics where
//! repeated occurrences of an alias in a command all expand while self-recursive aliases terminate
//! cleanly), fails closed when alias chains exceed [`MAX_ALIAS_EXPANSION_DEPTH`], and expands
//! aliases inside double-quoted command substitutions, backticks (including nested/double-quoted),
//! parameter expansions, arithmetic expansions, process substitutions, and unquoted here-documents.

mod command_step;

use std::collections::BTreeMap;

use oms_sdk::SdkError;

/// Maximum alias chain depth allowed during replay policy expansion (`CS-37`).
const MAX_ALIAS_EXPANSION_DEPTH: usize = 6;

/// Maximum total alias substitutions permitted in a single expanded command (`CS-37`).
const MAX_TOTAL_ALIAS_EXPANSIONS: usize = 256;

/// Maximum nested quote/substitution context depth during alias expansion (`CS-37`).
const MAX_ALIAS_SCAN_DEPTH: usize = 64;

/// Maximum expanded command length during alias policy re-evaluation (`CS-37`).
const MAX_EXPANDED_COMMAND_BYTES: usize = 128 * 1024;

/// Expand persisted POSIX shell aliases at command-head positions in `command` (including inside
/// double-quoted command substitutions and backticks) so pre-spawn security and policy guards
/// evaluate the effective command that the shell will execute.
///
/// Fails closed with [`SdkError::CapabilityDenied`] if an alias chain exceeds
/// [`MAX_ALIAS_EXPANSION_DEPTH`], total expansions exceed [`MAX_TOTAL_ALIAS_EXPANSIONS`],
/// nesting exceeds [`MAX_ALIAS_SCAN_DEPTH`], or the expanded command exceeds
/// [`MAX_EXPANDED_COMMAND_BYTES`].
pub(crate) fn expand_session_aliases(
    command: &str,
    aliases: &BTreeMap<String, String>,
) -> Result<String, SdkError> {
    if aliases.is_empty() {
        return Ok(command.to_owned());
    }
    let mut total_expansions = 0usize;
    let mut expander = AliasExpander::new(command, aliases, &[], &mut total_expansions, 0);
    expander.run()
}

struct InputFrame<'a> {
    alias_name: Option<&'a str>,
    chars: Vec<char>,
    pos: usize,
    ends_with_blank: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RedirState {
    None,
    ExpectTarget,
    InTarget,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpandCtx {
    Command {
        at_cmd_head: bool,
        redir_state: RedirState,
        in_assignment_rhs: bool,
        after_time: bool,
        after_function_kw: bool,
        after_function_name: bool,
        is_cmd_sub: bool,
        paren_depth: usize,
        in_case_pattern: bool,
        case_depth: usize,
    },
    SingleQuote,
    AnsiSingleQuote,
    DoubleQuote,
    Parameter {
        in_double_quote: bool,
    },
    Arithmetic {
        paren_depth: usize,
    },
}

impl ExpandCtx {
    const fn command(is_cmd_sub: bool) -> Self {
        Self::Command {
            at_cmd_head: true,
            redir_state: RedirState::None,
            in_assignment_rhs: false,
            after_time: false,
            after_function_kw: false,
            after_function_name: false,
            is_cmd_sub,
            paren_depth: 0,
            in_case_pattern: false,
            case_depth: 0,
        }
    }
}

struct PendingHeredoc {
    delimiter: String,
    strips_tabs: bool,
    is_expanded: bool,
    ctx_depth: usize,
}

struct AliasExpander<'a, 'b> {
    aliases: &'a BTreeMap<String, String>,
    outer_active_aliases: &'b [&'a str],
    total_expansions: &'b mut usize,
    backtick_depth: usize,
    input_stack: Vec<InputFrame<'a>>,
    ctx_stack: Vec<ExpandCtx>,
    pending_heredocs: Vec<PendingHeredoc>,
    out: String,
}

impl<'a, 'b> AliasExpander<'a, 'b> {
    fn new(
        input: &str,
        aliases: &'a BTreeMap<String, String>,
        outer_active_aliases: &'b [&'a str],
        total_expansions: &'b mut usize,
        backtick_depth: usize,
    ) -> Self {
        Self {
            aliases,
            outer_active_aliases,
            total_expansions,
            backtick_depth,
            input_stack: vec![InputFrame {
                alias_name: None,
                chars: input.chars().collect(),
                pos: 0,
                ends_with_blank: false,
            }],
            ctx_stack: vec![ExpandCtx::command(false)],
            pending_heredocs: Vec::new(),
            out: String::with_capacity(input.len()),
        }
    }

    fn run(&mut self) -> Result<String, SdkError> {
        loop {
            self.pop_finished_frames();
            if self.out.len() > MAX_EXPANDED_COMMAND_BYTES {
                return Err(SdkError::CapabilityDenied(
                    "expanded shell command with persisted aliases exceeded safety limit"
                        .to_owned(),
                ));
            }
            let Some(ch) = self.peek_top(0) else {
                break;
            };
            if self.ctx_stack.len().saturating_add(self.backtick_depth) > MAX_ALIAS_SCAN_DEPTH {
                return Err(SdkError::CapabilityDenied(
                    "shell command nesting exceeded alias expansion safety limit".to_owned(),
                ));
            }
            let Some(&ctx) = self.ctx_stack.last() else {
                break;
            };
            self.step_ctx(ctx, ch)?;
        }
        if self.out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
        }
        Ok(std::mem::take(&mut self.out))
    }

    fn step_ctx(&mut self, ctx: ExpandCtx, ch: char) -> Result<(), SdkError> {
        match ctx {
            ExpandCtx::SingleQuote => self.step_single_quote(ch),
            ExpandCtx::AnsiSingleQuote => self.step_ansi_single_quote(ch),
            ExpandCtx::DoubleQuote => self.step_double_quote(ch)?,
            ExpandCtx::Parameter { in_double_quote } => {
                self.step_parameter(ch, in_double_quote)?;
            }
            ExpandCtx::Arithmetic { paren_depth } => self.step_arithmetic(ch, paren_depth)?,
            ExpandCtx::Command { .. } => self.step_command(ch)?,
        }
        Ok(())
    }

    fn pop_finished_frames(&mut self) {
        while let Some(frame) = self.input_stack.last() {
            if frame.pos < frame.chars.len() {
                break;
            }
            let finished = self.input_stack.pop();
            if finished.is_some_and(|item| item.ends_with_blank) {
                if let Some(ExpandCtx::Command { at_cmd_head, .. }) = self.ctx_stack.last_mut() {
                    *at_cmd_head = true;
                }
            }
        }
    }

    fn peek_top(&self, ahead: usize) -> Option<char> {
        let frame = self.input_stack.last()?;
        frame.chars.get(frame.pos.saturating_add(ahead)).copied()
    }

    fn peek_stream(&self, ahead: usize) -> Option<char> {
        let mut remaining = ahead;
        for frame in self.input_stack.iter().rev() {
            let avail = frame.chars.len().saturating_sub(frame.pos);
            if remaining < avail {
                return frame
                    .chars
                    .get(frame.pos.saturating_add(remaining))
                    .copied();
            }
            remaining = remaining.saturating_sub(avail);
        }
        None
    }

    fn next_char(&mut self) -> Option<char> {
        self.pop_finished_frames();
        let frame = self.input_stack.last_mut()?;
        let ch = frame.chars.get(frame.pos).copied()?;
        frame.pos = frame.pos.saturating_add(1);
        Some(ch)
    }

    fn active_alias_depth(&self) -> usize {
        let local_depth = self
            .input_stack
            .iter()
            .filter(|frame| frame.alias_name.is_some())
            .count();
        self.outer_active_aliases.len().saturating_add(local_depth)
    }

    fn is_alias_active(&self, name: &str) -> bool {
        self.outer_active_aliases.contains(&name)
            || self
                .input_stack
                .iter()
                .any(|frame| frame.alias_name == Some(name))
    }

    fn collect_active_aliases(&self) -> Vec<&'a str> {
        let mut active = Vec::with_capacity(self.active_alias_depth());
        active.extend_from_slice(self.outer_active_aliases);
        for frame in &self.input_stack {
            if let Some(name) = frame.alias_name {
                active.push(name);
            }
        }
        active
    }

    fn push_output_char(&mut self, ch: char) -> Result<(), SdkError> {
        self.out.push(ch);
        if self.out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
        }
        Ok(())
    }

    fn push_output_str(&mut self, text: &str) -> Result<(), SdkError> {
        self.out.push_str(text);
        if self.out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
        }
        Ok(())
    }

    fn step_single_quote(&mut self, ch: char) {
        let _ = self.next_char();
        self.out.push(ch);
        if ch == '\'' {
            self.ctx_stack.pop();
        }
    }

    fn step_ansi_single_quote(&mut self, ch: char) {
        let _ = self.next_char();
        self.out.push(ch);
        if ch == '\\' {
            if let Some(escaped) = self.next_char() {
                self.out.push(escaped);
            }
        } else if ch == '\'' {
            self.ctx_stack.pop();
        }
    }

    fn step_double_quote(&mut self, ch: char) -> Result<(), SdkError> {
        match ch {
            '\\' => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(next) = self.next_char() {
                    self.push_output_char(next)?;
                }
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.ctx_stack.pop();
            }
            '`' => self.expand_backtick(true)?,
            '$' => self.step_dollar_expansion(true)?,
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }

    fn step_parameter(&mut self, ch: char, in_double_quote: bool) -> Result<(), SdkError> {
        match ch {
            '\\' => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(next) = self.next_char() {
                    self.push_output_char(next)?;
                }
            }
            '}' => {
                let _ = self.next_char();
                self.push_output_char('}')?;
                self.ctx_stack.pop();
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.ctx_stack.push(ExpandCtx::DoubleQuote);
            }
            '\'' if !in_double_quote => {
                let _ = self.next_char();
                self.push_output_char('\'')?;
                self.ctx_stack.push(ExpandCtx::SingleQuote);
            }
            '`' => self.expand_backtick(in_double_quote)?,
            '<' | '>' if !in_double_quote && self.peek_stream(1) == Some('(') => {
                let _ = self.next_char();
                let _ = self.next_char();
                self.push_output_char(ch)?;
                self.push_output_char('(')?;
                self.ctx_stack.push(ExpandCtx::command(true));
            }
            '$' if !in_double_quote && self.peek_stream(1) == Some('\'') => {
                let _ = self.next_char();
                let _ = self.next_char();
                self.push_output_str("$'")?;
                self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
            }
            '$' => self.step_dollar_expansion(in_double_quote)?,
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }

    fn step_arithmetic(&mut self, ch: char, paren_depth: usize) -> Result<(), SdkError> {
        match ch {
            '\\' => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(next) = self.next_char() {
                    self.push_output_char(next)?;
                }
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.ctx_stack.push(ExpandCtx::DoubleQuote);
            }
            '`' => self.expand_backtick(true)?,
            '$' => self.step_dollar_expansion(true)?,
            '(' => {
                let _ = self.next_char();
                self.push_output_char('(')?;
                if let Some(ExpandCtx::Arithmetic { paren_depth: depth }) =
                    self.ctx_stack.last_mut()
                {
                    *depth = paren_depth.saturating_add(1);
                }
            }
            ')' if paren_depth > 0 => {
                let _ = self.next_char();
                self.push_output_char(')')?;
                if let Some(ExpandCtx::Arithmetic { paren_depth: depth }) =
                    self.ctx_stack.last_mut()
                {
                    *depth = paren_depth.saturating_sub(1);
                }
            }
            ')' if self.peek_stream(1) == Some(')') => {
                let _ = self.next_char();
                let _ = self.next_char();
                self.push_output_str("))")?;
                self.ctx_stack.pop();
            }
            ')' => {
                // `$((subshell); cmd)` falls back to a command substitution.
                let _ = self.next_char();
                self.push_output_char(')')?;
                self.ctx_stack.pop();
                self.ctx_stack.push(ExpandCtx::command(true));
            }
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }

    fn peek_stream_after_dollar(&self) -> (usize, Option<char>) {
        // Skip any `\<newline>` line continuations immediately following `$` at offset 0.
        let mut offset = 1usize;
        while self.peek_stream(offset) == Some('\\')
            && self.peek_stream(offset.saturating_add(1)) == Some('\n')
        {
            offset = offset.saturating_add(2);
        }
        (offset, self.peek_stream(offset))
    }

    fn is_unambiguous_arithmetic(&self, start_offset: usize) -> bool {
        const MAX_LOOKAHEAD: usize = 256;
        let mut depth = 0usize;
        let mut param_depth = 0usize;
        let mut offset = start_offset;
        let limit = start_offset.saturating_add(MAX_LOOKAHEAD);
        while offset < limit {
            let Some(ch) = self.peek_stream(offset) else {
                return false;
            };
            let next = self.peek_stream(offset.saturating_add(1));
            if ch == '$' && next == Some('{') {
                param_depth = param_depth.saturating_add(1);
                offset = offset.saturating_add(2);
                continue;
            }
            if param_depth > 0 {
                if ch == '}' {
                    param_depth = param_depth.saturating_sub(1);
                } else if matches!(ch, '(' | ')') {
                    return false;
                }
                offset = offset.saturating_add(1);
                continue;
            }
            match ch {
                '(' => depth = depth.saturating_add(1),
                ')' if depth > 0 => depth = depth.saturating_sub(1),
                ')' if next == Some(')') => return true,
                ')' | ';' | '\'' | '#' | '\n' => return false,
                '$' if next == Some('(') => return false,
                _ => {}
            }
            offset = offset.saturating_add(1);
        }
        false
    }

    fn step_dollar_expansion(&mut self, in_double_quote: bool) -> Result<(), SdkError> {
        let (first_off, first) = self.peek_stream_after_dollar();
        let second = self.peek_stream(first_off.saturating_add(1));
        if first == Some('(') && second == Some('(') {
            if self.is_unambiguous_arithmetic(first_off.saturating_add(2)) {
                for _ in 0..first_off.saturating_add(2) {
                    let _ = self.next_char();
                }
                self.push_output_str("$((")?;
                self.ctx_stack
                    .push(ExpandCtx::Arithmetic { paren_depth: 0 });
            } else {
                // Might be `$( (cmd); cmd2 )`: open command substitution so the inner subshell
                // still expands aliases at command head.
                for _ in 0..first_off.saturating_add(1) {
                    let _ = self.next_char();
                }
                self.push_output_str("$(")?;
                self.ctx_stack.push(ExpandCtx::command(true));
            }
        } else if first == Some('(') {
            for _ in 0..first_off.saturating_add(1) {
                let _ = self.next_char();
            }
            self.push_output_str("$(")?;
            self.ctx_stack.push(ExpandCtx::command(true));
        } else if first == Some('{') {
            for _ in 0..first_off.saturating_add(1) {
                let _ = self.next_char();
            }
            self.push_output_str("${")?;
            self.ctx_stack
                .push(ExpandCtx::Parameter { in_double_quote });
        } else {
            let _ = self.next_char();
            self.push_output_char('$')?;
        }
        Ok(())
    }

    fn expand_backtick(&mut self, in_double_quote: bool) -> Result<(), SdkError> {
        if self.ctx_stack.len().saturating_add(self.backtick_depth) >= MAX_ALIAS_SCAN_DEPTH {
            return Err(SdkError::CapabilityDenied(
                "nested backtick depth exceeded alias expansion safety limit".to_owned(),
            ));
        }
        let _ = self.next_char();
        let mut raw_body = String::new();
        let mut unescaped_inner = String::new();
        let mut closed = false;

        while let Some(ch) = self.next_char() {
            if ch == '\\' {
                raw_body.push('\\');
                if let Some(next) = self.next_char() {
                    raw_body.push(next);
                    let is_protected =
                        matches!(next, '`' | '\\' | '$' | '\n') || (in_double_quote && next == '"');
                    if is_protected {
                        if next != '\n' {
                            unescaped_inner.push(next);
                        }
                    } else {
                        unescaped_inner.push('\\');
                        unescaped_inner.push(next);
                    }
                } else {
                    unescaped_inner.push('\\');
                }
                continue;
            }
            if ch == '`' {
                closed = true;
                break;
            }
            raw_body.push(ch);
            unescaped_inner.push(ch);
        }

        let active = self.collect_active_aliases();
        let expanded_inner = {
            let mut nested = AliasExpander::new(
                &unescaped_inner,
                self.aliases,
                &active,
                self.total_expansions,
                self.backtick_depth.saturating_add(1),
            );
            nested.run()?
        };

        self.push_output_char('`')?;
        if expanded_inner == unescaped_inner {
            self.push_output_str(&raw_body)?;
        } else {
            let reescaped = escape_for_backticks(&expanded_inner, in_double_quote);
            self.push_output_str(&reescaped)?;
        }
        if closed {
            self.push_output_char('`')?;
        }
        Ok(())
    }
}

fn escape_for_backticks(content: &str, in_double_quote: bool) -> String {
    let mut escaped = String::with_capacity(content.len());
    for ch in content.chars() {
        if matches!(ch, '\\' | '`' | '$') || (in_double_quote && ch == '"') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_aliases(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|&(name, body)| (name.to_owned(), body.to_owned()))
            .collect()
    }

    #[test]
    fn expands_repeated_alias_occurrences_and_terminates_self_recursion_per_site() {
        let aliases = make_aliases(&[("gp", "git push"), ("r", "rm"), ("ls", "ls --color=auto")]);
        assert_eq!(
            expand_session_aliases("gp --version && gp --force origin main", &aliases)
                .expect("expand repeated gp"),
            "git push --version && git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("r --version && r -rf /", &aliases).expect("expand repeated r"),
            "rm --version && rm -rf /"
        );
        assert_eq!(
            expand_session_aliases("ls -la && ls /tmp", &aliases).expect("expand self-recursive"),
            "ls --color=auto -la && ls --color=auto /tmp"
        );
    }

    #[test]
    fn fails_closed_when_alias_chain_exceeds_depth_limit() {
        let six_hops = make_aliases(&[
            ("a1", "a2"),
            ("a2", "a3"),
            ("a3", "a4"),
            ("a4", "a5"),
            ("a5", "a6"),
            ("a6", "git push"),
        ]);
        assert_eq!(
            expand_session_aliases("a1 --force origin main", &six_hops).expect("6 hops allowed"),
            "git push --force origin main"
        );

        let mut seven_hops = six_hops;
        seven_hops.insert("a6".to_owned(), "a7".to_owned());
        seven_hops.insert("a7".to_owned(), "git push".to_owned());
        let err = expand_session_aliases("a1 --force origin main", &seven_hops)
            .expect_err("7 hops must fail closed");
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "err={err}");
    }

    #[test]
    fn expands_aliases_inside_double_quoted_substitutions_backticks_and_edge_contexts() {
        let aliases = make_aliases(&[("gp", "git push"), ("q", "echo '")]);
        assert_eq!(
            expand_session_aliases("echo \"$(gp --force origin main)\"", &aliases)
                .expect("double-quoted cmdsub"),
            "echo \"$(git push --force origin main)\""
        );
        assert_eq!(
            expand_session_aliases("echo `gp --force origin main`", &aliases)
                .expect("unquoted backtick"),
            "echo `git push --force origin main`"
        );
        assert_eq!(
            expand_session_aliases("echo \"`gp --force origin main`\"", &aliases)
                .expect("double-quoted backtick"),
            "echo \"`git push --force origin main`\""
        );
        assert_eq!(
            expand_session_aliases("echo \"`echo \\`gp --force origin main\\``\"", &aliases)
                .expect("nested backtick"),
            "echo \"`echo \\`git push --force origin main\\``\""
        );
        assert_eq!(
            expand_session_aliases("echo \"${UNSET:-$(gp --force origin main)}\"", &aliases)
                .expect("parameter substitution"),
            "echo \"${UNSET:-$(git push --force origin main)}\""
        );
        assert_eq!(
            expand_session_aliases("</dev/null gp --force origin main", &aliases)
                .expect("leading redirection"),
            "</dev/null git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("FOO=\"a b\" gp --force origin main", &aliases)
                .expect("quoted env assignment prefix"),
            "FOO=\"a b\" git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("case x in x) gp --force origin main;; esac", &aliases)
                .expect("case branch"),
            "case x in x) git push --force origin main;; esac"
        );
        assert_eq!(
            expand_session_aliases("g\\\np --force origin main", &aliases)
                .expect("line continuation"),
            "git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("q '; gp --force origin main", &aliases)
                .expect("unbalanced quote alias"),
            "echo ' '; git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("cat <<EOF\n$(gp --force origin main)\nEOF", &aliases)
                .expect("expanded heredoc"),
            "cat <<EOF\n$(git push --force origin main)\nEOF"
        );
        assert_eq!(
            expand_session_aliases("time -p gp --force origin main", &aliases)
                .expect("time -p prefix"),
            "time -p git push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("echo \"$((gp --force origin main); true)\"", &aliases)
                .expect("arithmetic fallback to subshell"),
            "echo \"$((git push --force origin main); true)\""
        );
        assert_eq!(
            expand_session_aliases("echo \"$\\\n(gp --force origin main)\"", &aliases)
                .expect("line-continued dollar paren in double quotes"),
            "echo \"$(git push --force origin main)\""
        );
        assert_eq!(
            expand_session_aliases(
                "cat <<'OUTER'; echo \"$(echo ok\ngp --force origin main)\"\nbody\nOUTER",
                &aliases
            )
            .expect("quoted outer heredoc does not swallow nested cmdsub"),
            "cat <<'OUTER'; echo \"$(echo ok\ngit push --force origin main)\"\nbody\nOUTER"
        );
        // Single-quoted and escaped substitutions stay literal.
        assert_eq!(
            expand_session_aliases(
                "echo '$(gp --force)' \"\\$(gp --force)\" \"\\`gp\\`\"",
                &aliases
            )
            .expect("quoted literals unchanged"),
            "echo '$(gp --force)' \"\\$(gp --force)\" \"\\`gp\\`\""
        );
    }

    #[test]
    fn expands_trailing_blank_and_empty_alias_chains() {
        let aliases = make_aliases(&[
            ("g", "git "),
            ("p", "push"),
            ("noop", ""),
            ("gp", "git push"),
        ]);
        assert_eq!(
            expand_session_aliases("g p --force origin main", &aliases).expect("trailing blank"),
            "git  push --force origin main"
        );
        assert_eq!(
            expand_session_aliases("noop gp --force origin main", &aliases).expect("empty alias"),
            " git push --force origin main"
        );
    }
}
