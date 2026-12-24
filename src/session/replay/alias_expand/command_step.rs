//! Command-mode stepping and here-document expansion for [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{
    AliasExpander, ExpandCtx, InputFrame, MAX_ALIAS_EXPANSION_DEPTH, MAX_ALIAS_SCAN_DEPTH,
    MAX_EXPANDED_COMMAND_BYTES, MAX_TOTAL_ALIAS_EXPANSIONS, PendingHeredoc, RedirState,
};
use crate::session::is_safe_posix_ident;

impl AliasExpander<'_, '_> {
    pub(super) fn step_command(&mut self, ch: char) -> Result<(), SdkError> {
        let Some(ExpandCtx::Command {
            at_cmd_head,
            redir_state,
            in_assignment_rhs,
            after_time,
            after_function_kw,
            after_function_name,
            is_cmd_sub,
            paren_depth,
            in_case_pattern,
            case_depth,
        }) = self.ctx_stack.last().copied()
        else {
            return Ok(());
        };

        if matches!(ch, ' ' | '\t' | '\r') {
            let _ = self.next_char();
            self.push_output_char(ch)?;
            if let Some(ExpandCtx::Command {
                redir_state: redir,
                in_assignment_rhs: assign_rhs,
                ..
            }) = self.ctx_stack.last_mut()
            {
                if *redir == RedirState::InTarget {
                    *redir = RedirState::None;
                }
                *assign_rhs = false;
            }
            return Ok(());
        }

        if ch == '\n' {
            let _ = self.next_char();
            self.push_output_char('\n')?;
            if !self.pending_heredocs.is_empty() {
                self.expand_pending_heredocs()?;
            }
            if let Some(ExpandCtx::Command {
                at_cmd_head: head,
                redir_state: redir,
                in_assignment_rhs: assign_rhs,
                after_time: time_flag,
                after_function_kw: fn_kw,
                ..
            }) = self.ctx_stack.last_mut()
            {
                *head = true;
                *redir = RedirState::None;
                *assign_rhs = false;
                *time_flag = false;
                *fn_kw = false;
            }
            return Ok(());
        }

        if ch == '#' && at_cmd_head && redir_state == RedirState::None && !in_assignment_rhs {
            while let Some(comment_ch) = self.peek_top(0) {
                if comment_ch == '\n' {
                    break;
                }
                let _ = self.next_char();
                self.push_output_char(comment_ch)?;
            }
            return Ok(());
        }

        if self.try_step_command_operator(
            ch,
            after_function_name,
            is_cmd_sub,
            paren_depth,
            in_case_pattern,
            case_depth,
        )? {
            return Ok(());
        }

        // Read an unquoted bare word segment (handling `\<newline>` continuations inside the word).
        let (word, raw_word) = self.read_unquoted_word_segment();
        if word.is_empty() {
            // Pure line continuation `\<newline>` before whitespace/operator: preserve state.
            self.push_output_str(&raw_word)?;
            return Ok(());
        }
        let next_after = self.peek_stream(0);
        let glued_to_quote_or_expansion = matches!(next_after, Some('\'' | '"' | '\\' | '`' | '$'));

        // Handle fd-prefixed redirections (`2>/dev/null`, `0<in`) without losing `at_cmd_head`.
        if !glued_to_quote_or_expansion
            && word.bytes().all(|byte| byte.is_ascii_digit())
            && matches!(next_after, Some('<' | '>'))
        {
            self.push_output_str(&raw_word)?;
            return Ok(());
        }

        if redir_state != RedirState::None {
            self.push_output_str(&raw_word)?;
            if let Some(ExpandCtx::Command {
                redir_state: redir, ..
            }) = self.ctx_stack.last_mut()
            {
                *redir = RedirState::InTarget;
            }
            return Ok(());
        }

        if in_assignment_rhs {
            self.push_output_str(&raw_word)?;
            return Ok(());
        }

        if at_cmd_head && !in_case_pattern && !after_function_kw && !glued_to_quote_or_expansion {
            if let Some((alias_key, body)) = self.aliases.get_key_value(word.as_str()) {
                if !self.is_alias_active(alias_key.as_str()) {
                    if self.active_alias_depth() >= MAX_ALIAS_EXPANSION_DEPTH {
                        return Err(SdkError::CapabilityDenied(format!(
                            "persisted shell alias expansion exceeded maximum chain depth ({MAX_ALIAS_EXPANSION_DEPTH})"
                        )));
                    }
                    *self.total_expansions = self.total_expansions.saturating_add(1);
                    if *self.total_expansions > MAX_TOTAL_ALIAS_EXPANSIONS {
                        return Err(SdkError::CapabilityDenied(format!(
                            "persisted shell alias expansion exceeded maximum substitution count ({MAX_TOTAL_ALIAS_EXPANSIONS})"
                        )));
                    }
                    self.input_stack.push(InputFrame {
                        alias_name: Some(alias_key.as_str()),
                        chars: body.chars().collect(),
                        pos: 0,
                        ends_with_blank: body.ends_with([' ', '\t']),
                    });
                    return Ok(());
                }
            }
        }

        self.push_output_str(&raw_word)?;
        if glued_to_quote_or_expansion {
            let is_leading_assignment = at_cmd_head
                && word
                    .split_once('=')
                    .is_some_and(|(lhs, _)| is_safe_posix_ident(lhs));
            if is_leading_assignment {
                if let Some(ExpandCtx::Command {
                    in_assignment_rhs: assign_rhs,
                    ..
                }) = self.ctx_stack.last_mut()
                {
                    *assign_rhs = true;
                }
            } else {
                self.note_word_fragment_consumed();
            }
            return Ok(());
        }

        self.advance_command_state_after_word(&word, next_after, after_time);
        Ok(())
    }

    fn try_step_command_operator(
        &mut self,
        ch: char,
        after_function_name: bool,
        is_cmd_sub: bool,
        paren_depth: usize,
        in_case_pattern: bool,
        case_depth: usize,
    ) -> Result<bool, SdkError> {
        match ch {
            ';' => {
                let _ = self.next_char();
                self.push_output_char(';')?;
                let is_case_term = case_depth > 0 && matches!(self.peek_stream(0), Some(';' | '&'));
                if is_case_term {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                        if second == ';' && self.peek_stream(0) == Some('&') {
                            if let Some(third) = self.next_char() {
                                self.push_output_char(third)?;
                            }
                        }
                    }
                }
                self.reset_after_separator(!is_case_term, is_case_term);
                Ok(true)
            }
            '&' => {
                let _ = self.next_char();
                self.push_output_char('&')?;
                if self.peek_stream(0) == Some('>') {
                    if let Some(gt) = self.next_char() {
                        self.push_output_char(gt)?;
                    }
                    if self.peek_stream(0) == Some('>') {
                        if let Some(gt2) = self.next_char() {
                            self.push_output_char(gt2)?;
                        }
                    }
                    self.set_expect_redir_target();
                    return Ok(true);
                }
                if self.peek_stream(0) == Some('&') {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                    }
                }
                self.reset_after_separator(true, false);
                Ok(true)
            }
            '|' => {
                let _ = self.next_char();
                self.push_output_char('|')?;
                if matches!(self.peek_stream(0), Some('|' | '&')) {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                    }
                }
                self.reset_after_separator(!in_case_pattern, in_case_pattern);
                Ok(true)
            }
            '(' => {
                let _ = self.next_char();
                self.push_output_char('(')?;
                if let Some(ExpandCtx::Command {
                    at_cmd_head: head,
                    redir_state: redir,
                    in_assignment_rhs: assign_rhs,
                    paren_depth: depth,
                    ..
                }) = self.ctx_stack.last_mut()
                {
                    if is_cmd_sub && !in_case_pattern {
                        *depth = paren_depth.saturating_add(1);
                    }
                    if !in_case_pattern {
                        *head = true;
                    }
                    *redir = RedirState::None;
                    *assign_rhs = false;
                }
                Ok(true)
            }
            ')' => {
                let _ = self.next_char();
                self.push_output_char(')')?;
                if in_case_pattern {
                    self.reset_after_separator(true, false);
                } else if is_cmd_sub {
                    if paren_depth > 0 {
                        if let Some(ExpandCtx::Command {
                            paren_depth: depth, ..
                        }) = self.ctx_stack.last_mut()
                        {
                            *depth = paren_depth.saturating_sub(1);
                        }
                    } else {
                        let closing_depth = self.ctx_stack.len();
                        self.pending_heredocs
                            .retain(|doc| doc.ctx_depth < closing_depth);
                        self.ctx_stack.pop();
                    }
                } else if let Some(ExpandCtx::Command {
                    at_cmd_head: head,
                    redir_state: redir,
                    in_assignment_rhs: assign_rhs,
                    ..
                }) = self.ctx_stack.last_mut()
                {
                    *head = after_function_name || *head;
                    *redir = RedirState::None;
                    *assign_rhs = false;
                }
                Ok(true)
            }
            '<' | '>' => {
                if self.peek_stream(1) == Some('(') {
                    let _ = self.next_char();
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                    self.push_output_char('(')?;
                    self.note_word_fragment_consumed();
                    self.ctx_stack.push(ExpandCtx::command(true));
                    return Ok(true);
                }
                if ch == '<' && self.peek_stream(1) == Some('<') && self.peek_stream(2) != Some('<')
                {
                    self.read_heredoc_op_and_emit()?;
                    if let Some(ExpandCtx::Command {
                        redir_state: redir,
                        in_assignment_rhs: assign_rhs,
                        ..
                    }) = self.ctx_stack.last_mut()
                    {
                        *redir = RedirState::None;
                        *assign_rhs = false;
                    }
                    return Ok(true);
                }
                let _ = self.next_char();
                self.push_output_char(ch)?;
                if ch == '<' && self.peek_stream(0) == Some('<') && self.peek_stream(1) == Some('<')
                {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                    }
                    if let Some(third) = self.next_char() {
                        self.push_output_char(third)?;
                    }
                } else if matches!(self.peek_stream(0), Some('<' | '>' | '&' | '|')) {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                    }
                }
                self.set_expect_redir_target();
                Ok(true)
            }
            '`' => {
                self.note_word_fragment_consumed();
                self.expand_backtick(false)?;
                Ok(true)
            }
            '\'' => {
                let _ = self.next_char();
                self.push_output_char('\'')?;
                self.note_word_fragment_consumed();
                self.ctx_stack.push(ExpandCtx::SingleQuote);
                Ok(true)
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.note_word_fragment_consumed();
                self.ctx_stack.push(ExpandCtx::DoubleQuote);
                Ok(true)
            }
            '$' => {
                let (_, after_dollar) = self.peek_stream_after_dollar();
                if after_dollar == Some('\'') {
                    let (first_off, _) = self.peek_stream_after_dollar();
                    for _ in 0..first_off.saturating_add(1) {
                        let _ = self.next_char();
                    }
                    self.push_output_str("$'")?;
                    self.note_word_fragment_consumed();
                    self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
                    return Ok(true);
                }
                if matches!(after_dollar, Some('(' | '{')) {
                    self.note_word_fragment_consumed();
                    self.step_dollar_expansion(false)?;
                    return Ok(true);
                }
                Ok(false)
            }
            '\\' if self.peek_stream(1) != Some('\n') => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(escaped) = self.next_char() {
                    self.push_output_char(escaped)?;
                }
                self.note_word_fragment_consumed();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn reset_after_separator(&mut self, next_head: bool, next_case_pattern: bool) {
        if let Some(ExpandCtx::Command {
            at_cmd_head,
            redir_state,
            in_assignment_rhs,
            after_time,
            after_function_kw,
            after_function_name,
            in_case_pattern,
            ..
        }) = self.ctx_stack.last_mut()
        {
            *at_cmd_head = next_head;
            *redir_state = RedirState::None;
            *in_assignment_rhs = false;
            *after_time = false;
            *after_function_kw = false;
            *after_function_name = false;
            *in_case_pattern = next_case_pattern;
        }
    }

    fn set_expect_redir_target(&mut self) {
        if let Some(ExpandCtx::Command {
            redir_state,
            in_assignment_rhs,
            ..
        }) = self.ctx_stack.last_mut()
        {
            *redir_state = RedirState::ExpectTarget;
            *in_assignment_rhs = false;
        }
    }

    fn advance_command_state_after_word(
        &mut self,
        word: &str,
        next_after: Option<char>,
        was_after_time: bool,
    ) {
        if let Some(ExpandCtx::Command {
            at_cmd_head: head,
            after_time,
            after_function_kw: fn_kw,
            after_function_name: fn_name,
            in_case_pattern: case_pat,
            case_depth: cases,
            ..
        }) = self.ctx_stack.last_mut()
        {
            if was_after_time && matches!(word, "-p" | "--") {
                *after_time = word == "-p";
                *head = true;
                return;
            }
            *after_time = false;
            if *fn_kw {
                *fn_kw = false;
                *fn_name = true;
                *head = false;
                return;
            }
            if *fn_name && word == "{" {
                *fn_name = false;
                *head = true;
                return;
            }
            *fn_name = false;
            if *cases > 0 && word == "in" && !*case_pat {
                *case_pat = true;
                *head = false;
                return;
            }
            if *cases > 0 && word == "esac" {
                *cases = cases.saturating_sub(1);
                *case_pat = false;
                *head = false;
                return;
            }
            if *head {
                if word == "case" {
                    *cases = cases.saturating_add(1);
                    *head = false;
                    return;
                }
                if word == "function" {
                    *fn_kw = true;
                    *head = false;
                    return;
                }
                if word == "time" {
                    *after_time = true;
                    *head = true;
                    return;
                }
                if is_safe_posix_ident(word) && next_after == Some('(') {
                    *fn_name = true;
                    *head = false;
                    return;
                }
                let stays_cmd_head = matches!(
                    word,
                    "!" | "{"
                        | "if"
                        | "then"
                        | "elif"
                        | "else"
                        | "do"
                        | "while"
                        | "until"
                        | "coproc"
                ) || word
                    .split_once('=')
                    .is_some_and(|(lhs, _)| is_safe_posix_ident(lhs));
                *head = stays_cmd_head;
            }
        }
    }

    fn note_word_fragment_consumed(&mut self) {
        if let Some(ExpandCtx::Command {
            at_cmd_head,
            redir_state,
            in_assignment_rhs,
            after_time,
            after_function_kw,
            after_function_name,
            ..
        }) = self.ctx_stack.last_mut()
        {
            if *redir_state != RedirState::None {
                *redir_state = RedirState::InTarget;
            } else if !*in_assignment_rhs {
                *at_cmd_head = false;
            }
            *after_time = false;
            *after_function_kw = false;
            *after_function_name = false;
        }
    }

    fn read_unquoted_word_segment(&mut self) -> (String, String) {
        let mut word = String::new();
        let mut raw = String::new();
        while let Some(ch) = self.peek_top(0) {
            if ch == '\\' && self.peek_top(1) == Some('\n') {
                let _ = self.next_char();
                let _ = self.next_char();
                raw.push('\\');
                raw.push('\n');
                continue;
            }
            if ch.is_whitespace()
                || matches!(
                    ch,
                    ';' | '&' | '|' | '(' | ')' | '<' | '>' | '\'' | '"' | '\\' | '`' | '$'
                )
            {
                break;
            }
            let _ = self.next_char();
            word.push(ch);
            raw.push(ch);
        }
        (word, raw)
    }

    fn read_heredoc_op_and_emit(&mut self) -> Result<(), SdkError> {
        let _ = self.next_char();
        let _ = self.next_char();
        self.push_output_str("<<")?;
        let strips_tabs = self.peek_stream(0) == Some('-');
        if strips_tabs {
            let _ = self.next_char();
            self.push_output_char('-')?;
        }
        while matches!(self.peek_stream(0), Some(' ' | '\t')) {
            if let Some(blank) = self.next_char() {
                self.push_output_char(blank)?;
            }
        }
        let mut delimiter = String::new();
        let mut has_quotes = false;
        let mut quote: Option<char> = None;
        while let Some(ch) = self.peek_stream(0) {
            match (quote, ch) {
                (None, _)
                    if matches!(
                        ch,
                        ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')'
                    ) =>
                {
                    break;
                }
                (None, '\'' | '"') => {
                    has_quotes = true;
                    quote = Some(ch);
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
                (Some(open), _) if ch == open => {
                    quote = None;
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
                (None | Some('"'), '\\') => {
                    has_quotes = true;
                    let _ = self.next_char();
                    self.push_output_char('\\')?;
                    if let Some(next) = self.next_char() {
                        self.push_output_char(next)?;
                        if next != '\n' {
                            if quote.is_some() && !matches!(next, '$' | '`' | '"' | '\\') {
                                delimiter.push('\\');
                            }
                            delimiter.push(next);
                        }
                    }
                }
                _ => {
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                    delimiter.push(ch);
                }
            }
        }
        if !delimiter.is_empty() && self.pending_heredocs.len() < MAX_ALIAS_SCAN_DEPTH {
            self.pending_heredocs.push(PendingHeredoc {
                delimiter,
                strips_tabs,
                is_expanded: !has_quotes,
                ctx_depth: self.ctx_stack.len(),
            });
        }
        Ok(())
    }

    fn expand_pending_heredocs(&mut self) -> Result<(), SdkError> {
        let current_depth = self.ctx_stack.len();
        let mut remaining = Vec::new();
        let mut docs = Vec::new();
        for doc in self.pending_heredocs.drain(..) {
            if doc.ctx_depth == current_depth {
                docs.push(doc);
            } else {
                remaining.push(doc);
            }
        }
        self.pending_heredocs = remaining;
        for doc in docs {
            let mut body_lines = String::new();
            let mut delimiter_line: Option<String> = None;
            let mut continues_line = false;

            while self.peek_stream(0).is_some() {
                let mut line = String::new();
                let mut saw_newline = false;
                while let Some(ch) = self.next_char() {
                    if ch == '\n' {
                        saw_newline = true;
                        break;
                    }
                    line.push(ch);
                }
                let compare_line = if doc.strips_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line.as_str()
                };
                if !continues_line && compare_line == doc.delimiter {
                    if saw_newline {
                        line.push('\n');
                    }
                    delimiter_line = Some(line);
                    break;
                }
                let trailing_backslashes = line.chars().rev().take_while(|&ch| ch == '\\').count();
                continues_line = doc.is_expanded && trailing_backslashes % 2 == 1;
                body_lines.push_str(&line);
                if saw_newline {
                    body_lines.push('\n');
                }
            }

            if doc.is_expanded {
                let expanded_body = self.expand_heredoc_substitutions(&body_lines)?;
                self.push_output_str(&expanded_body)?;
            } else {
                self.push_output_str(&body_lines)?;
            }
            if let Some(delim) = delimiter_line {
                self.push_output_str(&delim)?;
            }
        }
        Ok(())
    }

    fn expand_heredoc_substitutions(&mut self, body: &str) -> Result<String, SdkError> {
        let active = self.collect_active_aliases();
        let mut sub = AliasExpander::new(
            body,
            self.aliases,
            &active,
            self.total_expansions,
            self.backtick_depth.saturating_add(1),
        );
        sub.ctx_stack.clear();
        let mut out = String::with_capacity(body.len());
        while let Some(ch) = sub.next_char() {
            if out.len() > MAX_EXPANDED_COMMAND_BYTES {
                return Err(SdkError::CapabilityDenied(
                    "expanded shell command with persisted aliases exceeded safety limit"
                        .to_owned(),
                ));
            }
            match ch {
                '\\' => {
                    out.push('\\');
                    if let Some(next) = sub.next_char() {
                        out.push(next);
                    }
                }
                '`' => {
                    sub.input_stack.push(InputFrame {
                        alias_name: None,
                        chars: vec!['`'],
                        pos: 0,
                        ends_with_blank: false,
                    });
                    sub.out.clear();
                    sub.expand_backtick(false)?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                '$' if sub.peek_stream(0) == Some('(') && sub.peek_stream(1) == Some('(') => {
                    let _ = sub.next_char();
                    let _ = sub.next_char();
                    sub.out.clear();
                    sub.out.push_str("$((");
                    sub.ctx_stack.push(ExpandCtx::Arithmetic { paren_depth: 0 });
                    sub.run_until_ctx_empty()?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                '$' if sub.peek_stream(0) == Some('(') => {
                    let _ = sub.next_char();
                    sub.out.clear();
                    sub.out.push_str("$(");
                    sub.ctx_stack.push(ExpandCtx::command(true));
                    sub.run_until_ctx_empty()?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                '$' if sub.peek_stream(0) == Some('{') => {
                    let _ = sub.next_char();
                    sub.out.clear();
                    sub.out.push_str("${");
                    sub.ctx_stack.push(ExpandCtx::Parameter {
                        in_double_quote: true,
                    });
                    sub.run_until_ctx_empty()?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                other => out.push(other),
            }
        }
        Ok(out)
    }

    fn run_until_ctx_empty(&mut self) -> Result<(), SdkError> {
        while let Some(&ctx) = self.ctx_stack.last() {
            self.pop_finished_frames();
            let Some(ch) = self.peek_top(0) else {
                break;
            };
            if self.ctx_stack.len().saturating_add(self.backtick_depth) > MAX_ALIAS_SCAN_DEPTH {
                return Err(SdkError::CapabilityDenied(
                    "shell command nesting exceeded alias expansion safety limit".to_owned(),
                ));
            }
            self.step_ctx(ctx, ch)?;
        }
        Ok(())
    }
}
