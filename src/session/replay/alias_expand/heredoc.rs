//! Here-document delimiter decoding and body substitution expansion for [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{
    AliasExpander, MAX_ALIAS_EXPANSION_STEPS, MAX_ALIAS_SCAN_DEPTH, MAX_EXPANDED_COMMAND_BYTES,
    PendingHeredoc,
};

impl AliasExpander<'_, '_> {
    pub(super) fn read_heredoc_op_and_emit(&mut self) -> Result<bool, SdkError> {
        if let Some(first) = self.next_char() {
            self.push_output_char(first)?;
        }
        self.consume_stream_continuations()?;
        if let Some(second) = self.next_char() {
            self.push_output_char(second)?;
        }
        let dash_off = self.skip_stream_continuations(0);
        let strips_tabs = self.peek_stream(dash_off) == Some('-');
        if strips_tabs {
            self.consume_stream_continuations()?;
            let _ = self.next_char();
            self.push_output_char('-')?;
        }
        loop {
            if self.peek_stream(0) == Some('\\') && self.peek_stream(1) == Some('\n') {
                let _ = self.next_char();
                let _ = self.next_char();
                self.push_output_str("\\\n")?;
                continue;
            }
            if matches!(self.peek_stream(0), Some(' ' | '\t')) {
                if let Some(blank) = self.next_char() {
                    self.push_output_char(blank)?;
                }
                continue;
            }
            break;
        }
        let mut delimiter = String::new();
        let mut has_quotes = false;
        let mut saw_delimiter = false;
        let mut quote: Option<char> = None;
        while let Some(ch) = self.peek_stream(0) {
            match (quote, ch) {
                (None, _)
                    if matches!(
                        ch,
                        ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')'
                    ) =>
                {
                    break;
                }
                (None, '#') if !saw_delimiter => break,
                (None, '$') => {
                    let (after_off, after_dollar) = self.peek_stream_after_dollar();
                    if after_dollar == Some('\'') {
                        has_quotes = true;
                        saw_delimiter = true;
                        for _ in 0..after_off {
                            if let Some(item) = self.next_char() {
                                self.push_output_char(item)?;
                            }
                        }
                        self.consume_and_decode_ansi_c_quote_body(&mut delimiter)?;
                    } else if after_dollar == Some('"') {
                        has_quotes = true;
                        saw_delimiter = true;
                        for _ in 0..after_off {
                            if let Some(item) = self.next_char() {
                                self.push_output_char(item)?;
                            }
                        }
                    } else {
                        saw_delimiter = true;
                        let _ = self.next_char();
                        self.push_output_char('$')?;
                        delimiter.push('$');
                    }
                }
                (None, '\'' | '"') => {
                    has_quotes = true;
                    saw_delimiter = true;
                    quote = Some(ch);
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
                (Some(open), _) if ch == open => {
                    quote = None;
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
                (None | Some('"'), '\\') if self.peek_stream(1) == Some('\n') => {
                    let _ = self.next_char();
                    let _ = self.next_char();
                    self.push_output_str("\\\n")?;
                }
                (None | Some('"'), '\\') => {
                    has_quotes = true;
                    saw_delimiter = true;
                    let _ = self.next_char();
                    self.push_output_char('\\')?;
                    if let Some(next) = self.next_char() {
                        self.push_output_char(next)?;
                        if quote.is_some() && !matches!(next, '$' | '`' | '"' | '\\') {
                            delimiter.push('\\');
                        }
                        delimiter.push(next);
                    }
                }
                _ => {
                    saw_delimiter = true;
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                    delimiter.push(ch);
                }
            }
        }
        if saw_delimiter {
            if self.pending_heredocs.len() >= MAX_ALIAS_SCAN_DEPTH {
                return Err(SdkError::CapabilityDenied(
                    "here-document count exceeded alias expansion safety limit".to_owned(),
                ));
            }
            self.pending_heredocs.push(PendingHeredoc {
                delimiter,
                strips_tabs,
                is_expanded: !has_quotes,
                ctx_depth: self.ctx_stack.len(),
            });
        }
        Ok(saw_delimiter)
    }

    fn consume_and_decode_ansi_c_quote_body(
        &mut self,
        delimiter: &mut String,
    ) -> Result<(), SdkError> {
        let _ = self.next_char();
        self.push_output_char('\'')?;
        let mut raw = Vec::new();
        while let Some(ch) = self.next_char() {
            self.push_output_char(ch)?;
            raw.push(ch);
            if ch == '\'' {
                break;
            }
            if ch == '\\' {
                if let Some(escaped) = self.next_char() {
                    self.push_output_char(escaped)?;
                    raw.push(escaped);
                } else {
                    break;
                }
            }
        }
        let _ = crate::policy::read_ansi_quote(&raw, delimiter);
        Ok(())
    }

    pub(super) fn expand_pending_heredocs(&mut self) -> Result<(), SdkError> {
        self.expand_pending_heredocs_for_depth(self.ctx_stack.len())
    }

    pub(super) fn expand_pending_heredocs_for_depth(
        &mut self,
        target_depth: usize,
    ) -> Result<(), SdkError> {
        let mut remaining = Vec::new();
        let mut docs = Vec::new();
        for doc in self.pending_heredocs.drain(..) {
            if doc.ctx_depth == target_depth {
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
            let Some(delim) = delimiter_line else {
                return Err(SdkError::CapabilityDenied(
                    "unterminated here-document while persistent shell aliases are active"
                        .to_owned(),
                ));
            };
            self.push_output_str(&delim)?;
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
            self.total_steps,
            self.backtick_depth.saturating_add(1),
        );
        sub.ctx_stack.clear();
        let mut out = String::with_capacity(body.len());
        while let Some(ch) = sub.peek_stream(0) {
            *sub.total_steps = sub.total_steps.saturating_add(1);
            if *sub.total_steps > MAX_ALIAS_EXPANSION_STEPS {
                return Err(SdkError::CapabilityDenied(
                    "persisted shell alias expansion exceeded maximum step budget".to_owned(),
                ));
            }
            if out.len() > MAX_EXPANDED_COMMAND_BYTES {
                return Err(SdkError::CapabilityDenied(
                    "expanded shell command with persisted aliases exceeded safety limit"
                        .to_owned(),
                ));
            }
            let consumed_before = sub.chars_consumed;
            match ch {
                '\\' => {
                    let _ = sub.next_char();
                    out.push('\\');
                    if let Some(next) = sub.next_char() {
                        out.push(next);
                    }
                }
                '`' => {
                    sub.out.clear();
                    sub.expand_backtick(false)?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                '$' => {
                    sub.out.clear();
                    sub.step_dollar_expansion(true)?;
                    sub.run_until_ctx_empty()?;
                    out.push_str(&sub.out);
                    sub.out.clear();
                }
                other => {
                    let _ = sub.next_char();
                    out.push(other);
                }
            }
            if sub.chars_consumed == consumed_before {
                return Err(SdkError::CapabilityDenied(
                    "persisted shell alias expansion failed to make forward progress".to_owned(),
                ));
            }
        }
        if out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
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
            self.step_ctx_checked(ctx, ch)?;
        }
        Ok(())
    }
}
