//! Here-document delimiter decoding and body substitution expansion for [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{
    AliasExpander, MAX_ALIAS_EXPANSION_STEPS, MAX_ALIAS_SCAN_DEPTH, MAX_EXPANDED_COMMAND_BYTES,
    PendingHeredoc,
};

impl AliasExpander<'_, '_> {
    pub(super) fn read_heredoc_op_and_emit(&mut self) -> Result<(), SdkError> {
        let _ = self.next_char();
        let _ = self.next_char();
        self.push_output_str("<<")?;
        let strips_tabs = self.peek_stream(0) == Some('-');
        if strips_tabs {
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
        Ok(())
    }

    fn consume_and_decode_ansi_c_quote_body(
        &mut self,
        delimiter: &mut String,
    ) -> Result<(), SdkError> {
        let _ = self.next_char();
        self.push_output_char('\'')?;
        while let Some(ch) = self.next_char() {
            self.push_output_char(ch)?;
            if ch == '\'' {
                break;
            }
            if ch != '\\' {
                delimiter.push(ch);
                continue;
            }
            let Some(esc) = self.next_char() else {
                delimiter.push('\\');
                break;
            };
            self.push_output_char(esc)?;
            match esc {
                'a' => delimiter.push('\x07'),
                'b' => delimiter.push('\x08'),
                'e' | 'E' => delimiter.push('\x1b'),
                'f' => delimiter.push('\x0c'),
                'n' => delimiter.push('\n'),
                'r' => delimiter.push('\r'),
                't' => delimiter.push('\t'),
                'v' => delimiter.push('\x0b'),
                '\\' | '\'' | '"' | '?' => delimiter.push(esc),
                'x' => {
                    if let Some(val) = self.consume_ansi_hex(2)? {
                        if let Ok(byte) = u8::try_from(val & 0xff) {
                            delimiter.push(char::from(byte));
                        }
                    } else {
                        delimiter.push('\\');
                        delimiter.push('x');
                    }
                }
                'u' => {
                    if let Some(val) = self.consume_ansi_hex(4)? {
                        if let Some(decoded) = char::from_u32(val) {
                            delimiter.push(decoded);
                        }
                    } else {
                        delimiter.push('\\');
                        delimiter.push('u');
                    }
                }
                'U' => {
                    if let Some(val) = self.consume_ansi_hex(8)? {
                        if let Some(decoded) = char::from_u32(val) {
                            delimiter.push(decoded);
                        }
                    } else {
                        delimiter.push('\\');
                        delimiter.push('U');
                    }
                }
                '0'..='7' => {
                    let mut val = esc.to_digit(8).unwrap_or(0);
                    for _ in 0..2 {
                        let Some(digit) = self
                            .peek_stream(0)
                            .and_then(|next| next.to_digit(8).map(|parsed| (next, parsed)))
                        else {
                            break;
                        };
                        let _ = self.next_char();
                        self.push_output_char(digit.0)?;
                        val = (val << 3) | digit.1;
                    }
                    if let Ok(byte) = u8::try_from(val & 0xff) {
                        delimiter.push(char::from(byte));
                    }
                }
                'c' => {
                    if let Some(ctrl) = self.next_char() {
                        self.push_output_char(ctrl)?;
                        if let Ok(byte) = u8::try_from(u32::from(ctrl.to_ascii_uppercase())) {
                            delimiter.push(char::from(byte ^ 0x40));
                        }
                    } else {
                        delimiter.push('\\');
                        delimiter.push('c');
                    }
                }
                other => {
                    delimiter.push('\\');
                    delimiter.push(other);
                }
            }
        }
        Ok(())
    }

    fn consume_ansi_hex(&mut self, max_digits: usize) -> Result<Option<u32>, SdkError> {
        let mut val = 0_u32;
        let mut count = 0usize;
        while count < max_digits {
            let Some((ch, digit)) = self
                .peek_stream(0)
                .and_then(|next| next.to_digit(16).map(|parsed| (next, parsed)))
            else {
                break;
            };
            let _ = self.next_char();
            self.push_output_char(ch)?;
            val = (val << 4) | digit;
            count = count.saturating_add(1);
        }
        Ok((count > 0).then_some(val))
    }

    pub(super) fn expand_pending_heredocs(&mut self) -> Result<(), SdkError> {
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
