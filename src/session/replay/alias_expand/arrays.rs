//! Array-literal (`name=(...)`) and array-subscript (`name[...]=` / `[...]=`) stepping for
//! [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{AliasExpander, ExpandCtx, WordPos};

impl AliasExpander<'_, '_> {
    fn set_array_literal_word_pos(&mut self, next_pos: WordPos) {
        if let Some(ExpandCtx::ArrayLiteral { word_pos }) = self.ctx_stack.last_mut() {
            *word_pos = next_pos;
        }
    }

    pub(super) fn step_array_literal(
        &mut self,
        ch: char,
        word_pos: WordPos,
    ) -> Result<(), SdkError> {
        if matches!(ch, ' ' | '\t' | '\r') {
            let _ = self.next_char();
            self.push_output_char(ch)?;
            self.set_array_literal_word_pos(WordPos::Start);
            return Ok(());
        }
        if ch == '\n' {
            let _ = self.next_char();
            self.push_output_char('\n')?;
            self.set_array_literal_word_pos(WordPos::Start);
            if !self.pending_heredocs.is_empty() {
                let parent_depth = self.ctx_stack.len().saturating_sub(1);
                self.expand_pending_heredocs_for_depth(parent_depth)?;
            }
            return Ok(());
        }
        if ch == '\\' && self.peek_stream(1) == Some('\n') {
            let _ = self.next_char();
            let _ = self.next_char();
            self.push_output_str("\\\n")?;
            return Ok(());
        }
        if ch == '#' && word_pos == WordPos::Start {
            while let Some(comment_ch) = self.peek_stream(0) {
                if comment_ch == '\n' {
                    break;
                }
                let _ = self.next_char();
                self.push_output_char(comment_ch)?;
            }
            return Ok(());
        }
        match ch {
            '(' => {
                return Err(SdkError::CapabilityDenied(
                    "nested `(` inside array literal is disallowed while persistent shell aliases are active"
                        .to_owned(),
                ));
            }
            '[' if word_pos == WordPos::Start => {
                let _ = self.next_char();
                self.push_output_char('[')?;
                self.set_array_literal_word_pos(WordPos::Mid);
                self.ctx_stack.push(ExpandCtx::ArraySubscript {
                    bracket_depth: 1,
                    in_array_literal: true,
                });
            }
            ')' => {
                let _ = self.next_char();
                self.push_output_char(')')?;
                self.ctx_stack.pop();
            }
            '\'' => {
                let _ = self.next_char();
                self.push_output_char('\'')?;
                self.set_array_literal_word_pos(WordPos::Mid);
                self.ctx_stack.push(ExpandCtx::SingleQuote);
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.set_array_literal_word_pos(WordPos::Mid);
                self.ctx_stack.push(ExpandCtx::DoubleQuote);
            }
            '`' => {
                self.set_array_literal_word_pos(WordPos::Mid);
                self.expand_backtick(false)?;
            }
            '<' | '>' => {
                let paren_off = self.skip_stream_continuations(1);
                if self.peek_stream(paren_off) == Some('(') {
                    for _ in 0..paren_off.saturating_add(1) {
                        if let Some(item) = self.next_char() {
                            self.push_output_char(item)?;
                        }
                    }
                    self.set_array_literal_word_pos(WordPos::Mid);
                    self.ctx_stack.push(ExpandCtx::command(true));
                } else if ch == '<' && self.peek_stream(paren_off) == Some('<') {
                    return Err(SdkError::CapabilityDenied(
                        "`<<` inside array literal is disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                } else {
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                    self.set_array_literal_word_pos(WordPos::Mid);
                }
            }
            '$' => {
                let (first_off, after_dollar) = self.peek_stream_after_dollar();
                self.set_array_literal_word_pos(WordPos::Mid);
                if after_dollar == Some('\'') {
                    for _ in 0..first_off.saturating_add(1) {
                        let _ = self.next_char();
                    }
                    self.push_output_str("$'")?;
                    self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
                } else if matches!(after_dollar, Some('(' | '{' | '[')) {
                    self.step_dollar_expansion(false)?;
                } else {
                    let _ = self.next_char();
                    self.push_output_char('$')?;
                }
            }
            '\\' => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(escaped) = self.next_char() {
                    self.push_output_char(escaped)?;
                }
                self.set_array_literal_word_pos(WordPos::Mid);
            }
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
                self.set_array_literal_word_pos(WordPos::Mid);
            }
        }
        Ok(())
    }

    pub(super) fn step_array_subscript(
        &mut self,
        ch: char,
        bracket_depth: usize,
        in_array_literal: bool,
    ) -> Result<(), SdkError> {
        match ch {
            '(' | ')' => {
                return Err(SdkError::CapabilityDenied(
                    "unquoted parentheses inside array subscript are disallowed while persistent shell aliases are active"
                        .to_owned(),
                ));
            }
            '\\' => {
                let _ = self.next_char();
                self.push_output_char('\\')?;
                if let Some(next) = self.next_char() {
                    self.push_output_char(next)?;
                }
            }
            '\'' => {
                let _ = self.next_char();
                self.push_output_char('\'')?;
                self.ctx_stack.push(ExpandCtx::SingleQuote);
            }
            '"' => {
                let _ = self.next_char();
                self.push_output_char('"')?;
                self.ctx_stack.push(ExpandCtx::DoubleQuote);
            }
            '`' => self.expand_backtick(false)?,
            '<' | '>' => {
                let paren_off = self.skip_stream_continuations(1);
                if self.peek_stream(paren_off) == Some('(') {
                    for _ in 0..paren_off.saturating_add(1) {
                        if let Some(item) = self.next_char() {
                            self.push_output_char(item)?;
                        }
                    }
                    self.ctx_stack.push(ExpandCtx::command(true));
                } else if ch == '<' && self.peek_stream(paren_off) == Some('<') {
                    return Err(SdkError::CapabilityDenied(
                        "`<<` inside array subscript is disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                } else {
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
            }
            '$' => {
                let (first_off, after_dollar) = self.peek_stream_after_dollar();
                if after_dollar == Some('\'') {
                    for _ in 0..first_off.saturating_add(1) {
                        let _ = self.next_char();
                    }
                    self.push_output_str("$'")?;
                    self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
                } else if matches!(after_dollar, Some('(' | '{' | '[')) {
                    self.step_dollar_expansion(false)?;
                } else {
                    let _ = self.next_char();
                    self.push_output_char('$')?;
                }
            }
            '[' => {
                let _ = self.next_char();
                self.push_output_char('[')?;
                if let Some(ExpandCtx::ArraySubscript {
                    bracket_depth: depth,
                    ..
                }) = self.ctx_stack.last_mut()
                {
                    *depth = bracket_depth.saturating_add(1);
                }
            }
            ']' if bracket_depth > 1 => {
                let _ = self.next_char();
                self.push_output_char(']')?;
                if let Some(ExpandCtx::ArraySubscript {
                    bracket_depth: depth,
                    ..
                }) = self.ctx_stack.last_mut()
                {
                    *depth = bracket_depth.saturating_sub(1);
                }
            }
            ']' => {
                let _ = self.next_char();
                self.push_output_char(']')?;
                self.ctx_stack.pop();
                if in_array_literal {
                    self.set_array_literal_word_pos(WordPos::Mid);
                } else {
                    self.consume_stream_continuations()?;
                    if self.peek_stream(0) == Some('+') {
                        if let Some(plus) = self.next_char() {
                            self.push_output_char(plus)?;
                        }
                        self.consume_stream_continuations()?;
                    }
                    if self.peek_stream(0) == Some('=') {
                        if let Some(eq_ch) = self.next_char() {
                            self.push_output_char(eq_ch)?;
                        }
                        self.consume_stream_continuations()?;
                        if self.peek_stream(0) == Some('(') {
                            if let Some(open) = self.next_char() {
                                self.push_output_char(open)?;
                            }
                            self.ctx_stack.push(ExpandCtx::ArrayLiteral {
                                word_pos: WordPos::Start,
                            });
                        }
                    }
                }
            }
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }
}
