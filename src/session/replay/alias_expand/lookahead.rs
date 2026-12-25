//! Bounded lookahead scanners for arithmetic parentheses (`$((...))` / `((...))`) and bare
//! Bash array-subscript assignment prefixes (`name[...]=` / `name[...]+=`) in
//! [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{AliasExpander, MAX_ALIAS_EXPANSION_STEPS, MAX_ALIAS_SCAN_DEPTH, WordPos};

#[derive(Clone, Copy, PartialEq, Eq)]
enum LookaheadFrame {
    SingleQuote,
    AnsiSingleQuote,
    DoubleQuote,
    Backtick,
    Parameter {
        in_double_quote: bool,
        in_arithmetic: bool,
    },
    CmdSub {
        paren_depth: usize,
        word_pos: WordPos,
    },
}

impl AliasExpander<'_, '_> {
    fn charge_lookahead_step(&mut self) -> Result<(), SdkError> {
        *self.total_steps = self.total_steps.saturating_add(1);
        if *self.total_steps > MAX_ALIAS_EXPANSION_STEPS {
            return Err(SdkError::CapabilityDenied(
                "persisted shell alias expansion exceeded maximum step budget".to_owned(),
            ));
        }
        Ok(())
    }

    fn step_lookahead_frame(
        &self,
        frames: &mut Vec<LookaheadFrame>,
        offset: &mut usize,
        ch: char,
        next: Option<char>,
    ) -> Result<bool, SdkError> {
        let Some(frame) = frames.last_mut() else {
            return Ok(false);
        };
        match frame {
            LookaheadFrame::SingleQuote => {
                if ch == '\'' {
                    frames.pop();
                }
                *offset = offset.saturating_add(1);
            }
            LookaheadFrame::AnsiSingleQuote => {
                if ch == '\\' && next.is_some() {
                    *offset = offset.saturating_add(2);
                } else {
                    if ch == '\'' {
                        frames.pop();
                    }
                    *offset = offset.saturating_add(1);
                }
            }
            LookaheadFrame::Backtick => {
                if ch == '\\' && next.is_some() {
                    *offset = offset.saturating_add(2);
                } else {
                    if ch == '`' {
                        frames.pop();
                    }
                    *offset = offset.saturating_add(1);
                }
            }
            LookaheadFrame::DoubleQuote => match (ch, next) {
                ('\\', Some(_)) => *offset = offset.saturating_add(2),
                ('"', _) => {
                    frames.pop();
                    *offset = offset.saturating_add(1);
                }
                ('`', _) => {
                    push_frame(frames, LookaheadFrame::Backtick)?;
                    *offset = offset.saturating_add(1);
                }
                ('$', Some('(')) => {
                    push_frame(
                        frames,
                        LookaheadFrame::CmdSub {
                            paren_depth: 0,
                            word_pos: WordPos::Start,
                        },
                    )?;
                    *offset = offset.saturating_add(2);
                }
                ('$', Some('{')) => {
                    push_frame(
                        frames,
                        LookaheadFrame::Parameter {
                            in_double_quote: true,
                            in_arithmetic: false,
                        },
                    )?;
                    *offset = offset.saturating_add(2);
                }
                _ => *offset = offset.saturating_add(1),
            },
            LookaheadFrame::Parameter {
                in_double_quote,
                in_arithmetic,
            } => {
                let in_dq = *in_double_quote;
                let in_arith = *in_arithmetic;
                match (ch, next) {
                    ('\\', Some(_)) => *offset = offset.saturating_add(2),
                    ('}', _) => {
                        frames.pop();
                        *offset = offset.saturating_add(1);
                    }
                    ('(' | ')', _) if in_arith => {
                        return Err(SdkError::CapabilityDenied(
                            "unquoted parentheses inside `${...}` within arithmetic `((...))` are disallowed while persistent shell aliases are active"
                                .to_owned(),
                        ));
                    }
                    ('"', _) => {
                        push_frame(frames, LookaheadFrame::DoubleQuote)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('\'', _) if in_dq => {
                        return Err(SdkError::CapabilityDenied(
                            "single quotes inside double-quoted `${...}` are disallowed while persistent shell aliases are active"
                                .to_owned(),
                        ));
                    }
                    ('\'', _) => {
                        push_frame(frames, LookaheadFrame::SingleQuote)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('`', _) => {
                        push_frame(frames, LookaheadFrame::Backtick)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('$', Some('\'')) if in_dq => {
                        return Err(SdkError::CapabilityDenied(
                            "ANSI-C `$'...'` quotes inside double-quoted `${...}` are disallowed while persistent shell aliases are active"
                                .to_owned(),
                        ));
                    }
                    ('$', Some('\'')) => {
                        push_frame(frames, LookaheadFrame::AnsiSingleQuote)?;
                        *offset = offset.saturating_add(2);
                    }
                    ('$', Some('(')) => {
                        push_frame(
                            frames,
                            LookaheadFrame::CmdSub {
                                paren_depth: 0,
                                word_pos: WordPos::Start,
                            },
                        )?;
                        *offset = offset.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        push_frame(
                            frames,
                            LookaheadFrame::Parameter {
                                in_double_quote: in_dq,
                                in_arithmetic: in_arith,
                            },
                        )?;
                        *offset = offset.saturating_add(2);
                    }
                    ('<' | '>', Some('(')) if !in_dq => {
                        push_frame(
                            frames,
                            LookaheadFrame::CmdSub {
                                paren_depth: 0,
                                word_pos: WordPos::Start,
                            },
                        )?;
                        *offset = offset.saturating_add(2);
                    }
                    _ => *offset = offset.saturating_add(1),
                }
            }
            LookaheadFrame::CmdSub {
                paren_depth,
                word_pos,
            } => {
                let at_start = *word_pos == WordPos::Start;
                if ch == '#' && at_start {
                    while let Some(comment_ch) = self.peek_stream(*offset) {
                        if comment_ch == '\n' {
                            break;
                        }
                        *offset = offset.saturating_add(1);
                    }
                    return Ok(true);
                }
                if at_start && self.stream_matches_keyword(*offset, "case") {
                    return Err(SdkError::CapabilityDenied(
                        "`case` inside command substitution within arithmetic or array subscript is disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                }
                match (ch, next) {
                    ('<', Some('<')) if self.peek_stream(offset.saturating_add(2)) != Some('<') => {
                        return Err(SdkError::CapabilityDenied(
                            "here-documents inside command or process substitutions are disallowed while persistent shell aliases are active"
                                .to_owned(),
                        ));
                    }
                    ('\\', Some(_)) => {
                        *word_pos = WordPos::Mid;
                        *offset = offset.saturating_add(2);
                    }
                    ('\'', _) => {
                        *word_pos = WordPos::Mid;
                        push_frame(frames, LookaheadFrame::SingleQuote)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('"', _) => {
                        *word_pos = WordPos::Mid;
                        push_frame(frames, LookaheadFrame::DoubleQuote)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('`', _) => {
                        *word_pos = WordPos::Mid;
                        push_frame(frames, LookaheadFrame::Backtick)?;
                        *offset = offset.saturating_add(1);
                    }
                    ('$', Some('\'')) => {
                        *word_pos = WordPos::Mid;
                        push_frame(frames, LookaheadFrame::AnsiSingleQuote)?;
                        *offset = offset.saturating_add(2);
                    }
                    ('$' | '<' | '>', Some('(')) => {
                        *word_pos = WordPos::Mid;
                        push_frame(
                            frames,
                            LookaheadFrame::CmdSub {
                                paren_depth: 0,
                                word_pos: WordPos::Start,
                            },
                        )?;
                        *offset = offset.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        *word_pos = WordPos::Mid;
                        push_frame(
                            frames,
                            LookaheadFrame::Parameter {
                                in_double_quote: false,
                                in_arithmetic: false,
                            },
                        )?;
                        *offset = offset.saturating_add(2);
                    }
                    ('(', _) => {
                        *paren_depth = paren_depth.saturating_add(1);
                        *word_pos = WordPos::Start;
                        *offset = offset.saturating_add(1);
                    }
                    (')', _) => {
                        if *paren_depth > 0 {
                            *paren_depth = paren_depth.saturating_sub(1);
                            *word_pos = WordPos::Start;
                        } else {
                            frames.pop();
                        }
                        *offset = offset.saturating_add(1);
                    }
                    (other, _) => {
                        *word_pos = if matches!(
                            other,
                            ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>'
                        ) {
                            WordPos::Start
                        } else {
                            WordPos::Mid
                        };
                        *offset = offset.saturating_add(1);
                    }
                }
            }
        }
        Ok(true)
    }

    /// Return `true` when the balanced expression beginning at `start_offset` (immediately after
    /// `$((` or `((`) closes with `))`, including across newlines, base-radix literals (e.g.
    /// `2#1`, `16#f`), and nested quotes/substitutions.
    ///
    /// Fails closed with [`SdkError::CapabilityDenied`] if an ambiguous unquoted `'`, non-radix
    /// `#`, or disallowed `;` appears directly inside `((` / `$((` (where Bash arithmetic parsing
    /// and subshell fallback diverge).
    pub(super) fn is_unambiguous_arithmetic(
        &mut self,
        start_offset: usize,
        allow_semicolon: bool,
    ) -> Result<bool, SdkError> {
        let mut depth = 0usize;
        let mut offset = start_offset;
        let mut frames: Vec<LookaheadFrame> = Vec::new();
        let mut prev_was_ascii_digit = false;
        while let Some(ch) = self.peek_stream(offset) {
            self.charge_lookahead_step()?;
            let next = self.peek_stream(offset.saturating_add(1));
            let keeps_continuation = matches!(
                frames.last(),
                Some(
                    LookaheadFrame::SingleQuote
                        | LookaheadFrame::AnsiSingleQuote
                        | LookaheadFrame::Backtick
                )
            );
            if !keeps_continuation && ch == '\\' && next == Some('\n') {
                offset = offset.saturating_add(2);
                continue;
            }
            if self.step_lookahead_frame(&mut frames, &mut offset, ch, next)? {
                prev_was_ascii_digit = false;
                continue;
            }
            match (ch, next) {
                ('\\', Some(_)) => {
                    prev_was_ascii_digit = false;
                    offset = offset.saturating_add(2);
                }
                ('"', _) => {
                    prev_was_ascii_digit = false;
                    push_frame(&mut frames, LookaheadFrame::DoubleQuote)?;
                    offset = offset.saturating_add(1);
                }
                ('`', _) => {
                    prev_was_ascii_digit = false;
                    push_frame(&mut frames, LookaheadFrame::Backtick)?;
                    offset = offset.saturating_add(1);
                }
                ('$', Some('(')) => {
                    prev_was_ascii_digit = false;
                    push_frame(
                        &mut frames,
                        LookaheadFrame::CmdSub {
                            paren_depth: 0,
                            word_pos: WordPos::Start,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('$', Some('{')) => {
                    prev_was_ascii_digit = false;
                    push_frame(
                        &mut frames,
                        LookaheadFrame::Parameter {
                            in_double_quote: true,
                            in_arithmetic: true,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('(', _) => {
                    prev_was_ascii_digit = false;
                    depth = depth.saturating_add(1);
                    offset = offset.saturating_add(1);
                }
                (')', _) if depth > 0 => {
                    prev_was_ascii_digit = false;
                    depth = depth.saturating_sub(1);
                    offset = offset.saturating_add(1);
                }
                (')', _) => {
                    let after_close = self.skip_stream_continuations(offset.saturating_add(1));
                    return Ok(self.peek_stream(after_close) == Some(')'));
                }
                ('#', _) if prev_was_ascii_digit => {
                    // Valid Bash arithmetic base-radix literal (e.g. `2#1`, `16#f`, `10#$x`).
                    prev_was_ascii_digit = false;
                    offset = offset.saturating_add(1);
                }
                ('\'', _) => {
                    return Err(SdkError::CapabilityDenied(
                        "ambiguous single quote inside `((...))` while persistent shell aliases are active; separate nested subshells as `( (`"
                            .to_owned(),
                    ));
                }
                ('#', _) => {
                    return Err(SdkError::CapabilityDenied(
                        "ambiguous `#` inside `((...))` while persistent shell aliases are active; separate nested subshells as `( (`"
                            .to_owned(),
                    ));
                }
                (';', _) if !allow_semicolon => {
                    return Err(SdkError::CapabilityDenied(
                        "ambiguous `;` inside `((...))` while persistent shell aliases are active; separate nested subshells as `( (`"
                            .to_owned(),
                    ));
                }
                (other, _) => {
                    prev_was_ascii_digit = other.is_ascii_digit();
                    offset = offset.saturating_add(1);
                }
            }
        }
        Ok(false)
    }

    /// Detect a Bash array-subscript assignment prefix (`name[...]=` or `name[...]+=`) starting
    /// at offset 0 of the stream. When matched, returns the number of stream characters to
    /// consume through the opening `[` inclusive.
    pub(super) fn peek_array_subscript_assignment_prefix(
        &mut self,
    ) -> Result<Option<usize>, SdkError> {
        let mut offset = self.skip_stream_continuations(0);
        let Some(first) = self.peek_stream(offset) else {
            return Ok(None);
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Ok(None);
        }
        offset = offset.saturating_add(1);
        loop {
            offset = self.skip_stream_continuations(offset);
            let Some(ch) = self.peek_stream(offset) else {
                return Ok(None);
            };
            if ch.is_ascii_alphanumeric() || ch == '_' {
                offset = offset.saturating_add(1);
                continue;
            }
            if ch != '[' {
                return Ok(None);
            }
            break;
        }
        let open_bracket_end = offset.saturating_add(1);
        offset = open_bracket_end;
        let mut bracket_depth = 1usize;
        let mut frames: Vec<LookaheadFrame> = Vec::new();
        while let Some(ch) = self.peek_stream(offset) {
            self.charge_lookahead_step()?;
            let next = self.peek_stream(offset.saturating_add(1));
            let keeps_continuation = matches!(
                frames.last(),
                Some(
                    LookaheadFrame::SingleQuote
                        | LookaheadFrame::AnsiSingleQuote
                        | LookaheadFrame::Backtick
                )
            );
            if !keeps_continuation && ch == '\\' && next == Some('\n') {
                offset = offset.saturating_add(2);
                continue;
            }
            if self.step_lookahead_frame(&mut frames, &mut offset, ch, next)? {
                continue;
            }
            match (ch, next) {
                ('\\', Some(_)) => offset = offset.saturating_add(2),
                ('\'', _) => {
                    push_frame(&mut frames, LookaheadFrame::SingleQuote)?;
                    offset = offset.saturating_add(1);
                }
                ('"', _) => {
                    push_frame(&mut frames, LookaheadFrame::DoubleQuote)?;
                    offset = offset.saturating_add(1);
                }
                ('`', _) => {
                    push_frame(&mut frames, LookaheadFrame::Backtick)?;
                    offset = offset.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    push_frame(&mut frames, LookaheadFrame::AnsiSingleQuote)?;
                    offset = offset.saturating_add(2);
                }
                ('$' | '<' | '>', Some('(')) => {
                    push_frame(
                        &mut frames,
                        LookaheadFrame::CmdSub {
                            paren_depth: 0,
                            word_pos: WordPos::Start,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('$', Some('{')) => {
                    push_frame(
                        &mut frames,
                        LookaheadFrame::Parameter {
                            in_double_quote: false,
                            in_arithmetic: false,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('(' | ')', _) => {
                    return Err(SdkError::CapabilityDenied(
                        "unquoted parentheses inside array subscript are disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                }
                ('<', Some('<')) => {
                    return Err(SdkError::CapabilityDenied(
                        "`<<` inside array subscript is disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                }
                ('[', _) => {
                    bracket_depth = bracket_depth.saturating_add(1);
                    offset = offset.saturating_add(1);
                }
                (']', _) => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    offset = offset.saturating_add(1);
                    if bracket_depth == 0 {
                        let after_close = self.skip_stream_continuations(offset);
                        let is_assign = match self.peek_stream(after_close) {
                            Some('=') => true,
                            Some('+') => {
                                let after_plus =
                                    self.skip_stream_continuations(after_close.saturating_add(1));
                                self.peek_stream(after_plus) == Some('=')
                            }
                            _ => false,
                        };
                        return Ok(is_assign.then_some(open_bracket_end));
                    }
                }
                _ => offset = offset.saturating_add(1),
            }
        }
        Ok(None)
    }

    /// Reject Bash `{name[...]}>` / `{name[...]}<` named-fd redirection prefixes at offset 0 when
    /// the subscript contains quotes, escapes, or expansions (`{a["0"]}>`, `{a['0']}>`,
    /// `{a[$x]}>`, `{a[$(echo 0)]}>`, `{a[${x:-0}]}>`) while persistent shell aliases are active.
    pub(super) fn reject_quoted_or_expanded_named_fd_prefix(&mut self) -> Result<(), SdkError> {
        let mut offset = self.skip_stream_continuations(0);
        if self.peek_stream(offset) != Some('{') {
            return Ok(());
        }
        offset = self.skip_stream_continuations(offset.saturating_add(1));
        let Some(first) = self.peek_stream(offset) else {
            return Ok(());
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return Ok(());
        }
        offset = offset.saturating_add(1);
        loop {
            offset = self.skip_stream_continuations(offset);
            let Some(ch) = self.peek_stream(offset) else {
                return Ok(());
            };
            if ch.is_ascii_alphanumeric() || ch == '_' {
                offset = offset.saturating_add(1);
                continue;
            }
            if ch != '[' {
                return Ok(());
            }
            break;
        }
        offset = offset.saturating_add(1);
        let mut bracket_depth = 1usize;
        let mut saw_quote_or_expansion = false;
        let mut frames: Vec<LookaheadFrame> = Vec::new();
        while let Some(ch) = self.peek_stream(offset) {
            self.charge_lookahead_step()?;
            let next = self.peek_stream(offset.saturating_add(1));
            let keeps_continuation = matches!(
                frames.last(),
                Some(
                    LookaheadFrame::SingleQuote
                        | LookaheadFrame::AnsiSingleQuote
                        | LookaheadFrame::Backtick
                )
            );
            if !keeps_continuation && ch == '\\' && next == Some('\n') {
                offset = offset.saturating_add(2);
                continue;
            }
            if self.step_lookahead_frame(&mut frames, &mut offset, ch, next)? {
                continue;
            }
            match (ch, next) {
                ('\\', Some(_)) => {
                    saw_quote_or_expansion = true;
                    offset = offset.saturating_add(2);
                }
                ('\'', _) => {
                    saw_quote_or_expansion = true;
                    push_frame(&mut frames, LookaheadFrame::SingleQuote)?;
                    offset = offset.saturating_add(1);
                }
                ('"', _) => {
                    saw_quote_or_expansion = true;
                    push_frame(&mut frames, LookaheadFrame::DoubleQuote)?;
                    offset = offset.saturating_add(1);
                }
                ('`', _) => {
                    saw_quote_or_expansion = true;
                    push_frame(&mut frames, LookaheadFrame::Backtick)?;
                    offset = offset.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    saw_quote_or_expansion = true;
                    push_frame(&mut frames, LookaheadFrame::AnsiSingleQuote)?;
                    offset = offset.saturating_add(2);
                }
                ('$', Some('(')) => {
                    saw_quote_or_expansion = true;
                    push_frame(
                        &mut frames,
                        LookaheadFrame::CmdSub {
                            paren_depth: 0,
                            word_pos: WordPos::Start,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('$', Some('{')) => {
                    saw_quote_or_expansion = true;
                    push_frame(
                        &mut frames,
                        LookaheadFrame::Parameter {
                            in_double_quote: false,
                            in_arithmetic: false,
                        },
                    )?;
                    offset = offset.saturating_add(2);
                }
                ('$', _) => {
                    saw_quote_or_expansion = true;
                    offset = offset.saturating_add(1);
                }
                ('[', _) => {
                    bracket_depth = bracket_depth.saturating_add(1);
                    offset = offset.saturating_add(1);
                }
                (']', _) => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    offset = offset.saturating_add(1);
                    if bracket_depth == 0 {
                        let brace_off = self.skip_stream_continuations(offset);
                        if self.peek_stream(brace_off) != Some('}') {
                            return Ok(());
                        }
                        let op_off = self.skip_stream_continuations(brace_off.saturating_add(1));
                        let op_next_off = self.skip_stream_continuations(op_off.saturating_add(1));
                        let is_named_fd_redir = matches!(self.peek_stream(op_off), Some('<' | '>'))
                            && self.peek_stream(op_next_off) != Some('(');
                        if is_named_fd_redir && saw_quote_or_expansion {
                            return Err(SdkError::CapabilityDenied(
                                "quoted or dynamically expanded `{name[...]}` named-fd redirections are disallowed while persistent shell aliases are active"
                                    .to_owned(),
                            ));
                        }
                        return Ok(());
                    }
                }
                (' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')', _) => {
                    return Ok(());
                }
                _ => offset = offset.saturating_add(1),
            }
        }
        Ok(())
    }

    fn stream_matches_keyword(&self, offset: usize, keyword: &str) -> bool {
        let mut cursor = offset;
        for expected in keyword.chars() {
            if self.peek_stream(cursor) != Some(expected) {
                return false;
            }
            cursor = cursor.saturating_add(1);
        }
        matches!(
            self.peek_stream(cursor),
            None | Some(' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
        )
    }
}

fn push_frame(frames: &mut Vec<LookaheadFrame>, frame: LookaheadFrame) -> Result<(), SdkError> {
    if frames.len() >= MAX_ALIAS_SCAN_DEPTH {
        return Err(SdkError::CapabilityDenied(
            "shell command nesting exceeded alias expansion safety limit".to_owned(),
        ));
    }
    frames.push(frame);
    Ok(())
}
