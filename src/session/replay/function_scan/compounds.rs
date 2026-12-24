//! Compound-construct state machine for POSIX/Bash function brace scanning.

use super::{
    BraceScanner, CasePhase, CmdPos, Construct, IfPhase, LoopPhase, MAX_FUNCTION_SCAN_DEPTH,
    PendingHeredoc, ScannedWord,
};
use crate::session::is_safe_posix_ident;

enum ReservedWordOutcome {
    NotReserved,
    Consumed,
    ClosedOuterBrace(usize),
}

enum OperatorOutcome {
    NotOperator,
    WordBoundary,
    MidWord,
}

impl BraceScanner<'_> {
    pub(super) fn scan_commands(
        &mut self,
        stack: &mut Vec<Construct>,
        pending_heredocs: &mut Vec<PendingHeredoc>,
        is_command_sub: bool,
    ) -> Result<Option<usize>, &'static str> {
        let mut at_word_start = true;
        loop {
            let Some(&top) = stack.last() else {
                return Ok(None);
            };
            if stack.len().saturating_add(self.depth) > MAX_FUNCTION_SCAN_DEPTH {
                return Err("exceeded maximum compound syntax nesting depth");
            }
            match top {
                Construct::ArrayLiteral {
                    at_word_start: arr_word_start,
                } => {
                    if self.step_array_literal(stack, pending_heredocs, arr_word_start)? {
                        at_word_start = false;
                    }
                    continue;
                }
                Construct::Case {
                    phase: CasePhase::Word,
                    ..
                } => {
                    self.step_case_word(stack)?;
                    continue;
                }
                Construct::Case {
                    phase: CasePhase::ExpectIn,
                    ..
                } => {
                    self.step_case_expect_in(stack, pending_heredocs)?;
                    continue;
                }
                Construct::Case {
                    phase:
                        CasePhase::Pattern {
                            at_pattern_start,
                            can_close_esac,
                        },
                    ..
                } => {
                    self.step_case_pattern(
                        stack,
                        pending_heredocs,
                        at_pattern_start,
                        can_close_esac,
                    )?;
                    at_word_start = matches!(
                        stack.last(),
                        Some(Construct::Case {
                            phase: CasePhase::Body,
                            ..
                        })
                    );
                    continue;
                }
                _ => {}
            }

            if self.skip_horizontal_blanks() {
                at_word_start = true;
            }
            let Some(ch) = self.peek(0) else {
                return Err("has unbalanced quotes, compounds, or braces");
            };
            let Some(cmd_pos) = top.cmd_pos() else {
                return Err("encountered invalid compound parser state");
            };

            if ch == '#' && at_word_start {
                self.skip_comment_to_eol();
                continue;
            }
            if ch == '\n' {
                self.idx = self.idx.saturating_add(1);
                self.consume_pending_heredocs(pending_heredocs)?;
                let next_pos = match cmd_pos {
                    CmdPos::AfterFunctionHeader => CmdPos::AfterFunctionHeader,
                    CmdPos::AfterForName => CmdPos::AfterForName,
                    CmdPos::InForWordList
                    | CmdPos::CommandStart {
                        allow_close_brace: false,
                    } => CmdPos::CommandStart {
                        allow_close_brace: false,
                    },
                    CmdPos::CommandStart {
                        allow_close_brace: true,
                    }
                    | CmdPos::AfterFor
                    | CmdPos::AfterCompoundClose
                    | CmdPos::InArgs => CmdPos::CommandStart {
                        allow_close_brace: true,
                    },
                };
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(next_pos);
                }
                at_word_start = true;
                continue;
            }

            match self.try_step_operator(stack, pending_heredocs, cmd_pos, ch, is_command_sub)? {
                OperatorOutcome::NotOperator => {}
                OperatorOutcome::WordBoundary => {
                    if stack.is_empty() {
                        return Ok(None);
                    }
                    at_word_start = true;
                    continue;
                }
                OperatorOutcome::MidWord => {
                    if stack.is_empty() {
                        return Ok(None);
                    }
                    at_word_start = false;
                    continue;
                }
            }

            let word = self.read_word()?;
            if let Some(close_byte) =
                self.handle_command_word(stack, pending_heredocs, cmd_pos, &word)?
            {
                return Ok(Some(close_byte));
            }
            at_word_start = stack
                .last()
                .is_some_and(|frame| frame.cmd_pos() == Some(CmdPos::AfterFunctionHeader));
        }
    }

    fn step_array_literal(
        &mut self,
        stack: &mut Vec<Construct>,
        pending_heredocs: &mut Vec<PendingHeredoc>,
        arr_word_start: bool,
    ) -> Result<bool, &'static str> {
        let saw_blank = self.skip_horizontal_blanks();
        let word_start = arr_word_start || saw_blank;
        let Some(ch) = self.peek(0) else {
            return Err("has an unclosed array literal `(`");
        };
        match ch {
            '\n' => {
                self.idx = self.idx.saturating_add(1);
                self.consume_pending_heredocs(pending_heredocs)?;
                if let Some(Construct::ArrayLiteral { at_word_start }) = stack.last_mut() {
                    *at_word_start = true;
                }
            }
            '#' if word_start => {
                self.skip_comment_to_eol();
                if let Some(Construct::ArrayLiteral { at_word_start }) = stack.last_mut() {
                    *at_word_start = true;
                }
            }
            ')' => {
                self.idx = self.idx.saturating_add(1);
                stack.pop();
                return Ok(true);
            }
            ';' | '&' | '|' | '(' => {
                return Err("contains disallowed operator inside array literal");
            }
            '<' | '>' => {
                if self.peek(1) == Some('(') {
                    self.idx = self.idx.saturating_add(2);
                    self.scan_command_sub()?;
                    if let Some(Construct::ArrayLiteral { at_word_start }) = stack.last_mut() {
                        *at_word_start = false;
                    }
                } else {
                    return Err("contains disallowed redirection inside array literal");
                }
            }
            _ => {
                let _ = self.read_word()?;
                if let Some(Construct::ArrayLiteral { at_word_start }) = stack.last_mut() {
                    *at_word_start = false;
                }
            }
        }
        Ok(false)
    }

    fn step_case_word(&mut self, stack: &mut [Construct]) -> Result<(), &'static str> {
        let _ = self.skip_horizontal_blanks();
        match self.peek(0) {
            None | Some('\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>') => {
                return Err("has malformed `case` header word");
            }
            _ => {}
        }
        let _ = self.read_word()?;
        if let Some(Construct::Case { phase, .. }) = stack.last_mut() {
            *phase = CasePhase::ExpectIn;
        }
        Ok(())
    }

    fn step_case_expect_in(
        &mut self,
        stack: &mut [Construct],
        pending_heredocs: &mut Vec<PendingHeredoc>,
    ) -> Result<(), &'static str> {
        loop {
            let _ = self.skip_horizontal_blanks();
            match self.peek(0) {
                Some('\n') => {
                    self.idx = self.idx.saturating_add(1);
                    self.consume_pending_heredocs(pending_heredocs)?;
                }
                Some('#') => self.skip_comment_to_eol(),
                Some(_) => break,
                None => return Err("has unclosed `case` expecting `in`"),
            }
        }
        let word = self.read_word()?;
        if word.has_quoting || word.text != "in" {
            return Err("has malformed `case` construct missing `in`");
        }
        if let Some(Construct::Case { phase, .. }) = stack.last_mut() {
            *phase = CasePhase::Pattern {
                at_pattern_start: true,
                can_close_esac: true,
            };
        }
        Ok(())
    }

    fn step_case_pattern(
        &mut self,
        stack: &mut Vec<Construct>,
        pending_heredocs: &mut Vec<PendingHeredoc>,
        at_pattern_start: bool,
        can_close_esac: bool,
    ) -> Result<(), &'static str> {
        loop {
            let _ = self.skip_horizontal_blanks();
            match self.peek(0) {
                Some('\n') => {
                    self.idx = self.idx.saturating_add(1);
                    self.consume_pending_heredocs(pending_heredocs)?;
                }
                Some('#') => self.skip_comment_to_eol(),
                Some(_) => break,
                None => return Err("has unclosed `case` construct"),
            }
        }
        match self.peek(0) {
            Some('(') if at_pattern_start => {
                self.idx = self.idx.saturating_add(1);
                if let Some(Construct::Case { phase, .. }) = stack.last_mut() {
                    *phase = CasePhase::Pattern {
                        at_pattern_start: false,
                        can_close_esac: false,
                    };
                }
            }
            Some('|') if !at_pattern_start => {
                self.idx = self.idx.saturating_add(1);
                if let Some(Construct::Case { phase, .. }) = stack.last_mut() {
                    *phase = CasePhase::Pattern {
                        at_pattern_start: false,
                        can_close_esac: false,
                    };
                }
            }
            Some(')') => {
                if at_pattern_start {
                    return Err("has empty `case` pattern");
                }
                self.idx = self.idx.saturating_add(1);
                if let Some(Construct::Case { phase, cmd_pos }) = stack.last_mut() {
                    *phase = CasePhase::Body;
                    *cmd_pos = CmdPos::CommandStart {
                        allow_close_brace: false,
                    };
                }
            }
            Some(';' | '&' | '<' | '>' | '(' | '|') => {
                return Err("has unexpected operator in `case` pattern");
            }
            Some(_) => {
                let word = self.read_word()?;
                if can_close_esac && at_pattern_start && !word.has_quoting && word.text == "esac" {
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(());
                }
                if let Some(Construct::Case { phase, .. }) = stack.last_mut() {
                    *phase = CasePhase::Pattern {
                        at_pattern_start: false,
                        can_close_esac: false,
                    };
                }
            }
            None => return Err("has unclosed `case` construct"),
        }
        Ok(())
    }

    fn try_step_operator(
        &mut self,
        stack: &mut Vec<Construct>,
        pending_heredocs: &mut Vec<PendingHeredoc>,
        cmd_pos: CmdPos,
        ch: char,
        is_command_sub: bool,
    ) -> Result<OperatorOutcome, &'static str> {
        match ch {
            ';' => {
                let next = self.peek(1);
                if next == Some(';') || next == Some('&') {
                    let step = if next == Some(';') && self.peek(2) == Some('&') {
                        3
                    } else {
                        2
                    };
                    if let Some(Construct::Case {
                        phase: phase @ CasePhase::Body,
                        ..
                    }) = stack.last_mut()
                    {
                        self.idx = self.idx.saturating_add(step);
                        *phase = CasePhase::Pattern {
                            at_pattern_start: true,
                            can_close_esac: true,
                        };
                        return Ok(OperatorOutcome::WordBoundary);
                    }
                    return Err("contains `;;`/`;&` outside `case` body");
                }
                self.idx = self.idx.saturating_add(1);
                let next_pos = match cmd_pos {
                    CmdPos::InForWordList | CmdPos::AfterForName => CmdPos::CommandStart {
                        allow_close_brace: false,
                    },
                    _ => CmdPos::CommandStart {
                        allow_close_brace: true,
                    },
                };
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(next_pos);
                }
                Ok(OperatorOutcome::WordBoundary)
            }
            '&' => {
                let next = self.peek(1);
                if next == Some('&') {
                    self.idx = self.idx.saturating_add(2);
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::CommandStart {
                            allow_close_brace: false,
                        });
                    }
                    return Ok(OperatorOutcome::WordBoundary);
                }
                if next == Some('>') {
                    let step = if self.peek(2) == Some('>') { 3 } else { 2 };
                    self.idx = self.idx.saturating_add(step);
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::InArgs);
                    }
                    return Ok(OperatorOutcome::WordBoundary);
                }
                self.idx = self.idx.saturating_add(1);
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::CommandStart {
                        allow_close_brace: true,
                    });
                }
                Ok(OperatorOutcome::WordBoundary)
            }
            '|' => {
                let step = if matches!(self.peek(1), Some('|' | '&')) {
                    2
                } else {
                    1
                };
                self.idx = self.idx.saturating_add(step);
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::CommandStart {
                        allow_close_brace: false,
                    });
                }
                Ok(OperatorOutcome::WordBoundary)
            }
            '<' | '>' => {
                if self.peek(1) == Some('(') {
                    self.idx = self.idx.saturating_add(2);
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::InArgs);
                    }
                    self.scan_command_sub()?;
                    return Ok(OperatorOutcome::MidWord);
                }
                if ch == '<' && self.peek(1) == Some('<') && self.peek(2) != Some('<') {
                    self.read_heredoc_op(pending_heredocs)?;
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::InArgs);
                    }
                    return Ok(OperatorOutcome::MidWord);
                }
                let step = if ch == '<' && self.peek(1) == Some('<') && self.peek(2) == Some('<') {
                    3
                } else if matches!(self.peek(1), Some('<' | '>' | '&' | '|')) {
                    2
                } else {
                    1
                };
                self.idx = self.idx.saturating_add(step);
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::InArgs);
                }
                Ok(OperatorOutcome::WordBoundary)
            }
            '(' => {
                if cmd_pos == CmdPos::AfterFor && self.peek(1) == Some('(') {
                    self.idx = self.idx.saturating_add(2);
                    self.scan_arithmetic(true)?;
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::InForWordList);
                    }
                    return Ok(OperatorOutcome::WordBoundary);
                }
                if cmd_pos.can_start_command() {
                    if self.peek(1) == Some('(') {
                        self.idx = self.idx.saturating_add(2);
                        self.scan_arithmetic(false)?;
                        if let Some(frame) = stack.last_mut() {
                            frame.set_cmd_pos(CmdPos::InArgs);
                        }
                        return Ok(OperatorOutcome::WordBoundary);
                    }
                    self.idx = self.idx.saturating_add(1);
                    stack.push(Construct::Subshell {
                        cmd_pos: CmdPos::CommandStart {
                            allow_close_brace: false,
                        },
                    });
                    return Ok(OperatorOutcome::WordBoundary);
                }
                Err("contains unexpected `(` outside command position")
            }
            ')' => {
                if matches!(stack.last(), Some(Construct::Subshell { .. })) {
                    self.idx = self.idx.saturating_add(1);
                    stack.pop();
                    if is_command_sub && stack.is_empty() {
                        return Ok(OperatorOutcome::WordBoundary);
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(OperatorOutcome::WordBoundary);
                }
                Err("contains unmatched `)`")
            }
            _ => Ok(OperatorOutcome::NotOperator),
        }
    }

    fn handle_command_word(
        &mut self,
        stack: &mut Vec<Construct>,
        pending_heredocs: &[PendingHeredoc],
        cmd_pos: CmdPos,
        word: &ScannedWord,
    ) -> Result<Option<usize>, &'static str> {
        // Check for fd-prefixed redirections such as `2>/dev/null` or `3>&1`.
        if !word.has_quoting
            && !word.text.is_empty()
            && word.text.bytes().all(|byte| byte.is_ascii_digit())
            && matches!(self.peek(0), Some('<' | '>'))
        {
            if let Some(frame) = stack.last_mut() {
                frame.set_cmd_pos(CmdPos::InArgs);
            }
            return Ok(None);
        }

        // Check for bash array assignment `name=( ... )` or `name+=( ... )`.
        if !word.has_quoting && self.peek(0) == Some('(') {
            let lhs = word
                .text
                .strip_suffix("+=")
                .or_else(|| word.text.strip_suffix('='));
            if lhs.is_some_and(is_safe_posix_ident) {
                self.idx = self.idx.saturating_add(1);
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::InArgs);
                }
                stack.push(Construct::ArrayLiteral {
                    at_word_start: true,
                });
                return Ok(None);
            }
        }

        if !word.has_quoting {
            match Self::try_handle_reserved_word(stack, pending_heredocs, cmd_pos, word)? {
                ReservedWordOutcome::ClosedOuterBrace(close_byte) => return Ok(Some(close_byte)),
                ReservedWordOutcome::Consumed => return Ok(None),
                ReservedWordOutcome::NotReserved => {}
            }
        }

        // Plain word transitions.
        match cmd_pos {
            CmdPos::AfterFor => {
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::AfterForName);
                }
            }
            CmdPos::AfterForName => {
                return Err("contains unexpected token in `for` header");
            }
            CmdPos::InForWordList | CmdPos::InArgs => {}
            CmdPos::AfterFunctionHeader => {
                return Err("contains nested function header without compound body");
            }
            CmdPos::AfterCompoundClose => {
                return Err("contains unexpected token immediately after closed compound command");
            }
            CmdPos::CommandStart { .. } => {
                if !word.has_quoting
                    && is_safe_posix_ident(&word.text)
                    && self.consume_function_parens_if_present()
                {
                    if let Some(frame) = stack.last_mut() {
                        frame.set_cmd_pos(CmdPos::AfterFunctionHeader);
                    }
                } else if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::InArgs);
                }
            }
        }
        Ok(None)
    }

    fn try_handle_reserved_word(
        stack: &mut Vec<Construct>,
        pending_heredocs: &[PendingHeredoc],
        cmd_pos: CmdPos,
        word: &ScannedWord,
    ) -> Result<ReservedWordOutcome, &'static str> {
        match word.text.as_str() {
            "{" => {
                if cmd_pos.can_start_command() {
                    stack.push(Construct::BraceGroup {
                        cmd_pos: CmdPos::CommandStart {
                            allow_close_brace: false,
                        },
                    });
                    return Ok(ReservedWordOutcome::Consumed);
                }
                if cmd_pos == CmdPos::AfterCompoundClose {
                    return Err("contains unexpected `{` after closed compound command");
                }
                Ok(ReservedWordOutcome::NotReserved)
            }
            "}" => {
                if cmd_pos.can_close_compound() {
                    if !matches!(stack.last(), Some(Construct::BraceGroup { .. })) {
                        return Err("contains misplaced `}` closing non-group compound");
                    }
                    stack.pop();
                    if stack.is_empty() {
                        if !pending_heredocs.is_empty() {
                            return Err("contains an unterminated here-document at closing `}`");
                        }
                        return Ok(ReservedWordOutcome::ClosedOuterBrace(word.start_byte));
                    }
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(ReservedWordOutcome::Consumed);
                }
                if matches!(
                    cmd_pos,
                    CmdPos::CommandStart {
                        allow_close_brace: false
                    } | CmdPos::AfterFunctionHeader
                        | CmdPos::AfterFor
                        | CmdPos::AfterForName
                ) {
                    return Err("contains unexpected `}` in command-start position");
                }
                Ok(ReservedWordOutcome::NotReserved)
            }
            "if" if cmd_pos.can_start_command() => {
                stack.push(Construct::If {
                    phase: IfPhase::Condition,
                    cmd_pos: CmdPos::CommandStart {
                        allow_close_brace: false,
                    },
                });
                Ok(ReservedWordOutcome::Consumed)
            }
            "then" if cmd_pos.can_close_compound() => {
                if let Some(Construct::If {
                    phase: phase @ IfPhase::Condition,
                    cmd_pos: pos,
                }) = stack.last_mut()
                {
                    *phase = IfPhase::ThenBody;
                    *pos = CmdPos::CommandStart {
                        allow_close_brace: false,
                    };
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `then`")
            }
            "elif" if cmd_pos.can_close_compound() => {
                if let Some(Construct::If {
                    phase: phase @ IfPhase::ThenBody,
                    cmd_pos: pos,
                }) = stack.last_mut()
                {
                    *phase = IfPhase::Condition;
                    *pos = CmdPos::CommandStart {
                        allow_close_brace: false,
                    };
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `elif`")
            }
            "else" if cmd_pos.can_close_compound() => {
                if let Some(Construct::If {
                    phase: phase @ IfPhase::ThenBody,
                    cmd_pos: pos,
                }) = stack.last_mut()
                {
                    *phase = IfPhase::ElseBody;
                    *pos = CmdPos::CommandStart {
                        allow_close_brace: false,
                    };
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `else`")
            }
            "fi" if cmd_pos.can_close_compound() => {
                if matches!(
                    stack.last(),
                    Some(Construct::If {
                        phase: IfPhase::ThenBody | IfPhase::ElseBody,
                        ..
                    })
                ) {
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `fi`")
            }
            "while" | "until" if cmd_pos.can_start_command() => {
                stack.push(Construct::Loop {
                    phase: LoopPhase::Condition,
                    cmd_pos: CmdPos::CommandStart {
                        allow_close_brace: false,
                    },
                });
                Ok(ReservedWordOutcome::Consumed)
            }
            "for" if cmd_pos.can_start_command() => {
                stack.push(Construct::Loop {
                    phase: LoopPhase::ForHeader,
                    cmd_pos: CmdPos::AfterFor,
                });
                Ok(ReservedWordOutcome::Consumed)
            }
            "in" if cmd_pos == CmdPos::AfterForName => {
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::InForWordList);
                }
                Ok(ReservedWordOutcome::Consumed)
            }
            "do" if matches!(
                stack.last(),
                Some(Construct::Loop {
                    phase: LoopPhase::Condition | LoopPhase::ForHeader,
                    ..
                })
            ) && matches!(
                cmd_pos,
                CmdPos::CommandStart { .. } | CmdPos::AfterCompoundClose | CmdPos::AfterForName
            ) =>
            {
                if let Some(Construct::Loop {
                    phase,
                    cmd_pos: pos,
                }) = stack.last_mut()
                {
                    *phase = LoopPhase::Body;
                    *pos = CmdPos::CommandStart {
                        allow_close_brace: false,
                    };
                }
                Ok(ReservedWordOutcome::Consumed)
            }
            "done" if cmd_pos.can_close_compound() => {
                if matches!(
                    stack.last(),
                    Some(Construct::Loop {
                        phase: LoopPhase::Body,
                        ..
                    })
                ) {
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `done`")
            }
            "case" if cmd_pos.can_start_command() => {
                stack.push(Construct::Case {
                    phase: CasePhase::Word,
                    cmd_pos: CmdPos::InArgs,
                });
                Ok(ReservedWordOutcome::Consumed)
            }
            "esac" if cmd_pos.can_close_compound() => {
                if matches!(
                    stack.last(),
                    Some(Construct::Case {
                        phase: CasePhase::Body,
                        ..
                    })
                ) {
                    stack.pop();
                    if let Some(parent) = stack.last_mut() {
                        parent.set_cmd_pos(CmdPos::AfterCompoundClose);
                    }
                    return Ok(ReservedWordOutcome::Consumed);
                }
                Err("contains misplaced `esac`")
            }
            "!" if matches!(cmd_pos, CmdPos::CommandStart { .. }) => {
                if let Some(frame) = stack.last_mut() {
                    frame.set_cmd_pos(CmdPos::CommandStart {
                        allow_close_brace: false,
                    });
                }
                Ok(ReservedWordOutcome::Consumed)
            }
            // Fail closed on Bash-only compound keywords (`time`, `coproc`, `[[`, `function`,
            // `select`) because POSIX `/bin/sh` (`dash`) parses them as plain simple commands
            // (and `bash` parses `time -p -p {` / `time -- {` as simple commands), allowing a
            // following `}` to prematurely close the persisted function definition.
            "time" | "coproc" | "[[" | "function" | "select" if cmd_pos.can_start_command() => {
                Err("contains non-portable Bash compound keyword in persisted function")
            }
            _ => Ok(ReservedWordOutcome::NotReserved),
        }
    }

    fn consume_function_parens_if_present(&mut self) -> bool {
        let saved = self.idx;
        let _ = self.skip_horizontal_blanks();
        if self.peek(0) == Some('(') && self.peek(1) == Some(')') {
            self.idx = self.idx.saturating_add(2);
            true
        } else {
            self.idx = saved;
            false
        }
    }
}
