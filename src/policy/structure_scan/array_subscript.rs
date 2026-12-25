//! Bare array-assignment subscript (`name[…]=…`, `name[…]+=…`) scanning before quote removal.
//!
//! In GNU Bash, bare array assignments parse `[…]` via `parse_matched_pair`, so quoted `']'` does
//! not terminate the subscript and unquoted shell operators (`<`, `>`, `&`, `|`, `;`, `(`, `)`,
//! newline, `#`) stay inside the subscript rather than splitting pipelines, redirections, or groups.

use super::{
    ScanFrame, Scanner, is_blank, parameter::rebuild_with_hidden_parameters, without_continuations,
};
use crate::policy::launcher::{
    begins_compound_command, is_grouping_or_shell_prefix_keyword, is_variable_name,
};

/// Top-level command-prefix tracker used to detect bare `name[…]=…` array assignments without
/// triggering on ordinary arguments such as `echo a[…]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct AssignmentTracker(AssignmentState);

impl AssignmentTracker {
    pub(super) fn reset(&mut self) {
        self.0 = AssignmentState::Ready;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AssignmentState {
    /// Ready for a bare assignment, prefix keyword, or command word.
    #[default]
    Ready,
    /// Immediately after `time`, where `-p` / `--` keeps assignment position open.
    AfterTime,
    /// Immediately after `coproc`, where a bare assignment or `NAME { … }` may follow.
    AfterCoproc,
    /// Immediately after `for`, `select`, or `function`, expecting a name word before returning to
    /// `Ready`.
    ExpectName,
    /// After `coproc NAME`, where only a compound command opener (`{`, `(`, `if`, …) returns to
    /// `Ready`.
    ExpectCompound,
    /// Immediately after a redirection operator in assignment position; the next word is the
    /// redirection target and returns to `Ready`.
    RedirectOp,
    /// Scanning a word in a prefix/assignment position.
    InWord {
        start_stage_len: usize,
        seen_eq: bool,
        kind: AssignmentWordKind,
    },
    /// A non-assignment command word has already been seen in this stage.
    AfterCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssignmentWordKind {
    Normal,
    AfterTime,
    AfterCoproc,
    PrefixName,
    CompoundKeyword,
    RedirectTarget,
}

/// Frame stack for bounded bare-array-assignment lookahead (`parse_matched_pair('[', ']')`).
#[derive(Clone, Copy)]
enum LookaheadFrame {
    Single,
    Ansi,
    Double,
    Backtick,
    Param,
    Paren(usize),
}

/// Whether `lhs` (as recorded in `Scanner.stage`) is a valid variable/array target immediately
/// before `=`.
fn is_assignment_target(lhs: &str) -> bool {
    let target = lhs.strip_suffix('+').unwrap_or(lhs);
    let name = target.strip_suffix("[]").unwrap_or(target);
    is_variable_name(name)
}

/// Whether `word` is a redirection file descriptor (`2`, `{fd}`, or `{a[0]}`) immediately before
/// `<` or `>`.
fn is_redirection_descriptor(word: &str) -> bool {
    if !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let Some(inner) = word
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    else {
        return false;
    };
    if is_variable_name(inner) {
        return true;
    }
    let name_end = inner
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = inner.get(..name_end).unwrap_or_default();
    let rest = inner.get(name_end..).unwrap_or_default();
    is_variable_name(name) && rest.starts_with('[') && rest.ends_with(']')
}

impl Scanner<'_> {
    /// If `ch == '['` opens a bare array-assignment subscript (`name[…]=…` or `name[…]+=…`) at an
    /// assignment position, push `ScanFrame::ArraySubscript` and consume `[`.
    pub(super) fn try_open_array_subscript(&mut self, ch: char) -> bool {
        if ch != '[' || self.is_in_array {
            return false;
        }
        let AssignmentState::InWord {
            start_stage_len,
            seen_eq: false,
            kind:
                AssignmentWordKind::Normal
                | AssignmentWordKind::AfterTime
                | AssignmentWordKind::AfterCoproc,
        } = self.assignment_tracker.0
        else {
            return false;
        };
        let name = self.stage.get(start_stage_len..).unwrap_or_default();
        if !is_variable_name(name) || !self.is_bare_array_assignment() {
            return false;
        }
        let stage_length = self.stage.len();
        self.stack.push(ScanFrame::ArraySubscript {
            stage_length,
            bracket_depth: 1,
        });
        self.take(1);
        true
    }

    /// Update `self.assignment_tracker` for one top-level character (outside frames and compound
    /// arrays) before `step_word` / `step_operator`.
    pub(super) fn note_top_level_char(&mut self, ch: char) {
        if self.is_in_array {
            return;
        }
        let next = self.peek_after_continuations(1);
        match ch {
            ' ' | '\t' => self.finish_assignment_word(),
            '#' if self.is_word_start => self.finish_assignment_word(),
            ';' | '|' | '\n' => {}
            '&' if next != Some('>') => {}
            '(' | ')' => self.assignment_tracker.reset(),
            '<' | '>' if next == Some('(') => self.begin_assignment_word(),
            '<' if next == Some('<')
                && !self.is_here_string_start()
                && !self.is_in_arithmetic() =>
            {
                // `open_here_document` consumes `<<[-]` and its delimiter directly.
                if let AssignmentState::InWord {
                    start_stage_len,
                    kind,
                    ..
                } = self.assignment_tracker.0
                {
                    let word = self.stage.get(start_stage_len..).unwrap_or_default();
                    if kind != AssignmentWordKind::RedirectTarget && is_redirection_descriptor(word)
                    {
                        self.assignment_tracker.reset();
                    } else {
                        self.finish_assignment_word();
                    }
                }
            }
            '<' | '>' | '&' => {
                if let AssignmentState::InWord {
                    start_stage_len,
                    kind,
                    ..
                } = self.assignment_tracker.0
                {
                    let word = self.stage.get(start_stage_len..).unwrap_or_default();
                    if kind != AssignmentWordKind::RedirectTarget && is_redirection_descriptor(word)
                    {
                        self.assignment_tracker.0 = AssignmentState::RedirectOp;
                        return;
                    }
                    self.finish_assignment_word();
                }
                if matches!(
                    self.assignment_tracker.0,
                    AssignmentState::Ready
                        | AssignmentState::AfterTime
                        | AssignmentState::AfterCoproc
                ) {
                    self.assignment_tracker.0 = AssignmentState::RedirectOp;
                }
            }
            '=' => {
                self.begin_assignment_word();
                if let AssignmentState::InWord {
                    start_stage_len,
                    seen_eq,
                    kind:
                        AssignmentWordKind::Normal
                        | AssignmentWordKind::AfterTime
                        | AssignmentWordKind::AfterCoproc,
                } = &mut self.assignment_tracker.0
                {
                    if !*seen_eq {
                        let lhs = self.stage.get(*start_stage_len..).unwrap_or_default();
                        if is_assignment_target(lhs) {
                            *seen_eq = true;
                        }
                    }
                }
            }
            _ => self.begin_assignment_word(),
        }
    }

    fn begin_assignment_word(&mut self) {
        let kind = match self.assignment_tracker.0 {
            AssignmentState::Ready => AssignmentWordKind::Normal,
            AssignmentState::AfterTime => AssignmentWordKind::AfterTime,
            AssignmentState::AfterCoproc => AssignmentWordKind::AfterCoproc,
            AssignmentState::ExpectName => AssignmentWordKind::PrefixName,
            AssignmentState::ExpectCompound => AssignmentWordKind::CompoundKeyword,
            AssignmentState::RedirectOp => AssignmentWordKind::RedirectTarget,
            AssignmentState::InWord { .. } | AssignmentState::AfterCommand => return,
        };
        self.assignment_tracker.0 = AssignmentState::InWord {
            start_stage_len: self.stage.len(),
            seen_eq: false,
            kind,
        };
    }

    fn finish_assignment_word(&mut self) {
        let AssignmentState::InWord {
            start_stage_len,
            seen_eq,
            kind,
        } = self.assignment_tracker.0
        else {
            return;
        };
        let word = self.stage.get(start_stage_len..).unwrap_or_default();
        self.assignment_tracker.0 = match kind {
            AssignmentWordKind::RedirectTarget | AssignmentWordKind::PrefixName => {
                AssignmentState::Ready
            }
            AssignmentWordKind::CompoundKeyword => {
                if begins_compound_command(word) {
                    AssignmentState::Ready
                } else {
                    AssignmentState::AfterCommand
                }
            }
            AssignmentWordKind::Normal
            | AssignmentWordKind::AfterTime
            | AssignmentWordKind::AfterCoproc => {
                if seen_eq {
                    AssignmentState::Ready
                } else if kind == AssignmentWordKind::AfterTime && matches!(word, "-p" | "--") {
                    AssignmentState::AfterTime
                } else {
                    match word {
                        "time" => AssignmentState::AfterTime,
                        "coproc" => AssignmentState::AfterCoproc,
                        "for" | "select" | "function" => AssignmentState::ExpectName,
                        _ if is_grouping_or_shell_prefix_keyword(word) => AssignmentState::Ready,
                        _ if kind == AssignmentWordKind::AfterCoproc => {
                            AssignmentState::ExpectCompound
                        }
                        _ => AssignmentState::AfterCommand,
                    }
                }
            }
        };
    }

    /// Bounded lookahead from `self.pos` (pointing at `[`) matching GNU Bash's
    /// `parse_matched_pair('[', ']')` to determine whether the bracket closes at depth 0 and is
    /// immediately followed by `=` or `+=` (modulo `\\\n` line continuations).
    fn is_bare_array_assignment(&mut self) -> bool {
        let mut idx = self.pos.saturating_add(1);
        let mut bracket_depth = 1usize;
        let mut frames: Vec<LookaheadFrame> = Vec::new();
        while let Some(&ch) = self.chars.get(idx) {
            if !self.acc.charge(1) {
                return false;
            }
            let next = self.chars.get(idx.saturating_add(1)).copied();
            let keeps_continuation = matches!(
                frames.last(),
                Some(LookaheadFrame::Single | LookaheadFrame::Ansi | LookaheadFrame::Backtick)
            );
            if !keeps_continuation && ch == '\\' && next == Some('\n') {
                idx = idx.saturating_add(2);
                continue;
            }
            match frames.last_mut() {
                Some(LookaheadFrame::Single) => {
                    if ch == '\'' {
                        frames.pop();
                    }
                    idx = idx.saturating_add(1);
                }
                Some(LookaheadFrame::Ansi) => {
                    if ch == '\\' && next.is_some() {
                        idx = idx.saturating_add(2);
                    } else {
                        if ch == '\'' {
                            frames.pop();
                        }
                        idx = idx.saturating_add(1);
                    }
                }
                Some(LookaheadFrame::Backtick) => {
                    if ch == '\\' && next.is_some() {
                        idx = idx.saturating_add(2);
                    } else {
                        if ch == '`' {
                            frames.pop();
                        }
                        idx = idx.saturating_add(1);
                    }
                }
                Some(LookaheadFrame::Double) => match (ch, next) {
                    ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                    ('"', _) => {
                        frames.pop();
                        idx = idx.saturating_add(1);
                    }
                    ('$', Some('(')) => {
                        frames.push(LookaheadFrame::Paren(0));
                        idx = idx.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        frames.push(LookaheadFrame::Param);
                        idx = idx.saturating_add(2);
                    }
                    ('`', _) => {
                        frames.push(LookaheadFrame::Backtick);
                        idx = idx.saturating_add(1);
                    }
                    _ => idx = idx.saturating_add(1),
                },
                Some(LookaheadFrame::Param) => match (ch, next) {
                    ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                    ('}', _) => {
                        frames.pop();
                        idx = idx.saturating_add(1);
                    }
                    ('\'', _) => {
                        frames.push(LookaheadFrame::Single);
                        idx = idx.saturating_add(1);
                    }
                    ('"', _) => {
                        frames.push(LookaheadFrame::Double);
                        idx = idx.saturating_add(1);
                    }
                    ('$', Some('\'')) => {
                        frames.push(LookaheadFrame::Ansi);
                        idx = idx.saturating_add(2);
                    }
                    ('$', Some('(')) => {
                        frames.push(LookaheadFrame::Paren(0));
                        idx = idx.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        frames.push(LookaheadFrame::Param);
                        idx = idx.saturating_add(2);
                    }
                    ('`', _) => {
                        frames.push(LookaheadFrame::Backtick);
                        idx = idx.saturating_add(1);
                    }
                    _ => idx = idx.saturating_add(1),
                },
                Some(LookaheadFrame::Paren(depth)) => match (ch, next) {
                    ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                    ('\'', _) => {
                        frames.push(LookaheadFrame::Single);
                        idx = idx.saturating_add(1);
                    }
                    ('"', _) => {
                        frames.push(LookaheadFrame::Double);
                        idx = idx.saturating_add(1);
                    }
                    ('$', Some('\'')) => {
                        frames.push(LookaheadFrame::Ansi);
                        idx = idx.saturating_add(2);
                    }
                    ('$' | '<' | '>', Some('(')) => {
                        frames.push(LookaheadFrame::Paren(0));
                        idx = idx.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        frames.push(LookaheadFrame::Param);
                        idx = idx.saturating_add(2);
                    }
                    ('`', _) => {
                        frames.push(LookaheadFrame::Backtick);
                        idx = idx.saturating_add(1);
                    }
                    ('(', _) => {
                        *depth = depth.saturating_add(1);
                        idx = idx.saturating_add(1);
                    }
                    (')', _) => {
                        if *depth > 0 {
                            *depth = depth.saturating_sub(1);
                        } else {
                            frames.pop();
                        }
                        idx = idx.saturating_add(1);
                    }
                    _ => idx = idx.saturating_add(1),
                },
                None => match (ch, next) {
                    ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                    ('\'', _) => {
                        frames.push(LookaheadFrame::Single);
                        idx = idx.saturating_add(1);
                    }
                    ('"', _) => {
                        frames.push(LookaheadFrame::Double);
                        idx = idx.saturating_add(1);
                    }
                    ('$', Some('\'')) => {
                        frames.push(LookaheadFrame::Ansi);
                        idx = idx.saturating_add(2);
                    }
                    ('$' | '<' | '>', Some('(')) => {
                        frames.push(LookaheadFrame::Paren(0));
                        idx = idx.saturating_add(2);
                    }
                    ('$', Some('{')) => {
                        frames.push(LookaheadFrame::Param);
                        idx = idx.saturating_add(2);
                    }
                    ('`', _) => {
                        frames.push(LookaheadFrame::Backtick);
                        idx = idx.saturating_add(1);
                    }
                    ('[', _) => {
                        bracket_depth = bracket_depth.saturating_add(1);
                        idx = idx.saturating_add(1);
                    }
                    (']', _) => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        idx = idx.saturating_add(1);
                        if bracket_depth == 0 {
                            let rest = self.chars.get(idx..).unwrap_or_default();
                            let mut after = without_continuations(rest);
                            return match after.next() {
                                Some('=') => true,
                                Some('+') => after.next() == Some('='),
                                _ => false,
                            };
                        }
                    }
                    _ => idx = idx.saturating_add(1),
                },
            }
        }
        false
    }

    /// Advance one character inside a bare array-assignment subscript (`name[…]=…`).
    pub(super) fn step_array_subscript(
        &mut self,
        ch: char,
        stage_length: usize,
        bracket_depth: usize,
    ) {
        let is_word_start = std::mem::replace(&mut self.is_word_start, false);
        if self.take_escaped(ch) || self.open_expansion(ch) {
            return;
        }
        match ch {
            '\'' | '"' => self.open_quote(ch),
            '$' if self.peek_after_continuations(1) == Some('\'') => self.open_ansi_quote(),
            '$' if self.peek_after_continuations(1) == Some('[') => {
                self.scan.has_unclear_end = true;
                self.take_continued_pair();
            }
            '<' | '>' if self.peek_after_continuations(1) == Some('(') => {
                self.scan.has_unclear_end = true;
                self.open_substitution();
            }
            ' ' | '\t' => {
                self.is_word_start = true;
                self.take(1);
            }
            '#' if is_word_start => {
                // In bash, `#` inside `name[…]=…` is not a comment; POSIX shells split here.
                self.scan.has_unclear_end = true;
                self.take(1);
            }
            '[' => {
                self.set_array_subscript_depth(bracket_depth.saturating_add(1));
                self.take(1);
            }
            ']' if bracket_depth > 1 => {
                self.set_array_subscript_depth(bracket_depth.saturating_sub(1));
                self.take(1);
            }
            ']' => self.close_array_subscript(stage_length),
            ';' | '|' | '&' | '<' | '>' | '(' | ')' | '\n' => {
                // Unquoted shell operators/parens/newlines stay inside `name[…]=…` in bash (via
                // `parse_matched_pair`), whereas POSIX shells split pipelines/redirections/groups.
                self.is_word_start = !is_blank(ch) || ch == '\n';
                self.scan.has_unclear_end = true;
                self.take(1);
            }
            _ => self.take(1),
        }
    }

    fn set_array_subscript_depth(&mut self, next_depth: usize) {
        if let Some(ScanFrame::ArraySubscript { bracket_depth, .. }) = self.stack.last_mut() {
            *bracket_depth = next_depth;
        }
    }

    fn close_array_subscript(&mut self, stage_length: usize) {
        self.stack.pop();
        if self.hiding_frames == 0 {
            let first_inner = self
                .hidden_parameters
                .partition_point(|hidden| hidden.offset < stage_length);
            let inner_hidden = self.hidden_parameters.split_off(first_inner);
            if let Some(body) = self.stage.get(stage_length..) {
                if let Some(raw) =
                    rebuild_with_hidden_parameters(body, stage_length, &inner_hidden, ']', self.acc)
                {
                    self.scan.array_subscripts.push(raw);
                }
            }
            self.stage.truncate(stage_length);
            self.stage.push('[');
        }
        self.take(1);
    }
}
