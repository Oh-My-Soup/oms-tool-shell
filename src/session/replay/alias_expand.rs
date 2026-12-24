//! Input-stack POSIX/Bash alias expander for persistent shell session replay policy checks.
//!
//! Tracks the active recursion chain per expansion site (matching POSIX/Bash semantics where
//! repeated occurrences of an alias in a command all expand while self-recursive aliases terminate
//! cleanly), fails closed when alias chains exceed [`MAX_ALIAS_EXPANSION_DEPTH`], and expands
//! aliases inside double-quoted command substitutions, backticks (including nested/double-quoted),
//! parameter expansions, arithmetic expansions, process substitutions, and unquoted here-documents.

mod command_step;
mod heredoc;
mod lookahead;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use oms_sdk::SdkError;

use crate::session::contains_line_continuation;

/// Maximum alias chain depth allowed during replay policy expansion (`CS-37`).
const MAX_ALIAS_EXPANSION_DEPTH: usize = 6;

/// Maximum total alias substitutions permitted in a single expanded command (`CS-37`).
const MAX_TOTAL_ALIAS_EXPANSIONS: usize = 256;

/// Maximum nested quote/substitution context depth during alias expansion (`CS-37`).
const MAX_ALIAS_SCAN_DEPTH: usize = 64;

/// Maximum expanded command length during alias policy re-evaluation (`CS-37`).
const MAX_EXPANDED_COMMAND_BYTES: usize = 128 * 1024;

/// Maximum scanner loop iterations permitted across a single alias-expansion pass (`CS-37`).
const MAX_ALIAS_EXPANSION_STEPS: usize = MAX_EXPANDED_COMMAND_BYTES * 4;

/// Expand persisted POSIX shell aliases at command-head positions in `command` (including inside
/// double-quoted command substitutions and backticks) so pre-spawn security and policy guards
/// evaluate the effective command that the shell will execute.
///
/// Fails closed with [`SdkError::CapabilityDenied`] if backslash-newline line continuations are
/// present while persisted aliases are active (`CS-34`), if an alias chain exceeds
/// [`MAX_ALIAS_EXPANSION_DEPTH`], total expansions exceed [`MAX_TOTAL_ALIAS_EXPANSIONS`],
/// nesting exceeds [`MAX_ALIAS_SCAN_DEPTH`], step budget exceeds [`MAX_ALIAS_EXPANSION_STEPS`],
/// or the expanded command exceeds [`MAX_EXPANDED_COMMAND_BYTES`].
pub(crate) fn expand_session_aliases(
    command: &str,
    aliases: &BTreeMap<String, String>,
) -> Result<String, SdkError> {
    if aliases.is_empty() {
        return Ok(command.to_owned());
    }
    if contains_line_continuation(command) {
        return Err(SdkError::CapabilityDenied(
            "backslash-newline line continuations are disallowed while persistent shell aliases are active; clear aliases or remove line continuations"
                .to_owned(),
        ));
    }
    if aliases
        .values()
        .any(|body| contains_line_continuation(body))
    {
        return Err(SdkError::CapabilityDenied(
            "persisted shell alias body contains disallowed backslash-newline line continuation"
                .to_owned(),
        ));
    }
    let mut total_expansions = 0usize;
    let mut total_steps = 0usize;
    let mut expander = AliasExpander::new(
        command,
        aliases,
        &[],
        &mut total_expansions,
        &mut total_steps,
        0,
    );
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
enum CaseState {
    ExpectWord { started: bool },
    ExpectIn,
    Pattern { can_close_esac: bool },
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WordPos {
    Start,
    Mid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnHeaderState {
    None,
    AfterKeyword,
    ExpectBody { allow_empty_parens: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoprocState {
    None,
    AfterKeyword,
    AfterName,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForHeaderState {
    None,
    ExpectVar,
    AfterVar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdHeadPos {
    Head,
    AfterCompoundClose,
    MidCommand,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CommandState {
    head_pos: CmdHeadPos,
    word_pos: WordPos,
    redir_state: RedirState,
    in_assignment_rhs: bool,
    after_time: bool,
    fn_header: FnHeaderState,
    coproc_state: CoprocState,
    for_header: ForHeaderState,
    is_cmd_sub: bool,
    paren_depth: usize,
}

impl CommandState {
    const fn new(is_cmd_sub: bool) -> Self {
        Self {
            head_pos: CmdHeadPos::Head,
            word_pos: WordPos::Start,
            redir_state: RedirState::None,
            in_assignment_rhs: false,
            after_time: false,
            fn_header: FnHeaderState::None,
            coproc_state: CoprocState::None,
            for_header: ForHeaderState::None,
            is_cmd_sub,
            paren_depth: 0,
        }
    }

    fn reset_for_boundary(&mut self, head_pos: CmdHeadPos) {
        self.head_pos = head_pos;
        self.word_pos = WordPos::Start;
        self.redir_state = RedirState::None;
        self.in_assignment_rhs = false;
        self.after_time = false;
        self.fn_header = FnHeaderState::None;
        self.coproc_state = CoprocState::None;
        self.for_header = ForHeaderState::None;
    }

    fn set_head(&mut self, head_pos: CmdHeadPos) {
        self.head_pos = head_pos;
        self.word_pos = WordPos::Mid;
        self.after_time = false;
        self.fn_header = FnHeaderState::None;
        self.coproc_state = CoprocState::None;
        self.for_header = ForHeaderState::None;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpandCtx {
    Command(CommandState),
    SingleQuote,
    AnsiSingleQuote,
    DoubleQuote,
    Parameter {
        in_double_quote: bool,
    },
    Arithmetic {
        paren_depth: usize,
        is_command: bool,
    },
    ArrayLiteral {
        word_pos: WordPos,
    },
    ArraySubscript {
        bracket_depth: usize,
    },
}

impl ExpandCtx {
    const fn command(is_cmd_sub: bool) -> Self {
        Self::Command(CommandState::new(is_cmd_sub))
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
    total_steps: &'b mut usize,
    chars_consumed: usize,
    backtick_depth: usize,
    input_stack: Vec<InputFrame<'a>>,
    ctx_stack: Vec<ExpandCtx>,
    case_stack: Vec<(usize, CaseState)>,
    pending_heredocs: Vec<PendingHeredoc>,
    out: String,
}

impl<'a, 'b> AliasExpander<'a, 'b> {
    fn new(
        input: &str,
        aliases: &'a BTreeMap<String, String>,
        outer_active_aliases: &'b [&'a str],
        total_expansions: &'b mut usize,
        total_steps: &'b mut usize,
        backtick_depth: usize,
    ) -> Self {
        Self {
            aliases,
            outer_active_aliases,
            total_expansions,
            total_steps,
            chars_consumed: 0,
            backtick_depth,
            input_stack: vec![InputFrame {
                alias_name: None,
                chars: input.chars().collect(),
                pos: 0,
                ends_with_blank: false,
            }],
            ctx_stack: vec![ExpandCtx::command(false)],
            case_stack: Vec::new(),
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
            self.step_ctx_checked(ctx, ch)?;
        }
        if self.out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
        }
        Ok(std::mem::take(&mut self.out))
    }

    fn step_ctx_checked(&mut self, ctx: ExpandCtx, ch: char) -> Result<(), SdkError> {
        *self.total_steps = self.total_steps.saturating_add(1);
        if *self.total_steps > MAX_ALIAS_EXPANSION_STEPS {
            return Err(SdkError::CapabilityDenied(
                "persisted shell alias expansion exceeded maximum step budget".to_owned(),
            ));
        }
        let consumed_before = self.chars_consumed;
        self.step_ctx(ctx, ch)?;
        if self.chars_consumed == consumed_before {
            return Err(SdkError::CapabilityDenied(
                "persisted shell alias expansion failed to make forward progress".to_owned(),
            ));
        }
        Ok(())
    }

    fn step_ctx(&mut self, ctx: ExpandCtx, ch: char) -> Result<(), SdkError> {
        match ctx {
            ExpandCtx::SingleQuote => self.step_single_quote(ch),
            ExpandCtx::AnsiSingleQuote => self.step_ansi_single_quote(ch),
            ExpandCtx::DoubleQuote => self.step_double_quote(ch)?,
            ExpandCtx::Parameter { in_double_quote } => {
                self.step_parameter(ch, in_double_quote)?;
            }
            ExpandCtx::Arithmetic {
                paren_depth,
                is_command,
            } => self.step_arithmetic(ch, paren_depth, is_command)?,
            ExpandCtx::ArrayLiteral { word_pos } => self.step_array_literal(ch, word_pos)?,
            ExpandCtx::ArraySubscript { bracket_depth } => {
                self.step_array_subscript(ch, bracket_depth)?;
            }
            ExpandCtx::Command(_) => self.step_command(ch)?,
        }
        Ok(())
    }

    fn current_case_state(&self) -> Option<CaseState> {
        let depth = self.ctx_stack.len();
        self.case_stack
            .last()
            .and_then(|&(entry_depth, state)| (entry_depth == depth).then_some(state))
    }

    fn current_case_state_mut(&mut self) -> Option<&mut CaseState> {
        let depth = self.ctx_stack.len();
        self.case_stack
            .last_mut()
            .and_then(|(entry_depth, state)| (*entry_depth == depth).then_some(state))
    }

    fn in_case_pattern(&self) -> bool {
        matches!(self.current_case_state(), Some(CaseState::Pattern { .. }))
    }

    fn in_case_header_or_pattern(&self) -> bool {
        matches!(
            self.current_case_state(),
            Some(CaseState::ExpectWord { .. } | CaseState::ExpectIn | CaseState::Pattern { .. })
        )
    }

    fn pop_finished_frames(&mut self) {
        while let Some(frame) = self.input_stack.last() {
            if frame.pos < frame.chars.len() {
                break;
            }
            let finished = self.input_stack.pop();
            if finished.is_some_and(|item| item.ends_with_blank)
                && !self.in_case_header_or_pattern()
            {
                if let Some(ExpandCtx::Command(cmd)) = self.ctx_stack.last_mut() {
                    cmd.head_pos = CmdHeadPos::Head;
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
        self.chars_consumed = self.chars_consumed.saturating_add(1);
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
            '<' | '>' if !in_double_quote => {
                let paren_off = self.skip_stream_continuations(1);
                if self.peek_stream(paren_off) == Some('(') {
                    for _ in 0..paren_off.saturating_add(1) {
                        if let Some(item) = self.next_char() {
                            self.push_output_char(item)?;
                        }
                    }
                    self.ctx_stack.push(ExpandCtx::command(true));
                } else {
                    let _ = self.next_char();
                    self.push_output_char(ch)?;
                }
            }
            '$' => {
                let (after_off, after_dollar) = self.peek_stream_after_dollar();
                if !in_double_quote && after_dollar == Some('\'') {
                    for _ in 0..after_off.saturating_add(1) {
                        let _ = self.next_char();
                    }
                    self.push_output_str("$'")?;
                    self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
                } else {
                    self.step_dollar_expansion(in_double_quote)?;
                }
            }
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }

    fn step_arithmetic(
        &mut self,
        ch: char,
        paren_depth: usize,
        is_command: bool,
    ) -> Result<(), SdkError> {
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
                if let Some(ExpandCtx::Arithmetic {
                    paren_depth: depth, ..
                }) = self.ctx_stack.last_mut()
                {
                    *depth = paren_depth.saturating_add(1);
                }
            }
            ')' if paren_depth > 0 => {
                let _ = self.next_char();
                self.push_output_char(')')?;
                if let Some(ExpandCtx::Arithmetic {
                    paren_depth: depth, ..
                }) = self.ctx_stack.last_mut()
                {
                    *depth = paren_depth.saturating_sub(1);
                }
            }
            ')' => {
                let second_off = self.skip_stream_continuations(1);
                if self.peek_stream(second_off) == Some(')') {
                    for _ in 0..second_off.saturating_add(1) {
                        if let Some(item) = self.next_char() {
                            self.push_output_char(item)?;
                        }
                    }
                    self.ctx_stack.pop();
                    if is_command {
                        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                            state.reset_for_boundary(CmdHeadPos::AfterCompoundClose);
                        }
                    }
                } else {
                    // `$((subshell); cmd)` falls back to a command substitution.
                    let _ = self.next_char();
                    self.push_output_char(')')?;
                    self.ctx_stack.pop();
                    if is_command {
                        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                            state.reset_for_boundary(CmdHeadPos::AfterCompoundClose);
                        }
                    } else {
                        self.ctx_stack.push(ExpandCtx::command(true));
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

    fn set_array_literal_word_pos(&mut self, next_pos: WordPos) {
        if let Some(ExpandCtx::ArrayLiteral { word_pos }) = self.ctx_stack.last_mut() {
            *word_pos = next_pos;
        }
    }

    fn step_array_literal(&mut self, ch: char, word_pos: WordPos) -> Result<(), SdkError> {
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
                } else if matches!(after_dollar, Some('(' | '{')) {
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

    fn step_array_subscript(&mut self, ch: char, bracket_depth: usize) -> Result<(), SdkError> {
        match ch {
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
                } else if matches!(after_dollar, Some('(' | '{')) {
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
                }) = self.ctx_stack.last_mut()
                {
                    *depth = bracket_depth.saturating_sub(1);
                }
            }
            ']' => {
                let _ = self.next_char();
                self.push_output_char(']')?;
                self.ctx_stack.pop();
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
            _ => {
                let _ = self.next_char();
                self.push_output_char(ch)?;
            }
        }
        Ok(())
    }

    pub(super) fn skip_stream_continuations(&self, mut offset: usize) -> usize {
        while self.peek_stream(offset) == Some('\\')
            && self.peek_stream(offset.saturating_add(1)) == Some('\n')
        {
            offset = offset.saturating_add(2);
        }
        offset
    }

    pub(super) fn consume_stream_continuations(&mut self) -> Result<(), SdkError> {
        while self.peek_stream(0) == Some('\\') && self.peek_stream(1) == Some('\n') {
            let _ = self.next_char();
            let _ = self.next_char();
            self.push_output_str("\\\n")?;
        }
        Ok(())
    }

    fn peek_stream_after_dollar(&self) -> (usize, Option<char>) {
        let offset = self.skip_stream_continuations(1);
        (offset, self.peek_stream(offset))
    }

    fn step_dollar_expansion(&mut self, in_double_quote: bool) -> Result<(), SdkError> {
        let (first_off, first) = self.peek_stream_after_dollar();
        if first == Some('(') {
            let second_off = self.skip_stream_continuations(first_off.saturating_add(1));
            if self.peek_stream(second_off) == Some('(')
                && self.is_unambiguous_arithmetic(second_off.saturating_add(1), false)?
            {
                for _ in 0..second_off.saturating_add(1) {
                    let _ = self.next_char();
                }
                self.push_output_str("$((")?;
                self.ctx_stack.push(ExpandCtx::Arithmetic {
                    paren_depth: 0,
                    is_command: false,
                });
            } else {
                // Plain `$(...)` or `$( (cmd); cmd2 )`: open command substitution so inner
                // commands still expand aliases at command head.
                for _ in 0..first_off.saturating_add(1) {
                    let _ = self.next_char();
                }
                self.push_output_str("$(")?;
                self.ctx_stack.push(ExpandCtx::command(true));
            }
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
                self.total_steps,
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
