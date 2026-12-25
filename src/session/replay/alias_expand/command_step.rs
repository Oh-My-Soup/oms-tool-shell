//! Command-mode stepping for [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{
    AliasExpander, CaseState, CmdHeadPos, CommandState, CoprocState, DeclState, ExpandCtx,
    FnHeaderState, ForHeaderState, InputFrame, MAX_ALIAS_EXPANSION_DEPTH, MAX_ALIAS_SCAN_DEPTH,
    MAX_TOTAL_ALIAS_EXPANSIONS, RedirState, WordPos,
};
use crate::session::is_safe_posix_ident;

impl AliasExpander<'_, '_> {
    pub(super) fn step_command(&mut self, ch: char) -> Result<(), SdkError> {
        let Some(ExpandCtx::Command(cmd)) = self.ctx_stack.last().copied() else {
            return Ok(());
        };

        if matches!(ch, ' ' | '\t' | '\r') {
            let _ = self.next_char();
            self.push_output_char(ch)?;
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.word_pos = WordPos::Start;
                if state.redir_state == RedirState::InTarget {
                    state.redir_state = RedirState::None;
                }
                state.in_assignment_rhs = false;
            }
            if let Some(case_state @ CaseState::ExpectWord { started: true }) =
                self.current_case_state_mut()
            {
                *case_state = CaseState::ExpectIn;
            }
            return Ok(());
        }

        if ch == '\n' {
            let _ = self.next_char();
            self.push_output_char('\n')?;
            if !self.pending_heredocs.is_empty() {
                self.expand_pending_heredocs()?;
            }
            if let Some(case_state @ CaseState::ExpectWord { started: true }) =
                self.current_case_state_mut()
            {
                *case_state = CaseState::ExpectIn;
            }
            let next_head = if self.in_case_header_or_pattern() {
                CmdHeadPos::MidCommand
            } else {
                CmdHeadPos::Head
            };
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.reset_for_boundary(next_head);
            }
            return Ok(());
        }

        if ch == '\\' && self.peek_stream(1) == Some('\n') {
            let _ = self.next_char();
            let _ = self.next_char();
            self.push_output_str("\\\n")?;
            return Ok(());
        }

        if ch == '#' && cmd.word_pos == WordPos::Start {
            while let Some(comment_ch) = self.peek_stream(0) {
                if comment_ch == '\n' {
                    break;
                }
                let _ = self.next_char();
                self.push_output_char(comment_ch)?;
            }
            return Ok(());
        }

        reject_quoted_coproc_word(ch, cmd)?;

        if self.try_step_command_operator(ch, cmd)? {
            return Ok(());
        }

        // Recognize Bash array-subscript assignment prefixes (`FOO[a=1]=2`, `FOO['a']=1`,
        // `FOO[a b]=1`, `FOO[$(true)]=1`) at command-head or declaration-builtin positions.
        if (cmd.head_pos == CmdHeadPos::Head || cmd.decl_state == DeclState::Active)
            && cmd.word_pos == WordPos::Start
            && !self.in_case_header_or_pattern()
            && cmd.fn_header == FnHeaderState::None
            && cmd.redir_state == RedirState::None
            && !cmd.in_assignment_rhs
        {
            if let Some(prefix_len) = self.peek_array_subscript_assignment_prefix()? {
                for _ in 0..prefix_len {
                    if let Some(item) = self.next_char() {
                        self.push_output_char(item)?;
                    }
                }
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.in_assignment_rhs = true;
                    state.word_pos = WordPos::Mid;
                    state.after_time = false;
                    state.coproc_state = CoprocState::None;
                    state.for_header = ForHeaderState::None;
                }
                self.ctx_stack.push(ExpandCtx::ArraySubscript {
                    bracket_depth: 1,
                    in_array_literal: false,
                });
                return Ok(());
            }
        }

        // Fail closed on quoted or dynamically expanded Bash `{name[...]}>` / `{name[...]}<`
        // named-fd redirection prefixes at command-head position so they can never hide aliases.
        if cmd.head_pos == CmdHeadPos::Head
            && cmd.word_pos == WordPos::Start
            && !self.in_case_header_or_pattern()
            && cmd.fn_header == FnHeaderState::None
            && cmd.redir_state == RedirState::None
            && !cmd.in_assignment_rhs
        {
            self.reject_quoted_or_expanded_named_fd_prefix()?;
        }

        // Read an unquoted bare word segment (handling `\<newline>` continuations across frames).
        let (word, raw_word) = self.read_unquoted_word_segment();
        if word.is_empty() {
            // Pure line continuation `\<newline>` before whitespace/operator: preserve state.
            self.push_output_str(&raw_word)?;
            return Ok(());
        }
        let next_after = self.peek_stream(0);
        let glued_to_quote_or_expansion = matches!(next_after, Some('\'' | '"' | '\\' | '`' | '$'));

        // Handle fd-prefixed redirections (`2>/dev/null`, `0<in`, `{fd}>/dev/null`,
        // `{a[0]}>/dev/null`) without losing command-head position.
        if !glued_to_quote_or_expansion
            && is_fd_redirection_prefix(&word)
            && matches!(next_after, Some('<' | '>'))
            && self.peek_stream(1) != Some('(')
        {
            self.push_output_str(&raw_word)?;
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.word_pos = WordPos::Mid;
            }
            return Ok(());
        }

        if cmd.redir_state != RedirState::None {
            self.push_output_str(&raw_word)?;
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.redir_state = RedirState::InTarget;
                state.word_pos = WordPos::Mid;
            }
            return Ok(());
        }

        if cmd.in_assignment_rhs {
            self.push_output_str(&raw_word)?;
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.word_pos = WordPos::Mid;
            }
            return Ok(());
        }

        self.reject_alias_at_compound_opener(&word, cmd)?;
        if let Some(next) = next_after.filter(|_| !is_assignment_word(&word)) {
            reject_quoted_coproc_word(next, cmd)?;
        }

        // Handle Bash compound array assignment prefixes (`FOO=(a) gp`, `FOO+=(a) gp`,
        // `declare a=(...)`, `local a=(...)`, `typeset a=(...)`, `readonly a=(...)`,
        // `export a=(...)`).
        if (cmd.head_pos == CmdHeadPos::Head || cmd.decl_state == DeclState::Active)
            && cmd.word_pos == WordPos::Start
            && !self.in_case_header_or_pattern()
            && cmd.fn_header == FnHeaderState::None
            && next_after == Some('(')
            && is_compound_array_assignment_lhs(&word)
        {
            self.push_output_str(&raw_word)?;
            if let Some(open) = self.next_char() {
                self.push_output_char(open)?;
            }
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.in_assignment_rhs = true;
                state.word_pos = WordPos::Mid;
                state.after_time = false;
                state.coproc_state = CoprocState::None;
                state.for_header = ForHeaderState::None;
            }
            self.ctx_stack.push(ExpandCtx::ArrayLiteral {
                word_pos: WordPos::Start,
            });
            return Ok(());
        }

        if cmd.head_pos == CmdHeadPos::Head
            && cmd.word_pos == WordPos::Start
            && !self.in_case_header_or_pattern()
            && cmd.fn_header == FnHeaderState::None
            && !glued_to_quote_or_expansion
        {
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
            let is_leading_assignment = cmd.head_pos == CmdHeadPos::Head
                && cmd.word_pos == WordPos::Start
                && is_assignment_word(&word);
            if is_leading_assignment {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.in_assignment_rhs = true;
                    state.word_pos = WordPos::Mid;
                    state.after_time = false;
                    state.coproc_state = CoprocState::None;
                    state.for_header = ForHeaderState::None;
                }
            } else {
                self.note_word_fragment_consumed();
            }
            return Ok(());
        }

        self.advance_command_state_after_word(&word, cmd)
    }

    fn try_step_command_operator(&mut self, ch: char, cmd: CommandState) -> Result<bool, SdkError> {
        let in_case_pattern = self.in_case_pattern();
        match ch {
            ';' => {
                let _ = self.next_char();
                self.push_output_char(';')?;
                let second_off = self.skip_stream_continuations(0);
                let is_case_term = matches!(self.current_case_state(), Some(CaseState::Body))
                    && matches!(self.peek_stream(second_off), Some(';' | '&'));
                if is_case_term {
                    self.consume_stream_continuations()?;
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                        let third_off = self.skip_stream_continuations(0);
                        if second == ';' && self.peek_stream(third_off) == Some('&') {
                            self.consume_stream_continuations()?;
                            if let Some(third) = self.next_char() {
                                self.push_output_char(third)?;
                            }
                        }
                    }
                    if let Some(case_state) = self.current_case_state_mut() {
                        *case_state = CaseState::Pattern {
                            can_close_esac: true,
                        };
                    }
                    self.reset_after_separator(CmdHeadPos::MidCommand);
                } else {
                    let next_head = if self.in_case_header_or_pattern() {
                        CmdHeadPos::MidCommand
                    } else {
                        CmdHeadPos::Head
                    };
                    self.reset_after_separator(next_head);
                }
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
                self.reset_after_separator(CmdHeadPos::Head);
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
                let next_head = if in_case_pattern {
                    if let Some(CaseState::Pattern { can_close_esac }) =
                        self.current_case_state_mut()
                    {
                        *can_close_esac = false;
                    }
                    CmdHeadPos::MidCommand
                } else {
                    CmdHeadPos::Head
                };
                self.reset_after_separator(next_head);
                Ok(true)
            }
            '(' => {
                if !in_case_pattern
                    && cmd.fn_header
                        == (FnHeaderState::ExpectBody {
                            allow_empty_parens: true,
                        })
                {
                    if let Some(parens_len) = self.peek_empty_parens_len() {
                        for _ in 0..parens_len {
                            if let Some(item) = self.next_char() {
                                self.push_output_char(item)?;
                            }
                        }
                        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                            state.reset_for_boundary(CmdHeadPos::MidCommand);
                            state.fn_header = FnHeaderState::ExpectBody {
                                allow_empty_parens: false,
                            };
                        }
                        return Ok(true);
                    }
                }
                self.reject_extended_glob(cmd)?;

                if !in_case_pattern
                    && (cmd.head_pos == CmdHeadPos::Head
                        || cmd.for_header == ForHeaderState::ExpectVar
                        || matches!(cmd.fn_header, FnHeaderState::ExpectBody { .. })
                        || matches!(
                            cmd.coproc_state,
                            CoprocState::AfterKeyword | CoprocState::AfterName
                        ))
                {
                    let second_off = self.skip_stream_continuations(1);
                    if self.peek_stream(second_off) == Some('(') {
                        let allow_semicolon = cmd.for_header == ForHeaderState::ExpectVar;
                        if self.is_unambiguous_arithmetic(
                            second_off.saturating_add(1),
                            allow_semicolon,
                        )? {
                            for _ in 0..second_off.saturating_add(1) {
                                if let Some(item) = self.next_char() {
                                    self.push_output_char(item)?;
                                }
                            }
                            self.ctx_stack.push(ExpandCtx::Arithmetic {
                                paren_depth: 0,
                                is_command: true,
                            });
                            return Ok(true);
                        }
                    }
                }
                let _ = self.next_char();
                self.push_output_char('(')?;
                if in_case_pattern {
                    if let Some(CaseState::Pattern { can_close_esac }) =
                        self.current_case_state_mut()
                    {
                        *can_close_esac = false;
                    }
                }
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    if cmd.is_cmd_sub && !in_case_pattern {
                        state.paren_depth = cmd.paren_depth.saturating_add(1);
                    }
                    if in_case_pattern {
                        state.word_pos = WordPos::Start;
                        state.redir_state = RedirState::None;
                        state.in_assignment_rhs = false;
                    } else {
                        state.reset_for_boundary(CmdHeadPos::Head);
                    }
                }
                Ok(true)
            }
            ')' => {
                let _ = self.next_char();
                self.push_output_char(')')?;
                if in_case_pattern {
                    if let Some(case_state) = self.current_case_state_mut() {
                        *case_state = CaseState::Body;
                    }
                    self.reset_after_separator(CmdHeadPos::Head);
                } else if cmd.is_cmd_sub {
                    if cmd.paren_depth > 0 {
                        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                            state.paren_depth = cmd.paren_depth.saturating_sub(1);
                            state.reset_for_boundary(CmdHeadPos::AfterCompoundClose);
                        }
                    } else {
                        let closing_depth = self.ctx_stack.len();
                        self.pending_heredocs
                            .retain(|doc| doc.ctx_depth < closing_depth);
                        self.case_stack.retain(|&(depth, _)| depth < closing_depth);
                        self.ctx_stack.pop();
                    }
                } else if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.reset_for_boundary(CmdHeadPos::AfterCompoundClose);
                }
                Ok(true)
            }
            '<' | '>' => {
                let next_off = self.skip_stream_continuations(1);
                if self.peek_stream(next_off) == Some('(') {
                    for _ in 0..next_off.saturating_add(1) {
                        if let Some(item) = self.next_char() {
                            self.push_output_char(item)?;
                        }
                    }
                    self.note_word_fragment_consumed();
                    self.ctx_stack.push(ExpandCtx::command(true));
                    return Ok(true);
                }
                let third_off = self.skip_stream_continuations(next_off.saturating_add(1));
                if ch == '<'
                    && self.peek_stream(next_off) == Some('<')
                    && self.peek_stream(third_off) != Some('<')
                {
                    if self.in_command_or_process_sub() {
                        return Err(SdkError::CapabilityDenied(
                            "here-documents inside command or process substitutions are disallowed while persistent shell aliases are active"
                                .to_owned(),
                        ));
                    }
                    let saw_delim = self.read_heredoc_op_and_emit()?;
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        if state.head_pos == CmdHeadPos::AfterCompoundClose {
                            state.head_pos = CmdHeadPos::MidCommand;
                        }
                        state.word_pos = if saw_delim {
                            WordPos::Mid
                        } else {
                            WordPos::Start
                        };
                        state.redir_state = RedirState::None;
                        state.in_assignment_rhs = false;
                    }
                    return Ok(true);
                }
                let _ = self.next_char();
                self.push_output_char(ch)?;
                let after_first = self.skip_stream_continuations(0);
                let after_second = self.skip_stream_continuations(after_first.saturating_add(1));
                if ch == '<'
                    && self.peek_stream(after_first) == Some('<')
                    && self.peek_stream(after_second) == Some('<')
                {
                    self.consume_stream_continuations()?;
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                    }
                    self.consume_stream_continuations()?;
                    if let Some(third) = self.next_char() {
                        self.push_output_char(third)?;
                    }
                } else if matches!(self.peek_stream(after_first), Some('<' | '>' | '&' | '|')) {
                    self.consume_stream_continuations()?;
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
                let (first_off, after_dollar) = self.peek_stream_after_dollar();
                if after_dollar == Some('\'') {
                    for _ in 0..first_off.saturating_add(1) {
                        let _ = self.next_char();
                    }
                    self.push_output_str("$'")?;
                    self.note_word_fragment_consumed();
                    self.ctx_stack.push(ExpandCtx::AnsiSingleQuote);
                    return Ok(true);
                }
                if matches!(after_dollar, Some('(' | '{' | '[')) {
                    self.note_word_fragment_consumed();
                    self.step_dollar_expansion(false)?;
                    return Ok(true);
                }
                // Consume plain `$` expansions (`$HOME`, `$?`, `$1`, `$"..."`, or bare `$`) so
                // command stepping always makes strict forward progress.
                let _ = self.next_char();
                self.push_output_char('$')?;
                self.note_word_fragment_consumed();
                Ok(true)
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

    fn reset_after_separator(&mut self, next_head: CmdHeadPos) {
        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
            state.reset_for_boundary(next_head);
        }
    }

    fn set_expect_redir_target(&mut self) {
        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
            if state.head_pos == CmdHeadPos::AfterCompoundClose {
                state.head_pos = CmdHeadPos::MidCommand;
            }
            state.word_pos = WordPos::Start;
            state.redir_state = RedirState::ExpectTarget;
            state.in_assignment_rhs = false;
        }
    }

    fn set_cmd_head(&mut self, next_head: CmdHeadPos) {
        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
            state.set_head(next_head);
        }
    }

    fn advance_command_state_after_word(
        &mut self,
        word: &str,
        cmd: CommandState,
    ) -> Result<(), SdkError> {
        // 1. Explicit `case` header/pattern transitions (never re-enter Pattern on body `in`).
        match self.current_case_state() {
            Some(CaseState::ExpectWord { .. }) => {
                if let Some(case_state) = self.current_case_state_mut() {
                    *case_state = CaseState::ExpectIn;
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
                return Ok(());
            }
            Some(CaseState::ExpectIn) => {
                if word == "in" {
                    if let Some(case_state) = self.current_case_state_mut() {
                        *case_state = CaseState::Pattern {
                            can_close_esac: true,
                        };
                    }
                } else {
                    self.case_stack.pop();
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
                return Ok(());
            }
            Some(CaseState::Pattern { can_close_esac }) => {
                if can_close_esac && word == "esac" {
                    self.case_stack.pop();
                    self.set_cmd_head(CmdHeadPos::AfterCompoundClose);
                } else {
                    if let Some(CaseState::Pattern {
                        can_close_esac: flag,
                    }) = self.current_case_state_mut()
                    {
                        *flag = false;
                    }
                    self.set_cmd_head(CmdHeadPos::MidCommand);
                }
                return Ok(());
            }
            Some(CaseState::Body) | None => {}
        }

        // 2. `time -p` / `time --` option words preserve command-head position.
        if cmd.after_time && matches!(word, "-p" | "--") {
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.set_head(CmdHeadPos::Head);
                state.after_time = word == "-p";
            }
            return Ok(());
        }

        // 3. `function <name>` header and body compound-command opener recognition.
        match cmd.fn_header {
            FnHeaderState::AfterKeyword => {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.fn_header = FnHeaderState::ExpectBody {
                        allow_empty_parens: true,
                    };
                }
                return Ok(());
            }
            FnHeaderState::ExpectBody { .. } => {
                if self.try_apply_compound_opener(word)? {
                    return Ok(());
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
                return Ok(());
            }
            FnHeaderState::None => {}
        }

        // 4. `coproc [NAME] <compound>` and `coproc <simple-command>` recognition.
        match cmd.coproc_state {
            CoprocState::AfterName => {
                if self.try_apply_compound_opener(word)? {
                    return Ok(());
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
                return Ok(());
            }
            CoprocState::AfterKeyword => {
                if self.try_apply_compound_opener(word)? {
                    return Ok(());
                }
                if is_assignment_word(word) {
                    self.set_cmd_head(CmdHeadPos::Head);
                    return Ok(());
                }
                // Bash accepts any word here as the name of the coprocess.
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.coproc_state = CoprocState::AfterName;
                    if is_declaration_builtin(word) {
                        state.decl_state = DeclState::Active;
                    }
                }
                return Ok(());
            }
            CoprocState::None => {}
        }

        // 5. `for name do ...` / `select name do ...` header recognition.
        match cmd.for_header {
            ForHeaderState::ExpectVar => {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.for_header = ForHeaderState::AfterVar;
                }
                return Ok(());
            }
            ForHeaderState::AfterVar => {
                let next_head = if word == "do" {
                    CmdHeadPos::Head
                } else {
                    CmdHeadPos::MidCommand
                };
                self.set_cmd_head(next_head);
                return Ok(());
            }
            ForHeaderState::None => {}
        }

        // 6. Compound-command closers and continuation keywords (`then`/`elif`/`else`/`do`),
        //    recognized both at command head and immediately after `)`, `}`, `esac`, `done`, `fi`.
        if matches!(
            cmd.head_pos,
            CmdHeadPos::Head | CmdHeadPos::AfterCompoundClose
        ) {
            if matches!(word, "then" | "elif" | "else" | "do") {
                self.set_cmd_head(CmdHeadPos::Head);
                return Ok(());
            }
            if matches!(word, "}" | "fi" | "done" | "esac") {
                if word == "esac" && matches!(self.current_case_state(), Some(CaseState::Body)) {
                    self.case_stack.pop();
                }
                self.set_cmd_head(CmdHeadPos::AfterCompoundClose);
                return Ok(());
            }
        }

        if cmd.head_pos == CmdHeadPos::Head {
            if self.try_apply_compound_opener(word)? {
                return Ok(());
            }
            match word {
                "function" => {
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        state.set_head(CmdHeadPos::MidCommand);
                        state.fn_header = FnHeaderState::AfterKeyword;
                    }
                    return Ok(());
                }
                "time" => {
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        state.set_head(CmdHeadPos::Head);
                        state.after_time = true;
                    }
                    return Ok(());
                }
                "coproc" => {
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        state.set_head(CmdHeadPos::Head);
                        state.coproc_state = CoprocState::AfterKeyword;
                    }
                    return Ok(());
                }
                _ => {}
            }
            if is_bash_function_name_word(word) && self.peek_next_non_blank_is_empty_parens() {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.fn_header = FnHeaderState::ExpectBody {
                        allow_empty_parens: true,
                    };
                }
                return Ok(());
            }
            let next_head = if word == "!" || is_assignment_word(word) {
                CmdHeadPos::Head
            } else {
                CmdHeadPos::MidCommand
            };
            self.set_cmd_head(next_head);
            if is_declaration_builtin(word) {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.decl_state = DeclState::Active;
                }
            }
            return Ok(());
        }

        self.set_cmd_head(CmdHeadPos::MidCommand);
        Ok(())
    }

    fn try_apply_compound_opener(&mut self, word: &str) -> Result<bool, SdkError> {
        let clear_decl = |ctx_stack: &mut [ExpandCtx]| {
            if let Some(ExpandCtx::Command(state)) = ctx_stack.last_mut() {
                state.decl_state = DeclState::None;
            }
        };
        match word {
            "{" | "if" | "while" | "until" => {
                clear_decl(&mut self.ctx_stack);
                self.set_cmd_head(CmdHeadPos::Head);
                Ok(true)
            }
            "case" => {
                clear_decl(&mut self.ctx_stack);
                if self.in_array_subscript() {
                    return Err(SdkError::CapabilityDenied(
                        "`case` inside array subscript substitution is disallowed while persistent shell aliases are active"
                            .to_owned(),
                    ));
                }
                if self.case_stack.len() >= MAX_ALIAS_SCAN_DEPTH {
                    return Err(SdkError::CapabilityDenied(
                        "shell `case` nesting exceeded alias expansion safety limit".to_owned(),
                    ));
                }
                self.case_stack.push((
                    self.ctx_stack.len(),
                    CaseState::ExpectWord { started: false },
                ));
                self.set_cmd_head(CmdHeadPos::MidCommand);
                Ok(true)
            }
            "for" | "select" => {
                clear_decl(&mut self.ctx_stack);
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.for_header = ForHeaderState::ExpectVar;
                }
                Ok(true)
            }
            "[[" => {
                clear_decl(&mut self.ctx_stack);
                self.set_cmd_head(CmdHeadPos::MidCommand);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn note_word_fragment_consumed(&mut self) {
        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
            state.word_pos = WordPos::Mid;
            if state.redir_state != RedirState::None {
                state.redir_state = RedirState::InTarget;
            } else if !state.in_assignment_rhs {
                state.head_pos = CmdHeadPos::MidCommand;
            }
            state.after_time = false;
            state.fn_header = FnHeaderState::None;
            state.coproc_state = CoprocState::None;
            state.for_header = ForHeaderState::None;
        }
        match self.current_case_state_mut() {
            Some(CaseState::ExpectWord { started }) => *started = true,
            Some(CaseState::Pattern { can_close_esac }) => *can_close_esac = false,
            Some(CaseState::ExpectIn | CaseState::Body) | None => {}
        }
    }

    /// Refuse an alias where Bash expects the body of a function or of a named coprocess. It
    /// expands the alias there, so the alias can hold the `{` that the following words depend on.
    fn reject_alias_at_compound_opener(
        &self,
        word: &str,
        cmd: CommandState,
    ) -> Result<(), SdkError> {
        if cmd.word_pos != WordPos::Start {
            return Ok(());
        }

        let after_coproc_name = cmd.coproc_state == CoprocState::AfterName;
        let expects_opener =
            after_coproc_name || matches!(cmd.fn_header, FnHeaderState::ExpectBody { .. });
        if expects_opener && self.aliases.contains_key(word) {
            return Err(SdkError::CapabilityDenied(format!(
                "persisted shell alias `{word}` in place of a function or coprocess body is disallowed"
            )));
        }

        if after_coproc_name && is_assignment_word(word) {
            return Err(SdkError::CapabilityDenied(
                "an assignment after a `coproc` name is disallowed while persistent shell aliases are active"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Refuse the `(` of an extended glob, such as `@(a|b)`. Whether it is one depends on a shell
    /// option, and its `)` would end a `case` pattern or a substitution too early.
    fn reject_extended_glob(&self, cmd: CommandState) -> Result<(), SdkError> {
        if cmd.word_pos != WordPos::Mid {
            return Ok(());
        }

        let is_extended_glob = match self.out.chars().next_back() {
            Some('?' | '*' | '+' | '@') => true,
            Some('!') => !self.negates_command(cmd),
            _ => false,
        };
        if is_extended_glob {
            return Err(SdkError::CapabilityDenied(
                "extended glob patterns such as `@(...)` are disallowed while persistent shell aliases are active"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Whether the `!` at the end of the output is a word of its own before a command.
    fn negates_command(&self, cmd: CommandState) -> bool {
        let is_word = self.out.strip_suffix('!').is_some_and(|before| {
            before.is_empty() || before.ends_with([' ', '\t', '\n', ';', '&', '|', '('])
        });
        is_word && cmd.head_pos == CmdHeadPos::Head && cmd.redir_state == RedirState::None
    }

    fn skip_stream_blanks(&self, mut offset: usize) -> usize {
        loop {
            if self.peek_stream(offset) == Some('\\')
                && self.peek_stream(offset.saturating_add(1)) == Some('\n')
            {
                offset = offset.saturating_add(2);
                continue;
            }
            if matches!(self.peek_stream(offset), Some(' ' | '\t')) {
                offset = offset.saturating_add(1);
                continue;
            }
            return offset;
        }
    }

    fn peek_empty_parens_len(&self) -> Option<usize> {
        if self.peek_stream(0) != Some('(') {
            return None;
        }
        let close_offset = self.skip_stream_blanks(1);
        (self.peek_stream(close_offset) == Some(')')).then_some(close_offset.saturating_add(1))
    }

    fn peek_next_non_blank_is_empty_parens(&self) -> bool {
        let open_offset = self.skip_stream_blanks(0);
        if self.peek_stream(open_offset) != Some('(') {
            return false;
        }
        let close_offset = self.skip_stream_blanks(open_offset.saturating_add(1));
        self.peek_stream(close_offset) == Some(')')
    }

    fn read_unquoted_word_segment(&mut self) -> (String, String) {
        let mut word = String::new();
        let mut raw = String::new();
        while let Some(ch) = self.peek_top(0) {
            if ch == '\\' && self.peek_stream(1) == Some('\n') {
                let _ = self.next_char();
                let _ = self.next_char();
                raw.push('\\');
                raw.push('\n');
                continue;
            }
            if matches!(
                ch,
                ' ' | '\t'
                    | '\r'
                    | '\n'
                    | ';'
                    | '&'
                    | '|'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\''
                    | '"'
                    | '\\'
                    | '`'
                    | '$'
            ) {
                break;
            }
            let _ = self.next_char();
            word.push(ch);
            raw.push(ch);
        }
        (word, raw)
    }
}

/// Refuse a coprocess name that is quoted or expanded. Bash expands aliases after such a name as
/// well, but its end cannot be found by reading bare words.
fn reject_quoted_coproc_word(ch: char, cmd: CommandState) -> Result<(), SdkError> {
    let is_name = cmd.coproc_state == CoprocState::AfterKeyword
        && cmd.redir_state == RedirState::None
        && !cmd.in_assignment_rhs;
    if is_name && matches!(ch, '\'' | '"' | '\\' | '$' | '`') {
        return Err(SdkError::CapabilityDenied(
            "a quoted or expanded word after `coproc` is disallowed while persistent shell aliases are active"
                .to_owned(),
        ));
    }

    Ok(())
}

fn is_declaration_builtin(word: &str) -> bool {
    matches!(
        word,
        "declare" | "local" | "typeset" | "readonly" | "export" | "alias"
    )
}

fn is_fd_redirection_prefix(word: &str) -> bool {
    if word.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let Some(inner) = word
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    else {
        return false;
    };
    if is_safe_posix_ident(inner) {
        return true;
    }
    let name_end = inner
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = inner.get(..name_end).unwrap_or("");
    let rest = inner.get(name_end..).unwrap_or("");
    is_safe_posix_ident(name) && rest.starts_with('[') && rest.ends_with(']')
}

fn is_compound_array_assignment_lhs(word: &str) -> bool {
    word.strip_suffix("+=")
        .or_else(|| word.strip_suffix('='))
        .is_some_and(is_safe_posix_ident)
}

fn is_bash_function_name_word(word: &str) -> bool {
    !word.is_empty() && !matches!(word, "!" | "in" | "]]") && !is_assignment_word(word)
}

fn is_assignment_word(word: &str) -> bool {
    let name_end = word
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = word.get(..name_end).unwrap_or("");
    if !is_safe_posix_ident(name) {
        return false;
    }
    let rest = word.get(name_end..).unwrap_or("");
    if rest.starts_with('=') || rest.starts_with("+=") {
        return true;
    }
    if !rest.starts_with('[') {
        return false;
    }
    let mut depth = 0usize;
    for (rel_offset, ch) in rest.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let tail = rest.get(rel_offset.saturating_add(1)..).unwrap_or("");
                    return tail.starts_with('=') || tail.starts_with("+=");
                }
            }
            _ => {}
        }
    }
    false
}
