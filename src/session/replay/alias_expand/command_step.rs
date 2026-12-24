//! Command-mode stepping for [`super::AliasExpander`].

use oms_sdk::SdkError;

use super::{
    AliasExpander, CaseState, CmdHeadPos, CommandState, CoprocState, ExpandCtx, FnHeaderState,
    ForHeaderState, InputFrame, MAX_ALIAS_EXPANSION_DEPTH, MAX_ALIAS_SCAN_DEPTH,
    MAX_TOTAL_ALIAS_EXPANSIONS, RedirState,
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

        if ch == '#'
            && cmd.head_pos == CmdHeadPos::Head
            && cmd.redir_state == RedirState::None
            && !cmd.in_assignment_rhs
        {
            while let Some(comment_ch) = self.peek_top(0) {
                if comment_ch == '\n' {
                    break;
                }
                let _ = self.next_char();
                self.push_output_char(comment_ch)?;
            }
            return Ok(());
        }

        if self.try_step_command_operator(ch, cmd)? {
            return Ok(());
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

        // Handle fd-prefixed redirections (`2>/dev/null`, `0<in`) without losing command-head pos.
        if !glued_to_quote_or_expansion
            && word.bytes().all(|byte| byte.is_ascii_digit())
            && matches!(next_after, Some('<' | '>'))
        {
            self.push_output_str(&raw_word)?;
            return Ok(());
        }

        if cmd.redir_state != RedirState::None {
            self.push_output_str(&raw_word)?;
            if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                state.redir_state = RedirState::InTarget;
            }
            return Ok(());
        }

        if cmd.in_assignment_rhs {
            self.push_output_str(&raw_word)?;
            return Ok(());
        }

        if cmd.head_pos == CmdHeadPos::Head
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
            let is_leading_assignment =
                cmd.head_pos == CmdHeadPos::Head && is_assignment_word(&word);
            if is_leading_assignment {
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.in_assignment_rhs = true;
                    state.after_time = false;
                    state.coproc_state = CoprocState::None;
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
                let is_case_term = matches!(self.current_case_state(), Some(CaseState::Body))
                    && matches!(self.peek_stream(0), Some(';' | '&'));
                if is_case_term {
                    if let Some(second) = self.next_char() {
                        self.push_output_char(second)?;
                        if second == ';' && self.peek_stream(0) == Some('&') {
                            if let Some(third) = self.next_char() {
                                self.push_output_char(third)?;
                            }
                        }
                    }
                    if let Some(case_state) = self.current_case_state_mut() {
                        *case_state = CaseState::Pattern;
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
                let _ = self.next_char();
                self.push_output_char('(')?;
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    if cmd.is_cmd_sub && !in_case_pattern {
                        state.paren_depth = cmd.paren_depth.saturating_add(1);
                    }
                    if in_case_pattern {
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
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        if state.head_pos == CmdHeadPos::AfterCompoundClose {
                            state.head_pos = CmdHeadPos::MidCommand;
                        }
                        state.redir_state = RedirState::None;
                        state.in_assignment_rhs = false;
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
                if matches!(after_dollar, Some('(' | '{')) {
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
                        *case_state = CaseState::Pattern;
                    }
                } else {
                    self.case_stack.pop();
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
                return Ok(());
            }
            Some(CaseState::Pattern) => {
                if word == "esac" {
                    self.case_stack.pop();
                    self.set_cmd_head(CmdHeadPos::AfterCompoundClose);
                } else {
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
                if is_safe_posix_ident(word) {
                    if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                        state.set_head(CmdHeadPos::MidCommand);
                        state.coproc_state = CoprocState::AfterName;
                    }
                    return Ok(());
                }
                self.set_cmd_head(CmdHeadPos::MidCommand);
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
            if is_safe_posix_ident(word) && self.peek_next_non_blank_is_empty_parens() {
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
            return Ok(());
        }

        self.set_cmd_head(CmdHeadPos::MidCommand);
        Ok(())
    }

    fn try_apply_compound_opener(&mut self, word: &str) -> Result<bool, SdkError> {
        match word {
            "{" | "if" | "while" | "until" => {
                self.set_cmd_head(CmdHeadPos::Head);
                Ok(true)
            }
            "case" => {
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
                if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
                    state.set_head(CmdHeadPos::MidCommand);
                    state.for_header = ForHeaderState::ExpectVar;
                }
                Ok(true)
            }
            "[[" => {
                self.set_cmd_head(CmdHeadPos::MidCommand);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn note_word_fragment_consumed(&mut self) {
        if let Some(ExpandCtx::Command(state)) = self.ctx_stack.last_mut() {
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
        if let Some(CaseState::ExpectWord { started }) = self.current_case_state_mut() {
            *started = true;
        }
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

fn is_assignment_word(word: &str) -> bool {
    let Some((lhs, _)) = word.split_once('=') else {
        return false;
    };
    let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
    if is_safe_posix_ident(lhs) {
        return true;
    }
    if let Some((name, rest)) = lhs.split_once('[') {
        return is_safe_posix_ident(name) && rest.ends_with(']');
    }
    false
}
