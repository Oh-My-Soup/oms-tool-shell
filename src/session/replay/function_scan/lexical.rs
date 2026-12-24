//! Lexical word, quote, expansion, `[[ ... ]]`, arithmetic, and here-document scanners
//! for POSIX/Bash function brace validation.

use super::{
    BraceScanner, MAX_FUNCTION_SCAN_DEPTH, MAX_FUNCTION_SCAN_HEREDOCS, PendingHeredoc, ScannedWord,
};

impl BraceScanner<'_> {
    pub(super) fn read_word(&mut self) -> Result<ScannedWord, &'static str> {
        self.skip_continuations();
        let start_byte = self.current_byte().ok_or("ended unexpectedly")?;
        let mut text = String::new();
        let mut has_quoting = false;

        while let Some(ch) = self.peek(0) {
            if self.is_line_continuation() {
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            if matches!(
                ch,
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')'
            ) {
                break;
            }
            match ch {
                '\\' => {
                    has_quoting = true;
                    self.idx = self.idx.saturating_add(1);
                    let Some(escaped) = self.peek(0) else {
                        return Err("has trailing unescaped backslash");
                    };
                    text.push(escaped);
                    self.idx = self.idx.saturating_add(1);
                }
                '\'' => {
                    has_quoting = true;
                    self.scan_single_quote()?;
                }
                '"' => {
                    has_quoting = true;
                    self.scan_double_quote()?;
                }
                '`' => {
                    has_quoting = true;
                    self.scan_backtick()?;
                }
                '$' => match self.peek(1) {
                    Some('\\') if self.peek(2) == Some('\n') => {
                        return Err("contains ambiguous line continuation immediately after `$`");
                    }
                    Some('\'') => {
                        has_quoting = true;
                        self.scan_ansi_single_quote()?;
                    }
                    Some('{') => {
                        has_quoting = true;
                        self.idx = self.idx.saturating_add(2);
                        self.scan_parameter(false)?;
                    }
                    Some('(') if self.peek(2) == Some('(') => {
                        has_quoting = true;
                        self.idx = self.idx.saturating_add(3);
                        self.scan_arithmetic(false)?;
                    }
                    Some('(') => {
                        has_quoting = true;
                        self.idx = self.idx.saturating_add(2);
                        self.scan_command_sub()?;
                    }
                    Some('[') => {
                        return Err("contains ambiguous legacy `$[...]` arithmetic syntax");
                    }
                    _ => {
                        text.push('$');
                        self.idx = self.idx.saturating_add(1);
                    }
                },
                other => {
                    text.push(other);
                    self.idx = self.idx.saturating_add(1);
                }
            }
        }
        Ok(ScannedWord {
            text,
            has_quoting,
            start_byte,
        })
    }

    fn scan_single_quote(&mut self) -> Result<(), &'static str> {
        self.idx = self.idx.saturating_add(1);
        while let Some(ch) = self.peek(0) {
            self.idx = self.idx.saturating_add(1);
            if ch == '\'' {
                return Ok(());
            }
        }
        Err("has an unclosed single quote")
    }

    fn scan_ansi_single_quote(&mut self) -> Result<(), &'static str> {
        self.idx = self.idx.saturating_add(2);
        while let Some(ch) = self.peek(0) {
            if ch == '\\' {
                let next = self.peek(1);
                let ambiguous = next == Some('\'')
                    || (matches!(next, Some('c' | 'C' | 'M'))
                        && (self.peek(2) == Some('\'')
                            || (self.peek(2) == Some('-') && self.peek(3) == Some('\''))));
                if ambiguous {
                    return Err("contains cross-shell ambiguous escape inside `$'...'`");
                }
                if next.is_none() {
                    return Err("has an unclosed `$'...'` quote");
                }
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            self.idx = self.idx.saturating_add(1);
            if ch == '\'' {
                return Ok(());
            }
        }
        Err("has an unclosed `$'...'` quote")
    }

    fn scan_double_quote(&mut self) -> Result<(), &'static str> {
        if self.depth >= MAX_FUNCTION_SCAN_DEPTH {
            return Err("exceeded maximum quote nesting depth");
        }
        self.depth = self.depth.saturating_add(1);
        self.idx = self.idx.saturating_add(1);
        let res = loop {
            if self.is_line_continuation() {
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            let Some(ch) = self.peek(0) else {
                break Err("has an unclosed double quote");
            };
            match ch {
                '\\' => {
                    if self.peek(1).is_none() {
                        break Err("has an unclosed double quote");
                    }
                    self.idx = self.idx.saturating_add(2);
                }
                '"' => {
                    self.idx = self.idx.saturating_add(1);
                    break Ok(());
                }
                '`' => {
                    if let Err(err) = self.scan_backtick() {
                        break Err(err);
                    }
                }
                '$' => match self.peek(1) {
                    Some('\\') if self.peek(2) == Some('\n') => {
                        break Err("contains ambiguous line continuation immediately after `$`");
                    }
                    Some('{') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_parameter(true) {
                            break Err(err);
                        }
                    }
                    Some('(') if self.peek(2) == Some('(') => {
                        self.idx = self.idx.saturating_add(3);
                        if let Err(err) = self.scan_arithmetic(false) {
                            break Err(err);
                        }
                    }
                    Some('(') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_command_sub() {
                            break Err(err);
                        }
                    }
                    Some('[') => {
                        break Err("contains ambiguous legacy `$[...]` arithmetic syntax");
                    }
                    _ => self.idx = self.idx.saturating_add(1),
                },
                _ => self.idx = self.idx.saturating_add(1),
            }
        };
        self.depth = self.depth.saturating_sub(1);
        res
    }

    fn scan_backtick(&mut self) -> Result<(), &'static str> {
        self.idx = self.idx.saturating_add(1);
        while let Some(ch) = self.peek(0) {
            if ch == '\\' {
                if self.peek(1).is_none() {
                    return Err("has an unclosed backtick substitution");
                }
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            self.idx = self.idx.saturating_add(1);
            if ch == '`' {
                return Ok(());
            }
        }
        Err("has an unclosed backtick substitution")
    }

    fn scan_parameter(&mut self, in_double_quote: bool) -> Result<(), &'static str> {
        if self.depth >= MAX_FUNCTION_SCAN_DEPTH {
            return Err("exceeded maximum parameter expansion nesting depth");
        }
        self.depth = self.depth.saturating_add(1);
        self.skip_continuations();
        if matches!(self.peek(0), Some(' ' | '\t' | '\n' | '|')) {
            self.depth = self.depth.saturating_sub(1);
            return Err("contains ambiguous `${ ...; }` parameter command syntax");
        }

        let mut in_dq_single_quote = false;
        let res = loop {
            if self.is_line_continuation() {
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            let Some(ch) = self.peek(0) else {
                break Err("has an unclosed `${...}` parameter expansion");
            };
            if in_dq_single_quote && matches!(ch, '}' | '"' | '$' | '`' | '\\') {
                break Err(
                    "contains cross-shell ambiguous single quote inside double-quoted `${...}`",
                );
            }
            match ch {
                '\\' => {
                    if self.peek(1).is_none() {
                        break Err("has an unclosed `${...}` parameter expansion");
                    }
                    self.idx = self.idx.saturating_add(2);
                }
                '}' => {
                    self.idx = self.idx.saturating_add(1);
                    break Ok(());
                }
                '\'' => {
                    if in_double_quote {
                        in_dq_single_quote = !in_dq_single_quote;
                        self.idx = self.idx.saturating_add(1);
                    } else if let Err(err) = self.scan_single_quote() {
                        break Err(err);
                    }
                }
                '"' => {
                    if let Err(err) = self.scan_double_quote() {
                        break Err(err);
                    }
                }
                '`' => {
                    if let Err(err) = self.scan_backtick() {
                        break Err(err);
                    }
                }
                '<' | '>' if !in_double_quote && self.peek(1) == Some('(') => {
                    self.idx = self.idx.saturating_add(2);
                    if let Err(err) = self.scan_command_sub() {
                        break Err(err);
                    }
                }
                '$' => match self.peek(1) {
                    Some('\\') if self.peek(2) == Some('\n') => {
                        break Err("contains ambiguous line continuation immediately after `$`");
                    }
                    Some('\'') => {
                        if in_double_quote {
                            break Err(
                                "contains cross-shell ambiguous `$'...'` inside double-quoted `${...}`",
                            );
                        }
                        if let Err(err) = self.scan_ansi_single_quote() {
                            break Err(err);
                        }
                    }
                    Some('{') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_parameter(in_double_quote) {
                            break Err(err);
                        }
                    }
                    Some('(') if self.peek(2) == Some('(') => {
                        self.idx = self.idx.saturating_add(3);
                        if let Err(err) = self.scan_arithmetic(false) {
                            break Err(err);
                        }
                    }
                    Some('(') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_command_sub() {
                            break Err(err);
                        }
                    }
                    Some('[') => {
                        break Err("contains ambiguous legacy `$[...]` arithmetic syntax");
                    }
                    _ => self.idx = self.idx.saturating_add(1),
                },
                _ => self.idx = self.idx.saturating_add(1),
            }
        };
        self.depth = self.depth.saturating_sub(1);
        res
    }

    pub(super) fn scan_arithmetic(&mut self, allow_semicolon: bool) -> Result<(), &'static str> {
        if self.depth >= MAX_FUNCTION_SCAN_DEPTH {
            return Err("exceeded maximum arithmetic nesting depth");
        }
        self.depth = self.depth.saturating_add(1);
        let mut paren_depth = 0usize;
        let mut word_start = true;
        let res = loop {
            if self.is_line_continuation() {
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            let Some(ch) = self.peek(0) else {
                break Err("has an unclosed `((...))` arithmetic expression");
            };
            match ch {
                '\\' => {
                    if self.peek(1).is_none() {
                        break Err("has an unclosed `((...))` arithmetic expression");
                    }
                    self.idx = self.idx.saturating_add(2);
                    word_start = false;
                }
                '\'' => {
                    break Err("contains cross-shell ambiguous single quote inside `((...))`");
                }
                '#' if word_start => {
                    break Err("contains cross-shell ambiguous `#` inside `((...))`");
                }
                ';' if !allow_semicolon => {
                    break Err("contains ambiguous `;` inside `((...))`");
                }
                '"' => {
                    if let Err(err) = self.scan_double_quote() {
                        break Err(err);
                    }
                    word_start = false;
                }
                '`' => {
                    if let Err(err) = self.scan_backtick() {
                        break Err(err);
                    }
                    word_start = false;
                }
                '$' => match self.peek(1) {
                    Some('\\') if self.peek(2) == Some('\n') => {
                        break Err("contains ambiguous line continuation immediately after `$`");
                    }
                    Some('\'' | '[') => {
                        break Err("contains ambiguous quote or `$[...]` inside `((...))`");
                    }
                    Some('{') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_parameter(true) {
                            break Err(err);
                        }
                        word_start = false;
                    }
                    Some('(') if self.peek(2) == Some('(') => {
                        self.idx = self.idx.saturating_add(3);
                        if let Err(err) = self.scan_arithmetic(false) {
                            break Err(err);
                        }
                        word_start = false;
                    }
                    Some('(') => {
                        self.idx = self.idx.saturating_add(2);
                        if let Err(err) = self.scan_command_sub() {
                            break Err(err);
                        }
                        word_start = false;
                    }
                    _ => {
                        self.idx = self.idx.saturating_add(1);
                        word_start = false;
                    }
                },
                '(' => {
                    paren_depth = paren_depth.saturating_add(1);
                    self.idx = self.idx.saturating_add(1);
                    word_start = true;
                }
                ')' if paren_depth > 0 => {
                    paren_depth = paren_depth.saturating_sub(1);
                    self.idx = self.idx.saturating_add(1);
                    word_start = false;
                }
                ')' if self.peek(1) == Some(')') => {
                    self.idx = self.idx.saturating_add(2);
                    break Ok(());
                }
                ')' => {
                    break Err("contains ambiguous single `)` closing `((`");
                }
                other => {
                    word_start = other.is_whitespace() || matches!(other, ';' | ',' | '(' | ')');
                    self.idx = self.idx.saturating_add(1);
                }
            }
        };
        self.depth = self.depth.saturating_sub(1);
        res
    }

    pub(super) fn scan_double_bracket(&mut self) -> Result<(), &'static str> {
        let mut paren_depth = 0usize;
        loop {
            self.skip_horizontal_blanks();
            let Some(ch) = self.peek(0) else {
                return Err("has an unclosed `[[ ... ]]` test expression");
            };
            match ch {
                '\n' => {
                    self.idx = self.idx.saturating_add(1);
                }
                '(' => {
                    paren_depth = paren_depth.saturating_add(1);
                    self.idx = self.idx.saturating_add(1);
                }
                ')' => {
                    let Some(next_depth) = paren_depth.checked_sub(1) else {
                        return Err("has unmatched `)` inside `[[ ... ]]`");
                    };
                    paren_depth = next_depth;
                    self.idx = self.idx.saturating_add(1);
                }
                '&' if self.peek(1) == Some('&') => {
                    self.idx = self.idx.saturating_add(2);
                }
                '|' if self.peek(1) == Some('|') => {
                    self.idx = self.idx.saturating_add(2);
                }
                ';' | '&' | '|' => {
                    return Err("contains invalid operator inside `[[ ... ]]`");
                }
                '<' | '>' => {
                    if ch == '<' && self.peek(1) == Some('<') {
                        return Err("contains invalid `<<` inside `[[ ... ]]`");
                    }
                    self.idx = self.idx.saturating_add(1);
                }
                _ => {
                    let word = self.read_word()?;
                    if !word.has_quoting && word.text == "]]" {
                        if paren_depth != 0 {
                            return Err("has unbalanced `(` inside `[[ ... ]]`");
                        }
                        return Ok(());
                    }
                }
            }
        }
    }

    pub(super) fn read_heredoc_op(
        &mut self,
        pending_heredocs: &mut Vec<PendingHeredoc>,
    ) -> Result<(), &'static str> {
        if pending_heredocs.len() >= MAX_FUNCTION_SCAN_HEREDOCS {
            return Err("exceeded maximum here-documents per command line");
        }
        self.idx = self.idx.saturating_add(2);
        let strips_tabs = self.peek(0) == Some('-');
        if strips_tabs {
            self.idx = self.idx.saturating_add(1);
        }
        if self.is_line_continuation() {
            return Err("contains ambiguous line continuation after `<<`");
        }
        self.skip_horizontal_blanks();

        let mut delimiter = String::new();
        let mut has_quotes = false;
        let mut quote: Option<char> = None;
        while let Some(ch) = self.peek(0) {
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
                    self.idx = self.idx.saturating_add(1);
                }
                (Some(open), _) if ch == open => {
                    quote = None;
                    self.idx = self.idx.saturating_add(1);
                }
                (None | Some('"'), '\\') if self.is_line_continuation() => {
                    self.idx = self.idx.saturating_add(2);
                }
                (None | Some('"'), '\\') => {
                    has_quotes = true;
                    self.idx = self.idx.saturating_add(1);
                    let Some(next) = self.peek(0) else {
                        return Err("has truncated here-document delimiter");
                    };
                    if quote.is_some() && !matches!(next, '$' | '`' | '"' | '\\') {
                        delimiter.push('\\');
                    }
                    delimiter.push(next);
                    self.idx = self.idx.saturating_add(1);
                }
                _ => {
                    if quote != Some('\'') && matches!(ch, '$' | '`') {
                        return Err("contains ambiguous expansion in here-document delimiter");
                    }
                    delimiter.push(ch);
                    self.idx = self.idx.saturating_add(1);
                }
            }
        }
        if quote.is_some() || delimiter.is_empty() {
            return Err("has missing or unclosed here-document delimiter");
        }
        pending_heredocs.push(PendingHeredoc {
            delimiter,
            strips_tabs,
            is_expanded: !has_quotes,
        });
        Ok(())
    }

    pub(super) fn consume_pending_heredocs(
        &mut self,
        pending_heredocs: &mut Vec<PendingHeredoc>,
    ) -> Result<(), &'static str> {
        for doc in pending_heredocs.drain(..) {
            let mut continues_line = false;
            let mut closed = false;
            while self.idx < self.chars.len() {
                let line_start = self.idx;
                while let Some(ch) = self.peek(0) {
                    if ch == '\n' {
                        break;
                    }
                    self.idx = self.idx.saturating_add(1);
                }
                let line_end = self.idx;
                if self.peek(0) == Some('\n') {
                    self.idx = self.idx.saturating_add(1);
                }
                let line_slice = self.chars.get(line_start..line_end).unwrap_or_default();
                let trimmed_slice = if doc.strips_tabs {
                    let tab_count = line_slice.iter().take_while(|&&(_, ch)| ch == '\t').count();
                    line_slice.get(tab_count..).unwrap_or_default()
                } else {
                    line_slice
                };
                if chars_match_str(trimmed_slice, &doc.delimiter) {
                    if continues_line {
                        return Err(
                            "contains cross-shell ambiguous backslash-continued here-document delimiter",
                        );
                    }
                    closed = true;
                    break;
                }
                let trailing_backslashes = line_slice
                    .iter()
                    .rev()
                    .take_while(|&&(_, ch)| ch == '\\')
                    .count();
                continues_line = doc.is_expanded && trailing_backslashes % 2 == 1;
            }
            if !closed {
                return Err("has an unterminated here-document");
            }
        }
        Ok(())
    }
}

fn chars_match_str(slice: &[(usize, char)], expected: &str) -> bool {
    let mut expected_chars = expected.chars();
    for &(_, ch) in slice {
        if expected_chars.next() != Some(ch) {
            return false;
        }
    }
    expected_chars.next().is_none()
}
