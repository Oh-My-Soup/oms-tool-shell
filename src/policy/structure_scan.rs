//! Splits a command line into pipelines and finds substitutions, redirections, here-documents and
//! background jobs.

use std::mem;

use super::risk::AnalysisAccumulator;

/// What one scan found. The stages of the pipelines have no comments and no bodies of
/// here-documents. A substitution in them is empty, as in `echo $()`, because its content is one of
/// the `nested_payloads`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the scan can find any combination of them"
)]
#[derive(Default)]
pub(super) struct ShellScan {
    pub(super) pipelines: Vec<Vec<String>>,
    pub(super) nested_payloads: Vec<NestedPayload>,
    pub(super) has_command_substitution: bool,
    pub(super) has_output_redirection: bool,
    pub(super) has_backgrounding: bool,
    /// Whether a quote or a here-document does not end, or shells disagree on where it ends. What
    /// follows may then have been taken for text.
    pub(super) has_unclear_end: bool,
}

pub(super) struct NestedPayload {
    pub(super) text: String,
    pub(super) source: PayloadSource,
}

/// Whether a text must be a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PayloadSource {
    /// A shell runs it, so all of its quotes must end.
    Commands,
    /// Input of a program, such as a here-document. Only a shell would run it, and a letter with
    /// an apostrophe is no mistake.
    Input,
}

/// What the scanner is inside of. Offsets point to the first character after the opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFrame {
    SingleQuote,
    /// `$'…'`, where a backslash escapes the next character.
    AnsiQuote,
    DoubleQuote,
    /// The body of a here-document whose delimiter has no quotes. It never ends in a scan.
    HereDocument,
    /// `$(…)`, `<(…)` or `>(…)`.
    CommandSubstitution {
        start: usize,
        paren_depth: usize,
    },
    /// `$((…))`, until a single `)` shows that it is a substitution that begins with a subshell.
    Arithmetic {
        start: usize,
        paren_depth: usize,
    },
    Backtick {
        start: usize,
    },
    /// `${…}`
    Parameter {
        start: usize,
        /// Length of the stage before the opener.
        stage_length: usize,
        in_double_quotes: bool,
        /// Whether `'` stands for itself here.
        has_plain_single_quotes: bool,
        has_quotes: bool,
    },
}

/// A here-document whose body begins after the end of the line.
struct PendingHereDocument {
    delimiter: String,
    strips_tabs: bool,
    /// Whether the shell expands the body. A quote in the delimiter prevents that.
    is_expanded: bool,
}

/// Blanks between words. Other white space is part of a word for the shell.
pub(super) const fn is_blank(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n')
}

/// Characters that end a word if they are not quoted.
const fn ends_word(ch: char) -> bool {
    is_blank(ch) || matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')')
}

/// Scan a command line in one pass, following quotes and substitutions as the shell does, and split
/// it into lists (`;`, `&`, `&&`, `||`, newline) of pipelines (`|`, `|&`).
///
/// Nested payloads come innermost first. Payloads that exceed the work limit of `acc` are left out.
pub(super) fn scan_shell_structure(cmd: &str, acc: &mut AnalysisAccumulator) -> ShellScan {
    let chars: Vec<char> = cmd.chars().collect();
    Scanner::new(&chars, acc).run(None)
}

struct Scanner<'a> {
    chars: &'a [char],
    acc: &'a mut AnalysisAccumulator,
    pos: usize,
    stack: Vec<ScanFrame>,
    /// How many frames of the stack hide their content from the stage.
    hiding_frames: usize,
    /// Whether an unquoted `#` at `pos` starts a comment.
    is_word_start: bool,
    pending_documents: Vec<PendingHereDocument>,
    pipeline: Vec<String>,
    stage: String,
    scan: ShellScan,
}

impl<'a> Scanner<'a> {
    fn new(chars: &'a [char], acc: &'a mut AnalysisAccumulator) -> Self {
        Self {
            chars,
            acc,
            pos: 0,
            stack: Vec::new(),
            hiding_frames: 0,
            is_word_start: true,
            pending_documents: Vec::new(),
            pipeline: Vec::new(),
            stage: String::new(),
            scan: ShellScan::default(),
        }
    }

    fn run(mut self, outermost: Option<ScanFrame>) -> ShellScan {
        self.stack.extend(outermost);
        while let Some(ch) = self.peek(0) {
            self.step(ch);
        }
        self.finish()
    }

    fn step(&mut self, ch: char) {
        let frame = self.stack.last().copied();
        // The shell removes a line continuation before it looks for words.
        let keeps_continuation = matches!(
            frame,
            Some(ScanFrame::SingleQuote | ScanFrame::AnsiQuote | ScanFrame::Backtick { .. })
        );
        if ch == '\\' && self.peek(1) == Some('\n') && !keeps_continuation {
            self.pos += 2;
            return;
        }
        match frame {
            Some(ScanFrame::SingleQuote) => {
                if ch == '\'' {
                    self.stack.pop();
                }
                self.take(1);
            }
            Some(ScanFrame::AnsiQuote) => self.step_ansi_quote(ch),
            Some(ScanFrame::DoubleQuote | ScanFrame::HereDocument) => {
                if self.take_escaped(ch) || self.open_expansion(ch) {
                    return;
                }
                if ch == '"' && frame == Some(ScanFrame::DoubleQuote) {
                    self.stack.pop();
                }
                self.take(1);
            }
            Some(ScanFrame::Backtick { start }) => {
                if ch == '\\' {
                    self.take(2);
                } else if ch == '`' {
                    self.close_backtick(start);
                } else {
                    self.take(1);
                }
            }
            Some(ScanFrame::Parameter {
                start,
                stage_length,
                has_plain_single_quotes,
                has_quotes,
                ..
            }) => {
                if self.take_escaped(ch) || self.open_expansion(ch) {
                    return;
                }
                if ch == '}' {
                    self.close_parameter(start, stage_length, has_quotes);
                } else if ch == '"' || (ch == '\'' && !has_plain_single_quotes) {
                    self.note_quotes_in_parameter();
                    self.open_quote(ch);
                } else {
                    self.take(1);
                }
            }
            Some(ScanFrame::Arithmetic { start, paren_depth }) => {
                self.step_arithmetic(ch, start, paren_depth);
            }
            Some(ScanFrame::CommandSubstitution { start, paren_depth }) => {
                if !self.step_word(ch) {
                    self.step_in_substitution(ch, start, paren_depth);
                }
            }
            None => {
                if !self.step_word(ch) {
                    self.step_operator(ch);
                }
            }
        }
    }

    fn step_ansi_quote(&mut self, ch: char) {
        if ch == '\\' {
            // A shell without this kind of quote sees the end of a quote here.
            self.scan.has_unclear_end |= self.peek(1) == Some('\'');
            self.take(2);
            return;
        }
        if ch == '\'' {
            self.stack.pop();
        }
        self.take(1);
    }

    fn step_arithmetic(&mut self, ch: char, start: usize, paren_depth: usize) {
        if self.take_escaped(ch) || self.open_expansion(ch) {
            return;
        }
        match ch {
            '\'' | '"' => self.open_quote(ch),
            '(' => {
                self.set_paren_depth(paren_depth + 1);
                self.take(1);
            }
            ')' if paren_depth > 0 => {
                self.set_paren_depth(paren_depth - 1);
                self.take(1);
            }
            ')' if self.peek(1) == Some(')') => {
                self.close_hiding_frame(')', 2);
            }
            ')' => {
                // `$((a); b)` runs commands. This `)` ends the subshell that they begin with.
                self.scan.has_command_substitution = true;
                self.stack.pop();
                self.stack.push(ScanFrame::CommandSubstitution {
                    start: start.saturating_sub(1),
                    paren_depth: 0,
                });
                self.is_word_start = true;
                self.take(1);
            }
            _ => self.take(1),
        }
    }

    /// Handle what is the same in every list of commands: quotes, expansions, comments, blanks and
    /// here-documents. Returns `false` if `ch` is something else.
    fn step_word(&mut self, ch: char) -> bool {
        let is_word_start = mem::replace(&mut self.is_word_start, false);
        if self.take_escaped(ch) || self.open_expansion(ch) {
            return true;
        }
        match ch {
            '\'' | '"' => self.open_quote(ch),
            '$' if self.peek(1) == Some('\'') => {
                self.stack.push(ScanFrame::AnsiQuote);
                self.take(2);
            }
            '#' if is_word_start => {
                while self.peek(0).is_some_and(|next| next != '\n') {
                    self.pos += 1;
                }
                self.is_word_start = true;
            }
            ' ' | '\t' => {
                self.is_word_start = true;
                self.take(1);
            }
            '<' | '>' if self.peek(1) == Some('(') => {
                self.open_substitution(2);
            }
            '<' if self.peek(1) == Some('<') && self.peek(2) == Some('<') => {
                self.is_word_start = true;
                self.take(3);
            }
            '<' if self.peek(1) == Some('<') && !self.is_shift_operator() => {
                self.open_here_document();
            }
            _ => return false,
        }
        true
    }

    fn step_in_substitution(&mut self, ch: char, start: usize, paren_depth: usize) {
        self.is_word_start = ends_word(ch);
        match ch {
            '\n' => {
                self.pos += 1;
                self.skip_here_documents();
            }
            '(' => {
                self.set_paren_depth(paren_depth + 1);
                self.take(1);
            }
            ')' if paren_depth > 0 => {
                self.set_paren_depth(paren_depth - 1);
                self.take(1);
            }
            ')' => {
                self.push_slice(start, self.pos);
                self.is_word_start = false;
                self.close_hiding_frame(')', 1);
            }
            _ => self.take(1),
        }
    }

    /// Handle an operator or an ordinary character outside of quotes and substitutions.
    fn step_operator(&mut self, ch: char) {
        self.is_word_start = ends_word(ch);
        match ch {
            '\n' => {
                self.pos += 1;
                // A command can continue on the line after `|`.
                if !self.stage.trim().is_empty() || self.pipeline.is_empty() {
                    self.end_pipeline();
                }
                self.read_here_documents();
            }
            ';' => {
                self.end_pipeline();
                // `;&` in a `case` starts no background job.
                self.pos += if self.peek(1) == Some('&') { 2 } else { 1 };
            }
            '|' if self.peek(1) == Some('|') => {
                self.end_pipeline();
                self.pos += 2;
            }
            '|' => {
                self.end_stage();
                self.pos += if self.peek(1) == Some('&') { 2 } else { 1 };
            }
            '&' if self.peek(1) == Some('&') => {
                self.end_pipeline();
                self.pos += 2;
            }
            '&' if self.peek(1) == Some('>') => {
                self.scan.has_output_redirection = true;
                self.take(if self.peek(2) == Some('>') { 3 } else { 2 });
            }
            '&' => {
                self.scan.has_backgrounding = true;
                self.end_pipeline();
                self.pos += 1;
            }
            '<' => self.take(if self.peek(1) == Some('&') { 2 } else { 1 }),
            '>' => {
                let is_duplication = self.peek(1) == Some('&');
                self.take(
                    if is_duplication || matches!(self.peek(1), Some('>' | '|')) {
                        2
                    } else {
                        1
                    },
                );
                // `>&2` and `>&-` write to no file.
                if !(is_duplication && self.names_descriptor()) {
                    self.scan.has_output_redirection = true;
                }
            }
            _ => self.take(1),
        }
    }

    /// Whether the next word is a number or `-`, so that `>&` before it opens no file.
    fn names_descriptor(&self) -> bool {
        let rest = self.chars.get(self.pos..).unwrap_or_default();
        let mut word = rest
            .iter()
            .skip_while(|ch| matches!(ch, ' ' | '\t'))
            .take_while(|ch| !ends_word(**ch))
            .peekable();
        word.peek().is_some() && word.all(|ch| ch.is_ascii_digit() || *ch == '-')
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.pos + ahead).copied()
    }

    /// Copy the next `count` characters into the stage, unless a substitution hides them.
    fn take(&mut self, count: usize) {
        for _ in 0..count {
            let Some(ch) = self.peek(0) else {
                return;
            };
            if self.hiding_frames == 0 {
                self.stage.push(ch);
            }
            self.pos += 1;
        }
    }

    fn take_escaped(&mut self, ch: char) -> bool {
        let is_escaped = ch == '\\' && self.peek(1).is_some();
        if is_escaped {
            self.take(2);
        }
        is_escaped
    }

    fn open_quote(&mut self, ch: char) {
        self.stack.push(if ch == '"' {
            ScanFrame::DoubleQuote
        } else {
            ScanFrame::SingleQuote
        });
        self.take(1);
    }

    /// Enter the expansion that begins at `ch`, if one does.
    fn open_expansion(&mut self, ch: char) -> bool {
        match (ch, self.peek(1)) {
            ('`', _) => {
                self.scan.has_command_substitution = true;
                self.take(1);
                self.hiding_frames += 1;
                self.stack.push(ScanFrame::Backtick { start: self.pos });
            }
            ('$', Some('(')) if self.peek(2) == Some('(') => {
                self.take(2);
                self.hiding_frames += 1;
                self.pos += 1;
                self.stack.push(ScanFrame::Arithmetic {
                    start: self.pos,
                    paren_depth: 0,
                });
            }
            ('$', Some('(')) => self.open_substitution(2),
            ('$', Some('{')) => self.open_parameter(),
            _ => return false,
        }
        true
    }

    fn open_substitution(&mut self, opener_length: usize) {
        self.scan.has_command_substitution = true;
        self.take(opener_length);
        self.hiding_frames += 1;
        self.is_word_start = true;
        self.stack.push(ScanFrame::CommandSubstitution {
            start: self.pos,
            paren_depth: 0,
        });
    }

    fn open_parameter(&mut self) {
        let in_double_quotes = matches!(
            self.stack.last(),
            Some(
                ScanFrame::DoubleQuote
                    | ScanFrame::HereDocument
                    | ScanFrame::Parameter {
                        in_double_quotes: true,
                        ..
                    }
            )
        );
        let stage_length = self.stage.len();
        self.take(2);
        let rest = self.chars.get(self.pos..).unwrap_or_default();
        // In double quotes, `'` is special in patterns, as in `"${x%'}'}"`, but not in other words.
        let operator = rest
            .iter()
            .skip(1)
            .find(|ch| !(ch.is_ascii_alphanumeric() || **ch == '_'));
        self.stack.push(ScanFrame::Parameter {
            start: self.pos,
            stage_length,
            in_double_quotes,
            has_plain_single_quotes: in_double_quotes
                && !matches!(operator, Some('#' | '%' | '/' | '^' | ',')),
            has_quotes: false,
        });
    }

    fn close_parameter(&mut self, start: usize, stage_length: usize, has_quotes: bool) {
        // `${ command; }` and `${| command; }` run commands in newer shells.
        if self
            .chars
            .get(start)
            .is_some_and(|ch| is_blank(*ch) || *ch == '|')
        {
            self.scan.has_command_substitution = true;
            self.push_slice(start, self.pos);
        }
        self.stack.pop();
        if has_quotes && self.hiding_frames == 0 {
            // The words of the stage must not depend on quotes in here.
            self.stage.truncate(stage_length);
            self.stage.push_str("${");
        }
        self.take(1);
    }

    fn note_quotes_in_parameter(&mut self) {
        if let Some(ScanFrame::Parameter { has_quotes, .. }) = self.stack.last_mut() {
            *has_quotes = true;
        }
    }

    fn set_paren_depth(&mut self, depth: usize) {
        if let Some(
            ScanFrame::CommandSubstitution { paren_depth, .. }
            | ScanFrame::Arithmetic { paren_depth, .. },
        ) = self.stack.last_mut()
        {
            *paren_depth = depth;
        }
    }

    /// Leave a substitution. Its closer has `length` characters, of which the stage gets one.
    fn close_hiding_frame(&mut self, closer: char, length: usize) {
        self.stack.pop();
        self.hiding_frames = self.hiding_frames.saturating_sub(1);
        if self.hiding_frames == 0 {
            self.stage.push(closer);
        }
        self.pos += length;
    }

    fn close_backtick(&mut self, start: usize) {
        let content = self.chars.get(start..self.pos).unwrap_or_default();
        if self.acc.charge(content.len()) {
            let enclosing = self.stack.len().checked_sub(2);
            let in_double_quotes = enclosing
                .and_then(|index| self.stack.get(index))
                .is_some_and(|frame| matches!(frame, ScanFrame::DoubleQuote));
            self.push_payload(unescape_backticks(content, in_double_quotes));
        }
        self.close_hiding_frame('`', 1);
    }

    fn push_slice(&mut self, start: usize, end: usize) {
        let content = self.chars.get(start..end).unwrap_or_default();
        if self.acc.charge(content.len()) {
            self.push_payload(content.iter().collect());
        }
    }

    fn push_payload(&mut self, text: String) {
        self.scan.nested_payloads.push(NestedPayload {
            text,
            source: PayloadSource::Commands,
        });
    }

    /// Whether the `<<` at `pos` moves bits, as in `((x = 1 << 2))`.
    fn is_shift_operator(&self) -> bool {
        let operand = self.chars.get(self.pos + 2..).unwrap_or_default().iter();
        self.stage.contains("((")
            && operand
                .copied()
                .find(|ch| *ch != ' ')
                .is_some_and(|ch| ch.is_ascii_digit() || matches!(ch, '=' | '('))
    }

    /// Read `<<` and the delimiter. The body follows after the end of the line.
    fn open_here_document(&mut self) {
        self.take(2);
        let strips_tabs = self.peek(0) == Some('-');
        if strips_tabs {
            self.take(1);
        }
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.take(1);
        }
        let mut delimiter = String::new();
        let mut has_quotes = false;
        let mut quote = None;
        while let Some(ch) = self.peek(0) {
            match (quote, ch) {
                (None, _) if ends_word(ch) => break,
                (None, '\'' | '"') => {
                    has_quotes = true;
                    quote = Some(ch);
                }
                (Some(open), _) if ch == open => quote = None,
                (None | Some('"'), '\\') => {
                    has_quotes = true;
                    self.take(1);
                    let next = self.peek(0);
                    if quote.is_some() && !matches!(next, Some('$' | '`' | '"' | '\\' | '\n')) {
                        delimiter.push(ch);
                    }
                    delimiter.extend(next.filter(|next| *next != '\n'));
                }
                _ => {
                    // Shells read an expansion in a delimiter differently.
                    self.scan.has_unclear_end |= quote != Some('\'') && matches!(ch, '$' | '`');
                    delimiter.push(ch);
                }
            }
            self.take(1);
        }
        self.scan.has_unclear_end |= quote.is_some();
        self.pending_documents.push(PendingHereDocument {
            delimiter,
            strips_tabs,
            is_expanded: !has_quotes,
        });
    }

    /// Read the bodies that begin on this line, and scan them for substitutions.
    fn read_here_documents(&mut self) {
        for document in mem::take(&mut self.pending_documents) {
            let body = self.skip_body(&document);
            if !self.acc.charge(body.len()) {
                return;
            }
            if document.is_expanded {
                let nested = Scanner::new(body, &mut *self.acc).run(Some(ScanFrame::HereDocument));
                self.scan.nested_payloads.extend(nested.nested_payloads);
                self.scan.has_command_substitution |= nested.has_command_substitution;
                self.scan.has_unclear_end |= nested.has_unclear_end;
            }
            self.scan.nested_payloads.push(NestedPayload {
                text: body.iter().collect(),
                source: PayloadSource::Input,
            });
        }
    }

    /// Skip the bodies in a substitution. They are read when its content is analyzed.
    fn skip_here_documents(&mut self) {
        for document in mem::take(&mut self.pending_documents) {
            self.skip_body(&document);
        }
    }

    /// Move behind the line with the delimiter and return the lines before it.
    fn skip_body(&mut self, document: &PendingHereDocument) -> &'a [char] {
        let chars = self.chars;
        let start = self.pos;
        let mut continues_line = false;
        while self.pos < chars.len() {
            let line_start = self.pos;
            let rest = chars.get(line_start..).unwrap_or_default();
            let length = rest.iter().position(|ch| *ch == '\n');
            let line = rest.get(..length.unwrap_or(rest.len())).unwrap_or_default();
            self.pos = length.map_or(chars.len(), |length| line_start + length + 1);

            let tabs = if document.strips_tabs {
                line.iter().take_while(|ch| **ch == '\t').count()
            } else {
                0
            };
            let is_delimiter = !continues_line
                && line
                    .iter()
                    .skip(tabs)
                    .copied()
                    .eq(document.delimiter.chars());
            if is_delimiter {
                return chars.get(start..line_start).unwrap_or_default();
            }
            let backslashes = line.iter().rev().take_while(|ch| **ch == '\\').count();
            continues_line = document.is_expanded && backslashes % 2 == 1;
        }
        self.scan.has_unclear_end = true;
        chars.get(start..).unwrap_or_default()
    }

    fn end_stage(&mut self) {
        let stage = self.stage.trim_matches(is_blank);
        if !stage.is_empty() {
            self.pipeline.push(stage.to_owned());
        }
        self.stage.clear();
    }

    fn end_pipeline(&mut self) {
        self.end_stage();
        if !self.pipeline.is_empty() {
            self.scan.pipelines.push(mem::take(&mut self.pipeline));
        }
    }

    fn finish(mut self) -> ShellScan {
        // The content of a substitution that does not end is analyzed all the same.
        for frame in mem::take(&mut self.stack).into_iter().rev() {
            match frame {
                ScanFrame::CommandSubstitution { start, .. }
                | ScanFrame::Arithmetic { start, .. }
                | ScanFrame::Backtick { start } => {
                    if start < self.chars.len() {
                        self.push_slice(start, self.chars.len());
                    }
                }
                ScanFrame::HereDocument => {}
                ScanFrame::SingleQuote
                | ScanFrame::AnsiQuote
                | ScanFrame::DoubleQuote
                | ScanFrame::Parameter { .. } => self.scan.has_unclear_end = true,
            }
        }
        self.end_pipeline();
        self.scan
    }
}

/// Remove the backslashes that only protect a character from the enclosing backticks.
fn unescape_backticks(content: &[char], in_double_quotes: bool) -> String {
    let mut text = String::with_capacity(content.len());
    let mut chars = content.iter().copied().peekable();
    while let Some(ch) = chars.next() {
        let is_protected =
            |next: &char| matches!(next, '`' | '\\' | '$') || (in_double_quotes && *next == '"');
        match chars.next_if(|next| ch == '\\' && is_protected(next)) {
            Some(protected) => text.push(protected),
            None => text.push(ch),
        }
    }
    text
}
