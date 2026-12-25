//! Splits a command line into pipelines and finds substitutions, redirections, here-documents and
//! background jobs.

mod array_subscript;
mod here_documents;
mod parameter;

use std::{iter, mem};

pub(super) use self::parameter::HiddenParameter;
use self::{
    array_subscript::AssignmentTracker,
    here_documents::PendingHereDocument,
    parameter::{ParameterFrame, strip_unquoted_continuations},
};
use super::{
    host_system::HostSystem, launcher::is_grouping_or_shell_prefix_keyword,
    risk::AnalysisAccumulator,
};

/// One stage of a scanned pipeline together with any quoted `${…}` parameter expansions that were
/// collapsed to `${}` in `text` so tokenization does not split on quotes inside them.
#[derive(PartialEq, Eq)]
pub(super) struct PipelineStage {
    pub(super) text: String,
    pub(super) hidden_parameters: Vec<HiddenParameter>,
}

/// What one scan found. The stages of the pipelines have no comments and no bodies of
/// here-documents. A substitution in them is empty, as in `echo $()`, because its content is one of
/// the `nested_payloads`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the scan can find any combination of them"
)]
#[derive(Default)]
pub(super) struct ShellScan {
    pub(super) pipelines: Vec<Vec<PipelineStage>>,
    pub(super) nested_payloads: Vec<NestedPayload>,
    /// Raw bare array-assignment subscripts (`[…]` from `name[…]=…` or `name[…]+=…`) captured
    /// before quote removal and operator splitting.
    pub(super) array_subscripts: Vec<String>,
    pub(super) has_command_substitution: bool,
    pub(super) has_output_redirection: bool,
    pub(super) has_backgrounding: bool,
    /// Whether a quote, a substitution or a here-document does not end, or shells disagree on where
    /// it ends. What follows may then have been taken for text.
    pub(super) has_unclear_end: bool,
    /// Whether the end is only unclear because a quote or an expansion is still open there. A shell
    /// that reads the text like this reports an error instead of running that part.
    pub(super) is_only_open: bool,
    /// Positions of each `\'` in a `$'...'`, where a shell without that kind of quote ends it.
    pub(super) escaped_quotes: Vec<usize>,
    /// Positions of each `$'` that was read as a `$` in front of a plain quote.
    plain_ansi_quotes: Vec<usize>,
}

pub(super) struct NestedPayload {
    pub(super) text: String,
    pub(super) source: PayloadSource,
    /// `(pipeline_idx, stage_idx)` of the top-level stage that opened a here-document (`None` for
    /// command substitutions or payloads inside nested frames).
    pub(super) owner: Option<(usize, usize)>,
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
    /// `$'...'`, where a backslash escapes the next character.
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
    Parameter(ParameterFrame),
    /// Bare array-assignment subscript (`name[…]=…` or `name[…]+=…`) parsed with balanced brackets
    /// before quote removal.
    ArraySubscript {
        stage_length: usize,
        bracket_depth: usize,
    },
}

/// Whether the shell knows the quote `$'...'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnsiQuotes {
    Known,
    /// It reads a `$` in front of a plain quote.
    Unknown,
}

/// Whether the next word can be a keyword of the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeywordPlace {
    None,
    /// At the start of a command.
    Command,
    /// Behind `time`, where its option `-p` or the `--` can come first.
    AfterTime,
    /// Behind `coproc` or `function`, where a name can come first.
    AfterPrefix,
    /// Behind `for` and `select`, where only a name can come.
    LoopName,
    /// Behind that name.
    AfterName,
}

/// Blanks between words. Other white space is part of a word for the shell.
pub(super) const fn is_blank(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n')
}

/// Characters that end a word if they are not quoted.
const fn ends_word(ch: char) -> bool {
    is_blank(ch) || matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')')
}

/// The characters as the shell reads them outside of quotes, without the ends of continued lines.
fn without_continuations(chars: &[char]) -> impl Iterator<Item = char> + '_ {
    let mut chars = chars.iter().copied().peekable();
    let mut is_escaped = false;
    iter::from_fn(move || {
        loop {
            let ch = chars.next()?;
            is_escaped = ch == '\\' && !is_escaped;
            if !is_escaped || chars.next_if_eq(&'\n').is_none() {
                return Some(ch);
            }
            is_escaped = false;
        }
    })
}

/// State of a `((` that may begin either arithmetic (`((…))`) or nested subshells (`( (…) )`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnclearParen {
    frames: usize,
    depth: usize,
    start: usize,
    saw_param_paren: bool,
}

/// How far the arithmetic goes that `chars` begins with, after its `((`. `None` if a shell could read
/// it as commands with a quote, a comment, parens inside `${…}`, or a here-document in them, or if
/// it is long.
fn arithmetic_length(chars: &[char]) -> Option<usize> {
    const MAX_LENGTH: usize = 256;
    let mut depth = 0usize;
    let mut param_depth = 0usize;
    let mut skip_next = false;
    for (length, pair) in chars.windows(2).enumerate().take(MAX_LENGTH) {
        if mem::take(&mut skip_next) {
            continue;
        }
        match pair {
            ['$', '$'] => skip_next = true,
            ['$', '{'] => {
                param_depth = param_depth.saturating_add(1);
                skip_next = true;
            }
            ['}', _] if param_depth > 0 => param_depth = param_depth.saturating_sub(1),
            ['(' | ')', _] if param_depth > 0 => return None,
            [')', ')'] if depth == 0 => return Some(length),
            [')', _] => depth = depth.checked_sub(1)?,
            ['$', '('] | ['\'' | '"' | '`' | '\\' | '#' | '\n', _] => return None,
            ['(', _] => depth += 1,
            _ => {}
        }
    }
    None
}

/// Scan a command line in one pass, following quotes and substitutions as the shell does, and split
/// it into lists (`;`, `&`, `&&`, `||`, newline) of pipelines (`|`, `|&`).
///
/// Nested payloads come innermost first. Payloads that exceed the work limit of `acc` are left out.
pub(super) fn scan_shell_structure(cmd: &str, acc: &mut AnalysisAccumulator) -> ShellScan {
    let chars: Vec<char> = cmd.chars().collect();
    Scanner::new(&chars, acc).run(None)
}

/// Find the substitutions in a text that is no command, but that the shell expands.
pub(super) fn scan_expansions(text: &str, acc: &mut AnalysisAccumulator) -> ShellScan {
    let chars: Vec<char> = text.chars().collect();
    Scanner::new(&chars, acc).run(Some(ScanFrame::HereDocument))
}

/// The two readings of a command with [`ShellScan::escaped_quotes`], written so that all shells agree
/// on them: the one of shells that know `$'...'`, and the one of shells for which `$` is text there.
pub(super) fn ansi_quote_readings(
    cmd: &str,
    escaped_quotes: &[usize],
    acc: &mut AnalysisAccumulator,
) -> [String; 2] {
    let chars: Vec<char> = cmd.chars().collect();
    let mut scanner = Scanner::new(&chars, acc);
    scanner.ansi_quotes = AnsiQuotes::Unknown;
    let plain_quotes = scanner.run(None).plain_ansi_quotes;

    let mut known = String::with_capacity(cmd.len());
    let mut unknown = String::with_capacity(cmd.len());
    let mut is_escaped_quote = false;
    for (position, &ch) in chars.iter().enumerate() {
        if plain_quotes.binary_search(&position).is_ok() {
            unknown.push('\\');
        }
        unknown.push(ch);

        if mem::take(&mut is_escaped_quote) {
            known.push_str("047");
        } else {
            known.push(ch);
            is_escaped_quote = escaped_quotes.binary_search(&position).is_ok();
        }
    }
    [known, unknown]
}

struct Scanner<'a> {
    chars: &'a [char],
    ansi_quotes: AnsiQuotes,
    acc: &'a mut AnalysisAccumulator,
    pos: usize,
    stack: Vec<ScanFrame>,
    /// How many frames of the stack hide their content from the stage.
    hiding_frames: usize,
    /// Whether an unquoted `#` at `pos` starts a comment.
    is_word_start: bool,
    /// Only followed in substitutions.
    keyword_place: KeywordPlace,
    /// How many frames and parentheses were open at each `case` that has no `esac` yet. Where it is
    /// the same number, a `)` ends a pattern.
    open_cases: Vec<(usize, usize)>,
    /// Position of the `))` that ends the last `((` which can only be arithmetic.
    arithmetic_end: usize,
    /// Each `((` that can begin arithmetic or two subshells, which differ in the meaning of `'`, `#`
    /// and `<<`: how many frames were open there, how many parentheses are open in it, and where its
    /// body begins. The first `)` that does not belong to one of those ends the doubt.
    unclear_parens: Vec<UnclearParen>,
    /// The character before `pos`, or the backslash that escapes it.
    previous: Option<char>,
    /// Whether the end of a continued line is between `previous` and `pos`.
    is_continued: bool,
    /// Whether `pos` is in `name=(…)`, outside of all frames.
    is_in_array: bool,
    /// Top-level command-prefix state for detecting bare array-assignment `name[…]=…` subscripts.
    assignment_tracker: AssignmentTracker,
    pending_documents: Vec<PendingHereDocument>,
    pipeline: Vec<PipelineStage>,
    stage: String,
    hidden_parameters: Vec<HiddenParameter>,
    scan: ShellScan,
}

impl<'a> Scanner<'a> {
    fn new(chars: &'a [char], acc: &'a mut AnalysisAccumulator) -> Self {
        Self {
            chars,
            ansi_quotes: AnsiQuotes::Known,
            acc,
            pos: 0,
            stack: Vec::new(),
            hiding_frames: 0,
            is_word_start: true,
            keyword_place: KeywordPlace::None,
            open_cases: Vec::new(),
            arithmetic_end: 0,
            unclear_parens: Vec::new(),
            previous: None,
            is_continued: false,
            is_in_array: false,
            assignment_tracker: AssignmentTracker::default(),
            pending_documents: Vec::new(),
            pipeline: Vec::new(),
            stage: String::new(),
            hidden_parameters: Vec::new(),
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
        if self.continues_line() && !keeps_continuation {
            self.pos += 2;
            self.is_continued = true;
            return;
        }
        if mem::take(&mut self.is_continued) {
            // One operator on two lines, which the scan does not put together.
            self.scan.has_unclear_end |= matches!(
                (self.previous, ch),
                (Some('$'), '$' | '(' | '{' | '[' | '\'')
                    | (Some('<'), '<' | '(' | '&')
                    | (Some('>'), '(' | '&' | '|')
                    | (Some('|'), '&')
                    | (Some('&'), '>')
            );
        }
        if frame.is_none() {
            self.follow_array(ch);
        }
        if matches!(frame, None | Some(ScanFrame::CommandSubstitution { .. })) {
            match ch {
                '(' => self.follow_open_paren(),
                ')' => self.follow_close_paren(),
                _ => {}
            }
        }
        self.previous = Some(ch);
        match frame {
            Some(ScanFrame::SingleQuote) => {
                if ch == '\'' {
                    self.stack.pop();
                } else if let Some(ScanFrame::Parameter(parameter)) =
                    self.stack.iter().nth_back(1).copied()
                {
                    self.check_single_quote_in_parameter(ch, parameter);
                }
                self.take(1);
            }
            Some(ScanFrame::AnsiQuote) => self.step_ansi_quote(ch),
            Some(ScanFrame::DoubleQuote | ScanFrame::HereDocument) => {
                if self.take_escaped(ch) || self.open_expansion(ch) {
                    return;
                }
                if ch == '$' && self.peek_after_continuations(1) == Some('[') {
                    // Legacy `$[…]` arithmetic can pair inner quotes in bash while POSIX shells
                    // keep it literal.
                    self.scan.has_unclear_end = true;
                    self.take_continued_pair();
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
            Some(ScanFrame::Parameter(parameter)) => self.step_parameter(ch, parameter),
            Some(ScanFrame::ArraySubscript {
                stage_length,
                bracket_depth,
            }) => self.step_array_subscript(ch, stage_length, bracket_depth),
            Some(ScanFrame::Arithmetic { start, paren_depth }) => {
                self.step_arithmetic(ch, start, paren_depth);
            }
            Some(ScanFrame::CommandSubstitution { start, paren_depth }) => {
                if self.is_word_start && self.keyword_place != KeywordPlace::None && !ends_word(ch)
                {
                    self.read_keyword(paren_depth);
                }
                if !self.step_word(ch) {
                    self.step_in_substitution(ch, start, paren_depth);
                }
            }
            None => {
                if !self.try_open_array_subscript(ch) {
                    self.note_top_level_char(ch);
                    if !self.step_word(ch) {
                        self.step_operator(ch);
                    }
                }
            }
        }
    }

    fn step_ansi_quote(&mut self, ch: char) {
        if ch == '\\' {
            // A shell without this kind of quote sees the end of a quote at `\'`, and ksh/zsh
            // control/meta escapes (`\c'`, `\c-'`, `\C'`, `\C-'`, `\M'`, `\M-'`) can consume `'`
            // instead of ending `$'...'`.
            let consumes_quote = matches!(self.peek(1), Some('c' | 'C' | 'M'))
                && (self.peek(2) == Some('\'')
                    || (self.peek(2) == Some('-') && self.peek(3) == Some('\'')));
            if self.peek(1) == Some('\'') {
                self.scan.escaped_quotes.push(self.pos);
                self.scan.has_unclear_end = true;
            }
            self.scan.has_unclear_end |= consumes_quote;
            self.take(2);
            return;
        }
        if ch == '\'' {
            self.stack.pop();
        }
        self.take(1);
    }

    fn step_arithmetic(&mut self, ch: char, start: usize, paren_depth: usize) {
        let is_word_start = mem::replace(&mut self.is_word_start, ends_word(ch));
        if self.take_escaped(ch) || self.open_expansion(ch) {
            return;
        }
        if ch == '$' && self.peek_after_continuations(1) == Some('[') {
            self.scan.has_unclear_end = true;
            self.take_continued_pair();
            return;
        }
        // Shells disagree on whether these begin a quote and a comment in arithmetic.
        self.scan.has_unclear_end |= ch == '\'' || (ch == '#' && is_word_start);
        match ch {
            '"' => self.open_quote(ch),
            '(' => {
                self.set_paren_depth(paren_depth + 1);
                self.take(1);
            }
            ')' if paren_depth > 0 => {
                self.set_paren_depth(paren_depth - 1);
                self.take(1);
            }
            ')' if self.peek(1) == Some(')') => {
                self.push_arithmetic_expression(start, self.pos);
                self.is_word_start = false;
                self.close_hiding_frame(')', 2);
            }
            ')' => {
                // `$((a); b)` runs commands in some shells. This `)` ends the subshell that they
                // begin with.
                self.scan.has_command_substitution = true;
                self.scan.has_unclear_end = true;
                self.stack.pop();
                self.stack.push(ScanFrame::CommandSubstitution {
                    start: start.saturating_sub(1),
                    paren_depth: 0,
                });
                self.is_word_start = true;
                self.keyword_place = KeywordPlace::Command;
                self.take(1);
            }
            _ => self.take(1),
        }
    }

    /// Follow `name=(…)`, whose items can stand on several lines.
    fn follow_array(&mut self, ch: char) {
        if !self.is_in_array {
            self.is_in_array = ch == '(' && self.previous == Some('=');
        } else if matches!(ch, ';' | '|' | '&' | '(')
            || (matches!(ch, '<' | '>') && self.peek(1) != Some('('))
        {
            // After an operator, which is an error here, bash goes on with the next line.
            self.scan.has_unclear_end = true;
            self.is_in_array = false;
            self.assignment_tracker.reset();
        }
    }

    fn follow_open_paren(&mut self) {
        let frame_count = self.stack.len();
        if let Some(paren) = self
            .unclear_parens
            .last_mut()
            .filter(|paren| paren.frames == frame_count)
        {
            paren.depth = paren.depth.saturating_add(1);
        } else if self.previous == Some('(') && !self.is_in_arithmetic() {
            let body_start = self.pos.saturating_add(1);
            let rest = self.chars.get(body_start..).unwrap_or_default();
            match arithmetic_length(rest) {
                Some(length) => {
                    let body_end = body_start.saturating_add(length);
                    self.arithmetic_end = body_end;
                    self.push_arithmetic_expression(body_start, body_end);
                }
                None => self.unclear_parens.push(UnclearParen {
                    frames: frame_count,
                    depth: 0,
                    start: body_start,
                    saw_param_paren: false,
                }),
            }
        }
    }

    fn follow_close_paren(&mut self) {
        let frame_count = self.stack.len();
        match self.unclear_parens.last_mut() {
            Some(paren) if paren.frames == frame_count && paren.depth == 0 => {
                if let Some(closed) = self.unclear_parens.pop() {
                    if self.peek(1) == Some(')') || closed.saw_param_paren {
                        self.push_arithmetic_expression(closed.start, self.pos);
                    }
                }
            }
            Some(paren) if paren.frames == frame_count => {
                paren.depth = paren.depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    /// Whether the text at `pos` is arithmetic for sure, as in `((x = 1 << 2))`.
    fn is_in_arithmetic(&self) -> bool {
        self.pos < self.arithmetic_end
    }

    fn is_in_unclear_parens(&self) -> bool {
        self.unclear_parens
            .last()
            .is_some_and(|paren| paren.frames == self.stack.len())
    }

    /// Read the word at `pos`, where a keyword can stand, and follow `case … esac`.
    fn read_keyword(&mut self, paren_depth: usize) {
        /// No keyword is longer.
        const MAX_LENGTH: usize = "function".len();
        let rest = self.chars.get(self.pos..).unwrap_or_default();
        let word: String = without_continuations(rest)
            .take_while(|ch| !ends_word(*ch))
            .take(MAX_LENGTH + 1)
            .collect();
        let level = (self.stack.len(), paren_depth);
        let place = mem::replace(&mut self.keyword_place, KeywordPlace::None);
        match word.as_str() {
            _ if place == KeywordPlace::LoopName => self.keyword_place = KeywordPlace::AfterName,
            "-p" | "--" if place == KeywordPlace::AfterTime => {
                self.keyword_place = KeywordPlace::AfterTime;
            }
            "case" => {
                // Where `time` is a program, `case` is its argument, and the `)` of the first
                // pattern ends the substitution.
                self.scan.has_unclear_end |= place == KeywordPlace::AfterTime;
                self.open_cases.push(level);
            }
            "esac" if place == KeywordPlace::Command => {
                if self.open_cases.last() == Some(&level) {
                    self.open_cases.pop();
                }
                self.keyword_place = KeywordPlace::Command;
            }
            "time" => self.keyword_place = KeywordPlace::AfterTime,
            "coproc" | "function" => self.keyword_place = KeywordPlace::AfterPrefix,
            "for" | "select" => self.keyword_place = KeywordPlace::LoopName,
            word if is_grouping_or_shell_prefix_keyword(word) => {
                self.keyword_place = KeywordPlace::Command;
            }
            _ if place == KeywordPlace::AfterPrefix => {
                self.keyword_place = KeywordPlace::AfterName;
            }
            _ => {}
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
            '\'' | '"' => {
                self.scan.has_unclear_end |= ch == '\'' && self.is_in_unclear_parens();
                self.open_quote(ch);
            }
            '$' if self.peek_after_continuations(1) == Some('\'') => {
                self.scan.has_unclear_end |= self.is_in_unclear_parens();
                self.open_ansi_quote();
            }
            '$' if self.peek_after_continuations(1) == Some('[') => {
                // Old arithmetic in some shells, and text in others.
                self.scan.has_unclear_end = true;
                self.take_continued_pair();
            }
            '#' if is_word_start => {
                self.scan.has_unclear_end |= self.is_in_unclear_parens();
                while self.peek(0).is_some_and(|next| next != '\n') {
                    self.pos += 1;
                }
                self.is_word_start = true;
            }
            ' ' | '\t' => {
                self.is_word_start = true;
                self.take(1);
            }
            '<' | '>' if self.peek_after_continuations(1) == Some('(') => {
                self.open_substitution();
            }
            '<' if self.is_here_string_start() => {
                self.is_word_start = true;
                self.take_continued_pair();
                let continued = self.consume_continuations();
                self.scan.has_unclear_end |= continued;
                self.take(1);
            }
            '<' if self.is_in_arithmetic() => {
                self.scan.has_unclear_end |= self.can_hide_commands_in_here_document();
                return false;
            }
            '<' if self.peek_after_continuations(1) == Some('<') => {
                self.scan.has_unclear_end |= self.is_in_unclear_parens();
                self.open_here_document();
            }
            _ => return false,
        }
        true
    }

    fn step_in_substitution(&mut self, ch: char, start: usize, paren_depth: usize) {
        self.is_word_start = ends_word(ch);
        if self.is_word_start {
            self.keyword_place = if matches!(ch, '<' | '>') {
                KeywordPlace::None
            } else {
                KeywordPlace::Command
            };
        }
        match ch {
            '\n' => {
                self.pos += 1;
                self.skip_here_documents();
            }
            '(' => {
                self.set_paren_depth(paren_depth + 1);
                self.take(1);
            }
            ')' if self.open_cases.last() == Some(&(self.stack.len(), paren_depth)) => {
                // The end of a pattern. For the old bash of macOS, it is the end of the substitution.
                self.scan.has_unclear_end |= self.acc.system == HostSystem::Macos;
                self.take(1);
            }
            ')' if paren_depth > 0 => {
                self.set_paren_depth(paren_depth - 1);
                self.take(1);
            }
            ')' => self.close_substitution(start),
            _ => self.take(1),
        }
    }

    fn close_substitution(&mut self, start: usize) {
        self.push_slice(start, self.pos);
        let frame_count = self.stack.len();
        let first = self
            .open_cases
            .partition_point(|(frames, _)| *frames < frame_count);
        self.open_cases.truncate(first);
        let first = self
            .unclear_parens
            .partition_point(|paren| paren.frames < frame_count);
        let remaining: Vec<UnclearParen> = self.unclear_parens.drain(first..).collect();
        for paren in remaining {
            self.push_arithmetic_expression(paren.start, self.pos);
        }
        // For some shells, the body of such a here-document follows after the substitution.
        self.scan.has_unclear_end |= !self.take_documents_of_frame().is_empty();
        self.is_word_start = false;
        self.keyword_place = KeywordPlace::None;
        self.close_hiding_frame(')', 1);
    }

    /// Handle an operator or an ordinary character outside of quotes and substitutions.
    fn step_operator(&mut self, ch: char) {
        self.is_word_start = ends_word(ch);
        match ch {
            '\n' if self.is_in_array => self.take(1),
            ')' if self.is_in_array => {
                // What follows directly still belongs to the word for bash. For ksh and zsh, it is
                // the start of a command.
                self.is_in_array = false;
                self.assignment_tracker.reset();
                self.is_word_start = false;
                self.take(1);
                self.scan.has_unclear_end |= self.peek(0).is_some_and(|next| !ends_word(next));
            }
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
                let next_off = self.skip_continuations_from(1);
                if self.peek(next_off) == Some('&') {
                    self.scan.has_unclear_end |= next_off > 1;
                    self.pos += next_off + 1;
                } else {
                    self.pos += 1;
                }
            }
            '|' if self.peek_after_continuations(1) == Some('|') => {
                self.end_pipeline();
                let next_off = self.skip_continuations_from(1);
                self.scan.has_unclear_end |= next_off > 1;
                self.pos += next_off + 1;
            }
            '|' => {
                self.end_stage();
                self.pos += if self.peek(1) == Some('&') { 2 } else { 1 };
            }
            '&' if self.peek_after_continuations(1) == Some('&') => {
                self.end_pipeline();
                let next_off = self.skip_continuations_from(1);
                self.scan.has_unclear_end |= next_off > 1;
                self.pos += next_off + 1;
            }
            '&' if self.peek(1) == Some('>') => {
                self.scan.has_output_redirection = true;
                // Only a shell without `&>` can read `a &>&2 b`. It runs `a &` and `>&2 b`.
                self.scan.has_unclear_end |= matches!(self.peek(2), Some('&' | '|'));
                // The second half of that operator can stand on the next line.
                self.previous = Some('>');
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

    /// Whether the line that ends at `pos` goes on in the next one.
    fn continues_line(&self) -> bool {
        self.peek(0) == Some('\\') && self.peek(1) == Some('\n')
    }

    pub(super) fn skip_continuations_from(&self, mut offset: usize) -> usize {
        while self.peek(offset) == Some('\\') && self.peek(offset.saturating_add(1)) == Some('\n') {
            offset = offset.saturating_add(2);
        }
        offset
    }

    pub(super) fn peek_after_continuations(&self, offset: usize) -> Option<char> {
        self.peek(self.skip_continuations_from(offset))
    }

    pub(super) fn consume_continuations(&mut self) -> bool {
        let mut skipped = false;
        while self.continues_line() {
            self.pos += 2;
            skipped = true;
        }
        skipped
    }

    pub(super) fn take_continued_pair(&mut self) {
        self.take(1);
        let continued = self.consume_continuations();
        self.scan.has_unclear_end |= continued;
        self.take(1);
    }

    pub(super) fn is_here_string_start(&self) -> bool {
        let second_off = self.skip_continuations_from(1);
        self.peek(second_off) == Some('<')
            && self.peek_after_continuations(second_off.saturating_add(1)) == Some('<')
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

    fn open_ansi_quote(&mut self) {
        if self.ansi_quotes == AnsiQuotes::Unknown {
            self.scan.plain_ansi_quotes.push(self.pos);
            self.take(1);
            return;
        }

        self.stack.push(ScanFrame::AnsiQuote);
        self.take_continued_pair();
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
        if ch == '`' {
            self.scan.has_command_substitution = true;
            self.take(1);
            self.hiding_frames += 1;
            self.stack.push(ScanFrame::Backtick { start: self.pos });
            return true;
        }
        if ch != '$' {
            return false;
        }
        let first_off = self.skip_continuations_from(1);
        match self.peek(first_off) {
            Some('$') => {
                // `$$` is the process-ID special parameter, so `$${x` is `$$` followed by `{x`,
                // not a `${…}` parameter expansion.
                self.previous = None;
                self.take_continued_pair();
            }
            Some('(')
                if self.peek_after_continuations(first_off.saturating_add(1)) == Some('(') =>
            {
                self.take_continued_pair();
                let continued = self.consume_continuations();
                self.scan.has_unclear_end |= continued;
                self.hiding_frames += 1;
                self.pos += 1;
                self.is_word_start = true;
                self.stack.push(ScanFrame::Arithmetic {
                    start: self.pos,
                    paren_depth: 0,
                });
            }
            Some('(') => self.open_substitution(),
            Some('{') => self.open_parameter(),
            _ => return false,
        }
        true
    }

    fn open_substitution(&mut self) {
        self.scan.has_command_substitution = true;
        self.take_continued_pair();
        self.hiding_frames += 1;
        self.is_word_start = true;
        self.keyword_place = KeywordPlace::Command;
        self.stack.push(ScanFrame::CommandSubstitution {
            start: self.pos,
            paren_depth: 0,
        });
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

    /// Capture a raw arithmetic/subscript expression (`$((…))`, `((…))`, `${a[…]}`, `${x:…}`)
    /// for parameter-boundary subscript inspection when it contains `$` or `` ` ``.
    fn push_arithmetic_expression(&mut self, start: usize, end: usize) {
        let slice = self.chars.get(start..end).unwrap_or_default();
        if !slice.iter().any(|ch| matches!(ch, '$' | '`')) {
            return;
        }
        if self.acc.charge(slice.len()) {
            self.scan
                .array_subscripts
                .push(strip_unquoted_continuations(slice));
        }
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
            owner: None,
        });
    }

    fn end_stage(&mut self) {
        let trimmed_start = self.stage.trim_start_matches(is_blank);
        let leading_bytes = self.stage.len().saturating_sub(trimmed_start.len());
        let stage = trimmed_start.trim_end_matches(is_blank);
        let hidden_parameters = mem::take(&mut self.hidden_parameters);
        if !stage.is_empty() {
            let hidden_parameters = hidden_parameters
                .into_iter()
                .map(|mut hidden| {
                    hidden.offset = hidden.offset.saturating_sub(leading_bytes);
                    hidden
                })
                .collect();
            self.pipeline.push(PipelineStage {
                text: stage.to_owned(),
                hidden_parameters,
            });
        }
        self.stage.clear();
        self.assignment_tracker.reset();
    }

    fn end_pipeline(&mut self) {
        self.end_stage();
        if !self.pipeline.is_empty() {
            self.scan.pipelines.push(mem::take(&mut self.pipeline));
        }
    }

    fn finish(mut self) -> ShellScan {
        // If a `case` is still open, a `)` was taken for the end of a pattern that could have ended
        // the substitution around it.
        self.scan.has_unclear_end |= self.is_in_array || !self.open_cases.is_empty();
        let is_in_subscript = |frame: &ScanFrame| matches!(frame, ScanFrame::ArraySubscript { .. });
        let is_clear_so_far = !self.scan.has_unclear_end && !self.stack.iter().any(is_in_subscript);
        for paren in mem::take(&mut self.unclear_parens) {
            self.push_arithmetic_expression(paren.start, self.chars.len());
        }
        // The content of a substitution that does not end is analyzed all the same.
        for frame in mem::take(&mut self.stack).into_iter().rev() {
            match frame {
                ScanFrame::CommandSubstitution { start, .. } | ScanFrame::Backtick { start } => {
                    if start < self.chars.len() {
                        self.push_slice(start, self.chars.len());
                    }
                }
                ScanFrame::Arithmetic { start, .. } => {
                    if start < self.chars.len() {
                        self.push_arithmetic_expression(start, self.chars.len());
                        self.push_slice(start, self.chars.len());
                    }
                }
                ScanFrame::HereDocument => {}
                ScanFrame::Parameter(parameter) => {
                    self.scan.has_unclear_end = true;
                    if let Some(start) = parameter.open_arithmetic_start() {
                        self.push_arithmetic_expression(start, self.chars.len());
                    }
                }
                ScanFrame::SingleQuote
                | ScanFrame::AnsiQuote
                | ScanFrame::DoubleQuote
                | ScanFrame::ArraySubscript { .. } => self.scan.has_unclear_end = true,
            }
        }
        self.scan.is_only_open = is_clear_so_far && self.scan.has_unclear_end;
        self.end_pipeline();
        self.scan
    }
}

/// Remove the backslashes that only protect a character from the enclosing backticks.
fn unescape_backticks(content: &[char], in_double_quotes: bool) -> String {
    let mut text = String::with_capacity(content.len());
    let mut chars = content.iter().copied().peekable();
    while let Some(ch) = chars.next() {
        let is_protected = |next: &char| {
            matches!(next, '`' | '\\' | '$' | '\n') || (in_double_quotes && *next == '"')
        };
        match chars.next_if(|next| ch == '\\' && is_protected(next)) {
            // The shell removes the end of a continued line here, even in single quotes.
            Some('\n') => {}
            Some(protected) => text.push(protected),
            None => text.push(ch),
        }
    }
    text
}
