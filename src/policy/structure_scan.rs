//! Splits a command line into pipelines and finds substitutions, redirections, here-documents and
//! background jobs.

mod here_documents;

use std::{iter, mem};

use self::here_documents::PendingHereDocument;
use super::{
    host_system::HostSystem, launcher::is_grouping_or_shell_prefix_keyword,
    risk::AnalysisAccumulator,
};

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
    /// Whether a quote, a substitution or a here-document does not end, or shells disagree on where
    /// it ends. What follows may then have been taken for text.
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
        /// Length of the stage before the opener.
        stage_length: usize,
        context: ParameterContext,
        /// How `'` is parsed inside this expansion.
        single_quotes: ParameterSingleQuotes,
        /// How many brackets are open in `${name[…]}`. `None` behind or without such a subscript. In
        /// it, a shell can expand even the text in single quotes.
        subscript_depth: Option<usize>,
        has_quotes: bool,
    },
}

/// Quote and arithmetic context enclosing a `${…}` expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParameterContext {
    /// Outside double quotes and arithmetic (an ordinary command word).
    Unquoted,
    /// Inside double quotes, a here-document, `$((…))`, an array subscript, or a substring
    /// expansion (`${name:offset:length}`).
    DoubleQuotedOrArithmetic,
    /// Inside `((…))` that can be parsed as either arithmetic or nested subshells: single quotes
    /// and `$'…'` follow arithmetic rules, while `<(…)` / `>(…)` can still start process
    /// substitutions if parsed as subshells.
    UnclearParens,
}

impl ParameterContext {
    /// Whether `'` and `$'…'` follow double-quote/arithmetic rules here.
    const fn expands_like_double_quotes(self) -> bool {
        !matches!(self, Self::Unquoted)
    }

    /// Whether `<(…)` and `>(…)` can start a process substitution here.
    const fn allows_process_substitution(self) -> bool {
        !matches!(self, Self::DoubleQuotedOrArithmetic)
    }
}

/// How `'` behaves inside `${…}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParameterSingleQuotes {
    /// `'` opens a [`ScanFrame::SingleQuote`] (outside double quotes, inside an array subscript,
    /// or after a pattern operator such as `#`, `%`, `/`, `^`, `,`).
    Quoted,
    /// `'` stands for itself in POSIX shells while bash still pairs single quotes inside `"${x:-…}"`.
    Plain { is_open: bool },
}

/// Whether `operator` introduces a pattern in `${name<op>…}`, where `'` quotes even inside double
/// quotes.
const fn is_pattern_operator(operator: Option<char>) -> bool {
    matches!(operator, Some('#' | '%' | '/' | '^' | ','))
}

/// Whether `operator` followed by `next` introduces a substring expansion (`${name:offset:length}`),
/// whose offset and length are arithmetic expressions rather than `:-` / `:=` / `:?` / `:+` words.
const fn is_substring_operator(operator: Option<char>, next: Option<char>) -> bool {
    matches!(operator, Some(':')) && !matches!(next, Some('-' | '=' | '?' | '+'))
}

/// Whether the next word can be a keyword of the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeywordPlace {
    None,
    /// At the start of a command.
    Command,
    /// Behind `time`, `coproc` or `function`, where an option or a name can come first.
    AfterPrefix,
    /// Behind `for` and `select`, where only a name can come.
    LoopName,
    /// Behind that option or name.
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

/// How far the arithmetic goes that `chars` begins with, after its `((`. `None` if a shell could read
/// it as commands with a quote, a comment or a here-document in them, or if it is long.
fn arithmetic_length(chars: &[char]) -> Option<usize> {
    const MAX_LENGTH: usize = 256;
    let mut depth = 0usize;
    for (length, pair) in chars.windows(2).enumerate().take(MAX_LENGTH) {
        match pair {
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

struct Scanner<'a> {
    chars: &'a [char],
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
    /// and `<<`: how many frames were open there, and how many parentheses are open in it. The first
    /// `)` that does not belong to one of those ends the doubt.
    unclear_parens: Vec<(usize, usize)>,
    /// The character before `pos`, or the backslash that escapes it.
    previous: Option<char>,
    /// Whether the end of a continued line is between `previous` and `pos`.
    is_continued: bool,
    /// Whether `pos` is in `name=(…)`, outside of all frames.
    is_in_array: bool,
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
            keyword_place: KeywordPlace::None,
            open_cases: Vec::new(),
            arithmetic_end: 0,
            unclear_parens: Vec::new(),
            previous: None,
            is_continued: false,
            is_in_array: false,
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
        if self.continues_line() && !keeps_continuation {
            self.pos += 2;
            self.is_continued = true;
            return;
        }
        if mem::take(&mut self.is_continued) {
            // One operator on two lines, which the scan does not put together.
            self.scan.has_unclear_end |= matches!(
                (self.previous, ch),
                (Some('$'), '(' | '{' | '[' | '\'')
                    | (Some('<'), '<' | '(' | '&')
                    | (Some('>'), '(' | '&' | '|')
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
                } else if let Some(ScanFrame::Parameter {
                    context,
                    subscript_depth,
                    ..
                }) = self.stack.iter().nth_back(1)
                {
                    let starts_expansion = ch == '`'
                        || (ch == '$'
                            && matches!(
                                without_continuations(
                                    self.chars
                                        .get(self.pos.saturating_add(1)..)
                                        .unwrap_or_default(),
                                )
                                .next(),
                                Some('(' | '{' | '[')
                            ));
                    if (subscript_depth.is_some() && matches!(ch, '$' | '`'))
                        || (context.expands_like_double_quotes()
                            && (matches!(ch, '}' | '"') || starts_expansion))
                    {
                        self.scan.has_unclear_end = true;
                    }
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
                stage_length,
                context,
                single_quotes,
                subscript_depth,
                has_quotes,
            }) => {
                let in_plain_single_quote =
                    single_quotes == ParameterSingleQuotes::Plain { is_open: true };
                if ch == '\\' && in_plain_single_quote {
                    self.scan.has_unclear_end = true;
                }
                if self.take_escaped(ch) {
                    return;
                }
                if self.open_expansion(ch) {
                    self.scan.has_unclear_end |= in_plain_single_quote;
                    return;
                }
                match ch {
                    '}' => {
                        self.scan.has_unclear_end |=
                            subscript_depth.is_some() || in_plain_single_quote;
                        self.close_parameter(stage_length, has_quotes);
                    }
                    '[' if subscript_depth.is_some() => {
                        if let Some(depth) = subscript_depth {
                            self.set_subscript_depth(Some(depth.saturating_add(1)));
                        }
                        self.take(1);
                    }
                    ']' if subscript_depth.is_some_and(|depth| depth > 0) => {
                        self.take(1);
                        if subscript_depth == Some(1) {
                            self.close_subscript(context);
                        } else if let Some(depth) = subscript_depth {
                            self.set_subscript_depth(Some(depth.saturating_sub(1)));
                        }
                    }
                    '$' if self.peek(1) == Some('\'') => {
                        // Not every shell knows this quote, least of all in double quotes or
                        // arithmetic contexts.
                        self.scan.has_unclear_end |=
                            context.expands_like_double_quotes() || subscript_depth.is_some();
                        self.note_quotes_in_parameter();
                        self.open_ansi_quote();
                    }
                    '$' if self.peek(1) == Some('[') => {
                        self.scan.has_unclear_end = true;
                        self.take(1);
                    }
                    '\'' if matches!(single_quotes, ParameterSingleQuotes::Plain { .. }) => {
                        self.toggle_plain_single_quote();
                        self.take(1);
                    }
                    '\'' | '"' => {
                        self.scan.has_unclear_end |= ch == '"' && in_plain_single_quote;
                        self.note_quotes_in_parameter();
                        self.open_quote(ch);
                    }
                    '<' | '>'
                        if context.allows_process_substitution() && self.peek(1) == Some('(') =>
                    {
                        self.open_substitution(2);
                    }
                    _ => self.take(1),
                }
            }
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
                if !self.step_word(ch) {
                    self.step_operator(ch);
                }
            }
        }
    }

    fn step_ansi_quote(&mut self, ch: char) {
        if ch == '\\' {
            // A shell without this kind of quote sees the end of a quote at `\'`, and ksh/zsh
            // control/meta escapes (`\c'`, `\c-'`, `\C'`, `\C-'`, `\M'`, `\M-'`) can consume `'`
            // instead of ending `$'…'`.
            let consumes_quote = matches!(self.peek(1), Some('c' | 'C' | 'M'))
                && (self.peek(2) == Some('\'')
                    || (self.peek(2) == Some('-') && self.peek(3) == Some('\'')));
            self.scan.has_unclear_end |= self.peek(1) == Some('\'') || consumes_quote;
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
        }
    }

    fn follow_open_paren(&mut self) {
        let frame_count = self.stack.len();
        if let Some((_, depth)) = self
            .unclear_parens
            .last_mut()
            .filter(|(frames, _)| *frames == frame_count)
        {
            *depth += 1;
        } else if self.previous == Some('(') && !self.is_in_arithmetic() {
            let rest = self.chars.get(self.pos + 1..).unwrap_or_default();
            match arithmetic_length(rest) {
                Some(length) => self.arithmetic_end = self.pos + 1 + length,
                None => self.unclear_parens.push((frame_count, 0)),
            }
        }
    }

    fn follow_close_paren(&mut self) {
        let frame_count = self.stack.len();
        match self.unclear_parens.last_mut() {
            Some((frames, 0)) if *frames == frame_count => {
                self.unclear_parens.pop();
            }
            Some((frames, depth)) if *frames == frame_count => *depth -= 1,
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
            .is_some_and(|(frames, _)| *frames == self.stack.len())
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
            "case" => self.open_cases.push(level),
            "esac" if place == KeywordPlace::Command => {
                if self.open_cases.last() == Some(&level) {
                    self.open_cases.pop();
                }
            }
            "time" | "coproc" | "function" => self.keyword_place = KeywordPlace::AfterPrefix,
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
            '$' if self.peek(1) == Some('\'') => {
                self.scan.has_unclear_end |= self.is_in_unclear_parens();
                self.open_ansi_quote();
            }
            '$' if self.peek(1) == Some('[') => {
                // Old arithmetic in some shells, and text in others.
                self.scan.has_unclear_end = true;
                self.take(2);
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
            '<' | '>' if self.peek(1) == Some('(') => {
                self.open_substitution(2);
            }
            '<' if self.peek(1) == Some('<') && self.peek(2) == Some('<') => {
                self.is_word_start = true;
                self.take(3);
            }
            '<' if self.peek(1) == Some('<') && !self.is_in_arithmetic() => {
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
            .partition_point(|(frames, _)| *frames < frame_count);
        self.unclear_parens.truncate(first);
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
        self.stack.push(ScanFrame::AnsiQuote);
        self.take(2);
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
                self.is_word_start = true;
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
        self.keyword_place = KeywordPlace::Command;
        self.stack.push(ScanFrame::CommandSubstitution {
            start: self.pos,
            paren_depth: 0,
        });
    }

    fn open_parameter(&mut self) {
        let enclosing_context = match self.stack.last() {
            Some(
                ScanFrame::DoubleQuote
                | ScanFrame::HereDocument
                | ScanFrame::Arithmetic { .. }
                | ScanFrame::Parameter {
                    context: ParameterContext::DoubleQuotedOrArithmetic,
                    ..
                }
                | ScanFrame::Parameter {
                    subscript_depth: Some(_),
                    ..
                },
            ) => ParameterContext::DoubleQuotedOrArithmetic,
            Some(ScanFrame::Parameter {
                context: ParameterContext::UnclearParens,
                ..
            }) => ParameterContext::UnclearParens,
            _ if self.is_in_unclear_parens() => ParameterContext::UnclearParens,
            _ => ParameterContext::Unquoted,
        };
        let stage_length = self.stage.len();
        self.take(2);
        let mut rest = without_continuations(self.chars.get(self.pos..).unwrap_or_default());
        let first = rest.next();
        if first.is_some_and(|ch| is_blank(ch) || ch == '|') {
            // Newer shells run `${ command; }` and `${| command; }`, up to a `}` in the place of a
            // command. For others it is an error.
            self.scan.has_command_substitution = true;
            self.scan.has_unclear_end = true;
        }
        // In double quotes, `'` is special in subscripts and patterns, as in `"${x%'}'}"` and
        // `"${a[0]%'}'}"`, while POSIX shells treat it as plain text in other words.
        let (operator, can_have_subscript) = match first {
            Some('!') => match rest.next() {
                Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' => (
                    rest.find(|next| !(next.is_ascii_alphanumeric() || *next == '_')),
                    ch.is_ascii_alphabetic() || ch == '_',
                ),
                Some('@' | '*' | '?') => (rest.next(), false),
                Some('#') => (
                    match rest.next() {
                        // In POSIX, `${!#word}` removes a prefix from `$!`; in bash, `${!#<op>…}`
                        // is indirect expansion of `$#`, where `:`, `-`, `=`, `?`, `+` take a word.
                        next @ Some(':' | '-' | '=' | '?' | '+') => next,
                        _ => Some('#'),
                    },
                    false,
                ),
                other => (other, false),
            },
            Some('#') => match rest.next() {
                Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' => (
                    rest.find(|next| !(next.is_ascii_alphanumeric() || *next == '_')),
                    ch.is_ascii_alphabetic() || ch == '_',
                ),
                other => (other, false),
            },
            Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' => (
                rest.find(|next| !(next.is_ascii_alphanumeric() || *next == '_')),
                ch.is_ascii_alphabetic() || ch == '_',
            ),
            Some('@' | '*' | '?' | '-' | '$') => (rest.next(), false),
            other => (other, false),
        };
        let has_subscript = operator == Some('[') && can_have_subscript;
        let is_substring = is_substring_operator(operator, rest.next());
        let context = if is_substring {
            ParameterContext::DoubleQuotedOrArithmetic
        } else {
            enclosing_context
        };
        let single_quotes = if context.expands_like_double_quotes()
            && !has_subscript
            && !is_pattern_operator(operator)
        {
            ParameterSingleQuotes::Plain { is_open: false }
        } else {
            ParameterSingleQuotes::Quoted
        };
        self.stack.push(ScanFrame::Parameter {
            stage_length,
            context,
            single_quotes,
            subscript_depth: has_subscript.then_some(0),
            has_quotes: false,
        });
    }

    fn close_subscript(&mut self, context: ParameterContext) {
        let mut rest = without_continuations(self.chars.get(self.pos..).unwrap_or_default());
        let operator = rest.next();
        let next_context = if is_substring_operator(operator, rest.next()) {
            ParameterContext::DoubleQuotedOrArithmetic
        } else {
            context
        };
        let next_single_quotes =
            if next_context.expands_like_double_quotes() && !is_pattern_operator(operator) {
                ParameterSingleQuotes::Plain { is_open: false }
            } else {
                ParameterSingleQuotes::Quoted
            };
        if let Some(ScanFrame::Parameter {
            context: frame_context,
            single_quotes,
            subscript_depth,
            ..
        }) = self.stack.last_mut()
        {
            *frame_context = next_context;
            *subscript_depth = None;
            *single_quotes = next_single_quotes;
        }
    }

    fn toggle_plain_single_quote(&mut self) {
        if let Some(ScanFrame::Parameter {
            single_quotes: ParameterSingleQuotes::Plain { is_open },
            ..
        }) = self.stack.last_mut()
        {
            *is_open = !*is_open;
        }
    }

    fn close_parameter(&mut self, stage_length: usize, has_quotes: bool) {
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

    fn set_subscript_depth(&mut self, depth: Option<usize>) {
        if let Some(ScanFrame::Parameter {
            subscript_depth, ..
        }) = self.stack.last_mut()
        {
            *subscript_depth = depth;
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
        self.scan.has_unclear_end |= self.is_in_array;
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
