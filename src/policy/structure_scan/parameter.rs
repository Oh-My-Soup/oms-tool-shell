//! Parameter-expansion (`${…}`) scanning, subscript/pattern/substring quote rules, and capture
//! of quoted parameter bodies for downstream subscript and assignment inspection.

use super::{ScanFrame, Scanner, UnclearParen, is_blank, without_continuations};
use crate::policy::risk::AnalysisAccumulator;

/// State of an open `${…}` parameter expansion frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParameterFrame {
    /// Byte length of the stage before the `${` opener.
    stage_length: usize,
    context: ParameterContext,
    /// How `'` is parsed inside this expansion.
    single_quotes: ParameterSingleQuotes,
    /// How many brackets are open in `${name[…]}`. `None` behind or without such a subscript. In
    /// it, a shell can expand even the text in single quotes.
    subscript_depth: Option<usize>,
    /// Character offset in `Scanner.chars` right after the opening `[` of `${name[…]}`.
    subscript_start: Option<usize>,
    /// Character offset in `Scanner.chars` where a substring arithmetic expression (`${name:…}` or
    /// `${name[…]:…}`) begins.
    arithmetic_start: Option<usize>,
    /// Whether collapsing `${…}` to `${}` in `Scanner.stage` is required so tokenization does not
    /// split on inner quotes, blanks, parentheses, or redirection operators.
    needs_collapse: bool,
    /// Whether an unquoted `))` inside `${…}` has already closed an enclosing `((` / `for ((` /
    /// `$((` arithmetic context and pushed the trailing shell text as a nested command payload.
    saw_dparen_break: bool,
}

impl ParameterFrame {
    pub(super) const fn open_arithmetic_start(self) -> Option<usize> {
        match self.subscript_start {
            Some(start) => Some(start),
            None => self.arithmetic_start,
        }
    }
}

/// A parameter expansion (`${…}`) whose content was collapsed to `${}` in the stage text so
/// tokenization does not split on quotes or separators inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::policy) struct HiddenParameter {
    /// Byte offset of the collapsed `${}` within the enclosing stage or token text.
    pub(in crate::policy) offset: usize,
    /// Raw text of the `${…}` parameter expansion before collapsing.
    pub(in crate::policy) raw: String,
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

impl Scanner<'_> {
    /// Advance one character inside a single-quoted string enclosed directly by `${…}`.
    pub(super) fn check_single_quote_in_parameter(&mut self, ch: char, frame: ParameterFrame) {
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
        if (frame.subscript_depth.is_some() && matches!(ch, '$' | '`'))
            || (frame.context.expands_like_double_quotes()
                && (matches!(ch, '}' | '"') || starts_expansion))
        {
            self.scan.has_unclear_end = true;
        }
    }

    /// Advance one character inside an open `${…}` parameter expansion.
    pub(super) fn step_parameter(&mut self, ch: char, frame: ParameterFrame) {
        let in_plain_single_quote =
            frame.single_quotes == ParameterSingleQuotes::Plain { is_open: true };
        if ch == '\\' && in_plain_single_quote {
            self.scan.has_unclear_end = true;
        }
        if self.take_escaped(ch) {
            self.note_quotes_in_parameter();
            return;
        }
        let is_pid = ch == '$' && self.peek(1) == Some('$');
        if self.open_expansion(ch) {
            self.scan.has_unclear_end |= in_plain_single_quote && !is_pid;
            return;
        }
        match ch {
            '}' => {
                self.scan.has_unclear_end |=
                    frame.subscript_depth.is_some() || in_plain_single_quote;
                if let Some(start) = frame.arithmetic_start {
                    self.push_arithmetic_expression(start, self.pos);
                }
                self.close_parameter(frame.stage_length, frame.needs_collapse);
            }
            '[' if frame.subscript_depth.is_some() => {
                if let Some(depth) = frame.subscript_depth {
                    let next_start = if depth == 0 {
                        Some(self.pos.saturating_add(1))
                    } else {
                        frame.subscript_start
                    };
                    self.set_subscript_state(Some(depth.saturating_add(1)), next_start);
                }
                self.take(1);
            }
            ']' if frame.subscript_depth.is_some_and(|depth| depth > 0) => {
                if frame.subscript_depth == Some(1) {
                    if let Some(start) = frame.subscript_start {
                        self.push_arithmetic_expression(start, self.pos);
                    }
                    self.take(1);
                    self.close_subscript(frame.context);
                } else {
                    self.take(1);
                    if let Some(depth) = frame.subscript_depth {
                        self.set_subscript_state(
                            Some(depth.saturating_sub(1)),
                            frame.subscript_start,
                        );
                    }
                }
            }
            '$' if self.peek_after_continuations(1) == Some('\'') => {
                // Not every shell knows this quote, least of all in double quotes or
                // arithmetic contexts.
                self.scan.has_unclear_end |=
                    frame.context.expands_like_double_quotes() || frame.subscript_depth.is_some();
                self.note_quotes_in_parameter();
                self.open_ansi_quote();
            }
            '$' if self.peek_after_continuations(1) == Some('[') => {
                self.scan.has_unclear_end = true;
                self.take(1);
            }
            '\'' if matches!(frame.single_quotes, ParameterSingleQuotes::Plain { .. }) => {
                self.toggle_plain_single_quote();
                self.take(1);
            }
            '\'' | '"' => {
                self.scan.has_unclear_end |= ch == '"' && in_plain_single_quote;
                self.note_quotes_in_parameter();
                self.open_quote(ch);
            }
            '<' | '>'
                if frame.context.allows_process_substitution()
                    && self.peek_after_continuations(1) == Some('(') =>
            {
                self.note_separator_in_parameter();
                self.open_substitution();
            }
            '(' | ')' => {
                // Inside `(( … ))`, `for (( … ))`, or `$(( … ))`, bash's `parse_dparen` counts
                // unquoted parens inside `${…}` (including nested subscripts/substrings) and
                // closes the enclosing arithmetic at unquoted `))` even before `}`. Flag ambiguity,
                // keep depth synchronized, and expose text following `))` as a command payload so
                // every downstream policy guard inspects it fail-closed.
                let followed_by_paren = ch == ')' && self.peek_after_continuations(1) == Some(')');
                let mut closed_dparen = false;
                if let Some(paren) = self.unclear_parens_for_parameter() {
                    if ch == '(' {
                        paren.depth = paren.depth.saturating_add(1);
                    } else if paren.depth > 0 {
                        paren.depth = paren.depth.saturating_sub(1);
                    } else if followed_by_paren {
                        closed_dparen = true;
                    }
                    paren.saw_param_paren = true;
                    self.scan.has_unclear_end = true;
                } else if let Some(arith_depth) = self.enclosing_arithmetic_depth_for_parameter() {
                    if ch == '(' {
                        *arith_depth = arith_depth.saturating_add(1);
                    } else if *arith_depth > 0 {
                        *arith_depth = arith_depth.saturating_sub(1);
                    } else if followed_by_paren {
                        closed_dparen = true;
                    }
                    self.scan.has_unclear_end = true;
                }
                if closed_dparen && !frame.saw_dparen_break {
                    self.mark_dparen_break();
                    let after_dparen = self
                        .pos
                        .saturating_add(self.skip_continuations_from(1))
                        .saturating_add(1);
                    if after_dparen < self.chars.len() {
                        self.push_slice(after_dparen, self.chars.len());
                    }
                }
                self.note_separator_in_parameter();
                self.take(1);
            }
            _ => {
                if is_blank(ch) || matches!(ch, '<' | '>' | '&') {
                    self.note_separator_in_parameter();
                }
                self.take(1);
            }
        }
    }

    pub(super) fn open_parameter(&mut self) {
        let enclosing_context = match self.stack.last() {
            Some(
                ScanFrame::DoubleQuote
                | ScanFrame::HereDocument
                | ScanFrame::Arithmetic { .. }
                | ScanFrame::Parameter(
                    ParameterFrame {
                        context: ParameterContext::DoubleQuotedOrArithmetic,
                        ..
                    }
                    | ParameterFrame {
                        subscript_depth: Some(_),
                        ..
                    },
                ),
            ) => ParameterContext::DoubleQuotedOrArithmetic,
            Some(ScanFrame::Parameter(ParameterFrame {
                context: ParameterContext::UnclearParens,
                ..
            })) => ParameterContext::UnclearParens,
            _ if self.is_in_unclear_parens() => ParameterContext::UnclearParens,
            _ => ParameterContext::Unquoted,
        };
        let stage_length = self.stage.len();
        self.take_continued_pair();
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
        self.stack.push(ScanFrame::Parameter(ParameterFrame {
            stage_length,
            context,
            single_quotes,
            subscript_depth: has_subscript.then_some(0),
            subscript_start: None,
            arithmetic_start: is_substring.then_some(self.pos),
            needs_collapse: false,
            saw_dparen_break: false,
        }));
    }

    fn close_subscript(&mut self, context: ParameterContext) {
        let mut rest = without_continuations(self.chars.get(self.pos..).unwrap_or_default());
        let operator = rest.next();
        let is_substring = is_substring_operator(operator, rest.next());
        let next_context = if is_substring {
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
        let next_arithmetic_start = is_substring.then_some(self.pos);
        if let Some(ScanFrame::Parameter(frame)) = self.stack.last_mut() {
            frame.context = next_context;
            frame.subscript_depth = None;
            frame.subscript_start = None;
            frame.arithmetic_start = next_arithmetic_start;
            frame.single_quotes = next_single_quotes;
        }
    }

    fn toggle_plain_single_quote(&mut self) {
        if let Some(ScanFrame::Parameter(ParameterFrame {
            single_quotes: ParameterSingleQuotes::Plain { is_open },
            ..
        })) = self.stack.last_mut()
        {
            *is_open = !*is_open;
        }
    }

    fn close_parameter(&mut self, stage_length: usize, needs_collapse: bool) {
        self.stack.pop();
        if needs_collapse && self.hiding_frames == 0 {
            self.collapse_parameter(stage_length);
        }
        self.take(1);
    }

    /// Replace the content of the expansion that just closed, because the words of the stage must
    /// not depend on quotes or word separators in it. Inside another expansion, only that one is
    /// replaced.
    fn collapse_parameter(&mut self, stage_length: usize) {
        if let Some(ScanFrame::Parameter(parent)) = self.stack.last_mut() {
            parent.needs_collapse = true;
            return;
        }

        let first_inner = self
            .hidden_parameters
            .partition_point(|hidden| hidden.offset < stage_length);
        let inner_hidden = self.hidden_parameters.split_off(first_inner);
        if let Some(body) = self.stage.get(stage_length..) {
            if let Some(raw) =
                rebuild_with_hidden_parameters(body, stage_length, &inner_hidden, '}', self.acc)
            {
                self.hidden_parameters.push(HiddenParameter {
                    offset: stage_length,
                    raw,
                });
            }
        }
        self.stage.truncate(stage_length);
        self.stage.push_str("${");
    }

    fn note_quotes_in_parameter(&mut self) {
        if let Some(ScanFrame::Parameter(frame)) = self.stack.last_mut() {
            frame.needs_collapse = true;
        }
    }

    fn note_separator_in_parameter(&mut self) {
        let in_double_quotes = self
            .stack
            .iter()
            .any(|frame| matches!(frame, ScanFrame::DoubleQuote));
        if !in_double_quotes {
            if let Some(ScanFrame::Parameter(frame)) = self.stack.last_mut() {
                frame.needs_collapse = true;
            }
        }
    }

    fn set_subscript_state(&mut self, depth: Option<usize>, start: Option<usize>) {
        if let Some(ScanFrame::Parameter(frame)) = self.stack.last_mut() {
            frame.subscript_depth = depth;
            frame.subscript_start = start;
        }
    }

    fn mark_dparen_break(&mut self) {
        if let Some(ScanFrame::Parameter(frame)) = self.stack.last_mut() {
            frame.saw_dparen_break = true;
        }
    }

    /// Return the active `unclear_parens` entry if the current chain of `Parameter` frames sits
    /// directly inside it (with no intervening quote, arithmetic, or command substitution frame).
    fn unclear_parens_for_parameter(&mut self) -> Option<&mut UnclearParen> {
        let base_frames = self
            .stack
            .iter()
            .rposition(|frame| !matches!(frame, ScanFrame::Parameter(_)))
            .map_or(0, |index| index.saturating_add(1));
        self.unclear_parens
            .last_mut()
            .filter(|paren| paren.frames == base_frames)
    }

    /// Return the paren depth of the enclosing `ScanFrame::Arithmetic` (`$((…))`) when the
    /// current chain of `Parameter` frames sits directly inside it.
    fn enclosing_arithmetic_depth_for_parameter(&mut self) -> Option<&mut usize> {
        let base_idx = self
            .stack
            .iter()
            .rposition(|frame| !matches!(frame, ScanFrame::Parameter(_)))?;
        match self.stack.get_mut(base_idx) {
            Some(ScanFrame::Arithmetic { paren_depth, .. }) => Some(paren_depth),
            _ => None,
        }
    }
}

/// Rebuild a collapsed stage slice `body` (originally starting at `base_offset` in `Scanner.stage`)
/// by splicing any enclosed `inner_hidden` `${…}` expansions back in place of `${}`, appending
/// `closer`, and charging the reconstructed length against `acc`.
pub(super) fn rebuild_with_hidden_parameters(
    body: &str,
    base_offset: usize,
    inner_hidden: &[HiddenParameter],
    closer: char,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    let mut total_len = body.len().saturating_add(closer.len_utf8());
    for hidden in inner_hidden {
        let rel = hidden.offset.saturating_sub(base_offset);
        if body.get(rel..rel.saturating_add(3)) == Some("${}") {
            total_len = total_len.saturating_sub(3);
        }
        total_len = total_len.saturating_add(hidden.raw.len());
    }
    if !acc.charge(total_len) {
        return None;
    }
    let mut rebuilt = String::with_capacity(total_len);
    let mut cursor = 0usize;
    for hidden in inner_hidden {
        let rel = hidden.offset.saturating_sub(base_offset).min(body.len());
        if rel >= cursor {
            if let Some(prefix) = body.get(cursor..rel) {
                rebuilt.push_str(prefix);
            }
            rebuilt.push_str(&hidden.raw);
            cursor = if body.get(rel..rel.saturating_add(3)) == Some("${}") {
                rel.saturating_add(3)
            } else {
                rel
            };
        } else {
            rebuilt.push_str(&hidden.raw);
        }
    }
    if let Some(tail) = body.get(cursor..) {
        rebuilt.push_str(tail);
    }
    rebuilt.push(closer);
    Some(rebuilt)
}

/// Lexical frame stack for stripping `\\\n` line continuations in captured arithmetic/subscript
/// slices while preserving continuations inside single quotes, ANSI-C quotes, and backticks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ContinuationFrame {
    Single,
    Ansi,
    Double,
    Param,
    Backtick,
    Subst(usize),
}

/// Remove `\\\n` line continuations outside single quotes, `$'…'` ANSI-C quotes, and backticks
/// (including inside double quotes, `${…}` parameter expansions, and `$(…)` substitutions) so
/// captured raw arithmetic/subscript slices match how bash and `Scanner::step` join continued
/// syntax.
pub(super) fn strip_unquoted_continuations(slice: &[char]) -> String {
    let mut out = String::with_capacity(slice.len());
    let mut stack: Vec<ContinuationFrame> = Vec::new();
    let mut idx = 0usize;
    while let Some(&ch) = slice.get(idx) {
        let next = slice.get(idx.saturating_add(1)).copied();
        match stack.last_mut() {
            Some(ContinuationFrame::Single) => {
                out.push(ch);
                if ch == '\'' {
                    stack.pop();
                }
                idx = idx.saturating_add(1);
            }
            Some(ContinuationFrame::Ansi) => match (ch, next) {
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('\'', _) => {
                    stack.pop();
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            Some(ContinuationFrame::Backtick) => match (ch, next) {
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('`', _) => {
                    stack.pop();
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            Some(ContinuationFrame::Double) => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    stack.pop();
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    out.push('$');
                    out.push('$');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(ContinuationFrame::Param);
                    out.push('$');
                    out.push('{');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) => {
                    stack.push(ContinuationFrame::Subst(0));
                    out.push('$');
                    out.push('(');
                    idx = idx.saturating_add(2);
                }
                ('`', _) => {
                    stack.push(ContinuationFrame::Backtick);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            Some(ContinuationFrame::Param) => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('}', _) => {
                    stack.pop();
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    out.push('$');
                    out.push('$');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    stack.push(ContinuationFrame::Ansi);
                    out.push('$');
                    out.push('\'');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(ContinuationFrame::Param);
                    out.push('$');
                    out.push('{');
                    idx = idx.saturating_add(2);
                }
                ('$' | '<' | '>', Some('(')) => {
                    stack.push(ContinuationFrame::Subst(0));
                    out.push(ch);
                    out.push('(');
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    stack.push(ContinuationFrame::Double);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(ContinuationFrame::Single);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('`', _) => {
                    stack.push(ContinuationFrame::Backtick);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            Some(ContinuationFrame::Subst(depth)) => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('(', _) => {
                    *depth = depth.saturating_add(1);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                (')', _) if *depth > 0 => {
                    *depth = depth.saturating_sub(1);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                (')', _) => {
                    stack.pop();
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    out.push('$');
                    out.push('$');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    stack.push(ContinuationFrame::Ansi);
                    out.push('$');
                    out.push('\'');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(ContinuationFrame::Param);
                    out.push('$');
                    out.push('{');
                    idx = idx.saturating_add(2);
                }
                ('$' | '<' | '>', Some('(')) => {
                    stack.push(ContinuationFrame::Subst(0));
                    out.push(ch);
                    out.push('(');
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    stack.push(ContinuationFrame::Double);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(ContinuationFrame::Single);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('`', _) => {
                    stack.push(ContinuationFrame::Backtick);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            None => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('$')) => {
                    out.push('$');
                    out.push('$');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    stack.push(ContinuationFrame::Ansi);
                    out.push('$');
                    out.push('\'');
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(ContinuationFrame::Param);
                    out.push('$');
                    out.push('{');
                    idx = idx.saturating_add(2);
                }
                ('$' | '<' | '>', Some('(')) => {
                    stack.push(ContinuationFrame::Subst(0));
                    out.push(ch);
                    out.push('(');
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    stack.push(ContinuationFrame::Double);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(ContinuationFrame::Single);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('`', _) => {
                    stack.push(ContinuationFrame::Backtick);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::strip_unquoted_continuations;

    #[test]
    fn strip_unquoted_continuations_tracks_double_quotes_parameters_and_substitutions() {
        for (input, expected) in [
            (
                "0 + \"${z:+\"'\"}\" + a[${x\\\n:-$}${y:-(rm -rf /)}]",
                "0 + \"${z:+\"'\"}\" + a[${x:-$}${y:-(rm -rf /)}]",
            ),
            (
                "0 + ${z:+\"'\"} + a[${w\\\n:-$}${y:-(rm -rf /)}]",
                "0 + ${z:+\"'\"} + a[${w:-$}${y:-(rm -rf /)}]",
            ),
            (
                "0 + a[\"${x\\\n:-$}${y:-(rm -rf /)}\"]",
                "0 + a[\"${x:-$}${y:-(rm -rf /)}\"]",
            ),
            (
                "0 + \"$(echo \"'\")\" + a[${x\\\n:-$}${y:-(rm -rf /)}]",
                "0 + \"$(echo \"'\")\" + a[${x:-$}${y:-(rm -rf /)}]",
            ),
            (
                "0 + ${z:+'keep\\\nthis'} + a[${x\\\n:-$}]",
                "0 + ${z:+'keep\\\nthis'} + a[${x:-$}]",
            ),
        ] {
            let chars: Vec<char> = input.chars().collect();
            assert_eq!(strip_unquoted_continuations(&chars), expected, "{input}");
        }
    }
}
