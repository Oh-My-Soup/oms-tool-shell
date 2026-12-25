//! Sanitization and parameter-action helpers for splicing unquoted `${…}` default/alternate words
//! into a pipeline stage without introducing synthetic shell operators or ANSI-C quotes.

use super::ParameterSplitMode;
use crate::policy::{
    risk::AnalysisAccumulator,
    structure_scan::HiddenParameter,
    tokenizer::{
        DecodeDiagnostics, ParameterDecodeMode, Quote, decode_raw_word,
        parameter_decode::{
            BraceMatch, MAX_PARAMETER_DECODE_DEPTH, ParameterOp, extract_parameter_op,
            find_matching_brace,
        },
        split_ansi_quote,
    },
};

/// Whether a `${…}` inner body names `$IFS` (`IFS` not followed by an identifier character).
pub(super) fn is_ifs_inner(inner: &str) -> bool {
    inner.strip_prefix("IFS").is_some_and(|rest| {
        rest.chars()
            .next()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'))
    })
}

/// Action to take on one unquoted `${inner}` expansion under a [`ParameterSplitMode`].
pub(super) enum SplitAction<'a> {
    Expand(&'a str),
    Elide,
    Placeholder,
    Keep,
}

pub(super) fn classify_split_action<'a>(
    inner: &'a str,
    mode: ParameterSplitMode,
    has_unknown_parameter: &mut bool,
    acc: &mut AnalysisAccumulator,
) -> SplitAction<'a> {
    let op = extract_parameter_op(inner, acc);
    match (mode, op) {
        (_, ParameterOp::Emptyable) if is_ifs_inner(inner) => SplitAction::Keep,
        (
            ParameterSplitMode::AllWords | ParameterSplitMode::UnsetVariables,
            ParameterOp::ColonDefault(word) | ParameterOp::UnsetDefault(word),
        )
        | (ParameterSplitMode::EmptySetVariables, ParameterOp::ColonDefault(word))
        | (
            ParameterSplitMode::AllWords | ParameterSplitMode::SetVariables,
            ParameterOp::Alternate(word),
        ) => SplitAction::Expand(word),
        (
            ParameterSplitMode::AllWords | ParameterSplitMode::SetVariables,
            ParameterOp::Replace(word),
        ) if !word.is_empty() => SplitAction::Expand(word),
        (ParameterSplitMode::SetVariables, ParameterOp::ColonDefault(_)) => {
            SplitAction::Placeholder
        }
        (
            ParameterSplitMode::UnsetVariables,
            ParameterOp::Alternate(_) | ParameterOp::Replace(_) | ParameterOp::Emptyable,
        )
        | (
            ParameterSplitMode::EmptySetVariables,
            ParameterOp::UnsetDefault(_)
            | ParameterOp::Alternate(_)
            | ParameterOp::Replace(_)
            | ParameterOp::Emptyable,
        )
        | (
            ParameterSplitMode::SetVariables,
            ParameterOp::UnsetDefault(_) | ParameterOp::Replace(_) | ParameterOp::Emptyable,
        ) => SplitAction::Elide,
        (ParameterSplitMode::AllWords, ParameterOp::Replace(_) | ParameterOp::Emptyable)
        | (_, ParameterOp::NonEmptySpecial) => SplitAction::Keep,
        (_, ParameterOp::Unknown) => {
            *has_unknown_parameter = true;
            SplitAction::Keep
        }
    }
}

/// Return `(starts_with_dollar, ends_with_dollar)` for the quote-decoded text of `chunk`.
pub(super) fn decoded_dollar_edges(chunk: &str, acc: &mut AnalysisAccumulator) -> (bool, bool) {
    if !chunk.contains('$') {
        return (false, false);
    }
    let decoded = decode_raw_word(chunk, ParameterDecodeMode::Literal, 0, acc);
    (decoded.text.starts_with('$'), decoded.text.ends_with('$'))
}

/// Whether `next` after `$` begins a simple shell parameter expansion (`$var`, `$1`, `$@`, …).
const fn starts_simple_var(next: Option<char>) -> bool {
    matches!(
        next,
        Some('a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '@' | '*' | '?' | '#' | '!' | '-')
    )
}

#[derive(Clone, Copy)]
pub(super) struct SanitizeOptions {
    pub(super) escape_blanks: bool,
    pub(super) mode: ParameterSplitMode,
    pub(super) depth: usize,
}

pub(super) struct SanitizeSink<'a> {
    pub(super) out: &'a mut String,
    pub(super) hidden: &'a mut Vec<HiddenParameter>,
    pub(super) diagnostics: &'a mut DecodeDiagnostics,
    pub(super) has_unknown_parameter: &'a mut bool,
    pub(super) acc: &'a mut AnalysisAccumulator,
}

/// Expand `word` into a temporary buffer and splice it into `sink`, inserting an escaped space
/// (`\ `) when the preceding parameter chunk ended with a decoded `$` and this chunk starts with
/// one so tokenization never merges two parameter-boundary dollars into `$$`.
pub(super) fn splice_expanded_word(
    word: &str,
    opts: SanitizeOptions,
    after_param_dollar: &mut bool,
    sink: &mut SanitizeSink<'_>,
) {
    let mut chunk = String::new();
    let mut chunk_hidden = Vec::new();
    let mut chunk_sink = SanitizeSink {
        out: &mut chunk,
        hidden: &mut chunk_hidden,
        diagnostics: sink.diagnostics,
        has_unknown_parameter: sink.has_unknown_parameter,
        acc: sink.acc,
    };
    append_sanitized_word(word, opts, &mut chunk_sink);
    if chunk.is_empty() {
        return;
    }
    let (starts_dollar, ends_dollar) = decoded_dollar_edges(&chunk, sink.acc);
    if *after_param_dollar && starts_dollar {
        sink.out.push_str("\\ ");
    }
    let base = sink.out.len();
    sink.out.push_str(&chunk);
    for mut entry in chunk_hidden {
        entry.offset = entry.offset.saturating_add(base);
        sink.hidden.push(entry);
    }
    *after_param_dollar = ends_dollar;
}

/// Append the default/alternate `word` of an unquoted `${…}` parameter expansion into `sink`,
/// preserving inner quotes (so quoted blanks stay intact) while escaping unquoted shell operators
/// (which are literal text during parameter expansion, never redirections, pipelines, or groups)
/// and escaping bare non-expansion `$` so splicing cannot form synthetic `$'…'`, `$"…"`, or `$$`.
fn append_sanitized_word(word: &str, opts: SanitizeOptions, sink: &mut SanitizeSink<'_>) {
    if opts.depth >= MAX_PARAMETER_DECODE_DEPTH {
        sink.diagnostics.hit_depth_limit = true;
        return;
    }

    let mut sanitizer = WordSanitizer {
        chars: word.chars().collect(),
        opts,
        quote: None,
        after_param_dollar: false,
        after_double_param_dollar: false,
        sink,
    };
    let mut idx = 0usize;
    while let Some(&ch) = sanitizer.chars.get(idx) {
        if !sanitizer.sink.acc.charge(1) {
            break;
        }
        let Some(next_idx) = sanitizer.step(idx, ch) else {
            break;
        };
        idx = next_idx;
    }
}

/// Whether the text at `idx`, just behind an opening `"`, begins with a `$` or `\$`.
pub(super) fn starts_with_quoted_dollar(chars: &[char], idx: usize) -> bool {
    matches!(chars.get(idx..), Some(['$', ..] | ['\\', '$', ..]))
}

/// State of one [`append_sanitized_word`] pass. Each step returns the next character index, or
/// `None` when the analysis budget is exhausted.
struct WordSanitizer<'a, 'sink> {
    chars: Vec<char>,
    opts: SanitizeOptions,
    quote: Option<Quote>,
    /// Whether the last output is a `$` from an unquoted parameter expansion.
    after_param_dollar: bool,
    /// Whether the last output is a `$` from a parameter expansion in the open double quotes.
    after_double_param_dollar: bool,
    sink: &'a mut SanitizeSink<'sink>,
}

impl WordSanitizer<'_, '_> {
    fn step(&mut self, idx: usize, ch: char) -> Option<usize> {
        match self.quote {
            Some(Quote::Single) => {
                self.sink.out.push(ch);
                if ch == '\'' {
                    self.quote = None;
                }
                Some(idx.saturating_add(1))
            }
            Some(Quote::Double) => self.step_double_quoted(idx, ch),
            None => self.step_unquoted(idx, ch),
        }
    }

    /// Keep a `$` that comes next apart from the `$` of an expansion before it.
    fn separate_dollar(&mut self, starts_with_dollar: bool) {
        if self.after_param_dollar && starts_with_dollar {
            self.sink.out.push_str("\\ ");
        }
        self.after_param_dollar = false;
    }

    /// The same as [`Self::separate_dollar`] in double quotes.
    fn separate_double_quoted_dollar(&mut self, starts_with_dollar: bool) {
        if self.after_double_param_dollar && starts_with_dollar {
            self.sink.out.push(' ');
        }
        self.after_double_param_dollar = false;
    }

    /// Keep `${inner}` collapsed in the output.
    fn preserve_parameter(&mut self, inner: &str) {
        self.sink.hidden.push(HiddenParameter {
            offset: self.sink.out.len(),
            raw: format!("${{{inner}}}"),
        });
        self.sink.out.push_str("${}");
    }

    fn parameter_body(&self, start: usize, end: usize) -> String {
        self.chars
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .collect()
    }

    fn step_double_quoted(&mut self, idx: usize, ch: char) -> Option<usize> {
        let next = self.chars.get(idx.saturating_add(1)).copied();
        match (ch, next) {
            ('\\', Some('\n')) => Some(idx.saturating_add(2)),
            ('\\', Some(escaped)) => {
                self.separate_double_quoted_dollar(escaped == '$');
                self.sink.out.push('\\');
                self.sink.out.push(escaped);
                Some(idx.saturating_add(2))
            }
            ('"', _) => {
                self.after_double_param_dollar = false;
                self.sink.out.push('"');
                self.quote = None;
                Some(idx.saturating_add(1))
            }
            ('$', Some('$')) => {
                self.separate_double_quoted_dollar(true);
                self.sink.out.push_str("$$");
                Some(idx.saturating_add(2))
            }
            ('$', Some('{')) => self.step_double_quoted_parameter(idx),
            _ => {
                self.separate_double_quoted_dollar(ch == '$');
                self.sink.out.push(ch);
                Some(idx.saturating_add(1))
            }
        }
    }

    fn step_double_quoted_parameter(&mut self, idx: usize) -> Option<usize> {
        let body_start = idx.saturating_add(2);
        match find_matching_brace(&self.chars, body_start, self.sink.acc) {
            BraceMatch::LimitReached => None,
            BraceMatch::Found(close) => {
                let inner = self.parameter_body(body_start, close);
                self.splice_double_quoted_parameter(&inner);
                Some(close.saturating_add(1))
            }
            BraceMatch::Unclosed => {
                self.separate_double_quoted_dollar(true);
                self.sink.out.push('$');
                Some(idx.saturating_add(1))
            }
        }
    }

    fn splice_double_quoted_parameter(&mut self, inner: &str) {
        let action = classify_split_action(
            inner,
            self.opts.mode,
            self.sink.has_unknown_parameter,
            self.sink.acc,
        );
        match action {
            SplitAction::Expand(word) => self.splice_double_quoted_word(word),
            SplitAction::Elide => {}
            SplitAction::Placeholder => {
                self.after_double_param_dollar = false;
                self.sink.out.push('0');
            }
            SplitAction::Keep => {
                self.separate_double_quoted_dollar(true);
                self.preserve_parameter(inner);
            }
        }
    }

    /// Append the decoded `word` of an expansion in double quotes, where it stays one word.
    fn splice_double_quoted_word(&mut self, word: &str) {
        let mode = match self.opts.mode {
            ParameterSplitMode::AllWords | ParameterSplitMode::SetVariables => {
                ParameterDecodeMode::RhsWords
            }
            ParameterSplitMode::UnsetVariables => ParameterDecodeMode::UnsetVariables,
            ParameterSplitMode::EmptySetVariables => ParameterDecodeMode::ElideEmptyable,
        };
        let depth = self.opts.depth.saturating_add(1);
        let decoded = decode_raw_word(word, mode, depth, self.sink.acc);
        self.sink.diagnostics.merge(decoded.diagnostics);
        if decoded.text.is_empty() {
            return;
        }

        self.separate_double_quoted_dollar(decoded.text.starts_with('$'));
        for ch in decoded.text.chars() {
            if matches!(ch, '\\' | '"' | '$' | '`') {
                self.sink.out.push('\\');
            }
            self.sink.out.push(ch);
        }
        self.after_double_param_dollar = decoded.text.ends_with('$');
    }

    fn step_unquoted(&mut self, idx: usize, ch: char) -> Option<usize> {
        let next = self.chars.get(idx.saturating_add(1)).copied();
        match (ch, next) {
            ('\\', Some('\n')) => Some(idx.saturating_add(2)),
            ('\\', Some(escaped)) => {
                self.separate_dollar(escaped == '$');
                self.sink.out.push('\\');
                self.sink.out.push(escaped);
                Some(idx.saturating_add(2))
            }
            ('\'', Some('\'')) => {
                self.sink.out.push_str("''");
                Some(idx.saturating_add(2))
            }
            ('\'', _) => {
                self.separate_dollar(next == Some('$'));
                self.sink.out.push('\'');
                self.quote = Some(Quote::Single);
                Some(idx.saturating_add(1))
            }
            ('"', Some('"')) => {
                self.sink.out.push_str("\"\"");
                Some(idx.saturating_add(2))
            }
            ('"', _) => {
                let body_start = idx.saturating_add(1);
                self.separate_dollar(starts_with_quoted_dollar(&self.chars, body_start));
                self.after_double_param_dollar = false;
                self.sink.out.push('"');
                self.quote = Some(Quote::Double);
                Some(body_start)
            }
            ('$', _) => self.step_unquoted_dollar(idx, next),
            ('\n', _) => {
                self.after_param_dollar = false;
                let blank = if self.opts.escape_blanks { "'\n'" } else { " " };
                self.sink.out.push_str(blank);
                Some(idx.saturating_add(1))
            }
            (' ' | '\t', _) => {
                self.after_param_dollar = false;
                if self.opts.escape_blanks {
                    self.sink.out.push('\\');
                }
                self.sink.out.push(ch);
                Some(idx.saturating_add(1))
            }
            (';' | '|' | '&' | '<' | '>' | '(' | ')' | '#' | '`', _) => {
                self.after_param_dollar = false;
                self.sink.out.push('\\');
                self.sink.out.push(ch);
                Some(idx.saturating_add(1))
            }
            _ => {
                self.after_param_dollar = false;
                self.sink.out.push(ch);
                Some(idx.saturating_add(1))
            }
        }
    }

    fn step_unquoted_dollar(&mut self, idx: usize, next: Option<char>) -> Option<usize> {
        let body_start = idx.saturating_add(2);
        let after_next = self.chars.get(body_start).copied();
        match next {
            Some('$') => {
                self.separate_dollar(true);
                self.sink.out.push_str("$$");
                Some(body_start)
            }
            Some('\'') => self.step_ansi_quote(body_start),
            Some('"') if after_next == Some('"') => {
                self.sink.out.push_str("$\"\"");
                Some(idx.saturating_add(3))
            }
            Some('"') => {
                self.separate_dollar(starts_with_quoted_dollar(&self.chars, body_start));
                self.after_double_param_dollar = false;
                self.sink.out.push_str("$\"");
                self.quote = Some(Quote::Double);
                Some(body_start)
            }
            Some('(') if after_next == Some(')') => {
                self.separate_dollar(true);
                self.sink.out.push_str("$()");
                Some(idx.saturating_add(3))
            }
            Some('{') => self.step_unquoted_parameter(idx),
            _ => {
                self.separate_dollar(true);
                let dollar = if starts_simple_var(next) { "$" } else { "\\$" };
                self.sink.out.push_str(dollar);
                Some(idx.saturating_add(1))
            }
        }
    }

    /// Copy the `$'…'` whose body begins at `body_start`.
    fn step_ansi_quote(&mut self, body_start: usize) -> Option<usize> {
        let after = self.chars.get(body_start..).unwrap_or_default();
        let (_, consumed) = split_ansi_quote(after);
        if !self.sink.acc.charge(consumed) {
            return None;
        }

        let mut raw = String::with_capacity(consumed.saturating_add(2));
        raw.push_str("$'");
        raw.extend(after.get(..consumed).unwrap_or_default());
        let needs_separator =
            self.after_param_dollar && decoded_dollar_edges(&raw, self.sink.acc).0;
        self.separate_dollar(needs_separator);
        self.sink.out.push_str(&raw);
        Some(body_start.saturating_add(consumed))
    }

    fn step_unquoted_parameter(&mut self, idx: usize) -> Option<usize> {
        let body_start = idx.saturating_add(2);
        match find_matching_brace(&self.chars, body_start, self.sink.acc) {
            BraceMatch::LimitReached => None,
            BraceMatch::Found(close) => {
                let inner = self.parameter_body(body_start, close);
                self.splice_unquoted_parameter(&inner);
                Some(close.saturating_add(1))
            }
            BraceMatch::Unclosed => {
                self.separate_dollar(true);
                self.sink.out.push_str("\\$");
                Some(idx.saturating_add(1))
            }
        }
    }

    fn splice_unquoted_parameter(&mut self, inner: &str) {
        let action = classify_split_action(
            inner,
            self.opts.mode,
            self.sink.has_unknown_parameter,
            self.sink.acc,
        );
        match action {
            SplitAction::Expand(word) => {
                let opts = SanitizeOptions {
                    depth: self.opts.depth.saturating_add(1),
                    ..self.opts
                };
                splice_expanded_word(word, opts, &mut self.after_param_dollar, self.sink);
            }
            SplitAction::Elide => {}
            SplitAction::Placeholder => {
                self.after_param_dollar = false;
                self.sink.out.push('0');
            }
            SplitAction::Keep => {
                self.separate_dollar(true);
                if is_ifs_inner(inner) {
                    self.sink.out.push_str("${IFS}");
                } else {
                    self.preserve_parameter(inner);
                }
            }
        }
    }
}
