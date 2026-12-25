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
    let chars: Vec<char> = word.chars().collect();
    let mut quote = None;
    let mut after_param_dollar = false;
    let mut after_double_param_dollar = false;
    let mut idx = 0usize;

    while let Some(&ch) = chars.get(idx) {
        if !sink.acc.charge(1) {
            break;
        }
        let next = chars.get(idx.saturating_add(1)).copied();
        match quote {
            Some(Quote::Single) => {
                sink.out.push(ch);
                if ch == '\'' {
                    quote = None;
                }
                idx = idx.saturating_add(1);
            }
            Some(Quote::Double) => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    if after_double_param_dollar && escaped == '$' {
                        sink.out.push(' ');
                    }
                    after_double_param_dollar = false;
                    sink.out.push('\\');
                    sink.out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    after_double_param_dollar = false;
                    sink.out.push('"');
                    quote = None;
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    if after_double_param_dollar {
                        sink.out.push(' ');
                    }
                    after_double_param_dollar = false;
                    sink.out.push_str("$$");
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    match find_matching_brace(&chars, idx.saturating_add(2), sink.acc) {
                        BraceMatch::LimitReached => break,
                        BraceMatch::Found(close) => {
                            let inner: String = chars
                                .get(idx.saturating_add(2)..close)
                                .unwrap_or_default()
                                .iter()
                                .collect();
                            match classify_split_action(
                                &inner,
                                opts.mode,
                                sink.has_unknown_parameter,
                                sink.acc,
                            ) {
                                SplitAction::Expand(nested_word) => {
                                    let decode_mode = match opts.mode {
                                        ParameterSplitMode::AllWords
                                        | ParameterSplitMode::SetVariables => {
                                            ParameterDecodeMode::RhsWords
                                        }
                                        ParameterSplitMode::UnsetVariables => {
                                            ParameterDecodeMode::UnsetVariables
                                        }
                                        ParameterSplitMode::EmptySetVariables => {
                                            ParameterDecodeMode::ElideEmptyable
                                        }
                                    };
                                    let decoded = decode_raw_word(
                                        nested_word,
                                        decode_mode,
                                        opts.depth.saturating_add(1),
                                        sink.acc,
                                    );
                                    sink.diagnostics.merge(decoded.diagnostics);
                                    if !decoded.text.is_empty() {
                                        if after_double_param_dollar
                                            && decoded.text.starts_with('$')
                                        {
                                            sink.out.push(' ');
                                        }
                                        for decoded_ch in decoded.text.chars() {
                                            if matches!(decoded_ch, '\\' | '"' | '$' | '`') {
                                                sink.out.push('\\');
                                            }
                                            sink.out.push(decoded_ch);
                                        }
                                        after_double_param_dollar = decoded.text.ends_with('$');
                                    }
                                }
                                SplitAction::Elide => {}
                                SplitAction::Placeholder => {
                                    after_double_param_dollar = false;
                                    sink.out.push('0');
                                }
                                SplitAction::Keep => {
                                    if after_double_param_dollar {
                                        sink.out.push(' ');
                                        after_double_param_dollar = false;
                                    }
                                    sink.hidden.push(HiddenParameter {
                                        offset: sink.out.len(),
                                        raw: format!("${{{inner}}}"),
                                    });
                                    sink.out.push_str("${}");
                                }
                            }
                            idx = close.saturating_add(1);
                        }
                        BraceMatch::Unclosed => {
                            if after_double_param_dollar {
                                sink.out.push(' ');
                                after_double_param_dollar = false;
                            }
                            sink.out.push('$');
                            idx = idx.saturating_add(1);
                        }
                    }
                }
                _ => {
                    if ch == '$' && after_double_param_dollar {
                        sink.out.push(' ');
                    }
                    after_double_param_dollar = false;
                    sink.out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            None => match (ch, next) {
                ('\\', Some('\n')) => idx = idx.saturating_add(2),
                ('\\', Some(escaped)) => {
                    if after_param_dollar && escaped == '$' {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push('\\');
                    sink.out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('\'', Some('\'')) => {
                    sink.out.push_str("''");
                    idx = idx.saturating_add(2);
                }
                ('\'', _) => {
                    if after_param_dollar && next == Some('$') {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push('\'');
                    quote = Some(Quote::Single);
                    idx = idx.saturating_add(1);
                }
                ('"', Some('"')) => {
                    sink.out.push_str("\"\"");
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    let starts_dollar = next == Some('$')
                        || (next == Some('\\') && chars.get(idx.saturating_add(2)) == Some(&'$'));
                    if after_param_dollar && starts_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    after_double_param_dollar = false;
                    sink.out.push('"');
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    if after_param_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push_str("$$");
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    let after = chars.get(idx.saturating_add(2)..).unwrap_or_default();
                    let (_, consumed) = split_ansi_quote(after);
                    if !sink.acc.charge(consumed) {
                        break;
                    }
                    let mut ansi_raw = String::with_capacity(consumed.saturating_add(2));
                    ansi_raw.push_str("$'");
                    for &ansi_ch in after.get(..consumed).unwrap_or_default() {
                        ansi_raw.push(ansi_ch);
                    }
                    if after_param_dollar && decoded_dollar_edges(&ansi_raw, sink.acc).0 {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push_str(&ansi_raw);
                    idx = idx.saturating_add(2).saturating_add(consumed);
                }
                ('$', Some('"')) => {
                    let after_open = chars.get(idx.saturating_add(2)).copied();
                    if after_open == Some('"') {
                        sink.out.push_str("$\"\"");
                        idx = idx.saturating_add(3);
                        continue;
                    }
                    let starts_dollar = after_open == Some('$')
                        || (after_open == Some('\\')
                            && chars.get(idx.saturating_add(3)) == Some(&'$'));
                    if after_param_dollar && starts_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    after_double_param_dollar = false;
                    sink.out.push_str("$\"");
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) if chars.get(idx.saturating_add(2)) == Some(&')') => {
                    if after_param_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push_str("$()");
                    idx = idx.saturating_add(3);
                }
                ('$', Some('{')) => {
                    match find_matching_brace(&chars, idx.saturating_add(2), sink.acc) {
                        BraceMatch::LimitReached => break,
                        BraceMatch::Found(close) => {
                            let inner: String = chars
                                .get(idx.saturating_add(2)..close)
                                .unwrap_or_default()
                                .iter()
                                .collect();
                            match classify_split_action(
                                &inner,
                                opts.mode,
                                sink.has_unknown_parameter,
                                sink.acc,
                            ) {
                                SplitAction::Expand(nested_word) => {
                                    splice_expanded_word(
                                        nested_word,
                                        SanitizeOptions {
                                            escape_blanks: opts.escape_blanks,
                                            mode: opts.mode,
                                            depth: opts.depth.saturating_add(1),
                                        },
                                        &mut after_param_dollar,
                                        sink,
                                    );
                                }
                                SplitAction::Elide => {}
                                SplitAction::Placeholder => {
                                    after_param_dollar = false;
                                    sink.out.push('0');
                                }
                                SplitAction::Keep => {
                                    if after_param_dollar {
                                        sink.out.push_str("\\ ");
                                        after_param_dollar = false;
                                    }
                                    if is_ifs_inner(&inner) {
                                        sink.out.push_str("${IFS}");
                                    } else {
                                        sink.hidden.push(HiddenParameter {
                                            offset: sink.out.len(),
                                            raw: format!("${{{inner}}}"),
                                        });
                                        sink.out.push_str("${}");
                                    }
                                }
                            }
                            idx = close.saturating_add(1);
                        }
                        BraceMatch::Unclosed => {
                            if after_param_dollar {
                                sink.out.push_str("\\ ");
                                after_param_dollar = false;
                            }
                            sink.out.push_str("\\$");
                            idx = idx.saturating_add(1);
                        }
                    }
                }
                ('$', _) if starts_simple_var(next) => {
                    if after_param_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push('$');
                    idx = idx.saturating_add(1);
                }
                ('$', _) => {
                    if after_param_dollar {
                        sink.out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    sink.out.push_str("\\$");
                    idx = idx.saturating_add(1);
                }
                ('\n', _) => {
                    after_param_dollar = false;
                    if opts.escape_blanks {
                        sink.out.push_str("'\n'");
                    } else {
                        sink.out.push(' ');
                    }
                    idx = idx.saturating_add(1);
                }
                (' ' | '\t', _) => {
                    after_param_dollar = false;
                    if opts.escape_blanks {
                        sink.out.push('\\');
                    }
                    sink.out.push(ch);
                    idx = idx.saturating_add(1);
                }
                (';' | '|' | '&' | '<' | '>' | '(' | ')' | '#' | '`', _) => {
                    after_param_dollar = false;
                    sink.out.push('\\');
                    sink.out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    after_param_dollar = false;
                    sink.out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
        }
    }
}
