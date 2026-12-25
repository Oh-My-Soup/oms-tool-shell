//! Bounded brace matching and operator classification for `${…}` and `$var` parameter expansions.

use super::super::split_ansi_quote;
use crate::policy::risk::AnalysisAccumulator;

/// Result of scanning for a closing `}` matching `${`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::policy::tokenizer) enum BraceMatch {
    Found(usize),
    Unclosed,
    LimitReached,
}

/// Frame stack for finding a matching `}` of `${…}` without recursion.
#[derive(Clone, Copy)]
enum BraceFrame {
    Param,
    Single,
    Ansi,
    Double,
}

/// Classification of a `${…}` parameter expansion body (without outer `${` and `}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::policy::tokenizer) enum ParameterOp<'a> {
    /// `${var:-word}`, `${var:=word}`, `${var:?word}`: expands to `word` when unset or empty.
    ColonDefault(&'a str),
    /// `${var-word}`, `${var=word}`, `${var?word}`: expands to `word` when unset, `""` when empty.
    UnsetDefault(&'a str),
    /// `${var:+word}`, `${var+word}`: expands to `word` when set, `""` when unset/empty.
    Alternate(&'a str),
    /// `${var/pat/rep}` (and `//`, `/#`, `/%`, or `/pat` -> `""`).
    Replace(&'a str),
    /// `${#var}`, `${#}`, `${?}`, `${$}`: always produces a non-empty numeric value.
    NonEmptySpecial,
    /// Valid parameter expansion that can evaluate to `""` (`${var}`, `#`, `%`, `:offset`, `^`,
    /// `,`, `@`, `${!prefix*}`, etc.).
    Emptyable,
    /// Unrecognized or malformed expansion, or analysis budget exhausted.
    Unknown,
}

impl<'a> ParameterOp<'a> {
    pub(super) const fn rhs_word(self) -> Option<&'a str> {
        match self {
            Self::ColonDefault(word)
            | Self::UnsetDefault(word)
            | Self::Alternate(word)
            | Self::Replace(word) => Some(word),
            Self::NonEmptySpecial | Self::Emptyable | Self::Unknown => None,
        }
    }

    pub(super) const fn unset_word(self) -> Option<&'a str> {
        match self {
            Self::ColonDefault(word) | Self::UnsetDefault(word) => Some(word),
            Self::Alternate(_)
            | Self::Replace(_)
            | Self::NonEmptySpecial
            | Self::Emptyable
            | Self::Unknown => None,
        }
    }
}

/// Find the index in `chars` of the `}` matching the `${` that ends just before `start`, charging
/// each scanned character against `acc`.
pub(in crate::policy::tokenizer) fn find_matching_brace(
    chars: &[char],
    start: usize,
    acc: &mut AnalysisAccumulator,
) -> BraceMatch {
    let mut stack = vec![BraceFrame::Param];
    let mut idx = start;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            return BraceMatch::LimitReached;
        }
        let next = chars.get(idx.saturating_add(1)).copied();
        match stack.last().copied() {
            Some(BraceFrame::Single) => {
                if ch == '\'' {
                    stack.pop();
                }
                idx = idx.saturating_add(1);
            }
            Some(BraceFrame::Ansi) => {
                if ch == '\\' && next.is_some() {
                    idx = idx.saturating_add(2);
                } else {
                    if ch == '\'' {
                        stack.pop();
                    }
                    idx = idx.saturating_add(1);
                }
            }
            Some(BraceFrame::Double) => match (ch, next) {
                ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                ('"', _) => {
                    stack.pop();
                    idx = idx.saturating_add(1);
                }
                ('$', Some('{')) => {
                    stack.push(BraceFrame::Param);
                    idx = idx.saturating_add(2);
                }
                _ => idx = idx.saturating_add(1),
            },
            Some(BraceFrame::Param) => match (ch, next) {
                ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                ('}', _) => {
                    stack.pop();
                    if stack.is_empty() {
                        return BraceMatch::Found(idx);
                    }
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(BraceFrame::Single);
                    idx = idx.saturating_add(1);
                }
                ('"', _) => {
                    stack.push(BraceFrame::Double);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    stack.push(BraceFrame::Ansi);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(BraceFrame::Param);
                    idx = idx.saturating_add(2);
                }
                _ => idx = idx.saturating_add(1),
            },
            None => break,
        }
    }
    BraceMatch::Unclosed
}

/// Frame stack for finding the closing `)` of a `$(…)` command substitution without recursion.
#[derive(Clone, Copy)]
enum SubstParenFrame {
    Paren,
    Single,
    Ansi,
    Double,
    Param,
    Backtick,
}

/// Find the index in `chars` of the `)` matching the `$(` that ends just before `start`, charging
/// each scanned character against `acc`.
pub(super) fn find_matching_subst_paren(
    chars: &[char],
    start: usize,
    acc: &mut AnalysisAccumulator,
) -> BraceMatch {
    let mut stack = vec![SubstParenFrame::Paren];
    let mut idx = start;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            return BraceMatch::LimitReached;
        }
        let next = chars.get(idx.saturating_add(1)).copied();
        match stack.last().copied() {
            Some(SubstParenFrame::Single) => {
                if ch == '\'' {
                    stack.pop();
                }
                idx = idx.saturating_add(1);
            }
            Some(SubstParenFrame::Ansi) => {
                if ch == '\\' && next.is_some() {
                    idx = idx.saturating_add(2);
                } else {
                    if ch == '\'' {
                        stack.pop();
                    }
                    idx = idx.saturating_add(1);
                }
            }
            Some(SubstParenFrame::Backtick) => {
                if ch == '\\' && next.is_some() {
                    idx = idx.saturating_add(2);
                } else {
                    if ch == '`' {
                        stack.pop();
                    }
                    idx = idx.saturating_add(1);
                }
            }
            Some(SubstParenFrame::Double) => match (ch, next) {
                ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                ('"', _) => {
                    stack.pop();
                    idx = idx.saturating_add(1);
                }
                ('$', Some('{')) => {
                    stack.push(SubstParenFrame::Param);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) => {
                    stack.push(SubstParenFrame::Paren);
                    idx = idx.saturating_add(2);
                }
                ('`', _) => {
                    stack.push(SubstParenFrame::Backtick);
                    idx = idx.saturating_add(1);
                }
                _ => idx = idx.saturating_add(1),
            },
            Some(SubstParenFrame::Param) => match (ch, next) {
                ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                ('}', _) => {
                    stack.pop();
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(SubstParenFrame::Single);
                    idx = idx.saturating_add(1);
                }
                ('"', _) => {
                    stack.push(SubstParenFrame::Double);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    stack.push(SubstParenFrame::Ansi);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(SubstParenFrame::Param);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) => {
                    stack.push(SubstParenFrame::Paren);
                    idx = idx.saturating_add(2);
                }
                ('`', _) => {
                    stack.push(SubstParenFrame::Backtick);
                    idx = idx.saturating_add(1);
                }
                _ => idx = idx.saturating_add(1),
            },
            Some(SubstParenFrame::Paren) => match (ch, next) {
                ('\\', Some(_)) | ('$', Some('$')) => idx = idx.saturating_add(2),
                ('(', _) => {
                    stack.push(SubstParenFrame::Paren);
                    idx = idx.saturating_add(1);
                }
                (')', _) => {
                    stack.pop();
                    if stack.is_empty() {
                        return BraceMatch::Found(idx);
                    }
                    idx = idx.saturating_add(1);
                }
                ('\'', _) => {
                    stack.push(SubstParenFrame::Single);
                    idx = idx.saturating_add(1);
                }
                ('"', _) => {
                    stack.push(SubstParenFrame::Double);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    stack.push(SubstParenFrame::Ansi);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    stack.push(SubstParenFrame::Param);
                    idx = idx.saturating_add(2);
                }
                ('$' | '<' | '>', Some('(')) => {
                    stack.push(SubstParenFrame::Paren);
                    idx = idx.saturating_add(2);
                }
                ('`', _) => {
                    stack.push(SubstParenFrame::Backtick);
                    idx = idx.saturating_add(1);
                }
                _ => idx = idx.saturating_add(1),
            },
            None => break,
        }
    }
    BraceMatch::Unclosed
}

/// Advance past a quote, escape, or nested `${…}` starting at `chars[idx]`, returning the next
/// character index (always strictly greater than `idx`), or `None` when `acc` runs out of budget.
fn advance_raw_atom(chars: &[char], idx: usize, acc: &mut AnalysisAccumulator) -> Option<usize> {
    if !acc.charge(1) {
        return None;
    }
    let Some(&ch) = chars.get(idx) else {
        return Some(idx);
    };
    let next = chars.get(idx.saturating_add(1)).copied();
    match (ch, next) {
        ('\\', Some(_)) | ('$', Some('$')) => Some(idx.saturating_add(2).min(chars.len())),
        ('\'', _) => {
            let mut cursor = idx.saturating_add(1);
            while let Some(&inner_ch) = chars.get(cursor) {
                if !acc.charge(1) {
                    return None;
                }
                cursor = cursor.saturating_add(1);
                if inner_ch == '\'' {
                    break;
                }
            }
            Some(cursor)
        }
        ('$', Some('\'')) => {
            let after = chars.get(idx.saturating_add(2)..).unwrap_or_default();
            let (_, consumed) = split_ansi_quote(after);
            if !acc.charge(consumed) {
                return None;
            }
            Some(
                idx.saturating_add(2)
                    .saturating_add(consumed)
                    .min(chars.len()),
            )
        }
        ('"', _) => {
            let mut cursor = idx.saturating_add(1);
            while let Some(&inner_ch) = chars.get(cursor) {
                if !acc.charge(1) {
                    return None;
                }
                let inner_next = chars.get(cursor.saturating_add(1)).copied();
                match (inner_ch, inner_next) {
                    ('\\', Some(_)) | ('$', Some('$')) => cursor = cursor.saturating_add(2),
                    ('"', _) => return Some(cursor.saturating_add(1)),
                    ('$', Some('{')) => {
                        match find_matching_brace(chars, cursor.saturating_add(2), acc) {
                            BraceMatch::Found(close) => cursor = close.saturating_add(1),
                            BraceMatch::Unclosed => return Some(chars.len()),
                            BraceMatch::LimitReached => return None,
                        }
                    }
                    _ => cursor = cursor.saturating_add(1),
                }
            }
            Some(chars.len())
        }
        ('$', Some('{')) => match find_matching_brace(chars, idx.saturating_add(2), acc) {
            BraceMatch::Found(close) => Some(close.saturating_add(1)),
            BraceMatch::Unclosed => Some(chars.len()),
            BraceMatch::LimitReached => None,
        },
        _ => Some(idx.saturating_add(1)),
    }
}

/// Return the exclusive end index if `chars[dollar_idx..]` begins a simple parameter expansion
/// (`$name`, `$0`..`$9`, `$@`, `$*`, `$!`, `$-`) that can evaluate to the empty string `""`.
pub(super) fn simple_emptyable_var_end(chars: &[char], dollar_idx: usize) -> Option<usize> {
    if chars.get(dollar_idx) != Some(&'$') {
        return None;
    }
    let next_idx = dollar_idx.saturating_add(1);
    let next = chars.get(next_idx).copied()?;
    if next.is_ascii_alphabetic() || next == '_' {
        let mut end = next_idx.saturating_add(1);
        while chars
            .get(end)
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        {
            end = end.saturating_add(1);
        }
        Some(end)
    } else if next.is_ascii_digit() || matches!(next, '@' | '*' | '!' | '-') {
        Some(next_idx.saturating_add(1))
    } else {
        None
    }
}

/// Skip a variable name plus an optional balanced `[…]` subscript starting at `pos`, returning the
/// updated character index or `None` if brackets are unclosed or `acc` runs out of budget.
fn skip_name_and_subscript(
    chars: &[char],
    start: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<usize> {
    let mut pos = start.saturating_add(1);
    while chars
        .get(pos)
        .is_some_and(|next| next.is_ascii_alphanumeric() || *next == '_')
    {
        pos = pos.saturating_add(1);
    }
    if chars.get(pos) == Some(&'[') {
        pos = pos.saturating_add(1);
        let mut depth = 1usize;
        while pos < chars.len() && depth > 0 {
            match chars.get(pos).copied() {
                Some('[') => {
                    depth = depth.saturating_add(1);
                    pos = pos.saturating_add(1);
                }
                Some(']') => {
                    depth = depth.saturating_sub(1);
                    pos = pos.saturating_add(1);
                }
                Some(_) => pos = advance_raw_atom(chars, pos, acc)?,
                None => break,
            }
        }
        if depth > 0 {
            return None;
        }
    }
    Some(pos)
}

/// Classify a `${…}` parameter expansion body (without outer `${` and `}`).
pub(in crate::policy::tokenizer) fn extract_parameter_op<'a>(
    inner: &'a str,
    acc: &mut AnalysisAccumulator,
) -> ParameterOp<'a> {
    let indexed: Vec<(usize, char)> = inner.char_indices().collect();
    let chars: Vec<char> = indexed.iter().map(|(_, ch)| *ch).collect();
    let mut pos = 0usize;

    // `${#}` and `${#name}` / `${#a[...]}` / `${#@}` / `${#*}` yield non-empty decimal lengths,
    // whereas `${#:-word}` or `${##pat}` apply an operator to `$#`.
    if chars.first() == Some(&'#') {
        if chars.len() == 1 {
            return ParameterOp::NonEmptySpecial;
        }
        if let Some(&after_hash) = chars.get(1) {
            if after_hash.is_ascii_alphabetic() || after_hash == '_' {
                let Some(end) = skip_name_and_subscript(&chars, 1, acc) else {
                    return ParameterOp::Unknown;
                };
                if end == chars.len() {
                    return ParameterOp::NonEmptySpecial;
                }
            } else if matches!(after_hash, '@' | '*') && chars.len() == 2 {
                return ParameterOp::NonEmptySpecial;
            }
        }
    }

    let mut is_indirect = false;
    if chars.first() == Some(&'!')
        && chars.get(1).is_some_and(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '@' | '*' | '#' | '?' | '-' | '$' | '!')
        })
    {
        is_indirect = true;
        pos = 1;
    }

    let Some(first) = chars.get(pos).copied() else {
        return ParameterOp::Unknown;
    };
    let mut is_non_empty_special = false;
    match first {
        ch if ch.is_ascii_alphabetic() || ch == '_' => {
            let Some(next_pos) = skip_name_and_subscript(&chars, pos, acc) else {
                return ParameterOp::Unknown;
            };
            pos = next_pos;
        }
        ch if ch.is_ascii_digit() => {
            while chars.get(pos).is_some_and(char::is_ascii_digit) {
                pos = pos.saturating_add(1);
            }
        }
        '#' | '?' | '$' => {
            is_non_empty_special = !is_indirect;
            pos = pos.saturating_add(1);
        }
        '@' | '*' | '-' | '!' => {
            pos = pos.saturating_add(1);
        }
        _ => return ParameterOp::Unknown,
    }

    let Some(&(byte_pos, _)) = indexed.get(pos) else {
        return if is_non_empty_special {
            ParameterOp::NonEmptySpecial
        } else {
            ParameterOp::Emptyable
        };
    };
    let Some(rest) = inner.get(byte_pos..) else {
        return ParameterOp::Unknown;
    };
    if let Some(word) = rest
        .strip_prefix(":-")
        .or_else(|| rest.strip_prefix(":="))
        .or_else(|| rest.strip_prefix(":?"))
    {
        return ParameterOp::ColonDefault(word);
    }
    if let Some(word) = rest
        .strip_prefix('-')
        .or_else(|| rest.strip_prefix('='))
        .or_else(|| rest.strip_prefix('?'))
    {
        return ParameterOp::UnsetDefault(word);
    }
    if let Some(word) = rest.strip_prefix(":+").or_else(|| rest.strip_prefix('+')) {
        return ParameterOp::Alternate(word);
    }
    if rest.starts_with('/') {
        let mut pat_pos = pos.saturating_add(1);
        if matches!(chars.get(pat_pos), Some('/' | '#' | '%')) {
            pat_pos = pat_pos.saturating_add(1);
        }
        while let Some(&ch) = chars.get(pat_pos) {
            if ch == '/' {
                let rep_idx = pat_pos.saturating_add(1);
                return match indexed.get(rep_idx) {
                    Some(&(rep_byte, _)) => {
                        ParameterOp::Replace(inner.get(rep_byte..).unwrap_or_default())
                    }
                    None => ParameterOp::Replace(""),
                };
            }
            let Some(next_pos) = advance_raw_atom(&chars, pat_pos, acc) else {
                return ParameterOp::Unknown;
            };
            pat_pos = next_pos;
        }
        return ParameterOp::Replace("");
    }
    if rest.starts_with(['#', '%', ':', '^', ',', '@', '*']) {
        return ParameterOp::Emptyable;
    }
    ParameterOp::Unknown
}
