//! Parameter-expansion (`${…}`) word extraction and quote decoding for subscript, assignment, and
//! output-target inspection.

use super::{Quote, read_ansi_quote, split_ansi_quote};

/// Maximum nesting depth when recursively unwrapping `${name<op>word}` parameter expansions.
const MAX_PARAMETER_DECODE_DEPTH: usize = 8;

/// Frame stack for finding a matching `}` of `${…}` without recursion.
#[derive(Clone, Copy)]
enum BraceFrame {
    Param,
    Single,
    Ansi,
    Double,
}

/// Find the index in `chars` of the `}` matching the `${` that ends just before `start`.
fn find_matching_brace(chars: &[char], start: usize) -> Option<usize> {
    let mut stack = vec![BraceFrame::Param];
    let mut idx = start;
    while let Some(&ch) = chars.get(idx) {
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
                ('\\', Some(_)) => idx = idx.saturating_add(2),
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
                ('\\', Some(_)) => idx = idx.saturating_add(2),
                ('}', _) => {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(idx);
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
    None
}

/// Advance past a quote, escape, or nested `${…}` starting at `chars[idx]`, returning the next
/// character index (always strictly greater than `idx`).
fn advance_raw_atom(chars: &[char], idx: usize) -> usize {
    let Some(&ch) = chars.get(idx) else {
        return idx;
    };
    let next = chars.get(idx.saturating_add(1)).copied();
    match (ch, next) {
        ('\\', Some(_)) => idx.saturating_add(2).min(chars.len()),
        ('\'', _) => {
            let mut cursor = idx.saturating_add(1);
            while let Some(&inner_ch) = chars.get(cursor) {
                cursor = cursor.saturating_add(1);
                if inner_ch == '\'' {
                    break;
                }
            }
            cursor
        }
        ('$', Some('\'')) => {
            let after = chars.get(idx.saturating_add(2)..).unwrap_or_default();
            let (_, consumed) = split_ansi_quote(after);
            idx.saturating_add(2)
                .saturating_add(consumed)
                .min(chars.len())
        }
        ('"', _) => {
            let mut cursor = idx.saturating_add(1);
            while let Some(&inner_ch) = chars.get(cursor) {
                let inner_next = chars.get(cursor.saturating_add(1)).copied();
                match (inner_ch, inner_next) {
                    ('\\', Some(_)) => cursor = cursor.saturating_add(2),
                    ('"', _) => return cursor.saturating_add(1),
                    ('$', Some('{')) => {
                        if let Some(close) = find_matching_brace(chars, cursor.saturating_add(2)) {
                            cursor = close.saturating_add(1);
                        } else {
                            return chars.len();
                        }
                    }
                    _ => cursor = cursor.saturating_add(1),
                }
            }
            chars.len()
        }
        ('$', Some('{')) => find_matching_brace(chars, idx.saturating_add(2))
            .map_or(chars.len(), |close| close.saturating_add(1)),
        _ => idx.saturating_add(1),
    }
}

/// Extract the raw word-producing RHS of a `${…}` parameter expansion body (without outer `${` and
/// `}`), handling `:-`, `-`, `:=`, `=`, `:?`, `?`, `:+`, `+`, and `/pat/replacement`.
fn extract_parameter_word(inner: &str) -> Option<&str> {
    let indexed: Vec<(usize, char)> = inner.char_indices().collect();
    let chars: Vec<char> = indexed.iter().map(|(_, ch)| *ch).collect();
    let mut pos = 0usize;
    if chars.first() == Some(&'!')
        && chars.get(1).is_some_and(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '@' | '*' | '#' | '?' | '-' | '$' | '!')
        })
    {
        pos = 1;
    }
    match chars.get(pos).copied()? {
        ch if ch.is_ascii_alphabetic() || ch == '_' => {
            pos = pos.saturating_add(1);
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
                        Some(_) => pos = advance_raw_atom(&chars, pos),
                        None => break,
                    }
                }
                if depth > 0 {
                    return None;
                }
            }
        }
        ch if ch.is_ascii_digit() => {
            while chars.get(pos).is_some_and(char::is_ascii_digit) {
                pos = pos.saturating_add(1);
            }
        }
        '@' | '*' | '#' | '?' | '-' | '$' | '!' => {
            pos = pos.saturating_add(1);
        }
        _ => return None,
    }
    let byte_pos = indexed.get(pos)?.0;
    let rest = inner.get(byte_pos..)?;
    if rest.starts_with(":-")
        || rest.starts_with(":=")
        || rest.starts_with(":?")
        || rest.starts_with(":+")
    {
        return rest.get(2..);
    }
    if rest.starts_with(['-', '=', '?', '+']) {
        return rest.get(1..);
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
                    Some(&(rep_byte, _)) => inner.get(rep_byte..),
                    None => Some(""),
                };
            }
            pat_pos = advance_raw_atom(&chars, pat_pos);
        }
    }
    None
}

/// Decode quotes (`'…'`, `"…"`, `$'…'`, `\x`) inside a raw shell word fragment and, when
/// `unwrap_parameters` is true, recursively unwrap nested `${name<op>word}` expansions to their
/// decoded RHS words.
pub(in crate::policy) fn decode_raw_word(
    raw: &str,
    unwrap_parameters: bool,
    depth: usize,
) -> (String, bool) {
    let chars: Vec<char> = raw.chars().collect();
    let mut decoded = String::with_capacity(raw.len());
    let mut has_ambiguous = false;
    let mut quote = None;
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        let next = chars.get(idx.saturating_add(1)).copied();
        match quote {
            Some(Quote::Single) => {
                if ch == '\'' {
                    quote = None;
                } else {
                    decoded.push(ch);
                }
                idx = idx.saturating_add(1);
            }
            Some(Quote::Double) => match (ch, next) {
                ('"', _) => {
                    quote = None;
                    idx = idx.saturating_add(1);
                }
                ('\\', Some(escaped @ ('$' | '`' | '"' | '\\'))) => {
                    decoded.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) if unwrap_parameters && depth < MAX_PARAMETER_DECODE_DEPTH => {
                    if let Some(close) = find_matching_brace(&chars, idx.saturating_add(2)) {
                        let inner: String = chars
                            .get(idx.saturating_add(2)..close)
                            .unwrap_or_default()
                            .iter()
                            .collect();
                        if let Some(rhs) = extract_parameter_word(&inner) {
                            let (expanded, amb) =
                                decode_raw_word(rhs, true, depth.saturating_add(1));
                            has_ambiguous |= amb;
                            decoded.push_str(&expanded);
                            idx = close.saturating_add(1);
                            continue;
                        }
                    }
                    decoded.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    decoded.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
            None => match (ch, next) {
                ('\\', Some(escaped)) => {
                    decoded.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('\'', _) => {
                    quote = Some(Quote::Single);
                    idx = idx.saturating_add(1);
                }
                ('"', _) => {
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('\'')) => {
                    let rest = chars.get(idx.saturating_add(2)..).unwrap_or_default();
                    let (consumed, ambiguous) = read_ansi_quote(rest, &mut decoded);
                    has_ambiguous |= ambiguous;
                    idx = idx.saturating_add(2).saturating_add(consumed);
                }
                ('$', Some('"')) => {
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) if unwrap_parameters && depth < MAX_PARAMETER_DECODE_DEPTH => {
                    if let Some(close) = find_matching_brace(&chars, idx.saturating_add(2)) {
                        let inner: String = chars
                            .get(idx.saturating_add(2)..close)
                            .unwrap_or_default()
                            .iter()
                            .collect();
                        if let Some(rhs) = extract_parameter_word(&inner) {
                            let (expanded, amb) =
                                decode_raw_word(rhs, true, depth.saturating_add(1));
                            has_ambiguous |= amb;
                            decoded.push_str(&expanded);
                            idx = close.saturating_add(1);
                            continue;
                        }
                    }
                    decoded.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    decoded.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
        }
    }
    (decoded, has_ambiguous)
}

/// Decode the word-producing RHS of a collapsed `${…}` parameter expansion (stripping `name<op>`
/// and recursively unwrapping nested `${…}` words) so split boundaries such as `'$'${x:-'(cmd)'}`
/// reconstruct `$(cmd)`. Falls back to full-body decoding when there is no word-producing operator.
pub(in crate::policy) fn decode_parameter_rhs(raw: &str) -> (String, bool) {
    let inner = raw
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(raw);
    match extract_parameter_word(inner) {
        Some(rhs) => decode_raw_word(rhs, true, 0),
        None => decode_raw_word(inner, false, 0),
    }
}

/// Unwrap uncollapsed `${name<op>word}` expansions (such as `${x:-$}`) inside an already-tokenized
/// string without re-stripping literal quotes, so split boundaries like `${x:-$}'(cmd)'` also
/// reconstruct `$(cmd)`.
pub(in crate::policy) fn expand_unquoted_parameter_words(text: &str) -> String {
    expand_unquoted_parameter_words_at(text, 0)
}

fn expand_unquoted_parameter_words_at(text: &str, depth: usize) -> String {
    if depth >= MAX_PARAMETER_DECODE_DEPTH || !text.contains("${") {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'{') {
            if let Some(close) = find_matching_brace(&chars, idx.saturating_add(2)) {
                let inner: String = chars
                    .get(idx.saturating_add(2)..close)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                if let Some(rhs) = extract_parameter_word(&inner) {
                    out.push_str(&expand_unquoted_parameter_words_at(
                        rhs,
                        depth.saturating_add(1),
                    ));
                    idx = close.saturating_add(1);
                    continue;
                }
            }
        }
        out.push(ch);
        idx = idx.saturating_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_word_extraction_handles_operators_and_subscripts() {
        for (inner, expected) in [
            ("x:-'$'", Some("'$'")),
            ("x:-'(rm -rf /)'", Some("'(rm -rf /)'")),
            ("x:=$'\\x24'", Some("$'\\x24'")),
            ("x+word", Some("word")),
            ("a[0]:-'$'", Some("'$'")),
            ("a['x:-y']:-'$'", Some("'$'")),
            ("1:-'$'", Some("'$'")),
            ("!#:-'$'", Some("'$'")),
            ("x/a/'$'", Some("'$'")),
            ("x//'a/b'/'$'", Some("'$'")),
            ("x", None),
            ("x:0:1", None),
            ("#x", None),
        ] {
            assert_eq!(extract_parameter_word(inner), expected, "{inner}");
        }
    }

    #[test]
    fn nested_parameter_rhs_decoding_reconstructs_split_substitutions() {
        assert_eq!(
            decode_parameter_rhs("${x:-'$'${y:-'(rm -rf /)'}}"),
            ("$(rm -rf /)".to_owned(), false)
        );
        assert_eq!(
            decode_parameter_rhs("${x:-$'\\x24'}"),
            ("$".to_owned(), false)
        );
        assert_eq!(
            expand_unquoted_parameter_words("a[${x:-$}(rm -rf /)]"),
            "a[$(rm -rf /)]"
        );
    }
}
