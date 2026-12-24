//! Parameter-expansion (`${…}`) word extraction and quote decoding for subscript, assignment, and
//! output-target inspection.

mod syntax;

use self::syntax::{
    BraceMatch, ParameterOp, extract_parameter_op, find_matching_brace, simple_emptyable_var_end,
};
use super::{Quote, read_ansi_quote};
use crate::policy::risk::AnalysisAccumulator;

/// Maximum nesting depth when recursively unwrapping `${name<op>word}` parameter expansions.
const MAX_PARAMETER_DECODE_DEPTH: usize = 8;

/// How parameter expansions (`${…}` and `$var`) are resolved during word decoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::policy) enum ParameterDecodeMode {
    /// Keep parameter syntax intact (only decode quotes and escapes).
    Literal,
    /// Expand every word-producing `${…}` RHS (`:-`, `-`, `:=`, `=`, `:?`, `?`, `:+`, `+`, `/`)
    /// and elide non-RHS emptyable expansions (`$var`, `${var}`, `#`, `%`, `:offset`, `^`, `,`,
    /// `@`).
    RhsWords,
    /// Unset-variable semantics: expand `:-`, `-`, `:=`, `=`, `:?`, `?` to their decoded word and
    /// elide `$var` and `${…}` forms that yield `""` when unset (`:+`, `+`, `/`, `#`, `%`,
    /// `:offset`, `^`, `,`, `@`, bare `${var}`).
    UnsetVariables,
    /// Elide every `${…}` and `$var` expansion to `""` (covering empty-set variables such as
    /// `x=; ${x-'foo'}` as well as runtime overrides bridging `$` and `(`).
    ElideAll,
    /// Expand word-producing RHS words while carrying a trailing `$` across any parameter
    /// expansion that can evaluate to `""`, reconstructing mixed-operator splits such as
    /// `${x:+'$'}${y:+'foo'}'(cmd)'` in a single linear pass.
    BridgeEmptyable,
}

/// Safety diagnostics collected while decoding a parameter word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::policy) struct DecodeDiagnostics {
    pub(in crate::policy) has_ambiguous_ansi: bool,
    pub(in crate::policy) hit_depth_limit: bool,
}

impl DecodeDiagnostics {
    pub(in crate::policy) const fn merge(&mut self, other: Self) {
        self.has_ambiguous_ansi |= other.has_ambiguous_ansi;
        self.hit_depth_limit |= other.hit_depth_limit;
    }
}

/// Decoded string together with safety/bridging metadata propagated across nested parameter
/// expansions.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::policy) struct ParameterDecodeResult {
    pub(in crate::policy) text: String,
    pub(in crate::policy) diagnostics: DecodeDiagnostics,
    pub(in crate::policy) all_emptyable: bool,
    pub(in crate::policy) ends_with_dollar: bool,
}

/// Recursion context shared across raw and tokenized parameter-decoding loops.
#[derive(Clone, Copy)]
struct DecodeContext {
    mode: ParameterDecodeMode,
    depth: usize,
    decode_quotes: bool,
}

struct DecodeState {
    diagnostics: DecodeDiagnostics,
    all_emptyable: bool,
    pending_dollar: bool,
}

impl DecodeState {
    const fn new(initial_pending_dollar: bool) -> Self {
        Self {
            diagnostics: DecodeDiagnostics {
                has_ambiguous_ansi: false,
                hit_depth_limit: false,
            },
            all_emptyable: true,
            pending_dollar: initial_pending_dollar,
        }
    }

    const fn merge_child(&mut self, child: &ParameterDecodeResult) {
        self.diagnostics.merge(child.diagnostics);
    }

    fn finish(self, text: String) -> ParameterDecodeResult {
        ParameterDecodeResult {
            text,
            diagnostics: self.diagnostics,
            all_emptyable: self.all_emptyable,
            ends_with_dollar: self.pending_dollar,
        }
    }
}

fn push_char_bridged(
    out: &mut String,
    ch: char,
    mode: ParameterDecodeMode,
    pending_dollar: &mut bool,
    all_emptyable: &mut bool,
) {
    if mode == ParameterDecodeMode::BridgeEmptyable
        && *pending_dollar
        && ch == '('
        && !out.ends_with('$')
    {
        out.push('$');
    }
    out.push(ch);
    *pending_dollar = ch == '$';
    *all_emptyable = false;
}

fn push_str_bridged(
    out: &mut String,
    text: &str,
    mode: ParameterDecodeMode,
    pending_dollar: &mut bool,
    all_emptyable: &mut bool,
) {
    if text.is_empty() {
        return;
    }
    if mode == ParameterDecodeMode::BridgeEmptyable
        && *pending_dollar
        && text.starts_with('(')
        && !out.ends_with('$')
    {
        out.push('$');
    }
    out.push_str(text);
    *pending_dollar = text.ends_with('$');
    *all_emptyable = false;
}

/// Apply one decoded `${inner}` parameter expansion into the output buffer according to `ctx.mode`.
/// Returns `true` when the expansion was consumed (advancing past `}`), or `false` when it should
/// remain literal.
fn apply_parameter_op(
    inner: &str,
    ctx: DecodeContext,
    out: &mut String,
    state: &mut DecodeState,
    acc: &mut AnalysisAccumulator,
) -> bool {
    let op = extract_parameter_op(inner, acc);
    match ctx.mode {
        ParameterDecodeMode::Literal => false,
        ParameterDecodeMode::ElideAll => true,
        ParameterDecodeMode::RhsWords => match op.rhs_word() {
            Some(word) => {
                let child = decode_nested(word, ctx, acc);
                state.merge_child(&child);
                out.push_str(&child.text);
                true
            }
            None if matches!(op, ParameterOp::Emptyable) => true,
            None if matches!(op, ParameterOp::NonEmptySpecial) => {
                out.push('0');
                true
            }
            None => false,
        },
        ParameterDecodeMode::UnsetVariables => match op.unset_word() {
            Some(word) => {
                let child = decode_nested(word, ctx, acc);
                state.merge_child(&child);
                out.push_str(&child.text);
                true
            }
            None if matches!(
                op,
                ParameterOp::Alternate(_) | ParameterOp::Replace(_) | ParameterOp::Emptyable
            ) =>
            {
                true
            }
            None if matches!(op, ParameterOp::NonEmptySpecial) => {
                out.push('0');
                true
            }
            None => false,
        },
        ParameterDecodeMode::BridgeEmptyable => match op.rhs_word() {
            Some(word) => {
                let child = decode_nested(word, ctx, acc);
                let op_can_be_empty =
                    !matches!(op, ParameterOp::ColonDefault(_)) || child.all_emptyable;
                state.merge_child(&child);
                state.all_emptyable &= op_can_be_empty;
                let was_pending = state.pending_dollar;
                let is_filler_emptyable =
                    op_can_be_empty && !child.text.contains(['$', '(', ')', '`', '[', ']']);
                if !is_filler_emptyable && !child.text.is_empty() {
                    if was_pending && child.text.starts_with('(') && !out.ends_with('$') {
                        out.push('$');
                    }
                    out.push_str(&child.text);
                    state.pending_dollar = child.text.ends_with('$');
                }
                state.pending_dollar |= child.ends_with_dollar || (op_can_be_empty && was_pending);
                true
            }
            None if matches!(op, ParameterOp::Emptyable) => true,
            None if matches!(op, ParameterOp::NonEmptySpecial) => {
                push_char_bridged(
                    out,
                    '0',
                    ctx.mode,
                    &mut state.pending_dollar,
                    &mut state.all_emptyable,
                );
                true
            }
            None => false,
        },
    }
}

fn decode_nested(
    word: &str,
    ctx: DecodeContext,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let next_depth = ctx.depth.saturating_add(1);
    if ctx.decode_quotes {
        decode_raw_word_at(word, ctx.mode, next_depth, false, acc)
    } else {
        expand_unquoted_parameter_words_at(word, ctx.mode, next_depth, false, acc)
    }
}

/// Decode quotes (`'…'`, `"…"`, `$'…'`, `\x`) inside a raw shell word fragment and resolve nested
/// `${…}` / `$var` expansions according to `mode`, charging brace scans against `acc` and failing
/// closed when parameter nesting reaches `MAX_PARAMETER_DECODE_DEPTH`.
pub(in crate::policy) fn decode_raw_word(
    raw: &str,
    mode: ParameterDecodeMode,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    decode_raw_word_at(raw, mode, depth, false, acc)
}

fn decode_raw_word_at(
    raw: &str,
    mode: ParameterDecodeMode,
    depth: usize,
    initial_pending_dollar: bool,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let chars: Vec<char> = raw.chars().collect();
    let mut decoded = String::with_capacity(raw.len());
    let mut state = DecodeState::new(initial_pending_dollar);
    let mut quote = None;
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            break;
        }
        let next = chars.get(idx.saturating_add(1)).copied();
        match quote {
            Some(Quote::Single) => {
                if ch == '\'' {
                    quote = None;
                } else {
                    push_char_bridged(
                        &mut decoded,
                        ch,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                }
                idx = idx.saturating_add(1);
            }
            Some(Quote::Double) => match (ch, next) {
                ('"', _) => {
                    quote = None;
                    idx = idx.saturating_add(1);
                }
                ('\\', Some('\n')) => {
                    idx = idx.saturating_add(2);
                }
                ('\\', Some(escaped @ ('$' | '`' | '"' | '\\'))) => {
                    push_char_bridged(
                        &mut decoded,
                        escaped,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) if mode != ParameterDecodeMode::Literal => {
                    let ctx = DecodeContext {
                        mode,
                        depth,
                        decode_quotes: true,
                    };
                    if let Some(next_idx) =
                        step_braced_parameter(&chars, idx, ctx, &mut decoded, &mut state, acc)
                    {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', _) if mode != ParameterDecodeMode::Literal => {
                    if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                        idx = var_end;
                        continue;
                    }
                    push_char_bridged(
                        &mut decoded,
                        ch,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(1);
                }
                _ => {
                    push_char_bridged(
                        &mut decoded,
                        ch,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(1);
                }
            },
            None => match (ch, next) {
                ('\\', Some('\n')) => {
                    idx = idx.saturating_add(2);
                }
                ('\\', Some(escaped)) => {
                    push_char_bridged(
                        &mut decoded,
                        escaped,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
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
                    let mut ansi_text = String::new();
                    let (consumed, ambiguous) = read_ansi_quote(rest, &mut ansi_text);
                    state.diagnostics.has_ambiguous_ansi |= ambiguous;
                    push_str_bridged(
                        &mut decoded,
                        &ansi_text,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(2).saturating_add(consumed);
                }
                ('$', Some('"')) => {
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) if mode != ParameterDecodeMode::Literal => {
                    let ctx = DecodeContext {
                        mode,
                        depth,
                        decode_quotes: true,
                    };
                    if let Some(next_idx) =
                        step_braced_parameter(&chars, idx, ctx, &mut decoded, &mut state, acc)
                    {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', _) if mode != ParameterDecodeMode::Literal => {
                    if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                        idx = var_end;
                        continue;
                    }
                    push_char_bridged(
                        &mut decoded,
                        ch,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(1);
                }
                _ => {
                    push_char_bridged(
                        &mut decoded,
                        ch,
                        mode,
                        &mut state.pending_dollar,
                        &mut state.all_emptyable,
                    );
                    idx = idx.saturating_add(1);
                }
            },
        }
    }
    state.finish(decoded)
}

/// Process `${…}` starting at `chars[idx]`, returning the next index or `None` if decoding should
/// terminate immediately (depth limit or analysis budget reached).
fn step_braced_parameter(
    chars: &[char],
    idx: usize,
    ctx: DecodeContext,
    out: &mut String,
    state: &mut DecodeState,
    acc: &mut AnalysisAccumulator,
) -> Option<usize> {
    if ctx.mode != ParameterDecodeMode::ElideAll && ctx.depth >= MAX_PARAMETER_DECODE_DEPTH {
        state.diagnostics.hit_depth_limit = true;
        return None;
    }
    match find_matching_brace(chars, idx.saturating_add(2), acc) {
        BraceMatch::LimitReached => None,
        BraceMatch::Found(close) => {
            let inner: String = chars
                .get(idx.saturating_add(2)..close)
                .unwrap_or_default()
                .iter()
                .collect();
            if apply_parameter_op(&inner, ctx, out, state, acc) {
                Some(close.saturating_add(1))
            } else {
                push_char_bridged(
                    out,
                    '$',
                    ctx.mode,
                    &mut state.pending_dollar,
                    &mut state.all_emptyable,
                );
                Some(idx.saturating_add(1))
            }
        }
        BraceMatch::Unclosed => {
            push_char_bridged(
                out,
                '$',
                ctx.mode,
                &mut state.pending_dollar,
                &mut state.all_emptyable,
            );
            Some(idx.saturating_add(1))
        }
    }
}

/// Decode a collapsed `${…}` parameter expansion according to `mode`, charging brace scans against
/// `acc` and failing closed when parameter nesting reaches `MAX_PARAMETER_DECODE_DEPTH`.
pub(in crate::policy) fn decode_parameter_with_mode(
    raw: &str,
    mode: ParameterDecodeMode,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let inner = raw
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(raw);
    match mode {
        ParameterDecodeMode::Literal => decode_raw_word_at(inner, mode, 0, false, acc),
        ParameterDecodeMode::ElideAll => ParameterDecodeResult {
            all_emptyable: true,
            ..ParameterDecodeResult::default()
        },
        ParameterDecodeMode::RhsWords
        | ParameterDecodeMode::UnsetVariables
        | ParameterDecodeMode::BridgeEmptyable => {
            let mut out = String::with_capacity(inner.len());
            let mut state = DecodeState::new(false);
            let ctx = DecodeContext {
                mode,
                depth: 0,
                decode_quotes: true,
            };
            if apply_parameter_op(inner, ctx, &mut out, &mut state, acc) {
                state.finish(out)
            } else {
                decode_raw_word_at(inner, ParameterDecodeMode::Literal, 0, false, acc)
            }
        }
    }
}

/// Resolve uncollapsed `${…}` and `$var` expansions inside an already-tokenized string without
/// re-stripping literal quotes, charging brace scans against `acc` and failing closed at
/// `MAX_PARAMETER_DECODE_DEPTH`.
pub(in crate::policy) fn expand_unquoted_parameter_words(
    text: &str,
    mode: ParameterDecodeMode,
    initial_pending_dollar: bool,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    expand_unquoted_parameter_words_at(text, mode, 0, initial_pending_dollar, acc)
}

fn expand_unquoted_parameter_words_at(
    text: &str,
    mode: ParameterDecodeMode,
    depth: usize,
    initial_pending_dollar: bool,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    if mode == ParameterDecodeMode::Literal {
        let mut state = DecodeState::new(initial_pending_dollar);
        let mut out = String::with_capacity(text.len());
        push_str_bridged(
            &mut out,
            text,
            mode,
            &mut state.pending_dollar,
            &mut state.all_emptyable,
        );
        return state.finish(out);
    }
    if mode != ParameterDecodeMode::ElideAll
        && depth >= MAX_PARAMETER_DECODE_DEPTH
        && text.contains("${")
    {
        return ParameterDecodeResult {
            text: text.to_owned(),
            diagnostics: DecodeDiagnostics {
                has_ambiguous_ansi: false,
                hit_depth_limit: true,
            },
            ..ParameterDecodeResult::default()
        };
    }
    if !text.contains('$') {
        let mut state = DecodeState::new(initial_pending_dollar);
        let mut out = String::with_capacity(text.len());
        push_str_bridged(
            &mut out,
            text,
            mode,
            &mut state.pending_dollar,
            &mut state.all_emptyable,
        );
        return state.finish(out);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut state = DecodeState::new(initial_pending_dollar);
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            break;
        }
        if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'{') {
            let ctx = DecodeContext {
                mode,
                depth,
                decode_quotes: false,
            };
            if let Some(next_idx) =
                step_braced_parameter(&chars, idx, ctx, &mut out, &mut state, acc)
            {
                idx = next_idx;
                continue;
            }
            break;
        }
        if ch == '$' {
            if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                idx = var_end;
                continue;
            }
        }
        push_char_bridged(
            &mut out,
            ch,
            mode,
            &mut state.pending_dollar,
            &mut state.all_emptyable,
        );
        idx = idx.saturating_add(1);
    }
    state.finish(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::risk::ShellRisk;

    #[test]
    fn parameter_operator_classification_handles_operators_and_subscripts() {
        let mut acc = AnalysisAccumulator::default();
        for (inner, expected) in [
            ("x:-'$'", ParameterOp::ColonDefault("'$'")),
            ("x:-'(rm -rf /)'", ParameterOp::ColonDefault("'(rm -rf /)'")),
            ("x:=$'\\x24'", ParameterOp::ColonDefault("$'\\x24'")),
            ("x-'foo'", ParameterOp::UnsetDefault("'foo'")),
            ("x+word", ParameterOp::Alternate("word")),
            ("x:+'y'", ParameterOp::Alternate("'y'")),
            ("a[0]:-'$'", ParameterOp::ColonDefault("'$'")),
            ("a['x:-y']:-'$'", ParameterOp::ColonDefault("'$'")),
            ("1:-'$'", ParameterOp::ColonDefault("'$'")),
            ("!#:-'$'", ParameterOp::ColonDefault("'$'")),
            ("x/a/'$'", ParameterOp::Replace("'$'")),
            ("x//'a/b'/'$'", ParameterOp::Replace("'$'")),
            ("x/a", ParameterOp::Replace("")),
            ("x", ParameterOp::Emptyable),
            ("x:0:1", ParameterOp::Emptyable),
            ("x#'y'", ParameterOp::Emptyable),
            ("x%'y'", ParameterOp::Emptyable),
            ("#x", ParameterOp::NonEmptySpecial),
            ("#a[0]", ParameterOp::NonEmptySpecial),
            ("#", ParameterOp::NonEmptySpecial),
        ] {
            assert_eq!(extract_parameter_op(inner, &mut acc), expected, "{inner}");
        }
    }

    #[test]
    fn nested_parameter_decoding_reconstructs_rhs_empty_and_bridged_splits() {
        let mut acc = AnalysisAccumulator::default();
        let rhs = decode_parameter_with_mode(
            "${x:-'$'${y:-'(rm -rf /)'}}",
            ParameterDecodeMode::RhsWords,
            &mut acc,
        );
        assert_eq!(rhs.text, "$(rm -rf /)");
        assert!(!rhs.diagnostics.has_ambiguous_ansi);
        assert!(!rhs.diagnostics.hit_depth_limit);

        let ansi =
            decode_parameter_with_mode("${x:-$'\\x24'}", ParameterDecodeMode::RhsWords, &mut acc);
        assert_eq!(ansi.text, "$");

        let unquoted = expand_unquoted_parameter_words(
            "a[${x:-$}(rm -rf /)]",
            ParameterDecodeMode::RhsWords,
            false,
            &mut acc,
        );
        assert_eq!(unquoted.text, "a[$(rm -rf /)]");

        let unset = decode_raw_word(
            "[${x:-'$'}${y:+'z'}'(rm -rf /)']",
            ParameterDecodeMode::UnsetVariables,
            0,
            &mut acc,
        );
        assert_eq!(unset.text, "[$(rm -rf /)]");

        let elided = decode_raw_word(
            "['$'${x-'foo'}'(rm -rf /)']",
            ParameterDecodeMode::ElideAll,
            0,
            &mut acc,
        );
        assert_eq!(elided.text, "[$(rm -rf /)]");

        let bridged = decode_raw_word(
            "[${x:+'$'}${y:+'$(true)'}'(rm -rf /)']",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(bridged.text, "[$$(true)$(rm -rf /)]");

        let bridged_filler = decode_raw_word(
            "[${x:+'`'}${y:+'foo'}'rm -rf /'${x:+'`'}]",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(bridged_filler.text, "[`rm -rf /`]");
    }

    #[test]
    fn parameter_decode_depth_limit_signals_fail_closed_and_bounds_brace_scans() {
        let mut acc = AnalysisAccumulator::default();
        let deep = format!("{}${}", "${x:-".repeat(9), "}".repeat(9));
        let res =
            expand_unquoted_parameter_words(&deep, ParameterDecodeMode::RhsWords, false, &mut acc);
        assert!(
            res.diagnostics.hit_depth_limit,
            "depth 9 must signal depth limit"
        );

        let mut scan_acc = AnalysisAccumulator::default();
        let many_unclosed = "${".repeat(5_000);
        let _ = expand_unquoted_parameter_words(
            &many_unclosed,
            ParameterDecodeMode::RhsWords,
            false,
            &mut scan_acc,
        );
        assert!(
            scan_acc.risks.contains(&ShellRisk::AnalysisLimitReached),
            "repeated unclosed `${{` must exhaust analysis budget and fail closed"
        );
    }
}
