//! Parameter-expansion (`${…}`) word extraction and quote decoding for subscript, assignment, and
//! output-target inspection.

mod bridge;
mod state;
mod syntax;

pub(in crate::policy) use self::state::{DecodeDiagnostics, ParameterDecodeResult};
pub(super) use self::syntax::{BraceMatch, ParameterOp, extract_parameter_op, find_matching_brace};
use self::{
    bridge::BridgeCursor,
    state::{DecodeState, push_with_dollar_sep},
    syntax::{find_matching_subst_paren, simple_emptyable_var_end},
};
use super::{Quote, read_ansi_quote};
use crate::policy::{risk::AnalysisAccumulator, structure_scan::is_blank};

/// Maximum nesting depth when recursively unwrapping `${name<op>word}` parameter expansions.
pub(super) const MAX_PARAMETER_DECODE_DEPTH: usize = 8;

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
    /// Unconditionally elide every expansion that can evaluate to `""` (`-`, `=`, `?`, `:+`, `+`,
    /// `/`, `#`, `%`, `:offset`, `^`, `,`, `@`, bare `${var}`, `$var`) regardless of its content
    /// while still recursively expanding non-emptyable `:-` / `:=` / `:?` defaults.
    ElideEmptyable,
    /// Elide every `${…}` and `$var` expansion to `""` (covering empty-set variables such as
    /// `x=; ${x-'foo'}` as well as runtime overrides bridging `$` and `(`).
    ElideAll,
    /// Expand word-producing RHS words while carrying pending `$` and open command-substitution
    /// state across emptyable expansions, reconstructing mixed-operator splits such as
    /// `${x:+'$'}${y:+'foo'}'(cmd)'`, `${OPTIND:+'$'}${y:-${z:+'['}'(cmd)'}`, and
    /// `${OPTIND:+'$('}${y:+')'}'cmd)'` in a single linear pass.
    BridgeEmptyable,
}

/// Recursion context shared across raw and tokenized parameter-decoding loops.
#[derive(Clone, Copy)]
struct DecodeContext {
    mode: ParameterDecodeMode,
    depth: usize,
    decode_quotes: bool,
}

/// Incremental builder for [`ParameterDecodeMode::BridgeEmptyable`] across interleaved uncollapsed
/// token slices and collapsed [`crate::policy::structure_scan::HiddenParameter`] expansions.
pub(in crate::policy) struct BridgedBuilder {
    out: String,
    state: DecodeState,
}

impl BridgedBuilder {
    pub(in crate::policy) fn with_capacity(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
            state: DecodeState::new(BridgeCursor::default()),
        }
    }

    pub(in crate::policy) fn push_unquoted_chunk(
        &mut self,
        chunk: &str,
        pid_offsets: &[usize],
        acc: &mut AnalysisAccumulator,
    ) {
        if chunk.is_empty() {
            return;
        }
        let ctx = DecodeContext {
            mode: ParameterDecodeMode::BridgeEmptyable,
            depth: 0,
            decode_quotes: false,
        };
        expand_unquoted_into(chunk, pid_offsets, ctx, &mut self.out, &mut self.state, acc);
    }

    pub(in crate::policy) fn push_hidden_parameter(
        &mut self,
        raw: &str,
        acc: &mut AnalysisAccumulator,
    ) {
        let inner = raw
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap_or(raw);
        let ctx = DecodeContext {
            mode: ParameterDecodeMode::BridgeEmptyable,
            depth: 0,
            decode_quotes: true,
        };
        if !apply_parameter_op(inner, &[], ctx, &mut self.out, &mut self.state, acc) {
            let fallback = decode_raw_word_at(
                inner,
                ParameterDecodeMode::Literal,
                0,
                BridgeCursor::default(),
                acc,
            );
            self.state.merge_child(&fallback);
            self.state.after_param_boundary = self.out.ends_with('$');
            self.state.push_str(
                &mut self.out,
                &fallback.text,
                ParameterDecodeMode::BridgeEmptyable,
            );
            self.state.after_param_boundary = self.out.ends_with('$');
        }
    }

    pub(in crate::policy) fn finish(self, acc: &mut AnalysisAccumulator) -> ParameterDecodeResult {
        self.state.finish_top_level(self.out, acc)
    }
}

/// Apply one decoded `${inner}` parameter expansion into the output buffer according to `ctx.mode`.
/// Returns `true` when the expansion was consumed (advancing past `}`), or `false` when it should
/// remain literal.
fn apply_parameter_op(
    inner: &str,
    inner_pid_offsets: &[usize],
    ctx: DecodeContext,
    out: &mut String,
    state: &mut DecodeState,
    acc: &mut AnalysisAccumulator,
) -> bool {
    let op = extract_parameter_op(inner, acc);
    let shift_pids = |word: &str| -> Vec<usize> {
        if inner_pid_offsets.is_empty() || ctx.decode_quotes {
            return Vec::new();
        }
        let base = inner.len().saturating_sub(word.len());
        inner_pid_offsets
            .iter()
            .copied()
            .filter(|offset| *offset >= base)
            .map(|offset| offset.saturating_sub(base))
            .collect()
    };
    match ctx.mode {
        ParameterDecodeMode::Literal => false,
        ParameterDecodeMode::ElideAll => {
            state.after_param_boundary = out.ends_with('$');
            true
        }
        ParameterDecodeMode::RhsWords => match op {
            ParameterOp::ColonDefault(word)
            | ParameterOp::UnsetDefault(word)
            | ParameterOp::Alternate(word)
            | ParameterOp::Replace(word) => {
                let word_pids = shift_pids(word);
                let child = decode_nested(word, &word_pids, ctx, BridgeCursor::default(), acc);
                state.merge_child(&child);
                push_with_dollar_sep(out, &child.text);
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::Emptyable => {
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::NonEmptySpecial => {
                out.push('0');
                state.after_param_boundary = false;
                true
            }
            ParameterOp::Unknown => false,
        },
        ParameterDecodeMode::UnsetVariables => match op {
            ParameterOp::ColonDefault(word) | ParameterOp::UnsetDefault(word) => {
                let word_pids = shift_pids(word);
                let child = decode_nested(word, &word_pids, ctx, BridgeCursor::default(), acc);
                state.merge_child(&child);
                push_with_dollar_sep(out, &child.text);
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::Alternate(_) | ParameterOp::Replace(_) | ParameterOp::Emptyable => {
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::NonEmptySpecial => {
                out.push('0');
                state.after_param_boundary = false;
                true
            }
            ParameterOp::Unknown => false,
        },
        ParameterDecodeMode::ElideEmptyable => match op {
            ParameterOp::ColonDefault(word) => {
                let word_pids = shift_pids(word);
                let child = decode_nested(word, &word_pids, ctx, BridgeCursor::default(), acc);
                state.merge_child(&child);
                push_with_dollar_sep(out, &child.text);
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::UnsetDefault(_)
            | ParameterOp::Alternate(_)
            | ParameterOp::Replace(_)
            | ParameterOp::Emptyable => {
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::NonEmptySpecial => {
                out.push('0');
                state.after_param_boundary = false;
                true
            }
            ParameterOp::Unknown => false,
        },
        ParameterDecodeMode::BridgeEmptyable => match op {
            ParameterOp::ColonDefault(word)
            | ParameterOp::UnsetDefault(word)
            | ParameterOp::Alternate(word)
            | ParameterOp::Replace(word) => {
                let word_pids = shift_pids(word);
                let child = decode_nested(word, &word_pids, ctx, state.cursor, acc);
                let op_can_be_empty =
                    !matches!(op, ParameterOp::ColonDefault(_)) || child.all_emptyable;
                state.apply_bridged_child(out, child, op_can_be_empty);
                true
            }
            ParameterOp::Emptyable => {
                state.after_param_boundary = out.ends_with('$');
                true
            }
            ParameterOp::NonEmptySpecial => {
                state.push_char(out, '0', ctx.mode);
                true
            }
            ParameterOp::Unknown => false,
        },
    }
}

fn decode_nested(
    word: &str,
    pid_offsets: &[usize],
    ctx: DecodeContext,
    initial_cursor: BridgeCursor,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let next_depth = ctx.depth.saturating_add(1);
    if ctx.decode_quotes {
        decode_raw_word_at(word, ctx.mode, next_depth, initial_cursor, acc)
    } else {
        expand_unquoted_parameter_words_at(
            word,
            pid_offsets,
            ctx.mode,
            next_depth,
            initial_cursor,
            acc,
        )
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
    let result = decode_raw_word_at(raw, mode, depth, BridgeCursor::default(), acc);
    if mode == ParameterDecodeMode::BridgeEmptyable && depth == 0 {
        result.finalize_bridged(acc)
    } else {
        result
    }
}

fn decode_raw_word_at(
    raw: &str,
    mode: ParameterDecodeMode,
    depth: usize,
    initial_cursor: BridgeCursor,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let chars: Vec<char> = raw.chars().collect();
    let mut decoded = String::with_capacity(raw.len());
    let mut state = DecodeState::new(initial_cursor);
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
                    state.push_char(&mut decoded, ch, mode);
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
                    state.push_char(&mut decoded, escaped, mode);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('$')) => {
                    state.push_pid_dollar(&mut decoded, mode);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) if chars.get(idx.saturating_add(2)) != Some(&'(') => {
                    if let Some(next_idx) =
                        step_command_subst(&chars, idx, mode, &mut decoded, &mut state, acc)
                    {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', Some('{')) if mode != ParameterDecodeMode::Literal => {
                    let ctx = DecodeContext {
                        mode,
                        depth,
                        decode_quotes: true,
                    };
                    if let Some(next_idx) = step_braced_parameter(
                        &chars,
                        idx,
                        &[],
                        &[],
                        ctx,
                        &mut decoded,
                        &mut state,
                        acc,
                    ) {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', _) if mode != ParameterDecodeMode::Literal => {
                    if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                        state.after_param_boundary = decoded.ends_with('$');
                        idx = var_end;
                        continue;
                    }
                    state.push_char(&mut decoded, ch, mode);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    state.push_char(&mut decoded, ch, mode);
                    idx = idx.saturating_add(1);
                }
            },
            None => match (ch, next) {
                ('\\', Some('\n')) => {
                    idx = idx.saturating_add(2);
                }
                ('\\', Some(escaped)) => {
                    state.push_char(&mut decoded, escaped, mode);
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
                ('$', Some('$')) => {
                    state.push_pid_dollar(&mut decoded, mode);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    let rest = chars.get(idx.saturating_add(2)..).unwrap_or_default();
                    let mut ansi_text = String::new();
                    let ansi = read_ansi_quote(rest, &mut ansi_text);
                    let next_idx = idx.saturating_add(2).saturating_add(ansi.consumed);
                    let has_more_in_word = chars
                        .get(next_idx)
                        .is_some_and(|next_ch| !is_blank(*next_ch));
                    state.diagnostics.has_ambiguous_ansi |=
                        ansi.has_ambiguous || (ansi.ended_with_nul && has_more_in_word);
                    state.push_str(&mut decoded, &ansi_text, mode);
                    idx = next_idx;
                }
                ('$', Some('"')) => {
                    quote = Some(Quote::Double);
                    idx = idx.saturating_add(2);
                }
                ('$', Some('(')) if chars.get(idx.saturating_add(2)) != Some(&'(') => {
                    if let Some(next_idx) =
                        step_command_subst(&chars, idx, mode, &mut decoded, &mut state, acc)
                    {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', Some('{')) if mode != ParameterDecodeMode::Literal => {
                    let ctx = DecodeContext {
                        mode,
                        depth,
                        decode_quotes: true,
                    };
                    if let Some(next_idx) = step_braced_parameter(
                        &chars,
                        idx,
                        &[],
                        &[],
                        ctx,
                        &mut decoded,
                        &mut state,
                        acc,
                    ) {
                        idx = next_idx;
                        continue;
                    }
                    break;
                }
                ('$', _) if mode != ParameterDecodeMode::Literal => {
                    if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                        state.after_param_boundary = decoded.ends_with('$');
                        idx = var_end;
                        continue;
                    }
                    state.push_char(&mut decoded, ch, mode);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    state.push_char(&mut decoded, ch, mode);
                    idx = idx.saturating_add(1);
                }
            },
        }
    }
    state.finish_nested(decoded)
}

/// Copy a balanced `$(…)` command substitution starting at `chars[idx]` verbatim so quotes inside
/// it do not close an enclosing quote frame, returning the next index or `None` if the analysis
/// budget was exhausted.
fn step_command_subst(
    chars: &[char],
    idx: usize,
    mode: ParameterDecodeMode,
    out: &mut String,
    state: &mut DecodeState,
    acc: &mut AnalysisAccumulator,
) -> Option<usize> {
    match find_matching_subst_paren(chars, idx.saturating_add(2), acc) {
        BraceMatch::LimitReached => None,
        BraceMatch::Found(close) => {
            let end = close.saturating_add(1);
            let subst: String = chars.get(idx..end).unwrap_or_default().iter().collect();
            state.push_str(out, &subst, mode);
            Some(end)
        }
        BraceMatch::Unclosed => {
            state.push_char(out, '$', mode);
            Some(idx.saturating_add(1))
        }
    }
}

/// Process `${…}` starting at `chars[idx]`, returning the next index or `None` if decoding should
/// terminate immediately (depth limit or analysis budget reached).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper forwarding decode state and PID offsets"
)]
fn step_braced_parameter(
    chars: &[char],
    idx: usize,
    byte_offsets: &[usize],
    pid_offsets: &[usize],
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
            let inner_pids: Vec<usize> = if pid_offsets.is_empty() {
                Vec::new()
            } else {
                let inner_start = byte_offsets
                    .get(idx.saturating_add(2))
                    .copied()
                    .unwrap_or(0);
                let inner_end = byte_offsets.get(close).copied().unwrap_or(inner_start);
                pid_offsets
                    .iter()
                    .copied()
                    .filter(|offset| *offset >= inner_start && offset.saturating_add(1) < inner_end)
                    .map(|offset| offset.saturating_sub(inner_start))
                    .collect()
            };
            if apply_parameter_op(&inner, &inner_pids, ctx, out, state, acc) {
                Some(close.saturating_add(1))
            } else {
                state.push_char(out, '$', ctx.mode);
                Some(idx.saturating_add(1))
            }
        }
        BraceMatch::Unclosed => {
            state.push_char(out, '$', ctx.mode);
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
        ParameterDecodeMode::Literal => {
            decode_raw_word_at(inner, mode, 0, BridgeCursor::default(), acc)
        }
        ParameterDecodeMode::ElideAll => ParameterDecodeResult {
            all_emptyable: true,
            ..ParameterDecodeResult::default()
        },
        ParameterDecodeMode::RhsWords
        | ParameterDecodeMode::UnsetVariables
        | ParameterDecodeMode::ElideEmptyable
        | ParameterDecodeMode::BridgeEmptyable => {
            let mut out = String::with_capacity(inner.len());
            let mut state = DecodeState::new(BridgeCursor::default());
            let ctx = DecodeContext {
                mode,
                depth: 0,
                decode_quotes: true,
            };
            if apply_parameter_op(inner, &[], ctx, &mut out, &mut state, acc) {
                state.finish_top_level(out, acc)
            } else {
                decode_raw_word_at(
                    inner,
                    ParameterDecodeMode::Literal,
                    0,
                    BridgeCursor::default(),
                    acc,
                )
            }
        }
    }
}

/// Resolve uncollapsed `${…}` and `$var` expansions inside an already-tokenized string while
/// honoring genuine `$$` PID offsets recorded prior to quote removal.
pub(in crate::policy) fn expand_unquoted_parameter_words_with_pids(
    text: &str,
    pid_offsets: &[usize],
    mode: ParameterDecodeMode,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let result = expand_unquoted_parameter_words_at(
        text,
        pid_offsets,
        mode,
        0,
        BridgeCursor::default(),
        acc,
    );
    if mode == ParameterDecodeMode::BridgeEmptyable {
        result.finalize_bridged(acc)
    } else {
        result
    }
}

fn expand_unquoted_parameter_words_at(
    text: &str,
    pid_offsets: &[usize],
    mode: ParameterDecodeMode,
    depth: usize,
    initial_cursor: BridgeCursor,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let mut out = String::with_capacity(text.len());
    let mut state = DecodeState::new(initial_cursor);
    let ctx = DecodeContext {
        mode,
        depth,
        decode_quotes: false,
    };
    expand_unquoted_into(text, pid_offsets, ctx, &mut out, &mut state, acc);
    state.finish_nested(out)
}

fn expand_unquoted_into(
    text: &str,
    pid_offsets: &[usize],
    ctx: DecodeContext,
    out: &mut String,
    state: &mut DecodeState,
    acc: &mut AnalysisAccumulator,
) {
    if ctx.mode == ParameterDecodeMode::Literal {
        state.push_str(out, text, ctx.mode);
        return;
    }
    if ctx.mode != ParameterDecodeMode::ElideAll
        && ctx.depth >= MAX_PARAMETER_DECODE_DEPTH
        && text.contains("${")
    {
        state.diagnostics.hit_depth_limit = true;
        state.push_str(out, text, ctx.mode);
        return;
    }
    if !text.contains('$') {
        state.push_str(out, text, ctx.mode);
        return;
    }
    let chars: Vec<char> = text.chars().collect();
    let byte_offsets: Vec<usize> = if pid_offsets.is_empty() {
        Vec::new()
    } else {
        let mut offsets = Vec::with_capacity(chars.len().saturating_add(1));
        let mut byte_pos = 0usize;
        for &ch in &chars {
            offsets.push(byte_pos);
            byte_pos = byte_pos.saturating_add(ch.len_utf8());
        }
        offsets.push(byte_pos);
        offsets
    };
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            break;
        }
        if !pid_offsets.is_empty()
            && ch == '$'
            && chars.get(idx.saturating_add(1)) == Some(&'$')
            && byte_offsets
                .get(idx)
                .is_some_and(|offset| pid_offsets.binary_search(offset).is_ok())
        {
            state.push_pid_dollar(out, ctx.mode);
            idx = idx.saturating_add(2);
            continue;
        }
        if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'{') {
            if let Some(next_idx) = step_braced_parameter(
                &chars,
                idx,
                &byte_offsets,
                pid_offsets,
                ctx,
                out,
                state,
                acc,
            ) {
                idx = next_idx;
                continue;
            }
            break;
        }
        if ch == '$' {
            if let Some(var_end) = simple_emptyable_var_end(&chars, idx) {
                state.after_param_boundary = out.ends_with('$');
                idx = var_end;
                continue;
            }
        }
        state.push_char(out, ch, ctx.mode);
        idx = idx.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::risk::ShellRisk;

    fn expand_unquoted_parameter_words(
        text: &str,
        mode: ParameterDecodeMode,
        acc: &mut AnalysisAccumulator,
    ) -> ParameterDecodeResult {
        expand_unquoted_parameter_words_with_pids(text, &[], mode, acc)
    }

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
            ("#0", ParameterOp::NonEmptySpecial),
            ("#1", ParameterOp::NonEmptySpecial),
            ("#10", ParameterOp::NonEmptySpecial),
            ("#@", ParameterOp::NonEmptySpecial),
            ("#*", ParameterOp::NonEmptySpecial),
            ("#$", ParameterOp::NonEmptySpecial),
            ("#?", ParameterOp::NonEmptySpecial),
            ("#!", ParameterOp::NonEmptySpecial),
            ("#-", ParameterOp::NonEmptySpecial),
            ("#-word", ParameterOp::UnsetDefault("word")),
            ("#:-word", ParameterOp::ColonDefault("word")),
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
        assert_eq!(bridged.text, "[$ $(true)$(rm -rf /)]");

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
        let res = expand_unquoted_parameter_words(&deep, ParameterDecodeMode::RhsWords, &mut acc);
        assert!(
            res.diagnostics.hit_depth_limit,
            "depth 9 must signal depth limit"
        );

        let mut scan_acc = AnalysisAccumulator::default();
        let many_unclosed = "${".repeat(5_000);
        let _ = expand_unquoted_parameter_words(
            &many_unclosed,
            ParameterDecodeMode::RhsWords,
            &mut scan_acc,
        );
        assert!(
            scan_acc.risks.contains(&ShellRisk::AnalysisLimitReached),
            "repeated unclosed `${{` must exhaust analysis budget and fail closed"
        );
    }
}
