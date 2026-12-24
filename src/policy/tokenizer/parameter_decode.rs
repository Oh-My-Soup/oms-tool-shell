//! Parameter-expansion (`${…}`) word extraction and quote decoding for subscript, assignment, and
//! output-target inspection.

mod bridge;
mod syntax;

use std::mem;

use self::{
    bridge::{
        BridgeCloser, BridgeCursor, EmptyableInSubst, MAX_BRIDGE_CLOSERS,
        classify_emptyable_in_open_subst, finalize_closers, should_keep_emptyable_outside_subst,
    },
    syntax::{
        BraceMatch, ParameterOp, extract_parameter_op, find_matching_brace,
        find_matching_subst_paren, simple_emptyable_var_end,
    },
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

/// Decoded string together with optional extra bridged closer candidates and safety diagnostics.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::policy) struct ParameterDecodeResult {
    pub(in crate::policy) text: String,
    pub(in crate::policy) extra_candidates: Vec<String>,
    pub(in crate::policy) diagnostics: DecodeDiagnostics,
    all_emptyable: bool,
    bridged_leading_dollar: bool,
    end_cursor: BridgeCursor,
    closers: Vec<BridgeCloser>,
}

impl ParameterDecodeResult {
    pub(in crate::policy) fn literal(text: String, diagnostics: DecodeDiagnostics) -> Self {
        Self {
            text,
            diagnostics,
            ..Self::default()
        }
    }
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
    cursor: BridgeCursor,
    bridged_leading_dollar: bool,
    closers: Vec<BridgeCloser>,
    pending_payload: String,
}

impl DecodeState {
    const fn new(initial_cursor: BridgeCursor) -> Self {
        Self {
            diagnostics: DecodeDiagnostics {
                has_ambiguous_ansi: false,
                hit_depth_limit: false,
            },
            all_emptyable: true,
            cursor: initial_cursor,
            bridged_leading_dollar: false,
            closers: Vec::new(),
            pending_payload: String::new(),
        }
    }

    const fn merge_child(&mut self, child: &ParameterDecodeResult) {
        self.diagnostics.merge(child.diagnostics);
    }

    fn push_char(&mut self, out: &mut String, ch: char, mode: ParameterDecodeMode) {
        if mode == ParameterDecodeMode::BridgeEmptyable
            && self.cursor.pending_dollar
            && ch == '('
            && !out.ends_with('$')
        {
            if let Some(kind) = self.cursor.open_subst.kind() {
                if self.cursor.open_subst.has_content() && self.closers.len() < MAX_BRIDGE_CLOSERS {
                    self.closers.push(BridgeCloser {
                        offset: out.len(),
                        text: String::new(),
                        kind,
                        is_reopener: true,
                    });
                }
            }
            if out.is_empty() {
                self.bridged_leading_dollar = true;
            }
            out.push('$');
        }
        let prev_dollar = out.ends_with('$');
        out.push(ch);
        if mode == ParameterDecodeMode::BridgeEmptyable {
            self.cursor.open_subst.step(prev_dollar, ch);
            if !self.cursor.open_subst.is_open() {
                self.cursor.saw_empty_closer = false;
                self.pending_payload.clear();
            }
        }
        self.cursor.pending_dollar = ch == '$';
        self.all_emptyable = false;
    }

    fn push_str(&mut self, out: &mut String, text: &str, mode: ParameterDecodeMode) {
        if text.is_empty() {
            return;
        }
        if mode == ParameterDecodeMode::BridgeEmptyable {
            for ch in text.chars() {
                self.push_char(out, ch, mode);
            }
        } else {
            out.push_str(text);
            self.cursor.pending_dollar = text.ends_with('$');
            self.all_emptyable = false;
        }
    }

    fn apply_bridged_child(
        &mut self,
        out: &mut String,
        child: ParameterDecodeResult,
        op_can_be_empty: bool,
    ) {
        self.merge_child(&child);
        self.all_emptyable &= op_can_be_empty;
        let was_pending = self.cursor.pending_dollar;

        if !op_can_be_empty {
            let text = if was_pending && out.ends_with('$') && child.bridged_leading_dollar {
                child.text.strip_prefix('$').unwrap_or(&child.text)
            } else {
                child.text.as_str()
            };
            let insert_offset = out.len();
            let stripped = child.text.len().saturating_sub(text.len());
            out.push_str(text);
            for mut closer in child.closers {
                if self.closers.len() >= MAX_BRIDGE_CLOSERS {
                    break;
                }
                closer.offset =
                    insert_offset.saturating_add(closer.offset.saturating_sub(stripped));
                self.closers.push(closer);
            }
            self.cursor = child.end_cursor;
            if !self.cursor.open_subst.is_open() {
                self.pending_payload.clear();
            }
            return;
        }

        if let Some(kind) = self.cursor.open_subst.kind() {
            match classify_emptyable_in_open_subst(self.cursor.open_subst, &child.text) {
                EmptyableInSubst::ElideEmptyCloser => {
                    if !self.pending_payload.is_empty() && self.closers.len() < MAX_BRIDGE_CLOSERS {
                        let mut combined = mem::take(&mut self.pending_payload);
                        combined.push_str(&child.text);
                        self.closers.push(BridgeCloser {
                            offset: out.len(),
                            text: combined,
                            kind,
                            is_reopener: false,
                        });
                    } else {
                        self.cursor.saw_empty_closer = true;
                    }
                }
                EmptyableInSubst::CloserWithContent => {
                    if self.closers.len() < MAX_BRIDGE_CLOSERS {
                        self.closers.push(BridgeCloser {
                            offset: out.len(),
                            text: child.text,
                            kind,
                            is_reopener: false,
                        });
                    }
                    self.pending_payload.clear();
                }
                EmptyableInSubst::Reopener => {
                    if self.closers.len() < MAX_BRIDGE_CLOSERS {
                        self.closers.push(BridgeCloser {
                            offset: out.len(),
                            text: child.text,
                            kind,
                            is_reopener: true,
                        });
                    }
                }
                EmptyableInSubst::Elide => {
                    if self.cursor.saw_empty_closer
                        && !self.cursor.open_subst.has_content()
                        && !child.text.is_empty()
                    {
                        self.pending_payload.push_str(&child.text);
                    }
                }
            }
            self.cursor.pending_dollar |= child.end_cursor.pending_dollar;
            return;
        }

        if should_keep_emptyable_outside_subst(&child.text, was_pending) {
            let text = if was_pending && out.ends_with('$') && child.bridged_leading_dollar {
                child.text.strip_prefix('$').unwrap_or(&child.text)
            } else {
                child.text.as_str()
            };
            let insert_offset = out.len();
            let stripped = child.text.len().saturating_sub(text.len());
            if was_pending && text.starts_with('(') && !out.ends_with('$') {
                if out.is_empty() {
                    self.bridged_leading_dollar = true;
                }
                out.push('$');
            }
            for ch in text.chars() {
                let prev_dollar = out.ends_with('$');
                out.push(ch);
                self.cursor.open_subst.step(prev_dollar, ch);
            }
            for mut closer in child.closers {
                if self.closers.len() >= MAX_BRIDGE_CLOSERS {
                    break;
                }
                closer.offset =
                    insert_offset.saturating_add(closer.offset.saturating_sub(stripped));
                self.closers.push(closer);
            }
            self.cursor.pending_dollar = out.ends_with('$');
        }
        self.cursor.pending_dollar |= child.end_cursor.pending_dollar || was_pending;
    }

    fn finish_nested(self, text: String) -> ParameterDecodeResult {
        ParameterDecodeResult {
            text,
            extra_candidates: Vec::new(),
            diagnostics: self.diagnostics,
            all_emptyable: self.all_emptyable,
            bridged_leading_dollar: self.bridged_leading_dollar,
            end_cursor: self.cursor,
            closers: self.closers,
        }
    }

    fn finish_top_level(
        self,
        text: String,
        acc: &mut AnalysisAccumulator,
    ) -> ParameterDecodeResult {
        let (primary, extra_candidates) =
            finalize_closers(text, self.cursor.open_subst, &self.closers, acc);
        ParameterDecodeResult {
            text: primary,
            extra_candidates,
            diagnostics: self.diagnostics,
            all_emptyable: self.all_emptyable,
            bridged_leading_dollar: self.bridged_leading_dollar,
            end_cursor: self.cursor,
            closers: Vec::new(),
        }
    }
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
        expand_unquoted_into(chunk, ctx, &mut self.out, &mut self.state, acc);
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
        if !apply_parameter_op(inner, ctx, &mut self.out, &mut self.state, acc) {
            let fallback = decode_raw_word_at(
                inner,
                ParameterDecodeMode::Literal,
                0,
                BridgeCursor::default(),
                acc,
            );
            self.state.merge_child(&fallback);
            self.state.push_str(
                &mut self.out,
                &fallback.text,
                ParameterDecodeMode::BridgeEmptyable,
            );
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
                let child = decode_nested(word, ctx, BridgeCursor::default(), acc);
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
                let child = decode_nested(word, ctx, BridgeCursor::default(), acc);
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
        ParameterDecodeMode::ElideEmptyable => match op {
            ParameterOp::ColonDefault(word) => {
                let child = decode_nested(word, ctx, BridgeCursor::default(), acc);
                state.merge_child(&child);
                out.push_str(&child.text);
                true
            }
            ParameterOp::UnsetDefault(_)
            | ParameterOp::Alternate(_)
            | ParameterOp::Replace(_)
            | ParameterOp::Emptyable => true,
            ParameterOp::NonEmptySpecial => {
                out.push('0');
                true
            }
            ParameterOp::Unknown => false,
        },
        ParameterDecodeMode::BridgeEmptyable => match op.rhs_word() {
            Some(word) => {
                let child = decode_nested(word, ctx, state.cursor, acc);
                let op_can_be_empty =
                    !matches!(op, ParameterOp::ColonDefault(_)) || child.all_emptyable;
                state.apply_bridged_child(out, child, op_can_be_empty);
                true
            }
            None if matches!(op, ParameterOp::Emptyable) => true,
            None if matches!(op, ParameterOp::NonEmptySpecial) => {
                state.push_char(out, '0', ctx.mode);
                true
            }
            None => false,
        },
    }
}

fn decode_nested(
    word: &str,
    ctx: DecodeContext,
    initial_cursor: BridgeCursor,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let next_depth = ctx.depth.saturating_add(1);
    if ctx.decode_quotes {
        decode_raw_word_at(word, ctx.mode, next_depth, initial_cursor, acc)
    } else {
        expand_unquoted_parameter_words_at(word, ctx.mode, next_depth, initial_cursor, acc)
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
        let state = DecodeState {
            diagnostics: result.diagnostics,
            all_emptyable: result.all_emptyable,
            cursor: result.end_cursor,
            bridged_leading_dollar: result.bridged_leading_dollar,
            closers: result.closers,
            pending_payload: String::new(),
        };
        state.finish_top_level(result.text, acc)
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
                ('$', Some('\'')) => {
                    let rest = chars.get(idx.saturating_add(2)..).unwrap_or_default();
                    let mut ansi_text = String::new();
                    let (consumed, ambiguous) = read_ansi_quote(rest, &mut ansi_text);
                    state.diagnostics.has_ambiguous_ansi |= ambiguous;
                    state.push_str(&mut decoded, &ansi_text, mode);
                    idx = idx.saturating_add(2).saturating_add(consumed);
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
            if apply_parameter_op(inner, ctx, &mut out, &mut state, acc) {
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

/// Resolve uncollapsed `${…}` and `$var` expansions inside an already-tokenized string without
/// re-stripping literal quotes, charging brace scans against `acc` and failing closed at
/// `MAX_PARAMETER_DECODE_DEPTH`.
pub(in crate::policy) fn expand_unquoted_parameter_words(
    text: &str,
    mode: ParameterDecodeMode,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let result = expand_unquoted_parameter_words_at(text, mode, 0, BridgeCursor::default(), acc);
    if mode == ParameterDecodeMode::BridgeEmptyable {
        let state = DecodeState {
            diagnostics: result.diagnostics,
            all_emptyable: result.all_emptyable,
            cursor: result.end_cursor,
            bridged_leading_dollar: result.bridged_leading_dollar,
            closers: result.closers,
            pending_payload: String::new(),
        };
        state.finish_top_level(result.text, acc)
    } else {
        result
    }
}

fn expand_unquoted_parameter_words_at(
    text: &str,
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
    expand_unquoted_into(text, ctx, &mut out, &mut state, acc);
    state.finish_nested(out)
}

fn expand_unquoted_into(
    text: &str,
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
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            break;
        }
        if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'{') {
            if let Some(next_idx) = step_braced_parameter(&chars, idx, ctx, out, state, acc) {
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
        state.push_char(out, ch, ctx.mode);
        idx = idx.saturating_add(1);
    }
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
