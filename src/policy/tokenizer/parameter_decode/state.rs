//! Decoding state, diagnostics, dollar-boundary separation, and bridged child integration for
//! [`super`] parameter decoding.

use std::mem;

use super::{
    ParameterDecodeMode,
    bridge::{
        BridgeCloser, BridgeCursor, EmptyableInSubst, MAX_BRIDGE_CLOSERS,
        classify_emptyable_in_open_subst, finalize_closers, should_keep_emptyable_outside_subst,
    },
};
use crate::policy::risk::AnalysisAccumulator;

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
    pub(super) all_emptyable: bool,
    pub(super) bridged_leading_dollar: bool,
    pub(super) end_cursor: BridgeCursor,
    pub(super) closers: Vec<BridgeCloser>,
}

impl ParameterDecodeResult {
    pub(in crate::policy) fn literal(text: String, diagnostics: DecodeDiagnostics) -> Self {
        Self {
            text,
            diagnostics,
            ..Self::default()
        }
    }

    pub(super) fn finalize_bridged(self, acc: &mut AnalysisAccumulator) -> Self {
        let state = DecodeState {
            diagnostics: self.diagnostics,
            all_emptyable: self.all_emptyable,
            cursor: self.end_cursor,
            bridged_leading_dollar: self.bridged_leading_dollar,
            after_param_boundary: false,
            closers: self.closers,
            pending_payload: String::new(),
        };
        state.finish_top_level(self.text, acc)
    }
}

/// Append `text` onto `out`, inserting a space when `out` ends with `$` and `text` starts with
/// `$` so downstream expansion scanning never merges two parameter-boundary dollars into PID `$$`
/// and skips a following `$(…)`, `${…}`, `$[…]`, or `$'…'`.
pub(super) fn push_with_dollar_sep(out: &mut String, text: &str) {
    if out.ends_with('$') && text.starts_with('$') {
        out.push(' ');
    }
    out.push_str(text);
}

pub(super) struct DecodeState {
    pub(super) diagnostics: DecodeDiagnostics,
    all_emptyable: bool,
    pub(super) cursor: BridgeCursor,
    bridged_leading_dollar: bool,
    pub(super) after_param_boundary: bool,
    closers: Vec<BridgeCloser>,
    pending_payload: String,
}

impl DecodeState {
    pub(super) const fn new(initial_cursor: BridgeCursor) -> Self {
        Self {
            diagnostics: DecodeDiagnostics {
                has_ambiguous_ansi: false,
                hit_depth_limit: false,
            },
            all_emptyable: true,
            cursor: initial_cursor,
            bridged_leading_dollar: false,
            after_param_boundary: false,
            closers: Vec::new(),
            pending_payload: String::new(),
        }
    }

    pub(super) const fn merge_child(&mut self, child: &ParameterDecodeResult) {
        self.diagnostics.merge(child.diagnostics);
    }

    pub(super) fn push_char(&mut self, out: &mut String, ch: char, mode: ParameterDecodeMode) {
        if self.after_param_boundary && out.ends_with('$') && ch == '$' {
            out.push(' ');
        }
        self.after_param_boundary = false;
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

    pub(super) fn push_str(&mut self, out: &mut String, text: &str, mode: ParameterDecodeMode) {
        if text.is_empty() {
            return;
        }
        if mode == ParameterDecodeMode::BridgeEmptyable {
            for ch in text.chars() {
                self.push_char(out, ch, mode);
            }
        } else {
            if self.after_param_boundary && out.ends_with('$') && text.starts_with('$') {
                out.push(' ');
            }
            self.after_param_boundary = false;
            out.push_str(text);
            self.cursor.pending_dollar = text.ends_with('$');
            self.all_emptyable = false;
        }
    }

    pub(super) fn push_pid_dollar(&mut self, out: &mut String, mode: ParameterDecodeMode) {
        if self.after_param_boundary && out.ends_with('$') {
            out.push(' ');
        }
        self.after_param_boundary = false;
        out.push_str("$$");
        if mode == ParameterDecodeMode::BridgeEmptyable {
            self.cursor.open_subst.step(false, '$');
            self.cursor.open_subst.step(true, '$');
        }
        self.cursor.pending_dollar = false;
        self.all_emptyable = false;
    }

    pub(super) fn apply_bridged_child(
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
            if out.ends_with('$') && text.starts_with('$') {
                out.push(' ');
            }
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
            self.after_param_boundary = out.ends_with('$');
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
            self.after_param_boundary = out.ends_with('$');
            return;
        }

        if should_keep_emptyable_outside_subst(&child.text, was_pending) {
            let text = if was_pending && out.ends_with('$') && child.bridged_leading_dollar {
                child.text.strip_prefix('$').unwrap_or(&child.text)
            } else {
                child.text.as_str()
            };
            if out.ends_with('$') && text.starts_with('$') {
                // Separate a trailing `$` from an adjacent parameter-produced `$` so downstream
                // expansion scanning does not treat the combined `$$` as PID expansion and skip
                // `$(…)`, `${…}`, `$[…]`, or `$'…'`.
                out.push(' ');
            }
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
        self.after_param_boundary = out.ends_with('$');
    }

    pub(super) fn finish_nested(self, text: String) -> ParameterDecodeResult {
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

    pub(super) fn finish_top_level(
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
