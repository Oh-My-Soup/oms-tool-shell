//! Bridging state machine for [`super::ParameterDecodeMode::BridgeEmptyable`], carrying pending
//! `$`, open command-substitution delimiters, and candidate emptyable closer positions across
//! nested and interleaved parameter expansions.

use crate::policy::risk::AnalysisAccumulator;

/// Maximum number of candidate emptyable closer/reopener positions recorded per bridged decode.
pub(super) const MAX_BRIDGE_CLOSERS: usize = 8;

/// Kind of open command substitution tracked during bridged decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SubstKind {
    DollarParen,
    Backtick,
}

impl SubstKind {
    const fn delimiters(self) -> (&'static str, &'static str) {
        match self {
            Self::DollarParen => (")", "$("),
            Self::Backtick => ("`", "`"),
        }
    }
}

/// Whether the bridged output is currently inside an unclosed command substitution (`$(…)` or
/// `` `…` ``) rather than outside or inside `$((…))` arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum OpenSubst {
    #[default]
    None,
    /// Immediately after `$(` — the next character decides whether this is `$((` arithmetic,
    /// empty `$()`, or a `$(…)` command substitution.
    AfterDollarParen,
    /// Inside `$(…)` with `extra_parens` nested literal `(` open.
    DollarParen {
        extra_parens: usize,
        has_content: bool,
    },
    /// Inside `` `…` ``.
    Backtick { escaped: bool, has_content: bool },
}

impl OpenSubst {
    pub(super) const fn is_open(self) -> bool {
        !matches!(self, Self::None)
    }

    pub(super) const fn has_content(self) -> bool {
        match self {
            Self::None | Self::AfterDollarParen => false,
            Self::DollarParen { has_content, .. } | Self::Backtick { has_content, .. } => {
                has_content
            }
        }
    }

    pub(super) const fn kind(self) -> Option<SubstKind> {
        match self {
            Self::None => None,
            Self::AfterDollarParen | Self::DollarParen { .. } => Some(SubstKind::DollarParen),
            Self::Backtick { .. } => Some(SubstKind::Backtick),
        }
    }

    pub(super) fn step(&mut self, prev_was_dollar: bool, ch: char) {
        match *self {
            Self::None => {
                if ch == '`' {
                    *self = Self::Backtick {
                        escaped: false,
                        has_content: false,
                    };
                } else if prev_was_dollar && ch == '(' {
                    *self = Self::AfterDollarParen;
                }
            }
            Self::AfterDollarParen => match ch {
                '(' | ')' => *self = Self::None,
                _ => {
                    *self = Self::DollarParen {
                        extra_parens: 0,
                        has_content: !ch.is_ascii_whitespace(),
                    };
                }
            },
            Self::DollarParen {
                mut extra_parens,
                mut has_content,
            } => match ch {
                '(' => {
                    extra_parens = extra_parens.saturating_add(1);
                    has_content = true;
                    *self = Self::DollarParen {
                        extra_parens,
                        has_content,
                    };
                }
                ')' => {
                    if extra_parens > 0 {
                        extra_parens = extra_parens.saturating_sub(1);
                        has_content = true;
                        *self = Self::DollarParen {
                            extra_parens,
                            has_content,
                        };
                    } else {
                        *self = Self::None;
                    }
                }
                _ => {
                    has_content |= !ch.is_ascii_whitespace();
                    *self = Self::DollarParen {
                        extra_parens,
                        has_content,
                    };
                }
            },
            Self::Backtick {
                escaped,
                mut has_content,
            } => {
                if escaped {
                    has_content = true;
                    *self = Self::Backtick {
                        escaped: false,
                        has_content,
                    };
                } else if ch == '\\' {
                    has_content = true;
                    *self = Self::Backtick {
                        escaped: true,
                        has_content,
                    };
                } else if ch == '`' {
                    *self = Self::None;
                } else {
                    has_content |= !ch.is_ascii_whitespace();
                    *self = Self::Backtick {
                        escaped: false,
                        has_content,
                    };
                }
            }
        }
    }
}

/// Propagated bridging state passed into nested parameter decodes and returned when they finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct BridgeCursor {
    pub(super) pending_dollar: bool,
    pub(super) open_subst: OpenSubst,
    pub(super) saw_empty_closer: bool,
}

/// Recorded candidate closer or reopener emitted by an emptyable expansion inside an open `$(` or
/// `` ` ``.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BridgeCloser {
    pub(super) offset: usize,
    pub(super) text: String,
    pub(super) kind: SubstKind,
    pub(super) is_reopener: bool,
}

/// How an emptyable expansion's decoded RHS interacts with an already-open `$(` or `` ` ``.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EmptyableInSubst {
    /// Does not close the open substitution (filler, comment, prefix, balanced `$(true)`).
    Elide,
    /// Closes the open substitution while its body is still empty (`$()` or empty backticks).
    ElideEmptyCloser,
    /// Closes the open substitution after non-empty command content.
    CloserWithContent,
    /// Contains a new command-substitution opener (`$`, `$(`, or backtick) after non-empty content
    /// inside an already-open substitution.
    Reopener,
}

/// Classify an emptyable expansion's decoded RHS `child_text` while `open_subst` is active.
pub(super) fn classify_emptyable_in_open_subst(
    open_subst: OpenSubst,
    child_text: &str,
) -> EmptyableInSubst {
    let mut sim = open_subst;
    let mut prev_dollar = false;
    for ch in child_text.chars() {
        let had_content = sim.has_content();
        sim.step(prev_dollar, ch);
        prev_dollar = ch == '$';
        if !sim.is_open() {
            return if had_content {
                EmptyableInSubst::CloserWithContent
            } else {
                EmptyableInSubst::ElideEmptyCloser
            };
        }
    }
    if open_subst.has_content()
        && (child_text.contains("$(") || child_text.ends_with('$') || child_text.contains('`'))
    {
        return EmptyableInSubst::Reopener;
    }
    EmptyableInSubst::Elide
}

/// Whether `text` leaves a `$(` or `` ` `` command substitution open at its end.
fn has_unclosed_subst(text: &str) -> bool {
    let mut subst = OpenSubst::None;
    let mut prev_dollar = false;
    for ch in text.chars() {
        subst.step(prev_dollar, ch);
        prev_dollar = ch == '$';
    }
    subst.is_open()
}

/// Whether an emptyable expansion's decoded RHS should be emitted while outside any open `$(` or
/// `` ` `` in [`super::ParameterDecodeMode::BridgeEmptyable`] mode.
pub(super) fn should_keep_emptyable_outside_subst(text: &str, was_pending: bool) -> bool {
    if text.is_empty() {
        return false;
    }
    if was_pending && text.starts_with('(') {
        return true;
    }
    if text.contains('`') {
        return true;
    }
    if text.contains('$') {
        if was_pending && text.contains(']') && !has_unclosed_subst(text) {
            return false;
        }
        return true;
    }
    !was_pending && text.contains('[') && !text.contains(']')
}

/// Apply recorded emptyable closer/reopener positions to the base bridged output `base`, returning
/// `(primary_text, extra_candidates)` while charging any extra candidates against `acc`.
pub(super) fn finalize_closers(
    base: String,
    end_open: OpenSubst,
    closers: &[BridgeCloser],
    acc: &mut AnalysisAccumulator,
) -> (String, Vec<String>) {
    if closers.is_empty() {
        return (base, Vec::new());
    }
    let still_open = end_open.is_open();
    let primary = if still_open {
        closers
            .iter()
            .rev()
            .find(|closer| !closer.is_reopener)
            .map_or_else(
                || base.clone(),
                |last| splice_at(&base, last.offset, &last.text),
            )
    } else {
        base.clone()
    };
    let mut extra_candidates = Vec::new();
    for closer in closers {
        let candidate = if closer.is_reopener {
            let pos = closer.offset.min(base.len());
            let already_opens = base
                .get(pos..)
                .is_some_and(|rest| rest.starts_with("$(") || rest.starts_with('`'));
            let insert = match (closer.kind, already_opens) {
                (SubstKind::DollarParen, true) => "\n)",
                (SubstKind::DollarParen, false) => "\n)$(",
                (SubstKind::Backtick, true) => "`",
                (SubstKind::Backtick, false) => "``",
            };
            splice_at(&base, pos, insert)
        } else {
            splice_at(&base, closer.offset, &closer.text)
        };
        if candidate != primary
            && !extra_candidates.contains(&candidate)
            && acc.charge(candidate.len())
        {
            extra_candidates.push(candidate);
        }
    }
    if closers.len() >= 2 {
        if let Some(split) = build_reopened_candidate(&base, closers, still_open, acc) {
            if split != primary && !extra_candidates.contains(&split) {
                extra_candidates.push(split);
            }
        }
    }
    (primary, extra_candidates)
}

fn splice_at(base: &str, offset: usize, insert: &str) -> String {
    let split = offset.min(base.len());
    let mut out = String::with_capacity(base.len().saturating_add(insert.len()));
    if let Some(prefix) = base.get(..split) {
        out.push_str(prefix);
    }
    out.push_str(insert);
    if let Some(suffix) = base.get(split..) {
        out.push_str(suffix);
    }
    out
}

fn build_reopened_candidate(
    base: &str,
    closers: &[BridgeCloser],
    still_open: bool,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    let mut distinct: Vec<&BridgeCloser> = Vec::with_capacity(closers.len());
    for closer in closers {
        if let Some(prev) = distinct.last_mut() {
            if prev.offset == closer.offset {
                if prev.is_reopener && !closer.is_reopener {
                    *prev = closer;
                }
                continue;
            }
        }
        distinct.push(closer);
    }
    if distinct.len() < 2 {
        return None;
    }
    let estimated_len = base
        .len()
        .saturating_add(distinct.len().saturating_mul(4))
        .saturating_add(
            distinct
                .iter()
                .map(|closer| closer.text.len())
                .sum::<usize>(),
        );
    if !acc.charge(estimated_len) {
        return None;
    }
    let mut out = String::with_capacity(estimated_len);
    let mut cursor = 0usize;
    for (idx, closer) in distinct.iter().enumerate() {
        let pos = closer.offset.min(base.len());
        if pos > cursor {
            if let Some(segment) = base.get(cursor..pos) {
                out.push_str(segment);
            }
            cursor = pos;
        }
        let is_last = idx.saturating_add(1) == distinct.len();
        let (close_tok, open_tok) = closer.kind.delimiters();
        if closer.is_reopener {
            out.push_str(close_tok);
            out.push_str(open_tok);
        } else {
            out.push_str(&closer.text);
            if !is_last || !still_open {
                out.push_str(open_tok);
            }
        }
    }
    if let Some(tail) = base.get(cursor..) {
        out.push_str(tail);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::{ParameterDecodeMode, decode_raw_word};
    use crate::policy::risk::AnalysisAccumulator;

    #[test]
    fn elide_emptyable_drops_bracket_and_closer_emptyables_while_keeping_colon_defaults() {
        let mut acc = AnalysisAccumulator::default();
        let nested_unset = decode_raw_word(
            "[${x:-'$'}${y:-${z-'['}'(rm -rf /)'}]",
            ParameterDecodeMode::ElideEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(nested_unset.text, "[$(rm -rf /)]");

        let decoy_closer = decode_raw_word(
            "[${w:-'$('}${x-')'}'rm -rf /)']",
            ParameterDecodeMode::ElideEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(decoy_closer.text, "[$(rm -rf /)]");
    }

    #[test]
    fn bridged_decoding_propagates_pending_dollar_and_skips_premature_closers() {
        let mut acc = AnalysisAccumulator::default();
        let nested_bracket = decode_raw_word(
            "[${OPTIND:+'$'}${y:-${z:+'['}'(rm -rf /)'}]",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(nested_bracket.text, "[$(rm -rf /)]");

        let decoy_paren = decode_raw_word(
            "[${OPTIND:+'$('}${y:+')'}'rm -rf /)']",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(decoy_paren.text, "[$(rm -rf /)]");

        let decoy_backtick = decode_raw_word(
            "[${OPTIND:+'`'}${y:+'`'}'rm -rf /'${OPTIND:+'`'}]",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert_eq!(decoy_backtick.text, "[`rm -rf /`]");

        let trailing_decoy_backtick = decode_raw_word(
            "[${OPTIND:+'`'}${y:+'`'}'rm -rf /'${OPTIND:+'`'}+1${z:+'`'}]",
            ParameterDecodeMode::BridgeEmptyable,
            0,
            &mut acc,
        );
        assert!(
            trailing_decoy_backtick
                .extra_candidates
                .iter()
                .any(|cand| cand == "[`rm -rf /`+1]"),
            "unexpected candidates: {:?} / {:?}",
            trailing_decoy_backtick.text,
            trailing_decoy_backtick.extra_candidates
        );
    }
}
