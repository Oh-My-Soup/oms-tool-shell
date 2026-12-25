//! Command-prefix position tracker for unquoted parameter word-splitting analysis.

use crate::policy::launcher::{
    begins_compound_command, is_grouping_or_shell_prefix_keyword, is_variable_name,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostRedirect {
    Ready,
    AfterCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WordKind {
    Normal,
    AfterTime,
    AfterCoproc,
    PrefixName,
    CompoundKeyword,
    RedirectTarget(PostRedirect),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PrefixState {
    #[default]
    Ready,
    AfterTime,
    AfterCoproc,
    ExpectName,
    ExpectCompound,
    RedirectOp(PostRedirect),
    InWord {
        word_start: usize,
        seen_eq: bool,
        quoted_before_eq: bool,
        kind: WordKind,
    },
    AfterCommand,
}

/// Tracks command-prefix position within one stage so bare variable assignments (`name=value`,
/// which never undergo word splitting in POSIX/bash) are skipped while command arguments (such as
/// `env A=1${E:- rm -rf build}`) and redirection targets are handled accurately.
#[derive(Default)]
pub(super) struct PrefixTracker(PrefixState);

impl PrefixTracker {
    pub(super) const fn in_bare_assignment(&self) -> bool {
        matches!(
            self.0,
            PrefixState::InWord {
                seen_eq: true,
                kind: WordKind::Normal | WordKind::AfterTime | WordKind::AfterCoproc,
                ..
            }
        )
    }

    pub(super) const fn in_redirect_target(&self) -> bool {
        matches!(
            self.0,
            PrefixState::InWord {
                kind: WordKind::RedirectTarget(_),
                ..
            }
        )
    }

    pub(super) fn reset(&mut self) {
        self.0 = PrefixState::Ready;
    }

    pub(super) fn begin_word(&mut self, byte_pos: usize) {
        let kind = match self.0 {
            PrefixState::Ready => WordKind::Normal,
            PrefixState::AfterTime => WordKind::AfterTime,
            PrefixState::AfterCoproc => WordKind::AfterCoproc,
            PrefixState::ExpectName => WordKind::PrefixName,
            PrefixState::ExpectCompound => WordKind::CompoundKeyword,
            PrefixState::RedirectOp(post) => WordKind::RedirectTarget(post),
            PrefixState::InWord { .. } | PrefixState::AfterCommand => return,
        };
        self.0 = PrefixState::InWord {
            word_start: byte_pos,
            seen_eq: false,
            quoted_before_eq: false,
            kind,
        };
    }

    pub(super) fn note_quote_or_escape(&mut self, byte_pos: usize) {
        self.begin_word(byte_pos);
        if let PrefixState::InWord {
            seen_eq: false,
            quoted_before_eq,
            ..
        } = &mut self.0
        {
            *quoted_before_eq = true;
        }
    }

    pub(super) fn note_equals(&mut self, stage_text: &str, byte_pos: usize) {
        self.begin_word(byte_pos);
        if let PrefixState::InWord {
            word_start,
            seen_eq,
            quoted_before_eq: false,
            kind: WordKind::Normal | WordKind::AfterTime | WordKind::AfterCoproc,
        } = &mut self.0
        {
            if !*seen_eq {
                let lhs = stage_text.get(*word_start..byte_pos).unwrap_or_default();
                let target = lhs.strip_suffix('+').unwrap_or(lhs);
                let name = target.strip_suffix("[]").unwrap_or(target);
                if is_variable_name(name) {
                    *seen_eq = true;
                }
            }
        }
    }

    pub(super) fn note_redirect(&mut self, stage_text: &str, byte_pos: usize) {
        let mut return_to = match self.0 {
            PrefixState::AfterCommand | PrefixState::RedirectOp(PostRedirect::AfterCommand) => {
                PostRedirect::AfterCommand
            }
            _ => PostRedirect::Ready,
        };
        if let PrefixState::InWord {
            word_start,
            quoted_before_eq,
            kind,
            ..
        } = self.0
        {
            let word = stage_text.get(word_start..byte_pos).unwrap_or_default();
            let is_descriptor = !quoted_before_eq
                && !matches!(kind, WordKind::RedirectTarget(_))
                && ((!word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()))
                    || word
                        .strip_prefix('{')
                        .and_then(|rest| rest.strip_suffix('}'))
                        .is_some_and(is_variable_name));
            if !is_descriptor {
                self.finish_word(stage_text, byte_pos);
                return_to = if matches!(self.0, PrefixState::AfterCommand) {
                    PostRedirect::AfterCommand
                } else {
                    PostRedirect::Ready
                };
            }
        }
        self.0 = PrefixState::RedirectOp(return_to);
    }

    pub(super) fn finish_word(&mut self, stage_text: &str, byte_pos: usize) {
        let PrefixState::InWord {
            word_start,
            seen_eq,
            kind,
            ..
        } = self.0
        else {
            return;
        };
        let word = stage_text.get(word_start..byte_pos).unwrap_or_default();
        self.0 = match kind {
            WordKind::RedirectTarget(PostRedirect::Ready) | WordKind::PrefixName => {
                PrefixState::Ready
            }
            WordKind::RedirectTarget(PostRedirect::AfterCommand) => PrefixState::AfterCommand,
            WordKind::CompoundKeyword => {
                if begins_compound_command(word) {
                    PrefixState::Ready
                } else {
                    PrefixState::AfterCommand
                }
            }
            WordKind::Normal | WordKind::AfterTime | WordKind::AfterCoproc => {
                if seen_eq {
                    PrefixState::Ready
                } else if kind == WordKind::AfterTime && matches!(word, "-p" | "--") {
                    PrefixState::AfterTime
                } else {
                    match word {
                        "time" => PrefixState::AfterTime,
                        "coproc" => PrefixState::AfterCoproc,
                        "for" | "select" | "function" => PrefixState::ExpectName,
                        _ if is_grouping_or_shell_prefix_keyword(word) => PrefixState::Ready,
                        _ if kind == WordKind::AfterCoproc => PrefixState::ExpectCompound,
                        _ => PrefixState::AfterCommand,
                    }
                }
            }
        };
    }
}
