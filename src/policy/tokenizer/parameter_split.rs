//! Expands unquoted `${name<op>word}` default/alternate parameter words inside a single pipeline
//! stage so downstream tokenization and command classification see bash word splitting without
//! introducing synthetic shell operators.

mod prefix;
mod sanitize;

use self::{
    prefix::PrefixTracker,
    sanitize::{
        SanitizeOptions, SanitizeSink, SplitAction, classify_split_action, decoded_dollar_edges,
        splice_expanded_word, starts_with_quoted_dollar,
    },
};
use super::{
    DecodeDiagnostics, Quote,
    parameter_decode::{BraceMatch, find_matching_brace},
    split_ansi_quote,
};
use crate::policy::{
    risk::AnalysisAccumulator,
    structure_scan::{HiddenParameter, PipelineStage},
};

/// How unquoted `${name<op>word}` parameter expansions are resolved when re-analyzing a pipeline
/// stage for bash word splitting.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::policy) enum ParameterSplitMode {
    /// Expand every word-producing `${…}` form (`:-`, `-`, `:=`, `=`, `:?`, `?`, `:+`, `+`,
    /// non-empty `/pat/rep`).
    AllWords,
    /// Unset-variable semantics: expand `:-`, `-`, `:=`, `=`, `:?`, `?` while eliding `:+`, `+`,
    /// `/pat/rep`, and emptyable `${…}` forms (preserving `${IFS}`).
    UnsetVariables,
    /// Empty-set variable semantics (`x=""`): expand `:-`, `:=`, `:?` while eliding `-`, `=`, `?`,
    /// `:+`, `+`, `/pat/rep`, and emptyable `${…}` forms (preserving `${IFS}`).
    EmptySetVariables,
    /// Non-empty-set variable semantics (`x=1`): expand `:+`, `+`, and non-empty `/pat/rep`,
    /// replace `:-`/`:=`/`:?` with a safe non-flag placeholder (`0`), and elide `-`/`=`/`?` and
    /// emptyable forms (preserving `${IFS}`). Produces an expanded stage only when at least one
    /// alternate or replacement word was expanded.
    SetVariables,
}

/// Result of splicing default/alternate words of unquoted `${…}` parameter expansions into a
/// pipeline stage for word-splitting analysis.
pub(in crate::policy) struct ExpandedParameterStage {
    /// Rewritten pipeline stage with unquoted `${…}` expansions resolved and any unexpanded
    /// collapsed `${}` [`HiddenParameter`] entries preserved at their updated byte offsets, or
    /// `None` when no relevant parameter expansion changed the stage.
    pub(in crate::policy) stage: Option<PipelineStage>,
    pub(in crate::policy) diagnostics: DecodeDiagnostics,
    /// Whether an unquoted `${…}` expansion could not be classified (`ParameterOp::Unknown`).
    pub(in crate::policy) has_unknown_parameter: bool,
}

/// Replace unquoted `${name<op>word}` default/alternate expansions (both collapsed and uncollapsed)
/// in `stage` according to `mode`, preserving and re-offsetting unexpanded collapsed `${}`
/// [`HiddenParameter`] entries, bounded by `acc` work budget and
/// `parameter_decode::MAX_PARAMETER_DECODE_DEPTH`.
pub(in crate::policy) fn expand_unquoted_parameter_defaults(
    stage: &PipelineStage,
    mode: ParameterSplitMode,
    acc: &mut AnalysisAccumulator,
) -> ExpandedParameterStage {
    if !stage.text.contains("${") {
        return ExpandedParameterStage {
            stage: None,
            diagnostics: DecodeDiagnostics::default(),
            has_unknown_parameter: false,
        };
    }

    let mut byte_offsets = Vec::with_capacity(stage.text.len().saturating_add(1));
    byte_offsets.extend(stage.text.char_indices().map(|(offset, _)| offset));
    let expander = StageExpander {
        stage,
        mode,
        chars: stage.text.chars().collect(),
        byte_offsets,
        hidden_idx: 0,
        prefix: PrefixTracker::default(),
        quote: None,
        substitution_depth: 0,
        after_param_dollar: false,
        has_expanded: false,
        out: String::with_capacity(stage.text.len()),
        preserved_hidden: Vec::new(),
        diagnostics: DecodeDiagnostics::default(),
        has_unknown_parameter: false,
        acc,
    };
    expander.expand()
}

/// How many characters the redirection operator at the start of `rest` has.
fn redirect_length(rest: &[char]) -> usize {
    match rest {
        ['&', '>', '>', ..] | ['<', '<', '<' | '-', ..] => 3,
        ['&', '>', ..] | ['<', '<' | '&' | '>', ..] | ['>', '>' | '|' | '&', ..] => 2,
        _ => 1,
    }
}

/// State of one [`expand_unquoted_parameter_defaults`] pass. The steps return the next character
/// index, or `None` when the analysis budget is exhausted.
struct StageExpander<'a> {
    stage: &'a PipelineStage,
    mode: ParameterSplitMode,
    chars: Vec<char>,
    /// Byte offset in the text of the stage of each of the `chars`.
    byte_offsets: Vec<usize>,
    /// Index of the next collapsed parameter of the stage.
    hidden_idx: usize,
    prefix: PrefixTracker,
    quote: Option<Quote>,
    substitution_depth: usize,
    /// Whether the last output is a `$` from a parameter expansion.
    after_param_dollar: bool,
    has_expanded: bool,
    out: String,
    preserved_hidden: Vec<HiddenParameter>,
    diagnostics: DecodeDiagnostics,
    has_unknown_parameter: bool,
    acc: &'a mut AnalysisAccumulator,
}

impl<'a> StageExpander<'a> {
    fn expand(mut self) -> ExpandedParameterStage {
        let mut idx = 0usize;
        while let Some(&ch) = self.chars.get(idx) {
            if !self.acc.charge(1) {
                break;
            }
            self.skip_hidden_before(self.byte_offset(idx));

            let next_idx = match self.quote {
                Some(Quote::Single) => Some(self.step_single_quoted(idx, ch)),
                Some(Quote::Double) => Some(self.step_double_quoted(idx, ch)),
                None => self.step_unquoted(idx, ch),
            };
            let Some(next_idx) = next_idx else {
                break;
            };
            idx = next_idx;
        }

        ExpandedParameterStage {
            stage: self.has_expanded.then_some(PipelineStage {
                text: self.out,
                hidden_parameters: self.preserved_hidden,
            }),
            diagnostics: self.diagnostics,
            has_unknown_parameter: self.has_unknown_parameter,
        }
    }

    fn byte_offset(&self, idx: usize) -> usize {
        self.byte_offsets
            .get(idx)
            .copied()
            .unwrap_or(self.stage.text.len())
    }

    fn skip_hidden_before(&mut self, byte_pos: usize) {
        while self
            .stage
            .hidden_parameters
            .get(self.hidden_idx)
            .is_some_and(|hidden| hidden.offset < byte_pos)
        {
            self.hidden_idx = self.hidden_idx.saturating_add(1);
        }
    }

    /// Take the raw text of the collapsed parameter if its `${}` stands at `idx`.
    fn take_hidden(&mut self, idx: usize) -> Option<&'a str> {
        if !matches!(self.chars.get(idx..), Some(['$', '{', '}', ..])) {
            return None;
        }

        let stage = self.stage;
        let hidden = stage
            .hidden_parameters
            .get(self.hidden_idx)
            .filter(|hidden| hidden.offset == self.byte_offset(idx))?;
        self.hidden_idx = self.hidden_idx.saturating_add(1);
        Some(&hidden.raw)
    }

    /// Keep a collapsed parameter in the output.
    fn preserve_hidden(&mut self, raw: &str) {
        self.preserved_hidden.push(HiddenParameter {
            offset: self.out.len(),
            raw: raw.to_owned(),
        });
        self.out.push_str("${}");
    }

    /// Keep a `$` that comes next apart from the `$` of an expansion before it.
    fn separate_dollar(&mut self, starts_with_dollar: bool) {
        if self.after_param_dollar && starts_with_dollar {
            self.out.push_str("\\ ");
        }
        self.after_param_dollar = false;
    }

    fn step_single_quoted(&mut self, idx: usize, ch: char) -> usize {
        self.out.push(ch);
        if ch == '\'' {
            self.quote = None;
        }
        idx.saturating_add(1)
    }

    fn step_double_quoted(&mut self, idx: usize, ch: char) -> usize {
        if let Some(raw) = self.take_hidden(idx) {
            self.preserve_hidden(raw);
            return idx.saturating_add(3);
        }

        self.out.push(ch);
        let next = self.chars.get(idx.saturating_add(1)).copied();
        if let ('\\', Some(escaped)) = (ch, next) {
            self.out.push(escaped);
            return idx.saturating_add(2);
        }

        if ch == '"' {
            self.quote = None;
        }
        idx.saturating_add(1)
    }

    fn step_unquoted(&mut self, idx: usize, ch: char) -> Option<usize> {
        let byte_pos = self.byte_offset(idx);
        let next = self.chars.get(idx.saturating_add(1)).copied();
        match (ch, next) {
            ('\\', Some(escaped)) => {
                self.prefix.note_quote_or_escape(byte_pos);
                self.separate_dollar(escaped == '$');
                self.out.push(ch);
                self.out.push(escaped);
                Some(idx.saturating_add(2))
            }
            ('\'', Some('\'')) => {
                self.prefix.note_quote_or_escape(byte_pos);
                self.out.push_str("''");
                Some(idx.saturating_add(2))
            }
            ('\'', _) => {
                self.prefix.note_quote_or_escape(byte_pos);
                self.separate_dollar(next == Some('$'));
                self.quote = Some(Quote::Single);
                self.out.push(ch);
                Some(idx.saturating_add(1))
            }
            ('"', Some('"')) => {
                self.prefix.note_quote_or_escape(byte_pos);
                self.out.push_str("\"\"");
                Some(idx.saturating_add(2))
            }
            ('"', _) => {
                let body_start = idx.saturating_add(1);
                self.prefix.note_quote_or_escape(byte_pos);
                self.separate_dollar(starts_with_quoted_dollar(&self.chars, body_start));
                self.quote = Some(Quote::Double);
                self.out.push(ch);
                Some(body_start)
            }
            ('$', Some('$')) => {
                self.prefix.begin_word(byte_pos);
                self.separate_dollar(true);
                self.out.push_str("$$");
                Some(idx.saturating_add(2))
            }
            ('$', Some('\'')) => self.step_ansi_quote(idx),
            ('$', Some('"')) => Some(self.open_translated_quote(idx)),
            ('$', Some('{')) => self.step_parameter(idx),
            (' ' | '\t' | '\n', _) => {
                self.after_param_dollar = false;
                self.prefix.finish_word(&self.stage.text, byte_pos);
                self.out.push(ch);
                Some(idx.saturating_add(1))
            }
            ('$' | '<' | '>', Some('(')) => {
                self.separate_dollar(ch == '$');
                self.prefix.begin_word(byte_pos);
                self.substitution_depth = self.substitution_depth.saturating_add(1);
                self.out.push(ch);
                self.out.push('(');
                Some(idx.saturating_add(2))
            }
            ('(' | ')', _) => {
                self.after_param_dollar = false;
                self.follow_paren(ch, byte_pos);
                self.out.push(ch);
                Some(idx.saturating_add(1))
            }
            ('&', Some('>')) | ('<' | '>', _) => {
                self.after_param_dollar = false;
                self.prefix.note_redirect(&self.stage.text, byte_pos);
                let rest = self.chars.get(idx..).unwrap_or_default();
                let length = redirect_length(rest);
                self.out.extend(rest.iter().take(length));
                Some(idx.saturating_add(length))
            }
            ('=', _) => {
                self.after_param_dollar = false;
                self.prefix.note_equals(&self.stage.text, byte_pos);
                self.out.push(ch);
                Some(idx.saturating_add(1))
            }
            _ => {
                self.separate_dollar(ch == '$');
                self.prefix.begin_word(byte_pos);
                self.out.push(ch);
                Some(idx.saturating_add(1))
            }
        }
    }

    /// Copy the `$'…'` at `idx`.
    fn step_ansi_quote(&mut self, idx: usize) -> Option<usize> {
        let byte_pos = self.byte_offset(idx);
        self.prefix.note_quote_or_escape(byte_pos);
        let body_start = idx.saturating_add(2);
        let after = self.chars.get(body_start..).unwrap_or_default();
        let (_, consumed) = split_ansi_quote(after);
        if !self.acc.charge(consumed) {
            return None;
        }

        let stage = self.stage;
        let end = body_start.saturating_add(consumed);
        let raw = stage
            .text
            .get(byte_pos..self.byte_offset(end))
            .unwrap_or_default();
        let needs_separator = self.after_param_dollar && decoded_dollar_edges(raw, self.acc).0;
        self.separate_dollar(needs_separator);
        self.out.push_str(raw);
        Some(end)
    }

    /// Open the `$"…"` at `idx`, or copy it if it is empty.
    fn open_translated_quote(&mut self, idx: usize) -> usize {
        self.prefix.note_quote_or_escape(self.byte_offset(idx));
        let body_start = idx.saturating_add(2);
        if self.chars.get(body_start) == Some(&'"') {
            self.out.push_str("$\"\"");
            return idx.saturating_add(3);
        }

        self.separate_dollar(starts_with_quoted_dollar(&self.chars, body_start));
        self.quote = Some(Quote::Double);
        self.out.push_str("$\"");
        body_start
    }

    /// Follow a parenthesis, which begins a new command unless it belongs to a substitution.
    fn follow_paren(&mut self, ch: char, byte_pos: usize) {
        if self.substitution_depth == 0 {
            self.prefix.finish_word(&self.stage.text, byte_pos);
            self.prefix.reset();
        } else if ch == '(' {
            self.substitution_depth = self.substitution_depth.saturating_add(1);
        } else {
            self.substitution_depth = self.substitution_depth.saturating_sub(1);
        }
    }

    /// Replace or copy the `${…}` at `idx`.
    fn step_parameter(&mut self, idx: usize) -> Option<usize> {
        let byte_pos = self.byte_offset(idx);
        self.prefix.begin_word(byte_pos);
        if let Some(raw) = self.take_hidden(idx) {
            let inner = raw
                .strip_prefix("${")
                .and_then(|rest| rest.strip_suffix('}'))
                .unwrap_or(raw);
            if !self.replace_parameter(inner) {
                self.separate_dollar(true);
                self.preserve_hidden(raw);
            }
            return Some(idx.saturating_add(3));
        }

        let stage = self.stage;
        let body_start = idx.saturating_add(2);
        match find_matching_brace(&self.chars, body_start, self.acc) {
            BraceMatch::LimitReached => None,
            BraceMatch::Found(close) => {
                let end = close.saturating_add(1);
                let body = self.byte_offset(body_start)..self.byte_offset(close);
                if !self.replace_parameter(stage.text.get(body).unwrap_or_default()) {
                    self.separate_dollar(true);
                    let raw = stage.text.get(byte_pos..self.byte_offset(end));
                    self.out.push_str(raw.unwrap_or_default());
                }
                Some(end)
            }
            BraceMatch::Unclosed => {
                self.separate_dollar(true);
                self.out.push('$');
                Some(idx.saturating_add(1))
            }
        }
    }

    /// Append what `${inner}` expands to. Returns `false` if the expansion has to stay as it is.
    fn replace_parameter(&mut self, inner: &str) -> bool {
        if self.prefix.in_bare_assignment() {
            return false;
        }

        let action =
            classify_split_action(inner, self.mode, &mut self.has_unknown_parameter, self.acc);
        match action {
            SplitAction::Expand(word) => {
                self.has_expanded = true;
                let opts = SanitizeOptions {
                    escape_blanks: self.prefix.in_redirect_target(),
                    mode: self.mode,
                    depth: 0,
                };
                let mut sink = SanitizeSink {
                    out: &mut self.out,
                    hidden: &mut self.preserved_hidden,
                    diagnostics: &mut self.diagnostics,
                    has_unknown_parameter: &mut self.has_unknown_parameter,
                    acc: self.acc,
                };
                splice_expanded_word(word, opts, &mut self.after_param_dollar, &mut sink);
                true
            }
            SplitAction::Elide => {
                self.has_expanded |= self.mode != ParameterSplitMode::SetVariables;
                true
            }
            SplitAction::Placeholder => {
                self.after_param_dollar = false;
                self.out.push('0');
                true
            }
            SplitAction::Keep => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::structure_scan::scan_shell_structure;

    fn expand_first_stage(cmd: &str, mode: ParameterSplitMode) -> ExpandedParameterStage {
        let mut acc = AnalysisAccumulator::default();
        let scan = scan_shell_structure(cmd, &mut acc);
        let stage = &scan.pipelines[0][0];
        expand_unquoted_parameter_defaults(stage, mode, &mut acc)
    }

    #[test]
    fn expands_unquoted_parameter_defaults_while_escaping_inner_operators() {
        for (cmd, expected) in [
            (
                "timeout 5${T:- rm -rf build}",
                Some("timeout 5 rm -rf build"),
            ),
            (
                "timeout ${T:-$((5)) rm -rf build}",
                Some("timeout $() rm -rf build"),
            ),
            (
                "nice -n ${N:-$((5)) rm -rf build}",
                Some("nice -n $() rm -rf build"),
            ),
            (
                "timeout ${T:-$(nproc) rm -rf build}",
                Some("timeout $() rm -rf build"),
            ),
            ("rm x${y:-$(true) -rf build}", Some("rm x$() -rf build")),
            ("env A=1${E:- rm -rf build}", Some("env A=1 rm -rf build")),
            (
                "env &>/dev/null A=1${E:- rm -rf build}",
                Some("env &>/dev/null A=1 rm -rf build"),
            ),
            (
                "rm $(true) A=1${E:- -rf build}",
                Some("rm $() A=1 -rf build"),
            ),
            (
                "rm <(true) A=1${E:- -rf build}",
                Some("rm <() A=1 -rf build"),
            ),
            ("rm -${y:-r }build", Some("rm -r build")),
            ("rm x${y:- -rf build}", Some("rm x -rf build")),
            ("rm -${y:-r} build", Some("rm -r build")),
            ("rm -${y:-'r' }build", Some("rm -'r' build")),
            (r#"rm -${y:-"${z:-r}" }build"#, Some(r#"rm -"r" build"#)),
            (
                "timeout 5${T:-${U:- rm -rf build}}",
                Some("timeout 5 rm -rf build"),
            ),
            ("echo ${MSG:-a > out}", Some(r"echo a \> out")),
            ("echo ${MSG:-a & b}", Some(r"echo a \& b")),
            ("echo ${MSG:-a; rm -rf /}", Some(r"echo a\; rm -rf /")),
            ("echo ${MSG:-a | sh}", Some(r"echo a \| sh")),
            ("echo hi > ${OUT:-/dev/sda}", Some("echo hi > /dev/sda")),
            (
                "echo hi > ${OUT:-a rm -rf /}",
                Some(r"echo hi > a\ rm\ -rf\ /"),
            ),
            (r"echo ${y:-$}'\z'", Some(r"echo \$'\z'")),
            (
                r"builtin --${T:- declare} foo a[${y:-$}'(rm -rf /)']=1",
                Some(r"builtin -- declare foo a[\$'(rm -rf /)']=1"),
            ),
            (r#"timeout 5"${T:- rm -rf build}""#, None),
            ("x=1${T:- rm -rf build}", None),
            ("echo ${HOME}", None),
        ] {
            let expanded = expand_first_stage(cmd, ParameterSplitMode::AllWords);
            assert_eq!(
                expanded.stage.as_ref().map(|stage| stage.text.as_str()),
                expected,
                "{cmd}"
            );
            assert!(!expanded.diagnostics.hit_depth_limit, "{cmd}");
            assert!(!expanded.has_unknown_parameter, "{cmd}");
        }
    }

    #[test]
    fn unset_and_set_split_modes_elide_shadowing_decoy_expansions() {
        for (cmd, mode, expected) in [
            (
                "timeout 5${A:+ echo}${B:- rm -rf build}",
                ParameterSplitMode::UnsetVariables,
                Some("timeout 5 rm -rf build"),
            ),
            (
                "timeout 5${A/x/ echo}${B:- rm -rf build}",
                ParameterSplitMode::UnsetVariables,
                Some("timeout 5 rm -rf build"),
            ),
            (
                "rm -${A:+f }${B:-r }build",
                ParameterSplitMode::UnsetVariables,
                Some("rm -r build"),
            ),
            (
                "env A=1${A:+ echo}${E:- rm -rf build}",
                ParameterSplitMode::UnsetVariables,
                Some("env A=1 rm -rf build"),
            ),
            (
                "timeout 5${A- echo}${B:- rm -rf build}",
                ParameterSplitMode::EmptySetVariables,
                Some("timeout 5 rm -rf build"),
            ),
            (
                "timeout 5${A:- echo}${B:+ rm -rf build}",
                ParameterSplitMode::SetVariables,
                Some("timeout 50 rm -rf build"),
            ),
        ] {
            let expanded = expand_first_stage(cmd, mode);
            assert_eq!(
                expanded.stage.as_ref().map(|stage| stage.text.as_str()),
                expected,
                "{cmd}"
            );
            assert!(!expanded.diagnostics.hit_depth_limit, "{cmd}");
            assert!(!expanded.has_unknown_parameter, "{cmd}");
        }
    }

    #[test]
    fn preserves_reoffset_hidden_parameters_on_expanded_stages() {
        let expanded = expand_first_stage(
            r#"builtin --${T:- declare} foo "${x:-a[\$(rm -rf /)]=1}""#,
            ParameterSplitMode::AllWords,
        );
        let stage = expanded.stage.expect("unquoted default must expand");
        assert_eq!(stage.text, r#"builtin -- declare foo "${}""#);
        assert_eq!(stage.hidden_parameters.len(), 1);
        let hidden = &stage.hidden_parameters[0];
        assert_eq!(
            stage.text.get(hidden.offset..hidden.offset + 3),
            Some("${}")
        );
        assert_eq!(hidden.raw, r"${x:-a[\$(rm -rf /)]=1}");
        assert!(!expanded.has_unknown_parameter);
    }

    #[test]
    fn deep_unquoted_parameter_nesting_signals_depth_limit() {
        let deep = format!(
            "timeout 5{} rm -rf build{}",
            "${T:-".repeat(9),
            "}".repeat(9)
        );
        let expanded = expand_first_stage(&deep, ParameterSplitMode::AllWords);
        assert!(expanded.diagnostics.hit_depth_limit, "{deep}");
    }

    #[test]
    fn unclassifiable_unquoted_parameter_expansion_signals_unknown_parameter() {
        for cmd in [
            "timeout 5${=T:- rm -rf build}",
            "rm x${=T:- -rf build}",
            "timeout 5${T:-${=U:- rm -rf build}}",
            r#"rm -${y:-"${=T:-r}" }build"#,
        ] {
            let expanded = expand_first_stage(cmd, ParameterSplitMode::AllWords);
            assert!(expanded.has_unknown_parameter, "{cmd}");
        }
    }
}
