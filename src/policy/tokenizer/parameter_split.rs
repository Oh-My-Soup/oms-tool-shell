//! Expands unquoted `${name<op>word}` default/alternate parameter words inside a single pipeline
//! stage so downstream tokenization and command classification see bash word splitting without
//! introducing synthetic shell operators.

mod prefix;
mod sanitize;

use self::{
    prefix::PrefixTracker,
    sanitize::{
        SanitizeOptions, SanitizeSink, SplitAction, classify_split_action, decoded_dollar_edges,
        splice_expanded_word,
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

    let chars: Vec<char> = stage.text.chars().collect();
    let mut byte_offsets = Vec::with_capacity(chars.len().saturating_add(1));
    let mut byte_pos = 0usize;
    for &ch in &chars {
        byte_offsets.push(byte_pos);
        byte_pos = byte_pos.saturating_add(ch.len_utf8());
    }
    byte_offsets.push(byte_pos);

    let mut out = String::with_capacity(stage.text.len());
    let mut preserved_hidden: Vec<HiddenParameter> = Vec::new();
    let mut diagnostics = DecodeDiagnostics::default();
    let mut has_unknown_parameter = false;
    let mut prefix = PrefixTracker::default();
    let mut hidden_idx = 0usize;
    let mut quote = None;
    let mut substitution_depth = 0usize;
    let mut after_param_dollar = false;
    let mut expanded_any = false;
    let mut idx = 0usize;

    while let Some(&ch) = chars.get(idx) {
        if !acc.charge(1) {
            break;
        }
        let cur_byte = byte_offsets.get(idx).copied().unwrap_or(byte_pos);
        while stage
            .hidden_parameters
            .get(hidden_idx)
            .is_some_and(|hidden| hidden.offset < cur_byte)
        {
            hidden_idx = hidden_idx.saturating_add(1);
        }
        let next = chars.get(idx.saturating_add(1)).copied();

        match quote {
            Some(Quote::Single) => {
                out.push(ch);
                if ch == '\'' {
                    quote = None;
                }
                idx = idx.saturating_add(1);
            }
            Some(Quote::Double) => {
                if chars.get(idx..idx.saturating_add(3)) == Some(&['$', '{', '}']) {
                    if let Some(entry) = stage
                        .hidden_parameters
                        .get(hidden_idx)
                        .filter(|entry| entry.offset == cur_byte)
                    {
                        preserved_hidden.push(HiddenParameter {
                            offset: out.len(),
                            raw: entry.raw.clone(),
                        });
                        hidden_idx = hidden_idx.saturating_add(1);
                        out.push_str("${}");
                        idx = idx.saturating_add(3);
                        continue;
                    }
                }
                match (ch, next) {
                    ('\\', Some(escaped)) => {
                        out.push(ch);
                        out.push(escaped);
                        idx = idx.saturating_add(2);
                    }
                    ('"', _) => {
                        out.push(ch);
                        quote = None;
                        idx = idx.saturating_add(1);
                    }
                    _ => {
                        out.push(ch);
                        idx = idx.saturating_add(1);
                    }
                }
            }
            None => match (ch, next) {
                ('\\', Some(escaped)) => {
                    prefix.note_quote_or_escape(cur_byte);
                    if after_param_dollar && escaped == '$' {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    out.push(ch);
                    out.push(escaped);
                    idx = idx.saturating_add(2);
                }
                ('\'', Some('\'')) => {
                    prefix.note_quote_or_escape(cur_byte);
                    out.push_str("''");
                    idx = idx.saturating_add(2);
                }
                ('\'', _) => {
                    prefix.note_quote_or_escape(cur_byte);
                    if after_param_dollar && next == Some('$') {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    quote = Some(Quote::Single);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('"', Some('"')) => {
                    prefix.note_quote_or_escape(cur_byte);
                    out.push_str("\"\"");
                    idx = idx.saturating_add(2);
                }
                ('"', _) => {
                    prefix.note_quote_or_escape(cur_byte);
                    let starts_dollar = next == Some('$')
                        || (next == Some('\\') && chars.get(idx.saturating_add(2)) == Some(&'$'));
                    if after_param_dollar && starts_dollar {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    quote = Some(Quote::Double);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('$', Some('$')) => {
                    prefix.begin_word(cur_byte);
                    if after_param_dollar {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    out.push_str("$$");
                    idx = idx.saturating_add(2);
                }
                ('$', Some('\'')) => {
                    prefix.note_quote_or_escape(cur_byte);
                    let after = chars.get(idx.saturating_add(2)..).unwrap_or_default();
                    let (_, consumed) = split_ansi_quote(after);
                    if !acc.charge(consumed) {
                        break;
                    }
                    let end_idx = idx.saturating_add(2).saturating_add(consumed);
                    let end_byte = byte_offsets.get(end_idx).copied().unwrap_or(byte_pos);
                    let ansi_raw = stage.text.get(cur_byte..end_byte).unwrap_or_default();
                    if after_param_dollar && decoded_dollar_edges(ansi_raw, acc).0 {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    out.push_str(ansi_raw);
                    idx = end_idx;
                }
                ('$', Some('"')) => {
                    prefix.note_quote_or_escape(cur_byte);
                    let after_open = chars.get(idx.saturating_add(2)).copied();
                    if after_open == Some('"') {
                        out.push_str("$\"\"");
                        idx = idx.saturating_add(3);
                        continue;
                    }
                    let starts_dollar = after_open == Some('$')
                        || (after_open == Some('\\')
                            && chars.get(idx.saturating_add(3)) == Some(&'$'));
                    if after_param_dollar && starts_dollar {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    quote = Some(Quote::Double);
                    out.push_str("$\"");
                    idx = idx.saturating_add(2);
                }
                ('$', Some('{')) => {
                    prefix.begin_word(cur_byte);
                    let is_collapsed =
                        chars.get(idx..idx.saturating_add(3)) == Some(&['$', '{', '}']);
                    let hidden = is_collapsed
                        .then(|| {
                            stage
                                .hidden_parameters
                                .get(hidden_idx)
                                .filter(|entry| entry.offset == cur_byte)
                        })
                        .flatten();
                    if let Some(entry) = hidden {
                        hidden_idx = hidden_idx.saturating_add(1);
                        let inner = entry
                            .raw
                            .strip_prefix("${")
                            .and_then(|rest| rest.strip_suffix('}'))
                            .unwrap_or(&entry.raw);
                        if prefix.in_bare_assignment() {
                            if after_param_dollar {
                                out.push_str("\\ ");
                                after_param_dollar = false;
                            }
                            preserved_hidden.push(HiddenParameter {
                                offset: out.len(),
                                raw: entry.raw.clone(),
                            });
                            out.push_str("${}");
                        } else {
                            match classify_split_action(
                                inner,
                                mode,
                                &mut has_unknown_parameter,
                                acc,
                            ) {
                                SplitAction::Expand(word) => {
                                    expanded_any = true;
                                    let mut sink = SanitizeSink {
                                        out: &mut out,
                                        hidden: &mut preserved_hidden,
                                        diagnostics: &mut diagnostics,
                                        has_unknown_parameter: &mut has_unknown_parameter,
                                        acc,
                                    };
                                    splice_expanded_word(
                                        word,
                                        SanitizeOptions {
                                            escape_blanks: prefix.in_redirect_target(),
                                            mode,
                                            depth: 0,
                                        },
                                        &mut after_param_dollar,
                                        &mut sink,
                                    );
                                }
                                SplitAction::Elide => {
                                    expanded_any |= mode != ParameterSplitMode::SetVariables;
                                }
                                SplitAction::Placeholder => {
                                    after_param_dollar = false;
                                    out.push('0');
                                }
                                SplitAction::Keep => {
                                    if after_param_dollar {
                                        out.push_str("\\ ");
                                        after_param_dollar = false;
                                    }
                                    preserved_hidden.push(HiddenParameter {
                                        offset: out.len(),
                                        raw: entry.raw.clone(),
                                    });
                                    out.push_str("${}");
                                }
                            }
                        }
                        idx = idx.saturating_add(3);
                        continue;
                    }
                    match find_matching_brace(&chars, idx.saturating_add(2), acc) {
                        BraceMatch::LimitReached => break,
                        BraceMatch::Found(close) => {
                            let inner_start = byte_offsets
                                .get(idx.saturating_add(2))
                                .copied()
                                .unwrap_or(byte_pos);
                            let inner_end = byte_offsets.get(close).copied().unwrap_or(byte_pos);
                            let inner = stage.text.get(inner_start..inner_end).unwrap_or_default();
                            if !prefix.in_bare_assignment() {
                                match classify_split_action(
                                    inner,
                                    mode,
                                    &mut has_unknown_parameter,
                                    acc,
                                ) {
                                    SplitAction::Expand(word) => {
                                        expanded_any = true;
                                        let mut sink = SanitizeSink {
                                            out: &mut out,
                                            hidden: &mut preserved_hidden,
                                            diagnostics: &mut diagnostics,
                                            has_unknown_parameter: &mut has_unknown_parameter,
                                            acc,
                                        };
                                        splice_expanded_word(
                                            word,
                                            SanitizeOptions {
                                                escape_blanks: prefix.in_redirect_target(),
                                                mode,
                                                depth: 0,
                                            },
                                            &mut after_param_dollar,
                                            &mut sink,
                                        );
                                        idx = close.saturating_add(1);
                                        continue;
                                    }
                                    SplitAction::Elide => {
                                        expanded_any |= mode != ParameterSplitMode::SetVariables;
                                        idx = close.saturating_add(1);
                                        continue;
                                    }
                                    SplitAction::Placeholder => {
                                        after_param_dollar = false;
                                        out.push('0');
                                        idx = close.saturating_add(1);
                                        continue;
                                    }
                                    SplitAction::Keep => {}
                                }
                            }
                            if after_param_dollar {
                                out.push_str("\\ ");
                                after_param_dollar = false;
                            }
                            let end_byte = byte_offsets
                                .get(close.saturating_add(1))
                                .copied()
                                .unwrap_or(byte_pos);
                            if let Some(raw_param) = stage.text.get(cur_byte..end_byte) {
                                out.push_str(raw_param);
                            }
                            idx = close.saturating_add(1);
                        }
                        BraceMatch::Unclosed => {
                            if after_param_dollar {
                                out.push_str("\\ ");
                                after_param_dollar = false;
                            }
                            out.push(ch);
                            idx = idx.saturating_add(1);
                        }
                    }
                }
                (' ' | '\t' | '\n', _) => {
                    after_param_dollar = false;
                    prefix.finish_word(&stage.text, cur_byte);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('$' | '<' | '>', Some('(')) => {
                    if ch == '$' && after_param_dollar {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    prefix.begin_word(cur_byte);
                    substitution_depth = substitution_depth.saturating_add(1);
                    out.push(ch);
                    out.push('(');
                    idx = idx.saturating_add(2);
                }
                ('(', _) => {
                    after_param_dollar = false;
                    if substitution_depth > 0 {
                        substitution_depth = substitution_depth.saturating_add(1);
                    } else {
                        prefix.finish_word(&stage.text, cur_byte);
                        prefix.reset();
                    }
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                (')', _) => {
                    after_param_dollar = false;
                    if substitution_depth > 0 {
                        substitution_depth = substitution_depth.saturating_sub(1);
                    } else {
                        prefix.finish_word(&stage.text, cur_byte);
                        prefix.reset();
                    }
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                ('&', Some('>')) => {
                    after_param_dollar = false;
                    prefix.note_redirect(&stage.text, cur_byte);
                    let len = if chars.get(idx.saturating_add(2)) == Some(&'>') {
                        3
                    } else {
                        2
                    };
                    for &op_ch in chars.get(idx..idx.saturating_add(len)).unwrap_or_default() {
                        out.push(op_ch);
                    }
                    idx = idx.saturating_add(len);
                }
                ('<' | '>', _) => {
                    after_param_dollar = false;
                    prefix.note_redirect(&stage.text, cur_byte);
                    let len = match chars.get(idx..) {
                        Some(['<', '<', '<' | '-', ..]) => 3,
                        Some(['<', '<' | '&' | '>', ..] | ['>', '>' | '|' | '&', ..]) => 2,
                        _ => 1,
                    };
                    for &op_ch in chars.get(idx..idx.saturating_add(len)).unwrap_or_default() {
                        out.push(op_ch);
                    }
                    idx = idx.saturating_add(len);
                }
                ('=', _) => {
                    after_param_dollar = false;
                    prefix.note_equals(&stage.text, cur_byte);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
                _ => {
                    if ch == '$' && after_param_dollar {
                        out.push_str("\\ ");
                    }
                    after_param_dollar = false;
                    prefix.begin_word(cur_byte);
                    out.push(ch);
                    idx = idx.saturating_add(1);
                }
            },
        }
    }

    ExpandedParameterStage {
        stage: expanded_any.then_some(PipelineStage {
            text: out,
            hidden_parameters: preserved_hidden,
        }),
        diagnostics,
        has_unknown_parameter,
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
