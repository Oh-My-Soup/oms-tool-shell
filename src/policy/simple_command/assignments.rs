//! Variable assignments, array-assignment subscripts (`a[…]=1`, `a[…]+=1`), compound array
//! literals (`a=( […]=1 )`), and subscript-evaluating builtin arguments (`[[`, `declare`, `printf`,
//! `read`, `let`, etc.), including collapsed `${…}` parameter expansions.

use crate::policy::{
    analysis::{analyze_expansions, analyze_quoted_commands, analyze_recursive},
    launcher::{is_variable_name, split_assignment},
    risk::{AMBIGUOUS_ANSI_ESCAPE, AnalysisAccumulator, ShellRisk},
    structure_scan::{HiddenParameter, PayloadSource},
    tokenizer::{ShellToken, decode_parameter_expansion},
};

/// Variables that make another program load and run a file.
const CODE_LOADING_VARIABLES: &[&str] = &[
    "BASH_ENV",
    "DYLD_INSERT_LIBRARIES",
    "LD_AUDIT",
    "LD_PRELOAD",
];

/// Whether programs run the value of the variable as a command, as `git` does with `GIT_PAGER`.
fn holds_command(variable: &str) -> bool {
    [
        "ASKPASS", "COMMAND", "DIFF", "EDITOR", "PAGER", "SSH", "VISUAL",
    ]
    .iter()
    .any(|ending| variable.ends_with(ending))
}

fn inspect_assignment(name: &str, value: &str, depth: usize, acc: &mut AnalysisAccumulator) {
    if CODE_LOADING_VARIABLES.contains(&name) {
        acc.add_risk(
            ShellRisk::LauncherWrapper {
                wrapper: name.to_owned(),
            },
            format!("detected `{name}`, which makes programs run the code of a file"),
        );
    } else if holds_command(name) {
        analyze_recursive(value, PayloadSource::Input, depth + 1, acc);
    } else if has_quoted_command(value) {
        // The shell expands the value of `PS4`, and that of `x` in `$((x))`.
        analyze_quoted_commands(value, depth + 1, acc);
    }
}

/// Inspect a collapsed `${…}` parameter expansion that stands inside an arithmetic subscript or
/// output-redirection target, where quotes removed during word expansion still expose command
/// substitutions.
pub(super) fn inspect_subscript_hidden_parameter(
    hidden: &HiddenParameter,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let (decoded, has_ambiguous) = decode_parameter_expansion(&hidden.raw);
    if has_ambiguous {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if has_quoted_command(&decoded) {
        analyze_expansions(&decoded, depth + 1, acc);
    }
}

/// Inspect a collapsed `${…}` parameter expansion standing in the RHS value of an assignment or a
/// plain array element.
pub(super) fn inspect_value_hidden_parameter(
    name: Option<&str>,
    hidden: &HiddenParameter,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let (decoded, has_ambiguous) = decode_parameter_expansion(&hidden.raw);
    if has_ambiguous {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if name.is_some_and(holds_command) {
        analyze_recursive(&decoded, PayloadSource::Input, depth + 1, acc);
    } else if has_quoted_command(&decoded) {
        analyze_quoted_commands(&decoded, depth + 1, acc);
    }
}

/// Inspect an assignment token `name=value`, `name+=value`, `name[subscript]=value`, or
/// `name[subscript]+=value`, covering both the LHS array subscript and the RHS value along with
/// any collapsed `${…}` parameter expansions in either side.
pub(super) fn inspect_assignment_token(
    shell_token: &ShellToken,
    name: &str,
    value: &str,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    if let Some(eq_pos) = shell_token.text.find('=') {
        let lhs = shell_token.text.get(..eq_pos).unwrap_or_default();
        if lhs.contains('[') {
            if has_command_in_subscript(lhs) {
                analyze_expansions(lhs, depth + 1, acc);
            }
            for hidden in shell_token
                .hidden_parameters
                .iter()
                .filter(|hidden| hidden.offset < eq_pos)
            {
                inspect_subscript_hidden_parameter(hidden, depth, acc);
            }
        }
        for hidden in shell_token
            .hidden_parameters
            .iter()
            .filter(|hidden| hidden.offset > eq_pos)
        {
            inspect_value_hidden_parameter(Some(name), hidden, depth, acc);
        }
    }
    inspect_assignment(name, value, depth, acc);
}

/// Inspect a token passed to a subscript-evaluating construct (`[[`, `declare`, `printf`, `read`,
/// `let`, `unset`, etc.), checking both direct quoted substitutions and collapsed `${…}` parameter
/// expansions.
pub(super) fn inspect_subscript_token(
    shell_token: &ShellToken,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    if has_command_in_subscript(&shell_token.text) {
        analyze_expansions(&shell_token.text, depth + 1, acc);
    }
    let eq_pos = split_assignment(&shell_token.text).and_then(|_| shell_token.text.find('='));
    for hidden in &shell_token.hidden_parameters {
        let before = shell_token.text.get(..hidden.offset).unwrap_or_default();
        let after = shell_token.text.get(hidden.offset..).unwrap_or_default();
        let in_subscript = match eq_pos {
            Some(pos) => {
                hidden.offset < pos
                    && shell_token
                        .text
                        .get(..pos)
                        .is_some_and(|lhs| lhs.contains('['))
            }
            None => before.contains('[') && after.contains(']'),
        };
        let (decoded, has_ambiguous) = decode_parameter_expansion(&hidden.raw);
        if in_subscript {
            if has_ambiguous {
                acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
            }
            if has_quoted_command(&decoded) {
                analyze_expansions(&decoded, depth + 1, acc);
            }
        } else if has_command_in_subscript(&decoded) {
            if has_ambiguous {
                acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
            }
            analyze_expansions(&decoded, depth + 1, acc);
        }
    }
}

/// Split a `[subscript]=value` or `[subscript]+=value` prefix into
/// `(subscript_end_exclusive, value_start)` byte offsets.
fn split_bracket_assignment(text: &str) -> Option<(usize, usize)> {
    if !text.starts_with('[') {
        return None;
    }
    let mut depth = 0usize;
    let mut fallback = None;
    for (offset, ch) in text.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth.saturating_sub(1);
                let end = offset.saturating_add(1);
                let rest = text.get(end..).unwrap_or_default();
                let value_start = if rest.starts_with('=') {
                    Some(end.saturating_add(1))
                } else if rest.starts_with("+=") {
                    Some(end.saturating_add(2))
                } else {
                    None
                };
                if let Some(value_start) = value_start {
                    if depth == 0 {
                        return Some((end, value_start));
                    }
                    fallback = Some((end, value_start));
                }
            }
            _ => {}
        }
    }
    fallback
}

/// Token span of a bracket subscript assignment that crosses whitespace (`a[0 + x]=1` or
/// `[0 + x]=1`).
#[derive(Clone, Copy)]
struct MultiTokenSubscript {
    start_idx: usize,
    end_idx: usize,
    sub_end: usize,
    val_start: usize,
}

/// Find the closing token of a multi-token bracket subscript (`a[0 + x]=1` or `[0 + x]=1`) whose
/// opening token ends with an unclosed `[`.
fn find_multi_token_subscript(
    tokens: &[ShellToken],
    start_idx: usize,
    initial_slice: &str,
) -> Option<MultiTokenSubscript> {
    let mut depth = 0usize;
    for ch in initial_slice.chars() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    if depth == 0 {
        return None;
    }
    for (offset_idx, token) in tokens
        .get(start_idx.saturating_add(1)..)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let end_idx = start_idx.saturating_add(1).saturating_add(offset_idx);
        for (byte_offset, ch) in token.text.char_indices() {
            match ch {
                '[' => depth = depth.saturating_add(1),
                ']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let sub_end = byte_offset.saturating_add(1);
                        let rest = token.text.get(sub_end..).unwrap_or_default();
                        if rest.starts_with('=') {
                            return Some(MultiTokenSubscript {
                                start_idx,
                                end_idx,
                                sub_end,
                                val_start: sub_end.saturating_add(1),
                            });
                        }
                        if rest.starts_with("+=") {
                            return Some(MultiTokenSubscript {
                                start_idx,
                                end_idx,
                                sub_end,
                                val_start: sub_end.saturating_add(2),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Inspect a slice of tokens forming a subscripted assignment that spans spaces (`[0 + x]=1` or
/// `a[0 + x]=1`).
fn inspect_multi_token_subscript_span(
    tokens: &[ShellToken],
    span: MultiTokenSubscript,
    name: Option<&str>,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    for tok in tokens.get(span.start_idx..span.end_idx).unwrap_or_default() {
        if has_quoted_command(&tok.text) {
            analyze_expansions(&tok.text, depth + 1, acc);
        }
        for hidden in &tok.hidden_parameters {
            inspect_subscript_hidden_parameter(hidden, depth, acc);
        }
    }
    if let Some(end_token) = tokens.get(span.end_idx) {
        let lhs = end_token.text.get(..span.sub_end).unwrap_or_default();
        if has_quoted_command(lhs) {
            analyze_expansions(lhs, depth + 1, acc);
        }
        for hidden in end_token
            .hidden_parameters
            .iter()
            .filter(|hidden| hidden.offset < span.sub_end)
        {
            inspect_subscript_hidden_parameter(hidden, depth, acc);
        }
        let rhs = end_token.text.get(span.val_start..).unwrap_or_default();
        if let Some(var_name) = name {
            inspect_assignment(var_name, rhs, depth, acc);
        } else if has_quoted_command(rhs) {
            analyze_quoted_commands(rhs, depth + 1, acc);
        }
        for hidden in end_token
            .hidden_parameters
            .iter()
            .filter(|hidden| hidden.offset >= span.val_start)
        {
            inspect_value_hidden_parameter(name, hidden, depth, acc);
        }
    }
}

/// Inspect a single token already split into a subscript LHS (`..sub_end`) and value RHS
/// (`val_start..`).
fn inspect_split_subscript_token(
    token: &ShellToken,
    sub_end: usize,
    val_start: usize,
    name: Option<&str>,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let lhs = token.text.get(..sub_end).unwrap_or_default();
    if has_command_in_subscript(lhs) {
        analyze_expansions(lhs, depth + 1, acc);
    }
    for hidden in token
        .hidden_parameters
        .iter()
        .filter(|hidden| hidden.offset < sub_end)
    {
        inspect_subscript_hidden_parameter(hidden, depth, acc);
    }
    let rhs = token.text.get(val_start..).unwrap_or_default();
    if let Some(var_name) = name {
        inspect_assignment(var_name, rhs, depth, acc);
    } else if has_quoted_command(rhs) {
        analyze_quoted_commands(rhs, depth + 1, acc);
    }
    for hidden in token
        .hidden_parameters
        .iter()
        .filter(|hidden| hidden.offset >= val_start)
    {
        inspect_value_hidden_parameter(name, hidden, depth, acc);
    }
}

/// Inspect the elements of a compound array literal `name=( … )`, checking `[subscript]=value` and
/// `[subscript]+=value` elements (including those spanning spaces) as arithmetic subscripts.
pub(super) fn inspect_array_elements(
    elements: &[ShellToken],
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let mut elem_idx = 0usize;
    while let Some(elem) = elements.get(elem_idx) {
        if let Some((sub_end, val_start)) = split_bracket_assignment(&elem.text) {
            inspect_split_subscript_token(elem, sub_end, val_start, None, depth, acc);
            elem_idx = elem_idx.saturating_add(1);
            continue;
        }
        if elem.text.starts_with('[') {
            if let Some(span) = find_multi_token_subscript(elements, elem_idx, &elem.text) {
                inspect_multi_token_subscript_span(elements, span, None, depth, acc);
                elem_idx = span.end_idx.saturating_add(1);
                continue;
            }
        }
        if has_quoted_command(&elem.text) {
            analyze_quoted_commands(&elem.text, depth + 1, acc);
        }
        for hidden in &elem.hidden_parameters {
            inspect_value_hidden_parameter(None, hidden, depth, acc);
        }
        elem_idx = elem_idx.saturating_add(1);
    }
}

/// Try to parse an array assignment at `idx` that `split_assignment` missed because the subscript
/// contains `=` or spaces (such as `a['$(x=1; rm -rf /)']=1` or `a[0 + '$(rm -rf /)']=1`).
/// Returns the next token index after the assignment when matched.
pub(super) fn try_inspect_complex_array_assignment(
    shell_tokens: &[ShellToken],
    idx: usize,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<usize> {
    let shell_token = shell_tokens.get(idx)?;
    let (name, _) = shell_token.text.split_once('[')?;
    if !is_variable_name(name) {
        return None;
    }
    let bracket_offset = name.len();
    let bracket_slice = shell_token.text.get(bracket_offset..)?;
    if let Some((sub_end, val_start)) = split_bracket_assignment(bracket_slice) {
        inspect_split_subscript_token(
            shell_token,
            bracket_offset.saturating_add(sub_end),
            bracket_offset.saturating_add(val_start),
            Some(name),
            depth,
            acc,
        );
        return Some(idx.saturating_add(1));
    }
    let span = find_multi_token_subscript(shell_tokens, idx, bracket_slice)?;
    inspect_multi_token_subscript_span(shell_tokens, span, Some(name), depth, acc);
    Some(span.end_idx.saturating_add(1))
}

/// Whether the text has a `[` with a substitution behind it.
pub(super) fn has_command_in_subscript(text: &str) -> bool {
    text.split_once('[')
        .is_some_and(|(_, subscript)| has_quoted_command(subscript))
}

/// Whether the text has a substitution that quotes protected from the shell. One that they did not
/// protect is empty here.
pub(super) fn has_quoted_command(text: &str) -> bool {
    text.replace("$()", "").contains("$(") || text.replace("``", "").contains('`')
}
