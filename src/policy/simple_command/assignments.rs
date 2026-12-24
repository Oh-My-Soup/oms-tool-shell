//! Variable assignments, array-assignment subscripts (`a[…]=1`, `a[…]+=1`), compound array
//! literals (`a=( […]=1 )`), and subscript-evaluating builtin arguments (`[[`, `declare`, `printf`,
//! `read`, `let`, etc.), including collapsed `${…}` parameter expansions.

use crate::policy::{
    analysis::{analyze_expansions, analyze_quoted_commands, analyze_recursive},
    launcher::{is_variable_name, split_assignment_with_eq},
    risk::{AMBIGUOUS_ANSI_ESCAPE, AnalysisAccumulator, ShellRisk},
    structure_scan::{HiddenParameter, PayloadSource},
    tokenizer::{
        ShellToken, decode_parameter_expansion, decode_parameter_rhs, decode_raw_word,
        expand_unquoted_parameter_words,
    },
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

/// Reconstruct byte range `start..end` of `shell_token.text` by splicing each collapsed `${…}`
/// `HiddenParameter` in that range back in place of `${}`, returning `(full, rhs, has_ambiguous)`.
fn reconstruct_token_slice(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
) -> (String, String, bool) {
    let slice = shell_token.text.get(start..end).unwrap_or_default();
    let in_range: Vec<&HiddenParameter> = shell_token
        .hidden_parameters
        .iter()
        .filter(|hidden| hidden.offset >= start && hidden.offset < end)
        .collect();
    if in_range.is_empty() {
        let rhs = expand_unquoted_parameter_words(slice);
        return (slice.to_owned(), rhs, false);
    }

    let mut full = String::with_capacity(slice.len());
    let mut rhs_spliced = String::with_capacity(slice.len());
    let mut has_ambiguous = false;
    let mut cursor = 0usize;

    for hidden in in_range {
        let rel = hidden.offset.saturating_sub(start).min(slice.len());
        let (decoded_full, amb_full) = decode_parameter_expansion(&hidden.raw);
        let (decoded_rhs, amb_rhs) = decode_parameter_rhs(&hidden.raw);
        has_ambiguous |= amb_full || amb_rhs;
        if rel >= cursor {
            if let Some(prefix) = slice.get(cursor..rel) {
                full.push_str(prefix);
                rhs_spliced.push_str(prefix);
            }
            full.push_str(&decoded_full);
            rhs_spliced.push_str(&decoded_rhs);
            cursor = if slice.get(rel..rel.saturating_add(3)) == Some("${}") {
                rel.saturating_add(3)
            } else {
                rel
            };
        } else {
            full.push_str(&decoded_full);
            rhs_spliced.push_str(&decoded_rhs);
        }
    }
    if let Some(tail) = slice.get(cursor..) {
        full.push_str(tail);
        rhs_spliced.push_str(tail);
    }
    let rhs = expand_unquoted_parameter_words(&rhs_spliced);
    (full, rhs, has_ambiguous)
}

fn analyze_subscript_candidates(
    base: &str,
    full: &str,
    rhs: &str,
    require_brackets: bool,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let matches = if require_brackets {
        has_command_in_brackets
    } else {
        has_quoted_command
    };
    if matches(base) {
        analyze_expansions(base, depth + 1, acc);
    }
    if full != base && matches(full) {
        analyze_expansions(full, depth + 1, acc);
    }
    if rhs != base && rhs != full && matches(rhs) {
        analyze_expansions(rhs, depth + 1, acc);
    }
}

/// Inspect a raw bare array-assignment subscript (`[…]` from `name[…]=…` or `name[…]+=…`) captured
/// by `structure_scan` before quote removal and operator splitting, decoding both full quotes and
/// nested `${name<op>word}` parameter RHS words.
pub(in crate::policy) fn inspect_raw_array_subscript(
    raw_subscript: &str,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let (full, amb_full) = decode_raw_word(raw_subscript, false, 0);
    let (rhs, amb_rhs) = decode_raw_word(raw_subscript, true, 0);
    if amb_full || amb_rhs {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if has_quoted_command(&full) {
        analyze_expansions(&full, depth + 1, acc);
    }
    if rhs != full && has_quoted_command(&rhs) {
        analyze_expansions(&rhs, depth + 1, acc);
    }
}

/// Inspect a byte slice `start..end` of `shell_token` standing in an arithmetic subscript or
/// output-redirection target, splicing collapsed `${…}` parameter expansions back into place so
/// substitutions split across parameter boundaries are reconstructed.
pub(super) fn inspect_subscript_slice(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let slice = shell_token.text.get(start..end).unwrap_or_default();
    let (full, rhs, has_ambiguous) = reconstruct_token_slice(shell_token, start, end);
    if has_ambiguous {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    analyze_subscript_candidates(slice, &full, &rhs, false, depth, acc);
}

/// Inspect a byte slice `start..end` of `shell_token` standing in an assignment RHS, plain array
/// element, or here-string, splicing collapsed `${…}` parameter expansions back into place.
pub(super) fn inspect_value_slice(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
    name: Option<&str>,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let slice = shell_token.text.get(start..end).unwrap_or_default();
    let (full, rhs, has_ambiguous) = reconstruct_token_slice(shell_token, start, end);
    if has_ambiguous {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if let Some(var_name) = name {
        inspect_assignment(var_name, slice, depth, acc);
        if full != slice {
            inspect_assignment(var_name, &full, depth, acc);
        }
        if rhs != slice && rhs != full {
            inspect_assignment(var_name, &rhs, depth, acc);
        }
    } else {
        if has_quoted_command(slice) {
            analyze_quoted_commands(slice, depth + 1, acc);
        }
        if full != slice && has_quoted_command(&full) {
            analyze_quoted_commands(&full, depth + 1, acc);
        }
        if rhs != slice && rhs != full && has_quoted_command(&rhs) {
            analyze_quoted_commands(&rhs, depth + 1, acc);
        }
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
    if let Some((_, eq_pos, _)) = split_assignment_with_eq(&shell_token.text) {
        let lhs = shell_token.text.get(..eq_pos).unwrap_or_default();
        if lhs.contains('[') {
            inspect_subscript_slice(shell_token, 0, eq_pos, depth, acc);
        }
        inspect_value_slice(
            shell_token,
            eq_pos.saturating_add(1),
            shell_token.text.len(),
            Some(name),
            depth,
            acc,
        );
    } else {
        inspect_assignment(name, value, depth, acc);
    }
}

/// Whether byte `offset` lies inside any `[…]` bracket span in `text`.
fn offset_in_brackets(text: &str, offset: usize) -> bool {
    let Some(before) = text.get(..offset) else {
        return false;
    };
    let Some(after) = text.get(offset..) else {
        return false;
    };
    let mut depth = 0usize;
    for ch in before.chars() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth > 0 && after.contains(']')
}

/// Inspect a token passed to a subscript-evaluating construct (`[[`, `declare`, `printf`, `read`,
/// `let`, `unset`, etc.), checking both direct quoted substitutions and collapsed `${…}` parameter
/// expansions anywhere inside `[…]` brackets (including after `=` or split across `${…}`).
pub(super) fn inspect_subscript_token(
    shell_token: &ShellToken,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    let (full, rhs, has_ambiguous) =
        reconstruct_token_slice(shell_token, 0, shell_token.text.len());
    let mut flagged_ambiguous = false;
    for hidden in &shell_token.hidden_parameters {
        let in_brackets = offset_in_brackets(&shell_token.text, hidden.offset);
        let (decoded, hidden_ambiguous) = decode_parameter_expansion(&hidden.raw);
        if hidden_ambiguous && (in_brackets || decoded.contains('[')) {
            acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
            flagged_ambiguous = true;
        }
        if in_brackets && has_quoted_command(&decoded) {
            analyze_expansions(&decoded, depth + 1, acc);
        }
    }
    if has_ambiguous && !flagged_ambiguous && (rhs.contains('[') || full.contains('[')) {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    analyze_subscript_candidates(&shell_token.text, &full, &rhs, true, depth, acc);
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
        inspect_subscript_slice(tok, 0, tok.text.len(), depth, acc);
    }
    if let Some(end_token) = tokens.get(span.end_idx) {
        inspect_subscript_slice(end_token, 0, span.sub_end, depth, acc);
        inspect_value_slice(
            end_token,
            span.val_start,
            end_token.text.len(),
            name,
            depth,
            acc,
        );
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
    inspect_subscript_slice(token, 0, sub_end, depth, acc);
    inspect_value_slice(token, val_start, token.text.len(), name, depth, acc);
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
        inspect_value_slice(elem, 0, elem.text.len(), None, depth, acc);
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

/// Whether `text` contains a non-empty `$(…)` or `` `…` `` substitution inside `[…]` brackets (at
/// bracket depth > 0).
fn has_command_in_brackets(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b'[' => depth = depth.saturating_add(1),
            b']' => depth = depth.saturating_sub(1),
            b'$' if bytes.get(idx.saturating_add(1)) == Some(&b'(') => {
                if bytes.get(idx.saturating_add(2)) == Some(&b')') {
                    idx = idx.saturating_add(3);
                    continue;
                }
                if depth > 0 {
                    return true;
                }
            }
            b'`' => {
                if bytes.get(idx.saturating_add(1)) == Some(&b'`') {
                    idx = idx.saturating_add(2);
                    continue;
                }
                if depth > 0 {
                    return true;
                }
            }
            _ => {}
        }
        idx = idx.saturating_add(1);
    }
    false
}

/// Whether the text has a substitution that quotes protected from the shell. One that they did not
/// protect is empty here.
fn has_quoted_command(text: &str) -> bool {
    text.replace("$()", "").contains("$(") || text.replace("``", "").contains('`')
}
