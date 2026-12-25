//! Variable assignments, array-assignment subscripts (`a[…]=1`, `a[…]+=1`), compound array
//! literals (`a=( […]=1 )`), and subscript-evaluating builtin arguments (`[[`, `declare`, `printf`,
//! `read`, `let`, etc.), including collapsed `${…}` parameter expansions.

use std::ops::Range;

use crate::policy::{
    analysis::{analyze_expansions, analyze_quoted_commands, analyze_recursive},
    launcher::{is_variable_name, split_assignment, split_assignment_with_eq},
    risk::{AMBIGUOUS_ANSI_ESCAPE, AnalysisAccumulator, ShellRisk, TOO_LONG},
    structure_scan::{HiddenParameter, PayloadSource},
    tokenizer::{
        BridgedBuilder, DecodeDiagnostics, ParameterDecodeMode, ParameterDecodeResult,
        ParenOperator, ShellToken, decode_parameter_expansion, decode_parameter_with_mode,
        decode_raw_word, expand_unquoted_parameter_words_with_pids,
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

/// Reconstructed candidate forms of a token slice across literal, RHS-word, unset-variable,
/// emptyable-elided, fully-elided, and emptyable-bridged parameter resolution modes.
struct ReconstructedCandidates {
    full: String,
    rhs: String,
    unset: String,
    elide_emptyable: String,
    elided: String,
    bridged: String,
    extra_bridged: Vec<String>,
    diagnostics: DecodeDiagnostics,
}

impl ReconstructedCandidates {
    fn iter(&self) -> impl Iterator<Item = &str> {
        [
            self.full.as_str(),
            self.rhs.as_str(),
            self.unset.as_str(),
            self.elide_emptyable.as_str(),
            self.elided.as_str(),
            self.bridged.as_str(),
        ]
        .into_iter()
        .chain(self.extra_bridged.iter().map(String::as_str))
    }
}

fn collect_subrange_pids(
    pid_offsets: &[usize],
    range_start: usize,
    range_end: usize,
    dest_base: usize,
    dest: &mut Vec<usize>,
) {
    for &offset in pid_offsets {
        if offset >= range_start && offset.saturating_add(1) < range_end {
            dest.push(dest_base.saturating_add(offset.saturating_sub(range_start)));
        }
    }
}

/// Token text in which the collapsed `${…}` expansions are replaced by their decoded words. A space
/// separates two `$` that meet at the boundary of an expansion, so that they do not read as `$$`.
#[derive(Default)]
struct SplicedSlice {
    text: String,
    pid_offsets: Vec<usize>,
    after_param_dollar: bool,
}

impl SplicedSlice {
    /// Append `range` of `slice` with the offsets of the `$$` in it.
    fn push_slice(&mut self, slice: &str, range: Range<usize>, pid_offsets: &[usize]) {
        let Some(chunk) = slice.get(range.clone()).filter(|chunk| !chunk.is_empty()) else {
            return;
        };

        if self.after_param_dollar && self.text.ends_with('$') && chunk.starts_with('$') {
            self.text.push(' ');
        }
        collect_subrange_pids(
            pid_offsets,
            range.start,
            range.end,
            self.text.len(),
            &mut self.pid_offsets,
        );
        self.text.push_str(chunk);
    }

    /// Append the decoded word of an expansion.
    fn push_parameter(&mut self, word: &str) {
        if self.text.ends_with('$') && word.starts_with('$') {
            self.text.push(' ');
        }
        self.text.push_str(word);
        self.after_param_dollar = self.text.ends_with('$');
    }
}

fn splice_slice_in_mode(
    slice: &str,
    in_range: &[&HiddenParameter],
    pids_in_range: &[usize],
    start: usize,
    mode: ParameterDecodeMode,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    if in_range.is_empty() {
        return expand_unquoted_parameter_words_with_pids(slice, pids_in_range, mode, acc);
    }
    if mode == ParameterDecodeMode::BridgeEmptyable {
        return splice_slice_bridged(slice, in_range, pids_in_range, start, acc);
    }
    let mut spliced = SplicedSlice {
        text: String::with_capacity(slice.len()),
        ..SplicedSlice::default()
    };
    let mut diagnostics = DecodeDiagnostics::default();
    let mut cursor = 0usize;
    for hidden in in_range {
        let rel = hidden.offset.saturating_sub(start).min(slice.len());
        let decoded = decode_parameter_with_mode(&hidden.raw, mode, acc);
        diagnostics.merge(decoded.diagnostics);
        if rel >= cursor {
            spliced.push_slice(slice, cursor..rel, pids_in_range);
            cursor = if slice.get(rel..rel.saturating_add(3)) == Some("${}") {
                rel.saturating_add(3)
            } else {
                rel
            };
        }
        spliced.push_parameter(&decoded.text);
    }
    spliced.push_slice(slice, cursor..slice.len(), pids_in_range);
    if mode == ParameterDecodeMode::Literal {
        return ParameterDecodeResult::literal(spliced.text, diagnostics);
    }
    let mut expanded =
        expand_unquoted_parameter_words_with_pids(&spliced.text, &spliced.pid_offsets, mode, acc);
    expanded.diagnostics.merge(diagnostics);
    expanded
}

/// Reconstruct `slice` in [`ParameterDecodeMode::BridgeEmptyable`] mode while carrying bridged
/// substitution state across interleaved uncollapsed prefixes and collapsed [`HiddenParameter`]s.
fn splice_slice_bridged(
    slice: &str,
    in_range: &[&HiddenParameter],
    pids_in_range: &[usize],
    start: usize,
    acc: &mut AnalysisAccumulator,
) -> ParameterDecodeResult {
    let mut builder = BridgedBuilder::with_capacity(slice.len());
    let mut cursor = 0usize;
    let mut chunk_pids = Vec::new();
    for hidden in in_range {
        let rel = hidden.offset.saturating_sub(start).min(slice.len());
        if rel >= cursor {
            if let Some(prefix) = slice.get(cursor..rel) {
                chunk_pids.clear();
                collect_subrange_pids(pids_in_range, cursor, rel, 0, &mut chunk_pids);
                builder.push_unquoted_chunk(prefix, &chunk_pids, acc);
            }
            cursor = if slice.get(rel..rel.saturating_add(3)) == Some("${}") {
                rel.saturating_add(3)
            } else {
                rel
            };
        }
        builder.push_hidden_parameter(&hidden.raw, acc);
    }
    if let Some(tail) = slice.get(cursor..) {
        chunk_pids.clear();
        collect_subrange_pids(pids_in_range, cursor, slice.len(), 0, &mut chunk_pids);
        builder.push_unquoted_chunk(tail, &chunk_pids, acc);
    }
    builder.finish(acc)
}

/// Reconstruct byte range `start..end` of `shell_token.text` across literal, RHS-word,
/// unset-variable, emptyable-elided, fully-elided, and emptyable-bridged parameter modes.
fn reconstruct_token_slice(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
    acc: &mut AnalysisAccumulator,
) -> ReconstructedCandidates {
    let slice = shell_token.text.get(start..end).unwrap_or_default();
    let in_range: Vec<&HiddenParameter> = shell_token
        .hidden_parameters
        .iter()
        .filter(|hidden| hidden.offset >= start && hidden.offset < end)
        .collect();
    let mut pids_in_range = Vec::new();
    collect_subrange_pids(
        &shell_token.pid_dollar_offsets,
        start,
        end,
        0,
        &mut pids_in_range,
    );
    let full = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::Literal,
        acc,
    );
    let rhs = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::RhsWords,
        acc,
    );
    let unset = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::UnsetVariables,
        acc,
    );
    let elide_emptyable = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::ElideEmptyable,
        acc,
    );
    let elided = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::ElideAll,
        acc,
    );
    let bridged = splice_slice_in_mode(
        slice,
        &in_range,
        &pids_in_range,
        start,
        ParameterDecodeMode::BridgeEmptyable,
        acc,
    );
    let mut diagnostics = full.diagnostics;
    diagnostics.merge(rhs.diagnostics);
    diagnostics.merge(unset.diagnostics);
    diagnostics.merge(elide_emptyable.diagnostics);
    diagnostics.merge(elided.diagnostics);
    diagnostics.merge(bridged.diagnostics);
    ReconstructedCandidates {
        full: full.text,
        rhs: rhs.text,
        unset: unset.text,
        elide_emptyable: elide_emptyable.text,
        elided: elided.text,
        bridged: bridged.text,
        extra_bridged: bridged.extra_candidates,
        diagnostics,
    }
}

/// The forms of a word whose substitutions the shell can run.
fn texts_with_command(
    base: &str,
    candidates: &ReconstructedCandidates,
    has_command: fn(&str) -> bool,
) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();
    for candidate in std::iter::once(base).chain(candidates.iter()) {
        if !texts.iter().any(|text| text == candidate) && has_command(candidate) {
            texts.push(candidate.to_owned());
        }
    }
    texts
}

/// The texts with substitutions that a raw array-assignment subscript (from `name[index]=value`) or
/// arithmetic expression body (from `$((x))`, `((x))`, `${a[x]}` or `${a:x}`) captured by
/// `structure_scan` can become, decoding quotes and resolving nested parameter boundaries across
/// literal, RHS, unset, emptyable-elided, fully-elided, and emptyable-bridged candidates.
pub(in crate::policy) fn raw_subscript_texts(
    raw_subscript: &str,
    acc: &mut AnalysisAccumulator,
) -> Vec<String> {
    let full = decode_raw_word(raw_subscript, ParameterDecodeMode::Literal, 0, acc);
    let rhs = decode_raw_word(raw_subscript, ParameterDecodeMode::RhsWords, 0, acc);
    let unset = decode_raw_word(raw_subscript, ParameterDecodeMode::UnsetVariables, 0, acc);
    let elide_emptyable =
        decode_raw_word(raw_subscript, ParameterDecodeMode::ElideEmptyable, 0, acc);
    let elided = decode_raw_word(raw_subscript, ParameterDecodeMode::ElideAll, 0, acc);
    let bridged = decode_raw_word(raw_subscript, ParameterDecodeMode::BridgeEmptyable, 0, acc);
    let mut diagnostics = full.diagnostics;
    diagnostics.merge(rhs.diagnostics);
    diagnostics.merge(unset.diagnostics);
    diagnostics.merge(elide_emptyable.diagnostics);
    diagnostics.merge(elided.diagnostics);
    diagnostics.merge(bridged.diagnostics);
    if diagnostics.has_ambiguous_ansi {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if diagnostics.hit_depth_limit {
        acc.reach_limit(TOO_LONG);
    }
    let mut texts: Vec<String> = Vec::new();
    for candidate in [
        full.text.as_str(),
        rhs.text.as_str(),
        unset.text.as_str(),
        elide_emptyable.text.as_str(),
        elided.text.as_str(),
        bridged.text.as_str(),
    ]
    .into_iter()
    .chain(bridged.extra_candidates.iter().map(String::as_str))
    {
        let has_command = if candidate == raw_subscript {
            has_non_arithmetic_quoted_command(candidate)
        } else {
            has_quoted_command(candidate)
        };
        if has_command && !texts.iter().any(|text| text == candidate) {
            texts.push(candidate.to_owned());
        }
    }
    texts
}

/// Inspect a byte slice `start..end` of `shell_token` standing in an arithmetic subscript or
/// output-redirection target.
pub(super) fn inspect_subscript_slice(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    for text in subscript_slice_texts(shell_token, start, end, acc) {
        analyze_expansions(&text, depth + 1, acc);
    }
}

/// The texts with substitutions that a byte slice `start..end` of `shell_token` can become. The
/// collapsed parameter expansions are spliced back into place, so that substitutions split across
/// their boundaries are reconstructed.
pub(in crate::policy) fn subscript_slice_texts(
    shell_token: &ShellToken,
    start: usize,
    end: usize,
    acc: &mut AnalysisAccumulator,
) -> Vec<String> {
    let slice = shell_token.text.get(start..end).unwrap_or_default();
    let candidates = reconstruct_token_slice(shell_token, start, end, acc);
    if candidates.diagnostics.has_ambiguous_ansi {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if candidates.diagnostics.hit_depth_limit {
        acc.reach_limit(TOO_LONG);
    }
    texts_with_command(slice, &candidates, has_quoted_command)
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
    let candidates = reconstruct_token_slice(shell_token, start, end, acc);
    if candidates.diagnostics.has_ambiguous_ansi {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if candidates.diagnostics.hit_depth_limit {
        acc.reach_limit(TOO_LONG);
    }
    let mut seen: Vec<&str> = Vec::with_capacity(8);
    for candidate in std::iter::once(slice).chain(candidates.iter()) {
        if seen.contains(&candidate) {
            continue;
        }
        seen.push(candidate);
        if let Some(var_name) = name {
            inspect_assignment(var_name, candidate, depth, acc);
        } else if has_quoted_command(candidate) {
            analyze_quoted_commands(candidate, depth + 1, acc);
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

/// Inspect the `name=value` words between `env` and the program that it runs.
pub(super) fn inspect_env_assignments(
    words: &[ShellToken],
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    for word in words {
        if let Some((name, value)) = split_assignment(&word.text) {
            inspect_assignment_token(word, name, value, depth, acc);
        }
    }
}

/// Inspect the assignments among the arguments of `declare` and similar builtins, including array
/// literals.
pub(super) fn inspect_declared_assignments(
    args: &[ShellToken],
    depth: usize,
    acc: &mut AnalysisAccumulator,
) {
    for (idx, arg) in args.iter().enumerate() {
        let Some((name, value)) = split_assignment(&arg.text) else {
            continue;
        };
        inspect_assignment_token(arg, name, value, depth, acc);

        let opens_array = args
            .get(idx.saturating_add(1))
            .is_some_and(|next| next.paren == ParenOperator::ArrayOpen);
        if value.is_empty() && opens_array {
            let elements = args.get(idx.saturating_add(2)..).unwrap_or_default();
            inspect_array_elements(elements, depth, acc);
        }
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

/// The texts with substitutions in a token passed to a subscript-evaluating construct (`[[`,
/// `declare`, `printf`, `read`, `let`, `unset`, etc.), from both direct quoted substitutions and
/// collapsed parameter expansions anywhere inside brackets (including after `=` or split across an
/// expansion).
pub(in crate::policy) fn subscript_token_texts(
    shell_token: &ShellToken,
    acc: &mut AnalysisAccumulator,
) -> Vec<String> {
    if shell_token.hidden_parameters.is_empty() && !shell_token.text.contains(['[', '$', '`']) {
        return Vec::new();
    }
    let mut texts = Vec::new();
    let candidates = reconstruct_token_slice(shell_token, 0, shell_token.text.len(), acc);
    let mut flagged_ambiguous = false;
    for hidden in &shell_token.hidden_parameters {
        let in_brackets = offset_in_brackets(&shell_token.text, hidden.offset);
        let (decoded, hidden_ambiguous) = decode_parameter_expansion(&hidden.raw, acc);
        if hidden_ambiguous && (in_brackets || decoded.contains('[')) {
            acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
            flagged_ambiguous = true;
        }
        if in_brackets && has_quoted_command(&decoded) {
            texts.push(decoded);
        }
    }
    if candidates.diagnostics.has_ambiguous_ansi
        && !flagged_ambiguous
        && candidates.iter().any(|text| text.contains('['))
    {
        acc.reach_limit(AMBIGUOUS_ANSI_ESCAPE);
    }
    if candidates.diagnostics.hit_depth_limit {
        acc.reach_limit(TOO_LONG);
    }
    texts.extend(texts_with_command(
        &shell_token.text,
        &candidates,
        has_command_in_brackets,
    ));
    texts
}

/// Byte offset of the value if `=` or `+=` stands at `operator_start`.
fn assignment_value_start(text: &str, operator_start: usize) -> Option<usize> {
    let rest = text.get(operator_start..).unwrap_or_default();
    if rest.starts_with('=') {
        return Some(operator_start.saturating_add(1));
    }

    rest.starts_with("+=")
        .then(|| operator_start.saturating_add(2))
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
                let Some(value_start) = assignment_value_start(text, end) else {
                    continue;
                };
                if depth == 0 {
                    return Some((end, value_start));
                }
                fallback = Some((end, value_start));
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

/// Find where a subscript with `depth` open brackets closes in `text` with a `=` or `+=` behind it,
/// as `(subscript_end_exclusive, value_start)` byte offsets. Updates `depth` for the next token.
fn close_subscript_assignment(text: &str, depth: &mut usize) -> Option<(usize, usize)> {
    for (offset, ch) in text.char_indices() {
        match ch {
            '[' => *depth = depth.saturating_add(1),
            ']' => {
                *depth = depth.saturating_sub(1);
                let sub_end = offset.saturating_add(1);
                let value_start = assignment_value_start(text, sub_end);
                if let (0, Some(val_start)) = (*depth, value_start) {
                    return Some((sub_end, val_start));
                }
            }
            _ => {}
        }
    }
    None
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
        if let Some((sub_end, val_start)) = close_subscript_assignment(&token.text, &mut depth) {
            return Some(MultiTokenSubscript {
                start_idx,
                end_idx,
                sub_end,
                val_start,
            });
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

/// Whether `text` contains a non-empty, non-arithmetic `$(…)` (not `$((…))`) or `` `…` ``
/// substitution. Used when a candidate is unchanged from the raw scanned arithmetic slice so deeply
/// nested benign `$(( $((…)) ))` does not needlessly re-recurse.
fn has_non_arithmetic_quoted_command(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        match byte {
            b'$' if bytes.get(idx.saturating_add(1)) == Some(&b'(') => {
                if matches!(bytes.get(idx.saturating_add(2)), Some(&b')' | &b'(')) {
                    idx = idx.saturating_add(3);
                    continue;
                }
                return true;
            }
            b'`' => {
                if bytes.get(idx.saturating_add(1)) == Some(&b'`') {
                    idx = idx.saturating_add(2);
                    continue;
                }
                return true;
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
