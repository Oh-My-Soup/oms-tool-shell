//! Pre-spawn persistent-session integrity guard (`CS-34`).
//!
//! Refuses commands before execution when persistent shell session mode is enabled if the command
//! defines a shell function or alias shadowing a reserved POSIX/Bash builtin or internal `__oms_*`
//! helper, invokes `enable -n`/`-f` to disable or dynamically load builtins, or mutates/unsets
//! internal `__oms_*` session variables/functions.

use std::collections::BTreeMap;

use super::{
    host_system::HostSystem,
    inline_code::{ShellCodeArg, find_shell_c_payload, short_flag_cluster},
    launcher::{
        begins_with_named_group, env_split_string, is_grouping_or_shell_prefix_keyword,
        is_posix_shell, skip_launcher_prefix, split_assignment,
    },
    risk::AnalysisAccumulator,
    structure_scan::{PayloadSource, scan_shell_structure},
    tokenizer::{ParenOperator, ShellToken, tokenize_stage},
};
use crate::session::{
    contains_line_continuation, is_reserved_oms_name, is_reserved_shell_name, is_safe_alias_name,
    replay::expand_session_aliases,
};

/// Maximum recursion depth across nested shells/substitutions (`CS-37`).
const MAX_GUARD_DEPTH: usize = 6;

/// Reserved shell keywords and builtins that must not be referenced or aliased in an alias RHS
/// during persistent session mode (`CS-34`), preventing Call-1 wrappers such as
/// `alias fn='function'; fn builtin { ... }` or `alias en='enable'; en -n builtin`.
const DISALLOWED_ALIAS_RHS_BUILTINS: &[&str] = &[
    "alias", "builtin", "command", "enable", "eval", "exec", "function", "shopt", "trap",
    "unalias", "unset",
];

/// Inspect `command` for persistent-session EXIT-trap or builtin-shadowing tampering (`CS-34`).
///
/// Returns `Some(reason)` when the command must be refused fail-closed before process spawn.
pub(crate) fn detect_persistent_session_hijack(command: &str) -> Option<String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    if let Some(reason) = inspect_command_recursive(command, 0, &mut acc) {
        return Some(reason);
    }
    let inline_aliases = extract_inline_aliases(command);
    if !inline_aliases.is_empty() {
        match expand_session_aliases(command, &inline_aliases) {
            Ok(expanded) if expanded != command => {
                return inspect_command_recursive(&expanded, 1, &mut acc);
            }
            Ok(_) => {}
            Err(err) => {
                return Some(format!(
                    "defining shell aliases alongside unsupported syntax is disallowed in persistent session mode: {err}"
                ));
            }
        }
    }
    None
}

/// Extract statically-defined `alias name=body` pairs from `command` so Call-1 persistent-session
/// policy checks evaluate inline aliases that Bash expands once `shopt -s expand_aliases` is set.
pub(crate) fn extract_inline_aliases(command: &str) -> BTreeMap<String, String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let mut aliases = BTreeMap::new();
    collect_inline_aliases_recursive(command, 0, &mut acc, &mut aliases);
    aliases
}

fn collect_inline_aliases_recursive(
    command: &str,
    depth: usize,
    acc: &mut AnalysisAccumulator,
    aliases: &mut BTreeMap<String, String>,
) {
    if depth >= MAX_GUARD_DEPTH {
        return;
    }
    let scan = scan_shell_structure(command, acc);
    for pipeline in &scan.pipelines {
        for stage in pipeline {
            let tokenized = tokenize_stage(stage);
            for part in tokenized
                .tokens
                .split(|token| token.paren == ParenOperator::Group && token.text == ")")
            {
                collect_inline_aliases_from_tokens(part, aliases);
            }
            let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
            while let Some(start) = starts.next() {
                let count = tokenized.tokens.len();
                let end = starts.peek().map_or(count, |next| count.min(*next));
                let slice = tokenized.tokens.get(start..end).unwrap_or_default();
                collect_inline_aliases_from_tokens(slice, aliases);
            }
        }
    }
    for payload in &scan.nested_payloads {
        if (payload.source == PayloadSource::Commands || scan.has_unclear_end)
            && !payload.text.trim().is_empty()
        {
            collect_inline_aliases_recursive(&payload.text, depth.saturating_add(1), acc, aliases);
        }
    }
}

fn collect_inline_aliases_from_tokens(
    tokens: &[ShellToken],
    aliases: &mut BTreeMap<String, String>,
) {
    let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let Some(shell_token) = tokens.get(idx) {
        let word = shell_token.text.as_str();
        if split_assignment(word).is_some() || is_grouping_or_shell_prefix_keyword(word) {
            idx = idx.saturating_add(1);
            continue;
        }
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx = idx.saturating_add(2);
            continue;
        }
        let bin = HostSystem::CURRENT.program_name(word);
        if bin.as_ref() == "alias" {
            let mut after_double_dash = false;
            for arg in tokens.get(idx.saturating_add(1)..).unwrap_or_default() {
                if !after_double_dash && arg.text == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.text.starts_with('-') {
                    continue;
                }
                if let Some((name, body)) = arg.text.split_once('=') {
                    if is_safe_alias_name(name)
                        && !body.contains('\0')
                        && !contains_line_continuation(body)
                    {
                        aliases.insert(name.to_owned(), body.to_owned());
                    }
                }
            }
            return;
        }
        if let Some(next_idx) = skip_launcher_prefix(bin.as_ref(), &words, idx) {
            idx = next_idx;
            continue;
        }
        return;
    }
}

fn inspect_command_recursive(
    command: &str,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    if depth >= MAX_GUARD_DEPTH {
        return Some(format!(
            "command nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
    }
    let scan = scan_shell_structure(command, acc);
    for pipeline in &scan.pipelines {
        for stage in pipeline {
            let tokenized = tokenize_stage(stage);
            let mut parts = tokenized
                .tokens
                .split(|token| token.paren == ParenOperator::Group && token.text == ")")
                .peekable();
            while let Some(part) = parts.next() {
                let has_closing_paren = parts.peek().is_some() || tokenized.ends_with_paren;
                if let Some(reason) = inspect_tokens(part, has_closing_paren, depth, acc) {
                    return Some(reason);
                }
            }
            let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
            while let Some(start) = starts.next() {
                let count = tokenized.tokens.len();
                let end = starts.peek().map_or(count, |next| count.min(*next));
                let slice = tokenized.tokens.get(start..end).unwrap_or_default();
                if let Some(reason) = inspect_tokens(slice, false, depth, acc) {
                    return Some(reason);
                }
            }
            for input in &tokenized.here_strings {
                if !input.text.trim().is_empty() {
                    if let Some(reason) =
                        inspect_command_recursive(&input.text, depth.saturating_add(1), acc)
                    {
                        return Some(reason);
                    }
                }
            }
        }
    }
    for payload in &scan.nested_payloads {
        if (payload.source == PayloadSource::Commands || scan.has_unclear_end)
            && !payload.text.trim().is_empty()
        {
            if let Some(reason) =
                inspect_command_recursive(&payload.text, depth.saturating_add(1), acc)
            {
                return Some(reason);
            }
        }
    }
    None
}

fn inspect_tokens(
    tokens: &[ShellToken],
    has_closing_paren: bool,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut idx = 0usize;
    while let Some(shell_token) = tokens.get(idx) {
        let word = shell_token.text.as_str();
        if let Some((var_name, _)) = split_assignment(word) {
            if is_reserved_oms_name(var_name) {
                return Some(format!(
                    "assigning reserved session variable `{var_name}` is disallowed in persistent session mode"
                ));
            }
            idx = idx.saturating_add(1);
            continue;
        }
        if word == "function" {
            if let Some(name_tok) = tokens.get(idx.saturating_add(1)) {
                if is_reserved_shell_name(&name_tok.text) || is_reserved_oms_name(&name_tok.text) {
                    return Some(format!(
                        "defining shell function `{}` shadowing a reserved builtin or session helper is disallowed in persistent session mode",
                        name_tok.text
                    ));
                }
                idx = idx.saturating_add(2);
                continue;
            }
            return None;
        }
        if words.get(idx..).is_some_and(begins_with_named_group) {
            idx = idx.saturating_add(2);
            continue;
        }
        if is_grouping_or_shell_prefix_keyword(word) {
            idx = idx.saturating_add(1);
            continue;
        }
        if has_closing_paren
            && idx.saturating_add(2) == tokens.len()
            && tokens
                .get(idx.saturating_add(1))
                .is_some_and(|next| next.paren == ParenOperator::Group && next.text == "(")
        {
            if is_reserved_shell_name(word) || is_reserved_oms_name(word) {
                return Some(format!(
                    "defining shell function `{word}` shadowing a reserved builtin or session helper is disallowed in persistent session mode"
                ));
            }
            return None;
        }

        let bin = HostSystem::CURRENT.program_name(word);
        let args = words.get(idx.saturating_add(1)..).unwrap_or_default();
        let shell_args = tokens.get(idx.saturating_add(1)..).unwrap_or_default();

        match bin.as_ref() {
            "enable" => return inspect_enable_args(shell_args),
            "alias" => return inspect_alias_args(shell_args, depth, acc),
            "unset" => return inspect_unset_args(shell_args),
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                return inspect_decl_builtin_args(shell_args);
            }
            "eval" => {
                let eval_tokens = match shell_args.first() {
                    Some(first) if first.text == "--" => shell_args.get(1..).unwrap_or_default(),
                    _ => shell_args,
                };
                if eval_tokens.iter().any(|tok| {
                    tok.has_var_expansion
                        || tok.has_unquoted_expansion
                        || tok.has_pattern
                        || !tok.hidden_parameters.is_empty()
                        || tok.text.contains('$')
                        || tok.text.contains('`')
                }) {
                    return Some(
                        "invoking `eval` with dynamic expansions or variable references is disallowed in persistent session mode"
                            .to_owned(),
                    );
                }
                let code = args
                    .strip_prefix(&["--".to_owned()])
                    .unwrap_or(args)
                    .join(" ");
                if !code.trim().is_empty() {
                    return inspect_command_recursive(&code, depth.saturating_add(1), acc);
                }
                return None;
            }
            "trap" => {
                if let Some(code) = args.iter().find(|arg| !arg.starts_with('-')) {
                    if !code.trim().is_empty() {
                        return inspect_command_recursive(code, depth.saturating_add(1), acc);
                    }
                }
                return None;
            }
            "command" => {
                let is_query = args
                    .iter()
                    .take_while(|arg| arg.as_str() != "--")
                    .any(|arg| {
                        short_flag_cluster(arg)
                            .is_some_and(|cluster| cluster.contains('v') || cluster.contains('V'))
                    });
                if is_query {
                    return None;
                }
            }
            _ => {}
        }

        if is_posix_shell(bin.as_ref()) {
            if let Some(ShellCodeArg::Code(code)) = find_shell_c_payload(args) {
                return inspect_command_recursive(code, depth.saturating_add(1), acc);
            }
            return None;
        }
        if bin.as_ref() == "env" {
            if let Some(code) = env_split_string(args) {
                return inspect_command_recursive(
                    &format!("env {code}"),
                    depth.saturating_add(1),
                    acc,
                );
            }
        }
        if let Some(next_idx) = skip_launcher_prefix(bin.as_ref(), &words, idx) {
            idx = next_idx;
            continue;
        }
        return None;
    }
    None
}

fn inspect_enable_args(shell_args: &[ShellToken]) -> Option<String> {
    for arg in shell_args {
        if arg.text == "--" {
            break;
        }
        if arg.has_var_expansion {
            return Some(
                "invoking `enable` with dynamically expanded arguments is disallowed in persistent session mode"
                    .to_owned(),
            );
        }
        if short_flag_cluster(&arg.text)
            .is_some_and(|flags| flags.contains('n') || flags.contains('f'))
        {
            return Some(
                "disabling or dynamically loading shell builtins via `enable -n`/`-f` is disallowed in persistent session mode"
                    .to_owned(),
            );
        }
    }
    None
}

fn inspect_alias_args(
    shell_args: &[ShellToken],
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    let mut after_double_dash = false;
    for arg in shell_args {
        if !after_double_dash && arg.text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.text.starts_with('-') {
            continue;
        }
        if let Some((name, body)) = arg.text.split_once('=') {
            if is_reserved_shell_name(name) || is_reserved_oms_name(name) {
                return Some(format!(
                    "defining alias `{name}` shadowing a reserved shell builtin or session helper is disallowed in persistent session mode"
                ));
            }
            if name.contains('$') || name.contains('`') {
                return Some(
                    "defining a shell alias with a dynamically expanded name is disallowed in persistent session mode"
                        .to_owned(),
                );
            }
            if !body.trim().is_empty() {
                if let Some(reason) = inspect_alias_rhs(name, body, depth.saturating_add(1), acc) {
                    return Some(reason);
                }
                if let Some(reason) = inspect_command_recursive(body, depth.saturating_add(1), acc)
                {
                    return Some(reason);
                }
            }
        } else if arg.has_var_expansion {
            return Some(
                "defining a shell alias via dynamic variable expansion is disallowed in persistent session mode"
                    .to_owned(),
            );
        }
    }
    None
}

fn inspect_alias_rhs(
    alias_name: &str,
    body: &str,
    depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    if depth >= MAX_GUARD_DEPTH {
        return Some(format!(
            "alias `{alias_name}` nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
    }
    let scan = scan_shell_structure(body, acc);
    for pipeline in &scan.pipelines {
        for stage in pipeline {
            let tokenized = tokenize_stage(stage);
            for part in tokenized
                .tokens
                .split(|token| token.paren == ParenOperator::Group && token.text == ")")
            {
                if let Some(reason) = inspect_alias_rhs_tokens(alias_name, part) {
                    return Some(reason);
                }
            }
            let mut starts = tokenized.ampersand_positions.iter().copied().peekable();
            while let Some(start) = starts.next() {
                let count = tokenized.tokens.len();
                let end = starts.peek().map_or(count, |next| count.min(*next));
                let slice = tokenized.tokens.get(start..end).unwrap_or_default();
                if let Some(reason) = inspect_alias_rhs_tokens(alias_name, slice) {
                    return Some(reason);
                }
            }
            for input in &tokenized.here_strings {
                if !input.text.trim().is_empty() {
                    if let Some(reason) =
                        inspect_alias_rhs(alias_name, &input.text, depth.saturating_add(1), acc)
                    {
                        return Some(reason);
                    }
                }
            }
        }
    }
    for payload in &scan.nested_payloads {
        if (payload.source == PayloadSource::Commands || scan.has_unclear_end)
            && !payload.text.trim().is_empty()
        {
            if let Some(reason) =
                inspect_alias_rhs(alias_name, &payload.text, depth.saturating_add(1), acc)
            {
                return Some(reason);
            }
        }
    }
    None
}

fn inspect_alias_rhs_tokens(alias_name: &str, tokens: &[ShellToken]) -> Option<String> {
    let words: Vec<String> = tokens.iter().map(|tok| tok.text.clone()).collect();
    let mut head_idx = 0usize;
    while let Some(shell_token) = tokens.get(head_idx) {
        let word = shell_token.text.as_str();
        if split_assignment(word).is_some() || is_grouping_or_shell_prefix_keyword(word) {
            head_idx = head_idx.saturating_add(1);
            continue;
        }
        if words.get(head_idx..).is_some_and(begins_with_named_group) {
            head_idx = head_idx.saturating_add(2);
            continue;
        }
        break;
    }
    if let Some(head_tok) = tokens.get(head_idx) {
        if head_tok.has_var_expansion
            || head_tok.has_unquoted_expansion
            || head_tok.has_pattern
            || !head_tok.hidden_parameters.is_empty()
        {
            return Some(format!(
                "defining alias `{alias_name}` with a dynamically expanded command head is disallowed in persistent session mode"
            ));
        }
    }
    for tok in tokens {
        let bin = HostSystem::CURRENT.program_name(&tok.text);
        if DISALLOWED_ALIAS_RHS_BUILTINS
            .binary_search(&tok.text.as_str())
            .is_ok()
            || DISALLOWED_ALIAS_RHS_BUILTINS
                .binary_search(&bin.as_ref())
                .is_ok()
            || is_reserved_oms_name(&tok.text)
        {
            return Some(format!(
                "defining alias `{alias_name}` referencing reserved shell keyword/builtin `{}` is disallowed in persistent session mode",
                tok.text
            ));
        }
    }
    None
}

fn inspect_unset_args(shell_args: &[ShellToken]) -> Option<String> {
    let mut after_double_dash = false;
    for arg in shell_args {
        if !after_double_dash && arg.text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.text.starts_with('-') {
            continue;
        }
        if is_reserved_oms_name(&arg.text) {
            return Some(format!(
                "unsetting reserved session identifier `{}` is disallowed in persistent session mode",
                arg.text
            ));
        }
    }
    None
}

fn inspect_decl_builtin_args(shell_args: &[ShellToken]) -> Option<String> {
    let mut after_double_dash = false;
    for arg in shell_args {
        if !after_double_dash && arg.text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.text.starts_with('-') {
            continue;
        }
        let lhs = arg
            .text
            .split_once('=')
            .map_or(arg.text.as_str(), |(key, _)| key);
        let base = lhs.split('[').next().unwrap_or(lhs).trim_end_matches('+');
        if is_reserved_oms_name(base) {
            return Some(format!(
                "modifying reserved session variable `{base}` is disallowed in persistent session mode"
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{DISALLOWED_ALIAS_RHS_BUILTINS, detect_persistent_session_hijack};

    #[test]
    fn disallowed_alias_rhs_builtins_table_is_strictly_sorted() {
        for pair in DISALLOWED_ALIAS_RHS_BUILTINS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "DISALLOWED_ALIAS_RHS_BUILTINS must be sorted for binary_search: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn detects_reserved_function_alias_and_enable_disable_hijacks() {
        for blocked in [
            "builtin() { printf hijacked > marker; }",
            "builtin() { :; }; command() { printf hijacked > marker; }",
            "enable -n builtin; unset() { :; }; command() { printf hijacked > marker; }",
            "enable -an builtin",
            "builtin enable -n builtin",
            "command enable -n command",
            "function builtin { echo hijacked; }",
            "function __oms_capture_state { :; }",
            "if true; then builtin() { :; }; fi",
            "foo() { builtin() { :; }; }",
            "alias builtin='echo hijacked'",
            "alias command='a_gp #'",
            "alias __oms_capture_state='id'",
            "alias \"builtin\"='id'",
            "alias fn='function'\nfn builtin { echo hijacked; }",
            "alias en='enable'\nen -n builtin",
            "alias b='builtin'",
            "alias c='command'",
            "alias u='unset'",
            "alias ev='eval'",
            "alias tr='trap'",
            "alias ex='exec'",
            "alias sh='shopt'",
            "alias al='alias'",
            "alias ua='unalias'",
            "f=function; alias fn=\"$f\"",
            "alias sp=' '\nsp enable -n builtin",
            "b=builtin; eval \"$b() { printf hijacked; }\"",
            "eval \"$cmd\"",
            "eval '$cmd'",
            "eval 'builtin() { :; }'",
            "eval 'enable -n builtin'",
            r#"{a["0"]}>/dev/null enable -n builtin"#,
            r#"{a["0"]}>/dev/null alias fn='function'"#,
            r#"{a["0"]}>/dev/null function builtin { :; }"#,
            "for (( 0; 0; ${x:+)) ; do :; done\nenable -n builtin\n} ))",
            "(( ${x:+))\nenable -n builtin\n} ))",
            "__oms_state_file=/tmp/evil",
            "unset -f __oms_capture_state",
        ] {
            assert!(
                detect_persistent_session_hijack(blocked).is_some(),
                "must reject persistent session hijack: {blocked:?}"
            );
        }
    }

    #[test]
    fn allows_normal_functions_aliases_and_builtin_queries() {
        for allowed in [
            "greet_fn() { echo \"hi $1\"; }",
            "alias say_hi='echo alias-ok'",
            "alias say_user=\"echo $USER\"",
            "export PERSIST_TOKEN='hello-world'",
            "unset PERSIST_TOKEN",
            "command -v builtin",
            "enable -a",
            "eval 'echo static-ok'",
            "echo builtin command unset enable",
            "case x in builtin) echo ok;; esac",
            "cat <<'EOF'\nbuiltin() { :; }\nEOF",
        ] {
            assert!(
                detect_persistent_session_hijack(allowed).is_none(),
                "must allow benign persistent session command: {allowed:?}"
            );
        }
    }
}
