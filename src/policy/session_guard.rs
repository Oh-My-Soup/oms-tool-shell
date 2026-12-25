//! Pre-spawn persistent-session integrity guard (`CS-34`).
//!
//! Refuses commands before execution when persistent shell session mode is enabled if the command
//! defines a shell function or alias shadowing a reserved POSIX/Bash builtin or internal `__oms_*`
//! helper, invokes `enable -n`/`-f` to disable or dynamically load builtins, or mutates/unsets
//! internal `__oms_*` session variables/functions.

use std::{collections::BTreeMap, ops::ControlFlow};

use super::{
    command_walk::{StageFilter, WalkOptions, WalkedCommand, walk_simple_commands},
    host_system::HostSystem,
    inline_code::short_flag_cluster,
    launcher::split_assignment,
    risk::AnalysisAccumulator,
    tokenizer::{ParenOperator, ShellToken},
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
/// Returns `Some(reason)` when the command must be refused fail-closed before process spawn. That
/// alone does not make it safe, see [`is_read_with_certainty`].
pub(crate) fn detect_persistent_session_hijack(command: &str) -> Option<String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    if let Some(reason) = inspect_command_with_budget(command, MAX_GUARD_DEPTH, &mut acc) {
        return Some(reason);
    }
    let inline_aliases = extract_inline_aliases(command);
    if !inline_aliases.is_empty() {
        match expand_session_aliases(command, &inline_aliases) {
            Ok(expanded) if expanded != command => {
                return inspect_command_with_budget(
                    &expanded,
                    MAX_GUARD_DEPTH.saturating_sub(1),
                    &mut acc,
                );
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

/// Whether the guards see all of `command`. If not, a part of it that some shell runs, for example
/// behind a quote that another shell ends later, could switch off the capture of the session.
pub(crate) fn is_read_with_certainty(command: &str) -> bool {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let options = WalkOptions {
        max_depth: MAX_GUARD_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: true,
        descend_alias_bodies: false,
        unwrap_launchers: true,
    };
    let outcome = walk_simple_commands(command, options, &mut acc, |_| ControlFlow::Continue(()));
    !outcome.is_incomplete
}

/// Extract statically-defined `alias name=body` pairs from `command` so Call-1 persistent-session
/// policy checks evaluate inline aliases that Bash expands once `shopt -s expand_aliases` is set.
pub(crate) fn extract_inline_aliases(command: &str) -> BTreeMap<String, String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let mut aliases = BTreeMap::new();
    let options = WalkOptions {
        max_depth: MAX_GUARD_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: false,
        descend_alias_bodies: false,
        unwrap_launchers: true,
    };

    let _ = walk_simple_commands(command, options, &mut acc, |cmd| {
        if cmd.program_name().as_deref() == Some("alias") {
            let mut after_double_dash = false;
            for arg in cmd.arg_tokens() {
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
        }
        ControlFlow::Continue(())
    });

    aliases
}

/// Texts that the shell parses once more when `eval` or a trap runs them. It expands aliases in
/// them at that time, so expanding the aliases of `command` alone does not find them.
pub(crate) fn evaluated_texts(command: &str) -> Vec<String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let mut texts = Vec::new();
    let options = WalkOptions {
        max_depth: MAX_GUARD_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: true,
        descend_alias_bodies: false,
        unwrap_launchers: true,
    };

    let _ = walk_simple_commands(command, options, &mut acc, |cmd| {
        let args = without_double_dash(cmd.arg_tokens());
        match cmd.program_name().as_deref() {
            Some("eval") => {
                let words: Vec<&str> = args.iter().map(|arg| arg.text.as_str()).collect();
                texts.push(words.join(" "));
            }
            Some("trap") => texts.extend(args.first().map(|action| action.text.clone())),
            _ => {}
        }
        ControlFlow::Continue(())
    });

    texts
}

/// Names of the functions that `command` removes with `unset -f`.
pub(crate) fn unset_function_names(command: &str) -> Vec<String> {
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
    let mut names = Vec::new();
    let options = WalkOptions {
        max_depth: MAX_GUARD_DEPTH,
        stage_filter: StageFilter::All,
        descend_wrappers: false,
        descend_alias_bodies: false,
        unwrap_launchers: true,
    };

    let _ = walk_simple_commands(command, options, &mut acc, |cmd| {
        if cmd.program_name().as_deref() != Some("unset") {
            return ControlFlow::Continue(());
        }

        if let Some((option, operands)) = cmd.arg_tokens().split_first() {
            if option.text == "-f" {
                names.extend(operands.iter().map(|name| name.text.clone()));
            }
        }
        ControlFlow::Continue(())
    });

    names
}

fn without_double_dash(args: &[ShellToken]) -> &[ShellToken] {
    match args {
        [first, rest @ ..] if first.text == "--" => rest,
        _ => args,
    }
}

fn inspect_command_with_budget(
    command: &str,
    max_depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    if max_depth == 0 {
        return Some(format!(
            "command nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
    }
    let mut rejected: Option<String> = None;
    let options = WalkOptions {
        max_depth,
        stage_filter: StageFilter::All,
        descend_wrappers: true,
        descend_alias_bodies: false,
        unwrap_launchers: true,
    };

    let outcome = walk_simple_commands(command, options, acc, |cmd| {
        if let Some(reason) = inspect_walked_command(&cmd, max_depth) {
            rejected = Some(reason);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });

    if let Some(reason) = rejected {
        return Some(reason);
    }
    if outcome.depth_exceeded {
        return Some(format!(
            "command nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
    }
    None
}

fn inspect_walked_command(cmd: &WalkedCommand<'_>, max_depth: usize) -> Option<String> {
    // 1. Inspect leading prefix tokens (assignments, `function <name>` headers).
    let prefix = cmd.prefix_tokens();
    let mut prefix_idx = 0usize;
    while let Some(tok) = prefix.get(prefix_idx) {
        if let Some((var_name, _)) = split_assignment(&tok.text) {
            if is_reserved_oms_name(var_name) {
                return Some(format!(
                    "assigning reserved session variable `{var_name}` is disallowed in persistent session mode"
                ));
            }
        }
        if tok.text == "function" {
            if let Some(name_tok) = prefix.get(prefix_idx.saturating_add(1)) {
                if is_reserved_shell_name(&name_tok.text) || is_reserved_oms_name(&name_tok.text) {
                    return Some(format!(
                        "defining shell function `{}` shadowing a reserved builtin or session helper is disallowed in persistent session mode",
                        name_tok.text
                    ));
                }
            }
        }
        prefix_idx = prefix_idx.saturating_add(1);
    }

    let cmd_tokens = cmd.command_tokens();
    let head = cmd_tokens.first()?;
    if head.text == "function" {
        if let Some(name_tok) = cmd_tokens.get(1) {
            if is_reserved_shell_name(&name_tok.text) || is_reserved_oms_name(&name_tok.text) {
                return Some(format!(
                    "defining shell function `{}` shadowing a reserved builtin or session helper is disallowed in persistent session mode",
                    name_tok.text
                ));
            }
        }
        return None;
    }

    // POSIX `name() { ... }` function definition header.
    if cmd.has_closing_paren
        && cmd_tokens.len() == 2
        && cmd_tokens
            .get(1)
            .is_some_and(|next| next.paren == ParenOperator::Group && next.text == "(")
    {
        if is_reserved_shell_name(&head.text) || is_reserved_oms_name(&head.text) {
            return Some(format!(
                "defining shell function `{}` shadowing a reserved builtin or session helper is disallowed in persistent session mode",
                head.text
            ));
        }
        return None;
    }

    let bin = cmd.program_name()?;
    let shell_args = cmd.arg_tokens();
    match bin.as_ref() {
        "enable" => inspect_enable_args(shell_args),
        "alias" => inspect_alias_args(shell_args, max_depth.saturating_sub(cmd.depth + 1)),
        "unset" => inspect_unset_args(shell_args),
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            inspect_decl_builtin_args(shell_args)
        }
        "eval" => {
            let eval_tokens = without_double_dash(shell_args);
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
            None
        }
        "trap" => inspect_trap_args(without_double_dash(shell_args)),
        "." | "source" => inspect_source_args(without_double_dash(shell_args)),
        _ => None,
    }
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

/// Refuse to ignore or reset the trap on exit, which saves the state of the session. A trap with
/// commands of its own is allowed, because scripts often clean up that way: the state of that call
/// is then not saved, as after `exec`.
fn inspect_trap_args(operands: &[ShellToken]) -> Option<String> {
    let (first, rest) = operands.split_first()?;
    let resets_all = rest.is_empty() || first.text.bytes().all(|byte| byte.is_ascii_digit());
    let conditions = match first.text.as_str() {
        "" | "-" => rest,
        _ if resets_all => operands,
        _ => return None,
    };

    conditions
        .iter()
        .any(|condition| is_exit_condition(&condition.text))
        .then(|| {
            "ignoring or resetting the EXIT trap is disallowed in persistent session mode"
                .to_owned()
        })
}

fn is_exit_condition(condition: &str) -> bool {
    let upper = condition.to_ascii_uppercase();
    matches!(upper.strip_prefix("SIG").unwrap_or(&upper), "EXIT" | "0")
}

/// Refuse to source the output of a command, which cannot be checked before it runs.
fn inspect_source_args(operands: &[ShellToken]) -> Option<String> {
    let file = operands.first()?;
    file.text.starts_with("<(").then(|| {
        "sourcing the output of a command is disallowed in persistent session mode".to_owned()
    })
}

fn inspect_alias_args(shell_args: &[ShellToken], remaining_depth: usize) -> Option<String> {
    let mut after_double_dash = false;
    let mut acc = AnalysisAccumulator::on_system(HostSystem::CURRENT);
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
                if let Some(reason) = inspect_alias_rhs(name, body, remaining_depth, &mut acc) {
                    return Some(reason);
                }
                if let Some(reason) = inspect_command_with_budget(body, remaining_depth, &mut acc) {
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
    remaining_depth: usize,
    acc: &mut AnalysisAccumulator,
) -> Option<String> {
    if remaining_depth == 0 {
        return Some(format!(
            "alias `{alias_name}` nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
    }
    let mut rejected: Option<String> = None;
    let options = WalkOptions {
        max_depth: remaining_depth,
        stage_filter: StageFilter::All,
        descend_wrappers: false,
        descend_alias_bodies: false,
        unwrap_launchers: false,
    };

    let outcome = walk_simple_commands(body, options, acc, |cmd| {
        if let Some(head_tok) = cmd.command_tokens().first() {
            if head_tok.has_var_expansion
                || head_tok.has_unquoted_expansion
                || head_tok.has_pattern
                || !head_tok.hidden_parameters.is_empty()
            {
                rejected = Some(format!(
                    "defining alias `{alias_name}` with a dynamically expanded command head is disallowed in persistent session mode"
                ));
                return ControlFlow::Break(());
            }
        }
        for tok in cmd.full_tokens {
            let bin = HostSystem::CURRENT.program_name(&tok.text);
            if DISALLOWED_ALIAS_RHS_BUILTINS
                .binary_search(&tok.text.as_str())
                .is_ok()
                || DISALLOWED_ALIAS_RHS_BUILTINS
                    .binary_search(&bin.as_ref())
                    .is_ok()
                || is_reserved_oms_name(&tok.text)
            {
                rejected = Some(format!(
                    "defining alias `{alias_name}` referencing reserved shell keyword/builtin `{}` is disallowed in persistent session mode",
                    tok.text
                ));
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    });

    if let Some(reason) = rejected {
        return Some(reason);
    }
    if outcome.depth_exceeded {
        return Some(format!(
            "alias `{alias_name}` nesting depth exceeded persistent session safety limit ({MAX_GUARD_DEPTH})"
        ));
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
    use super::{
        DISALLOWED_ALIAS_RHS_BUILTINS, detect_persistent_session_hijack, is_read_with_certainty,
    };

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
    fn refuses_to_switch_off_the_exit_trap_or_to_source_command_output() {
        for blocked in [
            "trap '' EXIT",
            "trap \"\" 0",
            "trap -- '' INT SIGEXIT",
            "trap - exit",
            "trap EXIT",
            "builtin trap '' EXIT",
            "source <(echo 'enable -n builtin')",
            ". <(echo 'enable -n builtin')",
            "source -- <(echo 'enable -n builtin')",
        ] {
            assert!(
                detect_persistent_session_hijack(blocked).is_some(),
                "must reject: {blocked:?}"
            );
        }
        for allowed in [
            "trap 'rm -f \"$tmp\"' EXIT",
            "trap -p EXIT",
            "trap '' INT TERM",
            "trap - INT",
            "source ./venv/bin/activate",
            "diff <(sort a) <(sort b)",
        ] {
            assert_eq!(
                detect_persistent_session_hijack(allowed),
                None,
                "must allow: {allowed:?}"
            );
        }
    }

    #[test]
    fn knows_what_a_shell_could_read_differently() {
        // For `dash` the here-document ends at `$EOF`, and it runs the next line.
        for unclear in [
            "cat <<$'EOF'\n'\n$EOF\ntrap - EXIT\n: <<EOF\n'\nEOF",
            "echo 'no end",
        ] {
            assert!(!is_read_with_certainty(unclear), "{unclear:?}");
        }
        for clear in ["echo $'it\\'s'", "cat <<'EOF'\nit's\nEOF"] {
            assert!(is_read_with_certainty(clear), "{clear:?}");
        }
        // Both readings are inspected.
        for blocked in [": $'\\'\ntrap - EXIT\n: '", "echo $'\\''; trap - EXIT # '"] {
            assert!(
                detect_persistent_session_hijack(blocked).is_some(),
                "must reject: {blocked:?}"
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
