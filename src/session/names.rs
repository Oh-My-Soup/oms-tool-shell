//! Identifier validation and reserved POSIX/Bash shell-name classification for persistent shell
//! session state (`CS-34`).

/// POSIX special builtins, shell control/wrapper builtins, and POSIX/Bash reserved words that
/// must never be shadowed by persisted session aliases or persisted session functions.
const RESERVED_SHELL_NAMES: &[&str] = &[
    "!",
    ".",
    ":",
    "[",
    "[[",
    "]]",
    "alias",
    "bg",
    "bind",
    "break",
    "builtin",
    "caller",
    "case",
    "cd",
    "chdir",
    "command",
    "compgen",
    "complete",
    "compopt",
    "continue",
    "coproc",
    "declare",
    "dirs",
    "disown",
    "do",
    "done",
    "elif",
    "else",
    "enable",
    "env",
    "esac",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fc",
    "fg",
    "fi",
    "for",
    "function",
    "getopts",
    "hash",
    "help",
    "history",
    "if",
    "in",
    "jobs",
    "kill",
    "let",
    "local",
    "logout",
    "mapfile",
    "popd",
    "printf",
    "pushd",
    "pwd",
    "read",
    "readarray",
    "readonly",
    "return",
    "select",
    "set",
    "setopt",
    "shift",
    "shopt",
    "source",
    "suspend",
    "test",
    "then",
    "time",
    "times",
    "trap",
    "true",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "until",
    "wait",
    "while",
    "{",
    "}",
];

/// Returns `true` if `name` is a valid POSIX shell variable/function identifier.
pub fn is_safe_posix_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Returns `true` if `name` uses the reserved internal `__oms_` prefix (case-insensitive).
pub(crate) fn is_reserved_oms_name(name: &str) -> bool {
    name.get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("__oms_"))
}

/// Returns `true` if `name` is a POSIX/Bash shell builtin, special builtin, or reserved word
/// that must not be persisted as an alias or shell function (`CS-34`).
pub(crate) fn is_reserved_shell_name(name: &str) -> bool {
    RESERVED_SHELL_NAMES.binary_search(&name).is_ok()
}

/// Returns `true` if `name` is permitted as a persisted shell alias name.
pub(crate) fn is_safe_alias_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !is_reserved_oms_name(name)
        && !is_reserved_shell_name(name)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Returns `true` if `text` contains a backslash-newline continuation (`\<LF>` or `\<CRLF>`).
pub(crate) fn contains_line_continuation(text: &str) -> bool {
    text.contains("\\\n") || text.contains("\\\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_shell_names_table_is_strictly_sorted() {
        for pair in RESERVED_SHELL_NAMES.windows(2) {
            assert!(
                pair[0] < pair[1],
                "RESERVED_SHELL_NAMES must be strictly sorted for binary_search: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn rejects_all_posix_bash_builtins_reserved_words_and_oms_prefixes() {
        for blocked in [
            "command",
            "builtin",
            "alias",
            "unalias",
            "trap",
            "export",
            "unset",
            "eval",
            "exec",
            "set",
            "shopt",
            "local",
            "declare",
            "typeset",
            "readonly",
            "printf",
            "pwd",
            "cd",
            "exit",
            "return",
            "true",
            "false",
            "source",
            ".",
            "[",
            "test",
            "env",
            "if",
            "then",
            "else",
            "elif",
            "fi",
            "for",
            "while",
            "until",
            "do",
            "done",
            "case",
            "esac",
            "in",
            "function",
            "select",
            "time",
            "coproc",
            "!",
            "__oms_capture_state",
            "__OMS_CAPTURE_STATE",
            "__oms_state_file",
        ] {
            assert!(
                !is_safe_alias_name(blocked),
                "must reject reserved alias name `{blocked}`"
            );
            assert!(
                is_reserved_shell_name(blocked) || is_reserved_oms_name(blocked),
                "must classify `{blocked}` as reserved"
            );
        }

        for allowed in ["ll", "gp", "greet", "say_hi", "my-tool", "git.push"] {
            assert!(
                is_safe_alias_name(allowed),
                "must allow normal alias `{allowed}`"
            );
        }
        assert!(is_safe_posix_ident("greet_fn"));
        assert!(!is_reserved_shell_name("greet_fn"));
        assert!(!is_reserved_shell_name("echo"));
    }

    #[test]
    fn detects_lf_and_crlf_line_continuations() {
        assert!(contains_line_continuation("foo\\\nbar"));
        assert!(contains_line_continuation("foo\\\r\nbar"));
        assert!(!contains_line_continuation("foo\\bar\nbaz"));
        assert!(!contains_line_continuation("echo \\"));
    }
}
