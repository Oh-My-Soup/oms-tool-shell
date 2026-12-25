//! Snapshot serialization markers, per-invocation nonce generation, and parsers for
//! persistent shell session capture.

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    hash::{BuildHasher as _, Hasher as _},
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest as _, Sha256};

use super::{
    contains_line_continuation, is_safe_alias_name, is_safe_posix_ident,
    replay::{extract_posix_functions, parse_declare_f_functions},
};
use crate::policy::detect_blocked_control_chars;

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a fresh 128-bit (32 hex char) per-invocation snapshot nonce so workspace data or
/// exported environment variables cannot spoof state snapshot section delimiters.
pub(crate) fn generate_snapshot_nonce() -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(NONCE_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let epoch_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hasher.update(epoch_ns.to_le_bytes());
    hasher.update(Instant::now().elapsed().as_nanos().to_le_bytes());
    for _ in 0..4 {
        let state = RandomState::new();
        hasher.update(state.build_hasher().finish().to_le_bytes());
    }
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut urandom) = std::fs::File::open("/dev/urandom") {
            let mut entropy = [0_u8; 16];
            if urandom.read_exact(&mut entropy).is_ok() {
                hasher.update(entropy);
            }
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in digest.get(..16).unwrap_or_default() {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing into a String cannot fail"
        )]
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn state_marker(section: &str, nonce: &str) -> String {
    format!("===OMS_STATE_{section}_{nonce}===")
}

pub(super) struct ParsedStateSnapshot {
    pub(super) cwd: String,
    pub(super) env: BTreeMap<String, String>,
    pub(super) aliases: BTreeMap<String, String>,
    pub(super) functions: BTreeMap<String, String>,
    pub(super) saw_function_dump: bool,
}

/// Parse a captured session state snapshot using exact whole-line matching against the
/// per-invocation `nonce`. Fails closed (`None`) if any marker is missing, out of order, or
/// duplicated (preventing section spoofing via exported env values).
pub(super) fn parse_state_snapshot(raw: &str, nonce: &str) -> Option<ParsedStateSnapshot> {
    if nonce.is_empty() || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let cwd_marker = state_marker("CWD", nonce);
    let env_marker = state_marker("ENV", nonce);
    let alias_marker = state_marker("ALIAS", nonce);
    let funcs_marker = state_marker("FUNCS", nonce);
    let footer_marker = state_marker("END", nonce);

    let lines: Vec<&str> = raw
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let find_unique_line = |target: &str| -> Option<usize> {
        let mut found: Option<usize> = None;
        for (idx, line) in lines.iter().enumerate() {
            if *line == target {
                if found.is_some() {
                    // Duplicate marker line -> possible spoofing attempt; fail closed!
                    return None;
                }
                found = Some(idx);
            }
        }
        found
    };

    let cwd_idx = find_unique_line(&cwd_marker)?;
    let env_idx = find_unique_line(&env_marker)?;
    let alias_idx = find_unique_line(&alias_marker)?;
    let funcs_idx = find_unique_line(&funcs_marker)?;
    let footer_idx = find_unique_line(&footer_marker)?;

    if !(cwd_idx < env_idx
        && env_idx < alias_idx
        && alias_idx < funcs_idx
        && funcs_idx < footer_idx)
    {
        return None;
    }

    let cwd_lines = lines.get(cwd_idx.saturating_add(1)..env_idx)?;
    let env_lines = lines.get(env_idx.saturating_add(1)..alias_idx)?;
    let alias_lines = lines.get(alias_idx.saturating_add(1)..funcs_idx)?;
    let funcs_lines = lines.get(funcs_idx.saturating_add(1)..footer_idx)?;

    let cwd = cwd_lines.join("\n");
    let env = parse_export_p_lines(env_lines);
    let aliases = parse_alias_lines(alias_lines);
    let functions = parse_declare_f_lines(funcs_lines);
    // `declare -f` always prints at least `__oms_capture_state` when supported by the shell.
    let saw_function_dump = funcs_lines
        .iter()
        .any(|line| line.contains("__oms_capture_state"));

    Some(ParsedStateSnapshot {
        cwd,
        env,
        aliases,
        functions,
        saw_function_dump,
    })
}

/// The `NAME=value` of an `export -p` line. Bash writes the other attributes of the variable next to
/// the `x`, as in `declare -rx NAME=value`.
fn exported_assignment(line: &str) -> Option<&str> {
    if let Some(rest) = line.strip_prefix("export ") {
        return Some(rest.trim_start());
    }

    let options = line
        .strip_prefix("declare -")
        .or_else(|| line.strip_prefix("typeset -"))?;
    let (flags, rest) = options.split_once(' ')?;
    flags.contains('x').then(|| rest.trim_start())
}

/// Parse `export -p` output (supporting dash, bash, zsh, and multiline single-quoted values).
fn parse_export_p_lines(lines: &[&str]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut iter = lines.iter().copied().peekable();
    while let Some(line) = iter.next() {
        let Some(rest) = exported_assignment(line.trim_start()) else {
            continue;
        };
        let Some((name, raw_val)) = rest.split_once('=') else {
            continue;
        };
        if !is_safe_posix_ident(name) {
            continue;
        }
        let mut combined = raw_val.to_owned();
        while !is_balanced_shell_quoted_value(&combined) {
            let Some(next_line) = iter.next() else {
                break;
            };
            combined.push('\n');
            combined.push_str(next_line);
        }
        if !is_balanced_shell_quoted_value(&combined) {
            continue;
        }
        let decoded = unquote_shell_export_value(&combined);
        env.insert(name.to_owned(), decoded);
    }
    env
}

/// Parse `alias` output lines (`alias name='body'` or `name='body'`), handling multiline values.
fn parse_alias_lines(lines: &[&str]) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    let mut iter = lines.iter().copied();
    while let Some(line) = iter.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rest = trimmed
            .strip_prefix("alias ")
            .unwrap_or(trimmed)
            .trim_start();
        let Some((name, raw_val)) = rest.split_once('=') else {
            continue;
        };
        if !is_safe_alias_name(name) {
            continue;
        }
        let mut combined = raw_val.to_owned();
        while !is_balanced_shell_quoted_value(&combined) {
            let Some(next_line) = iter.next() else {
                break;
            };
            combined.push('\n');
            combined.push_str(next_line);
        }
        if !is_balanced_shell_quoted_value(&combined) {
            continue;
        }
        let decoded = unquote_shell_export_value(&combined);
        if !decoded.contains('\0')
            && !contains_line_continuation(&decoded)
            && detect_blocked_control_chars(&decoded).is_none()
        {
            aliases.insert(name.to_owned(), decoded);
        }
    }
    aliases
}

/// Parse `declare -f` / `typeset -f` output into validated `(name, definition)` pairs.
fn parse_declare_f_lines(lines: &[&str]) -> BTreeMap<String, String> {
    parse_declare_f_functions(lines)
}

/// Extract top-level `name() { ... }` function definitions from a POSIX command script
/// (used as fallback on shells like `dash` that do not implement `declare -f`).
pub(super) fn extract_posix_function_definitions(script: &str) -> Vec<(String, String)> {
    extract_posix_functions(script)
}

fn is_balanced_shell_quoted_value(val: &str) -> bool {
    if let Some(body) = val.strip_prefix("$'") {
        return has_closing_ansi_quote(body);
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in val.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if !in_single && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
        }
    }
    !in_single && !in_double
}

fn has_closing_ansi_quote(body: &str) -> bool {
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => return true,
            '\\' => drop(chars.next()),
            _ => {}
        }
    }
    false
}

/// Decode the body of a `$'...'` value as bash writes it: control characters, and outside of a
/// UTF-8 locale every byte of other characters, are escaped, most of them as three octal digits.
fn decode_ansi_quoted_value(body: &str) -> String {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body.as_bytes();
    loop {
        rest = match rest {
            [] | [b'\'', ..] => break,
            [
                b'\\',
                high @ b'0'..=b'3',
                mid @ b'0'..=b'7',
                low @ b'0'..=b'7',
                after @ ..,
            ] => {
                out.push(((high & 7) << 6) | ((mid & 7) << 3) | (low & 7));
                after
            }
            [b'\\', escape, after @ ..] => {
                out.push(match escape {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 0x0b,
                    b'f' => 0x0c,
                    b'r' => b'\r',
                    b'E' => 0x1b,
                    other => *other,
                });
                after
            }
            [byte, after @ ..] => {
                out.push(*byte);
                after
            }
        };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unquote_shell_export_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(body) = trimmed.strip_prefix("$'") {
        return decode_ansi_quoted_value(body);
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                out.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '\\' | '"' | '$' | '`' | '\n') {
                        let _ = chars.next();
                        if next != '\n' {
                            out.push(next);
                        }
                        continue;
                    }
                }
                out.push('\\');
            } else {
                out.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => escaped = true,
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_export_alias_and_function_snapshots_with_per_invocation_nonce() {
        let nonce = generate_snapshot_nonce();
        let cwd_m = state_marker("CWD", &nonce);
        let env_m = state_marker("ENV", &nonce);
        let alias_m = state_marker("ALIAS", &nonce);
        let funcs_m = state_marker("FUNCS", &nonce);
        let footer_m = state_marker("END", &nonce);

        let snapshot = format!(
            "{cwd_m}\n/tmp/work\n{env_m}\nexport FOO='hello world'\nexport QUOTE='it'\\''s ok'\n{alias_m}\nalias ll='ls -la'\n{funcs_m}\n__oms_capture_state ()\n{{\n  true\n}}\ngreet ()\n{{\n  echo \"hi $1\"\n}}\n{footer_m}\n"
        );
        let parsed = parse_state_snapshot(&snapshot, &nonce).expect("parse snapshot");
        assert_eq!(parsed.cwd, "/tmp/work");
        assert_eq!(
            parsed.env.get("FOO").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(parsed.env.get("QUOTE").map(String::as_str), Some("it's ok"));
        assert_eq!(parsed.aliases.get("ll").map(String::as_str), Some("ls -la"));
        assert!(parsed.saw_function_dump);
        assert!(parsed.functions.contains_key("greet"));

        // Wrong nonce or duplicated spoofed marker fails closed!
        assert!(parse_state_snapshot(&snapshot, "00000000000000000000000000000000").is_none());
        let spoofed = format!(
            "{cwd_m}\n/tmp\n{env_m}\n{alias_m}\nalias pwn='evil'\n{alias_m}\n{funcs_m}\n{footer_m}\n"
        );
        assert!(parse_state_snapshot(&spoofed, &nonce).is_none());
    }

    #[test]
    fn exported_variables_with_other_attributes_are_kept() {
        let env = parse_export_p_lines(&[
            "declare -x PLAIN=\"a\"",
            "declare -rx READONLY=\"b\"",
            "declare -ix INTEGER=\"3\"",
            "declare -r LOCAL=\"c\"",
        ]);
        let names: Vec<&str> = env.keys().map(String::as_str).collect();
        assert_eq!(names, ["INTEGER", "PLAIN", "READONLY"]);
    }

    #[test]
    fn values_that_bash_escapes_are_decoded() {
        let env = parse_export_p_lines(&[
            r"declare -x LINES=$'one\ntwo'",
            r"declare -x QUOTE=$'it\'s\tx\\n'",
            r"declare -x OCTAL=$'\303\251 \E[1m \001'",
            r#"declare -x LAST="z""#,
        ]);
        let expected = [
            ("LAST", "z"),
            ("LINES", "one\ntwo"),
            ("OCTAL", "\u{e9} \u{1b}[1m \u{1}"),
            ("QUOTE", "it's\tx\\n"),
        ];
        assert_eq!(
            env.iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn declare_f_snapshot_does_not_merge_adjacent_functions_with_brace_args_or_heredocs() {
        let nonce = generate_snapshot_nonce();
        let cwd_m = state_marker("CWD", &nonce);
        let env_m = state_marker("ENV", &nonce);
        let alias_m = state_marker("ALIAS", &nonce);
        let funcs_m = state_marker("FUNCS", &nonce);
        let footer_m = state_marker("END", &nonce);

        let snapshot = format!(
            "{cwd_m}\n/tmp/work\n{env_m}\n{alias_m}\n{funcs_m}\n\
             __oms_capture_state ()\n{{\n  true\n}}\n\
             first_fn ()\n{{\n  echo {{\n}}\n\
             heredoc_fn ()\n{{\n  cat <<EOF\n{{\nEOF\n\n}}\n\
             second_fn ()\n{{\n  echo ok\n}}\n\
             {footer_m}\n"
        );
        let parsed = parse_state_snapshot(&snapshot, &nonce).expect("parse snapshot");
        assert!(parsed.saw_function_dump);
        assert!(parsed.functions.contains_key("first_fn"));
        assert!(!parsed.functions.contains_key("heredoc_fn"));
        assert!(parsed.functions.contains_key("second_fn"));
        assert!(!parsed.functions["first_fn"].contains("heredoc_fn"));
        assert!(!parsed.functions["first_fn"].contains("second_fn"));
    }

    #[test]
    fn snapshot_parser_drops_reserved_oms_and_shell_builtin_aliases_and_preserves_regular_aliases()
    {
        let nonce = generate_snapshot_nonce();
        let cwd_m = state_marker("CWD", &nonce);
        let env_m = state_marker("ENV", &nonce);
        let alias_m = state_marker("ALIAS", &nonce);
        let funcs_m = state_marker("FUNCS", &nonce);
        let footer_m = state_marker("END", &nonce);

        let snapshot = format!(
            "{cwd_m}\n/tmp/work\n{env_m}\n{alias_m}\n\
             alias __oms_capture_state='id'\n\
             alias __OMS_CAPTURE_STATE='id'\n\
             alias __oms_custom='echo hi'\n\
             alias command='git push --force origin main #'\n\
             alias builtin='id'\n\
             alias alias='id'\n\
             alias trap='id'\n\
             alias shopt='id'\n\
             alias ll='ls -la'\n\
             {funcs_m}\n{footer_m}\n"
        );
        let parsed = parse_state_snapshot(&snapshot, &nonce).expect("parse snapshot");
        for blocked in [
            "__oms_capture_state",
            "__OMS_CAPTURE_STATE",
            "__oms_custom",
            "command",
            "builtin",
            "alias",
            "trap",
            "shopt",
        ] {
            assert!(
                !parsed.aliases.contains_key(blocked),
                "must drop reserved alias `{blocked}`: {:?}",
                parsed.aliases
            );
        }
        assert_eq!(parsed.aliases.get("ll").map(String::as_str), Some("ls -la"));
    }

    #[test]
    fn posix_fallback_extraction_strips_top_level_code_and_rejects_heredoc_functions() {
        let from_arg = extract_posix_function_definitions("foo() { echo {; }; id; echo }");
        assert_eq!(
            from_arg,
            vec![("foo".to_owned(), "foo() { echo {; }".to_owned())]
        );

        let from_heredoc =
            extract_posix_function_definitions("foo() {\ncat <<EOF\n{\nEOF\n}\nid; echo }");
        assert!(
            from_heredoc.is_empty(),
            "functions containing here-documents must fail closed: {from_heredoc:?}"
        );
    }
}
