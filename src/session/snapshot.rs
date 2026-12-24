//! Snapshot serialization markers and parsers for persistent shell session capture.

use std::collections::BTreeMap;

use super::{is_safe_alias_name, is_safe_posix_ident};

const STATE_MARKER_CWD: &str = "===OMS_STATE_CWD_7F3A===";
const STATE_MARKER_ENV: &str = "===OMS_STATE_ENV_7F3A===";
const STATE_MARKER_ALIAS: &str = "===OMS_STATE_ALIAS_7F3A===";
const STATE_MARKER_FUNCS: &str = "===OMS_STATE_FUNCS_7F3A===";
const STATE_MARKER_END: &str = "===OMS_STATE_END_7F3A===";

pub(super) struct ParsedStateSnapshot {
    pub(super) cwd: String,
    pub(super) env: BTreeMap<String, String>,
    pub(super) aliases: BTreeMap<String, String>,
    pub(super) functions: BTreeMap<String, String>,
    pub(super) saw_function_dump: bool,
}

pub(super) fn parse_state_snapshot(raw: &str) -> Option<ParsedStateSnapshot> {
    let (_, after_cwd) = raw.split_once(STATE_MARKER_CWD)?;
    let (cwd_block, after_env) = after_cwd.split_once(STATE_MARKER_ENV)?;
    let (env_block, after_alias) = after_env.split_once(STATE_MARKER_ALIAS)?;
    let (alias_block, after_funcs) = after_alias.split_once(STATE_MARKER_FUNCS)?;
    let (funcs_block, _) = after_funcs.rsplit_once(STATE_MARKER_END)?;

    let cwd = cwd_block.trim().to_owned();
    let env = parse_export_p_block(env_block);
    let aliases = parse_alias_block(alias_block);
    let functions = parse_declare_f_block(funcs_block);
    // `declare -f` always prints at least `__oms_capture_state` when supported by the shell.
    let saw_function_dump = funcs_block.contains("__oms_capture_state");

    Some(ParsedStateSnapshot {
        cwd,
        env,
        aliases,
        functions,
        saw_function_dump,
    })
}

/// Parse `export -p` output (supporting dash, bash, zsh, and multiline single-quoted values).
fn parse_export_p_block(block: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut lines = block.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        let rest = if let Some(after) = trimmed.strip_prefix("export ") {
            after.trim_start()
        } else if let Some(after) = trimmed.strip_prefix("declare -x ") {
            after.trim_start()
        } else if let Some(after) = trimmed.strip_prefix("typeset -x ") {
            after.trim_start()
        } else {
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
            let Some(next_line) = lines.next() else {
                break;
            };
            combined.push('\n');
            combined.push_str(next_line);
        }
        let decoded = unquote_shell_export_value(&combined);
        env.insert(name.to_owned(), decoded);
    }
    env
}

/// Parse `alias` output lines (`alias name='body'` or `name='body'`).
fn parse_alias_block(block: &str) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    for line in block.lines() {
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
        if is_safe_alias_name(name) {
            aliases.insert(name.to_owned(), unquote_shell_export_value(raw_val));
        }
    }
    aliases
}

/// Parse `declare -f` / `typeset -f` output into `(name, definition)` pairs.
fn parse_declare_f_block(block: &str) -> BTreeMap<String, String> {
    let mut funcs = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_body = String::new();
    let mut brace_depth: usize = 0;

    for line in block.lines() {
        if current_name.is_none() {
            let trimmed = line.trim();
            if let Some(name) = parse_function_header_name(trimmed) {
                current_name = Some(name.to_owned());
                current_body.clear();
                current_body.push_str(line);
                current_body.push('\n');
                brace_depth = count_brace_delta(line, 0);
                if brace_depth == 0 && trimmed.contains('{') && trimmed.ends_with('}') {
                    funcs.insert(name.to_owned(), current_body.clone());
                    current_name = None;
                }
            }
            continue;
        }
        current_body.push_str(line);
        current_body.push('\n');
        brace_depth = count_brace_delta(line, brace_depth);
        if brace_depth == 0 && line.trim() == "}" {
            if let Some(name) = current_name.take() {
                funcs.insert(name, current_body.clone());
            }
        }
    }
    funcs
}

fn parse_function_header_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("function ").unwrap_or(line).trim_start();
    let (name_part, after) = rest.split_once("()")?;
    let name = name_part.trim();
    if !is_safe_posix_ident(name) {
        return None;
    }
    let tail = after.trim();
    if tail.is_empty() || tail.starts_with('{') {
        Some(name)
    } else {
        None
    }
}

fn count_brace_delta(line: &str, mut depth: usize) -> usize {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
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
            continue;
        }
        if !in_single && !in_double {
            if ch == '{' {
                depth = depth.saturating_add(1);
            } else if ch == '}' {
                depth = depth.saturating_sub(1);
            }
        }
    }
    depth
}

/// Extract top-level `name() { ... }` function definitions from a POSIX command script
/// (used as fallback on shells like `dash` that do not implement `declare -f`).
pub(super) fn extract_posix_function_definitions(script: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let chars: Vec<char> = script.chars().collect();
    let len = chars.len();
    let mut idx = 0usize;

    while idx < len {
        while idx < len
            && chars
                .get(idx)
                .is_some_and(|ch| ch.is_whitespace() || *ch == ';')
        {
            idx = idx.saturating_add(1);
        }
        let start = idx;
        if chars
            .get(idx)
            .is_none_or(|ch| !(ch.is_ascii_alphabetic() || *ch == '_'))
        {
            while idx < len && chars.get(idx) != Some(&'\n') && chars.get(idx) != Some(&';') {
                idx = idx.saturating_add(1);
            }
            continue;
        }
        while idx < len
            && chars
                .get(idx)
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        {
            idx = idx.saturating_add(1);
        }
        let name: String = chars.get(start..idx).unwrap_or_default().iter().collect();
        while idx < len && chars.get(idx).is_some_and(|ch| matches!(*ch, ' ' | '\t')) {
            idx = idx.saturating_add(1);
        }
        if chars.get(idx..idx.saturating_add(2)) != Some(&['(', ')']) {
            while idx < len && chars.get(idx) != Some(&'\n') && chars.get(idx) != Some(&';') {
                idx = idx.saturating_add(1);
            }
            continue;
        }
        idx = idx.saturating_add(2);
        while idx < len && chars.get(idx).is_some_and(|ch| ch.is_whitespace()) {
            idx = idx.saturating_add(1);
        }
        if chars.get(idx) != Some(&'{') {
            continue;
        }
        let mut depth = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        while let Some(&ch) = chars.get(idx) {
            idx = idx.saturating_add(1);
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
                continue;
            }
            if !in_single && !in_double {
                if ch == '{' {
                    depth = depth.saturating_add(1);
                } else if ch == '}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let def: String =
                            chars.get(start..idx).unwrap_or_default().iter().collect();
                        found.push((name, def));
                        break;
                    }
                }
            }
        }
    }
    found
}

pub(super) fn extract_unset_function_names(script: &str) -> Vec<String> {
    let mut removed = Vec::new();
    for line in script.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "unset" && tokens.next() == Some("-f") {
                for name in tokens.by_ref() {
                    let clean = name.trim_end_matches(';');
                    if is_safe_posix_ident(clean) {
                        removed.push(clean.to_owned());
                    }
                    if name.ends_with(';') {
                        break;
                    }
                }
            }
        }
    }
    removed
}

fn is_balanced_shell_quoted_value(val: &str) -> bool {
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

fn unquote_shell_export_value(raw: &str) -> String {
    let trimmed = raw.trim();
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
    fn parses_export_alias_and_function_snapshots() {
        let snapshot = format!(
            "{STATE_MARKER_CWD}\n/tmp/work\n{STATE_MARKER_ENV}\nexport FOO='hello world'\nexport QUOTE='it'\\''s ok'\n{STATE_MARKER_ALIAS}\nalias ll='ls -la'\n{STATE_MARKER_FUNCS}\n__oms_capture_state ()\n{{\n  true\n}}\ngreet ()\n{{\n  echo \"hi $1\"\n}}\n{STATE_MARKER_END}\n"
        );
        let parsed = parse_state_snapshot(&snapshot).expect("parse snapshot");
        assert_eq!(parsed.cwd, "/tmp/work");
        assert_eq!(
            parsed.env.get("FOO").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(parsed.env.get("QUOTE").map(String::as_str), Some("it's ok"));
        assert_eq!(parsed.aliases.get("ll").map(String::as_str), Some("ls -la"));
        assert!(parsed.saw_function_dump);
        assert!(parsed.functions.contains_key("greet"));
    }
}
