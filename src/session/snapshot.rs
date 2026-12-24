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
    is_safe_alias_name, is_safe_posix_ident,
    replay::{ScanQuote, validate_function_definition},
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

    let cwd = cwd_lines.join("\n").trim().to_owned();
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

/// Parse `export -p` output (supporting dash, bash, zsh, and multiline single-quoted values).
fn parse_export_p_lines(lines: &[&str]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut iter = lines.iter().copied().peekable();
    while let Some(line) = iter.next() {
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
        if !decoded.contains('\0') && detect_blocked_control_chars(&decoded).is_none() {
            aliases.insert(name.to_owned(), decoded);
        }
    }
    aliases
}

/// Parse `declare -f` / `typeset -f` output into validated `(name, definition)` pairs.
fn parse_declare_f_lines(lines: &[&str]) -> BTreeMap<String, String> {
    let mut funcs = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_body = String::new();
    let mut brace_depth: usize = 0;

    for &line in lines {
        if current_name.is_none() {
            let trimmed = line.trim();
            if let Some(name) = parse_function_header_name(trimmed) {
                current_name = Some(name.to_owned());
                current_body.clear();
                current_body.push_str(line);
                current_body.push('\n');
                brace_depth = count_brace_delta(line, 0);
                if brace_depth == 0 && trimmed.contains('{') && trimmed.ends_with('}') {
                    if let Ok(valid) = validate_function_definition(name, &current_body) {
                        funcs.insert(name.to_owned(), valid);
                    }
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
                if let Ok(valid) = validate_function_definition(&name, &current_body) {
                    funcs.insert(name, valid);
                }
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
    let chars: Vec<char> = line.chars().collect();
    let mut quote = ScanQuote::None;
    let mut escaped = false;
    let mut prev_ws = true;
    let mut idx = 0usize;
    while let Some(&ch) = chars.get(idx) {
        if escaped {
            escaped = false;
            prev_ws = false;
            idx = idx.saturating_add(1);
            continue;
        }
        match quote {
            ScanQuote::Single => {
                if ch == '\'' {
                    quote = ScanQuote::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            ScanQuote::AnsiSingle => {
                if ch == '\\' {
                    idx = idx.saturating_add(2);
                    prev_ws = false;
                    continue;
                }
                if ch == '\'' {
                    quote = ScanQuote::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            ScanQuote::Double => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = ScanQuote::None;
                }
                prev_ws = false;
                idx = idx.saturating_add(1);
            }
            ScanQuote::None => {
                if ch == '\\' {
                    escaped = true;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '$' && chars.get(idx.saturating_add(1)) == Some(&'\'') {
                    quote = ScanQuote::AnsiSingle;
                    prev_ws = false;
                    idx = idx.saturating_add(2);
                    continue;
                }
                if ch == '\'' {
                    quote = ScanQuote::Single;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '"' {
                    quote = ScanQuote::Double;
                    prev_ws = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '#' && prev_ws {
                    break;
                }
                if ch == '{' {
                    depth = depth.saturating_add(1);
                } else if ch == '}' {
                    depth = depth.saturating_sub(1);
                }
                prev_ws = ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')' | '{');
                idx = idx.saturating_add(1);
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
        let mut quote = ScanQuote::None;
        let mut escaped = false;
        while let Some(&ch) = chars.get(idx) {
            idx = idx.saturating_add(1);
            if escaped {
                escaped = false;
                continue;
            }
            match quote {
                ScanQuote::Single => {
                    if ch == '\'' {
                        quote = ScanQuote::None;
                    }
                }
                ScanQuote::AnsiSingle => {
                    if ch == '\\' {
                        idx = idx.saturating_add(1);
                    } else if ch == '\'' {
                        quote = ScanQuote::None;
                    }
                }
                ScanQuote::Double => {
                    if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        quote = ScanQuote::None;
                    }
                }
                ScanQuote::None => {
                    if ch == '\\' {
                        escaped = true;
                    } else if ch == '$' && chars.get(idx) == Some(&'\'') {
                        quote = ScanQuote::AnsiSingle;
                        idx = idx.saturating_add(1);
                    } else if ch == '\'' {
                        quote = ScanQuote::Single;
                    } else if ch == '"' {
                        quote = ScanQuote::Double;
                    } else if ch == '{' {
                        depth = depth.saturating_add(1);
                    } else if ch == '}' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            let def: String =
                                chars.get(start..idx).unwrap_or_default().iter().collect();
                            if let Ok(valid) = validate_function_definition(&name, &def) {
                                found.push((name, valid));
                            }
                            break;
                        }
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
}
