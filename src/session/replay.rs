//! Function definition validation and command-head alias expansion for persistent shell
//! session replay policy checks.

use std::collections::{BTreeMap, BTreeSet};

use oms_sdk::SdkError;

use super::is_safe_posix_ident;
use crate::policy::detect_blocked_control_chars;

/// Maximum number of alias expansion passes during policy re-evaluation (`CS-37`).
const MAX_ALIAS_EXPANSION_PASSES: usize = 6;

/// Maximum expanded command length during alias policy re-evaluation (`CS-37`).
const MAX_EXPANDED_COMMAND_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanQuote {
    None,
    Single,
    AnsiSingle,
    Double,
}

/// Strictly validate that `definition` is a single POSIX shell function definition for `name`
/// with balanced quotes/braces, no blocked control characters, and no trailing commands or
/// redirections outside its closing `}`.
pub(crate) fn validate_function_definition(
    name: &str,
    definition: &str,
) -> Result<String, SdkError> {
    let (normalized, _) = parse_and_validate_function(name, definition)?;
    Ok(normalized)
}

/// Validate `definition` for `name` and return the inner body inside `{ ... }` for policy checks.
pub(crate) fn extract_function_body(name: &str, definition: &str) -> Result<String, SdkError> {
    let (_, body) = parse_and_validate_function(name, definition)?;
    Ok(body)
}

fn parse_and_validate_function(name: &str, definition: &str) -> Result<(String, String), SdkError> {
    if !is_safe_posix_ident(name) || name.starts_with("__oms_") {
        return Err(SdkError::InvalidArgument(format!(
            "invalid shell function name `{name}`"
        )));
    }
    if definition.contains('\0') {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain NUL bytes"
        )));
    }
    if let Some(desc) = detect_blocked_control_chars(definition) {
        return Err(SdkError::CapabilityDenied(format!(
            "shell function `{name}` contains blocked control characters: {desc}"
        )));
    }

    let trimmed = definition.trim();
    let (has_function_kw, after_kw) = if let Some(rest) = trimmed.strip_prefix("function") {
        if rest.starts_with([' ', '\t']) {
            (true, rest.trim_start_matches([' ', '\t']))
        } else {
            (false, trimmed)
        }
    } else {
        (false, trimmed)
    };

    let Some(after_name) = after_kw.strip_prefix(name) else {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` definition must declare function `{name}`"
        )));
    };
    if after_name
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` header name mismatch"
        )));
    }

    let after_name_ws = after_name.trim_start_matches([' ', '\t']);
    let after_parens = if let Some(rest) = after_name_ws.strip_prefix("()") {
        rest
    } else if has_function_kw {
        after_name_ws
    } else {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` definition must start with `{name}() {{ ... }}`"
        )));
    };

    let from_brace = after_parens.trim_start();
    if !from_brace.starts_with('{') {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` body must be enclosed in `{{ ... }}`"
        )));
    }

    let chars: Vec<(usize, char)> = from_brace.char_indices().collect();
    let mut quote = ScanQuote::None;
    let mut escaped = false;
    let mut prev_ws = true;
    let mut depth = 0usize;
    let mut close_byte_idx: Option<usize> = None;
    let mut idx = 0usize;

    while let Some(&(byte_pos, ch)) = chars.get(idx) {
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
                if ch == '$'
                    && chars.get(idx.saturating_add(1)).map(|&(_, next)| next) == Some('\'')
                {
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
                    while let Some(&(_, comment_ch)) = chars.get(idx) {
                        idx = idx.saturating_add(1);
                        if comment_ch == '\n' {
                            break;
                        }
                    }
                    prev_ws = true;
                    continue;
                }
                if ch == '{' {
                    depth = depth.saturating_add(1);
                } else if ch == '}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close_byte_idx = Some(byte_pos);
                        break;
                    }
                }
                prev_ws = ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '(' | ')' | '{');
                idx = idx.saturating_add(1);
            }
        }
    }

    if quote != ScanQuote::None || escaped || depth != 0 {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` has unbalanced quotes or braces"
        )));
    }
    let Some(close_pos) = close_byte_idx else {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` is missing a closing `}}`"
        )));
    };
    let trailing = from_brace.get(close_pos.saturating_add(1)..).unwrap_or("");
    if !trailing.trim().is_empty() {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain trailing tokens or redirections after `}}`"
        )));
    }
    let inner_body = from_brace.get(1..close_pos).unwrap_or("").trim().to_owned();
    Ok((trimmed.to_owned(), inner_body))
}

/// Expand persisted POSIX shell aliases at command-head positions in `command` so pre-spawn
/// security and policy guards evaluate the effective command that the shell will execute.
pub(crate) fn expand_session_aliases(
    command: &str,
    aliases: &BTreeMap<String, String>,
) -> Result<String, SdkError> {
    if aliases.is_empty() {
        return Ok(command.to_owned());
    }
    let mut current = command.to_owned();
    let mut expanded_names: BTreeSet<String> = BTreeSet::new();

    for _ in 0..MAX_ALIAS_EXPANSION_PASSES {
        let (next, changed) = expand_aliases_one_pass(&current, aliases, &mut expanded_names)?;
        current = next;
        if !changed {
            return Ok(current);
        }
    }
    Ok(current)
}

fn expand_aliases_one_pass(
    input: &str,
    aliases: &BTreeMap<String, String>,
    expanded_names: &mut BTreeSet<String>,
) -> Result<(String, bool), SdkError> {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut out = String::with_capacity(input.len());
    let mut quote = ScanQuote::None;
    let mut escaped = false;
    let mut at_cmd_head = true;
    let mut changed = false;
    let mut idx = 0usize;

    while let Some(&(byte_pos, ch)) = chars.get(idx) {
        if out.len() > MAX_EXPANDED_COMMAND_BYTES {
            return Err(SdkError::CapabilityDenied(
                "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
            ));
        }
        if escaped {
            out.push(ch);
            escaped = false;
            idx = idx.saturating_add(1);
            continue;
        }
        match quote {
            ScanQuote::Single => {
                out.push(ch);
                if ch == '\'' {
                    quote = ScanQuote::None;
                }
                idx = idx.saturating_add(1);
            }
            ScanQuote::AnsiSingle => {
                out.push(ch);
                if ch == '\\' {
                    if let Some(&(_, next_ch)) = chars.get(idx.saturating_add(1)) {
                        out.push(next_ch);
                        idx = idx.saturating_add(2);
                        continue;
                    }
                } else if ch == '\'' {
                    quote = ScanQuote::None;
                }
                idx = idx.saturating_add(1);
            }
            ScanQuote::Double => {
                out.push(ch);
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = ScanQuote::None;
                }
                idx = idx.saturating_add(1);
            }
            ScanQuote::None => {
                if ch == ' ' || ch == '\t' {
                    out.push(ch);
                    idx = idx.saturating_add(1);
                    continue;
                }
                if matches!(ch, ';' | '&' | '|' | '\n' | '(' | '{') {
                    out.push(ch);
                    at_cmd_head = true;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '#' && at_cmd_head {
                    while let Some(&(_, comment_ch)) = chars.get(idx) {
                        out.push(comment_ch);
                        idx = idx.saturating_add(1);
                        if comment_ch == '\n' {
                            break;
                        }
                    }
                    continue;
                }
                if ch == '\\' {
                    out.push(ch);
                    escaped = true;
                    at_cmd_head = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '$'
                    && chars.get(idx.saturating_add(1)).map(|&(_, next)| next) == Some('\'')
                {
                    out.push('$');
                    out.push('\'');
                    quote = ScanQuote::AnsiSingle;
                    at_cmd_head = false;
                    idx = idx.saturating_add(2);
                    continue;
                }
                if ch == '\'' {
                    out.push(ch);
                    quote = ScanQuote::Single;
                    at_cmd_head = false;
                    idx = idx.saturating_add(1);
                    continue;
                }
                if ch == '"' {
                    out.push(ch);
                    quote = ScanQuote::Double;
                    at_cmd_head = false;
                    idx = idx.saturating_add(1);
                    continue;
                }

                let start_byte = byte_pos;
                while let Some(&(_, wch)) = chars.get(idx) {
                    if wch.is_whitespace()
                        || matches!(
                            wch,
                            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '<' | '>' | '\'' | '"' | '\\'
                        )
                    {
                        break;
                    }
                    idx = idx.saturating_add(1);
                }
                let end_byte = chars.get(idx).map_or(input.len(), |&(pos, _)| pos);
                let word = input.get(start_byte..end_byte).unwrap_or("");

                if at_cmd_head && !word.is_empty() {
                    if let Some(body) = aliases.get(word) {
                        if !expanded_names.contains(word) {
                            expanded_names.insert(word.to_owned());
                            out.push_str(body);
                            changed = true;
                            at_cmd_head = body.ends_with([' ', '\t']);
                            continue;
                        }
                    }
                    out.push_str(word);
                    let stays_cmd_head = matches!(
                        word,
                        "!" | "if"
                            | "then"
                            | "elif"
                            | "else"
                            | "do"
                            | "while"
                            | "until"
                            | "time"
                            | "coproc"
                    ) || word
                        .split_once('=')
                        .is_some_and(|(lhs, _)| is_safe_posix_ident(lhs));
                    at_cmd_head = stays_cmd_head;
                } else {
                    out.push_str(word);
                    if !word.is_empty() {
                        at_cmd_head = false;
                    }
                }
            }
        }
    }

    if out.len() > MAX_EXPANDED_COMMAND_BYTES {
        return Err(SdkError::CapabilityDenied(
            "expanded shell command with persisted aliases exceeded safety limit".to_owned(),
        ));
    }
    Ok((out, changed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_function_definition_rejects_trailing_code_and_non_functions() {
        assert!(validate_function_definition("greet", "greet() { echo \"hi $1\"; }").is_ok());
        assert!(validate_function_definition("greet", "greet ()\n{\n  echo ok\n}\n").is_ok());
        assert!(validate_function_definition("greet", "rm -rf /").is_err());
        assert!(validate_function_definition("greet", "greet() { echo ok; }; rm -rf /").is_err());
        assert!(validate_function_definition("greet", "greet() { echo ok; } > /tmp/pwn").is_err());
        assert!(validate_function_definition("greet", "other() { echo ok; }").is_err());
        assert!(validate_function_definition("__oms_evil", "__oms_evil() { :; }").is_err());
    }
}
