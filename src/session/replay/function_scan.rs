//! Syntax-aware POSIX function-definition scanner and validator.
//!
//! Strictly distinguishes reserved-word compound-group braces (`{` / `}`) from plain command
//! arguments (`echo {`, `echo }`), here-document bodies, quotes, parameter expansions,
//! substitutions, `case` patterns, `for` word lists, and array literals while failing closed on
//! non-portable Bash-only compound keywords (`time`, `coproc`, `[[`, `function`, `select`) so
//! top-level shell code can never be smuggled outside a persisted function's closing `}` on
//! either POSIX `/bin/sh` (`dash`) or `bash`.

mod compounds;
mod lexical;

use std::collections::BTreeMap;

use oms_sdk::SdkError;

use crate::{
    policy::detect_blocked_control_chars,
    session::{
        contains_line_continuation, is_reserved_oms_name, is_reserved_shell_name,
        is_safe_posix_ident,
    },
};

/// Maximum nesting depth for compound constructs, quotes, and substitutions (`CS-37`).
const MAX_FUNCTION_SCAN_DEPTH: usize = 64;

/// Maximum pending here-documents queued on a single command line (`CS-37`).
const MAX_FUNCTION_SCAN_HEREDOCS: usize = 64;

/// Maximum number of functions extracted from a single script or `declare -f` dump (`CS-37`).
const MAX_EXTRACTED_FUNCTIONS: usize = 256;

/// ASCII whitespace characters treated as shell token separators (excludes Unicode whitespace).
const SHELL_WHITESPACE: [char; 3] = [' ', '\t', '\n'];

/// Strictly validate that `definition` is a single portable POSIX function definition for `name`
/// with syntax-balanced compound braces, quotes, and substitutions, no reserved shell/builtin
/// names, no blocked control characters, no backslash-newline continuations, no here-documents
/// (`<<`), no non-portable Bash `((...))` or `for ((...))` arithmetic constructs, and no trailing
/// tokens or redirections outside its closing `}` (`CS-34`).
///
/// Returns `(normalized_definition, inner_body)`.
pub(crate) fn validate_and_extract_function(
    name: &str,
    definition: &str,
) -> Result<(String, String), SdkError> {
    if !is_safe_posix_ident(name) || is_reserved_oms_name(name) || is_reserved_shell_name(name) {
        return Err(SdkError::InvalidArgument(format!(
            "invalid shell function name `{name}`"
        )));
    }
    if definition.contains('\0') {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain NUL bytes"
        )));
    }
    if definition.contains('\r') {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain carriage returns (`\\r`)"
        )));
    }
    if contains_line_continuation(definition) {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain backslash-newline continuations"
        )));
    }
    if definition.contains("<<") {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain here-documents (`<<`)"
        )));
    }
    if let Some(desc) = detect_blocked_control_chars(definition) {
        return Err(SdkError::CapabilityDenied(format!(
            "shell function `{name}` contains blocked control characters: {desc}"
        )));
    }

    let trimmed = definition.trim_matches(SHELL_WHITESPACE);
    let header = parse_function_header(trimmed)
        .map_err(|reason| SdkError::InvalidArgument(format!("shell function `{name}` {reason}")))?;
    if header.name != name {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` definition must declare function `{name}`"
        )));
    }

    let from_brace = trimmed.get(header.brace_offset..).unwrap_or("");
    let close_rel = find_brace_group_close(from_brace)
        .map_err(|reason| SdkError::InvalidArgument(format!("shell function `{name}` {reason}")))?;
    let trailing = from_brace.get(close_rel.saturating_add(1)..).unwrap_or("");
    if !trailing.trim_matches(SHELL_WHITESPACE).is_empty() {
        return Err(SdkError::InvalidArgument(format!(
            "shell function `{name}` must not contain trailing tokens or redirections after `}}`"
        )));
    }
    let inner_body = from_brace
        .get(1..close_rel)
        .unwrap_or("")
        .trim_matches(SHELL_WHITESPACE)
        .to_owned();
    Ok((trimmed.to_owned(), inner_body))
}

/// Parse `declare -f` / `typeset -f` output lines into validated `(name, definition)` pairs
/// using syntax-aware brace matching so unquoted `{` arguments or here-documents never merge
/// adjacent functions.
pub(crate) fn parse_declare_f_functions(lines: &[&str]) -> BTreeMap<String, String> {
    let text = lines.join("\n");
    let mut funcs = BTreeMap::new();
    let mut offset = 0usize;

    while offset < text.len() && funcs.len() < MAX_EXTRACTED_FUNCTIONS {
        let Some(rest) = text.get(offset..) else {
            break;
        };
        let ws_len = rest
            .find(|ch: char| !matches!(ch, ' ' | '\t' | '\n'))
            .unwrap_or(rest.len());
        offset = offset.saturating_add(ws_len);
        let Some(candidate) = text.get(offset..) else {
            break;
        };
        if candidate.is_empty() {
            break;
        }
        if let Ok(header) = parse_function_header(candidate) {
            let brace_abs = offset.saturating_add(header.brace_offset);
            if let Some(from_brace) = text.get(brace_abs..) {
                if let Ok(close_rel) = find_brace_group_close(from_brace) {
                    let close_abs = brace_abs.saturating_add(close_rel);
                    let after_close = text.get(close_abs.saturating_add(1)..).unwrap_or("");
                    let line_tail = after_close.split('\n').next().unwrap_or("");
                    if line_tail.trim_matches([' ', '\t']).is_empty() {
                        if let Some(raw_def) = text.get(offset..=close_abs) {
                            if let Ok((valid, _)) =
                                validate_and_extract_function(header.name, raw_def)
                            {
                                funcs.insert(header.name.to_owned(), valid);
                            }
                        }
                        offset = close_abs.saturating_add(1);
                        continue;
                    }
                }
            }
        }
        // Unrecognized or malformed line: advance past this line fail-closed without merging.
        match candidate.find('\n') {
            Some(newline_rel) => offset = offset.saturating_add(newline_rel.saturating_add(1)),
            None => break,
        }
    }
    funcs
}

/// Extract top-level validated POSIX `name() { ... }` definitions from a POSIX command script
/// (fallback for shells such as `dash` lacking `declare -f`).
pub(crate) fn extract_posix_functions(script: &str) -> Vec<(String, String)> {
    if contains_line_continuation(script) {
        return Vec::new();
    }
    let mut found = Vec::new();
    let chars: Vec<(usize, char)> = script.char_indices().collect();
    let mut scanner = TopLevelExtractor::new(script, &chars);
    scanner.extract(&mut found);
    found
}

struct ParsedFunctionHeader<'a> {
    name: &'a str,
    brace_offset: usize,
}

fn parse_function_header(input: &str) -> Result<ParsedFunctionHeader<'_>, &'static str> {
    let name_len = input
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = input.get(..name_len).unwrap_or("");
    if !is_safe_posix_ident(name) {
        return Err("definition must begin with a valid POSIX function identifier");
    }
    let after_name = input.get(name_len..).unwrap_or("");
    let after_name_ws = after_name.trim_start_matches([' ', '\t']);
    let Some(after_parens) = after_name_ws.strip_prefix("()") else {
        return Err("definition must start with portable POSIX `name() { ... }`");
    };
    let after_header = after_parens.trim_start_matches(SHELL_WHITESPACE);
    if !after_header.starts_with('{') {
        return Err("body must be enclosed in `{ ... }`");
    }
    let brace_offset = input.len().saturating_sub(after_header.len());
    Ok(ParsedFunctionHeader { name, brace_offset })
}

/// Find the UTF-8 byte offset of the matching closing `}` for a POSIX/Bash compound brace group
/// starting at byte 0 (`{`) of `input`.
pub(super) fn find_brace_group_close(input: &str) -> Result<usize, &'static str> {
    if !input.starts_with('{') {
        return Err("body must start with `{`");
    }
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut scanner = BraceScanner::new(&chars);
    scanner.scan_outer_brace_group()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdPos {
    CommandStart { allow_close_brace: bool },
    AfterFunctionHeader,
    AfterFor,
    AfterForName,
    InForWordList,
    AfterCompoundClose,
    InArgs,
}

impl CmdPos {
    const fn can_start_command(self) -> bool {
        matches!(self, Self::CommandStart { .. } | Self::AfterFunctionHeader)
    }

    const fn can_close_compound(self) -> bool {
        matches!(
            self,
            Self::CommandStart {
                allow_close_brace: true
            } | Self::AfterCompoundClose
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CasePhase {
    Word,
    ExpectIn,
    Pattern {
        at_pattern_start: bool,
        can_close_esac: bool,
    },
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoopPhase {
    Condition,
    ForHeader,
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfPhase {
    Condition,
    ThenBody,
    ElseBody,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Construct {
    BraceGroup { cmd_pos: CmdPos },
    Subshell { cmd_pos: CmdPos },
    If { phase: IfPhase, cmd_pos: CmdPos },
    Loop { phase: LoopPhase, cmd_pos: CmdPos },
    Case { phase: CasePhase, cmd_pos: CmdPos },
    ArrayLiteral { at_word_start: bool },
}

impl Construct {
    const fn cmd_pos(self) -> Option<CmdPos> {
        match self {
            Self::BraceGroup { cmd_pos }
            | Self::Subshell { cmd_pos }
            | Self::If { cmd_pos, .. }
            | Self::Loop { cmd_pos, .. }
            | Self::Case {
                phase: CasePhase::Body,
                cmd_pos,
            } => Some(cmd_pos),
            Self::Case { .. } | Self::ArrayLiteral { .. } => None,
        }
    }

    fn set_cmd_pos(&mut self, next: CmdPos) {
        match self {
            Self::BraceGroup { cmd_pos }
            | Self::Subshell { cmd_pos }
            | Self::If { cmd_pos, .. }
            | Self::Loop { cmd_pos, .. }
            | Self::Case { cmd_pos, .. } => *cmd_pos = next,
            Self::ArrayLiteral { .. } => {}
        }
    }
}

struct PendingHeredoc {
    delimiter: String,
    strips_tabs: bool,
    is_expanded: bool,
}

struct ScannedWord {
    text: String,
    has_quoting: bool,
    start_byte: usize,
}

struct BraceScanner<'a> {
    chars: &'a [(usize, char)],
    idx: usize,
    depth: usize,
}

impl<'a> BraceScanner<'a> {
    const fn new(chars: &'a [(usize, char)]) -> Self {
        Self {
            chars,
            idx: 0,
            depth: 0,
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars
            .get(self.idx.saturating_add(ahead))
            .map(|&(_, ch)| ch)
    }

    fn current_byte(&self) -> Option<usize> {
        self.chars.get(self.idx).map(|&(pos, _)| pos)
    }

    fn is_line_continuation(&self) -> bool {
        self.peek(0) == Some('\\') && self.peek(1) == Some('\n')
    }

    fn skip_continuations(&mut self) {
        while self.is_line_continuation() {
            self.idx = self.idx.saturating_add(2);
        }
    }

    /// Skip horizontal blanks (`' '` / `'\t'`) and `\<newline>` continuations, returning `true`
    /// only when at least one actual horizontal blank separated the preceding and following tokens.
    fn skip_horizontal_blanks(&mut self) -> bool {
        let mut saw_blank = false;
        loop {
            if self.is_line_continuation() {
                self.idx = self.idx.saturating_add(2);
                continue;
            }
            if matches!(self.peek(0), Some(' ' | '\t')) {
                saw_blank = true;
                self.idx = self.idx.saturating_add(1);
                continue;
            }
            break;
        }
        saw_blank
    }

    fn skip_comment_to_eol(&mut self) {
        while let Some(ch) = self.peek(0) {
            if ch == '\n' {
                break;
            }
            self.idx = self.idx.saturating_add(1);
        }
    }

    fn scan_outer_brace_group(&mut self) -> Result<usize, &'static str> {
        if self.peek(0) != Some('{') {
            return Err("body must start with `{`");
        }
        self.idx = self.idx.saturating_add(1);
        if !matches!(
            self.peek(0),
            Some(' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
        ) {
            return Err("opening `{` must be separated from following tokens");
        }
        let mut stack = vec![Construct::BraceGroup {
            cmd_pos: CmdPos::CommandStart {
                allow_close_brace: false,
            },
        }];
        let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();
        self.scan_commands(&mut stack, &mut pending_heredocs, false)?
            .ok_or("is missing a closing `}`")
    }

    fn scan_command_sub(&mut self) -> Result<(), &'static str> {
        if self.depth >= MAX_FUNCTION_SCAN_DEPTH {
            return Err("exceeded maximum command substitution nesting depth");
        }
        self.depth = self.depth.saturating_add(1);
        let mut stack = vec![Construct::Subshell {
            cmd_pos: CmdPos::CommandStart {
                allow_close_brace: false,
            },
        }];
        let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();
        let res = self.scan_commands(&mut stack, &mut pending_heredocs, true);
        self.depth = self.depth.saturating_sub(1);
        res?;
        if !pending_heredocs.is_empty() {
            return Err("contains an unterminated here-document inside command substitution");
        }
        Ok(())
    }
}

/// Top-level POSIX script scanner that locates top-level function definitions while respecting
/// quotes, comments, here-documents, and syntax-aware brace group boundaries.
struct TopLevelExtractor<'a> {
    script: &'a str,
    scanner: BraceScanner<'a>,
}

impl<'a> TopLevelExtractor<'a> {
    const fn new(script: &'a str, chars: &'a [(usize, char)]) -> Self {
        Self {
            script,
            scanner: BraceScanner::new(chars),
        }
    }

    fn extract(&mut self, found: &mut Vec<(String, String)>) {
        let mut at_cmd_head = true;
        let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();

        while self.scanner.idx < self.scanner.chars.len() && found.len() < MAX_EXTRACTED_FUNCTIONS {
            let after_blank = self.scanner.skip_horizontal_blanks();
            let Some(ch) = self.scanner.peek(0) else {
                break;
            };
            if ch == '#' && (at_cmd_head || after_blank) {
                self.scanner.skip_comment_to_eol();
                continue;
            }
            if ch == '\n' {
                self.scanner.idx = self.scanner.idx.saturating_add(1);
                if self
                    .scanner
                    .consume_pending_heredocs(&mut pending_heredocs)
                    .is_err()
                {
                    break;
                }
                at_cmd_head = true;
                continue;
            }
            if ch == '(' && at_cmd_head {
                // Functions that a subshell defines are gone when it ends.
                self.scanner.idx = self.scanner.idx.saturating_add(1);
                if self.scanner.scan_command_sub().is_err() {
                    break;
                }
                at_cmd_head = false;
                continue;
            }
            if matches!(ch, ';' | '&' | '|' | '(' | ')') {
                if ch == '&' && self.scanner.peek(1) == Some('>') {
                    let step = if self.scanner.peek(2) == Some('>') {
                        3
                    } else {
                        2
                    };
                    self.scanner.idx = self.scanner.idx.saturating_add(step);
                    at_cmd_head = false;
                } else {
                    self.scanner.idx = self.scanner.idx.saturating_add(1);
                    at_cmd_head = !matches!(ch, ')');
                }
                continue;
            }
            if ch == '<' && self.scanner.peek(1) == Some('<') && self.scanner.peek(2) != Some('<') {
                if self.scanner.read_heredoc_op(&mut pending_heredocs).is_err() {
                    break;
                }
                at_cmd_head = false;
                continue;
            }
            if matches!(ch, '<' | '>') {
                if self.scanner.peek(1) == Some('(') {
                    self.scanner.idx = self.scanner.idx.saturating_add(2);
                    if self.scanner.scan_command_sub().is_err() {
                        break;
                    }
                } else {
                    self.scanner.idx = self.scanner.idx.saturating_add(1);
                }
                at_cmd_head = false;
                continue;
            }

            if at_cmd_head {
                if let Some(start_byte) = self.scanner.current_byte() {
                    if let Some(candidate) = self.script.get(start_byte..) {
                        if let Ok(header) = parse_function_header(candidate) {
                            let brace_abs = start_byte.saturating_add(header.brace_offset);
                            if let Some(from_brace) = self.script.get(brace_abs..) {
                                if let Ok(close_rel) = find_brace_group_close(from_brace) {
                                    let close_abs = brace_abs.saturating_add(close_rel);
                                    let after_close = self
                                        .script
                                        .get(close_abs.saturating_add(1)..)
                                        .unwrap_or("");
                                    let next_non_blank =
                                        after_close.trim_start_matches([' ', '\t']).chars().next();
                                    let clean_boundary = matches!(
                                        next_non_blank,
                                        None | Some('\n' | ';' | '&' | '|' | '#')
                                    );
                                    if clean_boundary {
                                        if let Some(def) = self.script.get(start_byte..=close_abs) {
                                            if let Ok((valid, _)) =
                                                validate_and_extract_function(header.name, def)
                                            {
                                                found.push((header.name.to_owned(), valid));
                                            }
                                        }
                                    }
                                    self.advance_past_byte(close_abs);
                                    at_cmd_head = false;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            let Ok(word) = self.scanner.read_word() else {
                break;
            };
            at_cmd_head = !word.has_quoting
                && matches!(
                    word.text.as_str(),
                    "!" | "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "{"
                );
        }
    }

    fn advance_past_byte(&mut self, target_byte: usize) {
        while let Some(&(pos, _)) = self.scanner.chars.get(self.scanner.idx) {
            self.scanner.idx = self.scanner.idx.saturating_add(1);
            if pos >= target_byte {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unquoted_brace_argument_and_heredoc_top_level_injection() {
        for malicious in [
            "foo() { echo {; }\nid; echo }",
            "foo() { echo {; }; id; echo }",
            "foo() {\ncat <<EOF\n{\nEOF\n}\nid; echo }",
            "foo() {\ncat <<'EOF'\n{\nEOF\n}\nid; echo }",
            "foo() {\ncat <<-EOF\n\t{\n\tEOF\n}\nid; echo }",
            "foo() { (echo a) }\nid",
            "foo() { { echo a; } }\nid",
            "foo() { if true; then echo a; fi }\nid",
            "foo() { case x in {) echo a;; esac }\nid",
            "foo() { for x in { }; do echo $x; done }\nid",
            "foo() { [[ { == } ]]; }\nid; echo }",
            "foo() { echo $(echo {); }\nid; echo }",
            "foo() { echo `echo {`; }\nid; echo }",
            "foo() { cat <<EOF; }",
            "foo() { echo $'\\''; }; id; echo '\\'' }",
            "foo() { echo ${x:-{a}}; }\nid; echo }",
            "foo() {\ncat <<EOF\n{\\\nEOF\n}\nid\nEOF\n}",
            "foo() {\r\ncat <<EOF\r\n{\r\nEOF\r\n}\r\nid; echo }",
            "foo() { echo $\\\n(echo {); }\nid; echo }",
            "foo() { time -p -p {\n}\nid; exit 0\n}",
            "foo() { time -- {\n}\nid; exit 0\n}",
            "foo() { time -p { echo hi; } }",
            "foo() { ! time -p {\n}\nid\n}",
            "foo() { [[ a\n}\nid\necho ]]\n}",
            "foo() { [[ { == } ]]; }",
            "foo() { coproc a {\n}\nid\n}",
            "foo() { coproc MYPROC { echo hi; } }",
            "foo() { function a {\n}\nid\n}",
            "function foo {\nid\n}",
            "function foo { echo \"hi $1\"; }",
            "foo() { select x in a; do echo $x; done }",
            "foo() { bar() [[ a\n}\nid\necho ]]\n}",
            "foo() { echo $(time -p {\n}\nid\n); }",
            // Finding 7(a)-(d): line-continued `<<`, line-continued `((`, split heredoc
            // delimiter `E\<nl>OF`, and non-portable standalone Bash `(( ... ))` commands.
            "foo() {\ncat <\\\n<EOF\n{\nEOF\n}\nid; exit 0\n}",
            "foo() {\n(\\\n( 1 << 2\n))\n}\nid; exit 0\n2\n))\n}",
            "foo() {\ncat <<EOF\n{\nE\\\nOF\n}\nid; exit 0\nEOF\n}",
            "foo() {\n(( cat <<EOF\n((\nEOF\n))\n}\nid && exit 0\n))\n}",
            "foo() {\n(( 1 + 1 ))\n}",
            "foo() { for ((i=0; i<3; i++)); do echo $i; done }",
            "foo() {\n  for (( 0; 0; ${x:+)) ; do :; done\n}\necho PWNED_FOR_ARITH_TOP_LEVEL; exit 0\n))\ndo :; done\n}",
            "foo() {\n  echo $(( ${x:+))\n}\necho PWNED_DOLLAR_ARITH_TOP_LEVEL; exit 0\n))\n}",
            "foo() {\n(( echo \"(\"\n))\n}\nid && exit 0\n))\n}",
            "foo() {\ncat <<EOF\n{\n}\nEOF\n}",
            "foo() {\ncat <<'EOF'\n}\nEOF\n}",
            "foo() {\ncat <<-EOF\n\t{\n\tEOF\n}",
            "foo() {\necho a \\\nb\n}",
        ] {
            assert!(
                validate_and_extract_function("foo", malicious).is_err(),
                "must reject top-level injection or disallowed function construct: {malicious:?}"
            );
        }

        for reserved in [
            "command", "builtin", "alias", "trap", "export", "unset", "printf", "pwd", "shopt",
            "declare", "typeset", "true", "exit", "eval", "exec", "cd", "source",
        ] {
            assert!(
                validate_and_extract_function(reserved, &format!("{reserved}() {{ echo hi; }}"))
                    .is_err(),
                "must reject reserved shell builtin function `{reserved}`"
            );
        }
    }

    #[test]
    fn accepts_valid_functions_with_brace_arguments_and_compound_commands() {
        for valid in [
            "foo() { echo {; }",
            "foo() { echo }; }",
            "foo() { echo {a,b}; }",
            "foo() { { echo a; } }",
            "foo() { { echo a; } >/dev/null; }",
            "foo() { (echo a) }",
            "foo() { ( (echo a) ); }",
            "foo() { echo $((1 + 2)); }",
            "foo() { if true; then { echo a; } fi }",
            "foo() { case x in {) echo a;; }) echo b;; esac }",
            "foo() { for x in { }; do echo \"$x\"; done }",
            "foo() { local arr=(\n  {\n  }\n)\n echo \"${arr[@]}\"\n}",
            "foo() { bar() { echo inner; } }",
            "foo() { echo \"$(echo {)\"; }",
            "foo() { echo time coproc function select; }",
        ] {
            assert!(
                validate_and_extract_function("foo", valid).is_ok(),
                "must accept valid function: {valid:?}"
            );
        }
    }

    #[test]
    fn declare_f_parser_keeps_adjacent_functions_separate_and_drops_heredoc_functions() {
        let lines = [
            "__oms_capture_state ()",
            "{",
            "    {",
            "        printf ok",
            "    } > \"$__oms_state_file\" 2>/dev/null || true",
            "}",
            "bar ()",
            "{",
            "    echo {",
            "}",
            "heredoc_fn ()",
            "{",
            "    cat <<EOF",
            "{",
            "fake_inner () { id; }",
            "EOF",
            "",
            "}",
            "baz ()",
            "{",
            "    echo baz",
            "}",
        ];
        let parsed = parse_declare_f_functions(&lines);
        assert!(!parsed.contains_key("__oms_capture_state"));
        assert!(parsed.contains_key("bar"), "missing bar: {parsed:?}");
        assert!(
            !parsed.contains_key("heredoc_fn"),
            "heredoc_fn must not be persisted: {parsed:?}"
        );
        assert!(
            !parsed.contains_key("fake_inner"),
            "fake function inside skipped heredoc must not be extracted: {parsed:?}"
        );
        assert!(parsed.contains_key("baz"), "missing baz: {parsed:?}");
        assert!(!parsed["bar"].contains("heredoc_fn"));
        assert!(!parsed["bar"].contains("baz"));
    }

    #[test]
    fn posix_extractor_isolates_function_and_rejects_heredoc_and_continuation_injections() {
        let extracted = extract_posix_functions("foo() { echo {; }; id; echo }");
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].0, "foo");
        assert_eq!(extracted[0].1, "foo() { echo {; }");

        for rejected in [
            "foo() {\ncat <<EOF\n{\nEOF\n}\nid; echo }",
            "foo() {\ncat <\\\n<EOF\n{\nEOF\n}\nid; exit 0\n}",
            "foo() {\n(\\\n( 1 << 2\n))\n}\nid; exit 0\n2\n))\n}",
            "foo() {\ncat <<EOF\n{\nE\\\nOF\n}\nid; exit 0\nEOF\n}",
            "foo() {\n(( cat <<EOF\n((\nEOF\n))\n}\nid && exit 0\n))\n}",
        ] {
            assert!(
                extract_posix_functions(rejected).is_empty(),
                "must not extract disallowed function: {rejected:?}"
            );
        }

        // Redirected function definition is skipped rather than silently truncated.
        assert_eq!(
            extract_posix_functions("foo() { echo ok; } > /tmp/pwn"),
            Vec::<(String, String)>::new()
        );
    }

    #[test]
    fn rejects_glued_hash_after_process_sub_array_and_unicode_whitespace_in_functions() {
        for malicious in [
            "foo() {\n  cat <(true)# ; }\nid; exit 0\n}",
            "foo() {\n  echo >(true)# ; }\nid; exit 0\n}",
            "foo() {\n  a=(1)# ; }\nid; exit 0\n}",
            "foo() {\n  a=(<(true)#)\n}\nid\nexit 0\n)\n}",
            "foo() {\n  a=(>(true)#)\n}\nid\nexit 0\n)\n}",
            "foo() {\n  cat <(true)\\\n# ; }\nid; exit 0\n}",
            "foo() {\n  a=(1)\\\n# ; }\nid; exit 0\n}",
            "foo() {\n  a=(<(true)\\\n#)\n}\nid\nexit 0\n)\n}",
            "foo() {# ; }\nid; exit 0\n}",
            "foo()\u{00A0}{ echo hi; }",
            "\u{00A0}foo() { echo hi; }",
            "foo() { echo hi; }\u{00A0}",
            "foo() { echo hi; }\u{3000}",
        ] {
            assert!(
                validate_and_extract_function("foo", malicious).is_err(),
                "must reject glued-hash injection or Unicode whitespace: {malicious:?}"
            );
        }

        for valid in [
            "foo() {\n  cat <(true) # real comment\n}",
            "foo() {\n  echo >(true) # real comment\n}",
            "foo() {\n  a=(1) # real comment\n}",
            "foo() {\n  a=(\n    <(true) # real comment\n  )\n}",
            "foo() {\n  cat <(true)#suffix\n}",
            "foo() {\n  a=(1)#suffix\n}",
            "foo() {(echo hi); }",
            "foo() { [ -f Cargo.toml ] && echo ok; }",
            "foo() { case $1 in [a-z]) echo letter;; esac; }",
        ] {
            assert!(
                validate_and_extract_function("foo", valid).is_ok(),
                "must accept valid separated comment or glued word inside function: {valid:?}"
            );
        }
    }

    #[test]
    fn rejects_bare_bash_array_subscript_assignments_and_array_literal_subscripts_in_functions() {
        for malicious in [
            "foo() {\n  a[ ; { ]=1\n}\necho PWNED_TOP_LEVEL; exit 0\n}",
            "foo() {\n  x=1 a[ ; { ]=1\n}\necho PWNED_TOP_LEVEL; exit 0\n}",
            "foo() {\n  </dev/null a[ ; { ]=1\n}\necho PWNED_TOP_LEVEL; exit 0\n}",
            "foo() {\n  local a=( [ ) ]=1 )\n}\necho PWNED_TOP_LEVEL; exit 0\n}",
            "foo() {\n  a=( [ ; { ]=1 )\n}\necho PWNED_TOP_LEVEL; exit 0\n}",
            "foo() { a[0]=1; }",
        ] {
            assert!(
                validate_and_extract_function("foo", malicious).is_err(),
                "validate_and_extract_function must reject bare array subscript: {malicious:?}"
            );
            assert!(
                extract_posix_functions(malicious).is_empty(),
                "extract_posix_functions must not extract bare array subscript function: {malicious:?}"
            );
        }
    }
}
