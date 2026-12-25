//! Splits one pipeline stage into words, without its redirections, and expands `$IFS`.

mod parameter_decode;
mod parameter_split;

use std::{iter::Peekable, mem, slice};

pub(super) use self::{
    parameter_decode::{
        BridgedBuilder, DecodeDiagnostics, ParameterDecodeMode, ParameterDecodeResult,
        decode_parameter_with_mode, decode_raw_word, expand_unquoted_parameter_words_with_pids,
    },
    parameter_split::{ParameterSplitMode, expand_unquoted_parameter_defaults},
};
use super::{
    launcher::{is_env_assignment, is_variable_name},
    risk::AnalysisAccumulator,
    structure_scan::{HiddenParameter, PipelineStage, is_blank},
};

/// Whether a token is a shell parenthesis operator rather than an ordinary word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum ParenOperator {
    #[default]
    None,
    /// `(` or `)` grouping commands.
    Group,
    /// `(` opening a compound array literal (`name=(…)` or `name+=(…)`).
    ArrayOpen,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "a word can have any combination of them"
)]
#[derive(Debug, Clone, Default)]
pub(super) struct ShellToken {
    pub(super) text: String,
    pub(super) paren: ParenOperator,
    pub(super) has_var_expansion: bool,
    /// Whether an expansion stands outside of quotes, so that it can become several words.
    pub(super) has_unquoted_expansion: bool,
    pub(super) has_unquoted_ifs: bool,
    /// Whether the shell may replace the word by others, as in `r?` and `{rm,-rf}`.
    pub(super) has_pattern: bool,
    /// Quoted `${…}` parameter expansions that were collapsed to `${}` inside `text`, with offsets
    /// relative to `text`.
    pub(super) hidden_parameters: Vec<HiddenParameter>,
    /// Byte offsets inside `text` where a genuine `$$` PID expansion (not a quoted `$` adjacent to
    /// `$var` or `${…}`) was scanned.
    pub(super) pid_dollar_offsets: Vec<usize>,
}

#[derive(Default)]
pub(super) struct TokenizedStage {
    pub(super) tokens: Vec<ShellToken>,
    /// The words after `<<<`, without their quotes.
    pub(super) here_strings: Vec<ShellToken>,
    pub(super) has_here_document: bool,
    /// Whether the stage ends with a `)`, which is not among the tokens.
    pub(super) ends_with_paren: bool,
    /// Files that the stage opens for writing, and descriptors that it copies.
    pub(super) output_files: Vec<ShellToken>,
    /// How many tokens stand before each `&>`. A shell without this operator, such as `dash`,
    /// reads `a &>file b` as `a & >file b`, so another command begins there.
    pub(super) ampersand_positions: Vec<usize>,
    /// Whether an ANSI-C quote (`$'…'`) decoded a NUL byte followed by more text in the same word,
    /// an out-of-range octal escape, or another sequence that shells handle differently.
    pub(super) has_ambiguous_ansi_escape: bool,
}

/// Whether `raw` (starting at `${`) names `$IFS` (`${IFS…}`), excluding unrelated identifiers such
/// as `${IFS_EXTRA}`.
fn is_ifs_parameter_body(raw: &str) -> bool {
    raw.strip_prefix("${IFS").is_some_and(|rest| {
        rest.chars()
            .next()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'))
    })
}

fn starts_ifs_expansion(chars: &[char], idx: usize) -> bool {
    let is_name_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    match chars.get(idx..) {
        // `$IFS` (not followed by alphanumeric or `_`)
        Some(['$', 'I', 'F', 'S', rest @ ..]) => {
            rest.first().is_none_or(|next| !is_name_char(*next))
        }
        // `${IFS}` or `${IFS:...}` / `${IFS-...}`
        Some(['$', '{', 'I', 'F', 'S', next, ..]) => !is_name_char(*next),
        _ => false,
    }
}

fn starts_var_expansion(chars: &[char], idx: usize) -> bool {
    let Some(&['$', next, ..]) = chars.get(idx..) else {
        return false;
    };
    next == '{'
        || next == '('
        || next.is_ascii_alphabetic()
        || next == '_'
        || next.is_ascii_digit()
        || matches!(next, '@' | '*' | '?' | '#' | '!' | '-')
}

/// Replace unquoted `$IFS` / `${IFS}` (including collapsed `${IFS…}` parameter expansions) with
/// ASCII spaces so obfuscated commands like `rm${IFS}-rf${IFS}/` and `rm${IFS:- }-rf${IFS:- }/`
/// can be recursively re-classified as `rm -rf /`.
pub(super) fn expand_unquoted_ifs(stage: &PipelineStage) -> String {
    let chars: Vec<char> = stage.text.chars().collect();
    let len = chars.len();
    let mut byte_offsets = Vec::with_capacity(len.saturating_add(1));
    let mut byte_pos = 0usize;
    for &ch in &chars {
        byte_offsets.push(byte_pos);
        byte_pos = byte_pos.saturating_add(ch.len_utf8());
    }
    byte_offsets.push(byte_pos);

    let mut i = 0usize;
    let mut hidden_idx = 0usize;
    let mut out = String::with_capacity(stage.text.len());
    let mut in_single = false;
    let mut in_double = false;

    while let Some(&ch) = chars.get(i) {
        let cur_byte = byte_offsets.get(i).copied().unwrap_or(byte_pos);
        while stage
            .hidden_parameters
            .get(hidden_idx)
            .is_some_and(|hidden| hidden.offset < cur_byte)
        {
            hidden_idx = hidden_idx.saturating_add(1);
        }
        if in_single {
            out.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                out.push(ch);
                out.push(next);
                i += 2;
                continue;
            }
            out.push(ch);
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            out.push(ch);
            out.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if let ('$', Some(&'$')) = (ch, chars.get(i + 1)) {
            out.push_str("$$");
            i += 2;
            continue;
        }
        if chars.get(i..i.saturating_add(3)) == Some(&['$', '{', '}'])
            && stage
                .hidden_parameters
                .get(hidden_idx)
                .is_some_and(|hidden| {
                    hidden.offset == cur_byte && is_ifs_parameter_body(&hidden.raw)
                })
        {
            out.push(' ');
            hidden_idx = hidden_idx.saturating_add(1);
            i += 3;
            continue;
        }
        if starts_ifs_expansion(&chars, i) {
            out.push(' ');
            if chars.get(i + 1) == Some(&'{') {
                i += 2;
                while chars.get(i).is_some_and(|next| *next != '}') {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            } else {
                i += 4; // `$IFS`
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Split a scanned pipeline stage into words, preserving any collapsed `${…}` parameter
/// expansions on the tokens that contain them.
pub(super) fn tokenize_stage(stage: &PipelineStage) -> TokenizedStage {
    tokenize_with_parameters(&stage.text, &stage.hidden_parameters)
}

/// Split a command into words as the shell does, but without expanding anything.
///
/// The target of a redirection is no word of the command, wherever it stands: `>&2 rm x` runs `rm`.
pub(super) fn tokenize_command(stage: &str) -> TokenizedStage {
    tokenize_with_parameters(stage, &[])
}

fn tokenize_with_parameters(stage: &str, hidden_parameters: &[HiddenParameter]) -> TokenizedStage {
    let chars: Vec<char> = stage.chars().collect();
    let mut byte_offsets = Vec::with_capacity(chars.len().saturating_add(1));
    let mut byte_pos = 0usize;
    for &ch in &chars {
        byte_offsets.push(byte_pos);
        byte_pos = byte_pos.saturating_add(ch.len_utf8());
    }
    byte_offsets.push(byte_pos);

    let mut tokenizer = Tokenizer {
        hidden_parameters,
        ..Tokenizer::default()
    };
    let mut i = 0usize;
    while i < chars.len() {
        let start_byte = byte_offsets.get(i).copied().unwrap_or(byte_pos);
        tokenizer.collect_hidden_parameters(start_byte);
        let consumed = tokenizer.read(&chars, i);
        i = i.saturating_add(consumed);
    }
    tokenizer.finish()
}

/// Decode quotes (`'…'`, `"…"`, `$'…'`, `\x`) inside a collapsed `${…}` parameter expansion so
/// subscript and assignment analyzers can inspect substitutions that Phase-1 word expansion
/// exposes. Returns the full decoded body and whether an ambiguous ANSI-C escape was encountered.
pub(super) fn decode_parameter_expansion(
    raw: &str,
    acc: &mut AnalysisAccumulator,
) -> (String, bool) {
    let result = decode_parameter_with_mode(raw, ParameterDecodeMode::Literal, acc);
    (result.text, result.diagnostics.has_ambiguous_ansi)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    Single,
    Double,
}

/// What the word after a redirection operator is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectTarget {
    Output,
    HereString,
    /// A file to read or the delimiter of a here-document.
    Other,
}

/// Tracks whether the current word matches Bash's unquoted `{name[…]}` named-fd syntax where
/// quotes and expansions are permitted inside `[…]` (`{a["0"]}>`, `{a['0']}>`, `{a[$x]}>`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum BraceFdState {
    #[default]
    Start,
    /// Saw unquoted `{` at byte 0 of the word; reading `name`.
    Name,
    /// Inside unquoted `[…]` subscript after `{name`; `bracket_depth >= 1`.
    Subscript {
        bracket_depth: usize,
        param_depth: usize,
    },
    /// Saw matching unquoted `]` closing the subscript; expecting unquoted `}`.
    AfterSubscript,
    /// Saw unquoted `}` closing `{name[…]}` at the end of the word.
    Complete,
    /// Word cannot be a `{name[…]}` array named-fd descriptor.
    Invalid,
}

/// Whether the current word ended an ANSI-C quote (`$'…'`) with a decoded NUL byte, so any
/// further text in the same word is ambiguous across shells.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum AnsiNulTail {
    #[default]
    None,
    Pending,
}

#[derive(Default)]
struct Tokenizer<'a> {
    stage: TokenizedStage,
    word: ShellToken,
    hidden_parameters: &'a [HiddenParameter],
    hidden_idx: usize,
    /// Whether a word has begun. It can be empty, as in `""`.
    in_word: bool,
    /// Whether part of the word is quoted, so that it is no descriptor of a redirection.
    is_quoted: bool,
    /// Whether an unquoted `{` is open in the word.
    in_braces: bool,
    brace_fd: BraceFdState,
    ansi_nul_tail: AnsiNulTail,
    quote: Option<Quote>,
    substitution_depth: usize,
    redirect: Option<RedirectTarget>,
    array: Option<ArrayPart>,
}

/// What was read last of an assignment such as `name=(a b)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayPart {
    Items,
    /// The `)`. In `name=(a)b command`, the `b` still belongs to the assignment.
    End,
}

impl Tokenizer<'_> {
    fn collect_hidden_parameters(&mut self, byte_pos: usize) {
        while let Some(hidden) = self.hidden_parameters.get(self.hidden_idx) {
            if hidden.offset > byte_pos {
                break;
            }
            if self.quote.is_none() && is_ifs_parameter_body(&hidden.raw) {
                self.word.has_unquoted_ifs = true;
                self.word.has_var_expansion = true;
                self.word.has_unquoted_expansion = true;
            }
            self.word.hidden_parameters.push(HiddenParameter {
                offset: self.word.text.len(),
                raw: hidden.raw.clone(),
            });
            self.hidden_idx = self.hidden_idx.saturating_add(1);
        }
    }

    /// Read from `chars[i]` on and return how many characters were used.
    fn read(&mut self, chars: &[char], i: usize) -> usize {
        let rest = chars.get(i..).unwrap_or_default();
        let Some((&ch, after)) = rest.split_first() else {
            return 1;
        };
        let next = after.first().copied();
        match self.quote {
            Some(Quote::Single) => {
                if ch == '\'' {
                    self.quote = None;
                } else {
                    self.word.text.push(ch);
                }
                return 1;
            }
            Some(Quote::Double) => {
                return match (ch, next) {
                    ('"', _) => {
                        self.quote = None;
                        1
                    }
                    ('\\', Some(escaped @ ('$' | '`' | '"' | '\\'))) => {
                        self.word.text.push(escaped);
                        2
                    }
                    ('$', Some('$')) => {
                        self.word.pid_dollar_offsets.push(self.word.text.len());
                        self.word.text.push_str("$$");
                        2
                    }
                    _ => {
                        self.word.has_var_expansion |= ch == '`' || starts_var_expansion(chars, i);
                        self.word.text.push(ch);
                        1
                    }
                };
            }
            None => {}
        }
        if self.substitution_depth == 0 {
            if is_blank(ch) {
                self.end_word();
                return 1;
            }
            if matches!(ch, '>' | '<') && next != Some('(') || (ch == '&' && next == Some('>')) {
                return self.read_redirect(rest);
            }
            if matches!(ch, '(' | ')') {
                self.read_paren(ch);
                return 1;
            }
        }
        if self.ansi_nul_tail == AnsiNulTail::Pending {
            self.stage.has_ambiguous_ansi_escape = true;
            self.ansi_nul_tail = AnsiNulTail::None;
        }
        match (ch, next) {
            ('\\', Some(escaped)) => {
                self.push_quoted(escaped);
                return 2;
            }
            ('\'', _) => self.open_quote(Quote::Single),
            ('"', _) => self.open_quote(Quote::Double),
            ('$', Some('$')) => {
                self.word.pid_dollar_offsets.push(self.word.text.len());
                self.push('$');
                self.push('$');
                return 2;
            }
            ('$', Some('\'')) => {
                self.push_quoted_text();
                let ansi = read_ansi_quote(after.get(1..).unwrap_or_default(), &mut self.word.text);
                self.stage.has_ambiguous_ansi_escape |= ansi.has_ambiguous;
                if ansi.ended_with_nul {
                    self.ansi_nul_tail = AnsiNulTail::Pending;
                }
                return ansi.consumed.saturating_add(2);
            }
            // Bash translates the text in `$"…"`, which changes nothing without a catalog.
            ('$', Some('"')) => {}
            // A substitution is part of the word around it.
            ('$' | '<' | '>', Some('(')) => {
                if !matches!(self.brace_fd, BraceFdState::Subscript { .. }) {
                    self.brace_fd = BraceFdState::Invalid;
                }
                self.word.has_var_expansion = true;
                self.word.has_unquoted_expansion = true;
                self.substitution_depth += 1;
                self.push(ch);
                self.push('(');
                return 2;
            }
            ('(' | ')', _) => self.read_paren(ch),
            _ => self.read_plain(chars, i, ch, next),
        }
        1
    }

    fn read_plain(&mut self, chars: &[char], i: usize, ch: char, next: Option<char>) {
        if self.substitution_depth == 0 {
            self.advance_brace_fd_plain(ch);
        }
        if starts_ifs_expansion(chars, i) {
            self.word.has_unquoted_ifs = true;
            self.word.has_var_expansion = true;
            self.word.has_unquoted_expansion = true;
        } else if ch == '`' || starts_var_expansion(chars, i) {
            self.word.has_var_expansion = true;
            self.word.has_unquoted_expansion = true;
        }
        match ch {
            '*' | '?' | '[' => self.word.has_pattern = true,
            '{' => self.in_braces = true,
            ',' if self.in_braces => self.word.has_pattern = true,
            '.' if self.in_braces && next == Some('.') => self.word.has_pattern = true,
            _ => {}
        }
        self.push(ch);
    }

    fn advance_brace_fd_plain(&mut self, ch: char) {
        self.brace_fd = match (self.brace_fd, ch) {
            (BraceFdState::Start, '{') => BraceFdState::Name,
            (BraceFdState::Name, '[')
                if self
                    .word
                    .text
                    .strip_prefix('{')
                    .is_some_and(is_variable_name) =>
            {
                BraceFdState::Subscript {
                    bracket_depth: 1,
                    param_depth: 0,
                }
            }
            (BraceFdState::Name, ch) if ch.is_ascii_alphanumeric() || ch == '_' => {
                BraceFdState::Name
            }
            (
                BraceFdState::Subscript {
                    bracket_depth,
                    param_depth,
                },
                '{',
            ) if self.word.text.ends_with('$') => BraceFdState::Subscript {
                bracket_depth,
                param_depth: param_depth.saturating_add(1),
            },
            (
                BraceFdState::Subscript {
                    bracket_depth,
                    param_depth,
                },
                ch,
            ) if param_depth > 0 => BraceFdState::Subscript {
                bracket_depth,
                param_depth: if ch == '}' {
                    param_depth.saturating_sub(1)
                } else {
                    param_depth
                },
            },
            (BraceFdState::Subscript { bracket_depth, .. }, '[') => BraceFdState::Subscript {
                bracket_depth: bracket_depth.saturating_add(1),
                param_depth: 0,
            },
            (BraceFdState::Subscript { bracket_depth, .. }, ']') if bracket_depth > 1 => {
                BraceFdState::Subscript {
                    bracket_depth: bracket_depth.saturating_sub(1),
                    param_depth: 0,
                }
            }
            (BraceFdState::Subscript { .. }, ']') => BraceFdState::AfterSubscript,
            (state @ BraceFdState::Subscript { .. }, _) => state,
            (BraceFdState::AfterSubscript, '}') => BraceFdState::Complete,
            _ => BraceFdState::Invalid,
        };
    }

    fn read_paren(&mut self, ch: char) {
        if self.substitution_depth > 0 {
            self.push(ch);
            if ch == '(' {
                self.substitution_depth += 1;
            } else {
                self.substitution_depth -= 1;
            }
            return;
        }
        let begins_array = ch == '('
            && !self.is_quoted
            && is_env_assignment(&self.word.text)
            && self.word.text.ends_with('=');
        self.end_word();
        self.redirect = None;
        self.array = match self.array {
            _ if begins_array => Some(ArrayPart::Items),
            Some(ArrayPart::Items) if ch == ')' => Some(ArrayPart::End),
            array => array,
        };
        self.stage.tokens.push(ShellToken {
            text: ch.to_string(),
            paren: if begins_array {
                ParenOperator::ArrayOpen
            } else {
                ParenOperator::Group
            },
            ..ShellToken::default()
        });
    }

    /// Read the operator that `rest` begins with. The next word is its target.
    fn read_redirect(&mut self, rest: &[char]) -> usize {
        // `2>`, `{fd}>`, and `{a[0]}>` (including quoted/expanded subscripts like `{a["0"]}>`)
        // name the descriptor of the redirection.
        let text = self.word.text.as_str();
        let is_descriptor = self.array != Some(ArrayPart::End)
            && ((!self.is_quoted && is_redirect_fd_word(text))
                || self.brace_fd == BraceFdState::Complete);
        if is_descriptor {
            self.drop_word();
        } else {
            self.end_word();
        }

        if rest.first() == Some(&'&') {
            self.stage.ampersand_positions.push(self.stage.tokens.len());
        }
        let (target, length) = match rest {
            ['<', '<', '<', ..] => (RedirectTarget::HereString, 3),
            ['<', '<', '-', ..] => (RedirectTarget::Other, 3),
            ['<', '<', ..] => (RedirectTarget::Other, 2),
            ['<', '&' | '>', ..] => (RedirectTarget::Output, 2),
            ['<', ..] => (RedirectTarget::Other, 1),
            ['&', '>', '>', ..] => (RedirectTarget::Output, 3),
            ['&' | '>', '>' | '|' | '&', ..] => (RedirectTarget::Output, 2),
            _ => (RedirectTarget::Output, 1),
        };
        self.stage.has_here_document |=
            matches!(rest, ['<', '<', ..]) && length > 1 && target == RedirectTarget::Other;
        self.redirect = Some(target);
        length
    }

    fn open_quote(&mut self, quote: Quote) {
        self.push_quoted_text();
        self.quote = Some(quote);
    }

    fn push(&mut self, ch: char) {
        self.in_word = true;
        self.word.text.push(ch);
    }

    fn push_quoted(&mut self, ch: char) {
        self.push_quoted_text();
        self.word.text.push(ch);
    }

    fn push_quoted_text(&mut self) {
        if !matches!(self.brace_fd, BraceFdState::Subscript { .. }) {
            self.brace_fd = BraceFdState::Invalid;
        }
        self.in_word = true;
        self.is_quoted = true;
    }

    fn drop_word(&mut self) {
        self.word = ShellToken::default();
        self.in_word = false;
        self.is_quoted = false;
        self.in_braces = false;
        self.brace_fd = BraceFdState::Start;
        self.ansi_nul_tail = AnsiNulTail::None;
    }

    fn end_word(&mut self) {
        let is_rest_of_array = self.array.take_if(|part| *part == ArrayPart::End).is_some();
        if !self.in_word {
            return;
        }
        let word = mem::take(&mut self.word);
        self.drop_word();
        if is_rest_of_array {
            return;
        }
        match self.redirect.take() {
            None => self.stage.tokens.push(word),
            Some(RedirectTarget::Output) => self.stage.output_files.push(word),
            Some(RedirectTarget::HereString) => self.stage.here_strings.push(word),
            Some(RedirectTarget::Other) => {}
        }
    }

    fn finish(mut self) -> TokenizedStage {
        self.end_word();
        let is_closing_paren =
            |token: &ShellToken| token.paren == ParenOperator::Group && token.text == ")";
        self.stage.ends_with_paren = self.stage.tokens.last().is_some_and(is_closing_paren);
        let tokens = &mut self.stage.tokens;
        // Without the `)` or `}` at the end, `(rm -rf /)` has the same arguments as `rm -rf /`.
        while tokens
            .last()
            .is_some_and(|token| is_closing_paren(token) || token.text == "}")
        {
            tokens.pop();
        }
        self.stage
    }
}

/// Whether `word` is an unquoted redirection file descriptor (`2`, `{fd}`, or `{arr[idx]}`).
fn is_redirect_fd_word(word: &str) -> bool {
    if word.chars().all(|ch| ch.is_ascii_digit()) {
        return true;
    }
    let Some(inner) = word
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    else {
        return false;
    };
    if is_variable_name(inner) {
        return true;
    }
    let name_end = inner
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = inner.get(..name_end).unwrap_or_default();
    let rest = inner.get(name_end..).unwrap_or_default();
    is_variable_name(name) && rest.starts_with('[') && rest.ends_with(']')
}

/// Result of decoding one escape sequence inside `$'…'`.
enum AnsiEscape {
    Char(char),
    /// An unrecognized or incomplete escape (such as `\z` or `\x` without digits) stands for
    /// itself in bash, keeping its backslash.
    Literal(char),
    /// An escape that encodes no bytes in bash (such as `\U80000000`..`\UFFFFFFFF`) and lets
    /// decoding continue with the remaining characters.
    Empty,
    /// A decoded NUL byte (`\0`, `\x00`, `\u0000`, `\400`, `\c@`, …), which truncates the `$'…'`
    /// string in bash and C `argv` strings in other shells.
    Nul,
}

/// Find the body of `$'…'` before its closing quote and how many characters were consumed
/// (including the closing `'`).
fn split_ansi_quote(rest: &[char]) -> (&[char], usize) {
    let mut index = 0usize;
    while let Some(&ch) = rest.get(index) {
        if ch == '\'' {
            let body = rest.get(..index).unwrap_or_default();
            return (body, index.saturating_add(1));
        }
        let step = if ch == '\\' && rest.get(index.saturating_add(1)).is_some() {
            2
        } else {
            1
        };
        index = index.saturating_add(step);
    }
    (rest, rest.len())
}

/// Result of decoding one `$'…'` ANSI-C quote body.
pub(crate) struct AnsiQuoteResult {
    pub(crate) consumed: usize,
    pub(crate) has_ambiguous: bool,
    /// Whether decoding stopped at a NUL byte with no further characters inside `$'…'`.
    pub(crate) ended_with_nul: bool,
}

/// Decode the text of `$'…'` up to the closing quote (or first decoded NUL byte).
pub(crate) fn read_ansi_quote(rest: &[char], text: &mut String) -> AnsiQuoteResult {
    let (body, consumed) = split_ansi_quote(rest);
    let mut chars = body.iter().peekable();
    let mut has_ambiguous = false;
    let mut ended_with_nul = false;
    while let Some(&ch) = chars.next() {
        if ch != '\\' {
            text.push(ch);
            continue;
        }
        match read_ansi_escape(&mut chars, &mut has_ambiguous) {
            Some(AnsiEscape::Char(decoded)) => text.push(decoded),
            Some(AnsiEscape::Literal(escaped)) => {
                text.push('\\');
                text.push(escaped);
            }
            Some(AnsiEscape::Empty) => {}
            Some(AnsiEscape::Nul) => {
                if chars.peek().is_some() {
                    has_ambiguous = true;
                } else {
                    ended_with_nul = true;
                }
                break;
            }
            None => text.push('\\'),
        }
    }
    AnsiQuoteResult {
        consumed,
        has_ambiguous,
        ended_with_nul,
    }
}

/// Decode the escape after a backslash inside `$'…'`.
fn read_ansi_escape(
    chars: &mut Peekable<slice::Iter<'_, char>>,
    has_ambiguous: &mut bool,
) -> Option<AnsiEscape> {
    let escape = *chars.next()?;
    let decoded = match escape {
        'a' => '\x07',
        'b' => '\x08',
        'e' | 'E' => '\x1b',
        'f' => '\x0c',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\x0b',
        '\\' | '\'' | '"' | '?' => escape,
        'c' => {
            let Some(&next) = chars.next() else {
                *has_ambiguous = true;
                return Some(AnsiEscape::Literal('c'));
            };
            // In bash, `\c\\` consumes both backslashes for control-backslash (0x1C). A single
            // backslash followed by another character diverges from zsh, which parses the next
            // escape sequence (e.g. `\c\x00` -> NUL).
            if next == '\\' {
                if chars.peek() == Some(&&'\\') {
                    chars.next();
                } else {
                    *has_ambiguous = true;
                }
            }
            // Shells only agree on ASCII `@..=_`, `a..=z`, and `?`. Outside that range, zsh skips
            // `-` in `\c-x` (so `\c-@` decodes to NUL) and ksh93 uses XOR 0x40 (so `\c2\c-`
            // decodes to `rm`).
            if !matches!(next, '@'..='_' | 'a'..='z' | '?') {
                *has_ambiguous = true;
            }
            let mut utf8 = [0u8; 4];
            let first_byte = next
                .encode_utf8(&mut utf8)
                .as_bytes()
                .first()
                .copied()
                .unwrap_or(0);
            let control = if first_byte == b'?' {
                0x7F
            } else {
                first_byte & 0x1F
            };
            if control == 0 {
                return Some(AnsiEscape::Nul);
            }
            char::from(control)
        }
        'C' | 'M' => {
            // Zsh decodes `\C-x` / `\Cx` (control, including `\C-@` -> NUL) and `\M-x` / `\Mx`
            // (meta) inside `$'…'`, while bash leaves them literal.
            *has_ambiguous = true;
            return Some(AnsiEscape::Literal(escape));
        }
        '0'..='7' => {
            let mut value = escape.to_digit(8)?;
            for _ in 0..2 {
                let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(8)) else {
                    break;
                };
                chars.next();
                value = value.checked_mul(8)?.checked_add(digit)?;
            }
            if value > 0xFF {
                *has_ambiguous = true;
            }
            let byte = u8::try_from(value & 0xFF).ok()?;
            if byte == 0 {
                return Some(AnsiEscape::Nul);
            }
            char::from(byte)
        }
        'x' if chars.peek() == Some(&&'{') => {
            // GNU bash and ksh93 support braced `\x{…}` escapes, while POSIX and zsh leave them
            // literal, and bash masks to 8 bits while ksh93 decodes multi-byte values as Unicode.
            *has_ambiguous = true;
            chars.next();
            let mut byte = 0u8;
            while let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(16)) {
                chars.next();
                let digit = u8::try_from(digit).ok()?;
                byte = (byte & 0x0F).checked_mul(16)?.checked_add(digit)?;
            }
            if chars.peek() == Some(&&'}') {
                chars.next();
            }
            if byte == 0 {
                return Some(AnsiEscape::Nul);
            }
            char::from(byte)
        }
        'x' | 'u' | 'U' => {
            let max_digits = match escape {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            let mut value = 0u32;
            let mut digits = 0usize;
            for _ in 0..max_digits {
                let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(16)) else {
                    break;
                };
                chars.next();
                value = value.checked_mul(16)?.checked_add(digit)?;
                digits = digits.saturating_add(1);
            }
            if digits == 0 {
                // Zsh treats `\x` without hex digits as NUL (truncating C strings), while bash
                // preserves `\x`, `\u`, and `\U` literally.
                *has_ambiguous = true;
                return Some(AnsiEscape::Literal(escape));
            }
            if value == 0 {
                return Some(AnsiEscape::Nul);
            }
            if let Some(decoded) = char::from_u32(value) {
                decoded
            } else if value >= 0x8000_0000 {
                // GNU bash's `u32toutf8` emits zero bytes for values >= 0x8000_0000 and continues
                // decoding the rest of `$'…'` (so `$'r\UFFFFFFFFm'` decodes to `"rm"`).
                *has_ambiguous = true;
                return Some(AnsiEscape::Empty);
            } else {
                *has_ambiguous = true;
                '\u{FFFD}'
            }
        }
        other => {
            // Zsh drops the backslash on unknown ANSI-C escapes (so `$'r\m'` becomes `rm`), while
            // bash keeps the backslash.
            *has_ambiguous = true;
            return Some(AnsiEscape::Literal(other));
        }
    };
    Some(AnsiEscape::Char(decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_c_escapes_match_bash_decoding() {
        for (input, expected_text, expected_ambiguous) in [
            (
                r#"$'\a\b\e\E\f\n\r\t\v\\\'\"\?'"#,
                "\x07\x08\x1b\x1b\x0c\n\r\t\x0b\\'\"?",
                false,
            ),
            (r"$'\cA\ca\c?\c\\\c\\x'", "\x01\x01\x7f\x1c\x1cx", false),
            (r"$'\c\''", "\x1c'", true),
            (r"$'rm\c\x00safe'", "rm\x1cx00safe", true),
            (r"$'rm\c-@safe'", "rm\r@safe", true),
            (r"$'rm\C-@safe'", r"rm\C-@safe", true),
            (r"$'rm\C@safe'", r"rm\C@safe", true),
            (r"$'rm\M-a'", r"rm\M-a", true),
            (r"$'\c2\c-'", "\x12\r", true),
            (r"$'\x\u\U\z\c'", r"\x\u\U\z\c", true),
            (r"$'r\m'", r"r\m", true),
            (r"$'rm\xzafe'", r"rm\xzafe", true),
            (r"$'rm\uzafe'", r"rm\uzafe", true),
            (r"$'rm\Uzafe'", r"rm\Uzafe", true),
            (r"$'rm\c'", r"rm\c", true),
            (r"$'\562\555'", "rm", true),
            (r"$'rm\x00safe'", "rm", true),
            (r"$'rm\0safe'", "rm", true),
            (r"$'rm\400safe'", "rm", true),
            (r"$'rm\c@safe'", "rm", true),
            (r"$'rm\c safe'", "rm", true),
            (r"$'r\x00junk'm", "rm", true),
            (r"$'\0'", "", false),
            (r"$'\000'", "", false),
            (r"$'\x00'", "", false),
            (r"$'\u0000'", "", false),
            (r"$'\U00000000'", "", false),
            (r"$'\c@'", "", false),
            (r"$'\400'", "", true),
            (r"$'\0'rm", "rm", true),
            (r"$'rm\0'safe", "rmsafe", true),
            (r"rm$'\0'safe", "rmsafe", true),
        ] {
            let stage = tokenize_command(input);
            assert_eq!(stage.tokens.len(), 1, "{input}");
            assert_eq!(stage.tokens[0].text, expected_text, "{input}");
            assert_eq!(
                stage.has_ambiguous_ansi_escape, expected_ambiguous,
                "{input}"
            );
        }
    }

    #[test]
    fn ansi_c_braced_hex_escapes_match_bash_decoding() {
        for (input, expected_text) in [
            (r"$'\x{72}\x{6d}'", "rm"),
            (r"$'rm\x{00}safe'", "rm"),
            (r"$'rm\x{100}safe'", "rm"),
            (r"$'rm\x{}safe'", "rm"),
            (r"$'rm\x{safe'", "rm"),
            (r"$'\x{100000000000000000072}\x{6d}'", "rm"),
            (r"$'\x{100000000000000000000}safe'", ""),
            (r"$'rm\x{100000000000000000000}safe'", "rm"),
            (r"$'\x{2d}rf'", "-rf"),
            (r"$'\x{72g}a'", "rg}a"),
            (r"$'\x{72\x{6d}'", "rm"),
            (r"$'r\x{00}junk'm", "rm"),
        ] {
            let stage = tokenize_command(input);
            assert_eq!(stage.tokens.len(), 1, "{input}");
            assert_eq!(stage.tokens[0].text, expected_text, "{input}");
            assert!(stage.has_ambiguous_ansi_escape, "{input}");
        }
    }

    #[test]
    fn ansi_c_high_unicode_escapes_match_bash_empty_decoding() {
        for (input, expected_text) in [
            (r"$'r\UFFFFFFFFm'", "rm"),
            (r"$'r\U80000000m'", "rm"),
            (r"$'t\UFFFFFFFFouch'", "touch"),
            (r"$'r\uD800m'", "r\u{FFFD}m"),
            (r"$'r\uDFFFm'", "r\u{FFFD}m"),
            (r"$'r\U00110000m'", "r\u{FFFD}m"),
            (r"$'r\U7FFFFFFFm'", "r\u{FFFD}m"),
        ] {
            let stage = tokenize_command(input);
            assert_eq!(stage.tokens.len(), 1, "{input}");
            assert_eq!(stage.tokens[0].text, expected_text, "{input}");
            assert!(stage.has_ambiguous_ansi_escape, "{input}");
        }
    }

    #[test]
    fn parameter_expansion_decoding_unquotes_single_double_and_ansi_c_words() {
        let mut acc = AnalysisAccumulator::default();
        for (raw, expected_decoded, expected_ambiguous) in [
            (r"${x:-'$(rm -rf /)'}", "x:-$(rm -rf /)", false),
            (r"${x:-'`rm -rf /`'}", "x:-`rm -rf /`", false),
            (r"${x:-$'a[$(rm -rf /)]'}", "x:-a[$(rm -rf /)]", false),
            (r"${x:-$'a[\x24(rm -rf /)]'}", "x:-a[$(rm -rf /)]", false),
            (
                r"${x:-$'a[\UFFFFFFFF$(rm -rf /)]'}",
                "x:-a[$(rm -rf /)]",
                true,
            ),
            (r#"${x:-"\$(rm -rf /)"}"#, "x:-$(rm -rf /)", false),
            (r"${x:-'default'}", "x:-default", false),
        ] {
            let (decoded, ambiguous) = decode_parameter_expansion(raw, &mut acc);
            assert_eq!(decoded, expected_decoded, "{raw}");
            assert_eq!(ambiguous, expected_ambiguous, "{raw}");
        }
    }

    #[test]
    fn named_fd_redirection_with_quoted_or_expanded_subscript_emits_real_command() {
        for input in [
            r#"{a["0"]}>/dev/null git push --force origin main"#,
            r"{a['0']}>/dev/null git push --force origin main",
            r"{a[$'0']}>/dev/null git push --force origin main",
            r#"{a["a b"]}>/dev/null git push --force origin main"#,
            r"{a[$x]}>/dev/null git push --force origin main",
            r"{a[$(echo 0)]}>/dev/null git push --force origin main",
            r"{a[${x:-0}]}>/dev/null git push --force origin main",
            r"{a[${x:-]}]}>/dev/null git push --force origin main",
            r#"{a["0"]}</dev/null git push --force origin main"#,
        ] {
            let stage = tokenize_command(input);
            let words: Vec<&str> = stage.tokens.iter().map(|tok| tok.text.as_str()).collect();
            assert_eq!(
                words,
                vec!["git", "push", "--force", "origin", "main"],
                "input={input:?}"
            );
        }

        // Quoting outside `[...]` invalidates the named-fd prefix, matching Bash.
        for non_fd in [
            r#""{a[0]}">/dev/null echo ok"#,
            r#"{"a"[0]}>/dev/null echo ok"#,
            r#"{a[0]""}>/dev/null echo ok"#,
            r#""2">/dev/null echo ok"#,
        ] {
            let stage = tokenize_command(non_fd);
            assert_ne!(
                stage.tokens.first().map(|tok| tok.text.as_str()),
                Some("echo"),
                "quoted outer fd must remain a word token: {non_fd:?}"
            );
        }
    }
}
