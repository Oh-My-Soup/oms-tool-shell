//! Splits one pipeline stage into words, without its redirections, and expands `$IFS`.

use std::{iter::Peekable, mem, slice};

use super::{
    launcher::{is_env_assignment, is_variable_name},
    structure_scan::is_blank,
};

#[expect(
    clippy::struct_excessive_bools,
    reason = "a word can have any combination of them"
)]
#[derive(Debug, Clone, Default)]
pub(super) struct ShellToken {
    pub(super) text: String,
    /// Whether this is a `(` or `)` that groups commands, and not a word.
    pub(super) is_operator: bool,
    pub(super) has_var_expansion: bool,
    /// Whether an expansion stands outside of quotes, so that it can become several words.
    pub(super) has_unquoted_expansion: bool,
    pub(super) has_unquoted_ifs: bool,
    /// Whether the shell may replace the word by others, as in `r?` and `{rm,-rf}`.
    pub(super) has_pattern: bool,
}

#[derive(Default)]
pub(super) struct TokenizedStage {
    pub(super) tokens: Vec<ShellToken>,
    /// The words after `<<<`, without their quotes.
    pub(super) here_strings: Vec<String>,
    pub(super) has_here_document: bool,
    /// Whether the stage ends with a `)`, which is not among the tokens.
    pub(super) ends_with_paren: bool,
    /// Files that the stage opens for writing, and descriptors that it copies.
    pub(super) output_files: Vec<String>,
    /// How many tokens stand before each `&>`. A shell without this operator, such as `dash`,
    /// reads `a &>file b` as `a & >file b`, so another command begins there.
    pub(super) ampersand_positions: Vec<usize>,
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

/// Replace unquoted `$IFS` / `${IFS}` with ASCII spaces so obfuscated commands like
/// `rm${IFS}-rf${IFS}/` can be recursively re-classified as `rm -rf /`.
pub(super) fn expand_unquoted_ifs(stage: &str) -> String {
    let chars: Vec<char> = stage.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(stage.len());
    let mut in_single = false;
    let mut in_double = false;

    while let Some(&ch) = chars.get(i) {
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

/// Split a command into words as the shell does, but without expanding anything.
///
/// The target of a redirection is no word of the command, wherever it stands: `>&2 rm x` runs `rm`.
pub(super) fn tokenize_command(stage: &str) -> TokenizedStage {
    let chars: Vec<char> = stage.chars().collect();
    let mut tokenizer = Tokenizer::default();
    let mut i = 0usize;
    while i < chars.len() {
        i += tokenizer.read(&chars, i);
    }
    tokenizer.finish()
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

#[derive(Default)]
struct Tokenizer {
    stage: TokenizedStage,
    word: ShellToken,
    /// Whether a word has begun. It can be empty, as in `""`.
    in_word: bool,
    /// Whether part of the word is quoted, so that it is no descriptor of a redirection.
    is_quoted: bool,
    /// Whether an unquoted `{` is open in the word.
    in_braces: bool,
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

impl Tokenizer {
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
        }
        match (ch, next) {
            ('\\', Some(escaped)) => {
                self.push_quoted(escaped);
                return 2;
            }
            ('\'', _) => self.open_quote(Quote::Single),
            ('"', _) => self.open_quote(Quote::Double),
            ('$', Some('\'')) => {
                self.push_quoted_text();
                return 2 + read_ansi_quote(
                    after.get(1..).unwrap_or_default(),
                    &mut self.word.text,
                );
            }
            // Bash translates the text in `$"…"`, which changes nothing without a catalog.
            ('$', Some('"')) => {}
            // A substitution is part of the word around it.
            ('$' | '<' | '>', Some('(')) => {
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
            is_operator: true,
            ..ShellToken::default()
        });
    }

    /// Read the operator that `rest` begins with. The next word is its target.
    fn read_redirect(&mut self, rest: &[char]) -> usize {
        // `2>` and `{fd}>` name the descriptor of the redirection.
        let text = self.word.text.as_str();
        let is_descriptor = !self.is_quoted
            && self.array != Some(ArrayPart::End)
            && (text.chars().all(|ch| ch.is_ascii_digit())
                || text
                    .strip_prefix('{')
                    .and_then(|name| name.strip_suffix('}'))
                    .is_some_and(is_variable_name));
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
        self.in_word = true;
        self.is_quoted = true;
    }

    fn drop_word(&mut self) {
        self.word = ShellToken::default();
        self.in_word = false;
        self.is_quoted = false;
        self.in_braces = false;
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
            Some(RedirectTarget::Output) => self.stage.output_files.push(word.text),
            Some(RedirectTarget::HereString) => self.stage.here_strings.push(word.text),
            Some(RedirectTarget::Other) => {}
        }
    }

    fn finish(mut self) -> TokenizedStage {
        self.end_word();
        let is_closing_paren = |token: &ShellToken| token.is_operator && token.text == ")";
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

/// Decode the text of `$'…'` up to the closing quote. Returns how many characters were used.
fn read_ansi_quote(rest: &[char], text: &mut String) -> usize {
    let mut chars = rest.iter().peekable();
    while let Some(&ch) = chars.next() {
        match ch {
            '\'' => break,
            '\\' => text.extend(read_ansi_escape(&mut chars)),
            _ => text.push(ch),
        }
    }
    rest.len() - chars.len()
}

/// Decode the escape after a backslash.
fn read_ansi_escape(chars: &mut Peekable<slice::Iter<'_, char>>) -> Option<char> {
    let escape = *chars.next()?;
    let (radix, max_digits, mut value) = match escape {
        'x' => (16, 2, 0),
        'u' => (16, 4, 0),
        'U' => (16, 8, 0),
        '0'..='7' => (8, 2, escape.to_digit(8)?),
        'n' => return Some('\n'),
        't' => return Some('\t'),
        other => return Some(other),
    };
    for _ in 0..max_digits {
        let Some(digit) = chars.peek().and_then(|ch| ch.to_digit(radix)) else {
            break;
        };
        chars.next();
        value = value * radix + digit;
    }
    char::from_u32(value)
}
