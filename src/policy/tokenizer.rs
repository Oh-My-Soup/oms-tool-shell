//! Splits one pipeline stage into words, without its redirections, and expands `$IFS`.

#[derive(Debug, Clone)]
pub(super) struct ShellToken {
    pub(super) text: String,
    pub(super) has_var_expansion: bool,
    pub(super) has_unquoted_ifs: bool,
}

pub(super) struct TokenizedStage {
    pub(super) tokens: Vec<ShellToken>,
    pub(super) has_herestring: bool,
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

/// Tokenize a single shell command stage into arguments with expansion metadata,
/// splitting unquoted grouping parentheses `(`, `)` and skipping redirection operators
/// and their immediate target tokens so command/arg inspection stays accurate.
pub(super) fn tokenize_command(stage: &str) -> TokenizedStage {
    let chars: Vec<char> = stage.chars().collect();
    let mut i = 0usize;
    let mut raw_tokens: Vec<ShellToken> = Vec::new();
    let mut cur = String::new();
    let mut cur_var = false;
    let mut cur_ifs = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut subst_paren_depth = 0usize;
    let mut has_herestring = false;

    let flush_cur =
        |raw: &mut Vec<ShellToken>, text: &mut String, has_var: &mut bool, has_ifs: &mut bool| {
            if !text.is_empty() {
                raw.push(ShellToken {
                    text: std::mem::take(text),
                    has_var_expansion: *has_var,
                    has_unquoted_ifs: *has_ifs,
                });
                *has_var = false;
                *has_ifs = false;
            }
        };

    while let Some(&ch) = chars.get(i) {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                cur.push(next);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                if starts_var_expansion(&chars, i) {
                    cur_var = true;
                }
                cur.push(ch);
            }
            i += 1;
            continue;
        }

        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            cur.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() && subst_paren_depth == 0 {
            flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
            i += 1;
            continue;
        }

        // Preserve `$(...)`, `<(...)`, `>(...)` as part of the current token rather than splitting parens.
        if (ch == '$' || ch == '<' || ch == '>') && chars.get(i + 1) == Some(&'(') {
            if ch == '$' {
                cur_var = true;
            }
            subst_paren_depth += 1;
            cur.push(ch);
            cur.push('(');
            i += 2;
            continue;
        }

        // Split unquoted subshell grouping parentheses `(` and `)` into standalone tokens!
        if ch == '(' {
            if subst_paren_depth > 0 {
                subst_paren_depth += 1;
                cur.push(ch);
            } else {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
                raw_tokens.push(ShellToken {
                    text: "(".to_owned(),
                    has_var_expansion: false,
                    has_unquoted_ifs: false,
                });
            }
            i += 1;
            continue;
        }
        if ch == ')' {
            if subst_paren_depth > 0 {
                subst_paren_depth -= 1;
                cur.push(ch);
            } else {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
                raw_tokens.push(ShellToken {
                    text: ")".to_owned(),
                    has_var_expansion: false,
                    has_unquoted_ifs: false,
                });
            }
            i += 1;
            continue;
        }

        if matches!(ch, '>' | '<') && subst_paren_depth == 0 {
            if !cur.is_empty() && !cur.chars().all(|digit| digit.is_ascii_digit()) {
                flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);
            } else {
                cur.clear();
                cur_var = false;
                cur_ifs = false;
            }
            // Consume redirection operator token (`>`, `>>`, `<<<`, `2>&1`, etc.)
            let mut op = String::new();
            op.push(ch);
            i += 1;
            while let Some(&next @ ('>' | '<' | '&' | '|' | '-')) = chars.get(i) {
                op.push(next);
                i += 1;
            }
            if op == "<<<" {
                has_herestring = true;
            }
            raw_tokens.push(ShellToken {
                text: op,
                has_var_expansion: false,
                has_unquoted_ifs: false,
            });
            continue;
        }

        if ch == '$' {
            if starts_ifs_expansion(&chars, i) {
                cur_ifs = true;
                cur_var = true;
            } else if starts_var_expansion(&chars, i) {
                cur_var = true;
            }
        }

        cur.push(ch);
        i += 1;
    }

    flush_cur(&mut raw_tokens, &mut cur, &mut cur_var, &mut cur_ifs);

    // Filter out redirection operators and their target filenames.
    let mut filtered = Vec::with_capacity(raw_tokens.len());
    let mut idx = 0usize;
    while let Some(tok) = raw_tokens.get(idx) {
        if tok.text.starts_with('>') || tok.text.starts_with('<') || tok.text.starts_with("&>") {
            // If redirection has no attached target (like `>` followed by `out.txt`), skip target too.
            if matches!(
                tok.text.as_str(),
                ">" | ">>" | ">|" | "<" | "<<" | "<<<" | "&>" | "&>>"
            ) {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        filtered.push(tok.clone());
        idx += 1;
    }

    // Trim trailing standalone grouping delimiters `)` / `}` so `(rm -rf /)` exposes `/` cleanly.
    while matches!(
        filtered.last().map(|tok| tok.text.as_str()),
        Some(")" | "}")
    ) {
        filtered.pop();
    }

    TokenizedStage {
        tokens: filtered,
        has_herestring,
    }
}
