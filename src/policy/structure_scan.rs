//! Splits a command line into pipelines and finds substitutions, redirections and background jobs.

use super::risk::AnalysisAccumulator;

pub(super) struct ShellScan {
    pub(super) pipelines: Vec<Vec<String>>,
    pub(super) nested_payloads: Vec<String>,
    pub(super) has_command_substitution: bool,
    pub(super) has_output_redirection: bool,
    pub(super) has_backgrounding: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFrame {
    SingleQuote,
    DoubleQuote,
    CmdSubst {
        start_idx: usize,
        paren_depth: usize,
    },
    ArithSubst {
        paren_depth: usize,
    },
    Backtick {
        start_idx: usize,
    },
}

fn previous_char(chars: &[char], idx: usize) -> Option<char> {
    idx.checked_sub(1)
        .and_then(|previous| chars.get(previous))
        .copied()
}

/// Stack-based quote- and substitution-aware scan splitting a command line into list clauses
/// (`;`, `&&`, `||`, `\n`) and pipelines (`|`, `|&`), tracking nested `$(...)` quote stacks,
/// and extracting `$(...)`, `` `...` ``, `<(...)`/`>(...)`, and `<<<` payloads for recursive analysis.
/// Nested payloads come innermost first. Payloads that exceed the work limit of `acc` are left out.
pub(super) fn scan_shell_structure(cmd: &str, acc: &mut AnalysisAccumulator) -> ShellScan {
    let chars: Vec<char> = cmd.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut stack: Vec<ScanFrame> = Vec::new();

    let mut pipelines: Vec<Vec<String>> = Vec::new();
    let mut current_pipeline: Vec<String> = Vec::new();
    let mut current_stage = String::new();
    let mut nested_payloads: Vec<String> = Vec::new();

    let mut has_command_substitution = false;
    let mut has_output_redirection = false;
    let mut has_backgrounding = false;

    while let Some(&ch) = chars.get(i) {
        match stack.last().copied() {
            Some(ScanFrame::SingleQuote) => {
                current_stage.push(ch);
                if ch == '\'' {
                    stack.pop();
                }
                i += 1;
                continue;
            }
            Some(ScanFrame::DoubleQuote) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    stack.pop();
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::Backtick { start_idx }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '`' {
                    if acc.charge(i - start_idx) {
                        #[expect(
                            clippy::indexing_slicing,
                            reason = "start_idx is where the scan resumed after the opener, and i never moves back and stays below len"
                        )]
                        let payload: String = chars[start_idx..i].iter().collect();
                        nested_payloads.push(payload);
                    }
                    stack.pop();
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::ArithSubst { paren_depth }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '\'' {
                    stack.push(ScanFrame::SingleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    stack.push(ScanFrame::DoubleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                if ch == '(' {
                    if let Some(ScanFrame::ArithSubst { paren_depth: depth }) = stack.last_mut() {
                        *depth += 1;
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ')' {
                    if paren_depth > 0 {
                        if let Some(ScanFrame::ArithSubst { paren_depth: depth }) = stack.last_mut()
                        {
                            *depth -= 1;
                        }
                        current_stage.push(ch);
                        i += 1;
                    } else if chars.get(i + 1) == Some(&')') {
                        stack.pop();
                        current_stage.push_str("))");
                        i += 2;
                    } else {
                        stack.pop();
                        current_stage.push(ch);
                        i += 1;
                    }
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            Some(ScanFrame::CmdSubst {
                start_idx,
                paren_depth,
            }) => {
                if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                    current_stage.push(ch);
                    current_stage.push(next);
                    i += 2;
                    continue;
                }
                if ch == '\'' {
                    stack.push(ScanFrame::SingleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    stack.push(ScanFrame::DoubleQuote);
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '`' {
                    has_command_substitution = true;
                    stack.push(ScanFrame::Backtick { start_idx: i + 1 });
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '$' && chars.get(i + 1) == Some(&'(') {
                    if chars.get(i + 2) == Some(&'(') {
                        stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                        current_stage.push_str("$((");
                        i += 3;
                    } else {
                        has_command_substitution = true;
                        stack.push(ScanFrame::CmdSubst {
                            start_idx: i + 2,
                            paren_depth: 0,
                        });
                        current_stage.push_str("$(");
                        i += 2;
                    }
                    continue;
                }
                if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
                    has_command_substitution = true;
                    stack.push(ScanFrame::CmdSubst {
                        start_idx: i + 2,
                        paren_depth: 0,
                    });
                    current_stage.push(ch);
                    current_stage.push('(');
                    i += 2;
                    continue;
                }
                if ch == '(' {
                    if let Some(ScanFrame::CmdSubst {
                        paren_depth: depth, ..
                    }) = stack.last_mut()
                    {
                        *depth += 1;
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ')' {
                    if paren_depth > 0 {
                        if let Some(ScanFrame::CmdSubst {
                            paren_depth: depth, ..
                        }) = stack.last_mut()
                        {
                            *depth -= 1;
                        }
                    } else {
                        if acc.charge(i - start_idx) {
                            #[expect(
                                clippy::indexing_slicing,
                                reason = "start_idx is where the scan resumed after the opener, and i never moves back and stays below len"
                            )]
                            let payload: String = chars[start_idx..i].iter().collect();
                            nested_payloads.push(payload);
                        }
                        stack.pop();
                    }
                    current_stage.push(ch);
                    i += 1;
                    continue;
                }
                current_stage.push(ch);
                i += 1;
                continue;
            }
            None => {}
        }

        // Top-level unquoted context (`stack.is_empty()`).
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            current_stage.push(ch);
            current_stage.push(next);
            i += 2;
            continue;
        }

        if ch == '\'' {
            stack.push(ScanFrame::SingleQuote);
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '"' {
            stack.push(ScanFrame::DoubleQuote);
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '#' && previous_char(&chars, i).is_none_or(char::is_whitespace) {
            // Comment until newline.
            while chars.get(i).is_some_and(|next| *next != '\n') {
                i += 1;
            }
            continue;
        }

        if ch == '`' {
            has_command_substitution = true;
            stack.push(ScanFrame::Backtick { start_idx: i + 1 });
            current_stage.push(ch);
            i += 1;
            continue;
        }

        if ch == '$' && chars.get(i + 1) == Some(&'(') {
            if chars.get(i + 2) == Some(&'(') {
                stack.push(ScanFrame::ArithSubst { paren_depth: 0 });
                current_stage.push_str("$((");
                i += 3;
            } else {
                has_command_substitution = true;
                stack.push(ScanFrame::CmdSubst {
                    start_idx: i + 2,
                    paren_depth: 0,
                });
                current_stage.push_str("$(");
                i += 2;
            }
            continue;
        }

        // Process substitution: `<(...)` or `>(...)`
        if matches!(ch, '<' | '>') && chars.get(i + 1) == Some(&'(') {
            has_command_substitution = true;
            stack.push(ScanFrame::CmdSubst {
                start_idx: i + 2,
                paren_depth: 0,
            });
            current_stage.push(ch);
            current_stage.push('(');
            i += 2;
            continue;
        }

        // Here-string `<<<`: capture its payload for recursive classification!
        if ch == '<' && chars.get(i + 1) == Some(&'<') && chars.get(i + 2) == Some(&'<') {
            current_stage.push_str("<<<");
            i += 3;
            let (raw_slice, payload, next_i) = extract_herestring_word(&chars, i);
            current_stage.push_str(&raw_slice);
            if !payload.trim().is_empty() {
                nested_payloads.push(payload);
            }
            i = next_i;
            continue;
        }

        // Output redirection: `>`, `>>`, `>|`, `&>`, `&>>` (excluding harmless fd dups like `2>&1`, `>&2`, `>&-`).
        if ch == '>' {
            let is_fd_dup = chars.get(i + 1) == Some(&'&')
                && chars
                    .get(i + 2)
                    .is_some_and(|next| next.is_ascii_digit() || *next == '-');
            if !is_fd_dup {
                has_output_redirection = true;
            }
            current_stage.push(ch);
            i += 1;
            continue;
        }

        // Pipe (`|` or `|&`) vs logical OR (`||`).
        if ch == '|' {
            if chars.get(i + 1) == Some(&'|') {
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 2;
                continue;
            }
            let trimmed = current_stage.trim().to_owned();
            if !trimmed.is_empty() {
                current_pipeline.push(trimmed);
            }
            current_stage.clear();
            i += if chars.get(i + 1) == Some(&'&') { 2 } else { 1 };
            continue;
        }

        // Background (`&`) vs logical AND (`&&`) vs combined redirect (`&>`).
        if ch == '&' {
            if chars.get(i + 1) == Some(&'&') {
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'>') {
                has_output_redirection = true;
                current_stage.push(ch);
                current_stage.push('>');
                i += 2;
                continue;
            }
            let prev_is_redir = matches!(previous_char(&chars, i), Some('>' | '<'));
            if !prev_is_redir {
                has_backgrounding = true;
                push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
                i += 1;
                continue;
            }
        }

        // Clause separators (`;` and `\n`).
        if ch == ';' || ch == '\n' {
            push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);
            i += 1;
            continue;
        }

        current_stage.push(ch);
        i += 1;
    }

    // Extract any unclosed substitutions so malformed payloads are still analyzed fail-closed.
    for frame in stack.into_iter().rev() {
        let (ScanFrame::CmdSubst { start_idx, .. } | ScanFrame::Backtick { start_idx }) = frame
        else {
            continue;
        };
        if start_idx < len && acc.charge(len - start_idx) {
            nested_payloads.push(chars.iter().skip(start_idx).collect());
        }
    }

    push_stage_and_pipeline(&mut current_stage, &mut current_pipeline, &mut pipelines);

    ShellScan {
        pipelines,
        nested_payloads,
        has_command_substitution,
        has_output_redirection,
        has_backgrounding,
    }
}

/// Extract a single here-string word following `<<<`, returning `(raw_chars, unquoted_payload, next_idx)`.
fn extract_herestring_word(chars: &[char], start: usize) -> (String, String, usize) {
    let mut i = start;
    let mut raw = String::new();
    let mut payload = String::new();

    while let Some(&blank @ (' ' | '\t')) = chars.get(i) {
        raw.push(blank);
        i += 1;
    }

    let mut in_single = false;
    let mut in_double = false;
    while let Some(&ch) = chars.get(i) {
        if in_single {
            raw.push(ch);
            if ch == '\'' {
                in_single = false;
            } else {
                payload.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
                raw.push(ch);
                raw.push(next);
                payload.push(next);
                i += 2;
                continue;
            }
            raw.push(ch);
            if ch == '"' {
                in_double = false;
            } else {
                payload.push(ch);
            }
            i += 1;
            continue;
        }
        if let ('\\', Some(&next)) = (ch, chars.get(i + 1)) {
            raw.push(ch);
            raw.push(next);
            payload.push(next);
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            raw.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            raw.push(ch);
            i += 1;
            continue;
        }
        if ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '>' | '<' | ')') {
            break;
        }
        raw.push(ch);
        payload.push(ch);
        i += 1;
    }
    (raw, payload, i)
}

fn push_stage_and_pipeline(
    current_stage: &mut String,
    current_pipeline: &mut Vec<String>,
    pipelines: &mut Vec<Vec<String>>,
) {
    let trimmed = current_stage.trim().to_owned();
    if !trimmed.is_empty() {
        current_pipeline.push(trimmed);
    }
    current_stage.clear();
    if !current_pipeline.is_empty() {
        pipelines.push(std::mem::take(current_pipeline));
    }
}
