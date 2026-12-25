//! Here-documents of a command line: their delimiters, and their bodies on the lines below.

use super::{NestedPayload, PayloadSource, ScanFrame, Scanner, ends_word, without_continuations};
use crate::policy::tokenizer::read_ansi_quote;

/// A here-document whose body begins after the end of the line.
pub(super) struct PendingHereDocument {
    delimiter: String,
    strips_tabs: bool,
    /// Whether the shell expands the body. A quote in the delimiter prevents that.
    is_expanded: bool,
    /// How many frames were open at the `<<`.
    frame_count: usize,
    /// Top-level `(pipeline_idx, stage_idx)` where `<<` appeared, if outside nested frames.
    owner: Option<(usize, usize)>,
}

impl<'a> Scanner<'a> {
    /// Read `<<` (or `<<-`, skipping `\<nl>` continuations) and the delimiter. The body follows
    /// after the end of the line.
    pub(super) fn open_here_document(&mut self) {
        self.take_continued_pair();
        let cont_before_dash = self.consume_continuations();
        let strips_tabs = self.peek(0) == Some('-');
        if strips_tabs {
            self.take(1);
        }
        self.scan.has_unclear_end |= cont_before_dash || self.continues_line();
        while matches!(self.peek(0), Some(' ' | '\t')) || self.continues_line() {
            if self.continues_line() {
                self.pos += 2;
            } else {
                self.take(1);
            }
        }
        let mut delimiter = String::new();
        let mut has_quotes = false;
        let mut quote = None;
        while let Some(ch) = self.peek(0) {
            match (quote, ch) {
                (None, _) if ends_word(ch) => break,
                (None, '$') if self.peek_after_continuations(1) == Some('\'') => {
                    has_quotes = true;
                    // For a shell without this kind of quote, the `$` belongs to the delimiter.
                    self.scan.has_unclear_end = true;
                    self.take_continued_pair();
                    let rest = self.chars.get(self.pos..).unwrap_or_default();
                    let ansi = read_ansi_quote(rest, &mut delimiter);
                    self.take(ansi.consumed);
                    continue;
                }
                (None, '$') if self.peek_after_continuations(1) == Some('"') => {
                    has_quotes = true;
                    // The same as above.
                    self.scan.has_unclear_end = true;
                    self.take(1);
                    self.consume_continuations();
                    continue;
                }
                (None, '\'' | '"') => {
                    has_quotes = true;
                    quote = Some(ch);
                }
                (Some(open), _) if ch == open => quote = None,
                (None | Some('"'), '\\') if self.continues_line() => {
                    self.pos += 2;
                    continue;
                }
                (None | Some('"'), '\\') => {
                    has_quotes = true;
                    self.take(1);
                    let next = self.peek(0);
                    if quote.is_some() && !matches!(next, Some('$' | '`' | '"' | '\\')) {
                        delimiter.push(ch);
                    }
                    delimiter.extend(next);
                }
                _ => {
                    // Shells read an expansion in a delimiter differently.
                    self.scan.has_unclear_end |= quote != Some('\'') && matches!(ch, '$' | '`');
                    delimiter.push(ch);
                }
            }
            self.take(1);
        }
        self.scan.has_unclear_end |= quote.is_some();
        let owner = self
            .stack
            .is_empty()
            .then_some((self.scan.pipelines.len(), self.pipeline.len()));
        self.pending_documents.push(PendingHereDocument {
            delimiter,
            strips_tabs,
            is_expanded: !has_quotes,
            frame_count: self.stack.len(),
            owner,
        });
    }

    /// Whether a shell that reads the `<<` at `pos` as a here-document, and not as a shift in
    /// `((...))`, can run something that this scan takes for text. That needs a line that ends the
    /// here-document, or a substitution in quotes, which mean nothing in its body.
    pub(super) fn can_hide_commands_in_here_document(&mut self) -> bool {
        let chars = self.chars;
        let Some(['<', '<', after_operator @ ..]) = chars.get(self.pos..) else {
            return false;
        };
        if !self.acc.charge(after_operator.len()) {
            return true;
        }

        let delimiter: Vec<char> = after_operator
            .iter()
            .copied()
            .skip_while(|ch| matches!(ch, '-' | ' ' | '\t'))
            .take_while(|ch| !ends_word(*ch))
            .collect();
        if delimiter.is_empty() {
            return false;
        }

        let mut has_substitution = false;
        let mut has_quotes = false;
        // The body begins on the next line.
        for line in after_operator.split(|ch| *ch == '\n').skip(1) {
            let without_tabs = line.iter().skip_while(|ch| **ch == '\t');
            if without_tabs.eq(&delimiter) {
                return true;
            }

            has_substitution |= (0..line.len()).any(|idx| match line.get(idx..) {
                // Arithmetic, which runs no command itself.
                Some(['$', '(', '(', ..]) => false,
                Some(['`', ..] | ['$', '(' | '\\', ..]) => true,
                _ => false,
            });
            has_quotes |= line.iter().any(|ch| matches!(ch, '\'' | '\\' | '#'));
        }
        has_substitution && has_quotes
    }

    /// The here-documents that were opened in the current frame and not read yet. Those of the text
    /// around a substitution begin after the line with its end.
    pub(super) fn take_documents_of_frame(&mut self) -> Vec<PendingHereDocument> {
        let frame_count = self.stack.len();
        let first = self
            .pending_documents
            .partition_point(|document| document.frame_count < frame_count);
        self.pending_documents.split_off(first)
    }

    /// Read the bodies that begin on this line, and scan them for substitutions.
    pub(super) fn read_here_documents(&mut self) {
        for document in self.take_documents_of_frame() {
            let body = self.skip_body(&document);
            if !self.acc.charge(body.len()) {
                return;
            }
            let text: String = if document.is_expanded {
                // Even in single quotes, the shell removes the end of a continued line here.
                let body: Vec<char> = without_continuations(body).collect();
                let nested = Scanner::new(&body, &mut *self.acc).run(Some(ScanFrame::HereDocument));
                self.scan.nested_payloads.extend(nested.nested_payloads);
                self.scan.has_command_substitution |= nested.has_command_substitution;
                self.scan.has_unclear_end |= nested.has_unclear_end;
                body.iter().collect()
            } else {
                body.iter().collect()
            };
            self.scan.nested_payloads.push(NestedPayload {
                text,
                source: PayloadSource::Input,
                owner: document.owner,
            });
        }
    }

    /// Skip the bodies in a substitution. They are read when its content is analyzed.
    pub(super) fn skip_here_documents(&mut self) {
        for document in self.take_documents_of_frame() {
            self.skip_body(&document);
        }
    }

    /// Move behind the line with the delimiter and return the lines before it.
    fn skip_body(&mut self, document: &PendingHereDocument) -> &'a [char] {
        let chars = self.chars;
        let start = self.pos;
        let delim_char_len = document.delimiter.chars().count();
        let max_tracked = delim_char_len.saturating_add(2);
        let mut logical_start = self.pos;
        let mut logical: Vec<char> = Vec::new();
        let mut logical_overflowed = false;
        let mut continues_line = false;

        while self.pos < chars.len() {
            let line_start = self.pos;
            if !continues_line {
                logical_start = line_start;
                logical.clear();
                logical_overflowed = false;
            }
            let rest = chars.get(line_start..).unwrap_or_default();
            let length = rest.iter().position(|ch| *ch == '\n');
            let line = rest.get(..length.unwrap_or(rest.len())).unwrap_or_default();
            self.pos = length.map_or(chars.len(), |length| line_start + length + 1);

            let backslashes = line.iter().rev().take_while(|ch| **ch == '\\').count();
            let line_continues = document.is_expanded && backslashes % 2 == 1;
            let content = if line_continues {
                line.get(..line.len().saturating_sub(1)).unwrap_or_default()
            } else {
                line
            };

            if continues_line {
                // On POSIX sh (`dash`), a physical line matching the delimiter closes the
                // here-document even when the preceding line ended in `\`.
                let physical_tabs = if document.strips_tabs {
                    line.iter().take_while(|ch| **ch == '\t').count()
                } else {
                    0
                };
                let physical_rest = line.get(physical_tabs..).unwrap_or_default();
                if matches_delimiter_exact(physical_rest, &document.delimiter) {
                    self.scan.has_unclear_end = true;
                }
            }

            if !logical_overflowed {
                let mut slice = content;
                if document.strips_tabs && logical.is_empty() {
                    let tabs = slice.iter().take_while(|ch| **ch == '\t').count();
                    slice = slice.get(tabs..).unwrap_or_default();
                }
                if logical.len().saturating_add(slice.len()) > max_tracked {
                    logical_overflowed = true;
                } else {
                    logical.extend_from_slice(slice);
                }
            }

            if line_continues {
                continues_line = true;
                continue;
            }

            if !logical_overflowed {
                let mut iter = logical.iter().copied();
                let begins_with_delimiter =
                    document.delimiter.chars().all(|ch| iter.next() == Some(ch));
                match iter.next() {
                    None if begins_with_delimiter => {
                        if continues_line {
                            // Bash collapses `\<nl>` before delimiter matching, whereas POSIX sh
                            // (`dash`) does not.
                            self.scan.has_unclear_end = true;
                        }
                        return chars.get(start..logical_start).unwrap_or_default();
                    }
                    // Some versions of bash accept this at the end of a substitution.
                    Some(')') if begins_with_delimiter => {
                        self.scan.has_unclear_end |= document.frame_count > 0;
                    }
                    _ => {}
                }
            }
            continues_line = false;
        }
        self.scan.has_unclear_end = true;
        chars.get(start..).unwrap_or_default()
    }
}

fn matches_delimiter_exact(line: &[char], delimiter: &str) -> bool {
    let mut iter = line.iter().copied();
    delimiter.chars().all(|ch| iter.next() == Some(ch)) && iter.next().is_none()
}
