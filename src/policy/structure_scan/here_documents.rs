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
}

impl<'a> Scanner<'a> {
    /// Read `<<` and the delimiter. The body follows after the end of the line.
    pub(super) fn open_here_document(&mut self) {
        self.take(2);
        let strips_tabs = self.peek(0) == Some('-');
        if strips_tabs {
            self.take(1);
        }
        // The `-` could stand on the next line.
        self.scan.has_unclear_end |= self.continues_line();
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
                (None, '$') if self.peek(1) == Some('\'') => {
                    has_quotes = true;
                    self.take(2);
                    let rest = self.chars.get(self.pos..).unwrap_or_default();
                    let (consumed, has_ambiguous) = read_ansi_quote(rest, &mut delimiter);
                    let closed =
                        consumed > 0 && rest.get(consumed.saturating_sub(1)) == Some(&'\'');
                    self.scan.has_unclear_end |= !closed || has_ambiguous;
                    self.take(consumed);
                    continue;
                }
                (None, '$') if self.peek(1) == Some('"') => {
                    has_quotes = true;
                    self.take(1);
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
        self.pending_documents.push(PendingHereDocument {
            delimiter,
            strips_tabs,
            is_expanded: !has_quotes,
            frame_count: self.stack.len(),
        });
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
        let mut continues_line = false;
        while self.pos < chars.len() {
            let line_start = self.pos;
            let rest = chars.get(line_start..).unwrap_or_default();
            let length = rest.iter().position(|ch| *ch == '\n');
            let line = rest.get(..length.unwrap_or(rest.len())).unwrap_or_default();
            self.pos = length.map_or(chars.len(), |length| line_start + length + 1);

            let tabs = if document.strips_tabs {
                line.iter().take_while(|ch| **ch == '\t').count()
            } else {
                0
            };
            if !continues_line {
                let mut rest = line.iter().skip(tabs).copied();
                let begins_with_delimiter =
                    document.delimiter.chars().all(|ch| rest.next() == Some(ch));
                match rest.next() {
                    None if begins_with_delimiter => {
                        return chars.get(start..line_start).unwrap_or_default();
                    }
                    // Some versions of bash accept this at the end of a substitution.
                    Some(')') if begins_with_delimiter => {
                        self.scan.has_unclear_end |= document.frame_count > 0;
                    }
                    _ => {}
                }
            }
            let backslashes = line.iter().rev().take_while(|ch| **ch == '\\').count();
            continues_line = document.is_expanded && backslashes % 2 == 1;
        }
        self.scan.has_unclear_end = true;
        chars.get(start..).unwrap_or_default()
    }
}
