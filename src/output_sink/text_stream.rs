//! Turns the raw output of a program into plain text without secrets, chunk by chunk.

use oms_sdk::sanitize_terminal_text;

use super::OutputRedactor;

/// Longest terminal sequence. What follows in a longer one is text, so that a sequence without an
/// end cannot hold back or swallow the output of a program for good.
const MAX_SEQUENCE_BYTES: usize = 4 * 1024;

/// One output stream on its way to plain text.
///
/// Terminal sequences are removed before the redaction. They can stand anywhere, also in the middle
/// of a secret, as in the output of `grep --color`, and the secret is whole again without them.
pub(crate) struct TextStream {
    redactor: Option<Box<dyn OutputRedactor>>,
    /// End of the raw output that is not text yet.
    undecoded: Vec<u8>,
    /// Terminal sequence at the end of the decoded output that has not ended yet.
    sequence: String,
}

impl TextStream {
    pub(crate) fn new(redactor: Option<&dyn OutputRedactor>) -> Self {
        Self {
            redactor: redactor.map(OutputRedactor::new_stream),
            undecoded: Vec::new(),
            sequence: String::new(),
        }
    }

    /// The text that `raw` completes. An end that can still change follows with the next chunk.
    pub(crate) fn push(&mut self, raw: &[u8]) -> Vec<u8> {
        self.undecoded.extend_from_slice(raw);
        let unfinished = unfinished_end(&self.undecoded);
        self.take_text(unfinished)
    }

    /// The text that was still held back.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        let mut text = self.take_text(0);
        if let Some(redactor) = self.redactor {
            text.extend(redactor.finish());
        }
        text
    }

    /// Turn all but the last `unfinished` bytes into text. Those stay.
    fn take_text(&mut self, unfinished: usize) -> Vec<u8> {
        let finished = self.undecoded.len().saturating_sub(unfinished);
        let rest = self.undecoded.split_off(finished);
        let bytes = std::mem::replace(&mut self.undecoded, rest);
        let decoded = String::from_utf8_lossy(&bytes);
        let mut text = std::mem::take(&mut self.sequence);
        if decoded.contains('\r') {
            text.push_str(&decoded.replace("\r\n", "\n").replace('\r', "\n"));
        } else {
            text.push_str(&decoded);
        }

        let plain = self.without_sequences(&text);
        match self.redactor.as_mut() {
            Some(redactor) => redactor.push_chunk(plain.as_bytes()),
            None => plain.into_bytes(),
        }
    }

    /// `text` without control characters and terminal sequences. One without an end is kept for the
    /// next chunk.
    fn without_sequences(&mut self, text: &str) -> String {
        let mut plain = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find(begins_sequence) {
            let (before, sequence) = rest.split_at(start);
            plain.push_str(&sanitize_terminal_text(before));

            let length = sequence_length(sequence);
            if length.is_none() && sequence.len() < MAX_SEQUENCE_BYTES {
                sequence.clone_into(&mut self.sequence);
                return plain;
            }

            let end = length.unwrap_or(sequence.len()).min(MAX_SEQUENCE_BYTES);
            rest = sequence
                .get(sequence.ceil_char_boundary(end)..)
                .unwrap_or_default();
        }

        plain.push_str(&sanitize_terminal_text(rest));
        plain
    }
}

/// Whether a terminal sequence begins with `ch`: the escape character, or a control character that
/// stands for it and the character behind it.
fn begins_sequence(ch: char) -> bool {
    ch == '\x1b' || short_introducer(ch).is_some()
}

/// The character that follows the escape character in the long form of the introducer `ch`.
fn short_introducer(ch: char) -> Option<char> {
    match ch {
        '\u{90}' => Some('P'),
        '\u{98}' => Some('X'),
        '\u{9b}' => Some('['),
        '\u{9d}' => Some(']'),
        '\u{9e}' => Some('^'),
        '\u{9f}' => Some('_'),
        _ => None,
    }
}

/// Length in bytes of the terminal sequence at the start of `text`, or `None` if it does not end
/// there. Sequences are the same ones that [`sanitize_terminal_text`] removes.
fn sequence_length(text: &str) -> Option<usize> {
    let mut chars = text.chars();
    let first = chars.next()?;
    let introducer = match short_introducer(first) {
        Some(introducer) => introducer,
        None => chars.next()?,
    };
    let body = chars.as_str();
    let body_length = match introducer {
        '[' => body
            .find(|ch: char| ('@'..='~').contains(&ch))
            .map(|at| at.saturating_add(1)),
        ']' => string_length(body, true),
        'P' | 'X' | '^' | '_' => string_length(body, false),
        ' '..='~' => Some(0),
        // The escape character stands alone.
        _ => return Some(first.len_utf8()),
    }?;
    let head_length = text.len().saturating_sub(body.len());
    Some(head_length.saturating_add(body_length))
}

/// Length in bytes of a string inside a terminal sequence, with its terminator.
fn string_length(body: &str, ends_at_bell: bool) -> Option<usize> {
    body.char_indices().find_map(|(at, ch)| {
        let terminator_length = match ch {
            '\x07' if ends_at_bell => 1,
            '\u{9c}' => 2,
            '\x1b' if body.get(at..)?.starts_with("\x1b\\") => 2,
            _ => return None,
        };
        Some(at.saturating_add(terminator_length))
    })
}

/// How many bytes at the end can only be read together with the next ones: a carriage return that
/// may belong to a line break, or a part of a character.
fn unfinished_end(bytes: &[u8]) -> usize {
    if bytes.ends_with(b"\r") {
        return 1;
    }

    let rest = bytes
        .utf8_chunks()
        .last()
        .map_or(&[][..], |chunk| chunk.invalid());
    let is_unfinished = str::from_utf8(rest).is_err_and(|error| error.error_len().is_none());
    if is_unfinished { rest.len() } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_end_that_can_still_change_is_held_back() {
        for (bytes, expected) in [
            (&b"text"[..], 0),
            (b"text\r", 1),
            (b"text\r\n", 0),
            (b"a\xe2\x82", 2),
            (b"a\xff", 0),
            (b"", 0),
        ] {
            assert_eq!(unfinished_end(bytes), expected, "{bytes:?}");
        }
    }

    #[derive(Clone)]
    struct SecretWord(String);

    impl OutputRedactor for SecretWord {
        fn new_stream(&self) -> Box<dyn OutputRedactor> {
            Box::new(Self(String::new()))
        }

        fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
            self.0.push_str(&String::from_utf8_lossy(chunk));
            Vec::new()
        }

        fn finish(self: Box<Self>) -> Vec<u8> {
            self.0.replace("SECRET", "***").into_bytes()
        }
    }

    fn text_of(chunks: &[&[u8]], redactor: Option<&dyn OutputRedactor>) -> String {
        let mut stream = TextStream::new(redactor);
        let mut text = Vec::new();
        for chunk in chunks {
            text.extend(stream.push(chunk));
        }
        text.extend(stream.finish());
        String::from_utf8(text).expect("text")
    }

    #[test]
    fn text_does_not_depend_on_where_the_output_is_split() {
        let raw = "a\r\nb\rc\u{20ac}\x1b[1;31md\x1b[0m SEC\x1b[1mR\x1b[0mET \
                   \x1b]0;title\x07e\x1b]8;;http://x\x1b\\f\x1b]8;;\x1b\\\x1bPq\x07#\x1b\\\
                   \u{9b}1mg\u{9d}0;t\u{9c}h\x1b7i\x1b\nj\x1b\u{20ac}"
            .as_bytes();
        let expected = "a\nb\nc\u{20ac}d *** efghi\nj\u{20ac}";
        let redactor = SecretWord(String::new());
        for split in 0..=raw.len() {
            let (first, second) = raw.split_at(split);
            let text = text_of(&[first, second], Some(&redactor));
            assert_eq!(text, expected, "split={split}");
        }
        let single_bytes: Vec<&[u8]> = raw.chunks(1).collect();
        assert_eq!(text_of(&single_bytes, Some(&redactor)), expected);
        assert_eq!(
            text_of(&[raw], None),
            sanitize_terminal_text(
                &String::from_utf8_lossy(raw)
                    .replace("\r\n", "\n")
                    .replace('\r', "\n")
            )
        );
    }

    #[test]
    fn a_sequence_without_an_end_does_not_hide_the_rest() {
        for introducer in ["\x1b]", "\x1b[", "\u{9d}"] {
            let filler = "\u{e9}".repeat(MAX_SEQUENCE_BYTES);
            let raw = format!("before {introducer}{filler} after");
            let whole = text_of(&[raw.as_bytes()], None);
            assert!(whole.starts_with("before \u{e9}"), "{introducer:?}");
            assert!(whole.ends_with("\u{e9} after"), "{introducer:?}");

            for size in [1, 7, 1000] {
                let chunks: Vec<&[u8]> = raw.as_bytes().chunks(size).collect();
                assert_eq!(text_of(&chunks, None), whole, "{introducer:?} {size}");
            }
        }
    }
}
