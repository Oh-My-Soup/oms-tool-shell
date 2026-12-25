//! Turns the raw output of a program into plain text without secrets, chunk by chunk.

use oms_sdk::sanitize_terminal_text;

use super::OutputRedactor;

/// One output stream on its way to plain text.
///
/// Terminal sequences are removed before the redaction. They can stand anywhere, also in the middle
/// of a secret, as in the output of `grep --color`, and the secret is whole again without them.
pub(crate) struct TextStream {
    redactor: Option<Box<dyn OutputRedactor>>,
    /// End of the raw output that is not text yet.
    undecoded: Vec<u8>,
}

impl TextStream {
    pub(crate) fn new(redactor: Option<&dyn OutputRedactor>) -> Self {
        Self {
            redactor: redactor.map(OutputRedactor::new_stream),
            undecoded: Vec::new(),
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

    /// Decode all but the last `unfinished` bytes, which stay.
    fn take_text(&mut self, unfinished: usize) -> Vec<u8> {
        let finished = self.undecoded.len().saturating_sub(unfinished);
        let rest = self.undecoded.split_off(finished);
        let bytes = std::mem::replace(&mut self.undecoded, rest);
        let text = String::from_utf8_lossy(&bytes);
        let plain = if text.contains('\r') {
            sanitize_terminal_text(&text.replace("\r\n", "\n").replace('\r', "\n"))
        } else {
            sanitize_terminal_text(&text)
        };

        match self.redactor.as_mut() {
            Some(redactor) => redactor.push_chunk(plain.as_bytes()),
            None => plain.into_bytes(),
        }
    }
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

    #[test]
    fn text_does_not_depend_on_where_the_output_is_split() {
        let raw = "a\r\nb\rc\u{20ac}\u{1b}[1md\u{1b}[0m".as_bytes();
        for split in [2, 5, 7, 8] {
            let mut stream = TextStream::new(None);
            let (first, second) = raw.split_at(split);
            let mut text = stream.push(first);
            text.extend(stream.push(second));
            text.extend(stream.finish());
            assert_eq!(text, "a\nb\nc\u{20ac}d".as_bytes(), "split={split}");
        }
    }
}
