//! Control characters that a shell command must not contain.

use oms_sdk::is_bidi_control;

/// Detect forbidden control characters: NUL, raw ESC, non-whitespace C0/C1 controls,
/// and Unicode bidirectional override/isolate/embedding characters.
pub(crate) fn detect_blocked_control_chars(cmd: &str) -> Option<String> {
    for ch in cmd.chars() {
        let cp = ch as u32;
        if ch == '\0' {
            return Some("NUL byte (U+0000)".to_owned());
        }
        if ch == '\x1b' {
            return Some("raw ESC escape character (U+001B)".to_owned());
        }
        if is_bidi_control(ch) {
            return Some(format!(
                "Unicode bidirectional control character (U+{cp:04X})"
            ));
        }
        if (cp < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || cp == 0x7F {
            return Some(format!("non-POSIX C0 control character (U+{cp:04X})"));
        }
        if (0x80..=0x9F).contains(&cp) {
            return Some(format!("C1 control character (U+{cp:04X})"));
        }
    }
    None
}
