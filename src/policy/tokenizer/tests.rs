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
