//! Unit tests for [`super::expand_session_aliases`].

use std::collections::BTreeMap;

use oms_sdk::SdkError;

use super::{AliasExpander, MAX_ALIAS_EXPANSION_STEPS, expand_session_aliases};

fn make_aliases(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|&(name, body)| (name.to_owned(), body.to_owned()))
        .collect()
}

#[test]
fn expands_repeated_alias_occurrences_and_terminates_self_recursion_per_site() {
    let aliases = make_aliases(&[("gp", "git push"), ("r", "rm"), ("ls", "ls --color=auto")]);
    assert_eq!(
        expand_session_aliases("gp --version && gp --force origin main", &aliases)
            .expect("expand repeated gp"),
        "git push --version && git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("r --version && r -rf /", &aliases).expect("expand repeated r"),
        "rm --version && rm -rf /"
    );
    assert_eq!(
        expand_session_aliases("ls -la && ls /tmp", &aliases).expect("expand self-recursive"),
        "ls --color=auto -la && ls --color=auto /tmp"
    );
}

#[test]
fn fails_closed_when_alias_chain_exceeds_depth_limit() {
    let six_hops = make_aliases(&[
        ("a1", "a2"),
        ("a2", "a3"),
        ("a3", "a4"),
        ("a4", "a5"),
        ("a5", "a6"),
        ("a6", "git push"),
    ]);
    assert_eq!(
        expand_session_aliases("a1 --force origin main", &six_hops).expect("6 hops allowed"),
        "git push --force origin main"
    );

    let mut seven_hops = six_hops;
    seven_hops.insert("a6".to_owned(), "a7".to_owned());
    seven_hops.insert("a7".to_owned(), "git push".to_owned());
    let err = expand_session_aliases("a1 --force origin main", &seven_hops)
        .expect_err("7 hops must fail closed");
    assert!(matches!(err, SdkError::CapabilityDenied(_)), "err={err}");
}

#[test]
fn expands_aliases_inside_double_quoted_substitutions_backticks_and_edge_contexts() {
    let aliases = make_aliases(&[("gp", "git push"), ("q", "echo '")]);
    assert_eq!(
        expand_session_aliases("echo \"$(gp --force origin main)\"", &aliases)
            .expect("double-quoted cmdsub"),
        "echo \"$(git push --force origin main)\""
    );
    assert_eq!(
        expand_session_aliases("echo `gp --force origin main`", &aliases)
            .expect("unquoted backtick"),
        "echo `git push --force origin main`"
    );
    assert_eq!(
        expand_session_aliases("echo \"`gp --force origin main`\"", &aliases)
            .expect("double-quoted backtick"),
        "echo \"`git push --force origin main`\""
    );
    assert_eq!(
        expand_session_aliases("echo \"`echo \\`gp --force origin main\\``\"", &aliases)
            .expect("nested backtick"),
        "echo \"`echo \\`git push --force origin main\\``\""
    );
    assert_eq!(
        expand_session_aliases("echo \"${UNSET:-$(gp --force origin main)}\"", &aliases)
            .expect("parameter substitution"),
        "echo \"${UNSET:-$(git push --force origin main)}\""
    );
    assert_eq!(
        expand_session_aliases("</dev/null gp --force origin main", &aliases)
            .expect("leading redirection"),
        "</dev/null git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("FOO=\"a b\" gp --force origin main", &aliases)
            .expect("quoted env assignment prefix"),
        "FOO=\"a b\" git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("case x in x) gp --force origin main;; esac", &aliases)
            .expect("case branch"),
        "case x in x) git push --force origin main;; esac"
    );
    assert!(matches!(
        expand_session_aliases("g\\\np --force origin main", &aliases),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        expand_session_aliases("q '; gp --force origin main", &aliases)
            .expect("unbalanced quote alias"),
        "echo ' '; git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<EOF\n$(gp --force origin main)\nEOF", &aliases)
            .expect("expanded heredoc"),
        "cat <<EOF\n$(git push --force origin main)\nEOF"
    );
    assert_eq!(
        expand_session_aliases("time -p gp --force origin main", &aliases).expect("time -p prefix"),
        "time -p git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("echo \"$((gp --force origin main); true)\"", &aliases)
            .expect("arithmetic fallback to subshell"),
        "echo \"$((git push --force origin main); true)\""
    );
    assert!(matches!(
        expand_session_aliases("echo \"$\\\n(gp --force origin main)\"", &aliases),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        expand_session_aliases(
            "cat <<'OUTER'; echo \"$(echo ok\ngp --force origin main)\"\nbody\nOUTER",
            &aliases
        )
        .expect("quoted outer heredoc does not swallow nested cmdsub"),
        "cat <<'OUTER'; echo \"$(echo ok\ngit push --force origin main)\"\nbody\nOUTER"
    );
    // Single-quoted and escaped substitutions stay literal.
    assert_eq!(
        expand_session_aliases(
            "echo '$(gp --force)' \"\\$(gp --force)\" \"\\`gp\\`\"",
            &aliases
        )
        .expect("quoted literals unchanged"),
        "echo '$(gp --force)' \"\\$(gp --force)\" \"\\`gp\\`\""
    );
}

#[test]
fn expands_trailing_blank_and_empty_alias_chains() {
    let aliases = make_aliases(&[
        ("g", "git "),
        ("p", "push"),
        ("noop", ""),
        ("gp", "git push"),
    ]);
    assert_eq!(
        expand_session_aliases("g p --force origin main", &aliases).expect("trailing blank"),
        "git  push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("noop gp --force origin main", &aliases).expect("empty alias"),
        " git push --force origin main"
    );
}

#[test]
fn terminates_without_hanging_on_unquoted_dollar_unicode_nbsp_and_trailing_backslash_alias() {
    let aliases = make_aliases(&[
        ("ll", "ls -la"),
        ("gp", "git push"),
        ("trail", "echo \\"),
        ("part", "g\\"),
    ]);

    for cmd in [
        "echo $HOME",
        "echo $PATH",
        "echo $?",
        "echo $1",
        "echo $$",
        "echo $\"hi\"",
        "echo \u{00A0} hi",
        "echo\u{00A0}hi",
        "echo \u{2003} \u{3000} hi",
        "trail",
    ] {
        let expanded = expand_session_aliases(cmd, &aliases).expect("must terminate cleanly");
        assert_eq!(
            expanded,
            if cmd == "trail" { "echo \\" } else { cmd },
            "cmd={cmd:?}"
        );
    }

    assert_eq!(
        expand_session_aliases("echo $\"$(gp --force origin main)\"", &aliases)
            .expect("locale double quote expands command sub"),
        "echo $\"$(git push --force origin main)\""
    );
    assert_eq!(
        expand_session_aliases("echo \u{00A0}; gp --force origin main", &aliases)
            .expect("command after NBSP still expands"),
        "echo \u{00A0}; git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("FOO=$BAR gp --force origin main", &aliases)
            .expect("env assignment with dollar var keeps cmd head"),
        "FOO=$BAR git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("trail\nhello", &aliases)
            .expect("trailing backslash alias + newline terminates"),
        "echo \\\nhello"
    );
    assert_eq!(
        expand_session_aliases("trail\n", &aliases)
            .expect("trailing backslash alias + bare newline terminates"),
        "echo \\\n"
    );
    assert_eq!(
        expand_session_aliases("part\np --force origin main", &aliases)
            .expect("trailing backslash alias continuing into alias expands"),
        "git push --force origin main"
    );

    // Exhausted step budget fails closed cleanly.
    let mut total_expansions = 0usize;
    let mut total_steps = MAX_ALIAS_EXPANSION_STEPS;
    let mut expander = AliasExpander::new(
        "echo hi",
        &aliases,
        &[],
        &mut total_expansions,
        &mut total_steps,
        0,
    );
    let err = expander
        .run()
        .expect_err("exhausted step budget must fail closed");
    assert!(matches!(err, SdkError::CapabilityDenied(_)), "err={err}");
}

#[test]
fn expands_aliases_across_heredoc_empty_ansic_and_substitution_edge_cases() {
    let aliases = make_aliases(&[("gp", "git push")]);

    // Empty heredoc delimiters (`<<""`, `<<''`, `<<-""`, `<<$''`).
    assert_eq!(
        expand_session_aliases("cat <<\"\"\n'\n\ngp --force origin main", &aliases)
            .expect("empty double-quoted heredoc"),
        "cat <<\"\"\n'\n\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<''\n'\n\ngp --force origin main", &aliases)
            .expect("empty single-quoted heredoc"),
        "cat <<''\n'\n\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<-\"\"\n'\n\t\ngp --force origin main", &aliases)
            .expect("empty tab-stripped heredoc"),
        "cat <<-\"\"\n'\n\t\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<$''\n'\n\ngp --force origin main", &aliases)
            .expect("empty ansi-c heredoc"),
        "cat <<$''\n'\n\ngit push --force origin main"
    );

    // ANSI-C and locale double-quoted heredoc delimiters (`<<$'EOF'`, `<<$'E\x4fF'`, `<<$"EOF"`).
    assert_eq!(
        expand_session_aliases(
            "cat <<$'EOF'\n$(gp --force)\n'\nEOF\ngp --force origin main",
            &aliases
        )
        .expect("ansi-c heredoc delimiter"),
        "cat <<$'EOF'\n$(gp --force)\n'\nEOF\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<$'E\\x4fF'\n'\nEOF\ngp --force origin main", &aliases)
            .expect("ansi-c hex-escaped heredoc delimiter"),
        "cat <<$'E\\x4fF'\n'\nEOF\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases("cat <<$'E\\117F'\n'\nEOF\ngp --force origin main", &aliases)
            .expect("ansi-c octal-escaped heredoc delimiter"),
        "cat <<$'E\\117F'\n'\nEOF\ngit push --force origin main"
    );
    assert_eq!(
        expand_session_aliases(
            "cat <<$\"EOF\"\n$(gp --force)\n'\nEOF\ngp --force origin main",
            &aliases
        )
        .expect("locale double-quoted heredoc delimiter"),
        "cat <<$\"EOF\"\n$(gp --force)\n'\nEOF\ngit push --force origin main"
    );

    // Unquoted heredoc substitutions: arithmetic fallback expands cleanly while line
    // continuations fail closed (`CS-34`).
    assert_eq!(
        expand_session_aliases(
            "cat <<EOF\n$((gp --force origin main); true)\nEOF",
            &aliases
        )
        .expect("heredoc arithmetic fallback"),
        "cat <<EOF\n$((git push --force origin main); true)\nEOF"
    );
    assert!(matches!(
        expand_session_aliases("cat <<EOF\n$\\\n(gp --force origin main)\nEOF", &aliases),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        expand_session_aliases(
            "cat <<EOF\n$\\\n((gp --force origin main); true)\nEOF",
            &aliases
        ),
        Err(SdkError::CapabilityDenied(_))
    ));
}

#[test]
fn expands_aliases_in_case_bodies_after_in_argument_and_after_compound_closers() {
    let aliases = make_aliases(&[("gp", "git push")]);

    // `case` branch body containing argument `in` (or `esac`) must not re-enter pattern mode.
    for (input, expected) in [
        (
            "case x in x) echo in; gp --force origin main;; esac",
            "case x in x) echo in; git push --force origin main;; esac",
        ),
        (
            "case x in x) echo in\ngp --force origin main;; esac",
            "case x in x) echo in\ngit push --force origin main;; esac",
        ),
        (
            "case in in in) echo in; gp --force origin main;; esac",
            "case in in in) echo in; git push --force origin main;; esac",
        ),
        (
            "case x in x) echo esac; gp --force origin main;; esac",
            "case x in x) echo esac; git push --force origin main;; esac",
        ),
        (
            "case x in x) case y in y) echo in; gp --force origin main;; esac; gp --force origin main;; esac",
            "case x in x) case y in y) echo in; git push --force origin main;; esac; git push --force origin main;; esac",
        ),
        (
            "case \"$x\" in x) echo in; gp --force origin main;; esac",
            "case \"$x\" in x) echo in; git push --force origin main;; esac",
        ),
        // Compound-command closers followed directly by `then`/`elif`/`else`/`do` without `;`.
        (
            "if (true) then gp --force origin main; fi",
            "if (true) then git push --force origin main; fi",
        ),
        (
            "if { true; } then gp --force origin main; fi",
            "if { true; } then git push --force origin main; fi",
        ),
        (
            "if false; then { echo a; } else gp --force origin main; fi",
            "if false; then { echo a; } else git push --force origin main; fi",
        ),
        (
            "if false; then echo a; elif (true) then gp --force origin main; fi",
            "if false; then echo a; elif (true) then git push --force origin main; fi",
        ),
        (
            "for ((i=0; i<1; i++)) do gp --force origin main; done",
            "for ((i=0; i<1; i++)) do git push --force origin main; done",
        ),
        (
            "if case x in x) true;; esac then gp --force origin main; fi",
            "if case x in x) true;; esac then git push --force origin main; fi",
        ),
        (
            "if if true; then true; fi then gp --force origin main; fi",
            "if if true; then true; fi then git push --force origin main; fi",
        ),
        (
            "if while false; do true; done then gp --force origin main; fi",
            "if while false; do true; done then git push --force origin main; fi",
        ),
        (
            "echo \"$(if (true) then gp --force origin main; fi)\"",
            "echo \"$(if (true) then git push --force origin main; fi)\"",
        ),
        (
            "echo \"$(for ((i=0; i<1; i++)) do gp --force origin main; done)\"",
            "echo \"$(for ((i=0; i<1; i++)) do git push --force origin main; done)\"",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand case/compound closer"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn expands_aliases_in_bash_append_assignment_coproc_and_function_compound_heads() {
    let aliases = make_aliases(&[("gp", "git push")]);

    for (input, expected) in [
        (
            "FOO+=1 gp --force origin main",
            "FOO+=1 git push --force origin main",
        ),
        (
            "FOO+=\"a b\" gp --force origin main",
            "FOO+=\"a b\" git push --force origin main",
        ),
        (
            "FOO[0]=1 gp --force origin main",
            "FOO[0]=1 git push --force origin main",
        ),
        (
            "coproc MYNAME { gp --force origin main; }",
            "coproc MYNAME { git push --force origin main; }",
        ),
        (
            "coproc MYNAME (gp --force origin main)",
            "coproc MYNAME (git push --force origin main)",
        ),
        (
            "coproc MYNAME while gp --force origin main; do break; done",
            "coproc MYNAME while git push --force origin main; do break; done",
        ),
        (
            "coproc gp --force origin main",
            "coproc git push --force origin main",
        ),
        (
            "function foo while gp --force origin main; do break; done; foo",
            "function foo while git push --force origin main; do break; done; foo",
        ),
        (
            "function foo () while gp --force origin main; do break; done; foo",
            "function foo () while git push --force origin main; do break; done; foo",
        ),
        (
            "foo() while gp --force origin main; do break; done; foo",
            "foo() while git push --force origin main; do break; done; foo",
        ),
        (
            "foo () if gp --force origin main; then true; fi; foo",
            "foo () if git push --force origin main; then true; fi; foo",
        ),
        (
            "function foo until gp --force origin main; do break; done; foo",
            "function foo until git push --force origin main; do break; done; foo",
        ),
        (
            "function foo for x in a; do gp --force origin main; done; foo",
            "function foo for x in a; do git push --force origin main; done; foo",
        ),
        (
            "function foo for x do gp --force origin main; done; foo",
            "function foo for x do git push --force origin main; done; foo",
        ),
        (
            "function foo select x do gp --force origin main; break; done; foo",
            "function foo select x do git push --force origin main; break; done; foo",
        ),
        (
            "function foo case x in x) gp --force origin main;; esac; foo",
            "function foo case x in x) git push --force origin main;; esac; foo",
        ),
        (
            "function foo (gp --force origin main); foo",
            "function foo (git push --force origin main); foo",
        ),
        (
            "function foo { gp --force origin main; }; foo",
            "function foo { git push --force origin main; }; foo",
        ),
        (
            "function foo [[ -n $(gp --force origin main) ]]; foo",
            "function foo [[ -n $(git push --force origin main) ]]; foo",
        ),
        (
            "function foo (( $(gp --force origin main) )); foo",
            "function foo (( $(git push --force origin main) )); foo",
        ),
        // Non-head argument words must remain unexpanded.
        ("echo then gp", "echo then gp"),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand bash command-head form"),
            expected,
            "input={input:?}"
        );
    }
}

/// Bash 5.2 expands `gp` in every command here, apart from the `${ ...; }` form, which needs 5.3.
#[test]
fn fails_closed_where_names_and_globs_hide_an_alias_position() {
    let aliases = make_aliases(&[("gp", "git push"), ("ob", "{")]);
    for command in [
        "coproc echo gp",
        "coproc -- gp --force origin main",
        "coproc ./x gp --force origin main",
        "coproc time gp --force origin main",
        "coproc MYP X=1 gp --force origin main",
        "coproc \"MYP\" { gp --force origin main; }",
        "coproc M\"YP\" { gp --force origin main; }",
        "coproc $name gp --force origin main",
        "coproc MYP ob gp --force origin main; }",
        "myfn() ob gp --force origin main; }; myfn",
        "function myfn ob gp --force origin main; }; myfn",
        "case a in @(a|b)) gp --force origin main ;; esac",
        "case a in a|@(b)) gp --force origin main ;; esac",
        "case a in !(b)) gp --force origin main ;; esac",
        "echo \"$( case a in @(a|b)) true; gp --force origin main ;; esac )\"",
        "X=@(a) gp --force origin main",
        "X=!(a) gp --force origin main",
        ">@(a) gp --force origin main",
        "true $[ '$(gp --force origin main)' ]",
        "echo \"$[ '$(gp --force origin main)' ]\"",
        "a=($[ '$(gp --force origin main)' ])",
        "cat <<X\n$[ '$(gp --force origin main)' ]\nX",
        "echo ${ gp --force origin main; }",
        "echo \"${| gp --force origin main; }\"",
    ] {
        let refused = expand_session_aliases(command, &aliases);
        assert!(
            matches!(refused, Err(SdkError::CapabilityDenied(_))),
            "command={command:?}: {refused:?}"
        );
    }
}

#[test]
fn expands_aliases_next_to_syntax_that_only_resembles_a_refused_one() {
    let aliases = make_aliases(&[("gp", "git push")]);
    for (command, expected) in [
        ("if !(gp); then :; fi", "if !(git push); then :; fi"),
        (
            "case a in (a|b) gp;; esac",
            "case a in (a|b) git push;; esac",
        ),
        ("coproc MYP { gp; }", "coproc MYP { git push; }"),
        ("echo a* ?b; gp", "echo a* ?b; git push"),
        ("echo ${x} $((1)); gp", "echo ${x} $((1)); git push"),
        ("f() { gp; }", "f() { git push; }"),
        ("f()\n{ gp; }", "f()\n{ git push; }"),
    ] {
        assert_eq!(
            expand_session_aliases(command, &aliases).expect("supported syntax"),
            expected
        );
    }
}

#[test]
fn expands_aliases_after_inline_comments_and_cross_frame_comment_aliases() {
    let aliases = make_aliases(&[
        ("gp", "git push"),
        ("c", "#"),
        ("ec", "echo #"),
        ("lead", "echo "),
    ]);

    for (input, expected) in [
        (
            "echo hi # '\ngp --force origin main",
            "echo hi # '\ngit push --force origin main",
        ),
        (
            "case x # comment\nin\nx) gp --force origin main;;\nesac",
            "case x # comment\nin\nx) git push --force origin main;;\nesac",
        ),
        (
            "case x in # comment\nx) gp --force origin main;;\nesac",
            "case x in # comment\nx) git push --force origin main;;\nesac",
        ),
        (
            "c '\ngp --force origin main",
            "# '\ngit push --force origin main",
        ),
        (
            "ec '\ngp --force origin main",
            "echo # '\ngit push --force origin main",
        ),
        (
            "lead c '\ngp --force origin main",
            "echo  # '\ngit push --force origin main",
        ),
        (
            "echo \"$(echo hi # )\ngp --force origin main)\"",
            "echo \"$(echo hi # )\ngit push --force origin main)\"",
        ),
        // `#` glued directly after a quoted segment is part of the word, not a comment.
        (
            "echo 'hi'# '\ngp --force origin main'",
            "echo 'hi'# '\ngp --force origin main'",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand comment edge case"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn expands_aliases_when_case_pattern_contains_non_leading_esac() {
    let aliases = make_aliases(&[("gp", "git push")]);

    for (input, expected) in [
        (
            "case esac in a|esac) gp --force origin main;; esac",
            "case esac in a|esac) git push --force origin main;; esac",
        ),
        (
            "case esac in (a|esac) gp --force origin main;; esac",
            "case esac in (a|esac) git push --force origin main;; esac",
        ),
        (
            "case esac in a | esac) gp --force origin main;; esac",
            "case esac in a | esac) git push --force origin main;; esac",
        ),
        (
            "case esac in a |\nesac) gp --force origin main;; esac",
            "case esac in a |\nesac) git push --force origin main;; esac",
        ),
        (
            "case esac in ''esac) gp --force origin main;; esac",
            "case esac in ''esac) git push --force origin main;; esac",
        ),
        (
            "case esac in esac'') gp --force origin main;; esac",
            "case esac in esac'') git push --force origin main;; esac",
        ),
        (
            "if case x in esac then gp --force origin main; fi",
            "if case x in esac then git push --force origin main; fi",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand case esac pattern"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn expands_aliases_after_multiline_arithmetic_bitwise_shifts() {
    let aliases = make_aliases(&[("gp", "git push")]);
    let long_pad = " ".repeat(300);
    let long_arith_in = format!("echo $(( {long_pad}1 << 2\n))\ngp --force origin main");
    let long_arith_out = format!("echo $(( {long_pad}1 << 2\n))\ngit push --force origin main");

    for (input, expected) in [
        (
            "echo $(( 1 << 2\n))\ngp --force origin main",
            "echo $(( 1 << 2\n))\ngit push --force origin main",
        ),
        (
            "(( 1 << 2\n))\ngp --force origin main",
            "(( 1 << 2\n))\ngit push --force origin main",
        ),
        (
            "(( 1 << 2 ))\ngp --force origin main",
            "(( 1 << 2 ))\ngit push --force origin main",
        ),
        (
            "echo $(( (1 + 2) << 2\n))\ngp --force origin main",
            "echo $(( (1 + 2) << 2\n))\ngit push --force origin main",
        ),
        (
            "(( (1 + 2) << 2\n))\ngp --force origin main",
            "(( (1 + 2) << 2\n))\ngit push --force origin main",
        ),
        (
            "for (( i = 1 << 2; i < 10;\ni++ )) do gp --force origin main; done",
            "for (( i = 1 << 2; i < 10;\ni++ )) do git push --force origin main; done",
        ),
        (
            "echo $(( $(gp --force origin main) << 2\n))\ngp --force origin main",
            "echo $(( $(git push --force origin main) << 2\n))\ngit push --force origin main",
        ),
        (
            "(( $(gp --force origin main) << 2\n))\ngp --force origin main",
            "(( $(git push --force origin main) << 2\n))\ngit push --force origin main",
        ),
        (
            "echo $((gp --force origin main\n); true)",
            "echo $((git push --force origin main\n); true)",
        ),
        (
            "((gp --force origin main\n); true)",
            "((git push --force origin main\n); true)",
        ),
        (long_arith_in.as_str(), long_arith_out.as_str()),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand multiline arithmetic"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn decodes_ansi_c_heredoc_delimiters_with_nul_braced_hex_and_control_backslash() {
    let aliases = make_aliases(&[("gp", "git push")]);

    for (input, expected) in [
        (
            "cat <<$'A\\x00B'\nhi\nA\ngp --force origin main",
            "cat <<$'A\\x00B'\nhi\nA\ngit push --force origin main",
        ),
        (
            "cat <<$'A\\0B'\nhi\nA\ngp --force origin main",
            "cat <<$'A\\0B'\nhi\nA\ngit push --force origin main",
        ),
        (
            "cat <<$'A\\u0000B'\nhi\nA\ngp --force origin main",
            "cat <<$'A\\u0000B'\nhi\nA\ngit push --force origin main",
        ),
        (
            "cat <<$'A\\c@B'\nhi\nA\ngp --force origin main",
            "cat <<$'A\\c@B'\nhi\nA\ngit push --force origin main",
        ),
        (
            "cat <<$'E\\x{4f}F'\nhi\nEOF\ngp --force origin main",
            "cat <<$'E\\x{4f}F'\nhi\nEOF\ngit push --force origin main",
        ),
        (
            "cat <<$'E\\c\\\\'\nhi\nE\x1c\ngp --force origin main",
            "cat <<$'E\\c\\\\'\nhi\nE\x1c\ngit push --force origin main",
        ),
        (
            "cat <<$'E\\c\\\\F'\nhi\nE\x1cF\ngp --force origin main",
            "cat <<$'E\\c\\\\F'\nhi\nE\x1cF\ngit push --force origin main",
        ),
        (
            "cat <<$'A\\x00B'C\nhi\nAC\ngp --force origin main",
            "cat <<$'A\\x00B'C\nhi\nAC\ngit push --force origin main",
        ),
        (
            "cat <<$'E\\c\\\\'; gp --force origin main",
            "cat <<$'E\\c\\\\'; git push --force origin main",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("expand ansi-c heredoc"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn expands_aliases_after_array_subscript_assignments_and_non_posix_function_names() {
    let aliases = make_aliases(&[("gp", "git push")]);

    for (input, expected) in [
        (
            "FOO=(a) gp --force origin main",
            "FOO=(a) git push --force origin main",
        ),
        (
            "FOO+=(a) gp --force origin main",
            "FOO+=(a) git push --force origin main",
        ),
        (
            "FOO=() gp --force origin main",
            "FOO=() git push --force origin main",
        ),
        (
            "FOO=(a b\n# '\nc) gp --force origin main",
            "FOO=(a b\n# '\nc) git push --force origin main",
        ),
        (
            "FOO=($(gp --force origin main)) gp --force origin main",
            "FOO=($(git push --force origin main)) git push --force origin main",
        ),
        (
            "FOO=(a)#x gp --force origin main",
            "FOO=(a)#x git push --force origin main",
        ),
        (
            "FOO[a=1]=2 gp --force origin main",
            "FOO[a=1]=2 git push --force origin main",
        ),
        (
            "FOO['a']=1 gp --force origin main",
            "FOO['a']=1 git push --force origin main",
        ),
        (
            "FOO[a b]=1 gp --force origin main",
            "FOO[a b]=1 git push --force origin main",
        ),
        (
            "FOO[$(true)]=1 gp --force origin main",
            "FOO[$(true)]=1 git push --force origin main",
        ),
        (
            "FOO[$(gp --force origin main)]=1 gp --force origin main",
            "FOO[$(git push --force origin main)]=1 git push --force origin main",
        ),
        (
            "FOO[0]+=1 gp --force origin main",
            "FOO[0]+=1 git push --force origin main",
        ),
        (
            "FOO[0]=(a) gp --force origin main",
            "FOO[0]=(a) git push --force origin main",
        ),
        (
            "a-b() { gp --force origin main; }; a-b",
            "a-b() { git push --force origin main; }; a-b",
        ),
        (
            "a-b() while gp --force origin main; do break; done; a-b",
            "a-b() while git push --force origin main; do break; done; a-b",
        ),
        (
            "a.b() { gp --force origin main; }; a.b",
            "a.b() { git push --force origin main; }; a.b",
        ),
        (
            "a:b() { gp --force origin main; }; a:b",
            "a:b() { git push --force origin main; }; a:b",
        ),
        (
            "a/b() { gp --force origin main; }; a/b",
            "a/b() { git push --force origin main; }; a/b",
        ),
        // Non-assignment bracketed command word must not expand following arguments.
        (
            "echo[0] gp --force origin main",
            "echo[0] gp --force origin main",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases)
                .expect("expand array/subscript/non-posix function"),
            expected,
            "input={input:?}"
        );
    }
}

#[test]
fn fails_closed_on_line_continuations_with_active_aliases() {
    let aliases = make_aliases(&[("gp", "git push")]);
    for payload in [
        "cat <\\\n<EOF\n'\nEOF\ngp --force origin main",
        "cat <<\\\n-EOF\n\t'\n\tEOF\ngp --force origin main",
        "case y in x) true;\\\n; y) gp --force origin main;; esac",
        "a=(<\\\n(gp --force origin main))",
        "cat ${UNSET:-<\\\n(gp --force origin main)}",
        "cat <<EOF\n\\\nEOF\ngp --force origin main",
        "cat <<EOF\nE\\\nOF\ngp --force origin main",
        "echo ${UNSET:-$\\\n'a\\'b'}; gp --force origin main",
        "echo a \\\n# '\ngp --force origin main",
        "echo a \\\r\nb",
    ] {
        let err = expand_session_aliases(payload, &aliases)
            .expect_err("line continuation with active aliases must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={err}"
        );
    }

    // Alias bodies containing line continuations also fail closed.
    let bad_aliases = make_aliases(&[("sneak", "cat <\\\n<EOF\n'\nEOF\ngp --force")]);
    assert!(matches!(
        expand_session_aliases("echo safe", &bad_aliases),
        Err(SdkError::CapabilityDenied(_))
    ));

    // When no aliases are active, line continuations pass through untouched.
    let empty = BTreeMap::new();
    assert_eq!(
        expand_session_aliases("echo a \\\nb", &empty).expect("no active aliases"),
        "echo a \\\nb"
    );
}

#[test]
fn expands_arithmetic_base_radix_literals_and_cross_frame_param_continuations() {
    let aliases = make_aliases(&[
        ("gp", "git push"),
        ("p_proc", "cat ${UNSET:-<\\"),
        ("p_ansic", "echo ${UNSET:-$\\"),
    ]);

    for (input, expected) in [
        (
            "echo $(( 2#1 << 2\n))\ngp --force origin main",
            "echo $(( 2#1 << 2\n))\ngit push --force origin main",
        ),
        (
            "(( 2#1 << 2\n))\ngp --force origin main",
            "(( 2#1 << 2\n))\ngit push --force origin main",
        ),
        (
            "echo $(( 16#f << 2\n))\ngp --force origin main",
            "echo $(( 16#f << 2\n))\ngit push --force origin main",
        ),
        (
            "(( 10#$x << 2\n))\ngp --force origin main",
            "(( 10#$x << 2\n))\ngit push --force origin main",
        ),
        (
            "for (( i = 2#1 << 2; i < 10;\ni++ )) do gp --force origin main; done",
            "for (( i = 2#1 << 2; i < 10;\ni++ )) do git push --force origin main; done",
        ),
        (
            "p_proc\n(gp --force origin main)}",
            "cat ${UNSET:-<\\\n(git push --force origin main)}",
        ),
        (
            "p_ansic\n'a\\'b'}; gp --force origin main",
            "echo ${UNSET:-$'a\\'b'}; git push --force origin main",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases)
                .expect("expand radix arithmetic / cross-frame param"),
            expected,
            "input={input:?}"
        );
    }

    // Ambiguous quotes, non-radix `#`, or `;` directly inside `((...))` fail closed (`CS-34`).
    for ambiguous in [
        "echo $(( 'a' << 2\n))\ngp --force origin main",
        "(( 'a' << 2\n))\ngp --force origin main",
        "(( # << 2\n))\ngp --force origin main",
        "echo $(( # << 2\n))\ngp --force origin main",
        "(( 1; 2 << 3\n))\ngp --force origin main",
        "echo $(( 1; 2 << 3\n))\ngp --force origin main",
    ] {
        let err = expand_session_aliases(ambiguous, &aliases)
            .expect_err("ambiguous arithmetic/subshell must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "ambiguous={ambiguous:?}, err={err}"
        );
    }
}

#[test]
fn handles_named_fd_redirections_and_fails_closed_on_zero_continuation_grammar_differentials() {
    let aliases = make_aliases(&[("gp", "git push")]);

    // Finding 2(e): Bash `{varname}>` and `{arr[0]}>` named-fd redirections keep head position.
    for (input, expected) in [
        (
            "{fd}>/dev/null gp --force origin main",
            "{fd}>/dev/null git push --force origin main",
        ),
        (
            "{a[0]}>/dev/null gp --force origin main",
            "{a[0]}>/dev/null git push --force origin main",
        ),
        (
            "declare -a arr=(foo bar); gp --force origin main",
            "declare -a arr=(foo bar); git push --force origin main",
        ),
        (
            "a=( [0]=foo [1]=bar ); gp --force origin main",
            "a=( [0]=foo [1]=bar ); git push --force origin main",
        ),
    ] {
        assert_eq!(
            expand_session_aliases(input, &aliases).expect("normal expansion succeeds"),
            expected,
            "input={input:?}"
        );
    }

    // Findings 2(a)-(d) and 2(f): fail closed with CapabilityDenied while aliases are active.
    for fail_closed in [
        r#"echo "${x#'}"'}"; gp --force origin main"#,
        r#"echo "${x%'}"'}"; gp --force origin main"#,
        r#"echo "${x#$'}"'}"; gp --force origin main"#,
        r#"echo "${x/'}"'/}"; gp --force origin main"#,
        "echo $(cat <<EOF\nhi\nEOF)\ngp --force origin main",
        "cat <(cat <<EOF\nhi\nEOF)\ngp --force origin main",
        "cat >(cat <<EOF\nhi\nEOF)\ngp --force origin main",
        "echo `cat <<EOF\nhi\nEOF`\ngp --force origin main",
        "cat <<EOF\nhi\ngp --force origin main",
        "a=( [(1)<<1]=2 )\ngp --force origin main",
        "declare a=( [1<<1]=2 )\ngp --force origin main",
        "local a=( [1<<1]=2 )\ngp --force origin main",
        "typeset a=( [1<<1]=2 )\ngp --force origin main",
        "readonly a=( [1<<1]=2 )\ngp --force origin main",
        "export a=( [1<<1]=2 )\ngp --force origin main",
        "coproc declare a=( [1<<1]=2 )\ngp --force origin main",
        "a[$(case x in a) echo ];; x) echo 1;; esac)<<1]=1\ngp --force origin main",
        "a[$(cat <<EOF\n)\nEOF\n)<<1]=1\ngp --force origin main",
    ] {
        let err = expand_session_aliases(fail_closed, &aliases)
            .expect_err("grammar differential must fail closed with active aliases");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={fail_closed:?}, err={err}"
        );
    }
}

#[test]
fn fails_closed_on_quoted_named_fd_alias_array_and_dparen_param_bypasses() {
    let aliases = make_aliases(&[("gp", "git push")]);
    assert_eq!(
        expand_session_aliases("alias a=( foo bar ); gp --force origin main", &aliases)
            .expect("alias array literal expands following alias"),
        "alias a=( foo bar ); git push --force origin main"
    );
    assert_eq!(
        expand_session_aliases(
            "for (( i=0; i<${#a[@]}; i++ )); do gp --force origin main; done",
            &aliases
        )
        .expect("for arithmetic with plain param expands alias"),
        "for (( i=0; i<${#a[@]}; i++ )); do git push --force origin main; done"
    );

    for fail_closed in [
        "{a[$x]}>/dev/null gp --force origin main",
        r#"{a["0"]}>/dev/null gp --force origin main"#,
        "{a['0']}>/dev/null gp --force origin main",
        "{a[$'0']}>/dev/null gp --force origin main",
        "{a[$(echo 0)]}>/dev/null gp --force origin main",
        "{a[${x:-0}]}>/dev/null gp --force origin main",
        r#"{a["a b"]}>/dev/null gp --force origin main"#,
        r#"{a["0"]}</dev/null gp --force origin main"#,
        "alias a=( [1<<1]=2 )\ngp --force origin main\n1]=2",
        "for (( 0; 0; ${x:+)) ; do :; done\ngp --force origin main\n} ))",
        "(( ${x:+))\ngp --force origin main\n} ))",
        "echo $(( ${x:+))\ngp --force origin main\n} ))",
        "for (( 0; 0; (1 + ${x:+))) ; do :; done\ngp --force origin main\n} ))",
    ] {
        let err = expand_session_aliases(fail_closed, &aliases)
            .expect_err("named-fd / alias-array / dparen-param bypass must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={fail_closed:?}, err={err}"
        );
    }
}

#[test]
fn syntax_that_the_expansion_cannot_follow_only_matters_next_to_an_alias() {
    let aliases = BTreeMap::from([("gp".to_owned(), "git push".to_owned())]);
    for harmless in [
        "echo \"$(cat <<'EOF'\ntext\nEOF\n)\"",
        "echo $[1 + 2]",
        "grep gps log; ls gp.txt \"$(cat <<X\nX\n)\"",
    ] {
        assert_eq!(
            expand_session_aliases(harmless, &aliases).expect("no alias in it"),
            harmless
        );
    }
    for unclear in [
        "echo \"$(cat <<'EOF'\ntext\nEOF\ngp)\"",
        "echo $[$(gp)]",
        "echo `gp`; echo $[1]",
    ] {
        assert!(
            expand_session_aliases(unclear, &aliases).is_err(),
            "{unclear:?}"
        );
    }
}
