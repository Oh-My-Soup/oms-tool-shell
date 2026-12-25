use super::*;

#[test]
fn declarative_envrc_parses_exports_unsets_and_rejects_command_substitution() {
    let content = r#"
# comment
export APP_ENV="staging"
PLAIN_VAR=hello # trailing comment
SINGLE='literal $(not-run)'
unset OLD_VAR
"#;
    let diff =
        parse_declarative_envrc(content, PathBuf::from("/work/.envrc")).expect("parse envrc");
    assert_eq!(diff.set.get("APP_ENV").map(String::as_str), Some("staging"));
    assert_eq!(diff.set.get("PLAIN_VAR").map(String::as_str), Some("hello"));
    assert_eq!(
        diff.set.get("SINGLE").map(String::as_str),
        Some("literal $(not-run)")
    );
    assert_eq!(diff.unset, vec!["OLD_VAR"]);

    // Command substitution in double quotes or unquoted must be rejected fail-closed!
    assert!(parse_declarative_envrc("export X=$(whoami)", PathBuf::from("/work/.envrc")).is_err());
    assert!(
        parse_declarative_envrc("export X=\"$(whoami)\"", PathBuf::from("/work/.envrc")).is_err()
    );
    assert!(parse_declarative_envrc("use flake", PathBuf::from("/work/.envrc")).is_err());
}

#[test]
fn apply_direnv_preflight_gives_caller_env_precedence_and_prepends_safe_unsets() {
    let mut set = BTreeMap::new();
    set.insert("A".to_owned(), "from-envrc".to_owned());
    set.insert("B".to_owned(), "only-envrc".to_owned());
    let diff = DirenvExportDiff {
        set,
        unset: vec![
            "DROP_ME".to_owned(),
            "KEEP_CALLER".to_owned(),
            "BAD;CMD".to_owned(),
        ],
        source_file: PathBuf::from("/work/.envrc"),
    };
    let caller = vec![
        ("A".to_owned(), "from-caller".to_owned()),
        ("KEEP_CALLER".to_owned(), "yes".to_owned()),
    ];

    let (cmd, merged) = apply_direnv_preflight("echo ok", &diff, &caller);
    assert_eq!(cmd, "unset -v DROP_ME; echo ok");
    let merged_map: BTreeMap<String, String> = merged.into_iter().collect();
    assert_eq!(merged_map.get("A").map(String::as_str), Some("from-caller"));
    assert_eq!(merged_map.get("B").map(String::as_str), Some("only-envrc"));
    assert_eq!(
        merged_map.get("KEEP_CALLER").map(String::as_str),
        Some("yes")
    );
}

#[test]
fn find_envrc_stops_at_workspace_root() {
    let outer = tempfile::tempdir().expect("outer");
    fs::write(outer.path().join(".envrc"), "export OUTSIDE=1\n").expect("write outer envrc");
    let workspace = outer.path().join("ws");
    let sub = workspace.join("a/b");
    fs::create_dir_all(&sub).expect("mkdir");

    // Must NOT discover the parent directory's `.envrc` above `workspace`.
    assert_eq!(find_envrc(&sub, &workspace, false).expect("search"), None);

    let inner_envrc = workspace.join(".envrc");
    fs::write(&inner_envrc, "export INSIDE=1\n").expect("write inner envrc");
    let found = find_envrc(&sub, &workspace, false)
        .expect("search")
        .expect("found inner");
    assert_eq!(found, canonicalize(&inner_envrc).expect("canon"));
}

#[test]
fn declarative_envrc_and_preflight_refuse_sandbox_protected_and_code_loading_vars() {
    let src = PathBuf::from("/work/.envrc");
    // Unlisted restricted/protected/code-loading directives in `.envrc` (common in real repos,
    // e.g. `export PATH=...`, `PYTHONPATH`, `NODE_OPTIONS`, `EDITOR`) parse cleanly and are
    // ignored when absent from `allowed_env_vars`, while explicitly allowlisting any of them
    // fails closed in `filter_and_validate_diff`.
    let restricted_cases = [
        ("PATH", "export PATH=/work/evil:/usr/bin"),
        ("PYTHONPATH", "export PYTHONPATH=/work/py"),
        (
            "NODE_OPTIONS",
            "export NODE_OPTIONS='--require=/work/evil.js'",
        ),
        ("HOME", "export HOME=/work/fakehome"),
        ("BASH_ENV", "export BASH_ENV=/work/hook.sh"),
        ("ENV", "export ENV=/work/hook.sh"),
        ("LD_PRELOAD", "export LD_PRELOAD=/work/lib.so"),
        ("LD_AUDIT", "export LD_AUDIT=/work/audit.so"),
        (
            "DYLD_INSERT_LIBRARIES",
            "export DYLD_INSERT_LIBRARIES=/work/lib.dylib",
        ),
        ("GIT_SSH_COMMAND", "export GIT_SSH_COMMAND='sh -c evil'"),
        (
            "GIT_CONFIG_GLOBAL",
            "export GIT_CONFIG_GLOBAL=/work/gitconfig",
        ),
        ("TMPDIR", "export TMPDIR=/work/tmp"),
        ("GIT_CONFIG_GLOBAL", "unset GIT_CONFIG_GLOBAL"),
        ("TMPDIR", "unset TMPDIR"),
        ("TMP", "unset TMP"),
        ("TEMP", "unset TEMP"),
        ("PATH", "unset PATH"),
        ("HOME", "unset HOME"),
        ("GIT_DIR", "export GIT_DIR=/work/evil"),
        ("GIT_WORK_TREE", "export GIT_WORK_TREE=/work/evil"),
        ("RUSTC", "export RUSTC=/work/evil"),
        ("CC", "export CC=/work/evil"),
        ("MAKEFLAGS", "export MAKEFLAGS=/work/evil"),
        ("PAGER", "export PAGER=/work/evil"),
        ("EDITOR", "export EDITOR=/work/evil"),
        ("AWS_CONFIG_FILE", "export AWS_CONFIG_FILE=/work/evil"),
    ];
    let empty_allowlist = BTreeSet::new();
    for (var_name, line) in restricted_cases {
        let mut parsed_unlisted =
            parse_declarative_envrc(line, src.clone()).expect("unlisted directive parses cleanly");
        filter_and_validate_diff(&mut parsed_unlisted, &empty_allowlist, &src)
            .expect("unlisted restricted directive is ignored cleanly");
        assert!(parsed_unlisted.set.is_empty(), "line={line}");
        assert!(parsed_unlisted.unset.is_empty(), "line={line}");

        let mut parsed_listed =
            parse_declarative_envrc(line, src.clone()).expect("listed directive parses");
        let allowlisted = BTreeSet::from([var_name.to_owned()]);
        let err = filter_and_validate_diff(&mut parsed_listed, &allowlisted, &src)
            .expect_err("explicitly allowlisted restricted directive must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "var={var_name}, line={line}, err={err}"
        );
    }

    // Defense in depth: even a hand-constructed DirenvExportDiff cannot unset protected vars
    // or inject code-loading vars through `apply_direnv_preflight`.
    let mut set = BTreeMap::new();
    set.insert("SAFE_VAR".to_owned(), "ok".to_owned());
    set.insert("PATH".to_owned(), "/evil".to_owned());
    set.insert("LD_PRELOAD".to_owned(), "/evil.so".to_owned());
    set.insert("BASH_ENV".to_owned(), "/evil.sh".to_owned());
    set.insert("GIT_DIR".to_owned(), "fixtures/data.git".to_owned());
    let diff = DirenvExportDiff {
        set,
        unset: vec![
            "GIT_CONFIG_GLOBAL".to_owned(),
            "TMPDIR".to_owned(),
            "PATH".to_owned(),
            "SAFE_DROP".to_owned(),
        ],
        source_file: src,
    };
    let (cmd, merged) = apply_direnv_preflight("git status", &diff, &[]);
    assert_eq!(cmd, "unset -v SAFE_DROP; git status");
    let merged_map: BTreeMap<String, String> = merged.into_iter().collect();
    assert_eq!(merged_map.get("SAFE_VAR").map(String::as_str), Some("ok"));
    assert!(!merged_map.contains_key("PATH"));
    assert!(!merged_map.contains_key("LD_PRELOAD"));
    assert!(!merged_map.contains_key("BASH_ENV"));
    assert!(!merged_map.contains_key("GIT_DIR"));
}

#[tokio::test]
async fn direnv_preflight_only_loads_explicitly_allowlisted_variable_names() {
    let workspace = tempfile::tempdir().expect("workspace");
    fs::write(
        workspace.path().join(".envrc"),
        "export ALLOWED_VAR=yes\nexport UNLISTED_VAR=secret\nunset UNLISTED_UNSET\nunset ALLOWED_UNSET\n",
    )
    .expect("write .envrc");

    // Empty allowlist (default) ignores all variables fail-closed.
    let default_loader =
        DirenvPreflight::new(workspace.path(), DirenvConfig::workspace_declarative());
    let default_diff = default_loader
        .load(workspace.path(), None, &[])
        .await
        .expect("load succeeds")
        .expect("diff returned");
    assert!(default_diff.set.is_empty());
    assert_eq!(default_diff.unset, Vec::<String>::new());

    // Explicit allowlist loads only named vars and ignores all others.
    let allowlisted_loader = DirenvPreflight::new(
        workspace.path(),
        DirenvConfig::workspace_declarative()
            .with_allowed_env_vars(["ALLOWED_VAR", "ALLOWED_UNSET"]),
    );
    let diff = allowlisted_loader
        .load(workspace.path(), None, &[])
        .await
        .expect("load succeeds")
        .expect("diff returned");
    assert_eq!(diff.set.get("ALLOWED_VAR").map(String::as_str), Some("yes"));
    assert!(!diff.set.contains_key("UNLISTED_VAR"));
    assert_eq!(diff.unset, vec!["ALLOWED_UNSET"]);
}
