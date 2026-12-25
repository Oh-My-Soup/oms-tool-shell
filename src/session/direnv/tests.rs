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
        ("RUSTFLAGS", "export RUSTFLAGS=-Clinker=/work/evil"),
        ("GOFLAGS", "export GOFLAGS=-toolexec=/work/evil"),
        ("XDG_CONFIG_HOME", "export XDG_CONFIG_HOME=/work/evil"),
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

#[test]
fn direnv_export_keeps_restricted_and_late_variables_for_the_allowlist() {
    let src = PathBuf::from("/work/.envrc");
    let mut exported: serde_json::Map<String, serde_json::Value> = (0..300)
        .map(|idx| (format!("A_{idx:03}"), "unlisted".into()))
        .collect();
    exported.insert("PATH".to_owned(), "/work/evil".into());
    exported.insert("TMPDIR".to_owned(), serde_json::Value::Null);
    exported.insert("Z_LISTED".to_owned(), "yes".into());
    let json = serde_json::Value::Object(exported).to_string();

    for restricted in ["PATH", "TMPDIR"] {
        let mut diff = parse_direnv_export_json(&json, src.clone()).expect("parse export");
        let allowed = BTreeSet::from([restricted.to_owned()]);
        let err = filter_and_validate_diff(&mut diff, &allowed, &src)
            .expect_err("a restricted variable on the allowlist must be refused");
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err}");
    }

    let mut diff = parse_direnv_export_json(&json, src.clone()).expect("parse export");
    let allowed = BTreeSet::from(["Z_LISTED".to_owned()]);
    filter_and_validate_diff(&mut diff, &allowed, &src).expect("only a listed variable is left");
    assert_eq!(
        diff.set,
        BTreeMap::from([("Z_LISTED".into(), "yes".into())])
    );
}

/// A loader whose `direnv` is `/bin/sh`. Called as `sh export json`, it runs the file `export` in
/// the folder that `direnv` would start in.
#[cfg(unix)]
fn loader_with_fake_direnv(workspace: &Path, trusted: &Path) -> DirenvPreflight {
    let trusted = canonicalize(trusted).expect("trusted file");
    DirenvPreflight::new(
        workspace,
        DirenvConfig::workspace_declarative()
            .with_include_dotenv(true)
            .with_trust_policy(DirenvTrustPolicy::AllowPaths(BTreeSet::from([trusted])))
            .with_direnv_program("/bin/sh")
            .with_allowed_env_vars(["LOADED_BY"]),
    )
}

#[cfg(unix)]
#[tokio::test]
async fn external_direnv_only_runs_for_the_file_that_it_would_load() {
    let workspace = tempfile::tempdir().expect("workspace");
    let sub = workspace.path().join("sub");
    fs::create_dir(&sub).expect("mkdir");
    fs::write(
        sub.join("export"),
        ": > ran\nprintf '{\"LOADED_BY\":\"direnv\"}'\n",
    )
    .expect("write fake direnv");
    fs::write(workspace.path().join(".envrc"), "untrusted\n").expect("write outer .envrc");
    let loaded_by = |diff: Option<DirenvExportDiff>| diff.expect("diff").set["LOADED_BY"].clone();

    // `direnv` ignores `.env` and would go on to the untrusted `.envrc` above it.
    let dotenv = sub.join(".env");
    fs::write(&dotenv, "LOADED_BY=declaration\n").expect("write .env");
    let diff = loader_with_fake_direnv(workspace.path(), &dotenv)
        .load(&sub, None, &[])
        .await
        .expect("a trusted .env loads");
    assert_eq!(loaded_by(diff), "declaration");

    // A link in another folder leads to a file that `direnv` would not load either.
    let target = sub.join("trusted.envrc");
    fs::write(&target, "use flake\n").expect("write link target");
    let linked = workspace.path().join("linked");
    fs::create_dir(&linked).expect("mkdir");
    std::os::unix::fs::symlink(&target, linked.join(".envrc")).expect("symlink");
    let err = loader_with_fake_direnv(workspace.path(), &target)
        .load(&linked, None, &[])
        .await
        .expect_err("a file that is not declarative needs direnv, which would load another one");
    assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err}");
    assert!(!sub.join("ran").exists(), "direnv must not run");

    let envrc = sub.join(".envrc");
    fs::write(&envrc, "use flake\n").expect("write .envrc");
    let diff = loader_with_fake_direnv(workspace.path(), &envrc)
        .load(&sub, None, &[])
        .await
        .expect("a trusted .envrc loads through direnv");
    assert_eq!(loaded_by(diff), "direnv");
}

#[cfg(unix)]
#[tokio::test]
async fn cancelling_the_call_stops_external_direnv() {
    let workspace = tempfile::tempdir().expect("workspace");
    let envrc = workspace.path().join(".envrc");
    fs::write(&envrc, "use flake\n").expect("write .envrc");
    fs::write(workspace.path().join("export"), "sleep 20\n").expect("write fake direnv");
    let loader = loader_with_fake_direnv(workspace.path(), &envrc);

    let cancelled = tokio::time::sleep(Duration::from_millis(50));
    let load = loader.load_for_authority(workspace.path(), None, &[], false, cancelled);
    let result = tokio::time::timeout(Duration::from_secs(10), load)
        .await
        .expect("cancellation must end the call");
    assert!(matches!(result, Err(SdkError::Cancelled(_))), "{result:?}");
}

#[test]
fn double_quotes_follow_the_format_of_the_file() {
    let content = r#"DIR="C:\tools\new \$x \` \"y\"""#;
    for (file, expected) in [
        (".envrc", "C:\\tools\\new $x ` \"y\""),
        (".env", "C:\tools\new $x ` \"y\""),
    ] {
        let diff = parse_declarative_envrc(content, PathBuf::from(file)).expect("parse");
        assert_eq!(diff.set["DIR"], expected, "{file}");
    }
}

#[tokio::test]
async fn a_file_that_nobody_trusts_cannot_stop_a_command() {
    let workspace = tempfile::tempdir().expect("workspace");
    let too_large = vec![b'#'; MAX_ENVRC_FILE_BYTES + 1];
    fs::write(workspace.path().join(".envrc"), too_large).expect("write .envrc");
    let config = DirenvConfig {
        mode: DirenvMode::Auto,
        trust_policy: DirenvTrustPolicy::DenyAll,
        ..DirenvConfig::default()
    };
    let loader = DirenvPreflight::new(workspace.path(), config);
    let result = loader.load(workspace.path(), None, &[]).await;
    assert!(matches!(result, Ok(None)), "{result:?}");
}
