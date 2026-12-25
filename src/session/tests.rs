use std::{fmt::Write as _, fs};

use super::*;

#[test]
fn session_state_confines_cwd_strictly_inside_workspace_root() {
    let outer = tempfile::tempdir().expect("outer tempdir");
    let workspace = outer.path().join("workspace");
    let sub = workspace.join("sub");
    let outside = outer.path().join("outside");
    fs::create_dir_all(&sub).expect("create sub");
    fs::create_dir_all(&outside).expect("create outside");

    let mut session = ShellSessionState::new(&workspace).expect("session");
    let canon_sub = session.set_cwd("sub").expect("relative subdir allowed");
    assert_eq!(session.cwd(), canon_sub.as_path());

    let err = session
        .set_cwd(&outside)
        .expect_err("outside path must be refused");
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(session.cwd(), canon_sub.as_path());

    let parent_err = session
        .set_cwd("../..")
        .expect_err("parent traversal escaping workspace must be refused");
    assert!(matches!(parent_err, SdkError::CapabilityDenied(_)));
}

#[test]
fn session_state_debug_redacts_exported_env_values() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut session = ShellSessionState::new(workspace.path()).expect("session");
    session
        .export_env("API_SECRET", "top-secret-token-value")
        .expect("export env");
    let rendered = format!("{session:?}");
    assert!(rendered.contains("API_SECRET"));
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("top-secret-token-value"));
}

#[test]
fn session_state_enforces_total_replay_byte_cap_and_reports_omitted_functions() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let limits = ShellSessionLimits {
        max_replay_bytes: 2 * 1024,
        ..ShellSessionLimits::default()
    };
    let mut session = ShellSessionState::with_limits(workspace.path(), limits).expect("session");

    // Build a synthetic state snapshot containing five ~700-byte functions (> 2 KiB total).
    let nonce = "0123456789abcdef0123456789abcdef";
    let mut raw = format!(
        "===OMS_STATE_CWD_{nonce}===\n{}\n===OMS_STATE_ENV_{nonce}===\n===OMS_STATE_ALIAS_{nonce}===\n===OMS_STATE_FUNCS_{nonce}===\n__oms_capture_state ()\n{{\n  true\n}}\n",
        session.workspace_root().display()
    );
    let pad = "a".repeat(650);
    for idx in 0..5 {
        writeln!(raw, "big_fn_{idx} ()\n{{\n  echo '{pad}'\n}}").expect("write fn");
    }
    writeln!(raw, "===OMS_STATE_END_{nonce}===").expect("write end");

    let report = session.apply_captured_state_str(&raw, nonce, &[], "define big fns");
    assert!(
        session.replay_preamble().len() <= limits.max_replay_bytes,
        "replay preamble ({}) exceeded cap ({})",
        session.replay_preamble().len(),
        limits.max_replay_bytes
    );
    assert!(
        !report.omitted_functions.is_empty(),
        "expected omitted_functions to report dropped functions: {report:?}"
    );
    assert_eq!(
        report.function_count + report.omitted_functions.len(),
        5,
        "every function must be either stored or reported omitted"
    );
}

/// `dash` has no `declare -f`, so its functions are kept from call to call.
#[test]
fn aliases_share_the_replay_budget_with_functions_that_the_shell_cannot_list() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let limits = ShellSessionLimits {
        max_replay_bytes: 2 * 1024,
        ..ShellSessionLimits::default()
    };
    let mut session = ShellSessionState::with_limits(workspace.path(), limits).expect("session");
    let pad = "a".repeat(1_200);
    session
        .define_function("big_fn", format!("big_fn() {{ echo '{pad}'; }}"))
        .expect("function fits");

    let nonce = "0123456789abcdef0123456789abcdef";
    let raw = format!(
        "===OMS_STATE_CWD_{nonce}===\n{}\n===OMS_STATE_ENV_{nonce}===\n===OMS_STATE_ALIAS_{nonce}===\nbig='echo {pad}'\n===OMS_STATE_FUNCS_{nonce}===\n===OMS_STATE_END_{nonce}===\n",
        session.workspace_root().display()
    );
    let report = session.apply_captured_state_str(&raw, nonce, &[], "alias big=...");

    assert!(session.replay_preamble().len() <= limits.max_replay_bytes);
    assert_eq!(report.omitted_aliases, ["big"]);
    assert_eq!(report.function_count, 1);
}

#[test]
fn variables_that_a_shell_never_lists_do_not_count_as_unset() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut session = ShellSessionState::new(workspace.path()).expect("session");
    let nonce = "0123456789abcdef0123456789abcdef";
    let raw = format!(
        "===OMS_STATE_CWD_{nonce}===\n{}\n===OMS_STATE_ENV_{nonce}===\n===OMS_STATE_ALIAS_{nonce}===\n===OMS_STATE_FUNCS_{nonce}===\n===OMS_STATE_END_{nonce}===\n",
        session.workspace_root().display()
    );
    let base_env = ["ProgramFiles(x86)", "DROPPED"].map(|name| (name.to_owned(), String::new()));
    session.apply_captured_state_str(&raw, nonce, &base_env, "unset DROPPED");

    assert_eq!(session.unset_env(), &BTreeSet::from(["DROPPED".to_owned()]));
}

#[test]
fn captured_cwd_parser_translates_msys_and_cygwin_drive_paths_on_windows() {
    assert_eq!(
        parse_captured_cwd_for_platform("/c/Users/dev/project", true),
        PathBuf::from(r"C:\Users\dev\project")
    );
    assert_eq!(
        parse_captured_cwd_for_platform("/d", true),
        PathBuf::from(r"D:\")
    );
    assert_eq!(
        parse_captured_cwd_for_platform("/cygdrive/e/work/repo", true),
        PathBuf::from(r"E:\work\repo")
    );
    assert_eq!(
        parse_captured_cwd_for_platform("C:/Users/dev/project", true),
        PathBuf::from("C:/Users/dev/project")
    );
    assert_eq!(
        parse_captured_cwd_for_platform("/c/Users/dev/project", false),
        PathBuf::from("/c/Users/dev/project")
    );
}

const NONCE: &str = "0123456789abcdef0123456789abcdef";

/// What a shell without `declare -f` writes after `command`.
fn capture_without_functions(session: &ShellSessionState) -> String {
    format!(
        "===OMS_STATE_CWD_{NONCE}===\n{}\n===OMS_STATE_ENV_{NONCE}===\n===OMS_STATE_ALIAS_{NONCE}===\n===OMS_STATE_FUNCS_{NONCE}===\n===OMS_STATE_END_{NONCE}===\n",
        session.workspace_root().display()
    )
}

#[test]
fn without_a_function_list_only_functions_that_still_exist_are_kept() {
    for (command, expected) in [
        ("greet() { echo new; }", Some("new")),
        ("# unset -f greet;", Some("old")),
        ("echo 'unset -f greet'", Some("old")),
        ("echo ok # ; greet() { echo ghost; }", Some("old")),
        ("(greet() { echo inner; }; greet)", Some("old")),
        ("unset -f greet", None),
        ("greet() { echo new; }; unset -f greet", None),
    ] {
        let workspace = tempfile::tempdir().expect("tempdir");
        let mut session = ShellSessionState::new(workspace.path()).expect("session");
        session
            .define_function("greet", "greet() { echo old; }")
            .expect("define function");
        let raw = capture_without_functions(&session);
        session.apply_captured_state_str(&raw, NONCE, &[], command);

        let replayed = session.replay_preamble();
        match expected {
            Some(text) => assert!(replayed.contains(text), "{command:?}: {replayed}"),
            None => assert_eq!(replayed, "", "{command:?}"),
        }
    }
}

#[test]
fn an_unset_that_cannot_be_remembered_is_an_error() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let limits = ShellSessionLimits {
        max_env_vars: 1,
        ..ShellSessionLimits::default()
    };
    let mut session =
        ShellSessionState::with_limits(workspace.path(), limits).expect("limited session");
    assert!(session.unset_env_var("FIRST").is_ok());
    assert!(session.unset_env_var("FIRST").is_ok());
    assert!(session.unset_env_var("SECOND").is_err());
}

#[test]
fn a_state_file_that_is_too_large_is_not_read() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("state");
    fs::write(&path, "x".repeat(MAX_STATE_FILE_BYTES)).expect("write state");
    assert!(read_state_file(&path).is_some());

    fs::write(&path, "x".repeat(MAX_STATE_FILE_BYTES + 1)).expect("write state");
    assert!(read_state_file(&path).is_none());
}

#[cfg(unix)]
#[test]
fn a_state_file_replaced_by_a_link_is_not_read() {
    let directory = tempfile::tempdir().expect("tempdir");
    let target = directory.path().join("target");
    fs::write(&target, "text").expect("write target");
    let path = directory.path().join("state");
    std::os::unix::fs::symlink(&target, &path).expect("symlink");
    assert!(read_state_file(&path).is_none());
}

#[cfg(unix)]
#[test]
fn a_captured_directory_keeps_the_spaces_in_its_name() {
    let workspace = tempfile::tempdir().expect("tempdir");
    for name in ["build", "build "] {
        fs::create_dir(workspace.path().join(name)).expect("mkdir");
    }
    let mut session = ShellSessionState::new(workspace.path()).expect("session");
    let raw = capture_without_functions(&session);
    let root = session.workspace_root().display().to_string();
    let raw = raw.replace(&root, &format!("{root}/build "));
    session.apply_captured_state_str(&raw, NONCE, &[], "cd 'build '");
    assert!(session.cwd().ends_with("build "), "{:?}", session.cwd());
}

/// Such definitions can come from a file that a command sources. The guards would refuse every later
/// command because of them.
#[test]
fn definitions_that_shells_read_differently_are_not_kept() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut session = ShellSessionState::new(workspace.path()).expect("session");
    let empty_functions = format!("===OMS_STATE_FUNCS_{NONCE}===\n");
    let raw = capture_without_functions(&session).replace(
        &empty_functions,
        &format!(
            "alias good='echo \"it'\\''s\"'\nalias open='echo '\\''x'\n{empty_functions}\
             __oms_capture_state ()\n{{\n  true\n}}\n\
             clear ()\n{{\n  echo \"it's\"\n}}\n\
             unclear ()\n{{\n  ssh host \"it's\"\n}}\n"
        ),
    );
    let report = session.apply_captured_state_str(&raw, NONCE, &[], ". ./rc");

    assert_eq!(session.functions().keys().collect::<Vec<_>>(), ["clear"]);
    assert_eq!(session.aliases()["good"], "echo \"it's\"");
    assert_eq!(report.omitted_aliases, ["open"]);
    assert_eq!(report.omitted_functions, ["unclear"]);
}
