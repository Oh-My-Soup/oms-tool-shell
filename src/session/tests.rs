use std::fmt::Write as _;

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
