//! Integration tests for persistent shell session state (`cwd`, exported env vars, aliases,
//! shell functions, strict workspace-root `cwd` confinement) and workspace-confined `direnv`
//! `.envrc` preflight loading.

#![forbid(unsafe_code)]

use std::{collections::BTreeMap, fs, path::Path, sync::Arc};

use oms_confinement::probe_confinement_support;
use oms_contracts::{BranchId, ContentDigest, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_platform_user::canonicalize;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, Tool, ToolExecutionContext,
};
use oms_tool_shell::{
    DirenvConfig, DirenvMode, DirenvTrustPolicy, SHELL_TOOL_ID, ShellSandbox, ShellSessionKey,
    ShellTool, ShellToolConfig,
};
use serde_json::json;

fn make_invocation_for(
    call_id: u64,
    session_id: SessionId,
    branch_id: BranchId,
    args: serde_json::Value,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: SHELL_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id,
        branch_id,
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in session test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn shell_config(workspace: &Path) -> ShellToolConfig {
    let config = ShellToolConfig::new(workspace);
    if cfg!(unix) && probe_confinement_support().is_ok() {
        config
    } else {
        config.with_sandbox(ShellSandbox::Off)
    }
}

fn no_shell() -> bool {
    ShellToolConfig::new(std::env::temp_dir())
        .check_shell()
        .is_err()
}

#[tokio::test]
async fn persistent_session_tracks_cwd_env_aliases_and_functions_across_calls() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let sub = workspace.path().join("nested/dir");
    fs::create_dir_all(&sub).expect("create nested dir");

    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let session = SessionId::initial();
    let branch = BranchId::initial();

    // Call 1: move into nested subdir, export env vars, define an alias and a function.
    let setup = tool
        .execute(
            make_invocation_for(
                1,
                session,
                branch,
                json!({
                    "command": "cd nested/dir && export PERSIST_TOKEN='hello-world' && alias say_hi='echo alias-ok' && greet_fn() { echo \"fn:$1\"; }"
                }),
            ),
            make_ctx(1),
        )
        .await
        .expect("setup command succeeds");
    assert!(!setup.is_error, "{}", setup.details_json);
    assert_eq!(setup.details_json["session_state"]["cwd_changed"], true);

    // Call 2: verify cwd, exported env, alias, and function all persisted seamlessly!
    let verify = tool
        .execute(
            make_invocation_for(
                2,
                session,
                branch,
                json!({ "command": "pwd -P && echo \"ENV=$PERSIST_TOKEN\" && say_hi && greet_fn rust" }),
            ),
            make_ctx(2),
        )
        .await
        .expect("verify command succeeds");
    assert!(!verify.is_error, "{}", verify.details_json);
    let stdout = verify.details_json["stdout"].as_str().expect("stdout");
    assert!(stdout.contains("ENV=hello-world"), "stdout={stdout}");
    assert!(stdout.contains("alias-ok"), "stdout={stdout}");
    assert!(stdout.contains("fn:rust"), "stdout={stdout}");

    // Verify cwd persisted inside workspace.
    let stored = tool
        .session_store()
        .get(ShellSessionKey::new(session, branch))
        .expect("stored session state");
    assert_eq!(
        stored.cwd(),
        canonicalize(&sub).expect("canon sub").as_path()
    );

    // Call 3: unset the env var and verify removal persists.
    let unset_out = tool
        .execute(
            make_invocation_for(
                3,
                session,
                branch,
                json!({ "command": "unset PERSIST_TOKEN" }),
            ),
            make_ctx(3),
        )
        .await
        .expect("unset succeeds");
    assert!(!unset_out.is_error);

    let after_unset = tool
        .execute(
            make_invocation_for(
                4,
                session,
                branch,
                json!({ "command": "echo \"ENV=${PERSIST_TOKEN:-GONE}\"" }),
            ),
            make_ctx(4),
        )
        .await
        .expect("check after unset");
    assert_eq!(after_unset.details_json["stdout"], "ENV=GONE\n");

    // Different BranchId starts with clean isolated session state!
    let other_branch = BranchId::new(99);
    let isolated = tool
        .execute(
            make_invocation_for(
                5,
                session,
                other_branch,
                json!({ "command": "echo \"ENV=${PERSIST_TOKEN:-CLEAN}\"" }),
            ),
            make_ctx(5),
        )
        .await
        .expect("isolated branch succeeds");
    assert_eq!(isolated.details_json["stdout"], "ENV=CLEAN\n");
}

#[tokio::test]
async fn persistent_session_refuses_cwd_escape_outside_workspace_root() {
    if no_shell() {
        return;
    }
    let outer = tempfile::tempdir().expect("outer tempdir");
    let workspace = outer.path().join("workspace");
    let inside = workspace.join("inside");
    let outside = outer.path().join("outside");
    fs::create_dir_all(&inside).expect("mkdir inside");
    fs::create_dir_all(&outside).expect("mkdir outside");

    // Run unsandboxed so `cd` to `outside` actually succeeds inside the subshell,
    // proving Rust-side `ShellSessionState` confines `cwd` fail-closed!
    let tool = ShellTool::new(
        ShellToolConfig::new(&workspace)
            .with_sandbox(ShellSandbox::Off)
            .with_persistent_session(true),
    );
    let session = SessionId::initial();
    let branch = BranchId::initial();

    let enter_inside = tool
        .execute(
            make_invocation_for(10, session, branch, json!({ "command": "cd inside" })),
            make_ctx(10),
        )
        .await
        .expect("enter inside");
    assert!(!enter_inside.is_error);

    let escape_attempt = tool
        .execute(
            make_invocation_for(
                11,
                session,
                branch,
                json!({ "command": format!("cd '{}'", outside.display()) }),
            ),
            make_ctx(11),
        )
        .await
        .expect("escape command finishes");
    assert_eq!(
        escape_attempt.details_json["session_state"]["cwd_escape_refused"],
        true
    );

    // Next command must STILL execute inside `<workspace>/inside`, NOT `outside`!
    let stored = tool
        .session_store()
        .get(ShellSessionKey::new(session, branch))
        .expect("session stored");
    let canon_inside = canonicalize(&inside).expect("canon inside");
    assert_eq!(stored.cwd(), canon_inside.as_path());
}

#[tokio::test]
async fn direnv_preflight_loads_trusted_workspace_envrc_and_honors_trust_policy() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let sub = workspace.path().join("app");
    fs::create_dir_all(&sub).expect("mkdir app");
    let envrc_path = workspace.path().join(".envrc");
    let envrc_body =
        "export DIRENV_LOADED=active-42\nexport OVERRIDE_ME=from-envrc\nunset DROP_THIS\n";
    fs::write(&envrc_path, envrc_body).expect("write .envrc");

    // 1. Fail-closed default `DenyAll` trust policy does NOT load `.envrc`.
    let denied_cfg = shell_config(workspace.path()).with_direnv(DirenvConfig {
        mode: DirenvMode::Auto,
        trust_policy: DirenvTrustPolicy::DenyAll,
        ..DirenvConfig::default()
    });
    let denied_tool = ShellTool::new(denied_cfg);
    let denied_out = denied_tool
        .execute(
            make_invocation_for(
                20,
                SessionId::initial(),
                BranchId::initial(),
                json!({ "command": "echo \"VAL=${DIRENV_LOADED:-UNSET}\"" }),
            ),
            make_ctx(20),
        )
        .await
        .expect("executes without direnv");
    assert_eq!(denied_out.details_json["stdout"], "VAL=UNSET\n");

    // 2. Digest-pinned trust policy loads `.envrc` from nested `working_subdir`!
    let canon_envrc = canonicalize(&envrc_path).expect("canon envrc");
    let mut pins = BTreeMap::new();
    pins.insert(canon_envrc, ContentDigest::sha256_of(envrc_body.as_bytes()));
    let trusted_cfg = shell_config(workspace.path())
        .with_persistent_session(true)
        .with_direnv(
            DirenvConfig::workspace_declarative()
                .with_trust_policy(DirenvTrustPolicy::AllowDigests(pins)),
        );
    let trusted_tool = ShellTool::new(trusted_cfg);
    let session = SessionId::initial();
    let branch = BranchId::initial();

    // Seed an explicit session override to verify session overrides win over `.envrc`.
    trusted_tool
        .session_store()
        .update(ShellSessionKey::new(session, branch), |state| {
            state.export_env("OVERRIDE_ME", "from-session")
        })
        .expect("seed override");

    let loaded = trusted_tool
        .execute(
            make_invocation_for(
                21,
                session,
                branch,
                json!({
                    "command": "echo \"DIRENV=$DIRENV_LOADED OVER=$OVERRIDE_ME\"",
                    "working_subdir": "app"
                }),
            ),
            make_ctx(21),
        )
        .await
        .expect("direnv loaded execution succeeds");
    assert!(!loaded.is_error, "{}", loaded.details_json);
    assert_eq!(
        loaded.details_json["stdout"],
        "DIRENV=active-42 OVER=from-session\n"
    );
    assert!(loaded.details_json["direnv_source"].is_string());
}
