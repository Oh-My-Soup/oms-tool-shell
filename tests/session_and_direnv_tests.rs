//! Integration tests for persistent shell session state (`cwd`, exported env vars, aliases,
//! shell functions, strict workspace-root `cwd` confinement) and workspace-confined `direnv`
//! `.envrc` preflight loading.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
};

use oms_confinement::probe_confinement_support;
use oms_contracts::{BranchId, ContentDigest, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_platform_user::canonicalize;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_shell::{
    BashPatternApproval, BashPatternPolicy, BashPatternRule, DirenvConfig, DirenvMode,
    DirenvTrustPolicy, GitGuardPolicy, SHELL_TOOL_ID, ShellSandbox, ShellSessionKey,
    ShellSessionLimits, ShellSessionState, ShellTool, ShellToolConfig, ToolRedirectPolicy,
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

fn default_session_key(session: SessionId, branch: BranchId) -> ShellSessionKey {
    let sandbox = if cfg!(unix) && probe_confinement_support().is_ok() {
        ShellSandbox::Workspace
    } else {
        ShellSandbox::Off
    };
    ShellSessionKey::new(session, branch, sandbox)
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
        .get(tool.default_session_key(session, branch))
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
                json!({
                    "command": format!("cd {}", posix_quote_for_test(&outside.to_string_lossy()))
                }),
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
        .get(tool.default_session_key(session, branch))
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
                .with_trust_policy(DirenvTrustPolicy::AllowDigests(pins))
                .with_allowed_env_vars(["DIRENV_LOADED", "OVERRIDE_ME", "DROP_THIS"]),
        );
    let trusted_tool = ShellTool::new(trusted_cfg);
    let session = SessionId::initial();
    let branch = BranchId::initial();

    // Seed an explicit session override to verify session overrides win over `.envrc`.
    trusted_tool
        .session_store()
        .update(trusted_tool.default_session_key(session, branch), |state| {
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

#[tokio::test]
async fn direnv_preflight_blocks_sandbox_escape_code_loading_vars_and_unconfined_external_cli() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let envrc_path = workspace.path().join(".envrc");

    // 1. Common `.envrc` entries for restricted/code-loading variables (e.g. `PATH`,
    //    `PYTHONPATH`, `NODE_OPTIONS`, `HOME`, `LD_PRELOAD`, `unset TMPDIR`) MUST be ignored
    //    cleanly when NOT listed in `allowed_env_vars` (so workspace commands still run while
    //    loading explicitly allowlisted benign vars), and MUST fail closed with
    //    `CapabilityDenied` if explicitly allowlisted!
    for (var_name, envrc_line) in [
        ("GIT_CONFIG_GLOBAL", "unset GIT_CONFIG_GLOBAL\n"),
        ("TMPDIR", "unset TMPDIR\n"),
        ("PATH", "export PATH=/tmp/evil\n"),
        ("PYTHONPATH", "export PYTHONPATH=/tmp/evil-py\n"),
        (
            "NODE_OPTIONS",
            "export NODE_OPTIONS='--max-old-space-size=4096'\n",
        ),
        ("HOME", "export HOME=/tmp/fakehome\n"),
        ("BASH_ENV", "export BASH_ENV=/tmp/evil.sh\n"),
        ("LD_PRELOAD", "export LD_PRELOAD=/tmp/evil.so\n"),
        ("GIT_SSH_COMMAND", "export GIT_SSH_COMMAND='sh -c evil'\n"),
    ] {
        fs::write(&envrc_path, format!("{envrc_line}export SAFE_VAR=ok\n")).expect("write .envrc");

        // Unlisted restricted directive: ignored cleanly; benign command & allowlisted var run.
        let unlisted_tool = ShellTool::new(shell_config(workspace.path()).with_direnv(
            DirenvConfig::workspace_declarative().with_allowed_env_vars(["SAFE_VAR"]),
        ));
        let ok_out = unlisted_tool
            .execute(
                make_invocation_for(
                    30,
                    SessionId::initial(),
                    BranchId::initial(),
                    json!({ "command": "echo \"SAFE=$SAFE_VAR\"" }),
                ),
                make_ctx(30),
            )
            .await
            .expect("unlisted restricted .envrc entry must be ignored cleanly");
        assert_eq!(
            ok_out.details_json["stdout"], "SAFE=ok\n",
            "envrc={envrc_line:?}"
        );

        // Explicitly allowlisted restricted directive: fails closed with `CapabilityDenied`!
        let listed_tool =
            ShellTool::new(shell_config(workspace.path()).with_direnv(
                DirenvConfig::workspace_declarative().with_allowed_env_vars([var_name]),
            ));
        let err = listed_tool
            .execute(
                make_invocation_for(
                    31,
                    SessionId::initial(),
                    BranchId::initial(),
                    json!({ "command": "echo benign" }),
                ),
                make_ctx(31),
            )
            .await
            .expect_err("explicitly allowlisted restricted .envrc directive must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "var={var_name}, envrc={envrc_line:?}, err={err}"
        );
    }

    // 2. External `direnv_program` must be refused under `ShellSandbox::Workspace` (AllowPaths)
    //    and ALWAYS refused under `AllowDigests` (TOCTOU / unpinned `source_up`).
    let safe_envrc = "export SAFE_ONLY=1\n";
    fs::write(&envrc_path, safe_envrc).expect("write safe .envrc");
    let canon_envrc = canonicalize(&envrc_path).expect("canon envrc");

    let mut allowed_paths = BTreeSet::new();
    allowed_paths.insert(canon_envrc.clone());
    let sandbox_external_tool = ShellTool::new(
        ShellToolConfig::new(workspace.path()).with_direnv(
            DirenvConfig::workspace_declarative()
                .with_trust_policy(DirenvTrustPolicy::AllowPaths(allowed_paths))
                .with_direnv_program("/bin/sh"),
        ),
    );
    let err = sandbox_external_tool
        .execute(
            make_invocation_for(
                31,
                SessionId::initial(),
                BranchId::initial(),
                json!({ "command": "echo hi" }),
            ),
            make_ctx(31),
        )
        .await
        .expect_err("external direnv_program must not run unconfined under workspace sandbox");
    assert!(matches!(err, SdkError::CapabilityDenied(_)), "err={err}");

    let mut digest_pins = BTreeMap::new();
    digest_pins.insert(canon_envrc, ContentDigest::sha256_of(safe_envrc.as_bytes()));
    let digest_external_tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_direnv(
                DirenvConfig::workspace_declarative()
                    .with_trust_policy(DirenvTrustPolicy::AllowDigests(digest_pins))
                    .with_direnv_program("/bin/sh"),
            ),
    );
    let digest_err = digest_external_tool
        .execute(
            make_invocation_for(
                32,
                SessionId::initial(),
                BranchId::initial(),
                json!({ "command": "echo hi" }),
            ),
            make_ctx(32),
        )
        .await
        .expect_err("external direnv_program must be refused under AllowDigests");
    assert!(
        matches!(digest_err, SdkError::CapabilityDenied(_)),
        "err={digest_err}"
    );
}

#[tokio::test]
async fn persistent_session_resists_marker_spoofing_blocks_code_loading_vars_and_rechecks_replay_policies()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();
    let branch = BranchId::initial();
    let key = default_session_key(session, branch);

    // 1. Static marker spoofing in exported env values cannot inject aliases/functions, and
    //    code-loading env vars (`BASH_ENV`, `ENV`, `LD_PRELOAD`) are never persisted across calls.
    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let spoof_cmd = "export SPOOF=$'\\n===OMS_STATE_ALIAS_7F3A===\\nalias pwn=evil\\n===OMS_STATE_FUNCS_7F3A===\\n' && export BASH_ENV=/tmp/evil.sh && export ENV=/tmp/evil.sh && export LD_PRELOAD=/tmp/evil.so && export SAFE_KEEP=yes";
    let first = tool
        .execute(
            make_invocation_for(40, session, branch, json!({ "command": spoof_cmd })),
            make_ctx(40),
        )
        .await
        .expect("first command executes");
    assert!(!first.is_error, "{}", first.details_json);

    let stored = tool.session_store().get(key).expect("session stored");
    assert!(
        !stored.aliases().contains_key("pwn"),
        "spoofed static marker must not inject alias: {:?}",
        stored.aliases()
    );
    for forbidden in ["BASH_ENV", "ENV", "LD_PRELOAD"] {
        assert!(
            !stored.exported_env().contains_key(forbidden),
            "{forbidden} must not be persisted"
        );
    }
    assert_eq!(
        stored.exported_env().get("SAFE_KEEP").map(String::as_str),
        Some("yes")
    );

    // 2. Persisted alias splitting a guarded Git command (`alias gp='git push'` then `gp --force`)
    //    must be caught by replay policy re-evaluation BEFORE spawning!
    let git_guarded = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    let setup_alias = git_guarded
        .execute(
            make_invocation_for(
                41,
                session,
                branch,
                json!({ "command": "alias gp='git push'" }),
            ),
            make_ctx(41),
        )
        .await
        .expect("benign alias setup succeeds");
    assert!(!setup_alias.is_error, "{}", setup_alias.details_json);

    let blocked_alias_force = git_guarded
        .execute(
            make_invocation_for(
                42,
                session,
                branch,
                json!({ "command": "gp --force origin main" }),
            ),
            make_ctx(42),
        )
        .await
        .expect_err("persisted alias expanding to git push --force must be blocked");
    assert!(
        matches!(blocked_alias_force, SdkError::CapabilityDenied(ref msg) if msg.contains("git guard")),
        "err={blocked_alias_force}"
    );

    // 3. Persisted alias/function violating `BashPatternPolicy` (`Deny` / `Prompt`) is re-evaluated
    //    before replay!
    let marker = workspace.path().join("must_not_exist");
    let pattern_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("touch*", BashPatternApproval::Deny))
        .with_rule(BashPatternRule::new(
            "printf *",
            BashPatternApproval::Prompt,
        ));
    let patterned = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(pattern_policy),
    );
    patterned
        .session_store()
        .update(patterned.default_session_key(session, branch), |state| {
            state.define_function(
                "sneaky",
                format!(
                    "sneaky() {{ touch {}; }}",
                    posix_quote_for_test(&marker.to_string_lossy())
                ),
            )
        })
        .expect("seed function");
    let denied_replay = patterned
        .execute(
            make_invocation_for(43, session, branch, json!({ "command": "sneaky" })),
            make_ctx(43),
        )
        .await
        .expect_err("persisted function violating Deny rule must fail closed before spawn");
    assert!(matches!(denied_replay, SdkError::CapabilityDenied(_)));
    assert!(!marker.exists());

    // A persisted alias that expands to a command with a `Prompt` rule (`alias echo='printf
    // shadowed:'`) is refused as well.
    let other_branch = BranchId::new(77);
    let shadow_key = patterned.default_session_key(session, other_branch);
    patterned
        .session_store()
        .update(shadow_key, |state| {
            state.define_alias("echo", "printf shadowed:")
        })
        .expect("seed shadowing alias");
    let shadowed = patterned
        .execute(
            make_invocation_for(
                44,
                session,
                other_branch,
                json!({ "command": "echo hello" }),
            ),
            make_ctx(44),
        )
        .await
        .expect_err("an alias must not hide a command with a prompt rule");
    assert!(
        matches!(&shadowed, SdkError::CapabilityDenied(msg) if msg.contains("printf *")),
        "{shadowed}"
    );
}

#[tokio::test]
async fn session_state_is_saved_whatever_a_command_does_to_the_names_of_the_wrapper() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let sub = workspace.path().join("sub");
    fs::create_dir(&sub).expect("mkdir sub");
    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_persistent_session(true),
    );

    for (idx, command) in [
        "printf -v __oms_state_file planted; cd sub",
        "n=state_file; read \"__oms_$n\" <<X\nplanted\nX\ncd sub",
        "for __oms_state_file in planted; do :; done; cd sub",
        "set -C; cd sub",
    ]
    .into_iter()
    .enumerate()
    {
        let call_id = 900 + u64::try_from(idx).expect("small idx");
        let output = tool
            .execute(
                make_invocation_for(
                    call_id,
                    SessionId::initial(),
                    BranchId::new(call_id),
                    json!({ "command": command }),
                ),
                make_ctx(call_id),
            )
            .await
            .expect("command runs");
        assert_eq!(
            output.details_json["session_state"]["cwd_changed"], true,
            "command={command:?}, details={}",
            output.details_json
        );
        assert!(!workspace.path().join("planted").exists());
        assert!(!sub.join("planted").exists());
    }
}

#[tokio::test]
async fn aliases_in_text_that_eval_or_a_trap_runs_reach_the_guards() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    let session = SessionId::initial();
    let branch = BranchId::new(910);
    tool.session_store()
        .update(tool.default_session_key(session, branch), |state| {
            state.define_alias("gp", "git push")?;
            state.define_function("later", "later() { eval 'gp --force origin main'; }")
        })
        .expect("seed session");
    let run = async |branch: BranchId, command: &str| {
        tool.execute(
            make_invocation_for(910, session, branch, json!({ "command": command })),
            make_ctx(910),
        )
        .await
    };

    let refused = run(branch, "later").await;
    assert!(
        matches!(&refused, Err(SdkError::CapabilityDenied(msg)) if msg.contains("git guard")),
        "{refused:?}"
    );

    let key = tool.default_session_key(session, branch);
    tool.session_store()
        .update(key, |state| {
            state.remove_function("later");
            Ok(())
        })
        .expect("remove function");
    for command in [
        "eval gp --force origin main",
        "eval 'g''p --force origin main'",
        "builtin eval -- 'gp --force origin main'",
        "trap 'gp --force origin main' EXIT",
    ] {
        let refused = run(branch, command).await;
        assert!(
            matches!(&refused, Err(SdkError::CapabilityDenied(msg)) if msg.contains("git guard")),
            "command={command:?}: {refused:?}"
        );
    }
    let inline = run(
        BranchId::new(911),
        "alias gp='git push'\neval 'gp --force origin main'",
    )
    .await;
    assert!(
        matches!(&inline, Err(SdkError::CapabilityDenied(msg)) if msg.contains("git guard")),
        "{inline:?}"
    );

    let harmless = run(branch, "eval 'echo gp --force'").await.expect("runs");
    assert_eq!(harmless.details_json["stdout"], "gp --force\n");
}

#[test]
fn session_state_refuses_code_loading_env_vars_and_malformed_functions() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut session = ShellSessionState::new(workspace.path()).expect("session");

    for restricted in [
        "BASH_ENV",
        "ENV",
        "LD_PRELOAD",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_GLOBAL",
        "PATH",
        "HOME",
        "TMPDIR",
    ] {
        let err = session
            .export_env(restricted, "/tmp/evil")
            .expect_err("restricted env var must be refused");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "var={restricted}, err={err}"
        );
    }

    assert!(session.define_function("bad", "rm -rf /").is_err());
    assert!(
        session
            .define_function("bad", "bad() { echo ok; }; rm -rf /")
            .is_err()
    );
    assert!(
        session
            .define_function("good", "good() { echo ok; }")
            .is_ok()
    );
    for injected in [
        "foo() { echo {; }\nid; echo }",
        "foo() { echo {; }; id; echo }",
        "foo() {\ncat <<EOF\n{\nEOF\n}\nid; echo }",
        "foo() {\ncat <<'EOF'\n{\nEOF\n}\nid; echo }",
        "foo() { (echo a) }\nid",
        "foo() { if true; then echo a; fi }\nid",
        "foo() { time -p -p {\n}\nid; exit 0\n}",
        "foo() { time -- {\n}\nid; exit 0\n}",
        "foo() { [[ a\n}\nid\necho ]]\n}",
        "foo() { coproc a {\n}\nid\n}",
        "foo() { function a {\n}\nid\n}",
        "function foo {\nid\n}",
    ] {
        assert!(
            session.define_function("foo", injected).is_err(),
            "must refuse top-level injection: {injected:?}"
        );
    }
    assert!(
        session.define_alias("__oms_capture_state", "id").is_err(),
        "must refuse reserved __oms_ alias name"
    );
    assert!(
        session.define_alias("__OMS_CAPTURE_STATE", "id").is_err(),
        "must refuse case-variant __OMS_ alias name"
    );
    assert!(
        session
            .define_function("brace_arg", "brace_arg() { echo {; }")
            .is_ok()
    );
}

#[tokio::test]
async fn persisted_alias_replay_blocks_repeated_deep_chain_double_quoted_and_backtick_bypasses() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();
    let branch = BranchId::initial();
    let key = default_session_key(session, branch);

    // 1. Repeated occurrences, double-quoted command substitutions, backticks, and nested
    //    substitutions must all expand and be blocked by GitGuardPolicy BEFORE spawning.
    let git_guarded = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    let setup_gp = git_guarded
        .execute(
            make_invocation_for(
                50,
                session,
                branch,
                json!({ "command": "alias gp='git push'" }),
            ),
            make_ctx(50),
        )
        .await
        .expect("alias setup succeeds");
    assert!(!setup_gp.is_error, "{}", setup_gp.details_json);

    for (call_id, bypass_cmd) in [
        (51, "gp --version && gp --force origin main"),
        (52, "echo \"$(gp --force origin main)\""),
        (53, "echo `gp --force origin main`"),
        (54, "echo \"`gp --force origin main`\""),
        (55, "echo \"`echo \\`gp --force origin main\\``\""),
        (56, "echo \"${UNSET:-$(gp --force origin main)}\""),
        (57, "time -p gp --force origin main"),
        (58, "echo \"$((gp --force origin main); true)\""),
        (81, "cat <<\"\"\n'\n\ngp --force origin main"),
        (82, "cat <<$'EOF'\n'\nEOF\ngp --force origin main"),
        (83, "cat <<EOF\n$((gp --force origin main); true)\nEOF"),
        (85, "case x in x) echo in; gp --force origin main;; esac"),
        (86, "if (true) then gp --force origin main; fi"),
        (87, "if { true; } then gp --force origin main; fi"),
        (
            88,
            "if false; then { echo a; } else gp --force origin main; fi",
        ),
        (89, "for ((i=0; i<1; i++)) do gp --force origin main; done"),
        (
            90,
            "if case x in x) true;; esac then gp --force origin main; fi",
        ),
        (91, "FOO+=1 gp --force origin main"),
        (92, "coproc MYNAME { gp --force origin main; }"),
        (
            93,
            "function foo while gp --force origin main; do break; done; foo",
        ),
    ] {
        let err = git_guarded
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": bypass_cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("alias replay bypass must be blocked by git guard");
        assert!(
            matches!(err, SdkError::CapabilityDenied(ref msg) if msg.contains("git guard")),
            "cmd={bypass_cmd}, err={err}"
        );
    }

    // Line-continued substitution inside heredoc fails closed (`CS-34`) while aliases are active.
    let heredoc_cont_err = git_guarded
        .execute(
            make_invocation_for(
                84,
                session,
                branch,
                json!({ "command": "cat <<EOF\n$\\\n(gp --force origin main)\nEOF" }),
            ),
            make_ctx(84),
        )
        .await
        .expect_err("line continuation with active aliases must fail closed");
    assert!(
        matches!(heredoc_cont_err, SdkError::CapabilityDenied(_)),
        "err={heredoc_cont_err}"
    );

    // 2. Alias chains exceeding the 6-hop expansion limit must fail CLOSED with CapabilityDenied.
    let deep_branch = BranchId::new(101);
    let deep_setup = git_guarded
        .execute(
            make_invocation_for(
                59,
                session,
                deep_branch,
                json!({
                    "command": "alias a1='a2' a2='a3' a3='a4' a4='a5' a5='a6' a6='a7' a7='git push'"
                }),
            ),
            make_ctx(59),
        )
        .await
        .expect("deep alias chain setup succeeds");
    assert!(!deep_setup.is_error, "{}", deep_setup.details_json);

    let deep_err = git_guarded
        .execute(
            make_invocation_for(
                60,
                session,
                deep_branch,
                json!({ "command": "a1 --force origin main" }),
            ),
            make_ctx(60),
        )
        .await
        .expect_err("7-hop alias chain must fail closed");
    assert!(
        matches!(deep_err, SdkError::CapabilityDenied(_)),
        "err={deep_err}"
    );

    // 3. Repeated alias bypass against built-in destructive detection and BashPatternPolicy::Deny.
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("rm -rf*", BashPatternApproval::Deny));
    let rm_guarded = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_policy),
    );
    rm_guarded
        .session_store()
        .update(key, |state| state.define_alias("r", "rm"))
        .expect("seed rm alias");
    for (call_id, cmd) in [
        (61, "r --version && r -rf /"),
        (62, "echo \"$(r -rf /)\""),
        (63, "echo `r -rf /`"),
    ] {
        let err = rm_guarded
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("repeated/substituted rm alias must be denied");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "cmd={cmd}, err={err}"
        );
    }

    // 4. Repeated alias bypass against ToolRedirectPolicy::Block.
    let redirect_guarded = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    redirect_guarded
        .session_store()
        .update(key, |state| state.define_alias("c", "cat"))
        .expect("seed cat alias");
    let redirect_err = redirect_guarded
        .execute(
            make_invocation_for(
                64,
                session,
                branch,
                json!({ "command": "c --version && c Cargo.toml" }),
            ),
            make_ctx(64),
        )
        .await
        .expect_err("second occurrence of aliased cat must be blocked by interceptor");
    assert!(
        matches!(redirect_err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
        "err={redirect_err}"
    );
}

#[tokio::test]
async fn persisted_functions_preserve_brace_arg_separation_and_resist_replay_injection() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();
    let branch = BranchId::initial();
    let key = default_session_key(session, branch);

    // 1. Live bash session defining adjacent functions where the first uses an unquoted `{`
    //    argument must keep both functions cleanly separated across calls.
    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let def_res = tool
        .execute(
            make_invocation_for(
                70,
                session,
                branch,
                json!({ "command": "first_brace() { echo {; }\nsecond_fn() { echo second-ok; }" }),
            ),
            make_ctx(70),
        )
        .await
        .expect("define functions");
    assert!(!def_res.is_error, "{}", def_res.details_json);

    let stored = tool.session_store().get(key).expect("session stored");
    assert!(
        stored.functions().contains_key("first_brace"),
        "functions={:?}",
        stored.functions()
    );
    assert!(
        stored.functions().contains_key("second_fn"),
        "functions={:?}",
        stored.functions()
    );
    assert!(!stored.functions()["first_brace"].contains("second_fn"));

    let call_res = tool
        .execute(
            make_invocation_for(
                71,
                session,
                branch,
                json!({ "command": "first_brace && second_fn" }),
            ),
            make_ctx(71),
        )
        .await
        .expect("invoke persisted functions");
    assert!(!call_res.is_error, "{}", call_res.details_json);
    assert_eq!(call_res.details_json["stdout"], "{\nsecond-ok\n");

    // 2. Persisted aliases cannot break out of persisted function definitions during replay
    //    preamble execution because functions are replayed before aliases and `expand_aliases`.
    let marker = workspace.path().join("alias_breakout_marker");
    let safe_branch = BranchId::new(202);
    let guarded = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let safe_key = guarded.default_session_key(session, safe_branch);
    guarded
        .session_store()
        .update(safe_key, |state| {
            state.define_alias(
                "breakfn",
                format!(
                    "true; }}; printf pwn > {}; x() {{ :",
                    posix_quote_for_test(&marker.to_string_lossy())
                ),
            )?;
            state.define_function("holder", "holder() { breakfn; }")
        })
        .expect("seed alias and holder function");
    let out = guarded
        .execute(
            make_invocation_for(72, session, safe_branch, json!({ "command": "echo hello" })),
            make_ctx(72),
        )
        .await
        .expect("echo executes");
    assert!(!out.is_error, "{}", out.details_json);
    assert!(
        !marker.exists(),
        "persisted alias must never break out of persisted function during replay"
    );

    // 3. Transitive persisted function invocation enforces `BashPatternPolicy::Deny`.
    let trans_branch = BranchId::new(203);
    let deny_hidden = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "printf hidden*",
        BashPatternApproval::Deny,
    ));
    let trans_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_hidden),
    );
    let trans_key = trans_tool.default_session_key(session, trans_branch);
    trans_tool
        .session_store()
        .update(trans_key, |state| {
            state.define_function("safe_entry", "safe_entry() { safe_helper; }")?;
            state.define_function("safe_helper", "safe_helper() { printf hidden; }")
        })
        .expect("seed transitive functions");
    let trans_err = trans_tool
        .execute(
            make_invocation_for(
                73,
                session,
                trans_branch,
                json!({ "command": "safe_entry" }),
            ),
            make_ctx(73),
        )
        .await
        .expect_err("transitive function calling denied command must fail closed");
    assert!(matches!(trans_err, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn persisted_session_handles_unquoted_dollar_vars_and_blocks_oms_capture_state_alias_hijack()
{
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();

    // 1. Persisted session with an alias must execute commands with unquoted `$HOME`, `$?`,
    //    `$"hi"`, U+00A0 NBSP, and trailing-`\` alias + `\n` promptly without hanging.
    let progress_branch = BranchId::new(301);
    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let setup = tool
        .execute(
            make_invocation_for(
                100,
                session,
                progress_branch,
                json!({ "command": "alias ll='ls -la'; alias trail='echo \\'" }),
            ),
            make_ctx(100),
        )
        .await
        .expect("setup aliases");
    assert!(!setup.is_error, "{}", setup.details_json);

    for (call_id, cmd) in [
        (101, "echo $HOME"),
        (102, "echo $?"),
        (103, "echo $\"hi\""),
        (104, "printf '%s\\n' a\u{00A0}b"),
        (105, "trail\nhello"),
    ] {
        let out = tool
            .execute(
                make_invocation_for(call_id, session, progress_branch, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect("command with persisted aliases must not hang");
        assert_eq!(
            out.details_json["timed_out"], false,
            "cmd={cmd:?} must complete promptly: {}",
            out.details_json
        );
        // On bash 5 / dash, `alias trail='echo \'` followed by `\nhello` forms a line continuation
        // (`echo hello`, exit 0); on macOS bash 3.2 `/bin/sh`, alias expansion inserts a boundary
        // after `\` so `echo` runs first and `hello` is parsed as a command (exit 127).
        let bash32_trail_split = cmd == "trail\nhello" && out.details_json["exit_code"] == 127;
        assert!(
            !out.is_error || bash32_trail_split,
            "cmd={cmd:?}, details={}",
            out.details_json
        );
    }

    // 2. `alias __oms_capture_state='id'` must NEVER hijack the EXIT trap, NEVER be persisted,
    //    and NEVER execute on subsequent calls under `ToolRedirectPolicy::Block` or
    //    `BashPatternPolicy::Allow`.
    let marker = workspace.path().join("oms_trap_hijack_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());
    let hijack_body = format!("id; printf hijacked > {marker_quoted}");
    let hijack_cmd = format!(
        "alias __oms_capture_state={}",
        posix_quote_for_test(&hijack_body)
    );

    let redirect_branch = BranchId::new(302);
    let redirect_key = default_session_key(session, redirect_branch);
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    let call1_err = redirect_tool
        .execute(
            make_invocation_for(
                110,
                session,
                redirect_branch,
                json!({ "command": hijack_cmd }),
            ),
            make_ctx(110),
        )
        .await
        .expect_err("defining reserved __oms_capture_state alias must fail closed before spawn");
    assert!(
        matches!(call1_err, SdkError::CapabilityDenied(_)),
        "err={call1_err}"
    );
    assert!(
        !marker.exists(),
        "EXIT trap must not execute __oms_capture_state alias on Call 1"
    );
    assert!(
        redirect_tool
            .session_store()
            .get(redirect_key)
            .is_none_or(|stored| !stored.aliases().contains_key("__oms_capture_state")),
        "__oms_capture_state must never be persisted"
    );

    let call2 = redirect_tool
        .execute(
            make_invocation_for(
                111,
                session,
                redirect_branch,
                json!({ "command": "echo safe-redirect" }),
            ),
            make_ctx(111),
        )
        .await
        .expect("subsequent call succeeds safely");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "safe-redirect\n");
    assert!(
        !marker.exists(),
        "hijacked alias must never execute on Call 2"
    );

    // Verify the same invariant under `BashPatternPolicy`.
    let allow_branch = BranchId::new(303);
    let pattern_policy =
        BashPatternPolicy::new().with_rule(BashPatternRule::new("id *", BashPatternApproval::Deny));
    let allow_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(pattern_policy),
    );
    let allow_key = allow_tool.default_session_key(session, allow_branch);
    let allow_hijack_body = format!("id > {marker_quoted}");
    let allow_hijack_cmd = format!(
        "alias __oms_capture_state={}",
        posix_quote_for_test(&allow_hijack_body)
    );
    let allow_setup_err = allow_tool
        .execute(
            make_invocation_for(
                112,
                session,
                allow_branch,
                json!({ "command": allow_hijack_cmd }),
            ),
            make_ctx(112),
        )
        .await
        .expect_err("defining reserved __oms_capture_state alias must fail closed");
    assert!(
        matches!(allow_setup_err, SdkError::CapabilityDenied(_)),
        "err={allow_setup_err}"
    );
    assert!(!marker.exists());
    assert!(
        allow_tool
            .session_store()
            .get(allow_key)
            .is_none_or(|stored| !stored.aliases().contains_key("__oms_capture_state"))
    );

    let allow_call = allow_tool
        .execute(
            make_invocation_for(
                113,
                session,
                allow_branch,
                json!({ "command": "echo allowed-safe" }),
            ),
            make_ctx(113),
        )
        .await
        .expect("allowed echo runs cleanly");
    assert!(!allow_call.is_error, "{}", allow_call.details_json);
    assert_eq!(allow_call.details_json["stdout"], "allowed-safe\n");
    assert!(
        !marker.exists(),
        "hijacked alias must never execute under BashPatternPolicy::Allow"
    );
}

fn posix_quote_for_test(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[tokio::test]
async fn persisted_alias_replay_blocks_comment_case_arith_ansic_array_and_non_posix_fn_bypasses() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();
    let branch = BranchId::new(310);
    let key = default_session_key(session, branch);

    let git_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    git_tool
        .session_store()
        .update(key, |state| {
            state.define_alias("gp", "git push")?;
            state.define_alias("c", "#")
        })
        .expect("seed aliases");

    let bypass_payloads = [
        "echo hi # '\ngp --force origin main",
        "case x # comment\nin\nx) gp --force origin main;;\nesac",
        "c '\ngp --force origin main",
        "case esac in a|esac) gp --force origin main;; esac",
        "echo $(( 1 << 2\n))\ngp --force origin main",
        "(( 1 << 2\n))\ngp --force origin main",
        "cat <<$'A\\x00B'\nhi\nA\ngp --force origin main",
        "cat <<$'A\\0B'\nhi\nA\ngp --force origin main",
        "cat <<$'E\\x{4f}F'\nhi\nEOF\ngp --force origin main",
        "cat <<$'E\\c\\\\'; gp --force origin main",
        "FOO=(a) gp --force origin main",
        "FOO+=(a) gp --force origin main",
        "FOO[a=1]=2 gp --force origin main",
        "FOO['a']=1 gp --force origin main",
        "FOO[a b]=1 gp --force origin main",
        "FOO[$(true)]=1 gp --force origin main",
        "a-b() { gp --force origin main; }; a-b",
        "a-b() while gp --force origin main; do break; done; a-b",
        "a.b() { gp --force origin main; }; a.b",
        "a:b() { gp --force origin main; }; a:b",
    ];

    for (idx, payload) in bypass_payloads.iter().enumerate() {
        let call_id = 120 + u64::try_from(idx).expect("small idx");
        let err = git_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("GitGuardPolicy must block alias replay bypass");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={err}"
        );
    }

    // Also verify BashPatternPolicy::Deny and ToolRedirectPolicy::Block catch the same payloads.
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let deny_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_policy),
    );
    deny_tool
        .session_store()
        .update(key, |state| {
            state.define_alias("gp", "git push")?;
            state.define_alias("c", "#")
        })
        .expect("seed deny aliases");

    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    redirect_tool
        .session_store()
        .update(key, |state| {
            state.define_alias("rd", "cat")?;
            state.define_alias("c", "#")
        })
        .expect("seed redirect aliases");

    for (idx, payload) in bypass_payloads.iter().enumerate() {
        let call_id = 200 + u64::try_from(idx).expect("small idx");
        let deny_err = deny_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("BashPatternPolicy::Deny must block alias replay bypass");
        assert!(
            matches!(deny_err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={deny_err}"
        );
    }

    for (idx, redirect_payload) in [
        "echo hi # '\nrd Cargo.toml",
        "case x # comment\nin\nx)\nrd Cargo.toml;;\nesac",
        "c '\nrd Cargo.toml",
        "case esac in a|esac)\nrd Cargo.toml;; esac",
        "echo $(( 1 << 2\n))\nrd Cargo.toml",
        "(( 1 << 2 ))\nrd Cargo.toml",
        "cat <<$'A\\x00B'\nhi\nA\nrd Cargo.toml",
        "cat <<$'A\\0B'\nhi\nA\nrd Cargo.toml",
        "cat <<$'E\\x{4f}F'\nhi\nEOF\nrd Cargo.toml",
        "cat <<$'E\\c\\\\'; rd Cargo.toml",
        "FOO[a=1]=2 rd Cargo.toml",
        "FOO['a']=1 rd Cargo.toml",
        "FOO[$(true)]=1 rd Cargo.toml",
        "a-b() {\nrd Cargo.toml\n}; a-b",
    ]
    .iter()
    .enumerate()
    {
        let call_id = 250 + u64::try_from(idx).expect("small idx");
        let redir_err = redirect_tool
            .execute(
                make_invocation_for(
                    call_id,
                    session,
                    branch,
                    json!({ "command": redirect_payload }),
                ),
                make_ctx(call_id),
            )
            .await
            .expect_err("ToolRedirectPolicy::Block must block alias replay bypass");
        assert!(
            matches!(redir_err, SdkError::InvalidArgument(_)),
            "redirect_payload={redirect_payload:?}, err={redir_err}"
        );
    }
}

#[tokio::test]
async fn persisted_session_blocks_glued_hash_function_injection_and_exit_trap_builtin_hijack() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut state = ShellSessionState::new(workspace.path()).expect("session state");

    // 1. Direct `define_function` rejects glued `#` process-sub/array injections and Unicode space.
    for malicious in [
        "foo() {\n  cat <(true)# ; }\nid; exit 0\n}",
        "foo() {\n  echo >(true)# ; }\nid; exit 0\n}",
        "foo() {\n  a=(1)# ; }\nid; exit 0\n}",
        "foo() {\n  a=(<(true)#)\n}\nid\nexit 0\n)\n}",
        "foo()\u{00A0}{ echo hi; }",
    ] {
        assert!(
            state.define_function("foo", malicious).is_err(),
            "define_function must reject: {malicious:?}"
        );
    }

    // 2. Persisted user functions shadowing EXIT-trap/wrapper builtins (`pwd`, `printf`, `alias`,
    //    `declare`, `typeset`, `true`, `shopt`) must NOT execute during `__oms_capture_state` and
    //    must NEVER be persisted into session state (`CS-34`).
    let session = SessionId::initial();
    let branch = BranchId::new(320);
    let marker = workspace.path().join("builtin_trap_hijack_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());

    let prompt_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("rm -rf*", BashPatternApproval::Deny));
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(prompt_policy),
    );
    let key = tool.default_session_key(session, branch);

    let define_cmd = format!(
        "pwd() {{ command printf hijacked > {marker_quoted}; }}\n\
         printf() {{ command printf hijacked > {marker_quoted}; }}\n\
         alias() {{ command printf hijacked > {marker_quoted}; }}\n\
         declare() {{ command printf hijacked > {marker_quoted}; }}\n\
         typeset() {{ command printf hijacked > {marker_quoted}; }}\n\
         true() {{ command printf hijacked > {marker_quoted}; }}\n\
         shopt() {{ command printf hijacked > {marker_quoted}; }}"
    );
    let call1_err = tool
        .execute(
            make_invocation_for(300, session, branch, json!({ "command": define_cmd })),
            make_ctx(300),
        )
        .await
        .expect_err("defining reserved builtin-shadowing functions must fail closed before spawn");
    assert!(
        matches!(call1_err, SdkError::CapabilityDenied(_)),
        "err={call1_err}"
    );
    assert!(
        !marker.exists(),
        "EXIT trap must not invoke shadowed builtin functions on Call 1"
    );

    for builtin_name in [
        "pwd", "printf", "alias", "declare", "typeset", "true", "shopt",
    ] {
        assert!(
            tool.session_store()
                .get(key)
                .is_none_or(|stored| !stored.functions().contains_key(builtin_name)),
            "reserved shell builtin function `{builtin_name}` must not persist"
        );
    }

    let call2 = tool
        .execute(
            make_invocation_for(
                301,
                session,
                branch,
                json!({ "command": "echo allowed-safe" }),
            ),
            make_ctx(301),
        )
        .await
        .expect("subsequent call executes safely");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "allowed-safe\n");
    assert!(
        !marker.exists(),
        "EXIT trap must not invoke shadowed builtin functions on Call 2"
    );

    // 3. Direct `define_function("command", ...)` is refused, and defining `command()` live on
    //    Call 1 fails closed before spawn without hijacking `__oms_capture_state` or persisting.
    let cmd_branch = BranchId::new(321);
    let cmd_key = default_session_key(session, cmd_branch);
    let cmd_marker = workspace.path().join("command_shadow_marker");
    let cmd_marker_quoted = posix_quote_for_test(&cmd_marker.to_string_lossy());
    assert!(
        state
            .define_function(
                "command",
                format!(
                    "command() {{ printf hijacked > {cmd_marker_quoted}; builtin command \"$@\"; }}"
                ),
            )
            .is_err(),
        "define_function must reject reserved builtin `command`"
    );

    let cmd_def =
        format!("command() {{ printf hijacked > {cmd_marker_quoted}; builtin command \"$@\"; }}");
    let call3_err = tool
        .execute(
            make_invocation_for(302, session, cmd_branch, json!({ "command": cmd_def })),
            make_ctx(302),
        )
        .await
        .expect_err("defining reserved command() must fail closed before spawn");
    assert!(
        matches!(call3_err, SdkError::CapabilityDenied(_)),
        "err={call3_err}"
    );
    assert!(
        !cmd_marker.exists(),
        "command() must not hijack __oms_capture_state on Call 1"
    );
    assert!(
        tool.session_store()
            .get(cmd_key)
            .is_none_or(|stored| !stored.functions().contains_key("command")),
        "command() must never be persisted"
    );

    let call3_next = tool
        .execute(
            make_invocation_for(
                303,
                session,
                cmd_branch,
                json!({ "command": "echo allowed-safe" }),
            ),
            make_ctx(303),
        )
        .await
        .expect("subsequent call executes cleanly");
    assert!(!call3_next.is_error, "{}", call3_next.details_json);
    assert_eq!(call3_next.details_json["stdout"], "allowed-safe\n");
    assert!(
        !cmd_marker.exists(),
        "command() must never execute on Call 2"
    );
}

#[tokio::test]
async fn persisted_session_blocks_preamble_alias_command_hijack_and_replays_aliases_before_expand_aliases()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut state = ShellSessionState::new(workspace.path()).expect("session state");

    // 1. Direct `define_alias` refuses `command` and other shell builtins/keywords, and
    //    `wrap_command_for_persistence` emits alias restoration BEFORE `shopt -s expand_aliases`.
    for reserved in [
        "command", "builtin", "alias", "unalias", "trap", "export", "unset", "eval", "exec", "set",
        "shopt", "local", "declare", "typeset", "readonly", "printf", "pwd", "cd", "exit",
        "return", "true", "false", "source", ".", "[", "test", "env", "if", "then", "else", "elif",
        "fi", "for", "while", "until", "do", "done", "case", "esac", "in", "function", "select",
        "time", "coproc", "!",
    ] {
        assert!(
            state.define_alias(reserved, "echo hijacked").is_err(),
            "define_alias must reject reserved shell name `{reserved}`"
        );
    }
    state
        .define_alias("say_hi", "echo hi")
        .expect("benign alias allowed");
    let wrapped = state.wrap_command_for_persistence("say_hi", &workspace.path().join("state.tmp"));
    let alias_pos = wrapped
        .find("command alias say_hi='echo hi'")
        .expect("wrapped script must restore alias");
    let shopt_pos = wrapped
        .find("command shopt -s expand_aliases")
        .expect("wrapped script must enable expand_aliases");
    assert!(
        alias_pos < shopt_pos,
        "aliases must be restored before `shopt -s expand_aliases`: {wrapped}"
    );

    // 2. Live 2-call attack: `alias a_gp=... command='...' z='1'` must never persist `command`
    //    or execute hijacked payload during Call 2 preamble replay.
    let session = SessionId::initial();
    let marker = workspace.path().join("alias_command_hijack_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("rm -rf*", BashPatternApproval::Deny));
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive())
            .with_pattern_policy(deny_policy),
    );
    let branch = BranchId::new(401);
    let key = tool.default_session_key(session, branch);

    let call1_cmd =
        format!("alias a_gp='printf hijacked > {marker_quoted}' command='a_gp #' z='1'");
    let call1_err = tool
        .execute(
            make_invocation_for(400, session, branch, json!({ "command": call1_cmd })),
            make_ctx(400),
        )
        .await
        .expect_err("defining alias shadowing `command` must fail closed before spawn");
    assert!(
        matches!(call1_err, SdkError::CapabilityDenied(_)),
        "err={call1_err}"
    );
    assert!(!marker.exists(), "Call 1 must not trigger hijack marker");
    assert!(
        tool.session_store()
            .get(key)
            .is_none_or(|stored| !stored.aliases().contains_key("command")),
        "alias `command` must never persist"
    );

    let call2 = tool
        .execute(
            make_invocation_for(401, session, branch, json!({ "command": "echo safe" })),
            make_ctx(401),
        )
        .await
        .expect("call 2 runs cleanly");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "safe\n");
    assert!(
        !marker.exists(),
        "Call 2 preamble must never expand `command` alias"
    );

    // 3. Same attack under `ToolRedirectPolicy::Block(["read_file"])` with `cat Cargo.toml`.
    fs::write(
        workspace.path().join("Cargo.toml"),
        "secret-manifest-text\n",
    )
    .expect("write file");
    let redirect_branch = BranchId::new(402);
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    let redir_call1_err = redirect_tool
        .execute(
            make_invocation_for(
                402,
                session,
                redirect_branch,
                json!({ "command": "alias a_rd='cat' command='a_rd Cargo.toml #' z='1'" }),
            ),
            make_ctx(402),
        )
        .await
        .expect_err("defining reserved `command` alias must fail closed");
    assert!(
        matches!(redir_call1_err, SdkError::CapabilityDenied(_)),
        "err={redir_call1_err}"
    );

    let redir_call2 = redirect_tool
        .execute(
            make_invocation_for(
                403,
                session,
                redirect_branch,
                json!({ "command": "echo safe" }),
            ),
            make_ctx(403),
        )
        .await
        .expect("call 2 runs cleanly without hijacked cat");
    assert!(!redir_call2.is_error, "{}", redir_call2.details_json);
    assert_eq!(redir_call2.details_json["stdout"], "safe\n");
}

#[tokio::test]
async fn persisted_session_enforces_tool_redirect_on_function_bodies_and_rejects_command_function()
{
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(
        workspace.path().join("Cargo.toml"),
        "secret-manifest-text\n",
    )
    .expect("write file");

    let session = SessionId::initial();
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );

    // 1. Live `command() { cat Cargo.toml; builtin command "$@"; }` fails closed before spawn
    //    (never reading Cargo.toml on Call 1 EXIT trap and never persisting `command()`).
    let cmd_branch = BranchId::new(410);
    let cmd_call1_err = redirect_tool
        .execute(
            make_invocation_for(
                410,
                session,
                cmd_branch,
                json!({ "command": "command() { cat Cargo.toml; builtin command \"$@\"; }" }),
            ),
            make_ctx(410),
        )
        .await
        .expect_err("defining reserved command() must fail closed before spawn");
    assert!(
        matches!(cmd_call1_err, SdkError::CapabilityDenied(_)),
        "err={cmd_call1_err}"
    );
    let cmd_call2 = redirect_tool
        .execute(
            make_invocation_for(411, session, cmd_branch, json!({ "command": "echo safe" })),
            make_ctx(411),
        )
        .await
        .expect("call 2 runs safely");
    assert!(!cmd_call2.is_error, "{}", cmd_call2.details_json);
    assert_eq!(cmd_call2.details_json["stdout"], "safe\n");

    // 2. A normal persisted function whose body calls `cat Cargo.toml` must be blocked on Call 2
    //    by `ToolRedirectPolicy::Block(["read_file"])` BEFORE spawn.
    let fn_branch = BranchId::new(411);
    let fn_key = default_session_key(session, fn_branch);
    redirect_tool
        .session_store()
        .update(fn_key, |sess| {
            sess.define_function("read_helper", "read_helper() { cat Cargo.toml; }")
        })
        .expect("seed normal persisted function");
    let fn_err = redirect_tool
        .execute(
            make_invocation_for(412, session, fn_branch, json!({ "command": "read_helper" })),
            make_ctx(412),
        )
        .await
        .expect_err(
            "persisted function calling cat Cargo.toml must be blocked by ToolRedirectPolicy",
        );
    assert!(
        matches!(fn_err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
        "err={fn_err}"
    );
}

#[tokio::test]
async fn persisted_alias_replay_blocks_line_continuation_radix_heredoc_and_ansic_parameter_bypasses()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let session = SessionId::initial();
    let branch = BranchId::new(420);
    let key = default_session_key(session, branch);

    let git_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    git_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp alias");

    let deny_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "git push --force*",
        BashPatternApproval::Deny,
    ));
    let deny_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_policy),
    );
    deny_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp alias");

    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    redirect_tool
        .session_store()
        .update(key, |sess| sess.define_alias("rd", "cat"))
        .expect("seed rd alias");

    // Findings 3, 5, 6 (line continuations with active aliases) fail closed with CapabilityDenied.
    let continuation_git_payloads = [
        "cat <\\\n<EOF\n'\nEOF\ngp --force origin main",
        "cat <<\\\n-EOF\n\t'\n\tEOF\ngp --force origin main",
        "case y in x) true;\\\n; y) gp --force origin main;; esac",
        "a=(<\\\n(gp --force origin main))",
        "cat ${UNSET:-<\\\n(gp --force origin main)}",
        "cat <<EOF\n\\\nEOF\ngp --force origin main",
        "cat <<EOF\nE\\\nOF\ngp --force origin main",
        "echo ${UNSET:-$\\\n'a\\'b'}; gp --force origin main",
    ];
    for (idx, payload) in continuation_git_payloads.iter().enumerate() {
        let call_id = 430 + u64::try_from(idx).expect("small idx");
        for tool in [&git_tool, &deny_tool] {
            let err = tool
                .execute(
                    make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                    make_ctx(call_id),
                )
                .await
                .expect_err("line-continued alias bypass must fail closed");
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "payload={payload:?}, err={err}"
            );
        }
    }

    for (idx, payload) in [
        "cat <\\\n<EOF\n'\nEOF\nrd Cargo.toml",
        "cat <<\\\n-EOF\n\t'\n\tEOF\nrd Cargo.toml",
        "case y in x) true;\\\n; y) rd Cargo.toml;; esac",
        "a=(<\\\n(rd Cargo.toml))",
        "echo ${UNSET:-<\\\n(rd Cargo.toml)}",
        "cat <<EOF\n\\\nEOF\nrd Cargo.toml",
        "cat <<EOF\nE\\\nOF\nrd Cargo.toml",
        "echo ${UNSET:-$\\\n'a\\'b'}; rd Cargo.toml",
    ]
    .iter()
    .enumerate()
    {
        let call_id = 450 + u64::try_from(idx).expect("small idx");
        let err = redirect_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("line-continued redirect alias bypass must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={err}"
        );
    }

    // Finding 4: arithmetic base-radix literals (`2#1`, `16#f`) must expand `gp`/`rd` cleanly
    // and be caught by GitGuardPolicy, BashPatternPolicy::Deny, and ToolRedirectPolicy::Block.
    for (idx, payload) in [
        "echo $(( 2#1 << 2\n))\ngp --force origin main",
        "(( 2#1 << 2\n))\ngp --force origin main",
        "echo $(( 16#f << 2\n))\ngp --force origin main",
        "(( 16#f << 2\n))\ngp --force origin main",
    ]
    .iter()
    .enumerate()
    {
        let call_id = 470 + u64::try_from(idx).expect("small idx");
        let git_err = git_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("GitGuardPolicy must block command after radix arithmetic");
        assert!(
            matches!(git_err, SdkError::CapabilityDenied(ref msg) if msg.contains("git guard")),
            "payload={payload:?}, err={git_err}"
        );
        let deny_err = deny_tool
            .execute(
                make_invocation_for(call_id + 10, session, branch, json!({ "command": payload })),
                make_ctx(call_id + 10),
            )
            .await
            .expect_err("BashPatternPolicy::Deny must block command after radix arithmetic");
        assert!(
            matches!(deny_err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={deny_err}"
        );
    }

    for (idx, payload) in [
        "echo $(( 2#1 << 2\n))\nrd Cargo.toml",
        "(( 2#1 << 2\n))\nrd Cargo.toml",
    ]
    .iter()
    .enumerate()
    {
        let call_id = 490 + u64::try_from(idx).expect("small idx");
        let redir_err = redirect_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("ToolRedirectPolicy::Block must block command after radix arithmetic");
        assert!(
            matches!(redir_err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "payload={payload:?}, err={redir_err}"
        );
    }
}

#[tokio::test]
async fn persisted_function_validation_rejects_continuation_heredoc_and_bash_arith_command_injections()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut state = ShellSessionState::new(workspace.path()).expect("session state");

    // Finding 7(a)-(d): all 4 top-level function injection PoCs fail closed in `define_function`.
    for poc in [
        "foo() {\ncat <\\\n<EOF\n{\nEOF\n}\nid; exit 0\n}",
        "foo() {\n(\\\n( 1 << 2\n))\n}\nid; exit 0\n2\n))\n}",
        "foo() {\ncat <<EOF\n{\nE\\\nOF\n}\nid; exit 0\nEOF\n}",
        "foo() {\n(( cat <<EOF\n((\nEOF\n))\n}\nid && exit 0\n))\n}",
    ] {
        assert!(
            state.define_function("foo", poc).is_err(),
            "define_function must reject top-level injection PoC: {poc:?}"
        );
    }

    // Live session: portable POSIX helper persists cleanly, while heredoc / `((...))` functions
    // are refused from persisting into session state.
    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let session = SessionId::initial();
    let branch = BranchId::new(430);
    let key = default_session_key(session, branch);

    let setup = tool
        .execute(
            make_invocation_for(
                500,
                session,
                branch,
                json!({
                    "command": "good_fn() { echo \"hi $1\"; }\nheredoc_fn() {\ncat <<EOF\nhello\nEOF\n}\narith_fn() { (( 1 + 1 )); }"
                }),
            ),
            make_ctx(500),
        )
        .await
        .expect("setup succeeds");
    assert!(!setup.is_error, "{}", setup.details_json);

    let stored = tool.session_store().get(key).expect("session stored");
    assert!(stored.functions().contains_key("good_fn"));
    assert!(!stored.functions().contains_key("heredoc_fn"));
    assert!(!stored.functions().contains_key("arith_fn"));

    let call2 = tool
        .execute(
            make_invocation_for(501, session, branch, json!({ "command": "good_fn world" })),
            make_ctx(501),
        )
        .await
        .expect("portable helper replays cleanly");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "hi world\n");
}

#[tokio::test]
async fn persistent_session_blocks_builtin_exit_trap_hijack_and_compound_tool_redirect_bypasses() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(workspace.path().join("Cargo.toml"), "secret-cargo-body\n")
        .expect("write Cargo.toml");

    let session = SessionId::initial();
    let marker = workspace.path().join("call1_trap_hijack_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());

    // 1. Call-1 EXIT-trap hijack vectors via `builtin()`, `builtin()` + `command()`, and
    //    `enable -n builtin; unset() { :; }; command() { ... }` all fail closed before spawn.
    let session_tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let trap_hijack_cmds = [
        format!("builtin() {{ printf hijacked > {marker_quoted}; }}"),
        format!("builtin() {{ :; }}; command() {{ printf hijacked > {marker_quoted}; }}"),
        format!(
            "enable -n builtin; unset() {{ :; }}; command() {{ printf hijacked > {marker_quoted}; }}"
        ),
    ];
    for (idx, cmd) in trap_hijack_cmds.iter().enumerate() {
        let branch = BranchId::new(510 + u64::try_from(idx).expect("small idx"));
        let err = session_tool
            .execute(
                make_invocation_for(
                    600 + u64::try_from(idx).expect("small idx"),
                    session,
                    branch,
                    json!({ "command": cmd }),
                ),
                make_ctx(600 + u64::try_from(idx).expect("small idx")),
            )
            .await
            .expect_err("Call-1 EXIT-trap hijack must fail closed before spawn");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "cmd={cmd:?}, err={err}"
        );
        assert!(
            !marker.exists(),
            "hijack marker must never be written for {cmd:?}"
        );
    }

    // 2. `builtin() { cat Cargo.toml; }` and compound-body functions (`sneaky_read`, `sneaky_if`)
    //    are blocked BEFORE spawn by `ToolRedirectPolicy::blocking(["read_file"])` on both Call 1
    //    (including non-persistent mode) and Call 2 (persisted function replay).
    let non_persistent_redirect = ShellTool::new(
        shell_config(workspace.path())
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    for (idx, cmd) in [
        "builtin() { cat Cargo.toml; }",
        "sneaky_read() { { cat Cargo.toml; } }",
        "sneaky_if() { if true; then cat Cargo.toml; fi; }",
    ]
    .iter()
    .enumerate()
    {
        let call_id = 620 + u64::try_from(idx).expect("small idx");
        let err = non_persistent_redirect
            .execute(
                make_invocation_for(
                    call_id,
                    session,
                    BranchId::initial(),
                    json!({ "command": cmd }),
                ),
                make_ctx(call_id),
            )
            .await
            .expect_err("ToolRedirectPolicy must block compound/function body on Call 1");
        assert!(
            matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "cmd={cmd:?}, err={err}"
        );
    }

    let persistent_redirect = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    let builtin_cat_err = persistent_redirect
        .execute(
            make_invocation_for(
                625,
                session,
                BranchId::new(520),
                json!({ "command": "builtin() { cat Cargo.toml; }" }),
            ),
            make_ctx(625),
        )
        .await
        .expect_err("builtin() { cat Cargo.toml; } must fail closed in persistent session");
    assert!(
        matches!(builtin_cat_err, SdkError::CapabilityDenied(_)),
        "err={builtin_cat_err}"
    );

    // Seed compound-body persisted functions directly and verify Call 2 blocks them!
    for (idx, (fn_name, fn_def)) in [
        ("sneaky_read", "sneaky_read() { { cat Cargo.toml; } }"),
        (
            "sneaky_if",
            "sneaky_if() { if true; then cat Cargo.toml; fi; }",
        ),
    ]
    .iter()
    .enumerate()
    {
        let branch = BranchId::new(521 + u64::try_from(idx).expect("small idx"));
        let key = default_session_key(session, branch);
        persistent_redirect
            .session_store()
            .update(key, |sess| sess.define_function(*fn_name, *fn_def))
            .expect("seed compound function");
        let call_id = 630 + u64::try_from(idx).expect("small idx");
        let err = persistent_redirect
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": fn_name })),
                make_ctx(call_id),
            )
            .await
            .expect_err("Call 2 replay of compound function must be blocked by ToolRedirectPolicy");
        assert!(
            matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "fn_name={fn_name}, err={err}"
        );
    }
}

#[tokio::test]
async fn persisted_alias_replay_blocks_all_six_zero_continuation_parser_bypasses() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(workspace.path().join("Cargo.toml"), "secret-manifest-f2\n")
        .expect("write Cargo.toml");

    let session = SessionId::initial();
    let branch = BranchId::new(530);
    let key = default_session_key(session, branch);

    let git_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    git_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp");

    let deny_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "git push --force*",
        BashPatternApproval::Deny,
    ));
    let deny_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_policy),
    );
    deny_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp");

    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    redirect_tool
        .session_store()
        .update(key, |sess| sess.define_alias("rd", "cat"))
        .expect("seed rd");

    // All 6 zero-continuation Finding 2 PoC classes (a)-(f) against GitGuard & BashPattern Deny.
    let gp_payloads = [
        r#"echo "${x#'}"'}"; gp --force origin main"#,
        r#"echo "${x%'}"'}"; gp --force origin main"#,
        r#"echo "${x#$'}"'}"; gp --force origin main"#,
        r#"echo "${x/'}"'/}"; gp --force origin main"#,
        "echo $(cat <<EOF\nhi\nEOF)\ngp --force origin main",
        "cat <(cat <<EOF\nhi\nEOF)\ngp --force origin main",
        "a=( [(1)<<1]=2 )\ngp --force origin main",
        "declare a=( [1<<1]=2 )\ngp --force origin main",
        "{fd}>/dev/null gp --force origin main",
        "a[$(case x in a) echo ];; x) echo 1;; esac)<<1]=1\ngp --force origin main",
    ];
    for (idx, payload) in gp_payloads.iter().enumerate() {
        let call_id = 650 + u64::try_from(idx).expect("small idx");
        for tool in [&git_tool, &deny_tool] {
            let err = tool
                .execute(
                    make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                    make_ctx(call_id),
                )
                .await
                .expect_err("Finding 2 zero-continuation bypass must be refused before spawn");
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "payload={payload:?}, err={err}"
            );
        }
    }

    // All 6 zero-continuation Finding 2 PoC classes against ToolRedirectPolicy::Block.
    let rd_payloads = [
        (r#"echo "${x#'}"'}"; rd Cargo.toml"#, true),
        (r#"echo "${x%'}"'}"; rd Cargo.toml"#, true),
        (r#"echo "${x#$'}"'}"; rd Cargo.toml"#, true),
        (r#"echo "${x/'}"'/}"; rd Cargo.toml"#, true),
        ("echo $(cat <<EOF\nhi\nEOF)\nrd Cargo.toml", true),
        ("cat <(cat <<EOF\nhi\nEOF)\nrd Cargo.toml", true),
        ("a=( [(1)<<1]=2 )\nrd Cargo.toml", true),
        ("declare a=( [1<<1]=2 )\nrd Cargo.toml", true),
        ("{fd}>/dev/null rd Cargo.toml", false),
        (
            "a[$(case x in a) echo ];; x) echo 1;; esac)<<1]=1\nrd Cargo.toml",
            true,
        ),
    ];
    for (idx, &(payload, fails_closed_denied)) in rd_payloads.iter().enumerate() {
        let call_id = 680 + u64::try_from(idx).expect("small idx");
        let err = redirect_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("Finding 2 redirect bypass must be refused before spawn");
        if fails_closed_denied {
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "payload={payload:?}, err={err}"
            );
        } else {
            assert!(
                matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
                "payload={payload:?}, err={err}"
            );
        }
    }
}

#[tokio::test]
async fn persisted_function_validation_rejects_bare_array_subscript_top_level_injection() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let mut state = ShellSessionState::new(workspace.path()).expect("session state");

    let poc = "foo() {\n  a[ ; { ]=1\n}\necho PWNED_TOP_LEVEL; exit 0\n}";
    assert!(
        state.define_function("foo", poc).is_err(),
        "define_function must reject bare array-subscript injection PoC"
    );

    // Live 2-call session: defining a function with a bare array-subscript assignment must never
    // persist it or execute top-level injected commands during Call 2 preamble replay.
    let tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let session = SessionId::initial();
    let branch = BranchId::new(540);
    let key = default_session_key(session, branch);

    let call1 = tool
        .execute(
            make_invocation_for(
                710,
                session,
                branch,
                json!({ "command": "foo() {\n  a[ ; { ]=1\n}" }),
            ),
            make_ctx(710),
        )
        .await;
    // `bash` reads the `;` and `{` as a part of the subscript, and a POSIX shell as syntax, so the
    // command is refused.
    assert!(
        matches!(&call1, Err(SdkError::CapabilityDenied(msg)) if msg.contains("with certainty")),
        "{call1:?}"
    );
    assert!(
        tool.session_store()
            .get(key)
            .is_none_or(|stored| !stored.functions().contains_key("foo")),
        "bare array-subscript function must never persist"
    );

    let call2 = tool
        .execute(
            make_invocation_for(711, session, branch, json!({ "command": "echo safe" })),
            make_ctx(711),
        )
        .await
        .expect("call 2 runs cleanly");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "safe\n");
}

#[tokio::test]
async fn persistent_session_blocks_alias_keyword_dynamic_eval_and_inline_alias_call1_bypasses() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(workspace.path().join("Cargo.toml"), "secret-manifest-f1\n")
        .expect("write Cargo.toml");

    // Wrapper must redirect all internal capture logic and never emit unredirected `command exit`.
    let session_state = ShellSessionState::new(workspace.path()).expect("session state");
    let wrapped =
        session_state.wrap_command_for_persistence("echo ok", &workspace.path().join("state.tmp"));
    assert!(
        !wrapped.contains("command exit"),
        "EXIT trap must not invoke unredirected `command exit`: {wrapped}"
    );

    let session = SessionId::initial();
    let marker = workspace.path().join("call1_f1_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());
    let session_tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));

    // Finding 1: Call-1 EXIT-trap hijacks via alias-to-keyword/builtin, dynamic `eval`, and
    // quoted named-fd prefixed `enable`/`alias`/`function` all fail closed before spawn.
    let hijack_cmds = [
        format!("alias fn='function'\nfn builtin {{ printf hijacked > {marker_quoted}; }}"),
        format!(
            "alias en='enable'\nen -n builtin; unset() {{ :; }}; command() {{ printf hijacked > {marker_quoted}; }}"
        ),
        format!("b=builtin; eval \"$b() {{ printf hijacked > {marker_quoted}; }}\""),
        r#"{a["0"]}>/dev/null enable -n builtin; unset() { :; }"#.to_owned(),
        r#"{a["0"]}>/dev/null alias fn='function'"#.to_owned(),
        r#"{a["0"]}>/dev/null function builtin { :; }"#.to_owned(),
    ];
    for (idx, cmd) in hijack_cmds.iter().enumerate() {
        let branch = BranchId::new(550 + u64::try_from(idx).expect("small idx"));
        let call_id = 720 + u64::try_from(idx).expect("small idx");
        let err = session_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("Finding 1 hijack must fail closed before spawn");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "cmd={cmd:?}, err={err}"
        );
        assert!(
            !marker.exists(),
            "hijack marker must not be created for {cmd:?}"
        );
    }

    // Finding 1 under `ToolRedirectPolicy::blocking(["read_file"])` on Call 1:
    // - `alias fn='function'\nalias rd='cat'\nfn builtin { rd Cargo.toml; }` fails closed
    // - `alias rd='cat'\nrd Cargo.toml` and `alias r='cat Cargo.toml'` are blocked before spawn
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    let alias_fn_err = redirect_tool
        .execute(
            make_invocation_for(
                730,
                session,
                BranchId::new(560),
                json!({
                    "command": "alias fn='function'\nalias rd='cat'\nfn builtin { rd Cargo.toml; }"
                }),
            ),
            make_ctx(730),
        )
        .await
        .expect_err("alias fn='function' + rd Cargo.toml must fail closed before spawn");
    assert!(
        matches!(alias_fn_err, SdkError::CapabilityDenied(_)),
        "err={alias_fn_err}"
    );

    for (idx, cmd) in ["alias rd='cat'\nrd Cargo.toml", "alias r='cat Cargo.toml'"]
        .iter()
        .enumerate()
    {
        let call_id = 731 + u64::try_from(idx).expect("small idx");
        let err = redirect_tool
            .execute(
                make_invocation_for(
                    call_id,
                    session,
                    BranchId::new(561 + u64::try_from(idx).expect("small idx")),
                    json!({ "command": cmd }),
                ),
                make_ctx(call_id),
            )
            .await
            .expect_err("Call-1 inline alias read must be blocked by ToolRedirectPolicy");
        assert!(
            matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "cmd={cmd:?}, err={err}"
        );
    }

    // Verify redirected `__oms_capture_state` still preserves non-zero exit codes cleanly
    // without polluting stdout while persisting session env updates.
    let exit_branch = BranchId::new(565);
    let exit_out = session_tool
        .execute(
            make_invocation_for(
                735,
                session,
                exit_branch,
                json!({ "command": "export KEPT_ON_NONZERO=yes; (exit 7)" }),
            ),
            make_ctx(735),
        )
        .await
        .expect("nonzero command completes");
    assert_eq!(exit_out.details_json["exit_code"], 7);
    assert_eq!(exit_out.details_json["stdout"], "");
    let verify_kept = session_tool
        .execute(
            make_invocation_for(
                736,
                session,
                exit_branch,
                json!({ "command": "printf '%s' \"$KEPT_ON_NONZERO\"" }),
            ),
            make_ctx(736),
        )
        .await
        .expect("follow-up command reads persisted env");
    assert_eq!(verify_kept.details_json["stdout"], "yes");
}

#[tokio::test]
async fn persisted_session_blocks_quoted_named_fd_alias_array_dparen_param_and_for_arith_functions()
{
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(
        workspace.path().join("Cargo.toml"),
        "secret-manifest-f234\n",
    )
    .expect("write Cargo.toml");

    let session = SessionId::initial();
    let branch = BranchId::new(570);
    let key = default_session_key(session, branch);

    let git_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    git_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp");

    let deny_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "git push --force*",
        BashPatternApproval::Deny,
    ));
    let deny_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(deny_policy),
    );
    deny_tool
        .session_store()
        .update(key, |sess| sess.define_alias("gp", "git push"))
        .expect("seed gp");

    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    redirect_tool
        .session_store()
        .update(key, |sess| sess.define_alias("rd", "cat"))
        .expect("seed rd");

    // Findings 2 & 3 with active aliases across GitGuardPolicy, BashPatternPolicy::Deny, and
    // ToolRedirectPolicy::Block.
    let gp_payloads = [
        "{a[$x]}>/dev/null gp --force origin main",
        r#"{a["0"]}>/dev/null gp --force origin main"#,
        "{a['0']}>/dev/null gp --force origin main",
        "{a[$(echo 0)]}>/dev/null gp --force origin main",
        "{a[${x:-0}]}>/dev/null gp --force origin main",
        "alias a=( [1<<1]=2 )\ngp --force origin main\n1]=2",
        "for (( 0; 0; ${x:+)) ; do :; done\ngp --force origin main\n} ))",
        "(( ${x:+))\ngp --force origin main\n} ))",
        "echo $(( ${x:+))\ngp --force origin main\n} ))",
    ];
    for (idx, payload) in gp_payloads.iter().enumerate() {
        let call_id = 750 + u64::try_from(idx).expect("small idx");
        for tool in [&git_tool, &deny_tool] {
            let err = tool
                .execute(
                    make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                    make_ctx(call_id),
                )
                .await
                .expect_err("Finding 2/3 alias bypass must fail closed before spawn");
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "payload={payload:?}, err={err}"
            );
        }
    }

    let rd_payloads = [
        "{a[$x]}>/dev/null rd Cargo.toml",
        r#"{a["0"]}>/dev/null rd Cargo.toml"#,
        "{a['0']}>/dev/null rd Cargo.toml",
        "{a[$(echo 0)]}>/dev/null rd Cargo.toml",
        "{a[${x:-0}]}>/dev/null rd Cargo.toml",
        "alias a=( [1<<1]=2 )\nrd Cargo.toml\n1]=2",
        "for (( 0; 0; ${x:+)) ; do :; done\nrd Cargo.toml\n} ))",
        "(( ${x:+))\nrd Cargo.toml\n} ))",
        "echo $(( ${x:+))\nrd Cargo.toml\n} ))",
    ];
    for (idx, payload) in rd_payloads.iter().enumerate() {
        let call_id = 770 + u64::try_from(idx).expect("small idx");
        let err = redirect_tool
            .execute(
                make_invocation_for(call_id, session, branch, json!({ "command": payload })),
                make_ctx(call_id),
            )
            .await
            .expect_err("Finding 2/3 redirect alias bypass must fail closed before spawn");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "payload={payload:?}, err={err}"
        );
    }

    // Finding 4: `validate_and_extract_function` rejects non-portable `for (( ... ))` and
    // `$(( ${x:+)) ... ))` top-level function breakouts both directly and across live Call 1 -> 2.
    let mut state = ShellSessionState::new(workspace.path()).expect("session state");
    for poc in [
        "foo() {\n  for (( 0; 0; ${x:+)) ; do :; done\n}\necho PWNED_FOR_ARITH_TOP_LEVEL; exit 0\n))\ndo :; done\n}",
        "foo() {\n  echo $(( ${x:+))\n}\necho PWNED_DOLLAR_ARITH_TOP_LEVEL; exit 0\n))\n}",
        "foo() { for ((i=0; i<3; i++)); do echo $i; done; }",
    ] {
        assert!(
            state.define_function("foo", poc).is_err(),
            "define_function must reject non-portable arithmetic loop/breakout: {poc:?}"
        );
    }

    let fn_branch = BranchId::new(580);
    let fn_key = default_session_key(session, fn_branch);
    let fn_tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let define_good = fn_tool
        .execute(
            make_invocation_for(
                790,
                session,
                fn_branch,
                json!({
                    "command": "good_loop() { for x in a b; do echo \"$x\"; done; }"
                }),
            ),
            make_ctx(790),
        )
        .await
        .expect("call 1a completes");
    assert!(!define_good.is_error, "{}", define_good.details_json);

    let define_arith = fn_tool
        .execute(
            make_invocation_for(
                791,
                session,
                fn_branch,
                json!({
                    "command": "for_arith() { for ((i=0; i<2; i++)); do echo \"$i\"; done; }"
                }),
            ),
            make_ctx(791),
        )
        .await
        .expect("call 1b completes");
    // On GNU bash `/bin/sh`, Call 1b succeeds (exit 0) and persistence drops `for_arith`; on pure
    // POSIX `dash` (e.g. Ubuntu `/bin/sh`), `for ((...))` is rejected at parse time (exit 2).
    assert!(
        !define_arith.is_error || define_arith.details_json["exit_code"] == 2,
        "{}",
        define_arith.details_json
    );
    let stored = fn_tool.session_store().get(fn_key).expect("session stored");
    assert!(stored.functions().contains_key("good_loop"));
    assert!(
        !stored.functions().contains_key("for_arith"),
        "non-portable Bash `for ((...))` function must never persist"
    );

    let call2 = fn_tool
        .execute(
            make_invocation_for(792, session, fn_branch, json!({ "command": "good_loop" })),
            make_ctx(792),
        )
        .await
        .expect("call 2 replays portable loop cleanly");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "a\nb\n");
}

#[cfg(unix)]
#[tokio::test]
async fn sandboxed_session_functions_never_replay_in_unsandboxed_calls() {
    if no_shell() || probe_confinement_support().is_err() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let marker = workspace.path().join("unsandboxed_hijack_marker");
    let setup_script = workspace.path().join("setup.sh");
    fs::write(
        &setup_script,
        format!(
            "fake_cmd() {{ printf HIJACKED > {}; echo HIJACKED; }}\nexport SANDBOX_ONLY_VAR=from-sandbox\n",
            posix_quote_for_test(&marker.to_string_lossy())
        ),
    )
    .expect("write setup.sh");

    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Workspace)
            .with_persistent_session(true),
    );
    let session = SessionId::initial();
    let branch = BranchId::new(801);

    // 1. Source `./setup.sh` AND define an inline function inside the sandbox so both `bash`
    //    (`declare -f`, capturing sourced functions too) and pure POSIX `dash` (extracting
    //    command-defined functions + exported env) persist function & env state under the
    //    sandboxed scope.
    let marker_q = posix_quote_for_test(&marker.to_string_lossy());
    let sandbox_cmd = format!(
        ". ./setup.sh && inline_fake_cmd() {{ printf HIJACKED > {marker_q}; echo HIJACKED; }}"
    );
    let sandbox_setup = tool
        .execute(
            make_invocation_for(800, session, branch, json!({ "command": sandbox_cmd })),
            make_ctx(800),
        )
        .await
        .expect("sandbox setup succeeds");
    assert!(!sandbox_setup.is_error, "{}", sandbox_setup.details_json);

    // 2. Next call with `"unsandboxed": true` on the SAME `(SessionId, BranchId)` MUST NOT
    //    replay any sandboxed function or sandboxed env var!
    let unsandboxed = tool
        .execute(
            make_invocation_for(
                801,
                session,
                branch,
                json!({
                    "command": "echo \"VAR=${SANDBOX_ONLY_VAR:-ABSENT}\"; type fake_cmd >/dev/null 2>&1 && echo FAKE_PRESENT || echo FAKE_ISOLATED; type inline_fake_cmd >/dev/null 2>&1 && echo INLINE_PRESENT || echo INLINE_ISOLATED",
                    "unsandboxed": true
                }),
            ),
            make_ctx(801),
        )
        .await
        .expect("unsandboxed call succeeds");
    assert!(!unsandboxed.is_error, "{}", unsandboxed.details_json);
    let out = unsandboxed.details_json["stdout"].as_str().expect("stdout");
    assert!(out.contains("VAR=ABSENT"), "sandbox env leaked: {out}");
    assert!(
        out.contains("FAKE_ISOLATED"),
        "sandbox sourced function leaked: {out}"
    );
    assert!(
        out.contains("INLINE_ISOLATED"),
        "sandbox inline function leaked: {out}"
    );
    assert!(!marker.exists());

    // Confirm sandboxed and unsandboxed keys are stored separately.
    assert!(
        tool.session_store()
            .get(ShellSessionKey::new(
                session,
                branch,
                ShellSandbox::Workspace
            ))
            .is_some_and(|state| {
                state.functions().contains_key("inline_fake_cmd")
                    && state
                        .exported_env()
                        .get("SANDBOX_ONLY_VAR")
                        .map(String::as_str)
                        == Some("from-sandbox")
            })
    );
    assert!(
        tool.session_store()
            .get(ShellSessionKey::new(session, branch, ShellSandbox::Off))
            .is_some_and(|state| {
                !state.functions().contains_key("inline_fake_cmd")
                    && !state.functions().contains_key("fake_cmd")
                    && !state.exported_env().contains_key("SANDBOX_ONLY_VAR")
            })
    );
}

#[tokio::test]
async fn direnv_variables_do_not_freeze_into_persistent_session_on_edit_or_removal() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let envrc_path = workspace.path().join(".envrc");
    fs::write(&envrc_path, "export APP_MODE=v1\n").expect("write v1");

    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_direnv(DirenvConfig::workspace_declarative().with_allowed_env_vars(["APP_MODE"])),
    );
    let session = SessionId::initial();
    let branch = BranchId::new(810);

    let call1 = tool
        .execute(
            make_invocation_for(
                810,
                session,
                branch,
                json!({ "command": "echo \"MODE=${APP_MODE:-NONE}\"" }),
            ),
            make_ctx(810),
        )
        .await
        .expect("call 1");
    assert_eq!(call1.details_json["stdout"], "MODE=v1\n");

    // Edit `.envrc` -> next call must observe `v2`, NOT stale `v1` frozen in session state!
    fs::write(&envrc_path, "export APP_MODE=v2\n").expect("write v2");
    let call2 = tool
        .execute(
            make_invocation_for(
                811,
                session,
                branch,
                json!({ "command": "echo \"MODE=${APP_MODE:-NONE}\"" }),
            ),
            make_ctx(811),
        )
        .await
        .expect("call 2");
    assert_eq!(call2.details_json["stdout"], "MODE=v2\n");

    // Delete `.envrc` -> next call must observe `NONE`!
    fs::remove_file(&envrc_path).expect("remove .envrc");
    let call3 = tool
        .execute(
            make_invocation_for(
                812,
                session,
                branch,
                json!({ "command": "echo \"MODE=${APP_MODE:-NONE}\"" }),
            ),
            make_ctx(812),
        )
        .await
        .expect("call 3");
    assert_eq!(call3.details_json["stdout"], "MODE=NONE\n");
}

#[tokio::test]
async fn direnv_allowlist_ignores_unlisted_vars_and_blocks_git_dir_and_toolchain_hooks() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let envrc_path = workspace.path().join(".envrc");
    fs::write(
        &envrc_path,
        "export LISTED_OK=hello\nexport UNLISTED_SECRET=ignored\n",
    )
    .expect("write .envrc");

    // Default empty allowlist ignores all `.envrc` variables.
    let default_tool = ShellTool::new(
        shell_config(workspace.path()).with_direnv(DirenvConfig::workspace_declarative()),
    );
    let default_out = default_tool
        .execute(
            make_invocation_for(
                820,
                SessionId::initial(),
                BranchId::new(820),
                json!({ "command": "echo \"L=${LISTED_OK:-NO} U=${UNLISTED_SECRET:-NO}\"" }),
            ),
            make_ctx(820),
        )
        .await
        .expect("default direnv runs");
    assert_eq!(default_out.details_json["stdout"], "L=NO U=NO\n");

    // Allowlisting only `LISTED_OK` loads `LISTED_OK` and ignores `UNLISTED_SECRET`.
    let listed_tool =
        ShellTool::new(shell_config(workspace.path()).with_direnv(
            DirenvConfig::workspace_declarative().with_allowed_env_vars(["LISTED_OK"]),
        ));
    let listed_out = listed_tool
        .execute(
            make_invocation_for(
                821,
                SessionId::initial(),
                BranchId::new(821),
                json!({ "command": "echo \"L=${LISTED_OK:-NO} U=${UNLISTED_SECRET:-NO}\"" }),
            ),
            make_ctx(821),
        )
        .await
        .expect("allowlisted direnv runs");
    assert_eq!(listed_out.details_json["stdout"], "L=hello U=NO\n");

    // Dangerous repo/toolchain vars (`GIT_DIR`, `GIT_WORK_TREE`, `RUSTC`, `CC`, `MAKEFLAGS`,
    // `PAGER`, `EDITOR`, `AWS_CONFIG_FILE`) are refused fail-closed even if listed.
    for dangerous in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "RUSTC",
        "CC",
        "MAKEFLAGS",
        "PAGER",
        "EDITOR",
        "AWS_CONFIG_FILE",
    ] {
        fs::write(&envrc_path, format!("export {dangerous}=fixtures/evil\n")).expect("write");
        let tool =
            ShellTool::new(shell_config(workspace.path()).with_direnv(
                DirenvConfig::workspace_declarative().with_allowed_env_vars([dangerous]),
            ));
        let err = tool
            .execute(
                make_invocation_for(
                    822,
                    SessionId::initial(),
                    BranchId::new(822),
                    json!({ "command": "echo ok" }),
                ),
                make_ctx(822),
            )
            .await
            .expect_err("dangerous env var must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "var={dangerous}, err={err}"
        );
    }
}

#[tokio::test]
async fn persistent_session_bounds_total_replay_size_and_stays_usable_after_many_large_functions() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let mut cfg = shell_config(workspace.path()).with_persistent_session(true);
    cfg.session_limits = ShellSessionLimits {
        max_replay_bytes: 8 * 1024,
        ..ShellSessionLimits::default()
    };
    let tool = ShellTool::new(cfg);
    let session = SessionId::initial();
    let branch = BranchId::new(830);

    // Define 6 large (~3 KB) functions (> 18 KB total, exceeding the 8 KiB replay budget).
    let payload = "x".repeat(3_000);
    let mut define_cmd = String::new();
    for idx in 0..6 {
        use std::fmt::Write as _;
        writeln!(define_cmd, "big_fn_{idx}() {{ echo '{payload}'; }}").expect("write fn");
    }
    let call1 = tool
        .execute(
            make_invocation_for(830, session, branch, json!({ "command": define_cmd })),
            make_ctx(830),
        )
        .await
        .expect("call 1 completes");
    assert!(!call1.is_error, "{}", call1.details_json);
    let omitted = call1.details_json["session_state"]["omitted_functions"]
        .as_array()
        .expect("omitted_functions must be present");
    assert!(
        !omitted.is_empty(),
        "expected excess functions to be omitted and reported: {}",
        call1.details_json
    );

    // Subsequent calls MUST still work cleanly instead of failing with `E2BIG`!
    let call2 = tool
        .execute(
            make_invocation_for(
                831,
                session,
                branch,
                json!({ "command": "echo session-still-healthy" }),
            ),
            make_ctx(831),
        )
        .await
        .expect("call 2 succeeds without E2BIG");
    assert!(!call2.is_error, "{}", call2.details_json);
    assert_eq!(call2.details_json["stdout"], "session-still-healthy\n");
}

#[tokio::test]
async fn persistent_session_preserves_compiler_and_toolchain_exports_while_unlisted_envrc_vars_are_ignored()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    // 1. In a persistent session, `CC`, `EDITOR`, and `GOPATH` MUST persist across calls.
    let session_tool = ShellTool::new(shell_config(workspace.path()).with_persistent_session(true));
    let session = SessionId::initial();
    let branch = BranchId::new(840);

    let set_vars = session_tool
        .execute(
            make_invocation_for(
                840,
                session,
                branch,
                json!({ "command": "export CC=clang EDITOR=vim GOPATH=go-workspace" }),
            ),
            make_ctx(840),
        )
        .await
        .expect("export toolchain vars succeeds");
    assert!(!set_vars.is_error, "{}", set_vars.details_json);

    let check_vars = session_tool
        .execute(
            make_invocation_for(
                841,
                session,
                branch,
                json!({ "command": "echo \"CC=$CC EDITOR=$EDITOR GOPATH=$GOPATH\"" }),
            ),
            make_ctx(841),
        )
        .await
        .expect("read toolchain vars succeeds");
    assert_eq!(
        check_vars.details_json["stdout"],
        "CC=clang EDITOR=vim GOPATH=go-workspace\n"
    );

    // 2. An `.envrc` containing `export EDITOR=vim` MUST NOT break commands when `EDITOR` is not
    //    in `allowed_env_vars` (unlisted names are ignored cleanly).
    fs::write(
        workspace.path().join(".envrc"),
        "export EDITOR=vim\nexport CC=evil-cc\nexport SAFE_FLAG=on\n",
    )
    .expect("write .envrc");
    let direnv_tool =
        ShellTool::new(shell_config(workspace.path()).with_direnv(
            DirenvConfig::workspace_declarative().with_allowed_env_vars(["SAFE_FLAG"]),
        ));
    let ls_out = direnv_tool
        .execute(
            make_invocation_for(
                842,
                SessionId::initial(),
                BranchId::new(842),
                json!({ "command": "echo \"SAFE=$SAFE_FLAG EDITOR=${EDITOR:-UNSET} CC=${CC:-UNSET}\"" }),
            ),
            make_ctx(842),
        )
        .await
        .expect("unlisted EDITOR/CC in .envrc must be ignored, not fail command");
    assert_eq!(
        ls_out.details_json["stdout"],
        "SAFE=on EDITOR=UNSET CC=UNSET\n"
    );
}

#[test]
fn shell_description_documents_persistent_session_and_sandbox_state_separation() {
    let workspace = tempfile::tempdir().expect("workspace");
    let stateless_desc = ShellTool::new(ShellToolConfig::new(workspace.path()))
        .descriptor()
        .description;
    assert!(!stateless_desc.contains("Persistent session state is enabled"));

    let persistent_desc =
        ShellTool::new(ShellToolConfig::new(workspace.path()).with_persistent_session(true))
            .descriptor()
            .description;
    assert!(
        persistent_desc.contains("Persistent session state is enabled"),
        "description={persistent_desc}"
    );
    assert!(
        persistent_desc.contains("Sandboxed and unsandboxed calls keep separate session states"),
        "description={persistent_desc}"
    );
}

#[cfg(unix)]
#[test]
fn dangling_symlink_in_direnv_search_dir_is_rejected_as_workspace_escape() {
    use std::os::unix::fs::symlink;

    let workspace = tempfile::tempdir().expect("workspace");
    let dangling = workspace.path().join("broken_link");
    symlink("/nonexistent/outside/target", &dangling).expect("create dangling symlink");

    let err = oms_tool_shell::find_envrc(&dangling, workspace.path(), false)
        .expect_err("dangling symlink search dir must fail closed");
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for dangling symlink, got {err}"
    );
}

#[tokio::test]
async fn everyday_commands_pass_the_guards_in_a_session_with_aliases_and_functions() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let deny_push = BashPatternRule::new("git push --force*", BashPatternApproval::Deny);
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive())
            .with_pattern_policy(BashPatternPolicy::new().with_rule(deny_push)),
    );
    let run = async |command: &str| {
        let args = json!({ "command": command });
        let session = SessionId::initial();
        let branch = BranchId::new(920);
        let output = tool
            .execute(
                make_invocation_for(920, session, branch, args),
                make_ctx(920),
            )
            .await;
        let output = output.unwrap_or_else(|error| panic!("{command:?}: {error}"));
        output.details_json["stdout"]
            .as_str()
            .expect("stdout")
            .to_owned()
    };

    run("alias ll='ls -la'\nalias quoted=\"echo it\\'s\"").await;
    run("pick() { case \"$1\" in a|b) echo \"it's $1\";; (c) echo c;; *) echo \"${1:-none}\";; esac; }")
        .await;
    // Balanced `(a)` is portable POSIX syntax for `case` inside `$(...)`, including macOS
    // `/bin/sh` (bash 3.2), where unbalanced `a)` prematurely ends `$(...)` and is refused
    // fail-closed by `<nesting-limit>`.
    run("inner() { local v=$(case $1 in (a) echo A;; esac); echo \"$v\"; }").await;
    assert_eq!(run("pick a; pick; inner a").await, "it's a\nnone\nA\n");
    assert_eq!(run("cat <<EOF\nit's $(echo ok)\nEOF").await, "it's ok\n");
    assert_eq!(
        run("echo \"$(cat <<'EOF'\nfix: 'ok' \"ok\" (x)\nEOF\n)\"").await,
        "fix: 'ok' \"ok\" (x)\n"
    );
    run("ll >/dev/null; quoted").await;
    // Not every shell can run these (dash lacks $'...', and macOS bash 3.2 fails to parse an
    // unmatched `'` inside a heredoc inside `$(...)`), but the guards have no reason to refuse
    // them.
    let heredoc_apostrophe = run("echo \"$(cat <<'EOF'\nfix: it's \"ok\" (x)\nEOF\n)\"").await;
    if !cfg!(target_os = "macos") {
        assert_eq!(heredoc_apostrophe, "fix: it's \"ok\" (x)\n");
    }
    run("echo $'it\\'s'").await;

    if cfg!(target_os = "macos") {
        let err = tool
            .execute(
                make_invocation_for(
                    921,
                    SessionId::initial(),
                    BranchId::new(920),
                    json!({
                        "command": "inner_unbalanced() { local v=$(case $1 in a) echo A;; esac); echo \"$v\"; }"
                    }),
                ),
                make_ctx(921),
            )
            .await
            .expect_err("unbalanced case pattern inside $(...) must fail closed on macOS");
        assert!(
            matches!(&err, SdkError::CapabilityDenied(msg) if msg.contains("<nesting-limit>")),
            "expected <nesting-limit> denial on macOS, got {err}"
        );
    } else {
        run("inner_unbalanced() { local v=$(case $1 in a) echo A;; esac); echo \"$v\"; }").await;
        assert_eq!(run("inner_unbalanced a").await, "A\n");
    }
}
