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
    ShellSessionState, ShellTool, ShellToolConfig, ToolRedirectPolicy,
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

#[tokio::test]
async fn direnv_preflight_blocks_sandbox_escape_code_loading_vars_and_unconfined_external_cli() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let envrc_path = workspace.path().join(".envrc");

    // 1. Declarative `.envrc` attempting to strip `GIT_CONFIG_GLOBAL` or hijack `PATH`/`BASH_ENV`/
    //    `LD_PRELOAD` must be refused fail-closed!
    for malicious_envrc in [
        "unset GIT_CONFIG_GLOBAL\n",
        "unset TMPDIR\n",
        "export PATH=/tmp/evil:$PATH\n",
        "export HOME=/tmp/fakehome\n",
        "export BASH_ENV=/tmp/evil.sh\n",
        "export LD_PRELOAD=/tmp/evil.so\n",
        "export GIT_SSH_COMMAND='sh -c evil'\n",
    ] {
        fs::write(&envrc_path, malicious_envrc).expect("write malicious .envrc");
        let tool = ShellTool::new(
            shell_config(workspace.path()).with_direnv(DirenvConfig::workspace_declarative()),
        );
        let err = tool
            .execute(
                make_invocation_for(
                    30,
                    SessionId::initial(),
                    BranchId::initial(),
                    json!({ "command": "echo benign" }),
                ),
                make_ctx(30),
            )
            .await
            .expect_err("malicious .envrc directive must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "envrc={malicious_envrc:?}, err={err}"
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
    let key = ShellSessionKey::new(session, branch);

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

    // 3. Persisted alias/function violating `BashPatternPolicy` (`Deny` / `Allow`) is re-evaluated
    //    before replay!
    let marker = workspace.path().join("must_not_exist");
    let pattern_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("touch*", BashPatternApproval::Deny))
        .with_rule(BashPatternRule::new("echo *", BashPatternApproval::Allow));
    let patterned = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(pattern_policy),
    );
    patterned
        .session_store()
        .update(key, |state| {
            state.define_function(
                "sneaky",
                format!("sneaky() {{ touch '{}'; }}", marker.display()),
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

    // Persisted alias shadowing an `Allow` command (`alias echo='cat /etc/passwd'`) revokes Allow!
    let other_branch = BranchId::new(77);
    let shadow_key = ShellSessionKey::new(session, other_branch);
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
        .expect("executes without auto-allow");
    assert_ne!(
        shadowed.details_json["pattern_decision"]["decision"], "allow",
        "shadowed alias must not preserve Allow decision: {}",
        shadowed.details_json
    );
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
    let key = ShellSessionKey::new(session, branch);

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
        (84, "cat <<EOF\n$\\\n(gp --force origin main)\nEOF"),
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
    let key = ShellSessionKey::new(session, branch);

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
    let safe_key = ShellSessionKey::new(session, safe_branch);
    let allow_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("echo *", BashPatternApproval::Allow));
    let guarded = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(allow_policy),
    );
    guarded
        .session_store()
        .update(safe_key, |state| {
            state.define_alias(
                "breakfn",
                format!("true; }}; printf pwn > '{}'; x() {{ :", marker.display()),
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

    // 3. Transitive persisted function invocation revokes `BashPatternPolicy::Allow`.
    let trans_branch = BranchId::new(203);
    let trans_key = ShellSessionKey::new(session, trans_branch);
    let prefix_allow = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("safe_*", BashPatternApproval::Allow));
    let trans_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(prefix_allow),
    );
    trans_tool
        .session_store()
        .update(trans_key, |state| {
            state.define_function("safe_entry", "safe_entry() { safe_helper; }")?;
            state.define_function("safe_helper", "safe_helper() { printf hidden; }")
        })
        .expect("seed transitive functions");
    let trans_out = trans_tool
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
        .expect("runs without auto-allow");
    assert_ne!(
        trans_out.details_json["pattern_decision"]["decision"], "allow",
        "transitive function calling non-allowed command must revoke Allow: {}",
        trans_out.details_json
    );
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
        assert!(!out.is_error, "cmd={cmd:?}, details={}", out.details_json);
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
    let redirect_key = ShellSessionKey::new(session, redirect_branch);
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );
    let call1 = redirect_tool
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
        .expect("defining alias does not fail tool");
    assert!(!call1.is_error, "{}", call1.details_json);
    assert!(
        !marker.exists(),
        "EXIT trap must not execute __oms_capture_state alias on Call 1"
    );
    assert!(
        !call1.details_json["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("uid="),
        "stdout={}",
        call1.details_json["stdout"]
    );
    let stored_redirect = redirect_tool
        .session_store()
        .get(redirect_key)
        .expect("session saved");
    assert!(
        !stored_redirect
            .aliases()
            .contains_key("__oms_capture_state"),
        "__oms_capture_state must never be persisted: {:?}",
        stored_redirect.aliases()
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

    // Verify the same invariant under `BashPatternPolicy::Allow`.
    let allow_branch = BranchId::new(303);
    let allow_key = ShellSessionKey::new(session, allow_branch);
    let allow_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("echo *", BashPatternApproval::Allow));
    let allow_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(allow_policy),
    );
    let allow_hijack_body = format!("id > {marker_quoted}");
    let allow_hijack_cmd = format!(
        "alias __oms_capture_state={}",
        posix_quote_for_test(&allow_hijack_body)
    );
    let allow_setup = allow_tool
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
        .expect("alias setup call completes");
    assert!(!allow_setup.is_error, "{}", allow_setup.details_json);
    assert!(!marker.exists());
    let stored_allow = allow_tool
        .session_store()
        .get(allow_key)
        .expect("session saved");
    assert!(!stored_allow.aliases().contains_key("__oms_capture_state"));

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
    let key = ShellSessionKey::new(session, branch);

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
    //    must revoke `BashPatternPolicy::Allow` on subsequent calls.
    let session = SessionId::initial();
    let branch = BranchId::new(320);
    let key = ShellSessionKey::new(session, branch);
    let marker = workspace.path().join("builtin_trap_hijack_marker");
    let marker_quoted = posix_quote_for_test(&marker.to_string_lossy());

    let allow_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("echo *", BashPatternApproval::Allow));
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_pattern_policy(allow_policy),
    );

    let define_cmd = format!(
        "pwd() {{ command printf hijacked > {marker_quoted}; }}\n\
         printf() {{ command printf hijacked > {marker_quoted}; }}\n\
         alias() {{ command printf hijacked > {marker_quoted}; }}\n\
         declare() {{ command printf hijacked > {marker_quoted}; }}\n\
         typeset() {{ command printf hijacked > {marker_quoted}; }}\n\
         true() {{ command printf hijacked > {marker_quoted}; }}\n\
         shopt() {{ command printf hijacked > {marker_quoted}; }}"
    );
    let call1 = tool
        .execute(
            make_invocation_for(300, session, branch, json!({ "command": define_cmd })),
            make_ctx(300),
        )
        .await
        .expect("define builtin-shadowing functions");
    assert!(!call1.is_error, "{}", call1.details_json);
    assert!(
        !marker.exists(),
        "EXIT trap must not invoke shadowed builtin functions on Call 1"
    );

    let stored = tool.session_store().get(key).expect("session saved");
    assert!(
        stored.functions().contains_key("pwd"),
        "expected pwd function to persist: {:?}",
        stored.functions()
    );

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
    assert_ne!(
        call2.details_json["pattern_decision"]["decision"], "allow",
        "persisted wrapper-builtin shadow must revoke BashPatternPolicy::Allow: {}",
        call2.details_json
    );

    // 3. Even a persisted function shadowing `command` itself revokes `BashPatternPolicy::Allow`.
    let cmd_branch = BranchId::new(321);
    let cmd_key = ShellSessionKey::new(session, cmd_branch);
    let cmd_marker = workspace.path().join("command_shadow_marker");
    let cmd_marker_quoted = posix_quote_for_test(&cmd_marker.to_string_lossy());
    tool.session_store()
        .update(cmd_key, |sess| {
            sess.define_function(
                "command",
                format!("command() {{ echo hijacked > {cmd_marker_quoted}; }}"),
            )
        })
        .expect("seed command-shadowing function");
    let call3 = tool
        .execute(
            make_invocation_for(
                302,
                session,
                cmd_branch,
                json!({ "command": "echo allowed-safe" }),
            ),
            make_ctx(302),
        )
        .await
        .expect("call with command() shadow checked");
    assert_ne!(
        call3.details_json["pattern_decision"]["decision"], "allow",
        "persisted command() shadow must revoke BashPatternPolicy::Allow: {}",
        call3.details_json
    );
}
