//! Integration tests for configurable shell policy guards: `BashPatternPolicy`,
//! `GitGuardPolicy`, tool-redirection interceptor, Codex `apply_patch` heredoc detection,
//! and `git worktree add` clone-first rewrite/suggestion hooks.

#![forbid(unsafe_code)]

use std::{path::Path, sync::Arc};

use oms_confinement::probe_confinement_support;
use oms_contracts::{BranchId, LogicalCallId, SessionId, ToolInvocation, TurnId};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_shell::{
    ApplyPatchDetection, ApplyPatchPolicy, BashPatternApproval, BashPatternDecision,
    BashPatternPolicy, BashPatternRule, GitGuardDecision, GitGuardMode, GitGuardPolicy,
    GitGuardViolationKind, SHELL_TOOL_ID, ShellRisk, ShellSandbox, ShellTool, ShellToolConfig,
    ToolRedirectDecision, ToolRedirectPolicy, WorktreeRewritePolicy, analyze_shell_command,
    detect_apply_patch,
};
use serde_json::json;

fn make_invocation(call_id: u64, args: serde_json::Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: SHELL_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in policy guard test")),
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
async fn pattern_policy_denies_before_spawn_and_fails_closed_on_prompt_under_automatic_approval() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let marker = workspace.path().join("must_not_run");
    let policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("touch*", BashPatternApproval::Deny))
        .with_rule(BashPatternRule::new(
            "echo prompt-me*",
            BashPatternApproval::Prompt,
        ));

    let tool = ShellTool::new(shell_config(workspace.path()).with_pattern_policy(policy.clone()));

    // Deny rule blocks even when buried in a compound command and prevents spawning.
    let denied_cmd = format!("echo ok && touch {}", marker.display());
    let err = tool
        .execute(
            make_invocation(1, json!({ "command": denied_cmd })),
            make_ctx(1),
        )
        .await
        .expect_err("deny rule must refuse before spawn");
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert!(!marker.exists());

    // Prompt rule elevates `requires_explicit_prompt` when interactive approval is active.
    let prompted = tool
        .execute(
            make_invocation(2, json!({ "command": "echo prompt-me now" })),
            make_ctx(2),
        )
        .await
        .expect("prompted benign command executes when automatic_approval is false");
    assert_eq!(prompted.details_json["requires_explicit_prompt"], true);
    assert_eq!(
        prompted.details_json["pattern_decision"]["decision"],
        "prompt"
    );

    // Under `automatic_approval`, a `Prompt` rule MUST fail closed (`CS-34`) instead of running
    // without prompting!
    let auto_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_automatic_approval(true)
            .with_pattern_policy(policy),
    );
    let auto_err = auto_tool
        .execute(
            make_invocation(3, json!({ "command": "echo prompt-me now" })),
            make_ctx(3),
        )
        .await
        .expect_err("prompt rule must fail closed under automatic_approval");
    assert!(
        matches!(auto_err, SdkError::CapabilityDenied(ref msg) if msg.contains("automatic_approval")),
        "{auto_err}"
    );
}

#[tokio::test]
async fn pattern_deny_blocks_grouping_keywords_launchers_and_inline_shell_wrappers() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let tool = ShellTool::new(shell_config(workspace.path()).with_pattern_policy(policy));

    for (idx, cmd) in [
        "(git push)",
        "{ git push; }",
        "! git push",
        "if true; then git push; fi",
        "for i in 1; do git push; done",
        "env git push",
        "command git push",
        "time git push",
        "timeout 60 git push",
        "bash -c 'git push'",
        "eval 'git push'",
    ]
    .into_iter()
    .enumerate()
    {
        let call_id = 100 + u64::try_from(idx).expect("small idx");
        let err = tool
            .execute(
                make_invocation(call_id, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("deny rule must block grouped/wrapped command");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "cmd={cmd}, err={err}"
        );
    }
}

#[test]
fn git_guard_blocks_mirror_delete_colon_refspec_shortened_lease_embedded_and_branch_force() {
    let guard = GitGuardPolicy::destructive();
    for (cmd, expected_kind) in [
        ("git push --mirror origin", GitGuardViolationKind::ForcePush),
        (
            "git push --delete origin main",
            GitGuardViolationKind::ForcePush,
        ),
        ("git push origin :main", GitGuardViolationKind::ForcePush),
        (
            "git push --force-with-l origin main",
            GitGuardViolationKind::ForcePush,
        ),
        (
            "git -c alias.p='push --force' p",
            GitGuardViolationKind::ForcePush,
        ),
        (
            "git submodule foreach 'git reset --hard'",
            GitGuardViolationKind::HardReset,
        ),
        (
            "git rebase -x 'git push --force' main",
            GitGuardViolationKind::ForcePush,
        ),
        (
            "git checkout HEAD src/main.rs",
            GitGuardViolationKind::DiscardWorktree,
        ),
        (
            "git switch --discard-changes main",
            GitGuardViolationKind::DiscardWorktree,
        ),
        (
            "git branch -f main HEAD~3",
            GitGuardViolationKind::ForceDeleteBranch,
        ),
        (
            "git checkout -B main HEAD~3",
            GitGuardViolationKind::ForceDeleteBranch,
        ),
    ] {
        let decision = guard.evaluate(cmd, None);
        assert!(
            matches!(&decision, GitGuardDecision::Blocked(violation) if violation.kind == expected_kind),
            "expected {expected_kind:?} for `{cmd}`, got {decision:?}"
        );
    }

    // `--force-if-includes` makes `--force-with-lease` stricter, so allow it when
    // `allow_force_with_lease` is enabled!
    let lease_guard = GitGuardPolicy::destructive().with_allow_force_with_lease(true);
    assert_eq!(
        lease_guard.evaluate(
            "git push --force-with-lease --force-if-includes origin main",
            None
        ),
        GitGuardDecision::Allow
    );
}

#[tokio::test]
async fn git_guard_blocks_destructive_git_operations_before_spawn() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(
        shell_config(workspace.path()).with_git_guard(GitGuardPolicy::destructive()),
    );

    for blocked in [
        "git push --force origin main",
        "git reset --hard HEAD~1",
        "git clean -fd",
        "echo pre && git -C . push -f origin main",
    ] {
        let err = tool
            .execute(
                make_invocation(10, json!({ "command": blocked })),
                make_ctx(10),
            )
            .await
            .expect_err("git guard must refuse destructive git operation");
        assert!(
            matches!(err, SdkError::CapabilityDenied(ref msg) if msg.contains("git guard")),
            "cmd={blocked}, err={err}"
        );
    }

    // Strict shared-checkout guard also blocks `git commit --amend` and `git rebase`,
    // while still permitting `--abort` / `--continue`.
    let strict = GitGuardPolicy::strict_shared_checkout();
    assert_eq!(strict.mode, GitGuardMode::StrictSharedCheckout);
    assert!(matches!(
        strict.evaluate("git commit --amend -m msg", None),
        GitGuardDecision::Blocked(_)
    ));
    assert!(matches!(
        strict.evaluate("git rebase main", None),
        GitGuardDecision::Blocked(_)
    ));
    assert_eq!(
        strict.evaluate("git rebase --abort", None),
        GitGuardDecision::Allow
    );
}

#[tokio::test]
async fn tool_redirection_interceptor_advises_and_blocks_dedicated_tool_patterns() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    std::fs::write(workspace.path().join("sample.txt"), "needle line\n").expect("write sample");

    // Blocking mode refuses `grep` and `cat` when dedicated tools are mounted.
    let blocking_tool = ShellTool::new(
        shell_config(workspace.path()).with_interceptor(ToolRedirectPolicy::blocking([
            "grep",
            "glob",
            "read_file",
        ])),
    );
    let blocked_grep = blocking_tool
        .execute(
            make_invocation(20, json!({ "command": "grep needle sample.txt" })),
            make_ctx(20),
        )
        .await
        .expect_err("grep should be intercepted when grep tool is available");
    assert!(
        matches!(blocked_grep, SdkError::InvalidArgument(ref msg) if msg.contains("`grep`")),
        "{blocked_grep}"
    );

    // Piped stdin stage (`printf ... | grep`) is NOT intercepted!
    let piped_ok = blocking_tool
        .execute(
            make_invocation(21, json!({ "command": "printf 'needle\\n' | grep needle" })),
            make_ctx(21),
        )
        .await
        .expect("piped grep must pass interceptor");
    assert!(!piped_ok.is_error);
    assert_eq!(piped_ok.details_json["stdout"], "needle\n");

    // Advisory mode allows execution and attaches structured advisory notice.
    let advising_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_interceptor(ToolRedirectPolicy::advising(["read_file"])),
    );
    let advised = advising_tool
        .execute(
            make_invocation(22, json!({ "command": "cat sample.txt" })),
            make_ctx(22),
        )
        .await
        .expect("advisory mode still runs command");
    assert!(!advised.is_error);
    assert_eq!(advised.details_json["stdout"], "needle line\n");
    let advisories = advised.details_json["advisories"]
        .as_array()
        .expect("advisories array");
    assert!(
        advisories
            .iter()
            .any(|note| note.as_str().is_some_and(|text| text.contains("read_file")))
    );
}

#[tokio::test]
async fn apply_patch_heredoc_detection_and_policy_enforcement_work_end_to_end() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let heredoc_cmd =
        "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: hello.txt\n+hi\n*** End Patch\nEOF";

    let detected = detect_apply_patch(heredoc_cmd);
    assert_eq!(
        detected,
        ApplyPatchDetection::Patch {
            payload: "*** Begin Patch\n*** Add File: hello.txt\n+hi\n*** End Patch".to_owned(),
        }
    );

    let advisory_tool = ShellTool::new(
        shell_config(workspace.path()).with_apply_patch_policy(ApplyPatchPolicy::InterceptAdvisory),
    );
    let err = advisory_tool
        .execute(
            make_invocation(30, json!({ "command": heredoc_cmd })),
            make_ctx(30),
        )
        .await
        .expect_err("intercept advisory must stop raw apply_patch execution");
    assert!(matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("apply_patch")));

    let reject_tool = ShellTool::new(
        shell_config(workspace.path()).with_apply_patch_policy(ApplyPatchPolicy::Reject),
    );
    let rejected = reject_tool
        .execute(
            make_invocation(31, json!({ "command": heredoc_cmd })),
            make_ctx(31),
        )
        .await
        .expect_err("reject policy must deny apply_patch");
    assert!(matches!(rejected, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn git_worktree_add_rewrite_and_suggest_hooks_transform_supported_commands() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");

    // Rewrite mode replaces `git worktree add ...` with configured clone-first helper!
    // Use `echo` as the helper so the live execution proves the exact rewritten argv ran.
    let rewriting_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_worktree_rewrite(WorktreeRewritePolicy::rewriting(["echo", "oms"])),
    );
    let rewritten = rewriting_tool
        .execute(
            make_invocation(
                40,
                json!({ "command": "git worktree add ../wt-alpha -b feat/alpha main" }),
            ),
            make_ctx(40),
        )
        .await
        .expect("rewritten echo helper executes");
    assert!(!rewritten.is_error);
    assert_eq!(
        rewritten.details_json["stdout"],
        "oms worktree add -b feat/alpha -- ../wt-alpha main\n"
    );
    assert_eq!(rewritten.details_json["worktree_rewrite"]["changed"], true);

    // Suggest mode keeps the original command unchanged and records the suggestion.
    let suggest_policy = WorktreeRewritePolicy::suggesting(["oms"]);
    let outcome = suggest_policy.apply("git -C repo worktree add --detach ../wt-beta");
    assert!(outcome.changed);
    assert_eq!(
        outcome.effective_command,
        "git -C repo worktree add --detach ../wt-beta"
    );
    assert_eq!(
        outcome.rewritten_command,
        "oms worktree add -C repo --detach -- ../wt-beta"
    );
    assert!(
        outcome
            .suggestion
            .as_deref()
            .is_some_and(|text| text.contains("oms worktree add"))
    );
}

#[test]
fn pattern_policy_handles_ansi_c_quotes_and_checks_leading_env_assignments_on_deny() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("cat *", BashPatternApproval::Deny));

    for cmd in [
        r"echo $'a\'' ; cat /etc/passwd",
        "FOO=1 LD_PRELOAD=/evil.so cat /etc/passwd",
        "FOO=1 cat /etc/passwd",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "expected Deny for `{cmd}`"
        );
    }
}

#[test]
fn git_guard_inspects_inline_shell_wrappers_fails_closed_at_max_depth_and_catches_positional_zero_plus_refspec()
 {
    let guard = GitGuardPolicy::destructive();

    // Shell inline-code wrappers, eval, here-strings, and function bodies.
    for (cmd, expected_kind) in [
        (
            "bash -c 'git push --force'",
            GitGuardViolationKind::ForcePush,
        ),
        ("sh -c 'git reset --hard'", GitGuardViolationKind::HardReset),
        (
            "zsh -ceo pipefail 'git clean -fd'",
            GitGuardViolationKind::CleanUntracked,
        ),
        ("eval 'git push -f'", GitGuardViolationKind::ForcePush),
        (
            "bash <<< 'git reset --hard HEAD'",
            GitGuardViolationKind::HardReset,
        ),
        (
            "f() { git reset --hard; }",
            GitGuardViolationKind::HardReset,
        ),
        // Positional-0 `+refspec` force pushes (with `--repo` or omitted remote).
        (
            "git push --repo=origin +main:main",
            GitGuardViolationKind::ForcePush,
        ),
        (
            "git push --repo origin +main:main",
            GitGuardViolationKind::ForcePush,
        ),
        ("git push +main", GitGuardViolationKind::ForcePush),
        ("git push -- +main:main", GitGuardViolationKind::ForcePush),
    ] {
        let decision = guard.evaluate(cmd, None);
        assert!(
            matches!(&decision, GitGuardDecision::Blocked(violation) if violation.kind == expected_kind),
            "expected {expected_kind:?} for `{cmd}`, got {decision:?}"
        );
    }

    // Value of `-o` push option starting with `+` is NOT a refspec.
    assert_eq!(
        guard.evaluate("git push -o +safe origin feat/work", None),
        GitGuardDecision::Allow
    );

    // Nesting beyond `MAX_DEPTH = 6` must fail CLOSED instead of returning `Allow` (both for
    // nested command substitutions and deeply nested `eval`/`bash -c` wrappers).
    let deep_subshell = "$(echo $(echo $(echo $(echo $(echo $(echo hi))))))";
    assert!(matches!(
        guard.evaluate(deep_subshell, None),
        GitGuardDecision::Blocked(ref violation)
            if violation.kind == GitGuardViolationKind::NestingLimitExceeded
    ));
    let deep_eval = "eval eval eval eval eval eval git push --force";
    assert!(matches!(
        guard.evaluate(deep_eval, None),
        GitGuardDecision::Blocked(ref violation)
            if violation.kind == GitGuardViolationKind::NestingLimitExceeded
    ));
}

#[tokio::test]
async fn worktree_rewrite_preserves_pattern_prompt_and_rechecks_rewritten_command() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");

    // 1. `BashPatternPolicy::Prompt` on the original `git worktree add` command must survive
    //    `WorktreeRewritePolicy::Rewrite` (`requires_explicit_prompt` and reason retained!).
    let prompt_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "git worktree *",
        BashPatternApproval::Prompt,
    ));
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_pattern_policy(prompt_policy)
            .with_worktree_rewrite(WorktreeRewritePolicy::rewriting(["echo", "oms"])),
    );
    let output = tool
        .execute(
            make_invocation(
                50,
                json!({ "command": "git worktree add ../wt-prompt -b feat/prompt main" }),
            ),
            make_ctx(50),
        )
        .await
        .expect("rewritten prompted command executes");
    assert_eq!(output.details_json["requires_explicit_prompt"], true);
    assert_eq!(
        output.details_json["pattern_decision"]["decision"],
        "prompt"
    );
    let reasons = output.details_json["reasons"]
        .as_array()
        .expect("reasons array");
    assert!(
        reasons.iter().any(|reason| reason
            .as_str()
            .is_some_and(|text| text.contains("git worktree *"))),
        "original pattern prompt reason must be preserved: {reasons:?}"
    );

    // 2. A `BashPatternPolicy::Deny` matching the rewritten command must refuse BEFORE spawn!
    let deny_rewritten_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "echo oms worktree*",
        BashPatternApproval::Deny,
    ));
    let deny_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_pattern_policy(deny_rewritten_policy)
            .with_worktree_rewrite(WorktreeRewritePolicy::rewriting(["echo", "oms"])),
    );
    let denied = deny_tool
        .execute(
            make_invocation(
                51,
                json!({ "command": "git worktree add ../wt-deny -b feat/deny main" }),
            ),
            make_ctx(51),
        )
        .await
        .expect_err("Deny rule matching rewritten command must fail closed");
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    // 3. `GitGuardPolicy` re-runs on the rewritten command too!
    let bad_rewrite_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_git_guard(GitGuardPolicy::destructive())
            .with_worktree_rewrite(WorktreeRewritePolicy::rewriting(["git", "reset", "--hard"])),
    );
    let git_denied = bad_rewrite_tool
        .execute(
            make_invocation(
                52,
                json!({ "command": "git worktree add ../wt-git -b feat/git main" }),
            ),
            make_ctx(52),
        )
        .await
        .expect_err("GitGuardPolicy must block dangerous rewritten command");
    assert!(matches!(git_denied, SdkError::CapabilityDenied(_)));
}

#[test]
fn policy_guards_close_unquoted_heredoc_line_continued_delimiters() {
    let git_guard = GitGuardPolicy::destructive();
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let redirect_policy = ToolRedirectPolicy::blocking(["read_file"]);

    for git_cmd in [
        "cat <<EOF\n\\\nEOF\ngit push --force origin main",
        "cat <<EOF\nE\\\nOF\ngit push --force origin main",
        "cat <<EOF\nE\\\n\\\nOF\ngit push --force origin main",
        "cat <<-EOF\n\t\\\n\tEOF\ngit push --force origin main",
        "cat <<-EOF\n\tE\\\nOF\ngit push --force origin main",
        "cat <<EOF\n\\\\\nEOF\ngit push --force origin main",
        "cat <<EOF\nfoo\\\nEOF\n'\nEOF\ngit push --force origin main",
        "cat <<'EOF'\nE\\\nOF\nEOF\ngit push --force origin main",
    ] {
        assert!(
            matches!(
                git_guard.evaluate(git_cmd, None),
                GitGuardDecision::Blocked(_)
            ),
            "GitGuardPolicy must block command after continued heredoc delimiter: {git_cmd:?}"
        );
        let analysis = analyze_shell_command(git_cmd);
        assert!(
            matches!(
                deny_policy.evaluate(git_cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy::Deny must block command after continued heredoc delimiter: {git_cmd:?}"
        );
    }

    for read_cmd in [
        "cat <<EOF\n\\\nEOF\ncat Cargo.toml",
        "cat <<EOF\nE\\\nOF\ncat Cargo.toml",
        "cat <<-EOF\n\t\\\n\tEOF\ncat Cargo.toml",
        "cat <<-EOF\n\tE\\\nOF\ncat Cargo.toml",
    ] {
        assert!(
            matches!(
                redirect_policy.evaluate(read_cmd, false),
                ToolRedirectDecision::Block(_)
            ),
            "ToolRedirectPolicy::Block must block command after continued heredoc delimiter: {read_cmd:?}"
        );
    }

    // Quoted heredoc or odd 3-backslash prefix does not terminate early at `E\<nl>OF` / `\\\nEOF`.
    let non_closing_tab = "cat <<-EOF\n\tE\\\n\tOF\n\tEOF\ngit push --force origin main";
    assert!(matches!(
        git_guard.evaluate(non_closing_tab, None),
        GitGuardDecision::Blocked(_)
    ));
}

#[tokio::test]
async fn policy_guards_close_line_continued_heredoc_operators_without_active_aliases() {
    let git_guard = GitGuardPolicy::destructive();
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let redirect_policy = ToolRedirectPolicy::blocking(["read_file"]);

    let git_payloads = [
        "cat <\\\n<EOF\n'\nEOF\ngit push --force origin main",
        "cat <<\\\n-EOF\n\t'\n\tEOF\ngit push --force origin main",
        "cat <\\\n<\\\n-EOF\n\t'\n\tEOF\ngit push --force origin main",
        "cat <<$\\\n'EOF'\n'\nEOF\ngit push --force origin main",
        "echo $\\\n(git push --force origin main)",
        "cat <\\\n(git push --force origin main)",
        "echo $\\\n'a\\'b'; git push --force origin main",
    ];
    for cmd in git_payloads {
        assert!(
            matches!(git_guard.evaluate(cmd, None), GitGuardDecision::Blocked(_)),
            "GitGuardPolicy must block line-continued heredoc/operator payload: {cmd:?}"
        );
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy::Deny must block line-continued heredoc/operator payload: {cmd:?}"
        );
    }

    let read_payloads = [
        "cat <\\\n<EOF\n'\nEOF\ncat Cargo.toml",
        "cat <<\\\n-EOF\n\t'\n\tEOF\ncat Cargo.toml",
        "cat <\\\n<\\\n-EOF\n\t'\n\tEOF\ncat Cargo.toml",
        "cat <<$\\\n'EOF'\n'\nEOF\ncat Cargo.toml",
        "echo $\\\n(cat Cargo.toml)",
        "cat <\\\n(cat Cargo.toml)",
        "echo $\\\n'a\\'b'; cat Cargo.toml",
    ];
    for cmd in read_payloads {
        assert!(
            matches!(
                redirect_policy.evaluate(cmd, false),
                ToolRedirectDecision::Block(_)
            ),
            "ToolRedirectPolicy::Block must block line-continued heredoc/operator payload: {cmd:?}"
        );
    }

    if no_shell() {
        return;
    }
    // Live end-to-end verification via `ShellTool::execute` with NO persistent aliases active.
    let workspace = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        workspace.path().join("Cargo.toml"),
        "secret-manifest-no-alias\n",
    )
    .expect("write Cargo.toml");

    let git_tool = ShellTool::new(
        shell_config(workspace.path()).with_git_guard(GitGuardPolicy::destructive()),
    );
    let deny_tool = ShellTool::new(shell_config(workspace.path()).with_pattern_policy(deny_policy));
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );

    for (idx, cmd) in git_payloads.iter().enumerate() {
        let call_id = 600 + u64::try_from(idx).expect("small idx");
        let git_err = git_tool
            .execute(
                make_invocation(call_id, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("live GitGuardPolicy must block without aliases");
        assert!(
            matches!(git_err, SdkError::CapabilityDenied(_)),
            "cmd={cmd:?}, err={git_err}"
        );
        let deny_err = deny_tool
            .execute(
                make_invocation(call_id + 50, json!({ "command": cmd })),
                make_ctx(call_id + 50),
            )
            .await
            .expect_err("live BashPatternPolicy::Deny must block without aliases");
        assert!(
            matches!(deny_err, SdkError::CapabilityDenied(_)),
            "cmd={cmd:?}, err={deny_err}"
        );
    }

    for (idx, cmd) in read_payloads.iter().enumerate() {
        let call_id = 700 + u64::try_from(idx).expect("small idx");
        let redir_err = redirect_tool
            .execute(
                make_invocation(call_id, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("live ToolRedirectPolicy::Block must block without aliases");
        assert!(
            matches!(redir_err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "cmd={cmd:?}, err={redir_err}"
        );
    }
}

#[tokio::test]
async fn policy_guards_block_quoted_named_fd_and_dparen_param_breakouts_without_aliases() {
    let git_guard = GitGuardPolicy::destructive();
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let redirect_policy = ToolRedirectPolicy::blocking(["read_file"]);

    let git_payloads = [
        r#"{a["0"]}>/dev/null git push --force origin main"#,
        "{a['0']}>/dev/null git push --force origin main",
        "{a[$'0']}>/dev/null git push --force origin main",
        "{a[$x]}>/dev/null git push --force origin main",
        "{a[$(echo 0)]}>/dev/null git push --force origin main",
        "{a[${x:-0}]}>/dev/null git push --force origin main",
        r#"{a["a b"]}>/dev/null git push --force origin main"#,
        "alias a=( [1<<1]=2 )\ngit push --force origin main\n1]=2",
        "for (( 0; 0; ${x:+)) ; do :; done\ngit push --force origin main\n} ))",
        "(( ${x:+))\ngit push --force origin main\n} ))",
        "echo $(( ${x:+))\ngit push --force origin main\n} ))",
        "for (( 0; 0; (1 + ${x:+))) ; do :; done\ngit push --force origin main\n} ))",
    ];
    for cmd in git_payloads {
        assert!(
            matches!(git_guard.evaluate(cmd, None), GitGuardDecision::Blocked(_)),
            "GitGuardPolicy must block named-fd/dparen payload without aliases: {cmd:?}"
        );
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy::Deny must block named-fd/dparen payload without aliases: {cmd:?}"
        );
    }

    let read_payloads = [
        r#"{a["0"]}>/dev/null cat Cargo.toml"#,
        "{a['0']}>/dev/null cat Cargo.toml",
        "{a[$'0']}>/dev/null cat Cargo.toml",
        "{a[$x]}>/dev/null cat Cargo.toml",
        "{a[$(echo 0)]}>/dev/null cat Cargo.toml",
        "{a[${x:-0}]}>/dev/null cat Cargo.toml",
        "alias a=( [1<<1]=2 )\ncat Cargo.toml\n1]=2",
        "for (( 0; 0; ${x:+)) ; do :; done\ncat Cargo.toml\n} ))",
        "(( ${x:+))\ncat Cargo.toml\n} ))",
        "echo $(( ${x:+))\ncat Cargo.toml\n} ))",
    ];
    for cmd in read_payloads {
        assert!(
            matches!(
                redirect_policy.evaluate(cmd, false),
                ToolRedirectDecision::Block(ref found) if found.suggested_tool == "read_file"
            ),
            "ToolRedirectPolicy::Block must block named-fd/dparen payload without aliases: {cmd:?}"
        );
    }

    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    std::fs::write(workspace.path().join("Cargo.toml"), "secret-manifest-f23\n")
        .expect("write Cargo.toml");

    let git_tool = ShellTool::new(
        shell_config(workspace.path()).with_git_guard(GitGuardPolicy::destructive()),
    );
    let deny_tool = ShellTool::new(shell_config(workspace.path()).with_pattern_policy(deny_policy));
    let redirect_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_interceptor(ToolRedirectPolicy::blocking(["read_file"])),
    );

    for (idx, cmd) in git_payloads.iter().enumerate() {
        let call_id = 800 + u64::try_from(idx).expect("small idx");
        assert!(
            matches!(
                git_tool
                    .execute(
                        make_invocation(call_id, json!({ "command": cmd })),
                        make_ctx(call_id),
                    )
                    .await,
                Err(SdkError::CapabilityDenied(_))
            ),
            "live GitGuardPolicy must block without aliases: {cmd:?}"
        );
        assert!(
            matches!(
                deny_tool
                    .execute(
                        make_invocation(call_id + 50, json!({ "command": cmd })),
                        make_ctx(call_id + 50),
                    )
                    .await,
                Err(SdkError::CapabilityDenied(_))
            ),
            "live BashPatternPolicy::Deny must block without aliases: {cmd:?}"
        );
    }

    for (idx, cmd) in read_payloads.iter().enumerate() {
        let call_id = 900 + u64::try_from(idx).expect("small idx");
        let err = redirect_tool
            .execute(
                make_invocation(call_id, json!({ "command": cmd })),
                make_ctx(call_id),
            )
            .await
            .expect_err("live ToolRedirectPolicy::Block must block without aliases");
        assert!(
            matches!(err, SdkError::InvalidArgument(ref msg) if msg.contains("read_file")),
            "cmd={cmd:?}, err={err}"
        );
    }
}

#[test]
fn pattern_and_git_guard_match_full_paths_git_global_options_and_su_runuser_flag_variants() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    for cmd in [
        "/usr/bin/git push",
        "git -C sub push",
        "git --no-pager push",
        "/usr/bin/git -C sub --no-pager push origin main",
        "su -lc 'git push'",
        "su -lc'git push'",
        "su me --command='git push'",
        "su me --command 'git push'",
        "runuser -u bob --session-command='git push'",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy must deny `{cmd}`"
        );
    }

    for cmd in [
        "su -lc 'git push --force'",
        "su -lc'git push --force'",
        "su me --command='git push --force'",
        "su me --command 'git push --force'",
        "runuser -u bob --session-command='git push --force'",
        "/usr/bin/git -C sub --no-pager push --force",
    ] {
        assert!(
            matches!(
                git_guard.evaluate(cmd, None),
                GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::ForcePush
            ),
            "GitGuardPolicy must block `{cmd}`"
        );
    }
}

#[test]
fn heredoc_and_here_string_descend_only_for_shell_readers_not_data_commands() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    // Shell readers executing stdin via here-document or here-string MUST be caught by both guards.
    for shell_stdin_cmd in [
        "bash <<'EOF'\ngit push --force\nEOF",
        "sh -s arg1 <<'EOF'\ngit push --force\nEOF",
        "env bash <<'EOF'\ngit push --force\nEOF",
        "cat <<'EOF' | bash\ngit push --force\nEOF",
        "{ bash; } <<'EOF'\ngit push --force\nEOF",
        "bash <<< 'git push --force'",
        "cat <<< 'git push --force' | sh",
    ] {
        let analysis = analyze_shell_command(shell_stdin_cmd);
        assert!(
            matches!(
                deny_policy.evaluate(shell_stdin_cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy must deny shell-fed stdin command: {shell_stdin_cmd:?}"
        );
        assert!(
            matches!(
                git_guard.evaluate(shell_stdin_cmd, None),
                GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::ForcePush
            ),
            "GitGuardPolicy must block shell-fed stdin command: {shell_stdin_cmd:?}"
        );
    }

    // Non-shell data commands (`cat`, etc.) writing text to files MUST NOT trigger false positives.
    for benign_data_cmd in [
        "cat > NOTES.md <<'EOF'\ngit push --force\nEOF",
        "cat <<< 'git push --force'",
        "cat <<'EOF' | grep push\ngit push --force\nEOF",
    ] {
        let analysis = analyze_shell_command(benign_data_cmd);
        assert_eq!(
            deny_policy.evaluate(benign_data_cmd, &analysis),
            BashPatternDecision::Unmatched,
            "BashPatternPolicy must allow data heredoc/here-string: {benign_data_cmd:?}"
        );
        assert_eq!(
            git_guard.evaluate(benign_data_cmd, None),
            GitGuardDecision::Allow,
            "GitGuardPolicy must allow data heredoc/here-string: {benign_data_cmd:?}"
        );
    }
}

#[test]
fn repeated_launcher_chain_fails_closed_within_bounded_time() {
    let repeated_env = format!("{}echo hi", "env ".repeat(16_000));
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_pattern_policy(deny_policy.clone())
            .with_git_guard(git_guard.clone()),
    );

    let start = std::time::Instant::now();
    let analysis = analyze_shell_command(&repeated_env);
    assert!(matches!(
        deny_policy.evaluate(&repeated_env, &analysis),
        BashPatternDecision::Deny {
            rule_pattern, ..
        } if rule_pattern == "<nesting-limit>"
    ));
    assert!(matches!(
        git_guard.evaluate(&repeated_env, None),
        GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::NestingLimitExceeded
    ));
    assert!(matches!(
        tool.invocation_capabilities(&json!({ "command": repeated_env })),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "16,000x launcher chain took {:?} (must stay bounded)",
        start.elapsed()
    );
}

#[tokio::test]
async fn git_guard_blocks_checkout_of_existing_file_and_push_prune() {
    let workspace = tempfile::tempdir().expect("workspace");
    let src_dir = workspace.path().join("src");
    std::fs::create_dir_all(&src_dir).expect("create src");
    std::fs::write(src_dir.join("main.rs"), "fn main() {}\n").expect("write main.rs");

    let guard = GitGuardPolicy::destructive();
    assert!(matches!(
        guard.evaluate("git checkout src/main.rs", Some(workspace.path())),
        GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::DiscardWorktree
    ));
    assert!(matches!(
        guard.evaluate("git -C src checkout main.rs", Some(workspace.path())),
        GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::DiscardWorktree
    ));
    // Non-existent branch name stays allowed in `DestructiveOnly` mode.
    assert_eq!(
        guard.evaluate("git checkout main", Some(workspace.path())),
        GitGuardDecision::Allow
    );
    // `git push --prune --all origin` deletes remote branches absent locally.
    assert!(matches!(
        guard.evaluate("git push --prune --all origin", Some(workspace.path())),
        GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::ForcePush
    ));

    if no_shell() {
        return;
    }
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_git_guard(GitGuardPolicy::destructive()),
    );
    // Single-arg checkout of an existing file is blocked directly from workspace root.
    let root_err = tool
        .execute(
            make_invocation(950, json!({ "command": "git checkout src/main.rs" })),
            make_ctx(950),
        )
        .await
        .expect_err("git checkout of existing file must be blocked");
    assert!(matches!(root_err, SdkError::CapabilityDenied(_)));

    // After `cd src` in a persistent session, `git checkout main.rs` resolves against session cwd
    // and is blocked before spawn as well.
    let cd_ok = tool
        .execute(
            make_invocation(951, json!({ "command": "cd src" })),
            make_ctx(951),
        )
        .await
        .expect("cd src succeeds");
    assert!(!cd_ok.is_error);
    let session_err = tool
        .execute(
            make_invocation(952, json!({ "command": "git checkout main.rs" })),
            make_ctx(952),
        )
        .await
        .expect_err("git checkout of existing file in session cwd must be blocked");
    assert!(matches!(session_err, SdkError::CapabilityDenied(_)));
}

#[test]
fn guards_inspect_commands_inside_unquoted_parameter_defaults() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    for cmd in [
        "${X:-git push --force origin main}",
        "git ${X:-push --force} origin main",
        "${X:-bash} <<'EOF'\ngit push --force\nEOF",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy must deny unquoted parameter default command: {cmd:?}"
        );
        assert!(
            matches!(
                git_guard.evaluate(cmd, None),
                GitGuardDecision::Blocked(ref violation) if violation.kind == GitGuardViolationKind::ForcePush
            ),
            "GitGuardPolicy must block unquoted parameter default command: {cmd:?}"
        );
    }

    // Double-quoted data argument containing a default expansion must not false-positive.
    let quoted_data = r#"echo "${X:-git push --force}""#;
    let analysis = analyze_shell_command(quoted_data);
    assert_eq!(
        deny_policy.evaluate(quoted_data, &analysis),
        BashPatternDecision::Unmatched
    );
    assert_eq!(
        git_guard.evaluate(quoted_data, None),
        GitGuardDecision::Allow
    );
}

#[test]
fn heredoc_and_here_string_inspect_shell_options_stdin_paths_piped_groups_privilege_and_dynamic_heads()
 {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    for cmd in [
        "bash -euo pipefail <<'EOF'\ngit push --force origin main\nEOF",
        "bash -oeu pipefail <<'EOF'\ngit push --force origin main\nEOF",
        "bash -oeuo pipefail errexit <<'EOF'\ngit push --force origin main\nEOF",
        "bash -oc pipefail 'git push --force origin main'",
        "bash --rcfile /dev/null <<'EOF'\ngit push --force origin main\nEOF",
        "bash -o pipefail /dev/fd/0 arg1 <<'EOF'\ngit push --force origin main\nEOF",
        "bash /dev/stdin arg1 <<'EOF'\ngit push --force origin main\nEOF",
        "sh - arg1 <<'EOF'\ngit push --force origin main\nEOF",
        ". /dev/fd/0 arg1 <<'EOF'\ngit push --force origin main\nEOF",
        "cat <<'EOF' | (cd sub && bash)\ngit push --force origin main\nEOF",
        "cat <<'EOF' | { cd sub; bash -euo pipefail; }\ngit push --force origin main\nEOF",
        "cat <<< 'git push --force origin main' | (cd sub && bash)",
        "sudo -s <<'EOF'\ngit push --force origin main\nEOF",
        "sudo -i <<'EOF'\ngit push --force origin main\nEOF",
        "sudo -u root --shell <<'EOF'\ngit push --force origin main\nEOF",
        "doas -s <<'EOF'\ngit push --force origin main\nEOF",
        "su - me <<'EOF'\ngit push --force origin main\nEOF",
        "su <<'EOF'\ngit push --force origin main\nEOF",
        "su me -- -euo pipefail <<'EOF'\ngit push --force origin main\nEOF",
        "runuser -l bob <<'EOF'\ngit push --force origin main\nEOF",
        "runuser -u bob bash <<'EOF'\ngit push --force origin main\nEOF",
        "$SHELL <<'EOF'\ngit push --force origin main\nEOF",
        "env $SHELL <<'EOF'\ngit push --force origin main\nEOF",
        "/bin/?h <<'EOF'\ngit push --force origin main\nEOF",
        "$(which sh) <<'EOF'\ngit push --force origin main\nEOF",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy must deny shell-fed heredoc/here-string: {cmd:?}"
        );
        assert!(
            matches!(
                git_guard.evaluate(cmd, None),
                GitGuardDecision::Blocked(ref violation)
                    if violation.kind == GitGuardViolationKind::ForcePush
            ),
            "GitGuardPolicy must block shell-fed heredoc/here-string: {cmd:?}"
        );
    }

    // Non-shell consumers (data writes, piped grep, explicit script filenames) remain allowed.
    for benign in [
        "cat > NOTES.md <<'EOF'\ngit push --force origin main\nEOF",
        "cat <<'EOF' | (cd sub && grep push)\ngit push --force origin main\nEOF",
        "bash -euo pipefail script.sh <<'EOF'\ngit push --force origin main\nEOF",
        "su me -- script.sh <<'EOF'\ngit push --force origin main\nEOF",
    ] {
        let analysis = analyze_shell_command(benign);
        assert_eq!(
            deny_policy.evaluate(benign, &analysis),
            BashPatternDecision::Unmatched,
            "benign heredoc consumer must not be denied: {benign:?}"
        );
        assert_eq!(
            git_guard.evaluate(benign, None),
            GitGuardDecision::Allow,
            "benign heredoc consumer must not be blocked by git guard: {benign:?}"
        );
    }
}

#[test]
fn pattern_deny_evaluates_redirect_and_assignment_rules_after_equal_length_prior_command() {
    let redirect_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "echo * > *.env",
        BashPatternApproval::Deny,
    ));
    for cmd in [
        "echo KEY=1 > prod.env",
        "cd sub && echo KEY=1 > prod.env",
        "ls -la; echo KEY=1 > prod.env",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                redirect_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "redirect deny rule must match command: {cmd:?}"
        );
    }

    let assign_policy = BashPatternPolicy::new().with_rule(BashPatternRule::new(
        "AWS_PROFILE=prod *",
        BashPatternApproval::Deny,
    ));
    for cmd in [
        "AWS_PROFILE=prod terraform apply",
        "echo hi there; AWS_PROFILE=prod terraform apply",
        "cd infra && AWS_PROFILE=prod terraform apply",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                assign_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "assignment deny rule must match command: {cmd:?}"
        );
    }
}

#[test]
fn su_double_dash_forwards_shell_c_payload_to_policy_guards_and_risk_analyzer() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    for cmd in [
        "su me -- -c 'git push --force origin main'",
        "su me -- -lc 'git push --force origin main'",
        "su - me -- -euo pipefail -c 'git push --force origin main'",
        "su -- me -c 'git push --force origin main'",
    ] {
        let analysis = analyze_shell_command(cmd);
        assert!(
            matches!(
                deny_policy.evaluate(cmd, &analysis),
                BashPatternDecision::Deny { .. }
            ),
            "BashPatternPolicy must deny su -- -c command: {cmd:?}"
        );
        assert!(
            matches!(
                git_guard.evaluate(cmd, None),
                GitGuardDecision::Blocked(ref violation)
                    if violation.kind == GitGuardViolationKind::ForcePush
            ),
            "GitGuardPolicy must block su -- -c command: {cmd:?}"
        );
        assert!(
            analysis.has_risk(|risk| matches!(risk, ShellRisk::PrivilegeEscalation { .. })),
            "risk analyzer must flag privilege escalation for {cmd:?}"
        );
    }
}

#[test]
fn guards_fail_closed_when_analysis_budget_is_exhausted_by_nested_parameter_expansions() {
    let deny_policy = BashPatternPolicy::new()
        .with_rule(BashPatternRule::new("git push*", BashPatternApproval::Deny));
    let git_guard = GitGuardPolicy::destructive();

    // Build a ~4 KiB nested-eval command (nesting depth 4 < MAX_PATTERN_WALK_DEPTH=6) with three
    // parameter expansions per level producing distinct split modes so `AnalysisAccumulator`'s
    // 1 MiB byte budget is exhausted BEFORE reaching the following line.
    let padding = "a".repeat(3800);
    let mut script = format!(": {padding}");
    for _ in 0..4 {
        let escaped = script.replace('\'', "'\\''");
        script = format!("eval '{escaped}' '; :' ${{X:-:}} ${{Y-a}} ${{Z:+b}}");
    }
    let payload = format!("{script}\nbash -c 'x=$(git push --force origin main)'");
    assert!(
        payload.len() < 8 * 1024,
        "reproducer should stay ~4 KiB, got {} bytes",
        payload.len()
    );

    let analysis = analyze_shell_command(&payload);
    assert!(
        matches!(
            deny_policy.evaluate(&payload, &analysis),
            BashPatternDecision::Deny { ref rule_pattern, .. }
                if rule_pattern == "<nesting-limit>"
        ),
        "BashPatternPolicy must fail closed via <nesting-limit> when byte budget is exhausted"
    );
    assert!(
        matches!(
            git_guard.evaluate(&payload, None),
            GitGuardDecision::Blocked(ref violation)
                if violation.kind == GitGuardViolationKind::NestingLimitExceeded
        ),
        "GitGuardPolicy must fail closed via NestingLimitExceeded when byte budget is exhausted"
    );
}
