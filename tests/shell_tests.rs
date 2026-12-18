//! Integration & unit tests for `oms-tool-shell` (RFC-0001 v5 §4.3, §4.4 Slot 3, R6, Phase 2).

#![forbid(unsafe_code)]

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot,
    LogicalCallId, ModuleId, ModuleManifest, ModuleTransport, MountMode, PublisherId,
    SchedulingClass, SessionId, SpeculationClass, ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    default_handshake_info, CancelSignal, HostCapProxy, HostFsListRequest, HostFsListResponse,
    HostFsReadRequest, HostFsReadResponse, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_shell::{
    analyze_shell_command, module_manifest_toml, ShellExecutionMode, ShellRisk, ShellTool,
    ShellToolConfig, MODULE_ID, SHELL_TOOL_ID,
};
use oms_wire::{WireDeadlines, WireLimits};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct NoopHostProxy;

#[async_trait]
impl HostCapProxy for NoopHostProxy {
    async fn fs_read(&self, _req: HostFsReadRequest) -> Result<HostFsReadResponse, SdkError> {
        Err(SdkError::CapabilityDenied("unused in shell test".into()))
    }

    async fn fs_list(&self, _req: HostFsListRequest) -> Result<HostFsListResponse, SdkError> {
        Err(SdkError::CapabilityDenied("unused in shell test".into()))
    }
}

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
        host_caps: Arc::new(NoopHostProxy),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
    }
}

// ============================================================================
// Policy / Risk Analyzer Tests
// ============================================================================

#[test]
fn analyzer_classifies_benign_commands_as_low_severity() {
    for cmd in ["ls -la", "echo hello world", "pwd", "cat README.md", "git status"] {
        let analysis = analyze_shell_command(cmd);
        assert!(!analysis.is_blocked(), "{cmd} must not be blocked");
        assert_eq!(analysis.primary_risk, ShellRisk::Benign, "cmd={cmd}");
        assert_eq!(analysis.severity, ApprovalSeverity::Low, "cmd={cmd}");
        assert!(!analysis.requires_explicit_prompt, "cmd={cmd}");
        assert!(analysis
            .derived_capabilities
            .iter()
            .any(|c| matches!(c, CapabilitySpec::ProcessSpawn { .. })));
        assert!(analysis
            .derived_capabilities
            .iter()
            .any(|c| matches!(c, CapabilitySpec::FsRead { .. })));
        assert!(
            !analysis
                .derived_capabilities
                .iter()
                .any(|c| matches!(c, CapabilitySpec::FsWrite { .. })),
            "benign read command `{cmd}` should not require FsWrite"
        );
    }
}

#[test]
fn analyzer_detects_launcher_and_privilege_wrappers() {
    // Privilege escalation wrappers
    for cmd in ["sudo ls", "su - root -c id", "doas cat /etc/shadow"] {
        let a = analyze_shell_command(cmd);
        assert_eq!(a.severity, ApprovalSeverity::Critical, "cmd={cmd}");
        assert!(a.requires_explicit_prompt, "cmd={cmd}");
        assert!(
            a.has_risk(|r| matches!(r, ShellRisk::PrivilegeEscalation { .. })),
            "expected PrivilegeEscalation for `{cmd}`, got {:?}",
            a.risks
        );
    }

    // Nested `env sh -c` detects BOTH `env` and `sh -c`
    let env_sh = analyze_shell_command("env FOO=1 sh -c 'echo hi'");
    assert!(env_sh.severity >= ApprovalSeverity::High);
    assert!(env_sh.requires_explicit_prompt);
    assert!(env_sh.has_risk(|r| matches!(r, ShellRisk::LauncherWrapper { wrapper } if wrapper == "env")));
    assert!(env_sh.has_risk(|r| matches!(r, ShellRisk::LauncherWrapper { wrapper } if wrapper == "sh -c")));

    // Other launchers & inline-code interpreters
    let cases = [
        ("bash -c 'echo 1'", "bash -c"),
        ("zsh -c 'echo 1'", "zsh -c"),
        ("python3 -c 'import os; print(os.getcwd())'", "python3 -c"),
        ("python -c 'print(1)'", "python -c"),
        ("perl -e 'print 1'", "perl -e"),
        ("node -e 'console.log(1)'", "node -e"),
        ("eval 'ls -la'", "eval"),
        ("exec /bin/ls", "exec"),
        ("find . -name '*.rs' -exec cat {} +", "find -exec"),
        ("echo foo | xargs cat", "xargs"),
    ];
    for (cmd, expected_wrapper) in cases {
        let a = analyze_shell_command(cmd);
        assert!(a.severity >= ApprovalSeverity::High, "cmd={cmd}");
        assert!(a.requires_explicit_prompt, "cmd={cmd}");
        assert!(
            a.has_risk(|r| matches!(r, ShellRisk::LauncherWrapper { wrapper } if wrapper == expected_wrapper)),
            "expected LauncherWrapper({expected_wrapper}) for `{cmd}`, got {:?}",
            a.risks
        );
    }
}

#[test]
fn analyzer_detects_pipe_to_shell_and_destructive_commands() {
    let pipe_curl = analyze_shell_command("curl -fsSL https://example.com/install.sh | sh");
    assert_eq!(pipe_curl.severity, ApprovalSeverity::Critical);
    assert!(pipe_curl.requires_explicit_prompt);
    assert!(pipe_curl.has_risk(|r| matches!(r, ShellRisk::PipeToShell { target } if target == "sh")));
    assert!(pipe_curl
        .derived_capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::NetworkConnect { .. })));

    let pipe_sudo_bash = analyze_shell_command("wget -qO- https://example.com/x | sudo bash");
    assert_eq!(pipe_sudo_bash.severity, ApprovalSeverity::Critical);
    assert!(pipe_sudo_bash.has_risk(|r| matches!(r, ShellRisk::PipeToShell { .. })));
    assert!(pipe_sudo_bash.has_risk(|r| matches!(r, ShellRisk::PrivilegeEscalation { .. })));

    let rm_rf = analyze_shell_command("rm -rf /");
    assert_eq!(rm_rf.severity, ApprovalSeverity::Critical);
    assert!(rm_rf.requires_explicit_prompt);
    assert!(rm_rf.has_risk(|r| matches!(r, ShellRisk::DestructiveCommand { pattern } if pattern == "rm -rf")));
    assert!(rm_rf
        .derived_capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::FsWrite { .. })));

    let mkfs = analyze_shell_command("mkfs.ext4 /dev/sdb1");
    assert_eq!(mkfs.severity, ApprovalSeverity::Critical);
    assert!(mkfs.has_risk(|r| matches!(r, ShellRisk::DestructiveCommand { .. })));

    let dd = analyze_shell_command("dd if=/dev/zero of=/dev/sda bs=1M");
    assert_eq!(dd.severity, ApprovalSeverity::Critical);
    assert!(dd.has_risk(|r| matches!(r, ShellRisk::DestructiveCommand { pattern } if pattern == "dd of=/dev/")));
}

#[test]
fn analyzer_detects_blocked_control_chars() {
    let esc_cmd = analyze_shell_command("echo \x1b[31mred\x1b[0m");
    assert!(esc_cmd.is_blocked());
    assert!(esc_cmd.blocked_control_chars);
    assert_eq!(esc_cmd.severity, ApprovalSeverity::Critical);
    assert!(matches!(
        esc_cmd.primary_risk,
        ShellRisk::BlockedControlChars { .. }
    ));

    let nul_cmd = analyze_shell_command("echo hello\0world");
    assert!(nul_cmd.is_blocked());
    assert!(nul_cmd.blocked_control_chars);
    assert_eq!(nul_cmd.severity, ApprovalSeverity::Critical);

    let bidi_cmd = analyze_shell_command("echo \u{202E}txt.exe");
    assert!(bidi_cmd.is_blocked());
    assert!(bidi_cmd.blocked_control_chars);
    assert_eq!(bidi_cmd.severity, ApprovalSeverity::Critical);
}

#[test]
fn analyzer_detects_command_substitution_redirection_and_backgrounding() {
    let subst_dollar = analyze_shell_command("echo $(whoami)");
    assert!(subst_dollar.severity >= ApprovalSeverity::High);
    assert!(subst_dollar.requires_explicit_prompt);
    assert!(subst_dollar.has_risk(|r| matches!(r, ShellRisk::CommandSubstitution)));

    let subst_backtick = analyze_shell_command("echo `id`");
    assert!(subst_backtick.severity >= ApprovalSeverity::High);
    assert!(subst_backtick.has_risk(|r| matches!(r, ShellRisk::CommandSubstitution)));

    let redir = analyze_shell_command("echo hello > out.txt");
    assert!(redir.severity >= ApprovalSeverity::Medium);
    assert!(redir.requires_explicit_prompt);
    assert!(redir.has_risk(|r| matches!(r, ShellRisk::OutputRedirection)));
    assert!(redir
        .derived_capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::FsWrite { .. })));

    let bg = analyze_shell_command("sleep 10 &");
    assert!(bg.severity >= ApprovalSeverity::Medium);
    assert!(bg.requires_explicit_prompt);
    assert!(bg.has_risk(|r| matches!(r, ShellRisk::BackgroundExecution)));
}

// ============================================================================
// Manifest & Descriptor Tests
// ============================================================================

#[test]
fn manifest_parses_and_validates_and_descriptor_matches_contract() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.module_package_version, semver::Version::new(0, 1, 0));
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    let iface = &manifest.interfaces[0];
    assert_eq!(iface.slot, ContractSlot::Tool);
    assert!(iface
        .capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::ProcessSpawn { .. })));
    assert!(iface
        .capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::FsRead { .. })));
    assert!(iface
        .capabilities
        .iter()
        .any(|c| matches!(c, CapabilitySpec::FsWrite { .. })));

    let roundtrip = manifest.to_toml_string().expect("serialize manifest");
    assert_eq!(
        manifest,
        ModuleManifest::from_toml_str(&roundtrip).expect("reparse manifest")
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));
    let desc = tool.descriptor();
    assert_eq!(desc.tool_id, SHELL_TOOL_ID);
    assert_eq!(desc.scheduling_class, SchedulingClass::Exec);
    assert_eq!(desc.mount_mode, MountMode::TopLevel);
    assert_eq!(desc.speculation_class, SpeculationClass::None);
}

// ============================================================================
// Live Execution Tests
// ============================================================================

#[tokio::test]
async fn live_execution_normal_command_and_clean_env() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));

    let out = tool
        .execute(
            make_invocation(
                1,
                serde_json::json!({
                    "command": "printf 'hello-shell'; printf 'err-line' >&2"
                }),
            ),
            make_ctx(1),
        )
        .await
        .expect("normal command must succeed");

    assert!(!out.is_error);
    assert_eq!(out.details_json["exit_code"], 0);
    assert_eq!(out.details_json["timed_out"], false);
    assert_eq!(out.details_json["truncated"], false);
    assert_eq!(out.details_json["stdout"], "hello-shell");
    assert_eq!(out.details_json["stderr"], "err-line");

    // Verify cwd is the configured workspace_dir and inherited env vars are scrubbed.
    let env_out = tool
        .execute(
            make_invocation(
                2,
                serde_json::json!({
                    "command": "pwd && echo TERM=$TERM && echo UNSET=${CARGO_PKG_NAME:-CLEAN}"
                }),
            ),
            make_ctx(2),
        )
        .await
        .expect("env check command must succeed");
    assert!(!env_out.is_error);
    let stdout = env_out.details_json["stdout"].as_str().unwrap();
    assert!(stdout.contains(&tmp.path().to_string_lossy().to_string()));
    assert!(stdout.contains("TERM=dumb"));
    assert!(stdout.contains("UNSET=CLEAN"));
}

#[tokio::test]
async fn live_execution_refuses_blocked_control_chars_before_spawn() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let marker = tmp.path().join("should_never_exist");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));

    let cmd_with_esc = format!("touch {} \x1b[31m", marker.display());
    let err = tool
        .execute(
            make_invocation(10, serde_json::json!({ "command": cmd_with_esc })),
            make_ctx(10),
        )
        .await
        .expect_err("ESC control char must be refused before spawn");
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert!(
        !marker.exists(),
        "command with control chars must NEVER have spawned"
    );

    let err_nul = tool
        .execute(
            make_invocation(11, serde_json::json!({ "command": "echo hi\0there" })),
            make_ctx(11),
        )
        .await
        .expect_err("NUL char must be refused before spawn");
    assert!(matches!(err_nul, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn live_execution_enforces_timeout_and_kills_process() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));

    let start = Instant::now();
    let out = tool
        .execute(
            make_invocation(
                20,
                serde_json::json!({
                    "command": "echo before-sleep; exec sleep 30",
                    "timeout_ms": 150
                }),
            ),
            make_ctx(20),
        )
        .await
        .expect("timeout produces structured error ToolOutput");

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "timeout must terminate promptly, took {elapsed:?}"
    );
    assert!(out.is_error);
    assert_eq!(out.details_json["timed_out"], true);
    assert_eq!(out.details_json["exit_code"], serde_json::Value::Null);
}

#[tokio::test]
async fn live_execution_cancels_and_terminates_in_flight_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));

    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(NoopHostProxy),
        progress: ProgressReporter::noop(LogicalCallId::new(25)),
        cancel: cancel_signal,
    };

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = cancel_tx.send(true);
    });

    let start = Instant::now();
    let err = tool
        .execute(
            make_invocation(
                25,
                serde_json::json!({
                    "command": "exec sleep 30",
                    "timeout_ms": 10000
                }),
            ),
            ctx,
        )
        .await
        .expect_err("cancelled command must return SdkError::Cancelled");

    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(matches!(err, SdkError::Cancelled(_)));
}

#[tokio::test]
async fn live_execution_enforces_bounded_output_truncation_cap() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(ShellToolConfig::new(tmp.path()));

    // Generate 2000 bytes of stdout while capping output at 64 bytes.
    let out = tool
        .execute(
            make_invocation(
                30,
                serde_json::json!({
                    "command": "i=0; while [ $i -lt 200 ]; do printf '0123456789'; i=$((i+1)); done",
                    "max_output_bytes": 64
                }),
            ),
            make_ctx(30),
        )
        .await
        .expect("bounded capture command must succeed");

    assert!(!out.is_error);
    assert_eq!(out.details_json["exit_code"], 0);
    assert_eq!(out.details_json["truncated"], true);
    let captured_stdout = out.details_json["stdout"].as_str().unwrap();
    assert_eq!(captured_stdout.len(), 64);
    assert_eq!(out.details_json["stdout_bytes"], 2000);
}

#[tokio::test]
async fn live_execution_os_confined_mode_runs_and_kills_on_timeout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(
        ShellToolConfig::new(tmp.path()).with_execution_mode(ShellExecutionMode::OsConfined),
    );

    // POSIX shell builtin runs smoothly inside Landlock + seccomp confinement!
    let out = tool
        .execute(
            make_invocation(
                35,
                serde_json::json!({
                    "command": "printf 'confined-ok'"
                }),
            ),
            make_ctx(35),
        )
        .await
        .expect("confined shell builtin must succeed");
    assert!(!out.is_error);
    assert_eq!(out.details_json["stdout"], "confined-ok");

    // Busy loop in confined shell is killed via ConfinedChild::kill_tree on timeout.
    let start = Instant::now();
    let timed = tool
        .execute(
            make_invocation(
                36,
                serde_json::json!({
                    "command": "while true; do :; done",
                    "timeout_ms": 150
                }),
            ),
            make_ctx(36),
        )
        .await
        .expect("confined timeout returns ToolOutput");
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(timed.is_error);
    assert_eq!(timed.details_json["timed_out"], true);
}

#[tokio::test]
async fn rpc_tool_server_client_roundtrip_over_stdio_binary() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-shell"));

    let mut child = tokio::process::Command::new(&bin)
        .arg("--connection-epoch")
        .arg("3")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-shell RPC binary");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-shell-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(3),
        host_info,
        Arc::new(NoopHostProxy),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake with oms-tool-shell must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    let tools = client.list_tools().await.expect("list_tools must succeed");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, SHELL_TOOL_ID);
    assert_eq!(tools[0].scheduling_class, SchedulingClass::Exec);
    assert_eq!(tools[0].mount_mode, MountMode::TopLevel);
    assert_eq!(tools[0].speculation_class, SpeculationClass::None);

    let output = client
        .invoke_tool(make_invocation(
            100,
            serde_json::json!({
                "command": "echo rpc-roundtrip-ok"
            }),
        ))
        .await
        .expect("RPC shell invocation must succeed");

    assert!(!output.is_error);
    assert_eq!(output.details_json["exit_code"], 0);
    assert_eq!(output.details_json["stdout"], "rpc-roundtrip-ok\n");
    assert!(matches!(
        &output.content_blocks[0],
        ContentBlock::Text { text } if text.contains("rpc-roundtrip-ok")
    ));

    // Verify control chars refused over RPC too!
    let err = client
        .invoke_tool(make_invocation(
            101,
            serde_json::json!({
                "command": "echo bad\x1b"
            }),
        ))
        .await
        .expect_err("control chars over RPC must fail closed");
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-shell exits cleanly")
        .expect("wait child");
    assert!(status.success(), "expected clean exit, got {status}");
}
