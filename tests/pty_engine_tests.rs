//! Integration tests for the interactive PTY engine (`pty: true`), live resize (`PtySize`),
//! output chunk streaming, keyboard input passthrough, input-wait idle detection notices,
//! fail-closed sandbox refusal, and clean process-group teardown on drop/cancel/timeout.

#![forbid(unsafe_code)]

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use oms_contracts::{
    BranchId, LogicalCallId, SessionId, ToolInvocation, ToolProgressUpdate, TurnId,
};
use oms_platform_pty::PtySize;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, ProgressSink, SdkError,
    Tool, ToolExecutionContext,
};
use oms_tool_shell::{
    ActivePtySession, PtyEvent, PtyExecutionConfig, PtyInputWaitConfig, SHELL_TOOL_ID,
    ShellSandbox, ShellTool, ShellToolConfig,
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

struct RecordingProgress {
    updates: Mutex<Vec<(ToolProgressUpdate, Vec<u8>)>>,
}

impl RecordingProgress {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            updates: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<(ToolProgressUpdate, Vec<u8>)> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait::async_trait]
impl ProgressSink for RecordingProgress {
    async fn report(&self, update: ToolProgressUpdate, chunk: Vec<u8>) -> Result<(), SdkError> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((update, chunk));
        Ok(())
    }
}

fn no_shell() -> bool {
    ShellToolConfig::new(std::env::temp_dir())
        .check_shell()
        .is_err()
}

#[tokio::test]
async fn pty_is_gated_by_host_config_and_refuses_fail_closed_under_workspace_sandbox() {
    let workspace = tempfile::tempdir().expect("tempdir");

    // 1. Default config omits PTY schema arguments and refuses `pty: true`.
    let default_tool = ShellTool::new(ShellToolConfig::new(workspace.path()));
    let default_props = default_tool.descriptor().input_schema_json["properties"]
        .as_object()
        .expect("properties object")
        .clone();
    assert!(!default_props.contains_key("pty"));
    assert!(!default_props.contains_key("pty_cols"));
    assert!(!default_props.contains_key("pty_rows"));

    let disabled_err = default_tool
        .execute(
            make_invocation(0, json!({ "command": "echo hi", "pty": true })),
            ToolExecutionContext {
                host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
                progress: ProgressReporter::noop(LogicalCallId::new(0)),
                cancel: CancelSignal::never(),
                earlier_settled: EarlierSettled::default(),
            },
        )
        .await
        .expect_err("pty must fail closed when enable_pty is false");
    assert!(matches!(disabled_err, SdkError::InvalidArgument(_)));

    // 2. Even when `enable_pty` is true, PTY refuses fail-closed under the workspace sandbox.
    let tool = ShellTool::new(ShellToolConfig::new(workspace.path()).with_pty(true));
    assert!(
        tool.descriptor().input_schema_json["properties"]
            .get("pty")
            .is_some()
    );

    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };
    let err = tool
        .execute(
            make_invocation(1, json!({ "command": "echo hi", "pty": true })),
            ctx,
        )
        .await
        .expect_err("pty must fail closed when workspace sandbox is active");
    assert!(matches!(err, SdkError::CapabilityDenied(ref msg) if msg.contains("PTY")));
}

#[tokio::test]
async fn pty_supports_live_resize_input_wait_notice_and_keyboard_passthrough() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let shell = ShellToolConfig::new(workspace.path())
        .check_shell()
        .expect("shell");

    let cfg = PtyExecutionConfig {
        size: PtySize::new(80, 24).expect("size"),
        timeout: Duration::from_secs(10),
        input_wait: PtyInputWaitConfig {
            quiet_threshold: Duration::from_millis(120),
            poll_interval: Duration::from_millis(30),
            consecutive_polls: 2,
            user_present_window: Duration::from_secs(5),
        },
        ..PtyExecutionConfig::default()
    };

    let args = vec![
        "-c".to_owned(),
        "printf 'Enter name: '; IFS= read -r answer; printf 'HELLO:%s\\n' \"$answer\"".to_owned(),
    ];
    let mut session =
        ActivePtySession::spawn(&shell, &args, workspace.path(), &[], cfg).expect("spawn PTY");
    let control = session.control();
    let mut events = session.take_events().expect("events receiver");

    // Live resize works immediately on the running PTY!
    let resized = PtySize::new(120, 40).expect("resized");
    control.resize(resized).expect("resize PTY");
    assert_eq!(control.size().expect("query size"), resized);

    let driver = tokio::spawn(async move {
        session
            .wait_with_progress(CancelSignal::never(), None)
            .await
    });

    // Wait for input-wait idle detection notice over the live event channel!
    let mut saw_resize = false;
    let mut saw_output = false;
    let mut saw_input_wait = false;
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !saw_input_wait && Instant::now() < wait_deadline {
        let maybe_event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event within timeout");
        match maybe_event {
            Some(PtyEvent::Resized { size }) if size == resized => saw_resize = true,
            Some(PtyEvent::Output(chunk)) => {
                if !chunk.raw.is_empty() {
                    saw_output = true;
                }
            }
            Some(PtyEvent::InputWaitNotice { tail_line, .. }) => {
                assert!(tail_line.contains("Enter name:"), "tail={tail_line}");
                saw_input_wait = true;
            }
            Some(_) => {}
            None => break,
        }
    }

    assert!(saw_resize, "must observe PtyEvent::Resized");
    assert!(saw_output, "must observe PtyEvent::Output");
    assert!(saw_input_wait, "must observe PtyEvent::InputWaitNotice");
    assert!(control.is_waiting_for_input());

    // Send keyboard input through the passthrough handle!
    control
        .send_text("antigravity\n")
        .expect("send keyboard input");
    assert!(!control.is_waiting_for_input());

    let outcome = driver.await.expect("join PTY driver").expect("PTY outcome");
    assert_eq!(outcome.exit_code, Some(0));
    assert!(!outcome.timed_out);
    assert!(!outcome.cancelled);
    assert!(outcome.input_wait_detected);
    assert!(
        outcome.summary.output.contains("HELLO:antigravity"),
        "output={}",
        outcome.summary.output
    );
}

#[tokio::test]
async fn shell_tool_pty_execution_exposes_control_handle_and_streams_progress_chunks() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("tempdir");
    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_pty(true)
            .with_pty_input_wait(PtyInputWaitConfig {
                quiet_threshold: Duration::from_millis(100),
                poll_interval: Duration::from_millis(25),
                consecutive_polls: 2,
                user_present_window: Duration::from_secs(5),
            }),
    );

    let mut started_rx = tool.subscribe_pty_starts();
    let progress_sink = RecordingProgress::new();
    let call_id = LogicalCallId::new(77);
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::new(
            call_id,
            Arc::clone(&progress_sink) as Arc<dyn ProgressSink>,
        ),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };

    let tool_clone = tool.clone();
    let exec_task = tokio::spawn(async move {
        tool_clone
            .execute(
                make_invocation(
                    77,
                    json!({
                        "command": "printf 'Prompt: '; IFS= read -r token; echo \"ACK:$token\"",
                        "pty": true,
                        "pty_cols": 100,
                        "pty_rows": 30,
                        "timeout_ms": 10_000
                    }),
                ),
                ctx,
            )
            .await
    });

    let (started_id, control) = tokio::time::timeout(Duration::from_secs(5), started_rx.recv())
        .await
        .expect("PTY start broadcast")
        .expect("broadcast ok");
    assert_eq!(started_id, call_id);
    assert_eq!(
        control.size().expect("size"),
        PtySize::new(100, 30).expect("valid")
    );
    assert!(tool.active_pty(call_id).is_some());

    // Wait briefly for prompt, send input.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !control.is_waiting_for_input() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    control.send_text("wave1a\n").expect("send text");

    let output = exec_task
        .await
        .expect("join exec")
        .expect("PTY tool call succeeds");
    assert!(!output.is_error, "{}", output.details_json);
    assert_eq!(output.details_json["pty"], true);
    assert_eq!(output.details_json["exit_code"], 0);
    assert!(
        output.details_json["stdout"]
            .as_str()
            .expect("stdout")
            .contains("ACK:wave1a")
    );
    // Registry entry is cleanly removed after completion.
    assert!(tool.active_pty(call_id).is_none());
    // Progress sink received live output chunks.
    assert!(
        progress_sink
            .snapshot()
            .iter()
            .any(|(_, chunk)| !chunk.is_empty()),
        "expected non-empty progress chunks"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn pty_cancellation_and_drop_kill_process_group_descendants_cleanly() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pid_file = workspace.path().join("descendant.pid");
    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_pty(true),
    );

    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::noop(LogicalCallId::new(88)),
        cancel: cancel_signal,
        earlier_settled: EarlierSettled::default(),
    };

    let cmd = format!("sleep 300 & echo $! > '{}'; wait", pid_file.display());
    let exec_fut = tool.execute(
        make_invocation(
            88,
            json!({ "command": cmd, "pty": true, "timeout_ms": 15_000 }),
        ),
        ctx,
    );

    let (result, child_pid) = tokio::join!(exec_fut, async {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(&pid_file) {
                if let Ok(pid) = text.trim().parse::<u32>() {
                    let _sent = cancel_tx.send(true);
                    return pid;
                }
            }
            assert!(
                Instant::now() < deadline,
                "descendant pid was not written in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    assert!(matches!(result, Err(SdkError::Cancelled(_))));

    let kill_deadline = Instant::now() + Duration::from_secs(5);
    while oms_confinement::process_is_running(child_pid) {
        assert!(
            Instant::now() < kill_deadline,
            "PTY descendant process {child_pid} survived cancellation"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
