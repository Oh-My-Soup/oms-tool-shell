//! Integration tests for `ShellJobController` (auto-backgrounding, named background services
//! with stdout-regex and TCP-port readiness probes), live bounded `ToolProgress` streaming,
//! `OutputSink` middle-elision + `local://<id>.log` spill artifacts, `PipeStreams`
//! (`proc://<id>/streams`) snapshots, `WaitTool` with prompt-cache-aware timeouts, and
//! `build_rpc_server_with_wait`.

#![forbid(unsafe_code)]

use std::{
    fs,
    net::TcpListener,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use oms_confinement::probe_confinement_support;
use oms_contracts::{
    BranchId, ContentDigest, LogicalCallId, SessionId, ToolInvocation, ToolProgressUpdate, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, ProgressSink, SdkError,
    Tool, ToolExecutionContext,
};
use oms_tool_shell::{
    SHELL_TOOL_ID, ShellSandbox, ShellTool, ShellToolConfig, WAIT_TOOL_ID, WaitTimeoutMode,
    WaitTool, WaitToolConfig, build_rpc_server_with_wait,
};
use serde_json::json;

fn make_invocation(tool_id: &str, call_id: u64, args: serde_json::Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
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
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in jobs test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

struct ChunkCollector {
    chunks: Mutex<Vec<Vec<u8>>>,
}

impl ChunkCollector {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            chunks: Mutex::new(Vec::new()),
        })
    }

    fn chunks(&self) -> Vec<Vec<u8>> {
        self.chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait::async_trait]
impl ProgressSink for ChunkCollector {
    async fn report(&self, _update: ToolProgressUpdate, chunk: Vec<u8>) -> Result<(), SdkError> {
        if !chunk.is_empty() {
            self.chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(chunk);
        }
        Ok(())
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
async fn streaming_output_middle_elision_spills_to_disk_artifact_and_emits_progress_chunks() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_output_shaping(128, 0)
            .with_stream_progress_chunks(true),
    );

    let collector = ChunkCollector::new();
    let call_id = LogicalCallId::new(1);
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::new(call_id, Arc::clone(&collector) as Arc<dyn ProgressSink>),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };

    let output = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                1,
                json!({
                    "command": "i=1; while [ $i -le 80 ]; do printf 'row-%03d: streaming-and-spill-check-payload\\n' $i; i=$((i+1)); done",
                    "max_output_bytes": 512
                }),
            ),
            ctx,
        )
        .await
        .expect("streaming command succeeds");

    assert!(!output.is_error, "{}", output.details_json);
    assert_eq!(output.details_json["truncated"], true);
    assert_eq!(output.artifacts.len(), 1);

    let artifact = &output.artifacts[0];
    assert!(
        artifact.blob_ref.as_str().starts_with("local://")
            && Path::new(artifact.blob_ref.as_str())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("log")),
        "unexpected blob_ref: {}",
        artifact.blob_ref
    );
    assert_eq!(
        output.details_json["artifact_uri"].as_str(),
        Some(artifact.blob_ref.as_str())
    );

    let spill_path = Path::new(
        output.details_json["output_summary"]["artifact_path"]
            .as_str()
            .expect("artifact_path"),
    );
    let disk_bytes = fs::read(spill_path).expect("read spill artifact");
    assert_eq!(ContentDigest::sha256_of(&disk_bytes), artifact.digest);
    let disk_text = String::from_utf8(disk_bytes).expect("utf8 spill");
    assert!(disk_text.contains("row-001:"));
    assert!(disk_text.contains("row-040:"));
    assert!(disk_text.contains("row-080:"));

    // Inline view keeps head + elision marker + tail.
    let inline = output.details_json["output_summary"]["output"]
        .as_str()
        .expect("inline output");
    assert!(inline.contains("row-001:"));
    assert!(inline.contains("elided from middle"));
    assert!(inline.contains("row-080:"));

    // `proc://<id>/streams` snapshot metadata is populated.
    assert!(
        output.details_json["streams_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("proc://") && uri.ends_with("/streams"))
    );
    assert!(
        !collector.chunks().is_empty(),
        "must stream progress chunks"
    );
}

#[tokio::test]
async fn auto_background_promotes_long_command_and_wait_tool_awaits_completion() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_auto_background_after(Duration::from_millis(120)),
    );
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );

    let start = Instant::now();
    let promoted = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                10,
                json!({
                    "command": "echo started; sleep 0.45; echo finished",
                    "timeout_ms": 10_000
                }),
            ),
            make_ctx(10),
        )
        .await
        .expect("long command auto-backgrounds");

    assert!(
        start.elapsed() < Duration::from_secs(2),
        "auto-background must return quickly"
    );
    assert!(!promoted.is_error);
    assert_eq!(promoted.details_json["backgrounded"], true);
    let job_id = promoted.details_json["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();
    assert_eq!(
        promoted.details_json["streams_uri"].as_str(),
        Some(format!("proc://{job_id}/streams").as_str())
    );

    // WaitTool blocks until the background job finishes and returns its result.
    let waited = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                11,
                json!({
                    "job_ids": [job_id.clone()],
                    "wait_for": "completion",
                    "timeout_ms": 5_000
                }),
            ),
            make_ctx(11),
        )
        .await
        .expect("wait completes");

    assert!(!waited.is_error);
    assert_eq!(waited.details_json["timed_out"], false);
    let settled = waited.details_json["settled"]
        .as_array()
        .expect("settled array");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0]["job_id"], job_id);
    assert_eq!(settled[0]["status"]["state"], "exited");
    assert_eq!(settled[0]["status"]["code"], 0);
    let preview = settled[0]["output_preview"].as_str().expect("preview");
    assert!(preview.contains("started"), "preview={preview}");
    assert!(preview.contains("finished"), "preview={preview}");

    // `PipeStreams` (`proc://<id>/streams`) retains stdout lines for inspection.
    let streams = shell_tool
        .job_controller()
        .streams(&job_id)
        .expect("pipe streams retained");
    let listing = streams.format_listing();
    assert!(listing.contains(&format!("proc://{job_id}/streams/0")));
    let page = streams.read_lines(0, 1, 10).expect("stdout page");
    assert!(page.lines.iter().any(|line| line == "started"));
    assert!(page.lines.iter().any(|line| line == "finished"));
}

#[tokio::test]
async fn named_services_support_stdout_regex_and_tcp_port_readiness_probes() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    // Unsandboxed so loopback TCP probe works uniformly across kernels/platforms.
    let shell_tool =
        ShellTool::new(ShellToolConfig::new(workspace.path()).with_sandbox(ShellSandbox::Off));
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );

    // 1. Named service with stdout-regex readiness probe.
    let regex_svc = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                20,
                json!({
                    "command": "echo booting; sleep 0.05; echo 'SERVER READY port=8123'; sleep 30",
                    "name": "regex-svc",
                    "ready": {
                        "log": "SERVER READY port=\\d+",
                        "timeout_ms": 5_000
                    }
                }),
            ),
            make_ctx(20),
        )
        .await
        .expect("stdout regex service starts");
    assert!(!regex_svc.is_error, "{}", regex_svc.details_json);
    assert_eq!(regex_svc.details_json["service_name"], "regex-svc");
    assert_eq!(regex_svc.details_json["status"]["state"], "ready");
    assert_eq!(regex_svc.details_json["readiness"]["state"], "ready");

    // 2. Named service with TCP-port readiness probe against a live local listener.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    let tcp_svc = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                21,
                json!({
                    "command": "echo tcp-svc-running; sleep 30",
                    "name": "tcp-svc",
                    "ready": {
                        "host": "127.0.0.1",
                        "port": port,
                        "timeout_ms": 5_000
                    }
                }),
            ),
            make_ctx(21),
        )
        .await
        .expect("tcp port service starts");
    assert!(!tcp_svc.is_error, "{}", tcp_svc.details_json);
    assert_eq!(tcp_svc.details_json["status"]["state"], "ready");
    assert_eq!(tcp_svc.details_json["readiness"]["state"], "ready");
    drop(listener);

    // WaitTool immediately observes `ready` services when waiting for `ready`.
    let ready_check = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                22,
                json!({
                    "job_ids": ["regex-svc", "tcp-svc"],
                    "wait_for": "ready"
                }),
            ),
            make_ctx(22),
        )
        .await
        .expect("wait ready succeeds");
    assert_eq!(
        ready_check.details_json["ready"]
            .as_array()
            .expect("ready list")
            .len(),
        2
    );

    // Cancel both services cleanly and confirm WaitTool sees terminal Cancelled state.
    assert!(
        shell_tool
            .job_controller()
            .cancel_job("regex-svc")
            .expect("cancel regex")
    );
    assert!(
        shell_tool
            .job_controller()
            .cancel_job("tcp-svc")
            .expect("cancel tcp")
    );

    let stopped = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                23,
                json!({
                    "job_ids": ["regex-svc", "tcp-svc"],
                    "wait_for": "completion",
                    "timeout_ms": 5_000
                }),
            ),
            make_ctx(23),
        )
        .await
        .expect("wait completion succeeds");
    assert_eq!(stopped.details_json["timed_out"], false);
    assert_eq!(
        stopped.details_json["settled"]
            .as_array()
            .expect("settled")
            .len(),
        2
    );
}

#[tokio::test]
async fn wait_tool_enforces_prompt_cache_aware_bounds_and_server_mounts_both_tools() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_auto_background_after(Duration::from_millis(80)),
    );
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            timeout_mode: WaitTimeoutMode::Ladder,
            short_window: Duration::from_millis(90),
            top_min_window: Duration::from_millis(200),
            cache_margin: Duration::from_millis(50),
            top_max_window: Duration::from_millis(500),
            ..WaitToolConfig::default()
        },
    );

    // Start a job that runs longer than our test wait windows.
    let promoted = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                30,
                json!({ "command": "sleep 30", "timeout_ms": 30_000 }),
            ),
            make_ctx(30),
        )
        .await
        .expect("backgrounded");
    let job_id = promoted.details_json["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();

    // First idle wait uses `short_window` (90ms) and records `idle_streak == 1`.
    let first_wait = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                31,
                json!({
                    "job_ids": [job_id.clone()],
                    "wait_for": "completion",
                    "prompt_cache_ttl_ms": 350
                }),
            ),
            make_ctx(31),
        )
        .await
        .expect("first idle wait");
    assert_eq!(first_wait.details_json["timed_out"], true);
    assert_eq!(first_wait.details_json["window_ms"], 90);
    assert_eq!(first_wait.details_json["prompt_cache_top_ms"], 300);
    assert_eq!(first_wait.details_json["idle_streak"], 1);

    // Back-to-back idle wait escalates to `prompt_cache_top_ms` (350 - 50 = 300ms)!
    let second_wait = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                32,
                json!({
                    "job_ids": [job_id.clone()],
                    "wait_for": "completion",
                    "prompt_cache_ttl_ms": 350
                }),
            ),
            make_ctx(32),
        )
        .await
        .expect("second idle wait");
    assert_eq!(second_wait.details_json["timed_out"], true);
    assert_eq!(second_wait.details_json["window_ms"], 300);
    assert_eq!(second_wait.details_json["idle_streak"], 2);

    // Clean up background job and confirm `build_rpc_server_with_wait` constructs cleanly.
    assert!(
        shell_tool
            .job_controller()
            .cancel_job(&job_id)
            .expect("cancel job")
    );
    let _server = build_rpc_server_with_wait(
        ShellToolConfig::new(workspace.path()),
        WaitToolConfig::default(),
    );
}
