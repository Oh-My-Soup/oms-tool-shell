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
    BranchId, ContentBlock, ContentDigest, LogicalCallId, SessionId, ToolInvocation,
    ToolProgressUpdate, TurnId,
};
use oms_platform_user::canonicalize;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, FixedClock, ProgressReporter, ProgressSink,
    SdkError, Tool, ToolExecutionContext,
};
use oms_tool_shell::{
    JobControllerConfig, OutputRedactor, SHELL_TOOL_ID, ShellJobController, ShellSandbox,
    ShellTool, ShellToolConfig, WAIT_TOOL_ID, WaitTimeoutMode, WaitTool, WaitToolConfig,
    build_rpc_server_with_wait,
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

#[derive(Clone)]
struct StreamingTestRedactor {
    secret: Vec<u8>,
    pending: Vec<u8>,
}

impl StreamingTestRedactor {
    fn shared(secret: &[u8]) -> Arc<dyn OutputRedactor> {
        Arc::new(Self {
            secret: secret.to_vec(),
            pending: Vec::new(),
        })
    }

    fn drain_buffer(&mut self, final_flush: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < self.pending.len() {
            let rest = &self.pending[pos..];
            if rest.starts_with(&self.secret) {
                out.extend_from_slice(b"[REDACTED]");
                pos = pos.saturating_add(self.secret.len());
                continue;
            }
            if !final_flush && self.secret.len() > rest.len() && self.secret.starts_with(rest) {
                break;
            }
            out.push(self.pending[pos]);
            pos = pos.saturating_add(1);
        }
        self.pending.drain(..pos);
        out
    }
}

impl OutputRedactor for StreamingTestRedactor {
    fn new_stream(&self) -> Box<dyn OutputRedactor> {
        Box::new(Self {
            secret: self.secret.clone(),
            pending: Vec::new(),
        })
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.drain_buffer(false)
    }

    fn finish(mut self: Box<Self>) -> Vec<u8> {
        self.drain_buffer(true)
    }
}

fn sample_redactor() -> Arc<dyn OutputRedactor> {
    StreamingTestRedactor::shared(b"SECRET_KEY_999")
}

fn output_text(output: &oms_contracts::ToolOutput) -> &str {
    match output.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text.as_str(),
        other => panic!("expected text content block, got {other:?}"),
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
            .with_output_redactor(sample_redactor())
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
    assert_eq!(settled[0]["output_omitted"], false);
    assert!(settled[0].get("output_preview").is_none());
    assert!(settled[0].get("output_summary").is_none());
    let text = output_text(&waited);
    assert!(text.contains("started"), "text={text}");
    assert!(text.contains("finished"), "text={text}");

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
    let shell_tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_background_jobs(true),
    );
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

#[tokio::test]
async fn tcp_readiness_probe_refuses_non_loopback_ssrf_and_requires_network_capability() {
    let workspace = tempfile::tempdir().expect("workspace");
    let sandboxed_tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_automatic_approval(true)
            .with_background_jobs(true),
    );

    // 1. Non-loopback hostnames and IPs are refused fail-closed even when `network: true`.
    for bad_host in ["169.254.169.254", "10.0.0.1", "exfil.attacker.example"] {
        let args = json!({
            "command": "sleep 5",
            "name": "ssrf-svc",
            "network": true,
            "ready": { "host": bad_host, "port": 80, "timeout_ms": 200 }
        });
        let cap_err = sandboxed_tool
            .invocation_capabilities(&args)
            .expect_err("non-loopback host must be refused");
        assert!(
            matches!(cap_err, SdkError::CapabilityDenied(_)),
            "host={bad_host}, err={cap_err}"
        );
    }

    // 2. Even loopback TCP readiness probes are refused when `network: false` under the sandbox
    //    (preventing unconfined host-side loopback port scanning from a `network: false` call).
    let no_net_args = json!({
        "command": "sleep 5",
        "name": "scan-svc",
        "ready": { "host": "127.0.0.1", "port": 6379, "timeout_ms": 200 }
    });
    assert!(matches!(
        sandboxed_tool.invocation_capabilities(&no_net_args),
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        sandboxed_tool
            .execute(
                make_invocation(SHELL_TOOL_ID, 40, no_net_args),
                make_ctx(40)
            )
            .await,
        Err(SdkError::CapabilityDenied(_))
    ));

    // 3. When `network: true` is requested on a loopback probe, `invocation_capabilities`
    //    declares `allow_network: true` (and `execute` refuses execution without that grant!).
    #[cfg(unix)]
    {
        use oms_contracts::CapabilitySpec;
        let net_args = json!({
            "command": "sleep 5",
            "name": "loopback-svc",
            "network": true,
            "ready": { "host": "127.0.0.1", "port": 6379, "timeout_ms": 200 }
        });
        let caps = sandboxed_tool
            .invocation_capabilities(&net_args)
            .expect("loopback probe with network: true declares capabilities");
        assert!(caps.iter().any(|cap| matches!(
            cap,
            CapabilitySpec::ProcessSpawn {
                allow_network: true,
                ..
            }
        )));
        // Executing with default (no-network) grants is refused before spawn.
        let mut ungranted = make_invocation(SHELL_TOOL_ID, 41, net_args);
        ungranted.granted_capabilities = sandboxed_tool.descriptor().required_capabilities;
        assert!(matches!(
            sandboxed_tool.execute(ungranted, make_ctx(41)).await,
            Err(SdkError::CapabilityDenied(_))
        ));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_shell_tool_tears_down_active_named_service_without_arc_cycle() {
    use std::path::PathBuf;

    use oms_confinement::process_is_running;

    let workspace = tempfile::tempdir().expect("workspace");
    let pid_file = workspace.path().join("svc.pid");
    let tmpdir_file = workspace.path().join("svc.tmpdir");
    let cfg = shell_config(workspace.path()).with_background_jobs(true);
    let is_sandboxed = cfg.sandbox == ShellSandbox::Workspace;
    let shell_tool = ShellTool::new(cfg);

    // Start a named service with NO `timeout_ms` (`max_lifetime: None`).
    let cmd = format!(
        "echo $$ > '{}'; printf '%s\\n' \"$TMPDIR\" > '{}'; echo READY; exec sleep 300",
        pid_file.display(),
        tmpdir_file.display()
    );
    let started = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                50,
                json!({
                    "command": cmd,
                    "name": "long-lived-svc",
                    "ready": { "log": "READY", "timeout_ms": 5_000 }
                }),
            ),
            make_ctx(50),
        )
        .await
        .expect("named service starts");
    assert!(!started.is_error, "{}", started.details_json);

    let child_pid: u32 = fs::read_to_string(&pid_file)
        .expect("read pid")
        .trim()
        .parse()
        .expect("parse pid");
    assert!(
        process_is_running(child_pid),
        "service child {child_pid} must be alive before drop"
    );

    // Background supervisor task MUST NOT hold a strong `Arc<ShellJobController>`!
    assert_eq!(
        Arc::strong_count(shell_tool.job_controller()),
        1,
        "detached service task must hold Weak<ShellJobController>, not strong Arc"
    );

    let sandbox_tmpdir = if is_sandboxed {
        let raw = fs::read_to_string(&tmpdir_file).expect("read tmpdir");
        let path = PathBuf::from(raw.trim());
        assert!(
            path.exists(),
            "sandbox private_dir should exist while alive"
        );
        Some(path)
    } else {
        None
    };

    // Drop `ShellTool` without calling `cancel_job` -> `ShellJobController::drop` MUST run and
    // terminate the OS child process and remove the sandbox `TempDir`!
    drop(shell_tool);

    let deadline = Instant::now() + Duration::from_secs(5);
    while process_is_running(child_pid) {
        assert!(
            Instant::now() < deadline,
            "named service child {child_pid} leaked after ShellTool drop"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    if let Some(private_dir) = sandbox_tmpdir {
        let dir_deadline = Instant::now() + Duration::from_secs(5);
        while private_dir.exists() {
            assert!(
                Instant::now() < dir_deadline,
                "sandbox TempDir `{}` leaked after ShellTool drop",
                private_dir.display()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test]
async fn named_services_isolate_same_name_across_sessions_and_branches() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(shell_config(workspace.path()).with_background_jobs(true));
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );

    let session_a = SessionId::new(101);
    let session_b = SessionId::new(202);
    let branch_1 = BranchId::new(1);
    let branch_2 = BranchId::new(2);

    let make_scoped =
        |tool_id: &str, call_id: u64, session_id: SessionId, branch_id: BranchId, args| {
            ToolInvocation {
                logical_call_id: LogicalCallId::new(call_id),
                tool_id: tool_id.to_owned(),
                arguments_json: args,
                session_id,
                branch_id,
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities: Vec::new(),
            }
        };

    // Start `"api"` simultaneously in Session A / Branch 1, Session B / Branch 1, and Session A / Branch 2.
    for (call_id, sess, br, tag) in [
        (60, session_a, branch_1, "A1"),
        (61, session_b, branch_1, "B1"),
        (62, session_a, branch_2, "A2"),
    ] {
        let started = shell_tool
            .execute(
                make_scoped(
                    SHELL_TOOL_ID,
                    call_id,
                    sess,
                    br,
                    json!({
                        "command": format!("echo READY-{tag}; sleep 30"),
                        "name": "api",
                        "ready": { "log": format!("READY-{tag}"), "timeout_ms": 5_000 }
                    }),
                ),
                make_ctx(call_id),
            )
            .await
            .expect("scoped named service starts without cross-session collision");
        assert!(!started.is_error, "{}", started.details_json);
    }

    // WaitTool resolves each `(SessionId, BranchId)`'s own `"api"` without cross-talk!
    let first_session_wait = wait_tool
        .execute(
            make_scoped(
                WAIT_TOOL_ID,
                63,
                session_a,
                branch_1,
                json!({ "job_ids": ["api"], "wait_for": "ready" }),
            ),
            make_ctx(63),
        )
        .await
        .expect("wait A1");
    assert!(
        output_text(&first_session_wait).contains("READY-A1"),
        "text={}",
        output_text(&first_session_wait)
    );

    let second_session_wait = wait_tool
        .execute(
            make_scoped(
                WAIT_TOOL_ID,
                64,
                session_b,
                branch_1,
                json!({ "job_ids": ["api"], "wait_for": "ready" }),
            ),
            make_ctx(64),
        )
        .await
        .expect("wait B1");
    assert!(
        output_text(&second_session_wait).contains("READY-B1"),
        "text={}",
        output_text(&second_session_wait)
    );

    // Cancelling Session A / Branch 1's `"api"` leaves Session B's `"api"` running and intact;
    // starting a completed `"api"` in Session B does not overwrite Session A's completed record.
    assert!(
        shell_tool
            .job_controller()
            .cancel_job_for(session_a, branch_1, "api")
            .expect("cancel A1")
    );
    let wait_a1_done = wait_tool
        .execute(
            make_scoped(
                WAIT_TOOL_ID,
                65,
                session_a,
                branch_1,
                json!({ "job_ids": ["api"], "wait_for": "completion", "timeout_ms": 5_000 }),
            ),
            make_ctx(65),
        )
        .await
        .expect("A1 completion");
    assert_eq!(
        wait_a1_done.details_json["settled"][0]["status"]["state"],
        "cancelled"
    );

    // Session B / Branch 1 and Session A / Branch 2 are STILL active!
    assert!(
        shell_tool
            .job_controller()
            .get_job_for(session_b, branch_1, "api")
            .expect("B1 exists")
            .status
            .is_active()
    );
    assert!(
        shell_tool
            .job_controller()
            .get_job_for(session_a, branch_2, "api")
            .expect("A2 exists")
            .status
            .is_active()
    );

    // Clean up remaining services.
    let _ = shell_tool.job_controller().terminate_session(session_a);
    let _ = shell_tool.job_controller().terminate_session(session_b);
}

#[tokio::test]
async fn sandboxed_persistent_session_preserves_state_in_streaming_mode() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let sub = workspace.path().join("sub/deep");
    fs::create_dir_all(&sub).expect("create subdir");

    // Enable streaming pipeline (`scratch_dir` + `output_head_bytes` + `stream_progress_chunks`)
    // together with `persistent_session: true` under `ShellSandbox::Workspace` (on Unix).
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_background_jobs(true)
            .with_scratch_dir(scratch.path())
            .with_output_redactor(sample_redactor())
            .with_output_shaping(256, 0)
            .with_stream_progress_chunks(true),
    );
    let session = SessionId::initial();
    let branch = BranchId::initial();

    let step_one = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                70,
                json!({
                    "command": "cd sub/deep && export STREAM_VAR='kept-in-sandbox' && alias s_hi='echo stream-alias' && s_fn() { echo \"stream-fn:$1\"; }"
                }),
            ),
            make_ctx(70),
        )
        .await
        .expect("streaming setup succeeds");
    assert!(!step_one.is_error, "{}", step_one.details_json);
    assert_eq!(step_one.details_json["session_state"]["cwd_changed"], true);

    let step_two = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                71,
                json!({
                    "command": "echo \"V=$STREAM_VAR\" && s_hi && s_fn ok"
                }),
            ),
            make_ctx(71),
        )
        .await
        .expect("streaming verify succeeds");
    assert!(!step_two.is_error, "{}", step_two.details_json);
    let stdout = step_two.details_json["stdout"].as_str().expect("stdout");
    assert!(stdout.contains("V=kept-in-sandbox"), "stdout={stdout}");
    assert!(stdout.contains("stream-alias"), "stdout={stdout}");
    assert!(stdout.contains("stream-fn:ok"), "stdout={stdout}");

    let stored = tool
        .session_store()
        .get(tool.default_session_key(session, branch))
        .expect("session persisted");
    assert_eq!(
        stored.cwd(),
        canonicalize(&sub).expect("canon sub").as_path()
    );

    // Starting a named service while `persistent_session: true` must NOT wrap the service with
    // state capture or clobber session state.
    let svc = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                72,
                json!({
                    "command": "echo SVC_UP; sleep 10",
                    "name": "session-svc",
                    "ready": { "log": "SVC_UP", "timeout_ms": 5_000 }
                }),
            ),
            make_ctx(72),
        )
        .await
        .expect("named service starts cleanly under persistent session");
    assert!(!svc.is_error, "{}", svc.details_json);
    assert!(
        tool.job_controller()
            .cancel_job("session-svc")
            .expect("cancel session-svc")
    );
}

#[tokio::test]
async fn wait_without_job_ids_blocks_for_running_build_when_service_is_ready_and_reports_once() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_background_jobs(true)
            .with_auto_background_after(Duration::from_millis(80)),
    );
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );

    // 1. Start a ready dev server (`status == Ready`).
    let svc = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                80,
                json!({
                    "command": "echo DEV_READY; sleep 30",
                    "name": "dev-srv",
                    "ready": { "log": "DEV_READY", "timeout_ms": 5_000 }
                }),
            ),
            make_ctx(80),
        )
        .await
        .expect("dev server starts ready");
    assert!(!svc.is_error, "{}", svc.details_json);

    // 2. Start a slower build job that auto-backgrounds after 80ms and finishes ~450ms later.
    let build = shell_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                81,
                json!({
                    "command": "echo building; sleep 0.45; echo BUILD_OK",
                    "timeout_ms": 10_000
                }),
            ),
            make_ctx(81),
        )
        .await
        .expect("build auto-backgrounds");
    assert_eq!(build.details_json["backgrounded"], true);
    let build_id = build.details_json["job_id"]
        .as_str()
        .expect("build job_id")
        .to_owned();

    // 3. `wait` WITHOUT `job_ids` must BLOCK for the build to complete instead of immediately
    //    returning because `dev-srv` is already `Ready`!
    let wait_start = Instant::now();
    let waited = wait_tool
        .execute(
            make_invocation(WAIT_TOOL_ID, 82, json!({ "timeout_ms": 5_000 })),
            make_ctx(82),
        )
        .await
        .expect("wait succeeds");
    assert!(
        wait_start.elapsed() >= Duration::from_millis(200),
        "wait without job_ids must wait for the running build instead of spinning on ready dev-srv"
    );
    assert_eq!(waited.details_json["timed_out"], false);
    let settled = waited.details_json["settled"].as_array().expect("settled");
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0]["job_id"], build_id);

    // 4. Subsequent `wait` WITHOUT `job_ids` must NOT repeat the already-reported build output.
    let second = wait_tool
        .execute(
            make_invocation(WAIT_TOOL_ID, 83, json!({ "timeout_ms": 500 })),
            make_ctx(83),
        )
        .await
        .expect("second wait succeeds");
    assert_eq!(
        second.details_json["settled"]
            .as_array()
            .expect("settled")
            .len(),
        0
    );
    assert!(
        second.details_json["already_reported_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // 5. `wait` supports `action: "read_output"` and `action: "cancel"` directly!
    let read_out = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                84,
                json!({
                    "action": "read_output",
                    "job_ids": [build_id],
                    "stream": "stdout",
                    "from_line": 1,
                    "max_lines": 50
                }),
            ),
            make_ctx(84),
        )
        .await
        .expect("read_output succeeds");
    let lines = read_out.details_json["page"]["lines"]
        .as_array()
        .expect("lines");
    assert!(lines.iter().any(|line| line == "BUILD_OK"), "{lines:?}");

    let cancelled = wait_tool
        .execute(
            make_invocation(
                WAIT_TOOL_ID,
                85,
                json!({
                    "action": "cancel",
                    "job_ids": ["dev-srv"]
                }),
            ),
            make_ctx(85),
        )
        .await
        .expect("cancel succeeds");
    assert_eq!(cancelled.details_json["cancelled_count"], 1);
}

#[tokio::test]
async fn shell_schema_and_execution_gate_background_jobs_behind_host_config() {
    let workspace = tempfile::tempdir().expect("workspace");
    let default_tool = ShellTool::new(ShellToolConfig::new(workspace.path()));
    let default_desc = default_tool.descriptor();
    let default_props = default_desc.input_schema_json["properties"]
        .as_object()
        .expect("properties");
    assert!(!default_props.contains_key("name"));
    assert!(!default_props.contains_key("ready"));
    assert!(!default_props.contains_key("auto_background_ms"));
    assert!(
        default_desc
            .description
            .contains("All processes end with the call")
            || default_desc.description.contains("sandbox")
    );

    let err = default_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                90,
                json!({ "command": "echo hi", "name": "bg-svc" }),
            ),
            make_ctx(90),
        )
        .await
        .expect_err("background jobs must be rejected when disabled");
    assert!(matches!(err, SdkError::InvalidArgument(_)));

    let enabled_tool =
        ShellTool::new(ShellToolConfig::new(workspace.path()).with_background_jobs(true));
    let enabled_desc = enabled_tool.descriptor();
    let enabled_props = enabled_desc.input_schema_json["properties"]
        .as_object()
        .expect("properties");
    assert!(enabled_props.contains_key("name"));
    assert!(enabled_props.contains_key("ready"));
    assert!(enabled_props.contains_key("auto_background_ms"));
    assert!(enabled_desc.description.contains("wait"));
}

#[tokio::test]
async fn spill_files_require_redactor_redact_secrets_and_never_overwrite_existing_artifacts() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let noisy_cmd = "i=1; while [ $i -le 60 ]; do printf 'row-%03d SECRET_KEY_999 padding-text\\n' $i; i=$((i+1)); done";

    // 1. Without `output_redactor`, spilling fails closed and writes NO file to `scratch_dir`.
    let unredacted_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_output_shaping(64, 0),
    );
    let no_spill = unredacted_tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                95,
                json!({ "command": noisy_cmd, "max_output_bytes": 256 }),
            ),
            make_ctx(95),
        )
        .await
        .expect("executes cleanly without spilling");
    assert_eq!(no_spill.artifacts.len(), 0);
    assert_eq!(
        fs::read_dir(scratch.path()).expect("read scratch").count(),
        0
    );

    // 2. With `output_redactor`, two independent `ShellTool` instances sharing `scratch_dir`
    //    (both starting job sequence at 1) produce distinct redacted files without overwriting.
    let tool_a = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_output_redactor(sample_redactor())
            .with_output_shaping(64, 0),
    );
    let tool_b = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_output_redactor(sample_redactor())
            .with_output_shaping(64, 0),
    );

    let out_a = tool_a
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                96,
                json!({ "command": noisy_cmd, "max_output_bytes": 256 }),
            ),
            make_ctx(96),
        )
        .await
        .expect("run a");
    let out_b = tool_b
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                97,
                json!({ "command": noisy_cmd, "max_output_bytes": 256 }),
            ),
            make_ctx(97),
        )
        .await
        .expect("run b");

    let path_a = out_a.details_json["output_summary"]["artifact_path"]
        .as_str()
        .expect("path a");
    let path_b = out_b.details_json["output_summary"]["artifact_path"]
        .as_str()
        .expect("path b");
    assert_ne!(
        path_a, path_b,
        "separate tools must not overwrite job-1.log"
    );
    let bytes_a = fs::read(path_a).expect("read spill a");
    assert_eq!(
        ContentDigest::sha256_of(&bytes_a),
        out_a.artifacts[0].digest
    );
    let text_a = String::from_utf8(bytes_a).expect("utf8");
    assert!(
        !text_a.contains("SECRET_KEY_999"),
        "secret leaked: {text_a}"
    );
    assert!(
        text_a.contains("[REDACTED]"),
        "redacted marker missing: {text_a}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn noisy_background_grandchild_does_not_starve_foreground_shell_exit_detection() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    // Unsandboxed streaming pipeline so background grandchild keeps stdout open and spams continuously.
    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_output_shaping(128, 0)
            .with_stream_progress_chunks(true),
    );
    let started = Instant::now();
    let output = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                100,
                json!({
                    "command": "(i=0; while [ $i -lt 5000 ]; do printf 'spam-%d\\n' $i; i=$((i+1)); done) & echo done; exit 0",
                    "timeout_ms": 5_000
                }),
            ),
            make_ctx(100),
        )
        .await
        .expect("noisy grandchild must not starve shell exit detection");
    assert_eq!(output.details_json["timed_out"], false);
    assert_eq!(output.details_json["exit_code"], 0);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "must exit promptly instead of hitting timeout"
    );
}

#[tokio::test]
async fn job_controller_uses_injected_fixed_clock_for_job_timestamps() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let fixed_ms = 1_765_432_100_000_u64;
    let controller = Arc::new(ShellJobController::with_clock(
        JobControllerConfig::default(),
        Arc::new(FixedClock::new(fixed_ms)),
    ));
    let tool = ShellTool::with_job_controller(
        shell_config(workspace.path())
            .with_background_jobs(true)
            .with_auto_background_after(Duration::from_millis(60)),
        Arc::clone(&controller),
    );
    let promoted = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                110,
                json!({ "command": "sleep 0.25; echo clock-ok", "timeout_ms": 5_000 }),
            ),
            make_ctx(110),
        )
        .await
        .expect("promoted");
    let job_id = promoted.details_json["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();
    let snap = controller.get_job(&job_id).expect("snapshot");
    assert_eq!(snap.started_at_ms, fixed_ms);
    drop(controller.cancel_job(&job_id));
}

#[tokio::test]
async fn wait_with_explicit_job_id_does_not_hide_earlier_finished_sibling_job() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_background_jobs(true)
            .with_auto_background_after(Duration::from_millis(60)),
    );
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );
    let session = SessionId::new(901);
    let branch = BranchId::new(1);
    let make_inv = |tool_id: &str, call_id: u64, args| ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: session,
        branch_id: branch,
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };

    // 1. Start a lint job that fails quickly (~250ms) and a build job that finishes later (~900ms).
    let lint = shell_tool
        .execute(
            make_inv(
                SHELL_TOOL_ID,
                201,
                json!({
                    "command": "sleep 0.25; echo LINT_FAILED; exit 7",
                    "timeout_ms": 15_000
                }),
            ),
            make_ctx(201),
        )
        .await
        .expect("lint promoted");
    let lint_id = lint.details_json["job_id"]
        .as_str()
        .expect("lint job_id")
        .to_owned();

    let build = shell_tool
        .execute(
            make_inv(
                SHELL_TOOL_ID,
                202,
                json!({
                    "command": "sleep 0.9; echo BUILD_PASSED",
                    "timeout_ms": 15_000
                }),
            ),
            make_ctx(202),
        )
        .await
        .expect("build promoted");
    let build_id = build.details_json["job_id"]
        .as_str()
        .expect("build job_id")
        .to_owned();

    // Ensure lint finishes before waiting on build so lint's event sequence strictly precedes
    // build's event sequence on every platform/scheduler.
    let lint_deadline = Instant::now() + Duration::from_secs(10);
    while !shell_tool
        .job_controller()
        .get_job_for(session, branch, &lint_id)
        .is_some_and(|snap| snap.status.is_terminal())
    {
        assert!(Instant::now() < lint_deadline, "lint job did not finish");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 2. Wait explicitly for the slower build job first (after lint has already exited).
    let build_wait = wait_tool
        .execute(
            make_inv(
                WAIT_TOOL_ID,
                203,
                json!({
                    "job_ids": [build_id.clone()],
                    "wait_for": "completion",
                    "timeout_ms": 5_000
                }),
            ),
            make_ctx(203),
        )
        .await
        .expect("wait build succeeds");
    assert_eq!(
        build_wait.details_json["settled"]
            .as_array()
            .expect("s")
            .len(),
        1
    );
    assert_eq!(build_wait.details_json["settled"][0]["job_id"], build_id);
    assert!(output_text(&build_wait).contains("BUILD_PASSED"));

    // 3. Calling `wait` WITHOUT `job_ids` MUST still return the earlier-failed lint job!
    let lint_wait = wait_tool
        .execute(
            make_inv(WAIT_TOOL_ID, 204, json!({ "timeout_ms": 5_000 })),
            make_ctx(204),
        )
        .await
        .expect("wait without job_ids returns unreported lint failure");
    let lint_settled = lint_wait.details_json["settled"]
        .as_array()
        .expect("settled");
    assert_eq!(lint_settled.len(), 1, "settled={lint_settled:?}");
    assert_eq!(lint_settled[0]["job_id"], lint_id);
    assert_eq!(lint_settled[0]["status"]["state"], "exited");
    assert_eq!(lint_settled[0]["status"]["code"], 7);
    assert!(output_text(&lint_wait).contains("LINT_FAILED"));
    assert_eq!(lint_wait.details_json["already_reported_count"], 1);

    // 4. Only AFTER both jobs have been returned does `wait` report all 2 already reported.
    let done_wait = wait_tool
        .execute(
            make_inv(WAIT_TOOL_ID, 205, json!({ "timeout_ms": 500 })),
            make_ctx(205),
        )
        .await
        .expect("third wait succeeds");
    assert_eq!(
        done_wait.details_json["settled"]
            .as_array()
            .expect("s")
            .len(),
        0
    );
    assert_eq!(done_wait.details_json["already_reported_count"], 2);
    assert!(
        output_text(&done_wait)
            .contains("All 2 tracked background job(s)/service(s) have already been reported."),
        "text={}",
        output_text(&done_wait)
    );
}

#[tokio::test]
async fn wait_response_bounds_combined_output_below_rpc_frame_limit_and_omits_overflow_for_read_output()
 {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_background_jobs(true)
            .with_auto_background_after(Duration::from_millis(50)),
    );
    let wait_tool = WaitTool::with_config(
        Arc::clone(shell_tool.job_controller()),
        WaitToolConfig {
            settle_window: Duration::from_millis(50),
            ..WaitToolConfig::default()
        },
    );
    let session = SessionId::new(902);
    let branch = BranchId::new(1);
    let make_inv = |tool_id: &str, call_id: u64, args| ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: session,
        branch_id: branch,
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    };

    // Spawn 6 background jobs, each emitting ~64 KiB of output after promotion.
    let mut job_ids = Vec::new();
    for idx in 0..6u64 {
        let cmd = format!(
            "sleep 0.15; j=1; while [ $j -le 1024 ]; do printf 'job{idx}-line-%04d: 0123456789abcdef0123456789abcdef0123456789\\n' $j; j=$((j+1)); done"
        );
        let promoted = shell_tool
            .execute(
                make_inv(
                    SHELL_TOOL_ID,
                    300 + idx,
                    json!({ "command": cmd, "timeout_ms": 15_000, "max_output_bytes": 65_536 }),
                ),
                make_ctx(300 + idx),
            )
            .await
            .expect("promoted");
        let job_id = promoted.details_json["job_id"]
            .as_str()
            .expect("job_id")
            .to_owned();
        job_ids.push(job_id);
    }

    // Wait until all 6 jobs have finished before calling a single `wait` for all of them.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let all_done = job_ids.iter().all(|id| {
            shell_tool
                .job_controller()
                .get_job_for(session, branch, id)
                .is_some_and(|snap| snap.status.is_terminal())
        });
        if all_done {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 6 jobs to exit"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let waited = wait_tool
        .execute(
            make_inv(WAIT_TOOL_ID, 320, json!({ "timeout_ms": 5_000 })),
            make_ctx(320),
        )
        .await
        .expect("wait for 6 noisy jobs succeeds");

    let settled = waited.details_json["settled"].as_array().expect("settled");
    assert_eq!(settled.len(), 6, "all 6 jobs must be listed");
    for entry in settled {
        assert!(
            entry.get("output_preview").is_none(),
            "details_json must not duplicate output_preview"
        );
        assert!(
            entry.get("output_summary").is_none(),
            "details_json must not duplicate output_summary"
        );
    }

    // Serialized payload must stay well below `oms_wire`'s 1 MiB default frame cap.
    let max_frame_bytes = oms_wire::WireLimits::default().max_frame_bytes as usize;
    let serialized_bytes = serde_json::to_vec(&waited)
        .expect("serialize wait output")
        .len();
    assert!(
        serialized_bytes < max_frame_bytes / 2,
        "wait response ({serialized_bytes} B) must stay well below RPC max_frame_bytes ({max_frame_bytes} B)"
    );

    // At least one job had its output omitted with instructions to use `read_output`, and
    // calling `read_output` on that omitted job retrieves its lines cleanly.
    let omitted_id = settled
        .iter()
        .find(|entry| entry["output_omitted"] == true)
        .and_then(|entry| entry["job_id"].as_str())
        .expect("expected at least one job with output_omitted == true")
        .to_owned();
    assert!(
        output_text(&waited).contains("read_output"),
        "wait text must point caller to read_output"
    );

    let read_out = wait_tool
        .execute(
            make_inv(
                WAIT_TOOL_ID,
                321,
                json!({
                    "action": "read_output",
                    "job_ids": [omitted_id],
                    "stream": "stdout",
                    "max_lines": 5
                }),
            ),
            make_ctx(321),
        )
        .await
        .expect("read_output succeeds for omitted job");
    let lines = read_out.details_json["page"]["lines"]
        .as_array()
        .expect("lines");
    assert!(!lines.is_empty(), "read_output must return captured lines");
}

#[tokio::test]
async fn interleaved_stdout_and_stderr_spill_redacts_split_secret_before_combining() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let secret = b"ghp_Zq81LmN0pQrStUvWxYz4567AbCDEF890";
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_scratch_dir(scratch.path())
            .with_output_redactor(StreamingTestRedactor::shared(secret))
            .with_output_shaping(64, 0)
            .with_stream_progress_chunks(true),
    );

    let collector = ChunkCollector::new();
    let call_id = LogicalCallId::new(330);
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused")),
        progress: ProgressReporter::new(call_id, Arc::clone(&collector) as Arc<dyn ProgressSink>),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };

    // Emit the first half of the secret on stdout, sleep briefly while emitting a warning on
    // stderr so the async readers deliver interleaved Stdout -> Stderr -> Stdout chunks, then
    // emit the second half on stdout plus enough lines to trigger spill-to-disk.
    let cmd = "i=1; while [ $i -le 12 ]; do printf 'pad-%02d: forcing spill file creation cleanly\\n' $i; i=$((i+1)); done; \
               printf 'request 197 authorization=ghp_Zq81LmN0pQrStUvWxYz4567AbC'; \
               sleep 0.05; \
               printf 'WARN slow request 195\\n' >&2; \
               sleep 0.05; \
               printf 'DEF890\\n'";

    let output = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                330,
                json!({
                    "command": cmd,
                    "max_output_bytes": 256
                }),
            ),
            ctx,
        )
        .await
        .expect("interleaved stdout/stderr command succeeds");

    assert!(!output.is_error, "{}", output.details_json);
    assert_eq!(output.artifacts.len(), 1);

    let spill_path = Path::new(
        output.details_json["output_summary"]["artifact_path"]
            .as_str()
            .expect("artifact_path"),
    );
    let disk_text = fs::read_to_string(spill_path).expect("read spill file");
    let inline = output.details_json["output_summary"]["output"]
        .as_str()
        .expect("inline output");
    let stdout = output.details_json["stdout"].as_str().expect("stdout");
    let stderr = output.details_json["stderr"].as_str().expect("stderr");
    let progress_text: String = collector
        .chunks()
        .into_iter()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect();

    for (label, text) in [
        ("spill_file", disk_text.as_str()),
        ("inline_output", inline),
        ("stdout", stdout),
        ("stderr", stderr),
        ("progress", progress_text.as_str()),
    ] {
        assert!(
            !text.contains("ghp_Zq81") && !text.contains("4567AbC") && !text.contains("DEF890"),
            "{label} leaked secret fragment: {text}"
        );
    }
    assert!(
        disk_text.contains("[REDACTED]") && disk_text.contains("WARN slow request 195"),
        "spill_file={disk_text}"
    );
    assert!(
        stdout.contains("request 197 authorization=[REDACTED]"),
        "stdout={stdout}"
    );
}

/// What `output` takes up in an RPC frame, which holds the details as JSON.
fn frame_bytes(output: &oms_contracts::ToolOutput) -> usize {
    let details = serde_json::to_vec(&output.details_json).expect("serialize details");
    output_text(output).len() + details.len()
}

const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[tokio::test]
async fn results_with_the_largest_output_fit_into_an_rpc_frame() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let classic = ShellTool::new(shell_config(workspace.path()));
    let streaming = ShellTool::new(shell_config(workspace.path()).with_output_shaping(1024, 0));

    // A quote takes two bytes in JSON, and a byte that is not UTF-8 takes three as text.
    for (tool, filler) in [
        (&classic, "\""),
        (&classic, "\\377"),
        (&streaming, "\""),
        (&streaming, "\\377"),
    ] {
        let command = format!("head -c 600000 /dev/zero | tr '\\0' '{filler}'");
        let output = tool
            .execute(
                make_invocation(
                    SHELL_TOOL_ID,
                    400,
                    json!({ "command": command, "max_output_bytes": 524_288 }),
                ),
                make_ctx(400),
            )
            .await
            .expect("command runs");

        assert!(output_text(&output).len() > 500_000, "the text stays whole");
        let size = frame_bytes(&output);
        assert!(size < MAX_FRAME_BYTES, "filler={filler}: {size} bytes");
        assert_eq!(output.details_json["truncated"], true);
        assert_eq!(output.details_json["details_shortened"], true);
    }
}

#[tokio::test]
async fn read_output_pages_stay_below_the_rpc_frame_limit() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path())
            .with_job_controller_config(JobControllerConfig {
                stream_ring_bytes: 4 * 1024 * 1024,
                ..JobControllerConfig::default()
            })
            .with_auto_background_after(Duration::from_millis(50)),
    );
    let wait_tool = WaitTool::new(Arc::clone(shell_tool.job_controller()));
    let command = "sleep 0.3; head -c 2000000 /dev/zero | tr '\\0' '\"' | fold -w 4000";
    let promoted = shell_tool
        .execute(
            make_invocation(SHELL_TOOL_ID, 410, json!({ "command": command })),
            make_ctx(410),
        )
        .await
        .expect("promoted");
    let job_id = promoted.details_json["job_id"].as_str().expect("job_id");
    let call = async |args: serde_json::Value| {
        wait_tool
            .execute(make_invocation(WAIT_TOOL_ID, 411, args), make_ctx(411))
            .await
            .expect("wait call")
    };
    call(json!({ "job_ids": [job_id], "timeout_ms": 20_000 })).await;

    let read = json!({ "action": "read_output", "job_ids": [job_id], "max_lines": 1000 });
    let tail = call(read.clone()).await;
    let mut from_start = read;
    from_start["from_line"] = json!(1);
    let first = call(from_start.clone()).await;
    let line_count = |output: &oms_contracts::ToolOutput| {
        output.details_json["page"]["lines"]
            .as_array()
            .expect("lines")
            .len() as u64
    };
    for output in [&tail, &first] {
        assert!(line_count(output) > 0);
        assert!(frame_bytes(output) < MAX_FRAME_BYTES / 2);
        assert_eq!(output.details_json["page_cut"], true);
    }
    let page = &tail.details_json["page"];
    assert_eq!(
        page["from_line"].as_u64().expect("from_line") + line_count(&tail) - 1,
        page["total_lines"].as_u64().expect("total_lines"),
        "without `from_line`, the last lines are shown"
    );

    from_start["from_line"] = json!(line_count(&first) + 1);
    let second = call(from_start).await;
    assert_eq!(
        second.details_json["page"]["from_line"],
        json!(line_count(&first) + 1)
    );
    assert!(line_count(&second) > 0);
}

#[tokio::test]
async fn a_wait_ends_when_another_one_reported_the_last_job() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let shell_tool = ShellTool::new(
        shell_config(workspace.path()).with_auto_background_after(Duration::from_millis(50)),
    );
    let wait_tool = WaitTool::new(Arc::clone(shell_tool.job_controller()));
    shell_tool
        .execute(
            make_invocation(SHELL_TOOL_ID, 420, json!({ "command": "sleep 0.5" })),
            make_ctx(420),
        )
        .await
        .expect("promoted");

    let started = Instant::now();
    let wait = |call_id: u64| {
        wait_tool.execute(
            make_invocation(WAIT_TOOL_ID, call_id, json!({ "timeout_ms": 20_000 })),
            make_ctx(call_id),
        )
    };
    let (first, second) = tokio::join!(wait(421), wait(422));
    assert!(started.elapsed() < Duration::from_secs(10));
    for output in [first, second] {
        let output = output.expect("wait succeeds");
        assert_eq!(output.details_json["timed_out"], false);
    }
}

#[tokio::test]
async fn dropping_the_controller_completes_the_spill_file_of_a_service() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let scratch = tempfile::tempdir().expect("scratch");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_background_jobs(true)
            .with_scratch_dir(scratch.path())
            .with_output_redactor(sample_redactor()),
    );
    // The redactor holds back the end, because it could be the start of a secret.
    let command = "printf '%0300d\\n' 0; printf 'last SECRET_KEY'; echo up >&2; sleep 30";
    tool.execute(
        make_invocation(
            SHELL_TOOL_ID,
            430,
            json!({
                "command": command,
                "name": "spilling",
                "ready": { "log": "up" },
                "max_output_bytes": 64
            }),
        ),
        make_ctx(430),
    )
    .await
    .expect("service starts");
    drop(tool);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let spilled: String = fs::read_dir(scratch.path())
            .expect("read scratch")
            .map(|entry| fs::read_to_string(entry.expect("entry").path()).expect("read spill"))
            .collect();
        if spilled.contains("SECRET_KEY") {
            return;
        }
        assert!(Instant::now() < deadline, "incomplete spill: {spilled}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_background_process_that_never_stops_writing_does_not_hold_up_the_result() {
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(
        ShellToolConfig::new(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_output_shaping(128, 0)
            // Redaction makes reading slower than writing, so the output never runs dry.
            .with_output_redactor(sample_redactor()),
    );
    let call = tool.execute(
        make_invocation(
            SHELL_TOOL_ID,
            440,
            json!({ "command": "yes & exit 0", "timeout_ms": 5_000 }),
        ),
        make_ctx(440),
    );
    let output = tokio::time::timeout(Duration::from_secs(20), call)
        .await
        .expect("the call must end although the output never does")
        .expect("command runs");
    assert_eq!(output.details_json["exit_code"], 0);
    assert_eq!(output.details_json["output_incomplete"], true);
}

#[tokio::test]
async fn a_secret_that_terminal_sequences_interrupt_is_redacted() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_output_shaping(1024, 0)
            .with_output_redactor(sample_redactor()),
    );
    // As `grep --color KEY` prints it.
    let command = "printf 'token=SECRET_\\033[1mKEY\\033[0m_999\\n'";
    let output = tool
        .execute(
            make_invocation(SHELL_TOOL_ID, 450, json!({ "command": command })),
            make_ctx(450),
        )
        .await
        .expect("command runs");
    assert_eq!(output_text(&output), "token=[REDACTED]\n");
    assert_eq!(output.details_json["stdout"], "token=[REDACTED]\n");
}

#[tokio::test]
async fn commands_go_on_in_the_background_only_if_the_host_enabled_it() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let threshold = Duration::from_millis(50);
    let controller = JobControllerConfig {
        default_auto_background_after: Some(threshold),
        ..JobControllerConfig::default()
    };
    let config = || shell_config(workspace.path());
    for (call_id, config, is_background) in [
        (
            460,
            config()
                .with_auto_background_after(threshold)
                .with_background_jobs(false),
            false,
        ),
        (
            461,
            config()
                .with_job_controller_config(controller.clone())
                .with_output_shaping(128, 0),
            false,
        ),
        (
            462,
            config()
                .with_job_controller_config(controller.clone())
                .with_background_jobs(true),
            true,
        ),
    ] {
        let output = ShellTool::new(config)
            .execute(
                make_invocation(SHELL_TOOL_ID, call_id, json!({ "command": "sleep 0.5" })),
                make_ctx(call_id),
            )
            .await
            .expect("command runs");
        let went_on = output.details_json.get("job_id").is_some();
        assert_eq!(went_on, is_background, "{}", output.details_json);
    }
}

#[tokio::test]
async fn a_service_can_use_the_functions_and_aliases_of_the_session() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_persistent_session(true)
            .with_background_jobs(true),
    );
    let run = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation(SHELL_TOOL_ID, call_id, args),
            make_ctx(call_id),
        )
    };
    run(
        470,
        json!({ "command": "greet() { echo \"up $1\"; }; alias hold='sleep 30'" }),
    )
    .await
    .expect("definitions");

    let service = run(
        471,
        json!({
            "command": "greet now\nhold",
            "name": "greeter",
            "ready": { "log": "^up now$" }
        }),
    )
    .await
    .expect("service starts");
    assert!(!service.is_error, "{}", output_text(&service));
}

#[cfg(unix)]
#[tokio::test]
async fn a_background_process_outlives_a_job_and_the_job_says_so() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(
        shell_config(workspace.path())
            .with_sandbox(ShellSandbox::Off)
            .with_background_jobs(true),
    );
    let wait_tool = WaitTool::new(Arc::clone(tool.job_controller()));
    let script = "(i=0; while [ $i -lt 20 ]; do echo tick; sleep 0.1; i=$((i+1)); done; echo done > survived) & sleep 0.3";
    let job = tool
        .execute(
            make_invocation(
                SHELL_TOOL_ID,
                480,
                json!({ "command": script, "auto_background_ms": 50 }),
            ),
            make_ctx(480),
        )
        .await
        .expect("promoted");
    let wait_args = json!({ "job_ids": [job.details_json["job_id"]], "timeout_ms": 10_000 });
    let waited = wait_tool
        .execute(make_invocation(WAIT_TOOL_ID, 481, wait_args), make_ctx(481))
        .await
        .expect("wait succeeds");
    assert_eq!(
        waited.details_json["settled"][0]["output_incomplete"], true,
        "{}",
        waited.details_json
    );
    assert!(output_text(&waited).contains("may be incomplete"));

    let survived = workspace.path().join("survived");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !survived.exists() {
        assert!(Instant::now() < deadline, "the closed pipe stopped it");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_long_line_that_makes_a_service_ready_is_shortened() {
    if no_shell() {
        return;
    }
    let workspace = tempfile::tempdir().expect("workspace");
    let tool = ShellTool::new(shell_config(workspace.path()).with_background_jobs(true));
    let args = json!({
        "command": "printf 'READY %020000d\\n' 0; sleep 30",
        "name": "wordy",
        // The line can arrive in pieces, and a short piece needs no shortening.
        "ready": { "log": "^READY 0{2000}" }
    });
    let service = tool
        .execute(make_invocation(SHELL_TOOL_ID, 490, args), make_ctx(490))
        .await
        .expect("service starts");
    let readiness = service.details_json["readiness"].to_string();
    assert!(readiness.contains("READY 000"), "{readiness}");
    assert!(readiness.len() < 1024, "{} bytes", readiness.len());
}
