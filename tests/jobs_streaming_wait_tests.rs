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
use oms_platform_user::canonicalize;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, ProgressSink, SdkError,
    Tool, ToolExecutionContext,
};
use oms_tool_shell::{
    SHELL_TOOL_ID, ShellSandbox, ShellSessionKey, ShellTool, ShellToolConfig, WAIT_TOOL_ID,
    WaitTimeoutMode, WaitTool, WaitToolConfig, build_rpc_server_with_wait,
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

#[tokio::test]
async fn tcp_readiness_probe_refuses_non_loopback_ssrf_and_requires_network_capability() {
    let workspace = tempfile::tempdir().expect("workspace");
    let sandboxed_tool =
        ShellTool::new(ShellToolConfig::new(workspace.path()).with_automatic_approval(true));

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
    let cfg = shell_config(workspace.path());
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
    let shell_tool = ShellTool::new(shell_config(workspace.path()));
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
    assert_eq!(
        first_session_wait.details_json["ready"][0]["output_preview"],
        "READY-A1\n"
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
    assert_eq!(
        second_session_wait.details_json["ready"][0]["output_preview"],
        "READY-B1\n"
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
            .with_scratch_dir(scratch.path())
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
        .get(ShellSessionKey::new(session, branch))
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
