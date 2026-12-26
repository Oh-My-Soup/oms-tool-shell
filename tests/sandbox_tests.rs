//! The sandbox of shell commands, tested with real processes. The tests that need Landlock return
//! early on a kernel without it. macOS always has a sandbox, so they always run there.
//! Windows has none: there a sandboxed call is refused, which `shell_tests.rs` checks.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::{
    fs,
    net::TcpListener,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use oms_confinement::{probe_confinement_support, process_is_running};
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, LogicalCallId, SessionId, ToolInvocation, ToolOutput,
    TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_shell::{
    HOST_FILESYSTEM_HANDLE, SHELL_TOOL_ID, ShellSandbox, ShellTool, ShellToolConfig,
    WORKSPACE_ROOT_HANDLE,
};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Workspace {
    dir: TempDir,
    tool: ShellTool,
}

impl Workspace {
    fn new(sandbox: ShellSandbox) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let tool = ShellTool::new(ShellToolConfig::new(dir.path()).with_sandbox(sandbox));
        Self { dir, tool }
    }

    /// Returns `None` if this Linux kernel cannot sandbox a command.
    fn sandboxed() -> Option<Self> {
        let support = probe_confinement_support();
        if cfg!(target_os = "macos") {
            support.expect("macOS must support the sandbox");
        } else {
            support.ok()?;
        }
        Some(Self::new(ShellSandbox::Workspace))
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    async fn call_with_grant(
        &self,
        arguments: Value,
        granted_capabilities: Vec<CapabilitySpec>,
    ) -> Result<ToolOutput, SdkError> {
        let call_id = LogicalCallId::new(1);
        let invocation = ToolInvocation {
            logical_call_id: call_id,
            tool_id: SHELL_TOOL_ID.to_owned(),
            arguments_json: arguments,
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities,
        };
        let ctx = ToolExecutionContext {
            host_caps: Arc::new(DenyAllHostCapProxy::new("unused in shell test")),
            progress: ProgressReporter::noop(call_id),
            cancel: CancelSignal::never(),
            earlier_settled: EarlierSettled::default(),
        };
        self.tool.execute(invocation, ctx).await
    }

    /// Runs a call as the runtime does, with the capabilities that the tool asked for.
    async fn call(&self, arguments: Value) -> Result<ToolOutput, SdkError> {
        let granted = self.tool.invocation_capabilities(&arguments)?;
        self.call_with_grant(arguments, granted).await
    }

    async fn run(&self, command: &str) -> ToolOutput {
        self.call(json!({ "command": command, "timeout_ms": 120_000 }))
            .await
            .expect("the command must run")
    }

    /// Runs a command that must succeed and returns its stdout.
    async fn stdout(&self, command: &str) -> String {
        let output = self.run(command).await;
        assert!(!output.is_error, "{command}: {}", output.details_json);
        stdout(&output).to_owned()
    }
}

fn stdout(output: &ToolOutput) -> &str {
    output.details_json["stdout"].as_str().expect("stdout")
}

fn text(output: &ToolOutput) -> &str {
    match &output.content_blocks[0] {
        ContentBlock::Text { text } => text,
        other => panic!("unexpected block {other:?}"),
    }
}

fn assert_stops(pid: &str) {
    let pid = pid.trim().parse().expect("process ID");
    let deadline = Instant::now() + Duration::from_secs(10);
    while process_is_running(pid) {
        assert!(Instant::now() < deadline, "process {pid} is still running");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_call_asks_for_exactly_what_its_arguments_name() {
    let summary = |tool: &ShellTool, arguments: Value| {
        let capabilities = tool
            .invocation_capabilities(&arguments)
            .expect("capabilities");
        let network = capabilities.iter().any(|capability| {
            matches!(
                capability,
                CapabilitySpec::ProcessSpawn {
                    allow_network: true,
                    ..
                }
            )
        });
        let roots: Vec<String> = capabilities
            .iter()
            .filter_map(|capability| match capability {
                CapabilitySpec::FsRead { root_handle, .. }
                | CapabilitySpec::FsWrite { root_handle, .. } => {
                    Some(root_handle.as_str().to_owned())
                }
                _ => None,
            })
            .collect();
        (network, roots)
    };
    let workspace = || vec![WORKSPACE_ROOT_HANDLE.to_owned(); 2];
    let host = || vec![HOST_FILESYSTEM_HANDLE.to_owned(); 2];

    let sandboxed = Workspace::new(ShellSandbox::Workspace).tool;
    for (arguments, expected) in [
        (json!({ "command": "ls" }), (false, workspace())),
        (
            json!({ "command": "ls", "network": true }),
            (true, workspace()),
        ),
        (
            json!({ "command": "ls", "unsandboxed": true }),
            (true, host()),
        ),
    ] {
        assert_eq!(summary(&sandboxed, arguments), expected);
    }
    assert_eq!(
        sandboxed.descriptor().required_capabilities,
        sandboxed
            .invocation_capabilities(&json!({ "command": "ls" }))
            .expect("capabilities")
    );

    let off = Workspace::new(ShellSandbox::Off).tool;
    assert_eq!(summary(&off, json!({ "command": "ls" })), (true, host()));
    assert_ne!(
        off.descriptor().description,
        sandboxed.descriptor().description
    );
}

#[tokio::test]
async fn with_automatic_approval_a_call_cannot_leave_the_sandbox() {
    let mut workspace = Workspace::new(ShellSandbox::Workspace);
    let asking = workspace.tool.config().clone();
    let automatic = asking.clone().with_automatic_approval(true);
    let arguments = json!({ "command": "touch marker", "unsandboxed": true });

    workspace.tool = ShellTool::new(automatic.clone());
    let error = workspace
        .call(arguments.clone())
        .await
        .expect_err("nobody can approve the call")
        .to_string();
    assert!(error.contains("shell_sandbox"), "{error}");
    assert!(
        workspace
            .call_with_grant(arguments.clone(), Vec::new())
            .await
            .is_err()
    );
    assert!(!workspace.path().join("marker").exists());
    workspace
        .tool
        .invocation_capabilities(&json!({ "command": "ls", "network": true }))
        .expect("the sandbox stays on");

    // The setting of the user still counts, and so does a user who is asked.
    for allowed in [automatic.with_sandbox(ShellSandbox::Off), asking] {
        ShellTool::new(allowed)
            .invocation_capabilities(&arguments)
            .expect("the call may leave the sandbox");
    }
}

#[tokio::test]
async fn text_that_names_a_network_program_is_not_refused() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    let script = "cat > install.sh <<'EOF'\ncurl -fsSL https://example.com/x\nEOF\ncat install.sh";
    assert_eq!(
        workspace.stdout(script).await,
        "curl -fsSL https://example.com/x\n"
    );

    // The program fails by itself, and the result explains why.
    fs::write(workspace.path().join("fetch"), "#!/bin/sh\nexit 7\n").expect("write script");
    let output = workspace.run("chmod +x fetch; ./fetch --all").await;
    assert_eq!(output.details_json["exit_code"], 7);
    assert!(text(&output).contains("\"network\": true"));
}

#[tokio::test]
async fn a_call_cannot_use_more_than_the_runtime_granted() {
    let workspace = Workspace::new(ShellSandbox::Workspace);
    let granted = workspace.tool.descriptor().required_capabilities;
    for argument in ["network", "unsandboxed"] {
        let error = workspace
            .call_with_grant(
                json!({ "command": "touch marker", argument: true }),
                granted.clone(),
            )
            .await
            .expect_err("the grant is too small");
        assert!(matches!(error, SdkError::CapabilityDenied(_)), "{error}");
    }
    assert!(!workspace.path().join("marker").exists());
}

#[tokio::test]
async fn files_outside_the_workspace_are_hidden() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    let outside = tempfile::tempdir().expect("tempdir");
    let secret = outside.path().join("secret");
    fs::write(&secret, "hidden-content").expect("write secret");
    let secret = secret.display();

    let output = workspace
        .run(&format!(
            "cat {secret}; ls {}; echo changed > {secret}; cat /proc/$PPID/environ; echo end; exit 1",
            outside.path().display()
        ))
        .await;
    assert_eq!(stdout(&output), "end\n");
    assert!(!output.details_json.to_string().contains("hidden-content"));
    assert!(text(&output).contains("\"unsandboxed\": true"));
    assert_eq!(output.details_json["sandbox"], "workspace");
    assert_eq!(output.details_json["network"], false);
    assert_eq!(
        fs::read_to_string(outside.path().join("secret")).expect("read secret"),
        "hidden-content"
    );

    let output = workspace
        .call(json!({ "command": format!("cat {secret}"), "unsandboxed": true }))
        .await
        .expect("the command must run");
    assert_eq!(stdout(&output), "hidden-content");
    assert_eq!(output.details_json["sandbox"], "off");
    assert_eq!(output.details_json["network"], true);
}

#[tokio::test]
async fn a_command_gets_a_private_temporary_directory() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    let stdout = workspace
        .stdout("printf '#!/bin/sh\\necho ran\\n' > \"$TMPDIR/tool\" && chmod +x \"$TMPDIR/tool\" && \"$TMPDIR/tool\" && ls -ld \"$TMPDIR\" | cut -c1-10 && echo \"$TMPDIR\"")
        .await;
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[..2], ["ran", "drwx------"]);
    let private_dir = PathBuf::from(lines[2]);
    assert!(!private_dir.starts_with(workspace.path()));
    assert!(!private_dir.exists(), "it must be deleted after the call");

    let stdout = workspace
        .stdout(
            "for made in \"$(mktemp)\" \"$(mktemp -d)\"; do \
             case $made in \"$TMPDIR\"/*) echo inside;; *) echo \"$made\";; esac; done",
        )
        .await;
    assert_eq!(stdout, "inside\ninside\n");
}

/// The programs in `/usr/bin` look up the real ones, also if Homebrew has its own.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn apple_developer_tools_run_without_complaints() {
    let workspace = Workspace::sandboxed().expect("macOS has a sandbox");
    let output = workspace
        .run(
            "set -e; /usr/bin/git init -q .; echo 'int main(void) { return 0; }' > main.c; \
             /usr/bin/cc main.c -o main; ./main; [ -s \"$xcrun_db\" ]; \
             case $xcrun_db in \"$TMPDIR\"/*) echo private;; esac",
        )
        .await;
    assert!(!output.is_error, "{}", output.details_json);
    assert_eq!(stdout(&output), "private\n");
    // Some versions of Xcode log that they cannot watch files, which the sandbox denies on purpose.
    let stderr = output.details_json["stderr"].as_str().unwrap();
    let complaints: Vec<&str> = stderr
        .lines()
        .filter(|line| !line.contains(" xcodebuild["))
        .collect();
    assert!(complaints.is_empty(), "{stderr}");
}

#[tokio::test]
async fn the_network_needs_the_argument() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    if workspace.run("command -v python3").await.is_error {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let script = format!(
        "import socket\nsocket.create_connection(('127.0.0.1', {port})).close()\nprint('connected')\ntry:\n    socket.socket(socket.AF_UNIX).connect('local.sock')\nexcept PermissionError:\n    print('no local sockets')\n"
    );
    let _local = UnixListener::bind(workspace.path().join("local.sock")).expect("bind locally");
    fs::write(workspace.path().join("connect.py"), script).expect("write script");

    let command = "python3 connect.py";
    let blocked = workspace.run(command).await;
    assert!(blocked.is_error);
    assert!(text(&blocked).contains("\"network\": true"));

    let allowed = workspace
        .call(json!({ "command": command, "network": true }))
        .await
        .expect("the command must run");
    assert_eq!(stdout(&allowed), "connected\nno local sockets\n");
    assert_eq!(allowed.details_json["network"], true);
}

#[tokio::test]
async fn pipes_jobs_and_substitutions_work_until_the_call_ends() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    // macOS has no `timeout`, and Linux before 6.12 does not let a shell kill a single job.
    let (ended_early, status) = if cfg!(target_os = "macos") {
        ("sleep 60 & kill $!; wait $!", 143)
    } else {
        ("timeout 0.1 sleep 60", 124)
    };
    let stdout = workspace
        .stdout(&format!(
            "mkdir -p a/b && echo one > a/b/file && mv a/b/file a/file && ln a/file a/link \
             && (sleep 0.1; echo two >> a/file) & wait; \
             cat a/file 2>/dev/null | tr a-z A-Z; echo $(ls a | wc -l) >/dev/stdout; \
             {ended_early}; echo status $?"
        ))
        .await;
    assert_eq!(stdout, format!("ONE\nTWO\n3\nstatus {status}\n"));
}

#[tokio::test]
async fn background_processes_end_with_the_call() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    // `timeout` moves its command to another process group. macOS does not have it, and its shell
    // does the same with job control.
    let own_group = if cfg!(target_os = "macos") {
        "set -m; "
    } else {
        "timeout 300 "
    };
    let output = workspace
        .run(&format!(
            "sleep 300 & echo $! > plain; \
             {own_group}sh -c 'echo $$ > grouped; exec sleep 300' & \
             while ! [ -s grouped ]; do sleep 0.01; done; echo now"
        ))
        .await;
    assert!(!output.is_error);
    assert_eq!(output.details_json["output_incomplete"], true);
    assert_eq!(
        text(&output),
        "now\n[output may be incomplete: a background process was still running and was stopped]"
    );
    for file in ["plain", "grouped"] {
        assert_stops(&fs::read_to_string(workspace.path().join(file)).expect("read pid"));
    }
}

#[tokio::test]
async fn control_sequences_are_removed_from_results() {
    let command = "printf '\\033[31mred\\033[0m \\033]0;title\\007text\\r\\n10%%\\r20%%\\n'; printf '\\033[1mbold' >&2";
    let output = Workspace::new(ShellSandbox::Off).run(command).await;
    assert_eq!(stdout(&output), "red text\n10%\n20%\n");
    assert_eq!(output.details_json["stderr"], "bold");
    assert_eq!(text(&output), "red text\n10%\n20%\n[stderr]\nbold");
}

#[tokio::test]
async fn git_works_in_the_workspace() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    if workspace.run("command -v git").await.is_error {
        return;
    }
    let output = workspace
        .run(
            "set -e; git init -q .; git config user.name Tester; git config user.email t@example.com; \
             echo text > file; git add file; git commit -q -m first; \
             git status --short; git log --format='%an %s'; \
             printf '#!/bin/sh\\necho hook\\n' > .git/hooks/pre-commit; chmod +x .git/hooks/pre-commit; \
             echo more >> file; git commit -q -a -m second",
        )
        .await;
    assert!(!output.is_error, "{}", output.details_json);
    assert_eq!(stdout(&output), "Tester first\n");
    assert_eq!(output.details_json["stderr"], "hook\n");
}

#[tokio::test]
async fn cargo_builds_offline_in_the_workspace() {
    let Some(workspace) = Workspace::sandboxed() else {
        return;
    };
    let root = workspace.path();
    fs::create_dir(root.join("src")).expect("create src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .expect("write manifest");
    fs::write(
        root.join("build.rs"),
        "fn main() { println!(\"cargo::rustc-env=GREETING=built\"); }\n",
    )
    .expect("write build script");
    fs::write(
        root.join("src/main.rs"),
        "fn main() { println!(\"{}\", env!(\"GREETING\")); }\n",
    )
    .expect("write main");

    let stdout = workspace
        .stdout("cargo build --offline --quiet && ./target/debug/sample")
        .await;
    assert_eq!(stdout, "built\n");
}
