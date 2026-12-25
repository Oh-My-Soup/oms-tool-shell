//! `oms-tool-shell` — Standalone Protobuf stdio RPC server binary for POSIX shell execution
//! (RFC-0001 §4.4 Slot 3).

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_shell::{
    ShellSandbox, ShellToolConfig, WaitToolConfig, build_rpc_server, build_rpc_server_with_wait,
};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    timeout_ms: Option<u64>,
    max_output_bytes: Option<usize>,
    sandbox: ShellSandbox,
    enable_background_jobs: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut max_output_bytes: Option<usize> = None;
    let mut sandbox = ShellSandbox::default();
    let mut enable_background_jobs = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--timeout-ms" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --timeout-ms".to_owned())?;
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if arg == "--max-output-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-output-bytes".to_owned())?;
            max_output_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-output-bytes `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-output-bytes=") {
            max_output_bytes = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-output-bytes `{val}`: {error}"))?,
            );
        } else if arg == "--sandbox" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --sandbox".to_owned())?;
            sandbox = parse_sandbox(&val)?;
        } else if let Some(val) = arg.strip_prefix("--sandbox=") {
            sandbox = parse_sandbox(val)?;
        } else if arg == "--confined" {
            sandbox = ShellSandbox::Workspace;
        } else if arg == "--enable-background-jobs" {
            enable_background_jobs = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = match workspace_dir {
        Some(dir) => dir,
        None => env::current_dir()
            .map_err(|error| format!("failed to determine current directory: {error}"))?,
    };

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        timeout_ms,
        max_output_bytes,
        sandbox,
        enable_background_jobs,
    })
}

fn parse_sandbox(value: &str) -> Result<ShellSandbox, String> {
    [ShellSandbox::Workspace, ShellSandbox::Off]
        .into_iter()
        .find(|sandbox| sandbox.as_str() == value)
        .ok_or_else(|| format!("invalid --sandbox `{value}`: use `workspace` or `off`"))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("oms-tool-shell: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = ShellToolConfig::new(opts.workspace_dir).with_sandbox(opts.sandbox);
    if let Some(ms) = opts.timeout_ms {
        config = config.with_default_timeout_ms(ms);
    }
    if let Some(bytes) = opts.max_output_bytes {
        config = config.with_default_max_output_bytes(bytes);
    }

    let server = if opts.enable_background_jobs {
        build_rpc_server_with_wait(config, WaitToolConfig::for_rpc())
    } else {
        build_rpc_server(config)
    };
    run_stdio_server("oms-tool-shell", server.serve_stdio(opts.connection_epoch))
}
