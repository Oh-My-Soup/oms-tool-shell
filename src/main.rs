//! `oms-tool-shell` — Standalone Protobuf stdio RPC server binary for POSIX shell execution
//! (RFC-0001 v5, §4.4 Slot 3, Phase 2).

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode, time::Duration};

use oms_contracts::ConnectionEpoch;
use oms_tool_shell::{ShellExecutionMode, ShellToolConfig, build_rpc_server};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    timeout_ms: Option<u64>,
    max_output_bytes: Option<usize>,
    confined: bool,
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
    let mut confined = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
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
        } else if arg == "--confined" {
            confined = true;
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
        confined,
    })
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("oms-tool-shell: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = ShellToolConfig::new(opts.workspace_dir);
    if let Some(ms) = opts.timeout_ms {
        config = config.with_default_timeout_ms(ms);
    }
    if let Some(bytes) = opts.max_output_bytes {
        config = config.with_default_max_output_bytes(bytes);
    }
    if opts.confined {
        config = config.with_execution_mode(ShellExecutionMode::OsConfined);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-shell: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(build_rpc_server(config).serve_stdio(opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-shell: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
