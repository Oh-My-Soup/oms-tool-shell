//! `oms-tool-shell` — POSIX shell tool with command approval/risk analyzer and standalone
//! Protobuf stdio RPC server for OMS v2 (RFC-0001 v5, §4.3, §4.4 Slot 3, R6, Phase 2).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-spawn [`analyze_shell_command`] refuses non-POSIX control characters (`NUL`, `ESC`,
//!   C0/C1 controls, Unicode bidi overrides) before any process is spawned.
//! - Commands run in an OS sandbox by default ([`ShellSandbox`]). A call that needs the network or
//!   the whole system must ask for it, and the matching capabilities are what the user approves.
//! - Clean environment control (`env_clear` + explicit allowlist), bounded output capture
//!   with explicit `truncated` and `output_incomplete` reporting, and termination of the shell's
//!   process group on timeout/cancel. In the sandbox, all processes end with the call.

#![forbid(unsafe_code)]

pub mod policy;
mod sandbox;
mod shell_program;
pub mod tool;

use std::sync::Arc;

pub use oms_contracts::HOST_FILESYSTEM_HANDLE;
use oms_contracts::{ContractSlot, TrustClass};
use oms_sdk::{RpcToolServer, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use policy::{
    POSIX_SHELL_PROGRAM_HANDLE, ShellCommandAnalysis, ShellRisk, WORKSPACE_ROOT_HANDLE,
    analyze_shell_command,
};
pub use sandbox::ShellSandbox;
pub use tool::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP, MAX_TIMEOUT_MS,
    SHELL_TOOL_ID, ShellExecutionMode, ShellTool, ShellToolConfig,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-shell";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-shell`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-shell`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`ShellTool`] for `config`.
pub fn build_rpc_server(config: ShellToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(ShellTool::new(config)))
}
