//! `oms-tool-shell` — POSIX shell tool with command approval/risk analyzer and standalone
//! Protobuf stdio RPC server for OMS v2 (RFC-0001 v5, §4.3, §4.4 Slot 3, R6, Phase 2).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pre-spawn [`analyze_shell_command`] refuses non-POSIX control characters (`NUL`, `ESC`,
//!   C0/C1 controls, Unicode bidi overrides) before any process is spawned.
//! - Clean environment control (`env_clear` + explicit allowlist), bounded output capture
//!   with explicit `truncated` reporting, and guaranteed process termination on timeout/cancel.

#![forbid(unsafe_code)]

pub mod policy;
pub mod tool;

pub use policy::{
    analyze_shell_command, ShellCommandAnalysis, ShellRisk, POSIX_SHELL_PROGRAM_HANDLE,
    WORKSPACE_ROOT_HANDLE,
};
pub use tool::{
    ShellExecutionMode, ShellTool, ShellToolConfig, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS,
    MAX_OUTPUT_BYTES_CAP, MAX_TIMEOUT_MS, SHELL_TOOL_ID,
};

use oms_contracts::{ContractSlot, TrustClass};
use oms_sdk::{default_handshake_info, RpcToolServer};
use oms_wire::proto::HandshakeInfo;
use oms_wire::WireLimits;
use std::sync::Arc;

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
