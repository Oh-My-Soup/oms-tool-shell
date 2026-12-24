//! Named background service validation and readiness probes (TCP port & stdout regex).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use oms_sdk::SdkError;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::output_sink::is_windows_reserved_device_name;

/// Maximum compiled regex NFA size for service readiness probes (explicit `DoS` bound).
const MAX_PROBE_REGEX_SIZE_BYTES: usize = 512 * 1024;

/// Maximum line buffer length retained between chunks for regex line matching.
const MAX_PARTIAL_LINE_BYTES: usize = 64 * 1024;

/// Default service readiness probe timeout (30 seconds).
pub const DEFAULT_READINESS_TIMEOUT_MS: u64 = 30_000;

/// Maximum service readiness probe timeout (5 minutes).
pub const MAX_READINESS_TIMEOUT_MS: u64 = 300_000;

/// Default TCP readiness poll interval (50 ms).
pub const DEFAULT_READINESS_POLL_MS: u64 = 50;

/// Validate a named background service identifier (`1..=48` of `[A-Za-z0-9._-]`, leading alnum,
/// no `..`, no trailing `.`, and no Windows reserved device name).
pub fn validate_service_name(name: &str) -> Result<(), SdkError> {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return Err(SdkError::InvalidArgument(
            "service name must not be empty".to_owned(),
        ));
    };
    if name.len() > 48 {
        return Err(SdkError::InvalidArgument(format!(
            "service name `{name}` exceeds 48 characters"
        )));
    }
    if !first.is_ascii_alphanumeric()
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(SdkError::InvalidArgument(format!(
            "service name `{name}` must start with an ASCII letter or digit and contain only [A-Za-z0-9._-]"
        )));
    }
    if name.contains("..") {
        return Err(SdkError::InvalidArgument(format!(
            "service name `{name}` must not contain `..`"
        )));
    }
    if name.ends_with('.') {
        return Err(SdkError::InvalidArgument(format!(
            "service name `{name}` must not end with `.`"
        )));
    }
    if is_windows_reserved_device_name(name) {
        return Err(SdkError::InvalidArgument(format!(
            "service name `{name}` uses a reserved Windows device name"
        )));
    }
    Ok(())
}

/// TCP port readiness probe configuration for a named service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpReadinessProbe {
    /// Host to connect to (default `"localhost"`, which probes both `127.0.0.1` and `::1`).
    #[serde(default = "default_probe_host")]
    pub host: String,
    /// Non-zero TCP port the service listens on once ready.
    pub port: u16,
}

fn default_probe_host() -> String {
    "localhost".to_owned()
}

impl TcpReadinessProbe {
    /// Construct a loopback TCP readiness probe for `port`.
    pub fn localhost(port: u16) -> Result<Self, SdkError> {
        Self::new("localhost", port)
    }

    /// Construct a validated loopback [`TcpReadinessProbe`] for `host:port`.
    ///
    /// Only loopback targets (`"localhost"`, literal IPv4 `127.0.0.0/8`, or literal IPv6 `::1`)
    /// are permitted to prevent host-side SSRF and DNS exfiltration.
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, SdkError> {
        let raw_host = host.into();
        let trimmed = raw_host.trim();
        if port == 0 {
            return Err(SdkError::InvalidArgument(
                "TCP readiness probe port must be in 1..=65535".to_owned(),
            ));
        }
        if trimmed.is_empty()
            || trimmed.len() > 253
            || trimmed
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '/')
        {
            return Err(SdkError::InvalidArgument(format!(
                "invalid TCP readiness probe host `{trimmed}`"
            )));
        }
        let host = validate_loopback_host(trimmed)?;
        Ok(Self { host, port })
    }
}

fn validate_loopback_host(host: &str) -> Result<String, SdkError> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok("localhost".to_owned());
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.contains(':'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Ok(ip.to_string());
        }
    }
    Err(SdkError::CapabilityDenied(format!(
        "TCP readiness probe host `{host}` must be a loopback address (localhost, 127.0.0.1, or ::1)"
    )))
}

/// Readiness probe specification for a named background service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReadinessSpec {
    /// Optional TCP port probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<TcpReadinessProbe>,
    /// Optional regex matched against sanitized stdout/stderr lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_regex: Option<String>,
    /// Maximum duration to wait for readiness (clamped to `[50ms, 300s]`).
    #[serde(default = "default_readiness_timeout")]
    pub timeout: Duration,
    /// Polling cadence for TCP port checks (clamped to `[10ms, 1000ms]`).
    #[serde(default = "default_readiness_poll")]
    pub poll_interval: Duration,
}

const fn default_readiness_timeout() -> Duration {
    Duration::from_millis(DEFAULT_READINESS_TIMEOUT_MS)
}

const fn default_readiness_poll() -> Duration {
    Duration::from_millis(DEFAULT_READINESS_POLL_MS)
}

impl ServiceReadinessSpec {
    /// Construct a TCP-port readiness probe spec.
    pub fn tcp_port(port: u16, timeout: Duration) -> Result<Self, SdkError> {
        Ok(Self {
            tcp_port: Some(TcpReadinessProbe::localhost(port)?),
            stdout_regex: None,
            timeout: clamp_readiness_timeout(timeout),
            poll_interval: default_readiness_poll(),
        })
    }

    /// Construct a stdout-regex readiness probe spec.
    pub fn stdout_regex(pattern: impl Into<String>, timeout: Duration) -> Result<Self, SdkError> {
        let pattern = pattern.into();
        let spec = Self {
            tcp_port: None,
            stdout_regex: Some(pattern),
            timeout: clamp_readiness_timeout(timeout),
            poll_interval: default_readiness_poll(),
        };
        let _ = spec.compile_regex()?;
        Ok(spec)
    }

    /// Validate fields and compile any regex fail-closed.
    pub fn validate(&self) -> Result<Option<Regex>, SdkError> {
        if self.tcp_port.is_none() && self.stdout_regex.is_none() {
            return Err(SdkError::InvalidArgument(
                "service readiness spec must configure tcp_port or stdout_regex".to_owned(),
            ));
        }
        if let Some(tcp) = &self.tcp_port {
            let _ = TcpReadinessProbe::new(tcp.host.clone(), tcp.port)?;
        }
        self.compile_regex()
    }

    /// Compile `stdout_regex` with bounded NFA limits.
    pub fn compile_regex(&self) -> Result<Option<Regex>, SdkError> {
        let Some(pattern) = &self.stdout_regex else {
            return Ok(None);
        };
        if pattern.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "stdout_regex readiness pattern must not be empty".to_owned(),
            ));
        }
        RegexBuilder::new(pattern)
            .size_limit(MAX_PROBE_REGEX_SIZE_BYTES)
            .build()
            .map(Some)
            .map_err(|err| {
                SdkError::InvalidArgument(format!(
                    "invalid stdout_regex readiness pattern `{pattern}`: {err}"
                ))
            })
    }

    /// Clamped readiness timeout.
    pub fn effective_timeout(&self) -> Duration {
        clamp_readiness_timeout(self.timeout)
    }

    /// Clamped polling interval.
    pub fn effective_poll_interval(&self) -> Duration {
        self.poll_interval
            .clamp(Duration::from_millis(10), Duration::from_secs(1))
    }
}

fn clamp_readiness_timeout(timeout: Duration) -> Duration {
    timeout.clamp(
        Duration::from_millis(50),
        Duration::from_millis(MAX_READINESS_TIMEOUT_MS),
    )
}

/// Current readiness state of a named background service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceReadinessStatus {
    NotConfigured,
    Waiting,
    Ready { detail: String },
    TimedOut,
    FailedBeforeReady { reason: String },
}

/// Probe whether a validated loopback `probe.host:probe.port` accepts a TCP connection within
/// `connect_timeout`. Never performs DNS lookups or connects to non-loopback addresses.
pub(super) async fn probe_tcp_once(probe: &TcpReadinessProbe, connect_timeout: Duration) -> bool {
    if probe.port == 0 {
        return false;
    }
    if probe.host.eq_ignore_ascii_case("localhost") {
        let v4_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, probe.port));
        let v4 = tokio::time::timeout(connect_timeout, TcpStream::connect(v4_addr)).await;
        if matches!(v4, Ok(Ok(_))) {
            return true;
        }
        let v6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, probe.port));
        let v6 = tokio::time::timeout(connect_timeout, TcpStream::connect(v6_addr)).await;
        return matches!(v6, Ok(Ok(_)));
    }
    let unbracketed = probe
        .host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.contains(':'))
        .unwrap_or(probe.host.as_str());
    let Ok(ip) = unbracketed.parse::<IpAddr>() else {
        return false;
    };
    if !ip.is_loopback() {
        return false;
    }
    let addr = SocketAddr::new(ip, probe.port);
    matches!(
        tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// Line-buffered incremental regex matcher for streaming stdout/stderr readiness detection.
pub(crate) struct RegexLineMatcher {
    regex: Regex,
    pending: String,
    matched_line: Option<String>,
}

impl RegexLineMatcher {
    pub(crate) fn new(regex: Regex) -> Self {
        Self {
            regex,
            pending: String::new(),
            matched_line: None,
        }
    }

    /// Feed sanitized text and return the first matching line, if matched.
    pub(crate) fn push_text(&mut self, text: &str) -> Option<&str> {
        if self.matched_line.is_some() {
            return self.matched_line.as_deref();
        }
        let mut remainder = text;
        while let Some((before, after)) = remainder.split_once('\n') {
            self.pending.push_str(before);
            let line = self.pending.trim_end_matches('\r');
            if self.regex.is_match(line) {
                self.matched_line = Some(line.to_owned());
                self.pending.clear();
                return self.matched_line.as_deref();
            }
            self.pending.clear();
            remainder = after;
        }
        if !remainder.is_empty() {
            self.pending.push_str(remainder);
            if self.pending.len() > MAX_PARTIAL_LINE_BYTES {
                let excess = self.pending.len().saturating_sub(MAX_PARTIAL_LINE_BYTES);
                let mut cut = excess;
                while cut < self.pending.len() && !self.pending.is_char_boundary(cut) {
                    cut = cut.saturating_add(1);
                }
                self.pending.drain(..cut);
            }
            if self.regex.is_match(&self.pending) {
                self.matched_line = Some(self.pending.clone());
                self.pending.clear();
                return self.matched_line.as_deref();
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_and_regex_matcher_validate_and_match_split_chunks() {
        assert!(validate_service_name("api-server_1.0").is_ok());
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("-bad").is_err());
        assert!(validate_service_name("../escape").is_err());
        assert!(validate_service_name("svc..bad").is_err());
        assert!(validate_service_name("trailing.").is_err());
        assert!(validate_service_name("CON").is_err());
        assert!(validate_service_name("nul.1").is_err());
        assert!(validate_service_name("LPT9").is_err());
        assert!(validate_service_name(&"a".repeat(49)).is_err());

        let regex = Regex::new(r"listening on port \d+").expect("regex");
        let mut matcher = RegexLineMatcher::new(regex);
        assert_eq!(matcher.push_text("starting...\nlisten"), None);
        assert_eq!(
            matcher.push_text("ing on port 8080\n"),
            Some("listening on port 8080")
        );
    }

    #[test]
    fn tcp_readiness_probe_accepts_only_loopback_targets() {
        assert_eq!(
            TcpReadinessProbe::new("localhost", 8080)
                .expect("localhost")
                .host,
            "localhost"
        );
        assert_eq!(
            TcpReadinessProbe::new("127.0.0.1", 8080)
                .expect("ipv4 loopback")
                .host,
            "127.0.0.1"
        );
        assert_eq!(
            TcpReadinessProbe::new("::1", 8080)
                .expect("ipv6 loopback")
                .host,
            "::1"
        );
        assert_eq!(
            TcpReadinessProbe::new("[::1]", 8080)
                .expect("bracketed ipv6 loopback")
                .host,
            "::1"
        );

        for rejected in [
            "169.254.169.254",
            "10.0.0.1",
            "0.0.0.0",
            "::",
            "::ffff:127.0.0.1",
            "example.com",
            "exfil.attacker.test",
        ] {
            let err = TcpReadinessProbe::new(rejected, 80)
                .expect_err("non-loopback host must be refused");
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "host={rejected}, err={err}"
            );
        }
    }
}
