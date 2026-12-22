//! System folders on Linux.

use std::path::PathBuf;

use super::existing;

/// System folders with programs and libraries. Some are links to others on most systems.
const SYSTEM_PROGRAMS: &[&str] = &[
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/opt",
    "/nix/store",
    "/run/current-system",
];

/// System configuration, and hardware and kernel facts that build tools and runtimes read. The
/// rest of `/proc` shows the command lines of other processes.
const SYSTEM_INFORMATION: &[&str] = &[
    "/etc",
    "/var/lib/ca-certificates",
    "/proc/cpuinfo",
    "/proc/filesystems",
    "/proc/loadavg",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/sys",
    "/proc/uptime",
    "/proc/version",
    "/sys/devices/system/cpu",
    "/sys/devices/system/node",
];

pub(super) fn system_programs() -> Vec<PathBuf> {
    existing(SYSTEM_PROGRAMS)
}

pub(super) fn system_information() -> Vec<PathBuf> {
    existing(SYSTEM_INFORMATION)
}

pub(super) fn system_variables() -> Vec<(&'static str, String)> {
    Vec::new()
}
