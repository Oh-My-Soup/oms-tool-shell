//! Finds commands that write to the filesystem and commands that destroy data.

mod macos;
mod windows;

use super::{
    host_system::HostSystem,
    inline_code::short_flag_cluster,
    risk::{AnalysisAccumulator, ShellRisk},
};

pub(super) fn is_mutating_command(bin: &str, args: &[String]) -> bool {
    if matches!(
        bin,
        "rm" | "rmdir"
            | "mv"
            | "cp"
            | "mkdir"
            | "touch"
            | "truncate"
            | "chmod"
            | "chown"
            | "chgrp"
            | "ln"
            | "install"
            | "tee"
            | "dd"
            | "shred"
            | "wipefs"
            | "mkfs"
            | "fdisk"
            | "parted"
    ) || bin.starts_with("mkfs.")
    {
        return true;
    }
    if bin == "sed" && args.iter().any(|arg| arg == "-i" || arg.starts_with("-i")) {
        return true;
    }
    if bin == "git" {
        if let Some(sub) = args.iter().find(|arg| !arg.starts_with('-')) {
            return matches!(
                sub.as_str(),
                "reset" | "clean" | "checkout" | "switch" | "commit" | "push" | "merge" | "rebase"
            );
        }
    }
    false
}

pub(super) fn inspect_destructive_command(
    bin: &str,
    args: &[String],
    acc: &mut AnalysisAccumulator,
) {
    let system = acc.system;
    let is_system_root = |arg: &str| {
        matches!(arg, "/" | "/*")
            || (system == HostSystem::Windows && windows::is_dangerous_target(arg))
    };

    // 1. `rm -rf` / recursive forced delete / deleting root or home.
    if bin == "rm" {
        acc.needs_fs_write = true;
        let mut recursive = false;
        let mut force = false;
        let mut dangerous_target = false;

        for arg in args {
            if arg == "--" {
                continue;
            }
            if arg == "--recursive" {
                recursive = true;
            } else if arg == "--force" {
                force = true;
            } else if let Some(flags) = short_flag_cluster(arg) {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
                if flags.contains('f') {
                    force = true;
                }
            } else if is_system_root(arg)
                || matches!(arg.as_str(), "~" | "~/" | "$HOME" | "${HOME}")
            {
                dangerous_target = true;
            }
        }

        if (recursive && force) || dangerous_target {
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: "rm -rf".to_owned(),
                },
                "detected destructive recursive/forced `rm` operation",
            );
        }
        return;
    }

    // 2. Filesystem/disk formatting & shredding tools (`mkfs`, `mkfs.*`, `wipefs`, `fdisk`, `parted`, `shred`).
    if bin == "mkfs"
        || bin.starts_with("mkfs.")
        || matches!(
            bin,
            "mke2fs" | "wipefs" | "fdisk" | "parted" | "sfdisk" | "shred"
        )
    {
        acc.needs_fs_write = true;
        acc.add_risk(
            ShellRisk::DestructiveCommand {
                pattern: bin.to_owned(),
            },
            format!("detected destructive disk/filesystem utility `{bin}`"),
        );
        return;
    }

    // 3. Raw block-device writes via `dd of=/dev/...`
    if bin == "dd" {
        acc.needs_fs_write = true;
        if args
            .iter()
            .any(|arg| arg.starts_with("of=/dev/") || arg == "of=/")
        {
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: "dd of=/dev/".to_owned(),
                },
                "detected destructive raw device write (`dd of=/dev/...`)",
            );
        }
        return;
    }

    // 4. Recursive `chmod` / `chown` targeting root `/`.
    if matches!(bin, "chmod" | "chown") {
        let recursive = args.iter().any(|arg| {
            arg == "-R"
                || arg == "--recursive"
                || short_flag_cluster(arg).is_some_and(|flags| flags.contains('R'))
        });
        let targets_root = args.iter().any(|arg| is_system_root(arg));
        if recursive && targets_root {
            acc.needs_fs_write = true;
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: format!("{bin} -R /"),
                },
                format!("detected destructive recursive `{bin}` on root filesystem"),
            );
        }
        return;
    }

    // 5. Tools that only one system has.
    let pattern = match system {
        HostSystem::Linux => None,
        HostSystem::Macos => macos::destructive_pattern(bin, args),
        HostSystem::Windows => windows::destructive_pattern(bin, args),
    };
    if let Some(pattern) = pattern {
        acc.needs_fs_write = true;
        let reason = format!("detected destructive system utility `{pattern}`");
        acc.add_risk(ShellRisk::DestructiveCommand { pattern }, reason);
    }
}
