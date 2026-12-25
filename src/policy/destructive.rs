//! Finds commands that write to the filesystem and commands that destroy data.

mod macos;
mod windows;

use std::slice;

use super::{
    git_command::{deletes_untracked_files, is_mutating_git_command},
    host_system::HostSystem,
    inline_code::{is_dry_run, is_long_option, short_flag_cluster},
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
            | "unlink"
            | "rsync"
    ) || bin.starts_with("mkfs.")
    {
        return true;
    }
    match bin {
        "sed" => args.iter().any(|arg| edits_in_place(arg)),
        "find" => args
            .iter()
            .any(|arg| arg == "-delete" || arg == "-fls" || arg.starts_with("-fprint")),
        "git" => is_mutating_git_command(args),
        _ => false,
    }
}

/// Whether the option of `sed` is `-i`, alone or behind others as in `-Ei`.
fn edits_in_place(arg: &str) -> bool {
    is_long_option(arg, "--in-place")
        || short_flag_cluster(arg).is_some_and(|flags| {
            // The rest of the argument is the value of these.
            flags
                .split(['e', 'f', 'l'])
                .next()
                .is_some_and(|flags| flags.contains('i'))
        })
}

/// Folders of the system, and those that contain the home directories.
const SYSTEM_FOLDERS: &[&str] = &[
    "Applications",
    "Library",
    "System",
    "Users",
    "bin",
    "boot",
    "dev",
    "etc",
    "home",
    "lib",
    "lib64",
    "opt",
    "proc",
    "root",
    "run",
    "sbin",
    "srv",
    "sys",
    "usr",
    "var",
];

/// The parts of a path, without `.` and with every `..` resolved as far as the text allows. A path
/// from the root begins with an empty part.
pub(super) fn path_parts(path: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    if path.starts_with('/') {
        parts.push("");
    }
    for part in path.split('/') {
        match (part, parts.last()) {
            ("" | ".", _) | ("..", Some(&"")) => {}
            ("..", Some(last)) if *last != ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts
}

/// Whether the path, or everything in it, is a folder that no command should change as a whole: the
/// root, a folder of the system, a home directory or a parent of the current directory.
fn is_protected_target(path: &str, system: HostSystem) -> bool {
    let mut parts = path_parts(path);
    if parts
        .last()
        .is_some_and(|last| !last.is_empty() && last.chars().all(|ch| matches!(ch, '*' | '.')))
        && parts.last() != Some(&"..")
    {
        parts.pop();
    }
    let is_protected = match parts.as_slice() {
        ["" | "$HOME" | "${HOME}"] | ["", "home" | "Users", _] => true,
        ["", folder] => SYSTEM_FOLDERS.contains(folder),
        [first] if first.starts_with('~') => true,
        [first, rest @ ..] => *first == ".." && rest.iter().all(|part| *part == ".."),
        [] => false,
    };
    is_protected || (system == HostSystem::Windows && windows::is_dangerous_target(path))
}

/// Devices that take or give data and hold none.
const HARMLESS_DEVICES: &[&str] = &[
    "fd", "full", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin", "stdout", "tty",
    "urandom", "zero",
];

/// Whether writing to the path can overwrite a disk.
fn is_device(path: &str) -> bool {
    matches!(path_parts(path).as_slice(), ["", "dev", device, ..] if !HARMLESS_DEVICES.contains(device))
}

/// Long options of `rsync` whose value can be the next argument.
const RSYNC_VALUE_OPTIONS: &[&str] = &[
    "--address",
    "--backup-dir",
    "--block-size",
    "--bwlimit",
    "--checksum-choice",
    "--checksum-seed",
    "--chmod",
    "--chown",
    "--compare-dest",
    "--compress-choice",
    "--compress-level",
    "--contimeout",
    "--copy-as",
    "--copy-dest",
    "--debug",
    "--early-input",
    "--exclude",
    "--exclude-from",
    "--files-from",
    "--filter",
    "--groupmap",
    "--iconv",
    "--include",
    "--include-from",
    "--info",
    "--link-dest",
    "--log-file",
    "--log-file-format",
    "--max-alloc",
    "--max-delete",
    "--max-size",
    "--min-size",
    "--modify-window",
    "--only-write-batch",
    "--out-format",
    "--outbuf",
    "--partial-dir",
    "--password-file",
    "--port",
    "--protocol",
    "--read-batch",
    "--remote-option",
    "--rsh",
    "--rsync-path",
    "--skip-compress",
    "--sockopts",
    "--stderr",
    "--stop-after",
    "--stop-at",
    "--suffix",
    "--temp-dir",
    "--timeout",
    "--usermap",
    "--write-batch",
];

/// Whether `rsync` deletes the files of the target that the source does not have.
fn deletes_at_target(args: &[String]) -> bool {
    let deletes = |arg: &String| arg == "--del" || arg.starts_with("--delete");
    let takes_value = |option: &str| RSYNC_VALUE_OPTIONS.contains(&option);
    args.iter().any(deletes) && !is_dry_run(args, &['@', 'B', 'M', 'T', 'e', 'f'], takes_value)
}

/// Report output that goes straight to a device, as in `cat image > /dev/sda`.
pub(super) fn inspect_output_file(path: &str, acc: &mut AnalysisAccumulator) {
    if is_device(path) {
        acc.needs_fs_write = true;
        acc.add_risk(
            ShellRisk::DestructiveCommand {
                pattern: "> /dev/".to_owned(),
            },
            "detected destructive raw device write (`> /dev/...`)",
        );
    }
}

pub(super) fn inspect_destructive_command(
    bin: &str,
    args: &[String],
    acc: &mut AnalysisAccumulator,
) {
    let system = acc.system;
    // 1. `rm -r`, which does not ask without a terminal, and deleting root or home.
    if bin == "rm" {
        acc.needs_fs_write = true;
        let is_destructive = args.iter().any(|arg| {
            is_long_option(arg, "--recursive")
                || short_flag_cluster(arg).is_some_and(|flags| flags.contains(['r', 'R']))
                || is_protected_target(arg, system)
        });
        if is_destructive {
            acc.add_risk(
                ShellRisk::DestructiveCommand {
                    pattern: "rm -rf".to_owned(),
                },
                "detected destructive recursive `rm` operation",
            );
        }
        return;
    }

    // 2. Filesystem/disk formatting & shredding tools (`mkfs`, `mkfs.*`, `wipefs`, `fdisk`, `parted`, `shred`).
    if bin == "mkfs"
        || bin.starts_with("mkfs.")
        || matches!(
            bin,
            "blkdiscard"
                | "cfdisk"
                | "fdisk"
                | "gdisk"
                | "mke2fs"
                | "mkswap"
                | "parted"
                | "sfdisk"
                | "sgdisk"
                | "shred"
                | "wipefs"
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
            .filter_map(|arg| arg.strip_prefix("of="))
            .any(|file| path_parts(file) == [""] || is_device(file))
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

    // `tee` and `cp` write to a device like a redirection does.
    let written_files = match bin {
        "tee" => args,
        "cp" | "mv" => args
            .split_last()
            .map_or(&[][..], |(last, _)| slice::from_ref(last)),
        _ => &[],
    };
    for file in written_files {
        inspect_output_file(file, acc);
    }

    // These delete everything that they find, like `rm -r`.
    let deletion = match bin {
        "find" if args.iter().any(|arg| arg == "-delete") => Some("find -delete"),
        "git" if deletes_untracked_files(args) => Some("git clean"),
        "rsync" if deletes_at_target(args) => Some("rsync --delete"),
        _ => None,
    };
    if let Some(pattern) = deletion {
        acc.add_risk(
            ShellRisk::DestructiveCommand {
                pattern: pattern.to_owned(),
            },
            format!("detected destructive `{pattern}` operation"),
        );
        return;
    }

    // 4. Recursive `chmod` / `chown` / `chgrp` of the root or another protected folder.
    if matches!(bin, "chmod" | "chown" | "chgrp") {
        let recursive = args.iter().any(|arg| {
            is_long_option(arg, "--recursive")
                || short_flag_cluster(arg).is_some_and(|flags| flags.contains('R'))
        });
        let targets_root = args.iter().any(|arg| is_protected_target(arg, system));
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
