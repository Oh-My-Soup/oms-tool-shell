//! Programs of Windows that erase disks, backups and settings or take over files.

/// The destructive pattern that the command matches.
pub(super) fn destructive_pattern(bin: &str, args: &[String]) -> Option<String> {
    let has_action = |actions: &[&str]| {
        args.iter().any(|arg| {
            actions
                .iter()
                .any(|action| arg.eq_ignore_ascii_case(action))
        })
    };
    // Git Bash turns `/x` into a path, so options are often written `//x`.
    let has_option = || args.iter().any(|arg| arg.starts_with(['/', '-']));
    let is_destructive = match bin {
        "diskpart" | "format" | "takeown" => true,
        "bcdedit" => has_option() && !has_action(&["/enum", "//enum", "/?", "//?"]),
        "icacls" => has_option() && !has_action(&["/?", "//?"]),
        "reg" => has_action(&["delete"]),
        "vssadmin" => has_action(&["delete", "resize"]),
        _ => false,
    };
    is_destructive.then(|| match bin {
        "reg" => "reg delete".to_owned(),
        _ => bin.to_owned(),
    })
}

/// Whether the path is a whole drive or the folder of the user, in the spellings of Windows and
/// of Git Bash.
pub(super) fn is_dangerous_target(path: &str) -> bool {
    let path = path.trim_end_matches('*').trim_end_matches(['/', '\\']);
    let path = path.strip_prefix("/cygdrive").unwrap_or(path);
    match path.as_bytes() {
        [b'/', drive] | [drive, b':'] => drive.is_ascii_alphabetic(),
        _ => matches!(
            path,
            "$USERPROFILE"
                | "${USERPROFILE}"
                | "$SYSTEMROOT"
                | "${SYSTEMROOT}"
                | "$SYSTEMDRIVE"
                | "${SYSTEMDRIVE}"
        ),
    }
}
