//! Programs of macOS that erase disks.

/// Actions of `diskutil` that leave the data of a disk alone. All others count as destructive.
const HARMLESS_DISKUTIL_ACTIONS: &[&str] = &[
    "activity",
    "eject",
    "info",
    "list",
    "listfilesystems",
    "mount",
    "mountdisk",
    "umount",
    "umountdisk",
    "unmount",
    "unmountdisk",
    "verifydisk",
    "verifyvolume",
];

/// The destructive pattern that the command matches.
pub(super) fn destructive_pattern(bin: &str, args: &[String]) -> Option<String> {
    if bin.starts_with("newfs_") {
        return Some(bin.to_owned());
    }
    if bin != "diskutil" {
        return None;
    }
    let mut words = args.iter().map(|arg| arg.to_ascii_lowercase());
    let action = words.next()?;
    let is_harmless = match action.as_str() {
        // These have actions of their own, such as `apfs deleteContainer`.
        "apfs" | "appleraid" | "ar" | "corestorage" | "cs" => {
            words.next().is_none_or(|action| action.starts_with("list"))
        }
        action => HARMLESS_DISKUTIL_ACTIONS.contains(&action),
    };
    (!is_harmless).then(|| format!("diskutil {action}"))
}
