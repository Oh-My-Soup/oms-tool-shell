//! System folders on macOS, with Homebrew, `MacPorts` and the developer tools of Apple.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use super::existing;

/// System folders with programs and libraries. `/System` itself also leads to the files of the
/// user, through `/System/Volumes/Data`.
const SYSTEM_PROGRAMS: &[&str] = &[
    "/bin",
    "/sbin",
    "/nix/store",
    "/run/current-system",
    "/Library/Apple",
    "/Library/Developer",
    "/Library/Frameworks",
    "/Library/Java",
    "/Library/TeX",
    "/System/Cryptexes",
    "/System/Library",
];

/// Folders whose subfolders hold programs, except for [`DATA_FOLDER`]. `/usr/local` and
/// `/opt/homebrew` belong to Homebrew, `/opt/local` to `MacPorts`.
const PREFIXES: &[&str] = &["/usr", "/usr/local", "/opt", "/opt/homebrew", "/opt/local"];

/// Databases and logs of services that the user runs.
const DATA_FOLDER: &str = "var";

/// System configuration, time zones, and the file that tells whether the license of Xcode was
/// accepted. The tools of Xcode refuse to run without it.
const SYSTEM_INFORMATION: &[&str] = &[
    "/etc",
    "/var/db/timezone",
    "/var/select",
    "/Library/Preferences/com.apple.dt.Xcode.plist",
];

/// Link to the developer tools that `xcode-select` chose.
const SELECTED_DEVELOPER_FOLDER: &str = "/var/db/xcode_select_link";
/// The choice of `xcode-select` if there is no link.
const DEFAULT_DEVELOPER_FOLDER: &str = "/Applications/Xcode.app/Contents/Developer";
const DEVELOPER_VARIABLE: &str = "DEVELOPER_DIR";

pub(super) fn system_programs() -> Vec<PathBuf> {
    let mut folders = existing(SYSTEM_PROGRAMS);
    for prefix in PREFIXES {
        folders.extend(program_subfolders(Path::new(prefix)));
    }
    folders.extend(developer_tools());
    folders
}

pub(super) fn system_information() -> Vec<PathBuf> {
    existing(SYSTEM_INFORMATION)
}

pub(super) fn system_variables() -> Vec<(&'static str, String)> {
    env::var(DEVELOPER_VARIABLE)
        .map(|folder| (DEVELOPER_VARIABLE, folder))
        .into_iter()
        .collect()
}

fn program_subfolders(prefix: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(prefix) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|folder| {
            folder.is_dir()
                && !folder.ends_with(DATA_FOLDER)
                && !PREFIXES.iter().any(|other| folder == Path::new(other))
        })
        .collect()
}

/// The chosen Xcode or command line tools. Xcode needs its whole `Contents` folder.
fn developer_tools() -> Option<PathBuf> {
    let chosen = env::var_os(DEVELOPER_VARIABLE)
        .map(PathBuf::from)
        .filter(|folder| folder.is_absolute())
        .or_else(|| fs::canonicalize(SELECTED_DEVELOPER_FOLDER).ok())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DEVELOPER_FOLDER));
    let folder = fs::canonicalize(chosen).ok()?;
    let contents = folder
        .ancestors()
        .find(|ancestor| ancestor.ends_with("Contents"));
    let folder = contents.map_or(folder.clone(), Path::to_path_buf);
    // Another folder in the variable would open files that are no developer tools.
    let has_tools = folder.join("usr/bin/xcrun").is_file()
        || folder.join("Developer/usr/bin/xcodebuild").is_file()
        || folder.join("usr/bin/clang").is_file();
    has_tools.then_some(folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn homebrew_programs_are_granted_but_not_its_data() {
        let prefix = tempfile::tempdir().unwrap();
        for folder in ["bin", "Cellar", "var"] {
            fs::create_dir(prefix.path().join(folder)).unwrap();
        }
        fs::write(prefix.path().join("README.md"), "").unwrap();
        let mut found = program_subfolders(prefix.path());
        found.sort();
        assert_eq!(
            found,
            ["Cellar", "bin"].map(|folder| prefix.path().join(folder))
        );
    }

    #[test]
    fn system_folders_do_not_lead_to_the_files_of_the_user() {
        let programs = system_programs();
        for folder in ["/usr/bin", "/System/Library", "/bin"] {
            assert!(programs.contains(&PathBuf::from(folder)), "{folder}");
        }
        for file in ["/System/Volumes/Data/Users", "/Users", "/private/var"] {
            assert!(
                !programs
                    .iter()
                    .any(|folder| Path::new(file).starts_with(folder)),
                "{file}"
            );
        }
    }
}
