//! Finds the bash of Git for Windows. Windows itself has no POSIX shell.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use windows_registry::{CURRENT_USER, LOCAL_MACHINE};

/// Where the installer of Git for Windows records its folder.
const INSTALL_KEYS: &[&str] = &[
    r"SOFTWARE\GitForWindows",
    r"SOFTWARE\WOW6432Node\GitForWindows",
];

/// `bin\bash.exe` sets up the search path for the programs that come with Git.
const BASH_IN_GIT: &[&str] = &[r"bin\bash.exe", r"usr\bin\bash.exe"];

const NOT_FOUND: &str = "no bash was found, and shell commands need one. Install Git for Windows from https://gitforwindows.org, or set `shell_program` in the user config.toml to the full path of a `bash.exe`.";

pub(super) fn default_shell(workspace: &Path) -> Result<PathBuf, String> {
    let search_path = env::var_os("PATH").unwrap_or_default();
    installed_roots()
        .into_iter()
        .chain(
            env::split_paths(&search_path)
                .filter(|folder| folder.is_absolute() && !is_inside(folder, workspace))
                .filter(|folder| folder.join("git.exe").is_file())
                .filter_map(|folder| git_root(&folder)),
        )
        .find_map(|root| bash_in(&root))
        .ok_or_else(|| NOT_FOUND.to_owned())
}

/// `System32\bash.exe` and the one in `WindowsApps` start WSL, which has its own file system and
/// users.
pub(super) fn check_configured(program: &Path) -> Result<(), String> {
    let starts_wsl = program
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|folder| {
            ["System32", "Sysnative", "SysWOW64", "WindowsApps"]
                .iter()
                .any(|name| folder.eq_ignore_ascii_case(name))
        });
    if starts_wsl {
        return Err(format!(
            "`shell_program` in the user config.toml is `{}`, which starts WSL and sees other files than this program. Use the `bash.exe` of Git for Windows.",
            program.display()
        ));
    }
    Ok(())
}

fn installed_roots() -> Vec<PathBuf> {
    [LOCAL_MACHINE, CURRENT_USER]
        .iter()
        .flat_map(|hive| {
            INSTALL_KEYS
                .iter()
                .filter_map(|key| hive.open(key).ok()?.get_string("InstallPath").ok())
        })
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .collect()
}

/// Folders of Git for Windows that have a `bin` of their own.
const FOLDERS_WITH_BIN: &[&str] = &["clangarm64", "mingw32", "mingw64", "usr"];

/// The folder of the Git installation whose `git.exe` is in `git_folder`: `cmd`, `bin`, or a `bin`
/// in one of [`FOLDERS_WITH_BIN`].
fn git_root(git_folder: &Path) -> Option<PathBuf> {
    let is_named = |folder: &Path, names: &[&str]| {
        folder
            .file_name()
            .is_some_and(|found| names.iter().any(|name| found.eq_ignore_ascii_case(name)))
    };
    let parent = git_folder.parent()?;
    let root = if is_named(git_folder, &["bin"]) && is_named(parent, FOLDERS_WITH_BIN) {
        parent.parent()?
    } else if is_named(git_folder, &["bin", "cmd"]) {
        parent
    } else {
        return None;
    };
    Some(root.to_path_buf())
}

fn bash_in(root: &Path) -> Option<PathBuf> {
    program_in(root, BASH_IN_GIT)
}

fn program_in(root: &Path, programs: &[&str]) -> Option<PathBuf> {
    // Every user can create folders in the root of a drive, so a `bin` there proves nothing.
    root.parent()?;
    programs
        .iter()
        .map(|program| root.join(program))
        .find(|program| program.is_file())
}

/// A folder that cannot be resolved counts as inside, so that nothing is taken from it.
fn is_inside(folder: &Path, workspace: &Path) -> bool {
    match (fs::canonicalize(folder), fs::canonicalize(workspace)) {
        (Ok(folder), Ok(workspace)) => folder.starts_with(workspace),
        (Err(_), _) => true,
        (Ok(_), Err(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_is_found_from_every_folder_that_has_git() {
        let root = tempfile::tempdir().unwrap();
        for folder in ["cmd", "bin", r"mingw64\bin"] {
            fs::create_dir_all(root.path().join(folder)).unwrap();
        }
        let bash = root.path().join(r"bin\bash.exe");
        fs::write(&bash, "").unwrap();
        for folder in ["cmd", "bin", r"mingw64\bin"] {
            let found = git_root(&root.path().join(folder)).and_then(|root| bash_in(&root));
            assert_eq!(found.as_ref(), Some(&bash), "{folder}");
        }
    }

    #[test]
    fn folders_outside_the_git_installation_are_not_searched() {
        for (folder, root) in [
            (r"C:\MinGit\cmd", Some(r"C:\MinGit")),
            (r"C:\MinGit\mingw64\bin", Some(r"C:\MinGit")),
            (r"C:\tools\bin", Some(r"C:\tools")),
            (r"C:\tools\shims", None),
        ] {
            assert_eq!(git_root(Path::new(folder)).as_deref(), root.map(Path::new));
        }

        // `C:\` always has this file, so only the rule for drives can refuse it.
        let system_root = PathBuf::from(env::var_os("SystemRoot").unwrap());
        let drive = system_root.parent().unwrap();
        let from_drive = system_root.join(r"System32\cmd.exe");
        let from_drive = from_drive.strip_prefix(drive).unwrap();
        assert!(drive.join(from_drive).is_file());
        assert_eq!(program_in(drive, &[from_drive.to_str().unwrap()]), None);
        assert!(program_in(&system_root, &[r"System32\cmd.exe"]).is_some());
    }

    #[test]
    fn the_bash_of_wsl_is_refused() {
        for program in [
            r"C:\Windows\System32\bash.exe",
            r"c:\windows\system32\BASH.EXE",
            r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\bash.exe",
        ] {
            assert!(check_configured(Path::new(program)).is_err(), "{program}");
        }
        let git = Path::new(r"C:\Program Files\Git\bin\bash.exe");
        assert_eq!(check_configured(git), Ok(()));
    }

    #[test]
    fn folders_of_the_workspace_are_not_searched() {
        let workspace = tempfile::tempdir().unwrap();
        let planted = workspace.path().join("bin");
        fs::create_dir(&planted).unwrap();
        assert!(is_inside(&planted, workspace.path()));
        assert!(is_inside(
            &workspace.path().join("missing"),
            workspace.path()
        ));
        let other = tempfile::tempdir().unwrap();
        assert!(!is_inside(other.path(), workspace.path()));
    }
}
