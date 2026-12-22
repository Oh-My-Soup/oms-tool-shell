//! A private Git configuration, because a sandboxed command cannot read the one of the user.
//!
//! The user's file can name credential helpers, signing keys and programs in the home directory,
//! which do not work in the sandbox. Only settings that a commit or a checkout needs are copied.

use std::{
    env,
    fmt::Write as _,
    fs,
    future::pending,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_confinement::{CaptureEnd, StdioConfig, capture_output, spawn_clean_env};

use super::PATH_SEPARATOR;

const GIT_PROGRAM: &str = if cfg!(windows) { "git.exe" } else { "git" };

/// Identity, default branch, trusted folders and the Git LFS filter.
const COPIED_SETTINGS: &str =
    r"^(user\.(name|email)|init\.defaultbranch|safe\.directory|filter\.lfs\..*)$";

/// Maintenance that detaches itself would be killed at the end of the call.
const FOREGROUND_MAINTENANCE: &str =
    "[maintenance]\n\tautoDetach = false\n[gc]\n\tautoDetach = false\n";

const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SETTINGS_BYTES: usize = 64 * 1024;

/// A Git program that a sandboxed command cannot have written.
pub(super) struct UserGit {
    program: PathBuf,
    /// The folders of the search path outside the workspace.
    search_path: String,
}

/// Find Git in `search_path`, but only outside `workspace`. Commands can write programs there, and
/// this one runs without the sandbox.
pub(super) fn find_git(search_path: &str, workspace: &Path) -> Option<UserGit> {
    let workspace = fs::canonicalize(workspace).ok()?;
    let is_outside =
        |path: &Path| fs::canonicalize(path).is_ok_and(|real| !real.starts_with(&workspace));
    let folders: Vec<&str> = search_path
        .split(PATH_SEPARATOR)
        .filter(|folder| {
            let folder = Path::new(folder);
            folder.is_absolute() && is_outside(folder)
        })
        .collect();
    let program = folders
        .iter()
        .map(|folder| Path::new(folder).join(GIT_PROGRAM))
        .find(|program| program.is_file() && is_outside(program))?;
    Some(UserGit {
        program,
        search_path: folders.join(&PATH_SEPARATOR.to_string()),
    })
}

/// Write the configuration into `private_dir` and return its path. `cwd` selects the conditional
/// includes of the user.
pub(super) async fn write_private_config(
    private_dir: &Path,
    cwd: &Path,
    git: Option<UserGit>,
) -> io::Result<PathBuf> {
    let settings = match git {
        Some(git) => read_user_settings(cwd, git).await,
        None => Vec::new(),
    };
    let file = private_dir.join("gitconfig");
    fs::write(&file, render_config(&settings))?;
    Ok(file)
}

/// Read the copied settings, or nothing if Git fails.
///
/// Git runs outside the sandbox here. `git config --global` runs no program that the repository in
/// `cwd` could name.
async fn read_user_settings(cwd: &Path, git: UserGit) -> Vec<u8> {
    let mut git_env = vec![("PATH".to_owned(), git.search_path)];
    for name in ["HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"] {
        if let Ok(value) = env::var(name) {
            git_env.push((name.to_owned(), value));
        }
    }
    let args = [
        "config",
        "--global",
        "--includes",
        "--null",
        "--get-regexp",
        COPIED_SETTINGS,
    ];
    let Ok(git) = spawn_clean_env(
        &git.program,
        args,
        Some(cwd),
        &git_env,
        StdioConfig::NullStdinPipedOutputs,
    ) else {
        return Vec::new();
    };
    match capture_output(git, READ_TIMEOUT, MAX_SETTINGS_BYTES, pending()).await {
        Ok(captured)
            if !captured.truncated
                && matches!(captured.end, CaptureEnd::Exited { status, .. } if status.success()) =>
        {
            captured.stdout
        }
        _ => Vec::new(),
    }
}

/// Render the output of `git config --null --get-regexp`, where every entry is a key, a newline
/// and a value.
#[expect(
    clippy::let_underscore_must_use,
    reason = "writing to a String cannot fail"
)]
fn render_config(settings: &[u8]) -> String {
    let mut config = FOREGROUND_MAINTENANCE.to_owned();
    for entry in settings.split(|byte| *byte == 0) {
        let Ok(entry) = str::from_utf8(entry) else {
            continue;
        };
        let Some((key, value)) = entry.split_once('\n') else {
            continue;
        };
        let Some((section, rest)) = key.split_once('.') else {
            continue;
        };
        let _ = match rest.rsplit_once('.') {
            Some((subsection, name)) => {
                write!(config, "[{section} \"{}\"]\n\t{name}", escape(subsection))
            }
            None => write!(config, "[{section}]\n\t{rest}"),
        };
        let _ = writeln!(config, " = \"{}\"", escape(value));
    }
    config
}

fn escape(text: &str) -> String {
    text.replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('\n', r"\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn git_is_not_taken_from_the_workspace() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let planted = workspace.join(".cargo/bin");
        let linked = root.path().join("linked");
        let trusted = root.path().join("trusted");
        for folder in [&planted, &linked, &trusted] {
            fs::create_dir_all(folder).unwrap();
        }
        fs::write(planted.join("git"), "").unwrap();
        fs::write(trusted.join("git"), "").unwrap();
        std::os::unix::fs::symlink(planted.join("git"), linked.join("git")).unwrap();

        let folders = [&planted, &linked, &trusted].map(|folder| folder.to_str().unwrap());
        let git = find_git(&folders.join(":"), &workspace).unwrap();
        assert_eq!(git.program, trusted.join("git"));
        assert_eq!(git.search_path, folders[1..].join(":"));
        assert!(find_git(folders[0], &workspace).is_none());
    }

    #[test]
    fn settings_are_quoted() {
        let settings = b"user.name\nA \"B\" \\ C\0filter.lfs.clean\ngit-lfs clean -- %f\0novalue\0";
        assert_eq!(
            render_config(settings),
            format!(
                "{FOREGROUND_MAINTENANCE}[user]\n\tname = \"A \\\"B\\\" \\\\ C\"\n[filter \"lfs\"]\n\tclean = \"git-lfs clean -- %f\"\n"
            )
        );
        assert_eq!(render_config(b""), FOREGROUND_MAINTENANCE);
    }
}
