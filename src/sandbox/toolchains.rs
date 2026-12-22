//! System folders and installed toolchains that a sandboxed command may read and run.
//!
//! Toolchains are often in the home directory. Only folders without credentials are listed, so
//! for example the registry tokens in `~/.cargo/credentials.toml` stay hidden.

#[cfg(not(any(target_os = "macos", windows)))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

use std::{
    borrow::Cow,
    env,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
};

use oms_confinement::default_search_path;
use oms_platform_user::home_dir;

#[cfg(not(any(target_os = "macos", windows)))]
use self::linux::{system_information, system_programs, system_variables};
#[cfg(target_os = "macos")]
use self::macos::{system_information, system_programs, system_variables};
#[cfg(windows)]
use self::windows::{system_information, system_programs, system_variables};
use super::{PATH_SEPARATOR, add_if_absent};

const RESOLVER_CONFIG: &str = "/etc/resolv.conf";

/// Where one toolchain is installed.
struct ToolchainRoot {
    /// Variable that names the root. It is passed on, because `HOME` is not the home directory of
    /// the user in a command.
    variable: Option<&'static str>,
    /// Root below the home directory if the variable is not set.
    default_root: &'static str,
    /// Folders below the root that have no credentials.
    folders: &'static [&'static str],
}

const fn toolchain(
    variable: Option<&'static str>,
    default_root: &'static str,
    folders: &'static [&'static str],
) -> ToolchainRoot {
    ToolchainRoot {
        variable,
        default_root,
        folders,
    }
}

const WHOLE_ROOT: &[&str] = &[""];

const TOOLCHAINS: &[ToolchainRoot] = &[
    toolchain(Some("CARGO_HOME"), ".cargo", &["bin", "git", "registry"]),
    toolchain(Some("RUSTUP_HOME"), ".rustup", WHOLE_ROOT),
    toolchain(Some("NVM_DIR"), ".nvm", WHOLE_ROOT),
    toolchain(Some("VOLTA_HOME"), ".volta", WHOLE_ROOT),
    toolchain(Some("PYENV_ROOT"), ".pyenv", WHOLE_ROOT),
    toolchain(Some("RBENV_ROOT"), ".rbenv", WHOLE_ROOT),
    toolchain(Some("ASDF_DATA_DIR"), ".asdf", WHOLE_ROOT),
    toolchain(None, ".bun", WHOLE_ROOT),
    toolchain(None, ".deno", &["bin"]),
    toolchain(None, ".elan", WHOLE_ROOT),
    toolchain(None, ".fnm", WHOLE_ROOT),
    toolchain(None, ".ghcup", WHOLE_ROOT),
    toolchain(None, ".local/bin", WHOLE_ROOT),
    toolchain(None, ".local/share/fnm", WHOLE_ROOT),
    toolchain(None, ".local/share/mise", &["installs", "shims"]),
    toolchain(None, ".local/share/uv", &["python", "tools"]),
    toolchain(None, ".sdkman", &["candidates"]),
    toolchain(None, "go", &["bin"]),
];

/// Existing folders and the variables that lead to them.
#[derive(Debug, Default)]
pub(super) struct Toolchains {
    /// Files and folders that can only be read.
    pub(super) readable: Vec<PathBuf>,
    /// Folders that can be read and whose programs can be run.
    pub(super) executable: Vec<PathBuf>,
    variables: Vec<(&'static str, String)>,
    search_path: Vec<String>,
}

impl Toolchains {
    pub(super) fn of_current_user(allow_network: bool) -> Self {
        let mut found = Self::find(home_dir().as_deref(), host_variable);
        // This is often a link to a file of a local resolver in /run.
        if allow_network {
            found.readable.extend(fs::canonicalize(RESOLVER_CONFIG));
        }
        found
    }

    fn find(home: Option<&Path>, variable: impl Fn(&str) -> Option<OsString>) -> Self {
        let home = home.filter(|home| home.is_absolute());
        let mut found = Self {
            readable: system_information(),
            variables: system_variables(),
            ..Self::default()
        };
        let mut toolchain_folders = Vec::new();
        for toolchain in TOOLCHAINS {
            let configured = toolchain
                .variable
                .and_then(&variable)
                .map(PathBuf::from)
                .filter(|root| root.is_absolute());
            let Some(root) =
                configured.or_else(|| home.map(|home| home.join(toolchain.default_root)))
            else {
                continue;
            };
            if !root.is_dir() {
                continue;
            }
            if let (Some(name), Some(value)) = (toolchain.variable, root.to_str()) {
                found.variables.push((name, value.to_owned()));
            }
            if toolchain.variable == Some("CARGO_HOME") {
                found.readable.extend(
                    ["config.toml", "config"]
                        .map(|name| root.join(name))
                        .into_iter()
                        .filter(|file| is_free_of_credentials(file)),
                );
            }
            toolchain_folders.extend(
                toolchain
                    .folders
                    .iter()
                    .map(|folder| root.join(folder))
                    .filter(|folder| folder.is_dir()),
            );
        }

        // A link could make one of these folders the home directory or one of its parents.
        let real_home = home.and_then(|home| fs::canonicalize(home).ok());
        let hides_home = |folder: &PathBuf| match (fs::canonicalize(folder), &real_home) {
            (Ok(folder), Some(home)) => !home.starts_with(folder),
            (Ok(_), None) => true,
            (Err(_), _) => false,
        };
        found.executable = system_programs();
        found.executable.retain(hides_home);
        toolchain_folders.retain(hides_home);
        found.search_path = program_folders(
            &found.executable,
            &toolchain_folders,
            variable("PATH").as_deref(),
        );
        found.executable.extend(toolchain_folders);
        found
    }

    /// `env` with the variables of the toolchains and a `PATH` that leads to them. Other variables
    /// that are already in `env` stay as they are.
    pub(super) fn add_to_env(&self, env: &[(String, String)]) -> Vec<(String, String)> {
        let configured_path = env.iter().find(|(name, _)| name == "PATH").map_or_else(
            || Cow::Owned(default_search_path()),
            |(_, value)| Cow::Borrowed(value.as_str()),
        );
        let mut folders: Vec<&str> = self.search_path.iter().map(String::as_str).collect();
        for folder in configured_path.split(PATH_SEPARATOR) {
            if !folders.contains(&folder) {
                folders.push(folder);
            }
        }

        let search_path = folders.join(&PATH_SEPARATOR.to_string());
        let mut combined = vec![("PATH".to_owned(), search_path)];
        combined.extend(env.iter().filter(|(name, _)| name != "PATH").cloned());
        for (name, value) in &self.variables {
            add_if_absent(&mut combined, name, value);
        }
        combined
    }
}

fn host_variable(name: &str) -> Option<OsString> {
    env::var_os(name)
}

/// The folders of `host_path` that a command can use, then those of the toolchains. The first part
/// keeps the choice between several versions of a toolchain.
fn program_folders(
    system: &[PathBuf],
    toolchains: &[PathBuf],
    host_path: Option<&OsStr>,
) -> Vec<String> {
    let allowed: Vec<PathBuf> = system
        .iter()
        .chain(toolchains)
        .filter_map(|folder| fs::canonicalize(folder).ok())
        .collect();
    let from_host = host_path
        .into_iter()
        .flat_map(env::split_paths)
        .filter(|folder| {
            folder.is_absolute()
                && fs::canonicalize(folder)
                    .is_ok_and(|real| allowed.iter().any(|allowed| real.starts_with(allowed)))
        });
    let from_toolchains = toolchains.iter().flat_map(|folder| {
        let has_programs = folder
            .file_name()
            .is_some_and(|name| name == "bin" || name == "shims");
        has_programs
            .then(|| folder.clone())
            .into_iter()
            .chain(["bin", "shims"].map(|name| folder.join(name)))
            .filter(|folder| folder.is_dir())
    });

    let mut folders: Vec<String> = Vec::new();
    for folder in from_host.chain(from_toolchains) {
        let usable = folder
            .to_str()
            .filter(|folder| !folder.contains(PATH_SEPARATOR));
        if let Some(folder) = usable {
            let folder = folder.trim_end_matches('/');
            if !folders.iter().any(|known| known == folder) {
                folders.push(folder.to_owned());
            }
        }
    }
    folders
}

#[cfg(not(windows))]
fn existing(paths: &[&str]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(PathBuf::from)
        .filter(|path| path.exists())
        .collect()
}

/// Whether a Cargo configuration file can be shown to a command. It may hold registry tokens, and
/// proxy addresses with a password.
fn is_free_of_credentials(file: &Path) -> bool {
    fs::read_to_string(file).is_ok_and(|text| {
        let text = text.to_ascii_lowercase();
        !["token", "secret", "password"]
            .iter()
            .any(|word| text.contains(word))
            && !text.split("://").skip(1).any(|address| {
                address
                    .split(['/', '"', '\'', '\n'])
                    .next()
                    .and_then(|authority| authority.split_once('@'))
                    .is_some_and(|(user, _)| user.contains(':'))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn value<'env>(env: &'env [(String, String)], name: &str) -> Option<&'env str> {
        env.iter()
            .find(|(existing, _)| existing == name)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn only_folders_without_credentials_are_found_in_the_home_directory() {
        let home = tempfile::tempdir().unwrap();
        for file in [
            ".cargo/bin/cargo",
            ".cargo/registry/cache/crate",
            ".cargo/credentials.toml",
            ".local/share/uv/credentials/token",
            ".local/share/uv/python/bin/python",
            ".rustup/settings.toml",
            ".ssh/id_ed25519",
            ".oms/agent/keys",
        ] {
            write(&home.path().join(file), "");
        }
        write(
            &home.path().join(".cargo/config.toml"),
            "[build]\njobs = 2\n",
        );

        let found = Toolchains::find(Some(home.path()), |_| None);
        let in_home = |paths: &[PathBuf]| -> Vec<String> {
            paths
                .iter()
                .filter_map(|path| path.strip_prefix(home.path()).ok())
                .map(|path| {
                    let path = path.to_string_lossy().replace('\\', "/");
                    path.trim_end_matches('/').to_owned()
                })
                .collect()
        };
        assert_eq!(
            in_home(&found.executable),
            [
                ".cargo/bin",
                ".cargo/registry",
                ".rustup",
                ".local/share/uv/python"
            ]
        );
        assert_eq!(in_home(&found.readable), [".cargo/config.toml"]);
    }

    #[test]
    fn a_cargo_configuration_with_credentials_is_not_readable() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        for (text, expected) in [
            ("[build]\nrustflags = [\"-Dwarnings\"]\n", true),
            ("[http]\nproxy = \"http://proxy.example:8080\"\n", true),
            ("[http]\nproxy = \"http://user:pw@proxy.example\"\n", false),
            ("[registries.mine]\nTOKEN = \"x\"\n", false),
        ] {
            write(&file, text);
            assert_eq!(is_free_of_credentials(&file), expected, "{text}");
        }
        assert!(!is_free_of_credentials(&dir.path().join("missing")));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_home_directory_is_not_a_toolchain() {
        let home = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(home.path(), home.path().join(".bun")).unwrap();
        std::os::unix::fs::symlink("/", home.path().join(".nvm")).unwrap();
        let found = Toolchains::find(Some(home.path()), |_| None);
        assert!(
            !found
                .executable
                .iter()
                .any(|folder| folder.starts_with(home.path())),
            "{:?}",
            found.executable
        );
    }

    #[test]
    fn the_environment_leads_to_the_toolchains_that_the_host_uses() {
        let home = tempfile::tempdir().unwrap();
        let cargo = home.path().join("custom-cargo");
        let node = home.path().join(".nvm/versions/node/v22/bin");
        write(&cargo.join("bin/cargo"), "");
        write(&node.join("node"), "");
        write(&home.path().join("private/bin/tool"), "");
        let host_path = env::join_paths([
            home.path().join("private/bin"),
            node.clone(),
            PathBuf::from("relative/bin"),
        ])
        .unwrap();
        let found = Toolchains::find(Some(home.path()), |name| match name {
            "PATH" => Some(host_path.clone()),
            "CARGO_HOME" => Some(cargo.clone().into_os_string()),
            _ => None,
        });

        let configured = [
            ("PATH".to_owned(), "/configured/bin".to_owned()),
            ("CARGO_HOME".to_owned(), "/configured/cargo".to_owned()),
        ];
        let env = found.add_to_env(&configured);
        let path = value(&env, "PATH").unwrap();
        let folders: Vec<&str> = path.split(PATH_SEPARATOR).collect();
        assert_eq!(folders.first().copied(), node.to_str());
        assert_eq!(folders.last().copied(), Some("/configured/bin"));
        assert!(folders.contains(&cargo.join("bin").to_str().unwrap()));
        assert!(!path.contains("private"), "{path}");
        assert!(!path.contains("relative"), "{path}");
        assert_eq!(value(&env, "CARGO_HOME"), Some("/configured/cargo"));

        let env = found.add_to_env(&[]);
        assert_eq!(value(&env, "CARGO_HOME"), cargo.to_str());
        let path: Vec<PathBuf> = env::split_paths(value(&env, "PATH").unwrap()).collect();
        // Folders that occur twice are left out, so the text can differ on Windows.
        for folder in env::split_paths(&default_search_path()) {
            assert!(path.contains(&folder), "{}", folder.display());
        }
    }
}
