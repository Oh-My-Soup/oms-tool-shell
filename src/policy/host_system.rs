//! The system that runs a command. It decides which file a program name leads to.

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostSystem {
    /// Linux and other systems whose file names are case-sensitive.
    Linux,
    Macos,
    /// Windows with the bash of Git for Windows.
    Windows,
}

/// Endings that Windows adds when it looks for a program.
const WINDOWS_PROGRAM_SUFFIXES: &[&str] = &[".exe", ".com", ".cmd", ".bat"];

impl HostSystem {
    pub(super) const CURRENT: Self = if cfg!(windows) {
        Self::Windows
    } else if cfg!(target_os = "macos") {
        Self::Macos
    } else {
        Self::Linux
    };

    /// The name of the program that `token` runs, without its folder. Where the file system ignores
    /// case, `/usr/bin/SUDO` is `sudo`, and on Windows `C:\Windows\System32\CMD.EXE` is `cmd`.
    pub(super) fn program_name(self, token: &str) -> Cow<'_, str> {
        // `zsh` replaces `=rm` by the path of `rm`.
        let token = token.strip_prefix('=').unwrap_or(token);
        match self {
            Self::Linux => Cow::Borrowed(token.rsplit('/').next().unwrap_or(token)),
            Self::Macos => Cow::Owned(fold_case(token.rsplit('/').next().unwrap_or(token))),
            Self::Windows => {
                let mut name = fold_case(token.rsplit(['/', '\\']).next().unwrap_or(token));
                if let Some(stem) = WINDOWS_PROGRAM_SUFFIXES
                    .iter()
                    .find_map(|suffix| name.strip_suffix(suffix))
                    .filter(|stem| !stem.is_empty())
                {
                    name.truncate(stem.len());
                }
                Cow::Owned(name)
            }
        }
    }
}

impl Default for HostSystem {
    fn default() -> Self {
        Self::CURRENT
    }
}

/// Upper case first, because a letter such as `ſ` has only an upper case form in ASCII.
fn fold_case(name: &str) -> String {
    name.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_names_follow_the_rules_of_the_system() {
        for (system, token, name) in [
            (HostSystem::Linux, "/usr/bin/SUDO", "SUDO"),
            (HostSystem::Linux, "rm.exe", "rm.exe"),
            (HostSystem::Linux, "=rm", "rm"),
            (HostSystem::Macos, "/usr/bin/SUDO", "sudo"),
            (HostSystem::Macos, "\u{17f}udo", "sudo"),
            (HostSystem::Macos, "rm.exe", "rm.exe"),
            (HostSystem::Windows, r"C:\Windows\System32\CMD.EXE", "cmd"),
            (
                HostSystem::Windows,
                "/c/Windows/System32/format.com",
                "format",
            ),
            (HostSystem::Windows, "npm.cmd", "npm"),
            (HostSystem::Windows, ".exe", ".exe"),
        ] {
            assert_eq!(system.program_name(token), name, "{system:?} {token}");
        }
    }
}
