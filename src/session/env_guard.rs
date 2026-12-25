//! Environment variable security classification shared by persistent shell sessions,
//! `direnv` `.envrc` preflight loading, and process spawning.

/// Environment variables managed by the shell runtime or OS sandbox that must never be persisted
/// across calls as user session exports.
const EPHEMERAL_ENV_VARS: &[&str] = &[
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "PPID",
    "IFS",
    "OPTIND",
    "OPTARG",
    "PS1",
    "PS2",
    "PS4",
    "LINENO",
    "RANDOM",
    "SECONDS",
    "TMPDIR",
    "TMP",
    "TEMP",
    "GIT_CONFIG_GLOBAL",
    "OMS_SHELL_COMMAND",
    "BASH_EXECUTION_STRING",
    "FUNCNAME",
    "XCRUN_DB",
];

/// Returns `true` if `name` is an ephemeral shell/runtime variable that should not be persisted
/// in [`super::ShellSessionState`].
pub(crate) fn is_ephemeral_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    EPHEMERAL_ENV_VARS.contains(&upper.as_str())
}

/// Returns `true` if `name` controls OS sandbox isolation, private temporary storage, private Git
/// config, executable search paths, or shell command delivery and therefore must never be unset or
/// hijacked by `.envrc` preflight or sandboxed session state.
pub(crate) fn is_sandbox_protected_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "TMPDIR"
            | "TMP"
            | "TEMP"
            | "PATH"
            | "HOME"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_SYSTEM"
            | "GIT_CONFIG_NOSYSTEM"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "GIT_CONFIG"
            | "XCRUN_DB"
            | "OMS_SHELL_COMMAND"
    ) || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
}

/// Returns `true` if `name` can trigger automatic code loading, dynamic library injection, shell
/// hooks, interpreter preloading, or VCS/toolchain command execution on otherwise benign commands.
pub(crate) fn is_code_loading_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("BASH_FUNC_")
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
    {
        return true;
    }
    if upper.starts_with("CARGO_TARGET_")
        && (upper.ends_with("_RUNNER") || upper.ends_with("_LINKER"))
    {
        return true;
    }
    matches!(
        upper.as_str(),
        // Shell startup / hook / word-splitting injection
        "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "PROMPT_COMMAND"
            | "SHELLOPTS"
            | "BASHOPTS"
            | "CDPATH"
            | "GLOBIGNORE"
            | "FPATH"
            | "PS4"
            | "IFS"
            // Dynamic loader / libc injection
            | "GCONV_PATH"
            | "GETCONF_DIR"
            | "HOSTALIASES"
            | "LOCALDOMAIN"
            | "LOCPATH"
            | "MALLOC_TRACE"
            | "NIS_PATH"
            | "NLSPATH"
            | "RES_OPTIONS"
            | "RESOLV_HOST_CONF"
            | "LIBPATH"
            | "SHLIB_PATH"
            | "GLIBC_TUNABLES"
            // Git / SSH command execution hooks
            | "GIT_SSH"
            | "GIT_SSH_COMMAND"
            | "GIT_EXEC_PATH"
            | "GIT_TEMPLATE_DIR"
            | "GIT_EXTERNAL_DIFF"
            | "GIT_EDITOR"
            | "GIT_SEQUENCE_EDITOR"
            | "GIT_PAGER"
            | "GIT_ASKPASS"
            | "GIT_PROXY_COMMAND"
            | "GIT_CONFIG"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_SYSTEM"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "SSH_ASKPASS"
            // Interpreter / runtime / toolchain preload hooks
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "PYTHONSTARTUP"
            | "PYTHONPATH"
            | "PYTHONHOME"
            | "PERL5OPT"
            | "PERL5LIB"
            | "PERLLIB"
            | "RUBYOPT"
            | "RUBYLIB"
            | "JAVA_TOOL_OPTIONS"
            | "_JAVA_OPTIONS"
            | "JDK_JAVA_OPTIONS"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
            | "DOTNET_STARTUP_HOOKS"
            | "COR_PROFILER"
            | "CORECLR_PROFILER"
            | "CORECLR_ENABLE_PROFILING"
            | "PHP_INI_SCAN_DIR"
            | "PHPRC"
            | "OPENSSL_CONF"
            | "OPENSSL_ENGINES"
            | "OPENSSL_MODULES"
    )
}

/// Returns `true` if `name` redirects Git repositories, compilers, build tools, editors, pagers,
/// or credential/toolchain configs and therefore must not be imported from `.envrc` / `.env`
/// preflight files, while remaining allowed as an explicit export in a persistent shell session
/// (for example `export CC=clang` or `export GOPATH=...`).
pub(crate) fn is_envrc_restricted_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        // Git repository & SSH configuration redirections
        "GIT_DIR"
            | "GIT_WORK_TREE"
            | "GIT_COMMON_DIR"
            | "GIT_INDEX_FILE"
            | "GIT_OBJECT_DIRECTORY"
            | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
            | "SSH_CONFIG"
            // Build, compiler, editor, pager, and credential/config redirections
            | "RUSTC"
            | "CC"
            | "CARGO_BUILD_RUSTC"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CARGO_BUILD_RUSTFLAGS"
            | "GOFLAGS"
            | "NPM_CONFIG_SCRIPT_SHELL"
            | "PYTHONUSERBASE"
            | "XDG_CONFIG_HOME"
            | "CXX"
            | "LD"
            | "AR"
            | "MAKEFLAGS"
            | "GNUMAKEFLAGS"
            | "PAGER"
            | "MANPAGER"
            | "EDITOR"
            | "VISUAL"
            | "BROWSER"
            | "AWS_CONFIG_FILE"
            | "AWS_SHARED_CREDENTIALS_FILE"
            | "CURL_HOME"
            | "WGETRC"
            | "NPM_CONFIG_USERCONFIG"
            | "PIP_CONFIG_FILE"
            | "CARGO_HOME"
            | "RUSTUP_HOME"
            | "GOPATH"
            | "GOBIN"
    )
}
