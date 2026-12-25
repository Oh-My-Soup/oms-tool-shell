# oms-tool-shell

Shell tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It runs a command with a POSIX shell in the workspace, in a sandbox, with a timeout and a cap on captured output. It works on Linux, macOS and Windows. Windows has no sandbox for it.

## Use

```bash
oms-next module enable shell --apply
```

It exposes `shell` by default, and optionally mounts `wait` alongside it when background job management is enabled by the host (or via `--enable-background-jobs` on the standalone binary):

- Timeout: 30 seconds by default, 5 minutes at most. On timeout or cancellation, the shell and the processes it started are killed. Without the sandbox, those that moved to their own process group or session are not.
- Environment: a few fixed variables, plus those that lead to your toolchains, and on Windows the variables of the system. A command without the sandbox also gets your `HOME`, Git configuration and SSH agent, so commits and pushes work as in your terminal.
- Output: stdout and stderr share a 64 KiB cap by default, 512 KiB at most. Optional streaming capture supports middle-elision, per-line column caps, and private, redacted `local://<id>.log` spill artifacts when both a scratch directory and a secret redactor are attached by the host.
- Terminal control sequences are removed from the output.
- By default, commands cannot prompt on the terminal. Without the sandbox, one that tries, such as `sudo` asking for a password, stops until the timeout. Hosts that attach a PTY controller may enable `enable_pty` (`pty: true`, unsandboxed only) for interactive terminal programs.
- By default, background processes in the sandbox are killed when the command exits. Without the sandbox, they keep running and their later output is not collected; if one still had the output open, the result says so and sets `output_incomplete`. When a host enables `enable_background_jobs` and mounts `wait`, `shell` exposes `name`, `ready`, and `auto_background_ms`, and `wait` lets the model await new completions/readiness, read bounded job output (`action: "read_output"`), or cancel jobs/services (`action: "cancel"`).
- Commands containing forbidden control characters are refused. Other detected risks are reported in the result and do not block the command unless configured policy guards (`BashPatternPolicy` `deny`/`prompt`, `GitGuardPolicy`, `ToolRedirectPolicy`, `ApplyPatchPolicy`) refuse them. A `prompt` rule refuses the command like a `deny` rule, because the tool cannot ask about a single command. A command that is too long or too deeply nested to analyze fully, or that shells read differently, for example because of a quote without a clear end, is reported as critical.
- Optional persistent shell sessions (`persistent_session: true`) preserve workspace-confined `cwd`, exported variables, aliases, and functions across calls within a bounded replay budget, keeping sandboxed and unsandboxed session states strictly separate. With such a session, a command that shells read differently is refused, because a part of it could switch off the capture. Optional workspace-confined `direnv` preflight loads only explicitly allowlisted variable names from trusted `.envrc` files.
- The terminal UI asks before every command unless you pass `--auto-approve` or `--yolo`. The prompt shows the command with secrets redacted. Long commands are cut, with a note of how many bytes are missing. All arguments together show at most 4 KiB.
- `oms-next run` and `oms-next acp` refuse commands unless you pass `--auto-approve` (or `--yolo` with `run`).

The enable command also adds `shell` to the `tools` config key. If you pass `--tools`, include `shell`. It is skipped when `oms-next` is launched from `$HOME`.

## Shell

Linux and macOS use `/bin/sh`. Windows needs [Git for Windows](https://gitforwindows.org), and its `bash.exe` runs the commands. It is found through the registry, or next to the `git.exe` in your `PATH`. The `bash.exe` in `System32` is not used, because it starts WSL, which sees other files.

To use another shell, set its full path in the `config.toml` of `oms-next`:

```toml
shell_program = 'D:\Tools\Git\bin\bash.exe'
```

If there is no shell, every call returns an error that says what to install or set.

On Windows a command can have at most 32,000 characters. Commands for `cmd` and `wsl` are not analyzed there, and commands for `powershell` and `pwsh` on no system, so they are always reported as critical.

## Sandbox

Commands run in a sandbox by default: Landlock and seccomp on Linux, Seatbelt on macOS. Windows has none for the shell, see [Windows](#windows). A command can:

- read, write and run files in the workspace, and in a private directory that `TMPDIR` names and that is deleted after the call
- read and run what is installed in `/usr`, `/bin`, `/lib`, `/opt` and `/nix/store`, and read `/etc`. On macOS also the system frameworks and the Xcode or command line tools chosen with `xcode-select`, but not the `var` folders of Homebrew and MacPorts
- read and run toolchains in the home directory, such as `~/.cargo`, `~/.rustup`, `~/.bun`, `~/.nvm`, `~/.pyenv` and `~/.local/bin`, without the files that hold credentials
- start processes

It has no network and cannot open other files, such as `~/.ssh` or `/tmp`. A call can ask for more, and the title of the approval prompt then says `NETWORK` or `NO SANDBOX`:

| Argument | Effect |
| --- | --- |
| `network: true` | Network access. Local sockets, such as D-Bus and Docker, stay blocked |
| `unsandboxed: true` | No sandbox: all files, the network and local services |

If a command fails and the sandbox may be the reason, the result says so and names the argument.

With `--auto-approve` or `--yolo` nobody sees what a call asks for, so `unsandboxed: true` is refused. If you want commands without the sandbox there, turn it off yourself:

```toml
shell_sandbox = "off"
```

This key in the `config.toml` of `oms-next` runs every command without the sandbox. If the system cannot provide the sandbox, sandboxed commands are refused, and the error names this setting. That also happens on macOS if OMS itself runs in a sandbox. The standalone `oms-tool-shell` binary takes `--sandbox workspace` (the default, same as `--confined`) or `--sandbox off`, and `--enable-background-jobs` to mount `wait` alongside `shell` with RPC-bounded wait windows.

### Windows

The bash of Git for Windows does not run in a Windows sandbox. A sandboxed call is therefore refused, and the error names `shell_sandbox = "off"`. Until you set that, a command runs only if the call sets `unsandboxed: true` and you approve it.

### Limits to know

On Linux and macOS:

- Toolchain folders are read-only, so `cargo build --offline` works, but downloading new crates to `~/.cargo` needs `unsandboxed: true`. If `~/.cargo/config.toml` seems to contain a token or password, it is hidden, and Cargo then stops with an error.
- Git gets your name, email, default branch, `safe.directory` and Git LFS settings, but not the rest of `~/.gitconfig`. Commits are therefore not signed, unless the repository itself asks for it.
- A Git worktree or a subdirectory of a repository has its Git data outside the workspace, so Git commands there need `unsandboxed: true`.
- `ps` and debuggers do not work. Python's `multiprocessing` locks, queues and pools and `ProcessPoolExecutor` fail with `PermissionError`.
- A command can change files in the workspace that run later outside the sandbox, such as Git hooks and build scripts.
- If `oms-next` itself is killed with SIGKILL, for example when memory runs out, the private directory stays in the temporary folder as `oms-shell-*`.

Only on Linux:

- A command can change the mode, owner and timestamps of any file that you own, because Landlock does not cover this. It cannot read or write the content.
- `/proc` is hidden except for hardware and kernel facts. `/dev/shm` is hidden too, because it holds the shared memory of other programs.
- If `oms-next` is killed with SIGKILL, only the shell ends with it. Its other processes keep running in the sandbox until they finish.
- Before Linux 6.12, a command cannot end a single background process with `kill`.

Only on macOS:

- The sandbox needs macOS 14.4 or later. On older versions, sandboxed commands are refused.
- `/usr/bin/git`, `cc` and other Apple tools use a copy of your `xcrun` cache. If a tool is not in it and Xcode is selected, each call that uses the tool first looks it up, which can take several seconds. Running the tool once in your terminal avoids that.
- `sudo` and other setuid programs do not run. The keychain, `open`, AppleScript and launchd jobs cannot be reached.
- If `oms-next` is killed with SIGKILL, the process group of the shell ends with it. Processes that moved to another group or session keep running in the sandbox until they finish.

## Permissions

- Processes: a POSIX shell, without network access unless the call asks for it
- Files: read, list and write the workspace, or the whole file system for a command without the sandbox

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
