# oms-tool-shell

Shell tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It runs a command with `/bin/sh -c` in the workspace, in a sandbox, with a timeout and a cap on captured output.

## Use

```bash
oms-next module enable shell --apply
```

It exposes one tool, `shell`:

- Timeout: 30 seconds by default, 5 minutes at most. On timeout or cancellation, the shell and the processes it started are killed. Without the sandbox, those that moved to their own process group or session are not.
- Environment: a few fixed variables, plus those that lead to your toolchains. A command without the sandbox also gets your `HOME`, Git configuration and SSH agent, so commits and pushes work as in your terminal.
- Output: stdout and stderr share a 64 KiB cap by default, 512 KiB at most.
- Terminal control sequences are removed from the output.
- Commands cannot prompt on the terminal. Without the sandbox, one that tries, such as `sudo` asking for a password, stops until the timeout.
- In the sandbox, background processes are killed when the command exits. Without it, they keep running and their later output is not collected. If one still had the output open, the result says so and sets `output_incomplete`.
- Commands containing forbidden control characters are refused. Other detected risks are reported in the result and do not block the command. A command that is too long or too deeply nested to analyze fully is reported as critical.
- The terminal UI asks before every command unless you pass `--auto-approve` or `--yolo`. The prompt shows the command with secrets redacted. Long commands are cut, with a note of how many bytes are missing. All arguments together show at most 4 KiB.
- `oms-next run` and `oms-next acp` refuse commands unless you pass `--auto-approve` (or `--yolo` with `run`).

The enable command also adds `shell` to the `tools` config key. If you pass `--tools`, include `shell`. It is skipped when `oms-next` is launched from `$HOME`.

## Sandbox

Commands run under Landlock and seccomp by default. A command can:

- read, write and run files in the workspace, and in a private directory that `TMPDIR` names and that is deleted after the call
- read and run what is installed in `/usr`, `/bin`, `/lib`, `/opt` and `/nix/store`, and read `/etc`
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

This key in the `config.toml` of `oms-next` runs every command without the sandbox. If the system does not support Landlock and seccomp, sandboxed commands are refused, and the error names this setting. The standalone `oms-tool-shell` binary takes `--sandbox workspace` (the default, same as `--confined`) or `--sandbox off`.

Limits to know:

- Toolchain folders are read-only, so `cargo build --offline` works, but downloading new crates to `~/.cargo` needs `unsandboxed: true`. If `~/.cargo/config.toml` seems to contain a token or password, it is hidden, and Cargo then stops with an error.
- Git gets your name, email, default branch, `safe.directory` and Git LFS settings, but not the rest of `~/.gitconfig`. Commits are therefore not signed, unless the repository itself asks for it.
- A Git worktree or a subdirectory of a repository has its Git data outside the workspace, so Git commands there need `unsandboxed: true`.
- A command can change the mode, owner and timestamps of any file that you own, because Landlock does not cover this. It cannot read or write the content.
- `/proc` is hidden except for hardware and kernel facts, so `ps` does not work. `/dev/shm` is hidden too, because it holds the shared memory of other programs. Python's `multiprocessing` locks, queues and pools and `ProcessPoolExecutor` need it and fail with `PermissionError`. Debuggers and `strace` are blocked.
- If `oms-next` itself is killed with SIGKILL, for example when memory runs out, only the shell ends with it. Its other processes keep running in the sandbox until they finish, and the private directory stays in the temporary folder as `oms-shell-*`.
- Before Linux 6.12, a command cannot end a single background process with `kill`.
- A command can change files in the workspace that run later outside the sandbox, such as Git hooks and build scripts.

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
