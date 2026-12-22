# oms-tool-shell

Shell tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It runs a command with `/bin/sh -c` in the workspace, with a timeout and a cap on captured output.

## Use

```bash
oms-next module enable shell --apply
```

It exposes one tool, `shell`:

- Timeout: 30 seconds by default, 5 minutes at most. On timeout or cancellation, the shell and the processes it started are killed, except those that moved to their own process group or session.
- Output: stdout and stderr share a 64 KiB cap by default, 512 KiB at most.
- Commands cannot prompt on the terminal. One that tries, such as `sudo` asking for a password, stops until the timeout.
- Background processes keep running after the command exits normally. Their later output is not collected. If one still had the output open, the result says so and sets `output_incomplete`.
- Commands containing forbidden control characters are refused. Other detected risks are reported in the result and do not block the command. A command that is too long or too deeply nested to analyze fully is reported as critical.
- The terminal UI asks before every command unless you pass `--auto-approve` or `--yolo`. The prompt shows the command with secrets redacted. Long commands are cut, with a note of how many bytes are missing. All arguments together show at most 4 KiB.
- `oms-next run` and `oms-next acp` refuse commands unless you pass `--auto-approve` (or `--yolo` with `run`).

The enable command also adds `shell` to the `tools` config key. If you pass `--tools`, include `shell`. It is skipped when `oms-next` is launched from `$HOME`.

## Permissions

- Processes: a POSIX shell, declared without network access
- Files: read and list the workspace, and write to it (up to 16 MiB)

When built into `oms-next`, commands run with a cleared environment but without an OS sandbox, so these limits are not enforced on the command. The standalone `oms-tool-shell` binary accepts `--confined` to use OS confinement.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
