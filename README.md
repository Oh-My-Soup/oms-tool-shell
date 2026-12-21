# oms-tool-shell

Shell tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It runs a command with `/bin/sh -c` in the workspace, with a timeout and a cap on captured output.

## Use

```bash
oms-next module enable shell --apply
```

It exposes one tool, `shell`:

- Timeout: 30 seconds by default, 5 minutes at most.
- Output: stdout and stderr share a 64 KiB cap by default, 512 KiB at most.
- Commands containing forbidden control characters are refused. Other detected risks are reported in the result and do not block the command.
- The terminal UI asks before every command unless you pass `--auto-approve` or `--yolo`. The prompt does not show the command.
- `oms-next run` and `oms-next acp` refuse commands unless you pass `--auto-approve` (or `--yolo` with `run`).

The enable command also adds `shell` to the `tools` config key. If you pass `--tools`, include `shell`. It is skipped when `oms-next` is launched from `$HOME`.

## Permissions

- Processes: a POSIX shell, declared without network access
- Files: read and list the workspace, and write to it (up to 16 MiB)

When built into `oms-next`, commands run with a cleared environment but without an OS sandbox, so these limits are not enforced on the command. The standalone `oms-tool-shell` binary accepts `--confined` to use OS confinement.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-engine` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
