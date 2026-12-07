# Changelog

## v0.1.0 — 2026-12-07

First release.

- `rex add <target> [command...]` starts a pane on a private tmux server (`tmux -L rex`) running ssh, `kubectl exec`,
  `docker exec` or a local `$SHELL`; `rex attach` lets a human log in once.
- `rex <target> <command>` runs a command in that shell and returns its output and exit code. `cd` and `export` persist
  between calls; stdin is `/dev/null`; calls to one target are serialized.
- `-t <secs>` timeout (default 300 s): sends C-c, prints partial output, exits 124. Missing target or closed connection: 255.
- `rex ls`, `rex rm`, `rex version`.
- Static binaries for Linux and macOS, amd64 and arm64, with SHA-256 checksums. Tested in CI on Linux only.
