# Changelog

## v0.3.0 — 2026-12-16

- `rex hub token -ttl <duration>` makes a caller token that expires. `rex hub ls` shows when.
- `REX_HUB_FILE` names a file that holds the caller credential, when `REX_HUB` is not set. rex reads it on each call.
  With the variable set and no file, a call exits 77.

## v0.2.0 — 2026-12-08

- Remote sessions through a hub: `rex <node>/<target> <cmd>` runs a command in a pane on another machine, with the
  same output, exit codes, timeout and C-c behaviour as a local call. Exit codes 69 (hub or node unavailable) and
  77 (refused) are new.
- `rex serve` runs the hub (its own CA, pinned by every credential); `rex hub invite | token | revoke | ls` manage it.
- `rex join <invite>` enrolls a machine as a node over mutual TLS (its key never leaves it) and starts the node loop;
  `rex node` runs it in the foreground. Nodes dial out, so they need no inbound port.
- Nodes expose only targets marked with `rex share` or `rex add --share`; caller tokens are scoped by
  `<node>/<target>` globs.
- Optional signed requests: `rex keygen` for callers, `rex trust` / `rex untrust` on nodes. A node that trusts keys
  only runs commands signed by them, so a compromised hub cannot forge one.
- Audit logs on the hub and on each node; `rex ls` lists remote targets when `REX_HUB` is set.
- Fix: with tmux 3.4 and later, `rex ls` printed `_` instead of tabs, and nodes found no shared target.
  These tmux versions print control characters in `-F` output as `_`. rex no longer uses tabs in its tmux formats.

## v0.1.0 — 2026-12-07

First release.

- `rex add <target> [command...]` starts a pane on a private tmux server (`tmux -L rex`) running ssh, `kubectl exec`,
  `docker exec` or a local `$SHELL`; `rex attach` lets a human log in once.
- `rex <target> <command>` runs a command in that shell and returns its output and exit code. `cd` and `export` persist
  between calls; stdin is `/dev/null`; calls to one target are serialized.
- `-t <secs>` timeout (default 300 s): sends C-c, prints partial output, exits 124. Missing target or closed connection: 255.
- `rex ls`, `rex rm`, `rex version`.
- Static binaries for Linux and macOS, amd64 and arm64, with SHA-256 checksums. Tested in CI on Linux only.
