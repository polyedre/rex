# Changelog

## v0.4.0 — 2026-12-22

- List and run are now separate. Each valid caller token lists all enrolled nodes and all shared targets.
  A glob is necessary only to run a command. Before, a token listed only the targets that its globs allow.
- `rex hub token <name>` without a glob makes a list-only token. `rex hub ls` shows it as `list-only`.
- `rex ls` shows if the token can run commands in each remote target. It also shows nodes without shared targets, and
  nodes that did not connect since the hub started.
- The error for a refused command tells that the token can list targets but cannot run commands in this target.
- The hub does not list a target when its name has characters that rex does not accept.
- The wire format and the state file are compatible with v0.3.0. Restart the hub to get the new list. Nodes need no upgrade.
- `rex forward <node>/<host>:<port>` opens a local TCP port. Each connection goes through the hub and the node to a port
  that the node shares. TLS stays end to end between the program and the target.
- `rex share-port <host>:<port>` and `rex unshare-port <host>:<port>` tell which ports a node opens. `rex ls` shows them.
- `rex hub token <name> [glob...] --port <node>/<host>:<port>` lets a token open ports. Pane globs give no port.
- `rex trust <name> <key> [glob...] --port <host>:<port>` lets a key open ports. A trusted key without `--port` opens no port.
- Upgrade the hub, the node and the caller to forward ports. The other commands work with v0.3.0.
- `forward`, `share-port` and `unshare-port` are now reserved names. rex cannot run commands in a pane with one of these
  names.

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
