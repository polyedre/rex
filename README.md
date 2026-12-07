# rex

rex lets agents run commands on remote servers without handing them credentials.
A human opens a session once (SSH with a password, 2FA, a hardware key, a bastion, `kubectl exec`, anything that ends in a shell)
inside a tmux pane; agents then run `rex <target> <command>` and get the command's output and exit code back.
The agent never sees a key, a password or a token: it only types into a shell a human already opened.
One static Go binary, no daemon, no config file, nothing to install on the remote side.

[![CI](https://github.com/polyedre/rex/actions/workflows/ci.yml/badge.svg)](https://github.com/polyedre/rex/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/polyedre/rex)](https://github.com/polyedre/rex/releases/latest)

## Install

Prebuilt binaries for Linux and macOS (amd64, arm64) are on the [releases page](https://github.com/polyedre/rex/releases/latest):

```sh
os=$(uname -s | tr A-Z a-z); arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/polyedre/rex/releases/latest/download/rex_${os}_${arch}.tar.gz" | tar -xz -C ~/.local/bin rex
rex version
```

Or from source (Go 1.26+):

```sh
go install github.com/polyedre/rex@latest
# or, in a checkout:
go build -o ~/.local/bin/rex .
```

Each release ships `checksums.txt` (SHA-256) next to the archives.

## Start

```sh
rex add prod ssh admin@prod.example.com      # human: start a pane running ssh
rex attach prod                              # human: log in by hand, detach with C-b d
rex prod 'uptime'                            # agent: run a command, get output + exit code
rex -t 30 prod 'journalctl -u nginx -n 50'   # agent: with a timeout (default 300s)
rex ls                                       # list targets and what they run
rex rm prod                                  # kill the pane
```

Any command that ends in a shell works as a target:

```sh
rex add db  kubectl exec -it pg-0 -- bash
rex add box docker exec -it c sh
cd ~/code/ansible && rex add ansible         # no command: a local $SHELL in the current directory
```

`rex attach` with no target opens all panes, so you can watch what agents do in real time.

## Usage

```
rex add <target> [command...]     start a pane in the current dir running <command>
                                  (e.g. ssh host; default: a local $SHELL)
rex attach [target]               attach to the panes (log in, watch agents)
rex ls                            list targets
rex rm <target>                   kill a target's pane
rex [-t secs] <target> <cmd...>   run cmd in target, print output, exit with its code
                                  (default timeout 300s; on timeout sends C-c, exits 124)
rex version                       print the version
```

Target names match `[A-Za-z0-9_-]+`; `add`, `attach`, `ls`, `rm`, `help` and `version` are reserved.

## Exit codes

| Code | Meaning |
|---|---|
| the command's own | the command ran to the end |
| `124` | timeout: rex sent C-c, printed the partial output |
| `130` | rex was interrupted (SIGINT/SIGTERM): it sent C-c too |
| `255` | no such target, or its pane is gone (connection closed) |
| `1`, `2` | rex itself failed, or bad usage |

## How it works

- Panes live on a dedicated tmux server (`tmux -L rex`; set `REX_SOCKET` to use another), session `rex`, one window per target.
  It never touches your own tmux sessions, and attaching from inside tmux works.
- A command is sent as `eval "$(printf %s <base64> | base64 -d)" </dev/null`, wrapped in random start/end markers.
  rex polls `capture-pane` every 100 ms until the end marker shows up, prints what is between, and exits with the command's `$?`.
- The command travels base64-encoded, so quotes, `!`, tabs and newlines reach the remote shell verbatim instead of being
  interpreted by readline.
- `eval` runs in the remote shell itself, so `cd` and `export` persist between calls.
- stdin is `/dev/null` and `PAGER`, `GIT_PAGER`, `SYSTEMD_PAGER` are `cat`, so nothing waits for input.
  Calls to one target are serialized with a file lock in `$TMPDIR`; concurrent callers queue.

## Security model

- rex moves no credentials. Whoever can run `rex` as your user can run commands in every pane, with the remote
  session's rights: that is the point, so give an agent rex only for targets you would let it use.
- The tmux socket is your user's (`/tmp/tmux-$UID/rex`, mode 0700), the same trust boundary as your own tmux.
- Everything an agent runs is visible in the pane and its scrollback (`rex attach`), so a human can audit or interrupt it.
- Commands run in your interactive shell on the remote host: shell history may record them (set `HISTFILE=/dev/null`
  in the pane if you do not want that).

## Known limits

- The remote shell must be POSIX-ish (bash, zsh, sh, ash) and have `base64`.
- Output is what the terminal rendered: stdout and stderr are merged, colors stripped, trailing spaces trimmed,
  at most 50,000 lines of scrollback per call. Binary output is not supported.
- Commands that read the tty directly (a `sudo` password prompt, `vim`, `less` without a pager override) hang until the timeout.
- Panes do not survive a reboot or a dropped connection; `rex add` again and log in.
- Linux and macOS only (rex uses `flock` and `exec`).

## Requirements

tmux on the machine that runs rex (any version from the last few years). Nothing on the remote side beyond a shell and `base64`.

## Development

```sh
go test ./...        # end-to-end: starts a private tmux server, a local bash stands in for ssh
go vet ./... && gofmt -l .
```

CI (`.github/workflows/ci.yml`) runs gofmt, vet and the tests (with `-race`) on Linux for every push and pull request,
and checks the release build for every target, macOS included, with a GoReleaser snapshot.

## Releasing

Push a `v*` tag; `.github/workflows/release.yml` runs the tests, then GoReleaser builds the Linux/macOS amd64/arm64
binaries, stamps the version (`rex version`), and publishes the archives, `checksums.txt` and a changelog as a GitHub release.

```sh
git tag -a v0.2.0 -m v0.2.0 && git push origin v0.2.0
```

## Layout

```
main.go              the whole tool
main_test.go         end-to-end test against a real tmux
.goreleaser.yaml     release build: targets, ldflags, archives, checksums
.github/workflows/   ci.yml (test, lint, snapshot build), release.yml (on v* tags)
```
