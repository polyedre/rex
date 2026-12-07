<p align="center">
  <img src="docs/logo.svg" alt="rex" width="560">
</p>

<p align="center">
  <b>Let agents run commands on remote servers without handing them credentials.</b>
</p>

<p align="center">
  <a href="https://github.com/polyedre/rex/actions/workflows/ci.yml"><img src="https://github.com/polyedre/rex/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/polyedre/rex/releases/latest"><img src="https://img.shields.io/github/v/release/polyedre/rex" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/polyedre/rex" alt="MIT license"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/polyedre/rex" alt="Go version"></a>
</p>

A human opens a session once (SSH with a password, 2FA, a hardware key, a bastion, `kubectl exec`, anything that ends in a shell)
inside a tmux pane; agents then run `rex <target> <command>` and get the command's output and exit code back.
The agent never sees a key, a password or a token: it only types into a shell a human already opened.
One static Go binary, no daemon, no config file, nothing to install on the remote side.

## Install

Prebuilt static binaries for Linux and macOS (amd64, arm64; macOS untested) are on the [releases page](https://github.com/polyedre/rex/releases/latest):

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

## What it looks like

Captured from a real run of rex v0.1.0 on Linux; the target here is a local `bash` pane, and an ssh target behaves the same.
`[exit N]` is the shell's `$?` after each call, not part of rex's output.

```console
$ rex add box bash
started box; log in with: rex attach box

$ rex ls
box	bash

$ rex box uname -sr
Linux 7.3.5
[exit 0]
```

Shell state persists between calls, because each command runs in the pane's own shell:

```console
$ rex box 'cd /etc && pwd'
/etc
$ rex box pwd
/etc
```

stdout and stderr come back merged, and the exit code is the command's:

```console
$ rex box 'grep -c ^ passwd; ls nope'
33
ls: cannot access 'nope': No such file or directory
[exit 2]
```

A timeout sends C-c to the pane, prints what had appeared so far, and leaves the pane usable:

```console
$ rex -t 2 box 'echo started; sleep 60'
started


rex: timed out after 2s, sent C-c
[exit 124]

$ rex box echo still usable
still usable
[exit 0]

$ rex prod uptime
rex: no target "prod" (see rex ls)
[exit 255]
```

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
- The tmux socket is your user's (`rex` in tmux's socket directory: `$TMUX_TMPDIR`, else `/tmp`, under `tmux-$UID/`,
  mode 0700), the same trust boundary as your own tmux.
- Everything an agent runs is visible in the pane and its scrollback (`rex attach`), so a human can audit or interrupt it.
- Commands run in your interactive shell on the remote host: shell history may record them (set `HISTFILE=/dev/null`
  in the pane if you do not want that).

## Known limits

- The remote shell must be POSIX-ish (bash, zsh, sh, ash) and have `base64`.
- Output is what the terminal rendered: stdout and stderr are merged, colors stripped, trailing spaces trimmed,
  at most 50,000 lines of scrollback per call. Binary output is not supported.
- Commands that read the tty directly (a `sudo` password prompt, `vim`, `less` without a pager override) hang until the timeout.
- Panes do not survive a reboot or a dropped connection; `rex add` again and log in.
- Linux and macOS only (rex uses `flock` and `exec`). The tests run in CI on Linux only; the macOS binaries are built
  but not tested.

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
docs/logo.svg        the animated logo
CHANGELOG.md         release notes
```

## License

MIT, see [LICENSE](LICENSE).
