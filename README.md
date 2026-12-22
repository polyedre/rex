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
Optionally, a [hub](#remote-sessions-through-a-hub) lets agents reach panes on other machines: `rex alice/prod uptime`.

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

## Remote sessions through a hub

Panes live on the machine where a human logged in. A hub lets agents elsewhere use them:
machines holding panes (**nodes**) dial out to the hub, so they need no inbound port and work behind NAT;
agents (**callers**) send `rex <node>/<target> <cmd>` to the hub, which relays it and returns the output and exit code.

```sh
# on the hub (any reachable machine)
rex serve -listen :8443 -addr hub.example.com:8443   # keep it running (systemd, tmux, ...)
rex hub invite alice                   # prints `rex join rex1:...`, single use, valid 15 min
rex hub token claude 'alice/*'         # prints REX_HUB=rex1:... for the agent
rex hub token -ttl 8h bob 'alice/db'   # a token that stops working after 8 hours
rex hub token dashboard                # no glob: a list-only token, it cannot run commands

# on alice's machine (where the panes are)
rex join rex1:...                      # enroll, start the node loop
rex add --share prod ssh admin@prod    # or `rex share prod` for an existing target
rex attach prod                        # log in by hand, as usual

# the agent, anywhere
export REX_HUB=rex1:...
rex ls                                 # local targets, then alice/prod  online  run allowed
rex alice/prod 'uptime'                # same output and exit codes as a local call
rex -t 30 alice/prod 'journalctl -n 50'
```

Captured from a real run on Linux, with the hub, the node and the agent on one machine (so `rex ls` also lists the
local `box`); credentials are shortened to `rex1:…`:

```console
$ rex hub invite alice
one-time invite for node "alice", valid 15 minutes; on that machine run:
rex join rex1:…

$ rex join rex1:…                       # on alice's machine
joined 127.0.0.1:8443 as node "alice"
node loop running (logs: tmux -L rex attach -t rex-node); share targets with: rex share <target>

$ rex add --share box bash
started box; log in with: rex attach box

$ rex hub token claude 'alice/*'        # on the hub
caller "claude" may list targets and run commands in alice/*; give it:
REX_HUB=rex1:…

$ rex ls                                # the agent, with REX_HUB set
box	bash	shared
alice/box  online  run allowed

$ rex alice/box 'cd /etc && pwd'
/etc
$ rex alice/box 'ls nope'
ls: cannot access 'nope': No such file or directory
[exit 2]

$ rex alice/db uptime
rex: node "alice" shares no target "db"
[exit 255]

$ rex -t 2 alice/box 'echo started; sleep 60'
started


rex: timed out after 2s, sent C-c
[exit 124]
```

Everything a local call does carries over: shell state persists between calls, calls to one target queue,
`-t` times out with C-c on the remote pane (124), and C-c on the caller sends C-c to the pane (130; a second C-c gives up at once).

### List and run are separate

Each valid token lists all enrolled nodes and all shared targets. A token needs a matching glob only to run a command.
This is an example of the `rex ls` output for a token with the glob `alice/box`. It does not show the local targets.

```console
alice/box  online                                  run allowed
alice/db   online                                  run not allowed
bob        online                                  node, no shared targets
carol      offline, last seen unknown              node, shared targets unknown
dave/web   offline, last seen 2026-12-22 13:57:37  run not allowed
```

- The first column is `<node>/<target>`. A node with no target to show has its own line, with only the node name.
- The second column is the state of the node. "Last seen unknown" means that the node did not connect since the hub started.
- The third column tells if this token can run commands in the target. A node that requires
  [signed requests](#how-it-is-secured) can still refuse the command.
- `rex hub token <name>` without a glob makes a list-only token. `rex hub ls` shows it as `list-only`.
- When a token has no matching glob, the hub refuses the command and rex exits 77. The node does not get the command.

A v0.3.0 `rex` works with a newer hub, and a newer `rex` works with a v0.3.0 hub. Nodes need no upgrade.
A v0.3.0 `rex ls` does not show the third column. It shows the date `0001-01-01` when the last-seen time is unknown.
A v0.3.0 hub lists only the targets that the token can run commands in.

### Forward a TCP port

`rex forward` gives a program on the caller a local TCP port. Each connection to it goes through the hub and the node to a
`host:port` that the node can reach. Use it when only the node has access to a server, for example through a VPN.

```sh
# on alice's machine: share one exact host:port
rex share-port mail.example.com:443
rex ls                                          # shows the shared ports too
rex unshare-port mail.example.com:443           # stop, and cut the open connections

# on the hub: a token that can open this port, and nothing else
rex hub token mail --port 'alice/mail.example.com:443'

# the caller, with REX_HUB or REX_HUB_FILE set
rex forward -listen 127.0.0.1:9443 alice/mail.example.com:443
curl --connect-to mail.example.com:443:127.0.0.1:9443 https://mail.example.com/
```

- `rex forward` runs in the foreground until you stop it. It prints the local address on stdout and all other text on stderr.
- Without `-listen`, it listens on `127.0.0.1` and a free port. `-listen :9443` also listens on `127.0.0.1` only.
- The program must use the name of the target for TLS, not `127.0.0.1`. The `--connect-to` option of curl does this.
- `--port` is separate from the pane globs, and you can use it more than one time. A token for `'alice/*'` opens no port.
  A token with only `--port` runs no command. The value is a glob: `'alice/*:443'` permits port 443 of all hosts that
  alice shares.
- When a connection is refused, the program sees a reset. `rex forward` prints the reason and continues to listen.
- rex reads the credential again for each connection.

Captured from a real run on Linux, with all parts on one machine and a local HTTPS server as the target:

```console
$ rex share-port localhost:18443        # on alice's machine
$ rex ls
localhost:18443	port	shared

$ rex hub token mail --port 'alice/localhost:18443'    # on the hub
caller "mail" may forward to alice/localhost:18443; give it:
REX_HUB=rex1:…

$ rex forward -listen 127.0.0.1:9443 alice/localhost:18443 &    # the caller, with REX_HUB set
forwarding to alice/localhost:18443 through the hub 127.0.0.1:18444; C-c stops it; connect to:
127.0.0.1:9443
$ curl --cacert c.pem --connect-to localhost:18443:127.0.0.1:9443 https://localhost:18443/index.html
hello from the target

$ rex forward -listen 127.0.0.1:9444 alice/localhost:22 &       # not in the token
forwarding to alice/localhost:22 through the hub 127.0.0.1:18444; C-c stops it; connect to:
127.0.0.1:9444
$ curl https://localhost:9444/
rex: alice/localhost:22: connection from 127.0.0.1:56556: caller "mail" may not open alice/localhost:22
curl: (35) Recv failure: Connection reset by peer
```

The hub writes one record when a connection opens and one when it closes:

```json
{"caller":"mail","event":"forward-close","id":"3e86764f0b92fff5ae7f0b2ec00b27bb","signed":false,"target":"alice/localhost:18443","time":"2026-12-22T14:28:52Z","to_caller":1401,"to_target":732}
```

### How it is secured

- **Pinned hub.** The hub runs its own CA. Every invite and caller credential carries the CA's SHA-256 and rex checks it
  on each connection, so a self-signed hub is safe and a man in the middle is refused. No public certificate needed.
- **Enrolled nodes.** `rex join` creates the node's key locally; only the public key goes to the hub, which signs a client
  certificate for that node name. Nodes then talk to the hub over mutual TLS. Invites are single use and expire.
  `rex hub revoke alice` cuts a node off at once (its loop exits).
- **Nodes choose what they expose.** Nothing is reachable until `rex share <target>` (or `rex add --share`). The node
  re-checks on every command, so a hub cannot reach an unshared pane. The flag is a tmux window option: it dies with the pane.
  All valid tokens can see the names of the nodes and of the shared targets. The hub does not know the other targets.
- **Scoped callers.** Each caller token can run commands only in its `<node>/<target>` globs (`'alice/*'`, `'*/staging-*'`); at most 16 commands
  in flight per token. `rex hub revoke claude` disables it, and `-ttl` makes it expire. The hub stores only token hashes.
- **Signed requests (optional, recommended).** A caller runs `rex keygen` once and gives the printed public key to node
  owners, who run `rex trust claude rex-ed25519:... 'prod*'`. From then on that node only runs commands signed by a trusted
  key, for the targets that key is trusted for, within 60 s and never twice, and it runs what the caller signed, not
  what the hub relayed. A compromised hub can then drop requests but not forge or alter one. `rex untrust` removes a key;
  with no trusted keys left, a node runs whatever the hub authorizes (it says so at startup).
- **Audit trails.** The hub logs joins, runs, denials and exit codes to `audit.log` in its data dir; each node logs what
  it ran and on whose behalf to `audit.log` in its node dir. The hub never stores command output.
- **Forwarded ports.** The node opens a connection only to an exact `host:port` in its shared list. It checks the list
  for each connection. The hub checks the `--port` globs of the token, and permits 16 open connections per token.
  - The hub and the node check an open connection again each second. A revoke, an expired token, `rex unshare-port` or
    `rex untrust` cuts it.
  - On a node that uses `rex trust`, the caller must sign each open. The 60 s limit and the replay check are the same as for
    commands. The key needs its own grant: `rex trust claude rex-ed25519:... --port 'mail.example.com:443'`.
    To add ports to a trusted key, give the pane globs again, because `rex trust` replaces the entry.
  - The hub relays the bytes and can read or change them. Use a protocol with its own encryption, for example TLS, and let the
    program check the certificate of the target. The hub and the node then see only encrypted bytes.
    A signature protects the open, not the bytes.
  - Both audit logs record each open, each close, the caller, the target and the byte counts. They never record the bytes.

### Where things live

| What | Where |
|---|---|
| hub state, CA, audit log | `-data` dir, default `$REX_HUB_DATA` or `~/.local/share/rex/hub` |
| node key, certificate, trusted keys, shared ports, audit log | `$REX_NODE_DIR`, default `~/.config/rex/node` |
| node loop | tmux session `rex-node` on the rex server (`tmux -L rex attach -t rex-node`); `rex node` runs it in the foreground |
| caller signing key | `$REX_KEY`, default `~/.config/rex/caller.key` |
| caller credential | `$REX_HUB`, else the file `$REX_HUB_FILE` names, read on each call |

A program that gives access to agents on demand can keep each credential in a file and set `REX_HUB_FILE` in the
agent's environment. rex reads the file on each call. Thus a new grant, a wider one or a revoke applies at once, and the
secret never appears in the agent's commands. With `REX_HUB_FILE` set and no file, a call exits 77.

`rex hub ...` edits the hub's state directly, so run it on the hub machine as the hub's user; the running hub picks
changes up on the next request.

## Usage

```
rex add [--share] <target> [command...]
                                  start a pane in the current dir running <command>
                                  (e.g. ssh host; default: a local $SHELL)
rex attach [target]               attach to the panes (log in, watch agents)
rex ls                            list targets (and remote ones when there is a hub credential)
rex rm <target>                   kill a target's pane
rex [-t secs] <target> <cmd...>   run cmd in target, print output, exit with its code
                                  (default timeout 300s; on timeout sends C-c, exits 124)
rex version                       print the version

remote, through a hub:
rex [-t secs] <node>/<target> <cmd...>
                                  run cmd in a target shared by a node (needs REX_HUB or REX_HUB_FILE)
rex keygen                        create (once) and print your request-signing key
rex join <invite>                 enroll this machine as a node, start its loop
rex node                          run the node loop in the foreground
rex share <target>                let the hub reach a target; rex unshare <target> stops
rex share-port <host>:<port>      let the hub reach a TCP port through this node;
                                  rex unshare-port <host>:<port> stops
rex forward [-listen 127.0.0.1:PORT] <node>/<host>:<port>
                                  listen on a local address (printed; default: a free port) and
                                  relay each connection to a port that a node shares
rex trust [<name> <key> [glob...] [--port <host>:<port>]...]
                                  only accept requests signed by trusted keys; no args: list
rex untrust <name>                remove a trusted key

hub:
rex serve [-listen :8443] [-addr host:port] [-data dir]
rex hub [-data dir] invite <node>             one-time join code (15 min)
rex hub [-data dir] token [-ttl dur] <name> [glob...] [--port <node>/<host>:<port>]...
                                              caller credential. It lists all shared targets.
                                              It runs commands where a glob matches ('alice/*').
                                              It opens the ports that a --port glob matches.
                                              Without a glob or a port, it is list-only.
rex hub [-data dir] revoke <node|token>
rex hub [-data dir] ls
```

Target and node names match `[A-Za-z0-9_-]+`; `add`, `attach`, `ls`, `rm`, `help`, `version`, `serve`, `hub`,
`join`, `node`, `share`, `unshare`, `share-port`, `unshare-port`, `forward`, `trust`, `untrust` and `keygen` are reserved.

## Exit codes

| Code | Meaning |
|---|---|
| the command's own | the command ran to the end |
| `124` | timeout: rex sent C-c, printed the partial output |
| `130` | rex was interrupted (SIGINT/SIGTERM): it sent C-c too. `rex forward` always ends with this code when you stop it |
| `255` | no such target, or its pane is gone (connection closed); remotely also: no such node, or target not shared |
| `69` | remote: hub unreachable, node offline, or node stopped answering |
| `77` | remote: token refused, target outside the token's globs (or a list-only token), or request signature refused by the node |
| `1`, `2` | rex itself failed, or bad usage |

## How it works

- Panes live on a dedicated tmux server (`tmux -L rex`; set `REX_SOCKET` to use another), session `rex`, one window per target.
  It never touches your own tmux sessions, and attaching from inside tmux works.
- A command is sent as `eval "$(printf %s <base64> | base64 -d)" </dev/null`, wrapped in random start/end markers.
  rex polls `capture-pane` every 100 ms until the end marker shows up, prints what is between, and exits with the command's `$?`.
- The command travels base64-encoded, so quotes, `!`, tabs and newlines reach the remote shell verbatim instead of being
  interpreted by readline.
- Each forwarded connection has its own TLS connection from the caller to the hub, and one from the node to the hub. rex
  opens them as HTTP/1.1 requests with an upgrade. They then carry small frames: data, end of a direction, and ping.
- `eval` runs in the remote shell itself, so `cd` and `export` persist between calls.
- stdin is `/dev/null` and `PAGER`, `GIT_PAGER`, `SYSTEMD_PAGER` are `cat`, so nothing waits for input.
  Calls to one target are serialized with a file lock in `$TMPDIR`; concurrent callers queue.

## Security model

- rex moves no credentials. Whoever can run `rex` as your user can run commands in every pane, with the remote
  session's rights: that is the point, so give an agent rex only for targets you would let it use.
- The tmux socket is your user's (`rex` in tmux's socket directory: `$TMUX_TMPDIR`, else `/tmp`, under `tmux-$UID/`,
  mode 0700), the same trust boundary as your own tmux.
- With a hub, see [How it is secured](#how-it-is-secured): the hub can reach every shared pane unless nodes
  require signed requests (`rex trust`), so treat the hub machine like a bastion.
- The same is true for shared ports. A shared port gives network access through the node, for example into a VPN.
  Share only the ports that the callers need.
- Everything an agent runs is visible in the pane and its scrollback (`rex attach`), so a human can audit or interrupt it.
- Commands run in your interactive shell on the remote host: shell history may record them (set `HISTFILE=/dev/null`
  in the pane if you do not want that).

## Known limits

- The remote shell must be POSIX-ish (bash, zsh, sh, ash) and have `base64`.
- Output is what the terminal rendered: stdout and stderr are merged, colors stripped, trailing spaces trimmed,
  at most 50,000 lines of scrollback per call. Binary output is not supported.
- With tmux before 3.5, tabs in the output come back as spaces.
- Commands that read the tty directly (a `sudo` password prompt, `vim`, `less` without a pager override) hang until the timeout.
- Panes do not survive a reboot or a dropped connection; `rex add` again and log in.
- Linux and macOS only (rex uses `flock` and `exec`). The tests run in CI on Linux only; the macOS binaries are built
  but not tested.
- Remote calls return output when the command ends (no streaming), and `rex attach` is local only: watch a node's
  panes on the node.

- `rex forward` carries TCP only. There is no UDP, no SOCKS and no reverse forward.
- A local port has no password. Each user and each program on the caller's machine can connect to it while `rex forward` runs.
- The node looks up the name of a shared host for each connection. The DNS of the node decides the address.
- Shared ports survive a reboot, but shared panes do not. Use `rex unshare-port` to remove a port.
- When a node is silent, an open fails after 20 seconds. When a caller, a hub or a node disappears, rex closes its
  open connections in about 60 seconds. If one direction is closed and the other has no traffic, rex closes the connection
  after 10 minutes.

## Requirements

tmux on the machine that runs rex (any version from the last few years). Nothing on the remote side beyond a shell and `base64`.

## Development

```sh
go test ./...        # end-to-end: a private tmux server, a local bash stands in for ssh,
                     # and a hub on localhost with this machine enrolled as a node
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
main.go              local targets: add, attach, ls, rm, run
hub.go               rex serve and rex hub: state, enrollment, relay, audit
node.go              rex join, rex node, share checks, rex trust and request verification, rex keygen
forward.go           rex forward, rex share-port, the pairing of streams on the hub, signed opens
stream.go            byte streams between rex processes: upgrade, frames, half close, pings, relay
client.go            rex <node>/<target> and remote rex ls
pki.go               CA and certificates, pinned TLS, rex1: credentials
main_test.go         end-to-end test against a real tmux
remote_test.go       end-to-end hub/node/caller test, signature verification test
forward_test.go      end-to-end port forward tests (echo and TLS targets), signed open test
stream_test.go       relay tests: half close, dead and broken peers
.goreleaser.yaml     release build: targets, ldflags, archives, checksums
.github/workflows/   ci.yml (test, lint, snapshot build), release.yml (on v* tags)
docs/logo.svg        the animated logo
CHANGELOG.md         release notes
```

## License

MIT, see [LICENSE](LICENSE).
