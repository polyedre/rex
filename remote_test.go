package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// End-to-end: a hub on localhost, this machine enrolled as node "alice",
// a local bash pane standing in for ssh, callers going through the hub.
func TestRemote(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "rex")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	sockName := fmt.Sprintf("rexremote-%d", os.Getpid())
	t.Setenv("REX_SOCKET", sockName)
	t.Setenv("REX_NODE_DIR", filepath.Join(tmp, "node"))
	t.Setenv("REX_HUB_DATA", filepath.Join(tmp, "hub"))
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "home", ".config"))
	t.Setenv("REX_HUB", "")
	t.Cleanup(func() { exec.Command("tmux", "-L", sockName, "kill-server").Run() })

	type res struct {
		out, err string
		code     int
	}
	rexEnv := func(env []string, args ...string) res {
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), env...)
		var o, e bytes.Buffer
		c.Stdout, c.Stderr = &o, &e
		err := c.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return res{o.String(), e.String(), ee.ExitCode()}
		}
		if err != nil {
			t.Fatal(err)
		}
		return res{o.String(), e.String(), 0}
	}
	rex := func(args ...string) res { return rexEnv(nil, args...) }
	must := func(r res) res {
		t.Helper()
		if r.code != 0 {
			t.Fatalf("exit %d: %s%s", r.code, r.out, r.err)
		}
		return r
	}
	// eventually retries f until it holds (the node announces every few seconds).
	eventually := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !f(); time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}

	// Hub.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	hubCmd := exec.Command(bin, "serve", "-listen", addr, "-addr", addr)
	var hubLog bytes.Buffer
	hubCmd.Stderr = &hubLog
	if err := hubCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hubCmd.Process.Kill(); hubCmd.Wait() })
	eventually("hub to listen", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	// Enrollment: a one-time invite.
	inv := strings.TrimPrefix(strings.TrimSpace(must(rex("hub", "invite", "alice")).out), "rex join ")
	must(rex("join", inv))
	if r := rex("join", inv); r.code == 0 {
		t.Error("an invite must only work once")
	}
	if r := rex("join", strings.Replace(inv, "rex1:", "rex1:x", 1)); r.code != 2 {
		t.Errorf("garbled invite: %d %s", r.code, r.err)
	}
	// An invite pinned to another CA must not be accepted by this hub's client side.
	{
		c, _ := parseCred(strings.TrimSpace(must(rex("hub", "invite", "mallory")).out)[len("rex join "):], "join")
		c.FP = strings.Repeat("0", 64)
		if r := rex("join", c.String()); r.code == 0 || !strings.Contains(r.err, "fingerprint mismatch") {
			t.Errorf("join with wrong pin: %d %s", r.code, r.err)
		}
	}

	// Caller tokens.
	tokLine := strings.TrimSpace(must(rex("hub", "token", "claude", "alice/*", "bob/*")).out)
	all := []string{tokLine}
	narrow := []string{strings.TrimSpace(must(rex("hub", "token", "intern", "alice/other")).out)}
	if r := rex("hub", "token", "x", "nodeless"); r.code != 2 {
		t.Error("glob without / should be refused")
	}
	if r := rex("hub", "ls"); !strings.Contains(r.out, "alice") || !strings.Contains(r.out, "claude") {
		t.Errorf("hub ls = %q", r.out)
	}

	must(rex("add", "box", "env", "HISTFILE=/dev/null", "PS1=$ ", "bash", "--norc", "--noprofile"))
	// Not shared yet: the node refuses even though the hub token allows it.
	eventually("node online", func() bool { return rexEnv(all, "alice/box", "true").code == 255 })

	must(rex("share", "box"))
	if r := rex("ls"); !strings.Contains(r.out, "box\t") || !strings.Contains(r.out, "\tshared") {
		t.Errorf("local ls = %q", r.out)
	}
	eventually("box announced", func() bool { return strings.Contains(rexEnv(all, "ls").out, "alice/box") })
	if r := rexEnv(all, "ls"); !strings.Contains(r.out, "alice/box  online") {
		t.Errorf("remote ls = %q", r.out)
	}
	if r := rexEnv(narrow, "ls"); strings.Contains(r.out, "alice/box") {
		t.Errorf("narrow token sees %q", r.out)
	}

	cases := []struct {
		env  []string
		args []string
		out  string
		code int
	}{
		{all, []string{"alice/box", "echo", "hi"}, "hi\n", 0},
		{all, []string{"alice/box", "false"}, "", 1},
		{all, []string{"alice/box", "sh -c 'exit 3'"}, "", 3},
		{all, []string{"alice/box", "cd /tmp"}, "", 0},
		{all, []string{"alice/box", "pwd"}, "/tmp\n", 0},
		{all, []string{"alice/box", "printf '%s|%s\\n' \"a!b\" '$HOME'"}, "a!b|$HOME\n", 0},
		{all, []string{"-t", "1", "alice/box", "sleep 30"}, "", 124},
		{all, []string{"alice/box", "echo after"}, "after\n", 0},
		{all, []string{"alice/nope", "true"}, "", 255},          // not a target
		{all, []string{"bob/box", "true"}, "", 255},             // not a node
		{narrow, []string{"alice/box", "true"}, "", exitNoPerm}, // token doesn't cover it
		{[]string{"REX_HUB=garbage"}, []string{"alice/box", "true"}, "", 2},
	}
	for _, c := range cases {
		r := rexEnv(c.env, c.args...)
		if r.code != c.code || (c.code != 124 && r.out != c.out) {
			t.Errorf("rex %q = %q (%q), %d; want %q, %d", c.args, r.out, r.err, r.code, c.out, c.code)
		}
	}
	{ // a valid-looking token with the wrong secret
		cr, _ := parseCred(strings.TrimPrefix(tokLine, "REX_HUB="), "call")
		cr.Secret = randHex(32)
		if r := rexEnv([]string{"REX_HUB=" + cr.String()}, "alice/box", "true"); r.code != exitNoPerm {
			t.Errorf("bad secret: %d %s", r.code, r.err)
		}
	}

	// A credential in $REX_HUB_FILE, read on each call, and a token that expires.
	{
		file := filepath.Join(tmp, "cred")
		viaFile := []string{"REX_HUB_FILE=" + file}
		if r := rexEnv(viaFile, "alice/box", "true"); r.code != exitNoPerm || !strings.Contains(r.err, "not granted") {
			t.Errorf("missing cred file: %d %s", r.code, r.err)
		}
		short := strings.TrimSpace(must(rex("hub", "token", "-ttl", "2s", "brief", "alice/*")).out)
		if r := rex("hub", "ls"); !strings.Contains(r.out, "brief") || !strings.Contains(r.out, "expires ") {
			t.Errorf("hub ls with ttl = %q", r.out)
		}
		os.WriteFile(file, []byte(short+"\n"), 0o600)
		if r := rexEnv(viaFile, "alice/box", "echo file"); r.out != "file\n" {
			t.Errorf("cred from file: %q %s %d", r.out, r.err, r.code)
		}
		if r := rexEnv(viaFile, "ls"); !strings.Contains(r.out, "alice/box  online") {
			t.Errorf("ls with cred file = %q", r.out)
		}
		time.Sleep(2500 * time.Millisecond)
		if r := rexEnv(viaFile, "alice/box", "true"); r.code != exitNoPerm || !strings.Contains(r.err, "expired") {
			t.Errorf("expired token: %d %s", r.code, r.err)
		}
		if r := rex("hub", "ls"); !strings.Contains(r.out, "expired") {
			t.Errorf("hub ls after expiry = %q", r.out)
		}
		if r := rex("hub", "token", "-ttl", "-1s", "neg", "alice/*"); r.code != 2 {
			t.Errorf("negative ttl: %d", r.code)
		}
	}

	// Cancellation: C-c on the caller reaches the pane.
	{
		c := exec.Command(bin, "alice/box", "sleep 30; echo nope")
		c.Env = append(os.Environ(), all...)
		var o bytes.Buffer
		c.Stdout = &o
		c.Start()
		time.Sleep(1500 * time.Millisecond)
		c.Process.Signal(syscall.SIGINT)
		start := time.Now()
		err := c.Wait()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 130 || time.Since(start) > 10*time.Second || strings.Contains(o.String(), "nope") {
			t.Errorf("cancel: %v after %s, out %q", err, time.Since(start), o.String())
		}
		if r := rexEnv(all, "alice/box", "echo alive"); r.out != "alive\n" {
			t.Errorf("pane after cancel: %q %s", r.out, r.err)
		}
	}

	// Signed requests: once the node trusts a key, only that key's signatures count.
	pub := strings.TrimSpace(must(rex("keygen")).out)
	if again := strings.TrimSpace(must(rex("keygen")).out); again != pub {
		t.Error("keygen should be idempotent")
	}
	must(rex("trust", "me", pub, "box"))
	if r := rexEnv(all, "alice/box", "echo signed"); r.out != "signed\n" {
		t.Errorf("signed run: %q %s %d", r.out, r.err, r.code)
	}
	unsigned := append([]string{"XDG_CONFIG_HOME=" + filepath.Join(tmp, "nokey"), "HOME=" + filepath.Join(tmp, "nokey")}, all...)
	if r := rexEnv(unsigned, "alice/box", "true"); r.code != exitNoPerm || !strings.Contains(r.err, "unsigned") {
		t.Errorf("unsigned run on a trusting node: %d %s", r.code, r.err)
	}
	other := append([]string{"REX_KEY=" + filepath.Join(tmp, "other.key")}, all...)
	rexEnv(other, "keygen")
	if r := rexEnv(other, "alice/box", "true"); r.code != exitNoPerm || !strings.Contains(r.err, "not trusted") {
		t.Errorf("untrusted key: %d %s", r.code, r.err)
	}
	must(rex("untrust", "me"))
	if r := rexEnv(unsigned, "alice/box", "echo open"); r.out != "open\n" {
		t.Errorf("after untrust: %q %s", r.out, r.err)
	}

	// Audit trails on both sides.
	for _, f := range []string{filepath.Join(tmp, "hub", "audit.log"), filepath.Join(tmp, "node", "audit.log")} {
		if b, _ := os.ReadFile(f); !bytes.Contains(b, []byte("echo signed")) {
			t.Errorf("%s lacks the command:\n%s", f, b)
		}
	}

	// Offline node: 69 once it stops announcing.
	exec.Command("tmux", "-L", sockName, "kill-session", "-t", "=rex-node").Run()
	eventually("node offline", func() bool { return rexEnv(all, "alice/box", "true").code == exitUnavailable })
	// Restart it (as `rex node` in the background), then revoke: the node is refused and quits.
	nodeCmd := exec.Command(bin, "node")
	if err := nodeCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeCmd.Process.Kill() })
	eventually("node back", func() bool { return rexEnv(all, "alice/box", "true").code == 0 })
	must(rex("hub", "revoke", "alice"))
	if r := rexEnv(all, "alice/box", "true"); r.code != 255 {
		t.Errorf("revoked node: %d %s", r.code, r.err)
	}
	done := make(chan error, 1)
	go func() { done <- nodeCmd.Wait() }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Error("revoked node kept running")
	}
	must(rex("hub", "revoke", "claude"))
	if r := rexEnv(all, "ls"); r.code != exitNoPerm {
		t.Errorf("revoked token: %d", r.code)
	}

	// Hub down: 69.
	hubCmd.Process.Kill()
	hubCmd.Wait()
	if r := rexEnv(narrow, "alice/box", "true"); r.code != exitUnavailable {
		t.Errorf("hub down: %d %s", r.code, r.err)
	}
	if t.Failed() {
		t.Logf("hub log:\n%s", hubLog.String())
	}
}

// The node runs what the caller signed, and only once.
func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	n := &node{cfg: nodeCfg{Name: "alice"}, nonces: map[string]time.Time{}}
	trusted := []trustEntry{{"me", pub, []string{"prod*"}}}
	sign := func(p sigPayload) *signedReq {
		b, _ := json.Marshal(p)
		return &signedReq{b, ed25519.Sign(priv, b), pub}
	}
	now := time.Now().Unix()
	ok := sign(sigPayload{"alice", "prod", "uptime", 5, "n1", now})
	if p, name, err := n.verify(ok, trusted); err != nil || p.Cmd != "uptime" || name != "me" {
		t.Fatalf("valid: %v %v", p, err)
	}
	if _, _, err := n.verify(ok, trusted); err == nil {
		t.Error("replay accepted")
	}
	tampered := sign(sigPayload{"alice", "prod", "uptime", 5, "n2", now})
	tampered.Payload = bytes.Replace(tampered.Payload, []byte("uptime"), []byte("rm -rf"), 1)
	for name, s := range map[string]*signedReq{
		"unsigned":   nil,
		"tampered":   tampered,
		"other node": sign(sigPayload{"bob", "prod", "x", 5, "n3", now}),
		"expired":    sign(sigPayload{"alice", "prod", "x", 5, "n4", now - 600}),
		"glob":       sign(sigPayload{"alice", "db", "x", 5, "n5", now}),
	} {
		if _, _, err := n.verify(s, trusted); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
