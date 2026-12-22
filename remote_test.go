package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
	// row returns the line of out that starts with the words of first, with single spaces.
	row := func(out, first string) string {
		for _, l := range strings.Split(out, "\n") {
			if l = strings.Join(strings.Fields(l), " "); l == first || strings.HasPrefix(l, first+" ") {
				return l
			}
		}
		return ""
	}
	// call posts to the hub with the credential in env, as a caller of any version does.
	call := func(env []string, path string, in, out any) error {
		c, err := parseCred(strings.TrimPrefix(env[0], "REX_HUB="), "call")
		if err != nil {
			return err
		}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: pinnedTLS(c.FP)}}
		return postJSON(context.Background(), hc, "https://"+c.Addr+path, c.Secret, in, out)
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

	// The hub starts on a v0.3.0 state: a node that never connects, and a token.
	hubDir := filepath.Join(tmp, "hub")
	if err := os.MkdirAll(hubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hubDir, "state.json"), []byte(`{
  "addr": "old.example.com:8443",
  "invites": {},
  "nodes": {"carol": {"key": "00", "joined": "2026-12-16T08:00:00Z"}},
  "tokens": {"legacy": {"hash": "`+hashSecret("legacy-secret")+`", "allow": ["alice/*"], "created": "2026-12-16T08:00:00Z"}}
}`), 0o600); err != nil {
		t.Fatal(err)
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
	lister := []string{strings.TrimSpace(must(rex("hub", "token", "lister")).out)}
	if !strings.HasPrefix(lister[0], "REX_HUB=rex1:") {
		t.Errorf("list-only token = %q", lister[0])
	}
	legacyCred, err := parseCred(strings.TrimPrefix(tokLine, "REX_HUB="), "call")
	if err != nil {
		t.Fatal(err)
	}
	legacyCred.Name, legacyCred.Secret = "legacy", "legacy-secret"
	legacy := []string{"REX_HUB=" + legacyCred.String()}
	if out := rex("hub", "ls").out; row(out, "token lister") != "token lister list-only" || row(out, "token intern") != "token intern alice/other" {
		t.Errorf("hub ls = %q", out)
	}
	if r := rex("hub", "token"); r.code != 2 || !strings.Contains(r.err, "[glob...]") {
		t.Errorf("token without a name: %d %s", r.code, r.err)
	}
	if r := rex("hub", "token", "x", "nodeless"); r.code != 2 {
		t.Error("glob without / should be refused")
	}
	if r := rex("hub", "ls"); !strings.Contains(r.out, "alice") || !strings.Contains(r.out, "claude") {
		t.Errorf("hub ls = %q", r.out)
	}

	must(rex("add", "box", "env", "HISTFILE=/dev/null", "PS1=$ ", "bash", "--norc", "--noprofile"))
	// Not shared yet: the node refuses even though the hub token allows it.
	eventually("node online", func() bool { return rexEnv(all, "alice/box", "true").code == 255 })

	// A second node that shares nothing.
	daveSock := sockName + "-dave"
	dave := []string{"REX_SOCKET=" + daveSock, "REX_NODE_DIR=" + filepath.Join(tmp, "dave")}
	t.Cleanup(func() { exec.Command("tmux", "-L", daveSock, "kill-server").Run() })
	inv = strings.TrimPrefix(strings.TrimSpace(must(rex("hub", "invite", "dave")).out), "rex join ")
	must(rexEnv(dave, "join", inv))

	// Each token sees each enrolled node, and no target that is not shared.
	eventually("dave online", func() bool { return row(rexEnv(lister, "ls").out, "dave") == "dave online node, no shared targets" })
	for who, env := range map[string][]string{"all": all, "narrow": narrow, "lister": lister, "legacy": legacy} {
		out := rexEnv(env, "ls").out
		if got := row(out, "alice"); got != "alice online node, no shared targets" {
			t.Errorf("%s: alice = %q", who, got)
		}
		if got := row(out, "carol"); got != "carol offline, last seen unknown node, shared targets unknown" {
			t.Errorf("%s: carol = %q", who, got)
		}
		if strings.Contains(out, "alice/box") || strings.Contains(out, "mallory") || strings.Contains(out, "0001") {
			t.Errorf("%s: ls = %q", who, out)
		}
	}

	must(rex("share", "box"))
	if r := rex("ls"); !strings.Contains(r.out, "box\t") || !strings.Contains(r.out, "\tshared") {
		t.Errorf("local ls = %q", r.out)
	}
	eventually("box announced", func() bool { return strings.Contains(rexEnv(all, "ls").out, "alice/box") })
	if r := rexEnv(all, "ls"); !strings.Contains(r.out, "alice/box  online") {
		t.Errorf("remote ls = %q", r.out)
	}
	for _, c := range []struct {
		who, note string
		env       []string
	}{
		{"all", "run allowed", all},
		{"legacy", "run allowed", legacy},
		{"narrow", "run not allowed", narrow},
		{"lister", "run not allowed", lister},
	} {
		out := rexEnv(c.env, "ls").out
		if got := row(out, "alice/box"); got != "alice/box online "+c.note {
			t.Errorf("%s: alice/box = %q", c.who, got)
		}
		if got := row(out, "alice"); got != "" {
			t.Errorf("%s: a node with a shared target has its own line %q", c.who, got)
		}
	}
	{ // A v0.3.0 client decodes the list into these fields.
		var l []struct {
			Name   string    `json:"name"`
			Online bool      `json:"online"`
			Seen   time.Time `json:"seen"`
		}
		if err := call(lister, "/v1/targets", struct{}{}, &l); err != nil || len(l) != 3 ||
			l[0].Name != "alice/box" || !l[0].Online || l[0].Seen.IsZero() || l[1].Name != "carol" || l[2].Name != "dave" {
			t.Errorf("targets for a v0.3.0 client = %+v, %v", l, err)
		}
	}

	// A token without a matching glob is refused before the node hears of the command.
	for who, env := range map[string][]string{"lister": lister, "narrow": narrow} {
		for _, target := range []string{"alice/box", "dave/box", "nobody/box"} {
			r := rexEnv(env, target, "echo forbidden")
			if r.code != exitNoPerm || r.out != "" || !strings.Contains(r.err, "can list targets, but cannot run commands in "+target) {
				t.Errorf("%s runs in %s: %d %q %s", who, target, r.code, r.out, r.err)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(tmp, "node", "audit.log")); err != nil || bytes.Contains(b, []byte("forbidden")) {
		t.Errorf("node audit after refused runs: %v\n%s", err, b)
	}
	if r := rexEnv(legacy, "alice/box", "echo legacy"); r.out != "legacy\n" {
		t.Errorf("v0.3.0 token: %q %s %d", r.out, r.err, r.code)
	}

	{ // A node cannot forge lines for the other callers with bad target names.
		exec.Command("tmux", "-L", daveSock, "kill-server").Run()
		cert, err := tls.LoadX509KeyPair(filepath.Join(tmp, "dave", "cert.pem"), filepath.Join(tmp, "dave", "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		tc := pinnedTLS(legacyCred.FP)
		tc.Certificates = []tls.Certificate{cert}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
		names := map[string][]string{"targets": {"db", "x\nalice/fake  online"}}
		if err := postJSON(context.Background(), hc, "https://"+addr+"/v1/node/announce", "", names, nil); err != nil {
			t.Fatal(err)
		}
		if out := rexEnv(lister, "ls").out; row(out, "dave/db") != "dave/db online run not allowed" || strings.Contains(out, "fake") {
			t.Errorf("ls with a bad target name = %q", out)
		}
	}

	{ // A caller cancels only its own jobs.
		req := runReq{ID: randHex(16), Node: "alice", Target: "box", Cmd: "sleep 3; echo finished", Timeout: 20}
		var got result
		done := make(chan error, 1)
		go func() { done <- call(all, "/v1/run", req, &got) }()
		time.Sleep(time.Second)
		for who, env := range map[string][]string{"lister": lister, "narrow": narrow, "legacy": legacy} {
			var he *httpErr
			if err := call(env, "/v1/cancel", map[string]string{"id": req.ID}, nil); !errors.As(err, &he) || he.status != http.StatusNotFound {
				t.Errorf("%s cancels the job of another caller: %v", who, err)
			}
		}
		if err := <-done; err != nil || got.Code != 0 || got.Out != "finished\n" {
			t.Errorf("job after cancels by other callers: %+v, %v", got, err)
		}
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

	// A list-only token expires and is revoked like the others.
	{
		short := []string{strings.TrimSpace(must(rex("hub", "token", "-ttl", "2s", "peek")).out)}
		if out := rex("hub", "ls").out; !strings.HasPrefix(row(out, "token peek"), "token peek list-only expires ") {
			t.Errorf("hub ls with a list-only ttl = %q", out)
		}
		must(rexEnv(short, "ls"))
		time.Sleep(2500 * time.Millisecond)
		if r := rexEnv(short, "ls"); r.code != exitNoPerm || strings.Contains(r.out, "alice") {
			t.Errorf("expired list-only token: %d %q", r.code, r.out)
		}
		gone := []string{strings.TrimSpace(must(rex("hub", "token", "gone")).out)}
		must(rex("hub", "revoke", "gone"))
		if r := rexEnv(gone, "ls"); r.code != exitNoPerm || strings.Contains(r.out, "alice") {
			t.Errorf("revoked list-only token: %d %q", r.code, r.out)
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

	// The hub forgets a target that is no longer shared.
	must(rex("unshare", "box"))
	eventually("box withdrawn", func() bool { return row(rexEnv(lister, "ls").out, "alice") == "alice online node, no shared targets" })
	must(rex("share", "box"))
	eventually("box back", func() bool { return row(rexEnv(lister, "ls").out, "alice/box") != "" })

	// Audit trails on both sides.
	for _, f := range []string{filepath.Join(tmp, "hub", "audit.log"), filepath.Join(tmp, "node", "audit.log")} {
		if b, _ := os.ReadFile(f); !bytes.Contains(b, []byte("echo signed")) {
			t.Errorf("%s lacks the command:\n%s", f, b)
		}
	}

	// Offline node: 69 once it stops announcing.
	exec.Command("tmux", "-L", sockName, "kill-session", "-t", "=rex-node").Run()
	eventually("node offline", func() bool { return rexEnv(all, "alice/box", "true").code == exitUnavailable })
	if got := row(rexEnv(lister, "ls").out, "alice/box"); !strings.HasPrefix(got, "alice/box offline, last seen 20") || !strings.HasSuffix(got, " run not allowed") {
		t.Errorf("offline target = %q", got)
	}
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

	{ // A v0.3.0 hub lists only the targets that the caller can run in, and does not say it.
		ca, caKey, err := loadCA(hubDir)
		if err != nil {
			t.Fatal(err)
		}
		key := newECKey()
		leaf, err := issueCert(ca, caKey, &key.PublicKey, "rex hub", x509.ExtKeyUsageServerAuth, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"name":"alice/box","online":true,"seen":"2026-12-16T08:00:00Z"},{"name":"alice/db","online":false,"seen":"2026-12-16T08:00:00Z"}]`)
		}))
		old.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, ca.Raw}, PrivateKey: key}}}
		old.StartTLS()
		defer old.Close()
		c := legacyCred
		c.Addr = old.Listener.Addr().String()
		out := must(rexEnv([]string{"REX_HUB=" + c.String()}, "ls")).out
		if row(out, "alice/box") != "alice/box online run allowed" ||
			!strings.HasPrefix(row(out, "alice/db"), "alice/db offline, last seen 2026-12-16 ") || !strings.HasSuffix(row(out, "alice/db"), " run allowed") {
			t.Errorf("ls from a v0.3.0 hub = %q", out)
		}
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
