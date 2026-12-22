package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var rigs atomic.Int32

// rig is a hub on localhost and this machine enrolled as node "alice", with
// their own directories and tmux server, so that the tests can run in parallel.
type rig struct {
	t             *testing.T
	sock          string
	tmp, bin, hub string
	env           []string
	node          *os.Process // the node loop, in tmux
}

type cmdResult struct {
	out, err string
	code     int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	tmp := t.TempDir()
	r := &rig{t: t, tmp: tmp, bin: filepath.Join(tmp, "rex"),
		sock: fmt.Sprintf("rexforward-%d-%d", os.Getpid(), rigs.Add(1))}
	if out, err := exec.Command("go", "build", "-o", r.bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	r.env = append(os.Environ(),
		"REX_SOCKET="+r.sock,
		"REX_NODE_DIR="+filepath.Join(tmp, "node"),
		"REX_HUB_DATA="+filepath.Join(tmp, "hub"),
		"HOME="+filepath.Join(tmp, "home"),
		"XDG_CONFIG_HOME="+filepath.Join(tmp, "home", ".config"),
		"REX_HUB=", "REX_HUB_FILE=", "REX_KEY=")
	t.Cleanup(func() { r.tmux("kill-server").Run() })

	ln := listen(t)
	r.hub = ln.Addr().String()
	ln.Close()
	hub := r.command(nil, "serve", "-listen", r.hub, "-addr", r.hub)
	if err := hub.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hub.Process.Kill(); hub.Wait() })
	r.eventually("hub to listen", func() bool {
		c, err := net.Dial("tcp", r.hub)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	r.must("join", strings.TrimPrefix(strings.TrimSpace(r.must("hub", "invite", "alice").out), "rex join "))
	pid, err := r.tmux("list-panes", "-t", "="+nodeSession, "-F", "#{pane_pid}").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(pid)))
	if err != nil {
		t.Fatal(err)
	}
	if r.node, err = os.FindProcess(n); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) tmux(args ...string) *exec.Cmd {
	return exec.Command("tmux", append([]string{"-L", r.sock}, args...)...)
}

func (r *rig) command(env []string, args ...string) *exec.Cmd {
	c := exec.Command(r.bin, args...)
	c.Env = append(append([]string{}, r.env...), env...)
	return c
}

func (r *rig) rex(env []string, args ...string) cmdResult {
	r.t.Helper()
	c := r.command(env, args...)
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		r.t.Fatal(err)
	}
	return cmdResult{o.String(), e.String(), c.ProcessState.ExitCode()}
}

func (r *rig) must(args ...string) cmdResult {
	r.t.Helper()
	res := r.rex(nil, args...)
	if res.code != 0 {
		r.t.Fatalf("rex %q: exit %d: %s%s", args, res.code, res.out, res.err)
	}
	return res
}

func (r *rig) eventually(what string, f func() bool) {
	r.t.Helper()
	for end := time.Now().Add(30 * time.Second); !f(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (r *rig) token(name string, args ...string) []string {
	r.t.Helper()
	return []string{strings.TrimSpace(r.must(append([]string{"hub", "token", name}, args...)...).out)}
}

func (r *rig) waitOnline(env []string) {
	r.t.Helper()
	r.eventually("node online", func() bool { return r.rex(env, "alice/none", "true").code == 255 })
}

// auditLog returns the records of one side ("hub" or "node").
func (r *rig) auditLog(side string) (raw string, recs []map[string]any) {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.tmp, side, "audit.log"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		m := map[string]any{}
		if json.Unmarshal([]byte(l), &m) == nil {
			recs = append(recs, m)
		}
	}
	return string(b), recs
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type forwarder struct {
	r    *rig
	addr string
	log  *syncBuffer
	cmd  *exec.Cmd
}

// forward starts `rex forward` and reads the local address that it prints.
func (r *rig) forward(env []string, args ...string) *forwarder {
	r.t.Helper()
	f := &forwarder{r: r, log: &syncBuffer{}, cmd: r.command(env, append([]string{"forward"}, args...)...)}
	f.cmd.Stderr = f.log
	out, err := f.cmd.StdoutPipe()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := f.cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { f.cmd.Process.Kill(); f.cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		f.cmd.Wait()
		r.t.Fatalf("rex forward %q printed no address: %v\n%s", args, err, f.log)
	}
	f.addr = strings.TrimSpace(line)
	return f
}

func (f *forwarder) dial() *net.TCPConn {
	f.r.t.Helper()
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		f.r.t.Fatal(err)
	}
	f.r.t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(60 * time.Second))
	return c.(*net.TCPConn)
}

// refused makes one connection. It must break without data, and `rex forward` must tell why.
func (f *forwarder) refused(why string) {
	f.r.t.Helper()
	before := len(f.log.String())
	c := f.dial()
	if b, err := io.ReadAll(c); err == nil || len(b) > 0 {
		f.r.t.Errorf("want a reset (%s), got %q, %v", why, b, err)
	}
	f.r.eventually("the reason "+why, func() bool { return strings.Contains(f.log.String()[before:], why) })
}

func echoes(t *testing.T, c net.Conn, s string) {
	t.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		t.Fatalf("write %q: %v", s, err)
	}
	b := make([]byte, len(s))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != s {
		t.Fatalf("echo of %q = %q, %v", s, b, err)
	}
}

// cut checks that c breaks soon, and not with the clean end of a complete stream.
func cut(t *testing.T, what string, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ne net.Error
	if _, err := c.Read(make([]byte, 1)); err == nil || err == io.EOF || (errors.As(err, &ne) && ne.Timeout()) {
		t.Errorf("%s: connection not cut: %v", what, err)
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// serveTCP serves each connection with f and counts them.
func serveTCP(t *testing.T, f func(*net.TCPConn)) (addr string, accepted *atomic.Int32) {
	t.Helper()
	ln, n := listen(t), &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() { defer c.Close(); f(c.(*net.TCPConn)) }()
		}
	}()
	return ln.Addr().String(), n
}

func echo(c *net.TCPConn) { io.Copy(c, c); c.CloseWrite() }

func pattern(n int) []byte {
	b := make([]byte, n)
	x := uint32(1)
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return b
}

func TestForward(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	addr, accepted := serveTCP(t, echo)
	big := pattern(8 << 20)

	mail := r.token("mail", "--port", "alice/"+addr)
	wide := r.token("wide", "alice/*", "--port", "alice/*:*")
	panes := r.token("panes", "alice/*")
	if out := r.must("hub", "ls").out; !strings.Contains(out, "--port alice/"+addr) {
		t.Errorf("hub ls = %q", out)
	}
	for _, a := range [][]string{
		{"hub", "token", "x", "--port", "noslash:1"}, {"hub", "token", "x", "--port", "alice/noport"},
		{"share-port", "*:443"}, {"share-port", "host"}, {"share-port", "host:0"}, {"share-port", "host:1-9"},
		{"share-port", "host:https"}, {"share-port", "h*st:443"}, {"share-port", ":443"}, {"share-port", "a b:443"},
		{"forward"}, {"forward", "alice/box"}, {"forward", addr}, {"forward", "alice/*:443"},
	} {
		if res := r.rex(mail, a...); res.code != 2 {
			t.Errorf("rex %q: exit %d, want 2: %s", a, res.code, res.err)
		}
	}
	if res := r.rex(nil, "forward", "alice/"+addr); res.code != 2 || !strings.Contains(res.err, "REX_HUB") {
		t.Errorf("forward without a credential: %d %s", res.code, res.err)
	}
	r.waitOnline(wide)

	// The node refuses a port that it does not share, although the token allows it.
	fwide := r.forward(wide, "alice/"+addr)
	fwide.refused("does not share " + addr)

	r.must("share-port", addr)
	r.must("share-port", addr) // no duplicate
	if out := r.must("ls").out; strings.Count(out, addr+"\tport\tshared\n") != 1 {
		t.Errorf("ls on the node = %q", out)
	}

	// The hub refuses a token without the port grant. The node does not hear of it.
	r.forward(panes, "alice/"+addr).refused("may not open")
	if raw, _ := r.auditLog("node"); strings.Contains(raw, "panes") {
		t.Errorf("node heard of a denied caller:\n%s", raw)
	}
	if res := r.rex(mail, "alice/box", "true"); res.code != exitNoPerm {
		t.Errorf("a port grant must not run commands: %d %s", res.code, res.err)
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the target got %d connections before a permitted one", n)
	}

	f := r.forward(mail, "alice/"+addr)
	if h, _, _ := net.SplitHostPort(f.addr); h != "127.0.0.1" {
		t.Errorf("default listen address = %q", f.addr)
	}
	{ // Interactive bytes, then a half close.
		c := f.dial()
		echoes(t, c, "hello-payload")
		echoes(t, c, "again")
		c.CloseWrite()
		if b, err := io.ReadAll(c); err != nil || len(b) > 0 {
			t.Errorf("after the half close: %q, %v", b, err)
		}
	}
	{ // Large payload, both ways at the same time.
		c := f.dial()
		go func() { c.Write(big); c.CloseWrite() }()
		b, err := io.ReadAll(c)
		if err != nil || sha256.Sum256(b) != sha256.Sum256(big) {
			t.Errorf("large payload: %d of %d bytes, %v", len(b), len(big), err)
		}
	}

	// A port that nobody listens on.
	ln := listen(t)
	closed := ln.Addr().String()
	ln.Close()
	r.must("share-port", closed)
	r.forward(wide, "alice/"+closed).refused("connection refused")

	// -listen, with and without a host.
	free := listen(t)
	_, port, _ := net.SplitHostPort(free.Addr().String())
	free.Close()
	fl := r.forward(mail, "-listen", ":"+port, "alice/"+addr)
	if fl.addr != "127.0.0.1:"+port {
		t.Errorf("-listen :%s listens on %s", port, fl.addr)
	}
	c := fl.dial()
	echoes(t, c, "x")
	fl.cmd.Process.Signal(syscall.SIGTERM)
	cut(t, "SIGTERM to rex forward", c)
	if fl.cmd.Wait(); fl.cmd.ProcessState.ExitCode() != 130 {
		t.Errorf("forward after SIGTERM: %v", fl.cmd.ProcessState)
	}

	// Both audit logs record the open, the close and the byte counts, and no payload.
	for side, want := range map[string]string{"hub": "alice/" + addr, "node": addr} {
		found := func() bool {
			_, recs := r.auditLog(side)
			opened, closed := map[any]bool{}, false
			for _, m := range recs {
				if m["target"] != want || (m["caller"] != "mail" && m["by"] != "hub:mail") {
					continue
				}
				switch m["event"] {
				case "forward-open":
					opened[m["id"]] = true
				case "forward-close":
					closed = closed || opened[m["id"]] && m["error"] == nil &&
						m["to_target"] == float64(len(big)) && m["to_caller"] == float64(len(big))
				}
			}
			return closed
		}
		for end := time.Now().Add(5 * time.Second); !found() && time.Now().Before(end); {
			time.Sleep(50 * time.Millisecond)
		}
		raw, _ := r.auditLog(side)
		if !found() {
			t.Errorf("%s audit lacks the open and the close of the large payload:\n%s", side, raw)
		}
		if strings.Contains(raw, "hello-payload") {
			t.Errorf("%s audit has the payload", side)
		}
	}
	if raw, _ := r.auditLog("hub"); !strings.Contains(raw, `"forward-denied"`) {
		t.Errorf("hub audit has no denial:\n%s", raw)
	}
	if raw, _ := r.auditLog("node"); !strings.Contains(raw, `"forward-refused"`) {
		t.Errorf("node audit has no refusal:\n%s", raw)
	}
}

// TLS is end to end: the program checks the certificate of the target.
func TestForwardTLS(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprintf(w, "%s from %s", req.URL.Path, req.TLS.ServerName)
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	r.must("share-port", addr)
	tok := r.token("mail", "--port", "alice/"+addr)
	r.waitOnlinePort(tok, addr)
	f := r.forward(tok, "alice/"+addr)

	hc := srv.Client()
	tr := hc.Transport.(*http.Transport)
	tr.DialContext = nil
	tr.TLSClientConfig.ServerName = "example.com" // a name in the certificate of httptest
	resp, err := hc.Get("https://" + f.addr + "/EWS")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "/EWS from example.com" || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, srv.Certificate().Raw) {
		t.Errorf("TLS through the forward: %q", b)
	}
	if _, err := tls.Dial("tcp", f.addr, &tls.Config{ServerName: "example.com"}); err == nil {
		t.Error("a client that does not know the CA of the target must refuse it")
	}
}

// waitOnlinePort waits until a forward opens.
func (r *rig) waitOnlinePort(env []string, addr string) {
	r.t.Helper()
	r.eventually("node online", func() bool {
		f := r.forward(env, "alice/"+addr)
		defer func() { f.cmd.Process.Kill(); f.cmd.Wait() }()
		c := f.dial()
		c.CloseWrite()
		_, err := io.ReadAll(c)
		return err == nil
	})
}

// Each side can end its direction first, and a slow reader still gets all bytes.
func TestForwardHalfClose(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	big := pattern(16 << 20)
	got := make(chan string, 8)
	addr, _ := serveTCP(t, func(c *net.TCPConn) { // sends all, ends, then reads
		c.Write(big)
		c.CloseWrite()
		b, _ := io.ReadAll(c)
		got <- string(b)
	})
	r.must("share-port", addr)
	tok := r.token("mail", "--port", "alice/"+addr)
	r.waitOnline(r.token("probe", "alice/*"))
	c := r.forward(tok, "alice/"+addr).dial()
	time.Sleep(7 * time.Second) // more than the 5 s that crypto/tls gives to its close alert
	b, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(b, big) {
		t.Fatalf("slow reader got %d of %d bytes, %v", len(b), len(big), err)
	}
	io.WriteString(c, "late request")
	c.CloseWrite()
	select {
	case s := <-got:
		if s != "late request" {
			t.Errorf("target got %q", s)
		}
	case <-time.After(10 * time.Second):
		t.Error("the target did not see the end of the stream")
	}
}

func TestForwardCut(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	addr, accepted := serveTCP(t, echo)
	r.must("share-port", addr)
	r.waitOnline(r.token("probe", "alice/*"))
	tok := r.token("mail", "--port", "alice/"+addr)
	f := r.forward(tok, "alice/"+addr)

	// The limit is per token.
	var conns []*net.TCPConn
	for range maxForwards {
		c := f.dial()
		echoes(t, c, "x")
		conns = append(conns, c)
	}
	f.refused(fmt.Sprintf("already has %d", maxForwards))
	other := r.forward(r.token("other", "--port", "alice/"+addr), "alice/"+addr)
	co := other.dial()
	echoes(t, co, "other token")
	conns[0].Close()
	r.eventually("a free slot", func() bool {
		c := f.dial()
		io.WriteString(c, "y")
		_, err := io.ReadFull(c, make([]byte, 1))
		return err == nil
	})

	// Revoke of a token cuts its connections only.
	r.must("hub", "revoke", "mail")
	for _, c := range conns[1:] {
		cut(t, "revoked token", c)
	}
	f.refused("revoked")
	echoes(t, co, "still open")

	// So does unshare-port, on the node.
	r.must("unshare-port", addr)
	cut(t, "unshared port", co)
	n := accepted.Load()
	other.refused("does not share")
	if accepted.Load() != n {
		t.Error("the node opened a connection to an unshared port")
	}
	if res := r.rex(nil, "unshare-port", addr); res.code != 1 {
		t.Errorf("unshare of an unshared port: %d %s", res.code, res.err)
	}

	// A token that expires.
	r.must("share-port", addr)
	brief := r.forward(r.token("brief", "-ttl", "3s", "--port", "alice/"+addr), "alice/"+addr).dial()
	echoes(t, brief, "z")
	cut(t, "expired token", brief)

	// Revoke of the node.
	c := other.dial()
	echoes(t, c, "again")
	r.must("hub", "revoke", "alice")
	cut(t, "revoked node", c)
	other.refused("no node")
}

func TestForwardSigned(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	addr, accepted := serveTCP(t, echo)
	r.must("share-port", addr)
	r.waitOnline(r.token("probe", "alice/*"))
	tok := r.token("mail", "--port", "alice/"+addr)

	early := r.forward(tok, "alice/"+addr).dial() // no key yet: unsigned
	echoes(t, early, "unsigned")

	key := []string{"REX_KEY=" + filepath.Join(r.tmp, "me.key")}
	pub := strings.TrimSpace(r.rex(key, "keygen").out)
	r.must("trust", "me", pub) // all panes, no port
	cut(t, "unsigned connection after rex trust", early)
	r.forward(tok, "alice/"+addr).refused("unsigned")
	signed := r.forward(append(key, tok...), "alice/"+addr)
	signed.refused("may not open")
	if n := accepted.Load(); n != 1 {
		t.Errorf("the target got %d connections, want only the first", n)
	}

	r.must("trust", "me", pub, "--port", addr)
	if out := r.must("trust").out; !strings.Contains(out, "--port "+addr) {
		t.Errorf("trust list = %q", out)
	}
	c := signed.dial()
	echoes(t, c, "signed")
	if _, recs := r.auditLog("node"); recs[len(recs)-1]["by"] != "key:me" {
		t.Errorf("node audit = %v", recs[len(recs)-1])
	}
	r.must("untrust", "me")
	cut(t, "untrusted key", c)
}

// The node stops while it is online for the hub: an open gets no answer.
func TestForwardNodeSilent(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	addr, _ := serveTCP(t, echo)
	r.must("share-port", addr)
	r.waitOnline(r.token("probe", "alice/*"))
	f := r.forward(r.token("mail", "--port", "alice/"+addr), "alice/"+addr)
	open := f.dial()
	echoes(t, open, "x")
	// tmux continues a pane process that stops, so its server must stop first.
	out, err := r.tmux("display-message", "-p", "#{pid}").Output()
	if err != nil {
		t.Fatal(err)
	}
	server, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(server, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(server, syscall.SIGCONT) })
	r.node.Signal(syscall.SIGSTOP)
	f.refused("did not answer")

	// The node dies with a connection open: the program gets a reset, not a clean end.
	r.node.Kill()
	cut(t, "dead node", open)
}

func TestVerifyPort(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	n := &node{cfg: nodeCfg{Name: "alice"}, nonces: map[string]time.Time{}}
	trusted := []trustEntry{{"me", pub, []string{"*", "port:mail:443"}}}
	sign := func(p any) *signedReq {
		b, _ := json.Marshal(p)
		return &signedReq{b, ed25519.Sign(priv, b), pub}
	}
	now := time.Now().Unix()
	ok := sign(portPayload{"alice", "mail:443", "n1", now})
	if p, e, err := n.verifyPort(ok, trusted); err != nil || p.Port != "mail:443" || e.name != "me" {
		t.Fatalf("valid: %v %v", p, err)
	}
	if _, _, err := n.verifyPort(ok, trusted); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Errorf("replay: %v", err)
	}
	tampered := sign(portPayload{"alice", "mail:443", "n2", now})
	tampered.Payload = bytes.Replace(tampered.Payload, []byte("443"), []byte("444"), 1)
	for want, s := range map[string]*signedReq{
		"unsigned":        nil,
		"bad signature":   tampered,
		"signed for node": sign(portPayload{"bob", "mail:443", "n3", now}),
		"expired":         sign(portPayload{"alice", "mail:443", "n4", now - 61}),
		"may not open":    sign(portPayload{"alice", "db:5432", "n5", now}),
		"not a signed":    sign(sigPayload{"alice", "box", "uptime", 5, "n6", now}),
	} {
		if _, _, err := n.verifyPort(s, trusted); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if _, _, err := n.verify(sign(portPayload{"alice", "mail:443", "n7", now}), trusted); err == nil {
		t.Error("a signed port open was accepted as a command")
	}
}
