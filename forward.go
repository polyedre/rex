package main

// The port forward: `rex forward` on the caller, the pairing on the hub, and
// `rex share-port` and the connection to the target on the node.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxForwards  = 16               // open connections per caller token
	openTimeout  = 20 * time.Second // from the open on the hub to the stream of the node
	dialTimeout  = 10 * time.Second
	recheckEvery = time.Second // how often the hub and the node check that a connection is still permitted
)

// forwardReq is the open request of a caller.
type forwardReq struct {
	ID     string     `json:"id"`
	Node   string     `json:"node"`
	Port   string     `json:"port"` // host:port
	Signed *signedReq `json:"signed,omitempty"`
}

// forwardReply is the answer of a node to an open. Without an error, the
// connection that carries it becomes the stream.
type forwardReply struct {
	ID     string `json:"id"`
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

var hostRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]*$`)

// parsePort returns the canonical form of an exact host:port.
func parsePort(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	n, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil || n == 0 {
		return "", fmt.Errorf("bad port %q: want an exact <host>:<port>, for example mail.example.com:443", s)
	}
	host = strings.ToLower(host)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.String()
	} else if !hostRe.MatchString(host) {
		return "", fmt.Errorf("bad host in %q: want an exact name or address, without a wildcard", s)
	}
	return net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
}

func parsePortGlob(g string) (string, error) {
	if p, err := parsePort(g); err == nil {
		return p, nil
	}
	if _, err := path.Match(g, ""); err != nil || !strings.Contains(g, ":") || strings.ContainsAny(g, "/ \t\r\n") {
		return "", fmt.Errorf("bad port glob %q: want <host>:<port>, for example 'mail.example.com:443'", g)
	}
	return strings.ToLower(g), nil
}

func parseNodePortGlob(s string) (string, error) {
	node, g, ok := strings.Cut(s, "/")
	if _, err := path.Match(node, ""); !ok || node == "" || err != nil || strings.ContainsAny(node, " \t\r\n") {
		return "", fmt.Errorf("bad port glob %q: want <node>/<host>:<port>, for example 'alice/mail.example.com:443'", s)
	}
	g, err := parsePortGlob(g)
	return node + "/" + g, err
}

// portAllowed also compares the text, because the brackets of an IPv6 address
// are a character class in a glob.
func portAllowed(globs []string, port string) bool {
	return slices.Contains(globs, port) || allowed(globs, port)
}

// parseMixed parses flags that can come before, between or after the arguments.
func parseMixed(fs *flag.FlagSet, args []string) (pos []string) {
	for {
		fs.Parse(args)
		if args = fs.Args(); len(args) == 0 {
			return pos
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

// watch cancels a connection when check finds that it is no longer permitted.
func watch(ctx context.Context, cancel context.CancelCauseFunc, check func() error) {
	t := time.NewTicker(recheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := check(); err != nil {
				cancel(err)
				return
			}
		}
	}
}

func closeRecord(rec map[string]any, toTarget, toCaller int64, err error) map[string]any {
	rec["event"], rec["to_target"], rec["to_caller"] = "forward-close", toTarget, toCaller
	if err != nil {
		rec["error"] = err.Error()
	}
	return rec
}

// --- hub ---

// forward is a connection that a caller asked for, from the open to the close.
type forward struct {
	node    string
	claimed bool // the node answered; hub.mu protects it
	stream  chan *frameConn
	refused chan forwardReply
	done    <-chan struct{}
}

func (h *hub) forward(w http.ResponseWriter, r *http.Request) {
	caller, tok, ok := h.tokenAuth(w, r)
	if !ok {
		return
	}
	var req forwardReq
	if !decode(w, r, &req) {
		return
	}
	port, err := parsePort(req.Port)
	if err != nil || !nameRe.MatchString(req.Node) || !nameRe.MatchString(req.ID) || r.Header.Get("Upgrade") != streamProto {
		httpFail(w, http.StatusBadRequest, "bad request")
		return
	}
	nt := req.Node + "/" + port
	record := func() map[string]any {
		return map[string]any{"id": req.ID, "caller": caller, "target": nt, "signed": req.Signed != nil}
	}
	refuse := func(event string, code int, f string, a ...any) {
		rec := record()
		rec["event"], rec["error"] = event, fmt.Sprintf(f, a...)
		h.logAudit(rec)
		httpFail(w, code, f, a...)
	}
	if !portAllowed(tok.Ports, nt) {
		refuse("forward-denied", http.StatusForbidden, "caller %q may not open %s", caller, nt)
		return
	}
	var node nodeRec
	enrolled := false
	if err := withState(h.dir, false, func(s *hubState) error { node, enrolled = s.Nodes[req.Node]; return nil }); err != nil {
		refuse("forward-failed", http.StatusInternalServerError, "hub state: %v", err)
		return
	}
	if !enrolled {
		refuse("forward-failed", http.StatusNotFound, "no node %q", req.Node)
		return
	}
	if !h.online(req.Node) {
		refuse("forward-failed", http.StatusServiceUnavailable, "node %q is offline", req.Node)
		return
	}

	// The server cancels the request context when a read of the hijacked
	// connection fails, also at its normal end. Only the open can depend on it.
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(r.Context()))
	defer cancel(nil)
	callerGone := context.AfterFunc(r.Context(), func() { cancel(errors.New("the caller closed the connection")) })
	f := &forward{node: req.Node, stream: make(chan *frameConn), refused: make(chan forwardReply, 1), done: ctx.Done()}
	h.mu.Lock()
	dup, full := h.forwards[req.ID] != nil, h.forwarding[caller] >= maxForwards
	if !dup && !full {
		h.forwards[req.ID] = f
		h.forwarding[caller]++
	}
	h.mu.Unlock()
	if dup {
		refuse("forward-failed", http.StatusConflict, "duplicate connection id")
		return
	}
	if full {
		refuse("forward-failed", http.StatusTooManyRequests, "caller %q already has %d forwarded connections open", caller, maxForwards)
		return
	}
	defer func() {
		h.mu.Lock()
		delete(h.forwards, req.ID)
		if h.forwarding[caller]--; h.forwarding[caller] == 0 {
			delete(h.forwarding, caller)
		}
		h.mu.Unlock()
	}()
	go watch(ctx, cancel, func() error {
		return withState(h.dir, false, func(s *hubState) error {
			if t := s.Tokens[caller]; t.Hash != tok.Hash || t.expired() || !portAllowed(t.Ports, nt) {
				return errors.New("caller token expired or revoked")
			}
			if s.Nodes[req.Node].Key != node.Key {
				return fmt.Errorf("node %q revoked", req.Node)
			}
			return nil
		})
	})

	select {
	case h.conn(req.Node).msgs <- msg{Type: "open", ID: req.ID, Caller: caller, Target: port, Signed: req.Signed}:
	default:
		refuse("forward-failed", http.StatusServiceUnavailable, "node %q is not picking up work", req.Node)
		return
	}
	var ns *frameConn
	timeout := time.NewTimer(openTimeout)
	defer timeout.Stop()
	select {
	case ns = <-f.stream:
	case rep := <-f.refused:
		if rep.Status < 400 || rep.Status > 599 {
			rep.Status = http.StatusBadGateway
		}
		refuse("forward-failed", rep.Status, "%s", rep.Error)
		return
	case <-timeout.C:
		refuse("forward-failed", http.StatusGatewayTimeout, "node %q did not answer in %s (it needs a rex that can forward ports)", req.Node, openTimeout)
		return
	case <-ctx.Done():
		refuse("forward-failed", http.StatusForbidden, "%v", context.Cause(ctx))
		return
	}
	if !callerGone() {
		ns.abort()
		refuse("forward-failed", http.StatusForbidden, "%v", context.Cause(ctx))
		return
	}
	cs, err := hijack(w)
	if err != nil {
		ns.abort()
		rec := record()
		rec["event"], rec["error"] = "forward-failed", err.Error()
		h.logAudit(rec)
		return
	}
	rec := record()
	rec["event"] = "forward-open"
	h.logAudit(rec)
	toCaller, toTarget, err := relay(ctx, cs, ns)
	h.logAudit(closeRecord(record(), toTarget, toCaller, err))
}

// nodeForward gets the answer of a node to an open, and gives its stream to the caller.
func (h *hub) nodeForward(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodeAuth(w, r)
	if !ok {
		return
	}
	var rep forwardReply
	if !decode(w, r, &rep) {
		return
	}
	h.mu.Lock()
	f := h.forwards[rep.ID]
	ok = f != nil && f.node == node && !f.claimed
	if ok {
		f.claimed = true
	}
	h.mu.Unlock()
	if !ok {
		httpFail(w, http.StatusNotFound, "no such connection")
		return
	}
	if rep.Error != "" {
		f.refused <- rep
		return
	}
	s, err := hijack(w)
	if err != nil {
		f.refused <- forwardReply{Error: "stream from the node: " + err.Error()}
		return
	}
	select {
	case f.stream <- s:
	case <-f.done:
		s.abort()
	}
}

// --- node ---

func portsFile() string { return filepath.Join(nodeDir(), "ports") }

// sharedPorts lists the host:port that the node owner shares.
func sharedPorts() ([]string, error) {
	b, err := os.ReadFile(portsFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return strings.Fields(string(b)), err
}

func setSharePort(s string, on bool) {
	port, err := parsePort(s)
	if err != nil {
		fail(2, "%v", err)
	}
	if err := os.MkdirAll(nodeDir(), 0o700); err != nil {
		fail(1, "%v", err)
	}
	lock, err := os.OpenFile(portsFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fail(1, "%v", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		fail(1, "%v", err)
	}
	l, err := sharedPorts()
	if err != nil {
		fail(1, "%v", err)
	}
	shared := slices.Contains(l, port)
	switch {
	case on && shared:
		return
	case on:
		l = append(l, port)
	case !shared:
		fail(1, "port %s is not shared (see rex ls)", port)
	default:
		l = slices.DeleteFunc(l, func(p string) bool { return p == port })
	}
	var b strings.Builder
	for _, p := range l {
		b.WriteString(p + "\n")
	}
	tmp := portsFile() + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		fail(1, "%v", err)
	}
	if err := os.Rename(tmp, portsFile()); err != nil {
		fail(1, "%v", err)
	}
}

func checkShared(port string) error {
	l, err := sharedPorts()
	if err != nil {
		return err
	}
	if !slices.Contains(l, port) {
		return fmt.Errorf("the node does not share %s", port)
	}
	return nil
}

// portPayload is what a caller signs to open a port. It has no field in common
// with a command in sigPayload except the node, the nonce and the time.
type portPayload struct {
	Node  string `json:"node"`
	Port  string `json:"port"`
	Nonce string `json:"nonce"`
	Time  int64  `json:"time"`
}

func (n *node) verifyPort(s *signedReq, trusted []trustEntry) (portPayload, *trustEntry, error) {
	var p portPayload
	e, err := signer(s, trusted)
	if err != nil {
		return p, nil, err
	}
	if err := json.Unmarshal(s.Payload, &p); err != nil {
		return p, nil, err
	}
	if p.Port == "" {
		return p, nil, errors.New("not a signed port open")
	}
	if err := n.checkFresh(p.Node, p.Time); err != nil {
		return p, nil, err
	}
	if !portAllowed(e.ports(), p.Port) {
		return p, nil, fmt.Errorf("key %q may not open %s", e.name, p.Port)
	}
	return p, e, n.useNonce(p.Nonce)
}

// open connects to a shared port and gives the stream to the hub.
func (n *node) open(m msg) {
	by, port := "hub:"+m.Caller, m.Target
	record := func(event string, err error) map[string]any {
		rec := map[string]any{"event": event, "id": m.ID, "by": by, "target": port}
		if err != nil {
			rec["error"] = err.Error()
		}
		return rec
	}
	refuse := func(event string, status int, err error) {
		n.logAudit(record(event, err))
		if err := n.post("/v1/node/forward", forwardReply{m.ID, status, fmt.Sprintf("node %q: %v", n.cfg.Name, err)}, nil); err != nil {
			log.Printf("forward %s: %v", m.ID, err)
		}
	}

	trusted, err := loadTrusted()
	if err != nil {
		refuse("forward-failed", http.StatusInternalServerError, err)
		return
	}
	var key ed25519.PublicKey
	if len(trusted) > 0 {
		p, e, err := n.verifyPort(m.Signed, trusted)
		if err != nil {
			refuse("forward-refused", http.StatusForbidden, err)
			return
		}
		// Open what the caller signed, not what the hub says it signed.
		by, port, key = "key:"+e.name, p.Port, e.key
	}
	if err := checkShared(port); err != nil {
		refuse("forward-refused", http.StatusNotFound, err)
		return
	}
	c, err := net.DialTimeout("tcp", port, dialTimeout)
	if err != nil {
		refuse("forward-failed", http.StatusBadGateway, err)
		return
	}
	t := &tcpEnd{TCPConn: c.(*net.TCPConn)}
	s, err := dialStream(context.Background(), n.cfg.Hub, n.tls, "/v1/node/forward", "", forwardReply{ID: m.ID})
	if err != nil {
		t.abort()
		n.logAudit(record("forward-failed", err))
		return
	}
	n.logAudit(record("forward-open", nil))
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	go watch(ctx, cancel, func() error {
		if err := checkShared(port); err != nil {
			return err
		}
		return checkTrust(key, port)
	})
	toCaller, toTarget, err := relay(ctx, s, t)
	n.logAudit(closeRecord(record("", nil), toTarget, toCaller, err))
}

// checkTrust tells if a connection opened with key (nil: unsigned) is still permitted.
func checkTrust(key ed25519.PublicKey, port string) error {
	trusted, err := loadTrusted()
	if err != nil {
		return err
	}
	if key == nil && len(trusted) == 0 {
		return nil
	}
	for _, e := range trusted {
		if key.Equal(e.key) && portAllowed(e.ports(), port) {
			return nil
		}
	}
	return errors.New("the node no longer trusts this connection")
}

// --- caller ---

func forwardPort(args []string) {
	fs := flag.NewFlagSet("forward", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:0", "local address")
	pos := parseMixed(fs, args)
	if len(pos) != 1 {
		fail(2, "usage: rex forward [-listen 127.0.0.1:PORT] <node>/<host>:<port>")
	}
	node, port, _ := strings.Cut(pos[0], "/")
	if !nameRe.MatchString(node) {
		fail(2, "want <node>/<host>:<port>, with a node name that matches %s", nameRe)
	}
	port, err := parsePort(port)
	if err != nil {
		fail(2, "%v", err)
	}
	host, lport, err := net.SplitHostPort(*listen)
	if err != nil {
		fail(2, "bad -listen %q: %v", *listen, err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	key, err := loadCallerKey()
	if err != nil && os.Getenv("REX_KEY") != "" {
		fail(1, "REX_KEY: %v", err)
	}
	c, _ := hubClient()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, lport))
	if err != nil {
		fail(1, "%v", err)
	}
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		fmt.Fprintln(os.Stderr, "rex: warning: each machine that reaches this address can use the forward")
	}
	fmt.Fprintf(os.Stderr, "forwarding to %s/%s through the hub %s; C-c stops it; connect to:\n", node, port, c.Addr)
	fmt.Println(ln.Addr())

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	context.AfterFunc(ctx, func() { ln.Close() })
	var wg sync.WaitGroup
	for ctx.Err() == nil {
		lc, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "rex: accept: %v\n", err)
				time.Sleep(100 * time.Millisecond) // for example, no free file descriptor
			}
			continue
		}
		wg.Go(func() {
			t := &tcpEnd{TCPConn: lc.(*net.TCPConn)}
			if err := forwardConn(ctx, t, node, port, key); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "rex: %s/%s: connection from %s: %v\n", node, port, lc.RemoteAddr(), err)
			}
		})
	}
	wg.Wait()
	os.Exit(130)
}

func forwardConn(ctx context.Context, t *tcpEnd, node, port string, key ed25519.PrivateKey) error {
	c, _, err := loadCred() // for each connection: a new grant or a revoke applies at once
	if err != nil {
		t.abort()
		return err
	}
	req := forwardReq{ID: randHex(16), Node: node, Port: port}
	if key != nil {
		req.Signed = sign(key, portPayload{node, port, randHex(16), time.Now().Unix()})
	}
	s, err := dialStream(ctx, c.Addr, pinnedTLS(c.FP), "/v1/forward", c.Secret, req)
	if err != nil {
		t.abort()
		return err
	}
	_, _, err = relay(ctx, t, s)
	return err
}
