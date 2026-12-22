package main

// The hub: a relay between callers (agents running `rex node/target cmd`) and
// nodes (machines holding tmux panes, which dial out to it). It keeps a small
// JSON state (CA, invites, enrolled nodes, caller tokens) in its data dir and
// never stores command output.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

const (
	pollHold     = 20 * time.Second // how long a node's poll waits for work
	onlineWindow = 15 * time.Second // a node announcing within this is online
	maxInFlight  = 16               // concurrent commands per caller token
	inviteTTL    = 15 * time.Minute
)

type hubState struct {
	Addr    string              `json:"addr"`
	Invites map[string]invite   `json:"invites"` // by sha256(secret)
	Nodes   map[string]nodeRec  `json:"nodes"`
	Tokens  map[string]tokenRec `json:"tokens"` // by caller name
}

type invite struct {
	Node    string    `json:"node"`
	Expires time.Time `json:"expires"`
}

type nodeRec struct {
	Key    string    `json:"key"` // fingerprint of the node's public key
	Joined time.Time `json:"joined"`
}

type tokenRec struct {
	Hash string `json:"hash"`
	// Allow is empty for a list-only token.
	Allow   []string  `json:"allow"`
	Ports   []string  `json:"ports,omitempty"` // globs of <node>/<host>:<port>
	Created time.Time `json:"created"`
	// Expires is zero for a token that does not expire.
	Expires time.Time `json:"expires,omitzero"`
}

func (t tokenRec) expired() bool { return !t.Expires.IsZero() && time.Now().After(t.Expires) }

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// withState runs f on the hub state under a file lock shared by `rex serve`
// and `rex hub`, saving it afterwards when write is set and f succeeded.
func withState(dir string, write bool, f func(*hubState) error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "state.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	how := syscall.LOCK_SH
	if write {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(lock.Fd()), how); err != nil {
		return err
	}
	s := &hubState{}
	file := filepath.Join(dir, "state.json")
	if b, err := os.ReadFile(file); err == nil {
		if err := json.Unmarshal(b, s); err != nil {
			return fmt.Errorf("%s: %v", file, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Invites == nil {
		s.Invites = map[string]invite{}
	}
	if s.Nodes == nil {
		s.Nodes = map[string]nodeRec{}
	}
	if s.Tokens == nil {
		s.Tokens = map[string]tokenRec{}
	}
	if err := f(s); err != nil || !write {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// loadCA returns the hub CA, creating it on first use.
func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	err := withState(dir, true, func(*hubState) error { // the lock serializes creation
		if _, err := os.Stat(certPath); err == nil {
			return nil
		}
		key := newECKey()
		t := &x509.Certificate{
			SerialNumber:          bigSerial(),
			Subject:               pkixName("rex hub CA"),
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(20, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(randReader, t, t, &key.PublicKey, key)
		if err != nil {
			return err
		}
		kb, _ := x509.MarshalECPrivateKey(key)
		if err := writePEM(keyPath, "EC PRIVATE KEY", kb); err != nil {
			return err
		}
		return writePEM(certPath, "CERTIFICATE", der)
	})
	if err != nil {
		return nil, nil, err
	}
	der, err := readPEM(certPath)
	if err != nil {
		return nil, nil, err
	}
	kder, err := readPEM(keyPath)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kder)
	return ca, key, err
}

func hubDataDir(fs *flag.FlagSet) *string {
	def := os.Getenv("REX_HUB_DATA")
	if def == "" {
		home, _ := os.UserHomeDir()
		def = filepath.Join(home, ".local", "share", "rex", "hub")
	}
	return fs.String("data", def, "hub state directory ($REX_HUB_DATA)")
}

const hubUsage = "usage: rex hub [-data dir] invite <node> | token [-ttl dur] <name> [glob...] [--port <node>/<host>:<port>]... | revoke <name> | ls"

// hubAdmin implements `rex hub ...`: it edits the state file directly, so it
// runs on the hub machine as the hub's user; the running server picks changes
// up on the next request.
func hubAdmin(args []string) {
	fs := flag.NewFlagSet("hub", flag.ExitOnError)
	dir := hubDataDir(fs)
	fs.Parse(args)
	a := fs.Args()
	if len(a) == 0 {
		fail(2, hubUsage)
	}
	ca, _, err := loadCA(*dir)
	if err != nil {
		fail(1, "%v", err)
	}
	fp := fingerprint(ca.Raw)
	switch {
	case a[0] == "invite" && len(a) == 2:
		if !nameRe.MatchString(a[1]) {
			fail(2, "node name must match %s", nameRe)
		}
		secret := randHex(24)
		var addr string
		err = withState(*dir, true, func(s *hubState) error {
			if s.Addr == "" {
				return errors.New("start `rex serve` once first, so the hub knows its address")
			}
			if _, ok := s.Tokens[a[1]]; ok {
				return fmt.Errorf("%q is a caller name; pick another", a[1])
			}
			addr = s.Addr
			s.Invites[hashSecret(secret)] = invite{a[1], time.Now().Add(inviteTTL)}
			return nil
		})
		if err != nil {
			fail(1, "%v", err)
		}
		fmt.Fprintf(os.Stderr, "one-time invite for node %q, valid %d minutes; on that machine run:\n", a[1], int(inviteTTL.Minutes()))
		fmt.Println("rex join " + cred{"join", addr, fp, a[1], secret}.String())
	case a[0] == "token":
		tfs := flag.NewFlagSet("token", flag.ExitOnError)
		ttl := tfs.Duration("ttl", 0, "lifetime of the token, e.g. 12h (default: no expiry)")
		var ports []string
		tfs.Func("port", "`node/host:port` that the token can open with rex forward (a glob; repeat for more)", func(s string) error {
			g, err := parseNodePortGlob(s)
			ports = append(ports, g)
			return err
		})
		pos := parseMixed(tfs, a[1:])
		if len(pos) == 0 || *ttl < 0 {
			fail(2, hubUsage)
		}
		a = append(a[:1], pos...)
		if !nameRe.MatchString(a[1]) {
			fail(2, "caller name must match %s", nameRe)
		}
		for _, g := range a[2:] {
			if _, err := path.Match(g, "x/y"); err != nil || !strings.Contains(g, "/") {
				fail(2, "bad glob %q: want <node>/<target>, e.g. 'alice/*'", g)
			}
		}
		secret := randHex(32)
		var addr string
		err = withState(*dir, true, func(s *hubState) error {
			if s.Addr == "" {
				return errors.New("start `rex serve` once first, so the hub knows its address")
			}
			if _, ok := s.Nodes[a[1]]; ok {
				return fmt.Errorf("%q is a node name; pick another", a[1])
			}
			addr = s.Addr
			for n, t := range s.Tokens {
				if t.expired() {
					delete(s.Tokens, n)
				}
			}
			rec := tokenRec{Hash: hashSecret(secret), Allow: a[2:], Ports: ports, Created: time.Now()}
			if *ttl > 0 {
				rec.Expires = rec.Created.Add(*ttl)
			}
			s.Tokens[a[1]] = rec
			return nil
		})
		if err != nil {
			fail(1, "%v", err)
		}
		until := ""
		if *ttl > 0 {
			until = " until " + time.Now().Add(*ttl).Format(time.DateTime)
		}
		var may []string
		if len(a) > 2 {
			may = append(may, "list targets and run commands in "+strings.Join(a[2:], " "))
		}
		if len(ports) > 0 {
			may = append(may, "forward to "+strings.Join(ports, " "))
		}
		if len(may) == 0 {
			may = []string{"only list targets"}
		}
		fmt.Fprintf(os.Stderr, "caller %q may %s%s; give it:\n", a[1], strings.Join(may, " and "), until)
		fmt.Println("REX_HUB=" + cred{"call", addr, fp, a[1], secret}.String())
	case a[0] == "revoke" && len(a) == 2:
		err = withState(*dir, true, func(s *hubState) error {
			_, n := s.Nodes[a[1]]
			_, t := s.Tokens[a[1]]
			if !n && !t {
				return fmt.Errorf("no node or token %q", a[1])
			}
			delete(s.Nodes, a[1])
			delete(s.Tokens, a[1])
			for h, inv := range s.Invites {
				if inv.Node == a[1] {
					delete(s.Invites, h)
				}
			}
			return nil
		})
		if err != nil {
			fail(1, "%v", err)
		}
		fmt.Printf("revoked %s\n", a[1])
	case a[0] == "ls" && len(a) == 1:
		withState(*dir, false, func(s *hubState) error {
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintf(w, "address\t%s\nca\t%s\n", s.Addr, fp)
			for _, n := range sortedKeys(s.Nodes) {
				fmt.Fprintf(w, "node\t%s\tjoined %s\n", n, s.Nodes[n].Joined.Format(time.DateTime))
			}
			for _, n := range sortedKeys(s.Tokens) {
				t := s.Tokens[n]
				allow, exp := strings.Join(t.Allow, " "), ""
				if allow == "" {
					allow = "list-only"
				}
				switch {
				case t.expired():
					exp = "\texpired"
				case !t.Expires.IsZero():
					exp = "\texpires " + t.Expires.Format(time.DateTime)
				}
				grants := slices.Clone(t.Allow)
				for _, p := range t.Ports {
					grants = append(grants, "--port "+p)
				}
				if len(grants) > 0 {
					allow = strings.Join(grants, " ")
				}
				fmt.Fprintf(w, "token\t%s\t%s%s\n", n, allow, exp)
			}
			for _, inv := range s.Invites {
				fmt.Fprintf(w, "invite\t%s\texpires %s\n", inv.Node, inv.Expires.Format(time.DateTime))
			}
			return w.Flush()
		})
	default:
		fail(2, hubUsage)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// Wire types shared by hub, node and caller.

// msg is what the hub hands a node: a command to run, a cancel, or a port to open.
type msg struct {
	Type    string     `json:"type"` // "run" | "cancel" | "open"
	ID      string     `json:"id"`
	Caller  string     `json:"caller,omitempty"`
	Target  string     `json:"target,omitempty"`
	Cmd     string     `json:"cmd,omitempty"`
	Timeout float64    `json:"timeout,omitempty"`
	Signed  *signedReq `json:"signed,omitempty"`
}

type runReq struct {
	ID      string     `json:"id"`
	Node    string     `json:"node"`
	Target  string     `json:"target"`
	Cmd     string     `json:"cmd"`
	Timeout float64    `json:"timeout"`
	Signed  *signedReq `json:"signed,omitempty"`
}

type result struct {
	ID   string `json:"id"`
	Out  string `json:"out"`
	Err  string `json:"err"`
	Code int    `json:"code"`
}

// remoteTarget is a shared target, or a node that has none to show.
type remoteTarget struct {
	Name   string    `json:"name"` // "<node>/<target>", or "<node>"
	Online bool      `json:"online"`
	Seen   time.Time `json:"seen"` // zero: not since the hub started
	// Run tells if the caller can run commands in the target. It is nil for a
	// node, and from a v0.3.0 hub, which lists only targets the caller can run in.
	Run *bool `json:"run,omitempty"`
}

type nodeConn struct {
	targets []string
	seen    time.Time
	msgs    chan msg
}

type job struct {
	node, caller string
	done         chan result
}

type hub struct {
	dir      string
	mu       sync.Mutex
	nodes    map[string]*nodeConn
	jobs     map[string]*job
	inflight map[string]int
	forwards map[string]*forward
	// forwarding counts the forwards of each caller.
	forwarding map[string]int
	audit      *os.File
	ca         *x509.Certificate
	caKey      *ecdsa.PrivateKey
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := hubDataDir(fs)
	listen := fs.String("listen", ":8443", "address to listen on")
	addr := fs.String("addr", "", "host:port nodes and callers use to reach the hub (default: hostname and listen port)")
	fs.Parse(args)
	ca, caKey, err := loadCA(*dir)
	if err != nil {
		fail(1, "%v", err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fail(1, "%v", err)
	}
	if *addr == "" {
		h, _ := os.Hostname()
		*addr = net.JoinHostPort(h, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fail(2, "bad -addr %q: %v", *addr, err)
	}
	if err := withState(*dir, true, func(s *hubState) error { s.Addr = *addr; return nil }); err != nil {
		fail(1, "%v", err)
	}
	leafKey := newECKey()
	leaf, err := issueCert(ca, caKey, &leafKey.PublicKey, "rex hub", x509.ExtKeyUsageServerAuth, host)
	if err != nil {
		fail(1, "%v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	audit, err := os.OpenFile(filepath.Join(*dir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fail(1, "%v", err)
	}
	h := &hub{dir: *dir, nodes: map[string]*nodeConn{}, jobs: map[string]*job{}, inflight: map[string]int{},
		forwards: map[string]*forward{}, forwarding: map[string]int{}, audit: audit}
	h.caKey, h.ca = caKey, ca

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", h.join)
	mux.HandleFunc("POST /v1/node/announce", h.announce)
	mux.HandleFunc("POST /v1/node/poll", h.poll)
	mux.HandleFunc("POST /v1/node/result", h.result)
	mux.HandleFunc("POST /v1/node/forward", h.nodeForward)
	mux.HandleFunc("POST /v1/run", h.run)
	mux.HandleFunc("POST /v1/forward", h.forward)
	mux.HandleFunc("POST /v1/cancel", h.cancel)
	mux.HandleFunc("POST /v1/targets", h.targets)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(os.Stderr, "rex hub: ", log.LstdFlags),
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, ca.Raw}, PrivateKey: leafKey}},
			ClientAuth:   tls.VerifyClientCertIfGiven, // nodes present one, callers and joiners don't
			ClientCAs:    pool,
		},
	}
	log.SetPrefix("rex hub: ")
	log.Printf("listening on %s, reachable as %s, CA fingerprint %s", ln.Addr(), *addr, fingerprint(ca.Raw))
	fail(1, "%v", srv.ServeTLS(ln, "", ""))
}

func (h *hub) logAudit(rec map[string]any) {
	rec["time"] = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.Marshal(rec)
	h.mu.Lock()
	h.audit.Write(append(b, '\n'))
	h.mu.Unlock()
}

func httpFail(w http.ResponseWriter, code int, f string, a ...any) {
	http.Error(w, fmt.Sprintf(f, a...), code)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(v); err != nil {
		httpFail(w, http.StatusBadRequest, "bad request: %v", err)
		return false
	}
	return true
}

func (h *hub) join(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Node   string `json:"node"`
		Secret string `json:"secret"`
		Pub    []byte `json:"pub"` // PKIX DER
	}
	if !decode(w, r, &req) {
		return
	}
	pub, err := x509.ParsePKIXPublicKey(req.Pub)
	if err != nil {
		httpFail(w, http.StatusBadRequest, "bad public key")
		return
	}
	var cert []byte
	err = withState(h.dir, true, func(s *hubState) error {
		for k, inv := range s.Invites {
			if time.Now().After(inv.Expires) {
				delete(s.Invites, k)
			}
		}
		k := hashSecret(req.Secret)
		inv, ok := s.Invites[k]
		if !ok || inv.Node != req.Node {
			return errors.New("invalid or expired invite")
		}
		delete(s.Invites, k) // single use
		cert, err = issueCert(h.ca, h.caKey, pub, req.Node, x509.ExtKeyUsageClientAuth, "")
		if err != nil {
			return err
		}
		s.Nodes[req.Node] = nodeRec{fingerprint(req.Pub), time.Now()}
		return nil
	})
	if err != nil {
		httpFail(w, http.StatusForbidden, "%v", err)
		return
	}
	log.Printf("node %s joined from %s", req.Node, r.RemoteAddr)
	h.logAudit(map[string]any{"event": "join", "node": req.Node, "from": r.RemoteAddr})
	json.NewEncoder(w).Encode(map[string][]byte{"cert": cert})
}

// nodeAuth returns the node behind an mTLS request whose key is still enrolled.
func (h *hub) nodeAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		httpFail(w, http.StatusUnauthorized, "node certificate required")
		return "", false
	}
	c := r.TLS.PeerCertificates[0]
	name, key := c.Subject.CommonName, fingerprint(c.RawSubjectPublicKeyInfo)
	ok := false
	withState(h.dir, false, func(s *hubState) error {
		rec, found := s.Nodes[name]
		ok = found && rec.Key == key
		return nil
	})
	if !ok {
		httpFail(w, http.StatusForbidden, "node %q is not enrolled (revoked?)", name)
		return "", false
	}
	return name, true
}

// callerAuth returns the caller name and allowed globs for a bearer token.
func (h *hub) callerAuth(w http.ResponseWriter, r *http.Request) (string, []string, bool) {
	name, tok, ok := h.tokenAuth(w, r)
	return name, tok.Allow, ok
}

func (h *hub) tokenAuth(w http.ResponseWriter, r *http.Request) (string, tokenRec, bool) {
	secret, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var name string
	var tok tokenRec
	if found {
		hash := hashSecret(secret)
		withState(h.dir, false, func(s *hubState) error {
			for n, t := range s.Tokens {
				if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(hash)) == 1 && !t.expired() {
					name, tok = n, t
				}
			}
			return nil
		})
	}
	if name == "" {
		httpFail(w, http.StatusUnauthorized, "invalid, expired or revoked caller token")
		return "", tokenRec{}, false
	}
	return name, tok, true
}

func allowed(globs []string, nodeTarget string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, nodeTarget); ok {
			return true
		}
	}
	return false
}

func (h *hub) conn(node string) *nodeConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.nodes[node]
	if c == nil {
		c = &nodeConn{msgs: make(chan msg, 64)}
		h.nodes[node] = c
	}
	return c
}

func (h *hub) announce(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodeAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Targets []string `json:"targets"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := h.conn(node)
	h.mu.Lock()
	c.targets, c.seen = req.Targets, time.Now()
	h.mu.Unlock()
}

func (h *hub) poll(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodeAuth(w, r)
	if !ok {
		return
	}
	c := h.conn(node)
	var batch []msg
	select {
	case m := <-c.msgs:
		batch = append(batch, m)
	drain:
		for {
			select {
			case m := <-c.msgs:
				batch = append(batch, m)
			default:
				break drain
			}
		}
	case <-time.After(pollHold):
	case <-r.Context().Done():
		return
	}
	// Drop work nobody waits for any more (caller gone, node was down), so a
	// returning node never runs a stale command.
	h.mu.Lock()
	batch = slices.DeleteFunc(batch, func(m msg) bool {
		return m.Type == "run" && h.jobs[m.ID] == nil || m.Type == "open" && h.forwards[m.ID] == nil
	})
	h.mu.Unlock()
	if err := json.NewEncoder(w).Encode(batch); err != nil {
		for _, m := range batch { // the node went away mid-answer: keep the work for its next poll
			select {
			case c.msgs <- m:
			default:
			}
		}
	}
}

func (h *hub) result(w http.ResponseWriter, r *http.Request) {
	node, ok := h.nodeAuth(w, r)
	if !ok {
		return
	}
	var res result
	if !decode(w, r, &res) {
		return
	}
	h.mu.Lock()
	j := h.jobs[res.ID]
	h.mu.Unlock()
	if j == nil || j.node != node {
		httpFail(w, http.StatusNotFound, "no such job")
		return
	}
	select {
	case j.done <- res:
	default:
	}
}

func (h *hub) online(node string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.nodes[node]
	return c != nil && time.Since(c.seen) < onlineWindow
}

func (h *hub) run(w http.ResponseWriter, r *http.Request) {
	caller, allow, ok := h.callerAuth(w, r)
	if !ok {
		return
	}
	var req runReq
	if !decode(w, r, &req) {
		return
	}
	nt := req.Node + "/" + req.Target
	if !nameRe.MatchString(req.Node) || !nameRe.MatchString(req.Target) || req.ID == "" || req.Timeout <= 0 {
		httpFail(w, http.StatusBadRequest, "bad request")
		return
	}
	if !allowed(allow, nt) {
		h.logAudit(map[string]any{"event": "denied", "caller": caller, "target": nt, "cmd": req.Cmd})
		httpFail(w, http.StatusForbidden, "caller %q can list targets, but cannot run commands in %s", caller, nt)
		return
	}
	enrolled := false
	withState(h.dir, false, func(s *hubState) error { _, enrolled = s.Nodes[req.Node]; return nil })
	if !enrolled {
		httpFail(w, http.StatusNotFound, "no node %q", req.Node)
		return
	}
	if !h.online(req.Node) {
		httpFail(w, http.StatusServiceUnavailable, "node %q is offline", req.Node)
		return
	}
	j := &job{node: req.Node, caller: caller, done: make(chan result, 1)}
	h.mu.Lock()
	if h.jobs[req.ID] != nil {
		h.mu.Unlock()
		httpFail(w, http.StatusConflict, "duplicate job id")
		return
	}
	if h.inflight[caller] >= maxInFlight {
		h.mu.Unlock()
		httpFail(w, http.StatusTooManyRequests, "caller %q already has %d commands running", caller, maxInFlight)
		return
	}
	h.jobs[req.ID] = j
	h.inflight[caller]++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.jobs, req.ID)
		h.inflight[caller]--
		h.mu.Unlock()
	}()

	c := h.conn(req.Node)
	select {
	case c.msgs <- msg{Type: "run", ID: req.ID, Caller: caller, Target: req.Target, Cmd: req.Cmd, Timeout: req.Timeout, Signed: req.Signed}:
	default:
		httpFail(w, http.StatusServiceUnavailable, "node %q is not picking up work", req.Node)
		return
	}
	h.logAudit(map[string]any{"event": "run", "id": req.ID, "caller": caller, "target": nt, "cmd": req.Cmd, "signed": req.Signed != nil})
	deadline := time.After(time.Duration(req.Timeout*float64(time.Second)) + 30*time.Second)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case res := <-j.done:
			h.logAudit(map[string]any{"event": "done", "id": req.ID, "code": res.Code})
			json.NewEncoder(w).Encode(res)
			return
		case <-r.Context().Done(): // caller hung up: stop the command
			select {
			case c.msgs <- msg{Type: "cancel", ID: req.ID}:
			default:
			}
			h.logAudit(map[string]any{"event": "abandoned", "id": req.ID})
			return
		case <-tick.C:
			if !h.online(req.Node) { // a running node announces every few seconds, even mid-command
				httpFail(w, http.StatusServiceUnavailable, "node %q went offline", req.Node)
				return
			}
		case <-deadline:
			select {
			case c.msgs <- msg{Type: "cancel", ID: req.ID}:
			default:
			}
			httpFail(w, http.StatusGatewayTimeout, "node %q did not answer", req.Node)
			return
		}
	}
}

func (h *hub) cancel(w http.ResponseWriter, r *http.Request) {
	caller, _, ok := h.callerAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	h.mu.Lock()
	j := h.jobs[req.ID]
	h.mu.Unlock()
	if j == nil || j.caller != caller {
		httpFail(w, http.StatusNotFound, "no such job")
		return
	}
	select {
	case h.conn(j.node).msgs <- msg{Type: "cancel", ID: req.ID}:
	default:
	}
}

func (h *hub) targets(w http.ResponseWriter, r *http.Request) {
	_, allow, ok := h.callerAuth(w, r)
	if !ok {
		return
	}
	var enrolled []string
	withState(h.dir, false, func(s *hubState) error { enrolled = sortedKeys(s.Nodes); return nil })
	l := []remoteTarget{}
	h.mu.Lock()
	for _, n := range enrolled {
		c := h.nodes[n]
		if c == nil {
			c = &nodeConn{}
		}
		on := time.Since(c.seen) < onlineWindow
		found := false
		for _, t := range c.targets {
			if !nameRe.MatchString(t) { // a bad node must not forge lines in the callers' output
				continue
			}
			found = true
			run := allowed(allow, n+"/"+t)
			l = append(l, remoteTarget{n + "/" + t, on, c.seen, &run})
		}
		if !found {
			l = append(l, remoteTarget{Name: n, Online: on, Seen: c.seen})
		}
	}
	h.mu.Unlock()
	json.NewEncoder(w).Encode(l)
}
