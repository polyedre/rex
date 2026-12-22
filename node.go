package main

// The node: a machine holding tmux panes that dials out to a hub, announces the
// targets it shares and runs the commands the hub relays, by calling this very
// binary (`rex -t N target cmd`) so locking, markers and timeouts are the local ones.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const nodeSession = "rex-node" // tmux session (on the rex server) running the node loop

func configDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		fail(1, "%v", err)
	}
	return filepath.Join(d, "rex")
}

func nodeDir() string { return envOr("REX_NODE_DIR", filepath.Join(configDir(), "node")) }

type nodeCfg struct {
	Hub  string `json:"hub"`
	FP   string `json:"fp"`
	Name string `json:"name"`
}

func join(code string) {
	c, err := parseCred(code, "join")
	if err != nil {
		fail(2, "%v", err)
	}
	dir := nodeDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(1, "%v", err)
	}
	key := newECKey() // generated here; only the public half leaves the machine
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pinnedTLS(c.FP)}}
	var resp struct {
		Cert []byte `json:"cert"`
	}
	err = postJSON(context.Background(), hc, "https://"+c.Addr+"/v1/join", "",
		map[string]any{"node": c.Name, "secret": c.Secret, "pub": pub}, &resp)
	if err != nil {
		fail(1, "join %s: %v", c.Addr, err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	cfg, _ := json.MarshalIndent(nodeCfg{c.Addr, c.FP, c.Name}, "", "  ")
	for _, err := range []error{
		writePEM(filepath.Join(dir, "key.pem"), "EC PRIVATE KEY", kb),
		writePEM(filepath.Join(dir, "cert.pem"), "CERTIFICATE", resp.Cert),
		os.WriteFile(filepath.Join(dir, "node.json"), cfg, 0o600),
	} {
		if err != nil {
			fail(1, "%v", err)
		}
	}
	fmt.Printf("joined %s as node %q\n", c.Addr, c.Name)
	startNodeLoop()
}

// startNodeLoop runs `rex node` in its own session on the rex tmux server:
// no daemon or unit file, and it goes away with the panes (tmux kill-server).
func startNodeLoop() {
	self, err := os.Executable()
	if err != nil {
		fail(1, "%v", err)
	}
	tmux("kill-session", "-t", "="+nodeSession) // a re-join restarts the loop
	cmd := []string{"env", "REX_SOCKET=" + sock, "REX_NODE_DIR=" + nodeDir(), self, "node"}
	if _, err := tmux(append([]string{"start-server", ";", "set", "-g", "history-limit", "50000", ";",
		"new-session", "-d", "-s", nodeSession}, cmd...)...); err != nil {
		fail(1, "%v", err)
	}
	fmt.Printf("node loop running (logs: tmux -L %s attach -t %s); share targets with: rex share <target>\n", sock, nodeSession)
}

type node struct {
	cfg     nodeCfg
	hc      *http.Client
	tls     *tls.Config
	self    string
	mu      sync.Mutex
	running map[string]*exec.Cmd
	cancel  map[string]bool // cancels that arrived before their command started
	nonces  map[string]time.Time
	audit   *os.File
}

func runNode() {
	dir := nodeDir()
	var cfg nodeCfg
	b, err := os.ReadFile(filepath.Join(dir, "node.json"))
	if err == nil {
		err = json.Unmarshal(b, &cfg)
	}
	if err != nil {
		fail(1, "not enrolled (rex join <invite>): %v", err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		fail(1, "%v", err)
	}
	tc := pinnedTLS(cfg.FP)
	tc.Certificates = []tls.Certificate{cert}
	self, err := os.Executable()
	if err != nil {
		fail(1, "%v", err)
	}
	audit, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fail(1, "%v", err)
	}
	n := &node{cfg: cfg, tls: tc, self: self, running: map[string]*exec.Cmd{}, cancel: map[string]bool{}, nonces: map[string]time.Time{}, audit: audit,
		hc: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: pollHold + 30*time.Second}}
	log.SetPrefix("rex node: ")
	if t, _ := loadTrusted(); len(t) == 0 {
		log.Printf("no trusted keys: running whatever the hub authorizes (rex trust to require signed requests)")
	} else {
		log.Printf("requiring requests signed by: %s", strings.Join(trustedNames(t), ", "))
	}
	log.Printf("node %q connecting to %s", cfg.Name, cfg.Hub)

	go func() {
		for {
			n.announce()
			time.Sleep(5 * time.Second)
		}
	}()
	backoff := time.Second
	for {
		var batch []msg
		if err := n.post("/v1/node/poll", struct{}{}, &batch); err != nil {
			n.fatalIfRevoked(err)
			log.Printf("poll: %v (retrying in %s)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		for _, m := range batch {
			n.handle(m)
		}
	}
}

func (n *node) post(p string, in, out any) error {
	return postJSON(context.Background(), n.hc, "https://"+n.cfg.Hub+p, "", in, out)
}

func (n *node) fatalIfRevoked(err error) {
	var he *httpErr
	if errors.As(err, &he) && (he.status == http.StatusForbidden || he.status == http.StatusUnauthorized) {
		fail(1, "hub refused this node: %v", err)
	}
}

func (n *node) announce() {
	if err := n.post("/v1/node/announce", map[string]any{"targets": sharedTargets()}, nil); err != nil {
		n.fatalIfRevoked(err)
		log.Printf("announce: %v", err)
	}
}

func (n *node) handle(m msg) {
	switch m.Type {
	case "cancel":
		n.mu.Lock()
		if c := n.running[m.ID]; c != nil {
			c.Process.Signal(syscall.SIGINT) // the child sends C-c to the pane, exits 130
		} else {
			n.cancel[m.ID] = true
		}
		n.mu.Unlock()
	case "run":
		go n.run(m)
	case "open":
		go n.open(m)
	}
}

func (n *node) logAudit(rec map[string]any) {
	rec["time"] = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.Marshal(rec)
	n.mu.Lock()
	n.audit.Write(append(b, '\n'))
	n.mu.Unlock()
}

func (n *node) run(m msg) {
	res := n.exec(m)
	res.ID = m.ID
	for i := range 5 {
		err := n.post("/v1/node/result", res, nil)
		var he *httpErr
		if err == nil || errors.As(err, &he) { // delivered, or the hub no longer wants it
			return
		}
		time.Sleep(time.Duration(i+1) * time.Second)
	}
}

func (n *node) exec(m msg) result {
	who, target, cmd, timeout := "hub:"+m.Caller, m.Target, m.Cmd, m.Timeout
	trusted, err := loadTrusted()
	if err != nil {
		return result{Err: "rex: node: " + err.Error() + "\n", Code: 1}
	}
	if len(trusted) > 0 {
		p, name, err := n.verify(m.Signed, trusted)
		if err != nil {
			n.logAudit(map[string]any{"event": "refused", "id": m.ID, "caller": m.Caller, "target": m.Target, "cmd": m.Cmd, "why": err.Error()})
			return result{Err: "rex: refused by node: " + err.Error() + "\n", Code: 77}
		}
		// Run what the caller signed, not what the hub says it signed.
		who, target, cmd, timeout = "key:"+name, p.Target, p.Cmd, p.Timeout
	}
	if !slices.Contains(sharedTargets(), target) {
		return result{Err: fmt.Sprintf("rex: node %q shares no target %q\n", n.cfg.Name, target), Code: 255}
	}
	n.logAudit(map[string]any{"event": "run", "id": m.ID, "by": who, "target": target, "cmd": cmd})
	var out, errb bytes.Buffer
	c := exec.Command(n.self, "-t", strconv.FormatFloat(timeout, 'f', -1, 64), target, cmd)
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Start(); err != nil {
		return result{Err: "rex: node: " + err.Error() + "\n", Code: 1}
	}
	n.mu.Lock()
	n.running[m.ID] = c
	if n.cancel[m.ID] {
		c.Process.Signal(syscall.SIGINT)
		delete(n.cancel, m.ID)
	}
	n.mu.Unlock()
	err = c.Wait()
	n.mu.Lock()
	delete(n.running, m.ID)
	n.mu.Unlock()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		return result{Err: "rex: node: " + err.Error() + "\n", Code: 1}
	}
	n.logAudit(map[string]any{"event": "done", "id": m.ID, "code": code})
	return result{Out: out.String(), Err: errb.String(), Code: code}
}

// --- request signing: callers sign, nodes verify, the hub only relays ---

const sigSkew = 60 * time.Second

type signedReq struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
	Key     []byte `json:"key"`
}

type sigPayload struct {
	Node    string  `json:"node"`
	Target  string  `json:"target"`
	Cmd     string  `json:"cmd"`
	Timeout float64 `json:"timeout"`
	Nonce   string  `json:"nonce"`
	Time    int64   `json:"time"`
}

type trustEntry struct {
	name  string
	key   ed25519.PublicKey
	globs []string // of panes, and of ports after portPrefix
}

// portPrefix is safe for a rex that does not know it: no pane name has a ":".
const portPrefix = "port:"

func (e trustEntry) ports() []string {
	var l []string
	for _, g := range e.globs {
		if p, ok := strings.CutPrefix(g, portPrefix); ok {
			l = append(l, p)
		}
	}
	return l
}

func fmtGlobs(globs []string) string {
	return strings.ReplaceAll(" "+strings.Join(globs, " "), " "+portPrefix, " --port ")[1:]
}

func trustFile() string { return filepath.Join(nodeDir(), "trusted") }

func loadTrusted() ([]trustEntry, error) {
	f, err := os.Open(trustFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var l []trustEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || strings.HasPrefix(fs[0], "#") {
			continue
		}
		k, err := parsePub(fs[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %v", trustFile(), err)
		}
		l = append(l, trustEntry{fs[0], k, fs[2:]})
	}
	return l, sc.Err()
}

func trustedNames(t []trustEntry) []string {
	var l []string
	for _, e := range t {
		l = append(l, e.name)
	}
	return l
}

// signer returns the trusted key that signed s.
func signer(s *signedReq, trusted []trustEntry) (*trustEntry, error) {
	if s == nil {
		return nil, errors.New("unsigned request; this node only accepts requests signed by a trusted key (rex keygen, rex trust)")
	}
	var e *trustEntry
	for i := range trusted {
		if bytes.Equal(trusted[i].key, s.Key) {
			e = &trusted[i]
		}
	}
	if e == nil {
		return nil, fmt.Errorf("key %s is not trusted here", fmtPub(s.Key))
	}
	if len(s.Key) != ed25519.PublicKeySize || !ed25519.Verify(s.Key, s.Payload, s.Sig) {
		return nil, errors.New("bad signature")
	}
	return e, nil
}

func (n *node) checkFresh(node string, t int64) error {
	if node != n.cfg.Name {
		return fmt.Errorf("signed for node %q", node)
	}
	if d := time.Since(time.Unix(t, 0)); d > sigSkew || d < -sigSkew {
		return errors.New("signature expired (clock skew?)")
	}
	return nil
}

func (n *node) useNonce(nonce string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, t := range n.nonces {
		if time.Since(t) > 2*sigSkew {
			delete(n.nonces, k)
		}
	}
	if _, seen := n.nonces[nonce]; seen || nonce == "" {
		return errors.New("replayed request")
	}
	n.nonces[nonce] = time.Now()
	return nil
}

func (n *node) verify(s *signedReq, trusted []trustEntry) (sigPayload, string, error) {
	var p sigPayload
	e, err := signer(s, trusted)
	if err != nil {
		return p, "", err
	}
	if err := json.Unmarshal(s.Payload, &p); err != nil {
		return p, "", err
	}
	if p.Target == "" {
		return p, "", errors.New("not a signed command")
	}
	if err := n.checkFresh(p.Node, p.Time); err != nil {
		return p, "", err
	}
	if !slices.ContainsFunc(e.globs, func(g string) bool { ok, _ := path.Match(g, p.Target); return ok }) {
		return p, "", fmt.Errorf("key %q may not run in %q", e.name, p.Target)
	}
	return p, e.name, n.useNonce(p.Nonce)
}

func fmtPub(k []byte) string { return "rex-ed25519:" + base64.RawURLEncoding.EncodeToString(k) }

func parsePub(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "rex-ed25519:"))
	if err != nil || !strings.HasPrefix(s, "rex-ed25519:") || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad key %q (want rex-ed25519:..., from rex keygen)", s)
	}
	return b, nil
}

func trust(a []string) {
	if len(a) == 0 {
		t, err := loadTrusted()
		if err != nil {
			fail(1, "%v", err)
		}
		if len(t) == 0 {
			fmt.Println("no trusted keys: this node runs whatever the hub authorizes")
		}
		for _, e := range t {
			fmt.Printf("%s\t%s\t%s\n", e.name, fmtPub(e.key), fmtGlobs(e.globs))
		}
		return
	}
	var ports []string
	fs := flag.NewFlagSet("trust", flag.ExitOnError)
	fs.Func("port", "`host:port` that the key can open (a glob; repeat for more)", func(s string) error {
		g, err := parsePortGlob(s)
		ports = append(ports, portPrefix+g)
		return err
	})
	a = parseMixed(fs, a)
	if len(a) < 2 || !nameRe.MatchString(a[0]) {
		fail(2, "usage: rex trust <name> <rex-ed25519:key> [target-glob...] [--port <host>:<port>]...")
	}
	if _, err := parsePub(a[1]); err != nil {
		fail(2, "%v", err)
	}
	globs := a[2:]
	if len(globs) == 0 && len(ports) == 0 {
		globs = []string{"*"}
	}
	for _, g := range globs {
		if _, err := path.Match(g, ""); err != nil || strings.HasPrefix(g, portPrefix) {
			fail(2, "bad glob %q", g)
		}
	}
	globs = append(globs, ports...)
	untrustQuiet(a[0])
	if err := os.MkdirAll(nodeDir(), 0o700); err != nil {
		fail(1, "%v", err)
	}
	f, err := os.OpenFile(trustFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fail(1, "%v", err)
	}
	fmt.Fprintf(f, "%s %s %s\n", a[0], a[1], strings.Join(globs, " "))
	f.Close()
	fmt.Printf("trusting %s for %s; unsigned requests are now refused (takes effect immediately)\n", a[0], fmtGlobs(globs))
}

func untrustQuiet(name string) bool {
	b, err := os.ReadFile(trustFile())
	if err != nil {
		return false
	}
	var keep []string
	found := false
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == name {
			found = true
			continue
		}
		keep = append(keep, l)
	}
	out := strings.Join(keep, "\n")
	if out != "" {
		out += "\n"
	}
	os.WriteFile(trustFile(), []byte(out), 0o600)
	return found
}

func untrust(name string) {
	if !untrustQuiet(name) {
		fail(1, "no trusted key %q", name)
	}
	if t, _ := loadTrusted(); len(t) == 0 {
		fmt.Println("no trusted keys left: this node again runs whatever the hub authorizes")
	}
}

// --- caller keys ---

func keyPath() string { return envOr("REX_KEY", filepath.Join(configDir(), "caller.key")) }

func loadCallerKey() (ed25519.PrivateKey, error) {
	der, err := readPEM(keyPath())
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	if ek, ok := k.(ed25519.PrivateKey); ok {
		return ek, nil
	}
	return nil, fmt.Errorf("%s: not an ed25519 key", keyPath())
}

func keygen() {
	k, err := loadCallerKey()
	if errors.Is(err, os.ErrNotExist) {
		_, k, _ = ed25519.GenerateKey(randReader)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		if err := os.MkdirAll(filepath.Dir(keyPath()), 0o700); err != nil {
			fail(1, "%v", err)
		}
		if err := writePEM(keyPath(), "PRIVATE KEY", der); err != nil {
			fail(1, "%v", err)
		}
		fmt.Fprintf(os.Stderr, "created %s\n", keyPath())
	} else if err != nil {
		fail(1, "%v", err)
	}
	fmt.Fprintln(os.Stderr, "node owners trust it with: rex trust <your-name> <key> [target-glob...]")
	fmt.Println(fmtPub(k.Public().(ed25519.PublicKey)))
}
