package main

// The byte streams of a port forward. Between the caller, the hub and the node,
// each forwarded connection has its own TLS connection, taken over from HTTP/1.1
// with "101 Switching Protocols". It then carries frames of 1 byte of type,
// 2 bytes of payload length (big endian) and the payload.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	frameData = iota
	// frameEnd is a half close. The close alert of TLS cannot do this:
	// crypto/tls gives up on it after 5 s when the peer reads slowly.
	frameEnd
	// framePing proves that the peer is alive, also while the kernel waits for
	// an acknowledgment and sends no TCP keepalive.
	framePing
)

const (
	streamProto  = "rex-forward"
	maxFrame     = 32 << 10
	pingInterval = 15 * time.Second
	peerTimeout  = 60 * time.Second
	// halfOpenIdle ends a connection that has one closed direction and no
	// traffic in the other: a program that closed its socket looks like this.
	halfOpenIdle = 10 * time.Minute
)

// end is one side of a relay.
type end interface {
	io.ReadWriter
	// start lets the end cancel the relay when it breaks outside Read and Write.
	start(ctx context.Context, cancel context.CancelCauseFunc)
	closeWrite() error
	// finish closes an end after both directions are complete, without loss of data.
	finish()
	// abort closes an end at once. The peer must not see a complete stream.
	abort()
}

// relay copies bytes in both directions until both are complete, one side
// breaks, or ctx is done. It closes both ends and returns the bytes written to each.
func relay(ctx context.Context, a, b end) (toA, toB int64, err error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	both := func(f func(end)) {
		var wg sync.WaitGroup
		wg.Go(func() { f(a) })
		wg.Go(func() { f(b) })
		wg.Wait()
	}
	stop := context.AfterFunc(ctx, func() { both(end.abort) })
	a.start(ctx, cancel)
	b.start(ctx, cancel)
	copyTo := func(dst, src end, n *int64) {
		if err := pump(dst, src, n); err != nil {
			cancel(err)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { copyTo(b, a, &toB) })
	wg.Go(func() { copyTo(a, b, &toA) })
	wg.Wait()
	if ctx.Err() == nil {
		both(end.finish)
	}
	if stop() {
		return toA, toB, nil
	}
	both(end.abort)
	return toA, toB, context.Cause(ctx)
}

func pump(dst, src end, total *int64) error {
	buf := make([]byte, maxFrame)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			*total += int64(w)
			if werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return dst.closeWrite()
		}
		if err != nil {
			return err
		}
	}
}

// tcpEnd is a plain TCP connection: to the caller's program, or to the target.
type tcpEnd struct {
	*net.TCPConn
	half atomic.Bool
}

func (t *tcpEnd) start(context.Context, context.CancelCauseFunc) {}

func (t *tcpEnd) Read(p []byte) (int, error) {
	if t.half.Load() {
		t.SetReadDeadline(time.Now().Add(halfOpenIdle))
	}
	return t.TCPConn.Read(p)
}

func (t *tcpEnd) closeWrite() error {
	t.half.Store(true)
	t.SetReadDeadline(time.Now().Add(halfOpenIdle)) // for the Read that waits now
	return t.CloseWrite()
}

func (t *tcpEnd) finish() { t.Close() }

func (t *tcpEnd) abort() {
	t.SetLinger(0) // reset, not a clean end
	t.Close()
}

// frameConn is a connection between two rex processes.
type frameConn struct {
	c       net.Conn
	r       *bufio.Reader
	left    int // bytes to read in the current data frame
	ping    time.Duration
	timeout time.Duration
	cancel  context.CancelCauseFunc
	drained chan struct{} // closed when the peer closed the connection after its end frame

	mu      sync.Mutex // serializes the writes
	endSent bool
	stopped bool
}

func newFrameConn(c net.Conn, r *bufio.Reader) *frameConn {
	return &frameConn{c: c, r: r, ping: pingInterval, timeout: peerTimeout, drained: make(chan struct{})}
}

func (f *frameConn) start(ctx context.Context, cancel context.CancelCauseFunc) {
	f.cancel = cancel
	go func() {
		t := time.NewTicker(f.ping)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			f.mu.Lock()
			if f.stopped {
				f.mu.Unlock()
				return
			}
			err := f.write(framePing, nil)
			f.mu.Unlock()
			if err != nil {
				cancel(err)
				return
			}
		}
	}()
}

// write sends one frame. The caller has the lock. It has no deadline, because a
// slow reader is not an error. The read side finds a dead peer.
func (f *frameConn) write(typ byte, p []byte) error {
	b := make([]byte, 3, 3+len(p))
	b[0] = typ
	binary.BigEndian.PutUint16(b[1:], uint16(len(p)))
	_, err := f.c.Write(append(b, p...))
	return err
}

func (f *frameConn) Write(p []byte) (n int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(p) > 0 {
		k := min(len(p), maxFrame)
		if err := f.write(frameData, p[:k]); err != nil {
			return n, err
		}
		n, p = n+k, p[k:]
	}
	return n, nil
}

func (f *frameConn) closeWrite() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endSent = true
	return f.write(frameEnd, nil)
}

// readErr explains why the peer stopped before its end frame.
func (f *frameConn) readErr(err error) error {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("no sign of life from the other rex for %s", f.timeout)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("the other rex closed the connection early")
	}
	return err
}

func (f *frameConn) header() (typ byte, n int, err error) {
	f.c.SetReadDeadline(time.Now().Add(f.timeout))
	var h [3]byte
	if _, err := io.ReadFull(f.r, h[:]); err != nil {
		return 0, 0, err
	}
	typ, n = h[0], int(binary.BigEndian.Uint16(h[1:]))
	if typ > framePing || n > maxFrame || typ != frameData && n != 0 {
		return 0, 0, errors.New("bad frame")
	}
	return typ, n, nil
}

func (f *frameConn) Read(p []byte) (int, error) {
	for f.left == 0 {
		typ, n, err := f.header()
		if err != nil {
			return 0, f.readErr(err)
		}
		if typ == frameEnd {
			go f.drain()
			return 0, io.EOF
		}
		f.left = n
	}
	f.c.SetReadDeadline(time.Now().Add(f.timeout))
	n, err := f.r.Read(p[:min(len(p), f.left)])
	f.left -= n
	if err != nil {
		err = f.readErr(err)
	}
	return n, err
}

// drain reads the pings that follow the end frame, until the peer closes.
// The peer closes after it got our end frame.
func (f *frameConn) drain() {
	defer close(f.drained)
	for {
		typ, _, err := f.header()
		if err == nil && typ != framePing {
			err = errors.New("data after the end of the stream")
		}
		if err == nil {
			continue
		}
		f.mu.Lock()
		endSent := f.endSent
		f.mu.Unlock()
		if closed := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF); !closed || !endSent {
			f.cancel(f.readErr(err))
		}
		return
	}
}

func (f *frameConn) raw() net.Conn {
	if t, ok := f.c.(*tls.Conn); ok {
		return t.NetConn()
	}
	return f.c
}

// finish waits until the peer read all, because a close with unread pings
// sends a reset, and a reset can destroy data that the peer did not read yet.
func (f *frameConn) finish() {
	f.mu.Lock()
	f.stopped = true
	if c, ok := f.raw().(*net.TCPConn); ok {
		c.CloseWrite()
	}
	f.mu.Unlock()
	<-f.drained
	f.raw().Close()
}

func (f *frameConn) abort() { f.raw().Close() }

// hijack takes the connection of an upgrade request over from the HTTP server.
func hijack(w http.ResponseWriter) (*frameConn, error) {
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	f := newFrameConn(c, rw.Reader)
	if _, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+streamProto+"\r\n\r\n"); err != nil {
		f.abort()
		return nil, err
	}
	return f, nil
}

// dialStream opens a stream to the hub: one POST that asks for an upgrade.
func dialStream(ctx context.Context, hub string, tc *tls.Config, path, bearer string, in any) (*frameConn, error) {
	ctx, cancel := context.WithTimeout(ctx, openTimeout+10*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: tc}
	c, err := d.DialContext(ctx, "tcp", hub)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	f, err := upgrade(c, hub, path, bearer, in)
	if !stop() && err == nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return f, nil
}

func upgrade(c net.Conn, hub, path, bearer string, in any) (*frameConn, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", "https://"+hub+path, strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", streamProto)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return newFrameConn(c, r), nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	msg := strings.TrimSpace(string(body))
	if msg == "404 page not found" {
		msg = "this hub cannot forward ports: upgrade rex on the hub"
	}
	return nil, &httpErr{resp.StatusCode, msg}
}
