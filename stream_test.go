package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (a, b *net.TCPConn) {
	t.Helper()
	ln := listen(t)
	a = dialTCP(t, ln.Addr().String())
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return a, c.(*net.TCPConn)
}

func dialTCP(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

func fastFrames(c net.Conn) *frameConn {
	f := newFrameConn(c, bufio.NewReader(c))
	f.ping, f.timeout = 50*time.Millisecond, 500*time.Millisecond
	return f
}

type relayResult struct {
	toA, toB int64
	err      error
}

func startRelay(a, b end) chan relayResult {
	ch := make(chan relayResult, 1)
	go func() {
		toA, toB, err := relay(context.Background(), a, b)
		ch <- relayResult{toA, toB, err}
	}()
	return ch
}

func wait(t *testing.T, ch chan relayResult) relayResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(20 * time.Second):
		t.Fatal("the relay did not end")
		return relayResult{}
	}
}

// Two relays, as on the caller and the node.
func TestRelay(t *testing.T) {
	prog, local := tcpPair(t)
	left, right := tcpPair(t)
	remote, serverSide := tcpPair(t)
	r1 := startRelay(&tcpEnd{TCPConn: local}, fastFrames(left))
	r2 := startRelay(fastFrames(right), &tcpEnd{TCPConn: remote})

	time.Sleep(time.Second) // idle for longer than the timeout: the pings keep it open
	big := pattern(4<<20 + 1)
	go func() { prog.Write(big); prog.CloseWrite() }()
	if b, err := io.ReadAll(serverSide); err != nil || !bytes.Equal(b, big) {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
	time.Sleep(time.Second) // half open and idle
	io.WriteString(serverSide, "bye")
	serverSide.Close()
	if b, err := io.ReadAll(prog); err != nil || string(b) != "bye" {
		t.Fatalf("got %q, %v", b, err)
	}
	if r := wait(t, r1); r != (relayResult{3, int64(len(big)), nil}) {
		t.Errorf("caller relay = %+v", r)
	}
	if r := wait(t, r2); r != (relayResult{3, int64(len(big)), nil}) {
		t.Errorf("node relay = %+v", r)
	}
}

func TestRelayBrokenPeer(t *testing.T) {
	frame := func(typ byte, p string) string { return string([]byte{typ, 0, byte(len(p))}) + p }
	for _, c := range []struct {
		name, sent string
		close      bool
		want       string
	}{
		{"silent", frame(frameData, "x"), false, "no sign of life"},
		{"silent after its end", frame(frameEnd, ""), false, "no sign of life"},
		{"closes without an end", frame(frameData, "x"), true, "closed the connection early"},
		{"closes inside a frame", frame(frameData, "xyz")[:4], true, "closed the connection early"},
		{"closes before our end", frame(frameEnd, ""), true, "closed the connection early"},
		{"bad frame", frame(9, ""), false, "bad frame"},
		{"data after its end", frame(frameEnd, "") + frame(frameData, "x"), false, "data after the end"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			prog, local := tcpPair(t)
			mine, peer := tcpPair(t)
			ch := startRelay(&tcpEnd{TCPConn: local}, fastFrames(mine))
			io.WriteString(peer, c.sent)
			if c.close {
				peer.CloseWrite()
			}
			if r := wait(t, ch); r.err == nil || !strings.Contains(r.err.Error(), c.want) {
				t.Errorf("relay = %+v, want %q", r, c.want)
			}
			prog.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := prog.Write([]byte("x")); err == nil {
				if _, err = io.ReadAll(prog); err == nil {
					if _, err = prog.Write([]byte("x")); err == nil {
						t.Error("the program's connection stays open")
					}
				}
			}
		})
	}
}
