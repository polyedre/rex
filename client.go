package main

// The caller side: `rex node/target cmd` through the hub named by $REX_HUB.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

// Exit codes beyond the local ones (sysexits.h).
const (
	exitUnavailable = 69 // hub unreachable, node offline or not answering
	exitNoPerm      = 77 // token or signature refused
)

// hubCred is the caller credential: $REX_HUB, else the content of the file
// $REX_HUB_FILE names, read on each call so that whoever grants access can
// replace or remove it while the caller runs. "" when there is none.
func hubCred() (v, from string) {
	if v := os.Getenv("REX_HUB"); v != "" {
		return v, "REX_HUB"
	}
	f := os.Getenv("REX_HUB_FILE")
	if f == "" {
		return "", ""
	}
	b, err := os.ReadFile(f)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fail(2, "REX_HUB_FILE: %v", err)
	}
	return strings.TrimPrefix(strings.TrimSpace(string(b)), "REX_HUB="), f
}

func hubClient() (cred, *http.Client) {
	v, from := hubCred()
	if v == "" {
		if from = os.Getenv("REX_HUB_FILE"); from != "" {
			fail(exitNoPerm, "no caller credential in %s (access not granted, or revoked)", from)
		}
		fail(2, "REX_HUB is not set (get one with `rex hub token` on the hub)")
	}
	c, err := parseCred(v, "call")
	if err != nil {
		fail(2, "%s: %v", from, err)
	}
	return c, &http.Client{Transport: &http.Transport{TLSClientConfig: pinnedTLS(c.FP)}}
}

func exitFor(err error) int {
	var he *httpErr
	if !errors.As(err, &he) {
		return exitUnavailable
	}
	switch he.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return exitNoPerm
	case http.StatusNotFound:
		return 255
	case http.StatusBadRequest:
		return 2
	}
	return exitUnavailable
}

func remote(spec, cmd string, timeout time.Duration) int {
	nodeName, tgt, _ := strings.Cut(spec, "/")
	if !nameRe.MatchString(nodeName) || !nameRe.MatchString(tgt) {
		fail(2, "remote target must be <node>/<target>, names matching %s", nameRe)
	}
	c, hc := hubClient()
	req := runReq{ID: randHex(16), Node: nodeName, Target: tgt, Cmd: cmd, Timeout: timeout.Seconds()}
	// Sign when we have a key, so nodes that require signatures accept us and
	// a compromised hub cannot forge or alter the command.
	if k, err := loadCallerKey(); err == nil {
		p, _ := json.Marshal(sigPayload{nodeName, tgt, cmd, req.Timeout, randHex(16), time.Now().Unix()})
		req.Signed = &signedReq{Payload: p, Sig: ed25519.Sign(k, p), Key: k.Public().(ed25519.PublicKey)}
	} else if os.Getenv("REX_KEY") != "" {
		fail(1, "REX_KEY: %v", err)
	}

	// First C-c asks the node to C-c the pane (we still get partial output and 130);
	// a second one gives up at once.
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		postJSON(context.Background(), hc, "https://"+c.Addr+"/v1/cancel", c.Secret, map[string]string{"id": req.ID}, nil)
		<-sig
		fmt.Fprintln(os.Stderr, "\nrex: interrupted")
		os.Exit(130)
	}()

	var res result
	if err := postJSON(context.Background(), hc, "https://"+c.Addr+"/v1/run", c.Secret, req, &res); err != nil {
		fmt.Fprintf(os.Stderr, "rex: %s: %v\n", spec, err)
		return exitFor(err)
	}
	fmt.Print(res.Out)
	fmt.Fprint(os.Stderr, res.Err)
	return res.Code
}

func remoteLs() int {
	c, hc := hubClient()
	var l []remoteTarget
	if err := postJSON(context.Background(), hc, "https://"+c.Addr+"/v1/targets", c.Secret, struct{}{}, &l); err != nil {
		fmt.Fprintf(os.Stderr, "rex: hub %s: %v\n", c.Addr, err)
		return exitFor(err)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, t := range l {
		state := "online"
		switch {
		case t.Online:
		case t.Seen.IsZero():
			state = "offline, last seen unknown"
		default:
			state = "offline, last seen " + t.Seen.Local().Format(time.DateTime)
		}
		note := "run allowed"
		switch {
		case !strings.Contains(t.Name, "/") && t.Seen.IsZero():
			note = "node, shared targets unknown"
		case !strings.Contains(t.Name, "/"):
			note = "node, no shared targets"
		case t.Run != nil && !*t.Run:
			note = "run not allowed"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", t.Name, state, note)
	}
	w.Flush()
	return 0
}
