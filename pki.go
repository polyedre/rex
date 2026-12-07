package main

// Certificates, pinned TLS and the credential strings (invites, caller tokens).
//
// The hub runs its own CA. Nobody trusts it by default: every invite and caller
// token carries the SHA-256 of the CA certificate, and nodes and callers pin it.
// A self-signed hub is therefore as safe as one with a public certificate.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var randReader = rand.Reader

func bigSerial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	return new(big.Int).SetBytes(b)
}

func pkixName(cn string) pkix.Name { return pkix.Name{CommonName: cn} }

func newECKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail(1, "%v", err)
	}
	return k
}

func writePEM(path, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600)
}

func readPEM(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	return blk.Bytes, nil
}

func issueCert(ca *x509.Certificate, caKey any, pub any, cn string, eku x509.ExtKeyUsage, host string) ([]byte, error) {
	t := &x509.Certificate{
		SerialNumber: bigSerial(),
		Subject:      pkixName(cn),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0), // revocation is the hub's node list, not expiry
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	if eku == x509.ExtKeyUsageServerAuth {
		t.DNSNames = []string{"localhost"}
		t.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		if ip := net.ParseIP(host); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else if host != "" {
			t.DNSNames = append(t.DNSNames, host)
		}
	}
	return x509.CreateCertificate(rand.Reader, t, ca, pub, caKey)
}

// pinnedTLS trusts exactly one hub: the one whose CA has fingerprint fp.
// Hostnames are not checked (the hub is reached by whatever name works);
// the pin, plus the ServerAuth usage, is what proves it is the hub.
func pinnedTLS(fp string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			var ca *x509.Certificate
			for _, r := range raw[1:] {
				if fingerprint(r) == fp {
					ca, _ = x509.ParseCertificate(r)
				}
			}
			if ca == nil {
				return errors.New("hub CA fingerprint mismatch: wrong hub, or someone in the middle")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		},
	}
}

// cred is what `rex hub invite` and `rex hub token` print: everything needed to
// reach the hub safely (address, CA pin) plus a secret, in one pasteable string.
type cred struct {
	Kind   string `json:"k"` // "join" or "call"
	Addr   string `json:"a"`
	FP     string `json:"f"`
	Name   string `json:"n"`
	Secret string `json:"s"`
}

func (c cred) String() string {
	b, _ := json.Marshal(c)
	return "rex1:" + base64.RawURLEncoding.EncodeToString(b)
}

func parseCred(s, kind string) (cred, error) {
	var c cred
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "rex1:"))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(s), "rex1:") || json.Unmarshal(b, &c) != nil {
		return c, errors.New("malformed rex1: credential")
	}
	if c.Kind != kind {
		return c, fmt.Errorf("this is a %q credential, expected %q", c.Kind, kind)
	}
	return c, nil
}

// httpErr is a non-2xx answer from the hub; its body is a human message.
type httpErr struct {
	status int
	msg    string
}

func (e *httpErr) Error() string { return e.msg }

func postJSON(ctx context.Context, c *http.Client, url, bearer string, in, out any) error {
	b, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &httpErr{resp.StatusCode, strings.TrimSpace(string(body))}
	}
	if out != nil && len(body) > 0 {
		return json.Unmarshal(body, out)
	}
	return nil
}
