// Package pqtls verifies fresh, authenticated TLS handshakes on loopback only.
package pqtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Observation struct {
	Client         string `json:"client"`
	Outcome        string `json:"outcome"`
	Group          string `json:"group,omitempty"`
	Authentication string `json:"authentication,omitempty"`
	Cipher         string `json:"cipher,omitempty"`
}

func Qualified(o Observation) bool {
	return o.Outcome == "hybrid" && o.Group == "X25519MLKEM768"
}

func ReferenceProfile(strict bool) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768}
	if !strict {
		groups = append(groups, tls.X25519)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups, SessionTicketsDisabled: true}
}

// Probe takes a server's key-exchange settings only. Never use its certificate,
// hooks, sessions, logging configuration, or custom authentication callbacks.
func Probe(ctx context.Context, cfg *tls.Config, openssl string, classical bool) (Observation, error) {
	offer := "X25519MLKEM768:X25519"
	if classical {
		offer = "X25519"
	}
	o := Observation{Client: "OpenSSL 3.5 / " + offer, Outcome: "unverified"}
	errProbe := errors.New("controlled TLS check failed")
	if cfg == nil || !filepath.IsAbs(openssl) {
		return o, errProbe
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return o, errProbe
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		return o, errProbe
	}
	tmp, e := os.MkdirTemp("", "rqm-loopback-")
	if e != nil {
		return o, errProbe
	}
	defer os.RemoveAll(tmp)
	ca := filepath.Join(tmp, "public.pem")
	if os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600) != nil {
		return o, errProbe
	}
	ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return o, errProbe
	}
	defer ln.Close()
	deadline, _ := ctx.Deadline()
	ln.SetDeadline(deadline)
	cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", ln.Addr().String(), "-tls1_3", "-groups", offer,
		"-servername", "localhost", "-verify_hostname", "localhost", "-verify_return_error", "-CAfile", ca, "-no-CApath", "-no-CAstore", "-quiet")
	cmd.Dir = tmp
	cmd.Env = []string{"OPENSSL_CONF=" + os.DevNull}
	var out bytes.Buffer
	cmd.Stdout = &out
	if cmd.Start() != nil {
		return o, errProbe
	}
	raw, e := ln.AcceptTCP()
	if e != nil {
		cancel()
		cmd.Wait()
		return o, errProbe
	}
	raw.SetDeadline(deadline)
	conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion: cfg.MinVersion, MaxVersion: cfg.MaxVersion, CurvePreferences: cfg.CurvePreferences, SessionTicketsDisabled: true})
	e = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	if e == nil {
		_, e = conn.Write([]byte("rqm-test"))
	}
	conn.Close()
	clientErr := cmd.Wait()
	if e != nil && clientErr != nil && strings.Contains(e.Error(), "no key exchanges supported by both") {
		o.Outcome = "rejected"
		return o, nil
	}
	if e != nil || clientErr != nil || out.String() != "rqm-test" || state.Version != tls.VersionTLS13 || state.DidResume {
		return o, errProbe
	}
	o.Cipher = tls.CipherSuiteName(state.CipherSuite)
	o.Authentication = "ECDSA P-256 (classical test certificate)"
	o.Group = state.CurveID.String()
	switch state.CurveID {
	case tls.X25519MLKEM768:
		o.Outcome = "hybrid"
	case tls.X25519:
		o.Outcome = "classical"
	default:
		return o, errProbe
	}
	return o, nil
}
