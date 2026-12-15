// Local Prometheus exporter integration. Only ephemeral fixture keys are used.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"github.com/prometheus/exporter-toolkit/web"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

func NewServer() *http.Server {
	return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		io.WriteString(w, "# TYPE rqm_ready gauge\nrqm_ready 1\n")
	})}
}

// RQMServe uses the upstream YAML parser, certificate reload path and HTTPS listener.
func RQMServe(ln net.Listener, server *http.Server, cert tls.Certificate) error {
	dir, e := os.MkdirTemp("", "exporter-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		return e
	}
	defer clear(key)
	for _, item := range []struct {
		file, kind string
		value      []byte
	}{{"cert.pem", "CERTIFICATE", cert.Certificate[0]}, {"key.pem", "PRIVATE KEY", key}} {
		b := pem.EncodeToMemory(&pem.Block{Type: item.kind, Bytes: item.value})
		e = os.WriteFile(filepath.Join(dir, item.file), b, 0600)
		clear(b)
		if e != nil {
			return e
		}
	}
	config, e := os.ReadFile("web.yml")
	if e != nil {
		return e
	}
	name := filepath.Join(dir, "web.yml")
	if e = os.WriteFile(name, config, 0600); e != nil {
		return e
	}
	return web.Serve(ln, server, &web.FlagConfig{WebConfigFile: &name}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}
func main() {
	cfg := "web.yml"
	ln, err := net.Listen("tcp4", "127.0.0.1:9443")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(web.Serve(ln, NewServer(), &web.FlagConfig{WebConfigFile: &cfg}, slog.Default()))
}
