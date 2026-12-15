package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
)

func NewServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ready": true})
	})
	return &http.Server{Handler: mux, TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519},
	}}
}
func main() {
	s := NewServer()
	s.Addr = "127.0.0.1:8443"
	log.Fatal(s.ListenAndServeTLS("cert.pem", "key.pem"))
}
