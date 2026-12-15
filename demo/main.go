// The verifier starts this same server with its own listener and short-lived certificate.
package main

import (
	"io"
	"log"
	"net/http"
)

func NewServer() *http.Server {
	return &http.Server{TLSConfig: ServerTLS(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "RQM HTTPS service\n")
	})}
}

func main() {
	s := NewServer()
	s.Addr = "127.0.0.1:8443"
	log.Fatal(s.ListenAndServeTLS("cert.pem", "key.pem"))
}
