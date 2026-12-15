package pqc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/RQM-Technologies-dev/rqm-pqc/integration/pqcrypto"
	"github.com/RQM-Technologies-dev/rqm-pqc/integration/pqtls"
)

//go:embed internal/apptest/harness.go.txt
var harness string

type handshake struct {
	Group, Cipher, Status int
	Rejected              bool
}

var noApp = errors.New("expected one active NewServer() *http.Server at the module root")

// Read only root source and manifest bytes. Never include a path or a source
// excerpt in diagnostics, even for a build error.
func appOverlay(root *os.Root) (string, string, error) {
	entries, e := os.ReadDir(root.Name())
	if e != nil {
		return "", "", noApp
	}
	hash := sha256.New()
	pkg := ""
	serve := "rqmServeTLS"
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		gofile := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		if !gofile && name != "go.mod" && name != "go.sum" {
			continue
		}
		b, e := read(root, name)
		total += len(b)
		if e != nil || total > 64<<20 {
			return "", "", noApp
		}
		if gofile {
			active, e := activeGo(name, b)
			if e != nil {
				return "", "", noApp
			}
			if !active {
				continue
			}
			f, e := parser.ParseFile(token.NewFileSet(), "", b, parser.SkipObjectResolution)
			if e != nil {
				return "", "", noApp
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil {
					continue
				}
				switch fn.Name.Name {
				case "NewServer":
					if pkg != "" || fn.Type.Params.NumFields() != 0 {
						return "", "", noApp
					}
					pkg = f.Name.Name
				case "RQMServe":
					serve = "RQMServe"
				}
			}
		}
		fmt.Fprintf(hash, "%d:%s:%d:", len(name), name, len(b))
		hash.Write(b)
	}
	if pkg == "" {
		return "", "", noApp
	}
	code := strings.Replace(harness, "package APPPACKAGE", "package "+pkg, 1)
	return strings.Replace(code, "RQMSERVE(", serve+"(", 1), fmt.Sprintf("sha256:%x", hash.Sum(nil)), nil
}

// VerifyApplication is explicitly CLI-only. go test executes trusted project
// code including init and TestMain. No arbitrary target or command is accepted.
func VerifyApplication(ctx context.Context, root *os.Root, ssl, profile string) (Report, error) {
	r := Report{Schema: "rqm.pqc.v1", Version: Version, Go: runtime.Version(), OpenSSL: pqcrypto.Version(), Profile: profile, Status: "unverified",
		Scope: "Application HTTPS on IPv4 loopback. Fresh TLS 1.3, GET /, HTTP 200 with a nonempty body and a temporary localhost certificate. Fingerprint covers active root Go sources and module manifests."}
	if profile != "compatible" && profile != "strict" {
		return r, errors.New("invalid profile")
	}
	if _, e := read(root, "go.mod"); e != nil {
		return r, noApp
	}
	code, id, e := appOverlay(root)
	if e != nil {
		r.Actions = []string{noApp.Error()}
		return r, nil
	}
	r.Application = id
	mod, _ := read(root, "go.mod")
	r.Module = fmt.Sprintf("sha256:%x", sha256.Sum256(mod))
	tmp, e := os.MkdirTemp("", "rqm-application-")
	if e != nil {
		return r, errors.New("cannot create temporary test workspace")
	}
	defer os.RemoveAll(tmp)
	dir, e := filepath.Abs(root.Name())
	if e != nil {
		return r, noApp
	}
	dir, e = filepath.EvalSymlinks(dir)
	if e != nil {
		return r, noApp
	}
	here, e := root.Stat(".")
	now, statErr := os.Stat(dir)
	if e != nil || statErr != nil || !os.SameFile(here, now) {
		return r, noApp
	}
	test := filepath.Join(tmp, "probe_test.go")
	overlay := filepath.Join(tmp, "overlay.json")
	file := filepath.Join(dir, "zz_rqm_https_overlay_test.go")
	if _, e := os.Lstat(file); !os.IsNotExist(e) {
		return r, errors.New("overlay filename is reserved")
	}
	mapping, _ := json.Marshal(map[string]any{"Replace": map[string]string{file: test}})
	if os.WriteFile(test, []byte(code), 0600) != nil || os.WriteFile(overlay, mapping, 0600) != nil {
		return r, errors.New("cannot prepare test overlay")
	}
	result := filepath.Join(tmp, "evidence.json")
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-mod=readonly", "-overlay="+overlay, "-count=1", "-vet=off", "-timeout=60s", "-run=^TestRQMHTTPSOverlay$", ".")
	cmd.Dir = dir
	for _, key := range []string{"PATH", "HOME", "GOPATH", "GOCACHE", "GOMODCACHE", "TMPDIR", "GODEBUG", "CGO_ENABLED", "CGO_CFLAGS", "CGO_LDFLAGS", "SDKROOT", "MACOSX_DEPLOYMENT_TARGET"} {
		if val, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+val)
		}
	}
	cmd.Env = append(cmd.Env, "GOWORK=off", "GOTOOLCHAIN=local", "GOENV=off", "GOPROXY=off", "RQM_PQC_OPENSSL="+ssl, "RQM_EVIDENCE="+result)
	// Suppress arbitrary application output. Only bounded structured observations are consumed.
	if cmd.Run() != nil {
		r.Actions = []string{"Application test did not complete. Check Go, prefetch reviewed dependencies, and test the trusted module locally."}
		return r, nil
	}
	_, after, e := appOverlay(root)
	if e != nil || after != id {
		return r, errors.New("project changed during verification")
	}
	info, e := os.Lstat(result)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return r, nil
	}
	f, e := os.Open(result)
	if e != nil {
		return r, nil
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 {
		return r, nil
	}
	var sample struct {
		Runtime string
		Checks  []handshake
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&sample) != nil || decoder.Decode(new(any)) != io.EOF {
		return r, nil
	}
	if !regexp.MustCompile(`^go[0-9]{1,2}\.[0-9]{1,3}(\.[0-9]{1,3})?$`).MatchString(sample.Runtime) {
		return r, nil
	}
	r.AppGo = sample.Runtime
	return evaluate(r, sample.Checks), nil
}

func evaluate(r Report, raw []handshake) Report {
	if len(raw) != 4 {
		return r
	}
	r.Status = "passed"
	for i, h := range raw {
		legacy := i >= 2
		client := []string{"Go", "OpenSSL"}[i%2]
		want := "hybrid"
		if legacy {
			client += " / X25519"
			want = "classical"
			if r.Profile == "strict" {
				want = "rejected"
			}
		} else {
			client += " / hybrid capable"
		}
		o := pqtls.Observation{Client: client, Outcome: "unverified"}
		switch {
		case legacy && h == (handshake{Rejected: true}):
			o.Outcome = "rejected"
		case !h.Rejected && h.Status == 200 && (h.Group == int(tls.X25519) || (!legacy && h.Group == int(tls.X25519MLKEM768))) &&
			(h.Cipher == int(tls.TLS_AES_128_GCM_SHA256) || h.Cipher == int(tls.TLS_AES_256_GCM_SHA384) || h.Cipher == int(tls.TLS_CHACHA20_POLY1305_SHA256)):
			o.Outcome = "classical"
			if h.Group == int(tls.X25519MLKEM768) {
				o.Outcome = "hybrid"
			}
			o.Group = tls.CurveID(h.Group).String()
			o.Cipher = tls.CipherSuiteName(uint16(h.Cipher))
			o.Authentication = "ECDSA P-256 (classical test certificate)"
		}
		if o.Outcome != want {
			r.Status = "failed"
		}
		status := 0
		if o.Group != "" {
			status = 200
		}
		r.Connections = append(r.Connections, Connection{Profile: r.Profile, Observed: o, HTTPStatus: status})
	}
	if r.Status != "passed" {
		r.Actions = []string{"Review the actual HTTPS configuration, authentication and HTTP response. Missing evidence cannot pass policy."}
	}
	return r
}

// Compare carries forward enumerated labels only. Imported reports can never
// make a current check pass or supply missing observations.
func (r *Report) Compare(path string) error {
	invalid := errors.New("expected complete prior application JSON for the same module manifest and profile")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return invalid
	}
	b, e := os.ReadFile(path)
	var old Report
	if e != nil || json.Unmarshal(b, &old) != nil || old.Schema != r.Schema || old.Module == "" || old.Module != r.Module || old.Profile != r.Profile || len(old.Connections) != 4 || len(r.Connections) != 4 {
		return invalid
	}
	labels := make([]string, 4)
	for i, c := range old.Connections {
		if c.Profile != r.Profile || c.Observed.Client != r.Connections[i].Observed.Client {
			return invalid
		}
		switch c.Observed.Outcome {
		case "classical", "hybrid", "rejected", "unverified":
			labels[i] = c.Observed.Outcome
		default:
			return invalid
		}
	}
	r.Before = labels
	return nil
}
