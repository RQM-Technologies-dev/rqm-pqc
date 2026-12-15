package pqc

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func project(t *testing.T) *os.Root {
	t.Helper()
	r, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	for _, n := range []string{"go.mod", target} {
		b, e := os.ReadFile("demo/" + n)
		if e != nil {
			t.Fatal(e)
		}
		if e = r.WriteFile(n, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return r
}
func TestNoDisclosure(t *testing.T) {
	r := project(t)
	const secret = "EXAMPLE_SENSITIVE_MARKER"
	b := []byte("package main\nimport t \"crypto/tls\"\nvar C=t.Config{InsecureSkipVerify:true,ServerName:\"" + secret + "\"}")
	if r.WriteFile(secret+".go", b, 0600) != nil || r.WriteFile(".env", b, 0600) != nil {
		t.Fatal("fixture")
	}
	if r.Symlink("../escape", "outside.go") != nil {
		t.Fatal("symlink")
	}
	v, e := Run(t.Context(), r, "", "pqc_plan_migration", "", false)
	if e != nil || v.Inventory.Skipped != 1 || v.Inventory.InsecureFlags != 1 || v.Inventory.TLSLiterals != 2 {
		t.Fatal(v, e)
	}
	data, e := json.Marshal(v)
	if e != nil || bytes.Contains(data, []byte(secret)) || strings.Contains(v.Text(), secret) {
		t.Fatal("disclosure")
	}
	if _, e = r.Stat(regression); !os.IsNotExist(e) {
		t.Fatal("mutated preview")
	}
}
func TestUnsupportedAndConflicting(t *testing.T) {
	r := project(t)
	original, _ := read(r, target)
	for _, in := range []string{"invalid syntax", strings.Replace(string(original), "tls.X25519", "tls.CurveP256", 1), strings.Replace(string(original), "&tls.Config{", "&tls.Config{InsecureSkipVerify:true,", 1), strings.Replace(string(original), "&tls.Config{", "&tls.Config{/*preserve*/", 1)} {
		if r.WriteFile(target, []byte(in), 0600) != nil {
			t.Fatal("fixture")
		}
		if _, e := Run(t.Context(), r, "", "pqc_configure_tls", "strict", true); e == nil {
			t.Fatal("unsupported applied")
		}
		now, _ := read(r, target)
		if string(now) != in {
			t.Fatal("overwrote unsupported input")
		}
	}
	if r.WriteFile(target, original, 0600) != nil || r.WriteFile(regression, []byte("mine"), 0600) != nil {
		t.Fatal("fixture")
	}
	if _, e := Run(t.Context(), r, "", "pqc_configure_tls", "strict", true); e == nil {
		t.Fatal("overwrote user test")
	}
	now, _ := read(r, target)
	if !bytes.Equal(now, original) {
		t.Fatal("partial change")
	}
	if _, e := Run(t.Context(), r, "", "pqc_inventory", "", true); e == nil {
		t.Fatal("ignored invalid flag")
	}
}
func TestIdempotenceAndNoDowngrade(t *testing.T) {
	r := project(t)
	for range 2 {
		for _, tool := range []string{"pqc_configure_tls", "pqc_generate_integration"} {
			if _, e := Run(t.Context(), r, "", tool, "strict", true); e != nil {
				t.Fatal(e)
			}
		}
	}
	f, e := inspect(r)
	if e != nil || len(f.cfg.CurvePreferences) != 1 {
		t.Fatal("strict")
	}
	if _, e := Run(t.Context(), r, "", "pqc_configure_tls", "compatible", true); e == nil {
		t.Fatal("downgrade")
	}
	if _, e := Run(t.Context(), r, "", "pqc_configure_tls", "unknown", true); e == nil {
		t.Fatal("invalid profile")
	}
}
func TestOutsideRootAndStalePlan(t *testing.T) {
	r := project(t)
	f, _ := inspect(r)
	if r.WriteFile(target, []byte("updated"), 0600) != nil {
		t.Fatal("fixture")
	}
	if applyTLS(r, f, false) == nil {
		t.Fatal("stale write")
	}
	if _, e := r.Stat(regression); !os.IsNotExist(e) {
		t.Fatal("left file")
	}
	if r.Symlink(t.TempDir(), "internal") != nil || generate(r) == nil {
		t.Fatal("symlink escape")
	}
	if r.Remove(target) != nil || r.Symlink("go.mod", target) != nil {
		t.Fatal("fixture")
	}
	if _, e := inspect(r); e == nil {
		t.Fatal("followed symlink")
	}
}

func TestMultiDeclarationAndAlias(t *testing.T) {
	r := project(t)
	code := []byte(`package demo
 import (secure "crypto/tls"; "net/http")
 var _ = http.MethodGet
 func ServerTLS() *secure.Config {
 return &secure.Config{MinVersion:secure.VersionTLS13, MaxVersion:secure.VersionTLS13,
 NextProtos:[]string{"private-protocol"}, CurvePreferences:[]secure.CurveID{secure.X25519}}
 }`)
	if r.Remove(target) != nil || r.WriteFile("server.go", code, 0600) != nil {
		t.Fatal("fixture")
	}
	report, e := Run(t.Context(), r, "", "pqc_configure_tls", "compatible", true)
	if e != nil || strings.Contains(report.Text(), "private-protocol") {
		t.Fatal("apply or disclosure", e)
	}
	b, e := read(r, "server.go")
	if e != nil {
		t.Fatal(e)
	}
	for _, text := range []string{"secure.X25519MLKEM768", "MaxVersion: secure.VersionTLS13", "private-protocol", "http.MethodGet"} {
		if !bytes.Contains(b, []byte(text)) {
			t.Fatal("lost setting", text)
		}
	}
	if _, e := inspect(r); e != nil {
		t.Fatal(e)
	}
	r.WriteFile(target, code, 0600)
	if _, e := inspect(r); e == nil {
		t.Fatal("ambiguous target accepted")
	}
}
