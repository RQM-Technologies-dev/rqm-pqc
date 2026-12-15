// Package pqc implements a local, project-scoped migration engine.
package pqc

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/RQM-Technologies-dev/rqm-pqc/integration/pqcrypto"
	"github.com/RQM-Technologies-dev/rqm-pqc/integration/pqtls"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
)

const Version = "0.3.1"

var Tools = map[string]string{
	"pqc_inventory":            "Count recognized direct imports and TLS configuration literals in the bound Go module. No source text is returned.",
	"pqc_plan_migration":       "Prioritize local changes and identify unsupported configuration.",
	"pqc_generate_integration": "Preview the OpenSSL EVP adapter and the local CLI command to generate it.",
	"pqc_configure_tls":        "Preview TLS 1.3 changes and a regression test. Apply with the CLI after review.",
	"pqc_test_compatibility":   "Run hybrid and classical OpenSSL clients against both reference Go policies on loopback.",
	"pqc_verify_migration":     "Reconstruct the supported Go TLS settings and test them on loopback. Exercise ephemeral KEM and signature fixtures.",
	"pqc_generate_report":      "Return JSON and Markdown evidence for the bound profile, with separate scope and authentication.",
}

type Report struct {
	AppGo         string       `json:"application_runtime,omitempty"`
	Module        string       `json:"module_digest,omitempty"`
	Before        []string     `json:"before,omitempty"`
	Application   string       `json:"application_version,omitempty"`
	Schema        string       `json:"schema"`
	Version       string       `json:"version"`
	Go            string       `json:"go"`
	OpenSSL       string       `json:"openssl"`
	Profile       string       `json:"profile"`
	Scope         string       `json:"scope"`
	Status        string       `json:"status"`
	Inventory     *Inventory   `json:"inventory,omitempty"`
	Actions       []string     `json:"actions,omitempty"`
	Proposal      string       `json:"proposal,omitempty"`
	Algorithms    []string     `json:"algorithms,omitempty"`
	Connections   []Connection `json:"connections,omitempty"`
	FixtureChecks []string     `json:"fixture_checks,omitempty"`
	Markdown      string       `json:"markdown,omitempty"`
}
type Connection struct {
	HTTPStatus int               `json:"http_status,omitempty"`
	Profile    string            `json:"profile"`
	Observed   pqtls.Observation `json:"observed"`
}

func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# RQM post-quantum report\n\n%s · %s · %s\n\n**%s** (%s)\n\n%s\n\n", r.Version, r.Go, r.OpenSSL, r.Status, r.Profile, r.Scope)
	if r.Application != "" {
		fmt.Fprintln(&b, "Application version", r.Application, r.AppGo)
		if len(r.Before) > 0 {
			fmt.Fprintln(&b, "Prior observations (same row order)", strings.Join(r.Before, ", "))
		}
	}
	if v := r.Inventory; v != nil {
		fmt.Fprintf(&b, "Go files %d, skipped %d, TLS literals %d, explicit group lists %d, potentially insecure settings %d\n\n", v.Files, v.Skipped, v.TLSLiterals, v.ExplicitGroupLists, v.InsecureFlags)
		fmt.Fprintf(&b, "Group selection — defaults %d, classical only %d, hybrid listed %d, dynamic %d\n\n", v.DefaultGroups, v.ClassicalOnly, v.HybridGroups, v.DynamicGroups)
		for _, p := range slices.Sorted(maps.Keys(v.Imports)) {
			n := v.Imports[p]
			fmt.Fprintf(&b, "- %s (%d)\n", p, n)
		}
	}
	for _, v := range r.Actions {
		fmt.Fprintln(&b, "-", v)
	}
	if r.Proposal != "" {
		fmt.Fprintf(&b, "\n```go\n%s\n```\n", r.Proposal)
	}
	if len(r.Algorithms) > 0 {
		fmt.Fprintln(&b, strings.Join(r.Algorithms, ", "))
	}
	if len(r.Connections) > 0 {
		fmt.Fprint(&b, "\n|Policy|Client|Outcome|Group|Authentication|Cipher|HTTP|\n|---|---|---|---|---|---|---|\n")
		for _, c := range r.Connections {
			v := c.Observed
			fmt.Fprintf(&b, "|%s|%s|%s|%s|%s|%s|%s|\n", c.Profile, v.Client, v.Outcome, v.Group, v.Authentication, v.Cipher, c.HTTP())
		}
	}
	for _, check := range r.FixtureChecks {
		fmt.Fprintln(&b, "-", check)
	}
	fmt.Fprintln(&b, "\nDeployment, session resumption and application signing remain unverified. No validation or certification claim.")
	return b.String()
}
func fixtureChecks() ([]string, error) {
	fail := errors.New("ephemeral fixture failed")
	k, e := pqcrypto.Generate(pqcrypto.DefaultKEM)
	if e != nil {
		return nil, fail
	}
	defer k.Close()
	pub, e := k.Public()
	if e != nil {
		return nil, fail
	}
	c, x, e := pqcrypto.Encapsulate(pqcrypto.DefaultKEM, pub)
	if e != nil {
		return nil, fail
	}
	defer clear(x)
	y, e := k.Decapsulate(c)
	defer clear(y)
	if e != nil || subtle.ConstantTimeCompare(x, y) != 1 {
		return nil, fail
	}
	checks := []string{pqcrypto.DefaultKEM + " shared-secret agreement passed"}
	for _, a := range []string{pqcrypto.DefaultSigner, pqcrypto.HashSigner} {
		k, e := pqcrypto.Generate(a)
		if e != nil {
			return nil, fail
		}
		defer k.Close()
		p, e := k.Public()
		if e != nil {
			return nil, fail
		}
		msg := []byte("RQM ephemeral verification")
		sig, e := k.Sign(msg, nil)
		if e != nil || !pqcrypto.Verify(a, p, msg, nil, sig) || pqcrypto.Verify(a, p, msg[1:], nil, sig) {
			return nil, fail
		}
		checks = append(checks, a+" signing, verification and tamper rejection passed")
	}
	return checks, nil
}
func (r *Report) matrix(ctx context.Context, cfg *tls.Config, profile, ssl string) bool {
	ok := true
	for _, legacy := range []bool{false, true} {
		o, e := pqtls.Probe(ctx, cfg, ssl, legacy)
		r.Connections = append(r.Connections, Connection{Profile: profile, Observed: o})
		want := "hybrid"
		if legacy {
			want = "classical"
			if profile == "strict" {
				want = "rejected"
			}
		}
		if e != nil || o.Outcome != want {
			ok = false
		}
	}
	return ok
}
func Run(ctx context.Context, root *os.Root, ssl, tool, profile string, apply bool) (Report, error) {
	if profile == "" {
		profile = "compatible"
	}
	r := Report{Schema: "rqm.pqc.v1", Version: Version, Go: runtime.Version(), OpenSSL: pqcrypto.Version(), Profile: profile, Scope: "Static local Go inventory. Direct imports and literals only.", Status: "preview"}
	if _, ok := Tools[tool]; !ok || profile != "strict" && profile != "compatible" || apply && tool != "pqc_generate_integration" && tool != "pqc_configure_tls" {
		return r, errors.New("invalid action or profile")
	}
	strict := profile == "strict"
	if tool == "pqc_test_compatibility" {
		r.Scope = "Reference policies only. Fresh TLS 1.3 loopback handshakes."
		a := r.matrix(ctx, pqtls.ReferenceProfile(false), "compatible", ssl)
		b := r.matrix(ctx, pqtls.ReferenceProfile(true), "strict", ssl)
		r.Status = "failed"
		if a && b {
			r.Status = "passed"
		}
		return r, nil
	}
	if _, e := read(root, "go.mod"); e != nil {
		return r, errors.New("bind an explicit local Go module root containing go.mod")
	}
	if tool == "pqc_generate_integration" {
		r.Scope = "Optional Go adapter for OpenSSL 3.5 EVP. No production keys or protocol changes."
		r.Algorithms = pqcrypto.Algorithms()
		r.Actions = []string{"Review integration/pqcrypto/evp.go and evp_test.go. Both will be copied into internal/pqcrypto.", "rqm-pqc generate_integration --project . --apply", "Build internal/pqcrypto with the pinned OpenSSL headers and library. Use TLS for network encryption."}
		r.Proposal = "key, err := pqcrypto.Generate(pqcrypto.DefaultSigner)\nif err != nil { return err }\ndefer key.Close()\n// Sign with key.Sign(message, context) and verify with pqcrypto.Verify."
		if apply {
			if e := generate(root); e != nil {
				return r, e
			}
			r.Status = "adapter installed"
		}
		return r, nil
	}
	v, e := inventory(root)
	if e != nil {
		return r, e
	}
	r.Inventory = &v
	if tool == "pqc_inventory" {
		r.Status = "inventory"
		return r, nil
	}
	f, err := inspect(root)
	if v.InsecureFlags > 0 {
		r.Actions = append(r.Actions, "Review InsecureSkipVerify settings before migration.")
	}
	if v.Skipped > 0 {
		r.Actions = append(r.Actions, "Some Go inputs were skipped. Inventory is partial.")
	}
	if v.Imports["crypto/rsa"]+v.Imports["crypto/ecdsa"]+v.Imports["crypto/ed25519"] > 0 {
		r.Actions = append(r.Actions, "Classify classical signatures and key transport separately. Test ML-DSA-65 with both signer and verifier before rollout.")
	}
	warnings := len(r.Actions)
	if v.ClassicalOnly > 0 {
		r.Actions = append(r.Actions, "Explicit classical-only lists can disable Go hybrid defaults. Confirm the active server policy.")
	}
	if v.DynamicGroups > 0 {
		r.Actions = append(r.Actions, "Dynamic TLS group settings require application verification.")
	}
	if err != nil {
		r.Actions = append(r.Actions, unsupported.Error())
		r.Status = "unverified"
	} else {
		r.Actions = append(r.Actions, "Review the TLS replacement and generated rqm_pqc_test.go. Compatible permits classical X25519. Strict requires hybrid.", "rqm-pqc configure_tls --project . --profile "+profile+" --apply", "Run TestRQMPostQuantum with the pinned OpenSSL client in CI.")
	}
	switch tool {
	case "pqc_plan_migration", "pqc_configure_tls":
		if err != nil {
			if apply {
				return r, err
			}
			return r, nil
		}
		if len(f.cfg.CurvePreferences) == 0 {
			r.Status = "unverified"
			r.Actions = append(r.Actions[:warnings], "Go selects the default groups. No automatic rewrite. Run verify_application to observe the effective policy.")
			if strict {
				r.Status = "blocked"
				r.Actions = append(r.Actions, "Go defaults permit classical clients. An explicit strict policy needs review.")
			}
			return r, nil
		}
		if slices.Contains(f.cfg.CurvePreferences, tls.X25519MLKEM768) && slices.Contains(f.cfg.CurvePreferences, tls.X25519) != strict {
			r.Status = "unchanged"
			r.Actions = append(r.Actions[:warnings], "Group policy already matches. Confirm the actual handshake with verify_application.")
			return r, nil
		}
		r.Proposal = proposal(strict)
		if len(f.retained) > 0 {
			r.Actions = append(r.Actions, "Preserve existing TLS maximum and ALPN settings where present. The preview shows managed fields only.")
		}
		if err == nil && !strict && !slices.Contains(f.cfg.CurvePreferences, tls.X25519) {
			r.Status = "blocked"
			r.Actions = []string{"Select strict to preserve hybrid-only policy."}
		}
		if apply {
			if err != nil {
				return r, err
			}
			if e := applyTLS(root, f, strict); e != nil {
				return r, e
			}
			r.Status = "configuration and test installed"
		}
	case "pqc_verify_migration", "pqc_generate_report":
		r.Scope = "Loopback with reconstructed TLS group settings and a temporary certificate. Primitive checks use isolated ephemeral keys."
		if err == nil {
			r.Status = "failed"
			ok := r.matrix(ctx, f.cfg, profile, ssl)
			checks, e := fixtureChecks()
			r.FixtureChecks = checks
			if ok && e == nil && f.cfg.SessionTicketsDisabled {
				r.Status = "passed"
			}
			if !f.cfg.SessionTicketsDisabled {
				r.Actions = append(r.Actions, "Session tickets must be disabled for this fresh-handshake profile.")
			}
			if e != nil {
				r.Actions = append(r.Actions, "Primitive self-check failed.")
			}
			if r.Status == "passed" {
				r.Actions = append(r.Actions[:warnings], "Run the application regression test separately. Validate each deployment hop independently.")
			}
		}
		if tool == "pqc_generate_report" {
			r.Markdown = r.Text()
		}
	}
	return r, nil
}
