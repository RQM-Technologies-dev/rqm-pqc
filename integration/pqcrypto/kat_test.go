//go:build acvp

package pqcrypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vector struct {
	Seed, D, Z, Sk, SkSeed, SkPrf, PkSeed, Rnd, AdditionalRandomness string
	TcID                                                             int
	Ek, Dk, M, C, K, Pk, Message, Context, Signature                 string
	TestPassed                                                       *bool
}
type group struct {
	Deterministic                                       bool
	TgID                                                int
	ParameterSet, Function, SignatureInterface, PreHash string
	Tests                                               []vector
}

func TestACVP(t *testing.T) {
	dir := os.Getenv("ACVP_DIR")
	if dir == "" {
		t.Skip("make acvp downloads pinned NIST samples")
	}
	decode := func(s string) []byte {
		v, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	read := func(file string) []group {
		var v struct{ TestGroups []group }
		b, e := os.ReadFile(filepath.Join(dir, file+".json"))
		if e != nil {
			t.Fatal(e)
		}
		if json.Unmarshal(b, &v) != nil || len(v.TestGroups) == 0 {
			t.Fatal("missing vectors")
		}
		return v.TestGroups
	}
	covered := map[string]int{}
	for _, suite := range []string{"ML-KEM-encapDecap-FIPS203", "ML-DSA-sigVer-FIPS204", "SLH-DSA-sigVer-FIPS205", "ML-KEM-keyGen-FIPS203", "ML-DSA-keyGen-FIPS204", "SLH-DSA-keyGen-FIPS205", "ML-DSA-sigGen-FIPS204", "SLH-DSA-sigGen-FIPS205"} {
		inputs, outputs := read(suite+"-prompt"), read(suite+"-expectedResults")
		if len(inputs) != len(outputs) {
			t.Fatal("group mismatch")
		}
		for i, g := range inputs {
			a := g.ParameterSet
			h := outputs[i]
			if g.TgID != h.TgID || len(g.Tests) != len(h.Tests) {
				t.Fatal("group mismatch")
			}
			op := g.Function
			if op == "" && g.SignatureInterface == "external" && g.PreHash == "pure" {
				op = "sigVer"
				if strings.Contains(suite, "sigGen") {
					op = "sigGen"
				}
			}
			if strings.Contains(suite, "keyGen") {
				op = "keyGen"
			}
			if op != "keyGen" && op != "sigGen" && op != "sigVer" && op != "encapsulation" && op != "decapsulation" {
				continue
			}
			valid := 0
			for j, v := range g.Tests {
				w := h.Tests[j]
				if v.TcID != w.TcID {
					t.Fatal("case mismatch")
				}
				ok := false
				switch op {
				case "keyGen":
					ok = checkKeygen(a, decode(v.Seed+v.D+v.Z+v.SkSeed+v.SkPrf+v.PkSeed), decode(w.Pk+w.Ek), decode(w.Sk+w.Dk))
				case "sigGen":
					entropy := decode(v.Rnd + v.AdditionalRandomness)
					ok = g.Deterministic == (len(entropy) == 0) && checkSign(a, decode(v.Sk), decode(v.Message), decode(v.Context), entropy, decode(w.Signature))
				case "encapsulation":
					ct, k, e := encapsulate(a, decode(v.Ek), decode(v.M))
					ok = e == nil && bytes.Equal(k, decode(w.K)) && bytes.Equal(ct, decode(w.C))
					clear(k)
				case "decapsulation":
					key := &Key{alg: a, p: load(a, decode(v.Dk), true)}
					k, e := key.Decapsulate(decode(v.C))
					key.Close()
					ok = e == nil && bytes.Equal(k, decode(w.K))
					clear(k)
				case "sigVer":
					n := verify(a, decode(v.Pk), decode(v.Message), decode(v.Context), decode(v.Signature))
					ok = w.TestPassed != nil && ((n == 1 && *w.TestPassed) || (n == 0 && !*w.TestPassed))
					if n == 1 {
						valid++
					}
				}
				if !ok {
					t.Fatalf("%s %s group %d case %d", a, op, g.TgID, v.TcID)
				}
				covered[a]++
			}
			if op == "sigVer" && (valid == 0 || valid == len(g.Tests)) {
				t.Fatal("expected both outcomes")
			}
			t.Logf("%s %s group %d passed %d", a, op, g.TgID, len(g.Tests))
		}
	}
	for _, a := range Algorithms() {
		if covered[a] == 0 {
			t.Fatal("missing", a)
		}
	}
}
