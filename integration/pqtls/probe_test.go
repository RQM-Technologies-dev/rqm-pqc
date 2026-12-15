package pqtls

import (
	"context"
	"crypto/tls"
	"os"
	"testing"
)

func TestMatrix(t *testing.T) {
	for _, tc := range []struct {
		strict, legacy bool
		want           string
	}{{false, false, "hybrid"}, {false, true, "classical"}, {true, false, "hybrid"}, {true, true, "rejected"}} {
		o, e := Probe(context.Background(), ReferenceProfile(tc.strict), os.Getenv("RQM_PQC_OPENSSL"), tc.legacy)
		t.Log(tc.strict, o)
		if e != nil || o.Outcome != tc.want {
			t.Errorf("want %s got %s %v", tc.want, o.Outcome, e)
		}
	}
	cfg := ReferenceProfile(false)
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	o, e := Probe(context.Background(), cfg, os.Getenv("RQM_PQC_OPENSSL"), false)
	if e != nil || Qualified(o) || o.Outcome != "classical" {
		t.Fatal("missed regression", o, e)
	}
}
