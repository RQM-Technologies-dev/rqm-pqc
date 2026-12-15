package pqcrypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	t.Log(Version())
	for _, a := range Algorithms() {
		t.Run(a, func(t *testing.T) {
			k, e := Generate(a)
			if e != nil {
				t.Fatal("generate")
			}
			defer k.Close()
			pub, e := k.Public()
			if e != nil {
				t.Fatal("public")
			}
			if strings.HasPrefix(a, "ML-KEM") {
				ct, x, e := Encapsulate(a, pub)
				if e != nil {
					t.Fatal("encapsulate")
				}
				defer clear(x)
				y, e := k.Decapsulate(ct)
				defer clear(y)
				if e != nil || !bytes.Equal(x, y) {
					t.Fatal("decapsulate")
				}
				ct[0] ^= 1
				z, e := k.Decapsulate(ct)
				defer clear(z)
				if e != nil || bytes.Equal(x, z) {
					t.Fatal("implicit rejection")
				}
				if _, e = k.Decapsulate(ct[1:]); e == nil {
					t.Fatal("truncated")
				}
				return
			}
			msg := []byte("local signing test")
			ctx := []byte("rqm-v1")
			sig, e := k.Sign(msg, ctx)
			if e != nil || !Verify(a, pub, msg, ctx, sig) {
				t.Fatal("signature round trip")
			}
			other, e := Generate(a)
			if e != nil {
				t.Fatal(e)
			}
			defer other.Close()
			wrong, e := other.Public()
			if e != nil {
				t.Fatal(e)
			}
			if Verify(a, wrong, msg, ctx, sig) || Verify(a, pub, msg[1:], ctx, sig) || Verify(a, pub, msg, nil, sig) {
				t.Fatal("wrong key, message or context accepted")
			}
			sig[0] ^= 1
			if Verify(a, pub, msg, ctx, sig) {
				t.Fatal("modified signature accepted")
			}
		})
	}
}
