// Package pqcrypto uses OpenSSL 3.5 EVP. No keys are serialized by the plugin.
package pqcrypto

/*
#cgo LDFLAGS: -lcrypto
#cgo linux LDFLAGS: -ldl -pthread
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdlib.h>
#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 5
#error Expected OpenSSL 3.5 LTS
#endif

static EVP_PKEY *generate(const char *alg) {
    return EVP_PKEY_Q_keygen(NULL, NULL, alg);
}

static int message(EVP_PKEY *key, unsigned char *msg, size_t n,
    unsigned char *context, size_t clen, unsigned char *sig, size_t *slen, int signing) {
    int result = -1;
    OSSL_PARAM params[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    if (clen) params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, clen);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *impl = EVP_SIGNATURE_fetch(NULL, EVP_PKEY_get0_type_name(key), NULL);
    if (ctx && impl) {
        if (signing) {
            if (EVP_PKEY_sign_message_init(ctx, impl, params) == 1)
                result = EVP_PKEY_sign(ctx, sig, slen, msg, n);
        } else if (EVP_PKEY_verify_message_init(ctx, impl, params) == 1)
            result = EVP_PKEY_verify(ctx, sig, *slen, msg, n);
    }
    EVP_SIGNATURE_free(impl);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return result;
}

static int kem(EVP_PKEY *key, unsigned char *ct, size_t *n, unsigned char *secret,
    int enc, unsigned char *test, size_t len) {
    size_t k = 32;
    OSSL_PARAM params[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    if (len) params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, test, len);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int ok = ctx && (enc ?
        EVP_PKEY_encapsulate_init(ctx, params) == 1 &&
        EVP_PKEY_encapsulate(ctx, ct, n, secret, &k) == 1 :
        EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
        EVP_PKEY_decapsulate(ctx, secret, &k, ct, *n) == 1);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return ok && k == 32;
}
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

const (
	DefaultKEM    = "ML-KEM-768"
	DefaultSigner = "ML-DSA-65"
	HashSigner    = "SLH-DSA-SHA2-128s"
)

func Algorithms() []string {
	a := []string{"ML-KEM-512", DefaultKEM, "ML-KEM-1024", "ML-DSA-44", DefaultSigner, "ML-DSA-87"}
	for _, h := range []string{"SHA2", "SHAKE"} {
		for _, p := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
			a = append(a, "SLH-DSA-"+h+"-"+p)
		}
	}
	return a
}

var failure = errors.New("invalid input or EVP operation failed")

func Version() string       { return C.GoString(C.OpenSSL_version(C.OPENSSL_VERSION)) }
func ptr(b []byte) *C.uchar { return (*C.uchar)(unsafe.Pointer(unsafe.SliceData(b))) }
func allowed(a string) bool {
	for _, v := range Algorithms() {
		if a == v {
			return true
		}
	}
	return false
}

// Key owns an ephemeral EVP key. Call Close when done. Do not copy the handle.
type Key struct {
	mu  sync.Mutex
	p   *C.EVP_PKEY
	alg string
}

func Generate(a string) (*Key, error) {
	if !allowed(a) {
		return nil, failure
	}
	name := C.CString(a)
	defer C.free(unsafe.Pointer(name))
	p := C.generate(name)
	if p == nil {
		return nil, failure
	}
	return &Key{p: p, alg: a}, nil
}
func (k *Key) Close() { k.mu.Lock(); defer k.mu.Unlock(); C.EVP_PKEY_free(k.p); k.p = nil }
func (k *Key) Public() ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var n C.size_t
	if k.p == nil || C.EVP_PKEY_get_raw_public_key(k.p, nil, &n) != 1 || n == 0 {
		return nil, failure
	}
	b := make([]byte, n)
	if C.EVP_PKEY_get_raw_public_key(k.p, ptr(b), &n) != 1 {
		return nil, failure
	}
	return b, nil
}
func load(a string, b []byte, private bool) *C.EVP_PKEY {
	if !allowed(a) || len(b) == 0 {
		return nil
	}
	name := C.CString(a)
	defer C.free(unsafe.Pointer(name))
	if private {
		return C.EVP_PKEY_new_raw_private_key_ex(nil, name, nil, ptr(b), C.size_t(len(b)))
	}
	return C.EVP_PKEY_new_raw_public_key_ex(nil, name, nil, ptr(b), C.size_t(len(b)))
}
func (k *Key) Sign(msg, context []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil || k.alg[:6] == "ML-KEM" || len(context) > 255 {
		return nil, failure
	}
	n := C.size_t(C.EVP_PKEY_get_size(k.p))
	sig := make([]byte, n)
	if C.message(k.p, ptr(msg), C.size_t(len(msg)), ptr(context), C.size_t(len(context)), ptr(sig), &n, 1) != 1 {
		return nil, failure
	}
	return sig[:n], nil
}
func Verify(a string, pub, msg, context, sig []byte) bool {
	return verify(a, pub, msg, context, sig) == 1
}
func verify(a string, pub, msg, context, sig []byte) int {
	p := load(a, pub, false)
	if p == nil {
		return -1
	}
	defer C.EVP_PKEY_free(p)
	if a[:6] == "ML-KEM" || len(context) > 255 || len(sig) == 0 {
		return -1
	}
	n := C.size_t(len(sig))
	return int(C.message(p, ptr(msg), C.size_t(len(msg)), ptr(context), C.size_t(len(context)), ptr(sig), &n, 0))
}

// Encapsulate requires an authenticated recipient public key. Feed the shared
// secret to a protocol KDF, then clear it. Never use it as application data.
func Encapsulate(a string, pub []byte) ([]byte, []byte, error) { return encapsulate(a, pub, nil) }
func encapsulate(a string, pub, vector []byte) ([]byte, []byte, error) {
	p := load(a, pub, false)
	if p == nil {
		return nil, nil, failure
	}
	defer C.EVP_PKEY_free(p)
	if a[:6] != "ML-KEM" {
		return nil, nil, failure
	}
	n := C.size_t(C.EVP_PKEY_get_size(p))
	ct := make([]byte, n)
	secret := make([]byte, 32)
	if C.kem(p, ptr(ct), &n, ptr(secret), 1, ptr(vector), C.size_t(len(vector))) != 1 {
		clear(secret)
		return nil, nil, failure
	}
	return ct[:n], secret, nil
}

// Decapsulate implements implicit rejection for invalid fixed-length ciphertexts.
// A successful return alone does not authenticate a peer or confirm a key.
func (k *Key) Decapsulate(ct []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil || k.alg[:6] != "ML-KEM" || len(ct) != int(C.EVP_PKEY_get_size(k.p)) {
		return nil, failure
	}
	n := C.size_t(len(ct))
	secret := make([]byte, 32)
	if C.kem(k.p, ptr(ct), &n, ptr(secret), 0, nil, 0) != 1 {
		clear(secret)
		return nil, failure
	}
	return secret, nil
}
