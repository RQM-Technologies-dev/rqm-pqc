//go:build acvp

// Test-only deterministic entropy inputs. Never linked into the CLI or generated adapter.
package pqcrypto

/*
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <stdlib.h>

static int check_keygen(const char *alg,unsigned char *seed,size_t n,
    unsigned char *pub,size_t plen,unsigned char *priv,size_t slen) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string("seed",seed,n),OSSL_PARAM_END};
    size_t np=plen,ns=slen;
    unsigned char *pk=OPENSSL_malloc(plen), *sk=OPENSSL_malloc(slen);
    int ok = c && pk && sk && EVP_PKEY_keygen_init(c)==1 &&
        EVP_PKEY_CTX_set_params(c,params)==1 && EVP_PKEY_generate(c,&key)==1 &&
        EVP_PKEY_get_raw_public_key(key,pk,&np)==1 && np==plen &&
        EVP_PKEY_get_raw_private_key(key,sk,&ns)==1 && ns==slen &&
        CRYPTO_memcmp(pk,pub,np)==0 && CRYPTO_memcmp(sk,priv,ns)==0;
    OPENSSL_free(pk);
    OPENSSL_clear_free(sk,slen);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(c);
    return ok;
}
static int check_siggen(EVP_PKEY *key,unsigned char *msg,size_t n,unsigned char *ctx,size_t clen,
    unsigned char *entropy,size_t elen,unsigned char *expected,size_t len) {
    int det=1;
    OSSL_PARAM params[3]={OSSL_PARAM_END,OSSL_PARAM_END,OSSL_PARAM_END};
    params[0]=elen ? OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,entropy,elen)
      : OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,&det);
    if(clen) params[1]=OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,ctx,clen);
    EVP_SIGNATURE *impl=EVP_SIGNATURE_fetch(NULL,EVP_PKEY_get0_type_name(key),NULL);
    EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_from_pkey(NULL,key,NULL);
    unsigned char *sig=OPENSSL_malloc(len);
    size_t slen=len;
    int ok=impl && c && sig && EVP_PKEY_sign_message_init(c,impl,params)==1 &&
        EVP_PKEY_sign(c,sig,&slen,msg,n)==1 && slen==len && CRYPTO_memcmp(sig,expected,len)==0;
    OPENSSL_free(sig);
    EVP_PKEY_CTX_free(c);
    EVP_SIGNATURE_free(impl);
    return ok;
}
*/
import "C"
import "unsafe"

func checkKeygen(a string, seed, pub, priv []byte) bool {
	name := C.CString(a)
	defer C.free(unsafe.Pointer(name))
	return C.check_keygen(name, ptr(seed), C.size_t(len(seed)), ptr(pub), C.size_t(len(pub)), ptr(priv), C.size_t(len(priv))) == 1
}
func checkSign(a string, sk, msg, ctx, rnd, sig []byte) bool {
	k := load(a, sk, true)
	if k == nil {
		return false
	}
	defer C.EVP_PKEY_free(k)
	return C.check_siggen(k, ptr(msg), C.size_t(len(msg)), ptr(ctx), C.size_t(len(ctx)), ptr(rnd), C.size_t(len(rnd)), ptr(sig), C.size_t(len(sig))) == 1
}
