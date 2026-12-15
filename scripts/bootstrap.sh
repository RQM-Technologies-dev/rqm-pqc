#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools
cd .tools
umask 077
case "$(uname -s)-$(uname -m)" in
 Darwin-x86_64) target=darwin-amd64; sha=830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597 ;;
 Darwin-arm64) target=darwin-arm64; sha=fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 ;;
 Linux-x86_64) target=linux-amd64; sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
 Linux-aarch64) target=linux-arm64; sha=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
 *) echo 'Unsupported platform' >&2; exit 1 ;;
esac
get() {
 local file=${1##*/}
 if [[ ! -f $file ]]; then
   curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' "$1" -o "$file.part"
   mv "$file.part" "$file"
 fi
 echo "$2  $file" | shasum -a 256 -c -
}
get https://go.dev/dl/go1.27.5.$target.tar.gz "$sha"
if [[ ! -x go/bin/go ]]; then tar xzf "go1.27.5.$target.tar.gz"; fi
GOTOOLCHAIN=local go/bin/go version | grep 'go1\.27\.5 '
get https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
if [[ ! -x ssl/bin/openssl ]]; then
 # Build outside project paths with spaces. Keep checkout paths out of libcrypto.
 build=$(mktemp -d /tmp/rqm-pqc-ssl.XXXXXXXX)
 trap 'rm -rf -- "$build"' EXIT
 tar xzf openssl-3.5.10.tar.gz -C "$build"
 prefix=/opt/rqm-pqc/openssl-3.5.10
 (cd "$build/openssl-3.5.10"
 ./Configure no-shared no-tests --prefix="$prefix" --openssldir="$prefix/etc" --libdir=lib
 make -j"${JOBS:-8}" build_sw
 make install_sw DESTDIR="$build/root") >build.log 2>&1 || { tail -40 build.log; exit 1; }
 mv "$build/root$prefix" ssl
fi
ssl/bin/openssl version | grep '^OpenSSL 3\.5\.10 '
