#!/bin/bash
# Replace c/mbedtls with a release of Mbed TLS: scripts/vendor.sh 4.1.2 <sha256 from the release notes>
#
# Sources and headers are copied as released, never edited. What is switched on is
# c/config, which the include path finds before the release's own defaults.
set -euo pipefail

version=${1:?version}
sha=${2:?sha256 of mbedtls-$version.tar.bz2}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL -o "$tmp/m.tar.bz2" "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$version/mbedtls-$version.tar.bz2"
echo "$sha  $tmp/m.tar.bz2" | shasum -a 256 -c -
mkdir "$tmp/x"
tar xjf "$tmp/m.tar.bz2" -C "$tmp/x" --strip-components 1

src="$tmp/x"
crypto="$src/tf-psa-crypto"
out="$tmp/out"
mkdir -p "$out"/{include,tls,core,builtin,extras,platform,utilities}

cp -R "$src/include/mbedtls" "$out/include/"
cp -R "$crypto/include/psa" "$crypto/include/tf-psa-crypto" "$out/include/"
cp -R "$crypto/include/mbedtls/." "$out/include/mbedtls/"
cp -R "$crypto/drivers/builtin/include/mbedtls/." "$out/include/mbedtls/"
rm "$out/include/mbedtls/mbedtls_config.h" "$out/include/psa/crypto_config.h"

cp "$src"/library/*.{c,h} "$out/tls/"
cp "$crypto"/core/*.{c,h} "$crypto"/dispatch/*.h "$out/core/"
cp "$crypto"/drivers/builtin/src/*.{c,h} "$out/builtin/"
cp "$crypto"/extras/*.{c,h} "$out/extras/"
cp "$crypto"/platform/*.{c,h} "$out/platform/"
cp "$crypto"/utilities/*.{c,h} "$out/utilities/"

# what c/config never switches on: parts for DTLS, sockets, writing certificates and old ciphers
rm "$out"/tls/{net_sockets,timing,pkcs7,ssl_cookie,ssl_cache,ssl_ticket,mps_reader,mps_trace,debug,version_features,x509_create,x509_crl,x509_csr,x509write,x509write_crt,x509write_csr}.c
rm "$out"/builtin/{aria,camellia,cmac,ecjpake,md5,ripemd160,sha3,psa_crypto_ffdh,psa_crypto_pake,psa_crypto_xof}.c
rm "$out"/extras/{lmots,lms,nist_kw}.c
rm "$out"/core/{psa_its_file,psa_crypto_storage}.c
rm "$out"/platform/memory_buffer_alloc.c

cp "$src/LICENSE" "$out/LICENSE"
printf 'Mbed TLS %s, https://github.com/Mbed-TLS/mbedtls\nsha256 of mbedtls-%s.tar.bz2: %s\nVendored by scripts/vendor.sh, unmodified. Used under Apache-2.0.\n' "$version" "$version" "$sha" > "$out/VERSION"

rm -rf "$root/c/mbedtls"
mv "$out" "$root/c/mbedtls"
echo "vendored $version: $(find "$root/c/mbedtls" -name '*.c' | wc -l) sources"
