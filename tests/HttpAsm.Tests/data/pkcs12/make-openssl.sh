#!/usr/bin/env bash
# =============================================================================
# make-openssl.sh - the PKCS #12 and encrypted PKCS #8 files OpenSSL writes, for Pkcs12Tests (M3
# step 5): run once, its output committed beside it (the tests read the files; nothing runs
# OpenSSL at test time). Every era's defaults and every option that changes the file's shape:
#
#   OpenSSL 3.0.13 (the system's, WSL/Ubuntu 24.04): its default (PBES2 AES-256-CBC with
#   HMAC-SHA256's PBKDF2, MAC SHA-256, 2,048 iterations), -legacy (1.1's default: 3DES key, RC2-40
#   certificates, MAC SHA-1), two-key 3DES with RC2-128, -descert, PBES2 with AES-128/192, 3DES,
#   DES and RC2, MACs over SHA-1, SHA-384 and SHA-512, unencrypted bags, no MAC, one iteration
#   (-noiter -nomaciter), an empty password, certificates alone (-nokeys), an RSA key;
#   OpenSSL 3.5.9 (the benchmarks' pinned build, benchmarks/openssl.sh): RFC 9879's PBMAC1 over
#   SHA-256 and SHA-512;
#   encrypted keys (`pkcs8 -topk8`): PBES2 with AES-256 under HMAC-SHA512, 3DES, AES-128 in DER,
#   PKCS #12's PBE-SHA1-3DES, PBES1's SHA1-RC2-64 and SHA1-DES, the unsupported PBE-MD5-DES and
#   scrypt.
#
# The PKI: a P-256 root, an intermediate under it, a P-256 leaf and an RSA-2048 leaf under that.
# Passwords: "P12 pass" for every PKCS #12 file (but the empty one), "K8 pass" for the keys.
# Usage: bash make-openssl.sh   (in WSL; writes into its own folder)
# =============================================================================
set -eu
cd "$(dirname "$0")"
o30=openssl
o35="$HOME/.cache/httpasm/openssl-3.5.9/prefix/bin/openssl"
[ -x "$o35" ] || { echo "make-openssl.sh: build benchmarks/openssl.sh's 3.5.9 first" >&2; exit 1; }
pass="pass:P12 pass"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# ---- the PKI
$o30 genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
$o30 req -x509 -new -key ca.key -subj "/CN=P12 Test Root" -days 36500 -out ca.crt \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
$o30 genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out int.key
$o30 req -new -key int.key -subj "/CN=P12 Test Intermediate" -out "$tmp/int.csr"
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$tmp/ca.ext"
$o30 x509 -req -in "$tmp/int.csr" -CA ca.crt -CAkey ca.key -set_serial 2 -days 36500 -extfile "$tmp/ca.ext" -out int.crt
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:p12.example\n' > "$tmp/leaf.ext"
$o30 genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.key
$o30 req -new -key leaf.key -subj "/CN=p12.example" -out "$tmp/leaf.csr"
$o30 x509 -req -in "$tmp/leaf.csr" -CA int.crt -CAkey int.key -set_serial 3 -days 36500 -extfile "$tmp/leaf.ext" -out leaf.crt
$o30 genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out leaf-rsa.key
$o30 req -new -key leaf-rsa.key -subj "/CN=rsa.p12.example" -out "$tmp/rsa.csr"
$o30 x509 -req -in "$tmp/rsa.csr" -CA int.crt -CAkey int.key -set_serial 4 -days 36500 -extfile "$tmp/leaf.ext" -out leaf-rsa.crt
cat int.crt ca.crt > chain.pem

# ---- PKCS #12 under 3.0.13
p12() { local out="$1"; shift; $o30 pkcs12 -export "$@" -out "$out"; }
p12 ossl30-default.p12 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-legacy.p12 -legacy -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-2des-rc2-128.p12 -legacy -keypbe PBE-SHA1-2DES -certpbe PBE-SHA1-RC2-128 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-descert.p12 -legacy -descert -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-aes128-aes192.p12 -keypbe aes-128-cbc -certpbe aes-192-cbc -macalg sha1 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-pbes2-des3.p12 -keypbe des-ede3-cbc -certpbe des-ede3-cbc -macalg sha384 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-pbes2-des-rc2.p12 -legacy -keypbe des-cbc -certpbe rc2-cbc -macalg sha512 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-unencrypted.p12 -keypbe NONE -certpbe NONE -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-nomac.p12 -nomac -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-noiter.p12 -noiter -nomaciter -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass"
p12 ossl30-empty-password.p12 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout pass:
p12 ossl30-certificates-only.p12 -nokeys -in chain.pem -passout "$pass"
p12 ossl30-rsa.p12 -inkey leaf-rsa.key -in leaf-rsa.crt -certfile chain.pem -passout "$pass"

# ---- PKCS #12 under 3.5.9: RFC 9879's PBMAC1
$o35 pkcs12 -export -pbmac1_pbkdf2 -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass" -out ossl35-pbmac1-sha256.p12
$o35 pkcs12 -export -pbmac1_pbkdf2 -pbmac1_pbkdf2_md sha512 -macalg sha512 -inkey leaf.key -in leaf.crt -certfile chain.pem \
  -passout "$pass" -out ossl35-pbmac1-sha512.p12
$o35 pkcs12 -export -inkey leaf.key -in leaf.crt -certfile chain.pem -passout "$pass" -out ossl35-default.p12

# ---- encrypted PKCS #8 keys
k8() { local out="$1"; shift; $o30 pkcs8 -topk8 -in leaf.key -passout "pass:K8 pass" "$@" -out "$out"; }
k8 k8-aes256-sha512.pem -v2 aes-256-cbc -v2prf hmacWithSHA512
k8 k8-des3.pem -v2 des3
k8 k8-aes128.der -v2 aes-128-cbc -outform DER
k8 k8-p12-3des.pem -v1 PBE-SHA1-3DES
k8 k8-pbes1-sha1-rc2.pem -v1 PBE-SHA1-RC2-64 -provider legacy -provider default
k8 k8-pbes1-sha1-des.pem -v1 PBE-SHA1-DES -provider legacy -provider default
k8 k8-pbes1-md5-des.pem -v1 PBE-MD5-DES -provider legacy -provider default
k8 k8-scrypt.pem -scrypt
# the plain keys are not kept: the tests judge every key by its certificate's public key, and a
# repository holds no unencrypted private key (the files above hold them encrypted, but for
# ossl30-unencrypted.p12, whose point is its plain keyBag)
rm -f ca.key int.key leaf.key leaf-rsa.key
echo "make-openssl.sh: $(ls *.p12 k8-* | wc -l) files"
