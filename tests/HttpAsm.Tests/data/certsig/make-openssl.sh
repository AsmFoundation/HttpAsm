#!/usr/bin/env bash
# =============================================================================
# make-openssl.sh - certificates OpenSSL signs under every algorithm httpasm_signature_verify
# verifies, for CertificateVerifyTests and the rivals benchmark (M3 step 6a): run once, its output
# committed beside it (nothing runs OpenSSL at test time). Each a self-signed certificate (its
# signature made by the key it carries), OpenSSL 3.0.13's (the system's, WSL/Ubuntu 24.04):
#
#   p256-sha256, p384-sha384, p521-sha512   ECDSA, each curve with its own hash
#   p256-sha512, p384-sha256               ECDSA with another hash than the curve's (X.509 allows it)
#   rsa2048-sha256, rsa3072-sha384, rsa4096-sha512   RSASSA-PKCS1-v1_5
#   rsa2048-pss-sha256, rsa2048-pss-sha512 RSASSA-PSS under an rsaEncryption key, salt the digest's
#   rsa2048-pss-salt0                      RSASSA-PSS of an empty salt (rsa_pss_saltlen:0)
#   rsapss-sha256                          an id-RSASSA-PSS key (parameters: SHA-256, salt 32) signing
#                                          with exactly its parameters (RFC 9846 4.3.3)
#   ed25519, ed448                         pure EdDSA (RFC 8410)
#   rsa2048-sha1                           sha1WithRSAEncryption (refused: -4)
#
# The private keys are not kept. Usage: bash make-openssl.sh   (in WSL; writes into its own folder)
# =============================================================================
set -eu
cd "$(dirname "$0")"
o=openssl
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# self NAME KEY-ARGS SIGN-ARGS: a self-signed certificate NAME.crt of a fresh key
self() {
  local name="$1" keyargs="$2" signargs="$3"
  # (word splitting of the two argument strings is intended: each holds several options)
  # shellcheck disable=SC2086
  $o genpkey $keyargs -out "$tmp/$name.key"
  # shellcheck disable=SC2086
  $o req -x509 -new -key "$tmp/$name.key" -subj "/CN=$name.certsig.example" -days 36500 $signargs -out "$name.crt"
}

self p256-sha256 "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "-sha256"
self p384-sha384 "-algorithm EC -pkeyopt ec_paramgen_curve:P-384" "-sha384"
self p521-sha512 "-algorithm EC -pkeyopt ec_paramgen_curve:P-521" "-sha512"
self p256-sha512 "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "-sha512"
self p384-sha256 "-algorithm EC -pkeyopt ec_paramgen_curve:P-384" "-sha256"
self rsa2048-sha256 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-sha256"
self rsa3072-sha384 "-algorithm RSA -pkeyopt rsa_keygen_bits:3072" "-sha384"
self rsa4096-sha512 "-algorithm RSA -pkeyopt rsa_keygen_bits:4096" "-sha512"
self rsa2048-pss-sha256 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest"
self rsa2048-pss-sha512 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-sha512 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest"
self rsa2048-pss-salt0 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:0"
self rsapss-sha256 "-algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32" "-sha256"
self ed25519 "-algorithm ED25519" ""
self ed448 "-algorithm ED448" ""
self rsa2048-sha1 "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "-sha1"
ls -1 ./*.crt | wc -l
