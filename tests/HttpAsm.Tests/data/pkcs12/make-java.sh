#!/usr/bin/env bash
# =============================================================================
# make-java.sh - the PKCS #12 keystores Java's keytool writes, for Pkcs12Tests (M3 step 5): run
# once, its output committed beside it. Each holds a P-256 key and its self-signed certificate
# (written beside it as .crt), password "P12 pass":
#
#   java21.p12          JDK 21's defaults: PBES2 (AES-256-CBC, HMAC-SHA256's PBKDF2) for the key and
#                       the certificates, a SHA-256 MAC, 10,000 iterations (JDK-8153005)
#   java21-legacy.p12   JDK 21 under -Dkeystore.pkcs12.legacy: the defaults before JDK 18 and 8u301
#                       - PBEWithSHA1AndDESede key, PBEWithSHA1AndRC2_40 certificates, a SHA-1 MAC
#   java8.p12           Java 8's keytool (8u461: the stronger defaults backported)
#
# Usage (Git Bash on Windows, or any shell with these keytools): bash make-java.sh
# =============================================================================
set -eu
cd "$(dirname "$0")"
jdk21="${JDK21:-/c/Program Files/Eclipse Adoptium/jdk-21.0.9.10-hotspot/bin/keytool.exe}"
java8="${JAVA8:-/c/Program Files/Java/jre1.8.0_461/bin/keytool.exe}"

# make KEYTOOL OUT NAME [KEYTOOL OPTIONS...] - one keystore: a P-256 key and its self-signed
# certificate (CN=NAME) generated into OUT (replaced if it exists), and the certificate exported
# beside it as OUT's name with .crt for the tests' expectation. The options (such as
# -J-Dkeystore.pkcs12.legacy) go to both keytool runs. Exits the script (set -e) when keytool fails.
make() {
  local keytool="$1" out="$2" name="$3"; shift 3
  rm -f "$out"
  "$keytool" "$@" -genkeypair -alias leaf -keyalg EC -groupname secp256r1 -dname "CN=$name" -validity 36500 \
    -storetype PKCS12 -keystore "$out" -storepass "P12 pass" -keypass "P12 pass"
  "$keytool" "$@" -exportcert -rfc -alias leaf -keystore "$out" -storepass "P12 pass" -file "${out%.p12}.crt"
}
make "$jdk21" java21.p12 java21.p12.example
make "$jdk21" java21-legacy.p12 java21-legacy.p12.example -J-Dkeystore.pkcs12.legacy
make "$java8" java8.p12 java8.p12.example
echo "make-java.sh: 3 keystores"
