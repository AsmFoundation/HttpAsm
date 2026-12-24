#!/usr/bin/env bash
# =============================================================================
# tools.sh - fetches the external test tools, each pinned by version and SHA-256, into
# tests/.tools/ (not in git), and prints the directory.
#
#   h2spec 2.6.0 (linux amd64): HTTP/2 conformance, 146 cases. Http2Tests.PassesH2spec runs it
#   when HTTPASM_H2SPEC names the binary; tests/run-linux.sh and CI set that.
#   h3spec 0.1.15 (2026-11-06, linux x86_64; BSD-3-Clause): Kazu Yamamoto's conformance tester
#   for QUIC and HTTP/3, its own QUIC stack sending what a server must refuse, 86 cases (M4 step
#   12b). H3ServerTests.PassesH3spec runs it when HTTPASM_H3SPEC names the binary;
#   tests/run-linux.sh and CI set that. One static binary: the release asset itself is pinned.
#   Intel SDE 10.13.1 (2026-07-28, linux): Intel's Software Development Emulator, which runs a
#   program as a CPU with newer instructions would (AVX-512 among them). tests/run-linux.sh
#   runs the suite's v4 tier under it on a CPU without AVX-512, so the AVX-512 versions are
#   proven even where they cannot run natively. Free for any use under the Intel Simplified
#   Software License; the SHA-256 below is the one Intel publishes on its download page. The
#   archive holds symbolic links, so it is unpacked only on Linux: here when this script runs
#   on Linux (into .tools/sde/), and by run-linux.sh inside WSL otherwise.
#   nghttp2, llhttp and picohttpparser sources: the differential fuzzers' references (below).
#
# A download whose hash differs is deleted and the script fails: a changed release must be
# reviewed and pinned again here, never trusted silently. Already-fetched tools are re-checked
# and not downloaded again.
#
# Usage: tests/tools.sh            (prints the tools directory)
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tools="$here/.tools"
mkdir -p "$tools"

# fetch NAME URL SHA256: downloads URL to tools/NAME unless a file with that hash is there.
# A download is tried up to six times, 3 s apart, on any error - a refused or timed-out connection, a TLS handshake
# that timed out (curl's 28: CI's runners met one on 2026-12-18, three jobs failing before a test ran), a reset: a
# network's hiccup is not the code's failure. The pinned hash still decides what is kept: a retry that brings other
# octets fails below.
fetch() {
  local name="$1" url="$2" sum="$3" file="$tools/$1"
  if [ -f "$file" ] && [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$sum" ]; then
    return 0
  fi
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 30 -o "$file.part" "$url"
  if [ "$(sha256sum "$file.part" | cut -d' ' -f1)" != "$sum" ]; then
    rm -f "$file.part"
    echo "tools.sh: $name from $url does not have the pinned SHA-256 $sum" >&2
    exit 1
  fi
  mv "$file.part" "$file"
}

fetch h2spec_linux_amd64.tar.gz \
  https://github.com/summerwind/h2spec/releases/download/v2.6.0/h2spec_linux_amd64.tar.gz \
  157ee0de702e01ad40e752dbf074b366027e550c8e7504f9450da2809e279318
if [ ! -x "$tools/h2spec" ] || [ "$tools/h2spec_linux_amd64.tar.gz" -nt "$tools/h2spec" ]; then
  tar -xzf "$tools/h2spec_linux_amd64.tar.gz" -C "$tools" h2spec
  chmod +x "$tools/h2spec"
  touch "$tools/h2spec"
fi

# (The binary is the download: fetch re-checks its hash on every run, and the execute bit is
# set every time - a checkout on a file system that keeps none, or a copy, loses it.)
fetch h3spec \
  https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.15/h3spec-linux-x86_64 \
  c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830
chmod +x "$tools/h3spec"

sde_archive=sde-external-10.13.1-2026-07-28-lin.tar.xz
fetch "$sde_archive" \
  "https://downloadmirror.intel.com/924984/$sde_archive" \
  94e97d623fec54385686e1e7ba65ebc9941748c05ee451423948334892bf2b50
if [ "$(uname -s)" = "Linux" ] && { [ ! -x "$tools/sde/sde64" ] || [ "$tools/$sde_archive" -nt "$tools/sde/sde64" ]; }; then
  rm -rf "${tools:?}/sde"
  mkdir -p "$tools/sde"
  tar -xJf "$tools/$sde_archive" -C "$tools/sde" --strip-components=1
  touch "$tools/sde/sde64"
fi

# The reference implementations the differential fuzzers compare against (tests/fuzz/, docs/
# DESIGN.md phase H step 2): sources only, compiled into the fuzzers by tests/fuzz/run.sh, never
# into HttpAsm. Each is pinned like the tools above, so a difference found today reproduces
# against the same code later.
#   nghttp2 1.71.0 (2026-11-02), the release tarball: its HPACK inflater (lib/nghttp2_hd*.c).
#   llhttp 9.4.4 (2026-11-13), Node.js's HTTP/1.1 parser: the release branch's generated C,
#   file by file at the tag's commit 8164852 (raw files are byte-stable; generated archives
#   are not promised to be).
#   picohttpparser at dd573d8 (2026-10-27), h2o's HTTP/1.1 parser: its two files.
#   mlkem-native 2.1.0 (2026-11-26), pq-code-package's ML-KEM (C with an AVX2 backend whose kernels
#   are formally verified), the benchmark's ML-KEM rival: bench.sh builds its multilevel native
#   example with -O3 -march=native. The tag's source archive (the release has no assets).
#   The certificate compression codecs' references (M2 step 4g; tests/fuzz/zlib.c, brotli.c,
#   zstd.c): zlib 1.3.1 (2024-01-22), the release tarball (the hash zlib.net publishes); Brotli
#   1.1.0 (2023-08-31), the tag's source archive (the release has no source asset); zstd 1.5.7
#   (2025-02-19), the release tarball (the hash its .sha256 asset publishes).
fetch zlib-1.3.1.tar.gz \
  https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz \
  9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
fetch brotli-1.1.0.tar.gz \
  https://github.com/google/brotli/archive/refs/tags/v1.1.0.tar.gz \
  e720a6ca29428b803f4ad165371771f5398faba397edf6778837a18599ea13ff
fetch zstd-1.5.7.tar.gz \
  https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz \
  eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3
#   OpenSSL 3.5.9 (2026-09-29, the LTS line): the interop peer of RFC 8879's certificate
#   compression (4g) - the WSL image's and CI's OpenSSL (3.0) has none - built by
#   tests/interop/openssl/build.sh with the three codecs above linked in. The release tarball (the
#   hash its .sha256 asset publishes).
fetch openssl-3.5.9.tar.gz \
  https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz \
  603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
fetch mlkem-native-2.1.0.tar.gz \
  https://github.com/pq-code-package/mlkem-native/archive/refs/tags/v2.1.0.tar.gz \
  ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598
fetch nghttp2-1.71.0.tar.xz \
  https://github.com/nghttp2/nghttp2/releases/download/v1.71.0/nghttp2-1.71.0.tar.xz \
  c0f55121d88650e4b9227aec28cebaf664d2417ca60fe70be0f8d38829f52116
#   nghttp3 1.19.0 (2026-11-02), the release tarball (the hash its checksums.txt asset publishes):
#   its QPACK (lib/nghttp3_qpack*.c and what they need), tests/fuzz/qpack_nghttp3.c's reference
#   (M4 step 7a) - curl's and ngtcp2's HTTP/3.
fetch nghttp3-1.19.0.tar.xz \
  https://github.com/ngtcp2/nghttp3/releases/download/v1.19.0/nghttp3-1.19.0.tar.xz \
  228e17f5cc3d4de7bfced9912bd09de30e7f45741cc47503cf88d3fa9209e155
#   ngtcp2 1.26.0 (2026-11-02), the release tarball (the hash its checksums.txt asset publishes), and
#   curl 8.23.0 (2026-10-14; its release tarball, whose detached signature verified on 2026-12-11
#   against Daniel Stenberg's release key 27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2 - curl
#   publishes no checksum file - and the hash taken then): curl over HTTP/3 (M4 step 12d), built by
#   tests/interop/curl/build.sh with nghttp3 above and ngtcp2's crypto on OpenSSL 3.5.9's QUIC
#   interface - the HTTP/3 curl most people run (ngtcp2 is curl's HTTP/3 backend that is not
#   experimental); neither the WSL image's curl nor CI's speaks HTTP/3. (curl 8.24.0, 2026-12-09, was
#   two days old when this was pinned: too new to trust.)
fetch ngtcp2-1.26.0.tar.xz \
  https://github.com/ngtcp2/ngtcp2/releases/download/v1.26.0/ngtcp2-1.26.0.tar.xz \
  7804aa0fa1c39942ba322a90805824c37231f7675b08d0c3cc4332858a7b085e
fetch curl-8.23.0.tar.xz \
  https://github.com/curl/curl/releases/download/curl-8_23_0/curl-8.23.0.tar.xz \
  8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5
#   QPACK's interop corpus (github.com/qpackers/qifs, MIT) at commit da52cd9 (2021-01-27, its last): the QIFs and
#   the files six encoders wrote from them, which QpackInteropTests decodes (M4 step 7a). Its 1,140 files are too many
#   to fetch one by one, so the commit's archive is pinned instead: GitHub builds it on demand and does not promise its
#   octets, so if they ever change this fetch fails rather than test anything else - re-pin then.
fetch qifs-da52cd9.tar.gz \
  https://codeload.github.com/qpackers/qifs/tar.gz/da52cd936b3e34dac7ac12aa8066fc57676af106 \
  2c0c04bab6ff5b8c93a6a7ce1a4fdda5f6ef158b2e1ad112e7dbca26125f3f47
#   The cookie tests of RFC 6265's author (github.com/abarth/http-state) at commit 155e45c (2017-08-09), M5's
#   client, C5: 222 cases of Set-Cookie fields and the Cookie field that must come back (CookieStoreTests), and 70 dates
#   (CookieGrammarTests). The commit's archive, pinned as qifs' is.
fetch http-state-155e45c.tar.gz \
  https://codeload.github.com/abarth/http-state/tar.gz/155e45c6168e6de2eb727193010fd12e3c789185 \
  bc49667dae194ab65741587fd0613f914f02c03ac1fe9ab33c4dbde3a52a08c7
#   uriparser 1.0.3 (2026-10-30), RFC 3986 in C (BSD-3-Clause; the hash GitHub gives its release's asset): tests/fuzz/redirect.c's
#   reference for a Location resolved against its request (M5's client, C5).
fetch uriparser-1.0.3.tar.gz \
  https://github.com/uriparser/uriparser/releases/download/uriparser-1.0.3/uriparser-1.0.3.tar.gz \
  b5014a630e61e085787f760c83675a35ef8e719972b05e8f61ff2f48692b15dc
#   The browsers' cases for reading a URL (web-platform-tests, BSD-3-Clause) at commit db49fbe (2026-12-09): RedirectTests asks each
#   as a Location (M5's client, C5).
mkdir -p "$tools/wpt"
fetch wpt/urltestdata.json \
  https://raw.githubusercontent.com/web-platform-tests/wpt/db49fbe837e09ba20962e232f6cd5c5085e5cde3/url/resources/urltestdata.json \
  3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3
llhttp=https://raw.githubusercontent.com/nodejs/llhttp/816485216511b86459b2e6478190e14c38c14891
mkdir -p "$tools/llhttp-9.4.4" "$tools/picohttpparser-dd573d8"
fetch llhttp-9.4.4/llhttp.h "$llhttp/include/llhttp.h" 52a7011f979b31f761403c1a333bf7fc26dc70f5745d8488eed1609c92097100
fetch llhttp-9.4.4/llhttp.c "$llhttp/src/llhttp.c" f3ef756529b7444630717fa5540d4a1c9a1256874bda823c49c5a99c37f89429
fetch llhttp-9.4.4/api.c "$llhttp/src/api.c" 0f8590206fe2f264db2825401b5fb856b979ee1363dc88b06f36dc9577afb941
fetch llhttp-9.4.4/http.c "$llhttp/src/http.c" a1f2b23168f8e9b5bfa464c89027d3ca259fc649ae3d7e72bfff997d1aeb5d72
pico=https://raw.githubusercontent.com/h2o/picohttpparser/dd573d8fa9264c646a400e96ce9f07dea6f156e4
fetch picohttpparser-dd573d8/picohttpparser.c "$pico/picohttpparser.c" 8aacb701e60a3a5c600f51845d9554463773eafed88f9c4f47472ed5dac6a942
fetch picohttpparser-dd573d8/picohttpparser.h "$pico/picohttpparser.h" 1fc9074dd12418b2b91e55ef3a8279bccf8d3577b790dea6f2f908ab2a157f1c

# The official test vectors of M2's crypto (docs/DESIGN.md M2 step 1), pinned like the rest.
#   NIST CAVP (the Cryptographic Algorithm Validation Program's response files), each archive
#   unpacked into cavp/: shabytetestvectors.zip has SHA-1 and SHA-2's ShortMsg, LongMsg and
#   Monte files (byte-oriented messages, the ones a TLS library meets). Sha256Tests reads
#   SHA256*.rsp.
mkdir -p "$tools/cavp"
fetch cavp/shabytetestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip \
  929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8
if [ ! -f "$tools/cavp/shabytetestvectors/SHA256Monte.rsp" ] || [ "$tools/cavp/shabytetestvectors.zip" -nt "$tools/cavp/shabytetestvectors/SHA256Monte.rsp" ]; then
  unzip -q -o "$tools/cavp/shabytetestvectors.zip" -d "$tools/cavp"
  touch "$tools/cavp/shabytetestvectors/SHA256Monte.rsp"
fi
#   hmactestvectors.zip: HMAC.rsp, every hash's MACs with keys shorter and longer than a block
#   and truncated tags; HmacTests reads its [L=32] (SHA-256) section.
fetch cavp/hmactestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/hmactestvectors.zip \
  418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd
if [ ! -f "$tools/cavp/hmac/HMAC.rsp" ] || [ "$tools/cavp/hmactestvectors.zip" -nt "$tools/cavp/hmac/HMAC.rsp" ]; then
  unzip -q -o "$tools/cavp/hmactestvectors.zip" -d "$tools/cavp/hmac"
  touch "$tools/cavp/hmac/HMAC.rsp"
fi
#   KAT_AES.zip: AESAVS's known-answer files for every mode; AesTests reads the ECB ones of
#   AES-128 and AES-256 (GFSbox, KeySbox, VarKey, VarTxt): the block cipher alone.
fetch cavp/KAT_AES.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip \
  a203b16c9246b2ebae31dee5de21a606be80cf78ceabaca37150236fa098eb60
if [ ! -f "$tools/cavp/aes/ECBVarTxt256.rsp" ] || [ "$tools/cavp/KAT_AES.zip" -nt "$tools/cavp/aes/ECBVarTxt256.rsp" ]; then
  unzip -q -o "$tools/cavp/KAT_AES.zip" -d "$tools/cavp/aes"
  touch "$tools/cavp/aes/ECBVarTxt256.rsp"
fi
#   gcmtestvectors.zip: GCM's encrypt (external IV) and decrypt files for 128-, 192- and 256-bit
#   keys; AesGcmTests reads the 96-bit-IV records of the 128 and 256 ones (every tag length).
fetch cavp/gcmtestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip \
  f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023
if [ ! -f "$tools/cavp/gcm/gcmDecrypt256.rsp" ] || [ "$tools/cavp/gcmtestvectors.zip" -nt "$tools/cavp/gcm/gcmDecrypt256.rsp" ]; then
  unzip -q -o "$tools/cavp/gcmtestvectors.zip" -d "$tools/cavp/gcm"
  touch "$tools/cavp/gcm/gcmDecrypt256.rsp"
fi
#   ecccdhtestvectors.zip: the KAS ECC CDH primitive (SP 800-56A's shared-secret computation)
#   for every curve; P256Tests reads its [P-256] records (a key pair and a peer's point each).
fetch cavp/ecccdhtestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip \
  5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39
if [ ! -f "$tools/cavp/ecccdh/KAS_ECC_CDH_PrimitiveTest.txt" ] || [ "$tools/cavp/ecccdhtestvectors.zip" -nt "$tools/cavp/ecccdh/KAS_ECC_CDH_PrimitiveTest.txt" ]; then
  unzip -q -o "$tools/cavp/ecccdhtestvectors.zip" -d "$tools/cavp/ecccdh"
  touch "$tools/cavp/ecccdh/KAS_ECC_CDH_PrimitiveTest.txt"
fi
#   186-4ecdsatestvectors.zip: FIPS 186-4's ECDSA files (KeyPair, PKV, SigGen with each k,
#   SigVer), unpacked flat into cavp/ecdsa/; P256Tests reads every P-256 record.
fetch cavp/186-4ecdsatestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip \
  fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752
if [ ! -f "$tools/cavp/ecdsa/SigVer.rsp" ] || [ "$tools/cavp/186-4ecdsatestvectors.zip" -nt "$tools/cavp/ecdsa/SigVer.rsp" ]; then
  unzip -q -o -j "$tools/cavp/186-4ecdsatestvectors.zip" -d "$tools/cavp/ecdsa"
  touch "$tools/cavp/ecdsa/SigVer.rsp"
fi
#   sha-3bytetestvectors.zip and shakebytetestvectors.zip: FIPS 202's byte-oriented files (SHA3VS),
#   unpacked flat into cavp/sha3/ and cavp/shake/; Sha3Tests reads SHA3-224 to SHA3-512's
#   ShortMsg, LongMsg and Monte, and SHAKE128 and SHAKE256's ShortMsg, LongMsg, VariableOut and
#   Monte.
fetch cavp/sha-3bytetestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip \
  cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c
if [ ! -f "$tools/cavp/sha3/SHA3_512Monte.rsp" ] || [ "$tools/cavp/sha-3bytetestvectors.zip" -nt "$tools/cavp/sha3/SHA3_512Monte.rsp" ]; then
  unzip -q -o -j "$tools/cavp/sha-3bytetestvectors.zip" -d "$tools/cavp/sha3"
  touch "$tools/cavp/sha3/SHA3_512Monte.rsp"
fi
fetch cavp/shakebytetestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip \
  debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7
if [ ! -f "$tools/cavp/shake/SHAKE256Monte.rsp" ] || [ "$tools/cavp/shakebytetestvectors.zip" -nt "$tools/cavp/shake/SHAKE256Monte.rsp" ]; then
  unzip -q -o -j "$tools/cavp/shakebytetestvectors.zip" -d "$tools/cavp/shake"
  touch "$tools/cavp/shake/SHAKE256Monte.rsp"
fi
#   186-3rsatestvectors.zip: FIPS 186-3's RSA files, unpacked flat into cavp/rsa/; RsaTests reads
#   the PKCS#1 v1.5 and PSS ones: SigVer15 and SigVerPSS (valid and invalid signatures, 1024 to
#   3072 bits, SHA-1 to SHA-512), SigGen15 and SigGenPSS (signatures to verify, 2048 and 3072).
fetch cavp/186-3rsatestvectors.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip \
  8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c
if [ ! -f "$tools/cavp/rsa/SigVerPSS_186-3.rsp" ] || [ "$tools/cavp/186-3rsatestvectors.zip" -nt "$tools/cavp/rsa/SigVerPSS_186-3.rsp" ]; then
  unzip -q -o -j "$tools/cavp/186-3rsatestvectors.zip" -d "$tools/cavp/rsa"
  touch "$tools/cavp/rsa/SigVerPSS_186-3.rsp"
fi
#   M3 step 2: tls.zip, SP 800-135's TLS key derivation (CAVS 12.0): tls.rsp's TLS 1.2 master
#   secrets and key blocks under SHA-256, SHA-384 and SHA-512 (TLS 1.0/1.1's too, which the
#   library does not have); Tls12PrfTests reads the SHA-256 and SHA-384 sections.
fetch cavp/tls.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/800-135testvectors/tls.zip \
  5944b3affa6bfccd1fc4b2876ab273526910447aa754effae0db9fe7c8412793
if [ ! -f "$tools/cavp/tls/tls.rsp" ] || [ "$tools/cavp/tls.zip" -nt "$tools/cavp/tls/tls.rsp" ]; then
  unzip -q -o "$tools/cavp/tls.zip" -d "$tools/cavp/tls"
  touch "$tools/cavp/tls/tls.rsp"
fi
#   M3 step 9a: NIST's ACVP vectors for TLS 1.2's key derivation with the extended master secret
#   (RFC 7627), usnistgov/ACVP-Server at commit f94e88b (2023-06-09): internalProjection.json's
#   sample groups - SHA2-256, SHA2-384 and SHA2-512, key blocks of 512 and 1,024 bits - each test's
#   pre-master secret, session hash and randoms with the master secret and the key block;
#   Tls12RecordTests reads the SHA2-256 and SHA2-384 groups (the engine's two PRF hashes).
acvp=https://raw.githubusercontent.com/usnistgov/ACVP-Server/f94e88b0e5672f0b0d44bdbbfe683ef1be2d5b42/gen-val/json-files
mkdir -p "$tools/acvp"
fetch acvp/tls12_kdf_rfc7627.json "$acvp/TLS-v1.2-KDF-RFC7627/internalProjection.json"   1e07e391505f5ffd8ae3a2f533f56ba516e5a73ee39f8fcc51b7b408fe88a016
#   TDESAVS's response files (M3 step 2: 3DES decryption for older PKCS #12 files): KAT_TDES.zip's
#   known answers (the CBC ones: inverse and permutation operations, substitution tables, varying
#   key and text), tdesmmt.zip's multi-block messages and tdesmct.zip's Monte Carlo files, under
#   two and three keys; DesTests reads the CBC files.
fetch cavp/KAT_TDES.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/KAT_TDES.zip \
  19d8841f84ae3415350b069a4768bd416c05a0533ee43e905ab099adb8ccb374
fetch cavp/tdesmmt.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/tdesmmt.zip \
  04db93728ebf994330b0ba4555d397f8f03c29fd8547d9d586219fabe00e8c78
fetch cavp/tdesmct.zip \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/des/tdesmct.zip \
  c7d13bd6a2fefed4dbfff802eb178807c4f4d2a71ebdffffc805280c97cc4534
if [ ! -f "$tools/cavp/tdes/TCBCMonte3.rsp" ] || [ "$tools/cavp/tdesmct.zip" -nt "$tools/cavp/tdes/TCBCMonte3.rsp" ] \
   || [ "$tools/cavp/KAT_TDES.zip" -nt "$tools/cavp/tdes/TCBCMonte3.rsp" ] || [ "$tools/cavp/tdesmmt.zip" -nt "$tools/cavp/tdes/TCBCMonte3.rsp" ]; then
  # -j: the three archives keep their files at different depths (KAT_TDES/, tdesmct/, the top);
  # their names do not collide, so one flat folder holds them all
  unzip -q -o -j "$tools/cavp/KAT_TDES.zip" -d "$tools/cavp/tdes"
  unzip -q -o -j "$tools/cavp/tdesmmt.zip" -d "$tools/cavp/tdes"
  unzip -q -o -j "$tools/cavp/tdesmct.zip" -d "$tools/cavp/tdes"
  touch "$tools/cavp/tdes/TCBCMonte3.rsp"
fi
#   Project Wycheproof (C2SP/wycheproof) at commit 65ca494 (2026-11-11), its testvectors_v1 files
#   one by one into wycheproof/: edge cases the official vectors leave out (tags cut short or
#   flipped, empty and long keys, HKDF's length limit), each test marked valid or invalid.
wycheproof=https://raw.githubusercontent.com/C2SP/wycheproof/65ca494727a52944c204441c860b039e6786b99b/testvectors_v1
mkdir -p "$tools/wycheproof"
fetch wycheproof/hmac_sha256_test.json "$wycheproof/hmac_sha256_test.json" 2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f
fetch wycheproof/hkdf_sha256_test.json "$wycheproof/hkdf_sha256_test.json" bb2b462a38b251cb52a2aede706d6d4b62b26864f4e80c95497507ddb07c5f1e
fetch wycheproof/hmac_sha384_test.json "$wycheproof/hmac_sha384_test.json" 28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0
fetch wycheproof/hkdf_sha384_test.json "$wycheproof/hkdf_sha384_test.json" 69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678
fetch wycheproof/hmac_sha512_test.json "$wycheproof/hmac_sha512_test.json" b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207
fetch wycheproof/hkdf_sha512_test.json "$wycheproof/hkdf_sha512_test.json" bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f
#   M3 step 2, the primitives PKCS #12 and TLS 1.2 add: HMAC and HKDF over SHA-1 (HmacSha1Tests);
#   HMAC over SHA-224, SHA-512/224 and SHA-512/256 (RFC 8018 B.1.2's PRFs); AES-CBC with PKCS #5
#   padding at the three key sizes; PBKDF2 under each PRF; PBES2 - PBKDF2 then AES-CBC, PKCS #12's
#   encryption since OpenSSL 3.0 - under each PRF and AES key size.
fetch wycheproof/hmac_sha1_test.json "$wycheproof/hmac_sha1_test.json" b521c6180a862247986392d3cb49b511fc7fe790e75bee236f84e36ca290c7c0
fetch wycheproof/hkdf_sha1_test.json "$wycheproof/hkdf_sha1_test.json" f157dae1e46582db5d13d2e9133e4e3334f3151b2f95eff421f11aa7a548a930
fetch wycheproof/hmac_sha224_test.json "$wycheproof/hmac_sha224_test.json" 9b3a2470fe5bc8aa2d3e55f19772dc1f88fda897863ed4eaa4d8536c244c320b
fetch wycheproof/hmac_sha512_224_test.json "$wycheproof/hmac_sha512_224_test.json" b7d3d3e5b71307a2ef3f667137ca62b03b9f1dc069fc0cd995078d061cc57e78
fetch wycheproof/hmac_sha512_256_test.json "$wycheproof/hmac_sha512_256_test.json" 6b279a036899a0b6f9e4796a353a20a505655f12037d13bbee48bb9ac6d205cb
fetch wycheproof/aes_cbc_pkcs5_test.json "$wycheproof/aes_cbc_pkcs5_test.json" e45234427e10cf91f27324e52afe8c00906f294dbae061535e2ae13dd300a46a
fetch wycheproof/pbkdf2_hmacsha1_test.json "$wycheproof/pbkdf2_hmacsha1_test.json" 5ef5307e119bd118da50ad276426ed3baade2d093e93b643a1d70be0bf0b861a
fetch wycheproof/pbkdf2_hmacsha224_test.json "$wycheproof/pbkdf2_hmacsha224_test.json" e6c835600fe798c5da9ee33cf4f17ca9ceff520d492529b2e190a2c774f2fe9b
fetch wycheproof/pbkdf2_hmacsha256_test.json "$wycheproof/pbkdf2_hmacsha256_test.json" 1bf37af2cefe40c829ee9ecebb3505bb6424be8824bc97aa3e1c2076e860d192
fetch wycheproof/pbkdf2_hmacsha384_test.json "$wycheproof/pbkdf2_hmacsha384_test.json" 892613e78d38f1b81df77f1321a59a9fbf6d5c5d1c702126b9f709d7fd242483
fetch wycheproof/pbkdf2_hmacsha512_test.json "$wycheproof/pbkdf2_hmacsha512_test.json" 6a764a448b7a283478340d58f5dc20455524e8589a935fb0d66fb851e997b1c8
fetch wycheproof/pbes2_hmacsha1_aes_128_test.json "$wycheproof/pbes2_hmacsha1_aes_128_test.json" 245c5b2b95adecd59b464578d4eff9c03bb97e4108f57871e939484779c32a34
fetch wycheproof/pbes2_hmacsha1_aes_192_test.json "$wycheproof/pbes2_hmacsha1_aes_192_test.json" fe4b9bd0e692b978525848ce453b4de793f6d3121c21490f3ab93fd919f9feaf
fetch wycheproof/pbes2_hmacsha1_aes_256_test.json "$wycheproof/pbes2_hmacsha1_aes_256_test.json" d896e50e027768b3e59e8aebb1cc8356135948d0a7a79f3896b044a26bcc39cf
fetch wycheproof/pbes2_hmacsha224_aes_128_test.json "$wycheproof/pbes2_hmacsha224_aes_128_test.json" 17f43032f8f5b7fcff1bc93ce67082f3d292361cd34994c74c4b14db5fd6e647
fetch wycheproof/pbes2_hmacsha224_aes_192_test.json "$wycheproof/pbes2_hmacsha224_aes_192_test.json" b7c1c55749bb86cc0ea4fbf28182e24448cbf905ca52b90129a313466a9ac62e
fetch wycheproof/pbes2_hmacsha224_aes_256_test.json "$wycheproof/pbes2_hmacsha224_aes_256_test.json" 0c2e4e5c39b36cf4fe121acd4c8b57e5a6baa6ce61ef80d4a749b8d19323ec8d
fetch wycheproof/pbes2_hmacsha256_aes_128_test.json "$wycheproof/pbes2_hmacsha256_aes_128_test.json" a8ace4d7194f292a98f21b733ed7b16936cc30aeae6a5c31591b41bcc7f0d22a
fetch wycheproof/pbes2_hmacsha256_aes_192_test.json "$wycheproof/pbes2_hmacsha256_aes_192_test.json" 640dfa854aa7a05de11a30b4e1cf9d854dad79b33857c464d38db979fe41d8f5
fetch wycheproof/pbes2_hmacsha256_aes_256_test.json "$wycheproof/pbes2_hmacsha256_aes_256_test.json" f15f26e2e98a8c17f9ccf14d4cbb1f2db8c55975736dfd6f50ba4bad69778987
fetch wycheproof/pbes2_hmacsha384_aes_128_test.json "$wycheproof/pbes2_hmacsha384_aes_128_test.json" da9f9853141cd0b8c8a55eef93a498ed824a7bf8d31c10850cf8c0fd2c888270
fetch wycheproof/pbes2_hmacsha384_aes_192_test.json "$wycheproof/pbes2_hmacsha384_aes_192_test.json" 333e663a03cd0d7acf7409220d3396c5d74e008d4e1510dd431834787dc71325
fetch wycheproof/pbes2_hmacsha384_aes_256_test.json "$wycheproof/pbes2_hmacsha384_aes_256_test.json" d6f04dd76eda574c3e0c27b6d029b82b6c147d1f657635a07f2abf4e1574eb38
fetch wycheproof/pbes2_hmacsha512_aes_128_test.json "$wycheproof/pbes2_hmacsha512_aes_128_test.json" dd1fdb2ddc7549de43c8103e95548ba1ca6967a109004d6bc6d8ad87ebe3f660
fetch wycheproof/pbes2_hmacsha512_aes_192_test.json "$wycheproof/pbes2_hmacsha512_aes_192_test.json" 6de1b30e131113d4e41a049ffa69ddc2c8c919ae4ff27c768a7dc239e83409e4
fetch wycheproof/pbes2_hmacsha512_aes_256_test.json "$wycheproof/pbes2_hmacsha512_aes_256_test.json" fdc4a3d2e0f358304e766797a68abf3f57061928dfb99a5a8b520cb050410356
fetch wycheproof/aes_gcm_test.json "$wycheproof/aes_gcm_test.json" 985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7
fetch wycheproof/chacha20_poly1305_test.json "$wycheproof/chacha20_poly1305_test.json" fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d
fetch wycheproof/x25519_test.json "$wycheproof/x25519_test.json" 35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d
#   X448 (X448Tests): 510 tests - twist points, the points of small order (11 zero secrets),
#   non-canonical u, edge-case scalars and products; 12 are 57-octet public keys, which a
#   56-octet ABI cannot be given (counted, skipped).
fetch wycheproof/x448_test.json "$wycheproof/x448_test.json" 0f8f7199dbd47d1805cb9b13dfb29c207406bc786827bfd9ba7b73374b830fe5
#   Ed448 (Ed448Tests): 87 verifications, an empty context - special values of R and S, S of L
#   and more (malleability), invalid encodings, truncated, compressed and padded signatures
#   (12 of other lengths than 114, which a 114-octet ABI cannot be given: counted).
fetch wycheproof/ed448_test.json "$wycheproof/ed448_test.json" 3b3c7995853deb2fbbb49fba0fd292f314dc081f9154bd33252f294ca211289a
fetch wycheproof/ecdh_secp256r1_ecpoint_test.json "$wycheproof/ecdh_secp256r1_ecpoint_test.json" 648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886
fetch wycheproof/ecdsa_secp256r1_sha256_p1363_test.json "$wycheproof/ecdsa_secp256r1_sha256_p1363_test.json" c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986
fetch wycheproof/ecdsa_secp256r1_sha512_p1363_test.json "$wycheproof/ecdsa_secp256r1_sha512_p1363_test.json" 95c41daca2101540641cc13ccab128d67ad665eaf8349896434e1e6a0c5c68fc
fetch wycheproof/ecdh_secp384r1_ecpoint_test.json "$wycheproof/ecdh_secp384r1_ecpoint_test.json" ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3
fetch wycheproof/ecdsa_secp384r1_sha384_p1363_test.json "$wycheproof/ecdsa_secp384r1_sha384_p1363_test.json" e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be
fetch wycheproof/ecdsa_secp384r1_sha512_p1363_test.json "$wycheproof/ecdsa_secp384r1_sha512_p1363_test.json" d994c43b997760ce51c4bbae4a974bf9f9c61db2c4b0e454c3999179de7aae46
#   P-521 (P521Tests): ECDH on raw points (661: edge-case scalars and coordinates, the
#   invalid-curve points, compressed and malformed encodings) and ECDSA with SHA-512 in IEEE
#   P1363 form (318: arithmetic edge cases, r and s out of range, the special public keys).
fetch wycheproof/ecdh_secp521r1_ecpoint_test.json "$wycheproof/ecdh_secp521r1_ecpoint_test.json" 87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35
fetch wycheproof/ecdsa_secp521r1_sha512_p1363_test.json "$wycheproof/ecdsa_secp521r1_sha512_p1363_test.json" d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840
#   Ed25519 (Ed25519Tests): 210 verifications - malleable S, non-canonical and invalid encodings
#   of R and A, truncated and padded signatures, Tink's overflow cases, and the small- and
#   mixed-order public keys whose signatures either policy may take ("acceptable").
fetch wycheproof/ed25519_test.json "$wycheproof/ed25519_test.json" ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3
#   Signatures under X.509 AlgorithmIdentifiers (CertificateVerifyTests, M3 step 6a): ECDSA in DER's
#   ECDSA-Sig-Value - BER's long lengths, extra zeros, wrong tags, r and s out of range and cut, a
#   curve with a longer or shorter hash than its own (P-256 with SHA-512, P-384 with SHA-256) - and
#   RSA's PKCS #1 v1.5 (2048, 3072, 4096; DigestInfo variants) and PSS (salt 0 and 32, every hash
#   and MGF1 pairing at once in rsa_pss_misc: those not of one SHA-2 hash this library refuses, -4).
fetch wycheproof/ecdsa_secp256r1_sha256_test.json "$wycheproof/ecdsa_secp256r1_sha256_test.json" 182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332
fetch wycheproof/ecdsa_secp256r1_sha512_test.json "$wycheproof/ecdsa_secp256r1_sha512_test.json" 8e940baad7c6172c58c8f354b10366d307be43a3cb82a5880cb46686c3e8f858
fetch wycheproof/ecdsa_secp384r1_sha256_test.json "$wycheproof/ecdsa_secp384r1_sha256_test.json" 660c948e5433279ecdf966e8a1386b69ecec618efc1ff00269e85aa9dc84f0a6
fetch wycheproof/ecdsa_secp384r1_sha384_test.json "$wycheproof/ecdsa_secp384r1_sha384_test.json" 8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc
fetch wycheproof/ecdsa_secp384r1_sha512_test.json "$wycheproof/ecdsa_secp384r1_sha512_test.json" f44bae32e419fc75c5b5af751cff4e35145cfbcc24944e378d5f30889d310513
fetch wycheproof/ecdsa_secp521r1_sha512_test.json "$wycheproof/ecdsa_secp521r1_sha512_test.json" 0fa3bb09a2319242253028b53d555fb8ec2081d891271321205cdaeabb3eef3e
fetch wycheproof/rsa_signature_2048_sha256_test.json "$wycheproof/rsa_signature_2048_sha256_test.json" 94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393
fetch wycheproof/rsa_signature_2048_sha384_test.json "$wycheproof/rsa_signature_2048_sha384_test.json" c571c105d261c0ff588a2888a529f152563fb3b77894b7620d4e4f8f934f2c1d
fetch wycheproof/rsa_signature_2048_sha512_test.json "$wycheproof/rsa_signature_2048_sha512_test.json" 16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef
fetch wycheproof/rsa_signature_3072_sha256_test.json "$wycheproof/rsa_signature_3072_sha256_test.json" 0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43
fetch wycheproof/rsa_signature_4096_sha512_test.json "$wycheproof/rsa_signature_4096_sha512_test.json" 9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a
fetch wycheproof/rsa_pss_2048_sha256_mgf1_0_test.json "$wycheproof/rsa_pss_2048_sha256_mgf1_0_test.json" b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0
fetch wycheproof/rsa_pss_2048_sha256_mgf1_32_test.json "$wycheproof/rsa_pss_2048_sha256_mgf1_32_test.json" 7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c
fetch wycheproof/rsa_pss_3072_sha256_mgf1_32_test.json "$wycheproof/rsa_pss_3072_sha256_mgf1_32_test.json" cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749
fetch wycheproof/rsa_pss_4096_sha512_mgf1_32_test.json "$wycheproof/rsa_pss_4096_sha512_mgf1_32_test.json" af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f
fetch wycheproof/rsa_pss_misc_test.json "$wycheproof/rsa_pss_misc_test.json" 1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f
#   ML-KEM (MlKemTests), at 512, 768 and 1024: key generation from seeds (FIPS 203's), encapsulation
#   (CCTV's modulus-overflow keys among them), decapsulation from seeds (CCTV's strcmp case, the
#   implicit-rejection and malleable-ciphertext cases, wrong lengths) and from expanded keys
#   (aws-lc's and reenc's: wrong lengths, keys whose hash does not match).
for pin in \
  mlkem_512_keygen_seed_test.json:877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85 \
  mlkem_768_keygen_seed_test.json:fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4 \
  mlkem_1024_keygen_seed_test.json:cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5 \
  mlkem_512_encaps_test.json:85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c \
  mlkem_768_encaps_test.json:9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713 \
  mlkem_1024_encaps_test.json:da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e \
  mlkem_512_test.json:18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20 \
  mlkem_768_test.json:c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90 \
  mlkem_1024_test.json:17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a \
  mlkem_512_semi_expanded_decaps_test.json:bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14 \
  mlkem_768_semi_expanded_decaps_test.json:e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a \
  mlkem_1024_semi_expanded_decaps_test.json:a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c; do
  fetch "wycheproof/${pin%%:*}" "$wycheproof/${pin%%:*}" "${pin##*:}"
done
#   RSA signatures (RsaTests): RSASSA-PKCS1-v1_5 at 2048 to 8192 bits with every SHA-2 hash this
#   library takes (BER and malformed paddings, wrong hashes, the missing NULL, small and edge-case
#   signatures), and RSASSA-PSS: MGF1 with the same hash at the salt lengths TLS 1.3 and the
#   certificates use, the misc file's every hash pair, and SHA-1 and MGF1-SHA1 ones that must fail
#   here (this library verifies PSS with SHA-256, -384 or -512 and MGF1 on the same hash only);
#   and the signing side: rsa_pkcs1_*_sig_gen, private keys (PKCS#8) with the exact PKCS#1 v1.5
#   signatures they make at 1024 to 4096 bits.
for pin in \
  rsa_signature_2048_sha224_test.json:81b9da6e58f8a55ccc02b96f64a1d84d93100b9767dddbc906cee52d4c7daeac \
  rsa_signature_2048_sha256_test.json:94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393 \
  rsa_signature_2048_sha384_test.json:c571c105d261c0ff588a2888a529f152563fb3b77894b7620d4e4f8f934f2c1d \
  rsa_signature_2048_sha512_test.json:16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef \
  rsa_signature_3072_sha256_test.json:0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43 \
  rsa_signature_3072_sha384_test.json:73499ee649d8fb703b3f0f455fa36f7682fde677c590a736958ebce05ab27dae \
  rsa_signature_3072_sha512_test.json:09aa3336fdb7be216180ce944ca7b2a052e1de38c210435c19506327d4a36ebd \
  rsa_signature_4096_sha256_test.json:957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667 \
  rsa_signature_4096_sha384_test.json:bc26f16b9fc9a90628864d3d1111ef48a4bd00b9d4870bfab88ff326e309e073 \
  rsa_signature_4096_sha512_test.json:9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a \
  rsa_signature_8192_sha256_test.json:86df4075b4ce5954726abfa00cc19ebe8b608d6d99094d5e123d6a3a86568bd9 \
  rsa_signature_8192_sha384_test.json:382c2795790021798099bc8e94d0f078ef1f78787f5c7a87aaa25b5556efacff \
  rsa_signature_8192_sha512_test.json:c9e5463742d192b5ff1108538841d4d302fd799604a051d09db5f496f2f851f7 \
  rsa_pss_2048_sha256_mgf1_0_test.json:b22a8d9a2e7e47f681d0ff1d1a55455daaf325d989c64ad005f848bd50b9b4c0 \
  rsa_pss_2048_sha256_mgf1_32_test.json:7f6efafc160f4816b96cbf1c12188a31051d7e3f001e27505d9edb5f2a0e325c \
  rsa_pss_2048_sha384_mgf1_48_test.json:66d464778b0b2f683a1d1a20e94f77e9472b8cc393b45f423fa08a48e677063c \
  rsa_pss_3072_sha256_mgf1_32_test.json:cca48433e6d1accb57f65b3396c4f4dd93c776467101c3f0948e74c283fd4749 \
  rsa_pss_4096_sha256_mgf1_32_test.json:e627cbf5139a01e0a446c4fe15911f6268224fdd3ef4a1eb714b3942b5686410 \
  rsa_pss_4096_sha384_mgf1_48_test.json:d632649a7630f7c267eda576714ca11cf0ff068d6622f576b8701f923c112577 \
  rsa_pss_4096_sha512_mgf1_32_test.json:af1e1c1c593edf91be3e9880927231d57f9df082f2d8caec2a61d9874ade101f \
  rsa_pss_4096_sha512_mgf1_64_test.json:c93ceaa56a190c9fd4707441c5c6a75839f108202d88aec891697f9623042547 \
  rsa_pss_misc_test.json:1fac515f67fea8ccbf44ea08fde2de00cd76169f774a54ce2994c9963c31e84f \
  rsa_pss_2048_sha1_mgf1_20_test.json:96d13ecdc356a24aec01dcbef7c5a15458b78373283113c294a60f8ddf717b29 \
  rsa_pss_2048_sha256_mgf1sha1_20_test.json:8099d28e300c86cf1cac2ab09cd777186b5ecc0f555d7c178c665b4ff3c08307 \
  rsa_pkcs1_1024_sig_gen_test.json:d29bb1d43016e8932937554291e997dc509455373b0d3cfe89ebffaee80ec9cd \
  rsa_pkcs1_1536_sig_gen_test.json:251da3f00f11cba07f8e89c94363e25ea16ef4b35aaa270063e4f763c283a8bd \
  rsa_pkcs1_2048_sig_gen_test.json:587b3d27d3429f2118cb02818da4d08eb3f36f50c747939eb550fae4337ccbf0 \
  rsa_pkcs1_3072_sig_gen_test.json:45153219d486fd135d35aa968a957a0c015c7829e8dc59bea5f87e6c30912677 \
  rsa_pkcs1_4096_sig_gen_test.json:f13eadbec6c45291cb33e6b2fa0a0c2b862d0bd2eaec29f930d3b78067cd48c7; do
  fetch "wycheproof/${pin%%:*}" "$wycheproof/${pin%%:*}" "${pin##*:}"
done
#   HPKE (HpkeTests): the CFRG's test vectors of RFC 9180, the file RFC 9180 A names, at
#   cfrg/draft-irtf-cfrg-hpke commit 5f503c5: 128 setups - DHKEM(P-256), DHKEM(P-521),
#   DHKEM(X25519) and DHKEM(X448), HKDF-SHA256 and HKDF-SHA512, every AEAD and export-only, all
#   four modes - each with its keys, secrets, 257 messages (an AEAD's) and 3 exports.
#   DHKEM(P-384) and HKDF-SHA384 are not in it: HpkeTests holds those to a reference of its own.
mkdir -p "$tools/cfrg"
fetch cfrg/hpke-test-vectors.json \
  https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json \
  61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6
#   x509-limbo (LimboTests, M3 step 6g): C2SP's X.509 path validation test suite - 9,807 cases
#   (BetterTLS's, RFC 5280's, webpki's, CRLs, path lengths, pathological ones, CVEs), each a
#   trust store, a peer certificate with its untrusted intermediates, a time, a purpose and a
#   peer name, and the verdict - at C2SP/x509-limbo commit b124237 (2026-11-17, "Replace chrono
#   with jiff 1.0"): limbo.json, 41,805,636 octets, too big for the repository. Apache 2.0
#   (BetterTLS's cases: Apache 2.0 too).
mkdir -p "$tools/limbo"
fetch limbo/limbo.json \
  https://raw.githubusercontent.com/C2SP/x509-limbo/b12423782a88abead01141fa6582254e3eb49e74/limbo.json \
  56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca

echo "$tools"
