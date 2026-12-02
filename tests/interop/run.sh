#!/usr/bin/env bash
# =============================================================================
# run.sh - interop (docs/DESIGN.md M2 step 6e): HttpAsm's TLS 1.3 server and client against
# implementations written apart from it, each a program talking to ours over loopback TCP.
#
#   httpasm-serve (tests/interop/serve.c: the server, HTTP/1.1 and HTTP/2) against the clients:
#     curl (its OpenSSL), OpenSSL's s_client (the system's 3.0 and, when built, the pinned
#     3.5.9), GnuTLS's gnutls-cli, BoringSSL's bssl client, rustls's tlsclient-mio, and the
#     browsers' engines - Chromium (BoringSSL) and Firefox (NSS) through Playwright;
#   httpasm-peer (tests/interop/peer.c: the client, the engine over a socket) against the
#     servers: OpenSSL's s_server, GnuTLS's gnutls-serv, BoringSSL's bssl server, rustls's
#     tlsserver-mio, nginx and h2o (both on the system's OpenSSL).
# Each case is a handshake under one choice - a group, a suite, a key kind, client
# authentication, a resumption, 0-RTT, a KeyUpdate, post-handshake authentication, ALPN - and an
# exchange over it, checked from both sides where both report: httpasm-serve's page names what
# its connection chose (suite, group, scheme, resumed, 0-RTT), httpasm-peer prints what it chose.
# And (M3 step 6f) the engines validating against the test PKI's CA: httpasm-peer --trust
# validates each server's chain for its name (or --identity 127.0.0.1) and reports verified=1,
# and must refuse a chain for another name (bad_certificate) and one under no anchor it holds
# (unknown_ca) with its own alert; httpasm-serve --client-trust validates s_client's
# certificate (its page says "client verified") and refuses a server-purpose one
# (unsupported_certificate).
#
# The peers: the system's (curl, openssl, gnutls-bin, nginx, h2o: apt) are used as they are; the
# others are built here, pinned, into the cache: BoringSSL's bssl from the BoGo pin's source
# (tests/bogo/run.sh fetches it; cmake and ninja), rustls's examples at the pin below (cargo),
# and Playwright's browser builds (its pip package at the pin below; `playwright install` with
# their libraries). A peer that is not there is skipped and counted - unless
# HTTPASM_REQUIRE_INTEROP=1 (CI), when a missing peer fails the run.
#
# Usage: tests/interop/run.sh [Release|Debug] [PEER...]   (PEER: curl openssl gnutls bssl rustls
#   browsers nginx h2o; default all). Output: ~/.cache/httpasm/interop/ (the programs, the test
#   PKI, each case's log in logs/). Exit status: 0 when no case failed (and, with
#   HTTPASM_REQUIRE_INTEROP=1, none was skipped). Runs on Linux (natively, or in WSL).
# =============================================================================
set -uo pipefail

rustls_version=v/0.23.46                     # rustls's examples, a release tag
playwright_version=1.56.0                    # Playwright's Python package (and its browser builds)
boringssl_commit=e9c7cc6aa4d3b755410958b2b9432b3e1e770956     # tests/bogo/run.sh's pin

config="Release"
if [ "${1:-}" = "Release" ] || [ "${1:-}" = "Debug" ]; then
  config="$1"
  shift
fi
peers=("$@")
[ "${#peers[@]}" -eq 0 ] && peers=(curl openssl gnutls bssl rustls browsers nginx h2o)
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cache="${HTTPASM_CACHE:-$HOME/.cache/httpasm}"
work="$cache/interop"
lib="$here/src/HttpAsm/bin/$config/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "run.sh: $lib/libhttpasm.so is missing: build $config first" >&2; exit 2; }
require="${HTTPASM_REQUIRE_INTEROP:-0}"
mkdir -p "$work/logs"
rm -f "$work"/logs/*

# ---- the counts and the verdicts
pass=0; fail=0; skipped=0; failures=()

# result NAME STATUS [DETAIL]: a case's verdict (STATUS 0: passed), its log kept under logs/.
result() {
  if [ "$2" = 0 ]; then
    pass=$((pass + 1)); echo "interop: PASS $1"
  else
    fail=$((fail + 1)); failures+=("$1"); echo "interop: FAIL $1${3:+ - $3}"
  fi
}

# skip NAME WHY: a case or peer not run (a failure under HTTPASM_REQUIRE_INTEROP=1).
skip() {
  if [ "$require" = 1 ]; then
    result "$1" 1 "skipped: $2 (HTTPASM_REQUIRE_INTEROP=1)"
  else
    skipped=$((skipped + 1)); echo "interop: SKIP $1 - $2"
  fi
}

# logname NAME: the file a case's output goes to.
logname() { printf '%s/logs/%s.log' "$work" "$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_')"; }

# ---- our two programs
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/serve.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$work/serve" || exit 2
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/peer.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -o "$work/peer" || exit 2

# ---- the test PKI: a CA, and per kind a key and a certificate it issued, for "localhost" (made once)
pki="$work/pki"
# make_pki: the PKI under $pki, once - a "done-2" file marks it whole: ca.key/ca.crt (P-256, CA:TRUE),
# and the leaves it issued (CA:FALSE, digitalSignature, serverAuth or clientAuth, named localhost
# and 127.0.0.1): rsa, ecdsa, ed25519 for servers, client-rsa, client-ecdsa for client
# authentication. Each $kind.crt holds the leaf then the CA (the chain a peer sends); peers that
# judge certificates trust ca.crt. (Self-signed leaves served until rustls's webpki refused one:
# a certificate with CA:TRUE used as an end entity - the CA is what makes every peer judge alike.)
# Returns 1 when openssl could not make one.
make_pki() {
  mkdir -p "$pki"
  [ -f "$pki/done-2" ] && return 0
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$pki/ca.key" 2>/dev/null || return 1
  openssl req -new -x509 -key "$pki/ca.key" -out "$pki/ca.crt" -days 3650 -subj "/CN=HttpAsm interop CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null || return 1
  local kind usage
  for kind in rsa ecdsa ed25519 client-rsa client-ecdsa; do
    case "$kind" in
      rsa|client-rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$pki/$kind.key" 2>/dev/null ;;
      ecdsa|client-ecdsa) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$pki/$kind.key" 2>/dev/null ;;
      ed25519) openssl genpkey -algorithm ED25519 -out "$pki/$kind.key" 2>/dev/null ;;
    esac
    usage=serverAuth
    case "$kind" in client-*) usage=clientAuth ;; esac
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' \
      "$usage" > "$pki/$kind.ext"
    openssl req -new -key "$pki/$kind.key" -out "$pki/$kind.csr" -subj "/CN=localhost" 2>/dev/null \
      && openssl x509 -req -in "$pki/$kind.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -CAcreateserial -days 3650 \
        -extfile "$pki/$kind.ext" -out "$pki/$kind.leaf" 2>/dev/null || return 1
    cat "$pki/$kind.leaf" "$pki/ca.crt" > "$pki/$kind.crt"
  done
  touch "$pki/done-2"
}
make_pki || { echo "run.sh: the test PKI could not be made (openssl)" >&2; exit 2; }

# ---- httpasm-serve, started per case (its port the kernel's)
serve_pid=""; serve_port=""

# start_serve OPTIONS...: httpasm-serve on a free port; serve_port set (empty when it did not start).
start_serve() {
  "$work/serve" --port 0 "$@" > "$work/serve.out" 2>&1 &
  serve_pid=$!
  local i
  for i in $(seq 1 100); do grep -q listening "$work/serve.out" && break; sleep 0.05; done
  serve_port="$(sed -n 's/.*listening on [0-9.]*:\([0-9]*\).*/\1/p' "$work/serve.out" | head -1)"
}

# stop_serve: the server stopped (SIGTERM: it ends cleanly).
stop_serve() {
  [ -n "$serve_pid" ] && kill -TERM "$serve_pid" 2>/dev/null && wait "$serve_pid" 2>/dev/null
  serve_pid=""
}

# page_has NAME TEXT FILE: a case passing when FILE (a page httpasm-serve sent) holds TEXT.
page_has() { grep -q -- "$2" "$3"; result "$1" $? "the page did not say \"$2\": $(head -c 300 "$3" | tr '\n' ' ')"; }

# ---- a server peer of ours to talk to: a process on a free port, stopped after its cases
peer_pid=""

# free_port: a port nothing listens on (the kernel's choice, released at once).
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }

# wait_port PORT: until something listens on PORT (10 s at most). Returns 0 when it does.
wait_port() {
  local i
  for i in $(seq 1 200); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.05
  done
  return 1
}

# stop_peer: the server peer stopped.
stop_peer() {
  [ -n "$peer_pid" ] && kill -TERM "$peer_pid" 2>/dev/null && wait "$peer_pid" 2>/dev/null
  peer_pid=""
}

# peer_case NAME EXPECT PEER-ARGS...: httpasm-peer against the running server peer; passes when
# it exits 0 and its account holds every KEY=VALUE of EXPECT (space-separated, a "~" in a value
# standing for a space; "" for none).
peer_case() {
  local name="$1" expect="$2"
  shift 2
  local log
  log="$(logname "$name")"
  "$work/peer" "$@" > "$log" 2>&1
  local status=$? kv
  for kv in $expect; do
    kv="${kv//\~/ }"
    grep -qx -- "$kv" "$log" || { result "$name" 1 "no $kv in: $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  result "$name" "$status" "exit $status: $(tr '\n' ' ' < "$log" | head -c 400)"
}

# peer_fails NAME EXPECT PEER-ARGS...: httpasm-peer against the running server peer, for a
# connection that must fail (M3 6f: a chain the validation refuses); passes when it exits 1 and
# its account holds every KEY=VALUE of EXPECT.
peer_fails() {
  local name="$1" expect="$2"
  shift 2
  local log
  log="$(logname "$name")"
  "$work/peer" "$@" > "$log" 2>&1
  local status=$? kv
  for kv in $expect; do
    kv="${kv//\~/ }"
    grep -qx -- "$kv" "$log" || { result "$name" 1 "no $kv in: $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  [ "$status" = 1 ]; result "$name" $? "exit $status: $(tr '\n' ' ' < "$log" | head -c 400)"
}

# ===== curl against httpasm-serve: HTTP/1.1 and HTTP/2, every suite and group its OpenSSL has
peer_curl() {
  command -v curl >/dev/null || { skip curl "curl is not installed"; return; }
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key"
  [ -n "$serve_port" ] || { result "curl: httpasm-serve started" 1; return; }
  local url="https://localhost:$serve_port" out="$work/curl.out"
  curl -sk --tlsv1.3 --http1.1 "$url/" -o "$out" 2>"$(logname curl-h1)"
  page_has "curl: HTTP/1.1 over TLS 1.3" "HTTP/1.1 over TLS 1.3" "$out"
  curl -sk --tlsv1.3 --http2 "$url/" -o "$out" 2>"$(logname curl-h2)"
  page_has "curl: HTTP/2 over TLS 1.3 (ALPN h2)" "HTTP/2 over TLS 1.3" "$out"
  local size
  size="$(curl -sk --http2 "$url/bytes/1000000" -o /dev/null -w '%{size_download}' 2>/dev/null)"
  [ "$size" = 1000000 ]; result "curl: 1 MB over HTTP/2" $? "got $size octets"
  head -c 300000 /dev/urandom > "$work/body.bin"
  curl -sk --http2 --data-binary @"$work/body.bin" "$url/echo" -o "$work/echo.bin" 2>/dev/null
  cmp -s "$work/body.bin" "$work/echo.bin"; result "curl: 300 KB POST echoed over HTTP/2" $?
  local suite hex
  for suite in TLS_AES_128_GCM_SHA256:0x1301 TLS_AES_256_GCM_SHA384:0x1302 TLS_CHACHA20_POLY1305_SHA256:0x1303; do
    hex="${suite#*:}"
    curl -sk --tlsv1.3 --tls13-ciphers "${suite%%:*}" "$url/" -o "$out" 2>/dev/null
    page_has "curl: suite ${suite%%:*}" "suite $hex" "$out"
  done
  local group
  for group in X25519:0x001d X448:0x001e P-256:0x0017 P-384:0x0018 P-521:0x0019 ffdhe2048:0x0100 ffdhe3072:0x0101 \
               ffdhe4096:0x0102 ffdhe6144:0x0103 ffdhe8192:0x0104; do
    curl -sk --tlsv1.3 --curves "${group%%:*}" "$url/" -o "$out" 2>/dev/null
    page_has "curl: group ${group%%:*}" "group ${group#*:}" "$out"
  done
  stop_serve
}

# ===== OpenSSL: s_client against httpasm-serve, httpasm-peer against s_server; the system's
# 3.0 and, when tests/... built it, the pinned 3.5.9 (ML-KEM's hybrids, certificate compression)
openssl_versions() {
  echo "system:openssl"
  local o35="$cache/openssl-3.5.9/prefix/bin/openssl"
  [ -x "$o35" ] && echo "3.5.9:$o35"
}

# peer_openssl: openssl_with for each OpenSSL there is (openssl_versions).
peer_openssl() {
  local entry tag bin
  for entry in $(openssl_versions); do
    tag="${entry%%:*}"; bin="${entry#*:}"
    openssl_with "$tag" "$bin"
  done
}

# openssl_with TAG BINARY: the cases for one OpenSSL.
openssl_with() {
  local tag="$1" bin="$2" env_lib=""
  [ "$tag" != system ] && env_lib="LD_LIBRARY_PATH=$cache/openssl-3.5.9/prefix/lib64:$cache/openssl-3.5.9/prefix/lib"
  local log port
  # s_client -> httpasm-serve: each key kind, the groups it has, a resumption
  local kind
  for kind in rsa ecdsa ed25519; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --alpn http/1.1
    log="$(logname "openssl-$tag-sclient-$kind")"
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
      -servername localhost -tls1_3 -alpn http/1.1 -quiet > "$log" 2>&1
    page_has "openssl $tag: s_client to httpasm-serve ($kind certificate)" "HTTP/1.1 over TLS 1.3" "$log"
    stop_serve
  done
  # (M3 6f) s_client's certificate validated by httpasm-serve against the test CA
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  log="$(logname "openssl-$tag-sclient-verified")"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
    -servername localhost -tls1_3 -alpn http/1.1 -cert "$pki/client-ecdsa.leaf" -key "$pki/client-ecdsa.key" -quiet > "$log" 2>&1
  page_has "openssl $tag: httpasm-serve validates s_client's certificate" "client verified" "$log"
  log="$(logname "openssl-$tag-sclient-foreign")"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
    -servername localhost -tls1_3 -alpn http/1.1 -cert "$pki/ecdsa.leaf" -key "$pki/ecdsa.key" -quiet > "$log" 2>&1
  ! grep -q "over TLS 1.3" "$log" && grep -qE "alert number 43|unsupported certificate" "$log"
  result "openssl $tag: httpasm-serve refuses s_client's server-purpose certificate" $? "$(tail -c 300 "$log" | tr '\n' ' ')"
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  local groups="X25519 X448 P-256 P-384 P-521 ffdhe2048"
  [ "$tag" != system ] && groups="$groups X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024"
  local g
  for g in $groups; do
    log="$(logname "openssl-$tag-group-$g")"
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
      -servername localhost -tls1_3 -groups "$g" -quiet > "$log" 2>&1
    grep -q "over TLS 1.3" "$log"; result "openssl $tag: s_client group $g" $? "$(tail -c 300 "$log" | tr '\n' ' ')"
  done
  log="$(logname "openssl-$tag-resume")"
  rm -f "$work/sess.pem"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
    -servername localhost -tls1_3 -sess_out "$work/sess.pem" -quiet > "$log" 2>&1
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" \
    -servername localhost -tls1_3 -sess_in "$work/sess.pem" -quiet >> "$log" 2>&1
  grep -q ", resumed" "$log"; result "openssl $tag: s_client resumes with httpasm-serve's ticket" $?
  stop_serve
  # httpasm-peer -> s_server: each key kind of the server, client authentication, a resumption
  # with 0-RTT, our KeyUpdate
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    env $env_lib "$bin" s_server -accept "$port" -cert "$pki/$kind.crt" -key "$pki/$kind.key" -tls1_3 -www -quiet \
      > "$(logname "openssl-$tag-sserver-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    peer_case "openssl $tag: httpasm-peer to s_server ($kind certificate)" "connected=1" --port "$port"
    # (M3 6f) the chain validated against the test CA, for localhost and for 127.0.0.1
    peer_case "openssl $tag: httpasm-peer validates s_server's $kind chain" "connected=1 verified=1" --port "$port" \
      --trust "$pki/ca.crt"
    peer_case "openssl $tag: httpasm-peer validates s_server's $kind chain for 127.0.0.1" "connected=1 verified=1" --port "$port" \
      --trust "$pki/ca.crt" --server-name none --identity 127.0.0.1
    stop_peer
  done
  # (M3 6f) refusals: a chain for another name (bad_certificate), one under no anchor held
  # (unknown_ca: the server's own leaf as the only anchor - the CA above it unknown)
  port="$(free_port)"
  env $env_lib "$bin" s_server -accept "$port" -cert "$pki/ecdsa.crt" -key "$pki/ecdsa.key" -tls1_3 -www -quiet \
    > "$(logname "openssl-$tag-sserver-refused.server")" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  peer_fails "openssl $tag: httpasm-peer refuses s_server's chain for another name" "connected=0 alert=42 alert_from=ours" \
    --port "$port" --trust "$pki/ca.crt" --server-name other.example
  peer_fails "openssl $tag: httpasm-peer refuses s_server's chain under no anchor it holds" "connected=0 alert=48 alert_from=ours" \
    --port "$port" --trust "$pki/client-ecdsa.leaf"
  stop_peer
  # (-early_data beside -www only from OpenSSL 3.2: the system's 3.0 refuses the pair, so its
  # resumption goes without 0-RTT)
  local early_flag="" early_expect="early=none" early_args=()
  if [ "$tag" != system ]; then
    early_flag="-early_data"; early_expect="early=accepted"
    early_args=(--early 'GET /early HTTP/1.1\r\nHost: localhost\r\n\r\n')
  fi
  port="$(free_port)"
  env $env_lib "$bin" s_server -accept "$port" -cert "$pki/rsa.crt" -key "$pki/rsa.key" -tls1_3 -www -quiet \
    -Verify 1 -CAfile "$pki/ca.crt" $early_flag > "$(logname "openssl-$tag-sserver-auth.server")" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  rm -f "$work/peer-session.bin"
  peer_case "openssl $tag: httpasm-peer authenticates to s_server -Verify (ECDSA client certificate)" "connected=1" \
    --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --session-out "$work/peer-session.bin"
  if [ -s "$work/peer-session.bin" ]; then
    peer_case "openssl $tag: httpasm-peer resumes with s_server's ticket ($early_expect)" "connected=1 resumed=2 $early_expect" \
      --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --session-in "$work/peer-session.bin" \
      "${early_args[@]}"
  else
    result "openssl $tag: httpasm-peer got a session from s_server" 1
  fi
  peer_case "openssl $tag: httpasm-peer's KeyUpdate asking s_server's" "connected=1" \
    --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --key-update on
  stop_peer
}

# ===== GnuTLS: gnutls-cli against httpasm-serve, httpasm-peer against gnutls-serv
peer_gnutls() {
  command -v gnutls-cli >/dev/null && command -v gnutls-serv >/dev/null || { skip gnutls "gnutls-bin is not installed"; return; }
  local log g base="NORMAL:-VERS-ALL:+VERS-TLS1.3"
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for g in X25519:0x001d X448:0x001e SECP256R1:0x0017 SECP384R1:0x0018 SECP521R1:0x0019 FFDHE2048:0x0100 FFDHE3072:0x0101 \
           FFDHE4096:0x0102 FFDHE6144:0x0103 FFDHE8192:0x0104; do
    log="$(logname "gnutls-cli-group-${g%%:*}")"
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | gnutls-cli --insecure --port "$serve_port" \
      --priority "$base:-GROUP-ALL:+GROUP-${g%%:*}" localhost > "$log" 2>&1
    page_has "gnutls: gnutls-cli group ${g%%:*}" "group ${g#*:}" "$log"
  done
  local s
  for s in AES-128-GCM:0x1301 AES-256-GCM:0x1302 CHACHA20-POLY1305:0x1303; do
    log="$(logname "gnutls-cli-suite-${s%%:*}")"
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | gnutls-cli --insecure --port "$serve_port" \
      --priority "$base:-CIPHER-ALL:+${s%%:*}" localhost > "$log" 2>&1
    page_has "gnutls: gnutls-cli suite ${s%%:*}" "suite ${s#*:}" "$log"
  done
  log="$(logname "gnutls-cli-resume")"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | gnutls-cli --insecure --port "$serve_port" --priority "$base" -r localhost > "$log" 2>&1
  grep -q "This is a resumed session" "$log"; result "gnutls: gnutls-cli resumes (-r)" $? "$(grep -i resum "$log" | head -3 | tr '\n' ' ')"
  stop_serve
  # 0-RTT: httpasm-serve with a single-use store taking early data
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --early-data 16384
  printf 'GET /?early HTTP/1.1\r\nHost: localhost\r\n\r\n' > "$work/early.txt"
  log="$(logname "gnutls-cli-earlydata")"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | gnutls-cli --insecure --port "$serve_port" --priority "$base" -r \
    --earlydata "$work/early.txt" localhost > "$log" 2>&1
  page_has "gnutls: gnutls-cli 0-RTT on resumption (--earlydata)" "this request in 0-RTT" "$log"
  stop_serve
  # client authentication; post-handshake authentication and KeyUpdates on the echo server
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --client-auth require
  log="$(logname "gnutls-cli-client-auth")"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | gnutls-cli --insecure --port "$serve_port" --priority "$base" \
    --x509certfile "$pki/client-rsa.crt" --x509keyfile "$pki/client-rsa.key" localhost > "$log" 2>&1
  page_has "gnutls: gnutls-cli authenticates (RSA client certificate)" "over TLS 1.3" "$log"
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --echo on --client-auth post --pha on --key-update on
  log="$(logname "gnutls-cli-pha")"
  # (stdin held open a second: at its end gnutls-cli sends close_notify, and a request that came
  # after it - our CertificateRequest follows the handshake at once, but gnutls-cli may read
  # stdin first - then fails its re-authentication as "session invalidated", seen once)
  { printf 'hello after post-handshake authentication\n'; sleep 1; } | gnutls-cli --insecure --port "$serve_port" --priority "$base" \
    --post-handshake-auth --x509certfile "$pki/client-ecdsa.crt" --x509keyfile "$pki/client-ecdsa.key" localhost > "$log" 2>&1
  grep -q "hello after post-handshake authentication" "$log"; result "gnutls: gnutls-cli answers httpasm-serve's post-handshake request" $?
  log="$(logname "gnutls-cli-rekey")"
  printf 'GET /keyupdate\n^rekey1^\nafter the update\n' | gnutls-cli --insecure --port "$serve_port" --priority "$base" --inline-commands \
    localhost > "$log" 2>&1
  grep -q "after the update" "$log"; result "gnutls: KeyUpdates both ways (ours asking, gnutls-cli's ^rekey1^)" $?
  stop_serve
  # httpasm-peer -> gnutls-serv
  local port
  port="$(free_port)"
  gnutls-serv --http --port "$port" --priority "$base" --x509certfile "$pki/rsa.crt" --x509keyfile "$pki/rsa.key" \
    --earlydata --maxearlydata 16384 > "$(logname gnutls-serv.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  for g in 0x1d 0x1e 0x17 0x18 0x19 0x100; do
    peer_case "gnutls: httpasm-peer to gnutls-serv, group $g" "connected=1" --port "$port" --groups "$g" --shares 1
  done
  for s in 0x1301 0x1302 0x1303; do
    peer_case "gnutls: httpasm-peer to gnutls-serv, suite $s" "connected=1 suite=$s" --port "$port" --suites "$s"
  done
  rm -f "$work/peer-session.bin"
  peer_case "gnutls: httpasm-peer gets gnutls-serv's ticket" "connected=1" --port "$port" --session-out "$work/peer-session.bin"
  peer_case "gnutls: httpasm-peer resumes with it, 0-RTT accepted" "connected=1 early=accepted" --port "$port" \
    --session-in "$work/peer-session.bin" --early 'GET /early HTTP/1.1\r\nHost: localhost\r\n\r\n'
  peer_case "gnutls: httpasm-peer declines gnutls-serv's certificate request" "connected=1" --port "$port"
  peer_case "gnutls: httpasm-peer authenticates to gnutls-serv (RSA)" "connected=1" --port "$port" \
    --cert "$pki/client-rsa.crt" --key "$pki/client-rsa.key"
  peer_case "gnutls: httpasm-peer's KeyUpdate asking gnutls-serv's" "connected=1" --port "$port" --key-update on
  peer_case "gnutls: httpasm-peer validates gnutls-serv's chain" "connected=1 verified=1" --port "$port" --trust "$pki/ca.crt"
  stop_peer
}

# ===== BoringSSL's bssl, built from the BoGo pin's source (cmake, ninja; tests/bogo/run.sh
# fetches it, so does this)
bssl_build() {
  local src="$cache/boringssl" out="$cache/bssl-$boringssl_commit"
  [ -x "$out/bssl" ] && { echo "$out/bssl"; return 0; }
  command -v cmake >/dev/null && command -v ninja >/dev/null && command -v go >/dev/null || return 1
  if [ ! -d "$src/.git" ]; then
    git init -q "$src" && git -C "$src" remote add origin https://boringssl.googlesource.com/boringssl
  fi
  if [ "$(git -C "$src" rev-parse -q --verify HEAD 2>/dev/null || true)" != "$boringssl_commit" ]; then
    git -C "$src" fetch -q --depth 1 origin "$boringssl_commit" && git -C "$src" checkout -q --detach FETCH_HEAD || return 1
  fi
  mkdir -p "$out/build"
  (cd "$out/build" && cmake -GNinja -DCMAKE_BUILD_TYPE=Release "$src" > "$out/cmake.log" 2>&1 && ninja bssl > "$out/ninja.log" 2>&1) || return 1
  cp "$out/build/bssl" "$out/bssl" && echo "$out/bssl"
}

# peer_bssl: bssl client against httpasm-serve (its groups, X25519MLKEM768 among them) and
# httpasm-peer against bssl server (each key kind); skipped when bssl cannot be built.
peer_bssl() {
  local bssl
  bssl="$(bssl_build)" || { skip bssl "bssl could not be built (cmake, ninja, go)"; return; }
  local log g
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for g in X25519:0x001d P-256:0x0017 P-384:0x0018 X25519MLKEM768:0x11ec; do
    log="$(logname "bssl-client-${g%%:*}")"
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | timeout 10 "$bssl" client -connect "127.0.0.1:$serve_port" \
      -server-name localhost -min-version tls1.3 -curves "${g%%:*}" > "$log" 2>&1
    page_has "bssl: client group ${g%%:*}" "group ${g#*:}" "$log"
  done
  stop_serve
  # (-loop: bssl server takes one connection and exits without it - wait_port's probe is one)
  local port kind
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    timeout 60 "$bssl" server -accept "$port" -cert "$pki/$kind.crt" -key "$pki/$kind.key" -min-version tls1.3 -www -loop \
      -early-data > "$(logname "bssl-server-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    peer_case "bssl: httpasm-peer to bssl server ($kind certificate)" "connected=1" --port "$port"
    peer_case "bssl: httpasm-peer validates bssl server's $kind chain" "connected=1 verified=1" --port "$port" --trust "$pki/ca.crt"
    if [ "$kind" = rsa ]; then
      rm -f "$work/peer-session.bin"
      peer_case "bssl: httpasm-peer gets bssl server's ticket" "connected=1" --port "$port" --session-out "$work/peer-session.bin"
      peer_case "bssl: httpasm-peer resumes with it, 0-RTT accepted" "connected=1 early=accepted" --port "$port" \
        --session-in "$work/peer-session.bin" --early 'GET /early HTTP/1.1\r\nHost: localhost\r\n\r\n'
      peer_case "bssl: httpasm-peer offers X25519MLKEM768 first" "connected=1 group=0x11ec" --port "$port"
    fi
    stop_peer
  done
  # Encrypted Client Hello (RFC 9849) both ways, on the configs bssl generate-ech makes (X25519,
  # HKDF-SHA256, AES-128-GCM and ChaCha20-Poly1305; the public name "ech.example")
  local ech="$work/ech"
  mkdir -p "$ech"
  "$bssl" generate-ech -out-ech-config-list "$ech/list" -out-ech-config "$ech/config" -out-private-key "$ech/key" \
    -public-name ech.example -config-id 7 -max-name-length 64 > "$(logname bssl-generate-ech)" 2>&1 \
    || { result "bssl: generate-ech" 1; return; }
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --ech-config "$ech/config" --ech-key "$ech/key" \
    --ech-list "$ech/list"
  log="$(logname bssl-client-ech)"
  printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' | timeout 10 "$bssl" client -connect "127.0.0.1:$serve_port" \
    -server-name localhost -min-version tls1.3 -ech-config-list "$ech/list" > "$log" 2>&1
  page_has "bssl: client's ECH accepted by httpasm-serve" "ECH accepted" "$log"
  stop_serve
  port="$(free_port)"
  timeout 60 "$bssl" server -accept "$port" -cert "$pki/rsa.crt" -key "$pki/rsa.key" -min-version tls1.3 -www -loop \
    -ech-key "$ech/key" -ech-config "$ech/config" > "$(logname bssl-server-ech.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  peer_case "bssl: httpasm-peer's ECH accepted by bssl server" "connected=1 ech=accepted" --port "$port" --ech-configs "$ech/list"
  stop_peer
}

# ===== rustls's examples at the pin (cargo)
rustls_build() {
  local src="$cache/rustls-${rustls_version//\//-}" bin       # (the tag's slash out of the path)
  bin="$src/target/release"
  [ -x "$bin/tlsclient-mio" ] && [ -x "$bin/tlsserver-mio" ] && { echo "$bin"; return 0; }
  local cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
  [ -x "$cargo" ] || cargo="$(command -v cargo)" || return 1
  [ -d "$src/.git" ] || git clone -q --depth 1 --branch "$rustls_version" https://github.com/rustls/rustls.git "$src" || return 1
  (cd "$src" && "$cargo" build -q --release -p rustls-examples --bin tlsclient-mio --bin tlsserver-mio > "$src/build.log" 2>&1) || return 1
  echo "$bin"
}

# peer_rustls: tlsclient-mio against httpasm-serve (each suite) and httpasm-peer against
# tlsserver-mio (each key kind); skipped when the examples cannot be built.
peer_rustls() {
  local bin
  bin="$(rustls_build)" || { skip rustls "rustls's examples could not be built (cargo)"; return; }
  local log
  # tlsclient-mio connects to the first address its host name resolves to, and "localhost" is
  # ::1 first on GitHub's runners (WSL's is 127.0.0.1): httpasm-serve listens on IPv4 (the
  # library has no IPv6 yet), so the address is given, not the name (curl, gnutls-cli and the
  # browsers fall back to 127.0.0.1 by themselves). No SNI goes for an address (RFC 6066 3);
  # --insecure: the certificate is not judged against it.
  local host=127.0.0.1
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  log="$(logname rustls-client)"
  timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.3 --insecure "$host" > "$log" 2>&1
  page_has "rustls: tlsclient-mio to httpasm-serve" "over TLS 1.3" "$log"
  local s
  for s in TLS13_AES_128_GCM_SHA256:0x1301 TLS13_AES_256_GCM_SHA384:0x1302 TLS13_CHACHA20_POLY1305_SHA256:0x1303; do
    log="$(logname "rustls-client-${s%%:*}")"
    timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.3 --suite "${s%%:*}" --insecure "$host" > "$log" 2>&1
    page_has "rustls: tlsclient-mio suite ${s%%:*}" "suite ${s#*:}" "$log"
  done
  local k
  for k in X25519:0x001d secp256r1:0x0017 secp384r1:0x0018 X25519MLKEM768:0x11ec; do
    log="$(logname "rustls-client-${k%%:*}")"
    timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.3 --key-exchange "${k%%:*}" --insecure "$host" > "$log" 2>&1
    page_has "rustls: tlsclient-mio key exchange ${k%%:*}" "group ${k#*:}" "$log"
  done
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --client-auth require
  log="$(logname rustls-client-auth)"
  timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.3 --insecure --auth-key "$pki/client-ecdsa.key" \
    --auth-certs "$pki/client-ecdsa.crt" "$host" > "$log" 2>&1
  page_has "rustls: tlsclient-mio authenticates (ECDSA client certificate)" "over TLS 1.3" "$log"
  stop_serve
  local port kind
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    timeout 60 "$bin/tlsserver-mio" --port "$port" --certs "$pki/$kind.crt" --key "$pki/$kind.key" --protover 1.3 http \
      > "$(logname "rustls-server-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    peer_case "rustls: httpasm-peer to tlsserver-mio ($kind certificate)" "connected=1" --port "$port"
    peer_case "rustls: httpasm-peer validates tlsserver-mio's $kind chain" "connected=1 verified=1" --port "$port" --trust "$pki/ca.crt"
    stop_peer
  done
  # client authentication required, resumption from its session cache (its stateless tickets,
  # --tickets, refuse 0-RTT), 0-RTT allowed: the early request is the one read it answers
  port="$(free_port)"
  timeout 60 "$bin/tlsserver-mio" --port "$port" --certs "$pki/rsa.crt" --key "$pki/rsa.key" --protover 1.3 \
    --auth "$pki/ca.crt" --require-auth --max-early-data 16384 http > "$(logname rustls-server-auth.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  rm -f "$work/peer-session.bin"
  peer_case "rustls: httpasm-peer authenticates to tlsserver-mio --require-auth (ECDSA)" "connected=1" --port "$port" \
    --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --session-out "$work/peer-session.bin"
  peer_case "rustls: httpasm-peer resumes with tlsserver-mio's ticket, 0-RTT accepted" "connected=1 resumed=2 early=accepted" \
    --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --session-in "$work/peer-session.bin" \
    --early 'GET /early HTTP/1.1\r\nHost: localhost\r\n\r\n' --request none
  peer_case "rustls: httpasm-peer offers X25519MLKEM768 first" "connected=1 group=0x11ec" --port "$port" \
    --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
  stop_peer
}

# ===== the browsers' engines through Playwright: Chromium (BoringSSL) and Firefox (NSS)
peer_browsers() {
  local venv="$cache/playwright-venv"
  # the browser builds from Microsoft's download host, its downloader resolving IPv4 first (in WSL,
  # which has no IPv6 route out, node's download stalled at 0% on every host while curl fetched
  # the same files: 2026-12-01), their system libraries with them where sudo needs no password
  export PLAYWRIGHT_DOWNLOAD_HOST="${PLAYWRIGHT_DOWNLOAD_HOST:-https://playwright.download.prss.microsoft.com/dbazure/download/playwright}"
  export NODE_OPTIONS="${NODE_OPTIONS:---dns-result-order=ipv4first}"
  local deps=()
  sudo -n true 2>/dev/null && deps=(--with-deps)
  if [ ! -x "$venv/bin/python" ] || ! "$venv/bin/pip" show playwright 2>/dev/null | grep -qx "Version: $playwright_version"; then
    { [ -x "$venv/bin/python" ] || python3 -m venv "$venv"; } >/dev/null 2>&1 \
      && "$venv/bin/pip" install -q "playwright==$playwright_version" >/dev/null 2>&1 \
      || { skip browsers "Playwright could not be installed"; return; }
  fi
  "$venv/bin/python" -m playwright install "${deps[@]}" chromium firefox > "$(logname playwright-install)" 2>&1 \
    || { skip browsers "Playwright's browsers could not be installed"; return; }
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key"
  local browser log
  for browser in chromium firefox; do
    log="$(logname "browser-$browser")"
    timeout 120 "$venv/bin/python" "$here/tests/interop/browser.py" "$browser" "https://localhost:$serve_port/" > "$log" 2>&1
    page_has "browsers: $browser loads httpasm-serve's page over HTTP/2" "HTTP/2 over TLS 1.3" "$log"
  done
  stop_serve
}

# ===== nginx and h2o (the system's, on OpenSSL 3.0) as servers to httpasm-peer
peer_nginx() {
  command -v nginx >/dev/null || { skip nginx "nginx is not installed"; return; }
  local port d="$work/nginx"
  port="$(free_port)"
  mkdir -p "$d/tmp"
  cat > "$d/nginx.conf" <<CONF
daemon off;
master_process off;
worker_processes 1;
pid $d/nginx.pid;
error_log $d/error.log;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path $d/tmp/body; proxy_temp_path $d/tmp/proxy; fastcgi_temp_path $d/tmp/fastcgi;
  uwsgi_temp_path $d/tmp/uwsgi; scgi_temp_path $d/tmp/scgi;
  server {
    listen 127.0.0.1:$port ssl;
    ssl_certificate $pki/rsa.crt;
    ssl_certificate_key $pki/rsa.key;
    ssl_protocols TLSv1.3;
    ssl_session_tickets on;
    ssl_early_data on;
    location / { return 200 "nginx\n"; }
  }
}
CONF
  nginx -c "$d/nginx.conf" > "$(logname nginx.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port" || { result "nginx: started" 1 "$(tail -c 300 "$d/error.log")"; stop_peer; return; }
  rm -f "$work/peer-session.bin"
  peer_case "nginx: httpasm-peer GET over TLS 1.3" "connected=1 first_line=HTTP/1.1~200~OK" --port "$port" --session-out "$work/peer-session.bin"
  peer_case "nginx: httpasm-peer validates nginx's chain" "connected=1 verified=1 first_line=HTTP/1.1~200~OK" --port "$port" \
    --trust "$pki/ca.crt"
  peer_case "nginx: httpasm-peer resumes, 0-RTT accepted" "connected=1 early=accepted" --port "$port" \
    --session-in "$work/peer-session.bin" --early 'GET /early HTTP/1.1\r\nHost: localhost\r\n\r\n'
  stop_peer
}

# peer_h2o: h2o (its own configuration in $work/h2o, a static file) as a server to httpasm-peer:
# HTTP/1.1 over TLS 1.3, and ALPN where h2o chooses h2.
peer_h2o() {
  command -v h2o >/dev/null || { skip h2o "h2o is not installed"; return; }
  local port d="$work/h2o"
  port="$(free_port)"
  mkdir -p "$d/www"
  echo "h2o" > "$d/www/index.html"
  cat > "$d/h2o.conf" <<CONF
listen:
  host: 127.0.0.1
  port: $port
  ssl:
    certificate-file: $pki/rsa.crt
    key-file: $pki/rsa.key
pid-file: $d/h2o.pid
error-log: $d/error.log
hosts:
  default:
    paths:
      /:
        file.dir: $d/www
CONF
  h2o -c "$d/h2o.conf" > "$(logname h2o.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port" || { result "h2o: started" 1 "$(tail -c 300 "$d/error.log")"; stop_peer; return; }
  peer_case "h2o: httpasm-peer GET over TLS 1.3" "connected=1 first_line=HTTP/1.1~200~OK" --port "$port"
  peer_case "h2o: httpasm-peer validates h2o's chain" "connected=1 verified=1 first_line=HTTP/1.1~200~OK" --port "$port" \
    --trust "$pki/ca.crt"
  peer_case "h2o: httpasm-peer offering h2 and http/1.1 (h2o chooses h2)" "connected=1 alpn=h2" --port "$port" \
    --alpn h2,http/1.1 --request none
  stop_peer
}

for p in "${peers[@]}"; do
  case "$p" in
    curl|openssl|gnutls|bssl|rustls|browsers|nginx|h2o) "peer_$p" ;;
    *) echo "run.sh: unknown peer $p" >&2; exit 2 ;;
  esac
  stop_serve
  stop_peer
done

echo "interop: $pass passed, $fail failed, $skipped skipped (logs: $work/logs)"
for f in "${failures[@]}"; do echo "interop: failed - $f"; done
[ "$fail" -eq 0 ]
