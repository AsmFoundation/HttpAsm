#!/usr/bin/env bash
# =============================================================================
# run.sh - interop (docs/DESIGN.md M2 step 6e): HttpAsm's TLS 1.3 server and client against
# implementations written apart from it, each a program talking to ours over loopback TCP.
#
#   httpasm-serve (tests/interop/serve.c: the server, HTTP/1.1 and HTTP/2) against the clients:
#     curl (its OpenSSL), OpenSSL's s_client (the system's 3.0 and, when built, the pinned
#     3.5.9), GnuTLS's gnutls-cli, BoringSSL's bssl client, rustls's tlsclient-mio, and the
#     browsers' engines - Chromium (BoringSSL) and Firefox (NSS) through Playwright - and (M4 step
#     8) nghttp (nghttp2's client: server push over HTTP/2, taken and refused);
#   httpasm-peer (tests/interop/peer.c: the client, the engine over a socket) against the
#     servers: OpenSSL's s_server, GnuTLS's gnutls-serv, BoringSSL's bssl server, rustls's
#     tlsserver-mio, nginx and h2o (both on the system's OpenSSL).
# Each case is a handshake under one choice - a group, a suite, a key kind, client
# authentication, a resumption, 0-RTT, a KeyUpdate, post-handshake authentication (and, M5's client C3d step 1, its
# refusal after h2 - RFC 9113 9.2.3 - against s_server's request, answered after http/1.1), ALPN - and an
# exchange over it, checked from both sides where both report: httpasm-serve's page names what
# its connection chose (suite, group, scheme, resumed, 0-RTT), httpasm-peer prints what it chose.
# And (M3 step 6f) the engines validating against the test PKI's CA: httpasm-peer --trust
# validates each server's chain for its name (or --identity 127.0.0.1) and reports verified=1,
# and must refuse a chain for another name (bad_certificate) and one under no anchor it holds
# (unknown_ca) with its own alert; httpasm-serve --client-trust validates s_client's
# certificate (its page says "client verified") and refuses a server-purpose one
# (unsupported_certificate).
# And (M3 step 10c) TLS 1.2, both ways, in each peer's tls12_* function: the clients held to TLS
# 1.2 by their own options (curl --tls-max 1.2, s_client -tls1_2, gnutls-cli's priority, bssl
# -max-version, rustls's --protover 1.2, Firefox's security.tls.version.max) against
# httpasm-serve offering both - its ServerHello's random then ending in RFC 9846 4.1.3's DOWNGRD
# sentinel, which a client held to 1.2 does not check - and the 1.3-capable clients (curl,
# s_client, gnutls-cli, bssl, rustls, Chromium - which no switch holds to 1.2 - and Firefox)
# against httpasm-serve held to TLS 1.2 (--versions 1.2: no sentinel, which each of them checks),
# a client held to TLS 1.3 refused by it (protocol_version); the servers held to TLS 1.2 (s_server
# -tls1_2, gnutls-serv's priority, bssl -max-version, rustls's --protover 1.2, nginx's
# ssl_protocols, h2o through OpenSSL's MaxProtocol - its own max-version does not hold it)
# against httpasm-peer, which offers both. What TLS 1.2 changes is checked: its suites (ECDHE
# with AES-GCM or ChaCha20-Poly1305, ECDSA's for EC and Ed25519 keys - RFC 8422 - and RSA's),
# its curves, resumption by RFC 5077 tickets (a resumed page names no group or scheme),
# client authentication through its CertificateRequest, the validation, HTTP/2 over it (RFC
# 9113 9.2) - and its refusals: the extended master secret required both ways (RFC 7627, 9325
# 3.5: OpenSSL 3.5.9's -no_ems, GnuTLS's %NO_SESSION_HASH), the suites RFC 9325 4.1 and 4.2
# retire (static RSA, DHE, CBC), renegotiation refused with a warning no_renegotiation beside RFC
# 5746's renegotiation_info, an empty client certificate under required client authentication
# (handshake_failure: TLS 1.2 has no certificate_required).
#
# The peers: the system's (curl, openssl, gnutls-bin, nginx, h2o: apt) are used as they are; the
# others are built here, pinned, into the cache: BoringSSL's bssl from the BoGo pin's source
# (tests/bogo/run.sh fetches it; cmake and ninja), rustls's examples at the pin below (cargo),
# and Playwright's browser builds (its pip package at the pin below; `playwright install` with
# their libraries). A peer that is not there is skipped and counted - unless
# HTTPASM_REQUIRE_INTEROP=1 (CI), when a missing peer fails the run.
#
# And (M3 step 10c) Windows' SChannel - the peer "schannel", named only when asked for (not in
# the default list: it needs Windows): run in WSL on Windows, the cases start Windows programs
# through WSL's interop - Windows' own curl.exe (its TLS is SChannel's) and .NET's SslStream
# (tests/interop/schannel.cs, run by dotnet.exe; SslStream is SChannel's on Windows) - which reach
# httpasm-serve because WSL forwards Windows' loopback to its listeners. Our client meets
# SChannel's server through a relay: in NAT mode WSL reaches Windows only at the host's
# virtual-network address, where Windows' firewall would ask a person before a listener of ours
# took a connection, so SChannel's server connects out to a socat in WSL that joins it to
# httpasm-peer's connection (TLS does not care which side opened the TCP connection).
#
# And (M4 step 3) TLS 1.3's QUIC mode - the peer "quictls": tests/interop/quictls.c, built here
# against the Release library and tests/interop/openssl/build.sh's static OpenSSL 3.5.9, pairs our
# QUIC connections with OpenSSL's interface for third-party QUIC stacks (SSL_set_quic_tls_cbs) in
# one process, both roles - full handshakes under each suite and kind of group, a
# HelloRetryRequest, client authentication, resumption with 0-RTT, and two of our refusals - each
# case checking that every level's secrets, the transport parameters, the protocol and the suite
# agree (the program's header). TLS 1.3 alone: it has no TLS 1.2 cases.
#
# And (M4 step 4a-2) the QUIC connection - the peer "quicossl": tests/interop/quicossl.c, built the
# same way, pairs our QUIC connections (httpasm_quic_*) with OpenSSL 3.5's own QUIC stack (its
# client, and 3.5's server: a listener) over a BIO datagram pair, both roles - handshakes, a Retry
# from each side, and our client following OpenSSL's Version Negotiation and then refusing its
# parameters, which carry no version_information (RFC 9368 4-7#2); (4b) 3 MiB echoed on a stream
# each way; (4c) OpenSSL's client NAT-rebound mid-transfer, followed by our server, which validates
# the new address by OpenSSL's PATH_RESPONSE, and our client refusing every move after OpenSSL's
# disable_active_migration (OpenSSL 3.5.9 migrates nowhere itself). TLS 1.3 alone, as quictls.
#
# And (M4 step 6b) the server over QUIC - the peer "hqossl": tests/interop/hqossl.c, built the same
# way, runs our server in its process (options.quic: a UDP socket per worker and family, steered,
# with hq-interop, HTTP/0.9 over QUIC, as its application) and OpenSSL 3.5.9's QUIC client
# (OSSL_QUIC_client_method, blocking) against it over real UDP sockets on loopback: a request, 32 MiB
# on one stream (its rate printed as a "record" line, not judged), 64 streams at once, statuses
# other than 2xx read as stream resets with the status as their code, answers from another
# thread, OpenSSL's key updates mid-transfer - spaced, and (M4 step 7c) back to back, which makes
# OpenSSL drop a whole flight of ours for a PTO -, a server asking for a Retry, IPv6, 32 connections
# at once across four workers, an ALPN no server protocol matches, and an idle connection closed by
# the server's stop. TLS 1.3 alone, as quictls.
#
# And (M4 step 7c) the server's HTTP/3 - the peer "h3ossl": tests/interop/h3ossl.c runs our server
# in its process with "h3" as its application and nghttp3 1.19.0 (tests/tools.sh's pinned release:
# an HTTP/3 and QPACK of its own) over OpenSSL 3.5.9's QUIC client against it, joined by the
# program's own non-blocking glue (after OpenSSL's demos/http3 binding, whose reads wait on any
# stream with nothing to read): a request, 16 MiB on one stream, 64 streams at once, an upload echoed, 40 requests whose
# repeated fields nghttp3's encoder puts in the dynamic table our SETTINGS allow, an answer's fields
# through nghttp3's QPACK decoder, 404 and 204, answers from another thread, and the stop's GOAWAY
# and close (H3_NO_ERROR). TLS 1.3 alone, as quictls.
#
# And (M4 step 8b) server push over HTTP/3 - the peer "aioquic": aioquic's HTTP/3 client (its Python package at the pin
# below, the last that takes pushes; tests/interop/h3push.py) against httpasm-serve --h3 on - two GET /push on one
# connection, each promise and pushed answer read by aioquic's own HTTP/3 and QPACK. (nghttp3, h3ossl's, removed push:
# its client never sends MAX_PUSH_ID.)
#
# And (M4 step 9d) the client's HTTP/3 - httpasm-h3get (tests/interop/h3get.c: httpasm_client_connect_quic, _send,
# _send_many and _session as a program, one KEY=VALUE line per request) against two HTTP/3 servers written apart from
# ours. The peer "aioquic_server": aioquic's HTTP/3 server at the pin below (tests/interop/h3serve.py) - bodies of 0 to
# 3,000,000 octets with every octet checked, HEAD, 204 and trailers on one connection, 100 requests in one
# httpasm_client_send_many, 3,000,000 octets POSTed and echoed, and a second connection resuming the first's session
# with 0-RTT, which aioquic's server reports accepted. The peer "ossl_server": OpenSSL 3.5.9's own demo HTTP/3 server
# (demos/http3/ossl-nghttp3-demo-server.c from tests/tools.sh's pinned archive: OpenSSL's QUIC server with nghttp3
# 1.19.0's HTTP/3 - its control and QPACK streams, its encoder's sections), built here like h3ossl, serving the
# pattern's files: one request per connection - the demo serves one; a second request on a connection meets an
# assert(0) of its own stream bookkeeping (set_id_status) - and its answer to HEAD, which carries the file's octets
# against RFC 9110 9.3.2 (the demo never reads the method), refused as malformed (H3_MESSAGE_ERROR on the stream,
# -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH) to the caller: a HEAD's answer has no content, as nghttp2 holds
# it). TLS 1.3 alone, as quictls.
#
# And (M5's client, C3d step 2) the upstream client - httpasm-upget (tests/interop/upget.c: a server that never
# listens, one upstream of one member, posts and uploads as a program, one KEY=VALUE line per request) - against
# servers written apart from ours. The peer "up_h2", its HTTP/2: nghttpd (nghttp2's own server, Debian's
# nghttp2-server), h2o and nginx serving the pattern's files, and httpasm-serve, each in the clear (h2c by prior
# knowledge) and over TLS 1.3 (h2 by ALPN, the chain validated), and nginx held to TLS 1.2: bodies of 0, 1, 16,384,
# 16,385 and 1,048,576 octets with every octet checked, HEAD, 32 requests at once on one connection, a whole POST
# and an upload in pieces - echoed by httpasm-serve -, every answer HTTP/2's (version=20). The peer "up_h3" (C4f), its
# HTTP/3: aioquic's server (tests/interop/h3serve.py) and OpenSSL 3.5.9's demo server, the chain validated - the same
# sizes and kinds of request, trailers, connections that resume the one before and send early data, both as aioquic's
# server saw them, a server that takes QUIC version 2 alone, and the race against TCP where only UDP answers.
#
# The peer "up_proxy" (C5), its way through a proxy, written apart from ours as well: squid (an HTTP proxy that reads requests and
# tunnels, in the clear and over TLS, with Basic credentials), tinyproxy (which closes after a refusal, where squid does not), microsocks
# (SOCKS 5 with a user name) and OpenSSH's ssh -D (SOCKS 4, 4a and 5), each in front of nginx - HTTP/1.1 and HTTP/2, in the clear and over TLS 1.3
# with the chain validated through the tunnel - and each with what it refuses: no credentials, wrong ones, a port that is not
# allowed, an origin that is not there. curl goes through each of them first: what it cannot do is the setup's fault, not ours.
#
# And (M4 step 12d) the server's HTTP/3 against the clients people run. The peer "browsers_h3": Chromium (its network
# stack's own QUIC and HTTP/3, Google's QUICHE, on BoringSSL) and Firefox (neqo on NSS) through Playwright
# (tests/interop/browser_h3.py) against httpasm-serve --h3 on, each trusting the test CA through an NSS database made for
# the run (nss_trusting: certutil, Debian's libnss3-tools) - neither engine's QUIC takes Playwright's ignoring of
# certificate errors, so the chain is verified as a browser verifies any: Chromium on QUIC from its first request
# (--origin-to-force-quic-on), Firefox learning HTTP/3 from the first load's Alt-Svc; then the page, a download, an
# upload echoed and 200 requests at once, each seen over HTTP/3 from both ends. The peer "curl_h3": curl 8.23.0 on
# ngtcp2 1.26.0 (QUIC, its crypto on OpenSSL 3.5.9's QUIC interface) and nghttp3 1.19.0, built here by
# tests/interop/curl/build.sh from tests/tools.sh's pins - the HTTP/3 curl most people run; neither the system's curl nor
# CI's speaks HTTP/3 - verifying the chain (--cacert): the page, 16 MiB, 5 MB echoed, 200 requests on one connection 50
# at a time, HTTP/3 learned from an HTTP/1.1 answer's Alt-Svc, resumption, 0-RTT and a spent ticket's refusal, every
# suite, every group OpenSSL 3.5.9 and the server share (the hybrids and the largest FFDHE ones among them, ClientHellos
# of two Initial packets) and each key kind's scheme. TLS 1.3 alone, as quictls.
#
# And (M5's client, C4g) .NET's own HTTP/3, both ways: the peer "dotnet_h3" (tests/interop/dotnet_h3.cs: HttpClient over
# SocketsHttpHandler against httpasm-serve, and Kestrel against httpasm-upget), which is Microsoft's msquic. Megabytes up
# and down, many requests at once, and both again through a relay that loses every fiftieth datagram (lossy.py): msquic
# sends new data before what it lost, so a receiver that holds less than it advertised stalls it for good, as our server
# did until 2026-12-23. It needs dotnet and libmsquic (Microsoft's package of that name, or its folder in HTTPASM_MSQUIC).
#
# And (M5's client, C5) gRPC over the HttpClient handler, the peer "dotnet_grpc": the suite's own classes HttpClientGrpcTests
# (grpc-dotnet's client on HttpAsmHandler against grpc-dotnet's server on Kestrel: every kind of call, failures, deadlines, cancels),
# HttpClientTrailerTests (the fields behind an answer, beside .NET's handler), HttpClientConversationTests (a server that answers
# while the request's content still goes, beside .NET's handler too) and HttpClientErrorCodeTests (the error code that ends a request,
# which a program hears from both handlers alike), run from the built suite where .NET finds a msquic:
# their HTTP/3 cases need one on Kestrel's side, and .NET's handler's, and the suite's own runs have none.
#
# And (2026-12-31) the ASP.NET Core server beside Kestrel over HTTP/3, the peer "kestrel_h3": the suite's own classes that ask both servers
# the same (AspNetCoreHttp3Tests, AspNetCoreSideBySideTests, AspNetCoreRequestsTests, AspNetCoreClientCertificatesTests,
# AspNetCoreSettingsTests, AspNetCoreStreamingTests, AspNetCoreSlowClientsTests), run from the built suite as well, for Kestrel's HTTP/3 stands on the same msquic.
#
# And (M5's client, C5) HTTP authentication, the peer "auth": httpasm-auth (tests/interop/auth.c: refused, it answers the strongest
# challenge, then sends requests under one nonce) against servers that judge every answer by code of their own - Apache's
# mod_auth_digest (MD5, qop=auth; it refuses a count that is not the next one, and proves with each answer that it knows the password
# too) and mod_auth_basic, lighttpd's mod_auth (MD5, SHA-256 and SHA-512-256, a choice of two), nginx's Basic and squid's Digest, a proxy that asks
# for each tunnel -, in the clear: a wrong password refused, a nonce grown old taken for one, user names that need quoting, a POST, and CONNECT.
#
# Usage: tests/interop/run.sh [Release|Debug] [PEER...]   (PEER: curl openssl gnutls bssl rustls
#   browsers nginx h2o quictls quicossl hqossl h3ossl nghttp aioquic aioquic_server ossl_server browsers_h3 curl_h3,
#   (M5's client, C3d step 2, C4f, C4g, C5) up_h2 up_h3 up_proxy dotnet_h3 dotnet_grpc auth, (2026-12-31) kestrel_h3,
#   default all; and schannel, only when named). HTTPASM_INTEROP_TLS (M3 step
#   10c) names the versions whose cases run: "1.3 1.2" (default), "1.3" (each peer's peer_*
#   function) or "1.2" (its tls12_*). HTTPASM_DOTNET_EXE: the schannel cases' dotnet.exe (default
#   /mnt/c/Program Files/dotnet/dotnet.exe). Output: ~/.cache/httpasm/interop/ (the programs, the
#   test PKI, each case's log in logs/). Exit status: 0 when no case failed (and, with
#   HTTPASM_REQUIRE_INTEROP=1, none was skipped). Runs on Linux (natively, or in WSL; schannel in
#   WSL alone).
# =============================================================================
set -uo pipefail

rustls_version=v/0.23.46                     # rustls's examples, a release tag
playwright_version=1.56.0                    # Playwright's Python package (and its browser builds)
aioquic_version=1.7.2                        # (M4 step 8b) the last aioquic whose client takes server push (1.8.0
                                             # removed it: its client sends no MAX_PUSH_ID and refuses push streams)
boringssl_commit=e9c7cc6aa4d3b755410958b2b9432b3e1e770956     # tests/bogo/run.sh's pin

config="Release"
if [ "${1:-}" = "Release" ] || [ "${1:-}" = "Debug" ]; then
  config="$1"
  shift
fi
peers=("$@")
[ "${#peers[@]}" -eq 0 ] && peers=(curl openssl gnutls bssl rustls browsers nginx h2o quictls quicossl hqossl h3ossl nghttp aioquic
                                   aioquic_server ossl_server browsers_h3 curl_h3 up_h2 up_h3 up_proxy dotnet_h3 dotnet_grpc kestrel_h3 auth)
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cache="${HTTPASM_CACHE:-$HOME/.cache/httpasm}"
work="$cache/interop"
lib="$here/src/HttpAsm/bin/$config/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "run.sh: $lib/libhttpasm.so is missing: build $config first" >&2; exit 2; }
require="${HTTPASM_REQUIRE_INTEROP:-0}"
# (M4 step 7c) The longest a server-in-process QUIC program (hqossl, h3ossl) may run before it is killed as hung: each
# takes some 10-20 s here (their transfers, a stop's grace at most); 600 s leaves CI's slower runners room many times
# over, and is still a tenth of what one hang cost a CI run before (its whole job: 120 minutes).
QUIC_PEER_SECONDS="${HTTPASM_QUIC_PEER_SECONDS:-600}"
# (10c) the versions whose cases run; anything but 1.3 and 1.2 in it is a usage error (a typo must
# not run no case and pass)
tls_versions="${HTTPASM_INTEROP_TLS:-1.3 1.2}"
for v in $tls_versions; do
  case "$v" in 1.3|1.2) ;; *) echo "run.sh: HTTPASM_INTEROP_TLS takes 1.3 and 1.2, not $v" >&2; exit 2 ;; esac
done
[ -n "${tls_versions// /}" ] || { echo "run.sh: HTTPASM_INTEROP_TLS names no version" >&2; exit 2; }
mkdir -p "$work/logs"
rm -f "$work"/logs/* "$work/ports"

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
# (M4 step 9d) and the HTTP/3 client's program, httpasm-h3get
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/h3get.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -o "$work/h3get" || exit 2
# (M5's client, C3d step 2) and the asynchronous upstream client as a program, httpasm-upget
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/upget.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$work/upget" || exit 2
# (M5's client, C5) and HTTP authentication as a program, httpasm-auth
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/auth.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -o "$work/auth" || exit 2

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
# Waits up to 20 s for its listening line, and when none came prints what the server said, so a CI
# log alone tells a slow start from a failed one: on 2026-12-10 main's run (48460825658) had one
# start pass the 5 s this waited before, and its case ran gnutls-cli against port 0 with nothing
# to show why (the same commit had passed on its CI branch).
start_serve() {
  # The file is emptied here, not by the background job's own ">": that job may begin behind this shell's first look, which then
  # reads the last server's line, and a port on which nobody listens any more (CI, 2026-12-27: four cases "Connection refused").
  : > "$work/serve.out"
  "$work/serve" --port 0 "$@" >> "$work/serve.out" 2>&1 &
  serve_pid=$!
  local i
  for i in $(seq 1 400); do grep -q listening "$work/serve.out" && break; sleep 0.05; done
  serve_port="$(sed -n 's/.*listening on [^ ]*:\([0-9]*\).*/\1/p' "$work/serve.out" | head -1)"
  if [ -z "$serve_port" ]; then
    echo "interop: httpasm-serve $* said no listening line within 20 s; its output:" >&2
    head -c 2000 "$work/serve.out" >&2
    echo >&2
  fi
}

# stop_serve: the server stopped (SIGTERM: it ends cleanly).
stop_serve() {
  [ -n "$serve_pid" ] && kill -TERM "$serve_pid" 2>/dev/null && wait "$serve_pid" 2>/dev/null
  serve_pid=""
}

# page_has NAME TEXT FILE: a case passing when FILE (a page httpasm-serve sent) holds TEXT.
page_has() { grep -q -- "$2" "$3"; result "$1" $? "the page did not say \"$2\": $(head -c 300 "$3" | tr '\n' ' ')"; }

# get_request: (10c) the HTTP/1.1 request the command-line clients send on standard input (s_client,
# gnutls-cli, bssl client): GET /, Connection: close so the server ends the exchange.
get_request() { printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; }

# held_request: (10c) get_request, the input then held open a second - for gnutls-cli over TLS 1.2,
# which sends close_notify at its input's end: TLS 1.2 has no half-close, so httpasm-serve answers a
# close_notify with its own at once and drops the requests it has not answered (RFC 5246 7.2.1, M3
# step 9d), and a request read together with the close_notify gets no page (seen on gnutls-cli -r's
# second connection, 2026-12-05). bssl client half-closes TCP instead (no close_notify); s_client
# -quiet and curl wait for the answer.
held_request() { get_request; sleep 1; }

# curl_page NAME TEXT CURL-ARGS...: (10c) one curl request whose page must hold TEXT. The page file
# is removed first: curl's -o writes nothing when the request fails, and an earlier case's page
# left there could pass this one (a suite's case on the default page naming the same suite). curl's
# own error goes to the case's log (-sS: no progress meter, the error shown).
curl_page() {
  local name="$1" text="$2" out="$work/curl.out"
  shift 2
  rm -f "$out"
  curl -sSk "$@" -o "$out" 2>"$(logname "$name")"
  [ -f "$out" ] || : > "$out"
  page_has "$name" "$text" "$out"
}

# refused NAME LOG PATTERN: (10c) a case passing when a connection that had to be refused was: LOG
# (the client's output) holds no page httpasm-serve sent ("over TLS") and matches PATTERN (an
# extended regular expression: the client's words for the alert).
refused() {
  ! grep -q "over TLS" "$2" && grep -qE -- "$3" "$2"
  result "$1" $? "$(tail -c 300 "$2" | tr '\n' ' ')"
}

# ---- a server peer of ours to talk to: a process on a free port, stopped after its cases
peer_pid=""

# free_port: a port that nobody holds and that this run has not had before (free_port.py says why both matter).
free_port() { python3 "$here/tests/interop/free_port.py" "$work/ports"; }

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

# ===== (M4 step 8) nghttp (nghttp2's client) against httpasm-serve: server push over HTTP/2
# nghttp_push NAME URL ARGS...: nghttp -nv against httpasm-serve's /push, passing when its account of the frames shows
# the promise - a PUSH_PROMISE (END_HEADERS) on its request's stream naming promised stream 2 and the promised :path -
# and the pushed response on stream 2 (200, its content-type and 6 octets of DATA ending the stream), then - nghttp
# without -v printing the bodies it took, the pushed one first and the page's after it on the same line - "body{}" and
# the page saying "pushed /pushed.css".
nghttp_push() {
  local name="$1" url="$2" log
  shift 2
  log="$(logname "$name")"
  timeout 20 nghttp -nv "$@" "$url" > "$log" 2>&1
  timeout 20 nghttp "$@" "$url" >> "$log" 2>&1
  grep -qE "recv PUSH_PROMISE frame <length=[0-9]+, flags=0x04, stream_id=[0-9]+>" "$log" \
    && grep -q "promised_stream_id=2)" "$log" && grep -q ":path: /pushed.css" "$log" \
    && grep -q "recv (stream_id=2) :status: 200" "$log" && grep -q "recv (stream_id=2) content-type: text/css" "$log" \
    && grep -q "recv DATA frame <length=6, flags=0x01, stream_id=2>" "$log" && grep -qx "body{}pushed /pushed.css" "$log"
  result "$name" $? "$(grep -E 'PUSH_PROMISE|stream_id=2|pushed' "$log" | head -c 500 | tr '\n' ' ')"
}

# nghttp_no_push NAME URL: nghttp --no-push (SETTINGS_ENABLE_PUSH 0) against /push: no PUSH_PROMISE, and the page says
# "pushed nothing" (RFC9113-6.5.2-2.4.1#1: the server promised nothing once it applied the setting).
nghttp_no_push() {
  local log
  log="$(logname "$1")"
  timeout 20 nghttp -nv --no-push "$2" > "$log" 2>&1
  timeout 20 nghttp --no-push "$2" >> "$log" 2>&1
  ! grep -q "PUSH_PROMISE" "$log" && grep -q "SETTINGS_ENABLE_PUSH(0x02):0" "$log" && grep -qx "pushed nothing" "$log"
  result "$1" $? "$(head -c 400 "$log" | tr '\n' ' ')"
}

peer_nghttp() {
  command -v nghttp >/dev/null || { skip nghttp "nghttp is not installed (nghttp2-client)"; return; }
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key"
  [ -n "$serve_port" ] || { result "nghttp: httpasm-serve started" 1; return; }
  nghttp_push "nghttp: a push over HTTP/2 over TLS 1.3" "https://localhost:$serve_port/push"
  nghttp_no_push "nghttp: no push once it is refused, over TLS 1.3" "https://localhost:$serve_port/push"
  stop_serve
  start_serve
  [ -n "$serve_port" ] || { result "nghttp: httpasm-serve started in the clear" 1; return; }
  nghttp_push "nghttp: a push over HTTP/2 in the clear (prior knowledge)" "http://127.0.0.1:$serve_port/push"
  nghttp_no_push "nghttp: no push once it is refused, in the clear" "http://127.0.0.1:$serve_port/push"
  stop_serve
}

# tls12_nghttp: (M4 step 8) push over HTTP/2 on TLS 1.2 - httpasm-serve held to TLS 1.2 (--versions 1.2): push is
# HTTP/2's, whatever carries it.
tls12_nghttp() {
  command -v nghttp >/dev/null || { skip "nghttp TLS 1.2" "nghttp is not installed (nghttp2-client)"; return; }
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --versions 1.2
  [ -n "$serve_port" ] || { result "nghttp: httpasm-serve started at TLS 1.2" 1; return; }
  nghttp_push "nghttp: a push over HTTP/2 over TLS 1.2" "https://localhost:$serve_port/push"
  stop_serve
}

# ===== (M4 step 8b) aioquic's HTTP/3 client against httpasm-serve: server push over HTTP/3
# peer_aioquic: aioquic at the pin above in a venv of the cache (installed when missing, as Playwright's is), then
# tests/interop/h3push.py against httpasm-serve --h3 on: two GET /push on one connection - each page answered, each
# promise taken (a PUSH_PROMISE on the page's stream, push IDs 0 then 1 within aioquic's MAX_PUSH_ID of 8, naming GET
# https://localhost:PORT/pushed.css) and each push stream read (200, text/css, "body{}"). aioquic's own HTTP/3 and QPACK
# read every frame of ours: the promise's section, the push stream's type and push ID, the pushed answer.
peer_aioquic() {
  local venv="$cache/aioquic-venv" log status line
  if [ ! -x "$venv/bin/python" ] || ! "$venv/bin/pip" show aioquic 2>/dev/null | grep -qx "Version: $aioquic_version"; then
    { [ -x "$venv/bin/python" ] || python3 -m venv "$venv"; } >/dev/null 2>&1 \
      && "$venv/bin/pip" install -q "aioquic==$aioquic_version" >/dev/null 2>&1 \
      || { skip aioquic "aioquic $aioquic_version could not be installed (python3 -m venv, pip)"; return; }
  fi
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --h3 on
  [ -n "$serve_port" ] || { result "aioquic: httpasm-serve started with HTTP/3" 1; return; }
  log="$(logname "aioquic: two pushes over HTTP/3")"
  timeout 60 "$venv/bin/python" "$here/tests/interop/h3push.py" 127.0.0.1 "$serve_port" "$pki/ca.crt" > "$log" 2>&1
  status=$?
  for line in "page 1: 200 pushed /pushed.css" "promise 0 on page 1: GET https localhost:$serve_port /pushed.css" \
      "push 0: 200 text/css body{}" "page 2: 200 pushed /pushed.css" \
      "promise 1 on page 2: GET https localhost:$serve_port /pushed.css" "push 1: 200 text/css body{}"; do
    grep -qx -- "$line" "$log" || { status=1; break; }
  done
  result "aioquic: two pushes over HTTP/3, push IDs 0 and 1" "$status" "$(tr '\n' ' ' < "$log" | head -c 500)"
  stop_serve
}

# ===== curl against httpasm-serve: HTTP/1.1 and HTTP/2, every suite and group its OpenSSL has
peer_curl() {
  command -v curl >/dev/null || { skip curl "curl is not installed"; return; }
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key"
  [ -n "$serve_port" ] || { result "curl: httpasm-serve started" 1; return; }
  local url="https://localhost:$serve_port"
  # (10c: through curl_page, which removes the last page first - the suite cases below once
  # could pass on this page, which names the library's first suite)
  curl_page "curl: HTTP/1.1 over TLS 1.3" "HTTP/1.1 over TLS 1.3" --tlsv1.3 --http1.1 "$url/"
  curl_page "curl: HTTP/2 over TLS 1.3 (ALPN h2)" "HTTP/2 over TLS 1.3" --tlsv1.3 --http2 "$url/"
  local size
  size="$(curl -sk --http2 "$url/bytes/1000000" -o /dev/null -w '%{size_download}' 2>/dev/null)"
  [ "$size" = 1000000 ]; result "curl: 1 MB over HTTP/2" $? "got $size octets"
  head -c 300000 /dev/urandom > "$work/body.bin"
  curl -sk --http2 --data-binary @"$work/body.bin" "$url/echo" -o "$work/echo.bin" 2>/dev/null
  cmp -s "$work/body.bin" "$work/echo.bin"; result "curl: 300 KB POST echoed over HTTP/2" $?
  local suite hex
  for suite in TLS_AES_128_GCM_SHA256:0x1301 TLS_AES_256_GCM_SHA384:0x1302 TLS_CHACHA20_POLY1305_SHA256:0x1303; do
    hex="${suite#*:}"
    curl_page "curl: suite ${suite%%:*}" "suite $hex" --tlsv1.3 --tls13-ciphers "${suite%%:*}" "$url/"
  done
  local group
  for group in X25519:0x001d X448:0x001e P-256:0x0017 P-384:0x0018 P-521:0x0019 ffdhe2048:0x0100 ffdhe3072:0x0101 \
               ffdhe4096:0x0102 ffdhe6144:0x0103 ffdhe8192:0x0104; do
    curl_page "curl: group ${group%%:*}" "group ${group#*:}" --tlsv1.3 --curves "${group%%:*}" "$url/"
  done
  stop_serve
  # (M4 step 7d) The HTTP/3 advertisement as a real client takes it: httpasm-serve serving HTTP/3 too (--h3 on)
  # advertises it on its HTTPS answers (Alt-Svc: h3=":PORT"; ma=86400), and curl - built with alt-svc (its
  # --version's Features), which records an h3 alternative whether or not it speaks HTTP/3 - saves what it parsed
  # into its alt-svc cache file (--alt-svc FILE): a line naming the origin's protocol, host and port, then "h3", the
  # same host and port. Over HTTP/1.1 and over HTTP/2: curl reads the header field on both (its HTTP/2 code takes
  # no ALTSVC frame, RFC 7838 4 - why the server sends the field there too, httpasm.h).
  if curl --version | grep -q -w alt-svc; then
    start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --h3 on
    [ -n "$serve_port" ] || { result "curl: httpasm-serve started with HTTP/3" 1; return; }
    local version alpn cache
    for version in http1.1:h1 http2:h2; do
      alpn="${version#*:}"
      cache="$work/altsvc-$alpn.txt"
      rm -f "$cache"
      curl -sk "--${version%%:*}" --alt-svc "$cache" "https://localhost:$serve_port/" -o /dev/null 2>/dev/null
      grep -q "^$alpn localhost $serve_port h3 localhost $serve_port " "$cache" 2>/dev/null
      result "curl: the HTTP/3 advertisement taken from an ${version%%:*} answer (its alt-svc cache)" $? \
        "the cache held: $(head -c 300 "$cache" 2>/dev/null | tr '\n' ' ')"
    done
    stop_serve
  else
    skip "curl: the HTTP/3 advertisement" "curl is built without alt-svc"
  fi
}

# tls12_curl: (M3 step 10c) curl held to TLS 1.2 (--tlsv1.2 --tls-max 1.2) against httpasm-serve
# offering both - HTTP/1.1 and HTTP/2 for each key kind, the kind's three TLS 1.2 suites, each
# curve - then curl offering both against httpasm-serve held to TLS 1.2 (its OpenSSL, a TLS 1.3
# client, refuses a ServerHello whose random ends in the downgrade sentinel), and curl held to TLS
# 1.3 refused by it (protocol_version: its OpenSSL's "tlsv1 alert protocol version").
tls12_curl() {
  command -v curl >/dev/null || { skip "curl (TLS 1.2)" "curl is not installed"; return; }
  local kind url suites suite group
  for kind in rsa ecdsa; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key"
    [ -n "$serve_port" ] || { result "curl: TLS 1.2 - httpasm-serve started ($kind certificate)" 1; return; }
    url="https://localhost:$serve_port"
    curl_page "curl: TLS 1.2 - HTTP/1.1 ($kind certificate)" "HTTP/1.1 over TLS 1.2" --tlsv1.2 --tls-max 1.2 --http1.1 "$url/"
    curl_page "curl: TLS 1.2 - HTTP/2 ($kind certificate, ALPN h2)" "HTTP/2 over TLS 1.2" --tlsv1.2 --tls-max 1.2 --http2 "$url/"
    # the suites of the key's kind: ECDHE_RSA's for RSA, ECDHE_ECDSA's for EC (the page names
    # TLS 1.2's code)
    suites="ECDHE-ECDSA-AES128-GCM-SHA256:0xc02b ECDHE-ECDSA-AES256-GCM-SHA384:0xc02c ECDHE-ECDSA-CHACHA20-POLY1305:0xcca9"
    [ "$kind" = rsa ] && suites="ECDHE-RSA-AES128-GCM-SHA256:0xc02f ECDHE-RSA-AES256-GCM-SHA384:0xc030 ECDHE-RSA-CHACHA20-POLY1305:0xcca8"
    for suite in $suites; do
      curl_page "curl: TLS 1.2 - suite ${suite%%:*}" "over TLS 1.2: suite ${suite#*:}," --tlsv1.2 --tls-max 1.2 \
        --ciphers "${suite%%:*}" "$url/"
    done
    stop_serve
  done
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key"
  url="https://localhost:$serve_port"
  for group in X25519:0x001d X448:0x001e P-256:0x0017 P-384:0x0018 P-521:0x0019; do
    curl_page "curl: TLS 1.2 - curve ${group%%:*}" "over TLS 1.2: suite 0x[0-9a-f]*, group ${group#*:}," \
      --tlsv1.2 --tls-max 1.2 --curves "${group%%:*}" "$url/"
  done
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --versions 1.2
  url="https://localhost:$serve_port"
  curl_page "curl: offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" "HTTP/2 over TLS 1.2" \
    --http2 "$url/"
  local log
  log="$(logname "curl-tls12-only-tls13-refused")"
  rm -f "$work/curl.out"
  curl -sSk --tlsv1.3 "$url/" -o "$work/curl.out" 2>"$log"
  # a page, which must not come, appended where refused() looks for one
  [ -f "$work/curl.out" ] && cat "$work/curl.out" >> "$log"
  refused "curl: held to TLS 1.3, refused by httpasm-serve held to TLS 1.2 (protocol_version)" "$log" "alert protocol version"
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
  # (M5's client, C3d step 1) RFC 9113 9.2.3-2#2: "HTTP/2 clients MUST treat a TLS post-handshake CertificateRequest
  # message as a connection error". s_server without -www, its stdin's "c" asking for post-handshake authentication
  # (SSL_verify_client_post_handshake) two seconds in, once the handshake is done; httpasm-peer offering h2, http/1.1
  # and post_handshake_auth. After h2 our client refuses the request (unexpected_message, ours: the connection error);
  # after http/1.1 it answers it, and s_server, which asked for no certificate in the handshake, verifies the chain
  # of our answer (its log read once it ended by itself, its stdin closed: killed, its buffered log would be lost).
  local alpn log
  for alpn in h2 http/1.1; do
    port="$(free_port)"
    log="$(logname "openssl-$tag-sserver-pha-${alpn//\//_}.server")"
    { sleep 2; printf 'c\n'; sleep 4; } | env $env_lib "$bin" s_server -accept "$port" -cert "$pki/rsa.crt" -key "$pki/rsa.key" \
      -tls1_3 -alpn "$alpn" > "$log" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    if [ "$alpn" = h2 ]; then
      peer_case "openssl $tag: httpasm-peer refuses s_server's post-handshake CertificateRequest after h2 (RFC 9113 9.2.3)" \
        "connected=1 alpn=h2 end=failed alert=10 alert_from=ours" --port "$port" --alpn h2,http/1.1 --post-auth on \
        --request none --quiet-ms 4000 --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
    else
      peer_case "openssl $tag: httpasm-peer answers s_server's post-handshake CertificateRequest after http/1.1" \
        "connected=1 alpn=http/1.1" --port "$port" --alpn h2,http/1.1 --post-auth on \
        --request none --quiet-ms 4000 --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
    fi
    timeout 15 tail --pid="$peer_pid" -f /dev/null 2>/dev/null     # s_server ends by itself once its stdin closes
    if [ "$alpn" = http/1.1 ]; then
      # (the leaf as each version prints it: 3.0's "CN = localhost", 3.5's "CN=localhost")
      grep -qE "^depth=0 CN ?= ?localhost" "$log" && grep -q "^SSL_do_handshake -> 1" "$log" && ! grep -qi "alert" "$log"
      result "openssl $tag: s_server verifies httpasm-peer's post-handshake certificate after http/1.1" $? \
        "$(grep -E 'depth=|do_handshake|alert' "$log" | head -c 300 | tr '\n' ' ')"
    fi
    stop_peer
  done
}

# tls12_openssl: (M3 step 10c) openssl_tls12 for each OpenSSL there is (openssl_versions).
tls12_openssl() {
  local entry tag bin env_lib
  for entry in $(openssl_versions); do
    tag="${entry%%:*}"; bin="${entry#*:}"; env_lib=""
    [ "$tag" != system ] && env_lib="LD_LIBRARY_PATH=$cache/openssl-3.5.9/prefix/lib64:$cache/openssl-3.5.9/prefix/lib"
    openssl_tls12 "$tag" "$bin" "$env_lib"
  done
}

# openssl_sclient TAG BINARY ENV LOG ARGS...: (10c) s_client to httpasm-serve (127.0.0.1, server name
# localhost) with ARGS, get_request on its input, everything it printed in LOG.
openssl_sclient() {
  local tag="$1" bin="$2" env_lib="$3" log="$4"
  shift 4
  get_request | env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" -servername localhost "$@" > "$log" 2>&1
}

# openssl_tls12 TAG BINARY ENV: (M3 step 10c) one OpenSSL over TLS 1.2, both ways - ENV its
# LD_LIBRARY_PATH assignment, "" for the system's.
#   s_client held to TLS 1.2 (-tls1_2) -> httpasm-serve offering both: each key kind (Ed25519
#     under ECDHE_ECDSA's suites, RFC 8422), each curve, a resumption by ticket; client
#     authentication - an ECDSA and an RSA certificate validated, a server-purpose one refused
#     (unsupported_certificate) and none refused (handshake_failure); the refusals - the suites RFC
#     9325 retires (static RSA, DHE, CBC: no suite shared, handshake_failure), a hello without the
#     extended master secret (-no_ems, 3.5.9's: handshake_failure, RFC 7627 5.3, 9325 3.5), a
#     renegotiation (a warning no_renegotiation, renegotiation_info answered: "Secure
#     Renegotiation IS supported"); and s_client offering both, then held to TLS 1.3, against
#     httpasm-serve held to TLS 1.2 (no sentinel; protocol_version).
#   httpasm-peer -> s_server held to TLS 1.2 (-tls1_2): each key kind, its chain validated (for
#     localhost and 127.0.0.1) and refused (another name: bad_certificate; no anchor held:
#     unknown_ca); each suite and curve; client authentication with an ECDSA and an RSA
#     certificate, and without one under -Verify (s_server's handshake_failure); a resumption by
#     ticket; a server without the extended master secret refused (3.5.9's -no_ems: ours,
#     handshake_failure).
openssl_tls12() {
  local tag="$1" bin="$2" env_lib="$3" log port kind expect g
  for kind in rsa ecdsa ed25519; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --alpn http/1.1
    log="$(logname "openssl-$tag-tls12-sclient-$kind")"
    openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -alpn http/1.1 -quiet
    case "$kind" in
      rsa) expect="HTTP/1.1 over TLS 1.2: suite 0xc02f," ;;
      ecdsa) expect="HTTP/1.1 over TLS 1.2: suite 0xc02b," ;;
      ed25519) expect="HTTP/1.1 over TLS 1.2: suite 0xc02b, group 0x[0-9a-f]*, scheme 0x0807" ;;  # Ed25519's own scheme
    esac
    page_has "openssl $tag: TLS 1.2 - s_client to httpasm-serve ($kind certificate)" "$expect" "$log"
    stop_serve
  done
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for g in X25519:0x001d X448:0x001e P-256:0x0017 P-384:0x0018 P-521:0x0019; do
    log="$(logname "openssl-$tag-tls12-group-${g%%:*}")"
    openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -groups "${g%%:*}" -quiet
    page_has "openssl $tag: TLS 1.2 - s_client curve ${g%%:*}" "over TLS 1.2: suite 0xc02f, group ${g#*:}," "$log"
  done
  log="$(logname "openssl-$tag-tls12-resume")"
  rm -f "$work/sess12.pem"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -sess_out "$work/sess12.pem" -quiet
  openssl_sclient "$tag" "$bin" "$env_lib" "$log.2" -tls1_2 -sess_in "$work/sess12.pem" -quiet
  cat "$log.2" >> "$log" && rm -f "$log.2"
  # (a resumed TLS 1.2 connection exchanged and signed nothing: no group, no scheme)
  page_has "openssl $tag: TLS 1.2 - s_client resumes with httpasm-serve's ticket (RFC 5077)" \
    "over TLS 1.2: suite 0xc02f, group 0x0000, scheme 0x0000, resumed" "$log"
  log="$(logname "openssl-$tag-tls12-retired-suites")"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -cipher AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES128-SHA -quiet
  refused "openssl $tag: TLS 1.2 - httpasm-serve refuses static RSA, DHE and CBC suites (handshake_failure)" "$log" \
    "alert number 40|handshake failure"
  if [ "$tag" != system ]; then
    # (-no_ems is 3.5.9's: the system's 3.0 has no such option)
    log="$(logname "openssl-$tag-tls12-no-ems")"
    openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -no_ems -quiet
    refused "openssl $tag: TLS 1.2 - httpasm-serve refuses a hello without the extended master secret (handshake_failure)" \
      "$log" "alert number 40|handshake failure"
  fi
  stop_serve
  # renegotiation on the echo server: the line before it, then "R" on a line of its own (s_client's
  # command - so not -quiet, whose -ign_eof turns the commands off), a second apart (the two in one
  # read would be sent as data); -state prints the alert's level. s_client ends the connection
  # itself after our warning (OpenSSL takes a refused renegotiation of its own as fatal).
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --echo on
  log="$(logname "openssl-$tag-tls12-renegotiation")"
  { printf 'before the renegotiation\n'; sleep 1; printf 'R\n'; sleep 1; } \
    | timeout 20 env $env_lib "$bin" s_client -connect "127.0.0.1:$serve_port" -servername localhost -tls1_2 -state > "$log" 2>&1
  grep -q "Secure Renegotiation IS supported" "$log" && grep -q "before the renegotiation" "$log" \
    && grep -q "alert read:warning:no renegotiation" "$log"
  result "openssl $tag: TLS 1.2 - httpasm-serve refuses s_client's renegotiation with a warning (renegotiation_info answered)" $? \
    "$(grep -E "Renegotiation|RENEGOTIAT|alert" "$log" | head -5 | tr '\n' ' ')"
  stop_serve
  # client authentication over TLS 1.2: TLS 1.2's CertificateRequest, the chain validated
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  for kind in client-ecdsa client-rsa; do
    log="$(logname "openssl-$tag-tls12-sclient-$kind")"
    openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -alpn http/1.1 -cert "$pki/$kind.leaf" -key "$pki/$kind.key" -quiet
    page_has "openssl $tag: TLS 1.2 - httpasm-serve validates s_client's ${kind#client-} certificate" "over TLS 1.2: .*client verified" "$log"
  done
  log="$(logname "openssl-$tag-tls12-sclient-foreign")"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -alpn http/1.1 -cert "$pki/ecdsa.leaf" -key "$pki/ecdsa.key" -quiet
  refused "openssl $tag: TLS 1.2 - httpasm-serve refuses s_client's server-purpose certificate (unsupported_certificate)" "$log" \
    "alert number 43|unsupported certificate"
  log="$(logname "openssl-$tag-tls12-sclient-none")"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_2 -alpn http/1.1 -quiet
  refused "openssl $tag: TLS 1.2 - httpasm-serve refuses s_client's empty certificate (handshake_failure)" "$log" \
    "alert number 40|handshake failure"
  stop_serve
  # httpasm-serve held to TLS 1.2: s_client offering both (OpenSSL, a TLS 1.3 client, checks the
  # ServerHello's random for the sentinel), then held to TLS 1.3 (protocol_version)
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --versions 1.2
  log="$(logname "openssl-$tag-tls12-only")"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -alpn http/1.1 -quiet
  page_has "openssl $tag: s_client offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" \
    "HTTP/1.1 over TLS 1.2" "$log"
  log="$(logname "openssl-$tag-tls12-only-tls13")"
  openssl_sclient "$tag" "$bin" "$env_lib" "$log" -tls1_3 -quiet
  refused "openssl $tag: s_client held to TLS 1.3, refused by httpasm-serve held to TLS 1.2 (protocol_version)" "$log" \
    "alert number 70|protocol version"
  stop_serve

  # httpasm-peer -> s_server held to TLS 1.2
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    env $env_lib "$bin" s_server -accept "$port" -cert "$pki/$kind.crt" -key "$pki/$kind.key" -tls1_2 -www -quiet \
      > "$(logname "openssl-$tag-tls12-sserver-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    case "$kind" in
      rsa) expect="suite=0xc02f" ;;
      ecdsa) expect="suite=0xc02b scheme=0x0403" ;;
      ed25519) expect="suite=0xc02b scheme=0x0807" ;;
    esac
    peer_case "openssl $tag: TLS 1.2 - httpasm-peer to s_server ($kind certificate)" "connected=1 version=0x0303 $expect" --port "$port"
    peer_case "openssl $tag: TLS 1.2 - httpasm-peer validates s_server's $kind chain" "connected=1 version=0x0303 verified=1" \
      --port "$port" --trust "$pki/ca.crt"
    peer_case "openssl $tag: TLS 1.2 - httpasm-peer validates s_server's $kind chain for 127.0.0.1" \
      "connected=1 version=0x0303 verified=1" --port "$port" --trust "$pki/ca.crt" --server-name none --identity 127.0.0.1
    if [ "$kind" = rsa ]; then
      # each suite (a TLS 1.3 suite offered brings its two TLS 1.2 twins; RSA's is taken) and curve
      local s
      for s in 0x1301:0xc02f 0x1302:0xc030 0x1303:0xcca8; do
        peer_case "openssl $tag: TLS 1.2 - httpasm-peer to s_server, suite ${s#*:}" "connected=1 version=0x0303 suite=${s#*:}" \
          --port "$port" --suites "${s%%:*}"
      done
      for g in 0x1d:0x001d 0x1e:0x001e 0x17:0x0017 0x18:0x0018 0x19:0x0019; do
        peer_case "openssl $tag: TLS 1.2 - httpasm-peer to s_server, curve ${g#*:}" "connected=1 version=0x0303 group=${g#*:}" \
          --port "$port" --groups "${g%%:*}" --shares 1
      done
    fi
    if [ "$kind" = ecdsa ]; then
      peer_fails "openssl $tag: TLS 1.2 - httpasm-peer refuses s_server's chain for another name" \
        "connected=0 alert=42 alert_from=ours" --port "$port" --trust "$pki/ca.crt" --server-name other.example
      peer_fails "openssl $tag: TLS 1.2 - httpasm-peer refuses s_server's chain under no anchor it holds" \
        "connected=0 alert=48 alert_from=ours" --port "$port" --trust "$pki/client-ecdsa.leaf"
    fi
    stop_peer
  done
  # client authentication (-Verify 1: a certificate required) and a resumption by ticket
  port="$(free_port)"
  env $env_lib "$bin" s_server -accept "$port" -cert "$pki/rsa.crt" -key "$pki/rsa.key" -tls1_2 -www -quiet \
    -Verify 1 -CAfile "$pki/ca.crt" > "$(logname "openssl-$tag-tls12-sserver-auth.server")" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  rm -f "$work/peer-session12.bin"
  peer_case "openssl $tag: TLS 1.2 - httpasm-peer authenticates to s_server -Verify (ECDSA client certificate)" \
    "connected=1 version=0x0303" --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" \
    --session-out "$work/peer-session12.bin"
  if [ -s "$work/peer-session12.bin" ]; then
    peer_case "openssl $tag: TLS 1.2 - httpasm-peer resumes with s_server's ticket (RFC 5077)" "connected=1 version=0x0303 resumed=2" \
      --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key" --session-in "$work/peer-session12.bin"
  else
    result "openssl $tag: TLS 1.2 - httpasm-peer got a session from s_server's ticket" 1
  fi
  peer_case "openssl $tag: TLS 1.2 - httpasm-peer authenticates to s_server -Verify (RSA client certificate)" \
    "connected=1 version=0x0303" --port "$port" --cert "$pki/client-rsa.crt" --key "$pki/client-rsa.key"
  # (no certificate: our empty Certificate, which s_server -Verify refuses - TLS 1.2's
  # handshake_failure, not TLS 1.3's certificate_required)
  peer_fails "openssl $tag: TLS 1.2 - s_server -Verify refuses httpasm-peer's empty certificate (handshake_failure)" \
    "connected=0 alert=40 alert_from=peer" --port "$port"
  stop_peer
  if [ "$tag" != system ]; then
    port="$(free_port)"
    env $env_lib "$bin" s_server -accept "$port" -cert "$pki/rsa.crt" -key "$pki/rsa.key" -tls1_2 -no_ems -www -quiet \
      > "$(logname "openssl-$tag-tls12-sserver-no-ems.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    peer_fails "openssl $tag: TLS 1.2 - httpasm-peer refuses a server without the extended master secret (handshake_failure)" \
      "connected=0 alert=40 alert_from=ours" --port "$port"
    stop_peer
  fi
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

# tls12_gnutls: (M3 step 10c) GnuTLS over TLS 1.2, both ways (its priority NORMAL with TLS 1.2
# alone).
#   gnutls-cli -> httpasm-serve offering both: each curve and suite, a resumption by ticket (-r),
#     client authentication (RSA, validated), a hello without the extended master secret refused
#     (%NO_SESSION_HASH: handshake_failure), renegotiation refused with a warning - and
#     gnutls-cli's default priority (TLS 1.3 first) against httpasm-serve held to TLS 1.2 (GnuTLS
#     checks the sentinel too).
#   httpasm-peer -> gnutls-serv held to TLS 1.2: each curve and suite, a ticket and its
#     resumption, its certificate request declined and answered (RSA), the chain validated, and a
#     server without the extended master secret refused (ours, handshake_failure).
tls12_gnutls() {
  command -v gnutls-cli >/dev/null && command -v gnutls-serv >/dev/null || { skip "gnutls (TLS 1.2)" "gnutls-bin is not installed"; return; }
  local log g s port base12="NORMAL:-VERS-ALL:+VERS-TLS1.2"
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for g in X25519:0x001d X448:0x001e SECP256R1:0x0017 SECP384R1:0x0018 SECP521R1:0x0019; do
    log="$(logname "gnutls-tls12-cli-group-${g%%:*}")"
    held_request | gnutls-cli --insecure --port "$serve_port" --priority "$base12:-GROUP-ALL:+GROUP-${g%%:*}" localhost > "$log" 2>&1
    page_has "gnutls: TLS 1.2 - gnutls-cli curve ${g%%:*}" "over TLS 1.2: suite 0x[0-9a-f]*, group ${g#*:}," "$log"
  done
  for s in AES-128-GCM:0xc02f AES-256-GCM:0xc030 CHACHA20-POLY1305:0xcca8; do
    log="$(logname "gnutls-tls12-cli-suite-${s%%:*}")"
    held_request | gnutls-cli --insecure --port "$serve_port" --priority "$base12:-CIPHER-ALL:+${s%%:*}" localhost > "$log" 2>&1
    page_has "gnutls: TLS 1.2 - gnutls-cli suite ${s%%:*}" "over TLS 1.2: suite ${s#*:}," "$log"
  done
  log="$(logname "gnutls-tls12-cli-resume")"
  # (the request on the second, resumed connection: -r's first only handshakes)
  held_request | gnutls-cli --insecure --port "$serve_port" --priority "$base12" -r localhost > "$log" 2>&1
  grep -q "This is a resumed session" "$log" && grep -q "over TLS 1.2: suite 0xc02f, group 0x0000, scheme 0x0000, resumed" "$log"
  result "gnutls: TLS 1.2 - gnutls-cli resumes with httpasm-serve's ticket (-r)" $? "$(grep -i -E "resum|over TLS" "$log" | head -3 | tr '\n' ' ')"
  log="$(logname "gnutls-tls12-cli-no-ems")"
  get_request | gnutls-cli --insecure --port "$serve_port" --priority "$base12:%NO_SESSION_HASH" localhost > "$log" 2>&1
  refused "gnutls: TLS 1.2 - httpasm-serve refuses a hello without the extended master secret (handshake_failure)" "$log" \
    "Received alert \[40\]"
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  log="$(logname "gnutls-tls12-cli-client-auth")"
  held_request | gnutls-cli --insecure --port "$serve_port" --priority "$base12" \
    --x509certfile "$pki/client-rsa.crt" --x509keyfile "$pki/client-rsa.key" localhost > "$log" 2>&1
  page_has "gnutls: TLS 1.2 - httpasm-serve validates gnutls-cli's RSA certificate" "over TLS 1.2: .*client verified" "$log"
  stop_serve
  # renegotiation on the echo server (--inline-commands' ^renegotiate^, a second after the first
  # line so its echo is read first - GnuTLS takes application data amid a handshake as an error).
  # Our refusal is a warning no_renegotiation, which GnuTLS takes as such: it resets the handshake
  # and gnutls-cli, retrying every non-fatal error, renegotiates again on the same connection -
  # each refused alike - until GnuTLS's own epochs run out (16, its "internal error"). Two warnings
  # at least prove the connection outlived a refusal; the output bounded in case a GnuTLS has no
  # such limit.
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --echo on
  log="$(logname "gnutls-tls12-cli-renegotiation")"
  { printf 'before the renegotiation\n'; sleep 1; printf '^renegotiate^\n'; sleep 2; } \
    | timeout 20 gnutls-cli --insecure --port "$serve_port" --priority "$base12" --inline-commands localhost 2>&1 | head -n 400 > "$log"
  # (every alert received the warning: no other, fatal or not, among them)
  local refusals
  refusals="$(grep -c "Received alert \[100\]" "$log")"
  [ "$refusals" -ge 2 ] && [ "$(grep -c "Received alert" "$log")" = "$refusals" ] && grep -q "before the renegotiation" "$log"
  result "gnutls: TLS 1.2 - httpasm-serve refuses gnutls-cli's renegotiations with a warning, the connection kept" $? \
    "$(grep -E "alert|before" "$log" | head -4 | tr '\n' ' ')"
  stop_serve
  # httpasm-serve held to TLS 1.2: gnutls-cli's default priority, TLS 1.3 first
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --versions 1.2
  log="$(logname "gnutls-tls12-only")"
  held_request | gnutls-cli --insecure --port "$serve_port" localhost > "$log" 2>&1
  page_has "gnutls: gnutls-cli offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" \
    "HTTP/1.1 over TLS 1.2" "$log"
  stop_serve

  # httpasm-peer -> gnutls-serv held to TLS 1.2
  port="$(free_port)"
  gnutls-serv --http --port "$port" --priority "$base12" --x509certfile "$pki/rsa.crt" --x509keyfile "$pki/rsa.key" \
    > "$(logname gnutls-tls12-serv.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  for g in 0x1d:0x001d 0x1e:0x001e 0x17:0x0017 0x18:0x0018 0x19:0x0019; do
    peer_case "gnutls: TLS 1.2 - httpasm-peer to gnutls-serv, curve ${g#*:}" "connected=1 version=0x0303 group=${g#*:}" \
      --port "$port" --groups "${g%%:*}" --shares 1
  done
  for s in 0x1301:0xc02f 0x1302:0xc030 0x1303:0xcca8; do
    peer_case "gnutls: TLS 1.2 - httpasm-peer to gnutls-serv, suite ${s#*:}" "connected=1 version=0x0303 suite=${s#*:}" \
      --port "$port" --suites "${s%%:*}"
  done
  rm -f "$work/peer-session12.bin"
  peer_case "gnutls: TLS 1.2 - httpasm-peer gets gnutls-serv's ticket" "connected=1 version=0x0303" --port "$port" \
    --session-out "$work/peer-session12.bin"
  if [ -s "$work/peer-session12.bin" ]; then
    peer_case "gnutls: TLS 1.2 - httpasm-peer resumes with it (RFC 5077)" "connected=1 version=0x0303 resumed=2" --port "$port" \
      --session-in "$work/peer-session12.bin"
  else
    result "gnutls: TLS 1.2 - httpasm-peer got a session from gnutls-serv's ticket" 1
  fi
  peer_case "gnutls: TLS 1.2 - httpasm-peer declines gnutls-serv's certificate request" "connected=1 version=0x0303" --port "$port"
  peer_case "gnutls: TLS 1.2 - httpasm-peer authenticates to gnutls-serv (RSA)" "connected=1 version=0x0303" --port "$port" \
    --cert "$pki/client-rsa.crt" --key "$pki/client-rsa.key"
  peer_case "gnutls: TLS 1.2 - httpasm-peer authenticates to gnutls-serv (ECDSA)" "connected=1 version=0x0303" --port "$port" \
    --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
  peer_case "gnutls: TLS 1.2 - httpasm-peer validates gnutls-serv's chain" "connected=1 version=0x0303 verified=1" --port "$port" \
    --trust "$pki/ca.crt"
  stop_peer
  port="$(free_port)"
  gnutls-serv --http --port "$port" --priority "$base12:%NO_SESSION_HASH" --x509certfile "$pki/rsa.crt" --x509keyfile "$pki/rsa.key" \
    > "$(logname gnutls-tls12-serv-no-ems.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  peer_fails "gnutls: TLS 1.2 - httpasm-peer refuses a server without the extended master secret (handshake_failure)" \
    "connected=0 alert=40 alert_from=ours" --port "$port"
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

# tls12_bssl: (M3 step 10c) BoringSSL's bssl over TLS 1.2, both ways: bssl client held to TLS 1.2
# (-max-version) against httpasm-serve offering both - its curves, a resumption (-test-resumption:
# two connections, the second offering the first's ticket) - and offering both against
# httpasm-serve held to TLS 1.2 (BoringSSL, a TLS 1.3 client, refuses the downgrade sentinel);
# httpasm-peer against bssl server held to TLS 1.2 - each key kind (Ed25519 too), its chain
# validated, a ticket and its resumption. Skipped when bssl cannot be built.
tls12_bssl() {
  local bssl
  bssl="$(bssl_build)" || { skip "bssl (TLS 1.2)" "bssl could not be built (cmake, ninja, go)"; return; }
  local log g port kind expect
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for g in X25519:0x001d P-256:0x0017 P-384:0x0018 P-521:0x0019; do
    log="$(logname "bssl-tls12-client-${g%%:*}")"
    get_request | timeout 10 "$bssl" client -connect "127.0.0.1:$serve_port" -server-name localhost -max-version tls1.2 \
      -curves "${g%%:*}" > "$log" 2>&1
    page_has "bssl: TLS 1.2 - client curve ${g%%:*}" "over TLS 1.2: suite 0x[0-9a-f]*, group ${g#*:}," "$log"
  done
  log="$(logname "bssl-tls12-client-resumption")"
  get_request | timeout 10 "$bssl" client -connect "127.0.0.1:$serve_port" -server-name localhost -max-version tls1.2 \
    -test-resumption > "$log" 2>&1
  grep -q "Resumed session: yes" "$log" && grep -q "over TLS 1.2: suite 0xc02f, group 0x0000, scheme 0x0000, resumed" "$log"
  result "bssl: TLS 1.2 - client resumes with httpasm-serve's ticket (-test-resumption)" $? \
    "$(grep -E "Resumed|over TLS" "$log" | head -3 | tr '\n' ' ')"
  stop_serve
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --versions 1.2
  log="$(logname "bssl-tls12-only")"
  get_request | timeout 10 "$bssl" client -connect "127.0.0.1:$serve_port" -server-name localhost > "$log" 2>&1
  page_has "bssl: client offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" \
    "HTTP/1.1 over TLS 1.2: suite 0xc02b," "$log"
  stop_serve
  # (-loop: bssl server takes one connection and exits without it - wait_port's probe is one)
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    timeout 60 "$bssl" server -accept "$port" -cert "$pki/$kind.crt" -key "$pki/$kind.key" -max-version tls1.2 -www -loop \
      > "$(logname "bssl-tls12-server-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    case "$kind" in
      rsa) expect="suite=0xc02f" ;;
      ecdsa) expect="suite=0xc02b scheme=0x0403" ;;
      ed25519) expect="suite=0xc02b scheme=0x0807" ;;
    esac
    rm -f "$work/peer-session12.bin"
    peer_case "bssl: TLS 1.2 - httpasm-peer validates bssl server's $kind chain" "connected=1 version=0x0303 $expect verified=1" \
      --port "$port" --trust "$pki/ca.crt" --session-out "$work/peer-session12.bin"
    if [ -s "$work/peer-session12.bin" ]; then
      peer_case "bssl: TLS 1.2 - httpasm-peer resumes with bssl server's ticket ($kind)" "connected=1 version=0x0303 resumed=2" \
        --port "$port" --session-in "$work/peer-session12.bin"
    else
      result "bssl: TLS 1.2 - httpasm-peer got a session from bssl server's ticket ($kind)" 1
    fi
    stop_peer
  done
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

# tls12_rustls: (M3 step 10c) rustls's examples over TLS 1.2, both ways: tlsclient-mio held to TLS
# 1.2 (--protover 1.2) against httpasm-serve offering both - each suite of each key kind, its key
# exchanges, client authentication (ECDSA) - and offering both against httpasm-serve held to TLS
# 1.2 (rustls, a TLS 1.3 client, refuses the downgrade sentinel); httpasm-peer against
# tlsserver-mio held to TLS 1.2 - each key kind (Ed25519 too), its chain validated, its tickets
# (--tickets: its session cache alone would resume by session id, which our client never offers)
# and their resumption, client authentication required. tlsclient-mio's --http sends HTTP/1.0,
# so its pages say "HTTP/1.0 over TLS 1.2"; the address is given, not localhost (see peer_rustls).
tls12_rustls() {
  local bin
  bin="$(rustls_build)" || { skip "rustls (TLS 1.2)" "rustls's examples could not be built (cargo)"; return; }
  local log host=127.0.0.1 kind s k port expect
  for kind in rsa ecdsa; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --alpn http/1.1
    local suites="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:0xc02b TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:0xc02c TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:0xcca9"
    [ "$kind" = rsa ] && suites="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:0xc02f TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:0xc030 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:0xcca8"
    for s in $suites; do
      log="$(logname "rustls-tls12-client-${s%%:*}")"
      timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.2 --suite "${s%%:*}" --insecure "$host" > "$log" 2>&1
      page_has "rustls: TLS 1.2 - tlsclient-mio suite ${s%%:*}" "over TLS 1.2: suite ${s#*:}," "$log"
    done
    stop_serve
  done
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  for k in X25519:0x001d secp256r1:0x0017 secp384r1:0x0018; do
    log="$(logname "rustls-tls12-client-${k%%:*}")"
    timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.2 --key-exchange "${k%%:*}" --insecure "$host" > "$log" 2>&1
    page_has "rustls: TLS 1.2 - tlsclient-mio key exchange ${k%%:*}" "over TLS 1.2: suite 0x[0-9a-f]*, group ${k#*:}," "$log"
  done
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  log="$(logname rustls-tls12-client-auth)"
  timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --protover 1.2 --insecure --auth-key "$pki/client-ecdsa.key" \
    --auth-certs "$pki/client-ecdsa.crt" "$host" > "$log" 2>&1
  page_has "rustls: TLS 1.2 - httpasm-serve validates tlsclient-mio's ECDSA certificate" "over TLS 1.2: .*client verified" "$log"
  stop_serve
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --versions 1.2
  log="$(logname rustls-tls12-only)"
  timeout 20 "$bin/tlsclient-mio" --http --port "$serve_port" --insecure "$host" > "$log" 2>&1
  page_has "rustls: tlsclient-mio offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" \
    "over TLS 1.2: suite 0xc02b," "$log"
  stop_serve
  for kind in rsa ecdsa ed25519; do
    port="$(free_port)"
    timeout 60 "$bin/tlsserver-mio" --port "$port" --certs "$pki/$kind.crt" --key "$pki/$kind.key" --protover 1.2 --tickets http \
      > "$(logname "rustls-tls12-server-$kind.server")" 2>&1 &
    peer_pid=$!
    wait_port "$port"
    case "$kind" in
      rsa) expect="suite=0xc02f" ;;
      ecdsa) expect="suite=0xc02b scheme=0x0403" ;;
      ed25519) expect="suite=0xc02b scheme=0x0807" ;;
    esac
    rm -f "$work/peer-session12.bin"
    peer_case "rustls: TLS 1.2 - httpasm-peer validates tlsserver-mio's $kind chain" "connected=1 version=0x0303 $expect verified=1" \
      --port "$port" --trust "$pki/ca.crt" --session-out "$work/peer-session12.bin"
    if [ -s "$work/peer-session12.bin" ]; then
      peer_case "rustls: TLS 1.2 - httpasm-peer resumes with tlsserver-mio's ticket ($kind)" "connected=1 version=0x0303 resumed=2" \
        --port "$port" --session-in "$work/peer-session12.bin"
    else
      result "rustls: TLS 1.2 - httpasm-peer got a session from tlsserver-mio's ticket ($kind)" 1
    fi
    stop_peer
  done
  port="$(free_port)"
  timeout 60 "$bin/tlsserver-mio" --port "$port" --certs "$pki/rsa.crt" --key "$pki/rsa.key" --protover 1.2 \
    --auth "$pki/ca.crt" --require-auth http > "$(logname rustls-tls12-server-auth.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port"
  peer_case "rustls: TLS 1.2 - httpasm-peer authenticates to tlsserver-mio --require-auth (ECDSA)" "connected=1 version=0x0303" \
    --port "$port" --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
  peer_case "rustls: TLS 1.2 - httpasm-peer authenticates to tlsserver-mio --require-auth (RSA)" "connected=1 version=0x0303" \
    --port "$port" --cert "$pki/client-rsa.crt" --key "$pki/client-rsa.key"
  stop_peer
}

# ===== the browsers' engines through Playwright: Chromium (BoringSSL) and Firefox (NSS)

# playwright_ready's outcome, kept for the run: "" (not tried yet), ready, or failed.
playwright_state=""

# playwright_ready NAME: (10c: taken out of peer_browsers, which tls12_browsers shares it with)
# Playwright's venv at the pin with its Chromium and Firefox builds, installed when missing - once
# per run: the outcome is kept, so the second peer asking neither installs again nor runs
# `playwright install` (with its system libraries' apt step) twice. Returns 1, NAME skipped, when
# they cannot be installed.
playwright_ready() {
  case "$playwright_state" in
    ready) return 0 ;;
    failed) skip "$1" "Playwright or its browsers could not be installed (see $(logname playwright-install))"; return 1 ;;
  esac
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
      || { playwright_state=failed; skip "$1" "Playwright could not be installed"; return 1; }
  fi
  "$venv/bin/python" -m playwright install "${deps[@]}" chromium firefox > "$(logname playwright-install)" 2>&1 \
    || { playwright_state=failed; skip "$1" "Playwright's browsers could not be installed"; return 1; }
  playwright_state=ready
}

peer_browsers() {
  playwright_ready browsers || return
  local venv="$cache/playwright-venv"
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key"
  local browser log
  for browser in chromium firefox; do
    log="$(logname "browser-$browser")"
    timeout 120 "$venv/bin/python" "$here/tests/interop/browser.py" "$browser" "https://localhost:$serve_port/" > "$log" 2>&1
    page_has "browsers: $browser loads httpasm-serve's page over HTTP/2" "HTTP/2 over TLS 1.3" "$log"
  done
  stop_serve
}

# tls12_browsers: (M3 step 10c) the browsers' engines over TLS 1.2, HTTP/2 on it (RFC 9113 9.2):
# Chromium and Firefox offering both against httpasm-serve held to TLS 1.2, each key kind - its
# ServerHello without the downgrade sentinel, which both check (BoringSSL and NSS as TLS 1.3
# clients) - and Firefox held to TLS 1.2 (browser.py's tls12: security.tls.version.max 3) against
# httpasm-serve offering both. No switch holds Chromium to TLS 1.2 (its --ssl-version-max is gone:
# Playwright 1.56's Chromium given it spoke TLS 1.3, 2026-12-05).
tls12_browsers() {
  playwright_ready "browsers (TLS 1.2)" || return
  local venv="$cache/playwright-venv" browser kind log
  for kind in ecdsa rsa; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --versions 1.2
    for browser in chromium firefox; do
      log="$(logname "browser-tls12-$browser-$kind")"
      timeout 120 "$venv/bin/python" "$here/tests/interop/browser.py" "$browser" "https://localhost:$serve_port/" > "$log" 2>&1
      page_has "browsers: $browser loads httpasm-serve held to TLS 1.2 over HTTP/2 ($kind certificate)" "HTTP/2 over TLS 1.2" "$log"
    done
    stop_serve
  done
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key"
  log="$(logname browser-tls12-firefox-held)"
  timeout 120 "$venv/bin/python" "$here/tests/interop/browser.py" firefox "https://localhost:$serve_port/" tls12 > "$log" 2>&1
  page_has "browsers: firefox held to TLS 1.2 loads httpasm-serve's page over HTTP/2" "HTTP/2 over TLS 1.2: suite 0xc02b," "$log"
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

# tls12_nginx: (M3 step 10c) nginx held to TLS 1.2 (ssl_protocols TLSv1.2; its ECDSA certificate,
# HTTP/2 on the listener - nginx 1.24's "listen ... http2", its "http2 on" being 1.25's) as a
# server to httpasm-peer: a GET, the chain validated, a ticket and its resumption, ALPN choosing h2.
tls12_nginx() {
  command -v nginx >/dev/null || { skip "nginx (TLS 1.2)" "nginx is not installed"; return; }
  local port d="$work/nginx"
  port="$(free_port)"
  mkdir -p "$d/tmp"
  cat > "$d/nginx12.conf" <<CONF
daemon off;
master_process off;
worker_processes 1;
pid $d/nginx12.pid;
error_log $d/error12.log;
events { worker_connections 64; }
http {
  access_log off;
  client_body_temp_path $d/tmp/body; proxy_temp_path $d/tmp/proxy; fastcgi_temp_path $d/tmp/fastcgi;
  uwsgi_temp_path $d/tmp/uwsgi; scgi_temp_path $d/tmp/scgi;
  server {
    listen 127.0.0.1:$port ssl http2;
    ssl_certificate $pki/ecdsa.crt;
    ssl_certificate_key $pki/ecdsa.key;
    ssl_protocols TLSv1.2;
    ssl_session_tickets on;
    location / { return 200 "nginx\n"; }
  }
}
CONF
  nginx -c "$d/nginx12.conf" > "$(logname nginx-tls12.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port" || { result "nginx: TLS 1.2 - started" 1 "$(tail -c 300 "$(logname nginx-tls12.server)") $(tail -c 300 "$d/error12.log" 2>/dev/null)"; stop_peer; return; }
  rm -f "$work/peer-session12.bin"
  peer_case "nginx: TLS 1.2 - httpasm-peer GET" "connected=1 version=0x0303 suite=0xc02b first_line=HTTP/1.1~200~OK" --port "$port" \
    --session-out "$work/peer-session12.bin"
  peer_case "nginx: TLS 1.2 - httpasm-peer validates nginx's chain" "connected=1 version=0x0303 verified=1 first_line=HTTP/1.1~200~OK" \
    --port "$port" --trust "$pki/ca.crt"
  if [ -s "$work/peer-session12.bin" ]; then
    peer_case "nginx: TLS 1.2 - httpasm-peer resumes with nginx's ticket" "connected=1 version=0x0303 resumed=2 first_line=HTTP/1.1~200~OK" \
      --port "$port" --session-in "$work/peer-session12.bin"
  else
    result "nginx: TLS 1.2 - httpasm-peer got a session from nginx's ticket" 1
  fi
  peer_case "nginx: TLS 1.2 - httpasm-peer offering h2 and http/1.1 (nginx chooses h2)" "connected=1 version=0x0303 alpn=h2" \
    --port "$port" --alpn h2,http/1.1 --request none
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

# tls12_h2o: (M3 step 10c) h2o held to TLS 1.2 as a server to httpasm-peer: a GET, the chain
# validated, a ticket and its resumption, ALPN choosing h2. h2o 2.2.5's own max-version (and
# maximum-version) left it speaking TLS 1.3 (2026-12-05), so OpenSSL holds it: OPENSSL_CONF names
# a configuration whose system_default section sets MaxProtocol, which every SSL_CTX the process
# makes takes (OpenSSL 1.1.0+ loads the configuration by default).
tls12_h2o() {
  command -v h2o >/dev/null || { skip "h2o (TLS 1.2)" "h2o is not installed"; return; }
  local port d="$work/h2o"
  port="$(free_port)"
  mkdir -p "$d/www"
  echo "h2o" > "$d/www/index.html"
  cat > "$d/tls12.cnf" <<'CNF'
openssl_conf = default_conf
[default_conf]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
MaxProtocol = TLSv1.2
CNF
  cat > "$d/h2o12.conf" <<CONF
listen:
  host: 127.0.0.1
  port: $port
  ssl:
    certificate-file: $pki/rsa.crt
    key-file: $pki/rsa.key
pid-file: $d/h2o12.pid
error-log: $d/error12.log
hosts:
  default:
    paths:
      /:
        file.dir: $d/www
CONF
  OPENSSL_CONF="$d/tls12.cnf" h2o -c "$d/h2o12.conf" > "$(logname h2o-tls12.server)" 2>&1 &
  peer_pid=$!
  wait_port "$port" || { result "h2o: TLS 1.2 - started" 1 "$(tail -c 300 "$d/error12.log" 2>/dev/null)"; stop_peer; return; }
  rm -f "$work/peer-session12.bin"
  peer_case "h2o: TLS 1.2 - httpasm-peer GET" "connected=1 version=0x0303 suite=0xc02f first_line=HTTP/1.1~200~OK" --port "$port" \
    --session-out "$work/peer-session12.bin"
  peer_case "h2o: TLS 1.2 - httpasm-peer validates h2o's chain" "connected=1 version=0x0303 verified=1 first_line=HTTP/1.1~200~OK" \
    --port "$port" --trust "$pki/ca.crt"
  if [ -s "$work/peer-session12.bin" ]; then
    peer_case "h2o: TLS 1.2 - httpasm-peer resumes with h2o's ticket" "connected=1 version=0x0303 resumed=2 first_line=HTTP/1.1~200~OK" \
      --port "$port" --session-in "$work/peer-session12.bin"
  else
    result "h2o: TLS 1.2 - httpasm-peer got a session from h2o's ticket" 1
  fi
  peer_case "h2o: TLS 1.2 - httpasm-peer offering h2 and http/1.1 (h2o chooses h2)" "connected=1 version=0x0303 alpn=h2" \
    --port "$port" --alpn h2,http/1.1 --request none
  stop_peer
}

# ===== (M3 step 10c) Windows' SChannel, from WSL through its interop: curl.exe and .NET's SslStream
# (tests/interop/schannel.cs) - only when the peer "schannel" is named

# The Windows side's programs, set by schannel_tools: dotnet.exe, Windows' own curl.exe (its TLS is
# SChannel's, where Git's or another curl.exe would bring its own), schannel.cs's Windows path.
dotnet_exe=""; curl_exe=""; schannel_cs=""

# schannel_tools: sets the Windows side's programs. Returns 1 when this is not WSL on Windows with
# its interop (no wslpath, dotnet.exe or curl.exe), or the relay's tools are missing (socat, ss).
schannel_tools() {
  dotnet_exe="${HTTPASM_DOTNET_EXE:-/mnt/c/Program Files/dotnet/dotnet.exe}"
  curl_exe="/mnt/c/Windows/System32/curl.exe"
  [ -x "$dotnet_exe" ] && [ -x "$curl_exe" ] && command -v wslpath >/dev/null && command -v socat >/dev/null \
    && command -v ss >/dev/null || return 1
  schannel_cs="$(wslpath -w "$here/tests/interop/schannel.cs")"
}

# winpath FILE: FILE's path for a Windows program (\\wsl.localhost\... for WSL's own file system).
winpath() { wslpath -w "$1"; }

# schannel LOG ARGS...: schannel.cs on Windows (dotnet.exe through WSL's interop) with ARGS, its
# output - carriage returns dropped - in LOG. Run again once, its first output kept in LOG above
# the second's, when it found nothing listening within its 15 s: WSL's forwarding of Windows'
# loopback missed a new listener once in 80 cases (2026-12-05), the next attempt reaching it - the
# environment's, not a TLS outcome. Returns its (last) exit status (0 exchanged, 1 failed).
schannel() {
  local log="$1"
  shift
  "$dotnet_exe" run --file "$schannel_cs" -- "$@" 2>&1 | tr -d '\r' > "$log"
  local status="${PIPESTATUS[0]}"
  if grep -q "^error=TimeoutException: nothing listened" "$log"; then
    echo "(run.sh: WSL's forwarding not there yet: once more)" >> "$log"
    "$dotnet_exe" run --file "$schannel_cs" -- "$@" 2>&1 | tr -d '\r' >> "$log"
    status="${PIPESTATUS[0]}"
  fi
  return "$status"
}

# schannel_client NAME TEXT ARGS...: schannel.cs's client mode against the running httpasm-serve
# (ARGS after the port: the versions, then its options); passes when it exits 0 and its output (the
# protocol=, cipher= and verified= lines, then the pages) holds TEXT.
schannel_client() {
  local name="$1" text="$2" log
  shift 2
  log="$(logname "$name")"
  schannel "$log" client "$serve_port" "$@"
  local status=$?
  grep -q -- "$text" "$log" && [ "$status" = 0 ]
  result "$name" $? "exit $status: $(tr '\n' ' ' < "$log" | head -c 400)"
}

# wait_listen PORT [SECONDS]: until something listens on 127.0.0.1:PORT (SECONDS at most, default
# 10), seen in the socket table - not by connecting, which the relay would take as its one
# connection (wait_port's probe). Returns 0 when it does.
wait_listen() {
  local i
  for i in $(seq 1 $(( ${2:-10} * 20 ))); do
    ss -Hltn "sport = :$1" | grep -q . && return 0
    sleep 0.05
  done
  return 1
}

# schannel_server NAME EXPECT WINDOWS VERSIONS KIND [SERVER-OPTION...] -- PEER-ARGS...: httpasm-peer
# against SChannel's server, one connection. A socat relay listens on a free port; schannel.cs's
# server mode (VERSIONS, the test PKI's KIND chain and key, the options) connects to it from
# Windows, then the relay listens on a second port, where httpasm-peer connects with PEER-ARGS (its
# port added). Two verdicts: ours (EXPECT, its KEY=VALUE lines: peer_case, or peer_fails when
# EXPECT holds connected=0 or status=1 - a connection that must fail) and SChannel's account
# (WINDOWS: its KEY=VALUE lines, space-separated, "~" for a space; status=1 among them when
# schannel.cs must fail - a refusal - else it must exit 0).
schannel_server() {
  local name="$1" expect="$2" windows="$3" versions="$4" kind="$5"
  shift 5
  local options=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do options+=("$1"); shift; done
  [ "${1:-}" = -- ] && shift
  local first second relay windows_pid log kv
  first="$(free_port)"; second="$(free_port)"
  socat "TCP-LISTEN:$first,bind=127.0.0.1,reuseaddr" "TCP-LISTEN:$second,bind=127.0.0.1,reuseaddr" \
    > "$(logname "$name.relay")" 2>&1 &
  relay=$!
  wait_listen "$first" || { result "$name" 1 "the relay never listened"; kill "$relay" 2>/dev/null; return; }
  log="$(logname "$name.windows")"
  schannel "$log" server "$first" "$versions" "$(winpath "$pki/$kind.crt")" "$(winpath "$pki/$kind.key")" "${options[@]}" &
  windows_pid=$!
  # (the relay listens on the second port once SChannel's connection reached the first: up to
  # schannel()'s two attempts of 15 s, and dotnet.exe's start before each)
  if wait_listen "$second" 40; then
    # (a refusal - ours or SChannel's - ends the connection: httpasm-peer must exit 1 then. A
    # client certificate the server refuses comes back as SChannel's alert after the handshake,
    # in both versions - .NET judges the client's chain once SChannel completed the handshake
    # (2026-12-05: TLS 1.2's Finished came first, then alert 48) - so httpasm-peer may say
    # connected=1, with no data, which peer_fails takes as a failure too)
    local fails=0 our=()
    for kv in $expect; do
      case "$kv" in
        status=1) fails=1 ;;
        connected=0) fails=1; our+=("$kv") ;;
        *) our+=("$kv") ;;
      esac
    done
    if [ "$fails" = 1 ]; then
      peer_fails "$name" "${our[*]}" --port "$second" "$@"
    else
      peer_case "$name" "${our[*]}" --port "$second" "$@"
    fi
  else
    result "$name" 1 "SChannel's server never reached the relay: $(tr '\n' ' ' < "$log" | head -c 300)"
  fi
  # (SChannel's server ends with its connection; the relay's end ends it otherwise)
  kill "$relay" 2>/dev/null
  wait "$relay" 2>/dev/null
  wait "$windows_pid"
  local status=$? want=0
  for kv in $windows; do
    [ "$kv" = status=1 ] && { want=1; continue; }
    kv="${kv//\~/ }"
    grep -qx -- "$kv" "$log" || { result "$name (SChannel's account)" 1 "no $kv in: $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  [ "$status" = "$want" ]
  result "$name (SChannel's account)" $? "exit $status (wanted $want): $(tr '\n' ' ' < "$log" | head -c 400)"
}

# peer_schannel: TLS 1.3 with SChannel - Windows' curl.exe and SslStream against httpasm-serve (each
# key kind, the chain validated by Windows' chain engine, a resumption from SChannel's session
# cache, client certificates validated by ours), and httpasm-peer against SslStream's server
# (each key kind, its chain validated by ours, ours validated by SChannel's).
peer_schannel() {
  schannel_tools || { skip schannel "not WSL on Windows with its interop (dotnet.exe, curl.exe, wslpath), or no socat or ss"; return; }
  local kind log ca
  ca="$(winpath "$pki/ca.crt")"
  for kind in rsa ecdsa; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --alpn http/1.1
    log="$(logname "schannel-curl-$kind")"
    # (--retry-connrefused: WSL's forwarding of a listener it just saw takes a moment)
    "$curl_exe" -sSk --tlsv1.3 --retry 5 --retry-connrefused --retry-delay 1 "https://localhost:$serve_port/" 2>&1 | tr -d '\r' > "$log"
    page_has "schannel: curl.exe to httpasm-serve over TLS 1.3 ($kind certificate)" "HTTP/1.1 over TLS 1.3" "$log"
    schannel_client "schannel: SslStream to httpasm-serve over TLS 1.3 ($kind), its chain validated by Windows" \
      "^verified=1" 1.3 --trust "$ca"
    stop_serve
  done
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  schannel_client "schannel: SslStream resumes with httpasm-serve's TLS 1.3 ticket" \
    "over TLS 1.3: suite 0x[0-9a-f]*, group 0x[0-9a-f]*, scheme 0x[0-9a-f]*, resumed" 1.3 --resume
  schannel_client "schannel: SslStream offering TLS 1.3 and 1.2 speaks TLS 1.3" "^protocol=Tls13" both
  # the control: Windows' validation is no formality - under an anchor that did not issue the chain
  # (a client's leaf) it refuses, and the handshake with it
  log="$(logname "schannel-foreign-anchor")"
  schannel "$log" client "$serve_port" 1.3 --trust "$(winpath "$pki/client-ecdsa.leaf")"
  refused "schannel: Windows refuses httpasm-serve's chain under an anchor that did not issue it (the control)" "$log" \
    "error=.*RemoteCertificateValidationCallback"
  stop_serve
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  for kind in client-ecdsa client-rsa; do
    schannel_client "schannel: httpasm-serve validates SslStream's ${kind#client-} certificate over TLS 1.3" \
      "over TLS 1.3: .*client verified" 1.3 --cert "$(winpath "$pki/$kind.leaf")" --key "$(winpath "$pki/$kind.key")"
  done
  stop_serve
  for kind in rsa ecdsa; do
    schannel_server "schannel: httpasm-peer to SslStream's server over TLS 1.3 ($kind), its chain validated" \
      "connected=1 version=0x0304 verified=1 first_line=HTTP/1.1~200~OK" "protocol=Tls13 client_certificate=none" 1.3 "$kind" \
      -- --trust "$pki/ca.crt"
  done
  schannel_server "schannel: SslStream's server validates httpasm-peer's certificate over TLS 1.3" \
    "connected=1 version=0x0304 first_line=HTTP/1.1~200~OK" "protocol=Tls13 client_verified=1" 1.3 rsa \
    --client-auth --client-trust "$ca" -- --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
  schannel_server "schannel: httpasm-peer to SslStream's server offering TLS 1.3 and 1.2 speaks TLS 1.3" \
    "connected=1 version=0x0304" "protocol=Tls13" both rsa --
  # the refusals, both ways: ours of SChannel's chain under an anchor that did not issue it
  # (unknown_ca), SChannel's of our server-purpose certificate offered as a client's
  schannel_server "schannel: httpasm-peer refuses SslStream's chain under no anchor it holds over TLS 1.3" \
    "connected=0 alert=48 alert_from=ours" "status=1" 1.3 rsa -- --trust "$pki/client-ecdsa.leaf"
  schannel_server "schannel: SslStream's server refuses httpasm-peer's server-purpose certificate over TLS 1.3" \
    "status=1 alert_from=peer" "status=1" 1.3 rsa --client-auth --client-trust "$ca" -- --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key"
}

# tls12_schannel: TLS 1.2 with SChannel - curl.exe and SslStream held to TLS 1.2 against
# httpasm-serve (each key kind, the chain validated by Windows, a resumption by ticket, client
# certificates), SslStream offering both against httpasm-serve held to TLS 1.2 (SChannel, a TLS 1.3
# client, checks the downgrade sentinel) and held to TLS 1.3 refused by it (SChannel's
# SEC_E_UNSUPPORTED_FUNCTION, "The function requested is not supported", for protocol_version);
# httpasm-peer against SslStream's server held to TLS 1.2 (each key kind, both chains validated).
tls12_schannel() {
  schannel_tools || { skip "schannel (TLS 1.2)" "not WSL on Windows with its interop (dotnet.exe, curl.exe, wslpath), or no socat or ss"; return; }
  local kind log ca expect
  ca="$(winpath "$pki/ca.crt")"
  for kind in rsa ecdsa; do
    start_serve --cert "$pki/$kind.crt" --key "$pki/$kind.key" --alpn http/1.1
    log="$(logname "schannel-tls12-curl-$kind")"
    "$curl_exe" -sSk --tlsv1.2 --tls-max 1.2 --retry 5 --retry-connrefused --retry-delay 1 "https://localhost:$serve_port/" 2>&1 \
      | tr -d '\r' > "$log"
    page_has "schannel: TLS 1.2 - curl.exe to httpasm-serve ($kind certificate)" "HTTP/1.1 over TLS 1.2" "$log"
    expect="over TLS 1.2: suite 0xc02b,"
    [ "$kind" = rsa ] && expect="over TLS 1.2: suite 0xc02f,"
    schannel_client "schannel: TLS 1.2 - SslStream to httpasm-serve ($kind), its chain validated by Windows" "$expect" \
      1.2 --trust "$ca"
    stop_serve
  done
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1
  schannel_client "schannel: TLS 1.2 - SslStream resumes with httpasm-serve's ticket (RFC 5077)" \
    "over TLS 1.2: suite 0xc02f, group 0x0000, scheme 0x0000, resumed" 1.2 --resume
  stop_serve
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --alpn http/1.1 --client-auth require --client-trust "$pki/ca.crt"
  for kind in client-ecdsa client-rsa; do
    schannel_client "schannel: TLS 1.2 - httpasm-serve validates SslStream's ${kind#client-} certificate" \
      "over TLS 1.2: .*client verified" 1.2 --cert "$(winpath "$pki/$kind.leaf")" --key "$(winpath "$pki/$kind.key")"
  done
  stop_serve
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --alpn http/1.1 --versions 1.2
  schannel_client "schannel: SslStream offering TLS 1.3 and 1.2 to httpasm-serve held to TLS 1.2 (no downgrade sentinel)" \
    "HTTP/1.1 over TLS 1.2" both
  log="$(logname "schannel-tls12-only-tls13")"
  schannel "$log" client "$serve_port" 1.3
  refused "schannel: SslStream held to TLS 1.3, refused by httpasm-serve held to TLS 1.2 (protocol_version)" "$log" \
    "error=.*The function requested is not supported"
  stop_serve
  for kind in rsa ecdsa; do
    schannel_server "schannel: TLS 1.2 - httpasm-peer to SslStream's server ($kind), its chain validated" \
      "connected=1 version=0x0303 verified=1 first_line=HTTP/1.1~200~OK" "protocol=Tls12 client_certificate=none" 1.2 "$kind" \
      -- --trust "$pki/ca.crt"
  done
  schannel_server "schannel: TLS 1.2 - SslStream's server validates httpasm-peer's certificate" \
    "connected=1 version=0x0303 first_line=HTTP/1.1~200~OK" "protocol=Tls12 client_verified=1" 1.2 rsa \
    --client-auth --client-trust "$ca" -- --cert "$pki/client-ecdsa.crt" --key "$pki/client-ecdsa.key"
  schannel_server "schannel: TLS 1.2 - httpasm-peer refuses SslStream's chain under no anchor it holds" \
    "connected=0 alert=48 alert_from=ours" "status=1" 1.2 rsa -- --trust "$pki/client-ecdsa.leaf"
  schannel_server "schannel: TLS 1.2 - SslStream's server refuses httpasm-peer's server-purpose certificate" \
    "status=1 alert_from=peer" "status=1" 1.2 rsa --client-auth --client-trust "$ca" -- --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key"
}

# ===== (M4 step 3) OpenSSL 3.5's interface for third-party QUIC stacks against our TLS QUIC mode
# peer_quictls: tests/interop/quictls.c built against the Release library and the static OpenSSL
# 3.5.9 (its codecs' libraries after it: that build links zlib, Brotli and zstd into libcrypto),
# then run; each "case NAME ok" or "case NAME fail WHY" line it prints is a case's verdict. Skipped
# when OpenSSL 3.5.9 is not built (tests/run-linux.sh builds it first; CI does).
peer_quictls() {
  local prefix="$cache/openssl-3.5.9/prefix" deps="$cache/openssl-3.5.9/deps/lib" ossl_lib log status line rest seen=0
  ossl_lib="$prefix/lib64"
  [ -f "$ossl_lib/libssl.a" ] || ossl_lib="$prefix/lib"
  if [ ! -f "$ossl_lib/libssl.a" ]; then
    skip "quictls" "OpenSSL 3.5.9 is not built (tests/interop/openssl/build.sh)"
    return
  fi
  log="$(logname quictls-build)"
  if ! cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" -I "$prefix/include" \
      "$here/tests/interop/quictls.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" \
      "$ossl_lib/libssl.a" "$ossl_lib/libcrypto.a" -L "$deps" -lz -lbrotlienc -lbrotlidec -lbrotlicommon -lzstd \
      -lpthread -ldl -lm -o "$work/quictls" > "$log" 2>&1; then
    result "quictls: the program builds" 1 "$(head -c 300 "$log" | tr '\n' ' ')"
    return
  fi
  log="$(logname quictls)"
  "$work/quictls" > "$log" 2>&1
  status=$?
  while IFS= read -r line; do
    case "$line" in
      "case "*) ;;
      *) continue ;;
    esac
    seen=$((seen + 1))
    rest="${line#case }"
    if [ "${rest% ok}" != "$rest" ]; then
      result "${rest% ok}" 0
    else
      result "${rest%% fail *}" 1 "${rest#* fail }"
    fi
  done < "$log"
  # (no case line at all, or a setup failure after some: the program's own verdict)
  if [ "$seen" -eq 0 ] || [ "$status" -gt 1 ]; then
    result "quictls: the program ran its cases" 1 "exit $status: $(head -c 300 "$log" | tr '\n' ' ')"
  fi
}

# tls12_quictls: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_quictls() { :; }

# ===== (M4 step 4a-2) OpenSSL 3.5's QUIC stack against our QUIC connection
# peer_quicossl: tests/interop/quicossl.c built as quictls.c is (the Release library, the static
# OpenSSL 3.5.9 and its codecs' libraries), then run; each "case NAME ok" or "case NAME fail WHY"
# line it prints is a case's verdict. Skipped when OpenSSL 3.5.9 is not built.
peer_quicossl() {
  local prefix="$cache/openssl-3.5.9/prefix" deps="$cache/openssl-3.5.9/deps/lib" ossl_lib log status line rest seen=0
  ossl_lib="$prefix/lib64"
  [ -f "$ossl_lib/libssl.a" ] || ossl_lib="$prefix/lib"
  if [ ! -f "$ossl_lib/libssl.a" ]; then
    skip "quicossl" "OpenSSL 3.5.9 is not built (tests/interop/openssl/build.sh)"
    return
  fi
  log="$(logname quicossl-build)"
  if ! cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" -I "$prefix/include" \
      "$here/tests/interop/quicossl.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" \
      "$ossl_lib/libssl.a" "$ossl_lib/libcrypto.a" -L "$deps" -lz -lbrotlienc -lbrotlidec -lbrotlicommon -lzstd \
      -lpthread -ldl -lm -o "$work/quicossl" > "$log" 2>&1; then
    result "quicossl: the program builds" 1 "$(head -c 300 "$log" | tr '\n' ' ')"
    return
  fi
  log="$(logname quicossl)"
  "$work/quicossl" > "$log" 2>&1
  status=$?
  while IFS= read -r line; do
    case "$line" in
      "case "*) ;;
      *) continue ;;
    esac
    seen=$((seen + 1))
    rest="${line#case }"
    if [ "${rest% ok}" != "$rest" ]; then
      result "${rest% ok}" 0
    else
      result "${rest%% fail *}" 1 "${rest#* fail }"
    fi
  done < "$log"
  # (no case line at all, or a setup failure after some: the program's own verdict)
  if [ "$seen" -eq 0 ] || [ "$status" -gt 1 ]; then
    result "quicossl: the program ran its cases" 1 "exit $status: $(head -c 300 "$log" | tr '\n' ' ')"
  fi
}

# tls12_quicossl: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_quicossl() { :; }

# ===== (M4 step 6b) OpenSSL 3.5's QUIC client against our server's datapath and hq-interop
# peer_hqossl: tests/interop/hqossl.c built as quicossl.c is (the Release library, the static
# OpenSSL 3.5.9 and its codecs' libraries), then run; each "case NAME ok" or "case NAME fail WHY"
# line it prints is a case's verdict, and its "record" lines (a transfer's rate, the workers that
# answered) are copied to the run's output. Skipped when OpenSSL 3.5.9 is not built.
peer_hqossl() {
  local prefix="$cache/openssl-3.5.9/prefix" deps="$cache/openssl-3.5.9/deps/lib" ossl_lib log status line rest seen=0
  ossl_lib="$prefix/lib64"
  [ -f "$ossl_lib/libssl.a" ] || ossl_lib="$prefix/lib"
  if [ ! -f "$ossl_lib/libssl.a" ]; then
    skip "hqossl" "OpenSSL 3.5.9 is not built (tests/interop/openssl/build.sh)"
    return
  fi
  log="$(logname hqossl-build)"
  if ! cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" -I "$prefix/include" \
      "$here/tests/interop/hqossl.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" \
      "$ossl_lib/libssl.a" "$ossl_lib/libcrypto.a" -L "$deps" -lz -lbrotlienc -lbrotlidec -lbrotlicommon -lzstd \
      -lpthread -ldl -lm -o "$work/hqossl" > "$log" 2>&1; then
    result "hqossl: the program builds" 1 "$(head -c 300 "$log" | tr '\n' ' ')"
    return
  fi
  log="$(logname hqossl)"
  # (a hang is killed after QUIC_PEER_SECONDS - CI run 48024418258 spent its job's last 75 minutes in this program,
  # timed out with no case named - and the case lines before it read as usual: the case after the last is the one hung)
  timeout -s KILL "$QUIC_PEER_SECONDS" "$work/hqossl" > "$log" 2>&1
  status=$?
  while IFS= read -r line; do
    case "$line" in
      "case "*) ;;
      "record "*) echo "interop: $line"; continue ;;
      *) continue ;;
    esac
    seen=$((seen + 1))
    rest="${line#case }"
    if [ "${rest% ok}" != "$rest" ]; then
      result "${rest% ok}" 0
    else
      result "${rest%% fail *}" 1 "${rest#* fail }"
    fi
  done < "$log"
  # (killed as hung: its last line says where; no case line at all, or a setup failure after some: the program's own
  # verdict)
  if [ "$status" -eq 137 ]; then
    result "hqossl: the program ended by itself" 1 "killed after $QUIC_PEER_SECONDS s; its last line: $(tail -n 1 "$log" | head -c 200)"
  elif [ "$seen" -eq 0 ] || [ "$status" -gt 1 ]; then
    result "hqossl: the program ran its cases" 1 "exit $status: $(head -c 300 "$log" | tr '\n' ' ')"
  fi
}

# tls12_hqossl: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_hqossl() { :; }

# ===== (M4 step 7c) nghttp3 over OpenSSL 3.5's QUIC client against our server's HTTP/3
# NGHTTP3_DEFS: what nghttp3's configure finds on glibc Linux (tests/fuzz/one.sh's, which says why
# they matter: without them nghttp3_conv.h declares no htonl).
NGHTTP3_DEFS=(-DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_BYTESWAP_H -DHAVE_ENDIAN_H -DHAVE_UNISTD_H
              -DHAVE_DECL_BE64TOH=1 -DHAVE_DECL_BSWAP_64=1)

# peer_h3ossl: nghttp3 1.19.0's library - every lib/*.c of tests/tools.sh's pinned release and its
# bundled lib/sfparse/sfparse.c (the Structured Fields parser its priority header needs), compiled
# once into the work folder as its Linux build compiles them (its release carries the generated
# version.h; no config.h is read) - and tests/interop/h3ossl.c (nghttp3 on OpenSSL's QUIC client
# by a glue of its own), built as hqossl.c is, then run; its "case" and "record" lines read as
# hqossl's. Skipped when OpenSSL 3.5.9 is not built or nghttp3's archive is missing (tests/tools.sh).
peer_h3ossl() {
  local prefix="$cache/openssl-3.5.9/prefix" deps="$cache/openssl-3.5.9/deps/lib"
  local archive="$here/tests/.tools/nghttp3-1.19.0.tar.xz"
  local ng="$work/nghttp3-1.19.0" ossl_lib log status line rest seen=0 src obj objects=()
  ossl_lib="$prefix/lib64"
  [ -f "$ossl_lib/libssl.a" ] || ossl_lib="$prefix/lib"
  if [ ! -f "$ossl_lib/libssl.a" ]; then
    skip "h3ossl" "OpenSSL 3.5.9 is not built (tests/interop/openssl/build.sh)"
    return
  fi
  if [ ! -f "$archive" ]; then
    skip "h3ossl" "nghttp3 1.19.0's archive is missing (tests/tools.sh)"
    return
  fi
  log="$(logname h3ossl-build)"
  : > "$log"
  if [ ! -d "$ng/lib" ]; then
    mkdir -p "$ng"
    tar -xJf "$archive" -C "$ng" --strip-components=1 >> "$log" 2>&1
  fi
  mkdir -p "$ng/obj"
  for src in "$ng"/lib/*.c "$ng"/lib/sfparse/sfparse.c; do
    obj="$ng/obj/$(basename "$src" .c).o"
    if [ ! -f "$obj" ] && ! cc -O2 -std=c11 -D_DEFAULT_SOURCE "${NGHTTP3_DEFS[@]}" -I "$ng/lib/includes" -I "$ng/lib" \
        -I "$ng/lib/sfparse" -c "$src" -o "$obj" >> "$log" 2>&1; then
      result "h3ossl: nghttp3 builds" 1 "$(tail -c 300 "$log" | tr '\n' ' ')"
      return
    fi
    objects+=("$obj")
  done
  if ! cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" -I "$prefix/include" \
      -I "$ng/lib/includes" "$here/tests/interop/h3ossl.c" "${objects[@]}" \
      -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" \
      "$ossl_lib/libssl.a" "$ossl_lib/libcrypto.a" -L "$deps" -lz -lbrotlienc -lbrotlidec -lbrotlicommon -lzstd \
      -lpthread -ldl -lm -o "$work/h3ossl" >> "$log" 2>&1; then
    result "h3ossl: the program builds" 1 "$(head -c 300 "$log" | tr '\n' ' ')"
    return
  fi
  log="$(logname h3ossl)"
  # (a hang killed after QUIC_PEER_SECONDS, as hqossl's)
  timeout -s KILL "$QUIC_PEER_SECONDS" "$work/h3ossl" > "$log" 2>&1
  status=$?
  while IFS= read -r line; do
    case "$line" in
      "case "*) ;;
      "record "*) echo "interop: $line"; continue ;;
      *) continue ;;
    esac
    seen=$((seen + 1))
    rest="${line#case }"
    if [ "${rest% ok}" != "$rest" ]; then
      result "${rest% ok}" 0
    else
      result "${rest%% fail *}" 1 "${rest#* fail }"
    fi
  done < "$log"
  # (killed as hung: its last line says where; no case line at all, or a setup failure after some: the program's own
  # verdict)
  if [ "$status" -eq 137 ]; then
    result "h3ossl: the program ended by itself" 1 "killed after $QUIC_PEER_SECONDS s; its last line: $(tail -n 1 "$log" | head -c 200)"
  elif [ "$seen" -eq 0 ] || [ "$status" -gt 1 ]; then
    result "h3ossl: the program ran its cases" 1 "exit $status: $(head -c 300 "$log" | tr '\n' ' ')"
  fi
}

# tls12_h3ossl: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_h3ossl() { :; }

# tls12_aioquic: (M4 step 8b) nothing - its cases are QUIC's, TLS 1.3's alone (RFC 9001 4.2).
tls12_aioquic() { :; }

# ===== (M4 step 9d) httpasm-h3get, our HTTP/3 client, against HTTP/3 servers written apart from ours
# h3get_case NAME STATUS LINE... -- ARGS...: httpasm-h3get with ARGS against the running server peer; passes when it
# exits STATUS (0: every request answered; 1: one was not) and its output holds every LINE as a whole line of it.
h3get_case() {
  local name="$1" want="$2" log status line lines=()
  shift 2
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do lines+=("$1"); shift; done
  shift
  log="$(logname "$name")"
  timeout 120 "$work/h3get" "$@" > "$log" 2>&1
  status=$?
  if [ "$status" -ne "$want" ]; then
    result "$name" 1 "exit $status, not $want: $(tr '\n' ' ' < "$log" | head -c 400)"
    return
  fi
  for line in "${lines[@]}"; do
    grep -qx -- "$line" "$log" || { result "$name" 1 "no line \"$line\": $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  result "$name" 0
}

# udp_listening PORT: until something has a UDP socket bound to PORT (10 s at most). Returns 0 when it does.
udp_listening() {
  local i
  for i in $(seq 1 200); do
    ss -Hulpn "sport = :$1" 2>/dev/null | grep -q . && return 0
    sleep 0.05
  done
  return 1
}

# aioquic_serve PEER [1|2]: aioquic's HTTP/3 server (tests/interop/h3serve.py, in the venv peer_aioquic installs at the
# pin) started for PEER's cases, taking that one QUIC version (both by default): its port in aioquic_port, its process
# in peer_pid (stop_peer ends it). Returns 1, the reason reported under PEER's name, when it cannot run.
aioquic_serve() {
  local peer="$1" venv="$cache/aioquic-venv" out="$work/h3serve.out" i
  shift
  if [ ! -x "$venv/bin/python" ] || ! "$venv/bin/pip" show aioquic 2>/dev/null | grep -qx "Version: $aioquic_version"; then
    { [ -x "$venv/bin/python" ] || python3 -m venv "$venv"; } >/dev/null 2>&1 \
      && "$venv/bin/pip" install -q "aioquic==$aioquic_version" >/dev/null 2>&1 \
      || { skip "$peer" "aioquic $aioquic_version could not be installed (python3 -m venv, pip)"; return 1; }
  fi
  aioquic_port="$(free_port)"
  : > "$out"                                # (before the job begins: start_serve says why)
  "$venv/bin/python" "$here/tests/interop/h3serve.py" 127.0.0.1 "$aioquic_port" "$pki/rsa.crt" "$pki/rsa.key" "$@" \
    >> "$out" 2>&1 &
  peer_pid=$!
  for i in $(seq 1 200); do grep -q "^ready " "$out" && return 0; sleep 0.05; done
  result "$peer: h3serve.py started" 1 "$(head -c 300 "$out" | tr '\n' ' ')"
  stop_peer
  return 1
}

# peer_aioquic_server: aioquic's HTTP/3 server (aioquic_serve)
# against httpasm-h3get: bodies of 0 to 3,000,000 octets on one connection, each octet checked (the session saved);
# HEAD, 204 and trailers; 100 requests in one httpasm_client_send_many; 3,000,000 octets POSTed and echoed past both
# sides' windows; and a second connection resuming the first's session with 0-RTT - its GET /early sent before the
# server's handshake is read, which aioquic's server answers "early=1" when it accepted the early data, the resumption
# reported by httpasm_tls13_resumed (2: the session carried the server's leaf).
peer_aioquic_server() {
  local session="$work/aioquic_server.session" common=()
  aioquic_serve aioquic_server || return
  common=(--port "$aioquic_port" --trust "$pki/ca.crt")
  rm -f "$session"
  h3get_case "aioquic_server: GET of 0 to 3,000,000 octets on one connection, every octet checked" 0 "connect=0" \
    "request=0 method=GET path=/size/0 result=0 status=200 length=0 pattern=- text=- trailers=0" \
    "request=1 method=GET path=/size/1 result=0 status=200 length=1 pattern=ok text=- trailers=0" \
    "request=2 method=GET path=/size/1000 result=0 status=200 length=1000 pattern=ok text=- trailers=0" \
    "request=3 method=GET path=/size/100000 result=0 status=200 length=100000 pattern=ok text=- trailers=0" \
    "request=4 method=GET path=/size/3000000 result=0 status=200 length=3000000 pattern=ok text=- trailers=0" \
    "resumed=0" \
    -- "${common[@]}" --get /size/0 --get /size/1 --get /size/1000 --get /size/100000 --get /size/3000000 \
    --session-out "$session"
  h3get_case "aioquic_server: HEAD, 204 and trailers" 0 \
    "request=0 method=HEAD path=/size/5000 result=0 status=200 length=0 pattern=- text=- trailers=0" \
    "request=1 method=GET path=/status/204 result=0 status=204 length=0 pattern=- text=- trailers=0" \
    "request=2 method=GET path=/trailers result=0 status=200 length=13 pattern=no text=with_trailers trailers=1" \
    -- "${common[@]}" --head /size/5000 --get /status/204 --get /trailers
  h3get_case "aioquic_server: 100 requests in one httpasm_client_send_many, each answer its own" 0 \
    "answered=100 of=100 patterns=100" \
    -- "${common[@]}" --get /size/1000 --get /size/70000 --repeat 50 --many on
  h3get_case "aioquic_server: 3,000,000 octets POSTed and echoed" 0 \
    "request=0 method=POST path=/echo result=0 status=200 length=3000000 pattern=ok text=- trailers=0" \
    -- "${common[@]}" --post /echo:3000000
  if [ -s "$session" ]; then
    h3get_case "aioquic_server: the session resumed with 0-RTT, accepted" 0 \
      "request=0 method=GET path=/early result=0 status=200 length=7 pattern=no text=early=1 trailers=0" "resumed=2" \
      -- "${common[@]}" --session-in "$session" --get /early
  else
    result "aioquic_server: the session resumed with 0-RTT, accepted" 1 "the first case saved no session"
  fi
  rm -f "$session"
  stop_peer
}

# tls12_aioquic_server: (M4 step 9d) nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_aioquic_server() { :; }

# ossl_h3_serve PEER: OpenSSL 3.5.9's demo HTTP/3 server - demos/http3/ossl-nghttp3-demo-server.c, taken from
# tests/tools.sh's pinned archive: OpenSSL's QUIC server (SSL_new_listener) with nghttp3 1.19.0's HTTP/3 (its control
# and QPACK streams, its encoder's sections) - built against the static OpenSSL and nghttp3's objects (compiled as
# peer_h3ossl compiles them, into the same folder: whichever peer runs first builds them; its own warnings are its
# own: no -Werror), started for PEER's cases to serve files of the pattern (/sizeN, N 1, 1000, 100000 and 3000000, and
# an index.html) from a folder (FILEPREFIX): its port in ossl_port, its process in peer_pid (stop_peer ends it). One
# request per connection: the demo serves one - a second request on a connection meets an assert(0) of its own stream
# bookkeeping (set_id_status). Returns 1, the reason reported under PEER's name, when it cannot run.
ossl_h3_serve() {
  local peer="$1" prefix="$cache/openssl-3.5.9/prefix" deps="$cache/openssl-3.5.9/deps/lib"
  local archive="$here/tests/.tools/nghttp3-1.19.0.tar.xz" ossl_archive="$here/tests/.tools/openssl-3.5.9.tar.gz"
  local ng="$work/nghttp3-1.19.0" demo="$work/ossl-demo" www="$work/ossl-www" ossl_lib log src obj objects=() n
  ossl_lib="$prefix/lib64"
  [ -f "$ossl_lib/libssl.a" ] || ossl_lib="$prefix/lib"
  if [ ! -f "$ossl_lib/libssl.a" ]; then
    skip "$peer" "OpenSSL 3.5.9 is not built (tests/interop/openssl/build.sh)"
    return 1
  fi
  if [ ! -f "$archive" ] || [ ! -f "$ossl_archive" ]; then
    skip "$peer" "nghttp3 1.19.0's or OpenSSL 3.5.9's archive is missing (tests/tools.sh)"
    return 1
  fi
  log="$(logname "$peer-ossl-build")"
  : > "$log"
  if [ ! -d "$ng/lib" ]; then
    mkdir -p "$ng"
    tar -xJf "$archive" -C "$ng" --strip-components=1 >> "$log" 2>&1
  fi
  mkdir -p "$ng/obj" "$demo" "$www"
  for src in "$ng"/lib/*.c "$ng"/lib/sfparse/sfparse.c; do
    obj="$ng/obj/$(basename "$src" .c).o"
    if [ ! -f "$obj" ] && ! cc -O2 -std=c11 -D_DEFAULT_SOURCE "${NGHTTP3_DEFS[@]}" -I "$ng/lib/includes" -I "$ng/lib" \
        -I "$ng/lib/sfparse" -c "$src" -o "$obj" >> "$log" 2>&1; then
      result "$peer: nghttp3 builds" 1 "$(tail -c 300 "$log" | tr '\n' ' ')"
      return 1
    fi
    objects+=("$obj")
  done
  if ! tar -xzf "$ossl_archive" -C "$demo" --strip-components=3 openssl-3.5.9/demos/http3/ossl-nghttp3-demo-server.c \
      >> "$log" 2>&1 \
    || ! cc -O2 -std=c11 -D_DEFAULT_SOURCE -D_GNU_SOURCE -I "$prefix/include" -I "$ng/lib/includes" \
      "$demo/ossl-nghttp3-demo-server.c" "${objects[@]}" "$ossl_lib/libssl.a" "$ossl_lib/libcrypto.a" -L "$deps" -lz \
      -lbrotlienc -lbrotlidec -lbrotlicommon -lzstd -lpthread -ldl -lm -o "$work/ossl-h3-server" >> "$log" 2>&1; then
    result "$peer: OpenSSL's demo server builds" 1 "$(tail -c 300 "$log" | tr '\n' ' ')"
    return 1
  fi
  for n in 1 1000 100000 3000000; do
    "$work/h3get" --make "$www/size$n" "$n" || { result "$peer: the pattern's files" 1; return 1; }
  done
  printf 'hello' > "$www/index.html"
  ossl_port="$(free_port)"
  (cd "$www" && FILEPREFIX="$www/" exec "$work/ossl-h3-server" "$ossl_port" "$pki/rsa.crt" "$pki/rsa.key") \
    > "$work/ossl-h3-server.out" 2>&1 &
  peer_pid=$!
  udp_listening "$ossl_port" && return 0
  result "$peer: the demo server listens" 1 "$(tail -c 300 "$work/ossl-h3-server.out")"
  stop_peer
  return 1
}

# peer_ossl_server: OpenSSL 3.5.9's demo HTTP/3 server (ossl_h3_serve) against httpasm-h3get, a connection for each
# request. Its answer to HEAD carries the file's octets (the demo never reads the method; RFC 9110 9.3.2: no content),
# which our client refuses as malformed: -(HTTPASM_ERROR_RULE 0x3000 + HTTPASM_ERROR_CONTENT_LENGTH 18) = -12306, the
# stream reset with H3_MESSAGE_ERROR - a HEAD's answer has no content, as nghttp2 holds it too.
peer_ossl_server() {
  local common=() n
  ossl_h3_serve ossl_server || return
  common=(--port "$ossl_port" --trust "$pki/ca.crt")
  for n in 1 1000 100000 3000000; do
    h3get_case "ossl_server: GET of $n octets, every octet checked (a connection each)" 0 \
      "request=0 method=GET path=/size$n result=0 status=200 length=$n pattern=ok text=- trailers=0" \
      -- "${common[@]}" --get "/size$n"
  done
  h3get_case "ossl_server: GET / (its index.html)" 0 \
    "request=0 method=GET path=/ result=0 status=200 length=5 pattern=no text=hello trailers=0" \
    -- "${common[@]}" --get /
  h3get_case "ossl_server: its HEAD answer, carrying the file's octets, refused as malformed" 1 \
    "request=0 method=HEAD path=/size1000 result=-12306 status=0 length=0 pattern=- text=- trailers=0" \
    -- "${common[@]}" --head /size1000
  stop_peer
}

# tls12_ossl_server: (M4 step 9d) nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_ossl_server() { :; }

# ===== (M4 step 12d) the server's HTTP/3 against the clients people run: the browsers' engines and curl

# case_lines LOG STATUS WHAT: the verdicts a program printed into LOG - each "case NAME ok" or "case NAME fail WHY"
# line a case's result - and, when it printed none or ended by more than a failing case (STATUS above 1: its own error,
# a timeout's 124, a kill's 137), a failure of WHAT saying how it ended: a program that dies before its cases must not
# pass by printing nothing. (browser_h3.py's lines; the QUIC programs above read theirs in place, among lines of their
# own kinds.)
case_lines() {
  local log="$1" status="$2" what="$3" line rest seen=0
  while IFS= read -r line; do
    case "$line" in "case "*) ;; *) continue ;; esac
    seen=$((seen + 1))
    rest="${line#case }"
    if [ "${rest% ok}" != "$rest" ]; then
      result "${rest% ok}" 0
    else
      result "${rest%% fail *}" 1 "${rest#* fail }"
    fi
  done < "$log"
  if [ "$seen" -eq 0 ] || [ "$status" -gt 1 ]; then
    result "$what: the program ran its cases" 1 "exit $status: $(tail -c 300 "$log" | tr '\n' ' ')"
  fi
}

# nss_trusting DIR: a fresh NSS database in DIR - cert9.db and key4.db, the sql format both browsers read - trusting
# the test CA to identify servers (trust "C,,": a CA for TLS servers, for neither mail nor code), its password empty.
# Fails as certutil does (Debian's libnss3-tools: CI installs it).
nss_trusting() {
  rm -rf "${1:?}" && mkdir -p "$1" \
    && certutil -N -d "sql:$1" --empty-password \
    && certutil -A -d "sql:$1" -n "HttpAsm interop CA" -t "C,," -i "$pki/ca.crt"
}

# peer_browsers_h3: httpasm-serve with HTTP/3 (the ECDSA chain, as the browsers' TCP cases) and
# tests/interop/browser_h3.py per engine, each given a fresh NSS database trusting the test CA - Chromium's under the
# HOME it runs with (.pki/nssdb), Firefox's its profile - its "case" lines the verdicts. Neither engine's QUIC takes
# Playwright's ignoring of certificate errors, so without the database neither would speak HTTP/3 to the server at
# all (browser_h3.py's header). Skipped when Playwright cannot be installed or certutil is missing.
peer_browsers_h3() {
  playwright_ready "browsers over HTTP/3" || return
  command -v certutil >/dev/null || { skip "browsers over HTTP/3" "certutil is not installed (libnss3-tools)"; return; }
  local venv="$cache/playwright-venv" browser dir log status
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --h3 on
  [ -n "$serve_port" ] || { result "browsers over HTTP/3: httpasm-serve started with HTTP/3" 1; return; }
  for browser in chromium firefox; do
    dir="$work/nss-$browser"
    log="$(logname "nss-$browser")"
    # (Chromium's HOME is all fresh too: nothing an earlier run's Chromium left there - its own NSS state included -
    # carries into this one; Firefox's profile is the database's own folder, made fresh by nss_trusting)
    if [ "$browser" = chromium ]; then
      rm -rf "${dir:?}"
      nss_trusting "$dir/.pki/nssdb" > "$log" 2>&1
    else
      nss_trusting "$dir" > "$log" 2>&1
    fi || {
      result "browsers: $browser over HTTP/3 - an NSS database trusting the test CA" 1 "$(head -c 300 "$log" | tr '\n' ' ')"
      continue
    }
    log="$(logname "browser-h3-$browser")"
    timeout 240 "$venv/bin/python" "$here/tests/interop/browser_h3.py" "$browser" "$serve_port" "$dir" > "$log" 2>&1
    status=$?
    case_lines "$log" "$status" "browsers: $browser over HTTP/3"
  done
  stop_serve
}

# tls12_browsers_h3: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_browsers_h3() { :; }

# curl_h3: the path of tests/interop/curl/build.sh's curl, set by peer_curl_h3.
curl_h3=""

# curl3 ARGS...: the built curl over HTTP/3 alone (--http3-only: no fallback to TCP can pass a case), IPv4 alone (-4:
# for "localhost" curl tries ::1 first, where httpasm-serve does not listen, so every run would begin with a QUIC
# attempt the kernel refuses - a step no case is about, kept out of the sessions and 0-RTT cases' runs), quiet but for
# errors, the chain verified against the test CA (--cacert: never -k).
curl3() { "$curl_h3" -4 -sS --http3-only --cacert "$pki/ca.crt" "$@"; }

# curl3_page NAME TEXT CURL-ARGS...: one request of curl3's whose page must hold TEXT (a grep pattern), the page and
# curl's errors in NAME's log - the last page removed first, as curl_page does, so an earlier case's page cannot pass
# this one.
curl3_page() {
  local name="$1" text="$2" out="$work/curl3.out" log
  shift 2
  log="$(logname "$name")"
  rm -f "$out"
  curl3 "$@" -o "$out" 2> "$log"
  [ -f "$out" ] && cat "$out" >> "$log"
  page_has "$name" "$text" "$log"
}

# peer_curl_h3: curl over HTTP/3 against httpasm-serve --h3 on (its ECDSA chain, then RSA's and Ed25519's) - the curl
# built first by tests/interop/curl/build.sh into the cache (once: its stamp keeps the build while the pins and OpenSSL's
# build are unchanged; minutes when it is not). Skipped when OpenSSL 3.5.9 is not built or an archive is missing (the
# build's exit 2); a build that fails otherwise is a failure.
peer_curl_h3() {
  local log status url i args=() bad connects versions page
  log="$(logname curl_h3-build)"
  curl_h3="$(bash "$here/tests/interop/curl/build.sh" "$cache/curl-8.23.0" "$cache/openssl-3.5.9" 2> "$log")"
  status=$?
  if [ "$status" -eq 2 ]; then
    skip "curl over HTTP/3" "$(head -c 200 "$log" | tr '\n' ' ')"
    return
  elif [ "$status" -ne 0 ] || [ ! -x "$curl_h3" ]; then
    result "curl over HTTP/3: curl 8.23.0 builds (tests/interop/curl/build.sh)" 1 "$(tail -c 300 "$log" | tr '\n' ' ')"
    return
  fi
  # (--early-data: tickets allowing 0-RTT, on the single-use store; --tickets 1: one ticket a full handshake, so the
  # replay case below offers the very ticket the 0-RTT case spent - the saved file holds no other)
  start_serve --cert "$pki/ecdsa.crt" --key "$pki/ecdsa.key" --h3 on --early-data 16384 --tickets 1
  [ -n "$serve_port" ] || { result "curl over HTTP/3: httpasm-serve started with HTTP/3" 1; return; }
  url="https://localhost:$serve_port"
  curl3_page "curl: HTTP/3 - the page, the chain verified" "HTTP/3 over TLS 1.3" "$url/"

  # 16 MiB on one stream, every octet ('x', /bytes/'s pattern) compared
  head -c 16777216 /dev/zero | tr '\0' x > "$work/x16m"
  rm -f "$work/curl3.big"
  curl3 "$url/bytes/16777216" -o "$work/curl3.big" 2> "$(logname "curl: HTTP/3 - 16 MiB")"
  cmp -s "$work/x16m" "$work/curl3.big"
  result "curl: HTTP/3 - 16 MiB downloaded, every octet" $? "got $(stat -c %s "$work/curl3.big" 2>/dev/null || echo no) octets"

  # 5 MB of random octets POSTed and echoed back whole
  head -c 5000000 /dev/urandom > "$work/body5m.bin"
  rm -f "$work/echo5m.bin"
  curl3 --data-binary @"$work/body5m.bin" "$url/echo" -o "$work/echo5m.bin" 2> "$(logname "curl: HTTP/3 - 5 MB POST")"
  cmp -s "$work/body5m.bin" "$work/echo5m.bin"
  result "curl: HTTP/3 - a 5 MB POST echoed whole" $? "got $(stat -c %s "$work/echo5m.bin" 2>/dev/null || echo no) octets"

  # 200 requests on one connection, 50 at a time: past the 128 bidirectional streams httpasm-serve's transport
  # parameters allow - a stream limit counts every stream ever opened (RFC 9000 4.6), so streams 129 to 200 open only
  # on the MAX_STREAMS the server sends as earlier ones end, and a server that sent it late or never would show as a
  # second connection or a stall; each answer its own size, all of them 'x', the transfers reporting one connection
  # between them (num_connects: 1 for the transfer that opened it, 0 for each that reused it) and HTTP/3 each. (All
  # 200 at once is no test of it: curl opens a second connection for what a full one cannot take - 2026-12-11.)
  rm -rf "$work/par3"
  mkdir -p "$work/par3"
  args=()
  for i in $(seq 1 200); do args+=("$url/bytes/$((100 * i + i))" -o "$work/par3/$i"); done
  curl3 --parallel --parallel-max 50 "${args[@]}" -w '%{num_connects} %{http_version}\n' > "$work/par3.w" \
    2> "$(logname "curl: HTTP/3 - 200 requests")"
  bad=0
  for i in $(seq 1 200); do [ "$(stat -c %s "$work/par3/$i" 2>/dev/null)" = "$((100 * i + i))" ] || bad=$((bad + 1)); done
  [ "$(cat "$work"/par3/* 2>/dev/null | tr -d x | wc -c)" -eq 0 ] || bad=$((bad + 1))
  connects="$(awk '{s += $1} END {print s + 0}' "$work/par3.w")"
  versions="$(awk '{print $2}' "$work/par3.w" | sort -u | tr '\n' ' ')"
  [ "$bad" -eq 0 ] && [ "$connects" -eq 1 ] && [ "$versions" = "3 " ] && [ "$(wc -l < "$work/par3.w")" -eq 200 ]
  result "curl: HTTP/3 - 200 requests on one connection, 50 at a time, past the first 128 streams' credit" $? \
    "$bad answers wrong, $connects connections, versions $versions"

  # HTTP/3 as curl learns it: a request over HTTP/1.1 (this curl has no HTTP/2) records the answer's Alt-Svc in the
  # alt-svc cache, and the next request with the same cache - no version asked for - goes over HTTP/3
  rm -f "$work/altsvc3" "$work/curl3.alt1" "$work/curl3.out"
  log="$(logname "curl: HTTP/3 - learned from an HTTP/1.1 answer's Alt-Svc")"
  "$curl_h3" -4 -sS --http1.1 --alt-svc "$work/altsvc3" --cacert "$pki/ca.crt" "$url/" -o "$work/curl3.alt1" 2> "$log"
  "$curl_h3" -4 -sS --alt-svc "$work/altsvc3" --cacert "$pki/ca.crt" "$url/" -o "$work/curl3.out" 2>> "$log"
  cat "$work/curl3.alt1" "$work/curl3.out" >> "$log" 2>/dev/null
  grep -q "HTTP/1.1 over TLS 1.3" "$work/curl3.alt1" 2>/dev/null && grep -q "HTTP/3 over TLS 1.3" "$work/curl3.out" 2>/dev/null
  result "curl: HTTP/3 - learned from an HTTP/1.1 answer's Alt-Svc (that request over HTTP/1.1)" $? \
    "$(tr '\n' ' ' < "$log" | head -c 300)"

  # resumption: a session saved by one run (--ssl-sessions: this build's --enable-ssls-export) resumed by the next
  rm -f "$work/sessions3"
  curl3 --ssl-sessions "$work/sessions3" "$url/" -o /dev/null 2> "$(logname "curl: HTTP/3 - a session saved")"
  curl3_page "curl: HTTP/3 - the next run resumed the session" ", resumed\.<" --ssl-sessions "$work/sessions3" "$url/"

  # 0-RTT: curl keys the sessions it saves by its options, --tls-earlydata among them, so a session saved without it is
  # never offered with it (2026-12-11) - both runs ask for early data, and the first makes the full handshake. The
  # file is copied before the second run spends its one ticket.
  rm -f "$work/sessions3e"
  curl3 --tls-earlydata --ssl-sessions "$work/sessions3e" "$url/" -o /dev/null \
    2> "$(logname "curl: HTTP/3 - a session saved for 0-RTT")"
  cp "$work/sessions3e" "$work/sessions3e.spent" 2>/dev/null
  curl3_page "curl: HTTP/3 - the next run resumed, its request in 0-RTT" ", resumed, this request in 0-RTT\.<" \
    --tls-earlydata --ssl-sessions "$work/sessions3e" "$url/"
  # a replay: the ticket the 0-RTT case spent, offered again (curl says it reuses the session) - the single-use store
  # holds it no more (RFC 9846 8.1), so the handshake is full, neither resumed nor 0-RTT, and the request curl sent in
  # 0-RTT is answered all the same (RFC 9001 4.6.2: a client sends again what rejected 0-RTT carried)
  log="$(logname "curl: HTTP/3 - the spent ticket offered again")"
  rm -f "$work/curl3.out"
  curl3 -v --tls-earlydata --ssl-sessions "$work/sessions3e.spent" "$url/" -o "$work/curl3.out" 2> "$log"
  page="$(cat "$work/curl3.out" 2>/dev/null)"
  printf '%s\n' "$page" >> "$log"
  grep -q "reusing session" "$log" && grep -q "HTTP/3 over TLS 1.3: .*scheme 0x0403\.<" "$work/curl3.out" 2>/dev/null
  result "curl: HTTP/3 - a spent ticket offered again: no resumption, no 0-RTT, the request answered" $? \
    "$(printf '%s' "$page" | head -c 300)"

  # every suite (QUIC's packet protection and header protection under each), every group OpenSSL 3.5.9 and the
  # server share - the hybrids' and the largest FFDHE shares make ClientHellos of two Initial packets
  local suite group kind
  for suite in TLS_AES_128_GCM_SHA256:0x1301 TLS_AES_256_GCM_SHA384:0x1302 TLS_CHACHA20_POLY1305_SHA256:0x1303; do
    curl3_page "curl: HTTP/3 - suite ${suite%%:*}" "suite ${suite#*:}," --tls13-ciphers "${suite%%:*}" "$url/"
  done
  for group in X25519:0x001d X448:0x001e P-256:0x0017 P-384:0x0018 P-521:0x0019 ffdhe2048:0x0100 ffdhe3072:0x0101 \
               ffdhe4096:0x0102 ffdhe6144:0x0103 ffdhe8192:0x0104 X25519MLKEM768:0x11ec SecP256r1MLKEM768:0x11eb \
               SecP384r1MLKEM1024:0x11ed; do
    curl3_page "curl: HTTP/3 - group ${group%%:*}" "group ${group#*:}," --curves "${group%%:*}" "$url/"
  done
  stop_serve

  # the other key kinds' chains, each verified, each signing with its scheme (rsa_pss_rsae_sha256, ed25519)
  for kind in rsa:0x0804 ed25519:0x0807; do
    start_serve --cert "$pki/${kind%%:*}.crt" --key "$pki/${kind%%:*}.key" --h3 on
    [ -n "$serve_port" ] || { result "curl: HTTP/3 - httpasm-serve started with HTTP/3 (${kind%%:*})" 1; continue; }
    curl3_page "curl: HTTP/3 - the ${kind%%:*} chain verified (scheme ${kind#*:})" "scheme ${kind#*:}\." \
      "https://localhost:$serve_port/"
    stop_serve
  done
}

# tls12_curl_h3: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_curl_h3() { :; }

# ===== (M5's client, C3d step 2) httpasm-upget - the upstream client's HTTP/2 (tests/interop/upget.c) - against
# nghttpd (nghttp2's server: apt's nghttp2-server), h2o, nginx and httpasm-serve, each in the clear (h2c by prior
# knowledge: an H2C member) and over TLS (h2 by ALPN, the configuration offering h2 alone - TLS with H2C - and the
# server's chain validated against the test CA); and (tls12_up_h2) over TLS 1.2, nginx held to it. Per server and
# mode: the pattern's files of 0, 1, 16,384 and 16,385 octets (one DATA frame's edge) and 1 MiB (past the stream's and
# the connection's first windows) and a HEAD - every answer HTTP/2 (version=20), every body the pattern -; 32 requests
# posted at once (streams of one connection: one worker); a whole POST and an upload in three pieces (DATA frames as
# each piece is lent). httpasm-serve echoes both (the pattern back, every piece given back sent); the others answer a
# POST to a file as each does (nghttpd 200 with the file, h2o 405, nginx 405 - nginx before it read the whole body,
# so the client resets the stream and gives the pieces left back: how many went is not checked there).

# up_case NAME VERSION EXPECT UPGET-ARGS...: httpasm-upget against the running server; passes when it exits 0, every
# request line it printed says version=VERSION (20: HTTP/2, 30: HTTP/3), and its output holds a line matching each of
# EXPECT's extended regular expressions whole (space-separated; "~" stands for a space).
up_case() {
  local name="$1" version="$2" expect="$3"
  shift 3
  local log re
  log="$(logname "$name")"
  timeout 60 "$work/upget" "$@" > "$log" 2>&1
  local status=$?
  if grep "^request=" "$log" | grep -qv " version=$version "; then
    result "$name" 1 "an answer not of version $version: $(grep '^request=' "$log" | grep -v " version=$version " | head -c 300)"
    return
  fi
  for re in $expect; do
    re="${re//\~/ }"
    grep -qxE -- "$re" "$log" || { result "$name" 1 "no line ${re} in: $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  result "$name" "$status" "exit $status: $(tr '\n' ' ' < "$log" | head -c 400)"
}

# up_files NAME MODE PORT: the cases against a server of the pattern's files on PORT (MODE clear or tls).
up_files() {
  local name="$1" mode="$2" port="$3" tls=()
  [ "$mode" = tls ] && tls=(--tls on --trust "$pki/ca.crt")
  up_case "up_h2: $name ($mode) - the pattern's sizes and a HEAD" 20 "answered=6~of=6~patterns=4" --port "$port" "${tls[@]}" \
    --get /s0 --get /s1 --get /s16384 --get /s16385 --get /s1048576 --head /s16384
  up_case "up_h2: $name ($mode) - 32 requests at once" 20 "answered=32~of=32~patterns=32" --port "$port" "${tls[@]}" \
    --many on --repeat 32 --get /s16385
  up_case "up_h2: $name ($mode) - a POST and an upload answered" 20 "answered=2~of=2~patterns=[0-9]+" --port "$port" \
    "${tls[@]}" --post /s1:100000 --upload /s1:100000
}

# up_root: the pattern's files (httpasm-upget --make) under $work/up-root, for the file servers.
up_root() {
  local n
  mkdir -p "$work/up-root"
  for n in 0 1 16384 16385 1048576; do "$work/upget" --make "$work/up-root/s$n" "$n" || return 1; done
}

# up_nginx MODE [PROTOCOLS]: nginx serving the pattern's files over HTTP/2 - in the clear (nginx 1.24's
# "listen ... http2" without ssl: prior knowledge) or over TLS (PROTOCOLS its ssl_protocols, TLSv1.3 by default).
up_nginx() {
  local mode="$1" protocols="${2:-TLSv1.3}" port d="$work/up-nginx" listen tls_lines=""
  port="$(free_port)"
  mkdir -p "$d/tmp"
  listen="listen 127.0.0.1:$port http2;"
  if [ "$mode" = tls ]; then
    listen="listen 127.0.0.1:$port ssl http2;"
    tls_lines="ssl_certificate $pki/rsa.crt; ssl_certificate_key $pki/rsa.key; ssl_protocols $protocols;"
  fi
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
    $listen
    $tls_lines
    root $work/up-root;
  }
}
CONF
  nginx -c "$d/nginx.conf" > "$(logname "up_h2-nginx-$mode-$protocols.server")" 2>&1 &
  peer_pid=$!
  wait_port "$port" || { result "up_h2: nginx ($mode) started" 1 "$(tail -c 300 "$d/error.log")"; stop_peer; return 1; }
  up_port="$port"
}

# peer_up_h2: the four servers, each in the clear and over TLS 1.3.
peer_up_h2() {
  up_root || { result "up_h2: the pattern's files made" 1; return; }
  local mode port d
  for mode in clear tls; do
    # nghttpd: --no-tls for h2c; its key and certificate (in that order) for h2 over TLS
    if command -v nghttpd >/dev/null; then
      port="$(free_port)"
      if [ "$mode" = tls ]; then
        nghttpd -d "$work/up-root" "$port" "$pki/rsa.key" "$pki/rsa.crt" > "$(logname "up_h2-nghttpd-$mode.server")" 2>&1 &
      else
        nghttpd --no-tls -d "$work/up-root" "$port" > "$(logname "up_h2-nghttpd-$mode.server")" 2>&1 &
      fi
      peer_pid=$!
      if wait_port "$port"; then up_files nghttpd "$mode" "$port"; else result "up_h2: nghttpd ($mode) started" 1; fi
      stop_peer
    else
      skip "up_h2: nghttpd ($mode)" "nghttpd is not installed (nghttp2-server)"
    fi
    # h2o: a listener with or without its ssl block (h2o takes h2c by prior knowledge on a plain one)
    if command -v h2o >/dev/null; then
      port="$(free_port)"
      d="$work/up-h2o"
      mkdir -p "$d"
      {
        printf 'listen:\n  host: 127.0.0.1\n  port: %s\n' "$port"
        [ "$mode" = tls ] && printf '  ssl:\n    certificate-file: %s\n    key-file: %s\n' "$pki/rsa.crt" "$pki/rsa.key"
        printf 'pid-file: %s/h2o.pid\nerror-log: %s/error.log\n' "$d" "$d"
        printf 'hosts:\n  default:\n    paths:\n      /:\n        file.dir: %s\n' "$work/up-root"
      } > "$d/h2o.conf"
      h2o -c "$d/h2o.conf" > "$(logname "up_h2-h2o-$mode.server")" 2>&1 &
      peer_pid=$!
      if wait_port "$port"; then up_files h2o "$mode" "$port"; else result "up_h2: h2o ($mode) started" 1; fi
      stop_peer
    else
      skip "up_h2: h2o ($mode)" "h2o is not installed"
    fi
    # nginx
    if command -v nginx >/dev/null; then
      up_nginx "$mode" && up_files nginx "$mode" "$up_port"
      stop_peer
    else
      skip "up_h2: nginx ($mode)" "nginx is not installed"
    fi
    # httpasm-serve: /bytes/N is N 'x' octets (no pattern), /echo returns the body
    local tls=() serve_args=()
    if [ "$mode" = tls ]; then
      tls=(--tls on --trust "$pki/ca.crt")
      serve_args=(--cert "$pki/rsa.crt" --key "$pki/rsa.key")
    fi
    start_serve "${serve_args[@]}"
    if [ -n "$serve_port" ]; then
      up_case "up_h2: httpasm-serve ($mode) - sizes and a HEAD" 20 "answered=6~of=6~patterns=0" --port "$serve_port" \
        "${tls[@]}" --get /bytes/0 --get /bytes/1 --get /bytes/16384 --get /bytes/16385 --get /bytes/1048576 --head /bytes/16384
      up_case "up_h2: httpasm-serve ($mode) - 32 requests at once" 20 "answered=32~of=32~patterns=0" --port "$serve_port" \
        "${tls[@]}" --many on --repeat 32 --get /bytes/16385
      up_case "up_h2: httpasm-serve ($mode) - a POST and uploads echoed" 20 \
        "answered=3~of=3~patterns=2 request=1.*~length=100000~pattern=ok~text=-~sent=3~trailers=0 request=2.*~length=0~pattern=-~text=-~sent=1~trailers=0" \
        --port "$serve_port" "${tls[@]}" --post /echo:100000 --upload /echo:100000 --upload /echo:0
    else
      result "up_h2: httpasm-serve ($mode) started" 1
    fi
    stop_serve
  done
}

# tls12_up_h2: HTTP/2 over TLS 1.2 (RFC 9113 9.2): nginx held to it, httpasm-upget offering both versions (the
# library's default), as tls12_nginx holds nginx for httpasm-peer.
tls12_up_h2() {
  command -v nginx >/dev/null || { skip "up_h2: nginx (TLS 1.2)" "nginx is not installed"; return; }
  up_root || { result "up_h2: the pattern's files made" 1; return; }
  up_nginx tls TLSv1.2 && up_files "nginx held to TLS 1.2" tls "$up_port"
  stop_peer
}

# ===== (M5's client, C5) httpasm-upget through proxies written apart from ours: squid, tinyproxy, microsocks, OpenSSH's ssh -D.

# proxy_pids: what the peer started beside $peer_pid (nginx, the origin), ended by proxies_end.
proxy_pids=()

# proxies_end: every process of the peer stopped, squid's helpers with their squid.
proxies_end() {
  local p
  for p in "${proxy_pids[@]}"; do kill -TERM "$p" 2>/dev/null; done
  for p in "${proxy_pids[@]}"; do wait "$p" 2>/dev/null; done
  proxy_pids=()
  stop_peer
}

# proxy_origin: nginx with the pattern's files on four ports: $origin_h1 and $origin_h2 (HTTP/1.1, and HTTP/2 by prior knowledge) in the
# clear, $origin_tls (either, by ALPN) over TLS 1.3; and $origin_none, where nothing listens. On both loopbacks: "localhost" is the proxies' to
# resolve, and squid and microsocks take ::1 for it. Returns 1 when it did not start.
proxy_origin() {
  local d="$work/up-proxy-nginx"
  origin_h1="$(free_port)"; origin_h2="$(free_port)"; origin_tls="$(free_port)"; origin_none="$(free_port)"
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
    listen 127.0.0.1:$origin_h1; listen [::1]:$origin_h1;
    listen 127.0.0.1:$origin_h2 http2; listen [::1]:$origin_h2 http2;
    listen 127.0.0.1:$origin_tls ssl http2; listen [::1]:$origin_tls ssl http2;
    ssl_certificate $pki/rsa.crt; ssl_certificate_key $pki/rsa.key; ssl_protocols TLSv1.3;
    root $work/up-root;
  }
}
CONF
  nginx -c "$d/nginx.conf" -p "$d" > "$(logname up_proxy-nginx.server)" 2>&1 &
  peer_pid=$!
  wait_port "$origin_h1"
}

# proxy_curl NAME CURL-ARGS...: the control: curl gets /s16385 of the HTTP/1.1 origin through a proxy, every octet.
proxy_curl() {
  local name="$1"
  shift
  curl -sS --max-time 60 "$@" "http://127.0.0.1:$origin_h1/s16385" -o "$work/curl.out" 2> "$(logname "$name")" \
    && cmp -s "$work/curl.out" "$work/up-root/s16385"
  result "$name" $? "$(head -c 300 "$(logname "$name")" | tr '\n' ' ')"
}

# proxy_tunnels NAME HOST UPGET-ARGS...: what every tunnel must carry, to the origin named HOST: HTTP/1.1 and HTTP/2, in the clear and over TLS, the chain
# validated for "localhost" through it.
proxy_tunnels() {
  local name="$1" host="$2"
  shift 2
  local sizes=(--get /s0 --get /s1 --get /s16384 --get /s16385 --get /s1048576 --head /s16384) all="answered=6~of=6~patterns=4"
  up_case "up_proxy: $name - HTTP/1.1 in the clear" 11 "$all" --http 1 --host "$host" --port "$origin_h1" "$@" "${sizes[@]}"
  up_case "up_proxy: $name - HTTP/2 in the clear, 32 requests at once" 20 "answered=32~of=32~patterns=32" --host "$host" --port "$origin_h2" "$@" \
    --many on --repeat 32 --get /s16385
  up_case "up_proxy: $name - HTTP/1.1 over TLS" 11 "$all" --http 1 --tls on --trust "$pki/ca.crt" --host "$host" --port "$origin_tls" "$@" "${sizes[@]}"
  up_case "up_proxy: $name - HTTP/2 over TLS" 20 "$all" --tls on --trust "$pki/ca.crt" --host "$host" --port "$origin_tls" "$@" "${sizes[@]}"
}

# proxy_refused NAME ERROR UPGET-ARGS...: a request that must hear ERROR (httpasm.h's code, below 0), and nothing else.
proxy_refused() {
  local name="$1" error="$2" log
  shift 2
  log="$(logname "$name")"
  timeout 60 "$work/upget" "$@" --get /s1 > "$log" 2>&1
  grep -q "^request=0 .* result=$error " "$log"
  result "$name" $? "not $error: $(grep '^request=' "$log" | head -c 300)"
}

# up_proxy_squid: an HTTP proxy that keeps its connection after a 407: requests it reads, and tunnels; open and behind Basic, in the clear and over TLS.
up_proxy_squid() {
  command -v squid >/dev/null || { skip "up_proxy: squid" "squid is not installed"; return; }
  local d="$work/up-squid" helper open known secure i
  helper="$(ls /usr/lib/squid/basic_ncsa_auth /usr/lib64/squid/basic_ncsa_auth 2>/dev/null | head -1)"
  [ -n "$helper" ] || { skip "up_proxy: squid" "squid's basic_ncsa_auth is not there"; return; }
  open="$(free_port)"; known="$(free_port)"; secure="$(free_port)"
  mkdir -p "$d"
  printf 'user:%s\n' "$(openssl passwd -apr1 secret)" > "$d/passwd"
  cat > "$d/squid.conf" <<CONF
auth_param basic program $helper $d/passwd
auth_param basic realm interop
acl open localport $open
acl known proxy_auth REQUIRED
acl origins port $origin_h1 $origin_h2 $origin_tls $origin_none
http_access deny !origins
http_access allow open
http_access allow known
http_access deny all
http_port 127.0.0.1:$open
http_port 127.0.0.1:$known
https_port 127.0.0.1:$secure tls-cert=$pki/ecdsa.crt tls-key=$pki/ecdsa.key
pid_filename $d/squid.pid
cache_log $d/cache.log
access_log none
cache_store_log none
coredump_dir $d
cache deny all
shutdown_lifetime 0 seconds
visible_hostname interop
CONF
  # (-n: its shared memory in /dev/shm is called by its service's name, and a squid of another user that runs already, as apt starts
  # one, holds the default name's: "File exists")
  squid -N -n interopproxy -f "$d/squid.conf" > "$(logname up_proxy-squid.server)" 2>&1 &
  proxy_pids+=($!)
  wait_port "$open" && wait_port "$secure" || { result "up_proxy: squid started" 1 "$(tail -c 300 "$d/cache.log" 2>/dev/null | tr '\n' ' ')"; return; }
  # (its credentials' helpers start with it: the first request with credentials waits for them)
  proxy_curl "up_proxy: curl through squid" -x "http://127.0.0.1:$known" --proxy-user user:secret
  proxy_curl "up_proxy: curl through squid over TLS" -x "https://localhost:$secure" --proxy-cacert "$pki/ca.crt" --proxy-user user:secret
  local basic=(--proxy-port "$known" --proxy-user user:secret) tls=(--proxy-port "$secure" --proxy-tls on --proxy-trust "$pki/ca.crt" --proxy-user user:secret)
  local sizes=(--get /s0 --get /s1 --get /s16384 --get /s16385 --get /s1048576 --head /s16384) all="answered=6~of=6~patterns=4"
  up_case "up_proxy: squid reads the requests" 11 "$all" --http 1 --proxy forward --proxy-port "$open" --port "$origin_h1" "${sizes[@]}"
  up_case "up_proxy: squid reads the requests, with credentials" 11 "$all" --http 1 --proxy forward "${basic[@]}" --port "$origin_h1" "${sizes[@]}"
  up_case "up_proxy: squid reads the requests, over TLS" 11 "$all" --http 1 --proxy forward "${tls[@]}" --port "$origin_h1" "${sizes[@]}"
  up_case "up_proxy: squid's own 407 is an answer" 11 "request=0~.*~status=407~.* answered=1~of=1~patterns=0" --http 1 --proxy forward --proxy-port "$known" \
    --port "$origin_h1" --get /s1
  proxy_tunnels "squid's tunnel" localhost --proxy connect --proxy-port "$open"
  proxy_tunnels "squid's tunnel, with credentials" localhost --proxy connect "${basic[@]}"
  proxy_tunnels "squid's tunnel, over TLS" localhost --proxy connect "${tls[@]}"
  up_case "up_proxy: squid's 407 answered by on_tunnel, on the same connection" 20 "answered=1~of=1~patterns=1 asked=2~refusals=407~opened=200" --tls on --trust "$pki/ca.crt" \
    --proxy connect "${basic[@]}" --proxy-asks on --port "$origin_tls" --get /s16385
  proxy_refused "up_proxy: squid's tunnel without credentials" $((-(0x14000 + 407))) --http 1 --proxy connect --proxy-port "$known" --port "$origin_h1"
  proxy_refused "up_proxy: squid's tunnel with wrong credentials" $((-(0x14000 + 407))) --http 1 --proxy connect --proxy-port "$known" --proxy-user user:wrong \
    --port "$origin_h1"
  proxy_refused "up_proxy: a port squid does not allow" $((-(0x14000 + 403))) --http 1 --proxy connect --proxy-port "$open" --port 9
  proxy_refused "up_proxy: squid finds no origin" $((-(0x14000 + 503))) --http 1 --proxy connect --proxy-port "$open" --port "$origin_none"
  # The proxy's own certificate: another name (bad_certificate, 42), and no anchor for it (unknown_ca, 48), told as the proxy's
  proxy_refused "up_proxy: squid under another name" $((-(0x10000 + 0x1000 + 42))) --http 1 --proxy connect "${tls[@]}" --proxy-name other.test --port "$origin_h1"
  proxy_refused "up_proxy: squid under no anchor" $((-(0x10000 + 0x1000 + 48))) --http 1 --proxy connect --proxy-port "$secure" --proxy-tls on \
    --proxy-trust "$pki/rsa.leaf" --port "$origin_h1"
  proxies_end_but_origin
}

# up_proxy_tinyproxy: an HTTP proxy of HTTP/1.0 answers, which closes after a refusal.
up_proxy_tinyproxy() {
  command -v tinyproxy >/dev/null || { skip "up_proxy: tinyproxy" "tinyproxy is not installed"; return; }
  local d="$work/up-tinyproxy" known
  known="$(free_port)"
  mkdir -p "$d"
  printf 'Port %s\nListen 127.0.0.1\nBasicAuth user secret\nTimeout 20\nMaxClients 50\n' "$known" > "$d/tinyproxy.conf"
  tinyproxy -d -c "$d/tinyproxy.conf" > "$(logname up_proxy-tinyproxy.server)" 2>&1 &
  proxy_pids+=($!)
  wait_port "$known" || { result "up_proxy: tinyproxy started" 1; return; }
  proxy_curl "up_proxy: curl through tinyproxy" -x "http://127.0.0.1:$known" --proxy-user user:secret
  local basic=(--proxy-port "$known" --proxy-user user:secret)
  up_case "up_proxy: tinyproxy reads the requests, with credentials" 11 "answered=6~of=6~patterns=4" --http 1 --proxy forward "${basic[@]}" --port "$origin_h1" \
    --get /s0 --get /s1 --get /s16384 --get /s16385 --get /s1048576 --head /s16384
  proxy_tunnels "tinyproxy's tunnel, with credentials" localhost --proxy connect "${basic[@]}"
  up_case "up_proxy: tinyproxy's 407 answered by on_tunnel, on a new connection" 20 "answered=1~of=1~patterns=1 asked=2~refusals=407~opened=200" --tls on \
    --trust "$pki/ca.crt" --proxy connect "${basic[@]}" --proxy-asks on --port "$origin_tls" --get /s16385
  proxy_refused "up_proxy: tinyproxy's tunnel without credentials" $((-(0x14000 + 407))) --http 1 --proxy connect --proxy-port "$known" --port "$origin_h1"
  proxies_end_but_origin
}

# up_proxy_microsocks: SOCKS 5 with a user name.
up_proxy_microsocks() {
  command -v microsocks >/dev/null || { skip "up_proxy: microsocks" "microsocks is not installed"; return; }
  local open known
  open="$(free_port)"; known="$(free_port)"
  microsocks -i 127.0.0.1 -p "$open" > "$(logname up_proxy-microsocks.server)" 2>&1 &
  proxy_pids+=($!)
  microsocks -i 127.0.0.1 -p "$known" -u user -P secret > "$(logname up_proxy-microsocks-user.server)" 2>&1 &
  proxy_pids+=($!)
  wait_port "$open" && wait_port "$known" || { result "up_proxy: microsocks started" 1; return; }
  proxy_curl "up_proxy: curl through microsocks" -x "socks5h://127.0.0.1:$known" --proxy-user user:secret
  proxy_tunnels "microsocks" localhost --proxy socks5 --proxy-port "$open"
  proxy_tunnels "microsocks, with a user name, to an address" 127.0.0.1 --proxy socks5 --proxy-port "$known" --proxy-user user:secret
  proxy_refused "up_proxy: microsocks takes no wrong password" $((-(0x15300 + 2))) --http 1 --proxy socks5 --proxy-port "$known" --proxy-user user:wrong \
    --port "$origin_h1"
  proxy_refused "up_proxy: microsocks wants a user name" $((-(0x15200 + 255))) --http 1 --proxy socks5 --proxy-port "$known" --port "$origin_h1"
  proxy_refused "up_proxy: microsocks finds no origin" $((-(0x15000 + 5))) --http 1 --proxy socks5 --proxy-port "$open" --port "$origin_none"
  proxies_end_but_origin
}

# up_proxy_openssh: ssh -D, SOCKS 4, 4a and 5, through an sshd of this run's own (its keys made here, on loopback alone).
up_proxy_openssh() {
  local sshd d="$work/up-ssh" server port i
  sshd="$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)"
  [ -n "$sshd" ] && command -v ssh >/dev/null || { skip "up_proxy: OpenSSH" "ssh or sshd is not installed"; return; }
  server="$(free_port)"; port="$(free_port)"
  rm -rf "${d:?}"; mkdir -p "$d"; chmod 700 "$d"
  ssh-keygen -q -t ed25519 -N '' -f "$d/host" && ssh-keygen -q -t ed25519 -N '' -f "$d/client" && cp "$d/client.pub" "$d/authorized" && chmod 600 "$d/authorized"
  printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/host\nAuthorizedKeysFile %s/authorized\nStrictModes no\nUsePAM no\nPidFile %s/pid\nPasswordAuthentication no\n' \
    "$server" "$d" "$d" "$d" > "$d/sshd.conf"
  "$sshd" -D -e -f "$d/sshd.conf" > "$(logname up_proxy-sshd.server)" 2>&1 &
  proxy_pids+=($!)
  wait_port "$server" || { result "up_proxy: sshd started" 1 "$(tail -c 300 "$(logname up_proxy-sshd.server)" | tr '\n' ' ')"; return; }
  ssh -N -F none -i "$d/client" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile="$d/known" -o ExitOnForwardFailure=yes -o BatchMode=yes \
    -p "$server" -D "127.0.0.1:$port" 127.0.0.1 > "$(logname up_proxy-ssh.server)" 2>&1 &
  proxy_pids+=($!)
  wait_port "$port" || { result "up_proxy: ssh -D started" 1 "$(tail -c 300 "$(logname up_proxy-ssh.server)" | tr '\n' ' ')"; return; }
  proxy_curl "up_proxy: curl through ssh -D" -x "socks4a://127.0.0.1:$port"
  proxy_tunnels "ssh -D, SOCKS 4" 127.0.0.1 --proxy socks4 --proxy-port "$port" --proxy-user somebody:
  proxy_tunnels "ssh -D, SOCKS 4a" localhost --proxy socks4a --proxy-port "$port"
  proxy_tunnels "ssh -D, SOCKS 5" localhost --proxy socks5 --proxy-port "$port"
  proxies_end_but_origin
}

# proxies_end_but_origin: one proxy's processes stopped, nginx left for the next.
proxies_end_but_origin() {
  local kept="$peer_pid"
  peer_pid=""
  proxies_end
  peer_pid="$kept"
}

# peer_up_proxy: the four, each skipped where it is not installed.
peer_up_proxy() {
  command -v nginx >/dev/null || { skip "up_proxy" "nginx, the origin, is not installed"; return; }
  up_root || { result "up_proxy: the pattern's files made" 1; return; }
  proxy_origin || { result "up_proxy: nginx started" 1 "$(head -c 300 "$(logname up_proxy-nginx.server)" | tr '\n' ' ')"; return; }
  up_proxy_squid
  up_proxy_tinyproxy
  up_proxy_microsocks
  up_proxy_openssh
  proxies_end
}

# tls12_up_proxy: nothing - which TLS the origin speaks does not change what a proxy is.
tls12_up_proxy() { :; }

# ===== (M5's client, C4f) httpasm-upget over HTTP/3 - the upstream client's HTTP/3, its sessions and early data and its
# race - against two servers written apart from ours, each connection's chain validated against the test CA.
#
# aioquic's (aioquic_serve): bodies of 0 to 3,000,000 octets with every octet checked and a HEAD on one connection; 204
# and trailers; 100 requests posted at once; 3,000,000 octets posted whole and uploaded in pieces, echoed. Then rounds of
# a connection each, judged by what the server saw (h3serve.py's /handshake): each connection resumes the session the one
# before was given, its GET read before the handshake completed (0-RTT) with early data asked for and after it without,
# and with a POST; nothing resumed where resumption is off. A server that takes QUIC version 2 alone answers the version 1
# dial with a Version Negotiation: the second attempt's certificate is judged by the same name, and what such a
# connection is given is not offered to the next, which begins in version 1 again; dials that begin in version 2 resume
# there, early data with them. And the race where nothing listens on the TCP port: HTTP/3 carries every request.
#
# OpenSSL 3.5.9's demo server with nghttp3 (ossl_h3_serve): the pattern's files, a connection each (it serves one request
# a connection), and connections one after another.
peer_up_h3() {
  local common=() n
  local first="~text=resumed=0_early=0_in=1rtt_v=1~.*" late="~text=resumed=1_early=0_in=1rtt_v=1~.*"
  local early="~text=resumed=1_early=1_in=0rtt_v=1~.*"
  if aioquic_serve up_h3; then
    common=(--http 3 --port "$aioquic_port" --trust "$pki/ca.crt")
    up_case "up_h3: aioquic - bodies of 0 to 3,000,000 octets and a HEAD, on one connection" 30 "answered=6~of=6~patterns=4" \
      "${common[@]}" --get /size/0 --get /size/1 --get /size/1000 --get /size/100000 --get /size/3000000 --head /size/5000
    up_case "up_h3: aioquic - 204 and trailers" 30 \
      "request=0~.*~status=204~.*~length=0~.* request=1~.*~length=13~.*~text=with_trailers~sent=0~trailers=1" \
      "${common[@]}" --get /status/204 --get /trailers
    up_case "up_h3: aioquic - 100 requests at once, each answer its own" 30 "answered=100~of=100~patterns=100" \
      "${common[@]}" --many on --repeat 50 --get /size/1000 --get /size/70000
    up_case "up_h3: aioquic - 3,000,000 octets posted whole and uploaded in pieces, echoed" 30 \
      "answered=2~of=2~patterns=2 request=1~.*~length=3000000~pattern=ok~text=-~sent=3~trailers=0" \
      "${common[@]}" --post /echo:3000000 --upload /echo:3000000
    up_case "up_h3: aioquic - every connection resumes the one before, its GET in early data" 30 \
      "request=0~.*$first request=1~.*$early request=2~.*$early request=3~.*$early" \
      "${common[@]}" --rounds 4 --early on --get /handshake
    up_case "up_h3: aioquic - every connection resumes the one before, nothing sent early unless asked" 30 \
      "request=0~.*$first request=1~.*$late request=2~.*$late" "${common[@]}" --rounds 3 --get /handshake
    up_case "up_h3: aioquic - ten GETs in one connection's early data" 30 \
      "answered=20~of=20~patterns=0 $(for n in 10 11 12 13 14 15 16 17 18 19; do printf 'request=%s~.*%s ' "$n" "$early"; done)" \
      "${common[@]}" --rounds 2 --repeat 10 --many on --early on --get /handshake
    up_case "up_h3: aioquic - a POST never goes in early data" 30 \
      "request=0~.*$first request=1~.*~text=resumed=1_early=[01]_in=1rtt_v=1~.*" \
      "${common[@]}" --rounds 2 --early on --post /handshake:100
    up_case "up_h3: aioquic - no connection resumes another with resumption off" 30 \
      "request=0~.*$first request=1~.*$first" "${common[@]}" --rounds 2 --resume off --early on --get /handshake
    up_case "up_h3: aioquic - the race where nothing answers on TCP" 30 "answered=4~of=4~patterns=2" --http race \
      "${common[@]:2}" --rounds 2 --get /size/100000 --get /handshake
    stop_peer
  fi
  if aioquic_serve up_h3 2; then
    common=(--http 3 --port "$aioquic_port" --trust "$pki/ca.crt")
    up_case "up_h3: aioquic of QUIC version 2 alone - a version 1 dial goes on in version 2, every time anew" 30 \
      "request=0~.*${first/v=1/v=2} request=1~.*${first/v=1/v=2}" "${common[@]}" --rounds 2 --early on --get /handshake
    up_case "up_h3: aioquic of QUIC version 2 alone - version 2 dials resume there, with early data" 30 \
      "request=0~.*${first/v=1/v=2} request=1~.*${early/v=1/v=2}" "${common[@]}" --quic-version 2 --rounds 2 --early on \
      --get /handshake
    h3get_case "up_h3: aioquic of QUIC version 2 alone - the blocking client goes on in version 2 as well" 0 \
      "request=0 method=GET path=/handshake result=0 status=200 length=29 pattern=no text=resumed=0_early=0_in=1rtt_v=2 trailers=0" \
      -- "${common[@]:2}" --get /handshake
    stop_peer
  fi
  if ossl_h3_serve up_h3; then
    common=(--http 3 --port "$ossl_port" --trust "$pki/ca.crt")
    for n in 1 1000 100000 3000000; do
      up_case "up_h3: OpenSSL's demo server - $n octets, a connection each" 30 \
        "request=0~.*~length=$n~pattern=ok~.* request=1~.*~length=$n~pattern=ok~.*" "${common[@]}" --rounds 2 --get "/size$n"
    done
    stop_peer
  fi
}

# tls12_up_h3: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_up_h3() { :; }

# ===== (M5's client, C4g) .NET's own HTTP/3 (tests/interop/dotnet_h3.cs), which is msquic's QUIC, both ways

# The peer's command, set by dotnet_h3_ready: dotnet and the built program, msquic's folder on the loader's path.
dotnet_h3=()

# dotnet_h3_ready: builds the program and asks it whether .NET finds a msquic. Returns 1, the reason reported, when it
# cannot run.
dotnet_h3_ready() {
  local dotnet log
  dotnet="$(command -v dotnet || echo "$HOME/.dotnet/dotnet")"
  [ -x "$dotnet" ] || { skip dotnet_h3 "no dotnet"; return 1; }
  log="$(logname dotnet_h3-build)"
  if ! "$dotnet" build "$here/tests/interop/dotnet_h3.cs" -o "$work/dotnet_h3" > "$log" 2>&1; then
    result "dotnet_h3: the program builds" 1 "$(tail -c 400 "$log" | tr '\n' ' ')"
    return 1
  fi
  dotnet_h3=(env ${HTTPASM_MSQUIC:+LD_LIBRARY_PATH="$HTTPASM_MSQUIC"} "$dotnet" "$work/dotnet_h3/dotnet_h3.dll")
  "${dotnet_h3[@]}" supported && return 0
  skip dotnet_h3 ".NET finds no msquic: Microsoft's package libmsquic, or the folder of its libmsquic.so.2 in HTTPASM_MSQUIC"
  return 1
}

# lossy_start TO EVERY up|down [ADDRESS]: the relay (lossy.py) before port TO of the address (127.0.0.1): its port in lossy_port,
# its process in lossy_pid.
lossy_pid=""; lossy_port=""
lossy_start() {
  local i
  : > "$work/lossy.out"                     # (before the job begins: start_serve says why)
  python3 "$here/tests/interop/lossy.py" "$@" >> "$work/lossy.out" 2>&1 &
  lossy_pid=$!
  for i in $(seq 1 200); do grep -q "^ready " "$work/lossy.out" && break; sleep 0.05; done
  lossy_port="$(sed -n 's/^ready //p' "$work/lossy.out")"
}

# lossy_stop: it ends.
lossy_stop() {
  [ -n "$lossy_pid" ] && kill -TERM "$lossy_pid" 2>/dev/null && wait "$lossy_pid" 2>/dev/null
  lossy_pid=""
}

# dotnet_case NAME TOTAL CLIENT-ARGS...: .NET's HttpClient against httpasm-serve (dotnet_h3.cs's client mode, its arguments
# from the port on); passes when all TOTAL requests were answered as they should be, over HTTP/3.
dotnet_case() {
  local name="$1" total="$2" log
  shift 2
  log="$(logname "$name")"
  "${dotnet_h3[@]}" client "$@" > "$log" 2>&1
  local status=$?
  [ "$status" = 0 ] && ! grep -qx "answered=$total of=$total version=3.0" "$log" && status=1
  result "$name" "$status" "exit $status: $(tr '\n' ' ' < "$log" | head -c 400)"
}

peer_dotnet_h3() {
  local ca="$pki/ca.crt" i at common=()
  dotnet_h3_ready || return
  # .NET's client: its QUIC dials the first address localhost has and no other - ::1 on some hosts, CI's runners among them -,
  # so the server and the relay listen on that one
  at="$(getent ahosts localhost | awk 'NR == 1 { print $1 }')"
  start_serve --cert "$pki/rsa.crt" --key "$pki/rsa.key" --h3 on --bind "$at"
  if [ -n "$serve_port" ]; then
    dotnet_case "dotnet_h3: HttpClient - 4,000 small answers, 32 at once" 4000 "$serve_port" "$ca" GET 128 32 4000 60
    dotnet_case "dotnet_h3: HttpClient - 100 answers of 1 MiB, four at once" 100 "$serve_port" "$ca" GET 1048576 4 100 60
    dotnet_case "dotnet_h3: HttpClient - 400 uploads of 1 MiB, four at once" 400 "$serve_port" "$ca" POST 1048576 4 400 60
    dotnet_case "dotnet_h3: HttpClient - 400 uploads of 1 MiB, 32 at once" 400 "$serve_port" "$ca" POST 1048576 32 400 60
    lossy_start "$serve_port" 50 up "$at"
    dotnet_case "dotnet_h3: HttpClient - 60 uploads of 1 MiB, four at once, one datagram of 50 lost" 60 "$lossy_port" "$ca" POST 1048576 4 60 60
    lossy_stop
    lossy_start "$serve_port" 50 down "$at"
    dotnet_case "dotnet_h3: HttpClient - 60 answers of 1 MiB, four at once, one datagram of 50 lost" 60 "$lossy_port" "$ca" GET 1048576 4 60 60
    lossy_stop
  else
    result "dotnet_h3: httpasm-serve started" 1
  fi
  stop_serve
  # Kestrel
  local port
  port="$(free_port)"
  : > "$work/dotnet_h3.out"                 # (before the job begins: start_serve says why)
  "${dotnet_h3[@]}" server "$port" "$pki/rsa.crt" "$pki/rsa.key" >> "$work/dotnet_h3.out" 2>&1 &
  peer_pid=$!
  for i in $(seq 1 400); do grep -q "^ready " "$work/dotnet_h3.out" && break; sleep 0.05; done
  if ! grep -q "^ready " "$work/dotnet_h3.out"; then
    result "dotnet_h3: Kestrel started" 1 "$(head -c 300 "$work/dotnet_h3.out" | tr '\n' ' ')"
    stop_peer
    return
  fi
  common=(--http 3 --trust "$ca")
  up_case "dotnet_h3: Kestrel - bodies of 0 to 3,000,000 octets, on one connection" 30 "answered=6~of=6~patterns=5" \
    "${common[@]}" --port "$port" --get /size/0 --get /size/1 --get /size/1000 --get /size/100000 --get /size/3000000 --get /size/16385
  up_case "dotnet_h3: Kestrel - 100 requests at once, each answer its own" 30 "answered=100~of=100~patterns=100" \
    "${common[@]}" --port "$port" --many on --repeat 50 --get /size/1000 --get /size/70000
  up_case "dotnet_h3: Kestrel - 3,000,000 octets posted whole and uploaded in pieces, echoed" 30 \
    "answered=2~of=2~patterns=2 request=1~.*~length=3000000~pattern=ok~text=-~sent=3~trailers=0" \
    "${common[@]}" --port "$port" --post /echo:3000000 --upload /echo:3000000
  up_case "dotnet_h3: Kestrel - a connection after another, resuming where Kestrel lets it" 30 "answered=3~of=3~patterns=3" \
    "${common[@]}" --port "$port" --rounds 3 --get /size/1000
  lossy_start "$port" 50 down
  up_case "dotnet_h3: Kestrel - 32 answers of 1 MiB at once, one datagram of 50 lost" 30 "answered=32~of=32~patterns=32" \
    "${common[@]}" --port "$lossy_port" --many on --repeat 32 --get /size/1048576
  lossy_stop
  lossy_start "$port" 50 up
  up_case "dotnet_h3: Kestrel - 16 posts of 1 MiB at once, one datagram of 50 lost, echoed" 30 "answered=16~of=16~patterns=16" \
    "${common[@]}" --port "$lossy_port" --many on --repeat 16 --post /echo:1048576
  lossy_stop
  stop_peer
}

# tls12_dotnet_h3: nothing - QUIC is TLS 1.3's alone (RFC 9001 4.2).
tls12_dotnet_h3() { :; }

# ===== (M5's client, C5) gRPC over the HttpClient handler, and the trailers it lives by, over HTTP/3 too

# suite_with_msquic PEER WHAT CLASS...: classes of the suite, from the built suite, a case each: PEER names them, WHAT says over what they run.
# A class that skipped anything found no msquic: that is a peer which is not there, not a pass.
suite_with_msquic() {
  local peer="$1" what="$2" dotnet class log status suite="$here/tests/HttpAsm.Tests/bin/$config/net10.0/HttpAsm.Tests.dll"
  shift 2
  dotnet="$(command -v dotnet || echo "$HOME/.dotnet/dotnet")"
  [ -x "$dotnet" ] || { skip "$peer" "no dotnet"; return; }
  [ -f "$suite" ] || { skip "$peer" "the suite is not built: dotnet build tests/HttpAsm.Tests -c $config"; return; }
  for class in "$@"; do
    log="$(logname "$peer: $class")"
    timeout 600 env ${HTTPASM_MSQUIC:+LD_LIBRARY_PATH="$HTTPASM_MSQUIC"} "$dotnet" "$suite" -class "HttpAsm.Tests.$class" > "$log" 2>&1
    status=$?
    # Only what a case gives as its reason says that there was no msquic: some are left out for reasons of their own (what Kestrel does not do), wherever they run.
    if [ "$status" = 0 ] && grep -q "finds no libmsquic" "$log"; then
      skip "$peer: $class" ".NET finds no msquic: Microsoft's package libmsquic, or the folder of its libmsquic.so.2 in HTTPASM_MSQUIC"
    else
      result "$peer: $class - $(grep -o 'Total: [0-9]*' "$log" | tail -1 | tr -dc 0-9) cases, $what" "$status" \
        "exit $status: $(sed -n 's/^ *HttpAsm\.Tests\.\(.*\) \[FAIL\].*/\1;/p' "$log" | sort -u | tr '\n' ' ' | head -c 1500) the first: $(grep -A3 '\[FAIL\]' "$log" | head -4 | tr '\n' ' ' | head -c 600)"
    fi
  done
}

# peer_dotnet_grpc: the suite's four classes. (The last of them skips nothing: without a msquic it asks our handler alone, as in the suite's own runs.)
peer_dotnet_grpc() {
  suite_with_msquic dotnet_grpc "over HTTP/1.1, HTTP/2 and HTTP/3" HttpClientGrpcTests HttpClientTrailerTests HttpClientConversationTests HttpClientErrorCodeTests
}

# tls12_dotnet_grpc: nothing - what lies above TLS does not change with its version.
tls12_dotnet_grpc() { :; }

# peer_kestrel_h3: (2026-12-31) the ASP.NET Core server's classes that say an app's lines on Kestrel too, whose clients have to see the same of both.
peer_kestrel_h3() {
  suite_with_msquic kestrel_h3 "ours beside Kestrel, over HTTP/3 too" AspNetCoreHttp3Tests AspNetCoreSideBySideTests AspNetCoreRequestsTests AspNetCoreClientCertificatesTests AspNetCoreSettingsTests \
    AspNetCoreStreamingTests AspNetCoreSlowClientsTests
}

# tls12_kestrel_h3: nothing - QUIC is TLS 1.3's alone, and what these ask over TCP they ask in both versions by themselves.
tls12_kestrel_h3() { :; }

# ===== (M5's client, C5) httpasm-auth - the library's Basic and Digest (tests/interop/auth.c) - against Apache, lighttpd and nginx.

# auth_case NAME EXPECT AUTH-ARGS...: httpasm-auth against the running server; passes when its output holds a line matching each of
# EXPECT's extended regular expressions whole (space-separated; "~" stands for a space). (Its exit status says only whether every
# request was let in, which a case of a wrong password does not want: EXPECT's "taken=" line says how many were.)
auth_case() {
  local name="$1" expect="$2"
  shift 2
  local log re
  log="$(logname "$name")"
  timeout 60 "$work/auth" "$@" > "$log" 2>&1
  for re in $expect; do
    re="${re//\~/ }"
    grep -qxE -- "$re" "$log" || { result "$name" 1 "no line ${re} in: $(tr '\n' ' ' < "$log" | head -c 400)"; return; }
  done
  result "$name" 0
}

# peer_auth: each server on a free port, its user files made here: "Mufasa", and a name with a quote, a backslash and a space.
peer_auth() {
  local d="$work/auth-servers" port modules password="Circle of Life" odd='The "Lion" \ King'
  rm -rf "${d:?}"
  mkdir -p "$d/www/md5" "$d/www/sha256" "$d/www/sha512" "$d/www/either" "$d/www/digest" "$d/www/old" "$d/www/basic" "$d/tmp"
  for name in md5 sha256 sha512 either digest old basic; do echo "let in" > "$d/www/$name/page"; done
  python3 - "$d" "$password" "$odd" <<'FILES' || { result "auth: the user files" 1 "python3 could not make them"; return; }
import hashlib, sys
d, password, odd = sys.argv[1:]
def line(user, realm, hash):
    return "%s:%s:%s\n" % (user, realm, hashlib.new(hash, ("%s:%s:%s" % (user, realm, password)).encode()).hexdigest())
open(d + "/apache.digest", "w").write("".join(line(u, "apache", "md5") for u in ("Mufasa", odd)))
open(d + "/lighttpd.digest", "w").write("".join(line("Mufasa", r, h) for r, h in (("r-md5", "md5"), ("r-sha256", "sha256"), ("r-sha512", "sha512_256"), ("r-either", "sha256"), ("r-either", "md5"))))
open(d + "/basic", "w").write("Mufasa:{PLAIN}%s\n" % password)
open(d + "/basic-sha", "w").write("Mufasa:{SHA}%s\n" % __import__("base64").b64encode(hashlib.sha1(password.encode()).digest()).decode())
FILES

  # Apache: its own configuration, no file of the system's but its modules
  modules=/usr/lib/apache2/modules
  if command -v apache2 >/dev/null && [ -f "$modules/mod_auth_digest.so" ]; then
    port="$(free_port)"
    { printf 'ServerRoot %s\nServerName localhost\nListen 127.0.0.1:%s\nPidFile %s/apache.pid\nErrorLog %s/apache.log\nMutex file:%s/tmp\n' "$d" "$port" "$d" "$d" "$d"
      printf 'KeepAlive On\nDocumentRoot %s/www\n' "$d"
      for name in mpm_event authn_core authn_file authz_core authz_user auth_basic auth_digest; do printf 'LoadModule %s_module %s/mod_%s.so\n' "$name" "$modules" "$name"; done
      for name in digest old; do
        printf '<Location /%s>\nAuthType Digest\nAuthName apache\nAuthDigestProvider file\nAuthUserFile %s/apache.digest\nRequire valid-user\n' "$name" "$d"
        [ "$name" = old ] && echo 'AuthDigestNonceLifetime 1'
        echo '</Location>'
      done
      printf '<Location /basic>\nAuthType Basic\nAuthName apache\nAuthBasicProvider file\nAuthUserFile %s/basic-sha\nRequire valid-user\n</Location>\n' "$d"
    } > "$d/apache.conf"
    APACHE_RUN_DIR="$d" apache2 -d "$d" -f "$d/apache.conf" -DFOREGROUND > "$(logname auth.apache)" 2>&1 &
    peer_pid=$!
    if wait_port "$port"; then
      auth_case "auth: Apache - Digest with MD5, twenty requests under one nonce, each proven" \
        "challenge~status=401~scheme=digest~strength=1~offers=auth request=1~status=200~count=1~qop=auth~proof=proven~next=0~stale=0 request=20~status=200~count=20~qop=auth~proof=proven~next=0~stale=0 taken=20~of=20~proven=20" \
        --port "$port" --path /digest/page --user Mufasa --password "$password" --requests 20
      auth_case "auth: Apache - Digest, a user name with quotes, a backslash and spaces" "taken=3~of=3~proven=3" \
        --port "$port" --path /digest/page --user "$odd" --password "$password"
      auth_case "auth: Apache - Digest, a query in the target" "taken=3~of=3~proven=3" --port "$port" --path '/digest/page?a=b,c&d=%22' --user Mufasa --password "$password"
      auth_case "auth: Apache - Digest, a wrong password refused, its nonce not old" "request=1~status=401~count=1~qop=auth~proof=none~next=0~stale=0 taken=0~of=2~proven=0" \
        --port "$port" --path /digest/page --user Mufasa --password "circle of life" --requests 2
      auth_case "auth: Apache - Digest, a nonce that grew old, renewed" "request=2~status=200~count=1~qop=auth~proof=proven~next=[01]~stale=1 taken=3~of=3~proven=3" \
        --port "$port" --path /old/page --user Mufasa --password "$password" --pause-ms 2100
      auth_case "auth: Apache - Basic" "challenge~status=401~scheme=basic~strength=0~offers=none taken=3~of=3~proven=0" --port "$port" --path /basic/page --user Mufasa --password "$password"
      auth_case "auth: Apache - Basic, a wrong password refused" "taken=0~of=3~proven=0" --port "$port" --path /basic/page --user Mufasa --password x
    else
      result "auth: Apache started" 1 "$(cat "$(logname auth.apache)" "$d/apache.log" 2>/dev/null | tail -c 300)"
    fi
    stop_peer
  else
    skip "auth: Apache" "apache2 is not installed"
  fi

  # lighttpd: Digest with each hash, and one place that offers two of them
  if command -v lighttpd >/dev/null; then
    port="$(free_port)"
    { printf 'server.document-root = "%s/www"\nserver.bind = "127.0.0.1"\nserver.port = %s\nserver.errorlog = "%s/lighttpd.log"\n' "$d" "$port" "$d"
      printf 'server.modules = ("mod_auth", "mod_authn_file")\nauth.backend = "htdigest"\nauth.backend.htdigest.userfile = "%s/lighttpd.digest"\nauth.require = (\n' "$d"
      while read -r name algorithm; do
        printf '  "/%s/" => ("method" => "digest", "realm" => "r-%s", "require" => "valid-user", "algorithm" => "%s"),\n' "$name" "$name" "$algorithm"
      done <<'PLACES'
md5 MD5
sha256 SHA-256
sha512 SHA-512-256
either MD5|SHA-256
PLACES
      echo ')'
    } > "$d/lighttpd.conf"
    lighttpd -D -f "$d/lighttpd.conf" > "$(logname auth.lighttpd)" 2>&1 &
    peer_pid=$!
    if wait_port "$port"; then
      auth_case "auth: lighttpd - Digest with MD5, twenty requests under one nonce" "challenge~status=401~scheme=digest~strength=1~offers=auth taken=20~of=20~proven=0" \
        --port "$port" --path /md5/page --user Mufasa --password "$password" --requests 20
      auth_case "auth: lighttpd - Digest with SHA-256" "challenge~status=401~scheme=digest~strength=2~offers=auth taken=5~of=5~proven=0" \
        --port "$port" --path /sha256/page --user Mufasa --password "$password" --requests 5
      auth_case "auth: lighttpd - Digest with SHA-512-256" "challenge~status=401~scheme=digest~strength=2~offers=auth taken=5~of=5~proven=0" \
        --port "$port" --path /sha512/page --user Mufasa --password "$password" --requests 5
      auth_case "auth: lighttpd - Digest, SHA-256 taken where MD5 is offered too" "challenge~status=401~scheme=digest~strength=2~offers=auth taken=3~of=3~proven=0" \
        --port "$port" --path /either/page --user Mufasa --password "$password"
      auth_case "auth: lighttpd - Digest, a wrong password refused" "taken=0~of=2~proven=0" --port "$port" --path /sha256/page --user Mufasa --password x --requests 2
      auth_case "auth: lighttpd - Digest for a POST with a content" "challenge~status=401~scheme=digest~strength=2~offers=auth taken=3~of=3~proven=0" \
        --port "$port" --path /sha256/page --user Mufasa --password "$password" --post "a content"
    else
      result "auth: lighttpd started" 1 "$(cat "$(logname auth.lighttpd)" "$d/lighttpd.log" 2>/dev/null | tail -c 300)"
    fi
    stop_peer
  else
    skip "auth: lighttpd" "lighttpd is not installed"
  fi

  # nginx: Basic alone is its own
  if command -v nginx >/dev/null; then
    port="$(free_port)"
    { printf 'daemon off;\nmaster_process off;\npid %s/nginx.pid;\nerror_log %s/nginx.log;\nevents { worker_connections 64; }\nhttp {\n  access_log off;\n' "$d" "$d"
      for name in client_body proxy fastcgi uwsgi scgi; do printf '  %s_temp_path %s/tmp/%s;\n' "$name" "$d" "$name"; done
      printf '  server { listen 127.0.0.1:%s; root %s/www; auth_basic "nginx"; auth_basic_user_file %s/basic; }\n}\n' "$port" "$d" "$d"
    } > "$d/nginx.conf"
    nginx -c "$d/nginx.conf" > "$(logname auth.nginx)" 2>&1 &
    peer_pid=$!
    if wait_port "$port"; then
      auth_case "auth: nginx - Basic" "challenge~status=401~scheme=basic~strength=0~offers=none taken=3~of=3~proven=0" --port "$port" --path /basic/page --user Mufasa --password "$password"
      auth_case "auth: nginx - Basic, a wrong password refused" "taken=0~of=3~proven=0" --port "$port" --path /basic/page --user Mufasa --password x
    else
      result "auth: nginx started" 1 "$(cat "$(logname auth.nginx)" "$d/nginx.log" 2>/dev/null | tail -c 300)"
    fi
    stop_peer
  else
    skip "auth: nginx" "nginx is not installed"
  fi

  # squid: a proxy that asks for each tunnel (here to its own port: something has to listen there). A nonce count that comes twice makes the
  # nonce stale to it (6.13), so twenty tunnels under one nonce say that every count was new. It runs under a name of its own (-n): the files it
  # keeps in /dev/shm are called by it, and where the system's squid runs already, as another user, one more "squid" cannot make them ("File exists")
  local helper
  helper="$(ls /usr/lib/squid/digest_file_auth /usr/lib64/squid/digest_file_auth 2>/dev/null | head -1)"
  if command -v squid >/dev/null && [ -n "$helper" ]; then
    port="$(free_port)"
    printf 'Mufasa:%s\n' "$password" > "$d/squid.digest"
    { printf 'auth_param digest program %s %s/squid.digest\nauth_param digest realm squid\nacl known proxy_auth REQUIRED\n' "$helper" "$d"
      printf 'http_access allow known\nhttp_access deny all\nhttp_port 127.0.0.1:%s\npid_filename %s/squid.pid\ncache_log %s/squid.log\n' "$port" "$d" "$d"
      printf 'access_log none\ncache_store_log none\ncoredump_dir %s\ncache deny all\nshutdown_lifetime 0 seconds\nvisible_hostname interop\n' "$d"
    } > "$d/squid.conf"
    squid -N -n interopauth -f "$d/squid.conf" > "$(logname auth.squid)" 2>&1 &
    peer_pid=$!
    if wait_port "$port"; then
      auth_case "auth: squid - Digest for twenty tunnels under one nonce" \
        "challenge~status=407~scheme=digest~strength=1~offers=auth request=1~status=200~count=1~qop=auth~proof=none~next=0~stale=0 request=20~status=200~count=20~qop=auth~proof=none~next=0~stale=0 taken=20~of=20~proven=0" \
        --port "$port" --connect "127.0.0.1:$port" --user Mufasa --password "$password" --requests 20
      auth_case "auth: squid - Digest for a tunnel, a wrong password refused" "request=1~status=407~count=1~qop=auth~proof=none~next=0~stale=0 taken=0~of=2~proven=0" \
        --port "$port" --connect "127.0.0.1:$port" --user Mufasa --password x --requests 2
    else
      result "auth: squid started" 1 "$(cat "$(logname auth.squid)" "$d/squid.log" 2>/dev/null | tail -c 300)"
    fi
    stop_peer
  else
    skip "auth: squid" "squid, or its digest_file_auth, is not installed"
  fi
}

# tls12_auth: nothing - its cases go in the clear, where a server's own code is all that judges them.
tls12_auth() { :; }

for p in "${peers[@]}"; do
  case "$p" in
    curl|openssl|gnutls|bssl|rustls|browsers|nginx|h2o|quictls|quicossl|hqossl|h3ossl|nghttp|aioquic|aioquic_server) ;;
    ossl_server|schannel|browsers_h3|curl_h3|up_h2|up_h3|up_proxy|dotnet_h3|dotnet_grpc|kestrel_h3|auth) ;;
    *) echo "run.sh: unknown peer $p" >&2; exit 2 ;;
  esac
  # (10c) each peer's TLS 1.3 cases, then its TLS 1.2 cases, as HTTPASM_INTEROP_TLS names them -
  # the second set runs even when the first returned early: each does its own peer's checks
  case " $tls_versions " in *" 1.3 "*) "peer_$p"; stop_serve; stop_peer ;; esac
  case " $tls_versions " in *" 1.2 "*) "tls12_$p"; stop_serve; stop_peer ;; esac
done

echo "interop: $pass passed, $fail failed, $skipped skipped (logs: $work/logs)"
for f in "${failures[@]}"; do echo "interop: failed - $f"; done
[ "$fail" -eq 0 ]
