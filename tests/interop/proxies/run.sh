#!/usr/bin/env bash
# =============================================================================
# run.sh - (M5's client, C5) HttpAsmHandler, and .NET's own SocketsHttpHandler beside it, through the proxies that other people wrote: squid (HTTP, in the clear and
# over TLS; asking in Basic, Digest, and NTLM and Negotiate, which Samba judges), tinyproxy (HTTP; it closes a connection with each refusal, where squid does
# not), microsocks (SOCKS 5) and OpenSSH's ssh -D (SOCKS 4, 4a and 5). Behind each of them nginx (HTTP/1.1, HTTP/2, either over TLS 1.3) and httpasm-serve,
# which gives a content back.
#
# Usage: tests/interop/proxies/run.sh [PROXY...]
#   PROXY: squid tinyproxy microsocks ssh; all four by default. One that is not installed is skipped, and said.
#   Everything runs on loopback, on free ports, in a new folder, which goes at the end together with every process; KEEP=1 leaves the folder. CONFIG
#   (Release): the build of the library and of the handler that is taken, made if it is not there. NTLM_AUTH: Samba's ntlm_auth, if it is not on the path; without
#   one squid asks in neither NTLM nor Negotiate. HTTPASM_MANAGED_NTLM=1: both handlers' NTLM is .NET's own, whatever mechanism GSS-API has installed here.
#   CASES=TEXT: only the cases whose name has TEXT in it. HTTPASM_REQUIRE_INTEROP=1 (CI): a proxy that is not installed, and a squid without Samba's judge, fail the run.
#   Exit status: 0 when no case of HttpAsm's failed, 1 when one did, 2 when what every proxy needs is missing or did not start. .NET's handler is there for
#   comparison: what it fails at is printed and counted too.
#
# The cases are dotnet_proxies.cs's, beside this file: a process for each proxy and way to ask.
#
# Debian's and Ubuntu's packages: squid winbind (Samba's ntlm_auth, which needs no winbindd here) tinyproxy-bin microsocks openssh-server nginx-light openssl gcc.
# The services they bring are not used, and need not run. Every name and password here is made up.
# =============================================================================
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PATH=$PATH:/usr/sbin:/sbin
CONFIG="${CONFIG:-Release}"
wanted=("$@")
[ ${#wanted[@]} -gt 0 ] || wanted=(squid tinyproxy microsocks ssh)
# (.NET asks GSS-API for its SPNEGO first, and a mechanism of NTLM's that is installed there takes the conversation away from .NET's own)
[ -z "${HTTPASM_MANAGED_NTLM:-}" ] || export GSS_MECH_CONFIG=/dev/null
for tool in dotnet nginx openssl cc python3; do
  command -v "$tool" > /dev/null || { echo "run.sh: $tool is missing (the packages are named in this file)" >&2; exit 2; }
done

work="$(mktemp -d "${TMPDIR:-/tmp}/httpasm-proxies-XXXXXX")"
pids=()
# end: every process that was started stops, squid's helpers with their squid, and the folder goes; on every way out of here.
end() {
  local p
  for p in "${pids[@]}"; do kill -TERM "$p" 2> /dev/null; done
  for p in "${pids[@]}"; do wait "$p" 2> /dev/null; done
  if [ -n "${KEEP:-}" ]; then echo "run.sh: left in $work" >&2; else rm -rf "${work:?}"; fi
}
trap end EXIT
# fail WHAT [LOG...]: says what did not start and what the logs say, and ends with 2.
fail() { echo "run.sh: $1" >&2; shift; [ $# = 0 ] || tail -n 20 "$@" >&2 2> /dev/null; exit 2; }
# free_port: a port that nobody holds and that this run has not had before (../free_port.py says why both matter).
free_port() { python3 "$root/tests/interop/free_port.py" "$work/ports"; }
# opens PORT...: waits until somebody listens on each of them.
opens() {
  local port i
  for port in "$@"; do
    for i in $(seq 200); do (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null && continue 2; sleep 0.05; done
    echo "run.sh: nothing listens on $port" >&2
    return 1
  done
}

# ---- the program, and httpasm-serve
dotnet build "$root/tests/interop/proxies/dotnet_proxies.cs" -c "$CONFIG" -o "$work/bin" -v q --nologo -clp:NoSummary > "$work/build.log" 2>&1 || fail "dotnet_proxies.cs does not build" "$work/build.log"
lib="$root/src/HttpAsm/bin/$CONFIG/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || fail "no libhttpasm.so in $lib"
cc -O2 -std=c11 -D_DEFAULT_SOURCE -I "$root/src/HttpAsm/include" "$root/tests/interop/serve.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$work/serve" || fail "serve.c does not build"

# ---- the files, the certificates: one root, one leaf for localhost and 127.0.0.1, which the servers and the proxies over TLS show alike
mkdir -p "$work/www" "$work/tmp"
for n in 0 1 16384 16385 1048576; do head -c "$n" /dev/urandom > "$work/www/s$n"; done
{
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=the proxies interop root' -keyout "$work/ca.key" -out "$work/ca.crt" &&
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$work/leaf.cnf" &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -keyout "$work/leaf.key" -out "$work/leaf.csr" &&
  openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/leaf.cnf" -out "$work/leaf.crt"
} > "$work/openssl.log" 2>&1 || fail 'no certificate' "$work/openssl.log"

# ---- the servers. On both loopbacks: "localhost" is the proxies' to resolve, and squid and microsocks take ::1 for it.
h1="$(free_port)"; h2="$(free_port)"; tls="$(free_port)"; none="$(free_port)"
cat > "$work/nginx.conf" << END
daemon off; master_process off; worker_processes 1; pid $work/nginx.pid; error_log $work/nginx.log;
events { worker_connections 256; }
http {
  access_log off; keepalive_requests 100000;
  client_body_temp_path $work/tmp/body; proxy_temp_path $work/tmp/proxy; fastcgi_temp_path $work/tmp/fastcgi; uwsgi_temp_path $work/tmp/uwsgi; scgi_temp_path $work/tmp/scgi;
  server {
    listen 127.0.0.1:$h1; listen [::1]:$h1;
    listen 127.0.0.1:$h2 http2; listen [::1]:$h2 http2;
    listen 127.0.0.1:$tls ssl http2; listen [::1]:$tls ssl http2;
    ssl_certificate $work/leaf.crt; ssl_certificate_key $work/leaf.key; ssl_protocols TLSv1.3;
    root $work/www;
  }
}
END
nginx -c "$work/nginx.conf" -p "$work" > "$work/nginx.out" 2>&1 & pids+=($!)
opens "$h1" || fail 'nginx does not listen' "$work/nginx.out" "$work/nginx.log"
"$work/serve" --port 0 > "$work/serve.out" 2>&1 & pids+=($!)
for _ in $(seq 200); do grep -q listening "$work/serve.out" && break; sleep 0.05; done
echo_port="$(sed -n 's/.*listening on [^ ]*:\([0-9]*\).*/\1/p' "$work/serve.out" | head -1)"
[ -n "$echo_port" ] || fail 'httpasm-serve does not listen' "$work/serve.out"
"$work/serve" --bind ::1 --port "$echo_port" > "$work/serve6.out" 2>&1 & pids+=($!)
for _ in $(seq 200); do grep -q listening "$work/serve6.out" && break; sleep 0.05; done
grep -q listening "$work/serve6.out" || fail 'httpasm-serve does not listen on ::1' "$work/serve6.out"
echo "== behind the proxies: $(nginx -v 2>&1 | sed 's/.*version: //'), and httpasm-serve for contents"

status=0
# skips WHAT WHY: what is left out, which is a failure where everything is wanted: a run that quietly tested nothing would look like one that passed.
skips() {
  if [ "${HTTPASM_REQUIRE_INTEROP:-0}" = 1 ]; then echo "FAIL $1: $2 (HTTPASM_REQUIRE_INTEROP=1)"; status=1; else echo "SKIP $1: $2"; fi
}
# through NAME PROXY-URI USER:PASSWORD|- HOST [session|refused STATUS|refused socks]: the program's cases through one proxy, its lines printed and counted.
through() {
  local name="$1" line
  shift
  echo "== $name"
  timeout 300 dotnet "$work/bin/dotnet_proxies.dll" "$1" "$2" "$3" "$h1" "$h2" "$tls" "$echo_port" "$none" "$work/ca.crt" "$work/www" "${@:4}" > "$work/cases" 2>&1 || status=1
  tee -a "$work/all-cases" < "$work/cases"
  [ -n "${CASES:-}" ] || grep -q '^PASS HttpAsm\|^FAIL HttpAsm' "$work/cases" || { echo "FAIL $name - no case ran"; status=1; }
}
# starts WHAT PORT...: whether the proxy WHAT listens; a failure of its own where it does not.
starts() {
  local what="$1"
  shift
  opens "$@" && return 0
  echo "FAIL $what does not start"; tail -n 5 "$work/$what".* 2> /dev/null
  status=1
  return 1
}

# squid reads requests and opens tunnels: in the clear and over TLS, and a port behind each scheme that it asks in.
run_squid() {
  local open secure basic digest ntlm ntlm_tls negotiate samba judge helpers=/usr/lib/squid
  [ -d "$helpers" ] || helpers=/usr/lib64/squid
  open="$(free_port)"; secure="$(free_port)"; basic="$(free_port)"; digest="$(free_port)"; ntlm="$(free_port)"; ntlm_tls="$(free_port)"; negotiate="$(free_port)"
  printf 'user:%s\n' "$(openssl passwd -apr1 secret)" > "$work/passwd"
  printf 'user:outside:%s\n' "$(printf 'user:outside:secret' | md5sum | cut -d' ' -f1)" > "$work/digest"
  # (Samba's helper judges by a password of its own command line then, and asks no domain. Squid's own ntlm_fake_auth is no judge: its challenge names a place
  # outside of itself, which a client that reads it refuses.)
  samba="${NTLM_AUTH:-$(command -v ntlm_auth)}"
  judge="$samba --username=user --password=secret --domain=outside --configfile=/dev/null"
  cat > "$work/squid.conf" << END
auth_param basic program $helpers/basic_ncsa_auth $work/passwd
auth_param basic realm outside
auth_param digest program $helpers/digest_file_auth -c $work/digest
auth_param digest realm outside
${samba:+auth_param ntlm program $judge --helper-protocol=squid-2.5-ntlmssp
auth_param ntlm children 80 startup=2 idle=2
auth_param ntlm keep_alive on
auth_param negotiate program $judge --helper-protocol=gss-spnego
auth_param negotiate children 80 startup=2 idle=2
auth_param negotiate keep_alive on}
acl open localport $open $secure
acl basic localport $basic
acl digest localport $digest
auth_schemes basic basic
auth_schemes digest digest
${samba:+acl ntlm localport $ntlm $ntlm_tls
acl negotiate localport $negotiate
auth_schemes ntlm ntlm
auth_schemes negotiate negotiate}
acl known proxy_auth REQUIRED
acl origins port $h1 $h2 $tls $echo_port $none
http_access deny !origins
http_access allow open
http_access allow known
http_access deny all
http_port 127.0.0.1:$open
http_port 127.0.0.1:$basic
http_port 127.0.0.1:$digest
https_port 127.0.0.1:$secure tls-cert=$work/leaf.crt tls-key=$work/leaf.key
${samba:+http_port 127.0.0.1:$ntlm
http_port 127.0.0.1:$negotiate
https_port 127.0.0.1:$ntlm_tls tls-cert=$work/leaf.crt tls-key=$work/leaf.key}
pid_filename $work/squid.pid
cache_log $work/squid.log
access_log stdio:$work/access.log squid
cache_store_log none
coredump_dir $work
cache deny all
shutdown_lifetime 0 seconds
visible_hostname outside
END
  # (-n: its shared memory in /dev/shm is called by its service's name, and a squid of another user that runs already would hold the usual one)
  squid -N -n httpasmproxies -f "$work/squid.conf" > "$work/squid.out" 2>&1 & pids+=($!)
  starts squid "$open" "$secure" || return
  through "squid $(squid -v | sed -n 's/.*Version //p' | head -1), in the clear" "http://127.0.0.1:$open" - localhost
  through "squid over TLS" "https://localhost:$secure" - localhost
  through "squid asks in Basic" "http://127.0.0.1:$basic" user:secret localhost
  through "squid asks in Digest" "http://127.0.0.1:$digest" user:secret localhost
  if [ -n "$samba" ]; then
    echo "== Samba's judge: $("$samba" --version)"
    through "squid asks in NTLM" "http://127.0.0.1:$ntlm" user:secret localhost session
    through "squid asks in NTLM, over TLS" "https://localhost:$ntlm_tls" user:secret localhost session
    through "squid asks in Negotiate, with NTLM inside" "http://127.0.0.1:$negotiate" user:secret localhost session
    through "squid takes no wrong password, in NTLM" "http://127.0.0.1:$ntlm" user:wrong localhost refused 407
    through "squid takes no wrong password, in Negotiate" "http://127.0.0.1:$negotiate" user:wrong localhost refused 407
  else
    skips "squid asks in NTLM and in Negotiate" "there is no ntlm_auth"
  fi
  through "squid takes no wrong password, in Basic" "http://127.0.0.1:$basic" user:wrong localhost refused 407
  through "squid takes no wrong password, in Digest" "http://127.0.0.1:$digest" user:wrong localhost refused 407
  through "squid wants credentials, and there are none" "http://127.0.0.1:$digest" - localhost refused 407
  # (squid's own count: a refusal costs .NET's handler one more answer for each request and tunnel, ours for the first alone)
  awk '{ split($4, a, "/"); n[a[2]]++ } END { for (s in n) printf "squid answered %s: %d times\n", s, n[s] }' "$work/access.log" | sort
}

# tinyproxy answers a CONNECT in HTTP/1.0, and closes with a refusal.
run_tinyproxy() {
  local open known
  open="$(free_port)"; known="$(free_port)"
  printf 'Port %s\nListen 127.0.0.1\nTimeout 20\nMaxClients 100\n' "$open" > "$work/tinyproxy.conf"
  printf 'Port %s\nListen 127.0.0.1\nBasicAuth user secret\nTimeout 20\nMaxClients 100\n' "$known" > "$work/tinyproxy-known.conf"
  tinyproxy -d -c "$work/tinyproxy.conf" > "$work/tinyproxy.out" 2>&1 & pids+=($!)
  tinyproxy -d -c "$work/tinyproxy-known.conf" > "$work/tinyproxy-known.out" 2>&1 & pids+=($!)
  starts tinyproxy "$open" "$known" || return
  through "$(tinyproxy -v), in the clear" "http://127.0.0.1:$open" - localhost
  through "tinyproxy asks in Basic, and closes with each refusal" "http://127.0.0.1:$known" user:secret localhost
  through "tinyproxy wants credentials, and there are none" "http://127.0.0.1:$known" - localhost refused 407
}

# microsocks speaks SOCKS 5, with a user name or without.
run_microsocks() {
  local open known
  open="$(free_port)"; known="$(free_port)"
  microsocks -i 127.0.0.1 -p "$open" > "$work/microsocks.out" 2>&1 & pids+=($!)
  microsocks -i 127.0.0.1 -p "$known" -u user -P secret > "$work/microsocks.known" 2>&1 & pids+=($!)
  starts microsocks "$open" "$known" || return
  through "microsocks" "socks5://127.0.0.1:$open" - localhost
  through "microsocks with a user name, to an address" "socks5://127.0.0.1:$known" user:secret 127.0.0.1
  through "microsocks takes no wrong password" "socks5://127.0.0.1:$known" user:wrong localhost refused socks
  through "microsocks wants a user name, and there is none" "socks5://127.0.0.1:$known" - localhost refused socks
}

# ssh -D speaks SOCKS 4, 4a and 5; behind it an sshd of this run's own, with keys of this run's own.
run_ssh() {
  local server port d="$work/ssh"
  server="$(free_port)"; port="$(free_port)"
  mkdir -p "$d" && chmod 700 "$d"
  ssh-keygen -q -t ed25519 -N '' -f "$d/host" && ssh-keygen -q -t ed25519 -N '' -f "$d/client" && cp "$d/client.pub" "$d/authorized" && chmod 600 "$d/authorized"
  printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/host\nAuthorizedKeysFile %s/authorized\nStrictModes no\nUsePAM no\nPidFile %s/pid\nPasswordAuthentication no\n' "$server" "$d" "$d" "$d" > "$d/sshd.conf"
  /usr/sbin/sshd -D -e -f "$d/sshd.conf" > "$work/ssh.server" 2>&1 & pids+=($!)
  starts ssh "$server" || return
  ssh -N -F none -i "$d/client" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile="$d/known" -o ExitOnForwardFailure=yes -o BatchMode=yes \
      -p "$server" -D "127.0.0.1:$port" 127.0.0.1 > "$work/ssh.client" 2>&1 & pids+=($!)
  starts ssh "$port" || return
  through "ssh -D ($(ssh -V 2>&1 | cut -d, -f1)), SOCKS 4" "socks4://127.0.0.1:$port" somebody: localhost
  through "ssh -D, SOCKS 4a" "socks4a://127.0.0.1:$port" - localhost
  through "ssh -D, SOCKS 5" "socks5://127.0.0.1:$port" - localhost
}

for proxy in "${wanted[@]}"; do
  case "$proxy" in
    squid | tinyproxy | microsocks) tool="$proxy" ;;
    ssh) tool=sshd ;;
    *) echo "run.sh: no proxy is called $proxy" >&2; exit 2 ;;
  esac
  if command -v "$tool" > /dev/null; then "run_$proxy"; else skips "$proxy" "it is not installed"; fi
done
touch "$work/all-cases"
for handler in HttpAsm .NET; do
  echo "== $handler: $(grep -c "^PASS $handler " "$work/all-cases") cases passed, $(grep -c "^FAIL $handler " "$work/all-cases") failed"
done
exit "$status"
