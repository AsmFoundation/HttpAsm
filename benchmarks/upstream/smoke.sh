#!/bin/sh
# smoke.sh: phase G's asynchronous upstream client end to end, in one container (run by `docker run ... sh /w/smoke.sh`).
#
# Why these cases: each exercises one path of upstream.asm that a unit test would also need, but here against a real
# server process and real sockets, so the whole loop (dial, write, parse, keep-alive, fail-over, done(), the answer
# applied on the worker) runs once before the C# suite is written:
#   1-3  a plain answer, then five on one client connection (the upstream's port shows reuse), then /local
#   4    a POST body forwarded (its length comes back)
#   5    a chunked answer with a trailer (decoded in place)
#   6    a 20 MiB answer (past 8 MiB: the input grows; the owner's note)
#   7    a close-delimited answer (the connection is not kept)
#   8    a HEAD and a 204 (no body)
#   9    HTTP/2 with prior knowledge to the server, HTTP/1.1 to the upstream
#   10   a dead first member: fail-over to the live one, at once
#   11   every member dead: 502 after try_duration (5 s)
#   12   a clean stop
# Output: one line per case, "ok" or "FAIL: ..."; exit status 0 when all passed.
set -u
cd /w
apt-get update -qq >/dev/null && apt-get install -y -qq gcc libc6-dev curl python3 >/dev/null 2>&1
gcc -O2 -std=c11 -Wall -Wextra -Werror -I/h/include upprobe.c -L/h/lib -l:libhttpasm.so -Wl,-rpath,/h/lib -lpthread -o /tmp/upprobe || exit 1
python3 upstream_server.py 9001 & UP=$!
sleep 0.5
/tmp/upprobe 8080 - - 127.0.0.1:9009,127.0.0.1:9001 2>/tmp/probe.log & PROBE=$!
sleep 0.5
fails=0
check() {   # check <case> <condition text> <actual> <expected substring>
    case "$3" in
        *"$4"*) echo "ok   $1: $2" ;;
        *) echo "FAIL $1: $2: got [$3]"; fails=$((fails + 1)) ;;
    esac
}
r=$(curl -s -m 10 http://127.0.0.1:8080/a); check 1 "plain answer" "$r" "path=/a"
r=$(curl -s -m 10 http://127.0.0.1:8080/b http://127.0.0.1:8080/b http://127.0.0.1:8080/b http://127.0.0.1:8080/b http://127.0.0.1:8080/b | grep -o 'port=[0-9]*' | sort -u | wc -l)
check 2 "five requests, one upstream connection" "$r" "1"
r=$(curl -s -m 10 http://127.0.0.1:8080/local); check 3 "/local" "$r" "hello"
r=$(curl -s -m 10 -X POST --data-binary 'abcdefgh' http://127.0.0.1:8080/post); check 4 "POST body forwarded" "$r" "length=8"
r=$(curl -s -m 10 http://127.0.0.1:8080/chunked); check 5 "chunked answer" "$r" "one-two-three"
r=$(curl -s -m 30 -o /dev/null -w '%{http_code} %{size_download}' http://127.0.0.1:8080/big/20971520); check 6 "20 MiB answer" "$r" "200 20971520"
r=$(curl -s -m 10 http://127.0.0.1:8080/close); check 7 "close-delimited answer" "$r" "until the close"
r=$(curl -s -m 10 -I http://127.0.0.1:8080/head -o /dev/null -w '%{http_code}'); check 8a "HEAD" "$r" "200"
r=$(curl -s -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/status/204); check 8b "204" "$r" "204"
r=$(curl -s -m 10 --http2-prior-knowledge http://127.0.0.1:8080/h2 -w ' %{http_version}'); check 9 "HTTP/2 to the server" "$r" "path=/h2"
check 10 "fail-over past a dead first member" "$(curl -s -m 10 http://127.0.0.1:8080/again)" "path=/again"
kill $UP; sleep 0.3
start=$(date +%s%N)
r=$(curl -s -m 20 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/dead)
took=$(( ($(date +%s%N) - start) / 1000000 ))
check 11 "all members dead: 502" "$r" "502"
echo "     (took ${took} ms; try_duration is 5000)"
kill -TERM $PROBE; wait $PROBE; code=$?
check 12 "clean stop" "exit $code" "exit 0"
cat /tmp/probe.log
echo "failures: $fails"
exit $fails
