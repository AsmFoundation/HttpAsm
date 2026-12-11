#!/bin/bash
# =============================================================================
# run_endpoint.sh - (M4 step 12c) the entry point of HttpAsm's QUIC interop runner image (tests/interop/qns/Dockerfile):
# what the runner's containers run as either role, per the runner's endpoint contract (its quic.md): /setup.sh first
# (the base image's: the routes through the network simulator), then httpasm-qns (endpoint.c), which reads ROLE,
# TESTCASE, REQUESTS and SSLKEYLOGFILE from the environment the runner sets.
#
# The client waits for the simulator to listen (sim:57832, the base image's wait-for-it.sh, 30 s) before it starts:
# a client that sends before the simulator forwards loses its first flight, and a handshake case would then judge a
# lost Initial, not the endpoints. The server starts at once (the simulator waits for it: WAITFORSERVER).
#
# Exit status: httpasm-qns's - 0, 1 a failure, 127 a test case this endpoint does not support (the runner reports it
# as "unsupported", never as a failure).
# =============================================================================
set -e

/setup.sh

if [ "$ROLE" == "client" ]; then
    /wait-for-it.sh sim:57832 -s -t 30
    echo "httpasm-qns: client, test case $TESTCASE"
else
    echo "httpasm-qns: server, test case $TESTCASE"
fi
# (exec: the runner's stop signal reaches httpasm-qns itself, which stops its server cleanly on SIGTERM)
exec /httpasm/httpasm-qns
