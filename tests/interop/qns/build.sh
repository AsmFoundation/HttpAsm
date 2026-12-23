#!/usr/bin/env bash
# =============================================================================
# build.sh - (M4 step 12c) builds httpasm-qns:latest, HttpAsm's image for the QUIC interop runner, on a Linux host
# with Docker: the runner's endpoint base image pinned by digest (below), httpasm-qns compiled on it (Dockerfile's
# builder stage) against the libhttpasm.so given - the library the run tests, built beforehand (the Release
# configuration: dotnet build tests/HttpAsm.Tests -c Release, which builds it first). And (M5's client, C4f)
# httpasm-qns-up:latest, the same with its client over the asynchronous upstream client (QNS_ENGINE, endpoint.c's
# header): run.sh's role "upstream".
#
# The base: martenseemann/quic-network-simulator-endpoint, the image every runner endpoint is built on (its
# setup.sh routes the container's traffic through the simulator), at the digest it had when step 12c began (built
# 2026-11-25, Ubuntu 24.04, glibc 2.39). A new base is pinned here by hand after a run on it, never followed silently:
# the runner's results must say which endpoint they judged.
#
# Usage: tests/interop/qns/build.sh [LIBRARY]   (default: src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so)
# QNS_GROUPS=LIST in the environment builds a measurement's image instead, its client offering those key shares'
# groups (endpoint.c's header) - tagged httpasm-qns:latest all the same, as the runner knows that tag alone: build the
# runner's own image again after such a measurement.
# Prints the two images' IDs. Exit status: docker build's, or 2 when the library is missing.
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
base=martenseemann/quic-network-simulator-endpoint@sha256:78d81987a522d543e0781f89c46954a6427588f891b52456f744391ac2b9909b
library="${1:-$here/src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so}"
[ -f "$library" ] || { echo "build.sh: no library at $library (build the Release configuration first)" >&2; exit 2; }

# The context: the C headers (httpasm.h includes httpasm_fields.h) and the program, compiled in the image; the
# library, copied; the entry point.
context="$(mktemp -d)"
trap 'rm -rf "${context:?}"' EXIT
cp "$here/src/HttpAsm/include/httpasm.h" "$here/src/HttpAsm/include/httpasm_fields.h" "$here/tests/interop/qns/endpoint.c" \
   "$here/tests/interop/qns/run_endpoint.sh" "$here/tests/interop/qns/Dockerfile" "$context/"
cp "$library" "$context/libhttpasm.so"
docker build -q --build-arg BASE="$base" --build-arg QNS_GROUPS="${QNS_GROUPS:-}" -t httpasm-qns:latest "$context"
docker build -q --build-arg BASE="$base" --build-arg QNS_GROUPS="${QNS_GROUPS:-}" --build-arg QNS_ENGINE=upstream \
  -t httpasm-qns-up:latest "$context"
