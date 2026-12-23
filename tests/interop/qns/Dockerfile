# =============================================================================
# Dockerfile - (M4 step 12c) HttpAsm's QUIC interop runner image: the runner's endpoint base image (setup.sh,
# wait-for-it.sh, the routes through its network simulator), pinned by digest by tests/interop/qns/build.sh (the
# BASE argument), with httpasm-qns (endpoint.c) and the libhttpasm.so build.sh puts in the context - the library is
# the one the step tests, built outside the image; only the small program is compiled here, in a builder stage on
# the same base, so it links against exactly the glibc it runs on (a program linked on a newer glibc binds symbols
# such as fstat to versions an older one lacks; the library itself references libc without versions).
# The binary finds the library beside it (its rpath is $ORIGIN).
# =============================================================================
ARG BASE

FROM ${BASE} AS builder
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY httpasm.h httpasm_fields.h endpoint.c libhttpasm.so /build/
RUN cd /build && gcc -O2 -std=c11 -Wall -Wextra -Werror -I /build endpoint.c -L /build -l:libhttpasm.so \
    -Wl,-rpath,'$ORIGIN' -lpthread -o httpasm-qns

FROM ${BASE}
COPY --from=builder /build/httpasm-qns /build/libhttpasm.so /httpasm/
COPY --chmod=755 run_endpoint.sh /httpasm/run_endpoint.sh
# QNS_GROUPS (endpoint.c's header): empty in the image the runner judges - the library's key shares; build.sh sets it
# for a measurement's image only (the runner passes its endpoints no environment of their own, so the image carries it).
ARG QNS_GROUPS=
ENV QNS_GROUPS=${QNS_GROUPS}
# QNS_ENGINE (endpoint.c's header): empty in httpasm-qns, "upstream" in httpasm-qns-up, the client over the
# asynchronous upstream client (build.sh makes the two).
ARG QNS_ENGINE=
ENV QNS_ENGINE=${QNS_ENGINE}
ENTRYPOINT [ "/httpasm/run_endpoint.sh" ]
