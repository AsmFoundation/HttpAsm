/*
 * server_tls.c - fuzzes the HTTPS server end to end (M2 step 5): server.c compiled with
 * FUZZ_TLS, whose header says what changes - both servers (epoll and io_uring) take a TLS
 * configuration, and each connection is the TLS engine's as a client (tls_peer.h), the input
 * sealed in records of the size the input picks - while every rule of server.c judges the
 * plaintext the records carry. Its seeds and dictionary are server's (tests/fuzz/one.sh: the
 * twin).
 */
#define FUZZ_TLS 1
#include "server.c"
