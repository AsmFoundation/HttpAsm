/*
 * client_tls.c - fuzzes the httpasm client over TLS (M2 step 5): client.c compiled with
 * FUZZ_TLS, whose header says what changes - the server thread speaks TLS 1.3 through the engine
 * (tls_peer.h), the client connects with httpasm_client_connect_tls, the answer comes in records
 * of the size the input picks, with or without close_notify after it - and what the oracle adds:
 * a body that runs to the close is refused (-ECONNRESET) when no close_notify ended it. Its
 * seeds and dictionary are client's (tests/fuzz/one.sh: the twin).
 */
#define FUZZ_TLS 1
#include "client.c"
