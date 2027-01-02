/*
 * httpasm.h - the C ABI of libhttpasm.so, HttpAsm's HTTP library in x86-64 assembly.
 *
 * Every HttpAsm consumer binds to these functions: the .NET adapters, C, Python, and NASM
 * programs (include/httpasm.inc, the same ABI). Linux x64 only for now; System V calling
 * convention. The structures' layouts are fixed: src/HttpAsm.Core/include/httpasm_abi.inc
 * declares the same offsets, and httpasm_struct_size() reports each size so a binding can
 * check its copy.
 *
 * HTTPASM_ABI_VERSION is 0 until 0.1.0 is released, and no compatibility is promised before: any
 * prerelease may change what is declared here. Compile with the header of the library you load, and
 * check httpasm_abi_version() against it.
 *
 * Memory: the parsers, the codecs, the cryptography and the TLS and QUIC engines allocate nothing. They
 * work in memory the caller provides, and what a parser fills points into the caller's own buffer: it is
 * valid while that buffer is. A server, a client, an upstream, a proxy and a store that is loaded or made
 * here take what they own from malloc, and each has a function that gives it back.
 */
#ifndef HTTPASM_H
#define HTTPASM_H

#include <stddef.h>
#include <stdint.h>

#include "httpasm_fields.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The ABI version these declarations describe. */
#define HTTPASM_ABI_VERSION 0

/* ------------------------------------------------------------------------------------------
 * Structures
 * ------------------------------------------------------------------------------------------ */

/* One field line (32 octets). name and value point into the caller's buffer and are not
 * NUL-terminated. id is the field's HTTPASM_FIELD_* id (httpasm_fields.h), 0 when it is not a
 * known field. */
typedef struct httpasm_field {
    const uint8_t *name;
    const uint8_t *value;
    uint32_t name_length;
    uint32_t value_length;
    uint16_t id;
    uint16_t flags;             /* HTTPASM_FIELD_FLAG_* */
    uint32_t reserved;
} httpasm_field;

#define HTTPASM_FIELD_FLAG_TRAILER 0x0001   /* the field came in a trailer section */
/* HPACK: decoder out, the field came as a literal never indexed; encoder in, encode it so. A
 * credential keeps this form when forwarded, so it never enters a compression context
 * (RFC 7541 6.2.3, 7.1.3). */
#define HTTPASM_FIELD_FLAG_NEVER_INDEXED 0x0002
/* HPACK encoder in: do not add this field to the dynamic table (a value that will not repeat). */
#define HTTPASM_FIELD_FLAG_NO_INDEX 0x0004

/* One request's head, as every HTTP version presents it (96 octets). */
typedef struct httpasm_request {
    const uint8_t *method;
    const uint8_t *target;      /* the request-target (HTTP/1.1) or :path (HTTP/2) */
    const uint8_t *authority;   /* HTTP/1.1: Host's value, or the authority of an absolute-form
                                   or authority-form target; HTTP/2: :authority. NULL if none. */
    const uint8_t *scheme;      /* an absolute-form target's scheme; HTTP/2: :scheme. Or NULL. */
    httpasm_field *fields;      /* the caller's array, filled from index 0 */
    uint64_t content_length;    /* with HTTPASM_REQUEST_CONTENT_LENGTH */
    uint32_t method_length;
    uint32_t target_length;
    uint32_t authority_length;
    uint32_t scheme_length;
    uint32_t field_count;
    uint32_t flags;             /* HTTPASM_REQUEST_* */
    uint32_t head_length;       /* HTTP/1.x: the head's octets, leading empty lines included */
    uint16_t method_id;         /* HTTPASM_METHOD_*, 0 for any other method */
    uint8_t version;            /* 10 = HTTP/1.0, 11 = HTTP/1.1, 20 = HTTP/2, 30 = HTTP/3 */
    uint8_t target_form;        /* HTTPASM_TARGET_* */
    uint16_t error;             /* HTTPASM_ERROR_* when parsing failed, else 0 */
    uint16_t reserved0;
    uint32_t reserved1;
    uint64_t connection;        /* (M5's client, C5) a post to an upstream: the pinned connection it goes over, as an
                                   answer's head named it ("Pinned connections"); 0: any. No parser sets it */
} httpasm_request;

#define HTTPASM_REQUEST_KEEP_ALIVE      0x0001  /* the connection persists after the response */
#define HTTPASM_REQUEST_CONTENT_LENGTH  0x0002  /* content_length is the body's length. (M5's client, C5) In a request that is sent -
                                                   httpasm_client_send's, a post's - it says that there is content,
                                                   if of no octets: "Content-Length: 0" goes with it whatever the method.
                                                   The length itself is the call's own argument */
#define HTTPASM_REQUEST_CHUNKED         0x0004  /* the body is chunked */
#define HTTPASM_REQUEST_EXPECT_CONTINUE 0x0008  /* Expect: 100-continue (HTTP/1.1 and later) */
#define HTTPASM_REQUEST_HOST            0x0010  /* a Host field was present */
#define HTTPASM_REQUEST_TE_TRAILERS     0x0020  /* TE lists "trailers" */
#define HTTPASM_REQUEST_UPGRADE         0x0040  /* an Upgrade field was present */
#define HTTPASM_REQUEST_CLOSE           0x0080  /* Connection: close was present */
/* (HTTPS, M2 step 5) The request's head began in TLS 0-RTT data (the server's configuration
 * allows early data: max_early_data, tickets and a replay filter). Such data is REPLAYABLE (RFC
 * 9846 8: an attacker may deliver it again on another connection): answer 425 (Too Early, RFC
 * 8470 5.2) unless acting on the request twice is harmless; the client then sends it again after
 * the handshake. */
#define HTTPASM_REQUEST_EARLY_DATA      0x0100
/* (M4 step 8) A request the server promised itself (server push: httpasm_exchange_push): the client
 * never sent it, and its exchange answers a PUSH_PROMISE. Set on the promised exchange's request
 * view alone. */
#define HTTPASM_REQUEST_PUSHED          0x0200
/* (M5's client, C5) For a post to an upstream alone, which no parser sets: when its answer is a challenge of NTLM or
 * Negotiate, or has the server's last word in one, the connection is pinned, for the request that answers it, or until
 * the caller has judged it ("Pinned connections"). */
#define HTTPASM_REQUEST_PIN             0x0400
/* (M5's client, C5) For httpasm_h1_write_request alone, which no parser sets: the request goes to an HTTP
 * proxy, whose request-line names the whole URI (RFC 9112 3.2.2). A target in origin-form is written behind
 * "http://" and the authority, "*" as the authority alone (3.2.4); one in absolute-form already stays as it is.
 * The authority must name a host. */
#define HTTPASM_REQUEST_ABSOLUTE        0x0800
/* (2026-12-30) The target holds characters that no URI may, as its client sent them: set by a parser, or a server, that
 * was told to take them (HTTPASM_H1_RAW_TARGETS). In a request that is written, sent or posted it lets such a target
 * through as it is, where a writer refuses it otherwise (-HTTPASM_ERROR_TARGET): for whoever passes on what a client
 * sent, as httpasm_proxy_handler does by itself. */
#define HTTPASM_REQUEST_RAW_TARGET      0x1000

/* Methods of RFC 9110 section 9.3, and PATCH (RFC 5789). Methods are case-sensitive. */
#define HTTPASM_METHOD_GET      1
#define HTTPASM_METHOD_HEAD     2
#define HTTPASM_METHOD_POST     3
#define HTTPASM_METHOD_PUT      4
#define HTTPASM_METHOD_DELETE   5
#define HTTPASM_METHOD_CONNECT  6
#define HTTPASM_METHOD_OPTIONS  7
#define HTTPASM_METHOD_TRACE    8
#define HTTPASM_METHOD_PATCH    9

/* Request-target forms (RFC 9112 section 3.2). */
#define HTTPASM_TARGET_ORIGIN    1  /* "/path?query" */
#define HTTPASM_TARGET_ABSOLUTE  2  /* "http://host/path" */
#define HTTPASM_TARGET_AUTHORITY 3  /* "host:port", CONNECT only */
#define HTTPASM_TARGET_ASTERISK  4  /* "*", OPTIONS only */

/* Why a head was refused: httpasm_request.error. */
#define HTTPASM_ERROR_BARE_LF                1  /* a line ended in LF without CR */
#define HTTPASM_ERROR_METHOD                 2  /* the method is not a token */
#define HTTPASM_ERROR_REQUEST_LINE           3  /* not single-SP-separated elements */
#define HTTPASM_ERROR_TARGET                 4  /* an octet or escape a URI may not hold */
#define HTTPASM_ERROR_TARGET_TOO_LONG        5  /* 414 */
#define HTTPASM_ERROR_TARGET_FORM            6  /* the target's form does not suit the method */
#define HTTPASM_ERROR_VERSION                7  /* not HTTP-version's grammar */
#define HTTPASM_ERROR_VERSION_UNSUPPORTED    8  /* a major version other than 1: 505 */
#define HTTPASM_ERROR_OBS_FOLD               9  /* a line starts with whitespace */
#define HTTPASM_ERROR_FIELD_NAME            10  /* a field name is empty or not a token */
#define HTTPASM_ERROR_WHITESPACE_BEFORE_COLON 11
#define HTTPASM_ERROR_FIELD_VALUE           12  /* a control character in a field value */
#define HTTPASM_ERROR_HEAD_TOO_LARGE        13  /* 431 */
#define HTTPASM_ERROR_TOO_MANY_FIELDS       14  /* 431 */
#define HTTPASM_ERROR_HOST_MISSING          15  /* an HTTP/1.1 request without Host */
#define HTTPASM_ERROR_HOST_DUPLICATE        16
#define HTTPASM_ERROR_HOST_INVALID          17  /* Host is not uri-host [ ":" port ] (HTTP/1.1, HTTP/2) */
#define HTTPASM_ERROR_CONTENT_LENGTH        18  /* not 1*DIGIT, or values that differ */
#define HTTPASM_ERROR_TE_AND_CL             19  /* both Transfer-Encoding and Content-Length */
#define HTTPASM_ERROR_TE_HTTP10             20  /* Transfer-Encoding in an HTTP/1.0 message */
#define HTTPASM_ERROR_TE_NOT_CHUNKED        21  /* chunked missing, repeated, or not final */
#define HTTPASM_ERROR_TE_UNKNOWN            22  /* a coding not implemented yet: 501 */
#define HTTPASM_ERROR_EXPECT                23  /* an expectation other than 100-continue: 417 */
#define HTTPASM_ERROR_FRAMING_FIELD         24  /* a writer was given a field it owns, or a TE but a request's "trailers" */
#define HTTPASM_ERROR_STATUS                25  /* a status outside 100-599, or a bad status-line */
#define HTTPASM_ERROR_CHUNK                 26  /* malformed chunked framing */
#define HTTPASM_ERROR_AUTHORITY             27  /* an authority with octets Host may not hold */
/* HPACK decoding errors: in HTTP/2 each is a COMPRESSION_ERROR for the whole connection, since
 * the decoder's table can no longer be trusted to match the peer's encoder. */
#define HTTPASM_ERROR_HPACK_INDEX           28  /* index 0, or past both tables */
#define HTTPASM_ERROR_HPACK_INTEGER         29  /* past 2^32-1, or more than 5 continuation octets */
#define HTTPASM_ERROR_HPACK_TRUNCATED       30  /* the block ends inside a representation */
#define HTTPASM_ERROR_HPACK_HUFFMAN         31  /* EOS in a string, or bad padding */
#define HTTPASM_ERROR_HPACK_SIZE_UPDATE     32  /* a size update after a field, or above the limit; or none where a lower limit needs one */
#define HTTPASM_ERROR_HPACK_LIMIT           33  /* httpasm_hpack_init: limit too large, or memory too small */
/* HTTP/2 malformed requests (RFC 9113 8.1.1): a stream error PROTOCOL_ERROR for that request. */
#define HTTPASM_ERROR_H2_PSEUDO             34  /* a pseudo-field unknown, repeated, a response's,
                                                   after a regular field, or in trailers */
#define HTTPASM_ERROR_H2_MISSING            35  /* :method, :scheme or :path (CONNECT: :authority)
                                                   missing or empty */
#define HTTPASM_ERROR_H2_CONNECTION_FIELD   36  /* a connection-specific field, or TE but "trailers" */
#define HTTPASM_ERROR_H2_AUTHORITY          37  /* :authority empty, not uri-host [ ":" port ]
                                                   (userinfo included), a CONNECT's without a
                                                   port of 1-65535, or a Host naming another
                                                   authority */
/* (M4 step 7a) QPACK (RFC 9204): the first three each name the HTTP/3 connection error they
 * stand for, and after any of them the table no longer matches the peer's and must not be used
 * again; TOO_LARGE is one stream's error alone. */
#define HTTPASM_ERROR_QPACK_DECOMPRESSION   38  /* a field section that cannot be decoded:
                                                   QPACK_DECOMPRESSION_FAILED (0x200) */
#define HTTPASM_ERROR_QPACK_ENCODER_STREAM  39  /* an encoder instruction refused:
                                                   QPACK_ENCODER_STREAM_ERROR (0x201) */
#define HTTPASM_ERROR_QPACK_DECODER_STREAM  40  /* a decoder instruction refused:
                                                   QPACK_DECODER_STREAM_ERROR (0x202) */
#define HTTPASM_ERROR_QPACK_LIMIT           41  /* init: a capacity or a count of blocked streams
                                                   past the maximum, or memory too small; a
                                                   queue the caller did not drain */
#define HTTPASM_ERROR_QPACK_TOO_LARGE       42  /* a field section holding an integer past 62
                                                   bits, or of 2 GiB or more: a value too large
                                                   to decode, the stream's error
                                                   QPACK_DECOMPRESSION_FAILED (RFC 9204 7.4) -
                                                   the table untouched */
/* (M5's client, C5) A request that was not sent. */
#define HTTPASM_ERROR_PEER_FIELD_LIMIT      43  /* its fields come to more than its server said that it
                                                   takes (HTTP/2's SETTINGS_MAX_HEADER_LIST_SIZE,
                                                   HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE; an
                                                   upstream's: httpasm_upstream_field_limit) */
/* (2027-01-01) A request again, by httpasm_h1_limits.max_line. */
#define HTTPASM_ERROR_LINE_TOO_LONG         44  /* 414: the request-line as a whole */
/* (M5's client, C5) HTTP authentication: why no answer to a challenge was made, or what a server
 * failed to prove. */
#define HTTPASM_ERROR_AUTH_CHALLENGE        60  /* no Digest challenge that can be answered: another
                                                   scheme's, no nonce, an unknown algorithm or qop,
                                                   a parameter given twice */
#define HTTPASM_ERROR_AUTH_USER             61  /* a user name with a colon or a control character */
#define HTTPASM_ERROR_AUTH_PASSWORD         62  /* Basic: a password with a control character */
#define HTTPASM_ERROR_AUTH_COUNT            63  /* the nonce was counted to its end, 2^32 - 1 */
#define HTTPASM_ERROR_AUTH_CONTENT          64  /* qop=auth-int, and no digest of the content */
#define HTTPASM_ERROR_AUTH_PROOF            65  /* Authentication-Info's rspauth is not this
                                                   request's: whoever answered did not prove that
                                                   it knows the password */
#define HTTPASM_ERROR_AUTH_MEMORY           66  /* a session's memory is too small, or its random
                                                   octets are too few */

/* HTTPS clients (M2 step 5): a TLS failure as an error code. httpasm_client_connect_tls and
 * httpasm_client_send answer -(HTTPASM_ERROR_TLS_ALERT + the alert's description: one of
 * HTTPASM_TLS_ALERT_*), plus HTTPASM_ERROR_TLS_PEER when the server sent the alert (it refused
 * something of ours: our certificate, our hello) rather than our engine (it refused the
 * server's: its certificate's signature, a record that does not open). Above every errno and
 * every HTTPASM_ERROR_* rule, so no code means two things. */
#define HTTPASM_ERROR_TLS_ALERT           0x1000
#define HTTPASM_ERROR_TLS_PEER            0x0100

/* The HTTP clients: an HTTP rule broken - by the response, or by the request the writer refused -
 * as an error code: httpasm_client_send (and httpasm_fetch and httpasm_ocsp_fetch, which return
 * its answers) answer -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*). Footgun fixed in M3
 * step 7d: the rules alone (1 to 37) were errno's numbers too - -12 meant HTTPASM_ERROR_FIELD_VALUE
 * and ENOMEM, -32 a rule and EPIPE. Above every errno (Linux's stay below 4096), apart from the TLS
 * codes (0x1000 to 0x11FF) and the fetch's (0x2001 on), so no code is two things. */
#define HTTPASM_ERROR_RULE                0x3000

/* (M5's client, C5) No connection to the origin came of an asynchronous upstream's dial. Every code that has this bit, its
 * sign left out - (-error & HTTPASM_ERROR_CONNECT) != 0 -, is an errno besides, and says that nothing of the request was
 * sent on the connection that failed, so that the request may go again, whatever its method. (If the library had sent it
 * before, over an earlier connection, it sent it again with the same right alone: the server had said that it had not
 * processed it, or its method may be repeated.) The same errno without the bit is that of a connection that was open and
 * failed with the request on it. No other code has the bit.
 *   ECONNREFUSED                      nothing listens there - or, without HTTPASM_UPSTREAM_FAIL_FAST, no member could
 *                                     take the request within try_duration_ms
 *   EMFILE, ENFILE, ENOBUFS, ENOMEM   nobody was asked: this process, or its machine, has no descriptor, no buffer or no
 *                                     memory for a connection - or, without HTTPASM_UPSTREAM_FAIL_FAST, had none for
 *                                     all of try_duration_ms. A proxy in the way is not at fault, and has no part in it
 *   EHOSTUNREACH, ENETUNREACH, ...    the connect's own
 *   ETIMEDOUT                         connect_timeout_ms passed, in the connect or in the TLS or QUIC handshake after it
 *   ECONNRESET, EPIPE                 the server closed or reset the connection inside the handshake
 * A handshake that TLS ended says so by its alert (HTTPASM_ERROR_TLS_ALERT), and what lies in a proxy's way by
 * HTTPASM_ERROR_PROXY. The blocking client's connects return the errno alone: there is no request they could mean. */
#define HTTPASM_ERROR_CONNECT             0x8000

/* (M5's client, C5) The way through a proxy failed (httpasm_socks_read, and an upstream behind a proxy). Every
 * code that has this bit, its sign left out - (-error & HTTPASM_ERROR_PROXY) != 0 -, says two things: that what
 * failed lies between this client and the origin, and that the same request may go another way, whatever its
 * method, for nothing of it was sent towards the origin. (Or it was, over an earlier connection, and the library
 * sent it again, which it does with the same right alone: the origin had said that it had not processed it - HTTP/2's
 * GOAWAY and REFUSED_STREAM, RFC 9113 8.7 - or its method may be repeated, RFC 9110 9.2.2. Then it is the last way that
 * failed, and an origin may have seen the request's fields.) No other code has the bit.
 * Added to a code below 0x4000 it leaves that code its meaning, with the proxy where the origin would be:
 *   ECONNREFUSED                      nothing listens at the proxy's address and port
 *   EHOSTUNREACH, ENETUNREACH         no route leads to the proxy
 *   ETIMEDOUT                         the tunnel was not open in time: the proxy is silent, or waits itself
 *   ECONNRESET, EPIPE                 the proxy closed the connection before the tunnel was open
 *   EACCES                            on_tunnel would not have the tunnel that the proxy had opened
 *   HTTPASM_ERROR_TLS_ALERT + alert   no TLS connection to the proxy itself: its certificate is not trusted, or
 *                                     is another name's, or the two have no version or cipher in common; with
 *                                     HTTPASM_ERROR_TLS_PEER it is the proxy that ended it
 *   HTTPASM_ERROR_RULE + rule         what it answered to CONNECT is no HTTP/1.1 response, or never became one:
 *                                     HTTPASM_ERROR_HEAD_TOO_LARGE, 64 KiB of interim (1xx) answers and no other
 * The others say what the proxy itself said: */
#define HTTPASM_ERROR_PROXY               0x10000
/* + the status with which it refused CONNECT:
 *   407   it wants a user name and a password, or others than it was given
 *   403   it does not allow this origin
 *   502, 503, 504   it could not reach the origin, or not in time
 *   any other       as the status says */
#define HTTPASM_ERROR_PROXY_STATUS        0x14000
/* + SOCKS 5's reply (RFC 1928 6):
 *   1   the SOCKS server failed; it says no more
 *   2   its rules do not allow this connection
 *   3   it cannot reach the origin's network
 *   4   it cannot reach the origin's host
 *   5   the origin refused the connection
 *   6   the way to the origin was too long (a time to live ran out)
 *   7   it does not know CONNECT
 *   8   it cannot connect to an address of this kind
 *   any other   a failure that RFC 1928 does not name */
#define HTTPASM_ERROR_PROXY_SOCKS5        0x15000
/* + SOCKS 4's result:
 *   91  the SOCKS server rejected the request, or failed
 *   92  it could not ask this machine's identd who its user is
 *   93  this machine's identd names another user than the user id
 *   any other   a result that the protocol does not name */
#define HTTPASM_ERROR_PROXY_SOCKS4        0x15100
/* + the method SOCKS 5's server chose:
 *   255 none of those offered: it wants a user name and a password where none was given, or some other proof
 *   any other   one that was not offered */
#define HTTPASM_ERROR_PROXY_SOCKS_METHOD  0x15200
/* + the status (RFC 1929 2), 1 to 255: SOCKS 5's server does not accept the user name and the password */
#define HTTPASM_ERROR_PROXY_SOCKS_USER    0x15300
/* What answered speaks no SOCKS, or another version than it was asked in */
#define HTTPASM_ERROR_PROXY_SOCKS_ANSWER  0x15400

/* (M5's client, C5) An upstream's server wants this request over HTTP/1.1, and answered nothing of it: it reset the
 * stream with HTTP_1_1_REQUIRED (RFC 9113 7), as a server does that takes NTLM and Negotiate over HTTP/1.1 alone, or said so
 * of the whole connection in a GOAWAY that left the request out, or with H3_VERSION_FALLBACK (RFC 9114 8.1) where the
 * member speaks no lower version. The same request may do over an upstream whose members speak HTTP/1.1 alone. */
#define HTTPASM_ERROR_HTTP11_REQUIRED     0x20000

/* (M5's client, C5) A request over HTTP/2 or HTTP/3 that ended by an error code (RFC 9113 7, RFC 9114 8.1), whichever side
 * gave it: its error is -(one of these + the code), the code as it is on the wire - 8 for HTTP/2's CANCEL, 0x10c for HTTP/3's
 * H3_REQUEST_CANCELLED. No other error is as large: for error < 0, -error >= HTTPASM_ERROR_STREAM_RESET says that it is one of
 * these, and -error & HTTPASM_ERROR_CODE_OTHER is the code. (An HTTP/2 code has 32 bits and an HTTP/3 one 62. Neither RFC has any
 * from HTTPASM_ERROR_CODE_OTHER on, but a server may make one up: it is told as that number.)
 * What may be done is told by codes of their own instead: -EAGAIN where the server says that it did not process the request
 * (REFUSED_STREAM, H3_REQUEST_REJECTED, a GOAWAY that leaves it out) and the library does not send it again, for it came to the end of its
 * tries, or its caller has the content (httpasm_upstream_post_upload); and -HTTPASM_ERROR_HTTP11_REQUIRED. A connection that ended
 * without a word is -ECONNRESET. */
#define HTTPASM_ERROR_STREAM_RESET        0x100000  /* the server broke the request's stream off (RST_STREAM, RESET_STREAM):
                                                     * CANCEL, INTERNAL_ERROR, ENHANCE_YOUR_CALM ... */
#define HTTPASM_ERROR_CONNECTION_ENDED    0x200000  /* it ended the connection under the request, by a GOAWAY and then the close,
                                                     * or HTTP/3's CONNECTION_CLOSE; NO_ERROR and H3_NO_ERROR come here too, from
                                                     * a server that did not wait for the answers it owed */
#define HTTPASM_ERROR_PROTOCOL            0x300000  /* it broke a rule of the protocol's: the code is the one that it was told, as
                                                     * the stream or the connection was ended for it */
#define HTTPASM_ERROR_CODE_OTHER          0x7FFF    /* the code's bits, and in them a code that has no room there */

/* What a server answers (48 octets), for httpasm_h1_write_response. flags is in and out. */
typedef struct httpasm_response {
    const httpasm_field *fields;    /* the handler's fields; never Content-Length,
                                       Transfer-Encoding, Connection, Keep-Alive, TE */
    const uint8_t *date;            /* a 29-octet IMF-fixdate, or NULL (no Date field) */
    uint64_t content_length;        /* with HTTPASM_RESPONSE_LENGTH */
    uint32_t field_count;
    uint32_t flags;                 /* HTTPASM_RESPONSE_* */
    uint16_t status;                /* 100-599 */
    uint8_t request_version;        /* the request's: 10 or 11 */
    uint8_t request_method;         /* the request's HTTPASM_METHOD_*: HEAD and CONNECT matter */
    uint32_t alt_svc_length;        /* (M4 step 7d) alt_svc's octets; 0: none (was reserved) */
    const uint8_t *alt_svc;         /* (M4 step 7d) an Alt-Svc field value (RFC 7838), written as
                                       "Alt-Svc: <value>" into a final response (not a 1xx) unless
                                       fields carry an Alt-Svc of their own - the caller's wins, so a
                                       handler's "clear" never meets an advertisement in one list,
                                       which RFC 7838 3 makes invalid. Checked as any field value (no
                                       CTL but HTAB, no whitespace at either end): a bad one, or
                                       NULL with a length, is HTTPASM_ERROR_FIELD_VALUE. The server
                                       sets it on HTTPS answers while it serves HTTP/3 (was
                                       reserved2) */
} httpasm_response;

#define HTTPASM_RESPONSE_LENGTH   0x0001  /* in: content_length is the body's length */
#define HTTPASM_RESPONSE_CLOSE    0x0002  /* in/out: the connection closes after this response */
#define HTTPASM_RESPONSE_CHUNKED  0x0004  /* out: send the body chunked */
#define HTTPASM_RESPONSE_NO_BODY  0x0008  /* out: send nothing after the head */

/* A response's head as a client reads it (64 octets). */
typedef struct httpasm_response_head {
    const uint8_t *reason;
    httpasm_field *fields;          /* the caller's array */
    uint64_t content_length;        /* with HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH */
    uint32_t reason_length;
    uint32_t field_count;
    uint32_t flags;                 /* HTTPASM_RESPONSE_HEAD_* */
    uint32_t head_length;
    uint16_t status;                /* the 3DIGIT as received */
    uint8_t version;                /* 10, 11; 20 over HTTP/2 (httpasm_h2_response), 30 over HTTP/3, 9 for
                                       hq-interop's HTTP/0.9 */
    uint8_t reserved0;
    uint16_t error;                 /* HTTPASM_ERROR_* when parsing failed */
    uint16_t idle_seconds;          /* (M5's client, C5: was reserved) "Keep-Alive: timeout=N": the server closes this connection
                                       once it has idled for N seconds (65,535 at most here), so a request that comes later
                                       may meet the close on its way. 0: it does not say. With HTTPASM_RESPONSE_HEAD_KEEP_ALIVE only,
                                       which "max=0" and "timeout=0" take away */
    uint64_t connection;            /* (M5's client, C5) an upstream's answer to a request with HTTPASM_REQUEST_PIN: the
                                       connection it came over, pinned: it waits, once this answer is whole, for the
                                       request that names it, or an unpin ("Pinned connections"). 0: none waits. For on_tunnel: the
                                       number of the question whose CONNECT it answers */
    uint64_t library;               /* (C5) the library's own (httpasm_upstream_end_point) */
} httpasm_response_head;

#define HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH 0x0001 /* the body is content_length octets */
#define HTTPASM_RESPONSE_HEAD_CHUNKED       0x0002  /* the body is chunked */
#define HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE   0x0004  /* the body runs until the server closes */
#define HTTPASM_RESPONSE_HEAD_NO_BODY       0x0008  /* no body (HEAD, 1xx, 204, 304) */
#define HTTPASM_RESPONSE_HEAD_TUNNEL        0x0010  /* a 2xx to CONNECT */
#define HTTPASM_RESPONSE_HEAD_KEEP_ALIVE    0x0020  /* the connection may carry another request */

/* The chunked decoder's state between calls (32 octets): zero it before each body, then set flags. */
typedef struct httpasm_h1_chunked {
    uint64_t remaining;             /* data octets left in the current chunk */
    uint64_t total;                 /* data octets decoded so far */
    uint32_t state;                 /* HTTPASM_CHUNKED_* */
    uint32_t extension_length;
    uint32_t size_digits;
    uint32_t flags;                 /* in: HTTPASM_CHUNKED_PADDED, or 0 (M5's client, C5: was reserved) */
} httpasm_h1_chunked;

#define HTTPASM_CHUNKED_PADDED    1   /* flags: SP and HTAB may stand between a chunk-size and its line's end ("1f4  " CRLF). No
                                         grammar has that, but some servers pad their sizes to a width, and browsers, curl
                                         and .NET's client read them. For a client's answers, as this library's clients do;
                                         never for a request: where a proxy and a server disagree on a chunk's line, one of
                                         them reads a request that the other did not see */

#define HTTPASM_CHUNKED_SIZE      0
#define HTTPASM_CHUNKED_EXTENSION 1
#define HTTPASM_CHUNKED_SIZE_LF   2
#define HTTPASM_CHUNKED_DATA      3
#define HTTPASM_CHUNKED_DATA_CR   4
#define HTTPASM_CHUNKED_DATA_LF   5
#define HTTPASM_CHUNKED_TRAILERS  6   /* the last chunk was read: the trailer section follows */
#define HTTPASM_CHUNKED_ERROR     7
#define HTTPASM_CHUNKED_EXTENSION_BWS 8 /* whitespace after chunk-size: only ";" may follow, or with
                                            HTTPASM_CHUNKED_PADDED the line's end */

/* What one HTTP/1.1 head may take (32 octets, 16 until 2027-01-01). A zero field takes its default. */
typedef struct httpasm_h1_limits {
    uint32_t max_head;          /* the head's octets; default 65536 (431 beyond) */
    uint32_t max_target;        /* the request-target's octets; default 8192 (414 beyond) */
    uint32_t max_fields;        /* field lines (431 beyond); the fields array holds this many; default 128. HTTP/2 and HTTP/3: fields,
                                   the pseudo-fields among them. A server's options: 65536 at the most, for each of its
                                   connections has 32 octets for each while it has input (-EINVAL beyond) */
    uint32_t flags;             /* HTTPASM_H1_RAW_TARGETS for a request (httpasm_h1_parse_request, a server's options),
                                   HTTPASM_H1_JOIN_FOLDS for a trailer section (httpasm_h1_parse_trailers), or 0. Each
                                   reads its own alone; httpasm_server_create refuses any but the first (-EINVAL) */
    /* (2027-01-01) Limits for a part of a request's head, beside those for all of it: httpasm_h1_parse_request's and
     * a server's alone. 0: no such limit. A request that passes one of the first two is refused as soon as that much of
     * it came, whole or not, and whatever else is wrong with it. Footgun: max_head and max_target stay in force beside
     * them, so who allows a longer line or more field lines here raises those too. */
    uint32_t max_line;          /* the request-line's octets, its CRLF counted (414 beyond). HTTP/2 and HTTP/3 have no such
                                   line: the octets of the method, the scheme, the authority and the path together */
    uint32_t max_section;       /* the octets of all field lines together, their CRLFs counted and the empty line's not (431
                                   beyond); in a server the trailer section has what the head's left of it. HTTP/2 and
                                   HTTP/3: those of all names and values, without the 32 a field that RFC 9113 6.5.2 adds
                                   (max_head counts them), of the head and, by themselves, of the trailer section; and what
                                   the server announces to clients (SETTINGS_MAX_HEADER_LIST_SIZE,
                                   _MAX_FIELD_SECTION_SIZE) is then this and not max_head */
    uint32_t max_h2_field;      /* a server's, over HTTP/2: the octets of one name, or of one value, in the head or in the
                                   trailer section (431 beyond) */
    uint32_t max_h3_field;      /* the same over HTTP/3 */
} httpasm_h1_limits;

#define HTTPASM_H1_JOIN_FOLDS   1   /* the trailer section is an answer's: a field over several lines is joined
                                       in buf, two spaces for each line's end, as RFC 9112 5.2 has a client do.
                                       Without it one is refused, as it has to be from a client: servers and the
                                       proxies before them have read such lines differently */
#define HTTPASM_H1_RAW_TARGETS  2   /* (2026-12-30) a request's target may hold what no URI may and browsers send all
                                       the same, as it is: every visible ASCII character but '#' (so " < > \ ^ ` { | }
                                       too), and a '%' that begins no escape. Browsers leave most of them in a query as a
                                       script wrote them: fetch("/search?tags=a|b"). In a server's options it goes for
                                       HTTP/2 and HTTP/3 as well. The request then says so (HTTPASM_REQUEST_RAW_TARGET).
                                       Without it such a request gets 400, as RFC 9112 3.2 advises (HTTP/3: its stream
                                       reset); control characters, spaces, '#' and octets beyond ASCII get it in any
                                       case, and so does any of them in an authority, or in a URI of a scheme other than
                                       http and https. Footgun: such a target is no URI. Escape it before it becomes a
                                       part of one, or of a page, and expect readers of paths that take '\' for '/' */

/* Where httpasm_hpack_decode puts a header block's fields (48 octets). Names and values from
 * HPACK's static table point at the library's constant text; all others are copied into space,
 * so the records stay valid however the dynamic table changes afterwards. */
typedef struct httpasm_hpack_output {
    httpasm_field *fields;      /* the caller's array */
    uint8_t *space;             /* decoded names and values go here */
    size_t space_size;
    size_t space_used;          /* out */
    uint64_t list_size;         /* out: RFC 9113 6.5.2's header list size (name + value + 32 per
                                   field), over every field, those that did not fit included */
    uint32_t max_fields;
    uint32_t count;             /* out: records written */
} httpasm_hpack_output;

/* ------------------------------------------------------------------------------------------
 * The library
 * ------------------------------------------------------------------------------------------ */

/* The ABI version of the loaded library. A program compiled against this header should refuse a
 * library whose version differs from HTTPASM_ABI_VERSION. Footgun: it is 0 in every prerelease,
 * and any of them may break the ABI, so there the check tells a prerelease from a release and not one
 * prerelease from another: take the header and the library from one package. */
uint32_t httpasm_abi_version(void);

/* The size of one of the ABI's structures, for bindings to check their copies: 1 httpasm_field,
 * 2 httpasm_request, 3 httpasm_h1_limits, 4 httpasm_response, 5 httpasm_response_head,
 * 6 httpasm_h1_chunked, 7 httpasm_server_options, 8 httpasm_hpack_output, 9 httpasm_client_response,
 * 10 httpasm_sha256_ctx, 11 httpasm_hmac_sha256_ctx, 12 httpasm_sha512_ctx,
 * 13 httpasm_hmac_sha384_ctx, 14 httpasm_aes_key, 15 httpasm_aes_gcm_key,
 * 16 httpasm_rsa_public_key, 17 httpasm_rsa_private_key, 18 httpasm_rsa_private_numbers,
 * 19 httpasm_ed25519_private_key, 20 httpasm_sha3_ctx, 21 httpasm_ed448_private_key,
 * 22 httpasm_hmac_sha512_ctx, 23 httpasm_asn1, 24 httpasm_pem, 25 httpasm_private_key,
 * 26 httpasm_certificate, 27 httpasm_public_key, 28 httpasm_tls13_record_key,
 * 29 httpasm_tls_extensions, 30 httpasm_tls13_hello, 31 httpasm_tls13_server_config,
 * 32 httpasm_tls13_event, 33 httpasm_tls13_connection, 34 httpasm_tls13_client_config,
 * 35 httpasm_tls13_ticket_keys, 36 httpasm_tls13_ticket_state, 37 httpasm_tls13_replay (its
 * header), 38 httpasm_tls13_client_options, 39 httpasm_tls_delegation, 40 httpasm_hpke_params,
 * 41 httpasm_hpke_context, 42 httpasm_tls_ech_key, 43 httpasm_tls_ech_config_params,
 * 44 httpasm_sha1_ctx, 45 httpasm_hmac_sha1_ctx, 46 httpasm_der, 47 httpasm_x509_extensions,
 * 48 httpasm_general_name, 49 httpasm_policy_information, 50 httpasm_policy_mapping,
 * 51 httpasm_distribution_point, 52 httpasm_access_description, 53 httpasm_crl,
 * 54 httpasm_crl_entry, 55 httpasm_crl_cursor, 56 httpasm_x509_crl_extensions, 57 httpasm_pkcs12,
 * 58 httpasm_trust_anchor, 59 httpasm_trust_store, 60 httpasm_trust_query,
 * 61 httpasm_path_options, 62 httpasm_path_policy, 63 httpasm_path_result,
 * 64 httpasm_chain_result, 65 httpasm_crl_record, 66 httpasm_crl_store, 67 httpasm_crl_query,
 * 68 httpasm_revocation, 69 httpasm_ocsp_response, 70 httpasm_ocsp_single, 71 httpasm_ocsp_cursor,
 * 72 httpasm_url, 73 httpasm_fetch_options, 74 httpasm_fetch_result, 75 httpasm_online_options,
 * 76 httpasm_online_stats, 77 httpasm_sct, 78 httpasm_sct_cursor, 79 httpasm_ct_log,
 * 80 httpasm_ct_input, 81 httpasm_ct_policy, 82 httpasm_ct_result, 83 httpasm_quic_key,
 * 84 httpasm_quic_frame, 85 httpasm_quic_params, 86 httpasm_quic_header_view,
 * 87 httpasm_address, 88 httpasm_quic_path, 89 httpasm_quic_config, 90 httpasm_quic_event,
 * 91 httpasm_quic_burst, 92 httpasm_quic_connection (HTTPASM_QUIC_CONNECTION_SIZE),
 * 93 httpasm_h3_event, 94 httpasm_h3_setting, 95 httpasm_h3_reader (HTTPASM_H3_READER_SIZE),
 * 96 httpasm_quic_seal_item, 97 httpasm_xdp_frame_view, 98 httpasm_xdp_stats,
 * 99 httpasm_upstream_member, 100 httpasm_upstream_options (phase G), 101 httpasm_proxy_route,
 * 102 httpasm_access_rule, 103 httpasm_proxy_options (phase G2), 104 httpasm_upstream_piece (M5's client, C2),
 * 105 httpasm_alt_svc (C4c), 106 httpasm_decoder_io, 110 httpasm_redirect, 111 httpasm_cookie_request,
 * 112 httpasm_cookie, 113 httpasm_cookies_options, 114 httpasm_md5_ctx, 115 httpasm_challenge,
 * 116 httpasm_auth_param, 117 httpasm_digest_request, 118 httpasm_upstream_proxy, 119 httpasm_socks (C5),
 * 122 httpasm_h2_limits, 123 httpasm_server_times (2027-01-01); 0 for any other value. */
uint32_t httpasm_struct_size(uint32_t which);

/* ------------------------------------------------------------------------------------------
 * Addresses (2026-12-18): one type for every peer the library connects to or reports
 * ------------------------------------------------------------------------------------------ */

/* The library's one socket address (24 octets), in every API that takes or reports where a peer
 * is: the TCP clients (httpasm_client_connect, httpasm_client_connect_tls), the QUIC client and
 * connections (httpasm_client_connect_quic, httpasm_quic_path), an upstream's members
 * (httpasm_upstream_member), and a server's clients (httpasm_exchange_peer, the options'
 * tls_select). family is 2 (AF_INET) or 10 (AF_INET6); port in host byte order; scope_id the
 * interface of a link-local IPv6 address (0 for any other, and for IPv4); address in network byte
 * order, an IPv4 address in its first four octets - the library writes the other twelve as zero
 * and never reads them. (Until 2026-12-18 the QUIC API's httpasm_quic_address, while the TCP
 * clients, the members, the peer and tls_select took IPv4 alone as a uint32_t: a hard break, no
 * alias.) Not addresses of this kind, and unchanged: a server's listening addresses (the options'
 * address4, address6 and scope_id, two at once), a URL's IP literal (httpasm_url), the fetch's
 * IPv4 policy and answers (httpasm_fetch_address_allowed, httpasm_fetch_result), and a proxy
 * access rule's network (httpasm_access_rule). */
typedef struct httpasm_address {
    uint16_t family;
    uint16_t port;
    uint32_t scope_id;
    uint8_t address[16];
} httpasm_address;

/* ------------------------------------------------------------------------------------------
 * CPU tiers. Each hot routine has a baseline x86-64 version and faster ones (SSE4.2, AVX2,
 * AVX-512, AES-NI, ...); the library picks the best one the CPU and the OS allow when it loads.
 * Every version computes the same results, so the choice changes speed, never behavior.
 * The environment variable HTTPASM_CPU caps the choice when the library loads (as
 * OPENSSL_ia32cap does for OpenSSL): "native" or unset for everything; "v1" to "v4" for at most
 * that x86-64 level; then ",-group" items to drop groups ("v3,-vaes", "-sha"). An invalid value
 * selects v1, the baseline, so a typo never leaves faster code running unnoticed.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_CPU_V2          (1u << 0)   /* x86-64-v2: SSE3, SSSE3, SSE4.1/4.2, POPCNT, CX16 */
#define HTTPASM_CPU_V3          (1u << 1)   /* x86-64-v3: AVX, AVX2, BMI1/2, FMA, LZCNT, MOVBE */
#define HTTPASM_CPU_V4          (1u << 2)   /* x86-64-v4: AVX-512 F, BW, CD, DQ, VL */
#define HTTPASM_CPU_AESNI       (1u << 8)
#define HTTPASM_CPU_CLMUL       (1u << 9)   /* PCLMULQDQ */
#define HTTPASM_CPU_SHA         (1u << 10)  /* SHA-1/SHA-256 extensions */
#define HTTPASM_CPU_GFNI        (1u << 11)
#define HTTPASM_CPU_BMI2        (1u << 12)  /* counted with v3 */
#define HTTPASM_CPU_ADX         (1u << 13)  /* counted with v3 */
#define HTTPASM_CPU_VAES        (1u << 14)  /* needs v3 (YMM) or v4 (ZMM) */
#define HTTPASM_CPU_VCLMUL      (1u << 15)  /* VPCLMULQDQ; needs v3 or v4 */
#define HTTPASM_CPU_SHA512      (1u << 16)  /* needs v3 */
#define HTTPASM_CPU_IFMA        (1u << 17)  /* AVX512-IFMA; needs v4 */
#define HTTPASM_CPU_VBMI        (1u << 18)  /* needs v4 */
#define HTTPASM_CPU_VBMI2       (1u << 19)  /* needs v4 */
#define HTTPASM_CPU_ALL         (HTTPASM_CPU_V2 | HTTPASM_CPU_V3 | HTTPASM_CPU_V4 | HTTPASM_CPU_AESNI | HTTPASM_CPU_CLMUL | HTTPASM_CPU_SHA | HTTPASM_CPU_GFNI | HTTPASM_CPU_BMI2 | HTTPASM_CPU_ADX | HTTPASM_CPU_VAES | HTTPASM_CPU_VCLMUL | HTTPASM_CPU_SHA512 | HTTPASM_CPU_IFMA | HTTPASM_CPU_VBMI | HTTPASM_CPU_VBMI2)
/* The caps "v1" to "v4" set: each level with the groups its encodings allow. */
#define HTTPASM_CPU_CAP_V1      0u
#define HTTPASM_CPU_CAP_V2      (HTTPASM_CPU_V2 | HTTPASM_CPU_AESNI | HTTPASM_CPU_CLMUL | HTTPASM_CPU_SHA | HTTPASM_CPU_GFNI)
#define HTTPASM_CPU_CAP_V3      (HTTPASM_CPU_CAP_V2 | HTTPASM_CPU_V3 | HTTPASM_CPU_BMI2 | HTTPASM_CPU_ADX | HTTPASM_CPU_VAES | HTTPASM_CPU_VCLMUL | HTTPASM_CPU_SHA512)
#define HTTPASM_CPU_CAP_V4      (HTTPASM_CPU_CAP_V3 | HTTPASM_CPU_V4 | HTTPASM_CPU_IFMA | HTTPASM_CPU_VBMI | HTTPASM_CPU_VBMI2)

/* What the CPU and the OS offer (HTTPASM_CPU_* bits), read when the library loaded. */
uint64_t httpasm_cpu_found(void);

/* What the library uses: httpasm_cpu_found narrowed by the cap, with every group whose level is
 * missing dropped (no VAES without v3, no IFMA without v4). */
uint64_t httpasm_cpu_features(void);

/* Replaces the cap (HTTPASM_CPU's included) and returns the new httpasm_cpu_features():
 * HTTPASM_CPU_CAP_V1 forces the baseline, HTTPASM_CPU_ALL restores everything. Meant for tests
 * and measurements that compare tiers in one process. Safe while other threads run HttpAsm
 * code: every tier computes the same results. */
uint64_t httpasm_cpu_limit(uint64_t cap);

/* ------------------------------------------------------------------------------------------
 * Hashes (FIPS 180-4). No function allocates or fails; none branches or picks an address by
 * the data, so hashing a secret shows nothing but its length.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_SHA256_DIGEST 32    /* octets of a SHA-256 digest */
#define HTTPASM_SHA256_BLOCK  64    /* octets of a SHA-256 block (HMAC pads its key to one) */

/* A running SHA-256 hash (112 octets). Its octets are its whole state: a copy forks the hash
 * (a TLS transcript hashed up to one message and then on). */
typedef struct httpasm_sha256_ctx {
    uint32_t state[8];              /* H0-H7 */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha256_ctx;

/* Starts a hash (or starts it over). */
void httpasm_sha256_init(httpasm_sha256_ctx *h);

/* Feeds n octets (n may be 0). The whole message must stay below 2^61 octets. */
void httpasm_sha256_update(httpasm_sha256_ctx *h, const uint8_t *data, size_t n);

/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_sha256_init before feeding it again. */
void httpasm_sha256_final(httpasm_sha256_ctx *h, uint8_t digest[HTTPASM_SHA256_DIGEST]);

/* The digest of n octets at once. */
void httpasm_sha256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA256_DIGEST]);

#define HTTPASM_SHA1_DIGEST 20      /* octets of a SHA-1 digest */
#define HTTPASM_SHA1_BLOCK  64      /* octets of a SHA-1 block (HMAC pads its key to one) */

/* A running SHA-1 hash (112 octets: httpasm_sha256_ctx's layout, the state's last three words
 * zero). SHA-1 is broken for collisions (chosen-prefix collisions are practical): the library uses
 * it only where a protocol fixes it and no collision helps an attacker - PKCS #12's MAC and key
 * derivation (RFC 7292 App. B), PBKDF2's default PRF (RFC 8018), OCSP's CertID (RFC 6960 4.1.1),
 * key identifiers (RFC 5280 4.2.1.2) - and never as the hash of a signature it trusts (RFC
 * 9155). Use SHA-256 for anything new. A copy forks the hash, as SHA-256's. */
typedef struct httpasm_sha1_ctx {
    uint32_t state[8];              /* H0-H4, then three zeros */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha1_ctx;

/* Starts a SHA-1 hash (or starts it over). */
void httpasm_sha1_init(httpasm_sha1_ctx *h);

/* Feeds n octets (n may be 0). The whole message must stay below 2^61 octets. */
void httpasm_sha1_update(httpasm_sha1_ctx *h, const uint8_t *data, size_t n);

/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_sha1_init before feeding it again. */
void httpasm_sha1_final(httpasm_sha1_ctx *h, uint8_t digest[HTTPASM_SHA1_DIGEST]);

/* The SHA-1 digest of n octets at once. */
void httpasm_sha1(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA1_DIGEST]);

#define HTTPASM_MD5_DIGEST 16       /* octets of an MD5 digest */

/* (M5's client, C5) A running MD5 hash (RFC 1321; 112 octets, struct id 114: httpasm_sha256_ctx's
 * layout, the state's last four words zero). It is here for HTTP Digest, whose oldest algorithm it
 * is and still what most servers offer (RFC 7616 3.2: "supported but NOT RECOMMENDED"), and for
 * nothing else. Footgun: two texts of one MD5 take a PC seconds to make, so it can tell no two
 * apart: never a signature's hash, a certificate's, a name for content or a check of its
 * integrity. Use SHA-256 for anything new. A copy forks the hash, as SHA-256's. */
typedef struct httpasm_md5_ctx {
    uint32_t state[8];              /* A to D, then four zeros */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_md5_ctx;

/* Starts an MD5 hash (or starts it over). */
void httpasm_md5_init(httpasm_md5_ctx *h);

/* Feeds n octets (n may be 0). A message may have any length: its bits are counted modulo 2^64, as
 * RFC 1321 3.2 has it. */
void httpasm_md5_update(httpasm_md5_ctx *h, const uint8_t *data, size_t n);

/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_md5_init before feeding it again. */
void httpasm_md5_final(httpasm_md5_ctx *h, uint8_t digest[HTTPASM_MD5_DIGEST]);

/* The MD5 digest of n octets at once. */
void httpasm_md5(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_MD5_DIGEST]);

#define HTTPASM_SHA224_DIGEST 28    /* octets of a SHA-224 digest */

/* SHA-224 (FIPS 180-4 6.3; M3 step 2: one of the PRFs RFC 8018 B.1.2 lets PBES2 carry, and the
 * hash of the rare sha224WithRSAEncryption and ecdsa-with-SHA224 signatures): SHA-256's
 * computation from its own H(0), the digest its first 28 octets. It runs in an
 * httpasm_sha256_ctx: start it with httpasm_sha224_init, feed it with httpasm_sha256_update, and
 * finish it with httpasm_sha224_final - footgun: httpasm_sha256_final on a SHA-224 hash gives 32
 * octets of neither digest, with nothing to tell. The final wipes the context. */
void httpasm_sha224_init(httpasm_sha256_ctx *h);

/* Writes the 28-octet SHA-224 digest of everything fed (exactly 28 octets: nothing past them),
 * then wipes h to zeros. */
void httpasm_sha224_final(httpasm_sha256_ctx *h, uint8_t digest[HTTPASM_SHA224_DIGEST]);

/* The SHA-224 digest of n octets at once. */
void httpasm_sha224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA224_DIGEST]);

#define HTTPASM_SHA512_DIGEST 64    /* octets of a SHA-512 digest */
#define HTTPASM_SHA384_DIGEST 48    /* octets of a SHA-384 digest */
#define HTTPASM_SHA512_BLOCK  128   /* octets of a SHA-512 (and SHA-384) block */

/* A running SHA-512 or SHA-384 hash (208 octets): the two differ only in their start (init) and
 * in how much of the state their final writes, so they share this context and the update. As
 * with SHA-256, a copy forks the hash. Feeding a SHA-384 context to httpasm_sha512_final (or the
 * reverse) gives neither digest: finish a hash with the final of the init that started it. */
typedef struct httpasm_sha512_ctx {
    uint64_t state[8];              /* H0-H7 */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[128];            /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha512_ctx;

/* Starts a SHA-512 hash, or a SHA-384 one (or starts it over). */
void httpasm_sha512_init(httpasm_sha512_ctx *h);
void httpasm_sha384_init(httpasm_sha512_ctx *h);

/* Feeds n octets to either (n may be 0). The whole message must stay below 2^61 octets: the
 * length is counted in octets, and FIPS 180-4's 2^128-bit bound is far past any TLS use. */
void httpasm_sha512_update(httpasm_sha512_ctx *h, const uint8_t *data, size_t n);

/* Write the digest of everything fed (64 octets for SHA-512, 48 for SHA-384), then wipe h to
 * zeros: call an init before feeding it again. */
void httpasm_sha512_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_DIGEST]);
void httpasm_sha384_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA384_DIGEST]);

/* The digests of n octets at once. */
void httpasm_sha512(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_DIGEST]);
void httpasm_sha384(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA384_DIGEST]);

#define HTTPASM_SHA512_224_DIGEST 28    /* octets of a SHA-512/224 digest */
#define HTTPASM_SHA512_256_DIGEST 32    /* octets of a SHA-512/256 digest */

/* SHA-512/224 and SHA-512/256 (FIPS 180-4 6.7; M3 step 2: PRFs RFC 8018 B.1.2 lets PBES2 carry):
 * SHA-512's computation from the H(0)s 5.3.6's IV generation function makes, the digest its first
 * 28 or 32 octets - not SHA-512's digest cut short, which is another value. They run in an
 * httpasm_sha512_ctx as SHA-384 does: start with their init, feed with httpasm_sha512_update,
 * finish with their own final (footgun: another final gives a wrong digest of the wrong length,
 * with nothing to tell); the final wipes the context. */
void httpasm_sha512_224_init(httpasm_sha512_ctx *h);
void httpasm_sha512_256_init(httpasm_sha512_ctx *h);

/* Write the digest of everything fed - exactly 28 (SHA-512/224: three qwords and the high half
 * of the fourth) or 32 octets, nothing past them - then wipe h to zeros. */
void httpasm_sha512_224_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_224_DIGEST]);
void httpasm_sha512_256_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_256_DIGEST]);

/* The SHA-512/224 or SHA-512/256 digest of n octets at once. */
void httpasm_sha512_224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_224_DIGEST]);
void httpasm_sha512_256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_256_DIGEST]);

/* SHA-3 and SHAKE (FIPS 202): ML-KEM's hashes (SHA3-256, SHA3-512) and XOFs (SHAKE128,
 * SHAKE256), for TLS 1.3's post-quantum hybrids. Keccak-f[1600] with rorx and andn (v3) or
 * plain rotates (v1). */
#define HTTPASM_SHA3_224_DIGEST 28
#define HTTPASM_SHA3_256_DIGEST 32
#define HTTPASM_SHA3_384_DIGEST 48
#define HTTPASM_SHA3_512_DIGEST 64

/* A running SHA3-224/256/384/512 or SHAKE128/256 (216 octets): the sponge's state, into which
 * input octets are XORed at once (no buffer), and where it stands. A copy forks it. */
typedef struct httpasm_sha3_ctx {
    uint64_t state[25];             /* the Keccak lanes */
    uint32_t rate;                  /* octets a block */
    uint32_t position;              /* octets absorbed into, or squeezed from, the current block */
    uint8_t suffix;                 /* 0x06 for SHA-3, 0x1F for SHAKE */
    uint8_t squeezing;              /* 1 once the input is padded */
    uint8_t reserved[6];
} httpasm_sha3_ctx;

/* Starts (or starts over) a hash or an XOF of the kind named. */
void httpasm_sha3_224_init(httpasm_sha3_ctx *h);
void httpasm_sha3_256_init(httpasm_sha3_ctx *h);
void httpasm_sha3_384_init(httpasm_sha3_ctx *h);
void httpasm_sha3_512_init(httpasm_sha3_ctx *h);
void httpasm_shake128_init(httpasm_sha3_ctx *h);
void httpasm_shake256_init(httpasm_sha3_ctx *h);

/* Feeds n octets (n may be 0) to any of them, before its final or first squeeze. */
void httpasm_sha3_update(httpasm_sha3_ctx *h, const uint8_t *data, size_t n);

/* Writes the digest of everything fed - 28, 32, 48 or 64 octets, by the init that started h (a
 * SHAKE context gives its first 16 or 32 octets) - then wipes h to zeros. */
void httpasm_sha3_final(httpasm_sha3_ctx *h, uint8_t *digest);

/* Writes the next n octets of a SHAKE's output: the first call ends the input, later calls go
 * on with the same stream (pieces of any sizes give what one call would). h is not wiped, as
 * more may follow: zero it when done if the input was secret. */
void httpasm_shake_squeeze(httpasm_sha3_ctx *h, uint8_t *out, size_t n);

/* All at once: the SHA-3 digests, and out_n octets of SHAKE128 or SHAKE256 (out_n may be 0). */
void httpasm_sha3_224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_224_DIGEST]);
void httpasm_sha3_256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_256_DIGEST]);
void httpasm_sha3_384(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_384_DIGEST]);
void httpasm_sha3_512(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_512_DIGEST]);
void httpasm_shake128(const uint8_t *data, size_t n, uint8_t *out, size_t out_n);
void httpasm_shake256(const uint8_t *data, size_t n, uint8_t *out, size_t out_n);

/* ------------------------------------------------------------------------------------------
 * The block cipher: AES-128, AES-192 and AES-256 (FIPS 197), the base of AES-GCM and of QUIC's
 * header protection; and (M3 step 2) its decryption and the CBC mode, for PBES2 - PKCS #12's
 * encryption. With AES-NI where the CPU has it; otherwise a constant-time bitsliced version that
 * looks nothing up by key or data.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_AES_BLOCK 16        /* octets of an AES block */

/* An expanded AES key (496 octets): both versions' round keys, so a key made at one CPU tier
 * works at any other. It holds the key's secret: wipe it when done (explicit_bzero). */
typedef struct httpasm_aes_key {
    uint8_t round_keys[240];        /* FIPS 197's schedule, 16 octets a round */
    uint8_t ct[240];                /* the constant-time version's, compressed */
    uint32_t rounds;                /* 10 (AES-128), 12 (AES-192) or 14 (AES-256) */
    uint32_t reserved[3];
} httpasm_aes_key;

/* Expands a 16-octet (AES-128), 24-octet (AES-192: M3 step 2, PBES2's aes192-CBC-Pad) or
 * 32-octet (AES-256) key. Returns 0, or -1 for any other length (k is then untouched). Every
 * octet of k is written - the round-key slots a shorter key does not use are zeroed - so a k that
 * held another key keeps nothing of it, and the same key makes the same 496 octets at every CPU
 * tier. A key serves both directions. */
int httpasm_aes_init(httpasm_aes_key *k, const uint8_t *key, size_t length);

/* Encrypts one block (in and out may be the same octets). */
void httpasm_aes_encrypt_block(const httpasm_aes_key *k, const uint8_t in[HTTPASM_AES_BLOCK],
                               uint8_t out[HTTPASM_AES_BLOCK]);

/* Decrypts one block (M3 step 2; in and out may be the same octets): FIPS 197 5.3's inverse
 * cipher - AES-NI's equivalent inverse cipher, its keys made from k's as they are needed, or the
 * bitsliced version's inverse S-box. */
void httpasm_aes_decrypt_block(const httpasm_aes_key *k, const uint8_t in[HTTPASM_AES_BLOCK],
                               uint8_t out[HTTPASM_AES_BLOCK]);

/* CBC (NIST SP 800-38A 6.2; M3 step 2), raw: whole blocks, no padding added or removed. Encrypt:
 * C_i = E(P_i ^ C_(i-1)), the IV before C_1; decrypt: P_i = D(C_i) ^ C_(i-1). length must be a
 * multiple of 16 (0: nothing written). out may be in itself (in place), no other overlap.
 * Return 0, or -1 for a partial block, with nothing written. Padding: add PKCS #7's before
 * encrypting; after decrypting, check it with httpasm_pkcs7_unpad - and treat a refusal like any
 * other decryption failure, without saying which (padding oracles). Footgun: CBC has no
 * integrity of its own; PBES2's content is protected by the PFX's MAC, which must be checked
 * first (RFC 7292 4). Decryption takes eight blocks side by side; encryption is a chain, one
 * block after another. */
int httpasm_aes_cbc_encrypt(const httpasm_aes_key *k, const uint8_t iv[HTTPASM_AES_BLOCK],
                            const uint8_t *in, size_t length, uint8_t *out);
int httpasm_aes_cbc_decrypt(const httpasm_aes_key *k, const uint8_t iv[HTTPASM_AES_BLOCK],
                            const uint8_t *in, size_t length, uint8_t *out);

/* The length of decrypted data[0..length) without its PKCS #7 padding (RFC 5652 6.3; RFC 8018
 * 6.1.1 and B.2.5's CBC-Pad): its last octet n is 1 to block and its last n octets are all n.
 * Returns that length (0 when everything was padding), or -1 when the padding is not that, when
 * length is 0 or no multiple of block, or when block is not 8 (DES, RC2) or 16 (AES). Constant
 * time in data's octets (the last block's octets are all read and compared under masks; no
 * branch shows how a forged padding differs). M3 step 2. */
int64_t httpasm_pkcs7_unpad(const uint8_t *data, size_t length, size_t block);

/* ------------------------------------------------------------------------------------------
 * AES-GCM (NIST SP 800-38D) as TLS 1.3 and QUIC use it: AES-128 or AES-256 (not AES-192: no TLS
 * or QUIC suite has it, and httpasm_aes_gcm_init refuses 24 octets), 12-octet nonces,
 * 16-octet tags. Versions: VAES with VPCLMULQDQ (two blocks an instruction), AES-NI with
 * PCLMULQDQ, and a constant-time v1 (the bitsliced cipher, a GHASH by integer multiplications).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_AES_GCM_NONCE 12        /* octets of a nonce */
#define HTTPASM_AES_GCM_TAG   16        /* octets of a tag */

/* An AES-GCM key (1024 octets): the AES key, H = E_K(0), and GHASH's precomputed powers of H.
 * Made once per key; read-only afterwards, so one key may serve several threads. It holds the
 * key's secret: wipe it when done (explicit_bzero). */
typedef struct httpasm_aes_gcm_key {
    httpasm_aes_key aes;
    uint8_t h[16];
    uint8_t htable[256];            /* H^16 .. H^1 in the carry-less-multiply versions' form */
    uint8_t hkara[256];             /* each power's two halves xored (Karatsuba) */
} httpasm_aes_gcm_key;

/* Makes an AES-GCM key from 16 (AES-128-GCM) or 32 (AES-256-GCM) octets. Returns 0, or -1 for
 * any other length (k is then untouched). */
int httpasm_aes_gcm_init(httpasm_aes_gcm_key *k, const uint8_t *key, size_t length);

/* Encrypts in[0..length) into out (out may be in, or must not overlap it) and writes the tag
 * over aad[0..aad_length) and the ciphertext. Returns 0, or -1 when length exceeds
 * 2^36 - 32 octets or aad_length 2^61 - 1 (SP 800-38D's limits; nothing is written then).
 * Never reuse a nonce under a key: GCM's confidentiality and integrity both fall. */
int httpasm_aes_gcm_seal(const httpasm_aes_gcm_key *k, const uint8_t nonce[HTTPASM_AES_GCM_NONCE],
                         const uint8_t *aad, size_t aad_length, const uint8_t *in, size_t length,
                         uint8_t *out, uint8_t tag[HTTPASM_AES_GCM_TAG]);

/* Verifies the tag over aad and in[0..length) and decrypts into out (out may be in, or must not
 * overlap it). Returns 0; or -1 when the tag does not match (out[0..length) is then all zeros:
 * no unauthenticated plaintext is left) or a length exceeds the limits of seal (nothing is
 * written). The tag comparison takes the same time whichever octet differs. */
int httpasm_aes_gcm_open(const httpasm_aes_gcm_key *k, const uint8_t nonce[HTTPASM_AES_GCM_NONCE],
                         const uint8_t *aad, size_t aad_length, const uint8_t *in, size_t length,
                         const uint8_t tag[HTTPASM_AES_GCM_TAG], uint8_t *out);

/* ------------------------------------------------------------------------------------------
 * ChaCha20, Poly1305 and ChaCha20-Poly1305 (RFC 8439), TLS 1.3's TLS_CHACHA20_POLY1305_SHA256
 * and QUIC's. Keys are raw octets: ChaCha20 keeps no schedule, and Poly1305's key is new for
 * every message. Versions: AVX2 (eight blocks at once), SSSE3 and SSE2 (four), each with
 * Poly1305 interleaved in the AEAD; every one constant time.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_CHACHA20_KEY   32       /* octets of a ChaCha20 (and AEAD) key */
#define HTTPASM_CHACHA20_NONCE 12       /* octets of its nonce */
#define HTTPASM_POLY1305_KEY   32       /* octets of a one-time Poly1305 key (r, then s) */
#define HTTPASM_POLY1305_TAG   16       /* octets of a Poly1305 tag, and of the AEAD's */

/* Xors in[0..length) with ChaCha20's keystream from block `counter` on into out (out may be in,
 * or must not overlap it). The block counter is 32 bits and wraps with the nonce unchanged, so
 * past (2^32 - counter) * 64 octets the keystream repeats: the caller stays below that. QUIC's
 * header protection is one call over five zero octets (RFC 9001 5.4.4). */
void httpasm_chacha20(const uint8_t key[HTTPASM_CHACHA20_KEY], uint32_t counter,
                      const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *in, size_t length,
                      uint8_t *out);

/* The one-time authenticator: tag = Poly1305 over message[0..length) under key (r is clamped
 * here). A key must never authenticate two messages: two tags under one key give it away. */
void httpasm_poly1305(const uint8_t key[HTTPASM_POLY1305_KEY], const uint8_t *message, size_t length,
                      uint8_t tag[HTTPASM_POLY1305_TAG]);

/* Encrypts in[0..length) into out (out may be in, or must not overlap it) and writes the tag
 * over aad[0..aad_length) and the ciphertext. Returns 0, or -1 when length exceeds 2^38 - 64
 * octets (the 32-bit block counter's reach from 1; nothing is written then). Never reuse a nonce
 * under a key: the keystream and the Poly1305 key both repeat, and forgeries follow. */
int httpasm_chacha20_poly1305_seal(const uint8_t key[HTTPASM_CHACHA20_KEY],
                                   const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *aad,
                                   size_t aad_length, const uint8_t *in, size_t length, uint8_t *out,
                                   uint8_t tag[HTTPASM_POLY1305_TAG]);

/* Verifies the full 16-octet tag over aad and in[0..length) and decrypts into out (out may be in,
 * or must not overlap it). Returns 0; or -1 when the tag does not match (out[0..length) is then
 * all zeros) or length exceeds seal's limit (nothing is written). The comparison takes the same
 * time whichever octet differs. */
int httpasm_chacha20_poly1305_open(const uint8_t key[HTTPASM_CHACHA20_KEY],
                                   const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *aad,
                                   size_t aad_length, const uint8_t *in, size_t length,
                                   const uint8_t tag[HTTPASM_POLY1305_TAG], uint8_t *out);

/* ------------------------------------------------------------------------------------------
 * X25519 (RFC 7748), TLS 1.3's first key exchange group. Versions: mulx with adcx/adox (BMI2 and
 * ADX) on four 64-bit limbs, and mul on five 51-bit limbs; both constant time.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_X25519_KEY 32           /* octets of a scalar, a u-coordinate, a shared secret */

/* out = X25519(scalar, point): the shared secret of a private scalar and a peer's public
 * u-coordinate (its bit 255 is ignored, and values from p up are taken modulo p, as RFC 7748
 * requires). Returns 0; or -1 when out is all zeros, which a point of small order gives: TLS 1.3
 * must abort then (RFC 9846 7.4.2), and the zeros are written all the same. The scalar is
 * clamped here: any 32 random octets are a valid private key. */
int httpasm_x25519(uint8_t out[HTTPASM_X25519_KEY], const uint8_t scalar[HTTPASM_X25519_KEY],
                   const uint8_t point[HTTPASM_X25519_KEY]);

/* out = X25519(scalar, 9): the public key of a private scalar (never all zeros). Computed from
 * edwards25519's precomputed fixed base (Ed25519's table, constant time), not the ladder: the
 * same octets in about a quarter of a shared secret's time. */
void httpasm_x25519_public_key(uint8_t out[HTTPASM_X25519_KEY], const uint8_t scalar[HTTPASM_X25519_KEY]);

/* ------------------------------------------------------------------------------------------
 * X448 (RFC 7748), TLS 1.3's x448 group. The field in eight 56-bit limbs at both versions (mulx,
 * or mul), Karatsuba over 2^224; the ladder computes its products in pairs, interleaved; the
 * public key comes from Ed448's fixed base (the 4-isogeny takes its B to u = 5). Both constant
 * time. Stack (tests/native/stack measures it): 2,248 octets for a shared secret, 6,472 for a
 * public key (Ed448's frame).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_X448_KEY 56             /* octets of a scalar, a u-coordinate, a shared secret */

/* out = X448(scalar, point): the shared secret of a private scalar and a peer's public
 * u-coordinate (values from p up are taken modulo p, as RFC 7748 requires; X448 masks no bit).
 * Returns 0; or -1 when out is all zeros, which a point of small order gives: TLS 1.3 must abort
 * then (RFC 9846 7.4.2), and the zeros are written all the same. The scalar is clamped here: any
 * 56 random octets are a valid private key. out may be the scalar or the point (it is written
 * last). */
int httpasm_x448(uint8_t out[HTTPASM_X448_KEY], const uint8_t scalar[HTTPASM_X448_KEY],
                 const uint8_t point[HTTPASM_X448_KEY]);

/* out = X448(scalar, 5): the public key of a private scalar, from edwards448's precomputed fixed
 * base ((y / x)^2 of scalar B: the same octets as the ladder at u = 5, about a third of a shared
 * secret's time, constant time). Returns 0; or -1 when out is all zeros,
 * which one clamped scalar gives: 4q, q the base point's prime order (X448's clamped range,
 * unlike X25519's, holds a multiple of q; a random scalar never meets it, but such a key share
 * would make every peer abort). */
int httpasm_x448_public_key(uint8_t out[HTTPASM_X448_KEY], const uint8_t scalar[HTTPASM_X448_KEY]);

/* ------------------------------------------------------------------------------------------
 * NIST P-256 (SP 800-186; TLS's secp256r1): ECDH for TLS 1.3's secp256r1 key share and
 * SecP256r1MLKEM768, ECDSA (FIPS 186-5) for ecdsa_secp256r1_sha256 and certificates. Versions:
 * mulx with adcx/adox and AVX2 table scans, and mul with SSE2; all constant time in the private
 * key, the nonce and the peer's point (verification's inputs are public).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_P256_SCALAR    32       /* octets of a private key, a shared secret, r or s */
#define HTTPASM_P256_POINT     65       /* octets of a public key: 04 || x || y (SEC 1, uncompressed) */
#define HTTPASM_P256_SIGNATURE 64       /* octets of a signature: r || s (IEEE P1363's form) */
#define HTTPASM_P256_ENTROPY   32       /* octets of a signature's optional entropy */

/* The public key of a private key d (32 big-endian octets, 1 <= d < n): 04 || x || y of d G,
 * the uncompressed form a TLS 1.3 key share carries (RFC 9846 4.2.8.2). Returns 0; or -1 when d
 * is 0 or n or more (out is then all zeros): to make a key, draw 32 random octets until this
 * succeeds (a draw fails about once in 2^32). */
int httpasm_p256_public_key(uint8_t public_key[HTTPASM_P256_POINT],
                            const uint8_t private_key[HTTPASM_P256_SCALAR]);

/* ECDH: shared = the x-coordinate of d Q (32 big-endian octets, the premaster secret TLS uses),
 * for a private key d and a peer's public key Q. Returns 0; or -1 when d is out of range or Q
 * is not a point of the curve in uncompressed form (a first octet other than 04, a coordinate p
 * or more, the curve equation failing: RFC 9846 4.2.8.2's checks, which also stop the
 * invalid-curve attack); shared is all zeros then. */
int httpasm_p256_ecdh(uint8_t shared[HTTPASM_P256_SCALAR], const uint8_t private_key[HTTPASM_P256_SCALAR],
                      const uint8_t peer_key[HTTPASM_P256_POINT]);

/* ECDSA: signs a message digest (digest_length octets, any hash: its leftmost 256 bits are used,
 * as FIPS 186-5 6.4.1 says) with a private key. The nonce is RFC 6979's deterministic k
 * (HMAC-SHA256: exactly RFC 6979's for a SHA-256 digest), with entropy[0..32) mixed in as RFC
 * 6979 3.6's extra input when entropy is not NULL (pass 32 random octets: a hedged signature
 * keeps the key safe from a weak random generator and from faults alike). Returns 0; or -1
 * when the private key is out of range (signature is then all zeros). */
int httpasm_p256_sign(uint8_t signature[HTTPASM_P256_SIGNATURE],
                      const uint8_t private_key[HTTPASM_P256_SCALAR], const uint8_t *digest,
                      size_t digest_length, const uint8_t *entropy);

/* ECDSA: verifies signature (r || s) over a digest (as httpasm_p256_sign takes it) under a public
 * key. Returns 0 when valid; -1 otherwise: r or s not in [1, n - 1], the key not an uncompressed
 * point of the curve, or the equation failing. */
int httpasm_p256_verify(const uint8_t public_key[HTTPASM_P256_POINT], const uint8_t *digest,
                        size_t digest_length, const uint8_t signature[HTTPASM_P256_SIGNATURE]);

/* ------------------------------------------------------------------------------------------
 * NIST P-384 (SP 800-186; TLS's secp384r1): ECDH for TLS 1.3's secp384r1 key share and
 * SecP384r1MLKEM1024, ECDSA (FIPS 186-5) for ecdsa_secp384r1_sha384 and the certificates of
 * P-384 roots and intermediates (a TLS client verifies their signatures in every such chain).
 * P-256's functions at 48-octet scalars; the same versions and the same constant-time rules.
 * Stack: up to about 7 KiB (7,392 octets: a signature at the best tier, measured by
 * tests/native/stack), touched a page at a time on the way down (no stack clash).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_P384_SCALAR    48       /* octets of a private key, a shared secret, r or s */
#define HTTPASM_P384_POINT     97       /* octets of a public key: 04 || x || y (SEC 1, uncompressed) */
#define HTTPASM_P384_SIGNATURE 96       /* octets of a signature: r || s (IEEE P1363's form) */
#define HTTPASM_P384_ENTROPY   48       /* octets of a signature's optional entropy */

/* The public key of a private key d (48 big-endian octets, 1 <= d < n): 04 || x || y of d G.
 * Returns 0; or -1 when d is 0 or n or more (out is then all zeros): to make a key, draw 48
 * random octets until this succeeds (a draw fails about once in 2^189). */
int httpasm_p384_public_key(uint8_t public_key[HTTPASM_P384_POINT],
                            const uint8_t private_key[HTTPASM_P384_SCALAR]);

/* ECDH: shared = the x-coordinate of d Q (48 big-endian octets), for a private key d and a peer's
 * public key Q. Returns 0; or -1 when d is out of range or Q is not a point of the curve in
 * uncompressed form (a first octet other than 04, a coordinate p or more, the curve equation
 * failing: RFC 9846 4.2.8.2's checks); shared is all zeros then. */
int httpasm_p384_ecdh(uint8_t shared[HTTPASM_P384_SCALAR], const uint8_t private_key[HTTPASM_P384_SCALAR],
                      const uint8_t peer_key[HTTPASM_P384_POINT]);

/* ECDSA: signs a message digest (digest_length octets, any hash: its leftmost 384 bits are used,
 * as FIPS 186-5 6.4.1 says) with a private key. The nonce is RFC 6979's deterministic k
 * (HMAC-SHA384: exactly RFC 6979's for a SHA-384 digest), with entropy[0..48) mixed in as RFC
 * 6979 3.6's extra input when entropy is not NULL (pass 48 random octets: a hedged signature).
 * Returns 0; or -1 when the private key is out of range (signature is then all zeros). */
int httpasm_p384_sign(uint8_t signature[HTTPASM_P384_SIGNATURE],
                      const uint8_t private_key[HTTPASM_P384_SCALAR], const uint8_t *digest,
                      size_t digest_length, const uint8_t *entropy);

/* ECDSA: verifies signature (r || s) over a digest (as httpasm_p384_sign takes it) under a public
 * key. Returns 0 when valid; -1 otherwise: r or s not in [1, n - 1], the key not an uncompressed
 * point of the curve, or the equation failing. */
int httpasm_p384_verify(const uint8_t public_key[HTTPASM_P384_POINT], const uint8_t *digest,
                        size_t digest_length, const uint8_t signature[HTTPASM_P384_SIGNATURE]);

/* ------------------------------------------------------------------------------------------
 * NIST P-521 (SP 800-186; TLS's secp521r1): ECDH for TLS 1.3's secp521r1 key share, ECDSA (FIPS
 * 186-5) for ecdsa_secp521r1_sha512 and the certificates that use it. P-256's functions at
 * 66-octet scalars and coordinates (ceil(521 / 8)); the same versions (v3: mulx with adcx/adox
 * and AVX2 table scans; v1: mul and SSE2) and the same constant-time rules.
 * Stack: up to about 10 KiB (10,112 octets: a signature at the best tier, measured by
 * tests/native/stack; 8,912 at v1), touched a page at a time on the way down (no stack clash).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_P521_SCALAR    66       /* octets of a private key, a shared secret, r or s */
#define HTTPASM_P521_POINT     133      /* octets of a public key: 04 || x || y (SEC 1, uncompressed) */
#define HTTPASM_P521_SIGNATURE 132      /* octets of a signature: r || s (IEEE P1363's form) */
#define HTTPASM_P521_ENTROPY   66       /* octets of a signature's optional entropy */

/* The public key of a private key d (66 big-endian octets, 1 <= d < n): 04 || x || y of d G.
 * Returns 0; or -1 when d is 0 or n or more (out is then all zeros): any value with a bit set
 * above bit 520 (the first octet above 01) is n or more. To make a key, draw 66 random octets,
 * clear the first octet's seven high bits, and retry while this fails (about once in 2^260). */
int httpasm_p521_public_key(uint8_t public_key[HTTPASM_P521_POINT],
                            const uint8_t private_key[HTTPASM_P521_SCALAR]);

/* ECDH: shared = the x-coordinate of d Q (66 big-endian octets), for a private key d and a peer's
 * public key Q. Returns 0; or -1 when d is out of range or Q is not a point of the curve in
 * uncompressed form (a first octet other than 04, a coordinate p or more, the curve equation
 * failing: RFC 9846 4.2.8.2's checks); shared is all zeros then. */
int httpasm_p521_ecdh(uint8_t shared[HTTPASM_P521_SCALAR], const uint8_t private_key[HTTPASM_P521_SCALAR],
                      const uint8_t peer_key[HTTPASM_P521_POINT]);

/* ECDSA: signs a message digest (digest_length octets, any hash: its leftmost 521 bits are used,
 * as FIPS 186-5 6.4.1 says, so SHA-512's 64 octets are taken whole) with a private key. The nonce
 * is RFC 6979's deterministic k (HMAC-SHA512: exactly RFC 6979's for a SHA-512 digest), with
 * entropy[0..66) mixed in as RFC 6979 3.6's extra input when entropy is not NULL (pass 66 random
 * octets: a hedged signature). Returns 0; or -1 when the private key is out of range (signature
 * is then all zeros). */
int httpasm_p521_sign(uint8_t signature[HTTPASM_P521_SIGNATURE],
                      const uint8_t private_key[HTTPASM_P521_SCALAR], const uint8_t *digest,
                      size_t digest_length, const uint8_t *entropy);

/* ECDSA: verifies signature (r || s) over a digest (as httpasm_p521_sign takes it) under a public
 * key. Returns 0 when valid; -1 otherwise: r or s not in [1, n - 1], the key not an uncompressed
 * point of the curve, or the equation failing. */
int httpasm_p521_verify(const uint8_t public_key[HTTPASM_P521_POINT], const uint8_t *digest,
                        size_t digest_length, const uint8_t signature[HTTPASM_P521_SIGNATURE]);

/* ------------------------------------------------------------------------------------------
 * Ed25519 (RFC 8032 5.1, pure EdDSA): TLS 1.3's ed25519 signature scheme and Ed25519
 * certificates (RFC 8410). Versions: mulx with adcx/adox and AVX2 table scans on four 64-bit
 * limbs, and mul with SSE2 on five 51-bit limbs; signing is constant time in the key and r,
 * verification (public inputs) is not.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_ED25519_KEY       32    /* octets of a private key (the seed) or a public key */
#define HTTPASM_ED25519_SIGNATURE 64    /* octets of a signature: R || S */

/* The public key of a private key (32 octets, any value: RFC 8032 5.1.5's seed; draw them from
 * httpasm_random). */
void httpasm_ed25519_public_key(uint8_t public_key[HTTPASM_ED25519_KEY],
                                const uint8_t private_key[HTTPASM_ED25519_KEY]);

/* A private key ready to sign (96 octets): the scalar, the nonce prefix and the public key, all
 * derived from the seed by the library. There is no way to sign under a public key the caller
 * names: signing one message under two public keys with one seed would reveal the private
 * scalar. Its octets ARE the secret: zero it when done. */
typedef struct httpasm_ed25519_private_key {
    uint64_t opaque[12];
} httpasm_ed25519_private_key;

/* Prepares key from a private key (the seed): one public key's worth of work, so prepare a key
 * once and keep it for its signatures. */
void httpasm_ed25519_private_key_init(httpasm_ed25519_private_key *key,
                                      const uint8_t private_key[HTTPASM_ED25519_KEY]);

/* Signs message[0..length) (the message itself: pure Ed25519 hashes it twice, so a TLS
 * CertificateVerify passes its whole signed content). Deterministic, as RFC 8032 5.1.6 defines
 * it; signature may overlap the message. */
void httpasm_ed25519_sign(uint8_t signature[HTTPASM_ED25519_SIGNATURE],
                          const httpasm_ed25519_private_key *key, const uint8_t *message,
                          size_t length);

/* Verifies signature over message[0..length) under a public key (RFC 8032 5.1.7, the
 * cofactorless equation [S]B = R + [k]A). Returns 0 when valid; -1 otherwise: S not below L
 * (no malleable signature passes), the public key not a point's encoding (y not below p, or no
 * x for it, or x = 0 with the sign bit set), or the equation failing (R is compared octet for
 * octet with the encoding of [S]B - [k]A, so a non-canonical R never passes). Public keys of
 * small order are not refused by policy. */
int httpasm_ed25519_verify(const uint8_t public_key[HTTPASM_ED25519_KEY], const uint8_t *message,
                           size_t length, const uint8_t signature[HTTPASM_ED25519_SIGNATURE]);

/* ------------------------------------------------------------------------------------------
 * Ed448 (RFC 8032 5.2, pure EdDSA with SHAKE256 and dom4): TLS 1.3's ed448 signature scheme and
 * Ed448 certificates (RFC 8410). X448's field (eight 56-bit limbs; mulx and AVX2 table scans, or
 * mul and SSE2); signing is constant time in the key and r, verification (public inputs) is not.
 * Stack: 6,472 octets (tests/native/stack measures it).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_ED448_KEY       57      /* octets of a private key (the seed) or a public key */
#define HTTPASM_ED448_SIGNATURE 114     /* octets of a signature: R || S */
#define HTTPASM_ED448_CONTEXT   255     /* the longest context (RFC 8032's dom4); TLS 1.3 uses none */

/* The public key of a private key (57 octets, any value: RFC 8032 5.2.5's seed; draw them from
 * httpasm_random). */
void httpasm_ed448_public_key(uint8_t public_key[HTTPASM_ED448_KEY],
                              const uint8_t private_key[HTTPASM_ED448_KEY]);

/* A private key ready to sign (176 octets): the scalar, the nonce prefix and the public key, all
 * derived from the seed by the library. There is no way to sign under a public key the caller
 * names: signing one message under two public keys with one seed would reveal the private
 * scalar. Its octets ARE the secret: zero it when done. */
typedef struct httpasm_ed448_private_key {
    uint64_t opaque[22];
} httpasm_ed448_private_key;

/* Prepares key from a private key (the seed): one public key's worth of work, so prepare a key
 * once and keep it for its signatures. */
void httpasm_ed448_private_key_init(httpasm_ed448_private_key *key,
                                    const uint8_t private_key[HTTPASM_ED448_KEY]);

/* Signs message[0..length) under the context (context_length octets, at most 255; 0 for none,
 * which TLS 1.3 uses: context may then be NULL), as RFC 8032 5.2.6 defines it (deterministic).
 * Returns 0; or -1 for a longer context, with nothing written. signature may overlap the message
 * (it is written after both hashes have read it). */
int httpasm_ed448_sign(uint8_t signature[HTTPASM_ED448_SIGNATURE],
                       const httpasm_ed448_private_key *key, const uint8_t *message, size_t length,
                       const uint8_t *context, size_t context_length);

/* Verifies signature over message[0..length) and the context under a public key (RFC 8032 5.2.7,
 * the cofactorless equation [S]B = R + [k]A). Returns 0 when valid; -1 otherwise: a context over
 * 255 octets, S not below L (no malleable signature passes), the public key not a point's
 * encoding (the last octet's low seven bits set, y not below p, no x for it, or x = 0 with the
 * sign bit set), or the equation failing (R is compared octet for octet with the encoding of
 * [S]B - [k]A, so a non-canonical R never passes). */
int httpasm_ed448_verify(const uint8_t public_key[HTTPASM_ED448_KEY], const uint8_t *message,
                         size_t length, const uint8_t *context, size_t context_length,
                         const uint8_t signature[HTTPASM_ED448_SIGNATURE]);

/* ------------------------------------------------------------------------------------------
 * ML-KEM (FIPS 203): the post-quantum key encapsulation of TLS 1.3's hybrids (RFC 10024's
 * X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and of the pure ML-KEM groups. Every
 * function is deterministic: the caller draws the randomness (httpasm_random), which also makes
 * them testable against fixed vectors. Constant time in every secret; the decapsulation's implicit
 * rejection (a modified ciphertext gives an unrelated key, not an error) included.
 * Stack: each call needs up to about 27 KiB of the calling thread's stack (27,232 octets at most,
 * measured by tests/native/stack: ML-KEM-1024 with AVX2, which holds its whole matrix; 11 KiB
 * without AVX2), touched a page at a time on the way down, so a thread with too little faults on
 * its guard page rather than writing past it. All of it but the public matrix is wiped before the
 * call returns.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_MLKEM_SEED     64       /* octets of a key generation seed: d || z (64 random) */
#define HTTPASM_MLKEM_MESSAGE  32       /* octets of an encapsulation's m (32 random) */
#define HTTPASM_MLKEM_SHARED   32       /* octets of the shared secret */
#define HTTPASM_MLKEM512_EK    800      /* the encapsulation (public) key */
#define HTTPASM_MLKEM512_DK    1632     /* the decapsulation (private) key */
#define HTTPASM_MLKEM512_CT    768      /* the ciphertext */
#define HTTPASM_MLKEM768_EK    1184
#define HTTPASM_MLKEM768_DK    2400
#define HTTPASM_MLKEM768_CT    1088
#define HTTPASM_MLKEM1024_EK   1568
#define HTTPASM_MLKEM1024_DK   3168
#define HTTPASM_MLKEM1024_CT   1568

/* Key generation (ML-KEM.KeyGen_internal, FIPS 203 Algorithm 16) from seed = d || z. The
 * decapsulation key holds the secret and the encapsulation key: zero it when done. */
void httpasm_mlkem512_keypair(uint8_t ek[HTTPASM_MLKEM512_EK], uint8_t dk[HTTPASM_MLKEM512_DK],
                              const uint8_t seed[HTTPASM_MLKEM_SEED]);
void httpasm_mlkem768_keypair(uint8_t ek[HTTPASM_MLKEM768_EK], uint8_t dk[HTTPASM_MLKEM768_DK],
                              const uint8_t seed[HTTPASM_MLKEM_SEED]);
void httpasm_mlkem1024_keypair(uint8_t ek[HTTPASM_MLKEM1024_EK], uint8_t dk[HTTPASM_MLKEM1024_DK],
                               const uint8_t seed[HTTPASM_MLKEM_SEED]);

/* Encapsulation (ML-KEM.Encaps_internal, Algorithm 17) to a peer's encapsulation key with the
 * caller's 32 random octets m: the ciphertext to send and the shared secret. Returns 0; or -1
 * when ek fails FIPS 203 7.2's modulus check (a coefficient of q or more: TLS must abort with an
 * illegal_parameter alert), c and shared then all zeros. The length check is the caller's (the
 * types carry the lengths). */
int httpasm_mlkem512_encaps(uint8_t c[HTTPASM_MLKEM512_CT], uint8_t shared[HTTPASM_MLKEM_SHARED],
                            const uint8_t ek[HTTPASM_MLKEM512_EK], const uint8_t m[HTTPASM_MLKEM_MESSAGE]);
int httpasm_mlkem768_encaps(uint8_t c[HTTPASM_MLKEM768_CT], uint8_t shared[HTTPASM_MLKEM_SHARED],
                            const uint8_t ek[HTTPASM_MLKEM768_EK], const uint8_t m[HTTPASM_MLKEM_MESSAGE]);
int httpasm_mlkem1024_encaps(uint8_t c[HTTPASM_MLKEM1024_CT], uint8_t shared[HTTPASM_MLKEM_SHARED],
                             const uint8_t ek[HTTPASM_MLKEM1024_EK], const uint8_t m[HTTPASM_MLKEM_MESSAGE]);

/* Decapsulation (ML-KEM.Decaps_internal, Algorithm 18): the shared secret of a ciphertext. A
 * ciphertext that is not the one encapsulated still gives a key, J(z || c), unrelated to the real
 * one (implicit rejection: the handshake then fails at its Finished). Returns 0; or -1 when dk
 * fails 7.3's hash check (the H(ek) it carries is not its ek's: a corrupted key, which RFC 10024
 * 4.2 answers with an internal_error alert), shared then all zeros. */
int httpasm_mlkem512_decaps(uint8_t shared[HTTPASM_MLKEM_SHARED], const uint8_t dk[HTTPASM_MLKEM512_DK],
                            const uint8_t c[HTTPASM_MLKEM512_CT]);
int httpasm_mlkem768_decaps(uint8_t shared[HTTPASM_MLKEM_SHARED], const uint8_t dk[HTTPASM_MLKEM768_DK],
                            const uint8_t c[HTTPASM_MLKEM768_CT]);
int httpasm_mlkem1024_decaps(uint8_t shared[HTTPASM_MLKEM_SHARED], const uint8_t dk[HTTPASM_MLKEM1024_DK],
                             const uint8_t c[HTTPASM_MLKEM1024_CT]);

/* ------------------------------------------------------------------------------------------
 * FFDHE (RFC 7919): finite-field Diffie-Hellman over the five named groups TLS 1.3 offers, by
 * their NamedGroup codes, generator 2. The private exponent comes from the caller (draw it with
 * httpasm_random), at least RFC 7919 Appendix A's advised length (225, 275, 325, 375 and 400
 * bits: 29, 35, 41, 47 and 50 octets) and at most p's size; its length is public (the work
 * follows it), its value is not: constant time in it (RSA signing's exponentiation, the same
 * frame). Public keys and shared secrets are p's size in octets, big-endian, left-padded (RFC
 * 9846 4.2.8.1, 7.4.1). Stack: RSA signing's frame, 49,792 octets deep (tests/native/stack), touched
 * a page at a time, wiped before a call returns.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_FFDHE2048 0x0100
#define HTTPASM_FFDHE3072 0x0101
#define HTTPASM_FFDHE4096 0x0102
#define HTTPASM_FFDHE6144 0x0103
#define HTTPASM_FFDHE8192 0x0104

/* p's size in octets for a group (256, 384, 512, 768 or 1024): a public key's and a shared
 * secret's; 0 for any other value. */
size_t httpasm_ffdhe_size(int group);

/* The public key Y = 2^x mod p of the private exponent x (private_length octets, big-endian),
 * httpasm_ffdhe_size(group) octets. Returns 0; -1 for an unknown group or a length outside
 * [the advised minimum, p's size] (nothing written). */
int httpasm_ffdhe_public_key(int group, uint8_t *public_key, const uint8_t *private_key,
                             size_t private_length);

/* The shared secret Z = Y^x mod p of the peer's public key Y (httpasm_ffdhe_size(group) octets,
 * big-endian) after RFC 7919 5.1's check 1 < Y < p - 1, as many octets. Returns 0; -1 for an
 * unknown group, a length outside the range, or Y failing the check (nothing written: TLS then
 * ends the handshake with illegal_parameter). */
int httpasm_ffdhe_shared(int group, uint8_t *shared, const uint8_t *private_key, size_t private_length,
                         const uint8_t *peer_key);

/* ------------------------------------------------------------------------------------------
 * RSA signatures (RFC 8017): verification of RSASSA-PKCS1-v1_5 (certificates' sha256With-
 * RSAEncryption and its kin) and RSASSA-PSS with MGF1 (TLS 1.3's rsa_pss_rsae_*, rsa_pss_pss_*),
 * for moduli of 1024 to 8192 bits. Every input is public: these run in variable time. Products
 * by mulx with adcx/adox, or by mul.
 * Stack: verification needs up to about 13 KiB of the calling thread's stack (a key's setup,
 * 12,944 octets measured by tests/native/stack; a verification 7,304), signing about 56 KiB (a
 * private key's setup 56,592 octets, a signature 49,792: the table of powers and the CRT's
 * values), each touched a page at a time on the way down, so a thread with too little faults on
 * its guard page rather than writing past it; signing's frame is wiped before it returns.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_HASH_SHA1   1           /* PKCS#1 v1.5 verification only (legacy certificates) */
#define HTTPASM_HASH_SHA224 2           /* PKCS#1 v1.5 verification only */
#define HTTPASM_HASH_SHA256 3
#define HTTPASM_HASH_SHA384 4
#define HTTPASM_HASH_SHA512 5
#define HTTPASM_HASH_SHA512_224 6       /* PKCS #12's MACs and KDF only (RFC 7292 B.2's table) */
#define HTTPASM_HASH_SHA512_256 7       /* (hash n is HTTPASM_PRF_HMAC_* n: the same order) */

#define HTTPASM_RSA_MIN_BITS 1024
#define HTTPASM_RSA_MAX_BITS 8192

/* A public key ready for verification (2080 octets): the modulus, the Montgomery constants its
 * products need (computed once by the init: a long division, about one product's worth, 1.8 us
 * at 2048 bits), the exponent. Its octets are its whole state: copy it freely; nothing to free.
 * A certificate's key verifies one signature: the init is part of that verification's cost. */
typedef struct httpasm_rsa_public_key {
    uint64_t opaque[260];
} httpasm_rsa_public_key;

/* Prepares key from the modulus n and the public exponent e, both big-endian octet strings
 * (leading zero octets allowed, as DER's INTEGERs carry them). Returns 0; or -1 when n is even
 * or outside 1024..8192 bits, or e is even, below 3 or above 2^64 - 1 (key is then all zeros
 * and every verification under it fails). */
int httpasm_rsa_public_key_init(httpasm_rsa_public_key *key, const uint8_t *n, size_t n_length,
                                const uint8_t *e, size_t e_length);

/* RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2) of a digest made by the hash named (one of
 * HTTPASM_HASH_*: the digest is that hash's length). Returns 0 when valid; -1 otherwise: an
 * unknown hash, a signature whose length is not the modulus' octets or whose value is not below
 * n, or any octet of the encoding other than expected (the DigestInfo is compared whole, so no
 * BER variant or trailing data passes: the forgeries of Bleichenbacher's 2006 kind fail). */
int httpasm_rsa_verify_pkcs1(const httpasm_rsa_public_key *key, int hash, const uint8_t *digest,
                             const uint8_t *signature, size_t signature_length);

/* RSASSA-PSS verification (RFC 8017 8.1.2, MGF1 with the same hash) of a digest of SHA-256,
 * SHA-384 or SHA-512 (HTTPASM_HASH_*), with the salt's length known (TLS 1.3: the digest's
 * length; a certificate's parameters otherwise). Returns 0 when valid; -1 otherwise: another
 * hash, a wrong length or value as for PKCS#1 v1.5, or an encoding that fails any of RFC 8017
 * 9.1.2's checks. */
int httpasm_rsa_verify_pss(const httpasm_rsa_public_key *key, int hash, const uint8_t *digest,
                           size_t salt_length, const uint8_t *signature, size_t signature_length);

/* An RSAPrivateKey's numbers (RFC 8017 A.1.2) for httpasm_rsa_private_key_init: big-endian octet
 * strings with their lengths (leading zero octets allowed). d itself is not needed. */
typedef struct httpasm_rsa_private_numbers {
    const uint8_t *n;    size_t n_length;
    const uint8_t *e;    size_t e_length;
    const uint8_t *p;    size_t p_length;
    const uint8_t *q;    size_t q_length;
    const uint8_t *dp;   size_t dp_length;      /* d mod (p - 1) */
    const uint8_t *dq;   size_t dq_length;      /* d mod (q - 1) */
    const uint8_t *qinv; size_t qinv_length;    /* q^-1 mod p */
} httpasm_rsa_private_numbers;

/* A private key ready to sign (6720 octets): its public key first (verify under
 * (const httpasm_rsa_public_key *)&key), then the primes, the CRT exponents and the Montgomery
 * constants. Its octets ARE the secret: copy it only where it may live, zero it when done. */
typedef struct httpasm_rsa_private_key {
    uint64_t opaque[840];
} httpasm_rsa_private_key;

/* Prepares key from an RSAPrivateKey's numbers. Returns 0; or -1 (key then all zeros) when the
 * public part is refused as httpasm_rsa_public_key_init refuses it, a prime is even, 1, or over
 * 4096 bits, p q is not n, dp is not below p, dq not below q, qinv not below p, or a test signature
 * made with the key does not verify under e (inconsistent numbers). The primes' sizes need not
 * match. Constant time in the secrets; about one signature's worth (the test signature is most
 * of it: 0.59 ms at 2048 bits), so prepare a key once and keep it. */
int httpasm_rsa_private_key_init(httpasm_rsa_private_key *key, const httpasm_rsa_private_numbers *numbers);

/* RSASSA-PKCS1-v1_5 signature (RFC 8017 8.2.1) of a digest of the hash named (HTTPASM_HASH_*),
 * signature_length octets: the modulus' length. CRT with constant-time exponentiation (fixed
 * windows over the primes' whole width, 5 bits up to 1024-bit primes and 6 above, every table
 * entry read), checked against faults
 * by verifying it under e before it is returned. It needs about 48 KiB of stack (the window
 * table of 64 entries at 4096 bits each, whatever the key's size), all of it zeroed before it
 * returns, as httpasm_rsa_private_key_init does: a thread that signs must have that room. Returns
 * 0; or -1 (signature zeroed when its length was right) for an unknown hash, a wrong length, a
 * refused key, or a result that failed the check. */
int httpasm_rsa_sign_pkcs1(const httpasm_rsa_private_key *key, int hash, const uint8_t *digest,
                           uint8_t *signature, size_t signature_length);

/* RSASSA-PSS signature (RFC 8017 8.1.1, MGF1 with the same hash) of a SHA-256, SHA-384 or
 * SHA-512 digest with the caller's salt (TLS 1.3: random octets of the digest's length, from
 * httpasm_random; salt may be NULL when salt_length is 0). The same as httpasm_rsa_sign_pkcs1
 * otherwise; also -1 when the salt does not fit (RFC 8017 9.1.1 step 3). */
int httpasm_rsa_sign_pss(const httpasm_rsa_private_key *key, int hash, const uint8_t *digest,
                         const uint8_t *salt, size_t salt_length, uint8_t *signature,
                         size_t signature_length);

/* ------------------------------------------------------------------------------------------
 * Randomness: the kernel's generator (getrandom(2), the urandom source), for TLS randoms,
 * ephemeral keys and ticket keys.
 * ------------------------------------------------------------------------------------------ */

/* Fills buffer[0..length) with random octets, continuing through short reads and signals.
 * Returns 0, or -errno when the kernel refuses (-ENOSYS, -EPERM from a sandbox's seccomp filter,
 * -EFAULT, or -EIO when a filter answers with neither octets nor an error): nothing weaker is
 * substituted, and the buffer must then not be used. */
int httpasm_random(void *buffer, size_t length);

/* ------------------------------------------------------------------------------------------
 * MACs and key derivation: HMAC (FIPS 198-1, RFC 2104) and HKDF (RFC 5869) over SHA-256 and
 * SHA-384, TLS 1.3's two hashes, over SHA-512 (RFC 6979's nonces at P-521), and over SHA-1
 * (M3: PKCS #12 and PBKDF2); HMAC alone over SHA-224, SHA-512/224 and SHA-512/256 (M3: PBKDF2's
 * other PRFs). Every buffer that held key octets is wiped before a function returns, and finals
 * wipe their context.
 * ------------------------------------------------------------------------------------------ */

/* A running HMAC-SHA256 (224 octets): the inner and outer hashes, each past its key block. The
 * key is not kept. A copy of a freshly started context MACs another message under the same key
 * without hashing the key again. */
typedef struct httpasm_hmac_sha256_ctx {
    httpasm_sha256_ctx inner;
    httpasm_sha256_ctx outer;
} httpasm_hmac_sha256_ctx;

/* Starts an HMAC under key[0..n) (any length: a key longer than 64 octets is hashed first). */
void httpasm_hmac_sha256_init(httpasm_hmac_sha256_ctx *h, const uint8_t *key, size_t n);

/* Feeds n octets of the message. */
void httpasm_hmac_sha256_update(httpasm_hmac_sha256_ctx *h, const uint8_t *data, size_t n);

/* Writes the 32-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha256_final(httpasm_hmac_sha256_ctx *h, uint8_t mac[HTTPASM_SHA256_DIGEST]);

/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA256_DIGEST]);

/* HKDF-Extract: prk = HMAC-SHA256(salt, ikm). An empty salt is 32 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha256_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA256_DIGEST]);

/* HKDF-Expand: okm[0..length) from the pseudorandom key and info (RFC 5869 2.3). Returns 0, or
 * -1 when length exceeds 255 * 32 = 8160 octets (nothing is written then). */
int httpasm_hkdf_sha256_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);

/* A running HMAC-SHA384 (416 octets): as httpasm_hmac_sha256_ctx, over SHA-384's hashes (the
 * key schedule of TLS_AES_256_GCM_SHA384). */
typedef struct httpasm_hmac_sha384_ctx {
    httpasm_sha512_ctx inner;
    httpasm_sha512_ctx outer;
} httpasm_hmac_sha384_ctx;

/* Starts an HMAC-SHA384 under key[0..n) (any length: a key longer than 128 octets is hashed
 * first). */
void httpasm_hmac_sha384_init(httpasm_hmac_sha384_ctx *h, const uint8_t *key, size_t n);

/* Feeds n octets of the message. */
void httpasm_hmac_sha384_update(httpasm_hmac_sha384_ctx *h, const uint8_t *data, size_t n);

/* Writes the 48-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha384_final(httpasm_hmac_sha384_ctx *h, uint8_t mac[HTTPASM_SHA384_DIGEST]);

/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha384(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA384_DIGEST]);

/* HKDF-Extract: prk = HMAC-SHA384(salt, ikm). An empty salt is 48 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha384_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA384_DIGEST]);

/* HKDF-Expand over SHA-384 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 48 = 12240 octets (nothing is written then). */
int httpasm_hkdf_sha384_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);

/* A running HMAC-SHA512 (416 octets): httpasm_hmac_sha384_ctx's layout over SHA-512's hashes. No
 * TLS 1.3 cipher suite uses it; RFC 6979's deterministic nonces at P-521 do (httpasm_p521_sign's
 * HMAC_DRBG), and so may a protocol of the caller's. A context is finished by the final of the
 * HMAC that started it. */
typedef struct httpasm_hmac_sha512_ctx {
    httpasm_sha512_ctx inner;
    httpasm_sha512_ctx outer;
} httpasm_hmac_sha512_ctx;

/* Starts an HMAC-SHA512 under key[0..n) (any length: a key longer than 128 octets is hashed
 * first). */
void httpasm_hmac_sha512_init(httpasm_hmac_sha512_ctx *h, const uint8_t *key, size_t n);

/* Feeds n octets of the message. */
void httpasm_hmac_sha512_update(httpasm_hmac_sha512_ctx *h, const uint8_t *data, size_t n);

/* Writes the 64-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha512_final(httpasm_hmac_sha512_ctx *h, uint8_t mac[HTTPASM_SHA512_DIGEST]);

/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha512(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA512_DIGEST]);

/* HKDF-Extract: prk = HMAC-SHA512(salt, ikm). An empty salt is 64 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha512_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA512_DIGEST]);

/* HKDF-Expand over SHA-512 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 64 = 16320 octets (nothing is written then). */
int httpasm_hkdf_sha512_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);

/* A running HMAC-SHA-1 (224 octets): httpasm_hmac_sha256_ctx's shape over two httpasm_sha1_ctx.
 * For the protocols that fix it: PKCS #12's MAC (RFC 7292 App. B) and PBKDF2's default PRF
 * (RFC 8018) - HMAC's security rests on the hash's pseudorandomness, not its collision
 * resistance, so SHA-1's collisions do not break it; still, use HMAC-SHA256 for anything new.
 * A copy of a freshly started context MACs another message under the same key, as
 * httpasm_hmac_sha256_ctx's does. */
typedef struct httpasm_hmac_sha1_ctx {
    httpasm_sha1_ctx inner;
    httpasm_sha1_ctx outer;
} httpasm_hmac_sha1_ctx;

/* Starts an HMAC-SHA-1 under key[0..n) (any length: a key longer than 64 octets is hashed
 * first). */
void httpasm_hmac_sha1_init(httpasm_hmac_sha1_ctx *h, const uint8_t *key, size_t n);

/* Feeds n octets of the message. */
void httpasm_hmac_sha1_update(httpasm_hmac_sha1_ctx *h, const uint8_t *data, size_t n);

/* Writes the 20-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha1_final(httpasm_hmac_sha1_ctx *h, uint8_t mac[HTTPASM_SHA1_DIGEST]);

/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha1(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                       uint8_t mac[HTTPASM_SHA1_DIGEST]);

/* HKDF-Extract over SHA-1: prk = HMAC-SHA-1(salt, ikm); an empty salt is 20 zeros (RFC 5869
 * 2.2). It comes with HMAC-SHA-1's shared source (RFC 5869's test cases 4 to 7 are SHA-1's);
 * no protocol of the library's derives keys with it. */
void httpasm_hkdf_sha1_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                               size_t ikm_length, uint8_t prk[HTTPASM_SHA1_DIGEST]);

/* HKDF-Expand over SHA-1 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 20 = 5100 octets (nothing is written then). */
int httpasm_hkdf_sha1_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                             size_t info_length, uint8_t *okm, size_t length);

/* HMAC over SHA-224, SHA-512/224 and SHA-512/256 (M3 step 2): the remaining PRFs RFC 8018 B.1.2
 * lets PBES2 carry (hmacWithSHA224, hmacWithSHA512-224, hmacWithSHA512-256), so the library's
 * PBKDF2 takes every one. Their contexts are the same structures as HMAC-SHA256's and
 * HMAC-SHA512's (the same hashes underneath, other starts): the typedefs name the pairing, and a
 * context must be finished by the final of the HMAC that started it. No HKDF comes with them: no
 * protocol of the library's derives keys so. */
typedef httpasm_hmac_sha256_ctx httpasm_hmac_sha224_ctx;
typedef httpasm_hmac_sha512_ctx httpasm_hmac_sha512_224_ctx;
typedef httpasm_hmac_sha512_ctx httpasm_hmac_sha512_256_ctx;

/* Start an HMAC under key[0..n) (any length: a key longer than the block - 64 octets for SHA-224,
 * 128 for the SHA-512/t - is hashed first). */
void httpasm_hmac_sha224_init(httpasm_hmac_sha224_ctx *h, const uint8_t *key, size_t n);
void httpasm_hmac_sha512_224_init(httpasm_hmac_sha512_224_ctx *h, const uint8_t *key, size_t n);
void httpasm_hmac_sha512_256_init(httpasm_hmac_sha512_256_ctx *h, const uint8_t *key, size_t n);

/* Feed n octets of the message. */
void httpasm_hmac_sha224_update(httpasm_hmac_sha224_ctx *h, const uint8_t *data, size_t n);
void httpasm_hmac_sha512_224_update(httpasm_hmac_sha512_224_ctx *h, const uint8_t *data, size_t n);
void httpasm_hmac_sha512_256_update(httpasm_hmac_sha512_256_ctx *h, const uint8_t *data, size_t n);

/* Write the MAC (28, 28 and 32 octets) and wipe h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha224_final(httpasm_hmac_sha224_ctx *h, uint8_t mac[HTTPASM_SHA224_DIGEST]);
void httpasm_hmac_sha512_224_final(httpasm_hmac_sha512_224_ctx *h, uint8_t mac[HTTPASM_SHA512_224_DIGEST]);
void httpasm_hmac_sha512_256_final(httpasm_hmac_sha512_256_ctx *h, uint8_t mac[HTTPASM_SHA512_256_DIGEST]);

/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha224(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA224_DIGEST]);
void httpasm_hmac_sha512_224(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                             uint8_t mac[HTTPASM_SHA512_224_DIGEST]);
void httpasm_hmac_sha512_256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                             uint8_t mac[HTTPASM_SHA512_256_DIGEST]);

/* PBKDF2's pseudorandom functions (RFC 8018 B.1): HMAC over each hash, as PBES2's
 * AlgorithmIdentifiers name them (hmacWithSHA1 ... hmacWithSHA512-256). */
#define HTTPASM_PRF_HMAC_SHA1        1
#define HTTPASM_PRF_HMAC_SHA224      2
#define HTTPASM_PRF_HMAC_SHA256      3
#define HTTPASM_PRF_HMAC_SHA384      4
#define HTTPASM_PRF_HMAC_SHA512      5
#define HTTPASM_PRF_HMAC_SHA512_224  6
#define HTTPASM_PRF_HMAC_SHA512_256  7

/* PBKDF2 (RFC 8018 5.2; M3 step 2: PBES2's key derivation, PKCS #12's PBMAC1): out[0..length)
 * derived from the password and salt by `iterations` rounds of the PRF (HTTPASM_PRF_HMAC_*). The
 * password keys the HMAC once; each iteration is then the PRF's two compressions on blocks built
 * in place. The output's blocks are derived one after another (they do not depend on each other,
 * so two could run side by side to hide the compressions' latency; not done: the PRFs' single
 * block covers the key of every modern PBES2 file). Constant time in the password and salt
 * octets (their lengths and the iteration count are public). Returns 0, or -1 for an unknown
 * PRF, 0 iterations, or a length of 0 or past RFC 8018's (2^32 - 1) * hLen (the block index is
 * four octets) - nothing written then. Slow on purpose: the caller's iteration count is the cost
 * an attacker pays per guess (RFC 8018 4.2 asks for 1,000 at least, and current
 * password-storage guidance for far more). */
int httpasm_pbkdf2(int prf, const uint8_t *password, size_t password_length, const uint8_t *salt,
                   size_t salt_length, uint64_t iterations, uint8_t *out, size_t length);

/* TLS 1.2's PRF (RFC 5246 5; M3 step 2, for the TLS 1.2 engine of M3 step 9): out[0..length) =
 * the first `length` octets of P_hash(secret, label || seed), P_hash over HMAC-SHA256 - the PRF
 * of every TLS 1.2 suite but the *_SHA384 ones - or HMAC-SHA384 (RFC 5289's). The RFC's PRF
 * takes label and seed joined; here they come apart, and each HMAC reads the label, then the
 * seed - so a caller passes "master secret" (or RFC 7627's "extended master secret", or "key
 * expansion", "client finished", "server finished") and the randoms or the session hash as they
 * are, nothing copied together. Any lengths: secret may be empty or longer than a block (HMAC
 * hashes it first), label and seed empty; length 0 writes nothing. out must not overlap label or
 * seed (each block reads them again); it may overlap secret, which is keyed before anything is
 * written. Constant time in the secret, label and seed octets (their lengths and the output
 * length are public). Every working state is wiped before the function returns. */
void httpasm_tls12_prf_sha256(const uint8_t *secret, size_t secret_length, const uint8_t *label,
                              size_t label_length, const uint8_t *seed, size_t seed_length,
                              uint8_t *out, size_t length);
void httpasm_tls12_prf_sha384(const uint8_t *secret, size_t secret_length, const uint8_t *label,
                              size_t label_length, const uint8_t *seed, size_t seed_length,
                              uint8_t *out, size_t length);

/* RC2 decryption in CBC mode (RFC 2268; M3 step 2, for older PKCS #12 files): P_i = D(C_i) ^
 * C_(i-1), C_0's predecessor the IV. The key is key[0..key_length), 1 to 128 octets (RFC 2268's
 * T), with effective_bits of it in force (T1, 1 to 1,024: the expansion masks the rest away) -
 * PKCS #12's pbeWithSHAAnd40BitRC2-CBC is 5 octets and 40 bits, its 128-bit cipher 16 and 128;
 * RFC 8018 B.2.3's RC2-CBC-Pad names its bits by an RC2ParameterVersion (160: 40, 120: 64, 58:
 * 128, 256 and up: the number itself), which the caller maps. Raw: any padding stays in the
 * output (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0 writes nothing.
 * out may be in itself, no other overlap. Constant time in the key and ciphertext octets
 * (their lengths and the effective bits are public): the key expansion reads the whole PITABLE
 * for every lookup, and the decryption's key words chosen by the data (r-mash) are found among
 * all 64. Decryption only - RC2 is broken as a cipher (a 40-bit key falls to exhaustive search),
 * kept to open old files. Returns 0, or -1 for a key length, effective bits or length out of
 * range (nothing written). */
int httpasm_rc2_cbc_decrypt(const uint8_t *key, size_t key_length, size_t effective_bits,
                            const uint8_t iv[8], const uint8_t *in, size_t length, uint8_t *out);

/* 3DES decryption in CBC mode (TDEA, NIST SP 800-67 - FIPS 46-3's DES three times; M3 step 2,
 * for older PKCS #12 files): P_i = D_K1(E_K2(D_K3(C_i))) ^ C_(i-1), C_0's predecessor the IV,
 * key = K1 || K2 || K3, 8 octets each (their parity bits ignored, as DES ignores them). Two-key
 * 3DES - PKCS #12's pbeWithSHAAnd2-KeyTripleDES-CBC - is K1 || K2 || K1, and single DES (RFC
 * 8018 B.2.1's DES-CBC-Pad) K || K || K. Raw: any padding stays in the output
 * (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0 writes nothing. out may be
 * in itself, no other overlap. Bitsliced - 128 blocks a pass, the S-boxes as gates, the key
 * schedule a choice of bits - so constant time in the key and ciphertext octets (their lengths
 * are public); a pass of fewer blocks costs a whole pass. Decryption only - DES's 56-bit keys
 * fall to exhaustive search, and NIST disallowed 3DES for encryption after 2023 - kept to open
 * old files. Returns 0, or -1 for a partial block (nothing written). Takes about 40 KiB of
 * stack (the three keys' round planes), touched a page at a time. */
int httpasm_des_ede3_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in,
                                 size_t length, uint8_t *out);

/* ------------------------------------------------------------------------------------------
 * ASN.1's encodings (ITU-T X.690): a reader of the Basic Encoding Rules and of their strict
 * profile, the Distinguished Encoding Rules, for certificates (DER: RFC 5280) and private keys
 * (BER: RFC 5958 has receivers accept it). It reads one element at a time, in place: nothing
 * is copied or allocated, an element's contents point into the caller's octets, and no octet
 * past the input is read. Every input is taken as untrusted.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_ASN1_DER 0          /* rules: X.690's clauses 8, 10 and 11 (one encoding a value) */
#define HTTPASM_ASN1_BER 1          /* rules: clause 8 alone (every sender's option) */

/* A tag as httpasm_asn1 holds it: the class in bits 31-30, the constructed form in bit 29 (the
 * identifier octet's bits 8-6, shifted up by 24), the number in bits 28-0. */
#define HTTPASM_ASN1_UNIVERSAL   0x00000000u
#define HTTPASM_ASN1_APPLICATION 0x40000000u
#define HTTPASM_ASN1_CONTEXT     0x80000000u
#define HTTPASM_ASN1_PRIVATE     0xC0000000u
#define HTTPASM_ASN1_CONSTRUCTED 0x20000000u
#define HTTPASM_ASN1_CLASS       0xC0000000u
#define HTTPASM_ASN1_NUMBER      0x1FFFFFFFu

/* The universal types the reader checks (X.680's numbers; SEQUENCE and SET with their form). */
#define HTTPASM_ASN1_BOOLEAN          1u
#define HTTPASM_ASN1_INTEGER          2u
#define HTTPASM_ASN1_BIT_STRING       3u
#define HTTPASM_ASN1_OCTET_STRING     4u
#define HTTPASM_ASN1_NULL             5u
#define HTTPASM_ASN1_OID              6u
#define HTTPASM_ASN1_ENUMERATED       10u
#define HTTPASM_ASN1_UTF8_STRING      12u
#define HTTPASM_ASN1_SEQUENCE         (16u | HTTPASM_ASN1_CONSTRUCTED)
#define HTTPASM_ASN1_SET              (17u | HTTPASM_ASN1_CONSTRUCTED)
#define HTTPASM_ASN1_NUMERIC_STRING   18u
#define HTTPASM_ASN1_PRINTABLE_STRING 19u
#define HTTPASM_ASN1_T61_STRING       20u
#define HTTPASM_ASN1_VIDEOTEX_STRING  21u
#define HTTPASM_ASN1_IA5_STRING       22u
#define HTTPASM_ASN1_UTC_TIME         23u
#define HTTPASM_ASN1_GENERALIZED_TIME 24u
#define HTTPASM_ASN1_GRAPHIC_STRING   25u
#define HTTPASM_ASN1_VISIBLE_STRING   26u
#define HTTPASM_ASN1_GENERAL_STRING   27u
#define HTTPASM_ASN1_UNIVERSAL_STRING 28u
#define HTTPASM_ASN1_BMP_STRING       30u

/* httpasm_asn1.flags */
#define HTTPASM_ASN1_INDEFINITE 1u  /* BER's indefinite length: end-of-contents octets end it */

/* One element (32 octets). Valid while the octets it was read from are. */
typedef struct httpasm_asn1 {
    const uint8_t *content;         /* the contents octets */
    size_t content_length;          /* their count (an indefinite length's: before its end-of-contents) */
    size_t length;                  /* the whole encoding: identifier, length, contents, end-of-contents */
    uint32_t tag;                   /* HTTPASM_ASN1_<class> | [HTTPASM_ASN1_CONSTRUCTED] | number */
    uint32_t flags;                 /* HTTPASM_ASN1_INDEFINITE */
} httpasm_asn1;

/* Reads the first element of in[0..length) under rules (HTTPASM_ASN1_DER or _BER); the octets
 * after it are the caller's (element->length says where it ends). Checked: the identifier
 * (8.1.2: the high-tag form only for numbers above 30 and without leading zero bits; numbers up
 * to 2^28 - 1), the length (8.1.3; never 0xFF; BER's indefinite form only for a constructed
 * encoding, its end-of-contents found by reading the nested elements; DER: definite, in the
 * fewest octets), the contents within the input; and for a universal tag, its type's rules:
 * BOOLEAN, INTEGER and ENUMERATED (the fewest octets), BIT STRING (DER: unused bits zero), OCTET
 * STRING, NULL, OBJECT IDENTIFIER, SEQUENCE and SET (constructed), the strings' characters
 * (PrintableString's table, NumericString, IA5String, VisibleString, UTF-8 in the fewest octets
 * without surrogates, BMPString and UniversalString without surrogates; T61String, Videotex-,
 * Graphic- and GeneralString's ISO 2022 octets as they are), UTCTime's and GeneralizedTime's
 * forms (DER's: Z and the seconds always, a fraction without trailing zeros; BER's: X.680's,
 * with optional seconds, differentials and local time; every field in its range, leap years
 * included), and BER's constructed strings segment by segment (DER refuses them; a constructed
 * time is gathered first, 64 characters at most). Other universal types (REAL, EXTERNAL, the TIME types, ...) are refused. The
 * reader follows nesting itself only for indefinite lengths and segments, 32 levels at most;
 * a constructed element's other contents are the caller's to read, element by element. Returns
 * 0, or -1 (element's fields then unspecified). Constant time in an INTEGER's value (only its
 * identifier and length octets steer it), for the private keys it reads. */
int httpasm_asn1_read(httpasm_asn1 *element, const uint8_t *in, size_t length, int rules);

/* Applies universal type `type`'s rules (HTTPASM_ASN1_INTEGER, ...) to an element read under
 * another tag: an IMPLICIT one, such as RFC 5958's publicKey [1] (a BIT STRING). The element
 * keeps its own form (X.690 8.14.4) and its segments' universal tags. Returns 0, or -1 (also for
 * a type the reader does not check, a class bit in `type`, unknown rules, or an element whose
 * flags httpasm_asn1_read never returns: any bit but HTTPASM_ASN1_INDEFINITE). */
int httpasm_asn1_check(const httpasm_asn1 *element, uint32_t type, int rules);

/* Reads a SET OF's components (under SET's tag or an IMPLICIT one) under rules, and under DER
 * checks their order (X.690 11.6: ascending encodings, compared as octet strings with the
 * shorter padded with zero octets; equal ones may repeat). A SET's (not SET OF) tag order
 * (10.3) is not checked: no structure the library reads has one. Returns 0, or -1. */
int httpasm_asn1_check_set_of(const httpasm_asn1 *set, int rules);

/* The value of an OCTET STRING or a restricted character string (read under its own tag, or one
 * under an implicit tag), primitive or BER-constructed: its octets in order, the segments'
 * joined, copied into out[0..capacity). The element is checked as an OCTET STRING first, so a
 * constructed element of another kind is refused rather than flattened. Returns the count, or
 * -1 when it does not fit (out then holds a prefix), the check fails (an element's flags as
 * httpasm_asn1_check takes them), or the rules are unknown. Copies without looking at the
 * octets (constant time: a private key's may be secret). */
int64_t httpasm_asn1_octets(const httpasm_asn1 *element, uint8_t *out, size_t capacity, int rules);

/* A BIT STRING's bits, primitive or BER-constructed: the octets after each segment's initial
 * octet, in order, into out[0..capacity), and in *unused the unused bits of the final octet (0 to
 * 7). The element is checked as a BIT STRING first. Returns the octets, or -1 as for
 * httpasm_asn1_octets (*unused then unchanged). */
int64_t httpasm_asn1_bits(const httpasm_asn1 *element, uint8_t *out, size_t capacity,
                          uint32_t *unused, int rules);

/* ------------------------------------------------------------------------------------------
 * PEM (RFC 7468): the textual encoding of certificates and keys, "-----BEGIN <label>-----",
 * base64, "-----END <label>-----". The base64 is decoded in constant time (only the layout,
 * where whitespace stands and where the text ends, steers the decoder), for private keys' sake.
 * ------------------------------------------------------------------------------------------ */

/* One block, as httpasm_pem_read found it (32 octets). */
typedef struct httpasm_pem {
    const uint8_t *label;           /* the label ("CERTIFICATE", "PRIVATE KEY", ...), in the text */
    size_t label_length;
    size_t der_length;              /* the octets decoded into der (on -2: the room they need) */
    size_t end;                     /* the text's offset past the END boundary: where to look next */
} httpasm_pem;

/* Finds the first block of text[0..length) whose BEGIN line starts the text or a line (text
 * before it, such as explanatory lines, is skipped) and decodes its base64 into
 * der[0..capacity). The rules: exactly five hyphen-minuses on each side; a label of printable
 * characters with single hyphen-minuses or spaces inside it; RFC 7468's lax base64 text
 * (whitespace anywhere, up to two pads, any other character refused); the END line's label the
 * BEGIN line's; pads absent or right, a final quantum's pad bits zero. Returns 0 (block filled);
 * 1 when no BEGIN line is found (a file's blocks are all read: call again from block->end until
 * then); -1 for a malformed block; -2 when the octets need more than capacity (block->der_length
 * says how much, the label and end are set as on 0, der is untouched: a capacity of 0 measures a
 * block without decoding it). der is written only once the whole block was checked; a private
 * key's octets in it are the caller's to wipe. */
int httpasm_pem_read(httpasm_pem *block, const uint8_t *text, size_t length, uint8_t *der,
                     size_t capacity);

/* (HTTPS, M2 step 5) Every "CERTIFICATE" block of a PEM text decoded into der, one after
 * another - a chain as fullchain.pem holds it, the leaf first - for
 * httpasm_tls13_server_config_init (or the client's): certificates[i] (into der) and lengths[i]
 * name each certificate's DER in the text's order. Other blocks (a private key in the same
 * file, parameters, "TRUSTED CERTIFICATE") are skipped and never decoded: each block is
 * measured first, so a key's octets never land in der. *capacity: in, der's octets; out, the
 * octets the certificates take. *count: in, the entries certificates and lengths hold; out, the
 * certificates found. Returns 0 (a text without any: *count 0); -1 when any block is malformed
 * (a damaged file is refused whole); -2 when der or the arrays are too small - *capacity and
 * *count then say what is needed (measure with der NULL, *capacity 0 and *count 0, then call
 * again with that much), and nothing written is to be used. The DER is only decoded, not read
 * as certificates: httpasm_certificate_read, and the configuration's init, judge them. */
int httpasm_pem_certificates(const uint8_t *text, size_t length, uint8_t *der, size_t *capacity,
                             const uint8_t **certificates, size_t *lengths, size_t *count);

/* ------------------------------------------------------------------------------------------
 * DER's writer (ITU-T X.690; M3 step 3): what OCSP requests and certificates are made of. An
 * encoding is built back to front in the caller's buffer - an element's contents first, then
 * its length and identifier in front of them - so every length is known when it is written and
 * nothing moves: a structure's last element is written first. For SEQUENCE { a, b }:
 *     size_t mark = httpasm_der_mark(&w);   httpasm_der_...(&w, b);   httpasm_der_...(&w, a);
 *     httpasm_der_wrap(&w, HTTPASM_ASN1_SEQUENCE, mark);
 * Every write returns 0 or -1, and a failure is sticky: once a write does not fit or would
 * break DER's rules, it and every later one are refused and httpasm_der_result answers -1, so
 * a whole structure may be written and checked once. DER's rules are held, not trusted: every
 * element a wrap closes is read back by httpasm_asn1_read under DER (the fewest octets of an
 * identifier, a length, an INTEGER; BOOLEAN's 0xFF; a BIT STRING's unused bits zero; a string's
 * characters; the times' forms), and the typed writers produce those forms themselves. Nothing
 * is allocated or written outside the buffer. Not constant time: for public structures.
 * ------------------------------------------------------------------------------------------ */

/* The writer's state (32 octets): the caller's buffer, its capacity, where the encoding starts
 * (it ends at the capacity), and the sticky failure. */
typedef struct httpasm_der {
    uint8_t *buffer;
    size_t capacity;
    size_t start;                   /* the encoding is buffer[start .. capacity) */
    uint32_t failed;                /* 1 once a write did not fit or was refused */
    uint32_t reserved;
} httpasm_der;

/* An empty encoding at the end of buffer[0 .. capacity). */
void httpasm_der_init(httpasm_der *w, uint8_t *buffer, size_t capacity);

/* Where the encoding starts now: what a later httpasm_der_wrap or httpasm_der_sort takes as the
 * end of the elements written after it. */
size_t httpasm_der_mark(const httpasm_der *w);

/* The encoding: *encoding (when not NULL) = its first octet, and its length returned; or -1 once
 * any write failed. */
int64_t httpasm_der_result(const httpasm_der *w, const uint8_t **encoding);

/* The octets written since mark become one element's contents: its identifier (tag, in
 * httpasm_asn1's form: HTTPASM_ASN1_SEQUENCE, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED |
 * 0 for [0] EXPLICIT, HTTPASM_ASN1_CONTEXT | 1 for [1] IMPLICIT of a primitive type, ...) and
 * length are written in front, the fewest octets, and the element is read back under DER - a
 * universal type's rules must hold. Refused: a mark not from this encoding, a tag number past
 * 2^28 - 1, a universal type the reader does not take (0, REAL, ...), contents breaking the
 * type's rules, no room. */
int httpasm_der_wrap(httpasm_der *w, uint32_t tag, size_t mark);

/* octets[0 .. length) in front of the encoding as they are: an element encoded elsewhere (a
 * certificate's TBSCertificate, a signature's DER), or contents a wrap then closes. octets must
 * not lie in w's buffer. */
int httpasm_der_raw(httpasm_der *w, const uint8_t *octets, size_t length);

/* The typed elements (universal types), each complete. */
int httpasm_der_boolean(httpasm_der *w, int value);     /* 0xFF for nonzero, 0x00 for 0 */
int httpasm_der_null(httpasm_der *w);
/* A non-negative INTEGER from its big-endian magnitude (a serial number): leading zeros
 * dropped, one put back when the top bit is set; length 0 is 0. Looks at the octets: public
 * numbers only. */
int httpasm_der_integer(httpasm_der *w, const uint8_t *magnitude, size_t length);
int httpasm_der_int64(httpasm_der *w, int64_t value);   /* any signed value, two's complement */
int httpasm_der_octet_string(httpasm_der *w, const uint8_t *octets, size_t length);
/* A BIT STRING of bits[0 .. length), the last octet's low `unused` bits (0-7; 0 when length is
 * 0) not in it - and zero, as DER has them (refused otherwise). */
int httpasm_der_bit_string(httpasm_der *w, const uint8_t *bits, size_t length, uint32_t unused);
/* An OBJECT IDENTIFIER from its arcs ({2, 5, 4, 3} for id-at-commonName): two at least, the
 * first 0-2, the second under 40 unless the first is 2. */
int httpasm_der_oid(httpasm_der *w, const uint32_t *arcs, size_t count);
/* A restricted character string of the universal type (HTTPASM_ASN1_UTF8_STRING,
 * _PRINTABLE_STRING, _IA5_STRING, ... _BMP_STRING) holding text as that type encodes it (UTF-8;
 * UCS-2 or UCS-4 big-endian for BMPString and UniversalString): its characters are checked. */
int httpasm_der_string(httpasm_der *w, uint32_t type, const uint8_t *text, size_t length);
/* A time, seconds since 1970-01-01T00:00:00Z (POSIX: no leap seconds), years 0000-9999:
 * httpasm_der_time as RFC 5280 4.1.2.5 writes a certificate's validity (UTCTime YYMMDDHHMMSSZ
 * for 1950-2049, GeneralizedTime YYYYMMDDHHMMSSZ otherwise); httpasm_der_generalized_time
 * always GeneralizedTime (OCSP's times). */
int httpasm_der_time(httpasm_der *w, int64_t seconds);
int httpasm_der_generalized_time(httpasm_der *w, int64_t seconds);

/* Puts the whole elements written since mark in DER's SET OF order (X.690 11.6: ascending as
 * octet strings, the shorter padded with zero octets), in place - then wrap them as a SET (or
 * under an implicit tag). They must be DER elements tiling those octets exactly. Quadratic in
 * their count (a bubble sort by in-place rotation): for the handful a SET OF holds. */
int httpasm_der_sort(httpasm_der *w, size_t mark);

/* PEM's writer (RFC 7468's strict form, M3 step 3): der[0 .. der_length) as one block -
 * "-----BEGIN <label>-----", the base64 in lines of exactly 64 characters but the last,
 * "-----END <label>-----", each line ended by a line feed - into text[0 .. capacity). The label
 * is held to RFC 7468 3's ABNF (printable characters but "-", single "-" or spaces between
 * them), and the certificate labels RFC 7468 5.1 forbids generators ("X509 CERTIFICATE",
 * "X.509 CERTIFICATE": write "CERTIFICATE") are refused. Returns the octets written; -1 for a label refused; -2 when capacity is short of
 * httpasm_pem_text_length's count (nothing written). Constant time in the DER's octets (a private
 * key's): base64 by masks and register shuffles, never a table in memory. */
size_t httpasm_pem_text_length(size_t label_length, size_t der_length);
int64_t httpasm_pem_write(uint8_t *text, size_t capacity, const uint8_t *label, size_t label_length,
                          const uint8_t *der, size_t der_length);

/* ------------------------------------------------------------------------------------------
 * Private keys from their files: the key a server signs its handshakes with. PEM or DER, in
 * PKCS#8 (RFC 5958's OneAsymmetricKey, "PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY") or SEC1 (RFC
 * 5915, "EC PRIVATE KEY"); BER accepted throughout (RFC 5958: receivers MUST). Read in constant
 * time in the key's secret numbers, scalar or seed; every buffer that held them is wiped.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_KEY_RSA     1       /* rsaEncryption: PKCS#1 v1.5 and PSS signatures */
#define HTTPASM_KEY_RSA_PSS 2       /* id-RSASSA-PSS (RFC 4055): PSS signatures only */
#define HTTPASM_KEY_P256    3       /* id-ecPublicKey on prime256v1 */
#define HTTPASM_KEY_P384    4       /* ... on secp384r1 */
#define HTTPASM_KEY_P521    5       /* ... on secp521r1 */
#define HTTPASM_KEY_ED25519 6       /* id-Ed25519 (RFC 8410) */
#define HTTPASM_KEY_ED448   7       /* id-Ed448 */

/* A private key, prepared (6888 octets): its kind and size first, then the key of that kind
 * ready to sign (an httpasm_rsa_private_key, a curve's scalar with its public key, an
 * httpasm_ed25519/ed448_private_key). Its octets ARE the secret: zero it when done. */
typedef struct httpasm_private_key {
    uint32_t kind;                  /* HTTPASM_KEY_* */
    uint32_t bits;                  /* the modulus' or the curve's size in bits */
    uint32_t pss_hash;              /* HTTPASM_KEY_RSA_PSS: the hash its parameters bind (HTTPASM_HASH_*), 0: any */
    uint32_t pss_salt;              /* and the salt length they name (0 when absent) */
    uint32_t public_length;         /* public's octets: 65/97/133 (04 || x || y), 32, 57; 0 for RSA */
    uint32_t reserved[3];
    uint8_t public_key[136];        /* the public key (an RSA key's n and e are in the secret part) */
    uint64_t opaque[840];
} httpasm_private_key;

/* Loads the private key in data[0..length): DER when its first octet is 0x30, else PEM text
 * (the first "PRIVATE KEY", "RSA PRIVATE KEY" or "EC PRIVATE KEY" block; other blocks, a
 * certificate's or "EC PARAMETERS", are skipped). Accepted: OneAsymmetricKey v1 and v2 (whose
 * publicKey must be the key's own), RSA keys of two primes (rsaEncryption with NULL or absent
 * parameters; id-RSASSA-PSS with no parameters, or SHA-256/384/512 and MGF1 over the same hash),
 * P-256/384/521 keys on a named curve (their scalar padded if a writer dropped its leading
 * zeros; a public key given must be d G's, uncompressed or compressed), Ed25519 and Ed448 keys.
 * Returns the kind (HTTPASM_KEY_*) with key filled; -2 when the text's only private key is an
 * "ENCRYPTED PRIVATE KEY" (httpasm_private_key_load_encrypted decrypts it, M3 step 5); -1 otherwise (key
 * then all zeros): any other format, algorithm (X25519 and X448 keys sign nothing) or
 * inconsistency (an RSA key's numbers that do not make one, a scalar outside 1..n-1). Needs
 * about 90 KiB of stack (touched a page at a time). */
int httpasm_private_key_load(httpasm_private_key *key, const uint8_t *data, size_t length);

/* ------------------------------------------------------------------------------------------
 * Certificates (RFC 5280 4.1): their structure, in DER, and their subject's public key; what a
 * server reads of its own chain (to know its key's kind and that the key is the certificate's)
 * and a TLS client of its peer's leaf. Chain validation (names, constraints, the extensions'
 * meanings, revocation, time) is M3's: these read and check the encoding and its shape only.
 * ------------------------------------------------------------------------------------------ */

/* A certificate's parts (152 octets): pointers into the DER read, valid while it is. */
typedef struct httpasm_certificate {
    const uint8_t *tbs;                 /* tbsCertificate's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *serial;              /* serialNumber's contents (two's complement, big-endian) */
    size_t serial_length;
    const uint8_t *issuer;              /* the issuer's whole encoding (a Name) */
    size_t issuer_length;
    const uint8_t *subject;             /* the subject's */
    size_t subject_length;
    const uint8_t *spki;                /* subjectPublicKeyInfo's whole encoding (httpasm_public_key_read) */
    size_t spki_length;
    const uint8_t *extensions;          /* [3]'s Extensions SEQUENCE, whole, or NULL */
    size_t extensions_length;
    const uint8_t *signature_algorithm; /* the outer signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signatureValue's octets */
    size_t signature_length;
    int64_t not_before;                 /* validity, in seconds since 1970-01-01T00:00:00Z */
    int64_t not_after;
    uint32_t version;                   /* 1, 2 or 3 */
    uint32_t flags;                     /* HTTPASM_CERTIFICATE_* */
} httpasm_certificate;

/* httpasm_certificate.flags: an RFC 9925 unsigned certificate - id-alg-unsigned
 * (1.3.6.1.5.5.7.6.36) in both algorithm fields, parameters omitted, a signature of no octets. It
 * reads (9925 4: a receiver not verifying signatures MAY accept it: a certificate carried only
 * for its key and names); footgun: it is no signed certificate - a validator MUST NOT take it in
 * a certification path (9925 4), and its issuer is often the placeholder 9925 3.2 allows. */
#define HTTPASM_CERTIFICATE_UNSIGNED 1u

/* Reads a certificate's DER (der[0..length), one element exactly): the TBSCertificate's fields
 * in order (version present only as v2 or v3, DER's omission of v1; the inner signature the
 * outer signatureAlgorithm's octets exactly, RFC 5280 4.1.1.2; the unique identifiers v2+ and
 * the extensions v3 only, one at least, each { extnID, critical TRUE or absent, extnValue }),
 * names as RDNSequences (non-empty SETs in DER's order of { type, value }), the issuer not empty
 * (RFC 5280 4.1.2.4: MUST), the validity's two times (UTCTime as 1950-2049, GeneralizedTime
 * without fractions: RFC 5280 4.1.2.5), the signature whole octets. An RFC 9925 unsigned
 * certificate reads with HTTPASM_CERTIFICATE_UNSIGNED in flags; id-alg-unsigned with parameters,
 * or with a signature, is refused (9925 3.1's MUSTs). Returns 0, or -1. */
int httpasm_certificate_read(httpasm_certificate *c, const uint8_t *der, size_t length);

/* A public key from a SubjectPublicKeyInfo (2248 octets). */
typedef struct httpasm_public_key {
    uint32_t kind;                      /* HTTPASM_KEY_* */
    uint32_t bits;
    uint32_t pss_hash;                  /* HTTPASM_KEY_RSA_PSS: the hash its parameters bind, 0: any */
    uint32_t pss_salt;
    uint32_t point_length;              /* point's octets: 65/97/133, 32, 57; 0 for RSA */
    uint32_t reserved[3];
    uint8_t point[136];                 /* a curve's 04 || x || y, or an Edwards key */
    httpasm_rsa_public_key rsa;         /* RSA: the key prepared for verification */
} httpasm_public_key;

/* Reads a SubjectPublicKeyInfo's DER (a certificate's spki): rsaEncryption (parameters NULL)
 * and id-RSASSA-PSS (the private keys' parameter rules) with RSAPublicKey { n, e } prepared;
 * id-ecPublicKey on P-256/384/521 with an uncompressed point of the curve's length (checked on
 * the curve when it is used); Ed25519 and Ed448 keys, parameters absent. Returns the kind, or
 * -1 (key then all zeros). */
int httpasm_public_key_read(httpasm_public_key *key, const uint8_t *spki, size_t length);

/* Whether pub (a certificate's key) is key's public half: an RSA modulus and exponent (either
 * RSA kind with either), a curve and its point, an Edwards key. Returns 0 for one key pair,
 * else -1. */
int httpasm_private_key_matches(const httpasm_private_key *key, const httpasm_public_key *pub);

/* Finds the extension whose extnID is oid - the OBJECT IDENTIFIER's contents octets as DER writes
 * them (keyUsage, 2.5.29.15: 55 1D 0F), without tag and length - among a certificate's extensions
 * (httpasm_certificate_read's). Returns 0 when there is none; 1 when there is one, not critical;
 * 2 when there is one, critical; -1 when there are two or more (RFC 5280 4.2's MUST NOT), *value
 * naming the first. When found, *value and *value_length (either may be NULL) are the extnValue
 * OCTET STRING's contents: the extension's own DER, for the caller to read. (4f3: a delegated
 * credential's leaf needs DelegationUsage and keyUsage's digitalSignature; M3 reads the rest.) */
int httpasm_certificate_extension(const httpasm_certificate *certificate, const uint8_t *oid,
                                  size_t oid_length, const uint8_t **value, size_t *value_length);

/* ------------------------------------------------------------------------------------------
 * Names (RFC 5280 4.1.2.4, 4.1.2.6 and 7.1; M3 step 4a): X.500 distinguished names compared as
 * certification paths chain by them - a certificate's issuer to its CA's subject, a CRL's issuer
 * to its certificates' - and their canonical form, for indexing a trust store. RFC 5280 7.1 has
 * DirectoryString values compared by RFC 4518's LDAP StringPrep (caseIgnoreMatch over Unicode
 * 3.2: case folded, NFKC, unassigned and other prohibited code points refused, insignificant
 * spaces ignored) and domainComponent by 7.2's case-insensitive exact match (7.3). Names are
 * public: none of this is constant time.
 * ------------------------------------------------------------------------------------------ */

/* The octets a value's preparation may take in httpasm_name_equal and httpasm_name_canonical: a
 * value whose prepared form is longer (or that does not prepare) compares octet for octet, its
 * encoding as it is - in both functions alike, so they always agree. */
#define HTTPASM_NAME_VALUE_MAX 4096

/* RFC 4518 2's six steps for one attribute value (caseIgnoreMatch; the value "stored", as RFC
 * 5280 7.1 has it): value[0..length) is the contents of a string of universal type `type` -
 * HTTPASM_ASN1_UTF8_STRING, _PRINTABLE_STRING, _IA5_STRING (ASCII), _BMP_STRING (UCS-2),
 * _UNIVERSAL_STRING (UCS-4) or _T61_STRING (ISO 8859-1: RFC 4518 2.1 leaves TeletexString's
 * mapping a local matter, and OpenSSL reads it so) - transcoded, mapped (2.2, with RFC 3454 B.2's
 * case folding), normalized (NFKC), checked (2.4: RFC 3454 A.1, C.3, C.4, C.5, C.8 and U+FFFD
 * refused), then 2.6.1's insignificant spaces: one SPACE first and one last, each inner run of
 * spaces two SPACEs, exactly two SPACEs for a value with nothing else (a "space" being U+0020
 * followed by no combining mark). The result, as UTF-8 in out[0..capacity), is what matching
 * compares: two values match exactly when their results are the same octets. Returns its
 * length; -1 when the type is none of these, the octets are no value of it (malformed UTF-8, a
 * unit cut short, a PrintableString character outside X.680's set, a code point past U+10FFFF)
 * or a prohibited code point remains after normalization (RFC 4518's Undefined: the value
 * matches nothing); -2 when out is too small, or when a base character is followed by more than
 * 255 combining marks (normalization's working segment). After -1 or -2, out holds a prefix of
 * no meaning. The output can be longer than the input (U+FDFA becomes 18 code points; a value of
 * n octets takes at most 18 n + 2 here). Footgun: the steps are not idempotent - a result whose
 * first SPACE is followed by a combining mark (the value U+0301 "u" gives " " U+0301 "u ")
 * prepares again to one SPACE more; its body (the result less its first and last SPACE)
 * prepares to the result itself, which is how httpasm_name_canonical stores values. */
int64_t httpasm_x500_prepare(uint8_t *out, size_t capacity, uint32_t type, const uint8_t *value,
                             size_t length);

/* RFC 5280 7.1's comparison of two Names (each an RDNSequence's DER, a[0..a_length) and
 * b[0..b_length), as httpasm_certificate_read checks them: non-empty SETs in DER's order of
 * { OBJECT IDENTIFIER, value }). They match when they hold the same count of RDNs, in order, each
 * pair the same count of attributes matched as sets - an attribute matching when its type is the
 * same OID and its value the same octets, or both values of the six types above prepare (within
 * HTTPASM_NAME_VALUE_MAX) to the same string - the two in different string types too: a
 * PrintableString "Example" matches a UTF8String "EXAMPLE " - or, for domainComponent
 * (0.9.2342.19200300.100.1.25) with both IA5Strings, the two are equal ignoring ASCII case. Other
 * values (a domainComponent in another encoding, values of other types, an RDN of more than 64
 * attributes) match only their own octets. Returns 1 when they
 * match, 0 when they do not, -1 when either is not a Name. Identical octets match at once (the
 * common case). Needs about 11 KiB of stack (touched a page at a time). */
int httpasm_name_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length);

/* A Name's canonical form, a DER Name in out[0..capacity): each value of the six types replaced by
 * a UTF8String of its preparation (when it prepares within HTTPASM_NAME_VALUE_MAX) less that
 * preparation's first and last SPACE, each domainComponent IA5String in lower case, every other
 * value as it is, each RDN's attributes in DER's SET OF order. Two names match by
 * httpasm_name_equal exactly when their canonical forms are the same octets, so a trust store can
 * index subjects by them (or by their hash); and the form matches the original name, since each
 * stored value prepares again to its original's preparation (the preparation itself is not
 * idempotent: a value starting with a combining mark gains a SPACE each time). Returns the
 * octets written; -1 when name[0..length) is not a Name; -2 when out is too small (nothing of
 * use in it then) or the name has more than 64 RDNs or an RDN more than 64 attributes. Needs about
 * 7 KiB of stack (touched a page at a time). */
int64_t httpasm_name_canonical(uint8_t *out, size_t capacity, const uint8_t *name, size_t length);

/* (M3 step 10a) Two URIs compared as RFC 5280 7.4 has a certificate's URIs compared - what
 * revocation meets a CRL's issuing distribution point by. 7.4 prepares URIs with RFC 3987's
 * syntax-based and scheme-based normalizations, and each part is compared so prepared (nothing
 * copied): the scheme without regard to ASCII case; the authority in both or in neither - its
 * userinfo exactly, its host without regard to ASCII case, its port for http, https, ftp and
 * ldap a number whose default (80, 443, 21, 389) an empty or absent port means, for other
 * schemes its octets; the path - an empty one "/" for those four schemes with an authority - from
 * "/" with its dot segments removed (RFC 3986 5.2.4), else whole; the query and the fragment in
 * both or in neither, exactly. Everything compared percent-normalized: "%XX" of an unreserved
 * character is that character ("%7E" is "~", "%2E%2E" a ".." segment), any other "%XX" its
 * octet whatever its hex digits' case ("%2f" is "%2F", never a '/'). A URI without an RFC 3986
 * scheme (no ':', or characters before it a scheme cannot hold) is compared octet for octet. IDNs
 * are compared as they are: a certificate's URI is an IA5String (ASCII), its IDN labels A-labels
 * already. Returns 1 when the two are the same URI, 0 when not. A pointer may be NULL with a
 * length of 0 (an empty URI, equal to an empty one alone). Nothing past either URI is read; URIs
 * are public, so none of it is constant time. */
int httpasm_uri_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length);

/* ------------------------------------------------------------------------------------------
 * Certificate extensions (RFC 5280 4.2; M3 step 4b): every extension the profile defines read
 * and checked for its syntax, and the readers of the structures inside them, which path
 * validation (step 6) and revocation (step 7) walk. The library reads and checks; what a
 * certificate may be used for (key usage, constraints, policies) is validation's question.
 * Everything is read in place (pointers into the certificate's DER) and nothing past an input is
 * read; certificates are public, so none of it is constant time.
 * ------------------------------------------------------------------------------------------ */

/* The extensions the library knows, as bits of httpasm_x509_extensions.present and .critical. */
#define HTTPASM_EXT_AUTHORITY_KEY_ID            (1u << 0)   /* 2.5.29.35 (4.2.1.1) */
#define HTTPASM_EXT_SUBJECT_KEY_ID              (1u << 1)   /* 2.5.29.14 (4.2.1.2) */
#define HTTPASM_EXT_KEY_USAGE                   (1u << 2)   /* 2.5.29.15 (4.2.1.3) */
#define HTTPASM_EXT_CERTIFICATE_POLICIES        (1u << 3)   /* 2.5.29.32 (4.2.1.4) */
#define HTTPASM_EXT_POLICY_MAPPINGS             (1u << 4)   /* 2.5.29.33 (4.2.1.5) */
#define HTTPASM_EXT_SUBJECT_ALT_NAME            (1u << 5)   /* 2.5.29.17 (4.2.1.6) */
#define HTTPASM_EXT_ISSUER_ALT_NAME             (1u << 6)   /* 2.5.29.18 (4.2.1.7) */
#define HTTPASM_EXT_SUBJECT_DIRECTORY_ATTRIBUTES (1u << 7)  /* 2.5.29.9 (4.2.1.8) */
#define HTTPASM_EXT_BASIC_CONSTRAINTS           (1u << 8)   /* 2.5.29.19 (4.2.1.9) */
#define HTTPASM_EXT_NAME_CONSTRAINTS            (1u << 9)   /* 2.5.29.30 (4.2.1.10) */
#define HTTPASM_EXT_POLICY_CONSTRAINTS          (1u << 10)  /* 2.5.29.36 (4.2.1.11) */
#define HTTPASM_EXT_EXT_KEY_USAGE               (1u << 11)  /* 2.5.29.37 (4.2.1.12) */
#define HTTPASM_EXT_CRL_DISTRIBUTION_POINTS     (1u << 12)  /* 2.5.29.31 (4.2.1.13) */
#define HTTPASM_EXT_INHIBIT_ANY_POLICY          (1u << 13)  /* 2.5.29.54 (4.2.1.14) */
#define HTTPASM_EXT_FRESHEST_CRL                (1u << 14)  /* 2.5.29.46 (4.2.1.15) */
#define HTTPASM_EXT_AUTHORITY_INFO_ACCESS       (1u << 15)  /* 1.3.6.1.5.5.7.1.1 (4.2.2.1) */
#define HTTPASM_EXT_SUBJECT_INFO_ACCESS         (1u << 16)  /* 1.3.6.1.5.5.7.1.11 (4.2.2.2) */
#define HTTPASM_EXT_SCT_LIST                    (1u << 17)  /* 1.3.6.1.4.1.11129.2.4.2 (RFC 6962 3.3) */
#define HTTPASM_EXT_NO_REV_AVAIL                (1u << 18)  /* 2.5.29.56 (RFC 9608) */
#define HTTPASM_EXT_DELEGATION_USAGE            (1u << 19)  /* 1.3.6.1.4.1.44363.44 (RFC 9345) */
#define HTTPASM_EXT_OCSP_NO_CHECK               (1u << 20)  /* 1.3.6.1.5.5.7.48.1.5 (RFC 6960 4.2.2.2.1) */

/* The bounds httpasm_certificate_extensions keeps on untrusted input: a certificate carrying more
 * extensions the library does not know, or a certificatePolicies of more policies, is refused.
 * Twins (an extension or a policy twice) are found by holding each identifier seen, so the work
 * stays linear in the certificate's size - without a bound, a 16 MiB certificate of tiny
 * extensions would take hours of pairwise search. Far past any CA's practice. */
#define HTTPASM_EXT_UNKNOWN_MAX 64
#define HTTPASM_POLICIES_MAX 64

/* extKeyUsage's purposes the library knows (httpasm_x509_extensions.ext_key_usage). */
#define HTTPASM_EKU_ANY                         (1u << 0)   /* anyExtendedKeyUsage, 2.5.29.37.0 */
#define HTTPASM_EKU_SERVER_AUTH                 (1u << 1)   /* id-kp-serverAuth (TLS servers) */
#define HTTPASM_EKU_CLIENT_AUTH                 (1u << 2)   /* id-kp-clientAuth */
#define HTTPASM_EKU_CODE_SIGNING                (1u << 3)   /* id-kp-codeSigning */
#define HTTPASM_EKU_EMAIL_PROTECTION            (1u << 4)   /* id-kp-emailProtection */
#define HTTPASM_EKU_TIME_STAMPING               (1u << 5)   /* id-kp-timeStamping */
#define HTTPASM_EKU_OCSP_SIGNING                (1u << 6)   /* id-kp-OCSPSigning (RFC 6960 4.2.2.2) */
#define HTTPASM_EKU_OTHER                       (1u << 31)  /* some purpose the library does not know */

/* What httpasm_certificate_extensions read (320 octets). Pointers are into the certificate's DER
 * and valid while it is; a structure the certificate does not carry is NULL with length 0. */
typedef struct httpasm_x509_extensions {
    uint32_t present;                   /* HTTPASM_EXT_*: the extensions the certificate carries */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* extensions of other identifiers, counted */
    uint32_t unknown_critical;          /* of them, those marked critical: RFC 5280 4.2 has a
                                           certificate-using system REJECT the certificate for one
                                           (validation does; a caller reading alone decides) */
    uint32_t ca;                        /* basicConstraints' cA: 1, or 0 (also without the extension) */
    int32_t path_length;                /* its pathLenConstraint (2^31 - 1 for any larger), -1 absent */
    uint32_t key_usage;                 /* keyUsage's bits: bit n of the BIT STRING as 1 << n
                                           (digitalSignature 1 << 0 ... decipherOnly 1 << 8); 0 absent */
    uint32_t ext_key_usage;             /* extKeyUsage's purposes: HTTPASM_EKU_*; 0 absent */
    int32_t require_explicit_policy;    /* policyConstraints' SkipCerts, -1 absent */
    int32_t inhibit_policy_mapping;     /* -1 absent */
    int32_t inhibit_any_policy;         /* inhibitAnyPolicy's SkipCerts, -1 absent */
    uint32_t reserved;
    const uint8_t *subject_key_id;      /* subjectKeyIdentifier's octets */
    size_t subject_key_id_length;
    const uint8_t *authority_key_id;    /* authorityKeyIdentifier's keyIdentifier octets */
    size_t authority_key_id_length;
    const uint8_t *authority_cert_issuer;   /* its authorityCertIssuer: GeneralNames' contents */
    size_t authority_cert_issuer_length;
    const uint8_t *authority_cert_serial;   /* its authorityCertSerialNumber's contents */
    size_t authority_cert_serial_length;
    const uint8_t *subject_alt_names;   /* GeneralNames' contents: httpasm_general_name_read each */
    size_t subject_alt_names_length;
    const uint8_t *issuer_alt_names;
    size_t issuer_alt_names_length;
    const uint8_t *permitted_subtrees;  /* nameConstraints: GeneralSubtrees' contents
                                           (httpasm_general_subtree_read each) */
    size_t permitted_subtrees_length;
    const uint8_t *excluded_subtrees;
    size_t excluded_subtrees_length;
    const uint8_t *policies;            /* certificatePolicies' contents (httpasm_policy_read each) */
    size_t policies_length;
    const uint8_t *policy_mappings;     /* policyMappings' contents (httpasm_policy_mapping_read each) */
    size_t policy_mappings_length;
    const uint8_t *ext_key_usages;      /* extKeyUsage's contents: KeyPurposeId OIDs, every one */
    size_t ext_key_usages_length;
    const uint8_t *crl_distribution_points;  /* contents (httpasm_distribution_point_read each) */
    size_t crl_distribution_points_length;
    const uint8_t *freshest_crl;        /* the delta CRLs' distribution points, the same */
    size_t freshest_crl_length;
    const uint8_t *authority_info_access;    /* contents (httpasm_access_description_read each) */
    size_t authority_info_access_length;
    const uint8_t *subject_info_access;
    size_t subject_info_access_length;
    const uint8_t *sct_list;            /* the SignedCertificateTimestampList's TLS encoding, whole
                                           (its 2-octet length first: RFC 6962 3.3) */
    size_t sct_list_length;
    const uint8_t *subject_directory_attributes;  /* its Attributes' contents */
    size_t subject_directory_attributes_length;
} httpasm_x509_extensions;

/* Reads every extension of c (httpasm_certificate_read's) into x, which it writes whole first.
 * Returns 0, or -1 when an extension breaks the profile's rules for its content: a value that
 * is not its syntax; an empty SEQUENCE OF sized 1..MAX; one extension twice (4.2); keyUsage
 * without a named bit (4.2.1.3); a negative pathLenConstraint or SkipCerts; name constraints with
 * neither subtree, or with minimum or maximum (4.2.1.10: the profile leaves them out, and a
 * validator that does not process them must reject); policy constraints empty (4.2.1.11); one
 * policy twice or anyPolicy with a qualifier 4.2.1.4 does not name; a critical certificatePolicies
 * with a qualifier the library cannot interpret (4.2.1.4); a mapping from or to anyPolicy
 * (4.2.1.5); a distribution point of reasons alone, or named relative to a cRLIssuer that holds
 * no distinguished name or more than one (4.2.1.13); RFC 9608's noRevAvail beside cA, CRL
 * distribution points, the freshest CRL or an OCSP responder (9608 3: the relying party MUST
 * consider the certificate invalid); and past HTTPASM_EXT_UNKNOWN_MAX or HTTPASM_POLICIES_MAX.
 * Which extensions a CA must mark critical, or include, is recorded, not enforced. Footgun:
 * unknown_critical is only counted - a caller that trusts a certificate without step 6's
 * validation must reject one with unknown_critical != 0 itself (RFC 5280 4.2). A named bit list
 * (keyUsage, ReasonFlags) whose encoding keeps trailing zero bits, which X.690 11.2.2 has DER
 * remove, is taken: CAs long wrote them, and trust stores carry such roots. c is taken as
 * untrusted too: a hand-made struct's extensions field must name one well-formed Extensions
 * SEQUENCE exactly. */
int httpasm_certificate_extensions(httpasm_x509_extensions *x, const httpasm_certificate *c);

/* GeneralName's alternatives (RFC 5280 4.2.1.6): its context tag numbers. */
#define HTTPASM_GN_OTHER            0u  /* otherName: value its [0]'s contents (one element), other_type its id */
#define HTTPASM_GN_RFC822           1u  /* rfc822Name: an IA5String mailbox (value: its characters) */
#define HTTPASM_GN_DNS              2u  /* dNSName: an IA5String */
#define HTTPASM_GN_X400             3u  /* x400Address: value its contents (an ORAddress's shape) */
#define HTTPASM_GN_DIRECTORY        4u  /* directoryName: value a Name's DER (httpasm_name_equal) */
#define HTTPASM_GN_EDI_PARTY        5u  /* ediPartyName: value its contents */
#define HTTPASM_GN_URI              6u  /* uniformResourceIdentifier: an IA5String */
#define HTTPASM_GN_IP               7u  /* iPAddress: 4 or 16 octets (8 or 32 in a subtree: + mask) */
#define HTTPASM_GN_REGISTERED_ID    8u  /* registeredID: an OBJECT IDENTIFIER's contents */

#define HTTPASM_GENERAL_NAME_SUBTREE 1u /* httpasm_general_name_read: a name constraint's base */

/* One GeneralName (40 octets): pointers into the DER read. */
typedef struct httpasm_general_name {
    uint32_t kind;                      /* HTTPASM_GN_* */
    uint32_t reserved;
    const uint8_t *value;               /* see each alternative above */
    size_t value_length;
    const uint8_t *other_type;          /* otherName's type-id contents (RFC 9598's SmtpUTF8Mailbox:
                                           1.3.6.1.5.5.7.8.9, a UTF8String); NULL otherwise */
    size_t other_type_length;
} httpasm_general_name;

/* Reads the GeneralName at in[0..length) (one element; what follows is the caller's): rfc822Name,
 * dNSName and uniformResourceIdentifier IA5Strings, not empty and a dNSName not " " (4.2.1.6);
 * iPAddress of 4 or 16 octets; directoryName a Name as httpasm_certificate_read checks one;
 * registeredID an OBJECT IDENTIFIER; otherName { type-id, [0] EXPLICIT one value }, RFC 9598's
 * SmtpUTF8Mailbox's a UTF8String of a character at least; ediPartyName { [0] DirectoryString
 * OPTIONAL, [1] DirectoryString }, neither empty; x400Address an ORAddress's shape (a SEQUENCE,
 * an optional SEQUENCE, an optional SET). With HTTPASM_GENERAL_NAME_SUBTREE in flags it reads a
 * name constraint's base: iPAddress of 8 or 32 octets (an address and its mask: 4.2.1.10), and
 * the IA5 forms may be empty - 4.2.1.10's "zero or more labels" added to nothing, a base that
 * admits every name of its form, as OpenSSL and Go read it. Any other flag bit is refused.
 * Whether a name's text follows its own syntax (a DNS name's preferred syntax, a mailbox, an
 * absolute URI) is the matching's question: such a name matches nothing there. Returns the
 * element's length (the next name's offset), or -1 (name then all zeros but its kind's attempt). */
int64_t httpasm_general_name_read(httpasm_general_name *name, const uint8_t *in, size_t length,
                                  uint32_t flags);

/* A GeneralSubtree (4.2.1.10): its base, read as httpasm_general_name_read does with
 * HTTPASM_GENERAL_NAME_SUBTREE; minimum and maximum (absent from the profile) are refused.
 * Returns the element's length, or -1. */
int64_t httpasm_general_subtree_read(httpasm_general_name *base, const uint8_t *in, size_t length);

/* A PolicyInformation (4.2.1.4, 40 octets). */
typedef struct httpasm_policy_information {
    const uint8_t *id;                  /* policyIdentifier's contents */
    size_t id_length;
    const uint8_t *qualifiers;          /* policyQualifiers' contents, or NULL */
    size_t qualifiers_length;
    uint32_t unknown_qualifiers;        /* qualifiers other than id-qt-cps and id-qt-unotice */
    uint32_t any_policy;                /* 1 when the identifier is anyPolicy (2.5.29.32.0) */
} httpasm_policy_information;

/* Reads the PolicyInformation at in[0..length): its identifier, and its qualifiers checked -
 * id-qt-cps's an IA5String, id-qt-unotice's a UserNotice (noticeRef { organization, noticeNumbers
 * INTEGERs } OPTIONAL, explicitText OPTIONAL, each DisplayText: IA5String, VisibleString,
 * BMPString or UTF8String of a character at least; more than 200 taken, as 4.2.1.4 asks), others
 * counted. anyPolicy with an unknown qualifier is refused (4.2.1.4). Returns the element's
 * length, or -1. */
int64_t httpasm_policy_read(httpasm_policy_information *policy, const uint8_t *in, size_t length);

/* A PolicyMapping (4.2.1.5, 32 octets): the two identifiers' contents. */
typedef struct httpasm_policy_mapping {
    const uint8_t *issuer_domain;
    size_t issuer_domain_length;
    const uint8_t *subject_domain;
    size_t subject_domain_length;
} httpasm_policy_mapping;

/* Reads the PolicyMapping at in[0..length); a mapping from or to anyPolicy is refused (4.2.1.5;
 * RFC 5280 6.1.4 (a) fails such a path). Returns the element's length, or -1. */
int64_t httpasm_policy_mapping_read(httpasm_policy_mapping *mapping, const uint8_t *in, size_t length);

#define HTTPASM_DP_NONE         0u      /* no distributionPoint: the cRLIssuer names the CRL */
#define HTTPASM_DP_FULL_NAME    1u      /* fullName: GeneralNames */
#define HTTPASM_DP_RELATIVE     2u      /* nameRelativeToCRLIssuer: an RDN, under the CRL issuer's name */

/* A DistributionPoint (4.2.1.13, 48 octets). */
typedef struct httpasm_distribution_point {
    uint32_t name_kind;                 /* HTTPASM_DP_* */
    uint32_t reasons;                   /* ReasonFlags: bit n as 1 << n (keyCompromise 1 << 1 ...
                                           aACompromise 1 << 8); 0x1FF when absent: every reason */
    uint32_t reasons_present;           /* 1 when the field is there */
    uint32_t crl_issuer_names;          /* cRLIssuer's directoryNames */
    const uint8_t *name;                /* fullName's GeneralNames contents, or the RDN's contents */
    size_t name_length;
    const uint8_t *crl_issuer;          /* cRLIssuer's GeneralNames contents, or NULL */
    size_t crl_issuer_length;
} httpasm_distribution_point;

/* Reads the DistributionPoint at in[0..length): distributionPoint (fullName or
 * nameRelativeToCRLIssuer), reasons, cRLIssuer, in order - either distributionPoint or cRLIssuer
 * present; nameRelativeToCRLIssuer without a cRLIssuer (the fragment then extends the certificate
 * issuer's name) or with one of exactly one directoryName (4.2.1.13). Returns the element's
 * length, or -1. */
int64_t httpasm_distribution_point_read(httpasm_distribution_point *point, const uint8_t *in,
                                        size_t length);

/* An AccessDescription (4.2.2.1, 56 octets). */
typedef struct httpasm_access_description {
    const uint8_t *method;              /* accessMethod's contents (id-ad-ocsp, id-ad-caIssuers, ...) */
    size_t method_length;
    httpasm_general_name location;      /* accessLocation */
} httpasm_access_description;

/* Reads the AccessDescription at in[0..length). Returns the element's length, or -1. */
int64_t httpasm_access_description_read(httpasm_access_description *description, const uint8_t *in,
                                        size_t length);

/* ------------------------------------------------------------------------------------------
 * Certificate revocation lists (RFC 5280 5; M3 step 4c): a CRL read and checked whole, its
 * entries walked by a cursor, its extensions read. Revocation (step 7) builds on these: which
 * CRL covers a certificate, whether it is fresh, whether the certificate is listed. CRLs are
 * public: none of this is constant time.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_CRL_NEXT_UPDATE 1u      /* httpasm_crl.flags: nextUpdate present */

/* A CRL as httpasm_crl_read found it (144 octets): pointers into the DER read, valid while it is. */
typedef struct httpasm_crl {
    const uint8_t *tbs;                 /* tbsCertList's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *issuer;              /* the issuer's whole encoding (a Name, not empty) */
    size_t issuer_length;
    const uint8_t *revoked;             /* revokedCertificates' contents (httpasm_crl_next walks
                                           them), or NULL: nothing revoked */
    size_t revoked_length;
    const uint8_t *extensions;          /* [0]'s Extensions SEQUENCE, whole, or NULL */
    size_t extensions_length;
    const uint8_t *signature_algorithm; /* the outer signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signatureValue's octets */
    size_t signature_length;
    int64_t this_update;                /* seconds since 1970-01-01T00:00:00Z */
    int64_t next_update;                /* 0 when absent (flags has no HTTPASM_CRL_NEXT_UPDATE) */
    uint64_t entries;                   /* revoked certificates listed */
    uint32_t version;                   /* 1 or 2 */
    uint32_t flags;                     /* HTTPASM_CRL_* */
    uint32_t entry_issuers;             /* entries carrying a certificateIssuer (an indirect CRL's) */
    uint32_t entry_unknown;             /* entry extensions of other identifiers, in all entries */
    uint32_t entry_unknown_critical;    /* of them, critical: RFC 5280 5.3 - the application MUST
                                           NOT use the CRL for any certificate's status */
    uint32_t reserved;
} httpasm_crl;

/* Reads a CRL's DER (der[0..length), one element exactly) and checks it whole in one pass, so a
 * CRL that reads is well-formed throughout (a lookup that stops at its match must not answer from
 * a list whose later entries are malformed): CertificateList { tbsCertList, signatureAlgorithm,
 * signatureValue whole octets }; TBSCertList in order - version present only as v2, signature the
 * outer algorithm octet for octet (5.1.1.2), the issuer a non-empty Name (5.1.2.3), thisUpdate,
 * nextUpdate OPTIONAL (Times by a certificate's rules: 5.1.2.4), revokedCertificates absent rather
 * than empty (5.1.2.6), crlExtensions [0] OPTIONAL of one extension at least, each { extnID,
 * critical TRUE or absent, extnValue }; extensions of a v2 CRL only (5.1). Each entry:
 * { userCertificate INTEGER (any sign), revocationDate, crlEntryExtensions OPTIONAL }, its known
 * extensions read (reasonCode a CRLReason of 0 to 10 but 7, invalidityDate a GeneralizedTime,
 * certificateIssuer GeneralNames; each once), others counted (at most HTTPASM_CRL_ENTRY_UNKNOWN_MAX
 * an entry). crl is written whole first. Returns 0, or -1. */
int httpasm_crl_read(httpasm_crl *crl, const uint8_t *der, size_t length);

/* The entry extensions the library knows (httpasm_crl_entry.present and .critical). */
#define HTTPASM_CRL_ENTRY_REASON             1u  /* reasonCode, 2.5.29.21 (5.3.1) */
#define HTTPASM_CRL_ENTRY_INVALIDITY_DATE    2u  /* invalidityDate, 2.5.29.24 (5.3.2) */
#define HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER 4u  /* certificateIssuer, 2.5.29.29 (5.3.3) */

/* One entry's extensions of other identifiers at most: a resource limit (twins are found by
 * holding each identifier). */
#define HTTPASM_CRL_ENTRY_UNKNOWN_MAX 16

/* One revoked certificate (72 octets). */
typedef struct httpasm_crl_entry {
    const uint8_t *serial;              /* userCertificate's contents (two's complement, big-endian) */
    size_t serial_length;
    const uint8_t *certificate_issuer;  /* its certificate issuer: GeneralNames' contents - this
                                           entry's certificateIssuer, else the last one an earlier
                                           entry named, else NULL: the CRL's issuer (5.3.3) */
    size_t certificate_issuer_length;
    int64_t revocation_date;
    int64_t invalidity_date;            /* 0 when absent (present has no _INVALIDITY_DATE) */
    uint32_t reason;                    /* CRLReason (keyCompromise 1 ... aACompromise 10); 0 when
                                           absent, as unspecified */
    uint32_t present;                   /* HTTPASM_CRL_ENTRY_*: the entry's own extensions */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* its extensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical */
    uint32_t reserved;
} httpasm_crl_entry;

/* A walk over a CRL's entries (32 octets): it carries the certificate issuer an indirect CRL's
 * entries inherit from the ones before them. */
typedef struct httpasm_crl_cursor {
    const uint8_t *next;
    const uint8_t *end;
    const uint8_t *issuer;
    size_t issuer_length;
} httpasm_crl_cursor;

/* A cursor at crl's first entry (none when nothing is revoked). */
void httpasm_crl_cursor_init(httpasm_crl_cursor *cursor, const httpasm_crl *crl);

/* The cursor's next entry into entry, the cursor past it. Returns 1 for an entry, 0 at the end
 * (entry untouched), -1 when the octets are no entry - which a cursor of a CRL httpasm_crl_read
 * read never meets. Footgun: entries are walked in the CRL's order, not by serial - finding a
 * certificate is a walk (step 7 indexes large CRLs). */
int httpasm_crl_next(httpasm_crl_cursor *cursor, httpasm_crl_entry *entry);

/* The CRL extensions the library knows, as bits of httpasm_x509_crl_extensions.present, .critical. */
#define HTTPASM_CRL_EXT_AUTHORITY_KEY_ID           (1u << 0)  /* 2.5.29.35 (5.2.1) */
#define HTTPASM_CRL_EXT_ISSUER_ALT_NAME            (1u << 1)  /* 2.5.29.18 (5.2.2) */
#define HTTPASM_CRL_EXT_CRL_NUMBER                 (1u << 2)  /* 2.5.29.20 (5.2.3) */
#define HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR        (1u << 3)  /* 2.5.29.27 (5.2.4): a delta CRL */
#define HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT (1u << 4)  /* 2.5.29.28 (5.2.5): its scope */
#define HTTPASM_CRL_EXT_FRESHEST_CRL               (1u << 5)  /* 2.5.29.46 (5.2.6) */
#define HTTPASM_CRL_EXT_AUTHORITY_INFO_ACCESS      (1u << 6)  /* 1.3.6.1.5.5.7.1.1 (5.2.7) */

/* The issuing distribution point's BOOLEANs (httpasm_x509_crl_extensions.idp_flags). */
#define HTTPASM_IDP_USER_CERTS      1u  /* onlyContainsUserCerts */
#define HTTPASM_IDP_CA_CERTS        2u  /* onlyContainsCACerts */
#define HTTPASM_IDP_INDIRECT        4u  /* indirectCRL: entries may name other certificate issuers */
#define HTTPASM_IDP_ATTRIBUTE_CERTS 8u  /* onlyContainsAttributeCerts */

/* What httpasm_crl_extensions read (176 octets). Pointers into the CRL's DER; absent: NULL, 0. */
typedef struct httpasm_x509_crl_extensions {
    uint32_t present;                   /* HTTPASM_CRL_EXT_* */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* extensions of other identifiers, counted */
    uint32_t unknown_critical;          /* of them, critical: RFC 5280 5.2 - the application MUST
                                           NOT use the CRL for any certificate's status */
    uint32_t idp_flags;                 /* HTTPASM_IDP_* */
    uint32_t idp_reasons;               /* onlySomeReasons' bits (bit n as 1 << n); 0x1FF without
                                           it: every reason */
    uint32_t idp_name_kind;             /* HTTPASM_DP_*: the issuing distribution point's name */
    uint32_t reserved;
    const uint8_t *authority_key_id;    /* authorityKeyIdentifier's keyIdentifier octets */
    size_t authority_key_id_length;
    const uint8_t *authority_cert_issuer;   /* its authorityCertIssuer: GeneralNames' contents */
    size_t authority_cert_issuer_length;
    const uint8_t *authority_cert_serial;   /* its authorityCertSerialNumber's contents */
    size_t authority_cert_serial_length;
    const uint8_t *issuer_alt_names;    /* GeneralNames' contents */
    size_t issuer_alt_names_length;
    const uint8_t *crl_number;          /* cRLNumber's contents (non-negative, big-endian) */
    size_t crl_number_length;
    const uint8_t *base_crl_number;     /* deltaCRLIndicator's BaseCRLNumber: this is a delta CRL */
    size_t base_crl_number_length;
    const uint8_t *idp_name;            /* the issuing distribution point's name's contents
                                           (fullName's GeneralNames, or the RDN) */
    size_t idp_name_length;
    const uint8_t *freshest_crl;        /* freshestCRL's distribution points' contents */
    size_t freshest_crl_length;
    const uint8_t *authority_info_access;   /* contents: id-ad-caIssuers descriptions alone */
    size_t authority_info_access_length;
} httpasm_x509_crl_extensions;

/* Reads every extension of crl (httpasm_crl_read's) into x, which it writes whole first. Returns
 * 0, or -1 when an extension breaks RFC 5280 5.2's rules for its content: a value that is not its
 * syntax; an extension twice; a negative CRL number or base; an issuing distribution point empty,
 * of FALSE written out (DER leaves the DEFAULT out), out of order or with two of its
 * onlyContains... scopes; a freshestCRL with reasons or a cRLIssuer, or in a delta CRL (5.2.6); an
 * authorityInfoAccess with a method other than id-ad-caIssuers (5.2.7); entries naming their
 * certificate issuer in a CRL that is not indirect (5.2.5, 5.3.3); more than
 * HTTPASM_EXT_UNKNOWN_MAX extensions of other identifiers. Footgun: unknown_critical (and the
 * CRL's entry_unknown_critical) are only counted - a caller using the CRL without step 7 must
 * refuse it when either is not 0. crl is taken as untrusted too. */
int httpasm_crl_extensions(httpasm_x509_crl_extensions *x, const httpasm_crl *crl);

/* ------------------------------------------------------------------------------------------
 * OCSP (RFC 6960, with RFC 9654's nonce and RFC 9919's profile; M3 step 7b): a response read and
 * checked whole, its single responses walked by a cursor, and a request written. Path validation
 * judges certificates by the responses a caller holds (httpasm_revocation's ocsp: a TLS server's
 * stapled one, 7c; fetched ones, 7d): a single response whose CertID is the certificate's, in a
 * response its issuer signed or a responder its issuer authorized (6960 4.2.2.2), current (9919
 * 5: nextUpdate present, thisUpdate <= time <= nextUpdate). The messages are public: none of this
 * is constant time.
 * ------------------------------------------------------------------------------------------ */

/* httpasm_ocsp_response.status: OCSPResponseStatus (6960 4.2.1). Only a successful response has
 * responseBytes; the others carry no field but the status (4 is not used). */
#define HTTPASM_OCSP_SUCCESSFUL         0u
#define HTTPASM_OCSP_MALFORMED_REQUEST  1u
#define HTTPASM_OCSP_INTERNAL_ERROR     2u
#define HTTPASM_OCSP_TRY_LATER          3u
#define HTTPASM_OCSP_SIG_REQUIRED       5u
#define HTTPASM_OCSP_UNAUTHORIZED       6u

/* httpasm_ocsp_response.responder_kind: ResponderID's choice (6960 4.2.1). */
#define HTTPASM_OCSP_BY_NAME 1u             /* byName [1]: responder holds the Name's whole encoding */
#define HTTPASM_OCSP_BY_KEY  2u             /* byKey [2]: responder holds the KeyHash's 20 octets -
                                               SHA-1 of the responder key's subjectPublicKey bits
                                               (RFC 9919 3.2.2: what responders conforming to it use) */

/* httpasm_ocsp_response.flags */
#define HTTPASM_OCSP_NONCE 1u               /* responseExtensions carry a nonce (RFC 9654) */

/* An OCSPResponse as httpasm_ocsp_response_read found it (160 octets, struct id 69): pointers into
 * the DER read, valid while it is. */
typedef struct httpasm_ocsp_response {
    uint32_t status;                    /* HTTPASM_OCSP_*: a status other than SUCCESSFUL leaves
                                           every other field zero */
    uint32_t responder_kind;            /* HTTPASM_OCSP_BY_NAME, _BY_KEY */
    const uint8_t *tbs;                 /* tbsResponseData's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *responder;           /* byName: the Name's whole encoding; byKey: the 20 octets */
    size_t responder_length;
    const uint8_t *responses;           /* responses' contents (httpasm_ocsp_next walks them) */
    size_t responses_length;
    const uint8_t *signature_algorithm; /* signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signature's octets (the BIT STRING's, whole octets) */
    size_t signature_length;
    const uint8_t *certs;               /* certs' contents - the certificates' DER one after the
                                           other, each read whole (httpasm_certificate_read) - or NULL */
    size_t certs_length;
    const uint8_t *nonce;               /* the nonce's octets (1 to 128: RFC 9654 2.1), or NULL */
    size_t nonce_length;
    int64_t produced_at;                /* seconds since 1970-01-01T00:00:00Z */
    uint64_t single_responses;          /* SingleResponses in responses (0 is possible: it serves none) */
    uint32_t certificates;              /* certificates in certs */
    uint32_t flags;                     /* HTTPASM_OCSP_NONCE */
    uint32_t unknown;                   /* responseExtensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical: 6960 4.1.2 - not understood, the
                                           response is not to be used (path validation does not) */
    uint32_t single_unknown_critical;   /* singleExtensions of other identifiers marked critical, in
                                           all single responses (each such one is not to be used) */
    uint32_t reserved;
} httpasm_ocsp_response;

/* Reads an OCSPResponse's DER (der[0..length), one element exactly) and checks it whole in one
 * pass, as httpasm_crl_read checks a CRL: OCSPResponse { responseStatus ENUMERATED (0-3, 5, 6),
 * responseBytes [0] EXPLICIT present for a successful status alone }; responseType
 * id-pkix-ocsp-basic (1.3.6.1.5.5.7.48.1.1: 6960 4.2.1's one type; any other is refused) whose
 * response OCTET STRING is exactly a BasicOCSPResponse { tbsResponseData, signatureAlgorithm,
 * signature BIT STRING of whole octets, certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL };
 * ResponseData { version [0] absent (v1 is its DEFAULT, which DER leaves out), responderID byName
 * [1] a Name or byKey [2] an OCTET STRING of 20 octets, producedAt GeneralizedTime (Zulu, no
 * fraction: RFC 9919 3.2.4), responses SEQUENCE OF SingleResponse, responseExtensions [1] OPTIONAL
 * of one extension at least, each once - the nonce read (RFC 9654: an OCTET STRING of 1 to 128
 * octets), others counted }. Each SingleResponse is checked as httpasm_ocsp_next reads it. response
 * is written whole first. Returns 0, or -1 (response's fields then unspecified). Footgun: a read
 * response is not yet authentic - its signature, its signer's authority and its freshness are path
 * validation's to judge (httpasm_revocation's ocsp), or the caller's. */
int httpasm_ocsp_response_read(httpasm_ocsp_response *response, const uint8_t *der, size_t length);

/* httpasm_ocsp_single.status: CertStatus' choice. */
#define HTTPASM_OCSP_GOOD    0u             /* good [0]: not revoked (6960 2.2: possibly not issued) */
#define HTTPASM_OCSP_REVOKED 1u             /* revoked [1]: revocation_time, reason */
#define HTTPASM_OCSP_UNKNOWN 2u             /* unknown [2]: the responder does not know it */

/* httpasm_ocsp_single.flags */
#define HTTPASM_OCSP_NEXT_UPDATE 1u         /* nextUpdate present (RFC 9919 5: a response without it is
                                               refused by path validation) */
#define HTTPASM_OCSP_REASON      2u         /* revocationReason present */

/* One SingleResponse (112 octets, struct id 70). */
typedef struct httpasm_ocsp_single {
    const uint8_t *name_hash;           /* CertID's issuerNameHash: the hash of the issuer's Name */
    size_t name_hash_length;
    const uint8_t *key_hash;            /* CertID's issuerKeyHash: the hash of the issuer key's
                                           subjectPublicKey bits */
    size_t key_hash_length;
    const uint8_t *serial;              /* CertID's serialNumber's contents */
    size_t serial_length;
    int64_t this_update;
    int64_t next_update;                /* 0 when absent (flags without HTTPASM_OCSP_NEXT_UPDATE) */
    int64_t revocation_time;            /* revoked: RevokedInfo's revocationTime; else 0 */
    uint32_t hash;                      /* CertID's hashAlgorithm: HTTPASM_HASH_SHA1, _SHA256,
                                           _SHA384, _SHA512 (parameters NULL or absent); 0 another -
                                           such a CertID names no certificate the library hashes */
    uint32_t status;                    /* HTTPASM_OCSP_GOOD, _REVOKED, _UNKNOWN */
    uint32_t reason;                    /* revoked: revocationReason (a CRLReason of 0 to 10 but 7);
                                           0 when absent, as unspecified */
    uint32_t flags;                     /* HTTPASM_OCSP_NEXT_UPDATE, _REASON */
    uint32_t unknown;                   /* singleExtensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical: this single response is not to be used */
    const uint8_t *sct_list;            /* (M3 step 8a) RFC 6962 3.3's SCT list extension
                                           (1.3.6.1.4.1.11129.2.4.5: not counted in unknown): its
                                           SignedCertificateTimestampList's TLS encoding - the
                                           certificate's SCTs, httpasm_ct_input.ocsp - or NULL */
    size_t sct_list_length;
} httpasm_ocsp_single;

/* A walk over a response's single responses (16 octets, struct id 71). */
typedef struct httpasm_ocsp_cursor {
    const uint8_t *next;
    const uint8_t *end;
} httpasm_ocsp_cursor;

/* A cursor at response's first single response (none for a response without, or not successful). */
void httpasm_ocsp_cursor_init(httpasm_ocsp_cursor *cursor, const httpasm_ocsp_response *response);

/* ------------------------------------------------------------------------------------------
 * URIs to fetch (M3 step 7d): what a certificate's CRL distribution points and authority
 * information access name (RFC 5280 4.2.1.13, 4.2.2.1) read as http URIs (RFC 3986's syntax
 * for RFC 9110 4.2.1's scheme), for the library's client to fetch.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_URL_SLASH   1   /* the URI's path is empty: the request's target is "/" then
                                   .target (its query, or nothing) - RFC 9112 3.2.1 */
#define HTTPASM_URL_IPV4    2   /* the host is an IPv4address (RFC 3986 3.2.2: four dec-octets,
                                   no leading zeros): .address holds it, 0.0.0.0 too */

/* An http URI as httpasm_url_read found it (32 octets; struct id 72). The pointers are into the
 * URI read: nothing is decoded - a target's pct-encodings stay as the URI wrote them, and it goes
 * out so (a host with one is not read: -2). */
typedef struct httpasm_url {
    const uint8_t *host;        /* the reg-name or IPv4address, without the port (its case as
                                   written: DNS names compare case-insensitively) */
    const uint8_t *target;      /* the path and the query - the fragment left out (it is never
                                   sent); with HTTPASM_URL_SLASH, "/" goes before it */
    uint32_t host_length;
    uint32_t target_length;
    uint32_t address;           /* with HTTPASM_URL_IPV4: the address, network byte order (its
                                   first octet the lowest), as httpasm_client_connect takes it */
    uint16_t port;              /* the URI's, or 80 */
    uint16_t flags;             /* HTTPASM_URL_* */
} httpasm_url;

/* Reads uri[0..length) as an http URI into url (written whole first; all zeros again on failure).
 * The scheme case-insensitively "http"; "//" and an authority that is not empty: uri-host by the
 * grammar Host follows (no userinfo - RFC 9110 4.2.4 -, each pct-encoding whole) and an optional
 * port, 1 to 65535 (empty or absent: 80); a path and query of octets a request-target may hold
 * but "[" and "]", each "%" followed by two HEXDIG; a fragment checked so and dropped. Returns 0;
 * -1 when it is no http URI (no scheme, no "//", an empty host, a userinfo, a port of 0 or past
 * 65535, an octet a target may not hold, a broken pct-encoding, a second "#", more than 4 GiB);
 * -2 when it is a URI the library does not fetch: another scheme (https, ldap, ...: the rest
 * unread; a caller passes over it, as RFC 5280 4.2.1.13 expects http for CRLs), or an http URI
 * valid whole whose host is an IP-literal (the client connects over IPv4) or holds a
 * pct-encoding (a resolver takes names; a non-ASCII name needs IDNA's conversion first) - every
 * part is checked before that answer, so -1 always means malformed. Footgun: the URI comes from
 * a certificate, which anyone can write - a host of 127.0.0.1 or an internal name is the
 * certificate's choice, not the network's (fetching it unchecked is a server-side request
 * forgery): the fetcher's policy, not this reader, decides what may be reached. */
int httpasm_url_read(httpasm_url *url, const uint8_t *uri, size_t length);

/* The cursor's next single response into single, the cursor past it: SingleResponse { CertID {
 * hashAlgorithm, issuerNameHash OCTET STRING, issuerKeyHash OCTET STRING, serialNumber INTEGER },
 * certStatus good [0] NULL | revoked [1] { revocationTime GeneralizedTime, revocationReason [0]
 * EXPLICIT CRLReason OPTIONAL (0 to 10 but 7) } | unknown [2] NULL, thisUpdate GeneralizedTime,
 * nextUpdate [0] EXPLICIT GeneralizedTime OPTIONAL, singleExtensions [1] EXPLICIT OPTIONAL of one
 * extension at least (each once; all counted but (8a) RFC 6962 3.3's SCT list, whose extnValue must
 * hold one OCTET STRING: kept in sct_list) }. Returns 1 for a single response, 0 at the end
 * (single untouched), -1 when the octets are no single response - which a cursor of a response
 * httpasm_ocsp_response_read read never meets. single is written whole first. */
int httpasm_ocsp_next(httpasm_ocsp_cursor *cursor, httpasm_ocsp_single *single);

/* Writes the OCSPRequest asking a responder for certificate's status (RFC 6960 4.1, in RFC 9919
 * 3.1's profile: one Request, no singleRequestExtensions, no requestorName, unsigned) into
 * out[0..capacity): its CertID under hash - HTTPASM_HASH_SHA256 (9919 3.1.1's MUST) or
 * HTTPASM_HASH_SHA1 (for a responder that answers no other; 9919 has clients transition from it) -
 * over the certificate's issuer Name (as the certificate holds it), the issuer key's
 * subjectPublicKey bits (issuer's, httpasm_certificate_read's) and its serial; and, when
 * nonce_length is not 0, requestExtensions holding the nonce alone (RFC 9654 2.1: 1 to 128 octets -
 * a requester's MUST is 32 from a strong random source, the caller's). Returns the request's
 * octets; -1 when hash is another, nonce_length passes 128, nonce is NULL with a length, or
 * issuer's key is no subjectPublicKeyInfo; -2 when capacity is smaller (nothing guaranteed
 * written). Deterministic: the same inputs, the same octets (a responder's cache can key on them).
 * Footgun: issuerNameHash hashes the certificate's issuer field, as RFC 6960 4.1.1 says, where
 * OpenSSL's and Go's requests hash the issuer certificate's subject - the same octets unless a CA
 * writes its name in another encoding in the certificates it issues, when a responder keyed on
 * the subject's hash does not recognize the request (path validation takes either hash). */
int64_t httpasm_ocsp_request_write(uint8_t *out, size_t capacity, const httpasm_certificate *certificate,
                                   const httpasm_certificate *issuer, uint32_t hash,
                                   const uint8_t *nonce, size_t nonce_length);

/* ------------------------------------------------------------------------------------------
 * Signatures under X.509 AlgorithmIdentifiers (M3 step 6a): a certificate's by its issuer's key,
 * and any structure signed the same way (a CRL, an OCSP response). Path validation calls these
 * for every link; they are usable alone. Verified:
 *   ecdsa-with-SHA256/384/512 (parameters absent: RFC 5758 3.2) under a P-256, P-384 or P-521
 *     key - any curve with any of the three hashes - the signature's DER ECDSA-Sig-Value read
 *     strictly (minimal, positive INTEGERs no wider than the order, nothing after);
 *   sha256/384/512WithRSAEncryption (parameters NULL or absent: RFC 4055 5) under an
 *     rsaEncryption key (an id-RSASSA-PSS key signs PSS alone: RFC 4055 1.2);
 *   id-RSASSA-PSS with its parameters (RFC 4055 3.1: SHA-256/384/512, MGF1 over the same hash,
 *     any salt, trailerField 1; defaults recognized written out or left out) under an
 *     rsaEncryption key, an id-RSASSA-PSS key without parameters, or one whose parameters the
 *     signature's are (RFC 9846 4.3.3: identical, the same hash and salt length - RFC 4055 3.3
 *     would take a longer salt; footgun for non-TLS uses: such a signature answers -1 here);
 *   Ed25519 and Ed448 (parameters absent: RFC 8410 6), pure EdDSA over the signed octets.
 * Not verified (-4): SHA-1 in any role (RFC 9155, RFC 9846 4.2.3: a chosen-prefix collision
 * forges a SHA-1 certificate; RSASSA-PSS's SHA-1 defaults are recognized and refused), MD2, MD5,
 * SHA-224, the SHA-512 truncations, SHA-3's, DSA, MGF1 over another hash than the signature's,
 * and every other algorithm. Not constant time: signatures and keys are public.
 * ------------------------------------------------------------------------------------------ */

/* Verifies a signature over data[0..length) by key (httpasm_public_key_read's) under the
 * AlgorithmIdentifier algorithm[0..algorithm_length) (its whole DER: a certificate's
 * signatureAlgorithm), signature being the BIT STRING's octets after its unused-bits octet (as
 * httpasm_certificate.signature holds them). Returns 0 when the key made that signature over the
 * data under that algorithm; -1 when it did not - or the AlgorithmIdentifier or signature is
 * malformed, the parameters break the algorithm's rules, or the key is of another kind; -4 for an
 * algorithm this library does not verify (above). */
int httpasm_signature_verify(const httpasm_public_key *key, const uint8_t *algorithm,
                             size_t algorithm_length, const uint8_t *data, size_t length,
                             const uint8_t *signature, size_t signature_length);

/* A certificate's signature (its signatureAlgorithm over its tbsCertificate) by the issuer's
 * key: httpasm_signature_verify's answers. An RFC 9925 unsigned certificate
 * (HTTPASM_CERTIFICATE_UNSIGNED) answers -1 - it carries no signature, and RFC 9925 4 has a
 * validator never take it in a certification path. The signature alone: whether the issuer is
 * the certificate's issuer (names, key identifiers, its authority to sign) is path validation's. */
int httpasm_certificate_verify(const httpasm_certificate *c, const httpasm_public_key *issuer);

/* ------------------------------------------------------------------------------------------
 * Trust stores (M3 step 6b): the certificates a caller trusts as trust anchors - RFC 5280 6.1.1
 * (d) needs an anchor's name and key; the whole certificate is kept, its extensions at hand for
 * path validation - each read and prepared once when added (the certificate read, its
 * extensions read, its key prepared) and indexed by its subject's canonical form
 * (httpasm_name_canonical), so path building asks "which anchors may have issued a certificate
 * of this issuer name" with one hash and one comparison an anchor of that name. The core's
 * functions hold a store in the caller's room; httpasm_trust_store_load and _load_system read
 * files into a store they allocate. A store is only added to: adds must not overlap anything,
 * while searches alone may run on any threads at once (each writes only its own query).
 * Certificates and names are public: none of it is constant time.
 * ------------------------------------------------------------------------------------------ */

/* One trust anchor (2816 octets), as a store holds it: read-only for callers. */
typedef struct httpasm_trust_anchor {
    uint64_t name_hash;                 /* XXH64 of its subject's canonical form */
    uint32_t next;                      /* the next anchor of its bucket, as its index + 1 (0: none) */
    uint32_t flags;                     /* reserved (0) */
    const uint8_t *der;                 /* its DER: the store's copy */
    size_t der_length;
    uint64_t reserved[4];
    httpasm_certificate certificate;    /* its parts: pointers into der */
    httpasm_x509_extensions extensions; /* its extensions, read (pointers into der) */
    httpasm_public_key key;             /* its subjectPublicKeyInfo, prepared */
    uint64_t reserved2[4];
} httpasm_trust_anchor;

/* A store (64 octets): the room's layout and counts. Its fields are the functions' to keep. */
typedef struct httpasm_trust_store {
    uint8_t *room;                      /* the memory init was given */
    size_t capacity;
    uint32_t *index;                    /* the buckets, at the room's start */
    uint8_t *der;                       /* the DER copies' start, after the index */
    size_t der_used;                    /* the octets they take */
    uint8_t *top;                       /* the anchors' top: they grow down from it */
    uint32_t count;                     /* the anchors held */
    uint32_t buckets;                   /* the index's buckets: a power of two */
    uint32_t skipped;                   /* certificates add_pem has left out (no anchor, TRUSTED CERTIFICATE) */
    uint32_t reserved;
} httpasm_trust_store;

/* A search for the anchors of one subject name (32 octets): httpasm_trust_store_query starts it,
 * httpasm_trust_store_next walks it. */
typedef struct httpasm_trust_query {
    const uint8_t *name;                /* the Name sought, kept by pointer */
    size_t name_length;
    uint64_t hash;                      /* its canonical form's XXH64 */
    uint32_t next;                      /* the next anchor to look at, as index + 1 (0: no more) */
    uint32_t reserved;
} httpasm_trust_query;

/* The capacity a store needs for `anchors` certificates whose DER takes der_octets in all
 * (2,816 octets an anchor, the DER, the index and alignment); SIZE_MAX when it passes 64 bits.
 * A room of that size holds them, whatever its alignment. */
size_t httpasm_trust_store_room(size_t anchors, size_t der_octets);

/* An empty store over room[0..capacity) (any alignment: init aligns inside it). The buckets are
 * one per 4 KiB of room (16 to 2^20). Returns 0; -1 when room is NULL, room + capacity wraps, or
 * the capacity does not hold the index (store then all zeros: it holds and finds nothing). The
 * room must outlive the store; nothing is allocated. */
int httpasm_trust_store_init(httpasm_trust_store *store, void *room, size_t capacity);

/* Adds one certificate's DER as an anchor, copied into the room (der may be anywhere but the
 * room's free part). Returns 1 (added); 0 when a certificate of the same DER is held (nothing
 * changes); -1 when it is no anchor - it does not read as a certificate (httpasm_certificate_read),
 * an extension breaks its syntax (httpasm_certificate_extensions), its key is of no kind this
 * library verifies with (httpasm_public_key_read), or its subject's canonical form passes 8 KiB
 * (64 RDNs, 64 attributes an RDN): nothing kept; -2 when the room does not hold it (2,816 octets
 * and its DER beyond what it holds). An RFC 9925 unsigned certificate is an anchor like any:
 * an anchor's own signature is never checked. */
int httpasm_trust_store_add(httpasm_trust_store *store, const uint8_t *der, size_t length);

/* Adds every "CERTIFICATE" block of a PEM text (a bundle: /etc/ssl/certs/ca-certificates.crt
 * and its kin). Each block is measured first and only a certificate's decoded, straight into the
 * room, so a private key in the same text never lands there. Certificates that are no anchor
 * (add's -1) and "TRUSTED CERTIFICATE" blocks add to store->skipped (OpenSSL's trust settings
 * follow the certificate in those: taking it without them could trust what they forbid);
 * certificates held already are passed over; blocks of other labels are ignored. Returns the
 * anchors added; -1 when a block is malformed, -2 when the room runs out - either way the store
 * is exactly as it was before the call (all or nothing). */
int64_t httpasm_trust_store_add_pem(httpasm_trust_store *store, const uint8_t *text, size_t length);

/* The i-th anchor in the order added, or NULL past the last. */
const httpasm_trust_anchor *httpasm_trust_store_anchor(const httpasm_trust_store *store, size_t i);

/* Starts a search for the anchors whose subject matches name[0..length) - a Name's DER, a
 * certificate's issuer - by RFC 5280 7.1 (httpasm_name_equal): a name in another string type,
 * case or spacing finds them too. The name is kept by pointer and must outlive the search. A
 * name whose canonical form passes 8 KiB matches no anchor (none is that long) and finds
 * nothing. Returns 0; -1 when name is not a Name (the search then finds nothing). Needs about
 * 20 KiB of stack (the canonical form, httpasm_name_canonical's own; a page at a time). */
int httpasm_trust_store_query(const httpasm_trust_store *store, httpasm_trust_query *query,
                              const uint8_t *name, size_t length);

/* The search's next anchor whose subject matches its name, or NULL when there is no more (a
 * hash collision never answers: every candidate of the hash is compared - by its octets, the
 * same octets being the same Name, else by httpasm_name_equal). */
const httpasm_trust_anchor *httpasm_trust_store_next(const httpasm_trust_store *store,
                                                     httpasm_trust_query *query);

/* A store of every certificate in the PEM files and directories named (a directory: each entry
 * not starting with '.' read as a file; an entry that does not read, or whose PEM is malformed,
 * is left out, and so is one that is no regular file - a pipe would hold the call until somebody writes - or
 * has more than 64 MiB; a link to another entry of the directory is passed over, for that one is read
 * itself), allocated to fit them exactly (one malloc: httpasm_trust_store_free it). A
 * named file that does not read (-3) or whose PEM is malformed (-1), or a named directory that
 * does not open (-3), fails the load. Returns the store, or NULL with *error (when error is not
 * NULL) the reason: -1, -3, or -5 (memory, or more than 64 MiB of text). *error is 0 on success;
 * store->count and store->skipped say what it took and left out. */
httpasm_trust_store *httpasm_trust_store_load(const char *const *paths, size_t count, int *error);

/* A system's way of finding its trust, over the lists given: a file and directories, which count both
 * (M5's client, C5: as they do for the system's other programs, OpenSSL's, .NET's and Go's).
 *   - The file is the first of files that reads. Where SSL_CERT_FILE is set it is the one that it names instead.
 *   - The directories are all of dirs. Where SSL_CERT_DIR is set they are those that it names instead (':'-separated).
 *   - A variable that is set takes the place of its half whatever it names: one that is set to nothing ("") names no file, or
 *     no directory. What it names and does not read counts for nothing. The other half goes on counting, a file of files too that
 *     lies in one of dirs, as Debian's bundle does. Both are read with secure_getenv: a setuid or setgid program ignores them.
 *   - Only regular files are read, by whatever name, links followed.
 *   - A file found whose PEM is malformed fails the load (-1: a damaged bundle trusts nothing); a directory's is left out.
 *   - Where all of this holds no anchor the answer is NULL and -3, never an empty store: a program would hear of every server that
 *     it is not trusted, and of nothing that says why.
 * Returns as httpasm_trust_store_load does. For a platform whose places differ from the distributions'
 * (httpasm_trust_store_load_system's lists), or an application's own first.
 * Footgun: neither variable takes the public roots away by itself. SSL_CERT_FILE with a private root adds it to those of the directories, the
 * public ones on Debian; SSL_CERT_DIR adds to those of the bundle. A program that is to trust one root alone loads that one
 * (httpasm_trust_store_load), or sets both variables. */
httpasm_trust_store *httpasm_trust_store_load_first(const char *const *files, size_t file_count,
                                                    const char *const *dirs, size_t dir_count,
                                                    int *error);

/* The system's trust anchors: httpasm_trust_store_load_first over the distributions' bundles, in
 * Go's order - /etc/ssl/certs/ca-certificates.crt (Debian, Ubuntu, Arch, Gentoo),
 * /etc/pki/tls/certs/ca-bundle.crt (Fedora, RHEL 6), /etc/ssl/ca-bundle.pem (openSUSE),
 * /etc/pki/tls/cacert.pem (OpenELEC), /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (CentOS,
 * RHEL 7), /etc/ssl/cert.pem (Alpine) - and their directories, /etc/ssl/certs and
 * /etc/pki/tls/certs, where a root may lie beside the bundle, as a container's mount leaves it: so SSL_CERT_FILE and
 * SSL_CERT_DIR choose instead when set. Footgun: it
 * reads the files on every call, some hundreds on a Debian - load once, keep the store (searches are safe on any threads at
 * once). */
httpasm_trust_store *httpasm_trust_store_load_system(int *error);

/* Frees a store httpasm_trust_store_load, _load_first or _load_system made; NULL does nothing.
 * Footgun: never a store the caller init'ed over its own room. */
void httpasm_trust_store_free(httpasm_trust_store *store);

/* ------------------------------------------------------------------------------------------
 * CRL stores (M3 step 7a): the certificate revocation lists a caller holds, consulted by path
 * validation for each certificate's status (RFC 5280 6.3). Each CRL is read, checked and indexed
 * once, when added: read whole (httpasm_crl_read) and its extensions read
 * (httpasm_crl_extensions); refused when RFC 5280 says it cannot be used; its entries sorted by
 * serial, so finding a certificate is a binary search (a CRL of a million entries answers in
 * twenty comparisons, where a walk would read them all); and indexed by its issuer's canonical
 * form (httpasm_name_canonical), as a trust store indexes its anchors' subjects - path validation
 * asks "which CRLs did this certificate's issuer publish" with one hash and one comparison a CRL
 * of that name. Its signature is not verified when added: it is verified in each validation, by
 * the key of the issuer the certificate's own path proves (RFC 5280 6.3.3 (f), (g)), so a CRL
 * can be added before, and whatever, the anchors it will chain to.
 *
 * The room is the caller's (httpasm_crl_store_room); nothing is allocated. A store is only added
 * to: adds must not overlap anything, while validations and queries alone may run on any threads
 * at once (they write only their own work rooms and queries). A newer CRL of a scope is added
 * beside the older one, in any order: validation searches every CRL of a certificate's issuer for
 * its listing, then takes the current ones newest thisUpdate first - or the application builds a
 * new store and swaps it in (the old CRLs' room is then reclaimed, and a store that only grows
 * costs a binary search a CRL of the issuer per certificate validated). Files
 * and fetching (CRL distribution points) are step 7d's. CRLs are public: nothing here is
 * constant time.
 * ------------------------------------------------------------------------------------------ */

/* httpasm_crl_record.flags */
#define HTTPASM_CRL_RECORD_DELTA    1u  /* a delta CRL (deltaCRLIndicator, RFC 5280 5.2.4): used
                                           only to update a complete CRL of its scope, never alone */
#define HTTPASM_CRL_RECORD_PROFILE  2u  /* it breaks a MUST of RFC 5280 5's profile that a
                                           validator can tolerate: a v1 CRL (5: CRLs issued are
                                           v2); no authorityKeyIdentifier's
                                           keyIdentifier, or one marked critical (5.2.1, 4.2.1.1);
                                           a CRL number past 20 octets (5.2.3); a deltaCRLIndicator
                                           or issuingDistributionPoint not critical (5.2.4,
                                           5.2.5); a freshestCRL or authorityInfoAccess critical
                                           (5.2.6, 5.2.7); an entry's certificateIssuer not
                                           critical, or its reasonCode or invalidityDate critical
                                           (5.3.1-5.3.3); removeFromCRL in a complete CRL (5.3.1:
                                           delta CRLs only). Consulted, but not under
                                           HTTPASM_PATH_STRICT (HTTPASM_REVOCATION_WHY_PROFILE) */

/* One CRL as a store holds it (456 octets): read-only for callers - footgun: path validation
 * verifies the CRL's signature over the digest kept here, so a record written to after its add
 * verifies a signature over octets the record no longer holds. */
typedef struct httpasm_crl_record {
    uint64_t name_hash;                 /* XXH64 of its issuer's canonical form */
    uint32_t next;                      /* the next CRL of its bucket, as its index + 1 (0: none) */
    uint32_t flags;                     /* HTTPASM_CRL_RECORD_* */
    const uint8_t *der;                 /* its DER: the store's copy */
    size_t der_length;
    const void *index;                  /* its entries sorted by serial, in the store's own form
                                           (httpasm_crl_record_find reads it) */
    uint64_t index_count;               /* the entries: crl.entries */
    httpasm_crl crl;                    /* its parts: pointers into der */
    httpasm_x509_crl_extensions extensions; /* its extensions, read (pointers into der) */
    uint32_t digest_hash;               /* (7a) HTTPASM_HASH_* of its signature's digest, made once
                                           when added: SHA-256, -384 or -512 by its
                                           signatureAlgorithm; 0 when it has none to make - pure
                                           EdDSA signs the TBSCertList itself, and an algorithm
                                           the library does not verify signs nothing it takes */
    uint32_t digest_length;             /* its octets: 32, 48, 64 */
    uint8_t digest[64];                 /* the TBSCertList's digest under that hash: what each
                                           validation verifies the signature over, so none hashes
                                           the whole list again (290 us for one of 10,000
                                           entries) */
    uint64_t reserved[2];
} httpasm_crl_record;

/* A store (64 octets): the room's layout and counts. Its fields are the functions' to keep. */
typedef struct httpasm_crl_store {
    uint8_t *room;                      /* the memory init was given */
    size_t capacity;
    uint32_t *index;                    /* the buckets, at the room's start */
    uint8_t *data;                      /* the DER copies' and the entry indexes' start */
    size_t data_used;                   /* the octets they take */
    uint8_t *top;                       /* the records' top: they grow down from it */
    uint32_t count;                     /* the CRLs held */
    uint32_t buckets;                   /* the index's buckets: a power of two */
    uint32_t skipped;                   /* CRLs add_pem has left out (add's -1 and -3) */
    uint32_t reserved;
} httpasm_crl_store;

/* A search for the CRLs of one issuer name (32 octets): httpasm_crl_store_query starts it,
 * httpasm_crl_store_next walks it. */
typedef struct httpasm_crl_query {
    const uint8_t *name;                /* the Name sought, kept by pointer */
    size_t name_length;
    uint64_t hash;                      /* its canonical form's XXH64 */
    uint32_t next;                      /* the next CRL to look at, as index + 1 (0: no more) */
    uint32_t reserved;
} httpasm_crl_query;

/* The capacity a store needs for `crls` CRLs listing `entries` revoked certificates in all,
 * whose DER takes der_octets: 456 octets a CRL, 32 an entry (its place in the sorted index),
 * the DER, the buckets and alignment; SIZE_MAX when it passes 64 bits. httpasm_crl_read's
 * crl.entries counts a CRL's entries; without reading, der_octets / 20 bounds them (an entry is
 * 20 octets at least). A room of that size holds them, whatever its alignment. */
size_t httpasm_crl_store_room(size_t crls, size_t entries, size_t der_octets);

/* An empty store over room[0..capacity) (any alignment: init aligns inside it). The buckets are
 * one per 64 KiB of room (16 to 2^16). Returns 0; -1 when room is NULL, room + capacity wraps, or
 * the capacity does not hold the buckets (store then all zeros: it holds and finds nothing). The
 * room must outlive the store; nothing is allocated. */
int httpasm_crl_store_init(httpasm_crl_store *store, void *room, size_t capacity);

/* Adds one CRL's DER, copied into the room (der may be anywhere but the room's free part).
 * Returns 1 (added); 0 when a CRL of the same DER is held (nothing changes); -1 when it does not
 * read - httpasm_crl_read or httpasm_crl_extensions refuses it, it passes 4 GiB, or its issuer's
 * canonical form passes 8 KiB (64 RDNs, 64 attributes an RDN: no query could find it); -3 when it
 * reads but RFC 5280 forbids its use for any certificate's status: a v2 CRL without cRLNumber, or
 * one marked critical (5.2.3: every conforming CRL carries a non-critical one - x509-limbo's
 * crlnumber-missing and -critical; a v1 CRL, which has no extensions, is taken: 5's p10 has an
 * application process v1 complete CRLs, HTTPASM_CRL_RECORD_PROFILE flags it), no nextUpdate
 * (5.1.2.5: its freshness could not be judged),
 * a critical CRL extension or entry extension the library does not process (5.2, 5.3: the
 * application MUST NOT use the CRL), onlyContainsAttributeCerts (6.3.3 (b)(2)(iv): it never
 * covers a public-key certificate), one serial listed twice for the same certificate issuer (the
 * list is not what it claims to be: CA/Browser Forum servercert#589, x509-limbo's
 * crl-duplicate-revoked-serial), or one serial listed for more than 64 certificate issuers (an
 * indirect CRL's entries of one serial are walked at each lookup: the bound keeps that short) -
 * nothing kept for -1 and -3; -2 when the room does not hold it
 * (456 octets, its DER and 32 octets an entry beyond what it holds). Its signature is not
 * checked here (above), but its digest is made here, once: the TBSCertList hashed by its
 * signatureAlgorithm's hash (the record's digest_hash), so every validation verifies the
 * signature over it instead of hashing the list again - an add costs that hash more (about 300
 * us for a list of 10,000 entries), each validation that much less. Needs about 14 KiB of stack
 * (the issuer's canonical form, httpasm_name_canonical's own; a page at a time). */
int httpasm_crl_store_add(httpasm_crl_store *store, const uint8_t *der, size_t length);

/* Adds every "X509 CRL" block of a PEM text (RFC 7468 6). Each block is measured first and
 * only a CRL's decoded, straight into the room. CRLs add refuses (-1, -3) add to store->skipped;
 * CRLs held already are passed over; blocks of other labels are ignored. Returns the CRLs added;
 * -1 when a block is malformed, -2 when the room runs out - either way the store is exactly as
 * it was before the call (all or nothing). */
int64_t httpasm_crl_store_add_pem(httpasm_crl_store *store, const uint8_t *text, size_t length);

/* (M3 step 7d) A store of every CRL in the files and directories named, allocated to fit them (one
 * malloc: httpasm_crl_store_free it) - as httpasm_trust_store_load reads anchors. A path is a
 * directory (each entry not starting with '.' read as a file; an entry that does not read, or
 * holds no CRL to take - a DER that is no CRL, a malformed PEM block -, is left out) or a file: a
 * DER CRL (its first octet a SEQUENCE's: the whole file one CRL, the usual .crl) or a PEM text,
 * its "X509 CRL" blocks the CRLs (RFC 7468 5; other labels passed over, a text of none adding
 * nothing). A named file that does not read (-3), a named DER that is no CRL or PEM text with a
 * malformed block (-1), or a named directory that does not open (-3) fails the load. Each CRL is
 * added as httpasm_crl_store_add adds it: one held already passed over, one add refuses (-1, -3:
 * RFC 5280 forbids its use) counted in store->skipped. Returns the store, or NULL with *error (when
 * error is not NULL) the reason: -1, -3, or -5 (memory, or more than 64 MiB read). *error is 0 on
 * success; store->count and store->skipped say what it took and left out. Footgun: a CRL is
 * current until its nextUpdate - a store loaded once and kept goes stale (validations then find
 * the status undetermined: certificate_unknown, unless soft); load anew and swap the
 * configuration's store as the files are refreshed. */
httpasm_crl_store *httpasm_crl_store_load(const char *const *paths, size_t count, int *error);

/* Frees a store httpasm_crl_store_load made (one allocation); NULL does nothing. Footgun: never
 * while a validation or a configuration still uses it. */
void httpasm_crl_store_free(httpasm_crl_store *store);

/* The i-th CRL in the order added (0 the first), or NULL past the last: how a caller walks every
 * CRL held - to list them, or to find a record for httpasm_crl_record_find without an issuer
 * search. The record lies in the store's room: it stays where it is through later adds (records
 * never move) and is gone with the room. */
const httpasm_crl_record *httpasm_crl_store_record(const httpasm_crl_store *store, size_t i);

/* Starts a search for the CRLs whose issuer matches name[0..length) - a Name's DER: a
 * certificate's issuer, or a distribution point's cRLIssuer - by RFC 5280 7.1
 * (httpasm_name_equal). The name is kept by pointer and must outlive the search. A name whose
 * canonical form passes 8 KiB matches no CRL and finds nothing. Returns 0; -1 when name is not a
 * Name (the search then finds nothing). Needs about 14 KiB of stack (the canonical form,
 * httpasm_name_canonical's own; a page at a time). */
int httpasm_crl_store_query(const httpasm_crl_store *store, httpasm_crl_query *query,
                            const uint8_t *name, size_t length);

/* The search's next CRL (complete or delta) whose issuer matches its name, newest added first,
 * or NULL when there is no more (a hash collision never answers). */
const httpasm_crl_record *httpasm_crl_store_next(const httpasm_crl_store *store,
                                                 httpasm_crl_query *query);

/* Finds the certificate of serial[0..serial_length) (an INTEGER's contents, as
 * httpasm_certificate.serial holds them) and issuer[0..issuer_length) (the certificate's issuer
 * Name, whole DER) on record's CRL: an entry of that serial whose certificate issuer is that
 * name - the entry's certificateIssuer (or the one an earlier entry named: 5.3.3) holding it as a
 * directoryName, or, when no entry before it named one, the CRL's own issuer being it (RFC 5280
 * 7.1). Returns 1 with entry filled (httpasm_crl_next's form); 0 when it is not listed (entry
 * untouched). A branch-free binary search over the store's index, then the names of the entries of
 * that serial - an issuer of the CRL issuer's very octets is the CRL's at once (the common case: a
 * CA writes its subject as its children's issuer), any other compared by name. A hit reads its
 * entry again from the CRL's DER (the index keeps where it lies, not its fields). Listed is all it
 * says: whether that revokes is RFC 5280 6.3's (path validation: removeFromCRL un-lists, a delta
 * CRL may hold newer news). */
int httpasm_crl_record_find(const httpasm_crl_record *record, httpasm_crl_entry *entry,
                            const uint8_t *serial, size_t serial_length, const uint8_t *issuer,
                            size_t issuer_length);

/* httpasm_revocation.flags */
#define HTTPASM_REVOCATION_END_ENTITY   (1u << 0)   /* judge the end entity alone (OpenSSL's
                                                       X509_V_FLAG_CRL_CHECK); without it, every
                                                       certificate of the path but the anchor's
                                                       own (RFC 5280 6.1.3 (a)(3) asks it of each:
                                                       OpenSSL's CRL_CHECK_ALL, webpki's Chain) */
#define HTTPASM_REVOCATION_SOFT         (1u << 1)   /* a certificate whose status nothing
                                                       determines passes ("soft fail": webpki's
                                                       UnknownStatusPolicy::Allow); without it,
                                                       HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN.
                                                       Footgun: an attacker who keeps a client from
                                                       fresh revocation data then keeps a revoked
                                                       certificate in use - a listing in any
                                                       authentic CRL still revokes, stale or not */

/* What a validation judges certificates' revocation by (64 octets): httpasm_path_options'
 * revocation. Kept by pointer for the validation's length only. A certificate is judged by the
 * OCSP responses first (7b): a current, authorized single response of its CertID says good,
 * revoked or unknown; then by the CRLs - all of them when no response determined it, their
 * listings alone after a good one (a listing in an authentic CRL revokes whatever else says, as
 * 7a's rule has it). Neither determining it: undetermined (soft or hard by flags). */
typedef struct httpasm_revocation {
    const httpasm_crl_store *crls;      /* the CRLs consulted, or NULL: none */
    uint32_t flags;                     /* HTTPASM_REVOCATION_* */
    uint32_t reserved0;                 /* 0 */
    const uint8_t *const *ocsp;         /* (7b) OCSPResponses' DER, ocsp_count of them (any order;
                                           each read, its single responses matched by CertID to
                                           every certificate judged), or NULL: none */
    const size_t *ocsp_lengths;         /* their octets */
    uint64_t ocsp_count;                /* 0 with ocsp NULL; at most HTTPASM_REVOCATION_OCSP_MAX */
    const httpasm_crl_store *more_crls; /* (7d) a second store consulted beside crls - the online
                                           verification's cache (httpasm_chain_verify_online), or
                                           an application's second source - or NULL: none. The two
                                           are searched as one store whose more_crls CRLs were all
                                           added after its crls ones: every CRL of an issuer in
                                           either for a listing; the current ones newest first
                                           across both, of one thisUpdate the one added last (in
                                           more_crls before crls). Either may be NULL */
    uint64_t reserved[2];               /* 0 */
} httpasm_revocation;

/* httpasm_revocation.ocsp_count at most: each response is read for each certificate judged, so the
 * bound keeps a validation's work in step with the path's (a client staples one; RFC 6961's
 * multi-stapling, which TLS 1.3 carries in each CertificateEntry, one a certificate). */
#define HTTPASM_REVOCATION_OCSP_MAX 64

/* httpasm_path_result.reason for HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN: why neither an OCSP
 * response nor a CRL determined the certificate's status - of the responses and CRLs passed over,
 * the most specific reason (the highest value). */
#define HTTPASM_REVOCATION_WHY_NONE             0   /* no response of its CertID, and the store holds
                                                       no CRL of the certificate's issuer, nor of a
                                                       distribution point's CRL issuer */
#define HTTPASM_REVOCATION_WHY_SCOPE            1   /* the issuer's CRLs do not cover it, or not for
                                                       every reason: an issuing distribution point
                                                       of another name, onlyContainsUserCerts for a
                                                       CA, onlyContainsCACerts for an end entity,
                                                       onlySomeReasons short of all */
#define HTTPASM_REVOCATION_WHY_ISSUER           2   /* a distribution point names a CRL issuer that
                                                       is no CA of the path nor its anchor: an
                                                       indirect CRL whose signer's own path the
                                                       library cannot validate (6.3.3 (f)); (7b) an
                                                       OCSP response its issuer did not authorize -
                                                       its responder neither the issuer nor a
                                                       certificate the issuer's very key issued,
                                                       current, for id-kp-OCSPSigning, and not
                                                       revoked (6960 4.2.2.2) */
#define HTTPASM_REVOCATION_WHY_STALE            3   /* the CRL that covers it is past its
                                                       nextUpdate (and does not list it); (7b) a
                                                       single response past its nextUpdate, or
                                                       without one (RFC 9919 5) */
#define HTTPASM_REVOCATION_WHY_NOT_YET_VALID    4   /* its thisUpdate is after the time (a CRL's or
                                                       a single response's) */
#define HTTPASM_REVOCATION_WHY_PROFILE          5   /* (HTTPASM_PATH_STRICT) it breaks RFC 5280 5's
                                                       profile: HTTPASM_CRL_RECORD_PROFILE */
#define HTTPASM_REVOCATION_WHY_KEY_USAGE        6   /* its issuer's certificate is v3 without
                                                       keyUsage's cRLSign (RFC 10007's 6.3.3 (f):
                                                       the key is not certified to sign CRLs); (7b)
                                                       a delegated OCSP responder's certificate
                                                       whose keyUsage holds neither
                                                       digitalSignature nor nonRepudiation (RFC
                                                       5280 4.2.1.12's bits for OCSP signing) */
#define HTTPASM_REVOCATION_WHY_ALGORITHM        7   /* signed under an algorithm the library does
                                                       not verify (SHA-1 among them) */
#define HTTPASM_REVOCATION_WHY_SIGNATURE        8   /* its issuer's key (or, 7b, its responder's)
                                                       did not make its signature */
#define HTTPASM_REVOCATION_WHY_UNKNOWN          9   /* (7b) a current, authorized OCSP response says
                                                       unknown: its responder knows nothing of the
                                                       certificate (6960 2.2) */

/* ------------------------------------------------------------------------------------------
 * Path validation (RFC 5280 6.1, with RFC 9618's policy graph), M3 step 6c: whether a
 * prospective certification path - a trust anchor (a store's: httpasm_trust_store_next) and the
 * certificates below it, down to the end entity - is valid at a time, for a purpose and a set of
 * policies. Each certificate is read, its issuer name compared with the subject above it (RFC
 * 5280 7.1), its signature verified by the key above it (httpasm_certificate_verify: SHA-1 and
 * the other algorithms the library refuses fail the path), its validity held to the time; every
 * certificate that issues another must be a v3 CA (basicConstraints' cA), with keyCertSign when
 * it has keyUsage, within every pathLenConstraint above it; every name below a CA (its subject,
 * its subjectAltName's names, and an emailAddress in a subject without subjectAltName) within
 * that CA's name constraints, in every form the library can compare - dNSName, rfc822Name,
 * uniformResourceIdentifier (its host), iPAddress (address and mask), directoryName (RDNs from
 * the root, RFC 5280 7.1's comparison) - and a name of another form a CA constrains (x400Address,
 * ediPartyName, registeredID, otherName) refusing the path, as 4.2.1.10 asks of a validator that
 * cannot compare it; certificate policies by RFC 9618's graph, with policy mappings,
 * requireExplicitPolicy, inhibitPolicyMapping and inhibitAnyPolicy, its size linear in the
 * input; a critical extension the library does not process refusing its certificate (4.2); and
 * the purpose asked of the end entity's extKeyUsage, and of every CA's that has one.
 *
 * Beyond RFC 5280 6.1, as validators practice it: the anchor's own certificate is held to its
 * validity, basicConstraints (a CA; its pathLenConstraint counts), keyUsage (keyCertSign), name
 * constraints and extKeyUsage (RFC 5937's trust anchor constraints, as OpenSSL, Go, BoringSSL
 * and Windows apply them; HTTPASM_PATH_ANCHOR_AS_GIVEN reads RFC 5280 to the letter instead);
 * a CA's extKeyUsage restricts the paths below it (RFC 5280 leaves that to the application); a
 * certificate twice in a path refuses it (6.1's MUST NOT). Which name the end entity must carry
 * (RFC 9525's service identity) is step 6e's.
 *
 * Revocation (M3 step 7a), when options->revocation is given: 6.1.3 (a)(3) - each certificate
 * not revoked - by RFC 5280 6.3's CRL processing over the CRLs of a store (httpasm_crl_store),
 * for every certificate of the path or the end entity alone (HTTPASM_REVOCATION_END_ENTITY), a
 * CA's while its issuer's key is the working key (the CRL's signer is its issuer: the same anchor
 * by construction, 6.3.3 (f)), the end entity's after its other checks. For each of the
 * certificate's CRL distribution points, then for the CRLs of its issuer that name none (6.3.3's
 * last step: the issuer as the point's name): the CRLs of the point's CRL issuer (the
 * certificate's issuer, or the cRLIssuer of an indirect CRL - which the library authenticates
 * only when it is the anchor or a CA of the path above the certificate) whose scope covers it -
 * the issuing distribution point's name meeting the point's (RFC 5280 7's comparisons:
 * directoryNames by 7.1, dNSNames and hosts without regard to case, URIs as 7.4 prepares them
 * (httpasm_uri_equal, M3 step 10a), nameRelativeToCRLIssuer completed under its CRL
 * issuer), onlyContainsUserCerts and onlyContainsCACerts against basicConstraints' cA, the
 * reasons of onlySomeReasons and the point - each adding reasons not yet covered (6.3.3 (e)),
 * its issuer certified for cRLSign (RFC 10007: a v3 issuer certificate must have keyUsage with
 * it; not judged for an anchor under HTTPASM_PATH_ANCHOR_AS_GIVEN, which is its name and key
 * alone), and its signature made by the issuer's key. Every such CRL is searched first, current
 * or not: a listing for good in any authentic one revokes (HTTPASM_PATH_ERROR_REVOKED says when),
 * so the answer never depends on the order the store's CRLs were added in. Then the current ones
 * (thisUpdate <= time <= nextUpdate), newest thisUpdate first (OpenSSL's choice), each with the
 * newest current delta CRL of its scope applied first (5.2.4's conditions: the same issuer,
 * issuing distribution point and authority key identifier, base <= the complete CRL's number <
 * the delta's), add their reasons - a hold revokes while the newest of them lists it; covering
 * every reason (keyCompromise through aACompromise) determines UNREVOKED.
 *
 * OCSP (M3 step 7b), before the CRLs, when options->revocation holds responses (RFC 6960 with RFC
 * 9919's client rules): every response read, a successful one without a critical extension the
 * library does not understand walked for single responses of the certificate's CertID - its hash
 * SHA-1, SHA-256, SHA-384 or SHA-512, issuerNameHash that hash of the certificate's issuer field
 * (its DER as the certificate holds it: 6960 4.1.1) - or of the issuer certificate's subject, where
 * a CA writes its name otherwise there (OpenSSL's and Go's CertIDs hash the subject; either names
 * the CA the path chains to) -, issuerKeyHash of the issuer key's subjectPublicKey bits, the
 * certificate's serial. One counts when its response is authentic
 * (6960 4.2.2.2): signed by the issuer's own key - the responderID naming it, byKey (SHA-1 of its
 * key's bits) or byName - or by a delegated responder among the response's certs, issued by the
 * issuer's very key (a delegation under another key of the issuer's name does not count), with
 * extKeyUsage id-kp-OCSPSigning itself, keyUsage (when present) digitalSignature or
 * nonRepudiation, no critical extension the library does not process, current, and not revoked
 * - id-pkix-ocsp-nocheck, or the store's CRLs judging it as any certificate of its issuer,
 * undetermined passing only under HTTPASM_REVOCATION_SOFT. Revoked for a reason other than
 * certificateHold (or none): REVOKED, current or not. Good, on hold and unknown count current
 * alone (RFC 9919 5: nextUpdate present - none is rejected -, thisUpdate <= time <= nextUpdate),
 * and the newest thisUpdate of them has the word, of a tie a hold before good before unknown: a
 * hold is REVOKED (certificateHold); good determines UNREVOKED - though every CRL of the
 * certificate's scope is still searched for a listing, which revokes as above (a permanent
 * revocation an authentic CRL states outweighs a responder's good, which may be older); unknown
 * leaves the status to the CRLs. The answer never depends on the responses' order. A nonce in a
 * response is not looked at (RFC 9919 5: the caller that sent one checks it).
 *
 * Undetermined is HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN, unless HTTPASM_REVOCATION_SOFT. Not
 * judged: the anchor's own certificate at the top of a path (an anchor is trusted as given, and
 * revoked by its removal), and a certificate with noRevAvail or ocsp-nocheck (RFC 9608 4: 6.1.3
 * (a)(3) is skipped for it).
 *
 * The work is the caller's room (httpasm_path_work(count) octets): nothing is allocated, and the
 * bounds hold whatever the certificates say - HTTPASM_PATH_MAX certificates, 2^20 (name,
 * constraint) pairs over the path - (6g) a certificate's names (its subject, the subject's
 * attributes, its subjectAltName's entries) times a CA's subtrees, charged before any of them is
 * compared, as OpenSSL's NAME_CONSTRAINTS_check charges them, so a pathological pair is refused
 * after a count rather than a million comparisons -, HTTPASM_PATH_POLICY_NODES policy nodes (RFC
 * 9618 6.3's "Limit Policy Tree Size" on a graph that is already linear): past one, the path is
 * refused (HTTPASM_PATH_ERROR_WORK). Certificates and keys are public: none of it is constant
 * time.
 * ------------------------------------------------------------------------------------------ */

/* The certificates a path may hold, the anchor not counted (it is 6.1's input (d), not a
 * certificate of the path): more is HTTPASM_PATH_ERROR_LENGTH. Real paths hold 2 to 4. */
#define HTTPASM_PATH_MAX 32

/* The policy graph's nodes a path may grow (every depth together; a node per policy a
 * certificate asserts or maps, and per policy an anyPolicy carries down): more is
 * HTTPASM_PATH_ERROR_WORK. */
#define HTTPASM_PATH_POLICY_NODES 1024

/* httpasm_path_options.flags: RFC 5280 6.1.1's inputs (e)-(g), and the anchor's treatment. */
#define HTTPASM_PATH_EXPLICIT_POLICY    (1u << 0)   /* (f) initial-explicit-policy: the path must
                                                       be valid for a policy of the set */
#define HTTPASM_PATH_INHIBIT_MAPPING    (1u << 1)   /* (e) initial-policy-mapping-inhibit */
#define HTTPASM_PATH_INHIBIT_ANY_POLICY (1u << 2)   /* (g) initial-any-policy-inhibit */
#define HTTPASM_PATH_ANCHOR_AS_GIVEN    (1u << 3)   /* the anchor is its name and key alone: its
                                                       certificate's validity, basicConstraints,
                                                       keyUsage, name constraints and extKeyUsage
                                                       are not applied (RFC 5280 6.1 as written) */
#define HTTPASM_PATH_STRICT             (1u << 4)   /* (M3 6g) RFC 5280's profile held to every
                                                       certificate of the path and to the anchor's
                                                       (unless ANCHOR_AS_GIVEN): the section 4
                                                       MUSTs a conforming CA follows that a
                                                       validator can see - HTTPASM_PATH_ERROR_PROFILE
                                                       lists them. Off by default, as OpenSSL's
                                                       X509_V_FLAG_X509_STRICT: real chains break
                                                       some (a public root without a
                                                       subjectKeyIdentifier; private CAs' leaves
                                                       without authorityKeyIdentifier) */
#define HTTPASM_PATH_DEPTH              (1u << 5)   /* (6g) options.depth bounds the intermediates */

/* What a validation is asked (48 octets). */
typedef struct httpasm_path_options {
    int64_t time;                       /* (b): when, in seconds since 1970-01-01T00:00:00Z; every
                                           certificate's validity (and the anchor's) must hold it */
    uint32_t flags;                     /* HTTPASM_PATH_* */
    uint32_t purpose;                   /* an HTTPASM_EKU_* bit (one) the end entity must be good
                                           for, or 0: its extKeyUsage, when present, must hold the
                                           purpose or anyExtendedKeyUsage - and so must every CA's
                                           (and the anchor's) that has one */
    const uint8_t *policies;            /* (c) user-initial-policy-set: OBJECT IDENTIFIERs' whole
                                           DER (06 len contents), one after another; NULL with
                                           policies_length 0 is any-policy. Kept by pointer: the
                                           result's set may point into it */
    size_t policies_length;
    uint32_t depth;                     /* (6g) with HTTPASM_PATH_DEPTH: the most logical
                                           intermediates a path may hold - a self-issued
                                           certificate (a key rollover) is none (0: the end entity
                                           straight under the anchor). A deeper path is
                                           HTTPASM_PATH_ERROR_LENGTH (index -1); path building
                                           goes on to the paths within it (OpenSSL's verify depth,
                                           x509-limbo's max_chain_depth); ignored without the flag */
    uint32_t reserved0;                 /* 0 */
    const httpasm_revocation *revocation;   /* (7a) what each certificate's revocation status is
                                           judged by (CRLs, which certificates, soft or hard), or
                                           NULL: not judged - RFC 5280 6.1.3 (a)(3) left to the
                                           caller. Read during the validation only */
} httpasm_path_options;

/* One policy of a validated path's set (16 octets): an OBJECT IDENTIFIER's contents, in one of
 * the path's certificates or in options->policies. */
typedef struct httpasm_path_policy {
    const uint8_t *id;
    size_t id_length;
} httpasm_path_policy;

/* httpasm_path_result.error: why a path is not valid (6f answers each with its TLS alert). */
#define HTTPASM_PATH_ERROR_NONE          0  /* valid */
#define HTTPASM_PATH_ERROR_MALFORMED     1  /* a certificate does not read, or an extension breaks
                                               the profile (httpasm_certificate_extensions' -1) */
#define HTTPASM_PATH_ERROR_UNSIGNED      2  /* an RFC 9925 unsigned certificate (9925 4: never in a
                                               path) */
#define HTTPASM_PATH_ERROR_ALGORITHM     3  /* signed under an algorithm the library does not
                                               verify (SHA-1 in any role among them - but the
                                               anchor's own self-signature, which is never
                                               verified: httpasm_path_validate) */
#define HTTPASM_PATH_ERROR_SIGNATURE     4  /* the issuer's key did not make the signature */
#define HTTPASM_PATH_ERROR_KEY           5  /* a key of the path the library does not take: a CA's
                                               or (6g) the end entity's of no kind it reads, or
                                               (6g) an RSA key under 2048 bits - the anchor's, a
                                               CA's or the end entity's (NIST SP 800-131A: 1024-bit
                                               RSA has been disallowed for signatures since 2014) */
#define HTTPASM_PATH_ERROR_NOT_YET_VALID 6  /* time before notBefore */
#define HTTPASM_PATH_ERROR_EXPIRED       7  /* time after notAfter */
#define HTTPASM_PATH_ERROR_ISSUER        8  /* the issuer is not the subject above it (7.1) */
#define HTTPASM_PATH_ERROR_NOT_CA        9  /* a certificate that issues another is no CA: no cA
                                               in basicConstraints, or a v1/v2 certificate (6.1.4
                                               (k): no out-of-band means here) */
#define HTTPASM_PATH_ERROR_PATH_LENGTH  10  /* more intermediates than a pathLenConstraint allows */
#define HTTPASM_PATH_ERROR_KEY_USAGE    11  /* a CA's keyUsage without keyCertSign */
#define HTTPASM_PATH_ERROR_NAME         12  /* a name outside a CA's permitted subtrees, or inside
                                               its excluded ones - or (6g) a dNSName or rfc822Name
                                               that is no name of its form (RFC 1034/1123's
                                               preferred syntax with 6e's wildcard; RFC 5321's
                                               Mailbox) under constraints of that form: no subtree
                                               can say where it lies, and the same name read
                                               another way could stand inside an excluded one */
#define HTTPASM_PATH_ERROR_NAME_FORM    13  /* a name of a form a CA constrains that the library
                                               cannot compare (4.2.1.10: process or reject) */
#define HTTPASM_PATH_ERROR_POLICY       14  /* no valid policy where one is required: explicit_policy
                                               reached 0 with an empty policy set */
#define HTTPASM_PATH_ERROR_CRITICAL     15  /* a critical extension the library does not process */
#define HTTPASM_PATH_ERROR_PURPOSE      16  /* an extKeyUsage without the purpose asked */
#define HTTPASM_PATH_ERROR_LENGTH       17  /* no certificate, or more than HTTPASM_PATH_MAX */
#define HTTPASM_PATH_ERROR_WORK         18  /* past a bound: 2^20 (name, constraint) pairs over
                                               the path (6g: names times subtrees, charged before
                                               any comparison), the policy nodes, a name past 8
                                               KiB in canonical form */
#define HTTPASM_PATH_ERROR_DUPLICATE    19  /* one certificate twice in the path (6.1) */

/* httpasm_path_result.flags */
#define HTTPASM_PATH_ANY_POLICY (1u << 0)   /* the policy set is every policy (anyPolicy stayed in
                                               it: RFC 9618 5.5) */

/* A validation's answer (32 octets). */
typedef struct httpasm_path_result {
    int32_t error;                      /* HTTPASM_PATH_ERROR_*: 0 when the path is valid */
    int32_t index;                      /* the certificate it concerns: 0 the end entity ... count -
                                           1 the one the anchor issued, count the anchor; -1 the path
                                           as a whole (its length, a policy set, the work room) */
    const httpasm_path_policy *policies;/* on 0: the user-constrained policy set (RFC 9618 5.5:
                                           policies of the anchor's domain; qualifiers left out,
                                           9618 4.2), in the work room; NULL when it is empty */
    uint32_t policy_count;
    uint32_t flags;                     /* HTTPASM_PATH_ANY_POLICY */
    uint32_t reason;                    /* (7a) HTTPASM_PATH_ERROR_REVOKED: the entry's CRLReason
                                           (0 unspecified, 1 keyCompromise ... 6 certificateHold
                                           ... 10 aACompromise); _REVOCATION_UNKNOWN: an
                                           HTTPASM_REVOCATION_WHY_*; 0 otherwise */
    int32_t ocsp;                       /* (7c) the index in options->revocation->ocsp of the
                                           response whose word the END ENTITY's status took - an
                                           authentic revocation, or the newest current authentic
                                           hold or good (of an older and a newer, the newer's) -;
                                           -1 when its status was judged and none did: no
                                           response named it authentically and currently, the
                                           newest said unknown (the CRLs then decide), or an
                                           authentic CRL's listing overruled a good; -2 when it
                                           was not judged: revocation not asked, the end entity
                                           exempt (RFC 9608 4) or the anchor's own certificate,
                                           or the path failed before it. What a TLS client holds
                                           a stapled response to: it must be the one that
                                           answered (RFC 6066 8) - unless nothing was asked of
                                           it (-2). In a httpasm_chain_result: the valid path's;
                                           -2 without one */
} httpasm_path_result;

/* The work room a path of count certificates needs: 73,024 octets and 512 a certificate (74,560
 * for 3: the policy graph's pool and the policy set's entries are most of it); SIZE_MAX past
 * HTTPASM_PATH_MAX. The same room serves one validation at a time. */
size_t httpasm_path_work(size_t count);

/* Validates the path whose end entity is certificates[0] and whose certificate the anchor issued
 * is certificates[count - 1] (TLS's order: each issued by the next; lengths[i] each one's DER),
 * under options (time, flags, purpose, policies), with the work room work[0..work_size) (any
 * alignment; httpasm_path_work(count) octets). Returns 0 when the path is valid (result's error
 * 0, its policy set filled); -1 when it is not (result->error says why, result->index where; a
 * count of 0 or past HTTPASM_PATH_MAX is HTTPASM_PATH_ERROR_LENGTH, judged before the arguments: an
 * empty path's arrays may be NULL); -2 when work_size is smaller
 * than httpasm_path_work(count), work, anchor, certificates, lengths or options is NULL,
 * options->policies holds anything but OBJECT IDENTIFIERs, or (7b) options->revocation holds
 * more than HTTPASM_REVOCATION_OCSP_MAX OCSP responses or a count without its ocsp or
 * ocsp_lengths array (nothing read; result->error HTTPASM_PATH_ERROR_WORK; result NULL: -2 and
 * nothing written). The
 * certificates, options->policies and the work room must stay as they are while the result's
 * policy set is used. The anchor's own certificate at the top of the path (certificates[count -
 * 1] octet for octet the anchor's DER: a self-issued certificate trusted as itself, or a root a
 * caller put above its path) is not verified: its signature begins the path rather than
 * continuing it (RFC 5280 6.1.1 (d); RFC 9846 4.5.1.2: trust anchors are not validated as part of
 * the chain and may be signed with any algorithm - roots self-signed under SHA-1 are in every
 * system bundle); its validity, extensions and the rest stay its own. */
int httpasm_path_validate(httpasm_path_result *result, const httpasm_trust_anchor *anchor,
                          const uint8_t *const *certificates, const size_t *lengths, size_t count,
                          const httpasm_path_options *options, void *work, size_t work_size);

/* ------------------------------------------------------------------------------------------
 * Path building (M3 step 6d): a valid path from the certificates a peer sent to an anchor of a
 * trust store. They arrive as TLS's certificate_list has them - the end entity first, the rest in
 * any order, with extraneous ones, repeats, the root itself, cross-signed variants (RFC 9846
 * 4.4.2: "implementations SHOULD be prepared to handle potentially extraneous certificates and
 * arbitrary orderings"). The search is RFC 4158's forward direction, depth-first: the path
 * [certificates[0]] grows at its top by the top's issuer. At each top, the store's anchors of the
 * top's issuer name are tried first - each a validation of the path under it
 * (httpasm_path_validate, with the options given) - then the received certificates whose subject
 * is that name are taken into the path in turn, each searched above in full before the next. The
 * first path valid is the answer: the shortest along each branch, anchors coming first.
 *
 * The order of the candidates for one top, anchors among anchors and received among received
 * (RFC 4158 3.5's sorting; ties keep the store's or certificate_list's order):
 *   - 3.5.12: the top's authorityKeyIdentifier keyIdentifier equal to the candidate's
 *     subjectKeyIdentifier first, then candidates where either is absent, then those where they
 *     differ (key identifiers only sort: they never rule out - 3.5.12's NOTE);
 *   - 3.5.4: the time within the candidate's validity before outside it;
 *   - 3.5.1, 3.5.3: a candidate that can issue - a v3 certificate with basicConstraints' cA,
 *     keyCertSign when it has keyUsage, no critical extension the library does not process, the
 *     purpose asked in its extKeyUsage; an anchor: the anchor's own checks (none under
 *     HTTPASM_PATH_ANCHOR_AS_GIVEN) - before one that cannot.
 * A candidate that cannot make a valid path is tried last, not ruled out, so when nothing is
 * valid its validation's error is the answer (3.5.4's NOTE asks for a meaningful error).
 *
 * Loops (RFC 4158 2.4.2, 5.2): a subject name (RFC 5280 7.1), subjectAltName and public key appear
 * once in a path, the anchor's included - a candidate that repeats a certificate of the path, or
 * its name, names and key, is passed over at that top. A received certificate whose DER repeats
 * an earlier one's is passed over everywhere (its searches would be the earlier one's); one after
 * the first that does not read (httpasm_certificate_read, _extensions) or is RFC 9925 unsigned is
 * extraneous - never taken into a path (the end entity's is the answer: MALFORMED, UNSIGNED).
 *
 * The end entity trusted as itself: an anchor whose DER is certificates[0]'s (a self-issued
 * certificate the store holds) ends the path of that certificate alone, validated with
 * HTTPASM_PATH_ANCHOR_AS_GIVEN: checked as an end entity (its validity, critical extensions,
 * purpose, policies; under HTTPASM_PATH_STRICT the profile, its serialNumber and key identifiers
 * included), never as a CA, and its signature not verified - it is the anchor's own, which
 * begins the path (httpasm_path_validate's rule: a root self-signed under SHA-1 is still trusted
 * as itself) - a trusted self-signed certificate is a chain of one, as OpenSSL and Go take it.
 *
 * Names: each received certificate's subject and issuer are canonicalized once
 * (httpasm_name_canonical) and hashed as the store hashes its anchors' subjects, so finding a
 * top's received issuers costs a comparison of 64 bits a certificate; two names of one hash by
 * collision only cost a validation, which refuses the path at the name (ISSUER). A name whose
 * canonical form passes 8 KiB chains to nothing (no anchor's is that long).
 *
 * Bounds (cross-signed certificates can make a peer's paths exponential in number): the paths
 * validated hold HTTPASM_CHAIN_SIGNATURES certificates in all - a validation verifies a signature
 * a certificate at most, the search's dominant cost - and HTTPASM_CHAIN_STEPS received
 * certificates are taken into paths at most (each a pass over the received certificates). Past
 * either the search stops: HTTPASM_PATH_ERROR_WORK. A list holds HTTPASM_CHAIN_MAX certificates
 * and a path HTTPASM_PATH_MAX (what 6c validates): a candidate that would make a path longer is
 * passed over, and when nothing else is found the answer is HTTPASM_PATH_ERROR_LENGTH. The work
 * is the caller's room (httpasm_chain_work); nothing is allocated. Certificates are public:
 * nothing is constant time.
 * ------------------------------------------------------------------------------------------ */

/* The certificates a list may hold (a certificate_list of more is HTTPASM_PATH_ERROR_LENGTH):
 * 64 - x509-limbo's BetterTLS path building sends 36, OpenSSL's default bound on a Certificate
 * message (100 KiB) holds about as many as this. A path takes at most HTTPASM_PATH_MAX of them. */
#define HTTPASM_CHAIN_MAX 64

/* One search's bounds: the certificates the paths validated hold in all (a path of n certificates
 * costs n: up to n signatures verified), and the received certificates taken into paths. */
#define HTTPASM_CHAIN_SIGNATURES 128
#define HTTPASM_CHAIN_STEPS 1024

/* httpasm_path_result.error, beside 6c's: no path from the end entity reaches an anchor of the
 * store. Its index: the received certificate whose issuer was found nowhere - no anchor, no
 * received certificate that is not a loop - at the deepest place the search reached (the first
 * such there). */
#define HTTPASM_PATH_ERROR_UNTRUSTED    20

/* httpasm_path_result.error under HTTPASM_PATH_STRICT (M3 6g): a certificate of the path, or the
 * anchor's, breaks a rule of RFC 5280's profile - the MUSTs of its section 4 that a validator can
 * see on a certificate: a serialNumber that is zero, negative or past 20 octets (4.1.2.2: the
 * path's certificates - an anchor is revoked by its removal, never by serial, and Starfield Root
 * G2's is 0); a CA
 * (cA TRUE) with an empty subject, or an empty subject without a critical subjectAltName
 * (4.1.2.6, 4.2.1.6 - an empty issuer, 4.1.2.4, is httpasm_certificate_read's own refusal,
 * MALFORMED with or without the flag); no authorityKeyIdentifier's keyIdentifier in a
 * certificate of the path that is not self-issued (4.2.1.1 - an anchor is trusted as given, 6.1.1
 * (d), so its own is not judged: a cross-signed anchor needs none); no subjectKeyIdentifier in a
 * CA, the anchor too (4.2.1.2); a
 * certificate that issues (and the anchor) without keyUsage (4.2.1.3) or without a critical
 * basicConstraints (4.2.1.9); keyCertSign without cA, a pathLenConstraint without cA or beside a
 * keyUsage without keyCertSign (4.2.1.9); nameConstraints outside a CA, not critical, or with a
 * dNSName base that is no domain name - a leading or trailing "." (4.2.1.10); policyConstraints
 * or inhibitAnyPolicy not critical (4.2.1.11, 4.2.1.14); authorityKeyIdentifier,
 * subjectKeyIdentifier, subjectDirectoryAttributes, freshestCRL, authorityInfoAccess or
 * subjectInfoAccess critical (4.2.1.1, 4.2.1.2, 4.2.1.8, 4.2.1.15, 4.2.2.1, 4.2.2.2). "Self-issued"
 * is 6.1's: issuer and subject the same name (a root, or a key rollover's certificate). Its
 * index names the certificate. A TLS engine answers it bad_certificate. */
#define HTTPASM_PATH_ERROR_PROFILE      21

/* httpasm_path_result.error with options->revocation (M3 step 7a): a certificate of the path is
 * revoked - an authentic CRL of its scope lists it (its issuer's key made the CRL's signature,
 * the issuer's certificate certifies that key for cRLSign: RFC 10007) with a reason other than
 * certificateHold or removeFromCRL, current or not (revocation is permanent: a stale CRL's listing
 * stands, so an attacker withholding newer CRLs cannot take it back, and an older CRL added after
 * a newer one cannot hide it), or the newest current one that covers it lists it on hold
 * (certificateHold), the newest current delta CRL of its scope first (removeFromCRL there releases
 * a hold). x509-limbo's revocation-date-in-future and -before-not-before: listed is
 * revoked, whatever the revocationDate. result->reason holds the entry's CRLReason, ->index the
 * certificate. A TLS engine answers certificate_revoked. */
#define HTTPASM_PATH_ERROR_REVOKED      22

/* httpasm_path_result.error with options->revocation, without HTTPASM_REVOCATION_SOFT: a
 * certificate's status is undetermined - no current, authentic CRL of the store covers it for
 * every reason (RFC 5280 6.3.3's UNDETERMINED: none of its issuer's, its distribution points'
 * scopes not all covered, stale, of a signature its issuer's key did not make, ...).
 * result->reason says why (HTTPASM_REVOCATION_WHY_*), ->index which certificate. A TLS engine
 * answers certificate_unknown (RFC 9846 6.2: an unspecified issue that makes it unacceptable). */
#define HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN 23

/* A search's answer (64 octets, struct id 64). */
typedef struct httpasm_chain_result {
    httpasm_path_result path;           /* the verdict. On 0: the path found's (its policy set, in the
                                           work room). On -1: why the first path that reached an
                                           anchor is not valid (the most plausible: the candidates
                                           sorted), else LENGTH when a path was cut past
                                           HTTPASM_PATH_MAX, else UNTRUSTED; WORK past a bound;
                                           LENGTH, MALFORMED or UNSIGNED for the list or the end
                                           entity. Its index names a received certificate (0 the end
                                           entity), count for the anchor, -1 the path or the list */
    const httpasm_trust_anchor *anchor; /* on 0: the path's anchor (the store's); (7d) on -1 with a
                                           path that reached an anchor, the anchor of the path the
                                           verdict concerns; NULL otherwise */
    const uint32_t *order;              /* on 0: the path as indices into certificates, from the end
                                           entity (0) up - in the work room; (7d) on -1, the
                                           verdict's path when one reached an anchor (so the next
                                           index up from the one path.index names is its issuer,
                                           or the anchor past the last); NULL otherwise */
    uint32_t length;                    /* the path's certificates (the anchor not counted): on 0,
                                           and on -1 with order */
    uint32_t validations;               /* paths httpasm_path_validate was asked about */
    uint64_t reserved;
} httpasm_chain_result;

/* The work room a search over count received certificates needs: 74,240 octets and 1,664 a
 * certificate up to HTTPASM_PATH_MAX, 512 a certificate past it (111,104 + 512 count; 143,872 at
 * 64) - a slot a certificate for its parts and its names' hashes; for the longest path the list
 * can make, a depth's candidates a certificate and httpasm_path_work's room. SIZE_MAX past
 * HTTPASM_CHAIN_MAX. */
size_t httpasm_chain_work(size_t count);

/* Builds and validates a path from certificates[0] (the end entity) through any of the others to
 * an anchor of store, as above, each path validated under options (6c's: the time, flags, purpose
 * and user-initial-policy-set). Returns 0 when a path is valid (result's path verdict 0, anchor,
 * order and length the path); -1 when none is (result->path says why); -2 when work_size is
 * smaller than httpasm_chain_work(count), or store, certificates, lengths, options or work is
 * NULL, options->policies holds anything but OBJECT IDENTIFIERs, or (7b) options->revocation's
 * OCSP block is one httpasm_path_validate refuses (nothing read; the verdict
 * HTTPASM_PATH_ERROR_WORK, its index -1, as httpasm_path_validate's -2; result NULL: -2 and
 * nothing written). A count of 0 or past
 * HTTPASM_CHAIN_MAX is HTTPASM_PATH_ERROR_LENGTH (-1), judged before the arguments. The result's
 * pointers point into work, store, the certificates and options->policies: they hold while those
 * do. The store is only read - searches over one store may run on any threads at once, each with
 * its own room. Needs about 10 KiB of stack (httpasm_path_validate's, httpasm_name_equal's; (7a)
 * revocation's checks under the validation's frames add less than a kilobyte) - about 12.5 KiB
 * when (7b) OCSP responses are judged: a delegated responder's certificate named byName and
 * checked by the CRLs in a nested check, the deepest (tests/native/stack: 12,664 octets since
 * 7d's second CRL store - the walk across both, rv_next, a frame deeper). */
int httpasm_chain_verify(httpasm_chain_result *result, const httpasm_trust_store *store,
                         const uint8_t *const *certificates, const size_t *lengths, size_t count,
                         const httpasm_path_options *options, void *work, size_t work_size);

/* (7d3) A search in httpasm_chain_verify's place: its contract exactly - the same arguments, the
 * same answers (0, -1 with result->path saying why, -2 refused), the result's pointers into work -
 * with a context first. A TLS configuration's verify (both roles) is one: the engine calls it
 * where it would call httpasm_chain_verify, giving it the configuration's verify_room of work room
 * (or httpasm_chain_work's when larger). httpasm_online_verify (outer library) is the library's
 * own, over an online object. What the engine relies on: the answer and *result alone - after a 0
 * it reads the end entity's extensions itself, never the room, so a search need not be
 * httpasm_chain_verify underneath; result->path.ocsp indexes options->revocation->ocsp as given
 * (the peer's staples, the end entity's first), a response the search adds of its own going after
 * them - Footgun: an end entity's staple outranked by such a response is no longer the one whose
 * word its status took, and the handshake ends bad_certificate_status_response (RFC 6066 8, 7c);
 * any answer but 0 and -1, or a -1 whose path.error is NONE or none the alert table knows, ends
 * the handshake internal_error; result's order and anchor must hold while the connection lives
 * (httpasm_tls13_peer_verified hands them out). */
typedef int (*httpasm_chain_verify_fn)(void *context, httpasm_chain_result *result,
                                       const httpasm_trust_store *store,
                                       const uint8_t *const *certificates, const size_t *lengths,
                                       size_t count, const httpasm_path_options *options,
                                       void *work, size_t work_size);

/* ------------------------------------------------------------------------------------------
 * Service identity (M3 step 6e, RFC 9525): whether an end entity's certificate names the service
 * a client meant to reach. The reference identity is the client's own, built from what it was
 * asked to reach and never from the certificate (9525 6.1.1): a DNS-ID - a domain name, compared
 * label by label ignoring ASCII case (6.3) - or an IP-ID - an address, compared octet for octet,
 * no network matching (6.4). The presented identifiers are subjectAltName's dNSName and iPAddress
 * entries alone: the subject's common name never (9525 2, RFC 9110 4.3.4: a CN-ID MUST NOT be
 * used), so a certificate without subjectAltName names no service. httpasm_chain_verify says
 * whether a path to an anchor is valid; these say whether its end entity is the server meant.
 *
 * Names are in RFC 1034 3.5's preferred name syntax as RFC 1123 2.1 relaxes it: labels of
 * letters, digits and hyphens, neither starting nor ending with a hyphen, 1 to 63 octets, 253 in
 * all, the last not all digits (a top-level label is alphabetic: "8.8.8.8" is an address's text,
 * never a host name); an absolute name's one trailing "." is left out, on either side. A reference
 * that is no such name is the caller's mistake: an internationalized name's U-labels are the
 * caller's to turn into A-labels first (9525 6.3; SNI's HostName carries A-labels, RFC 6066 3),
 * and A-labels compare as ASCII. A presented dNSName that is no such name matches nothing.
 *
 * Wildcards (9525 6.3): "*" as the whole of a presented name's left-most label, once, stands for
 * exactly one label of the reference ("*.example.com" names "www.example.com", not
 * "example.com" nor "a.b.example.com"); a "*" anywhere else ("ba*.example.com",
 * "a.*.example.com", "xn--*-x.example.com") makes the dNSName invalid, ignored (6.3-6). A wildcard
 * over a single label ("*.com") is refused too: its rest is a top-level domain, for which no CA
 * may issue (the CA/Browser Forum's BRs); the Public Suffix List's other entries ("*.co.uk") are
 * not known here. Names are public: nothing is constant time.
 * ------------------------------------------------------------------------------------------ */

/* The end entity's subjectAltName dNSNames against the DNS-ID reference name[0..length). Returns
 * 1 when one matches (the search stops there: 9525 6.2), 0 when none does (none at all, too), -1
 * when extensions is NULL or the reference is no name as above. */
int httpasm_identity_dns(const httpasm_x509_extensions *extensions, const uint8_t *name,
                         size_t length);

/* The end entity's subjectAltName iPAddresses against the IP-ID reference address[0..length) -
 * 4 octets (IPv4) or 16 (IPv6) - octet for octet: an IPv4 address and its IPv4-mapped IPv6 form
 * are two addresses. Returns 1 when one matches, 0 when none does, -1 when extensions or address
 * is NULL or the length is neither 4 nor 16. */
int httpasm_identity_ip(const httpasm_x509_extensions *extensions, const uint8_t *address,
                        size_t length);

/* RFC 9110 4.3.4's reference identity from a URI's host, checked: an IP literal - an IPv4 address
 * (RFC 3986's IPv4address), an IPv6 address bare or in "[...]" (IPv6address) - is an IP-ID
 * (httpasm_identity_ip), any other host a DNS-ID (httpasm_identity_dns). Returns as they do; -1
 * also for a bracketed host that is no IPv6 address, or no host. */
int httpasm_identity_host(const httpasm_x509_extensions *extensions, const uint8_t *host,
                          size_t length);

/* An IP address's text into its octets: RFC 3986's IPv4address (four decimal octets of 0 to 255,
 * no leading zeros) -> 4, address[0..4); IPv6address (RFC 4291 2.2: eight groups of 1 to 4 hex
 * digits, "::" once for one group of zeros or more, the last 32 bits possibly an IPv4address) ->
 * 16; anything else -> -1 (address[0..16) then undefined, nothing past it ever written): brackets,
 * a zone ("%eth0"), signs, spaces and inet_aton's shorthands ("1.2.3", "0x7f.1") are no addresses
 * here. address must hold 16 octets whatever the text; text may be NULL when length is 0. */
int httpasm_ip_parse(uint8_t address[16], const uint8_t *text, size_t length);

/* ------------------------------------------------------------------------------------------
 * Certificate Transparency (M3 step 8a: RFC 6962; RFC 9162's version 2 read): the Signed
 * Certificate Timestamps a server's certificate comes with - in the certificate's own extension
 * (1.3.6.1.4.1.11129.2.4.2: SCTs for its precertificate, which the logs saw before it was
 * issued), in the TLS extension signed_certificate_timestamp and in the stapled OCSP response's
 * single response (1.3.6.1.4.1.11129.2.4.5: SCTs for the certificate itself) - judged against the
 * logs a client trusts and a policy. Each SCT's signature is verified by its log's key over the
 * entry it stands for, rebuilt as parts and never copied: an x509_entry over the certificate's
 * DER; a precert_entry over the SHA-256 of the issuer's SubjectPublicKeyInfo and the certificate's
 * TBSCertificate re-encoded without its SCT list (the precertificate's, RFC 6962 3.2: the
 * extension left out, the lengths around it written again, the [3] dropped when it was the only
 * extension). An SCT stamped after the time judged at is refused (6962 5.2's MUST). Version 2 (RFC
 * 9162: experimental, unused by browsers): TransItems x509_sct_v2 and precert_sct_v2 are read
 * wherever a list holds them and judged against a log the caller names by its OID, over a
 * TimestampedCertificateEntryDataV2 (a precertificate's TBSCertificate without 1.3.101.75). No
 * log list is built in: Chrome's and Apple's lists give each log's key, operator, state and the
 * notAfter interval it accepts. CT data are public: nothing here is constant time, and nothing
 * allocates.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_SCT_V1                  1   /* RFC 6962's (its version octet 0) */
#define HTTPASM_SCT_V2                  2   /* RFC 9162's TransItem: x509_sct_v2 (0x0102) or
                                               precert_sct_v2 (0x0103) */

/* An SCT as read (48 octets, struct id 77): pointers into the list it was read from. */
typedef struct httpasm_sct {
    const uint8_t *log_id;              /* v1: the log's 32-octet id (SHA-256 of its key); v2: its
                                           LogID - the OBJECT IDENTIFIER's contents, 2 to 127 octets */
    uint64_t timestamp;                 /* milliseconds since 1970 */
    const uint8_t *extensions;          /* v1 CtExtensions, v2 sct_extensions: their octets (the
                                           signed entry carries them again) */
    const uint8_t *signature;           /* v1: the digitally-signed signature (ECDSA: an
                                           Ecdsa-Sig-Value's DER); v2: its signature */
    uint16_t log_id_length;             /* 32 for v1 */
    uint16_t extensions_length;
    uint16_t signature_length;
    uint16_t algorithm;                 /* v1: its SignatureAndHashAlgorithm, hash << 8 | signature:
                                           0x0403 (ECDSA, SHA-256) and 0x0401 (RSASSA-PKCS1-v1_5,
                                           SHA-256) are judged; v2: 0 (the log's key names it) */
    uint8_t version;                    /* HTTPASM_SCT_V1, _V2 */
    uint8_t precert;                    /* v2: 1 for precert_sct_v2, 0 for x509_sct_v2; v1: 0 (its
                                           source names the entry) */
    uint8_t reserved[6];
} httpasm_sct;

/* A walk over an SCT list (16 octets, struct id 78). */
typedef struct httpasm_sct_cursor {
    const uint8_t *next;
    const uint8_t *end;
} httpasm_sct_cursor;

/* A cursor over list[0..length): a SignedCertificateTimestampList (RFC 6962 3.3) or a
 * TransItemList (RFC 9162 6.3) - one TLS encoding: a 2-octet length, then the serialized items,
 * each with its own 2-octet length. Returns 0; -1 when the length is not the octets' that follow
 * it, or none follow (both lists are <1..2^16-1>). */
int httpasm_sct_list_init(httpasm_sct_cursor *cursor, const uint8_t *list, size_t length);

/* The list's next item: 1 with an SCT read into sct; 0 at the list's end; 2 for an item this
 * library does not read, passed over - a v1 SCT of a version past 0, a TransItem of another type
 * (an inclusion proof, a tree head), the reserved first octets; -1 when the item is malformed - a
 * length past the list or the item's fields, an empty item, a v2 LogID of a length out of 2..127,
 * octets past the last field - and the walk stops there (every later call -1). A v1 SCT's first
 * octet is its version, 0; a TransItem's first two its type (0x01 0x02, 0x01 0x03). sct is written
 * only for a 1: every length is checked first, so a 0, a 2 or a -1 leaves it as it was. */
int httpasm_sct_next(httpasm_sct_cursor *cursor, httpasm_sct *sct);

/* httpasm_ct_log.state: a log's state in the client's list (Chrome's names: RFC 9162 has none). */
#define HTTPASM_CT_LOG_PENDING          0   /* not yet trusted: its SCTs never count */
#define HTTPASM_CT_LOG_QUALIFIED        1   /* trusted */
#define HTTPASM_CT_LOG_USABLE           2   /* trusted */
#define HTTPASM_CT_LOG_READONLY         3   /* trusted, no longer logging */
#define HTTPASM_CT_LOG_RETIRED          4   /* its SCTs count when stamped before state_since */
#define HTTPASM_CT_LOG_REJECTED         5   /* never trusted: its SCTs never count */

/* A log a client trusts (2,344 octets, struct id 79): the caller fills the "in" fields from its log
 * list, and httpasm_ct_log_init reads the key and fills the rest (a log may be copied after: its
 * key read holds no pointer). Footgun: oid is kept by pointer - it must outlive the log; key is
 * read only at init. */
typedef struct httpasm_ct_log {
    const uint8_t *key;                 /* in: its SubjectPublicKeyInfo's DER - v1: P-256, or RSA of
                                           2,048 bits at least; v2: P-256 or Ed25519 */
    size_t key_length;
    const uint8_t *oid;                 /* in: a v2 log's LogID (its OBJECT IDENTIFIER's contents),
                                           or NULL for a v1 log: a log is one or the other */
    size_t oid_length;
    uint32_t operator_id;               /* in: its operator - the policy counts distinct ones */
    uint32_t state;                     /* in: HTTPASM_CT_LOG_* now */
    int64_t state_since;                /* in: when it entered that state, seconds since 1970, 0
                                           to 9,223,372,036,854,775 (its milliseconds an int64: init
                                           refuses others); a retired log's SCTs count only when
                                           stamped before */
    int64_t accepts_from;               /* in: the notAfter interval [from, until) its certificates
                                           must fall in (a temporal shard's), seconds; 0 and 0: any */
    int64_t accepts_until;
    uint8_t id[32];                     /* out: SHA-256 of key - a v1 SCT's log_id */
    httpasm_public_key public_key;      /* out: key read */
} httpasm_ct_log;

/* Reads log->key into log->public_key and hashes it into log->id. Returns 0; -1 for a key that
 * does not read or is none a log of its version signs with (v1: P-256, RSA of 2,048 bits or more;
 * v2: P-256, Ed25519), an oid of a length out of 2..127, a state past REJECTED, a state_since
 * before 1970 or past 9,223,372,036,854,775 (a retirement there would wrap the comparison with an
 * SCT's milliseconds and let every SCT count), or an interval whose until is not past its from (0
 * and 0 aside) - log->id and log->public_key then undefined. */
int httpasm_ct_log_init(httpasm_ct_log *log);

/* What httpasm_ct_check judges: the end entity, its issuer's key, the SCTs delivered beside it, the
 * time (80 octets, struct id 80). The certificate's own SCTs are read from it. */
typedef struct httpasm_ct_input {
    const uint8_t *certificate;         /* the end entity's DER (it must read) */
    size_t certificate_length;
    const uint8_t *issuer_key;          /* its issuer's SubjectPublicKeyInfo DER: a precertificate's
                                           entry hashes it (NULL: no precert entry verifies) */
    size_t issuer_key_length;
    const uint8_t *tls;                 /* the TLS extension's SignedCertificateTimestampList, or NULL */
    size_t tls_length;
    const uint8_t *ocsp;                /* the stapled response's single response's list
                                           (httpasm_ocsp_single.sct_list), or NULL */
    size_t ocsp_length;
    int64_t time;                       /* now, seconds since 1970: 0 to 9,223,372,036,854,775 (its
                                           milliseconds an int64) - refused otherwise, as a time
                                           whose milliseconds wrap would put no SCT in the future */
    uint64_t reserved;                  /* zero */
} httpasm_ct_input;

/* Where an SCT came from: the entry it stands for. */
#define HTTPASM_SCT_EMBEDDED            1   /* the certificate's own extension: a precert entry (v1) */
#define HTTPASM_SCT_TLS                 2   /* the TLS extension: an x509 entry (v1) */
#define HTTPASM_SCT_OCSP                3   /* the staple's single response: an x509 entry (v1) */

/* One SCT's verdict (httpasm_sct_verify's answer, httpasm_ct_result.why's). */
#define HTTPASM_SCT_VALID               0
#define HTTPASM_SCT_UNKNOWN_LOG         1   /* no log of the list has its id (or its OID) */
#define HTTPASM_SCT_UNSUPPORTED         2   /* a version, an item or an algorithm not judged here */
#define HTTPASM_SCT_FUTURE              3   /* stamped after the time judged at (6962 5.2) */
#define HTTPASM_SCT_LOG_STATE           4   /* its log pending or rejected, or retired before it */
#define HTTPASM_SCT_INTERVAL            5   /* the certificate's notAfter outside its log's interval */
#define HTTPASM_SCT_SIGNATURE           6   /* the signature does not verify over the entry rebuilt
                                               (or the log's key does not make its algorithm) */
#define HTTPASM_SCT_MALFORMED           7   /* the list did not read there: its walk stopped */

/* One SCT judged, from source, for input (its certificate read; its issuer_key for a precert
 * entry): its log found among logs[0..count) - a v1 SCT by id, a v2 by OID - then its timestamp
 * against input->time, its log's state and interval, its signature over its entry rebuilt.
 * Returns HTTPASM_SCT_*; *log (when not NULL) the log found, NULL when none. -1 when sct, input,
 * or the certificate is missing or does not read, source is none of HTTPASM_SCT_EMBEDDED, _TLS and
 * _OCSP, logs is NULL with a count, or input->time is out of its range (*log then untouched). */
int httpasm_sct_verify(const httpasm_sct *sct, int source, const httpasm_ct_input *input,
                       const httpasm_ct_log *logs, size_t count, const httpasm_ct_log **log);

/* A policy: how many valid SCTs, from how many operators (16 octets, struct id 81). Zeros are
 * Chrome's and Apple's numbers: a certificate's own SCTs, 2 for a lifetime of 180 days or less and
 * 3 above it; delivered ones (TLS, OCSP), 2; from 2 distinct operators; one from a log qualified,
 * usable or read-only now. */
typedef struct httpasm_ct_policy {
    uint32_t short_days;                /* a lifetime of at most this many days is short (0: 180) */
    uint8_t short_count;                /* the certificate's own valid SCTs, from distinct logs, a
                                           short-lived one needs (0: 2) */
    uint8_t long_count;                 /* a longer-lived one (0: 3) */
    uint8_t delivered_count;            /* valid TLS and OCSP SCTs from distinct logs (0: 2) */
    uint8_t operators;                  /* distinct operators among them (0: 2) */
    uint32_t flags;                     /* HTTPASM_CT_ANY_LOG: no SCT need come from a log usable now */
    uint32_t reserved;                  /* zero */
} httpasm_ct_policy;

#define HTTPASM_CT_ANY_LOG              1u

/* httpasm_ct_check's verdict. */
#define HTTPASM_CT_COMPLIANT            0
#define HTTPASM_CT_NO_SCTS              1   /* no valid SCT from any source */
#define HTTPASM_CT_TOO_FEW              2   /* fewer valid SCTs from distinct logs than asked */
#define HTTPASM_CT_OPERATORS            3   /* enough, from too few operators */
#define HTTPASM_CT_NOT_CURRENT          4   /* none from a log qualified, usable or read-only now */

#define HTTPASM_CT_MAX                  32  /* SCTs httpasm_ct_check records, at most */

/* httpasm_ct_check's answer (88 octets, struct id 82). */
typedef struct httpasm_ct_result {
    uint32_t verdict;                   /* HTTPASM_CT_*: the embedded rule's failure when the
                                           certificate has valid SCTs of its own, else the delivered
                                           rule's */
    uint32_t count;                     /* SCTs judged and recorded below (the certificate's, then
                                           the TLS extension's, then the staple's), HTTPASM_CT_MAX
                                           at most - those past it are neither read nor judged, so
                                           a peer's lists cannot make a client verify more
                                           signatures than that (a valid SCT past it counts for
                                           nothing) */
    uint32_t embedded;                  /* distinct logs with a valid SCT of the certificate's own */
    uint32_t delivered;                 /* distinct logs with a valid TLS or OCSP SCT */
    uint32_t needed;                    /* the embedded SCTs the certificate's lifetime asks */
    uint32_t operators;                 /* distinct operators behind the rule the verdict reports */
    uint8_t source[HTTPASM_CT_MAX];     /* each recorded SCT's HTTPASM_SCT_EMBEDDED, _TLS, _OCSP */
    uint8_t why[HTTPASM_CT_MAX];        /* its HTTPASM_SCT_* */
} httpasm_ct_result;

/* The certificate's SCTs from every source judged (httpasm_sct_verify each), then the policy
 * (NULL: the defaults) - compliant when the certificate's own valid SCTs, from distinct logs, are
 * as many as its lifetime (notAfter - notBefore) asks, from enough operators, one from a log
 * current now; or else when the delivered ones are (TLS and OCSP together). A log counts once per
 * rule however many SCTs it gave. Returns 0 compliant; -1 not (result says why); -2 refused
 * (result untouched): result, input or the certificate missing or not reading (its extensions
 * too), logs NULL with a count, a reserved field set, input->time out of its range. Stack: about 9 KiB (9,280 octets measured for a real end entity's two P-256 SCTs and an RSA
 * log's: tests/native/stack). */
int httpasm_ct_check(httpasm_ct_result *result, const httpasm_ct_input *input,
                     const httpasm_ct_log *logs, size_t count, const httpasm_ct_policy *policy);

/* ------------------------------------------------------------------------------------------
 * PKCS #12 (RFC 7292) and encrypted private keys (RFC 5958 3), M3 step 5: a .pfx / .p12's key
 * and certificates, and an "ENCRYPTED PRIVATE KEY", opened with a password and handed over as
 * PEM's are - the key as httpasm_private_key_load prepares one, the certificates as
 * httpasm_pem_certificates lists a fullchain.pem's - for httpasm_tls13_server_config_init (or
 * the client's).
 *
 * What opens: integrity by RFC 7292's HMAC (Appendix B's key under SHA-1, SHA-224, SHA-256,
 * SHA-384, SHA-512, SHA-512/224 or SHA-512/256) or RFC 9879's PBMAC1 (PBKDF2's key, an HMAC of
 * the seven), checked before anything is decrypted; privacy by PBES2 (PBKDF2 under any of RFC
 * 8018's PRFs, with AES-128/192/256-CBC, 3DES, DES or RC2), RFC 7292 C's PBEs (3DES of three keys
 * or two, RC2 of 128 or 40 bits) and PBES1 under SHA-1 (DES, RC2) - what OpenSSL, .NET, Windows,
 * Java and macOS wrote in every era. What does not: RC4 (RFC 7292 C's first two), PBES1 over MD2
 * or MD5, public-key integrity (signedData) and privacy (envelopedData): -4.
 *
 * Passwords are UTF-8 text, at most HTTPASM_PKCS12_PASSWORD_MAX (512) octets: PBES2, PBES1 and
 * PBMAC1 take its octets as given (RFC 9879 6: UTF-8, no terminator), RFC 7292's own KDF its
 * BMPString (B.1: UTF-16BE and 00 00, httpasm_pkcs12_password). An empty password is the
 * terminator alone or no octets at all, writers differ (OpenSSL's NULL password): both are tried.
 *
 * Work: a file names its own iteration counts, and a hostile one could ask for billions (a
 * denial of service): every derivation adds iterations x output blocks, and a file past
 * work_max (HTTPASM_PKCS12_WORK_DEFAULT, 4,000,000, when 0) is refused (-5) before the excess is
 * spent. Secrets - the password, derived keys, decrypted contents - are handled in constant time
 * and wiped from every buffer of the library's before it returns.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_PKCS12_PASSWORD_MAX     512u        /* a password's UTF-8 octets, at most */
#define HTTPASM_PKCS12_KDF_PASSWORD_MAX 1026u       /* httpasm_pkcs12_kdf's (BMPString) password */
#define HTTPASM_PKCS12_KDF_SALT_MAX     512u        /* a salt's octets, at most */
#define HTTPASM_PKCS12_KEY_MAX          16384u      /* an encrypted key's octets, at most */
#define HTTPASM_PKCS12_CHAIN_MAX        16u         /* certificates ordered into the key's chain */
#define HTTPASM_PKCS12_WORK_DEFAULT     4000000u    /* the KDF work allowed when work_max is 0 */

#define HTTPASM_PKCS12_ALLOW_NO_MAC 1u  /* flags: a file without MacData reads - footgun: nothing
                                           then shows the file is the one its writer wrote */

#define HTTPASM_PKCS12_MAC_NONE   0u    /* mac: none (HTTPASM_PKCS12_ALLOW_NO_MAC) */
#define HTTPASM_PKCS12_MAC_HMAC   1u    /* RFC 7292's HMAC under Appendix B's key (mac_hash: its hash) */
#define HTTPASM_PKCS12_MAC_PBMAC1 2u    /* RFC 9879's PBMAC1 (mac_hash: messageAuthScheme's hash) */

/* encryptions: the schemes decrypted, as bits */
#define HTTPASM_PKCS12_ENC_PBES2_AES   0x001u  /* PBES2 with AES-128/192/256-CBC-Pad */
#define HTTPASM_PKCS12_ENC_PBES2_DES3  0x002u  /* PBES2 with des-EDE3-CBC */
#define HTTPASM_PKCS12_ENC_PBES2_DES   0x004u  /* PBES2 with desCBC */
#define HTTPASM_PKCS12_ENC_PBES2_RC2   0x008u  /* PBES2 with rc2CBC */
#define HTTPASM_PKCS12_ENC_P12_3DES    0x010u  /* pbeWithSHAAnd3-KeyTripleDES-CBC */
#define HTTPASM_PKCS12_ENC_P12_2DES    0x020u  /* pbeWithSHAAnd2-KeyTripleDES-CBC */
#define HTTPASM_PKCS12_ENC_P12_RC2_128 0x040u  /* pbeWithSHAAnd128BitRC2-CBC */
#define HTTPASM_PKCS12_ENC_P12_RC2_40  0x080u  /* pbewithSHAAnd40BitRC2-CBC (a 40-bit key: no secrecy) */
#define HTTPASM_PKCS12_ENC_PBES1_DES   0x100u  /* pbeWithSHA1AndDES-CBC */
#define HTTPASM_PKCS12_ENC_PBES1_RC2   0x200u  /* pbeWithSHA1AndRC2-CBC */

/* httpasm_pkcs12_load's room, arrays, policy and report (88 octets, struct id 57). */
typedef struct httpasm_pkcs12 {
    uint8_t *room;                  /* in: the certificates' DER and the decryption's work space */
    size_t capacity;                /* in: room's octets, 3 x the file's at least; out on -3: that */
    const uint8_t **certificates;   /* in: room for count pointers; out: each certificate's DER */
    size_t *lengths;                /* in: room for count lengths; out: theirs */
    size_t count;                   /* in: the arrays' entries; out: the certificates found */
    size_t chain;                   /* out: how many of them, from the first, are the key's chain */
    uint64_t work_max;              /* in: the KDF work the file may ask for (0: the default) */
    uint64_t work;                  /* out: the KDF work done */
    uint32_t flags;                 /* in: HTTPASM_PKCS12_ALLOW_NO_MAC, or 0 */
    uint32_t mac;                   /* out: HTTPASM_PKCS12_MAC_* */
    uint32_t mac_hash;              /* out: its hash (HTTPASM_HASH_*) */
    uint32_t encryptions;           /* out: HTTPASM_PKCS12_ENC_* decrypted */
    uint32_t keys;                  /* out: key bags met (the first is the one loaded) */
    uint32_t skipped;               /* out: bags passed over: CRLs, secrets, other certificate
                                       types, bag types this library does not know */
} httpasm_pkcs12;

/* Opens a PKCS #12 file (pfx[0..length), DER or BER) with the password: the MAC verified first,
 * then every SafeContents read (decrypted where it is encrypted), the first key bag's key
 * prepared into key (NULL: keys counted, not decrypted), and every X.509 certificate's DER
 * copied into p12->room and listed in p12->certificates and p12->lengths: the key's certificate
 * first (the first whose public key is the key's, one whose localKeyId is also the key's
 * preferred), then its issuer, that one's issuer and on (RFC 5280 7.1's name comparison; up to
 * HTTPASM_PKCS12_CHAIN_MAX, ending at a self-issued one or one whose issuer is not in the file)
 * - p12->chain says how many - then the file's other certificates in its order. Without a key,
 * or without the key's certificate, the file's order and chain 0. The certificates are read
 * only as far as the ordering needs; the configuration's init judges them.
 * The room: at least 3 x length octets - the certificates first, then two work areas, each
 * length long, both wiped before return (a decrypted SafeContents may hold a key in the clear).
 * Returns the key's kind (HTTPASM_KEY_*); 0 when the file holds no key (a trust store's .p12)
 * or key is NULL; -1 malformed (any structure, a password over 512 octets or not UTF-8, a key the
 * loader refuses, a flag the library does not know, NULL room or arrays); -2 the wrong password
 * (the MAC differs; or a decryption's padding, or a plaintext that is no key, without one);
 * -3 the room under 3 x length (p12->capacity then says it) or the arrays shorter than the
 * certificates (p12->count then says how many: call again - the work is done again); -4 an
 * algorithm or mode this library lacks (above); -5 the work past p12->work_max, or a file
 * without MacData and no HTTPASM_PKCS12_ALLOW_NO_MAC. On a negative answer key is all zeros and
 * chain 0; p12->work, mac, mac_hash, encryptions, keys and skipped say how far it went. Needs
 * about 125 KiB of stack (its 24 KiB and the key loader's under it), touched a page at a time. */
int httpasm_pkcs12_load(httpasm_pkcs12 *p12, httpasm_private_key *key, const uint8_t *pfx,
                        size_t length, const uint8_t *password, size_t password_length);

/* Loads a private key file decrypting it with the password: an unencrypted one loads as
 * httpasm_private_key_load loads it (the password unused); an EncryptedPrivateKeyInfo - DER, or
 * PEM's "ENCRYPTED PRIVATE KEY" (other blocks before it passed over) - is decrypted by the
 * schemes above (OpenSSL's `pkcs8 -topk8` of every era, .NET's ExportEncryptedPkcs8PrivateKey,
 * Java's) under HTTPASM_PKCS12_WORK_DEFAULT, its plaintext (16 KiB at most) loaded and wiped.
 * Returns the kind; -1 malformed (or the loader's refusal of an unencrypted file); -2 the wrong
 * password (a padding refused, or a plaintext that is no key - a wrong key's padding passes by
 * chance once in 256); -4 unsupported; -5 the work past the default. On any negative answer key
 * is all zeros. Needs about 125 KiB of stack, touched a page at a time. */
int httpasm_private_key_load_encrypted(httpasm_private_key *key, const uint8_t *data, size_t length,
                                       const uint8_t *password, size_t password_length);

/* RFC 7292 Appendix B's key derivation: out[0..length) from a password - its BMPString octets
 * with the terminator, as httpasm_pkcs12_password makes them - the salt and iteration count,
 * under hash (HTTPASM_HASH_SHA1 ... HTTPASM_HASH_SHA512_256) for purpose id (1 a key, 2 an IV, 3
 * a MAC key: B.3). The iterations are one compression each (the digest in a block of constant
 * padding), the first hash D || I's blocks. Constant time in the password and salt octets (their
 * lengths and the count are public); every buffer that held them is wiped. Returns 0, or -1 for
 * an unknown hash or id, 0 iterations, length 0, a password over 1,026 octets or a salt over 512
 * (nothing written). Slow on purpose (the count is a guess's cost). */
int httpasm_pkcs12_kdf(int hash, int id, const uint8_t *password, size_t password_length,
                       const uint8_t *salt, size_t salt_length, uint64_t iterations,
                       uint8_t *out, size_t length);

/* PBKDF1 under SHA-1 (RFC 8018 5.1) with PBES1's sizes: out = T_c's first 16 octets (a DES key,
 * then its IV), T_1 = SHA-1(password || salt), T_i = SHA-1(T_(i-1)). Constant time in the
 * password and salt; its frame wiped. Returns 0, or -1 for 0 iterations (nothing written). */
int httpasm_pbkdf1_sha1(const uint8_t *password, size_t password_length, const uint8_t salt[8],
                        uint64_t iterations, uint8_t out[16]);

/* RFC 7292 B.1's password from UTF-8 text: each character's UTF-16 code units big-endian (past
 * U+FFFF its surrogate pair, as OpenSSL and .NET write it), then 00 00. Returns the octets
 * written (2 for an empty password), or -1 for a capacity under 2 * length + 2, or text that is
 * not UTF-8 (an octet no sequence starts with, a cut or broken sequence, an overlong form, a
 * surrogate, past U+10FFFF) - out then wiped. No branch or address depends on a code point;
 * the characters' UTF-8 and UTF-16 lengths (the password's shape) steer the position. */
int64_t httpasm_pkcs12_password(uint8_t *out, size_t capacity, const uint8_t *utf8, size_t length);

/* (M3 step 7d) The certificates of a certs-only CMS message (RFC 5652's SignedData without a
 * signer: the ".p7c" a CA publishes), what an authority information access's caIssuers may hold
 * besides one DER certificate (RFC 5280 4.2.2.1: "a collection of certificates in a BER or DER
 * encoded 'certs-only' CMS message"). in[0..length) must be one ContentInfo exactly, BER as the
 * sender chose it (indefinite lengths too): contentType id-signedData; SignedData's version 0 to
 * 5, digestAlgorithms and signerInfos SETs (their members not read: nothing here verifies a
 * signature - a certs-only message has none - and every certificate is judged where a path uses
 * it), encapContentInfo a SEQUENCE starting with an OBJECT IDENTIFIER, the optional certificates
 * [0] and crls [1] in their order, nothing after signerInfos. Every member of the CertificateSet
 * must be an element; each that is a Certificate reading whole as DER (httpasm_certificate_read:
 * a signature covers DER octets, so one encoded otherwise could never be validated) is one of
 * the answer's, in the set's order - attribute certificates and other choices passed over. The
 * first capacity of them are written to certificates[] and lengths[] (pointers into in; the
 * arrays may be NULL with capacity 0, to count). Returns how many the message holds, whatever
 * capacity is; -1 when it is malformed, nothing written (the structure and every member are read
 * before the first certificate is written). No allocation; certificates are public: nothing is
 * constant time. */
int64_t httpasm_pkcs7_certificates(const uint8_t *in, size_t length, const uint8_t **certificates,
                                   size_t *lengths, size_t capacity);

/* ------------------------------------------------------------------------------------------
 * TLS 1.3 (RFC 9846): the key schedule (7.1-7.5) and the record layer (5). The handshake that
 * chains them is built on these; they are usable alone (tests, a QUIC stack's own labels).
 * Hashes are HTTPASM_HASH_SHA256 or HTTPASM_HASH_SHA384; labels are given without the
 * "tls13 " prefix HKDF-Expand-Label adds.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_TLS_AES_128_GCM_SHA256       0x1301  /* RFC 9846 9.1's MUST */
#define HTTPASM_TLS_AES_256_GCM_SHA384       0x1302
#define HTTPASM_TLS_CHACHA20_POLY1305_SHA256 0x1303

#define HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC 20    /* ContentType (5.1) */
#define HTTPASM_TLS_CONTENT_ALERT              21
#define HTTPASM_TLS_CONTENT_HANDSHAKE          22
#define HTTPASM_TLS_CONTENT_APPLICATION_DATA   23

/* AlertDescription (6): the record layer answers minus one of these where the connection must
 * end with that alert. */
#define HTTPASM_TLS_ALERT_CLOSE_NOTIFY            0
#define HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE      10
#define HTTPASM_TLS_ALERT_BAD_RECORD_MAC          20
#define HTTPASM_TLS_ALERT_RECORD_OVERFLOW         22
#define HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE       40
#define HTTPASM_TLS_ALERT_BAD_CERTIFICATE         42
#define HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE 43
#define HTTPASM_TLS_ALERT_CERTIFICATE_REVOKED     44
#define HTTPASM_TLS_ALERT_CERTIFICATE_EXPIRED     45
#define HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN     46
#define HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER       47
#define HTTPASM_TLS_ALERT_UNKNOWN_CA              48
#define HTTPASM_TLS_ALERT_ACCESS_DENIED           49
#define HTTPASM_TLS_ALERT_DECODE_ERROR            50
#define HTTPASM_TLS_ALERT_DECRYPT_ERROR           51
#define HTTPASM_TLS_ALERT_PROTOCOL_VERSION        70
#define HTTPASM_TLS_ALERT_INSUFFICIENT_SECURITY   71
#define HTTPASM_TLS_ALERT_INTERNAL_ERROR          80
#define HTTPASM_TLS_ALERT_INAPPROPRIATE_FALLBACK  86
#define HTTPASM_TLS_ALERT_USER_CANCELED           90
#define HTTPASM_TLS_ALERT_NO_RENEGOTIATION        100   /* (M3 step 9, RFC 5246 7.2.2) TLS 1.2's, always a warning: the
                                                           engine's answer to a renegotiation request (it never
                                                           renegotiates; RFC 5746 4.2, 4.4) - none after our close_notify */
#define HTTPASM_TLS_ALERT_MISSING_EXTENSION       109
#define HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION   110
#define HTTPASM_TLS_ALERT_UNRECOGNIZED_NAME       112
#define HTTPASM_TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE 113
#define HTTPASM_TLS_ALERT_UNKNOWN_PSK_IDENTITY    115
#define HTTPASM_TLS_ALERT_CERTIFICATE_REQUIRED    116
#define HTTPASM_TLS_ALERT_GENERAL_ERROR           117
#define HTTPASM_TLS_ALERT_NO_APPLICATION_PROTOCOL 120

#define HTTPASM_TLS_RECORD_HEADER  5        /* type, legacy_record_version, length */
#define HTTPASM_TLS_PLAINTEXT_MAX  16384    /* 2^14: a record's content at most (5.1) */
#define HTTPASM_TLS_INNER_MAX      16385    /* TLSInnerPlaintext at most: the content and its type (5.4) */
#define HTTPASM_TLS_CIPHERTEXT_MAX 16640    /* 2^14 + 256: a protected record's fragment at most (5.2) */
#define HTTPASM_TLS_TAG            16       /* every suite's AEAD tag */
#define HTTPASM_TLS_GCM_RECORDS    23726566 /* floor(2^24.5): AES-GCM's records under one key (5.5) */

/* HKDF-Extract(salt, IKM) into secret[0..Hash.length) (7.1). An IKM of no octets is TLS's "0":
 * Hash.length zeros (the master secret's, and an early secret's without a PSK); no salt is
 * HKDF's default, the same zeros. Returns 0, or -1 for an unknown hash (nothing written). */
int httpasm_tls13_extract(int hash, const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                          size_t ikm_length, uint8_t *secret);

/* HKDF-Expand-Label(Secret, Label, Context, Length) (7.1): HKDF-Expand over HkdfLabel { uint16
 * Length, "tls13 " + Label, Context } into out[0..length); secret holds Hash.length octets and
 * must not overlap out, nor may the context. Returns 0, or -1 (nothing written) for an unknown
 * hash, a label empty or over 249 octets, a context over 255, or a length over 255 *
 * Hash.length. */
int httpasm_tls13_expand_label(int hash, const uint8_t *secret, const uint8_t *label,
                               size_t label_length, const uint8_t *context, size_t context_length,
                               uint8_t *out, size_t length);

/* Derive-Secret(Secret, Label, Messages) (7.1) into out[0..Hash.length), the caller having
 * hashed the messages into transcript_hash (Hash.length octets); NULL is the hash of none,
 * Hash(""): the "derived" steps and the exporter's. Returns 0, or -1 as expand_label refuses. */
int httpasm_tls13_derive_secret(int hash, const uint8_t *secret, const uint8_t *label,
                                size_t label_length, const uint8_t *transcript_hash, uint8_t *out);

/* A Finished message's verify_data (4.5.3): HMAC(HKDF-Expand-Label(base_key, "finished", "",
 * Hash.length), transcript_hash), Hash.length octets; base_key is the sender's handshake (or,
 * after the handshake, application) traffic secret. Compare what was received with this in
 * constant time. Returns 0, or -1 for an unknown hash. */
int httpasm_tls13_finished(int hash, const uint8_t *base_key, const uint8_t *transcript_hash,
                           uint8_t *verify_data);

/* application_traffic_secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "",
 * Hash.length) (7.2) into next (not overlapping secret); wipe the old one once its keys are
 * made. Returns 0, or -1 for an unknown hash. */
int httpasm_tls13_update_secret(int hash, const uint8_t *secret, uint8_t *next);

/* TLS-Exporter(label, context, length) (7.5) from the exporter_master_secret (or the early
 * exporter's, by a separate call: 7.5's separate interface): HKDF-Expand-Label(Derive-Secret(
 * secret, label, ""), "exporter", Hash(context), length). No context and an empty one give the
 * same value. Returns 0, or -1 as expand_label refuses the label or the length. */
int httpasm_tls13_export(int hash, const uint8_t *exporter_secret, const uint8_t *label,
                         size_t label_length, const uint8_t *context, size_t context_length,
                         uint8_t *out, size_t length);

/* One direction's record protection under one traffic secret (1056 octets): the suite, the
 * write key made ready for its AEAD, the IV, the sequence number. Its octets are a secret:
 * wipe it when done (explicit_bzero). */
typedef struct httpasm_tls13_record_key {
    uint32_t suite;                     /* HTTPASM_TLS_* */
    uint32_t limit;                     /* TLSInnerPlaintext's octets at most: 2^14 + 1, or lower
                                           for record_size_limit (RFC 8449), set after init */
    uint64_t sequence;                  /* the next record's (5.3) */
    uint8_t iv[12];
    uint32_t reserved;
    union {
        httpasm_aes_gcm_key gcm;
        uint8_t chacha20[32];
    } aead;
} httpasm_tls13_record_key;

/* The record at the start of in[0..length) (5.1): its whole length (the 5-octet header and the
 * fragment) when all of it is there; 0 when more octets are needed; or
 * -HTTPASM_TLS_ALERT_RECORD_OVERFLOW for a fragment longer than a TLS 1.3 record carries
 * (2^14 + 256 octets for application_data, 2^14 for the other types). The type's value and
 * the legacy version are not judged (the engine knows what it may receive). */
int64_t httpasm_tls_record_length(const uint8_t *in, size_t length);

/* Makes a record key from a traffic secret (Hash.length octets of the suite's hash) under
 * suite: key and IV by 7.3's labels, sequence 0, limit 2^14 + 1. Returns 0, or -1 for an
 * unknown suite (key then all zeros). */
int httpasm_tls13_record_key_init(httpasm_tls13_record_key *key, int suite,
                                  const uint8_t *traffic_secret);

/* Seals one record into out[0..capacity): header, AEAD of content || content_type || padding
 * zeros, tag; the sequence number advances. content may be out + 5 (built in place) or must
 * not overlap out. Returns the record's length; -1 (nothing written) for content_type 0,
 * content over 2^14 octets, TLSInnerPlaintext over key->limit or a record over capacity; -2
 * when the key has sealed all its AEAD may (AES-GCM's 2^24.5 records, 5.5): KeyUpdate first. */
int64_t httpasm_tls13_seal(httpasm_tls13_record_key *key, int content_type,
                           const uint8_t *content, size_t length, size_t padding, uint8_t *out,
                           size_t capacity);

/* Opens one record, record[0..length) as httpasm_tls_record_length framed it, in place: the
 * content is then record[5 ..) and *content_type its type, and the sequence number advances.
 * Returns the content's length; or minus the alert to end the connection with:
 * UNEXPECTED_MESSAGE (an outer type other than application_data, or a plaintext of zeros only),
 * DECODE_ERROR (the header's length is not length - 5), RECORD_OVERFLOW (a fragment over 2^14 +
 * 256, or TLSInnerPlaintext over key->limit), BAD_RECORD_MAC (the tag does not verify: the
 * fragment is then zeros), INTERNAL_ERROR (the sequence number would wrap). */
int64_t httpasm_tls13_open(httpasm_tls13_record_key *key, uint8_t *record, size_t length,
                           uint8_t *content_type);

/* ------------------------------------------------------------------------------------------
 * TLS 1.2's record layer and key schedule (M3 step 9a; RFC 5246 6.2.3.3, 6.3, 7.4.9, RFC 7627 4,
 * RFC 5288 3, RFC 7905 2) under the six suites the engine speaks: ECDHE with each of TLS 1.3's
 * AEADs, one suite per certificate kind. A TLS 1.2 record key is httpasm_tls13_record_key: .suite
 * the TLS 1.2 code, .iv AES-GCM's 4-octet salt (the rest zero) or ChaCha20-Poly1305's 12-octet IV,
 * .limit the plaintext's octets at most (2^14; RFC 8449 4 counts a TLS 1.2 record_size_limit so),
 * .sequence the next record's number. TLS 1.2 cannot rekey (the engine refuses renegotiation): a
 * key's last record ends its connection.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256       0xC02B  /* RFC 5289: PRF SHA-256 */
#define HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256         0xC02F
#define HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384       0xC02C  /* PRF SHA-384 */
#define HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384         0xC030
#define HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 0xCCA9  /* RFC 7905: PRF SHA-256 */
#define HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256   0xCCA8

#define HTTPASM_TLS12_CIPHERTEXT_MAX 18432  /* 2^14 + 2048: a TLS 1.2 record's fragment at most (6.2.3) */
#define HTTPASM_TLS12_EXPLICIT_NONCE 8      /* AES-GCM's nonce_explicit in each record (RFC 5288 3) */
#define HTTPASM_TLS12_MASTER         48     /* the master secret's octets (8.1) */
#define HTTPASM_TLS12_VERIFY_DATA    12     /* a Finished's verify_data (7.4.9) */

/* The TLS 1.2 record at the start of in[0..length): its whole length when all of it is there; 0
 * when more octets are needed; or -HTTPASM_TLS_ALERT_RECORD_OVERFLOW for a fragment over 2^14 +
 * 2048 octets, a protected record's bound of any type (6.2.3; httpasm_tls12_open holds the
 * plaintext to 2^14). A plaintext record is bound tighter, 2^14 (6.2.1): httpasm_tls_record_length's
 * rule for handshake and alert records, which a receiver applies before the keys are on. The
 * type and version are not judged here. */
int64_t httpasm_tls12_record_length(const uint8_t *in, size_t length);

/* A TLS 1.2 record key under suite (one of the six) from the key block's parts: write_key (16
 * octets for AES-128-GCM, 32 otherwise) and write_iv (4 octets of salt under AES-GCM, 12 under
 * ChaCha20-Poly1305); sequence 0, limit 2^14. Returns 0, or -1 for any other suite - a TLS 1.3
 * suite's code among them (the key then all zeros, which seal and open refuse). Usually made by
 * httpasm_tls12_record_keys. */
int httpasm_tls12_record_key_init(httpasm_tls13_record_key *key, int suite, const uint8_t *write_key,
                                  const uint8_t *write_iv);

/* Seals one TLS 1.2 record into out[0..capacity): the header (content_type, 0x0303, the
 * fragment's length), under AES-GCM the explicit nonce - the key's sequence number, big-endian,
 * so a key never repeats one - then the content sealed under the additional data of 6.2.3.3
 * (sequence number, type, version, length) and the tag; the sequence number advances. content
 * may lie where the record carries it (out + 5, + 8 more under AES-GCM: built in place) or must
 * not overlap out. Returns the record's length (5 + 8 under AES-GCM + length + 16); -1 (nothing
 * written) for content_type 0 or over 255, content over key->limit or 2^14 octets, a record over
 * capacity, or a key no suite made; -2 when the key has sealed every record its AEAD may - AES-
 * GCM's floor(2^24.5) (RFC 9325 4.4), ChaCha20-Poly1305's sequence numbers (6.1: they do not wrap)
 * - and the connection must end. */
int64_t httpasm_tls12_seal(httpasm_tls13_record_key *key, int content_type, const uint8_t *content,
                           size_t length, uint8_t *out, size_t capacity);

/* Opens one TLS 1.2 record, record[0..length) as httpasm_tls12_record_length framed it, in place:
 * *content is then the plaintext (record + 5, + 8 under AES-GCM), its type record[0], and the
 * sequence number advances. Returns the plaintext's length; or minus the alert to end the
 * connection with: DECODE_ERROR (length under 5, or the header's length is not length - 5),
 * RECORD_OVERFLOW (a fragment over 2^14 + 2048, or a plaintext over key->limit), BAD_RECORD_MAC
 * (a fragment too short for the nonce and tag, or a tag that does not verify: the ciphertext's
 * place then zeros), INTERNAL_ERROR (a key no suite made, or a sequence number that would
 * wrap). The type and version are not judged here - the version's two octets enter the
 * additional data as the record has them, so a record whose version was changed does not
 * verify. *content is written on success only and must not be NULL. */
int64_t httpasm_tls12_open(httpasm_tls13_record_key *key, uint8_t *record, size_t length,
                           uint8_t **content);

/* The extended master secret (RFC 7627 4): master[0..48) = PRF(pre_master_secret, "extended
 * master secret", session_hash) under hash's PRF - HTTPASM_HASH_SHA256 (session_hash 32 octets)
 * or HTTPASM_HASH_SHA384 (48: the AES-256-GCM suites). The session hash is the handshake's
 * transcript through ClientKeyExchange, hashed by the suite's PRF hash (RFC 7627 3). The engine
 * requires the extension both ways, so RFC 5246 8.1's master secret over the randoms is not
 * offered. master must not overlap session_hash; it may overlap premaster. Returns 0, or -1 for
 * any other hash (nothing written). */
int httpasm_tls12_master_secret(int hash, const uint8_t *premaster, size_t premaster_length,
                                const uint8_t *session_hash, uint8_t master[HTTPASM_TLS12_MASTER]);

/* A Finished message's verify_data (RFC 5246 7.4.9): verify_data[0..12) = PRF(master_secret,
 * "server finished" when server is not 0, else "client finished", transcript_hash), the hash of
 * the handshake's messages before this Finished (hash: HTTPASM_HASH_SHA256 or _SHA384, the
 * suite's). Compare what was received with these octets in constant time. verify_data must not
 * overlap transcript_hash. Returns 0, or -1 for any other hash (nothing written). */
int httpasm_tls12_finished(int hash, const uint8_t master[HTTPASM_TLS12_MASTER], int server,
                           const uint8_t *transcript_hash, uint8_t verify_data[HTTPASM_TLS12_VERIFY_DATA]);

/* Both directions' record keys (RFC 5246 6.3): the key block = PRF(master_secret, "key
 * expansion", server_random + client_random) under the suite's PRF, cut into client_write_key,
 * server_write_key, client_write_IV and server_write_IV (no MAC keys: 6.2.3.3), each pair made a
 * key by httpasm_tls12_record_key_init - *client the client's records (a server reads with it),
 * *server the server's. The keys must not overlap each other or the inputs. Returns 0, or -1 for
 * any other suite (both keys then all zeros). The key block is wiped; the keys are secrets: wipe
 * them when done. */
int httpasm_tls12_record_keys(int suite, const uint8_t master[HTTPASM_TLS12_MASTER],
                              const uint8_t client_random[32], const uint8_t server_random[32],
                              httpasm_tls13_record_key *client, httpasm_tls13_record_key *server);

/* The handshake messages (RFC 9846 4): read strictly and in place (pointers into the octets
 * given, valid while they are). Each reader answers 0 or minus the alert the handshake must end
 * with; what needs the other side's messages (a suite that was not offered, an extension that
 * was not asked for) is the engine's to judge. */
#define HTTPASM_TLS_CLIENT_HELLO         1      /* HandshakeType */
#define HTTPASM_TLS_SERVER_HELLO         2
#define HTTPASM_TLS_NEW_SESSION_TICKET   4
#define HTTPASM_TLS_END_OF_EARLY_DATA    5
#define HTTPASM_TLS_ENCRYPTED_EXTENSIONS 8
#define HTTPASM_TLS_CERTIFICATE          11
#define HTTPASM_TLS_CERTIFICATE_REQUEST  13
#define HTTPASM_TLS_CERTIFICATE_VERIFY   15
#define HTTPASM_TLS_FINISHED             20
#define HTTPASM_TLS_KEY_UPDATE           24
#define HTTPASM_TLS_COMPRESSED_CERTIFICATE 25   /* RFC 8879 4: a Certificate compressed (4g) */
#define HTTPASM_TLS_MESSAGE_HASH         254

/* The messages an extension may appear in: the columns of RFC 9846 4.3's table, as bits. */
#define HTTPASM_TLS_IN_CH  1                    /* ClientHello */
#define HTTPASM_TLS_IN_SH  2                    /* ServerHello */
#define HTTPASM_TLS_IN_EE  4                    /* EncryptedExtensions */
#define HTTPASM_TLS_IN_CT  8                    /* a Certificate entry */
#define HTTPASM_TLS_IN_CR  16                   /* CertificateRequest */
#define HTTPASM_TLS_IN_NST 32                   /* NewSessionTicket */
#define HTTPASM_TLS_IN_HRR 64                   /* HelloRetryRequest */
#define HTTPASM_TLS_IN_SH12 128                 /* (M3 step 9) a TLS 1.2 ServerHello: the
                                                 * extensions TLS 1.2's documents let a server
                                                 * answer with (TLS 1.3's own there, key_share
                                                 * and the rest: illegal_parameter) */

/* The extensions the library knows, by index into httpasm_tls_extensions (the type in each
 * comment). TLS 1.2's own are known so that a TLS 1.3 answer carrying one is refused (they
 * stand in a ClientHello only). */
#define HTTPASM_TLS_EXT_SERVER_NAME               0   /* 0, RFC 6066 */
#define HTTPASM_TLS_EXT_MAX_FRAGMENT_LENGTH       1   /* 1 */
#define HTTPASM_TLS_EXT_STATUS_REQUEST            2   /* 5 */
#define HTTPASM_TLS_EXT_SUPPORTED_GROUPS          3   /* 10 */
#define HTTPASM_TLS_EXT_EC_POINT_FORMATS          4   /* 11, TLS 1.2 */
#define HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS      5   /* 13 */
#define HTTPASM_TLS_EXT_USE_SRTP                  6   /* 14 */
#define HTTPASM_TLS_EXT_HEARTBEAT                 7   /* 15 */
#define HTTPASM_TLS_EXT_ALPN                      8   /* 16, RFC 7301 */
#define HTTPASM_TLS_EXT_SCT                       9   /* 18, RFC 6962 */
#define HTTPASM_TLS_EXT_CLIENT_CERTIFICATE_TYPE   10  /* 19 */
#define HTTPASM_TLS_EXT_SERVER_CERTIFICATE_TYPE   11  /* 20 */
#define HTTPASM_TLS_EXT_PADDING                   12  /* 21, RFC 7685 */
#define HTTPASM_TLS_EXT_ENCRYPT_THEN_MAC          13  /* 22, TLS 1.2 */
#define HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET    14  /* 23, TLS 1.2 */
#define HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE      15  /* 27, RFC 8879 */
#define HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT         16  /* 28, RFC 8449 */
#define HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL      17  /* 34, RFC 9345 */
#define HTTPASM_TLS_EXT_SESSION_TICKET            18  /* 35, TLS 1.2 */
#define HTTPASM_TLS_EXT_SUPPORTED_EKT_CIPHERS     19  /* 39 */
#define HTTPASM_TLS_EXT_PRE_SHARED_KEY            20  /* 41 */
#define HTTPASM_TLS_EXT_EARLY_DATA                21  /* 42 */
#define HTTPASM_TLS_EXT_SUPPORTED_VERSIONS        22  /* 43 */
#define HTTPASM_TLS_EXT_COOKIE                    23  /* 44 */
#define HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES    24  /* 45 */
#define HTTPASM_TLS_EXT_CERTIFICATE_AUTHORITIES   25  /* 47 */
#define HTTPASM_TLS_EXT_OID_FILTERS               26  /* 48 */
#define HTTPASM_TLS_EXT_POST_HANDSHAKE_AUTH       27  /* 49 */
#define HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS_CERT 28  /* 50 */
#define HTTPASM_TLS_EXT_KEY_SHARE                 29  /* 51 */
#define HTTPASM_TLS_EXT_TRANSPARENCY_INFO         30  /* 52, RFC 9162 */
#define HTTPASM_TLS_EXT_EXTERNAL_ID_HASH          31  /* 55 */
#define HTTPASM_TLS_EXT_EXTERNAL_SESSION_ID       32  /* 56 */
#define HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS 33  /* 57, RFC 9001 */
#define HTTPASM_TLS_EXT_TICKET_REQUEST            34  /* 58, RFC 9149 */
#define HTTPASM_TLS_EXT_ECH_OUTER_EXTENSIONS      35  /* 0xFD00, RFC 9849 */
#define HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO    36  /* 0xFE0D, RFC 9849 */
#define HTTPASM_TLS_EXT_RENEGOTIATION_INFO        37  /* 0xFF01, TLS 1.2 */
#define HTTPASM_TLS_EXTENSIONS                    38

/* An extension block as httpasm_tls_extensions_read found it (400 octets). */
typedef struct httpasm_tls_extensions {
    uint64_t present;                   /* bit i: the extension of index i was in the block */
    uint32_t count;                     /* the block's extensions, known or not */
    uint32_t last;                      /* the type of its last one */
    const uint8_t *data[HTTPASM_TLS_EXTENSIONS];    /* each present one's extension_data */
    uint16_t length[HTTPASM_TLS_EXTENSIONS];        /* and its octets */
    uint16_t reserved[2];
} httpasm_tls_extensions;

/* A ClientHello or a ServerHello (a HelloRetryRequest among them) as httpasm_tls13_hello_read
 * found it (464 octets): pointers into the body read. */
typedef struct httpasm_tls13_hello {
    const uint8_t *random;              /* 32 octets */
    const uint8_t *session_id;          /* legacy_session_id (a ServerHello's echo) */
    const uint8_t *cipher_suites;       /* a ClientHello's list: pairs of octets */
    const uint8_t *compression;         /* a ClientHello's legacy_compression_methods */
    const uint8_t *extensions_block;    /* the block's first octet, after its length (NULL: none) */
    size_t extensions_length;
    uint32_t cipher_suites_length;      /* octets of the list */
    uint16_t legacy_version;
    uint16_t cipher_suite;              /* a ServerHello's */
    uint8_t session_id_length;
    uint8_t compression_length;
    uint8_t compression_method;         /* a ServerHello's */
    uint8_t retry;                      /* 1: a ServerHello that is a HelloRetryRequest */
    uint8_t reserved[4];
    httpasm_tls_extensions extensions;
} httpasm_tls13_hello;

/* The handshake message at the start of in[0..length): its whole length (4 + the body's) with
 * *type and *body_length set when all of it is there; 0 when more octets are needed. */
int64_t httpasm_tls_message(const uint8_t *in, size_t length, uint32_t *type, size_t *body_length);

/* Walks an extension block's octets (after its uint16 length) as found in message (one
 * HTTPASM_TLS_IN_* bit): each known extension's data by index. Returns 0; DECODE_ERROR for an
 * extension past the block; ILLEGAL_PARAMETER for a type twice (any of the 65,536), a known type
 * the message may not carry (4.3's table), or a ClientHello's pre_shared_key not last. The data
 * is not looked into (the message readers do that). */
int httpasm_tls_extensions_read(httpasm_tls_extensions *ext, int message, const uint8_t *block,
                                size_t length);

/* A ClientHello's (type 1) or ServerHello's (type 2) body: its fields, its extension block
 * walked, and the syntax of each extension the engine reads checked (decode_error; the value
 * rules: illegal_parameter); a ClientHello offering TLS 1.3 must carry compression method 0
 * alone, a ServerHello's must be 0; a ServerHello with HelloRetryRequest's random is one
 * (hello->retry). The legacy_version is returned, not judged. Returns 0, minus an alert, or -1
 * for another type. */
int httpasm_tls13_hello_read(httpasm_tls13_hello *hello, int type, const uint8_t *body,
                             size_t length);

/* A body that is an extension block with its uint16 length (EncryptedExtensions: message
 * HTTPASM_TLS_IN_EE), walked and checked. Returns 0 or minus an alert. */
int httpasm_tls13_extensions_message_read(httpasm_tls_extensions *ext, int message,
                                          const uint8_t *body, size_t length);

/* A CertificateRequest: its context and its extensions, signature_algorithms among them (else
 * MISSING_EXTENSION). Returns 0 or minus an alert. */
int httpasm_tls13_certificate_request_read(httpasm_tls_extensions *ext, const uint8_t **context,
                                           size_t *context_length, const uint8_t *body,
                                           size_t length);

/* A Certificate message: its context and its certificate_list, each entry's extensions checked.
 * Returns the count of entries, or minus an alert; httpasm_tls13_certificate_entry reads them. */
int64_t httpasm_tls13_certificate_read(const uint8_t *body, size_t length, const uint8_t **context,
                                       size_t *context_length, const uint8_t **list,
                                       size_t *list_length);

/* The entry at list[offset..) of a list httpasm_tls13_certificate_read accepted: its cert_data
 * and its extensions. Returns the next entry's offset (list_length after the last). The entry is
 * judged again, not trusted: DECODE_ERROR for an offset at or past the end, an entry past the
 * list or an empty cert_data; its extensions' alert otherwise. Reads nothing outside the list,
 * wherever the caller keeps it. */
int64_t httpasm_tls13_certificate_entry(const uint8_t *list, size_t list_length, size_t offset,
                                        const uint8_t **cert, size_t *cert_length,
                                        httpasm_tls_extensions *ext);

/* A CertificateVerify: its SignatureScheme and signature. Returns 0 or DECODE_ERROR. */
int httpasm_tls13_certificate_verify_read(const uint8_t *body, size_t length, uint32_t *scheme,
                                          const uint8_t **signature, size_t *signature_length);

/* A NewSessionTicket: *lifetime_age_add = ticket_lifetime | (uint64_t)ticket_age_add << 32;
 * *nonce at the ticket_nonce's length octet, *ticket at the ticket's uint16 length; its
 * extensions (NST's) in ext. Returns 0 or minus an alert. */
int httpasm_tls13_new_session_ticket_read(httpasm_tls_extensions *ext, const uint8_t *body,
                                          size_t length, uint64_t *lifetime_age_add,
                                          const uint8_t **nonce, const uint8_t **ticket);

/* A KeyUpdate: its request_update, 0 or 1; or DECODE_ERROR (another length), ILLEGAL_PARAMETER
 * (another value). */
int httpasm_tls13_key_update_read(const uint8_t *body, size_t length);

/* ------------------------------------------------------------------------------------------
 * The TLS 1.3 engine (RFC 9846; docs/DESIGN.md M2 4c, 4d): a server's and a client's handshake
 * and records, sans-I/O. Bytes in (httpasm_tls13_receive, one record a call, opened in place),
 * bytes out (the connection's output span, drained by the caller: httpasm_tls13_output and
 * _output_done). Memory, randomness and time are the caller's: a configuration shared by
 * connections, each connection's state and spans in memory the caller gives, randomness through
 * a callback. A client connection starts with httpasm_tls13_client_init, a server's with
 * httpasm_tls13_server_init; every other call takes either.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_TLS_GROUP_SECP256R1          0x0017  /* NamedGroup (RFC 9846 4.3.7) */
#define HTTPASM_TLS_GROUP_SECP384R1          0x0018
#define HTTPASM_TLS_GROUP_SECP521R1          0x0019
#define HTTPASM_TLS_GROUP_X25519             0x001D
#define HTTPASM_TLS_GROUP_X448               0x001E
#define HTTPASM_TLS_GROUP_FFDHE2048          0x0100  /* RFC 7919 */
#define HTTPASM_TLS_GROUP_FFDHE3072          0x0101
#define HTTPASM_TLS_GROUP_FFDHE4096          0x0102
#define HTTPASM_TLS_GROUP_FFDHE6144          0x0103
#define HTTPASM_TLS_GROUP_FFDHE8192          0x0104
#define HTTPASM_TLS_GROUP_SECP256R1MLKEM768  0x11EB  /* RFC 10024 */
#define HTTPASM_TLS_GROUP_X25519MLKEM768     0x11EC
#define HTTPASM_TLS_GROUP_SECP384R1MLKEM1024 0x11ED
#define HTTPASM_TLS_GROUPS_MAX               16      /* a configuration's list at most */

#define HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256 0x0403  /* SignatureScheme (RFC 9846 4.3.3) */
#define HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384 0x0503
#define HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512 0x0603
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256    0x0804
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384    0x0805
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA512    0x0806
#define HTTPASM_TLS_SCHEME_ED25519                0x0807
#define HTTPASM_TLS_SCHEME_ED448                  0x0808
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256     0x0809
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384     0x080A
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512     0x080B
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256_LEGACY 0x0420  /* RFC 9963: a client's CertificateVerify
                                                           * only, from a server that offers them
                                                           * (HTTPASM_TLS_LEGACY_PKCS1) */
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384_LEGACY 0x0520
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512_LEGACY 0x0620

/* The bits of httpasm_tls13_server_config.schemes: the schemes the server's key can make. */
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA256    0
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA384    1
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA512    2
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256     3
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA384     4
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA512     5
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256 6
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384 7
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512 8
#define HTTPASM_TLS_SCHEME_BIT_ED25519                9
#define HTTPASM_TLS_SCHEME_BIT_ED448                  10

/* Client authentication (RFC 9846 4.4.2, 4.5): the server's flight carries a CertificateRequest
 * (signature_algorithms: ecdsa_secp256r1_sha256, ed25519, ecdsa_secp384r1_sha384, ed448,
 * ecdsa_secp521r1_sha512, rsa_pss_rsae_*, rsa_pss_pss_*), and the client's CertificateVerify is
 * verified against its leaf's key; httpasm_tls13_peer_certificates hands the chain over. With a
 * trust store in the configuration (6f) the engine also validates the chain (issuers, dates,
 * constraints, the clientAuth purpose: "The engines' validation") - and its revocation, by the
 * configuration's CRLs (M3 step 7a) and the response the client staples when the requests ask for
 * one (HTTPASM_TLS_STATUS_REQUEST, 7c); without one, proving the client holds the leaf's key is
 * all the engine does, and whether the chain is to be trusted is the caller's to judge, its
 * revocation included. Any of the three flags
 * (_REQUEST, _REQUIRE, _POST) makes config->memory larger by max_message (the chain's span),
 * which httpasm_tls13_request_certificate needs too. */
#define HTTPASM_TLS_CLIENT_AUTH_REQUEST 1   /* config flags: ask for a client certificate (an
                                             * empty answer is taken: no client authentication) */
#define HTTPASM_TLS_CLIENT_AUTH_REQUIRE 2   /* and end the handshake without one
                                             * (certificate_required); implies REQUEST */
#define HTTPASM_TLS_CLIENT_AUTH_POST    512 /* config flags: the chain's span kept and nothing
                                             * asked in the handshake - a certificate is asked
                                             * for only after it, by
                                             * httpasm_tls13_request_certificate, of a client that
                                             * offered post_handshake_auth (RFC 9846 4.7.2 alone:
                                             * what a server that authenticates some resources
                                             * only wants; M2 step 6d). With _REQUEST or _REQUIRE
                                             * the handshake asks as they say */
#define HTTPASM_TLS_SERVER_GROUP_ORDER  4   /* the server's first group the client supports, even
                                             * at the cost of a HelloRetryRequest (default: its
                                             * first group the client sent a share for) */
#define HTTPASM_TLS_LEGACY_PKCS1        32  /* (RFC 9963) every CertificateRequest also lists
                                             * rsa_pkcs1_sha256/384/512_legacy, after the 11, and a
                                             * client's CertificateVerify may use them (verified as
                                             * RSASSA-PKCS1-v1_5, the DigestInfo's NULL and DER
                                             * whole): for clients whose RSA keys sign nothing else
                                             * (smart cards, TPMs). Off by default, as 9963 3
                                             * advises; a client never offers or takes them */
#define HTTPASM_TLS_DELEGATED_CREDENTIALS 64 /* (RFC 9345 4.1.2) every CertificateRequest carries
                                             * delegated_credential, and a client's delegated
                                             * credential is taken - validated against the clock,
                                             * which this flag requires (time) - its key then
                                             * verifying the client's CertificateVerify */
#define HTTPASM_TLS_CLIENT_POST_AUTH    8   /* client config flags: offer post_handshake_auth
                                             * (RFC 9846 4.3.6); a server's later
                                             * CertificateRequest is then answered with the
                                             * configured certificate, or declined without one -
                                             * (M5's client, C3d) but on a connection whose ALPN
                                             * chose "h2", refused with unexpected_message as
                                             * when not offered (RFC 9113 9.2.3: a connection
                                             * error), the connection failed */
#define HTTPASM_TLS_CLIENT_TICKET_REQUEST 16 /* client config flags: send ticket_request (RFC
                                             * 9149) with tickets_new and tickets_resumed: the
                                             * tickets we want after a full and a resumed
                                             * handshake (0, 0: none) */
#define HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS 128 /* client config flags: (RFC 9345 4.1.1) the
                                             * ClientHello offers delegated_credential, and a
                                             * server's delegated credential is taken - validated
                                             * against the clock, which this flag requires (time)
                                             * - its key then verifying the server's
                                             * CertificateVerify; httpasm_tls13_peer_delegated
                                             * reports it */
#define HTTPASM_TLS_CLIENT_ECH          256 /* client config flags: (RFC 9849; 4f5) connections may
                                             * offer Encrypted Client Hello (their options'
                                             * ech_configs) or GREASE it: memory counts the ECH
                                             * span (1,936 octets and three max_message areas:
                                             * the inner hello, its encoding, the first outer
                                             * extension) and output_min the outer ClientHello
                                             * (twice the inner and 1,024 octets at most, in
                                             * records of 2^14: an outer hello may take two);
                                             * init refuses a max_message under the largest
                                             * inner hello and 1,024 */
#define HTTPASM_TLS_CLIENT_EXACT_CLOCK 1024 /* client config flags: the clock reads exact
                                             * milliseconds (a simulated clock, held between
                                             * readings: a test's, BoGo's shim's), so a resumed
                                             * ticket's age is offered as the readings' difference
                                             * D itself. Without it the client offers D - 1 (0 at
                                             * least): readings floored from a finer clock -
                                             * httpasm_tls_time's - put D up to 1 ms over the true
                                             * age, and a server whose own view is the smaller
                                             * refuses the early data (GnuTLS does). Footgun: set
                                             * on a floored clock, 0-RTT to such servers fails at
                                             * random (15% of loopback resumptions measured) */
#define HTTPASM_TLS_STATUS_REQUEST     2048 /* both configurations' flags (M3 step 7c): ask the
                                             * peer for its certificates' OCSP status - RFC 6066 8
                                             * as RFC 9846 4.5.1.1 carries it. A client's
                                             * ClientHello offers status_request; a server's
                                             * CertificateRequests carry it empty. The responses
                                             * the peer staples in its CertificateEntries are
                                             * judged in the validation (the trust store
                                             * required: init's -1 without), with the
                                             * configuration's CRLs or none, under its revocation
                                             * flags: see "The engines' validation". Footgun: the
                                             * default flags judge every certificate - a server
                                             * staples its leaf's response alone, so without CRLs
                                             * for the CAs set HTTPASM_REVOCATION_END_ENTITY, or
                                             * every handshake ends certificate_unknown */
#define HTTPASM_TLS_CT_SOFT            4096 /* both configurations' flags (M3 step 8b): a peer's
                                             * chain whose SCTs do not comply with ct_policy is
                                             * recorded (httpasm_tls13_peer_ct), not refused - the
                                             * handshake goes on: a deployment measuring CT before
                                             * it enforces it. Needs ct_logs (init's -1) */
#define HTTPASM_TLS_TLS13_ONLY         8192 /* both configurations' flags (M3 step 9): TLS 1.3
                                             * alone. Without it a server also speaks TLS 1.2 to a
                                             * hello that offers 1.2 and not 1.3, and a client's
                                             * hello offers 1.2 beside 1.3 (see "TLS 1.2" below);
                                             * with it such a hello gets protocol_version (RFC
                                             * 9846 4.2.1), a client's hello is TLS 1.3's alone
                                             * and refuses a TLS 1.2 answer (protocol_version), a
                                             * TLS 1.2 session is not offered (-2), and
                                             * output_min holds no TLS 1.2 flight */
#define HTTPASM_TLS_TLS12_ONLY        16384 /* a server configuration's flag (M3 step 9): TLS 1.2
                                             * alone - a hello offering 1.2 is answered in 1.2 even
                                             * beside 1.3, its ServerHello's random all drawn (no
                                             * DOWNGRD sentinel: RFC 9846 4.2.3's is a TLS 1.3
                                             * server's, and this one speaks none), a hello
                                             * offering 1.3 alone gets protocol_version. Footgun:
                                             * clients lose TLS 1.3's protections (the encrypted
                                             * handshake, its downgrade check) with such a server -
                                             * for peers that must have TLS 1.2. Init refuses it
                                             * beside TLS13_ONLY or ECH keys (ECH is TLS 1.3's),
                                             * and on a client's configuration (-1) */
#define HTTPASM_TLS_QUIC              32768 /* (M4 step 3, RFC 9001) either configuration's flag:
                                             * its connections are QUIC's - started by
                                             * httpasm_tls13_quic_server_init or _client_init (the
                                             * record inits refuse such a configuration, and the
                                             * QUIC ones any other: -1), their handshake bytes by
                                             * level through httpasm_tls13_quic_receive and
                                             * _output ("TLS 1.3's QUIC mode" below). TLS 1.3 alone
                                             * (RFC 9001 4.2); protocols required (8.1); init
                                             * refuses it beside TLS12_ONLY, CLIENT_AUTH_POST or
                                             * CLIENT_POST_AUTH (4.4: no post-handshake
                                             * authentication on QUIC), or without .alpn (-1);
                                             * .memory counts the QUIC span (2,400 octets) and
                                             * .output_min our transport parameters' room */
#define HTTPASM_TLS_NO_ALT_SVC        65536 /* (2026-12-31) a server configuration's flag, over TCP:
                                             * an httpasm_server that has HTTP/3 does not tell the
                                             * clients whom this configuration serves (Alt-Svc) - for
                                             * a name, chosen by .sni, that is not served in HTTP/3:
                                             * a client that believes the offer tries it, is refused,
                                             * and has lost the time. HTTPASM_SERVER_NO_ALT_SVC says
                                             * it for the whole server. Init refuses it beside
                                             * HTTPASM_TLS_QUIC (-1) */

/* TLS 1.2 (M3 step 9; RFC 5246 with RFC 7627, 8422, 5746, 5077, 6066, 6962, 7301, 8449): the
 * httpasm_tls13_* calls serve both versions - one engine, the names kept. A server negotiates
 * TLS 1.3 whenever a hello offers it, TLS 1.2 when it offers that and not 1.3 (supported_versions
 * naming 0x0303, or none and a legacy_version of 0x0303 or more), protocol_version below (RFC
 * 8996); httpasm_tls13_version says which. Its TLS 1.2 is ECDHE (the configuration's X25519, X448
 * and NIST curves, in its order) with the AEADs of its TLS 1.3 suites (AES-128-GCM-SHA256,
 * AES-256-GCM-SHA384, ChaCha20-Poly1305 as ECDHE_ECDSA's for an EC or EdDSA key, ECDHE_RSA's for
 * an RSA one), the extended master secret required (RFC 7627 5.3, 9325 3.5: handshake_failure
 * without), renegotiation refused (a warning no_renegotiation; renegotiation_info answered),
 * signature_algorithms required (RFC 9155: no SHA-1), its ServerHello's random ending DOWNGRD\x01
 * (RFC 9846 4.1.3). The configuration's staple goes in a CertificateStatus, its SCTs in the
 * ServerHello; client authentication asks with TLS 1.2's CertificateRequest (ECDSA, RSASSA-PSS
 * and PKCS#1 v1.5 under SHA-256 and SHA-384: no EdDSA client keys, whose signature covers the
 * handshake's messages themselves), the client's chain kept and validated as TLS 1.3's (an empty
 * Certificate under _REQUIRE is handshake_failure: TLS 1.2 has no certificate_required).
 * Resumption is by RFC 5077 tickets alone - sealed under ticket_keys or kept by the store, their
 * states HTTPASM_TLS_TICKET_TLS12 - never by session id (a ServerHello of ours carries none).
 * Refused on a TLS 1.2 connection (-1): httpasm_tls13_key_update (no rekeying without
 * renegotiation: an AES-GCM key closes the connection at its 2^24.5th record),
 * httpasm_tls13_exporter (RFC 5705 is not implemented), httpasm_tls13_request_certificate. Not in
 * TLS 1.2: certificate compression, delegated credentials, ECH, 0-RTT. The key log writes
 * CLIENT_RANDOM lines (the master secret) for it.
 * A client (M3 step 9c) offers TLS 1.2 beside 1.3 unless its configuration has
 * HTTPASM_TLS_TLS13_ONLY or it offers ECH (an ECH handshake is TLS 1.3's: RFC 9849 7.1): its hello
 * adds each configured TLS 1.3 suite's two TLS 1.2 twins (ECDHE_RSA's, then ECDHE_ECDSA's - with
 * the library's order TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first, RFC 9325 4.2.1),
 * supported_versions' 0x0303, rsa_pkcs1_sha256/384/512 after the 11 schemes, ec_point_formats
 * (uncompressed), extended_master_secret, an empty renegotiation_info and session_ticket. A TLS 1.2
 * ServerHello is held to RFC 9846 4.2.3's downgrade sentinels (illegal_parameter: TLS 1.3 was
 * taken out of our hello on its way), refused after a HelloRetryRequest (4.1.4) and when the
 * hello offered 0-RTT (E.3: protocol_version), must answer extended_master_secret and
 * renegotiation_info (handshake_failure) and may name only extensions we sent
 * (unsupported_extension); a server's record_size_limit past 2^14 is read as 2^14 (RFC 8449 4).
 * The server's chain is judged as TLS 1.3's - validated with a trust store, its staple from a
 * CertificateStatus, its SCTs from the ServerHello too - its ServerKeyExchange verified under
 * TLS 1.2's meaning of the scheme (ECDSA's hash by the code whatever the curve; PKCS#1 v1.5) by a
 * leaf key of the suite's kind (unsupported_certificate). Asked for a certificate, the client
 * sends its chain and a CertificateVerify under the request's first scheme its key makes with
 * SHA-256 or SHA-384, or an empty Certificate (no key, an EdDSA key, no such scheme or type: the
 * server decides). The session a NewSessionTicket makes is CONNECTED's HTTPASM_TLS_EVENT_SESSION
 * (httpasm_tls13_session_save's index 0; HTTPASM_TLS_TICKET_TLS12 in its flags), resumed by
 * giving it to client_init: an abbreviated handshake when the server echoes our session id
 * (RFC 5077 3.4), a full one otherwise. A HelloRequest is ignored during the handshake and
 * answered no_renegotiation (a warning) after it; application data goes only once both Finished
 * messages verified (no False Start: httpasm_tls13_send answers -1 before). */

/* Delegated credentials (RFC 9345; 4f3): a short-lived key a certificate's owner delegates TLS
 * authentication to - a front end serving with a key that expires within days, the certificate's
 * key staying with its owner. httpasm_tls_delegated_credential_make signs one; a configuration's
 * dc, dc_length and dc_key send it (to a peer that asked); the flags above take a peer's. */
#define HTTPASM_TLS_DC_MAX              65531   /* a credential's octets at most (its extension
                                                 * within a CertificateEntry's extensions) */
#define HTTPASM_TLS_STAPLE_MAX          65527   /* (7c) a stapled OCSPResponse's octets at most: its
                                                 * status_request (8 octets of header, type and
                                                 * length) within a CertificateEntry's extensions -
                                                 * beside a credential on the leaf, the two within
                                                 * them together (init's -2 otherwise) */
#define HTTPASM_TLS_DC_VALIDITY_MAX     604800  /* seconds: a credential may expire at most 7 days
                                                 * ahead (9345 4.1.3's maximum validity period) */
#define HTTPASM_TLS_DELEGATION_SERVER   0       /* a server's credential ("TLS, server delegated
                                                 * credentials") */
#define HTTPASM_TLS_DELEGATION_CLIENT   1       /* a client's ("TLS, client delegated credentials") */

#define HTTPASM_TLS_RESUME_EARLY_DATA   1   /* httpasm_tls13_client_options.flags: with a session
                                             * that allows it, offer 0-RTT (early data) */
#define HTTPASM_TLS_GREASE_ECH          2   /* httpasm_tls13_client_options.flags (4f5): without
                                             * ECH configurations, a GREASE encrypted_client_hello
                                             * (RFC 9849 6.2: random config_id, enc and payload, so
                                             * connections without ECH look like those with it) */

/* Encrypted Client Hello (RFC 9849; 4f5): a client encrypts its real ClientHello (the inner one:
 * the server name it wants, its protocols, its session) to a key the server published in an
 * ECHConfig (in DNS: RFC 9848), inside an outer ClientHello naming the server's public_name; a
 * server holding the key opens it and answers the inner hello (ECH accepted: confirmed in the
 * ServerHello's random), and one that cannot answers the outer and sends its current ECHConfigs
 * back (retry configs) for the client's next connection. A server here plays both of RFC 9849's
 * roles at once (shared mode); every HPKE suite of httpasm_hpke_* serves (RFC 9849 9's mandatory
 * one: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM). */
#define HTTPASM_TLS_ECH_VERSION        0xFE0Du /* ECHConfig.version, and the extension's type */
#define HTTPASM_TLS_ALERT_ECH_REQUIRED 121     /* a client's alert when the server rejected its
                                                * ECH (6.1.6): its connection then fails */
#define HTTPASM_TLS_ECH_KEYS_MAX       16      /* a server configuration's ECH keys at most */
#define HTTPASM_TLS_ECH_RETRY_MAX      4096    /* a server's retry ECHConfigList, octets at most */
#define HTTPASM_TLS_ECH_NONE           0       /* httpasm_tls13_ech: not offered, or GREASE */
#define HTTPASM_TLS_ECH_ACCEPTED       1       /* the inner ClientHello was answered */
#define HTTPASM_TLS_ECH_REJECTED       2       /* the outer was: retry configs, or ECH disabled */

/* One ECH key of a server's configuration (32 octets): an ECHConfig (one, whole) and its private
 * key, both the caller's memory, read on every hello whose encrypted_client_hello names its
 * config_id. */
typedef struct httpasm_tls_ech_key {
    const uint8_t *config;              /* the ECHConfig (version 0xfe0d), as published */
    size_t config_length;               /* its octets (with "tls ech" and a zero octet, the
                                           configuration's max_message at most) */
    const uint8_t *key;                 /* its private key, Nsk octets: a secret */
    size_t key_length;
} httpasm_tls_ech_key;

/* What httpasm_tls_ech_config_make builds an ECHConfig from (80 octets). */
typedef struct httpasm_tls_ech_config_params {
    uint8_t config_id;                  /* distinct among one server's keys (RFC 9849 4.1) */
    uint8_t maximum_name_length;        /* the longest name the server answers for: clients pad
                                           their inner hello to it (6.1.3) */
    uint16_t kem;                       /* HTTPASM_HPKE_KEM_* */
    uint32_t suite_count;               /* 1 to 16,383 */
    const uint16_t *suites;             /* suite_count pairs: kdf_id, aead_id (no export-only) */
    const uint8_t *key;                 /* the private key (Nsk octets): the public key derived */
    size_t key_length;
    const uint8_t *public_name;         /* an LDH host name whose last label is no IPv4 literal
                                           (6.1.7); the outer hello's server_name */
    size_t public_name_length;
    const uint8_t *extensions;          /* ECHConfigExtension entries as they go out, or NULL */
    size_t extensions_length;
    uint64_t reserved[2];               /* zero */
} httpasm_tls_ech_config_params;

/* An ECHConfig (version 0xfe0d) for a server to publish and to hold with its private key, into
 * out[0..capacity): the public key derived from params->key (so the pair always matches), the
 * suites, maximum_name_length, the public_name, the extensions as given. Returns its octets; -1
 * for parameters it refuses (a reserved field set, an unknown KEM, a key not Nsk octets or out of
 * range, a suite count past 16,383 or 0, a suite with an unknown KDF or AEAD or export-only, a
 * public_name refused, extensions that do not read or repeat a type, contents past 65,535
 * octets, a length without its pointer); -2 when capacity is under its octets (nothing written
 * either way). An ECHConfigList - what a server's retry configs and a client's options take - is
 * a uint16 length then ECHConfigs, most preferred first: the caller writes it. */
int64_t httpasm_tls_ech_config_make(uint8_t *out, size_t capacity,
                                    const httpasm_tls_ech_config_params *params);

#define HTTPASM_TLS_SERVER_NAME_MAX 253     /* a client's server_name, octets at most (a DNS name
                                             * without its trailing dot) */
#define HTTPASM_TLS_HOST_NAME_MAX   255     /* a ClientHello's host_name a server takes, octets at
                                             * most (longer, or holding a NUL octet:
                                             * illegal_parameter) */

#define HTTPASM_TLS_EVENT_NONE      0   /* the record was taken; nothing to report (output may wait) */
#define HTTPASM_TLS_EVENT_CONNECTED 1   /* the handshake completed: event->flags say how
                                         * (HTTPASM_TLS_EVENT_RESUMED, _EARLY_*) */
#define HTTPASM_TLS_EVENT_DATA      2   /* application data: event->data, ->length, in the input */
#define HTTPASM_TLS_EVENT_CLOSED    3   /* the peer's close_notify: it sends nothing more */
#define HTTPASM_TLS_EVENT_FAILED    4   /* the connection failed: event->alert */
#define HTTPASM_TLS_EVENT_AUTHENTICATED 5   /* a server's: a TLS 1.2 client's certificate is there and
                                         * its signature holds, the handshake not over yet: the moment
                                         * to refuse it (httpasm_tls13_abort), before the record behind
                                         * it is given to the engine. (A TLS 1.3 client's comes with
                                         * CONNECTED.) Or the client answered our post-handshake
                                         * CertificateRequest (httpasm_tls13_request_certificate):
                                         * its chain is httpasm_tls13_peer_certificates' (0
                                         * entries: it declined) */
#define HTTPASM_TLS_EVENT_TICKET    6   /* a client's: NewSessionTicket(s) came: event->length of
                                         * them, each httpasm_tls13_session_save's until the next
                                         * receive (save them now or lose them) */
#define HTTPASM_TLS_EVENT_EARLY_DATA 7  /* a server's: 0-RTT application data (event->data,
                                         * ->length, in the input), before the handshake
                                         * completed: REPLAYABLE (RFC 9846 8: an attacker may
                                         * deliver it again on another connection) - act on it
                                         * only when doing so twice is harmless (RFC 8470) */
#define HTTPASM_TLS_EVENT_PEER      1   /* event->flags: the alert was the peer's */
#define HTTPASM_TLS_EVENT_RESUMED   2   /* CONNECTED's flags: a PSK from a ticket was taken. A
                                         * client that offered a session and connects without it
                                         * should drop that session's other tickets too (RFC 9149
                                         * 3: the server no longer takes them) */
#define HTTPASM_TLS_EVENT_EARLY_ACCEPTED 4  /* CONNECTED's flags: 0-RTT was offered and accepted */
#define HTTPASM_TLS_EVENT_EARLY_REJECTED 8  /* CONNECTED's flags: 0-RTT was offered and rejected:
                                         * a client's early data never reached the server (send
                                         * it again if it should; the engine does not, 4.3.10) */
#define HTTPASM_TLS_EVENT_VERIFIED  16  /* (6f) CONNECTED's and AUTHENTICATED's flags: the engine
                                         * validated the peer's chain under the configuration's
                                         * trust store - in this handshake, or in the one behind
                                         * the session or ticket resumed (httpasm_tls13_peer_verified).
                                         * Absent: no store, or a client that declined to send a
                                         * certificate (a server's REQUEST) */
#define HTTPASM_TLS_EVENT_SESSION   32  /* (M3 step 9) CONNECTED's flags: a TLS 1.2 client's
                                         * handshake left a session - the server's
                                         * NewSessionTicket, which TLS 1.2 sends inside the
                                         * handshake (TLS 1.3's come after it, as TICKET events);
                                         * .length is 1, as a TICKET event's counts its tickets:
                                         * httpasm_tls13_session_save(c, 0, ...) writes it until
                                         * the next receive call */
#define HTTPASM_TLS_EVENT_RENEGOTIATION 64  /* (M3 step 9) NONE's flags: the record asked a
                                         * connected TLS 1.2 connection to renegotiate (a
                                         * server's ClientHello, a client's HelloRequest) and the
                                         * engine refused - its warning no_renegotiation queued,
                                         * the connection going on (RFC 5746 4.4). A protocol to
                                         * which renegotiation is an error ends the connection on
                                         * it: HTTP/2 (RFC 9113 9.2.1: a connection error of type
                                         * PROTOCOL_ERROR; the server does). A flood ends the
                                         * connection unexpected_message all the same (the
                                         * records that bring nothing are bounded) */

#define HTTPASM_TLS_MESSAGE_DEFAULT 16384   /* the largest handshake message gathered by default */

/* Certificate compression (4g, RFC 8879): a configuration's compression field, one bit per
 * CertificateCompressionAlgorithm (1 << its code point). A configuration with any of them
 * precompresses its Certificate message(s) in each at init (kept where smaller), sends the
 * smallest one in an algorithm the peer's compress_certificate lists in place of its
 * Certificate, and offers them all for the peer's (its ClientHello, its CertificateRequests).
 * A post-handshake answer to a request with a context of its own goes uncompressed (the
 * messages are made for the handshake's empty context; RFC 8879 4 lets a sender choose).
 * Taking a peer's compressed Certificate decodes it inside httpasm_tls13_receive: about 60 KiB
 * more stack with brotli. */
#define HTTPASM_TLS_COMPRESS_ZLIB    (1u << 1)  /* zlib (1): RFC 1950 */
#define HTTPASM_TLS_COMPRESS_BROTLI  (1u << 2)  /* brotli (2): RFC 7932 */
#define HTTPASM_TLS_COMPRESS_ZSTD    (1u << 3)  /* zstd (3): RFC 8878 */
#define HTTPASM_TLS_COMPRESS_ALL     (HTTPASM_TLS_COMPRESS_ZLIB | HTTPASM_TLS_COMPRESS_BROTLI | HTTPASM_TLS_COMPRESS_ZSTD)
#define HTTPASM_TLS_COMPRESSED_MESSAGES 24      /* compressed_lengths' entries: 8 variants x 3 (the
                                                   Certificate message, the credential's, each
                                                   stapled - 7c - and each of the four with our
                                                   SCTs: 8c) */
#define HTTPASM_TLS_COMPRESSED_HEAD  12         /* a CompressedCertificate's octets before its data */

/* The random source the engine draws from: fills out[0..length) and returns 0, or nonzero when
 * it cannot (the handshake then ends with internal_error). httpasm_tls_random is getrandom's. */
typedef int (*httpasm_tls_random_fn)(void *context, uint8_t *out, size_t length);

/* getrandom through httpasm_random, as an httpasm_tls_random_fn (context unused). */
int httpasm_tls_random(void *context, uint8_t *out, size_t length);

/* The clock the engine reads when a ticket is made or judged (4e): wall-clock milliseconds since
 * the Unix epoch, or 0 when it cannot be read (no ticket is then made, taken or offered).
 * Tickets outlive processes and cross machines, so a wall clock, not a monotonic one. */
typedef uint64_t (*httpasm_tls_time_fn)(void *context);

/* CLOCK_REALTIME in milliseconds, as an httpasm_tls_time_fn (context unused). */
uint64_t httpasm_tls_time(void *context);

/* A server's ticket keys (112 octets): the caller's memory, which configurations point at and
 * every connection reads under a sequence lock (a key added while workers read never stops
 * them). Start it zeroed (no key: no tickets), then httpasm_tls13_ticket_keys_add. A ticket is
 * sealed under its own ChaCha20-Poly1305 key, derived from the key's secret and a salt drawn
 * for it (no nonce repeats, however many tickets one secret seals). */
typedef struct httpasm_tls13_ticket_keys {
    uint64_t sequence;                  /* odd while a key is being added */
    uint32_t count;                     /* keys held: 0, 1 or 2 */
    uint32_t reserved;
    uint8_t names[2][16];               /* [0] the current key's name, [1] the one before */
    uint8_t secrets[2][32];             /* their secrets */
} httpasm_tls13_ticket_keys;

/* Makes name and secret the current ticket key: new tickets are sealed under it, the key that
 * was current still opens its own (they resume until their lifetime ends), an older one is
 * dropped (its tickets get a full handshake). Returns 0, or -1 when name is the current key's.
 * One writer at a time (the caller's lock); readers on other threads are never stopped. Rotate
 * no more often than the configuration's ticket_lifetime, or tickets die before their time;
 * processes that share keys resume each other's tickets.
 * Footgun: name and secret must be fresh random octets for every key: a secret reused under two
 * names lets either name's tickets open under the other. */
int httpasm_tls13_ticket_keys_add(httpasm_tls13_ticket_keys *keys, const uint8_t name[16],
                                  const uint8_t secret[32]);

#define HTTPASM_TLS_TICKET_VERSION     2    /* httpasm_tls13_ticket_state.version (2: with the
                                               server name and the protocol) */
#define HTTPASM_TLS_TICKET_LENGTH      240  /* a ticket the engine seals: name, salt, state, tag */
#define HTTPASM_TLS_TICKET_EARLY_DATA  1    /* ticket state flags: 0-RTT allowed with it */
#define HTTPASM_TLS_TICKET_CLIENT_AUTH 2    /* the client authenticated: client_leaf its hash */
#define HTTPASM_TLS_TICKET_VERIFIED    4    /* (6f) the engine validated the client's chain under
                                             * the issuing configuration's trust store (with
                                             * CLIENT_AUTH): a configuration with a store resumes
                                             * a ticket with a certificate behind it only so */
#define HTTPASM_TLS_TICKET_CT          8    /* (8b) the engine judged that chain's SCTs compliant
                                             * under the issuing configuration's ct_logs (with
                                             * VERIFIED; carried through resumptions): a
                                             * configuration with ct_logs resumes a ticket with a
                                             * certificate behind it only so */
#define HTTPASM_TLS_TICKET_TLS12       16   /* (M3 step 9) a TLS 1.2 session's state (RFC 5077's
                                             * ticket, sealed under the same keys or kept by the
                                             * same store): psk its master secret (48 octets),
                                             * suite its TLS 1.2 suite, age_add and max_early_data
                                             * 0. Resumed by TLS 1.2 alone - a TLS 1.3 server
                                             * passes it over as a PSK, and a TLS 1.2 one passes
                                             * over a state without it (RFC 9846 E.1). A store
                                             * sees both kinds: keep them apart by this flag */
#define HTTPASM_TLS_TICKET_QUIC        32   /* (M4 step 3) issued over QUIC: quic_context holds its
                                             * server's early-data context's hash and the QUIC
                                             * version. It resumes on QUIC under that version
                                             * alone (RFC 9369 5), its 0-RTT under the same
                                             * context too; a TCP server takes no 0-RTT with it
                                             * (resumption alone crosses transports: the PSK is
                                             * neither's) */
#define HTTPASM_TLS_IDENTITY_MAX       1024 /* a ticket_store's identity, octets at most */
#define HTTPASM_TLS_TICKETS_MAX        8    /* tickets after one handshake, at most */
#define HTTPASM_TLS_SESSION_HEADER     218  /* a client's session: these octets, then its ticket
                                             * (6f: with the reference identity's hash) */

/* What a ticket stands for (192 octets): the engine seals it into its own tickets, or hands it
 * to the configuration's ticket_store and gets it back from ticket_take. Its psk is a secret;
 * the fields before it are what the engine judges a ticket by. A store keeps every field as it
 * was given: the hashes bind the ticket to its server name and protocol. */
typedef struct httpasm_tls13_ticket_state {
    uint8_t version;                    /* HTTPASM_TLS_TICKET_VERSION: another is passed over */
    uint8_t flags;                      /* HTTPASM_TLS_TICKET_* */
    uint16_t suite;                     /* the suite of the connection that issued it */
    uint32_t age_add;                   /* its ticket_age_add */
    uint64_t created;                   /* when it was issued: the server's clock (ms) */
    uint32_t lifetime;                  /* its ticket_lifetime (s) */
    uint32_t max_early_data;            /* its 0-RTT allowance (0: none) */
    uint8_t client_leaf[32];            /* CLIENT_AUTH: SHA-256 of the client's leaf certificate */
    uint64_t authenticated;             /* when the full handshake behind it authenticated (the
                                           server's clock, ms), carried through resumptions:
                                           nothing resumes seven days past it, and tickets made
                                           from a resumption live no longer than what is left
                                           (RFC 9846 4.7.1: the keying material's total lifetime) */
    uint8_t server_name[32];            /* SHA-256 of the server_name it was issued under, ASCII
                                           letters lowered (zeros: none): taken back under that
                                           name alone (RFC 6066 3) */
    uint8_t alpn[32];                   /* SHA-256 of the protocol negotiated (zeros: none): its
                                           0-RTT is taken under that protocol alone (RFC 9846
                                           4.3.10) */
    uint8_t quic_context[16];           /* (M4 step 3) HTTPASM_TLS_TICKET_QUIC: the first 12
                                           octets of SHA-256 over the issuing server's early-data
                                           context (httpasm_tls13_quic_server_init), then the QUIC
                                           version it ran (httpasm_tls13_quic_version), big-endian;
                                           zero otherwise. It resumes on QUIC under that version
                                           alone, its 0-RTT under the same context too */
    uint8_t psk[48];                    /* the PSK: the suite's hash's length used */
} httpasm_tls13_ticket_state;

/* The caller's own ticket store, instead of the engine's sealed tickets (both NULL: sealed
 * tickets, from the configuration's ticket_keys). store: keep the state (its psk is a secret)
 * and write the identity that finds it again into identity[0..capacity); return the identity's
 * octets (1 to capacity), or 0 to send no ticket. take: the state an identity stands for, into
 * *state; return 0, or -1 for none. A store whose take deletes what it returns makes tickets
 * single-use (RFC 9846 8.1: the strongest defense against 0-RTT replays, which the engine then
 * relies on instead of a replay filter - still holding a 0-RTT hello to the filter's freshness
 * check, its expected arrival within 10 s of the clock's now: 8.3, against 0-RTT held back and
 * delivered later); one shared by machines resumes across them. Both are called on the
 * connection's own thread, any thread, possibly at once. */
typedef int64_t (*httpasm_tls_ticket_store_fn)(void *context, const httpasm_tls13_ticket_state *state,
                                               uint8_t *identity, size_t capacity);
typedef int (*httpasm_tls_ticket_take_fn)(void *context, const uint8_t *identity, size_t length,
                                          httpasm_tls13_ticket_state *state);

#define HTTPASM_TLS_REPLAY_MIN           128        /* a replay filter's octets at least */
#define HTTPASM_TLS_REPLAY_TOLERANCE_MAX 86400000   /* its tolerance (ms) at most: a day */

/* The 0-RTT replay filter (RFC 9846 8.2, 8.3): the caller's memory, one per server process and
 * shared by its threads: a 64-octet header, then 8-octet slots (a power of two of them). A
 * 0-RTT hello it accepts holds a slot for two to four tolerances: size it for that many at the
 * peak rate (a full line of slots refuses 0-RTT, never the handshake). */
typedef struct httpasm_tls13_replay {
    uint64_t start;                     /* init's time (ms) */
    uint64_t tolerance;                 /* the freshness check's bound (ms) */
    uint64_t generation;                /* twice the tolerance */
    uint64_t mask;                      /* the slots' count less one */
    uint64_t reserved[4];
    /* the slots follow */
} httpasm_tls13_replay;

/* A filter in filter[0..size) (size - 64 octets of slots, rounded down to a power of two of 8
 * octets each, all free), passing hellos whose expected arrival lies within tolerance ms of the
 * time a check is given (about 10,000 suits clients on the Internet, RFC 9846 8.3), started at
 * now (the clock the checks will be given: the configuration's time source). Returns 0, or -1
 * for a size under HTTPASM_TLS_REPLAY_MIN or a tolerance of 0 or over the maximum. Init it
 * before any connection checks it. */
int httpasm_tls13_replay_init(httpasm_tls13_replay *filter, size_t size, uint64_t tolerance, uint64_t now);

/* May this hello's 0-RTT be accepted? key[0..length): 14 octets at least, from the hello's
 * validated parts only (the engine passes the PSK binder it verified; never an unvalidated
 * binder, which an attacker could vary); expected: the hello's expected arrival (the ticket's
 * creation time plus the client's age of it); now: the clock's time. Returns 0 when it may (fresh,
 * not seen before, and recorded now), or 1 when it may not (seen, stale, from the future, the
 * filter's first generation after init, a clock behind init's, a full line, a key too short):
 * the caller then refuses 0-RTT and nothing else. Thread-safe; a key checked twice at once is
 * refused on both sides. */
int httpasm_tls13_replay_check(httpasm_tls13_replay *filter, const uint8_t *key, size_t length,
                               uint64_t expected, uint64_t now);

/* A PSK binder (RFC 9846 4.3.11.2): HMAC under the finished key of Derive-Secret(Extract(0, psk),
 * "ext binder" when external is nonzero, else "res binder", ""), over transcript_hash (the
 * caller's hash of the hello cut before its binders, after message_hash and the retry when there
 * was one), Hash.length octets into binder. Returns 0, or -1 for an unknown hash or a PSK of no
 * octets. The engine makes and checks its binders itself: this is for tests and other stacks. */
int httpasm_tls13_binder(int hash, const uint8_t *psk, size_t psk_length, int external,
                         const uint8_t *transcript_hash, uint8_t *binder);

/* The SNI callback (4f, RFC 6066 3): which configuration serves the ClientHello's server_name -
 * name[0..length), not NUL-terminated (NULL and 0 when the hello named none; a name never holds a
 * NUL octet and is at most HTTPASM_TLS_HOST_NAME_MAX octets: the engine refuses others). Return 0
 * to go on with *config: as it is (the configuration the connection started with), or set to
 * another one - initialized by httpasm_tls13_server_config_init, and fitting the connection's
 * memory (its max_message no larger, its output_min no larger than the started configuration's
 * spans left; with client authentication the started configuration's memory must have the
 * peer-chain span, which a configuration with an SNI callback always has) - which then serves
 * the whole handshake: its key and certificate, lists, protocols, tickets, and the versions of TLS
 * that its flags name (HTTPASM_TLS_TLS12_ONLY, _TLS13_ONLY). Or return an alert to
 * end the handshake with: HTTPASM_TLS_ALERT_UNRECOGNIZED_NAME for a name this server does not
 * serve (RFC 6066 3's first way; going on with a default configuration is its second), or
 * HTTPASM_TLS_ALERT_MISSING_EXTENSION when no name came and one is required (RFC 9846 9.2). Any
 * other value (negative, over 255) ends it with internal_error, as does a configuration that does
 * not fit. Called once per connection, on its thread, during httpasm_tls13_receive; it must not
 * call back into the connection. The name a session resumes under is checked by the engine
 * (tickets are bound to their server_name), not by the callback. */
struct httpasm_tls13_server_config;     /* (below: the callback's configuration) */
typedef int (*httpasm_tls_sni_fn)(void *context, const uint8_t *name, size_t length,
                                  const struct httpasm_tls13_server_config **config);

/* The key log (4f, RFC 9850's SSLKEYLOGFILE labels): each secret of the key schedule as it is made
 * - label (a NUL-terminated string: CLIENT_EARLY_TRAFFIC_SECRET, CLIENT_HANDSHAKE_TRAFFIC_SECRET,
 * SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0,
 * EXPORTER_SECRET), the connection's client random, the secret (length octets: the suite's hash's)
 * - for a diagnostic tool to read a capture with (write each as "label hex(random) hex(secret)").
 * Called on the connection's thread during the engine's calls; it must not call back into the
 * connection. A server logs the early secret only when it takes the 0-RTT (9850 2.1).
 * Footgun: RFC 9850 1.1 - this "MUST NOT be used in a production system": whoever reads the log
 * reads, and can forge, every logged connection's traffic. A library built with
 * HttpAsmNoKeyLog=true (or its NoKeyLog configuration) has no key log at all: its configuration
 * inits refuse one (-1), the guarantee conditional compilation gives a deployment. */
typedef void (*httpasm_tls_keylog_fn)(void *context, const char *label, const uint8_t client_random[32],
                                      const uint8_t *secret, size_t length);

/* What httpasm_tls_delegated_credential_make signs (96 octets). */
typedef struct httpasm_tls_delegation {
    const uint8_t *certificate;         /* the delegating end-entity certificate (DER): it must
                                           carry DelegationUsage (1.3.6.1.4.1.44363.44, NULL, not
                                           critical) and keyUsage with digitalSignature (9345
                                           4.2: a peer refuses a credential from any other) */
    size_t certificate_length;
    const httpasm_private_key *certificate_key;   /* its private key */
    const uint8_t *public_key;          /* the credential's SubjectPublicKeyInfo (DER): an EC, an
                                           Edwards or an RSASSA-PSS key - not rsaEncryption (4) */
    size_t public_key_length;           /* 1 to 2^24 - 1 */
    uint32_t algorithm;                 /* the delegation's SignatureScheme: one the certificate's
                                           key makes, among the 11 the engine verifies */
    uint32_t dc_cert_verify_algorithm;  /* the credential's: one its key makes; no
                                           rsa_pss_rsae_* */
    uint32_t valid_time;                /* seconds AFTER THE CERTIFICATE'S notBefore (not after
                                           now) when it expires: before the certificate's
                                           notAfter */
    uint32_t role;                      /* HTTPASM_TLS_DELEGATION_SERVER or _CLIENT */
    httpasm_tls_random_fn random;       /* the random source (RSASSA-PSS's salt, ECDSA's hedge) */
    void *random_context;               /* its first argument */
    uint64_t now;                       /* seconds since 1970: the credential may neither have
                                           expired nor expire past now + 7 days (0: not checked) */
    uint64_t reserved[2];               /* zero */
} httpasm_tls_delegation;

/* Makes a DelegatedCredential (RFC 9345 4) for delegation->public_key, signed by the certificate's
 * key (the context of delegation->role), into out[0..capacity): the octets to give a
 * configuration's dc, with the credential's private key as its dc_key. Everything is checked
 * before it is signed (the certificate reads and is certificate_key's, its DelegationUsage and
 * digitalSignature, the schemes, the key, the times), and the result is checked as a peer checks
 * it. Returns its octets; -1 for a delegation that fails a check (nothing written); -2 when
 * capacity cannot hold it with the largest signature the certificate's key makes (nothing
 * written); -3 when the random source or the signer fails. Footgun: valid_time counts from the
 * certificate's notBefore - a certificate issued months ago needs months plus the days. */
int64_t httpasm_tls_delegated_credential_make(uint8_t *out, size_t capacity,
                                              const httpasm_tls_delegation *delegation);

/* A server's settings (552 octets), shared by its connections and read-only while they run. The
 * caller sets the "in" fields, then httpasm_tls13_server_config_init sets the rest. Resumption
 * (4e): with ticket_keys (or a ticket store) and a clock, tickets go out after every handshake
 * of a client that offered psk_dhe_ke, and the PSKs they carry are taken back (psk_dhe_ke only:
 * a key exchange beside every PSK); 0-RTT also needs max_early_data and a replay filter (or a
 * single-use store). Names and protocols (4f): an SNI callback picks the configuration by the
 * server_name, and alpn lists the protocols in our order of preference - the first the client
 * also offers is chosen (none in common: no_application_protocol; no list: none chosen).
 * Validation (6f): with client authentication and a trust store, every client chain is
 * validated by the engine (see "The engines' validation" below). */
typedef struct httpasm_tls13_server_config {
    const httpasm_private_key *key;     /* in: the server's key; must outlive the configuration */
    httpasm_tls_random_fn random;       /* in: the random source */
    void *random_context;               /* in: its first argument */
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];    /* in: NamedGroups in the server's order */
    uint32_t group_count;               /* in: 0 = the library's order */
    uint16_t suites[4];                 /* in: cipher suites in the server's order */
    uint32_t suite_count;               /* in: 0 = the library's order */
    uint32_t flags;                     /* in: HTTPASM_TLS_CLIENT_AUTH_*, _SERVER_GROUP_ORDER */
    uint32_t max_message;               /* in: the largest handshake message gathered; 0 = the default */
    const uint8_t *certificate;         /* out: the Certificate message, in the caller's buffer */
    size_t certificate_length;          /* out */
    uint64_t schemes;                   /* out: HTTPASM_TLS_SCHEME_BIT_* the key makes */
    size_t output_min;                  /* out: the output span a connection needs at least */
    size_t memory;                      /* out: a connection's memory (max_message + output_min,
                                           + max_message with client authentication or an SNI
                                           callback) */
    httpasm_tls_sni_fn sni;             /* in: the SNI callback (4f), or NULL: every name is
                                           served by this configuration */
    void *sni_context;                  /* in: its first argument */
    const uint8_t *dc;                  /* in: a delegated credential (4f3, RFC 9345:
                                           httpasm_tls_delegated_credential_make's octets, for the
                                           chain's leaf, role SERVER), kept by pointer; NULL: none.
                                           Sent, in place of the leaf's key, to a client that
                                           offers delegated_credential with its schemes - and, by
                                           the clock when there is one, not expired: otherwise
                                           the leaf's key as without one */
    size_t dc_length;                   /* in: its octets (1 to HTTPASM_TLS_DC_MAX; 0 with NULL) */
    httpasm_tls_time_fn time;           /* in: the clock (4e: required with tickets, and with
                                           HTTPASM_TLS_DELEGATED_CREDENTIALS) */
    void *time_context;                 /* in: its argument */
    httpasm_tls13_ticket_keys *ticket_keys; /* in: the keys that seal our tickets, or NULL */
    httpasm_tls_ticket_store_fn ticket_store;   /* in: the caller's store instead (with take) */
    httpasm_tls_ticket_take_fn ticket_take;     /* in: its lookup */
    void *ticket_context;               /* in: both callbacks' first argument */
    httpasm_tls13_replay *replay;       /* in: the 0-RTT replay filter (required for 0-RTT
                                           unless the store is single-use) */
    uint32_t ticket_lifetime;           /* in: seconds; 0 = 7,200 (at most 604,800) */
    uint32_t max_early_data;            /* in: the 0-RTT octets a ticket allows (0: no 0-RTT) */
    uint8_t tickets;                    /* in: tickets after a full handshake; 0 = 2 (at most 8) */
    uint8_t tickets_resumed;            /* in: after a resumed one; 0 = 1 */
    uint8_t reserved1[6];
    httpasm_tls_keylog_fn keylog;       /* in: the key log (4f), or NULL. NEVER in production */
    void *keylog_context;               /* in: its first argument */
    const uint8_t *alpn;                /* in: the protocols (RFC 7301), a ProtocolNameList's
                                           contents - each name a length octet then 1 to 255
                                           octets, e.g. "\x02h2\x08http/1.1" - in our order of
                                           preference; kept by pointer (it must outlive the
                                           configuration); NULL: none */
    uint32_t alpn_length;               /* in: its octets (0 with NULL; else 2 to 65,535) */
    uint32_t compression;               /* in (4g): HTTPASM_TLS_COMPRESS_* - the Certificate
                                           message(s) precompressed in each at init, sent
                                           compressed to a client listing one, and a client's
                                           taken compressed (every CertificateRequest offers
                                           them); 0: none */
    const httpasm_private_key *dc_key;   /* in: the credential's private key, with dc
                                           (init checks it is the credential's key's half and
                                           makes its scheme); NULL without one */
    uint64_t dc_expiry;                 /* out: when the credential expires, seconds since 1970
                                           (the leaf's notBefore + valid_time); 0 without one */
    uint64_t dc_schemes;                /* out: its dc_cert_verify_algorithm (bits 0-15) and
                                           algorithm (16-31); 0 without one */
    const httpasm_tls_ech_key *ech_keys; /* in (4f5): the ECH keys (a shared-mode ECH server), the
                                           caller's memory, or NULL for none */
    uint64_t ech_key_count;             /* in: 0 to HTTPASM_TLS_ECH_KEYS_MAX; with keys the memory
                                           counts the ECH span (two max_message areas and an HPKE
                                           context) */
    const uint8_t *ech_retry;           /* in: the ECHConfigList sent as retry_configs to a client
                                           whose ECH is not accepted - required with keys (RFC 9849
                                           7.1's MUST: the current configs), NULL without */
    uint64_t ech_retry_length;          /* in: its octets (6 to HTTPASM_TLS_ECH_RETRY_MAX) */
    const uint8_t *compressed;          /* out (4g): the first CompressedCertificate message in
                                           the buffer, after the Certificate message(s); the
                                           others follow it in compressed_lengths' order; NULL:
                                           none made */
    uint32_t compressed_lengths[HTTPASM_TLS_COMPRESSED_MESSAGES];   /* out: each message's
                                           octets, [variant * 3 + algorithm - 1] (a variant's bits:
                                           1 the credential's, 4f3; 2 stapled, 7c; 4 with our SCTs,
                                           8c - 0 the plain Certificate message's); 0: not made
                                           (not enabled, no credential, response or SCT list, or
                                           not smaller than the message it compresses) */
    uint64_t stapled;                   /* out (7c): the octets the stapled variants add to
                                           their twins (each response's status_request: 8 +
                                           its octets), 0: none made - the stapled messages
                                           follow the others in the buffer */
    /* (6f) the engine's validation of the client's chain: "The engines' validation" below */
    const httpasm_trust_store *trust;   /* in: the anchors a client's chain must reach, or NULL:
                                           judging it is the caller's (httpasm_tls13_peer_certificates).
                                           Needs client authentication in flags (REQUEST, REQUIRE
                                           or POST) and a clock: init's -1 otherwise. Read-only
                                           while connections run; it must outlive them */
    uint32_t chain_max;                 /* in: the most certificates a client's certificate_list
                                           may hold to be validated (1 to HTTPASM_CHAIN_MAX; 0:
                                           HTTPASM_TLS_CHAIN_DEFAULT): a longer list ends the
                                           handshake, certificate_unknown. A connection's memory
                                           grows with it: init's memory counts the validation's
                                           room, 464 + 32 chain_max + httpasm_chain_work(chain_max)
                                           octets rounded up to 64 (101,888 at the default) */
    uint32_t verify_flags;              /* in: the validation's HTTPASM_PATH_EXPLICIT_POLICY,
                                           _INHIBIT_MAPPING, _INHIBIT_ANY_POLICY,
                                           _ANCHOR_AS_GIVEN and (6g) _STRICT
                                           (httpasm_path_options' flags; _DEPTH asks a field no
                                           configuration has: init's -1) */
    const uint8_t *policies;            /* in: the user-initial-policy-set (httpasm_path_options'
                                           policies: OBJECT IDENTIFIERs' DER), kept by pointer;
                                           NULL: any policy */
    size_t policies_length;             /* in: its octets (0 with NULL) */
    const httpasm_crl_store *crls;      /* in (7a): the CRLs a client's chain's certificates are
                                           judged by (RFC 5280 6.3: httpasm_path_options'
                                           revocation), or NULL: revocation is not judged. Needs
                                           the trust store (init's -1 otherwise). Read-only while
                                           connections run (adding to it then is a race): it must
                                           outlive them - a newer store is a new configuration */
    uint32_t revocation;                /* in (7a): HTTPASM_REVOCATION_END_ENTITY (the end entity
                                           alone) and _SOFT (an undetermined status passes); 0:
                                           every certificate, hard. Nonzero with neither crls
                                           nor HTTPASM_TLS_STATUS_REQUEST: init's -1 */
    uint32_t reserved6;                 /* zero (init refuses other values) */
    /* (7c) OCSP stapling: our chain's status, sent to a client whose ClientHello asks for it
       (status_request naming ocsp) in each certificate's CertificateEntry (RFC 9846 4.5.1.1) */
    const uint8_t *const *ocsp;         /* in: one OCSPResponse (DER) per certificate of the
                                           chain init is given, the leaf's first (NULL for one
                                           with none), or NULL: no stapling. Each must read as a
                                           successful response (httpasm_ocsp_response_read;
                                           init's -2 otherwise); init copies them into the
                                           stapled messages, so nothing is kept by pointer.
                                           Footgun: a response expires (its nextUpdate) - a
                                           server refreshes its staples by initializing a new
                                           configuration with fresher ones, as for a new
                                           certificate; a stale one makes a client end the
                                           handshake (bad_certificate_status_response) */
    const size_t *ocsp_lengths;         /* in: their octets (1 to HTTPASM_TLS_STAPLE_MAX; 0 for a
                                           NULL entry); NULL with ocsp NULL (init's -1 for one
                                           without the other) */
    /* (7d3) the validation's own search: "The engines' validation" below */
    httpasm_chain_verify_fn verify;     /* in: called in httpasm_chain_verify's place, or NULL:
                                           httpasm_chain_verify. Needs the trust store (init's -1
                                           otherwise) */
    void *verify_context;               /* in: its first argument (NULL without verify) */
    size_t verify_room;                 /* in: the octets its work room needs for chain_max
                                           certificates, or 0: httpasm_chain_work's (the online
                                           verification's: httpasm_online_work(chain_max)); the
                                           connection's memory counts the larger. At most
                                           HTTPASM_TLS_VERIFY_ROOM_MAX (init's -1); 0 without verify */
    /* (8b) Certificate Transparency: a client's chain's SCTs judged once its path is valid ("The
       engines' validation" below) */
    const httpasm_ct_log *ct_logs;      /* in: the logs a client's chain's SCTs are judged against
                                           (each initialized by httpasm_ct_log_init), or NULL: CT
                                           is not judged. Needs the trust store (init's -1
                                           otherwise); our CertificateRequests then carry
                                           signed_certificate_timestamp, empty (RFC 9846 4.3.2
                                           allows it there). Read-only while connections run;
                                           they must outlive them (a log's oid, by pointer, too) */
    size_t ct_log_count;                /* in: their count (0 with NULL; a count without logs:
                                           init's -1) */
    const httpasm_ct_policy *ct_policy; /* in: the policy httpasm_ct_check applies, or NULL: its
                                           defaults (Chrome's and Apple's numbers); its reserved
                                           field zero (init's -1). Kept by pointer */
    /* (8c) our own SCTs, sent in our leaf's CertificateEntry to a client whose ClientHello offers
       signed_certificate_timestamp (RFC 6962 3.3.1: only to those) */
    const uint8_t *scts;                /* in: a SignedCertificateTimestampList (RFC 6962 3.3's
                                           TLS encoding: a 2-octet length, then each
                                           SerializedSCT with its own), or NULL: none sent. Its
                                           shape must hold - the list's length its octets', every
                                           item one octet at least (init's -2) -; the SCTs
                                           themselves are the logs' word, a client's to judge.
                                           init copies the list into the messages (the SCT twins:
                                           ha_tls_config_variant's 4 to 7), nothing kept by
                                           pointer. Footgun: an SCT does not expire, but a log
                                           does - a client counts a retired log's SCTs only when
                                           stamped before its retirement: a server refreshes its
                                           list with a new configuration */
    size_t scts_length;                 /* in: its octets (3 to 65,537; 0 with NULL) */
} httpasm_tls13_server_config;

/* A client's settings (552 octets), shared by its connections and read-only while they run;
 * the server configuration's layout for every field both have. The caller sets the "in" fields,
 * then httpasm_tls13_client_config_init sets the rest. What a client offers: TLS 1.3 alone (TLS
 * 1.2 is M3's), the suites and groups in this order, key shares for the first share_count
 * groups, the 11 signature schemes the engine verifies, post_handshake_auth with
 * HTTPASM_TLS_CLIENT_POST_AUTH, middlebox compatibility (a legacy_session_id and one
 * change_cipher_spec), record_size_limit (2^14 + 1: whole records), the protocols listed in alpn
 * (4f), and the server_name a connection's options give (httpasm_tls13_client_options).
 * Validation (6f): with a trust store, every server's chain is validated by the engine and its
 * end entity held to the connection's reference identity ("The engines' validation" below). */
typedef struct httpasm_tls13_client_config {
    const httpasm_private_key *key;     /* in: our key for client authentication, or NULL (a
                                           CertificateRequest is then declined); must outlive
                                           the configuration */
    httpasm_tls_random_fn random;       /* in: the random source */
    void *random_context;               /* in: its first argument */
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];    /* in: NamedGroups in our order */
    uint32_t group_count;               /* in: 0 = the library's order */
    uint16_t suites[4];                 /* in: cipher suites in our order */
    uint32_t suite_count;               /* in: 0 = the library's order */
    uint32_t flags;                     /* in: HTTPASM_TLS_CLIENT_POST_AUTH */
    uint32_t max_message;               /* in: the largest handshake message gathered; 0 = the
                                           default. It must hold the shares' private parts too
                                           (kept in the peer-chain span until the ServerHello:
                                           3,216 octets for SecP384r1MLKEM1024) */
    const uint8_t *certificate;         /* out: our Certificate message (with a key), else NULL */
    size_t certificate_length;          /* out */
    uint64_t schemes;                   /* out: HTTPASM_TLS_SCHEME_BIT_* our key makes (0: none) */
    size_t output_min;                  /* out: the output span a connection needs at least */
    size_t memory;                      /* out: a connection's memory (2 max_message + output_min) */
    uint32_t share_count;               /* in: key shares in the first ClientHello, for the
                                           first groups (1 to 4; 0: two, or one with one group) */
    uint32_t reserved0;
    uint64_t reserved;
    const uint8_t *dc;                  /* in: our delegated credential for client authentication
                                           (4f3: role CLIENT, for our chain's leaf), kept by
                                           pointer; NULL: none. Sent, in place of our key, when a
                                           CertificateRequest asks for one with its schemes */
    size_t dc_length;                   /* in: its octets (1 to HTTPASM_TLS_DC_MAX; 0 with NULL) */
    httpasm_tls_time_fn time;           /* in: the clock (4e: sessions are saved and resumed by
                                           it; without one, neither; required with
                                           HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS) */
    void *time_context;                 /* in: its argument */
    uint8_t tickets_new;                /* in: ticket_request's new_session_count (with
                                           HTTPASM_TLS_CLIENT_TICKET_REQUEST) */
    uint8_t tickets_resumed;            /* in: its resumption_count */
    uint8_t reserved1[6];
    uint64_t reserved2[6];
    httpasm_tls_keylog_fn keylog;       /* in: the key log (4f), or NULL. NEVER in production */
    void *keylog_context;               /* in: its first argument */
    const uint8_t *alpn;                /* in: the protocols offered (RFC 7301), a
                                           ProtocolNameList's contents in our order; kept by
                                           pointer; NULL: none. The server's choice must be one
                                           of them (illegal_parameter otherwise) */
    uint32_t alpn_length;               /* in: its octets (0 with NULL; else 2 to 65,535, and a
                                           ClientHello that still fits one record: init's -1) */
    uint32_t compression;               /* in (4g): HTTPASM_TLS_COMPRESS_* - offered in our
                                           ClientHello (the server's Certificate taken compressed),
                                           and, with a key and chain, our Certificate
                                           precompressed for a request listing one; 0: none */
    const httpasm_private_key *dc_key;   /* in: our credential's private key, with dc */
    uint64_t dc_expiry;                 /* out: its expiry (seconds since 1970); 0 without one */
    uint64_t dc_schemes;                /* out: its dc_cert_verify_algorithm and algorithm (as
                                           the server configuration's) */
    uint64_t reserved5[4];              /* zero (init refuses other values) */
    const uint8_t *compressed;          /* out (4g): our CompressedCertificate messages, as the
                                           server configuration's; NULL: none */
    uint32_t compressed_lengths[HTTPASM_TLS_COMPRESSED_MESSAGES];   /* out: their octets */
    uint64_t stapled;                   /* out (7c): as the server configuration's */
    /* (6f) the engine's validation of the server's chain, where the server configuration's is */
    const httpasm_trust_store *trust;   /* in: the anchors a server's chain must reach, or NULL:
                                           judging it is the caller's. Needs a clock (init's -1
                                           otherwise); every connection then needs a reference
                                           identity (options' server_name or identity: init's
                                           -3 without). Read-only while connections run; it
                                           must outlive them */
    uint32_t chain_max;                 /* in: the most certificates a server's certificate_list
                                           may hold to be validated (1 to HTTPASM_CHAIN_MAX; 0:
                                           HTTPASM_TLS_CHAIN_DEFAULT): a longer list ends the
                                           handshake, certificate_unknown. A connection's memory
                                           grows with it: init's memory counts the validation's
                                           room, 464 + 32 chain_max + httpasm_chain_work(chain_max)
                                           octets rounded up to 64 (101,888 at the default) */
    uint32_t verify_flags;              /* in: as the server configuration's */
    const uint8_t *policies;            /* in: as the server configuration's */
    size_t policies_length;             /* in: its octets (0 with NULL) */
    const httpasm_crl_store *crls;      /* in (7a): the CRLs a server's chain's certificates are
                                           judged by, as the server configuration's */
    uint32_t revocation;                /* in (7a): as the server configuration's */
    uint32_t reserved6;                 /* zero (init refuses other values) */
    const uint8_t *const *ocsp;         /* in (7c): our chain's OCSP responses, stapled when a
                                           server's CertificateRequest carries status_request
                                           (RFC 9846 4.5.1.1-3), as the server configuration's;
                                           NULL without a key and chain (init's -1 otherwise) */
    const size_t *ocsp_lengths;         /* in: their octets, as the server configuration's */
    httpasm_chain_verify_fn verify;     /* in (7d3): as the server configuration's */
    void *verify_context;               /* in: its first argument */
    size_t verify_room;                 /* in: as the server configuration's */
    const httpasm_ct_log *ct_logs;      /* in (8b): the logs a server's chain's SCTs are judged
                                           against - the certificate's own, the TLS extension's (our
                                           ClientHello offers signed_certificate_timestamp) and its
                                           staple's - or NULL: CT is not judged; as the server
                                           configuration's */
    size_t ct_log_count;                /* in: their count */
    const httpasm_ct_policy *ct_policy; /* in: as the server configuration's */
    const uint8_t *scts;                /* in (8c): our SCTs, sent when a server's
                                           CertificateRequest carries signed_certificate_timestamp,
                                           as the server configuration's; NULL without a key and
                                           chain (init's -1 otherwise) */
    size_t scts_length;                 /* in: their octets */
} httpasm_tls13_client_config;

/* What one client connection offers beyond its configuration (80 octets; 4f, 6f),
 * httpasm_tls13_client_init's last argument (NULL: none of it). init reads it and keeps what it
 * needs: the options need not outlive the call, the session must (a second hello names its
 * ticket again). */
typedef struct httpasm_tls13_client_options {
    const uint8_t *session;             /* a session httpasm_tls13_session_save wrote, or NULL */
    size_t session_length;              /* its octets (0 with NULL) */
    const char *server_name;            /* the server's DNS name (RFC 6066 3: ASCII, no trailing
                                           dot, not an IP address; an IDN as its A-labels), not
                                           NUL-terminated, or NULL for no server_name. Send one
                                           whenever the server is reached by name (RFC 9846
                                           4.5.1.2: servers may require it) */
    size_t server_name_length;          /* its octets (1 to HTTPASM_TLS_SERVER_NAME_MAX; 0 with NULL) */
    uint32_t flags;                     /* HTTPASM_TLS_RESUME_EARLY_DATA, HTTPASM_TLS_GREASE_ECH */
    uint32_t reserved0;                 /* zero */
    const uint8_t *ech_configs;         /* (4f5) an ECHConfigList (from DNS, RFC 9848, or a server's
                                           retry configs, once the caller verified that server for
                                           the config's public_name): the first usable config is
                                           offered - a configuration with HTTPASM_TLS_CLIENT_ECH -
                                           or, with none usable, GREASE under the flag; NULL: none */
    size_t ech_configs_length;          /* its octets */
    const uint8_t *identity;            /* (6f) the reference identity the server's chain must
                                           name, with a configuration's trust store: a URI's host
                                           as httpasm_identity_host takes it - a DNS name (an
                                           absolute name's dot allowed), an IPv4 address, an
                                           IPv6 address bare or in "[...]" - not NUL-terminated;
                                           NULL: the server_name is the reference. Needed with a
                                           store when the server is reached by address (no
                                           server_name: RFC 6066 3 has none for an address), or
                                           known by another name than the one sent */
    size_t identity_length;             /* its octets (0 with NULL; 1 to 255) */
    uint64_t reserved;                  /* zero (init refuses other values) */
} httpasm_tls13_client_options;

/* What httpasm_tls13_receive reports (32 octets). */
typedef struct httpasm_tls13_event {
    uint32_t kind;                      /* HTTPASM_TLS_EVENT_* */
    uint32_t alert;                     /* FAILED: the alert's description */
    const uint8_t *data;                /* DATA: the plaintext, inside the input (valid while it is) */
    size_t length;
    uint32_t flags;                     /* FAILED: HTTPASM_TLS_EVENT_PEER when the peer sent the
                                           alert; CONNECTED: _RESUMED, _EARLY_*, _VERIFIED, (M3
                                           step 9) _SESSION; AUTHENTICATED: _VERIFIED; NONE: (M3
                                           step 9) _RENEGOTIATION */
    uint32_t reserved;
} httpasm_tls13_event;

/* One connection's state (3992 octets: M3 step 9 added TLS 1.2's server random and a server's
 * ECDHE private parts, M4 step 3 its QUIC span's place), opaque; its secrets are secret:
 * httpasm_tls13_wipe it. Best 16-aligned (its record keys are then 16-aligned inside it). */
typedef struct httpasm_tls13_connection {
    uint64_t opaque[499];
} httpasm_tls13_connection;

/* Checks a server's configuration and fills its "out" fields: the Certificate message built from
 * chain[0..count) (DER certificates, the leaf first; lengths[i] each) into buffer[0..capacity);
 * the leaf's public key matched to config->key; the schemes the key makes; the library's groups
 * (X25519MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, SecP256r1MLKEM768,
 * SecP384r1MLKEM1024, ffdhe2048-8192) and suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
 * where none are given; the sizes a connection needs. Returns 0; -1 for no key or no random
 * source, a list over its bound or naming a group or suite the engine lacks, a flag the engine
 * does not know, no chain, protocols that are not a ProtocolNameList's contents, a reserved field
 * not zero, a compression bit RFC 8879 does not define (4g), a keylog in a library built
 * without the key log, or (6f) validation's fields apart: a trust store without client
 * authentication's flags or without a clock, chain_max past HTTPASM_CHAIN_MAX, a verify_flags
 * bit not one of httpasm_path_options' four, policies that are not OBJECT IDENTIFIERs (or a
 * length without them), or any of those fields set without a store, (7c) ocsp without
 * ocsp_lengths or the reverse, or HTTPASM_TLS_STATUS_REQUEST without a store, (8b) ct_logs
 * without ct_log_count or the reverse, a ct_policy whose reserved field is set, a ct_policy or
 * HTTPASM_TLS_CT_SOFT without ct_logs, or ct_logs or _CT_SOFT without a store; -2 for a
 * certificate that does not parse or a leaf whose key is not
 * config->key's, or (7c) a staple init will not send: not a successful OCSPResponse, of no
 * octets or past HTTPASM_TLS_STAPLE_MAX, a length without its response, the leaf's beside a
 * delegated credential past its entry's 65,535 octets of extensions, or a stapled message past
 * 2^24 - 1 octets, or (8c) an SCT list init will not send: a length without its list, under 3
 * or past 65,537 octets, a list length other than the octets after it, a SerializedSCT empty or
 * past the list, the leaf's extensions past 65,535 octets with it (beside the credential's and
 * the leaf's staple, where there are those: 65,531 octets of list at most alone), or an SCT twin
 * past 2^24 - 1 octets; -3 when buffer is too small (config->certificate_length then holds the
 * octets needed: with compression, the CompressedCertificate messages' room by their encoders'
 * bounds - more than they end up taking, so call once with a NULL buffer and 0 capacity to learn
 * it; with staples (7c), the stapled twins - the plain message, and the credential's, again with
 * each response's status_request - with an SCT list (8c), the SCT twins of each message made -
 * again with the list in the leaf's entry - and their compressed messages too).
 * With compression (4g) init runs the encoders: about 88 KiB of stack. */
int httpasm_tls13_server_config_init(httpasm_tls13_server_config *config,
                                     const uint8_t *const *chain, const size_t *lengths,
                                     size_t count, uint8_t *buffer, size_t capacity);

/* Starts a server connection in memory[0..length), at least config->memory octets (the
 * reassembly span, the peer chain's with client authentication or an SNI callback, the
 * validation's room with a trust store (6f), then the output span: a server whose SNI callback
 * switches configurations sizes it for the largest of them - a configuration switched to
 * validates only in a room the started one made, its chain_max no larger, or the handshake ends
 * with internal_error), which the connection uses until it is wiped. The configuration must
 * outlive the connection and stay as init left it while any connection uses it (every
 * connection reads it live). Returns 0, or -1 when length is too small, or when the
 * configuration was edited since init past the bounds that keep a connection inside its memory
 * (the spans' sum over length, 0 or more than 16 groups, 0 or more than 4 suites, a chain_max
 * past HTTPASM_CHAIN_MAX).
 * Footgun: an output_min lowered by hand is not caught; such a connection fails its handshake
 * with internal_error when its flight does not fit, without writing past its spans. */
int httpasm_tls13_server_init(httpasm_tls13_connection *c, const httpasm_tls13_server_config *config,
                              uint8_t *memory, size_t length);

/* Checks a client's configuration and fills its "out" fields: with a key, the Certificate
 * message built from chain[0..count) (DER certificates, the leaf first) into buffer[0..capacity)
 * and the leaf's public key matched to config->key; the library's groups and suites where none
 * are given; share_count's default; the sizes a connection needs. Without a key, count must be
 * 0 (a chain proves nothing without its key). Returns 0; -1 for no random source, a key without
 * a chain or a chain without a key, a list over its bound or naming a group or suite the engine
 * lacks, a share_count over the groups' count or 4, a flag the engine does not know, a
 * max_message under 512 or too small for the shares' private parts, a key that makes no TLS
 * 1.3 signature, protocols that are not a ProtocolNameList's contents, so many that the largest
 * ClientHello would not fit one record (2^14 octets), a reserved field not zero, a compression
 * bit RFC 8879 does not define (4g), a keylog in a library built without the key log, or (6f)
 * validation's fields apart: a trust store without a clock, chain_max past HTTPASM_CHAIN_MAX, a
 * verify_flags bit not one of httpasm_path_options' four, policies that are not OBJECT
 * IDENTIFIERs (or a length without them), or any of those fields set without a store, (7c)
 * staples without a key and chain, ocsp without ocsp_lengths or the reverse, or
 * HTTPASM_TLS_STATUS_REQUEST without a store, (8b) CT's fields apart as the server
 * configuration's, or (8c) scts or scts_length without a key and chain; -2 for a certificate
 * that does not parse or a leaf whose key is not config->key's, or (7c) a staple or (8c) an SCT
 * list init will not send (as the server configuration's); -3 when buffer is too small
 * (config->certificate_length then holds the octets needed, with compression and a key the
 * compressed messages' room too, with staples the stapled twins', with an SCT list the SCT
 * twins'). With compression and a key (4g) init runs the encoders: about 88 KiB of stack. */
int httpasm_tls13_client_config_init(httpasm_tls13_client_config *config,
                                     const uint8_t *const *chain, const size_t *lengths,
                                     size_t count, uint8_t *buffer, size_t capacity);

/* Starts a client connection in memory[0..length), at least config->memory octets (the
 * reassembly span, the peer-chain span, then the output span), and queues its ClientHello in the
 * output (httpasm_tls13_output: send it, then feed the server's records to
 * httpasm_tls13_receive). The randomness is drawn in a fixed order: the client random (32
 * octets), the legacy_session_id (32), then each share's private parts in the hello's order
 * (X25519MLKEM768: ML-KEM's seed d || z, 64 octets, then X25519's scalar; the SecP hybrids: the
 * ECDH scalar, again while out of range, then the seed); after a HelloRetryRequest, its group's
 * share's; (4f5) offering ECH, then the outer hello's random (32) and the HPKE ikm (Nsk octets of
 * the config's KEM), and with a session the outer hello's GREASE pre_shared_key (its identity with
 * its age, its binder); sending GREASE, its config_id and AEAD selector (2: the AEAD varies, RFC
 * 9849 6.2.1), an X25519 scalar (32) and its payload;
 * then a CertificateVerify's salt or hedging when the server asks for our certificate.
 * options (4f; NULL: none): a server_name for the hello (kept by the connection:
 * httpasm_tls13_server_name), and a session httpasm_tls13_session_save wrote, whose PSK the
 * hello offers (with key shares still: psk_dhe_ke) - only under the server_name the session was
 * got under (RFC 9846 4.7.1-5) - with HTTPASM_TLS_RESUME_EARLY_DATA, and a session that allows
 * it, 0-RTT: offered only under the session's protocol (none, or one the configuration offers
 * again), change_cipher_spec right after the hello, and httpasm_tls13_send sealing early data
 * (up to the session's allowance, in records within its server's record_size_limit) until the
 * server's Finished - CONNECTED's flags then say whether the server took it (EARLY_ACCEPTED) or
 * not (EARLY_REJECTED: it never arrived; sending it again is the caller's choice, and only under
 * the same protocol: httpasm_tls13_alpn, RFC 9846 4.3.10). The session and the configuration must
 * outlive the handshake and stay as given. (4f5) ech_configs, on a configuration with
 * HTTPASM_TLS_CLIENT_ECH: the list's first config the client can use (version 0xfe0d, a KEM and
 * suite of httpasm_hpke_*'s, a public_name of RFC 9849 6.1.7's syntax, no mandatory extension)
 * is offered - the hello built is ClientHelloInner (the server_name, protocols and session the
 * real server is asked for) and what goes out is ClientHelloOuter (the config's public_name, no
 * protocols, the inner hello sealed to the config's key: 6.1); none usable, GREASE (6.1). The list
 * is read during the call alone. HTTPASM_TLS_GREASE_ECH without a list: GREASE (6.2: an
 * encrypted_client_hello no server opens, so connections without ECH look like those with it).
 * httpasm_tls13_ech reports how ECH went; a rejected connection completes the outer handshake
 * (RFC 9849 6.1.7: an empty Certificate when the server asks, then the client's Finished) and
 * fails with ech_required right after it, its retry configs held for the caller.
 * Returns 0; -1 when length is too small or the configuration was edited since init past the
 * bounds that keep a connection inside its memory (nothing written); -3 for options init cannot
 * take: a flag or a reserved field it does not know, a length without its pointer, a server_name
 * that is not a DNS host name, ech_configs or HTTPASM_TLS_GREASE_ECH on a configuration without
 * HTTPASM_TLS_CLIENT_ECH, ech_configs that are not an ECHConfigList (a length not the rest, a
 * config past it, a 0xfe0d config whose contents do not read - anywhere in the list, after a
 * usable config too: the list is read whole), (6f) an identity that is neither a DNS name nor an
 * IP address (httpasm_identity_host's -1), or a configuration with a trust store and neither a
 * server_name nor an identity (a chain naming any server authenticates none) (nothing
 * written); -2 for a session that cannot be offered (not
 * one session_save wrote, past its lifetime or seven days by the configuration's clock, seven
 * days past the full handshake that authenticated the server - a chain of resumptions does not
 * stretch it - no clock to judge it by, no configured suite of its hash, got under another
 * server_name, or - 6f, with a trust store - one whose handshake the engine did not validate, or
 * validated for another reference identity, or - 8b, with ct_logs - whose server's SCTs it did not
 * judge compliant, or - M3 step 9 - a TLS 1.2 session (HTTPASM_TLS_TICKET_TLS12) on a
 * configuration of HTTPASM_TLS_TLS13_ONLY, beside ech_configs (RFC 9849 6.1: no TLS 1.2 session
 * is offered with ECH), or whose TLS 1.2 suite's AEAD no configured suite has: nothing written;
 * start without it). (M3 step 9) A TLS 1.2 session goes in session_ticket (RFC 5077 3.4) - no
 * TLS 1.3 PSK, no 0-RTT whatever the flags - and resumes only with a TLS 1.2 server; -1 when the
 * random source failed, or (4f5)
 * when the chosen config's public key is one HPKE's Encap refuses (an X25519 or X448 key making
 * the all-zero shared secret, a NIST curve point off its curve: RFC 9180 7.1.4 - the config reads,
 * its key's value is found out only by sealing; no hello goes that could not hide its name), or
 * when a configuration whose output_min was edited down leaves no room for the hello (the
 * connection is failed, internal_error, nothing queued: wipe it).
 * The engine proves the server holds its certificate's key; with a trust store (6f) it also
 * validates the chain and holds its end entity to the reference identity, ending the handshake
 * with the reason's alert ("The engines' validation"). Footgun: WITHOUT a trust store, whether
 * the certificate is to be trusted (its issuer, its names, its dates) is the CALLER's decision -
 * look at httpasm_tls13_peer_certificates (or, resumed, httpasm_tls13_resumed's hash of the
 * certificate the session's first handshake proved) before sending or taking any application
 * data: the handshake completes with any server that holds its own certificate's key. Footgun:
 * 0-RTT data is replayable (RFC 9846 8) - send early only what the server may act on twice; and
 * it goes before the server is authenticated at all (the session's validation is all there is). */
int httpasm_tls13_client_init(httpasm_tls13_connection *c, const httpasm_tls13_client_config *config,
                              uint8_t *memory, size_t length,
                              const httpasm_tls13_client_options *options);

/* Takes the record at the start of in[0..length), opened in place (in is the caller's and is
 * written: decrypted records become their plaintext). Returns the record's octets, consumed,
 * with *event saying what it brought; 0 when no whole record is there yet (nothing consumed);
 * or -1 when the connection failed (event->kind FAILED, event->alert the alert, event->flags
 * HTTPASM_TLS_EVENT_PEER when the peer sent it; ours is queued in the output - unless our
 * close_notify went before: nothing follows it, RFC 9846 6.1). After a failure every call
 * answers the same. Whatever the call answers, output may wait: check
 * httpasm_tls13_output. The engine's randomness is drawn in a fixed order (for replaying a
 * trace): a HelloRetryRequest answering an outer hello whose ECH was rejected (no key opened it,
 * GREASE among those) first draws its encrypted_client_hello's 8 octets (RFC 9849 7.1); then,
 * at the ServerHello, the server random (32 octets); then the key share's private parts in the order its
 * share carries them (X25519MLKEM768: ML-KEM's m, then X25519's scalar; an ECDH scalar drawn
 * again while out of range; P-521's 66 octets with the first masked to its one bit); then the
 * CertificateVerify's (an RSA-PSS salt of the hash's length, or ECDSA hedging of the curve's
 * scalar size; none for EdDSA; none at all when a PSK was taken); then, after the client's
 * Finished, each ticket's ticket_age_add (4 octets) and, sealed by the engine, its salt (16).
 * The stack it needs: about 64 KiB (RSA's signing and FFDHE's frames; 4g's Brotli decoder,
 * taking a compressed Certificate, about as much), touched a page at a time. */
int64_t httpasm_tls13_receive(httpasm_tls13_connection *c, uint8_t *in, size_t length,
                              httpasm_tls13_event *event);

/* The octets queued to send: *out and the count (0: none). They stay until _output_done. */
size_t httpasm_tls13_output(const httpasm_tls13_connection *c, const uint8_t **out);

/* Takes n octets (at most what httpasm_tls13_output gave) off the front of the output. */
void httpasm_tls13_output_done(httpasm_tls13_connection *c, size_t n);

/* Seals application data into the output, records of up to 2^14 octets each (fewer under the
 * peer's record_size_limit): returns how many octets of data it took (as many as fit: fewer,
 * even 0, when the output is full: drain it and call again); or -1 before our Finished is out,
 * after our close_notify, or after a failure. A KeyUpdate the peer asked for is queued by the
 * receive that read the request - one for all the requests read while we send no data (RFC
 * 9846 4.7.3's single update), the data we send then letting the next request have its own;
 * when the output had no room for it then, it goes first here. Under AES-GCM one of ours goes
 * before the key's 2^24.5 records run out (RFC 9846 5.5). A
 * client offering 0-RTT (4e) may send before the handshake completes: early data, up to its
 * session's allowance (0 once it is spent), until the server's EncryptedExtensions rejects it
 * or its Finished closes it (-1 then until our Finished). (M3 step 9) A TLS 1.2 connection sends
 * once connected - both Finished messages verified (RFC 5246 7.3: -1 before, a resumed server's
 * after its own Finished included; no False Start) - and cannot rekey: under AES-GCM the write
 * key's last record but one ends its data, a call that then takes nothing answering -1 (close
 * the connection: the close_notify still fits). */
int64_t httpasm_tls13_send(httpasm_tls13_connection *c, const uint8_t *data, size_t length);

/* httpasm_tls13_send's work with the records sealed straight into the caller's
 * out[0..capacity) - its socket's send buffer, say - instead of the connection's output: no copy
 * out of the output afterwards, and records as large as the buffer holds (each up to a record's
 * content, as many as fit), where the output's span, sized for the handshake's flight, cuts them
 * small (M2 step 6g: the HTTPS server seals its responses so). Only behind an empty output:
 * while it holds octets (a KeyUpdate, an alert, tickets, a post-handshake answer) nothing is
 * sealed and 0 is returned - send those first, then call again, and the order on the wire holds;
 * likewise when the call itself queues a KeyUpdate owed to the peer (RFC 9846 4.7.3) or due
 * before AES-GCM's record limit (5.5). Returns the plaintext octets taken (0 also when not one
 * octet of content fits), *written the records' octets written into out (0 when nothing was);
 * or -1 as httpasm_tls13_send: before our Finished is out (0-RTT aside), after our close_notify,
 * after a failure. written must not be NULL. */
int64_t httpasm_tls13_send_to(httpasm_tls13_connection *c, const uint8_t *data, size_t length, uint8_t *out,
                              size_t capacity, size_t *written);

/* Queues close_notify: nothing more will be sent (the peer may go on sending, and what it sends
 * is still read: RFC 9846 6.1 closes one direction) - no KeyUpdate answer, no post-handshake
 * answer, and no error alert either when the peer's records then fail the connection (the
 * failure is reported by httpasm_tls13_receive alone). Returns 0, or -1 when the connection
 * cannot (failed, already closed, or the output is full). */
int httpasm_tls13_close(httpasm_tls13_connection *c);

/* Ends the connection with an error alert of the caller's (HTTPASM_TLS_ALERT_*, 1 to 255), as the
 * engine ends one by itself: for what the engine leaves to its caller, a client's certificate above
 * all. The alert is queued (send the output, then close), the keys are gone, and every later call
 * answers HTTPASM_TLS_EVENT_FAILED with it. After httpasm_tls13_close nothing is queued, for nothing
 * may follow a close_notify; nor on a QUIC connection, whose caller closes it with 0x0100 + the alert.
 * Returns 0, or -1 where nothing happened: the connection had failed already, or the number is no
 * error alert (0 is close_notify's). */
int httpasm_tls13_abort(httpasm_tls13_connection *c, uint32_t alert);

/* For a server that judges its clients' certificates itself: called right behind httpasm_tls13_server_init,
 * it keeps the session tickets back from a client that shows a certificate, until httpasm_tls13_give_tickets.
 * Without it they are in the same output as the handshake's end, before anybody could judge: a client that
 * is refused then has them, and whoever comes back with a ticket shows no certificate and is let in
 * (httpasm_tls13_resumed tells of it). A client that shows none, and one that comes with a ticket, get theirs
 * as ever. The server of this library does it by itself where it has a tls_judge. */
void httpasm_tls13_hold_tickets(httpasm_tls13_connection *c);

/* The client may have its tickets (httpasm_tls13_hold_tickets). Over TLS 1.3 call it once you have judged the
 * certificate, behind CONNECTED: they are queued now, send the output. Over TLS 1.2 their one place is inside
 * the handshake: call it at HTTPASM_TLS_EVENT_AUTHENTICATED, or the client gets an empty one and never any
 * other. Returns 0, also where nothing was held; -1 for a connection that failed. */
int httpasm_tls13_give_tickets(httpasm_tls13_connection *c);

/* Queues a KeyUpdate (request: 1 asks the peer to update its keys too) and moves to the next
 * write key (RFC 9846 4.7.3). One request is outstanding at most: while the peer has not answered
 * our last update_requested with a KeyUpdate of its own, a request goes as update_not_requested
 * (our keys still move). A connection sends 2^48 - 1 KeyUpdates at most (4.7.3's epoch limit; the
 * peer's update_requested is ignored past it). Returns 0, or -1 before the handshake completed,
 * after a failure or close_notify, when the output is full, once the epoch is spent, or (M3 step
 * 9) on a TLS 1.2 connection (no KeyUpdate in TLS 1.2: rekeying is a renegotiation, which the
 * engine never does). */
int httpasm_tls13_key_update(httpasm_tls13_connection *c, int request);

/* Post-handshake authentication (RFC 9846 4.7.2), a server's: queues a CertificateRequest (16
 * random octets of context, the handshake's signature schemes). The client's answer comes through
 * httpasm_tls13_receive - its Certificate, its CertificateVerify, its Finished, each judged as
 * in the handshake - and ends with HTTPASM_TLS_EVENT_AUTHENTICATED, its chain then
 * httpasm_tls13_peer_certificates' (0 entries: the client declined; whether to go on is the
 * caller's). Application data and KeyUpdates may come before the answer begins, not between its
 * messages (unexpected_message). Returns 0; or -1 with nothing sent: the handshake not
 * completed, a failure or our close_notify, a client that did not offer post_handshake_auth, a
 * connection started without client authentication configured (HTTPASM_TLS_CLIENT_AUTH_REQUEST,
 * _REQUIRE, or _POST to ask only after the handshake: its chain would have no span),
 * a request already outstanding, the random source failing, the output full, a client
 * connection (a client answers requests; it does not make them), (M3 step 9) a TLS 1.2
 * connection (its only such request is a renegotiation, which the engine never makes), or (M5's
 * client, C3d) a connection whose ALPN chose "h2" (RFC 9113 9.2.3: HTTP/2 servers MUST NOT -
 * whether the client offered post_handshake_auth or not, as with a QUIC connection). */
int httpasm_tls13_request_certificate(httpasm_tls13_connection *c);

/* What the handshake chose: the suite, the group and the signature scheme (0 for those not
 * chosen yet; the scheme is the server's CertificateVerify's, on both sides - a server chooses
 * it with the suite, from the first ClientHello, so a HelloRetryRequest's connection reports it
 * too). Returns the connection's state's progress: 0 before a ServerHello (a server's until it
 * sent its ServerHello or a HelloRetryRequest; a client's until the server's ServerHello came,
 * even after a HelloRetryRequest, whose suite and group it reports), 1 while the handshake goes
 * on, 2 once connected, -1 after a failure. (M3 step 9) Under TLS 1.2 the suite is TLS 1.2's
 * (0xC02B, 0xCCA8, ...), the group the ServerKeyExchange's, the scheme its signature's
 * SignatureAndHashAlgorithm (ECDSA's 0x0403 on any curve: TLS 1.2 binds none); a resumed TLS 1.2
 * connection exchanged and signed nothing - group and scheme 0. */
int httpasm_tls13_negotiated(const httpasm_tls13_connection *c, uint32_t *suite, uint32_t *group,
                             uint32_t *scheme);

/* (M3 step 9) The protocol version the handshake negotiated: 0x0304 (TLS 1.3) or 0x0303 (TLS
 * 1.2), once settled - a server's at the ClientHello it answered, a client's at the server's
 * ServerHello (a HelloRetryRequest settles TLS 1.3); 0 before, and after a failure that came
 * first. The httpasm_tls13_* calls serve both versions; what TLS 1.2 lacks they refuse (see "TLS
 * 1.2" above). A leaf: no side effects. */
int httpasm_tls13_version(const httpasm_tls13_connection *c);

/* The peer's certificate_list as it sent it (each CertificateEntry: cert_data, extensions; the
 * leaf first; walk it with httpasm_tls13_certificate_entry): a server's client's, a client's
 * server's. *list and *length (either may be NULL), valid until the connection is wiped. Returns
 * its entries' count (0: a client sent an empty Certificate, which
 * HTTPASM_TLS_CLIENT_AUTH_REQUEST takes; a server's is never empty), or -1 before the peer's
 * Certificate came (on a server, no client authentication configured; or the handshake not that
 * far). Once the handshake completed with entries, the peer proved it holds the leaf's key;
 * with a trust store in the configuration the engine also validated the chain (6f: below,
 * httpasm_tls13_peer_verified); without one, trusting the chain - for a client, that it names
 * the server it meant to reach - is the caller's decision (see HTTPASM_TLS_CLIENT_AUTH_REQUEST
 * and httpasm_tls13_client_init). */
int httpasm_tls13_peer_certificates(const httpasm_tls13_connection *c, const uint8_t **list,
                                    size_t *length);

/* (M5's client, C5) "tls-server-end-point" (RFC 5929 4): what binds an authentication to the TLS connection it goes over,
 * so that a token somebody passes on over a connection of their own is of no use to them. certificate[0..length) is the
 * DER of the certificate the server showed: the first entry of httpasm_tls13_peer_certificates. Writes its hash, by the
 * hash of its own signature's algorithm, SHA-256 where that is MD5 or SHA-1, and returns the octets: 32, 48 or 64. 0: no
 * certificate, or one that RFC 5929 gives no hash to - signed without one (Ed25519, Ed448) or with two -, or whose hash
 * is not known here (SHA-224, the SHA-512 truncations, SHA-3's, SHA-1 inside RSASSA-PSS). The prefix
 * "tls-server-end-point:" is the caller's to put before it. */
int httpasm_tls_server_end_point(const uint8_t *certificate, size_t length, uint8_t out[64]);

/* ------------------------------------------------------------------------------------------
 * TLS 1.3's QUIC mode (M4 step 3; RFC 9001 4, 8): the engine's handshake for a QUIC transport.
 * QUIC carries the handshake messages in CRYPTO frames, one byte stream per encryption level,
 * and protects packets itself: no records, no record protection. A QUIC connection
 * (httpasm_tls13_quic_*_init, on a configuration with HTTPASM_TLS_QUIC) takes the peer's
 * handshake bytes level by level (httpasm_tls13_quic_receive), hands ours over level by level
 * (_output, _output_done) and the secrets each level opens (_secret), carries the transport
 * parameters both ways (the inits' params, _params), and leaves out what QUIC removes: no
 * change_cipher_spec, an empty legacy_session_id, no EndOfEarlyData, no KeyUpdate, no
 * post-handshake authentication, no alerts (a failure's event names the QUIC error to close
 * with). Everything else - suites, groups, certificates, resumption, 0-RTT, ECH, validation -
 * is the engine's as on TCP. The record calls (httpasm_tls13_receive, _send, _send_to, _close,
 * _key_update, _request_certificate) refuse a QUIC connection, and the QUIC calls a record one.
 * ------------------------------------------------------------------------------------------ */
#define HTTPASM_QUIC_INITIAL          0     /* encryption levels (RFC 9001 4.1.3): Initial (the
                                             * hellos; its keys are QUIC's own, from the first DCID) */
#define HTTPASM_QUIC_EARLY            1     /* 0-RTT: a secret alone, no CRYPTO data */
#define HTTPASM_QUIC_HANDSHAKE        2
#define HTTPASM_QUIC_APPLICATION      3     /* 1-RTT (tickets after the handshake) */
#define HTTPASM_QUIC_PROTOCOL_VIOLATION 0x0a  /* a failed QUIC connection's event.alert: this */
#define HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR 0x08  /* or this (the peer's parameters past our
                                             * room), or CRYPTO_ERROR + the TLS alert: */
#define HTTPASM_QUIC_CRYPTO_ERROR     0x100 /* 0x0100-0x01ff (RFC 9001 4.8) */
#define HTTPASM_TLS_QUIC_PARAMS_MAX   2048  /* transport parameters, octets at most: ours (the
                                             * inits refuse more) and the peer's (more:
                                             * TRANSPORT_PARAMETER_ERROR) */

/* Starts a QUIC server connection as httpasm_tls13_server_init starts a record one, on a
 * configuration with HTTPASM_TLS_QUIC. params[0..params_length): our transport parameters (RFC
 * 9000 18, encoded by the caller), sent in EncryptedExtensions - kept by pointer: they must stay
 * until the handshake's flight is built (the ClientHello's receive, or after a HelloRetryRequest
 * the second hello's). context[0..context_length): the early-data context - what this server's
 * 0-RTT relies on (its transport parameters' limits, RFC 9000 7.4.1; its application's settings)
 * in any encoding kept stable - whose hash every ticket it issues carries: 0-RTT is accepted only
 * with a ticket of the same context (RFC 9001 4.6.2). Returns 0, or -1 (nothing written): another
 * configuration, more than HTTPASM_TLS_QUIC_PARAMS_MAX octets of parameters, a length without its
 * pointer, or what httpasm_tls13_server_init refuses. */
int httpasm_tls13_quic_server_init(httpasm_tls13_connection *c,
                                   const httpasm_tls13_server_config *config, uint8_t *memory,
                                   size_t length, const uint8_t *params, size_t params_length,
                                   const uint8_t *context, size_t context_length);

/* Starts a QUIC client connection as httpasm_tls13_client_init starts a record one (the same
 * options and answers), on a configuration with HTTPASM_TLS_QUIC, its ClientHello queued at the
 * Initial level (httpasm_tls13_quic_output): TLS 1.3 alone, no legacy_session_id (so none drawn:
 * the client random, then the shares'), no record_size_limit, our transport parameters
 * params[0..params_length) - kept by pointer until the ServerHello (a second hello repeats them).
 * With 0-RTT offered, its secret is there at once (httpasm_tls13_quic_secret: EARLY, write, the
 * session's suite) and no change_cipher_spec goes. Returns as httpasm_tls13_client_init does;
 * -1 also for another configuration, more than HTTPASM_TLS_QUIC_PARAMS_MAX octets, or a length
 * without its pointer. */
int httpasm_tls13_quic_client_init(httpasm_tls13_connection *c,
                                   const httpasm_tls13_client_config *config, uint8_t *memory,
                                   size_t length, const httpasm_tls13_client_options *options,
                                   const uint8_t *params, size_t params_length);

/* The peer's CRYPTO data at `level`, the next data[0..length) of that level's stream in order
 * (QUIC reassembles its frames and holds data of a level TLS does not read yet). The level must
 * be the one TLS reads now - Initial until the hello that answers ours, Handshake until the
 * peer's Finished, 1-RTT after - or the connection fails PROTOCOL_VIOLATION (RFC 9001 4.1.3); so
 * it does when octets follow, in the same call, the message that moved the level on. data is the
 * caller's and may be written (messages are read in place). Returns length with *event as
 * httpasm_tls13_receive's (NONE, CONNECTED with its flags, TICKET), or -1: failed, event.kind
 * FAILED and event.alert the QUIC transport error to close with (CRYPTO_ERROR + the alert,
 * PROTOCOL_VIOLATION, TRANSPORT_PARAMETER_ERROR) - no alert is ever queued (4.8), and what was
 * queued before the failure is dropped (QUIC closes the connection: CONNECTION_CLOSE alone goes),
 * every secret forgotten. length 0 takes nothing. After each call take what is queued (_output)
 * and the secrets that came (_secret). Footgun: httpasm_tls13_output is the record connection's -
 * on a QUIC one it answers the chunks' raw octets, headers and all: take them through _output. */
int64_t httpasm_tls13_quic_receive(httpasm_tls13_connection *c, int level, uint8_t *data,
                                   size_t length, httpasm_tls13_event *event);

/* Our next handshake octets: the first queued chunk's, *level its level and *out its octets, and
 * their count; 0 when nothing is queued or on a record connection (*level -1, *out NULL). They
 * stay until _output_done; chunks come in the order made, the level never going down within a
 * flight. Copy them into that level's CRYPTO stream: QUIC keeps them until acknowledged.
 * level and out must not be NULL. */
size_t httpasm_tls13_quic_output(const httpasm_tls13_connection *c, int *level, const uint8_t **out);

/* Takes n octets off the first queued chunk (n past its count: the chunk whole, no more). */
void httpasm_tls13_quic_output_done(httpasm_tls13_connection *c, size_t n);

/* A level's secret (RFC 9001 4.1.4), `write` 0 for the peer's direction, 1 for ours: when the
 * handshake made it, secret[0..48) gets it (its octets: 32 under SHA-256 suites, 48 under
 * SHA-384) and *suite (may be NULL) the cipher suite - what httpasm_quic_key_init takes. Returns
 * the octets, 0 when not there (not yet made, discarded, or the connection failed), -1 for a
 * level outside EARLY..APPLICATION, a direction other than 0 and 1, or a record connection. The
 * Initial level's secrets are QUIC's (httpasm_quic_initial_secrets). Footgun: QUIC's key updates
 * derive from the 1-RTT secrets (httpasm_quic_key_update): take them before discarding them, and
 * keep them as secret as keys. */
int httpasm_tls13_quic_secret(const httpasm_tls13_connection *c, int level, int write,
                              uint8_t secret[48], uint32_t *suite);

/* Forgets a level's secrets, both directions (RFC 9001 4.9: when QUIC discards that level's
 * keys); the handshake goes on with its own copies. Nothing for another level or connection. */
void httpasm_tls13_quic_discard(httpasm_tls13_connection *c, int level);

/* The peer's transport parameters as its ClientHello or EncryptedExtensions carried them
 * (copied): *params and *length (either may be NULL), valid until the wipe. Returns 0, or -1
 * before they came or on a record connection. Validating them (RFC 9000 7.3, 18.2) is QUIC's; a
 * client takes a server's as authenticated once the handshake completes (RFC 9001 4.1.3). */
int httpasm_tls13_quic_params(const httpasm_tls13_connection *c, const uint8_t **params,
                              size_t *length);

/* The QUIC version the connection runs (RFC 9369 5): a server's tickets carry it, and a QUIC
 * ticket resumes only under the version that issued it - a server MUST NOT accept one from
 * another version (RFC 9369 5). Set it before the ClientHello is taken, after a compatible
 * negotiation's switch; unset it is 0, and tickets issued under 0 resume under 0 alone. A
 * client's is kept and used for nothing (a client checks a session's version itself). Returns 0,
 * or -1 for a record connection. */
int httpasm_tls13_quic_version(httpasm_tls13_connection *c, uint32_t version);

/* ------------------------------------------------------------------------------------------
 * The engines' validation (M3 step 6f): a configuration with a trust store (.trust) makes the
 * engine judge the peer's certificate chain itself, as the handshake goes - the caller's
 * decision of M2 becomes the library's. When the peer's Certificate comes (before its
 * CertificateVerify, as OpenSSL, BoringSSL and Go judge it), a client first holds its end entity
 * (the list's first certificate, the first of every path) to the connection's reference identity
 * (RFC 9525: httpasm_identity_dns or _ip - the options' identity, else its server_name; with ECH
 * rejected, the offered config's public_name, RFC 9849 6.1.7, before ech_required) - (6g) before
 * any path is searched, as OpenSSL's verify_chain checks the host before the signatures and Go's
 * Verify before it builds a chain, so a chain for another name costs one certificate's read.
 * Then the certificate_list - the end entity first, the rest in any order, extraneous
 * certificates among them - goes to httpasm_chain_verify: a path to one of the store's anchors,
 * valid by RFC 5280 6.1 at the configuration's clock's time, for the purpose of the peer's role (a
 * server's chain: id-kp-serverAuth; a client's: id-kp-clientAuth), under the configuration's
 * verify_flags and policies, (7a) each certificate's revocation judged by the configuration's
 * crls when it has a store (its revocation flags: the end entity alone, soft) and (7c) by the
 * OCSP responses the peer stapled when the configuration asked for them
 * (HTTPASM_TLS_STATUS_REQUEST: a client's ClientHello offers status_request, a server's
 * CertificateRequests carry it empty) - each CertificateEntry's status_request a CertificateStatus
 * (RFC 6066 8, in the entry of the certificate it is about: RFC 9846 4.5.1.1) whose response is
 * evidence for the certificate its CertID names, judged by 7b's rules before the CRLs (an
 * authorized responder, fresh at the clock's time, the newest word; a CRL's listing still revokes
 * after a good); the path's end
 * entity's keyUsage, when present, must allow digitalSignature (RFC 9846 4.5.1.2: TLS 1.3
 * authenticates by its CertificateVerify). A server checks no identity: which client it is, is
 * the application's to decide from the validated chain. A chain that fails ends the handshake
 * with the alert for its reason (RFC 9846 6.2) - the first check that fails gives it: a chain
 * for another name is bad_certificate whatever else is wrong with it:
 *   unknown_ca               no path to an anchor (HTTPASM_PATH_ERROR_UNTRUSTED), or none within
 *                            a path's bound (LENGTH)
 *   certificate_expired      a certificate of the path outside its validity at the time
 *                            (EXPIRED, NOT_YET_VALID: 6.2's "expired or is not currently valid")
 *   unsupported_certificate  a CA key the library does not take (KEY), a critical extension it
 *                            does not process (CRITICAL), a name form a constraint names that it
 *                            cannot check (NAME_FORM), an extKeyUsage without the role's purpose
 *                            (PURPOSE), an end entity's keyUsage without digitalSignature
 *   bad_certificate          a certificate that does not read or verify, or breaks a rule of the
 *                            path (MALFORMED, UNSIGNED, SIGNATURE, ISSUER, NOT_CA, PATH_LENGTH,
 *                            KEY_USAGE, NAME, POLICY, DUPLICATE) or, under HTTPASM_PATH_STRICT in
 *                            verify_flags, of RFC 5280's profile (PROFILE), a signature under an algorithm
 *                            the library does not verify (ALGORITHM: RFC 9846 4.5.1.3-4 names
 *                            bad_certificate for MD5's and SHA-1's) - and an end entity that does
 *                            not name the reference identity (RFC 9525 6.6: "a bad certificate
 *                            error"), or whose extensions do not read when its name is sought
 *   certificate_revoked      (7a) a certificate of the path an authentic CRL lists, or (7c) an
 *                            authentic stapled response says revoked (REVOKED; a hold too)
 *   certificate_unknown      a list longer than chain_max, a search past its bounds (WORK), or
 *                            (7a) a certificate whose status no CRL of the store nor (7c) stapled
 *                            response determined (REVOCATION_UNKNOWN: 6.2's "some other issue ...
 *                            rendering it unacceptable"; not under HTTPASM_REVOCATION_SOFT) - the
 *                            end entity's with a staple of its own aside:
 *   bad_certificate_status_response  (7c, RFC 6066 8) the end entity stapled a response and its
 *                            status, judged, was not that response's word: the response unknown,
 *                            stale, not yet valid, from no authorized responder, about another
 *                            certificate, signed wrongly, or outweighed (a status a CRL
 *                            determined instead). An end entity nobody judges (not asked by the
 *                            revocation flags, exempt by RFC 9608 4's noRevAvail, or trusted as
 *                            itself: an anchor is trusted as given, its revocation the store's)
 *                            leaves its staple unjudged, whatever it says; a CA's staple that
 *                            fails is certificate_unknown's, not this alert's
 *   certificate_unknown      (8b) a valid path's end entity whose SCTs do not comply with the
 *                            CT policy (RFC 6962 3: "TLS clients MUST reject certificates that do
 *                            not have a valid SCT"; not under HTTPASM_TLS_CT_SOFT)
 *   internal_error           the clock not readable then
 * (8b) Certificate Transparency: with ct_logs, once the path is valid (and its staple
 * satisfactory) the engine judges the end entity's SCTs from RFC 6962 3.3's three sources - the
 * certificate's own extension, the signed_certificate_timestamp extension of its CertificateEntry
 * (a client's ClientHello offers it, a server's CertificateRequests carry it empty: an entry may
 * carry one only when asked, unsupported_extension otherwise; the leaf's alone is read) and the
 * single response about it in the OCSP response stapled with it (its SCT list extension, found
 * by the certificate's serial and its issuer key's hash; the SCTs are the logs' word, which
 * httpasm_ct_check verifies, whatever the response's own standing) - by httpasm_ct_check against
 * ct_logs and ct_policy at the clock's
 * time, the precertificate's issuer key the path's (the certificate that issued the end entity,
 * received or the anchor). A chain that does not comply ends the handshake certificate_unknown
 * (above), unless HTTPASM_TLS_CT_SOFT; either way httpasm_tls13_peer_ct gives the verdict and
 * each SCT's. Resumption carries a compliant verdict over (HTTPASM_TLS_TICKET_CT): a client with
 * ct_logs offers only a session whose server's SCTs the engine judged compliant (init's -2
 * otherwise), a server with ct_logs takes a ticket with a client certificate behind it only so.
 * Footgun: under HTTPASM_TLS_CT_SOFT a session or ticket whose SCTs did not comply resumes under
 * no configuration with ct_logs - its next handshake is full, and judged anew.
 * A peer that stapled nothing when asked (RFC 6066 8 lets a server send none) is judged by the
 * CRLs alone. Footgun: must-staple (RFC 7633's TLS Feature extension) is not read - a client that
 * wants every server's status known sets HTTPASM_REVOCATION_END_ENTITY without _SOFT (a staple
 * or a covering CRL then required: certificate_unknown otherwise). httpasm_tls13_peer_certificates'
 * list keeps the staples as they came (each entry's status_request); the result's path.ocsp
 * names the response whose word the end entity's status took - the staples numbered from 0 in the
 * order their entries came (the leaf's, when it stapled one, is 0), -1 for none, -2 when the end
 * entity's status was not judged.
 * An empty client Certificate (a server's REQUEST) is not validated: the client declined, as
 * without a store. Resumption carries a validation over: a validating client offers only a
 * session whose full handshake the engine validated, for the same reference identity (init's
 * -2 otherwise); a validating server takes a ticket with a client certificate behind it only
 * when the engine validated that chain (HTTPASM_TLS_TICKET_VERIFIED). CONNECTED's flags - and
 * AUTHENTICATED's, after a post-handshake exchange - carry HTTPASM_TLS_EVENT_VERIFIED when the
 * peer's chain was validated.
 * The room: a connection validates in its own memory - with a store, the configuration's memory
 * grows by 464 + 32 chain_max + httpasm_chain_work(chain_max) octets rounded up to 64 (101,888
 * at HTTPASM_TLS_CHAIN_DEFAULT; 146,432 at HTTPASM_CHAIN_MAX) - verify_room in place of
 * httpasm_chain_work(chain_max) when that is larger: nothing is allocated, and no validation can
 * fail for want of memory. The time is the clock's, in seconds.
 * The search (7d3): a configuration's verify, when set, searches in httpasm_chain_verify's place -
 * the same arguments (the trust store, the received list and its staples, the options: the
 * clock's time, the role's purpose, the flags, the policies, the revocation block) with
 * verify_context first, and the work room it asked for (verify_room). httpasm_online_verify with an
 * online object (and verify_room httpasm_online_work(chain_max)) has the engine fetch what its
 * verdict lacks: the peer's chain's OCSP responses, CRLs and missing issuers - the end entity's
 * own staple, when the peer sent one, keeping its word over the cache's newer response for it
 * (RFC 6066 8's check stays the staple's: httpasm_chain_verify_online). Its answer is judged as
 * httpasm_chain_verify's - any but 0 and -1 (a -2 among them), or a -1 without an error this
 * section's table knows, is internal_error - and after its 0 the engine reads the end entity's
 * keyUsage itself: nothing in the search's room is read. Footgun: it runs inside
 * httpasm_tls13_receive - a search that fetches blocks the connection's caller for the network's
 * time (an event loop's online object is HTTPASM_ONLINE_CACHED, its cache filled elsewhere: by a
 * thread of its own verifying the same chains) - and on the caller's stack, under the engine's
 * frames: a server receiving a client's flight whose chain httpasm_online_verify judges, both CRLs
 * fetched and added, measured 24,544 octets (tests/native/stack); about 31 KiB with a long issuer
 * name's canonical form in the trust store's query. Footgun: a search may add certificates
 * to the list (the online verification's caIssuers): httpasm_tls13_peer_verified's order then
 * names indices past the peer's count - certificates the hook found, in its work room (the
 * connection's), not in httpasm_tls13_peer_certificates' list. A configuration the SNI callback
 * switches to (4f) must not ask more verify_room than the started one's.
 * Footgun: a store validates whatever it holds - the system's bundle trusts every public CA for
 * every name; a client talking to its own servers trusts its own anchors alone. The store, its
 * anchors and the policies must stay as they are while connections run.
 * Footgun: a ticket records THAT the client's chain was validated, not under which store,
 * flags or policies (as a session does in other libraries): server configurations that share
 * ticket keys or a ticket store must share their validation too, or a client one of them
 * validated resumes on another that would have refused it. A client's session binds the
 * reference identity, not the store: a client keeps the sessions of one validating
 * configuration for that configuration.
 * ------------------------------------------------------------------------------------------ */

/* chain_max's default: the certificates a peer's certificate_list may hold to be validated
 * (servers send 2 to 5; BetterTLS's path building cases send up to 36: HTTPASM_CHAIN_MAX). */
#define HTTPASM_TLS_CHAIN_DEFAULT 16

/* (7d3) verify_room's most: 16 MiB (the online verification's for 64 certificates is about 260 KiB;
 * the bound keeps every connection's memory sum far from a carry). */
#define HTTPASM_TLS_VERIFY_ROOM_MAX (1u << 24)

/* Whether the engine validated the peer's chain (6f): 0 when it has not (no trust store, a
 * client that declined, no Certificate yet, a validation that failed); 1 when this connection's
 * handshake - or, on a server, its last post-handshake authentication - validated it, *result
 * (when result is not NULL) then its httpasm_chain_result: the path as received indices from the
 * end entity up, the anchor, the policy set - valid until the connection is wiped or validates
 * again; 2 when it resumed a session (a client) or ticket (a server) whose full handshake the
 * engine validated - *result zeroed: no path was built here. */
int httpasm_tls13_peer_verified(const httpasm_tls13_connection *c, httpasm_chain_result *result);

/* (8b) The Certificate Transparency verdict on the peer's chain: 0 when none was made (no
 * ct_logs, no validation yet, one that failed before the SCTs were judged, or - a server's - a
 * post-handshake answer that declined); 1 when this connection's last validation judged them,
 * *result (when result is not NULL) httpasm_ct_check's - compliant or not: without
 * HTTPASM_TLS_CT_SOFT a chain that did not comply ended the handshake, so a connected one
 * complied; 2 when the connection resumed a session (a client) or ticket (a server) whose SCTs the
 * engine judged compliant (HTTPASM_TLS_TICKET_CT: a configuration with ct_logs resumes only such),
 * *result zeroed: nothing was judged here, and a session keeps no verdict's detail. A leaf: no
 * stack to speak of. */
int httpasm_tls13_peer_ct(const httpasm_tls13_connection *c, httpasm_ct_result *result);

/* The delegated credential the peer authenticated with (4f3, RFC 9345: its CertificateVerify was
 * made by the credential's key, which its leaf's key had signed, both checked): *dc = the
 * DelegatedCredential's octets, inside the chain httpasm_tls13_peer_certificates reports (dc may
 * be NULL), their count returned; 0 and *dc = NULL when the peer's leaf carried none. Trusting
 * the leaf's chain remains the caller's, as without a credential. */
size_t httpasm_tls13_peer_delegated(const httpasm_tls13_connection *c, const uint8_t **dc);

/* Certificate compression (4g, RFC 8879) as it went: *sent = the CertificateCompressionAlgorithm
 * (1 zlib, 2 brotli, 3 zstd) our last Certificate went in, 0 when none was sent or it went as it
 * is; *received = the peer's last one's, 0 when none came or it came as it is (either pointer
 * may be NULL). Returns HTTPASM_TLS_COMPRESS_* of the peer's compress_certificate - what it
 * takes: a server's, the ClientHello's; a client's, the last CertificateRequest's (0: none, or
 * none of the three). A peer's compressed chain is httpasm_tls13_peer_certificates' as if it had
 * come as it is. */
uint32_t httpasm_tls13_compression(const httpasm_tls13_connection *c, uint32_t *sent, uint32_t *received);

/* A client's session (4e) from the index-th ticket the last TICKET event reported (event.length
 * of them; valid until the next httpasm_tls13_receive, and only while the input that call was
 * given stays as it was: a ticket's octets may lie there): HTTPASM_TLS_SESSION_HEADER octets (the
 * suite, the ticket's lifetime, age_add and 0-RTT allowance, when it came, its PSK, the server
 * leaf certificate's SHA-256, when the full handshake behind it authenticated the server, and -
 * 6f - whether the engine validated that server's chain and the hash of the reference identity it
 * held it to, and - 8b - whether it judged that chain's SCTs compliant, here or behind the session
 * this connection resumed) then the ticket, into out[0..capacity), for httpasm_tls13_client_init
 * to resume with. (M3 step 9) A TLS 1.2 connection's session is the one its NewSessionTicket made,
 * index 0 after a CONNECTED event with HTTPASM_TLS_EVENT_SESSION (until the next receive call):
 * HTTPASM_TLS_TICKET_TLS12 in its flags, its PSK the 48-octet master secret, no 0-RTT, a
 * ticket_lifetime_hint of 0 ("unspecified", RFC 5077 3.3) kept as seven days. Returns its octets;
 * 0 when there is no such ticket (index past the count, no TICKET event - or SESSION flag - since
 * the last call, a server connection); or minus the octets it needs when capacity is too small
 * (nothing written). Footgun: the session holds the PSK, a secret - keep it as you keep keys, use
 * each ticket once where you can (RFC 9846 C.4), and wipe it. Footgun (M3 step 9d): a session
 * saved from a connection that later ends in a fatal alert - httpasm_tls13_receive's -1, our
 * alert or the peer's - must be dropped: a TLS 1.2 connection so ended "MUST NOT be resumed"
 * (RFC 5246 7.2, 7.2.2), and a TLS 1.3 one's ticket PSKs "SHOULD be discarded" (RFC 9846 6).
 * The engine forgets its own copy at the failure; the caller's is the caller's to drop
 * (httpasm_client_session's client does). A close without an alert keeps it (RFC 5246 7.2.1). */
int64_t httpasm_tls13_session_save(const httpasm_tls13_connection *c, size_t index, uint8_t *out,
                                   size_t capacity);

/* Whether the handshake resumed a session (4e): -1 before the ServerHello settled it, or after a
 * failure; 0 for a full handshake; 1 resumed with no certificate behind the PSK (a server's ticket
 * from a client that did not authenticate); 2 resumed, leaf (NULL allowed) then the SHA-256 of
 * the peer's leaf certificate the session carried - for a client the server's (judge it again
 * without a trust store: the chain is not sent again; with one, 6f, the engine resumed only a
 * session it validated, for this connection's reference identity: httpasm_tls13_peer_verified
 * answers 2), for a server the client's. A resumed connection has no peer chain
 * (httpasm_tls13_peer_certificates answers -1). */
int httpasm_tls13_resumed(const httpasm_tls13_connection *c, uint8_t leaf[32]);

/* The server_name of the connection's ClientHello (4f): a server's, as the client sent it (a
 * resumption's own: RFC 9846 4.7.1-6), or a client's, the one it offered - in *name (NULL
 * allowed; NULL when none), not NUL-terminated, valid until the connection is wiped. Returns its
 * octets, 0 when there is none (no server_name, or no ClientHello yet). An HTTP server compares it
 * with the request's authority (RFC 9110 7.4: a request for another origin is misdirected). */
size_t httpasm_tls13_server_name(const httpasm_tls13_connection *c, const uint8_t **name);

/* The application protocol the handshake negotiated (4f, RFC 7301: definitive for the connection,
 * 3.2) in *name (NULL allowed; NULL when none), not NUL-terminated, inside the configuration's own
 * list (valid while the configuration is). Returns its octets, 0 when none was negotiated or not
 * yet (a server's is chosen from the ClientHello, a client's arrives in EncryptedExtensions). */
size_t httpasm_tls13_alpn(const httpasm_tls13_connection *c, const uint8_t **name);

/* The connection's Encrypted Client Hello (4f5, RFC 9849): -1 while undecided (a client before the
 * server's first answer; after a failure that came first), HTTPASM_TLS_ECH_NONE (not offered, or
 * GREASE), _ACCEPTED (the inner hello answered: its server name and protocols hold), _REJECTED
 * (the outer answered). A rejected client's connection fails with ech_required
 * (HTTPASM_TLS_ALERT_ECH_REQUIRED, ours) once the server's Finished verified and the client's
 * own flight went (an empty Certificate when asked, its Finished: 6.1.7); *retry = the
 * server's ECHConfigList (retry configs; NULL and 0 when it sent none: ECH securely disabled,
 * 6.1.6 - and when the handshake failed before the server's Finished verified: 6.1.6-1 forbids
 * using a failed handshake's), valid until the connection is wiped. Footgun: retry configs are the client-facing
 * server's word only once the caller verified that server's certificate chain for the offered
 * config's public_name (6.1.7: the engine checks the handshake, not the chain); use them for one
 * new connection, and do not take retry configs from a connection made with retry configs (6.1.6).
 * A server reports _ACCEPTED, _REJECTED (an outer hello it could not open: retry configs sent) or
 * _NONE. retry and length may be NULL. */
int httpasm_tls13_ech(const httpasm_tls13_connection *c, const uint8_t **retry, size_t *length);

/* TLS-Exporter(label, context, length) (RFC 9846 7.5) of a connection, from its own
 * exporter_master_secret, into out[0..length): both sides of a connection export the same octets
 * for a label and context (channel bindings, RFC 9266's "tls-exporter"; keys for a protocol
 * over the connection). Once the handshake completed and until the connection fails (a failed
 * connection forgets the secret, RFC 9846 6); no context (NULL, 0) and an empty one give the
 * same value; no early exporter is offered (0-RTT's would be replayable: F.5.1). Returns 0, or
 * -1 before the handshake completed, after a failure, for a label of 0 or more than 249
 * octets, a length past 255 Hash.length octets, or (M3 step 9) on a TLS 1.2 connection (RFC
 * 5705's exporter is not implemented) - nothing written then. */
int httpasm_tls13_exporter(const httpasm_tls13_connection *c, const uint8_t *label, size_t label_length,
                           const uint8_t *context, size_t context_length, uint8_t *out, size_t length);

/* Zeroes the connection (its secrets and keys) and its spans' octets. */
void httpasm_tls13_wipe(httpasm_tls13_connection *c);

/* ------------------------------------------------------------------------------------------
 * HPKE: Hybrid Public Key Encryption (RFC 9180; M2 step 4f4). A sender encrypts to a recipient's
 * public key: one setup gives the encapsulated key (enc) to send and a context whose AEAD seals
 * messages under nonces of a running sequence and which exports secrets; the recipient sets up
 * the same context from enc and its private key. ECH (RFC 9849) is its TLS user.
 * Every suite of RFC 9180 7 but none: the five DHKEMs (P-256, P-384, P-521, X25519, X448, each on
 * its own HKDF), HKDF-SHA256/384/512, AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and export-only;
 * all four modes (base, psk, auth, auth_psk) with every KEM. The labeled HKDF steps are streamed:
 * info, the PSK, its id and an exporter's context have no length limit but HMAC's own. Secrets
 * (private keys, DH outputs, the schedule) go through the library's constant-time curves and
 * HMACs, and every copy the functions make on their stack is wiped before they return.
 * Stack: 10,432 octets at most (tests/native/stack: a P-521 sender's setup in auth_psk mode; an
 * X448 sender's 8,648; Seal and Open 4.6 KiB at v1), touched a page at a time.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_HPKE_KEM_P256_SHA256        0x0010u /* DHKEM(P-256, HKDF-SHA256): Npk 65, Nsk 32 */
#define HTTPASM_HPKE_KEM_P384_SHA384        0x0011u /* DHKEM(P-384, HKDF-SHA384): Npk 97, Nsk 48 */
#define HTTPASM_HPKE_KEM_P521_SHA512        0x0012u /* DHKEM(P-521, HKDF-SHA512): Npk 133, Nsk 66 */
#define HTTPASM_HPKE_KEM_X25519_SHA256      0x0020u /* DHKEM(X25519, HKDF-SHA256): Npk 32, Nsk 32 */
#define HTTPASM_HPKE_KEM_X448_SHA512        0x0021u /* DHKEM(X448, HKDF-SHA512): Npk 56, Nsk 56 */
#define HTTPASM_HPKE_KDF_SHA256             0x0001u /* HKDF-SHA256 */
#define HTTPASM_HPKE_KDF_SHA384             0x0002u /* HKDF-SHA384 */
#define HTTPASM_HPKE_KDF_SHA512             0x0003u /* HKDF-SHA512 */
#define HTTPASM_HPKE_AEAD_AES128_GCM        0x0001u
#define HTTPASM_HPKE_AEAD_AES256_GCM        0x0002u
#define HTTPASM_HPKE_AEAD_CHACHA20_POLY1305 0x0003u
#define HTTPASM_HPKE_AEAD_EXPORT_ONLY       0xFFFFu /* no AEAD: the context only exports */
#define HTTPASM_HPKE_MODE_BASE              0
#define HTTPASM_HPKE_MODE_PSK               1       /* a PSK authenticates the sender */
#define HTTPASM_HPKE_MODE_AUTH              2       /* the sender's key does */
#define HTTPASM_HPKE_MODE_AUTH_PSK          3       /* both */
#define HTTPASM_HPKE_SENDER                 1       /* httpasm_hpke_context.role */
#define HTTPASM_HPKE_RECEIVER               2
#define HTTPASM_HPKE_PSK_MIN                32      /* a PSK's octets at least (RFC 9180 5.1.2) */
#define HTTPASM_HPKE_ENC_MAX                133     /* the largest enc: DHKEM(P-521)'s */
#define HTTPASM_HPKE_NONCE                  12      /* every AEAD's nonce */
#define HTTPASM_HPKE_TAG                    16      /* every AEAD's tag: what Seal adds */

/* A setup's inputs (136 octets). Every length goes with its pointer (NULL with 0 is "none", the
 * RFC's ""); keys are SerializePublicKey's and SerializePrivateKey's octets (a NIST curve's
 * 04 || x || y and its big-endian scalar; X25519's and X448's raw octets). The sender reads peer
 * (pkR), key (skS, the auth modes), and ikm (its ephemeral key's material, Nsk octets at least)
 * or, when ikm is NULL, Nsk octets drawn from random; the recipient reads key (skR) and peer
 * (pkS, the auth modes). A field the role or mode does not read must be empty, and the PSK and
 * its id come together, in the psk modes alone (5.1.2): the setups refuse anything else. */
typedef struct httpasm_hpke_params {
    uint16_t kem;                       /* HTTPASM_HPKE_KEM_* */
    uint16_t kdf;                       /* HTTPASM_HPKE_KDF_* */
    uint16_t aead;                      /* HTTPASM_HPKE_AEAD_* */
    uint8_t mode;                       /* HTTPASM_HPKE_MODE_* */
    uint8_t reserved0;                  /* 0 */
    const uint8_t *info;
    size_t info_length;
    const uint8_t *psk;                 /* HTTPASM_HPKE_PSK_MIN octets at least */
    size_t psk_length;
    const uint8_t *psk_id;
    size_t psk_id_length;
    const uint8_t *peer;                /* Npk octets */
    size_t peer_length;
    const uint8_t *key;                 /* Nsk octets: a secret */
    size_t key_length;
    const uint8_t *ikm;                 /* a secret: never reuse it (RFC 9180 9.2.3) */
    size_t ikm_length;
    httpasm_tls_random_fn random;       /* the sender's source when ikm is NULL (httpasm_tls_random) */
    void *random_context;
    uint64_t reserved[2];               /* 0 */
} httpasm_hpke_params;

/* A set-up context (1160 octets). Its secrets live while it does: httpasm_hpke_wipe it when
 * done. A failed setup leaves it zeroed (role 0: nothing seals, opens or exports with it). The
 * fields are the library's; read them, never write them (the sequence orders every message). */
typedef struct httpasm_hpke_context {
    uint16_t kem;
    uint16_t kdf;
    uint16_t aead;
    uint8_t mode;
    uint8_t role;                       /* HTTPASM_HPKE_SENDER or _RECEIVER; 0: none */
    uint32_t key_length;                /* Nk: 16 or 32; 0 for export-only */
    uint32_t hash_length;               /* the KDF's Nh */
    uint64_t sequence;                  /* the next message's number */
    uint8_t base_nonce[HTTPASM_HPKE_NONCE];
    uint32_t reserved;
    uint8_t key[32];
    uint8_t exporter_secret[64];
    httpasm_aes_gcm_key aead_key;       /* AES-GCM's prepared key (unused by the others) */
} httpasm_hpke_context;

/* SetupBaseS / SetupPSKS / SetupAuthS / SetupAuthPSKS (RFC 9180 5.1) by params->mode: Encap (or
 * AuthEncap) to params->peer, ctx set up as a sender's (Seal, Export), enc[0..Npk) the
 * encapsulated key to send. Returns Npk; -1 for parameters it refuses (an unknown or missing id,
 * a reserved field set, a length without its pointer, PSK inputs against 5.1.2 or a PSK under 32
 * octets, a key of the wrong length, an ikm under Nsk octets, no ikm and no random source, a pkR
 * that does not validate - a NIST point off its curve, an X25519/X448 key giving an all-zero
 * secret - an skS out of range, enc NULL); -2 when capacity is under Npk (nothing done); -3 when
 * the random source fails. ctx is zeroed on -1 and -3. Footgun: a fixed ikm makes the same enc
 * and keys every time - pass one only for tests and known-answer vectors. */
int64_t httpasm_hpke_setup_sender(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
                                  uint8_t *enc, size_t capacity);

/* SetupBaseR / SetupPSKR / SetupAuthR / SetupAuthPSKR (RFC 9180 5.1): Decap (or AuthDecap) of
 * enc[0..enc_length) with params->key, ctx set up as a recipient's (Open, Export). Returns 0; -1
 * for parameters it refuses (as the sender's), an enc not Npk octets or that does not validate,
 * an skR out of range, a pkS that does not validate (ctx zeroed). */
int httpasm_hpke_setup_receiver(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
                                const uint8_t *enc, size_t enc_length);

/* ContextS.Seal (RFC 9180 5.2): out[0..length + 16) = plaintext's AEAD ciphertext and tag over
 * aad, under the next sequence number's nonce; the sequence + 1. Returns length + 16; -1 (nothing
 * written, the sequence kept) for a context not a sender's (a recipient's never seals), an
 * export-only one, the sequence at 2^64 - 1, a length without its pointer, out NULL, or a length
 * past the AEAD's limit (AES-GCM 2^36 - 32 octets, ChaCha20Poly1305 2^38 - 64). out may be
 * plaintext. Footgun: messages must be opened in the order they were sealed (9.7.1). */
int64_t httpasm_hpke_seal(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
                          const uint8_t *plaintext, size_t length, uint8_t *out);

/* ContextR.Open (RFC 9180 5.2): out[0..length - 16) = the plaintext of ciphertext[0..length) (its
 * tag last) over aad, under the next sequence number's nonce; the sequence + 1 on success only.
 * Returns length - 16; -1 for a context not a recipient's, an export-only one, the sequence at
 * 2^64 - 1, a ciphertext under 16 octets or without its pointer, an aad length without its
 * pointer, out NULL with a plaintext of octets to write, or a tag that does not verify (out then
 * zeroed, the sequence kept: the right message still opens next). out may be ciphertext. */
int64_t httpasm_hpke_open(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
                          const uint8_t *ciphertext, size_t length, uint8_t *out);

/* Context.Export (RFC 9180 5.3): out[0..length) = LabeledExpand(exporter_secret, "sec",
 * exporter_context, length), from either role's context (export-only's too). Returns 0; -1 for a
 * context not set up, a length over 255 * Nh (HKDF's bound), a context length without its
 * pointer, or out NULL with octets to write (nothing written). */
int httpasm_hpke_export(const httpasm_hpke_context *ctx, const uint8_t *exporter_context,
                        size_t context_length, uint8_t *out, size_t length);

/* DeriveKeyPair (RFC 9180 7.1.3): a key pair of kem's from ikm[0..ikm_length) (Nsk octets at
 * least, of real entropy: the key is as secret as ikm), private_key[0..Nsk) (SerializePrivateKey's
 * form; X25519's and X448's unclamped, as RFC 9180's vectors keep them) and public_key[0..Npk).
 * Returns 0; -1 for an unknown kem, an ikm shorter than Nsk or NULL, an output NULL, or
 * DeriveKeyPairError (no candidate in 256: never met in practice; both outputs zeroed). */
int httpasm_hpke_derive_key_pair(uint32_t kem, const uint8_t *ikm, size_t ikm_length,
                                 uint8_t *private_key, uint8_t *public_key);

/* SerializePublicKey(pk(sk)) (RFC 9180 7.1.1; 4f5): public_key[0..Npk) of kem's
 * private_key[0..Nsk) - a NIST curve's 04 || x || y, X25519's and X448's u-coordinate - for a key
 * from elsewhere (a file; an ECH key: httpasm_tls_ech_config_make derives its public key so).
 * Returns 0; -1 for an unknown kem or a key out of range (a NIST scalar 0, or n and over; X448's
 * 4q), public_key then zeros. */
int httpasm_hpke_public_key(uint32_t kem, const uint8_t *private_key, uint8_t *public_key);

/* Zeroes ctx whole (its key, nonce, exporter secret; role 0). */
void httpasm_hpke_wipe(httpasm_hpke_context *ctx);

/* ------------------------------------------------------------------------------------------
 * Compression (RFC 1950, 1951, 7932, 8878): the codecs of TLS certificate compression (RFC
 * 8879, M2 step 4g) - zlib, Brotli, Zstandard - one-shot over memory the caller provides: the
 * whole input in, the whole output out (no window apart from the output itself), nothing
 * allocated, nothing secret (a certificate is public: no constant-time promise). Each decoder
 * is held by a differential fuzzer to its reference library (zlib 1.3.1, Brotli 1.1.0, zstd
 * 1.5.7): whatever it takes, the reference takes with the same output, and every stream the
 * reference writes, it takes.
 * ------------------------------------------------------------------------------------------ */

/* The Adler-32 of p[0..n) continued from adler (1 for a new checksum; a previous answer to go on
 * over more octets): zlib's adler32() in its argument order. p may be NULL when n is 0. SSE2,
 * SSSE3 or AVX2 by the CPU tier, the same answer from each. */
uint32_t httpasm_adler32(uint32_t adler, const uint8_t *p, size_t n);

/* Decompresses the ZLIB stream (RFC 1950) that is in[0..length) whole into out[0..capacity):
 * method 8 (DEFLATE, RFC 1951) with a window of 32 KiB or less, the header's check, no preset
 * dictionary; the DEFLATE blocks as zlib 1.3's inflate takes them (stored, fixed and dynamic
 * codes; incomplete codes only where zlib takes them; no distance before the output's start);
 * the output's Adler-32 after the final block, and no octet after that. Returns the octets
 * written; -1 for a stream that does not read, ends early, fails its check or has octets after
 * its end; -2 when its output would pass capacity (nothing is written past out + capacity: RFC
 * 8879 5's bound, capacity = the uncompressed length announced). out[returned..capacity) may be
 * overwritten (the copies write up to 15 octets past a match's end where room allows). out may
 * be NULL with a capacity of 0, in with a length of 0. */
int64_t httpasm_zlib_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* Compresses in[0..length) into a ZLIB stream in out[0..capacity): CMF 0x78, FLG 0x9C, one
 * DEFLATE block - dynamic codes, the fixed codes or stored octets, whichever is smallest - of an
 * LZ77 parse over an 8 KiB window (hash chains, one step of lazy matching), the Adler-32. Returns
 * the stream's octets, or -2 when capacity cannot hold it (out's octets then unspecified); a
 * capacity of httpasm_zlib_compress_bound(length) always suffices. Deterministic: the same input
 * gives the same stream. About 29 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_zlib_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* The most octets httpasm_zlib_compress writes for length octets of input: its stored form's,
 * length + 6 + 5 per stored block of 65,535 octets (one block at least), which it never passes.
 * SIZE_MAX when that would pass it. */
size_t httpasm_zlib_compress_bound(size_t length);

/* Decompresses the Brotli stream (RFC 7932) that is in[0..length) whole into out[0..capacity):
 * WBITS 10 to 24 (the large-window form, 0010001, refused); empty, metadata (skipped, its fill
 * bits zero), uncompressed (its fill bits zero) and compressed meta-blocks, with block switches,
 * NPOSTFIX and NDIRECT, the literal context modes, both context maps (run-length zeros, the
 * inverse move-to-front) and every prefix code form (simple: 1 to 4 distinct symbols within the
 * alphabet; complex: a complete code, or one symbol); commands to MLEN exactly; distances from
 * the ring of the last four (short codes resolving to 0 or less refused); past min(window,
 * output so far) a static dictionary word (Appendix A) under its 121 transforms (Appendix B);
 * the last meta-block's unused bits zero, and no octet after the stream. Returns the octets
 * written; -1 for a stream that does not read, ends early or has octets after its end; -2 when
 * its output would pass capacity (nothing is written past out + capacity: RFC 8879 5's bound);
 * -3 when a meta-block's prefix codes and context maps need more than the 56 KiB of working
 * memory kept on the stack (they can need ~800 KiB: 256 trees of each kind; RFC 8879 7 asks
 * decompression to bound its memory, and an encoder compressing a certificate uses a handful of
 * codes). out[returned..capacity) may be overwritten. About 60 KiB of stack. out may be NULL
 * with a capacity of 0, in with a length of 0. */
int64_t httpasm_brotli_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* Compresses in[0..length) into a Brotli stream in out[0..capacity): the smallest window that
 * holds the input (WBITS 10 to 24), then one compressed meta-block - one block type of each
 * category, NPOSTFIX 0, NDIRECT 0, one literal and one distance code, an LZ77 parse over an 8 KiB
 * window using the ring of last distances - or, when that is not smaller or the input passes one
 * meta-block's 2^24 octets, uncompressed meta-blocks. No static dictionary word is referenced and
 * no literal context is used, so the stream's meta-blocks stay valid after octets the TLS layer
 * frames before them. Returns the stream's octets, or -2 when capacity cannot hold it (out's
 * octets then unspecified); a capacity of httpasm_brotli_compress_bound(length) always suffices.
 * Deterministic. About 39 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_brotli_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* The most octets httpasm_brotli_compress writes for length octets of input: its uncompressed
 * form's, length + 1 + 4 per meta-block of 2^24 octets (one at least), which it never passes
 * (the compressed form goes only when it is smaller). SIZE_MAX when that would pass it. */
size_t httpasm_brotli_compress_bound(size_t length);

/* XXH64 (Collet's xxHash, 64-bit) of p[0..n) with seed: a Zstandard frame's Content_Checksum is
 * its low 32 bits with seed 0 (RFC 8878 3.1.1). Scalar (four 64-bit lanes); not a cryptographic
 * hash. p may be NULL when n is 0. */
uint64_t httpasm_xxh64(const uint8_t *p, size_t n, uint64_t seed);

/* Decompresses the Zstandard frames (RFC 8878) that are in[0..length) whole into
 * out[0..capacity): frames back to back (one at least), skippable frames (0x184D2A50-5F)
 * skipped. Refused, where the RFC or zstd 1.5.7's ZSTD_decompress refuses: a descriptor's
 * reserved bit; a windowLog past 31; a Dictionary_ID other than 0 (no dictionary is defined for
 * RFC 8879); a Frame_Content_Size other than the output; a Reserved block; any block past
 * Block_Maximum_Size = min(Window_Size, 128 KiB) - raw, RLE (its count), compressed (its size and
 * its output); literals that do not read (four Huffman streams need 6 literals, a jump table and
 * an octet each; Huffman weights 12 at most, the implied last one a power of two, rank 1 even and
 * 2 at least; FSE-coded weights of accuracy 6 at most, 255 at most; a treeless block with no
 * earlier tree in the frame); sequences that do not read (FSE descriptions of accuracy 9, 8 and 9
 * at most for literal lengths, offsets and match lengths, symbols within 35, 31 and 52; an RLE
 * symbol past those; Repeat with no earlier block of sequences in the frame; the modes' reserved
 * bits; octets after a count of 0); a bitstream not read to its first bit exactly (the last
 * sequence's state update is not read); a sequence's literals past those decoded, its offset
 * before the frame's output (a repeat offset resolving to 0 included); a checksum (XXH64's low
 * 32 bits) that differs. Where zstd 1.5.7 is laxer than the RFC, the RFC holds here: its one-shot
 * mode lets raw and RLE blocks pass Block_Maximum_Size, its FSE description reader can wrap at
 * its buffer's end, and it reads an empty input as 0 octets. Returns the octets written; -1 for
 * input that does not read, ends early or has octets after its last frame; -2 when its output
 * would pass capacity (nothing is written past out + capacity: RFC 8879 5's bound) and more
 * room might help: a block that passes its Block_Maximum_Size as well is -1.
 * out[returned..capacity) may hold scratch (a block's literals are decoded into the buffer's
 * tail). in and out must not overlap. About 21 KiB of stack. out may be NULL with a capacity of
 * 0 (then any frame with content is -2), in must not be NULL with a length past 0. */
int64_t httpasm_zstd_decompress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* Compresses in[0..length) into one Zstandard frame in out[0..capacity): its Frame_Content_Size
 * given, a single segment up to 2^27 octets (else a 16 KiB window), no checksum, no dictionary.
 * Blocks of 16 KiB of input at most, each the smallest of an RLE block (extended while its octet
 * repeats), a compressed block (an LZ77 parse over a 16 KiB window choosing matches by gain - 4 x
 * the length less the offset's bits, the decoder's three repeat offsets first - with one step of
 * lazy matching; literals raw, RLE or Huffman-coded in one or four streams; each sequence table
 * predefined, RLE or FSE-described, the cheapest by estimate) and a raw block (joined to a raw
 * block before it while they fit 128 KiB). A compressed block never references a table or tree
 * of an earlier block, so blocks stay valid after a raw block the TLS layer frames before them.
 * Returns the frame's octets, or -2 when capacity cannot hold it (out's octets then
 * unspecified); a capacity of httpasm_zstd_compress_bound(length) always suffices.
 * Deterministic. About 85 KiB of stack. in may be NULL with a length of 0. */
int64_t httpasm_zstd_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length);

/* The most octets httpasm_zstd_compress writes for length octets of input: length + 14 (the
 * frame header at most) + 3 per block, a block sent no larger than its raw form and covering
 * 6,144 octets of input at least but the last (it ends at 16 KiB, or when its 2,048 sequences -
 * each a match of 3 octets or more - run out; one block at least). Footgun: not 3 per 16 KiB -
 * a block of short matches can end at 6 KiB. SIZE_MAX when the sum would pass it. */
size_t httpasm_zstd_compress_bound(size_t length);

/* ------------------------------------------------------------------------------------------
 * Content codings (RFC 9110 8.4): gzip (RFC 1952), deflate (RFC 1950, 1951), br (RFC 7932) and
 * zstd (RFC 8878, 9659) undone as they come (M5's client, C5). The octets of a body go in piece
 * by piece, in pieces of any size, and the content comes out into room of any size; however both
 * are cut, the octets and the end are the same.
 *
 *     size_t room = httpasm_decoder_room(coding);
 *     httpasm_decoder *d = malloc(room);
 *     httpasm_decoder_init(d, room, coding);
 *     httpasm_decoder_io io = { body, body_length, out, out_size };
 *     int r = httpasm_decoder_decode(d, &io);
 *
 * One decoder for all of them, in one block of the caller's memory: nothing is allocated, and there
 * is nothing to free but that block. gzip and deflate live in what they begin with. The windows of
 * br and zstd are as large as the body's own header says: the decoder begins small and asks
 * (HTTPASM_DECODER_ROOM), and the caller gives more, or gives the body up. That is how a caller
 * bounds what a stranger's body can make it hold; the most each coding ever asks for stands at
 * httpasm_decoder_wanted.
 *
 * Nothing here is secret: a body's octets are the caller's, and how long decoding takes depends on
 * them. Footgun: a few octets can stand for millions (a "bomb"). The decoder never holds more than
 * its block, and stops when the room is full; how much of a body to read is the caller's to bound.
 *
 * The other way there is no such interface: "Compression", above, makes whole bodies at once, of
 * "deflate" (httpasm_zlib_compress), "br" and "zstd". Footgun: a "zstd" body may need no window of
 * more than 8 MiB (RFC 9659 3), and the window of httpasm_zstd_compress's frame is its content: give
 * it no more than 8 MiB at a time. Frames back to back are one body.
 * ------------------------------------------------------------------------------------------ */

/* The codings. */
#define HTTPASM_CODING_GZIP     1       /* "gzip", "x-gzip" */
#define HTTPASM_CODING_DEFLATE  2       /* "deflate": the ZLIB format, or raw DEFLATE */
#define HTTPASM_CODING_BR       3       /* "br" */
#define HTTPASM_CODING_ZSTD     4       /* "zstd" */

/* The coding that name[0..length) - one content-coding token of a Content-Encoding or an
 * Accept-Encoding field - stands for, in letters of either case (RFC 9110 8.4.1); "x-gzip" is
 * gzip (8.4.1.3). 0 for every other name: "identity", which is no coding, and "compress", which
 * the library does not undo, among them. A field's list is split, and its weights are read, by
 * the caller. name may be NULL with a length of 0. */
uint32_t httpasm_coding(const uint8_t *name, size_t length);

/* The CRC-32 of p[0..n) (ISO 3309, RFC 1952 8: gzip's check) continued from crc: 0 for a new
 * checksum, a previous answer to go on over more octets; zlib's crc32() in its argument order. By
 * carry-less multiplication where the CPU has it, else by tables; the same answer from both. p may
 * be NULL when n is 0. */
uint32_t httpasm_crc32(uint32_t crc, const uint8_t *p, size_t n);

/* A decoder: opaque, in memory of the caller's of httpasm_decoder_room octets or more, aligned as
 * malloc aligns. Footgun: it may not be copied or moved by memcpy (it holds addresses of its own
 * tables): httpasm_decoder_move carries it elsewhere. One thread at a time. */
typedef struct httpasm_decoder httpasm_decoder;

/* What one call of httpasm_decoder_decode may read and write (32 octets; struct id 106). The call
 * moves in and out on and lessens in_left and out_left by what it used, so the same structure serves
 * the next call as it is. */
typedef struct httpasm_decoder_io {
    const uint8_t *in;                  /* the next octet of the body; may be NULL with in_left 0 */
    size_t in_left;                     /* how many are there: 0 is allowed at any time */
    uint8_t *out;                       /* where the next octet of the content goes; may be NULL
                                           with out_left 0 */
    size_t out_left;                    /* how many fit: 0 is allowed at any time */
} httpasm_decoder_io;

/* httpasm_decoder_decode's answers */
#define HTTPASM_DECODER_INPUT   0       /* every octet of the input is used, and the body goes on. At
                                           the body's end this means that it was cut short */
#define HTTPASM_DECODER_OUTPUT  1       /* the room is full, and there is more: call again with more
                                           room, with more input or without */
#define HTTPASM_DECODER_DONE    2       /* what was given is a whole body: the stream ended, and
                                           in_left octets of input behind it are not part of it */
#define HTTPASM_DECODER_ROOM    3       /* (br, zstd) the decoder needs a larger block to go on:
                                           httpasm_decoder_wanted, httpasm_decoder_move */
/* and its errors, negated: the body is broken, whatever comes after */
#define HTTPASM_ERROR_CODING_HEADER     0x4001  /* it does not begin as its format does */
#define HTTPASM_ERROR_CODING_DATA       0x4002  /* the compressed data do not read */
#define HTTPASM_ERROR_CODING_CHECK      0x4003  /* the content's checksum or its length is not the
                                                   one the body gives for it */
#define HTTPASM_ERROR_CODING_WINDOW     0x4004  /* a window larger than the coding allows: more than
                                                   16 MiB (br), more than 8 MiB (zstd, RFC 9659) */
#define HTTPASM_ERROR_CODING_DICTIONARY 0x4005  /* it was made with a dictionary: HTTP's codings
                                                   have none */

/* The octets of memory a decoder of coding begins with; 0 for a coding there is not. */
size_t httpasm_decoder_room(uint32_t coding);

/* Begins the decoding of one body in the room octets at d, whatever they held (a block may serve one
 * body after another). br and zstd use what is there beyond httpasm_decoder_room from the start: a
 * caller that keeps the larger block of an earlier body spares the next one like it the asking. 0, or
 * -EINVAL for a coding there is not or a room smaller than httpasm_decoder_room's. */
int httpasm_decoder_init(httpasm_decoder *d, size_t room, uint32_t coding);

/* Decodes what io->in has into the room at io->out, as far as both go, moves both on and answers why
 * it stopped (HTTPASM_DECODER_*); the room behind what it gave out may hold scratch then, for it writes there by
 * whole registers. Or -HTTPASM_ERROR_CODING_* for a broken body: then every octet
 * before the fault was given out (of zstd, every block before the broken one), however the input was
 * cut, and every later call answers so again.
 * What is taken:
 *   gzip     members back to back, each with its optional fields, the header's CRC-16 and the
 *            content's CRC-32 and length checked. Octets behind a member that do not begin another
 *            are not part of the body, and are left (RFC 1952 has no rule for them; other decoders
 *            pass over them as well). Of 0x1F and an octet other than 0x8B the first is used, for it
 *            may have come in a call before.
 *   deflate  the ZLIB format, its header and its Adler-32 checked; or raw DEFLATE, which some servers
 *            send under this name (RFC 9110 8.4.1.2), told apart by the first octet, whose low four
 *            bits are 8 in a ZLIB header.
 *   br       one stream, its window 16 MiB at the most.
 *   zstd     frames back to back, skippable ones passed over, each frame's window 8 MiB at the most
 *            (RFC 9659 3), its content's checksum and length checked where it gives them. Behind a
 *            whole frame an octet that can begin no other (all but 0x28 and 0x50 to 0x5F) ends the
 *            body and is left; one that can has to be another's.
 * After HTTPASM_DECODER_DONE a gzip member or a zstd frame may follow in a later call, so a caller
 * that has more input gives it; for br and deflate, whose streams are whole then, every later call
 * answers so again and uses nothing.
 * Footgun: the decoder works ahead by what its window holds, so HTTPASM_DECODER_OUTPUT with in_left 0
 * is common, and more output comes without more input. A body has ended well only with
 * HTTPASM_DECODER_DONE: one cut short answers HTTPASM_DECODER_INPUT for ever, and is no error to the
 * decoder, which cannot know that nothing more will come. */
int httpasm_decoder_decode(httpasm_decoder *d, httpasm_decoder_io *io);

/* The octets of memory the decoder needs in all, the least it can be moved into: after
 * HTTPASM_DECODER_ROOM more than it has, else what it has or less. What each coding begins with, and
 * the most it ever asks for:
 *   gzip, deflate   78,912 octets and no more
 *   br             119,616, and up to 23,081,792: a window of 16 MiB, and the tables of 768 prefix codes
 *   zstd           129,536, and up to  9,067,200: a window of 8 MiB, and room to gather a block
 * It asks for what the body's own header names, for content that may never come: a caller that will not
 * give a stranger so much compares, and gives the body up. */
size_t httpasm_decoder_wanted(const httpasm_decoder *d);

/* Carries a decoder into the room octets at to, which must not overlap the old ones; the old block is
 * then the caller's to free, and to is the decoder. After HTTPASM_DECODER_ROOM it goes on there with
 * the same input (what it had not used is still in the io); it may be moved at any other time as well. 0,
 * or -EINVAL when room is less than httpasm_decoder_wanted answers: nothing is changed then. */
int httpasm_decoder_move(httpasm_decoder *to, size_t room, httpasm_decoder *from);

/* ------------------------------------------------------------------------------------------
 * Field rules (RFC 9110 sections 5.1, 5.5, 5.6.2)
 * ------------------------------------------------------------------------------------------ */

/* The number of leading octets of p[0..n) that are tchar, n when all are. p holds a valid token
 * (a method, a field name) when n > 0 and the result is n. Reads nothing past p + n; p may be
 * NULL when n is 0. */
size_t httpasm_token_length(const uint8_t *p, size_t n);

/* The index of the first octet of p[0..n) that a field value may not hold, n when there is none.
 * The forbidden octets are the control characters other than HTAB: 0x00-0x08, 0x0A-0x1F, 0x7F.
 * CR, LF and NUL must never reach a peer. HttpAsm also refuses the other control characters,
 * which RFC 9110 lets a recipient keep. Whitespace at the value's ends is not checked: HTTP/1.1
 * trims it, and HTTP/2 and HTTP/3 forbid it. May read up to 16 octets from p when n < 16, but
 * only within p's 4 KiB page, which cannot fault. p may be NULL when n is 0. */
size_t httpasm_field_value_scan(const uint8_t *p, size_t n);

/* The HTTPASM_FIELD_* id of a field name, compared without regard to case (RFC 9110 5.1); 0 when
 * the name is not a known field or not a token. */
uint32_t httpasm_field_id(const uint8_t *name, size_t n);

/* A known field's name, lower case and not NUL-terminated, with its length in *length; NULL and
 * 0 for an id that is not a known field's. length may be NULL. */
const uint8_t *httpasm_field_name(uint32_t id, size_t *length);

/* (M5's client, C4c) One alternative service of an Alt-Svc field value (RFC 7838 3), as
 * httpasm_alt_svc_next reads it (528 octets; struct id 105): a protocol, a host and a port at
 * which an origin says it is served too, and for how long that may be believed. Neither name is
 * NUL-terminated; what lies past their lengths means nothing. */
typedef struct httpasm_alt_svc {
    uint32_t max_age;                   /* the seconds it may be used for new connections, counted
                                           from when its answer was generated - the answer's Age
                                           counts against them -: "ma", 2147483648 at most (RFC
                                           9111 1.2.2), 86400 when the value names none (3.1).
                                           0: not at all */
    uint16_t port;                      /* 1 to 65535 */
    uint8_t persist;                    /* 1: "persist=1", it outlives a change of network; 0:
                                           a client that notices one forgets it (2.2) */
    uint8_t protocol_length;            /* 1 to 255 */
    uint8_t host_length;                /* 0: the origin's own host */
    uint8_t reserved[7];
    uint8_t protocol[256];              /* its ALPN protocol name, the percent-encoding undone:
                                           "h3", "h2", "http/1.1", ... */
    uint8_t host[256];                  /* a uri-host (RFC 3986 3.2.2): a name, an IPv4 address,
                                           or an IPv6 one in its brackets */
} httpasm_alt_svc;

/* The next alternative of an Alt-Svc field value (or of an ALTSVC frame's), value[0..length) -
 * the server's preferred one first -, from *offset on: 0 for the first call, moved past what was
 * read by each. An answer with several Alt-Svc fields has one list spread over them, in their
 * order. Returns:
 *   1   an alternative, in *alternative;
 *   2   "clear": the origin wants every alternative known for it forgotten, those of the same
 *       answer included, wherever it stands among them (3);
 *   0   the value's end;
 *   -1  a malformed member: *offset stays there, so each later call answers so again. What came
 *       before it stands; what follows cannot be told apart, for a quoted-string may hold commas.
 * Passed over, for they name nothing a client could reach: a port of 0, none, or one past 65535;
 * a host that is no uri-host or longer than 255 octets; a protocol's name past ALPN's 255 octets
 * or with a "%" that starts no escape; and an "ma" that is no number, whose lifetime would be a
 * guess. Ignored: unknown parameters, a "persist" other than 1, empty members. *alternative is
 * written only as scratch for every answer but 1.
 * Footgun: this reads, it does not judge. An alternative is the origin's only once it presents a
 * certificate for the ORIGIN's name (RFC 7838 2.1), whatever host it names here; the request's
 * URI, its Host and its :authority stay the origin's too. */
int httpasm_alt_svc_next(const uint8_t *value, size_t length, size_t *offset,
                         httpasm_alt_svc *alternative);

/* ------------------------------------------------------------------------------------------
 * HTTP authentication (RFC 9110 11, RFC 7617, RFC 7616), a client's side: the challenges of a 401
 * or a 407 read, and Basic's and Digest's answers to them made. Everything works in the caller's
 * memory; nothing is sent, asked or remembered: which user and which password, and whether a
 * request may be sent again, are the caller's. Negotiate's and NTLM's challenges are read here too;
 * their answers are not made (they authenticate a connection, not a request).
 *
 * User names and passwords are octets. Give them in UTF-8, whether or not the challenge asks for it
 * (charset="UTF-8"): it is the one charset the RFCs define, and what other clients send. Where a
 * challenge does ask, the server expects them in Unicode's normalization form C as well (RFC 7617
 * 2.1), which is the caller's to see to.
 *
 * No branch, address or system call depends on a password, on H(A1), or on a user name that goes out
 * hashed (Digest's userhash) or encoded (Basic), and every buffer, register and stack frame they
 * passed through is wiped before a function returns. So is what a signal wrote meanwhile: it has the
 * kernel put every register on the stack, where they stay when its handler is done. For that
 * httpasm_basic_write and httpasm_digest_init, _write, _verify and _next need 11 KiB of stack each.
 * ------------------------------------------------------------------------------------------ */

/* The schemes with an id: a bit each, so that several make a set (httpasm_auth_choose). */
#define HTTPASM_AUTH_BASIC          0x0001      /* RFC 7617 */
#define HTTPASM_AUTH_DIGEST         0x0002      /* RFC 7616 */
#define HTTPASM_AUTH_NTLM           0x0004
#define HTTPASM_AUTH_NEGOTIATE      0x0008      /* RFC 4559 */

/* One challenge (RFC 9110 11.3) of a WWW-Authenticate or a Proxy-Authenticate value (32 octets;
 * struct id 115). Both pointers are into the value read; neither text is NUL-terminated. */
typedef struct httpasm_challenge {
    const uint8_t *scheme;      /* its name, in the server's spelling (a scheme has no case) */
    const uint8_t *text;        /* its token68, or its parameters for httpasm_auth_param_next; NULL
                                   when the scheme stands alone, as NTLM's first challenge does */
    uint32_t scheme_length;
    uint32_t text_length;
    uint32_t id;                /* HTTPASM_AUTH_*; 0 for any other scheme */
    uint32_t flags;             /* HTTPASM_CHALLENGE_* */
} httpasm_challenge;

#define HTTPASM_CHALLENGE_TOKEN68   0x0001      /* text is a token68 (NTLM's, Negotiate's data) */
/* A proxy's challenge: Digest's "domain" means nothing in it (RFC 7616 3.3). httpasm_auth_choose
 * sets it; who reads a Proxy-Authenticate value with httpasm_challenge_next sets it for
 * httpasm_digest_init. */
#define HTTPASM_CHALLENGE_PROXY     0x0002

/* The next challenge of a field's value, value[0..length), from *offset on: 0 for the first call,
 * moved past what was read by each. An answer may spread its challenges over several fields and put
 * several into one (RFC 9110 11.6.1). Returns:
 *   1   a challenge, in *challenge;
 *   0   the value's end;
 *   -1  nothing that can be read: *offset stays where that begins, so each later call answers so
 *       again. What came before stands. A quoted-string that never closes does it, an octet no field value may hold,
 *       a parameter with no scheme before it, and a value of 2 GiB or more.
 * More is taken than RFC 9110's grammar allows, for a challenge refused is a request that fails: a
 * value without its quotes that is no token (realm=NETGEAR DG834G, nonce=ab/c==), a value that is not
 * there (opaque=), a space where a comma was due, octets that begin nothing. Whatever .NET's reader of
 * these fields takes, this one takes, with the same schemes and the same texts.
 * *challenge is written only as scratch for every answer but 1. */
int httpasm_challenge_next(const uint8_t *value, size_t length, size_t *offset,
                           httpasm_challenge *challenge);

/* One parameter (RFC 9110 11.2) of a challenge, or of an Authentication-Info value (32 octets;
 * struct id 116). Both pointers are into the text read. */
typedef struct httpasm_auth_param {
    const uint8_t *name;        /* in the server's spelling (a name has no case) */
    const uint8_t *value;       /* a quoted-string's octets between its DQUOTEs, quoted-pairs and all;
                                   any other value as it stands */
    uint32_t name_length;
    uint32_t value_length;      /* may be 0 */
    uint32_t id;                /* HTTPASM_AUTH_PARAM_*; 0 for any other name */
    uint32_t flags;             /* HTTPASM_AUTH_PARAM_QUOTED, _ESCAPED */
} httpasm_auth_param;

#define HTTPASM_AUTH_PARAM_REALM        1
#define HTTPASM_AUTH_PARAM_DOMAIN       2
#define HTTPASM_AUTH_PARAM_NONCE        3
#define HTTPASM_AUTH_PARAM_OPAQUE       4
#define HTTPASM_AUTH_PARAM_STALE        5
#define HTTPASM_AUTH_PARAM_ALGORITHM    6
#define HTTPASM_AUTH_PARAM_QOP          7
#define HTTPASM_AUTH_PARAM_CHARSET      8
#define HTTPASM_AUTH_PARAM_USERHASH     9
#define HTTPASM_AUTH_PARAM_NEXTNONCE    10
#define HTTPASM_AUTH_PARAM_RSPAUTH      11
#define HTTPASM_AUTH_PARAM_CNONCE       12
#define HTTPASM_AUTH_PARAM_NC           13

#define HTTPASM_AUTH_PARAM_QUOTED   0x0001      /* the value was a quoted-string */
#define HTTPASM_AUTH_PARAM_ESCAPED  0x0002      /* and holds quoted-pairs (a "\" before an octet) */

/* The next parameter of a challenge's text, or of a whole Authentication-Info or
 * Proxy-Authentication-Info value (RFC 9110 11.6.3), from *offset on, as httpasm_challenge_next goes:
 * 1 one in *param, 0 the end, -1 nothing that can be read. A name may come twice, though it must not
 * (11.2): which one counts is the caller's (httpasm_digest_init takes neither). */
int httpasm_auth_param_next(const uint8_t *text, size_t length, size_t *offset,
                            httpasm_auth_param *param);

/* A parameter's value as it is meant, its quoted-pairs undone: returns its octets, and writes the
 * first `capacity` of them to out (which may be NULL for a capacity of 0). Footgun: an answer past
 * capacity means that out holds a part of it. */
size_t httpasm_auth_param_value(const httpasm_auth_param *param, uint8_t *out, size_t capacity);

/* The strongest challenge of an answer that a client with credentials for `schemes` (HTTPASM_AUTH_*
 * bits) can answer, in *challenge: of every one of its fields[0..count) whose id is `field`,
 * HTTPASM_FIELD_WWW_AUTHENTICATE of a 401 or HTTPASM_FIELD_PROXY_AUTHENTICATE of a 407. Negotiate goes
 * before NTLM, NTLM before Digest, Digest before Basic, the order .NET's handler asks in; of several
 * Digest challenges one with a SHA-2 before one with MD5; among equals the server's first. A Digest
 * challenge that httpasm_digest_strength finds nothing to answer with is passed over. Returns the
 * scheme's bit, or 0 when there is none, *challenge then untouched. The pointers are into the fields'
 * values. A caller whose credentials turn out not to be for the scheme takes its bit out of `schemes`
 * and asks again. */
uint32_t httpasm_auth_choose(const httpasm_field *fields, uint32_t count, uint32_t field,
                             uint32_t schemes, httpasm_challenge *challenge);

/* ---- Basic (RFC 7617) ---- */

/* The octets httpasm_basic_write writes for a user name and a password of these lengths; SIZE_MAX when
 * either has 1 GiB or more. */
size_t httpasm_basic_text_length(size_t user_length, size_t password_length);

/* Writes the value of an Authorization or a Proxy-Authorization field that carries a user name and a
 * password, "Basic " and their Base64, into out[0..capacity), which may overlap neither. Returns its
 * octets; 0 when capacity is too small; -HTTPASM_ERROR_AUTH_USER for a user name with a colon (the
 * server would take what follows it for a part of the password) or a control character;
 * -HTTPASM_ERROR_AUTH_PASSWORD for a password with a control character. Nothing is written unless it
 * succeeds. Footgun: Base64 hides nothing. Who sees this value has the password: send it over TLS
 * alone (4), mark its field HTTPASM_FIELD_FLAG_NEVER_INDEXED, never log it, and wipe it after use. */
int64_t httpasm_basic_write(uint8_t *out, size_t capacity, const uint8_t *user, size_t user_length,
                            const uint8_t *password, size_t password_length);

/* Whether a request for `target` may carry, unasked, the Basic credentials that a request for
 * `authenticated` at the same origin was let in with (RFC 7617 2.2): 1 when it begins with that one's
 * path up to its last "/", else 0. Both are paths with or without a query, as requests carry them;
 * anything else ("*", a whole URI) covers nothing. Footgun: the octets are compared as they are, so
 * /docs/../secret begins with /docs/: resolve dot segments first. */
int httpasm_basic_covers(const uint8_t *authenticated, size_t authenticated_length,
                         const uint8_t *target, size_t target_length);

/* ---- Digest (RFC 7616) ---- */

/* An authentication session (RFC 7616 3.6): one challenge, one user and password, any number of
 * requests. Opaque; one block of the caller's memory, 8-octet aligned, that holds no pointer: it may be
 * moved while nothing uses it. Any number of threads may write credentials in one session at once. It
 * is made of a password, and with it anybody can answer in the user's name: wipe it
 * (httpasm_digest_wipe) before its memory is given back. */
typedef struct httpasm_digest httpasm_digest;

#define HTTPASM_DIGEST_RANDOM       12          /* the fewest random octets a session is made with */

/* The qualities of protection: what a server offers, and what a request was answered with. */
#define HTTPASM_DIGEST_AUTH         0x0001      /* qop=auth */
#define HTTPASM_DIGEST_AUTH_INT     0x0002      /* qop=auth-int: the content is covered too */

/* One request, for the credentials it gets and for what its answer proves (40 octets; struct id
 * 117). */
typedef struct httpasm_digest_request {
    const uint8_t *method;      /* "GET", as the request carries it */
    const uint8_t *target;      /* the request-target as the request carries it: /path?query; through a
                                   proxy the whole URI; for CONNECT host:port (RFC 7616 3.4.6) */
    const uint8_t *content;     /* the digest of the content (httpasm_digest_content_final), for
                                   qop=auth-int; NULL without one */
    uint32_t method_length;
    uint32_t target_length;
    uint32_t count;             /* out: the nonce count (nc) it was given; 0 without a qop */
    uint32_t qop;               /* out: HTTPASM_DIGEST_AUTH or _AUTH_INT; 0: the server offers none, and
                                   it was answered in RFC 2069's form */
} httpasm_digest_request;

/* Whether a Digest challenge can be answered, and how strong it is: 2 with a SHA-2 (SHA-256 or
 * SHA-512-256), 1 with MD5, 0 not at all - another scheme's, no nonce, an algorithm or a qop that this
 * library does not know, -sess without a qop, a parameter given twice. */
int httpasm_digest_strength(const httpasm_challenge *challenge);

/* 1 when a challenge to a request that had credentials says stale=true: its nonce had grown old, and the
 * same user and password with this challenge's nonce will do. 0 when it does not (or cannot be answered):
 * they were refused, and sending them again would only be refused again (RFC 7616 3.3) - unless the
 * request had used an older nonce than its own answer's, when one more try is due, for a server that has
 * forgotten its nonces cannot tell that they were its own. */
int httpasm_digest_stale(const httpasm_challenge *challenge);

/* The octets a session of this challenge and a user name of user_length octets needs at most; SIZE_MAX
 * when either has 16 MiB or more. */
size_t httpasm_digest_size(const httpasm_challenge *challenge, size_t user_length);

/* Makes a session of a challenge in digest[0..size), size at least httpasm_digest_size's. Nothing of the
 * challenge, the user name or the password is needed afterwards: they can be wiped. random is 12 octets or
 * more from httpasm_random (the first 48 are used): the cnonce is made of them, which keeps a server from
 * choosing all that the password is hashed with (5.9 to 5.11). Footgun: a cnonce that can be guessed gives
 * that away, and nothing will show it. Returns 0; -HTTPASM_ERROR_AUTH_CHALLENGE when
 * httpasm_digest_strength is 0; -HTTPASM_ERROR_AUTH_USER for a user name with a colon or a control
 * character (4), or of 16 MiB; -HTTPASM_ERROR_AUTH_MEMORY for too little memory or too few random
 * octets. The memory is untouched unless it returns 0. A user name past US-ASCII goes as username* in
 * UTF-8, or hashed where the server takes that (userhash=true). */
int httpasm_digest_init(httpasm_digest *digest, size_t size, const httpasm_challenge *challenge,
                        const uint8_t *user, size_t user_length, const uint8_t *password,
                        size_t password_length, const uint8_t *random, size_t random_length);

/* Zeros over a whole session, which must not be in use by any thread. It is none then: make it anew. */
void httpasm_digest_wipe(httpasm_digest *digest);

/* What the server offers: HTTPASM_DIGEST_AUTH, HTTPASM_DIGEST_AUTH_INT, both, or 0 for neither. With
 * HTTPASM_DIGEST_AUTH_INT alone every request needs its content's digest, that of no octets where it has
 * no content. */
uint32_t httpasm_digest_qop(const httpasm_digest *digest);

/* A message's content through the session's own hash, in as many pieces as it comes in: init, update for
 * each piece, final, which writes the digest (16 octets, or 32: give it room for 32) and wipes h. The
 * content is hashed without any transfer coding, before it is sent or as it arrives (RFC 7616 3.4.5). */
void httpasm_digest_content_init(const httpasm_digest *digest, httpasm_sha512_ctx *h);
void httpasm_digest_content_update(const httpasm_digest *digest, httpasm_sha512_ctx *h,
                                   const uint8_t *data, size_t n);
void httpasm_digest_content_final(const httpasm_digest *digest, httpasm_sha512_ctx *h,
                                  uint8_t out[32]);

/* The most octets httpasm_digest_write writes for a target of target_length octets. */
size_t httpasm_digest_text_length(const httpasm_digest *digest, size_t target_length);

/* Writes the value of an Authorization (or, for a proxy, a Proxy-Authorization) field for one request
 * into out[0..capacity), and what the request was given into request->count and ->qop. The qop is
 * auth-int where request->content is given and the server takes it, else auth. Each call uses up one
 * nonce count, however many threads call: write credentials for a request that is sent, and new ones
 * when it is sent again, for a server takes a count that comes twice for a replay. Returns the value's
 * octets; 0 when capacity is too small; -HTTPASM_ERROR_TARGET for a target that is empty or holds an octet
 * no request-target may; -HTTPASM_ERROR_AUTH_CONTENT when the server takes auth-int alone and there is no
 * content digest; -HTTPASM_ERROR_AUTH_COUNT when the nonce was used 4,294,967,295 times (ask for another:
 * send the request without credentials). Nothing is written, and no count used, unless it succeeds. */
int64_t httpasm_digest_write(httpasm_digest *digest, httpasm_digest_request *request, uint8_t *out,
                             size_t capacity);

/* Whether an answer's Authentication-Info value (for a proxy, Proxy-Authentication-Info's; either may
 * come in the trailers) proves that the server knows the password too (RFC 7616 3.5's rspauth). request is
 * the one httpasm_digest_write filled in, in this session, ->content now the digest of the ANSWER's
 * content where that is known. Returns 1: proven; 0: the value holds no proof (which a server need not
 * give, so whoever stands in between can leave it out); -HTTPASM_ERROR_AUTH_PROOF: it holds one, and it is
 * wrong, or for another request; -HTTPASM_ERROR_AUTH_CONTENT: it covers the content (qop=auth-int), and
 * request->content is NULL. */
int httpasm_digest_verify(const httpasm_digest *digest, const httpasm_digest_request *request,
                          const uint8_t *info, size_t length);

/* The octets the session that httpasm_digest_next makes needs at most, for an Authentication-Info value
 * of length octets; SIZE_MAX for 16 MiB or more. */
size_t httpasm_digest_next_size(const httpasm_digest *digest, size_t length);

/* The session for the requests after an answer whose Authentication-Info names another nonce (RFC 7616
 * 3.5: a client "SHOULD use it"), in next[0..size), beside the one it was made of: requests already
 * written, and threads still writing, go on with that one, which is wiped when the last of them is done.
 * Returns 1: made; 0: the value names no nonce, or the one in use (its count goes on: a session that began
 * it again would repeat itself); -HTTPASM_ERROR_AUTH_MEMORY: size is too small. `next` is untouched unless
 * it returns 1. */
int httpasm_digest_next(const httpasm_digest *digest, const uint8_t *info, size_t length,
                        httpasm_digest *next, size_t size);

/* Whether a request for `target` (a path and query) at the origin that gave the challenge may carry
 * this session's credentials unasked (RFC 7616 3.3's domain): 1 when the challenge named no protection
 * space, or came from a proxy, and when the target begins with one of the URIs it named; else 0. origin is
 * the challenger's as RFC 6454 6.2 writes it, "https://www.example.org" or "http://www.example.org:8080":
 * in small letters, without a port that is the scheme's own. A URI of the list on another origin covers
 * nothing: the RFC allows a client to send the credentials there too, on the word of the challenging
 * server alone, and this library does not. */
int httpasm_digest_covers(const httpasm_digest *digest, const uint8_t *origin, size_t origin_length,
                          const uint8_t *target, size_t target_length);

/* ------------------------------------------------------------------------------------------
 * HTTP/1.1 (RFC 9112), sans-I/O
 * ------------------------------------------------------------------------------------------ */

/* Parses one request head from buf[0..len). Returns:
 *   > 0  the head's length, leading empty lines included. *request and fields[0..field_count)
 *        are filled, with pointers into buf; *scan_from is reset to 0.
 *   0    the head is incomplete: call again with more octets appended (the buffer may move; the
 *        offsets may not). *scan_from remembers where the search for the head's end resumes;
 *        set it to 0 before each new message. A *scan_from past len (a value left over from a
 *        longer buffer) is ignored and the search starts over, so a stale one costs a rescan,
 *        never a missed line; one at or below len is trusted: octets before it are not searched
 *        again.
 *   < 0  -status (400, 414, 417, 431, 501 or 505): answer with that status and close the
 *        connection. request->error names the rule. *scan_from is reset to 0.
 * limits may be NULL (every default); fields must hold limits->max_fields records (default 128).
 * How a head is cut into pieces changes nothing about its outcome.
 * Lines must end in CRLF (a bare LF is refused). A Transfer-Encoding with Content-Length, in an
 * HTTP/1.0 message, or whose final coding is not chunked is refused. Codings other than chunked
 * answer 501 for now. A target holds a URI's characters, unless limits->flags says
 * HTTPASM_H1_RAW_TARGETS. */
int64_t httpasm_h1_parse_request(const uint8_t *buf, size_t len, size_t *scan_from,
                                 const httpasm_h1_limits *limits, httpasm_request *request,
                                 httpasm_field *fields);

/* Decodes a chunked body in place: in[0..len) are body octets as received; the data octets are
 * moved to in[0..*produced) and the framing removed. Returns the octets consumed, or -400 (the
 * state becomes HTTPASM_CHUNKED_ERROR and stays so). It stops after the last chunk's line
 * (state HTTPASM_CHUNKED_TRAILERS): the trailer section starts at in[consumed]. chunk-size is
 * refused past 2^63; chunk-ext is skipped (at most 4096 octets per line, no control
 * characters). state->flags says how strictly it reads (HTTPASM_CHUNKED_PADDED). */
int64_t httpasm_h1_chunked_decode(httpasm_h1_chunked *state, uint8_t *in, size_t len,
                                  size_t *produced);

/* The trailer section after the last chunk (its fields flagged HTTPASM_FIELD_FLAG_TRAILER, never
 * merged into the header section). Returns its length (2 when empty), 0 incomplete (scan_from as
 * for a head), -400 or -431. *count receives the number of fields. limits->flags says whose it is
 * (HTTPASM_H1_JOIN_FOLDS: an answer's). */
int64_t httpasm_h1_parse_trailers(uint8_t *buf, size_t len, size_t *scan_from,
                                  const httpasm_h1_limits *limits, httpasm_field *fields,
                                  uint32_t *count);

/* The client's side: one response head. request_method is the request's HTTPASM_METHOD_* (HEAD
 * and CONNECT decide the framing). buf is writable: an obs-fold is replaced with SP in place, as
 * RFC 9112 5.2 requires of a user agent. Returns the head's length, 0 incomplete (*scan_from as
 * for httpasm_h1_parse_request, a stale one past len included), -400 (close and discard;
 * head->error names the rule) or -431. A 1xx comes back with HTTPASM_RESPONSE_HEAD_NO_BODY; read
 * the final response after it. Any 2xx to CONNECT opens the tunnel (HTTPASM_RESPONSE_HEAD_TUNNEL): the
 * octets behind the head are the tunnel's, and a Content-Length or Transfer-Encoding among its fields is
 * ignored (RFC 9112 6.3), whatever it holds. (C5) A status line that ends with its code, without the space a
 * server must send behind it (RFC 9112 4), is read as one with an empty reason. */
int64_t httpasm_h1_parse_response(uint8_t *buf, size_t len, size_t *scan_from,
                                  const httpasm_h1_limits *limits, uint32_t request_method,
                                  httpasm_response_head *head, httpasm_field *fields);

/* A server's response head into out[0..cap): the status-line, the writer's framing fields
 * (Content-Length or Transfer-Encoding, Connection, Date), the caller's fields, CRLF. See
 * httpasm_response for the flags it reports. Returns the head's length, 0 if cap is too small,
 * or -HTTPASM_ERROR_* (nothing written). A content_length past 2^63 - 1 is refused
 * (-HTTPASM_ERROR_CONTENT_LENGTH): HttpAsm's own parsers refuse such a length, and a writer
 * never sends what its library would refuse to read. */
int64_t httpasm_h1_write_response(uint8_t *out, size_t cap, httpasm_response *response);

/* A client's request head from an httpasm_request: method, target, authority (sent first as
 * Host), fields; flags HTTPASM_REQUEST_CONTENT_LENGTH (with content_length) or _CHUNKED, _CLOSE,
 * _EXPECT_CONTINUE (written only when the request has content: chunked, or a length above 0).
 * Always HTTP/1.1. Returns the length, 0 if cap is too small, or -HTTPASM_ERROR_* (a
 * content_length past 2^63 - 1: -HTTPASM_ERROR_CONTENT_LENGTH, as for responses). (M5's client, C5) For an
 * HTTP proxy, HTTPASM_REQUEST_ABSOLUTE writes the target as an http URI, Host all the same (RFC 9112 3.2.2);
 * an authority that names no host is then -HTTPASM_ERROR_AUTHORITY.
 * (C5) A TE field goes as "trailers" alone, which tells the server that trailer fields are welcome (gRPC's servers want it), with
 * the connection option it needs ("Connection: TE", or "close, TE": RFC 9110 10.1.4); requests over HTTP/2 and HTTP/3, which have no
 * Connection field, carry TE alone. Any other value is -HTTPASM_ERROR_FRAMING_FIELD: it would ask for a transfer coding, and nothing
 * here undoes one but chunked. */
int64_t httpasm_h1_write_request(uint8_t *out, size_t cap, const httpasm_request *request);

/* One chunk (len >= 1): hex size CRLF data CRLF. Returns the length, 0 if cap is too small, or
 * -HTTPASM_ERROR_CHUNK for len 0. */
int64_t httpasm_h1_write_chunk(uint8_t *out, size_t cap, const uint8_t *data, size_t len);

/* The end of a chunked body: "0" CRLF, the trailers, CRLF. Returns the length, 0 if cap is too
 * small, or -HTTPASM_ERROR_* for a trailer field that is invalid or not allowed in trailers. */
int64_t httpasm_h1_write_last_chunk(uint8_t *out, size_t cap, const httpasm_field *trailers,
                                    uint32_t count);

/* ------------------------------------------------------------------------------------------
 * HPACK (RFC 7541): HTTP/2's field compression. A table is one block of caller memory; an
 * HTTP/2 connection keeps two, the decoder's and the encoder's. Nothing here checks HTTP/2's
 * own field rules (lower-case names, pseudo-fields): the HTTP/2 layer does.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_hpack httpasm_hpack;     /* opaque */

#define HTTPASM_HPACK_HUFFMAN   0x0001          /* encoder: Huffman-code strings unless longer */
/* encoder: also index the fields that rarely repeat (:path, content-length, location,
 * set-cookie, ...), for traffic whose values do repeat, such as RPC calls to a few paths.
 * Credentials and NO_INDEX fields stay out regardless. */
#define HTTPASM_HPACK_INDEX_ALL 0x0002
#define HTTPASM_HPACK_MAX_LIMIT 0x1000000       /* the largest limit httpasm_hpack_init takes */

/* The octets a table with this limit needs; 0 past HTTPASM_HPACK_MAX_LIMIT. 9344 for 4096. */
size_t httpasm_hpack_size(uint32_t limit);

/* Makes memory an empty table. Decoder: limit is the SETTINGS_HEADER_TABLE_SIZE this side
 * advertises (size updates above it are errors). Encoder: limit is the most this side uses;
 * the peer's setting caps it (httpasm_hpack_encoder_limit). The table starts at 4096 octets, or
 * at limit when smaller. 0, or -HTTPASM_ERROR_HPACK_LIMIT. */
int httpasm_hpack_init(void *memory, size_t size, uint32_t limit, uint32_t flags);

/* Decodes one complete header block into output. 0: every field was written. 1: the block was
 * decoded (the table is in step) but fields or space ran out; the first records are written
 * and list_size counts all: refuse the request, keep the connection. Once the output is full
 * (max_fields records written, or a field that did not fit), nothing more is written to space:
 * the rest of the block is only measured, at a constant cost per octet, so a block of 1-octet
 * references to a large dynamic entry (an HPACK bomb) costs no more than any block of its size.
 * The field that finds the space too small may have written into the room left (never past
 * space_size). -HTTPASM_ERROR_HPACK_*: malformed; the table must not be used again (HTTP/2:
 * COMPRESSION_ERROR). */
int64_t httpasm_hpack_decode(httpasm_hpack *table, const uint8_t *block, size_t length,
                             httpasm_hpack_output *output);

/* The most octets httpasm_hpack_encode may write for these fields. */
size_t httpasm_hpack_encode_bound(const httpasm_field *fields, uint32_t count);

/* Encodes the fields as one header block. The length, or 0 when cap is below
 * httpasm_hpack_encode_bound (nothing written, the table unchanged). Credentials and fields
 * flagged NEVER_INDEXED use the never-indexed literal; NO_INDEX keeps a field out of the table. */
int64_t httpasm_hpack_encode(httpasm_hpack *table, const httpasm_field *fields, uint32_t count,
                             uint8_t *out, size_t cap);

/* The peer's SETTINGS_HEADER_TABLE_SIZE, for an encoder's table: applied now, signalled at the
 * start of the next block (the smallest maximum since the last block first). */
void httpasm_hpack_encoder_limit(httpasm_hpack *table, uint32_t limit);

/* (2027-01-01) This side's own SETTINGS_HEADER_TABLE_SIZE, once the peer has acknowledged it, for a decoder's table
 * whose limit is above it: no size update may ask for more from here on, and the table holds no more. A peer that has
 * more in it has to begin its next block with an update (RFC 9113 4.3.1); one whose entries fit may go on without one
 * for as long as they do, since some never use a table and never speak of it. Any other block is refused with
 * -HTTPASM_ERROR_HPACK_SIZE_UPDATE. Before the acknowledgment the peer fills the table as it was, so a decoder that is to
 * have less than HTTP/2's 4096 octets is made with 4096 and lowered then. A limit that is no lower than the table's
 * changes nothing. */
void httpasm_hpack_decoder_limit(httpasm_hpack *table, uint32_t limit);

/* The dynamic table's size (RFC 7541 4.1), and its maximum in *max_size (may be NULL). */
uint32_t httpasm_hpack_table_size(const httpasm_hpack *table, uint32_t *max_size);

/* The entry at an HPACK index (1-61 static, 62 on dynamic, newest first) into *field; valid
 * until the table changes. 0, or -HTTPASM_ERROR_HPACK_INDEX. */
int httpasm_hpack_entry(const httpasm_hpack *table, uint32_t index, httpasm_field *field);

/* ------------------------------------------------------------------------------------------
 * (M4 step 7a) QPACK (RFC 9204): HTTP/3's field compression. A decoder is one block of caller
 * memory. The peer's encoder stream feeds it (httpasm_qpack_decoder_feed), field sections are
 * decoded against it (httpasm_qpack_decode), and what it must tell the peer's encoder - section
 * acknowledgments, stream cancellations, insert count increments - is queued for the caller to
 * write on its decoder stream (httpasm_qpack_decoder_drain, after every call). Integers of up to
 * 62 bits are read (RFC 9204 4.1.1). Nothing here checks HTTP/3's own field rules: the HTTP/3
 * layer does. Output records as HPACK's (httpasm_hpack_output): static names and values point
 * at constant text, all others are copied into space; a literal with the 'N' bit set keeps
 * HTTPASM_FIELD_FLAG_NEVER_INDEXED (RFC 9204 4.5.4).
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_qpack_decoder httpasm_qpack_decoder;     /* opaque */

#define HTTPASM_QPACK_MAX_CAPACITY  0x1000000   /* the largest table capacity a table takes */
#define HTTPASM_QPACK_MAX_BLOCKED   0x10000     /* the most blocked streams a decoder takes */
#define HTTPASM_QPACK_BLOCKED       2           /* httpasm_qpack_decode: the section waits */
#define HTTPASM_QPACK_DRAIN_MIN     266         /* the room httpasm_qpack_decoder_drain needs */

/* The octets a decoder needs for this SETTINGS_QPACK_MAX_TABLE_CAPACITY and
 * SETTINGS_QPACK_BLOCKED_STREAMS (what this side advertises); 0 past either maximum. About
 * 3.25 * capacity + 16 * blocked + 470. */
size_t httpasm_qpack_decoder_size(uint32_t capacity, uint32_t blocked);

/* Makes memory an empty decoder: its table's capacity 0 until the peer's encoder sets one (Set
 * Dynamic Table Capacity, at most capacity). 0, or -HTTPASM_ERROR_QPACK_LIMIT (memory untouched). */
int httpasm_qpack_decoder_init(void *memory, size_t size, uint32_t capacity, uint32_t blocked);

/* Takes the peer's encoder stream: every whole instruction in in[0..length) is applied (an
 * insertion, a duplicate, a capacity), and the count of octets taken is returned - the rest, if
 * any, is an instruction not yet whole, which the caller keeps and gives again with what comes
 * after it. Giving it again costs only its integers (its strings are measured, not decoded,
 * until it is whole), and an instruction whose strings could never fit the table is refused
 * before they arrive: one is at most about 4 * capacity + 30 octets (a Huffman string may be
 * longer than what it decodes to). -HTTPASM_ERROR_QPACK_ENCODER_STREAM: an instruction refused
 * (an entry larger than the capacity, a reference to an entry evicted or never inserted, a
 * capacity past the maximum, a malformed string, an integer past 62 bits); the decoder takes
 * nothing more. Footgun: after new entries, sections that waited (HTTPASM_QPACK_BLOCKED) may be
 * decodable: give them again. */
int64_t httpasm_qpack_decoder_feed(httpasm_qpack_decoder *decoder, const uint8_t *in, size_t length);

/* Decodes one complete field section of a stream (a HEADERS frame's payload) into output. 0:
 * every field was written. 1: the section was decoded but fields or space ran out (the first
 * records are written, list_size counts all: refuse the request, keep the connection - the
 * acknowledgment is queued all the same). HTTPASM_QPACK_BLOCKED: the section needs entries not
 * inserted yet - nothing written; the stream counts as blocked (at most SETTINGS_QPACK_BLOCKED_
 * STREAMS at once) until the section is given again and decodes, or the stream is cancelled.
 * -HTTPASM_ERROR_QPACK_DECOMPRESSION: malformed (a Required Insert Count no encoder could send or
 * larger than its references need, a Base below 0, a reference to an evicted entry or past the
 * Required Insert Count, an invalid static index, a truncated or bad string, more blocked
 * streams than promised); the decoder takes nothing more. -HTTPASM_ERROR_QPACK_TOO_LARGE: an
 * integer past 62 bits, or a section of 2 GiB or more - this stream's error alone (RFC 9204 7.4):
 * reset it and cancel it, the decoder goes on. -HTTPASM_ERROR_QPACK_LIMIT: the section would be
 * acknowledged and the decoder stream's queue has no room - nothing done: drain, then call
 * again. */
int64_t httpasm_qpack_decode(httpasm_qpack_decoder *decoder, uint64_t stream,
                             const uint8_t *section, size_t length, httpasm_hpack_output *output);

/* The stream was reset, or its reading abandoned, before its sections were all decoded: it stops
 * counting as blocked, and (with a capacity above 0) a Stream Cancellation is queued (RFC 9204
 * 4.4.2). 0, or -HTTPASM_ERROR_QPACK_LIMIT (the queue full: the stream unblocked all the same;
 * drain, then call again). */
int httpasm_qpack_decoder_cancel(httpasm_qpack_decoder *decoder, uint64_t stream);

/* Moves the decoder stream's queued instructions into out, then an Insert Count Increment for
 * the entries inserted since the encoder was last told; returns the octets written (0: nothing
 * to say, or cap below HTTPASM_QPACK_DRAIN_MIN - nothing moved). The caller writes them on its
 * decoder stream, in order. Call after every feed, decode and cancel. */
size_t httpasm_qpack_decoder_drain(httpasm_qpack_decoder *decoder, uint8_t *out, size_t cap);

/* The dynamic table now (tests, diagnostics): its size (RFC 9204 3.2.1) returned; its capacity
 * (the encoder's last Set Dynamic Table Capacity), the Insert Count and the absolute index of its
 * oldest entry through the pointers, each of which may be NULL. Changes nothing. */
uint32_t httpasm_qpack_decoder_table(const httpasm_qpack_decoder *decoder, uint32_t *capacity,
                                     uint64_t *inserted, uint64_t *first);

/* The live entry at an absolute index (the first inserted is 0) into *field: name and value
 * point into the decoder's memory, valid until the next httpasm_qpack_decoder_feed. 0, or
 * -HTTPASM_ERROR_QPACK_DECOMPRESSION when none has it (evicted, or not inserted yet). */
int httpasm_qpack_decoder_entry(const httpasm_qpack_decoder *decoder, uint64_t index,
                                httpasm_field *field);

/* (M4 step 7a) The encoder: fields into field sections. By default the static table alone -
 * every section stands by itself, never blocks a stream, and the encoder stream carries nothing.
 * With HTTPASM_QPACK_DYNAMIC a dynamic table within the peer's settings: insertions go out on the
 * encoder stream (httpasm_qpack_encoder_drain), the peer's decoder stream comes in
 * (httpasm_qpack_encoder_feed). An entry is evicted only once acknowledged and referenced by no
 * outstanding section (RFC 9204 2.1.1); the sections that could block stay within the peer's
 * SETTINGS_QPACK_BLOCKED_STREAMS (2.1.2, counted by section: never more). Fields flagged
 * HTTPASM_FIELD_FLAG_NEVER_INDEXED, and credentials (authorization, proxy-authorization, a cookie
 * shorter than 20 octets), go as literals with the 'N' bit and are never inserted; NO_INDEX
 * fields are never inserted. The encoder does not check names and values: HTTP/3 does. */
typedef struct httpasm_qpack_encoder httpasm_qpack_encoder;     /* opaque */

#define HTTPASM_QPACK_MAX_SECTIONS  0x10000 /* the most outstanding sections an encoder tracks */
#define HTTPASM_QPACK_HUFFMAN       0x0001  /* encoder: Huffman-code a string unless that is longer */
#define HTTPASM_QPACK_DYNAMIC       0x0002  /* encoder: use the dynamic table, within the peer's settings */
#define HTTPASM_QPACK_INDEX_ALL     0x0004  /* encoder (DYNAMIC): insert the fields that rarely repeat
                                               too - :path, age, content-length, etag, location,
                                               set-cookie, ... (HTTPASM_HPACK_INDEX_ALL's rule) */

/* The octets an encoder needs to use a dynamic table of up to capacity octets (0: the static
 * table alone; the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY caps it) and to track up to sections
 * outstanding field sections (with every record taken, a section references nothing dynamic);
 * 0 past either maximum. About 4.25 * capacity + 24 * sections + 260. */
size_t httpasm_qpack_encoder_size(uint32_t capacity, uint32_t sections);

/* Makes memory an encoder: the static table alone until httpasm_qpack_encoder_settings. flags:
 * HTTPASM_QPACK_HUFFMAN, _DYNAMIC, _INDEX_ALL (other bits ignored). 0, or
 * -HTTPASM_ERROR_QPACK_LIMIT (a size past its maximum, memory too small: memory untouched). */
int httpasm_qpack_encoder_init(void *memory, size_t size, uint32_t capacity, uint32_t sections,
                               uint32_t flags);

/* The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS, once. With
 * HTTPASM_QPACK_DYNAMIC the table's capacity becomes the smaller of the peer's maximum and the
 * encoder's own, and a Set Dynamic Table Capacity is queued (none for 0). 0, or
 * -HTTPASM_ERROR_QPACK_LIMIT for a second call (nothing changed). */
int httpasm_qpack_encoder_settings(httpasm_qpack_encoder *encoder, uint64_t max_capacity,
                                   uint64_t blocked);

/* The most octets httpasm_qpack_encode writes for these fields: 20, and the name, the value and
 * 12 for each. */
size_t httpasm_qpack_encode_bound(const httpasm_field *fields, uint32_t count);

/* Encodes the fields, in order, as one field section of the stream into out; insertions are
 * queued for the encoder stream - send them (httpasm_qpack_encoder_drain) before the section.
 * Returns the section's length; 0 when cap is below httpasm_qpack_encode_bound (nothing written,
 * nothing changed); -HTTPASM_ERROR_QPACK_DECODER_STREAM once the peer's decoder stream was
 * refused. */
int64_t httpasm_qpack_encode(httpasm_qpack_encoder *encoder, uint64_t stream,
                             const httpasm_field *fields, uint32_t count, uint8_t *out, size_t cap);

/* Takes the peer's decoder stream: every whole instruction in in[0..length) is applied, and the
 * octets taken returned (the rest is given again with more). A Section Acknowledgment for a
 * stream with nothing outstanding, an Insert Count Increment of 0 or past the insertions sent,
 * an integer past 62 bits: -HTTPASM_ERROR_QPACK_DECODER_STREAM, and the encoder encodes nothing
 * more. */
int64_t httpasm_qpack_encoder_feed(httpasm_qpack_encoder *encoder, const uint8_t *in, size_t length);

/* Moves as many whole encoder-stream instructions as cap holds into out, in order (the rest stays
 * queued), and returns their octets: 0 when nothing is queued or the first does not fit. Give the
 * stream's flow-control credit as cap and no instruction is ever sent in part (RFC 9204 2.1.3); an
 * instruction is at most the table's capacity + 20 octets. */
size_t httpasm_qpack_encoder_drain(httpasm_qpack_encoder *encoder, uint8_t *out, size_t cap);

/* The encoder's table now (tests, diagnostics): its size returned; its capacity, the Insert Count,
 * the oldest live entry's absolute index and the Known Received Count through the pointers, each
 * of which may be NULL. Changes nothing. */
uint32_t httpasm_qpack_encoder_table(const httpasm_qpack_encoder *encoder, uint32_t *capacity,
                                     uint64_t *inserted, uint64_t *first, uint64_t *known);

/* The live entry at an absolute index, as httpasm_qpack_decoder_entry reads the decoder's. */
int httpasm_qpack_encoder_entry(const httpasm_qpack_encoder *encoder, uint64_t index,
                                httpasm_field *field);

/* ------------------------------------------------------------------------------------------
 * (M4 step 7b) HTTP/3's frames (RFC 9114 7) and unidirectional stream headers (6.2). A reader
 * per stream, in caller memory, is fed the stream's octets in pieces of any size - as QUIC hands
 * them over, gone after the call: a header or varint cut between pieces is kept inside the
 * reader - and reports one event a call:
 *   FRAME    a frame this side acts on: DATA, HEADERS (value: the payload's length; PAYLOAD and
 *            END follow), SETTINGS (SETTING events and END follow), PUSH_PROMISE (id: the push
 *            ID, value: the field section's length; PAYLOAD and END follow), or CANCEL_PUSH,
 *            GOAWAY, MAX_PUSH_ID (value: its one varint; the frame is whole, no END)
 *   PAYLOAD  data/size: payload octets in place in the input (a QPACK stream's octets too)
 *   END      the frame's payload is complete
 *   SETTING  id/value: one setting of the three this side knows (others are ignored)
 *   STREAM   a unidirectional stream's type (and a push stream's push ID, in id)
 * A frame where RFC 9114 does not allow it, from the wrong side, of HTTP/2's reserved types, or
 * whose payload is not exactly its fields fails at once, as a connection error: the negated
 * HTTP/3 error code, for the caller's CONNECTION_CLOSE. Types this side does not know are skipped
 * (RFC 9114 9); a control stream must start with SETTINGS. What depends on the connection's
 * state - push IDs allowed, GOAWAY's IDs only falling, one control stream per peer, the order of
 * HEADERS and DATA in a message - is the caller's.
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_H3_FRAME_DATA           0x00
#define HTTPASM_H3_FRAME_HEADERS        0x01
#define HTTPASM_H3_FRAME_CANCEL_PUSH    0x03
#define HTTPASM_H3_FRAME_SETTINGS       0x04
#define HTTPASM_H3_FRAME_PUSH_PROMISE   0x05
#define HTTPASM_H3_FRAME_GOAWAY         0x07
#define HTTPASM_H3_FRAME_MAX_PUSH_ID    0x0d

#define HTTPASM_H3_STREAM_CONTROL       0x00    /* a unidirectional stream's type */
#define HTTPASM_H3_STREAM_PUSH          0x01
#define HTTPASM_H3_STREAM_QPACK_ENCODER 0x02    /* RFC 9204 4.2 */
#define HTTPASM_H3_STREAM_QPACK_DECODER 0x03

#define HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY 0x01    /* RFC 9204 5 */
#define HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE   0x06
#define HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS    0x07    /* RFC 9204 5 */

/* HTTP/3's error codes (RFC 9114 8.1), as on the wire: httpasm_h3_read and
 * httpasm_h3_reader_end return them negated. */
#define HTTPASM_H3_NO_ERROR                 0x0100
#define HTTPASM_H3_GENERAL_PROTOCOL_ERROR   0x0101
#define HTTPASM_H3_INTERNAL_ERROR           0x0102
#define HTTPASM_H3_STREAM_CREATION_ERROR    0x0103
#define HTTPASM_H3_CLOSED_CRITICAL_STREAM   0x0104
#define HTTPASM_H3_FRAME_UNEXPECTED         0x0105
#define HTTPASM_H3_FRAME_ERROR              0x0106
#define HTTPASM_H3_EXCESSIVE_LOAD           0x0107
#define HTTPASM_H3_ID_ERROR                 0x0108
#define HTTPASM_H3_SETTINGS_ERROR           0x0109
#define HTTPASM_H3_MISSING_SETTINGS         0x010a
#define HTTPASM_H3_REQUEST_REJECTED         0x010b
#define HTTPASM_H3_REQUEST_CANCELLED        0x010c
#define HTTPASM_H3_REQUEST_INCOMPLETE       0x010d
#define HTTPASM_H3_MESSAGE_ERROR            0x010e
#define HTTPASM_H3_CONNECT_ERROR            0x010f
#define HTTPASM_H3_VERSION_FALLBACK         0x0110

#define HTTPASM_H3_READ_REQUEST         0       /* httpasm_h3_reader_init: a request stream */
#define HTTPASM_H3_READ_UNI             1       /* a unidirectional stream the peer opened */
#define HTTPASM_H3_READ_FROM_SERVER     0x100   /* or'ed in: the peer is the server */

#define HTTPASM_H3_EVENT_NONE           0       /* every octet taken, nothing to report: give more */
#define HTTPASM_H3_EVENT_FRAME          1
#define HTTPASM_H3_EVENT_PAYLOAD        2
#define HTTPASM_H3_EVENT_END            3
#define HTTPASM_H3_EVENT_SETTING        4
#define HTTPASM_H3_EVENT_STREAM         5

#define HTTPASM_H3_READER_SIZE          48      /* a reader's octets */
#define HTTPASM_H3_SETTINGS_MAX         64      /* the most settings httpasm_h3_write_settings takes */

typedef struct httpasm_h3_reader httpasm_h3_reader;     /* opaque: HTTPASM_H3_READER_SIZE octets */

/* What one httpasm_h3_read call found (48 octets); the fields its event does not name are 0. */
typedef struct httpasm_h3_event {
    uint32_t event;                     /* HTTPASM_H3_EVENT_* */
    uint32_t reserved;
    uint64_t type;                      /* the frame's type; STREAM: the stream's; a QPACK
                                           stream's PAYLOAD: the stream's */
    uint64_t value;                     /* FRAME: the payload's or field section's length, or the
                                           frame's one value; SETTING: the setting's value */
    uint64_t id;                        /* PUSH_PROMISE's or a push stream's push ID; SETTING: the
                                           identifier */
    const uint8_t *data;                /* PAYLOAD: octets inside the input */
    size_t size;                        /* PAYLOAD: how many (never 0) */
} httpasm_h3_event;

/* One setting for httpasm_h3_write_settings (16 octets). */
typedef struct httpasm_h3_setting {
    uint64_t id;
    uint64_t value;
} httpasm_h3_setting;

/* Makes reader a reader of one stream from its first octet: HTTPASM_H3_READ_REQUEST or
 * HTTPASM_H3_READ_UNI, with HTTPASM_H3_READ_FROM_SERVER when this side is the client. 0, or -1
 * for any other kind (the reader untouched). */
int httpasm_h3_reader_init(httpasm_h3_reader *reader, uint32_t kind);

/* Reads in[0..length), the stream's next octets, up to the first thing to report. Returns the
 * octets taken (give the rest again with whatever follows it) and fills *event; NONE means all
 * were taken and more are needed. END, and an empty payload's events, take no octet: a call with
 * length 0 reports them. Or a connection error, -HTTPASM_H3_FRAME_UNEXPECTED, -MISSING_SETTINGS,
 * -FRAME_ERROR, -SETTINGS_ERROR, -ID_ERROR (a server's GOAWAY naming no client-initiated
 * bidirectional stream) or -STREAM_CREATION_ERROR (a push stream from a client), which every
 * later call reports again. A unidirectional stream of an unknown type is reported (STREAM) and
 * then discarded, every octet taken: or stop reading it, with H3_STREAM_CREATION_ERROR. */
int64_t httpasm_h3_read(httpasm_h3_reader *reader, const uint8_t *in, size_t length,
                        httpasm_h3_event *event);

/* The stream ended cleanly (its FIN) after every octet before it was read: 0 between frames
 * (or with a frame's END not collected), before a unidirectional stream's header is whole, or on
 * a discarded stream; -HTTPASM_H3_FRAME_ERROR inside a frame; -HTTPASM_H3_CLOSED_CRITICAL_STREAM
 * for the control stream or a QPACK stream; or the error httpasm_h3_read reported. */
int httpasm_h3_reader_end(const httpasm_h3_reader *reader);

/* Writes the head (type, length) of a frame whose payload the caller sends after it: DATA,
 * HEADERS, or a type RFC 9114 does not define (an extension's, a reserved 0x1f * N + 0x21 one).
 * Returns its octets, or 0: another type (the control frames have their own writers; HTTP/2's
 * reserved types are never sent), a value past 2^62 - 1, or no room (out's octets unspecified). */
size_t httpasm_h3_write_head(uint8_t *out, size_t cap, uint64_t type, uint64_t length);

/* Writes CANCEL_PUSH, GOAWAY or MAX_PUSH_ID with its one value. Its octets (3 to 10), or 0 -
 * nothing written - for another type, a value past 2^62 - 1, or no room. */
size_t httpasm_h3_write_value(uint8_t *out, size_t cap, uint64_t type, uint64_t value);

/* Writes a PUSH_PROMISE's head - its Length counting the push ID and section_length octets of
 * field section, which the caller sends right after it. Its octets, or 0: push_id or the
 * payload's length past 2^62 - 1, or no room (out's octets unspecified). */
size_t httpasm_h3_write_promise(uint8_t *out, size_t cap, uint64_t push_id,
                                uint64_t section_length);

/* Writes a SETTINGS frame of the count settings, in order (include a reserved 0x1f * N + 0x21
 * one: RFC 9114 7.2.4.1). Its octets, or 0 - nothing written - for an HTTP/2 identifier (0x00,
 * 0x02-0x05), an identifier given twice, a value past 2^62 - 1, more than HTTPASM_H3_SETTINGS_MAX
 * settings, or no room. */
size_t httpasm_h3_write_settings(uint8_t *out, size_t cap, const httpasm_h3_setting *settings,
                                 uint32_t count);

/* ------------------------------------------------------------------------------------------
 * HTTP/2 (RFC 9113): the request view of a decoded header list. The server speaks HTTP/2 on
 * its own (h2c with prior knowledge); these are its rules, for callers that decode themselves.
 * ------------------------------------------------------------------------------------------ */

/* Checks a request's decoded header list (RFC 9113 8.2, 8.3: lower-case token names, valid
 * values, pseudo-fields first and once, no connection-specific field, TE only "trailers",
 * :path with HTTP/1.1's target octets, :authority without userinfo and matching any Host) and
 * fills request: method, target (:path; :authority for CONNECT), authority (else Host), scheme,
 * version 20, flags, content_length, and fields/field_count (the regular fields, after the
 * pseudo-fields in the same array). flags (2026-12-30): HTTPASM_H1_RAW_TARGETS takes a :path that
 * holds what no URI may, as HTTP/1.1's parser does with it; else 0. Returns 0, or -HTTPASM_ERROR_*
 * with request->error set: malformed (a stream error PROTOCOL_ERROR), except -HTTPASM_ERROR_EXPECT
 * (answer 417). */
int httpasm_h2_request(httpasm_field *fields, uint32_t count, httpasm_request *request,
                       uint32_t flags);

/* Checks a trailer section, a request's or a response's: no pseudo-field, valid names and values, and (M5's client, C5) no
 * connection-specific field, TE only "trailers", as in the head (RFC 9113 8.2.2: "any message containing" one). Flags each
 * record HTTPASM_FIELD_FLAG_TRAILER. 0, or -HTTPASM_ERROR_H2_PSEUDO / -FIELD_NAME / -FIELD_VALUE /
 * -H2_CONNECTION_FIELD. */
int httpasm_h2_trailers(httpasm_field *fields, uint32_t count);

/* (M4 step 7b) HTTP/3's request view (RFC 9114 4.2-4.4): httpasm_h2_request's rules - one source,
 * so neither version takes a request the other refuses for a rule they share - with version 30
 * and RFC 9114 4.3.1's two of its own: a request whose :scheme is "http" or "https" (any case)
 * names its authority, by :authority or Host (else -HTTPASM_ERROR_H2_MISSING), and a Host present
 * is not empty (else -HTTPASM_ERROR_HOST_INVALID). The same flags and codes as httpasm_h2_request's;
 * each code but -HTTPASM_ERROR_EXPECT makes the request malformed: H3_MESSAGE_ERROR on its stream
 * (4.1.2). */
int httpasm_h3_request(httpasm_field *fields, uint32_t count, httpasm_request *request,
                       uint32_t flags);

/* HTTP/3's trailer section (RFC 9114 4.2, 4.3), as httpasm_h2_trailers checks it. */
int httpasm_h3_trailers(httpasm_field *fields, uint32_t count);

/* (M4 step 9) Checks a response's decoded header list - what a client takes from a server (RFC 9113 8.2, 8.3, 8.3.2;
 * RFC 9114 4.2, 4.3, 4.3.2): lower-case token names and valid values, as a request's; the pseudo-field first and once,
 * and only :status (a request's pseudo-fields and undefined ones are malformed); :status present, three digits of 100
 * to 599 (RFC 9110 15); no connection-specific field - Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding,
 * Upgrade, and TE, whose one exception is a request's; Content-Length 1*DIGIT (repeated only with the same value) - and
 * fills head: status, version 20, flags (KEEP_ALIVE always; CONTENT_LENGTH with content_length; NO_BODY for 1xx, 204
 * and 304 - a response to HEAD has none either, which only the caller knows), and fields/field_count: the regular
 * fields, after the pseudo-field in the same array. reason and head_length stay 0. 0, or -HTTPASM_ERROR_* with
 * head->error set - H2_PSEUDO, H2_MISSING, STATUS, H2_CONNECTION_FIELD, FIELD_NAME, FIELD_VALUE, CONTENT_LENGTH - each
 * a malformed response (a stream error PROTOCOL_ERROR: RFC 9113 8.1.1), which a client must not accept. Footgun: that
 * the DATA matches Content-Length is the caller's to check. */
int httpasm_h2_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head);

/* (M4 step 9) HTTP/3's response view (RFC 9114 4.2-4.3.2): httpasm_h2_response's rules - one source, so a client of
 * either version refuses what the other refuses - with version 30. Every failure is a malformed response:
 * H3_MESSAGE_ERROR on its stream (RFC 9114 4.1.2), which a client MUST NOT accept (RFC9114-4.1.2-5#2). */
int httpasm_h3_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head);

/* ------------------------------------------------------------------------------------------
 * QUIC's integers and packet protection (M4 step 2; docs/DESIGN.md, M4): the variable-length
 * integers every frame uses (RFC 9000 16), packet numbers on the wire (RFC 9000 17.1, A.2, A.3),
 * and the protection of packets (RFC 9001 5, 6; QUIC version 2's constants, RFC 9369 3.3):
 * the keys a version derives from a TLS secret, header protection one packet or a burst at a
 * time, sealing and opening in place, the key update, the Retry integrity tag, and the tokens a
 * server hands out (stateless reset tokens, address-validation tokens). The QUIC transport is
 * built on these; they are usable alone (tests, another stack's own transport).
 * ------------------------------------------------------------------------------------------ */

#define HTTPASM_QUIC_V1     0x00000001u     /* QUIC version 1 (RFC 9000) */
#define HTTPASM_QUIC_V2     0x6b3343cfu     /* QUIC version 2 (RFC 9369) */
#define HTTPASM_QUIC_SAMPLE 16              /* header protection's sample (RFC 9001 5.4.2) */
#define HTTPASM_QUIC_MASK   5               /* a mask's octets: the first octet's, then four for
                                             * the packet number */

/* The variable-length integer at in[0..length) (RFC 9000 16): *value gets it, and the return is
 * the octets it took - 1, 2, 4 or 8, as its first octet's two high bits say. Any of the four
 * lengths is accepted for any value (16: values "do not need to be encoded on the minimum
 * number of bytes"; a frame type must be, which the frame parser checks from the length).
 * Returns 0, *value untouched, when in[0..length) ends before the encoding does. */
int64_t httpasm_quic_varint_read(const uint8_t *in, size_t length, uint64_t *value);

/* The octets of value's shortest encoding: 1 (up to 63), 2 (16,383), 4 (2^30 - 1) or 8
 * (2^62 - 1); 0 past 2^62 - 1, which no encoding holds. */
size_t httpasm_quic_varint_size(uint64_t value);

/* Writes value's shortest encoding to out[0..capacity) and returns its octets; 0 (nothing
 * written) past 2^62 - 1 or when it does not fit. */
size_t httpasm_quic_varint_write(uint8_t *out, size_t capacity, uint64_t value);

/* How many octets (1 to 4) to send packet number `full` with, given the largest number the peer
 * acknowledged in its space (-1: none yet): the whole number while nothing is acknowledged
 * (RFC 9000 17.1: "not to be truncated"), else enough for "more than twice as large a range as
 * the difference" (17.1's MUST: one octet more than Appendix A.2's sample gives when the
 * difference is a power of two). 4 at most; full must exceed largest_acked. (M4 step 12a) The
 * library's own connections do not use it: they send every number in 4 octets, so that nothing
 * about a packet's construction reveals the number or its encoded size (RFC 9001 9.5-2) - this
 * shortest encoding is for a caller that builds its own packets and accepts that. */
size_t httpasm_quic_pn_length(uint64_t full, int64_t largest_acked);

/* The full packet number from the `octets` (1 to 4) a packet carried, `truncated`, given the
 * largest number processed in its space (-1: none): RFC 9000 A.3, the candidate closest to
 * largest + 1, within 0 .. 2^62 - 1. Branch-free. One rule past A.3's sample: at the space's very
 * top (largest 2^62 - 1) A.3 can answer 2^62 or more, which no packet number is (RFC 9000 12.3);
 * such an answer steps down a window. */
uint64_t httpasm_quic_pn_decode(int64_t largest, uint64_t truncated, size_t octets);

/* One direction's packet protection at one encryption level (1,568 octets): the suite, the
 * version whose labels made it, the counts of packets sealed (the AES suites may seal 2^23 under
 * one key: RFC 9001 6.6) and of packets that failed to open (carried across key updates: the
 * integrity limit counts every key of a connection), the AEAD's IV, its key, and the header
 * protection key. Its octets are secret: wipe it when done (explicit_bzero). Best 16-aligned. */
typedef struct httpasm_quic_key {
    uint32_t suite;                     /* HTTPASM_TLS_AES_128_GCM_SHA256, _AES_256_GCM_SHA384 or
                                           _CHACHA20_POLY1305_SHA256 */
    uint32_t version;                   /* HTTPASM_QUIC_V1 or _V2 */
    uint64_t sealed;
    uint64_t forged;
    uint8_t iv[12];
    uint8_t reserved[12];
    union {
        httpasm_aes_gcm_key gcm;
        uint8_t chacha20[32];
    } aead;
    union {
        httpasm_aes_key aes;
        uint8_t chacha20[32];
    } hp;
} httpasm_quic_key;

/* The Initial packets' secrets (RFC 9001 5.2; RFC 9369 3.3.1): HKDF-Extract under the version's
 * salt over the client's first Destination Connection ID, then "client in" and "server in"
 * (SHA-256), 32 octets each - for httpasm_quic_key_init with AES-128-GCM-SHA256. Returns 0, or
 * -1 (nothing written) for a version other than 1 or 2 or a CID over 20 octets. */
int httpasm_quic_initial_secrets(uint32_t version, const uint8_t *dcid, size_t dcid_length,
                                 uint8_t client[32], uint8_t server[32]);

/* A packet protection key from a TLS secret (the suite hash's length: 32 octets, or 48 for
 * AES-256-GCM-SHA384) under `version`'s labels (RFC 9001 5.1: "quic key", "quic iv", "quic hp";
 * v2's "quicv2 ..."): the AEAD key and IV and the header protection key, made ready; both
 * counts 0. Returns 0, or -1 for an unknown version or suite (the key then all zeros). */
int httpasm_quic_key_init(httpasm_quic_key *key, uint32_t version, int suite,
                          const uint8_t *secret);

/* The key update (RFC 9001 6.1): next_secret = HKDF-Expand-Label(secret, "quic ku" - or
 * "quicv2 ku" -, "", Hash.length), next made from it with current's header protection key
 * copied unchanged (RFC 9001 6: it is never updated), its sealed count 0 and current's forged
 * count carried on. secret is current's; next_secret receives Hash.length octets. Returns 0, or
 * -1 (nothing written) for an unknown suite or version in current. RFC 9001 9.5: make the next
 * keys before they are needed, so their making does not show when an update arrives. */
int httpasm_quic_key_update(const httpasm_quic_key *current, const uint8_t *secret,
                            uint8_t *next_secret, httpasm_quic_key *next);

/* One packet's header protection mask (RFC 9001 5.4) from its 16-octet sample: AES-ECB of the
 * sample (AES suites), or ChaCha20 keyed by it (counter = its first four octets little-endian,
 * nonce = the other twelve) over five zeros. */
void httpasm_quic_hp_mask(const httpasm_quic_key *key, const uint8_t sample[HTTPASM_QUIC_SAMPLE],
                          uint8_t mask[HTTPASM_QUIC_MASK]);

/* The masks of `count` packets whose samples are at samples + i * stride (a GSO burst's packets
 * share one stride), into masks[5 * i .. 5 * i + 5): the same as count single calls, several
 * samples a pass through the cipher's rounds side by side - eight under AES, eight (AVX2) or four
 * under ChaCha20 - so a burst costs far less than its packets one at a time. Footgun: masks
 * must not overlap the samples (a later pass would read a sample an earlier one overwrote). */
void httpasm_quic_hp_masks(const httpasm_quic_key *key, const uint8_t *samples, size_t stride,
                           size_t count, uint8_t *masks);

/* Protects a packet in place (RFC 9001 5.3, 5.4). packet[0..header_length) is its header,
 * unprotected, the packet number's octets last (their count in the first octet's low two bits);
 * the payload, packet[header_length .. + payload_length), is encrypted in place with the header
 * as associated data and pn (the full number) in the nonce, the 16-octet tag written after it;
 * then the header protection mask covers the first octet's low four bits (long header) or five
 * (short) and the number's octets, with no time that depends on the number's length (RFC 9001
 * 9.5). Returns the packet's length (header + payload + 16); -1 (nothing changed) when the
 * header cannot hold the number, or the number's and payload's octets together are fewer than
 * 4 (no sample: pad the payload, RFC 9001 5.4.2); -2 when an AES-GCM key sealed its 2^23
 * packets (RFC 9001 6.6: update the key first). */
int64_t httpasm_quic_seal(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
                          size_t payload_length, uint64_t pn);

/* One packet of a burst for httpasm_quic_seals (M4 step 10): httpasm_quic_seal's arguments for
 * it - the packet (its header, unprotected, the packet number's octets last; its payload; the
 * tag's 16 octets of room after it), the header's and the payload's octets, the full number. */
typedef struct httpasm_quic_seal_item {
    uint8_t *packet;
    uint32_t header_length;
    uint32_t payload_length;
    uint64_t pn;
} httpasm_quic_seal_item;

/* Protects count packets in place under one key, a burst at a time: what count calls of
 * httpasm_quic_seal do, octet for octet - each packet's AEAD, then the header protection masks
 * of up to 64 packets a pass, several through the cipher's rounds side by side (the masks a GSO
 * burst needs cost far less than its packets' one at a time) - and the key's sealed count grows
 * by count. Every item is checked before anything is sealed: returns -1 (nothing changed) when
 * one cannot hold its number or leaves no sample (httpasm_quic_seal's -1); -2 (nothing changed)
 * when the burst would take an AES-GCM key past its 2^23 packets (RFC 9001 6.6: update the key
 * first - judged for the burst as a whole); else 0 (count 0 included). Footgun: the items'
 * packets must not overlap (each is sealed in place). */
int64_t httpasm_quic_seals(httpasm_quic_key *key, const httpasm_quic_seal_item *items,
                           size_t count);

/* (M4 step 10e) Header protection removed for httpasm_quic_open_ct: as httpasm_quic_unprotect - the
 * first octet and the number's octets unmasked in place, the number recovered given `largest` - but
 * nothing of the mask, the number's length or its value made public: the number into *pn and its
 * octets (1 to 4) into *pn_length, both secret until httpasm_quic_open_ct's tag verified (RFC 9001
 * 9.5-1: header protection removal, packet number recovery and packet protection removal "applied
 * together without timing and other side channels"). No branch, address or loop count follows
 * them. Returns 0, or -1 (nothing changed) when the packet is too short to hold the sample (RFC 9001
 * 5.4.2: drop it). */
int httpasm_quic_unprotect_ct(const httpasm_quic_key *key, uint8_t *packet, size_t length,
                              size_t pn_offset, int64_t largest, uint64_t *pn, uint32_t *pn_length);

/* (M4 step 10e) Packet protection removed with nothing following the packet number's length until the
 * tag verified (RFC 9001 9.5-1): packet[0..length) is a packet whose header httpasm_quic_unprotect_ct
 * unmasked, its number pn of pn_length octets (both as it gave them) from pn_offset; the ciphertext is
 * moved, by fixed-offset loads realigned in registers, to start at packet + pn_offset + 4 - where a
 * 4-octet number's payload would - and its tag checked there, every block count and address the
 * longest number's whatever this one's is, the blocks whose presence the length decides hashed
 * whatever it is and kept or dropped by mask; only a packet whose tag verified is then decrypted (no
 * unauthenticated plaintext is ever written). On success the payload's plaintext is at packet +
 * pn_offset + 4 and its length is returned (made public only then); the octets after it, to length -
 * 13, are zeros, and the tag's last 13 octets are as they came. Returns -1 when the tag does not
 * verify - the octets from pn_offset + 4 to length - 13 are then zeros and the key's forged count one
 * more - or when the packet cannot hold its number, a sample and the tag. Measured against the
 * step-by-step pair in docs/DESIGN.md (M4 step 10e). Footgun: the plaintext is NOT at the header's
 * end, where httpasm_quic_open leaves it. */
int64_t httpasm_quic_open_ct(httpasm_quic_key *key, uint8_t *packet, size_t length, size_t pn_offset,
                             uint32_t pn_length, uint64_t pn);

/* Removes header protection in place from the packet at packet[0..length) - a long header
 * packet as its Length framed it, or a short header packet (the datagram's rest) - whose packet
 * number starts at pn_offset, and recovers the number given `largest`, the largest one
 * processed in its space (-1: none; RFC 9000 A.3): *pn gets it, the first octet and the
 * number's octets are written back unmasked, and the header's length is returned, for
 * httpasm_quic_open. No branch or address depends on the mask, the number's length or its value
 * (RFC 9001 9.5); the AEAD's work in httpasm_quic_open follows the length then, at its 16-octet
 * block granularity (docs/DESIGN.md, M4 step 2, records this residual - which the library's own
 * receive path avoids since M4 step 10e: it takes httpasm_quic_unprotect_ct and
 * httpasm_quic_open_ct, whose open follows nothing of the length). Returns -1 (nothing
 * changed) when the packet is too short for the sample (RFC 9001 5.4.2: drop it). The header
 * protection key does not change with key updates, so a short header's Key Phase bit, read
 * after this, picks the key for httpasm_quic_open. Footgun: decide that a packet is a duplicate
 * only after it opened (RFC 9001 9.5), never from *pn alone. */
int64_t httpasm_quic_unprotect(const httpasm_quic_key *key, uint8_t *packet, size_t length,
                               size_t pn_offset, int64_t largest, uint64_t *pn);

/* Removes packet protection in place (RFC 9001 5.3) from packet[0..length), its header
 * packet[0..header_length) unprotected by httpasm_quic_unprotect, which gave pn: the AEAD opens
 * packet[header_length .. length - 16) with the header as associated data and the tag in the
 * last 16 octets. Returns the payload's length (the plaintext at packet + header_length); -1
 * when there is no room for the tag or it does not verify - the payload's octets are then zeros
 * and key->forged grows (RFC 9001 6.6: a connection whose forged packets pass 2^52 under the
 * AES suites, or 2^36 under ChaCha20-Poly1305, across its keys, closes with AEAD_LIMIT_REACHED - a
 * connection counts them itself, every key together). */
int64_t httpasm_quic_open(httpasm_quic_key *key, uint8_t *packet, size_t header_length,
                          size_t length, uint64_t pn);

/* The Retry Integrity Tag (RFC 9001 5.8; RFC 9369 3.3.3) for a Retry packet retry[0..length)
 * (everything but the tag) answering a client whose first Destination Connection ID was odcid:
 * AES-128-GCM under the version's published key and nonce over the Retry Pseudo-Packet (ODCID
 * Length, ODCID, the packet), no plaintext. Returns 0, or -1 (nothing written) for a version
 * other than 1 or 2, an ODCID over 20 octets, or a pseudo-packet over 4,096 octets (1 + the
 * ODCID's length + length: a packet of at most 4,075 octets with a 20-octet ODCID, 4,095 with
 * an empty one; real Retries carry a token of tens of octets). */
int httpasm_quic_retry_tag(uint32_t version, const uint8_t *odcid, size_t odcid_length,
                           const uint8_t *retry, size_t length, uint8_t tag[16]);

/* Whether the Retry packet retry[0..length), its tag the last 16 octets, carries the right tag
 * for odcid (RFC 9001 5.8: a client discards one that does not). Returns 0 when it does, -1 when
 * it does not or for what httpasm_quic_retry_tag refuses; the tags are compared in constant
 * time. Footgun: a client checks it against the DCID of its own first Initial, not anything the
 * Retry says. */
int httpasm_quic_retry_verify(uint32_t version, const uint8_t *odcid, size_t odcid_length,
                              const uint8_t *retry, size_t length);

/* The stateless reset token of connection ID cid (RFC 9000 10.3.2): the first 16 octets of
 * HMAC-SHA-256 over the CID under the server's static key - so any instance holding the key can
 * make it again for a connection it lost. The key should be 32 random octets kept secret, the
 * same on every instance that shares the connections. */
void httpasm_quic_reset_token(const uint8_t *key, size_t key_length, const uint8_t *cid,
                              size_t cid_length, uint8_t token[16]);

/* 1 when the two 16-octet tokens are equal, else 0, in the same time whatever they hold (RFC
 * 9000 10.3.1's check of a datagram's last 16 octets against the peer's reset tokens). */
int httpasm_quic_reset_token_equal(const uint8_t a[16], const uint8_t b[16]);

/* An address-validation token (RFC 9000 8.1.3, 8.1.4: a Retry's, or a NEW_TOKEN frame's) into
 * out[0..capacity): the nonce, content encrypted under the server's token key with the client's
 * address as associated data (the token then proves nothing from another address), the tag.
 * The nonce must never repeat under one key (a counter, or 12 random octets). What content
 * says - when the token was made, a Retry's original DCID - is the transport's. Returns the
 * token's length, 12 + content_length + 16; -1 (nothing written) when it does not fit. out must
 * not overlap the inputs. */
int64_t httpasm_quic_token_seal(const httpasm_aes_gcm_key *key, const uint8_t nonce[12],
                                const uint8_t *address, size_t address_length,
                                const uint8_t *content, size_t content_length, uint8_t *out,
                                size_t capacity);

/* Opens a token httpasm_quic_token_seal made, presented from `address`, in place: its content is
 * then at token + 12. Returns the content's length; -1 when the token is shorter than its nonce
 * and tag or does not verify (another address, another key, altered), its content's octets then
 * zeros. */
int64_t httpasm_quic_token_open(const httpasm_aes_gcm_key *key, const uint8_t *address,
                                size_t address_length, uint8_t *token, size_t length);

/* ------------------------------------------------------------------------------------------
 * QUIC's codecs (M4 step 4a): frames (RFC 9000 12.4, 19; RFC 9221 4's DATAGRAM), transport
 * parameters (RFC 9000 18; RFC 9368 3's version_information, RFC 9221 3, RFC 9287 3), and packet
 * headers with the three packets a server sends with no connection - Version Negotiation (17.2.1),
 * Retry (17.2.5) and Stateless Reset (10.3). The transport reads and writes through them; they
 * stand alone too (a datapath routing datagrams, tests, another stack).
 * ------------------------------------------------------------------------------------------ */
#define HTTPASM_QUIC_FRAME_PADDING              0x00
#define HTTPASM_QUIC_FRAME_PING                 0x01
#define HTTPASM_QUIC_FRAME_ACK                  0x02
#define HTTPASM_QUIC_FRAME_ACK_ECN              0x03    /* ACK with ECT(0), ECT(1), ECN-CE */
#define HTTPASM_QUIC_FRAME_RESET_STREAM         0x04
#define HTTPASM_QUIC_FRAME_STOP_SENDING         0x05
#define HTTPASM_QUIC_FRAME_CRYPTO               0x06
#define HTTPASM_QUIC_FRAME_NEW_TOKEN            0x07
#define HTTPASM_QUIC_FRAME_STREAM               0x08    /* 0x08-0x0f: | OFF | LEN | FIN */
#define HTTPASM_QUIC_STREAM_OFF                 0x04
#define HTTPASM_QUIC_STREAM_LEN                 0x02
#define HTTPASM_QUIC_STREAM_FIN                 0x01
#define HTTPASM_QUIC_FRAME_MAX_DATA             0x10
#define HTTPASM_QUIC_FRAME_MAX_STREAM_DATA      0x11
#define HTTPASM_QUIC_FRAME_MAX_STREAMS_BIDI     0x12
#define HTTPASM_QUIC_FRAME_MAX_STREAMS_UNI      0x13
#define HTTPASM_QUIC_FRAME_DATA_BLOCKED         0x14
#define HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED  0x15
#define HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_BIDI 0x16
#define HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_UNI  0x17
#define HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID    0x18
#define HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID 0x19
#define HTTPASM_QUIC_FRAME_PATH_CHALLENGE       0x1a
#define HTTPASM_QUIC_FRAME_PATH_RESPONSE        0x1b
#define HTTPASM_QUIC_FRAME_CONNECTION_CLOSE     0x1c    /* a transport error */
#define HTTPASM_QUIC_FRAME_APPLICATION_CLOSE    0x1d    /* an application's error */
#define HTTPASM_QUIC_FRAME_HANDSHAKE_DONE       0x1e
#define HTTPASM_QUIC_FRAME_DATAGRAM             0x30    /* RFC 9221: to the packet's end */
#define HTTPASM_QUIC_FRAME_DATAGRAM_LEN         0x31    /* with a Length */

/* QUIC's transport error codes (RFC 9000 20.1, RFC 9368 10.2; PROTOCOL_VIOLATION,
 * TRANSPORT_PARAMETER_ERROR and CRYPTO_ERROR are defined with TLS's QUIC mode above). */
#define HTTPASM_QUIC_NO_ERROR                   0x00
#define HTTPASM_QUIC_INTERNAL_ERROR             0x01
#define HTTPASM_QUIC_CONNECTION_REFUSED         0x02
#define HTTPASM_QUIC_FLOW_CONTROL_ERROR         0x03
#define HTTPASM_QUIC_STREAM_LIMIT_ERROR         0x04
#define HTTPASM_QUIC_STREAM_STATE_ERROR         0x05
#define HTTPASM_QUIC_FINAL_SIZE_ERROR           0x06
#define HTTPASM_QUIC_FRAME_ENCODING_ERROR       0x07
#define HTTPASM_QUIC_CONNECTION_ID_LIMIT_ERROR  0x09
#define HTTPASM_QUIC_INVALID_TOKEN              0x0b
#define HTTPASM_QUIC_APPLICATION_ERROR          0x0c
#define HTTPASM_QUIC_CRYPTO_BUFFER_EXCEEDED     0x0d
#define HTTPASM_QUIC_KEY_UPDATE_ERROR           0x0e
#define HTTPASM_QUIC_AEAD_LIMIT_REACHED         0x0f
#define HTTPASM_QUIC_NO_VIABLE_PATH             0x10
#define HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR  0x11

/* One frame as httpasm_quic_frame_read found it (80 octets). The integer fields are v1..v4 in the
 * frame's order; data/length is its octets field, pointing into the packet read:
 *   PADDING                 v1: the run's octets (every 0x00 from the first, one view)
 *   PING, HANDSHAKE_DONE    nothing
 *   ACK, ACK_ECN            v1 Largest Acknowledged, v2 ACK Delay (as sent), v3 ACK Range Count,
 *                           v4 First ACK Range; data/length the Gap/ACK Range Length pairs as
 *                           sent; ecn[] the three counts (ACK_ECN)
 *   RESET_STREAM            v1 stream, v2 application error, v3 final size
 *   STOP_SENDING            v1 stream, v2 application error
 *   CRYPTO                  v1 offset; data/length
 *   NEW_TOKEN               data/length the token
 *   STREAM                  v1 stream, v2 offset (0 without OFF); data/length; FIN in type
 *   MAX_DATA, DATA_BLOCKED, MAX_STREAMS_*, STREAMS_BLOCKED_*, RETIRE_CONNECTION_ID   v1
 *   MAX_STREAM_DATA, STREAM_DATA_BLOCKED   v1 stream, v2 the limit
 *   NEW_CONNECTION_ID       v1 sequence, v2 retire prior to; data/length the connection ID, its
 *                           16-octet stateless reset token right after it (data + length)
 *   PATH_CHALLENGE/RESPONSE data/length its 8 octets
 *   CONNECTION_CLOSE        v1 error, v2 frame type; data/length the reason
 *   APPLICATION_CLOSE       v1 error; data/length the reason
 *   DATAGRAM(_LEN)          data/length */
typedef struct httpasm_quic_frame {
    uint64_t type;                      /* as read: STREAM with its bits, ACK or ACK_ECN, ... */
    uint64_t v1, v2, v3, v4;
    const uint8_t *data;                /* NULL when the frame has no octets field */
    uint64_t length;
    uint64_t ecn[3];                    /* ACK_ECN: ECT(0), ECT(1), ECN-CE */
} httpasm_quic_frame;

/* Reads the frame at in[0..length) - the rest of a packet's payload - from a packet of encryption
 * level `level` (HTTPASM_QUIC_INITIAL, _EARLY for 0-RTT, _HANDSHAKE, _APPLICATION for 1-RTT) into
 * *frame. Returns the frame's octets (a PADDING run whole), 0 when length is 0, or a negated error:
 * -HTTPASM_QUIC_PROTOCOL_VIOLATION for a frame the packet type does not permit (RFC 9000 12.4
 * Table 3, 12.5: 0-RTT refuses ACK, CRYPTO, NEW_TOKEN, RETIRE_CONNECTION_ID, PATH_RESPONSE and
 * HANDSHAKE_DONE; Initial and Handshake take PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE 0x1c
 * alone), for a known type in more than one octet (12.4-18), or for a level outside 0-3;
 * -HTTPASM_QUIC_FRAME_ENCODING_ERROR for an unknown type, a field past length, an ACK range below
 * packet number 0, CRYPTO or STREAM data past 2^62 - 1, an empty NEW_TOKEN, MAX_STREAMS or
 * STREAMS_BLOCKED past 2^60, a NEW_CONNECTION_ID whose ID is not 1-20 octets or whose Retire Prior
 * To passes its Sequence Number. Who may send a frame (NEW_TOKEN or HANDSHAKE_DONE to a server,
 * DATAGRAM unnegotiated) and the limits of state are the transport's. A packet with no frame at
 * all is PROTOCOL_VIOLATION (12.4-3): the caller's, which reads a frame at a time. On an error,
 * frame->type is the type when it was read and 0 when it was cut short (RFC 9000 19.19's frame
 * type for an unknown one, which a CONNECTION_CLOSE then names); the other fields are unspecified. */
int64_t httpasm_quic_frame_read(const uint8_t *in, size_t length, int level,
                                httpasm_quic_frame *frame);

/* Writes the frame *frame describes (httpasm_quic_frame_read's fields) to out[0..capacity), every
 * integer in its shortest encoding: PADDING v1 zeros; ACK's ranges copied as given; STREAM's
 * Offset and Length as its OFF and LEN bits ask; NEW_CONNECTION_ID the ID and the 16 octets after
 * it in data. Returns the octets written; -1 when it does not fit, the type is unknown, an integer
 * passes 2^62 - 1, or a length breaks the frame's rule (an empty NEW_TOKEN, an ID outside 1-20
 * octets, PATH_* data not 8 octets, PADDING of 0). Values the reader refuses for their meaning
 * (ranges below 0, sums past 2^62 - 1, counts past 2^60) are written as given. out must not overlap
 * the frame's octets. */
int64_t httpasm_quic_frame_write(const httpasm_quic_frame *frame, uint8_t *out, size_t capacity);

/* Transport parameter identifiers (RFC 9000 18.2; RFC 9368 3; RFC 9221 3; RFC 9287 3): bit n of
 * httpasm_quic_params.present for identifier n up to 0x20, bit 33 for grease_quic_bit. */
#define HTTPASM_QUIC_TP_ORIGINAL_DCID           0x00    /* server only */
#define HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT        0x01
#define HTTPASM_QUIC_TP_RESET_TOKEN             0x02    /* server only */
#define HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD         0x03
#define HTTPASM_QUIC_TP_MAX_DATA                0x04
#define HTTPASM_QUIC_TP_BIDI_LOCAL              0x05
#define HTTPASM_QUIC_TP_BIDI_REMOTE             0x06
#define HTTPASM_QUIC_TP_UNI                     0x07
#define HTTPASM_QUIC_TP_STREAMS_BIDI            0x08
#define HTTPASM_QUIC_TP_STREAMS_UNI             0x09
#define HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT      0x0a
#define HTTPASM_QUIC_TP_MAX_ACK_DELAY           0x0b
#define HTTPASM_QUIC_TP_DISABLE_MIGRATION       0x0c
#define HTTPASM_QUIC_TP_PREFERRED_ADDRESS       0x0d    /* server only */
#define HTTPASM_QUIC_TP_CID_LIMIT               0x0e
#define HTTPASM_QUIC_TP_INITIAL_SCID            0x0f
#define HTTPASM_QUIC_TP_RETRY_SCID              0x10    /* server only */
#define HTTPASM_QUIC_TP_VERSION_INFORMATION     0x11
#define HTTPASM_QUIC_TP_MAX_DATAGRAM            0x20
#define HTTPASM_QUIC_TP_GREASE_QUIC_BIT         0x2ab2
#define HTTPASM_QUIC_TP_GREASE_BIT              33      /* grease_quic_bit's present bit */
#define HTTPASM_QUIC_TP_PRESENT(id)             (1ull << (id))

/* The transport parameters as values (272 octets). Read: every field zeroed, the defaults set
 * (max_udp_payload_size 65527, ack_delay_exponent 3, max_ack_delay 25,
 * active_connection_id_limit 2), then each parameter that came, with its present bit. Written:
 * each parameter whose present bit is set. version_information's Available Versions stay
 * 4-octet network-order words both ways (read: pointing into the input). */
typedef struct httpasm_quic_params {
    uint64_t max_idle_timeout;                  /* milliseconds; 0: none */
    uint64_t max_udp_payload_size;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data_bidi_local;
    uint64_t initial_max_stream_data_bidi_remote;
    uint64_t initial_max_stream_data_uni;
    uint64_t initial_max_streams_bidi;          /* 2^60 at most */
    uint64_t initial_max_streams_uni;
    uint64_t ack_delay_exponent;                /* 20 at most */
    uint64_t max_ack_delay;                     /* milliseconds, under 2^14 */
    uint64_t active_connection_id_limit;        /* 2 at least */
    uint64_t max_datagram_frame_size;           /* 0: no DATAGRAM frames */
    uint64_t present;                           /* HTTPASM_QUIC_TP_PRESENT(id) bits */
    uint64_t reserved_id;                       /* written only: a reserved parameter (31N + 27)
                                                   sent empty after the others; 0 none */
    const uint8_t *available_versions;          /* version_information's, network order */
    uint32_t available_count;
    uint32_t chosen_version;
    uint8_t original_dcid_length;
    uint8_t initial_scid_length;
    uint8_t retry_scid_length;
    uint8_t preferred_cid_length;               /* 1-20 */
    uint16_t preferred_ipv4_port;               /* host order */
    uint16_t preferred_ipv6_port;
    uint8_t original_dcid[20];
    uint8_t initial_scid[20];
    uint8_t retry_scid[20];
    uint8_t stateless_reset_token[16];
    uint8_t preferred_ipv4[4];                  /* network order */
    uint8_t preferred_ipv6[16];
    uint8_t preferred_cid[20];
    uint8_t preferred_token[16];
    uint8_t padding[4];
} httpasm_quic_params;

/* Reads transport parameters in[0..length) sent by a server (from_server non-zero) or a client
 * into *params. Returns 0, or -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR for a parameter cut short, a
 * known one twice (RFC 9000 7.4), a server-only one from a client (18.2), an invalid value (an
 * integer not exactly one varint, max_udp_payload_size under 1200, ack_delay_exponent over 20,
 * max_ack_delay at 2^14 or more, initial_max_streams_* over 2^60, active_connection_id_limit under
 * 2, a connection ID over 20 octets, a reset token not 16 octets, disable_active_migration or
 * grease_quic_bit with a value, a preferred_address not exactly its fields or with an ID not 1-20
 * octets), or a version_information that does not parse (RFC 9368 4: under 4 octets, not a
 * multiple of 4, a zero version, or - from a client - a chosen version not among its available
 * ones). Unknown parameters are skipped. available_versions points into in: keep in alive. The
 * connection IDs' match (7.3) and 0-RTT's remembered limits (7.4.1) are the transport's. */
int httpasm_quic_params_read(const uint8_t *in, size_t length, int from_server,
                             httpasm_quic_params *params);

/* Writes the parameters whose present bit is set, by identifier, then the reserved one, to
 * out[0..capacity); `server` says who sends them. Returns the octets; -1 when they do not fit, or
 * for what the reader would refuse from this sender (a server-only parameter from a client, a
 * value out of bounds, a zero version, a client's chosen version missing from its available ones),
 * an unknown present bit, or a reserved_id not 31N + 27. */
int64_t httpasm_quic_params_write(const httpasm_quic_params *params, int server, uint8_t *out,
                                  size_t capacity);

/* Packet kinds httpasm_quic_header tells apart; the four that carry frames are numbered as their
 * encryption levels. */
#define HTTPASM_QUIC_PACKET_INITIAL             0
#define HTTPASM_QUIC_PACKET_0RTT                1
#define HTTPASM_QUIC_PACKET_HANDSHAKE           2
#define HTTPASM_QUIC_PACKET_1RTT                3       /* a short header */
#define HTTPASM_QUIC_PACKET_RETRY               4
#define HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION 5
#define HTTPASM_QUIC_PACKET_UNKNOWN             6       /* another version: invariants only */

/* A packet's unprotected header fields (56 octets). */
typedef struct httpasm_quic_header_view {
    uint32_t version;                   /* a long header's (0: Version Negotiation); 0 short */
    uint8_t type;                       /* HTTPASM_QUIC_PACKET_* */
    uint8_t first;                      /* the first octet as received, fixed bit included */
    uint8_t dcid_length;
    uint8_t scid_length;                /* 0 for a short header */
    const uint8_t *dcid;                /* into the datagram */
    const uint8_t *scid;
    const uint8_t *token;               /* an Initial's or a Retry's; NULL otherwise or empty */
    uint64_t token_length;
    uint64_t length;                    /* this packet's octets: the next coalesced one starts
                                           there (the datagram's rest for a short header, a Retry,
                                           a Version Negotiation, an unknown version) */
    uint64_t pn_offset;                 /* the packet number's offset (frame-carrying kinds) */
} httpasm_quic_header_view;

/* Reads the header of the packet starting datagram[0..size) - a datagram, or the rest after the
 * packets coalesced before it - into *view; cid_length is our connection IDs' length, which a
 * short header does not carry. Versions 1 and 2 are read whole (RFC 9369's type bits mapped);
 * another version only to its invariants (RFC 8999: IDs up to 255 octets, so a server can answer
 * it), version 0 as a Version Negotiation. Returns 0, or -1 (drop it and what follows) when it is
 * cut short, a version 1 or 2 connection ID passes 20 octets (RFC 9000 17.2), a Retry lacks room
 * for its tag, cid_length passes 20, or size is 0. The fixed bit is left to the caller (view->first:
 * RFC 9287 lets a peer that negotiated it clear the bit). */
int httpasm_quic_header(const uint8_t *datagram, size_t size, size_t cid_length,
                        httpasm_quic_header_view *view);

/* A Version Negotiation packet (RFC 9000 17.2.1; RFC 9368 2.1) answering `received`, the first
 * packet of a client's datagram of `size` octets in a version this server does not accept (one
 * the library does not speak, or version 1 or 2 left out of versions), into out[0..capacity): the
 * IDs swapped, versions[0..count) in network order and one reserved version (0x?a?a?a?a) from
 * random, which also fills the first octet's unused bits (0x40 kept set). Returns its octets; -1
 * when size is under 1,200 octets (5.2.2: such datagrams are dropped), received starts no
 * connection (a Version Negotiation - never one for one: RFC 9000 6.1 -, a Retry, a Handshake or a
 * short header packet; an Initial or 0-RTT packet of versions 1 and 2 and any long header of
 * another version do), its version is among versions (acceptable: nothing to negotiate), count is
 * 0 or over 256, or it does not fit. One per datagram at most (17.2.1). */
int64_t httpasm_quic_version_negotiation(const httpasm_quic_header_view *received, size_t size,
                                         const uint32_t *versions, size_t count, uint32_t random,
                                         uint8_t *out, size_t capacity);

/* A Retry (RFC 9000 17.2.5) answering `received`, a client's Initial or 0-RTT packet, in its
 * version, into out[0..capacity): the client's Source Connection ID as the Destination, scid as the
 * Source (the ID the client addresses next), the token (httpasm_quic_token_seal's: the address
 * proof, 8.1.2), the Retry Integrity Tag over the client's Destination Connection ID (RFC 9001
 * 5.8). Returns its octets; -1 when received is another kind, scid passes 20 octets or equals the
 * client's Destination Connection ID (17.2.5.1), the token is empty, it does not fit, or the tag
 * refuses it. One per datagram at most. */
int64_t httpasm_quic_retry(const httpasm_quic_header_view *received, const uint8_t *scid,
                           size_t scid_length, const uint8_t *token, size_t token_length,
                           uint8_t *out, size_t capacity);

/* A Stateless Reset (RFC 9000 10.3) answering a datagram of `received` octets, ending in token
 * (httpasm_quic_reset_token of the connection ID it was addressed to), into out[0..capacity):
 * 0b01 then unpredictable octets from random, the token last; one octet under received up to 43,
 * else a random size from 43 to received - 1 (1,200 at most): always smaller than what it answers
 * (10.3.3) and 21 octets at least. Returns its octets; -1 when received is 21 or fewer, it does not
 * fit, or random fails. Answer only IDs this server issued, within a budget per address. */
int64_t httpasm_quic_stateless_reset(const uint8_t token[16], size_t received,
                                     httpasm_tls_random_fn random, void *context, uint8_t *out,
                                     size_t capacity);

/* (6a) Worker steering's classic BPF program (docs/DESIGN.md, M4's datapath): for a server that runs
 * a UDP socket per worker in the port's SO_REUSEPORT group (one group per address family), it maps a
 * datagram to the socket of index (f x M) mod 2^32 >> S - f the first four octets of a short header's
 * Destination Connection ID, or of a long header's when that ID is 8 octets (any other length goes by
 * the kernel's hash of the addresses and ports, as does an index past the group). With the workers'
 * configurations steering by the same M and S (config.steer, config.steer_shift; each its own
 * config.worker) and the sockets bound in worker order - the kernel appends each socket to the group at
 * its bind -, every datagram addressed to one of our IDs reaches the worker that issued it, after a
 * migration or a NAT rebinding too; a client's first datagrams, which carry its own random ID, reach
 * one worker every time. Our IDs must then be 8 octets (config.cid_length 0 or 8): a short header
 * carries no length, and the program reads a long header's only at 8. Writes
 * HTTPASM_QUIC_STEER_LENGTH records to out, each Linux's struct sock_filter (8 octets: code, jt, jf,
 * k), for setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &(struct sock_fprog){
 * HTTPASM_QUIC_STEER_LENGTH, out }, ...) on any socket of the group (no privilege needed). Returns
 * HTTPASM_QUIC_STEER_LENGTH, or -1 (nothing written) for an even multiplier, a shift outside 1-31,
 * or a NULL out. Footgun: classic BPF ends a program whose load passes the datagram's end with 0, so a
 * datagram under 5 octets (a long header's under 10) goes to the group's first socket - none is a QUIC
 * packet. M hides the worker from an observer (RFC 9000 9.5) but does not encrypt it: draw a new one
 * at every start, and keep it secret. */
#define HTTPASM_QUIC_STEER_LENGTH    11
int httpasm_quic_steer_program(uint32_t multiplier, uint32_t shift, void *out);

/* ------------------------------------------------------------------------------------------
 * The QUIC connection (M4 step 4a-2; docs/DESIGN.md, M4): RFC 9000's transport over TLS 1.3's
 * QUIC mode, sans-I/O as the TLS engine is - the caller reads datagrams and hands each to
 * httpasm_quic_receive (opened in place), asks httpasm_quic_send for packets to send, and calls
 * httpasm_quic_expire when httpasm_quic_deadline's time comes. Memory, randomness and time are
 * the caller's: a connection's memory is sized by its configuration (config->memory) and never
 * grows; times are microseconds on one monotonic clock. Versions 1 and 2 (RFC 9369) with
 * compatible negotiation between them (RFC 9368), Retry, Version Negotiation, stateless resets,
 * the greased QUIC bit (RFC 9287); (4b) streams with flow control and priorities (RFC 9000 2-4),
 * DATAGRAM frames (RFC 9221); (4c) connection IDs, paths, migration and DPLPMTUD (RFC 9000 5.1,
 * 8.2, 9, 14; RFC 8899); (4d) the idle timeout and key updates (RFC 9000 10.1, RFC 9001 6); (5a)
 * loss recovery (RFC 9002 5-6): a packet is lost three numbers past the largest acknowledged or 9/8
 * of an RTT after it was sent, the probe timeout covers the rest - and what a lost packet carried
 * is sent again frame by frame (RFC 9000 13.3), stream data before new data, a DATAGRAM never.
 * (5b) Congestion control (RFC 9002 7): a controller chosen by config.cc ((5c) CUBIC - RFC 9438 -,
 * (5e) the default: measured the best across a network simulator's grid of rates, round trips,
 * losses, queues and competition; or NewReno) holds the octets in flight to its congestion window
 * and (5e) to config.flight packets - only acknowledgments, PTO probes and a close go past it - and
 * a pacer spreads them at 1.25 windows per smoothed RTT, in bursts no larger than the initial window
 * (7.7), so a call may send less than is due and name the time the rest may go
 * (httpasm_quic_deadline). Losses and the peer's ECN-CE counts start recovery periods
 * that cut the window (NewReno halves it; CUBIC keeps 0.7 of it and climbs back along its cubic
 * curve, Reno's pace at least); persistent congestion takes it to its minimum (7.6);
 * acknowledgments grow it while the application keeps it full (7.8). (5c) The slow start that opens
 * a connection, config.slow_start: RFC 9002's (every octet acknowledged) or HyStart++ (RFC 9406:
 * left early on a rise in the round trip, through a slower Conservative Slow Start that a falling
 * one undoes). ECN (RFC 9000 13.4): each path's first ten packets go marked ECT(0) (burst.ecn), and
 * marking goes on only once the peer's ACK_ECN counts proved the path and the peer carry it; the
 * marks that come are counted and reported. (5d) Careful Resume (RFC 9959), a server's with
 * HTTPASM_QUIC_CF_RESUME: while it sends, it observes what one round trip delivers to the client and
 * the least round trip, and its NEW_TOKEN tokens carry the observation (sealed, bound to the client's
 * address, the server's own address inside) - a new token whenever the observation moves by a
 * quarter. The client's next connection that brings such a token, within config.resume_lifetime,
 * from the same address to the same server address, and the first such one at a time
 * (config.resume_claims), starts at the initial window as any does; once that first flight is
 * acknowledged without congestion and the round trip still matches, the first time congestion
 * control (the window or the pacer) holds data back it jumps to half the observation (paced at the
 * window per round trip), validates the jump by its acknowledgments, and retreats below half of what
 * was delivered at the first sign of congestion. The client needs nothing: it keeps the newest
 * token, as for address validation.
 *
 * Connection IDs (4c): ours are drawn from the random source - with config.steer, the first four
 * octets name config.worker to a classic BPF program on the server's SO_REUSEPORT group ((6a)
 * httpasm_quic_steer_program makes it; f = M' x
 * ((worker << S) | random) mod 2^32; (f x M) mod 2^32 >> S = worker), each connection's IDs
 * unrelated to an observer without M - and issued once the handshake gives 1-RTT keys, up to
 * config.ids and the peer's active_connection_id_limit. A server's driver routes by them: each
 * comes as a NEW_ID event before any frame gives it to the peer (sequence 0, the handshake's, is
 * httpasm_quic_scid's; until CONNECTED the client also addresses its original Destination ID, which
 * the driver routed the first datagram by), and goes as a RETIRED_ID event when the peer retires
 * it. The peer's IDs are held as RFC 9000 19.15 says, a new one per path (9.5).
 *
 * Paths (4c): each datagram names the path it came on (httpasm_quic_receive's path: the local
 * address it arrived at - family 0 when unknown, which matches any - and the address it came from);
 * each burst names the path it goes on. One path carries the connection at a time (no multipath);
 * others are validated (PATH_CHALLENGE / PATH_RESPONSE) or answered alongside. A server follows a
 * client that moves or whose NAT rebinds (MIGRATED with EF_PEER), validating the new address, and
 * goes back when it does not answer (EF_REVERTED); it offers a preferred address of each family
 * from config.params. A client probes and moves itself (httpasm_quic_probe, httpasm_quic_migrate)
 * and, with HTTPASM_QUIC_CF_PREFERRED, follows the server's preferred address. DPLPMTUD raises the
 * active path's datagrams from 1,200 octets toward config.mtu's (httpasm_quic_max_datagram) - its
 * probes only in a call with nothing else to send - and (5e) a black hole brings them back: the second
 * probe timeout in a row with the active path above 1,200 octets returns it to 1,200 and searches
 * again below the size that vanished (RFC 8899 4.3).
 *
 * Streams (4b): what a stream writes stays in the caller's buffers - referenced, never copied -
 * until an ACKED event says the peer has it; what comes is handed over inside the datagram as
 * STREAM events, in order, a frame's new octets at a time (out-of-order data waits in the
 * reassembly pool: config.reassembly's octets, then (C4g) memory of config.room's, as much as flow
 * control let come; what finds no place has its packet dropped, unacknowledged, for
 * the peer to send again: RFC 9000 2.2, 13.1). Flow control opens as the caller reports octets
 * consumed (httpasm_quic_stream_consumed), not as they arrive: a slow reader holds back its own
 * stream. Footgun: a stream the caller never consumes to its end, or never finishes writing (FIN
 * or a reset), keeps its slot - and a slot of the peer's streams is a stream the peer may not open.
 * Footgun: without config.room, a peer that sends new data before what it lost (msquic, and so .NET,
 * does) stops for good at the first loss that more than config.reassembly octets follow.
 * ------------------------------------------------------------------------------------------ */
#define HTTPASM_QUIC_CF_SERVER       0x0001  /* config.flags: the server's role */
#define HTTPASM_QUIC_CF_GREASE_BIT   0x0002  /* advertise grease_quic_bit (RFC 9287): take the
                                              * peer's packets with the QUIC bit 0. Whatever this
                                              * flag, our own bit is greased once the peer
                                              * advertised it (3.1's SHOULD; since M4 step 12a) */
#define HTTPASM_QUIC_CF_PREFERRED    0x0004  /* (4c) a client's: once the handshake is confirmed,
                                              * validate the server's preferred_address of the
                                              * active path's family and move there when it
                                              * answers (RFC 9000 9.6); the burst's path then
                                              * names that address, from the same local one */
#define HTTPASM_QUIC_CF_RESUME       0x0008  /* (5d) a server's Careful Resume (RFC 9959; see above):
                                              * needs token_key and resume_claims */
#define HTTPASM_QUIC_CF_RETRY        0x0010  /* (2026-12-30) a server's: a connection only for a client whose
                                              * address a token of ours has proven. httpasm_quic_accept
                                              * answers -3 to every other one's first datagram, for
                                              * httpasm_quic_send_retry to answer. Footgun: a loop that
                                              * asks by the look of the token field, without this flag,
                                              * is passed by any octet in it: accept serves a client
                                              * whose token does not hold, its address unproven. Two
                                              * configurations, one with the flag, ask some clients and
                                              * not others. Needs token_key. In a server's options
                                              * (httpasm_server_options.quic) it is
                                              * HTTPASM_SERVER_QUIC_RETRY */
#define HTTPASM_QUIC_CC_DEFAULT      0       /* (5b) config.cc: the default congestion controller -
                                              * (5e) CUBIC, measured the best across the network
                                              * simulator's grid of rates, round trips, losses,
                                              * queues and competition (config_init writes the one
                                              * it stands for) */
#define HTTPASM_QUIC_CC_NEWRENO      1       /* (5b) RFC 9002 7's NewReno */
#define HTTPASM_QUIC_CC_CUBIC        2       /* (5c) RFC 9438's CUBIC: a cut to 0.7 of the window, then
                                              * a cubic climb back to where the loss came and past
                                              * it, never slower than Reno's - for paths with a large
                                              * bandwidth-delay product */
#define HTTPASM_QUIC_SLOW_START_DEFAULT  0   /* (5c) config.slow_start: the controller's own - HyStart++
                                              * for CUBIC (RFC 9438 4.10), RFC 9002 7.3.1's for
                                              * NewReno: (5e) the simulator's grid measured each
                                              * controller best with its own (config_init writes the
                                              * one it stands for) */
#define HTTPASM_QUIC_SLOW_START_STANDARD 1   /* (5c) every octet acknowledged grows the window until
                                              * the first loss or ECN-CE (RFC 9002 7.3.1) */
#define HTTPASM_QUIC_SLOW_START_HYSTART  2   /* (5c) HyStart++ (RFC 9406): the connection's first slow
                                              * start ends early when a round trip's least RTT rises
                                              * 4-16 ms over the last one's, through five rounds of
                                              * Conservative Slow Start (a quarter the growth) that a
                                              * falling RTT undoes - less overshoot and loss on deep
                                              * buffers; a later slow start is the standard one */
#define HTTPASM_QUIC_ECN_NOT_ECT     0       /* (5b) the IP header's ECN field (RFC 3168 5), as */
#define HTTPASM_QUIC_ECN_ECT1        1       /* httpasm_quic_receive's and _accept's ecn take it */
#define HTTPASM_QUIC_ECN_ECT0        2       /* from the datagram and burst.ecn asks for it: */
#define HTTPASM_QUIC_ECN_CE          3       /* Not-ECT, ECT(1), ECT(0), CE */
#define HTTPASM_QUIC_IDS_MAX         8       /* (4c) connection IDs each side holds of the other's
                                              * at most: the active_connection_id_limit we
                                              * advertise and the IDs we issue */
#define HTTPASM_QUIC_PATHS           4       /* (4c) paths a connection keeps at once */
#define HTTPASM_QUIC_MTU_MIN         1228    /* (4c) config.mtu at least: the link MTU that carries
                                              * a 1,200-octet datagram in IPv4 */
#define HTTPASM_QUIC_VERSIONS_MAX    4
#define HTTPASM_QUIC_TOKEN_MAX       1024    /* a token a client keeps, octets at most */
#define HTTPASM_QUIC_SLOTS_MAX       65536   /* stream slots a connection holds at most: the peer's
                                              * (params.initial_max_streams_bidi + _uni) and ours
                                              * (config.streams) together */
#define HTTPASM_QUIC_POOL_BLOCK      256     /* config.reassembly's unit: held stream data is kept
                                              * in blocks of this many octets */
#define HTTPASM_QUIC_FLIGHT_MIN      16      /* (5e) config.flight at least */
#define HTTPASM_QUIC_FLIGHT_MAX      65536   /* (5e) config.flight at most */
#define HTTPASM_QUIC_CONTEXT_MAX     256     /* (M4 step 7c) config.context's octets at most */
#define HTTPASM_QUIC_DATAGRAMS       UINT64_MAX  /* httpasm_quic_stream_priority's "stream" for the
                                              * DATAGRAM frames (RFC 9221 5.1) */

/* A path (48 octets): the addresses (httpasm_address) a datagram came in on or goes out on.
 * Address tokens are bound to the remote one. */
typedef struct httpasm_quic_path {
    httpasm_address local;
    httpasm_address remote;
} httpasm_quic_path;

/* (M4 step 11) AF_XDP's frames. An AF_XDP socket hands its program the
 * frames the NIC received and sends the frames the program wrote, so the work of the kernel's IP and
 * UDP layers - lengths, checksums, which addresses may come or go - is the program's. These two do it
 * for an Ethernet frame carrying a UDP datagram over IPv4 or IPv6, sans-I/O: the server's AF_XDP
 * datapath reads every frame it receives through httpasm_xdp_frame_parse and writes every datagram it
 * sends through httpasm_xdp_frame_build.
 *
 * What httpasm_xdp_frame_parse read (72 octets): the path - local = the frame's destination address and
 * port, remote = its source; ports in host order and scope_id 0, as any path's -, both MACs (local_mac
 * the destination's: ours; remote_mac the source's: the peer's, or the last router's when the peer is
 * not on the link - where its answers go), the IP header's ECN field (HTTPASM_QUIC_ECN_*, as
 * httpasm_quic_receive's ecn takes it), and where the UDP payload lies in the frame. */
typedef struct httpasm_xdp_frame_view {
    httpasm_quic_path path;
    uint8_t local_mac[6];
    uint8_t remote_mac[6];
    uint8_t ecn;
    uint8_t reserved[3];
    uint32_t payload;                   /* the UDP payload's offset in the frame */
    uint32_t payload_length;            /* its octets: UDP's length less its 8-octet header */
} httpasm_xdp_frame_view;

#define HTTPASM_XDP_IPV4_HEADERS     42      /* httpasm_xdp_frame_build's headers before an IPv4
                                              * payload: Ethernet 14, IPv4 20 (no options), UDP 8 */
#define HTTPASM_XDP_IPV6_HEADERS     62      /* before an IPv6 payload: Ethernet 14, IPv6 40, UDP 8 */

/* Reads frame[0..length), an Ethernet frame, into view - what the kernel would deliver to a UDP socket,
 * narrowed to what AF_XDP's datapath is handed (its XDP program leaves every other frame to the kernel).
 * Taken: untagged Ethernet II carrying IPv4 without options (IHL 5) that is not a fragment
 * (more-fragments clear, offset 0), its header checksum holding, or IPv6 whose next header is UDP (no
 * extension header); unicast addresses both ways (refused: what the kernel drops as a martian - IPv4's
 * 0/8, 127/8, a 224/4 or 255.255.255.255 source, IPv6's multicast source and ::1 - and what no server
 * answers from or to: IPv4's multicast and broadcast destinations, IPv6's multicast destinations, :: and
 * ::ffff:0:0/96 either way); UDP whose length is 8 or more and within the IP payload (shorter is
 * allowed, as the kernel allows it: the surplus is ignored), its checksum holding over that length -
 * always over IPv6 (RFC 8200 8.1 forbids 0), over IPv4 unless it is 0 (RFC 768: none computed). Every
 * length is checked against length before it is read: nothing past the frame is read, and octets past
 * the IP packet (Ethernet's padding to 60) are ignored. Returns 0, or -1 for anything else - view then
 * all zero, so a caller that ignores the answer reads no stale path. A refused frame is the network's
 * damage, a forgery, or not the datapath's: drop it. Footgun: a subnet's directed broadcast (10.0.0.255
 * on a /24) looks like any unicast address here - check the destination is one of your own. */
int httpasm_xdp_frame_parse(const uint8_t *frame, size_t length, httpasm_xdp_frame_view *view);

/* Writes the headers of a frame into frame[0..h), h the answer, for payload_length octets of UDP
 * payload already at frame + h (HTTPASM_XDP_IPV4_HEADERS or _IPV6_HEADERS, by the path's family): from
 * path->local's address and port to path->remote's, from local_mac to remote_mac (the peer's, or the
 * next router's), with ecn's low two bits (HTTPASM_QUIC_ECN_*) as the IP header's ECN field. Ethernet
 * II, then IPv4 (no options, don't-fragment with identification 0 - RFC 6864 4.1's atomic datagram -,
 * TTL 64; flow_label ignored) or IPv6 (hop limit 64, flow_label's low 20 bits as the flow label - RFC
 * 9000 9.7 asks for one: httpasm_quic_burst.flow_label, which the connection keys per path), then UDP,
 * both checksums computed (UDP's over IPv4 too; a computed 0 is sent as 0xFFFF, RFC 768). The path's
 * scope_id is not the frame's: the interface is the caller's choice. Returns h, or -1 (nothing
 * written) when the path's two families differ or are neither 2 (AF_INET) nor 10 (AF_INET6), or the
 * payload is longer than its IP header can say (65,507 octets over IPv4, 65,527 over IPv6). Footgun:
 * nothing checks the frame holds h + payload_length octets - the caller's frame (an AF_XDP UMEM frame)
 * bounds it. */
int64_t httpasm_xdp_frame_build(uint8_t *frame, const httpasm_quic_path *path,
                                const uint8_t local_mac[6], const uint8_t remote_mac[6],
                                uint32_t payload_length, uint32_t ecn, uint32_t flow_label);

/* (M4 step 11b) The XDP program of the server's AF_XDP datapath (options.xdp_ifindex), as eBPF for
 * BPF_PROG_LOAD (BPF_PROG_TYPE_XDP, expected_attach_type BPF_XDP): it hands each frame of a server on
 * port that httpasm_xdp_frame_parse could take - untagged Ethernet II carrying IPv4 without options and
 * not a fragment, or IPv6 with UDP next, to that UDP port and to the server's own address of its family
 * (address4, as httpasm_server_options holds it; address6's 16 octets) - to the AF_XDP socket the XSKMAP
 * map_fd holds for the receive queue the frame came on (bpf_redirect_map, XDP_PASS when the queue has
 * none), and every other frame to the kernel (XDP_PASS): another address's datagram to the port - a
 * forwarding host's traffic for others - stays the kernel's, as a socket bound to the server's address
 * never sees it. address4 0, or address6 NULL or ::, for a family the server does not serve: no frame
 * the parser takes goes to an unspecified address. Its octets name map_fd as the loading process's
 * descriptor: good for that process's load. Writes HTTPASM_XDP_PROGRAM_LENGTH instructions of 8 octets
 * to out (BPF_JMP32's 32-bit compares among them: Linux 5.1). Returns HTTPASM_XDP_PROGRAM_LENGTH, or -1
 * (nothing written) for port 0, a negative map_fd, or a NULL out. */
#define HTTPASM_XDP_PROGRAM_LENGTH   43
int httpasm_xdp_program(uint16_t port, uint32_t address4, const uint8_t *address6, int map_fd, void *out);

/* (M5's client, C4g) Memory for httpasm_quic_config.room, asked for and given back by a connection inside its own calls
 * (httpasm_quic_receive, _expire, _wipe), on their thread. memory NULL: returns octets of memory, 16-aligned, of any
 * content, or NULL when there is none (what asked is dropped, for the peer to send again). Else memory is one this
 * function returned, given back: octets is 0 and the answer is not read. */
typedef void *(*httpasm_quic_room_fn)(void *context, void *memory, size_t octets);

/* The heap (malloc, free) as an httpasm_quic_room_fn; context unused. What the library's own servers and clients use where a
 * configuration names no room. */
void *httpasm_quic_room(void *context, void *memory, size_t octets);

/* A configuration, shared by every connection made from it and kept by pointer while they live. */
typedef struct httpasm_quic_config {
    uint32_t flags;                     /* HTTPASM_QUIC_CF_* */
    uint32_t cid_length;                /* our connection IDs' octets, 1-20 (0: 8) */
    const httpasm_tls13_server_config *tls_server;  /* a server's (HTTPASM_TLS_QUIC), initialized */
    const httpasm_tls13_client_config *tls_client;  /* a client's (HTTPASM_TLS_QUIC), initialized */
    httpasm_quic_params params;         /* our transport parameters: the connection adds its IDs,
                                           version_information and (a server) its reset token -
                                           and (4c) a preferred_address's ID and token: a server
                                           sets its addresses and ports (an all-zero family is
                                           none of it) and the present bit, each connection makes
                                           the ID and token. active_connection_id_limit (2 when
                                           absent) is how many IDs of the peer's it holds:
                                           HTTPASM_QUIC_IDS_MAX at most */
    uint32_t versions[HTTPASM_QUIC_VERSIONS_MAX];   /* our preference, 0-ended (all 0: v1 alone):
                                           a server's accepted versions, a client's available */
    uint32_t version;                   /* a client's first flight's (0: version 1, the oldest -
                                           RFC 9368 2.5); one of versions */
    uint32_t ids;                       /* (4c) our connection IDs the peer may use at once, the
                                           handshake's included (0: 4; HTTPASM_QUIC_IDS_MAX at most,
                                           and no more than the peer's active_connection_id_limit):
                                           each a route to the connection, and one spent per move */
    httpasm_tls_random_fn random;       /* connection IDs, tokens' nonces */
    void *random_context;
    const uint8_t *reset_key;           /* a server's: 32 octets, its stateless reset tokens' key */
    const httpasm_aes_gcm_key *token_key;   /* a server's: address tokens (Retry, NEW_TOKEN), or NULL */
    uint64_t token_lifetime;            /* a NEW_TOKEN token's life, us (0: a day) */
    uint64_t retry_lifetime;            /* a Retry token's life, us (0: 10 seconds) */
    uint32_t crypto_room;               /* out-of-order CRYPTO octets kept per level (0: 4,096) */
    uint32_t streams;                   /* (4b) our own streams open at once (0: 16). The peer's are
                                           what params lets it open: initial_max_streams_bidi and
                                           _uni slots, each raised again (MAX_STREAMS) only as one
                                           of its streams ends */
    uint32_t segments;                  /* (4b) writes a stream keeps until acknowledged (0: 8): a
                                           write past them is refused until ACKED frees one. (C4b)
                                           Writes whose octets lie in memory one right behind another
                                           count as one (httpasm_quic_stream_write) */
    uint32_t reassembly;                /* (4b) octets of stream data held in the connection's own memory
                                           - out of order, or past a full event array - in blocks of
                                           HTTPASM_QUIC_POOL_BLOCK (0: 32,768; rounded up to a block);
                                           what waits past them is room's */
    uint32_t datagram_room;             /* (4b) octets of DATAGRAM payloads queued to send, each
                                           with 2 more (0: 4,096 when params.max_datagram_frame_size
                                           is set, else none: httpasm_quic_datagram_send refuses) */
    uint32_t mtu;                       /* (4c) the local link's MTU, IP octets (0: 1,500;
                                           HTTPASM_QUIC_MTU_MIN to 65,535): DPLPMTUD searches a path
                                           up to it less the IP and UDP headers (1,472 IPv4, 1,452
                                           IPv6) and the peer's max_udp_payload_size. 1,228 keeps
                                           IPv4 datagrams at 1,200: no search */
    uint64_t memory;                    /* out: a connection's memory, octets */
    uint32_t steer;                     /* (4c) worker steering: the secret odd multiplier M of the
                                           server's classic BPF program (0: none, our IDs all
                                           random; the same M for every worker's configuration,
                                           a new one at each start) */
    uint16_t steer_shift;               /* (4c) S, 1-31: an ID names worker (f x M) mod 2^32 >> S,
                                           f its first four octets as a big-endian integer */
    uint16_t worker;                    /* (4c) this configuration's worker, below 2^(32 - S): a
                                           server makes one configuration per worker */
    uint32_t steer_inverse;             /* out (4c): M's inverse mod 2^32 */
    uint32_t cc;                        /* (5b) the congestion controller, HTTPASM_QUIC_CC_* (0: the
                                           default; config_init writes the one it stands for) */
    uint32_t slow_start;                /* (5c) the slow start a connection (and each new path) opens
                                           with, HTTPASM_QUIC_SLOW_START_* (0: the controller's own;
                                           config_init writes the one it stands for) */
    uint32_t flight;                    /* (5e) the Application space's packets in flight at once -
                                           the records a connection keeps of them (0: 256;
                                           HTTPASM_QUIC_FLIGHT_MIN to _MAX): the window's ceiling in
                                           packets, whatever the controller - 256 datagrams of 1,200
                                           octets carry 30 Mbit/s over an 80 ms round trip at most.
                                           Each packet costs a connection 64 octets of memory and its
                                           frame records 2 x 24 (the frame ring the next power of two
                                           at or above twice the flight): size it to the paths' bandwidth
                                           times round trip, plus the bottleneck's queue */
    httpasm_tls13_replay *resume_claims;    /* (5d) a server's with HTTPASM_QUIC_CF_RESUME: the claims
                                           register - a filter of the caller's
                                           (httpasm_tls13_replay_init, its clock the connections'
                                           now in milliseconds: now / 1,000), shared by every
                                           connection that may resume, which lets one connection at a
                                           time per client address and server address resume (RFC
                                           9959 3.2-6.2.1): each claim holds for two to four of its
                                           tolerances, so a tolerance of a few seconds covers a
                                           resume's round trips; none in the filter's first two
                                           tolerances (it cannot know what came before). One filter
                                           may serve 0-RTT too; its own keeps 0-RTT's tolerance
                                           apart */
    uint64_t resume_lifetime;           /* (5d) how long an observation stays usable, us (0: five
                                           minutes; config_init writes it) - beside the token's own
                                           token_lifetime, which a token must pass first. Short for
                                           paths that change, longer only for stable ones nobody
                                           else shares (RFC 9959 4.3.1) */
    uint64_t resume_max_jump;           /* (5d) the resumed window's octets at most (0: no bound but
                                           half the observation; RFC 9959's max_jump) */
    const uint8_t *context;             /* (M4 step 7c) a server's: the application's part of the
                                           early-data context - what its 0-RTT relies on beside the
                                           transport (HTTP/3's settings, RFC 9114 7.2.4.2), in any
                                           encoding kept stable - which each accept appends to the
                                           parameters and versions it hashes into the tickets: 0-RTT
                                           is accepted only under a ticket of the same context, so
                                           an application whose settings changed refuses the early
                                           data its clients' remembered settings shaped. Kept by
                                           pointer. httpasm_server_create sets it on its workers'
                                           copies (a server offering "h3"): leave it 0 there */
    uint32_t context_length;            /* (7c) its octets: 0 none, HTTPASM_QUIC_CONTEXT_MAX at most,
                                           and taken from the parameters' room (config_init) */
    uint32_t reserved0;                 /* zero (unread) */
    httpasm_tls13_replay *token_claims; /* (M4 step 12a) a server's, optional: NEW_TOKEN tokens taken
                                           once (RFC 9000 8.1.4-5#3) - a filter of the caller's
                                           (httpasm_tls13_replay_init, its clock the connections' now
                                           in milliseconds) where each token that validates an address
                                           is claimed as of the time it was made; a second
                                           presentation within the filter's memory leaves its client
                                           unvalidated, as a token that does not hold. NULL: a token
                                           validates within its token_lifetime however often it comes
                                           (bound to its client's address alone). Footgun: a claim
                                           holds two to four tolerances and the filter refuses all
                                           in its first two after init, so give it a tolerance of
                                           token_lifetime at least - and expect tokens refused for
                                           two of them after a restart: a short token_lifetime suits
                                           a register of tokens taken once */
    httpasm_quic_room_fn room;          /* (M5's client, C4g; optional) memory for stream data that waits
                                           past reassembly's octets: RFC 9000 2.2 has a receiver hold what
                                           comes out of order up to the flow control limit it advertised.
                                           The pool moves into it whole, four times its size at a step, up
                                           to params.initial_max_data and a quarter more (a block holds
                                           256 octets, a frame's last one fewer), and goes back once
                                           nothing waits. NULL: httpasm_server_create's copies and
                                           httpasm_client_connect_quic take httpasm_quic_room; a connection
                                           of the caller's own has reassembly's octets alone, and what
                                           finds no place there is dropped, unacknowledged. Footgun: a
                                           peer that sends new data before what it lost (msquic does) then
                                           never comes to it: the stream, and with it the connection's
                                           credit, waits for ever */
    void *room_context;                 /* (C4g) room's first argument */
    uint64_t window_most;               /* (M5's client, C4h; optional) octets a stream's receive window may
                                           grow to, 2^30 at most; 0: a stream keeps the window params gave
                                           it. A window is all that comes in a round trip, so a sender far
                                           away waits for a narrow one: when half of it was consumed in
                                           less than two round trips since the half before, the
                                           MAX_STREAM_DATA that follows doubles it, and later streams of the
                                           connection start from there once a quarter of their own is
                                           consumed. Under a slow reader or a near peer nothing grows. A
                                           stream's window is worth no more than the connection's: give
                                           params.initial_max_data twice as much. Footgun: a stream that was
                                           read fast and is read no more may hold this much */
} httpasm_quic_config;

#define HTTPASM_QUIC_EVENT_CONNECTED 1   /* the handshake completed: data/length the protocol, a
                                          * the version, flags _EF_RESUMED / _EF_EARLY */
#define HTTPASM_QUIC_EVENT_CLOSED    2   /* the connection ended: a the error, b the frame type,
                                          * data/length the peer's reason (in the datagram: valid
                                          * while it is), flags _EF_APPLICATION / _PEER / _RESET /
                                          * _REFUSED */
#define HTTPASM_QUIC_EVENT_NEW_TOKEN 3   /* a client's: a token (data/length) for its next
                                          * connection to this server */
#define HTTPASM_QUIC_EVENT_SESSION   4   /* a client's: tickets came (a of them): each one's
                                          * httpasm_quic_session_save */
#define HTTPASM_QUIC_EVENT_STREAM    5   /* (4b) stream data, in order: a the stream, b the offset
                                          * of data/length, flags _EF_FIN (it ends the stream; the
                                          * length may be 0), _EF_OPENED (the first event of a
                                          * stream the peer opened), _EF_EARLY (it came in 0-RTT) */
#define HTTPASM_QUIC_EVENT_STREAM_RESET 6 /* (4b) the peer reset its side of stream a (RESET_STREAM):
                                          * b its error, length the final size; flags _EF_OPENED.
                                          * Nothing more comes on it; data held for it is dropped */
#define HTTPASM_QUIC_EVENT_STOP_SENDING 7 /* (4b) the peer asked stream a to stop (STOP_SENDING, b its
                                          * error): its side is reset with that code already (RFC
                                          * 9000 3.5) and the stream's buffers are the caller's
                                          * again; flags _EF_OPENED */
#define HTTPASM_QUIC_EVENT_ACKED     8   /* (4b) stream a's first b octets are acknowledged: the
                                          * buffers written below that are the caller's again;
                                          * flags _EF_FIN when the FIN is acknowledged too (the
                                          * stream's side done) */
#define HTTPASM_QUIC_EVENT_STREAMS   9   /* (4b) the peer raised MAX_STREAMS: a bidirectional and b
                                          * unidirectional streams may be opened now */
#define HTTPASM_QUIC_EVENT_DATAGRAM  10  /* (4b) a DATAGRAM frame's payload (RFC 9221), data/length;
                                          * flags _EF_EARLY. One that finds no room in the array is
                                          * dropped (RFC 9221 5.3) */
#define HTTPASM_QUIC_EVENT_NEW_ID    11  /* (4c) a connection ID of ours the peer may address from
                                          * now on: data/length the ID, a its sequence number. Route
                                          * datagrams carrying it here: no frame gives it to the
                                          * peer before this event is told */
#define HTTPASM_QUIC_EVENT_RETIRED_ID 12 /* (4c) the peer retired an ID of ours (RETIRE_CONNECTION_ID):
                                          * data/length the ID, a its sequence number - stop routing
                                          * it here */
#define HTTPASM_QUIC_EVENT_PATH_VALIDATED 13 /* (4c) a path answered our PATH_CHALLENGE: data/length the
                                          * path (a httpasm_quic_path) - its address and a 1,200-
                                          * octet datagram proven (a path first answered in a
                                          * smaller datagram, as a new client address's limit makes
                                          * it, is validated again in a full one before this is
                                          * told: RFC 9000 8.2.1-6) - or, flags _EF_FAILED, did
                                          * not within its time (RFC 9000 8.2.4): nothing goes there
                                          * now */
#define HTTPASM_QUIC_EVENT_MIGRATED  14  /* (4c) the active path changed: data/length the new one
                                          * (where bursts go now); flags _EF_PEER (the peer's address
                                          * changed: its move or a NAT rebinding), _EF_REVERTED (back
                                          * to the last validated path, the new one not answering:
                                          * RFC 9000 9.3.2), _EF_PREFERRED (a client moved to the
                                          * server's preferred address); none: the caller's own
                                          * httpasm_quic_migrate */
#define HTTPASM_QUIC_EVENTS_RESERVE  4   /* the slots at the array's end kept for CONNECTED, CLOSED,
                                          * NEW_TOKEN and SESSION, given once a call each (a later
                                          * SESSION or NEW_TOKEN replacing the call's earlier one).
                                          * In an array of fewer slots one that finds none is lost,
                                          * but CLOSED waits for the next call, a peer's without its
                                          * reason */
#define HTTPASM_QUIC_EVENTS_MIN      8   /* the smallest array that delivers stream data: the
                                          * reserve and four more. Stream and datagram events take
                                          * the slots below the reserve; what does not fit waits
                                          * (httpasm_quic_deadline answers 0 meanwhile: call
                                          * httpasm_quic_expire for it), stream data copied into the
                                          * reassembly pool when it must */
#define HTTPASM_QUIC_EF_RESUMED      0x0001  /* CONNECTED */
#define HTTPASM_QUIC_EF_EARLY        0x0002  /* CONNECTED: our 0-RTT accepted; STREAM, DATAGRAM:
                                              * carried in 0-RTT (replayable: RFC 9001 9.2) */
#define HTTPASM_QUIC_EF_REJECTED     0x0004  /* CONNECTED: our 0-RTT refused - every stream reset
                                              * (RFC 9001 4.6.2): ours are gone, their buffers the
                                              * caller's again, the IDs start from 0 */
#define HTTPASM_QUIC_EF_APPLICATION  0x0001  /* CLOSED */
#define HTTPASM_QUIC_EF_PEER         0x0002  /* CLOSED: the peer closed it; (4c) MIGRATED: the peer moved */
#define HTTPASM_QUIC_EF_RESET        0x0004
#define HTTPASM_QUIC_EF_REFUSED      0x0008
#define HTTPASM_QUIC_EF_FIN          0x0010  /* STREAM, ACKED */
#define HTTPASM_QUIC_EF_OPENED       0x0020  /* STREAM, STREAM_RESET, STOP_SENDING */
#define HTTPASM_QUIC_EF_FAILED       0x0040  /* (4c) PATH_VALIDATED */
#define HTTPASM_QUIC_EF_REVERTED     0x0080  /* (4c) MIGRATED */
#define HTTPASM_QUIC_EF_PREFERRED    0x0100  /* (4c) MIGRATED */
#define HTTPASM_QUIC_EF_IDLE         0x0200  /* (4d) CLOSED: the idle timeout ended it silently -
                                              * nothing was sent, a and b are 0 (RFC 9000 10.1) */

typedef struct httpasm_quic_event {
    uint32_t kind;
    uint32_t flags;
    uint64_t a, b;
    const uint8_t *data;
    uint64_t length;
} httpasm_quic_event;

/* What httpasm_quic_send wrote (48 octets): count datagrams of size octets each, the last one
 * possibly shorter, length in all - one sendmsg with UDP_SEGMENT = size. A route that cannot cut
 * it refuses that with EIO, and a kernel without the option with EINVAL, gVisor's for one, each time:
 * send the datagrams one by one then, or no handshake ends whose flight takes more than one. */
typedef struct httpasm_quic_burst {
    uint64_t size;
    uint64_t count;
    uint64_t length;
    uint32_t ecn;                       /* (5b) the ECN codepoint to set on its datagrams
                                           (HTTPASM_QUIC_ECN_*: IP_TOS / IPV6_TCLASS's low bits):
                                           ECT(0) while the active path's ECN is tested or found
                                           capable, else Not-ECT (RFC 9000 13.4.2) - never on
                                           another path's burst or a DPLPMTUD probe's. A caller
                                           that cannot set it sends Not-ECT: the peer's counts
                                           then fail the test, and marking stops */
    uint32_t flow_label;                /* (4c) an IPv6 path's flow label (RFC 9000 9.7; 20 bits,
                                           never 0): keyed per connection over the path's peer ID,
                                           so a new path's is unrelated. 0 on IPv4 */
    const httpasm_quic_path *path;      /* where to send it: from path->local to path->remote (the
                                           connection's: valid until its next call) */
    uint64_t release;                   /* the earliest time to send it: the call's now - (5b) the
                                           pacer holds back what may not go yet instead, and
                                           httpasm_quic_deadline names when it may */
} httpasm_quic_burst;

#define HTTPASM_QUIC_CONNECTION_SIZE 9024
/* A connection (9,024 octets since M5's client, C4g; 8,976 before), opaque; best 16-aligned. Its secrets
 * are secret: httpasm_quic_wipe - which also gives back what config.room gave. */
typedef struct httpasm_quic_connection {
    uint64_t opaque[HTTPASM_QUIC_CONNECTION_SIZE / 8];
} httpasm_quic_connection;

#define HTTPASM_QUIC_STATE_HANDSHAKE 0
#define HTTPASM_QUIC_STATE_CONNECTED 1
#define HTTPASM_QUIC_STATE_CLOSING   2   /* we closed: our CONNECTION_CLOSE answers (10.2.1) */
#define HTTPASM_QUIC_STATE_DRAINING  3   /* the peer closed: nothing is sent (10.2.2) */
#define HTTPASM_QUIC_STATE_CLOSED    4

/* Checks a configuration and fills config->memory, normalizing it in place: cid_length 0 becomes 8,
 * an all-zero version list version 1 alone, a client's version 0 version 1, crypto_room 0 4,096
 * (any other the next power of two), and the parameters absent from params - not sent, so the
 * peer assumes their defaults - take the defaults' values for the connection's own use
 * (max_udp_payload_size 65527, ack_delay_exponent 3, max_ack_delay 25, active_connection_id_limit
 * 2); (4b) streams 0 becomes 16, segments 0 8, reassembly 0 32,768 (any other rounded up to whole
 * HTTPASM_QUIC_POOL_BLOCK blocks), datagram_room 0 4,096 when params.max_datagram_frame_size is
 * set (else it stays 0); (4c) ids 0 becomes 4, mtu 0 1,500, steer_inverse M's inverse (0 without
 * steering), and a preferred_address's ID length cid_length; (5b) cc 0 the controller the default
 * stands for ((5e) HTTPASM_QUIC_CC_CUBIC); (5c) slow_start 0 the controller's own
 * (HTTPASM_QUIC_SLOW_START_HYSTART for CUBIC, _STANDARD for NewReno); (5d) resume_lifetime 0 five
 * minutes (300,000,000 us); (5e) flight 0 256. Returns 0; -1 for a role
 * without its TLS configuration (or with the other's), a TLS configuration without
 * HTTPASM_TLS_QUIC, an unknown flag, a connection ID length past 20, no random source, versions other than 1 and 2 or
 * a first version not among them, a server without its reset key, a crypto_room under 4,096,
 * parameters httpasm_quic_params_write would refuse from this role or that do not encode within
 * HTTPASM_TLS_QUIC_PARAMS_MAX less 4 octets per HTTPASM_QUIC_VERSIONS_MAX and less context_length
 * (2,032 without a context: a server's 0-RTT context is its parameters, then its version list, then
 * (7c) the application's context), (7c) a context_length past HTTPASM_QUIC_CONTEXT_MAX, one without
 * its context, or a client's context (a client sends none), (4b) more than HTTPASM_QUIC_SLOTS_MAX
 * stream slots in all (initial_max_streams_bidi + initial_max_streams_uni + streams: every stream
 * the peer may have open at once, and ours), segments past 4,096, reassembly past 64 MiB or a
 * datagram_room past 16 MiB, or (4c) ids or params.active_connection_id_limit past
 * HTTPASM_QUIC_IDS_MAX, an mtu outside HTTPASM_QUIC_MTU_MIN-65,535, an even steer, a steer_shift
 * outside 1-31, a worker of 2^(32 - steer_shift) or more, or steering with IDs under 4 octets, or
 * (5b) a cc that names no controller, or (5c) a slow_start that names no slow start, or (5d)
 * HTTPASM_QUIC_CF_RESUME for a client, or without a token_key or resume_claims, or
 * HTTPASM_QUIC_CF_RETRY for a client or without a token_key, or (5e) a flight outside
 * HTTPASM_QUIC_FLIGHT_MIN-_MAX. */
int httpasm_quic_config_init(httpasm_quic_config *config);

/* (M5's client, C4a) Fills config whole with the library's own choices for an HTTP/3 client over tls (a client's,
 * initialized with HTTPASM_TLS_QUIC and offering "h3": kept by pointer) and initializes it, ready for
 * httpasm_upstream_options.quic: QUIC version 1 with version 2 offered; a 30 s idle timeout; up to 256 streams of ours at
 * once, each with a receive window of 1 MiB, which grows to 16 MiB for a stream that waits for it (window_most), and a connection
 * window as wide as all of them at 1 MiB together - streams nobody reads can then never hold back one that is read -; 8 unidirectional streams for the server's control and QPACK
 * streams; httpasm_quic_room for octets that come out of order; 1,024 packets in flight; 32 writes a stream until acknowledged. A
 * caller with an opinion changes a field and calls httpasm_quic_config_init again (keep initial_max_data at the streams'
 * windows together, or unread answers can starve one another). Returns 0, or -1: config or tls NULL, or what
 * httpasm_quic_config_init refuses (a tls without HTTPASM_TLS_QUIC). */
int httpasm_quic_config_h3_client(httpasm_quic_config *config, const httpasm_tls13_client_config *tls);

/* Starts a client connection in memory[0..length) (config->memory octets at least) towards the
 * path's remote address: its connection IDs drawn, its first flight - the ClientHello in an
 * Initial, padded to 1,200 octets - queued for httpasm_quic_send. tls: TLS's client options
 * (server_name, a session httpasm_quic_session_save wrote, HTTPASM_TLS_RESUME_EARLY_DATA, ECH ...),
 * or NULL. Footgun: tls itself is read during the call alone, but what it points at - the name, the
 * session, the identity, the ECH configs - must stay as it is until the handshake ended (CONNECTED,
 * or CLOSED): a second hello names the session's ticket again, and a server that answers with a
 * Version Negotiation has the handshake begun anew in another version, asking for the same name, identity
 * and ECH, with no session. Returns 0, or -1 (nothing started): a server configuration, too little
 * memory, or what httpasm_tls13_quic_client_init refuses. */
int httpasm_quic_connect(httpasm_quic_connection *c, const httpasm_quic_config *config,
                         uint8_t *memory, size_t length, const httpasm_quic_path *path,
                         const httpasm_tls13_client_options *tls, uint64_t now);

/* Starts a server connection from a client's first datagram (its first packet an Initial in a
 * version of config->versions, the datagram 1,200 octets at least: RFC 9000 14.1, its Destination
 * ID 8 octets at least - RFC 9000 7.2 - unless a Retry of this server gave a shorter one, which the
 * Initial's valid Retry token then names), then takes the
 * datagram as httpasm_quic_receive would - (5b) ecn its ECN mark, as there - (its events are not
 * reported: a close shows as the answer, and its CLOSED comes with the next httpasm_quic_receive or
 * _expire, a peer's without its reason). A token in it is checked (config->token_key): a Retry's validates the address and
 * names the original connection IDs (an invalid one closes with INVALID_TOKEN, 8.1.2); a
 * NEW_TOKEN's validates the address - and (5d) with HTTPASM_QUIC_CF_RESUME, one that carries an
 * observation within resume_lifetime, made for this server address, whose claim is free, starts
 * Careful Resume. A NEW_TOKEN's that does not hold - none of ours, too old, another address's or
 * version's - is as none: the client's address stays unproven, and three times what it sends is all
 * it gets until it answers (8.1). Returns 0 (the handshake under way: httpasm_quic_send next),
 * -1 (no connection, and nothing kept: not such a first datagram, or one in which no Initial
 * opened - drop it, or answer it with
 * httpasm_quic_version_negotiation / httpasm_quic_send_retry), -2 (started and already
 * closing: send what httpasm_quic_send gives, then wipe it), or -3 (with HTTPASM_QUIC_CF_RETRY alone:
 * nothing in it proves the client's address; no connection, and nothing kept: answer it with
 * httpasm_quic_send_retry). */
int httpasm_quic_accept(httpasm_quic_connection *c, const httpasm_quic_config *config,
                        uint8_t *memory, size_t length, const uint8_t *datagram, size_t size,
                        const httpasm_quic_path *path, uint32_t ecn, uint64_t now);

/* Takes one datagram (GRO's segments one call each) that came on path with ECN codepoint ecn -
 * (5b) the IP header's ECN field, HTTPASM_QUIC_ECN_* (its low two bits are read): each packet of
 * it taken counts it in its space, for our ACK_ECN frames (RFC 9000 13.4.1; 0 from a caller that
 * cannot read it: nothing is counted), and a CE mark on an ack-eliciting packet is acknowledged at
 * once (13.2.1) - opening its packets in place, and reports what happened in events[0..capacity) - give
 * HTTPASM_QUIC_EVENTS_MIN at least (see it). path (4c): the local address it arrived at (family 0
 * when the caller does not know: it matches any) and the address it came from (NULL: the active
 * path's). A client drops a datagram from an address it never sent to (RFC 9000 9-6); a server
 * takes one from a new address once the handshake is confirmed, as a new path. An event's data
 * points into the datagram (a reason, a token, stream data, a datagram's payload), the connection
 * (the protocol, an ID, a path) or its reassembly pool (stream data that waited): valid until the
 * connection's next httpasm_quic_receive or httpasm_quic_expire, and no longer than the datagram's
 * buffer - copy what must outlive them. Returns the events written; -1 when the connection is
 * closed. */
int64_t httpasm_quic_receive(httpasm_quic_connection *c, uint8_t *datagram, size_t size,
                             const httpasm_quic_path *path, uint32_t ecn, uint64_t now,
                             httpasm_quic_event *events, size_t capacity);

/* Writes the packets due now into out[0..capacity) as a burst of equal-sized datagrams on one path
 * (*burst says how and where). Call it again until it answers 0 (4c: another path's answers, a
 * DPLPMTUD probe and the active path's data are bursts of their own). Returns the octets written,
 * 0 when nothing is due (an amplification limit included, RFC 9000 8.1, 9.3.1), -1 when closed.
 * capacity: 1,200 octets at least for one datagram; the active path's datagrams are its PLPMTU
 * (httpasm_quic_max_datagram) when capacity holds that. (4d) Before sealing anything it keeps AES-GCM's
 * confidentiality limit (RFC 9001 6.6): it updates the keys as the limit nears, and when no update
 * can go in time it closes the connection with AEAD_LIMIT_REACHED, its CONNECTION_CLOSE in this
 * burst - the last 64 packets under an AES-GCM key are a CONNECTION_CLOSE's alone, so data waits
 * there rather than spend them, however many packets one call seals. Footgun: this call has no
 * events array, so that close's CLOSED event comes with the next
 * httpasm_quic_receive or _expire - httpasm_quic_deadline answers 0 until it is told. (5a) What is
 * owed again goes first in its space: CRYPTO octets and stream data declared lost (or reclaimed by a
 * probe timeout) before new ones, and a space that owes probe timeout probes sends them - its own
 * content, or a PING when it has none - ack-eliciting, within the amplification limit like any
 * packet. (5b) The active path's datagrams stay within the congestion window - one goes only when
 * the octets in flight and its full size fit, so a call may answer 0 with data waiting, which the
 * acknowledgments that come let go - and within the pacer's allowance, whose time
 * httpasm_quic_deadline names while it holds something back; past both go a datagram of ACK frames
 * alone (RFC 9002 7, 7.7-4), PTO probes (7.5), a close, and the one datagram a recovery period's
 * start lets past the window (B.6). A DPLPMTUD probe is held to both like data. (M4 step 12a) A packet
 * number space never sends 2^62 - 1 (RFC 9000 12.3-10#2): reaching it, the connection drains at once,
 * nothing more sent - no CONNECTION_CLOSE either - and its CLOSED (INTERNAL_ERROR, no flags) comes
 * with the next call, as the AEAD limit's close's. */
int64_t httpasm_quic_send(httpasm_quic_connection *c, uint8_t *out, size_t capacity, uint64_t now,
                          httpasm_quic_burst *burst);

/* The time the connection next needs httpasm_quic_expire (an ACK owed, (4c) a path's validation or
 * DPLPMTUD timer, (4d) the idle timeout's end or the previous key generation's, (M4 step 12a) a sender
 * held by flow control saying so again - half the idle timeout on, nothing in flight -, (5a) the loss
 * detection timer - a loss by time, or the probe timeout -, the close's end), 0 while events wait
 * that an earlier call's array had no room for, or UINT64_MAX for none. An ACK an expire made due is
 * no timer: the next httpasm_quic_send takes it (and while the active path waits for an ID of the
 * peer's, nothing can be sent there). (5a) A time in the past is due at once - a server whose
 * amplification limit a datagram just lifted may find its probe timeout passed already. (5b) While
 * the pacer holds something back, the time it lets it go: httpasm_quic_expire has nothing to run
 * for it, and the httpasm_quic_send after it sends what the pacer now allows. */
uint64_t httpasm_quic_deadline(const httpasm_quic_connection *c);

/* Runs the timers due at now and gives the events that waited; reports events as
 * httpasm_quic_receive does. (4d) The idle timeout (RFC 9000 10.1): the smaller of the two sides'
 * non-zero max_idle_timeout (ours alone until the peer's parameters come; none when both are 0),
 * never under three PTOs (10.1-4), counted from the last packet taken or the first ack-eliciting
 * packet sent after it (10.1-2); when it runs out the connection ends at once and silently - nothing
 * is sent - with CLOSED and HTTPASM_QUIC_EF_IDLE, and is closed (wipe it). Footgun: an idle
 * application keeps a connection only by sending (httpasm_quic_ping), never by calling more often -
 * though (M4 step 12a) a sender that flow control holds keeps it by itself: with nothing in flight,
 * half the idle timeout after the timer's start its STREAM_DATA_BLOCKED or DATA_BLOCKED goes again at
 * the limit it waits at (RFC 9000 4.1-10#2), and the peer's acknowledgment restarts both timers.
 * (5a) The loss detection timer (RFC 9002 6): packets declared lost by time are sent again; a probe
 * timeout owes probes - two in the space whose timeout ran out, one in each other space with packets
 * in flight, each carrying the oldest unacknowledged packets' content - and doubles the next period,
 * until an acknowledgment comes (a client keeps the doubling until it knows the server validated its
 * address). The probes go with the next httpasm_quic_send: call it after this. */
int64_t httpasm_quic_expire(httpasm_quic_connection *c, uint64_t now, httpasm_quic_event *events,
                            size_t capacity);

/* Closes the connection with an error (application non-zero: an application's, CONNECTION_CLOSE
 * 0x1d; else a transport's, 0x1c) and a reason (NULL: none; at most 512 octets kept, a longer one
 * cut before the UTF-8 character the cut would split): its CONNECTION_CLOSE goes out with the
 * next httpasm_quic_send - before the handshake is confirmed in every packet type it can send, an
 * application's turned into APPLICATION_ERROR without its reason in Initial and Handshake packets
 * (RFC 9000 10.2.3) - and again for each packet that comes while it closes, then it closes: three
 * probe timeouts on (10.2), counted from the next httpasm_quic_send or httpasm_quic_expire, for this
 * call brings no time. A reason that does not fit a packet's room is left out of it. Returns 0, or -1
 * when already closing or closed, or for an error of 2^62 or more (no variable-length integer holds
 * it). */
int httpasm_quic_close(httpasm_quic_connection *c, uint64_t error, int application,
                       const uint8_t *reason, size_t length);

/* The connection's state (HTTPASM_QUIC_STATE_*). */
int httpasm_quic_state(const httpasm_quic_connection *c);

/* Our handshake's connection ID (sequence 0: the first one the peer addresses; 4c's later IDs come
 * as NEW_ID events): *cid and its octets. */
size_t httpasm_quic_scid(const httpasm_quic_connection *c, const uint8_t **cid);

/* A client's: the session of ticket `index` (of a SESSION event's count) with the server's
 * transport parameters and version - what 0-RTT must remember (RFC 9000 7.4.1) - into
 * out[0..capacity), for a later httpasm_quic_connect's tls->session. The tickets are TLS's
 * pending ones (httpasm_tls13_session_save), forgotten when the connection takes more CRYPTO
 * data. Footgun: a ticket's octets are read where they came - in the datagram the SESSION event's
 * httpasm_quic_receive was given (or the connection's own reassembly of CRYPTO data) - so save
 * each when its SESSION event comes, before that datagram's memory is reused or freed: saved
 * later, the session carries whatever that memory holds by then, a ticket no server opens (the
 * handshake goes full, its 0-RTT refused). Returns its octets; -1 for no such ticket, a server
 * connection, or no room. Footgun: the session holds a PSK, a secret: keep it as you keep keys. */
int64_t httpasm_quic_session_save(const httpasm_quic_connection *c, size_t index, uint8_t *out,
                                  size_t capacity);

/* A server's stateless Retry (RFC 9000 8.1.2, 17.2.5) for a client's first datagram whose
 * header is `received`, on path, at now: a fresh connection ID of config->cid_length octets and a
 * token sealed under config->token_key (the address, the time, the client's original IDs), the
 * Retry built (httpasm_quic_retry) into out[0..capacity). Returns its octets, or -1 (send
 * nothing): a client's configuration, no token key, not an Initial, a Destination ID under 8
 * octets (no client's first Initial: RFC 9000 7.2) or past 20, no path, a random source that
 * fails, or no room. */
int64_t httpasm_quic_send_retry(const httpasm_quic_config *config,
                                const httpasm_quic_header_view *received,
                                const httpasm_quic_path *path, uint64_t now, uint8_t *out,
                                size_t capacity);

/* (M4 step 12a) A server's stateless refusal of a new connection (RFC 9000 5.2.2-5: "If a server
 * refuses to accept a new connection, it SHOULD send an Initial packet containing a
 * CONNECTION_CLOSE frame with error code CONNECTION_REFUSED") for a client's first datagram whose
 * header is `received`: an Initial to the client's Source ID from a fresh ID of config->cid_length
 * octets, in the received version, under the server's Initial key of the client's Destination ID,
 * carrying CONNECTION_CLOSE 0x1c with CONNECTION_REFUSED - its client ends at once (CLOSED with
 * that error) rather than sending its Initial again into silence. It elicits nothing, so it goes
 * as it is, 31 to 71 octets: far smaller than the Initial it answers, no amplifier; still, a server
 * answering floods sends it within a budget (the driver's stateless reply bucket). Returns its
 * octets, or -1 (send nothing): a client's configuration, not an Initial, a Destination ID under 8
 * octets or past 20, a version whose Initial keys the library cannot make, a random source that
 * fails, or no room. */
int64_t httpasm_quic_send_refusal(const httpasm_quic_config *config,
                                  const httpasm_quic_header_view *received, uint8_t *out,
                                  size_t capacity);

/* A client's: the token its Initial packets carry - a NEW_TOKEN event's from an earlier
 * connection to the same server (RFC 9000 8.1.3), which lets that server skip a Retry - copied in;
 * before the connection's first httpasm_quic_send; one given before is replaced. Returns 0, or -1
 * for a server's connection, a token longer than HTTPASM_QUIC_TOKEN_MAX (1,024) octets, or a
 * connection that sent already or has ended. */
int httpasm_quic_set_token(httpasm_quic_connection *c, const uint8_t *token, size_t length);

/* (4b) Opens a stream of ours - bidirectional, or unidirectional when unidirectional is non-zero -
 * and returns its ID (RFC 9000 2.1: a client's 0, 4, 8 ... and 2, 6, 10 ...; a server's 1, 5 ...
 * and 3, 7 ...). The peer learns of it when it is first written to. Returns -1 when the peer's
 * limit is reached (a STREAMS_BLOCKED goes, and the STREAMS event says when more may open; a
 * client before the handshake completes knows no limit - 0 - unless it resumes with 0-RTT, which
 * uses the limits it remembers), when every slot of config.streams is in use, or when the
 * connection is closing or closed. */
int64_t httpasm_quic_stream_open(httpasm_quic_connection *c, int unidirectional);

/* (4b) Queues data[0..length) on stream - ours, or a bidirectional one the peer opened - after
 * what was written before, and a FIN after it when fin is non-zero (nothing may be written after
 * a FIN). The octets are NOT copied: they must stay as they are until an ACKED event's count
 * passes them, the stream's side is reset (httpasm_quic_stream_reset, a STOP_SENDING event) or the
 * connection closes. (M5's client, C4b) Octets that lie in memory right behind the last write's join
 * it: a caller that fills one buffer in many small writes takes one of config.segments, however many
 * they are. length may be 0 with fin. Returns 0, or -1: an unknown or ended stream, the
 * peer's unidirectional stream (receive-only), a FIN or a reset already, every segment in use
 * (config.segments: an ACKED event frees them), more than 2^62 - 1 octets written in all, length 0
 * without fin, or a connection closing or closed. */
int httpasm_quic_stream_write(httpasm_quic_connection *c, uint64_t stream, const uint8_t *data,
                              size_t length, int fin);

/* (M5's client, C4a) How many streams of ours - bidirectional, or unidirectional when unidirectional
 * is non-zero - may be opened now: what is left of the peer's MAX_STREAMS, or the slots left of
 * config.streams (both kinds share them) when those are fewer. 0 when none may, before the peer's
 * limits are known (a client's handshake without 0-RTT), or once the connection is closing. For a
 * pool choosing a connection: asking changes nothing, where an httpasm_quic_stream_open that fails
 * at the peer's limit tells the peer so (STREAMS_BLOCKED). */
uint64_t httpasm_quic_streams_left(const httpasm_quic_connection *c, int unidirectional);

/* (M5's client, C4a) Detaches stream from the caller's buffers: the octets written to it and not
 * acknowledged yet - what the connection may still read, to send them or to send them again - are
 * copied, in order, into copy[0..capacity), and the stream reads them there from now on. Every
 * buffer written to it before is the caller's again when this returns; copy is the stream's
 * instead, on a buffer's terms: until an ACKED event's count passes its octets, the side is reset,
 * or the connection closes. For a caller that lent a buffer and must give it back before the peer
 * acknowledged it all - a client whose answer came first -, where resetting the stream would lose
 * what is still on its way. The writes copied become one, so the segments they took
 * (config.segments) are free for more. Returns the octets not acknowledged (0: nothing to keep,
 * copy is not used), or -1, nothing changed: an unknown stream, one with no sending side or whose
 * side was reset or done, a connection closing or closed, or a copy too small. With copy NULL it
 * changes nothing and returns that count - the room to get. */
int64_t httpasm_quic_stream_detach(httpasm_quic_connection *c, uint64_t stream, uint8_t *copy,
                                   size_t capacity);

/* (4b) Tells the connection the caller is done with `octets` more of stream's data (in the order
 * STREAM events gave it). This is what opens flow control: the stream's window and the
 * connection's move on with what is consumed, not with what arrived (MAX_STREAM_DATA and MAX_DATA
 * go once half a window is consumed). A stream the peer finished leaves its slot only once
 * consumed to its end. Once the stream's receiving part was reset (a STREAM_RESET event: the
 * receive that told it took the reset before the caller saw any of its events) or stopped
 * (httpasm_quic_stream_stop), every octet of it counts consumed already: a call for it changes
 * nothing and answers 0 while the stream is known - and such a stream may be gone by the time the
 * caller looks (its last event told), when the call answers -1. Returns 0, or -1: an unknown or
 * ended stream, our unidirectional one (send-only), octets past what was delivered, or a
 * connection closing or closed. */
int httpasm_quic_stream_consumed(httpasm_quic_connection *c, uint64_t stream, uint64_t octets);

/* (4b) Abandons sending on stream with application error `error` (RESET_STREAM, RFC 9000 3.1,
 * 19.4): what was not sent is never sent, and every buffer written to it is the caller's again
 * when this returns. Returns 0, or -1: an unknown stream, the peer's unidirectional one, a side
 * already reset or whose FIN was acknowledged, an error of 2^62 or more, or a connection closing
 * or closed. */
int httpasm_quic_stream_reset(httpasm_quic_connection *c, uint64_t stream, uint64_t error);

/* (4b) Asks the peer to stop sending on stream (STOP_SENDING with application error `error`, RFC
 * 9000 3.5, 19.5): from now on what comes on it is discarded - its flow control credit given back
 * - and no more events come for it; its end, by FIN or the peer's reset, ends it quietly. Returns
 * 0, or -1: an unknown stream, our unidirectional one, one stopped already or whose data all came
 * or that the peer reset, an error of 2^62 or more, or a connection closing or closed. */
int httpasm_quic_stream_stop(httpasm_quic_connection *c, uint64_t stream, uint64_t error);

/* (4b) Sets stream's urgency (RFC 9000 2.3; RFC 9218's scale, 0 first to 7 last, 3 by default):
 * packets carry the most urgent streams with something to send, round-robin among equals.
 * HTTPASM_QUIC_DATAGRAMS as stream sets the DATAGRAM frames' urgency (RFC 9221 5.1; 3 by default;
 * at equal urgency datagrams go before streams). Returns 0, or -1 for an unknown stream or an
 * urgency over 7. */
int httpasm_quic_stream_priority(httpasm_quic_connection *c, uint64_t stream, uint32_t urgency);

/* (4b) Queues data[0..length) as one DATAGRAM frame (RFC 9221), copied into the connection's queue
 * (config.datagram_room) and sent once - lost with its packet, never sent again. Returns its number
 * (0, 1, 2 ... in this connection's order), or -1: no queue, no max_datagram_frame_size from the
 * peer (a client in 0-RTT uses the one it remembers: RFC 9221 3), a frame - type, length and data -
 * larger than that or than a 1-RTT packet of the active path holds whatever the peer's ID (4c: its
 * PLPMTU less 41 octets - 1,159 at 1,200), no room left in the queue, or a connection closing or
 * closed. Footgun: one queued for a larger path that the connection then left (a migration starts
 * the new path at 1,200 octets) is dropped unsent, as RFC 9221 5 lets a sender. */
int64_t httpasm_quic_datagram_send(httpasm_quic_connection *c, const uint8_t *data, size_t length);

/* (4c) A client validates path - a new local address (another socket) toward the server, or the
 * server's address from another local one - without moving to it (RFC 9000 9.1): PATH_CHALLENGE
 * frames go on it, in 1,200-octet datagrams, sent with an ID of the server's not used before; a
 * PATH_VALIDATED event tells the outcome. A validated path stays ready for httpasm_quic_migrate.
 * now is the caller's clock, as the other calls take it: the validation's challenges and its end
 * (three PTOs of an unknown path at least, RFC 9000 8.2.4) are timed from it. Returns 0 (also when it
 * is validated or being validated already), or -1: a server, a connection not connected with its
 * handshake confirmed (RFC 9000 9-2), the server using zero-length IDs (9.5-7), a new local address
 * after the server's disable_active_migration (9-3#1; until the client moved to the server's
 * preferred address, which frees it: 18.2-4.30.1), no unused ID of the server's (it gives them by
 * NEW_CONNECTION_ID: 9.5-3), every path slot in use, the active path itself, or NULL. */
int httpasm_quic_probe(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now);

/* (4c) A client moves to path (RFC 9000 9.2): every packet goes there from now on - bursts name it -
 * with an ID of the server's not used there before (9.5); the RTT estimate starts again (9.4). A path
 * not validated yet (httpasm_quic_probe's validated one moves at once) is validated now, timed from
 * now; its failure moves back to the path left (MIGRATED with EF_REVERTED). Returns 0 (also when path
 * is the active one), or -1 for what httpasm_quic_probe refuses. */
int httpasm_quic_migrate(httpasm_quic_connection *c, const httpasm_quic_path *path, uint64_t now);

/* (4c) The largest datagram the active path carries now: DPLPMTUD's PLPMTU (RFC 8899 4.4), 1,200
 * octets until a probe raises it - (5e) and again after a black hole -, config.mtu less the IP and
 * UDP headers at most. */
size_t httpasm_quic_max_datagram(const httpasm_quic_connection *c);

/* (M5's client, C4a) The idle timeout in force, in microseconds (RFC 9000 10.1): the smaller of the
 * two sides' non-zero max_idle_timeout - ours alone until the peer's parameters came with the
 * handshake -, or 0 when neither has one. A connection quiet this long ends at both sides without a
 * word (never sooner; httpasm_quic_expire's raise to three probe timeouts may make it later), so a
 * request sent near its end may reach a server that has let the connection go: use a quieter
 * connection no closer to it than a second or so, and httpasm_quic_ping well before it to keep one. */
uint64_t httpasm_quic_idle_timeout(const httpasm_quic_connection *c);

/* (4d) Our key update (RFC 9001 6): from the next packet on, 1-RTT packets go under the next
 * generation of keys, its Key Phase bit flipped; the peer answers in kind, and the connection reads
 * both generations for three PTOs. The connection updates by itself before AES-GCM's 2^23 packets
 * under one key (6.6), and follows the peer's updates; a call is for an application that wants fresh
 * keys sooner. now is the caller's clock. Returns 0, or -1: not connected, the handshake not
 * confirmed (6.1-5#1), and - after an update - no packet of the new generation acknowledged yet
 * (6.1-5#2), within three PTOs of the acknowledgment that confirmed it (6.5-6), or the previous
 * generation still read (one update in flight at a time); the first update needs the confirmation
 * alone. Footgun: the refusals are timing, not failure: try again after a few round trips. */
int httpasm_quic_update_keys(httpasm_quic_connection *c, uint64_t now);

/* (4d) A PING in the next 1-RTT packet (RFC 9000 10.1.1, 10.1.2): ack-eliciting, so the peer's
 * acknowledgment shows it is still there, and both idle timers start again - how an application
 * keeps a quiet connection (send one well within the idle timeout: a PING sent close to its end may
 * arrive after the peer's timer ran out, 10.1.2). Not resent when lost: ask again. Returns 0, or -1
 * when not connected (closing, closed, or the handshake not complete). */
int httpasm_quic_ping(httpasm_quic_connection *c);

/* Wipes the connection's secrets - its keys, TLS's - and what its memory kept of anybody's data (stream data that came out of order,
 * datagrams, the handshake's octets, a token, the close's reason), and leaves it closed. Of its memory only what was written: numbers and
 * pointers stay - when packets went, how far a stream was -, so whoever gives the memory to somebody who must not learn those zeroes it. */
void httpasm_quic_wipe(httpasm_quic_connection *c);

/* ------------------------------------------------------------------------------------------
 * The server (Linux): one worker thread per core, each with its own listening socket
 * (SO_REUSEPORT), io_uring ring (or epoll, where io_uring is refused or not wanted), and
 * connections. Handlers run on the worker that read the request.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_server httpasm_server;       /* opaque */
typedef struct httpasm_exchange httpasm_exchange;   /* one request and its response; opaque */

/* Called on a worker thread for each complete request (head, body, trailers). The handler
 * answers with httpasm_exchange_respond before returning, or calls httpasm_exchange_defer and
 * answers later from any thread. It must not block the worker for long: every connection of
 * that worker waits meanwhile, and so may answers that are given already. For a worker on epoll reads from
 * several connections, calls their handlers one after the other, and only then sends. How many it takes at a
 * time follows from how long handlers took lately: where they take their time, each connection's answers are
 * sent before the next one's handler runs.
 * A handler that returns without either answers 500, which ends an
 * HTTP/1.1 connection, and over HTTP/2 and HTTP/3 its stream alone (over hq-interop, which has no
 * statuses, the stream is reset with 500).
 * A worker's stack is the C library's default - glibc's is 8 MiB unless ulimit -s says less -, and 1.5 MiB
 * where that is less, as with musl, whose own is 128 KiB. */
typedef void (*httpasm_handler)(void *context, httpasm_exchange *exchange);

/* (2027-01-02) The options' event, for a server with a handler: something has happened that httpasm_exchange_watch asked for, and
 * event_context is what it was given. Called on the worker of that exchange as its turn ends. Ask again there, give the next part of
 * an answer, or end an exchange, this one or another; but do not block, for every connection of that worker waits meanwhile. */
typedef void (*httpasm_event_fn)(void *context, void *event_context);

/* (Phase G) Chooses the TLS configuration a new connection's handshake starts under, by its
 * client's address: peer as httpasm_exchange_peer reports it later, valid during the call only.
 * Return a configuration httpasm_tls13_server_config_init filled, or NULL for the options' tls.
 * Called once per accepted connection, IPv4 or IPv6 (2026-12-18: IPv4 clients alone before, an
 * IPv6 one served by the options' tls unasked), on its worker, before any octet of it is read, so it must be quick (that worker's other connections wait)
 * and thread-safe (every worker calls it). The chosen configuration serves the connection as
 * the options' tls would: its memory sizes the connection's (no fit with the options' tls is
 * needed), and its own SNI callback may still switch, under that callback's rules. What it is
 * for: asking only some networks for a client certificate - a configuration with
 * HTTPASM_TLS_CLIENT_AUTH_REQUEST for the VPN's address, none for the LAN (httpasm_proxy_tls_select
 * decides it from a proxy's access rules).
 * Footgun: every configuration returned must outlive the connections that started under it (the
 * engine reads it live); a program that swaps configurations keeps each replaced one until those
 * connections closed - simplest, until the server stopped. */
typedef const httpasm_tls13_server_config *(*httpasm_tls_select_fn)(void *context,
                                                                    const httpasm_address *peer);

/* What a server asks its program about a client's certificate (httpasm_tls_judge_fn), from the question
 * until httpasm_tls_answer; opaque. */
typedef struct httpasm_tls_question httpasm_tls_question;

/* The options' tls_judge: asked once about each client that showed a certificate, before anything else
 * that it says is acted on. The engine has checked by then that the client holds the certificate's key,
 * and with a trust store in the configuration that the store vouches for the chain. What is left is the
 * program's: without a trust store all of it - issuers, dates, revocation -, and with one who may come in.
 * Over TLS 1.2 the question comes inside the handshake, which fails where the client is refused; over TLS
 * 1.3 the client has finished its side by then, and learns of a refusal as it reads. Over QUIC, which is
 * TLS 1.3, the refusal is the connection's end: a CONNECTION_CLOSE with CRYPTO_ERROR, 0x100 and the alert
 * (RFC 9001 4.8).
 *   tls: the connection: its certificates (httpasm_tls13_peer_certificates), the name that it asked for
 *   (httpasm_tls13_server_name), and what else httpasm_exchange_tls tells. config: the configuration that
 *   serves it, which its SNI callback may have chosen. Both may be read until the question is answered.
 * Returns 0: the client may go on. 1 to 255: it is refused, and this is the alert that it gets
 * (HTTPASM_TLS_ALERT_UNKNOWN_CA, _BAD_CERTIFICATE, _CERTIFICATE_EXPIRED, _CERTIFICATE_REVOKED, ...); a
 * larger number refuses it with internal_error. HTTPASM_TLS_LATER: httpasm_tls_answer says it, once, from
 * any thread. Until then nothing is read from the client, and the worker serves the others. (HTTP/3's
 * requests are read, and those that are whole wait.)
 * Called on the connection's worker, by every worker at once: ask a revocation list, a name server or a
 * database on a thread of your own. The client's wait counts against its handshake's time
 * (times.handshake_ms; over QUIC the connection's own idle timeout), whoever takes it: behind that its
 * connection is closed, as it is by a stop of the server, and the answer has to come all the same. (A stop
 * waits for it as for a deferred exchange's.)
 * Nobody is asked about a client that showed no certificate - HTTPASM_TLS_CLIENT_AUTH_REQUIRE refuses it
 * by itself, with _REQUEST its requests come, and httpasm_tls13_peer_certificates answers 0 or -1 -, nor
 * about one that comes back with a session ticket, which shows none: httpasm_tls13_resumed says so, with the
 * hash of the certificate behind it. So a client that was judged gets tickets only by an answer with
 * HTTPASM_TLS_TICKETS; one that is let in by a returned 0 shows its certificate the next time too, and is
 * judged again. Footgun: servers that share ticket keys take each other's word for it. So do the two sides
 * of a server that has TLS over TCP and QUIC, where their configurations share theirs: a client that got a
 * ticket over the one is let in with it over the other.
 * hq-interop has no place for a client that waits for the program's word: its connection closes. */
typedef int (*httpasm_tls_judge_fn)(void *context, httpasm_tls_question *question,
                                    const httpasm_tls13_connection *tls,
                                    const httpasm_tls13_server_config *config);
#define HTTPASM_TLS_LATER           (-1)

/* The options' connection_end: a connection is gone that the program kept a state with
 * (httpasm_tls_answer, httpasm_exchange_connection_state), and nobody names it any more: the state is the
 * program's alone. Once for each, whatever ended the connection, on its worker - or on the thread that
 * destroys the server, for one whose last answer came behind the stop. */
typedef void (*httpasm_connection_end_fn)(void *context, void *state);

/* The options' connection_refused: a client was sent away because every place is taken, its transport's of max_connections, or over
 * QUIC the worker's own (quic_connections). Called on the worker that it came to, once for each, before its connection closes.
 *   context: connection_refused_context. peer: the client's address, for the length of the call. flags: HTTPASM_REFUSED_QUIC, or 0:
 *     it came over TCP.
 * Footguns: nobody else of that worker is served meanwhile, and whoever wants this to be called as often as a worker can has but to
 * connect: leave to another thread what takes time. A line in a log for each is a client's to fill. And over QUIC
 * nobody has proven that address: a first packet names whichever it likes. Who only wants to know how many they are leaves this
 * out and asks httpasm_server_connections_refused now and then. */
typedef void (*httpasm_connection_refused_fn)(void *context, const httpasm_address *peer, uint32_t flags);
#define HTTPASM_REFUSED_QUIC        1

/* What one HTTP/2 connection of a server may take (32 octets; 2027-01-01): what the server tells its clients in its
 * SETTINGS, and holds them to. A zero field takes its default. The heads' limits are HTTP/1.1's (httpasm_h1_limits). */
typedef struct httpasm_h2_limits {
    uint32_t max_streams;       /* requests that a client may have open on a connection at once (SETTINGS_MAX_CONCURRENT_STREAMS);
                                   default 100, 2^31 - 1 at the most. One beyond gets REFUSED_STREAM, and the client may send it
                                   again. Each open request holds 2 KiB at the least, more for a large head, and what came of
                                   its content: the most that one connection can make the server hold grows with this */
    uint32_t stream_window;     /* octets of content that a client may send on one stream before the server has given some back
                                   (SETTINGS_INITIAL_WINDOW_SIZE); default 262144, 2^31 - 1 at the most. It gives back what came
                                   once that is half of it. An upload runs no faster than one window a round trip */
    uint32_t connection_window; /* the same for all streams of a connection together; default 16 MiB, 65535 at the least (every
                                   connection begins with that, and a window can only be raised), 2^31 - 1 at the most */
    uint32_t max_frame;         /* octets in one frame, its header not counted (SETTINGS_MAX_FRAME_SIZE): 16384, the default, to
                                   16777215. Footgun: a frame is read whole before anything is done with it, so a connection's
                                   input grows to what stands here */
    uint32_t table;             /* octets that HPACK keeps of the heads before (RFC 7541 4.1), for each direction: of the client's
                                   (SETTINGS_HEADER_TABLE_SIZE), and of the server's, where that is 4096 at the most and never
                                   more than the client allows. Default 4096, 16 MiB at the most (HTTPASM_HPACK_MAX_LIMIT). Footgun:
                                   a connection that is not idle has a block of two and a quarter times as many octets for the
                                   client's, of which the pages become memory that a client writes to; an idle one has what is in it.
                                   HTTPASM_H2_NO_TABLE: none in either direction. A client has HTTP/2's 4096 until it has seen the
                                   SETTINGS, whatever is said here (RFC 9113 4.3.1) */
    uint32_t flags;             /* HTTPASM_H2_*, or 0. Any other: -EINVAL */
    uint32_t ping_delay_ms;     /* a client that has said nothing for so long, no frame of any kind, is sent a PING: one that is
                                   gone without a word - its machine lost power, its network changed - is found out while a request
                                   of its is under way, where nobody would wait for it otherwise. 0: none is sent */
    uint32_t ping_timeout_ms;   /* then it has so long for a frame, the PING's ACK or any other, or the connection ends (GOAWAY with
                                   INTERNAL_ERROR); default 20000. HTTPASM_NO_LIMIT: it is asked, and nothing comes of it. Only
                                   with a ping_delay_ms, or -EINVAL */
} httpasm_h2_limits;

#define HTTPASM_H2_NO_TABLE     0xFFFFFFFFu /* httpasm_h2_limits.table: HPACK keeps nothing from one head to the next */
#define HTTPASM_H2_PLAIN_FIELDS 1       /* httpasm_h2_limits.flags: an answer's fields are written out each time and none goes into the
                                           table, so that nobody who sees the answers' lengths can tell from them whether two had
                                           the same field (CRIME's kind of guess). Answers are longer for it */
#define HTTPASM_H2_PING_IS_ACTIVITY 2   /* httpasm_h2_limits.flags: a PING begins the time anew that an idle connection has
                                           (times.keep_alive_ms), as on ASP.NET Core's Kestrel. Footgun: a client then keeps an idle
                                           connection for as long as it likes, for 17 octets a time; and so does the ACK to one of
                                           the server's own: with a ping_delay_ms below keep_alive_ms no idle connection whose client
                                           is there ever closes */

/* How long a server's clients are waited for, by what for (32 octets; 2027-01-01). A zero field takes its default, which
 * goes by idle_timeout_ms; HTTPASM_NO_LIMIT waits for as long as it takes. "Timeouts", below, says what comes of each, and how exactly. */
typedef struct httpasm_server_times {
    uint32_t handshake_ms;      /* TLS's handshake, and QUIC's with it, from a connection's beginning on, all of it: default idle_timeout_ms */
    uint32_t keep_alive_ms;     /* the next request's first octet, from a connection's beginning or its last answer on; HTTP/2 and HTTP/3: for
                                   as long as no request is open. Default idle_timeout_ms */
    uint32_t head_ms;           /* the rest of a head, from its first octet on; HTTP/2: of a field block that takes more than one
                                   frame; HTTP/3: the type of a unidirectional stream as well. Default idle_timeout_ms */
    uint32_t body_rate;         /* octets a second that a request's content has to bring, all of it taken together since it began.
                                   Default: min_data_rate, in each window of idle_timeout_ms */
    uint32_t body_grace_ms;     /* with a body_rate: for so long nobody judges a content that has just begun. 0 without one (and
                                   with HTTPASM_NO_LIMIT): a rate without a grace, or a grace without a rate, is -EINVAL */
    uint32_t answer_rate;       /* octets a second at which a client has to take an answer that waits for it. Default: min_data_rate,
                                   in each window of idle_timeout_ms */
    uint32_t answer_grace_ms;   /* with an answer_rate: the least time that it has for the next piece of one, however small that is.
                                   As body_grace_ms, 0 without a rate and not with one */
    uint32_t reserved;          /* 0, or -EINVAL */
} httpasm_server_times;

#define HTTPASM_NO_LIMIT        0xFFFFFFFFu /* httpasm_server_times, httpasm_h2_limits.ping_timeout_ms: for as long as it takes. Footgun: a client
                                           that does nothing then holds its connection for good, and all that the server keeps for it */

/* The server's settings (272 octets: 120 through M4's xdp_ifindex and its padding, phase G's two
 * pointers, four of 2026-12-31 after, the limits' four of 2027-01-01, HTTP/2's own, the clients' times, and how many clients there may be). A zero field takes its default. (M4 step 6a: the IPv4-only bind_address became
 * address4 beside address6 and scope_id - which families listen is HTTPASM_SERVER_IPV4's rule,
 * below; 6b: quic and its two limits; 11b: xdp_ifindex; phase G's tls_select and its context since the merge of
 * 2026-12-12, tls_judge and connection_end with theirs, h2, times, and max_connections with what belongs to it last.) */
typedef struct httpasm_server_options {
    httpasm_handler handler;    /* one of handler and ring_slots, exactly */
    void *context;              /* passed to the handler */
    uint64_t max_body;          /* request bodies past this get 413; default 1 MiB */
    uint32_t workers;           /* worker threads; default: the CPUs this process may run on */
    uint32_t idle_timeout_ms;   /* how long a client is waited for where times says nothing; default
                                   60000 (see Timeouts, below) */
    uint32_t address4;          /* (6a) the IPv4 address to listen on, network byte order (0:
                                   0.0.0.0); whether IPv4 listens: HTTPASM_SERVER_IPV4 */
    uint16_t port;              /* 0: any free port (httpasm_server_port tells which); every
                                   family listens on the same port - and (6b) QUIC's UDP side on
                                   it too, or alone (HTTPASM_SERVER_HTTP3_ONLY). With 0, a start
                                   whose port the kernel chose for one
                                   socket turns out taken for another (the UDP side held by
                                   another program, or IPv6's beside IPv4's) closes everything and
                                   tries another, up to 8 times; a restart tries the last start's
                                   port first. A port given here is never changed: such a start
                                   fails with -EADDRINUSE. (M4 step 9d) "Held" includes another
                                   server's SO_REUSEPORT sockets, of this process or one of the
                                   same user: a server still in its stop's grace keeps its UDP
                                   side until the stop ends, and a server started on that port
                                   meanwhile fails rather than share it (the kernel would hand a
                                   share of its new clients to the stopping one). Footgun: that
                                   look is at the UDP side, which only a server with QUIC has.
                                   Two servers of one user over TCP alone both start on a port,
                                   and the kernel spreads its new connections over the two: a
                                   program started twice by mistake hears of nothing */
    uint16_t flags;             /* HTTPASM_SERVER_* */
    httpasm_h1_limits limits;   /* the heads' limits; and by their flags, for every version, whether a target may hold
                                   what no URI may (HTTPASM_H1_RAW_TARGETS). Any other flag there: -EINVAL */
    uint32_t min_data_rate;     /* octets a second a transfer must keep in each window of
                                   idle_timeout_ms, where times has no rate for it; default 240
                                   (ASP.NET Core Kestrel's; see Timeouts, below) */
    uint32_t scope_id;          /* (6a) address6's interface index, which a link-local address
                                   (fe80::/10) needs; 0 otherwise */
    /* HTTPS (M2 step 5): every connection speaks TLS 1.3 under this configuration, initialized
     * by httpasm_tls13_server_config_init (its memory set), outliving the server and left as
     * init made it while the server runs; NULL: cleartext, as before (HTTP/1.1, and HTTP/2 with
     * prior knowledge). Its alpn decides the protocol: "h2" chosen - HTTP/2, the connection
     * opening with HTTP/2's preface (RFC 9113 3.4: anything else closes it); "http/1.1" chosen,
     * or no ALPN - HTTP/1.1 (no HTTP/2 over TLS without ALPN: RFC 9113 3.3). Offer
     * "\x02h2\x08http/1.1" to serve both. A configuration whose alpn has other protocols and not
     * "http/1.1" serves no HTTP/1.1 (since 2026-12-31): the connection of a client without ALPN
     * closes behind its handshake, and one that offers "http/1.1" alone gets
     * no_application_protocol. A connection borrows the configuration's memory from its
     * worker for the handshake, and buffers for its records while there are any: idle, it holds
     * about 5 KiB (with a client's certificate, or over TLS 1.2, the configuration's memory
     * besides, until it closes). The configuration's callbacks (random, time, SNI,
     * tickets, key log) run on every worker thread at once: they must be thread-safe
     * (httpasm_tls_random and httpasm_tls_time are). 0-RTT is the configuration's choice
     * (max_early_data); the requests that came in it carry HTTPASM_REQUEST_EARLY_DATA.
     * A handshake has a time of its own (times.handshake_ms). A TLS failure closes the connection after its alert. */
    const httpasm_tls13_server_config *tls;
    /* Ring delivery, instead of a handler (the ASP.NET Core server's SinglethreadDecoupled,
     * measured in its P0: docs/DESIGN.md section 7): a power of two from 16 to 65536. Every
     * request is deferred by its worker and, at the end of the worker's turn (at once when 64 have
     * gathered), published into the worker's ring of this many slots, for one thread per worker
     * to take with httpasm_ring_take; the worker never calls the caller, so nothing the caller
     * does (a GC, a blocked thread) holds up accepting, handshakes, parsing or refusals. A request
     * that finds its worker's ring full is refused at once (httpasm_exchange_refuse: HTTP/1.1 with
     * refusal_status and refusal_retry_after, HTTP/2 with REFUSED_STREAM), never reaching the
     * caller.
     * One connection's requests may be with the caller at the same time, over HTTP/1.1 as over HTTP/2: of
     * those that a client sent without waiting for the answers, up to 32 that follow one another, came whole,
     * have a safe method (GET, HEAD, OPTIONS, TRACE) and no content are published together, as RFC 9112
     * 9.3.2 allows. Answer them in any order: the answers leave in the requests' order, and one that comes
     * early is kept until its turn. Any other request waits for the answers to those before it. Where the
     * server finds no memory for an answer the connection ends in its place, and what the caller answers to
     * the requests behind it goes nowhere. */
    uint32_t ring_slots;
    uint16_t refusal_status;    /* a full ring's HTTP/1.1 answer: 0 = 503 (RFC 9110 15.6.4), or
                                   400-599 (429: RFC 6585 4) */
    uint16_t refusal_retry_after; /* its Retry-After field, in seconds; 0: none */
    uint8_t address6[16];       /* (6a) the IPv6 address to listen on, network byte order (all
                                   zero: ::); whether IPv6 listens: HTTPASM_SERVER_IPV6 */
    /* (M4 step 6b) QUIC on UDP beside TCP: the same port and families, a UDP socket per worker and
     * family (HTTP over QUIC, below). A server configuration (HTTPASM_QUIC_CF_SERVER) whose TLS
     * configuration has HTTPASM_TLS_QUIC and the protocols the server speaks over QUIC in its ALPN
     * ("hq-interop", and (M4 step 7c) "h3": HTTP/3 - for which params must let the client open its
     * three unidirectional streams with 1,024 octets each, initial_max_streams_uni 3 or more and
     * initial_max_stream_data_uni 1,024 or more, both present: RFC 9114 6.2; create refuses less,
     * -EINVAL - and whose 0-RTT the server then binds to its HTTP/3 settings: each worker's copy
     * carries them as its context, so a ticket issued under other settings - another max_head,
     * across a restart under the same ticket keys - resumes without its early data, RFC 9114
     * 7.2.4.2), its context left 0 (the server's to set: create refuses one), its random source,
     * reset key and - for Retry -
     * token key set, and cid_length 0 or 8 (the steering program reads 8-octet IDs); kept by pointer
     * and left as it is while the server runs, its steer, steer_shift and worker left 0: each start
     * copies it per worker and steers each copy's IDs to that worker. params.max_idle_timeout may stay 0,
     * none: a client that vanished is found by its times (Timeouts, below), in the middle of its handshake
     * too. Footgun: with one, QUIC ends a connection over which nothing goes for so long, and the request
     * with it that the program is still working on. NULL: TCP alone - and then
     * QUIC's options (HTTPASM_SERVER_QUIC_RETRY, quic_connections, quic_retry_above) must be 0:
     * create refuses them (-EINVAL), as it refuses a flag it does not know. */
    const httpasm_quic_config *quic;
    uint32_t quic_connections;  /* (6b) QUIC connections a worker holds at once at most (0: 1024):
                                   each takes about 9 KiB and two thirds of quic->memory, of which
                                   an idle one has written a quarter. The other third is the
                                   worker's, lent to a connection for its handshake (for as long as
                                   it lives where its client gave a certificate). A client past it is
                                   refused (CONNECTION_REFUSED), and what else comes of its hello
                                   within half a second with it, room or not */
    uint32_t quic_retry_above;  /* (6b) handshakes in progress on a worker past which a new
                                   connection whose first Initial carries no token that holds is
                                   asked to prove its address with a Retry first (RFC 9000 8.1.2: a flood
                                   of spoofed Initials then costs the server no state). 0, nothing
                                   said: where quic has a token_key, once they hold half of the
                                   places that established connections leave of quic_connections -
                                   invented addresses never get the last places so, and on an
                                   ordinary day no client pays the round trip -, and never where it
                                   has none. HTTPASM_QUIC_RETRY_NEVER: never. Any other number needs
                                   quic->token_key. HTTPASM_SERVER_QUIC_RETRY asks every client,
                                   whatever stands here; and where the server has max_connections, 0 and
                                   every number ask as well once as many handshakes are in progress, all
                                   workers' together, as places are left of those */
    /* (M4 step 11b) AF_XDP: the interface index whose NIC's own rings carry QUIC's datagrams, past the kernel's
     * IP and UDP layers (0: none - the kernel's UDP sockets alone). Needs quic set; the server's own addresses -
     * every family it listens on with its address (address4, address6) set, never 0.0.0.0 or ::, which create
     * refuses (-EINVAL): the datapath takes the frames to those addresses alone, as sockets bound to them are
     * given them, and leaves the rest - a forwarding host's datagrams for others - to the kernel; root
     * (CAP_NET_ADMIN, CAP_BPF and CAP_NET_RAW), an Ethernet interface, and a driver with native XDP and AF_XDP
     * zero-copy - mlx5, ice,
     * i40e and their like: a start on any other fails with -EOPNOTSUPP (copy mode measured 5.5 times the kernel
     * UDP's CPU an octet on sends) unless HTTPASM_SERVER_XDP_COPY allows it (tests). Each start attaches an XDP
     * program to the interface - its frames for the server's UDP port, IPv4 without options and not a fragment,
     * IPv6 with UDP next, go to the AF_XDP socket of the queue they came on, and everything else to the kernel as
     * before - and gives each worker a socket on the queue of its index, up to the NIC's queues. A connection is
     * the worker's whose queue its first Initial came on (the NIC's hash keeps a flow on one queue, so its
     * datagrams need no hand-over between workers): a worker past the NIC's queues takes none of the
     * interface's, and a NIC's queues past the workers' stay the kernel's - give the NIC as many queues as the
     * server has workers (ethtool -L DEV combined N). The UDP sockets stay too: the program leaves them what it
     * does not take, and a peer whose MAC the server has not seen yet is answered on them. Each socket's UMEM, 4
     * MiB, is locked memory (RLIMIT_MEMLOCK, unless CAP_IPC_LOCK). The stop detaches the program first.
     * httpasm_server_xdp_stats counts what went each way. A start checks the interface first (-ENODEV, and
     * -EOPNOTSUPP for one that is not Ethernet: no privilege needed), then AF_XDP itself (-EAFNOSUPPORT: a kernel
     * built without it; -EPERM: no privilege); Linux 5.9 or later (the program is attached through a BPF link).
     * Footguns: replies go to the MAC the peer's frames came from (the peer's, or its router's) - with asymmetric
     * routing (another gateway for the way back) leave this 0; a frame forged on the link teaches the server a MAC
     * as ARP does; the interface's other XDP program, if any, must be detached first (the attach fails with
     * -EBUSY). A queue another AF_XDP socket holds is waited for, up to a second: the kernel lets go of a closed
     * socket's queue a moment after its close (a stop then a start meet it), and a server started while another
     * still holds the interface takes it over when that one stops within the second; held past it, the start
     * fails with -EBUSY. */
    uint32_t xdp_ifindex;
    /* (Phase G) A connection's configuration by its client's address (httpasm_tls_select_fn),
     * asked as each connection is accepted; NULL: tls serves every connection. Only with tls:
     * create refuses it on a cleartext server (-EINVAL). After M4's fields since the merge of
     * 2026-12-12 (the 4 octets of padding after xdp_ifindex keep it 8-aligned). */
    httpasm_tls_select_fn tls_select;
    void *tls_select_context;   /* its first argument */
    /* (2026-12-31) Who judges the certificates that clients show (httpasm_tls_judge_fn). NULL: nobody is
     * asked, and a handler that cares looks at httpasm_tls13_peer_certificates itself, with each request.
     * Only with tls or quic: create refuses it on a cleartext server (-EINVAL). */
    httpasm_tls_judge_fn tls_judge;
    void *tls_judge_context;    /* its first argument */
    /* (2026-12-31) Gives back what the program kept with a connection (httpasm_connection_end_fn). NULL:
     * nobody hears that a connection is gone. */
    httpasm_connection_end_fn connection_end;
    void *connection_end_context; /* its first argument */
    /* (2027-01-01) HTTP/2's own limits, for its connections over TLS and in the clear. */
    httpasm_h2_limits h2;
    /* (2027-01-01) How long clients are waited for, by what for. */
    httpasm_server_times times;
    /* (2027-01-01) How many clients there are at once. */
    uint32_t max_connections;   /* so many connections over TCP, all workers' together, and as many over QUIC, which are counted by themselves.
                                   One more is closed as soon as it is accepted, and over QUIC its handshake is refused
                                   (CONNECTION_REFUSED); connection_refused hears of it. A connection counts from its first packet on, and
                                   until it closes, or until the last request is answered that the program still has of it then. Over TCP it
                                   counts no more once its last answer is out, where that ends it (Connection: close), for its client may be
                                   back at once; the server then waits up to two seconds for the client's end, for as many connections at a
                                   time as there are places, 64 at the least: so many descriptors more there may be. 0: no
                                   such limit, and the process' descriptors are one for TCP, quic_connections one for QUIC. Footgun: who
                                   connects and says nothing has a place for as long as times gives it */
    uint32_t backlog;           /* connections over TCP that may wait in the kernel until a worker accepts them, for each worker and each
                                   family (listen(2)); the kernel allows net.core.somaxconn at the most. Default 4096. -EINVAL where nothing
                                   listens over TCP */
    httpasm_connection_refused_fn connection_refused; /* hears of the clients that are sent away for want of a place; NULL: nobody does */
    void *connection_refused_context; /* its first argument */
    /* (2027-01-02) Hears of what httpasm_exchange_watch asked for, where a handler gets the requests: its first argument is context, as
     * the handler's. NULL: nobody can ask (HTTPASM_EVENT_FAILED). A ring brings the events itself: create refuses one beside it (-EINVAL). */
    httpasm_event_fn event;
} httpasm_server_options;

/* Says what the program thinks of a client's certificate, where its tls_judge returned HTTPASM_TLS_LATER:
 * from any thread, once - inside the callback too, by which it can say more than yes or no at once.
 *   alert: 0: the client may go on; 1 to 255: it is refused with this alert (httpasm_tls_judge_fn).
 *   flags: 0, or of these: HTTPASM_TLS_FORGET: the program needs the certificates no more. Over TLS 1.3 the
 *     connection gives its handshake's memory back then, 68 KiB with the usual limits (over QUIC some 260), while
 *     without the flag it holds that for its certificates as long as it lives;
 *     httpasm_tls13_peer_certificates answers -1 afterwards.
 *     HTTPASM_TLS_TICKETS: the client gets session tickets, as the configuration has them. It comes back
 *     sooner with one, and unasked: until the ticket ends (ticket_lifetime) it is let in, whatever became
 *     of its certificate meanwhile.
 *   state: what the program keeps with the connection from here on, or NULL: each of its requests finds it
 *     (httpasm_exchange_connection_state), and connection_end gives it back as the connection goes, also
 *     where the client was refused, or had gone before the answer came.
 * Returns 0; or -EINVAL for an alert above 255 or a flag that this library does not know, and the question
 * is open still. It never lacks memory: the answer's came with the question.
 * Footgun: every question has to be answered before httpasm_server_destroy, as every deferred exchange
 * has: an answer after it uses freed memory, and one that never comes leaks its connection's. */
int httpasm_tls_answer(httpasm_tls_question *question, uint32_t alert, uint32_t flags, void *state);
#define HTTPASM_TLS_FORGET          1
#define HTTPASM_TLS_TICKETS         2

/* (2027-01-02) What httpasm_ring_take gives. */
typedef struct httpasm_ring_entry {
    httpasm_exchange *exchange; /* a request, deferred: answer it from any thread; or NULL: an event that httpasm_exchange_watch asked for, */
    void *context;              /* and this is what that was given. (With a request NULL) */
} httpasm_ring_entry;

/* (ring_slots) Takes up to max entries from worker's ring into out, requests and events (httpasm_ring_entry),
 * waiting while the ring is empty: up to timeout_ms milliseconds (0: not at all; -1: until one comes).
 * One thread per ring may take (the ring has one consumer).
 * Returns how many were taken (0: the time ran out), -ECANCELED once the server stopped and the
 * ring is empty (its taker can end), or -EINVAL (no ring delivery, a worker past the count, no
 * out, max 0). Footgun: the wait is in the kernel - a .NET caller makes it a normal P/Invoke
 * (never SuppressGCTransition), so a GC does not wait for it. */
int httpasm_ring_take(httpasm_server *server, uint32_t worker, httpasm_ring_entry *out, uint32_t max,
                      int32_t timeout_ms);

/* How many workers the server has (each with its ring under ring delivery). */
uint32_t httpasm_server_workers(const httpasm_server *server);

/* (2027-01-01) How many clients the server has sent away since create because every place was taken, its transport's of the options'
 * max_connections, or over QUIC the worker's own (quic_connections): TCP's and QUIC's together, each client once. Any thread may ask,
 * until the server is destroyed. For a program's metrics, or a line in its log now and then: it costs the workers no call, where
 * the options' connection_refused is one for each. */
uint64_t httpasm_server_connections_refused(const httpasm_server *server);

/* Timeouts. A server waits for a client for one thing at a time, and each has its time (the options' times, or idle_timeout_ms):
 * - TLS's handshake, all of it, whoever has the word in it. Then the connection closes.
 * - The next request (keep_alive_ms). Then an HTTP/1.1 connection closes without a word, and an HTTP/2 one with a GOAWAY; an HTTP/3 one behind
 *   a GOAWAY, once its client has acknowledged that, or two seconds later. What is no request
 *   is no activity: not an empty line, and not a PING (but for HTTPASM_H2_PING_IS_ACTIVITY). While the last answer is still on its way
 *   to the client's kernel, and that one takes it, the client is no idle one, though this side has nothing more to do for it.
 * - A head, all of it, however it trickles in (slowloris). Then it is answered 408 (RFC 9110 15.5.9), and the connection closes; an
 *   HTTP/2 one with a GOAWAY, INTERNAL_ERROR, for nothing else may come on it before its field block ends.
 * - A content has to keep a pace (a slow POST, RUDY), or it is answered 408 as well, and the connection closes. With times.body_rate that is the mean
 *   since it began, judged from body_grace_ms on.
 * - An answer that waits for its client, because the socket is full, has to be taken at a pace (a slow
 *   read holds the answer's memory), or the connection is reset. With times.answer_rate what the client took has the time that so much takes at it; and for the
 *   next piece, 64 KiB at the most, the client has as long as that takes, and answer_grace_ms at the least. So nobody is cut who takes an answer as fast
 *   as that, and who stops in the middle of a large one is, soon: at 240 octets a second after four and a half minutes and the time that it had earned.
 *   What the client took is what its kernel acknowledged: ours takes megabytes at once, and then none for a while.
 * Without a rate of its own a transfer has windows of idle_timeout_ms, judged as each ends: who moved min_data_rate octets a second over it gets
 * another. By a rate or without one, a large transfer takes as long as it needs, at any pace that a real client keeps.
 * An HTTP/2 stream is judged on its own, so a busy connection hides no stuck stream: one whose content is too slow is answered 408 and
 * reset, and one whose client does not open its window at the pace of an answer is reset with CANCEL. Those that the window of the whole connection holds
 * back wait for it together: content that the client lets through for any of them counts for all, and where it is too little all of them are
 * reset. ping_delay_ms finds a client that is gone while its request is under way.
 * An HTTP/3 request is judged on its own from its head on: where that gets no further, or a content is too slow, it is answered 408 and the rest is
 * not read; an answer that its client does not take is reset with H3_REQUEST_CANCELLED. What the client takes it acknowledges, to the server itself:
 * whatever it takes of any answer counts for each that was given before, and an answer that waits at its own stream's limit is judged by its own octets
 * as well. A unidirectional stream that has not said its type in the time of a head is not read any more. Of hq-interop's the handshake and the next
 * request are waited for so, and nothing else.
 * A deferred exchange (httpasm_exchange_defer) holds its connection open: the handler decides, and no clock runs.
 * No client is cut before its time is over, and hardly later: up to 128 ms, and up to 192 where an answer over TCP has a rate, for which the time
 * counts from the first look at it on. What a worker is held up for, by a handler that takes long or by a machine that stands still, is none
 * of its clients' time, for nobody reads what they send meanwhile: a turn of the worker's counts for 64 ms of it at the most.
 * (Until 2027-01-01 HTTP/3 had none of these rules: a client that sent a PING now and then held its connection, its streams and what they keep for as
 * long as it liked.)
 * Footgun: a program that reads slowly is seen to read only when its kernel says that there is
 * room again, and that may take nearly all of its receive buffer: on Linux, over loopback, 127,000
 * octets of the 128 KiB that it has at first, for a packet's memory is free once its last octet was
 * read, and packets have up to 64 KiB there. One that needs longer for so much than a window, or than the next piece's time, is cut,
 * however steady it is. The default window of a minute leaves it time; one of a second or two may not. */

/* The workers wait and do their I/O through epoll, unless HTTPASM_SERVER_URING asks each worker
 * for its own io_uring (Linux 5.13 or later) instead; a worker whose ring the kernel refuses
 * runs on epoll all the same (seccomp profiles such as Docker's default refuse every ring).
 * epoll is the default because it measured as cheap or cheaper (Linux 5.15, benchmarks/README.md):
 * 4.99 us of server CPU per HTTP/1.1 keep-alive request against 5.10-5.46 on io_uring, the same
 * pipelined and over HTTP/2.
 * Footgun: Linux 6.14 to 7.2 charge each worker's ring to the user's RLIMIT_MEMLOCK (84 KiB, up
 * to 144 KiB while the kernel rounds its allocation up), unless the kernel carries upstream
 * commit b59cabf9b4ac (2026-10-06), which reverts that 6.14 regression and is backported to
 * stable kernels. The limit is shared by all of the user's processes (8 MiB by default on
 * Ubuntu 24.04: at least 57 rings); a worker past it silently runs on epoll. On such kernels,
 * raise the limit (ulimit -l, systemd's LimitMEMLOCK=) for large or many servers, and check
 * httpasm_server_io.
 * Footgun: some tens of milliseconds after such a server stopped, a call that the thread which started it
 * waits in may end with EINTR, once for each worker, though no signal came and no handler is set:
 * the kernel has work to do in every thread that used a ring once the ring is gone. On Linux 6.12
 * epoll_wait ends so, and recv on a socket with SO_RCVTIMEO; poll, select, nanosleep and a recv
 * without a time limit go on. Make the call again, as after a signal: this library's own calls do. */
#define HTTPASM_SERVER_URING        0x0001

/* (M4 step 6a) The address families the server listens on, every one on the same port, each with
 * its own socket per worker (an IPv6 one is IPV6_V6ONLY: IPv4 never reaches it as a mapped address).
 * HTTPASM_SERVER_IPV4 listens on address4, HTTPASM_SERVER_IPV6 on address6. With neither flag, each
 * family whose address is set (not all zero) listens; with neither address set either, both listen
 * on their unspecified addresses (0.0.0.0 and ::), IPv6 left out where the kernel has none (its
 * socket refused with EAFNOSUPPORT: httpasm_server_listening tells). A family that cannot listen
 * otherwise fails the start (EADDRNOTAVAIL for an address no interface holds, EAFNOSUPPORT ...).
 * Footgun: naming one family's address (an IPv4 loopback, say) listens on that family alone - so
 * that a server told 127.0.0.1 never listens on every IPv6 interface; name both addresses, or set
 * both flags, to serve both families on specific addresses. Unknown flags make create fail
 * (-EINVAL). */
#define HTTPASM_SERVER_IPV4         0x0002
#define HTTPASM_SERVER_IPV6         0x0004

/* (M4 step 6b) HTTP over QUIC (options.quic): each worker has a UDP socket per family the server
 * listens on, beside its TCP listener, on the same port, in the port's SO_REUSEPORT group with the
 * steering program attached (httpasm_quic_steer_program: each start draws a new secret multiplier,
 * and every connection ID a worker issues names it, so a client's datagrams reach the worker that
 * owns its connection after a migration or a NAT rebinding too; a datagram that still reaches
 * another worker - its 4-tuple coalesced with another connection's, say - is handed over to its
 * owner). Datagrams are read a batch at a time (recvmmsg, each message a GRO batch of one flow's
 * datagrams), with their ECN marks and the local address they came to (the reply's source), from
 * a receive buffer of 4 MiB ((M5's client, C4g) SO_RCVBUF, asked for by each QUIC socket of the
 * library's, a client's too, unless net.core.rmem_default gives it more: what comes while the worker is
 * busy or off its CPU waits there, and what finds no room is lost, which its sender takes for
 * congestion. The kernel lets a socket have net.core.rmem_max at most - 208 KiB on many systems as
 * installed: raise it where HTTP/3 carries uploads), and each connection's bursts are sent as one
 * datagram train each (UDP_SEGMENT; one datagram at a time where the route or the kernel cannot
 * cut a train: a device without checksum offload, a gVisor sandbox), several connections'
 * in one sendmmsg; the IP layer's own path-MTU discovery is off (IP_PMTUDISC_PROBE): the
 * transport's DPLPMTUD sizes datagrams. A client's first datagram starts a connection (a Version
 * Negotiation answers a version the configuration does not accept; a Retry comes first under
 * HTTPASM_SERVER_QUIC_RETRY or once quic_retry_above says so), a short header for no connection a stateless
 * reset (both rate-limited), each connection's timers in the worker's microsecond timer heap.
 * The application is chosen by ALPN. "hq-interop" (HTTP/0.9 over QUIC, the QUIC interop runner's):
 * each request a client's bidirectional stream carrying "GET /path\r\n", which reaches the handler
 * as a request of version 9 (HTTP/0.9: method GET, the path, no fields, no body; (M4 step 12c)
 * HTTPASM_REQUEST_EARLY_DATA when its line came in 0-RTT, as HTTP/3's) - deferred and
 * ring delivery included - and whose answer's body goes back on the stream with its FIN (HTTP/0.9
 * has no status or fields: a status other than 2xx resets the stream with the status as its error).
 * (M4 step 7c) "h3" (HTTP/3, RFC 9114, its fields in QPACK, RFC 9204): the server opens its control
 * stream (SETTINGS: a QPACK table of 4,096 octets, no blocked stream, max_head as the field
 * section's limit) and its QPACK decoder stream first; each request is a client's bidirectional
 * stream - HEADERS, DATA, trailers - read whole before the handler runs, as HTTP/2's are (HTTP/2's
 * field rules, version 30, deferred and ring delivery included; requests that came in 0-RTT carry
 * HTTPASM_REQUEST_EARLY_DATA), its answer HEADERS (the static table alone) and DATA with the FIN;
 * httpasm_exchange_refuse resets the stream with H3_REQUEST_REJECTED. (M4 step 8b) Server push:
 * httpasm_exchange_push, PUSH_PROMISE on the request stream and the answer on a push stream.
 * A stop closes every QUIC connection (CONNECTION_CLOSE, NO_ERROR) once its exchanges are answered
 * or the grace ends - an HTTP/3 one after its GOAWAY (naming the first request it did not take)
 * is acknowledged, with H3_NO_ERROR. The UDP sockets stay open until their workers exit, and are then taken out of
 * the port's SO_REUSEPORT group before their close (bound to an interface index no interface has:
 * Linux 5.7+ allows it unprivileged), so a fork's copy - a child that has not exec'd yet - takes no
 * share of the port's datagrams and moves no worker of a restart off its index; on an older kernel
 * such a copy keeps its place until it closes. Footgun: one server per port - another process's
 * SO_REUSEPORT UDP socket on the port, under the same user, joins the group and receives a share
 * of the datagrams the steering program sends by index. It need not name the port: a UDP socket that
 * has the option set and asks for any port (a bind to 0) may be given this one, for Linux does not
 * pass over ports that are held so. One that sets the option once it is bound gets a port of its own. */
#define HTTPASM_SERVER_QUIC_RETRY   0x0008  /* every new QUIC connection proves its address with a
                                              * Retry first (RFC 9000 8.1.2): a round trip more for
                                              * every client but one that brings a token of an earlier
                                              * connection's (8.1.3); needs quic->token_key */
/* options.quic_retry_above's word for never (2026-12-30; until then 0 said it). For a server whose clients are known - behind a
 * proxy, say - and that would rather spare them the round trip in a rush. Footgun: anybody who can send it 1,200 octets from an
 * invented address takes one of a worker's places then, and keeps it for as long as a handshake may take (times.handshake_ms);
 * quic_connections of them keep every other client out. Needs no token key. */
#define HTTPASM_QUIC_RETRY_NEVER    0xFFFFFFFFu

/* (M4 step 7d) How clients learn of HTTP/3 (RFC 9114 3.1.1, RFC 7838): a server that serves it - quic
 * set, "h3" among quic->tls_server's ALPN names - and speaks TLS on TCP (tls set) advertises it on the
 * first final answer of each of its HTTPS connections, HTTP/1.1's and HTTP/2's: the field Alt-Svc:
 * h3=":<port>"; ma=86400 - the server's port (its UDP side shares it: RFC 9114 3.1-5's explicit port),
 * cached by the client a day (RFC 7838's default, written out). A client that takes it opens HTTP/3 for
 * the origin's next requests; it caches the advertisement for the origin, so the connection's later
 * answers go without it (each carrying it cost an HTTP/2 answer 4-8% more server CPU: docs/DESIGN.md,
 * 7d). Footgun: a connection that coalesces several origins advertises on its first answer, so the other
 * origins learn of HTTP/3 on connections of their own. Cleartext answers carry none (an http origin's:
 * RFC 9114 3.1.2), nor do HTTP/3's own. An answer whose fields carry an Alt-Svc of the handler's goes
 * with that one alone (its "clear" or its alternatives: one list holding both would be invalid, RFC 7838
 * 3) - on the connection's first answer, in the advertisement's place. Over HTTP/2 the field goes as a
 * header field, not RFC 7838 4's ALTSVC frame (3's SHOULD): every client of RFC 7838 reads the field,
 * and curl reads nothing else - its HTTP/2 code takes no ALTSVC frame (curl 8.5's alt-svc cache, in
 * tests/interop/run.sh's curl cases, holds the advertisement after either version's answer).
 * HTTPASM_SERVER_NO_ALT_SVC: no advertisement - a caller that advertises otherwise (another port,
 * behind a balancer) or wants no client to move. For one name of several: its TLS configuration's
 * HTTPASM_TLS_NO_ALT_SVC. */
#define HTTPASM_SERVER_NO_ALT_SVC   0x0010

/* (M4 step 11b) AF_XDP in copy mode where the NIC refuses zero-copy: for tests only (options.xdp_ifindex says
 * why - copy mode costs more than the kernel's own UDP). Without xdp_ifindex, create refuses it (-EINVAL). */
#define HTTPASM_SERVER_XDP_COPY     0x0020

/* (M5's client, phase C0) A server that opens no listener: its workers run their loops for the requests
 * httpasm_upstream_post hands them from any thread, sent over each worker's pooled upstream connections - an
 * asynchronous client engine. Create refuses it (-EINVAL) beside a handler, ring_slots, tls or quic: it serves
 * nothing, so nothing to serve with may be given. The address and port are not read; httpasm_server_port answers 0
 * and httpasm_server_listening no family. (C3e, C4g) How its workers are scheduled follows what they do (sched(7)). While
 * many requests come, 64 in 10 ms, a worker runs under SCHED_BATCH: woken, it does not preempt the thread that posts, which
 * goes on posting, and finds requests and answers in batches - one turn and one write each - where every post had cost
 * a turn, a write and two context switches of its own. But it then waits for whichever thread has its CPU, so it times a wait
 * every 10 ms, and once one was half a millisecond too long it is back under SCHED_OTHER, for a second at first and twice as
 * long each time after. A worker inherits the policy of the thread that calls httpasm_server_start, and keeps one other than
 * SCHED_OTHER whatever it does. */
#define HTTPASM_SERVER_NO_LISTEN    0x0040

/* One version alone in the clear. By itself a server without TLS speaks both, for a connection's first octets tell which
 * one its client speaks: HTTP/2's preface (RFC 9113 3.3, prior knowledge), or anything else. With one of these flags the
 * other's clients are told what they need, and their connections close:
 * - HTTPASM_SERVER_HTTP1_ONLY: the preface gets a GOAWAY frame with HTTP_1_1_REQUIRED (RFC 9113 7), which an HTTP/2 client
 *   reads as what to do instead.
 * - HTTPASM_SERVER_HTTP2_ONLY: an HTTP/1.x request gets a 400 in HTTP/1.1 whose text says that the server speaks HTTP/2
 *   alone, once its first line is whole. What is neither gets a GOAWAY frame with PROTOCOL_ERROR (RFC 9113 3.4: an invalid
 *   preface).
 * All these answers are Kestrel's, whose endpoints without HTTPS speak one version each.
 * Over TLS these are not needed, and create refuses them beside tls (-EINVAL), as it refuses the two together: there the
 * configuration's protocols say what is spoken ("tls" below). */
#define HTTPASM_SERVER_HTTP1_ONLY   0x0080
#define HTTPASM_SERVER_HTTP2_ONLY   0x0100

/* (2026-12-31) HTTP/3 alone: the server opens QUIC's UDP sockets and no TCP listener. For a program whose TCP side is
 * another server's on the same port, or that is to have none. Create refuses it (-EINVAL) without quic, and beside
 * tls, the two flags above and HTTPASM_SERVER_NO_ALT_SVC, which are TCP's and would count for nothing. With port 0
 * the kernel chooses among the UDP ports, whatever TCP has there. Footgun: browsers learn of HTTP/3 from an answer
 * over TCP (Alt-Svc) or from DNS. A server like this is met by who was told to speak HTTP/3. */
#define HTTPASM_SERVER_HTTP3_ONLY   0x0200

/* (2027-01-01) Nagle's algorithm (RFC 9293 3.7.4) on the connections over TCP, which a server turns off by itself (TCP_NODELAY): an
 * answer's last octets, where they fill no segment, wait for the client's acknowledgment of what went before them. Fewer packets, for who
 * has many small answers and a line on which each packet costs. Footgun: a client may keep that acknowledgment back for 40 ms and more, and
 * an answer then takes so much longer. Create refuses it where nothing listens over TCP (-EINVAL). */
#define HTTPASM_SERVER_NAGLE        0x0400
#define HTTPASM_SERVER_IO_NONE      0   /* httpasm_server_io: not running */
#define HTTPASM_SERVER_IO_EPOLL     1   /* every worker on epoll */
#define HTTPASM_SERVER_IO_URING     2   /* every worker on its own io_uring */
#define HTTPASM_SERVER_IO_MIXED     3   /* some workers on io_uring, the others on epoll */

/* A server with these options, not started. NULL on failure, with *error = -EINVAL (not exactly one
 * of handler and ring_slots, ring_slots not a power of two from 16 to 65536, a refusal_status that is
 * neither 0 nor 400-599, a TLS configuration init has not filled, (phase G) a tls_select without tls, a
 * tls_judge without tls or beside a QUIC configuration that asks for certificates,
 * (6a) a flag this library does not know, HTTPASM_SERVER_HTTP1_ONLY or _HTTP2_ONLY beside tls or both together, a backlog or HTTPASM_SERVER_NAGLE where nothing listens over TCP,
 * or (6b) a QUIC configuration options.quic says create
 * refuses - (7c) one offering "h3" with too few unidirectional streams or too little credit for them
 * among it), -ENOMEM, or -EMFILE/-ENFILE (no descriptor left for a worker's eventfd); error may be
 * NULL. */
httpasm_server *httpasm_server_create(const httpasm_server_options *options, int *error);

/* Opens every worker's socket and starts its thread. 0, or -errno (EADDRINUSE, ... - with QUIC
 * also when a live socket of anyone's holds the port's UDP side, another server's still stopping
 * included: httpasm_server_options.port): on failure nothing is left running. -EINVAL when
 * already running. */
int httpasm_server_start(httpasm_server *server);

/* The port the server listens on (the kernel's choice for port 0, once started). */
uint16_t httpasm_server_port(const httpasm_server *server);

/* What the running server's workers use: HTTPASM_SERVER_IO_URING (all of them), _EPOLL (all),
 * _MIXED (asked for io_uring, each worker makes its ring on its own, and the kernel refused
 * some: see HTTPASM_SERVER_URING's footgun), or HTTPASM_SERVER_IO_NONE when not running. A call
 * racing httpasm_server_stop may see _MIXED as the workers exit. */
uint32_t httpasm_server_io(const httpasm_server *server);

/* (M4 step 6a) The address families the running server listens on: HTTPASM_SERVER_IPV4 and
 * HTTPASM_SERVER_IPV6 bits - what the options asked for, less IPv6 where the server was left to
 * choose and the kernel has none (HTTPASM_SERVER_IPV4's rule); 0 when the server is not running. */
uint32_t httpasm_server_listening(const httpasm_server *server);

/* (M4 step 11b) AF_XDP's counts since the start (options.xdp_ifindex), every worker's summed: frames taken from
 * the NIC's rings and handed to QUIC; of those, datagrams handed to another worker (copied: a connection is the
 * worker's whose queue its Initial came on, and the NIC's hash keeps a flow on one queue, so this counts peers that
 * moved - a NAT's rebinding, a migration - and stays near 0 otherwise; a count that grows with the traffic says the
 * NIC spreads one flow over queues); frames refused (dropped, as the kernel drops them: httpasm_xdp_frame_parse's
 * rules); datagrams sent as frames; bursts sent on the kernel's UDP socket instead (a peer whose MAC is not known
 * yet, no frame free, a datagram larger than a frame); the workers with a socket; and whether every socket is
 * zero-copy. Each count is read while the workers run, so the sum is a moment's, not a snapshot. */
typedef struct httpasm_xdp_stats {
    uint64_t received;
    uint64_t handed;                    /* of received: handed to the worker that owns the connection */
    uint64_t refused;
    uint64_t sent;
    uint64_t fallbacks;
    uint32_t sockets;                   /* workers with an AF_XDP socket */
    uint32_t zero_copy;                 /* 1: every socket zero-copy; 0: copy mode (HTTPASM_SERVER_XDP_COPY) */
} httpasm_xdp_stats;

/* Fills stats (above). Returns 0, or -1 (stats untouched) when the server is not running, or runs without
 * AF_XDP. */
int httpasm_server_xdp_stats(const httpasm_server *server, httpasm_xdp_stats *stats);

/* Stops accepting, lets exchanges in flight finish for up to 5 seconds (deferred ones too, even
 * when their client is gone; (M5's client, C5) and an upstream's requests, to the end of a content
 * whose answer came first), closes every connection, and returns when every worker has
 * exited. A deferred exchange may still be answered after that (its answer is dropped, freed by
 * the next start or by httpasm_server_destroy). The server may be started again.
 * The listeners stop listening at once (shut before they are closed), even where another process
 * holds copies of their descriptors - a child between its fork and its exec (Process.Start, a
 * tool a test runs), or one that never execs: connections to the port are refused from then on,
 * or taken by a restart's listeners alone, never queued on a listener nobody accepts from (the
 * port's SO_REUSEPORT group would otherwise give it a share of them, reset when the copy goes).
 * Connections the kernel had queued but no worker had accepted yet are reset, as by a close. */
void httpasm_server_stop(httpasm_server *server);

/* Stops the server if it runs, and frees it with every answer still waiting for it. Every
 * deferred exchange must be answered before this: an answer after it uses freed memory, and an
 * exchange never answered leaks its connection's memory. */
void httpasm_server_destroy(httpasm_server *server);

/* The request: valid until the exchange is answered. */
const httpasm_request *httpasm_exchange_request(const httpasm_exchange *exchange);

/* The request's body, decoded (no chunked framing), *length octets; valid until answered. Never
 * NULL, on every version: with no body (*length 0) it still points at valid memory, so the caller
 * may hand it to memcpy and the like as it is (C makes a NULL there undefined, even for 0 octets).
 * length may be NULL when the caller needs only the pointer. */
const uint8_t *httpasm_exchange_body(const httpasm_exchange *exchange, size_t *length);

/* The trailer fields (HTTP/1.1's chunked trailers, HTTP/2's and HTTP/3's trailing HEADERS), *count
 * of them (0 when none), kept apart from the header. Never NULL, on every version: with none it
 * still points at valid memory, as the body's pointer does. count may be NULL. */
const httpasm_field *httpasm_exchange_trailers(const httpasm_exchange *exchange, uint32_t *count);

/* In the handler: answer later, from any thread. The connection waits; later requests on it
 * too (responses leave in request order). 0, or -EINVAL outside the handler. */
int httpasm_exchange_defer(httpasm_exchange *exchange);

/* httpasm_exchange_respond's length for the answer to a HEAD when nobody knows how long GET's would be:
 * the answer says nothing of it. Not 0: a Content-Length that is not what GET would send must not be sent
 * (RFC 9110 8.6), and a client that asks for a file's size with HEAD believes it. */
#define HTTPASM_LENGTH_UNKNOWN ((size_t)-1)

/* Answers the exchange: status, the caller's fields (the library adds Date, Content-Length or
 * chunked, Connection), and the body (left out for HEAD, 1xx, 204, 304 - and then never read, so
 * body may be NULL; for HEAD, length is still the Content-Length sent: what GET would send, as a
 * proxy relays an upstream's HEAD answer, or HTTPASM_LENGTH_UNKNOWN; any other method's answer with
 * that one is refused, CONTENT_LENGTH's code). In the handler, or
 * after httpasm_exchange_defer from any thread; once. The fields and body are copied before it
 * returns. 0; -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) when the status or a field is
 * refused (nothing sent: answer again); -EINVAL when already answered; -ENOMEM - apart since M3
 * step 7d: the rules alone shared errno's numbers (-12 FIELD_VALUE and ENOMEM) - when there is no
 * memory for the answer: nothing of it was sent, over any version, so answer again, with less (a
 * 503 without content, say), or return from the handler, and the server says 500. (M5's client, C5) In
 * an upstream's done() no server says it for you, so an answer without fields that sends no content (a
 * HEAD's may declare one) never gets -ENOMEM there. An answer given from another thread, or in a
 * done(), returned 0 once it was on its way; where its worker finds no
 * memory for it, the client gets a 500 (HTTP/3), its stream's reset (HTTP/2) or the connection's
 * close, behind the answers before it (HTTP/1.1). Footgun: a 2xx to
 * CONNECT is refused (STATUS's code), because it would start a tunnel the server cannot carry
 * yet; answer CONNECT with a 4xx or 5xx (501, 405). */
int httpasm_exchange_respond(httpasm_exchange *exchange, uint16_t status,
                             const httpasm_field *fields, uint32_t count, const uint8_t *body,
                             size_t length);

/* httpasm_exchange_respond with the body lent rather than copied (2026-12-30): the server sends it from the caller's memory,
 * and done(context) says that it is the caller's again. For large answers - a file mapped into memory, a cached page - in the
 * handler or from any thread: nothing copies the body but the kernel, or TLS's records as they are sealed (and over HTTP/2 the
 * rest of a frame that a full socket cut, 16 KiB at the most), so a client that reads slowly holds no copy of it, however many
 * such clients there are. What is cheaper copied is copied all the same, and done() comes at once: a body shorter than 4 KiB as
 * a rule, or than 1 KiB where another thread answers and the copy would need memory of its own; and over HTTP/1.1, where the
 * handler itself answers, one shorter than 8 KiB, or than 128 KiB while the client's next request waits already.
 * The same arguments, results and refusals as httpasm_exchange_respond, and:
 * - 0: done(context) is called, exactly once, when nothing reads the body any more: it left whole (over TLS: in records, of which
 *   the last may leave a moment later; over HTTP/3: the client has it whole), or its client is gone, or the server ends. That may
 *   be before this function returns, on this thread - a body that is copied, or not sent at all (HEAD, 1xx, 204, 304) - and else is
 *   on the connection's worker, between two of its turns, or on the thread that calls httpasm_server_destroy.
 * - Any other result: done() is never called, and the body is the caller's still, as nothing was sent: answer again.
 * - done NULL: the uint32_t that context points to becomes 1 instead (whoever reads the 1 may free or change the body), for a
 *   runtime whose code no worker should wait for. context NULL as well: nobody wants to know, the body being there for good.
 * Until then the body must stay allocated and unchanged. Footgun: what is changed before leaves changed, in part, and over HTTP/3
 * what is sent again may differ from what was sent. Footgun: the exchange's own memory is not the caller's to lend: the
 * request's body and fields are gone once it is answered, so an echo is httpasm_exchange_respond's. Footgun: done() runs on a
 * worker, whose connections all wait for it: it must not block, nor call httpasm_server_stop or httpasm_server_destroy; it may
 * answer other exchanges, lending again. Footgun: a slow client keeps the body for as long as it reads, which times.answer_rate bounds, or
 * min_data_rate and idle_timeout_ms, as they do every answer. */
int httpasm_exchange_respond_borrowed(httpasm_exchange *exchange, uint16_t status,
                                      const httpasm_field *fields, uint32_t count, const uint8_t *body,
                                      size_t length, void (*done)(void *context), void *context);

/* (2027-01-02) A part of an answer (httpasm_exchange_part). What its flags do not speak of is not read. */
typedef struct httpasm_answer_part {
    uint32_t flags;             /* HTTPASM_PART_* */
    uint16_t status;            /* BEGIN: 200 to 599 */
    uint16_t reserved;          /* 0 */
    const httpasm_field *fields; /* BEGIN: the caller's fields; the library adds its own, as httpasm_exchange_respond does */
    uint32_t field_count;
    uint32_t trailer_count;     /* END: the fields behind the content (RFC 9110 6.5), which HTTP/2 and HTTP/3 send. HTTP/1.1 */
    const httpasm_field *trailers; /* leaves them out */
    uint64_t length;            /* BEGIN: how many octets of content all parts have together: the Content-Length. HTTPASM_LENGTH_UNKNOWN: nobody knows */
    const uint8_t *octets;      /* this part's content, and */
    size_t size;                /* its octets: 0 is allowed in any part */
    void (*done)(void *context); /* LENT: called once nothing reads octets any more; NULL: the uint32_t at context becomes 1 instead, if there is one. As */
    void *context;              /* httpasm_exchange_respond_borrowed has it */
} httpasm_answer_part;

#define HTTPASM_PART_BEGIN      1   /* the first part: it has the head */
#define HTTPASM_PART_END        2   /* the last one. With BEGIN: a whole answer */
#define HTTPASM_PART_LENT       4   /* its content is lent rather than copied */

/* (2027-01-02) An answer in parts: for content that is made while it leaves, or whose end nobody knows as it begins: events told as they happen, a
 * large download, a gRPC call. The first part has BEGIN, and the head with it; the last one has END; and each brings content, or none. What a
 * part brings leaves as soon as the client takes it. A length given with BEGIN goes out as Content-Length. Without one HTTP/1.1 sends chunks
 * (RFC 9112 7.1), and to an HTTP/1.0 client the content up to the connection's end.
 * Call httpasm_exchange_defer first, in the handler (a ring's requests are deferred). Then any thread may give a part, one call at a time for each
 * exchange. Fields, trailers and content are copied before it returns, unless the content is lent.
 * Returns how many octets of the answer wait, this part's with them: given, and not with the kernel yet (over HTTP/3: not sent yet). Over HTTP/1.1
 * head and chunks count as well, over HTTP/2 and HTTP/3 the content alone (but for the few octets that frame what QUIC has and has not sent). Footgun: nobody else sets a limit to that. A program that is faster than its
 * client has the server hold all that it gives, so once as much waits as it cares to have there, it stops and asks for HTTPASM_EVENT_ROOM
 * (httpasm_exchange_watch).
 * Or it returns less than 0. Then nothing of this part was taken, done() is not called, and the exchange is as it was:
 *   -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*): a status, a field or a length that httpasm_exchange_respond would refuse as well;
 *   -EMSGSIZE: more content than BEGIN's length says, or with END less: the client would wait for the rest, or take what is more for its next answer;
 *   -EPIPE: the client is gone, or wants no more of this answer. END is asked for still, or httpasm_exchange_abort, and is taken whatever it brings;
 *   -EINVAL: no BEGIN yet, or a second one; behind END; in the handler, before httpasm_exchange_defer; a flag that this library does not know; or
 *   hq-interop, which has no head that could go before the rest;
 *   -ENOMEM. (An END without content or trailers needs none: an answer that was begun can always be ended.)
 * Behind END the exchange is not the caller's any more, as behind httpasm_exchange_respond.
 * An answer that sends no content, to a HEAD or with 204 or 304, neither counts nor sends what its parts bring, and ends with its head, whatever the
 * last one has for behind the content (RFC 9110 15.3.5: no trailers either): the same parts do for a GET and for its HEAD. But a 205 has none at all and says so (RFC 9110 15.3.6): its BEGIN gives the length 0, to a HEAD as well, and brings nothing.
 * Lent content (HTTPASM_PART_LENT) has the rules of httpasm_exchange_respond_borrowed: less than 4 KiB is copied all the same, done() comes exactly
 * once, perhaps before this returns, and until then the octets stay as they are.
 * Footgun: each part may be a send of its own, with a system call and a packet or several. What is there together is best given together.
 * Footgun: an answer without its END holds its connection, and a stop until its grace is over, as a deferred exchange that nobody answers does. A
 * program that cannot go on says httpasm_exchange_abort. */
int64_t httpasm_exchange_part(httpasm_exchange *exchange, const httpasm_answer_part *part);

/* (2027-01-02) Asks to be told of a deferred exchange, whether its answer was begun or not. Returns those of the events that are so already; of each of the
 * others the program hears once, and may ask again then: under ring delivery by an entry of its ring (httpasm_ring_take), with a handler by the
 * options' event.
 *   events: HTTPASM_EVENT_ROOM: no more than room octets of its answer wait (what httpasm_exchange_part returns).
 *     HTTPASM_EVENT_GONE: the client is gone, or wants no more of the answer: nothing that is given from here on reaches it. (Then there is ROOM as
 *     well: nothing waits for a client that is not there. And LEFT.)
 *     HTTPASM_EVENT_LEFT: the client has ended its side of the connection, and asks for nothing more. What is given goes on its way all the same, for
 *     a client may end its side and read on (RFC 9112 9.6). But most that do so have closed the connection, and that is told only to whoever sends
 *     them something: so a program that is silent for long hears of nothing else, and one whose work is for this client alone may stop here. Over HTTP/2
 *     it is so for every stream of the connection. Over HTTP/3 a client resets its stream or closes the connection: GONE, and LEFT with it. Footguns:
 *     while more of an answer waits than the client's socket takes, or over TLS before the client ends the connection as well, nobody sees it. And behind
 *     it io_uring, unlike epoll, sees that the client resets the connection too (GONE) only once something is sent to it.
 *     0: nothing is asked for. What is returned says whether the client is there: GONE and LEFT, LEFT alone, or 0. That is a look at the exchange and no
 *     more, for who wants to know it now and then, or once an answer that took long is ready; and it needs nobody to tell.
 *   context: what the entry, or the call, brings back. Footgun: the same with every call for one exchange, for one word may speak of several events.
 * An event says "look again", and no more: call this again, or give the next part. It may come for nothing, where what it speaks of was seen meanwhile.
 * Behind the exchange's last word (END, an abort, a whole answer or a refusal) none comes any more, but for one that had been handed out by then.
 * HTTPASM_EVENT_FAILED, and nobody hears of anything: no memory; an event that this library does not know; a server with a handler and no event
 * function; or hq-interop.
 * From any thread, from httpasm_exchange_defer on until the last word. */
uint32_t httpasm_exchange_watch(httpasm_exchange *exchange, uint32_t events, size_t room, void *context);
#define HTTPASM_EVENT_ROOM      1
#define HTTPASM_EVENT_GONE      2
#define HTTPASM_EVENT_LEFT      4
#define HTTPASM_EVENT_FAILED    0x80000000u

/* (2027-01-02) Ends a deferred exchange without the rest of its answer, or without any of it: for work that fails once the head is gone, when no status
 * can say so any more. What was lent to it is the caller's again (done()).
 *   error: the code that HTTP/2 and HTTP/3 reset the stream with, where what waits of the answer does not leave any more. RFC 9113 7: 2, INTERNAL_ERROR,
 *     for a fault, and 8, CANCEL; RFC 9114 8.1: 0x102, H3_INTERNAL_ERROR, and 0x10C, H3_REQUEST_CANCELLED. HTTP/1.1 has no codes, and no other word
 *     than the connection's end. With 0 that comes behind what was given before, so the client has that much and misses the rest. Any other code resets
 *     the connection at once. Footgun: where the content's end is the connection's (an HTTP/1.0 client, and no length) a client without TLS cannot tell 0's
 *     from the right one: another code for such an answer. (Over TLS an alert says it, in the place of close_notify: RFC 9112 9.8.)
 * From any thread, once, in the place of END or of an answer. 0; -EINVAL: no deferred exchange (any more), hq-interop, or a code that the version has no
 * room for (HTTP/2's have 32 bits, HTTP/3's 62); -ENOMEM: nothing happened, and
 * only where neither a part was given before nor an event asked for. */
int httpasm_exchange_abort(httpasm_exchange *exchange, uint64_t error);

/* Refuses the request unprocessed (overload), the way its version refuses: HTTP/1.1 answers status
 * (400-599: 503 for an overloaded server, RFC 9110 15.6.4; 429 for a client asking too much, RFC
 * 6585 4) with its reason phrase for a content and, when retry_after is not 0, Retry-After: retry_after seconds; HTTP/2
 * resets the stream with REFUSED_STREAM (RFC 9113 8.7: not processed, so the client may retry it,
 * a POST included), whatever the status. In the handler, or after httpasm_exchange_defer from any
 * thread; once, as an answer. HTTP/2's reset happens at the worker's turn's end, inside the
 * handler too. 0; -EINVAL when the status is not 400-599, or the exchange was answered already or
 * never deferred outside its handler; -ENOMEM (nothing sent: refuse or answer again). Footgun: only
 * for a request nothing acted on - RFC 9113 8.7 forbids saying a stream was not processed unless
 * that is guaranteed, and the client may send it again; once the application touched the request,
 * answer 503 with httpasm_exchange_respond instead. */
int httpasm_exchange_refuse(httpasm_exchange *exchange, uint16_t status, uint32_t retry_after);

/* (M4 step 8) Server push (RFC 9113 8.4, RFC 9114 4.6): promises the client a response to a
 * request it did not send - a PUSH_PROMISE carrying `promised` goes out on the exchange's stream -
 * and returns the promised exchange, to answer like any other: httpasm_exchange_respond (its body
 * and fields copied as always), or httpasm_exchange_refuse, which cancels the push (HTTP/2
 * RST_STREAM CANCEL, HTTP/3 CANCEL_PUSH) whatever its status. Its request view is the promised one
 * (HTTPASM_REQUEST_PUSHED set, version 20 or 30, no body, no trailers).
 *   promised: method "GET" or "HEAD" - a promised request is safe and cacheable and has no content
 *   (RFC 9113 8.4) -, target (its :path), authority (NULL: the exchange's own request's, which the
 *   client already took this server to be authoritative for), scheme (NULL: the exchange's own
 *   request's; CONNECT's names none, so a push on it names its own), fields and field_count (names
 *   lower-cased, as an answer's are). The
 *   whole is checked by the request rules of the exchange's version - a promised request is held
 *   to every rule a client's is (no connection-specific field, :path's octets, :authority's form)
 *   - and has no Content-Length or Expect. The rest of the record is not read. Everything is copied
 *   before this returns.
 * Threads, as httpasm_exchange_respond: in the handler (the worker's thread) the promise is made
 * now - HTTP/2 writes its PUSH_PROMISE at once; (8b) HTTP/3 gathers the handler's and sends them
 * in the exchange's answer, before its HEADERS, or as one write when the handler returns without
 * answering - and the promised exchange is in the handler too until the handler returns - answer
 * it in the handler, or httpasm_exchange_defer it and answer later from any thread; one left
 * neither when the handler returns is cancelled. After httpasm_exchange_defer, from any thread:
 * the promise is posted, the worker making it before any answer posted after it, and the promised
 * exchange comes back deferred already. Either way a promised exchange is owed an answer, as a
 * deferred one is: its connection waits for it (a stop too).
 * NULL - nothing promised - on HTTP/1.1 and hq-interop (no push); on a promised exchange (only a
 * client's request pushes); for an exchange already answered (or whose answer was posted, or begun
 * in parts), or one whose stream is gone; for a promised request the rules refuse, or a missing method, target or
 * authority; without memory; and, in the handler, whenever the client refuses it: HTTP/2's
 * SETTINGS_ENABLE_PUSH 0 (its initial value is 1) or its SETTINGS_MAX_CONCURRENT_STREAMS reached
 * (promised streams not answered yet counted too), HTTP/3 before the client's MAX_PUSH_ID or past
 * it, the unidirectional streams it allows taken (a push stream opens with its promise, within
 * config.streams too), or a promised request past its SETTINGS_MAX_FIELD_SECTION_SIZE; this side's
 * own limit (32 promised streams a connection at once); a GOAWAY either way, or the server
 * stopping; or our END_STREAM sent on the exchange's stream (HTTP/2: a promise goes only on a
 * stream "open" or "half-closed (remote)").
 * From another thread NULL covers its own failures alone: the client's refusals are the worker's
 * to see - it cancels a promise refused meanwhile, and that exchange's answer is then dropped, as
 * a reset stream's is. (8b) Over HTTP/3 a promise also ends when the client cancels it
 * (CANCEL_PUSH, STOP_SENDING on its push stream), when the client's GOAWAY names a push ID at or
 * below its own, and when the exchange it was made on is reset - refused, its answer failed - or
 * stopped by the client before its answer was acknowledged whole (its PUSH_PROMISE may never have
 * arrived): the server cancels it (CANCEL_PUSH) and its answer is dropped.
 * Footgun: browsers removed push (Chrome 106 for HTTP/2; none ever took HTTP/3's); it serves the
 * clients that still ask for it - and a push of what the client already holds wastes the bandwidth
 * it was to save. Push before answering the exchange: a client that reads the answer first may
 * already have asked for the resource (RFC 9113 8.4.1's SHOULD). */
httpasm_exchange *httpasm_exchange_push(httpasm_exchange *exchange, const httpasm_request *promised);

/* HTTPS (M2 step 5): the TLS state of the exchange's connection, or NULL on a cleartext
 * connection - for the handler to read what the handshake established: the client's
 * certificates under client authentication (httpasm_tls13_peer_certificates; validated by the
 * engine when the configuration has a trust store - httpasm_tls13_peer_verified - else whether
 * to trust them is the handler's), the server name (httpasm_tls13_server_name),
 * the protocol (httpasm_tls13_alpn), the suite and group (httpasm_tls13_negotiated), the
 * compression used (httpasm_tls13_compression). Valid while the exchange is (a deferred one's
 * too). Footgun: read only - a handler that sends, receives, updates keys or wipes through it
 * breaks the connection's records under the server. */
const httpasm_tls13_connection *httpasm_exchange_tls(const httpasm_exchange *exchange);

/* What the program keeps with the exchange's connection: the state that httpasm_tls_answer gave it, or
 * that a call of this one did. With a NULL state it only tells: NULL where nothing is kept. Else the state
 * is kept if nothing is yet, for as long as the connection lives - it cannot be changed or taken back -,
 * and connection_end returns it to the program. Of several requests that come here at once one wins.
 * Returns what is kept now: whoever gets another than its own state has to let go of its own.
 * From any thread, while the exchange is: before its answer is given. */
void *httpasm_exchange_connection_state(httpasm_exchange *exchange, void *state);

/* (Phase G) The client the exchange's connection came from, as accept saw it, into *peer: an IPv4
 * client or (2026-12-18; -EAFNOSUPPORT before, the address left out) an IPv6 one, with its scope
 * id when its address is link-local. Every request of a connection (each HTTP/2 stream's too)
 * gives the same. Over QUIC (HTTP/3, hq-interop; since 2026-12-31) a connection may move: it is the
 * address that the client had as this request came whole, and the next request may have another.
 * Valid for the exchange's whole life, a deferred one's too. Returns 0; -EINVAL for a NULL
 * exchange or peer, nothing written.
 * Footgun: behind a NAT or another proxy this is that hop's address, not the browser's (the VPN's
 * gateway, for every VPN client): a decision by address trusts the network that address stands
 * for. */
int httpasm_exchange_peer(const httpasm_exchange *exchange, httpasm_address *peer);

/* (2026-12-31) The address of this server's that the exchange's client speaks to, into *local: for a server
 * that listens on several addresses or on all of them, and answers by which one it was. From any thread,
 * while the exchange is. Over TCP the kernel is asked, a system call each time: whoever needs it for every
 * request keeps it with the connection (httpasm_exchange_connection_state). Over QUIC it costs nothing, and
 * is the one of httpasm_exchange_peer's moment.
 * Returns 0; -ENOTCONN over TCP where the connection is closed already, its client gone, and only a deferred
 * exchange is left of it, or where the kernel does not say it (a seccomp filter's refusal); -EINVAL for a NULL
 * exchange or local. Nothing is written then. */
int httpasm_exchange_local(const httpasm_exchange *exchange, httpasm_address *local);

/* ------------------------------------------------------------------------------------------
 * The client (Linux): one blocking HTTP/1.1 connection, requests answered in order, in the
 * clear (httpasm_client_connect) or over TLS (httpasm_client_connect_tls: TLS 1.3, or 1.2 to a server
 * that speaks no more) - or (M4 step 9) one HTTP/3 connection over QUIC
 * (httpasm_client_connect_quic), one request at a time, driven by the calling thread. Not
 * thread-safe: one thread at a time per client, but for httpasm_client_cancel, by which another
 * thread ends what that one waits for.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_client httpasm_client;       /* opaque */

/* The field records httpasm_client_send keeps for one response: the head's fields first, read
 * under httpasm_h1_limits' defaults (at most 128, in a head of at most 65536 octets), then a
 * chunked body's trailer fields in the rest (at most HTTPASM_CLIENT_FIELDS less the head's, in
 * a section of at most 65536 octets). A response past either is refused:
 * -HTTPASM_ERROR_TOO_MANY_FIELDS or -HTTPASM_ERROR_HEAD_TOO_LARGE. */
#define HTTPASM_CLIENT_FIELDS 256

/* What httpasm_client_send reads (96 octets). Every pointer is valid until the next call on the
 * client (they point into its input buffer - or, M4 step 9, a QUIC client's own buffers). */
typedef struct httpasm_client_response {
    httpasm_response_head head;     /* status, reason, fields, flags (HTTPASM_RESPONSE_HEAD_*) */
    const uint8_t *body;            /* the decoded body (chunked framing removed) */
    size_t body_length;
    const httpasm_field *trailers;  /* a chunked body's trailer fields (kept apart), or NULL */
    uint32_t trailer_count;
    int32_t result;                 /* (M4 step 9b) this response's answer: 0, or what httpasm_client_send would
                                       answer for its request alone - httpasm_client_send_many's per request
                                       (httpasm_client_send sets 0 on success) */
} httpasm_client_response;

/* Connects to an address, IPv4 or IPv6 (2026-12-18: an IPv4 address and a port before), read
 * during the call only; timeout_ms bounds the connect and every later read and write (0: none).
 * NULL with *error = -errno on failure (error may be NULL): -EINVAL for a NULL address,
 * -EAFNOSUPPORT for a family other than AF_INET and AF_INET6, -ETIMEDOUT when timeout_ms passed
 * first, -ECONNREFUSED, -ENETUNREACH (no route of the family: an IPv6 address on a host without
 * IPv6), -ENOMEM, or the socket's own error. */
httpasm_client *httpasm_client_connect(const httpasm_address *address, uint32_t timeout_ms,
                                       int *error);

/* (M5's client, C5) A client in two steps, made and then opened. httpasm_client_connect and
 * httpasm_client_connect_tls are both in one, and hand the client out once it is connected: too late
 * for whoever may want to give the connecting up, since httpasm_client_cancel needs the client.
 * Returns a client without a connection, or NULL (no memory). Before it is opened
 * httpasm_client_send answers -ENOTCONN, and httpasm_client_limit may be set. httpasm_client_close
 * frees it, opened or not. */
httpasm_client *httpasm_client_create(void);

/* (M5's client, C5) Connects a client of httpasm_client_create's: without a config (NULL; options are
 * not read then) as httpasm_client_connect does, with one as httpasm_client_connect_tls, the
 * handshake complete before it returns. Returns 0; or what those two give as *error; -EISCONN for a
 * client that was opened before, whatever became of that: a client has one connection in its life;
 * -ECANCELED once httpasm_client_cancel was called, before or meanwhile. After a failure there is
 * nothing to do with the client but httpasm_client_close - except for a config or options refused
 * with -EINVAL, which are looked at before anything is tried: it may be opened again with others. */
int httpasm_client_open(httpasm_client *client, const httpasm_address *address, uint32_t timeout_ms,
                        const httpasm_tls13_client_config *config,
                        const httpasm_tls13_client_options *options);

/* (M5's client, C5) From any thread, and from several at once: ends what another thread waits for in
 * httpasm_client_open or httpasm_client_send on this client, whatever it waits for - the server's
 * answer to a connect, room to send, the next octet -, and all that is asked of the client later. Each
 * such call answers -ECANCELED, its connection closed, as soon as its thread runs again, where a
 * timeout would have ended it only in its own time. Returns 0 without waiting for that; -EOPNOTSUPP
 * for a QUIC client (httpasm_client_connect_quic's), whose calls go on.
 * For good: close the client and make another. The server learns no more than that the connection was
 * closed, so a request that had left may be carried out. An answer that came whole in the same moment
 * is not given.
 * Footguns: never beside or after httpasm_client_close, which frees the client: whoever may cancel has
 * to be kept from it first. Not from a signal handler: it may have interrupted the very connect that
 * the cancel would wait to see begin. */
int httpasm_client_cancel(httpasm_client *client);

/* Sends a request (method, target, authority as Host, fields; flags HTTPASM_REQUEST_CLOSE,
 * _EXPECT_CONTINUE or _CONTENT_LENGTH; the framing is the client's: Content-Length when there is a body, or
 * the method defines one, or that last flag says so) and reads the final response whole: 1xx skipped, the body by its framing
 * (chunked decoded, trailers apart, or until the close). 0; -(HTTPASM_ERROR_RULE + the rule's
 * HTTPASM_ERROR_*) for a request the writer refuses (nothing sent) or an invalid response
 * (connection closed; a trailer section's rule too, and the limits of HTTPASM_CLIENT_FIELDS:
 * HTTPASM_ERROR_TOO_MANY_FIELDS, and of the 1xx before one answer, 64 KiB together:
 * HTTPASM_ERROR_HEAD_TOO_LARGE); -errno for I/O
 * (ETIMEDOUT, ECONNRESET, ENOMEM; connection closed) - httpasm_client_limit's bounds among them:
 * -EMSGSIZE for a response past its max_response, -ETIMEDOUT past its total_ms (connection
 * closed); -ENOTCONN once the connection is closed,
 * which also follows a response that does not keep it, or a request that asked to close - and when it
 * ended since the last call, the server having closed or reset it while it was idle, which this call
 * finds before it sends anything (its own TLS failure too, once a request was answered here). A TLS
 * connection counts as ended too whose server talks on while nobody asked it anything: after sixteen
 * reads of session tickets, which are what it may send then.
 * (M5's client, C5) So it is from one second before the server would close an idle connection, where
 * its answers say when that is (Keep-Alive: timeout=N; head.idle_seconds): its close would meet the
 * request on its way. An answer that says N = 1 is its connection's last, and its flags say so.
 * Unsolicited octets are never read as a response (RFC 9112 9.2): octets after a response
 * close the connection once it is returned; octets that came while idle fail the next send
 * with -EPROTO, before anything is sent.
 * So -ENOTCONN and -EPROTO on a connection that had answered say that nothing of this request was
 * sent: a new connection may have it, whatever its method. -ECONNRESET, -EPIPE and a TLS failure
 * do not: the server may have acted on it, so only a request that may be repeated goes again
 * (RFC 9110 9.2.2). (Until 2026-12-25 an idle connection's end was -ECONNRESET as well.)
 * (M4 step 9) Over HTTP/3 (httpasm_client_connect_quic's client): one request on a new stream -
 * HEADERS (:method; :scheme, the request's or "https"; :authority, the request's or the connect's
 * server_name; :path; content-length as HTTP/1.1's framing; expect: 100-continue when asked; the
 * fields' names lower-cased), DATA with the body, the FIN - its response read whole: interim
 * answers skipped (101 malformed), the final head held to the response rules
 * (httpasm_h3_response), DATA within its content-length (none for HEAD, 204, 304), trailers kept
 * apart (response->trailers). The request is held to HTTP/1.1's writer's field rules, to
 * HTTP/3's request rules (httpasm_h3_request: an https request needs an authority) and to the
 * server's SETTINGS_MAX_FIELD_SECTION_SIZE (HTTPASM_ERROR_PEER_FIELD_LIMIT): refused,
 * -(HTTPASM_ERROR_RULE + rule), nothing sent. A malformed response - its head's rule, DATA past or
 * short of content-length or where none may come (HTTPASM_ERROR_CONTENT_LENGTH), a section past
 * 64 KiB (the interim ones' together too), 128 fields or QPACK's integers - fails the request alone,
 * -(HTTPASM_ERROR_RULE + rule):
 * the stream is stopped and reset (H3_MESSAGE_ERROR, RFC 9114 4.1.2; H3_EXCESSIVE_LOAD past the
 * limits) and the connection goes on; so does a request past max_response (-EMSGSIZE) or past
 * total_ms or the connect's timeout_ms without a datagram (-ETIMEDOUT), its stream cancelled
 * (H3_REQUEST_CANCELLED). -EAGAIN: the server did not process it (H3_REQUEST_REJECTED, or past its
 * GOAWAY) - safe to retry; -(HTTPASM_ERROR_STREAM_RESET + the code): it reset the stream otherwise;
 * -ECONNRESET: it ended the stream before a final answer. A GOAWAY that leaves the next request
 * unprocessed closes the client once the call it
 * came in ends (-ENOTCONN after); one found before anything is sent fails the call with
 * -ENOTCONN, nothing sent. The connection's end fails the call and closes the client: the
 * server's close (-(HTTPASM_ERROR_CONNECTION_ENDED + its code), -ECONNRESET for one that is QUIC's own
 * or a stateless reset - but -ENOTCONN for one found before anything is sent, whatever ended
 * the connection, once it carried a request: safe to retry), a
 * breach of HTTP/3's rules (-(HTTPASM_ERROR_PROTOCOL + the code the connection was closed with, for frames out of
 * order H3_FRAME_UNEXPECTED ...) or of QUIC's (-EPROTO), the idle timeout (-ETIMEDOUT). Footgun: between calls nothing runs a
 * QUIC client - what the server sends waits in the socket and acknowledgments owed wait for the
 * next call - so one left idle past its idle timeout (30 s, or the server's shorter one) finds its
 * connection over at the next send.
 * (M5's client, C5) A request's own Authorization or Proxy-Authorization is wiped from the client's
 * memory once its head left, or never will. Over HTTP/3 that is when the server's acknowledgment
 * was heard, which the next call may be the first to hear, and at the client's close at the
 * latest. httpasm_upstream_post says what of a request is a secret, and what is not. */
int httpasm_client_send(httpasm_client *client, const httpasm_request *request,
                        const uint8_t *body, size_t length, httpasm_client_response *response);

/* Closes the connection and frees the client. NULL does nothing. HTTPS: close_notify goes
 * first (best effort: a full socket drops it rather than block the close), then the TLS state's
 * secrets and the saved session are wiped. (M4 step 9) QUIC: CONNECTION_CLOSE with H3_NO_ERROR
 * (once, best effort: nothing waits for the server), then the connection's secrets and the saved
 * session are wiped. */
void httpasm_client_close(httpasm_client *client);

/* Bounds each later httpasm_client_send (M3 step 7d; HTTPS too): max_response octets of input -
 * the response's head and body as they arrive, a chunked body's framing counted until it is
 * decoded (0: no bound) - past which the send fails with -EMSGSIZE and the connection closes (a
 * Content-Length past it fails at once, before its octets come); total_ms for the whole of each
 * send, the request's writing and the response's reading together (0: none), past which it fails
 * with -ETIMEDOUT and closes. Under total_ms every wait is a poll for the time left (each still
 * bounded by the connect's timeout_ms, whichever is nearer), sends never block, and a call that
 * is interrupted (EINTR) or finds nothing after its poll (EAGAIN) is made again: only the time
 * ends a send. Footgun: without them the server sets the cost - the input grows as
 * long as octets come, and timeout_ms bounds each wait, not their sum, so a server sending one
 * octet per wait holds a send for as long as it likes. Any client talking to a server it does not
 * trust (a URI from a certificate: httpasm_fetch sets both) wants them. (M4 step 9) Over HTTP/3
 * max_response counts every frame's payload of the response as it begins (HEADERS' sections,
 * DATA), and either bound fails the request alone: its stream is cancelled, the connection goes
 * on. */
void httpasm_client_limit(httpasm_client *client, size_t max_response, uint32_t total_ms);

/* (M5's client, C5) What each later wait of a connected client may take, in the place of the connect's
 * timeout_ms, which holds for them until this is called: room to send, the response's next octets, over HTTP/3
 * the server's next datagram. 0: no bound, for a caller who gives a connect little time and an answer as much as
 * it needs; from another thread httpasm_client_cancel still ends the call. httpasm_client_limit's total_ms bounds
 * a send besides, whichever is nearer. Returns 0; -EINVAL (a NULL client); -ENOTCONN (not connected yet, or no
 * more); the socket's own -errno. */
int httpasm_client_timeout(httpasm_client *client, uint32_t timeout_ms);

/* (M4 step 9) HTTP/3 over QUIC (RFC 9114, RFC 9000): a client on one QUIC connection to address
 * (IPv4 or IPv6, its port in host order) from a connected UDP socket, the handshake complete before
 * it returns - QUIC version 1 first with version 2 offered (RFC 9368), ALPN "h3" - and its control
 * stream written: SETTINGS_MAX_FIELD_SECTION_SIZE 65536 and a reserved setting. Its decoder's
 * QPACK table is 0 octets and its encoder uses the static table alone, so it opens no QPACK
 * stream (RFC 9204 4.2). httpasm_client_send, _close, _limit, _tls and _session work on it.
 * tls: initialized by httpasm_tls13_client_config_init with HTTPASM_TLS_QUIC and ALPN offering
 * "h3" - kept by pointer, it outlives the client; a server choosing another protocol the
 * configuration offered is closed with no_application_protocol (0x0178, RFC 9001 8.1) and the
 * connect fails with -EPROTO. (M4 step 12c) A configuration offering "hq-interop" alone makes the
 * client speak HTTP/0.9 over QUIC instead - the QUIC interop runner's protocol: no control or
 * QPACK stream, none of the server's unidirectional streams allowed (initial_max_streams_uni 0);
 * each request "GET target CRLF" on a stream of its own with the FIN, its answer the stream's
 * octets up to the FIN, given as status 200, version 9, no fields (a reset fails it as an HTTP/3
 * request's). What that line cannot carry is refused unsent: another method, a field, a body or
 * HTTPASM_REQUEST_EXPECT_CONTINUE -EOPNOTSUPP; a target that is no absolute path of visible ASCII
 * -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET). Its 0-RTT is HTTP/3's. A configuration offering
 * both speaks HTTP/3 (a server choosing hq-interop then fails the connect, -EPROTO). server_name (NUL-terminated, NULL: none): TLS's server_name, the
 * reference identity of a validating configuration (6f's rules, as httpasm_client_connect_tls's
 * options.server_name), and every request's :authority unless the request names its own.
 * session (NULL: none): httpasm_client_session's from an earlier QUIC client of this server,
 * copied - one the engine cannot offer (expired, another name's) is dropped and the handshake goes
 * on in full. (9c) A session whose ticket allows early data makes it 0-RTT (RFC 9001 4.6): the
 * connect returns as soon as its first flight and the control stream went, before the handshake
 * completes, and the next call's safe requests (GET, HEAD, OPTIONS, TRACE) go in 0-RTT - before
 * anything of the server's is read; any other method waits for the handshake (replayable data:
 * RFC 8470's advice, which RFC 9114 10.9 makes HTTP/3's). A server that refuses the 0-RTT has every
 * such request sent over in 1-RTT (RFC 9001 4.6.2); a 425 (Too Early) answer is the caller's, whose
 * retry then goes in 1-RTT. Footgun: with 0-RTT the handshake's failures - the server's
 * certificate, its protocol - fail that next call, not the connect. timeout_ms bounds the handshake, then
 * each later wait for the server: no datagram from it for that long fails a send with -ETIMEDOUT
 * (0: QUIC's idle timeout alone, 30 s of silence). NULL on failure with *error (error may be
 * NULL): -EINVAL (no address or configuration, one init did not fill, one QUIC refuses - without
 * HTTPASM_TLS_QUIC -, a server_name past 253 octets), -EAFNOSUPPORT (a family other than AF_INET
 * and AF_INET6), -ENOMEM, the socket's -errno, -ETIMEDOUT, -ECONNREFUSED (nothing listens - an
 * ICMP port unreachable - or no QUIC version in common), -ECONNRESET (the server closed, or reset
 * statelessly), -EPROTO (it broke QUIC's rules, or chose another protocol),
 * -(HTTPASM_ERROR_CONNECTION_ENDED + the code) (its HTTP/3 closed the connection),
 * -(HTTPASM_ERROR_PROTOCOL + the code) (it broke HTTP/3's rules), or the TLS
 * failure, -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER]). Footgun: WITHOUT a trust
 * store in tls, the engine proves the server holds its certificate's key, not who it is - check
 * httpasm_tls13_peer_certificates on httpasm_client_tls before sending what the wrong server must
 * not see (as httpasm_client_connect_tls's footgun says). */
httpasm_client *httpasm_client_connect_quic(const httpasm_address *address,
                                            uint32_t timeout_ms,
                                            const httpasm_tls13_client_config *tls,
                                            const char *server_name, const uint8_t *session,
                                            size_t session_length, int *error);

/* (M4 step 9b) HTTP/3's concurrent requests on a QUIC client (httpasm_client_connect_quic's):
 * every request at once, one stream each, in order, as the server's MAX_STREAMS and the
 * connection's own limit allow - the rest open as earlier ones end -, and returns once every one
 * settled: its answer whole, or its failure. Every request goes without content (a request with a
 * body is httpasm_client_send's; POST, PUT and PATCH go with content-length 0, HTTP/1.1's
 * framing), each held to the rules httpasm_client_send holds one to. responses[i] is what
 * httpasm_client_send would have filled for requests[i], and responses[i].result that call's
 * answer: 0, a rule's refusal (nothing sent for it), a malformed answer's rule, -EAGAIN (not
 * processed: H3_REQUEST_REJECTED, or past a GOAWAY - safe to retry), -(HTTPASM_ERROR_STREAM_RESET +
 * the code) (reset otherwise), -ECONNRESET (ended
 * unanswered, or not sent: past a GOAWAY that came before it opened), -EMSGSIZE (past max_response),
 * -ETIMEDOUT (httpasm_client_limit's total_ms - the whole call's here -, or the connect's timeout_ms
 * without a datagram: every request still open is cancelled, every one unopened fails unsent),
 * -ENOMEM, or the connection's end. Returns 0 when every request was answered, else the first
 * failure's answer in the requests' order; count 0 returns 0 and reads nothing. The connection
 * closes after the call when a request asked to (HTTPASM_REQUEST_CLOSE) or a GOAWAY left the next
 * request unprocessed - every later call then -ENOTCONN, as after the connection's end. Every
 * pointer stays valid until the next call on the client. -EINVAL for a NULL client;
 * -EOPNOTSUPP for an HTTP/1.1 client (no streams: httpasm_client_send, one at a time). */
int httpasm_client_send_many(httpasm_client *client, const httpasm_request *requests,
                             size_t count, httpasm_client_response *responses);

/* (M4 step 12c) A QUIC client's key update (RFC 9001 6): from its next packet on the connection
 * sends under the next generation of 1-RTT keys, its Key Phase bit flipped, and the server answers
 * in kind (the connection also updates by itself before AES-GCM's limit, and follows the server's
 * updates: a call is for a caller that wants fresh keys sooner - the QUIC interop runner's keyupdate
 * case does, early in a transfer). The core refuses an update until the handshake is confirmed (the
 * server's HANDSHAKE_DONE, a round trip after the connect returned) and while an earlier one settles
 * (httpasm_quic_update_keys): meanwhile the call runs the connection in 10 ms rounds - taking what
 * comes, sending what is owed, nothing of its own - for up to the connect's timeout_ms (1 s when
 * that was 0). The update sends nothing itself: the next call's packets carry it. Returns 0;
 * -EINVAL for NULL; -EOPNOTSUPP for a client over TCP (TLS 1.3's KeyUpdate is not this call's);
 * -ENOTCONN once the connection is over; the connection's end when it came while waiting (later
 * calls then -ENOTCONN); -ETIMEDOUT when no update was possible in time - footgun: a second update
 * with nothing sent since the first stays refused (its generation has no acknowledged packet yet),
 * so send between updates; or poll's -errno. */
int httpasm_client_update_keys(httpasm_client *client);

/* HTTPS (M2 step 5): httpasm_client_connect, then a TLS 1.3 handshake - or (M3 step 9d) a TLS
 * 1.2 one with a server that speaks no more (the hello offers 1.2 beside 1.3 unless config is
 * HTTPASM_TLS_TLS13_ONLY; httpasm_tls13_version on httpasm_client_tls tells which) - complete
 * before it returns; every request and response after it travels in records (a TLS 1.2 record's
 * 2^14 + 2048 octets of fragment read whole, judged when complete), with httpasm_client_send and
 * httpasm_client_close as on cleartext. A TLS 1.2 server's renegotiation request (HelloRequest)
 * is refused with a warning, the connection going on (RFC 5746 4.4).
 * config: initialized by httpasm_tls13_client_config_init (its memory set), kept by pointer -
 * it must outlive the client and stay as init made it. options (NULL: none): server_name (send
 * it: servers choose their certificate by it), a session to resume (httpasm_client_session's,
 * from an earlier connection to this server - one the engine cannot offer, expired or got
 * under another name, is dropped and the handshake is a full one: httpasm_tls13_resumed tells),
 * ECH configs; read during the call only. 0-RTT is refused (HTTPASM_TLS_RESUME_EARLY_DATA:
 * -EINVAL): this client completes the handshake before its first request. timeout_ms bounds the
 * connect and every read and write of the handshake, as later.
 * The protocol is HTTP/1.1: a configuration with ALPN must let the server choose "http/1.1"
 * (or nothing); a server choosing another protocol it offered (h2) gets close_notify, and the
 * connect fails with -EPROTO.
 * Returns the client, or NULL with *error (error may be NULL): -EINVAL (no address or
 * configuration, one init did not fill, options the engine refuses, 0-RTT asked for, or the
 * random source failed), -EAFNOSUPPORT (a family other than AF_INET and AF_INET6), -ENOMEM, the
 * connect's -errno, -ETIMEDOUT, -ECONNRESET (the server closed during the
 * handshake), -EPROTO, or the TLS failure, -(HTTPASM_ERROR_TLS_ALERT + alert
 * [+ HTTPASM_ERROR_TLS_PEER]), our alert sent before the close.
 * Validation (6f): with a trust store in config, the engine validates the server's chain and
 * holds it to options' identity or server_name - give the URI's host as options' identity
 * (httpasm_identity_host's form) when it is an address or differs from the name sent - and a
 * chain that fails ends the connect with its alert's code (bad_certificate for a name it does
 * not hold, unknown_ca for no path to the store's anchors...). Footgun: WITHOUT a store, the
 * engine proves the server holds the key of the certificate it sent, not who the server is:
 * check httpasm_tls13_peer_certificates on httpasm_client_tls (pin the leaf, or validate its
 * chain yourself) before sending anything the wrong server must not see. ECH a server rejects
 * fails the connect with ech_required's code, and the retry
 * configs go with the connection: a caller that wants them drives the engine itself
 * (httpasm_tls13_ech). Stack: the handshake runs on the calling thread, as deep as the engine
 * goes (an FFDHE group's or RSA signing's frame: about 50 KiB; Brotli certificates: about 60
 * KiB - see the engine's sections).
 * httpasm_client_send over TLS: the idle check before a request takes the records the server
 * may send while idle (NewSessionTicket: saved for httpasm_client_session; KeyUpdate) and keeps
 * its answers for the rest (application data: -EPROTO; close_notify, a FIN or a reset: -ENOTCONN,
 * the request not sent); a body delimited by the close ends only at close_notify - a FIN without it
 * is a truncation (RFC 9112 9.8): -ECONNRESET; a record that fails (a changed octet, the
 * server's alert) fails the call with its TLS code and closes the connection. One met by the idle
 * check has that code before the first answer alone - a server that refuses the client's certificate
 * says so behind the handshake -, and is -ENOTCONN after it. */
httpasm_client *httpasm_client_connect_tls(const httpasm_address *address, uint32_t timeout_ms,
                                           const httpasm_tls13_client_config *config,
                                           const httpasm_tls13_client_options *options,
                                           int *error);

/* The client's TLS state (httpasm_client_connect_tls's), or NULL for a cleartext client or a
 * NULL one: the server's certificates (httpasm_tls13_peer_certificates), whether the engine
 * validated them (httpasm_tls13_peer_verified: with a trust store in the configuration, 6f), the
 * protocol (httpasm_tls13_alpn), the suite and group (httpasm_tls13_negotiated), whether it resumed
 * (httpasm_tls13_resumed). Valid until httpasm_client_close. Footgun: read only - sending,
 * receiving, updating keys or wiping through it breaks the client's records. (M4 step 9) A QUIC
 * client's is its QUIC connection's TLS state (the connection's first member), read the same way;
 * resumed, httpasm_tls13_resumed answers 2 (the session carries the server's leaf). */
const httpasm_tls13_connection *httpasm_client_tls(const httpasm_client *client);

/* The newest session the server's tickets (NewSessionTicket) gave this connection, saved as it
 * came - the next httpasm_client_connect_tls's options.session: returns the octets copied into
 * session; 0 when there is none (none came yet: TLS 1.3's tickets follow the handshake, with or
 * before the first response; or none ever: a configuration without a clock saves none, a server
 * that sends none, a cleartext or NULL client has none); or minus the octets needed when
 * capacity is too small, nothing copied (session may be NULL then). (M3 step 9d) Over TLS 1.2
 * the server's ticket comes inside the handshake (RFC 5077: before its Finished), so the session
 * is here as soon as httpasm_client_connect_tls returns, and an abbreviated handshake's renewed
 * ticket replaces it; offered again, a TLS 1.2 session resumes TLS 1.2 alone (a configuration of
 * HTTPASM_TLS_TLS13_ONLY or one offering ECH drops it: a full handshake). A connection a fatal
 * alert ends - the server's, or ours on what it sent - forgets its session there (zeroed and
 * freed: 0 from then on), either version (RFC 5246 7.2: such a session "MUST NOT be resumed";
 * RFC 9846 6: its ticket PSKs "SHOULD be discarded"); the server's close_notify, or a close
 * without one, keeps it. Footgun: a session holds the resumption secret - keep it as a secret
 * (memory others cannot read; wiped when done); one copied out before a later failure is yours
 * to drop. (M4 step 9) A QUIC client's is httpasm_quic_session_save's - TLS's session with the
 * server's transport parameters and version, for the next httpasm_client_connect_quic of this
 * server - saved as each ticket comes (a session past 64 KiB is not kept); a connection a TLS
 * alert ended forgets it as over TCP. */
int64_t httpasm_client_session(const httpasm_client *client, uint8_t *session, size_t capacity);

/* ------------------------------------------------------------------------------------------
 * Fetching what certificates name (M3 step 7d, Linux): a CRL from a CRL distribution point
 * (RFC 5280 4.2.1.13), a certificate from an authority information access' caIssuers (4.2.2.1),
 * an OCSP response from its responder (RFC 6960 A.1, RFC 9919 6) - over http (httpasm_url_read's
 * URIs), with the client above: one connection, one request, closed after. Blocking: the calling
 * thread waits for the network (an event loop's thread should not fetch).
 * Footgun: the URI is the certificate's, and anyone can write a certificate - a peer's chain
 * chooses what gets fetched. So the fetch connects only to addresses the IANA IPv4
 * Special-Purpose Address Registry (RFC 6890) calls globally reachable, unless the options' flags
 * open loopback, link-local or the private ranges; 0.0.0.0/8, multicast and 240/4 never. The
 * address judged is the one connected to, after resolution, whatever the name's form
 * ("localhost", "2130706433" and "0x7f.1" all resolve to loopback). It reads at most capacity
 * octets of body (and a head's room), ends by total_ms, follows no redirect, uses no proxy.
 * ------------------------------------------------------------------------------------------ */

/* A name resolver: at most capacity IPv4 addresses of host (a reg-name as httpasm_url_read found
 * it, NUL-terminated; never an IPv4address, which the fetch takes as it is) into addresses,
 * network byte order; returns how many (0: none), or a negative value when the name does not
 * resolve. context: the options' own. Called on the fetching thread, before any connect. */
typedef int (*httpasm_resolver)(void *context, const char *host, uint32_t *addresses,
                                uint32_t capacity);

/* The default resolver: getaddrinfo(host, AF_INET, SOCK_STREAM) - /etc/hosts, then DNS as
 * nsswitch.conf says - each IPv4 address once, in getaddrinfo's order. Returns the count, or
 * getaddrinfo's EAI_* code (negative). context is unused. Footgun: getaddrinfo takes no timeout
 * and nothing can cut it short: resolv.conf's (5 s a try, 2 tries by default) bound it, so a
 * fetch can outlast its total_ms by them (it fails with -ETIMEDOUT after); a caller that needs a
 * hard bound plugs in a resolver of its own. */
int httpasm_resolve(void *context, const char *host, uint32_t *addresses, uint32_t capacity);

#define HTTPASM_FETCH_TIMEOUT_MS        5000    /* the default timeout_ms */
#define HTTPASM_FETCH_TOTAL_MS          10000   /* the default total_ms */

/* httpasm_fetch_options.flags: the ranges a fetch may connect to beyond the globally reachable
 * addresses, and the request's own asks. Any other bit is refused (-EINVAL). */
#define HTTPASM_FETCH_ALLOW_LOOPBACK    0x0001  /* 127.0.0.0/8 */
#define HTTPASM_FETCH_ALLOW_PRIVATE     0x0002  /* 10/8, 100.64/10, 172.16/12, 192.168/16, and the
                                                   registry's other non-global unicast: 192.0.0/24,
                                                   192.0.2/24, 192.88.99/24, 198.18/15,
                                                   198.51.100/24, 203.0.113/24 */
#define HTTPASM_FETCH_ALLOW_LINK_LOCAL  0x0004  /* 169.254.0.0/16 - where clouds' metadata services
                                                   answer: open it only where a responder lives */
#define HTTPASM_FETCH_NO_CACHE          0x0010  /* send Cache-Control: no-cache and Pragma: no-cache:
                                                   for a fetch again after a stale response (RFC
                                                   9919 7.2 forbids them otherwise) */

/* Whether the fetch's policy lets it connect to address (network byte order) under flags'
 * HTTPASM_FETCH_ALLOW_* bits: 1 or 0 - the one judge httpasm_fetch asks, for a caller that holds
 * its own connections (or a resolver's answers) to the same rule. */
int httpasm_fetch_address_allowed(uint32_t address, uint32_t flags);

/* How a fetch reaches a URI (32 octets). NULL options, or zero fields, take the defaults. */
typedef struct httpasm_fetch_options {
    httpasm_resolver resolver;      /* NULL: httpasm_resolve */
    void *context;                  /* the resolver's */
    uint32_t timeout_ms;            /* each connect and each wait; 0: HTTPASM_FETCH_TIMEOUT_MS */
    uint32_t total_ms;              /* the whole fetch, resolution included; 0: _TOTAL_MS */
    uint32_t flags;                 /* HTTPASM_FETCH_* */
    uint32_t reserved;              /* 0 (else -EINVAL) */
} httpasm_fetch_options;

#define HTTPASM_FETCH_RESULT_NO_STORE   0x0001  /* the response's Cache-Control said no-store */
#define HTTPASM_FETCH_RESULT_NO_CACHE   0x0002  /* ... no-cache (qualified or not) */
#define HTTPASM_FETCH_RESULT_POST       0x0004  /* httpasm_ocsp_fetch sent POST (GET otherwise) */

/* What a fetch did (32 octets), written whole on every answer. max_age is the response's
 * Cache-Control max-age less its Age (RFC 9111: the first max-age; an invalid one 0, stale; past
 * 2^31, 2^31; 0 at least), -1 without one - caching guidance only: a CRL's or an OCSP response's
 * own nextUpdate decides (RFC 9919 8.5). */
typedef struct httpasm_fetch_result {
    uint64_t length;                /* the body's octets in out (0 unless the fetch returned it) */
    int64_t max_age;                /* seconds, or -1 */
    uint32_t address;               /* the address connected to, or the last tried (network
                                       order); 0 when none was */
    uint16_t status;                /* the response's status, 0 before one came */
    uint16_t port;                  /* the port connected to, or the last tried */
    uint32_t flags;                 /* HTTPASM_FETCH_RESULT_* */
    uint32_t reserved;
} httpasm_fetch_result;

/* The fetch's own failures, negated - above every errno, apart from the rule (HTTPASM_ERROR_RULE)
 * and TLS (HTTPASM_ERROR_TLS_ALERT) codes. */
#define HTTPASM_ERROR_FETCH_URI         0x2001  /* no http URI (httpasm_url_read's -1) */
#define HTTPASM_ERROR_FETCH_UNSUPPORTED 0x2002  /* a URI the library does not fetch (its -2:
                                                   https, ldap, an IP-literal...) */
#define HTTPASM_ERROR_FETCH_RESOLVE     0x2003  /* the name resolved to no IPv4 address */
#define HTTPASM_ERROR_FETCH_REFUSED     0x2004  /* every address of the name is one the policy
                                                   refuses: nothing was connected to */
#define HTTPASM_ERROR_FETCH_STATUS      0x2005  /* a status other than 200 (result.status) */

/* GETs an http URI: a CRL (a CRL distribution point's: RFC 5280 4.2.1.13 wants one DER CRL
 * there), a certificate or a certs-only CMS message (a caIssuers': 4.2.2.1) - with Host the URI's
 * authority octet for octet (RFC 9112 3.2: "h", "h:80", "h:0080" as written) and Connection:
 * close; the URI's fragment is not sent, an empty path goes as "/". The body of a 200
 * response is copied to out; returns its octets. Nothing checks what the body holds: the reader
 * of its kind does (httpasm_crl_store_add, httpasm_certificate_read). Failures: -EINVAL (options
 * with a flag unknown or reserved set; out NULL with capacity > 0), -HTTPASM_ERROR_FETCH_*,
 * -ETIMEDOUT (total_ms passed: in resolution, a connect, the request or the response), -EMSGSIZE
 * (a body past capacity), httpasm_client_connect's -errno (the last address tried:
 * -ECONNREFUSED...), and httpasm_client_send's (-ECONNRESET, an invalid response's
 * -(HTTPASM_ERROR_RULE + rule)). result (NULL: not wanted) is written whole on every answer. */
int64_t httpasm_fetch(const httpasm_fetch_options *options, const uint8_t *uri, size_t length,
                      uint8_t *out, size_t capacity, httpasm_fetch_result *result);

/* Sends an OCSPRequest (httpasm_ocsp_request_write's) to a responder's URI (AIA's id-ad-ocsp) as
 * RFC 9919 6 says: GET when the whole URL - the URI's scheme and authority as written, its path, a
 * "/" unless the path ends in one, and the request's base64 (RFC 4648 4) with "+", "/" and "="
 * percent-encoded - is 255 octets or fewer (caches can answer it); POST with Content-Type:
 * application/ocsp-request otherwise, or to a URI with a query (the encoding cannot follow one).
 * The body of a 200 response is copied to out (an OCSPResponse for httpasm_ocsp_response_read);
 * returns its octets. Failures: httpasm_fetch's, and -EINVAL for a request NULL or empty. */
int64_t httpasm_ocsp_fetch(const httpasm_fetch_options *options, const uint8_t *uri, size_t length,
                           const uint8_t *request, size_t request_length, uint8_t *out,
                           size_t capacity, httpasm_fetch_result *result);

/* ------------------------------------------------------------------------------------------
 * Online verification (M3 step 7d, Linux): path building that fetches what its verdict lacks.
 * httpasm_chain_verify answers from what it is given; httpasm_chain_verify_online, while the
 * verdict is one a fetch could change, fetches that and searches again:
 *   - HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN on a certificate (nothing determined its status): its
 *     issuer's OCSP responder first (the certificate's authority information access, id-ad-ocsp:
 *     RFC 9919 4.1), then its CRL distribution points' CRLs (each fullName's http URIs, and its
 *     freshestCRL's, in turn);
 *   - HTTPASM_PATH_ERROR_UNTRUSTED on a certificate (its issuer is nowhere): its caIssuers' http
 *     URIs - one DER certificate, or a certs-only CMS message (httpasm_pkcs7_certificates) - whose
 *     certificates join the list it searches;
 * until the verdict stands, nothing is left to try, or the verification's fetches run out. What
 * it fetches is kept in the online object's cache (RFC 9919 7.1: a client MUST cache the
 * authoritative responses) until it expires - a CRL at its nextUpdate, an OCSP response at its
 * single responses' earliest nextUpdate (a response without one is refused, RFC 9919 5, never
 * kept), a CA's certificates a day after the fetch; each earlier when the response's
 * Cache-Control max-age says so - and shared by every verification on the object, on
 * any threads at once (a reader-writer lock: validations read the cache, adding writes it, no lock
 * is held while fetching). Fresh means fresh at the verification's own time (options->time).
 * Footgun: a CRL, once in the cache's store, is consulted by every search until its own nextUpdate
 * passes (path validation judges that) or it leaves (for room, or replaced): a max-age on it only
 * bounds when its URI is fetched again for a certificate the store could not decide - a CA that
 * publishes CRLs more often than their nextUpdate says is heard at that nextUpdate.
 * Blocking: a verification that fetches waits for the network; HTTPASM_ONLINE_CACHED keeps an
 * object (an event loop's) to its cache alone.
 * Footgun: what is fetched is chosen by the peer's certificates. The fetch options' address
 * policy bounds where a fetch may connect, max_fetches how many fetches one verification makes,
 * max_body what each may bring. And the fetches are plain http (RFC 5280's choice): anyone on the
 * path can answer them. A forged answer never makes a verdict wrong - signatures are verified
 * where an answer is used - but kept as fresh it would shut the genuine one out for as long as
 * it claimed. So an answer a verification took for a certificate stays in the cache only when the
 * search after it decided that certificate (its status determined, its issuer found); one that
 * decided nothing - forged, unauthorized, out of scope, "unknown" - is dropped at once.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_online httpasm_online;   /* opaque: the cache, its lock, the settings */

/* httpasm_online_options.flags: what the verifications on the object may fetch. */
#define HTTPASM_ONLINE_NO_OCSP          0x0001  /* never ask a responder */
#define HTTPASM_ONLINE_NO_CRLS          0x0002  /* never fetch a CRL */
#define HTTPASM_ONLINE_NO_ISSUERS       0x0004  /* never fetch a missing issuer */
#define HTTPASM_ONLINE_CACHED           0x0008  /* never fetch at all: what the cache holds alone */

#define HTTPASM_ONLINE_MAX_OCTETS       (64u << 20) /* the default max_octets: 64 MiB */
#define HTTPASM_ONLINE_MAX_BODY         (16u << 20) /* the default max_body: 16 MiB (a large CA's
                                                       CRL takes a few) */
#define HTTPASM_ONLINE_MAX_FETCHES      4       /* the default max_fetches */
#define HTTPASM_ONLINE_SMALL_MAX        65536   /* an OCSP response's or a caIssuers body's octets,
                                                   at most (max_body bounds CRLs) */
#define HTTPASM_ONLINE_ISSUERS          4       /* the certificates one verification may add to
                                                   the list it was given */
#define HTTPASM_ONLINE_CERTIFICATE_MAX  16384   /* each one's octets, at most */

/* The online object's settings (64 octets, struct id 75). NULL options, or zero fields, take the
 * defaults. */
typedef struct httpasm_online_options {
    httpasm_fetch_options fetch;        /* every fetch's: the resolver, the timeouts, the address
                                           policy (its HTTPASM_FETCH_ALLOW_* flags) */
    uint64_t max_octets;                /* the cache's bodies' octets, at most (0: 64 MiB); past
                                           it the entries fetched longest ago go first */
    uint32_t max_body;                  /* one fetched CRL's octets, at most (0: 16 MiB) */
    uint32_t max_fetches;               /* one verification's fetches, at most (0: 4) */
    uint32_t flags;                     /* HTTPASM_ONLINE_* */
    uint32_t reserved[3];               /* 0 */
} httpasm_online_options;

/* A new online object, its cache empty (malloc'd). NULL with *error (when error is not NULL):
 * -EINVAL - options' reserved fields or an unknown flag, the fetch options' reserved field or an
 * unknown flag, a max_body past max_octets - or -ENOMEM (the object, or its lock). */
httpasm_online *httpasm_online_create(const httpasm_online_options *options, int *error);

/* Frees the object and everything it cached. No verification may be running on it (footgun: one
 * that is reads freed memory). NULL does nothing. */
void httpasm_online_destroy(httpasm_online *online);

/* What an online object's cache holds and has done (56 octets, struct id 76). The memory it holds
 * is octets (the bodies, the CRLs' DER among them, max_octets at most) and room (the CRLs' store,
 * which also indexes their entries - 32 octets an entry - and keeps twice what they need, so that
 * later CRLs are added in place): room is not bounded by max_octets. */
typedef struct httpasm_online_stats {
    uint64_t entries;                   /* the entries held: CRLs, OCSP responses, caIssuers bodies */
    uint64_t octets;                    /* their bodies' octets */
    uint64_t fetches;                   /* fetches made by every verification so far */
    uint64_t dropped;                   /* entries dropped: deciding nothing, replaced, expired, or
                                           past max_octets */
    uint64_t searches;                  /* searches made by every verification so far (each one
                                           httpasm_chain_verify: a verification's cost is mostly
                                           its searches') */
    uint64_t crls;                      /* the CRLs in the cache's store - each one a CRL entry's */
    uint64_t room;                      /* the store's room in octets (malloc'd when the store was
                                           last rebuilt: twice what its CRLs needed then, 1 MiB at
                                           least - later CRLs added in place; 0 with no CRL) */
} httpasm_online_stats;

/* The object's numbers now, into stats (a snapshot: other threads may change them the next
 * moment). */
void httpasm_online_stats_get(httpasm_online *online, httpasm_online_stats *stats);

/* The work room httpasm_chain_verify_online needs over count received certificates:
 * httpasm_chain_work(count + HTTPASM_ONLINE_ISSUERS, HTTPASM_CHAIN_MAX at most), the fetched
 * issuers' copies (HTTPASM_ONLINE_ISSUERS of HTTPASM_ONLINE_CERTIFICATE_MAX octets) and the
 * verification's own lists; SIZE_MAX for a count of 0 or past HTTPASM_CHAIN_MAX. */
size_t httpasm_online_work(size_t count);

/* httpasm_chain_verify with the online object's cache consulted and, while the verdict is one a
 * fetch could change, fetching (this section's header). Before its first search, the cache's OCSP
 * responses for each received certificate under the issuer it most likely has - the next
 * certificate in the list when that one's subject is its issuer name, octet for octet, and the
 * trust store's anchors of that name - join the responses judged: a verification whose answers the
 * cache holds searches once (a list in another order costs a search more a certificate whose
 * issuer is not next to it). (7d3) The end entity is left out of that when options->revocation
 * gives responses: they speak for it (a TLS peer's staple), and the cache's newer response would
 * take its word - the cache's joins only when they leave its status undetermined, so path.ocsp
 * names the caller's response whenever one decided. options->revocation is taken as
 * httpasm_chain_verify takes it - its CRLs, flags and responses (a stapled one) - with the cache's
 * CRLs (as its more_crls, which must be NULL) and responses beside them; under
 * HTTPASM_REVOCATION_SOFT the searches judge hard - so an undetermined status is still fetched for -
 * and, when the last one's verdict is HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN, one more judges soft.
 * Footgun: that is stricter than httpasm_chain_verify under SOFT, which judges every path soft - a
 * verdict determined otherwise (the first path to reach an anchor REVOKED, say) is the answer here
 * even when another path stands whose status is only undetermined, a path httpasm_chain_verify
 * would take. Returns as httpasm_chain_verify: 0 valid; -1 not, result->path saying why
 * after the last search; -2 refused - work_size below httpasm_online_work(count), online, store,
 * certificates, lengths, options or work NULL, options->revocation's more_crls set, or a
 * revocation block httpasm_chain_verify refuses (the verdict HTTPASM_PATH_ERROR_WORK, its index
 * -1; result NULL: -2 and nothing written). A count of 0 or past HTTPASM_CHAIN_MAX is
 * httpasm_chain_verify's LENGTH, nothing fetched. The result's order may name certificates past
 * count - issuers the verification fetched, copied into the work room (the path's policies may
 * point into them: they hold while the room does) - and path.ocsp a response past the caller's
 * ocsp_count (one the cache held: an index alone - the response stays the cache's, which may drop
 * it the moment the call returns). Blocking while it fetches. Needs about 20.5 KiB of stack:
 * httpasm_trust_store_query's 20 KiB under this function's frames when it looks for the anchors
 * of a certificate's issuer name before the first search (a long name's canonical form; the
 * fixtures' short ones take 14,104 octets there - tests/native/stack), httpasm_crl_store_add's 14
 * KiB when a fetched CRL joins the store (14,568 measured; 16 more since 7d3b's staple slot in
 * this function's frame), httpasm_chain_verify's 12.5 KiB in its searches. */
int httpasm_chain_verify_online(httpasm_chain_result *result, httpasm_online *online,
                                const httpasm_trust_store *store, const uint8_t *const *certificates,
                                const size_t *lengths, size_t count,
                                const httpasm_path_options *options, void *work, size_t work_size);

/* httpasm_chain_verify_online in httpasm_chain_verify_fn's shape (7d3): a TLS configuration's
 * verify - verify_context the online object, verify_room httpasm_online_work(chain_max) - so the
 * engine fetches what its verdict on the peer's chain lacks. online first, the rest as
 * httpasm_chain_verify_online takes them; its answers. */
int httpasm_online_verify(void *online, httpasm_chain_result *result,
                          const httpasm_trust_store *store, const uint8_t *const *certificates,
                          const size_t *lengths, size_t count, const httpasm_path_options *options,
                          void *work, size_t work_size);

/* (7d3b) The OCSP response a server staples for its own certificate (RFC 6066 8, as RFC 9846
 * 4.5.1.1 carries it in the end entity's CertificateEntry: a configuration's ocsp[0], 7c): its
 * chain - the end entity first, as it sends it - judged through the online object at time, the end
 * entity's status alone and hard (HTTPASM_REVOCATION_END_ENTITY), so its responder is asked (the
 * cache's fresh answer first; the CRLs only when the object fetches them and no response decides),
 * and the OCSPResponse whose word that status took copied into out by the search that decided,
 * under the cache's lock: the copy is the caller's whatever the cache does next. store holds the
 * anchor the chain must reach - the server's root, or its issuer alone (the end entity's status is
 * judged under an anchor's certificate as under a received issuer's). No purpose, flags or
 * policies are asked of the chain: the staple concerns its status, not its role.
 * Returns the response's octets; -1 when there is nothing to staple - the chain is not valid
 * (result->path says why: REVOKED, the responder says so - not a certificate to serve;
 * REVOCATION_UNKNOWN, no responder answered; UNTRUSTED ...) or it is valid and no response decided
 * the end entity's status (a CRL did, or it is exempt: RFC 9608's noRevAvail; result->path.error 0
 * then); -2 refused as httpasm_chain_verify_online refuses (result NULL: nothing written), or out
 * NULL with a capacity; -EMSGSIZE when the response is longer than capacity (nothing copied: a
 * room of HTTPASM_TLS_STAPLE_MAX octets always holds one a configuration takes). With a response,
 * *expires (when expires is not NULL) is the second the cache stops serving it fresh - its
 * nextUpdate, or sooner under the responder's max-age (RFC 9919 7.1): call again by then.
 * Footgun: a staple is only as fresh as the configuration holding it - a server initializes a new
 * configuration with the new response (7c copies it at init) before the old one's nextUpdate, as
 * for a new certificate; a client ends the handshake bad_certificate_status_response on a stale
 * one. Blocking while it fetches; work_size httpasm_online_work(count) at least; its stack is
 * httpasm_chain_verify_online's and a 152-octet frame (14,216 octets measured with the fixtures'
 * PKI, the leaf's response fetched: tests/native/stack). */
int64_t httpasm_online_staple(httpasm_online *online, httpasm_chain_result *result,
                              const httpasm_trust_store *store, const uint8_t *const *certificates,
                              const size_t *lengths, size_t count, int64_t time, uint8_t *out,
                              size_t capacity, int64_t *expires, void *work, size_t work_size);

/* ------------------------------------------------------------------------------------------
 * SOCKS, a client's side (M5's client, C5): the handshake that opens a tunnel to an origin
 * through a SOCKS server, sans-I/O: httpasm_socks_write gives the message that is due, and
 * httpasm_socks_read takes the answer to it. SOCKS 5 is RFC 1928, with RFC 1929's user name and
 * password; SOCKS 4 and 4a have no RFC, and are read as their author published them
 * (SOCKS4.protocol and SOCKS4A.protocol, Ying-Da Lee).
 *
 * The caller connects to the server and then, until state is HTTPASM_SOCKS_OPEN:
 *   1. calls httpasm_socks_write and sends what it wrote, all of it;
 *   2. receives, and calls httpasm_socks_read with all it has of the answer, until that is
 *      not 0: octets of the answer (drop them; more may be behind them only once the tunnel is
 *      open, and are then the origin's), or an error, after which the connection is of no use.
 * One message at a time: a server may lose what comes before it answered (microsocks does).
 *
 * Who resolves the origin's name: the server, with SOCKS 5 and 4a. SOCKS 4 connects to IPv4
 * addresses alone, and IPv6 ones are SOCKS 5's.
 *
 * Footgun: SOCKS encrypts nothing. SOCKS 5's user name and password go to the server in the
 * clear (RFC 1929 3), and what the tunnel carries is as open as it was. What the caller holds
 * of them after the message is sent - out, too - is the caller's to wipe.
 * ------------------------------------------------------------------------------------------ */

/* One handshake (40 octets, struct id 119): where to and as whom, the caller's, and how far it is, the library's.
 * What it points to must stay as it is until the tunnel is open. */
typedef struct httpasm_socks {
    const uint8_t *host;                /* the origin: a name of visible ASCII but ":" (an internationalized one's
                                           A-labels); an IPv4 address; an IPv6 one, bare or in brackets, without
                                           a zone */
    const uint8_t *user;                /* SOCKS 5's user name, offered beside no authentication at all: the
                                           server chooses; SOCKS 4's and 4a's user id. NULL: none */
    const uint8_t *password;            /* SOCKS 5's; NULL: none */
    uint32_t host_length;               /* 1 to 255 for a name */
    uint32_t user_length;               /* 255 at most; 0: none */
    uint32_t password_length;           /* 255 at most; 0 for SOCKS 4 and 4a, and without a user name */
    uint16_t port;                      /* the origin's, in host byte order; not 0 */
    uint8_t version;                    /* HTTPASM_SOCKS_5, HTTPASM_SOCKS_4 or HTTPASM_SOCKS_4A */
    uint8_t state;                      /* 0 to begin with; HTTPASM_SOCKS_OPEN: the tunnel is open; every other
                                           value is the library's own */
} httpasm_socks;

#define HTTPASM_SOCKS_4            4
#define HTTPASM_SOCKS_5            5
#define HTTPASM_SOCKS_4A           0x4A
#define HTTPASM_SOCKS_OPEN         6    /* httpasm_socks.state */
#define HTTPASM_SOCKS_MESSAGE_MAX  520  /* the longest message there is: room for it fits every one */

/* The message that is due, into out[0..capacity): its octets, its answer due next; 0: none is due - an answer is, or
 * the tunnel is open, or the server refused; -1: refused, nothing to send, the handshake where it was: a version not
 * known, a port of 0, a host that is no name and no address or none this version can ask for (a name or an IPv6
 * address over SOCKS 4, an IPv6 one over 4a), a length past 255, a password for SOCKS 4 or 4a or without a user name,
 * a user id with a NUL in it for SOCKS 4 or 4a - or too little room. The first call judges all but the room, before
 * anything is sent: a handshake that began can only fail at the server's end. */
int httpasm_socks_write(httpasm_socks *socks, uint8_t *out, size_t capacity);

/* The answer that is due, in[0..length) of it so far. Returns its octets once it is whole: a message is due, or the
 * tunnel is open (state); 0: it is not whole yet - call again with all of it and more behind -, or none is due; or below 0,
 * the server refused or is none: -(HTTPASM_ERROR_PROXY_SOCKS5 + reply), -(HTTPASM_ERROR_PROXY_SOCKS4 + result),
 * -(HTTPASM_ERROR_PROXY_SOCKS_METHOD + method), -(HTTPASM_ERROR_PROXY_SOCKS_USER + status) or
 * -HTTPASM_ERROR_PROXY_SOCKS_ANSWER, each told as soon as its octet is there. Close the connection then. */
int httpasm_socks_read(httpasm_socks *socks, const uint8_t *in, size_t length);

/* ------------------------------------------------------------------------------------------
 * Redirects (M5's client, C5): where an answer sends a client next (RFC 9110 15.4), and a URI
 * reference resolved against its base (RFC 3986 5). Neither sends anything, allocates anything
 * or keeps anything: a program asks after each 3xx, and makes the next request of the answer.
 * ------------------------------------------------------------------------------------------ */

/* The room httpasm_uri_resolve and httpasm_redirect_next ask for, whatever comes out: every octet of the two texts
 * may become three (an octet no URI holds, percent-encoded), and four are added at most. */
#define HTTPASM_URI_ROOM(base_length, reference_length) \
    (3 * ((size_t)(base_length) + (size_t)(reference_length)) + 4)

/* reference[0..reference_length), a URI reference - what a Location, a Link or a page says -, resolved against
 * base[0..base_length), an absolute URI, into out: RFC 3986's transform (5.2.2), dot segments removed (5.2.4), its
 * fragment the reference's own. A reference with a scheme needs no base (NULL, 0). Returns the result's octets, not
 * NUL-terminated, and what lies behind them in out means nothing; -1 when neither text has a scheme, or one is 4 GiB or
 * longer; -2 when capacity is less than HTTPASM_URI_ROOM of the two lengths, whatever the result would have needed. out
 * must not overlap the texts.
 * What no grammar allows is read, never refused:
 *   - whitespace round the reference is no part of it;
 *   - an octet no URI may hold - a control, a space, one of < > \ ^ ` { | } and DQUOTE, anything past 0x7E - is
 *     percent-encoded, each octet by itself, as browsers do it: a letter of UTF-8, or of Latin-1, becomes its own
 *     octets' escapes (.NET's Uri, given Latin-1 octets as a string, writes the two octets such a letter has in
 *     UTF-8). Browsers leave a few as they are, which .NET's Uri encodes too: "|" in a path, \ ^ ` { | } in a query;
 *   - a "%" that starts no escape becomes "%25", as .NET's Uri has it (browsers send it as it is, which no
 *     request-target may hold);
 *   - "[", "]" and a second "#" stay as they are: they are reserved, and to encode one would name another resource;
 *   - in an http or https URI a "\" before the query is a "/", and "http:g" on an http base is "g" (5.2.2's lenient
 *     parser);
 *   - "%2e" is a "." where dot segments are looked for.
 * The scheme comes out in lower case; nothing else is normalized, and nothing is said of what the result is: its host
 * may be none, its scheme any. */
int64_t httpasm_uri_resolve(uint8_t *out, size_t capacity, const uint8_t *base, size_t base_length,
                            const uint8_t *reference, size_t reference_length);

/* httpasm_redirect.flags: the content of the request that was answered. */
typedef enum httpasm_redirect_flags {
    HTTPASM_REDIRECT_CONTENT = 1,       /* it had content, be it empty */
    HTTPASM_REDIRECT_CONTENT_ONCE = 2   /* which cannot be sent a second time: it came from a stream that is
                                           read. Means nothing without HTTPASM_REDIRECT_CONTENT */
} httpasm_redirect_flags;

/* httpasm_redirect.next_flags: the next request. */
typedef enum httpasm_next_flags {
    HTTPASM_NEXT_SECURE = 1,            /* it goes over https */
    HTTPASM_NEXT_CROSSES = 2,           /* to another origin than the answered request's: another scheme, host or
                                           port */
    HTTPASM_NEXT_RESEND = 4,            /* with the content again */
    HTTPASM_NEXT_BARE = 8,              /* it became a GET: without content, nor the fields that describe one */
    HTTPASM_NEXT_ENCODED_HOST = 16      /* its host holds percent-encodings: a name in UTF-8 that must become its
                                           A-labels (IDNA) before it can be looked up. Decoded it holds no
                                           delimiter, space or control. .NET's Uri does not parse such a host;
                                           decode it first */
} httpasm_next_flags;

/* What httpasm_redirect_next answers: HTTPASM_REDIRECT_FOLLOW, or why the answer is the caller's own. When several
 * reasons hold, what the Location is comes before what the request may do: another scheme, a user, no place, a
 * downgrade, content that is spent, the limit. */
typedef enum httpasm_redirect_answer {
    HTTPASM_REDIRECT_NONE = 0,          /* no redirect: another status than 300, 301, 302, 303, 307 and 308, no
                                           Location or an empty one, a CONNECT */
    HTTPASM_REDIRECT_FOLLOW = 1,        /* the next request is in the structure */
    HTTPASM_REDIRECT_MALFORMED = 2,     /* the Location names no place: no host; one that no host can be, or that
                                           hides behind percent-encodings what none may hold ("a.example%2F.b");
                                           port 0, or none that exists */
    HTTPASM_REDIRECT_SCHEME = 3,        /* another scheme than http and https */
    HTTPASM_REDIRECT_USERINFO = 4,      /* a user before its host ("https://bank.example@evil.example/"), which is
                                           an error in what a server sends (RFC 9110 4.2.4) */
    HTTPASM_REDIRECT_DOWNGRADE = 5,     /* from https to http */
    HTTPASM_REDIRECT_SPENT = 6,         /* the content would have to go again, and cannot */
    HTTPASM_REDIRECT_LIMIT = 7          /* .most were followed for this request already */
} httpasm_redirect_answer;

/* As many redirects are followed for one request unless the caller says otherwise: .NET's MaxAutomaticRedirections. */
#define HTTPASM_REDIRECT_MOST 50

/* One redirect (88 octets; struct id 110): what httpasm_redirect_next is told of a request and its answer, and what
 * it says of the next request. The caller fills the first half, the function the second. */
typedef struct httpasm_redirect {
    const uint8_t *uri;                 /* in: the URI the answered request was sent for, absolute, http or https,
                                           with the fragment the caller's own URI had: the next one inherits it */
    const uint8_t *location;            /* in: the answer's Location - the first, when it has several -, or NULL */
    uint8_t *next;                      /* in: the room for the next URI; overlaps neither text, and what lies behind
                                           the URI in it means nothing */
    uint32_t uri_length;
    uint32_t location_length;
    uint32_t next_capacity;             /* in: HTTPASM_URI_ROOM(uri_length, location_length) at least */
    uint32_t flags;                     /* in: httpasm_redirect_flags */
    uint16_t status;                    /* in: the answer's */
    uint16_t method;                    /* in: the request's HTTPASM_METHOD_*, 0 for any other */
    uint32_t followed;                  /* in: the redirects followed for this request before this one */
    uint32_t most;                      /* in: as many are followed; 0: HTTPASM_REDIRECT_MOST */
    uint32_t next_length;               /* out, from here on: the next URI's octets, in next. Told with
                                           _MALFORMED, _SCHEME and _USERINFO too, as httpasm_uri_resolve has it */
    uint32_t next_flags;                /* httpasm_next_flags */
    uint16_t next_method;               /* HTTPASM_METHOD_GET, or method again (0: the same other one) */
    uint16_t next_port;                 /* host byte order: the URI's, or its scheme's own */
    uint32_t authority;                 /* offsets into next: the value of the next Host field - the host, and the
                                           port where it is not the scheme's own - ... */
    uint32_t authority_length;
    uint32_t host_length;               /* ... whose first octets are the host, an IPv6 address in its brackets */
    uint32_t target;                    /* the path and the query: the next request-target */
    uint32_t target_length;
    uint32_t reserved;                  /* zero */
} httpasm_redirect;

/* What follows an answer: a httpasm_redirect_answer; -1 when uri is no http or https URI with a host, -2 when
 * next_capacity is too small - the caller's mistakes both, never a server's. With HTTPASM_REDIRECT_FOLLOW, and with
 * _DOWNGRADE, _SPENT and _LIMIT for a program that decides otherwise, the next request is told whole:
 *   - its URI: the Location resolved against uri (httpasm_uri_resolve), with uri's fragment when it names none (RFC
 *     9110 10.2.2), in http's normal form (4.2.3): the host in lower case, no default port, "/" for no path;
 *   - its method: GET after 303 to anything but GET and HEAD, and after 300, 301 and 302 to a POST; the request's own
 *     otherwise, always after 307 and 308;
 *   - the content again when the method stayed (HTTPASM_NEXT_RESEND);
 *   - which of the request's fields go along: httpasm_redirect_keeps.
 * Footgun: a redirect to another origin (HTTPASM_NEXT_CROSSES) after 307 or 308 carries the content there, as the RFC
 * wants; a program whose content is not for everybody looks at that flag before it sends. */
int httpasm_redirect_next(httpasm_redirect *redirect);

/* Whether a field of the answered request - its name[0..length), in any case - goes with the next one: 1 or 0, by
 * next_flags of a redirect that httpasm_redirect_next answered HTTPASM_REDIRECT_FOLLOW for (RFC 9110 15.4's list).
 * Left behind are
 *   - always: Authorization and Proxy-Authorization, which whoever holds the credentials adds again where they are
 *     due;
 *   - to another origin: Host, Cookie, Referer and Origin;
 *   - with a request that became a GET: Content-* and what else describes content - Digest, Repr-Digest,
 *     Last-Modified, Transfer-Encoding, Trailer, Expect.
 * What a client makes anew for each request - Host, Cookie, Content-Length, Transfer-Encoding - it leaves out before
 * it asks.
 * Footgun: a field of the program's own goes along to whatever origin comes next. A secret in one that nobody else
 * knows to be a secret (an X-Api-Key) is the caller's to hold back when HTTPASM_NEXT_CROSSES is set. */
int httpasm_redirect_keeps(const httpasm_redirect *redirect, const uint8_t *name, size_t length);

/* ------------------------------------------------------------------------------------------
 * Cookies (M5's client, C5): RFC 6265 as a user agent does it. The grammar (httpasm_cookie_*)
 * reads, allocates nothing and keeps nothing; a store (httpasm_cookies_*) takes each Set-Cookie
 * value that comes and says which Cookie value goes with a request, for any number of threads at
 * once. Every time is the caller's: ms since 1970-01-01T00:00:00Z.
 * ------------------------------------------------------------------------------------------ */

/* HTTPASM_COOKIE_*: what is said of a cookie (httpasm_cookie.flags), and of a request that asks for cookies
 * (httpasm_cookie_request.flags: HTTPASM_COOKIE_SECURE alone). */
typedef enum httpasm_cookie_flags {
    HTTPASM_COOKIE_PERSISTENT = 1,      /* it has a lifetime of its own (Max-Age or Expires): expires says until
                                           when. Without it a cookie lasts until its session ends, whenever that
                                           is: httpasm_cookies_clear(cookies, HTTPASM_COOKIES_SESSION) */
    HTTPASM_COOKIE_SECURE = 2,          /* sent over https alone; of a request: it goes over https */
    HTTPASM_COOKIE_HTTP_ONLY = 4,       /* not for a page's scripts: told, for whoever has any */
    HTTPASM_COOKIE_HOST_ONLY = 8,       /* for the host in domain alone, not for those below it */
    HTTPASM_COOKIE_SAME_SITE = 0x30,    /* the SameSite attribute, one of the three below; 0: none, or one that is
                                           unknown. Told, never judged: whether a request is a site's own is
                                           known to who has a page open, and a library has none */
    HTTPASM_COOKIE_SAME_SITE_LAX = 0x10,
    HTTPASM_COOKIE_SAME_SITE_STRICT = 0x20,
    HTTPASM_COOKIE_SAME_SITE_NONE = 0x30,
    HTTPASM_COOKIE_FLAGS = 0x3F         /* all of them */
} httpasm_cookie_flags;

/* The last date a cookie's times reach, 9999-12-31T23:59:59.999Z: the expiry of one without a lifetime, and of one
 * whose Max-Age passes it. */
#define HTTPASM_COOKIE_NEVER INT64_C(253402300799999)

/* A cookie (80 octets; struct id 112): what a Set-Cookie value says of one (httpasm_cookie_read), one that a program
 * gives (httpasm_cookies_set), one that a store tells (httpasm_cookies_list). The texts are not NUL-terminated. */
typedef struct httpasm_cookie {
    const uint8_t *name;
    const uint8_t *value;               /* quotes, when it has them, included: they are part of it */
    const uint8_t *domain;              /* without a "." before it */
    const uint8_t *path;                /* NULL: none is given */
    uint32_t name_length;
    uint32_t value_length;
    uint32_t domain_length;             /* 0: none is given */
    uint32_t path_length;
    int64_t expires;                    /* with HTTPASM_COOKIE_PERSISTENT: it is over from this ms on; else
                                           HTTPASM_COOKIE_NEVER */
    int64_t created;                    /* cookies with paths of one length go out in this order */
    int64_t accessed;                   /* when it last went out, or came: to the second in a store */
    uint32_t flags;                     /* httpasm_cookie_flags */
    uint32_t reserved;                  /* zero */
} httpasm_cookie;

/* What became of a Set-Cookie value; when several reasons stand against one, the first that was found. */
typedef enum httpasm_set_cookie_answer {
    HTTPASM_SET_COOKIE_KEPT = 0,        /* it is kept, in the place of the one with its name, domain and path if there
                                           was one */
    HTTPASM_SET_COOKIE_EXPIRED = 1,     /* it was over when it came: the one with its name, domain and path is gone.
                                           That is how a server takes a cookie back */
    HTTPASM_SET_COOKIE_MALFORMED = 2,   /* no "=" before the first ";", or no name before the "=" */
    HTTPASM_SET_COOKIE_CONTROL = 3,     /* it holds a control character (HTAB is none here) */
    HTTPASM_SET_COOKIE_TOO_LONG = 4,    /* its name and value together, or its path, pass the store's max_octets */
    HTTPASM_SET_COOKIE_DOMAIN = 5,      /* its Domain does not cover the host it came from */
    HTTPASM_SET_COOKIE_PUBLIC_SUFFIX = 6, /* its Domain is one that everybody registers names under */
    HTTPASM_SET_COOKIE_INSECURE = 7,    /* it is Secure and did not come over https */
    HTTPASM_SET_COOKIE_PREFIX = 8,      /* its name begins with "__Secure-" or "__Host-", in any case, and it is not
                                           what that promises: Secure; and for "__Host-" the host's own (no Domain),
                                           with "Path=/" */
    HTTPASM_SET_COOKIE_SHADOWS = 9,     /* it came over http, and a Secure cookie of its name is kept that it would
                                           stand in for */
    HTTPASM_SET_COOKIE_FULL = 10        /* it came over http, and only a Secure cookie could have made room for it */
} httpasm_set_cookie_answer;

/* A Set-Cookie field's value[0..length) read into its parts (RFC 6265 5.2): the lenient reading that browsers have in
 * common, not the grammar servers should keep to. A cookie is up to the first ";", split at its first "="; then its
 * attributes, the last of a name counting, Max-Age before Expires, those unknown ignored. *cookie is written whole,
 * its texts pointing into value: domain with the letters' case as it came, path NULL unless it begins with "/",
 * created and accessed now (from -2^62 to 2^62). Returns HTTPASM_SET_COOKIE_KEPT, _MALFORMED or _CONTROL (*cookie is
 * scratch then). Reads the value alone: whether it may be set at all is asked by httpasm_cookies_receive. */
int httpasm_cookie_read(httpasm_cookie *cookie, const uint8_t *value, size_t length, int64_t now);

/* A cookie-date (RFC 6265 5.1.1), text[0..length): the time, the day, the month and the year in any order, with
 * nearly anything between them, a year of two digits in 1970 to 2069; the zone and the day of the week are passed
 * over, and every date is UTC's. Returns 0 with the date in *time (ms), or -1 when it is none (*time stays). */
int httpasm_cookie_date(const uint8_t *text, size_t length, int64_t *time);

/* 1 when a host domain-matches a domain (RFC 6265 5.1.3): the same, or below it, the letters' case aside; an address
 * matches itself alone. 0 otherwise. Neither is converted: both as A-labels, or no name outside ASCII matches. */
int httpasm_cookie_domain_match(const uint8_t *host, size_t host_length, const uint8_t *domain,
                                size_t domain_length);

/* 1 when a request's path - without its query - path-matches a cookie's (RFC 6265 5.1.4): the same, or below it.
 * Octet for octet: "/a" is not "/A", and "%2F" is no "/". 0 otherwise. */
int httpasm_cookie_path_match(const uint8_t *path, size_t path_length, const uint8_t *cookie_path,
                              size_t cookie_path_length);

/* The default-path of a cookie that names none (RFC 6265 5.1.4), as a count of the first octets of the target its
 * request was sent for; 0: the default-path is "/". */
size_t httpasm_cookie_default_path(const uint8_t *target, size_t length);

/* A request, as far as cookies ask (40 octets; struct id 111): whom a cookie comes from or goes to. */
typedef struct httpasm_cookie_request {
    const uint8_t *host;                /* its URI's host, in any case, without the port (cookies do not see ports,
                                           RFC 6265 8.5): a name - as A-labels, never percent-encoded -, or an
                                           address, IPv6 in its brackets */
    const uint8_t *target;              /* its path; a "?" and what follows are passed over, and what does not begin
                                           with "/" counts as "/" */
    uint32_t host_length;               /* 1 to 255 */
    uint32_t target_length;
    int64_t now;                        /* ms since 1970, by one clock for all of a store's calls */
    uint32_t flags;                     /* HTTPASM_COOKIE_SECURE: it goes over https */
    uint32_t reserved;                  /* zero */
} httpasm_cookie_request;

/* Whether everybody can register names under a domain ("co.uk"), so that a cookie for all of it would reach
 * strangers: nonzero. Asked by httpasm_cookies_receive about a Domain attribute that covers the request's host and
 * has two labels or more, in lower case, an absolute name's trailing "." left out (at "a.co.uk." a Domain of "co.uk."
 * is asked about as "co.uk"); never about an address. Called on the thread that receives, with no lock held: it may
 * be slow, and use the store. */
typedef int (*httpasm_public_suffix_fn)(void *context, const uint8_t *domain, size_t length);

/* httpasm_cookies_create's options (32 octets; struct id 113). Zero fields take their defaults. */
typedef struct httpasm_cookies_options {
    uint32_t max_cookies;               /* kept in all; 0: HTTPASM_COOKIES_MOST. Past it the least recently used
                                           goes */
    uint32_t max_per_domain;            /* kept of those that name one domain; 0: HTTPASM_COOKIES_PER_DOMAIN.
                                           Footgun: browsers count a whole site's, by a list of public suffixes; here
                                           a server with many names under its own keeps as many for each, and can push
                                           every other site's cookies out. Give one that you do not trust a store of
                                           its own */
    uint32_t max_octets;                /* of a cookie's name and value together, and of its path, 65536 at most;
                                           0: HTTPASM_COOKIE_OCTETS. A longer one is not kept */
    uint32_t flags;                     /* zero */
    httpasm_public_suffix_fn public_suffix; /* NULL: a domain of one label ("com") alone is one. Footgun: no list
                                           of public suffixes comes with the library, for it would be old before the
                                           program is; without one here, a server at a.co.uk can set a cookie that
                                           b.co.uk is sent */
    void *context;                      /* its first argument */
} httpasm_cookies_options;

/* The defaults: 3000 and 4096 are the least RFC 6265 asks for (6.1), 180 is what browsers keep of a site (6.1: 50 of a
 * domain). */
#define HTTPASM_COOKIES_MOST 3000
#define HTTPASM_COOKIES_PER_DOMAIN 180
#define HTTPASM_COOKIE_OCTETS 4096

/* A store of cookies, opaque. Every function below may be called from any number of threads at once, but for destroy.
 * A thread that asks for a request's cookies waits for nobody: it takes no lock, whether cookies are kept or not,
 * unless others change the store all the while. Each answer is one state of the store. */
typedef struct httpasm_cookies httpasm_cookies;

/* An empty store: some 8 KiB, and what its cookies take. options may be NULL (every default). NULL, with *error (when
 * error is not NULL) -EINVAL (a flag, or max_octets past 65536), -ENOMEM, or what httpasm_random answered. */
httpasm_cookies *httpasm_cookies_create(const httpasm_cookies_options *options, int *error);

/* Frees the store with its cookies; NULL does nothing. No other call on it may be running, or come after. */
void httpasm_cookies_destroy(httpasm_cookies *cookies);

/* One Set-Cookie value of an answer to the request from (RFC 6265 5.3): a httpasm_set_cookie_answer, -EINVAL (a host
 * of no octet or of more than 255), or -ENOMEM (the store is as it was). An answer with several Set-Cookie fields has
 * one value each: never joined with commas, as other fields are.
 * Without a Domain the cookie is the host's alone, without a Path it is for what lies beside the request's (its
 * default-path). When there is no room, the least recently used of its domain goes, or of all.
 * Beyond RFC 6265, as browsers do: what the names "__Secure-" and "__Host-" promise is held to; and what comes over
 * http, which anybody on the way can write, neither sets a Secure cookie, nor stands in for one, nor pushes one
 * out. */
int httpasm_cookies_receive(httpasm_cookies *cookies, const httpasm_cookie_request *from,
                            const uint8_t *value, size_t length);

/* The Cookie value of a request (RFC 6265 5.4) into out: "name=value" of each cookie that is for it, "; " between
 * two, longer paths first, then older cookies. Returns its octets; 0 when no cookie is for the request, which then
 * has no Cookie field at all. More than capacity: nothing in out means anything, and it is asked again with so much
 * room (and may answer with more: others may have added a cookie since). out may be NULL with a capacity of 0.
 * Every cookie it returns counts as used now; what has expired by now is gone from the store. */
int64_t httpasm_cookies_write(httpasm_cookies *cookies, const httpasm_cookie_request *to,
                              uint8_t *out, size_t capacity);

/* A cookie of the program's own, copied into the store, in the place of the one with its name, domain and path: no
 * server's word, so the rules for servers do not speak of it - not the prefixes, nor public suffixes, nor https.
 * domain is needed (a "." before it is dropped, one label makes it HTTPASM_COOKIE_HOST_ONLY); path NULL is "/";
 * expires counts with HTTPASM_COOKIE_PERSISTENT; created and accessed 0 are now, and any other value stands, so that
 * what httpasm_cookies_list told fills another store alike. Returns HTTPASM_SET_COOKIE_KEPT, _EXPIRED or _TOO_LONG;
 * -EINVAL for what could not go out in a field and come back the same - no name, a "=" in it, a ";" anywhere but in
 * the path, a control character, whitespace at an end of a text, a path that does not begin with "/", no domain or one
 * past 255 octets -, for an unknown flag, or when reserved is not zero; -ENOMEM. (A path has a ";" where the request's
 * had one, "/app;v=1/login", and the cookie came without a Path.) */
int httpasm_cookies_set(httpasm_cookies *cookies, const httpasm_cookie *cookie, int64_t now);

/* The cookie with this name, domain (a "." before it dropped, in any case) and path (NULL: "/") goes; nothing else in
 * *cookie is looked at. Returns 1, or 0 when there is none. */
int httpasm_cookies_remove(httpasm_cookies *cookies, const httpasm_cookie *cookie);

/* httpasm_cookies_clear's flag: only the cookies without HTTPASM_COOKIE_PERSISTENT, which "the end of the session"
 * takes (RFC 6265 5.3). What ends a session is the caller's to say: a store knows none. */
#define HTTPASM_COOKIES_SESSION 1

/* Every cookie goes; with HTTPASM_COOKIES_SESSION those of the session. Returns how many went, or -EINVAL for another
 * flag. */
int httpasm_cookies_clear(httpasm_cookies *cookies, uint32_t flags);

/* How many cookies are kept. One that expired counts until a call that names the time - receive, write, set, list -
 * finds it. */
uint32_t httpasm_cookies_count(const httpasm_cookies *cookies);

/* What the store keeps, copied into room[0..size): an array of *count httpasm_cookie, then the texts they point to.
 * The cookies the request of would be sent with, in that order - their flags told, none counting as used -; with
 * of->host_length 0 (of->now counts still) all of them, in the order they were created. Returns the octets it takes;
 * more than size: nothing is written but *count, and it is asked again with so much room. room is aligned to 8
 * octets, and may be NULL with a size of 0.
 * Footgun: the copy holds what the cookies hold, a session's secrets often. Holds up those who change the store while
 * it copies. */
int64_t httpasm_cookies_list(httpasm_cookies *cookies, const httpasm_cookie_request *of, void *room,
                             size_t size, uint32_t *count);

/* ------------------------------------------------------------------------------------------
 * Upstreams (phase G): an asynchronous HTTP client inside the server's own workers, over
 * HTTP/1.1, HTTP/2 and HTTP/3 as each member speaks it, in the clear or over TLS, straight or
 * through a proxy. A handler sends its exchange's request to an upstream (httpasm_exchange_send)
 * and returns; the worker that read the request drives the upstream connection in its own loop
 * and, when the answer is whole, calls the caller's done() on that same worker, where
 * httpasm_exchange_respond answers the exchange at once: no other thread, no post, no wake. Any
 * other thread posts its request (httpasm_upstream_post and what follows it), and a worker sends
 * it the same way. Connections to each member are kept alive and reused per worker; a member
 * whose dial fails rests, and requests go to the others. Linux, like the server.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_upstream httpasm_upstream;   /* opaque; read-only once created */

/* How a request picks a member. */
typedef enum httpasm_upstream_policy {
    HTTPASM_UPSTREAM_FIRST = 0,         /* the first member that is not resting, in the options'
                                           order (Caddy's lb_policy first): the others are
                                           standbys */
    HTTPASM_UPSTREAM_ROUND_ROBIN = 1    /* each request starts one member further */
} httpasm_upstream_policy;

/* What a member speaks. (C3a step 4) TLS | H2C (3) is HTTP/2 over TLS alone: the TLS configuration must offer "h2"
 * over ALPN (create's -EINVAL otherwise), and a handshake that ends with another protocol, or none, fails its
 * requests -EPROTO, none sent again (.NET's RequestVersionExact 2.0).
 *
 * (M5's client, C4c) H3 beside TLS is a race. TLS | H3 (5) is HTTP/3, or what a TLS member speaks (.NET's 3.0 under
 * RequestVersionOrLower, and 1.1 under RequestVersionOrHigher over https); TLS | H2C | H3 (7) is HTTP/3 or HTTP/2
 * (2.0 under RequestVersionOrHigher); H2C | H3 without TLS is refused. The one address is TCP's and UDP's (RFC 9114
 * 3.1), and both configurations are needed. On each worker:
 *   - the first request dials both. The TLS handshake waits for QUIC's answer, from the SYN-ACK: a quarter of the
 *     round trip that measured and 4 ms, and a round trip more once the server was heard over QUIC. Whichever
 *     connection opens first takes the requests that waited: an origin with HTTP/3 answers a round trip sooner than
 *     over TCP, and one without costs that first request a few milliseconds;
 *   - once HTTP/3 worked, a dial is QUIC's alone; TCP joins it when it takes half as long again as last time, after
 *     250 ms at the latest;
 *   - once it failed - a port nothing listens on, no answer within 10 s (or connect_timeout_ms), a handshake that
 *     broke, a connection that ended before it answered anything - TCP carries everything for quic_rest_ms, on every
 *     worker, or until the origin names another place for its HTTP/3; then HTTP/3 is tried again in the background, no
 *     request waiting for it;
 *   - an HTTP/3 connection that opens while TCP serves takes the requests from then on, and those still waiting for a
 *     stream; TCP's close as their streams end;
 *   - where its HTTP/3 is the origin says in its answers (RFC 7838) - Alt-Svc over any version, HTTP/2's ALTSVC frame -, and
 *     every worker goes by it: to another port of its own host by itself, to another host once the caller resolved it
 *     (on_alternative, httpasm_upstream_alternative). The place is dialled in the background and takes the requests, each
 *     with Alt-Used, when it opened; TLS asks for the origin's name there too and judges the certificate by it. "clear"
 *     ends HTTP/3 until the origin names it again; naming the place that failed ends no rest. A 421 (Misdirected Request)
 *     over HTTP/3 forgets the place it came from, and its request goes again over TCP.
 * HTTP/3's failure neither fails a request nor rests the member while TCP can carry it, and when both fail the error is
 * TCP's. A request its server would serve over a lower version alone (H3_VERSION_FALLBACK, RFC 9114 8.1) goes again
 * over TCP. A member rests (fail_duration_ms) when neither side has an answer: a dial of TCP's that fails while HTTP/3 is
 * open, or leads a dial, rests TCP alone, for which only the requests sent lower wait; and HTTP/3 opening ends a rest. The
 * answer's head says which protocol carried it (version 30, 20, 11 or 10).
 * Footgun: a network that drops UDP costs one request in quic_rest_ms those few milliseconds, never a timeout; a QUIC
 * configuration that no server accepts (its ALPN, its trust) shows only in that every answer comes over TCP. */
typedef enum httpasm_upstream_member_flags {
    HTTPASM_UPSTREAM_MEMBER_PLAIN = 0,  /* HTTP/1.1 in the clear */
    HTTPASM_UPSTREAM_MEMBER_TLS = 1,    /* (M5's client, C1) HTTP/1.1 over TLS 1.3 or 1.2, under the
                                           upstream options' tls and tls_options: the handshake runs
                                           in the worker's loop after the dial, inside the connect
                                           timeout (a handshake that takes longer, or a connection
                                           the server drops during it, rests the member as a failed
                                           dial does; a TLS alert fails the request with its code).
                                           (C3a step 4) When the configuration offers "h2" over
                                           ALPN, the protocol the server chose decides each
                                           connection (.NET's RequestVersionOrLower 2.0): h2 - HTTP/2,
                                           as an H2C member's below; http/1.1 or none - HTTP/1.1. While
                                           it is unknown the requests wait for one handshake, not a
                                           dial each; a server that chose HTTP/1.1 marks the member
                                           HTTP/1.1 on that worker, its requests going that way at once
                                           from then, until one of its connections chooses h2 again */
    HTTPASM_UPSTREAM_MEMBER_H2C = 2,    /* (M5's client, C3a) HTTP/2 in the clear by prior knowledge
                                           (RFC 9113 3.3): each worker keeps one connection to the
                                           member (C3a step 3: more past the server's stream limit
                                           with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS) and
                                           sends every request for it as a stream there, as many at
                                           once as the server's MAX_CONCURRENT_STREAMS allows (the
                                           rest wait for a stream, response_timeout_ms at most).
                                           (C3a step 3) Each stream's response timeout is its own:
                                           one the server stalls fails alone (-ETIMEDOUT, the stream
                                           reset with CANCEL), the connection and its other streams
                                           going on - unless nothing at all came on the connection
                                           for that stream's whole window: then the connection is
                                           taken for dead, its streams fail -ETIMEDOUT and its
                                           waiting requests go to a new one. Each answer comes
                                           whole to done() at its stream's end, as an HTTP/1.1
                                           answer does, within max_response_bytes; (C3a step 2) a
                                           streamed post's streams (httpasm_upstream_post_streamed:
                                           head() at the final head, the body pushed or pulled from
                                           the stream's frames, its window granted back only as the
                                           reader takes octets). (C4h) A near server may send 64 KiB
                                           ahead of the reader and what the read that waits has room
                                           for; one a millisecond away or more 1 MiB, and up to 16 MiB
                                           while it waits for more. A request's content goes
                                           within the server's flow-control windows: (C3b) an upload's
                                           pieces as DATA frames as they come, each back to on_sent once
                                           in frames, the last ending the stream. With Expect:
                                           100-continue the content waits for the server's 100 or
                                           expect_timeout_ms; a final answer first refuses it, the stream
                                           reset with CANCEL at the answer's end and the connection kept.
                                           CONNECT is refused (-EOPNOTSUPP). GOAWAY sends the streams the server
                                           did not take again on a new connection, as does
                                           REFUSED_STREAM; any other RST_STREAM fails its request with
                                           -(HTTPASM_ERROR_STREAM_RESET + the code) ((C5) HTTP_1_1_REQUIRED with
                                           -HTTPASM_ERROR_HTTP11_REQUIRED, a GOAWAY's too, whose streams do not
                                           go again then); a malformed answer fails with
                                           -(HTTPASM_ERROR_RULE + the rule), and what is on a connection
                                           whose server broke HTTP/2's rules with -(HTTPASM_ERROR_PROTOCOL +
                                           the code) (GOAWAY sent first). A request whose answer began goes
                                           again in no case. */
    HTTPASM_UPSTREAM_MEMBER_H3 = 4      /* (M5's client, C4a) HTTP/3 (RFC 9114) over QUIC by prior
                                           knowledge, the address's port UDP's, under the options'
                                           quic and tls_options: .NET's RequestVersionExact 3.0
                                           (C4c: with TLS beside it, the race above). Each
                                           worker keeps one connection to the member (more past the
                                           server's stream limit with
                                           HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS), its requests
                                           streams on it, and everything said above of an H2C
                                           member's - the wait for a stream, each stream's own response
                                           timeout, whole and streamed answers, cancels, GOAWAY,
                                           refused streams going again - holds for it. What differs:
                                           the QUIC handshake is the dial, inside connect_timeout_ms (a
                                           port nothing listens on is -ECONNREFUSED at once, where the
                                           network reports it; TLS's alert its code); a streamed body's
                                           window is the configuration's
                                           (quic->params.initial_max_stream_data_bidi_local), and
                                           octets a paused or absent reader left are held up to it; the
                                           request's body is not copied but read by QUIC until
                                           acknowledged - a lent one comes back as ever, what was not
                                           acknowledged then copied, an upload's pieces as
                                           httpasm_upstream_post_upload says -; and a connection with a
                                           stream open pings within a third of QUIC's idle timeout,
                                           whatever ping_delay_ms says, or the timeout would end a slow
                                           answer's connection (RFC 9114 5.1). A connection quiet to
                                           within a second of that timeout is not used again */
} httpasm_upstream_member_flags;

/* (M5's client, C1) How an upstream treats its failures, (C3a step 3) how many HTTP/2
 * connections it opens, and (C3c) when its HTTP/2 connections ping and which worker its posts go to
 * (httpasm_upstream_options.flags). */
typedef enum httpasm_upstream_flags {
    HTTPASM_UPSTREAM_FAIL_FAST = 1,     /* a failed dial - a connect refused or timed out, a TLS
                                           handshake cut short or timed out, (C5) no descriptor or no
                                           memory for a connection - fails its request at once
                                           with its own error, HTTPASM_ERROR_CONNECT added to an errno,
                                           and no member rests: a client's
                                           semantics, one origin and a dial per request that needs one
                                           (HttpAsmHandler's). Without it, a proxy's: the member rests
                                           fail_duration_ms and the request is tried elsewhere for
                                           try_duration_ms, then fails with -(HTTPASM_ERROR_CONNECT +
                                           ECONNREFUSED). (C4d) A
                                           connection more, beside others that serve, does neither
                                           when it fails (the two flags below) */
    HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS = 2, /* (M5's client, C3a step 3) .NET's
                                           EnableMultipleHttp2Connections: an H2C member's requests
                                           past its server's MAX_CONCURRENT_STREAMS open another
                                           connection on the worker, within max_connections; without
                                           it they wait for a stream on the one connection, failing
                                           with -ETIMEDOUT after response_timeout_ms. (C4d) One more
                                           is dialled at a time: requests that all came before the
                                           first opened go on from each to the next. A server that
                                           will not have it - it refuses, or is silent for
                                           connect_timeout_ms - costs them nothing more: they wait
                                           for a stream after all. Past max_connections the first
                                           stream that ends on any of them takes the oldest that
                                           waits, and one that closes makes room for another */
    HTTPASM_UPSTREAM_PING_ALWAYS = 4,   /* (C3c) .NET's HttpKeepAlivePingPolicy.Always (its
                                           default): with ping_delay_ms set, an HTTP/2 connection
                                           pings while idle too; without it (WithActiveRequests)
                                           only while a stream is open */
    HTTPASM_UPSTREAM_ONE_WORKER = 8,    /* (C3c) every post of this upstream (httpasm_upstream_post
                                           and its kin) goes to one worker of the posting server: a
                                           turn the upstream takes at its creation from a process-wide
                                           counter - upstreams spread over the workers -, modulo the
                                           server's worker count. Its members' HTTP/2 connections are
                                           then one per member (.NET's model, one per origin), where
                                           without it each worker that posts keeps its own. (C3e)
                                           Measured on four workers against .NET's handler, one per
                                           origin cost less CPU a request in every scenario; one per
                                           worker carried 1 MiB answers faster (four threads, not
                                           one) - HttpAsmHandler sets the flag by default. Footgun:
                                           that worker carries all of the upstream's requests - its
                                           thread their ceiling; past the server's stream limit add
                                           HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS. HTTP/1.1
                                           requests too: a TLS member offering h2 and http/1.1 whose
                                           server chooses http/1.1 carries them all on that worker,
                                           a connection each (HttpAsmHandler then sends the origin's
                                           requests to an upstream without the flag, as .NET's
                                           handler stops offering h2 to it); (C4d) a raced member's
                                           (H3 beside TLS) go to every worker by themselves from
                                           then on, each within its share of max_connections, until
                                           the member speaks HTTP/2 or HTTP/3 - (C5) where that share
                                           is 64 or more: with less they stay on the one worker, for
                                           a request waits for a connection of its worker's own,
                                           though another one's idles; and max_connections
                                           counts on that one worker, the member's every connection.
                                           httpasm_exchange_send stays on its exchange's worker */
    HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS = 16, /* (C4a) .NET's EnableMultipleHttp3Connections: an
                                           HTTP/3 member's requests past its server's stream limit
                                           (QUIC's MAX_STREAMS) open another connection on the worker,
                                           within max_connections; without it they wait for a stream */
    HTTPASM_UPSTREAM_NO_RESUMPTION = 32, /* (C4e) every HTTP/3 connection shakes hands in full and names
                                           no earlier one. Without it an upstream keeps what an HTTP/3
                                           member's connections are given for later ones - TLS's session
                                           tickets, QUIC's address tokens: in memory alone, eight of
                                           each a member at most, each used once -, and a later
                                           connection resumes a session: neither side signs or
                                           checks a certificate again (the server proved its own when
                                           the session began, seven days ago at most), the key
                                           exchange is made all the same, and a server that wants
                                           its client's address proven has the proof at once. For a
                                           client whose connections a server must not link: a ticket
                                           says that they are one client's. .NET's AllowTlsResume,
                                           false. TLS over TCP resumes nothing either way */
    HTTPASM_UPSTREAM_EARLY_DATA = 64    /* (C4e) requests that wait for an HTTP/3 connection to resume a
                                           session go in its early data (0-RTT), where the server's
                                           tickets allow that: their answers come a round trip sooner.
                                           GET, HEAD, OPTIONS and TRACE alone, and none with content.
                                           Footgun: early data can be replayed. Who watches the network
                                           can record it and send it to the server again, which may
                                           then process the request twice, or later than it was meant
                                           (RFC 9001 9.2, RFC 8470): set this where a GET changes
                                           nothing that matters; a proxy that sets it says so for
                                           every such request it forwards (RFC 8470 4). Nothing else
                                           changes: early data the server does not take is sent again
                                           after the handshake, a 425 (Too Early) answer never
                                           reaches the caller but has its request sent again then,
                                           and a dial that fails or loses its race gives its requests
                                           back. Only a request that carries Early-Data, which a
                                           proxy forwards for a client that sent it early, has the
                                           425 as its answer: it is that client's to send again
                                           (RFC 8470 5.2) */
} httpasm_upstream_flags;

/* One server an upstream's requests may go to (32 octets; 2026-12-18: 16, IPv4 alone, before). */
typedef struct httpasm_upstream_member {
    httpasm_address address;            /* IPv4 or IPv6, and its port (not 0) */
    httpasm_upstream_member_flags flags;
    uint32_t reserved;                  /* zero */
} httpasm_upstream_member;

/* (M5's client, C4c) An answer of a raced member's named an alternative on another host for its HTTP/3
 * (RFC 7838: Alt-Svc, or HTTP/2's ALTSVC frame): the first "h3" of the value, its max_age already less
 * the answer's Age and 30 days at most, its host not empty. The library has no resolver to ask in a
 * worker, so the caller resolves the host as it did the origin's and gives its address to
 * httpasm_upstream_alternative, at once or from any thread later; until then HTTP/3 goes to the
 * member's own address. Called on the worker that read the answer, with alternative valid during the
 * call alone: be quick. An origin says the same on every answer: a connection asks again after a
 * second at the earliest, and not while the alternative given is the one named, so remember what is
 * being resolved. context: the options' alternative_context. */
typedef void (*httpasm_upstream_alternative_fn)(void *context, httpasm_upstream *upstream, uint32_t member,
                                                const httpasm_alt_svc *alternative);

/* (M5's client, C5) How an upstream's members lead to the origin when they are proxies
 * (httpasm_upstream_options.proxy). A member is what is dialled, so its address is the proxy's then; its flags go on
 * saying what is spoken with the origin, and the options' tls and tls_options are the origin's still. Several members
 * are several proxies to one origin, which rest and take turns as ever. HTTP/3 goes through none of them. */
typedef enum httpasm_upstream_proxy_kind {
    HTTPASM_UPSTREAM_PROXY_FORWARD = 1, /* an HTTP proxy that reads each request and sends it on: the way to origins
                                           whose scheme is http. The request-line names the whole URI (RFC 9112
                                           3.2.2), "http://", the request's authority and its target, so requests to
                                           any origin share the connections, and one upstream serves them all. What
                                           the proxy answers for itself, a 407 (Proxy Authentication Required) too,
                                           comes to done() as any answer does. HTTP/1.1 alone: every member is
                                           HTTPASM_UPSTREAM_MEMBER_PLAIN */
    HTTPASM_UPSTREAM_PROXY_CONNECT = 2, /* an HTTP proxy that is asked for a tunnel (RFC 9110 9.3.6), which any 2xx
                                           opens. Whatever a member can speak goes through it, but HTTP/3 */
    HTTPASM_UPSTREAM_PROXY_SOCKS4 = 3,  /* a SOCKS 4 server: a tunnel to an IPv4 address */
    HTTPASM_UPSTREAM_PROXY_SOCKS4A = 4, /* SOCKS 4a: or to a name, which the server resolves */
    HTTPASM_UPSTREAM_PROXY_SOCKS5 = 5   /* SOCKS 5 (RFC 1928): to a name, an IPv4 or an IPv6 address */
} httpasm_upstream_proxy_kind;

/* (C5) What the way of a dial through an HTTP proxy asks of whoever has the credentials, and how it ended. Called on the worker,
 * each dial that gets as far as a CONNECT:
 *
 * Before each CONNECT, tunnel not 0: who has its Proxy-Authorization? answer is NULL for a dial's first; for each one after
 * it, the proxy's answer to the CONNECT before, which is no 2xx: its status and its fields, valid during the call alone,
 * its content read out before and dropped (body NULL). Return
 *   0  nobody: the first CONNECT goes with the options' authorization, or without one; a refusal stands, and the
 *      requests that wait for the tunnel hear -(HTTPASM_ERROR_PROXY_STATUS + its status);
 *   1  the value comes: httpasm_upstream_tunnel_authorize(server, tunnel, ...), from inside this call or any time
 *      later, from any thread. The dial waits for it, within its connect_timeout_ms. A proxy that closes meanwhile, or says
 *      something (a 408 to a client that is silent for too long), ends that connection alone: the CONNECT goes over a new one.
 * tunnel is a number for this one question, unlike any other in the process: a value that comes too late, twice or
 * never finds nothing and leaves nothing behind. answer's head.connection is the number of the question whose CONNECT it
 * refuses: what was begun with that one, as NTLM and Negotiate begin, goes on with this one, and several dials may be on
 * their way at once. HTTPASM_RESPONSE_HEAD_KEEP_ALIVE in answer's head.flags says that the next CONNECT goes on the same
 * connection - what a connection proves by itself, as NTLM does, holds there alone; without it the dial goes on over a new
 * one. A dial sends 16 CONNECTs at most: the last refusal stands.
 *
 * Once more, tunnel 0, when the way is over. answer's head.connection is the number of the dial's last question, and
 * nothing more comes of it: what was kept under it may go. answer's head.status says how: the 2xx that opened the tunnel,
 * with its fields (Proxy-Authentication-Info, or Negotiate's last token), or 0, no tunnel came of it - refused, failed, out of
 * time, or nobody wants it any more. Return 0. Anything else at a 2xx refuses the proxy, which did not prove who it is, say:
 * nothing goes into the tunnel, and the requests that wait for it hear -(HTTPASM_ERROR_PROXY + EACCES). It may come while a value is
 * still being made on another thread, and after the requests heard of their end.
 *
 * It may be called until every server whose workers carried the upstream's requests has stopped (httpasm_server_stop
 * returned), and not after: context has to last as long. Releasing the upstream ends no dial, and one of HTTP/2's outlives
 * the request that began it, by five seconds at most (connect_timeout_ms).
 *
 * Footgun: it runs inside the worker's loop, for several dials at once when several workers dial: be quick, and answer
 * from another thread what takes time. Return 1 without ever answering, and the dial holds its requests to the end of
 * its window (-(HTTPASM_ERROR_PROXY + ETIMEDOUT)). */
typedef int (*httpasm_upstream_tunnel_fn)(void *context, httpasm_upstream *upstream, uint64_t tunnel,
                                          const httpasm_client_response *answer);

/* (C5) An upstream's proxy (104 octets, struct id 118). Copied by httpasm_upstream_create, every octet its pointers
 * name too, but for the two TLS ones, which are kept as they are and must outlive the upstream. Zero what a kind does
 * not have: create refuses it (-EINVAL), as it refuses an origin, a field or a value that no request may have.
 * What a request hears when the way fails has HTTPASM_ERROR_PROXY in it (its block above has every code in words): nothing of it
 * was sent on that way. connect_timeout_ms covers the whole way, from the connect to the end of the origin's TLS
 * handshake. A proxy that is not reached, or closes, or is silent, is a failed dial (HTTPASM_UPSTREAM_FAIL_FAST, or
 * the member rests); one that refuses fails the requests that wait for the tunnel, for another connection would
 * hear the same.
 * The value, the user and the password are secrets to the library: no branch, address or system call depends on one,
 * and what held one is wiped before it is freed. */
typedef struct httpasm_upstream_proxy {
    httpasm_upstream_proxy_kind kind;
    uint32_t port;                      /* the origin's, 1 to 65535 (FORWARD: 0) */
    const uint8_t *host;                /* the origin's (FORWARD: NULL): a name, which the proxy resolves; an IPv4
                                           address; an IPv6 one in brackets. SOCKS 4 knows IPv4 addresses alone, and
                                           4a no IPv6 one */
    const uint8_t *authorization;       /* FORWARD, CONNECT: Proxy-Authorization's value ("Basic dXNlcjpwYXNz"),
                                           sent unasked: with every request that has no such field of its own, with
                                           every CONNECT for which on_tunnel brings no other. NULL: none */
    const uint8_t *user;                /* SOCKS 5: the user name, offered beside no authentication at all; SOCKS 4
                                           and 4a: the user id. NULL: none */
    const uint8_t *password;            /* SOCKS 5: the password. NULL: none */
    const httpasm_field *fields;        /* CONNECT: its other fields - User-Agent -, but Host and what the request
                                           writer owns, and Proxy-Authorization, which has its place above */
    uint32_t host_length;               /* 1 to 255 (FORWARD: 0) */
    uint32_t authorization_length;      /* 1 MiB at most */
    uint32_t user_length;               /* 255 at most */
    uint32_t password_length;           /* 255 at most, 0 without a user */
    uint32_t field_count;
    uint32_t reserved;                  /* zero */
    const httpasm_tls13_client_config *tls;  /* FORWARD, CONNECT: TLS to the proxy itself, below whatever is spoken
                                           with the origin; NULL: in the clear. Its ALPN list offers no h2: HTTP/1.1
                                           is what a proxy is asked in here. Footgun: a configuration with no trust
                                           store takes any certificate, and the proxy is told credentials */
    const httpasm_tls13_client_options *tls_options;  /* the proxy's name, for SNI and its certificate, as the
                                           options' is the origin's; NULL: none */
    httpasm_upstream_tunnel_fn on_tunnel;  /* CONNECT: asked before each one, told when the way is over; NULL: nobody is, and a
                                           refusal stands */
    void *tunnel_context;               /* its first argument, for as long as it may be called */
} httpasm_upstream_proxy;

/* An upstream's settings (120 octets: 72 in M5's C1, 80 with C2's expectation window, 88 with C3c's ping, 96 with
 * C4a's quic, 112 with C4c's on_alternative, 120 with C5's proxy).
 * A zero field takes its default. */
typedef struct httpasm_upstream_options {
    const httpasm_upstream_member *members;  /* copied by create */
    uint32_t member_count;              /* 1 to 64 */
    httpasm_upstream_policy policy;
    uint32_t connect_timeout_ms;        /* a dial that takes longer fails (the member rests);
                                           default 3000. (C5) HTTP/2's and HTTP/3's requests share
                                           one: when the request that began it is cancelled it goes
                                           on for the others, or for the next, but five seconds at
                                           most, as .NET's handler has it. Then it ends without
                                           failing: the member does not rest, and the requests that
                                           wait for it begin another, their own */
    uint32_t response_timeout_ms;       /* the response head must come within this of the request
                                           leaving, and a body must keep moving within it, the
                                           request's as well as the answer's; default 30000. (C5) A
                                           request has left once the server's kernel has it, not
                                           before: one of many megabytes to a server that takes them
                                           slowly has this long from its last octets on, for its
                                           answer's rest too, where that began before them */
    uint32_t keepalive_ms;              /* an idle connection closes after this; default 5000. (C5) Sooner
                                           where its server says how long it keeps one (an answer's
                                           Keep-Alive: timeout=N): a second before that, so that no
                                           request meets the server's close.
                                           Footgun: an activator that stops an idle application
                                           only once its connections close (fastrun's) is kept
                                           running by a longer one */
    uint32_t fail_duration_ms;          /* a member whose dial failed rests this long: no request
                                           tries it meanwhile, on any worker; default 30000 */
    uint32_t try_duration_ms;           /* while no member can take a request, it is tried again
                                           every 250 ms for this long, then fails with
                                           ECONNREFUSED, or with what this side lacked for a connection
                                           (HTTPASM_ERROR_CONNECT); default 5000. (M5's client, C5) One that a
                                           connection failed under goes again, where it may, for as
                                           long from its first attempt on: the time it waited for a
                                           connection or a stream before that does not count */
    uint32_t max_connections;           /* per member and worker, idle ones included: past it,
                                           requests wait for one (and fail with -ETIMEDOUT after
                                           response_timeout_ms); default 64. (M5's client, C5) What
                                           counts are connections that take requests. An HTTP/2 or
                                           HTTP/3 one that takes no more, past lifetime_ms or sent
                                           away by its server (GOAWAY), stays open for the answers
                                           it still carries and holds no place meanwhile: another
                                           may be opened at once, and a server may see a few more
                                           than this for as long as such answers last */
    uint64_t max_response;              /* the largest answer read whole, its body's octets: past
                                           it, done() gets -EMSGSIZE. A Content-Length body's
                                           input grows once, to the message's end; any other
                                           doubles. Past 1 MiB it moves once into a mapping of
                                           its own, which then grows with mremap (no further
                                           copy). A connection going idle keeps an input of up to
                                           16 MiB while it is in use - an answer in the last
                                           second needed a quarter of it - and gives it back for
                                           16 KiB otherwise; default 64 MiB */
    const httpasm_tls13_client_config *tls;  /* (M5's client, C1) the TLS configuration of the members
                                           marked HTTPASM_UPSTREAM_MEMBER_TLS (required with one,
                                           NULL without: create's -EINVAL), its memory set by
                                           httpasm_tls13_client_config_init; kept by pointer, so it
                                           must outlive the upstream and every worker that uses it.
                                           Its trust store, when set, judges each server's chain
                                           against tls_options' server name. Footgun: a
                                           configuration with no trust store accepts any
                                           certificate - judging it is then the caller's */
    const httpasm_tls13_client_options *tls_options; /* (C1) every TLS connection's options: the
                                           server name sent (SNI) and the certificate must carry;
                                           kept by pointer, read at each dial; NULL: none (then a
                                           configuration with a trust store refuses to start:
                                           there is no name to judge the certificate by). Its
                                           session fields must be zero: TLS over TCP resumes no
                                           session, (C4e) HTTP/3's connections the upstream's own */
    uint32_t lifetime_ms;               /* (C1) a connection older than this from its dial closes once
                                           its answer came, never reused - kept idle no longer than
                                           its lifetime, and never taken from idle past it; 0: no
                                           limit (no default). Spreads a long-lived client's requests
                                           over the instances behind one address */
    uint32_t flags;                     /* (C1) httpasm_upstream_flags; any other bit: create's
                                           -EINVAL */
    uint32_t expect_timeout_ms;         /* (C2) how long a post that expects 100 (Continue) holds its
                                           body for the server's word (HTTPASM_REQUEST_EXPECT_CONTINUE:
                                           httpasm_upstream_post); default 1000, as .NET's
                                           Expect100ContinueTimeout. The server's 100 ends the wait at
                                           once; a server that never sends one (an HTTP/1.0 hop) costs
                                           every such request this much */
    uint32_t ping_delay_ms;             /* (C3c) an HTTP/2 connection from which nothing came for
                                           this long sends a PING (.NET's KeepAlivePingDelay) -
                                           only while a stream is open, unless
                                           HTTPASM_UPSTREAM_PING_ALWAYS; 0: no ping. HTTP/1.1
                                           connections never ping */
    uint32_t ping_timeout_ms;           /* (C3c) its ACK must come within this, else the connection
                                           fails -ETIMEDOUT - its requests failing, or going again
                                           where a broken connection's may (.NET's
                                           KeepAlivePingTimeout); default 20000. (C5) Behind a
                                           content that is still on its way it begins anew for as
                                           long as the server takes any of that: a slow line is no
                                           dead one */
    uint32_t quic_rest_ms;              /* (C4c) a raced member's HTTP/3 that failed is not tried
                                           again for this long, on any worker (the reserved word
                                           before); default 600000, .NET's 10 minutes. Shorter
                                           finds a network that lets UDP through again sooner, at
                                           a QUIC handshake for nothing each time it does not */
    const httpasm_quic_config *quic;    /* (C4a) the QUIC configuration of the members marked
                                           HTTPASM_UPSTREAM_MEMBER_H3 (required with one, NULL
                                           without: create's -EINVAL): a client's, filled by
                                           httpasm_quic_config_init - httpasm_quic_config_h3_client
                                           writes the library's own choices -, its tls_client offering
                                           "h3" over ALPN; kept by pointer, as tls. tls_options serve
                                           QUIC's handshake as they serve TLS's */
    httpasm_upstream_alternative_fn on_alternative;  /* (C4c) hears of an HTTP/3 alternative on another
                                           host than the origin's, to resolve it; NULL: such
                                           alternatives are passed over. Those on the origin's own
                                           host - another port - need no resolver, and are used
                                           either way */
    void *alternative_context;          /* its first argument */
    const httpasm_upstream_proxy *proxy;  /* (C5) the members are proxies, and lead to the origin as this says; NULL:
                                           they are the origin */
} httpasm_upstream_options;

/* An upstream with these settings, shared by every worker of every server that uses it. NULL
 * on failure with *error = -EINVAL (no members, more than 64, a port of 0, a family other than
 * AF_INET and AF_INET6, a member's reserved field set, a policy, a member kind or a flag not
 * known, (C1) TLS settings that do not agree, (C4a) QUIC's likewise, (C5) a proxy that is not as httpasm_upstream_proxy
 * wants it), -ENOMEM, or (C5) -EOPNOTSUPP: a member speaks HTTP/3, which no proxy here carries; error may be
 * NULL. */
httpasm_upstream *httpasm_upstream_create(const httpasm_upstream_options *options, int *error);

/* Releases the caller's reference to an upstream (create gave one). It is freed once nothing
 * holds it: no proxy routes to it (a proxy holds its own reference: httpasm_proxy_create and
 * _update), and no worker of a running server still has requests or connections on it - those
 * finish as usual, idle connections close at the end of their worker's turn, and the last
 * worker's release frees it (at the latest when the server stops). So a program may release an
 * upstream it handed to a proxy at once, or one a live swap replaced. Footgun: do not send to it
 * after this call (httpasm_exchange_send on a released upstream may use freed memory). NULL does
 * nothing. */
void httpasm_upstream_destroy(httpasm_upstream *upstream);

/* (M5's client, C5) Whether anything beside one owner's reference holds an upstream: 1 while a worker has a connection of
 * it - one that idles too, until its keep-alive closes it - or a request for it, while a post is on its way to a worker, and
 * while a proxy routes to it; else 0. For a program that reaches many servers and lets go of those it has nothing to ask any
 * more: once nobody can post to the upstream, a 0 is final. httpasm_upstream_destroy then frees it there and then, and what its
 * options named by pointer (tls, tls_options, quic) may go behind that call; released while it was in use it is freed by a
 * worker later, and those must outlive that. From any thread, while the caller holds its reference. NULL: 0. */
int httpasm_upstream_in_use(const httpasm_upstream *upstream);

/* (M5's client, C5) From now on no connection of an upstream is kept: those that idle close at the end of their worker's
 * next turn, every other one once the requests on it are over. Requests go on, and more may be sent and posted, each over a
 * new connection (one that a worker takes before that turn's end may still find an old one); a connection that is pinned waits
 * for its request as before. For a program that is done with an upstream while others of its threads still have requests under
 * way there: httpasm_upstream_destroy does the same, but nobody may send after it. server: its workers are woken to do it now;
 * NULL: nobody is, and each worker does it at its next turn, whatever that comes for (of several upstreams the last call may
 * wake them for all). There is no way back. From any thread, while the caller holds its reference and the server runs. Returns
 * 0, or -EINVAL for a NULL upstream. */
int httpasm_upstream_retire(httpasm_server *server, httpasm_upstream *upstream);

/* (M5's client, C5) How large a request's head a member's server takes, as the last connection to it heard: HTTP/2's
 * SETTINGS_MAX_HEADER_LIST_SIZE or HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE, of a member that speaks both the smaller one, in the octets
 * that the two protocols count: each field's name and value and 32 more, the pseudo-fields' too. UINT64_MAX: no server said so yet,
 * or the last one named no limit; so for NULL, and for a member that the upstream does not have. A request past it ends with
 * -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT), and this is the number to tell whoever wrote it. Over HTTP/2 the first
 * requests on a new connection go by it too, for they leave before that server's own word comes; over HTTP/3 those in early data do, by
 * what came with their session (RFC 9114 7.2.4.2). From any thread, while the caller holds its reference. */
uint64_t httpasm_upstream_field_limit(const httpasm_upstream *upstream, uint32_t member);

/* (M5's client, C4c) Where a raced member's HTTP/3 is (RFC 7838), said by the caller: at address, for the
 * alternative's max_age (30 days at most), in place of the member's own address - what an answer's
 * Alt-Svc says by itself of the origin's own host - none named, or tls_options' identity, its server_name where that
 * is NULL -, and the answer to on_alternative for another's.
 * alternative: its protocol "h3"; its host and port are what Alt-Used says of it; address: where its
 * host resolved to, with the port to dial. TLS goes on sending the origin's name (tls_options) and
 * judging the certificate by it, whatever the host: an alternative that cannot prove itself the origin
 * is not used. Requests under way go on where they are; the next one starts a dial to the new address in
 * the background, and HTTP/3's connections to the one before close as their streams end. Both NULL: there
 * is no alternative, HTTP/3 is at the member's own address again.
 * From any thread, while the caller holds its reference. Returns 0, or -EINVAL: a NULL upstream or one
 * argument without the other, a member that is not raced, a protocol other than "h3", a port of 0 or
 * a family other than AF_INET and AF_INET6. */
int httpasm_upstream_alternative(httpasm_upstream *upstream, uint32_t member, const httpasm_alt_svc *alternative,
                                 const httpasm_address *address);

/* (M5's client, C4c) The machine's network changed: what the upstream learned on the one before goes.
 * Alternatives that did not say "persist=1" (RFC 7838 2.2), HTTP/3's rests - UDP may pass now -, and the
 * members' rests after failed dials. Open connections stay: one that broke with the network fails by its own
 * windows. From any thread, while the caller holds its reference; NULL does nothing. */
void httpasm_upstream_network_changed(httpasm_upstream *upstream);

/* (M5's client, C5) Pinned connections. NTLM and Negotiate (RFC 4559) authenticate a connection, not a request: the
 * client's first token, the server's, and the client's second go over one, and nobody else's request may come between.
 * So a post may keep the connection that its answer came over, and the next post name it:
 *
 *   1. Post every request that these schemes may have to answer for with HTTPASM_REQUEST_PIN.
 *   2. An answer that is their challenge - a 401 whose WWW-Authenticate, or a 407 whose Proxy-Authenticate, offers one of
 *      the two - pins its connection: its head's connection is a number, not 0. Once that answer is whole, to done() or
 *      with its body's last call, a drained one's too, the connection waits, and no other request goes over it.
 *   3. Post the next message with that number in its connection, and HTTPASM_REQUEST_PIN again, for its answer may be
 *      one more challenge. It goes over that connection, or over none: done() hears -ENOTCONN when the connection is
 *      gone, -EBUSY when the answer that named it is not whole yet, and nothing was sent. It never goes elsewhere, for a
 *      second token means nothing to a connection that did not see the first.
 *   4. The server's last word pins too: an answer with a token of one of the two in its WWW-Authenticate or its
 *      Proxy-Authenticate, whatever its status. With it the server proves that it is who it says (Kerberos' mutual
 *      authentication), and nobody else's request goes over the connection before that was judged. So whoever gets a number
 *      has to let go of it. The proof is right, or there is no answer to a challenge: httpasm_upstream_unpin gives
 *      the connection back. The proof is wrong, or the conversation breaks off in its middle: httpasm_upstream_unpin_close
 *      closes it. Both from the head on, inside the callback too.
 *   5. Any other answer pins nothing, one that only offers the two schemes under another status either: its connection
 *      goes back to its pool, as ever.
 *
 * The head's connection is 0, and the next message goes wherever a request goes, when the answer closes its connection,
 * when the request asked for that (HTTPASM_REQUEST_CLOSE), over HTTP/2 and HTTP/3, and while the server stops. A
 * connection that waits counts among its member's (max_connections), but the request that names it needs no room. The
 * wait ends by itself when the origin closes the connection, when the server whose worker keeps it stops, at that
 * worker's next turn after the upstream's last owner released it, and after response_timeout_ms or two minutes, whichever
 * is less; lifetime_ms does not end it.
 * A request that expects 100 (Continue) and hears such a challenge instead sends its content all the same, whatever its
 * length, for the connection to live on; after any other final answer, a last word too, the content stays, and the
 * connection closes.
 *
 * Footgun: a connection that was authenticated speaks for its user with every later request, and it goes back to a pool
 * that all the upstream's requests share. So they must all be that user's. Where they are not, send the last message
 * with HTTPASM_REQUEST_CLOSE. */

/* Gives a pinned connection back to its pool, from any thread: nobody will name it. One whose answer is still on its way
 * goes back when that is whole; one past its lifetime closes; one that is gone already: nothing happens. Returns 0;
 * -EINVAL (a NULL server, or a number that no answer of it can have had); -ECANCELED (the server is not running: its
 * connections closed); -ENOMEM (the connection closes when its wait ends). Footgun: the server must outlive the call, as
 * for a post. */
int httpasm_upstream_unpin(httpasm_server *server, uint64_t connection);

/* Closes a pinned connection instead, from any thread: at once where it waits; where its answer is still on its way, when
 * that is whole, and its reader hears nothing of it. For a server whose last word does not prove who it is, and for a
 * conversation that nobody goes on with: given back, the connection would be the next request's, which would take that
 * server's word for granted, or be a stranger among somebody's messages. Whoever waits for room has its place. Returns
 * and footgun: as httpasm_upstream_unpin. */
int httpasm_upstream_unpin_close(httpasm_server *server, uint64_t connection);

/* What binds a token to the TLS connection an answer came over (httpasm_tls_server_end_point, of the certificate its
 * server showed), inside the callback that brought it: done() or head() for a request with HTTPASM_REQUEST_PIN, pinned
 * or not - or on_tunnel for the proxy's answer, whose connection is the one to the proxy. Returns the octets written, 32, 48 or
 * 64; 0: nothing binds, for the connection is in the clear, or HTTP/2's or HTTP/3's, or the certificate gives none.
 * Footgun: not after the callback returned: the connection that answer points to may be gone. */
int httpasm_upstream_end_point(const httpasm_client_response *answer, uint8_t out[64]);

/* (M5's client, C5) The answer to on_tunnel's question tunnel, for which it returned 1: Proxy-Authorization's value for
 * the CONNECT that waits for it (copied: the caller's may go), or NULL: none after all, as if on_tunnel had returned 0. From any
 * thread, on_tunnel's own call included; server is the one whose worker asks. What becomes of it the requests
 * tell: a dial that ended meanwhile - its window passed, its requests were cancelled, the server stopped - or
 * was answered already takes nothing, and that is no error. Returns 0; -EINVAL (a NULL server, a number that is none, a
 * value of no octets, of more than 1 MiB, or with an octet no field value may have: a control character but HTAB,
 * whitespace at an end); -ECANCELED (the server is not running); -ENOMEM (nothing posted: the dial waits on).
 * Footgun: the server must outlive the call, as for a post. */
int httpasm_upstream_tunnel_authorize(httpasm_server *server, uint64_t tunnel, const uint8_t *value, size_t length);

/* The answer to httpasm_exchange_send, on the exchange's own worker. response: the whole
 * answer (1xx skipped; the body decoded, a chunked body's trailers apart), its pointers valid
 * only until done() returns; or NULL with error < 0:
 *   -(HTTPASM_ERROR_CONNECT + an errno)  (M5's client, C5) no connection to the origin came of it, and the request may go again,
 *                  whatever its method: the dial's own error, what this side lacked for one (EMFILE, say), or ECONNREFUSED: no
 *                  member could take it within try_duration_ms
 *   -ETIMEDOUT     the response head, or a body's next octets, did not come in time (or the
 *                  request waited past response_timeout_ms for a connection - (C3a step 3) to
 *                  an HTTP/2 member, for a stream)
 *   -ECONNRESET    the upstream closed or reset the connection before the answer was whole - (C5) or that happened to a request
 *                  that could go again, and the servers it went to then refused it as -EAGAIN below says: the first may have
 *                  done what it asks for
 *   -EPIPE         the same, met by a send
 *   -(HTTPASM_ERROR_STREAM_RESET, HTTPASM_ERROR_CONNECTION_ENDED or HTTPASM_ERROR_PROTOCOL + an error code)  (M5's client, C5)
 *                  over HTTP/2 or HTTP/3: the upstream broke the request off or ended the connection, or broke the
 *                  protocol's rules, by that code
 *   -EMSGSIZE      the answer is larger than max_response
 *   -(HTTPASM_ERROR_PROXY + ...)  (M5's client, C5) the way through a proxy failed: the request may go another way
 *   -(HTTPASM_ERROR_RULE + a rule's HTTPASM_ERROR_*)  an invalid answer (its framing, its head, an interim 101, more
 *                  than 64 KiB of 1xx before it: HTTPASM_ERROR_HEAD_TOO_LARGE)
 *   -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)  (M5's client, C5) over HTTP/2 or HTTP/3: the request's fields come to
 *                  more than the server takes (httpasm_upstream_field_limit says how much that is): nothing was sent, and
 *                  the connection serves the others
 *   -EAGAIN        (M5's client, C5) every server it went to over HTTP/2 or HTTP/3 said that it had not processed it, the
 *                  first and three more, however long each took to say so - or the first alone, for an upload whose content its
 *                  caller has (httpasm_upstream_post_upload): it may safely be sent again, whatever its method
 *   -HTTPASM_ERROR_HTTP11_REQUIRED (M5's client, C5) the server wants the request over HTTP/1.1
 *   -ENOTCONN, -EBUSY (C5) the pinned connection the request named is gone, or its answer is not
 *                  whole yet: nothing was sent
 *   -ENOMEM, -ECANCELED (the server stopped first)
 * The exchange may be answered here (httpasm_exchange_respond applies at once) or sent on again
 * (httpasm_exchange_send). A done() that does neither leaves it deferred, to be answered later
 * from any thread as httpasm_exchange_defer's are. Footgun: an exchange whose client is gone
 * (a closed connection, a reset stream) still comes to done(), and its memory stays until it is
 * answered: always answer. (M5's client, C5) One whose answer finds no memory (-ENOMEM) too: a status
 * alone needs none here (httpasm_exchange_respond), and a done() that gives up instead leaves its
 * client waiting, for no deadline of the server's ends that. After answering, the exchange may already
 * be freed: do not touch it again. */
typedef void (*httpasm_upstream_done)(void *context, httpasm_exchange *exchange,
                                      const httpasm_client_response *response, int error);

/* Sends a request to the upstream for this exchange and returns at once: inside the exchange's
 * handler, or inside a done() of its own (to try another upstream). The request is written by
 * httpasm_h1_write_request (method, target, authority as Host, fields; Content-Length set by
 * this call from length, or 0 for POST, PUT and PATCH; HTTPASM_REQUEST_CLOSE kept) and copied
 * with body[0..length): the caller's request and body may be freed when this returns. From then
 * on the exchange is deferred for its connection and answerable only in done(): another
 * thread's httpasm_exchange_respond gets -EINVAL. done() never runs before this returns.
 * Requests are retried on another connection only when they provably never left (the dial
 * failed, or a kept-alive connection was found closed first), when an HTTP/2 or HTTP/3 server said
 * that it had not processed them (REFUSED_STREAM, a GOAWAY, H3_REQUEST_REJECTED: three times
 * more at most, then -EAGAIN; at once the first time, 40 ms behind the second such word and
 * 160 behind the third, or as soon as that connection takes no more), or when an idempotent request
 * (RFC 9110 9.2.2) was sent on a reused connection that closed before any octet of the answer
 * came (RFC 9112 9.3.1). Returns 0; -EINVAL (not in its handler or done(), a NULL argument);
 * -EOPNOTSUPP (an exchange over QUIC - HTTP/3, hq-interop - not served yet: nothing sent, the
 * exchange unchanged); -(HTTPASM_ERROR_RULE + a rule) (the request writer refused it: nothing sent, the
 * exchange unchanged); -ENOMEM. */
int httpasm_exchange_send(httpasm_exchange *exchange, httpasm_upstream *upstream,
                          const httpasm_request *request, const uint8_t *body, size_t length,
                          httpasm_upstream_done done, void *context);

/* (M5's client, phase C0) Posts a request to one of a server's workers from any thread - usually a server that never
 * listens (HTTPASM_SERVER_NO_LISTEN), whose workers exist for this: an asynchronous client engine. The request is
 * framed and copied here as httpasm_exchange_send frames it (the caller's request and body may go when this returns),
 * handed to a worker (each keeps its own connections to every upstream) - (C5) one where a connection to this upstream
 * idles, or the next in turn; (C3c) under HTTPASM_UPSTREAM_ONE_WORKER the upstream's own -, which wakes only if it
 * sleeps, sends it over its pooled connections and calls done(context, NULL, response, error) on itself - the
 * exchange argument NULL, the response's pointers valid until done returns; never before this returns, never on the
 * caller's thread. The upstream gains a reference for the post: the caller may release it at once. done is called
 * exactly once for every post that returned 0: a stop lets requests already on their way finish within its grace and
 * ends the rest - and any posted while it runs, which the worker takes and ends - with -ECANCELED in done; a post that
 * races a stop either lands before the worker's end (and hears -ECANCELED in done) or is refused here. Returns 0;
 * -EINVAL (a NULL argument, a body pointer missing for a length); -ECANCELED (the server is not running - never
 * started, or stopped - or that worker already ended: nothing posted, done never called); -(HTTPASM_ERROR_RULE + a rule) (the
 * writer refused the request: nothing posted, done never called); -ENOMEM.
 * (M5's client, C5) Each post goes for an idle HTTP/1.1 connection of its own, whichever worker has it, while there is
 * one: so one request after the other keeps to one connection, however many workers the server has, and as many at once
 * as connections idle open none. A connection idles from the moment its answer's end is told: a post from inside done(),
 * or from inside a streamed body's last on_body, finds it. That is a hint and no promise: where the server closed the
 * connection meanwhile the request dials, as it would have in its turn. One that is pinned, and one that requests of
 * its worker wait for (max_connections), is nobody's to go for. Footgun: servers that share an upstream go for each
 * other's connections too, and dial beside them; give each an upstream of its own.
 * (C2: the owner's pick of 2026-12-18, "The rest of C2") HTTPASM_REQUEST_EXPECT_CONTINUE in the request's flags -
 * kept as HTTPASM_REQUEST_CLOSE is, and (C5) _CONTENT_LENGTH, no other but _PIN - with content (a length above 0; for an upload, unknown or above
 * 0): the head leaves alone, with Expect: 100-continue, and the body follows once the server's 100 (Continue) came
 * or the upstream's expect_timeout_ms passed, as .NET's handler sends it. A final answer that comes first is the
 * request's answer: the body is never sent, and the connection closes after the answer (the server may still wait
 * for that body) - where .NET's handler sends a small body, or any body after a success, to keep its connection.
 * Without content the flag is dropped (RFC 9110 10.1.1: no expectation without content). A request repeated on
 * another connection after its body was released sends it at once (RFC 9110 10.1.1 lets a client).
 * (M5's client, C5) HTTPASM_REQUEST_PIN is kept too, and the request's connection: "Pinned connections" says of both. A
 * connection that is no number of this server's: -EINVAL.
 * (C5) A request's own Authorization or Proxy-Authorization is a secret to the library: every copy of the request's head that it makes, HTTP/2's
 * and HTTP/3's among them, is wiped before its memory serves anything else, however the request ends and whichever way it was sent - here, by
 * httpasm_exchange_send or through the blocking client. Footgun: that holds for these two fields alone. A cookie, or a key in a field of a service's
 * own, may stay in memory that was freed; and the value the caller passed is the caller's to wipe.
 * Footgun: httpasm_server_destroy frees the workers - a post that may run during or after it reads freed memory;
 * stop the server, and let every posting thread finish its call, before destroying it. Only on a worker that ends
 * through a failed start does done run on another thread: the one that called httpasm_server_start (only a post held
 * up across a stop and that start can be there). */
int httpasm_upstream_post(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                          const uint8_t *body, size_t length, httpasm_upstream_done done, void *context);

/* (M5's client, C1) httpasm_upstream_post with the body lent rather than copied: the request's head is serialized
 * here (the request may go when this returns), and the worker sends head and body with one sendmsg from the caller's
 * memory - no copy of the body anywhere before the kernel's. The body must stay allocated and unchanged until done()
 * runs: every attempt reads it from there, a retry on another connection included. Measured on a 1 MiB upload, a
 * lent body cost half a copied one's CPU; a body of a few KiB costs about what its copy does. The same arguments,
 * results and refusals as httpasm_upstream_post; a refused post leaves the body unread.
 * Footgun: a body freed or changed before done() is sent freed or changed - lend only what nothing else writes. */
int httpasm_upstream_post_borrowed(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                   const uint8_t *body, size_t length, httpasm_upstream_done done, void *context);

/* (M5's client, C1) Ends a posted request early, from any thread: the worker that holds the request whose done()
 * would get this context drops it from its pool's wait for a connection, or closes the connection it is on - dialing,
 * sending, or awaiting its answer: the upstream sees the request cut short - and calls done(context, NULL, NULL,
 * -ECANCELED) on itself; a lent body is the caller's again from then. The cancel is posted to every worker, as a
 * request is posted, and each takes it after the posts that came before it - so a cancel made after its post returned
 * always finds the request unless it ended first; a request already answered or failed is left as it is, done() as
 * it came - (C4h) a streamed answer only once on_body told its final status: whatever of it still waits for its reader, a
 * cancel ends it. Returns 0; -EINVAL (a NULL argument); -ECANCELED (the server is not running: a stop ends every request
 * itself); -ENOMEM (nothing done: the request goes on to its own end).
 * Footgun: the context is the request's key - reuse one only once its done() ran and its last cancel returned, or a
 * cancel may end the request that has it next; the server must outlive the call, as for a post. */
int httpasm_upstream_cancel(httpasm_server *server, void *context);

/* (M5's client, C2) A streamed answer's body on its way: the handle httpasm_upstream_post_streamed's head callback
 * gives, valid until the body's final status (httpasm_upstream_body) - opaque. */
typedef struct httpasm_upstream_stream httpasm_upstream_stream;

/* (C2) A streamed post's head, on the worker: stream names the body still on its way - response's head whole, its body
 * NULL and body_length 0, every pointer valid until this returns - or is NULL when no body follows: the answer came
 * whole with its head (response as httpasm_upstream_done gets it, the body in it) or failed (response NULL, error < 0,
 * as done()'s errors). Copy what is kept: the head's octets are the input's, reused for the body once this returns. */
typedef void (*httpasm_upstream_head)(void *context, httpasm_upstream_stream *stream,
                                      const httpasm_client_response *response, int error);

/* (C2) A streamed body's octets, on the worker: octets[0..length), valid until it returns, and status 0 (more to come),
 * 1 (the body's end: no call follows) or < 0 (the body failed - -ECONNRESET, -ETIMEDOUT, -ECANCELED, -EMSGSIZE,
 * -(HTTPASM_ERROR_RULE + a rule), (C5) an HTTP/2 or HTTP/3 error code behind HTTPASM_ERROR_STREAM_RESET and its two neighbours: no
 * call follows). Pushed (the post without HTTPASM_UPSTREAM_STREAM_PULL): called as the worker
 * decodes the body, each time with what is there; a nonzero return pauses the connection's reads until
 * httpasm_upstream_resume (the return of a call with status != 0 is not read). Pulled: called once for each
 * httpasm_upstream_read, octets that read's buffer and length what was put in it - and once with no read waiting
 * (octets NULL) for a cancel's or a stop's final status. (C5) Trailer fields that came behind the body are told in the
 * call with status 1, to whoever asks there: httpasm_upstream_trailers. */
typedef int (*httpasm_upstream_body)(void *context, const uint8_t *octets, size_t length, int status);

/* (M5's client, C5) The trailer fields behind a streamed body: those of HTTP/1.1's last chunk, or HTTP/2's and HTTP/3's
 * HEADERS behind the DATA. gRPC says there, and nowhere else, whether a call succeeded (grpc-status). For on_body's
 * call with status 1: *count records, each flagged HTTPASM_FIELD_FLAG_TRAILER, valid with everything they point at until
 * that call returns; NULL and 0 where none came - and before the body's end, for a body that failed and for a NULL stream too. count
 * may be NULL. (An answer that head() gets whole has them in its response.) A section that breaks its version's rules
 * fails the body, -(HTTPASM_ERROR_RULE + the rule), and tells none. After a drain (httpasm_upstream_drain) they are there
 * where the worker read that far.
 * Footgun: that call is the only place: the stream's record is freed once it returned, and a question from another
 * thread, or later, reads freed memory. Copy what is kept.
 * Footgun: a trailer is no field of the head that came late. Whoever adds them to the head's lets a server change what was decided by
 * those - a length, a cache's rule, a cookie -: RFC 9110 6.5.1 allows it only for a field whose definition does. */
const httpasm_field *httpasm_upstream_trailers(const httpasm_upstream_stream *stream, uint32_t *count);

#define HTTPASM_UPSTREAM_STREAM_PULL  1u   /* (C2) pulled reads: nothing is read past the head until a read lends its
                                              buffer (httpasm_upstream_read); without it, pushed chunks */
#define HTTPASM_UPSTREAM_READ_FILL    1u   /* (C2) httpasm_upstream_read's flag: answered only once the buffer is
                                              full, the body ended or it failed */
#define HTTPASM_UPSTREAM_STREAM_LENT  2u   /* (C2) the request's body lent until the answer's head (or its final
                                              failure), as httpasm_upstream_post_borrowed lends it; copied without */

/* (M5's client, C2: the owner's pick of 2026-12-17, "measure both") httpasm_upstream_post whose answer streams: head()
 * as soon as the answer's head is whole, then the body as it comes - pushed to on_body as the worker decodes it, or
 * (HTTPASM_UPSTREAM_STREAM_PULL) pulled into the buffers httpasm_upstream_read lends. An answer whose whole body came
 * with its head goes to head() whole, stream NULL, as httpasm_upstream_done would get it: nothing streams. A streamed
 * body is not bounded by the upstream's max_response (it bounds the answers held whole): the reader holds the body, the
 * library one input of it at most: 64 KiB, or over HTTP/2 and HTTP/3 what the server may send ahead of the reader. Before the head, a request is retried and cancelled as a post is; after
 * it, a failure and a cancel (httpasm_upstream_cancel, the same context) end the body with that status in on_body, and
 * a stop lets it go on within its grace, then ends it (-ECANCELED). No resume or read may follow the stream's final
 * status: serialize them with on_body's final call - one racing it may touch the record after its free. Returns as
 * httpasm_upstream_post; -EINVAL also for a NULL head or on_body, or a flag not known.
 * (C3a step 2) To an HTTP/2 member (HTTPASM_UPSTREAM_MEMBER_H2C) the body comes from its stream's frames: pushed, each
 * DATA frame's octets as they came; pulled, straight into the read waiting (or held for the next). (C4h) How far the server
 * may send ahead of the reader: next to it the stream's window, 64 KiB, and what the read that waits has room for; from a
 * millisecond away 1 MiB, and up to 16 MiB while it waits for more, for a window a round trip is all that comes. It may send more
 * only as the reader takes octets, or lends room for them, so a reader that waits - paused, or no read lent - holds
 * that stream's server alone, the connection and its other streams going on, and holds no response timeout. A body
 * whose end, or failure, came while its reader waited stays with the octets held: the reader gets them, then the end
 * - status 1 with the last ones, or the failure on its own (a fill read short of full gets the failure, its octets
 * dropped). A cancel ends such a body too, as it ends any whose final status was not told yet: -ECANCELED, what is held
 * dropped.
 * (C3e) "Came with its head" over HTTP/2: the frames right after the head in the read that brought it are its stream's
 * DATA alone, its data in one frame at most, the last with END_STREAM - and the request's own content has all gone (a
 * GET's at its HEADERS): head() gets it whole, the body lent from the connection's input until it returns. Measured on
 * small answers against .NET's handler, streaming such a body cost a read posted back and an on_body call each time.
 * (C5) Its trailers may be behind the data in that read, one HEADERS frame that ends the stream: so a server answers a unary
 * gRPC call. Then too head() gets it whole, with them in the response - but for data past max_response, which streams. HTTP/3's
 * answers go by the same rules.
 * Footgun: pushed, on_body's octets come as fast as the server sends - copy and return, or pause; a pause holds the
 * connection, which the server's own sending then waits on. */
int httpasm_upstream_post_streamed(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                   const uint8_t *body, size_t length, uint32_t flags, httpasm_upstream_head head,
                                   httpasm_upstream_body on_body, void *context);

/* (C2) Pushed: reads on after on_body asked to pause. Only while paused: a paused connection is not read and nothing on
 * it is looked at - a reset that came meanwhile is met after this resume, behind the octets the kernel holds (a cancel
 * or a stop ends the body at once). From any thread; once per pause. Returns 0; -EINVAL (a NULL argument, or a pulled
 * stream); -EBUSY (a resume or read of this stream is already on its way); -ECANCELED (its worker ended: a caller's
 * mistake, past the final status). */
int httpasm_upstream_resume(httpasm_server *server, httpasm_upstream_stream *stream);

/* (C2) Pulled: lends buffer[0..capacity) for the body's next octets; on_body then gets them on the worker - as many as
 * came, at least one, or status 1 at the end (with any last octets) or < 0. With HTTPASM_UPSTREAM_READ_FILL the read
 * is answered only once its buffer is full, the body ended (status 1, the octets that came) or it failed: a whole body
 * read into one buffer in one answer - what a caller that buffers the body wants (the read waits for the octets the
 * server has not sent yet, within the response timeout). A body of known length is read from the socket straight into the
 * buffer, (C5) or opened into it from its TLS records; a chunked one, and one that ends with the connection, are copied out of the
 * connection's input. (C4h; over HTTP/1.1 since C5) A read gets all that came for it in one turn of the connection, many chunks, records,
 * frames or datagrams, and next to an HTTP/2 server its room is what the server may send: lend a large buffer (a long body read in
 * 256 KiB costs a fraction of one read in 16). What came before the connection failed is such an answer too, with status 0: the
 * failure is the next read's (a fill read short of full gets the failure alone). Octets that break HTTP/1.1's framing, a chunk
 * without a size, are refused with whatever came in one receive with them, good chunks too. One read at a time;
 * between reads nothing is read (nor looked at, as for a pause), so the server's sending waits in TCP for a reader
 * that waits. From any thread. The buffer must stay until on_body returns. Returns 0; -EINVAL (a NULL argument,
 * capacity 0, a flag not known, or a pushed stream); -EBUSY (a read is already on its way); -ECANCELED (its worker
 * ended: a caller's mistake, past the final status). */
int httpasm_upstream_read(httpasm_server *server, httpasm_upstream_stream *stream, uint8_t *buffer, size_t capacity,
                          uint32_t flags);

/* (C2: the owner's pick of 2026-12-18, "Drain, then reuse") Gives the body up before its end, from any thread, and
 * keeps its connection when that is cheap: the worker reads the rest and drops it - no more than max of the body's
 * octets (those it holds included; framing and TLS records not counted), within timeout_ms - and the connection then
 * goes back to its pool as any answer's does. on_body's final call says how it went: status 1 with no octets when the
 * body ended within both; else a failure, the connection closed: -EMSGSIZE (more was left than max - known at once
 * for a Content-Length body, met on the way for a chunked one), -ECANCELED (a body delimited by the close, whose end
 * is the close: nothing to keep; or a read the worker took and had not answered - a drain made while a read was on
 * its way ends the stream as a cancel does, that read answered with the status), -ETIMEDOUT (timeout_ms passed
 * first), or the error the connection met. Pulled or pushed; on_body gets no octets once the worker took the drain
 * (a pushed body's chunks may come until then). max 0 keeps only a connection whose body has nothing left;
 * SocketsHttpHandler's own limits are 1 MiB within 2 s (MaxResponseDrainSize, ResponseDrainTimeout). No call on the
 * stream may follow a drain. (C3a step 2) Over HTTP/2 nothing is read: the connection stays whatever one stream does, so
 * the stream is reset (RST_STREAM CANCEL), what it holds dropped, and the final status comes at once - 1 whatever max
 * and timeout_ms, or the failure a body whose end came first waited with (a read taken: -ECANCELED, as above).
 * Returns 0; -EINVAL (a NULL argument); -EBUSY (a resume or read of this stream was posted and not taken yet);
 * -ECANCELED (its worker ended: a caller's mistake, past the final status). */
int httpasm_upstream_drain(httpasm_server *server, httpasm_upstream_stream *stream, size_t max, uint32_t timeout_ms);

/* (C2: the owner's pick of 2026-12-18, "The rest of C2") A piece of a request body that streams
 * (httpasm_upstream_post_upload): the caller's memory - the struct and its octets both - lent to the library from
 * httpasm_upstream_send until on_sent gives it back. */
typedef struct httpasm_upstream_piece {
    void *library[3];           /* the library's while the piece is lent: its links on the worker */
    const uint8_t *octets;      /* the piece's octets (NULL only with a length of 0) */
    size_t length;
    uint32_t flags;             /* HTTPASM_UPSTREAM_PIECE_LAST: the body ends with this piece (any length, 0 too) */
    uint32_t reserved;          /* 0 */
} httpasm_upstream_piece;

#define HTTPASM_UPSTREAM_PIECE_LAST      1u            /* (C2) httpasm_upstream_piece's flag: the body's last piece */
#define HTTPASM_UPSTREAM_LENGTH_UNKNOWN  ((size_t)-1)  /* (C2) httpasm_upstream_post_upload's length: chunked */

/* (C2) A lent piece given back, on the worker: status 0 once its octets left (over TLS, once sealed into records; (C3b)
 * over HTTP/2, once copied into the stream's DATA frames; (C4b) over HTTP/3, once the server acknowledged them, but a
 * small piece's once copied: httpasm_upstream_post_upload), < 0 when the upload ended without them - the upload's
 * failure, -ECANCELED for a piece that reached an upload already ended (or one whose body a final answer refused, or
 * (C3b) over HTTP/2 one held when the answer ended first), -EINVAL for one after the last piece. The piece and its
 * octets are the caller's again in this call. (C2: Expect: 100-continue) piece NULL, status 0: an upload that
 * expects 100 (Continue) may send its body now - the server's 100 came, or expect_timeout_ms passed - called once,
 * before any piece's own on_sent, and never when a final answer came first. */
typedef void (*httpasm_upstream_sent)(void *context, httpasm_upstream_piece *piece, int status);

/* (C2: the owner's pick of 2026-12-18, "The rest of C2": streamed uploads) httpasm_upstream_post_streamed whose
 * request body follows the post in pieces (httpasm_upstream_send): framed by length (Content-Length) when it is known -
 * the pieces must add up to it exactly - or chunked for HTTPASM_UPSTREAM_LENGTH_UNKNOWN. *stream is the upload's handle
 * at once, and the one head() names when the answer's body streams; flags as post_streamed's for the answer
 * (HTTPASM_UPSTREAM_STREAM_PULL). The worker writes the head as soon as it has a connection, then each piece in the
 * order sent as it comes, giving each back to on_sent once its octets left, and reads the answer once the last piece
 * left; between pieces the connection waits for nothing, with no timer (the caller's own bounds the wait). A failure
 * ends the upload with head()'s error, the pieces it holds given back first with the same status: a body longer or
 * shorter than length (-EMSGSIZE), the connection's, a cancel's (httpasm_upstream_cancel, the same context). Before
 * its head left a request is retried as a post is; once it began to leave, never. Returns as
 * httpasm_upstream_post_streamed; -EINVAL also for a NULL on_sent or stream, or a flag but
 * HTTPASM_UPSTREAM_STREAM_PULL; *stream is NULL unless 0 is returned.
 * Footgun: no send may follow the upload's final status (head()'s error, or its answer's body's final status) - a
 * caller serializes its sends with those callbacks, as with reads - and every piece lent comes back through on_sent,
 * a failure's too: keep its memory until then. (C2: Expect: 100-continue) With HTTPASM_REQUEST_EXPECT_CONTINUE and
 * a body (length unknown, or above 0) the head leaves alone and the pieces wait - held as they come - for the
 * server's 100 (Continue) or the upstream's expect_timeout_ms; then on_sent(context, NULL, 0) says the body may
 * come (a caller that makes its body only then, as .NET's handler serializes its content only then, makes none for
 * a server that refuses). A final answer first comes to head() with no such call: the pieces held go back with
 * -ECANCELED, as do any sent later, and the connection closes after the answer.
 * (C3b) To an HTTP/2 member the upload is a stream: no chunked framing (DATA frames carry the pieces, END_STREAM the
 * last; a known length goes as content-length), each piece copied into frames within the stream's and the
 * connection's windows and given back once in them, the connection carrying other streams while this one waits for
 * pieces. The answer may come and stream while the upload still goes (the server's choice); if it ends first, the
 * stream is reset with CANCEL and the pieces held go back with -ECANCELED. Refused by the server (REFUSED_STREAM, or
 * past GOAWAY's last stream id) it goes again only while no piece went back - (C5) else it ends -EAGAIN: nothing was done
 * with it, and a caller that has its whole body still, or can make it once more, may post it anew. With
 * Expect: 100-continue a final answer first refuses the body as above, but the stream is reset with CANCEL and the
 * connection kept.
 * (C4b) To an HTTP/3 member it is a stream the same way, and a piece comes back later: QUIC reads its octets where they
 * lie, to send them again if they are lost, until the server acknowledged them - a round trip, or as long as the
 * server's windows hold them back. So a caller that wants the path kept full lends as many octets as it holds (its
 * bandwidth times its round trip), not one piece at a time. A small piece (8 KiB at most, no larger one out before it)
 * is copied instead and comes back at once, while no more than 256 KiB of the upload wait for their acknowledgment: a
 * caller that flushes a little at a time waits for no round trip. Pieces still out when the answer ends come back 0,
 * what the server had not acknowledged copied and still on its way - past 1 MiB of it, or without the memory, the rest
 * is cancelled and they come back -ECANCELED. A server that asks for no more of the body (STOP_SENDING) gives them
 * back -ECANCELED too, and its answer still comes. */
int httpasm_upstream_post_upload(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                 size_t length, uint32_t flags, httpasm_upstream_head head,
                                 httpasm_upstream_body on_body, httpasm_upstream_sent on_sent, void *context,
                                 httpasm_upstream_stream **stream);

/* (C2) Lends an upload's next piece (httpasm_upstream_post_upload): pushed onto its worker's posts' stack as a post
 * is - no allocation, any number lent at once - and written in the order sent. From any thread, on_sent's included.
 * Returns 0 (on_sent will be called exactly once for it); -EINVAL (a NULL argument, a stream that is no upload, a
 * flag but HTTPASM_UPSTREAM_PIECE_LAST, reserved not 0, octets NULL with a length; nothing lent); -ECANCELED (its
 * worker ended: a caller's mistake, past the final status - the piece is not lent). */
int httpasm_upstream_send(httpasm_server *server, httpasm_upstream_stream *stream, httpasm_upstream_piece *piece);

/* ------------------------------------------------------------------------------------------
 * The proxy (phase G2): an httpasm_handler that routes each request by its host to an upstream
 * and relays the answer, behind a gateway's access rules - by the client's network, and by a
 * client certificate's fingerprint. Run it as a server's handler (handler httpasm_proxy_handler,
 * context the proxy); its routes, rules and fingerprints swap live (httpasm_proxy_update), so a
 * gateway reloads its configuration without dropping a connection. Linux, like the server.
 *
 * What a request goes through, in order:
 *   1. Access: the first rule whose network holds the client's address (httpasm_exchange_peer)
 *      decides - ALLOW serves it, DENY answers 403, CERTIFICATE serves it only over TLS with a
 *      client certificate whose leaf's SHA-256 is one of the fingerprints (a resumed session's
 *      leaf counts), 403 otherwise. No rule holds the address: served.
 *   2. CONNECT is answered 501 (no tunnels yet).
 *   3. Routing: the request's authority (Host, or HTTP/2's :authority) without its port, compared
 *      without case to each route's host; none matches - the default route, or 421 (Misdirected
 *      Request: RFC 9110 15.5.20) without one. No authority at all (HTTP/1.0): 421.
 *   4. Forwarding (RFC 9110 7.6): the request goes on as HTTP/1.1 with its method, its target
 *      (an absolute-form target as origin-form), Host from the authority, its body (decoded) with
 *      Content-Length, and its end-to-end fields. Left behind: the hop-by-hop fields (Connection
 *      and every field it lists, Keep-Alive, Proxy-Connection, TE, Transfer-Encoding, Upgrade,
 *      Trailer, Proxy-Authenticate, Proxy-Authorization), Expect, Content-Length and Host (the
 *      request's own framing), the request's trailer fields, and any X-Forwarded-For, -Proto or
 *      -Host the client sent. Added: X-Forwarded-For (the client's address), X-Forwarded-Proto
 *      ("https" over TLS, else "http"), X-Forwarded-Host (the authority as received), and
 *      Early-Data: 1 for a request that came in TLS 0-RTT data (RFC 8470 5.1). HTTP/2's cookie
 *      fields are joined into one, "; " between them (RFC 9113 8.2.3).
 *      Credentials that authenticate a connection - Authorization with NTLM, Negotiate, Kerberos
 *      or CredSSP, or one that cannot be read to its end - end the upstream connection they go
 *      over with their answer, so no other client's request is served as this one's (RFC 4559 6).
 *      Negotiate with Kerberos works so, each request with credentials of its own. NTLM does not:
 *      its three messages need one connection, and the third is refused. (To an upstream member
 *      that speaks HTTP/2 nothing closes: IIS and ASP.NET Core take these schemes over HTTP/1.1
 *      alone.)
 *   5. The answer: its status, its end-to-end fields (the same hop-by-hop ones left behind, and
 *      Content-Length and Date, which the server writes itself), its body; a HEAD's answer keeps
 *      the upstream's Content-Length. An upstream that fails: 504 when it timed out, 503 when the
 *      server is stopping, out of memory or, for all of try_duration_ms, out of descriptors for a
 *      connection, or the upstream says every time that it did not process
 *      the request (-EAGAIN), 502 for everything else (refused, reset, too large, invalid) - and 502
 *      too for an answer the client's protocol cannot carry, (M5's client, C5) 503 for one that
 *      finds no memory. The client always has one of these, its stream's reset (HTTP/2) or its
 *      connection's end.
 * ------------------------------------------------------------------------------------------ */

typedef struct httpasm_proxy httpasm_proxy;         /* opaque */

/* What an access rule asks of the clients of its network. */
typedef enum httpasm_access {
    HTTPASM_ACCESS_ALLOW = 0,           /* served */
    HTTPASM_ACCESS_DENY = 1,            /* answered 403 */
    HTTPASM_ACCESS_CERTIFICATE = 2      /* served only over TLS, with a client certificate whose
                                           leaf's SHA-256 is one of the options' fingerprints;
                                           403 otherwise (cleartext included). The certificate is
                                           only asked for by a TLS configuration with
                                           HTTPASM_TLS_CLIENT_AUTH_REQUEST: give it to these
                                           clients with httpasm_proxy_tls_select */
} httpasm_access;

/* One route (32 octets): requests for a host go to an upstream. */
typedef struct httpasm_proxy_route {
    const uint8_t *host;                /* the host (a name - letters, digits, '-', '.', '_' - or an
                                           IP literal in brackets), compared without case and
                                           without the request's port; NULL: the default route,
                                           for every host no other route names (at most one) */
    uint32_t host_length;               /* 1 to 255; 0 with NULL */
    uint32_t flags;                     /* zero: none defined yet */
    httpasm_upstream *upstream;         /* the proxy takes a reference of its own: the caller may
                                           release its own at once (httpasm_upstream_destroy) */
    uint64_t reserved;                  /* zero */
} httpasm_proxy_route;

/* One access rule (16 octets): a network and what its clients must show. */
typedef struct httpasm_access_rule {
    uint32_t network;                   /* IPv4, network byte order, with no bit set past the
                                           prefix (192.168.50.0, not 192.168.50.7, for a /24) */
    uint32_t prefix;                    /* its prefix length, 0 to 32 (32: one address; 0: all) */
    httpasm_access access;
    uint32_t reserved;                  /* zero */
} httpasm_access_rule;

/* A proxy's settings (56 octets), copied by create and update: the caller's arrays may go when
 * they return. */
typedef struct httpasm_proxy_options {
    const httpasm_proxy_route *routes;  /* the routes: no two name the same host */
    uint32_t route_count;               /* 1 to 1024 */
    uint32_t rule_count;                /* 0 to 256 */
    const httpasm_access_rule *rules;   /* in order: the first whose network holds the client
                                           decides; NULL with 0 (everyone is served) */
    const uint8_t *fingerprints;        /* the SHA-256 of each client leaf certificate a
                                           CERTIFICATE rule accepts, 32 octets each, one after
                                           the other (sha256 over the certificate's DER) */
    uint32_t fingerprint_count;         /* 0 to 65536 */
    uint32_t flags;                     /* zero: none defined yet */
    const httpasm_tls13_server_config *certificate_tls;  /* what httpasm_proxy_tls_select gives
                                           the clients a CERTIFICATE rule covers: a configuration
                                           with HTTPASM_TLS_CLIENT_AUTH_REQUEST (or _REQUIRE),
                                           kept by pointer - it must outlive every connection that
                                           started under it, across updates; NULL: none */
    uint64_t reserved;                  /* zero */
} httpasm_proxy_options;

/* A proxy with these options. NULL on failure with *error (error may be NULL): -EINVAL for options
 * it cannot use (no routes or more than 1024, a host empty, longer than 255 octets, holding a port
 * or an octet a host cannot, two routes for one host, two default routes, a route without an
 * upstream, a rule with a prefix past 32, an unknown access or network bits past its prefix, more
 * than 256 rules or 65536 fingerprints, an array missing for its count, a flag or reserved field
 * set), or -ENOMEM. */
httpasm_proxy *httpasm_proxy_create(const httpasm_proxy_options *options, int *error);

/* Replaces the proxy's routes, rules, fingerprints and certificate_tls while servers run it: each
 * request is routed under the old set or the new one, never a mixture; requests already sent go
 * on to their old upstreams, which the proxy then releases (upstream connections of one nothing
 * holds any more close as they go idle). Returns once no request reads the old set any more (a
 * handler's time at most), then 0; -EINVAL as create (the proxy unchanged), or -ENOMEM.
 * Thread-safe: concurrent updates take turns. */
int httpasm_proxy_update(httpasm_proxy *proxy, const httpasm_proxy_options *options);

/* Frees the proxy and releases its upstreams. Footgun: only after every server that runs it
 * stopped (a handler running meanwhile reads freed memory); its answers still on their way end
 * with the stop. NULL does nothing. */
void httpasm_proxy_destroy(httpasm_proxy *proxy);

/* The handler: give it to a server with the proxy as its context. An exchange over QUIC (HTTP/3) is
 * answered 501 (not proxied yet); an IPv6 client is refused 403 while any access rule exists (its
 * address fits no rule's IPv4 network: fail closed), and otherwise proxied without X-Forwarded-For
 * (the proxy writes IPv4 addresses alone). */
void httpasm_proxy_handler(void *context, httpasm_exchange *exchange);

/* An httpasm_tls_select_fn (the server options' tls_select, context the proxy): the options'
 * certificate_tls for a client a CERTIFICATE rule covers - the first rule whose network holds its
 * address - and NULL (the server's own configuration) for every other client, an IPv6 one among
 * them (its address in no rule's IPv4 network). So only those clients are asked for a
 * certificate: a LAN browser never sees the request. */
const httpasm_tls13_server_config *httpasm_proxy_tls_select(void *context, const httpasm_address *peer);

#ifdef __cplusplus
}
#endif

#endif /* HTTPASM_H */
