; =============================================================================
; httpasm_abi.inc - the C ABI's structures and constants, for NASM: the same layouts as
; src/HttpAsm/include/httpasm.h, offset for offset. A change here is a change there, and in the
; tests' copies (tests/HttpAsm.Tests/Native.cs), which check every size.
; =============================================================================
%ifndef HTTPASM_ABI_INC
%define HTTPASM_ABI_INC

%include "generated/field_ids.inc"

; -----------------------------------------------------------------------------
; httpasm_field: one field line (32 octets). name and value point into memory the caller owns
; (the received head, or a decoder's buffer); neither is NUL-terminated.
; -----------------------------------------------------------------------------
struc httpasm_field
    .name:          resq 1      ; const uint8_t *
    .value:         resq 1      ; const uint8_t *
    .name_length:   resd 1      ; uint32_t
    .value_length:  resd 1      ; uint32_t
    .id:            resw 1      ; uint16_t: HTTPASM_FIELD_*, 0 when not a known field
    .flags:         resw 1      ; uint16_t: HTTPASM_FIELD_FLAG_*
    .reserved:      resd 1
endstruc

HTTPASM_FIELD_FLAG_TRAILER      equ 0x0001  ; the field came in a trailer section
; HPACK (and QPACK): decoder out, the field came as a literal never indexed; encoder in, encode it
; so. A sensitive field (a credential) must keep this representation when it is forwarded
; (RFC 7541 6.2.3, 7.1.3), so it never reaches any compression context.
HTTPASM_FIELD_FLAG_NEVER_INDEXED equ 0x0002
; HPACK (and QPACK) encoder in: do not add the field to the dynamic table (a value unlikely to
; repeat, which would only push useful entries out).
HTTPASM_FIELD_FLAG_NO_INDEX     equ 0x0004

; -----------------------------------------------------------------------------
; httpasm_request: one request's head, as every HTTP version presents it (96 octets).
; -----------------------------------------------------------------------------
struc httpasm_request
    .method:            resq 1  ; const uint8_t *: the method token
    .target:            resq 1  ; const uint8_t *: the request-target (HTTP/1.1) or :path (HTTP/2)
    .authority:         resq 1  ; const uint8_t *: the authority, or NULL (see httpasm.h)
    .scheme:            resq 1  ; const uint8_t *: the scheme, or NULL
    .fields:            resq 1  ; httpasm_field *: the caller's array, filled from index 0
    .content_length:    resq 1  ; uint64_t: with HTTPASM_REQUEST_CONTENT_LENGTH
    .method_length:     resd 1
    .target_length:     resd 1
    .authority_length:  resd 1
    .scheme_length:     resd 1
    .field_count:       resd 1
    .flags:             resd 1  ; HTTPASM_REQUEST_*
    .head_length:       resd 1  ; HTTP/1.x: the head's octets, leading empty lines included
    .method_id:         resw 1  ; HTTPASM_METHOD_*, 0 for any other method
    .version:           resb 1  ; 10 = HTTP/1.0, 11 = HTTP/1.1, 20 = HTTP/2
    .target_form:       resb 1  ; HTTPASM_TARGET_*
    .error:             resw 1  ; HTTPASM_ERROR_* when parsing failed, else 0
    .reserved0:         resw 1
    .reserved1:         resd 1
    .connection:        resq 1  ; (M5's client, C5) an upstream's request: the pinned connection it must go over; 0: any
endstruc

; httpasm_request.flags
HTTPASM_REQUEST_KEEP_ALIVE      equ 0x0001  ; the connection persists after the response (RFC 9112 9.3)
HTTPASM_REQUEST_CONTENT_LENGTH  equ 0x0002  ; content_length holds the body's length
HTTPASM_REQUEST_CHUNKED         equ 0x0004  ; the body is chunked (RFC 9112 7.1)
HTTPASM_REQUEST_EXPECT_CONTINUE equ 0x0008  ; Expect: 100-continue (RFC 9110 10.1.1)
HTTPASM_REQUEST_HOST            equ 0x0010  ; a Host field was present
HTTPASM_REQUEST_TE_TRAILERS     equ 0x0020  ; TE lists "trailers": the client accepts trailer fields
HTTPASM_REQUEST_UPGRADE         equ 0x0040  ; an Upgrade field was present (HttpAsm does not switch)
HTTPASM_REQUEST_CLOSE           equ 0x0080  ; Connection: close was present
HTTPASM_REQUEST_EARLY_DATA      equ 0x0100  ; (HTTPS, M2 step 5) the request's head began in TLS 0-RTT
                                            ; data: replayable (RFC 8470: 425 unless harmless twice)
HTTPASM_REQUEST_PUSHED          equ 0x0200  ; (M4 step 8) a request the server promised itself (server push:
                                            ; httpasm_exchange_push) - its exchange answers a PUSH_PROMISE
HTTPASM_REQUEST_PIN             equ 0x0400  ; (M5's client, C5) an upstream's request: a session challenge that answers it, or the
                                            ; server's last word, pins its connection to the caller
HTTPASM_REQUEST_RAW_TARGET      equ 0x1000  ; the target holds octets that no URI may: out of a parser that was told to take them (HTTPASM_H1_RAW_TARGETS); into a writer,
                                            ; which refuses such a target without it
HTTPASM_REQUEST_ABSOLUTE        equ 0x0800  ; (M5's client, C5) httpasm_h1_write_request: the target as an http URI, for an HTTP
                                            ; proxy (RFC 9112 3.2.2)

; httpasm_request.method_id: the methods of RFC 9110 section 9.3, and PATCH (RFC 5789)
HTTPASM_METHOD_GET              equ 1
HTTPASM_METHOD_HEAD             equ 2
HTTPASM_METHOD_POST             equ 3
HTTPASM_METHOD_PUT              equ 4
HTTPASM_METHOD_DELETE           equ 5
HTTPASM_METHOD_CONNECT          equ 6
HTTPASM_METHOD_OPTIONS          equ 7
HTTPASM_METHOD_TRACE            equ 8
HTTPASM_METHOD_PATCH            equ 9

; httpasm_request.target_form (RFC 9112 section 3.2)
HTTPASM_TARGET_ORIGIN           equ 1       ; "/path?query"
HTTPASM_TARGET_ABSOLUTE         equ 2       ; "http://host/path"
HTTPASM_TARGET_AUTHORITY        equ 3       ; "host:port", CONNECT only
HTTPASM_TARGET_ASTERISK         equ 4       ; "*", OPTIONS only

; httpasm_request.error: why a head was refused (the tests name each one)
HTTPASM_ERROR_BARE_LF               equ 1   ; a line ended in LF without CR
HTTPASM_ERROR_METHOD                equ 2   ; the method is not a token
HTTPASM_ERROR_REQUEST_LINE          equ 3   ; the request-line's elements are not separated by single SPs
HTTPASM_ERROR_TARGET                equ 4   ; the request-target holds an octet or escape a URI may not
HTTPASM_ERROR_TARGET_TOO_LONG       equ 5   ; longer than the limit: 414
HTTPASM_ERROR_TARGET_FORM           equ 6   ; the target's form does not suit the method
HTTPASM_ERROR_VERSION               equ 7   ; not HTTP-version's grammar
HTTPASM_ERROR_VERSION_UNSUPPORTED   equ 8   ; a major version other than 1: 505
HTTPASM_ERROR_OBS_FOLD              equ 9   ; a line starts with whitespace (obsolete line folding)
HTTPASM_ERROR_FIELD_NAME            equ 10  ; a field name is empty or not a token
HTTPASM_ERROR_WHITESPACE_BEFORE_COLON equ 11 ; whitespace between a field name and its colon
HTTPASM_ERROR_FIELD_VALUE           equ 12  ; a field value holds a control character
HTTPASM_ERROR_HEAD_TOO_LARGE        equ 13  ; the head exceeds the limit: 431
HTTPASM_ERROR_TOO_MANY_FIELDS       equ 14  ; more field lines than the fields array holds: 431
HTTPASM_ERROR_HOST_MISSING          equ 15  ; an HTTP/1.1 request without Host
HTTPASM_ERROR_HOST_DUPLICATE        equ 16  ; more than one Host line
HTTPASM_ERROR_HOST_INVALID          equ 17  ; Host is not uri-host [ ":" port ]
HTTPASM_ERROR_CONTENT_LENGTH        equ 18  ; Content-Length is not 1*DIGIT, or its values differ
HTTPASM_ERROR_TE_AND_CL             equ 19  ; both Transfer-Encoding and Content-Length
HTTPASM_ERROR_TE_HTTP10             equ 20  ; Transfer-Encoding in an HTTP/1.0 message
HTTPASM_ERROR_TE_NOT_CHUNKED        equ 21  ; chunked is missing or not the final coding
HTTPASM_ERROR_TE_UNKNOWN            equ 22  ; a transfer coding HttpAsm does not implement: 501
HTTPASM_ERROR_EXPECT                equ 23  ; an expectation other than 100-continue: 417
HTTPASM_ERROR_FRAMING_FIELD         equ 24  ; a writer was given a field it owns (Content-Length, ...), or a TE but a request's "trailers"
HTTPASM_ERROR_STATUS                equ 25  ; a status code outside 100-599, or a malformed status-line
HTTPASM_ERROR_CHUNK                 equ 26  ; malformed chunked framing
HTTPASM_ERROR_AUTHORITY             equ 27  ; a writer was given an authority with octets a Host may not hold
; HPACK decoding errors (RFC 7541): each is a COMPRESSION_ERROR for the whole HTTP/2 connection,
; because the decoder's dynamic table can no longer be trusted to match the peer's encoder.
HTTPASM_ERROR_HPACK_INDEX           equ 28  ; index 0, or past the static and dynamic tables
HTTPASM_ERROR_HPACK_INTEGER         equ 29  ; an integer past 2^32-1, or with more than 5 continuation octets
HTTPASM_ERROR_HPACK_TRUNCATED       equ 30  ; the block ends inside a representation
HTTPASM_ERROR_HPACK_HUFFMAN         equ 31  ; EOS in a string, or padding longer than 7 bits or not all ones
HTTPASM_ERROR_HPACK_SIZE_UPDATE     equ 32  ; a table size update after a field, or above the limit; or none where a lower limit needs one
HTTPASM_ERROR_HPACK_LIMIT           equ 33  ; httpasm_hpack_init: a limit past HTTPASM_HPACK_MAX_LIMIT, or memory too small
; HTTP/2 malformed requests (RFC 9113 8.1.1): a stream error PROTOCOL_ERROR for that request only.
HTTPASM_ERROR_H2_PSEUDO             equ 34  ; a pseudo-field unknown, repeated, a response's, after a regular field, or in trailers
HTTPASM_ERROR_H2_MISSING            equ 35  ; :method, :scheme or :path (CONNECT: :authority) missing or empty
HTTPASM_ERROR_H2_CONNECTION_FIELD   equ 36  ; Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding, Upgrade; TE other than "trailers"
HTTPASM_ERROR_H2_AUTHORITY          equ 37  ; :authority empty, not uri-host [ ":" port ], a CONNECT's without a port of 1-65535, or Host naming another authority
; (M4 step 7a) QPACK (RFC 9204): each names the HTTP/3 connection error it stands for; after any of the first three the
; table no longer matches the peer's and must not be used again.
HTTPASM_ERROR_QPACK_DECOMPRESSION   equ 38  ; a field section that cannot be decoded: QPACK_DECOMPRESSION_FAILED (0x200)
HTTPASM_ERROR_QPACK_ENCODER_STREAM  equ 39  ; an encoder instruction refused: QPACK_ENCODER_STREAM_ERROR (0x201)
HTTPASM_ERROR_QPACK_DECODER_STREAM  equ 40  ; a decoder instruction refused: QPACK_DECODER_STREAM_ERROR (0x202)
HTTPASM_ERROR_QPACK_LIMIT           equ 41  ; init: a capacity or blocked count past the maximum, or memory too small; an undrained queue
HTTPASM_ERROR_QPACK_TOO_LARGE       equ 42  ; a field section holds an integer past 62 bits, or is 2 GiB or more: a stream error
                                            ; QPACK_DECOMPRESSION_FAILED (RFC 9204 7.4), the table intact
; (M5's client, C5) A request that was not sent, for its server had said that it takes none so large.
HTTPASM_ERROR_PEER_FIELD_LIMIT      equ 43  ; its fields come to more than SETTINGS_MAX_HEADER_LIST_SIZE, over HTTP/3 _MAX_FIELD_SECTION_SIZE
; (2027-01-01) The request-line as a whole, where a server limits it by itself (httpasm_h1_limits.max_line).
HTTPASM_ERROR_LINE_TOO_LONG         equ 44  ; longer than that: 414
; (M5's client, C5) HTTP authentication: why no answer was made, or what a server failed to prove.
HTTPASM_ERROR_AUTH_CHALLENGE        equ 60  ; no Digest challenge that can be answered
HTTPASM_ERROR_AUTH_USER             equ 61  ; a user name with a colon or a control character
HTTPASM_ERROR_AUTH_PASSWORD         equ 62  ; Basic: a password with a control character
HTTPASM_ERROR_AUTH_COUNT            equ 63  ; the nonce was counted to its end, 2^32 - 1
HTTPASM_ERROR_AUTH_CONTENT          equ 64  ; qop=auth-int, and no digest of the content
HTTPASM_ERROR_AUTH_PROOF            equ 65  ; Authentication-Info's rspauth is not this request's
HTTPASM_ERROR_AUTH_MEMORY           equ 66  ; a session's memory too small, or too few random octets

; HTTPS clients (M2 step 5): a TLS failure as an error code. httpasm_client_connect_tls and
; httpasm_client_send answer -(HTTPASM_ERROR_TLS_ALERT + the alert's description), plus
; HTTPASM_ERROR_TLS_PEER when the server sent the alert (it refused something of ours) rather
; than our engine (it refused something of the server's). Above every errno (Linux's stay below
; 4096) and every HTTPASM_ERROR_* rule, so no code is two things.
HTTPASM_ERROR_TLS_ALERT             equ 0x1000
HTTPASM_ERROR_TLS_PEER              equ 0x0100

; The HTTP clients: an HTTP rule broken - by the response, or by the request the writer refused -
; as an error code: httpasm_client_send (and the fetches, which return its answers) answer
; -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*). The rules alone (1 to 37) were errno's
; numbers too - -12 meant HTTPASM_ERROR_FIELD_VALUE and ENOMEM, -32 a rule and EPIPE (found in M3
; step 7d). Above every errno (Linux's stay below 4096), apart from the TLS codes (0x1000 to
; 0x11FF) and the fetch's (0x2001 on), so no code is two things.
HTTPASM_ERROR_RULE                  equ 0x3000

; (M5's client, C5) No connection to the origin came of an asynchronous upstream's dial: added to the errno that says why, which without
; it is that of a connection that was open. Nothing of the request went out on it.
HTTPASM_ERROR_CONNECT               equ 0x8000

; (M5's client, C5) A proxy between the client and the origin failed, or refused to connect: HTTPASM_ERROR_PROXY added to
; the errno, the TLS code or the rule that says how; or what the proxy itself said, each kind of answer with a base
; of its own (httpasm.h has every code in words). Nothing of the request went out.
HTTPASM_ERROR_PROXY                 equ 0x10000
HTTPASM_ERROR_PROXY_STATUS          equ 0x14000     ; + the status that refused CONNECT
HTTPASM_ERROR_PROXY_SOCKS5          equ 0x15000     ; + SOCKS 5's reply code (RFC 1928 6)
HTTPASM_ERROR_PROXY_SOCKS4          equ 0x15100     ; + SOCKS 4's result code
HTTPASM_ERROR_PROXY_SOCKS_METHOD    equ 0x15200     ; + the method it chose, none that was offered (0xFF: none will do)
HTTPASM_ERROR_PROXY_SOCKS_USER      equ 0x15300     ; + the status that refused the user name and password (RFC 1929 2)
HTTPASM_ERROR_PROXY_SOCKS_ANSWER    equ 0x15400     ; an answer that is no SOCKS message

; (M5's client, C5) An upstream's server serves this request over HTTP/1.1 alone (HTTP/2's HTTP_1_1_REQUIRED, HTTP/3's
; H3_VERSION_FALLBACK where no member of the upstream speaks a lower version), and did nothing of it.
HTTPASM_ERROR_HTTP11_REQUIRED       equ 0x20000

; (M5's client, C5) An HTTP/2 or HTTP/3 error code that ended a request, added to whose it was: the server's for the stream, the server's for the
; connection, or ours for a rule that the server broke. The largest errors there are. A code that has no room below 0x8000 is told as
; HTTPASM_ERROR_CODE_OTHER, so that no code reaches into the bits that say something else (HTTPASM_ERROR_CONNECT, _PROXY).
HTTPASM_ERROR_STREAM_RESET          equ 0x100000
HTTPASM_ERROR_CONNECTION_ENDED      equ 0x200000
HTTPASM_ERROR_PROTOCOL              equ 0x300000
HTTPASM_ERROR_CODE_OTHER            equ 0x7FFF

; -----------------------------------------------------------------------------
; httpasm_response: what a server answers (48 octets), for httpasm_h1_write_response. flags is
; in and out: the writer reports how the body must be framed.
; -----------------------------------------------------------------------------
struc httpasm_response
    .fields:            resq 1  ; const httpasm_field *: the handler's fields, framing excluded
    .date:              resq 1  ; const uint8_t *: a 29-octet IMF-fixdate, or NULL
    .content_length:    resq 1  ; with HTTPASM_RESPONSE_LENGTH
    .field_count:       resd 1
    .flags:             resd 1  ; HTTPASM_RESPONSE_*
    .status:            resw 1  ; 100-599
    .request_version:   resb 1  ; 10 or 11: the request's version decides chunked or close
    .request_method:    resb 1  ; HTTPASM_METHOD_*: HEAD and CONNECT change the framing
    .alt_svc_length:    resd 1  ; (M4 step 7d) .alt_svc's octets; 0: none (was .reserved)
    .alt_svc:           resq 1  ; (M4 step 7d) const uint8_t *: an Alt-Svc field value (RFC 7838) the
                                ; writer adds to a final response whose fields carry none (was .reserved2)
endstruc

HTTPASM_RESPONSE_LENGTH         equ 0x0001  ; in: content_length is the body's length
; httpasm_exchange_respond's length for the answer to a HEAD when nobody knows how long GET's would be: none is sent.
HTTPASM_LENGTH_UNKNOWN          equ -1
HTTPASM_RESPONSE_CLOSE          equ 0x0002  ; in/out: the connection closes after this response
HTTPASM_RESPONSE_CHUNKED        equ 0x0004  ; out: send the body chunked
HTTPASM_RESPONSE_NO_BODY        equ 0x0008  ; out: this response has no body at all

; -----------------------------------------------------------------------------
; httpasm_response_head: a response's head as a client reads it (64 octets).
; -----------------------------------------------------------------------------
struc httpasm_response_head
    .reason:            resq 1  ; const uint8_t *
    .fields:            resq 1  ; httpasm_field *: the caller's array
    .content_length:    resq 1  ; with HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    .reason_length:     resd 1
    .field_count:       resd 1
    .flags:             resd 1  ; HTTPASM_RESPONSE_HEAD_*
    .head_length:       resd 1
    .status:            resw 1  ; 3DIGIT as received (RFC 9110 15: 100-599 are valid)
    .version:           resb 1  ; 10, 11
    .reserved0:         resb 1
    .error:             resw 1  ; HTTPASM_ERROR_* when parsing failed
    .idle_seconds:      resw 1  ; (M5's client, C5) Keep-Alive's timeout: how long the server keeps this connection idle; 0: it does not say
    .connection:        resq 1  ; (M5's client, C5) the connection that waits for the request that names it; 0: none does
    .library:           resq 1  ; (C5) the library's own (httpasm_upstream_end_point)
endstruc

HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH equ 0x0001 ; the body is content_length octets
HTTPASM_RESPONSE_HEAD_CHUNKED       equ 0x0002  ; the body is chunked
HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE   equ 0x0004  ; the body runs until the server closes
HTTPASM_RESPONSE_HEAD_NO_BODY       equ 0x0008  ; no body (HEAD, 1xx, 204, 304)
HTTPASM_RESPONSE_HEAD_TUNNEL        equ 0x0010  ; a 2xx to CONNECT: the connection is a tunnel now
HTTPASM_RESPONSE_HEAD_KEEP_ALIVE    equ 0x0020  ; the connection may carry another request

; -----------------------------------------------------------------------------
; httpasm_h1_chunked: the chunked decoder's state between calls (32 octets). Zero it before a
; body; the decoder updates it.
; -----------------------------------------------------------------------------
struc httpasm_h1_chunked
    .remaining:         resq 1  ; data octets left in the current chunk
    .total:             resq 1  ; data octets decoded so far
    .state:             resd 1  ; HTTPASM_CHUNKED_*
    .extension_length:  resd 1  ; chunk-ext octets so far in this chunk-size line
    .size_digits:       resd 1  ; HEXDIGs read in this chunk-size
    .flags:             resd 1  ; in: HTTPASM_CHUNKED_PADDED, or 0 (M5's client, C5)
endstruc

HTTPASM_CHUNKED_PADDED          equ 1       ; .flags: whitespace may end a chunk-size's line (httpasm.h says for whom)

HTTPASM_CHUNKED_SIZE            equ 0       ; reading a chunk-size (the initial state)
HTTPASM_CHUNKED_EXTENSION       equ 1       ; reading chunk-ext, up to the line's CR
HTTPASM_CHUNKED_SIZE_LF         equ 2       ; the chunk-size line's LF
HTTPASM_CHUNKED_DATA            equ 3       ; inside chunk-data
HTTPASM_CHUNKED_DATA_CR         equ 4       ; the CR after chunk-data
HTTPASM_CHUNKED_DATA_LF         equ 5       ; the LF after chunk-data
HTTPASM_CHUNKED_TRAILERS        equ 6       ; the last chunk was read: the trailer section follows
HTTPASM_CHUNKED_ERROR           equ 7       ; refused; the decoder will not continue
HTTPASM_CHUNKED_EXTENSION_BWS   equ 8       ; whitespace after chunk-size: only ";" may follow, or CR with HTTPASM_CHUNKED_PADDED

HA_CHUNK_MAX_EXTENSION          equ 4096    ; chunk-ext octets per line before a 400 (RFC 9112 7.1.1)

; -----------------------------------------------------------------------------
; httpasm_h1_limits: what one head may take (32 octets). Zero fields take the defaults.
;   The last four are of 2027-01-01, a request's and a server's alone: Kestrel limits a request by these, and not by its head as a whole.
; -----------------------------------------------------------------------------
struc httpasm_h1_limits
    .max_head:      resd 1      ; octets of the whole head; default 65536 (431 beyond)
    .max_target:    resd 1      ; octets of the request-target; default 8192 (414 beyond)
    .max_fields:    resd 1      ; field lines; the fields array must hold this many; default 128
    .flags:         resd 1      ; HTTPASM_H1_*, or 0: each says who reads it
    .max_line:      resd 1      ; octets of the request-line, its CRLF counted (HTTP/2, HTTP/3: of the method, the scheme, the authority and the path); 0: no such limit (414 beyond)
    .max_section:   resd 1      ; octets of the field lines, their CRLFs counted (HTTP/2, HTTP/3: of all names and values); 0: no such limit (431 beyond)
    .max_h2_field:  resd 1      ; a server's: octets of one name, or of one value, over HTTP/2; 0: no such limit (431 beyond)
    .max_h3_field:  resd 1      ; the same over HTTP/3
endstruc

HTTPASM_H1_JOIN_FOLDS           equ 1       ; .flags, httpasm_h1_parse_trailers': a trailer section is an answer's: its folded lines are joined (httpasm.h says why)
HTTPASM_H1_RAW_TARGETS          equ 2       ; .flags, a request's and a server's: a target may hold every visible ASCII octet but "#" as it is, and a "%" that begins no
                                            ; escape (semantics/target.inc); for HTTP/2 and HTTP/3 too, whose request views take it by itself

HA_H1_DEFAULT_MAX_HEAD          equ 65536
HA_H1_DEFAULT_MAX_TARGET        equ 8192
HA_H1_DEFAULT_MAX_FIELDS        equ 128

; HTTPASM_CLIENT_FIELDS: the field records httpasm_client_send keeps for one response (see
; httpasm.h): the head's, under the default limits, then the trailer section's in the rest.
HTTPASM_CLIENT_FIELDS           equ 256

; -----------------------------------------------------------------------------
; httpasm_sha256_ctx: a running SHA-256 hash (FIPS 180-4), 112 octets. httpasm_sha256_init sets it,
; httpasm_sha256_update feeds it any number of octets at a time, httpasm_sha256_final writes the
; digest and wipes it. Its octets are the hash's whole state: copying it forks the hash (a TLS
; transcript hashed up to a message, then onwards).
; -----------------------------------------------------------------------------
struc httpasm_sha256_ctx
    .state:             resd 8      ; H0-H7 of FIPS 180-4 6.2, as native dwords
    .length:            resq 1      ; octets fed so far, the buffered ones included
    .buffer:            resb 64     ; the next block's first .buffered octets
    .buffered:          resd 1      ; 0-63
    .reserved:          resd 1
endstruc

HTTPASM_SHA256_DIGEST           equ 32      ; octets of a digest
HTTPASM_SHA256_BLOCK            equ 64      ; octets of a block (HMAC's key padding)

; -----------------------------------------------------------------------------
; httpasm_sha1_ctx: a running SHA-1 hash (FIPS 180-4; M3: PKCS #12, PBKDF2, OCSP's CertID - never
; a signature's hash the library trusts, RFC 9155), 112 octets: SHA-256's layout field for field
; (the state's last three dwords zero), so the two hashes' running code and HMAC's contexts share
; their offsets and sizes. httpasm_sha1_init sets it, _update feeds it, _final writes the digest
; and wipes it; copying it forks the hash.
; -----------------------------------------------------------------------------
struc httpasm_sha1_ctx
    .state:             resd 8      ; H0-H4 of FIPS 180-4 6.1, as native dwords, then three zeros
    .length:            resq 1      ; octets fed so far, the buffered ones included
    .buffer:            resb 64     ; the next block's first .buffered octets
    .buffered:          resd 1      ; 0-63
    .reserved:          resd 1
endstruc

HTTPASM_SHA1_DIGEST             equ 20      ; octets of a digest
HTTPASM_SHA1_BLOCK              equ 64      ; octets of a block (HMAC's key padding)

; -----------------------------------------------------------------------------
; httpasm_md5_ctx: a running MD5 hash (RFC 1321; M5's client, C5: HTTP Digest's oldest algorithm, and nothing else's),
; 112 octets (struct id 114): SHA-256's layout field for field, the state's last four dwords zero. httpasm_md5_init sets
; it, _update feeds it, _final writes the digest and wipes it; copying it forks the hash.
; -----------------------------------------------------------------------------
struc httpasm_md5_ctx
    .state:             resd 8      ; A to D of RFC 1321 3.3, as native dwords, then four zeros
    .length:            resq 1      ; octets fed so far, the buffered ones included
    .buffer:            resb 64     ; the next block's first .buffered octets
    .buffered:          resd 1      ; 0-63
    .reserved:          resd 1
endstruc

HTTPASM_MD5_DIGEST              equ 16      ; octets of a digest

; The truncated SHA-2s (M3 step 2, RFC 8018 B.1.2's PRFs): SHA-224 in an httpasm_sha256_ctx,
; SHA-512/224 and SHA-512/256 in an httpasm_sha512_ctx, each its own H(0) and digest length.
HTTPASM_SHA224_DIGEST           equ 28
HTTPASM_SHA512_224_DIGEST       equ 28
HTTPASM_SHA512_256_DIGEST       equ 32

; PBKDF2's pseudorandom functions (RFC 8018 B.1; httpasm_pbkdf2's first argument): HMAC over each
; hash, as PBES2's AlgorithmIdentifiers name them (hmacWithSHA1 ... hmacWithSHA512-256).
HTTPASM_PRF_HMAC_SHA1           equ 1
HTTPASM_PRF_HMAC_SHA224         equ 2
HTTPASM_PRF_HMAC_SHA256         equ 3
HTTPASM_PRF_HMAC_SHA384         equ 4
HTTPASM_PRF_HMAC_SHA512         equ 5
HTTPASM_PRF_HMAC_SHA512_224     equ 6
HTTPASM_PRF_HMAC_SHA512_256     equ 7

; -----------------------------------------------------------------------------
; httpasm_aes_key: an expanded AES-128 or AES-256 key (FIPS 197 5.2), 496 octets, both
; versions' schedules (crypto/aes.asm): any tier can use a key any tier made. No alignment is
; required: the code loads round keys with unaligned moves or copies them to its stack.
; -----------------------------------------------------------------------------
struc httpasm_aes_key
    .round_keys:        resb 240    ; w[0..4(Nr+1)) as FIPS 197 orders them, 16 octets a round
    .ct:                resb 240    ; v1's round keys, compressed: two qwords a round (ct64)
    .rounds:            resd 1      ; Nr: 10 (AES-128) or 14 (AES-256)
    .reserved:          resd 3
endstruc
HTTPASM_AES_BLOCK               equ 16      ; octets of an AES block

; -----------------------------------------------------------------------------
; httpasm_aes_gcm_key: an AES-GCM key (SP 800-38D), 1024 octets (crypto/gcm.asm): the AES key,
; H = E_K(0^128), and the powers H^16 .. H^1 as the carry-less versions keep them (reflected
; and twisted) with their Karatsuba halves. Every tier's init writes the same octets.
; -----------------------------------------------------------------------------
struc httpasm_aes_gcm_key
    .aes:               resb httpasm_aes_key_size
    .h:                 resb 16     ; H, as AES made it
    .htable:            resb 256    ; H^16 first, H^1 at 240
    .hkara:             resb 256    ; each power's two halves xored, in both qwords
endstruc
HTTPASM_AES_GCM_NONCE           equ 12
HTTPASM_AES_GCM_TAG             equ 16

; ChaCha20 and Poly1305 (RFC 8439; crypto/chacha20_poly1305.asm) take their keys as raw octets:
; ChaCha20 has no schedule to keep, and Poly1305's key is new for every message.
HTTPASM_CHACHA20_KEY            equ 32      ; octets of a ChaCha20 (and AEAD) key
HTTPASM_CHACHA20_NONCE          equ 12      ; octets of its nonce (RFC 8439's 96-bit form)
HTTPASM_POLY1305_KEY            equ 32      ; octets of a one-time Poly1305 key (r, then s)
HTTPASM_POLY1305_TAG            equ 16      ; octets of a Poly1305 tag (the AEAD's tag too)

; X25519 (RFC 7748; crypto/x25519.asm): scalars, u-coordinates and shared secrets are 32 octets.
HTTPASM_X25519_KEY              equ 32

; P-256 (SP 800-186; crypto/p256.asm): scalars (private keys, shared secrets, r, s) are 32
; big-endian octets, public keys SEC 1's uncompressed form (04 || x || y), signatures r || s.
HTTPASM_P256_SCALAR             equ 32      ; octets of a private key, a shared secret, r or s
HTTPASM_P256_POINT              equ 65      ; octets of a public key: 04, x, y
HTTPASM_P256_SIGNATURE          equ 64      ; octets of a signature: r, s (IEEE P1363's form)
HTTPASM_P256_ENTROPY            equ 32      ; octets of a signature's optional entropy

; P-384 (SP 800-186; crypto/p384.asm): P-256's forms at 48-octet scalars and coordinates.
HTTPASM_P384_SCALAR             equ 48      ; octets of a private key, a shared secret, r or s
HTTPASM_P384_POINT              equ 97      ; octets of a public key: 04, x, y
HTTPASM_P384_SIGNATURE          equ 96      ; octets of a signature: r, s (IEEE P1363's form)
HTTPASM_P384_ENTROPY            equ 48      ; octets of a signature's optional entropy

; P-521 (SP 800-186; crypto/p521.asm): P-256's forms at 66-octet scalars and coordinates
; (ceil(521 / 8): the first octet of a scalar or a coordinate below p holds one bit, 0 or 1).
HTTPASM_P521_SCALAR             equ 66      ; octets of a private key, a shared secret, r or s
HTTPASM_P521_POINT              equ 133     ; octets of a public key: 04, x, y
HTTPASM_P521_SIGNATURE          equ 132     ; octets of a signature: r, s (IEEE P1363's form)
HTTPASM_P521_ENTROPY            equ 66      ; octets of a signature's optional entropy

; Ed25519 (RFC 8032 5.1; crypto/ed25519.asm): private keys (the 32-octet seed) and public keys
; are 32 octets, signatures R || S 64.
HTTPASM_ED25519_KEY             equ 32      ; octets of a private key (seed) or a public key
HTTPASM_ED25519_SIGNATURE       equ 64      ; octets of a signature: R, then S (little-endian)

; -----------------------------------------------------------------------------
; httpasm_ed25519_private_key: a private key ready to sign (crypto/ed25519.asm), 96 octets;
; opaque in httpasm.h (struct size id 19). httpasm_ed25519_private_key_init derives all three
; parts from the seed: the public key is the library's own, never the caller's (signing a
; message under two public keys with one seed would give the private scalar away: r does not
; depend on A). Its octets are secrets: the caller zeroes them when done.
; -----------------------------------------------------------------------------
struc httpasm_ed25519_private_key
    .scalar:            resq 4      ; a mod L (a = the clamped first half of SHA-512(seed))
    .prefix:            resb 32     ; the second half of SHA-512(seed): r's secret input
    .public:            resb 32     ; A = a B, encoded (RFC 8032 5.1.2)
endstruc

; -----------------------------------------------------------------------------
; httpasm_ed448_private_key: a private key ready to sign (crypto/ed448.asm), 176 octets; opaque
; in httpasm.h (struct size id 21). httpasm_ed448_private_key_init derives all three parts from
; the seed, the public key included (never the caller's: r does not depend on A, so one message
; signed under two public keys would give the private scalar away). Its octets are secrets: the
; caller zeroes them when done.
; -----------------------------------------------------------------------------
struc httpasm_ed448_private_key
    .scalar:            resq 7      ; s, clamped from SHAKE256(seed, 114)'s first 56 octets (below
                                    ; 2^448, not reduced: s B = (s mod L) B, and k s's Montgomery
                                    ; product takes it as it is)
    .prefix:            resb 57     ; the hash's last 57 octets: r's secret input
    .public:            resb 57     ; A = s B, encoded (RFC 8032 5.2.2)
    .pad:               resb 6      ; to a multiple of 8 (written as zeros)
endstruc

; ML-KEM (FIPS 203; crypto/mlkem.asm): the keys and ciphertexts of each parameter set, the 64-octet
; key generation seed (d || z), the 32-octet encapsulation message and shared secret.
HTTPASM_MLKEM_SEED              equ 64
HTTPASM_MLKEM_MESSAGE           equ 32
HTTPASM_MLKEM_SHARED            equ 32
HTTPASM_MLKEM512_EK             equ 800     ; encapsulation key: ByteEncode_12(t-hat) || rho
HTTPASM_MLKEM512_DK             equ 1632    ; decapsulation key: s-hat || ek || H(ek) || z
HTTPASM_MLKEM512_CT             equ 768     ; ciphertext: c1 || c2
HTTPASM_MLKEM768_EK             equ 1184
HTTPASM_MLKEM768_DK             equ 2400
HTTPASM_MLKEM768_CT             equ 1088
HTTPASM_MLKEM1024_EK            equ 1568
HTTPASM_MLKEM1024_DK            equ 3168
HTTPASM_MLKEM1024_CT            equ 1568

; FFDHE (RFC 7919; crypto/rsa.asm's last section): the groups by their TLS NamedGroup codes.
HTTPASM_FFDHE2048               equ 0x0100
HTTPASM_FFDHE3072               equ 0x0101
HTTPASM_FFDHE4096               equ 0x0102
HTTPASM_FFDHE6144               equ 0x0103
HTTPASM_FFDHE8192               equ 0x0104

; Hash identifiers (the RSA signatures name their hash with these; SHA-1 and SHA-224 only where
; the caller brings the digest: PKCS#1 v1.5 verification of legacy certificates). SHA-512/224 and
; SHA-512/256 name PKCS #12's MAC and KDF hashes (M3 step 5: RFC 7292 B.2's table), and keep
; HTTPASM_PRF_HMAC_*'s order: hash n is PRF n.
HTTPASM_HASH_SHA1               equ 1
HTTPASM_HASH_SHA224             equ 2
HTTPASM_HASH_SHA256             equ 3
HTTPASM_HASH_SHA384             equ 4
HTTPASM_HASH_SHA512             equ 5
HTTPASM_HASH_SHA512_224         equ 6
HTTPASM_HASH_SHA512_256         equ 7

; RSA (RFC 8017; crypto/rsa.asm): moduli of 1024 to 8192 bits.
HTTPASM_RSA_MIN_BITS            equ 1024
HTTPASM_RSA_MAX_BITS            equ 8192
HTTPASM_RSA_LIMBS               equ 128     ; 64-bit limbs of the largest modulus

; -----------------------------------------------------------------------------
; httpasm_rsa_public_key: a public key ready for verification (crypto/rsa.asm), 2080 octets;
; httpasm.h declares it opaque (a C caller only passes it), the struct size id 16 checks the
; bindings' copies. Numbers are little-endian 64-bit limbs, zero above their own. A refused key
; is all zeros (bits 0: every verification under it fails).
; -----------------------------------------------------------------------------
struc httpasm_rsa_public_key
    .n:                 resq HTTPASM_RSA_LIMBS  ; the modulus
    .rr:                resq HTTPASM_RSA_LIMBS  ; R^2 mod n, R = 2^(64 limbs)
    .n0:                resq 1      ; -n^-1 mod 2^64 (Montgomery's constant)
    .e:                 resq 1      ; the public exponent (odd, 3 or more)
    .limbs:             resd 1      ; the limbs the operations run on: n's, rounded up to 8
    .bits:              resd 1      ; n's bit length, 1024..8192
    .reserved:          resq 1
endstruc

HTTPASM_RSA_PRIME_LIMBS         equ 64      ; 64-bit limbs of the largest prime (4096 bits)

; -----------------------------------------------------------------------------
; httpasm_rsa_private_numbers: an RSAPrivateKey's numbers (RFC 8017 A.1.2) for
; httpasm_rsa_private_key_init, each a big-endian octet string (leading zero octets allowed, as
; DER's INTEGERs carry them) and its length; 112 octets. d itself is not needed: the CRT
; exponents and the coefficient are.
; -----------------------------------------------------------------------------
struc httpasm_rsa_private_numbers
    .n:                 resq 1
    .n_length:          resq 1
    .e:                 resq 1
    .e_length:          resq 1
    .p:                 resq 1
    .p_length:          resq 1
    .q:                 resq 1
    .q_length:          resq 1
    .dp:                resq 1      ; d mod (p - 1)
    .dp_length:         resq 1
    .dq:                resq 1      ; d mod (q - 1)
    .dq_length:         resq 1
    .qinv:              resq 1      ; q^-1 mod p
    .qinv_length:       resq 1
endstruc

; -----------------------------------------------------------------------------
; httpasm_rsa_private_key: a private key ready to sign (crypto/rsa.asm), 6720 octets; opaque in
; httpasm.h (struct size id 17). It begins with its public key (a caller may verify under
; (const httpasm_rsa_public_key *)&key). Both primes run on the same limbs (the larger's, rounded
; up to 8), R = 2^(64 limbs) for both. Its octets are secrets: the caller zeroes them when done.
; A refused key is all zeros and every signature under it fails.
; -----------------------------------------------------------------------------
struc httpasm_rsa_private_key
    .public:            resb httpasm_rsa_public_key_size
    .p:                 resq HTTPASM_RSA_PRIME_LIMBS
    .q:                 resq HTTPASM_RSA_PRIME_LIMBS
    .dp:                resq HTTPASM_RSA_PRIME_LIMBS
    .dq:                resq HTTPASM_RSA_PRIME_LIMBS
    .rr_p:              resq HTTPASM_RSA_PRIME_LIMBS    ; R^2 mod p
    .rr_q:              resq HTTPASM_RSA_PRIME_LIMBS    ; R^2 mod q
    .rrr_p:             resq HTTPASM_RSA_PRIME_LIMBS    ; R^3 mod p
    .rrr_q:             resq HTTPASM_RSA_PRIME_LIMBS    ; R^3 mod q
    .qinv_r:            resq HTTPASM_RSA_PRIME_LIMBS    ; q^-1 R mod p (Montgomery form)
    .p0:                resq 1      ; -p^-1 mod 2^64
    .q0:                resq 1      ; -q^-1 mod 2^64
    .limbs:             resd 1      ; the primes' limbs: a multiple of 8, 8..64
    .reserved:          resd 3
endstruc

; -----------------------------------------------------------------------------
; httpasm_sha512_ctx: a running SHA-512 or SHA-384 hash (FIPS 180-4; one layout for both, as
; SHA-384 is SHA-512 with another H(0), cut to 48 octets), 208 octets. Its octets are the hash's
; whole state, like httpasm_sha256_ctx's.
; -----------------------------------------------------------------------------
struc httpasm_sha512_ctx
    .state:             resq 8      ; H0-H7 of FIPS 180-4 6.4, as native qwords
    .length:            resq 1      ; octets fed so far, the buffered ones included
    .buffer:            resb 128    ; the next block's first .buffered octets
    .buffered:          resd 1      ; 0-127
    .reserved:          resd 1
endstruc

; -----------------------------------------------------------------------------
; httpasm_sha3_ctx: a running SHA3-224/256/384/512, SHAKE128 or SHAKE256 (FIPS 202), 216 octets
; (crypto/sha3.asm; struct size id 20). The sponge's whole state: the Keccak lanes, into which a
; partial block's octets are XORed at once (no buffer), and where it stands.
; -----------------------------------------------------------------------------
struc httpasm_sha3_ctx
    .state:             resq 25     ; lane (x, y) at 8 (x + 5 y), little-endian
    .rate:              resd 1      ; octets a block: 144, 136, 104, 72; SHAKE128 168, SHAKE256 136
    .position:          resd 1      ; octets absorbed into the current block, or squeezed from it
    .suffix:            resb 1      ; the domain bits with pad10*1's first 1: 0x06 SHA-3, 0x1F SHAKE
    .squeezing:         resb 1      ; 1 once padded (no more input)
    .reserved:          resb 6
endstruc
HTTPASM_SHA3_224_DIGEST         equ 28
HTTPASM_SHA3_256_DIGEST         equ 32
HTTPASM_SHA3_384_DIGEST         equ 48
HTTPASM_SHA3_512_DIGEST         equ 64

HTTPASM_SHA512_DIGEST           equ 64      ; octets of a SHA-512 digest
HTTPASM_SHA384_DIGEST           equ 48      ; octets of a SHA-384 digest
HTTPASM_SHA512_BLOCK            equ 128     ; octets of a block (both; HMAC's key padding)

; -----------------------------------------------------------------------------
; httpasm_hmac_sha256_ctx: a running HMAC-SHA256 (FIPS 198-1), 224 octets: the inner hash,
; already past the key's ipad block, then the outer one, past its opad block. The key itself is
; not kept. Copying it after httpasm_hmac_sha256_init reuses the key without its two
; compressions (HKDF-Expand does, once per output block).
; -----------------------------------------------------------------------------
struc httpasm_hmac_sha256_ctx
    .inner:             resb httpasm_sha256_ctx_size    ; fed the message (update)
    .outer:             resb httpasm_sha256_ctx_size    ; fed the inner digest (final)
endstruc

; -----------------------------------------------------------------------------
; httpasm_hmac_sha1_ctx: a running HMAC-SHA-1 (FIPS 198-1; M3: PKCS #12's MAC and PBKDF2's
; default PRF), 224 octets: httpasm_hmac_sha256_ctx's shape over two httpasm_sha1_ctx, with the
; same reuse by copy (PBKDF2 copies a keyed context for each of its iterations).
; -----------------------------------------------------------------------------
struc httpasm_hmac_sha1_ctx
    .inner:             resb httpasm_sha1_ctx_size      ; fed the message (update)
    .outer:             resb httpasm_sha1_ctx_size      ; fed the inner digest (final)
endstruc

; -----------------------------------------------------------------------------
; httpasm_hmac_sha384_ctx: a running HMAC-SHA384, 416 octets: the same two hashes as
; httpasm_hmac_sha256_ctx's, SHA-384's (each a httpasm_sha512_ctx started by httpasm_sha384_init),
; with the same reuse by copy.
; -----------------------------------------------------------------------------
struc httpasm_hmac_sha384_ctx
    .inner:             resb httpasm_sha512_ctx_size    ; fed the message (update)
    .outer:             resb httpasm_sha512_ctx_size    ; fed the inner digest (final)
endstruc

; -----------------------------------------------------------------------------
; httpasm_hmac_sha512_ctx: a running HMAC-SHA512, 416 octets: httpasm_hmac_sha384_ctx's layout,
; each hash a httpasm_sha512_ctx started by httpasm_sha512_init (a context must be finished by
; the functions of the HMAC that started it: the two differ only in their hashes' starting
; values and the final's length).
; -----------------------------------------------------------------------------
struc httpasm_hmac_sha512_ctx
    .inner:             resb httpasm_sha512_ctx_size    ; fed the message (update)
    .outer:             resb httpasm_sha512_ctx_size    ; fed the inner digest (final)
endstruc

; -----------------------------------------------------------------------------
; HPKE (RFC 9180; crypto/hpke.asm, M2 step 4f4): the suites' identifiers (RFC 9180 7's registry
; values), the modes, the roles, and the two structures - a setup's parameters and the context it
; makes. ECH (RFC 9849) is HPKE's TLS user.
; -----------------------------------------------------------------------------
HTTPASM_HPKE_KEM_P256_SHA256        equ 0x0010  ; DHKEM(P-256, HKDF-SHA256)
HTTPASM_HPKE_KEM_P384_SHA384        equ 0x0011  ; DHKEM(P-384, HKDF-SHA384)
HTTPASM_HPKE_KEM_P521_SHA512        equ 0x0012  ; DHKEM(P-521, HKDF-SHA512)
HTTPASM_HPKE_KEM_X25519_SHA256      equ 0x0020  ; DHKEM(X25519, HKDF-SHA256)
HTTPASM_HPKE_KEM_X448_SHA512        equ 0x0021  ; DHKEM(X448, HKDF-SHA512)
HTTPASM_HPKE_KDF_SHA256             equ 0x0001  ; HKDF-SHA256
HTTPASM_HPKE_KDF_SHA384             equ 0x0002  ; HKDF-SHA384
HTTPASM_HPKE_KDF_SHA512             equ 0x0003  ; HKDF-SHA512
HTTPASM_HPKE_AEAD_AES128_GCM        equ 0x0001
HTTPASM_HPKE_AEAD_AES256_GCM        equ 0x0002
HTTPASM_HPKE_AEAD_CHACHA20_POLY1305 equ 0x0003
HTTPASM_HPKE_AEAD_EXPORT_ONLY       equ 0xFFFF  ; no AEAD: a context that only exports
HTTPASM_HPKE_MODE_BASE              equ 0
HTTPASM_HPKE_MODE_PSK               equ 1       ; (bit 0: the modes with a PSK, 1 and 3)
HTTPASM_HPKE_MODE_AUTH              equ 2       ; (bit 1: the modes that authenticate the sender)
HTTPASM_HPKE_MODE_AUTH_PSK          equ 3
HTTPASM_HPKE_SENDER                 equ 1       ; httpasm_hpke_context.role
HTTPASM_HPKE_RECEIVER               equ 2
HTTPASM_HPKE_PSK_MIN                equ 32      ; a PSK's octets at least (5.1.2: 32 of entropy)
HTTPASM_HPKE_ENC_MAX                equ 133     ; the largest enc (Npk): DHKEM(P-521)'s
HTTPASM_HPKE_NONCE                  equ 12      ; Nn of every AEAD here
HTTPASM_HPKE_TAG                    equ 16      ; Nt of every AEAD here

; httpasm_hpke_params: a setup's inputs (RFC 9180 5.1), 136 octets. Every length goes with its
; pointer (NULL with 0 is "none", the RFC's default ""); the keys are SerializePublicKey's and
; SerializePrivateKey's octets (a NIST curve's 04 || x || y and big-endian scalar; X25519's and
; X448's raw octets). Who reads what:
;   the sender:    peer = pkR; key = skS (auth modes); ikm = the ephemeral key's material
;                  (DeriveKeyPair's, Nsk octets at least), or NULL to draw Nsk octets from random
;   the recipient: key = skR; peer = pkS (auth modes)
; A field the role or the mode does not read must be empty (refused otherwise: a key handed to
; the wrong field is a mistake, not a default).
struc httpasm_hpke_params
    .kem:               resw 1      ; HTTPASM_HPKE_KEM_*
    .kdf:               resw 1      ; HTTPASM_HPKE_KDF_*
    .aead:              resw 1      ; HTTPASM_HPKE_AEAD_*
    .mode:              resb 1      ; HTTPASM_HPKE_MODE_*
    .reserved0:         resb 1      ; 0
    .info:              resq 1      ; the application's info (any octets, no limit)
    .info_length:       resq 1
    .psk:               resq 1      ; the PSK (modes 1 and 3: HTTPASM_HPKE_PSK_MIN octets at least)
    .psk_length:        resq 1
    .psk_id:            resq 1      ; its identifier (with the PSK, and only with it)
    .psk_id_length:     resq 1
    .peer:              resq 1      ; the peer's public key (Npk octets)
    .peer_length:       resq 1
    .key:               resq 1      ; our private key (Nsk octets)
    .key_length:        resq 1
    .ikm:               resq 1      ; the sender's ephemeral key material, or NULL
    .ikm_length:        resq 1
    .random:            resq 1      ; int (*)(void *context, uint8_t *out, size_t length): 0 when filled
    .random_context:    resq 1
    .reserved:          resq 2      ; 0
endstruc

; httpasm_hpke_context: a set-up context (RFC 9180 5.1's Context), 1160 octets: the suite, the
; role, the AEAD's key, base_nonce and the running sequence, exporter_secret, and AES-GCM's
; prepared key. Its secrets are live while it is: httpasm_hpke_wipe it when done. A failed setup
; leaves it zeroed (role 0: nothing seals, opens or exports with it).
struc httpasm_hpke_context
    .kem:               resw 1      ; the suite's ids, as set up
    .kdf:               resw 1
    .aead:              resw 1
    .mode:              resb 1
    .role:              resb 1      ; HTTPASM_HPKE_SENDER or _RECEIVER; 0: not set up
    .key_length:        resd 1      ; Nk: 16 or 32; 0 for export-only
    .hash_length:       resd 1      ; the KDF's Nh: 32, 48, 64
    .sequence:          resq 1      ; the next message's number (2^64 - 1: no more messages)
    .base_nonce:        resb 12
    .reserved:          resd 1      ; 0
    .key:               resb 32     ; the AEAD's key (Nk octets used)
    .exporter_secret:   resb 64     ; Nh octets used
    .aead_key:          resb httpasm_aes_gcm_key_size   ; AES-GCM's prepared key (unused otherwise)
endstruc

; -----------------------------------------------------------------------------
; httpasm_hpack_output: where httpasm_hpack_decode puts one header block's fields (48 octets).
; Strings from the static table point at the library's constant text; every other name and
; value is copied into space, so the fields stay valid however the dynamic table changes
; afterwards (a later field of the same block may evict the entry an earlier one came from).
; -----------------------------------------------------------------------------
struc httpasm_hpack_output
    .fields:        resq 1      ; httpasm_field *: the caller's array
    .space:         resq 1      ; uint8_t *: the decoded names and values go here
    .space_size:    resq 1      ; its octets
    .space_used:    resq 1      ; out: octets of space written
    .list_size:     resq 1      ; out: the header list's size, RFC 9113 6.5.2 (sum of name +
                                ; value + 32 over every field, those that did not fit included)
    .max_fields:    resd 1      ; the fields array's records
    .count:         resd 1      ; out: records written
endstruc

; httpasm_hpack_init's flags
HTTPASM_HPACK_HUFFMAN           equ 0x0001  ; encoder: Huffman-code a string unless that is longer
; encoder: index every literal that fits 3/4 of the table, the fields that rarely repeat too
; (:path, content-length, location, set-cookie, ...): for traffic whose values do repeat, such
; as RPC calls to the same few paths. Credentials and NO_INDEX fields stay out regardless.
HTTPASM_HPACK_INDEX_ALL         equ 0x0002

HTTPASM_HPACK_MAX_LIMIT         equ 0x1000000   ; the largest table limit (16 MiB) httpasm_hpack_init takes

; (M4 step 7a) QPACK (RFC 9204)
HTTPASM_QPACK_MAX_CAPACITY      equ 0x1000000   ; the largest SETTINGS_QPACK_MAX_TABLE_CAPACITY a table takes (16 MiB)
HTTPASM_QPACK_MAX_BLOCKED       equ 0x10000     ; the most SETTINGS_QPACK_BLOCKED_STREAMS a decoder takes
HTTPASM_QPACK_BLOCKED           equ 2           ; httpasm_qpack_decode: the section waits for the encoder's inserts
HTTPASM_QPACK_DRAIN_MIN         equ 266         ; the room httpasm_qpack_decoder_drain needs: the queue and an increment
HTTPASM_QPACK_MAX_SECTIONS      equ 0x10000     ; the most outstanding field sections an encoder tracks
; httpasm_qpack_encoder_init's flags
HTTPASM_QPACK_HUFFMAN           equ 0x0001      ; Huffman-code a string unless that is longer
HTTPASM_QPACK_DYNAMIC           equ 0x0002      ; use the dynamic table, within the peer's settings (else static only)
HTTPASM_QPACK_INDEX_ALL         equ 0x0004      ; (with DYNAMIC) insert the fields that rarely repeat too (HPACK's rule)

; (M4 step 7b) HTTP/3 (RFC 9114): the wire's numbers - frame types (7.2), unidirectional stream types (6.2), the
; settings this side knows (7.2.4.1, RFC 9204 5) and the error codes (8.1) - and httpasm_h3_read's own: the kinds of
; stream a reader reads and the events it reports (h3/h3_frame.asm says what each means).
HTTPASM_H3_FRAME_DATA           equ 0x00
HTTPASM_H3_FRAME_HEADERS        equ 0x01
HTTPASM_H3_FRAME_CANCEL_PUSH    equ 0x03
HTTPASM_H3_FRAME_SETTINGS       equ 0x04
HTTPASM_H3_FRAME_PUSH_PROMISE   equ 0x05
HTTPASM_H3_FRAME_GOAWAY         equ 0x07
HTTPASM_H3_FRAME_MAX_PUSH_ID    equ 0x0d
HTTPASM_H3_STREAM_CONTROL       equ 0x00        ; a unidirectional stream's type (its first varint)
HTTPASM_H3_STREAM_PUSH          equ 0x01
HTTPASM_H3_STREAM_QPACK_ENCODER equ 0x02        ; RFC 9204 4.2
HTTPASM_H3_STREAM_QPACK_DECODER equ 0x03
HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY equ 0x01    ; RFC 9204 5
HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE   equ 0x06
HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS    equ 0x07    ; RFC 9204 5
HTTPASM_H3_NO_ERROR             equ 0x0100      ; the error codes (8.1), on the wire as they are
HTTPASM_H3_GENERAL_PROTOCOL_ERROR equ 0x0101
HTTPASM_H3_INTERNAL_ERROR       equ 0x0102
HTTPASM_H3_STREAM_CREATION_ERROR equ 0x0103
HTTPASM_H3_CLOSED_CRITICAL_STREAM equ 0x0104
HTTPASM_H3_FRAME_UNEXPECTED     equ 0x0105
HTTPASM_H3_FRAME_ERROR          equ 0x0106
HTTPASM_H3_EXCESSIVE_LOAD       equ 0x0107
HTTPASM_H3_ID_ERROR             equ 0x0108
HTTPASM_H3_SETTINGS_ERROR       equ 0x0109
HTTPASM_H3_MISSING_SETTINGS     equ 0x010a
HTTPASM_H3_REQUEST_REJECTED     equ 0x010b
HTTPASM_H3_REQUEST_CANCELLED    equ 0x010c
HTTPASM_H3_REQUEST_INCOMPLETE   equ 0x010d
HTTPASM_H3_MESSAGE_ERROR        equ 0x010e
HTTPASM_H3_CONNECT_ERROR        equ 0x010f
HTTPASM_H3_VERSION_FALLBACK     equ 0x0110
; httpasm_h3_reader_init's kinds: the stream a reader reads from its first octet, or'ed with who sends it
HTTPASM_H3_READ_REQUEST         equ 0           ; a request stream (the bidirectional one a request and its answer take)
HTTPASM_H3_READ_UNI             equ 1           ; a unidirectional stream the peer opened: its type first (6.2), then
                                                ; the control stream's frames, a push stream's (after its push ID), a
                                                ; QPACK stream's octets in place, or an unknown type's discarded
HTTPASM_H3_READ_FROM_SERVER     equ 0x100       ; the peer is the server: this side is the client
; httpasm_h3_read's events (httpasm_h3_event.event)
HTTPASM_H3_EVENT_NONE           equ 0           ; every octet given was taken, nothing more to report: give more
HTTPASM_H3_EVENT_FRAME          equ 1           ; a frame this side acts on begins (or, one varint long, is whole)
HTTPASM_H3_EVENT_PAYLOAD        equ 2           ; DATA's, HEADERS' or PUSH_PROMISE's octets (or a QPACK stream's), in
                                                ; place in the input
HTTPASM_H3_EVENT_END            equ 3           ; the frame's payload is complete
HTTPASM_H3_EVENT_SETTING        equ 4           ; one setting of the peer's SETTINGS this side knows
HTTPASM_H3_EVENT_STREAM         equ 5           ; a unidirectional stream's type (and a push stream's push ID) is known
HTTPASM_H3_SETTINGS_MAX         equ 64          ; httpasm_h3_write_settings: the most settings one frame takes (it
                                                ; compares every identifier with every other, refusing a duplicate)
HTTPASM_H3_READER_SIZE          equ 48          ; a reader's octets (httpasm_h3_reader: opaque; h3/h3_frame.asm stops
                                                ; the build unless its layout is exactly this, and httpasm_struct_size(95)
                                                ; reports it)

; What one httpasm_h3_read call found (48 octets): the fields an event does not name are 0.
;   FRAME    type; value: DATA's, HEADERS' or SETTINGS' payload length, PUSH_PROMISE's field section's length, or
;            CANCEL_PUSH's, GOAWAY's or MAX_PUSH_ID's one value (the frame then whole: no END follows); id:
;            PUSH_PROMISE's push ID
;   PAYLOAD  type (the frame's, or a QPACK stream's type); data/size: octets in place in the input (never 0)
;   END      type: the frame whose payload is complete (DATA, HEADERS, SETTINGS, PUSH_PROMISE)
;   SETTING  type SETTINGS; id: the setting's identifier (one of the three HTTPASM_H3_SETTING_*); value its value
;   STREAM   type: the unidirectional stream's type; id: a push stream's push ID
struc httpasm_h3_event
    .event:             resd 1      ; HTTPASM_H3_EVENT_*
    .reserved:          resd 1      ; 0
    .type:              resq 1
    .value:             resq 1
    .id:                resq 1
    .data:              resq 1
    .size:              resq 1
endstruc

; One setting for httpasm_h3_write_settings (16 octets).
struc httpasm_h3_setting
    .id:                resq 1      ; the identifier: not one of HTTP/2's reserved ones (0x00, 0x02-0x05)
    .value:             resq 1
endstruc
HA_HPACK_INITIAL_SIZE           equ 4096        ; SETTINGS_HEADER_TABLE_SIZE's initial value (RFC 9113 6.5.2)

; -----------------------------------------------------------------------------
; httpasm_asn1: one element of an ASN.1 encoding as httpasm_asn1_read found it (asn1/asn1.asm),
; 32 octets (struct size id 23). content points into the octets the caller read from: nothing
; is copied, so the element is valid while they are.
; -----------------------------------------------------------------------------
struc httpasm_asn1
    .content:           resq 1      ; const uint8_t *: the contents octets
    .content_length:    resq 1      ; their count (an indefinite length's: up to its end-of-contents)
    .length:            resq 1      ; the whole encoding: identifier, length, contents, end-of-contents
    .tag:               resd 1      ; the class (bits 31-30), constructed (bit 29), the number (28-0)
    .flags:             resd 1      ; HTTPASM_ASN1_INDEFINITE
endstruc

; httpasm_asn1_read's rules
HTTPASM_ASN1_DER                equ 0       ; the Distinguished Encoding Rules (X.690 clauses 8, 10, 11)
HTTPASM_ASN1_BER                equ 1       ; the Basic Encoding Rules (clause 8): every sender's option
; httpasm_asn1.tag's class and form bits, in an identifier octet's places shifted up by 24
HTTPASM_ASN1_UNIVERSAL          equ 0x00000000
HTTPASM_ASN1_APPLICATION        equ 0x40000000
HTTPASM_ASN1_CONTEXT            equ 0x80000000
HTTPASM_ASN1_PRIVATE            equ 0xC0000000
HTTPASM_ASN1_CONSTRUCTED        equ 0x20000000
HTTPASM_ASN1_CLASS              equ 0xC0000000  ; the class's two bits
HTTPASM_ASN1_NUMBER             equ 0x1FFFFFFF  ; the number's bits
; the universal types the reader checks (X.680's numbers); SEQUENCE and SET with their form bit
HTTPASM_ASN1_BOOLEAN            equ 1
HTTPASM_ASN1_INTEGER            equ 2
HTTPASM_ASN1_BIT_STRING         equ 3
HTTPASM_ASN1_OCTET_STRING       equ 4
HTTPASM_ASN1_NULL               equ 5
HTTPASM_ASN1_OID                equ 6
HTTPASM_ASN1_ENUMERATED         equ 10
HTTPASM_ASN1_UTF8_STRING        equ 12
HTTPASM_ASN1_SEQUENCE           equ 16 | HTTPASM_ASN1_CONSTRUCTED
HTTPASM_ASN1_SET                equ 17 | HTTPASM_ASN1_CONSTRUCTED
HTTPASM_ASN1_NUMERIC_STRING     equ 18
HTTPASM_ASN1_PRINTABLE_STRING   equ 19
HTTPASM_ASN1_T61_STRING         equ 20
HTTPASM_ASN1_VIDEOTEX_STRING    equ 21
HTTPASM_ASN1_IA5_STRING         equ 22
HTTPASM_ASN1_UTC_TIME           equ 23
HTTPASM_ASN1_GENERALIZED_TIME   equ 24
HTTPASM_ASN1_GRAPHIC_STRING     equ 25
HTTPASM_ASN1_VISIBLE_STRING     equ 26
HTTPASM_ASN1_GENERAL_STRING     equ 27
HTTPASM_ASN1_UNIVERSAL_STRING   equ 28
HTTPASM_ASN1_BMP_STRING         equ 30
; httpasm_asn1.flags
HTTPASM_ASN1_INDEFINITE         equ 1       ; BER's indefinite length: end-of-contents octets end it

; -----------------------------------------------------------------------------
; httpasm_pem: one block of PEM text (RFC 7468) as httpasm_pem_read found it (asn1/pem.asm),
; 32 octets (struct size id 24). label points into the text.
; -----------------------------------------------------------------------------
struc httpasm_pem
    .label:             resq 1      ; const uint8_t *: the label ("CERTIFICATE", "PRIVATE KEY", ...)
    .label_length:      resq 1
    .der_length:        resq 1      ; the octets decoded (on -2: the room they need)
    .end:               resq 1      ; the text's offset past the END boundary: the next search's start
endstruc

; -----------------------------------------------------------------------------
; httpasm_der: DER's writer (M3 step 3, asn1/der.asm), 32 octets: the caller's buffer and its
; capacity, where the encoding starts - it is buffer[start .. capacity), built back to front -
; and the sticky failure (1 once a write did not fit or broke DER's rules: every later write is
; refused too, and the result is -1).
; -----------------------------------------------------------------------------
struc httpasm_der
    .buffer:            resq 1      ; uint8_t *
    .capacity:          resq 1
    .start:             resq 1
    .failed:            resd 1
    .reserved:          resd 1      ; 0
endstruc

; The octets httpasm_name_equal and httpasm_name_canonical let a value's RFC 4518 preparation take
; (M3 step 4a, asn1/x500.asm): a value whose prepared form is longer - or that does not prepare -
; compares octet for octet, its encoding as it is, in both functions alike.
HTTPASM_NAME_VALUE_MAX          equ 4096

; -----------------------------------------------------------------------------
; httpasm_private_key: a private key of any kind the library signs with, as
; httpasm_private_key_load prepared it from its file (asn1/keys.asm), 6888 octets (struct size
; id 25); opaque in httpasm.h but for its kind and size. .secret holds the prepared key of the
; kind: an httpasm_rsa_private_key (RSA, RSA_PSS), the curve's scalar d (P256: 32 octets, P384:
; 48, P521: 66), an httpasm_ed25519_private_key or httpasm_ed448_private_key. Its octets are
; secrets: the caller zeroes them when done.
; -----------------------------------------------------------------------------
struc httpasm_private_key
    .kind:              resd 1      ; HTTPASM_KEY_*
    .bits:              resd 1      ; the modulus' or the curve's size in bits
    .pss_hash:          resd 1      ; RSA_PSS: the hash (HTTPASM_HASH_*) its parameters bind, 0: any
    .pss_salt:          resd 1      ; RSA_PSS: their salt length (0 when absent)
    .public_length:     resd 1      ; .public's octets (0 for RSA: its public key is in .secret's)
    .reserved:          resd 3
    .public:            resb 136    ; the curve's 04 || x || y, or the Edwards key's public key
    .secret:            resb httpasm_rsa_private_key_size
endstruc

; -----------------------------------------------------------------------------
; httpasm_certificate: a certificate's parts as httpasm_certificate_read found them (asn1/x509.asm),
; 152 octets (struct size id 26): pointers into the DER read, valid while it is.
; -----------------------------------------------------------------------------
struc httpasm_certificate
    .tbs:               resq 1      ; tbsCertificate's whole encoding: what the signature covers
    .tbs_length:        resq 1
    .serial:            resq 1      ; serialNumber's contents (two's complement, big-endian)
    .serial_length:     resq 1
    .issuer:            resq 1      ; issuer's whole encoding (a Name)
    .issuer_length:     resq 1
    .subject:           resq 1      ; subject's
    .subject_length:    resq 1
    .spki:              resq 1      ; subjectPublicKeyInfo's whole encoding
    .spki_length:       resq 1
    .extensions:        resq 1      ; [3]'s Extensions SEQUENCE, whole, or 0 (none)
    .extensions_length: resq 1
    .signature_algorithm: resq 1    ; the outer signatureAlgorithm's whole encoding
    .signature_algorithm_length: resq 1
    .signature:         resq 1      ; signatureValue's octets (past its unused-bits octet)
    .signature_length:  resq 1
    .not_before:        resq 1      ; int64: seconds since 1970-01-01T00:00:00Z
    .not_after:         resq 1
    .version:           resd 1      ; 1, 2 or 3
    .flags:             resd 1      ; HTTPASM_CERTIFICATE_* (M3 step 4b)
endstruc

; httpasm_certificate.flags: an RFC 9925 unsigned certificate - id-alg-unsigned in both algorithm
; fields, parameters omitted, a signature of no octets. It reads (9925 4: a receiver not
; verifying signatures MAY accept it), and a validator must not take it in a path (9925 4).
HTTPASM_CERTIFICATE_UNSIGNED    equ 1

; -----------------------------------------------------------------------------
; Certificate extensions (M3 step 4b, asn1/x509ext.asm; httpasm.h has each field's meaning):
; the extensions the library knows, by index (bit n of httpasm_x509_extensions.present and
; .critical), and their bits.
; -----------------------------------------------------------------------------
HTTPASM_EXT_INDEX_AUTHORITY_KEY_ID              equ 0
HTTPASM_EXT_INDEX_SUBJECT_KEY_ID                equ 1
HTTPASM_EXT_INDEX_KEY_USAGE                     equ 2
HTTPASM_EXT_INDEX_CERTIFICATE_POLICIES          equ 3
HTTPASM_EXT_INDEX_POLICY_MAPPINGS               equ 4
HTTPASM_EXT_INDEX_SUBJECT_ALT_NAME              equ 5
HTTPASM_EXT_INDEX_ISSUER_ALT_NAME               equ 6
HTTPASM_EXT_INDEX_SUBJECT_DIRECTORY_ATTRIBUTES  equ 7
HTTPASM_EXT_INDEX_BASIC_CONSTRAINTS             equ 8
HTTPASM_EXT_INDEX_NAME_CONSTRAINTS              equ 9
HTTPASM_EXT_INDEX_POLICY_CONSTRAINTS            equ 10
HTTPASM_EXT_INDEX_EXT_KEY_USAGE                 equ 11
HTTPASM_EXT_INDEX_CRL_DISTRIBUTION_POINTS       equ 12
HTTPASM_EXT_INDEX_INHIBIT_ANY_POLICY            equ 13
HTTPASM_EXT_INDEX_FRESHEST_CRL                  equ 14
HTTPASM_EXT_INDEX_AUTHORITY_INFO_ACCESS         equ 15
HTTPASM_EXT_INDEX_SUBJECT_INFO_ACCESS           equ 16
HTTPASM_EXT_INDEX_SCT_LIST                      equ 17
HTTPASM_EXT_INDEX_NO_REV_AVAIL                  equ 18
HTTPASM_EXT_INDEX_DELEGATION_USAGE              equ 19
HTTPASM_EXT_INDEX_OCSP_NO_CHECK                 equ 20

HTTPASM_EXT_AUTHORITY_KEY_ID                    equ 1 << HTTPASM_EXT_INDEX_AUTHORITY_KEY_ID
HTTPASM_EXT_SUBJECT_KEY_ID                      equ 1 << HTTPASM_EXT_INDEX_SUBJECT_KEY_ID
HTTPASM_EXT_KEY_USAGE                           equ 1 << HTTPASM_EXT_INDEX_KEY_USAGE
HTTPASM_EXT_CERTIFICATE_POLICIES                equ 1 << HTTPASM_EXT_INDEX_CERTIFICATE_POLICIES
HTTPASM_EXT_POLICY_MAPPINGS                     equ 1 << HTTPASM_EXT_INDEX_POLICY_MAPPINGS
HTTPASM_EXT_SUBJECT_ALT_NAME                    equ 1 << HTTPASM_EXT_INDEX_SUBJECT_ALT_NAME
HTTPASM_EXT_ISSUER_ALT_NAME                     equ 1 << HTTPASM_EXT_INDEX_ISSUER_ALT_NAME
HTTPASM_EXT_SUBJECT_DIRECTORY_ATTRIBUTES        equ 1 << HTTPASM_EXT_INDEX_SUBJECT_DIRECTORY_ATTRIBUTES
HTTPASM_EXT_BASIC_CONSTRAINTS                   equ 1 << HTTPASM_EXT_INDEX_BASIC_CONSTRAINTS
HTTPASM_EXT_NAME_CONSTRAINTS                    equ 1 << HTTPASM_EXT_INDEX_NAME_CONSTRAINTS
HTTPASM_EXT_POLICY_CONSTRAINTS                  equ 1 << HTTPASM_EXT_INDEX_POLICY_CONSTRAINTS
HTTPASM_EXT_EXT_KEY_USAGE                       equ 1 << HTTPASM_EXT_INDEX_EXT_KEY_USAGE
HTTPASM_EXT_CRL_DISTRIBUTION_POINTS             equ 1 << HTTPASM_EXT_INDEX_CRL_DISTRIBUTION_POINTS
HTTPASM_EXT_INHIBIT_ANY_POLICY                  equ 1 << HTTPASM_EXT_INDEX_INHIBIT_ANY_POLICY
HTTPASM_EXT_FRESHEST_CRL                        equ 1 << HTTPASM_EXT_INDEX_FRESHEST_CRL
HTTPASM_EXT_AUTHORITY_INFO_ACCESS               equ 1 << HTTPASM_EXT_INDEX_AUTHORITY_INFO_ACCESS
HTTPASM_EXT_SUBJECT_INFO_ACCESS                 equ 1 << HTTPASM_EXT_INDEX_SUBJECT_INFO_ACCESS
HTTPASM_EXT_SCT_LIST                            equ 1 << HTTPASM_EXT_INDEX_SCT_LIST
HTTPASM_EXT_NO_REV_AVAIL                        equ 1 << HTTPASM_EXT_INDEX_NO_REV_AVAIL
HTTPASM_EXT_DELEGATION_USAGE                    equ 1 << HTTPASM_EXT_INDEX_DELEGATION_USAGE
HTTPASM_EXT_OCSP_NO_CHECK                       equ 1 << HTTPASM_EXT_INDEX_OCSP_NO_CHECK

; The bounds httpasm_certificate_extensions keeps (a resource limit on untrusted input: each
; identifier seen is held in its frame, so finding a twin costs no second read): more extensions
; the library does not know, or more policies in certificatePolicies, refuse the certificate.
HTTPASM_EXT_UNKNOWN_MAX                         equ 64
HTTPASM_POLICIES_MAX                            equ 64

HTTPASM_EKU_ANY                                 equ 1 << 0
HTTPASM_EKU_SERVER_AUTH                         equ 1 << 1
HTTPASM_EKU_CLIENT_AUTH                         equ 1 << 2
HTTPASM_EKU_CODE_SIGNING                        equ 1 << 3
HTTPASM_EKU_EMAIL_PROTECTION                    equ 1 << 4
HTTPASM_EKU_TIME_STAMPING                       equ 1 << 5
HTTPASM_EKU_OCSP_SIGNING                        equ 1 << 6
HTTPASM_EKU_OTHER                               equ 1 << 31

HTTPASM_GN_OTHER                                equ 0
HTTPASM_GN_RFC822                               equ 1
HTTPASM_GN_DNS                                  equ 2
HTTPASM_GN_X400                                 equ 3
HTTPASM_GN_DIRECTORY                            equ 4
HTTPASM_GN_EDI_PARTY                            equ 5
HTTPASM_GN_URI                                  equ 6
HTTPASM_GN_IP                                   equ 7
HTTPASM_GN_REGISTERED_ID                        equ 8
HTTPASM_GENERAL_NAME_SUBTREE                    equ 1

HTTPASM_DP_NONE                                 equ 0
HTTPASM_DP_FULL_NAME                            equ 1
HTTPASM_DP_RELATIVE                             equ 2

; httpasm_x509_extensions: what httpasm_certificate_extensions read (320 octets, struct id 47).
struc httpasm_x509_extensions
    .present:                       resd 1
    .critical:                      resd 1
    .unknown:                       resd 1
    .unknown_critical:              resd 1
    .ca:                            resd 1
    .path_length:                   resd 1  ; -1: absent
    .key_usage:                     resd 1
    .ext_key_usage:                 resd 1
    .require_explicit_policy:       resd 1  ; (and the next: adjacent, indexed by the field's tag)
    .inhibit_policy_mapping:        resd 1
    .inhibit_any_policy:            resd 1
    .reserved:                      resd 1
    .subject_key_id:                resq 1
    .subject_key_id_length:         resq 1
    .authority_key_id:              resq 1
    .authority_key_id_length:       resq 1
    .authority_cert_issuer:         resq 1
    .authority_cert_issuer_length:  resq 1
    .authority_cert_serial:         resq 1
    .authority_cert_serial_length:  resq 1
    .subject_alt_names:             resq 1
    .subject_alt_names_length:      resq 1
    .issuer_alt_names:              resq 1
    .issuer_alt_names_length:       resq 1
    .permitted_subtrees:            resq 1  ; (and excluded 16 octets on: indexed by the tag)
    .permitted_subtrees_length:     resq 1
    .excluded_subtrees:             resq 1
    .excluded_subtrees_length:      resq 1
    .policies:                      resq 1
    .policies_length:               resq 1
    .policy_mappings:               resq 1
    .policy_mappings_length:        resq 1
    .ext_key_usages:                resq 1
    .ext_key_usages_length:         resq 1
    .crl_distribution_points:       resq 1
    .crl_distribution_points_length: resq 1
    .freshest_crl:                  resq 1
    .freshest_crl_length:           resq 1
    .authority_info_access:         resq 1
    .authority_info_access_length:  resq 1
    .subject_info_access:           resq 1
    .subject_info_access_length:    resq 1
    .sct_list:                      resq 1
    .sct_list_length:               resq 1
    .subject_directory_attributes:  resq 1
    .subject_directory_attributes_length: resq 1
endstruc

; httpasm_general_name (40 octets, struct id 48).
struc httpasm_general_name
    .kind:                          resd 1
    .reserved:                      resd 1
    .value:                         resq 1
    .value_length:                  resq 1
    .other_type:                    resq 1
    .other_type_length:             resq 1
endstruc

; httpasm_policy_information (40 octets, struct id 49).
struc httpasm_policy_information
    .id:                            resq 1
    .id_length:                     resq 1
    .qualifiers:                    resq 1
    .qualifiers_length:             resq 1
    .unknown_qualifiers:            resd 1
    .any_policy:                    resd 1
endstruc

; httpasm_policy_mapping (32 octets, struct id 50).
struc httpasm_policy_mapping
    .issuer_domain:                 resq 1
    .issuer_domain_length:          resq 1
    .subject_domain:                resq 1
    .subject_domain_length:         resq 1
endstruc

; httpasm_distribution_point (48 octets, struct id 51).
struc httpasm_distribution_point
    .name_kind:                     resd 1
    .reasons:                       resd 1
    .reasons_present:               resd 1
    .crl_issuer_names:              resd 1
    .name:                          resq 1
    .name_length:                   resq 1
    .crl_issuer:                    resq 1
    .crl_issuer_length:             resq 1
endstruc

; httpasm_access_description (56 octets, struct id 52).
struc httpasm_access_description
    .method:                        resq 1
    .method_length:                 resq 1
    .location:                      resb httpasm_general_name_size
endstruc

; -----------------------------------------------------------------------------
; Certificate revocation lists (M3 step 4c, asn1/crl.asm and asn1/x509ext.asm; httpasm.h has
; each field's meaning).
; -----------------------------------------------------------------------------
HTTPASM_CRL_NEXT_UPDATE                         equ 1       ; httpasm_crl.flags: nextUpdate present

; the entry extensions the library knows (httpasm_crl_entry.present and .critical)
HTTPASM_CRL_ENTRY_REASON                        equ 1       ; reasonCode (2.5.29.21)
HTTPASM_CRL_ENTRY_INVALIDITY_DATE               equ 2       ; invalidityDate (2.5.29.24)
HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER            equ 4       ; certificateIssuer (2.5.29.29)
; one entry's extensions of other identifiers at most (a resource limit: twins are found by
; holding each identifier)
HTTPASM_CRL_ENTRY_UNKNOWN_MAX                   equ 16

; the CRL extensions the library knows, by index (bit n of httpasm_x509_crl_extensions.present, .critical)
HTTPASM_CRL_EXT_INDEX_AUTHORITY_KEY_ID          equ 0
HTTPASM_CRL_EXT_INDEX_ISSUER_ALT_NAME           equ 1
HTTPASM_CRL_EXT_INDEX_CRL_NUMBER                equ 2
HTTPASM_CRL_EXT_INDEX_DELTA_CRL_INDICATOR       equ 3
HTTPASM_CRL_EXT_INDEX_ISSUING_DISTRIBUTION_POINT equ 4
HTTPASM_CRL_EXT_INDEX_FRESHEST_CRL              equ 5
HTTPASM_CRL_EXT_INDEX_AUTHORITY_INFO_ACCESS     equ 6
HTTPASM_CRL_EXT_AUTHORITY_KEY_ID                equ 1 << HTTPASM_CRL_EXT_INDEX_AUTHORITY_KEY_ID
HTTPASM_CRL_EXT_ISSUER_ALT_NAME                 equ 1 << HTTPASM_CRL_EXT_INDEX_ISSUER_ALT_NAME
HTTPASM_CRL_EXT_CRL_NUMBER                      equ 1 << HTTPASM_CRL_EXT_INDEX_CRL_NUMBER
HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR             equ 1 << HTTPASM_CRL_EXT_INDEX_DELTA_CRL_INDICATOR
HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT      equ 1 << HTTPASM_CRL_EXT_INDEX_ISSUING_DISTRIBUTION_POINT
HTTPASM_CRL_EXT_FRESHEST_CRL                    equ 1 << HTTPASM_CRL_EXT_INDEX_FRESHEST_CRL
HTTPASM_CRL_EXT_AUTHORITY_INFO_ACCESS           equ 1 << HTTPASM_CRL_EXT_INDEX_AUTHORITY_INFO_ACCESS

; issuingDistributionPoint's BOOLEANs (httpasm_x509_crl_extensions.idp_flags)
HTTPASM_IDP_USER_CERTS                          equ 1       ; onlyContainsUserCerts
HTTPASM_IDP_CA_CERTS                            equ 2       ; onlyContainsCACerts
HTTPASM_IDP_INDIRECT                            equ 4       ; indirectCRL
HTTPASM_IDP_ATTRIBUTE_CERTS                     equ 8       ; onlyContainsAttributeCerts

; httpasm_crl: a CRL as httpasm_crl_read found it (144 octets, struct id 53).
struc httpasm_crl
    .tbs:                           resq 1  ; tbsCertList's whole encoding: what the signature covers
    .tbs_length:                    resq 1
    .issuer:                        resq 1  ; the issuer's whole encoding (a Name)
    .issuer_length:                 resq 1
    .revoked:                       resq 1  ; revokedCertificates' contents, or 0 (none revoked)
    .revoked_length:                resq 1
    .extensions:                    resq 1  ; [0]'s Extensions SEQUENCE, whole, or 0
    .extensions_length:             resq 1
    .signature_algorithm:           resq 1  ; the outer signatureAlgorithm's whole encoding
    .signature_algorithm_length:    resq 1
    .signature:                     resq 1  ; signatureValue's octets
    .signature_length:              resq 1
    .this_update:                   resq 1  ; int64: seconds since 1970-01-01T00:00:00Z
    .next_update:                   resq 1  ; 0 when absent (flags)
    .entries:                       resq 1  ; revoked certificates listed
    .version:                       resd 1  ; 1 or 2
    .flags:                         resd 1  ; HTTPASM_CRL_*
    .entry_issuers:                 resd 1  ; entries carrying a certificateIssuer
    .entry_unknown:                 resd 1  ; entry extensions of other identifiers
    .entry_unknown_critical:        resd 1  ; of them, critical
    .reserved:                      resd 1
endstruc

; httpasm_crl_entry: one revoked certificate (72 octets, struct id 54).
struc httpasm_crl_entry
    .serial:                        resq 1  ; userCertificate's contents
    .serial_length:                 resq 1
    .certificate_issuer:            resq 1  ; GeneralNames' contents, or 0: the CRL's issuer
    .certificate_issuer_length:     resq 1
    .revocation_date:               resq 1
    .invalidity_date:               resq 1  ; 0 when absent
    .reason:                        resd 1  ; CRLReason, 0 (unspecified) when absent
    .present:                       resd 1  ; HTTPASM_CRL_ENTRY_*: its own extensions
    .critical:                      resd 1
    .unknown:                       resd 1
    .unknown_critical:              resd 1
    .reserved:                      resd 1
endstruc

; httpasm_crl_cursor: a walk over a CRL's entries (32 octets, struct id 55).
struc httpasm_crl_cursor
    .next:                          resq 1  ; the next entry's first octet
    .end:                           resq 1  ; the entries' end
    .issuer:                        resq 1  ; the certificate issuer carried (GeneralNames' contents), or 0
    .issuer_length:                 resq 1
endstruc

; OCSP (asn1/ocsp.asm, M3 step 7b: RFC 6960 with RFC 9654's nonce and RFC 9919's profile):
; a response as httpasm_ocsp_response_read found it (160 octets, struct id 69), one single response
; (96, id 70), a walk over them (16, id 71). httpasm.h documents each field.
HTTPASM_OCSP_SUCCESSFUL             equ 0       ; httpasm_ocsp_response.status (OCSPResponseStatus)
HTTPASM_OCSP_MALFORMED_REQUEST      equ 1
HTTPASM_OCSP_INTERNAL_ERROR         equ 2
HTTPASM_OCSP_TRY_LATER              equ 3
HTTPASM_OCSP_SIG_REQUIRED           equ 5
HTTPASM_OCSP_UNAUTHORIZED           equ 6
HTTPASM_OCSP_BY_NAME                equ 1       ; httpasm_ocsp_response.responder_kind
HTTPASM_OCSP_BY_KEY                 equ 2
HTTPASM_OCSP_NONCE                  equ 1       ; httpasm_ocsp_response.flags
HTTPASM_OCSP_GOOD                   equ 0       ; httpasm_ocsp_single.status (CertStatus)
HTTPASM_OCSP_REVOKED                equ 1
HTTPASM_OCSP_UNKNOWN                equ 2
HTTPASM_OCSP_NEXT_UPDATE            equ 1       ; httpasm_ocsp_single.flags
HTTPASM_OCSP_REASON                 equ 2

struc httpasm_ocsp_response
    .status:                        resd 1  ; HTTPASM_OCSP_*
    .responder_kind:                resd 1  ; HTTPASM_OCSP_BY_*
    .tbs:                           resq 1  ; tbsResponseData's whole encoding
    .tbs_length:                    resq 1
    .responder:                     resq 1  ; byName: the Name, whole; byKey: the 20 octets
    .responder_length:              resq 1
    .responses:                     resq 1  ; responses' contents
    .responses_length:              resq 1
    .signature_algorithm:           resq 1  ; signatureAlgorithm, whole
    .signature_algorithm_length:    resq 1
    .signature:                     resq 1  ; signature's octets
    .signature_length:              resq 1
    .certs:                         resq 1  ; certs' contents (the Certificates one after the other), or 0
    .certs_length:                  resq 1
    .nonce:                         resq 1  ; the nonce's octets, or 0
    .nonce_length:                  resq 1
    .produced_at:                   resq 1  ; seconds since 1970-01-01T00:00:00Z
    .single_responses:              resq 1
    .certificates:                  resd 1
    .flags:                         resd 1  ; HTTPASM_OCSP_NONCE
    .unknown:                       resd 1
    .unknown_critical:              resd 1
    .single_unknown_critical:       resd 1
    .reserved:                      resd 1
endstruc

struc httpasm_ocsp_single
    .name_hash:                     resq 1  ; CertID's issuerNameHash
    .name_hash_length:              resq 1
    .key_hash:                      resq 1  ; CertID's issuerKeyHash
    .key_hash_length:               resq 1
    .serial:                        resq 1  ; CertID's serialNumber's contents
    .serial_length:                 resq 1
    .this_update:                   resq 1
    .next_update:                   resq 1  ; 0 when absent
    .revocation_time:               resq 1  ; revoked: revocationTime
    .hash:                          resd 1  ; HTTPASM_HASH_* of CertID's hashAlgorithm, 0 another
    .status:                        resd 1  ; HTTPASM_OCSP_GOOD, _REVOKED, _UNKNOWN
    .reason:                        resd 1  ; revoked: revocationReason, 0 absent
    .flags:                         resd 1  ; HTTPASM_OCSP_NEXT_UPDATE, _REASON
    .unknown:                       resd 1
    .unknown_critical:              resd 1
    .sct_list:                      resq 1  ; (8a) the SCT list extension's TLS encoding, or 0
    .sct_list_length:               resq 1
endstruc

struc httpasm_ocsp_cursor
    .next:                          resq 1  ; the next single response's first octet
    .end:                           resq 1  ; the responses' end
endstruc

; An http URI as httpasm_url_read found it (32 octets, struct id 72; M3 step 7d: what a CRL
; distribution point or an AIA access location names, for the library's client to fetch).
; httpasm.h documents each field.
HTTPASM_URL_SLASH                   equ 1       ; httpasm_url.flags: the URI's path is empty - the
                                                ; request's target is "/" then .target (a query)
HTTPASM_URL_IPV4                    equ 2       ; httpasm_url.flags: the host is an IPv4address
                                                ; (.address holds it; 0.0.0.0 too)
struc httpasm_url
    .host:                          resq 1  ; the reg-name or IPv4address, in the URI
    .target:                        resq 1  ; the path and query, in the URI (the fragment left out)
    .host_length:                   resd 1
    .target_length:                 resd 1
    .address:                       resd 1  ; an IPv4address host, network order; 0 for a reg-name
    .port:                          resw 1  ; 80 unless the URI names one
    .flags:                         resw 1  ; HTTPASM_URL_*
endstruc

; (M5's client, C4c) One alternative of an Alt-Svc field value as httpasm_alt_svc_next reads it (528 octets, struct id
; 105). httpasm.h documents each field.
struc httpasm_alt_svc
    .max_age:                       resd 1  ; seconds it stays fresh, 2^31 at most
    .port:                          resw 1  ; 1 to 65535
    .persist:                       resb 1  ; 1: it outlives a change of network
    .protocol_length:               resb 1
    .host_length:                   resb 1  ; 0: the origin's own host
    .reserved:                      resb 7
    .protocol:                      resb 256        ; its ALPN name, the percent-encoding undone
    .host:                          resb 256        ; a uri-host
endstruc

; (M5's client, C5) One redirect: what httpasm_redirect_next is told of a request and its answer, and what it says of the next
; request (88 octets, struct id 110). httpasm.h documents each field.
struc httpasm_redirect
    .uri:                           resq 1  ; in: the URI the answered request was sent for, absolute
    .location:                      resq 1  ; in: the answer's Location, or 0: none
    .next:                          resq 1  ; in: the room for the next URI
    .uri_length:                    resd 1
    .location_length:               resd 1
    .next_capacity:                 resd 1  ; in: HTTPASM_URI_ROOM octets at least
    .flags:                         resd 1  ; in: HTTPASM_REDIRECT_CONTENT, _CONTENT_ONCE
    .status:                        resw 1  ; in: the answer's
    .method:                        resw 1  ; in: the request's HTTPASM_METHOD_*, 0 for any other
    .followed:                      resd 1  ; in: the redirects followed for this request before
    .most:                          resd 1  ; in: as many are followed; 0: HTTPASM_REDIRECT_MOST
    .next_length:                   resd 1  ; out, from here on
    .next_flags:                    resd 1  ; HTTPASM_NEXT_*
    .next_method:                   resw 1  ; HTTPASM_METHOD_GET, or .method
    .next_port:                     resw 1  ; host byte order
    .authority:                     resd 1  ; offsets into .next: what Host says ...
    .authority_length:              resd 1
    .host_length:                   resd 1  ; ... whose first octets are the host
    .target:                        resd 1  ; the path and the query
    .target_length:                 resd 1
    .reserved:                      resd 1
endstruc
HTTPASM_REDIRECT_MOST               equ 50      ; .NET's MaxAutomaticRedirections

; httpasm_redirect.flags
HTTPASM_REDIRECT_CONTENT            equ 1       ; the request had content
HTTPASM_REDIRECT_CONTENT_ONCE       equ 2       ; which cannot be sent a second time

; httpasm_redirect.next_flags
HTTPASM_NEXT_SECURE                 equ 1       ; https
HTTPASM_NEXT_CROSSES                equ 2       ; another origin than the request's
HTTPASM_NEXT_RESEND                 equ 4       ; the content goes again
HTTPASM_NEXT_BARE                   equ 8       ; the request became a GET: neither content nor the fields about it
HTTPASM_NEXT_ENCODED_HOST           equ 16      ; the host holds percent-encodings: a name for IDNA before it can be looked up

; httpasm_redirect_next's answers
HTTPASM_REDIRECT_NONE               equ 0       ; the answer is no redirect, or names no place
HTTPASM_REDIRECT_FOLLOW             equ 1
HTTPASM_REDIRECT_MALFORMED          equ 2       ; no http or https URI: no host, no such port
HTTPASM_REDIRECT_SCHEME             equ 3       ; another scheme
HTTPASM_REDIRECT_USERINFO           equ 4       ; a user before the host
HTTPASM_REDIRECT_DOWNGRADE          equ 5       ; from https to http
HTTPASM_REDIRECT_SPENT              equ 6       ; the content would have to go again, and cannot
HTTPASM_REDIRECT_LIMIT              equ 7       ; .most were followed

; (C5) What a cookie is received from or sent with: one request, as far as cookies ask (40 octets, struct id 111).
struc httpasm_cookie_request
    .host:                          resq 1  ; its URI's host, whatever its case, without the port
    .target:                        resq 1  ; its path; a "?" and what follows are passed over
    .host_length:                   resd 1
    .target_length:                 resd 1
    .now:                           resq 1  ; ms since 1970-01-01T00:00:00Z
    .flags:                         resd 1  ; HTTPASM_COOKIE_SECURE: over https
    .reserved:                      resd 1
endstruc

; (C5) A cookie: as a Set-Cookie value describes one (httpasm_cookie_read), as a store keeps it, as a caller gives one (80 octets,
; struct id 112).
struc httpasm_cookie
    .name:                          resq 1
    .value:                         resq 1
    .domain:                        resq 1
    .path:                          resq 1  ; 0: none given (the default-path)
    .name_length:                   resd 1
    .value_length:                  resd 1
    .domain_length:                 resd 1  ; 0: none given (the request's host alone)
    .path_length:                   resd 1
    .expires:                       resq 1  ; ms; with HTTPASM_COOKIE_PERSISTENT
    .created:                       resq 1
    .accessed:                      resq 1
    .flags:                         resd 1  ; HTTPASM_COOKIE_*
    .reserved:                      resd 1
endstruc
HTTPASM_COOKIE_PERSISTENT           equ 1       ; it has a lifetime of its own (RFC 6265 5.3's persistent-flag)
HTTPASM_COOKIE_SECURE               equ 2       ; secure-only-flag; of a request: it goes over https
HTTPASM_COOKIE_HTTP_ONLY            equ 4       ; http-only-flag
HTTPASM_COOKIE_HOST_ONLY            equ 8       ; host-only-flag
HTTPASM_COOKIE_SAME_SITE            equ 0x30    ; the SameSite attribute's bits: 0 none (or a value unknown), and
HTTPASM_COOKIE_SAME_SITE_LAX        equ 0x10
HTTPASM_COOKIE_SAME_SITE_STRICT     equ 0x20
HTTPASM_COOKIE_SAME_SITE_NONE       equ 0x30
HTTPASM_COOKIE_FLAGS                equ 0x3F
HTTPASM_COOKIE_NEVER                equ 253402300799999 ; the last date a cookie's times reach: 9999-12-31T23:59:59.999Z

; What became of a Set-Cookie value (httpasm_cookie_read, httpasm_cookies_receive)
HTTPASM_SET_COOKIE_KEPT             equ 0
HTTPASM_SET_COOKIE_EXPIRED          equ 1       ; it was over when it came: what it names is gone from the store
HTTPASM_SET_COOKIE_MALFORMED        equ 2       ; no "=" before the first ";", or no name before that
HTTPASM_SET_COOKIE_CONTROL          equ 3       ; it holds a control character
HTTPASM_SET_COOKIE_TOO_LONG         equ 4
HTTPASM_SET_COOKIE_DOMAIN           equ 5       ; its Domain does not cover the host it came from
HTTPASM_SET_COOKIE_PUBLIC_SUFFIX    equ 6       ; its Domain is one under which anyone registers
HTTPASM_SET_COOKIE_INSECURE         equ 7       ; Secure, and not from https
HTTPASM_SET_COOKIE_PREFIX           equ 8       ; not what its name's __Secure- or __Host- promises
HTTPASM_SET_COOKIE_SHADOWS          equ 9       ; not from https, and before a Secure one of its name
HTTPASM_SET_COOKIE_FULL             equ 10      ; not from https, and only a Secure one could make room

; (C5) httpasm_cookies_create's options (32 octets, struct id 113). Zero fields take their defaults.
struc httpasm_cookies_options
    .max_cookies:                   resd 1  ; in all; 0: HTTPASM_COOKIES_MOST
    .max_per_domain:                resd 1  ; of one domain; 0: HTTPASM_COOKIES_PER_DOMAIN
    .max_octets:                    resd 1  ; a name and its value together, and a path; 0: HTTPASM_COOKIE_OCTETS
    .flags:                         resd 1  ; zero
    .public_suffix:                 resq 1  ; httpasm_public_suffix_fn, or 0: domains of one label alone
    .context:                       resq 1
endstruc
HTTPASM_COOKIES_MOST                equ 3000    ; RFC 6265 6.1's least
HTTPASM_COOKIES_PER_DOMAIN          equ 180     ; what the browsers keep (6.1's least is 50)
HTTPASM_COOKIE_OCTETS               equ 4096    ; 6.1's least
; httpasm_cookies_clear's flag
HTTPASM_COOKIES_SESSION             equ 1       ; only the cookies without HTTPASM_COOKIE_PERSISTENT

; -----------------------------------------------------------------------------
; (M5's client, C5) HTTP authentication (RFC 9110 11, RFC 7616, RFC 7617; semantics/challenge.asm, basic.asm and
; digest.asm). httpasm.h documents each field and each value.
; -----------------------------------------------------------------------------
; httpasm_challenge: one challenge of a WWW-Authenticate or Proxy-Authenticate value (32 octets, struct id 115).
struc httpasm_challenge
    .scheme:                        resq 1  ; const uint8_t *: its name, as the value spells it
    .text:                          resq 1  ; const uint8_t *: its token68 or its parameters; 0: the scheme alone
    .scheme_length:                 resd 1
    .text_length:                   resd 1
    .id:                            resd 1  ; HTTPASM_AUTH_*; 0: a scheme that has none
    .flags:                         resd 1  ; HTTPASM_CHALLENGE_*
endstruc

; httpasm_auth_param: one parameter of a challenge, or of an Authentication-Info value (32 octets, struct id 116).
struc httpasm_auth_param
    .name:                          resq 1  ; const uint8_t *
    .value:                         resq 1  ; const uint8_t *: a quoted-string's without its DQUOTEs, else as it stands
    .name_length:                   resd 1
    .value_length:                  resd 1
    .id:                            resd 1  ; HTTPASM_AUTH_PARAM_*; 0: a name that has none
    .flags:                         resd 1  ; HTTPASM_AUTH_PARAM_QUOTED, _ESCAPED
endstruc

; httpasm_digest_request: the request a Digest answer is for (40 octets, struct id 117).
struc httpasm_digest_request
    .method:                        resq 1  ; const uint8_t *
    .target:                        resq 1  ; const uint8_t *: the request-target as the request carries it
    .content:                       resq 1  ; const uint8_t *: the content's digest (httpasm_digest_content_final), or 0
    .method_length:                 resd 1
    .target_length:                 resd 1
    .count:                         resd 1  ; out: its nonce count; 0 without qop
    .qop:                           resd 1  ; out: the qop it was answered with, HTTPASM_DIGEST_AUTH, _AUTH_INT, or 0
endstruc

; The schemes: a bit each, so a set of them is one number (httpasm_auth_choose), the stronger the higher.
HTTPASM_AUTH_BASIC              equ 0x0001
HTTPASM_AUTH_DIGEST             equ 0x0002
HTTPASM_AUTH_NTLM               equ 0x0004
HTTPASM_AUTH_NEGOTIATE          equ 0x0008

HTTPASM_CHALLENGE_TOKEN68       equ 0x0001  ; .text is a token68, not parameters
HTTPASM_CHALLENGE_PROXY         equ 0x0002  ; a proxy's: Digest's "domain" means nothing then (RFC 7616 3.3)

HTTPASM_AUTH_PARAM_QUOTED       equ 0x0001  ; the value was a quoted-string
HTTPASM_AUTH_PARAM_ESCAPED      equ 0x0002  ; ... and holds quoted-pairs (httpasm_auth_param_value undoes them)

; The parameters' names: RFC 9110's realm, RFC 7616's and RFC 7617's.
HTTPASM_AUTH_PARAM_REALM        equ 1
HTTPASM_AUTH_PARAM_DOMAIN       equ 2
HTTPASM_AUTH_PARAM_NONCE        equ 3
HTTPASM_AUTH_PARAM_OPAQUE       equ 4
HTTPASM_AUTH_PARAM_STALE        equ 5
HTTPASM_AUTH_PARAM_ALGORITHM    equ 6
HTTPASM_AUTH_PARAM_QOP          equ 7
HTTPASM_AUTH_PARAM_CHARSET      equ 8
HTTPASM_AUTH_PARAM_USERHASH     equ 9
HTTPASM_AUTH_PARAM_NEXTNONCE    equ 10
HTTPASM_AUTH_PARAM_RSPAUTH      equ 11
HTTPASM_AUTH_PARAM_CNONCE       equ 12
HTTPASM_AUTH_PARAM_NC           equ 13

; Digest's qualities of protection (httpasm_digest_qop, httpasm_digest_request.qop).
HTTPASM_DIGEST_AUTH             equ 0x0001
HTTPASM_DIGEST_AUTH_INT         equ 0x0002

HTTPASM_DIGEST_RANDOM           equ 12      ; the fewest random octets a cnonce is made of

; (M5's client, C5) A SOCKS client's handshake, httpasm_socks_write's and httpasm_socks_read's (40 octets, struct id 119).
struc httpasm_socks
    .host:                          resq 1  ; in: the origin: a name, an IPv4 address, an IPv6 one (bare, or in brackets)
    .user:                          resq 1  ; in: SOCKS 5's user name, SOCKS 4's user id
    .password:                      resq 1  ; in: SOCKS 5's
    .host_length:                   resd 1
    .user_length:                   resd 1  ; 0: none
    .password_length:               resd 1
    .port:                          resw 1  ; in: the origin's, host byte order
    .version:                       resb 1  ; in: HTTPASM_SOCKS_4, _4A or _5
    .state:                         resb 1  ; 0 to begin with; HTTPASM_SOCKS_OPEN once the tunnel is open
endstruc
HTTPASM_SOCKS_4                     equ 4
HTTPASM_SOCKS_5                     equ 5
HTTPASM_SOCKS_4A                    equ 0x4A
HTTPASM_SOCKS_OPEN                  equ 6
HTTPASM_SOCKS_MESSAGE_MAX           equ 520         ; the longest message: SOCKS 4a's request with a user id and a name of 255

; httpasm_x509_crl_extensions: what httpasm_crl_extensions read (176 octets, struct id 56). The
; authority key identifier's three fields keep httpasm_x509_extensions' spacing (ex_p_aki).
struc httpasm_x509_crl_extensions
    .present:                       resd 1
    .critical:                      resd 1
    .unknown:                       resd 1
    .unknown_critical:              resd 1
    .idp_flags:                     resd 1  ; HTTPASM_IDP_*
    .idp_reasons:                   resd 1  ; onlySomeReasons' bits, 0x1FF when absent
    .idp_name_kind:                 resd 1  ; HTTPASM_DP_*
    .reserved:                      resd 1
    .authority_key_id:              resq 1
    .authority_key_id_length:       resq 1
    .authority_cert_issuer:         resq 1
    .authority_cert_issuer_length:  resq 1
    .authority_cert_serial:         resq 1
    .authority_cert_serial_length:  resq 1
    .issuer_alt_names:              resq 1
    .issuer_alt_names_length:       resq 1
    .crl_number:                    resq 1
    .crl_number_length:             resq 1
    .base_crl_number:               resq 1  ; deltaCRLIndicator's BaseCRLNumber
    .base_crl_number_length:        resq 1
    .idp_name:                      resq 1  ; the issuing distribution point's name's contents
    .idp_name_length:               resq 1
    .freshest_crl:                  resq 1
    .freshest_crl_length:           resq 1
    .authority_info_access:         resq 1
    .authority_info_access_length:  resq 1
endstruc

; -----------------------------------------------------------------------------
; PKCS #12 and password-based encryption (M3 step 5: crypto/pkcs12kdf.asm, asn1/pbe.asm,
; asn1/pkcs12.asm)
; -----------------------------------------------------------------------------
HTTPASM_PKCS12_PASSWORD_MAX     equ 512     ; a password's UTF-8 octets, at most
HTTPASM_PKCS12_KDF_PASSWORD_MAX equ 1026    ; httpasm_pkcs12_kdf's password (a BMPString of 512
                                            ; code units and its terminator)
HTTPASM_PKCS12_KDF_SALT_MAX     equ 512     ; a salt's octets, at most (every KDF here)
HTTPASM_PKCS12_KEY_MAX          equ 16384   ; an encrypted key's octets, at most
HTTPASM_PKCS12_CHAIN_MAX        equ 16      ; certificates ordered into the key's chain, at most
HTTPASM_PKCS12_WORK_DEFAULT     equ 4000000 ; the KDF work a file may ask for when the caller
                                            ; gives 0: iterations x output blocks, summed
; httpasm_pkcs12.flags
HTTPASM_PKCS12_ALLOW_NO_MAC     equ 1       ; a file without MacData reads (nothing proves it)
; httpasm_pkcs12.mac
HTTPASM_PKCS12_MAC_NONE         equ 0
HTTPASM_PKCS12_MAC_HMAC         equ 1       ; RFC 7292's HMAC under Appendix B's key
HTTPASM_PKCS12_MAC_PBMAC1       equ 2       ; RFC 9879's PBMAC1
; httpasm_pkcs12.encryptions: the schemes decrypted
HTTPASM_PKCS12_ENC_PBES2_AES    equ 0x001   ; PBES2 with AES-128/192/256-CBC
HTTPASM_PKCS12_ENC_PBES2_DES3   equ 0x002   ; PBES2 with des-EDE3-CBC
HTTPASM_PKCS12_ENC_PBES2_DES    equ 0x004   ; PBES2 with desCBC
HTTPASM_PKCS12_ENC_PBES2_RC2    equ 0x008   ; PBES2 with rc2CBC
HTTPASM_PKCS12_ENC_P12_3DES     equ 0x010   ; pbeWithSHAAnd3-KeyTripleDES-CBC
HTTPASM_PKCS12_ENC_P12_2DES     equ 0x020   ; pbeWithSHAAnd2-KeyTripleDES-CBC
HTTPASM_PKCS12_ENC_P12_RC2_128  equ 0x040   ; pbeWithSHAAnd128BitRC2-CBC
HTTPASM_PKCS12_ENC_P12_RC2_40   equ 0x080   ; pbewithSHAAnd40BitRC2-CBC
HTTPASM_PKCS12_ENC_PBES1_DES    equ 0x100   ; pbeWithSHA1AndDES-CBC
HTTPASM_PKCS12_ENC_PBES1_RC2    equ 0x200   ; pbeWithSHA1AndRC2-CBC

; httpasm_pkcs12: httpasm_pkcs12_load's room, arrays, policy and report (88 octets, struct id 57).
struc httpasm_pkcs12
    .room:                          resq 1  ; in: the certificates' room and the work space
    .capacity:                      resq 1  ; in: its octets (3 x the file's); out on -3: needed
    .certificates:                  resq 1  ; in: room for .count pointers; out: each DER (in room)
    .lengths:                       resq 1  ; in: room for .count lengths
    .count:                         resq 1  ; in: the arrays' entries; out: certificates found
    .chain:                         resq 1  ; out: the first .chain are the key's chain
    .work_max:                      resq 1  ; in: the KDF work allowed (0: the default)
    .work:                          resq 1  ; out: the KDF work done
    .flags:                         resd 1  ; in: HTTPASM_PKCS12_ALLOW_NO_MAC
    .mac:                           resd 1  ; out: HTTPASM_PKCS12_MAC_*
    .mac_hash:                      resd 1  ; out: its hash (HTTPASM_HASH_*)
    .encryptions:                   resd 1  ; out: HTTPASM_PKCS12_ENC_* met
    .keys:                          resd 1  ; out: key bags met (the first loaded)
    .skipped:                       resd 1  ; out: bags passed over (CRLs, secrets, others)
endstruc

; -----------------------------------------------------------------------------
; httpasm_public_key: a SubjectPublicKeyInfo's key as httpasm_public_key_read prepared it
; (asn1/x509.asm), 2248 octets (struct size id 27).
; -----------------------------------------------------------------------------
struc httpasm_public_key
    .kind:              resd 1      ; HTTPASM_KEY_*
    .bits:              resd 1
    .pss_hash:          resd 1      ; RSA_PSS: the hash its parameters bind, 0: any
    .pss_salt:          resd 1
    .point_length:      resd 1      ; .point's octets (0 for RSA)
    .reserved:          resd 3
    .point:             resb 136    ; a curve's 04 || x || y, or an Edwards key
    .rsa:               resb httpasm_rsa_public_key_size    ; RSA: the key prepared
endstruc

; Certificate Transparency (M3 step 8a: RFC 6962; RFC 9162's version 2 read). httpasm.h documents
; each field.
HTTPASM_SCT_V1                      equ 1       ; httpasm_sct.version: RFC 6962's
HTTPASM_SCT_V2                      equ 2       ; RFC 9162's x509_sct_v2 / precert_sct_v2
HTTPASM_CT_LOG_PENDING              equ 0       ; httpasm_ct_log.state
HTTPASM_CT_LOG_QUALIFIED            equ 1
HTTPASM_CT_LOG_USABLE               equ 2
HTTPASM_CT_LOG_READONLY             equ 3
HTTPASM_CT_LOG_RETIRED              equ 4
HTTPASM_CT_LOG_REJECTED             equ 5
HTTPASM_SCT_EMBEDDED                equ 1       ; an SCT's source: the certificate's own (precert)
HTTPASM_SCT_TLS                     equ 2       ; the TLS extension (x509)
HTTPASM_SCT_OCSP                    equ 3       ; the staple's single response (x509)
HTTPASM_SCT_VALID                   equ 0       ; an SCT's verdict (httpasm_sct_verify)
HTTPASM_SCT_UNKNOWN_LOG             equ 1
HTTPASM_SCT_UNSUPPORTED             equ 2
HTTPASM_SCT_FUTURE                  equ 3
HTTPASM_SCT_LOG_STATE               equ 4
HTTPASM_SCT_INTERVAL                equ 5
HTTPASM_SCT_SIGNATURE               equ 6
HTTPASM_SCT_MALFORMED               equ 7
HTTPASM_CT_ANY_LOG                  equ 1       ; httpasm_ct_policy.flags
HTTPASM_CT_COMPLIANT                equ 0       ; httpasm_ct_result.verdict
HTTPASM_CT_NO_SCTS                  equ 1
HTTPASM_CT_TOO_FEW                  equ 2
HTTPASM_CT_OPERATORS                equ 3
HTTPASM_CT_NOT_CURRENT              equ 4
HTTPASM_CT_MAX                      equ 32      ; SCTs httpasm_ct_check records, at most

struc httpasm_sct                           ; (48 octets, struct id 77)
    .log_id:                        resq 1  ; v1: 32 octets; v2: the LogID OID's contents
    .timestamp:                     resq 1  ; ms since 1970
    .extensions:                    resq 1
    .signature:                     resq 1
    .log_id_length:                 resw 1
    .extensions_length:             resw 1
    .signature_length:              resw 1
    .algorithm:                     resw 1  ; v1: hash << 8 | signature; v2: 0
    .version:                       resb 1  ; HTTPASM_SCT_V1, _V2
    .precert:                       resb 1  ; v2: 1 for precert_sct_v2
    .reserved:                      resb 6
endstruc

struc httpasm_sct_cursor                    ; (16 octets, struct id 78)
    .next:                          resq 1
    .end:                           resq 1
endstruc

struc httpasm_ct_log                        ; (2,344 octets, struct id 79)
    .key:                           resq 1  ; in: SubjectPublicKeyInfo DER
    .key_length:                    resq 1
    .oid:                           resq 1  ; in: a v2 log's LogID, or 0 for a v1 log
    .oid_length:                    resq 1
    .operator:                      resd 1  ; in
    .state:                         resd 1  ; in: HTTPASM_CT_LOG_*
    .state_since:                   resq 1  ; in: seconds, 0 to 9,223,372,036,854,775
    .accepts_from:                  resq 1  ; in: the notAfter interval [from, until), seconds
    .accepts_until:                 resq 1
    .id:                            resb 32 ; out: SHA-256 of key
    .public_key:                    resb httpasm_public_key_size    ; out: key read
endstruc

struc httpasm_ct_input                      ; (80 octets, struct id 80)
    .certificate:                   resq 1
    .certificate_length:            resq 1
    .issuer_key:                    resq 1  ; the issuer's SubjectPublicKeyInfo DER
    .issuer_key_length:             resq 1
    .tls:                           resq 1  ; the TLS extension's list, or 0
    .tls_length:                    resq 1
    .ocsp:                          resq 1  ; the staple's list, or 0
    .ocsp_length:                   resq 1
    .time:                          resq 1  ; seconds since 1970, 0 to 9,223,372,036,854,775
    .reserved:                      resq 1
endstruc

struc httpasm_ct_policy                     ; (16 octets, struct id 81)
    .short_days:                    resd 1  ; 0: 180
    .short_count:                   resb 1  ; 0: 2
    .long_count:                    resb 1  ; 0: 3
    .delivered_count:               resb 1  ; 0: 2
    .operators:                     resb 1  ; 0: 2
    .flags:                         resd 1  ; HTTPASM_CT_ANY_LOG
    .reserved:                      resd 1
endstruc

struc httpasm_ct_result                     ; (88 octets, struct id 82)
    .verdict:                       resd 1  ; HTTPASM_CT_*
    .count:                         resd 1
    .embedded:                      resd 1
    .delivered:                     resd 1
    .needed:                        resd 1
    .operators:                     resd 1
    .source:                        resb HTTPASM_CT_MAX
    .why:                           resb HTTPASM_CT_MAX
endstruc

; httpasm_private_key.kind (and httpasm_private_key_load's answer)
HTTPASM_KEY_RSA                 equ 1       ; rsaEncryption: PKCS#1 v1.5 and PSS signatures
HTTPASM_KEY_RSA_PSS             equ 2       ; id-RSASSA-PSS: PSS signatures only
HTTPASM_KEY_P256                equ 3
HTTPASM_KEY_P384                equ 4
HTTPASM_KEY_P521                equ 5
HTTPASM_KEY_ED25519             equ 6
HTTPASM_KEY_ED448               equ 7

; ---- trust stores (M3 step 6b: asn1/store.asm; the outer library's trust.asm loads files) ----

; One trust anchor (2816 octets): its hash and bucket link first (a search touches one line an
; anchor), then its DER, parts, extensions and prepared key.
struc httpasm_trust_anchor
    .name_hash:         resq 1      ; XXH64 of its subject's canonical form
    .next:              resd 1      ; the next anchor of its bucket, as its index + 1 (0: none)
    .flags:             resd 1      ; reserved (0)
    .der:               resq 1      ; const uint8_t *: its DER, the store's copy
    .der_length:        resq 1
    .reserved:          resq 4
    .certificate:       resb httpasm_certificate_size       ; its parts: pointers into der
    .extensions:        resb httpasm_x509_extensions_size   ; its extensions, read
    .key:               resb httpasm_public_key_size        ; its key, prepared
    .reserved2:         resq 4
endstruc

; A store (64 octets): the room's layout and counts.
struc httpasm_trust_store
    .room:              resq 1      ; the memory init was given
    .capacity:          resq 1
    .index:             resq 1      ; uint32_t *: the buckets, at the room's start
    .der:               resq 1      ; the DER copies' start, after the index
    .der_used:          resq 1
    .top:               resq 1      ; the anchors' top: anchor i at top - (i + 1) x 2816
    .count:             resd 1
    .buckets:           resd 1      ; a power of two
    .skipped:           resd 1      ; certificates add_pem left out
    .reserved:          resd 1
endstruc

; A search for one subject's anchors (32 octets).
struc httpasm_trust_query
    .name:              resq 1      ; the Name sought, kept by pointer
    .name_length:       resq 1
    .hash:              resq 1      ; its canonical form's XXH64
    .next:              resd 1      ; the next anchor to look at, as index + 1 (0: no more)
    .reserved:          resd 1
endstruc

; ---- CRL stores and revocation (M3 step 7a: asn1/crlstore.asm, asn1/revocation.asm) ----

HTTPASM_CRL_RECORD_DELTA            equ 1       ; httpasm_crl_record.flags: a delta CRL
HTTPASM_CRL_RECORD_PROFILE          equ 2       ; breaks a tolerable MUST of RFC 5280 5 (STRICT refuses)

; One CRL as a store holds it (456 octets, struct id 65): its hash and bucket link first (a search
; touches one line a CRL), then its DER, its sorted entry index, its parts and extensions.
struc httpasm_crl_record
    .name_hash:         resq 1      ; XXH64 of its issuer's canonical form
    .next:              resd 1      ; the next CRL of its bucket, as its index + 1 (0: none)
    .flags:             resd 1      ; HTTPASM_CRL_RECORD_*
    .der:               resq 1      ; const uint8_t *: its DER, the store's copy
    .der_length:        resq 1
    .index:             resq 1      ; its entries sorted by serial (asn1/crlstore.asm's CI_* form)
    .index_count:       resq 1
    .crl:               resb httpasm_crl_size                   ; its parts: pointers into der
    .extensions:        resb httpasm_x509_crl_extensions_size   ; its extensions, read
    .digest_hash:       resd 1      ; HTTPASM_HASH_* of its signature's digest, made when added (0: none)
    .digest_length:     resd 1      ; its octets (32, 48, 64)
    .digest:            resb 64     ; the TBSCertList's digest: what validations verify the signature over
    .reserved:          resq 2
endstruc

; A CRL store (64 octets, struct id 66): the room's layout and counts.
struc httpasm_crl_store
    .room:              resq 1      ; the memory init was given
    .capacity:          resq 1
    .index:             resq 1      ; uint32_t *: the buckets, at the room's start
    .data:              resq 1      ; the DER copies' and entry indexes' start, after the buckets
    .data_used:         resq 1
    .top:               resq 1      ; the records' top: record i at top - (i + 1) x 384
    .count:             resd 1
    .buckets:           resd 1      ; a power of two
    .skipped:           resd 1      ; CRLs add_pem left out
    .reserved:          resd 1
endstruc

; A search for one issuer's CRLs (32 octets, struct id 67): httpasm_trust_query's layout.
struc httpasm_crl_query
    .name:              resq 1      ; the Name sought, kept by pointer
    .name_length:       resq 1
    .hash:              resq 1      ; its canonical form's XXH64
    .next:              resd 1      ; the next CRL to look at, as index + 1 (0: no more)
    .reserved:          resd 1
endstruc

HTTPASM_REVOCATION_END_ENTITY       equ 1       ; httpasm_revocation.flags: the end entity alone
HTTPASM_REVOCATION_SOFT             equ 2       ; an undetermined status passes

; What a validation judges revocation by (64 octets, struct id 68).
struc httpasm_revocation
    .crls:              resq 1      ; const httpasm_crl_store *, or 0: none
    .flags:             resd 1      ; HTTPASM_REVOCATION_*
    .reserved0:         resd 1
    .ocsp:              resq 1      ; (7b) const uint8_t *const *: OCSPResponses' DER, or 0: none
    .ocsp_lengths:      resq 1      ; const size_t *: their octets
    .ocsp_count:        resq 1      ; at most HTTPASM_REVOCATION_OCSP_MAX
    .more_crls:         resq 1      ; (7d) const httpasm_crl_store *: a second store beside crls, or 0
    .reserved:          resq 2
endstruc

HTTPASM_REVOCATION_OCSP_MAX         equ 64      ; httpasm_revocation.ocsp_count at most

HTTPASM_REVOCATION_WHY_NONE             equ 0   ; httpasm_path_result.reason for REVOCATION_UNKNOWN
HTTPASM_REVOCATION_WHY_SCOPE            equ 1
HTTPASM_REVOCATION_WHY_ISSUER           equ 2
HTTPASM_REVOCATION_WHY_STALE            equ 3
HTTPASM_REVOCATION_WHY_NOT_YET_VALID    equ 4
HTTPASM_REVOCATION_WHY_PROFILE          equ 5
HTTPASM_REVOCATION_WHY_KEY_USAGE        equ 6
HTTPASM_REVOCATION_WHY_ALGORITHM        equ 7
HTTPASM_REVOCATION_WHY_SIGNATURE        equ 8
HTTPASM_REVOCATION_WHY_UNKNOWN          equ 9   ; (7b) an authorized, current OCSP response says unknown

; -----------------------------------------------------------------------------
; Path validation (asn1/path.asm, M3 step 6c: RFC 5280 6.1 with RFC 9618's policy graph):
; what a validation is asked (48 octets), a policy of the result's set (16), the result (32);
; struct size ids 61-63. httpasm.h documents each field.
; -----------------------------------------------------------------------------
HTTPASM_PATH_MAX                    equ 32      ; certificates in a path, the anchor not counted
HTTPASM_PATH_POLICY_NODES           equ 1024    ; the policy graph's nodes, every depth together

HTTPASM_PATH_EXPLICIT_POLICY        equ 1       ; httpasm_path_options.flags
HTTPASM_PATH_INHIBIT_MAPPING        equ 2
HTTPASM_PATH_INHIBIT_ANY_POLICY     equ 4
HTTPASM_PATH_ANCHOR_AS_GIVEN        equ 8
HTTPASM_PATH_STRICT                 equ 16      ; (6g) RFC 5280's profile: HTTPASM_PATH_ERROR_PROFILE
HTTPASM_PATH_DEPTH                  equ 32      ; (6g) options.depth bounds the intermediates

HTTPASM_PATH_ERROR_NONE             equ 0       ; httpasm_path_result.error
HTTPASM_PATH_ERROR_MALFORMED        equ 1
HTTPASM_PATH_ERROR_UNSIGNED         equ 2
HTTPASM_PATH_ERROR_ALGORITHM        equ 3
HTTPASM_PATH_ERROR_SIGNATURE        equ 4
HTTPASM_PATH_ERROR_KEY              equ 5
HTTPASM_PATH_ERROR_NOT_YET_VALID    equ 6
HTTPASM_PATH_ERROR_EXPIRED          equ 7
HTTPASM_PATH_ERROR_ISSUER           equ 8
HTTPASM_PATH_ERROR_NOT_CA           equ 9
HTTPASM_PATH_ERROR_PATH_LENGTH      equ 10
HTTPASM_PATH_ERROR_KEY_USAGE        equ 11
HTTPASM_PATH_ERROR_NAME             equ 12
HTTPASM_PATH_ERROR_NAME_FORM        equ 13
HTTPASM_PATH_ERROR_POLICY           equ 14
HTTPASM_PATH_ERROR_CRITICAL         equ 15
HTTPASM_PATH_ERROR_PURPOSE          equ 16
HTTPASM_PATH_ERROR_LENGTH           equ 17
HTTPASM_PATH_ERROR_WORK             equ 18
HTTPASM_PATH_ERROR_DUPLICATE        equ 19

HTTPASM_PATH_ANY_POLICY             equ 1       ; httpasm_path_result.flags

struc httpasm_path_options
    .time:              resq 1      ; seconds since 1970-01-01T00:00:00Z
    .flags:             resd 1      ; HTTPASM_PATH_*
    .purpose:           resd 1      ; an HTTPASM_EKU_* bit, or 0
    .policies:          resq 1      ; user-initial-policy-set: OIDs' whole DER; NULL: any-policy
    .policies_length:   resq 1
    .depth:             resd 1      ; (6g) with HTTPASM_PATH_DEPTH: the most intermediates
    .reserved0:         resd 1
    .revocation:        resq 1      ; (7a) const httpasm_revocation *, or 0: not judged
endstruc

struc httpasm_path_policy
    .id:                resq 1      ; an OBJECT IDENTIFIER's contents
    .id_length:         resq 1
endstruc

struc httpasm_path_result
    .error:             resd 1      ; HTTPASM_PATH_ERROR_*
    .index:             resd 1      ; the certificate concerned (0 the end entity; count the anchor; -1 the path)
    .policies:          resq 1      ; httpasm_path_policy[policy_count] in the work room, or NULL
    .policy_count:      resd 1
    .flags:             resd 1      ; HTTPASM_PATH_ANY_POLICY
    .reason:            resd 1      ; (7a) REVOKED: the CRLReason; REVOCATION_UNKNOWN: a WHY_*
    .ocsp:              resd 1      ; (7c) the end entity's status: the index of the OCSP response
                                    ; whose word it took, -1 for none, -2 when it was not judged
endstruc

; -----------------------------------------------------------------------------
; Path building (asn1/chain.asm, M3 step 6d: from a peer's certificate_list to a trust store's
; anchor, each path validated by httpasm_path_validate): the bounds and the answer (64 octets,
; struct size id 64). httpasm.h documents each.
; -----------------------------------------------------------------------------
HTTPASM_CHAIN_MAX                   equ 64      ; certificates received (a path takes HTTPASM_PATH_MAX of them)
HTTPASM_CHAIN_SIGNATURES            equ 128     ; the certificates of the paths validated, in all
HTTPASM_CHAIN_STEPS                 equ 1024    ; received certificates taken into paths
HTTPASM_PATH_ERROR_UNTRUSTED        equ 20      ; no path reaches an anchor of the store
HTTPASM_PATH_ERROR_PROFILE          equ 21      ; (6g, HTTPASM_PATH_STRICT) RFC 5280's profile broken
HTTPASM_PATH_ERROR_REVOKED          equ 22      ; (7a) a certificate listed by an authentic CRL
HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN equ 23    ; (7a) a status no CRL determined (not SOFT)
HTTPASM_TLS_CHAIN_DEFAULT           equ 16      ; (6f) a TLS configuration's chain_max when 0: the
                                                ; certificates a peer's list may hold to be validated
HTTPASM_TLS_VERIFY_ROOM_MAX         equ 1 << 24 ; (7d3) a configuration's verify_room at most (16 MiB:
                                                ; the online verification's for 64 certificates is
                                                ; about 260 KiB)

struc httpasm_chain_result
    .path:              resb httpasm_path_result_size   ; the verdict (index: a received certificate)
    .anchor:            resq 1      ; const httpasm_trust_anchor *: on 0, the path's
    .order:             resq 1      ; const uint32_t *: on 0, the path as received indices, in the room
    .length:            resd 1      ; on 0: the path's certificates
    .validations:       resd 1      ; paths httpasm_path_validate was asked about
    .reserved:          resq 1
endstruc

; -----------------------------------------------------------------------------
; TLS 1.3 (RFC 9846): the cipher suites, the alerts, the record layer's sizes, and
; httpasm_tls13_record_key, one direction's protection under one traffic secret
; (tls/record.asm), 1056 octets (struct size id 28).
; -----------------------------------------------------------------------------
HTTPASM_TLS_AES_128_GCM_SHA256          equ 0x1301
HTTPASM_TLS_AES_256_GCM_SHA384          equ 0x1302
HTTPASM_TLS_CHACHA20_POLY1305_SHA256    equ 0x1303
; (M3 step 9) TLS 1.2's suites (tls/record12.asm): ECDHE with each of TLS 1.3's AEADs, one suite
; per certificate kind - ECDSA (an EC or EdDSA key: RFC 8422 5.1.2) and RSA. Their records share
; httpasm_tls13_record_key's layout; tls/record12.asm's header has their shapes.
HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256       equ 0xC02B  ; RFC 5289
HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256         equ 0xC02F
HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384       equ 0xC02C
HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384         equ 0xC030
HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 equ 0xCCA9  ; RFC 7905
HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256   equ 0xCCA8

HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC  equ 20      ; record content types (RFC 9846 5.1)
HTTPASM_TLS_CONTENT_ALERT               equ 21
HTTPASM_TLS_CONTENT_HANDSHAKE           equ 22
HTTPASM_TLS_CONTENT_APPLICATION_DATA    equ 23

HTTPASM_TLS_ALERT_CLOSE_NOTIFY          equ 0       ; AlertDescription (RFC 9846 6)
HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE    equ 10
HTTPASM_TLS_ALERT_BAD_RECORD_MAC        equ 20
HTTPASM_TLS_ALERT_RECORD_OVERFLOW       equ 22
HTTPASM_TLS_ALERT_HANDSHAKE_FAILURE     equ 40
HTTPASM_TLS_ALERT_BAD_CERTIFICATE       equ 42
HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE equ 43
HTTPASM_TLS_ALERT_CERTIFICATE_REVOKED   equ 44
HTTPASM_TLS_ALERT_CERTIFICATE_EXPIRED   equ 45
HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN   equ 46
HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER     equ 47
HTTPASM_TLS_ALERT_UNKNOWN_CA            equ 48
HTTPASM_TLS_ALERT_ACCESS_DENIED         equ 49
HTTPASM_TLS_ALERT_DECODE_ERROR          equ 50
HTTPASM_TLS_ALERT_DECRYPT_ERROR         equ 51
HTTPASM_TLS_ALERT_PROTOCOL_VERSION      equ 70
HTTPASM_TLS_ALERT_INSUFFICIENT_SECURITY equ 71
HTTPASM_TLS_ALERT_INTERNAL_ERROR        equ 80
HTTPASM_TLS_ALERT_INAPPROPRIATE_FALLBACK equ 86
HTTPASM_TLS_ALERT_NO_RENEGOTIATION      equ 100     ; (M3 step 9, RFC 5246 7.2.2) a warning: TLS 1.2's
                                                    ; refused renegotiation
HTTPASM_TLS_ALERT_USER_CANCELED         equ 90
HTTPASM_TLS_ALERT_MISSING_EXTENSION     equ 109
HTTPASM_TLS_ALERT_UNSUPPORTED_EXTENSION equ 110
HTTPASM_TLS_ALERT_UNRECOGNIZED_NAME     equ 112
HTTPASM_TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE equ 113
HTTPASM_TLS_ALERT_UNKNOWN_PSK_IDENTITY  equ 115
HTTPASM_TLS_ALERT_CERTIFICATE_REQUIRED  equ 116
HTTPASM_TLS_ALERT_GENERAL_ERROR         equ 117
HTTPASM_TLS_ALERT_NO_APPLICATION_PROTOCOL equ 120
HTTPASM_TLS_ALERT_ECH_REQUIRED          equ 121     ; (4f5, RFC 9849 11.2) a client whose ECH the server
                                                    ; rejected: sent once the server's Finished verified

HTTPASM_TLS_RECORD_HEADER       equ 5               ; type, legacy_record_version, length
HTTPASM_TLS_PLAINTEXT_MAX       equ 16384           ; 2^14: a record's content at most (5.1)
HTTPASM_TLS_INNER_MAX           equ 16385           ; TLSInnerPlaintext: the content and its type (5.4)
HTTPASM_TLS_CIPHERTEXT_MAX      equ 16640           ; 2^14 + 256: a protected record's fragment (5.2)
HTTPASM_TLS_TAG                 equ 16              ; every suite's AEAD tag
HTTPASM_TLS_GCM_RECORDS         equ 23726566        ; floor(2^24.5): AES-GCM's records under one key (5.5)
HTTPASM_TLS12_CIPHERTEXT_MAX    equ 18432           ; (M3 step 9) 2^14 + 2048: a TLS 1.2 record's
                                                    ; fragment at most (RFC 5246 6.2.3)
HTTPASM_TLS12_EXPLICIT_NONCE    equ 8               ; AES-GCM's nonce_explicit, in each record (RFC 5288 3)
HTTPASM_TLS12_MASTER            equ 48              ; the master secret's octets (RFC 5246 8.1)
HTTPASM_TLS12_VERIFY_DATA       equ 12              ; a Finished's verify_data (7.4.9)

struc httpasm_tls13_record_key
    .suite:             resd 1      ; HTTPASM_TLS_*: the cipher suite
    .limit:             resd 1      ; TLSInnerPlaintext's octets at most: 2^14 + 1, or record_size_limit's
    .sequence:          resq 1      ; the next record's sequence number (5.3)
    .iv:                resb 12     ; the write IV (7.3)
    .reserved:          resd 1
    .aead:              resb httpasm_aes_gcm_key_size   ; the AES-GCM key, or ChaCha20-Poly1305's 32 octets
endstruc

; QUIC (M4 step 2): the two versions (RFC 9000's 1, RFC 9369's 2) and one direction's packet
; protection at one encryption level (RFC 9001 5): the AEAD's key and IV and the header
; protection key, made from a TLS secret under a version's labels (quic/quic_protect.asm).
HTTPASM_QUIC_V1                 equ 0x00000001      ; QUIC version 1 (RFC 9000 15)
HTTPASM_QUIC_V2                 equ 0x6b3343cf      ; QUIC version 2 (RFC 9369 3.1)
HTTPASM_QUIC_SAMPLE             equ 16              ; header protection's sample (RFC 9001 5.4.2)
HTTPASM_QUIC_MASK               equ 5               ; a mask's octets: the first octet's, four of the number

struc httpasm_quic_key
    .suite:             resd 1      ; HTTPASM_TLS_*: the AEAD and its hash
    .version:           resd 1      ; HTTPASM_QUIC_V1 or _V2: the labels that made it (a key update's too)
    .sealed:            resq 1      ; packets sealed under this key (AES-GCM: 2^23 at most, RFC 9001 6.6)
    .forged:            resq 1      ; packets that failed to open, carried across key updates
    .iv:                resb 12     ; the AEAD's IV (RFC 9001 5.1: "quic iv")
    .reserved:          resb 12     ; to 48: the AEAD key 16-aligned in an aligned key
    .aead:              resb httpasm_aes_gcm_key_size   ; AES-GCM's key, or ChaCha20-Poly1305's 32 octets
    .hp:                resb httpasm_aes_key_size       ; AES's key, or ChaCha20's 32 octets ("quic hp")
endstruc

; One packet of a burst for httpasm_quic_seals (M4 step 10): httpasm_quic_seal's arguments for it, a burst's packets
; under one key sealed in one call (struct id 96).
struc httpasm_quic_seal_item
    .packet:            resq 1      ; the packet: its header, unprotected, then its payload, then the tag's 16 octets
    .header_length:     resd 1      ; the header's octets, the packet number's last (their count: the first octet's)
    .payload_length:    resd 1      ; the payload's octets, sealed in place
    .pn:                resq 1      ; the full packet number (the nonce's)
endstruc

; QUIC's frames (M4 step 4; RFC 9000 12.4, 19; RFC 9221 4): the types, by their one-octet
; encodings (RFC9000-12.4-18#1: every type the library knows takes one octet). STREAM's low three
; bits and the pairs ACK / ACK_ECN, MAX_STREAMS, STREAMS_BLOCKED, CONNECTION_CLOSE and DATAGRAM
; carry flags in the type itself.
HTTPASM_QUIC_FRAME_PADDING      equ 0x00
HTTPASM_QUIC_FRAME_PING         equ 0x01
HTTPASM_QUIC_FRAME_ACK          equ 0x02
HTTPASM_QUIC_FRAME_ACK_ECN      equ 0x03    ; ACK with the three ECN counts
HTTPASM_QUIC_FRAME_RESET_STREAM equ 0x04
HTTPASM_QUIC_FRAME_STOP_SENDING equ 0x05
HTTPASM_QUIC_FRAME_CRYPTO       equ 0x06
HTTPASM_QUIC_FRAME_NEW_TOKEN    equ 0x07
HTTPASM_QUIC_FRAME_STREAM       equ 0x08    ; 0x08-0x0f: | OFF, | LEN, | FIN
HTTPASM_QUIC_STREAM_OFF         equ 0x04    ; STREAM: an Offset field (else offset 0)
HTTPASM_QUIC_STREAM_LEN         equ 0x02    ; STREAM: a Length field (else the packet's rest)
HTTPASM_QUIC_STREAM_FIN         equ 0x01    ; STREAM: the stream's last octet
HTTPASM_QUIC_FRAME_MAX_DATA     equ 0x10
HTTPASM_QUIC_FRAME_MAX_STREAM_DATA equ 0x11
HTTPASM_QUIC_FRAME_MAX_STREAMS_BIDI equ 0x12
HTTPASM_QUIC_FRAME_MAX_STREAMS_UNI equ 0x13
HTTPASM_QUIC_FRAME_DATA_BLOCKED equ 0x14
HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED equ 0x15
HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_BIDI equ 0x16
HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_UNI equ 0x17
HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID equ 0x18
HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID equ 0x19
HTTPASM_QUIC_FRAME_PATH_CHALLENGE equ 0x1a
HTTPASM_QUIC_FRAME_PATH_RESPONSE equ 0x1b
HTTPASM_QUIC_FRAME_CONNECTION_CLOSE equ 0x1c ; a transport error (any packet type)
HTTPASM_QUIC_FRAME_APPLICATION_CLOSE equ 0x1d ; an application's error (0-RTT and 1-RTT only)
HTTPASM_QUIC_FRAME_HANDSHAKE_DONE equ 0x1e
HTTPASM_QUIC_FRAME_DATAGRAM     equ 0x30    ; RFC 9221: the packet's rest; 0x31 with a Length
HTTPASM_QUIC_FRAME_DATAGRAM_LEN equ 0x31
HTTPASM_QUIC_STREAMS_MAX        equ 0x1000000000000000  ; 2^60: MAX_STREAMS' and STREAMS_BLOCKED's
                                            ; bound (RFC9000-19.11-5.2.1, 19.14-6.2.1)
HTTPASM_QUIC_VARINT_MAX         equ 0x3fffffffffffffff  ; 2^62 - 1: an offset plus a length at most
                                            ; (RFC9000-19.6-7, 19.8-9)
HTTPASM_QUIC_CID_MAX            equ 20      ; a connection ID's octets at most in version 1 and 2

; QUIC's transport error codes (RFC 9000 20.1; RFC 9368 10.2), the ones the TLS QUIC mode reports
; among them (HTTPASM_QUIC_PROTOCOL_VIOLATION, _TRANSPORT_PARAMETER_ERROR, _CRYPTO_ERROR, below).
; The frame and transport-parameter readers answer -code.
HTTPASM_QUIC_NO_ERROR           equ 0x00
HTTPASM_QUIC_INTERNAL_ERROR     equ 0x01
HTTPASM_QUIC_CONNECTION_REFUSED equ 0x02
HTTPASM_QUIC_FLOW_CONTROL_ERROR equ 0x03
HTTPASM_QUIC_STREAM_LIMIT_ERROR equ 0x04
HTTPASM_QUIC_STREAM_STATE_ERROR equ 0x05
HTTPASM_QUIC_FINAL_SIZE_ERROR   equ 0x06
HTTPASM_QUIC_FRAME_ENCODING_ERROR equ 0x07
HTTPASM_QUIC_CONNECTION_ID_LIMIT_ERROR equ 0x09
HTTPASM_QUIC_INVALID_TOKEN      equ 0x0b
HTTPASM_QUIC_APPLICATION_ERROR  equ 0x0c
HTTPASM_QUIC_CRYPTO_BUFFER_EXCEEDED equ 0x0d
HTTPASM_QUIC_KEY_UPDATE_ERROR   equ 0x0e
HTTPASM_QUIC_AEAD_LIMIT_REACHED equ 0x0f
HTTPASM_QUIC_NO_VIABLE_PATH     equ 0x10
HTTPASM_QUIC_VERSION_NEGOTIATION_ERROR equ 0x11 ; RFC 9368 10.2

; One frame as httpasm_quic_frame_read found it (80 octets). The integer fields are v1..v4 in the
; frame's own order; the octets field (data, a token, a reason, a connection ID, a path's data,
; ACK's raw ranges) is data/length, pointing into the packet read:
;   PADDING              v1 the run's octets (every 0x00 from the first: one view for the run)
;   PING, HANDSHAKE_DONE (none)
;   ACK, ACK_ECN         v1 Largest Acknowledged, v2 ACK Delay (as sent), v3 ACK Range Count,
;                        v4 First ACK Range; data/length the Gap / ACK Range Length pairs;
;                        ecn[0..2] ECT0, ECT1, ECN-CE (ACK_ECN)
;   RESET_STREAM         v1 stream, v2 application error, v3 final size
;   STOP_SENDING         v1 stream, v2 application error
;   CRYPTO               v1 offset; data/length
;   NEW_TOKEN            data/length the token
;   STREAM               v1 stream, v2 offset (0 without OFF); data/length; the type's FIN bit
;   MAX_DATA, DATA_BLOCKED, MAX_STREAMS_*, STREAMS_BLOCKED_*, RETIRE_CONNECTION_ID   v1
;   MAX_STREAM_DATA, STREAM_DATA_BLOCKED   v1 stream, v2 the limit
;   NEW_CONNECTION_ID    v1 sequence, v2 retire prior to; data/length the connection ID, its
;                        stateless reset token the 16 octets right after it (data + length)
;   PATH_CHALLENGE, PATH_RESPONSE   data/length its 8 octets
;   CONNECTION_CLOSE     v1 error code, v2 frame type; data/length the reason
;   APPLICATION_CLOSE    v1 error code; data/length the reason
;   DATAGRAM(_LEN)       data/length
struc httpasm_quic_frame
    .type:              resq 1      ; the type as read (STREAM with its three bits, ACK or ACK_ECN...)
    .v1:                resq 1
    .v2:                resq 1
    .v3:                resq 1
    .v4:                resq 1
    .data:              resq 1      ; the octets field, in the packet read (NULL when it has none)
    .length:            resq 1
    .ecn:               resq 3      ; ACK_ECN's counts: ECT(0), ECT(1), ECN-CE
endstruc

; QUIC's transport parameters (M4 step 4; RFC 9000 7.4, 18; RFC 9368 3's version_information;
; RFC 9221 3's max_datagram_frame_size; RFC 9287 3's grease_quic_bit): their identifiers, and the
; bits of httpasm_quic_params.present - bit n for identifier n up to 0x20, bit 33 for
; grease_quic_bit (0x2ab2).
HTTPASM_QUIC_TP_ORIGINAL_DCID   equ 0x00    ; original_destination_connection_id (server only)
HTTPASM_QUIC_TP_MAX_IDLE_TIMEOUT equ 0x01
HTTPASM_QUIC_TP_RESET_TOKEN     equ 0x02    ; stateless_reset_token (server only)
HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD equ 0x03    ; max_udp_payload_size
HTTPASM_QUIC_TP_MAX_DATA        equ 0x04    ; initial_max_data
HTTPASM_QUIC_TP_BIDI_LOCAL      equ 0x05    ; initial_max_stream_data_bidi_local
HTTPASM_QUIC_TP_BIDI_REMOTE     equ 0x06    ; initial_max_stream_data_bidi_remote
HTTPASM_QUIC_TP_UNI             equ 0x07    ; initial_max_stream_data_uni
HTTPASM_QUIC_TP_STREAMS_BIDI    equ 0x08    ; initial_max_streams_bidi
HTTPASM_QUIC_TP_STREAMS_UNI     equ 0x09    ; initial_max_streams_uni
HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT equ 0x0a
HTTPASM_QUIC_TP_MAX_ACK_DELAY   equ 0x0b
HTTPASM_QUIC_TP_DISABLE_MIGRATION equ 0x0c  ; disable_active_migration (empty)
HTTPASM_QUIC_TP_PREFERRED_ADDRESS equ 0x0d  ; (server only)
HTTPASM_QUIC_TP_CID_LIMIT       equ 0x0e    ; active_connection_id_limit
HTTPASM_QUIC_TP_INITIAL_SCID    equ 0x0f    ; initial_source_connection_id
HTTPASM_QUIC_TP_RETRY_SCID      equ 0x10    ; retry_source_connection_id (server only)
HTTPASM_QUIC_TP_VERSION_INFORMATION equ 0x11 ; RFC 9368 3
HTTPASM_QUIC_TP_MAX_DATAGRAM    equ 0x20    ; max_datagram_frame_size (RFC 9221 3)
HTTPASM_QUIC_TP_GREASE_QUIC_BIT equ 0x2ab2  ; RFC 9287 3 (empty); its present bit is 33
HTTPASM_QUIC_TP_GREASE_BIT      equ 33
HTTPASM_QUIC_TP_SERVER_ONLY     equ (1 << 0x00) | (1 << 0x02) | (1 << 0x0d) | (1 << 0x10)
HTTPASM_QUIC_TP_DEFAULT_MAX_UDP equ 65527   ; max_udp_payload_size when absent (18.2)
HTTPASM_QUIC_TP_MIN_UDP         equ 1200    ; below it, invalid (18.2)
HTTPASM_QUIC_TP_DEFAULT_ACK_EXPONENT equ 3
HTTPASM_QUIC_TP_MAX_ACK_EXPONENT equ 20     ; above it, invalid
HTTPASM_QUIC_TP_DEFAULT_ACK_DELAY equ 25    ; milliseconds
HTTPASM_QUIC_TP_ACK_DELAY_LIMIT equ 16384   ; 2^14: max_ack_delay at or above it, invalid
HTTPASM_QUIC_TP_DEFAULT_CID_LIMIT equ 2     ; active_connection_id_limit when absent; below it, invalid

; The transport parameters as values (272 octets): what httpasm_quic_params_read found (absent
; integers at their defaults, .present saying which came) and what httpasm_quic_params_write
; sends (each parameter whose .present bit is set). version_information's Available Versions
; stay as 4-octet network-order words, both ways: read, .available_versions points into the
; input; written, at the caller's array.
struc httpasm_quic_params
    .max_idle_timeout:  resq 1      ; 0x01, milliseconds (0: none)
    .max_udp_payload_size: resq 1   ; 0x03 (default 65527; at least 1200)
    .initial_max_data:  resq 1      ; 0x04
    .initial_max_stream_data_bidi_local: resq 1     ; 0x05
    .initial_max_stream_data_bidi_remote: resq 1    ; 0x06
    .initial_max_stream_data_uni: resq 1            ; 0x07
    .initial_max_streams_bidi: resq 1               ; 0x08 (at most 2^60)
    .initial_max_streams_uni: resq 1                ; 0x09 (at most 2^60)
    .ack_delay_exponent: resq 1     ; 0x0a (default 3; at most 20)
    .max_ack_delay:     resq 1      ; 0x0b, milliseconds (default 25; under 2^14)
    .active_connection_id_limit: resq 1             ; 0x0e (default 2; at least 2)
    .max_datagram_frame_size: resq 1                ; 0x20 (0: no DATAGRAM frames)
    .present:           resq 1      ; bit n: parameter n came / goes (bit 33: grease_quic_bit)
    .reserved_id:       resq 1      ; write only: a reserved parameter (31 * N + 27) sent empty
                                    ; after the others (RFC 9000 18.1), 0 for none
    .available_versions: resq 1     ; version_information's Available Versions (4 octets each,
                                    ; network order)
    .available_count:   resd 1      ; how many
    .chosen_version:    resd 1      ; version_information's Chosen Version
    .original_dcid_length: resb 1   ; 0x00's octets (0-20)
    .initial_scid_length: resb 1    ; 0x0f's
    .retry_scid_length: resb 1      ; 0x10's
    .preferred_cid_length: resb 1   ; 0x0d's connection ID's (1-20)
    .preferred_ipv4_port: resw 1    ; 0x0d's, host order
    .preferred_ipv6_port: resw 1
    .original_dcid:     resb 20
    .initial_scid:      resb 20
    .retry_scid:        resb 20
    .stateless_reset_token: resb 16 ; 0x02
    .preferred_ipv4:    resb 4      ; 0x0d's addresses, network order
    .preferred_ipv6:    resb 16
    .preferred_cid:     resb 20
    .preferred_token:   resb 16     ; the preferred connection ID's stateless reset token
    .padding:           resb 4      ; to a multiple of 8
endstruc

; QUIC's packets (M4 step 4; RFC 9000 17; RFC 9369 3.2; RFC 8999 5): the kinds httpasm_quic_header
; tells apart. The four that carry frames are numbered as their encryption levels
; (HTTPASM_QUIC_INITIAL .. _APPLICATION), so a packet's kind picks its keys and its frames' rules.
HTTPASM_QUIC_PACKET_INITIAL     equ 0
HTTPASM_QUIC_PACKET_0RTT        equ 1
HTTPASM_QUIC_PACKET_HANDSHAKE   equ 2
HTTPASM_QUIC_PACKET_1RTT        equ 3       ; a short header
HTTPASM_QUIC_PACKET_RETRY       equ 4
HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION equ 5
HTTPASM_QUIC_PACKET_UNKNOWN     equ 6       ; a long header of a version the library does not speak:
                                            ; RFC 8999's invariant fields alone
HTTPASM_QUIC_MIN_INITIAL        equ 1200    ; a datagram carrying an Initial, octets at least (14.1)
HTTPASM_QUIC_RESET_MIN          equ 21      ; a stateless reset, octets at least (10.3)
HTTPASM_QUIC_TAG                equ 16      ; the AEAD's tag, and a Retry's integrity tag

; A packet's header as httpasm_quic_header read it (56 octets), unprotected fields only: the
; first octet's low bits and the packet number stay under header protection.
struc httpasm_quic_header_view
    .version:           resd 1      ; a long header's Version (0 in a Version Negotiation); 0 short
    .type:              resb 1      ; HTTPASM_QUIC_PACKET_*
    .first:             resb 1      ; the first octet as received (its fixed bit included)
    .dcid_length:       resb 1
    .scid_length:       resb 1      ; 0 for a short header
    .dcid:              resq 1      ; into the datagram
    .scid:              resq 1
    .token:             resq 1      ; an Initial's token, or a Retry's (NULL for the others)
    .token_length:      resq 1
    .length:            resq 1      ; this packet's octets in the datagram (the rest of it for a
                                    ; short header, a Retry, a Version Negotiation or an unknown
                                    ; version): the next coalesced packet starts there
    .pn_offset:         resq 1      ; the packet number's offset (Initial, 0-RTT, Handshake, 1-RTT)
endstruc

; The QUIC connection (M4 step 4a-2; quic/quic_conn.asm, quic_send.asm, quic_ack.asm,
; quic_crypto.asm): sans-I/O as the TLS engine is - datagrams in (httpasm_quic_receive, opened in
; place), packets out (httpasm_quic_send), one deadline; memory, randomness and time the caller's.
HTTPASM_QUIC_CF_SERVER          equ 0x0001  ; config.flags: the server's role (else the client's)
HTTPASM_QUIC_CF_GREASE_BIT      equ 0x0002  ; advertise grease_quic_bit (RFC 9287) and, once the
                                            ; peer advertised it too, send the QUIC bit greased
HTTPASM_QUIC_CF_PREFERRED       equ 0x0004  ; (4c) a client's: once the handshake is confirmed,
                                            ; validate the server's preferred_address of the active
                                            ; path's family and move there when it answers (RFC 9000
                                            ; 9.6); without it the client stays where it connected
HTTPASM_QUIC_CF_RESUME          equ 0x0008  ; (5d) a server's Careful Resume (RFC 9959): its NEW_TOKEN
                                            ; tokens carry what it observed of the client's path, and a
                                            ; connection whose token carries it starts near that rate;
                                            ; needs .token_key and .resume_claims
HTTPASM_QUIC_CF_RETRY           equ 0x0010  ; a server's: a connection only for an address that a token has
                                            ; proven (httpasm_quic_accept answers -3 to every other client's
                                            ; first datagram, for a Retry); needs .token_key
HTTPASM_QUIC_CF_KNOWN           equ 0x001F
HTTPASM_QUIC_CC_DEFAULT         equ 0       ; (5b) config.cc: the default controller - (5e) CUBIC, the
                                            ; best across the simulator's grid
HTTPASM_QUIC_CC_NEWRENO         equ 1       ; (5b) RFC 9002 7's NewReno
HTTPASM_QUIC_CC_CUBIC           equ 2       ; (5c) RFC 9438's CUBIC
HTTPASM_QUIC_CC_LAST            equ 2       ; the largest config.cc that names a controller
HTTPASM_QUIC_SLOW_START_DEFAULT equ 0       ; (5c) config.slow_start: the controller's own - HyStart++
                                            ; for CUBIC (RFC 9438 4.10), RFC 9002 7.3.1's for NewReno:
                                            ; (5e) the grid measured each controller best with its own
HTTPASM_QUIC_SLOW_START_STANDARD equ 1      ; (5c) every octet acknowledged grows the window (RFC 9002
                                            ; 7.3.1)
HTTPASM_QUIC_SLOW_START_HYSTART equ 2       ; (5c) HyStart++ (RFC 9406), for the initial slow start
HTTPASM_QUIC_SLOW_START_LAST    equ 2       ; the largest config.slow_start that names one
HTTPASM_QUIC_ECN_NOT_ECT        equ 0       ; (5b) the IP header's ECN field (RFC 3168 5), as
HTTPASM_QUIC_ECN_ECT1           equ 1       ; httpasm_quic_receive's and _accept's ecn take it from
HTTPASM_QUIC_ECN_ECT0           equ 2       ; the datagram and burst.ecn asks for it: Not-ECT,
HTTPASM_QUIC_ECN_CE             equ 3       ; ECT(1), ECT(0), CE
HTTPASM_QUIC_VERSIONS_MAX       equ 4       ; config.versions' entries
HTTPASM_QUIC_DEFAULT_CID        equ 8       ; our connection IDs' octets when config.cid_length is 0
HTTPASM_QUIC_CRYPTO_ROOM_MIN    equ 4096    ; out-of-order CRYPTO octets kept per level at least (7.5)
HTTPASM_QUIC_TOKEN_MAX          equ 1024    ; a token a client keeps and sends, octets at most
HTTPASM_QUIC_MIN_DATAGRAM       equ 1200    ; the smallest maximum datagram size (14)
HTTPASM_QUIC_SLOTS_MAX          equ 65536   ; (4b) stream slots a connection holds at most, the
                                            ; peer's (params' initial_max_streams_*) and ours together
HTTPASM_QUIC_POOL_BLOCK         equ 256     ; (4b) the reassembly pool's block (config.reassembly's unit)
HTTPASM_QUIC_DATAGRAMS          equ -1      ; (4b) httpasm_quic_stream_priority's "stream" for the
                                            ; DATAGRAM frames
HTTPASM_QUIC_DEFAULT_STREAMS    equ 16      ; config.streams when 0
HTTPASM_QUIC_DEFAULT_SEGMENTS   equ 8       ; config.segments when 0
HTTPASM_QUIC_DEFAULT_POOL       equ 32768   ; config.reassembly when 0
HTTPASM_QUIC_DEFAULT_FLIGHT     equ 256     ; (5e) config.flight when 0
HTTPASM_QUIC_FLIGHT_MIN         equ 16      ; (5e) config.flight at least: the initial window's ten
                                            ; datagrams and the probes beside them
HTTPASM_QUIC_FLIGHT_MAX         equ 65536   ; (5e) config.flight at most (the frame ring's 2^17 records)
HTTPASM_QUIC_CONTEXT_MAX        equ 256     ; (M4 step 7c) config.context's octets at most
HTTPASM_QUIC_DEFAULT_DATAGRAMS  equ 4096    ; config.datagram_room when 0 and DATAGRAM is advertised
HTTPASM_QUIC_IDS_MAX            equ 8       ; (4c) connection IDs each side holds of the other's at
                                            ; most: the active_connection_id_limit we advertise
                                            ; (config_init refuses more) and the IDs we issue
HTTPASM_QUIC_DEFAULT_IDS        equ 4       ; (4c) config.ids when 0
HTTPASM_QUIC_PATHS              equ 4       ; (4c) paths a connection keeps at once: the active one,
                                            ; and up to three it validates or answers probes on
HTTPASM_QUIC_DEFAULT_MTU        equ 1500    ; (4c) config.mtu when 0: Ethernet's
HTTPASM_QUIC_MTU_MIN            equ 1228    ; (4c) config.mtu at least: the link MTU that carries
                                            ; a 1,200-octet datagram in IPv4 (RFC 9000 14: QUIC
                                            ; needs no less) - so DPLPMTUD searches nothing on such
                                            ; a link; an IPv6 path's floor stays 1,200 (IPv6's
                                            ; links carry 1,280)
HTTPASM_QUIC_STEER_LENGTH       equ 11      ; (6a) httpasm_quic_steer_program's instructions: Linux
                                            ; struct sock_filter records of 8 octets each, for
                                            ; SO_ATTACH_REUSEPORT_CBPF (quic/quic_steer.asm checks
                                            ; its table against this at build time)

; The library's one socket address (httpasm.h's httpasm_address, 2026-12-18; httpasm_quic_address
; before): its family (2 AF_INET, 10 AF_INET6), port (host order), IPv6 scope, and octets (network
; order; IPv4's in the first four, the other twelve written as zero and never read). 24 octets.
struc httpasm_address
    .family:            resw 1
    .port:              resw 1
    .scope_id:          resd 1
    .address:           resb 16
endstruc

; A path: the local and the remote address a datagram used (48 octets).
struc httpasm_quic_path
    .local:             resb httpasm_address_size
    .remote:            resb httpasm_address_size
endstruc

; (M4 step 11) An Ethernet frame carrying a UDP datagram over IPv4 or IPv6, as httpasm_xdp_frame_parse
; reads it (AF_XDP's datapath, src/HttpAsm/xdp.asm): its path - local = the frame's destination
; address and port, remote = its source; ports in host order, as every path's - both MACs, the IP
; header's ECN bits, and where the UDP payload lies in the frame. 72 octets.
struc httpasm_xdp_frame_view
    .path:              resb httpasm_quic_path_size
    .local_mac:         resb 6      ; the frame's destination MAC (ours)
    .remote_mac:        resb 6      ; its source MAC: the peer's, or the last router's
    .ecn:               resb 1      ; 0-3: the IPv4 TOS's or IPv6 traffic class's low two bits
    .reserved:          resb 3
    .payload:           resd 1      ; the UDP payload's offset in the frame
    .payload_length:    resd 1      ; its octets (the UDP length less 8)
endstruc
HTTPASM_XDP_IPV4_HEADERS        equ 42      ; Ethernet 14, IPv4 20 (no options), UDP 8: what
                                            ; httpasm_xdp_frame_build writes before an IPv4 payload
HTTPASM_XDP_IPV6_HEADERS        equ 62      ; Ethernet 14, IPv6 40, UDP 8
HTTPASM_XDP_PROGRAM_LENGTH      equ 43      ; (11b) httpasm_xdp_program's eBPF instructions, 8 octets each
                                            ; (net/xdp_program.asm checks its table against this at build time)

; A connection's configuration, shared by every connection made from it (kept by pointer while
; they live). httpasm_quic_config_init checks it and fills .memory.
struc httpasm_quic_config
    .flags:             resd 1      ; in: HTTPASM_QUIC_CF_*
    .cid_length:        resd 1      ; in: our connection IDs' octets, 1-20 (0: 8)
    .tls_server:        resq 1      ; in (server): an initialized httpasm_tls13_server_config with
                                    ; HTTPASM_TLS_QUIC
    .tls_client:        resq 1      ; in (client): an httpasm_tls13_client_config with it
    .params:            resb httpasm_quic_params_size   ; in: our transport parameters; the
                                    ; connection adds its own IDs, version_information and, for
                                    ; a server, its stateless reset token and the Retry's IDs
    .versions:          resd HTTPASM_QUIC_VERSIONS_MAX  ; in: versions in our preference (0 ends
                                    ; the list; all 0: v1 alone) - a server's accepted ones, a
                                    ; client's available ones
    .version:           resd 1      ; in (client): its first flight's version (0: v1, the oldest:
                                    ; RFC 9368 2.5); must be among .versions
    .ids:               resd 1      ; in (4c): our connection IDs the peer may use at once, the
                                    ; handshake's included (0: 4; capped by the peer's
                                    ; active_connection_id_limit and HTTPASM_QUIC_IDS_MAX)
    .random:            resq 1      ; in: httpasm_tls_random_fn: IDs, tokens' nonces, the greased
                                    ; QUIC bit's seed
    .random_context:    resq 1
    .reset_key:         resq 1      ; in (server): 32 octets, its stateless reset tokens' static key
    .token_key:         resq 1      ; in (server): an httpasm_aes_gcm_key for address tokens (Retry
                                    ; and NEW_TOKEN), or 0 (no NEW_TOKEN sent, Retry tokens refused)
    .token_lifetime:    resq 1      ; in (server): microseconds a NEW_TOKEN token stays good (0: one day)
    .retry_lifetime:    resq 1      ; in (server): microseconds a Retry token stays good (0: 10 s)
    .crypto_room:       resd 1      ; in: out-of-order CRYPTO octets kept per level (0: 4,096)
    .streams:           resd 1      ; in (4b): our own streams open at once (0: 16)
    .segments:          resd 1      ; in (4b): writes a stream keeps until acknowledged (0: 8)
    .reassembly:        resd 1      ; in (4b): held stream data's octets in the connection's own memory, in
                                    ; pool blocks (0: 32,768); past them .room's
    .datagram_room:     resd 1      ; in (4b): DATAGRAM payloads queued to send, octets (0: 4,096
                                    ; when .params advertises max_datagram_frame_size, else none)
    .mtu:               resd 1      ; in (4c): the local link's MTU, IP octets (0: 1,500): a path's
                                    ; largest datagram is it less the IP and UDP headers (1,472
                                    ; IPv4, 1,452 IPv6), and no more than the peer's
                                    ; max_udp_payload_size - DPLPMTUD searches up to there
    .memory:            resq 1      ; out: the octets a connection's memory needs
    .steer:             resd 1      ; in (4c): the worker steering's secret odd multiplier M (0:
                                    ; none - our IDs are all random)
    .steer_shift:       resw 1      ; in (4c): S, 1-31: the worker an ID names is (f x M) mod 2^32
                                    ; >> S, f its first four octets as a big-endian integer
    .worker:            resw 1      ; in (4c): this configuration's worker, below 2^(32 - S)
    .steer_inverse:     resd 1      ; out (4c): M's inverse mod 2^32 (config_init): an ID's first
                                    ; four octets are M' x ((worker << S) | random)
    .cc:                resd 1      ; in (5b): the congestion controller, HTTPASM_QUIC_CC_* (0: the
                                    ; default - config_init writes the one it stands for)
    .slow_start:        resd 1      ; in (5c): the slow start, HTTPASM_QUIC_SLOW_START_* (0: the
                                    ; controller's own - config_init writes the one it stands for)
    .flight:            resd 1      ; in (5e): the Application space's packets in flight at once - its
                                    ; sent records (0: 256; 16 to 65,536): the window's ceiling in
                                    ; packets (the frame records the next power of two at or above
                                    ; twice it)
    .resume_claims:     resq 1      ; in (5d, a server's with HTTPASM_QUIC_CF_RESUME): the claims
                                    ; register, an httpasm_tls13_replay filter the caller made: one
                                    ; connection at a time per client and server address resumes
                                    ; (RFC 9959 3.2-6.2.1), each claim held two to four of its
                                    ; tolerances
    .resume_lifetime:   resq 1      ; in (5d): microseconds an observation stays usable (0: five
                                    ; minutes - config_init writes it)
    .resume_max_jump:   resq 1      ; in (5d): the resumed window's octets at most (0: no bound but
                                    ; half the observation and the window's ceiling)
    .context:           resq 1      ; in (M4 step 7c, a server's): the application's part of the
                                    ; early-data context - what its 0-RTT relies on beside the
                                    ; transport, HTTP/3's settings (RFC 9114 7.2.4.2) - each accept
                                    ; appending it to the parameters and versions; kept by pointer
    .context_length:    resd 1      ; in (7c): its octets (0: none; HTTPASM_QUIC_CONTEXT_MAX at most,
                                    ; and with the parameters' encoding within the context's room)
    .reserved0:         resd 1      ; zero (unread: the struct's 8-octet alignment)
    .token_claims:      resq 1      ; in (M4 step 12a, a server's, optional): an httpasm_tls13_replay
                                    ; filter where each NEW_TOKEN token that validates is claimed, so
                                    ; it validates once (RFC 9000 8.1.4-5#3; 0: no register)
    .room:              resq 1      ; in (M5's client, C4g; optional): httpasm_quic_room_fn: memory for what comes
                                    ; out of order past .reassembly, up to the receive window and a quarter more
                                    ; (0: none - what finds no block is dropped, unacknowledged)
    .room_context:      resq 1      ; in (C4g): its first argument
    .window_most:       resq 1      ; in (M5's client, C4h; optional): what a stream's receive window grows to while it is what the
                                    ; peer waits for, octets (0: it stays as .params gave it)
endstruc

; An event httpasm_quic_receive (and _expire) reports (40 octets).
HTTPASM_QUIC_EVENT_CONNECTED    equ 1       ; the handshake completed: data/length the protocol
                                            ; (ALPN), a the version, flags HTTPASM_QUIC_EF_*
HTTPASM_QUIC_EVENT_CLOSED       equ 2       ; the connection ended: a the error code, b the frame
                                            ; type, data/length the peer's reason (inside the
                                            ; datagram: valid while it is), flags _EF_*
HTTPASM_QUIC_EVENT_NEW_TOKEN    equ 3       ; a client's: a server's NEW_TOKEN (data/length), for
                                            ; its next connection to the same server
HTTPASM_QUIC_EVENT_SESSION      equ 4       ; a client's: tickets came (a of them): each
                                            ; httpasm_quic_session_save's
HTTPASM_QUIC_EVENT_STREAM       equ 5       ; (4b) stream a's data at offset b, data/length; flags
                                            ; _EF_FIN, _EF_OPENED, _EF_EARLY
HTTPASM_QUIC_EVENT_STREAM_RESET equ 6       ; (4b) the peer reset stream a: b its error, length the
                                            ; final size
HTTPASM_QUIC_EVENT_STOP_SENDING equ 7       ; (4b) the peer stopped stream a (b its error): our side
                                            ; reset with that code, its buffers released
HTTPASM_QUIC_EVENT_ACKED        equ 8       ; (4b) stream a's first b octets acknowledged; _EF_FIN
                                            ; with the FIN
HTTPASM_QUIC_EVENT_STREAMS      equ 9       ; (4b) a bidirectional, b unidirectional streams may open
HTTPASM_QUIC_EVENT_DATAGRAM     equ 10      ; (4b) a DATAGRAM frame's payload, data/length; _EF_EARLY
HTTPASM_QUIC_EVENT_NEW_ID       equ 11      ; (4c) an ID of ours the peer may address from now on:
                                            ; data/length the ID, a its sequence number
HTTPASM_QUIC_EVENT_RETIRED_ID   equ 12      ; (4c) the peer retired an ID of ours: data/length, a
HTTPASM_QUIC_EVENT_PATH_VALIDATED equ 13    ; (4c) a path answered our PATH_CHALLENGE (data/length the
                                            ; httpasm_quic_path), or - _EF_FAILED - did not
HTTPASM_QUIC_EVENT_MIGRATED     equ 14      ; (4c) the active path changed: data/length the new one;
                                            ; flags _EF_PEER, _EF_REVERTED, _EF_PREFERRED
HTTPASM_QUIC_EVENTS_RESERVE     equ 4       ; slots at the array's end kept for the four once-a-call
                                            ; kinds (CONNECTED, CLOSED, NEW_TOKEN, SESSION)
HTTPASM_QUIC_EVENTS_MIN         equ 8       ; the smallest array that delivers stream data: the
                                            ; reserve and four more
HTTPASM_QUIC_EF_RESUMED         equ 0x0001  ; CONNECTED: the session resumed
HTTPASM_QUIC_EF_EARLY           equ 0x0002  ; CONNECTED: 0-RTT accepted; STREAM, DATAGRAM: in 0-RTT
HTTPASM_QUIC_EF_REJECTED        equ 0x0004  ; CONNECTED: our 0-RTT refused, every stream reset
HTTPASM_QUIC_EF_FIN             equ 0x0010  ; STREAM: the chunk ends the stream; ACKED: the FIN too
HTTPASM_QUIC_EF_OPENED          equ 0x0020  ; STREAM, STREAM_RESET, STOP_SENDING: the first event
                                            ; of a stream the peer opened
HTTPASM_QUIC_EF_APPLICATION     equ 0x0001  ; CLOSED: an application's error (else a transport's)
HTTPASM_QUIC_EF_PEER            equ 0x0002  ; CLOSED: the peer closed it (its CONNECTION_CLOSE)
HTTPASM_QUIC_EF_RESET           equ 0x0004  ; CLOSED: a stateless reset ended it
HTTPASM_QUIC_EF_REFUSED         equ 0x0008  ; CLOSED: (client) no version in common, or a Retry or
                                            ; Version Negotiation it may not accept
HTTPASM_QUIC_EF_FAILED          equ 0x0040  ; (4c) PATH_VALIDATED: the validation failed (no answer
                                            ; within its time): nothing goes to that path now
HTTPASM_QUIC_EF_REVERTED        equ 0x0080  ; (4c) MIGRATED: back to the last validated path, the new
                                            ; one having failed to validate (RFC 9000 9.3.2)
HTTPASM_QUIC_EF_PREFERRED       equ 0x0100  ; (4c) MIGRATED: a client moved to the server's
                                            ; preferred address (RFC 9000 9.6)
HTTPASM_QUIC_EF_IDLE            equ 0x0200  ; (4d) CLOSED: the idle timeout ended it, silently -
                                            ; nothing sent, error 0 (RFC 9000 10.1)
                                            ; (MIGRATED's _EF_PEER, 0x0002: the peer's address changed
                                            ; - its migration, or a NAT rebinding)

struc httpasm_quic_event
    .kind:              resd 1
    .flags:             resd 1
    .a:                 resq 1
    .b:                 resq 1
    .data:              resq 1
    .length:            resq 1
endstruc

; What httpasm_quic_send wrote (48 octets): .count datagrams of .size octets each - the last one
; possibly shorter - .length in all, for one sendmsg with UDP_SEGMENT = .size.
struc httpasm_quic_burst
    .size:              resq 1
    .count:             resq 1
    .length:            resq 1
    .ecn:               resd 1      ; (5b) the ECN codepoint to set on its datagrams (HTTPASM_QUIC_ECN_*):
                                    ; ECT(0) while the active path's ECN is tested or found capable,
                                    ; else Not-ECT (RFC 9000 13.4.2) - never on another path's burst
                                    ; or a DPLPMTUD probe's
    .flow_label:        resd 1      ; (4c) an IPv6 path's flow label (RFC 9000 9.7; 20 bits, never
                                    ; 0), keyed per connection over its peer's ID; 0 on IPv4
    .path:              resq 1      ; the path to send on (one of the connection's)
    .release:           resq 1      ; the earliest time (us) to send it: the call's now - (5b) the
                                    ; pacer holds back what may not go yet instead (httpasm_quic_deadline
                                    ; names when it may), so every burst is due as it is written
endstruc

; A connection's octets (httpasm_quic_connection, opaque to callers): quic/quic_conn.asm stops
; the build unless its layout (include/quic/conn.inc's ha_quic_conn) is exactly this size, and
; httpasm_struct_size(92) reports it, so httpasm.h's HTTPASM_QUIC_CONNECTION_SIZE is checked too.
HTTPASM_QUIC_CONNECTION_SIZE    equ 9024        ; (C4g: 8,976 until the reassembly pool that grows)

; httpasm_quic_state's answers (httpasm.h's HTTPASM_QUIC_STATE_*; the core's conn.inc names them QC_*): the
; driver (M4 step 6b) frees a connection once it is CLOSED.
HTTPASM_QUIC_STATE_HANDSHAKE    equ 0
HTTPASM_QUIC_STATE_CONNECTED    equ 1
HTTPASM_QUIC_STATE_CLOSING      equ 2       ; we closed: our CONNECTION_CLOSE answers what comes
HTTPASM_QUIC_STATE_DRAINING     equ 3       ; the peer closed: nothing is sent
HTTPASM_QUIC_STATE_CLOSED       equ 4

; The handshake messages (RFC 9846 4): their types, the messages an extension may appear in (the
; columns of 4.3's table, as bits), and the extensions the library knows, by index into
; httpasm_tls_extensions (tls/extensions.asm's table maps each type to its index).
HTTPASM_TLS_CLIENT_HELLO        equ 1
HTTPASM_TLS_SERVER_HELLO        equ 2
HTTPASM_TLS_NEW_SESSION_TICKET  equ 4
HTTPASM_TLS_END_OF_EARLY_DATA   equ 5
HTTPASM_TLS_ENCRYPTED_EXTENSIONS equ 8
HTTPASM_TLS_CERTIFICATE         equ 11
HTTPASM_TLS_CERTIFICATE_REQUEST equ 13
HTTPASM_TLS_CERTIFICATE_VERIFY  equ 15
HTTPASM_TLS_FINISHED            equ 20
HTTPASM_TLS_KEY_UPDATE          equ 24
HTTPASM_TLS_COMPRESSED_CERTIFICATE equ 25   ; (4g, RFC 8879 4) a Certificate compressed
HTTPASM_TLS_MESSAGE_HASH        equ 254
HTTPASM_TLS_HELLO_REQUEST       equ 0       ; (M3 step 9) TLS 1.2's own (RFC 5246 7.4; RFC 6066 8's
HTTPASM_TLS_SERVER_KEY_EXCHANGE equ 12      ; CertificateStatus): never in a TLS 1.3 handshake
HTTPASM_TLS_SERVER_HELLO_DONE   equ 14
HTTPASM_TLS_CLIENT_KEY_EXCHANGE equ 16
HTTPASM_TLS_CERTIFICATE_STATUS  equ 22

HTTPASM_TLS_IN_CH       equ 1       ; ClientHello
HTTPASM_TLS_IN_SH       equ 2       ; ServerHello
HTTPASM_TLS_IN_EE       equ 4       ; EncryptedExtensions
HTTPASM_TLS_IN_CT       equ 8       ; Certificate (an entry's extensions)
HTTPASM_TLS_IN_CR       equ 16      ; CertificateRequest
HTTPASM_TLS_IN_NST      equ 32      ; NewSessionTicket
HTTPASM_TLS_IN_HRR      equ 64      ; HelloRetryRequest
HTTPASM_TLS_IN_SH12     equ 128     ; (M3 step 9) a TLS 1.2 ServerHello: the extensions TLS 1.2's
                                    ; documents let a server answer with (RFC 5246 7.4.1.4: each one
                                    ; the client sent - the engine's own check)

HTTPASM_TLS_EXT_SERVER_NAME             equ 0       ; type 0 (RFC 6066)
HTTPASM_TLS_EXT_MAX_FRAGMENT_LENGTH     equ 1       ; 1 (RFC 6066)
HTTPASM_TLS_EXT_STATUS_REQUEST          equ 2       ; 5
HTTPASM_TLS_EXT_SUPPORTED_GROUPS        equ 3       ; 10
HTTPASM_TLS_EXT_EC_POINT_FORMATS        equ 4       ; 11 (TLS 1.2's: a ClientHello only)
HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS    equ 5       ; 13
HTTPASM_TLS_EXT_USE_SRTP                equ 6       ; 14
HTTPASM_TLS_EXT_HEARTBEAT               equ 7       ; 15
HTTPASM_TLS_EXT_ALPN                    equ 8       ; 16 (RFC 7301)
HTTPASM_TLS_EXT_SCT                     equ 9       ; 18 (RFC 6962)
HTTPASM_TLS_EXT_CLIENT_CERTIFICATE_TYPE equ 10      ; 19
HTTPASM_TLS_EXT_SERVER_CERTIFICATE_TYPE equ 11      ; 20
HTTPASM_TLS_EXT_PADDING                 equ 12      ; 21 (RFC 7685)
HTTPASM_TLS_EXT_ENCRYPT_THEN_MAC        equ 13      ; 22 (TLS 1.2's)
HTTPASM_TLS_EXT_EXTENDED_MASTER_SECRET  equ 14      ; 23 (TLS 1.2's)
HTTPASM_TLS_EXT_COMPRESS_CERTIFICATE    equ 15      ; 27 (RFC 8879)
HTTPASM_TLS_EXT_RECORD_SIZE_LIMIT       equ 16      ; 28 (RFC 8449)
HTTPASM_TLS_EXT_DELEGATED_CREDENTIAL    equ 17      ; 34 (RFC 9345)
HTTPASM_TLS_EXT_SESSION_TICKET          equ 18      ; 35 (TLS 1.2's)
HTTPASM_TLS_EXT_SUPPORTED_EKT_CIPHERS   equ 19      ; 39
HTTPASM_TLS_EXT_PRE_SHARED_KEY          equ 20      ; 41
HTTPASM_TLS_EXT_EARLY_DATA              equ 21      ; 42
HTTPASM_TLS_EXT_SUPPORTED_VERSIONS      equ 22      ; 43
HTTPASM_TLS_EXT_COOKIE                  equ 23      ; 44
HTTPASM_TLS_EXT_PSK_KEY_EXCHANGE_MODES  equ 24      ; 45
HTTPASM_TLS_EXT_CERTIFICATE_AUTHORITIES equ 25      ; 47
HTTPASM_TLS_EXT_OID_FILTERS             equ 26      ; 48
HTTPASM_TLS_EXT_POST_HANDSHAKE_AUTH     equ 27      ; 49
HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS_CERT equ 28    ; 50
HTTPASM_TLS_EXT_KEY_SHARE               equ 29      ; 51
HTTPASM_TLS_EXT_TRANSPARENCY_INFO       equ 30      ; 52 (RFC 9162)
HTTPASM_TLS_EXT_EXTERNAL_ID_HASH        equ 31      ; 55
HTTPASM_TLS_EXT_EXTERNAL_SESSION_ID     equ 32      ; 56
HTTPASM_TLS_EXT_QUIC_TRANSPORT_PARAMETERS equ 33    ; 57 (RFC 9001)
HTTPASM_TLS_EXT_TICKET_REQUEST          equ 34      ; 58 (RFC 9149)
HTTPASM_TLS_EXT_ECH_OUTER_EXTENSIONS    equ 35      ; 0xFD00 (RFC 9849)
HTTPASM_TLS_EXT_ENCRYPTED_CLIENT_HELLO  equ 36      ; 0xFE0D (RFC 9849)
HTTPASM_TLS_EXT_RENEGOTIATION_INFO      equ 37      ; 0xFF01 (TLS 1.2's)
HTTPASM_TLS_EXTENSIONS                  equ 38      ; how many the library knows

; httpasm_tls_extensions: an extension block as httpasm_tls_extensions_read found it (400 octets,
; struct size id 29): each known extension's data, by index.
struc httpasm_tls_extensions
    .present:           resq 1      ; bit i: the extension of index i was in the block
    .count:             resd 1      ; the block's extensions, known or not
    .last:              resd 1      ; the type of its last one (pre_shared_key's rule)
    .data:              resq HTTPASM_TLS_EXTENSIONS     ; each present one's extension_data
    .length:            resw HTTPASM_TLS_EXTENSIONS     ; and its octets
    .reserved:          resw 2
endstruc

; httpasm_tls13_hello: a ClientHello or a ServerHello (a HelloRetryRequest among them) as its
; reader found it, pointers into the message's body (464 octets, struct size id 30).
struc httpasm_tls13_hello
    .random:            resq 1      ; 32 octets
    .session_id:        resq 1      ; legacy_session_id (a ServerHello's echo)
    .cipher_suites:     resq 1      ; a ClientHello's list (pairs of octets)
    .compression:       resq 1      ; a ClientHello's legacy_compression_methods
    .extensions_block:  resq 1      ; the block's first octet, after its length (NULL: no block)
    .extensions_length: resq 1      ; its octets
    .cipher_suites_length: resd 1   ; octets of the list
    .legacy_version:    resw 1
    .cipher_suite:      resw 1      ; a ServerHello's
    .session_id_length: resb 1
    .compression_length: resb 1
    .compression_method: resb 1     ; a ServerHello's
    .retry:             resb 1      ; 1: a ServerHello that is a HelloRetryRequest
    .reserved:          resb 4
    .extensions:        resb httpasm_tls_extensions_size
endstruc

; -----------------------------------------------------------------------------
; The TLS 1.3 engine (tls/engine.asm, tls/server.asm; M2 step 4c): the groups and signature
; schemes it negotiates, a server's configuration, a connection, and what a call reports.
; -----------------------------------------------------------------------------
; NamedGroup (RFC 9846 4.3.7, RFC 7919, RFC 10024)
HTTPASM_TLS_GROUP_SECP256R1     equ 0x0017
HTTPASM_TLS_GROUP_SECP384R1     equ 0x0018
HTTPASM_TLS_GROUP_SECP521R1     equ 0x0019
HTTPASM_TLS_GROUP_X25519        equ 0x001D
HTTPASM_TLS_GROUP_X448          equ 0x001E
HTTPASM_TLS_GROUP_FFDHE2048     equ 0x0100
HTTPASM_TLS_GROUP_FFDHE3072     equ 0x0101
HTTPASM_TLS_GROUP_FFDHE4096     equ 0x0102
HTTPASM_TLS_GROUP_FFDHE6144     equ 0x0103
HTTPASM_TLS_GROUP_FFDHE8192     equ 0x0104
HTTPASM_TLS_GROUP_SECP256R1MLKEM768 equ 0x11EB
HTTPASM_TLS_GROUP_X25519MLKEM768 equ 0x11EC
HTTPASM_TLS_GROUP_SECP384R1MLKEM1024 equ 0x11ED
HTTPASM_TLS_GROUPS_MAX          equ 16      ; a configuration's list at most

; SignatureScheme (RFC 9846 4.3.3, RFC 9963) and the bit each takes in a configuration's .schemes
HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256 equ 0x0403
HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384 equ 0x0503
HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512 equ 0x0603
HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256 equ 0x0804
HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384 equ 0x0805
HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA512 equ 0x0806
HTTPASM_TLS_SCHEME_ED25519      equ 0x0807
HTTPASM_TLS_SCHEME_ED448        equ 0x0808
HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256 equ 0x0809
HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384 equ 0x080A
HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512 equ 0x080B
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256_LEGACY equ 0x0420   ; RFC 9963: a client's CertificateVerify
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384_LEGACY equ 0x0520   ; only, and only from a server that
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512_LEGACY equ 0x0620   ; offers them (HTTPASM_TLS_LEGACY_PKCS1)
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256 equ 0x0401  ; (M3 step 9) TLS 1.2's own: RSASSA-PKCS1-v1_5
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384 equ 0x0501  ; signatures (RFC 5246 7.4.1.4.1), never in TLS 1.3
HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512 equ 0x0601  ; (RFC 9846 4.2.3: legacy algorithms)
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA256 equ 0
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA384 equ 1
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA512 equ 2
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256 equ 3
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA384 equ 4
HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA512 equ 5
HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256 equ 6
HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384 equ 7
HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512 equ 8
HTTPASM_TLS_SCHEME_BIT_ED25519  equ 9
HTTPASM_TLS_SCHEME_BIT_ED448    equ 10
HTTPASM_TLS_SCHEMES             equ 11      ; the schemes a server's key can make

; httpasm_tls13_server_config.flags
HTTPASM_TLS_CLIENT_AUTH_REQUEST equ 1       ; ask for a client certificate (4c4)
HTTPASM_TLS_CLIENT_AUTH_REQUIRE equ 2       ; and end the handshake without one (certificate_required)
HTTPASM_TLS_SERVER_GROUP_ORDER  equ 4       ; our first group the client supports, even at the cost
                                            ; of a HelloRetryRequest (default: the first one the
                                            ; client sent a share for, no round trip)
HTTPASM_TLS_LEGACY_PKCS1        equ 32      ; (4f2, RFC 9963) a CertificateRequest also lists
                                            ; rsa_pkcs1_sha256/384/512_legacy, and a client's
                                            ; CertificateVerify may use them: for clients whose RSA
                                            ; keys make PKCS#1 v1.5 alone (smart cards); off by
                                            ; default (9963 3's SHOULD)
HTTPASM_TLS_DELEGATED_CREDENTIALS equ 64    ; (4f3, RFC 9345 4.1.2) every CertificateRequest carries
                                            ; delegated_credential, and a client's credential is
                                            ; taken (validated against the clock: .time required)
HTTPASM_TLS_CLIENT_AUTH_POST    equ 512     ; (M2 step 6d) the peer-chain span kept, nothing asked
                                            ; in the handshake: httpasm_tls13_request_certificate
                                            ; asks after it (RFC 9846 4.7.2 alone); a bit no client
                                            ; flag has, as the others

; httpasm_tls13_client_config.flags (a bit of its own: a server's flags given to a client are
; refused, not read as something else)
HTTPASM_TLS_CLIENT_POST_AUTH    equ 8       ; offer post_handshake_auth (4.3.6): a server's later
                                            ; CertificateRequest is answered with our certificate
                                            ; (or declined without one)
HTTPASM_TLS_CLIENT_TICKET_REQUEST equ 16    ; send ticket_request (RFC 9149) with the configuration's
                                            ; .tickets_new and .tickets_resumed
HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS equ 128   ; (4f3, RFC 9345 4.1.1) the ClientHello offers
                                            ; delegated_credential, and a server's credential is
                                            ; taken (validated against the clock: .time required)
HTTPASM_TLS_CLIENT_ECH          equ 256     ; (4f5, RFC 9849) connections may offer ECH (their options'
                                            ; .ech_configs): .memory and .output_min count the ECH
                                            ; span and the outer ClientHello's room
HTTPASM_TLS_CLIENT_EXACT_CLOCK  equ 1024    ; the clock reads exact milliseconds (a simulated one):
                                            ; a ticket's age offered as the readings' difference D;
                                            ; without it D - 1 (floored readings: never over the
                                            ; true age, which GnuTLS requires)

; both configurations' flags, one meaning in either role (M3 step 7c)
HTTPASM_TLS_STATUS_REQUEST      equ 2048    ; ask the peer for its certificates' OCSP status
                                            ; (RFC 6066 8 as RFC 9846 4.5.1.1 carries it): a client's
                                            ; ClientHello offers status_request, a server's
                                            ; CertificateRequests carry it empty; the responses the
                                            ; peer staples in its CertificateEntries are judged in
                                            ; the validation (the trust store required), CRLs or none
HTTPASM_TLS_CT_SOFT             equ 4096    ; (8b) a peer's chain whose SCTs do not comply is
                                            ; recorded (httpasm_tls13_peer_ct), not refused; needs
                                            ; ct_logs
HTTPASM_TLS_TLS13_ONLY          equ 8192    ; (M3 step 9) TLS 1.3 alone: a server answers a hello that
                                            ; offers TLS 1.2 and not 1.3 protocol_version, a client
                                            ; offers TLS 1.3 alone (TLS 1.2 is on by default: BCP 195's
                                            ; RFC 9325 3.1.1 MUST support it)
HTTPASM_TLS_TLS12_ONLY          equ 16384   ; (M3 step 9) a server's: TLS 1.2 alone - a hello offering
                                            ; 1.2 is answered in 1.2 even beside 1.3 (no downgrade
                                            ; sentinel: no TLS 1.3 server speaks), one offering 1.3
                                            ; alone protocol_version; not with TLS13_ONLY or ECH keys
                                            ; (ECH is TLS 1.3's); a client's init refuses it
HTTPASM_TLS_QUIC                equ 32768   ; (M4 step 3, RFC 9001) the configuration starts QUIC
                                            ; connections alone (httpasm_tls13_quic_*_init; the
                                            ; record calls refuse them): TLS 1.3 alone (RFC 9001
                                            ; 4.2: not with TLS12_ONLY), protocols required (8.1:
                                            ; config_init's -1 without), the QUIC span counted in
                                            ; .memory, our transport parameters' room in
                                            ; .output_min. With ECH, a client's outer hello keeps
                                            ; the inner's protocols and transport parameters (RFC
                                            ; 9849 10.5: values independent of the true server - a
                                            ; QUIC server answering the outer hello requires both)
HTTPASM_TLS_NO_ALT_SVC          equ 65536   ; (2026-12-31) a server's, over TCP: the name that it serves is not
                                            ; served in HTTP/3, so its connections' answers do not offer that
                                            ; (httpasm_server_create's servers read it; the engine does nothing
                                            ; with it). A QUIC configuration's init refuses it

; QUIC's encryption levels (RFC 9001 4.1.3; M4 step 3): the TLS QUIC mode's levels of CRYPTO data
; and of the secrets it hands over (httpasm_tls13_quic_receive, _output, _secret, _discard)
HTTPASM_QUIC_INITIAL            equ 0       ; Initial packets: the hellos (keys from the DCID, not TLS)
HTTPASM_QUIC_EARLY              equ 1       ; 0-RTT packets: no CRYPTO data, a secret alone
HTTPASM_QUIC_HANDSHAKE          equ 2       ; Handshake packets
HTTPASM_QUIC_APPLICATION        equ 3       ; 1-RTT packets (tickets after the handshake)
HTTPASM_QUIC_LEVELS             equ 4

; QUIC's transport error codes the TLS QUIC mode reports (RFC 9000 20.1; RFC 9001 4.8): a failed
; QUIC connection's event names the code to close with in its alert field
HTTPASM_QUIC_PROTOCOL_VIOLATION equ 0x0a    ; a QUIC rule broken (RFC 9001 4.1.3, 4.4, 4.6.1, 8.4)
HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR equ 0x08 ; the peer's transport parameters past our room
HTTPASM_QUIC_CRYPTO_ERROR       equ 0x100   ; + a TLS alert's description: the handshake's failure
HTTPASM_TLS_QUIC_PARAMS_MAX     equ 2048    ; a peer's transport parameters, octets at most (ours
                                            ; too): a QUIC connection's span copies the peer's

; OCSP stapling (M3 step 7c)
HTTPASM_TLS_STAPLE_MAX          equ 65527   ; a stapled OCSPResponse's octets at most: its
                                            ; status_request (4 octets of header, the status_type
                                            ; and a uint24 length) within a CertificateEntry's
                                            ; extensions<0..2^16-1> (beside a credential on the
                                            ; leaf: their sum within it too)

; Delegated credentials (4f3, RFC 9345)
HTTPASM_TLS_DC_MAX              equ 65531   ; a credential's octets at most: its extension (4 octets
                                            ; of header) within a CertificateEntry's extensions<0..2^16-1>
HTTPASM_TLS_DC_VALIDITY_MAX     equ 604800  ; seconds: a credential expires at most 7 days ahead (9345
                                            ; 4.1.3's default maximum validity period)
HTTPASM_TLS_DELEGATION_SERVER   equ 0       ; a credential for a server ("TLS, server delegated
                                            ; credentials")
HTTPASM_TLS_DELEGATION_CLIENT   equ 1       ; for a client ("TLS, client delegated credentials")

; httpasm_tls_delegation: what httpasm_tls_delegated_credential_make signs (96 octets, struct size
; id 39). Read by the call alone.
struc httpasm_tls_delegation
    .certificate:       resq 1      ; in: the delegating end-entity certificate (DER): DelegationUsage
                                    ; and keyUsage's digitalSignature required (9345 4.2)
    .certificate_length: resq 1     ; in
    .certificate_key:   resq 1      ; in: its private key (httpasm_private_key_load)
    .public_key:        resq 1      ; in: the credential's SubjectPublicKeyInfo (DER): not rsaEncryption
    .public_key_length: resq 1      ; in: its octets (1 to 2^24 - 1)
    .algorithm:         resd 1      ; in: the delegation's SignatureScheme: one certificate_key makes
    .dc_cert_verify_algorithm: resd 1   ; in: the credential's: one its key makes, not rsa_pss_rsae_*
    .valid_time:        resd 1      ; in: seconds after the certificate's notBefore when it expires
    .role:              resd 1      ; in: HTTPASM_TLS_DELEGATION_SERVER or _CLIENT
    .random:            resq 1      ; in: int (*)(void *context, uint8_t *out, size_t length): 0 = filled
                                    ; (RSASSA-PSS's salt, ECDSA's hedge)
    .random_context:    resq 1      ; in: its first argument
    .now:               resq 1      ; in: seconds since 1970: the credential may not have expired nor
                                    ; expire past now + HTTPASM_TLS_DC_VALIDITY_MAX (0: not checked)
    .reserved:          resq 2      ; zero
endstruc

; httpasm_tls13_client_options.flags (4e; the options are 4f's)
HTTPASM_TLS_RESUME_EARLY_DATA   equ 1       ; with a session that allows it, offer early data (0-RTT)
HTTPASM_TLS_GREASE_ECH          equ 2       ; (4f5, RFC 9849 6.2) without ECH configurations, a GREASE
                                            ; encrypted_client_hello (random config_id, enc, payload)

; Encrypted Client Hello (4f5, RFC 9849)
HTTPASM_TLS_ECH_VERSION         equ 0xFE0D  ; ECHConfig.version, and the extension's type
HTTPASM_TLS_ECH_KEYS_MAX        equ 16      ; a server configuration's ECH keys at most
HTTPASM_TLS_ECH_RETRY_MAX       equ 4096    ; a server's retry ECHConfigList's octets at most (within
                                            ; EncryptedExtensions; a config is about 70 octets)
HTTPASM_TLS_ECH_NONE            equ 0       ; httpasm_tls13_ech: not offered (or GREASE)
HTTPASM_TLS_ECH_ACCEPTED        equ 1       ; the inner ClientHello answered
HTTPASM_TLS_ECH_REJECTED        equ 2       ; the outer answered: retry configs, or ECH disabled

; httpasm_tls_ech_key: one ECH key of a server configuration (32 octets, struct size id 42): an
; ECHConfig (one, whole) and its private key, both the caller's memory, read on every hello whose
; encrypted_client_hello names its config_id.
struc httpasm_tls_ech_key
    .config:            resq 1      ; in: the ECHConfig (version 0xfe0d), as published
    .config_length:     resq 1      ; in: its octets (with "tls ech" || 0: max_message at most)
    .key:               resq 1      ; in: its private key, Nsk octets (the public key's half)
    .key_length:        resq 1      ; in
endstruc

; httpasm_tls_ech_config_params: what httpasm_tls_ech_config_make builds an ECHConfig from (80
; octets, struct size id 43).
struc httpasm_tls_ech_config_params
    .config_id:         resb 1      ; in: distinct among one server's keys (RFC 9849 4.1)
    .maximum_name_length: resb 1    ; in: the longest name the server answers for (clients pad to it)
    .kem:               resw 1      ; in: HTTPASM_HPKE_KEM_*
    .suite_count:       resd 1      ; in: 1 to 16,383
    .suites:            resq 1      ; in: suite_count pairs (kdf_id, aead_id), host-order uint16s
    .key:               resq 1      ; in: the private key (Nsk octets): the public key derived from it
    .key_length:        resq 1      ; in
    .public_name:       resq 1      ; in: an LDH host name, not an IPv4 literal (6.1.7)
    .public_name_length: resq 1     ; in
    .extensions:        resq 1      ; in: ECHConfigExtension entries as they go out, or 0
    .extensions_length: resq 1      ; in
    .reserved:          resq 2      ; zero
endstruc

; Server names and protocols (4f: RFC 6066 3, RFC 7301)
HTTPASM_TLS_SERVER_NAME_MAX     equ 253     ; a client's server_name, octets at most (a DNS name
                                            ; without its trailing dot: RFC 1035's 255 less the
                                            ; root's length octets)
HTTPASM_TLS_HOST_NAME_MAX       equ 255     ; a host_name a server keeps, octets at most (a longer
                                            ; one, or one holding a NUL octet: illegal_parameter)

; httpasm_tls13_event.kind
HTTPASM_TLS_EVENT_NONE          equ 0       ; the record was taken; nothing for the caller (output may wait)
HTTPASM_TLS_EVENT_CONNECTED     equ 1       ; the handshake completed
HTTPASM_TLS_EVENT_DATA          equ 2       ; application data: .data, .length, inside the input given
HTTPASM_TLS_EVENT_CLOSED        equ 3       ; the peer's close_notify: it sends nothing more
HTTPASM_TLS_EVENT_FAILED        equ 4       ; the connection failed: .alert (ours, sent; or the peer's)
HTTPASM_TLS_EVENT_AUTHENTICATED equ 5       ; a TLS 1.2 client proved its certificate, its handshake not over yet: the
                                            ; moment to refuse it (httpasm_tls13_abort); or a client answered our
                                            ; post-handshake CertificateRequest
                                            ; (its chain: httpasm_tls13_peer_certificates; 0 entries: declined)
HTTPASM_TLS_EVENT_TICKET        equ 6       ; a client's: a NewSessionTicket came; .length is the
                                            ; session's octets httpasm_tls13_session_save writes now
HTTPASM_TLS_EVENT_EARLY_DATA    equ 7       ; a server's: 0-RTT application data (.data, .length):
                                            ; replayable, the caller's to treat so (RFC 8470)
HTTPASM_TLS_EVENT_PEER          equ 1       ; httpasm_tls13_event.flags: the alert was the peer's
HTTPASM_TLS_EVENT_RESUMED       equ 2       ; CONNECTED's flags: a PSK from a ticket was taken
HTTPASM_TLS_EVENT_EARLY_ACCEPTED equ 4      ; CONNECTED's flags: 0-RTT was offered and accepted
HTTPASM_TLS_EVENT_EARLY_REJECTED equ 8      ; CONNECTED's flags: 0-RTT was offered and rejected (a
                                            ; client's early data is lost: resending is the caller's)
HTTPASM_TLS_EVENT_VERIFIED      equ 16      ; (6f) CONNECTED's and AUTHENTICATED's flags: the engine
                                            ; validated the peer's chain (here, or in the handshake
                                            ; behind the session or ticket resumed)
HTTPASM_TLS_EVENT_SESSION       equ 32      ; (M3 step 9) CONNECTED's flags: a TLS 1.2 client's
                                            ; handshake left a session - the server's
                                            ; NewSessionTicket, which came inside the handshake (TLS
                                            ; 1.3's come after it, as TICKET events): .length is 1
                                            ; (a TICKET event's count), the session
HTTPASM_TLS_EVENT_RENEGOTIATION equ 64      ; (M3 step 9) NONE's flags: the record asked a connected
                                            ; TLS 1.2 connection to renegotiate (a server's
                                            ; ClientHello, a client's HelloRequest) and the engine
                                            ; refused - its warning no_renegotiation queued, the
                                            ; connection going on (RFC 5746 4.4); a protocol to
                                            ; which renegotiation is an error ends it (HTTP/2: RFC
                                            ; 9113 9.2.1, a connection error PROTOCOL_ERROR)
                                            ; httpasm_tls13_session_save(c, 0, ...) writes until the
                                            ; next receive call

; Tickets and resumption (4e; RFC 9846 4.7.1, 4.3.11, 8)
HTTPASM_TLS_TICKET_VERSION      equ 2       ; httpasm_tls13_ticket_state.version (2: 4f's state,
                                            ; which binds the server name and the protocol)
HTTPASM_TLS_TICKET_STATE        equ 192     ; httpasm_tls13_ticket_state's octets
HTTPASM_TLS_TICKET_LENGTH       equ 240     ; a sealed ticket: name 16, salt 16, state, tag 16
HTTPASM_TLS_TICKET_EARLY_DATA   equ 1       ; ticket state flags: 0-RTT allowed with it
HTTPASM_TLS_TICKET_CLIENT_AUTH  equ 2       ; the client authenticated: .client_leaf its leaf's hash
HTTPASM_TLS_TICKET_VERIFIED     equ 4       ; (6f) the engine validated the peer's chain: a server's
                                            ; ticket, the client's (with CLIENT_AUTH); a client's
                                            ; session (its CS_FLAGS), the server's for CS_IDENTITY
HTTPASM_TLS_TICKET_CT           equ 8       ; (8b) the engine judged the peer's SCTs compliant behind
                                            ; it (with VERIFIED): a configuration with ct_logs
                                            ; resumes only so
HTTPASM_TLS_TICKET_TLS12        equ 16      ; (M3 step 9) a TLS 1.2 session's state (RFC 5077's
                                            ; ticket): .psk its master secret (48 octets), .suite its
                                            ; TLS 1.2 suite, .age_add and .max_early_data 0. Resumed
                                            ; by TLS 1.2 alone, and a TLS 1.3 PSK never takes it (nor
                                            ; TLS 1.2 a state without it: no session crosses
                                            ; versions, RFC 9846 E.1)
HTTPASM_TLS_TICKET_QUIC         equ 32      ; (M4 step 3) issued over QUIC: .quic_context its early-
                                            ; data context's hash and (4a-2) the QUIC version. It
                                            ; resumes on QUIC under that version alone (RFC9369-5-2).
                                            ; 0-RTT crosses no transport: a QUIC server takes early
                                            ; data with such a state alone, a TLS one never
                                            ; (resumption alone may cross: the PSK is no transport's)
HTTPASM_TLS_IDENTITY_MAX        equ 1024    ; a ticket_store identity's octets at most
HTTPASM_TLS_TICKET_LIFETIME_DEFAULT equ 7200    ; seconds (OpenSSL's): 0 in the configuration
HTTPASM_TLS_TICKET_LIFETIME_MAX equ 604800  ; seven days (4.7.1: no ticket lives longer)
HTTPASM_TLS_TICKETS_MAX         equ 8       ; tickets after one handshake at most (the configuration's
                                            ; bound; a client's ticket_request asks for fewer or none)
HTTPASM_TLS_SESSION_HEADER      equ 218     ; a client's session: these octets, then the ticket
HTTPASM_TLS_SESSION_VERSION     equ 3       ; (2: 4f's header, with the server name, the protocol
                                            ; and the server's record_size_limit; 3: 6f's, with the
                                            ; reference identity's hash)
HTTPASM_TLS_REPLAY_HEADER       equ 64      ; httpasm_tls13_replay's octets before its slots
HTTPASM_TLS_REPLAY_MIN          equ 128     ; the header and one line of 8 slots
HTTPASM_TLS_REPLAY_TOLERANCE_MAX equ 86400000   ; a day, in milliseconds

HTTPASM_TLS_MESSAGE_DEFAULT     equ 16384   ; the largest handshake message gathered by default

; Certificate compression (4g, RFC 8879): a configuration's .compression, one bit per
; CertificateCompressionAlgorithm (bit = 1 << the algorithm's code point), and the messages
; init precompresses (.compressed_lengths' order: variant, then algorithm)
HTTPASM_TLS_COMPRESS_ZLIB       equ 1 << 1  ; zlib (1): RFC 1950
HTTPASM_TLS_COMPRESS_BROTLI     equ 1 << 2  ; brotli (2): RFC 7932
HTTPASM_TLS_COMPRESS_ZSTD       equ 1 << 3  ; zstd (3): RFC 8878
HTTPASM_TLS_COMPRESS_ALL        equ HTTPASM_TLS_COMPRESS_ZLIB | HTTPASM_TLS_COMPRESS_BROTLI | HTTPASM_TLS_COMPRESS_ZSTD
HTTPASM_TLS_COMPRESSED_MESSAGES equ 24      ; eight variants (the Certificate message, the
                                            ; credential's - 4f3 -, each stapled - 7c - and each of
                                            ; the four with our SCTs - 8c) x three algorithms
HTTPASM_TLS_COMPRESSED_HEAD     equ 12      ; a CompressedCertificate's octets before the
                                            ; compressed data: the message's header (4),
                                            ; algorithm (2), uncompressed_length (3), the data's
                                            ; uint24 length (3)

; httpasm_tls13_server_config: a server's settings, shared by its connections and read-only while
; they run (552 octets, struct size id 31). The caller fills the "in" fields and calls
; httpasm_tls13_server_config_init, which fills the rest.
struc httpasm_tls13_server_config
    .key:               resq 1      ; in: the private key (httpasm_private_key_load), kept by pointer
    .random:            resq 1      ; in: int (*)(void *context, uint8_t *out, size_t length): 0 = filled
    .random_context:    resq 1      ; in: the callback's first argument
    .groups:            resw HTTPASM_TLS_GROUPS_MAX     ; in: NamedGroups, the server's order
    .group_count:       resd 1      ; in: 0 = the library's order
    .suites:            resw 4      ; in: cipher suites, the server's order
    .suite_count:       resd 1      ; in: 0 = the library's order
    .flags:             resd 1      ; in: HTTPASM_TLS_CLIENT_AUTH_*
    .max_message:       resd 1      ; in: the largest handshake message gathered (0: the default)
    .certificate:       resq 1      ; out: the Certificate message, header and body, in the caller's buffer
    .certificate_length: resq 1     ; out
    .schemes:           resq 1      ; out: HTTPASM_TLS_SCHEME_BIT_* of the schemes the key makes
    .output_min:        resq 1      ; out: the output span a connection needs at least
    .memory:            resq 1      ; out: a connection's memory: .max_message + .output_min
    ; the server name (4f, RFC 6066 3): the caller's choice of a configuration by the name
    .sni:               resq 1      ; in: int (*)(void *context, const uint8_t *name, size_t length,
                                    ; const httpasm_tls13_server_config **config): 0 goes on with
                                    ; *config (another configuration switches to it), an alert
                                    ; (1-255) ends the handshake with it; 0: names taken as they come
    .sni_context:       resq 1      ; in: its first argument
    ; a delegated credential (4f3, RFC 9345): a short-lived key the leaf's key signed, used in its
    ; place with peers that take one (a client's delegated_credential, a server's request)
    .dc:                resq 1      ; in: the DelegatedCredential's octets
                                    ; (httpasm_tls_delegated_credential_make), kept by pointer;
                                    ; 0: none
    .dc_length:         resq 1      ; in: its octets (1 to HTTPASM_TLS_DC_MAX)
    ; resumption and 0-RTT (4e): the clock both configurations read where the client's does
    .time:              resq 1      ; in: uint64_t (*)(void *context): wall-clock milliseconds
                                    ; (0: none to read); required with tickets
    .time_context:      resq 1      ; in: its argument
    .ticket_keys:       resq 1      ; in: httpasm_tls13_ticket_keys, or 0 (no sealed tickets)
    .ticket_store:      resq 1      ; in: the caller's store instead of sealed tickets (with .ticket_take)
    .ticket_take:       resq 1      ; in: its lookup
    .ticket_context:    resq 1      ; in: both callbacks' first argument
    .replay:            resq 1      ; in: httpasm_tls13_replay, required for 0-RTT
    .ticket_lifetime:   resd 1      ; in: seconds (0: HTTPASM_TLS_TICKET_LIFETIME_DEFAULT; at most _MAX)
    .max_early_data:    resd 1      ; in: 0-RTT octets a ticket allows (0: no 0-RTT)
    .tickets:           resb 1      ; in: tickets after a full handshake (0: 2; at most HTTPASM_TLS_TICKETS_MAX)
    .tickets_resumed:   resb 1      ; in: after a resumed one (0: 1)
    .reserved1:         resb 6
    ; both roles' (4f), where the client configuration has them too: the key log and the protocols
    .keylog:            resq 1      ; in: void (*)(void *context, const char *label, const uint8_t
                                    ; client_random[32], const uint8_t *secret, size_t length): each
                                    ; secret as it is made (RFC 9850's labels); 0: none. NEVER in
                                    ; production (9850 1.1): whoever holds the log reads the traffic
    .keylog_context:    resq 1      ; in: its first argument
    .alpn:              resq 1      ; in: the protocols (RFC 7301), a ProtocolNameList's contents
                                    ; (each name its length octet, then its octets), our order of
                                    ; preference; kept by pointer; 0: none offered or chosen
    .alpn_length:       resd 1      ; in: its octets (0: none; 2 to 65,535)
    .compression:       resd 1      ; in (4g, RFC 8879): HTTPASM_TLS_COMPRESS_* - the algorithms
                                    ; our Certificate is precompressed in (at init) and sent in to
                                    ; a peer that lists one, and in which a peer's is taken
                                    ; (offered in our ClientHello / CertificateRequests); 0: none
    ; the delegated credential's key and what init works out of it (4f3; both roles here)
    .dc_key:            resq 1      ; in: the credential's private key (its key's half), with .dc
    .dc_expiry:         resq 1      ; out: when the credential expires, seconds since 1970 (the
                                    ; leaf's notBefore + valid_time); 0 without one
    .dc_schemes:        resq 1      ; out: its dc_cert_verify_algorithm (bits 0-15) and its
                                    ; algorithm (16-31); 0 without one
    ; Encrypted Client Hello (4f5, RFC 9849): a shared-mode server's keys
    .ech_keys:          resq 1      ; in: httpasm_tls_ech_key[ech_key_count] (the caller's memory), or 0
    .ech_key_count:     resq 1      ; in: 0 to HTTPASM_TLS_ECH_KEYS_MAX
    .ech_retry:         resq 1      ; in: the ECHConfigList sent as retry_configs when ECH is not
                                    ; accepted (required with keys: 7.1's MUST)
    .ech_retry_length:  resq 1      ; in: its octets (6 to HTTPASM_TLS_ECH_RETRY_MAX)
    ; certificate compression (4g, RFC 8879): what init precompressed (both roles here)
    .compressed:        resq 1      ; out: the first CompressedCertificate message, in the caller's
                                    ; buffer after the Certificate message(s); the others follow it
                                    ; in .compressed_lengths' order; 0: none made
    .compressed_lengths: resd HTTPASM_TLS_COMPRESSED_MESSAGES   ; out: each message's octets, header
                                    ; included, [variant * 3 + algorithm - 1] (a variant's bits:
                                    ; 1 the credential's, 4f3; 2 stapled, 7c; 4 with our SCTs,
                                    ; 8c); 0: not made (the algorithm not enabled, no such
                                    ; variant, or not smaller than the message it compresses)
    .stapled:           resq 1      ; (7c) out: the octets the stapled variants add to their
                                    ; twins - each entry's status_request (8 octets of header,
                                    ; type and length, and its response) -, 0: none made (no
                                    ; response given). Variant 2 follows variant 1 (or 0 without
                                    ; a credential), variant 3 follows 2: ha_tls_config_variant
    ; (6f) the engine's validation of the peer's chain - both roles' fields, at one offset in
    ; both configurations (tls/verify.asm reads either; tls/config.asm asserts the offsets)
    .trust:             resq 1      ; in: httpasm_trust_store *: the anchors a client's chain must
                                    ; reach, or 0 (the caller judges it); needs client
                                    ; authentication's flags and a clock
    .chain_max:         resd 1      ; in: a peer's certificate_list's most (1 to HTTPASM_CHAIN_MAX;
                                    ; 0: HTTPASM_TLS_CHAIN_DEFAULT); the validation's room is
                                    ; sized by it
    .verify_flags:      resd 1      ; in: HTTPASM_PATH_EXPLICIT_POLICY, _INHIBIT_MAPPING,
                                    ; _INHIBIT_ANY_POLICY, _ANCHOR_AS_GIVEN, (6g) _STRICT
    .policies:          resq 1      ; in: the user-initial-policy-set (OBJECT IDENTIFIERs' DER), or 0
    .policies_length:   resq 1      ; in: its octets
    .crls:              resq 1      ; (7a) in: const httpasm_crl_store *: the CRLs each peer chain's
                                    ; certificates are judged by (RFC 5280 6.3), or 0: not judged
    .revocation:        resd 1      ; (7a) in: HTTPASM_REVOCATION_END_ENTITY, _SOFT
    .reserved6:         resd 1      ; zero
    ; (7c) our own certificates' OCSP status, stapled to a peer that asks (both roles' fields)
    .ocsp:              resq 1      ; in: const uint8_t *const *: one OCSPResponse's DER per chain
                                    ; certificate init is given (the leaf's first; 0 for none of
                                    ; its own), each copied into the stapled variants at init -
                                    ; nothing kept by pointer; 0: none
    .ocsp_lengths:      resq 1      ; in: const size_t *: their octets (1 to HTTPASM_TLS_STAPLE_MAX;
                                    ; 0 with a null pointer); 0 with .ocsp 0
    ; (7d3) the validation's own search, called in httpasm_chain_verify's place (both roles')
    .verify:            resq 1      ; in: httpasm_chain_verify_fn - int (*)(void *context, result,
                                    ; store, certificates, lengths, count, options, work, work_size)
                                    ; - or 0: httpasm_chain_verify
    .verify_context:    resq 1      ; in: its first argument
    .verify_room:       resq 1      ; in: the octets its work room needs for chain_max certificates
                                    ; (0: httpasm_chain_work's), HTTPASM_TLS_VERIFY_ROOM_MAX at most
    ; (8b) Certificate Transparency: the peer's chain's SCTs judged once its path is valid
    .ct_logs:           resq 1      ; in: const httpasm_ct_log *: the logs, or 0 (needs the trust store)
    .ct_log_count:      resq 1      ; in: their count (0 with 0)
    .ct_policy:         resq 1      ; in: const httpasm_ct_policy *, or 0: its defaults
    ; (8c) our own SCTs, sent in our leaf's CertificateEntry to a peer that asks
    .scts:              resq 1      ; in: a SignedCertificateTimestampList's TLS encoding, or 0 -
                                    ; copied into the SCT twins at init (variants 4 to 7)
    .scts_length:       resq 1      ; in: its octets (3 to 65,537; 0 with 0)
endstruc

; httpasm_tls13_client_config: a client's settings, shared by its connections and read-only while
; they run (552 octets, struct size id 34). Every field up to .memory sits where the server
; configuration's does and means the same for a client (the engine's shared routines read
; either: the random source, the key, the lists, max_message, the Certificate message, the sizes;
; tls/config.asm asserts the offsets), and so do the clock, the key log, the protocols and
; certificate compression (4g); .share_count takes the server's .sni.
struc httpasm_tls13_client_config
    .key:               resq 1      ; in: our key for client authentication, or 0 (a request is
                                    ; then declined: an empty Certificate, 4.5.1-3#2)
    .random:            resq 1      ; in: int (*)(void *context, uint8_t *out, size_t length): 0 = filled
    .random_context:    resq 1      ; in: the callback's first argument
    .groups:            resw HTTPASM_TLS_GROUPS_MAX     ; in: NamedGroups, our order (supported_groups)
    .group_count:       resd 1      ; in: 0 = the library's order
    .suites:            resw 4      ; in: cipher suites, our order
    .suite_count:       resd 1      ; in: 0 = the library's order
    .flags:             resd 1      ; in: HTTPASM_TLS_CLIENT_POST_AUTH
    .max_message:       resd 1      ; in: the largest handshake message gathered (0: the default)
    .certificate:       resq 1      ; out: our Certificate message (a key and a chain given), or 0
    .certificate_length: resq 1     ; out
    .schemes:           resq 1      ; out: HTTPASM_TLS_SCHEME_BIT_* of the schemes our key makes (0: no key)
    .output_min:        resq 1      ; out: the output span a connection needs at least
    .memory:            resq 1      ; out: a connection's memory: 2 .max_message + .output_min
    .share_count:       resd 1      ; in: key shares in the first ClientHello, for the list's
                                    ; first groups (1 to TE_SHARES_MAX; 0: two, or one with one group)
    .reserved0:         resd 1
    .reserved:          resq 1
    ; our delegated credential for client authentication (4f3: where the server configuration's is)
    .dc:                resq 1      ; in: the DelegatedCredential's octets (a client's: role
                                    ; HTTPASM_TLS_DELEGATION_CLIENT), kept by pointer; 0: none
    .dc_length:         resq 1      ; in: its octets (1 to HTTPASM_TLS_DC_MAX)
    ; resumption (4e): the clock where the server configuration's is
    .time:              resq 1      ; in: uint64_t (*)(void *context): wall-clock milliseconds
                                    ; (0: none; sessions are then neither saved nor resumed)
    .time_context:      resq 1      ; in: its argument
    .tickets_new:       resb 1      ; in: ticket_request's new_session_count (with
                                    ; HTTPASM_TLS_CLIENT_TICKET_REQUEST)
    .tickets_resumed:   resb 1      ; in: its resumption_count
    .reserved1:         resb 6
    .reserved2:         resq 6
    ; where the server configuration has them (4f)
    .keylog:            resq 1      ; in: the key log (the server configuration's says what), or 0
    .keylog_context:    resq 1      ; in: its first argument
    .alpn:              resq 1      ; in: the protocols offered (ProtocolNameList's contents, our
                                    ; order), kept by pointer; 0: none
    .alpn_length:       resd 1      ; in: its octets (0: none; 2 to 65,535, and a ClientHello that
                                    ; still fits one record: init's check)
    .compression:       resd 1      ; in (4g): HTTPASM_TLS_COMPRESS_* (the server configuration's
                                    ; says what; offered in our ClientHello)
    .dc_key:            resq 1      ; in: our credential's private key, with .dc (4f3)
    .dc_expiry:         resq 1      ; out: its expiry (seconds since 1970); 0 without one
    .dc_schemes:        resq 1      ; out: its dc_cert_verify_algorithm and algorithm (as the
                                    ; server configuration's)
    .reserved5:         resq 4      ; zero (the server's ECH keys' place)
    .compressed:        resq 1      ; out (4g): our CompressedCertificate messages (a key and a
                                    ; chain given), as the server configuration's; 0: none
    .compressed_lengths: resd HTTPASM_TLS_COMPRESSED_MESSAGES   ; out: their octets
    .stapled:           resq 1      ; (7c) out: as the server configuration's
    ; (6f) validation, where the server configuration's fields are
    .trust:             resq 1      ; in: the anchors a server's chain must reach, or 0; needs a
                                    ; clock, and every connection a reference identity
    .chain_max:         resd 1      ; in: as the server configuration's
    .verify_flags:      resd 1      ; in: as the server configuration's
    .policies:          resq 1      ; in: as the server configuration's
    .policies_length:   resq 1      ; in: its octets
    .crls:              resq 1      ; (7a) in: as the server configuration's
    .revocation:        resd 1      ; (7a) in: as the server configuration's
    .reserved6:         resd 1      ; zero
    .ocsp:              resq 1      ; (7c) in: our chain's responses, stapled when a server's
                                    ; CertificateRequest asks (as the server configuration's)
    .ocsp_lengths:      resq 1      ; in: their octets
    .verify:            resq 1      ; (7d3) in: as the server configuration's
    .verify_context:    resq 1      ; in: its first argument
    .verify_room:       resq 1      ; in: as the server configuration's
    .ct_logs:           resq 1      ; (8b) in: the logs a server's chain's SCTs are judged against
    .ct_log_count:      resq 1      ; in: their count
    .ct_policy:         resq 1      ; in: the policy, or 0
    .scts:              resq 1      ; (8c) in: our SCTs, sent when a CertificateRequest asks
    .scts_length:       resq 1      ; in: their octets
endstruc

; httpasm_tls13_client_options: what one client connection offers beyond its configuration (80
; octets, struct size id 38), httpasm_tls13_client_init's last argument (NULL: nothing). Read by
; init alone: nothing in it need outlive the call but the session, which a second ClientHello
; names again.
struc httpasm_tls13_client_options
    .session:           resq 1      ; in: a session httpasm_tls13_session_save wrote, or 0 (4e)
    .session_length:    resq 1      ; in: its octets
    .server_name:       resq 1      ; in: the server's DNS name (RFC 6066 3: ASCII, no trailing dot,
                                    ; not an IP address), not NUL-terminated; 0: no server_name
    .server_name_length: resq 1     ; in: its octets (1 to HTTPASM_TLS_SERVER_NAME_MAX)
    .flags:             resd 1      ; in: HTTPASM_TLS_RESUME_EARLY_DATA, HTTPASM_TLS_GREASE_ECH
    .reserved0:         resd 1      ; zero
    .ech_configs:       resq 1      ; in: an ECHConfigList (4f5, RFC 9849; from DNS, RFC 9848, or a
                                    ; server's retry configs): the first usable config is offered
                                    ; (a configuration with HTTPASM_TLS_CLIENT_ECH); 0: none
    .ech_configs_length: resq 1     ; in: its octets
    .identity:          resq 1      ; in (6f): the reference identity a validating connection
                                    ; holds the server's end entity to - a host as
                                    ; httpasm_identity_host takes it; 0: the server_name
    .identity_length:   resq 1      ; in: its octets (1 to 255)
    .reserved:          resq 1      ; zero
endstruc

; httpasm_tls13_ticket_keys: the server's ticket keys (112 octets, struct size id 35), the
; caller's memory, read under a sequence lock (tls/ticket.asm).
struc httpasm_tls13_ticket_keys
    .sequence:          resq 1      ; odd while a key is being added
    .count:             resd 1      ; keys held: 0, 1 or 2
    .reserved:          resd 1
    .names:             resb 32     ; [0] the current key's name, [1] the previous one's (16 each)
    .secrets:           resb 64     ; their secrets (32 each)
endstruc

; httpasm_tls13_ticket_state: what a ticket stands for (192 octets, struct size id 36): sealed
; into the engine's tickets, or kept by the caller's store. The fields before .psk are public
; (they steer the handshake); .psk is a secret.
struc httpasm_tls13_ticket_state
    .version:           resb 1      ; HTTPASM_TLS_TICKET_VERSION
    .flags:             resb 1      ; HTTPASM_TLS_TICKET_*
    .suite:             resw 1      ; the suite of the connection that issued it
    .age_add:           resd 1      ; its ticket_age_add
    .created:           resq 1      ; when it was issued: the server's clock (ms)
    .lifetime:          resd 1      ; its ticket_lifetime (s)
    .max_early_data:    resd 1      ; its max_early_data_size (0: no 0-RTT)
    .client_leaf:       resb 32     ; CLIENT_AUTH: SHA-256 of the client's leaf certificate
    .authenticated:     resq 1      ; when the full handshake behind it authenticated (ms): its own
                                    ; time, carried through resumptions; nothing resumes seven
                                    ; days past it (4.7.1-15: the keying material's total lifetime)
    .server_name:       resb 32     ; (4f) SHA-256 of the server_name it was issued under, ASCII
                                    ; letters lowered (zeros: none): taken under that name alone
                                    ; (RFC 6066 3: a server MUST NOT resume under another)
    .alpn:              resb 32     ; (4f) SHA-256 of the protocol negotiated (zeros: none): 0-RTT
                                    ; only under the same one (RFC 9846 4.3.10)
    .quic_context:      resb 16     ; (M4 step 3) HTTPASM_TLS_TICKET_QUIC: the first 12 octets of
                                    ; SHA-256 over the issuing server's early-data context (what
                                    ; its 0-RTT relies on: RFC 9001 4.6.2), then (4a-2) the QUIC
                                    ; version it ran, big-endian; zero otherwise. Resumed on QUIC
                                    ; under that version alone (RFC9369-5-2); 0-RTT only under the
                                    ; same context too (a mismatch is the server's changed
                                    ; settings, never an attack's lever: the server's own input)
    .psk:               resb 48     ; the PSK, the suite's hash's length used
endstruc

; httpasm_tls13_replay: the 0-RTT replay filter's header (64 octets, struct size id 37), the
; slots after it (tls/replay.asm).
struc httpasm_tls13_replay
    .start:             resq 1      ; init's time (ms)
    .tolerance:         resq 1      ; the freshness check's bound (ms)
    .generation:        resq 1      ; a generation's length: twice the tolerance
    .mask:              resq 1      ; the slots' count less one (a power of two)
    .reserved:          resq 4
endstruc

; httpasm_tls13_event: what httpasm_tls13_receive reports (32 octets, struct size id 32).
struc httpasm_tls13_event
    .kind:              resd 1      ; HTTPASM_TLS_EVENT_*
    .alert:             resd 1      ; FAILED: the alert's description
    .data:              resq 1      ; DATA: the plaintext, inside the caller's input
    .length:            resq 1
    .flags:             resd 1      ; FAILED: HTTPASM_TLS_EVENT_PEER when the peer sent it;
                                    ; CONNECTED: _RESUMED, _EARLY_*, _VERIFIED, _SESSION;
                                    ; AUTHENTICATED: _VERIFIED; NONE: _RENEGOTIATION (M3 step 9)
    .reserved:          resd 1
endstruc

; One ticket a client took from a NewSessionTicket (4e: httpasm_tls13_connection.tickets), until
; the next receive call: what httpasm_tls13_session_save writes a session from.
HTTPASM_TLS_TICKETS_PENDING     equ 4       ; tickets one record may bring that a client keeps
                                            ; (more in one record are dropped, as 4.7.1-2#2 lets)
struc httpasm_tls13_pending
    .ticket:            resq 1      ; the ticket's octets (in the caller's input or the reassembly span)
    .length:            resq 1      ; their count
    .psk:               resb 48     ; its PSK: HKDF-Expand-Label(resumption, "resumption", nonce)
    .lifetime:          resd 1      ; its ticket_lifetime (s)
    .age_add:           resd 1      ; its ticket_age_add
    .early:             resd 1      ; its early_data's max_early_data_size (0: no 0-RTT with it)
    .reserved:          resd 1
endstruc

; httpasm_tls13_connection: one connection's state (3984 octets, struct size id 33), in the
; caller's memory; opaque to callers (the C header gives its size only). Its secrets and keys
; are secret: wipe it when done (httpasm_tls13_wipe). The same fields serve both roles; where a
; client uses one differently, its comment says so (the client's: 4d).
struc httpasm_tls13_connection
    .config:            resq 1      ; the configuration
    .state:             resd 1      ; TS_* (tls/engine.asm)
    .flags:             resd 1      ; TF_*
    .alert:             resd 1      ; FAILED: the alert the connection ended with
    .ignored:           resd 1      ; change_cipher_spec records dropped in a row
    .suite:             resw 1      ; the negotiated cipher suite (0 before)
    .group:             resw 1      ; the key exchange's group (a HelloRetryRequest's, then the share's)
    .scheme:            resw 1      ; the CertificateVerify's signature scheme
    .hash:              resb 1      ; HTTPASM_HASH_SHA256 or _SHA384: the suite's
    .hash_length:       resb 1      ; 32 or 48
    .session_id_length: resb 1
    .tls12:             resb 1      ; (M3 step 9) T2_* bits (tls/engine.inc): TLS 1.2 negotiated, and
                                    ; its state beside .flags (whose 32 bits are all taken)
    .peer_limit:        resw 1      ; the peer's record_size_limit (RFC 8449), 2^14 + 1 at most; 0: none
    .own_scheme:        resw 1      ; the client's: its CertificateVerify's scheme, chosen when the
                                    ; server's CertificateRequest came (0: it declines)
    .sct_length:        resw 1      ; (M3 step 9) a TLS 1.2 client's: the ServerHello's SCT list's
                                    ; octets, kept at the peer-chain span's end until the
                                    ; Certificate puts it in the leaf's entry (0: none)
    .session_id:        resb 32     ; the client's legacy_session_id (echoed; the second hello repeats it)
    .skipped:           resq 1      ; octets of rejected early data dropped (4.3.10)
    .message:           resq 1      ; the reassembly span: its start
    .message_capacity:  resq 1      ; its size (the configuration's max_message)
    .message_length:    resq 1      ; octets of a message gathered so far (0: none in progress)
    .output:            resq 1      ; the output span: its start
    .output_capacity:   resq 1
    .output_start:      resq 1      ; the first octet the caller has not taken
    .output_end:        resq 1      ; the end of what is queued
    .transcript:        resb httpasm_sha512_ctx_size    ; the running transcript hash (a SHA-256
                                    ; context in its first octets under a SHA-256 suite; the
                                    ; client's runs SHA-256 here and SHA-384 in .auth_base over its
                                    ; first hello, until the ServerHello names the suite)
    .secret:            resb 48     ; the handshake secret, then the master secret
    .client_handshake:  resb 48     ; client_handshake_traffic_secret (its Finished's key)
    .client_secret:     resb 48     ; the client's application traffic secret (the current one)
    .server_secret:     resb 48     ; the server's (the client keeps server_handshake_traffic_
                                    ; secret here until the server's Finished, which it verifies)
    .exporter:          resb 48     ; exporter_master_secret
    .resumption:        resb 48     ; resumption_master_secret
    .flight:            resq 1      ; a flight's open record: its content's octets so far, past
                                    ; .output_end + 5 (also keeps the record keys 16-aligned)
    .read:              resb httpasm_tls13_record_key_size  ; the peer's records
    .write:             resb httpasm_tls13_record_key_size  ; ours
    ; client authentication (4c4), after the keys so their offsets and alignment stay
    .peer:              resq 1      ; the peer-chain span (client authentication configured, and
                                    ; always a client's), or 0; a client's holds its shares'
                                    ; private parts there until the ServerHello
    .peer_capacity:     resq 1      ; its size (the configuration's max_message)
    .peer_length:       resq 1      ; the peer's certificate_list's octets kept there
    .peer_count:        resd 1      ; its entries (TF_PEER_CHAIN: the peer's Certificate came)
    ; post-handshake authentication (4c5, 4.7.2): one request outstanding at most
    .auth_state:        resd 1      ; TA_* (tls/engine.inc): none, or which of the client's
                                    ; Certificate, CertificateVerify, Finished comes next
    .auth_context:      resb 16     ; the request's certificate_request_context (random)
    .auth_base:         resb httpasm_sha512_ctx_size    ; the transcript through the client's
                                    ; Finished, kept while an exchange adds its messages to
                                    ; .transcript (each exchange's starts there, 4.4; a client
                                    ; uses it so for its answers, and for its first hello's
                                    ; SHA-384 transcript before the ServerHello)
    ; the client (4d)
    .client_random:     resb 32     ; our ClientHello's random, which the second hello repeats
    ; resumption and 0-RTT (4e)
    .psk:               resb 48     ; a client's: its session's PSK, from init to the ServerHello
    .session:           resq 1      ; a client's: the caller's session (its ticket is our PSK
                                    ; identity; a second hello names it again), until connected
    .session_length:    resq 1
    .authenticated:     resq 1      ; when the full handshake behind this connection authenticated
                                    ; the peer (ms): its own (set as it completes or as its first
                                    ; ticket is made), or the resumed ticket's or session's (4.7.1-15)
    .resumed_leaf:      resb 32     ; the peer's leaf certificate's SHA-256 a resumption carries
                                    ; (httpasm_tls13_resumed): the ticket's client's, the session's server's
    .early_limit:       resd 1      ; 0-RTT octets allowed: the ticket's (a server's), the session's (a client's)
    .early_count:       resd 1      ; 0-RTT octets received (a server) or sealed (a client) so far
    .tickets_owed:      resb 1      ; a server's: tickets still to send (the client's Finished sends them)
    .ticket_nonce:      resb 1      ; a server's: the next ticket's ticket_nonce
    .ticket_request:    resb 2      ; a server's: the client's ticket_request (new_session_count,
                                    ; resumption_count), with TF_TICKET_REQUEST
    .early_suite:       resw 1      ; a client's: its session's suite (its early data's)
    .resumed_flags:     resb 1      ; HTTPASM_TLS_TICKET_* of the PSK taken (a server) or the session (a client)
    .peer_compress:     resb 1      ; (4g) HTTPASM_TLS_COMPRESS_* of the peer's compress_certificate:
                                    ; a server's, the hello's; a client's, the last request's (0: none)
    ; a client's tickets of one record (a TICKET event: httpasm_tls13_session_save reads them
    ; until the next call; a server may put several NewSessionTickets in one record)
    .ticket_received:   resq 1      ; when their record came (our clock, ms: their ages' start)
    .tickets_pending:   resd 1      ; how many (0 to HTTPASM_TLS_TICKETS_PENDING)
    .reserved5:         resd 1
    .tickets:           resb HTTPASM_TLS_TICKETS_PENDING * httpasm_tls13_pending_size
    ; the server name and the protocol (4f)
    .alpn:              resq 1      ; the protocol negotiated (RFC 7301): its length octet, then its
                                    ; name, inside the configuration's own list (0: none)
    .name_hash:         resb 32     ; SHA-256 of .server_name, letters lowered (zeros: none): what
                                    ; tickets and sessions bind (tls/names.asm)
    .alpn_hash:         resb 32     ; SHA-256 of the protocol's name (zeros: none): 0-RTT's binding
    .server_name:       resb 256    ; [0] the server_name's octets (0: none), then the name: a
                                    ; server's, the ClientHello's (a second must repeat it); a
                                    ; client's, the one it sent (httpasm_tls13_server_name)
    ; Encrypted Client Hello (4f5)
    .ech:               resq 1      ; the ECH span (tls/ech.asm's layout), or 0: none
    .ech_capacity:      resq 1      ; each of its areas' octets (the configuration's max_message)
    .ech_retry_length:  resq 1      ; a client's: the server's retry configs' octets, kept in the span
    .ech_suite:         resd 1      ; the HPKE suite in use: kdf_id (bits 0-15), aead_id (16-31)
    .ech_config_id:     resb 1      ; the config_id in use
    .ech_state:         resb 1      ; httpasm_tls13_ech's answer + 1: 0 undecided, then 1 + NONE,
                                    ; ACCEPTED or REJECTED (a server's at the hello, a client's at
                                    ; the server's first answer)
    ; certificate compression (4g): what httpasm_tls13_compression reports
    .compress_sent:     resb 1      ; the CertificateCompressionAlgorithm of our last Certificate
                                    ; (0: none sent, or sent uncompressed)
    .compress_received: resb 1      ; the peer's last one's (0: none came, or it came uncompressed)
    ; (M2 step 6) KeyUpdate's epoch (RFC 9846 4.7.3): how many KeyUpdates we sent, our write
    ; key's application_traffic_secret_N. ha_tls_key_update_send refuses the one that would pass
    ; TE_EPOCH_MAX (2^48 - 1), and a peer's update_requested is ignored there (4.7.3-8)
    .write_epoch:       resq 1
    ; (6f) the engine's validation of the peer's chain (tls/verify.asm)
    .verify:            resq 1      ; the validation's room (VS_* layout: its bound, the reference
                                    ; identity, the answer, the chain's arrays, httpasm_chain_work's
                                    ; room), or 0: the configuration has no trust store
    .verified:          resb 1      ; httpasm_tls13_peer_verified's answer: 0, 1 (validated here),
                                    ; 2 (resumed from a validated handshake)
    .staple:            resb 1      ; (7c) TS_* bits (tls/engine.inc): what was asked and stapled -
                                    ; the connection's 32 flag bits are all taken
    .reserved6:         resb 6
    ; (M3 step 9) TLS 1.2: the ServerHello's random - the key block's seed and the
    ; ServerKeyExchange's signed content beside .client_random (RFC 5246 6.3, 7.4.3) - and a
    ; server's ECDHE private parts from its ServerKeyExchange to the client's ClientKeyExchange
    ; (tls/kex.asm's client-side layout: the scalar, 66 octets at most - P-521's), wiped there and
    ; by ha_tls_forget
    .server_random:     resb 32
    .kex_private:       resb 72
    .quic:              resq 1      ; (M4 step 3) the QUIC span (tls/engine.inc's QS_* layout) of a
                                    ; connection httpasm_tls13_quic_*_init started, in its memory
                                    ; after the validation's room; 0: a record connection. Every
                                    ; routine whose behaviour QUIC changes tests it
endstruc

; -----------------------------------------------------------------------------
; CPU features: the bits of httpasm_cpu_found, httpasm_cpu_features and httpasm_cpu_limit, and
; of the core's ha_cpu. Levels are the x86-64 psABI's; groups are instructions that CPUs of one
; level may or may not have. cpu.inc has the rules (what each level adds, which group needs
; which level, how a routine picks its version).
; -----------------------------------------------------------------------------
HTTPASM_CPU_V2          equ 1 << 0      ; x86-64-v2: SSE3, SSSE3, SSE4.1/4.2, POPCNT, CX16, LAHF
HTTPASM_CPU_V3          equ 1 << 1      ; x86-64-v3: AVX, AVX2, BMI1/2, F16C, FMA, LZCNT, MOVBE
HTTPASM_CPU_V4          equ 1 << 2      ; x86-64-v4: AVX-512 F, BW, CD, DQ, VL
HTTPASM_CPU_AESNI       equ 1 << 8      ; AES-NI
HTTPASM_CPU_CLMUL       equ 1 << 9      ; PCLMULQDQ: carry-less multiplication
HTTPASM_CPU_SHA         equ 1 << 10     ; SHA extensions: SHA-1 and SHA-256 rounds
HTTPASM_CPU_GFNI        equ 1 << 11     ; Galois-field instructions
HTTPASM_CPU_BMI2        equ 1 << 12     ; MULX, SHRX, PDEP, ... (counted with v3)
HTTPASM_CPU_ADX         equ 1 << 13     ; ADCX/ADOX (counted with v3)
HTTPASM_CPU_VAES        equ 1 << 14     ; VAES: AES on YMM (v3) and ZMM (v4)
HTTPASM_CPU_VCLMUL      equ 1 << 15     ; VPCLMULQDQ: carry-less multiplication on YMM and ZMM
HTTPASM_CPU_SHA512      equ 1 << 16     ; SHA512 extensions (VEX encoded: needs v3)
HTTPASM_CPU_IFMA        equ 1 << 17     ; AVX512-IFMA (needs v4)
HTTPASM_CPU_VBMI        equ 1 << 18     ; AVX512-VBMI (needs v4)
HTTPASM_CPU_VBMI2       equ 1 << 19     ; AVX512-VBMI2 (needs v4)

HTTPASM_CPU_ALL         equ HTTPASM_CPU_V2 | HTTPASM_CPU_V3 | HTTPASM_CPU_V4 | HTTPASM_CPU_AESNI | HTTPASM_CPU_CLMUL | HTTPASM_CPU_SHA | HTTPASM_CPU_GFNI | HTTPASM_CPU_BMI2 | HTTPASM_CPU_ADX | HTTPASM_CPU_VAES | HTTPASM_CPU_VCLMUL | HTTPASM_CPU_SHA512 | HTTPASM_CPU_IFMA | HTTPASM_CPU_VBMI | HTTPASM_CPU_VBMI2
; The caps of the levels, as HTTPASM_CPU=v1..v4 sets them: each keeps the groups its level's
; encodings allow (v1: none at all, the pure baseline; v2: the legacy-SSE groups).
HTTPASM_CPU_CAP_V1      equ 0
HTTPASM_CPU_CAP_V2      equ HTTPASM_CPU_V2 | HTTPASM_CPU_AESNI | HTTPASM_CPU_CLMUL | HTTPASM_CPU_SHA | HTTPASM_CPU_GFNI
HTTPASM_CPU_CAP_V3      equ HTTPASM_CPU_CAP_V2 | HTTPASM_CPU_V3 | HTTPASM_CPU_BMI2 | HTTPASM_CPU_ADX | HTTPASM_CPU_VAES | HTTPASM_CPU_VCLMUL | HTTPASM_CPU_SHA512
HTTPASM_CPU_CAP_V4      equ HTTPASM_CPU_CAP_V3 | HTTPASM_CPU_V4 | HTTPASM_CPU_IFMA | HTTPASM_CPU_VBMI | HTTPASM_CPU_VBMI2

; -----------------------------------------------------------------------------
; Content codings (httpasm.h: "Content codings"; M5's client, C5): httpasm_decoder_*.
; -----------------------------------------------------------------------------
HTTPASM_CODING_GZIP             equ 1       ; "gzip", "x-gzip" (RFC 1952)
HTTPASM_CODING_DEFLATE          equ 2       ; "deflate": the ZLIB format (RFC 1950), or raw DEFLATE
HTTPASM_CODING_BR               equ 3       ; "br" (RFC 7932)
HTTPASM_CODING_ZSTD             equ 4       ; "zstd" (RFC 8878, 9659)

; httpasm_decoder_io (32 octets, struct id 106): what one call may read and write, moved on by it.
struc httpasm_decoder_io
    .in:                resq 1  ; const uint8_t *: the next octet to read
    .in_left:           resq 1  ; size_t
    .out:               resq 1  ; uint8_t *: where the next octet goes
    .out_left:          resq 1  ; size_t
endstruc

; httpasm_decoder_decode's answers
HTTPASM_DECODER_INPUT           equ 0       ; every octet of input was taken, and more are wanted
HTTPASM_DECODER_OUTPUT          equ 1       ; the room is full, and there is more
HTTPASM_DECODER_DONE            equ 2       ; the stream is whole
HTTPASM_DECODER_ROOM            equ 3       ; more memory is wanted: httpasm_decoder_wanted, _move
; and its errors, negated
HTTPASM_ERROR_CODING_HEADER     equ 0x4001  ; the format's header does not read
HTTPASM_ERROR_CODING_DATA       equ 0x4002  ; the compressed data do not read
HTTPASM_ERROR_CODING_CHECK      equ 0x4003  ; the octets are not those the check was made over
HTTPASM_ERROR_CODING_WINDOW     equ 0x4004  ; a window larger than the coding allows
HTTPASM_ERROR_CODING_DICTIONARY equ 0x4005  ; a dictionary is asked for: HTTP defines none

%endif
