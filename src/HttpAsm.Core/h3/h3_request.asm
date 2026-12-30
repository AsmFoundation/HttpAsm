; =============================================================================
; h3/h3_request.asm - (M4 step 7b) an HTTP/3 request's field section (as httpasm_qpack_decode gives it) into the
; request view every version shares (httpasm_request), under RFC 9114's rules (4.2, 4.3, 4.4); and the checks on a
; request's trailer section.
;
; HTTP/3's request rules are HTTP/2's (RFC 9114 4.2-4.4 restate RFC 9113 8.2-8.5) and their text is one:
; semantics/request.inc, assembled here as HTTP/3's own copy (version 30), as h2/h2_request.asm assembles HTTP/2's -
; so a request HTTP/2 refuses for a shared rule, HTTP/3 refuses too (no front of either version passes what the other
; would refuse to an HTTP/1.1 hop behind it). Two rules are HTTP/3's alone, assembled into this copy only: a request
; whose :scheme has a mandatory authority ("http", "https") names it, by :authority or Host (RFC9114-4.3.1-4#1), and a
; Host present is not empty (RFC9114-4.3.1-4#2). The answers are httpasm_h2_request's codes (the same rules); every one
; but EXPECT makes the request malformed, H3_MESSAGE_ERROR on its stream (RFC 9114 4.1.2).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "semantics/request.inc"
%include "semantics/response.inc"

HA_REQUEST_RULES                            ; the strings and helpers, this object's own

; int httpasm_h3_request(httpasm_field *fields, uint32_t count, httpasm_request *request, uint32_t flags): semantics/request.inc's
; HA_REQUEST_VIEW says what it checks and fills (version 30, with HTTP/3's two authority rules).
HA_REQUEST_VIEW httpasm_h3_request, 30

; int httpasm_h3_trailers(httpasm_field *fields, uint32_t count): HA_REQUEST_TRAILERS - no pseudo-field in a trailer
; section (RFC9114-4.3-3#3), no connection-specific field (RFC9114-4.2-3#2), names and values as in the header section.
HA_REQUEST_TRAILERS httpasm_h3_trailers

; (M4 step 9) int httpasm_h3_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head): a
; response's field section into the response view (version 30) - semantics/response.inc's HA_RESPONSE_VIEW says what
; it checks and fills - on this object's helpers: the HTTP/3 client's rules, the other version's text too.
HA_RESPONSE_RULES
HA_RESPONSE_VIEW httpasm_h3_response, 30
