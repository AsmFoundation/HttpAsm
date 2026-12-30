; =============================================================================
; h2/h2_request.asm - an HTTP/2 request's header list (as httpasm_hpack_decode gives it) into the
; request view every version shares (httpasm_request), under RFC 9113's rules; and the checks
; on a request's trailer section.
;
; The rules' text is semantics/request.inc (M4 step 7b): HTTP/2 and HTTP/3 share it, each
; assembling its own copy - this file HTTP/2's (version 20), h3/h3_request.asm HTTP/3's - so a
; request one version takes the other cannot refuse for a rule they share. Rules, by section of
; RFC 9113 (any failure makes the request malformed, 8.1.1: a stream error PROTOCOL_ERROR, except
; an unmet expectation, which is answered 417):
;   8.2.1  a field name is a token (RFC 9110 5.1) without upper case; a value holds no CTL but
;          HTAB (the same octet rule HTTP/1.1 applies: shared source) and no whitespace at
;          either end;
;   8.2.2  no connection-specific field (Connection, Keep-Alive, Proxy-Connection,
;          Transfer-Encoding, Upgrade); TE only as "trailers";
;   8.3    pseudo-fields come first, once each, and only the request's four (:status, :protocol
;          and unknown ones are malformed);
;   8.3.1  :method, :scheme and :path are present and not empty; :path is "*" only for OPTIONS
;          and otherwise starts with "/", with the URI octets and percent-encodings HTTP/1.1's
;          request-target allows (a :path HTTP/1.1 would refuse must not pass here, or the two
;          could be played against each other); :authority is uri-host [ ":" port ] by
;          HTTP/1.1's Host grammar (semantics/authority.inc, the same text), so it has no
;          userinfo; a Host field follows that grammar too, and must name the same authority;
;   8.5    CONNECT carries :authority and neither :scheme nor :path; its :authority is the
;          authority-form, with a port of 1 to 65535, as HTTP/1.1's CONNECT target is.
; Content-Length must be 1*DIGIT (repeated only with the same value); that it matches the DATA
; is the engine's check (8.1.1). Expect: 100-continue is flagged, any other expectation is 417.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "h2/h2.inc"
%include "semantics/request.inc"
%include "semantics/response.inc"

HA_REQUEST_RULES                            ; the strings and helpers, this object's own

; int httpasm_h2_request(httpasm_field *fields, uint32_t count, httpasm_request *request, uint32_t flags):
; semantics/request.inc's HA_REQUEST_VIEW says what it checks and fills (version 20).
HA_REQUEST_VIEW httpasm_h2_request, 20

; int httpasm_h2_trailers(httpasm_field *fields, uint32_t count): HA_REQUEST_TRAILERS.
HA_REQUEST_TRAILERS httpasm_h2_trailers

; (M4 step 9) int httpasm_h2_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head): a
; response's field section into the response view (version 20) - semantics/response.inc's HA_RESPONSE_VIEW says what
; it checks and fills - on this object's helpers: the HTTP/2 client's rules, the other version's text too.
HA_RESPONSE_RULES
HA_RESPONSE_VIEW httpasm_h2_response, 20
