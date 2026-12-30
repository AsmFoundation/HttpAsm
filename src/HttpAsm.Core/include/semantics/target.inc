; =============================================================================
; semantics/target.inc - what a request-target may hold beyond a URI's octets, where its reader was told to take it
; (HTTPASM_H1_RAW_TARGETS; the owner's pick of 2026-12-30), as a macro: one text for HTTP/1.1's parser, for the view of
; HTTP/2's and HTTP/3's requests and for the writer of a request that goes on to another server. Two of them that
; differed would be two servers that read one request in two ways, as one browser's link would show.
;
; RFC 3986 has no place for DQUOTE, "<", ">", "\", "^", "`", "{", "|" and "}", nor for a "%" that begins no escape, and
; RFC 9112 3.2 would have such a request answered with 400 (SHOULD), which is what happens without the flag. But the URL
; standard's serializer leaves "|", "{", "}", "^", "`", "\" and a bare "%" in a query as a script wrote them, "|" and a
; bare "%" in a path too, and browsers put them on the wire (Chrome 159 and Firefox 162, 2026-12-28).
;
; An authority holds none of them, wherever it stands: an application reads it as the server's name. So a raw target is in
; origin-form, or an http or https URI, whose authority has a grammar of its own (semantics/authority.inc).
; =============================================================================
%ifndef HTTPASM_SEMANTICS_TARGET_INC
%define HTTPASM_SEMANTICS_TARGET_INC

; -----------------------------------------------------------------------------
; HA_RAW_TARGET_OCTET octet, refuse
;   Falls through where an octet that a URI may not hold as it is (HA_CC_TARGET clear) may stand in a raw target: the visible
;   US-ASCII octets but "#", behind which a URI goes to no server. Jumps to refuse for any other: the controls, SP, DEL and
;   what lies beyond ASCII, one of which one reader could take for the target's end and the next for a part of it.
;   Whether raw targets are taken at all is the caller's to ask, before or behind this.
;
;   octet   a 32-bit register, the octet zero-extended; clobbered.
;   refuse  the label that a refused octet goes to.
;   Flags are clobbered.
; -----------------------------------------------------------------------------
%macro HA_RAW_TARGET_OCTET 2
    cmp     %1, '#'
    je      %2
    sub     %1, 0x21
    cmp     %1, 0x7E - 0x21
    ja      %2
%endmacro

%endif
