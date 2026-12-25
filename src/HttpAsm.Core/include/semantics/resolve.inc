; =============================================================================
; semantics/resolve.inc - (M5's client, C5) a URI reference's parts, and what resolving one against its base left: shared by
; semantics/resolve.asm, which finds and writes them, and semantics/redirect.asm, which judges them.
; =============================================================================
%ifndef HTTPASM_SEMANTICS_RESOLVE_INC
%define HTTPASM_SEMANTICS_RESOLVE_INC

; A URI reference's parts where they lie (ha_uri_split; RFC 3986 3 and 4.1): pointers into it, each part's end beside its start. A
; start of 0: the part is not there, which RFC 3986 5.3 keeps apart from one that is there and empty ("http://a?" has a query).
struc uri_parts
    .text:          resq 1  ; its first octet (whitespace before it passed over): the scheme's, when it has one
    .scheme:        resq 1  ; the scheme's octets, its ":" not counted; 0: a relative reference
    .http:          resq 1  ; 1: the URI it stands for is an http or https one, where a "\" before the query is a "/"
    .authority:     resq 1  ; past the "//", or 0
    .host:          resq 1  ; its host: past its last "@", which ends a user - an earlier one, which should have been encoded,
                            ; is the user's (as httpasm_uri_equal reads it) -, or where the authority begins
    .authority_end: resq 1
    .path:          resq 1  ; (never 0: a path is always there, if only empty)
    .path_end:      resq 1
    .dots:          resq 1  ; 0: the path holds no dot segment, and no "\" that stands for a "/": it can be copied as it is. 1: it
                            ; may (a segment begins with a "." or a "%", or a "\" is there)
    .query:         resq 1  ; past the "?", or 0
    .query_end:     resq 1
    .fragment:      resq 1  ; past the "#", or 0
    .fragment_end:  resq 1
endstruc

; What ha_uri_resolve wrote, as offsets into it. No part but the scheme starts at 0, so 0 says that one is not there.
struc uri_written
    .length:        resq 1
    .scheme:        resq 1  ; its octets: the ":" is at this offset
    .authority:     resq 1  ; past the "//", or 0
    .of_base:       resq 1  ; 1: the authority is the base's, and with it the scheme: the same place
    .user:          resq 1  ; 1: a user stands before its host
    .path:          resq 1  ; where the authority ends, when there is one
    .query:         resq 1  ; past the "?", or 0
    .fragment:      resq 1  ; past the "#", or 0
endstruc

; ha_uri_resolve's flags: what a redirect asks beyond RFC 3986.
URI_FRAGMENT    equ 1       ; a reference without a fragment takes the base's (RFC 9110 10.2.2)
URI_NO_USERINFO equ 2       ; an authority taken from the base goes without its userinfo (RFC 9110 4.2.4)

; The room a result may need for each octet of the two texts, and beside them: an octet no URI holds becomes three ("%20"), and
; two more places can take an octet each - the "/" of a merge with a base without a path (RFC 3986 5.2.3) and the "/." that keeps
; a path of "//" from being read as an authority. (redirect.asm's "/" for an empty path stands in the first one's place.)
URI_ROOM_BASE   equ 4

; HA_URI_SLASH octet, http, no: falls through when the octet (a 32-bit register) ends a segment or starts an authority: "/", or in an
; http or https URI (http, a 64-bit register or a qword in memory, is not 0) a "\"; jumps to no otherwise. Clobbers the flags.
%macro HA_URI_SLASH 3
    cmp     %1, '/'
    je      %%slash
    cmp     %1, '\'
    jne     %3
    cmp     %2, 0
    je      %3
%%slash:
%endmacro

%endif
