; =============================================================================
; fetch.asm - what certificates name, fetched (M3 step 7d): httpasm_resolve, httpasm_fetch and
; httpasm_ocsp_fetch. A CRL distribution point's URI (RFC 5280 4.2.1.13), an authority
; information access' caIssuers or OCSP responder (RFC 5280 4.2.2.1, RFC 9919 4.1): read by
; httpasm_url_read, resolved, judged by the address policy, then one request on one connection of
; the library's own client (client.asm: HTTP/1.1 in the clear), bounded in octets and in time.
;
; Why the policy: the URI comes from a certificate, and anyone can write a certificate. A peer
; that hands over a chain decides which URIs get fetched: without a policy it could make the
; fetcher connect to 127.0.0.1, to a cloud's metadata service at 169.254.169.254, or to a host on
; the private network behind it (a server-side request forgery). So by default only addresses the
; IANA IPv4 Special-Purpose Address Registry (RFC 6890) does not set apart are connected to - the
; globally reachable ones; the options' flags open loopback, link-local and the private ranges
; for deployments (and tests) whose responders live there, and 0.0.0.0/8, multicast and 240/4
; are never connected to (0.0.0.0 reaches the local host on Linux). The address judged is the
; one connected to, after resolution, whatever the name's form ("2130706433", "0x7f.1" and
; "localhost" all resolve to loopback), so neither a name nor a DNS answer talks the policy round;
; a name with several addresses is tried address by address, the refused ones skipped.
;
; Why the bounds: the server at the other end is the certificate's choice too. Its response is
; read into no more than the caller's capacity plus a head's room (httpasm_client_limit), and the
; whole fetch - resolution, connects, request, response - ends by total_ms. Redirects are not
; followed (a 3xx is a status other than 200): each hop would need the policy again, and RFC
; 5280 asks for none. No proxy is used: the fetcher connects to the responder itself.
;
; OCSP over HTTP (RFC 6960 A.1 as RFC 9919 6 profiles it): a request whose whole URL - the URI's
; scheme and authority, its path, a "/", and the request's base64 (RFC 4648 4) with "+", "/" and
; "=" percent-encoded (RFC 3986) - is 255 octets or fewer goes as GET, which caches can answer
; (RFC9919-6-1#2); a longer one, or one to a responder URI with a query (the encoding could not
; follow it), goes as POST with Content-Type: application/ocsp-request.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern getaddrinfo
extern freeaddrinfo
extern ha_clock_ms                      ; client.asm: CLOCK_MONOTONIC in milliseconds
extern ha_char_class                    ; the core's octet classes (semantics/tables.asm)

; The two of ha_char_class's bits fetch_cache tests, as httpasm_core.inc defines them. Copied:
; that file cannot be included beside httpasm.inc, whose externs it repeats (NASM's label-redef,
; an error in this build). FetchTests' Cache-Control rows read tokens and whitespace through
; them, so a change of the core's bits fails there.
HA_CC_TCHAR         equ 0x01            ; RFC 9110 5.6.2 tchar
HA_CC_WS            equ 0x08            ; SP or HTAB

ETIMEDOUT           equ 110
; EMSGSIZE (90): driver.inc's since M4 step 6b (the UDP datapath's)

; struct addrinfo (glibc, x86-64): the fields the resolver reads
AI_FAMILY           equ 4
AI_SOCKTYPE         equ 8
AI_ADDR             equ 24
AI_NEXT             equ 40
ADDRINFO_SIZE       equ 48

FETCH_ADDRESSES     equ 8               ; a name's addresses tried, at most
FETCH_URL_MAX       equ 255             ; RFC 9919 6: an OCSP GET's whole URL, at most
FETCH_NAME_MAX      equ 255             ; a name's octets, at most (DNS's own limit is 253)
; The input a fetch's client may hold beyond the body (httpasm_client_limit): the head and a
; trailer section (each under the default 64 KiB limit), and a read's chunk framing not yet
; decoded. The body's own bound is exact, checked against the capacity after the response.
FETCH_ROOM          equ 2 * HA_H1_DEFAULT_MAX_HEAD + 16384
FETCH_FLAGS         equ HTTPASM_FETCH_ALLOW_LOOPBACK | HTTPASM_FETCH_ALLOW_PRIVATE | HTTPASM_FETCH_ALLOW_LINK_LOCAL | HTTPASM_FETCH_NO_CACHE

section .rodata
align 4
; The address ranges RFC 6890's registry sets apart (as not globally reachable), each as prefix,
; mask (the first octet highest) and the flag that opens it (0: none does). Checked in order; an
; address no range holds is globally reachable, and always allowed.
fetch_ranges:
    dd 0x00000000, 0xFF000000, 0                                ; 0/8 "this network" (RFC 791)
    dd 0x0A000000, 0xFF000000, HTTPASM_FETCH_ALLOW_PRIVATE      ; 10/8 (RFC 1918)
    dd 0x64400000, 0xFFC00000, HTTPASM_FETCH_ALLOW_PRIVATE      ; 100.64/10 shared (RFC 6598)
    dd 0x7F000000, 0xFF000000, HTTPASM_FETCH_ALLOW_LOOPBACK     ; 127/8 loopback (RFC 1122)
    dd 0xA9FE0000, 0xFFFF0000, HTTPASM_FETCH_ALLOW_LINK_LOCAL   ; 169.254/16 (RFC 3927)
    dd 0xAC100000, 0xFFF00000, HTTPASM_FETCH_ALLOW_PRIVATE      ; 172.16/12 (RFC 1918)
    dd 0xC0000000, 0xFFFFFF00, HTTPASM_FETCH_ALLOW_PRIVATE      ; 192.0.0/24 IETF (RFC 6890)
    dd 0xC0000200, 0xFFFFFF00, HTTPASM_FETCH_ALLOW_PRIVATE      ; 192.0.2/24 TEST-NET-1 (RFC 5737)
    dd 0xC0586300, 0xFFFFFF00, HTTPASM_FETCH_ALLOW_PRIVATE      ; 192.88.99/24 6to4 relay (RFC 7526)
    dd 0xC0A80000, 0xFFFF0000, HTTPASM_FETCH_ALLOW_PRIVATE      ; 192.168/16 (RFC 1918)
    dd 0xC6120000, 0xFFFE0000, HTTPASM_FETCH_ALLOW_PRIVATE      ; 198.18/15 benchmarking (RFC 2544)
    dd 0xC6336400, 0xFFFFFF00, HTTPASM_FETCH_ALLOW_PRIVATE      ; 198.51.100/24 TEST-NET-2 (RFC 5737)
    dd 0xCB007100, 0xFFFFFF00, HTTPASM_FETCH_ALLOW_PRIVATE      ; 203.0.113/24 TEST-NET-3 (RFC 5737)
    dd 0xE0000000, 0xF0000000, 0                                ; 224/4 multicast (RFC 5771)
    dd 0xF0000000, 0xF0000000, 0                                ; 240/4 reserved, broadcast (RFC 1112)
FETCH_RANGES equ ($ - fetch_ranges) / 12

fetch_base64:   db "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
fetch_get:      db "GET"
fetch_post:     db "POST"
fetch_content_type:         db "content-type"           ; 12
fetch_ocsp_request:         db "application/ocsp-request" ; 24
fetch_cache_control:        db "cache-control"          ; 13
fetch_pragma:               db "pragma"                 ; 6
fetch_no_cache:             db "no-cache"               ; 8
fetch_no_store:             db "no-store"               ; 8
fetch_max_age:              db "max-age"                ; 7

section .text

; -----------------------------------------------------------------------------
; int httpasm_resolve(void *context, const char *host, uint32_t *addresses, uint32_t capacity)
;   The default resolver: getaddrinfo(host, no service, AF_INET and SOCK_STREAM) - /etc/hosts,
;   then DNS, as nsswitch.conf says - its IPv4 addresses in getaddrinfo's order, each once, at
;   most capacity of them, into addresses (network byte order). Returns their count (0 with
;   capacity 0), or getaddrinfo's EAI_* code (negative) when the name does not resolve. context
;   is unused. Blocks for as long as the resolver's own timeouts allow (resolv.conf's: 5 s a try,
;   2 tries by default): no deadline of the library's reaches into getaddrinfo.
; -----------------------------------------------------------------------------
RV_HINTS    equ 0       ; struct addrinfo (48): AF_INET, SOCK_STREAM
RV_LIST     equ 48      ; struct addrinfo *: getaddrinfo's answer
RV_FRAME    equ 56      ; four pushes + 56 + the return address: aligned for the calls

global httpasm_resolve:function (httpasm_resolve.end - httpasm_resolve)
align 16
httpasm_resolve:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, RV_FRAME
    mov     rbx, rdx                        ; addresses
    mov     r12d, ecx                       ; capacity
    pxor    xmm0, xmm0
    movdqu  [rsp + RV_HINTS], xmm0
    movdqu  [rsp + RV_HINTS + 16], xmm0
    movdqu  [rsp + RV_HINTS + 32], xmm0
    mov     dword [rsp + RV_HINTS + AI_FAMILY], AF_INET
    mov     dword [rsp + RV_HINTS + AI_SOCKTYPE], SOCK_STREAM
    mov     qword [rsp + RV_LIST], 0
    mov     rdi, rsi                        ; the name
    xor     esi, esi                        ; no service: the port is the URI's
    lea     rdx, [rsp + RV_HINTS]
    lea     rcx, [rsp + RV_LIST]
    call    getaddrinfo wrt ..plt
    test    eax, eax
    jnz     .failed
    xor     r13d, r13d                      ; the addresses kept
    mov     r14, [rsp + RV_LIST]
.entry:
    test    r14, r14
    jz      .done
    cmp     r13d, r12d
    jae     .done
    cmp     dword [r14 + AI_FAMILY], AF_INET
    jne     .skip                           ; (the hints ask for AF_INET alone: a guard)
    mov     rax, [r14 + AI_ADDR]
    mov     eax, [rax + 4]                  ; sin_addr: network order
    xor     ecx, ecx
.seen:                                      ; each address once (a name /etc/hosts lists
    cmp     ecx, r13d                       ;  twice, or two records of one address)
    jae     .keep
    cmp     [rbx + rcx * 4], eax
    je      .skip
    inc     ecx
    jmp     .seen
.keep:
    mov     [rbx + r13 * 4], eax
    inc     r13d
.skip:
    mov     r14, [r14 + AI_NEXT]
    jmp     .entry
.done:
    mov     rdi, [rsp + RV_LIST]
    call    freeaddrinfo wrt ..plt
    mov     eax, r13d
    jmp     .out
.failed:
    ; glibc's EAI_* codes are negative; a positive one (another C library's convention) is
    ; negated, so the contract - negative when the name does not resolve - holds either way.
    test    eax, eax
    js      .out
    neg     eax
.out:
    add     rsp, RV_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_fetch_address_allowed(uint32_t address, uint32_t flags)
;   Whether the fetch's policy (this file's header) lets it connect to an address (network
;   order) under the options' flags: 1 or 0. The one judge the fetch itself asks (fetch_allowed
;   is its entry, the same code), public so that a caller can hold its own connections, or a
;   resolver's answers, to the same rule. Clobbers rcx, r8, r9 and the flags. Calls nothing.
; -----------------------------------------------------------------------------
global httpasm_fetch_address_allowed:function (httpasm_fetch_address_allowed.end - httpasm_fetch_address_allowed)
align 16
httpasm_fetch_address_allowed:
    mov     eax, edi
    mov     edx, esi
    jmp     fetch_allowed
.end:

; -----------------------------------------------------------------------------
; fetch_allowed: whether the policy lets a fetch connect to an address (this file's header).
;   In: eax = the address (network order), edx = the options' flags.
;   Out: eax = 1 allowed, 0 refused. Clobbers rcx, r8, r9 and the flags. Calls nothing.
; -----------------------------------------------------------------------------
align 16
fetch_allowed:
    bswap   eax                             ; its first octet highest: prefixes compare as numbers
    lea     r8, [rel fetch_ranges]
    mov     ecx, FETCH_RANGES
.range:
    mov     r9d, eax
    and     r9d, [r8 + 4]
    cmp     r9d, [r8]
    je      .listed
    add     r8, 12
    dec     ecx
    jnz     .range
    mov     eax, 1                          ; in no range: globally reachable
    ret
.listed:
    xor     eax, eax
    test    edx, [r8 + 8]                   ; the flag that opens the range (0: none does)
    setnz   al
    ret

; -----------------------------------------------------------------------------
; fetch_put: one base64 character of an OCSP GET's encoding written at rdi, percent-encoded when
;   RFC 3986 reserves it ("+" as "%2B", "/" as "%2F", the padding "=" as "%3D": RFC 9919 6-2#3),
;   when it fits before r9. In: al = the character, rdi = where, r9 = the room's end.
;   Out: rdi past it and CF clear; CF set when it does not fit (nothing written).
;   Clobbers rcx, rdx and the flags. Calls nothing.
; -----------------------------------------------------------------------------
align 16
fetch_put:
    mov     ecx, '%2B'
    cmp     al, '+'
    je      .encoded
    mov     ecx, '%2F'
    cmp     al, '/'
    je      .encoded
    mov     ecx, '%3D'
    cmp     al, '='
    je      .encoded
    cmp     rdi, r9
    jae     .full
    mov     [rdi], al
    inc     rdi
    clc
    ret
.encoded:
    lea     rdx, [rdi + 3]
    cmp     rdx, r9
    ja      .full
    mov     [rdi], cx                       ; "%" and the first hex digit
    shr     ecx, 16
    mov     [rdi + 2], cl                   ; the second
    add     rdi, 3
    clc
    ret
.full:
    stc
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_fetch(const httpasm_fetch_options *options, const uint8_t *uri, size_t length,
;                       uint8_t *out, size_t capacity, httpasm_fetch_result *result)
;   GET of an http URI: a CRL (a CRL distribution point's), a certificate or a certs-only CMS
;   message (a caIssuers'). The body of a 200 response copied to out; its octets returned. The
;   failures (httpasm.h lists them): -EINVAL, -HTTPASM_ERROR_FETCH_*, -ETIMEDOUT, -EMSGSIZE,
;   httpasm_client_connect's and httpasm_client_send's.
; -----------------------------------------------------------------------------
global httpasm_fetch:function (httpasm_fetch.end - httpasm_fetch)
align 16
httpasm_fetch:
    xor     r10d, r10d                      ; no OCSP request: a plain GET
    xor     r11d, r11d
    jmp     fetch_run
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_ocsp_fetch(const httpasm_fetch_options *options, const uint8_t *uri,
;                            size_t length, const uint8_t *request, size_t request_length,
;                            uint8_t *out, size_t capacity, httpasm_fetch_result *result)
;   An OCSPRequest (httpasm_ocsp_request_write's) sent to a responder's URI as RFC 9919 6 says
;   (this file's header): GET when its whole URL is 255 octets or fewer, POST otherwise. The body
;   of a 200 response copied to out (an OCSPResponse's DER, for httpasm_ocsp_response_read); its
;   octets returned; -EINVAL for a request that is null or empty; httpasm_fetch's failures.
; -----------------------------------------------------------------------------
global httpasm_ocsp_fetch:function (httpasm_ocsp_fetch.end - httpasm_ocsp_fetch)
align 16
httpasm_ocsp_fetch:
    mov     r10, rcx                        ; the request
    mov     r11, r8                         ; its length
    mov     rcx, r9                         ; out
    mov     r8, [rsp + 8]                   ; capacity (the 7th argument)
    mov     r9, [rsp + 16]                  ; result (the 8th)
    test    r10, r10
    jz      .invalid
    test    r11, r11
    jnz     fetch_run
.invalid:
    ; (the result, when there is one, says nothing happened: as fetch_run's own refusals)
    test    r9, r9
    jz      .refused
    xor     eax, eax
    mov     [r9], rax
    mov     qword [r9 + httpasm_fetch_result.max_age], -1
    mov     [r9 + 16], rax
    mov     [r9 + 24], rax
.refused:
    mov     rax, -EINVAL
    ret
.end:

; -----------------------------------------------------------------------------
; fetch_run: httpasm_fetch's and httpasm_ocsp_fetch's body, entered by a jump (their return
;   address on the stack: it returns to their caller).
;   In: rdi = options (or null: the defaults), rsi = the URI, rdx = its length, rcx = out,
;   r8 = capacity, r9 = result (or null), r10 = the OCSP request (0: a plain GET), r11 = its
;   length. Out: rax = the body's octets, or the negated failure.
; -----------------------------------------------------------------------------
FR_URL          equ 0       ; httpasm_url (32)
FR_REQUEST      equ 32      ; httpasm_request (96)
FR_RESPONSE     equ 128     ; httpasm_client_response (96)
FR_FIELDS       equ 224     ; httpasm_field x 3 (96): Content-Type; Cache-Control, Pragma
FR_OPTIONS      equ 320     ; the options, the defaults filled in (32)
FR_RESULT       equ 352     ; the result when the caller passed none (32)
FR_ADDRESSES    equ 384     ; uint32_t x FETCH_ADDRESSES (32)
FR_DEADLINE     equ 416     ; CLOCK_MONOTONIC milliseconds by which the fetch ends
FR_OCSP         equ 424     ; the OCSP request, or 0
FR_OCSP_LENGTH  equ 432
FR_HEAP         equ 440     ; a target built on the heap (free at the end), or 0
FR_RETURN       equ 448     ; the answer, kept across the cleanup's calls
FR_ERROR        equ 456     ; int: the last connect's -errno
FR_COUNT        equ 460     ; uint32_t: the addresses resolved
FR_ALLOWED      equ 464     ; uint32_t: of them, the policy allowed
FR_POST         equ 468     ; uint32_t: 1 when the request goes as POST
FR_LENGTH       equ 472     ; the URI's length
FR_NAME         equ 480     ; the host and its NUL, for the resolver (256)
FR_PEER         equ 736     ; httpasm_address (24): the address each connect is given (2026-12-18:
                            ; httpasm_client_connect takes one; the fetch's own stay IPv4)
FR_TARGET       equ 760     ; a target built here (256), flush against the frame's top: an octet
                            ; past it would land on the saved r15 (the result's pointer), where
                            ; a test sees it, not in padding where none would
FR_FRAME        equ 1016    ; six pushes + 1016 + the return address: aligned for the calls
    times -(FR_TARGET + 256 != FR_FRAME) db 0

align 16
fetch_run:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, FR_FRAME
    mov     r12, rsi                        ; the URI
    mov     [rsp + FR_LENGTH], rdx
    mov     r13, rcx                        ; out
    mov     r14, r8                         ; capacity
    mov     r15, r9                         ; result
    mov     [rsp + FR_OCSP], r10
    mov     [rsp + FR_OCSP_LENGTH], r11
    xor     ebx, ebx                        ; no client yet
    xor     eax, eax
    mov     [rsp + FR_HEAP], rax
    mov     [rsp + FR_ERROR], rax           ; (FR_ERROR and FR_COUNT)
    mov     [rsp + FR_ALLOWED], rax         ; (FR_ALLOWED and FR_POST)
    ; The result: the caller's, or the frame's. Written first, so every answer leaves it whole.
    test    r15, r15
    jnz     .result
    lea     r15, [rsp + FR_RESULT]
.result:
    mov     [r15], rax
    mov     qword [r15 + httpasm_fetch_result.max_age], -1
    mov     [r15 + 16], rax                 ; address, status, port
    mov     [r15 + 24], rax                 ; flags, reserved
    ; The options, copied so that their defaults can be filled in.
    pxor    xmm0, xmm0
    movdqu  [rsp + FR_OPTIONS], xmm0
    movdqu  [rsp + FR_OPTIONS + 16], xmm0
    test    rdi, rdi
    jz      .defaults
    movdqu  xmm0, [rdi]
    movdqu  [rsp + FR_OPTIONS], xmm0
    movdqu  xmm0, [rdi + 16]
    movdqu  [rsp + FR_OPTIONS + 16], xmm0
.defaults:
    ; A flag this library does not know, or the reserved field set, is refused: a caller asking
    ; for something newer must not get a fetch that quietly ignores it.
    test    dword [rsp + FR_OPTIONS + httpasm_fetch_options.flags], ~FETCH_FLAGS
    jnz     .invalid
    cmp     dword [rsp + FR_OPTIONS + httpasm_fetch_options.reserved], 0
    jne     .invalid
    cmp     qword [rsp + FR_OPTIONS + httpasm_fetch_options.resolver], 0
    jne     .resolver_given
    lea     rax, [rel httpasm_resolve]
    mov     [rsp + FR_OPTIONS + httpasm_fetch_options.resolver], rax
.resolver_given:
    cmp     dword [rsp + FR_OPTIONS + httpasm_fetch_options.timeout_ms], 0
    jne     .timeout_given
    mov     dword [rsp + FR_OPTIONS + httpasm_fetch_options.timeout_ms], HTTPASM_FETCH_TIMEOUT_MS
.timeout_given:
    cmp     dword [rsp + FR_OPTIONS + httpasm_fetch_options.total_ms], 0
    jne     .total_given
    mov     dword [rsp + FR_OPTIONS + httpasm_fetch_options.total_ms], HTTPASM_FETCH_TOTAL_MS
.total_given:
    test    r13, r13
    jnz     .room
    test    r14, r14
    jnz     .invalid                        ; room claimed with no out to hold it
.room:
    ; The deadline, from now: the name's resolution, the connects, the request and the
    ; response all end by it.
    call    ha_clock_ms
    mov     ecx, [rsp + FR_OPTIONS + httpasm_fetch_options.total_ms]
    add     rax, rcx
    mov     [rsp + FR_DEADLINE], rax

    ; ---- the URI
    lea     rdi, [rsp + FR_URL]
    mov     rsi, r12
    mov     rdx, [rsp + FR_LENGTH]
    call    httpasm_url_read
    cmp     eax, -2
    je      .unsupported
    test    eax, eax
    jnz     .bad_uri

    ; ---- the request's target
    cmp     qword [rsp + FR_OCSP], 0
    je      .plain_target
    ; OCSP: GET when the whole URL fits RFC 9919 6's 255 octets. Its start - the scheme, "//"
    ; and the authority, as the URI writes them - is what lies before the target in the URI;
    ; the target is the path (or "/" for an empty one), a "/" unless the path ends in one, and
    ; the encoding. A responder URI with a query takes POST: the template appends to the path.
    mov     rsi, [rsp + FR_URL + httpasm_url.target]
    mov     ecx, [rsp + FR_URL + httpasm_url.target_length]
    mov     rdi, rsi
    mov     edx, ecx
.query:
    test    edx, edx
    jz      .no_query
    cmp     byte [rdi], '?'
    je      .post
    inc     rdi
    dec     edx
    jmp     .query
.no_query:
    mov     rax, rsi
    sub     rax, r12                        ; the URL's start
    mov     edx, FETCH_URL_MAX
    sub     rdx, rax
    jbe     .post                           ; (signed: a start of 255 octets or more)
    lea     rdi, [rsp + FR_TARGET]
    lea     r9, [rdi + rdx]                 ; the room's end: the budget's
    test    word [rsp + FR_URL + httpasm_url.flags], HTTPASM_URL_SLASH
    jz      .path
    mov     byte [rdi], '/'                 ; an empty path: "/" (the budget is at least 1)
    inc     rdi
    jmp     .encode
.path:
    mov     rax, rdi
    add     rax, rcx
    cmp     rax, r9
    ja      .post                           ; the path alone passes the budget
    rep     movsb
    cmp     byte [rdi - 1], '/'
    je      .encode                         ; (a target is never empty here: it starts with "/")
    cmp     rdi, r9
    jae     .post
    mov     byte [rdi], '/'
    inc     rdi
.encode:
    ; The request's base64 (RFC 4648 4: the standard alphabet, "=" padding), each character
    ; through fetch_put. r8 the octets left, r10 the next one, r11 the alphabet.
    mov     r10, [rsp + FR_OCSP]
    mov     r8, [rsp + FR_OCSP_LENGTH]
    lea     r11, [rel fetch_base64]
.group:
    cmp     r8, 3
    jb      .tail
    movzx   eax, byte [r10]
    shl     eax, 16
    movzx   edx, byte [r10 + 1]
    shl     edx, 8
    or      eax, edx
    movzx   edx, byte [r10 + 2]
    or      eax, edx                        ; the group's 24 bits
    mov     esi, eax
    shr     eax, 18
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    mov     eax, esi
    shr     eax, 12
    and     eax, 63
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    mov     eax, esi
    shr     eax, 6
    and     eax, 63
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    mov     eax, esi
    and     eax, 63
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    add     r10, 3
    sub     r8, 3
    jmp     .group
.tail:
    test    r8, r8
    jz      .encoded
    movzx   esi, byte [r10]
    shl     esi, 16
    cmp     r8, 2
    jb      .tail_bits
    movzx   edx, byte [r10 + 1]
    shl     edx, 8
    or      esi, edx
.tail_bits:
    mov     eax, esi
    shr     eax, 18
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    mov     eax, esi
    shr     eax, 12
    and     eax, 63
    mov     al, [r11 + rax]
    call    fetch_put
    jc      .post
    mov     al, '='                         ; one octet left: two characters and "=="
    cmp     r8, 2
    jb      .pad
    mov     eax, esi                        ; two: three characters and "="
    shr     eax, 6
    and     eax, 63
    mov     al, [r11 + rax]
.pad:
    call    fetch_put
    jc      .post
    mov     al, '='
    call    fetch_put
    jc      .post
.encoded:
    lea     rax, [rsp + FR_TARGET]
    mov     [rsp + FR_REQUEST + httpasm_request.target], rax
    sub     rdi, rax
    mov     [rsp + FR_REQUEST + httpasm_request.target_length], edi
    jmp     .host

.post:
    mov     dword [rsp + FR_POST], 1
    or      dword [r15 + httpasm_fetch_result.flags], HTTPASM_FETCH_RESULT_POST
.plain_target:
    ; The URI's own path and query - or, for an empty path, "/" before the query (RFC 9112
    ; 3.2.1), built in the frame, or on the heap for a query too long for it.
    mov     rsi, [rsp + FR_URL + httpasm_url.target]
    mov     ecx, [rsp + FR_URL + httpasm_url.target_length]
    test    word [rsp + FR_URL + httpasm_url.flags], HTTPASM_URL_SLASH
    jnz     .slash
    mov     [rsp + FR_REQUEST + httpasm_request.target], rsi
    mov     [rsp + FR_REQUEST + httpasm_request.target_length], ecx
    jmp     .host
.slash:
    lea     rdi, [rsp + FR_TARGET]
    cmp     ecx, 256
    jb      .slash_room                     ; "/" and a query of 255 octets at most: 256, the frame's
    lea     rdi, [rcx + 1]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + FR_HEAP], rax
    mov     rdi, rax
    mov     rsi, [rsp + FR_URL + httpasm_url.target]
    mov     ecx, [rsp + FR_URL + httpasm_url.target_length]
.slash_room:
    mov     [rsp + FR_REQUEST + httpasm_request.target], rdi
    lea     eax, [rcx + 1]
    mov     [rsp + FR_REQUEST + httpasm_request.target_length], eax
    mov     byte [rdi], '/'
    inc     rdi
    rep     movsb

.host:
    ; ---- the host, NUL-terminated for the resolver
    mov     ecx, [rsp + FR_URL + httpasm_url.host_length]
    cmp     ecx, FETCH_NAME_MAX
    ja      .unresolved                     ; longer than any name a resolver takes
    mov     rsi, [rsp + FR_URL + httpasm_url.host]
    lea     rdi, [rsp + FR_NAME]
    rep     movsb
    mov     byte [rdi], 0
    ; ---- Host: the URI's authority octet for octet (RFC 9112 3.2: "identical to that authority
    ; component", the userinfo excluded - httpasm_url_read refused any): from the host to the
    ; target, which begins where the authority ends ("h", "h:8080", "h:080" and "h:" as the URI
    ; wrote them - not rebuilt from the port read, which would drop a ":80" or a leading zero).
    mov     rax, [rsp + FR_URL + httpasm_url.host]
    mov     [rsp + FR_REQUEST + httpasm_request.authority], rax
    mov     rcx, [rsp + FR_URL + httpasm_url.target]
    sub     rcx, rax
    mov     [rsp + FR_REQUEST + httpasm_request.authority_length], ecx

    ; ---- the addresses: the URI's IPv4address, or the resolver's answer for the name
    test    word [rsp + FR_URL + httpasm_url.flags], HTTPASM_URL_IPV4
    jz      .resolve
    mov     eax, [rsp + FR_URL + httpasm_url.address]
    mov     [rsp + FR_ADDRESSES], eax
    mov     dword [rsp + FR_COUNT], 1
    jmp     .resolved
.resolve:
    mov     rdi, [rsp + FR_OPTIONS + httpasm_fetch_options.context]
    lea     rsi, [rsp + FR_NAME]
    lea     rdx, [rsp + FR_ADDRESSES]
    mov     ecx, FETCH_ADDRESSES
    call    [rsp + FR_OPTIONS + httpasm_fetch_options.resolver]
    test    eax, eax
    jle     .unresolved                     ; no address, or the name did not resolve
    mov     ecx, FETCH_ADDRESSES
    cmp     eax, ecx
    cmova   eax, ecx                        ; (a caller's resolver that claims more than its room)
    mov     [rsp + FR_COUNT], eax
    ; The resolution's time counts: a resolver that took it all leaves nothing to connect in.
    call    ha_clock_ms
    cmp     rax, [rsp + FR_DEADLINE]
    jae     .timed_out
.resolved:

    ; ---- the connection: each address in turn, the ones the policy refuses skipped
    xor     ebp, ebp
.address:
    cmp     ebp, [rsp + FR_COUNT]
    jae     .no_connection
    mov     eax, [rsp + FR_ADDRESSES + rbp * 4]
    mov     edx, [rsp + FR_OPTIONS + httpasm_fetch_options.flags]
    call    fetch_allowed
    test    eax, eax
    jz      .next_address
    inc     dword [rsp + FR_ALLOWED]
    mov     eax, [rsp + FR_ADDRESSES + rbp * 4]
    mov     [r15 + httpasm_fetch_result.address], eax
    movzx   eax, word [rsp + FR_URL + httpasm_url.port]
    mov     [r15 + httpasm_fetch_result.port], ax
    ; the connect's timeout: the options', or the time left when that is less
    call    ha_clock_ms
    mov     rdx, [rsp + FR_DEADLINE]
    sub     rdx, rax
    jle     .timed_out
    mov     ecx, [rsp + FR_OPTIONS + httpasm_fetch_options.timeout_ms]
    cmp     rdx, rcx
    cmova   rdx, rcx
    ; The connect takes an httpasm_address (2026-12-18): this address, IPv4 as every one the fetch
    ; resolves or reads, with the URI's port (the scope and the other twelve octets are never read
    ; for IPv4).
    mov     word [rsp + FR_PEER + httpasm_address.family], AF_INET
    movzx   eax, word [rsp + FR_URL + httpasm_url.port]
    mov     [rsp + FR_PEER + httpasm_address.port], ax
    mov     eax, [rsp + FR_ADDRESSES + rbp * 4]
    mov     [rsp + FR_PEER + httpasm_address.address], eax
    lea     rdi, [rsp + FR_PEER]
    mov     esi, edx                        ; the timeout (rdx, above)
    lea     rdx, [rsp + FR_ERROR]
    call    httpasm_client_connect
    test    rax, rax
    jnz     .connected
.next_address:
    inc     ebp
    jmp     .address
.no_connection:
    cmp     dword [rsp + FR_ALLOWED], 0
    je      .refused                        ; every address was one the policy refuses
    movsxd  rax, dword [rsp + FR_ERROR]     ; the last connect's -errno
    jmp     .done
.connected:
    mov     rbx, rax
    ; The client's bounds: the body's room and a head's, and the time left.
    call    ha_clock_ms
    mov     rdx, [rsp + FR_DEADLINE]
    sub     rdx, rax
    jle     .timed_out
    mov     rsi, r14
    add     rsi, FETCH_ROOM
    jnc     .limited
    mov     rsi, -1                         ; (a capacity near 2^64: past it nothing is bounded)
.limited:
    mov     rdi, rbx
    call    httpasm_client_limit

    ; ---- the request: GET, or POST with the OCSP request; Connection: close (one request)
    lea     rdi, [rsp + FR_FIELDS]
    xor     eax, eax
    mov     ecx, 3 * httpasm_field_size
    rep     stosb
    xor     eax, eax                        ; the fields given
    xor     r8d, r8d                        ; the body
    xor     r9d, r9d                        ; its length
    lea     rcx, [rel fetch_get]
    mov     edx, 3
    cmp     dword [rsp + FR_POST], 0
    je      .method
    lea     rcx, [rel fetch_post]
    mov     edx, 4
    lea     rsi, [rel fetch_content_type]
    mov     [rsp + FR_FIELDS + httpasm_field.name], rsi
    mov     dword [rsp + FR_FIELDS + httpasm_field.name_length], 12
    lea     rsi, [rel fetch_ocsp_request]
    mov     [rsp + FR_FIELDS + httpasm_field.value], rsi
    mov     dword [rsp + FR_FIELDS + httpasm_field.value_length], 24
    mov     eax, 1
    mov     r8, [rsp + FR_OCSP]
    mov     r9, [rsp + FR_OCSP_LENGTH]
.method:
    mov     [rsp + FR_REQUEST + httpasm_request.method], rcx
    mov     [rsp + FR_REQUEST + httpasm_request.method_length], edx
    test    dword [rsp + FR_OPTIONS + httpasm_fetch_options.flags], HTTPASM_FETCH_NO_CACHE
    jz      .fields_done
    ; RFC 9919 7.2: a client that met a stale response asks caches to go to the responder
    mov     ecx, eax
    shl     ecx, 5                          ; (httpasm_field_size: 32)
    lea     rsi, [rel fetch_cache_control]
    mov     [rsp + FR_FIELDS + rcx + httpasm_field.name], rsi
    mov     dword [rsp + FR_FIELDS + rcx + httpasm_field.name_length], 13
    lea     rsi, [rel fetch_no_cache]
    mov     [rsp + FR_FIELDS + rcx + httpasm_field.value], rsi
    mov     dword [rsp + FR_FIELDS + rcx + httpasm_field.value_length], 8
    lea     rsi, [rel fetch_pragma]
    mov     [rsp + FR_FIELDS + rcx + 32 + httpasm_field.name], rsi
    mov     dword [rsp + FR_FIELDS + rcx + 32 + httpasm_field.name_length], 6
    lea     rsi, [rel fetch_no_cache]
    mov     [rsp + FR_FIELDS + rcx + 32 + httpasm_field.value], rsi
    mov     dword [rsp + FR_FIELDS + rcx + 32 + httpasm_field.value_length], 8
    add     eax, 2
.fields_done:
    lea     rsi, [rsp + FR_FIELDS]
    mov     [rsp + FR_REQUEST + httpasm_request.fields], rsi
    mov     [rsp + FR_REQUEST + httpasm_request.field_count], eax
    xor     eax, eax
    mov     [rsp + FR_REQUEST + httpasm_request.scheme], rax
    mov     [rsp + FR_REQUEST + httpasm_request.content_length], rax
    mov     [rsp + FR_REQUEST + httpasm_request.scheme_length], eax
    mov     dword [rsp + FR_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    mov     [rsp + FR_REQUEST + httpasm_request.head_length], eax
    mov     [rsp + FR_REQUEST + httpasm_request.method_id], ax
    mov     [rsp + FR_REQUEST + httpasm_request.version], al
    mov     [rsp + FR_REQUEST + httpasm_request.target_form], al
    mov     [rsp + FR_REQUEST + httpasm_request.error], ax
    mov     [rsp + FR_REQUEST + httpasm_request.reserved0], ax
    mov     [rsp + FR_REQUEST + httpasm_request.reserved1], eax
    mov     [rsp + FR_REQUEST + httpasm_request.connection], rax
    mov     rdi, rbx
    lea     rsi, [rsp + FR_REQUEST]
    mov     rdx, r8
    mov     rcx, r9
    lea     r8, [rsp + FR_RESPONSE]
    call    httpasm_client_send
    test    eax, eax
    jz      .answered
    movsxd  rax, eax                        ; an I/O failure, a bound, an invalid response
    jmp     .done
.answered:
    movzx   eax, word [rsp + FR_RESPONSE + httpasm_client_response.head + httpasm_response_head.status]
    mov     [r15 + httpasm_fetch_result.status], ax
    cmp     eax, 200
    jne     .status
    call    fetch_cache
    mov     rcx, [rsp + FR_RESPONSE + httpasm_client_response.body_length]
    cmp     rcx, r14
    ja      .too_large
    mov     [r15 + httpasm_fetch_result.length], rcx
    mov     rax, rcx
    mov     rsi, [rsp + FR_RESPONSE + httpasm_client_response.body]
    mov     rdi, r13
    rep     movsb
    jmp     .done

.invalid:
    mov     rax, -EINVAL
    jmp     .done
.bad_uri:
    mov     rax, -HTTPASM_ERROR_FETCH_URI
    jmp     .done
.unsupported:
    mov     rax, -HTTPASM_ERROR_FETCH_UNSUPPORTED
    jmp     .done
.unresolved:
    mov     rax, -HTTPASM_ERROR_FETCH_RESOLVE
    jmp     .done
.refused:
    mov     rax, -HTTPASM_ERROR_FETCH_REFUSED
    jmp     .done
.status:
    mov     rax, -HTTPASM_ERROR_FETCH_STATUS
    jmp     .done
.timed_out:
    mov     rax, -ETIMEDOUT
    jmp     .done
.too_large:
    mov     rax, -EMSGSIZE
    jmp     .done
.no_memory:
    mov     rax, -ENOMEM
.done:
    ; The cleanup: the connection (its response's octets go with it) and a heap target.
    mov     [rsp + FR_RETURN], rax
    mov     rdi, rbx
    call    httpasm_client_close            ; (null: nothing)
    mov     rdi, [rsp + FR_HEAP]
    call    free wrt ..plt                  ; (null: nothing)
    mov     rax, [rsp + FR_RETURN]
    add     rsp, FR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; fetch_cache: what a 200 response's Cache-Control and Age (RFC 9111 5.2, 5.1) say about keeping
;   its body, into the result: max_age = max-age less Age (0 at least), -1 without max-age;
;   HTTPASM_FETCH_RESULT_NO_STORE and _NO_CACHE for those directives. Guidance only: what a
;   CRL's or an OCSP response's nextUpdate says decides (RFC9919-8.5-1). RFC 9111's own rules:
;   directive names case-insensitive, token or quoted-string arguments; the first max-age
;   counts (4.2.1); one that is no 1*DIGIT makes the response stale (max_age 0: 4.2.1's
;   "encouraged to consider ... stale"); a value past 2^31 is 2^31 (1.2.2); an Age that is no
;   1*DIGIT is ignored (5.1); the first valid Age counts.
;   In: fetch_run's frame one return address up (FR_* at rsp + 8), r15 = the result.
;   Clobbers rax, rcx, rdx, rsi, rdi, r8-r11 and the flags. Calls nothing.
; -----------------------------------------------------------------------------
FC              equ 8                       ; fetch_run's frame, seen from here
align 16
fetch_cache:
    push    rbx
    push    rbp
    push    r12
    push    r13
    mov     rbx, [rsp + 32 + FC + FR_RESPONSE + httpasm_client_response.head + httpasm_response_head.fields]
    mov     ebp, [rsp + 32 + FC + FR_RESPONSE + httpasm_client_response.head + httpasm_response_head.field_count]
    mov     r12, -1                         ; max-age: none yet
    mov     r13, -1                         ; Age: none yet
    lea     r10, [rel ha_char_class]
.field:
    test    ebp, ebp
    jz      .fields_read
    movzx   eax, word [rbx + httpasm_field.id]
    mov     rsi, [rbx + httpasm_field.value]
    mov     edx, [rbx + httpasm_field.value_length]
    lea     r11, [rsi + rdx]                ; the value's end
    cmp     eax, HA_FIELD_AGE
    je      .age
    cmp     eax, HA_FIELD_CACHE_CONTROL
    je      .member
.next_field:
    add     rbx, httpasm_field_size
    dec     ebp
    jmp     .field
.age:
    ; Age = delta-seconds = 1*DIGIT (the parser trimmed the OWS around it)
    test    r13, r13
    jns     .next_field                     ; the first valid one counts
    call    fc_seconds
    jc      .next_field                     ; not 1*DIGIT: ignored
    cmp     rsi, r11
    jne     .next_field                     ; more after the digits: ignored as well
    mov     r13, rax
    jmp     .next_field
.member:
    ; #cache-directive: list members, each token [ "=" ( token / quoted-string ) ], OWS and
    ; empty members between them (RFC 9110 5.6.1)
    cmp     rsi, r11
    jae     .next_field
    movzx   eax, byte [rsi]
    cmp     al, ','
    je      .member_skip
    test    byte [r10 + rax], HA_CC_WS
    jnz     .member_skip
    test    byte [r10 + rax], HA_CC_TCHAR
    jz      .to_comma                       ; no directive here: passed over to the next member
    mov     rdi, rsi                        ; the name's start
.name:
    inc     rsi
    cmp     rsi, r11
    jae     .name_end
    movzx   eax, byte [rsi]
    test    byte [r10 + rax], HA_CC_TCHAR
    jnz     .name
.name_end:
    mov     r8, rsi
    sub     r8, rdi                         ; the name's length
    xor     r9d, r9d                        ; the argument: none (r9 its start, rdx its end)
    xor     edx, edx
    cmp     rsi, r11
    jae     .directive
    cmp     byte [rsi], '='
    jne     .directive
    inc     rsi
    cmp     rsi, r11
    jae     .directive_empty
    cmp     byte [rsi], '"'
    je      .quoted
    mov     r9, rsi                         ; a token
.argument:
    cmp     rsi, r11
    jae     .argument_end
    movzx   eax, byte [rsi]
    test    byte [r10 + rax], HA_CC_TCHAR
    jz      .argument_end
    inc     rsi
    jmp     .argument
.argument_end:
    mov     rdx, rsi
    jmp     .directive
.quoted:
    ; quoted-string: its content, its quoted-pairs ("\" and an octet) taken as they are - a
    ; max-age argument with one is no 1*DIGIT anyway
    inc     rsi
    mov     r9, rsi
.quoted_octet:
    cmp     rsi, r11
    jae     .directive_empty                ; no closing quote: a broken argument
    movzx   eax, byte [rsi]
    cmp     al, '"'
    je      .quoted_end
    inc     rsi
    cmp     al, '\'
    jne     .quoted_octet
    cmp     rsi, r11
    jae     .directive_empty
    inc     rsi
    jmp     .quoted_octet
.quoted_end:
    mov     rdx, rsi
    inc     rsi                             ; past the closing quote
    jmp     .directive
.directive_empty:
    mov     r9, rsi                         ; "=" with no argument (or a broken one): empty,
    mov     rdx, rsi                        ;  which max-age reads as invalid
.directive:
    ; rdi/r8 the name, r9..rdx the argument (r9 0: none); rsi past the member's last octet
    cmp     r8, 7
    jne     .not_max_age
    lea     rcx, [rel fetch_max_age]
    call    fc_name
    jne     .to_comma
    test    r12, r12
    jns     .to_comma                       ; the first max-age counts
    xor     r12d, r12d                      ; invalid unless 1*DIGIT: stale (0)
    test    r9, r9
    jz      .to_comma
    push    rsi
    push    r11
    mov     rsi, r9
    mov     r11, rdx
    call    fc_seconds
    mov     rcx, rsi
    pop     r11
    pop     rsi
    jc      .to_comma
    cmp     rcx, rdx
    jne     .to_comma                       ; more after the digits: invalid, stale
    mov     r12, rax
    jmp     .to_comma
.not_max_age:
    cmp     r8, 8
    jne     .to_comma
    lea     rcx, [rel fetch_no_store]
    call    fc_name
    jne     .not_no_store
    or      dword [r15 + httpasm_fetch_result.flags], HTTPASM_FETCH_RESULT_NO_STORE
    jmp     .to_comma
.not_no_store:
    lea     rcx, [rel fetch_no_cache]
    call    fc_name
    jne     .to_comma
    or      dword [r15 + httpasm_fetch_result.flags], HTTPASM_FETCH_RESULT_NO_CACHE
.to_comma:
    ; the member's rest, to the next "," outside a quoted-string
    cmp     rsi, r11
    jae     .next_field
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     al, ','
    je      .member
    cmp     al, '"'
    jne     .to_comma
.skip_quoted:
    cmp     rsi, r11
    jae     .next_field
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     al, '"'
    je      .to_comma
    cmp     al, '\'
    jne     .skip_quoted
    cmp     rsi, r11
    jae     .next_field
    inc     rsi
    jmp     .skip_quoted
.member_skip:
    inc     rsi
    jmp     .member
.fields_read:
    test    r12, r12
    js      .out                            ; no max-age: -1 stays
    test    r13, r13
    js      .no_age
    sub     r12, r13                        ; less what caches already held it for
    jns     .no_age
    xor     r12d, r12d
.no_age:
    mov     [r15 + httpasm_fetch_result.max_age], r12
.out:
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; fc_name: ZF set when the name at rdi (r8 octets: 7 or 8, the pattern's length) is the
;   lower-case pattern at rcx, case-insensitively: each octet with 0x20 set (the name is tchar
;   octets, and no two tchars but a letter's cases differ only there, so nothing else folds
;   into the pattern's letters or its "-"). Clobbers rax, rcx and the flags.
align 16
fc_name:
    push    rdi
    push    r8
.octet:
    movzx   eax, byte [rdi]
    or      al, 0x20
    cmp     al, [rcx]
    jne     .out                            ; (ZF clear)
    inc     rdi
    inc     rcx
    dec     r8
    jnz     .octet                          ; (ZF set when the last compared equal)
.out:
    pop     r8
    pop     rdi
    ret

; fc_seconds: delta-seconds (RFC 9111 1.2.2) at rsi, before r11: rax = its value, 2^31 at most
;   (a larger one is 2^31: "the greatest integer it can conveniently represent"); rsi past the
;   digits; CF set when no digit is there. Clobbers rax, rcx and the flags (rdx kept).
align 16
fc_seconds:
    push    rdx
    mov     rdx, rsi                        ; the start
    xor     eax, eax
.digit:
    cmp     rsi, r11
    jae     .end
    movzx   ecx, byte [rsi]
    sub     ecx, '0'
    cmp     ecx, 9
    ja      .end
    imul    rax, rax, 10                    ; (at most 2^31 before it: no overflow)
    add     rax, rcx
    mov     ecx, 0x80000000
    cmp     rax, rcx
    cmova   rax, rcx                        ; saturated, however many digits follow
    inc     rsi
    jmp     .digit
.end:
    mov     rcx, rsi
    sub     rcx, rdx                        ; the digits read
    pop     rdx
    cmp     rcx, 1                          ; CF: none
    ret
