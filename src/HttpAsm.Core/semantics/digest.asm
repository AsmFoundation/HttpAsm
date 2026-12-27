; =============================================================================
; semantics/digest.asm - (M5's client, C5) HTTP's 'Digest' authentication, a client's side (RFC 7616): whether a challenge can be
; answered and how strong it is (httpasm_digest_strength, _stale), an authentication session made of a challenge, a user name and a
; password (httpasm_digest_init), the credentials of one request after another in it (httpasm_digest_write), what the server
; proves in return (httpasm_digest_verify), the nonce it names for later (httpasm_digest_next), and which requests belong to
; it (httpasm_digest_covers).
;
;   response = KD( H(A1), unq(nonce) ":" nc ":" unq(cnonce) ":" unq(qop) ":" H(A2) )      KD(secret, data) = H(secret ":" data)
;   A1       = unq(username) ":" unq(realm) ":" passwd                                    (-sess: H(that) ":" nonce ":" cnonce)
;   A2       = Method ":" request-uri                                                     (auth-int: ... ":" H(content))
;
; MD5, SHA-256 and SHA-512-256 (FIPS 180-4's SHA-512/256: the RFC's own example of it, 3.9.2, was made with SHA-512's first half,
; as erratum 4897 says, and curl and lighttpd compute what FIPS says), each also as -sess; qop auth and auth-int, and the form of RFC
; 2069 for a server that offers none; userhash; user names in UTF-8.
;
; A session is one block of the caller's memory (DG below). Everything that does not change from one request to the next is made
; once: the text of the credentials but for its three varying places (the target, the nonce count, the response), and the running
; hash of H(A1) ":" nonce ":", which every response begins with. A request then costs two digests of a few dozen octets each.
; One field changes, the nonce count, by an atomic addition: any number of threads may write credentials in one session at once,
; and each gets a count of its own, which is what lets the server tell a request from a replay of it. A new nonce makes a new session
; (httpasm_digest_next), beside the old one, for those who still use that.
;
; Secrets: the password, H(A1) - who has it needs no password (5.2) -, the running hash, and the user name where userhash hides
; it. No branch and no address depends on them. The password is hashed where the caller has it, copied nowhere; the hashes'
; own frames, registers and contexts are cleared before the session's functions return, and so is what a signal wrote of them on the
; stack meanwhile (ha_auth_scrub); the session itself holds H(A1), and httpasm_digest_wipe ends that.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_auth_param_next          ; int (text, length, offset, httpasm_auth_param *): 1, 0 the end, -1 malformed
extern httpasm_auth_param_value         ; size_t (httpasm_auth_param *, out, capacity): its octets, the quoted-pairs undone
                                        ; (both: semantics/challenge.asm)

; The hashes.
DG_MD5          equ 0
DG_SHA256       equ 1
DG_SHA512_256   equ 2

DG_QOP          equ HTTPASM_DIGEST_AUTH | HTTPASM_DIGEST_AUTH_INT       ; .flags' bits: the qop values offered

DG_LONGEST      equ 1 << 24     ; no challenge, user name or field value has as many octets: offsets stay far below 2^32
DG_CNONCE_MOST  equ 48          ; the random octets a cnonce is made of, at most: 64 characters
DG_PART         equ 2048        ; ha_auth_scrub's step: under a page, so the guard page is met before it is passed
DG_PARTS        equ 5           ; its steps. The hashes' frames reach some 1,700 octets below their caller (SHA-512's v3 schedule); a signal
                                ; that comes there has the kernel write its frame below them: 128 octets left alone, 2,700 of vector registers
                                ; with AVX-512, some 450 more; and .NET's handler, by which its garbage collector stops a thread, copies
                                ; all the registers once more, into the 3,300 below that: 8,300 in all

; -----------------------------------------------------------------------------
; A session. The parts of its text lie behind it, each at an offset from its first octet; the nonce's part is the last, so that a
; new nonce of another length makes a new session of a copy of everything before it.
; -----------------------------------------------------------------------------
struc DG
    .count:         resq 1      ; the nonce counts given out so far (lock xadd): at offset 0, on the caller's 8-octet boundary
    .octets:        resd 1      ; the session's octets, all told: what a wipe wipes
    .flags:         resd 1      ; DG_QOP's bits
    .hash:          resd 1      ; DG_MD5, DG_SHA256, DG_SHA512_256
    .digest:        resd 1      ; its digest's octets: 16 or 32
    .head:          resd 1      ; Digest username="...", realm="...", uri="
    .head_length:   resd 1
    .cnonce:        resd 1      ; , cnonce="...", qop=
    .cnonce_length: resd 1
    .tail:          resd 1      ; "  and what the server gave: , opaque="...", userhash=true
    .tail_length:   resd 1
    .domain:        resd 1      ; the protection space's URIs, as the server listed them; no octet: the whole origin
    .domain_length: resd 1
    .nonce:         resd 1      ; ", algorithm=..., nonce="...", nc=   (without qop: ", ..., response=")
    .nonce_length:  resd 1
    .token:         resd 1      ; the nonce itself in .nonce's part, as it stands between its DQUOTEs
    .token_length:  resd 1
    .client:        resd 1      ; the cnonce itself in .cnonce's part
    .client_length: resd 1
    .prefix:        resb httpasm_sha512_ctx_size    ; the running hash behind H(A1) ":" unq(nonce) ":" (MD5's and SHA-256's
                                                    ; contexts take the first 112 octets)
    .ha1:           resb 64     ; H(A1) in hexadecimal digits: a new nonce's running hash begins with it again
    .text:
endstruc

; What a challenge says (dg_read). The first four are in the order of their ids, HTTPASM_AUTH_PARAM_REALM on.
struc DP
    .realm:         resb httpasm_auth_param_size
    .domain:        resb httpasm_auth_param_size
    .nonce:         resb httpasm_auth_param_size
    .opaque:        resb httpasm_auth_param_size
    .param:         resb httpasm_auth_param_size    ; the one at hand
    .algorithm:     resb 16     ; the algorithm's name as the server spells it
    .algorithm_length: resd 1   ; 0: it names none
    .hash:          resd 1
    .flags:         resd 1      ; DG_QOP's bits, and:
    .seen:          resd 1      ; a bit for each id met
    .offset:        resq 1
    .reserved:      resq 1
endstruc
DP_SESS         equ 0x04
DP_USERHASH     equ 0x08
DP_STALE        equ 0x10

; What the work on one response needs in its caller's frame (dg_answer), 16-aligned.
struc WK
    .context:       resb httpasm_sha512_ctx_size
    .raw:           resb 32     ; out: the response's digest
    .message:       resb 160    ; nc ":" cnonce ":" qop ":" H(A2): 8 + 1 + 64 + 1 + 8 + 1 + 64 octets at most
endstruc

; What the code below counts on: DP is 13 lines of 16 octets, WK's .raw and .message are 12, a session's structure ends on a line.
; (A count of a %rep is a literal, not an equ: tests/coverage/instrument.cs says why. These lines assemble to nothing, or not at all.)
section .rodata
    times -(DP_size != 13 * 16) db 0
    times -(WK_size - WK.raw != 12 * 16) db 0
    times -((DG.text & 15) != 0) db 0

align 16
; The algorithms, a row of 32 octets each: the name in small letters with spaces behind it, its length, the hash, the flags.
%macro DG_ALGORITHM 3
  %strlen %%n %1
    db      %1
    times 16 - %%n db ' '
    dd      %%n, %2, %3, 0
%endmacro
dg_algorithms:
    DG_ALGORITHM "md5", DG_MD5, 0
    DG_ALGORITHM "sha-256", DG_SHA256, 0
    DG_ALGORITHM "sha-512-256", DG_SHA512_256, 0
    DG_ALGORITHM "md5-sess", DG_MD5, DP_SESS
    DG_ALGORITHM "sha-256-sess", DG_SHA256, DP_SESS
    DG_ALGORITHM "sha-512-256-sess", DG_SHA512_256, DP_SESS
dg_algorithms_end:
dg_x16_20:      times 16 db 0x20
dg_x16_9:       times 16 db 9
dg_x16_zero:    times 16 db '0'
dg_x16_letter:  times 16 db 'a' - '0' - 10

; The text's constant octets, each with its length. (Where one is used from its second octet on, the DQUOTE before it is not due.)
%macro DG_TEXT 2+
%1:             db %2
%1_n            equ $ - %1
%endmacro
DG_TEXT dg_t_username,  'Digest username="'
DG_TEXT dg_t_extended,  "Digest username*=UTF-8''"
DG_TEXT dg_t_realm,     '", realm="'
DG_TEXT dg_t_uri,       '", uri="'
DG_TEXT dg_t_algorithm, '", algorithm='
DG_TEXT dg_t_nonce,     '", nonce="'
DG_TEXT dg_t_nc,        '", nc='
DG_TEXT dg_t_response,  '", response="'
DG_TEXT dg_t_cnonce,    ', cnonce="'
DG_TEXT dg_t_qop,       '", qop='
DG_TEXT dg_t_opaque,    '", opaque="'
DG_TEXT dg_t_userhash,  '", userhash=true'
DG_TEXT dg_t_quote,     '"'
DG_TEXT dg_t_colon,     ':'
DG_TEXT dg_t_auth,      ':auth:'
DG_TEXT dg_t_auth_int,  ':auth-int:'
dg_upper_digits: db '0123456789ABCDEF'

; A session's octets apart from the challenge's and the user name's: its structure, the constant ones above, the algorithm's name, a
; hashed user name's digits, a cnonce's characters.
DG_FIXED        equ DG_size + dg_t_extended_n + dg_t_realm_n + dg_t_uri_n + dg_t_algorithm_n + 16 + dg_t_nonce_n + dg_t_response_n \
                    + dg_t_cnonce_n + dg_t_qop_n + dg_t_opaque_n + dg_t_userhash_n + dg_t_quote_n + 64 + 64

section .text

; -----------------------------------------------------------------------------
; Writing. rdi is where the next octet goes, and is left behind what was written.
; -----------------------------------------------------------------------------

; dg_copy: rcx octets of rsi. Clobbers rax, rdx, xmm0; keeps rcx and rsi.
align 16
dg_copy:
    call    ha_copy_short                   ; (keeps every register but rax, rdx, xmm0)
    add     rdi, rcx
    ret

; DG_PUT text [, from]: one of the constant texts above, from its octet `from` on. Clobbers rax, rcx, rdx, rsi, xmm0.
%macro DG_PUT 1-2 0
    lea     rsi, [rel %1 + %2]
    mov     ecx, %1_n - %2
    call    dg_copy
%endmacro

; -----------------------------------------------------------------------------
; dg_put_param: a parameter's value (rsi = its httpasm_auth_param) as it goes between two DQUOTEs: a quoted-string's as it came,
; "unchanged" (RFC 7616 3.3 of the opaque), its quoted-pairs with it; that of a value without quotes with each "\" quoted. So is
; a "\" that quoted nothing, the value's last octet (realm="DOMAIN\"): as it came it would quote the DQUOTE we close with.
; dg_put_quoted: rcx octets of rsi as a quoted-string's (RFC 9110 5.6.4): a "\" before each DQUOTE and each "\".
;   Clobbers rax, rcx, rdx, rsi, xmm0. Twice the octets at most.
; -----------------------------------------------------------------------------
align 16
dg_put_param:
    mov     ecx, [rsi + httpasm_auth_param.value_length]
    test    dword [rsi + httpasm_auth_param.flags], HTTPASM_AUTH_PARAM_QUOTED
    mov     rsi, [rsi + httpasm_auth_param.value]
    jz      dg_put_quoted
    call    dg_copy
    xor     eax, eax                        ; the "\"s it ends with, modulo 2: pairs, and one more or not
.back:
    sub     ecx, 1
    jc      .paired
    cmp     byte [rsi + rcx], '\'
    jne     .paired
    xor     eax, 1
    jmp     .back
.paired:
    test    eax, eax
    jz      .out
    mov     byte [rdi], '\'
    inc     rdi
.out:
    ret

align 16
dg_put_quoted:
    test    rcx, rcx
    jz      .out
.octet:
    movzx   eax, byte [rsi]
    HA_DECLASSIFY rax                       ; it goes out in the clear, as the challenge's came
    inc     rsi
    cmp     al, '"'
    je      .pair
    cmp     al, '\'
    jne     .plain
.pair:
    mov     byte [rdi], '\'
    inc     rdi
.plain:
    mov     [rdi], al
    inc     rdi
    dec     rcx
    jnz     .octet
.out:
    ret

; -----------------------------------------------------------------------------
; dg_put_extended: rcx octets of rsi, UTF-8, as an ext-value's value-chars (RFC 5987 3.2.1, RFC 8187 3.2.1): attr-char as it is,
; every other octet as "%" and two digits. attr-char is a token's characters without "*", "'" and "%".
;   Clobbers rax, rcx, rdx, rsi, r8, r9. Three times the octets at most.
; -----------------------------------------------------------------------------
align 16
dg_put_extended:
    lea     r8, [rel ha_char_class]
    lea     r9, [rel dg_upper_digits]
.octet:
    movzx   eax, byte [rsi]
    HA_DECLASSIFY rax                       ; it goes out in the clear
    inc     rsi
    test    byte [r8 + rax], HA_CC_TCHAR
    jz      .encoded
    cmp     al, '*'
    je      .encoded
    cmp     al, "'"
    je      .encoded
    cmp     al, '%'
    je      .encoded
    mov     [rdi], al
    inc     rdi
    dec     rcx
    jnz     .octet
    ret
.encoded:
    mov     edx, eax
    shr     edx, 4
    and     eax, 15
    mov     dl, [r9 + rdx]
    mov     al, [r9 + rax]
    mov     byte [rdi], '%'
    mov     [rdi + 1], dl
    mov     [rdi + 2], al
    add     rdi, 3
    dec     rcx
    jnz     .octet                          ; (never entered with none: a name that needs this has an octet past US-ASCII)
    ret

; DG_DIGITS: xmm0's 16 octets as their 32 hexadecimal digits in small letters, the first 16 in xmm1, the last in xmm2: a nibble each,
; '0' added to all and 39 more to those past 9 - no branch, no table. Clobbers xmm3.
%macro DG_DIGITS 0
    movdqa  xmm1, xmm0
    psrlw   xmm1, 4
    pand    xmm1, [rel ha_x16_0f]
    pand    xmm0, [rel ha_x16_0f]
    movdqa  xmm2, xmm1
    punpcklbw xmm1, xmm0                    ; the high nibble first
    punpckhbw xmm2, xmm0
    movdqa  xmm3, xmm1
    pcmpgtb xmm3, [rel dg_x16_9]
    pand    xmm3, [rel dg_x16_letter]
    paddb   xmm1, [rel dg_x16_zero]
    paddb   xmm1, xmm3
    movdqa  xmm3, xmm2
    pcmpgtb xmm3, [rel dg_x16_9]
    pand    xmm3, [rel dg_x16_letter]
    paddb   xmm2, [rel dg_x16_zero]
    paddb   xmm2, xmm3
%endmacro

; -----------------------------------------------------------------------------
; dg_hex: a digest of the session's hash (rbx) at rsi as hexadecimal digits in small letters at rdi (RFC 7616 3.2), in constant
; time. Clobbers rcx, rsi, xmm0-xmm3.
; -----------------------------------------------------------------------------
align 16
dg_hex:
    mov     ecx, [rbx + DG.digest]
.sixteen:
    movdqu  xmm0, [rsi]
    DG_DIGITS
    movdqu  [rdi], xmm1
    movdqu  [rdi + 16], xmm2
    add     rsi, 16
    add     rdi, 32
    sub     ecx, 16
    jnz     .sixteen
    ret

; -----------------------------------------------------------------------------
; Hashing by the algorithm in r15d: dg_start and dg_feed (rdi = the context, rsi, rdx = the octets), dg_colon (feeds ":"), dg_end
; (rsi = where the digest goes; the context is wiped). System V's clobbers.
; -----------------------------------------------------------------------------
align 16
dg_start:
    cmp     r15d, DG_SHA256
    jb      .md5
    je      .sha256
    jmp     httpasm_sha512_256_init
.sha256:
    jmp     httpasm_sha256_init
.md5:
    jmp     httpasm_md5_init

align 16
dg_colon:
    lea     rsi, [rel dg_t_colon]
    mov     edx, 1
dg_feed:
    cmp     r15d, DG_SHA256
    jb      .md5
    je      .sha256
    jmp     httpasm_sha512_update
.sha256:
    jmp     httpasm_sha256_update
.md5:
    jmp     httpasm_md5_update

align 16
dg_end:
    cmp     r15d, DG_SHA256
    jb      .md5
    je      .sha256
    jmp     httpasm_sha512_256_final
.sha256:
    jmp     httpasm_sha256_final
.md5:
    jmp     httpasm_md5_final

; -----------------------------------------------------------------------------
; dg_feed_param: a parameter's value as it is meant - RFC 7616 3.3's unq(X) - fed to a hash: the pieces between its quoting slashes.
;   In: rdi = the context, rsi = the httpasm_auth_param, r15d = the hash. System V's clobbers.
; -----------------------------------------------------------------------------
align 16
dg_feed_param:
    push    rbx
    push    rbp
    push    r12
    push    r13
    sub     rsp, 8                          ; rsp 16-aligned for the calls
    mov     rbx, rdi
    mov     rbp, [rsi + httpasm_auth_param.value]           ; the piece's first octet
    mov     r12d, [rsi + httpasm_auth_param.value_length]
    add     r12, rbp                        ; the value's end
    test    dword [rsi + httpasm_auth_param.flags], HTTPASM_AUTH_PARAM_ESCAPED
    jz      .rest
    mov     r13, rbp
.look:
    cmp     r13, r12
    jae     .rest
    cmp     byte [r13], '\'
    je      .slash
    inc     r13
    jmp     .look
.slash:
    lea     rax, [r13 + 1]
    cmp     rax, r12
    jae     .rest                           ; the value's last octet: it quotes nothing
    mov     rdi, rbx
    mov     rsi, rbp
    mov     rdx, r13
    sub     rdx, rbp
    call    dg_feed
    lea     rbp, [r13 + 1]
    add     r13, 2                          ; past what it quotes, which may be a "\" itself
    jmp     .look
.rest:
    mov     rdi, rbx
    mov     rsi, rbp
    mov     rdx, r12
    sub     rdx, rbp
    call    dg_feed
    add     rsp, 8
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_auth_scrub: what a user name, a password and their hashes left where nobody looks after it: in the registers, and on the stack below
; its caller's frame, where SHA-2's message schedule stands - from its last words the whole last block can be computed back - and
; what a signal wrote. httpasm_basic_write ends with this, and so do a session's _init, _write, _verify and _next.
;   Keeps rax, rbx, rbp, r12-r15; clears the other registers, the vector registers and the flags.
;   A signal has the kernel write every register on the stack of the thread it comes to, below what that has in use, and there they
;   stay when its handler is done. So the registers go first, the stack behind them: a signal that comes before this has its frame wiped with the
;   rest, and one that comes later finds nothing. (Until 2026-12-27 the stack went first. The digits of H(A1) stood in xmm2 all
;   that while, and of 100 signals that came while a session was made and used once, 7 left them there. tests/native/residue.c has
;   one come behind every instruction.)
; -----------------------------------------------------------------------------
global ha_auth_scrub:function hidden (ha_auth_scrub.end - ha_auth_scrub)
align 16
ha_auth_scrub:
%assign i 0
%rep 16
    pxor    xmm%[i], xmm%[i]
  %assign i i + 1
%endrep
    xor     ecx, ecx
    xor     esi, esi
    xor     edi, edi
    xor     r8d, r8d
    xor     r9d, r9d
    xor     r10d, r10d
    xor     r11d, r11d
    sub     rsp, 8                          ; 16-aligned
    mov     edx, DG_PARTS
.part:
    sub     rsp, DG_PART
    mov     ecx, DG_PART
.lines:
%assign i 1
%rep 8
    movdqa  [rsp + rcx - 16 * i], xmm0      ; (downwards)
  %assign i i + 1
%endrep
    sub     ecx, 8 * 16
    jnz     .lines
    dec     edx
    jnz     .part
    add     rsp, DG_PART * DG_PARTS + 8
    ret
.end:

; -----------------------------------------------------------------------------
; dg_qop: the options of a qop value (RFC 7616 3.3: "one or more tokens", any others than the two known ones ignored).
;   In: rdi = its httpasm_auth_param. Out: eax = HTTPASM_DIGEST_AUTH and _AUTH_INT, those it names; edx = 1 where it names
;   anything at all. Clobbers rcx, rsi, r8-r11 and the flags.
;   A token's octets are gathered in r8, eight at most kept, letters without their case; the two names have 4 and 8.
; -----------------------------------------------------------------------------
align 16
dg_qop:
    mov     rsi, [rdi + httpasm_auth_param.value]
    mov     ecx, [rdi + httpasm_auth_param.value_length]
    add     rcx, rsi
    mov     r9d, [rdi + httpasm_auth_param.flags]
    and     r9d, HTTPASM_AUTH_PARAM_ESCAPED
    xor     eax, eax
    xor     edx, edx
.token:
    xor     r8d, r8d
    xor     r10d, r10d
.octet:
    cmp     rsi, rcx
    jae     .ends
    movzx   r11d, byte [rsi]
    inc     rsi
    cmp     r11b, '\'
    jne     .meant
    test    r9d, r9d
    jz      .take
    cmp     rsi, rcx
    jae     .take                           ; the last octet: it quotes nothing
    movzx   r11d, byte [rsi]                ; a quoting slash: what follows it counts, another "\" too
    inc     rsi
.meant:
    cmp     r11b, ','
    je      .ends
    cmp     r11b, ' '
    je      .ends
    cmp     r11b, 9
    je      .ends
.take:
    or      r11d, 0x20
    shl     r8, 8
    or      r8, r11
    inc     r10d
    jmp     .octet
.ends:
    test    r10d, r10d
    jz      .judged                         ; between two separators
    mov     edx, 1
    cmp     r10d, 8
    je      .eight
    cmp     r10d, 4
    jne     .judged
    cmp     r8d, 'htua'                     ; "auth", its first octet the highest
    jne     .judged
    or      eax, HTTPASM_DIGEST_AUTH
    jmp     .judged
.eight:
    mov     r11, 'tni-htua'                 ; "auth-int"
    cmp     r8, r11
    jne     .judged
    or      eax, HTTPASM_DIGEST_AUTH_INT
.judged:
    cmp     rsi, rcx
    jb      .token
    ret

; dg_true: eax = 1 when a parameter's value (rdi = its httpasm_auth_param) is "true", whatever its letters' case (RFC 7616 3.3), else
; 0. Clobbers rcx, rdx, rsi, rdi, r8, r9.
align 16
dg_true:
    sub     rsp, 8
    mov     qword [rsp], 0                  ; (behind a shorter value: nothing that was never written is looked at)
    mov     rsi, rsp
    mov     edx, 8
    call    httpasm_auth_param_value
    mov     ecx, [rsp]
    add     rsp, 8
    or      ecx, 0x20202020
    xor     ecx, 'true'
    xor     eax, 4                          ; nothing left of either: those four octets, and no fifth
    or      ecx, eax
    xor     eax, eax
    test    ecx, ecx
    sete    al
    ret

; -----------------------------------------------------------------------------
; dg_read: what a challenge says, and whether it can be answered.
;   In: rdi = the httpasm_challenge, rsi = the DP to fill. Out: eax = 0: no Digest challenge that can be answered - not Digest's, no
;   nonce, an algorithm nobody here knows, a qop that names nothing known, -sess without a qop (its A1 needs a cnonce that would
;   never be sent), a parameter given twice (RFC 9110 11.2: each "MUST only occur once"); 1: with MD5; 2: with a SHA-2.
;   A realm that is missing is an empty one, as curl has it: a server that leaves it out can mean nothing else.
;   A qop that names nothing at all is one that is not there. System V's clobbers.
; -----------------------------------------------------------------------------
align 16
dg_read:
    push    rbx
    push    rbp
    sub     rsp, 8                          ; rsp 16-aligned for the calls
    mov     rbx, rsi
    mov     rbp, rdi
    pxor    xmm0, xmm0
%assign i 0
%rep 13                                     ; all of DP
    movdqu  [rbx + 16 * i], xmm0
  %assign i i + 1
%endrep
    cmp     dword [rbp + httpasm_challenge.id], HTTPASM_AUTH_DIGEST
    jne     .no
    test    dword [rbp + httpasm_challenge.flags], HTTPASM_CHALLENGE_TOKEN68
    jnz     .no
    cmp     dword [rbp + httpasm_challenge.text_length], DG_LONGEST
    jae     .no
.next:
    mov     rdi, [rbp + httpasm_challenge.text]
    mov     esi, [rbp + httpasm_challenge.text_length]
    lea     rdx, [rbx + DP.offset]
    lea     rcx, [rbx + DP.param]
    call    httpasm_auth_param_next
    test    eax, eax
    jz      .whole
    js      .no                             ; (a challenge that no reader made)
    mov     ecx, [rbx + DP.param + httpasm_auth_param.id]
    lea     eax, [rcx - 1]
    cmp     eax, HTTPASM_AUTH_PARAM_USERHASH - 1
    ja      .next                           ; a name that means nothing in a challenge: ignored
    mov     eax, [rbx + DP.seen]
    bts     eax, ecx
    jc      .no
    mov     [rbx + DP.seen], eax
    cmp     ecx, HTTPASM_AUTH_PARAM_OPAQUE
    ja      .said
    shl     ecx, 5                          ; realm, domain, nonce, opaque: kept as they are
    movdqu  xmm0, [rbx + DP.param]
    movdqu  xmm1, [rbx + DP.param + 16]
    movdqu  [rbx + rcx - 32], xmm0
    movdqu  [rbx + rcx - 16], xmm1
    jmp     .next
.said:
    lea     rdi, [rbx + DP.param]
    cmp     ecx, HTTPASM_AUTH_PARAM_QOP
    je      .qop
    cmp     ecx, HTTPASM_AUTH_PARAM_ALGORITHM
    je      .algorithm
    cmp     ecx, HTTPASM_AUTH_PARAM_CHARSET
    je      .next                           ; "UTF-8" is what a caller gives whatever it says (httpasm.h)
    cmp     ecx, HTTPASM_AUTH_PARAM_STALE
    je      .stale
    call    dg_true
    neg     eax
    and     eax, DP_USERHASH
    or      [rbx + DP.flags], eax
    jmp     .next
.stale:
    call    dg_true
    neg     eax
    and     eax, DP_STALE
    or      [rbx + DP.flags], eax
    jmp     .next
.qop:
    call    dg_qop
    or      [rbx + DP.flags], eax
    cmp     eax, edx
    jae     .next                           ; one that is known, or none at all
    jmp     .no
.algorithm:
    lea     rsi, [rbx + DP.algorithm]
    mov     edx, 16
    call    httpasm_auth_param_value
    movdqu  xmm0, [rbx + DP.algorithm]      ; zeros behind it: spaces with 0x20 set, as in the rows
    por     xmm0, [rel dg_x16_20]
    lea     rdx, [rel dg_algorithms]
    lea     rsi, [rel dg_algorithms_end]
.row:
    movdqa  xmm1, [rdx]
    pcmpeqb xmm1, xmm0
    pmovmskb ecx, xmm1
    cmp     ecx, 0xFFFF
    jne     .next_row
    cmp     eax, [rdx + 16]
    je      .known
.next_row:
    add     rdx, 32
    cmp     rdx, rsi
    jb      .row
    jmp     .no
.known:
    mov     [rbx + DP.algorithm_length], eax
    mov     eax, [rdx + 20]
    mov     [rbx + DP.hash], eax
    mov     eax, [rdx + 24]
    or      [rbx + DP.flags], eax
    jmp     .next
.whole:
    test    dword [rbx + DP.seen], 1 << HTTPASM_AUTH_PARAM_NONCE
    jz      .no
    mov     ecx, [rbx + DP.flags]
    test    ecx, DP_SESS
    jz      .answerable
    test    ecx, DG_QOP
    jz      .no
.answerable:
    xor     eax, eax
    cmp     dword [rbx + DP.hash], DG_MD5
    setne   al
    inc     eax
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; int httpasm_digest_strength(const httpasm_challenge *challenge)
;   Whether a Digest challenge can be answered, and with what (httpasm.h). Out: eax = 0, 1 (MD5) or 2 (a SHA-2).
; -----------------------------------------------------------------------------
global httpasm_digest_strength:function (httpasm_digest_strength.end - httpasm_digest_strength)
align 16
httpasm_digest_strength:
    sub     rsp, DP_size + 8                ; rsp 16-aligned for the call
    mov     rsi, rsp
    call    dg_read
    add     rsp, DP_size + 8
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_digest_stale(const httpasm_challenge *challenge)
;   Whether a challenge that can be answered refuses the nonce alone, not the user (httpasm.h). Out: eax = 1 or 0.
; -----------------------------------------------------------------------------
global httpasm_digest_stale:function (httpasm_digest_stale.end - httpasm_digest_stale)
align 16
httpasm_digest_stale:
    sub     rsp, DP_size + 8
    mov     rsi, rsp
    call    dg_read
    test    eax, eax
    jz      .out
    mov     eax, [rsp + DP.flags]
    and     eax, DP_STALE
    shr     eax, 4
.out:
    add     rsp, DP_size + 8
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_digest_size(const httpasm_challenge *challenge, size_t user_length)
;   The octets a session of this challenge and a user name of that many octets may take (httpasm.h), at most: each octet of the challenge
;   goes into it once, twice where it has to be quoted; each of the user name once, or three times as "%XX".
;   Out: rax; SIZE_MAX where either has 16 MiB or more. Clobbers rcx.
; -----------------------------------------------------------------------------
global httpasm_digest_size:function (httpasm_digest_size.end - httpasm_digest_size)
align 16
httpasm_digest_size:
    mov     eax, [rdi + httpasm_challenge.text_length]
    mov     rcx, rax
    or      rcx, rsi
    shr     rcx, 24
    jnz     .too_long
    lea     rcx, [rsi + rsi * 2]
    lea     rax, [rcx + rax * 2 + DG_FIXED]
    ret
.too_long:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; dg_nonce: a session's last part and its running hash, for a nonce: what follows ".nonce" has the text up to it already.
;   In: rbx = the session (.ha1, .digest, .flags and .nonce set), rdi = where the nonce goes, rsi = its httpasm_auth_param, r15d = the
;   hash. Sets .token, .nonce_length, .octets, .prefix. System V's clobbers.
; -----------------------------------------------------------------------------
align 16
dg_nonce:
    push    r12                             ; rsp 16-aligned for the calls
    mov     r12, rsi
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.token], eax
    call    dg_put_param
    mov     rax, rdi
    sub     rax, rbx
    sub     eax, [rbx + DG.token]
    mov     [rbx + DG.token_length], eax
    test    dword [rbx + DG.flags], DG_QOP
    jz      .without_qop
    DG_PUT  dg_t_nc
    jmp     .text_made
.without_qop:
    DG_PUT  dg_t_response
.text_made:
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.octets], eax
    sub     eax, [rbx + DG.nonce]
    mov     [rbx + DG.nonce_length], eax
    lea     rdi, [rbx + DG.prefix]
    call    dg_start
    lea     rdi, [rbx + DG.prefix]
    lea     rsi, [rbx + DG.ha1]
    mov     edx, [rbx + DG.digest]
    add     edx, edx
    call    dg_feed
    lea     rdi, [rbx + DG.prefix]
    call    dg_colon
    lea     rdi, [rbx + DG.prefix]
    mov     rsi, r12
    call    dg_feed_param
    lea     rdi, [rbx + DG.prefix]
    call    dg_colon
    pop     r12
    ret

; -----------------------------------------------------------------------------
; int httpasm_digest_init(httpasm_digest *digest, size_t size, const httpasm_challenge *challenge, const uint8_t *user,
;                         size_t user_length, const uint8_t *password, size_t password_length, const uint8_t *random,
;                         size_t random_length)
;   Makes an authentication session (RFC 7616 3.6) of a challenge, a user name and a password in the caller's memory (httpasm.h).
;   Out: eax = 0; or -HTTPASM_ERROR_AUTH_CHALLENGE, _USER or _MEMORY, the memory then untouched.
;   rbx = the session, rbp = the challenge, r12 = the user name, r13 = its octets, r14 = the text's cursor between calls, r15d = the
;   hash. Three arguments are on the stack.
; -----------------------------------------------------------------------------
IN_READ     equ 0                           ; what the challenge says (DP)
IN_CONTEXT  equ IN_READ + DP_size           ; a running hash
IN_RAW      equ IN_CONTEXT + httpasm_sha512_ctx_size    ; a digest
IN_SIZE     equ IN_RAW + 32
IN_PASSWORD equ IN_SIZE + 8
IN_FRAME    equ IN_PASSWORD + 8 + 8         ; six pushes + this: rsp 16-aligned for the calls and movdqa
IN_ARGUMENTS equ IN_FRAME + 6 * 8 + 8       ; the first argument on the stack
global httpasm_digest_init:function (httpasm_digest_init.end - httpasm_digest_init)
align 16
httpasm_digest_init:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, IN_FRAME
    mov     rbx, rdi
    mov     rbp, rdx
    mov     r12, rcx
    mov     r13, r8
    mov     [rsp + IN_SIZE], rsi
    mov     [rsp + IN_PASSWORD], r9
    mov     rdi, rdx
    lea     rsi, [rsp + IN_READ]
    call    dg_read
    test    eax, eax
    jz      .bad_challenge
    mov     rax, r13
    shr     rax, 24
    jnz     .bad_user
    cmp     qword [rsp + IN_ARGUMENTS + 16], HTTPASM_DIGEST_RANDOM
    jb      .bad_memory
    mov     rdi, rbp
    mov     rsi, r13
    call    httpasm_digest_size
    cmp     rax, [rsp + IN_SIZE]
    ja      .bad_memory
    mov     rsi, r12
    mov     rcx, r13
    mov     r8d, ':'
    call    ha_auth_refused
    HA_DECLASSIFY rax                       ; a user name that cannot be sent: its owner is told so
    test    eax, eax
    jnz     .bad_user
    ; The structure: every other field of it is written below.
    xor     eax, eax
    mov     [rbx + DG.count], rax
    mov     [rbx + DG.domain_length], eax   ; (a proxy's challenge writes none)
    mov     eax, [rsp + IN_READ + DP.flags]
    and     eax, DG_QOP
    mov     [rbx + DG.flags], eax
    mov     r15d, [rsp + IN_READ + DP.hash]
    mov     [rbx + DG.hash], r15d
    mov     ecx, 32
    mov     eax, 16
    test    r15d, r15d
    cmovnz  eax, ecx
    mov     [rbx + DG.digest], eax

    ; Digest username="...", realm="...", uri="
    lea     rdi, [rbx + DG.text]
    mov     dword [rbx + DG.head], DG.text
    test    dword [rsp + IN_READ + DP.flags], DP_USERHASH
    jnz     .hashed_user
    ; A name past US-ASCII goes in the extended notation (4). The two forms look different on the wire: which it is, is no secret.
    xor     eax, eax
    mov     rcx, r13
.any:
    test    rcx, rcx
    jz      .any_known
    or      al, [r12 + rcx - 1]
    dec     rcx
    jmp     .any
.any_known:
    and     eax, 0x80
    HA_DECLASSIFY rax
    test    eax, eax
    jnz     .extended_user
    DG_PUT  dg_t_username
    mov     rsi, r12
    mov     rcx, r13
    call    dg_put_quoted
    DG_PUT  dg_t_realm
    jmp     .realm
.extended_user:
    DG_PUT  dg_t_extended
    mov     rsi, r12
    mov     rcx, r13
    call    dg_put_extended
    DG_PUT  dg_t_realm, 1
    jmp     .realm
.hashed_user:
    ; username = H( unq(username) ":" unq(realm) ) (3.4.4)
    DG_PUT  dg_t_username
    mov     r14, rdi
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_start
    lea     rdi, [rsp + IN_CONTEXT]
    mov     rsi, r12
    mov     rdx, r13
    call    dg_feed
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_colon
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_READ + DP.realm]
    call    dg_feed_param
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_RAW]
    call    dg_end
    mov     rdi, r14
    lea     rsi, [rsp + IN_RAW]
    call    dg_hex
    DG_PUT  dg_t_realm
.realm:
    lea     rsi, [rsp + IN_READ + DP.realm]
    call    dg_put_param
    DG_PUT  dg_t_uri
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.cnonce], eax          ; one part ends where the next begins
    sub     eax, DG.text
    mov     [rbx + DG.head_length], eax

    ; , cnonce="...", qop=
    DG_PUT  dg_t_cnonce
    mov     r14, rdi
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.client], eax
    mov     rcx, [rsp + IN_ARGUMENTS + 16]
    mov     eax, DG_CNONCE_MOST
    cmp     rcx, rax
    cmova   rcx, rax
    lea     eax, [rcx + 2]
    imul    eax, eax, 0xAB
    shr     eax, 9                          ; / 3, exact below 128: the characters' groups
    lea     rdi, [r14 + rax * 4]
    sub     rdi, rcx                        ; the octets at the end of the characters' room
    mov     rsi, [rsp + IN_ARGUMENTS + 8]
    call    ha_copy_short                   ; (keeps rcx)
    mov     rdi, r14
    mov     rsi, rcx
    call    ha_base64_in_place
    mov     [rbx + DG.client_length], eax
    lea     rdi, [r14 + rax]
    DG_PUT  dg_t_qop
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.tail], eax
    sub     eax, [rbx + DG.cnonce]
    mov     [rbx + DG.cnonce_length], eax

    ; "  , opaque="..."  , userhash=true
    test    dword [rsp + IN_READ + DP.seen], 1 << HTTPASM_AUTH_PARAM_OPAQUE
    jz      .no_opaque
    DG_PUT  dg_t_opaque
    lea     rsi, [rsp + IN_READ + DP.opaque]
    call    dg_put_param
.no_opaque:
    test    dword [rsp + IN_READ + DP.flags], DP_USERHASH
    jnz     .userhash
    DG_PUT  dg_t_quote
    jmp     .tail_made
.userhash:
    DG_PUT  dg_t_userhash
.tail_made:
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.domain], eax
    sub     eax, [rbx + DG.tail]
    mov     [rbx + DG.tail_length], eax

    ; The protection space's URIs. A proxy's challenge has none that count (3.3).
    test    dword [rbp + httpasm_challenge.flags], HTTPASM_CHALLENGE_PROXY
    jnz     .domain_made
    mov     r14, rdi
    mov     rsi, rdi
    lea     rdi, [rsp + IN_READ + DP.domain]
    mov     edx, [rdi + httpasm_auth_param.value_length]
    call    httpasm_auth_param_value
    mov     [rbx + DG.domain_length], eax
    lea     rdi, [r14 + rax]
.domain_made:
    mov     r14, rdi

    ; H(A1), over the password where its caller has it.
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_start
    lea     rdi, [rsp + IN_CONTEXT]
    mov     rsi, r12
    mov     rdx, r13
    call    dg_feed
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_colon
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_READ + DP.realm]
    call    dg_feed_param
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_colon
    lea     rdi, [rsp + IN_CONTEXT]
    mov     rsi, [rsp + IN_PASSWORD]
    mov     rdx, [rsp + IN_ARGUMENTS]
    call    dg_feed
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_RAW]
    call    dg_end
    lea     rdi, [rbx + DG.ha1]
    lea     rsi, [rsp + IN_RAW]
    call    dg_hex
    test    dword [rsp + IN_READ + DP.flags], DP_SESS
    jz      .ha1_made
    ; -sess: H( H(user ":" realm ":" password) ":" nonce ":" cnonce ), with the challenge's nonce and the session's first
    ; cnonce for as long as the session lasts (3.4.2: "nonce-prime", "cnonce-prime"). Its later requests have the same cnonce, so a
    ; server that takes theirs, as many do, computes the same.
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_start
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rbx + DG.ha1]
    mov     edx, [rbx + DG.digest]
    add     edx, edx
    call    dg_feed
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_colon
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_READ + DP.nonce]
    call    dg_feed_param
    lea     rdi, [rsp + IN_CONTEXT]
    call    dg_colon
    lea     rdi, [rsp + IN_CONTEXT]
    mov     esi, [rbx + DG.client]
    add     rsi, rbx
    mov     edx, [rbx + DG.client_length]
    call    dg_feed
    lea     rdi, [rsp + IN_CONTEXT]
    lea     rsi, [rsp + IN_RAW]
    call    dg_end
    lea     rdi, [rbx + DG.ha1]
    lea     rsi, [rsp + IN_RAW]
    call    dg_hex
.ha1_made:
    pxor    xmm0, xmm0
    movdqa  [rsp + IN_RAW], xmm0
    movdqa  [rsp + IN_RAW + 16], xmm0

    ; ", algorithm=..., nonce="...", nc=    (the algorithm only where the server named one, and in its spelling: 3.4)
    mov     rdi, r14
    mov     rax, rdi
    sub     rax, rbx
    mov     [rbx + DG.nonce], eax
    mov     r14d, [rsp + IN_READ + DP.algorithm_length]
    test    r14d, r14d
    jz      .no_algorithm
    DG_PUT  dg_t_algorithm
    lea     rsi, [rsp + IN_READ + DP.algorithm]
    mov     ecx, r14d
    call    dg_copy
    DG_PUT  dg_t_nonce, 1
    jmp     .nonce
.no_algorithm:
    DG_PUT  dg_t_nonce
.nonce:
    lea     rsi, [rsp + IN_READ + DP.nonce]
    call    dg_nonce
    call    ha_auth_scrub
    xor     eax, eax
    jmp     .out
.bad_challenge:
    mov     eax, -HTTPASM_ERROR_AUTH_CHALLENGE
    jmp     .out
.bad_user:
    mov     eax, -HTTPASM_ERROR_AUTH_USER
    call    ha_auth_scrub                   ; what the look at the name left of it
    jmp     .out
.bad_memory:
    mov     eax, -HTTPASM_ERROR_AUTH_MEMORY
.out:
    add     rsp, IN_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_digest_wipe(httpasm_digest *digest)
;   Zeros over the whole session (httpasm.h). Clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
global httpasm_digest_wipe:function (httpasm_digest_wipe.end - httpasm_digest_wipe)
align 16
httpasm_digest_wipe:
    mov     ecx, [rdi + DG.octets]
    xor     eax, eax
    rep     stosb
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_digest_qop(const httpasm_digest *digest)
;   The qualities of protection the server offers (httpasm.h). Out: eax.
; -----------------------------------------------------------------------------
global httpasm_digest_qop:function (httpasm_digest_qop.end - httpasm_digest_qop)
align 16
httpasm_digest_qop:
    mov     eax, [rdi + DG.flags]           ; (DG_QOP's bits are all it has)
    ret
.end:

; dg_length: the octets of a request's credentials. In: rdi = the session, eax = the qop (0, HTTPASM_DIGEST_AUTH, _AUTH_INT), rsi = the
; target's octets. Out: rax. Clobbers rcx, rsi.
align 16
dg_length:
    mov     ecx, [rdi + DG.head_length]
    add     rsi, rcx
    mov     ecx, [rdi + DG.nonce_length]
    add     rsi, rcx
    mov     ecx, [rdi + DG.tail_length]
    add     rsi, rcx
    mov     ecx, [rdi + DG.digest]
    lea     rsi, [rsi + rcx * 2]
    test    eax, eax
    jz      .out
    mov     ecx, [rdi + DG.cnonce_length]
    add     rsi, rcx
    lea     rsi, [rsi + rax * 4 + 8 + dg_t_response_n - 1]  ; four octets of "auth", eight of "auth-int"; nc's eight digits
.out:
    mov     rax, rsi
    ret

; -----------------------------------------------------------------------------
; size_t httpasm_digest_text_length(const httpasm_digest *digest, size_t target_length)
;   The most octets httpasm_digest_write writes for a target of that many (httpasm.h). Out: rax.
; -----------------------------------------------------------------------------
global httpasm_digest_text_length:function (httpasm_digest_text_length.end - httpasm_digest_text_length)
align 16
httpasm_digest_text_length:
    mov     eax, [rdi + DG.flags]
    mov     ecx, eax
    and     ecx, HTTPASM_DIGEST_AUTH_INT
    cmovnz  eax, ecx                        ; the longer of the two, where it is offered
    jmp     dg_length
.end:

; -----------------------------------------------------------------------------
; dg_answer: the digest that answers one request, or that a server proves itself by (RFC 7616 3.4.1, 3.5): KD(H(A1), ...).
;   In: rbx = the session, rbp = the httpasm_digest_request (.target; .content with auth-int; .count with a qop), rdi = a WK, 16-aligned,
;   rsi, rdx = the method (none for the server's: "A2 = ":" request-uri"), r14d = the qop, r15d = the hash.
;   Out: WK.raw = the digest; WK.message: the count's eight digits first, with a qop. System V's clobbers.
;   What it hashes last is the count, the cnonce, the qop and H(A2), all public: H(A1) went into the session's running hash,
;   but for what that keeps of it in its buffer (a SHA-512/256's block is longer than what precedes the count).
; -----------------------------------------------------------------------------
AN_LENGTH   equ 0
AN_FRAME    equ 8                           ; two pushes + 8: rsp 16-aligned for the calls
align 16
dg_answer:
    push    r12
    push    r13
    sub     rsp, AN_FRAME
    mov     r12, rdi
    mov     r13, rsi
    mov     [rsp + AN_LENGTH], rdx
    ; H(A2)
    call    dg_start
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, [rsp + AN_LENGTH]
    call    dg_feed
    mov     rdi, r12
    call    dg_colon
    mov     rdi, r12
    mov     rsi, [rbp + httpasm_digest_request.target]
    mov     edx, [rbp + httpasm_digest_request.target_length]
    call    dg_feed
    cmp     r14d, HTTPASM_DIGEST_AUTH_INT
    jne     .a2
    mov     rdi, r12
    call    dg_colon
    lea     rdi, [r12 + WK.message]
    mov     rsi, [rbp + httpasm_digest_request.content]
    call    dg_hex
    mov     rdi, r12
    lea     rsi, [r12 + WK.message]
    mov     edx, [rbx + DG.digest]
    add     edx, edx
    call    dg_feed
.a2:
    mov     rdi, r12
    lea     rsi, [r12 + WK.raw]
    call    dg_end
    ; nc ":" cnonce ":" qop ":" H(A2); without a qop H(A2) alone
    lea     rdi, [r12 + WK.message]
    test    r14d, r14d
    jz      .last
    mov     eax, [rbp + httpasm_digest_request.count]
    bswap   eax
    movd    xmm0, eax
    DG_DIGITS
    movq    [rdi], xmm1
    mov     byte [rdi + 8], ':'
    add     rdi, 9
    mov     esi, [rbx + DG.client]
    add     rsi, rbx
    mov     ecx, [rbx + DG.client_length]
    call    dg_copy
    cmp     r14d, HTTPASM_DIGEST_AUTH_INT
    je      .integrity
    DG_PUT  dg_t_auth
    jmp     .last
.integrity:
    DG_PUT  dg_t_auth_int
.last:
    lea     rsi, [r12 + WK.raw]
    call    dg_hex
    mov     r13, rdi                        ; the message's end
%assign i 0
%rep 13                                     ; httpasm_sha512_ctx's 208 octets
    movdqu  xmm0, [rbx + DG.prefix + 16 * i]
    movdqa  [r12 + WK.context + 16 * i], xmm0
  %assign i i + 1
%endrep
    mov     rdi, r12
    lea     rsi, [r12 + WK.message]
    mov     rdx, r13
    sub     rdx, rsi
    call    dg_feed
    mov     rdi, r12
    lea     rsi, [r12 + WK.raw]
    call    dg_end
    add     rsp, AN_FRAME
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_digest_write(httpasm_digest *digest, httpasm_digest_request *request, uint8_t *out, size_t capacity)
;   The value of an Authorization or Proxy-Authorization field for one request (httpasm.h).
;   Out: rax = its octets; 0: more than capacity, nothing written and no count used; or -HTTPASM_ERROR_TARGET, _AUTH_CONTENT or
;   _AUTH_COUNT, as little done. Any number of threads may be in here with one session.
;   rbx = the session, rbp = the request, r12 = out, r13 = the capacity, then the text's length, r14d = the qop, r15d = the hash.
; -----------------------------------------------------------------------------
WR_FRAME    equ WK_size + 8                 ; six pushes + this: rsp 16-aligned
global httpasm_digest_write:function (httpasm_digest_write.end - httpasm_digest_write)
align 16
httpasm_digest_write:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, WR_FRAME
    mov     rbx, rdi
    mov     rbp, rsi
    mov     r12, rdx
    mov     r13, rcx
    mov     r15d, [rbx + DG.hash]
    ; "uri" must agree with the request-target (3.4.6), and it goes between DQUOTEs: no octet that no target holds.
    mov     rsi, [rbp + httpasm_digest_request.target]
    mov     ecx, [rbp + httpasm_digest_request.target_length]
    lea     rdx, [rel ha_char_class]
    test    rcx, rcx
    jz      .bad_target
.octet:
    movzx   eax, byte [rsi + rcx - 1]
    test    byte [rdx + rax], HA_CC_TARGET
    jz      .bad_target
    dec     rcx
    jnz     .octet
    ; The qop: auth-int where the caller has the content's digest and the server takes it; else auth.
    mov     r14d, [rbx + DG.flags]
    test    r14d, HTTPASM_DIGEST_AUTH_INT
    jz      .chosen                         ; auth, or none
    and     r14d, HTTPASM_DIGEST_AUTH
    cmp     qword [rbp + httpasm_digest_request.content], 0
    je      .no_content
    mov     r14d, HTTPASM_DIGEST_AUTH_INT
    jmp     .chosen
.no_content:
    test    r14d, r14d
    jz      .bad_content                    ; it takes nothing but auth-int
.chosen:
    mov     rdi, rbx
    mov     eax, r14d
    mov     esi, [rbp + httpasm_digest_request.target_length]
    call    dg_length
    cmp     rax, r13
    ja      .short
    mov     r13, rax
    ; The count: "the number of requests (including the current request) that the client has sent with the nonce value" (3.4).
    xor     eax, eax
    test    r14d, r14d
    jz      .counted
    mov     eax, 1
    lock xadd [rbx + DG.count], rax
    inc     rax
    mov     rcx, rax
    shr     rcx, 32
    jnz     .bad_count                      ; past eight digits: the count goes on behind them, and never comes round
.counted:
    mov     [rbp + httpasm_digest_request.count], eax
    mov     [rbp + httpasm_digest_request.qop], r14d
    mov     rdi, rsp
    mov     rsi, [rbp + httpasm_digest_request.method]
    mov     edx, [rbp + httpasm_digest_request.method_length]
    call    dg_answer
    ; The text.
    mov     rdi, r12
    mov     esi, [rbx + DG.head]
    add     rsi, rbx
    mov     ecx, [rbx + DG.head_length]
    call    dg_copy
    mov     rsi, [rbp + httpasm_digest_request.target]
    mov     ecx, [rbp + httpasm_digest_request.target_length]
    call    dg_copy
    mov     esi, [rbx + DG.nonce]
    add     rsi, rbx
    mov     ecx, [rbx + DG.nonce_length]
    call    dg_copy
    test    r14d, r14d
    jz      .response
    mov     rax, [rsp + WK.message]
    mov     [rdi], rax                      ; the count's digits
    add     rdi, 8
    mov     esi, [rbx + DG.cnonce]
    add     rsi, rbx
    mov     ecx, [rbx + DG.cnonce_length]
    call    dg_copy
    lea     rsi, [rel dg_t_auth_int + 1]    ; "auth", or all of "auth-int"
    lea     ecx, [r14 * 4]
    call    dg_copy
    DG_PUT  dg_t_response, 1
.response:
    lea     rsi, [rsp + WK.raw]
    call    dg_hex
    mov     esi, [rbx + DG.tail]
    add     rsi, rbx
    mov     ecx, [rbx + DG.tail_length]
    call    dg_copy
    mov     rax, r13
    call    ha_auth_scrub                   ; (SHA-512/256's last block still held H(A1), and so its schedule did; the others' only the copy of the
    jmp     .out                            ; running hash, whose buffer has the digits of H(A1), in registers: a signal's to write)
.bad_target:
    mov     rax, -HTTPASM_ERROR_TARGET
    jmp     .out
.bad_content:
    mov     rax, -HTTPASM_ERROR_AUTH_CONTENT
    jmp     .out
.bad_count:
    mov     rax, -HTTPASM_ERROR_AUTH_COUNT
    jmp     .out
.short:
    xor     eax, eax
.out:
    add     rsp, WR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_digest_verify(const httpasm_digest *digest, const httpasm_digest_request *request, const uint8_t *info, size_t length)
;   Whether an answer's Authentication-Info (or Proxy-Authentication-Info) proves that the server knows the password (RFC 7616 3.5;
;   httpasm.h). Out: eax = 1 it does; 0 it does not try (no rspauth); -HTTPASM_ERROR_AUTH_PROOF: it tries, and fails;
;   -HTTPASM_ERROR_AUTH_CONTENT: its proof covers the content, whose digest is not given. A value that breaks off is read up to there.
;   rbx = the session, rbp = the request, r12 = the value, r13 = its octets, r14d = the parameters met, then the qop, r15d = the hash.
; -----------------------------------------------------------------------------
VR_WORK     equ 0                           ; dg_answer's
VR_GIVEN    equ VR_WORK + WK_size           ; rspauth, cnonce, nc (in the order of their ids), qop
VR_PARAM    equ VR_GIVEN + 4 * httpasm_auth_param_size
VR_VALUE    equ VR_PARAM + httpasm_auth_param_size      ; a value unquoted: 64 octets are the most any has, one more is one too many
VR_OFFSET   equ VR_VALUE + 80
VR_SEEN     equ VR_OFFSET + 8
VR_FRAME    equ VR_SEEN + 8 + 8             ; six pushes + this: rsp 16-aligned
VR_TWICE    equ 16                          ; among the parameters met (a bit each, 1 to 8): one of them came twice
global httpasm_digest_verify:function (httpasm_digest_verify.end - httpasm_digest_verify)
align 16
httpasm_digest_verify:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, VR_FRAME
    mov     rbx, rdi
    mov     rbp, rsi
    mov     r12, rdx
    mov     r13, rcx
    mov     r15d, [rbx + DG.hash]
    xor     r14d, r14d
    mov     [rsp + VR_OFFSET], r14
.next:
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rsp + VR_OFFSET]
    lea     rcx, [rsp + VR_PARAM]
    call    httpasm_auth_param_next
    cmp     eax, 1
    jne     .read
    mov     ecx, [rsp + VR_PARAM + httpasm_auth_param.id]
    mov     eax, 3
    cmp     ecx, HTTPASM_AUTH_PARAM_QOP
    je      .keep
    lea     eax, [rcx - HTTPASM_AUTH_PARAM_RSPAUTH]
    cmp     eax, HTTPASM_AUTH_PARAM_NC - HTTPASM_AUTH_PARAM_RSPAUTH
    ja      .next
.keep:
    bts     r14d, eax
    jc      .twice
    shl     eax, 5
    movdqu  xmm0, [rsp + VR_PARAM]
    movdqu  xmm1, [rsp + VR_PARAM + 16]
    movdqu  [rsp + VR_GIVEN + rax], xmm0
    movdqu  [rsp + VR_GIVEN + rax + 16], xmm1
    jmp     .next
.twice:
    or      r14d, VR_TWICE
    jmp     .next
.read:
    xor     eax, eax
    test    r14d, 1
    jz      .out                            ; no rspauth: nothing is proven, and nothing pretended
    test    r14d, VR_TWICE
    jnz     .wrong                          ; which of the two was meant, nobody can tell
    mov     [rsp + VR_SEEN], r14d
    ; The qop is the value's own, or the request's where it names none (3.5: it "SHOULD use the same value").
    mov     eax, r14d
    mov     r14d, [rbp + httpasm_digest_request.qop]
    test    eax, 8
    jz      .qop_known
    lea     rdi, [rsp + VR_GIVEN + 3 * httpasm_auth_param_size]
    call    dg_qop
    test    r14d, r14d
    jz      .wrong                          ; the request had none: no count and no cnonce for a proof to be made of
    mov     r14d, eax
    dec     eax
    cmp     eax, HTTPASM_DIGEST_AUTH_INT - 1
    ja      .wrong                          ; neither, or both
.qop_known:
    cmp     r14d, HTTPASM_DIGEST_AUTH_INT
    jne     .content_known
    cmp     qword [rbp + httpasm_digest_request.content], 0
    je      .no_content
.content_known:
    lea     rdi, [rsp + VR_WORK]
    xor     esi, esi
    xor     edx, edx
    call    dg_answer
    ; The count and the cnonce, where they are given, "MUST be the ones for the client request to which this message is the response".
    test    r14d, r14d
    jz      .proof                          ; (they mean nothing without a qop)
    test    dword [rsp + VR_SEEN], 2
    jz      .count
    lea     rdi, [rsp + VR_GIVEN + httpasm_auth_param_size]
    lea     rsi, [rsp + VR_VALUE]
    mov     edx, 80
    call    httpasm_auth_param_value
    mov     ecx, [rbx + DG.client_length]
    cmp     rax, rcx
    jne     .wrong
    mov     esi, [rbx + DG.client]
    add     rsi, rbx
.same_cnonce:
    movzx   eax, byte [rsi + rcx - 1]
    cmp     al, [rsp + VR_VALUE + rcx - 1]
    jne     .wrong
    dec     ecx
    jnz     .same_cnonce
.count:
    test    dword [rsp + VR_SEEN], 4
    jz      .proof
    lea     rdi, [rsp + VR_GIVEN + 2 * httpasm_auth_param_size]
    lea     rsi, [rsp + VR_VALUE]
    mov     edx, 80
    call    httpasm_auth_param_value
    cmp     rax, 8
    jne     .wrong
    mov     rax, 0x2020202020202020
    or      rax, [rsp + VR_VALUE]           ; its letters as we write them; a digit has that bit already
    cmp     rax, [rsp + VR_WORK + WK.message]
    jne     .wrong
.proof:
    lea     rdi, [rsp + VR_WORK + WK.message]
    lea     rsi, [rsp + VR_WORK + WK.raw]
    call    dg_hex
    lea     rdi, [rsp + VR_GIVEN]
    lea     rsi, [rsp + VR_VALUE]
    mov     edx, 80
    call    httpasm_auth_param_value
    mov     ecx, [rbx + DG.digest]
    add     ecx, ecx
    cmp     rax, rcx
    jne     .wrong
    ; Compared to its end whatever it holds: where it first differs would tell a guesser how far a guess was right.
    xor     eax, eax
.digit:
    movzx   edx, byte [rsp + VR_VALUE + rcx - 1]
    or      edx, 0x20
    xor     dl, [rsp + VR_WORK + WK.message + rcx - 1]
    or      eax, edx
    dec     ecx
    jnz     .digit
    HA_DECLASSIFY rax                       ; the verdict, which the server's next answer would show it as well
    test    eax, eax
    jnz     .wrong
    mov     eax, 1
    jmp     .clean
.no_content:
    mov     eax, -HTTPASM_ERROR_AUTH_CONTENT
    jmp     .out
.wrong:
    mov     eax, -HTTPASM_ERROR_AUTH_PROOF
.clean:
    ; The proof as it should have been is the server's to give, not this frame's to keep.
    pxor    xmm0, xmm0
%assign i 0
%rep 12                                     ; WK's .raw and .message
    movdqa  [rsp + VR_WORK + WK.raw + 16 * i], xmm0
  %assign i i + 1
%endrep
    call    ha_auth_scrub
.out:
    add     rsp, VR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_digest_next_size(const httpasm_digest *digest, size_t length)
;   The octets httpasm_digest_next's session may take, at most, for an Authentication-Info value of that many (httpasm.h).
;   Out: rax; SIZE_MAX for 16 MiB or more. Clobbers rcx.
; -----------------------------------------------------------------------------
global httpasm_digest_next_size:function (httpasm_digest_next_size.end - httpasm_digest_next_size)
align 16
httpasm_digest_next_size:
    mov     rcx, rsi
    shr     rcx, 24
    jnz     .too_long
    mov     eax, [rdi + DG.octets]
    lea     rax, [rax + rsi * 2]
    ret
.too_long:
    mov     rax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_digest_next(const httpasm_digest *digest, const uint8_t *info, size_t length, httpasm_digest *next, size_t size)
;   The session for the requests after an answer whose Authentication-Info names another nonce (RFC 7616 3.5's nextnonce; httpasm.h):
;   a copy of this one with that nonce, counted from 1 again. H(A1) stays, -sess's too: the authentication session lasts until
;   another challenge (3.6), and A1 is made of the challenge's nonce (3.4.2).
;   Out: eax = 1: made in `next`; 0: none is named, or named twice, or it is the one in use, whose count must go on;
;   -HTTPASM_ERROR_AUTH_MEMORY: size is too small. `next` is untouched unless 1.
;   rbx = the new session, rbp = this one, r12 = the value, r13 = its octets, r14d = whether one was found, r15d = the hash.
; -----------------------------------------------------------------------------
NX_PARAM    equ 0
NX_FOUND    equ NX_PARAM + httpasm_auth_param_size
NX_OFFSET   equ NX_FOUND + httpasm_auth_param_size
NX_SIZE     equ NX_OFFSET + 8
NX_FRAME    equ NX_SIZE + 8 + 8             ; six pushes + this: rsp 16-aligned
global httpasm_digest_next:function (httpasm_digest_next.end - httpasm_digest_next)
align 16
httpasm_digest_next:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, NX_FRAME
    mov     rbx, rcx
    mov     rbp, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     [rsp + NX_SIZE], r8
    mov     rax, rdx
    shr     rax, 24
    jnz     .none                           ; no field has as many octets (DG_LONGEST)
    xor     r14d, r14d
    mov     [rsp + NX_OFFSET], r14
.param:
    mov     rdi, r12
    mov     rsi, r13
    lea     rdx, [rsp + NX_OFFSET]
    lea     rcx, [rsp + NX_PARAM]
    call    httpasm_auth_param_next
    cmp     eax, 1
    jne     .read
    cmp     dword [rsp + NX_PARAM + httpasm_auth_param.id], HTTPASM_AUTH_PARAM_NEXTNONCE
    jne     .param
    test    r14d, r14d
    jnz     .none                           ; two of them: neither can be told to be meant
    mov     r14d, 1
    movdqu  xmm0, [rsp + NX_PARAM]
    movdqu  xmm1, [rsp + NX_PARAM + 16]
    movdqu  [rsp + NX_FOUND], xmm0
    movdqu  [rsp + NX_FOUND + 16], xmm1
    jmp     .param
.read:
    test    r14d, r14d
    jz      .none
    ; The nonce in use, said again, in whatever spelling: a session counted from 1 anew would repeat every count the server has seen.
    mov     rsi, [rsp + NX_FOUND + httpasm_auth_param.value]
    mov     edi, [rsp + NX_FOUND + httpasm_auth_param.value_length]
    add     rdi, rsi
    mov     r8d, [rsp + NX_FOUND + httpasm_auth_param.flags]
    mov     edx, [rbp + DG.token]
    add     rdx, rbp
    mov     ecx, [rbp + DG.token_length]
    add     rcx, rdx
.octet:
    cmp     rsi, rdi
    jae     .ends
    cmp     rdx, rcx
    jae     .another                        ; the one in use is its first part
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     al, '\'
    jne     .meant
    test    r8d, HTTPASM_AUTH_PARAM_ESCAPED
    jz      .meant                          ; a value without quotes has no quoted-pairs
    cmp     rsi, rdi
    jae     .meant                          ; its last octet: it quotes nothing
    movzx   eax, byte [rsi]
    inc     rsi
.meant:
    movzx   r9d, byte [rdx]
    inc     rdx
    cmp     r9b, '\'
    jne     .compare
    movzx   r9d, byte [rdx]                 ; (it has one behind it always: dg_put_param saw to that)
    inc     rdx
.compare:
    cmp     al, r9b
    je      .octet
    jmp     .another
.ends:
    cmp     rdx, rcx
    jae     .none
.another:
    mov     rdi, rbp
    mov     rsi, r13
    call    httpasm_digest_next_size
    cmp     rax, [rsp + NX_SIZE]
    ja      .short
    mov     rdi, rbx
    mov     rsi, rbp
    mov     ecx, [rbp + DG.token]
    call    dg_copy                         ; everything before the nonce
    mov     qword [rbx + DG.count], 0
    mov     r15d, [rbx + DG.hash]
    lea     rsi, [rsp + NX_FOUND]
    call    dg_nonce
    call    ha_auth_scrub
    mov     eax, 1
    jmp     .out
.short:
    mov     eax, -HTTPASM_ERROR_AUTH_MEMORY
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, NX_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_digest_content_init(const httpasm_digest *digest, httpasm_sha512_ctx *h)
; void httpasm_digest_content_update(const httpasm_digest *digest, httpasm_sha512_ctx *h, const uint8_t *data, size_t n)
; void httpasm_digest_content_final(const httpasm_digest *digest, httpasm_sha512_ctx *h, uint8_t *out)
;   A message's content through the session's own hash, for qop=auth-int (httpasm.h): h has room for any of them.
; -----------------------------------------------------------------------------
global httpasm_digest_content_init:function (httpasm_digest_content_init.end - httpasm_digest_content_init)
align 16
httpasm_digest_content_init:
    push    r15                             ; rsp 16-aligned for the call
    mov     r15d, [rdi + DG.hash]
    mov     rdi, rsi
    call    dg_start
    pop     r15
    ret
.end:

global httpasm_digest_content_update:function (httpasm_digest_content_update.end - httpasm_digest_content_update)
align 16
httpasm_digest_content_update:
    push    r15
    mov     r15d, [rdi + DG.hash]
    mov     rdi, rsi
    mov     rsi, rdx
    mov     rdx, rcx
    call    dg_feed
    pop     r15
    ret
.end:

global httpasm_digest_content_final:function (httpasm_digest_content_final.end - httpasm_digest_content_final)
align 16
httpasm_digest_content_final:
    push    r15
    mov     r15d, [rdi + DG.hash]
    mov     rdi, rsi
    mov     rsi, rdx
    call    dg_end
    pop     r15
    ret
.end:

; dg_fold: eax's octet with a capital letter made a small one, and nothing else changed. Clobbers r11d.
%macro DG_FOLD 1
    lea     r11d, [%1 - 'A']
    cmp     r11d, 26
    sbb     r11d, r11d                      ; all ones for A-Z
    and     r11d, 0x20
    or      %1, r11d
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_digest_covers(const httpasm_digest *digest, const uint8_t *origin, size_t origin_length, const uint8_t *target,
;                           size_t target_length)
;   Whether a request to `target` at the session's origin lies in the protection space its challenge named (RFC 7616 3.3's domain;
;   httpasm.h): "any URI that has a URI in this list as a prefix". Out: eax = 1 or 0.
;   A list's entry is a path, or a whole URI: that one counts where it is of the same origin, by scheme and host without regard to
;   case, and by a port that may be written out though it is the scheme's own. Any other entry covers nothing.
;   rbx = the entry's cursor, rbp = the list's end, r12 = the origin, r13 = its octets, r14 = the target, r15 = its octets.
; -----------------------------------------------------------------------------
global httpasm_digest_covers:function (httpasm_digest_covers.end - httpasm_digest_covers)
align 16
httpasm_digest_covers:
    mov     eax, [rdi + DG.domain_length]
    test    eax, eax
    jz      .whole_origin                   ; no list: "all URIs on the web-origin"
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     ebx, [rdi + DG.domain]
    add     rbx, rdi
    lea     rbp, [rbx + rax]
    mov     r12, rsi
    mov     r13, rdx
    mov     r14, rcx
    mov     r15, r8
.entry:
    cmp     rbx, rbp
    jae     .no
    movzx   eax, byte [rbx]
    cmp     al, ' '
    je      .space
    cmp     al, 9
    jne     .begins
.space:
    inc     rbx
    jmp     .entry
.begins:
    ; [rsi, rdi): the entry
    mov     rsi, rbx
.word:
    inc     rbx
    cmp     rbx, rbp
    jae     .word_ends
    movzx   eax, byte [rbx]
    cmp     al, ' '
    je      .word_ends
    cmp     al, 9
    jne     .word
.word_ends:
    mov     rdi, rbx
    cmp     byte [rsi], '/'
    jne     .absolute
    lea     rax, [rsi + 1]
    cmp     rax, rdi
    jae     .prefix
    cmp     byte [rax], '/'
    jne     .prefix
    jmp     .entry                          ; "//host/...": of no scheme, and so of no origin that could be told
.absolute:
    ; The origin's octets first.
    mov     rax, rdi
    sub     rax, rsi
    cmp     rax, r13
    jb      .entry
    xor     ecx, ecx
.origin:
    cmp     rcx, r13
    jae     .behind_origin
    movzx   eax, byte [rsi + rcx]
    movzx   edx, byte [r12 + rcx]
    DG_FOLD eax
    DG_FOLD edx
    inc     rcx
    cmp     eax, edx
    je      .origin
    jmp     .entry
.behind_origin:
    add     rsi, r13
    cmp     rsi, rdi
    jae     .yes                            ; the origin itself: everything on it
    cmp     byte [rsi], ':'
    jne     .path
    ; A port the origin does not name: the scheme's own, or none at all behind the ":" (RFC 3986 6.2.3).
    mov     ecx, 80
    cmp     r13, 5
    jb      .digits
    mov     eax, 443
    cmp     byte [r12 + 4], ':'             ; "http:"; else "https:"
    cmovne  ecx, eax
.digits:
    xor     edx, edx                        ; the port written out
    mov     r8, rsi
.digit:
    inc     rsi
    cmp     rsi, rdi
    jae     .port
    movzx   eax, byte [rsi]
    sub     eax, '0'
    cmp     eax, 9
    ja      .port
    imul    edx, edx, 10
    add     edx, eax
    cmp     edx, 65535
    jbe     .digit
    jmp     .entry
.port:
    dec     rsi
    cmp     rsi, r8
    je      .no_port                        ; ":" alone
    cmp     edx, ecx
    jne     .entry
.no_port:
    inc     rsi
    cmp     rsi, rdi
    jae     .yes
.path:
    cmp     byte [rsi], '/'
    jne     .entry                          ; the origin's octets were another host's first ones ("http://a" of "http://ab")
.prefix:
    ; [rsi, rdi): a path, and what the target must begin with
    mov     rcx, rdi
    sub     rcx, rsi
    cmp     rcx, r15
    ja      .entry
.same:
    movzx   eax, byte [rsi + rcx - 1]
    cmp     al, [r14 + rcx - 1]
    jne     .entry
    dec     rcx
    jnz     .same                           ; (a path has one octet at least)
.yes:
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.whole_origin:
    mov     eax, 1
    ret
.end:
